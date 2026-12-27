//! Self-service display preferences. The account identifier comes only from the session.

use super::{
    business_request::WriteDecision as Decision,
    business_write::{self, BusinessAccess, BusinessBinding, BusinessEvent, StepUpDecision},
    operations::{self, Claim, OperationContext, StoredResponse},
    sessions,
    step_up::PlatformStepUpBinding,
};
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};

pub(super) const PERMISSION: &str = "account.profile.write";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProfileUpdate {
    #[serde(deserialize_with = "required_nullable")]
    pub display_name: Option<String>,
}

fn required_nullable<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(deserializer)
}

impl ProfileUpdate {
    /// Trim user input once at the HTTP boundary. Reject control characters before trimming.
    pub fn normalize(mut self) -> Option<Self> {
        if let Some(name) = self.display_name.as_mut() {
            if name.chars().any(char::is_control) {
                return None;
            }
            *name = name.trim().to_owned();
            if !(1..=100).contains(&name.chars().count()) {
                return None;
            }
        }
        Some(self)
    }
}

#[derive(Serialize, sqlx::FromRow)]
pub(super) struct Profile {
    pub user_id: String,
    pub username: String,
    pub display_name: Option<String>,
    pub email_verified: bool,
    pub totp_enabled: bool,
    pub passkey_enabled: bool,
    pub created_at: DateTime<Utc>,
    #[serde(skip)]
    profile_version: i64,
    #[serde(skip)]
    browser_auth_version: i64,
}

impl Profile {
    /// Include monotonic versions so restoring an earlier value cannot revive an old ETag.
    pub fn etag(&self) -> String {
        let bytes = serde_json::to_vec(&(self, self.profile_version, self.browser_auth_version))
            .expect("profile fields serialize");
        format!("\"{}\"", hex::encode(Sha256::digest(bytes)))
    }
}

pub(super) async fn load(tx: &mut Transaction<'_, Postgres>, user: &str) -> Result<Profile> {
    Ok(sqlx::query_as(
        "SELECT u.id AS user_id, u.username, u.console_display_name AS display_name,
           u.email_verified, u.created_at AT TIME ZONE 'UTC' AS created_at,
           u.console_profile_version AS profile_version, u.browser_auth_version,
           EXISTS(SELECT 1 FROM mfa_totp_credentials t WHERE t.user_id = u.id
             AND t.enabled_at IS NOT NULL) AS totp_enabled,
           EXISTS(SELECT 1 FROM passkey_credentials p WHERE p.user_id = u.id
             AND p.enabled AND p.revoked_at IS NULL) AS passkey_enabled
         FROM users u WHERE u.id = $1",
    )
    .bind(user)
    .fetch_one(&mut **tx)
    .await?)
}

pub(super) struct Change<'a> {
    pub update: &'a ProfileUpdate,
    pub version: &'a str,
    pub operation: &'a str,
    pub request_id: &'a str,
    pub proof: Option<&'a str>,
}

impl Change<'_> {
    pub fn binding(&self, user: &str) -> BusinessBinding {
        BusinessBinding::Platform(PlatformStepUpBinding {
            operation: "account.profile.replace".into(),
            target: user.into(),
            content_digest: self.fingerprint(user),
            version: self.version.into(),
            idempotency_key: self.operation.into(),
        })
    }

    fn fingerprint(&self, user: &str) -> String {
        let bytes = serde_json::to_vec(&(
            "account.profile.replace",
            user,
            self.version,
            &self.update.display_name,
        ))
        .expect("profile input serializes");
        hex::encode(Sha256::digest(bytes))
    }
}

/// Lock the live session and account before claiming the operation or changing the preference.
pub(super) async fn replace(
    pool: &PgPool,
    token: &str,
    input: &Change<'_>,
) -> Result<Option<(Decision, String)>> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await?;
    crate::db::set_global_scope(&mut tx).await?;
    let Some(session) = sessions::lookup_session(&mut tx, token, true).await? else {
        return Ok(None);
    };
    let Some(account) = sessions::lock_account(&mut tx, &session.user_id).await? else {
        return Ok(None);
    };
    let (totp_enabled, passkey, _) = sessions::factor_policy(&mut tx, &account).await?;
    let user_id = session.user_id.clone();
    let mut access = BusinessAccess {
        tx,
        session,
        totp_enabled,
        unsupported_factor: passkey && !totp_enabled,
        organization_policy: None,
    };
    let decision = decide(&mut access, token, input).await?;
    if matches!(decision, Decision::Response(_)) {
        access.tx.commit().await?;
    } else {
        access.tx.rollback().await?;
    }
    Ok(Some((decision, user_id)))
}

async fn decide(
    access: &mut BusinessAccess<'_>,
    token: &str,
    input: &Change<'_>,
) -> Result<Decision> {
    let user = access.session.user_id.clone();
    let digest = input.fingerprint(&user);
    let ctx = OperationContext {
        operation_id: input.operation,
        organization_id: None,
        actor_id: &user,
        permission: PERMISSION,
        fingerprint: &digest,
    };
    match operations::claim(&mut access.tx, &ctx).await? {
        Claim::Replay(response) => return Ok(Decision::Response(response)),
        Claim::Conflict => return Ok(Decision::Conflict),
        Claim::Processing => return Ok(Decision::Processing),
        Claim::Expired => return Ok(Decision::Expired),
        Claim::New => {}
    }
    let current = load(&mut access.tx, &user).await?;
    if current.etag() != input.version {
        let response = StoredResponse {
            status: 412,
            body: json!({"code":"version_conflict","message":"个人资料已变化，请重新核对。","request_id":input.request_id}),
            etag: None,
        };
        finish(access, &ctx, input, &user, &response).await?;
        return Ok(Decision::Response(response));
    }
    match business_write::check_step_up(access, token, &input.binding(&user), input.proof).await? {
        StepUpDecision::Ready => {}
        StepUpDecision::Required => return Ok(Decision::StepUp),
        StepUpDecision::Forbidden => return Ok(Decision::Forbidden),
        StepUpDecision::Unavailable => return Ok(Decision::Unavailable),
    }
    if current.display_name != input.update.display_name {
        sqlx::query("UPDATE users SET console_display_name = $2 WHERE id = $1")
            .bind(&user)
            .bind(&input.update.display_name)
            .execute(&mut *access.tx)
            .await?;
    }
    let updated = load(&mut access.tx, &user).await?;
    let response = StoredResponse {
        status: 200,
        body: json!({"user_id":user}),
        etag: Some(updated.etag()),
    };
    finish(access, &ctx, input, &user, &response).await?;
    Ok(Decision::Response(response))
}

async fn finish(
    access: &mut BusinessAccess<'_>,
    ctx: &OperationContext<'_>,
    input: &Change<'_>,
    user: &str,
    response: &StoredResponse,
) -> Result<()> {
    business_write::finish(
        &mut access.tx,
        ctx,
        &BusinessEvent {
            action: "account.profile.replace",
            target_type: "account",
            target_id: user,
            request_id: input.request_id,
        },
        response,
    )
    .await
}

#[cfg(test)]
#[path = "personal_profile_tests.rs"]
mod tests;
