//! Personal page navigation preferences, bound to the current account.

use super::{
    business_request::WriteDecision,
    business_write::{self, BusinessEvent},
    operations::{self, Claim, OperationContext, StoredResponse},
    sessions,
};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{types::Json, PgPool, Postgres, Transaction};
use std::collections::HashSet;

pub(super) const PERMISSION: &str = "account.workspace_tabs.write";
const MAX_TABS: usize = 24;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Tab {
    path: String,
    pinned: bool,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Tabs {
    tabs: Vec<Tab>,
}

impl Tabs {
    /// Accept only product page paths. The overview is always pinned separately.
    pub fn valid(&self) -> bool {
        let mut seen = HashSet::new();
        self.tabs.len() <= MAX_TABS
            && self
                .tabs
                .iter()
                .all(|tab| allowed(&tab.path) && seen.insert(&tab.path))
    }
}

fn allowed(path: &str) -> bool {
    matches!(
        path,
        "/setup/account"
            | "/inbox"
            | "/announcements"
            | "/organization/departments"
            | "/organization/members"
            | "/organization/roles"
            | "/organization/audit"
            | "/organization/dictionaries"
            | "/organization/files"
            | "/organization/dictionary-jobs"
            | "/organization/approvals"
            | "/organization/approval-workflow"
            | "/organization/parameters"
            | "/organization/announcements"
            | "/platform/accounts"
            | "/platform/identity-sources"
            | "/platform/certificates"
            | "/platform/trust-domains"
            | "/platform/certificate-profiles"
            | "/platform/dictionaries"
            | "/platform/parameters"
            | "/platform/announcements"
            | "/platform/audit"
    )
}

struct Snapshot {
    value: Tabs,
    version: i64,
}

impl Snapshot {
    fn etag(&self, user: &str) -> String {
        let bytes = serde_json::to_vec(&(user, self.version, &self.value))
            .expect("workspace tabs serialize");
        format!("\"{}\"", hex::encode(Sha256::digest(bytes)))
    }
}

async fn load(tx: &mut Transaction<'_, Postgres>, user: &str) -> Result<Snapshot> {
    let (tabs, version): (Json<Vec<Tab>>, i64) = sqlx::query_as(
        "SELECT console_workspace_tabs, console_workspace_tabs_version FROM users WHERE id = $1",
    )
    .bind(user)
    .fetch_one(&mut **tx)
    .await?;
    Ok(Snapshot {
        value: Tabs { tabs: tabs.0 },
        version,
    })
}

pub(super) async fn read(pool: &PgPool, token: &str) -> Result<Option<(Tabs, String)>> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await?;
    crate::db::set_global_scope(&mut tx).await?;
    let Some(session) = sessions::lookup_session(&mut tx, token, false).await? else {
        return Ok(None);
    };
    let snapshot = load(&mut tx, &session.user_id).await?;
    let etag = snapshot.etag(&session.user_id);
    tx.commit().await?;
    Ok(Some((snapshot.value, etag)))
}

pub(super) struct Change<'a> {
    pub value: &'a Tabs,
    pub version: &'a str,
    pub operation: &'a str,
    pub request_id: &'a str,
}

/// Lock the account with the live session and save the preference, audit and receipt together.
pub(super) async fn replace(
    pool: &PgPool,
    token: &str,
    input: &Change<'_>,
) -> Result<Option<WriteDecision>> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await?;
    crate::db::set_global_scope(&mut tx).await?;
    let Some(session) = sessions::lookup_session(&mut tx, token, true).await? else {
        return Ok(None);
    };
    let decision = decide(&mut tx, &session.user_id, input).await?;
    if matches!(decision, WriteDecision::Response(_)) {
        tx.commit().await?;
    } else {
        tx.rollback().await?;
    }
    Ok(Some(decision))
}

async fn decide(
    tx: &mut Transaction<'_, Postgres>,
    user: &str,
    input: &Change<'_>,
) -> Result<WriteDecision> {
    let bytes = serde_json::to_vec(&(
        "account.workspace_tabs.replace",
        user,
        input.version,
        input.value,
    ))?;
    let fingerprint = hex::encode(Sha256::digest(bytes));
    let ctx = OperationContext {
        operation_id: input.operation,
        organization_id: None,
        actor_id: user,
        permission: PERMISSION,
        fingerprint: &fingerprint,
    };
    match operations::claim(tx, &ctx).await? {
        Claim::Replay(response) => return Ok(WriteDecision::Response(response)),
        Claim::Conflict => return Ok(WriteDecision::Conflict),
        Claim::Processing => return Ok(WriteDecision::Processing),
        Claim::Expired => return Ok(WriteDecision::Expired),
        Claim::New => {}
    }
    let current = load(tx, user).await?;
    let response = if current.etag(user) != input.version {
        StoredResponse {
            status: 412,
            body: json!({"code":"version_conflict","message":"工作区标签已变化，请重新核对。","request_id":input.request_id}),
            etag: None,
        }
    } else {
        if current.value != *input.value {
            sqlx::query("UPDATE users SET console_workspace_tabs = $2 WHERE id = $1")
                .bind(user)
                .bind(Json(&input.value.tabs))
                .execute(&mut **tx)
                .await?;
        }
        let updated = load(tx, user).await?;
        StoredResponse {
            status: 200,
            etag: Some(updated.etag(user)),
            body: serde_json::to_value(updated.value)?,
        }
    };
    business_write::finish(
        tx,
        &ctx,
        &BusinessEvent {
            action: "account.workspace_tabs.replace",
            target_type: "account",
            target_id: user,
            request_id: input.request_id,
        },
        &response,
    )
    .await?;
    Ok(WriteDecision::Response(response))
}

#[cfg(test)]
#[path = "workspace_tabs_tests.rs"]
mod tests;
