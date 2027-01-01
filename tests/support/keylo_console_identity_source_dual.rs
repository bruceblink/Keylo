//! Exercise platform source changes by a human who also belongs to a customer.

use super::{
    business::{BusinessFixture, PLATFORM_ADMIN},
    dual_sign_in, http, identity_source_management as management,
    support::*,
};
use anyhow::{ensure, Result};
use axum::http::Method;
use serde_json::json;
use sqlx::PgPool;

const ID: &str = "dual-platform-oidc";

async fn seed(pool: &PgPool) -> Result<()> {
    let mut tx = global(pool).await?;
    sqlx::query(
        "INSERT INTO identity_sources (id, name, display_name, source_type, active, config)
         VALUES ($1, $1, 'Dual source', 'oidc_upstream', true,
          '{\"issuer\":\"https://idp.example.test\",\"client_id\":\"console\",
            \"redirect_uri\":\"https://keylo.example.test/v1/upstream/oidc/callback\",
            \"client_secret\":\"synthetic-original\"}')",
    )
    .bind(ID)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn pending(f: &BusinessFixture, suffix: &str) -> Result<()> {
    let mut tx = global(&f.org.admin).await?;
    sqlx::query(
        "INSERT INTO refresh_sessions (id, principal_id, client_id, current_refresh_token_id,
          current_access_jti, expires_at, organization_id) VALUES
         ($1, $2, $3, 'rt', 'jti', NOW() + INTERVAL '1 hour', NULL)",
    )
    .bind(format!("dual-session-{suffix}"))
    .bind(&f.org.actor)
    .bind(format!("oidc_upstream:{ID}"))
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO oidc_upstream_authorizations
         (id, state_hash, source_id, nonce_hash, code_verifier_encrypted, expires_at)
         VALUES ($1, $1, $2, 'nonce', 'test', NOW() + INTERVAL '1 hour')",
    )
    .bind(format!("dual-auth-{suffix}"))
    .bind(ID)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn state(pool: &PgPool, suffix: &str, revoked: bool, reason: &str) -> Result<()> {
    let mut tx = global(pool).await?;
    let actual: (bool, Option<String>) = sqlx::query_as(
        "SELECT revoked_at IS NOT NULL, revoke_reason FROM refresh_sessions WHERE id = $1",
    )
    .bind(format!("dual-session-{suffix}"))
    .fetch_one(&mut *tx)
    .await?;
    let pending: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM oidc_upstream_authorizations WHERE id = $1)",
    )
    .bind(format!("dual-auth-{suffix}"))
    .fetch_one(&mut *tx)
    .await?;
    ensure!(actual.0 == revoked && actual.1.as_deref() == revoked.then_some(reason));
    ensure!(pending != revoked, "unexpected pending authorization state");
    tx.commit().await?;
    Ok(())
}

async fn reject_audit(pool: &PgPool, enable: bool) -> Result<()> {
    let mut tx = global(pool).await?;
    let sql = if enable {
        "CREATE FUNCTION test_reject_source_system_audit() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'test system audit failure'; END $$;
         CREATE TRIGGER test_reject_source_system_audit BEFORE INSERT ON audit_logs FOR EACH ROW
         WHEN (NEW.event_type IN ('identity_source.credential_rotated', 'identity_source.disabled'))
         EXECUTE FUNCTION test_reject_source_system_audit();"
    } else {
        "DROP TRIGGER test_reject_source_system_audit ON audit_logs;
         DROP FUNCTION test_reject_source_system_audit();"
    };
    sqlx::raw_sql(sql).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

async fn audit(pool: &PgPool, operation: &str, actor: &str, event: &str) -> Result<()> {
    let mut tx = global(pool).await?;
    let details: Vec<String> = sqlx::query_scalar(
        "SELECT a.detail FROM audit_logs a
         JOIN console_platform_audit_events p ON p.id = a.id
         JOIN console_organization_operations o ON o.audit_event_id = p.id
           AND o.operation_id = p.operation_id AND o.actor_id = p.actor_id
         WHERE a.event_type = $1 AND a.actor IS NULL AND a.tenant_id IS NULL
           AND p.actor_id = $3 AND p.target_id = $2 AND p.result = 'success'
           AND o.operation_id = $4 AND o.status = 'completed'",
    )
    .bind(event)
    .bind(ID)
    .bind(actor)
    .bind(operation)
    .fetch_all(&mut *tx)
    .await?;
    ensure!(
        details.len() == 1,
        "missing or duplicate linked system audit"
    );
    let detail: serde_json::Value = serde_json::from_str(&details[0])?;
    ensure!(
        detail["source_id"] == ID
            && detail["revoked_sessions"] == 1
            && detail["invalidated_authorizations"] == 1,
        "system audit has incorrect revocation counts"
    );
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    keylo::db::assign_permission_to_role(
        &f.org.admin,
        PLATFORM_ADMIN,
        "keylo-console-platform-identity-sources-write",
    )
    .await?;
    seed(&f.org.admin).await?;
    let (browser, user, seed) = dual_sign_in::sign_in(f).await?;
    let actor = (&browser, user.as_str(), seed.as_str());
    rotate(f, actor).await?;
    disable(f, actor).await
}

async fn rotate(f: &BusinessFixture, actor: (&http::Browser, &str, &str)) -> Result<()> {
    pending(f, "rotate").await?;
    let path = path(ID);
    let initial = version(f, ID).await?;
    let operation = key();
    let body = json!({"display_name":"Rotated","client_secret":"synthetic-rotated"});
    let request = |proof| {
        management::request(
            f,
            actor.0,
            Method::PUT,
            &path,
            &body,
            &operation,
            (Some(&initial), proof),
        )
    };
    let proof = management::verify(f, actor, request(None).await?).await?;
    reject_audit(&f.org.admin, true).await?;
    http::expect(&request(Some(&proof)).await?, 503, Some("unavailable"))?;
    ensure!(version(f, ID).await? == initial && count(&f.org.admin, &operation, true).await? == 0);
    state(
        &f.org.admin,
        "rotate",
        false,
        "identity_source_credential_rotated",
    )
    .await?;
    reject_audit(&f.org.admin, false).await?;
    let updated = request(Some(&proof)).await?;
    http::expect(&updated, 200, None)?;
    ensure!(etag(&updated)? != initial);
    state(
        &f.org.admin,
        "rotate",
        true,
        "identity_source_credential_rotated",
    )
    .await?;
    http::expect(&request(None).await?, 200, None)?;
    http::expect(
        &management::request(
            f,
            actor.0,
            Method::PUT,
            &path,
            &body,
            &key(),
            (Some(&initial), None),
        )
        .await?,
        412,
        Some("version_conflict"),
    )?;
    audit(
        &f.org.admin,
        &operation,
        actor.1,
        "identity_source.credential_rotated",
    )
    .await
}

async fn disable(f: &BusinessFixture, actor: (&http::Browser, &str, &str)) -> Result<()> {
    pending(f, "disable").await?;
    let initial = version(f, ID).await?;
    let operation = key();
    let required = update(f, actor.0, ID, false, &initial, &operation, None).await?;
    let proof = management::verify(f, actor, required).await?;
    reject_audit(&f.org.admin, true).await?;
    http::expect(
        &update(f, actor.0, ID, false, &initial, &operation, Some(&proof)).await?,
        503,
        Some("unavailable"),
    )?;
    ensure!(version(f, ID).await? == initial && count(&f.org.admin, &operation, true).await? == 0);
    state(&f.org.admin, "disable", false, "identity_source_disabled").await?;
    reject_audit(&f.org.admin, false).await?;
    let updated = update(f, actor.0, ID, false, &initial, &operation, Some(&proof)).await?;
    http::expect(&updated, 200, None)?;
    ensure!(updated.body["active"] == false && etag(&updated)? != initial);
    state(&f.org.admin, "disable", true, "identity_source_disabled").await?;
    http::expect(
        &update(f, actor.0, ID, false, &initial, &operation, None).await?,
        200,
        None,
    )?;
    audit(
        &f.org.admin,
        &operation,
        actor.1,
        "identity_source.disabled",
    )
    .await
}
