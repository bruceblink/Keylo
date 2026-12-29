//! Check that disabling an upstream source revokes only its own state atomically.

use super::{business::BusinessFixture, business_mfa, http, lifecycle::proof, support::*};
use anyhow::{ensure, Result};
use sqlx::PgPool;

async fn seed_state(f: &BusinessFixture) -> Result<()> {
    let mut tx = global(&f.org.admin).await?;
    sqlx::query("INSERT INTO refresh_sessions (id, principal_id, client_id, current_refresh_token_id,
        current_access_jti, expires_at, organization_id) VALUES
        ('source-global', $1, 'oidc_upstream:status-oidc', 'rt-1', 'jti-1', NOW() + INTERVAL '1 hour', NULL),
        ('source-tenant', $1, 'oidc_upstream:status-oidc', 'rt-2', 'jti-2', NOW() + INTERVAL '1 hour', $2),
        ('source-other', $1, 'oidc_upstream:other', 'rt-3', 'jti-3', NOW() + INTERVAL '1 hour', NULL)")
        .bind(&f.org.actor).bind(&f.org.organization).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO oidc_upstream_authorizations
        (id, state_hash, source_id, nonce_hash, code_verifier_encrypted, expires_at, consumed_at) VALUES
        ('auth-pending', 'state-1', 'status-oidc', 'nonce', 'test', NOW() + INTERVAL '1 hour', NULL),
        ('auth-consumed', 'state-2', 'status-oidc', 'nonce', 'test', NOW() + INTERVAL '1 hour', NOW()),
        ('auth-other', 'state-3', 'status-source', 'nonce', 'test', NOW() + INTERVAL '1 hour', NULL)")
        .execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

async fn state(pool: &PgPool, disabled: bool) -> Result<()> {
    let mut tx = global(pool).await?;
    let sessions: Vec<(String, bool, Option<String>)> = sqlx::query_as(
        "SELECT id, revoked_at IS NOT NULL, revoke_reason FROM refresh_sessions
         WHERE id IN ('source-global', 'source-tenant', 'source-other') ORDER BY id",
    )
    .fetch_all(&mut *tx)
    .await?;
    ensure!(sessions.len() == 3, "missing sessions");
    for (id, revoked, reason) in sessions {
        let expected = disabled && id != "source-other";
        ensure!(
            revoked == expected
                && reason.as_deref() == expected.then_some("identity_source_disabled"),
            "unexpected session revocation"
        );
    }
    let authorizations: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM oidc_upstream_authorizations WHERE id IN ('auth-pending', 'auth-consumed', 'auth-other') ORDER BY id")
        .fetch_all(&mut *tx).await?;
    ensure!(
        authorizations.len() == if disabled { 2 } else { 3 },
        "unexpected authorization deletion"
    );
    ensure!(
        authorizations.iter().any(|id| id == "auth-consumed")
            && authorizations.iter().any(|id| id == "auth-other"),
        "unrelated authorization removed"
    );
    tx.commit().await?;
    Ok(())
}

async fn audit_trigger(pool: &PgPool, enable: bool) -> Result<()> {
    let mut tx = global(pool).await?;
    let sql = if enable {
        "CREATE FUNCTION test_reject_source_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test audit failure'; END $$;
         CREATE TRIGGER test_reject_source_audit BEFORE INSERT ON console_platform_audit_events
         FOR EACH ROW EXECUTE FUNCTION test_reject_source_audit();"
    } else {
        "DROP TRIGGER test_reject_source_audit ON console_platform_audit_events; DROP FUNCTION test_reject_source_audit();"
    };
    sqlx::raw_sql(sql).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    seed_state(f).await?;
    let (browser, user, seed) = business_mfa::sign_in(f, false).await?;
    let initial = version(f, OIDC).await?;
    let operation = key();
    let p = proof(
        f,
        (&browser, &user, &seed),
        OIDC,
        false,
        &initial,
        &operation,
    )
    .await?;
    audit_trigger(&f.org.admin, true).await?;
    let failed = update(f, &browser, OIDC, false, &initial, &operation, Some(&p)).await?;
    http::expect(&failed, 503, Some("unavailable"))?;
    ensure!(
        version(f, OIDC).await? == initial
            && count(&f.org.admin, &operation, false).await? == 0
            && count(&f.org.admin, &operation, true).await? == 0,
        "audit failure committed partial change"
    );
    state(&f.org.admin, false).await?;
    audit_trigger(&f.org.admin, false).await?;
    // The failed transaction also rolled back consumption of the proof.
    let disabled = update(f, &browser, OIDC, false, &initial, &operation, Some(&p)).await?;
    http::expect(&disabled, 200, None)?;
    state(&f.org.admin, true).await?;
    let (other, other_user, other_seed) = business_mfa::sign_in(f, false).await?;
    let disabled_version = etag(&disabled)?;
    let enable_op = key();
    let enable_proof = proof(
        f,
        (&other, &other_user, &other_seed),
        OIDC,
        true,
        disabled_version,
        &enable_op,
    )
    .await?;
    let enabled = update(
        f,
        &other,
        OIDC,
        true,
        disabled_version,
        &enable_op,
        Some(&enable_proof),
    )
    .await?;
    http::expect(&enabled, 200, None)?;
    ensure!(
        etag(&enabled)? != initial && etag(&enabled)? != disabled_version,
        "old ETag reused after reenable"
    );
    state(&f.org.admin, true).await
}
