//! Check status changes, credential invalidation, receipts and audit on real PostgreSQL.

use super::{
    business::{self, BusinessFixture},
    http,
    support::*,
};
use anyhow::{ensure, Context, Result};
use keylo::db;

pub(crate) struct Replay {
    operation: String,
    user: String,
    version: String,
}

pub(crate) async fn check(f: &BusinessFixture) -> Result<Replay> {
    let (old_session, user) = business::actor(&f.org, "internal_employee", None, None).await?;
    let initial = version(f, &user).await?;
    let operation = key();
    audit_failure(f, &user, &initial, &operation).await?;
    let disabled = update(f, &f.platform, &user, "disabled", &initial, &operation).await?;
    http::expect(&disabled, 200, None)?;
    ensure!(
        disabled.body["status"] == "disabled",
        "account was not disabled"
    );
    let disabled_version = etag(&disabled)?.to_owned();
    ensure!(
        initial != disabled_version,
        "disable did not change the ETag"
    );
    http::expect(
        &old_session.get(&f.org.router, "/api/v1/session").await?,
        401,
        Some("unauthenticated"),
    )?;
    let replay = update(f, &f.platform, &user, "disabled", &initial, &operation).await?;
    http::expect(&replay, 200, None)?;
    ensure!(
        disabled.body == replay.body && disabled.headers.get("etag") == replay.headers.get("etag"),
        "replay changed the original result"
    );
    http::expect(
        &update(f, &f.platform, &user, "active", &initial, &operation).await?,
        409,
        Some("idempotency_conflict"),
    )?;
    http::expect(
        &update(f, &f.platform, &user, "disabled", &disabled_version, &key()).await?,
        409,
        Some("invalid_transition"),
    )?;
    let enabled = update(f, &f.platform, &user, "active", &disabled_version, &key()).await?;
    http::expect(&enabled, 200, None)?;
    let enabled_version = etag(&enabled)?.to_owned();
    ensure!(
        enabled.body["status"] == "active"
            && enabled_version != initial
            && enabled_version != disabled_version,
        "reenabling reused a previous ETag"
    );
    http::expect(
        &old_session.get(&f.org.router, "/api/v1/session").await?,
        401,
        Some("unauthenticated"),
    )?;
    http::expect(
        &update(f, &f.platform, &user, "disabled", &initial, &key()).await?,
        412,
        Some("version_conflict"),
    )?;
    concurrent(f, &user, &enabled_version).await?;
    receipt_and_audit(f, &operation, &user).await?;
    locked_organization(f).await?;
    Ok(Replay {
        operation,
        user,
        version: initial,
    })
}

// A held organization lock must roll back the attempted status change and
// receipt. The same operation can be retried after the lock is released.
async fn locked_organization(f: &BusinessFixture) -> Result<()> {
    let (_, user) = business::actor(
        &f.org,
        "external_customer",
        Some(&f.org.organization),
        Some(super::fixture::MEMBER_ROLE),
    )
    .await?;
    let user = &user;
    let version = version(f, user).await?;
    let operation = key();
    let mut tx = global(&f.org.admin).await?;
    sqlx::query("SELECT id FROM organizations WHERE id = $1 FOR NO KEY UPDATE")
        .bind(&f.org.organization)
        .fetch_one(&mut *tx)
        .await?;
    let reply = update(f, &f.platform, user, "disabled", &version, &operation).await?;
    http::expect(&reply, 503, Some("unavailable"))?;
    tx.rollback().await?;
    ensure!(
        super::support::version(f, user).await? == version
            && count(&f.org.admin, &operation, false).await? == 0
            && count(&f.org.admin, &operation, true).await? == 0,
        "lock conflict left partial changes"
    );
    http::expect(
        &update(f, &f.platform, user, "disabled", &version, &operation).await?,
        200,
        None,
    )?;
    let disabled = super::support::version(f, user).await?;
    http::expect(
        &update(f, &f.platform, user, "active", &disabled, &key()).await?,
        200,
        None,
    )
}

async fn audit_failure(
    f: &BusinessFixture,
    user: &str,
    version: &str,
    operation: &str,
) -> Result<()> {
    let mut tx = global(&f.org.admin).await?;
    sqlx::raw_sql("CREATE FUNCTION test_reject_account_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test audit failure'; END $$;
        CREATE TRIGGER test_reject_account_audit BEFORE INSERT ON console_platform_audit_events
        FOR EACH ROW EXECUTE FUNCTION test_reject_account_audit();").execute(&mut *tx).await?;
    tx.commit().await?;
    let failed = update(f, &f.platform, user, "disabled", version, operation).await?;
    http::expect(&failed, 503, Some("unavailable"))?;
    ensure!(
        super::support::version(f, user).await? == version
            && count(&f.org.admin, operation, false).await? == 0
            && count(&f.org.admin, operation, true).await? == 0,
        "audit failure left a partial account change or receipt"
    );
    let mut tx = global(&f.org.admin).await?;
    sqlx::raw_sql(
        "DROP TRIGGER test_reject_account_audit ON console_platform_audit_events;
        DROP FUNCTION test_reject_account_audit();",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn concurrent(f: &BusinessFixture, user: &str, version: &str) -> Result<()> {
    let a = key();
    let b = key();
    let (first, second) = tokio::join!(
        update(f, &f.platform, user, "disabled", version, &a),
        update(f, &f.platform, user, "disabled", version, &b)
    );
    let (first, second) = (first?, second?);
    let (success, conflict) = if first.status.as_u16() == 200 {
        (&first, &second)
    } else {
        (&second, &first)
    };
    http::expect(success, 200, None)?;
    http::expect(conflict, 412, Some("version_conflict"))?;
    ensure!(
        count(&f.org.admin, &a, true).await? == 1 && count(&f.org.admin, &b, true).await? == 1,
        "concurrent requests did not record one success and one conflict"
    );
    Ok(())
}

async fn receipt_and_audit(f: &BusinessFixture, operation: &str, user: &str) -> Result<()> {
    ensure!(
        count(&f.org.admin, operation, false).await? == 1
            && count(&f.org.admin, operation, true).await? == 1,
        "duplicate or missing operation"
    );
    let receipt = f.platform.get(&f.org.router, &receipt(operation)).await?;
    http::expect(&receipt, 200, None)?;
    ensure!(
        receipt.body["status"] == "completed"
            && receipt.body["resource_id"] == user
            && receipt.body["audit_event_id"].is_string(),
        "incorrect status receipt"
    );
    let events = f
        .platform
        .get(
            &f.org.router,
            &format!("/api/v1/platform/audit-events?operation_id={operation}"),
        )
        .await?;
    http::expect(&events, 200, None)?;
    let event = events.body["items"]
        .as_array()
        .context("missing account audit")?;
    ensure!(
        event.len() == 1
            && event[0]["action"] == "account.disable"
            && event[0]["target_type"] == "account"
            && event[0]["target_id"] == user
            && event[0]["result"] == "success"
            && event[0]["id"] == receipt.body["audit_event_id"],
        "account audit does not match its receipt"
    );
    Ok(())
}

pub(crate) async fn activity(f: &BusinessFixture) -> Result<()> {
    let workbench = f.platform.get(&f.org.router, "/api/v1/workbench").await?;
    http::expect(&workbench, 200, None)?;
    let recent = workbench.body["recent_activity"]
        .as_array()
        .context("missing workbench activity")?;
    for action in ["account.enable", "account.disable"] {
        ensure!(
            recent
                .iter()
                .any(|e| e["action"] == action && e["target_type"] == "account"),
            "missing account action in workbench"
        );
    }
    let dashboard = f
        .platform
        .get(&f.org.router, "/api/v1/platform/dashboard/insights")
        .await?;
    http::expect(&dashboard, 200, None)?;
    let recent = dashboard.body["recent"]
        .as_array()
        .context("missing dashboard activity")?;
    for action in ["account.enable", "account.disable"] {
        ensure!(
            recent
                .iter()
                .any(|e| e["action"] == action && e["module"] == "accounts"),
            "missing account action in platform dashboard"
        );
    }
    Ok(())
}

pub(crate) async fn revocation(f: &BusinessFixture, replay: &Replay) -> Result<()> {
    let role = business::PLATFORM_ADMIN;
    let permission = "keylo-console-platform-accounts-read";
    ensure!(
        db::revoke_permission_from_role(&f.org.admin, role, permission).await?,
        "read permission missing"
    );
    http::expect(
        &f.platform
            .get(&f.org.router, &receipt(&replay.operation))
            .await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &update(
            f,
            &f.platform,
            &replay.user,
            "disabled",
            &replay.version,
            &replay.operation,
        )
        .await?,
        403,
        Some("permission_denied"),
    )?;
    db::assign_permission_to_role(&f.org.admin, role, permission).await?;
    ensure!(
        db::revoke_permission_from_role(
            &f.org.admin,
            role,
            "keylo-console-platform-accounts-write"
        )
        .await?,
        "write permission missing"
    );
    http::expect(
        &f.platform
            .get(&f.org.router, &receipt(&replay.operation))
            .await?,
        403,
        Some("permission_denied"),
    )?;
    db::assign_permission_to_role(&f.org.admin, role, "keylo-console-platform-accounts-write")
        .await?;
    http::expect(
        &f.platform
            .get(&f.org.router, &receipt(&replay.operation))
            .await?,
        200,
        None,
    )?;
    Ok(())
}
