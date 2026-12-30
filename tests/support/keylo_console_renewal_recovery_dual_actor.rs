//! Exercise a platform administrator who also belongs to a customer organization.

use super::{
    business::{BusinessFixture, PLATFORM_ADMIN},
    business_mfa, fixture, http,
    seed::Source,
};
use anyhow::{ensure, Context, Result};
use keylo::{
    db,
    models::{encrypt_totp_seed, generate_totp_seed},
};
use serde_json::{json, Value};

pub(crate) async fn sign_in(f: &BusinessFixture) -> Result<(http::Browser, String, String)> {
    let username = format!("dual-{}", uuid::Uuid::new_v4().simple());
    let password = format!("Aa1!{}", uuid::Uuid::new_v4().simple());
    let user = db::create_user_with_email_verified_as_class(
        &f.org.admin,
        &username,
        &format!("{username}@example.test"),
        Some(&password),
        false,
        "internal_employee",
    )
    .await?;
    let principal = fixture::principal(&f.org.admin, &user.id).await?;
    db::assign_role_to_user(&f.org.admin, &user.id, PLATFORM_ADMIN).await?;
    db::upsert_organization_membership(
        &f.org.admin,
        &f.org.organization,
        &principal,
        "active",
        None,
        None,
    )
    .await?;
    db::assign_organization_role(
        &f.org.admin,
        &f.org.organization,
        &principal,
        fixture::ADMIN_ROLE,
        None,
    )
    .await?;
    let seed = generate_totp_seed();
    let encrypted = encrypt_totp_seed(&seed, &fixture::MFA_KEY)
        .map_err(|_| anyhow::anyhow!("encrypt test TOTP"))?;
    db::save_pending_totp_credential(&f.org.admin, &user.id, &encrypted).await?;
    ensure!(
        db::enable_totp_credential(&f.org.admin, &user.id, 0).await?,
        "enable test TOTP"
    );
    let browser = http::bootstrap(&f.org.router).await?;
    let login = browser
        .post(
            &f.org.router,
            "/api/v1/session",
            &json!({"username":username,"password":password}),
        )
        .await?;
    http::expect(&login, 202, None)?;
    let verification = login.body["verification_id"]
        .as_str()
        .context("missing login verification")?;
    let code = business_mfa::next_code(&f.org.admin, &user.id, &seed).await?;
    let verified = browser
        .post(
            &f.org.router,
            "/api/v1/session/verification",
            &json!({"verification_id":verification,"code":code}),
        )
        .await?;
    http::expect(&verified, 200, None)?;
    ensure!(
        verified.body["active_organization_id"] == f.org.organization,
        "expected active customer membership"
    );
    Ok((http::Browser::from_reply(&verified)?, user.id, seed))
}

/// Verify the committed task, original metadata and both audit identities.
pub(crate) async fn verify(
    f: &BusinessFixture,
    source: &Source,
    user: &str,
    operation: &str,
) -> Result<()> {
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let (task, input, original, created_by): (String, Value, Value, Option<String>) =
        sqlx::query_as(
            "SELECT recovery.id, recovery.input, original.input, recovery.created_by
         FROM scheduler_tasks recovery JOIN scheduler_tasks original ON original.id = $1
         WHERE recovery.task_type = 'private-ca-certificate-renewal-recovery'
           AND recovery.input ->> 'original_task_id' = original.id",
        )
        .bind(&source.task)
        .fetch_one(&mut *tx)
        .await?;
    ensure!(
        created_by.as_deref() == Some(user),
        "task lost human creator"
    );
    ensure!(
        input == json!({"original_task_id":source.task,"renewal":original}),
        "recovery metadata differs from original"
    );
    let actor: String = sqlx::query_scalar(
        "SELECT actor_id FROM console_platform_audit_events
         WHERE operation_id = $1 AND action = 'certificate.renewal_recover'
           AND target_type = 'certificate' AND target_id = $2",
    )
    .bind(operation)
    .bind(&source.certificate)
    .fetch_one(&mut *tx)
    .await?;
    ensure!(actor == user, "product audit lost human actor");
    let audit: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE event_type = 'scheduler.task.enqueued'
           AND detail LIKE 'task_id=' || $1 || ';%' AND actor IS NULL AND tenant_id IS NULL",
    )
    .bind(task)
    .fetch_one(&mut *tx)
    .await?;
    ensure!(audit == 1, "scheduler audit must use platform scope");
    tx.commit().await?;
    Ok(())
}
