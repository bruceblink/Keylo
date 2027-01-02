//! Synthetic SaaS setup and transaction-bound operator creation.
use super::*;

pub(super) async fn reject_late_operator(admin: &PgPool) -> Result<()> {
    // A later settings write must not turn a standalone installation into SaaS.
    let mut probe = admin.begin().await?;
    keylo::db::set_global_scope(&mut probe).await?;
    let late = sqlx::query(
        "INSERT INTO system_settings (key,value) VALUES ('console.installation.saas_operator','true'::jsonb)",
    )
    .execute(&mut *probe)
    .await;
    probe.rollback().await?;
    ensure!(
        matches!(late, Err(sqlx::Error::Database(ref e)) if e.message() == "operator initialization requires a platform-only installation"),
        "late operator initialization was not rejected by installation guard"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn saas_installation_creates_operator_without_customers() -> Result<()> {
    let credential = models::generate_totp_seed();
    let password = format!("Aa1!{}", uuid::Uuid::new_v4().simple());
    let seed = models::generate_totp_seed();
    let mut config = config::configuration(&credential, ORIGIN)?;
    config.mode = keylo::config::KeyloMode::SaasPlatform;
    config.oidc_public_issuer = Some("https://keylo.example.test".into());
    config.mfa_secret_key = Some("01234567890123456789012345678901".into());
    config.mfa_require_for_admins = true;
    database::with_database(move |admin, runtime| async move {
        let router = app(config, &runtime)?;
        let browser = Browser::from_bootstrap(&bootstrap(&router).await?)?;
        let totp = totp(&seed)?;
        let now = chrono::Utc::now().timestamp() as u64;
        let mut body = request(&credential, &password, &seed, &totp.generate(now));
        body["deployment_mode"] = json!("saas-platform");
        let mut legacy = body.clone();
        legacy["organization_name"] = json!("Legacy customer");
        let rejected = browser
            .post(&router, "/api/v1/installation", legacy)
            .await?;
        ensure!(rejected.status.as_u16() == 409);
        ensure!(rejected
            .body
            .to_string()
            .contains("client_upgrade_required"));
        let reply = browser.post(&router, "/api/v1/installation", body).await?;
        ensure!(
            reply.status.as_u16() == 201,
            "zero-customer installation returned {}",
            reply.status
        );
        ensure!(reply.body["organization_id"].is_null());
        let user = reply.body["administrator_id"]
            .as_str()
            .context("missing administrator")?;
        let mut tx = admin.begin().await?;
        keylo::db::set_global_scope(&mut tx).await?;
        let root: String = sqlx::query_scalar("SELECT name FROM platform_operator_root")
            .fetch_one(&mut *tx)
            .await?;
        ensure!(root == "Test site");
        let counts: (i64, i64, i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM tenants WHERE id <> 'tenant-default'),
                    (SELECT count(*) FROM tenant_memberships),
                    (SELECT count(*) FROM organization_memberships),
                    (SELECT count(*) FROM platform_account_markers WHERE user_id=$1)",
        )
        .bind(user)
        .fetch_one(&mut *tx)
        .await?;
        ensure!(counts == (0, 0, 0, 1));
        tx.rollback().await?;
        check_login(&router, &browser, &totp, now, &password).await
    })
    .await
}
