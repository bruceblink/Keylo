//! Verify a logical backup restored into a separate PostgreSQL cluster.
//!
//! The acceptance script runs this test in three phases. Only the generated
//! identifiers are saved between phases. Database credentials stay in the
//! process environment and are never included in the manifest.

use anyhow::{ensure, Context, Result};
use keylo::db;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use url::Url;
use uuid::Uuid;

#[path = "support/t7_restored_application.rs"]
mod application;
#[cfg(unix)]
#[path = "support/private_ca_crl_publication_ca.rs"]
mod crl_ca;
#[cfg(unix)]
#[path = "support/private_ca_crl_publication_leaf.rs"]
mod crl_leaf;
#[cfg(unix)]
#[path = "support/private_ca_crl_publication_signer.rs"]
mod crl_signer;
#[cfg(unix)]
#[path = "support/private_ca_cross_cluster.rs"]
mod private_ca_cross_cluster;
#[cfg(unix)]
use crl_ca::CaFixture;

#[derive(Serialize, Deserialize)]
struct Manifest {
    #[serde(default)]
    initial_admin_mfa: Option<Enrollment>,
    user_id: String,
    username: String,
    principals: [String; 2],
    role_id: String,
    tenants: [String; 2],
    organizations: [String; 2],
    events: [String; 2],
}

#[derive(Serialize, Deserialize)]
struct Enrollment {
    user_id: String,
    username: String,
    encrypted_seed_sha256: String,
}

#[cfg(unix)]
#[path = "support/t7_restored_initial_admin.rs"]
mod mfa_restore;

fn manifest_path() -> Result<std::path::PathBuf> {
    Ok(std::env::var_os("T7_BACKUP_MANIFEST")
        .context("T7_BACKUP_MANIFEST is required")?
        .into())
}

fn isolated_database_url(stage: &str) -> Result<String> {
    let url = std::env::var("TEST_DATABASE_URL").context("TEST_DATABASE_URL is required")?;
    let parsed = Url::parse(&url).context("invalid test database URL")?;
    let port_variable = match stage {
        "seed" | "after_snapshot" => "T7_BACKUP_SOURCE_PORT",
        "verify" | "verify_pitr" => "T7_BACKUP_TARGET_PORT",
        _ => anyhow::bail!("unknown backup acceptance phase"),
    };
    let port: u16 = std::env::var(port_variable)
        .context("isolated database port required")?
        .parse()
        .context("invalid isolated database port")?;
    ensure!(
        matches!(parsed.scheme(), "postgres" | "postgresql")
            && parsed.host_str() == Some("127.0.0.1")
            && parsed.port() == Some(port)
            && parsed.path() == "/keylo_test"
            && parsed.username() == "postgres"
            && parsed.query().is_none()
            && parsed.fragment().is_none(),
        "expected isolated PostgreSQL test database"
    );
    Ok(url)
}

fn test_password() -> Result<String> {
    std::env::var("T7_BACKUP_TEST_PASSWORD").context("test password required")
}

async fn global(pool: &PgPool) -> Result<Transaction<'_, Postgres>> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    Ok(tx)
}

async fn seed(pool: &PgPool, initial_admin_mfa: Option<Enrollment>) -> Result<()> {
    let suffix = Uuid::new_v4().simple().to_string();
    let username = format!("restore-user-{suffix}");
    let password = test_password()?;
    let user = db::create_user_with_email_verified_as_class(
        pool,
        &username,
        &format!("restore-{suffix}@example.test"),
        Some(&password),
        false,
        keylo::models::USER_CLASS_INTERNAL_EMPLOYEE,
    )
    .await?;
    let principal = db::get_principal_by_ref(pool, "user", &user.id)
        .await?
        .context("seeded user principal missing")?;
    let second_user = db::create_user(
        pool,
        &format!("restore-second-{suffix}"),
        &format!("restore-second-{suffix}@example.test"),
        None,
    )
    .await?;
    let second_principal = db::get_principal_by_ref(pool, "user", &second_user.id)
        .await?
        .context("second seeded user principal missing")?;
    let role = db::create_role(pool, &format!("restore-role-{suffix}"), None).await?;
    db::assign_role_to_user(pool, &user.id, &role.id).await?;
    let manifest = Manifest {
        initial_admin_mfa,
        user_id: user.id,
        username,
        principals: [principal.id, second_principal.id],
        role_id: role.id,
        tenants: [format!("restore-a-{suffix}"), format!("restore-b-{suffix}")],
        organizations: [
            format!("restore-org-a-{suffix}"),
            format!("restore-org-b-{suffix}"),
        ],
        events: [
            format!("restore.tenant.a.{suffix}"),
            format!("restore.tenant.b.{suffix}"),
        ],
    };
    for i in 0..2 {
        sqlx::query("INSERT INTO tenants (id, slug, name, status) VALUES ($1, $1, $1, 'active')")
            .bind(&manifest.tenants[i])
            .execute(pool)
            .await?;
        sqlx::query("INSERT INTO organizations (id, slug, name, kind, status, tenant_id) VALUES ($1, $1, $1, 'customer', 'active', $2)")
            .bind(&manifest.organizations[i])
            .bind(&manifest.tenants[i])
            .execute(pool)
            .await?;
        db::upsert_organization_membership(
            pool,
            &manifest.organizations[i],
            &manifest.principals[i],
            "active",
            None,
            (i == 0).then_some("owner"),
        )
        .await?;
        let mut tx = pool.begin().await?;
        db::set_tenant_context_for_organization(
            &mut tx,
            &manifest.principals[i],
            &manifest.organizations[i],
        )
        .await?;
        sqlx::query("INSERT INTO audit_logs (id, event_type, actor, detail, tenant_id) VALUES ($1, $2, $3, 'synthetic restore evidence', $4)")
            .bind(Uuid::new_v4().to_string())
            .bind(&manifest.events[i])
        .bind(&manifest.principals[i])
            .bind(&manifest.tenants[i])
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    db::create_audit_log_in_global_scope(pool, "restore.before_snapshot", None, None).await?;
    std::fs::write(manifest_path()?, serde_json::to_vec(&manifest)?)?;
    Ok(())
}

async fn check_scope(pool: &PgPool, manifest: &Manifest, role: &str) -> Result<()> {
    // The role is generated locally and restricted to ASCII hex plus prefix.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE \"{role}\" NOLOGIN NOSUPERUSER NOBYPASSRLS NOINHERIT"
    )))
    .execute(pool)
    .await?;
    db::grant_runtime_database_permissions(pool, role).await?;
    for index in [None, Some(0), Some(1)] {
        let mut tx = pool.begin().await?;
        if let Some(i) = index {
            db::set_tenant_context_for_organization(
                &mut tx,
                &manifest.principals[i],
                &manifest.organizations[i],
            )
            .await?;
        }
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SET LOCAL ROLE \"{role}\"")))
            .execute(&mut *tx)
            .await?;
        for (i, event) in manifest.events.iter().enumerate() {
            let count: i64 =
                sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE event_type = $1")
                    .bind(event)
                    .fetch_one(&mut *tx)
                    .await?;
            ensure!(
                count == i64::from(index == Some(i)),
                "restored tenant audit scope mismatch"
            );
        }
        if let Some(i) = index {
            sqlx::query("INSERT INTO audit_logs (id, event_type, actor, detail, tenant_id) VALUES ($1, 'restore.scoped_write', $2, 'synthetic restore write', $3)")
                .bind(Uuid::new_v4().to_string())
                .bind(&manifest.principals[i])
                .bind(&manifest.tenants[i])
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
        } else {
            tx.rollback().await?;
        }
    }
    let mut denied = pool.begin().await?;
    db::set_tenant_context_for_organization(
        &mut denied,
        &manifest.principals[0],
        &manifest.organizations[0],
    )
    .await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SET LOCAL ROLE \"{role}\"")))
        .execute(&mut *denied)
        .await?;
    let cross_tenant = sqlx::query("INSERT INTO audit_logs (id, event_type, tenant_id) VALUES ($1, 'restore.cross_tenant', $2)")
        .bind(Uuid::new_v4().to_string()).bind(&manifest.tenants[1]).execute(&mut *denied).await;
    ensure!(
        cross_tenant.is_err(),
        "restored RLS accepted a cross-tenant write"
    );
    denied.rollback().await?;
    Ok(())
}

async fn verify(pool: &PgPool) -> Result<()> {
    let manifest: Manifest = serde_json::from_slice(&std::fs::read(manifest_path()?)?)?;
    ensure!(
        db::migration_status(pool).await?.current,
        "restored migration ledger differs"
    );
    db::run_migrations(pool)
        .await
        .context("restored migrations must be idempotent")?;
    ensure!(
        db::user_has_role(
            pool,
            &manifest.user_id,
            &role_name(pool, &manifest.role_id).await?
        )
        .await?,
        "restored role assignment missing"
    );
    let mut tx = global(pool).await?;
    let before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE event_type = 'restore.before_snapshot'",
    )
    .fetch_one(&mut *tx)
    .await?;
    let after: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE event_type = 'restore.after_snapshot'",
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    ensure!(
        before == 1 && after == 0,
        "restore does not match the snapshot boundary"
    );
    let role = format!("t7_restore_runtime_{}", Uuid::new_v4().simple());
    check_scope(pool, &manifest, &role).await?;
    db::create_audit_log_in_global_scope(pool, "restore.target_write", None, None).await?;
    let mut tx = global(pool).await?;
    let written: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE event_type = 'restore.target_write'",
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    ensure!(
        written == 1,
        "restored database did not retain the new write"
    );
    application::verify(pool, &manifest).await?;
    Ok(())
}

async fn after_snapshot(pool: &PgPool) -> Result<()> {
    let manifest: Manifest = serde_json::from_slice(&std::fs::read(manifest_path()?)?)?;
    db::create_user(
        pool,
        &format!("after-{}", manifest.username),
        &format!("after-{}@example.test", manifest.username),
        None,
    )
    .await?;
    db::create_audit_log_in_global_scope(pool, "restore.after_snapshot", None, None).await
}

async fn role_name(pool: &PgPool, id: &str) -> Result<String> {
    Ok(sqlx::query_scalar("SELECT name FROM roles WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await?)
}

#[tokio::test]
#[ignore = "run scripts/t7_cross_cluster_restore_acceptance.sh"]
async fn cross_cluster_restore() -> Result<()> {
    let stage = std::env::var("T7_BACKUP_STAGE").context("T7_BACKUP_STAGE is required")?;
    let pool = db::init_db_pool(&isolated_database_url(&stage)?).await?;
    let result = match stage.as_str() {
        "seed" => {
            db::run_migrations(&pool).await?;
            #[cfg(unix)]
            let enrollment = if std::env::var_os("T7_BACKUP_REQUIRE_MFA").is_some() {
                Some(mfa_restore::seed(&pool).await?)
            } else {
                None
            };
            #[cfg(not(unix))]
            let enrollment = None;
            seed(&pool, enrollment).await?;
            #[cfg(unix)]
            private_ca_cross_cluster::seed(&pool).await?;
            Ok(())
        }
        "after_snapshot" => {
            after_snapshot(&pool).await?;
            #[cfg(unix)]
            private_ca_cross_cluster::after_snapshot(&pool).await?;
            Ok(())
        }
        "verify" => verify(&pool).await,
        #[cfg(unix)]
        "verify_pitr" => application::verify_pitr(&pool).await,
        _ => anyhow::bail!("unknown backup acceptance phase"),
    };
    pool.close().await;
    result
}
