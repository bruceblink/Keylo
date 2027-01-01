//! Tenant quota acceptance against a disposable PostgreSQL 17 database.
//!
//! Quotas are tenant-scoped resource limits. Their counters are updated with
//! one conditional PostgreSQL statement, so concurrent consumers cannot exceed
//! the configured limit.

#[path = "support/platform_admin_http.rs"]
mod platform_admin;
#[path = "support/application_registration.rs"]
mod support;

use anyhow::{Context, Result};
use chrono::{Duration, Utc};
use keylo::{db, models::QuotaOperationRequest};
use serde_json::{json, Value};
use sqlx::PgPool;
use support::{
    assert_generated_role_name, create_member, create_runtime_role, create_tenant_organization,
    login_platform_admin, login_user, test_server,
};
use uuid::Uuid;

fn future_expiry() -> String {
    (Utc::now() + Duration::hours(2)).to_rfc3339()
}

fn past_expiry() -> String {
    (Utc::now() - Duration::hours(2)).to_rfc3339()
}

async fn quota_count_with_scope(
    pool: &PgPool,
    role_name: &str,
    scope: &str,
    tenant_id: &str,
) -> Result<i64> {
    let mut transaction = pool.begin().await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET LOCAL ROLE \"{role_name}\""
    )))
    .execute(&mut *transaction)
    .await?;
    sqlx::query("SELECT set_config('keylo.scope', $1, true)")
        .bind(scope)
        .execute(&mut *transaction)
        .await?;
    sqlx::query("SELECT set_config('keylo.tenant_id', $1, true)")
        .bind(tenant_id)
        .execute(&mut *transaction)
        .await?;
    let count = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM tenant_quotas")
        .fetch_one(&mut *transaction)
        .await?;
    transaction.rollback().await?;
    Ok(count)
}

async fn set_quota_status(pool: &PgPool, quota_id: &str, status: &str) -> Result<()> {
    let mut transaction = pool.begin().await?;
    db::set_global_scope(&mut transaction).await?;
    sqlx::query("UPDATE tenant_quotas SET status = $2 WHERE id = $1")
        .bind(quota_id)
        .bind(status)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the quota Rust acceptance step"]
async fn quotas_enforce_atomic_lifecycle_tenant_boundaries_and_rls() -> Result<()> {
    let _application_counter = support::application_count_with_scope;
    let (maintenance_url, database_name, database_url, pool) = support::fresh_database().await?;
    let role_name = format!(
        "application_registration_runtime_{}",
        Uuid::new_v4().simple()
    );
    assert_generated_role_name(&role_name);

    let result = async {
        db::run_migrations(&pool).await?;
        db::run_migrations(&pool)
            .await
            .context("all migrations must be replayable")?;
        let migration = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/migrations/20261225110000_add_tenant_quotas.sql"
        ))?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(migration))
            .execute(&pool)
            .await
            .context("quota migration body must be safe to replay")?;
        assert!(db::migration_status(&pool).await?.current);

        let suffix = Uuid::new_v4().simple().to_string();
        let (tenant_a, organization_a) = create_tenant_organization(&pool, &suffix, "a").await?;
        let (tenant_b, organization_b) = create_tenant_organization(&pool, &suffix, "b").await?;
        let (owner_a, principal_a) =
            create_member(&pool, &organization_a, &suffix, "owner-a", "owner").await?;
        let (member_a, principal_member_a) =
            create_member(&pool, &organization_a, &suffix, "member-a", "member").await?;
        let (owner_b, principal_b) =
            create_member(&pool, &organization_b, &suffix, "owner-b", "owner").await?;

        let quota_a = db::create_tenant_quota(
            &pool,
            &keylo::models::CreateTenantQuotaRequest {
                tenant_id: tenant_a.clone(),
                quota_key: "worker.jobs".to_owned(),
                limit_value: 2,
                expires_at: None,
            },
            "platform:test",
        )
        .await?;
        let quota_a_expired = db::create_tenant_quota(
            &pool,
            &keylo::models::CreateTenantQuotaRequest {
                tenant_id: tenant_a.clone(),
                quota_key: "worker.expired".to_owned(),
                limit_value: 3,
                expires_at: Some(past_expiry()),
            },
            "platform:test",
        )
        .await?;
        let quota_b = db::create_tenant_quota(
            &pool,
            &keylo::models::CreateTenantQuotaRequest {
                tenant_id: tenant_b.clone(),
                quota_key: "worker.jobs".to_owned(),
                limit_value: 2,
                expires_at: None,
            },
            "platform:test",
        )
        .await?;
        assert_eq!(quota_a.status, "active");
        assert_eq!(quota_a_expired.status, "expired");
        assert_eq!(quota_b.tenant_id, tenant_b);

        let duplicate = db::create_tenant_quota(
            &pool,
            &keylo::models::CreateTenantQuotaRequest {
                tenant_id: tenant_a.clone(),
                quota_key: "worker.jobs".to_owned(),
                limit_value: 4,
                expires_at: None,
            },
            "platform:test",
        )
        .await
        .expect_err("duplicate quota key in one Tenant must fail");
        assert!(duplicate.to_string().contains("duplicate key"));

        let cross_tenant =
            db::list_tenant_quotas_for_organization(&pool, &organization_a, &principal_b.id)
                .await
                .expect_err("Tenant B principal must not read Tenant A quotas");
        assert_eq!(cross_tenant.to_string(), "tenant_context_membership_required");

        create_runtime_role(&pool, &role_name).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "GRANT SELECT ON public.tenant_quotas, public.tenants, public.organizations, public.organization_memberships TO \"{role_name}\""
        )))
        .execute(&pool)
        .await?;
        assert_eq!(quota_count_with_scope(&pool, &role_name, "", "").await?, 0);
        assert_eq!(
            quota_count_with_scope(&pool, &role_name, "tenant", &tenant_a).await?,
            2,
            "Tenant A scope must expose only Tenant A quotas"
        );
        assert_eq!(
            quota_count_with_scope(&pool, &role_name, "tenant", &tenant_b).await?,
            1,
            "Tenant B scope must expose only Tenant B quotas"
        );

        let machine_server = test_server(&database_url).await?;
        let machine_token = login_platform_admin(&machine_server).await?;
        assert_eq!(machine_server.get("/v1/admin/quotas")
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .await.status_code(), 200);
        drop(machine_server);
        let admin = platform_admin::setup(&database_url).await?;
        let server = &admin.server;
        let owner_a_token = login_user(server, &owner_a.username, &organization_a).await?;
        let member_a_token = login_user(server, &member_a.username, &organization_a).await?;
        let owner_b_token = login_user(server, &owner_b.username, &organization_b).await?;
        let platform_token = &admin.token;
        admin.prepare_write("/v1/admin/quotas").await?;

        assert_eq!(server.get("/v1/admin/quotas").await.status_code(), 401);
        let user_admin = server
            .get("/v1/admin/quotas")
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .await;
        assert_eq!(user_admin.status_code(), 403);

        let listed = server
            .get("/v1/admin/quotas")
            .add_header("Authorization", format!("Bearer {platform_token}"))
            .await;
        assert_eq!(listed.status_code(), 200);
        let listed_body: Value = listed.json();
        assert!(listed_body["data"]
            .as_array()
            .is_some_and(|rows| rows.len() >= 3));
        let listed_text = listed_body.to_string();
        assert!(!listed_text.contains("secret"));
        assert!(!listed_text.contains("token"));
        assert!(!listed_text.contains("payload"));

        let admin_created = server
            .post("/v1/admin/quotas")
            .add_header("Authorization", format!("Bearer {platform_token}"))
            .json(&json!({
                "tenant_id": tenant_b,
                "quota_key": "worker.http",
                "limit_value": 5,
                "expires_at": future_expiry()
            }))
            .await;
        assert_eq!(admin_created.status_code(), 200);
        let admin_created_body: Value = admin_created.json();
        let admin_quota_id = admin_created_body["data"]["id"]
            .as_str()
            .context("admin quota id")?
            .to_owned();
        let duplicate_http = server
            .post("/v1/admin/quotas")
            .add_header("Authorization", format!("Bearer {platform_token}"))
            .json(&json!({
                "tenant_id": tenant_b,
                "quota_key": "worker.http",
                "limit_value": 5
            }))
            .await;
        assert_eq!(duplicate_http.status_code(), 409);
        assert_eq!(
            server
                .get("/v1/admin/quotas/missing-quota")
                .add_header("Authorization", format!("Bearer {platform_token}"))
                .await
                .status_code(),
            404
        );

        let member_list = server
            .get("/v1/tenant/quotas")
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .await;
        assert_eq!(member_list.status_code(), 200);
        let member_body: Value = member_list.json();
        let member_rows = member_body["data"].as_array().context("tenant quota list")?;
        assert!(member_rows.iter().all(|row| row["tenant_id"] == tenant_a));
        assert!(member_rows.iter().any(|row| row["id"] == quota_a.id));

        let owner_b_list = server
            .get("/v1/tenant/quotas")
            .add_header("Authorization", format!("Bearer {owner_b_token}"))
            .await;
        assert_eq!(owner_b_list.status_code(), 200);
        let owner_b_rows = owner_b_list.json::<Value>();
        assert!(owner_b_rows["data"]
            .as_array()
            .is_some_and(|rows| rows.iter().all(|row| row["tenant_id"] == tenant_b)));

        let raw_tenant_in_tenant_create = server
            .post("/v1/tenant/quotas")
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({
                "tenant_id": tenant_b,
                "quota_key": "worker.raw-tenant",
                "limit_value": 1
            }))
            .await;
        assert_eq!(raw_tenant_in_tenant_create.status_code(), 422);

        let manager_created = server
            .post("/v1/tenant/quotas")
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({
                "quota_key": "worker.http-manager",
                "limit_value": 4
            }))
            .await;
        assert_eq!(manager_created.status_code(), 200);
        let manager_quota_id = manager_created.json::<Value>()["data"]["id"]
            .as_str()
            .context("manager quota id")?
            .to_owned();

        let member_update = server
            .put(&format!("/v1/tenant/quotas/{}", quota_a.id))
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .json(&json!({"limit_value": 3}))
            .await;
        assert_eq!(member_update.status_code(), 403);
        let owner_cross_update = server
            .put(&format!("/v1/tenant/quotas/{}", quota_a.id))
            .add_header("Authorization", format!("Bearer {owner_b_token}"))
            .json(&json!({"limit_value": 3}))
            .await;
        assert_eq!(owner_cross_update.status_code(), 404);
        let owner_update = server
            .put(&format!("/v1/tenant/quotas/{manager_quota_id}"))
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({"limit_value": 6}))
            .await;
        assert_eq!(owner_update.status_code(), 200);
        assert_eq!(owner_update.json::<Value>()["data"]["limit_value"], 6);

        let consumed = server
            .post(&format!("/v1/tenant/quotas/{}/consume", quota_a.id))
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .json(&json!({"amount": 1}))
            .await;
        assert_eq!(consumed.status_code(), 200);
        assert_eq!(consumed.json::<Value>()["data"]["used_value"], 1);
        let over_limit = server
            .post(&format!("/v1/tenant/quotas/{}/consume", quota_a.id))
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .json(&json!({"amount": 2}))
            .await;
        assert_eq!(over_limit.status_code(), 409);
        let released = server
            .post(&format!("/v1/tenant/quotas/{}/release", quota_a.id))
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .json(&json!({"amount": 1}))
            .await;
        assert_eq!(released.status_code(), 200);
        assert_eq!(released.json::<Value>()["data"]["used_value"], 0);

        let expired = server
            .post(&format!("/v1/tenant/quotas/{}/consume", quota_a_expired.id))
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .json(&json!({"amount": 1}))
            .await;
        assert_eq!(expired.status_code(), 409);
        set_quota_status(&pool, &quota_a.id, "disabled").await?;
        let disabled = server
            .post(&format!("/v1/tenant/quotas/{}/consume", quota_a.id))
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .json(&json!({"amount": 1}))
            .await;
        assert_eq!(disabled.status_code(), 409);
        let reopened = server
            .put(&format!("/v1/tenant/quotas/{}", quota_a.id))
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({"status": "active", "expires_at": future_expiry()}))
            .await;
        assert_eq!(reopened.status_code(), 200);
        assert_eq!(reopened.json::<Value>()["data"]["status"], "active");

        let concurrency_quota = db::create_tenant_quota(
            &pool,
            &keylo::models::CreateTenantQuotaRequest {
                tenant_id: tenant_a.clone(),
                quota_key: "worker.concurrent".to_owned(),
                limit_value: 1,
                expires_at: None,
            },
            "platform:test",
        )
        .await?;
        let second_pool = db::init_db_pool(&database_url).await?;
        let request = QuotaOperationRequest { amount: 1 };
        let (first, second) = tokio::join!(
            db::consume_tenant_quota_for_organization(
                &pool,
                &organization_a,
                &principal_member_a.id,
                &concurrency_quota.id,
                &request,
                &principal_member_a.id,
            ),
            db::consume_tenant_quota_for_organization(
                &second_pool,
                &organization_a,
                &principal_a.id,
                &concurrency_quota.id,
                &request,
                &principal_a.id,
            )
        );
        second_pool.close().await;
        let successes = [first.as_ref(), second.as_ref()]
            .into_iter()
            .filter(|result| result.is_ok())
            .count();
        assert_eq!(successes, 1, "only one concurrent consumer may allocate");
        let conflict = [first, second]
            .into_iter()
            .find_map(Result::err)
            .context("one concurrent allocation must conflict")?;
        assert_eq!(conflict.to_string(), "quota_exceeded");

        let mut audit = pool.begin().await?;
        db::set_global_scope(&mut audit).await?;
        let details: Vec<String> = sqlx::query_scalar(
            "SELECT detail FROM audit_logs
             WHERE event_type LIKE 'quota.%'
             ORDER BY created_at, id",
        )
        .fetch_all(&mut *audit)
        .await?;
        audit.commit().await?;
        assert!(details.iter().any(|detail| detail.contains(&quota_a.id)));
        assert!(details
            .iter()
            .all(|detail| !detail.contains("secret") && !detail.contains("token")));
        assert!(!admin_quota_id.is_empty());
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    let role_cleanup = support::drop_runtime_role(&maintenance_url, &role_name).await;
    let database_cleanup = support::drop_database(&maintenance_url, &database_name).await;
    role_cleanup?;
    database_cleanup?;
    result
}
