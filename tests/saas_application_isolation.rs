//! Combined SaaS application acceptance against a disposable PostgreSQL 17 database.
//!
//! This matrix exercises the application, tenant self-service, entitlement, and
//! quota boundaries together. Each request derives its Tenant from the verified
//! organization membership; no request supplies a tenant id as authority.

#[path = "support/application_registration.rs"]
mod support;

use anyhow::{Context, Result};
use chrono::{Duration, Utc};
use keylo::{
    db,
    models::{
        CreateApplicationRequest, CreateTenantEntitlementRequest, CreateTenantQuotaRequest,
        QuotaOperationRequest,
    },
};
use serde_json::{json, Value};
use sqlx::PgPool;
use support::{
    assert_generated_role_name, create_member, create_runtime_role, create_tenant_organization,
    drop_database, drop_runtime_role, fresh_database, login_platform_admin, login_user,
    test_server,
};
use uuid::Uuid;

fn future_expiry() -> String {
    (Utc::now() + Duration::hours(2)).to_rfc3339()
}

fn past_expiry() -> String {
    (Utc::now() - Duration::hours(2)).to_rfc3339()
}

async fn counts_with_tenant_scope(
    pool: &PgPool,
    role_name: &str,
    scope: &str,
    tenant_id: &str,
) -> Result<(i64, i64, i64)> {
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
    let applications = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM applications")
        .fetch_one(&mut *transaction)
        .await?;
    let entitlements = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM tenant_entitlements")
        .fetch_one(&mut *transaction)
        .await?;
    let quotas = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM tenant_quotas")
        .fetch_one(&mut *transaction)
        .await?;
    transaction.rollback().await?;
    Ok((applications, entitlements, quotas))
}

async fn replay_feature_migrations(pool: &PgPool) -> Result<()> {
    for path in [
        "migrations/20261225080000_add_applications.sql",
        "migrations/20261225100000_add_tenant_entitlements.sql",
        "migrations/20261225110000_add_tenant_quotas.sql",
    ] {
        let migration =
            std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path))?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(migration))
            .execute(pool)
            .await
            .with_context(|| format!("migration body must be safe to replay: {path}"))?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the SaaS isolation Rust acceptance step"]
async fn saas_application_isolation_keeps_features_and_resource_limits_scoped() -> Result<()> {
    let (maintenance_url, database_name, database_url, pool) = fresh_database().await?;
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
        replay_feature_migrations(&pool).await?;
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

        let app_a = db::create_application_as_organization_manager(
            &pool,
            &organization_a,
            &principal_a.id,
            &CreateApplicationRequest {
                slug: "combined-a".to_owned(),
                name: "Combined Tenant A Application".to_owned(),
                description: Some("application-private-marker".to_owned()),
                kind: "api".to_owned(),
                contact_email: Some("combined-a@example.test".to_owned()),
                api_base_url: Some("https://combined-a.example.test/api".to_owned()),
            },
        )
        .await?;
        let app_b = db::create_application_as_organization_manager(
            &pool,
            &organization_b,
            &principal_b.id,
            &CreateApplicationRequest {
                slug: "combined-b".to_owned(),
                name: "Combined Tenant B Application".to_owned(),
                description: None,
                kind: "web".to_owned(),
                contact_email: None,
                api_base_url: None,
            },
        )
        .await?;
        assert_eq!(app_a.tenant_id, tenant_a);
        assert_eq!(app_b.tenant_id, tenant_b);

        let entitlement_a = db::create_tenant_entitlement(
            &pool,
            &CreateTenantEntitlementRequest {
                tenant_id: tenant_a.clone(),
                entitlement_key: "feature.combined".to_owned(),
                expires_at: None,
            },
            "platform:test",
        )
        .await?;
        let entitlement_b = db::create_tenant_entitlement(
            &pool,
            &CreateTenantEntitlementRequest {
                tenant_id: tenant_b.clone(),
                entitlement_key: "feature.combined".to_owned(),
                expires_at: None,
            },
            "platform:test",
        )
        .await?;
        assert_eq!(entitlement_a.tenant_id, tenant_a);
        assert_eq!(entitlement_b.tenant_id, tenant_b);
        let quota_a = db::create_tenant_quota(
            &pool,
            &CreateTenantQuotaRequest {
                tenant_id: tenant_a.clone(),
                quota_key: "worker.combined".to_owned(),
                limit_value: 1,
                expires_at: None,
            },
            "platform:test",
        )
        .await?;
        let quota_b = db::create_tenant_quota(
            &pool,
            &CreateTenantQuotaRequest {
                tenant_id: tenant_b.clone(),
                quota_key: "worker.combined".to_owned(),
                limit_value: 2,
                expires_at: None,
            },
            "platform:test",
        )
        .await?;
        assert_eq!(quota_a.tenant_id, tenant_a);
        assert_eq!(quota_b.tenant_id, tenant_b);

        create_runtime_role(&pool, &role_name).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "GRANT SELECT ON public.tenant_entitlements, public.tenant_quotas, public.tenants, public.organizations, public.organization_memberships TO \"{role_name}\""
        )))
        .execute(&pool)
        .await?;
        assert_eq!(
            support::application_count_with_scope(&pool, &role_name, "", None).await?,
            0,
            "application scope helper must deny an unscoped read"
        );
        assert_eq!(
            counts_with_tenant_scope(&pool, &role_name, "", "").await?,
            (0, 0, 0),
            "non-bypass runtime role must see no tenant rows without scope"
        );
        assert_eq!(
            counts_with_tenant_scope(&pool, &role_name, "tenant", &tenant_a).await?,
            (1, 1, 1),
            "Tenant A scope must expose only its application, entitlement, and quota"
        );
        assert_eq!(
            counts_with_tenant_scope(&pool, &role_name, "tenant", &tenant_b).await?,
            (1, 1, 1),
            "Tenant B scope must expose only its application, entitlement, and quota"
        );

        let server = test_server(&database_url).await?;
        let owner_a_token = login_user(&server, &owner_a.username, &organization_a).await?;
        let member_a_token = login_user(&server, &member_a.username, &organization_a).await?;
        let owner_b_token = login_user(&server, &owner_b.username, &organization_b).await?;
        let platform_token = login_platform_admin(&server).await?;
        let admin_entitlements = server
            .get("/v1/admin/entitlements")
            .add_header("Authorization", format!("Bearer {platform_token}"))
            .await;
        assert_eq!(admin_entitlements.status_code(), 200);
        let admin_quotas = server
            .get("/v1/admin/quotas")
            .add_header("Authorization", format!("Bearer {platform_token}"))
            .await;
        assert_eq!(admin_quotas.status_code(), 200);

        let self_a = server
            .get("/v1/tenant/self")
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .await;
        assert_eq!(self_a.status_code(), 200);
        assert_eq!(self_a.json::<Value>()["data"]["id"], tenant_a);
        let self_b = server
            .get("/v1/tenant/self")
            .add_header("Authorization", format!("Bearer {owner_b_token}"))
            .await;
        assert_eq!(self_b.status_code(), 200);
        assert_eq!(self_b.json::<Value>()["data"]["id"], tenant_b);
        let member_self = server
            .get("/v1/tenant/self")
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .await;
        assert_eq!(member_self.status_code(), 200);
        assert_eq!(member_self.json::<Value>()["data"]["id"], tenant_a);

        let member_self_update = server
            .patch("/v1/tenant/self")
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .json(&json!({"name": "member cannot update"}))
            .await;
        assert_eq!(member_self_update.status_code(), 403);
        let raw_tenant_self_update = server
            .patch("/v1/tenant/self")
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({"name": "Tenant A combined", "tenant_id": tenant_b}))
            .await;
        assert_eq!(raw_tenant_self_update.status_code(), 422);
        let owner_self_update = server
            .patch("/v1/tenant/self")
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({"name": "Tenant A combined"}))
            .await;
        assert_eq!(owner_self_update.status_code(), 200);

        let app_path = format!("/v1/organizations/{organization_a}/applications");
        let app_list = server
            .get(&app_path)
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .await;
        assert_eq!(app_list.status_code(), 200);
        let app_rows = app_list.json::<Value>();
        assert!(app_rows["data"]
            .as_array()
            .is_some_and(|rows| rows.iter().all(|row| row["tenant_id"] == tenant_a)));
        let app_get = server
            .get(&format!("{app_path}/{}", app_a.id))
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .await;
        assert_eq!(app_get.status_code(), 200);
        let member_app = server
            .get(&format!("{app_path}/{}", app_a.id))
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .await;
        assert_eq!(member_app.status_code(), 403);
        let cross_app = server
            .get(&format!("{app_path}/{}", app_a.id))
            .add_header("Authorization", format!("Bearer {owner_b_token}"))
            .await;
        assert_eq!(cross_app.status_code(), 403);
        let app_update = server
            .put(&format!("{app_path}/{}", app_a.id))
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({"status": "disabled"}))
            .await;
        assert_eq!(app_update.status_code(), 200);
        assert_eq!(app_update.json::<Value>()["data"]["status"], "disabled");
        let app_cross_update = server
            .put(&format!("/v1/organizations/{organization_b}/applications/{}", app_a.id))
            .add_header("Authorization", format!("Bearer {owner_b_token}"))
            .json(&json!({"status": "active"}))
            .await;
        assert_eq!(app_cross_update.status_code(), 404);

        let ent_list_a = server
            .get("/v1/tenant/entitlements")
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .await;
        assert_eq!(ent_list_a.status_code(), 200);
        assert!(ent_list_a.json::<Value>()["data"]
            .as_array()
            .is_some_and(|rows| rows.iter().all(|row| row["tenant_id"] == tenant_a)));
        let ent_list_b = server
            .get("/v1/tenant/entitlements")
            .add_header("Authorization", format!("Bearer {owner_b_token}"))
            .await;
        assert_eq!(ent_list_b.status_code(), 200);
        assert!(ent_list_b.json::<Value>()["data"]
            .as_array()
            .is_some_and(|rows| rows.iter().all(|row| row["tenant_id"] == tenant_b)));
        let ent_disabled = server
            .put(&format!("/v1/tenant/entitlements/{}", entitlement_a.id))
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({"status": "disabled"}))
            .await;
        assert_eq!(ent_disabled.status_code(), 200);
        assert_eq!(ent_disabled.json::<Value>()["data"]["status"], "disabled");
        let ent_disabled_seen = server
            .get("/v1/tenant/entitlements")
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .await;
        assert!(ent_disabled_seen.json::<Value>()["data"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| {
                row["id"] == entitlement_a.id && row["status"] == "disabled"
            })));
        let ent_cross_update = server
            .put(&format!("/v1/tenant/entitlements/{}", entitlement_a.id))
            .add_header("Authorization", format!("Bearer {owner_b_token}"))
            .json(&json!({"status": "disabled"}))
            .await;
        assert_eq!(ent_cross_update.status_code(), 404);
        let ent_expired = server
            .put(&format!("/v1/tenant/entitlements/{}", entitlement_a.id))
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({"status": "expired"}))
            .await;
        assert_eq!(ent_expired.status_code(), 200);
        assert_eq!(ent_expired.json::<Value>()["data"]["status"], "expired");
        let ent_expired_seen = server
            .get("/v1/tenant/entitlements")
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .await;
        assert!(ent_expired_seen.json::<Value>()["data"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| {
                row["id"] == entitlement_a.id && row["status"] == "expired"
            })));

        let quota_created = server
            .post("/v1/tenant/quotas")
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({"quota_key": "worker.http", "limit_value": 1}))
            .await;
        assert_eq!(quota_created.status_code(), 200);
        let quota_a_id = quota_created.json::<Value>()["data"]["id"]
            .as_str()
            .context("Tenant A quota id")?
            .to_owned();
        let quota_b_created = server
            .post("/v1/tenant/quotas")
            .add_header("Authorization", format!("Bearer {owner_b_token}"))
            .json(&json!({"quota_key": "worker.http", "limit_value": 2}))
            .await;
        assert_eq!(quota_b_created.status_code(), 200);
        assert_eq!(
            quota_b_created.json::<Value>()["data"]["tenant_id"],
            tenant_b
        );
        let quota_list_a = server
            .get("/v1/tenant/quotas")
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .await;
        assert_eq!(quota_list_a.status_code(), 200);
        assert!(quota_list_a.json::<Value>()["data"]
            .as_array()
            .is_some_and(|rows| rows.iter().all(|row| row["tenant_id"] == tenant_a)));
        let quota_list_b = server
            .get("/v1/tenant/quotas")
            .add_header("Authorization", format!("Bearer {owner_b_token}"))
            .await;
        assert!(quota_list_b.json::<Value>()["data"]
            .as_array()
            .is_some_and(|rows| rows.iter().all(|row| row["tenant_id"] == tenant_b)));
        let quota_consumed = server
            .post(&format!("/v1/tenant/quotas/{quota_a_id}/consume"))
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .json(&json!({"amount": 1}))
            .await;
        assert_eq!(quota_consumed.status_code(), 200);
        let quota_exceeded = server
            .post(&format!("/v1/tenant/quotas/{quota_a_id}/consume"))
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .json(&json!({"amount": 1}))
            .await;
        assert_eq!(quota_exceeded.status_code(), 409);
        let release_too_much = server
            .post(&format!("/v1/tenant/quotas/{quota_a_id}/release"))
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .json(&json!({"amount": 2}))
            .await;
        assert_eq!(release_too_much.status_code(), 409);
        let quota_released = server
            .post(&format!("/v1/tenant/quotas/{quota_a_id}/release"))
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .json(&json!({"amount": 1}))
            .await;
        assert_eq!(quota_released.status_code(), 200);
        let quota_disabled = server
            .put(&format!("/v1/tenant/quotas/{quota_a_id}"))
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({"status": "disabled"}))
            .await;
        assert_eq!(quota_disabled.status_code(), 200);
        let disabled_consume = server
            .post(&format!("/v1/tenant/quotas/{quota_a_id}/consume"))
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .json(&json!({"amount": 1}))
            .await;
        assert_eq!(disabled_consume.status_code(), 409);
        let quota_reopened = server
            .put(&format!("/v1/tenant/quotas/{quota_a_id}"))
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({"status": "active", "expires_at": future_expiry()}))
            .await;
        assert_eq!(quota_reopened.status_code(), 200);
        let quota_cross_update = server
            .put(&format!("/v1/tenant/quotas/{quota_a_id}"))
            .add_header("Authorization", format!("Bearer {owner_b_token}"))
            .json(&json!({"status": "active"}))
            .await;
        assert_eq!(quota_cross_update.status_code(), 404);
        let expired_quota = server
            .post("/v1/tenant/quotas")
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({
                "quota_key": "worker.expired",
                "limit_value": 1,
                "expires_at": past_expiry()
            }))
            .await;
        assert_eq!(expired_quota.status_code(), 200);
        assert_eq!(expired_quota.json::<Value>()["data"]["status"], "expired");
        let expired_id = expired_quota.json::<Value>()["data"]["id"]
            .as_str()
            .context("expired quota id")?
            .to_owned();
        let expired_consume = server
            .post(&format!("/v1/tenant/quotas/{expired_id}/consume"))
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .json(&json!({"amount": 1}))
            .await;
        assert_eq!(expired_consume.status_code(), 409);

        let concurrent_quota = db::create_tenant_quota(
            &pool,
            &CreateTenantQuotaRequest {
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
                &concurrent_quota.id,
                &request,
                &principal_member_a.id,
            ),
            db::consume_tenant_quota_for_organization(
                &second_pool,
                &organization_a,
                &principal_a.id,
                &concurrent_quota.id,
                &request,
                &principal_a.id,
            )
        );
        second_pool.close().await;
        let success_count = [first.as_ref(), second.as_ref()]
            .into_iter()
            .filter(|result| result.is_ok())
            .count();
        assert_eq!(success_count, 1, "only one concurrent consumer may allocate");
        let conflict = [first, second]
            .into_iter()
            .find_map(Result::err)
            .context("one concurrent allocation must fail")?;
        assert_eq!(conflict.to_string(), "quota_exceeded");

        let mut audit = pool.begin().await?;
        db::set_global_scope(&mut audit).await?;
        let details: Vec<String> = sqlx::query_scalar(
            "SELECT detail FROM audit_logs
             WHERE event_type LIKE 'application.%'
                OR event_type LIKE 'entitlement.%'
                OR event_type LIKE 'quota.%'
                OR event_type = 'tenant.self_service.updated'
             ORDER BY created_at, id",
        )
        .fetch_all(&mut *audit)
        .await?;
        audit.commit().await?;
        assert!(!details.is_empty());
        assert!(details
            .iter()
            .all(|detail| !detail.contains("application-private-marker")));
        assert!(details
            .iter()
            .all(|detail| !detail.contains("secret") && !detail.contains("token")));
        assert!(details.iter().all(|detail| !detail.contains("payload")));

        Ok::<(), anyhow::Error>(())
    }
    .await;

    pool.close().await;
    let role_cleanup = drop_runtime_role(&maintenance_url, &role_name).await;
    let database_cleanup = drop_database(&maintenance_url, &database_name).await;
    role_cleanup?;
    database_cleanup?;
    result
}
