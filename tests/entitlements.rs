//! Tenant entitlement acceptance against a disposable PostgreSQL 17 database.
//!
//! Entitlements are tenant-scoped capability records. They do not store quota,
//! billing, credentials, tokens, or arbitrary metadata.

#[path = "support/platform_admin_http.rs"]
mod platform_admin;
#[path = "support/application_registration.rs"]
mod support;

use anyhow::{Context, Result};
use chrono::{Duration, Utc};
use keylo::{
    db,
    models::{CreateTenantEntitlementRequest, UpdateTenantEntitlementRequest},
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

async fn entitlement_count_with_scope(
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
    let count = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM tenant_entitlements")
        .fetch_one(&mut *transaction)
        .await?;
    transaction.rollback().await?;
    Ok(count)
}

async fn set_tenant_status(pool: &PgPool, tenant_id: &str, status: &str) -> Result<()> {
    let mut transaction = pool.begin().await?;
    db::set_global_scope(&mut transaction).await?;
    sqlx::query("UPDATE tenants SET status = $2 WHERE id = $1")
        .bind(tenant_id)
        .bind(status)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the entitlement Rust acceptance step"]
async fn entitlements_enforce_lifecycle_tenant_boundaries_and_rls() -> Result<()> {
    let _application_counter = support::application_count_with_scope;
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
        let migration = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/migrations/20261225100000_add_tenant_entitlements.sql"
        ))?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(migration))
            .execute(&pool)
            .await
            .context("entitlement migration body must be safe to replay")?;
        assert!(db::migration_status(&pool).await?.current);

        let suffix = Uuid::new_v4().simple().to_string();
        let (tenant_a, organization_a) = create_tenant_organization(&pool, &suffix, "a").await?;
        let (tenant_b, organization_b) = create_tenant_organization(&pool, &suffix, "b").await?;
        let (tenant_disabled, _) = create_tenant_organization(&pool, &suffix, "disabled").await?;
        set_tenant_status(&pool, &tenant_disabled, "disabled").await?;
        let (owner_a, _principal_a) =
            create_member(&pool, &organization_a, &suffix, "owner-a", "owner").await?;
        let (member_a, _principal_member_a) =
            create_member(&pool, &organization_a, &suffix, "member-a", "member").await?;
        let (owner_b, principal_b) =
            create_member(&pool, &organization_b, &suffix, "owner-b", "owner").await?;

        let entitlement_a = db::create_tenant_entitlement(
            &pool,
            &CreateTenantEntitlementRequest {
                tenant_id: tenant_a.clone(),
                entitlement_key: "feature.audit".to_owned(),
                expires_at: None,
            },
            "platform:test",
        )
        .await?;
        let entitlement_a_expired = db::create_tenant_entitlement(
            &pool,
            &CreateTenantEntitlementRequest {
                tenant_id: tenant_a.clone(),
                entitlement_key: "feature.expired".to_owned(),
                expires_at: Some(past_expiry()),
            },
            "platform:test",
        )
        .await?;
        assert_eq!(entitlement_a_expired.status, "expired");
        let entitlement_b = db::create_tenant_entitlement(
            &pool,
            &CreateTenantEntitlementRequest {
                tenant_id: tenant_b.clone(),
                entitlement_key: "feature.audit".to_owned(),
                expires_at: None,
            },
            "platform:test",
        )
        .await?;
        assert_eq!(entitlement_a.tenant_id, tenant_a);
        assert_eq!(entitlement_b.tenant_id, tenant_b);

        let duplicate = db::create_tenant_entitlement(
            &pool,
            &CreateTenantEntitlementRequest {
                tenant_id: tenant_a.clone(),
                entitlement_key: "feature.audit".to_owned(),
                expires_at: None,
            },
            "platform:test",
        )
        .await
        .expect_err("duplicate key in one Tenant must fail");
        assert!(duplicate.to_string().contains("duplicate key"));

        let cross_tenant =
            db::list_tenant_entitlements_for_organization(&pool, &organization_a, &principal_b.id)
                .await
                .expect_err("Tenant B principal must not read Tenant A entitlements");
        assert_eq!(
            cross_tenant.to_string(),
            "tenant_context_membership_required"
        );

        create_runtime_role(&pool, &role_name).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "GRANT SELECT ON public.tenant_entitlements TO \"{role_name}\""
        )))
        .execute(&pool)
        .await?;
        assert_eq!(
            entitlement_count_with_scope(&pool, &role_name, "", "").await?,
            0,
            "non-bypass role must not read entitlements without a scope"
        );
        assert_eq!(
            entitlement_count_with_scope(&pool, &role_name, "tenant", &tenant_a).await?,
            2,
            "Tenant A scope must expose only Tenant A entitlements"
        );
        assert_eq!(
            entitlement_count_with_scope(&pool, &role_name, "tenant", &tenant_b).await?,
            1,
            "Tenant B scope must expose only Tenant B entitlements"
        );

        let machine_server = test_server(&database_url).await?;
        let machine_token = login_platform_admin(&machine_server).await?;
        assert_eq!(
            machine_server
                .get("/v1/admin/entitlements")
                .add_header("Authorization", format!("Bearer {machine_token}"))
                .await
                .status_code(),
            200
        );
        drop(machine_server);
        let admin = platform_admin::setup(&database_url).await?;
        let server = &admin.server;
        let owner_a_token = login_user(server, &owner_a.username, &organization_a).await?;
        let member_a_token = login_user(server, &member_a.username, &organization_a).await?;
        let owner_b_token = login_user(server, &owner_b.username, &organization_b).await?;
        let platform_token = &admin.token;
        admin.prepare_write("/v1/admin/entitlements").await?;

        assert_eq!(
            server.get("/v1/admin/entitlements").await.status_code(),
            401
        );
        let user_admin = server
            .get("/v1/admin/entitlements")
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .await;
        assert_eq!(user_admin.status_code(), 403);

        let listed = server
            .get("/v1/admin/entitlements")
            .add_header("Authorization", format!("Bearer {platform_token}"))
            .await;
        assert_eq!(listed.status_code(), 200);
        let listed_body: Value = listed.json();
        assert!(listed_body["data"]
            .as_array()
            .is_some_and(|rows| rows.len() >= 3));
        let listed_text = listed_body.to_string();
        assert!(!listed_text.contains("metadata"));
        assert!(!listed_text.contains("secret"));
        assert!(!listed_text.contains("token"));

        let created = server
            .post("/v1/admin/entitlements")
            .add_header("Authorization", format!("Bearer {platform_token}"))
            .json(&json!({
                "tenant_id": tenant_b,
                "entitlement_key": "feature.http",
                "expires_at": future_expiry()
            }))
            .await;
        assert_eq!(created.status_code(), 200);
        let created_body: Value = created.json();
        assert_eq!(created_body["data"]["status"], "active");
        let http_id = created_body["data"]["id"]
            .as_str()
            .context("HTTP entitlement id")?
            .to_owned();

        let duplicate_http = server
            .post("/v1/admin/entitlements")
            .add_header("Authorization", format!("Bearer {platform_token}"))
            .json(&json!({"tenant_id": tenant_b, "entitlement_key": "feature.http"}))
            .await;
        assert_eq!(duplicate_http.status_code(), 409);

        let inactive_tenant = server
            .post("/v1/admin/entitlements")
            .add_header("Authorization", format!("Bearer {platform_token}"))
            .json(&json!({
                "tenant_id": tenant_disabled,
                "entitlement_key": "feature.inactive"
            }))
            .await;
        assert_eq!(inactive_tenant.status_code(), 404);

        let invalid_secret_field = server
            .post("/v1/admin/entitlements")
            .add_header("Authorization", format!("Bearer {platform_token}"))
            .json(&json!({
                "tenant_id": tenant_a,
                "entitlement_key": "feature.unknown",
                "metadata": "secret-marker"
            }))
            .await;
        assert_eq!(invalid_secret_field.status_code(), 422);

        let manager_created = server
            .post("/v1/tenant/entitlements")
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({
                "entitlement_key": "feature.manager",
                "expires_at": future_expiry()
            }))
            .await;
        assert_eq!(manager_created.status_code(), 200);
        let manager_body: Value = manager_created.json();
        assert_eq!(
            manager_body["data"]["tenant_id"].as_str(),
            Some(tenant_a.as_str())
        );
        let manager_id = manager_body["data"]["id"]
            .as_str()
            .context("manager entitlement id")?
            .to_owned();

        let manager_duplicate = server
            .post("/v1/tenant/entitlements")
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({"entitlement_key": "feature.manager"}))
            .await;
        assert_eq!(manager_duplicate.status_code(), 409);

        let member_write = server
            .post("/v1/tenant/entitlements")
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .json(&json!({"entitlement_key": "feature.member-denied"}))
            .await;
        assert_eq!(member_write.status_code(), 403);

        let cross_tenant_update = server
            .put(&format!("/v1/tenant/entitlements/{manager_id}"))
            .add_header("Authorization", format!("Bearer {owner_b_token}"))
            .json(&json!({"status": "disabled"}))
            .await;
        assert_eq!(cross_tenant_update.status_code(), 404);

        let manager_disabled = server
            .put(&format!("/v1/tenant/entitlements/{manager_id}"))
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({"status": "disabled"}))
            .await;
        assert_eq!(manager_disabled.status_code(), 200);
        assert_eq!(
            manager_disabled.json::<Value>()["data"]["status"],
            "disabled"
        );

        let manager_restored = server
            .put(&format!("/v1/tenant/entitlements/{manager_id}"))
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({"status": "active"}))
            .await;
        assert_eq!(manager_restored.status_code(), 200);
        assert_eq!(manager_restored.json::<Value>()["data"]["status"], "active");

        let disabled = server
            .put(&format!("/v1/admin/entitlements/{http_id}"))
            .add_header("Authorization", format!("Bearer {platform_token}"))
            .json(&json!({"status": "disabled"}))
            .await;
        assert_eq!(disabled.status_code(), 200);
        assert_eq!(disabled.json::<Value>()["data"]["status"], "disabled");
        let restored = server
            .put(&format!("/v1/admin/entitlements/{http_id}"))
            .add_header("Authorization", format!("Bearer {platform_token}"))
            .json(&json!({"status": "active"}))
            .await;
        assert_eq!(restored.status_code(), 200);
        assert_eq!(restored.json::<Value>()["data"]["status"], "active");

        let expired_list = server
            .get("/v1/admin/entitlements?status=expired")
            .add_header("Authorization", format!("Bearer {platform_token}"))
            .await;
        assert_eq!(expired_list.status_code(), 200);
        assert!(expired_list.json::<Value>()["data"]
            .as_array()
            .is_some_and(|rows| {
                rows.iter()
                    .any(|row| row["id"].as_str() == Some(entitlement_a_expired.id.as_str()))
            }));

        let restore_expired = server
            .put(&format!(
                "/v1/admin/entitlements/{}",
                entitlement_a_expired.id
            ))
            .add_header("Authorization", format!("Bearer {platform_token}"))
            .json(&json!({"status": "active"}))
            .await;
        assert_eq!(restore_expired.status_code(), 400);

        let unknown = server
            .get(&format!(
                "/v1/admin/entitlements/{}",
                Uuid::new_v4().simple()
            ))
            .add_header("Authorization", format!("Bearer {platform_token}"))
            .await;
        assert_eq!(unknown.status_code(), 404);

        let owner_a_list = server
            .get("/v1/tenant/entitlements")
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .await;
        assert_eq!(owner_a_list.status_code(), 200);
        let owner_a_rows = owner_a_list.json::<Value>()["data"]
            .as_array()
            .cloned()
            .context("Tenant A entitlement list")?;
        assert!(owner_a_rows
            .iter()
            .all(|row| row["tenant_id"].as_str() == Some(tenant_a.as_str())));
        assert!(owner_a_rows
            .iter()
            .any(|row| row["entitlement_key"] == "feature.audit"));
        assert!(!owner_a_rows
            .iter()
            .any(|row| row["tenant_id"].as_str() == Some(tenant_b.as_str())));

        let member_a_list = server
            .get("/v1/tenant/entitlements")
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .await;
        assert_eq!(member_a_list.status_code(), 200);
        let owner_b_list = server
            .get("/v1/tenant/entitlements")
            .add_header("Authorization", format!("Bearer {owner_b_token}"))
            .await;
        assert_eq!(owner_b_list.status_code(), 200);
        assert!(owner_b_list.json::<Value>()["data"]
            .as_array()
            .is_some_and(|rows| {
                rows.iter()
                    .all(|row| row["tenant_id"].as_str() == Some(tenant_b.as_str()))
            }));

        let platform_tenant_list = server
            .get("/v1/tenant/entitlements")
            .add_header("Authorization", format!("Bearer {platform_token}"))
            .await;
        assert_eq!(platform_tenant_list.status_code(), 403);

        let disable_request = UpdateTenantEntitlementRequest {
            status: Some("disabled".to_owned()),
            expires_at: None,
        };
        let activate_request = UpdateTenantEntitlementRequest {
            status: Some("active".to_owned()),
            expires_at: None,
        };
        let (update_a, update_b) = tokio::join!(
            db::update_tenant_entitlement(
                &pool,
                &entitlement_a.id,
                &disable_request,
                "platform:concurrent-a",
            ),
            db::update_tenant_entitlement(
                &pool,
                &entitlement_a.id,
                &activate_request,
                "platform:concurrent-b",
            )
        );
        assert!(update_a?.is_some());
        assert!(update_b?.is_some());

        let mut audit = pool.begin().await?;
        db::set_global_scope(&mut audit).await?;
        let details: Vec<String> = sqlx::query_scalar(
            "SELECT detail FROM audit_logs
             WHERE event_type LIKE 'entitlement.%'
             ORDER BY created_at, id",
        )
        .fetch_all(&mut *audit)
        .await?;
        audit.commit().await?;
        assert!(details
            .iter()
            .any(|detail| detail.contains("feature.audit")));
        assert!(details
            .iter()
            .all(|detail| !detail.contains("secret-marker") && !detail.contains("metadata")));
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
