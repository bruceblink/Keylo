//! Tenant self-service acceptance against a disposable PostgreSQL 17 database.
//!
//! The endpoint derives Tenant scope from the signed Organization context. It
//! does not accept a raw Tenant ID as an authorization input.

#[path = "support/application_registration.rs"]
mod support;

use anyhow::{Context, Result};
use keylo::{db, models::TenantSelfServiceUpdateRequest};
use serde_json::{json, Value};
use sqlx::PgPool;
use support::{
    assert_generated_role_name, create_member, create_runtime_role, create_tenant_organization,
    drop_database, drop_runtime_role, fresh_database, login_platform_admin, login_user,
    test_server,
};
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the tenant self-service Rust acceptance step"]
async fn tenant_self_service_derives_scope_and_limits_updates() -> Result<()> {
    // Keep the shared application fixture helper linked for this integration
    // target; the application registration test uses it for its RLS checks.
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

        let suffix = Uuid::new_v4().simple().to_string();
        let (tenant_a, organization_a) = create_tenant_organization(&pool, &suffix, "a").await?;
        let (tenant_b, organization_b) = create_tenant_organization(&pool, &suffix, "b").await?;
        let (owner_a, principal_a) =
            create_member(&pool, &organization_a, &suffix, "owner-a", "owner").await?;
        let (member_a, principal_member_a) =
            create_member(&pool, &organization_a, &suffix, "member-a", "member").await?;
        let (owner_b, principal_b) =
            create_member(&pool, &organization_b, &suffix, "owner-b", "owner").await?;

        let profile =
            db::get_tenant_self_service_profile(&pool, &organization_a, &principal_a.id).await?;
        assert_eq!(profile.id, tenant_a);
        assert_eq!(profile.slug, format!("{tenant_a}-slug"));

        let member_profile =
            db::get_tenant_self_service_profile(&pool, &organization_a, &principal_member_a.id)
                .await?;
        assert_eq!(member_profile.id, tenant_a);

        let cross_tenant =
            db::get_tenant_self_service_profile(&pool, &organization_a, &principal_b.id)
                .await
                .expect_err("Tenant B principal must not read Tenant A self-service profile");
        assert_eq!(
            cross_tenant.to_string(),
            "tenant_context_membership_required"
        );

        let updated = db::update_tenant_self_service_profile(
            &pool,
            &organization_a,
            &principal_a.id,
            &TenantSelfServiceUpdateRequest {
                name: "Tenant A Updated".to_owned(),
            },
        )
        .await?;
        assert_eq!(updated.id, tenant_a);
        assert_eq!(updated.name, "Tenant A Updated");
        assert_eq!(updated.slug, format!("{tenant_a}-slug"));

        let member_update = db::update_tenant_self_service_profile(
            &pool,
            &organization_a,
            &principal_member_a.id,
            &TenantSelfServiceUpdateRequest {
                name: "Member must fail".to_owned(),
            },
        )
        .await
        .expect_err("non-manager cannot update Tenant profile");
        assert_eq!(
            member_update.to_string(),
            "organization_manager_role_required"
        );

        create_runtime_role(&pool, &role_name).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "GRANT SELECT ON public.organizations, public.tenants, public.organization_memberships TO \"{role_name}\""
        )))
        .execute(&pool)
        .await?;
        for (scope, tenant_id, expected) in [
            ("", "", 0_i64),
            ("tenant", tenant_a.as_str(), 1_i64),
            ("tenant", tenant_b.as_str(), 1_i64),
        ] {
            let count = tenant_count_with_scope(&pool, &role_name, scope, tenant_id).await?;
            assert_eq!(
                count, expected,
                "unexpected organization visibility for {scope}"
            );
        }

        let server = test_server(&database_url).await?;
        let owner_a_token = login_user(&server, &owner_a.username, &organization_a).await?;
        let member_a_token = login_user(&server, &member_a.username, &organization_a).await?;
        let owner_b_token = login_user(&server, &owner_b.username, &organization_b).await?;
        let platform_token = login_platform_admin(&server).await?;

        let anonymous = server.get("/v1/tenant/self").await;
        assert_eq!(anonymous.status_code(), 401);

        let owner_get = server
            .get("/v1/tenant/self")
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .await;
        assert_eq!(owner_get.status_code(), 200);
        let owner_body: Value = owner_get.json();
        assert_eq!(owner_body["data"]["id"], tenant_a);
        assert_eq!(owner_body["data"]["name"], "Tenant A Updated");

        let member_get = server
            .get("/v1/tenant/self")
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .await;
        assert_eq!(member_get.status_code(), 200);
        assert_eq!(member_get.json::<Value>()["data"]["id"], tenant_a);

        let owner_b_get = server
            .get("/v1/tenant/self")
            .add_header("Authorization", format!("Bearer {owner_b_token}"))
            .await;
        assert_eq!(owner_b_get.status_code(), 200);
        assert_eq!(owner_b_get.json::<Value>()["data"]["id"], tenant_b);

        let platform_get = server
            .get("/v1/tenant/self")
            .add_header("Authorization", format!("Bearer {platform_token}"))
            .await;
        assert_eq!(platform_get.status_code(), 403);

        let member_update_response = server
            .patch("/v1/tenant/self")
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .json(&json!({"name": "member denied"}))
            .await;
        assert_eq!(member_update_response.status_code(), 403);

        let owner_update_without_enrolled_mfa = server
            .patch("/v1/tenant/self")
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({"name": "MFA required"}))
            .await;
        // The existing delegated MFA policy requires a recent proof when a
        // factor is enrolled. This fixture has no enrolled factor, so the
        // update follows the established no-factor compatibility path.
        assert_eq!(owner_update_without_enrolled_mfa.status_code(), 200);

        let invalid_fields = server
            .patch("/v1/tenant/self")
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({"name": "valid", "status": "disabled"}))
            .await;
        assert_eq!(invalid_fields.status_code(), 422);

        verify_standalone_compatibility(
            &database_url,
            &owner_a_token,
            &member_a_token,
            &platform_token,
            &tenant_a,
        )
        .await?;

        let mut audit = pool.begin().await?;
        db::set_global_scope(&mut audit).await?;
        let details: Vec<String> = sqlx::query_scalar(
            "SELECT detail FROM audit_logs
             WHERE event_type = 'tenant.self_service.updated'
             ORDER BY created_at, id",
        )
        .fetch_all(&mut *audit)
        .await?;
        audit.commit().await?;
        assert!(details.iter().any(|detail| detail.contains(&tenant_a)));
        assert!(details
            .iter()
            .all(|detail| !detail.contains("Tenant A Updated")));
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

async fn verify_standalone_compatibility(
    database_url: &str,
    owner_token: &str,
    member_token: &str,
    platform_token: &str,
    tenant_id: &str,
) -> Result<()> {
    use keylo::{config::KeyloMode, startup};

    for mode in [KeyloMode::StandaloneAdmin, KeyloMode::StandaloneIam] {
        let mut config = support::test_config(database_url);
        config.mode = mode;
        let app = startup::init_app_router_with_db_and_admin(
            config,
            database_url,
            support::ADMIN_CLIENT_ID,
            support::ADMIN_CLIENT_SECRET,
        )
        .await?;
        let server = axum_test::TestServer::new(app);
        for path in [
            "/v1/admin/scheduler/catalog",
            "/v1/admin/entitlements",
            "/v1/admin/quotas",
        ] {
            assert_eq!(server.get(path).await.status_code(), 401);
            let response = server
                .get(path)
                .add_header("Authorization", format!("Bearer {platform_token}"))
                .await;
            assert_eq!(response.status_code(), 200);
        }
        assert_eq!(server.get("/v1/tenant/self").await.status_code(), 401);
        for (token, expected) in [
            (owner_token, 200),
            (member_token, 200),
            (platform_token, 403),
        ] {
            let response = server
                .get("/v1/tenant/self")
                .add_header("Authorization", format!("Bearer {token}"))
                .await;
            assert_eq!(response.status_code(), expected);
            if expected == 200 {
                assert_eq!(response.json::<Value>()["data"]["id"], tenant_id);
            }
        }
        let denied = server
            .patch("/v1/tenant/self")
            .add_header("Authorization", format!("Bearer {member_token}"))
            .json(&json!({"name": "member cannot update"}))
            .await;
        assert_eq!(denied.status_code(), 403);
        let updated = server
            .patch("/v1/tenant/self")
            .add_header("Authorization", format!("Bearer {owner_token}"))
            .json(&json!({"name": "Standalone compatibility"}))
            .await;
        assert_eq!(updated.status_code(), 200);
        assert_eq!(updated.json::<Value>()["data"]["id"], tenant_id);
    }
    Ok(())
}

async fn tenant_count_with_scope(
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
    let count = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM organizations")
        .fetch_one(&mut *transaction)
        .await?;
    transaction.rollback().await?;
    Ok(count)
}
