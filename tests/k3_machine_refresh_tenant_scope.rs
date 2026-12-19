//! K3 devices, machine credentials, and refresh sessions Tenant scope 验收。
//!
//! The test uses PostgreSQL 17. It checks platform rows, Organization rows,
//! cross-Tenant writes, refresh rotation, and rerunning this slice's migration.

use chrono::Utc;
use keylo::db::{
    consume_and_rotate_refresh_session, create_device, create_machine_credential,
    create_organization, create_refresh_session, create_user, get_principal_by_ref, init_db_pool,
    run_migrations, upsert_organization_membership, ConsumeRefreshSessionResult,
    CreateDeviceParams, CreateMachineCredentialParams, CreateRefreshSessionParams,
};
use keylo::models::{MACHINE_AUTHORIZATION_AUDIENCE, MACHINE_AUTHORIZATION_SCOPE};
use sqlx::PgPool;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for the K3 PostgreSQL acceptance test");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    // SQLx records a migration once. Execute this body again to prove the
    // DDL, constraints, indexes, and trigger setup are safe to rerun.
    sqlx::raw_sql(sqlx::AssertSqlSafe(include_str!(
        "../migrations/20261222110000_add_tenant_scope_to_machine_and_refresh.sql"
    )))
    .execute(&pool)
    .await
    .expect("rerun machine and refresh Tenant migration");
    pool
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn machine_and_refresh_objects_keep_tenant_scope_and_rotation_boundary() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization = create_organization(
        &pool,
        &format!("k3-machine-org-{suffix}"),
        "K3 Machine Tenant Organization",
        "customer",
    )
    .await
    .expect("create organization fixture");
    let other_tenant_id = format!("k3-other-tenant-{suffix}");
    let other_organization_id = format!("k3-other-org-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, 'K3 Other Tenant', 'active')",
    )
    .bind(&other_tenant_id)
    .bind(format!("k3-other-tenant-{suffix}"))
    .execute(&pool)
    .await
    .expect("create second Tenant fixture");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, 'K3 Other Organization', 'customer', 'active', $3)",
    )
    .bind(&other_organization_id)
    .bind(format!("k3-other-org-{suffix}"))
    .bind(&other_tenant_id)
    .execute(&pool)
    .await
    .expect("create second Organization fixture");

    let platform_device = create_device(
        &pool,
        CreateDeviceParams {
            device_id: &format!("k3-platform-device-{suffix}"),
            display_name: "K3 platform device",
            organization_id: None,
        },
    )
    .await
    .expect("create platform device");
    let tenant_device = create_device(
        &pool,
        CreateDeviceParams {
            device_id: &format!("k3-tenant-device-{suffix}"),
            display_name: "K3 tenant device",
            organization_id: Some(&organization.id),
        },
    )
    .await
    .expect("create tenant device");
    let platform_device_tenant: Option<String> =
        sqlx::query_scalar("SELECT tenant_id FROM device_principal_scopes WHERE principal_id = $1")
            .bind(&platform_device.principal_id)
            .fetch_one(&pool)
            .await
            .expect("read platform device Tenant scope");
    assert!(platform_device_tenant.is_none());
    let tenant_device_tenant: String =
        sqlx::query_scalar("SELECT tenant_id FROM device_principal_scopes WHERE principal_id = $1")
            .bind(&tenant_device.principal_id)
            .fetch_one(&pool)
            .await
            .expect("read tenant device Tenant scope");
    assert_eq!(tenant_device_tenant, "tenant-default");

    let scopes = vec![MACHINE_AUTHORIZATION_SCOPE.to_string()];
    let audiences = vec![MACHINE_AUTHORIZATION_AUDIENCE.to_string()];
    let platform_credential = create_machine_credential(
        &pool,
        CreateMachineCredentialParams {
            principal_id: &platform_device.principal_id,
            organization_id: None,
            created_by_principal_id: None,
            expires_at: None,
            allowed_scopes: &scopes,
            allowed_audiences: &audiences,
        },
    )
    .await
    .expect("create platform machine credential");
    let tenant_credential = create_machine_credential(
        &pool,
        CreateMachineCredentialParams {
            principal_id: &tenant_device.principal_id,
            organization_id: Some(&organization.id),
            created_by_principal_id: None,
            expires_at: None,
            allowed_scopes: &scopes,
            allowed_audiences: &audiences,
        },
    )
    .await
    .expect("create tenant machine credential");
    let platform_credential_tenant: Option<String> =
        sqlx::query_scalar("SELECT tenant_id FROM machine_credentials WHERE key_id = $1")
            .bind(&platform_credential.credential.key_id)
            .fetch_one(&pool)
            .await
            .expect("read platform machine credential Tenant scope");
    assert!(platform_credential_tenant.is_none());
    let tenant_credential_tenant: String =
        sqlx::query_scalar("SELECT tenant_id FROM machine_credentials WHERE key_id = $1")
            .bind(&tenant_credential.credential.key_id)
            .fetch_one(&pool)
            .await
            .expect("read tenant machine credential Tenant scope");
    assert_eq!(tenant_credential_tenant, "tenant-default");

    let user = create_user(
        &pool,
        &format!("k3-refresh-user-{suffix}"),
        &format!("k3-refresh-user-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create refresh user");
    let principal = get_principal_by_ref(&pool, "user", &user.id)
        .await
        .expect("read refresh user Principal")
        .expect("refresh user Principal must exist");
    upsert_organization_membership(&pool, &organization.id, &principal.id, "active", None, None)
        .await
        .expect("create refresh user membership");

    let platform_session_id = format!("k3-platform-session-{suffix}");
    let platform_token_id = format!("k3-platform-token-{suffix}");
    create_refresh_session(
        &pool,
        CreateRefreshSessionParams {
            session_id: &platform_session_id,
            principal_id: &principal.id,
            client_id: "k3-platform-client",
            organization_id: None,
            refresh_token_id: &platform_token_id,
            refresh_token: &format!("k3-platform-refresh-{suffix}"),
            access_jti: "k3-platform-access",
            login_ip: None,
            user_agent: None,
            expires_at: Utc::now().timestamp() + 3_600,
        },
    )
    .await
    .expect("create platform refresh session");
    let platform_session_tenant: Option<String> =
        sqlx::query_scalar("SELECT tenant_id FROM refresh_sessions WHERE id = $1")
            .bind(&platform_session_id)
            .fetch_one(&pool)
            .await
            .expect("read platform refresh session Tenant scope");
    assert!(platform_session_tenant.is_none());

    let session_id = format!("k3-tenant-session-{suffix}");
    let refresh_token_id = format!("k3-tenant-token-{suffix}");
    let refresh_token = format!("k3-tenant-refresh-{suffix}");
    create_refresh_session(
        &pool,
        CreateRefreshSessionParams {
            session_id: &session_id,
            principal_id: &principal.id,
            client_id: "k3-tenant-client",
            organization_id: Some(&organization.id),
            refresh_token_id: &refresh_token_id,
            refresh_token: &refresh_token,
            access_jti: "k3-tenant-access-initial",
            login_ip: None,
            user_agent: None,
            expires_at: Utc::now().timestamp() + 3_600,
        },
    )
    .await
    .expect("create tenant refresh session");
    let tenant_session_tenant: String =
        sqlx::query_scalar("SELECT tenant_id FROM refresh_sessions WHERE id = $1")
            .bind(&session_id)
            .fetch_one(&pool)
            .await
            .expect("read tenant refresh session Tenant scope");
    assert_eq!(tenant_session_tenant, "tenant-default");

    // A caller cannot supply a different Tenant ID, and a persisted machine or
    // refresh scope cannot be moved to another Organization.
    assert!(sqlx::query(
        "UPDATE device_principal_scopes SET tenant_id = $1 WHERE principal_id = $2",
    )
    .bind(&other_tenant_id)
    .bind(&tenant_device.principal_id)
    .execute(&pool)
    .await
    .is_err());
    assert!(
        sqlx::query("UPDATE machine_credentials SET tenant_id = $1 WHERE key_id = $2",)
            .bind(&other_tenant_id)
            .bind(&tenant_credential.credential.key_id)
            .execute(&pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("UPDATE refresh_sessions SET tenant_id = $1 WHERE id = $2",)
            .bind(&other_tenant_id)
            .bind(&session_id)
            .execute(&pool)
            .await
            .is_err()
    );
    assert!(sqlx::query(
        "UPDATE device_principal_scopes SET organization_id = $1 WHERE principal_id = $2",
    )
    .bind(&other_organization_id)
    .bind(&tenant_device.principal_id)
    .execute(&pool)
    .await
    .is_err());

    let replacement_id = format!("k3-tenant-replacement-{suffix}");
    let replacement = format!("k3-tenant-replacement-refresh-{suffix}");
    let wrong_tenant_result = consume_and_rotate_refresh_session(
        &pool,
        &refresh_token,
        Some(&other_organization_id),
        &replacement_id,
        &replacement,
        "k3-tenant-access-wrong",
    )
    .await
    .expect("cross-Tenant refresh rotation should return a result");
    assert_eq!(
        wrong_tenant_result,
        ConsumeRefreshSessionResult::OrganizationScopeMismatch
    );
    let consumed_after_mismatch: Option<chrono::NaiveDateTime> =
        sqlx::query_scalar("SELECT consumed_at FROM refresh_session_tokens WHERE token_id = $1")
            .bind(&refresh_token_id)
            .fetch_one(&pool)
            .await
            .expect("read refresh token after mismatch");
    assert!(consumed_after_mismatch.is_none());

    let consumed = consume_and_rotate_refresh_session(
        &pool,
        &refresh_token,
        Some(&organization.id),
        &replacement_id,
        &replacement,
        "k3-tenant-access-rotated",
    )
    .await
    .expect("rotate tenant refresh session")
    .into_consumed()
    .expect("tenant refresh rotation must succeed");
    assert_eq!(
        consumed.organization_id.as_deref(),
        Some(organization.id.as_str())
    );
    let rotated_tenant: String =
        sqlx::query_scalar("SELECT tenant_id FROM refresh_sessions WHERE id = $1")
            .bind(&session_id)
            .fetch_one(&pool)
            .await
            .expect("read rotated refresh session Tenant scope");
    assert_eq!(rotated_tenant, "tenant-default");

    sqlx::query("DELETE FROM refresh_sessions WHERE id IN ($1, $2)")
        .bind(&platform_session_id)
        .bind(&session_id)
        .execute(&pool)
        .await
        .expect("clean refresh sessions");
    sqlx::query("DELETE FROM principals WHERE id IN ($1, $2, $3)")
        .bind(&principal.id)
        .bind(&platform_device.principal_id)
        .bind(&tenant_device.principal_id)
        .execute(&pool)
        .await
        .expect("clean device and user Principals");
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .expect("clean refresh user");
    sqlx::query("DELETE FROM organizations WHERE id IN ($1, $2)")
        .bind(&organization.id)
        .bind(&other_organization_id)
        .execute(&pool)
        .await
        .expect("clean organizations");
    sqlx::query("DELETE FROM tenants WHERE id = $1")
        .bind(&other_tenant_id)
        .execute(&pool)
        .await
        .expect("clean second Tenant");
    pool.close().await;
}

trait IntoConsumed {
    fn into_consumed(self) -> Option<keylo::db::ConsumedRefreshSession>;
}

impl IntoConsumed for ConsumeRefreshSessionResult {
    fn into_consumed(self) -> Option<keylo::db::ConsumedRefreshSession> {
        match self {
            Self::Consumed(session) => Some(session),
            Self::NotFound
            | Self::Replayed { .. }
            | Self::OrganizationScopeMismatch
            | Self::OrganizationContextInactive => None,
        }
    }
}
