//! K3 acceptance for machine and session entry points that start without a scope.
//!
//! The application APIs run through a NOSUPERUSER/NOBYPASSRLS role. Each API
//! must select an explicit Global lookup scope before it reads an RLS table,
//! then narrow tenant writes after the persisted organization is verified.

use keylo::db::{
    create_device, create_machine_credential, create_refresh_session, create_user,
    get_principal_by_id, get_principal_by_ref, init_db_pool, machine_principal_context_is_active,
    revoke_machine_credential_in_scope, revoke_refresh_session, rotate_machine_credential,
    run_migrations, update_device_in_scope, upsert_organization_membership,
    verify_machine_credential, CreateDeviceParams, CreateMachineCredentialParams,
    CreateRefreshSessionParams, MachineCredentialVerification, RotateMachineCredentialParams,
};
use keylo::models::Organization;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::str::FromStr;
use uuid::Uuid;

async fn admin_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

async fn create_isolated_organization(
    pool: &PgPool,
    suffix: &str,
    label: &str,
) -> (String, Organization) {
    let tenant_id = format!("k3-machine-bootstrap-tenant-{label}-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind(format!("K3 machine bootstrap Tenant {label}"))
    .execute(pool)
    .await
    .expect("create machine bootstrap Tenant");

    let organization = sqlx::query_as::<_, Organization>(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)
         RETURNING id, slug, name, kind, status, created_at, updated_at",
    )
    .bind(format!("k3-machine-bootstrap-org-{label}-{suffix}"))
    .bind(format!("k3-machine-bootstrap-org-{label}-{suffix}-slug"))
    .bind(format!("K3 machine bootstrap Organization {label}"))
    .bind(&tenant_id)
    .fetch_one(pool)
    .await
    .expect("create machine bootstrap organization");
    (tenant_id, organization)
}

async fn create_fixture_role(pool: &PgPool, role: &str) {
    let role_sql = format!(
        "CREATE ROLE \"{role}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(role_sql))
        .execute(pool)
        .await
        .expect("create non-bypass RLS fixture role");
    let grant_sql = format!(
        "GRANT USAGE ON SCHEMA public TO \"{role}\";
         GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO \"{role}\";
         GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO \"{role}\";"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(grant_sql))
        .execute(pool)
        .await
        .expect("grant fixture role database access");
}

async fn drop_fixture_role(pool: &PgPool, role: &str) {
    let role_sql = format!("DROP OWNED BY \"{role}\"; DROP ROLE IF EXISTS \"{role}\"");
    sqlx::raw_sql(sqlx::AssertSqlSafe(role_sql))
        .execute(pool)
        .await
        .expect("drop non-bypass RLS fixture role");
}

async fn fixture_pool(database_url: &str, role: &str) -> PgPool {
    let options = PgConnectOptions::from_str(database_url)
        .expect("parse acceptance database URL")
        .options([("role", role)]);
    PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("connect through non-bypass fixture role")
}

async fn assert_pool_scope_is_clear(pool: &PgPool) {
    let (scope, tenant): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT NULLIF(current_setting('keylo.scope', true), ''),
                NULLIF(current_setting('keylo.tenant_id', true), '')",
    )
    .fetch_one(pool)
    .await
    .expect("read fixture pool scope settings");
    assert!(scope.is_none(), "scope must clear after each transaction");
    assert!(
        tenant.is_none(),
        "tenant id must clear after each transaction"
    );
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn machine_and_session_entry_points_bootstrap_scope_under_forced_rls() {
    let pool = admin_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (tenant_a, organization_a) = create_isolated_organization(&pool, &suffix, "a").await;
    let (tenant_b, organization_b) = create_isolated_organization(&pool, &suffix, "b").await;

    let user_a = create_user(
        &pool,
        &format!("k3-machine-bootstrap-user-a-{suffix}"),
        &format!("k3-machine-bootstrap-user-a-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create Tenant A session user");
    let user_b = create_user(
        &pool,
        &format!("k3-machine-bootstrap-user-b-{suffix}"),
        &format!("k3-machine-bootstrap-user-b-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create Tenant B session user");
    let principal_a = get_principal_by_ref(&pool, "user", &user_a.id)
        .await
        .expect("read Tenant A session principal")
        .expect("Tenant A session principal exists");
    let principal_b = get_principal_by_ref(&pool, "user", &user_b.id)
        .await
        .expect("read Tenant B session principal")
        .expect("Tenant B session principal exists");
    upsert_organization_membership(
        &pool,
        &organization_a.id,
        &principal_a.id,
        "active",
        None,
        Some("member"),
    )
    .await
    .expect("activate Tenant A session user");
    upsert_organization_membership(
        &pool,
        &organization_b.id,
        &principal_b.id,
        "active",
        None,
        Some("member"),
    )
    .await
    .expect("activate Tenant B session user");

    let role = format!("k3_machine_session_rls_{}", Uuid::new_v4().simple());
    create_fixture_role(&pool, &role).await;
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let fixture = fixture_pool(&database_url, &role).await;

    let platform_device = create_device(
        &fixture,
        CreateDeviceParams {
            device_id: &format!("k3-machine-bootstrap-platform-{suffix}"),
            display_name: "K3 bootstrap platform device",
            organization_id: None,
        },
    )
    .await
    .expect("platform device must bootstrap Global scope");
    let device_a = create_device(
        &fixture,
        CreateDeviceParams {
            device_id: &format!("k3-machine-bootstrap-device-a-{suffix}"),
            display_name: "K3 bootstrap Tenant A device",
            organization_id: Some(&organization_a.id),
        },
    )
    .await
    .expect("Tenant A device must bootstrap Global lookup scope");
    let device_b = create_device(
        &fixture,
        CreateDeviceParams {
            device_id: &format!("k3-machine-bootstrap-device-b-{suffix}"),
            display_name: "K3 bootstrap Tenant B device",
            organization_id: Some(&organization_b.id),
        },
    )
    .await
    .expect("Tenant B device must bootstrap Global lookup scope");

    assert!(
        update_device_in_scope(
            &fixture,
            None,
            &platform_device.device_id,
            keylo::db::UpdateDeviceParams {
                display_name: Some("K3 bootstrap platform device updated"),
                active: None,
            },
        )
        .await
        .expect("update platform device"),
        "platform device update must succeed"
    );
    assert!(
        update_device_in_scope(
            &fixture,
            Some(&organization_a.id),
            &device_a.device_id,
            keylo::db::UpdateDeviceParams {
                display_name: Some("K3 bootstrap Tenant A device updated"),
                active: None,
            },
        )
        .await
        .expect("update Tenant A device"),
        "Tenant A device update must succeed"
    );
    assert!(
        !update_device_in_scope(
            &fixture,
            Some(&organization_a.id),
            &device_b.device_id,
            keylo::db::UpdateDeviceParams {
                display_name: Some("must not update Tenant B"),
                active: None,
            },
        )
        .await
        .expect("cross-Tenant device update must be filtered"),
        "Tenant A scope must not update a Tenant B device"
    );

    let scopes = vec!["authorization".to_string()];
    let audiences = vec!["keylo".to_string()];
    let platform_credential = create_machine_credential(
        &fixture,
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
    .expect("platform credential must bootstrap Global scope");
    let credential_a = create_machine_credential(
        &fixture,
        CreateMachineCredentialParams {
            principal_id: &device_a.principal_id,
            organization_id: Some(&organization_a.id),
            created_by_principal_id: None,
            expires_at: None,
            allowed_scopes: &scopes,
            allowed_audiences: &audiences,
        },
    )
    .await
    .expect("Tenant A credential must bootstrap Global lookup scope");
    let credential_b = create_machine_credential(
        &fixture,
        CreateMachineCredentialParams {
            principal_id: &device_b.principal_id,
            organization_id: Some(&organization_b.id),
            created_by_principal_id: None,
            expires_at: None,
            allowed_scopes: &scopes,
            allowed_audiences: &audiences,
        },
    )
    .await
    .expect("Tenant B credential must bootstrap Global lookup scope");
    let device_a_principal = get_principal_by_id(&fixture, &device_a.principal_id)
        .await
        .expect("read Tenant A device Principal")
        .expect("Tenant A device Principal exists");

    assert!(matches!(
        verify_machine_credential(
            &fixture,
            &platform_credential.api_key,
            "authorization",
            "keylo",
        )
        .await
        .expect("verify platform credential"),
        MachineCredentialVerification::Authorized(_)
    ));
    assert!(matches!(
        verify_machine_credential(&fixture, &credential_a.api_key, "authorization", "keylo")
            .await
            .expect("verify Tenant A credential"),
        MachineCredentialVerification::Authorized(_)
    ));
    assert!(machine_principal_context_is_active(
        &fixture,
        &device_a_principal,
        Some(&organization_a.id),
    )
    .await
    .expect("check Tenant A machine context"));
    assert!(!machine_principal_context_is_active(
        &fixture,
        &device_a_principal,
        Some(&organization_b.id),
    )
    .await
    .expect("cross-Tenant machine context check"));

    let rotated = rotate_machine_credential(
        &fixture,
        RotateMachineCredentialParams {
            principal_id: &device_a.principal_id,
            organization_id: Some(&organization_a.id),
            key_id: &credential_a.credential.key_id,
            created_by_principal_id: None,
            expires_at: None,
            allowed_scopes: None,
            allowed_audiences: None,
        },
    )
    .await
    .expect("rotate Tenant A credential");
    assert!(rotated.is_some(), "active Tenant A credential must rotate");
    assert!(!revoke_machine_credential_in_scope(
        &fixture,
        &device_b.principal_id,
        Some(&organization_a.id),
        &credential_b.credential.key_id,
        Some("cross-tenant attempt"),
    )
    .await
    .expect("cross-Tenant credential revoke must be filtered"));

    let session_a = format!("k3-machine-bootstrap-session-a-{suffix}");
    let session_b = format!("k3-machine-bootstrap-session-b-{suffix}");
    for (id, principal, org, token) in [
        (
            &session_a,
            &principal_a.id,
            &organization_a.id,
            "session-a-token",
        ),
        (
            &session_b,
            &principal_b.id,
            &organization_b.id,
            "session-b-token",
        ),
    ] {
        create_refresh_session(
            &fixture,
            CreateRefreshSessionParams {
                session_id: id,
                principal_id: principal,
                client_id: "k3-client",
                organization_id: Some(org),
                refresh_token_id: id,
                refresh_token: token,
                access_jti: id,
                login_ip: None,
                user_agent: None,
                expires_at: 4_102_444_800,
            },
        )
        .await
        .expect("create scoped refresh session");
    }
    revoke_refresh_session(&fixture, &session_a, Some("test"))
        .await
        .expect("revoke_refresh_session must bootstrap Global lookup scope");
    let remaining_sessions: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM refresh_sessions WHERE id = $1 AND principal_id = $2 AND revoked_at IS NULL")
            .bind(&session_b)
            .bind(&principal_b.id)
            .fetch_one(&pool)
            .await
            .expect("inspect Tenant B session");
    assert_eq!(
        remaining_sessions, 1,
        "revoking Tenant A must preserve Tenant B"
    );
    assert_pool_scope_is_clear(&fixture).await;
    fixture.close().await;

    sqlx::query("DELETE FROM refresh_sessions WHERE id = ANY($1)")
        .bind(vec![session_a, session_b])
        .execute(&pool)
        .await
        .expect("clean machine bootstrap sessions");
    sqlx::query("DELETE FROM machine_credentials WHERE principal_id = ANY($1)")
        .bind(vec![
            platform_device.principal_id.clone(),
            device_a.principal_id.clone(),
            device_b.principal_id.clone(),
        ])
        .execute(&pool)
        .await
        .expect("clean machine bootstrap credentials");
    sqlx::query("DELETE FROM organization_memberships WHERE organization_id = ANY($1) OR principal_id = ANY($2)")
        .bind(vec![organization_a.id.clone(), organization_b.id.clone()])
        .bind(vec![
            principal_a.id.clone(),
            principal_b.id.clone(),
            platform_device.principal_id.clone(),
            device_a.principal_id.clone(),
            device_b.principal_id.clone(),
        ])
        .execute(&pool)
        .await
        .expect("clean machine bootstrap memberships");
    sqlx::query("DELETE FROM device_principal_scopes WHERE principal_id = ANY($1)")
        .bind(vec![
            platform_device.principal_id.clone(),
            device_a.principal_id.clone(),
            device_b.principal_id.clone(),
        ])
        .execute(&pool)
        .await
        .expect("clean machine bootstrap device scopes");
    sqlx::query("DELETE FROM principals WHERE id = ANY($1)")
        .bind(vec![
            principal_a.id,
            principal_b.id,
            platform_device.principal_id,
            device_a.principal_id,
            device_b.principal_id,
        ])
        .execute(&pool)
        .await
        .expect("clean machine bootstrap principals");
    sqlx::query("DELETE FROM users WHERE id = ANY($1)")
        .bind(vec![user_a.id, user_b.id])
        .execute(&pool)
        .await
        .expect("clean machine bootstrap users");
    sqlx::query("DELETE FROM organizations WHERE id = ANY($1)")
        .bind(vec![organization_a.id, organization_b.id])
        .execute(&pool)
        .await
        .expect("clean machine bootstrap organizations");
    sqlx::query("DELETE FROM tenants WHERE id = ANY($1)")
        .bind(vec![tenant_a, tenant_b])
        .execute(&pool)
        .await
        .expect("clean machine bootstrap Tenants");
    drop_fixture_role(&pool, &role).await;
}
