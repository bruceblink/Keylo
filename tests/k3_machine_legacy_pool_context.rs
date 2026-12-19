//! K3 machine legacy pool scope acceptance.
//!
//! Legacy machine list/get/revoke APIs use explicit Global scope for platform
//! rows. Organization routes use a verified Tenant scope in the same
//! transaction. This test checks both branches, cross-Tenant rejection, and
//! transaction-local setting cleanup on a reused pool.

use keylo::db::{
    create_device, create_device_as_organization_manager, create_machine_credential,
    create_machine_credential_as_organization_manager, create_user, get_device_in_scope,
    get_device_in_verified_scope, get_principal_by_ref, init_db_pool, list_devices_in_scope_page,
    list_devices_in_verified_scope_page, list_machine_credentials_in_scope_page,
    list_machine_credentials_in_verified_scope_page, revoke_machine_credential_in_scope,
    revoke_machine_credential_in_verified_scope, run_migrations, upsert_organization_membership,
    CreateDeviceParams, CreateMachineCredentialParams,
};
use keylo::models::Organization;
use sqlx::PgPool;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

async fn create_isolated_organization(pool: &PgPool, suffix: &str, label: &str) -> Organization {
    let tenant_id = format!("k3-machine-tenant-{label}-{suffix}");
    let tenant_slug = format!("k3-machine-tenant-{label}-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(&tenant_slug)
    .bind(format!("K3 machine Tenant {label}"))
    .execute(pool)
    .await
    .expect("create isolated machine Tenant");

    sqlx::query_as::<_, Organization>(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)
         RETURNING id, slug, name, kind, status, created_at, updated_at",
    )
    .bind(format!("k3-machine-org-{label}-{suffix}"))
    .bind(format!("k3-machine-org-{label}-{suffix}"))
    .bind(format!("K3 machine Organization {label}"))
    .bind(tenant_id)
    .fetch_one(pool)
    .await
    .expect("create isolated machine organization")
}

async fn install_machine_revoke_scope_guard(pool: &PgPool) {
    sqlx::query(
        r#"
        CREATE OR REPLACE FUNCTION k3_require_machine_revoke_scope()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $function$
        BEGIN
            IF NEW.organization_id IS NULL THEN
                IF current_setting('keylo.scope', true) IS DISTINCT FROM 'global'
                   OR NULLIF(current_setting('keylo.tenant_id', true), '') IS NOT NULL THEN
                    RAISE EXCEPTION 'k3_machine_global_scope_required';
                END IF;
            ELSIF current_setting('keylo.scope', true) IS DISTINCT FROM 'tenant'
               OR current_setting('keylo.tenant_id', true) IS DISTINCT FROM NEW.tenant_id THEN
                RAISE EXCEPTION 'k3_machine_tenant_scope_required';
            END IF;
            RETURN NEW;
        END;
        $function$
        "#,
    )
    .execute(pool)
    .await
    .expect("create machine revoke scope guard function");
    sqlx::query("DROP TRIGGER IF EXISTS k3_machine_revoke_scope ON machine_credentials")
        .execute(pool)
        .await
        .expect("drop old machine revoke scope guard");
    sqlx::query(
        "CREATE TRIGGER k3_machine_revoke_scope
         BEFORE UPDATE OF status, revoked_at, revoke_reason, updated_at
         ON machine_credentials
         FOR EACH ROW EXECUTE FUNCTION k3_require_machine_revoke_scope()",
    )
    .execute(pool)
    .await
    .expect("create machine revoke scope guard");
}

async fn remove_machine_revoke_scope_guard(pool: &PgPool) {
    sqlx::query("DROP TRIGGER IF EXISTS k3_machine_revoke_scope ON machine_credentials")
        .execute(pool)
        .await
        .expect("drop machine revoke scope guard");
    sqlx::query("DROP FUNCTION IF EXISTS k3_require_machine_revoke_scope()")
        .execute(pool)
        .await
        .expect("drop machine revoke scope guard function");
}

async fn assert_pool_scope_is_clear(pool: &PgPool) {
    let mut transaction = pool.begin().await.expect("begin scope cleanup check");
    let scope: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting('keylo.scope', true), '')")
            .fetch_one(&mut *transaction)
            .await
            .expect("read pool scope setting");
    let tenant: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(current_setting('keylo.tenant_id', true), '')")
            .fetch_one(&mut *transaction)
            .await
            .expect("read pool Tenant setting");
    assert!(
        scope.is_none(),
        "scope must be cleared after transaction commit"
    );
    assert!(
        tenant.is_none(),
        "Tenant setting must be cleared after transaction commit"
    );
    transaction
        .commit()
        .await
        .expect("commit scope cleanup check");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn machine_legacy_pool_paths_keep_global_and_tenant_boundaries() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization_a = create_isolated_organization(&pool, &suffix, "a").await;
    let organization_b = create_isolated_organization(&pool, &suffix, "b").await;

    let user_a = create_user(
        &pool,
        &format!("k3-machine-manager-a-{suffix}"),
        &format!("k3-machine-manager-a-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create Tenant A manager");
    let user_b = create_user(
        &pool,
        &format!("k3-machine-manager-b-{suffix}"),
        &format!("k3-machine-manager-b-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create Tenant B manager");
    let manager_a = get_principal_by_ref(&pool, "user", &user_a.id)
        .await
        .expect("read Tenant A manager Principal")
        .expect("Tenant A manager Principal exists");
    let manager_b = get_principal_by_ref(&pool, "user", &user_b.id)
        .await
        .expect("read Tenant B manager Principal")
        .expect("Tenant B manager Principal exists");
    upsert_organization_membership(
        &pool,
        &organization_a.id,
        &manager_a.id,
        "active",
        None,
        Some("admin"),
    )
    .await
    .expect("activate Tenant A manager");
    upsert_organization_membership(
        &pool,
        &organization_b.id,
        &manager_b.id,
        "active",
        None,
        Some("admin"),
    )
    .await
    .expect("activate Tenant B manager");

    let platform_device = create_device(
        &pool,
        CreateDeviceParams {
            device_id: &format!("k3-machine-platform-device-{suffix}"),
            display_name: "K3 platform device",
            organization_id: None,
        },
    )
    .await
    .expect("create platform device");
    let device_a = create_device_as_organization_manager(
        &pool,
        &organization_a.id,
        &manager_a.id,
        CreateDeviceParams {
            device_id: &format!("k3-machine-device-a-{suffix}"),
            display_name: "K3 Tenant A device",
            organization_id: Some(&organization_a.id),
        },
    )
    .await
    .expect("create Tenant A device");
    let device_b = create_device_as_organization_manager(
        &pool,
        &organization_b.id,
        &manager_b.id,
        CreateDeviceParams {
            device_id: &format!("k3-machine-device-b-{suffix}"),
            display_name: "K3 Tenant B device",
            organization_id: Some(&organization_b.id),
        },
    )
    .await
    .expect("create Tenant B device");

    let (platform_devices, platform_has_more) = list_devices_in_scope_page(&pool, None, 50, 0)
        .await
        .expect("Global platform device page");
    assert!(!platform_has_more);
    assert!(platform_devices
        .iter()
        .any(|device| device.principal_id == platform_device.principal_id));
    assert!(!platform_devices
        .iter()
        .any(|device| device.principal_id == device_a.principal_id));
    assert!(!platform_devices
        .iter()
        .any(|device| device.principal_id == device_b.principal_id));
    assert_eq!(
        get_device_in_scope(&pool, None, &platform_device.device_id)
            .await
            .expect("Global platform device lookup")
            .expect("platform device exists")
            .principal_id,
        platform_device.principal_id
    );

    let (tenant_a_devices, tenant_a_has_more) = list_devices_in_verified_scope_page(
        &pool,
        Some(&manager_a.id),
        Some(&organization_a.id),
        50,
        0,
    )
    .await
    .expect("Tenant A device page");
    assert!(!tenant_a_has_more);
    assert_eq!(tenant_a_devices.len(), 1);
    assert_eq!(tenant_a_devices[0].principal_id, device_a.principal_id);
    assert_eq!(
        get_device_in_verified_scope(
            &pool,
            Some(&manager_a.id),
            Some(&organization_a.id),
            &device_a.device_id,
        )
        .await
        .expect("Tenant A device lookup")
        .expect("Tenant A device exists")
        .principal_id,
        device_a.principal_id
    );
    assert!(
        list_devices_in_verified_scope_page(
            &pool,
            Some(&manager_a.id),
            Some(&organization_b.id),
            50,
            0
        )
        .await
        .is_err(),
        "cross-Tenant device listing must fail"
    );
    assert!(
        get_device_in_verified_scope(
            &pool,
            Some(&manager_a.id),
            Some(&organization_b.id),
            &device_b.device_id,
        )
        .await
        .is_err(),
        "cross-Tenant device lookup must fail"
    );
    assert_pool_scope_is_clear(&pool).await;

    let allowed_scopes = vec!["machine.read".to_string()];
    let allowed_audiences = vec!["admin-backend".to_string()];
    let platform_credential = create_machine_credential(
        &pool,
        CreateMachineCredentialParams {
            principal_id: &platform_device.principal_id,
            organization_id: None,
            created_by_principal_id: None,
            expires_at: None,
            allowed_scopes: &allowed_scopes,
            allowed_audiences: &allowed_audiences,
        },
    )
    .await
    .expect("create platform machine credential");
    let credential_a = create_machine_credential_as_organization_manager(
        &pool,
        &organization_a.id,
        &manager_a.id,
        CreateMachineCredentialParams {
            principal_id: &device_a.principal_id,
            organization_id: Some(&organization_a.id),
            created_by_principal_id: Some(&manager_a.id),
            expires_at: None,
            allowed_scopes: &allowed_scopes,
            allowed_audiences: &allowed_audiences,
        },
    )
    .await
    .expect("create Tenant A machine credential");
    let credential_b = create_machine_credential_as_organization_manager(
        &pool,
        &organization_b.id,
        &manager_b.id,
        CreateMachineCredentialParams {
            principal_id: &device_b.principal_id,
            organization_id: Some(&organization_b.id),
            created_by_principal_id: Some(&manager_b.id),
            expires_at: None,
            allowed_scopes: &allowed_scopes,
            allowed_audiences: &allowed_audiences,
        },
    )
    .await
    .expect("create Tenant B machine credential");

    let (global_credentials, global_has_more) =
        list_machine_credentials_in_scope_page(&pool, &platform_device.principal_id, None, 50, 0)
            .await
            .expect("Global platform credential page");
    assert!(!global_has_more);
    assert_eq!(global_credentials.len(), 1);
    assert_eq!(
        global_credentials[0].key_id,
        platform_credential.credential.key_id
    );

    let (tenant_credentials, tenant_has_more) = list_machine_credentials_in_verified_scope_page(
        &pool,
        Some(&manager_a.id),
        &device_a.principal_id,
        Some(&organization_a.id),
        50,
        0,
    )
    .await
    .expect("Tenant A credential page");
    assert!(!tenant_has_more);
    assert_eq!(tenant_credentials.len(), 1);
    assert_eq!(tenant_credentials[0].key_id, credential_a.credential.key_id);
    assert!(
        list_machine_credentials_in_verified_scope_page(
            &pool,
            Some(&manager_a.id),
            &device_b.principal_id,
            Some(&organization_b.id),
            50,
            0,
        )
        .await
        .is_err(),
        "cross-Tenant credential listing must fail"
    );
    assert_pool_scope_is_clear(&pool).await;

    install_machine_revoke_scope_guard(&pool).await;
    assert!(revoke_machine_credential_in_scope(
        &pool,
        &platform_device.principal_id,
        None,
        &platform_credential.credential.key_id,
        Some("k3 global revoke"),
    )
    .await
    .expect("Global platform credential revoke"));
    assert!(revoke_machine_credential_in_verified_scope(
        &pool,
        Some(&manager_a.id),
        &device_a.principal_id,
        Some(&organization_a.id),
        &credential_a.credential.key_id,
        Some("k3 Tenant revoke"),
    )
    .await
    .expect("Tenant A credential revoke"));
    assert!(
        revoke_machine_credential_in_verified_scope(
            &pool,
            Some(&manager_a.id),
            &device_b.principal_id,
            Some(&organization_b.id),
            &credential_b.credential.key_id,
            None,
        )
        .await
        .is_err(),
        "cross-Tenant credential revoke must fail"
    );
    remove_machine_revoke_scope_guard(&pool).await;
    assert_pool_scope_is_clear(&pool).await;

    sqlx::query("DELETE FROM machine_credentials WHERE key_id = ANY($1)")
        .bind(vec![
            platform_credential.credential.key_id,
            credential_a.credential.key_id,
            credential_b.credential.key_id,
        ])
        .execute(&pool)
        .await
        .expect("clean machine credentials");
    sqlx::query("DELETE FROM principals WHERE id = ANY($1)")
        .bind(vec![
            platform_device.principal_id,
            device_a.principal_id,
            device_b.principal_id,
        ])
        .execute(&pool)
        .await
        .expect("clean machine device Principals");
    sqlx::query("DELETE FROM users WHERE id = ANY($1)")
        .bind(vec![user_a.id, user_b.id])
        .execute(&pool)
        .await
        .expect("clean machine manager users");
    sqlx::query("DELETE FROM organizations WHERE id = ANY($1)")
        .bind(vec![organization_a.id, organization_b.id])
        .execute(&pool)
        .await
        .expect("clean machine organizations");
    sqlx::query("DELETE FROM tenants WHERE id LIKE $1")
        .bind(format!("k3-machine-tenant-%-{suffix}"))
        .execute(&pool)
        .await
        .expect("clean machine Tenants");
    pool.close().await;
}
