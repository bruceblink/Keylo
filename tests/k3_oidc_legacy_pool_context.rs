//! K3 OIDC legacy pool scope acceptance.
//!
//! Public OIDC lookups derive their source Tenant from the client or
//! authorization code inside one transaction. Platform rows use explicit
//! Global scope. The test also guards authorization-code writes and checks
//! that transaction-local scope does not survive pool reuse.

use chrono::Utc;
use keylo::db::{
    consume_authorization_code, consume_authorization_code_for_client, create_authorization_code,
    create_oidc_client, create_oidc_client_as_organization_manager, create_organization,
    create_user, get_active_authorization_code, get_oidc_client, get_oidc_client_in_organization,
    get_oidc_client_secret_hash, get_principal_by_ref, init_db_pool,
    list_oidc_clients_in_organization, oidc_client_context_is_active,
    oidc_client_user_context_is_active, run_migrations, set_organization_status, set_user_class,
    upsert_organization_membership,
};
use keylo::models::{
    CreateOidcClientRequest, OidcAuthorizationCode, Organization, ORGANIZATION_STATUS_DISABLED,
    USER_CLASS_INTERNAL_EMPLOYEE,
};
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

async fn create_isolated_organization(
    pool: &PgPool,
    suffix: &str,
    label: &str,
) -> (Organization, String) {
    let tenant_id = format!("k3-oidc-legacy-tenant-{label}-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(&tenant_id)
    .bind(format!("K3 OIDC legacy Tenant {label}"))
    .execute(pool)
    .await
    .expect("create isolated OIDC Tenant");
    let organization = sqlx::query_as::<_, Organization>(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)
         RETURNING id, slug, name, kind, status, created_at, updated_at",
    )
    .bind(format!("k3-oidc-legacy-org-{label}-{suffix}"))
    .bind(format!("k3-oidc-legacy-org-{label}-{suffix}"))
    .bind(format!("K3 OIDC legacy Organization {label}"))
    .bind(&tenant_id)
    .fetch_one(pool)
    .await
    .expect("create isolated OIDC organization");
    (organization, tenant_id)
}

fn oidc_request(client_id: String, secret: &str) -> CreateOidcClientRequest {
    CreateOidcClientRequest {
        client_id,
        client_secret: Some(secret.to_string()),
        name: "K3 OIDC legacy client".to_string(),
        description: None,
        client_type: "confidential".to_string(),
        redirect_uris: vec!["https://client.example.test/callback".to_string()],
        grant_types: None,
        scopes: None,
    }
}

fn authorization(
    client_id: &str,
    organization_id: Option<&str>,
    user_id: &str,
    nonce: &str,
) -> OidcAuthorizationCode {
    OidcAuthorizationCode {
        client_id: client_id.to_string(),
        organization_id: organization_id.map(str::to_string),
        user_id: user_id.to_string(),
        redirect_uri: "https://client.example.test/callback".to_string(),
        scopes: vec!["openid".to_string(), "profile".to_string()],
        nonce: Some(nonce.to_string()),
        code_challenge: "a".repeat(43),
        expires_at: Utc::now().timestamp() + 300,
    }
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
        "OIDC scope must clear after transaction commit"
    );
    assert!(
        tenant.is_none(),
        "OIDC Tenant setting must clear after commit"
    );
    transaction
        .commit()
        .await
        .expect("commit scope cleanup check");
}

async fn install_code_scope_guard(pool: &PgPool) {
    sqlx::query(
        r#"
        CREATE OR REPLACE FUNCTION k3_require_oidc_code_scope()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $function$
        DECLARE
            expected_tenant_id TEXT;
        BEGIN
            IF NEW.organization_id IS NULL THEN
                IF current_setting('keylo.scope', true) IS DISTINCT FROM 'global'
                   OR NULLIF(current_setting('keylo.tenant_id', true), '') IS NOT NULL THEN
                    RAISE EXCEPTION 'k3_oidc_code_global_scope_required';
                END IF;
                RETURN NEW;
            END IF;

            SELECT tenant_id INTO expected_tenant_id
            FROM organizations
            WHERE id = NEW.organization_id;
            IF current_setting('keylo.scope', true) IS DISTINCT FROM 'tenant'
               OR current_setting('keylo.tenant_id', true) IS DISTINCT FROM expected_tenant_id THEN
                RAISE EXCEPTION 'k3_oidc_code_tenant_scope_required';
            END IF;
            RETURN NEW;
        END;
        $function$
        "#,
    )
    .execute(pool)
    .await
    .expect("create OIDC code scope guard function");
    sqlx::query("DROP TRIGGER IF EXISTS k3_oidc_code_scope ON oidc_authorization_codes")
        .execute(pool)
        .await
        .expect("drop old OIDC code scope guard");
    sqlx::query(
        "CREATE TRIGGER k3_oidc_code_scope
         BEFORE INSERT OR UPDATE OF organization_id ON oidc_authorization_codes
         FOR EACH ROW EXECUTE FUNCTION k3_require_oidc_code_scope()",
    )
    .execute(pool)
    .await
    .expect("create OIDC code scope guard");
}

async fn remove_code_scope_guard(pool: &PgPool) {
    sqlx::query("DROP TRIGGER IF EXISTS k3_oidc_code_scope ON oidc_authorization_codes")
        .execute(pool)
        .await
        .expect("drop OIDC code scope guard");
    sqlx::query("DROP FUNCTION IF EXISTS k3_require_oidc_code_scope()")
        .execute(pool)
        .await
        .expect("drop OIDC code scope guard function");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn oidc_legacy_pool_paths_keep_global_and_source_tenant_boundaries() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    install_code_scope_guard(&pool).await;

    let organization_a = create_organization(
        &pool,
        &format!("k3-oidc-legacy-a-{suffix}"),
        "K3 OIDC legacy A",
        "customer",
    )
    .await
    .expect("create OIDC organization A");
    let (organization_b, organization_b_tenant_id) =
        create_isolated_organization(&pool, &suffix, "b").await;

    let user_a = create_user(
        &pool,
        &format!("k3-oidc-user-a-{suffix}"),
        &format!("k3-oidc-user-a-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create OIDC user A");
    let user_b = create_user(
        &pool,
        &format!("k3-oidc-user-b-{suffix}"),
        &format!("k3-oidc-user-b-{suffix}@example.test"),
        None,
    )
    .await
    .expect("create OIDC user B");
    for user in [&user_a, &user_b] {
        set_user_class(
            &pool,
            &user.id,
            USER_CLASS_INTERNAL_EMPLOYEE,
            Some("k3 OIDC legacy scope"),
        )
        .await
        .expect("classify OIDC user")
        .expect("OIDC user must exist");
    }
    let principal_a = get_principal_by_ref(&pool, "user", &user_a.id)
        .await
        .expect("read OIDC principal A")
        .expect("OIDC principal A must exist");
    let principal_b = get_principal_by_ref(&pool, "user", &user_b.id)
        .await
        .expect("read OIDC principal B")
        .expect("OIDC principal B must exist");
    for (organization, principal) in [
        (&organization_a, &principal_a),
        (&organization_b, &principal_b),
    ] {
        upsert_organization_membership(
            &pool,
            &organization.id,
            &principal.id,
            "active",
            None,
            Some("owner"),
        )
        .await
        .expect("create OIDC manager membership");
    }

    let client_a_id = format!("k3-oidc-legacy-client-a-{suffix}");
    let client_b_id = format!("k3-oidc-legacy-client-b-{suffix}");
    let platform_client_id = format!("k3-oidc-legacy-platform-{suffix}");
    create_oidc_client_as_organization_manager(
        &pool,
        &organization_a.id,
        &principal_a.id,
        &oidc_request(client_a_id.clone(), "K3-OIDC-A-Secret-123456"),
    )
    .await
    .expect("create OIDC client A");
    create_oidc_client_as_organization_manager(
        &pool,
        &organization_b.id,
        &principal_b.id,
        &oidc_request(client_b_id.clone(), "K3-OIDC-B-Secret-123456"),
    )
    .await
    .expect("create OIDC client B");
    create_oidc_client(
        &pool,
        &oidc_request(platform_client_id.clone(), "K3-OIDC-Platform-Secret-123456"),
    )
    .await
    .expect("create platform OIDC client");

    let client_a = get_oidc_client(&pool, &client_a_id)
        .await
        .expect("read OIDC client A")
        .expect("OIDC client A must exist");
    assert_eq!(
        client_a.organization_id.as_deref(),
        Some(organization_a.id.as_str())
    );
    let secret_a = get_oidc_client_secret_hash(&pool, &client_a_id)
        .await
        .expect("read OIDC client A secret context")
        .expect("OIDC client A secret context must exist");
    assert_eq!(
        secret_a.organization_id.as_deref(),
        Some(organization_a.id.as_str())
    );
    assert!(oidc_client_context_is_active(&pool, &client_a_id)
        .await
        .expect("check OIDC client A active context"));
    assert!(oidc_client_user_context_is_active(
        &pool,
        &client_a_id,
        &user_a.id,
        Some(&organization_a.id),
    )
    .await
    .expect("check OIDC client A user context"));
    assert!(!oidc_client_user_context_is_active(
        &pool,
        &client_a_id,
        &user_b.id,
        Some(&organization_a.id),
    )
    .await
    .expect("cross-Tenant OIDC user context must complete"));
    assert!(
        get_oidc_client_in_organization(&pool, &organization_b.id, &client_a_id)
            .await
            .expect("cross-Tenant OIDC client lookup must complete")
            .is_none()
    );
    let listed_a = list_oidc_clients_in_organization(&pool, &organization_a.id)
        .await
        .expect("list OIDC clients in organization A");
    assert!(listed_a
        .iter()
        .any(|client| client.client_id == client_a_id));
    assert!(get_oidc_client(&pool, &platform_client_id)
        .await
        .expect("read platform OIDC client")
        .is_some());

    let code_a = format!("k3-oidc-legacy-code-a-{suffix}");
    create_authorization_code(
        &pool,
        &code_a,
        &authorization(
            &client_a_id,
            Some(&organization_a.id),
            &user_a.id,
            "nonce-a",
        ),
    )
    .await
    .expect("create Tenant A authorization code");
    let active_a = get_active_authorization_code(&pool, &code_a)
        .await
        .expect("read Tenant A authorization code")
        .expect("Tenant A authorization code must be active");
    assert_eq!(
        active_a.organization_id.as_deref(),
        Some(organization_a.id.as_str())
    );
    assert!(consume_authorization_code_for_client(
        &pool,
        &code_a,
        &client_a_id,
        Some(&organization_b.id),
    )
    .await
    .expect("cross-Tenant code consume must complete")
    .is_none());
    assert!(consume_authorization_code_for_client(
        &pool,
        &code_a,
        &client_a_id,
        Some(&organization_a.id),
    )
    .await
    .expect("consume Tenant A authorization code")
    .is_some());

    let code_b = format!("k3-oidc-legacy-code-b-{suffix}");
    create_authorization_code(
        &pool,
        &code_b,
        &authorization(
            &client_b_id,
            Some(&organization_b.id),
            &user_b.id,
            "nonce-b",
        ),
    )
    .await
    .expect("create Tenant B authorization code");
    assert_eq!(
        consume_authorization_code(&pool, &code_b)
            .await
            .expect("consume Tenant B authorization code")
            .expect("Tenant B authorization code must be active")
            .organization_id
            .as_deref(),
        Some(organization_b.id.as_str())
    );

    let platform_code = format!("k3-oidc-legacy-code-platform-{suffix}");
    create_authorization_code(
        &pool,
        &platform_code,
        &authorization(&platform_client_id, None, &user_a.id, "nonce-platform"),
    )
    .await
    .expect("create platform authorization code");
    assert_eq!(
        get_active_authorization_code(&pool, &platform_code)
            .await
            .expect("read platform authorization code")
            .expect("platform authorization code must be active")
            .organization_id,
        None
    );

    assert!(consume_authorization_code_for_client(
        &pool,
        "k3-oidc-legacy-code-unknown",
        &client_a_id,
        Some("k3-oidc-legacy-unknown-organization"),
    )
    .await
    .expect("unknown organization code consume must complete")
    .is_none());
    let inactive_organization = create_organization(
        &pool,
        &format!("k3-oidc-legacy-inactive-{suffix}"),
        "K3 OIDC legacy inactive",
        "customer",
    )
    .await
    .expect("create inactive OIDC organization");
    set_organization_status(
        &pool,
        &inactive_organization.id,
        ORGANIZATION_STATUS_DISABLED,
    )
    .await
    .expect("disable inactive OIDC organization");
    assert!(consume_authorization_code_for_client(
        &pool,
        "k3-oidc-legacy-code-inactive",
        &client_a_id,
        Some(&inactive_organization.id),
    )
    .await
    .expect("inactive organization code consume must complete")
    .is_none());

    assert_pool_scope_is_clear(&pool).await;

    remove_code_scope_guard(&pool).await;
    sqlx::query("DELETE FROM oidc_authorization_codes WHERE client_id = ANY($1)")
        .bind(vec![
            client_a_id.clone(),
            client_b_id.clone(),
            platform_client_id.clone(),
        ])
        .execute(&pool)
        .await
        .expect("clean OIDC authorization codes");
    sqlx::query("DELETE FROM oidc_clients WHERE client_id = ANY($1)")
        .bind(vec![client_a_id, client_b_id, platform_client_id])
        .execute(&pool)
        .await
        .expect("clean OIDC clients");
    sqlx::query("DELETE FROM users WHERE id = ANY($1)")
        .bind(vec![user_a.id, user_b.id])
        .execute(&pool)
        .await
        .expect("clean OIDC users");
    sqlx::query("DELETE FROM organizations WHERE id = ANY($1)")
        .bind(vec![
            organization_a.id,
            organization_b.id,
            inactive_organization.id,
        ])
        .execute(&pool)
        .await
        .expect("clean OIDC organizations");
    sqlx::query("DELETE FROM tenants WHERE id = $1")
        .bind(organization_b_tenant_id)
        .execute(&pool)
        .await
        .expect("clean isolated OIDC Tenant");
    pool.close().await;
}
