//! K3 identity legacy-pool scope acceptance.
//!
//! The compatibility identity-source helpers are still used by public OIDC
//! discovery and callback paths. They must choose Global or source Tenant
//! scope explicitly and must clear transaction-local settings before a pool
//! connection is reused.

use keylo::db::{
    create_external_user_mapping_scoped, create_identity_source_scoped,
    create_user_with_email_verified_as_class, get_active_identity_source_by_name,
    get_identity_source, get_principal_by_ref, identity_source_login_organization, init_db_pool,
    list_identity_sources, list_identity_sources_page, list_linked_oidc_identity_sources,
    list_oidc_identity_source_links, run_migrations, upsert_organization_membership,
    CreateIdentitySourceParams,
};
use keylo::models::Organization;
use serde_json::json;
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
    let tenant_id = format!("k3-identity-legacy-tenant-{label}-{suffix}");
    let tenant_slug = tenant_id.clone();
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(&tenant_slug)
    .bind(format!("K3 identity legacy Tenant {label}"))
    .execute(pool)
    .await
    .expect("create isolated identity Tenant");

    sqlx::query_as::<_, Organization>(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'internal', 'active', $4)
         RETURNING id, slug, name, kind, status, created_at, updated_at",
    )
    .bind(format!("k3-identity-legacy-org-{label}-{suffix}"))
    .bind(format!("k3-identity-legacy-org-{label}-{suffix}"))
    .bind(format!("K3 identity legacy Organization {label}"))
    .bind(tenant_id)
    .fetch_one(pool)
    .await
    .expect("create isolated identity organization")
}

fn source_params<'a>(
    name: &'a str,
    organization_id: Option<&'a str>,
    active: bool,
    config: &'a serde_json::Value,
    claim_mapping: &'a serde_json::Value,
) -> CreateIdentitySourceParams<'a> {
    CreateIdentitySourceParams {
        name,
        source_type: "oidc_upstream",
        display_name: "K3 identity legacy source",
        description: None,
        config,
        claim_mapping,
        jit_enabled: true,
        auto_link_enabled: true,
        active,
        allowed_user_class: "internal_employee",
        organization_strategy: if organization_id.is_some() {
            "fixed"
        } else {
            "none"
        },
        organization_id,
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
    assert!(scope.is_none(), "identity scope must clear after commit");
    assert!(
        tenant.is_none(),
        "identity Tenant setting must clear after commit"
    );
    transaction
        .commit()
        .await
        .expect("commit scope cleanup check");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn identity_legacy_pool_helpers_keep_global_and_source_tenant_boundaries() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization_a = create_isolated_organization(&pool, &suffix, "a").await;
    let organization_b = create_isolated_organization(&pool, &suffix, "b").await;
    let config = json!({
        "issuer": "https://idp.example.test/",
        "client_id": "k3-identity-legacy-client",
        "client_secret": "k3-identity-legacy-secret",
        "redirect_uri": "https://keylo.example.test/callback"
    });
    let claim_mapping = json!({});

    let user_a = create_user_with_email_verified_as_class(
        &pool,
        &format!("k3-identity-legacy-user-a-{suffix}"),
        &format!("k3-identity-legacy-user-a-{suffix}@example.test"),
        None,
        false,
        "internal_employee",
    )
    .await
    .expect("create identity legacy user A");
    let user_b = create_user_with_email_verified_as_class(
        &pool,
        &format!("k3-identity-legacy-user-b-{suffix}"),
        &format!("k3-identity-legacy-user-b-{suffix}@example.test"),
        None,
        false,
        "internal_employee",
    )
    .await
    .expect("create identity legacy user B");
    let principal_a = get_principal_by_ref(&pool, "user", &user_a.id)
        .await
        .expect("read identity legacy principal A")
        .expect("identity legacy principal A must exist");
    let principal_b = get_principal_by_ref(&pool, "user", &user_b.id)
        .await
        .expect("read identity legacy principal B")
        .expect("identity legacy principal B must exist");
    upsert_organization_membership(
        &pool,
        &organization_a.id,
        &principal_a.id,
        "active",
        None,
        Some("owner"),
    )
    .await
    .expect("activate identity legacy Tenant A membership");
    upsert_organization_membership(
        &pool,
        &organization_b.id,
        &principal_b.id,
        "active",
        None,
        Some("owner"),
    )
    .await
    .expect("activate identity legacy Tenant B membership");

    let platform_source = create_identity_source_scoped(
        &pool,
        None,
        None,
        source_params(
            &format!("k3-identity-legacy-platform-{suffix}"),
            None,
            true,
            &config,
            &claim_mapping,
        ),
    )
    .await
    .expect("create platform identity source");
    let source_a = create_identity_source_scoped(
        &pool,
        Some(&principal_a.id),
        Some(&organization_a.id),
        source_params(
            &format!("k3-identity-legacy-a-{suffix}"),
            Some(&organization_a.id),
            true,
            &config,
            &claim_mapping,
        ),
    )
    .await
    .expect("create Tenant A identity source");
    let source_b = create_identity_source_scoped(
        &pool,
        Some(&principal_b.id),
        Some(&organization_b.id),
        source_params(
            &format!("k3-identity-legacy-b-{suffix}"),
            Some(&organization_b.id),
            true,
            &config,
            &claim_mapping,
        ),
    )
    .await
    .expect("create Tenant B identity source");
    let inactive_source = create_identity_source_scoped(
        &pool,
        Some(&principal_a.id),
        Some(&organization_a.id),
        source_params(
            &format!("k3-identity-legacy-inactive-{suffix}"),
            Some(&organization_a.id),
            false,
            &config,
            &claim_mapping,
        ),
    )
    .await
    .expect("create inactive identity source");

    let provider_a = format!("oidc_upstream:{}", source_a.id);
    let provider_b = format!("oidc_upstream:{}", source_b.id);
    create_external_user_mapping_scoped(
        &pool,
        &source_a,
        &provider_a,
        "identity-legacy-subject-a",
        &user_a.id,
        None,
    )
    .await
    .expect("create Tenant A identity mapping");
    create_external_user_mapping_scoped(
        &pool,
        &source_b,
        &provider_b,
        "identity-legacy-subject-b",
        &user_b.id,
        None,
    )
    .await
    .expect("create Tenant B identity mapping");

    let (page, has_more) = list_identity_sources_page(&pool, 50, 0)
        .await
        .expect("list identity sources through Global compatibility scope");
    assert!(!has_more);
    assert!(page.iter().any(|source| source.id == platform_source.id));
    assert!(page.iter().any(|source| source.id == source_a.id));
    assert!(page.iter().any(|source| source.id == source_b.id));
    assert_pool_scope_is_clear(&pool).await;

    let all_sources = list_identity_sources(&pool)
        .await
        .expect("list all identity sources through Global compatibility scope");
    assert!(all_sources.iter().any(|source| source.id == source_a.id));
    assert_pool_scope_is_clear(&pool).await;

    let loaded_a = get_identity_source(&pool, &source_a.id)
        .await
        .expect("load Tenant A source through public lookup")
        .expect("Tenant A source must exist");
    assert_eq!(
        loaded_a.organization_id.as_deref(),
        Some(organization_a.id.as_str())
    );
    assert_pool_scope_is_clear(&pool).await;

    assert!(
        get_active_identity_source_by_name(&pool, &inactive_source.name)
            .await
            .expect("inactive source lookup must complete")
            .is_none()
    );
    assert_pool_scope_is_clear(&pool).await;

    let linked_a = list_linked_oidc_identity_sources(&pool, &user_a.id)
        .await
        .expect("list user links through derived Tenant scope");
    assert_eq!(linked_a.len(), 1);
    assert_eq!(linked_a[0].source_id, source_a.id);
    assert_pool_scope_is_clear(&pool).await;

    let source_links_a = list_oidc_identity_source_links(&pool, &source_a.id)
        .await
        .expect("list source links through source Tenant scope");
    assert_eq!(source_links_a.len(), 1);
    assert_eq!(source_links_a[0].user_id, user_a.id);
    assert_pool_scope_is_clear(&pool).await;

    let source_links_b = list_oidc_identity_source_links(&pool, &source_b.id)
        .await
        .expect("list second source links through source Tenant scope");
    assert_eq!(source_links_b.len(), 1);
    assert_eq!(source_links_b[0].user_id, user_b.id);
    assert_pool_scope_is_clear(&pool).await;

    assert_eq!(
        identity_source_login_organization(&pool, &source_a, &user_a.id)
            .await
            .expect("resolve Tenant A identity login organization"),
        Some(organization_a.id.clone())
    );
    assert_eq!(
        identity_source_login_organization(&pool, &source_a, &user_b.id)
            .await
            .expect("cross-Tenant identity login lookup must complete"),
        None
    );
    assert_pool_scope_is_clear(&pool).await;

    sqlx::query("DELETE FROM external_user_mappings WHERE provider = ANY($1)")
        .bind(vec![provider_a, provider_b])
        .execute(&pool)
        .await
        .expect("clean identity legacy mappings");
    sqlx::query("DELETE FROM identity_sources WHERE id = ANY($1)")
        .bind(vec![
            platform_source.id,
            source_a.id,
            source_b.id,
            inactive_source.id,
        ])
        .execute(&pool)
        .await
        .expect("clean identity legacy sources");
    sqlx::query("DELETE FROM users WHERE id = ANY($1)")
        .bind(vec![user_a.id, user_b.id])
        .execute(&pool)
        .await
        .expect("clean identity legacy users");
    sqlx::query("DELETE FROM organizations WHERE id = ANY($1)")
        .bind(vec![organization_a.id.clone(), organization_b.id.clone()])
        .execute(&pool)
        .await
        .expect("clean identity legacy organizations");
    sqlx::query("DELETE FROM tenants WHERE id LIKE $1")
        .bind(format!("k3-identity-legacy-tenant-%-{suffix}"))
        .execute(&pool)
        .await
        .expect("clean identity legacy Tenants");
    pool.close().await;
}
