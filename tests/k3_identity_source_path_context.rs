//! K3 identity-source administration Tenant/Global scope acceptance.
//!
//! The test uses real PostgreSQL transactions. It verifies that an identity
//! source fixed to one Organization cannot be read through another Tenant.

use keylo::db::{
    create_identity_source_scoped, create_user, get_principal_by_ref, init_db_pool,
    list_identity_sources_scoped, run_migrations, upsert_organization_membership,
    CreateIdentitySourceParams,
};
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

fn source_params<'a>(
    name: &'a str,
    organization_id: Option<&'a str>,
    config: &'a serde_json::Value,
    claim_mapping: &'a serde_json::Value,
) -> CreateIdentitySourceParams<'a> {
    CreateIdentitySourceParams {
        name,
        source_type: "oidc_upstream",
        display_name: "K3 Tenant OIDC",
        description: None,
        config,
        claim_mapping,
        jit_enabled: true,
        auto_link_enabled: true,
        active: true,
        allowed_user_class: "internal_employee",
        organization_strategy: if organization_id.is_some() {
            "fixed"
        } else {
            "none"
        },
        organization_id,
    }
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn identity_source_admin_paths_require_verified_tenant_or_global_scope() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let config = json!({
        "issuer": "https://idp.example.test/",
        "client_id": "k3-client",
        "client_secret": "k3-secret",
        "redirect_uri": "https://keylo.example.test/callback"
    });
    let claim_mapping = json!({});
    let username = format!("k3-identity-user-{suffix}");
    let user = create_user(&pool, &username, &format!("{username}@example.test"), None)
        .await
        .expect("create identity source user");
    sqlx::query("UPDATE users SET user_class = 'internal_employee' WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .expect("classify identity source user");
    let principal = get_principal_by_ref(&pool, "user", &user.id)
        .await
        .expect("read identity source principal")
        .expect("identity source principal must exist");
    upsert_organization_membership(&pool, "org-internal", &principal.id, "active", None, None)
        .await
        .expect("create identity source Tenant membership");

    let tenant_name = format!("k3-identity-tenant-{suffix}");
    let tenant_source = create_identity_source_scoped(
        &pool,
        Some(&principal.id),
        Some("org-internal"),
        source_params(&tenant_name, Some("org-internal"), &config, &claim_mapping),
    )
    .await
    .expect("create tenant identity source");
    let tenant_sources =
        list_identity_sources_scoped(&pool, Some(&principal.id), Some("org-internal"))
            .await
            .expect("list tenant identity sources");
    assert!(tenant_sources
        .iter()
        .any(|source| source.id == tenant_source.id));

    let other_tenant = format!("k3-identity-other-tenant-{suffix}");
    let other_org = format!("k3-identity-other-org-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status) VALUES ($1, $2, 'K3 Other Tenant', 'active')",
    )
    .bind(&other_tenant)
    .bind(&other_tenant)
    .execute(&pool)
    .await
    .expect("create second Tenant");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, 'K3 Other Organization', 'customer', 'active', $3)",
    )
    .bind(&other_org)
    .bind(&other_org)
    .bind(&other_tenant)
    .execute(&pool)
    .await
    .expect("create second Tenant organization");
    let other_username = format!("k3-identity-other-user-{suffix}");
    let other_user = create_user(
        &pool,
        &other_username,
        &format!("{other_username}@example.test"),
        None,
    )
    .await
    .expect("create second Tenant user");
    let other_principal = get_principal_by_ref(&pool, "user", &other_user.id)
        .await
        .expect("read second Tenant principal")
        .expect("second Tenant principal must exist");
    upsert_organization_membership(&pool, &other_org, &other_principal.id, "active", None, None)
        .await
        .expect("create second Tenant membership");

    let hidden_sources =
        list_identity_sources_scoped(&pool, Some(&other_principal.id), Some(&other_org))
            .await
            .expect("list second Tenant identity sources");
    assert!(!hidden_sources
        .iter()
        .any(|source| source.id == tenant_source.id));

    let global_name = format!("k3-identity-global-{suffix}");
    let global_source = create_identity_source_scoped(
        &pool,
        None,
        None,
        source_params(&global_name, None, &config, &claim_mapping),
    )
    .await
    .expect("create platform identity source in Global scope");
    let global_sources = list_identity_sources_scoped(&pool, None, None)
        .await
        .expect("list platform identity sources");
    assert!(global_sources
        .iter()
        .any(|source| source.id == global_source.id));

    sqlx::query("DELETE FROM identity_sources WHERE id = ANY($1)")
        .bind(vec![tenant_source.id, global_source.id])
        .execute(&pool)
        .await
        .expect("clean identity source rows");
    sqlx::query("DELETE FROM users WHERE id = ANY($1)")
        .bind(vec![user.id, other_user.id])
        .execute(&pool)
        .await
        .expect("clean identity source users");
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&other_org)
        .execute(&pool)
        .await
        .expect("clean second Tenant organization");
    sqlx::query("DELETE FROM tenants WHERE id = $1")
        .bind(&other_tenant)
        .execute(&pool)
        .await
        .expect("clean second Tenant");
    pool.close().await;
}
