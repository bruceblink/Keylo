//! K3 identity-source administration Tenant/Global scope acceptance.
//!
//! The test uses real PostgreSQL transactions. It verifies that an identity
//! source fixed to one Organization cannot be read through another Tenant.

use chrono::Utc;
use keylo::db::{
    create_external_user_mapping, create_identity_source_scoped, create_refresh_session,
    create_user, ensure_identity_source_membership_scoped, get_external_user_mapping_scoped,
    get_principal_by_ref, identity_source_login_organization_scoped, init_db_pool,
    list_identity_sources_scoped, list_linked_oidc_identity_sources_scoped, run_migrations,
    unlink_external_user_mapping_and_revoke_sessions_scoped, update_identity_source,
    upsert_organization_membership, CreateIdentitySourceParams, CreateRefreshSessionParams,
    ExternalIdentityUnlinkAudit, UpdateIdentitySourceParams,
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

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn identity_source_user_links_and_update_use_verified_scope() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let config = json!({
        "issuer": "https://idp.example.test/",
        "client_id": "k3-link-client",
        "client_secret": "k3-link-secret",
        "redirect_uri": "https://keylo.example.test/callback"
    });
    let claim_mapping = json!({});
    let username = format!("k3-link-user-{suffix}");
    let user = create_user(
        &pool,
        &username,
        &format!("{username}@example.test"),
        Some("K3-Link-Password#123"),
    )
    .await
    .expect("create linked identity user");
    sqlx::query("UPDATE users SET user_class = 'internal_employee' WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .expect("classify linked identity user");
    let principal = get_principal_by_ref(&pool, "user", &user.id)
        .await
        .expect("read linked identity principal")
        .expect("linked identity principal must exist");
    upsert_organization_membership(&pool, "org-internal", &principal.id, "active", None, None)
        .await
        .expect("create linked identity membership");

    let source = create_identity_source_scoped(
        &pool,
        Some(&principal.id),
        Some("org-internal"),
        source_params(
            &format!("k3-link-source-{suffix}"),
            Some("org-internal"),
            &config,
            &claim_mapping,
        ),
    )
    .await
    .expect("create linked identity source");
    let provider = format!("oidc_upstream:{}", source.id);
    create_external_user_mapping(&pool, &provider, "auth0|github-k3-user", &user.id, None)
        .await
        .expect("create linked identity mapping");
    let session_id = format!("k3-link-session-{suffix}");
    create_refresh_session(
        &pool,
        CreateRefreshSessionParams {
            session_id: &session_id,
            principal_id: &principal.id,
            client_id: &provider,
            organization_id: Some("org-internal"),
            refresh_token_id: &format!("k3-link-token-{suffix}"),
            refresh_token: &format!("k3-link-refresh-{suffix}"),
            access_jti: &format!("k3-link-access-{suffix}"),
            login_ip: None,
            user_agent: Some("k3-identity-source-path"),
            expires_at: Utc::now().timestamp() + 3_600,
        },
    )
    .await
    .expect("create identity-source refresh session");

    let linked = list_linked_oidc_identity_sources_scoped(&pool, &user.id)
        .await
        .expect("list linked identity sources in user scope");
    assert!(linked.iter().any(|item| item.source_id == source.id));

    let updated = update_identity_source(
        &pool,
        UpdateIdentitySourceParams {
            id: &source.id,
            display_name: Some("Updated K3 Link Source"),
            description: None,
            config: None,
            claim_mapping: None,
            jit_enabled: None,
            auto_link_enabled: None,
            active: None,
            allowed_user_class: None,
            organization_strategy: None,
            organization_id: None,
        },
        Some(&principal.id),
        Some(&principal.id),
        Some("org-internal"),
    )
    .await
    .expect("update identity source in verified scope")
    .expect("identity source must exist");
    assert_eq!(updated.display_name, "Updated K3 Link Source");

    assert_eq!(
        unlink_external_user_mapping_and_revoke_sessions_scoped(
            &pool,
            Some(&principal.id),
            Some("org-internal"),
            &provider,
            &user.id,
            ExternalIdentityUnlinkAudit {
                revoke_reason: "upstream_identity_unlinked",
                audit_event: "identity_source.account.unlinked",
                audit_actor: Some(&principal.id),
                audit_detail: Some(&format!("user_id={}; source_id={}", user.id, source.id)),
            },
        )
        .await
        .expect("unlink identity mapping in verified scope"),
        keylo::db::ExternalUserMappingUnlinkResult::Unlinked
    );
    let revoked_reason: Option<String> = sqlx::query_scalar(
        "SELECT revoke_reason FROM refresh_sessions WHERE id = $1 AND revoked_at IS NOT NULL",
    )
    .bind(&session_id)
    .fetch_one(&pool)
    .await
    .expect("read revoked identity-source session");
    assert_eq!(
        revoked_reason.as_deref(),
        Some("upstream_identity_unlinked")
    );
    let audit_tenant_id: String = sqlx::query_scalar(
        "SELECT tenant_id FROM audit_logs
         WHERE event_type = 'identity_source.account.unlinked'
           AND detail LIKE $1
         ORDER BY created_at DESC
         LIMIT 1",
    )
    .bind(format!("%source_id={}%", source.id))
    .fetch_one(&pool)
    .await
    .expect("read scoped identity unlink audit");
    assert_eq!(audit_tenant_id, "tenant-default");

    sqlx::query("DELETE FROM identity_sources WHERE id = $1")
        .bind(&source.id)
        .execute(&pool)
        .await
        .expect("clean linked identity source");
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .expect("clean linked identity user");
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn identity_source_jit_mapping_uses_source_tenant_scope() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let config = json!({
        "issuer": "https://idp.example.test/",
        "client_id": "k3-jit-client",
        "client_secret": "k3-jit-secret",
        "redirect_uri": "https://keylo.example.test/callback"
    });
    let username = format!("k3-jit-user-{suffix}");
    let user = create_user(&pool, &username, &format!("{username}@example.test"), None)
        .await
        .expect("create JIT user");
    sqlx::query("UPDATE users SET user_class = 'internal_employee' WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .expect("classify JIT user");
    let _principal = get_principal_by_ref(&pool, "user", &user.id)
        .await
        .expect("read JIT principal")
        .expect("JIT principal must exist");
    let source = create_identity_source_scoped(
        &pool,
        None,
        None,
        source_params(
            &format!("k3-jit-source-{suffix}"),
            Some("org-internal"),
            &config,
            &json!({}),
        ),
    )
    .await
    .expect("create fixed JIT source in Global maintenance scope");

    ensure_identity_source_membership_scoped(&pool, &source, &user.id)
        .await
        .expect("JIT membership must be created in source Tenant scope");
    assert_eq!(
        identity_source_login_organization_scoped(&pool, &source, &user.id)
            .await
            .expect("read JIT source membership in source scope")
            .as_deref(),
        Some("org-internal")
    );

    let provider = format!("oidc_upstream:{}", source.id);
    let external_subject = format!("auth0|jit-{suffix}");
    let metadata = json!({"source_name": source.name, "email": user.email});
    keylo::db::create_external_user_mapping_scoped(
        &pool,
        &source,
        &provider,
        &external_subject,
        &user.id,
        Some(&metadata),
    )
    .await
    .expect("JIT mapping must be written in source Tenant scope");
    let mapping = get_external_user_mapping_scoped(&pool, &source, &provider, &external_subject)
        .await
        .expect("read JIT mapping in source Tenant scope")
        .expect("JIT mapping must exist");
    assert_eq!(mapping.user_id, user.id);

    sqlx::query("DELETE FROM identity_sources WHERE id = $1")
        .bind(&source.id)
        .execute(&pool)
        .await
        .expect("clean JIT identity source");
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await
        .expect("clean JIT user");
    pool.close().await;
}
