//! K3 public OIDC callback transaction Tenant scope acceptance.
//!
//! The test exercises the one-time state store against a Tenant-scoped
//! identity source. It does not contact an external IdP and does not claim a
//! complete browser callback or RLS policy rollout.

use keylo::db::{
    consume_oidc_upstream_authorization, create_identity_source,
    create_oidc_upstream_authorization, init_db_pool, invalidate_oidc_upstream_authorizations,
    run_migrations, CreateIdentitySourceParams,
};
use keylo::models::new_oidc_upstream_authorization_state;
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

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn public_oidc_callback_state_is_consumed_once_inside_source_scope() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let source = create_identity_source(
        &pool,
        CreateIdentitySourceParams {
            name: &format!("k3-callback-source-{suffix}"),
            source_type: "oidc_upstream",
            display_name: "K3 callback source",
            description: None,
            config: &json!({
                "issuer": "https://idp.example.test/",
                "client_id": "k3-callback-client",
                "client_secret": "k3-callback-secret",
                "redirect_uri": "https://keylo.example.test/callback"
            }),
            claim_mapping: &json!({}),
            jit_enabled: true,
            auto_link_enabled: true,
            active: true,
            allowed_user_class: "internal_employee",
            organization_strategy: "fixed",
            organization_id: Some("org-internal"),
        },
    )
    .await
    .expect("create Tenant-scoped identity source");
    let authorization = new_oidc_upstream_authorization_state();
    create_oidc_upstream_authorization(
        &pool,
        &source.id,
        &authorization,
        "encrypted-k3-verifier",
        chrono::Utc::now().timestamp() + 300,
    )
    .await
    .expect("create scoped OIDC authorization state");

    let consumed = consume_oidc_upstream_authorization(&pool, &authorization.state)
        .await
        .expect("consume scoped OIDC authorization state")
        .expect("first callback must consume state");
    assert_eq!(consumed.source_id, source.id);
    assert!(
        consume_oidc_upstream_authorization(&pool, &authorization.state)
            .await
            .expect("replay lookup must succeed")
            .is_none(),
        "callback state must not be replayable"
    );

    let second = new_oidc_upstream_authorization_state();
    create_oidc_upstream_authorization(
        &pool,
        &source.id,
        &second,
        "encrypted-k3-verifier-2",
        chrono::Utc::now().timestamp() + 300,
    )
    .await
    .expect("create second scoped OIDC authorization state");
    assert_eq!(
        invalidate_oidc_upstream_authorizations(&pool, &source.id)
            .await
            .expect("invalidate source states"),
        1
    );
    assert!(
        consume_oidc_upstream_authorization(&pool, &second.state)
            .await
            .expect("invalidated callback lookup must succeed")
            .is_none(),
        "source reconfiguration must invalidate unconsumed state"
    );

    sqlx::query("DELETE FROM identity_sources WHERE id = $1")
        .bind(&source.id)
        .execute(&pool)
        .await
        .expect("clean callback identity source");
    pool.close().await;
}
