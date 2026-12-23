use super::*;

const FIRST_SECRET: &str = "synthetic-initial-provider-secret";
const NEXT_SECRET: &str = "synthetic-replacement-provider-secret";

struct ProjectionFixture {
    pool: PgPool,
    name: String,
    provider: OAuthProvider,
}

// Requires a disposable CI or explicitly isolated local database.
// Only this test's randomly named provider is modified.
#[tokio::test]
#[ignore = "requires explicitly isolated PostgreSQL TEST_DATABASE_URL"]
async fn provider_metadata_and_exchange_revision() {
    let fixture = projection_fixture().await;
    assert_initial_projection(&fixture).await;
    let renamed = rename_projection(&fixture).await;
    let rotated = rotate_projection_secret(&fixture, &renamed).await;
    disable_enable_and_delete_projection(&fixture, &rotated).await;
    fixture.pool.close().await;
}

async fn projection_fixture() -> ProjectionFixture {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("Provider projection acceptance requires TEST_DATABASE_URL");
    let pool = crate::db::init_db_pool(&url)
        .await
        .expect("Connect to isolated provider fixture database");
    crate::db::run_migrations(&pool)
        .await
        .expect("Apply actual SQLx migrations");
    let name = format!("projection-fixture-{}", Uuid::new_v4().simple());
    let provider = create_oauth_provider(
        &pool,
        &name,
        "fixture-client",
        FIRST_SECRET,
        "https://idp.example.test/authorize",
        "https://idp.example.test/token",
        "https://idp.example.test/userinfo",
        "profile",
        "https://keylo.example.test/callback",
        None,
    )
    .await
    .expect("Create only the synthetic provider");
    ProjectionFixture {
        pool,
        name,
        provider,
    }
}

fn assert_metadata(provider: &OAuthProvider) {
    let value = serde_json::to_value(provider).unwrap();
    let expected = [
        "id",
        "name",
        "client_id",
        "authorization_url",
        "token_url",
        "user_info_url",
        "scope",
        "redirect_url",
        "active",
        "created_at",
        "updated_at",
    ];
    let object = value.as_object().unwrap();
    assert_eq!(object.len(), expected.len());
    assert!(expected.iter().all(|field| object.contains_key(*field)));
    assert!(!format!("{provider:?}").contains(FIRST_SECRET));
    assert!(!value.to_string().contains(NEXT_SECRET));
}

async fn assert_initial_projection(fixture: &ProjectionFixture) {
    let provider = &fixture.provider;
    let id = &provider.id;
    assert_metadata(provider);
    let by_name = get_oauth_provider_by_name(&fixture.pool, &fixture.name)
        .await
        .unwrap()
        .unwrap();
    assert_metadata(&by_name);
    let by_id = get_oauth_provider_by_id(&fixture.pool, id)
        .await
        .unwrap()
        .unwrap();
    assert_metadata(&by_id);
    let all = get_all_oauth_providers(&fixture.pool).await.unwrap();
    assert_metadata(all.iter().find(|item| item.id == *id).unwrap());
    assert!(
        get_oauth_provider_exchange_secret(&fixture.pool, provider, None)
            .await
            .unwrap()
            .unwrap()
            .expose()
            == FIRST_SECRET
    );
}

async fn rename_projection(fixture: &ProjectionFixture) -> OAuthProvider {
    let provider = &fixture.provider;
    let renamed = update_oauth_provider(
        &fixture.pool,
        &provider.id,
        None,
        None,
        None,
        None,
        None,
        None,
        Some("profile email"),
        None,
        None,
        None,
    )
    .await
    .unwrap()
    .unwrap();
    assert_metadata(&renamed);
    assert!(renamed.updated_at > provider.updated_at);
    assert!(
        get_oauth_provider_exchange_secret(&fixture.pool, provider, None)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        get_oauth_provider_exchange_secret(&fixture.pool, &renamed, None)
            .await
            .unwrap()
            .unwrap()
            .expose()
            == FIRST_SECRET
    );
    renamed
}

async fn rotate_projection_secret(
    fixture: &ProjectionFixture,
    renamed: &OAuthProvider,
) -> OAuthProvider {
    let rotated = update_oauth_provider(
        &fixture.pool,
        &fixture.provider.id,
        None,
        None,
        Some(NEXT_SECRET),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap()
    .unwrap();
    assert_metadata(&rotated);
    assert!(
        get_oauth_provider_exchange_secret(&fixture.pool, renamed, None)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        get_oauth_provider_exchange_secret(&fixture.pool, &rotated, None)
            .await
            .unwrap()
            .unwrap()
            .expose()
            == NEXT_SECRET
    );
    rotated
}

async fn disable_enable_and_delete_projection(
    fixture: &ProjectionFixture,
    rotated: &OAuthProvider,
) {
    let disabled = update_oauth_provider(
        &fixture.pool,
        &fixture.provider.id,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(false),
        None,
    )
    .await
    .unwrap()
    .unwrap();
    assert_metadata(&disabled);
    assert!(get_oauth_provider_by_name(&fixture.pool, &fixture.name)
        .await
        .unwrap()
        .is_none());
    assert!(
        get_oauth_provider_exchange_secret(&fixture.pool, rotated, None)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        get_oauth_provider_exchange_secret(&fixture.pool, &disabled, None)
            .await
            .unwrap()
            .is_none()
    );
    let enabled = update_oauth_provider(
        &fixture.pool,
        &fixture.provider.id,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(true),
        None,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        get_oauth_provider_exchange_secret(&fixture.pool, &enabled, None)
            .await
            .unwrap()
            .unwrap()
            .expose()
            == NEXT_SECRET
    );
    assert!(
        get_oauth_provider_exchange_secret(&fixture.pool, rotated, None)
            .await
            .unwrap()
            .is_none()
    );
    assert!(delete_oauth_provider(&fixture.pool, &fixture.provider.id)
        .await
        .unwrap());
    assert!(
        get_oauth_provider_exchange_secret(&fixture.pool, &enabled, None)
            .await
            .unwrap()
            .is_none()
    );
}
