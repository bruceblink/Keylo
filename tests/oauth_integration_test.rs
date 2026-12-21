#[cfg(test)]
mod tests {
    use axum_test::TestServer;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use keylo::config::Config;
    use keylo::db;
    use keylo::startup::init_app_router_with_db_and_admin;
    use serde_json::json;
    use sqlx::PgPool;
    use uuid::Uuid;

    const TEST_JWT_PRIVATE_KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCsrVdCePdLh6/8
Xazk597DtrPS2rRHG/T8M9kfIequXrlRaYhwQkHLoGLK0Pn2wBmW5Ep81M3CRHCJ
Jzosqs6MYLfk2fr0Iwra0iBkNQx2vwEWmSZ3KZ4wGGRrlQI45vXOOAA2J6a1I6Ik
t8bV9N21jQ/pYDpI9SyHLvvHutZmyZHp0PGHNainUEddHsUqPUgwNpDsBl+v9fLV
OChsB382RTfX5tSd9s7IqhFROlOoWqdZm6+jRzIpusCYoKda6fxeBPC00E5eZNsV
PDBKbASFOrLTPvInucys4NiXY23e3U+OiZ6hSpWwMSy95HQOkVo34KGFWV0ZgaBv
K79AgyvDAgMBAAECggEAHEvljj+LasWn+aeSIwq6LwE8E5QCUdrLeR63+EmTDxL3
tFciZB7/cDJurgSzyZMuPlNXv4AR3cFgXaFff51X7poU2Hw+Cw7JAxXG+BTXX4gq
Uf0z1/gqc4AzyItpC1ERu8Liif1SbMGTmwfAniQbxtoAXwKFWppOuzJgURkVdE9T
WNd+waklRNBNO7abQBfP/qptyfRgaiGWT8ZNAWvlrwEY3MPcONfb9cvrIj4Oo4wK
MANT/vQOjMkvovtgkDH31WVAWdHWFZc7Weoo0b1edgwgc/pjMUVBXiPj0Ui9YH12
xPFOd3b9jTXmKmt5neXNLHJI9AaRtFXSG88fIGax6QKBgQDuCMhZxElQIgY9HRrz
Un5oQIxJ2AtMDuqW44zyBBwMxVRDaWDj6i2JN8H39KGPqMRNEzTzSYGPxaSRLRpB
1eWtAFpaVIkf02ruCbo9rdsFLaMoJY1SmIwk1AKTZ7GIqB00hlEr83H2Vy/JrWmq
zxYqAVKTakL1TFxokAxzs7th2wKBgQC5tb+4VM835n7r/QMkJeHv7naTZU85qUSn
P8fewEljF6PndKThm8StBBRCW6B0uaUE1ESsEClPRjaFtPF/BhIlmCkxaWpI0DEr
jfr/4SE1OmzNMZznl3aI4pNmBJiHWWneQuTgdHue/0uPOifbAn7elqfcfjzrxD3X
7HEYGMHGOQKBgF7YDwR9inysYfH949wp9YYSmhNeSvoOQ3jFyEYyTv7jrXSCy4Fk
sKopFld3GNzF8RmI2qNJmZ8wsCbMYtbypGYvatDtOAn/Um7wX03uNQO2MHlxpQLR
F54g/7m+KmX6HlDsZ/FsOe9exALG3wCZLQqlpkJop69XssZTBzMe3T3bAoGAJDym
sF08IfhEA+BW4JLTx3GMia5XCzVQRCJZ6ckziLZwMRW9ppgyhGArY9dlM+GVpZ+V
1s1Agkt9EBICnXqdx+AtCYs8RgD51znZJFzVkgFYgaGQsFAJvSQZBusWqDJ2Sfxb
lMCl7px6LfR3GnEeOGjFUG0Bji+4sY1ddApApWECgYBVjoNyfgQ/1vvJB3ZDXRrV
OdInx2dqATy+v1XXzSmHSkkE59SpDBex0mgDpBKfn1GJDCXeb5U9MAB7oAtGi8iJ
jwC3vnjXgXp6i1O/s7YjI4kfHYFZvKrYnDmjc2Ns/G2LgQF8LlRj+MJ4PVOqCIjr
RNDrJSwOaC4JLXavN61F6g==
-----END PRIVATE KEY-----"#;

    const TEST_JWT_PUBLIC_KEY_PEM: &str = r#"-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArK1XQnj3S4ev/F2s5Ofe
w7az0tq0Rxv0/DPZHyHqrl65UWmIcEJBy6BiytD59sAZluRKfNTNwkRwiSc6LKrO
jGC35Nn69CMK2tIgZDUMdr8BFpkmdymeMBhka5UCOOb1zjgANiemtSOiJLfG1fTd
tY0P6WA6SPUshy77x7rWZsmR6dDxhzWop1BHXR7FKj1IMDaQ7AZfr/Xy1TgobAd/
NkU31+bUnfbOyKoRUTpTqFqnWZuvo0cyKbrAmKCnWun8XgTwtNBOXmTbFTwwSmwE
hTqy0z7yJ7nMrODYl2Nt3t1PjomeoUqVsDEsveR0DpFaN+ChhVldGYGgbyu/QIMr
wwIDAQAB
-----END PUBLIC KEY-----"#;

    fn test_config() -> Config {
        Config {
            jwt_private_key_pem: TEST_JWT_PRIVATE_KEY_PEM.to_string(),
            jwt_public_key_pem: TEST_JWT_PUBLIC_KEY_PEM.to_string(),
            jwt_keys_generated: false,
            environment: "test".to_string(),
            oauth_state_backend: "postgres".to_string(),
            ..Default::default()
        }
    }

    async fn setup_test_server() -> TestServer {
        setup_test_server_with_config(test_config()).await
    }

    async fn setup_test_server_with_config(config: Config) -> TestServer {
        let db_url = std::env::var("TEST_DATABASE_URL")
            .expect("OAuth PostgreSQL integration tests require TEST_DATABASE_URL");
        let router = init_app_router_with_db_and_admin(config, &db_url, "cli", "cli-secret")
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "OAuth test failed to connect, apply migrations, or initialize the application using TEST_DATABASE_URL: {error}"
                )
            });

        TestServer::new(router)
    }

    async fn setup_human_admin_test_server() -> (TestServer, String, String) {
        let username = format!("oauth-human-{}", Uuid::new_v4().simple());
        let password = "OAuthHumanAdmin#123".to_string();
        let mut config = test_config();
        config.enable_super_admin_bootstrap = true;
        config.super_admin_username = Some(username.clone());
        config.super_admin_email = Some(format!("{username}@example.test"));
        config.super_admin_password = Some(password.clone());
        config.mfa_require_for_admins = true;
        (
            setup_test_server_with_config(config).await,
            username,
            password,
        )
    }

    async fn get_access_token(server: &TestServer) -> String {
        let login_response = server
            .post("/v1/admin/token")
            .json(&json!({
                "client_id": "cli",
                "client_secret": "cli-secret"
            }))
            .await;

        login_response.assert_status_ok();
        let body: serde_json::Value = login_response.json();
        body["access_token"].as_str().unwrap().to_string()
    }

    async fn get_human_access_token(server: &TestServer, username: &str, password: &str) -> String {
        let response = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": username,
                "client_secret": password
            }))
            .await;
        response.assert_status_ok();
        response.json::<serde_json::Value>()["access_token"]
            .as_str()
            .expect("human admin login should return an access token")
            .to_string()
    }

    fn token_jti(token: &str) -> String {
        let payload = token.split('.').nth(1).expect("JWT payload segment");
        let payload = URL_SAFE_NO_PAD
            .decode(payload)
            .expect("JWT payload must decode");
        let claims: serde_json::Value =
            serde_json::from_slice(&payload).expect("JWT payload must be JSON");
        claims["jti"]
            .as_str()
            .expect("JWT must contain jti")
            .to_string()
    }

    async fn enable_recent_mfa_for_human_token(username: &str, token: &str) {
        let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL");
        let pool = db::init_db_pool(&database_url)
            .await
            .expect("OAuth MFA test pool should connect");
        let user = db::get_user_by_username(&pool, username)
            .await
            .expect("human admin lookup should succeed")
            .expect("human admin should exist");
        let totp = db::get_totp_credential(&pool, &user.id)
            .await
            .expect("human admin TOTP lookup should succeed");
        if !totp.is_some_and(|credential| credential.enabled_at.is_some()) {
            db::save_pending_totp_credential(&pool, &user.id, "oauth-human-test-seed")
                .await
                .expect("human admin TOTP enrollment should be saved");
            assert!(db::enable_totp_credential(&pool, &user.id, 0)
                .await
                .expect("human admin TOTP enrollment should be enabled"));
        }
        sqlx::query(
            "INSERT INTO mfa_recent_verifications (user_id, token_jti, expires_at)
             VALUES ($1, $2, NOW() + INTERVAL '10 minutes')
             ON CONFLICT (user_id, token_jti) DO UPDATE
             SET verified_at = NOW(), expires_at = EXCLUDED.expires_at",
        )
        .bind(&user.id)
        .bind(token_jti(token))
        .execute(&pool)
        .await
        .expect("human admin recent MFA proof should be recorded");
    }

    #[tokio::test]
    async fn postgres_oauth_http_state_is_consumed_once() {
        let server = setup_test_server().await;
        let admin_token = get_access_token(&server).await;
        let provider_name = format!("postgres-http-{}", Uuid::new_v4().simple());

        let created = server
            .post("/api/oauth/providers")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "name": provider_name,
                "client_id": "postgres-http-client",
                "client_secret": "postgres-http-secret",
                "authorization_url": "https://idp.example.test/authorize",
                "token_url": "https://127.0.0.1:1/token",
                "user_info_url": "https://127.0.0.1:1/userinfo",
                "scope": "openid profile",
                "redirect_url": "https://keylo.example.test/callback"
            }))
            .await;
        created.assert_status_ok();

        let start = server
            .get(&format!("/v1/auth/oauth/login/{provider_name}"))
            .await;
        assert_eq!(start.status_code(), 303);
        let location = start
            .header("location")
            .to_str()
            .expect("OAuth authorization redirect")
            .to_owned();
        let state = url::Url::parse(&location)
            .expect("parse OAuth authorization redirect")
            .query_pairs()
            .find(|(name, _)| name == "state")
            .map(|(_, value)| value.into_owned())
            .expect("authorization state");
        let cookie = start
            .header("set-cookie")
            .to_str()
            .expect("transaction cookie")
            .split(';')
            .next()
            .expect("cookie pair")
            .to_owned();

        let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL");
        let pool = PgPool::connect(&database_url)
            .await
            .expect("connect test database");
        let stored: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM public.oauth_authorization_transactions WHERE state = $1",
        )
        .bind(&state)
        .fetch_one(&pool)
        .await
        .expect("read stored OAuth transaction");
        assert_eq!(stored, 1);

        let callback_path =
            format!("/v1/auth/oauth/callback/{provider_name}?state={state}&code=synthetic-code");
        let first_callback = server
            .get(&callback_path)
            .add_header("Cookie", cookie.clone())
            .await;
        assert_eq!(first_callback.status_code(), 400);

        let stored_after_first: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM public.oauth_authorization_transactions WHERE state = $1",
        )
        .bind(&state)
        .fetch_one(&pool)
        .await
        .expect("read consumed OAuth transaction");
        assert_eq!(stored_after_first, 0);

        let replay = server
            .get(&callback_path)
            .add_header("Cookie", cookie)
            .await;
        assert_eq!(replay.status_code(), 400);
        assert_eq!(
            replay.json::<serde_json::Value>()["error"],
            "Invalid or expired OAuth state"
        );

        sqlx::query("DELETE FROM public.oauth_providers WHERE name = $1")
            .bind(&provider_name)
            .execute(&pool)
            .await
            .expect("clean synthetic OAuth provider");
        pool.close().await;
    }

    #[tokio::test]
    async fn test_create_oauth_provider() {
        let (server, human_username, human_password) = setup_human_admin_test_server().await;
        let machine_token = get_access_token(&server).await;
        let provider_name = format!("github-{}", Uuid::new_v4().simple());

        let response = server
            .post("/api/oauth/providers")
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .json(&json!({
                "name": provider_name,
                "client_id": "test_client_id",
                "client_secret": "test_client_secret",
                "authorization_url": "https://github.com/login/oauth/authorize",
                "token_url": "https://github.com/login/oauth/access_token",
                "user_info_url": "https://api.github.com/user",
                "scope": "read:user",
                "redirect_url": "http://localhost:3000/callback/github"
            }))
            .await;

        assert_eq!(response.status_code(), 200);

        let body: serde_json::Value = response.json();
        assert!(body["success"].as_bool().unwrap());
        assert_eq!(body["data"]["name"], provider_name);
        let data = body["data"].as_object().unwrap();
        assert_eq!(data.len(), 11);
        assert!(!data.contains_key("client_secret"));
        assert!(!body.to_string().contains("test_client_secret"));
        let provider_id = data["id"].as_str().unwrap();
        let detail = server
            .get(&format!("/api/oauth/providers/{provider_id}"))
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .await;
        detail.assert_status_ok();
        let detail_body: serde_json::Value = detail.json();
        assert_eq!(detail_body["data"], body["data"]);

        let machine_update = server
            .put(&format!("/api/oauth/providers/{provider_id}"))
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .json(&json!({"scope": "read:user user:email", "client_secret": "synthetic-new-provider-secret"}))
            .await;
        assert_eq!(machine_update.status_code(), 403);

        let human_token = get_human_access_token(&server, &human_username, &human_password).await;
        let human_without_factor = server
            .put(&format!("/api/oauth/providers/{provider_id}"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({
                "scope": "read:user user:email",
                "client_secret": "synthetic-new-provider-secret"
            }))
            .await;
        assert_eq!(human_without_factor.status_code(), 403);
        assert_eq!(
            human_without_factor.json::<serde_json::Value>()["error"],
            "mfa_enrollment_required"
        );

        enable_recent_mfa_for_human_token(&human_username, &human_token).await;
        let changed = server
            .put(&format!("/api/oauth/providers/{provider_id}"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({
                "scope": "read:user user:email",
                "client_secret": "synthetic-new-provider-secret"
            }))
            .await;
        changed.assert_status_ok();
        let updated: serde_json::Value = changed.json();
        assert_eq!(updated["data"]["scope"], "read:user user:email");
        assert_eq!(updated["data"].as_object().unwrap().len(), 11);
        assert!(updated["data"].get("client_secret").is_none());
        assert!(!updated
            .to_string()
            .contains("synthetic-new-provider-secret"));
        let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL");
        let pool = PgPool::connect(&database_url)
            .await
            .expect("connect test database for OAuth audit");
        let expected_actor = format!("user:{human_username}");
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs
             WHERE event_type = 'oauth.provider.updated' AND actor = $1
               AND detail LIKE $2",
        )
        .bind(&expected_actor)
        .bind(format!("%provider_id={provider_id}%"))
        .fetch_one(&pool)
        .await
        .expect("OAuth provider audit lookup should succeed");
        assert!(
            audit_count >= 1,
            "OAuth provider update must record human actor"
        );

        let invalid = server
            .put(&format!("/api/oauth/providers/{provider_id}"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({"token_url": "http://idp.example.test/synthetic-invalid-url-secret"}))
            .await;
        assert_eq!(invalid.status_code(), 500);
        let error: serde_json::Value = invalid.json();
        assert_eq!(error["error"], "Failed to update OAuth provider");
        assert!(!error.to_string().contains("synthetic-invalid-url-secret"));
    }

    #[tokio::test]
    async fn test_delete_oauth_provider_requires_human_recent_factor_and_cascades_linked_accounts()
    {
        let (server, human_username, human_password) = setup_human_admin_test_server().await;
        let machine_token = get_access_token(&server).await;
        let provider_name = format!("delete-{}", Uuid::new_v4().simple());
        let created = server
            .post("/api/oauth/providers")
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .json(&json!({
                "name": provider_name,
                "client_id": "delete-client-id",
                "client_secret": "delete-client-secret",
                "authorization_url": "https://idp.example.test/authorize",
                "token_url": "https://idp.example.test/token",
                "user_info_url": "https://idp.example.test/userinfo",
                "scope": "openid profile",
                "redirect_url": "https://keylo.example.test/callback"
            }))
            .await;
        created.assert_status_ok();
        let provider_id = created.json::<serde_json::Value>()["data"]["id"]
            .as_str()
            .expect("created OAuth provider id")
            .to_owned();

        let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL");
        let pool = PgPool::connect(&database_url)
            .await
            .expect("connect test database for OAuth delete");
        let human = db::get_user_by_username(&pool, &human_username)
            .await
            .expect("human admin lookup should succeed")
            .expect("human admin should exist");
        let account_id = format!("oauth-delete-account-{}", Uuid::new_v4().simple());
        sqlx::query(
            "INSERT INTO user_oauth_accounts (id, user_id, provider_id, provider_user_id)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(&account_id)
        .bind(&human.id)
        .bind(&provider_id)
        .bind("delete-linked-user")
        .execute(&pool)
        .await
        .expect("linked OAuth account should be inserted");
        pool.close().await;

        let machine_delete = server
            .delete(&format!("/api/oauth/providers/{provider_id}"))
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .await;
        assert_eq!(machine_delete.status_code(), 403);

        let human_token = get_human_access_token(&server, &human_username, &human_password).await;
        let human_without_factor = server
            .delete(&format!("/api/oauth/providers/{provider_id}"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .await;
        assert_eq!(human_without_factor.status_code(), 403);
        assert_eq!(
            human_without_factor.json::<serde_json::Value>()["error"],
            "mfa_enrollment_required"
        );

        enable_recent_mfa_for_human_token(&human_username, &human_token).await;
        let deleted = server
            .delete(&format!("/api/oauth/providers/{provider_id}"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .await;
        deleted.assert_status_ok();
        let body: serde_json::Value = deleted.json();
        assert_eq!(body["success"], true);
        assert_eq!(body["message"], "OAuth provider deleted successfully");

        let pool = PgPool::connect(&database_url)
            .await
            .expect("reconnect test database for OAuth delete assertions");
        let provider_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM oauth_providers WHERE id = $1")
                .bind(&provider_id)
                .fetch_one(&pool)
                .await
                .expect("OAuth provider lookup should succeed");
        assert_eq!(provider_count, 0);
        let linked_account_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM user_oauth_accounts WHERE id = $1")
                .bind(&account_id)
                .fetch_one(&pool)
                .await
                .expect("linked OAuth account lookup should succeed");
        assert_eq!(
            linked_account_count, 0,
            "provider deletion must cascade linked accounts"
        );
        let expected_actor = format!("user:{human_username}");
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs
             WHERE event_type = 'oauth.provider.deleted' AND actor = $1
               AND detail LIKE $2",
        )
        .bind(&expected_actor)
        .bind(format!("%provider_id={provider_id}%"))
        .fetch_one(&pool)
        .await
        .expect("OAuth provider delete audit lookup should succeed");
        assert!(
            audit_count >= 1,
            "OAuth provider deletion must record human actor"
        );
        pool.close().await;
    }

    #[tokio::test]
    async fn test_get_oauth_providers() {
        let server = setup_test_server().await;
        let token = get_access_token(&server).await;

        let response = server
            .get("/api/oauth/providers")
            .add_header("Authorization", format!("Bearer {}", token))
            .await;

        assert_eq!(response.status_code(), 200);

        let body: serde_json::Value = response.json();
        assert!(body["success"].as_bool().unwrap());
        assert!(body["data"].is_array());
        for provider in body["data"].as_array().unwrap() {
            assert_eq!(provider.as_object().unwrap().len(), 11);
            assert!(provider.get("client_secret").is_none());
        }
    }

    #[tokio::test]
    async fn test_link_oauth_account_requires_user_token() {
        let server = setup_test_server().await;
        let token = get_access_token(&server).await;
        let provider_name = format!("github-{}", Uuid::new_v4().simple());

        let _ = server
            .post("/api/oauth/providers")
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "name": provider_name,
                "client_id": "test_client_id",
                "client_secret": "test_client_secret",
                "authorization_url": "https://github.com/login/oauth/authorize",
                "token_url": "https://github.com/login/oauth/access_token",
                "user_info_url": "https://api.github.com/user",
                "scope": "read:user",
                "redirect_url": "http://localhost:3000/callback/github"
            }))
            .await;

        let response = server
            .post("/api/oauth/link")
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "provider": provider_name,
                "code": "dummy-code"
            }))
            .await;

        assert_eq!(response.status_code(), 401);
        let body: serde_json::Value = response.json();
        assert!(!body["success"].as_bool().unwrap_or(true));
        assert_eq!(body["error"], "Missing uid in token");
    }
}
