#[path = "authorization/password_change.rs"]
mod password_change_authorization;

#[path = "authentication/oidc_login.rs"]
mod oidc_login_protection;

#[path = "authentication/log_redaction.rs"]
mod authentication_log_redaction;

use axum::body::Bytes;
use axum::http::StatusCode;
use axum_test::TestServer;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use keylo::config::{build_database_url, database_password_from_env_result, Config};
use keylo::db;
use keylo::startup;
use serde_json::json;

const INTEGRATION_ADMIN_CLIENT_ID: &str = "cli-admin-root";
const INTEGRATION_ADMIN_CLIENT_SECRET: &str = "CliAdminRoot#123";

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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{extract::State as AxumState, response::Json as AxumJson, routing::get, Router};
    use keylo::models::{Claims, Keys};
    use openidconnect::{
        core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata},
        reqwest as oidc_reqwest, AuthorizationCode, ClientId, CsrfToken, IssuerUrl, Nonce,
        OAuth2TokenResponse, PkceCodeChallenge, RedirectUrl, Scope,
    };
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::time::sleep;

    static TEST_PREFIX_COUNTER: AtomicU64 = AtomicU64::new(0);

    async fn fake_upstream_discovery(
        AxumState((hits, issuer)): AxumState<(Arc<AtomicU64>, String)>,
    ) -> AxumJson<serde_json::Value> {
        hits.fetch_add(1, Ordering::Relaxed);
        AxumJson(json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": format!("{issuer}/jwks"),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic"],
            "id_token_signing_alg_values_supported": ["RS256"]
        }))
    }

    async fn fake_upstream_jwks() -> AxumJson<serde_json::Value> {
        AxumJson(json!({"keys": []}))
    }

    async fn spawn_fake_upstream_metadata_server(
    ) -> (String, Arc<AtomicU64>, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("Fake upstream listener should bind");
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let hits = Arc::new(AtomicU64::new(0));
        let app = Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(fake_upstream_discovery),
            )
            .route("/jwks", get(fake_upstream_jwks))
            .with_state((hits.clone(), issuer.clone()));
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (issuer, hits, handle)
    }

    fn test_config() -> Config {
        Config {
            jwt_private_key_pem: TEST_JWT_PRIVATE_KEY_PEM.to_string(),
            jwt_public_key_pem: TEST_JWT_PUBLIC_KEY_PEM.to_string(),
            jwt_keys_generated: false,
            environment: "test".to_string(),
            redis_url: None,
            auth_rate_limit_max_requests: 1000,
            auth_global_rate_limit_max_requests: 10_000,
            enable_setup_wizard: false,
            ..Default::default()
        }
    }

    /// Return the explicitly configured database URL used by real-dependency HTTP tests.
    fn required_test_database_url() -> String {
        std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL is required for database integration tests")
    }

    /// Set up the HTTP router backed by a real PostgreSQL database.
    async fn setup_database_test_server() -> TestServer {
        setup_database_test_server_with_config(test_config()).await
    }

    /// Set up the HTTP router backed by in-memory state for tests that do not touch the database.
    async fn setup_memory_test_server() -> TestServer {
        setup_memory_test_server_with_config(test_config()).await
    }

    async fn setup_memory_test_server_with_config(mut config: Config) -> TestServer {
        config.jwt_private_key_pem = TEST_JWT_PRIVATE_KEY_PEM.to_string();
        config.jwt_public_key_pem = TEST_JWT_PUBLIC_KEY_PEM.to_string();
        config.environment = "test".to_string();
        config.redis_url = None;
        config.redis_key_prefix = format!(
            "keylo-memory-test-{}-{}",
            std::process::id(),
            TEST_PREFIX_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        TestServer::new(startup::init_app_router_with_config(config))
    }

    /// Post a browser OIDC login form with the same validated authorization fields on every attempt.
    async fn post_oidc_browser_login(
        server: &TestServer,
        client_id: &str,
        username: &str,
        password: &str,
    ) -> axum_test::TestResponse {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair("response_type", "code")
            .append_pair("client_id", client_id)
            .append_pair("redirect_uri", "https://client.example.test/callback")
            .append_pair("scope", "openid profile")
            .append_pair("state", "synthetic-state")
            .append_pair("nonce", "synthetic-nonce")
            .append_pair("code_challenge", &"a".repeat(43))
            .append_pair("code_challenge_method", "S256")
            .append_pair("username", username)
            .append_pair("password", password);
        server
            .post("/v1/oidc/login")
            .add_header("content-type", "application/x-www-form-urlencoded")
            .bytes(Bytes::from(form.finish()))
            .await
    }

    async fn setup_database_test_server_with_config(mut config: Config) -> TestServer {
        config.jwt_private_key_pem = TEST_JWT_PRIVATE_KEY_PEM.to_string();
        config.jwt_public_key_pem = TEST_JWT_PUBLIC_KEY_PEM.to_string();
        config.environment = "test".to_string();
        config.redis_url = None;
        config.redis_key_prefix = format!(
            "keylo-test-{}-{}",
            std::process::id(),
            TEST_PREFIX_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let database_url = required_test_database_url();

        let app = startup::init_app_router_with_db_and_admin(
            config.clone(),
            &database_url,
            INTEGRATION_ADMIN_CLIENT_ID,
            INTEGRATION_ADMIN_CLIENT_SECRET,
        )
        .await
        .unwrap_or_else(|error| {
            panic!("database-backed HTTP test router initialization failed: {error}")
        });
        TestServer::new(app)
    }

    /// Authenticate with the seeded platform admin and fail immediately on every HTTP error.
    async fn admin_login(server: &TestServer) -> axum_test::TestResponse {
        let response = server
            .post("/v1/admin/token")
            .json(&json!({
                "client_id": INTEGRATION_ADMIN_CLIENT_ID,
                "client_secret": INTEGRATION_ADMIN_CLIENT_SECRET
            }))
            .await;
        assert_eq!(
            response.status_code(),
            StatusCode::OK,
            "admin token request must succeed; actual status: {}",
            response.status_code()
        );
        response
    }

    fn token_jti(token: &str) -> String {
        let payload = token
            .split('.')
            .nth(1)
            .expect("JWT must contain a payload segment");
        let payload = URL_SAFE_NO_PAD
            .decode(payload)
            .expect("JWT payload must use URL-safe base64 without padding");
        let claims: serde_json::Value =
            serde_json::from_slice(&payload).expect("JWT payload must be valid JSON");
        claims["jti"]
            .as_str()
            .expect("JWT must contain a jti")
            .to_string()
    }

    async fn enable_recent_mfa_for_human_token(username: &str, token: &str) {
        let pool = db::init_db_pool(&required_test_database_url())
            .await
            .expect("human admin MFA test pool should connect");
        let user = db::get_user_by_username(&pool, username)
            .await
            .expect("human admin user lookup should succeed")
            .expect("human admin user should exist");
        let totp = db::get_totp_credential(&pool, &user.id)
            .await
            .expect("human admin TOTP lookup should succeed");
        let totp_enabled = totp.is_some_and(|credential| credential.enabled_at.is_some());
        if !totp_enabled {
            db::save_pending_totp_credential(&pool, &user.id, "human-admin-test-seed")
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

    async fn human_admin_login(server: &TestServer, username: &str, password: &str) -> String {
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

    async fn setup_human_admin_database_server(label: &str) -> (TestServer, String) {
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let username = format!("{label}-{suffix}");
        let password = format!("HumanAdmin{suffix}#123");
        let mut config = test_config();
        config.enable_super_admin_bootstrap = true;
        config.super_admin_username = Some(username.clone());
        config.super_admin_email = Some(format!("{username}@example.test"));
        config.super_admin_password = Some(password.clone());
        config.mfa_require_for_admins = true;
        let server = setup_database_test_server_with_config(config).await;
        let token = human_admin_login(&server, &username, &password).await;
        enable_recent_mfa_for_human_token(&username, &token).await;
        (server, token)
    }

    #[tokio::test]
    #[ignore = "failure probe; run only against a disposable PostgreSQL database named keylo_fault_*"]
    async fn probe_admin_authentication_500_fails() {
        let database_url = required_test_database_url();
        let parsed = url::Url::parse(&database_url).expect("failure probe needs a PostgreSQL URL");
        assert!(
            parsed.path().starts_with("/keylo_fault_"),
            "failure probe may only modify its generated keylo_fault_ database"
        );
        let server = setup_database_test_server().await;
        let pool = db::init_db_pool(&database_url)
            .await
            .expect("TEST_DATABASE_URL database connection should succeed for failure probe");
        sqlx::query("DROP TABLE clients CASCADE")
            .execute(&pool)
            .await
            .expect("failure probe should drop the clients table");

        let _ = self::admin_login(&server).await;
    }

    /// Sends one service-token request and returns its HTTP status for security-matrix tests.
    async fn request_service_token_status(
        server: &TestServer,
        service_id: &str,
        service_secret: &str,
    ) -> StatusCode {
        server
            .post("/v1/service/token")
            .json(&json!({
                "service_id": service_id,
                "service_secret": service_secret,
                "audience": "admin-backend",
                "scope": "read"
            }))
            .await
            .status_code()
    }

    /// Opens and migrates the explicitly configured database used by organization HTTP tests.
    async fn setup_organization_test_pool() -> sqlx::PgPool {
        let database_url = required_test_database_url();
        let pool = db::init_db_pool(&database_url)
            .await
            .expect("TEST_DATABASE_URL must be reachable for organization HTTP tests");
        db::run_migrations(&pool)
            .await
            .expect("TEST_DATABASE_URL migrations must succeed for organization HTTP tests");
        pool
    }

    /// Run Keylo on a real loopback port so an unmodified standard OIDC client can use Discovery.
    async fn setup_oidc_compatibility_server() -> (String, tokio::task::JoinHandle<()>) {
        let database_url = required_test_database_url();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("compatibility server listener should bind");
        let address = listener
            .local_addr()
            .expect("compatibility server listener should have a local address");
        let issuer = format!("http://{address}");
        let mut config = test_config();
        config.server_addr = "127.0.0.1".to_string();
        config.server_port = address.port();
        config.oidc_public_issuer = Some(issuer.clone());
        config.allow_insecure_internal_http = true;
        let app = startup::init_app_router_with_db_and_admin(
            config,
            &database_url,
            INTEGRATION_ADMIN_CLIENT_ID,
            INTEGRATION_ADMIN_CLIENT_SECRET,
        )
        .await
        .expect("database-backed OIDC compatibility server should initialize");
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("compatibility server must run");
        });
        (issuer, task)
    }

    #[tokio::test]
    async fn test_standard_openidconnect_client_completes_keylo_code_pkce_flow() {
        let (issuer, server_task) = setup_oidc_compatibility_server().await;
        let result = async {
            let database_url = required_test_database_url();
            let pool = db::init_db_pool(&database_url).await.unwrap();
            let client_id = format!(
                "oidc-standard-client-{}",
                TEST_PREFIX_COUNTER.fetch_add(1, Ordering::Relaxed)
            );
            let redirect_uri = format!("{issuer}/rp/callback");
            db::create_oidc_client(
                &pool,
                &keylo::models::CreateOidcClientRequest {
                    client_id: client_id.clone(),
                    client_secret: None,
                    name: "Standard openidconnect client".to_string(),
                    description: None,
                    client_type: "public".to_string(),
                    redirect_uris: vec![redirect_uri.clone()],
                    grant_types: None,
                    scopes: None,
                },
            )
            .await
            .unwrap();
            let username = format!("oidc-standard-user-{}", uuid::Uuid::new_v4());
            let password = "StandardOidcClient#123";
            let user = db::create_user(
                &pool,
                &username,
                &format!("{username}@example.test"),
                Some(password),
            )
            .await
            .unwrap();

            let oidc_http_client = oidc_reqwest::ClientBuilder::new()
                .redirect(oidc_reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            let provider_metadata = CoreProviderMetadata::discover_async(
                IssuerUrl::new(issuer.clone()).unwrap(),
                &oidc_http_client,
            )
            .await
            .unwrap();
            let client = CoreClient::from_provider_metadata(
                provider_metadata,
                ClientId::new(client_id.clone()),
                None,
            )
            .set_redirect_uri(RedirectUrl::new(redirect_uri.clone()).unwrap());
            let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
            let (authorization_url, csrf_state, nonce) = client
                .authorize_url(
                    CoreAuthenticationFlow::AuthorizationCode,
                    CsrfToken::new_random,
                    Nonce::new_random,
                )
                .add_scope(Scope::new("profile".to_string()))
                .set_pkce_challenge(pkce_challenge.clone())
                .url();

            let browser = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            let login_page = browser
                .get(authorization_url.as_str())
                .send()
                .await
                .unwrap();
            assert_eq!(login_page.status(), reqwest::StatusCode::SEE_OTHER);
            assert!(login_page.headers()[reqwest::header::LOCATION]
                .to_str()
                .unwrap()
                .starts_with("/oidc/authorize#"));
            let step = browser
                .get(authorization_url.as_str())
                .header(reqwest::header::ACCEPT, "application/json")
                .send()
                .await
                .unwrap();
            assert_eq!(step.status(), reqwest::StatusCode::OK);
            assert_eq!(
                step.json::<serde_json::Value>().await.unwrap()["step"],
                "login"
            );
            let login = browser
                .post(format!("{issuer}/v1/oidc/login"))
                .form(&[
                    ("response_type", "code"),
                    ("client_id", client_id.as_str()),
                    ("redirect_uri", redirect_uri.as_str()),
                    ("scope", "openid profile"),
                    ("state", csrf_state.secret()),
                    ("nonce", nonce.secret()),
                    ("code_challenge", pkce_challenge.as_str()),
                    ("code_challenge_method", "S256"),
                    ("username", username.as_str()),
                    ("password", password),
                ])
                .send()
                .await
                .unwrap();
            assert_eq!(login.status(), reqwest::StatusCode::OK);
            let browser_cookie = login
                .headers()
                .get(reqwest::header::SET_COOKIE)
                .unwrap()
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_string();
            let step = browser
                .get(authorization_url.as_str())
                .header(reqwest::header::ACCEPT, "application/json")
                .header(reqwest::header::COOKIE, &browser_cookie)
                .send()
                .await
                .unwrap();
            assert_eq!(step.status(), reqwest::StatusCode::OK);
            assert_eq!(
                step.json::<serde_json::Value>().await.unwrap()["step"],
                "consent"
            );
            let consent = browser
                .post(format!("{issuer}/v1/oidc/consent"))
                .header(reqwest::header::COOKIE, browser_cookie)
                .form(&[
                    ("response_type", "code"),
                    ("client_id", client_id.as_str()),
                    ("redirect_uri", redirect_uri.as_str()),
                    ("scope", "openid profile"),
                    ("state", csrf_state.secret()),
                    ("nonce", nonce.secret()),
                    ("code_challenge", pkce_challenge.as_str()),
                    ("code_challenge_method", "S256"),
                    ("decision", "approve"),
                ])
                .send()
                .await
                .unwrap();
            assert_eq!(consent.status(), reqwest::StatusCode::SEE_OTHER);
            let callback_url = url::Url::parse(
                consent
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .unwrap()
                    .to_str()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(
                callback_url
                    .query_pairs()
                    .find(|(key, _)| key == "iss")
                    .unwrap()
                    .1,
                issuer
            );

            let code = callback_url
                .query_pairs()
                .find(|(key, _)| key == "code")
                .unwrap()
                .1
                .into_owned();
            let token_response = client
                .exchange_code(AuthorizationCode::new(code))
                .unwrap()
                .set_pkce_verifier(pkce_verifier)
                .request_async(&oidc_http_client)
                .await
                .unwrap();
            let claims = token_response
                .extra_fields()
                .id_token()
                .unwrap()
                .claims(&client.id_token_verifier(), &nonce)
                .unwrap();
            assert_eq!(claims.subject().as_str(), user.id);

            let userinfo: serde_json::Value = browser
                .get(format!("{issuer}/v1/oidc/userinfo"))
                .bearer_auth(token_response.access_token().secret())
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(userinfo["sub"], user.id);
        }
        .await;
        server_task.abort();
        result
    }

    #[tokio::test]
    async fn test_organization_oidc_client_is_scoped_and_live() {
        use base64::Engine as _;
        use sha2::Digest as _;

        let pool = setup_organization_test_pool().await;
        let server = setup_database_test_server().await;
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let organization_a = db::create_organization(
            &pool,
            &format!("oidc-http-a-{suffix}"),
            "OIDC HTTP organization A",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("Failed to create organization A");
        let organization_b = db::create_organization(
            &pool,
            &format!("oidc-http-b-{suffix}"),
            "OIDC HTTP organization B",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("Failed to create organization B");
        let username = format!("oidc-http-owner-{suffix}");
        let password = "OidcHttpOwner#123";
        let owner = db::create_user(
            &pool,
            &username,
            &format!("{username}@example.test"),
            Some(password),
        )
        .await
        .expect("Failed to create organization OIDC owner");
        let owner_principal = db::get_principal_by_ref(&pool, "user", &owner.id)
            .await
            .expect("Failed to load organization OIDC owner principal")
            .expect("Organization OIDC owner principal should exist");
        db::upsert_organization_membership(
            &pool,
            &organization_a.id,
            &owner_principal.id,
            "active",
            None,
            Some(keylo::models::ORGANIZATION_MANAGEMENT_ROLE_OWNER),
        )
        .await
        .expect("Failed to create organization OIDC owner membership");

        let login = server
            .post("/v1/auth/token")
            .json(&json!({"client_id": username, "client_secret": password}))
            .await;
        login.assert_status_ok();
        let platform_token = login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .expect("Owner platform token should exist")
            .to_string();
        let context = server
            .post("/v1/auth/organization-context")
            .add_header("Authorization", format!("Bearer {platform_token}"))
            .json(&json!({"organization_id": organization_a.id}))
            .await;
        context.assert_status_ok();
        let organization_token = context.json::<serde_json::Value>()["access_token"]
            .as_str()
            .expect("Owner organization token should exist")
            .to_string();

        let client_id = format!("oidc-http-client-{suffix}");
        let client_path = format!("/v1/organizations/{}/oidc/clients", organization_a.id);
        let override_request = server
            .post(&client_path)
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .json(&json!({
                "client_id": format!("oidc-http-override-{suffix}"),
                "client_secret": "OidcOverrideSecret#123",
                "name": "Invalid organization override",
                "client_type": "confidential",
                "redirect_uris": ["https://client.example.test/callback"],
                "organization_id": organization_b.id
            }))
            .await;
        assert_eq!(
            override_request.status_code(),
            StatusCode::UNPROCESSABLE_ENTITY
        );

        let created = server
            .post(&client_path)
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .json(&json!({
                "client_id": client_id,
                "client_secret": "OidcOrganizationSecret#123",
                "name": "Organization OIDC client",
                "client_type": "confidential",
                "redirect_uris": ["https://client.example.test/callback"]
            }))
            .await;
        created.assert_status_ok();
        let created_body: serde_json::Value = created.json();
        assert_eq!(created_body["data"]["scope_kind"], "organization");
        assert_eq!(created_body["data"]["organization_id"], organization_a.id);

        let organization_clients = server
            .get(&format!(
                "/v1/organizations/{}/oidc/clients?limit=1&offset=0",
                organization_a.id
            ))
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .await;
        organization_clients.assert_status_ok();
        let organization_clients: serde_json::Value = organization_clients.json();
        assert_eq!(organization_clients["pagination"]["limit"], 1);
        assert_eq!(organization_clients["pagination"]["offset"], 0);
        assert_eq!(organization_clients["pagination"]["has_more"], false);

        let cross_org = server
            .get(&format!(
                "/v1/organizations/{}/oidc/clients",
                organization_b.id
            ))
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .await;
        assert_eq!(cross_org.status_code(), StatusCode::FORBIDDEN);

        let admin_login = self::admin_login(&server).await;
        admin_login.assert_status_ok();
        let admin_token = admin_login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .expect("Platform admin token should exist")
            .to_string();
        let platform_clients = server
            .get("/v1/admin/oidc/clients?limit=1&offset=0")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .await;
        platform_clients.assert_status_ok();
        let platform_clients: serde_json::Value = platform_clients.json();
        assert_eq!(platform_clients["pagination"]["limit"], 1);
        assert_eq!(platform_clients["pagination"]["offset"], 0);
        assert!(platform_clients["pagination"]["has_more"].is_boolean());
        assert!(!platform_clients["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|client| client["client_id"] == client_id));

        let verifier = "organization-oidc-verifier-012345678901234567890123456789012345678901";
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(sha2::Sha256::digest(verifier.as_bytes()));
        let redirect_uri = "https://client.example.test/callback";
        let authorization_fields = format!(
            "response_type=code&client_id={}&redirect_uri={}&scope=openid%20profile&state=oidc-state&nonce=oidc-nonce&code_challenge={}&code_challenge_method=S256",
            urlencoding::encode(&client_id),
            urlencoding::encode(redirect_uri),
            urlencoding::encode(&challenge),
        );
        let login_response = server
            .post("/v1/oidc/login")
            .add_header("content-type", "application/x-www-form-urlencoded")
            .bytes(Bytes::from(format!(
                "{authorization_fields}&username={}&password={}",
                urlencoding::encode(&username),
                urlencoding::encode(password),
            )))
            .await;
        login_response.assert_status_ok();
        let cookie = login_response
            .header("set-cookie")
            .to_str()
            .expect("OIDC login should set a browser cookie")
            .split(';')
            .next()
            .expect("OIDC cookie should contain a value")
            .to_string();
        let consent_response = server
            .post("/v1/oidc/consent")
            .add_header("content-type", "application/x-www-form-urlencoded")
            .add_header("Cookie", cookie)
            .bytes(Bytes::from(format!(
                "{authorization_fields}&decision=approve"
            )))
            .await;
        assert_eq!(consent_response.status_code(), StatusCode::SEE_OTHER);
        let location = consent_response
            .header("location")
            .to_str()
            .expect("OIDC consent should redirect to the client")
            .to_string();
        let code = url::Url::parse(&location)
            .expect("OIDC redirect should be a valid URL")
            .query_pairs()
            .find(|(key, _)| key == "code")
            .expect("OIDC redirect should contain an authorization code")
            .1
            .into_owned();
        let token_response = server
            .post("/v1/oidc/token")
            .add_header("content-type", "application/x-www-form-urlencoded")
            .bytes(Bytes::from(format!(
                "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&client_secret={}&code_verifier={}",
                urlencoding::encode(&code),
                urlencoding::encode(redirect_uri),
                urlencoding::encode(&client_id),
                urlencoding::encode("OidcOrganizationSecret#123"),
                urlencoding::encode(verifier),
            )))
            .await;
        token_response.assert_status_ok();
        let token_body: serde_json::Value = token_response.json();
        let access_token = token_body["access_token"]
            .as_str()
            .expect("Organization OIDC access token should exist")
            .to_string();
        let claims = Keys::from_config(&test_config())
            .expect("Test keys should load")
            .decode_oidc_access_token(&access_token, &test_config().oidc_issuer())
            .expect("Organization OIDC access token should decode");
        assert_eq!(
            claims.organization_id.as_deref(),
            Some(organization_a.id.as_str())
        );
        let userinfo = server
            .get("/v1/oidc/userinfo")
            .add_header("Authorization", format!("Bearer {access_token}"))
            .await;
        userinfo.assert_status_ok();
        assert_eq!(
            userinfo.json::<serde_json::Value>()["organization_id"],
            organization_a.id
        );

        db::upsert_organization_membership(
            &pool,
            &organization_a.id,
            &owner_principal.id,
            "suspended",
            None,
            None,
        )
        .await
        .expect("Failed to suspend OIDC owner membership");
        let stale_userinfo = server
            .get("/v1/oidc/userinfo")
            .add_header("Authorization", format!("Bearer {access_token}"))
            .await;
        assert_eq!(stale_userinfo.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_delegated_membership_changes_permanently_revoke_oidc_codes() {
        use base64::Engine as _;
        use sha2::Digest as _;

        const REDIRECT_URI: &str = "https://client.example.test/callback";
        const VERIFIER: &str = "membership-revocation-verifier-012345678901234567890123456789";

        async fn issue_code(server: &TestServer, client_id: &str, cookie: &str) -> String {
            let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(sha2::Sha256::digest(VERIFIER.as_bytes()));
            let response = server
                .post("/v1/oidc/consent")
                .add_header("content-type", "application/x-www-form-urlencoded")
                .add_header("Cookie", cookie)
                .bytes(Bytes::from(format!(
                    "response_type=code&client_id={}&redirect_uri={}&scope=openid&state=revocation-state&nonce=revocation-nonce&code_challenge={}&code_challenge_method=S256&decision=approve",
                    urlencoding::encode(client_id),
                    urlencoding::encode(REDIRECT_URI),
                    urlencoding::encode(&challenge),
                )))
                .await;
            assert_eq!(response.status_code(), StatusCode::SEE_OTHER);
            url::Url::parse(response.header("location").to_str().unwrap())
                .unwrap()
                .query_pairs()
                .find(|(key, _)| key == "code")
                .expect("Consent must issue a real authorization code")
                .1
                .into_owned()
        }

        async fn redeem(
            server: &TestServer,
            client_id: &str,
            code: &str,
        ) -> axum_test::TestResponse {
            server
                .post("/v1/oidc/token")
                .add_header("content-type", "application/x-www-form-urlencoded")
                .bytes(Bytes::from(format!(
                    "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&code_verifier={}",
                    urlencoding::encode(code),
                    urlencoding::encode(REDIRECT_URI),
                    urlencoding::encode(client_id),
                    urlencoding::encode(VERIFIER),
                )))
                .await
        }

        fn assert_revoked(response: axum_test::TestResponse) {
            assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
            assert_eq!(
                response.json::<serde_json::Value>()["error"],
                "invalid_grant"
            );
        }

        let pool = setup_organization_test_pool().await;
        let server = setup_database_test_server().await;
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let mut organizations = Vec::new();
        for label in ["a", "b"] {
            organizations.push(
                db::create_organization(
                    &pool,
                    &format!("code-revocation-{label}-{suffix}"),
                    "OIDC membership revocation fixture",
                    keylo::models::ORGANIZATION_KIND_CUSTOMER,
                )
                .await
                .unwrap(),
            );
        }
        let organization_a = &organizations[0];
        let organization_b = &organizations[1];

        let password = "CodeRevocationFixture#123";
        let mut users = Vec::new();
        for label in ["owner", "member"] {
            let username = format!("code-revocation-{label}-{suffix}");
            let user = db::create_user(
                &pool,
                &username,
                &format!("{username}@example.test"),
                Some(password),
            )
            .await
            .unwrap();
            let principal = db::get_principal_by_ref(&pool, "user", &user.id)
                .await
                .unwrap()
                .unwrap();
            for organization in &organizations {
                db::upsert_organization_membership(
                    &pool,
                    &organization.id,
                    &principal.id,
                    "active",
                    None,
                    Some(if label == "owner" { "owner" } else { "member" }),
                )
                .await
                .unwrap();
            }
            users.push((user, principal));
        }
        let (owner, owner_principal) = &users[0];
        let (member, member_principal) = &users[1];

        let mut clients = Vec::new();
        for (label, scope) in [
            ("a", Some(organization_a.id.as_str())),
            ("b", Some(organization_b.id.as_str())),
            ("platform", None),
        ] {
            let request = keylo::models::CreateOidcClientRequest {
                client_id: format!("code-revocation-client-{label}-{suffix}"),
                client_secret: None,
                name: "OIDC revocation test client".to_string(),
                description: None,
                client_type: "public".to_string(),
                redirect_uris: vec![REDIRECT_URI.to_string()],
                grant_types: None,
                scopes: None,
            };
            let client = match scope {
                Some(organization_id) => db::create_oidc_client_as_organization_manager(
                    &pool,
                    organization_id,
                    &owner_principal.id,
                    &request,
                )
                .await
                .unwrap(),
                None => db::create_oidc_client(&pool, &request).await.unwrap(),
            };
            clients.push(client.client_id);
        }
        let client_a = &clients[0];
        let client_b = &clients[1];
        let platform_client = &clients[2];

        let login = server
            .post("/v1/auth/token")
            .json(&json!({"client_id": owner.username, "client_secret": password}))
            .await;
        login.assert_status_ok();
        let owner_token = login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let context = server
            .post("/v1/auth/organization-context")
            .add_header("Authorization", format!("Bearer {owner_token}"))
            .json(&json!({"organization_id": organization_a.id}))
            .await;
        context.assert_status_ok();
        let manager_token = context.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let manager_header = format!("Bearer {manager_token}");
        let membership_path = format!(
            "/v1/organizations/{}/memberships/{}",
            organization_a.id, member_principal.id,
        );

        let mut cookies = Vec::new();
        for user in [owner, member] {
            let login = post_oidc_browser_login(&server, client_a, &user.username, password).await;
            login.assert_status_ok();
            cookies.push(
                login
                    .header("set-cookie")
                    .to_str()
                    .unwrap()
                    .split(';')
                    .next()
                    .unwrap()
                    .to_string(),
            );
        }
        let owner_cookie = &cookies[0];
        let member_cookie = &cookies[1];

        // Control grants must survive changes to only this member in organization A.
        let other_org_code = issue_code(&server, client_b, member_cookie).await;
        let other_member_code = issue_code(&server, client_a, owner_cookie).await;
        let platform_code = issue_code(&server, platform_client, member_cookie).await;

        // A repeated invitation to an active member is an idempotent read,
        // not a transition to pending, and must not revoke a valid grant.
        let still_active_code = issue_code(&server, client_a, member_cookie).await;
        let invite = server
            .post(&format!(
                "/v1/organizations/{}/memberships/invitations",
                organization_a.id,
            ))
            .add_header("Authorization", manager_header.clone())
            .json(&json!({"principal_id": member_principal.id}))
            .await;
        invite.assert_status_ok();
        assert_eq!(
            invite.json::<serde_json::Value>()["data"]["status"],
            "active"
        );
        redeem(&server, client_a, &still_active_code)
            .await
            .assert_status_ok();

        for status in ["suspended", "removed", "pending"] {
            let old_code = issue_code(&server, client_a, member_cookie).await;
            if status == "pending" {
                // Model a retained legacy grant for an inactive membership.
                // A pending invite cannot downgrade a currently active member.
                let changed = sqlx::query(
                    "UPDATE organization_memberships SET status = 'suspended'
                     WHERE organization_id = $1 AND principal_id = $2",
                )
                .bind(&organization_a.id)
                .bind(&member_principal.id)
                .execute(&pool)
                .await
                .unwrap();
                assert_eq!(changed.rows_affected(), 1);
            }
            let changed = server
                .put(&membership_path)
                .add_header("Authorization", manager_header.clone())
                .json(&json!({"status": status}))
                .await;
            changed.assert_status_ok();
            assert_eq!(
                changed.json::<serde_json::Value>()["data"]["status"],
                status
            );
            assert!(
                db::get_active_authorization_code(&pool, &old_code)
                    .await
                    .unwrap()
                    .is_none(),
                "Inactive membership must remove the pending grant"
            );
            assert_revoked(redeem(&server, client_a, &old_code).await);

            let restored = server
                .put(&membership_path)
                .add_header("Authorization", manager_header.clone())
                .json(&json!({"status": "active"}))
                .await;
            restored.assert_status_ok();
            assert_eq!(
                restored.json::<serde_json::Value>()["data"]["status"],
                "active"
            );
            assert_revoked(redeem(&server, client_a, &old_code).await);

            let fresh_code = issue_code(&server, client_a, member_cookie).await;
            let fresh = redeem(&server, client_a, &fresh_code).await;
            fresh.assert_status_ok();
            assert!(fresh.json::<serde_json::Value>()["access_token"].is_string());
        }

        redeem(&server, client_b, &other_org_code)
            .await
            .assert_status_ok();
        redeem(&server, client_a, &other_member_code)
            .await
            .assert_status_ok();
        redeem(&server, platform_client, &platform_code)
            .await
            .assert_status_ok();
    }

    #[tokio::test]
    async fn test_readiness_endpoint() {
        let server = setup_database_test_server().await;

        let response = server.get("/readyz").await;
        let body: serde_json::Value = response.json();
        let status = response.status_code();
        assert!(status == StatusCode::OK || status == StatusCode::SERVICE_UNAVAILABLE);
        assert!(body["status"] == "ok" || body["status"] == "error");
        assert_eq!(body["service"], "keylo");
        assert!(body["checks"]["database"].is_string());
        assert!(body["checks"]["redis"].is_string());
        assert!(body["checks"]["setup"]["state"].is_string());
    }

    #[tokio::test]
    async fn test_jwt_key_management_requires_platform_admin() {
        let server = setup_database_test_server().await;
        let response = server
            .post("/v1/admin/security/jwt-keys/rotate")
            .json(&json!({"key_id": "unauthorized-rotation"}))
            .await;
        assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
    }

    // Load actual persisted files through the same key parser as service startup.
    fn read_persisted_jwt_keyset(config: &Config) -> Keys {
        let read_optional = |path: &str| match std::fs::read_to_string(path) {
            Ok(value) => Some(value),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => panic!("persisted key file read failed: {error}"),
        };
        let restored = Config {
            jwt_private_key_pem: std::fs::read_to_string(&config.jwt_private_key_path).unwrap(),
            jwt_public_key_pem: std::fs::read_to_string(&config.jwt_public_key_path).unwrap(),
            jwt_key_id: std::fs::read_to_string(&config.jwt_key_id_path).unwrap(),
            jwt_passive_private_key_pem: read_optional(&config.jwt_passive_private_key_path),
            jwt_passive_public_key_pem: read_optional(&config.jwt_passive_public_key_path),
            jwt_passive_key_id: read_optional(&config.jwt_passive_key_id_path),
            jwt_passive_key_expires_at: read_optional(&config.jwt_passive_key_expires_at_path)
                .map(|value| value.parse().unwrap()),
            ..config.clone()
        };
        Keys::from_config(&restored).expect("persisted keyset must load")
    }

    #[tokio::test]
    async fn test_inline_jwt_sources_allow_signing_but_reject_managed_file_changes() {
        let root = std::env::temp_dir().join(format!(
            "keylo-fixed-jwt-source-{}",
            uuid::Uuid::new_v4().simple()
        ));
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        std::fs::create_dir(&root).unwrap();
        let _cleanup = Cleanup(root.clone());
        let path = |name: &str| root.join(name).display().to_string();
        let human_username = format!("jwt-inline-human-{}", uuid::Uuid::new_v4().simple());
        let human_password = "JwtInlineHuman#123";
        let (passive_private, passive_public) = keylo::config::generate_rsa_key_pair().unwrap();
        let config = Config {
            jwt_key_id: "fixture-fixed-active".to_string(),
            jwt_inline_key_overrides: true,
            enable_super_admin_bootstrap: true,
            super_admin_username: Some(human_username.clone()),
            super_admin_email: Some(format!("{human_username}@example.test")),
            super_admin_password: Some(human_password.to_string()),
            mfa_require_for_admins: true,
            jwt_private_key_path: path("private.pem"),
            jwt_public_key_path: path("public.pem"),
            jwt_key_id_path: path("key-id"),
            jwt_passive_private_key_path: path("passive-private.pem"),
            jwt_passive_public_key_path: path("passive-public.pem"),
            jwt_passive_key_id_path: path("passive-key-id"),
            jwt_passive_key_expires_at_path: path("passive-key-expires-at"),
            jwt_passive_key_id: Some("fixture-fixed-passive".to_string()),
            jwt_passive_private_key_pem: Some(passive_private),
            jwt_passive_public_key_pem: Some(passive_public),
            jwt_passive_key_expires_at: Some(chrono::Utc::now().timestamp() + 300),
            ..test_config()
        };
        let server = setup_database_test_server_with_config(config).await;
        let login = self::admin_login(&server).await;
        let token = login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_owned();
        let human_token = human_admin_login(&server, &human_username, human_password).await;
        enable_recent_mfa_for_human_token(&human_username, &human_token).await;
        let jwks_before: serde_json::Value = server.get("/.well-known/jwks.json").await.json();
        assert_eq!(jwks_before["keys"].as_array().unwrap().len(), 2);
        assert_eq!(jwks_before["keys"][0]["kid"], "fixture-fixed-active");

        for (operation, payload) in [
            (
                "rotate",
                json!({"key_id": "fixture-new", "overlap_seconds": 300}),
            ),
            ("rollback", json!({"key_id": "fixture-fixed-passive"})),
            ("retire", json!({"key_id": "fixture-fixed-passive"})),
        ] {
            let result = server
                .post(&format!("/v1/admin/security/jwt-keys/{operation}"))
                .add_header("Authorization", format!("Bearer {human_token}"))
                .json(&payload)
                .await;
            assert_eq!(result.status_code(), StatusCode::CONFLICT);
            let error: serde_json::Value = result.json();
            assert_eq!(error["error"], "conflict");
            assert_eq!(
                error["message"],
                "JWT key management requires file-based startup configuration"
            );
            assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
            let jwks_after: serde_json::Value = server.get("/.well-known/jwks.json").await.json();
            assert_eq!(jwks_after, jwks_before);
            server
                .get("/protected")
                .add_header("Authorization", format!("Bearer {token}"))
                .await
                .assert_status_ok();
        }
        let new_login = self::admin_login(&server).await;
        new_login.assert_status_ok();
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn test_platform_admin_can_rotate_retain_and_retire_jwt_keys() {
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let key_dir = std::env::temp_dir().join(format!("keylo-jwt-rotation-{suffix}"));
        let human_username = format!("jwt-key-human-{suffix}");
        let human_password = "JwtKeyHuman#123";
        let mut config = test_config();
        config.jwt_inline_key_overrides = false;
        config.enable_super_admin_bootstrap = true;
        config.super_admin_username = Some(human_username.clone());
        config.super_admin_email = Some(format!("{human_username}@example.test"));
        config.super_admin_password = Some(human_password.to_string());
        config.mfa_require_for_admins = true;
        let old_key_id = config.jwt_key_id.clone();
        config.jwt_private_key_path = key_dir.join("private.pem").display().to_string();
        config.jwt_public_key_path = key_dir.join("public.pem").display().to_string();
        config.jwt_key_id_path = key_dir.join("key-id").display().to_string();
        config.jwt_passive_private_key_path =
            key_dir.join("passive-private.pem").display().to_string();
        config.jwt_passive_public_key_path =
            key_dir.join("passive-public.pem").display().to_string();
        config.jwt_passive_key_id_path = key_dir.join("passive-key-id").display().to_string();
        config.jwt_passive_key_expires_at_path =
            key_dir.join("passive-key-expires-at").display().to_string();
        config.jwt_key_overlap_seconds = 300;
        let server = setup_database_test_server_with_config(config.clone()).await;

        let admin_login = self::admin_login(&server).await;
        admin_login.assert_status_ok();
        let old_token = admin_login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .expect("old admin token should exist")
            .to_string();
        let human_token = human_admin_login(&server, &human_username, human_password).await;
        let human_without_factor = server
            .post("/v1/admin/security/jwt-keys/rotate")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({
                "key_id": format!("missing-factor-{suffix}"),
                "overlap_seconds": 300
            }))
            .await;
        assert_eq!(human_without_factor.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            human_without_factor.json::<serde_json::Value>()["error"],
            "mfa_enrollment_required"
        );
        enable_recent_mfa_for_human_token(&human_username, &human_token).await;
        let machine_rotate = server
            .post("/v1/admin/security/jwt-keys/rotate")
            .add_header("Authorization", format!("Bearer {old_token}"))
            .json(&json!({
                "key_id": format!("machine-attempt-{suffix}"),
                "overlap_seconds": 300
            }))
            .await;
        assert_eq!(machine_rotate.status_code(), StatusCode::FORBIDDEN);
        for endpoint in ["rollback", "retire"] {
            let machine_lifecycle = server
                .post(&format!("/v1/admin/security/jwt-keys/{endpoint}"))
                .add_header("Authorization", format!("Bearer {old_token}"))
                .json(&json!({"key_id": old_key_id}))
                .await;
            assert_eq!(machine_lifecycle.status_code(), StatusCode::FORBIDDEN);
        }
        let human_without_factor_lifecycle =
            human_admin_login(&server, &human_username, human_password).await;
        for endpoint in ["rollback", "retire"] {
            let human_lifecycle = server
                .post(&format!("/v1/admin/security/jwt-keys/{endpoint}"))
                .add_header(
                    "Authorization",
                    format!("Bearer {human_without_factor_lifecycle}"),
                )
                .json(&json!({"key_id": old_key_id}))
                .await;
            assert_eq!(human_lifecycle.status_code(), StatusCode::FORBIDDEN);
            assert_eq!(
                human_lifecycle.json::<serde_json::Value>()["error"],
                "mfa_required"
            );
        }
        let rotated = server
            .post("/v1/admin/security/jwt-keys/rotate")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({"key_id": format!("rotation-http-{suffix}"), "overlap_seconds": 300}))
            .await;
        rotated.assert_status_ok();
        let rotated_body: serde_json::Value = rotated.json();
        let first_key_id = rotated_body["data"]["active_key_id"]
            .as_str()
            .expect("rotation should return active key id")
            .to_string();
        assert_eq!(rotated_body["data"]["passive_key_ids"][0], old_key_id);
        let jwks = server.get("/.well-known/jwks.json").await;
        jwks.assert_status_ok();
        assert_eq!(
            jwks.json::<serde_json::Value>()["keys"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        let old_token_still_valid = server
            .get("/protected")
            .add_header("Authorization", format!("Bearer {old_token}"))
            .await;
        old_token_still_valid.assert_status_ok();

        let new_login = self::admin_login(&server).await;
        new_login.assert_status_ok();
        let new_token = new_login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .expect("new admin token should exist")
            .to_string();
        let new_claims = Keys::from_config(&test_config())
            .expect("test keys should load")
            .decode_token(&new_token);
        assert!(
            new_claims.is_err(),
            "test-config keys must not verify rotated tokens"
        );

        // Stage 20: a rejected rotation must preserve all seven persisted files,
        // both live verifiers, and the state reconstructed from persisted material.
        let key_files = [
            "private.pem",
            "public.pem",
            "key-id",
            "passive-private.pem",
            "passive-public.pem",
            "passive-key-id",
            "passive-key-expires-at",
        ];
        let persisted = key_files.map(|file| {
            std::fs::read(key_dir.join(file)).expect("rotation must persist all key files")
        });
        let jwks_before: serde_json::Value = server.get("/.well-known/jwks.json").await.json();
        let duplicate = server
            .post("/v1/admin/security/jwt-keys/rotate")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({"key_id": first_key_id, "overlap_seconds": 300}))
            .await;
        assert_eq!(duplicate.status_code(), StatusCode::BAD_REQUEST);
        for (file, before) in key_files.iter().zip(persisted.iter()) {
            let after = std::fs::read(key_dir.join(file)).expect("key file must remain present");
            // Do not print private key bytes in assertion failure output.
            assert!(
                after.as_slice() == before.as_slice(),
                "changed key file: {file}"
            );
        }
        let jwks_after: serde_json::Value = server.get("/.well-known/jwks.json").await.json();
        assert_eq!(jwks_after, jwks_before);
        for token in [&old_token, &new_token] {
            server
                .get("/protected")
                .add_header("Authorization", format!("Bearer {token}"))
                .await
                .assert_status_ok();
        }

        // The live passive kid must not be reused as the identity of a new pair.
        let duplicate_passive = server
            .post("/v1/admin/security/jwt-keys/rotate")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({"key_id": old_key_id, "overlap_seconds": 300}))
            .await;
        assert_eq!(duplicate_passive.status_code(), StatusCode::BAD_REQUEST);

        // A real filesystem obstruction at a configured key path must reject
        // every management operation before it changes any other key file.
        let obstructed = key_dir.join("passive-key-expires-at");
        let saved_expiry = key_dir.join("fixture-saved-expiry");
        std::fs::rename(&obstructed, &saved_expiry).unwrap();
        std::fs::create_dir(&obstructed).unwrap();
        for (endpoint, request) in [
            (
                "rotate",
                json!({"key_id": format!("failed-write-{suffix}"), "overlap_seconds": 300}),
            ),
            ("rollback", json!({"key_id": old_key_id})),
            ("retire", json!({"key_id": old_key_id})),
        ] {
            let response = server
                .post(&format!("/v1/admin/security/jwt-keys/{endpoint}"))
                .add_header("Authorization", format!("Bearer {human_token}"))
                .json(&request)
                .await;
            assert_eq!(response.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
            for (file, before) in key_files.iter().zip(persisted.iter()) {
                if *file != "passive-key-expires-at" {
                    let after = std::fs::read(key_dir.join(file)).unwrap();
                    assert!(
                        after.as_slice() == before.as_slice(),
                        "changed file: {file}"
                    );
                }
            }
            let current_jwks: serde_json::Value = server.get("/.well-known/jwks.json").await.json();
            assert_eq!(current_jwks, jwks_before);
            for token in [&old_token, &new_token] {
                server
                    .get("/protected")
                    .add_header("Authorization", format!("Bearer {token}"))
                    .await
                    .assert_status_ok();
            }
        }
        std::fs::remove_dir(&obstructed).unwrap();
        std::fs::rename(&saved_expiry, &obstructed).unwrap();
        for (file, before) in key_files.iter().zip(persisted.iter()) {
            let after = std::fs::read(key_dir.join(file)).unwrap();
            assert!(
                after.as_slice() == before.as_slice(),
                "changed file: {file}"
            );
        }
        assert_eq!(std::fs::read_dir(&key_dir).unwrap().count(), 7);

        let restored = Config {
            jwt_private_key_pem: String::from_utf8(persisted[0].clone()).unwrap(),
            jwt_public_key_pem: String::from_utf8(persisted[1].clone()).unwrap(),
            jwt_key_id: String::from_utf8(persisted[2].clone()).unwrap(),
            jwt_passive_private_key_pem: Some(String::from_utf8(persisted[3].clone()).unwrap()),
            jwt_passive_public_key_pem: Some(String::from_utf8(persisted[4].clone()).unwrap()),
            jwt_passive_key_id: Some(String::from_utf8(persisted[5].clone()).unwrap()),
            jwt_passive_key_expires_at: Some(
                String::from_utf8(persisted[6].clone())
                    .unwrap()
                    .parse()
                    .unwrap(),
            ),
            ..test_config()
        };
        let restored_keys = Keys::from_config(&restored).expect("persisted keyset must load");
        assert_eq!(
            serde_json::to_value(restored_keys.jwks()).unwrap(),
            jwks_before
        );
        assert!(restored_keys.decode_token(&old_token).is_ok());
        assert!(restored_keys.decode_token(&new_token).is_ok());

        let second_key_id = format!("rotation-http-second-{suffix}");
        let (second_rotation, competing_rotation) = tokio::join!(
            async {
                server
                    .post("/v1/admin/security/jwt-keys/rotate")
                    .add_header("Authorization", format!("Bearer {human_token}"))
                    .json(&json!({"key_id": second_key_id, "overlap_seconds": 300}))
                    .await
            },
            async {
                server
                    .post("/v1/admin/security/jwt-keys/rotate")
                    .add_header("Authorization", format!("Bearer {human_token}"))
                    .json(&json!({"key_id": second_key_id, "overlap_seconds": 300}))
                    .await
            }
        );
        let statuses = [
            second_rotation.status_code(),
            competing_rotation.status_code(),
        ];
        assert_eq!(
            statuses
                .iter()
                .filter(|&&status| status == StatusCode::OK)
                .count(),
            1
        );
        assert_eq!(
            statuses
                .iter()
                .filter(|&&status| status == StatusCode::BAD_REQUEST)
                .count(),
            1
        );
        let persisted_key_id = std::fs::read_to_string(key_dir.join("key-id")).unwrap();
        assert_eq!(persisted_key_id, second_key_id);
        let persisted_keys = Keys::from_config(&Config {
            jwt_private_key_pem: std::fs::read_to_string(key_dir.join("private.pem")).unwrap(),
            jwt_public_key_pem: std::fs::read_to_string(key_dir.join("public.pem")).unwrap(),
            jwt_key_id: persisted_key_id,
            jwt_passive_private_key_pem: Some(
                std::fs::read_to_string(key_dir.join("passive-private.pem")).unwrap(),
            ),
            jwt_passive_public_key_pem: Some(
                std::fs::read_to_string(key_dir.join("passive-public.pem")).unwrap(),
            ),
            jwt_passive_key_id: Some(
                std::fs::read_to_string(key_dir.join("passive-key-id")).unwrap(),
            ),
            jwt_passive_key_expires_at: Some(
                std::fs::read_to_string(key_dir.join("passive-key-expires-at"))
                    .unwrap()
                    .parse()
                    .unwrap(),
            ),
            ..test_config()
        })
        .expect("competing rotations must leave a loadable keyset");
        let jwks_after_race: serde_json::Value = server.get("/.well-known/jwks.json").await.json();
        assert_eq!(
            serde_json::to_value(persisted_keys.jwks()).unwrap(),
            jwks_after_race
        );
        assert!(persisted_keys.decode_token(&new_token).is_ok());

        let lifecycle_human_token =
            human_admin_login(&server, &human_username, human_password).await;
        enable_recent_mfa_for_human_token(&human_username, &lifecycle_human_token).await;
        let rollback = server
            .post("/v1/admin/security/jwt-keys/rollback")
            .add_header("Authorization", format!("Bearer {lifecycle_human_token}"))
            .json(&json!({"key_id": first_key_id.clone()}))
            .await;
        rollback.assert_status_ok();
        let rollback_body: serde_json::Value = rollback.json();
        assert_eq!(rollback_body["data"]["active_key_id"], first_key_id);
        assert_eq!(
            rollback_body["data"]["passive_key_ids"][0],
            format!("rotation-http-second-{suffix}")
        );
        let rollback_login = self::admin_login(&server).await;
        rollback_login.assert_status_ok();
        let rollback_token = rollback_login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .expect("rollback admin token should exist")
            .to_string();

        let retired = server
            .post("/v1/admin/security/jwt-keys/retire")
            .add_header("Authorization", format!("Bearer {lifecycle_human_token}"))
            .json(&json!({"key_id": rollback_body["data"]["passive_key_ids"][0]}))
            .await;
        retired.assert_status_ok();
        let jwks_after_retire = server.get("/.well-known/jwks.json").await;
        jwks_after_retire.assert_status_ok();
        assert_eq!(
            jwks_after_retire.json::<serde_json::Value>()["keys"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let old_token_after_retire = server
            .get("/protected")
            .add_header("Authorization", format!("Bearer {old_token}"))
            .await;
        assert_eq!(
            old_token_after_retire.status_code(),
            StatusCode::UNAUTHORIZED
        );

        let pool = setup_organization_test_pool().await;
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs WHERE event_type IN ('jwt_signing_key.rotated', 'jwt_signing_key.retired') AND detail LIKE $1",
        )
        .bind(format!("%rotation-http-{suffix}%"))
        .fetch_one(&pool)
        .await
        .expect("rotation audit query should succeed");
        assert!(audit_count >= 1);
        let human_actor = format!("user:{human_username}");
        let human_audit_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs
             WHERE event_type = 'jwt_signing_key.rotated'
               AND actor = $1
               AND detail LIKE $2",
        )
        .bind(&human_actor)
        .bind(format!("%rotation-http-{suffix}%"))
        .fetch_one(&pool)
        .await
        .expect("human JWT rotation audit query should succeed");
        assert!(
            human_audit_count >= 1,
            "JWT rotation must record human actor"
        );
        let human_lifecycle_audits: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs
             WHERE event_type IN ('jwt_signing_key.rollback', 'jwt_signing_key.retired')
               AND actor = $1",
        )
        .bind(&human_actor)
        .fetch_one(&pool)
        .await
        .expect("human JWT lifecycle audit query should succeed");
        assert!(
            human_lifecycle_audits >= 2,
            "JWT rollback and retirement must record the human actor"
        );

        // Competing rollback and retirement target the same live passive
        // key. The shared management lock must permit exactly one transition.
        let race_id = format!("cross-operation-{suffix}");
        let race_human_token = human_admin_login(&server, &human_username, human_password).await;
        enable_recent_mfa_for_human_token(&human_username, &race_human_token).await;
        server
            .post("/v1/admin/security/jwt-keys/rotate")
            .add_header("Authorization", format!("Bearer {race_human_token}"))
            .json(&json!({"key_id": race_id, "overlap_seconds": 300}))
            .await
            .assert_status_ok();
        let race_token = human_admin_login(&server, &human_username, human_password).await;
        enable_recent_mfa_for_human_token(&human_username, &race_token).await;
        let (rolled, retired) = tokio::join!(
            async {
                server
                    .post("/v1/admin/security/jwt-keys/rollback")
                    .add_header("Authorization", format!("Bearer {race_token}"))
                    .json(&json!({"key_id": first_key_id}))
                    .await
            },
            async {
                server
                    .post("/v1/admin/security/jwt-keys/retire")
                    .add_header("Authorization", format!("Bearer {race_token}"))
                    .json(&json!({"key_id": first_key_id}))
                    .await
            }
        );
        let persisted = read_persisted_jwt_keyset(&config);
        match (rolled.status_code(), retired.status_code()) {
            (StatusCode::OK, StatusCode::NOT_FOUND) => {
                assert_eq!(persisted.active_key_id(), first_key_id);
                assert_eq!(persisted.passive_key_ids(), vec![race_id]);
                assert!(persisted.decode_token(&rollback_token).is_ok());
            }
            (StatusCode::CONFLICT, StatusCode::OK) => {
                assert_eq!(persisted.active_key_id(), race_id);
                assert!(persisted.passive_key_ids().is_empty());
                assert!(persisted.decode_token(&rollback_token).is_err());
            }
            statuses => panic!("incompatible lifecycle outcomes: {statuses:?}"),
        }
        let jwks: serde_json::Value = server.get("/.well-known/jwks.json").await.json();
        assert_eq!(serde_json::to_value(persisted.jwks()).unwrap(), jwks);
        assert!(persisted.decode_token(&race_token).is_ok());
        server
            .get("/protected")
            .add_header("Authorization", format!("Bearer {race_token}"))
            .await
            .assert_status_ok();
        assert!(!key_dir.join("key-id.keylo-pending").exists());
        let _ = std::fs::remove_dir_all(key_dir);
    }

    #[tokio::test]
    async fn test_jwt_lifecycle_audit_failure_reports_error_after_commit() {
        let fixture_id = uuid::Uuid::new_v4();
        let suffix = fixture_id.simple().to_string();
        let key_dir = std::env::temp_dir().join(format!("keylo-jwt-audit-{suffix}"));
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&key_dir)
                .unwrap();
        }
        #[cfg(not(unix))]
        std::fs::create_dir(&key_dir).unwrap();
        let _cleanup = Cleanup(key_dir.clone());

        let path = |name: &str| key_dir.join(name).display().to_string();
        let initial_id = format!("audit-initial-{suffix}");
        let next_id = format!("audit-next-{suffix}");
        let human_username = format!("jwt-audit-human-{suffix}");
        let human_password = "JwtAuditHuman#123";
        let config = Config {
            jwt_key_id: initial_id.clone(),
            jwt_inline_key_overrides: false,
            enable_super_admin_bootstrap: true,
            super_admin_username: Some(human_username.clone()),
            super_admin_email: Some(format!("{human_username}@example.test")),
            super_admin_password: Some(human_password.to_string()),
            mfa_require_for_admins: true,
            jwt_private_key_path: path("private.pem"),
            jwt_public_key_path: path("public.pem"),
            jwt_key_id_path: path("key-id"),
            jwt_passive_private_key_path: path("passive-private.pem"),
            jwt_passive_public_key_path: path("passive-public.pem"),
            jwt_passive_key_id_path: path("passive-key-id"),
            jwt_passive_key_expires_at_path: path("passive-key-expires-at"),
            jwt_key_overlap_seconds: 300,
            ..test_config()
        };
        let server = setup_database_test_server_with_config(config.clone()).await;
        let pool = setup_organization_test_pool().await;
        let login = self::admin_login(&server).await;
        let token = login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_owned();
        let human_token = human_admin_login(&server, &human_username, human_password).await;
        enable_recent_mfa_for_human_token(&human_username, &human_token).await;

        // Restrict the real database fault to audit rows belonging to this
        // generated fixture; remove the constraint before asserting outcomes.
        for (operation, payload, active, passive) in [
            (
                "rotate",
                json!({"key_id": next_id, "overlap_seconds": 300}),
                &next_id,
                Some(&initial_id),
            ),
            (
                "rollback",
                json!({"key_id": initial_id}),
                &initial_id,
                Some(&next_id),
            ),
            ("retire", json!({"key_id": next_id}), &initial_id, None),
        ] {
            let constraint = format!("jwt_audit_fixture_{}", uuid::Uuid::new_v4().simple());
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "ALTER TABLE audit_logs ADD CONSTRAINT {constraint}
                 CHECK (event_type NOT LIKE 'jwt_signing_key.%' OR detail NOT LIKE '%{suffix}%')"
            )))
            .execute(&pool)
            .await
            .unwrap();
            let response = server
                .post(&format!("/v1/admin/security/jwt-keys/{operation}"))
                .add_header("Authorization", format!("Bearer {human_token}"))
                .json(&payload)
                .await;
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "ALTER TABLE audit_logs DROP CONSTRAINT {constraint}"
            )))
            .execute(&pool)
            .await
            .unwrap();

            assert_eq!(response.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
            let error: serde_json::Value = response.json();
            assert_eq!(error["error"], "database_error");
            let persisted = read_persisted_jwt_keyset(&config);
            assert_eq!(persisted.active_key_id(), *active);
            assert_eq!(
                persisted.passive_key_ids(),
                passive.cloned().into_iter().collect::<Vec<_>>()
            );
            let jwks: serde_json::Value = server.get("/.well-known/jwks.json").await.json();
            assert_eq!(serde_json::to_value(persisted.jwks()).unwrap(), jwks);
            assert!(persisted.decode_token(&token).is_ok());
            server
                .get("/protected")
                .add_header("Authorization", format!("Bearer {token}"))
                .await
                .assert_status_ok();
            assert!(!key_dir.join("key-id.keylo-pending").exists());
        }
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs WHERE event_type LIKE 'jwt_signing_key.%' AND detail LIKE $1",
        ).bind(format!("%{suffix}%")).fetch_one(&pool).await.unwrap();
        assert_eq!(
            count, 0,
            "the injected audit failures must actually prevent audit rows"
        );

        // The original signer was restored; the retired key must not
        // reappear in the persisted verification set.
        let persisted = read_persisted_jwt_keyset(&config);
        assert_eq!(persisted.active_key_id(), initial_id);
        assert!(persisted.passive_key_ids().is_empty());
        assert!(!key_dir.join("passive-private.pem").exists());
        assert!(!key_dir.join("passive-key-expires-at").exists());
    }

    #[test]
    fn test_keylo_process_refuses_unresolved_jwt_keyset_before_startup() {
        let root = std::env::temp_dir().join(format!(
            "keylo-pending-startup-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir(&root).unwrap();
        let marker = root.join("key-id.keylo-pending");
        std::fs::write(&marker, b"synthetic interrupted transaction").unwrap();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_keylo"))
            .env_clear()
            .env("ENVIRONMENT", "production")
            .env("JWT_KEY_ID_PATH", root.join("key-id"))
            .env("LLVM_PROFILE_FILE", root.join("startup-%p.profraw"))
            .current_dir(&root)
            .output()
            .expect("launch actual Keylo executable");
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("JWT key persistence requires operator recovery before startup"),
            "unresolved keyset must be the reason for startup rejection"
        );
        assert!(std::fs::read(&marker).unwrap() == b"synthetic interrupted transaction");
        assert!(!root.join("key-id").exists());
        assert!(!root.join("keys").exists());
        assert!(!root.join("private.pem").exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn test_oidc_public_client_token_request_rejects_a_secret() {
        let server = setup_database_test_server().await;
        let admin_login = self::admin_login(&server).await;
        admin_login.assert_status_ok();
        let admin_body: serde_json::Value = admin_login.json();
        let admin_token = admin_body["access_token"].as_str().unwrap();
        let client_id = format!(
            "public-oidc-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis()
        );
        let create = server
            .post("/v1/admin/oidc/clients")
            .add_header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({
                "client_id": client_id,
                "name": "Public OIDC test client",
                "client_type": "public",
                "redirect_uris": ["https://client.example.test/callback"]
            }))
            .await;
        create.assert_status_ok();

        let body = format!(
            "grant_type=authorization_code&code=invalid&redirect_uri=https%3A%2F%2Fclient.example.test%2Fcallback&client_id={}&client_secret=not-allowed&code_verifier={}",
            client_id,
            "a".repeat(43)
        );
        let response = server
            .post("/v1/oidc/token")
            .add_header("content-type", "application/x-www-form-urlencoded")
            .bytes(Bytes::from(body))
            .await;

        assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
        let response_body: serde_json::Value = response.json();
        assert_eq!(response_body["error"], "invalid_client");
    }

    #[tokio::test]
    async fn test_oidc_authorize_validates_before_redirect_and_returns_private_step() {
        let server = setup_database_test_server().await;
        let admin_login = self::admin_login(&server).await;
        admin_login.assert_status_ok();
        let admin_token = admin_login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let client_id = format!("oidc-browser-login-{}", uuid::Uuid::new_v4().simple());
        let create = server
            .post("/v1/admin/oidc/clients")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "client_id": client_id,
                "name": "OIDC browser login test",
                "client_type": "public",
                "redirect_uris": ["https://client.example.test/callback"]
            }))
            .await;
        create.assert_status_ok();

        let path = format!(
            "/v1/oidc/authorize?response_type=code&client_id={client_id}&redirect_uri=https%3A%2F%2Fclient.example.test%2Fcallback&scope=openid%20profile&state=client-state&nonce=test-nonce&code_challenge={}&code_challenge_method=S256",
            "a".repeat(43)
        );
        let navigation = server.get(&path).await;
        assert_eq!(navigation.status_code(), StatusCode::SEE_OTHER);
        assert_eq!(navigation.header("cache-control"), "no-store");
        assert_eq!(navigation.header("referrer-policy"), "no-referrer");
        assert_eq!(navigation.header("vary"), "Accept");
        let location = navigation.header("location").to_str().unwrap().to_owned();
        let fragment = location.strip_prefix("/oidc/authorize#").unwrap();
        let fields: std::collections::HashMap<_, _> =
            url::form_urlencoded::parse(fragment.as_bytes())
                .into_owned()
                .collect();
        assert_eq!(fields["client_id"], client_id);
        assert_eq!(
            fields["redirect_uri"],
            "https://client.example.test/callback"
        );
        assert_eq!(fields["state"], "client-state");
        assert_eq!(fields["nonce"], "test-nonce");
        assert_eq!(fields["code_challenge"], "a".repeat(43));
        assert!(!fields.contains_key("username"));
        assert!(!fields.contains_key("password"));

        let step = server
            .get(&path)
            .add_header("accept", "application/json")
            .await;
        assert_eq!(step.status_code(), StatusCode::OK);
        assert_eq!(step.header("cache-control"), "no-store");
        assert_eq!(step.header("referrer-policy"), "no-referrer");
        assert_eq!(step.header("vary"), "Accept");
        assert_eq!(
            step.json::<serde_json::Value>(),
            json!({
                "step": "login", "client_name": "OIDC browser login test", "scope": "openid profile"
            })
        );

        let invalid = server
            .get(&path.replace("client.example.test", "evil.example.test"))
            .await;
        assert_eq!(invalid.status_code(), StatusCode::BAD_REQUEST);
        assert!(invalid.maybe_header("location").is_none());
    }

    #[tokio::test]
    async fn test_oidc_browser_login_retries_wrong_credentials_without_changing_api_errors() {
        let pool = setup_organization_test_pool().await;
        let server = setup_database_test_server().await;
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let client_id = format!("oidc-browser-retry-{suffix}");
        db::create_oidc_client(
            &pool,
            &keylo::models::CreateOidcClientRequest {
                client_id: client_id.clone(),
                client_secret: None,
                name: "OIDC browser retry test".to_string(),
                description: None,
                client_type: "public".to_string(),
                redirect_uris: vec!["https://client.example.test/callback".to_string()],
                grant_types: None,
                scopes: None,
            },
        )
        .await
        .unwrap();

        let username = format!("oidc-browser-retry-user-{suffix}");
        let password = "OidcBrowserRetry#123";
        let user = db::create_user(
            &pool,
            &username,
            &format!("{username}@example.test"),
            Some(password),
        )
        .await
        .unwrap();
        let wrong_password =
            post_oidc_browser_login(&server, &client_id, &username, "WrongBrowserPassword#123")
                .await;
        assert_eq!(wrong_password.status_code(), StatusCode::UNAUTHORIZED);
        assert!(wrong_password.maybe_header("set-cookie").is_none());
        assert_eq!(wrong_password.header("cache-control"), "no-store");
        assert_eq!(wrong_password.header("referrer-policy"), "no-referrer");
        let failure: serde_json::Value = wrong_password.json();
        assert_eq!(failure["error"], "wrong_credentials");
        assert_eq!(failure["code"], 1001);
        assert!(!failure.to_string().contains(&username));
        assert!(!failure.to_string().contains("WrongBrowserPassword#123"));
        let session_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM oidc_browser_sessions WHERE user_id = $1")
                .bind(&user.id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(session_count, 0);

        let api_wrong_password = server
            .post("/v1/auth/token")
            .json(&json!({"client_id": username, "client_secret": "WrongBrowserPassword#123"}))
            .await;
        assert_eq!(api_wrong_password.status_code(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            api_wrong_password.json::<serde_json::Value>()["error"],
            "wrong_credentials"
        );

        let retry = post_oidc_browser_login(&server, &client_id, &username, password).await;
        assert_eq!(retry.status_code(), StatusCode::OK);
        assert!(retry
            .header("set-cookie")
            .to_str()
            .unwrap()
            .contains("keylo_oidc_session="));
        assert_eq!(
            retry.json::<serde_json::Value>(),
            json!({
                "step": "consent", "client_name": "OIDC browser retry test", "scope": "openid profile"
            })
        );
        let session_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM oidc_browser_sessions WHERE user_id = $1")
                .bind(&user.id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(session_count, 1);

        let inactive_username = format!("oidc-inactive-login-{suffix}");
        let inactive_user = db::create_user(
            &pool,
            &inactive_username,
            &format!("{inactive_username}@example.test"),
            Some(password),
        )
        .await
        .unwrap();
        db::set_user_active(&pool, &inactive_user.id, false)
            .await
            .unwrap();
        let inactive =
            post_oidc_browser_login(&server, &client_id, &inactive_username, password).await;
        assert_eq!(inactive.status_code(), StatusCode::UNAUTHORIZED);
        assert!(inactive.maybe_header("set-cookie").is_none());
        assert_eq!(
            inactive.json::<serde_json::Value>()["error"],
            "wrong_credentials"
        );

        let external_username = format!("oidc-external-login-{suffix}");
        let external_user = db::create_user(
            &pool,
            &external_username,
            &format!("{external_username}@example.test"),
            None,
        )
        .await
        .unwrap();
        db::create_external_user_mapping(
            &pool,
            "browser-login-test-provider",
            &format!("subject-{suffix}"),
            &external_user.id,
            None,
        )
        .await
        .unwrap();
        let external =
            post_oidc_browser_login(&server, &client_id, &external_username, password).await;
        assert_eq!(external.status_code(), StatusCode::UNAUTHORIZED);
        assert!(external.maybe_header("set-cookie").is_none());
        assert_eq!(
            external.json::<serde_json::Value>()["error"],
            "wrong_credentials"
        );

        let forced_username = format!("oidc-forced-change-{suffix}");
        let forced_user = db::create_user(
            &pool,
            &forced_username,
            &format!("{forced_username}@example.test"),
            Some(password),
        )
        .await
        .unwrap();
        db::reset_user_password(&pool, &forced_user.id, password, None)
            .await
            .unwrap();
        let forced_change =
            post_oidc_browser_login(&server, &client_id, &forced_username, password).await;
        assert_eq!(forced_change.status_code(), StatusCode::FORBIDDEN);
        assert!(forced_change.maybe_header("set-cookie").is_none());
        assert_eq!(
            forced_change.json::<serde_json::Value>()["error"],
            "password_change_required"
        );
    }

    #[tokio::test]
    async fn test_oidc_browser_login_rejects_suspended_members_and_disabled_organizations() {
        let pool = setup_organization_test_pool().await;
        let server = setup_database_test_server().await;
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let organization = db::create_organization(
            &pool,
            &format!("oidc-login-org-{suffix}"),
            "OIDC browser login organization test",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .unwrap();
        let owner = db::create_user(
            &pool,
            &format!("oidc-login-owner-{suffix}"),
            &format!("oidc-login-owner-{suffix}@example.test"),
            Some("OidcLoginOwner#123"),
        )
        .await
        .unwrap();
        let owner_principal = db::get_principal_by_ref(&pool, "user", &owner.id)
            .await
            .unwrap()
            .unwrap();
        db::upsert_organization_membership(
            &pool,
            &organization.id,
            &owner_principal.id,
            "active",
            None,
            Some(keylo::models::ORGANIZATION_MANAGEMENT_ROLE_OWNER),
        )
        .await
        .unwrap();
        let client_id = format!("oidc-organization-login-{suffix}");
        db::create_oidc_client_as_organization_manager(
            &pool,
            &organization.id,
            &owner_principal.id,
            &keylo::models::CreateOidcClientRequest {
                client_id: client_id.clone(),
                client_secret: None,
                name: "OIDC organization browser login test".to_string(),
                description: None,
                client_type: "public".to_string(),
                redirect_uris: vec!["https://client.example.test/callback".to_string()],
                grant_types: None,
                scopes: None,
            },
        )
        .await
        .unwrap();

        let username = format!("oidc-suspended-member-{suffix}");
        let password = "OidcSuspendedMember#123";
        let member = db::create_user(
            &pool,
            &username,
            &format!("{username}@example.test"),
            Some(password),
        )
        .await
        .unwrap();
        let member_principal = db::get_principal_by_ref(&pool, "user", &member.id)
            .await
            .unwrap()
            .unwrap();
        db::upsert_organization_membership(
            &pool,
            &organization.id,
            &member_principal.id,
            "suspended",
            None,
            None,
        )
        .await
        .unwrap();

        let suspended = post_oidc_browser_login(&server, &client_id, &username, password).await;
        assert_eq!(suspended.status_code(), StatusCode::UNAUTHORIZED);
        assert!(suspended.maybe_header("set-cookie").is_none());
        assert_eq!(
            suspended.json::<serde_json::Value>()["error"],
            "wrong_credentials"
        );
        let session_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM oidc_browser_sessions WHERE user_id = $1")
                .bind(&member.id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(session_count, 0);

        db::set_organization_status(&pool, &organization.id, "disabled")
            .await
            .unwrap();
        let disabled = post_oidc_browser_login(&server, &client_id, &username, password).await;
        assert_eq!(disabled.status_code(), StatusCode::NOT_FOUND);
        assert!(disabled.maybe_header("set-cookie").is_none());
    }

    #[tokio::test]
    async fn test_oidc_consent_denial_redirects_to_validated_client_with_state() {
        let server = setup_database_test_server().await;
        let database_url = required_test_database_url();
        let pool = db::init_db_pool(&database_url)
            .await
            .expect("TEST_DATABASE_URL database connection should succeed");
        let client_id = format!(
            "oidc-denial-{}",
            TEST_PREFIX_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        db::create_oidc_client(
            &pool,
            &keylo::models::CreateOidcClientRequest {
                client_id: client_id.clone(),
                client_secret: None,
                name: "OIDC denial test".to_string(),
                description: None,
                client_type: "public".to_string(),
                redirect_uris: vec!["https://client.example.test/callback".to_string()],
                grant_types: None,
                scopes: None,
            },
        )
        .await
        .unwrap();
        let username = format!("oidc-denial-user-{}", uuid::Uuid::new_v4());
        let user = db::create_user(
            &pool,
            &username,
            &format!("{username}@example.test"),
            Some("OidcConsentDenial#123"),
        )
        .await
        .unwrap();
        let browser_cookie = format!("oidc-denial-session-{}", uuid::Uuid::new_v4());
        db::create_browser_session(
            &pool,
            &browser_cookie,
            &keylo::models::OidcBrowserSession {
                user_id: user.id,
                expires_at: chrono::Utc::now().timestamp() + 3600,
            },
        )
        .await
        .unwrap();

        let response = server
            .post("/v1/oidc/consent")
            .add_header("content-type", "application/x-www-form-urlencoded")
            .add_header("Cookie", format!("keylo_oidc_session={browser_cookie}"))
            .bytes(Bytes::from(format!(
                "response_type=code&client_id={client_id}&redirect_uri=https%3A%2F%2Fclient.example.test%2Fcallback&scope=openid&state=client-state&nonce=test-nonce&code_challenge={}&code_challenge_method=S256&decision=deny",
                "a".repeat(43)
            )))
            .await;

        assert_eq!(response.status_code(), StatusCode::SEE_OTHER);
        let location_header = response.header("location");
        let location = location_header.to_str().unwrap();
        assert!(location.starts_with("https://client.example.test/callback?error=access_denied"));
        assert!(location.contains("state=client-state"));
        assert!(location.contains(&format!(
            "iss={}",
            urlencoding::encode(&test_config().oidc_issuer())
        )));
    }

    #[tokio::test]
    async fn test_oidc_client_security_updates_invalidate_pending_authorization_codes() {
        let server = setup_database_test_server().await;
        let admin_login = self::admin_login(&server).await;
        admin_login.assert_status_ok();
        let admin_token = admin_login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let client_id = format!(
            "oidc-disable-code-{}",
            TEST_PREFIX_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let create = server
            .post("/v1/admin/oidc/clients")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "client_id": client_id,
                "name": "OIDC code invalidation test",
                "client_type": "public",
                "redirect_uris": ["https://client.example.test/callback"]
            }))
            .await;
        create.assert_status_ok();
        let database_url = required_test_database_url();
        let pool = db::init_db_pool(&database_url)
            .await
            .expect("TEST_DATABASE_URL database connection should succeed");
        let username = format!("oidc-code-user-{}", uuid::Uuid::new_v4());
        let user = db::create_user(
            &pool,
            &username,
            &format!("{username}@example.test"),
            Some("OidcCodeInvalidation#123"),
        )
        .await
        .unwrap();
        let code = format!("oidc-pending-code-{}", uuid::Uuid::new_v4());
        db::create_authorization_code(
            &pool,
            &code,
            &keylo::models::OidcAuthorizationCode {
                client_id: client_id.clone(),
                organization_id: None,
                user_id: user.id.clone(),
                redirect_uri: "https://client.example.test/callback".to_string(),
                scopes: vec!["openid".to_string()],
                nonce: Some("test-nonce".to_string()),
                code_challenge: "a".repeat(43),
                expires_at: chrono::Utc::now().timestamp() + 300,
            },
        )
        .await
        .unwrap();

        let reconfigure = server
            .put(&format!("/v1/admin/oidc/clients/{client_id}"))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "redirect_uris": ["https://client.example.test/new-callback"]
            }))
            .await;
        reconfigure.assert_status_ok();
        assert!(
            db::get_active_authorization_code(&pool, &code)
                .await
                .unwrap()
                .is_none(),
            "changing redirect URIs must invalidate codes bound to the old URI"
        );
        let reconfigure_audits = db::get_recent_audit_logs(&pool, 20).await.unwrap();
        assert!(reconfigure_audits.iter().any(|(event_type, _, detail, _)| {
            event_type == "oidc_client.reconfigured"
                && detail.as_deref().is_some_and(|value| {
                    value.contains(&client_id)
                        && value.contains("invalidated_authorization_codes=1")
                })
        }));

        let code_after_reconfigure = format!("oidc-pending-code-{}", uuid::Uuid::new_v4());
        db::create_authorization_code(
            &pool,
            &code_after_reconfigure,
            &keylo::models::OidcAuthorizationCode {
                client_id: client_id.clone(),
                organization_id: None,
                user_id: user.id,
                redirect_uri: "https://client.example.test/new-callback".to_string(),
                scopes: vec!["openid".to_string()],
                nonce: Some("test-nonce-after-reconfigure".to_string()),
                code_challenge: "a".repeat(43),
                expires_at: chrono::Utc::now().timestamp() + 300,
            },
        )
        .await
        .unwrap();

        let disable = server
            .put(&format!("/v1/admin/oidc/clients/{client_id}"))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({"active": false}))
            .await;
        disable.assert_status_ok();
        assert!(
            db::get_active_authorization_code(&pool, &code_after_reconfigure)
                .await
                .unwrap()
                .is_none(),
            "disabling a client must invalidate its unredeemed authorization codes"
        );
        let audit_logs = db::get_recent_audit_logs(&pool, 20).await.unwrap();
        assert!(audit_logs.iter().any(|(event_type, _, detail, _)| {
            event_type == "oidc_client.disabled"
                && detail.as_deref().is_some_and(|value| {
                    value.contains(&client_id)
                        && value.contains("invalidated_authorization_codes=1")
                })
        }));
    }

    #[tokio::test]
    async fn test_disabled_user_oidc_browser_session_cannot_start_authorization() {
        let server = setup_database_test_server().await;
        let database_url = required_test_database_url();
        let pool = db::init_db_pool(&database_url)
            .await
            .expect("TEST_DATABASE_URL database connection should succeed");
        let username = format!("oidc-browser-disabled-{}", uuid::Uuid::new_v4());
        let user = db::create_user(
            &pool,
            &username,
            &format!("{username}@example.test"),
            Some("OidcBrowserDisabled#123"),
        )
        .await
        .unwrap();
        let client_id = format!(
            "oidc-browser-disabled-{}",
            TEST_PREFIX_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        db::create_oidc_client(
            &pool,
            &keylo::models::CreateOidcClientRequest {
                client_id: client_id.clone(),
                client_secret: None,
                name: "OIDC disabled browser session test".to_string(),
                description: None,
                client_type: "public".to_string(),
                redirect_uris: vec!["https://client.example.test/callback".to_string()],
                grant_types: None,
                scopes: None,
            },
        )
        .await
        .unwrap();
        let browser_cookie = format!("oidc-browser-session-{}", uuid::Uuid::new_v4());
        db::create_browser_session(
            &pool,
            &browser_cookie,
            &keylo::models::OidcBrowserSession {
                user_id: user.id.clone(),
                expires_at: chrono::Utc::now().timestamp() + 3600,
            },
        )
        .await
        .unwrap();
        db::set_user_active(&pool, &user.id, false).await.unwrap();

        let response = server
            .get(&format!(
                "/v1/oidc/authorize?response_type=code&client_id={client_id}&redirect_uri=https%3A%2F%2Fclient.example.test%2Fcallback&scope=openid&nonce=test-nonce&code_challenge=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&code_challenge_method=S256"
            ))
            .add_header("Cookie", format!("keylo_oidc_session={browser_cookie}"))
            .await;
        assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_password_change_revokes_refresh_and_oidc_browser_sessions() {
        let server = setup_database_test_server().await;
        let database_url = required_test_database_url();
        let pool = db::init_db_pool(&database_url)
            .await
            .expect("TEST_DATABASE_URL database connection should succeed");
        let username = format!("password-session-user-{}", uuid::Uuid::new_v4());
        let user = db::create_user(
            &pool,
            &username,
            &format!("{username}@example.test"),
            Some("OldPassword#123"),
        )
        .await
        .unwrap();
        let login = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": username,
                "client_secret": "OldPassword#123"
            }))
            .await;
        login.assert_status_ok();
        let tokens = login.json::<serde_json::Value>();
        let access_token = tokens["access_token"].as_str().unwrap();
        let refresh_token = tokens["refresh_token"].as_str().unwrap();
        let browser_cookie = format!("oidc-password-session-{}", uuid::Uuid::new_v4());
        db::create_browser_session(
            &pool,
            &browser_cookie,
            &keylo::models::OidcBrowserSession {
                user_id: user.id.clone(),
                expires_at: chrono::Utc::now().timestamp() + 3600,
            },
        )
        .await
        .unwrap();

        let change = server
            .post("/v1/user/change-password")
            .add_header("Authorization", format!("Bearer {access_token}"))
            .json(&json!({
                "current_password": "OldPassword#123",
                "new_password": "NewPassword#123"
            }))
            .await;
        change.assert_status_ok();
        assert!(
            db::resolve_browser_session(&pool, &browser_cookie)
                .await
                .unwrap()
                .is_none(),
            "password changes must revoke existing OIDC browser sessions"
        );
        let refresh = server
            .post("/v1/auth/refresh")
            .json(&json!({"refresh_token": refresh_token}))
            .await;
        assert_eq!(refresh.status_code(), StatusCode::UNAUTHORIZED);
        let audit_logs = db::get_recent_audit_logs(&pool, 20).await.unwrap();
        assert!(audit_logs.iter().any(|(event_type, _, detail, _)| {
            event_type == "user.password_changed"
                && detail.as_deref().is_some_and(|value| {
                    value.contains(&user.id)
                        && value.contains("revoked_refresh_sessions=1")
                        && value.contains("revoked_oidc_browser_sessions=1")
                })
        }));
    }

    #[tokio::test]
    async fn test_admin_password_reset_revokes_refresh_and_oidc_browser_sessions() {
        let human_username = format!("password-reset-admin-{}", uuid::Uuid::new_v4());
        let human_password = "PasswordResetAdmin#123";
        let mut config = test_config();
        config.enable_super_admin_bootstrap = true;
        config.super_admin_username = Some(human_username.clone());
        config.super_admin_email = Some(format!("{human_username}@example.test"));
        config.super_admin_password = Some(human_password.to_string());
        config.mfa_require_for_admins = true;
        let server = setup_database_test_server_with_config(config).await;
        let database_url = required_test_database_url();
        let pool = db::init_db_pool(&database_url)
            .await
            .expect("TEST_DATABASE_URL database connection should succeed");
        let username = format!("password-reset-user-{}", uuid::Uuid::new_v4());
        let user = db::create_user(
            &pool,
            &username,
            &format!("{username}@example.test"),
            Some("OldPassword#123"),
        )
        .await
        .unwrap();
        let login = server
            .post("/v1/auth/token")
            .json(&json!({"client_id": username, "client_secret": "OldPassword#123"}))
            .await;
        login.assert_status_ok();
        let refresh_token = login.json::<serde_json::Value>()["refresh_token"]
            .as_str()
            .unwrap()
            .to_string();
        let browser_cookie = format!("oidc-password-reset-{}", uuid::Uuid::new_v4());
        db::create_browser_session(
            &pool,
            &browser_cookie,
            &keylo::models::OidcBrowserSession {
                user_id: user.id.clone(),
                expires_at: chrono::Utc::now().timestamp() + 3600,
            },
        )
        .await
        .unwrap();
        let admin = self::admin_login(&server).await;
        admin.assert_status_ok();
        let admin_token = admin.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();

        let machine_reset = server
            .post(&format!("/v1/admin/users/{}/reset-password", user.id))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({"password": "NewPassword#123"}))
            .await;
        assert_eq!(machine_reset.status_code(), StatusCode::FORBIDDEN);

        let human_token = human_admin_login(&server, &human_username, human_password).await;
        let human_without_factor = server
            .post(&format!("/v1/admin/users/{}/reset-password", user.id))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({"password": "NewPassword#123"}))
            .await;
        assert_eq!(human_without_factor.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            human_without_factor.json::<serde_json::Value>()["error"],
            "mfa_enrollment_required"
        );

        enable_recent_mfa_for_human_token(&human_username, &human_token).await;
        let reset = server
            .post(&format!("/v1/admin/users/{}/reset-password", user.id))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({"password": "NewPassword#123"}))
            .await;
        reset.assert_status_ok();
        assert!(db::resolve_browser_session(&pool, &browser_cookie)
            .await
            .unwrap()
            .is_none());
        let refresh = server
            .post("/v1/auth/refresh")
            .json(&json!({"refresh_token": refresh_token}))
            .await;
        assert_eq!(refresh.status_code(), StatusCode::UNAUTHORIZED);

        let forced_login = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": username,
                "client_secret": "NewPassword#123"
            }))
            .await;
        forced_login.assert_status_ok();
        let forced_tokens: serde_json::Value = forced_login.json::<serde_json::Value>();
        assert_eq!(forced_tokens["password_change_required"], true);
        let forced_access_token = forced_tokens["access_token"].as_str().unwrap();
        let forced_refresh_token = forced_tokens["refresh_token"].as_str().unwrap();

        let blocked = server
            .get("/protected")
            .add_header("Authorization", format!("Bearer {forced_access_token}"))
            .await;
        assert_eq!(blocked.status_code(), StatusCode::FORBIDDEN);
        let blocked_body: serde_json::Value = blocked.json::<serde_json::Value>();
        assert_eq!(blocked_body["error"], "password_change_required");

        let change = server
            .post("/v1/user/change-password")
            .add_header("Authorization", format!("Bearer {forced_access_token}"))
            .json(&json!({
                "current_password": "NewPassword#123",
                "new_password": "FinalPassword#123"
            }))
            .await;
        change.assert_status_ok();
        assert!(
            !db::get_user_by_id(&pool, &user.id)
                .await
                .unwrap()
                .unwrap()
                .password_change_required
        );

        let forced_refresh = server
            .post("/v1/auth/refresh")
            .json(&json!({"refresh_token": forced_refresh_token}))
            .await;
        assert_eq!(forced_refresh.status_code(), StatusCode::UNAUTHORIZED);

        let final_login = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": username,
                "client_secret": "FinalPassword#123"
            }))
            .await;
        final_login.assert_status_ok();
        let final_tokens: serde_json::Value = final_login.json::<serde_json::Value>();
        assert!(final_tokens.get("password_change_required").is_none());
        let final_access_token = final_tokens["access_token"].as_str().unwrap();
        let allowed = server
            .get("/protected")
            .add_header("Authorization", format!("Bearer {final_access_token}"))
            .await;
        allowed.assert_status_ok();

        let logs = db::get_recent_audit_logs(&pool, 20).await.unwrap();
        assert!(logs.iter().any(
            |(event_type, _, detail, _)| event_type == "user.password_reset"
                && detail
                    .as_deref()
                    .is_some_and(|value| value.contains(&user.id)
                        && value.contains("revoked_refresh_sessions=1")
                        && value.contains("revoked_oidc_browser_sessions=1"))
        ));
        let expected_actor = format!("user:{human_username}");
        assert!(
            logs.iter().any(|(event_type, actor, _, _)| {
                event_type == "user.password_reset"
                    && actor.as_deref() == Some(expected_actor.as_str())
            }),
            "password reset audit must identify the human actor"
        );
    }

    #[tokio::test]
    async fn test_admin_verify_email_requires_human_recent_factor() {
        let human_username = format!("verify-email-admin-{}", uuid::Uuid::new_v4());
        let human_password = "VerifyEmailAdmin#123";
        let mut config = test_config();
        config.enable_super_admin_bootstrap = true;
        config.super_admin_username = Some(human_username.clone());
        config.super_admin_email = Some(format!("{human_username}@example.test"));
        config.super_admin_password = Some(human_password.to_string());
        config.mfa_require_for_admins = true;
        let server = setup_database_test_server_with_config(config).await;
        let pool = setup_organization_test_pool().await;
        let target_username = format!("verify-email-user-{}", uuid::Uuid::new_v4());
        let target = db::create_user(
            &pool,
            &target_username,
            &format!("{target_username}@example.test"),
            Some("VerifyEmailUser#123"),
        )
        .await
        .unwrap();
        assert!(!target.email_verified);

        let admin = self::admin_login(&server).await;
        admin.assert_status_ok();
        let machine_token = admin.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let machine_verify = server
            .post(&format!("/v1/admin/users/{}/verify-email", target.id))
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .await;
        assert_eq!(machine_verify.status_code(), StatusCode::FORBIDDEN);

        let human_token = human_admin_login(&server, &human_username, human_password).await;
        let human_without_factor = server
            .post(&format!("/v1/admin/users/{}/verify-email", target.id))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .await;
        assert_eq!(human_without_factor.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            human_without_factor.json::<serde_json::Value>()["error"],
            "mfa_enrollment_required"
        );

        enable_recent_mfa_for_human_token(&human_username, &human_token).await;
        let verified = server
            .post(&format!("/v1/admin/users/{}/verify-email", target.id))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .await;
        verified.assert_status_ok();
        assert_eq!(
            verified.json::<serde_json::Value>()["data"]["email_verified"],
            true
        );
        let stored = db::get_user_by_id(&pool, &target.id)
            .await
            .unwrap()
            .unwrap();
        assert!(stored.email_verified);

        let expected_actor = format!("user:{human_username}");
        let logs = db::get_recent_audit_logs(&pool, 20).await.unwrap();
        assert!(logs.iter().any(|(event_type, actor, detail, _)| {
            event_type == "user.email_verified"
                && actor.as_deref() == Some(expected_actor.as_str())
                && detail
                    .as_deref()
                    .is_some_and(|value| value.contains(&target.id))
        }));
    }

    async fn setup_config_entry_admin_test() -> (
        TestServer,
        sqlx::PgPool,
        String,
        String,
        String,
        String,
        serde_json::Value,
    ) {
        let human_username = format!("config-entry-admin-{}", uuid::Uuid::new_v4());
        let human_password = "ConfigEntryAdmin#123";
        let mut config = test_config();
        config.enable_super_admin_bootstrap = true;
        config.super_admin_username = Some(human_username.clone());
        config.super_admin_email = Some(format!("{human_username}@example.test"));
        config.super_admin_password = Some(human_password.to_string());
        config.mfa_require_for_admins = true;
        let server = setup_database_test_server_with_config(config).await;
        let pool = setup_organization_test_pool().await;
        let admin = self::admin_login(&server).await;
        admin.assert_status_ok();
        let machine_token = admin.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let human_token = human_admin_login(&server, &human_username, human_password).await;
        let key = format!("test.config.entry.{}", uuid::Uuid::new_v4().simple());
        let create_payload = json!({
            "key": key,
            "name": "Human controlled entry",
            "value": "safe",
            "enabled": true,
            "mutable": true,
            "sensitive": false,
            "allowed_values": ["safe", "strict"]
        });
        (
            server,
            pool,
            human_username,
            machine_token,
            human_token,
            key,
            create_payload,
        )
    }

    #[tokio::test]
    async fn test_admin_config_entry_create_update_requires_human_recent_factor() {
        let (server, pool, human_username, machine_token, human_token, key, create_payload) =
            setup_config_entry_admin_test().await;
        let machine_create = server
            .post("/v1/admin/config/entries")
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .json(&create_payload)
            .await;
        assert_eq!(machine_create.status_code(), StatusCode::FORBIDDEN);

        let human_without_factor = server
            .post("/v1/admin/config/entries")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&create_payload)
            .await;
        assert_eq!(human_without_factor.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            human_without_factor.json::<serde_json::Value>()["error"],
            "mfa_enrollment_required"
        );

        enable_recent_mfa_for_human_token(&human_username, &human_token).await;
        let created = server
            .post("/v1/admin/config/entries")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&create_payload)
            .await;
        created.assert_status_ok();
        assert_eq!(created.json::<serde_json::Value>()["data"]["version"], 1);

        let machine_update = server
            .put(&format!("/v1/admin/config/entries/{key}"))
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .json(&json!({"value": "strict", "expected_version": 1}))
            .await;
        assert_eq!(machine_update.status_code(), StatusCode::FORBIDDEN);

        let stale = server
            .put(&format!("/v1/admin/config/entries/{key}"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({"value": "strict", "expected_version": 0}))
            .await;
        assert_eq!(stale.status_code(), StatusCode::CONFLICT);
        assert_eq!(stale.json::<serde_json::Value>()["error"], "conflict");

        let updated = server
            .put(&format!("/v1/admin/config/entries/{key}"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({"value": "strict", "expected_version": 1}))
            .await;
        updated.assert_status_ok();
        assert_eq!(updated.json::<serde_json::Value>()["data"]["version"], 2);

        let expected_actor = format!("user:{human_username}");
        let logs = db::get_recent_audit_logs(&pool, 100).await.unwrap();
        for event_type in ["config.entry.created", "config.entry.updated"] {
            assert!(
                logs.iter().any(|(event, actor, detail, _)| {
                    event == event_type
                        && actor.as_deref() == Some(expected_actor.as_str())
                        && detail.as_deref().is_some_and(|value| value.contains(&key))
                }),
                "missing human audit actor for {event_type}"
            );
        }
    }

    #[tokio::test]
    async fn test_admin_config_entry_cache_deactivate_delete_require_human_recent_factor() {
        let (server, pool, human_username, machine_token, human_token, key, create_payload) =
            setup_config_entry_admin_test().await;
        let machine_create = server
            .post("/v1/admin/config/entries")
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .json(&create_payload)
            .await;
        assert_eq!(machine_create.status_code(), StatusCode::FORBIDDEN);
        let human_without_factor = server
            .post("/v1/admin/config/entries")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&create_payload)
            .await;
        assert_eq!(human_without_factor.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            human_without_factor.json::<serde_json::Value>()["error"],
            "mfa_enrollment_required"
        );
        enable_recent_mfa_for_human_token(&human_username, &human_token).await;
        let created = server
            .post("/v1/admin/config/entries")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&create_payload)
            .await;
        created.assert_status_ok();

        let machine_refresh = server
            .post("/v1/admin/config/entries/cache/refresh")
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .await;
        assert_eq!(machine_refresh.status_code(), StatusCode::FORBIDDEN);
        let refreshed = server
            .post("/v1/admin/config/entries/cache/refresh")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .await;
        refreshed.assert_status_ok();
        assert_eq!(
            refreshed.json::<serde_json::Value>()["data"]["refreshed"],
            true
        );

        let machine_deactivate = server
            .post(&format!("/v1/admin/config/entries/{key}/deactivate"))
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .await;
        assert_eq!(machine_deactivate.status_code(), StatusCode::FORBIDDEN);
        let deactivated = server
            .post(&format!("/v1/admin/config/entries/{key}/deactivate"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .await;
        deactivated.assert_status_ok();
        assert_eq!(
            deactivated.json::<serde_json::Value>()["data"]["enabled"],
            false
        );

        let machine_delete = server
            .delete(&format!("/v1/admin/config/entries/{key}"))
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .await;
        assert_eq!(machine_delete.status_code(), StatusCode::FORBIDDEN);
        let deleted = server
            .delete(&format!("/v1/admin/config/entries/{key}"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .await;
        deleted.assert_status_ok();
        assert!(deleted.json::<serde_json::Value>()["data"]["deleted_at"].is_string());

        let expected_actor = format!("user:{human_username}");
        let logs = db::get_recent_audit_logs(&pool, 100).await.unwrap();
        for event_type in ["config.entry.created", "config.cache.refreshed"] {
            assert!(
                logs.iter().any(|(event, actor, detail, _)| {
                    event == event_type
                        && actor.as_deref() == Some(expected_actor.as_str())
                        && (event == "config.cache.refreshed"
                            || detail.as_deref().is_some_and(|value| value.contains(&key)))
                }),
                "missing human audit actor for {event_type}"
            );
        }
        for event_type in ["config.entry.deactivated", "config.entry.deleted"] {
            assert!(
                logs.iter().any(|(event, actor, detail, _)| {
                    event == event_type
                        && actor.as_deref() == Some(expected_actor.as_str())
                        && detail.as_deref().is_some_and(|value| value.contains(&key))
                }),
                "missing human audit actor for {event_type}"
            );
        }
    }

    async fn setup_dictionary_admin_test() -> (
        TestServer,
        sqlx::PgPool,
        String,
        String,
        String,
        serde_json::Value,
    ) {
        let human_username = format!("dictionary-admin-{}", uuid::Uuid::new_v4());
        let human_password = "DictionaryAdmin#123";
        let mut config = test_config();
        config.enable_super_admin_bootstrap = true;
        config.super_admin_username = Some(human_username.clone());
        config.super_admin_email = Some(format!("{human_username}@example.test"));
        config.super_admin_password = Some(human_password.to_string());
        config.mfa_require_for_admins = true;
        let server = setup_database_test_server_with_config(config).await;
        let pool = setup_organization_test_pool().await;
        let admin = self::admin_login(&server).await;
        admin.assert_status_ok();
        let machine_token = admin.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let human_token = human_admin_login(&server, &human_username, human_password).await;
        let type_payload = json!({
            "code": format!("test.dictionary.type.{}", uuid::Uuid::new_v4().simple()),
            "name": "Human controlled dictionary",
            "label": "Human controlled dictionary"
        });
        (
            server,
            pool,
            human_username,
            machine_token,
            human_token,
            type_payload,
        )
    }

    #[tokio::test]
    async fn test_admin_dictionary_create_update_requires_human_recent_factor() {
        let (server, pool, human_username, machine_token, human_token, type_payload) =
            setup_dictionary_admin_test().await;
        let machine_create = server
            .post("/v1/admin/dictionaries/types")
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .json(&type_payload)
            .await;
        assert_eq!(machine_create.status_code(), StatusCode::FORBIDDEN);

        let human_without_factor = server
            .post("/v1/admin/dictionaries/types")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&type_payload)
            .await;
        assert_eq!(human_without_factor.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            human_without_factor.json::<serde_json::Value>()["error"],
            "mfa_enrollment_required"
        );

        enable_recent_mfa_for_human_token(&human_username, &human_token).await;
        let created = server
            .post("/v1/admin/dictionaries/types")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&type_payload)
            .await;
        created.assert_status_ok();
        let created_body = created.json::<serde_json::Value>();
        let type_id = created_body["data"]["id"]
            .as_str()
            .expect("created dictionary type id")
            .to_owned();
        assert_eq!(created_body["data"]["version"], 1);

        let machine_update = server
            .put(&format!("/v1/admin/dictionaries/types/{type_id}"))
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .json(&json!({"name": "Machine update", "version": 1}))
            .await;
        assert_eq!(machine_update.status_code(), StatusCode::FORBIDDEN);

        let stale = server
            .put(&format!("/v1/admin/dictionaries/types/{type_id}"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({"name": "Stale update", "version": 0}))
            .await;
        assert_eq!(stale.status_code(), StatusCode::CONFLICT);
        assert_eq!(stale.json::<serde_json::Value>()["error"], "conflict");

        let updated = server
            .put(&format!("/v1/admin/dictionaries/types/{type_id}"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({"name": "Human update", "version": 1}))
            .await;
        updated.assert_status_ok();
        assert_eq!(updated.json::<serde_json::Value>()["data"]["version"], 2);

        let duplicate = server
            .post("/v1/admin/dictionaries/types")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&type_payload)
            .await;
        assert_eq!(duplicate.status_code(), StatusCode::CONFLICT);

        let expected_actor = format!("user:{human_username}");
        let logs = db::get_recent_audit_logs(&pool, 100).await.unwrap();
        for event_type in ["dictionary.type.created", "dictionary.type.updated"] {
            assert!(
                logs.iter().any(|(event, actor, detail, _)| {
                    event == event_type
                        && actor.as_deref() == Some(expected_actor.as_str())
                        && detail
                            .as_deref()
                            .is_some_and(|value| value.contains(&type_id))
                }),
                "missing human audit actor for {event_type}"
            );
        }
    }

    async fn exercise_dictionary_lifecycle_mutations(
        server: &TestServer,
        machine_token: &str,
        human_token: &str,
        type_id: &str,
        data_id: &str,
    ) {
        let machine_type_delete = server
            .delete(&format!("/v1/admin/dictionaries/types/{type_id}"))
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .await;
        assert_eq!(machine_type_delete.status_code(), StatusCode::FORBIDDEN);
        let type_delete_with_data = server
            .delete(&format!("/v1/admin/dictionaries/types/{type_id}"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .await;
        assert_eq!(type_delete_with_data.status_code(), StatusCode::CONFLICT);

        let machine_refresh = server
            .post("/v1/admin/dictionaries/cache/refresh")
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .await;
        assert_eq!(machine_refresh.status_code(), StatusCode::FORBIDDEN);
        let refreshed = server
            .post("/v1/admin/dictionaries/cache/refresh")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .await;
        refreshed.assert_status_ok();
        assert_eq!(
            refreshed.json::<serde_json::Value>()["data"]["refreshed"],
            true
        );

        let machine_deactivate = server
            .post(&format!("/v1/admin/dictionaries/data/{data_id}/deactivate"))
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .await;
        assert_eq!(machine_deactivate.status_code(), StatusCode::FORBIDDEN);
        let deactivated = server
            .post(&format!("/v1/admin/dictionaries/data/{data_id}/deactivate"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .await;
        deactivated.assert_status_ok();
        assert_eq!(
            deactivated.json::<serde_json::Value>()["data"]["enabled"],
            false
        );

        let machine_data_delete = server
            .delete(&format!("/v1/admin/dictionaries/data/{data_id}"))
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .await;
        assert_eq!(machine_data_delete.status_code(), StatusCode::FORBIDDEN);
        let deleted_data = server
            .delete(&format!("/v1/admin/dictionaries/data/{data_id}"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .await;
        deleted_data.assert_status_ok();
        assert_eq!(
            deleted_data.json::<serde_json::Value>()["data"]["deleted"],
            true
        );

        let machine_type_deactivate = server
            .post(&format!(
                "/v1/admin/dictionaries/types/{type_id}/deactivate"
            ))
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .await;
        assert_eq!(machine_type_deactivate.status_code(), StatusCode::FORBIDDEN);
        let type_deactivated = server
            .post(&format!(
                "/v1/admin/dictionaries/types/{type_id}/deactivate"
            ))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .await;
        type_deactivated.assert_status_ok();

        let deleted_type = server
            .delete(&format!("/v1/admin/dictionaries/types/{type_id}"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .await;
        deleted_type.assert_status_ok();
    }

    #[tokio::test]
    async fn test_admin_dictionary_cache_deactivate_delete_requires_human_recent_factor() {
        let (server, pool, human_username, machine_token, human_token, type_payload) =
            setup_dictionary_admin_test().await;
        let machine_create = server
            .post("/v1/admin/dictionaries/types")
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .json(&type_payload)
            .await;
        assert_eq!(machine_create.status_code(), StatusCode::FORBIDDEN);
        let human_without_factor = server
            .post("/v1/admin/dictionaries/types")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&type_payload)
            .await;
        assert_eq!(human_without_factor.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            human_without_factor.json::<serde_json::Value>()["error"],
            "mfa_enrollment_required"
        );
        enable_recent_mfa_for_human_token(&human_username, &human_token).await;
        let created_type = server
            .post("/v1/admin/dictionaries/types")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&type_payload)
            .await;
        created_type.assert_status_ok();
        let type_id = created_type.json::<serde_json::Value>()["data"]["id"]
            .as_str()
            .expect("created dictionary type id")
            .to_owned();

        let data_payload = json!({
            "dictionary_type_id": type_id,
            "code": "active-value",
            "name": "Active value",
            "label": "Active value",
            "value": "active-value"
        });
        let machine_data = server
            .post("/v1/admin/dictionaries/data")
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .json(&data_payload)
            .await;
        assert_eq!(machine_data.status_code(), StatusCode::FORBIDDEN);
        let created_data = server
            .post("/v1/admin/dictionaries/data")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&data_payload)
            .await;
        created_data.assert_status_ok();
        let data_id = created_data.json::<serde_json::Value>()["data"]["id"]
            .as_str()
            .expect("created dictionary data id")
            .to_owned();

        exercise_dictionary_lifecycle_mutations(
            &server,
            &machine_token,
            &human_token,
            &type_id,
            &data_id,
        )
        .await;

        let expected_actor = format!("user:{human_username}");
        let logs = db::get_recent_audit_logs(&pool, 100).await.unwrap();
        for event_type in [
            "dictionary.type.created",
            "dictionary.data.created",
            "dictionary.cache.refreshed",
            "dictionary.data.deactivated",
            "dictionary.data.deleted",
            "dictionary.type.deactivated",
            "dictionary.type.deleted",
        ] {
            assert!(
                logs.iter().any(|(event, actor, _, _)| {
                    event == event_type && actor.as_deref() == Some(expected_actor.as_str())
                }),
                "missing human audit actor for {event_type}"
            );
        }
    }

    async fn setup_platform_file_admin_test() -> (TestServer, sqlx::PgPool, String, String, String)
    {
        let human_username = format!("platform-file-admin-{}", uuid::Uuid::new_v4());
        let human_password = "PlatformFileAdmin#123";
        let mut config = test_config();
        config.enable_super_admin_bootstrap = true;
        config.super_admin_username = Some(human_username.clone());
        config.super_admin_email = Some(format!("{human_username}@example.test"));
        config.super_admin_password = Some(human_password.to_string());
        config.mfa_require_for_admins = true;
        let server = setup_database_test_server_with_config(config).await;
        let pool = setup_organization_test_pool().await;
        let admin = self::admin_login(&server).await;
        admin.assert_status_ok();
        let machine_token = admin.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let human_token = human_admin_login(&server, &human_username, human_password).await;
        (server, pool, human_username, machine_token, human_token)
    }

    fn platform_file_payload(file_name: &str, content: &[u8]) -> serde_json::Value {
        json!({
            "file_name": file_name,
            "content_type": "text/plain",
            "content_base64": base64::engine::general_purpose::STANDARD.encode(content),
        })
    }

    #[tokio::test]
    async fn test_admin_platform_file_import_requires_human_recent_factor() {
        let (server, pool, human_username, machine_token, human_token) =
            setup_platform_file_admin_test().await;
        let content = b"platform file import content";
        let payload = platform_file_payload("human-import.txt", content);
        let machine_create = server
            .post("/v1/admin/files")
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .json(&payload)
            .await;
        assert_eq!(machine_create.status_code(), StatusCode::FORBIDDEN);

        let human_without_factor = server
            .post("/v1/admin/files")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&payload)
            .await;
        assert_eq!(human_without_factor.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            human_without_factor.json::<serde_json::Value>()["error"],
            "mfa_enrollment_required"
        );

        enable_recent_mfa_for_human_token(&human_username, &human_token).await;
        let created = server
            .post("/v1/admin/files")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&payload)
            .await;
        created.assert_status_ok();
        let body = created.json::<serde_json::Value>();
        let file_id = body["data"]["id"]
            .as_str()
            .expect("file import should return an id")
            .to_owned();
        assert_eq!(body["data"]["file_name"], "human-import.txt");
        assert_eq!(body["data"]["size_bytes"], content.len() as i64);
        assert_eq!(body["data"]["status"], "active");
        assert!(body["data"].get("content").is_none());

        let generic_get = server
            .get(&format!("/v1/admin/files/{file_id}"))
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .await;
        generic_get.assert_status_ok();
        assert_eq!(
            generic_get.json::<serde_json::Value>()["data"]["id"],
            file_id
        );

        let expected_actor = format!("user:{human_username}");
        let logs = db::get_recent_audit_logs(&pool, 100).await.unwrap();
        assert!(logs.iter().any(|(event, actor, detail, _)| {
            event == "platform.file.created"
                && actor.as_deref() == Some(expected_actor.as_str())
                && detail
                    .as_deref()
                    .is_some_and(|value| value.contains(&file_id))
        }));
    }

    #[tokio::test]
    async fn test_admin_platform_file_delete_requires_human_recent_factor_and_soft_deletes() {
        let (server, pool, human_username, machine_token, human_token) =
            setup_platform_file_admin_test().await;
        let content = b"platform file delete content";
        let payload = platform_file_payload("human-delete.txt", content);
        enable_recent_mfa_for_human_token(&human_username, &human_token).await;
        let created = server
            .post("/v1/admin/files")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&payload)
            .await;
        created.assert_status_ok();
        let file_id = created.json::<serde_json::Value>()["data"]["id"]
            .as_str()
            .expect("file import should return an id")
            .to_owned();

        let machine_delete = server
            .delete(&format!("/v1/admin/files/{file_id}"))
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .await;
        assert_eq!(machine_delete.status_code(), StatusCode::FORBIDDEN);

        let no_factor_token =
            human_admin_login(&server, &human_username, "PlatformFileAdmin#123").await;
        let human_without_factor = server
            .delete(&format!("/v1/admin/files/{file_id}"))
            .add_header("Authorization", format!("Bearer {no_factor_token}"))
            .await;
        assert_eq!(human_without_factor.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            human_without_factor.json::<serde_json::Value>()["error"],
            "mfa_required"
        );

        enable_recent_mfa_for_human_token(&human_username, &no_factor_token).await;
        let deleted = server
            .delete(&format!("/v1/admin/files/{file_id}"))
            .add_header("Authorization", format!("Bearer {no_factor_token}"))
            .await;
        deleted.assert_status_ok();
        let deleted_body = deleted.json::<serde_json::Value>();
        assert_eq!(deleted_body["data"]["status"], "deleted");
        assert!(deleted_body["data"]["deleted_at"].is_string());

        let generic_get = server
            .get(&format!("/v1/admin/files/{file_id}"))
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .await;
        assert_eq!(generic_get.status_code(), StatusCode::NOT_FOUND);

        let expected_actor = format!("user:{human_username}");
        let logs = db::get_recent_audit_logs(&pool, 100).await.unwrap();
        assert!(logs.iter().any(|(event, actor, detail, _)| {
            event == "platform.file.deleted"
                && actor.as_deref() == Some(expected_actor.as_str())
                && detail
                    .as_deref()
                    .is_some_and(|value| value.contains(&file_id))
        }));
    }

    async fn setup_tabular_admin_test() -> (TestServer, sqlx::PgPool, String, String, String) {
        let human_username = format!("tabular-admin-{}", uuid::Uuid::new_v4());
        let human_password = "TabularAdmin#123";
        let mut config = test_config();
        config.enable_super_admin_bootstrap = true;
        config.super_admin_username = Some(human_username.clone());
        config.super_admin_email = Some(format!("{human_username}@example.test"));
        config.super_admin_password = Some(human_password.to_string());
        config.mfa_require_for_admins = true;
        let server = setup_database_test_server_with_config(config).await;
        let pool = setup_organization_test_pool().await;
        let admin = self::admin_login(&server).await;
        admin.assert_status_ok();
        let machine_token = admin.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let human_token = human_admin_login(&server, &human_username, human_password).await;
        (server, pool, human_username, machine_token, human_token)
    }

    #[tokio::test]
    async fn test_admin_tabular_import_requires_human_recent_factor_and_audits() {
        let (server, pool, human_username, machine_token, human_token) =
            setup_tabular_admin_test().await;
        let target_username = format!("tabular-target-{}", uuid::Uuid::new_v4());
        let target = db::create_user(
            &pool,
            &target_username,
            &format!("{target_username}@example.test"),
            Some("TabularTarget#123"),
        )
        .await
        .unwrap();
        let csv = format!(
            "id,username,email,active\n{},tabular-updated,tabular-updated@example.test,false\n",
            target.id
        );
        let payload = json!({
            "content_base64": base64::engine::general_purpose::STANDARD.encode(csv.as_bytes())
        });

        let machine_import = server
            .post("/v1/admin/users/tabular/import")
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .json(&payload)
            .await;
        assert_eq!(machine_import.status_code(), StatusCode::FORBIDDEN);

        let human_without_factor = server
            .post("/v1/admin/users/tabular/import")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&payload)
            .await;
        assert_eq!(human_without_factor.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            human_without_factor.json::<serde_json::Value>()["error"],
            "mfa_enrollment_required"
        );

        enable_recent_mfa_for_human_token(&human_username, &human_token).await;
        let imported = server
            .post("/v1/admin/users/tabular/import")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&payload)
            .await;
        imported.assert_status_ok();
        let summary = imported.json::<serde_json::Value>();
        assert_eq!(summary["data"]["total"], 1);
        assert_eq!(summary["data"]["updated"], 1);
        let stored = db::get_user_by_id(&pool, &target.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.username, "tabular-updated");
        assert!(!stored.active);

        let expected_actor = format!("user:{human_username}");
        let logs = db::get_recent_audit_logs(&pool, 100).await.unwrap();
        assert!(logs.iter().any(|(event, actor, detail, _)| {
            event == "user.tabular_import"
                && actor.as_deref() == Some(expected_actor.as_str())
                && detail
                    .as_deref()
                    .is_some_and(|value| value.contains("rows=1"))
        }));
    }

    #[tokio::test]
    async fn test_admin_tabular_export_requires_human_recent_factor_and_redacts_secrets() {
        let (server, pool, human_username, machine_token, human_token) =
            setup_tabular_admin_test().await;
        let target_username = format!("tabular-export-{}", uuid::Uuid::new_v4());
        let target_password = "TabularExportSecret#123";
        let target = db::create_user(
            &pool,
            &target_username,
            &format!("{target_username}@example.test"),
            Some(target_password),
        )
        .await
        .unwrap();

        let machine_export = server
            .get("/v1/admin/users/tabular/export")
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .await;
        assert_eq!(machine_export.status_code(), StatusCode::FORBIDDEN);

        let human_without_factor = server
            .get("/v1/admin/users/tabular/export")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .await;
        assert_eq!(human_without_factor.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            human_without_factor.json::<serde_json::Value>()["error"],
            "mfa_enrollment_required"
        );

        enable_recent_mfa_for_human_token(&human_username, &human_token).await;
        let exported = server
            .get("/v1/admin/users/tabular/export")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .await;
        exported.assert_status_ok();
        let csv = exported.text();
        assert!(csv.starts_with("id,username,email,active\n"));
        assert!(csv.contains(&target.id));
        assert!(csv.contains(&target_username));
        assert!(csv.contains(&format!("{target_username}@example.test")));
        assert!(!csv.contains(target_password));

        let expected_actor = format!("user:{human_username}");
        let logs = db::get_recent_audit_logs(&pool, 100).await.unwrap();
        assert!(logs.iter().any(|(event, actor, detail, _)| {
            event == "user.tabular_export"
                && actor.as_deref() == Some(expected_actor.as_str())
                && detail
                    .as_deref()
                    .is_some_and(|value| value.contains("format="))
        }));
    }

    #[tokio::test]
    async fn test_admin_user_update_password_revokes_refresh_and_oidc_browser_sessions() {
        let (server, admin_token) = setup_human_admin_database_server("password-update").await;
        let database_url = required_test_database_url();
        let pool = db::init_db_pool(&database_url)
            .await
            .expect("TEST_DATABASE_URL database connection should succeed");
        let username = format!("password-update-user-{}", uuid::Uuid::new_v4());
        let user = db::create_user(
            &pool,
            &username,
            &format!("{username}@example.test"),
            Some("OldPassword#123"),
        )
        .await
        .unwrap();
        let login = server
            .post("/v1/auth/token")
            .json(&json!({"client_id": username, "client_secret": "OldPassword#123"}))
            .await;
        login.assert_status_ok();
        let refresh_token = login.json::<serde_json::Value>()["refresh_token"]
            .as_str()
            .unwrap()
            .to_string();
        let browser_cookie = format!("oidc-password-update-{}", uuid::Uuid::new_v4());
        db::create_browser_session(
            &pool,
            &browser_cookie,
            &keylo::models::OidcBrowserSession {
                user_id: user.id.clone(),
                expires_at: chrono::Utc::now().timestamp() + 3600,
            },
        )
        .await
        .unwrap();

        let update = server
            .put(&format!("/v1/admin/users/{}", user.id))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({"password": "NewPassword#123"}))
            .await;
        update.assert_status_ok();
        assert!(db::resolve_browser_session(&pool, &browser_cookie)
            .await
            .unwrap()
            .is_none());
        let refresh = server
            .post("/v1/auth/refresh")
            .json(&json!({"refresh_token": refresh_token}))
            .await;
        assert_eq!(refresh.status_code(), StatusCode::UNAUTHORIZED);
        let logs = db::get_recent_audit_logs(&pool, 20).await.unwrap();
        assert!(logs.iter().any(|(event_type, _, detail, _)| {
            event_type == "user.password_updated"
                && detail.as_deref().is_some_and(|value| {
                    value.contains(&user.id)
                        && value.contains("revoked_refresh_sessions=1")
                        && value.contains("revoked_oidc_browser_sessions=1")
                })
        }));
    }

    #[tokio::test]
    async fn test_invalid_auth_request() {
        let server = setup_database_test_server().await;

        let auth_payload = json!({
            "client_id": "invalid",
            "client_secret": "invalid"
        });

        let response = server.post("/v1/auth/token").json(&auth_payload).await;

        assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_invalid_refresh_token() {
        let server = setup_database_test_server().await;

        let refresh_payload = json!({
            "refresh_token": "invalid.jwt.token"
        });

        let response = server.post("/v1/auth/refresh").json(&refresh_payload).await;

        // A malformed refresh token must be rejected independently of database availability.
        let status = response.status_code();
        assert!(
            status == StatusCode::UNAUTHORIZED || status == StatusCode::BAD_REQUEST,
            "Expected 401/400, got {}",
            status
        );
    }

    #[tokio::test]
    async fn test_login_lockout_after_repeated_failures() {
        let server = setup_database_test_server().await;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let principal = format!("invalid-lockout-{}", ts);

        let auth_payload = json!({
            "client_id": principal,
            "client_secret": "wrong-password"
        });

        let first = server.post("/v1/auth/token").json(&auth_payload).await;
        assert_eq!(first.status_code(), StatusCode::UNAUTHORIZED);

        for _ in 0..4 {
            let response = server.post("/v1/auth/token").json(&auth_payload).await;
            assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
        }

        let locked = server.post("/v1/auth/token").json(&auth_payload).await;
        assert_eq!(locked.status_code(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn test_auth_token_rate_limit() {
        let config = Config {
            max_failed_login_attempts: 100, // 避免锁定逻辑先触发
            auth_rate_limit_max_requests: 3,
            auth_global_rate_limit_max_requests: 100,
            auth_rate_limit_window_seconds: 60,
            ..test_config()
        };
        let server = setup_database_test_server_with_config(config).await;

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let principal = format!("invalid-ratelimit-{}", ts);

        let auth_payload = json!({
            "client_id": principal,
            "client_secret": "wrong-password"
        });

        for _ in 0..3 {
            let response = server.post("/v1/auth/token").json(&auth_payload).await;
            assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
        }

        let limited = server.post("/v1/auth/token").json(&auth_payload).await;
        assert_eq!(limited.status_code(), StatusCode::TOO_MANY_REQUESTS);

        let metrics_resp = server.get("/metrics").await;
        metrics_resp.assert_status_ok();
        let metrics = metrics_resp.text();
        assert!(metrics.contains("keylo_rate_limit_rejections_total 1"));
    }

    #[tokio::test]
    async fn test_audit_export_is_resumable_and_redacts_sensitive_details() {
        let server = setup_database_test_server().await;
        let database_url = required_test_database_url();
        let pool = db::init_db_pool(&database_url).await.unwrap();
        db::run_migrations(&pool).await.unwrap();

        let event_type = format!("audit.export.test.{}", uuid::Uuid::new_v4());
        db::create_audit_log(
            &pool,
            &event_type,
            Some("principal:export-admin"),
            Some("client_secret=super-secret access_token=eyJheader.payload.signature"),
        )
        .await
        .unwrap();
        sleep(Duration::from_millis(5)).await;
        db::create_audit_log(
            &pool,
            &event_type,
            Some("principal:export-admin"),
            Some(r#"{"password":"plain-secret","operation":"read"}"#),
        )
        .await
        .unwrap();

        let login = self::admin_login(&server).await;
        login.assert_status_ok();
        let login_body: serde_json::Value = login.json();
        let admin_token = login_body["access_token"].as_str().unwrap();

        let audit_list = server
            .get("/v1/admin/audit-logs?limit=200&offset=0")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .await;
        audit_list.assert_status_ok();
        let audit_list_body: serde_json::Value = audit_list.json();
        assert_eq!(audit_list_body["pagination"]["limit"], 200);
        assert!(audit_list_body["data"].as_array().is_some_and(|rows| {
            rows.iter().any(|row| {
                row["event_type"] == event_type
                    && row["detail"].as_str().is_some_and(|detail| {
                        !detail.contains("super-secret") && !detail.contains("plain-secret")
                    })
            })
        }));

        let first = server
            .get(&format!(
                "/v1/admin/audit-logs/export?event_type={event_type}&limit=1"
            ))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .await;
        first.assert_status_ok();
        let first_body: serde_json::Value = first.json();
        assert_eq!(first_body["dedupe_key"], "id");
        let first_row = &first_body["data"][0];
        assert!(first_row["id"].as_str().is_some_and(|id| !id.is_empty()));
        let first_detail = first_row["detail"].as_str().unwrap();
        assert!(!first_detail.contains("super-secret"));
        assert!(!first_detail.contains("plain-secret"));
        let cursor = first_body["next_cursor"].as_str().unwrap();

        let second = server
            .get(&format!(
                "/v1/admin/audit-logs/export?event_type={event_type}&limit=1&cursor={cursor}"
            ))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .await;
        second.assert_status_ok();
        let second_body: serde_json::Value = second.json();
        let second_row = &second_body["data"][0];
        assert_ne!(first_row["id"], second_row["id"]);
        let second_detail = second_row["detail"].as_str().unwrap();
        assert!(!second_detail.contains("super-secret"));
        assert!(!second_detail.contains("plain-secret"));
        assert!(first_detail.contains("[REDACTED]") || second_detail.contains("[REDACTED]"));

        let ids = [
            first_row["id"].as_str().unwrap(),
            second_row["id"].as_str().unwrap(),
        ]
        .into_iter()
        .collect::<HashSet<_>>();
        assert_eq!(ids.len(), 2);
    }

    #[tokio::test]
    async fn test_admin_rotate_client_secret_revokes_refresh_tokens() {
        // Use a UNIQUE admin client for this test to avoid polluting the shared
        // cli-admin-root client (rotation leaves the secret changed in the DB and
        // ON CONFLICT DO NOTHING prevents subsequent seed calls from restoring it,
        // which would break other parallel tests that rely on cli-admin-root).
        //
        // Since is_admin_client is now stored in the DB (not from ADMIN_CLIENT_ID
        // env var at request time), seeding a unique client via setup_database_test_server
        // gives it admin privileges independently without affecting cli-admin-root.
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let rotate_client_id = format!("cli-rotate-test-{}", ts);
        let rotate_client_secret = "RotateTest123!";
        let human_username = format!("rotate-human-{}", ts);
        let human_password = "RotateHuman#123";

        let database_url = required_test_database_url();
        let mut config = test_config();
        config.enable_super_admin_bootstrap = true;
        config.super_admin_username = Some(human_username.clone());
        config.super_admin_email = Some(format!("{human_username}@example.test"));
        config.super_admin_password = Some(human_password.to_string());
        config.mfa_require_for_admins = true;
        config.redis_key_prefix = format!(
            "keylo-test-{}-rotate-{}",
            std::process::id(),
            TEST_PREFIX_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let router = match startup::init_app_router_with_db_and_admin(
            config,
            &database_url,
            &rotate_client_id,
            rotate_client_secret,
        )
        .await
        {
            Ok(r) => r,
            Err(error) => panic!("database-backed HTTP test router initialization failed: {error}"),
        };
        let server = TestServer::new(router);
        let admin_login_resp = server
            .post("/v1/admin/token")
            .json(&json!({
                "client_id": rotate_client_id,
                "client_secret": rotate_client_secret
            }))
            .await;
        admin_login_resp.assert_status_ok();
        let admin_login_body: serde_json::Value = admin_login_resp.json();
        let admin_access_token = admin_login_body["access_token"].as_str().unwrap();
        let admin_refresh_token = admin_login_body["refresh_token"].as_str().unwrap();

        let machine_rotate_resp = server
            .post(&format!(
                "/v1/admin/clients/{}/rotate-secret",
                rotate_client_id
            ))
            .add_header("Authorization", format!("Bearer {}", admin_access_token))
            .json(&json!({}))
            .await;
        assert_eq!(machine_rotate_resp.status_code(), StatusCode::FORBIDDEN);

        let human_access_token = human_admin_login(&server, &human_username, human_password).await;
        let human_without_factor = server
            .post(&format!(
                "/v1/admin/clients/{}/rotate-secret",
                rotate_client_id
            ))
            .add_header("Authorization", format!("Bearer {}", human_access_token))
            .json(&json!({}))
            .await;
        assert_eq!(human_without_factor.status_code(), StatusCode::FORBIDDEN);
        let human_error: serde_json::Value = human_without_factor.json();
        assert_eq!(human_error["error"], "mfa_enrollment_required");

        enable_recent_mfa_for_human_token(&human_username, &human_access_token).await;
        let rotate_resp = server
            .post(&format!(
                "/v1/admin/clients/{}/rotate-secret",
                rotate_client_id
            ))
            .add_header("Authorization", format!("Bearer {}", human_access_token))
            .json(&json!({}))
            .await;
        rotate_resp.assert_status_ok();
        let rotate_body: serde_json::Value = rotate_resp.json();
        assert_eq!(rotate_body["secret_generated"], true);
        let new_secret = rotate_body["new_secret"].as_str().unwrap();
        assert_ne!(new_secret, rotate_client_secret);

        let audit_pool = db::init_db_pool(&database_url)
            .await
            .expect("audit lookup pool should connect");
        let expected_actor = format!("user:{human_username}");
        let audit_actor: String = 'audit: {
            for _ in 0..40 {
                if let Some(actor) = sqlx::query_scalar(
                    "SELECT actor FROM audit_logs
                 WHERE event_type = 'admin.client.secret_rotated'
                   AND actor = $1
                 ORDER BY created_at DESC LIMIT 1",
                )
                .bind(&expected_actor)
                .fetch_optional(&audit_pool)
                .await
                .expect("human secret rotation audit lookup should succeed")
                {
                    break 'audit actor;
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
            panic!("human secret rotation audit was not written before timeout");
        };
        assert_eq!(audit_actor, format!("user:{human_username}"));

        let old_login = server
            .post("/v1/admin/token")
            .json(&json!({
                "client_id": rotate_client_id,
                "client_secret": rotate_client_secret
            }))
            .await;
        assert_eq!(old_login.status_code(), StatusCode::UNAUTHORIZED);

        let new_login = server
            .post("/v1/admin/token")
            .json(&json!({
                "client_id": rotate_client_id,
                "client_secret": new_secret
            }))
            .await;
        new_login.assert_status_ok();

        let refresh_resp = server
            .post("/v1/auth/refresh")
            .json(&json!({
                "refresh_token": admin_refresh_token
            }))
            .await;
        assert_eq!(refresh_resp.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_admin_rotate_client_secret_with_supplied_secret_does_not_echo_secret() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let human_username = format!("rotate-supplied-human-{}", ts);
        let human_password = "RotateSuppliedHuman#123";
        let mut config = test_config();
        config.enable_super_admin_bootstrap = true;
        config.super_admin_username = Some(human_username.clone());
        config.super_admin_email = Some(format!("{human_username}@example.test"));
        config.super_admin_password = Some(human_password.to_string());
        config.mfa_require_for_admins = true;
        let server = setup_database_test_server_with_config(config).await;
        let access_token = human_admin_login(&server, &human_username, human_password).await;
        enable_recent_mfa_for_human_token(&human_username, &access_token).await;

        let client_id = format!("managed-rotate-{}", ts);
        let supplied_secret = format!("ManagedRotate#{}!", ts);
        let create_resp = server
            .post("/v1/admin/clients")
            .add_header("Authorization", format!("Bearer {}", access_token))
            .json(&json!({
                "client_id": client_id,
                "client_secret": "ManagedRotate#Old1",
                "name": "Managed Rotate Client"
            }))
            .await;
        create_resp.assert_status_ok();

        let rotate_resp = server
            .post(&format!("/v1/admin/clients/{}/rotate-secret", client_id))
            .add_header("Authorization", format!("Bearer {}", access_token))
            .json(&json!({
                "new_secret": supplied_secret
            }))
            .await;
        rotate_resp.assert_status_ok();
        let rotate_body: serde_json::Value = rotate_resp.json();
        assert_eq!(rotate_body["secret_generated"], false);
        assert!(rotate_body.get("new_secret").is_none());
    }

    #[tokio::test]
    async fn test_admin_oidc_rotate_secret_requires_human_recent_factor() {
        let suffix = TEST_PREFIX_COUNTER.fetch_add(1, Ordering::Relaxed);
        let human_username = format!("oidc-rotate-human-{suffix}");
        let human_password = "OidcRotateHuman#123";
        let mut config = test_config();
        config.enable_super_admin_bootstrap = true;
        config.super_admin_username = Some(human_username.clone());
        config.super_admin_email = Some(format!("{human_username}@example.test"));
        config.super_admin_password = Some(human_password.to_string());
        config.mfa_require_for_admins = true;
        let server = setup_database_test_server_with_config(config).await;

        let machine_login = self::admin_login(&server).await;
        machine_login.assert_status_ok();
        let machine_token = machine_login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .expect("machine admin token must exist")
            .to_owned();
        let client_id = format!("oidc-rotate-{suffix}");
        let create = server
            .post("/v1/admin/oidc/clients")
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .json(&json!({
                "client_id": client_id,
                "client_secret": "OriginalOidcSecret#123",
                "name": "OIDC human rotation test",
                "client_type": "confidential",
                "redirect_uris": ["https://client.example.test/callback"]
            }))
            .await;
        create.assert_status_ok();

        let machine_list = server
            .get("/v1/admin/oidc/clients")
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .await;
        machine_list.assert_status_ok();

        let machine_rotate = server
            .post(&format!("/v1/admin/oidc/clients/{client_id}/rotate-secret"))
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .json(&json!({"new_secret": "MachineAttemptSecret#123"}))
            .await;
        assert_eq!(machine_rotate.status_code(), StatusCode::FORBIDDEN);

        let human_token = human_admin_login(&server, &human_username, human_password).await;
        let human_without_factor = server
            .post(&format!("/v1/admin/oidc/clients/{client_id}/rotate-secret"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({"new_secret": "HumanAttemptSecret#123"}))
            .await;
        assert_eq!(human_without_factor.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            human_without_factor.json::<serde_json::Value>()["error"],
            "mfa_enrollment_required"
        );
        enable_recent_mfa_for_human_token(&human_username, &human_token).await;
        let rotated = server
            .post(&format!("/v1/admin/oidc/clients/{client_id}/rotate-secret"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({"new_secret": "HumanRotatedSecret#123"}))
            .await;
        rotated.assert_status_ok();
        assert_eq!(
            rotated.json::<serde_json::Value>()["message"],
            "OIDC client secret rotated"
        );

        let pool = db::init_db_pool(&required_test_database_url())
            .await
            .expect("OIDC audit lookup pool should connect");
        let expected_actor = format!("user:{human_username}");
        let audit_actor: String = sqlx::query_scalar(
            "SELECT actor FROM audit_logs
             WHERE event_type = 'admin.oidc.client.secret_rotated'
               AND actor = $1
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(&expected_actor)
        .fetch_one(&pool)
        .await
        .expect("OIDC rotation audit should identify the human actor");
        assert_eq!(audit_actor, expected_actor);
    }

    #[tokio::test]
    async fn test_admin_client_management_api() {
        let (server, access_token) =
            setup_human_admin_database_server("client-management-human").await;
        let machine_login = self::admin_login(&server).await;
        machine_login.assert_status_ok();
        let machine_access_token = machine_login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .expect("machine admin token must exist")
            .to_owned();

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let managed_client = format!("managed-{}", ts);

        let create_resp = server
            .post("/v1/admin/clients")
            .add_header("Authorization", format!("Bearer {}", access_token))
            .json(&json!({
                "client_id": managed_client,
                "client_secret": "managed-secret",
                "name": "Managed Client",
                "description": "created by admin api"
            }))
            .await;
        create_resp.assert_status_ok();

        let list_resp = server
            .get("/v1/admin/clients")
            .add_header("Authorization", format!("Bearer {}", machine_access_token))
            .await;
        list_resp.assert_status_ok();
        let list_body: serde_json::Value = list_resp.json();
        let found = list_body["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == managed_client);
        assert!(found);

        let page_resp = server
            .get("/v1/admin/clients?limit=1&offset=0")
            .add_header("Authorization", format!("Bearer {}", machine_access_token))
            .await;
        page_resp.assert_status_ok();
        let page_body: serde_json::Value = page_resp.json();
        assert_eq!(page_body["pagination"]["limit"], 1);
        assert_eq!(page_body["pagination"]["offset"], 0);
        assert_eq!(page_body["pagination"]["has_more"], true);
        assert_eq!(page_body["pagination"]["next_offset"], 1);

        let disable_resp = server
            .put(&format!("/v1/admin/clients/{}", managed_client))
            .add_header("Authorization", format!("Bearer {}", access_token))
            .json(&json!({
                "active": false
            }))
            .await;
        disable_resp.assert_status_ok();

        let disabled_login = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": managed_client,
                "client_secret": "managed-secret"
            }))
            .await;
        assert_eq!(disabled_login.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_non_admin_cannot_access_admin_user_routes() {
        let server = setup_database_test_server().await;

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let username = format!("plain-user-{}", ts);
        let email = format!("{}@example.com", username);

        let register_resp = server
            .post("/v1/auth/register")
            .json(&json!({
                "username": username,
                "email": email,
                "password": "Password123!"
            }))
            .await;
        register_resp.assert_status_ok();

        let login_resp = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": username,
                "client_secret": "Password123!"
            }))
            .await;
        login_resp.assert_status_ok();
        let login_body: serde_json::Value = login_resp.json();
        let access_token = login_body["access_token"].as_str().unwrap();

        let list_users_resp = server
            .get("/v1/admin/users")
            .add_header("Authorization", format!("Bearer {}", access_token))
            .await;
        assert_eq!(list_users_resp.status_code(), StatusCode::FORBIDDEN);

        let list_clients_resp = server
            .get("/v1/admin/clients")
            .add_header("Authorization", format!("Bearer {}", access_token))
            .await;
        assert_eq!(list_clients_resp.status_code(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_admin_user_list_returns_stable_pagination_metadata() {
        let server = setup_database_test_server().await;
        let database_url = required_test_database_url();
        let pool = db::init_db_pool(&database_url).await.unwrap();
        db::run_migrations(&pool).await.unwrap();

        let suffix = uuid::Uuid::new_v4().simple().to_string();
        db::create_user(
            &pool,
            &format!("pagination-user-a-{suffix}"),
            &format!("pagination-user-a-{suffix}@example.test"),
            Some("PaginationA#123"),
        )
        .await
        .unwrap();
        sleep(Duration::from_millis(5)).await;
        db::create_user(
            &pool,
            &format!("pagination-user-b-{suffix}"),
            &format!("pagination-user-b-{suffix}@example.test"),
            Some("PaginationB#123"),
        )
        .await
        .unwrap();

        let login = self::admin_login(&server).await;
        login.assert_status_ok();
        let login_body: serde_json::Value = login.json();
        let admin_token = login_body["access_token"].as_str().unwrap();

        let first = server
            .get("/v1/admin/users?limit=1&offset=0")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .await;
        first.assert_status_ok();
        let first_body: serde_json::Value = first.json();
        assert_eq!(first_body["pagination"]["limit"], 1);
        assert_eq!(first_body["pagination"]["offset"], 0);
        assert_eq!(first_body["pagination"]["has_more"], true);
        assert_eq!(first_body["pagination"]["next_offset"], 1);
        let first_id = first_body["data"][0]["id"].as_str().unwrap();

        let second = server
            .get("/v1/admin/users?limit=1&offset=1")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .await;
        second.assert_status_ok();
        let second_body: serde_json::Value = second.json();
        assert_eq!(second_body["pagination"]["offset"], 1);
        assert_ne!(first_id, second_body["data"][0]["id"].as_str().unwrap());

        let empty = server
            .get("/v1/admin/users?limit=1&offset=1000000")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .await;
        empty.assert_status_ok();
        let empty_body: serde_json::Value = empty.json();
        assert_eq!(empty_body["data"], json!([]));
        assert_eq!(empty_body["pagination"]["has_more"], false);
        assert!(empty_body["pagination"]["next_offset"].is_null());
    }

    #[tokio::test]
    async fn test_admin_principal_list_returns_stable_pagination_metadata() {
        let server = setup_database_test_server().await;
        let database_url = required_test_database_url();
        let pool = db::init_db_pool(&database_url).await.unwrap();
        db::run_migrations(&pool).await.unwrap();

        let suffix = uuid::Uuid::new_v4().simple().to_string();
        db::create_user(
            &pool,
            &format!("principal-pagination-a-{suffix}"),
            &format!("principal-pagination-a-{suffix}@example.test"),
            Some("PrincipalA#123"),
        )
        .await
        .unwrap();
        sleep(Duration::from_millis(5)).await;
        db::create_user(
            &pool,
            &format!("principal-pagination-b-{suffix}"),
            &format!("principal-pagination-b-{suffix}@example.test"),
            Some("PrincipalB#123"),
        )
        .await
        .unwrap();

        let login = self::admin_login(&server).await;
        login.assert_status_ok();
        let login_body: serde_json::Value = login.json();
        let admin_token = login_body["access_token"].as_str().unwrap();

        let first = server
            .get("/v1/admin/principals?principal_type=user&limit=1&offset=0")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .await;
        first.assert_status_ok();
        let first_body: serde_json::Value = first.json();
        assert_eq!(first_body["pagination"]["limit"], 1);
        assert_eq!(first_body["pagination"]["offset"], 0);
        assert_eq!(first_body["pagination"]["has_more"], true);
        assert_eq!(first_body["pagination"]["next_offset"], 1);
        let first_id = first_body["data"][0]["id"].as_str().unwrap();

        let second = server
            .get("/v1/admin/principals?principal_type=user&limit=1&offset=1")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .await;
        second.assert_status_ok();
        let second_body: serde_json::Value = second.json();
        assert_eq!(second_body["pagination"]["offset"], 1);
        assert_ne!(first_id, second_body["data"][0]["id"].as_str().unwrap());
    }

    #[tokio::test]
    async fn test_admin_resource_list_returns_scoped_pagination_metadata() {
        let server = setup_database_test_server().await;
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let app = format!("pagination-app-{suffix}");
        let admin_login = self::admin_login(&server).await;
        admin_login.assert_status_ok();
        let admin_token = admin_login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();

        for code in ["first", "second"] {
            let response = server
                .post("/v1/admin/resources")
                .add_header("Authorization", format!("Bearer {admin_token}"))
                .json(&json!({
                    "app": app,
                    "resource_type": "menu",
                    "code": code,
                    "name": format!("Pagination {code}")
                }))
                .await;
            response.assert_status_ok();
        }

        let page = server
            .get(&format!(
                "/v1/admin/resources?app={app}&type=menu&limit=1&offset=0"
            ))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .await;
        page.assert_status_ok();
        let body: serde_json::Value = page.json();
        assert_eq!(body["data"].as_array().unwrap().len(), 1);
        assert_eq!(body["pagination"]["limit"], 1);
        assert_eq!(body["pagination"]["offset"], 0);
        assert_eq!(body["pagination"]["has_more"], true);
        assert_eq!(body["pagination"]["next_offset"], 1);
    }

    #[tokio::test]
    async fn test_inactive_user_cannot_get_auth_token() {
        let (server, admin_access_token) = setup_human_admin_database_server("inactive-user").await;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let username = format!("inactive-user-{}", ts);
        let email = format!("{}@example.com", username);

        let register_resp = server
            .post("/v1/auth/register")
            .json(&json!({
                "username": username,
                "email": email,
                "password": "Password123!"
            }))
            .await;
        register_resp.assert_status_ok();
        let register_body: serde_json::Value = register_resp.json();
        let user_id = register_body["data"]["id"].as_str().unwrap();

        let disable_resp = server
            .put(&format!("/v1/admin/users/{}", user_id))
            .add_header("Authorization", format!("Bearer {}", admin_access_token))
            .json(&json!({
                "active": false
            }))
            .await;
        disable_resp.assert_status_ok();

        let login_resp = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": username,
                "client_secret": "Password123!"
            }))
            .await;
        assert_eq!(login_resp.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_service_can_introspect_user_access_token() {
        let (server, admin_access_token) =
            setup_human_admin_database_server("service-introspect-human").await;

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let service_id = format!("agileboot-admin-{}", ts);
        let username = format!("introspect-user-{}", ts);
        let email = format!("{}@example.com", username);

        let create_service_resp = server
            .post("/v1/admin/services")
            .add_header("Authorization", format!("Bearer {admin_access_token}"))
            .json(&json!({
                "service_id": service_id,
                "service_secret": "service-secret",
                "name": "AgileBoot Admin",
                "description": "integration test service",
                "allowed_scopes": ["read"],
                "allowed_audiences": ["admin-backend"]
            }))
            .await;
        create_service_resp.assert_status_ok();

        let service_login_resp = server
            .post("/v1/service/token")
            .json(&json!({
                "service_id": service_id,
                "service_secret": "service-secret",
                "audience": "admin-backend",
                "scope": "read"
            }))
            .await;
        service_login_resp.assert_status_ok();
        let service_login_body: serde_json::Value = service_login_resp.json();
        let service_access_token = service_login_body["access_token"].as_str().unwrap();

        let register_resp = server
            .post("/v1/auth/register")
            .json(&json!({
                "username": username,
                "email": email,
                "password": "Password123!"
            }))
            .await;
        register_resp.assert_status_ok();
        let registered_user: serde_json::Value = register_resp.json();
        let user_id = registered_user["data"]["id"].as_str().unwrap();

        let user_login_resp = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": username,
                "client_secret": "Password123!"
            }))
            .await;
        user_login_resp.assert_status_ok();
        let user_login_body: serde_json::Value = user_login_resp.json();
        let user_access_token = user_login_body["access_token"].as_str().unwrap();
        let user_refresh_token = user_login_body["refresh_token"].as_str().unwrap();

        let introspect_resp = server
            .post("/v1/auth/introspect")
            .add_header("Authorization", format!("Bearer {}", service_access_token))
            .json(&json!({
                "token": user_access_token
            }))
            .await;
        introspect_resp.assert_status_ok();
        let introspect_body: serde_json::Value = introspect_resp.json();

        assert_eq!(introspect_body["active"], true);
        assert_eq!(introspect_body["sub"], format!("user:{}", username));
        assert_eq!(introspect_body["aud"], "admin-backend");
        assert_eq!(introspect_body["role"], json!(["user"]));
        assert_eq!(introspect_body["token_type"], "access");

        let disable_user = server
            .put(&format!("/v1/admin/users/{}", user_id))
            .add_header("Authorization", format!("Bearer {}", admin_access_token))
            .json(&json!({ "active": false }))
            .await;
        disable_user.assert_status_ok();

        let audit_logs = db::list_audit_logs(
            &sqlx::PgPool::connect(&required_test_database_url())
                .await
                .unwrap(),
            20,
            0,
        )
        .await
        .unwrap();
        assert!(audit_logs.iter().any(|log| {
            log.0 == "user.disabled"
                && log.2.as_deref().is_some_and(|detail| {
                    detail.contains("revoked_refresh_sessions=1")
                        && detail.contains("revoked_oidc_browser_sessions=0")
                })
        }));

        let protected_response = server
            .get("/protected")
            .add_header("Authorization", format!("Bearer {}", user_access_token))
            .await;
        assert_eq!(protected_response.status_code(), StatusCode::UNAUTHORIZED);

        let disabled_introspection = server
            .post("/v1/auth/introspect")
            .add_header("Authorization", format!("Bearer {}", service_access_token))
            .json(&json!({ "token": user_access_token }))
            .await;
        disabled_introspection.assert_status_ok();
        let disabled_body: serde_json::Value = disabled_introspection.json();
        assert_eq!(disabled_body, json!({ "active": false }));

        let refresh_response = server
            .post("/v1/auth/refresh")
            .json(&json!({ "refresh_token": user_refresh_token }))
            .await;
        assert_eq!(refresh_response.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_service_registration_metadata_and_custom_token_ttl() {
        let (server, admin_access_token) =
            setup_human_admin_database_server("service-metadata-human").await;

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let service_id = format!("metadata-service-{}", ts);

        let create_service_resp = server
            .post("/v1/admin/services")
            .add_header("Authorization", format!("Bearer {}", admin_access_token))
            .json(&json!({
                "service_id": service_id,
                "service_secret": "service-secret",
                "name": "Metadata Service",
                "description": "integration metadata test service",
                "allowed_scopes": ["read", "write"],
                "allowed_audiences": ["inventory-svc"],
                "integration_type": "third_party",
                "introspection_allowed": true,
                "token_ttl_seconds": 120,
                "owner": "Platform",
                "contact": "platform@example.com"
            }))
            .await;
        create_service_resp.assert_status_ok();

        let get_service_resp = server
            .get(&format!("/v1/admin/services/{}", service_id))
            .add_header("Authorization", format!("Bearer {}", admin_access_token))
            .await;
        get_service_resp.assert_status_ok();
        let service_body: serde_json::Value = get_service_resp.json();
        assert_eq!(service_body["integration_type"], "third_party");
        assert_eq!(service_body["introspection_allowed"], true);
        assert_eq!(service_body["token_ttl_seconds"], 120);
        assert_eq!(service_body["owner"], "Platform");
        assert_eq!(service_body["contact"], "platform@example.com");

        let service_login_resp = server
            .post("/v1/service/token")
            .json(&json!({
                "service_id": service_id,
                "service_secret": "service-secret",
                "audience": "inventory-svc",
                "scope": "read"
            }))
            .await;
        service_login_resp.assert_status_ok();
        let service_login_body: serde_json::Value = service_login_resp.json();
        assert_eq!(service_login_body["expires_in"], 120);
        assert_eq!(service_login_body["scope"], "read");

        let wrong_audience = server
            .post("/v1/service/token")
            .json(&json!({
                "service_id": service_id,
                "service_secret": "service-secret",
                "audience": "other-service",
                "scope": "read"
            }))
            .await;
        assert_eq!(wrong_audience.status_code(), StatusCode::FORBIDDEN);

        let wrong_scope = server
            .post("/v1/service/token")
            .json(&json!({
                "service_id": service_id,
                "service_secret": "service-secret",
                "audience": "inventory-svc",
                "scope": "admin"
            }))
            .await;
        assert_eq!(wrong_scope.status_code(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_service_registration_normalizes_scope_and_audience_lists() {
        let (server, admin_access_token) =
            setup_human_admin_database_server("service-normalize-human").await;

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let service_id = format!("normalized-service-{}", ts);

        let create_service_resp = server
            .post("/v1/admin/services")
            .add_header("Authorization", format!("Bearer {}", admin_access_token))
            .json(&json!({
                "service_id": service_id,
                "service_secret": "service-secret",
                "name": "Normalized Service",
                "allowed_scopes": [" write ", "read", "write"],
                "allowed_audiences": [" inventory-svc ", "inventory-svc"]
            }))
            .await;
        create_service_resp.assert_status_ok();

        let get_service_resp = server
            .get(&format!("/v1/admin/services/{}", service_id))
            .add_header("Authorization", format!("Bearer {}", admin_access_token))
            .await;
        get_service_resp.assert_status_ok();
        let service_body: serde_json::Value = get_service_resp.json();
        assert_eq!(service_body["allowed_scopes"], json!(["read", "write"]));
        assert_eq!(service_body["allowed_audiences"], json!(["inventory-svc"]));
    }

    #[tokio::test]
    async fn test_service_registration_rejects_invalid_scope_list() {
        let (server, admin_access_token) =
            setup_human_admin_database_server("service-invalid-scope-human").await;

        let service_id = format!(
            "invalid-scope-service-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis()
        );

        let create_service_resp = server
            .post("/v1/admin/services")
            .add_header("Authorization", format!("Bearer {}", admin_access_token))
            .json(&json!({
                "service_id": service_id,
                "service_secret": "service-secret",
                "name": "Invalid Scope Service",
                "allowed_scopes": ["read write"],
                "allowed_audiences": ["inventory-svc"]
            }))
            .await;
        assert_eq!(create_service_resp.status_code(), StatusCode::BAD_REQUEST);
        let body: serde_json::Value = create_service_resp.json();
        assert_eq!(body["error"], "invalid_request");
    }

    #[tokio::test]
    async fn test_service_introspection_can_be_disabled_per_service() {
        let (server, admin_access_token) =
            setup_human_admin_database_server("service-no-introspect-human").await;

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let service_id = format!("no-introspect-service-{}", ts);

        let create_service_resp = server
            .post("/v1/admin/services")
            .add_header("Authorization", format!("Bearer {}", admin_access_token))
            .json(&json!({
                "service_id": service_id,
                "service_secret": "service-secret",
                "name": "No Introspect Service",
                "allowed_scopes": ["read"],
                "allowed_audiences": ["admin-backend"],
                "introspection_allowed": false
            }))
            .await;
        create_service_resp.assert_status_ok();

        let service_login_resp = server
            .post("/v1/service/token")
            .json(&json!({
                "service_id": service_id,
                "service_secret": "service-secret",
                "audience": "admin-backend",
                "scope": "read"
            }))
            .await;
        service_login_resp.assert_status_ok();
        let service_login_body: serde_json::Value = service_login_resp.json();
        let service_access_token = service_login_body["access_token"].as_str().unwrap();

        let introspect_resp = server
            .post("/v1/service/introspect")
            .add_header("Authorization", format!("Bearer {}", service_access_token))
            .json(&json!({
                "token": service_access_token
            }))
            .await;
        assert_eq!(introspect_resp.status_code(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_service_rotate_secret_with_supplied_secret_does_not_echo_secret() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let human_username = format!("service-rotate-human-{ts}");
        let human_password = "ServiceRotateHuman#123";
        let mut config = test_config();
        config.enable_super_admin_bootstrap = true;
        config.super_admin_username = Some(human_username.clone());
        config.super_admin_email = Some(format!("{human_username}@example.test"));
        config.super_admin_password = Some(human_password.to_string());
        config.mfa_require_for_admins = true;
        let server = setup_database_test_server_with_config(config).await;

        let admin_login_resp = self::admin_login(&server).await;
        admin_login_resp.assert_status_ok();
        let admin_body: serde_json::Value = admin_login_resp.json();
        let admin_access_token = admin_body["access_token"].as_str().unwrap();
        let create_human_token = human_admin_login(&server, &human_username, human_password).await;
        enable_recent_mfa_for_human_token(&human_username, &create_human_token).await;

        let service_id = format!("rotate-service-{}", ts);
        let supplied_secret = format!("RotateSvc#{}!", ts);

        let create_service_resp = server
            .post("/v1/admin/services")
            .add_header("Authorization", format!("Bearer {create_human_token}"))
            .json(&json!({
                "service_id": service_id,
                "service_secret": "RotateSvc#Old1",
                "name": "Rotate Service",
                "allowed_scopes": ["read"],
                "allowed_audiences": ["admin-backend"]
            }))
            .await;
        create_service_resp.assert_status_ok();

        let machine_rotate = server
            .post(&format!("/v1/admin/services/{}/rotate-secret", service_id))
            .add_header("Authorization", format!("Bearer {}", admin_access_token))
            .json(&json!({
                "new_secret": supplied_secret.clone()
            }))
            .await;
        assert_eq!(machine_rotate.status_code(), StatusCode::FORBIDDEN);

        let human_token = human_admin_login(&server, &human_username, human_password).await;
        let human_without_factor = server
            .post(&format!("/v1/admin/services/{}/rotate-secret", service_id))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({"new_secret": supplied_secret.clone()}))
            .await;
        assert_eq!(human_without_factor.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            human_without_factor.json::<serde_json::Value>()["error"],
            "mfa_required"
        );

        enable_recent_mfa_for_human_token(&human_username, &human_token).await;
        let rotate_resp = server
            .post(&format!("/v1/admin/services/{}/rotate-secret", service_id))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({"new_secret": supplied_secret.clone()}))
            .await;
        rotate_resp.assert_status_ok();
        let rotate_body: serde_json::Value = rotate_resp.json();
        assert_eq!(rotate_body["secret_generated"], false);
        assert!(rotate_body.get("new_secret").is_none());

        let pool = setup_organization_test_pool().await;
        let expected_actor = format!("user:{human_username}");
        let human_audit_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs
             WHERE event_type = 'service.secret.rotated' AND actor = $1",
        )
        .bind(&expected_actor)
        .fetch_one(&pool)
        .await
        .expect("service rotation audit lookup should succeed");
        assert!(
            human_audit_count >= 1,
            "service rotation must record human actor"
        );
    }

    #[tokio::test]
    async fn test_identity_source_admin_api_crud() {
        let human_username = format!("identity-source-human-{}", uuid::Uuid::new_v4());
        let human_password = "IdentitySourceHuman#123";
        let mut config = test_config();
        config.enable_super_admin_bootstrap = true;
        config.super_admin_username = Some(human_username.clone());
        config.super_admin_email = Some(format!("{human_username}@example.test"));
        config.super_admin_password = Some(human_password.to_string());
        config.mfa_require_for_admins = true;
        let server = setup_database_test_server_with_config(config).await;

        let admin_login_resp = self::admin_login(&server).await;
        admin_login_resp.assert_status_ok();
        let admin_body: serde_json::Value = admin_login_resp.json();
        let admin_access_token = admin_body["access_token"].as_str().unwrap();

        let source_name = format!(
            "github-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis()
        );

        let create_resp = server
            .post("/v1/admin/identity-sources")
            .add_header("Authorization", format!("Bearer {}", admin_access_token))
            .json(&json!({
                "name": source_name,
                "source_type": "oauth2",
                "display_name": "GitHub",
                "description": "GitHub OAuth identity source",
                "config": {
                    "provider": "github",
                    "issuer": "https://github.com"
                },
                "claim_mapping": {
                    "external_id": "id",
                    "email": "email"
                },
                "jit_enabled": true
            }))
            .await;
        create_resp.assert_status_ok();
        let create_body: serde_json::Value = create_resp.json();
        assert_eq!(create_body["name"], source_name);
        assert_eq!(create_body["source_type"], "oauth2");
        assert_eq!(create_body["display_name"], "GitHub");
        assert_eq!(create_body["jit_enabled"], true);
        assert_eq!(create_body["auto_link_enabled"], true);
        assert_eq!(create_body["active"], true);
        assert_eq!(create_body["allowed_user_class"], "external_customer");
        assert_eq!(create_body["organization_strategy"], "none");
        assert!(create_body["organization_id"].is_null());
        let source_id = create_body["id"].as_str().unwrap();

        let get_resp = server
            .get(&format!("/v1/admin/identity-sources/{}", source_id))
            .add_header("Authorization", format!("Bearer {}", admin_access_token))
            .await;
        get_resp.assert_status_ok();
        let get_body: serde_json::Value = get_resp.json();
        assert_eq!(get_body["config"]["provider"], "github");

        let machine_update = server
            .put(&format!("/v1/admin/identity-sources/{}", source_id))
            .add_header("Authorization", format!("Bearer {}", admin_access_token))
            .json(&json!({
                "display_name": "GitHub Enterprise",
                "active": false,
                "claim_mapping": {
                    "external_id": "sub",
                    "email": "email"
                }
            }))
            .await;
        assert_eq!(machine_update.status_code(), StatusCode::FORBIDDEN);

        let human_token = human_admin_login(&server, &human_username, human_password).await;
        let human_without_factor = server
            .put(&format!("/v1/admin/identity-sources/{source_id}"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({
                "display_name": "GitHub Enterprise",
                "active": false,
                "claim_mapping": {
                    "external_id": "sub",
                    "email": "email"
                }
            }))
            .await;
        assert_eq!(human_without_factor.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            human_without_factor.json::<serde_json::Value>()["error"],
            "mfa_enrollment_required"
        );

        enable_recent_mfa_for_human_token(&human_username, &human_token).await;
        let update_resp = server
            .put(&format!("/v1/admin/identity-sources/{source_id}"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({
                "display_name": "GitHub Enterprise",
                "active": false,
                "claim_mapping": {
                    "external_id": "sub",
                    "email": "email"
                }
            }))
            .await;
        update_resp.assert_status_ok();
        let update_body: serde_json::Value = update_resp.json();
        assert_eq!(update_body["display_name"], "GitHub Enterprise");
        assert_eq!(update_body["active"], false);
        assert_eq!(update_body["claim_mapping"]["external_id"], "sub");

        let list_resp = server
            .get("/v1/admin/identity-sources")
            .add_header("Authorization", format!("Bearer {}", admin_access_token))
            .await;
        list_resp.assert_status_ok();
        let list_body: serde_json::Value = list_resp.json();
        assert!(list_body["identity_sources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|source| source["id"] == source_id));

        let page_resp = server
            .get("/v1/admin/identity-sources?limit=1&offset=0")
            .add_header("Authorization", format!("Bearer {}", admin_access_token))
            .await;
        page_resp.assert_status_ok();
        let page_body: serde_json::Value = page_resp.json();
        assert_eq!(page_body["pagination"]["limit"], 1);
        assert_eq!(page_body["pagination"]["offset"], 0);
        assert!(page_body["pagination"]["has_more"].is_boolean());
    }

    #[tokio::test]
    async fn test_identity_source_policy_requires_a_matching_active_organization() {
        let pool = setup_organization_test_pool().await;
        let server = setup_database_test_server().await;
        let admin_login = self::admin_login(&server).await;
        admin_login.assert_status_ok();
        let admin_token = admin_login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            TEST_PREFIX_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let customer = db::create_organization(
            &pool,
            &format!("identity-customer-{suffix}"),
            "Identity Customer",
            "customer",
        )
        .await
        .unwrap();
        let internal = db::create_organization(
            &pool,
            &format!("identity-internal-{suffix}"),
            "Identity Internal",
            "internal",
        )
        .await
        .unwrap();
        let disabled = db::create_organization(
            &pool,
            &format!("identity-disabled-{suffix}"),
            "Identity Disabled",
            "customer",
        )
        .await
        .unwrap();
        db::set_organization_status(&pool, &disabled.id, "disabled")
            .await
            .unwrap();

        let create = server
            .post("/v1/admin/identity-sources")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "name": format!("customer-idp-{suffix}"),
                "source_type": "oauth2",
                "display_name": "Customer IdP",
                "jit_enabled": true,
                "allowed_user_class": "external_customer",
                "organization_strategy": "fixed",
                "organization_id": customer.id
            }))
            .await;
        create.assert_status_ok();
        let source = create.json::<serde_json::Value>();
        assert_eq!(source["allowed_user_class"], "external_customer");
        assert_eq!(source["organization_strategy"], "fixed");
        assert_eq!(source["organization_id"], customer.id);

        let wrong_kind = server
            .post("/v1/admin/identity-sources")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "name": format!("wrong-kind-idp-{suffix}"),
                "source_type": "oauth2",
                "display_name": "Wrong Kind IdP",
                "allowed_user_class": "external_customer",
                "organization_strategy": "fixed",
                "organization_id": internal.id
            }))
            .await;
        assert_eq!(wrong_kind.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(
            wrong_kind.json::<serde_json::Value>()["error"],
            "invalid_request"
        );

        let disabled_source = server
            .post("/v1/admin/identity-sources")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "name": format!("disabled-idp-{suffix}"),
                "source_type": "oauth2",
                "display_name": "Disabled IdP",
                "organization_strategy": "fixed",
                "organization_id": disabled.id
            }))
            .await;
        assert_eq!(disabled_source.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(
            disabled_source.json::<serde_json::Value>()["error"],
            "invalid_request"
        );

        let implicit_claim_policy = server
            .post("/v1/admin/identity-sources")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "name": format!("claim-org-idp-{suffix}"),
                "source_type": "oauth2",
                "display_name": "Claim Organization IdP",
                "organization_strategy": "claim",
                "organization_id": customer.id
            }))
            .await;
        assert_eq!(implicit_claim_policy.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(
            implicit_claim_policy.json::<serde_json::Value>()["error"],
            "invalid_request"
        );
    }

    #[tokio::test]
    async fn test_disabled_service_token_is_inactive_when_introspected() {
        let (server, admin_token) =
            setup_human_admin_database_server("service-disabled-human").await;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let caller_id = format!("service-introspector-{}", ts);
        let target_id = format!("service-target-{}", ts);

        for (service_id, name) in [
            (&caller_id, "Service introspection caller"),
            (&target_id, "Service introspection target"),
        ] {
            let response = server
                .post("/v1/admin/services")
                .add_header("Authorization", format!("Bearer {admin_token}"))
                .json(&json!({
                    "service_id": service_id,
                    "service_secret": "service-secret",
                    "name": name,
                    "allowed_scopes": ["read"],
                    "allowed_audiences": ["admin-backend"],
                    "introspection_allowed": true
                }))
                .await;
            response.assert_status_ok();
        }

        let caller_login = server
            .post("/v1/service/token")
            .json(&json!({
                "service_id": caller_id,
                "service_secret": "service-secret",
                "audience": "admin-backend",
                "scope": "read"
            }))
            .await;
        caller_login.assert_status_ok();
        let caller_body: serde_json::Value = caller_login.json();
        let caller_token = caller_body["access_token"].as_str().unwrap();
        let target_login = server
            .post("/v1/service/token")
            .json(&json!({
                "service_id": target_id,
                "service_secret": "service-secret",
                "audience": "admin-backend",
                "scope": "read"
            }))
            .await;
        target_login.assert_status_ok();
        let target_body: serde_json::Value = target_login.json();
        let target_token = target_body["access_token"].as_str().unwrap();

        let disable_target = server
            .put(&format!("/v1/admin/services/{target_id}"))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({ "active": false }))
            .await;
        disable_target.assert_status_ok();

        let introspection = server
            .post("/v1/service/introspect")
            .add_header("Authorization", format!("Bearer {caller_token}"))
            .json(&json!({ "token": target_token }))
            .await;
        introspection.assert_status_ok();
        let body: serde_json::Value = introspection.json();
        assert_eq!(body, json!({ "active": false }));
    }

    #[tokio::test]
    async fn test_admin_can_list_oidc_identity_source_links_without_external_subjects() {
        let (server, human_access_token) =
            setup_human_admin_database_server("identity-links-human").await;

        let admin_login_resp = self::admin_login(&server).await;
        admin_login_resp.assert_status_ok();
        let admin_body: serde_json::Value = admin_login_resp.json();
        let admin_access_token = admin_body["access_token"].as_str().unwrap();
        let source_name = format!(
            "corporate-idp-links-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis()
        );

        let create_resp = server
            .post("/v1/admin/identity-sources")
            .add_header("Authorization", format!("Bearer {}", admin_access_token))
            .json(&json!({
                "name": source_name,
                "source_type": "oidc_upstream",
                "display_name": "Corporate IdP",
                "config": {
                    "issuer": "https://idp.example.test",
                    "client_id": "keylo-test-client",
                    "client_secret": "keylo-test-client-secret",
                    "redirect_uri": "https://keylo.example.test/v1/upstream/oidc/callback"
                },
                "claim_mapping": {"external_subject": "sub", "email": "email"}
            }))
            .await;
        create_resp.assert_status_ok();
        let source: serde_json::Value = create_resp.json();
        let source_id = source["id"].as_str().unwrap();

        let links_resp = server
            .get(&format!("/v1/admin/identity-sources/{}/links", source_id))
            .add_header("Authorization", format!("Bearer {}", admin_access_token))
            .await;
        links_resp.assert_status_ok();
        let body: serde_json::Value = links_resp.json();
        assert_eq!(body["source_id"], source_id);
        assert_eq!(body["links"], json!([]));
        assert!(body.get("external_subject").is_none());

        let unlink_resp = server
            .delete(&format!(
                "/v1/admin/identity-sources/{}/links/00000000-0000-0000-0000-000000000000",
                source_id
            ))
            .add_header("Authorization", format!("Bearer {}", human_access_token))
            .await;
        assert_eq!(unlink_resp.status_code(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_admin_identity_unlink_requires_human_recent_factor_and_preserves_last_login() {
        let human_username = format!("identity-unlink-admin-{}", uuid::Uuid::new_v4());
        let human_password = "IdentityUnlinkAdmin#123";
        let mut config = test_config();
        config.enable_super_admin_bootstrap = true;
        config.super_admin_username = Some(human_username.clone());
        config.super_admin_email = Some(format!("{human_username}@example.test"));
        config.super_admin_password = Some(human_password.to_string());
        config.mfa_require_for_admins = true;
        let server = setup_database_test_server_with_config(config).await;
        let pool = setup_organization_test_pool().await;
        let admin = self::admin_login(&server).await;
        admin.assert_status_ok();
        let machine_token = admin.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let source = server
            .post("/v1/admin/identity-sources")
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .json(&json!({
                "name": format!("identity-unlink-source-{}", uuid::Uuid::new_v4()),
                "source_type": "oidc_upstream",
                "display_name": "Identity unlink test source",
                "config": {
                    "issuer": "https://idp.example.test",
                    "client_id": "identity-unlink-client",
                    "client_secret": "identity-unlink-secret",
                    "redirect_uri": "https://keylo.example.test/v1/upstream/oidc/callback"
                }
            }))
            .await;
        source.assert_status_ok();
        let source_id = source.json::<serde_json::Value>()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let provider = format!("oidc_upstream:{source_id}");

        let linked_username = format!("identity-unlink-user-{}", uuid::Uuid::new_v4());
        let linked_user = db::create_user(
            &pool,
            &linked_username,
            &format!("{linked_username}@example.test"),
            Some("IdentityUnlinkUser#123"),
        )
        .await
        .unwrap();
        let linked_external_subject = format!("identity-unlink-subject-{}", uuid::Uuid::new_v4());
        db::create_external_user_mapping(
            &pool,
            &provider,
            &linked_external_subject,
            &linked_user.id,
            Some(&json!({"source": "identity-unlink-test"})),
        )
        .await
        .unwrap();
        let linked_principal = db::ensure_user_principal(&pool, &linked_user.id)
            .await
            .unwrap()
            .unwrap();
        let session_id = format!("identity-unlink-session-{}", uuid::Uuid::new_v4());
        let refresh_token_id = format!("identity-unlink-refresh-id-{}", uuid::Uuid::new_v4());
        let refresh_token = format!("identity-unlink-refresh-{}", uuid::Uuid::new_v4());
        db::create_refresh_session(
            &pool,
            db::CreateRefreshSessionParams {
                session_id: &session_id,
                principal_id: &linked_principal.id,
                client_id: &provider,
                organization_id: None,
                refresh_token_id: &refresh_token_id,
                refresh_token: &refresh_token,
                access_jti: "identity-unlink-access-jti",
                login_ip: None,
                user_agent: None,
                expires_at: chrono::Utc::now().timestamp() + 3600,
            },
        )
        .await
        .unwrap();

        let machine_unlink = server
            .delete(&format!(
                "/v1/admin/identity-sources/{source_id}/links/{}",
                linked_user.id
            ))
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .await;
        assert_eq!(machine_unlink.status_code(), StatusCode::FORBIDDEN);

        let human_token = human_admin_login(&server, &human_username, human_password).await;
        let human_without_factor = server
            .delete(&format!(
                "/v1/admin/identity-sources/{source_id}/links/{}",
                linked_user.id
            ))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .await;
        assert_eq!(human_without_factor.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            human_without_factor.json::<serde_json::Value>()["error"],
            "mfa_enrollment_required"
        );

        enable_recent_mfa_for_human_token(&human_username, &human_token).await;
        let unlinked = server
            .delete(&format!(
                "/v1/admin/identity-sources/{source_id}/links/{}",
                linked_user.id
            ))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .await;
        unlinked.assert_status_ok();
        assert_eq!(unlinked.json::<serde_json::Value>()["success"], true);
        assert!(
            db::get_external_user_mapping(&pool, &provider, &linked_external_subject)
                .await
                .unwrap()
                .is_none()
        );
        let sessions = db::list_refresh_sessions_for_principal(&pool, &linked_principal.id, true)
            .await
            .unwrap();
        assert!(sessions.iter().any(|session| {
            session.client_id == provider
                && session.revoked_at.is_some()
                && session.revoke_reason.as_deref() == Some("admin_upstream_identity_unlinked")
        }));
        let expected_actor = format!("user:{human_username}");
        let logs = db::get_recent_audit_logs(&pool, 50).await.unwrap();
        assert!(logs.iter().any(|(event_type, actor, detail, _)| {
            event_type == "identity_source.account.admin_unlinked"
                && actor.as_deref() == Some(expected_actor.as_str())
                && detail.as_deref().is_some_and(|value| {
                    value.contains(&linked_user.id)
                        && value.contains(&source_id)
                        && value.contains("revoked_refresh_sessions=1")
                })
        }));

        let last_login_username = format!("identity-unlink-last-login-{}", uuid::Uuid::new_v4());
        let last_login_user = db::create_user(
            &pool,
            &last_login_username,
            &format!("{last_login_username}@example.test"),
            None,
        )
        .await
        .unwrap();
        let last_login_subject = format!("identity-unlink-last-login-{}", uuid::Uuid::new_v4());
        db::create_external_user_mapping(
            &pool,
            &provider,
            &last_login_subject,
            &last_login_user.id,
            Some(&json!({"source": "identity-unlink-last-login"})),
        )
        .await
        .unwrap();
        let last_login_unlink = server
            .delete(&format!(
                "/v1/admin/identity-sources/{source_id}/links/{}",
                last_login_user.id
            ))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .await;
        assert_eq!(last_login_unlink.status_code(), StatusCode::CONFLICT);
        let last_login_body: serde_json::Value = last_login_unlink.json();
        assert_eq!(last_login_body["error"], "conflict");
        assert_eq!(
            last_login_body["message"],
            "Cannot unlink the last available login method"
        );
        assert!(
            db::get_external_user_mapping(&pool, &provider, &last_login_subject)
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn test_admin_can_create_auth0_identity_source_preset() {
        let server = setup_database_test_server().await;
        let admin_login_resp = self::admin_login(&server).await;
        admin_login_resp.assert_status_ok();
        let admin_access_token = admin_login_resp.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let source_name = format!(
            "auth0-github-{}",
            TEST_PREFIX_COUNTER.fetch_add(1, Ordering::Relaxed)
        );

        let response = server
            .post("/v1/admin/identity-sources")
            .add_header("Authorization", format!("Bearer {admin_access_token}"))
            .json(&json!({
                "name": source_name,
                "source_type": "auth0",
                "display_name": "Auth0 GitHub",
                "config": {
                    "tenant": "keylo-example",
                    "client_id": "auth0-client",
                    "client_secret": "auth0-secret",
                    "redirect_uri": "https://keylo.example.test/v1/upstream/oidc/callback",
                    "connection": "github"
                }
            }))
            .await;
        response.assert_status_ok();
        let source: serde_json::Value = response.json();
        assert_eq!(source["source_type"], "oidc_upstream");
        assert_eq!(source["config"]["provider"], "auth0");
        assert_eq!(
            source["config"]["issuer"],
            "https://keylo-example.auth0.com/"
        );
        assert_eq!(source["config"]["connection"], "github");
        assert_eq!(source["config"]["client_secret"], "[REDACTED]");
    }

    #[tokio::test]
    async fn test_user_can_list_and_unlink_oidc_identity_without_revoking_local_sessions() {
        let server = setup_database_test_server().await;
        let pool = setup_organization_test_pool().await;
        let admin_login = self::admin_login(&server).await;
        admin_login.assert_status_ok();
        let admin_token = admin_login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let source_name = format!(
            "self-unlink-source-{}",
            TEST_PREFIX_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let source = server
            .post("/v1/admin/identity-sources")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "name": source_name,
                "source_type": "oidc_upstream",
                "display_name": "Self unlink source",
                "config": {
                    "issuer": "https://idp.example.test",
                    "client_id": "self-unlink-client",
                    "client_secret": "self-unlink-secret",
                    "redirect_uri": "https://keylo.example.test/v1/upstream/oidc/callback"
                }
            }))
            .await;
        source.assert_status_ok();
        let source_id = source.json::<serde_json::Value>()["id"]
            .as_str()
            .unwrap()
            .to_string();

        let username = format!("self-unlink-user-{}", uuid::Uuid::new_v4());
        let user = db::create_user(
            &pool,
            &username,
            &format!("{username}@example.test"),
            Some("SelfUnlink#123"),
        )
        .await
        .unwrap();
        let provider = format!("oidc_upstream:{source_id}");
        db::create_external_user_mapping(
            &pool,
            &provider,
            "self-unlink-external-subject",
            &user.id,
            Some(&json!({"source": "test"})),
        )
        .await
        .unwrap();
        let principal = db::ensure_user_principal(&pool, &user.id)
            .await
            .unwrap()
            .unwrap();
        let upstream_session_id = format!("self-unlink-session-{}", uuid::Uuid::new_v4());
        let upstream_refresh_token_id = format!("self-unlink-refresh-id-{}", uuid::Uuid::new_v4());
        let upstream_refresh_token = format!("self-unlink-refresh-{}", uuid::Uuid::new_v4());
        let upstream_access_jti = format!("self-unlink-access-{}", uuid::Uuid::new_v4());
        db::create_refresh_session(
            &pool,
            db::CreateRefreshSessionParams {
                session_id: &upstream_session_id,
                principal_id: &principal.id,
                client_id: &provider,
                organization_id: None,
                refresh_token_id: &upstream_refresh_token_id,
                refresh_token: &upstream_refresh_token,
                access_jti: &upstream_access_jti,
                login_ip: None,
                user_agent: None,
                expires_at: chrono::Utc::now().timestamp() + 3600,
            },
        )
        .await
        .unwrap();

        let login = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": username,
                "client_secret": "SelfUnlink#123"
            }))
            .await;
        login.assert_status_ok();
        let login_body: serde_json::Value = login.json();
        let access_token = login_body["access_token"].as_str().unwrap().to_string();

        let links = server
            .get("/v1/user/identity-sources/links")
            .add_header("Authorization", format!("Bearer {access_token}"))
            .await;
        links.assert_status_ok();
        let links_body: serde_json::Value = links.json();
        assert_eq!(links_body["identity_sources"].as_array().unwrap().len(), 1);
        assert_eq!(links_body["identity_sources"][0]["source_id"], source_id);
        assert!(links_body["identity_sources"][0]
            .get("external_subject")
            .is_none());

        let unlink = server
            .delete(&format!("/v1/user/identity-sources/{source_id}/link"))
            .add_header("Authorization", format!("Bearer {access_token}"))
            .await;
        unlink.assert_status_ok();
        let unlink_body: serde_json::Value = unlink.json();
        assert_eq!(unlink_body["success"], true);
        assert_eq!(unlink_body["source_id"], source_id);

        let links_after = server
            .get("/v1/user/identity-sources/links")
            .add_header("Authorization", format!("Bearer {access_token}"))
            .await;
        links_after.assert_status_ok();
        assert_eq!(
            links_after.json::<serde_json::Value>()["identity_sources"],
            json!([])
        );

        let unlink_again = server
            .delete(&format!("/v1/user/identity-sources/{source_id}/link"))
            .add_header("Authorization", format!("Bearer {access_token}"))
            .await;
        assert_eq!(unlink_again.status_code(), StatusCode::NOT_FOUND);

        let sessions = db::list_refresh_sessions_for_principal(&pool, &principal.id, true)
            .await
            .unwrap();
        assert!(sessions.iter().any(|session| {
            session.client_id == provider
                && session.revoked_at.is_some()
                && session.revoke_reason.as_deref() == Some("upstream_identity_unlinked")
        }));
        assert!(sessions.iter().any(|session| {
            session.client_id.starts_with("user:") && session.revoked_at.is_none()
        }));
    }

    #[tokio::test]
    async fn test_oidc_upstream_discovery_cache_invalidates_on_source_update() {
        let (issuer, discovery_hits, upstream_handle) = spawn_fake_upstream_metadata_server().await;
        let human_username = format!("upstream-cache-human-{}", uuid::Uuid::new_v4());
        let human_password = "UpstreamCacheHuman#123";
        let mut config = test_config();
        config.enable_super_admin_bootstrap = true;
        config.super_admin_username = Some(human_username.clone());
        config.super_admin_email = Some(format!("{human_username}@example.test"));
        config.super_admin_password = Some(human_password.to_string());
        config.mfa_require_for_admins = true;
        let server = setup_database_test_server_with_config(config).await;
        let admin_login = self::admin_login(&server).await;
        admin_login.assert_status_ok();
        let admin_token = admin_login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let source_name = format!(
            "upstream-cache-{}",
            TEST_PREFIX_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let create_source = server
            .post("/v1/admin/identity-sources")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "name": source_name,
                "source_type": "oidc_upstream",
                "display_name": "Upstream cache test",
                "config": {
                    "issuer": issuer,
                    "client_id": "cache-client-v1",
                    "client_secret": "cache-secret",
                    "redirect_uri": "http://127.0.0.1/callback",
                    "allow_insecure_internal_http": true
                }
            }))
            .await;
        create_source.assert_status_ok();
        let source_id = create_source.json::<serde_json::Value>()["id"]
            .as_str()
            .unwrap()
            .to_string();

        for _ in 0..2 {
            let discover = server
                .post(&format!(
                    "/v1/admin/identity-sources/{source_id}/oidc/discover"
                ))
                .add_header("Authorization", format!("Bearer {admin_token}"))
                .await;
            discover.assert_status_ok();
        }
        assert_eq!(discovery_hits.load(Ordering::Relaxed), 1);

        let machine_update = server
            .put(&format!("/v1/admin/identity-sources/{source_id}"))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "config": {
                    "issuer": issuer,
                    "client_id": "cache-client-v2",
                    "client_secret": "cache-secret-v2",
                    "redirect_uri": "http://127.0.0.1/callback",
                    "allow_insecure_internal_http": true
                }
            }))
            .await;
        assert_eq!(machine_update.status_code(), StatusCode::FORBIDDEN);

        let human_token = human_admin_login(&server, &human_username, human_password).await;
        let human_without_factor = server
            .put(&format!("/v1/admin/identity-sources/{source_id}"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({
                "config": {
                    "issuer": issuer,
                    "client_id": "cache-client-v2",
                    "client_secret": "cache-secret-v2",
                    "redirect_uri": "http://127.0.0.1/callback",
                    "allow_insecure_internal_http": true
                }
            }))
            .await;
        assert_eq!(human_without_factor.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            human_without_factor.json::<serde_json::Value>()["error"],
            "mfa_enrollment_required"
        );

        enable_recent_mfa_for_human_token(&human_username, &human_token).await;
        let update = server
            .put(&format!("/v1/admin/identity-sources/{source_id}"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({
                "config": {
                    "issuer": issuer,
                    "client_id": "cache-client-v2",
                    "client_secret": "cache-secret-v2",
                    "redirect_uri": "http://127.0.0.1/callback",
                    "allow_insecure_internal_http": true
                }
            }))
            .await;
        update.assert_status_ok();

        let pool = setup_organization_test_pool().await;
        let expected_actor = format!("user:{human_username}");
        let audit_logs = db::get_recent_audit_logs(&pool, 20).await.unwrap();
        assert!(audit_logs.iter().any(|(event_type, actor, detail, _)| {
            event_type == "identity_source.reconfigured"
                && actor.as_deref() == Some(expected_actor.as_str())
                && detail
                    .as_deref()
                    .is_some_and(|value| value.contains(&source_id))
        }));

        let discover_after_update = server
            .post(&format!(
                "/v1/admin/identity-sources/{source_id}/oidc/discover"
            ))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .await;
        discover_after_update.assert_status_ok();
        assert_eq!(discovery_hits.load(Ordering::Relaxed), 2);
        upstream_handle.abort();
    }

    #[tokio::test]
    async fn test_reconfiguring_oidc_identity_source_revokes_upstream_refresh_sessions() {
        let human_username = format!("upstream-reconfigure-admin-{}", uuid::Uuid::new_v4());
        let human_password = "UpstreamReconfigureAdmin#123";
        let mut config = test_config();
        config.enable_super_admin_bootstrap = true;
        config.super_admin_username = Some(human_username.clone());
        config.super_admin_email = Some(format!("{human_username}@example.test"));
        config.super_admin_password = Some(human_password.to_string());
        config.mfa_require_for_admins = true;
        let server = setup_database_test_server_with_config(config).await;
        let admin_login = self::admin_login(&server).await;
        admin_login.assert_status_ok();
        let admin_token = admin_login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let source_name = format!(
            "upstream-reconfigure-{}",
            TEST_PREFIX_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let create_source = server
            .post("/v1/admin/identity-sources")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "name": source_name,
                "source_type": "oidc_upstream",
                "display_name": "Upstream reconfigure test",
                "config": {
                    "issuer": "https://idp.example.test",
                    "client_id": "keylo-old-client",
                    "client_secret": "old-upstream-secret",
                    "redirect_uri": "https://keylo.example.test/v1/upstream/oidc/callback"
                }
            }))
            .await;
        create_source.assert_status_ok();
        let source = create_source.json::<serde_json::Value>();
        let source_id = source["id"].as_str().unwrap();
        let database_url = required_test_database_url();
        let pool = db::init_db_pool(&database_url)
            .await
            .expect("TEST_DATABASE_URL database connection should succeed");
        let username = format!("upstream-reconfigure-user-{}", uuid::Uuid::new_v4());
        let user = db::create_user(
            &pool,
            &username,
            &format!("{username}@example.test"),
            Some("UpstreamReconfigure#123"),
        )
        .await
        .unwrap();
        let principal = db::ensure_user_principal(&pool, &user.id)
            .await
            .unwrap()
            .unwrap();
        let session_id = format!("upstream-session-{}", uuid::Uuid::new_v4());
        let refresh_token_id = format!("upstream-refresh-id-{}", uuid::Uuid::new_v4());
        let refresh_token = format!("upstream-refresh-token-{}", uuid::Uuid::new_v4());
        db::create_refresh_session(
            &pool,
            db::CreateRefreshSessionParams {
                session_id: &session_id,
                principal_id: &principal.id,
                client_id: &format!("oidc_upstream:{source_id}"),
                organization_id: None,
                refresh_token_id: &refresh_token_id,
                refresh_token: &refresh_token,
                access_jti: "upstream-access-jti",
                login_ip: None,
                user_agent: None,
                expires_at: chrono::Utc::now().timestamp() + 3600,
            },
        )
        .await
        .unwrap();
        let pending_authorization = keylo::models::new_oidc_upstream_authorization_state();
        db::create_oidc_upstream_authorization(
            &pool,
            source_id,
            &pending_authorization,
            "encrypted-test-verifier",
            chrono::Utc::now().timestamp() + 60,
        )
        .await
        .unwrap();

        let machine_reconfigure = server
            .put(&format!("/v1/admin/identity-sources/{source_id}"))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "config": {
                    "issuer": "https://idp.example.test",
                    "client_id": "keylo-new-client",
                    "client_secret": "new-upstream-secret",
                    "redirect_uri": "https://keylo.example.test/v1/upstream/oidc/callback"
                }
            }))
            .await;
        assert_eq!(machine_reconfigure.status_code(), StatusCode::FORBIDDEN);

        let human_token = human_admin_login(&server, &human_username, human_password).await;
        let human_without_factor = server
            .put(&format!("/v1/admin/identity-sources/{source_id}"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({
                "config": {
                    "issuer": "https://idp.example.test",
                    "client_id": "keylo-new-client",
                    "client_secret": "new-upstream-secret",
                    "redirect_uri": "https://keylo.example.test/v1/upstream/oidc/callback"
                }
            }))
            .await;
        assert_eq!(human_without_factor.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            human_without_factor.json::<serde_json::Value>()["error"],
            "mfa_enrollment_required"
        );

        enable_recent_mfa_for_human_token(&human_username, &human_token).await;
        let reconfigure = server
            .put(&format!("/v1/admin/identity-sources/{source_id}"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({
                "config": {
                    "issuer": "https://idp.example.test",
                    "client_id": "keylo-new-client",
                    "client_secret": "new-upstream-secret",
                    "redirect_uri": "https://keylo.example.test/v1/upstream/oidc/callback"
                }
            }))
            .await;
        reconfigure.assert_status_ok();

        let sessions = db::list_refresh_sessions_for_principal(&pool, &principal.id, true)
            .await
            .unwrap();
        assert_eq!(sessions.len(), 1);
        assert!(sessions[0].revoked_at.is_some());
        assert_eq!(
            sessions[0].revoke_reason.as_deref(),
            Some("identity_source_reconfigured")
        );
        assert!(
            db::consume_oidc_upstream_authorization(&pool, &pending_authorization.state)
                .await
                .unwrap()
                .is_none(),
            "source reconfiguration must invalidate pending browser authorization state"
        );
        let audit_logs = db::get_recent_audit_logs(&pool, 20).await.unwrap();
        assert!(audit_logs.iter().any(|(event_type, _, detail, _)| {
            event_type == "identity_source.reconfigured"
                && detail.as_deref().is_some_and(|value| {
                    value.contains(source_id) && value.contains("invalidated_authorizations=1")
                })
        }));
        let expected_actor = format!("user:{human_username}");
        assert!(audit_logs.iter().any(|(event_type, actor, _, _)| {
            event_type == "identity_source.reconfigured"
                && actor.as_deref() == Some(expected_actor.as_str())
        }));
    }

    #[tokio::test]
    async fn test_upstream_oidc_denial_consumes_callback_state() {
        let server = setup_database_test_server().await;
        let admin_login = self::admin_login(&server).await;
        admin_login.assert_status_ok();
        let admin_body: serde_json::Value = admin_login.json();
        let admin_token = admin_body["access_token"].as_str().unwrap();
        let source_name = format!(
            "upstream-denial-{}",
            TEST_PREFIX_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let create_source = server
            .post("/v1/admin/identity-sources")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "name": source_name,
                "source_type": "oidc_upstream",
                "display_name": "Upstream denial test",
                "config": {
                    "issuer": "https://idp.example.test",
                    "client_id": "keylo-test-client",
                    "client_secret": "test-upstream-secret",
                    "redirect_uri": "https://keylo.example.test/v1/upstream/oidc/callback"
                }
            }))
            .await;
        create_source.assert_status_ok();
        let source: serde_json::Value = create_source.json();
        let database_url = required_test_database_url();
        let pool = db::init_db_pool(&database_url)
            .await
            .expect("TEST_DATABASE_URL database connection should succeed");
        let transaction = keylo::models::new_oidc_upstream_authorization_state();
        db::create_oidc_upstream_authorization(
            &pool,
            source["id"].as_str().unwrap(),
            &transaction,
            "encrypted-test-verifier",
            chrono::Utc::now().timestamp() + 60,
        )
        .await
        .unwrap();

        let denial = server
            .get(&format!(
                "/v1/upstream/oidc/callback?state={}&error=access_denied",
                transaction.state
            ))
            .await;
        assert_eq!(denial.status_code(), StatusCode::BAD_REQUEST);
        let replay = db::consume_oidc_upstream_authorization(&pool, &transaction.state)
            .await
            .unwrap();
        assert!(replay.is_none(), "A denied callback state must be consumed");
    }

    #[tokio::test]
    async fn test_identity_source_admin_api_rejects_invalid_source_type() {
        let server = setup_database_test_server().await;

        let admin_login_resp = self::admin_login(&server).await;
        admin_login_resp.assert_status_ok();
        let admin_body: serde_json::Value = admin_login_resp.json();
        let admin_access_token = admin_body["access_token"].as_str().unwrap();

        let create_resp = server
            .post("/v1/admin/identity-sources")
            .add_header("Authorization", format!("Bearer {}", admin_access_token))
            .json(&json!({
                "name": "unsupported-source",
                "source_type": "saml",
                "display_name": "SAML"
            }))
            .await;
        assert_eq!(create_resp.status_code(), StatusCode::BAD_REQUEST);
        let body: serde_json::Value = create_resp.json();
        assert_eq!(body["error"], "invalid_request");
    }

    #[tokio::test]
    async fn test_identity_source_admin_api_requires_admin_token() {
        let server = setup_database_test_server().await;

        let admin_login_resp = self::admin_login(&server).await;
        admin_login_resp.assert_status_ok();

        let list_resp = server.get("/v1/admin/identity-sources").await;
        assert_eq!(list_resp.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_organization_admin_lifecycle_api_is_scoped_and_idempotent() {
        let pool = setup_organization_test_pool().await;
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let human_username = format!("organization-lifecycle-human-{suffix}");
        let human_password = "OrganizationLifecycleHuman#123";
        let server = setup_database_test_server_with_config(Config {
            enable_super_admin_bootstrap: true,
            super_admin_username: Some(human_username.clone()),
            super_admin_email: Some(format!("{human_username}@example.test")),
            super_admin_password: Some(human_password.to_owned()),
            mfa_require_for_admins: true,
            ..test_config()
        })
        .await;
        let admin_token = human_admin_login(&server, &human_username, human_password).await;
        enable_recent_mfa_for_human_token(&human_username, &admin_token).await;

        let invalid_create = server
            .post("/v1/admin/organizations")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "slug": " ",
                "name": " ",
                "kind": "customer"
            }))
            .await;
        assert_eq!(invalid_create.status_code(), StatusCode::BAD_REQUEST);

        let create = server
            .post("/v1/admin/organizations")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "slug": format!("api-customer-{suffix}"),
                "name": "API customer organization",
                "kind": "customer"
            }))
            .await;
        create.assert_status_ok();
        let organization: serde_json::Value = create.json();
        let organization_id = organization["data"]["id"].as_str().unwrap().to_string();

        let organization_page = server
            .get("/v1/admin/organizations?limit=1&offset=0")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .await;
        organization_page.assert_status_ok();
        let organization_page_body: serde_json::Value = organization_page.json();
        assert_eq!(organization_page_body["pagination"]["limit"], 1);
        assert_eq!(organization_page_body["pagination"]["offset"], 0);
        assert_eq!(organization_page_body["pagination"]["has_more"], true);
        assert_eq!(organization_page_body["pagination"]["next_offset"], 1);

        let duplicate = server
            .post("/v1/admin/organizations")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "slug": format!("api-customer-{suffix}"),
                "name": "Duplicate API customer organization",
                "kind": "customer"
            }))
            .await;
        assert_eq!(duplicate.status_code(), StatusCode::CONFLICT);

        let user = db::create_user(
            &pool,
            &format!("organization-api-user-{suffix}"),
            &format!("organization-api-user-{suffix}@example.test"),
            Some("OrganizationApiUser#123"),
        )
        .await
        .unwrap();
        let principal = db::get_principal_by_ref(&pool, "user", &user.id)
            .await
            .unwrap()
            .unwrap();

        let membership_path = format!(
            "/v1/admin/organizations/{organization_id}/memberships/{}",
            principal.id
        );
        let membership = server
            .put(&membership_path)
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({"status": "active", "management_role": "owner"}))
            .await;
        membership.assert_status_ok();
        assert_eq!(
            membership.json::<serde_json::Value>()["data"]["management_role"],
            "owner"
        );

        let suspended = server
            .put(&membership_path)
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({"status": "suspended"}))
            .await;
        suspended.assert_status_ok();
        let repeated_suspension = server
            .put(&membership_path)
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({"status": "suspended"}))
            .await;
        repeated_suspension.assert_status_ok();
        let repeated_suspension_body: serde_json::Value = repeated_suspension.json();
        assert_eq!(repeated_suspension_body["data"]["status"], "suspended");

        let members = server
            .get(&format!(
                "/v1/admin/organizations/{organization_id}/memberships"
            ))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .await;
        members.assert_status_ok();
        let members_body: serde_json::Value = members.json();
        assert_eq!(members_body["data"].as_array().unwrap().len(), 1);

        let members_page = server
            .get(&format!(
                "/v1/admin/organizations/{organization_id}/memberships?limit=1&offset=0"
            ))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .await;
        members_page.assert_status_ok();
        let members_page_body: serde_json::Value = members_page.json();
        assert_eq!(members_page_body["pagination"]["limit"], 1);
        assert_eq!(members_page_body["pagination"]["offset"], 0);
        assert_eq!(members_page_body["pagination"]["has_more"], false);
        assert!(members_page_body["pagination"]["next_offset"].is_null());

        let internal = server
            .post("/v1/admin/organizations")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "slug": format!("api-internal-{suffix}"),
                "name": "API internal organization",
                "kind": "internal"
            }))
            .await;
        internal.assert_status_ok();
        let internal_body: serde_json::Value = internal.json();
        let internal_organization_id = internal_body["data"]["id"].as_str().unwrap();
        let external_membership_rejected = server
            .put(&format!(
                "/v1/admin/organizations/{internal_organization_id}/memberships/{}",
                principal.id
            ))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({"status": "pending"}))
            .await;
        assert_eq!(
            external_membership_rejected.status_code(),
            StatusCode::BAD_REQUEST
        );

        let invalid_status = server
            .put(&format!("/v1/admin/organizations/{organization_id}/status"))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({"status": "deleted"}))
            .await;
        assert_eq!(invalid_status.status_code(), StatusCode::BAD_REQUEST);

        let disabled = server
            .put(&format!("/v1/admin/organizations/{organization_id}/status"))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({"status": "disabled"}))
            .await;
        disabled.assert_status_ok();

        let rejected_reactivation = server
            .put(&membership_path)
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({"status": "active"}))
            .await;
        assert_eq!(rejected_reactivation.status_code(), StatusCode::BAD_REQUEST);

        let archived = server
            .put(&format!("/v1/admin/organizations/{organization_id}/status"))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({"status": "archived"}))
            .await;
        archived.assert_status_ok();

        let archived_to_disabled = server
            .put(&format!("/v1/admin/organizations/{organization_id}/status"))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({"status": "disabled"}))
            .await;
        assert_eq!(archived_to_disabled.status_code(), StatusCode::BAD_REQUEST);

        let restored = server
            .put(&format!("/v1/admin/organizations/{organization_id}/status"))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({"status": "active"}))
            .await;
        restored.assert_status_ok();

        let audit_events: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs WHERE detail LIKE $1 AND event_type LIKE 'organization.%'",
        )
        .bind(format!("%organization_id={organization_id}%"))
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(audit_events >= 6, "organization changes must be audited");

        let unauthenticated = server
            .get(&format!("/v1/admin/organizations/{organization_id}"))
            .await;
        assert_eq!(unauthenticated.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_organization_owner_admin_api_requires_active_context_and_live_membership() {
        let pool = setup_organization_test_pool().await;
        let server = setup_database_test_server().await;
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let organization = db::create_organization(
            &pool,
            &format!("http-org-internal-{suffix}"),
            "HTTP organization owner API test",
            keylo::models::ORGANIZATION_KIND_INTERNAL,
        )
        .await
        .expect("Failed to create organization for delegated membership test");

        let owner = db::create_user(
            &pool,
            &format!("http-org-owner-{suffix}"),
            &format!("http-org-owner-{suffix}@example.test"),
            Some("HttpOrgOwner#123"),
        )
        .await
        .expect("Failed to create organization owner");
        db::promote_user_to_internal_employee(&pool, &owner.id, Some("test-admin"))
            .await
            .expect("Failed to promote organization owner")
            .expect("Organization owner should exist");
        let owner_principal = db::get_principal_by_ref(&pool, "user", &owner.id)
            .await
            .unwrap()
            .unwrap();
        db::upsert_organization_membership(
            &pool,
            &organization.id,
            &owner_principal.id,
            "active",
            Some("test-admin"),
            Some(keylo::models::ORGANIZATION_MANAGEMENT_ROLE_OWNER),
        )
        .await
        .expect("Failed to create organization owner membership");

        let member = db::create_user(
            &pool,
            &format!("http-org-member-{suffix}"),
            &format!("http-org-member-{suffix}@example.test"),
            Some("HttpOrgMember#123"),
        )
        .await
        .expect("Failed to create organization member");
        db::set_user_class(
            &pool,
            &member.id,
            keylo::models::USER_CLASS_INTERNAL_EMPLOYEE,
            Some("test-admin"),
        )
        .await
        .expect("Failed to promote organization member class")
        .expect("Organization member should exist");
        let member_principal = db::get_principal_by_ref(&pool, "user", &member.id)
            .await
            .unwrap()
            .unwrap();

        let owner_login = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": owner.username,
                "client_secret": "HttpOrgOwner#123"
            }))
            .await;
        owner_login.assert_status_ok();
        let owner_token = owner_login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let header_only_context = server
            .post("/v1/auth/organization-context")
            .add_header("Authorization", format!("Bearer {owner_token}"))
            .add_header("X-Organization-Id", organization.id.as_str())
            .json(&json!({}))
            .await;
        assert_eq!(
            header_only_context.status_code(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let header_only_management = server
            .get(&format!(
                "/v1/organizations/{}/memberships",
                organization.id
            ))
            .add_header("Authorization", format!("Bearer {owner_token}"))
            .add_header("X-Organization-Id", organization.id.as_str())
            .await;
        assert_eq!(header_only_management.status_code(), StatusCode::FORBIDDEN);
        let owner_context = server
            .post("/v1/auth/organization-context")
            .add_header("Authorization", format!("Bearer {owner_token}"))
            .add_header("X-Organization-Id", format!("forged-organization-{suffix}"))
            .json(&json!({"organization_id": organization.id}))
            .await;
        owner_context.assert_status_ok();
        let owner_context_token = owner_context.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();

        let invite_path = format!(
            "/v1/organizations/{}/memberships/invitations",
            organization.id
        );
        let invite = server
            .post(&invite_path)
            .add_header("Authorization", format!("Bearer {owner_context_token}"))
            .json(&json!({"principal_id": member_principal.id}))
            .await;
        invite.assert_status_ok();
        assert_eq!(
            invite.json::<serde_json::Value>()["data"]["status"],
            "pending"
        );

        let repeated_invite = server
            .post(&invite_path)
            .add_header("Authorization", format!("Bearer {owner_context_token}"))
            .json(&json!({"principal_id": member_principal.id}))
            .await;
        repeated_invite.assert_status_ok();

        let cross_org = server
            .get("/v1/organizations/other-org/memberships")
            .add_header("Authorization", format!("Bearer {owner_context_token}"))
            .await;
        assert_eq!(cross_org.status_code(), StatusCode::FORBIDDEN);

        let member_login = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": member.username,
                "client_secret": "HttpOrgMember#123"
            }))
            .await;
        member_login.assert_status_ok();
        let member_token = member_login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let join_path = format!(
            "/v1/organizations/{}/memberships/{}/join",
            organization.id, member_principal.id
        );
        let join = server
            .post(&join_path)
            .add_header("Authorization", format!("Bearer {member_token}"))
            .await;
        join.assert_status_ok();

        let delegated_members_page = server
            .get(&format!(
                "/v1/organizations/{}/memberships?limit=1&offset=0",
                organization.id
            ))
            .add_header("Authorization", format!("Bearer {owner_context_token}"))
            .await;
        delegated_members_page.assert_status_ok();
        let delegated_members_page_body: serde_json::Value = delegated_members_page.json();
        assert_eq!(
            delegated_members_page_body["data"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(delegated_members_page_body["pagination"]["limit"], 1);
        assert_eq!(delegated_members_page_body["pagination"]["offset"], 0);
        assert_eq!(delegated_members_page_body["pagination"]["has_more"], true);
        assert_eq!(delegated_members_page_body["pagination"]["next_offset"], 1);

        let delegated_members_last_page = server
            .get(&format!(
                "/v1/organizations/{}/memberships?limit=1&offset=1",
                organization.id
            ))
            .add_header("Authorization", format!("Bearer {owner_context_token}"))
            .await;
        delegated_members_last_page.assert_status_ok();
        let delegated_members_last_page_body: serde_json::Value =
            delegated_members_last_page.json();
        assert_eq!(
            delegated_members_last_page_body["data"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            delegated_members_last_page_body["pagination"]["has_more"],
            false
        );
        assert!(delegated_members_last_page_body["pagination"]["next_offset"].is_null());

        let member_context = server
            .post("/v1/auth/organization-context")
            .add_header("Authorization", format!("Bearer {member_token}"))
            .json(&json!({"organization_id": organization.id}))
            .await;
        member_context.assert_status_ok();
        let member_context_token = member_context.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let member_cannot_manage = server
            .get(&format!(
                "/v1/organizations/{}/memberships",
                organization.id
            ))
            .add_header("Authorization", format!("Bearer {member_context_token}"))
            .await;
        assert_eq!(member_cannot_manage.status_code(), StatusCode::FORBIDDEN);

        let promote_member = server
            .put(&format!(
                "/v1/organizations/{}/memberships/{}",
                organization.id, member_principal.id
            ))
            .add_header("Authorization", format!("Bearer {owner_context_token}"))
            .json(&json!({"status": "active", "management_role": "admin"}))
            .await;
        promote_member.assert_status_ok();

        let organization_role = db::create_organization_role(
            &pool,
            &format!("http-org-role-{suffix}"),
            Some("HTTP organization role"),
            "user",
        )
        .await
        .expect("Failed to create organization role");
        let assigned = server
            .post(&format!(
                "/v1/organizations/{}/memberships/{}/roles",
                organization.id, member_principal.id
            ))
            .add_header("Authorization", format!("Bearer {owner_context_token}"))
            .json(&json!({"role_id": organization_role.id.clone()}))
            .await;
        assigned.assert_status_ok();

        let listed_roles = server
            .get(&format!(
                "/v1/organizations/{}/memberships/{}/roles",
                organization.id, member_principal.id
            ))
            .add_header("Authorization", format!("Bearer {owner_context_token}"))
            .await;
        listed_roles.assert_status_ok();
        assert_eq!(
            listed_roles.json::<serde_json::Value>()["data"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let revoked = server
            .delete(&format!(
                "/v1/organizations/{}/memberships/{}/roles/{}",
                organization.id, member_principal.id, organization_role.id
            ))
            .add_header("Authorization", format!("Bearer {owner_context_token}"))
            .await;
        revoked.assert_status_ok();
        assert_eq!(revoked.json::<serde_json::Value>()["data"]["revoked"], true);

        let suspended = server
            .put(&format!(
                "/v1/organizations/{}/memberships/{}",
                organization.id, member_principal.id
            ))
            .add_header("Authorization", format!("Bearer {owner_context_token}"))
            .json(&json!({"status": "suspended"}))
            .await;
        suspended.assert_status_ok();
        let suspended_context = server
            .post("/v1/auth/organization-context")
            .add_header("Authorization", format!("Bearer {member_token}"))
            .json(&json!({"organization_id": organization.id}))
            .await;
        assert_eq!(suspended_context.status_code(), StatusCode::FORBIDDEN);

        assert_eq!(owner_principal.principal_type, "user");
    }

    #[tokio::test]
    async fn test_organization_owner_cannot_cross_org_or_reach_platform_admin_routes() {
        let pool = setup_organization_test_pool().await;
        let server = setup_database_test_server().await;
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let organization_a = db::create_organization(
            &pool,
            &format!("http-bola-a-{suffix}"),
            "HTTP BOLA organization A",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("Failed to create organization A");
        let organization_b = db::create_organization(
            &pool,
            &format!("http-bola-b-{suffix}"),
            "HTTP BOLA organization B",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("Failed to create organization B");
        let owner = db::create_user(
            &pool,
            &format!("http-bola-owner-{suffix}"),
            &format!("http-bola-owner-{suffix}@example.test"),
            Some("HttpBolaOwner#123"),
        )
        .await
        .expect("Failed to create organization owner");
        let owner_principal = db::get_principal_by_ref(&pool, "user", &owner.id)
            .await
            .expect("Failed to load owner principal")
            .expect("Owner principal should exist");
        db::upsert_organization_membership(
            &pool,
            &organization_a.id,
            &owner_principal.id,
            "active",
            None,
            Some(keylo::models::ORGANIZATION_MANAGEMENT_ROLE_OWNER),
        )
        .await
        .expect("Failed to create owner membership");

        let login = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": owner.username,
                "client_secret": "HttpBolaOwner#123"
            }))
            .await;
        login.assert_status_ok();
        let access_token = login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .expect("Owner access token should exist")
            .to_string();
        let context = server
            .post("/v1/auth/organization-context")
            .add_header("Authorization", format!("Bearer {access_token}"))
            .json(&json!({"organization_id": organization_a.id}))
            .await;
        context.assert_status_ok();
        let organization_token = context.json::<serde_json::Value>()["access_token"]
            .as_str()
            .expect("Organization token should exist")
            .to_string();

        let cross_organization = server
            .get(&format!(
                "/v1/organizations/{}/memberships",
                organization_b.id
            ))
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .await;
        assert_eq!(cross_organization.status_code(), StatusCode::FORBIDDEN);

        let platform_admin_read = server
            .get(&format!("/v1/admin/organizations/{}", organization_a.id))
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .await;
        assert_eq!(platform_admin_read.status_code(), StatusCode::FORBIDDEN);

        let platform_admin_list = server
            .get("/v1/admin/organizations")
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .await;
        assert_eq!(platform_admin_list.status_code(), StatusCode::FORBIDDEN);
    }

    /// Ensures customer organization owners can manage only their own service clients.
    #[tokio::test]
    async fn test_external_customer_owner_manages_only_organization_services() {
        let pool = setup_organization_test_pool().await;
        let server = setup_database_test_server().await;
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let organization_a = db::create_organization(
            &pool,
            &format!("delegated-service-a-{suffix}"),
            "Delegated service organization A",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("Failed to create delegated service organization A");
        let organization_b = db::create_organization(
            &pool,
            &format!("delegated-service-b-{suffix}"),
            "Delegated service organization B",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("Failed to create delegated service organization B");
        let owner = db::create_user(
            &pool,
            &format!("delegated-service-owner-{suffix}"),
            &format!("delegated-service-owner-{suffix}@example.test"),
            Some("DelegatedServiceOwner#123"),
        )
        .await
        .expect("Failed to create external customer owner");
        let owner_principal = db::get_principal_by_ref(&pool, "user", &owner.id)
            .await
            .expect("Failed to load owner principal")
            .expect("Owner principal should exist");
        db::upsert_organization_membership(
            &pool,
            &organization_a.id,
            &owner_principal.id,
            "active",
            None,
            Some(keylo::models::ORGANIZATION_MANAGEMENT_ROLE_OWNER),
        )
        .await
        .expect("Failed to create owner membership");

        let login = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": owner.username,
                "client_secret": "DelegatedServiceOwner#123"
            }))
            .await;
        login.assert_status_ok();
        let platform_token = login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .expect("Platform token should exist")
            .to_string();
        let context = server
            .post("/v1/auth/organization-context")
            .add_header("Authorization", format!("Bearer {platform_token}"))
            .json(&json!({"organization_id": organization_a.id}))
            .await;
        context.assert_status_ok();
        let organization_token = context.json::<serde_json::Value>()["access_token"]
            .as_str()
            .expect("Organization context token should exist")
            .to_string();

        let list_path = format!("/v1/organizations/{}/services", organization_a.id);
        let empty_list = server
            .get(&list_path)
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .await;
        empty_list.assert_status_ok();
        let empty_list_body: serde_json::Value = empty_list.json();
        assert!(empty_list_body["data"]
            .as_array()
            .expect("Service list should be an array")
            .is_empty());
        assert_eq!(empty_list_body["pagination"]["limit"], 50);
        assert_eq!(empty_list_body["pagination"]["offset"], 0);
        assert_eq!(empty_list_body["pagination"]["has_more"], false);

        let service_id = format!("delegated-service-{suffix}");
        let forbidden_organization_override = server
            .post(&list_path)
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .json(&json!({
                "service_id": format!("override-service-{suffix}"),
                "service_secret": "OverrideService#123",
                "name": "Override service",
                "organization_id": organization_b.id,
                "allowed_scopes": ["read"],
                "allowed_audiences": ["admin-backend"]
            }))
            .await;
        assert_eq!(
            forbidden_organization_override.status_code(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
        let registered = server
            .post(&list_path)
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .json(&json!({
                "service_id": service_id,
                "service_secret": "DelegatedService#123",
                "name": "Delegated service",
                "allowed_scopes": ["read"],
                "allowed_audiences": ["admin-backend"],
                "integration_type": "job"
            }))
            .await;
        registered.assert_status_ok();
        let registered: serde_json::Value = registered.json();
        assert_eq!(registered["data"]["scope_kind"], "organization");
        assert_eq!(registered["data"]["organization_id"], organization_a.id);
        assert_eq!(registered["data"]["introspection_allowed"], false);

        let populated_list = server
            .get(&format!("{list_path}?limit=1&offset=0"))
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .await;
        populated_list.assert_status_ok();
        let populated_list: serde_json::Value = populated_list.json();
        assert_eq!(populated_list["pagination"]["limit"], 1);
        assert_eq!(populated_list["pagination"]["offset"], 0);
        assert_eq!(populated_list["pagination"]["has_more"], false);

        let service_principal = db::get_principal_by_ref(&pool, "service", &service_id)
            .await
            .expect("Failed to load delegated service principal")
            .expect("Delegated service principal should exist");
        assert!(db::get_active_organization_membership(
            &pool,
            &organization_a.id,
            &service_principal.id,
        )
        .await
        .expect("Failed to load delegated service membership")
        .is_some());

        let service_path = format!("{list_path}/{service_id}");
        let updated = server
            .put(&service_path)
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .json(&json!({
                "name": "Delegated service updated",
                "allowed_scopes": ["read", "write"],
                "allowed_audiences": ["admin-backend"]
            }))
            .await;
        updated.assert_status_ok();
        let read_back = server
            .get(&service_path)
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .await;
        read_back.assert_status_ok();
        let read_back: serde_json::Value = read_back.json();
        assert_eq!(read_back["data"]["name"], "Delegated service updated");
        assert_eq!(read_back["data"]["introspection_allowed"], false);

        let rotated = server
            .post(&format!("{service_path}/rotate-secret"))
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .json(&json!({}))
            .await;
        rotated.assert_status_ok();
        let rotated: serde_json::Value = rotated.json();
        let rotated_secret = rotated["data"]["new_secret"]
            .as_str()
            .expect("Generated delegated secret should be returned once")
            .to_string();
        let service_token = server
            .post("/v1/service/token")
            .json(&json!({
                "service_id": service_id,
                "service_secret": rotated_secret,
                "audience": "admin-backend",
                "scope": "read"
            }))
            .await;
        service_token.assert_status_ok();
        let service_token = service_token.json::<serde_json::Value>()["access_token"]
            .as_str()
            .expect("Delegated service should mint a token")
            .to_string();
        let claims = Keys::from_config(&test_config())
            .expect("Test keys should load")
            .decode_service_token(&service_token)
            .expect("Delegated service token should decode");
        assert_eq!(
            claims.organization_id.as_deref(),
            Some(organization_a.id.as_str())
        );

        let cross_organization = server
            .post(&format!("/v1/organizations/{}/services", organization_b.id))
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .json(&json!({
                "service_id": format!("forbidden-service-{suffix}"),
                "service_secret": "ForbiddenService#123",
                "name": "Forbidden service",
                "allowed_scopes": ["read"],
                "allowed_audiences": ["admin-backend"]
            }))
            .await;
        assert_eq!(cross_organization.status_code(), StatusCode::FORBIDDEN);

        let device_path = format!("/v1/organizations/{}/devices", organization_a.id);
        let device_created = server
            .post(&device_path)
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .json(&json!({
                "device_id": format!("delegated-device-{suffix}"),
                "display_name": "Delegated organization device"
            }))
            .await;
        device_created.assert_status_ok();
        let device_created: serde_json::Value = device_created.json();
        assert_eq!(device_created["data"]["organization_id"], organization_a.id);
        let delegated_device_principal_id = device_created["data"]["principal_id"]
            .as_str()
            .expect("Delegated device should return Principal id")
            .to_string();
        let delegated_key = server
            .post(&format!(
                "/v1/organizations/{}/principals/{}/api-keys",
                organization_a.id, delegated_device_principal_id
            ))
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .json(&json!({
                "allowed_scopes": ["authorization"],
                "allowed_audiences": ["admin-backend"]
            }))
            .await;
        delegated_key.assert_status_ok();
        assert!(delegated_key.json::<serde_json::Value>()["data"]["api_key"]
            .as_str()
            .is_some());
        let delegated_devices = server
            .get(&format!("{device_path}?limit=1&offset=0"))
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .await;
        delegated_devices.assert_status_ok();
        let delegated_devices: serde_json::Value = delegated_devices.json();
        assert_eq!(delegated_devices["pagination"]["limit"], 1);
        assert_eq!(delegated_devices["pagination"]["offset"], 0);
        assert_eq!(delegated_devices["pagination"]["has_more"], false);
        let delegated_keys = server
            .get(&format!(
                "/v1/organizations/{}/principals/{}/api-keys?limit=1&offset=0",
                organization_a.id, delegated_device_principal_id
            ))
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .await;
        delegated_keys.assert_status_ok();
        let delegated_keys: serde_json::Value = delegated_keys.json();
        assert_eq!(delegated_keys["pagination"]["limit"], 1);
        assert_eq!(delegated_keys["pagination"]["offset"], 0);
        assert_eq!(delegated_keys["pagination"]["has_more"], false);
        let cross_organization_device = server
            .post(&format!("/v1/organizations/{}/devices", organization_b.id))
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .json(&json!({
                "device_id": format!("forbidden-device-{suffix}"),
                "display_name": "Forbidden device"
            }))
            .await;
        assert_eq!(
            cross_organization_device.status_code(),
            StatusCode::FORBIDDEN
        );
        let cross_organization_key = server
            .post(&format!(
                "/v1/organizations/{}/principals/{}/api-keys",
                organization_b.id, delegated_device_principal_id
            ))
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .json(&json!({
                "allowed_scopes": ["authorization"],
                "allowed_audiences": ["admin-backend"]
            }))
            .await;
        assert_eq!(cross_organization_key.status_code(), StatusCode::FORBIDDEN);

        let other_service = format!("other-service-{suffix}");
        db::create_service_client(
            &pool,
            db::CreateServiceClientParams {
                service_id: &other_service,
                service_secret: "OtherService#123",
                name: "Other tenant service",
                description: None,
                organization_id: Some(&organization_b.id),
                allowed_scopes: &["read".to_string()],
                allowed_audiences: &["admin-backend".to_string()],
                integration_type: "job",
                introspection_allowed: false,
                token_ttl_seconds: None,
                owner: None,
                contact: None,
            },
        )
        .await
        .expect("Failed to create other organization service");
        let hidden_other_service = server
            .get(&format!("{list_path}/{other_service}"))
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .await;
        assert_eq!(hidden_other_service.status_code(), StatusCode::NOT_FOUND);

        let events: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs
             WHERE event_type IN (
                'organization.service.created',
                'organization.service.updated',
                'organization.service.secret_rotated'
             )
               AND detail LIKE $1",
        )
        .bind(format!("%service_id={service_id}%"))
        .fetch_one(&pool)
        .await
        .expect("Failed to inspect delegated service audit logs");
        assert_eq!(events, 3, "Delegated service changes must be audited");
    }

    /// Exercises the signed organization context across check, batch-check, effective
    /// permissions, and resource-tree while the live tenant state changes underneath it.
    #[tokio::test]
    async fn test_organization_authorization_is_live_and_cross_tenant_safe() {
        let pool = setup_organization_test_pool().await;
        let server = setup_database_test_server().await;
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let app = format!("tenant-auth-{suffix}");

        let organization_a = db::create_organization(
            &pool,
            &format!("tenant-auth-a-{suffix}"),
            "Tenant authorization A",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("Failed to create organization A");
        let organization_b = db::create_organization(
            &pool,
            &format!("tenant-auth-b-{suffix}"),
            "Tenant authorization B",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("Failed to create organization B");
        let user = db::create_user(
            &pool,
            &format!("tenant-auth-user-{suffix}"),
            &format!("tenant-auth-user-{suffix}@example.test"),
            Some("TenantAuthUser#123"),
        )
        .await
        .expect("Failed to create tenant authorization user");
        let principal = db::get_principal_by_ref(&pool, "user", &user.id)
            .await
            .expect("Failed to load tenant authorization principal")
            .expect("Tenant authorization principal should exist");
        db::upsert_organization_membership(
            &pool,
            &organization_a.id,
            &principal.id,
            "active",
            None,
            None,
        )
        .await
        .expect("Failed to activate organization A membership");

        let permission = db::create_permission(
            &pool,
            &format!("tenant:document:read:{suffix}"),
            Some("Read one tenant's documents"),
        )
        .await
        .expect("Failed to create tenant permission");
        let organization_role = db::create_organization_role(
            &pool,
            &format!("tenant-reader-{suffix}"),
            Some("Tenant document reader"),
            "user",
        )
        .await
        .expect("Failed to create tenant role");
        db::assign_permission_to_role(&pool, &organization_role.id, &permission.id)
            .await
            .expect("Failed to bind tenant permission");
        db::assign_organization_role(
            &pool,
            &organization_a.id,
            &principal.id,
            &organization_role.id,
            Some("integration-test"),
        )
        .await
        .expect("Failed to bind organization role");

        let admin_login = self::admin_login(&server).await;
        admin_login.assert_status_ok();
        let admin_token = admin_login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();

        let resource_a = server
            .post("/v1/admin/resources")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "organization_id": organization_a.id,
                "app": app,
                "resource_type": "menu",
                "code": "shared",
                "name": "Organization A resource",
                "permission_ids": [permission.id]
            }))
            .await;
        resource_a.assert_status_ok();
        let resource_a_body: serde_json::Value = resource_a.json();
        assert_eq!(
            resource_a_body["data"]["organization_id"],
            organization_a.id
        );

        for (code, name) in [
            ("shared", "Organization B shared resource"),
            ("only-b", "Organization B private resource"),
        ] {
            let resource_b = server
                .post("/v1/admin/resources")
                .add_header("Authorization", format!("Bearer {admin_token}"))
                .json(&json!({
                    "organization_id": organization_b.id,
                    "app": app,
                    "resource_type": "menu",
                    "code": code,
                    "name": name,
                    "permission_ids": [permission.id]
                }))
                .await;
            resource_b.assert_status_ok();
        }

        let login = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": user.username,
                "client_secret": "TenantAuthUser#123"
            }))
            .await;
        login.assert_status_ok();
        let platform_token = login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let organization_context = server
            .post("/v1/auth/organization-context")
            .add_header("Authorization", format!("Bearer {platform_token}"))
            .json(&json!({"organization_id": organization_a.id}))
            .await;
        organization_context.assert_status_ok();
        let organization_token = organization_context.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();

        let direct_check = server
            .post("/v1/authorize/check")
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .json(&json!({"permission": permission.name}))
            .await;
        direct_check.assert_status_ok();
        assert_eq!(
            direct_check.json::<serde_json::Value>()["data"]["allowed"],
            true
        );
        let repeated_direct_check = server
            .post("/v1/authorize/check")
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .json(&json!({"permission": permission.name}))
            .await;
        repeated_direct_check.assert_status_ok();
        assert_eq!(
            repeated_direct_check.json::<serde_json::Value>()["data"]["allowed"],
            true
        );
        let organization_audits = db::list_authorization_audit_logs_in_organization(
            &pool,
            Some(&organization_a.id),
            Some(&principal.id),
            Some("allow"),
            Some(&permission.name),
            None,
            10,
            0,
        )
        .await
        .expect("Failed to query tenant authorization audit");
        assert!(organization_audits
            .iter()
            .any(|audit| { audit.organization_id.as_deref() == Some(organization_a.id.as_str()) }));
        let audit_api = server
            .get(&format!(
                "/v1/admin/authorization-audit-logs?organization_id={}&limit=1&offset=0",
                organization_a.id
            ))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .await;
        audit_api.assert_status_ok();
        let audit_api_body: serde_json::Value = audit_api.json();
        let audit_rows = audit_api_body["data"].as_array().unwrap();
        assert_eq!(audit_rows.len(), 1);
        assert_eq!(audit_api_body["pagination"]["limit"], 1);
        assert_eq!(audit_api_body["pagination"]["offset"], 0);
        assert_eq!(audit_api_body["pagination"]["has_more"], true);
        assert_eq!(audit_api_body["pagination"]["next_offset"], 1);
        assert!(audit_rows
            .iter()
            .all(|audit| audit["organization_id"] == organization_a.id));

        let resource_check = server
            .post("/v1/authorize/check")
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .json(&json!({
                "app": app,
                "resource_type": "menu",
                "resource_code": "shared"
            }))
            .await;
        resource_check.assert_status_ok();
        assert_eq!(
            resource_check.json::<serde_json::Value>()["data"]["allowed"],
            true
        );

        let batch = server
            .post("/v1/authorize/batch-check")
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .json(&json!({
                "checks": [
                    {"permission": permission.name},
                    {
                        "app": app,
                        "resource_type": "menu",
                        "resource_code": "only-b"
                    }
                ]
            }))
            .await;
        batch.assert_status_ok();
        let batch_body: serde_json::Value = batch.json();
        assert_eq!(batch_body["data"]["results"][0]["allowed"], true);
        assert_eq!(batch_body["data"]["results"][1]["allowed"], false);
        assert_eq!(
            batch_body["data"]["results"][1]["reason"],
            "permission_not_resolved"
        );

        let effective = server
            .get("/v1/principals/me/effective-permissions")
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .await;
        effective.assert_status_ok();
        let effective_body: serde_json::Value = effective.json();
        assert!(effective_body["data"]["roles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|role| role["id"] == organization_role.id));
        assert!(effective_body["data"]["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|candidate| candidate["id"] == permission.id));

        let tree = server
            .get(&format!(
                "/v1/principals/me/resource-tree?app={app}&type=menu"
            ))
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .await;
        tree.assert_status_ok();
        let tree_body: serde_json::Value = tree.json();
        let nodes = tree_body["data"].as_array().unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0]["resource"]["code"], "shared");
        assert_eq!(nodes[0]["resource"]["organization_id"], organization_a.id);

        let platform_check = server
            .post("/v1/authorize/check")
            .add_header("Authorization", format!("Bearer {platform_token}"))
            .json(&json!({"permission": permission.name}))
            .await;
        platform_check.assert_status_ok();
        assert_eq!(
            platform_check.json::<serde_json::Value>()["data"]["allowed"],
            false
        );

        db::upsert_organization_membership(
            &pool,
            &organization_a.id,
            &principal.id,
            "suspended",
            None,
            None,
        )
        .await
        .expect("Failed to suspend tenant membership");
        let stale_context = server
            .post("/v1/authorize/check")
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .json(&json!({"permission": permission.name}))
            .await;
        assert_eq!(stale_context.status_code(), StatusCode::FORBIDDEN);

        db::upsert_organization_membership(
            &pool,
            &organization_a.id,
            &principal.id,
            "active",
            None,
            None,
        )
        .await
        .expect("Failed to reactivate tenant membership");
        sqlx::query(
            "DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3",
        )
        .bind(&organization_a.id)
        .bind(&principal.id)
        .bind(&organization_role.id)
        .execute(&pool)
        .await
        .expect("Failed to revoke tenant role binding");
        let revoked_binding = server
            .post("/v1/authorize/check")
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .json(&json!({"permission": permission.name}))
            .await;
        revoked_binding.assert_status_ok();
        assert_eq!(
            revoked_binding.json::<serde_json::Value>()["data"]["allowed"],
            false
        );

        db::assign_organization_role(
            &pool,
            &organization_a.id,
            &principal.id,
            &organization_role.id,
            Some("integration-test"),
        )
        .await
        .expect("Failed to restore tenant role binding");
        db::set_organization_status(&pool, &organization_a.id, "disabled")
            .await
            .expect("Failed to disable tenant organization")
            .expect("Tenant organization should exist");
        let disabled_organization = server
            .get(&format!(
                "/v1/principals/me/resource-tree?app={app}&type=menu"
            ))
            .add_header("Authorization", format!("Bearer {organization_token}"))
            .await;
        assert_eq!(disabled_organization.status_code(), StatusCode::FORBIDDEN);
    }

    /// Keeps an organization service token inside its signed tenant boundary.
    #[tokio::test]
    async fn test_organization_service_token_is_live_and_cross_tenant_safe() {
        let pool = setup_organization_test_pool().await;
        let (server, admin_token) =
            setup_human_admin_database_server("organization-service-human").await;
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let app = format!("tenant-service-{suffix}");
        let organization_a = db::create_organization(
            &pool,
            &format!("tenant-service-a-{suffix}"),
            "Tenant service A",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("Failed to create service organization A");
        let organization_b = db::create_organization(
            &pool,
            &format!("tenant-service-b-{suffix}"),
            "Tenant service B",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("Failed to create service organization B");
        let service_id = format!("tenant-service-{suffix}");
        let service_secret = "TenantService#123";

        let registered = server
            .post("/v1/admin/services")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "service_id": service_id,
                "service_secret": service_secret,
                "name": "Tenant authorization service",
                "organization_id": organization_a.id,
                "allowed_scopes": ["read"],
                "allowed_audiences": ["admin-backend"],
                "integration_type": "job",
                "introspection_allowed": true
            }))
            .await;
        registered.assert_status_ok();
        let registration: serde_json::Value = registered.json();
        assert_eq!(registration["scope_kind"], "organization");
        assert_eq!(registration["organization_id"], organization_a.id);

        let service_list = server
            .get(&format!(
                "/v1/admin/services?organization_id={}&scope_kind=organization&active=true&limit=1&offset=0",
                organization_a.id
            ))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .await;
        service_list.assert_status_ok();
        let service_list: serde_json::Value = service_list.json();
        assert_eq!(service_list["services"].as_array().unwrap().len(), 1);
        assert_eq!(service_list["pagination"]["limit"], 1);
        assert_eq!(service_list["pagination"]["offset"], 0);
        assert_eq!(service_list["pagination"]["has_more"], false);
        assert_eq!(service_list["services"][0]["service_id"], service_id);
        assert_eq!(
            service_list["services"][0]["organization_id"],
            organization_a.id
        );

        let service_info = server
            .get(&format!("/v1/admin/services/{service_id}"))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .await;
        service_info.assert_status_ok();
        let service_info: serde_json::Value = service_info.json();
        assert_eq!(service_info["scope_kind"], "organization");
        assert_eq!(service_info["organization_id"], organization_a.id);

        let service_principal = db::get_principal_by_ref(&pool, "service", &service_id)
            .await
            .expect("Failed to load organization service principal")
            .expect("Organization service principal should exist");
        assert!(db::get_active_organization_membership(
            &pool,
            &organization_a.id,
            &service_principal.id,
        )
        .await
        .expect("Failed to load organization service membership")
        .is_some());

        let permission = db::create_permission(
            &pool,
            &format!("tenant:service:read:{suffix}"),
            Some("Read one tenant's service resources"),
        )
        .await
        .expect("Failed to create service tenant permission");
        let role = db::create_organization_role(
            &pool,
            &format!("tenant-service-reader-{suffix}"),
            Some("Tenant service reader"),
            "service",
        )
        .await
        .expect("Failed to create service organization role");
        db::assign_permission_to_role(&pool, &role.id, &permission.id)
            .await
            .expect("Failed to bind service tenant permission");
        db::assign_organization_role(
            &pool,
            &organization_a.id,
            &service_principal.id,
            &role.id,
            Some("integration-test"),
        )
        .await
        .expect("Failed to bind service organization role");
        let permission_ids = vec![permission.id.clone()];
        db::create_resource_in_organization(
            &pool,
            Some(&organization_a.id),
            db::CreateResourceParams {
                app: &app,
                resource_type: "menu",
                code: "shared",
                name: "Organization A service resource",
                parent_id: None,
                display_order: 0,
                description: None,
                metadata: None,
                permission_ids: &permission_ids,
            },
        )
        .await
        .expect("Failed to create organization A service resource");
        db::create_resource_in_organization(
            &pool,
            Some(&organization_b.id),
            db::CreateResourceParams {
                app: &app,
                resource_type: "menu",
                code: "only-b",
                name: "Organization B service resource",
                parent_id: None,
                display_order: 0,
                description: None,
                metadata: None,
                permission_ids: &permission_ids,
            },
        )
        .await
        .expect("Failed to create organization B service resource");

        let service_login = server
            .post("/v1/service/token")
            .json(&json!({
                "service_id": service_id,
                "service_secret": service_secret,
                "audience": "admin-backend",
                "scope": "read"
            }))
            .await;
        service_login.assert_status_ok();
        let service_token = service_login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .expect("Service token should be present")
            .to_string();
        let claims = Keys::from_config(&test_config())
            .expect("Test keys should load")
            .decode_service_token(&service_token)
            .expect("Service token should decode");
        assert_eq!(
            claims.organization_id.as_deref(),
            Some(organization_a.id.as_str())
        );
        assert_eq!(
            claims.principal_id.as_deref(),
            Some(service_principal.id.as_str())
        );

        let direct_check = server
            .post("/v1/authorize/check")
            .add_header("Authorization", format!("Bearer {service_token}"))
            .json(&json!({"permission": permission.name}))
            .await;
        direct_check.assert_status_ok();
        assert_eq!(
            direct_check.json::<serde_json::Value>()["data"]["allowed"],
            true
        );
        let resource_check = server
            .post("/v1/authorize/check")
            .add_header("Authorization", format!("Bearer {service_token}"))
            .json(&json!({
                "app": app,
                "resource_type": "menu",
                "resource_code": "shared"
            }))
            .await;
        resource_check.assert_status_ok();
        assert_eq!(
            resource_check.json::<serde_json::Value>()["data"]["allowed"],
            true
        );
        let cross_tenant_batch = server
            .post("/v1/authorize/batch-check")
            .add_header("Authorization", format!("Bearer {service_token}"))
            .json(&json!({
                "checks": [
                    {"permission": permission.name},
                    {
                        "app": app,
                        "resource_type": "menu",
                        "resource_code": "only-b"
                    }
                ]
            }))
            .await;
        cross_tenant_batch.assert_status_ok();
        let cross_tenant_batch: serde_json::Value = cross_tenant_batch.json();
        assert_eq!(cross_tenant_batch["data"]["results"][0]["allowed"], true);
        assert_eq!(cross_tenant_batch["data"]["results"][1]["allowed"], false);
        assert_eq!(
            cross_tenant_batch["data"]["results"][1]["reason"],
            "permission_not_resolved"
        );
        let resource_tree = server
            .get(&format!(
                "/v1/principals/me/resource-tree?app={app}&type=menu"
            ))
            .add_header("Authorization", format!("Bearer {service_token}"))
            .await;
        resource_tree.assert_status_ok();
        let resource_nodes = resource_tree.json::<serde_json::Value>()["data"]
            .as_array()
            .expect("Service resource tree should be an array")
            .to_owned();
        assert_eq!(resource_nodes.len(), 1);
        assert_eq!(
            resource_nodes[0]["resource"]["organization_id"],
            organization_a.id
        );

        let caller_introspection = server
            .post("/v1/service/introspect")
            .add_header("Authorization", format!("Bearer {service_token}"))
            .json(&json!({"token": service_token}))
            .await;
        assert_eq!(caller_introspection.status_code(), StatusCode::FORBIDDEN);

        db::upsert_organization_membership(
            &pool,
            &organization_a.id,
            &service_principal.id,
            "suspended",
            None,
            None,
        )
        .await
        .expect("Failed to suspend organization service membership");
        let stale_token = server
            .post("/v1/authorize/check")
            .add_header("Authorization", format!("Bearer {service_token}"))
            .json(&json!({"permission": permission.name}))
            .await;
        assert_eq!(stale_token.status_code(), StatusCode::FORBIDDEN);
        let blocked_issuance = server
            .post("/v1/service/token")
            .json(&json!({
                "service_id": service_id,
                "service_secret": service_secret,
                "audience": "admin-backend",
                "scope": "read"
            }))
            .await;
        assert_eq!(blocked_issuance.status_code(), StatusCode::FORBIDDEN);
    }

    /// Exercises the metadata-only key lifecycle and direct machine authorization path.
    #[tokio::test]
    async fn test_machine_api_key_is_explicit_scoped_rotatable_and_live() {
        let pool = setup_organization_test_pool().await;
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let human_username = format!("machine-key-human-{suffix}");
        let human_password = "MachineKeyHuman#123";
        let mut config = test_config();
        config.enable_super_admin_bootstrap = true;
        config.super_admin_username = Some(human_username.clone());
        config.super_admin_email = Some(format!("{human_username}@example.test"));
        config.super_admin_password = Some(human_password.to_string());
        config.mfa_require_for_admins = true;
        let server = setup_database_test_server_with_config(config).await;
        let organization_a = db::create_organization(
            &pool,
            &format!("machine-http-a-{suffix}"),
            "Machine HTTP organization A",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("Failed to create machine HTTP organization A");
        let organization_b = db::create_organization(
            &pool,
            &format!("machine-http-b-{suffix}"),
            "Machine HTTP organization B",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("Failed to create machine HTTP organization B");
        let admin_login = self::admin_login(&server).await;
        admin_login.assert_status_ok();
        let admin_token = admin_login.json::<serde_json::Value>()["access_token"]
            .as_str()
            .expect("Admin token should be present")
            .to_string();

        let device_id = format!("machine-http-device-{suffix}");
        let device_response = server
            .post("/v1/admin/devices")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "device_id": device_id,
                "display_name": "Machine authorization agent",
                "organization_id": organization_a.id,
            }))
            .await;
        device_response.assert_status_ok();
        let device: serde_json::Value = device_response.json();
        assert_eq!(device["data"]["scope_kind"], "organization");
        assert_eq!(device["data"]["organization_id"], organization_a.id);
        let device_principal_id = device["data"]["principal_id"]
            .as_str()
            .expect("Device creation should return Principal id")
            .to_string();

        let permission = db::create_permission(
            &pool,
            &format!("machine:http:read:{suffix}"),
            Some("Machine HTTP permission"),
        )
        .await
        .expect("Failed to create machine permission");
        let role = db::create_organization_role(
            &pool,
            &format!("machine-http-reader-{suffix}"),
            Some("Machine HTTP reader"),
            "device",
        )
        .await
        .expect("Failed to create device organization role");
        db::assign_permission_to_role(&pool, &role.id, &permission.id)
            .await
            .expect("Failed to bind machine permission");
        db::assign_organization_role(
            &pool,
            &organization_a.id,
            &device_principal_id,
            &role.id,
            Some("machine-api-key-integration-test"),
        )
        .await
        .expect("Failed to bind device organization role");
        db::create_resource_in_organization(
            &pool,
            Some(&organization_b.id),
            db::CreateResourceParams {
                app: "machine-http",
                resource_type: "api",
                code: "only-organization-b",
                name: "Organization B machine resource",
                parent_id: None,
                display_order: 0,
                description: None,
                metadata: None,
                permission_ids: std::slice::from_ref(&permission.id),
            },
        )
        .await
        .expect("Failed to create cross-tenant resource");

        let key_path = format!("/v1/admin/principals/{device_principal_id}/api-keys");
        let created = server
            .post(&key_path)
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "organization_id": organization_a.id,
                "allowed_scopes": ["authorization"],
                "allowed_audiences": ["admin-backend"],
            }))
            .await;
        created.assert_status_ok();
        let created: serde_json::Value = created.json();
        let api_key = created["data"]["api_key"]
            .as_str()
            .expect("API key should appear only in create response")
            .to_string();
        let key_id = created["data"]["key_id"]
            .as_str()
            .expect("API key metadata should include key id")
            .to_string();
        assert!(api_key.starts_with("keylo."));
        assert!(created["data"].get("secret_hash").is_none());

        let listed = server
            .get(&format!(
                "{key_path}?organization_id={}&limit=1&offset=0",
                organization_a.id
            ))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .await;
        listed.assert_status_ok();
        let listed: serde_json::Value = listed.json();
        assert_eq!(listed["data"].as_array().map(Vec::len), Some(1));
        assert!(listed["data"][0].get("api_key").is_none());
        assert_eq!(listed["pagination"]["limit"], 1);
        assert_eq!(listed["pagination"]["offset"], 0);
        assert_eq!(listed["pagination"]["has_more"], false);

        let direct_check = server
            .post("/v1/authorize/check")
            .add_header("X-API-Key", api_key.clone())
            .json(&json!({ "permission": permission.name }))
            .await;
        direct_check.assert_status_ok();
        assert_eq!(
            direct_check.json::<serde_json::Value>()["data"]["allowed"],
            true
        );
        let direct_batch = server
            .post("/v1/authorize/batch-check")
            .add_header("X-API-Key", api_key.clone())
            .json(&json!({
                "checks": [{ "permission": permission.name }]
            }))
            .await;
        direct_batch.assert_status_ok();
        assert_eq!(
            direct_batch.json::<serde_json::Value>()["data"]["results"][0]["allowed"],
            true
        );
        let cross_tenant = server
            .post("/v1/authorize/check")
            .add_header("X-API-Key", api_key.clone())
            .json(&json!({
                "app": "machine-http",
                "resource_type": "api",
                "resource_code": "only-organization-b"
            }))
            .await;
        cross_tenant.assert_status_ok();
        assert_eq!(
            cross_tenant.json::<serde_json::Value>()["data"]["allowed"],
            false
        );
        let bearer_key = server
            .post("/v1/authorize/check")
            .add_header("Authorization", format!("Bearer {api_key}"))
            .json(&json!({ "permission": permission.name }))
            .await;
        assert_eq!(bearer_key.status_code(), StatusCode::UNAUTHORIZED);
        let query_key = server
            .post(&format!("/v1/authorize/check?api_key={api_key}"))
            .add_header("X-API-Key", api_key.clone())
            .json(&json!({ "permission": permission.name }))
            .await;
        assert_eq!(query_key.status_code(), StatusCode::UNAUTHORIZED);

        let machine_rotate = server
            .post(&format!(
                "{key_path}/{key_id}/rotate?organization_id={}",
                organization_a.id
            ))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({}))
            .await;
        assert_eq!(machine_rotate.status_code(), StatusCode::FORBIDDEN);

        let human_token = human_admin_login(&server, &human_username, human_password).await;
        let human_without_factor = server
            .post(&format!(
                "{key_path}/{key_id}/rotate?organization_id={}",
                organization_a.id
            ))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({}))
            .await;
        assert_eq!(human_without_factor.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            human_without_factor.json::<serde_json::Value>()["error"],
            "mfa_enrollment_required"
        );

        enable_recent_mfa_for_human_token(&human_username, &human_token).await;
        let rotated = server
            .post(&format!(
                "{key_path}/{key_id}/rotate?organization_id={}",
                organization_a.id
            ))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({}))
            .await;
        rotated.assert_status_ok();
        let rotated: serde_json::Value = rotated.json();
        let rotated_key = rotated["data"]["api_key"]
            .as_str()
            .expect("Rotation should return a replacement key once")
            .to_string();
        let old_key_during_overlap = server
            .post("/v1/authorize/check")
            .add_header("X-API-Key", api_key.clone())
            .json(&json!({ "permission": permission.name }))
            .await;
        old_key_during_overlap.assert_status_ok();
        let new_key_during_overlap = server
            .post("/v1/authorize/check")
            .add_header("X-API-Key", rotated_key.clone())
            .json(&json!({ "permission": permission.name }))
            .await;
        new_key_during_overlap.assert_status_ok();

        let revoked = server
            .delete(&format!(
                "{key_path}/{key_id}?organization_id={}",
                organization_a.id
            ))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({ "reason": "Retired after rotation" }))
            .await;
        revoked.assert_status_ok();
        let revoked_key = server
            .post("/v1/authorize/check")
            .add_header("X-API-Key", api_key)
            .json(&json!({ "permission": permission.name }))
            .await;
        assert_eq!(revoked_key.status_code(), StatusCode::UNAUTHORIZED);

        db::upsert_organization_membership(
            &pool,
            &organization_a.id,
            &device_principal_id,
            "suspended",
            None,
            None,
        )
        .await
        .expect("Failed to suspend device membership");
        let suspended = server
            .post("/v1/authorize/check")
            .add_header("X-API-Key", rotated_key)
            .json(&json!({ "permission": permission.name }))
            .await;
        assert_eq!(suspended.status_code(), StatusCode::UNAUTHORIZED);

        let audited: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs
             WHERE event_type IN (
                'machine.device.created',
                'machine.api_key.created',
                'machine.api_key.authenticated',
                'machine.api_key.rotated',
                'machine.api_key.revoked'
             )
               AND detail LIKE $1",
        )
        .bind(format!("%principal_id={device_principal_id}%"))
        .fetch_one(&pool)
        .await
        .expect("Failed to inspect machine audit logs");
        assert!(audited >= 5, "Machine lifecycle and use must be audited");

        let expected_actor = format!("user:{human_username}");
        let human_rotation_audits: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs
             WHERE event_type IN ('machine.api_key.rotated', 'machine.api_key.revoked')
               AND actor = $1
               AND detail LIKE $2",
        )
        .bind(&expected_actor)
        .bind(format!("%principal_id={device_principal_id}%"))
        .fetch_one(&pool)
        .await
        .expect("Human machine-key audit lookup should succeed");
        assert_eq!(
            human_rotation_audits, 2,
            "Rotation and revocation must record the named human actor"
        );
    }

    /// Unknown API keys must hit the global limiter before expensive verification.
    #[tokio::test]
    async fn test_machine_api_key_unknown_attempts_are_globally_rate_limited() {
        let mut config = test_config();
        config.auth_global_rate_limit_max_requests = 1;
        config.auth_rate_limit_max_requests = 1;
        let server = setup_database_test_server_with_config(config).await;
        let unknown_key = "keylo.00000000000000000000000000000000.11111111111111111111111111111111";

        let first = server
            .post("/v1/authorize/check")
            .add_header("X-API-Key", unknown_key)
            .json(&json!({"permission": "unknown:permission"}))
            .await;
        assert_eq!(first.status_code(), StatusCode::UNAUTHORIZED);

        let second = server
            .post("/v1/authorize/check")
            .add_header("X-API-Key", unknown_key)
            .json(&json!({"permission": "unknown:permission"}))
            .await;
        assert_eq!(second.status_code(), StatusCode::TOO_MANY_REQUESTS);
    }

    /// Verifies that a password login can create a tenant-scoped refresh session
    /// and that organization or membership lifecycle changes revoke only that
    /// tenant session while preserving the user's platform session.
    #[tokio::test]
    async fn test_organization_scoped_refresh_sessions_follow_live_lifecycle() {
        let pool = setup_organization_test_pool().await;
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let human_username = format!("organization-refresh-human-{suffix}");
        let human_password = "OrganizationRefreshHuman#123";
        let server = setup_database_test_server_with_config(Config {
            enable_super_admin_bootstrap: true,
            super_admin_username: Some(human_username.clone()),
            super_admin_email: Some(format!("{human_username}@example.test")),
            super_admin_password: Some(human_password.to_owned()),
            mfa_require_for_admins: true,
            ..test_config()
        })
        .await;
        let organization = db::create_organization(
            &pool,
            &format!("refresh-session-org-{suffix}"),
            "Refresh session organization",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("Failed to create refresh-session organization");
        let user = db::create_user(
            &pool,
            &format!("refresh-session-user-{suffix}"),
            &format!("refresh-session-user-{suffix}@example.test"),
            Some("RefreshSessionUser#123"),
        )
        .await
        .expect("Failed to create refresh-session user");
        let principal = db::get_principal_by_ref(&pool, "user", &user.id)
            .await
            .expect("Failed to load refresh-session principal")
            .expect("Refresh-session principal should exist");
        db::upsert_organization_membership(
            &pool,
            &organization.id,
            &principal.id,
            "active",
            None,
            None,
        )
        .await
        .expect("Failed to activate refresh-session membership");

        let admin_token = human_admin_login(&server, &human_username, human_password).await;
        enable_recent_mfa_for_human_token(&human_username, &admin_token).await;

        let platform_login = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": &user.username,
                "client_secret": "RefreshSessionUser#123"
            }))
            .await;
        platform_login.assert_status_ok();
        let platform_refresh_token = platform_login.json::<serde_json::Value>()["refresh_token"]
            .as_str()
            .unwrap()
            .to_string();

        let organization_login = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": &user.username,
                "client_secret": "RefreshSessionUser#123",
                "organization_id": &organization.id
            }))
            .await;
        organization_login.assert_status_ok();
        let organization_login_body: serde_json::Value = organization_login.json();
        let organization_access_token = organization_login_body["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let organization_refresh_token = organization_login_body["refresh_token"]
            .as_str()
            .unwrap()
            .to_string();
        let organization_me = server
            .get("/v1/auth/me")
            .add_header(
                "Authorization",
                format!("Bearer {organization_access_token}"),
            )
            .await;
        organization_me.assert_status_ok();
        assert_eq!(
            organization_me.json::<serde_json::Value>()["organization_id"],
            organization.id
        );
        assert_eq!(
            organization_me.json::<serde_json::Value>()["tenant_id"],
            "tenant-default"
        );

        let listed = server
            .get(&format!(
                "/v1/admin/refresh-sessions?organization_id={}&principal_id={}",
                organization.id, principal.id
            ))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .await;
        listed.assert_status_ok();
        let listed_body: serde_json::Value = listed.json();
        assert_eq!(listed_body["data"].as_array().unwrap().len(), 1);
        assert_eq!(listed_body["data"][0]["organization_id"], organization.id);

        let scoped_refresh = server
            .post("/v1/auth/refresh")
            .json(&json!({ "refresh_token": organization_refresh_token }))
            .await;
        scoped_refresh.assert_status_ok();
        let scoped_refresh_body: serde_json::Value = scoped_refresh.json();
        let rotated_organization_refresh_token = scoped_refresh_body["refresh_token"]
            .as_str()
            .unwrap()
            .to_string();
        let rotated_organization_access_token = scoped_refresh_body["access_token"]
            .as_str()
            .unwrap()
            .to_string();
        let rotated_me = server
            .get("/v1/auth/me")
            .add_header(
                "Authorization",
                format!("Bearer {rotated_organization_access_token}"),
            )
            .await;
        rotated_me.assert_status_ok();
        assert_eq!(
            rotated_me.json::<serde_json::Value>()["tenant_id"],
            "tenant-default"
        );

        let disable_organization = server
            .put(&format!(
                "/v1/admin/organizations/{}/status",
                organization.id
            ))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({ "status": "disabled" }))
            .await;
        disable_organization.assert_status_ok();

        let revoked_sessions = db::list_refresh_sessions_in_organization(
            &pool,
            Some(&organization.id),
            true,
            Some(&principal.id),
            None,
            None,
            10,
            0,
        )
        .await
        .expect("Failed to list revoked organization sessions");
        assert_eq!(revoked_sessions.len(), 1);
        assert!(revoked_sessions[0].revoked_at.is_some());
        assert_eq!(
            revoked_sessions[0].revoke_reason.as_deref(),
            Some("organization_disabled")
        );

        let rejected_scoped_refresh = server
            .post("/v1/auth/refresh")
            .json(&json!({ "refresh_token": rotated_organization_refresh_token }))
            .await;
        assert_eq!(
            rejected_scoped_refresh.status_code(),
            StatusCode::UNAUTHORIZED
        );

        let platform_refresh = server
            .post("/v1/auth/refresh")
            .json(&json!({ "refresh_token": platform_refresh_token }))
            .await;
        platform_refresh.assert_status_ok();

        let reactivate_organization = server
            .put(&format!(
                "/v1/admin/organizations/{}/status",
                organization.id
            ))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({ "status": "active" }))
            .await;
        reactivate_organization.assert_status_ok();

        let membership_path = format!(
            "/v1/admin/organizations/{}/memberships/{}",
            organization.id, principal.id
        );
        for membership_status in ["pending", "suspended", "removed"] {
            let active_login = server
                .post("/v1/auth/token")
                .json(&json!({
                    "client_id": &user.username,
                    "client_secret": "RefreshSessionUser#123",
                    "organization_id": &organization.id
                }))
                .await;
            active_login.assert_status_ok();
            let active_refresh_token = active_login.json::<serde_json::Value>()["refresh_token"]
                .as_str()
                .unwrap()
                .to_string();

            let update_membership = server
                .put(&membership_path)
                .add_header("Authorization", format!("Bearer {admin_token}"))
                .json(&json!({ "status": membership_status }))
                .await;
            update_membership.assert_status_ok();

            let rejected_login = server
                .post("/v1/auth/token")
                .json(&json!({
                    "client_id": &user.username,
                    "client_secret": "RefreshSessionUser#123",
                    "organization_id": &organization.id
                }))
                .await;
            assert_eq!(rejected_login.status_code(), StatusCode::FORBIDDEN);

            let rejected_refresh = server
                .post("/v1/auth/refresh")
                .json(&json!({ "refresh_token": active_refresh_token }))
                .await;
            assert_eq!(rejected_refresh.status_code(), StatusCode::UNAUTHORIZED);

            let revoked_sessions = db::list_refresh_sessions_in_organization(
                &pool,
                Some(&organization.id),
                true,
                Some(&principal.id),
                None,
                None,
                20,
                0,
            )
            .await
            .expect("Failed to list membership-revoked organization sessions");
            assert!(revoked_sessions.iter().any(|session| {
                session.revoke_reason.as_deref()
                    == Some(&format!("organization_membership_{membership_status}"))
            }));

            let reactivate_membership = server
                .put(&membership_path)
                .add_header("Authorization", format!("Bearer {admin_token}"))
                .json(&json!({ "status": "active" }))
                .await;
            reactivate_membership.assert_status_ok();
        }
    }

    #[tokio::test]
    async fn test_external_customer_with_admin_claims_cannot_access_platform_organizations() {
        let pool = setup_organization_test_pool().await;
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let user = db::create_user(
            &pool,
            &format!("external-platform-guard-{suffix}"),
            &format!("external-platform-guard-{suffix}@example.test"),
            Some("ExternalPlatformGuard#123"),
        )
        .await
        .unwrap();
        assert_eq!(user.user_class, keylo::models::USER_CLASS_EXTERNAL_CUSTOMER);
        let principal = db::get_principal_by_ref(&pool, "user", &user.id)
            .await
            .unwrap()
            .unwrap();
        let now = chrono::Utc::now().timestamp();
        let token = Keys::from_config(&test_config())
            .unwrap()
            .sign_token(&Claims {
                sub: format!("user:{}", user.username),
                uid: Some(user.id),
                principal_id: Some(principal.id),
                principal_type: Some("user".to_string()),
                organization_id: None,
                tenant_id: None,
                customer_support_grant_id: None,
                password_change_required: false,
                iss: test_config().jwt_issuer,
                aud: "admin-backend".to_string(),
                scope: vec!["read".to_string(), "write".to_string(), "admin".to_string()],
                role: vec!["admin".to_string()],
                iat: now,
                exp: now + 60,
                jti: uuid::Uuid::new_v4().to_string(),
                token_type: "access".to_string(),
            })
            .unwrap();

        let server = setup_database_test_server().await;
        let response = server
            .get("/v1/admin/organizations")
            .add_header("Authorization", format!("Bearer {token}"))
            .await;
        assert_eq!(response.status_code(), StatusCode::FORBIDDEN);

        let generic_admin_response = server
            .get("/api/rbac/roles")
            .add_header("Authorization", format!("Bearer {token}"))
            .await;
        assert_eq!(generic_admin_response.status_code(), StatusCode::FORBIDDEN);

        let service_id = format!("introspection-guard-{suffix}");
        let service_scopes = vec!["read".to_string()];
        let service_audiences = vec!["admin-backend".to_string()];
        db::create_service_client(
            &pool,
            db::CreateServiceClientParams {
                service_id: &service_id,
                service_secret: "IntrospectionGuard#123",
                name: "Introspection guard service",
                description: None,
                organization_id: None,
                allowed_scopes: &service_scopes,
                allowed_audiences: &service_audiences,
                integration_type: "third_party",
                introspection_allowed: true,
                token_ttl_seconds: None,
                owner: None,
                contact: None,
            },
        )
        .await
        .unwrap();
        let service_login = server
            .post("/v1/service/token")
            .json(&json!({
                "service_id": service_id,
                "service_secret": "IntrospectionGuard#123",
                "audience": "admin-backend",
                "scope": "read"
            }))
            .await;
        service_login.assert_status_ok();
        let service_login_body: serde_json::Value = service_login.json();
        let service_token = service_login_body["access_token"].as_str().unwrap();
        let introspection = server
            .post("/v1/auth/introspect")
            .add_header("Authorization", format!("Bearer {service_token}"))
            .json(&json!({ "token": token }))
            .await;
        introspection.assert_status_ok();
        let introspection_body: serde_json::Value = introspection.json();
        assert_eq!(introspection_body["active"], false);
    }

    #[tokio::test]
    async fn test_setup_wizard_status_and_initialize() {
        let mut config = test_config();
        config.enable_setup_wizard = true;
        config.admin_client_id = Some("setup-admin".to_string());
        config.admin_client_secret = Some("SetupAdmin#123".to_string());

        let server = setup_database_test_server_with_config(config).await;

        let status_resp = server.get("/setup/status").await;
        status_resp.assert_status_ok();
        let status_body: serde_json::Value = status_resp.json();
        assert_eq!(status_body["enabled"], true);
        assert_eq!(status_body["environment"], "test");
        assert_eq!(status_body["mode"], "standalone-admin");
        assert_eq!(status_body["mode_manifest"]["mode"], "standalone-admin");
        assert_eq!(
            status_body["mode_manifest"]["modules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|module| module["key"] == "authentication")
                .unwrap()["enabled"],
            true
        );
        assert_eq!(
            status_body["mode_manifest"]["dependencies"]
                .as_array()
                .unwrap()
                .iter()
                .find(|dependency| dependency["key"] == "scheduler-catalog")
                .unwrap()["available"],
            false
        );
        assert_eq!(status_body["admin_client_id_configured"], true);
        let database_connected = status_body["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| {
                check["key"] == "database_connection"
                    && check["ok"] == serde_json::Value::Bool(true)
            });
        assert!(
            database_connected,
            "setup status must report the configured database as connected"
        );
        let migrations_check = status_body["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["key"] == "migrations")
            .expect("setup status should expose migration state");
        assert_eq!(migrations_check["ok"], true);
        assert!(status_body["endpoints"]["jwks_uri"]
            .as_str()
            .unwrap()
            .contains("/.well-known/jwks.json"));

        let database_url = required_test_database_url();
        let database_url = build_database_url(
            database_url,
            database_password_from_env_result().unwrap_or(None),
        );
        let db = keylo::db::init_db_pool(&database_url).await.unwrap();
        keylo::db::mark_setup_completed(&db).await.unwrap();

        let init_resp = server
            .post("/setup/initialize")
            .json(&json!({
                "admin_client_id": "setup-admin-test",
                "admin_client_secret": "SetupAdmin#456"
            }))
            .await;
        assert_eq!(init_resp.status_code(), StatusCode::FORBIDDEN);

        let status_after_init_resp = server.get("/setup/status").await;
        status_after_init_resp.assert_status_ok();
        let status_after_init_body: serde_json::Value = status_after_init_resp.json();
        assert_eq!(status_after_init_body["completed"], true);
    }

    #[tokio::test]
    async fn test_completed_setup_exposes_status_and_rejects_reinitialize() {
        let mut config = test_config();
        config.enable_setup_wizard = true;

        let server = setup_database_test_server_with_config(config).await;

        let complete_resp = server
            .post("/setup/initialize")
            .json(&json!({
                "admin_client_id": "setup-admin-test",
                "admin_client_secret": "SetupAdmin#456"
            }))
            .await;
        assert!(
            complete_resp.status_code() == StatusCode::OK
                || complete_resp.status_code() == StatusCode::FORBIDDEN,
            "setup initialization should succeed or report an already-completed setup, got {}",
            complete_resp.status_code()
        );

        let unknown = server.get("/unregistered-route-test").await;
        for path in [
            "/setup",
            "/setup/status-page",
            "/setup/assets/app.js",
            "/setup/admin",
            "/setup/admin/",
            "/setup/account",
            "/setup/account/",
            "/account/password-reset",
            "/account/email-verification",
        ] {
            let response = server.get(path).await;
            assert_eq!(response.status_code(), unknown.status_code());
            assert!(response.headers().get("location").is_none());
            assert!(!response.text().to_ascii_lowercase().contains("<html"));
        }

        let status_resp = server.get("/setup/status").await;
        status_resp.assert_status_ok();
        let status_body: serde_json::Value = status_resp.json();
        assert_eq!(status_body["completed"], true);

        let init_resp = server
            .post("/setup/initialize")
            .json(&json!({
                "admin_client_id": "setup-admin-test",
                "admin_client_secret": "SetupAdmin#456"
            }))
            .await;
        assert_eq!(init_resp.status_code(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_untrusted_management_client_cannot_use_user_or_admin_token_flow() {
        let server = setup_database_test_server().await;
        let admin_login_resp = self::admin_login(&server).await;

        admin_login_resp.assert_status_ok();
        let client_id = format!(
            "untrusted-client-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis()
        );

        let database_url = required_test_database_url();
        let database_url = build_database_url(
            database_url,
            database_password_from_env_result().unwrap_or(None),
        );
        let db = keylo::db::init_db_pool(&database_url).await.unwrap();
        keylo::db::create_client(
            &db,
            &client_id,
            "client-secret",
            "Untrusted Client",
            Some("should not authenticate as user or admin"),
        )
        .await
        .unwrap();

        let user_flow_resp = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": client_id,
                "client_secret": "client-secret"
            }))
            .await;
        assert_eq!(user_flow_resp.status_code(), StatusCode::UNAUTHORIZED);
        let user_flow_body: serde_json::Value = user_flow_resp.json();
        assert_eq!(user_flow_body["error"], "wrong_credentials");

        let admin_flow_resp = server
            .post("/v1/admin/token")
            .json(&json!({
                "client_id": client_id,
                "client_secret": "client-secret"
            }))
            .await;
        assert_eq!(admin_flow_resp.status_code(), StatusCode::FORBIDDEN);
        let admin_flow_body: serde_json::Value = admin_flow_resp.json();
        assert_eq!(admin_flow_body["error"], "insufficient_role");
    }

    #[tokio::test]
    async fn test_service_token_requires_registered_service_client() {
        let server = setup_database_test_server().await;

        let response = server
            .post("/v1/service/token")
            .json(&json!({
                "service_id": "missing-agileboot-client",
                "service_secret": "missing-secret",
                "audience": "admin-backend",
                "scope": "read"
            }))
            .await;

        assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
        let body: serde_json::Value = response.json();
        assert_eq!(body["error"], "service_client_not_authorized");
    }

    #[tokio::test]
    async fn test_service_token_failed_credentials_lock_and_success_clears_failures() {
        let pool = setup_organization_test_pool().await;
        let mut config = test_config();
        config.max_failed_login_attempts = 2;
        config.login_lockout_seconds = 60;
        config.auth_rate_limit_max_requests = 100;
        config.auth_global_rate_limit_max_requests = 1_000;
        let server = setup_database_test_server_with_config(config).await;
        let service_id = format!("service-lockout-{}", uuid::Uuid::new_v4().simple());
        let allowed_scopes = vec!["read".to_string()];
        let allowed_audiences = vec!["admin-backend".to_string()];

        db::create_service_client(
            &pool,
            db::CreateServiceClientParams {
                service_id: &service_id,
                service_secret: "ServiceLock#123",
                name: "Service lockout test",
                description: None,
                organization_id: None,
                allowed_scopes: &allowed_scopes,
                allowed_audiences: &allowed_audiences,
                integration_type: "internal",
                introspection_allowed: true,
                token_ttl_seconds: None,
                owner: None,
                contact: None,
            },
        )
        .await
        .expect("service client should be created");

        assert_eq!(
            request_service_token_status(&server, &service_id, "wrong-secret").await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            request_service_token_status(&server, &service_id, "ServiceLock#123").await,
            StatusCode::OK,
            "a valid credential should clear a previous failure"
        );
        assert_eq!(
            request_service_token_status(&server, &service_id, "wrong-secret").await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            request_service_token_status(&server, &service_id, "ServiceLock#123").await,
            StatusCode::OK,
            "a second valid credential should remain possible after one failure"
        );
        assert_eq!(
            request_service_token_status(&server, &service_id, "wrong-secret").await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            request_service_token_status(&server, &service_id, "wrong-secret").await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            request_service_token_status(&server, &service_id, "ServiceLock#123").await,
            StatusCode::TOO_MANY_REQUESTS,
            "the next request should observe the lockout"
        );
    }

    #[tokio::test]
    async fn test_service_token_rate_limits_by_service_and_ip_without_secret_audit_leak() {
        let pool = setup_organization_test_pool().await;
        let mut config = test_config();
        config.max_failed_login_attempts = 100;
        config.auth_rate_limit_max_requests = 2;
        config.auth_global_rate_limit_max_requests = 3;
        config.auth_rate_limit_window_seconds = 60;
        let server = setup_database_test_server_with_config(config).await;
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let service_a = format!("service-rate-a-{suffix}");
        let service_b = format!("service-rate-b-{suffix}");
        let allowed_scopes = vec!["read".to_string()];
        let allowed_audiences = vec!["admin-backend".to_string()];

        for service_id in [&service_a, &service_b] {
            db::create_service_client(
                &pool,
                db::CreateServiceClientParams {
                    service_id,
                    service_secret: "ServiceRate#123",
                    name: "Service rate-limit test",
                    description: None,
                    organization_id: None,
                    allowed_scopes: &allowed_scopes,
                    allowed_audiences: &allowed_audiences,
                    integration_type: "internal",
                    introspection_allowed: true,
                    token_ttl_seconds: None,
                    owner: None,
                    contact: None,
                },
            )
            .await
            .expect("service client should be created");
        }

        assert_eq!(
            request_service_token_status(&server, &service_a, "wrong-secret").await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            request_service_token_status(&server, &service_a, "wrong-secret").await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            request_service_token_status(&server, &service_a, "wrong-secret").await,
            StatusCode::TOO_MANY_REQUESTS,
            "the service-specific bucket should reject its third request"
        );
        assert_eq!(
            request_service_token_status(&server, &service_b, "wrong-secret").await,
            StatusCode::TOO_MANY_REQUESTS,
            "the shared IP bucket should reject a later service request"
        );

        let metrics = server.get("/metrics").await;
        metrics.assert_status_ok();
        let metrics = metrics.text();
        assert!(metrics.contains("keylo_rate_limit_rejections_total 2"));
        assert!(metrics.contains("keylo_authentication_failures_total 4"));

        let scoped_audits: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs
             WHERE event_type = 'service.token.rate_limited' AND actor = $1",
        )
        .bind(&service_a)
        .fetch_one(&pool)
        .await
        .expect("scoped rate-limit audit query should succeed");
        assert_eq!(scoped_audits, 1);

        let global_audits: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs
             WHERE event_type = 'service.token.rate_limited.global' AND actor = $1",
        )
        .bind(&service_b)
        .fetch_one(&pool)
        .await
        .expect("global rate-limit audit query should succeed");
        assert_eq!(global_audits, 1);

        let audit_detail: String = sqlx::query_scalar(
            "SELECT COALESCE(detail, '') FROM audit_logs
             WHERE event_type = 'service.token.rate_limited' AND actor = $1
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(&service_a)
        .fetch_one(&pool)
        .await
        .expect("rate-limit audit detail query should succeed");
        assert!(audit_detail.contains("client_ip_hash="));
        assert!(!audit_detail.contains("wrong-secret"));
    }

    #[tokio::test]
    async fn test_super_admin_bootstrap_can_access_admin_routes() {
        let config = Config {
            enable_super_admin_bootstrap: true,
            super_admin_username: Some("root_bootstrap".to_string()),
            super_admin_email: Some("root_bootstrap@example.com".to_string()),
            super_admin_password: Some("RootBootstrap#123".to_string()),
            ..test_config()
        };

        let server = setup_database_test_server_with_config(config).await;

        let login_resp = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": "root_bootstrap",
                "client_secret": "RootBootstrap#123"
            }))
            .await;

        login_resp.assert_status_ok();
        let login_body: serde_json::Value = login_resp.json();
        assert!(login_body["refresh_token"].as_str().is_some());
        let access_token = login_body["access_token"].as_str().unwrap();

        let admin_users_resp = server
            .get("/v1/admin/users")
            .add_header("Authorization", format!("Bearer {}", access_token))
            .await;
        assert_eq!(admin_users_resp.status_code(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_user_refresh_token_rotates_and_replay_is_rejected() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let username = format!("root_refresh_{}", ts);
        let password = "RootRefresh#123";
        let config = Config {
            enable_super_admin_bootstrap: true,
            super_admin_username: Some(username.clone()),
            super_admin_email: Some(format!("{}@example.com", username)),
            super_admin_password: Some(password.to_string()),
            ..test_config()
        };

        let server = setup_database_test_server_with_config(config).await;

        let login_resp = server
            .post("/v1/auth/token")
            .add_header("User-Agent", "KeyloIntegrationTest/1.0")
            .json(&json!({
                "client_id": username,
                "client_secret": password
            }))
            .await;
        login_resp.assert_status_ok();
        let login_body: serde_json::Value = login_resp.json();
        let refresh_token = login_body["refresh_token"].as_str().unwrap();

        let refresh_resp = server
            .post("/v1/auth/refresh")
            .json(&json!({ "refresh_token": refresh_token }))
            .await;
        refresh_resp.assert_status_ok();
        let refresh_body: serde_json::Value = refresh_resp.json();
        assert!(refresh_body["access_token"].as_str().is_some());
        let rotated_refresh_token = refresh_body["refresh_token"].as_str().unwrap();
        assert_ne!(rotated_refresh_token, refresh_token);

        let replay_resp = server
            .post("/v1/auth/refresh")
            .json(&json!({ "refresh_token": refresh_token }))
            .await;
        assert_eq!(replay_resp.status_code(), StatusCode::UNAUTHORIZED);

        let metrics_resp = server.get("/metrics").await;
        metrics_resp.assert_status_ok();
        let metrics = metrics_resp.text();
        assert!(metrics.contains("keylo_refresh_replays_total 1"));

        let revoked_session_resp = server
            .post("/v1/auth/refresh")
            .json(&json!({ "refresh_token": rotated_refresh_token }))
            .await;
        assert_eq!(revoked_session_resp.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_refresh_token_logout_revokes_session_without_access_token() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let username = format!("root_refresh_logout_{}", ts);
        let password = "RootRefreshLogout#123";
        let config = Config {
            enable_super_admin_bootstrap: true,
            super_admin_username: Some(username.clone()),
            super_admin_email: Some(format!("{}@example.com", username)),
            super_admin_password: Some(password.to_string()),
            ..test_config()
        };

        let server = setup_database_test_server_with_config(config).await;

        let login_resp = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": username,
                "client_secret": password
            }))
            .await;
        login_resp.assert_status_ok();
        let login_body: serde_json::Value = login_resp.json();
        let refresh_token = login_body["refresh_token"].as_str().unwrap();

        let logout_resp = server
            .post("/v1/auth/logout-refresh-token")
            .json(&json!({ "refresh_token": refresh_token }))
            .await;
        logout_resp.assert_status_ok();

        let refresh_resp = server
            .post("/v1/auth/refresh")
            .json(&json!({ "refresh_token": refresh_token }))
            .await;
        assert_eq!(refresh_resp.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_single_user_session_requires_explicit_takeover() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let username = format!("root_single_{}", ts);
        let password = "RootSingle#123";
        let config = Config {
            enable_super_admin_bootstrap: true,
            super_admin_username: Some(username.clone()),
            super_admin_email: Some(format!("{}@example.com", username)),
            super_admin_password: Some(password.to_string()),
            session_policy: "single_user_session".to_string(),
            ..test_config()
        };

        let server = setup_database_test_server_with_config(config).await;

        let first_login_resp = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": username,
                "client_secret": password
            }))
            .await;
        first_login_resp.assert_status_ok();
        let first_login_body: serde_json::Value = first_login_resp.json();
        let first_refresh_token = first_login_body["refresh_token"].as_str().unwrap();

        let rejected_login_resp = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": username,
                "client_secret": password
            }))
            .await;
        assert_eq!(rejected_login_resp.status_code(), StatusCode::CONFLICT);

        let takeover_resp = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": username,
                "client_secret": password,
                "force": true
            }))
            .await;
        takeover_resp.assert_status_ok();
        let takeover_body: serde_json::Value = takeover_resp.json();
        assert!(takeover_body["refresh_token"].as_str().is_some());

        let old_refresh_resp = server
            .post("/v1/auth/refresh")
            .json(&json!({ "refresh_token": first_refresh_token }))
            .await;
        assert_eq!(old_refresh_resp.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_admin_can_list_and_revoke_principal_refresh_session() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let username = format!("root_session_admin_{}", ts);
        let password = "RootSessionAdmin#123";
        let config = Config {
            enable_super_admin_bootstrap: true,
            super_admin_username: Some(username.clone()),
            super_admin_email: Some(format!("{}@example.com", username)),
            super_admin_password: Some(password.to_string()),
            ..test_config()
        };

        let server = setup_database_test_server_with_config(config).await;

        let login_resp = server
            .post("/v1/auth/token")
            .add_header("User-Agent", "KeyloIntegrationTest/1.0")
            .json(&json!({
                "client_id": username,
                "client_secret": password
            }))
            .await;
        login_resp.assert_status_ok();
        let login_body: serde_json::Value = login_resp.json();
        let access_token = login_body["access_token"].as_str().unwrap();
        let refresh_token = login_body["refresh_token"].as_str().unwrap();

        let me_resp = server
            .get("/v1/auth/me")
            .add_header("Authorization", format!("Bearer {}", access_token))
            .await;
        me_resp.assert_status_ok();
        let me_body: serde_json::Value = me_resp.json();
        let principal_id = me_body["principal_id"].as_str().unwrap();

        let sessions_resp = server
            .get(&format!(
                "/v1/admin/principals/{}/refresh-sessions",
                principal_id
            ))
            .add_header("Authorization", format!("Bearer {}", access_token))
            .await;
        sessions_resp.assert_status_ok();
        let sessions_body: serde_json::Value = sessions_resp.json();
        let session_id = sessions_body["data"]
            .as_array()
            .unwrap()
            .first()
            .and_then(|session| session["id"].as_str())
            .unwrap();
        assert_eq!(
            sessions_body["data"][0]["user_agent"],
            "KeyloIntegrationTest/1.0"
        );

        let second_login = server
            .post("/v1/auth/token")
            .add_header("User-Agent", "KeyloIntegrationTest/2.0")
            .json(&json!({
                "client_id": username,
                "client_secret": password
            }))
            .await;
        second_login.assert_status_ok();

        let all_sessions_resp = server
            .get(&format!(
                "/v1/admin/principals/{}/refresh-sessions",
                principal_id
            ))
            .add_header("Authorization", format!("Bearer {}", access_token))
            .await;
        all_sessions_resp.assert_status_ok();
        let all_sessions_body: serde_json::Value = all_sessions_resp.json();
        assert!(all_sessions_body["data"].as_array().unwrap().len() >= 2);
        assert_eq!(all_sessions_body["pagination"]["limit"], 50);
        assert_eq!(all_sessions_body["pagination"]["offset"], 0);
        assert_eq!(all_sessions_body["pagination"]["has_more"], false);

        let paged_sessions_resp = server
            .get(&format!(
                "/v1/admin/principals/{}/refresh-sessions?limit=1&offset=1",
                principal_id
            ))
            .add_header("Authorization", format!("Bearer {}", access_token))
            .await;
        paged_sessions_resp.assert_status_ok();
        let paged_sessions_body: serde_json::Value = paged_sessions_resp.json();
        assert_eq!(paged_sessions_body["data"].as_array().unwrap().len(), 1);
        assert_eq!(paged_sessions_body["pagination"]["limit"], 1);
        assert_eq!(paged_sessions_body["pagination"]["offset"], 1);
        assert_eq!(paged_sessions_body["pagination"]["has_more"], false);
        assert!(paged_sessions_body["pagination"]["next_offset"].is_null());
        assert_eq!(
            paged_sessions_body["data"][0]["id"],
            all_sessions_body["data"][1]["id"]
        );

        let global_sessions_resp = server
            .get(&format!(
                "/v1/admin/refresh-sessions?principal_id={}&limit=1&offset=0",
                principal_id
            ))
            .add_header("Authorization", format!("Bearer {}", access_token))
            .await;
        global_sessions_resp.assert_status_ok();
        let global_sessions_body: serde_json::Value = global_sessions_resp.json();
        assert_eq!(global_sessions_body["data"].as_array().unwrap().len(), 1);
        assert_eq!(global_sessions_body["pagination"]["limit"], 1);
        assert_eq!(global_sessions_body["pagination"]["offset"], 0);
        assert_eq!(global_sessions_body["pagination"]["has_more"], true);
        assert_eq!(global_sessions_body["pagination"]["next_offset"], 1);
        let global_sessions_last_page_resp = server
            .get(&format!(
                "/v1/admin/refresh-sessions?principal_id={}&limit=1&offset=1",
                principal_id
            ))
            .add_header("Authorization", format!("Bearer {}", access_token))
            .await;
        global_sessions_last_page_resp.assert_status_ok();
        let global_sessions_last_page_body: serde_json::Value =
            global_sessions_last_page_resp.json();
        assert_eq!(
            global_sessions_last_page_body["data"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(global_sessions_last_page_body["pagination"]["limit"], 1);
        assert_eq!(global_sessions_last_page_body["pagination"]["offset"], 1);
        assert_eq!(
            global_sessions_last_page_body["pagination"]["has_more"],
            false
        );
        assert!(global_sessions_last_page_body["pagination"]["next_offset"].is_null());
        let all_global_sessions_resp = server
            .get(&format!(
                "/v1/admin/refresh-sessions?principal_id={}&limit=50&offset=0",
                principal_id
            ))
            .add_header("Authorization", format!("Bearer {}", access_token))
            .await;
        all_global_sessions_resp.assert_status_ok();
        let all_global_sessions_body: serde_json::Value = all_global_sessions_resp.json();
        assert!(all_global_sessions_body["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|session| session["id"].as_str() == Some(session_id)));

        let revoke_resp = server
            .delete(&format!("/v1/admin/refresh-sessions/{}", session_id))
            .add_header("Authorization", format!("Bearer {}", access_token))
            .await;
        revoke_resp.assert_status_ok();

        let refresh_resp = server
            .post("/v1/auth/refresh")
            .json(&json!({ "refresh_token": refresh_token }))
            .await;
        assert_eq!(refresh_resp.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_third_party_user_migration_import_is_idempotent() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let human_username = format!("migration-human-{}", ts);
        let human_password = "MigrationHuman#123";
        let server = setup_database_test_server_with_config(Config {
            enable_super_admin_bootstrap: true,
            super_admin_username: Some(human_username.clone()),
            super_admin_email: Some(format!("{}@example.com", human_username)),
            super_admin_password: Some(human_password.to_string()),
            mfa_require_for_admins: true,
            ..test_config()
        })
        .await;
        let admin_access_token = human_admin_login(&server, &human_username, human_password).await;
        enable_recent_mfa_for_human_token(&human_username, &admin_access_token).await;

        let username = format!("agileboot-migrated-{}", ts);
        let updated_username = format!("agileboot-migrated-updated-{}", ts);
        let email = format!("{}@example.com", username);
        let updated_email = format!("updated-{}", email);
        let external_user_id = format!("ab-{}", ts);

        let import_resp = server
            .post("/v1/admin/users/migrations/import")
            .add_header("Authorization", format!("Bearer {}", admin_access_token))
            .json(&json!({
                "provider": "agileboot",
                "users": [{
                    "external_user_id": external_user_id.clone(),
                    "username": username.clone(),
                    "email": email.clone(),
                    "password": "MigratedPass#123",
                    "active": true
                }]
            }))
            .await;
        import_resp.assert_status_ok();
        let import_body: serde_json::Value = import_resp.json();
        assert_eq!(import_body["summary"]["failed"], 0);

        let migrated_login_resp = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": username,
                "client_secret": "MigratedPass#123"
            }))
            .await;
        migrated_login_resp.assert_status_ok();

        let second_import_resp = server
            .post("/v1/admin/users/migrations/import")
            .add_header("Authorization", format!("Bearer {}", admin_access_token))
            .json(&json!({
                "provider": "agileboot",
                "users": [{
                    "external_user_id": external_user_id.clone(),
                    "username": updated_username.clone(),
                    "email": updated_email.clone(),
                    "password": "MigratedPass#123",
                    "active": true
                }]
            }))
            .await;
        second_import_resp.assert_status_ok();
        let second_body: serde_json::Value = second_import_resp.json();
        assert_eq!(second_body["summary"]["failed"], 0);

        let updated_login_resp = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": updated_username,
                "client_secret": "MigratedPass#123"
            }))
            .await;
        updated_login_resp.assert_status_ok();
    }

    #[tokio::test]
    async fn test_jit_migration_register_can_issue_access_token() {
        let server = setup_database_test_server().await;

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let username = format!("jit-user-{}", ts);
        let email = format!("{}@example.com", username);

        let response = server
            .post("/v1/auth/migrations/jit-register")
            .json(&json!({
                "provider": "agileboot",
                "external_user_id": format!("jit-ext-{}", ts),
                "username": username,
                "email": email,
                "password": "JitMigrated#123",
                "active": true
            }))
            .await;

        response.assert_status_ok();
        let body: serde_json::Value = response.json();
        assert_eq!(body["success"], true);
        assert!(body["access_token"].as_str().is_some());
    }

    #[tokio::test]
    async fn test_async_migration_job_submit_and_query_status() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let human_username = format!("migration-job-human-{}", ts);
        let human_password = "MigrationJobHuman#123";
        let server = setup_database_test_server_with_config(Config {
            enable_super_admin_bootstrap: true,
            super_admin_username: Some(human_username.clone()),
            super_admin_email: Some(format!("{}@example.com", human_username)),
            super_admin_password: Some(human_password.to_string()),
            mfa_require_for_admins: true,
            ..test_config()
        })
        .await;
        let admin_access_token = human_admin_login(&server, &human_username, human_password).await;
        enable_recent_mfa_for_human_token(&human_username, &admin_access_token).await;

        let create_job_resp = server
            .post("/v1/admin/users/migrations/jobs")
            .add_header("Authorization", format!("Bearer {}", admin_access_token))
            .json(&json!({
                "provider": "agileboot",
                "dry_run": true,
                "users": [{
                    "external_user_id": format!("job-ext-{}", ts),
                    "username": format!("job-user-{}", ts),
                    "email": format!("job-user-{}@example.com", ts),
                    "password": "JobMigrated#123",
                    "active": true
                }]
            }))
            .await;
        create_job_resp.assert_status_ok();
        let create_job_body: serde_json::Value = create_job_resp.json();
        let job_id = create_job_body["job_id"].as_str().unwrap().to_string();

        let mut final_status = String::new();
        for _ in 0..80 {
            let status_resp = server
                .get(&format!("/v1/admin/users/migrations/jobs/{}", job_id))
                .add_header("Authorization", format!("Bearer {}", admin_access_token))
                .await;
            status_resp.assert_status_ok();
            let status_body: serde_json::Value = status_resp.json();
            final_status = status_body["job"]["status"]
                .as_str()
                .unwrap_or_default()
                .to_string();

            if final_status == "completed" || final_status == "failed" {
                break;
            }

            sleep(Duration::from_millis(250)).await;
        }

        assert!(final_status == "completed" || final_status == "failed");
    }

    mod dependency_free {
        use super::*;

        #[tokio::test]
        async fn test_health_check() {
            let server = setup_memory_test_server().await;

            let response = server.get("/").await;

            response.assert_status_ok();
            let body: serde_json::Value = response.json();
            assert_eq!(body["status"], "ok");
            assert_eq!(body["service"], "keylo");
            assert_eq!(body["setup"]["state"], "disabled");
        }

        #[tokio::test]
        async fn test_liveness_endpoint() {
            let server = setup_memory_test_server().await;

            let response = server.get("/healthz").await;

            response.assert_status_ok();
            let body: serde_json::Value = response.json();
            assert_eq!(body["status"], "ok");
            assert_eq!(body["service"], "keylo");
        }

        #[tokio::test]
        async fn test_favicon_is_public_no_content() {
            let server = setup_memory_test_server().await;

            let response = server.get("/favicon.ico").await;

            assert_eq!(response.status_code(), StatusCode::NO_CONTENT);
        }

        #[tokio::test]
        async fn test_jwks_endpoint() {
            let server = setup_memory_test_server().await;

            let response = server.get("/.well-known/jwks.json").await;

            response.assert_status_ok();
            let body: serde_json::Value = response.json();
            let keys = body["keys"].as_array().unwrap();
            assert_eq!(keys.len(), 1);
            assert_eq!(keys[0]["kty"], "RSA");
            assert_eq!(keys[0]["alg"], "RS256");
            assert!(keys[0]["kid"].as_str().is_some());
            assert!(keys[0]["n"].as_str().is_some());
            assert!(keys[0]["e"].as_str().is_some());
        }

        #[tokio::test]
        async fn test_keylo_configuration_endpoint() {
            let config = Config {
                server_addr: "127.0.0.1".to_string(),
                server_port: 3456,
                oidc_public_issuer: Some("https://identity.example.com".to_string()),
                jwt_audiences: vec!["admin-backend".to_string(), "inventory-svc".to_string()],
                ..test_config()
            };
            let server = setup_memory_test_server_with_config(config).await;

            let response = server.get("/.well-known/keylo-configuration").await;

            response.assert_status_ok();
            let body: serde_json::Value = response.json();
            assert_eq!(body["issuer"], "keylo");
            assert_eq!(
                body["jwks_uri"],
                "https://identity.example.com/.well-known/jwks.json"
            );
            assert_eq!(
                body["introspection_endpoint"],
                "https://identity.example.com/v1/auth/introspect"
            );
            assert_eq!(
                body["documentation_uri"],
                "https://identity.example.com/docs/integrations/THIRD_PARTY_INTEGRATION.md"
            );
            assert_eq!(
                body["admin_token_endpoint"],
                "https://identity.example.com/v1/admin/token"
            );
            assert_eq!(body["supported_signing_algorithms"], json!(["RS256"]));
            assert_eq!(
                body["supported_token_types"],
                json!([
                    "access",
                    "refresh",
                    "service_access",
                    "customer_support_access"
                ])
            );
            assert_eq!(
                body["supported_audiences"],
                json!(["admin-backend", "inventory-svc"])
            );
            assert!(body["supported_claims"]
                .as_array()
                .unwrap()
                .iter()
                .any(|claim| claim == "token_type"));
        }

        #[tokio::test]
        async fn test_access_protected_without_token() {
            let server = setup_memory_test_server().await;

            let response = server.get("/protected").await;

            // 兼容缺少 header 时的框架级 400 或统一鉴权返回的 401
            let status = response.status_code();
            assert!(status == StatusCode::BAD_REQUEST || status == StatusCode::UNAUTHORIZED);
        }

        #[tokio::test]
        async fn test_missing_credentials() {
            let server = setup_memory_test_server().await;

            let empty_payload = json!({
                "client_id": "",
                "client_secret": ""
            });

            let response = server.post("/v1/auth/token").json(&empty_payload).await;

            response.assert_status(StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn test_invalid_json_payload() {
            let server = setup_memory_test_server().await;

            let response = server
                .post("/v1/auth/token")
                .bytes(Bytes::from("invalid json"))
                .add_header("content-type", "application/json")
                .await;

            // 无效的JSON应该返回400 Bad Request
            response.assert_status(StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn test_admin_endpoints_require_auth() {
            let server = setup_memory_test_server().await;

            // 测试黑名单管理端点
            let blacklist_response = server
                .post("/v1/admin/blacklist")
                .json(&json!({"token": "test"}))
                .await;

            // 应该返回400（缺少Authorization header）或401（无权限）
            assert!(
                blacklist_response.status_code() == StatusCode::BAD_REQUEST
                    || blacklist_response.status_code() == StatusCode::NOT_FOUND
                    || blacklist_response.status_code() == StatusCode::UNAUTHORIZED
            );

            // 测试获取黑名单端点
            let list_response = server.get("/v1/admin/blacklisted-tokens").await;

            assert!(
                list_response.status_code() == StatusCode::BAD_REQUEST
                    || list_response.status_code() == StatusCode::NOT_FOUND
                    || list_response.status_code() == StatusCode::UNAUTHORIZED
            );

            // 测试获取审计日志端点
            let audit_response = server.get("/v1/admin/audit-logs").await;
            assert!(
                audit_response.status_code() == StatusCode::BAD_REQUEST
                    || audit_response.status_code() == StatusCode::NOT_FOUND
                    || audit_response.status_code() == StatusCode::UNAUTHORIZED
            );
        }

        #[tokio::test]
        async fn test_setup_wizard_routes_are_disabled_by_default() {
            let server = setup_memory_test_server().await;

            let status_resp = server.get("/setup/status").await;
            assert_eq!(status_resp.status_code(), StatusCode::NOT_FOUND);

            let asset_resp = server.get("/setup/assets/app.js").await;
            assert_eq!(asset_resp.status_code(), StatusCode::NOT_FOUND);
        }

        #[tokio::test]
        async fn test_recovery_pages_are_not_served() {
            let server = setup_memory_test_server().await;
            for path in ["/account/password-reset", "/account/email-verification"] {
                assert_eq!(server.get(path).await.status_code(), StatusCode::NOT_FOUND);
            }
            let response = server.get("/v1/auth/me").await;
            assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
        }

        #[tokio::test]
        async fn test_platform_mode_manifest_endpoint_reports_mode_boundaries() {
            for (mode, expected_mode, organization_enabled, resource_enabled) in [
                (
                    keylo::config::KeyloMode::StandaloneAdmin,
                    "standalone-admin",
                    true,
                    true,
                ),
                (
                    keylo::config::KeyloMode::StandaloneIam,
                    "standalone-iam",
                    false,
                    false,
                ),
                (
                    keylo::config::KeyloMode::SaasPlatform,
                    "saas-platform",
                    true,
                    true,
                ),
            ] {
                let mut config = test_config();
                config.mode = mode;
                let server = setup_memory_test_server_with_config(config).await;
                let response = server.get("/v1/platform/mode").await;
                response.assert_status_ok();
                let body: serde_json::Value = response.json();

                assert_eq!(body["mode"], expected_mode);
                assert_eq!(
                    body["modules"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|module| module["key"] == "organization-management")
                        .unwrap()["enabled"],
                    organization_enabled
                );
                assert_eq!(
                    body["modules"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|module| module["key"] == "resources")
                        .unwrap()["enabled"],
                    resource_enabled
                );
                assert_eq!(
                    body["dependencies"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|dependency| dependency["key"] == "scheduler-catalog")
                        .unwrap()["available"],
                    expected_mode == "saas-platform"
                );
            }
        }

        #[tokio::test]
        async fn test_standalone_iam_blocks_import_handlers_without_creating_jobs() {
            let mut config = test_config();
            config.mode = keylo::config::KeyloMode::StandaloneIam;
            let state = keylo::state::AppState::new(config, None)
                .expect("Standalone IAM mode state should initialize");
            let claims = Claims {
                sub: "client:mode-boundary".to_string(),
                uid: None,
                principal_id: None,
                principal_type: Some("client".to_string()),
                organization_id: None,
                tenant_id: None,
                customer_support_grant_id: None,
                iss: "keylo".to_string(),
                aud: "admin-backend".to_string(),
                scope: vec!["admin".to_string()],
                role: vec!["admin".to_string()],
                token_type: "access".to_string(),
                password_change_required: false,
                exp: 2_000_000_000,
                iat: 1_900_000_000,
                jti: "mode-boundary-jti".to_string(),
            };
            let request = keylo::models::ThirdPartyUserImportRequest {
                provider: "agileboot".to_string(),
                users: Vec::new(),
                dry_run: Some(true),
            };

            let import_error = keylo::handlers::user::import_third_party_users(
                AxumState(state.clone()),
                claims.clone(),
                AxumJson(request),
            )
            .await
            .expect_err("Standalone IAM import must be disabled before database access");
            assert_eq!(import_error.0, StatusCode::NOT_FOUND);

            let job_error = keylo::handlers::user::start_third_party_import_job(
                AxumState(state.clone()),
                claims,
                AxumJson(keylo::models::ThirdPartyUserImportRequest {
                    provider: "agileboot".to_string(),
                    users: Vec::new(),
                    dry_run: Some(true),
                }),
            )
            .await
            .expect_err("Standalone IAM import jobs must be disabled before task creation");
            assert_eq!(job_error.0, StatusCode::NOT_FOUND);
            assert!(state.migration_jobs.read().await.is_empty());
        }

        #[tokio::test]
        async fn test_admin_and_account_shells_are_not_served() {
            let server = setup_memory_test_server().await;
            for path in [
                "/setup/admin",
                "/setup/admin/",
                "/setup/account",
                "/setup/account/",
            ] {
                assert_eq!(server.get(path).await.status_code(), StatusCode::NOT_FOUND);
            }
            server.get("/v1/platform/mode").await.assert_status_ok();
        }

        #[tokio::test]
        async fn test_index_returns_json_when_setup_is_incomplete() {
            let mut config = test_config();
            config.enable_setup_wizard = true;
            config.database_url.clear();
            let server = setup_memory_test_server_with_config(config).await;
            let response = server.get("/").await;
            response.assert_status_ok();
            let body: serde_json::Value = response.json();
            assert_eq!(body["service"], "keylo");
            assert_eq!(body["setup"]["state"], "pending");
            assert!(response.headers().get("location").is_none());
            for path in ["/setup", "/setup/status-page", "/setup/assets/app.js"] {
                assert_eq!(server.get(path).await.status_code(), StatusCode::NOT_FOUND);
            }
            let status = server.get("/setup/status").await;
            status.assert_status_ok();
            let status_body: serde_json::Value = status.json();
            assert_eq!(status_body["enabled"], true);
            assert_eq!(status_body["completed"], false);
        }

        #[tokio::test]
        #[ignore = "requires an isolated PostgreSQL 17 database; run in the K5 Rust acceptance step"]
        async fn test_k5_policy_management_http_boundary() {
            let server = setup_database_test_server().await;
            let admin_token = admin_login(&server).await.json::<serde_json::Value>()
                ["access_token"]
                .as_str()
                .expect("admin token must exist")
                .to_owned();
            let policy_id = format!("k5.http.{}", uuid::Uuid::new_v4());
            let policy = json!({
                "id": policy_id,
                "deny": [],
                "allow": [{
                    "Eq": {
                        "attribute": "subject.active",
                        "value": {"kind": "Bool", "value": true}
                    }
                }]
            });
            let invalid = server
                .post("/v1/admin/abac/policies/validate")
                .add_header("Authorization", format!("Bearer {admin_token}"))
                .json(&json!({"id": "", "deny": [], "allow": []}))
                .await;
            assert_eq!(invalid.status_code(), StatusCode::BAD_REQUEST);

            let draft = server
                .post(&format!("/v1/admin/abac/policies/{policy_id}/drafts"))
                .add_header("Authorization", format!("Bearer {admin_token}"))
                .json(&policy)
                .await;
            assert_eq!(draft.status_code(), StatusCode::OK);
            let version = draft.json::<serde_json::Value>()["version"]
                .as_u64()
                .expect("draft version must exist");

            let simulated = server
                .post(&format!(
                    "/v1/admin/abac/policies/{policy_id}/versions/{version}/simulate"
                ))
                .add_header("Authorization", format!("Bearer {admin_token}"))
                .json(&json!({"attributes": {"subject.active": {"kind": "Bool", "value": true}}}))
                .await;
            assert_eq!(simulated.status_code(), StatusCode::OK);
            assert_eq!(simulated.json::<serde_json::Value>()["decision"], "Allow");

            let published = server
                .post(&format!(
                    "/v1/admin/abac/policies/{policy_id}/versions/{version}/publish"
                ))
                .add_header("Authorization", format!("Bearer {admin_token}"))
                .await;
            assert_eq!(published.status_code(), StatusCode::OK);

            let evaluated = server
                .post(&format!("/v1/admin/abac/policies/{policy_id}/evaluate"))
                .add_header("Authorization", format!("Bearer {admin_token}"))
                .json(&json!({"attributes": {"subject.active": {"kind": "Bool", "value": true}}}))
                .await;
            assert_eq!(evaluated.status_code(), StatusCode::OK);

            let unknown = server
                .post(&format!(
                    "/v1/admin/abac/policies/{policy_id}/versions/999/rollback"
                ))
                .add_header("Authorization", format!("Bearer {admin_token}"))
                .await;
            assert_eq!(unknown.status_code(), StatusCode::NOT_FOUND);

            let pool = db::init_db_pool(&required_test_database_url())
                .await
                .expect("policy audit query pool must connect");
            let audit_rows = sqlx::query_as::<_, (String, Option<String>)>(
                "SELECT event_type, detail
                 FROM audit_logs
                 WHERE event_type LIKE 'abac.policy.%'
                   AND detail LIKE $1
                 ORDER BY created_at",
            )
            .bind(format!("%policy_id={policy_id}%"))
            .fetch_all(&pool)
            .await
            .expect("policy audit rows must be queryable");
            let event_types = audit_rows
                .iter()
                .map(|(event_type, _)| event_type.as_str())
                .collect::<Vec<_>>();
            assert!(event_types.contains(&"abac.policy.draft_created"));
            assert!(event_types.contains(&"abac.policy.simulated"));
            assert!(event_types.contains(&"abac.policy.published"));
            assert!(event_types.contains(&"abac.policy.evaluated"));
            for (_, detail) in audit_rows {
                let detail = detail.expect("policy audit detail must be present");
                assert!(!detail.contains("subject.active"));
                assert!(!detail.contains("allow"));
                assert!(!detail.contains("deny"));
            }
        }

        #[tokio::test]
        #[ignore = "requires an isolated PostgreSQL 17 database; run in the K5 Rust acceptance step"]
        async fn test_k5_policy_permission_denial_audit_for_human_admin() {
            let database_url = required_test_database_url();
            let pool = db::init_db_pool(&database_url)
                .await
                .expect("policy denial fixture pool must connect");
            db::run_migrations(&pool)
                .await
                .expect("policy denial fixture migrations must apply");
            let suffix = uuid::Uuid::new_v4().simple().to_string();
            let username = format!("k5-policy-admin-{suffix}");
            let password = "K5PolicyAdmin#123";
            let user = db::create_user_with_email_verified_as_class(
                &pool,
                &username,
                &format!("{username}@example.test"),
                Some(password),
                true,
                keylo::models::USER_CLASS_INTERNAL_EMPLOYEE,
            )
            .await
            .expect("human policy administrator must be created");
            let admin_role_id = match sqlx::query_scalar::<_, String>(
                "SELECT id FROM roles WHERE name = 'admin' AND scope = 'platform' LIMIT 1",
            )
            .fetch_optional(&pool)
            .await
            .expect("admin role lookup must succeed")
            {
                Some(role_id) => role_id,
                None => {
                    db::create_role(&pool, "admin", Some("K5 HTTP test administrator"))
                        .await
                        .expect("admin role fixture must be created")
                        .id
                }
            };
            let admin_full_permission_id = match sqlx::query_scalar::<_, String>(
                "SELECT id FROM permissions WHERE name = 'admin.full' LIMIT 1",
            )
            .fetch_optional(&pool)
            .await
            .expect("admin.full permission lookup must succeed")
            {
                Some(permission_id) => permission_id,
                None => {
                    db::create_permission(&pool, "admin.full", Some("K5 HTTP test full admin"))
                        .await
                        .expect("admin.full permission fixture must be created")
                        .id
                }
            };
            db::assign_role_to_user(&pool, &user.id, &admin_role_id)
                .await
                .expect("human policy administrator must receive admin role");
            sqlx::query("DELETE FROM role_permissions WHERE role_id = $1 AND permission_id = $2")
                .bind(&admin_role_id)
                .bind(&admin_full_permission_id)
                .execute(&pool)
                .await
                .expect("admin.full must be removed from the isolated fixture role");

            let server = setup_database_test_server().await;
            let login = server
                .post("/v1/auth/token")
                .json(&json!({"client_id": username, "client_secret": password}))
                .await;
            login.assert_status_ok();
            let access_token = login.json::<serde_json::Value>()["access_token"]
                .as_str()
                .expect("human policy administrator token must exist")
                .to_owned();
            let response = server
                .post("/v1/admin/abac/policies/validate")
                .add_header("Authorization", format!("Bearer {access_token}"))
                .json(&json!({"id": "k5.denied", "deny": [], "allow": []}))
                .await;
            assert_eq!(response.status_code(), StatusCode::FORBIDDEN);

            let audit_rows = sqlx::query_as::<_, (String, Option<String>)>(
                "SELECT event_type, detail
                 FROM audit_logs
                 WHERE event_type = 'abac.policy.permission_denied'
                   AND detail LIKE $1
                 ORDER BY created_at DESC
                 LIMIT 1",
            )
            .bind("%permission=abac.policy.validate%")
            .fetch_optional(&pool)
            .await
            .expect("permission denial audit query must succeed")
            .expect("permission denial audit row must exist");
            assert_eq!(audit_rows.0, "abac.policy.permission_denied");
            let detail = audit_rows.1.expect("permission denial detail must exist");
            assert!(detail.contains("permission=abac.policy.validate"));
            assert!(detail.contains("/v1/admin/abac/policies/validate"));
            assert!(!detail.contains("k5.denied"));
            assert!(!detail.contains("allow"));
            assert!(!detail.contains("deny"));

            sqlx::query(
                "INSERT INTO role_permissions (role_id, permission_id)
                 VALUES ($1, $2) ON CONFLICT DO NOTHING",
            )
            .bind(&admin_role_id)
            .bind(&admin_full_permission_id)
            .execute(&pool)
            .await
            .expect("isolated admin.full role permission must be restored");
            sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(&user.id)
                .execute(&pool)
                .await
                .expect("human policy administrator fixture must be removed");
        }
    }
}
