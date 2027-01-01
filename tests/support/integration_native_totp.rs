// 原生管理员 TOTP 登录和敏感操作的集成测试辅助函数。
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

fn totp_seeds() -> &'static std::sync::Mutex<std::collections::HashMap<String, (String, u64)>> {
    static SEEDS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, (String, u64)>>,
    > = std::sync::OnceLock::new();
    SEEDS.get_or_init(Default::default)
}

async fn with_mfa(server: &TestServer, username: &str, password: &str, token: &str) -> String {
    let enrolled = totp_seeds().lock().unwrap().contains_key(username);
    if !enrolled {
        let (new_token, seed) =
            super::native_totp::enroll_and_login(server, token, username, password).await;
        totp_seeds().lock().unwrap().insert(
            username.to_owned(),
            (seed, chrono::Utc::now().timestamp() as u64 / 30),
        );
        return new_token;
    }
    let pool = db::init_db_pool(&required_test_database_url())
        .await
        .expect("test pool");
    let user = db::get_user_by_username(&pool, username)
        .await
        .unwrap()
        .unwrap();
    sqlx::query(
        "INSERT INTO mfa_recent_verifications (user_id, token_jti, expires_at)
            VALUES ($1, $2, NOW() + INTERVAL '10 minutes') ON CONFLICT (user_id, token_jti)
            DO UPDATE SET verified_at = NOW(), expires_at = EXCLUDED.expires_at",
    )
    .bind(user.id)
    .bind(token_jti(token))
    .execute(&pool)
    .await
    .unwrap();
    token.to_owned()
}

async fn human_admin_login(server: &TestServer, username: &str, password: &str) -> String {
    let cached = totp_seeds().lock().unwrap().get(username).cloned();
    if let Some((seed, last)) = cached {
        let step = loop {
            let current = chrono::Utc::now().timestamp() as u64 / 30;
            let step = current.max(last + 1);
            if step <= current + 1 {
                break step;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        };
        let offset = (step * 30) as i64 - chrono::Utc::now().timestamp();
        let token = super::native_totp::login(server, username, password, &seed, offset).await;
        totp_seeds()
            .lock()
            .unwrap()
            .insert(username.to_owned(), (seed, step));
        let pool = db::init_db_pool(&required_test_database_url())
            .await
            .unwrap();
        let user = db::get_user_by_username(&pool, username)
            .await
            .unwrap()
            .unwrap();
        sqlx::query("DELETE FROM mfa_recent_verifications WHERE user_id = $1 AND token_jti = $2")
            .bind(user.id)
            .bind(token_jti(&token))
            .execute(&pool)
            .await
            .unwrap();
        return token;
    }
    let response = server
        .post("/v1/auth/token")
        .json(&json!({"client_id":username,"client_secret":password}))
        .await;
    response.assert_status_ok();
    response.json::<serde_json::Value>()["access_token"]
        .as_str()
        .unwrap()
        .to_owned()
}

async fn assert_lifecycle_requires_recent_mfa(server: &TestServer, token: &str, key_id: &str) {
    for endpoint in ["rollback", "retire"] {
        let response = server
            .post(&format!("/v1/admin/security/jwt-keys/{endpoint}"))
            .add_header("Authorization", format!("Bearer {token}"))
            .json(&json!({"key_id": key_id}))
            .await;
        assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            response.json::<serde_json::Value>()["error"],
            "mfa_required"
        );
    }
}

async fn assert_rotated_client_revokes_refresh(
    server: &TestServer,
    rotate_client_id: &str,
    rotate_client_secret: &str,
    new_secret: &str,
    admin_refresh_token: &str,
) {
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
    let token = with_mfa(&server, &username, &password, &token).await;
    (server, token)
}
