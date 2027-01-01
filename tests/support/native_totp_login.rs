//! 使用合成账号通过真实原生接口登记 TOTP 并重新登录。

use axum::http::StatusCode;
use axum_test::TestServer;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::sync::OnceLock;
use totp_rs::{Algorithm, Secret, TOTP};

/// 仅用于测试配置。生产密钥由部署配置提供。
pub(crate) fn key() -> String {
    static KEY: OnceLock<String> = OnceLock::new();
    KEY.get_or_init(|| {
        use aes_gcm::aead::rand_core::{OsRng, RngCore};
        let mut bytes = [0_u8; 32];
        OsRng.fill_bytes(&mut bytes);
        STANDARD.encode(bytes)
    })
    .clone()
}

fn code_at(seed: &str, timestamp: u64) -> String {
    let secret = Secret::Encoded(seed.to_owned())
        .to_bytes()
        .expect("synthetic seed");
    let totp = TOTP::new(Algorithm::SHA1, 6, 0, 30, secret, None, "test".into())
        .expect("synthetic TOTP profile");
    totp.generate(timestamp)
}

/// 避开时间步末尾，防止请求到达时验证码过期。
async fn wait_for_safe_window() {
    let seconds = chrono::Utc::now().timestamp().rem_euclid(30) as u64;
    if seconds >= 25 {
        tokio::time::sleep(std::time::Duration::from_secs(31 - seconds)).await;
    }
}

pub(crate) async fn login(
    server: &TestServer,
    username: &str,
    password: &str,
    seed: &str,
    offset: i64,
) -> String {
    let step = (chrono::Utc::now().timestamp() + offset).div_euclid(30);
    wait_for_safe_window().await;
    let response = server
        .post("/v1/auth/token")
        .json(&json!({
            "client_id": username, "client_secret": password,
            "totp_code": code_at(seed, (step * 30) as u64)
        }))
        .await;
    assert_eq!(
        response.status_code(),
        StatusCode::OK,
        "TOTP login must succeed"
    );
    response.json::<Value>()["access_token"]
        .as_str()
        .expect("TOTP login token")
        .to_owned()
}

pub(crate) async fn enroll_and_login(
    server: &TestServer,
    old_token: &str,
    username: &str,
    password: &str,
) -> (String, String) {
    let enrollment = server
        .post("/v1/user/mfa/totp/enroll")
        .add_header("Authorization", format!("Bearer {old_token}"))
        .await;
    assert_eq!(enrollment.status_code(), StatusCode::OK);
    let seed = enrollment.json::<Value>()["data"]["manual_entry_key"]
        .as_str()
        .expect("TOTP enrollment seed")
        .to_owned();
    wait_for_safe_window().await;
    let previous_step = chrono::Utc::now().timestamp().div_euclid(30) - 1;
    let enabled = server
        .post("/v1/user/mfa/totp/verify")
        .add_header("Authorization", format!("Bearer {old_token}"))
        .json(&json!({"code":code_at(&seed, (previous_step * 30) as u64)}))
        .await;
    assert_eq!(enabled.status_code(), StatusCode::OK);
    assert_eq!(
        enabled.json::<Value>()["data"]["recovery_codes"]
            .as_array()
            .map(Vec::len),
        Some(10)
    );
    let old = server
        .get("/v1/auth/me")
        .add_header("Authorization", format!("Bearer {old_token}"))
        .await;
    assert_eq!(old.status_code(), StatusCode::UNAUTHORIZED);
    let token = login(server, username, password, &seed, 0).await;
    (token, seed)
}
