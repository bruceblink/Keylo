/// Generate the code expected by the enrollment endpoint using the same fixed RFC 6238 profile.
fn current_totp_code(seed: &str) -> String {
    totp_code_at_offset(seed, 0)
}

fn totp_code_at_offset(seed: &str, offset: i64) -> String {
    let secret = Secret::Encoded(seed.to_string()).to_bytes().unwrap();
    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        0,
        30,
        secret,
        Some("Keylo".to_string()),
        "verification".to_string(),
    )
    .unwrap();
    totp.generate((chrono::Utc::now().timestamp() + offset) as u64)
}

async fn enroll_totp_and_return_seed(server: &TestServer, access_token: &str) -> String {
    let enrollment = server
        .post("/v1/user/mfa/totp/enroll")
        .add_header("Authorization", format!("Bearer {access_token}"))
        .await;
    assert_eq!(enrollment.status_code(), 200);
    let enrollment_data: serde_json::Value = enrollment.json::<serde_json::Value>();
    let seed = enrollment_data["data"]["manual_entry_key"]
        .as_str()
        .expect("Enrollment must return the synthetic TOTP seed");
    let seconds = chrono::Utc::now().timestamp().rem_euclid(30) as u64;
    if seconds >= 25 {
        tokio::time::sleep(Duration::from_secs(31 - seconds)).await;
    }
    let confirmation = server
        .post("/v1/user/mfa/totp/verify")
        .add_header("Authorization", format!("Bearer {access_token}"))
        .json(&json!({"code": totp_code_at_offset(seed, -30)}))
        .await;
    assert_eq!(confirmation.status_code(), 200);
    assert_eq!(
        confirmation.json::<serde_json::Value>()["data"]["recovery_codes"]
            .as_array()
            .map(Vec::len),
        Some(10)
    );
    seed.to_owned()
}

async fn login_with_totp(server: &TestServer, username: &str, seed: &str, offset: i64) -> String {
    let login = server
        .post("/v1/auth/token")
        .json(&json!({
            "client_id":username, "client_secret":"MfaRateProtection#123",
            "totp_code":totp_code_at_offset(seed, offset)
        }))
        .await;
    assert_eq!(login.status_code(), 200);
    login.json::<serde_json::Value>()["access_token"]
        .as_str()
        .unwrap()
        .to_owned()
}
