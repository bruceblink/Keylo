use super::*;

fn jwt_payload(token: &str) -> serde_json::Value {
    let payload = token.split('.').nth(1).expect("JWT payload is present");
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .expect("JWT payload is base64url");
    serde_json::from_slice(&bytes).expect("JWT payload is JSON")
}

#[tokio::test]
async fn issued_access_and_refresh_tokens_use_the_keylo_api_audience() {
    let username = format!("audience-{}", uuid::Uuid::new_v4().simple());
    let password = "SyntheticAudience#123";
    let config = Config {
        enable_super_admin_bootstrap: true,
        super_admin_username: Some(username.clone()),
        super_admin_email: Some(format!("{username}@example.test")),
        super_admin_password: Some(password.to_owned()),
        ..test_config()
    };
    let server = setup_database_test_server_with_config(config).await;
    let response = server
        .post("/v1/auth/token")
        .json(&json!({"client_id": username, "client_secret": password}))
        .await;
    assert_eq!(response.status_code(), StatusCode::OK);
    let body: serde_json::Value = response.json();
    let access = body["access_token"]
        .as_str()
        .expect("access token is present");
    let refresh = body["refresh_token"]
        .as_str()
        .expect("refresh token is present");
    assert_eq!(jwt_payload(access)["aud"], "keylo");
    assert_eq!(jwt_payload(refresh)["aud"], "keylo");

    let rotated = server
        .post("/v1/auth/refresh")
        .json(&json!({"refresh_token": refresh}))
        .await;
    assert_eq!(rotated.status_code(), StatusCode::OK);
    let body: serde_json::Value = rotated.json();
    for field in ["access_token", "refresh_token"] {
        let token = body[field].as_str().expect("rotated token is present");
        assert_eq!(jwt_payload(token)["aud"], "keylo");
    }
}
