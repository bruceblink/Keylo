use super::*;

fn authorization_request(redirect_uri: &str) -> OidcAuthorizeRequest {
    OidcAuthorizeRequest {
        response_type: "code".into(),
        client_id: "portal-web".into(),
        redirect_uri: redirect_uri.into(),
        scope: "openid profile".into(),
        state: Some("state &+#值".into()),
        nonce: Some("nonce-value".into()),
        code_challenge: "a".repeat(43),
        code_challenge_method: "S256".into(),
    }
}

#[test]
fn console_redirect_encodes_only_original_authorization_fields() {
    let request = authorization_request("https://client.example/callback?next=a&x=b");
    let location = console_location(&request);
    let fragment = location.strip_prefix("/oidc/authorize#").unwrap();
    let fields: std::collections::HashMap<_, _> = url::form_urlencoded::parse(fragment.as_bytes())
        .into_owned()
        .collect();
    assert_eq!(fields.len(), 8);
    assert_eq!(fields["response_type"], request.response_type);
    assert_eq!(fields["client_id"], request.client_id);
    assert_eq!(fields["redirect_uri"], request.redirect_uri);
    assert_eq!(fields["scope"], request.scope);
    assert_eq!(fields["state"], request.state.unwrap());
    assert_eq!(fields["nonce"], request.nonce.unwrap());
    assert_eq!(fields["code_challenge"], request.code_challenge);
    assert_eq!(
        fields["code_challenge_method"],
        request.code_challenge_method
    );
    assert!(!fields.contains_key("username"));
    assert!(!fields.contains_key("password"));
}

#[tokio::test]
async fn browser_step_exposes_only_display_data_and_private_headers() {
    let response = private_response(Ok(Json(BrowserStep {
        step: "consent",
        client_name: "Portal <Admin>",
        scope: "openid profile",
        console_csrf_token: None,
        console_reauthentication_required: None,
    })
    .into_response()));
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()[header::REFERRER_POLICY], "no-referrer");
    assert_eq!(response.headers()[header::VARY], "Accept");
    let bytes = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        body,
        serde_json::json!({
            "step": "consent", "client_name": "Portal <Admin>", "scope": "openid profile"
        })
    );
}

#[tokio::test]
async fn credential_errors_are_private_and_do_not_identify_the_account() {
    let response = private_response(Err(AuthError::WrongCredentials));
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()[header::REFERRER_POLICY], "no-referrer");
    assert!(response.headers().get(header::SET_COOKIE).is_none());
    let bytes = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"], "wrong_credentials");
    assert_eq!(body["code"], 1001);
    assert!(body.get("username").is_none());
    assert!(body.get("password").is_none());
}

#[test]
fn accepts_json_only_when_explicitly_requested() {
    let accepts = |value: &'static str| {
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT, HeaderValue::from_static(value));
        wants_json(&headers)
    };
    assert!(accepts("application/json"));
    assert!(accepts("text/html, application/json; q=0.9"));
    assert!(!accepts("text/html, */*"));
    assert!(!accepts("application/json;q=0"));
    assert!(!accepts("application/json;q=invalid"));
}

#[test]
fn callback_validation_rejects_unsafe_origins_and_accepts_ipv6() {
    for uri in [
        "https://*.client.example/callback",
        "https://client_example/callback",
        "https://user:pass@client.example/callback",
        "https://client.example/callback#fragment",
        "http://127.0.0.1:0/callback",
        "javascript:alert(1)",
    ] {
        assert!(
            validate_callback(&authorization_request(uri)).is_err(),
            "{uri}"
        );
    }
    assert!(validate_callback(&authorization_request("http://[::1]:32123/callback")).is_ok());
    assert!(!crate::models::valid_oidc_callback_uri(
        "https://client.example;form-action/callback"
    ));
    assert!(!crate::models::valid_oidc_callback_uri(
        "https://client.example,other.example/callback"
    ));
}

#[test]
fn authorization_redirects_preserve_state_and_issuer() {
    let request = authorization_request("https://client.example/callback?from=keylo");
    let code =
        redirect_with_code(&request, "code value", "https://identity.example").into_response();
    let denial = redirect_with_access_denied(&request, "https://identity.example").into_response();
    for (response, expected) in [(code, "code=code%20value"), (denial, "error=access_denied")] {
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers()[header::LOCATION].to_str().unwrap();
        assert!(location.starts_with("https://client.example/callback?from=keylo&"));
        assert!(location.contains(expected));
        assert!(location.contains("state=state%20%26%2B%23"));
        assert!(location.contains("iss=https%3A%2F%2Fidentity.example"));
    }
}

#[test]
fn browser_session_cookie_keeps_security_attributes() {
    let secure = oidc_session_cookie("session", 60, true);
    assert!(secure.contains("Path=/v1/oidc"));
    assert!(secure.contains("HttpOnly"));
    assert!(secure.contains("; Secure;"));
    assert!(secure.contains("SameSite=Lax"));
    assert!(!oidc_session_cookie("session", 60, false).contains("; Secure;"));
}
