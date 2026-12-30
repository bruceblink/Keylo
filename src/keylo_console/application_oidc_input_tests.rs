use super::*;

fn input(uri: &str) -> CreateInput {
    CreateInput {
        client_id: "portal-web".into(),
        client_type: "confidential".into(),
        redirect_uris: vec![uri.into()],
        scopes: vec!["openid".into(), "profile".into()],
    }
}

#[test]
fn accepts_supported_callbacks_and_scopes() {
    for uri in [
        "https://portal.example.test/callback",
        "http://127.0.0.1:1234/callback",
        "http://[::1]:1234/callback",
    ] {
        assert!(input(uri).validate().is_ok(), "{uri}");
    }
}

#[test]
fn rejects_callbacks_the_browser_cannot_use() {
    for uri in [
        "http://portal.example.test/callback",
        "https://*.example.test/callback",
        "https://-bad.example.test/callback",
        "https://portal.example.test:0/callback",
        "https://portal.example.test/callback?code=x",
        "https://portal.example.test/callback?",
        "https://portal.example.test/callback#fragment",
        "https://user@portal.example.test/callback",
        "https://portal.example.test/call back",
    ] {
        assert_eq!(input(uri).validate(), Err("redirect_uris"), "{uri}");
    }
}

#[test]
fn rejects_duplicate_redirects_scopes_and_invalid_identity() {
    let mut body = input("https://portal.example.test/callback");
    body.redirect_uris.push(body.redirect_uris[0].clone());
    assert_eq!(body.validate(), Err("redirect_uris"));
    body.redirect_uris.pop();
    body.scopes.push("openid".into());
    assert_eq!(body.validate(), Err("scopes"));
    body.scopes.pop();
    body.client_type = "other".into();
    assert_eq!(body.validate(), Err("client_type"));
    body.client_type = "public".into();
    body.client_id = "bad id".into();
    assert_eq!(body.validate(), Err("client_id"));
}
