use super::browser::{BrowserCookies, BrowserState};
use axum::http::{header, HeaderMap, HeaderValue};

#[test]
fn anonymous_state_is_authenticated_and_expires() {
    let cookies = BrowserCookies::new(b"test-signing-material");
    let state = BrowserState::anonymous(100);
    let sealed = cookies.seal(&state).unwrap();
    assert_eq!(cookies.open(&sealed, 101).unwrap().csrf, state.csrf);
    assert!(cookies
        .open(&sealed, 100 + BrowserState::TTL_SECONDS)
        .is_none());
    assert!(BrowserCookies::new(b"different-material")
        .open(&sealed, 101)
        .is_none());
    let mut tampered = sealed.into_bytes();
    tampered[5] = if tampered[5] == b'A' { b'B' } else { b'A' };
    assert!(cookies
        .open(std::str::from_utf8(&tampered).unwrap(), 101)
        .is_none());
}

#[test]
fn csrf_requires_matching_origin_and_bound_state() {
    let state = BrowserState::anonymous(100);
    let origins = vec!["https://console.example".to_owned()];
    let mut headers = HeaderMap::new();
    headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://console.example"),
    );
    headers.insert("x-csrf-token", HeaderValue::from_str(&state.csrf).unwrap());
    assert!(super::browser::valid_write(&headers, &origins, &state));
    headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://evil.example"),
    );
    assert!(!super::browser::valid_write(&headers, &origins, &state));
    headers.remove(header::ORIGIN);
    assert!(!super::browser::valid_write(&headers, &origins, &state));
    headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://console.example"),
    );
    headers.insert("x-csrf-token", HeaderValue::from_static("wrong"));
    assert!(!super::browser::valid_write(&headers, &origins, &state));
}

#[test]
fn session_cookie_is_bound_and_rejects_ambiguous_browser_headers() {
    let cookies = BrowserCookies::new(b"test-signing-material");
    let state = BrowserState::for_session(100, "opaque-test-token");
    let sealed = cookies.seal(&state).unwrap();
    assert_eq!(
        cookies.open(&sealed, 101).unwrap().session_token(),
        Some("opaque-test-token")
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://console.example"),
    );
    headers.insert("x-csrf-token", HeaderValue::from_str(&state.csrf).unwrap());
    let origins = vec!["https://console.example".to_owned()];
    headers.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
    assert!(!super::browser::valid_write(&headers, &origins, &state));
    headers.remove("sec-fetch-site");
    headers.append(
        header::ORIGIN,
        HeaderValue::from_static("https://console.example"),
    );
    assert!(!super::browser::valid_write(&headers, &origins, &state));
    headers.insert(
        header::COOKIE,
        HeaderValue::from_static("__Host-keylo-session=a; __Host-keylo-session=b"),
    );
    assert!(super::browser::cookie(&headers, super::browser::SESSION_COOKIE).is_err());
}
