use super::{allowed, Snapshot, Tab, Tabs, MAX_TABS};

#[test]
fn only_static_unique_product_pages_are_accepted() {
    for path in [
        "/setup/account",
        "/inbox",
        "/announcements",
        "/organization/roles",
        "/platform/accounts",
        "/platform/identity-sources",
        "/platform/certificates",
        "/platform/trust-domains",
        "/platform/certificate-profiles",
    ] {
        assert!(allowed(path));
    }
    for path in [
        "/setup/admin",
        "/inbox?scope=platform",
        "/inbox#message",
        "//example.com",
        "https://example.com",
        "/organization/roles/../accounts",
        "/unknown",
    ] {
        assert!(!allowed(path));
    }
    let tab = Tab {
        path: "/inbox".into(),
        pinned: true,
    };
    assert!(Tabs {
        tabs: vec![tab.clone()]
    }
    .valid());
    assert!(!Tabs {
        tabs: vec![tab.clone(), tab.clone()]
    }
    .valid());
    assert!(!Tabs {
        tabs: vec![tab; MAX_TABS + 1]
    }
    .valid());
    assert!(Tabs { tabs: vec![] }.valid());
}

#[test]
fn request_requires_complete_fields_and_rejects_unknown_data() {
    for input in [
        r#"{}"#,
        r#"{"tabs":[{"path":"/inbox"}]}"#,
        r#"{"tabs":[{"path":"/inbox","pinned":false,"user_id":"other"}]}"#,
        r#"{"tabs":[],"user_id":"other"}"#,
    ] {
        assert!(serde_json::from_str::<Tabs>(input).is_err());
    }
    assert!(
        serde_json::from_str::<Tabs>(r#"{"tabs":[{"path":"/inbox","pinned":false}]}"#)
            .unwrap()
            .valid()
    );
}

#[test]
fn etag_binds_account_content_and_monotonic_version() {
    let mut snapshot = Snapshot {
        value: Tabs {
            tabs: vec![Tab {
                path: "/inbox".into(),
                pinned: false,
            }],
        },
        version: 1,
    };
    let first = snapshot.etag("user");
    assert_ne!(first, snapshot.etag("other"));
    snapshot.value.tabs[0].pinned = true;
    assert_ne!(first, snapshot.etag("user"));
    snapshot.value.tabs[0].pinned = false;
    snapshot.version += 2;
    assert_ne!(first, snapshot.etag("user"));
}
