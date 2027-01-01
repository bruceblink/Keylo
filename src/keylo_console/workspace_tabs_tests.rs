use super::{allowed, Snapshot, Tab, Tabs, MAX_TABS, PAGE_PATHS};

#[test]
fn openapi_paths_match_the_runtime_allowlist() {
    let spec: serde_json::Value =
        serde_json::from_str(include_str!("../../docs/design/keylo.openapi.json")).unwrap();
    let paths = spec["components"]["schemas"]["MyWorkspaceTabs"]["properties"]["tabs"]["items"]
        ["properties"]["path"]["enum"]
        .as_array()
        .unwrap();
    let declared: std::collections::BTreeSet<_> =
        paths.iter().map(|path| path.as_str().unwrap()).collect();
    let runtime: std::collections::BTreeSet<_> = PAGE_PATHS.iter().copied().collect();
    assert_eq!(paths.len(), declared.len());
    assert_eq!(PAGE_PATHS.len(), runtime.len());
    assert_eq!(declared, runtime);
    assert!(declared.iter().all(|path| allowed(path)));
}

#[test]
fn only_static_unique_product_pages_are_accepted() {
    for path in [
        "/setup/account",
        "/inbox",
        "/inbox/announcements",
        "/dictionaries",
        "/dictionaries/jobs",
        "/dictionaries/platform",
        "/parameters",
        "/parameters/platform",
        "/announcement-management",
        "/announcement-management/platform",
        "/audit",
        "/audit/platform",
        "/organization/approvals/workflow",
        "/organization/applications",
        "/organization/roles",
        "/platform/accounts",
        "/platform/identity-sources",
        "/platform/certificates",
        "/platform/certificates/trust-domains",
        "/platform/certificates/profiles",
        "/platform/certificates/workload-identities",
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
        "/announcements",
        "/organization/dictionaries",
        "/organization/dictionary-jobs",
        "/platform/dictionaries",
        "/organization/parameters",
        "/platform/parameters",
        "/organization/announcements",
        "/platform/announcements",
        "/organization/audit",
        "/platform/audit",
        "/organization/approval-workflow",
        "/platform/trust-domains",
        "/platform/certificate-profiles",
        "/platform/workload-identities",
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
