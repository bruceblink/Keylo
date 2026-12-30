//! Check the application OIDC client access and credential boundaries.

use super::{resolve, specification};
use serde_json::json;

const PATH: &str = "/organizations/{organization_id}/applications/{application_id}/oidc-client";
const ROTATE: &str =
    "/organizations/{organization_id}/applications/{application_id}/oidc-client/rotate-secret";

pub(super) const OPERATIONS: &[(&str, &str, &str, &str, &str)] = &[
    (
        PATH,
        "get",
        "getApplicationOidcClient",
        "organization",
        "organization.oidc_clients.read",
    ),
    (
        PATH,
        "post",
        "createApplicationOidcClient",
        "organization",
        "organization.oidc_clients.write",
    ),
    (
        PATH,
        "put",
        "replaceApplicationOidcClient",
        "organization",
        "organization.oidc_clients.write",
    ),
    (
        ROTATE,
        "post",
        "rotateApplicationOidcClientSecret",
        "organization",
        "organization.oidc_clients.write",
    ),
];

#[test]
fn oidc_operations_require_current_permissions_and_versions() {
    let spec = specification();
    for &(path, method, _, _, _) in OPERATIONS {
        let op = &spec["paths"][path][method];
        let expected = if method == "get" {
            json!(["organization.applications.read"])
        } else {
            json!([
                "organization.applications.read",
                "organization.oidc_clients.read"
            ])
        };
        assert_eq!(op["x-additional-required-permissions"], expected);
        let success = if method == "post" && path == PATH {
            "201"
        } else {
            "200"
        };
        let response = resolve(&spec, &op["responses"][success]);
        assert_eq!(response["headers"]["ETag"]["required"], true);
        if method == "get" {
            continue;
        }
        for name in ["Origin", "If-Match", "Idempotency-Key", "X-Step-Up-Proof"] {
            let param = op["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| resolve(&spec, p))
                .find(|p| p["name"] == name)
                .unwrap();
            assert_eq!(param["required"], name != "X-Step-Up-Proof");
        }
        for code in [
            "400", "401", "403", "404", "409", "410", "412", "428", "429", "503",
        ] {
            assert!(op["responses"].get(code).is_some(), "missing {code}");
        }
    }
}

#[test]
fn public_client_schema_excludes_secrets_and_issued_schema_allows_replay() {
    let spec = specification();
    let schemas = &spec["components"]["schemas"];
    assert!(schemas["ApplicationOidcClient"]["properties"]
        .get("client_secret")
        .is_none());
    assert!(schemas["ApplicationOidcClient"]["properties"]
        .get("client_secret_hash")
        .is_none());
    assert_eq!(
        schemas["ApplicationOidcClient"]["additionalProperties"],
        false
    );
    assert_eq!(
        schemas["ApplicationOidcIssued"]["required"],
        json!(["client"])
    );
    assert_eq!(
        schemas["ApplicationOidcIssued"]["properties"]["client_secret"]["type"],
        "string"
    );
}
