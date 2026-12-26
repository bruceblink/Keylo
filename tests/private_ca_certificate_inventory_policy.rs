//! The inventory uses the existing human administrator read permission.

use axum::http::Method;
use keylo::{
    api_registry::{candidate_registry, AccessType},
    middleware::rbac::admin_permission_for_request,
};

#[test]
fn inventory_registry_and_permission_match() {
    let path = "/v1/admin/private-ca/certificates";
    let registry = candidate_registry().unwrap();
    let entry = registry
        .find_by_operation_id("platform.private_ca.certificates.list")
        .unwrap();
    assert_eq!(entry.path_template, path);
    assert_eq!(entry.method.as_str(), "GET");
    assert_eq!(entry.access_type, AccessType::Admin);
    assert_eq!(
        entry.required_permissions,
        ["platform.private_ca.certificates.read"]
    );
    assert_eq!(entry.mount_constructor, "human_admin_private_ca_routes");
    assert_eq!(
        admin_permission_for_request(&Method::GET, path),
        Some("platform.private_ca.certificates.read")
    );
    assert_eq!(
        admin_permission_for_request(&Method::POST, path),
        Some("platform.private_ca.certificates.write")
    );
    assert_eq!(admin_permission_for_request(&Method::DELETE, path), None);
}
