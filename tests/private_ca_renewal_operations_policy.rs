use axum::http::Method;
use keylo::{
    api_registry::{candidate_registry, AccessType},
    middleware::rbac::admin_permission_for_request,
};

#[test]
fn renewal_operations_use_human_admin_certificate_permissions() {
    let registry = candidate_registry().expect("candidate registry");
    for (operation, method, path, permission) in [
        (
            "platform.private_ca.renewals.alerts",
            Method::GET,
            "/v1/admin/private-ca/renewals/alerts",
            "platform.private_ca.certificates.read",
        ),
        (
            "platform.private_ca.renewals.recover",
            Method::POST,
            "/v1/admin/private-ca/renewals/task-1/recover",
            "platform.private_ca.certificates.write",
        ),
    ] {
        let entry = registry
            .find_by_operation_id(operation)
            .expect("registered operation");
        assert_eq!(entry.access_type, AccessType::Admin);
        assert_eq!(entry.required_permissions, [permission]);
        assert_eq!(
            entry.mount_constructor,
            "private_ca_renewal_operations_routes"
        );
        assert_eq!(
            admin_permission_for_request(&method, path),
            Some(permission)
        );
    }
    assert_eq!(
        admin_permission_for_request(&Method::POST, "/v1/admin/private-ca/renewals/alerts"),
        None
    );
    assert_eq!(
        admin_permission_for_request(&Method::GET, "/v1/admin/private-ca/renewals/task-1/recover"),
        None
    );
}
