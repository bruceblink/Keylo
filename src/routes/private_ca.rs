use crate::handlers::{private_ca, private_ca_certificate_inventory::list_certificates};
use crate::state::AppState;
use axum::routing::{get, post};
use axum::Router;

/// Mounts the private CA control plane and public certificate delivery boundary
/// for human platform admins.
///
/// Lifecycle handlers record metadata only. The delivery handler accepts a
/// caller-provided public chain, verifies it against the issued metadata, and
/// returns a PEM copy without persisting certificate bytes or private keys.
pub fn human_admin_private_ca_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/admin/private-ca/trust-domains",
            post(private_ca::create_trust_domain),
        )
        .route(
            "/v1/admin/private-ca/trust-domains/{trust_domain_id}",
            get(private_ca::get_trust_domain),
        )
        .route(
            "/v1/admin/private-ca/trust-domains/{trust_domain_id}/crl",
            get(private_ca::get_certificate_revocation_list_snapshot),
        )
        .route(
            "/v1/admin/private-ca/trust-domains/{trust_domain_id}/crl/delivery",
            post(private_ca::deliver_certificate_revocation_list),
        )
        .route(
            "/v1/admin/private-ca/trust-domains/{trust_domain_id}/disable",
            post(private_ca::disable_trust_domain),
        )
        .route(
            "/v1/admin/private-ca/profiles",
            post(private_ca::create_certificate_profile),
        )
        .route(
            "/v1/admin/private-ca/profiles/{profile_id}",
            get(private_ca::get_certificate_profile),
        )
        .route(
            "/v1/admin/private-ca/profiles/{profile_id}/activate",
            post(private_ca::activate_certificate_profile),
        )
        .route(
            "/v1/admin/private-ca/issuers",
            post(private_ca::register_issuer_provider),
        )
        .route(
            "/v1/admin/private-ca/issuers/{issuer_id}",
            get(private_ca::get_issuer_provider),
        )
        .route(
            "/v1/admin/private-ca/enrollments",
            post(private_ca::create_enrollment),
        )
        .route(
            "/v1/admin/private-ca/enrollments/{enrollment_id}",
            get(private_ca::get_enrollment),
        )
        .route(
            "/v1/admin/private-ca/orders",
            post(private_ca::create_certificate_order),
        )
        .route(
            "/v1/admin/private-ca/orders/{order_id}",
            get(private_ca::get_certificate_order),
        )
        .route(
            "/v1/admin/private-ca/certificates",
            post(private_ca::record_issued_certificate).get(list_certificates),
        )
        .route(
            "/v1/admin/private-ca/certificates/{certificate_id}",
            get(private_ca::get_issued_certificate),
        )
        .route(
            "/v1/admin/private-ca/certificates/{certificate_id}/delivery",
            post(private_ca::deliver_certificate),
        )
        .route(
            "/v1/admin/private-ca/certificates/{certificate_id}/revoke",
            post(private_ca::revoke_certificate),
        )
        .merge(crate::routes::private_ca_renewal_operations::private_ca_renewal_operations_routes())
}
