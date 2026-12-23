use crate::{
    handlers::private_acme_admin, private_acme::PrivateAcmeServiceConfig, state::AppState,
};
use axum::{routing::get, routing::post, Extension, Router};

/// Build the private DNS grant administration routes only when ACME is enabled.
pub fn human_admin_private_acme_dns_grant_routes(
    config: PrivateAcmeServiceConfig,
) -> Router<AppState> {
    Router::new()
        .route(
            "/v1/admin/private-ca/trust-domains/{trust_domain_id}/acme/dns-grants",
            post(private_acme_admin::create_dns_grant),
        )
        .route(
            "/v1/admin/private-ca/trust-domains/{trust_domain_id}/acme/dns-grants/{grant_id}",
            get(private_acme_admin::get_dns_grant),
        )
        .layer(Extension(config))
}
