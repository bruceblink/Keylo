//! Public CRL retrieval for explicitly published private CA domains.

use axum::{routing::get, Router};

use crate::{private_ca_crl_publication::serve_private_ca_crl, state::AppState};

pub fn private_ca_crl_publication_routes() -> Router<AppState> {
    Router::new().route(
        "/v1/private-ca/trust-domains/{trust_domain_id}/issuers/{issuer_id}/crl",
        get(serve_private_ca_crl),
    )
}
