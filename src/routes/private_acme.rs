#[cfg(unix)]
use crate::handlers::private_acme_revocation;
use crate::{
    handlers::{private_acme, private_acme_finalize_order, private_acme_order},
    private_acme::PrivateAcmeServiceConfig,
    state::AppState,
};
use axum::{routing::get, routing::post, Extension, Router};

/// Build the explicitly configured account-only ACME route set.
///
/// Runtime startup does not mount this router unless its opt-in and HTTPS
/// checks succeed. The directory intentionally omits `newOrder`.
pub fn private_acme_routes(config: PrivateAcmeServiceConfig) -> Router<AppState> {
    let mut routes = Router::new()
        .route("/acme/directory", get(private_acme::directory))
        .route(
            "/acme/new-nonce",
            get(private_acme::new_nonce_get).head(private_acme::new_nonce_head),
        )
        .route("/acme/new-account", post(private_acme::new_account))
        .route(
            "/acme/account/{account_id}",
            post(private_acme::update_account),
        );
    if let Some(issuance) = config.issuance() {
        routes = routes
            .route("/acme/new-order", post(private_acme_order::new_order))
            .route(
                "/acme/order/{order_id}",
                post(private_acme_order::get_order),
            )
            .route(
                "/acme/authorization/{order_id}/{dns_name}",
                post(private_acme_order::get_authorization),
            )
            .route(
                "/acme/challenge/{challenge_id}",
                post(private_acme_order::challenge),
            )
            .route(
                "/acme/order/{order_id}/finalize",
                post(private_acme_finalize_order::finalize_order),
            )
            .route(
                "/acme/order/{order_id}/certificate",
                post(private_acme_finalize_order::certificate),
            )
            .layer(Extension(issuance.dns_verifier()));
        #[cfg(unix)]
        if issuance.crl_signer().is_some() {
            routes = routes.route(
                "/acme/revoke-cert",
                post(private_acme_revocation::revoke_certificate),
            );
        }
    }
    routes.layer(Extension(config))
}

#[cfg(test)]
mod tests {
    use super::private_acme_routes;
    use crate::{
        config::Config,
        private_acme::{PrivateAcmeIssuanceConfig, PrivateAcmeServiceConfig},
        state::AppState,
    };
    use axum::{
        body::Body,
        http::{header, Request, StatusCode},
    };
    use std::path::PathBuf;
    use tower::ServiceExt;

    #[tokio::test]
    async fn issuance_routes_are_hidden_without_opt_in_and_mounted_with_opt_in() {
        let state = AppState::new(Config::default(), None).expect("test app state must initialize");
        let account_only = PrivateAcmeServiceConfig::new(
            "https://acme.keylo.test/acme/directory",
            "trust-domain-test",
        )
        .expect("account-only ACME configuration must validate");
        let issuance = PrivateAcmeIssuanceConfig::new(
            PathBuf::from("/private/tmp/acme-test/signer.sock"),
            1,
            "issuer-test",
            &"ab".repeat(32),
            "127.0.0.1:53".parse().expect("resolver address must parse"),
        )
        .expect("explicit issuance configuration must validate");
        let issuance_enabled = account_only.clone().with_issuance(issuance.clone());
        let opt_in_paths = [
            "/acme/new-order",
            "/acme/order/order-test",
            "/acme/authorization/order-test/example.test",
            "/acme/challenge/challenge-test",
            "/acme/order/order-test/finalize",
            "/acme/order/order-test/certificate",
        ];

        for path in opt_in_paths {
            let disabled = private_acme_routes(account_only.clone())
                .with_state(state.clone())
                .oneshot(acme_post(path))
                .await
                .expect("disabled route response must be available");
            assert_eq!(disabled.status(), StatusCode::NOT_FOUND, "{path}");

            let enabled = private_acme_routes(issuance_enabled.clone())
                .with_state(state.clone())
                .oneshot(acme_post(path))
                .await
                .expect("enabled route response must be available");
            assert_eq!(enabled.status(), StatusCode::UNAUTHORIZED, "{path}");
            assert_eq!(
                enabled.headers()[header::CONTENT_TYPE],
                "application/problem+json",
                "enabled route must reach its ACME account and TLS checks"
            );
        }

        #[cfg(unix)]
        {
            let disabled = private_acme_routes(issuance_enabled.clone())
                .with_state(state.clone())
                .oneshot(acme_post("/acme/revoke-cert"))
                .await
                .expect("unconfigured revokeCert response must be available");
            assert_eq!(disabled.status(), StatusCode::NOT_FOUND);

            let revocation_enabled = issuance_enabled.clone().with_issuance(
                issuance.clone().with_crl_signer(
                    crate::private_acme::PrivateAcmeCrlSignerConfig::new(
                        PathBuf::from("/private/tmp/acme-test/crl-signer.sock"),
                        1,
                    )
                    .expect("CRL signer configuration must validate"),
                ),
            );
            let enabled = private_acme_routes(revocation_enabled)
                .with_state(state.clone())
                .oneshot(acme_post("/acme/revoke-cert"))
                .await
                .expect("configured revokeCert response must be available");
            assert_eq!(enabled.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                enabled.headers()[header::CONTENT_TYPE],
                "application/problem+json"
            );
        }
    }

    fn acme_post(path: &str) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(path)
            .header(header::HOST, "acme.keylo.test")
            .header(header::CONTENT_TYPE, "application/jose+json")
            .body(Body::empty())
            .expect("ACME route request must build")
    }
}
