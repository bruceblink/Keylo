use anyhow::{Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::jwk::Jwk;
use keylo::{
    db,
    models::{
        CreateCertificateProfileParams, CreateTrustDomainParams, RegisterIssuerProviderParams,
        RegisterPrivateAcmeAccountParams,
    },
};
use serde_json::json;
use sqlx::PgPool;

#[derive(Debug, Clone)]
pub(crate) struct DomainSetup {
    pub(crate) trust_domain_id: String,
    pub(crate) profile_id: String,
    pub(crate) profile_version: i64,
    pub(crate) issuer_provider_id: String,
    pub(crate) account_id: String,
}

pub(crate) async fn create_domain_setup(pool: &PgPool, suffix: &str) -> Result<DomainSetup> {
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: None,
            name: &format!("acme-admin-{suffix}.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "acme-admin-server",
            version: 17,
            profile_type: "server",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id)
        .await?
        .context("server profile should activate")?;
    let provider = db::register_issuer_provider(
        pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "acme-admin-synthetic",
            provider_type: "synthetic",
            endpoint: None,
        },
    )
    .await?;
    let public_jwk = test_public_jwk(17)?;
    let account = db::register_private_acme_account(
        pool,
        RegisterPrivateAcmeAccountParams {
            trust_domain_id: &domain.id,
            public_jwk: &public_jwk,
            contacts: &[],
            terms_of_service_agreed: true,
        },
    )
    .await?;
    Ok(DomainSetup {
        trust_domain_id: domain.id,
        profile_id: profile.id,
        profile_version: 17,
        issuer_provider_id: provider.id,
        account_id: account.id,
    })
}

fn test_public_jwk(seed: u8) -> Result<Jwk> {
    let x = URL_SAFE_NO_PAD.encode([seed; 32]);
    let y = URL_SAFE_NO_PAD.encode([seed.wrapping_add(1); 32]);
    Ok(serde_json::from_value(json!({
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "x": x,
        "y": y,
    }))?)
}
