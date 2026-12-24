//! A matching authorization in another trust domain cannot authorize revocation.

use super::*;
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::{jws, Algorithm, EncodingKey, Header};
use keylo::models::{CreatePrivateAcmeProtocolOrderParams, RegisterPrivateAcmeAccountParams};
use serde_json::json;
use sqlx::PgPool;

pub(super) async fn verify_wrong_trust_domain_account(
    context: &IssuedCertificateRevocationContext<'_>,
    target_certificate: &real_issuance::IssuedCertificateEvidence,
    names: &[String],
) -> Result<()> {
    let domain = db::get_trust_domain(context.admin_pool, &context.setup.trust_domain_id)
        .await?
        .context("target trust domain is missing")?;
    let wrong_setup = order_support::create_domain_setup(
        context.admin_pool,
        context.runtime_pool,
        &Uuid::new_v4().simple().to_string(),
        domain.organization_id.as_deref(),
        211,
    )
    .await?;
    let wrong_domain = db::get_trust_domain(context.admin_pool, &wrong_setup.trust_domain_id)
        .await?
        .context("wrong trust domain is missing")?;
    ensure!(
        wrong_domain.id != domain.id
            && wrong_domain.organization_id == domain.organization_id
            && wrong_domain.tenant_id == domain.tenant_id,
        "scope rejection case must share Organization and Tenant but use another trust domain"
    );
    let (requester_key, requester_jwk) = account_key()?;
    let wrong_account = db::register_private_acme_account(
        context.admin_pool,
        RegisterPrivateAcmeAccountParams {
            trust_domain_id: &wrong_setup.trust_domain_id,
            public_jwk: &requester_jwk,
            contacts: &[],
            terms_of_service_agreed: true,
        },
    )
    .await?;
    super::create_dns_grants(
        context.runtime_pool,
        &wrong_setup,
        &wrong_account.id,
        names,
        Duration::from_secs(600),
    )
    .await?;
    let wrong_order = db::create_private_acme_protocol_order(
        context.admin_pool,
        CreatePrivateAcmeProtocolOrderParams {
            trust_domain_id: &wrong_setup.trust_domain_id,
            account_id: &wrong_account.id,
            dns_names: names,
        },
    )
    .await?;
    for name in names {
        db::record_private_acme_authorization_outcome(
            context.admin_pool,
            &wrong_setup.trust_domain_id,
            &wrong_account.id,
            &wrong_order.order.id,
            name,
            PrivateAcmeAuthorizationOutcome::Valid,
        )
        .await?;
    }
    verify_wrong_domain_authorizations(
        context.admin_pool,
        &wrong_setup.trust_domain_id,
        &wrong_account.id,
        &wrong_order.order.id,
        names,
    )
    .await?;
    reject_wrong_domain_request(
        context,
        target_certificate,
        &wrong_account.id,
        &requester_key,
    )
    .await
}

async fn verify_wrong_domain_authorizations(
    pool: &PgPool,
    trust_domain_id: &str,
    account_id: &str,
    order_id: &str,
    names: &[String],
) -> Result<()> {
    let authorized_names: Vec<String> = sqlx::query_scalar(
        "SELECT dns_name FROM private_acme_order_names
         WHERE order_id = $1 AND account_id = $2 AND trust_domain_id = $3
           AND authorization_status = 'valid'
         ORDER BY dns_name",
    )
    .bind(order_id)
    .bind(account_id)
    .bind(trust_domain_id)
    .fetch_all(pool)
    .await?;
    ensure!(
        authorized_names == names,
        "wrong-domain account must have valid authorization for every target name"
    );
    Ok(())
}

async fn reject_wrong_domain_request(
    context: &IssuedCertificateRevocationContext<'_>,
    certificate: &real_issuance::IssuedCertificateEvidence,
    wrong_domain_account_id: &str,
    requester_key: &EncodingKey,
) -> Result<()> {
    let base_url = context
        .directory_url
        .strip_suffix("/acme/directory")
        .context("ACME directory URL has an unexpected suffix")?;
    let kid = format!("{base_url}/acme/account/{wrong_domain_account_id}");
    let nonce_response = context.client.head(context.new_nonce_url).send().await?;
    ensure!(nonce_response.status() == reqwest::StatusCode::OK);
    let nonce = nonce_response
        .headers()
        .get("replay-nonce")
        .context("newNonce response omitted Replay-Nonce")?
        .to_str()?;
    let certificate_der = revoke_cert_acceptance::certificate_der(&certificate.certificate_pem)?;
    let body = signed_revocation_request(
        requester_key,
        &kid,
        nonce,
        context.revoke_cert_url,
        &certificate_der,
    )?;
    let response = context
        .client
        .post(context.revoke_cert_url)
        .header(reqwest::header::CONTENT_TYPE, "application/jose+json")
        .body(body)
        .send()
        .await?;
    ensure!(response.status() == reqwest::StatusCode::UNAUTHORIZED);
    let problem: serde_json::Value = response.json().await?;
    ensure!(problem["type"] == "urn:ietf:params:acme:error:accountDoesNotExist");
    revoke_cert_acceptance::verify_revocation_counts(
        context.admin_pool,
        &certificate.order_id,
        0,
        0,
    )
    .await
}

fn account_key() -> Result<(EncodingKey, jsonwebtoken::jwk::Jwk)> {
    let (_, private_key) = instant_acme::Key::generate_pkcs8()?;
    let encoding_key = EncodingKey::from_ec_der(private_key.secret_pkcs8_der());
    let public_jwk = jsonwebtoken::jwk::Jwk::from_encoding_key(&encoding_key, Algorithm::ES256)?;
    Ok((encoding_key, public_jwk))
}

fn signed_revocation_request(
    key: &EncodingKey,
    kid: &str,
    nonce: &str,
    url: &str,
    certificate_der: &[u8],
) -> Result<Vec<u8>> {
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(kid.to_owned());
    header.nonce = Some(nonce.to_owned());
    header.url = Some(url.to_owned());
    let payload = json!({ "certificate": URL_SAFE_NO_PAD.encode(certificate_der) });
    Ok(serde_json::to_vec(&jws::encode(
        &header,
        Some(&payload),
        key,
    )?)?)
}
