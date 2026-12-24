//! ACME account-key revocation for an account with every certificate identifier authorized.

use super::*;

pub(super) async fn revoke(
    context: &RevokeAcceptanceContext<'_>,
    requester: &Account,
    requester_key: &EncodingKey,
    certificate: &IssuedCertificateEvidence,
) -> Result<()> {
    let certificate_der = leaf_certificate_der(&certificate.certificate_pem)?;
    let snapshot =
        db::list_certificate_revocation_list_snapshot(context.admin_pool, context.trust_domain_id)
            .await?;
    let config = prepare_crl_signer_from_snapshot(context.signing_ca, &certificate_der, &snapshot)?;
    let signer = RunningCrlSignerProcess::start(context.signing_ca, &config).await?;
    let nonce = fetch_nonce(context.client, context.new_nonce_url).await?;
    let request = signed_revoke_request(
        requester_key,
        requester.id(),
        &nonce,
        context.revoke_cert_url,
        &certificate_der,
        false,
    )?;
    let response = post_jws(context.client, context.revoke_cert_url, request).await?;
    ensure!(response.status() == StatusCode::OK);
    ensure!(signer.wait()?.success(), "CRL signer process failed");
    verify_signed_crl_and_snapshot(context, &certificate_der, &certificate.order_id).await?;
    verify_revocation_counts(context.admin_pool, &certificate.order_id, 1, 1).await?;

    let requester_id = account_id(requester)?;
    let owner_id = account_id(context.account)?;
    let recorded_owner: String = sqlx::query_scalar(
        "SELECT account_id FROM private_acme_certificate_revocations WHERE order_id = $1",
    )
    .bind(&certificate.order_id)
    .fetch_one(context.admin_pool)
    .await?;
    ensure!(
        recorded_owner == owner_id,
        "revocation row must retain the issuer account"
    );
    verify_revocation_actor(
        context.admin_pool,
        &certificate.order_id,
        &format!("private_acme.account:{requester_id}"),
    )
    .await
}

pub(super) async fn reject(
    context: &RevokeAcceptanceContext<'_>,
    requester: &Account,
    requester_key: &EncodingKey,
    certificate: &IssuedCertificateEvidence,
) -> Result<()> {
    let certificate_der = leaf_certificate_der(&certificate.certificate_pem)?;
    let nonce = fetch_nonce(context.client, context.new_nonce_url).await?;
    let request = signed_revoke_request(
        requester_key,
        requester.id(),
        &nonce,
        context.revoke_cert_url,
        &certificate_der,
        false,
    )?;
    let response = post_jws(context.client, context.revoke_cert_url, request).await?;
    ensure!(response.status() == StatusCode::FORBIDDEN);
    let problem: Value = response.json().await?;
    ensure!(problem["type"] == "urn:ietf:params:acme:error:unauthorized");
    verify_revocation_counts(context.admin_pool, &certificate.order_id, 0, 0).await
}

fn account_id(account: &Account) -> Result<&str> {
    account
        .id()
        .rsplit('/')
        .next()
        .context("ACME account URL has no ID")
}
