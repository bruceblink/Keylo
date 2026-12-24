use super::*;
use jsonwebtoken::crypto;

pub(super) async fn run(
    context: &RevokeAcceptanceContext<'_>,
    certificate_key_certificate: &IssuedCertificateEvidence,
    certificate_der: &[u8],
) -> Result<()> {
    verify_certificate_key_rejections(context, certificate_key_certificate, certificate_der)
        .await?;
    revoke_with_certificate_key(context, certificate_key_certificate, certificate_der).await?;
    verify_certificate_key_replay(context, certificate_key_certificate, certificate_der).await
}

async fn verify_certificate_key_rejections(
    context: &RevokeAcceptanceContext<'_>,
    certificate_key_certificate: &IssuedCertificateEvidence,
    certificate_der: &[u8],
) -> Result<()> {
    let (certificate_key, certificate_jwk) = certificate_key_material(certificate_key_certificate)?;
    let valid_jwk = serde_json::to_value(&certificate_jwk)?;
    let order_id = &certificate_key_certificate.order_id;
    verify_certificate_key_target_mismatches(
        context,
        order_id,
        &certificate_key,
        &valid_jwk,
        certificate_der,
    )
    .await?;
    verify_certificate_key_profile_rejections(
        context,
        order_id,
        &certificate_key,
        &valid_jwk,
        certificate_der,
    )
    .await?;
    verify_certificate_key_nonce_and_signature_rejections(
        context,
        order_id,
        &certificate_key,
        &valid_jwk,
        certificate_der,
    )
    .await
}

async fn verify_certificate_key_target_mismatches(
    context: &RevokeAcceptanceContext<'_>,
    order_id: &str,
    certificate_key: &EncodingKey,
    valid_jwk: &Value,
    certificate_der: &[u8],
) -> Result<()> {
    let wrong_jwk =
        jsonwebtoken::jwk::Jwk::from_encoding_key(context.encoding_key, Algorithm::ES256)?;
    let nonce = fetch_nonce(context.client, context.new_nonce_url).await?;
    let body = signed_certificate_key_payload(
        context.encoding_key,
        Algorithm::ES256,
        &serde_json::to_value(wrong_jwk)?,
        &nonce,
        context.revoke_cert_url,
        certificate_der,
        false,
    )?;
    verify_certificate_key_rejection(
        context,
        order_id,
        body,
        StatusCode::FORBIDDEN,
        "unauthorized",
    )
    .await?;

    let root_certificate = first_certificate_der_from_pem(&fs::read(context.test_root)?)?;
    let nonce = fetch_nonce(context.client, context.new_nonce_url).await?;
    let body = signed_certificate_key_payload(
        certificate_key,
        Algorithm::ES384,
        valid_jwk,
        &nonce,
        context.revoke_cert_url,
        &root_certificate,
        false,
    )?;
    verify_certificate_key_rejection(
        context,
        order_id,
        body,
        StatusCode::FORBIDDEN,
        "unauthorized",
    )
    .await?;
    Ok(())
}

async fn verify_certificate_key_profile_rejections(
    context: &RevokeAcceptanceContext<'_>,
    order_id: &str,
    certificate_key: &EncodingKey,
    valid_jwk: &Value,
    certificate_der: &[u8],
) -> Result<()> {
    let nonce = fetch_nonce(context.client, context.new_nonce_url).await?;
    let body = signed_certificate_key_payload(
        certificate_key,
        Algorithm::ES384,
        valid_jwk,
        &nonce,
        context.revoke_cert_url,
        certificate_der,
        true,
    )?;
    verify_certificate_key_rejection(
        context,
        order_id,
        body,
        StatusCode::BAD_REQUEST,
        "badRevocationReason",
    )
    .await?;

    let nonce = fetch_nonce(context.client, context.new_nonce_url).await?;
    let wrong_algorithm_jwk =
        jsonwebtoken::jwk::Jwk::from_encoding_key(certificate_key, Algorithm::ES384)?;
    let body = signed_certificate_key_payload(
        context.encoding_key,
        Algorithm::ES256,
        &serde_json::to_value(wrong_algorithm_jwk)?,
        &nonce,
        context.revoke_cert_url,
        certificate_der,
        false,
    )?;
    verify_certificate_key_rejection(
        context,
        order_id,
        body,
        StatusCode::BAD_REQUEST,
        "badPublicKey",
    )
    .await?;

    let nonce = fetch_nonce(context.client, context.new_nonce_url).await?;
    let body = signed_certificate_key_raw_jwk_payload(
        certificate_key,
        Algorithm::ES384,
        &json!({"kty": "UNKNOWN", "x": "AQ"}),
        &nonce,
        context.revoke_cert_url,
        certificate_der,
        false,
    )?;
    verify_certificate_key_rejection(
        context,
        order_id,
        body,
        StatusCode::BAD_REQUEST,
        "badPublicKey",
    )
    .await?;

    let nonce = fetch_nonce(context.client, context.new_nonce_url).await?;
    let body = signed_certificate_key_raw_jwk_payload(
        certificate_key,
        Algorithm::ES384,
        &json!({"kty": "OKP", "crv": "Ed25519", "x": "AQ"}),
        &nonce,
        context.revoke_cert_url,
        certificate_der,
        false,
    )?;
    verify_certificate_key_rejection(
        context,
        order_id,
        body,
        StatusCode::BAD_REQUEST,
        "badPublicKey",
    )
    .await?;

    let nonce = fetch_nonce(context.client, context.new_nonce_url).await?;
    let body = signed_certificate_key_raw_jwk_payload(
        certificate_key,
        Algorithm::ES384,
        &json!({
            "kty": "EC",
            "crv": "P-384",
            "x": valid_jwk["x"],
            "y": valid_jwk["y"],
            "d": "AQ"
        }),
        &nonce,
        context.revoke_cert_url,
        certificate_der,
        false,
    )?;
    verify_certificate_key_rejection(
        context,
        order_id,
        body,
        StatusCode::BAD_REQUEST,
        "badPublicKey",
    )
    .await
}

async fn verify_certificate_key_nonce_and_signature_rejections(
    context: &RevokeAcceptanceContext<'_>,
    order_id: &str,
    certificate_key: &EncodingKey,
    valid_jwk: &Value,
    certificate_der: &[u8],
) -> Result<()> {
    let body = signed_certificate_key_payload(
        certificate_key,
        Algorithm::ES384,
        valid_jwk,
        "unknown-c2a-nonce",
        context.revoke_cert_url,
        certificate_der,
        false,
    )?;
    verify_certificate_key_rejection(context, order_id, body, StatusCode::BAD_REQUEST, "badNonce")
        .await?;

    let nonce = fetch_nonce(context.client, context.new_nonce_url).await?;
    let body = signed_certificate_key_payload(
        certificate_key,
        Algorithm::ES384,
        valid_jwk,
        &nonce,
        context.revoke_cert_url,
        certificate_der,
        false,
    )?;
    let mut jws: Value = serde_json::from_slice(&body)?;
    jws["signature"] = URL_SAFE_NO_PAD.encode([0u8; 96]).into();
    verify_certificate_key_rejection(
        context,
        order_id,
        serde_json::to_vec(&jws)?,
        StatusCode::UNAUTHORIZED,
        "badSignature",
    )
    .await
}

async fn verify_certificate_key_rejection(
    context: &RevokeAcceptanceContext<'_>,
    order_id: &str,
    body: Vec<u8>,
    expected_status: StatusCode,
    expected_problem_suffix: &str,
) -> Result<()> {
    let response = post_jws(context.client, context.revoke_cert_url, body).await?;
    ensure!(response.status() == expected_status);
    let problem: Value = response.json().await?;
    ensure!(problem["type"]
        .as_str()
        .is_some_and(|problem_type| { problem_type.ends_with(expected_problem_suffix) }));
    verify_revocation_counts(context.admin_pool, order_id, 0, 0).await
}

async fn revoke_with_certificate_key(
    context: &RevokeAcceptanceContext<'_>,
    certificate_key_certificate: &IssuedCertificateEvidence,
    certificate_der: &[u8],
) -> Result<()> {
    let (certificate_key, certificate_jwk) = certificate_key_material(certificate_key_certificate)?;
    let nonce = fetch_nonce(context.client, context.new_nonce_url).await?;
    let body = signed_certificate_key_payload(
        &certificate_key,
        Algorithm::ES384,
        &serde_json::to_value(certificate_jwk)?,
        &nonce,
        context.revoke_cert_url,
        certificate_der,
        false,
    )?;
    let previously_revoked = leaf_certificate_der(&context.first_certificate.certificate_pem)?;
    let (previous_digest, previous_serial) = parse_certificate_identity(&previously_revoked)?;
    let previous_snapshot =
        db::list_certificate_revocation_list_snapshot(context.admin_pool, context.trust_domain_id)
            .await?;
    let previous_entry = previous_snapshot
        .entries
        .iter()
        .find(|entry| {
            entry.certificate_sha256 == previous_digest && entry.serial_number == previous_serial
        })
        .context("C1 revocation must be present before the C2a signer starts")?;
    let config = prepare_crl_signer(
        context.signing_ca,
        certificate_der,
        &[(&previously_revoked, previous_entry.revoked_at)],
    )?;
    let signer = RunningCrlSignerProcess::start(context.signing_ca, &config).await?;
    let response = post_jws(context.client, context.revoke_cert_url, body.clone()).await?;
    ensure!(response.status() == StatusCode::OK);
    ensure!(signer.wait()?.success(), "CRL signer process failed");
    verify_signed_crl_and_snapshot(
        context,
        certificate_der,
        &certificate_key_certificate.order_id,
    )
    .await?;
    verify_revocation_counts(
        context.admin_pool,
        &certificate_key_certificate.order_id,
        1,
        1,
    )
    .await?;
    let (certificate_sha256, _) = parse_certificate_identity(certificate_der)?;
    verify_revocation_actor(
        context.admin_pool,
        &certificate_key_certificate.order_id,
        &format!("private_acme.certificate_key:{certificate_sha256}"),
    )
    .await?;
    Ok(())
}

async fn verify_certificate_key_replay(
    context: &RevokeAcceptanceContext<'_>,
    certificate_key_certificate: &IssuedCertificateEvidence,
    certificate_der: &[u8],
) -> Result<()> {
    let (certificate_key, certificate_jwk) = certificate_key_material(certificate_key_certificate)?;
    let order_id = &certificate_key_certificate.order_id;
    let nonce = fetch_nonce(context.client, context.new_nonce_url).await?;
    let body = signed_certificate_key_payload(
        &certificate_key,
        Algorithm::ES384,
        &serde_json::to_value(certificate_jwk.clone())?,
        &nonce,
        context.revoke_cert_url,
        certificate_der,
        false,
    )?;
    let response = post_jws(context.client, context.revoke_cert_url, body.clone()).await?;
    ensure!(response.status() == StatusCode::BAD_REQUEST);
    let problem: Value = response.json().await?;
    ensure!(problem["type"] == "urn:ietf:params:acme:error:alreadyRevoked");

    let response = post_jws(context.client, context.revoke_cert_url, body).await?;
    ensure!(response.status() == StatusCode::BAD_REQUEST);
    let problem: Value = response.json().await?;
    ensure!(problem["type"] == "urn:ietf:params:acme:error:badNonce");
    verify_revocation_counts(context.admin_pool, order_id, 1, 1).await
}

fn certificate_key_material(
    certificate_key_certificate: &IssuedCertificateEvidence,
) -> Result<(EncodingKey, jsonwebtoken::jwk::Jwk)> {
    let private_key_pem = fs::read(&certificate_key_certificate.client_key)?;
    let private_key = EncodingKey::from_ec_pem(&private_key_pem)?;
    let public_jwk = jsonwebtoken::jwk::Jwk::from_encoding_key(&private_key, Algorithm::ES384)?;
    Ok((private_key, public_jwk))
}

fn signed_certificate_key_payload(
    key: &EncodingKey,
    algorithm: Algorithm,
    jwk: &Value,
    nonce: &str,
    url: &str,
    certificate_der: &[u8],
    include_reason: bool,
) -> Result<Vec<u8>> {
    signed_certificate_key_raw_jwk_payload(
        key,
        algorithm,
        jwk,
        nonce,
        url,
        certificate_der,
        include_reason,
    )
}

fn signed_certificate_key_raw_jwk_payload(
    key: &EncodingKey,
    algorithm: Algorithm,
    jwk: &Value,
    nonce: &str,
    url: &str,
    certificate_der: &[u8],
    include_reason: bool,
) -> Result<Vec<u8>> {
    let mut payload = json!({"certificate": URL_SAFE_NO_PAD.encode(certificate_der)});
    if include_reason {
        payload["reason"] = json!(1);
    }
    let protected = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({
        "alg": format!("{algorithm:?}"),
        "jwk": jwk,
        "nonce": nonce,
        "url": url
    }))?);
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload)?);
    let signing_input = format!("{protected}.{payload}");
    let signature = crypto::sign(signing_input.as_bytes(), key, algorithm)?;
    Ok(serde_json::to_vec(&json!({
        "protected": protected,
        "payload": payload,
        "signature": signature
    }))?)
}
