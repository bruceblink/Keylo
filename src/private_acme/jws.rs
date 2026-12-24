use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::{crypto, Algorithm, DecodingKey};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Clone)]
pub(crate) enum AcmeJwsKey {
    Jwk(Box<jsonwebtoken::jwk::Jwk>),
    Kid(String),
}

#[derive(Debug)]
pub(crate) struct ParsedAcmeJws {
    pub(crate) nonce: String,
    pub(crate) url: String,
    pub(crate) key: AcmeJwsKey,
    protected: String,
    payload_segment: String,
    payload: Vec<u8>,
    signature: String,
}

#[derive(Debug)]
pub(crate) enum AcmeJwsError {
    Malformed,
    BadAlgorithm,
    BadPublicKey,
    BadSignature,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FlattenedJws {
    protected: String,
    payload: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtectedHeader {
    alg: String,
    nonce: String,
    url: String,
    #[serde(rename = "typ")]
    _typ: Option<String>,
    jwk: Option<Value>,
    kid: Option<String>,
}

pub(crate) fn parse_acme_jws(body: &[u8]) -> Result<ParsedAcmeJws, AcmeJwsError> {
    let flattened: FlattenedJws =
        serde_json::from_slice(body).map_err(|_| AcmeJwsError::Malformed)?;
    let protected_bytes = URL_SAFE_NO_PAD
        .decode(&flattened.protected)
        .map_err(|_| AcmeJwsError::Malformed)?;
    if URL_SAFE_NO_PAD.encode(&protected_bytes) != flattened.protected {
        return Err(AcmeJwsError::Malformed);
    }
    let protected: ProtectedHeader =
        serde_json::from_slice(&protected_bytes).map_err(|_| AcmeJwsError::Malformed)?;
    if protected.alg != "ES256" {
        return Err(AcmeJwsError::BadAlgorithm);
    }
    let key = match (protected.jwk, protected.kid) {
        (Some(jwk), None) => AcmeJwsKey::Jwk(Box::new(public_p256_jwk(jwk)?)),
        (None, Some(kid)) if !kid.is_empty() => AcmeJwsKey::Kid(kid),
        _ => return Err(AcmeJwsError::Malformed),
    };
    let payload = URL_SAFE_NO_PAD
        .decode(&flattened.payload)
        .map_err(|_| AcmeJwsError::Malformed)?;
    if URL_SAFE_NO_PAD.encode(&payload) != flattened.payload {
        return Err(AcmeJwsError::Malformed);
    }
    let signature = URL_SAFE_NO_PAD
        .decode(&flattened.signature)
        .map_err(|_| AcmeJwsError::Malformed)?;
    if signature.len() != 64 || URL_SAFE_NO_PAD.encode(&signature) != flattened.signature {
        return Err(AcmeJwsError::Malformed);
    }

    Ok(ParsedAcmeJws {
        nonce: protected.nonce,
        url: protected.url,
        key,
        protected: flattened.protected,
        payload_segment: flattened.payload,
        payload,
        signature: flattened.signature,
    })
}

pub(crate) fn verify_acme_jws(
    parsed: &ParsedAcmeJws,
    public_key: &jsonwebtoken::jwk::Jwk,
) -> Result<Value, AcmeJwsError> {
    let payload = verify_acme_jws_payload(parsed, public_key)?;
    serde_json::from_slice(&payload).map_err(|_| AcmeJwsError::Malformed)
}

/// Verify the original Flattened JWS signing input and return its exact payload bytes.
///
/// ACME POST-as-GET uses an empty payload. Keep it empty when verifying the
/// signature instead of decoding it as JSON or substituting an empty object.
pub(crate) fn verify_acme_jws_payload(
    parsed: &ParsedAcmeJws,
    public_key: &jsonwebtoken::jwk::Jwk,
) -> Result<Vec<u8>, AcmeJwsError> {
    let decoding_key = DecodingKey::from_jwk(public_key).map_err(|_| AcmeJwsError::BadPublicKey)?;
    let signing_input = format!("{}.{}", parsed.protected, parsed.payload_segment);
    let verified = crypto::verify(
        &parsed.signature,
        signing_input.as_bytes(),
        &decoding_key,
        Algorithm::ES256,
    )
    .map_err(|_| AcmeJwsError::BadSignature)?;
    if !verified {
        return Err(AcmeJwsError::BadSignature);
    }
    Ok(parsed.payload.clone())
}

fn public_p256_jwk(value: Value) -> Result<jsonwebtoken::jwk::Jwk, AcmeJwsError> {
    let object = value.as_object().ok_or(AcmeJwsError::BadPublicKey)?;
    if object.keys().any(|field| {
        !matches!(
            field.as_str(),
            "kty" | "crv" | "x" | "y" | "alg" | "use" | "key_ops"
        )
    }) {
        return Err(AcmeJwsError::BadPublicKey);
    }
    let jwk: jsonwebtoken::jwk::Jwk =
        serde_json::from_value(value).map_err(|_| AcmeJwsError::BadPublicKey)?;
    let jsonwebtoken::jwk::AlgorithmParameters::EllipticCurve(parameters) = &jwk.algorithm else {
        return Err(AcmeJwsError::BadPublicKey);
    };
    if parameters.curve != jsonwebtoken::jwk::EllipticCurve::P256
        || jwk
            .common
            .key_algorithm
            .is_some_and(|algorithm| algorithm != jsonwebtoken::jwk::KeyAlgorithm::ES256)
        || jwk
            .common
            .public_key_use
            .as_ref()
            .is_some_and(|usage| usage != &jsonwebtoken::jwk::PublicKeyUse::Signature)
        || jwk
            .common
            .key_operations
            .as_ref()
            .is_some_and(|operations| {
                !operations.contains(&jsonwebtoken::jwk::KeyOperations::Verify)
                    || operations.contains(&jsonwebtoken::jwk::KeyOperations::Sign)
            })
    {
        return Err(AcmeJwsError::BadPublicKey);
    }
    Ok(jwk)
}

#[cfg(test)]
mod tests {
    use super::{parse_acme_jws, verify_acme_jws, verify_acme_jws_payload, AcmeJwsError};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use jsonwebtoken::{crypto, jwk::Jwk, Algorithm, EncodingKey};
    use serde_json::json;

    fn test_key() -> (EncodingKey, Jwk) {
        let (_, private_key) = instant_acme::Key::generate_pkcs8().unwrap();
        let encoding_key = EncodingKey::from_ec_der(private_key.secret_pkcs8_der());
        let public_key = Jwk::from_encoding_key(&encoding_key, Algorithm::ES256).unwrap();
        (encoding_key, public_key)
    }

    #[test]
    fn post_as_get_verifies_an_exactly_empty_payload() {
        let (encoding_key, public_key) = test_key();
        let protected = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "alg": "ES256",
                "kid": "https://localhost/acme/account/test-account",
                "nonce": "test-nonce",
                "url": "https://localhost/acme/order/test-order"
            }))
            .unwrap(),
        );
        let signing_input = format!("{protected}.");
        let signature =
            crypto::sign(signing_input.as_bytes(), &encoding_key, Algorithm::ES256).unwrap();
        let body = serde_json::to_vec(&json!({
            "protected": protected,
            "payload": "",
            "signature": signature
        }))
        .unwrap();
        let parsed = parse_acme_jws(&body).unwrap();

        assert!(verify_acme_jws_payload(&parsed, &public_key)
            .unwrap()
            .is_empty());
        assert!(matches!(
            verify_acme_jws(&parsed, &public_key),
            Err(AcmeJwsError::Malformed)
        ));
    }

    #[test]
    fn json_payload_verification_preserves_the_signed_json_bytes() {
        let (encoding_key, public_key) = test_key();
        let protected = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "alg": "ES256",
                "kid": "https://localhost/acme/account/test-account",
                "nonce": "test-nonce",
                "url": "https://localhost/acme/challenge/test-challenge"
            }))
            .unwrap(),
        );
        let payload = URL_SAFE_NO_PAD.encode(b"{}");
        let signing_input = format!("{protected}.{payload}");
        let signature =
            crypto::sign(signing_input.as_bytes(), &encoding_key, Algorithm::ES256).unwrap();
        let body = serde_json::to_vec(&json!({
            "protected": protected,
            "payload": payload,
            "signature": signature
        }))
        .unwrap();
        let parsed = parse_acme_jws(&body).unwrap();

        assert_eq!(
            verify_acme_jws_payload(&parsed, &public_key).unwrap(),
            b"{}"
        );
        assert_eq!(verify_acme_jws(&parsed, &public_key).unwrap(), json!({}));
    }
}
