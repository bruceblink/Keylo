use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::{
    jws::{self, Jws},
    Algorithm, DecodingKey, Validation,
};
use serde::Deserialize;
use serde_json::Value;
use std::marker::PhantomData;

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
    jws: Jws<Value>,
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
        jws: Jws {
            protected: flattened.protected,
            payload: flattened.payload,
            signature: flattened.signature,
            _pd: PhantomData,
        },
    })
}

pub(crate) fn verify_acme_jws(
    parsed: &ParsedAcmeJws,
    public_key: &jsonwebtoken::jwk::Jwk,
) -> Result<Value, AcmeJwsError> {
    let decoding_key = DecodingKey::from_jwk(public_key).map_err(|_| AcmeJwsError::BadPublicKey)?;
    let mut validation = Validation::new(Algorithm::ES256);
    validation.required_spec_claims.clear();
    validation.validate_exp = false;
    validation.validate_aud = false;
    jws::decode(&parsed.jws, &decoding_key, &validation)
        .map(|data| data.claims)
        .map_err(|_| AcmeJwsError::BadSignature)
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
