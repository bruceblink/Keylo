use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::{crypto, Algorithm, DecodingKey};
use serde::Deserialize;
use serde_json::Value;
use x509_parser::{
    certificate::X509Certificate,
    oid_registry::{OID_EC_P256, OID_NIST_EC_P384, OID_PKCS1_RSAENCRYPTION},
    public_key::PublicKey,
};

#[derive(Debug, Clone)]
pub(crate) enum AcmeJwsKey {
    Jwk(Box<jsonwebtoken::jwk::Jwk>),
    Kid(String),
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedAcmeJws {
    pub(crate) nonce: String,
    pub(crate) url: String,
    pub(crate) key: AcmeJwsKey,
    algorithm: Algorithm,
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
    parse_acme_jws_with_profile(body, JwsProfile::Account)
}

/// Parse the wider public-key algorithm set used only by revokeCert.
/// Account and newAccount callers keep the P-256/ES256-only parser above.
pub(crate) fn parse_acme_revoke_cert_jws(body: &[u8]) -> Result<ParsedAcmeJws, AcmeJwsError> {
    parse_acme_jws_with_profile(body, JwsProfile::CertificateRevocation)
}

#[derive(Clone, Copy)]
enum JwsProfile {
    Account,
    CertificateRevocation,
}

fn parse_acme_jws_with_profile(
    body: &[u8],
    profile: JwsProfile,
) -> Result<ParsedAcmeJws, AcmeJwsError> {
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
    let algorithm = match protected.alg.as_str() {
        "ES256" => Algorithm::ES256,
        "ES384" if matches!(profile, JwsProfile::CertificateRevocation) => Algorithm::ES384,
        "RS256" if matches!(profile, JwsProfile::CertificateRevocation) => Algorithm::RS256,
        "RS384" if matches!(profile, JwsProfile::CertificateRevocation) => Algorithm::RS384,
        "RS512" if matches!(profile, JwsProfile::CertificateRevocation) => Algorithm::RS512,
        _ => return Err(AcmeJwsError::BadAlgorithm),
    };
    let key = match (protected.jwk, protected.kid, profile) {
        (Some(jwk), None, JwsProfile::Account) => AcmeJwsKey::Jwk(Box::new(public_p256_jwk(jwk)?)),
        (Some(jwk), None, JwsProfile::CertificateRevocation) => {
            AcmeJwsKey::Jwk(Box::new(public_certificate_jwk(jwk, algorithm)?))
        }
        (None, Some(kid), _) if !kid.is_empty() && algorithm == Algorithm::ES256 => {
            AcmeJwsKey::Kid(kid)
        }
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
    let signature_length_valid = match algorithm {
        Algorithm::ES256 => signature.len() == 64,
        Algorithm::ES384 => signature.len() == 96,
        Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512 => {
            (2048 / 8..=8192 / 8).contains(&signature.len())
        }
        _ => false,
    };
    if !signature_length_valid || URL_SAFE_NO_PAD.encode(&signature) != flattened.signature {
        return Err(AcmeJwsError::Malformed);
    }

    Ok(ParsedAcmeJws {
        nonce: protected.nonce,
        url: protected.url,
        key,
        algorithm,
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
        parsed.algorithm,
    )
    .map_err(|_| AcmeJwsError::BadSignature)?;
    if !verified {
        return Err(AcmeJwsError::BadSignature);
    }
    Ok(parsed.payload.clone())
}

/// Confirm that a public JWK represents the exact key encoded in certificate SPKI.
pub(crate) fn verify_certificate_jwk_matches_spki(
    jwk: &jsonwebtoken::jwk::Jwk,
    certificate: &X509Certificate<'_>,
) -> Result<(), AcmeJwsError> {
    let spki = &certificate.tbs_certificate.subject_pki;
    match (&jwk.algorithm, &spki.algorithm.algorithm, spki.parsed()) {
        (
            jsonwebtoken::jwk::AlgorithmParameters::EllipticCurve(jwk_parameters),
            ec_algorithm,
            Ok(PublicKey::EC(certificate_point)),
        ) if ec_algorithm == &x509_parser::oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY => {
            let certificate_curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|parameters| parameters.as_oid().ok())
                .ok_or(AcmeJwsError::BadPublicKey)?;
            let curve = if certificate_curve == OID_EC_P256 {
                jsonwebtoken::jwk::EllipticCurve::P256
            } else if certificate_curve == OID_NIST_EC_P384 {
                jsonwebtoken::jwk::EllipticCurve::P384
            } else {
                return Err(AcmeJwsError::BadPublicKey);
            };
            verify_ec_jwk_matches_spki(jwk_parameters, curve, certificate_point)
        }
        (
            jsonwebtoken::jwk::AlgorithmParameters::RSA(jwk_parameters),
            rsa_algorithm,
            Ok(PublicKey::RSA(certificate_key)),
        ) if rsa_algorithm == &OID_PKCS1_RSAENCRYPTION => {
            let jwk_modulus = decode_canonical_uint(&jwk_parameters.n)?;
            let jwk_exponent = decode_canonical_uint(&jwk_parameters.e)?;
            if normalize_uint(&jwk_modulus) == normalize_uint(certificate_key.modulus)
                && normalize_uint(&jwk_exponent) == normalize_uint(certificate_key.exponent)
            {
                Ok(())
            } else {
                Err(AcmeJwsError::BadPublicKey)
            }
        }
        _ => Err(AcmeJwsError::BadPublicKey),
    }
}

fn verify_ec_jwk_matches_spki(
    jwk: &jsonwebtoken::jwk::EllipticCurveKeyParameters,
    certificate_curve: jsonwebtoken::jwk::EllipticCurve,
    certificate_point: x509_parser::public_key::ECPoint<'_>,
) -> Result<(), AcmeJwsError> {
    let coordinate_length = match jwk.curve {
        jsonwebtoken::jwk::EllipticCurve::P256 => 32,
        jsonwebtoken::jwk::EllipticCurve::P384 => 48,
        _ => return Err(AcmeJwsError::BadPublicKey),
    };
    let x = decode_ec_coordinate(&jwk.x, coordinate_length)?;
    let y = decode_ec_coordinate(&jwk.y, coordinate_length)?;
    let mut uncompressed = Vec::with_capacity(1 + x.len() + y.len());
    uncompressed.push(4);
    uncompressed.extend_from_slice(&x);
    uncompressed.extend_from_slice(&y);
    let canonical_point = match jwk.curve {
        jsonwebtoken::jwk::EllipticCurve::P256 => {
            if certificate_curve != jsonwebtoken::jwk::EllipticCurve::P256 {
                return Err(AcmeJwsError::BadPublicKey);
            }
            use p256::elliptic_curve::sec1::ToSec1Point;
            let key = p256::PublicKey::from_sec1_bytes(&uncompressed)
                .map_err(|_| AcmeJwsError::BadPublicKey)?;
            key.to_sec1_point(false).as_bytes().to_vec()
        }
        jsonwebtoken::jwk::EllipticCurve::P384 => {
            if certificate_curve != jsonwebtoken::jwk::EllipticCurve::P384 {
                return Err(AcmeJwsError::BadPublicKey);
            }
            use p384::elliptic_curve::sec1::ToSec1Point;
            let key = p384::PublicKey::from_sec1_bytes(&uncompressed)
                .map_err(|_| AcmeJwsError::BadPublicKey)?;
            key.to_sec1_point(false).as_bytes().to_vec()
        }
        _ => return Err(AcmeJwsError::BadPublicKey),
    };
    if canonicalize_ec_point(jwk.curve.clone(), certificate_point.data())? == canonical_point {
        Ok(())
    } else {
        Err(AcmeJwsError::BadPublicKey)
    }
}

fn canonicalize_ec_point(
    curve: jsonwebtoken::jwk::EllipticCurve,
    encoded: &[u8],
) -> Result<Vec<u8>, AcmeJwsError> {
    match curve {
        jsonwebtoken::jwk::EllipticCurve::P256 => {
            use p256::elliptic_curve::sec1::ToSec1Point;
            p256::PublicKey::from_sec1_bytes(encoded)
                .map(|key| key.to_sec1_point(false).as_bytes().to_vec())
                .map_err(|_| AcmeJwsError::BadPublicKey)
        }
        jsonwebtoken::jwk::EllipticCurve::P384 => {
            use p384::elliptic_curve::sec1::ToSec1Point;
            p384::PublicKey::from_sec1_bytes(encoded)
                .map(|key| key.to_sec1_point(false).as_bytes().to_vec())
                .map_err(|_| AcmeJwsError::BadPublicKey)
        }
        _ => Err(AcmeJwsError::BadPublicKey),
    }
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

fn public_certificate_jwk(
    value: Value,
    algorithm: Algorithm,
) -> Result<jsonwebtoken::jwk::Jwk, AcmeJwsError> {
    let object = value.as_object().ok_or(AcmeJwsError::BadPublicKey)?;
    let kty = object
        .get("kty")
        .and_then(Value::as_str)
        .ok_or(AcmeJwsError::BadPublicKey)?;
    let permitted_fields = match kty {
        "EC" => &["kty", "crv", "x", "y", "alg", "use", "key_ops"][..],
        "RSA" => &["kty", "n", "e", "alg", "use", "key_ops"][..],
        _ => return Err(AcmeJwsError::BadPublicKey),
    };
    if object
        .keys()
        .any(|field| !permitted_fields.contains(&field.as_str()))
    {
        return Err(AcmeJwsError::BadPublicKey);
    }
    let jwk: jsonwebtoken::jwk::Jwk =
        serde_json::from_value(value).map_err(|_| AcmeJwsError::BadPublicKey)?;
    if jwk
        .common
        .public_key_use
        .as_ref()
        .is_some_and(|usage| usage != &jsonwebtoken::jwk::PublicKeyUse::Signature)
        || jwk
            .common
            .key_operations
            .as_ref()
            .is_some_and(|operations| {
                operations.len() != 1
                    || !matches!(
                        operations.first(),
                        Some(jsonwebtoken::jwk::KeyOperations::Verify)
                    )
            })
        || jwk
            .common
            .key_algorithm
            .is_some_and(|key_algorithm| key_algorithm != key_algorithm_for(algorithm))
    {
        return Err(AcmeJwsError::BadPublicKey);
    }
    match (&jwk.algorithm, algorithm) {
        (jsonwebtoken::jwk::AlgorithmParameters::EllipticCurve(parameters), Algorithm::ES256)
            if parameters.curve == jsonwebtoken::jwk::EllipticCurve::P256 =>
        {
            validate_ec_jwk(parameters, 32)?;
        }
        (jsonwebtoken::jwk::AlgorithmParameters::EllipticCurve(parameters), Algorithm::ES384)
            if parameters.curve == jsonwebtoken::jwk::EllipticCurve::P384 =>
        {
            validate_ec_jwk(parameters, 48)?;
        }
        (
            jsonwebtoken::jwk::AlgorithmParameters::RSA(parameters),
            Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512,
        ) => {
            let modulus = decode_canonical_uint(&parameters.n)?;
            let exponent = decode_canonical_uint(&parameters.e)?;
            if !(2048..=8192).contains(&bit_length(&modulus))
                || integer_as_u64(&exponent).is_none_or(|value| value < 3 || value % 2 == 0)
            {
                return Err(AcmeJwsError::BadPublicKey);
            }
        }
        _ => return Err(AcmeJwsError::BadPublicKey),
    }
    Ok(jwk)
}

fn validate_ec_jwk(
    parameters: &jsonwebtoken::jwk::EllipticCurveKeyParameters,
    coordinate_length: usize,
) -> Result<(), AcmeJwsError> {
    decode_ec_coordinate(&parameters.x, coordinate_length)?;
    decode_ec_coordinate(&parameters.y, coordinate_length)?;
    Ok(())
}

// RFC 7518 sections 6.2.1.2 and 6.2.1.3 specify fixed-width octet
// strings for EC coordinates, unlike RSA Base64urlUInt (section 6.3).
fn decode_ec_coordinate(encoded: &str, coordinate_length: usize) -> Result<Vec<u8>, AcmeJwsError> {
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| AcmeJwsError::BadPublicKey)?;
    if decoded.len() != coordinate_length || URL_SAFE_NO_PAD.encode(&decoded) != encoded {
        return Err(AcmeJwsError::BadPublicKey);
    }
    Ok(decoded)
}

fn key_algorithm_for(algorithm: Algorithm) -> jsonwebtoken::jwk::KeyAlgorithm {
    match algorithm {
        Algorithm::ES256 => jsonwebtoken::jwk::KeyAlgorithm::ES256,
        Algorithm::ES384 => jsonwebtoken::jwk::KeyAlgorithm::ES384,
        Algorithm::RS256 => jsonwebtoken::jwk::KeyAlgorithm::RS256,
        Algorithm::RS384 => jsonwebtoken::jwk::KeyAlgorithm::RS384,
        Algorithm::RS512 => jsonwebtoken::jwk::KeyAlgorithm::RS512,
        _ => jsonwebtoken::jwk::KeyAlgorithm::UNKNOWN_ALGORITHM,
    }
}

fn decode_canonical_uint(encoded: &str) -> Result<Vec<u8>, AcmeJwsError> {
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| AcmeJwsError::BadPublicKey)?;
    if decoded.is_empty() || decoded[0] == 0 || URL_SAFE_NO_PAD.encode(&decoded) != encoded {
        return Err(AcmeJwsError::BadPublicKey);
    }
    Ok(decoded)
}

fn normalize_uint(bytes: &[u8]) -> &[u8] {
    bytes
        .iter()
        .position(|byte| *byte != 0)
        .map_or(&bytes[bytes.len()..], |index| &bytes[index..])
}

fn bit_length(value: &[u8]) -> usize {
    value.len() * 8 - value[0].leading_zeros() as usize
}

fn integer_as_u64(value: &[u8]) -> Option<u64> {
    if value.len() > 8 {
        return None;
    }
    Some(
        value
            .iter()
            .fold(0u64, |number, byte| (number << 8) | u64::from(*byte)),
    )
}

#[cfg(test)]
#[path = "jws_tests.rs"]
mod tests;
