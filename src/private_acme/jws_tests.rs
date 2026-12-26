use super::{parse_acme_jws, verify_acme_jws, verify_acme_jws_payload, AcmeJwsError};
#[cfg(unix)]
use super::{parse_acme_revoke_cert_jws, verify_certificate_jwk_matches_spki};
#[cfg(unix)]
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
#[cfg(unix)]
use jsonwebtoken::crypto;
use jsonwebtoken::{jwk::Jwk, Algorithm, EncodingKey};
use serde_json::json;
#[cfg(unix)]
use serde_json::Value;
use x509_parser::prelude::FromDer;

fn p256_key() -> (EncodingKey, Jwk) {
    let (_, private_key) = instant_acme::Key::generate_pkcs8().unwrap();
    let encoding_key = EncodingKey::from_ec_der(private_key.secret_pkcs8_der());
    let public_key = Jwk::from_encoding_key(&encoding_key, Algorithm::ES256).unwrap();
    (encoding_key, public_key)
}

#[test]
fn post_as_get_verifies_an_exactly_empty_payload() {
    let (encoding_key, public_key) = p256_key();
    let body = signed_jws(
        &encoding_key,
        &json!({
            "alg": "ES256",
            "kid": "https://localhost/acme/account/test-account",
            "nonce": "test-nonce",
            "url": "https://localhost/acme/order/test-order"
        }),
        b"",
        Algorithm::ES256,
    );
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
    let (encoding_key, public_key) = p256_key();
    let body = signed_jws(
        &encoding_key,
        &json!({
            "alg": "ES256",
            "kid": "https://localhost/acme/account/test-account",
            "nonce": "test-nonce",
            "url": "https://localhost/acme/challenge/test-challenge"
        }),
        b"{}",
        Algorithm::ES256,
    );
    let parsed = parse_acme_jws(&body).unwrap();

    assert_eq!(
        verify_acme_jws_payload(&parsed, &public_key).unwrap(),
        b"{}"
    );
    assert_eq!(verify_acme_jws(&parsed, &public_key).unwrap(), json!({}));
}

#[cfg(unix)]
#[test]
fn revoke_cert_allowed_algorithms_verify_signature_and_exact_spki() {
    let temporary_directory = TestKeyDirectory::new();
    let profiles = [
        ("p256", KeyKind::Ec("P-256"), &[Algorithm::ES256][..]),
        ("p384", KeyKind::Ec("P-384"), &[Algorithm::ES384][..]),
        (
            "rsa",
            KeyKind::Rsa,
            &[Algorithm::RS256, Algorithm::RS384, Algorithm::RS512][..],
        ),
    ];

    for (name, kind, algorithms) in profiles {
        let (encoding_key, certificate_der) =
            temporary_directory.create_key_and_certificate(name, kind);
        let (_, certificate) =
            x509_parser::certificate::X509Certificate::from_der(&certificate_der)
                .expect("generated certificate must parse");
        for algorithm in algorithms {
            let public_jwk = Jwk::from_encoding_key(&encoding_key, *algorithm).unwrap();
            let body = signed_jws(
                &encoding_key,
                &json!({
                    "alg": format!("{algorithm:?}"),
                    "jwk": public_jwk,
                    "nonce": "profile-nonce",
                    "url": "https://localhost/acme/revoke-cert"
                }),
                b"{}",
                *algorithm,
            );
            let parsed = parse_acme_revoke_cert_jws(&body).unwrap();
            assert_eq!(
                verify_acme_jws_payload(&parsed, &public_jwk).unwrap(),
                b"{}"
            );
            verify_certificate_jwk_matches_spki(&public_jwk, &certificate).unwrap();
            if *algorithm == Algorithm::ES256 {
                assert!(parse_acme_jws(&body).is_ok());
            } else {
                assert!(matches!(
                    parse_acme_jws(&body),
                    Err(AcmeJwsError::BadAlgorithm)
                ));
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn revoke_cert_rejects_mismatched_keys_algorithms_and_unsupported_jwks() {
    let temporary_directory = TestKeyDirectory::new();
    let (p256_encoding_key, p256_certificate) =
        temporary_directory.create_key_and_certificate("p256", KeyKind::Ec("P-256"));
    let (p384_encoding_key, p384_certificate) =
        temporary_directory.create_key_and_certificate("p384", KeyKind::Ec("P-384"));
    let p256_jwk = Jwk::from_encoding_key(&p256_encoding_key, Algorithm::ES256).unwrap();
    let p384_jwk = Jwk::from_encoding_key(&p384_encoding_key, Algorithm::ES384).unwrap();
    let (_, p384_certificate) =
        x509_parser::certificate::X509Certificate::from_der(&p384_certificate).unwrap();

    assert!(verify_certificate_jwk_matches_spki(&p256_jwk, &p384_certificate).is_err());
    assert!(matches!(
        parse_acme_revoke_cert_jws(&signed_jws(
            &p256_encoding_key,
            &json!({
                "alg": "ES384",
                "jwk": p256_jwk,
                "nonce": "bad-alg-nonce",
                "url": "https://localhost/acme/revoke-cert"
            }),
            b"{}",
            Algorithm::ES256,
        )),
        Err(AcmeJwsError::BadPublicKey)
    ));
    assert!(matches!(
        parse_acme_revoke_cert_jws(&signed_jws(
            &p256_encoding_key,
            &json!({
                "alg": "ES256",
                "jwk": {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": "AQ"
                },
                "nonce": "unknown-key-type",
                "url": "https://localhost/acme/revoke-cert"
            }),
            b"{}",
            Algorithm::ES256,
        )),
        Err(AcmeJwsError::BadPublicKey)
    ));
    assert!(matches!(
        parse_acme_revoke_cert_jws(&signed_jws(
            &p384_encoding_key,
            &json!({
                "alg": "ES384",
                "jwk": {
                    "kty": "EC",
                    "crv": "P-384",
                    "x": "AQ",
                    "y": "AQ",
                    "d": "AQ"
                },
                "nonce": "private-jwk",
                "url": "https://localhost/acme/revoke-cert"
            }),
            b"{}",
            Algorithm::ES384,
        )),
        Err(AcmeJwsError::BadPublicKey)
    ));

    let valid_body = signed_jws(
        &p384_encoding_key,
        &json!({
            "alg": "ES384",
            "jwk": p384_jwk,
            "nonce": "bad-signature-nonce",
            "url": "https://localhost/acme/revoke-cert"
        }),
        b"{}",
        Algorithm::ES384,
    );
    let mut invalid_signature: Value = serde_json::from_slice(&valid_body).unwrap();
    invalid_signature["signature"] = URL_SAFE_NO_PAD.encode([0u8; 96]).into();
    let parsed =
        parse_acme_revoke_cert_jws(&serde_json::to_vec(&invalid_signature).unwrap()).unwrap();
    let public_jwk = match parsed.key.clone() {
        super::AcmeJwsKey::Jwk(jwk) => jwk,
        super::AcmeJwsKey::Kid(_) => unreachable!(),
    };
    assert!(matches!(
        verify_acme_jws_payload(&parsed, &public_jwk),
        Err(AcmeJwsError::BadSignature)
    ));

    let (_, p256_certificate) =
        x509_parser::certificate::X509Certificate::from_der(&p256_certificate).unwrap();
    verify_certificate_jwk_matches_spki(&public_jwk, &p256_certificate).unwrap_err();
}

#[cfg(unix)]
fn signed_jws(
    encoding_key: &EncodingKey,
    protected: &Value,
    payload: &[u8],
    algorithm: Algorithm,
) -> Vec<u8> {
    let protected = URL_SAFE_NO_PAD.encode(serde_json::to_vec(protected).unwrap());
    let payload = URL_SAFE_NO_PAD.encode(payload);
    let signing_input = format!("{protected}.{payload}");
    let signature = crypto::sign(signing_input.as_bytes(), encoding_key, algorithm).unwrap();
    serde_json::to_vec(&json!({
        "protected": protected,
        "payload": payload,
        "signature": signature
    }))
    .unwrap()
}

#[cfg(unix)]
#[derive(Clone, Copy)]
enum KeyKind {
    Ec(&'static str),
    Rsa,
}

#[cfg(unix)]
struct TestKeyDirectory(std::path::PathBuf);

#[cfg(unix)]
impl TestKeyDirectory {
    fn new() -> Self {
        use std::{fs, os::unix::fs::PermissionsExt};
        let directory = std::env::temp_dir().join(format!(
            "keylo-revoke-jwk-test-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        Self(directory)
    }

    fn create_key_and_certificate(&self, name: &str, kind: KeyKind) -> (EncodingKey, Vec<u8>) {
        use std::{
            fs,
            os::unix::fs::PermissionsExt,
            process::{Command, Stdio},
        };
        let key_path = self.0.join(format!("{name}.key.pem"));
        let certificate_path = self.0.join(format!("{name}.cert.pem"));
        let mut command = Command::new("openssl");
        command.arg("genpkey");
        match kind {
            KeyKind::Ec(curve) => {
                command.args([
                    "-algorithm",
                    "EC",
                    "-pkeyopt",
                    &format!("ec_paramgen_curve:{curve}"),
                ]);
            }
            KeyKind::Rsa => {
                command.args(["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]);
            }
        }
        assert!(command
            .arg("-out")
            .arg(&key_path)
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success());
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Command::new("openssl")
            .args(["req", "-x509", "-new", "-key"])
            .arg(&key_path)
            .args(["-out"])
            .arg(&certificate_path)
            .args(["-days", "1", "-subj", "/CN=Keylo revoke JWK test"])
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success());
        let certificate_der = Command::new("openssl")
            .args(["x509", "-in"])
            .arg(&certificate_path)
            .args(["-outform", "DER"])
            .output()
            .unwrap();
        assert!(certificate_der.status.success());
        let key_pem = fs::read(key_path).unwrap();
        let encoding_key = match kind {
            KeyKind::Ec(_) => EncodingKey::from_ec_pem(&key_pem).unwrap(),
            KeyKind::Rsa => EncodingKey::from_rsa_pem(&key_pem).unwrap(),
        };
        (encoding_key, certificate_der.stdout)
    }
}

#[cfg(unix)]
impl Drop for TestKeyDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// RFC 7518 section 6.2.1 requires full-length EC coordinates, including
// significant leading zero octets. Fixed synthetic scalars produce those
// points deterministically; they are never used outside this test.
#[cfg(unix)]
#[test]
fn revoke_cert_accepts_fixed_width_ec_coordinates_with_leading_zero() {
    use p256::pkcs8::EncodePrivateKey;

    for (algorithm, scalar, width, field) in [
        (Algorithm::ES256, 43u16, 32, "y"),
        (Algorithm::ES256, 379u16, 32, "x"),
        (Algorithm::ES384, 176u16, 48, "y"),
        (Algorithm::ES384, 197u16, 48, "x"),
    ] {
        let der = match algorithm {
            Algorithm::ES256 => {
                let mut bytes = [0; 32];
                bytes[30..].copy_from_slice(&scalar.to_be_bytes());
                p256::SecretKey::from_slice(&bytes)
                    .unwrap()
                    .to_pkcs8_der()
                    .unwrap()
            }
            Algorithm::ES384 => {
                let mut bytes = [0; 48];
                bytes[46..].copy_from_slice(&scalar.to_be_bytes());
                p384::SecretKey::from_slice(&bytes)
                    .unwrap()
                    .to_pkcs8_der()
                    .unwrap()
            }
            _ => unreachable!(),
        };
        let der = der.as_bytes();
        let private = EncodingKey::from_ec_der(der);
        let public = Jwk::from_encoding_key(&private, algorithm).unwrap();
        let json = serde_json::to_value(&public).unwrap();
        let coordinate = URL_SAFE_NO_PAD
            .decode(json[field].as_str().unwrap())
            .unwrap();
        assert_eq!(coordinate.len(), width);
        assert_eq!(coordinate[0], 0);
        let header = |jwk| json!({"alg": format!("{algorithm:?}"),"jwk":jwk,"nonce":"fixed","url":"https://localhost/acme/revoke-cert"});
        let body = signed_jws(&private, &header(json.clone()), b"{}", algorithm);
        let parsed = parse_acme_revoke_cert_jws(&body).expect("valid fixed-width EC coordinates");
        assert_eq!(verify_acme_jws_payload(&parsed, &public).unwrap(), b"{}");
        let certificate_der = fixed_ec_certificate(der);
        let (_, certificate) =
            x509_parser::certificate::X509Certificate::from_der(&certificate_der).unwrap();
        verify_certificate_jwk_matches_spki(&public, &certificate)
            .expect("same fixed-width EC point");
        let mut truncated = json.clone();
        truncated[field] = json!(URL_SAFE_NO_PAD.encode(&coordinate[1..]));
        assert!(matches!(
            parse_acme_revoke_cert_jws(&signed_jws(&private, &header(truncated), b"{}", algorithm)),
            Err(AcmeJwsError::BadPublicKey)
        ));
        let mut padded = json;
        padded[field] = json!(URL_SAFE_NO_PAD.encode([&[0], &coordinate[..]].concat()));
        assert!(matches!(
            parse_acme_revoke_cert_jws(&signed_jws(&private, &header(padded), b"{}", algorithm)),
            Err(AcmeJwsError::BadPublicKey)
        ));
    }
}

#[cfg(unix)]
fn fixed_ec_certificate(der: &[u8]) -> Vec<u8> {
    use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt, process::Command};
    let directory = TestKeyDirectory::new();
    let path = directory.0.join("fixed-test-key.der");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap()
        .write_all(der)
        .unwrap();
    let certificate = Command::new("openssl")
        .args(["req", "-x509", "-new", "-keyform", "DER", "-key"])
        .arg(&path)
        .args([
            "-outform",
            "DER",
            "-days",
            "1",
            "-subj",
            "/CN=Keylo fixed EC coordinate test",
        ])
        .output()
        .unwrap();
    assert!(
        certificate.status.success(),
        "synthetic certificate generation failed"
    );
    certificate.stdout
}
