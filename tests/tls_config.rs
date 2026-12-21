use keylo::tls::{TlsConfig, TlsConfigError, TlsSettings};
use std::{
    ffi::OsString,
    fs,
    path::PathBuf,
    process::{Command, Stdio},
    sync::{Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

const TLS_ENV_NAMES: &[&str] = &[
    "TLS_ENABLED",
    "TLS_CERT_PATH",
    "TLS_KEY_PATH",
    "TLS_PROTOCOL",
];

static ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

struct EnvironmentGuard {
    values: Vec<(&'static str, Option<OsString>)>,
}

impl EnvironmentGuard {
    fn new() -> Self {
        Self {
            values: TLS_ENV_NAMES
                .iter()
                .map(|name| (*name, std::env::var_os(name)))
                .collect(),
        }
    }
}

impl Drop for EnvironmentGuard {
    fn drop(&mut self) {
        for (name, value) in &self.values {
            if let Some(value) = value {
                std::env::set_var(name, value);
            } else {
                std::env::remove_var(name);
            }
        }
    }
}

struct FixtureDirectory {
    path: PathBuf,
}

impl FixtureDirectory {
    fn new() -> Self {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after the Unix epoch")
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("keylo-tls-config-{}-{suffix}", std::process::id()));
        fs::create_dir(&path).expect("create TLS test directory");
        Self { path }
    }

    fn generate_certificate(&self, name: &str) -> (PathBuf, PathBuf) {
        let certificate = self.path.join(format!("{name}.crt.pem"));
        let private_key = self.path.join(format!("{name}.key.pem"));
        let status = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-sha256",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-keyout",
                private_key.to_str().expect("temporary key path is UTF-8"),
                "-out",
                certificate
                    .to_str()
                    .expect("temporary certificate path is UTF-8"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("OpenSSL is required for the synthetic TLS certificate test");
        assert!(
            status.success(),
            "OpenSSL failed to generate TLS test material"
        );
        (certificate, private_key)
    }
}

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn environment_lock() -> std::sync::MutexGuard<'static, ()> {
    ENV_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .expect("TLS environment lock must not be poisoned")
}

#[test]
fn tls_disabled_by_default_keeps_existing_plain_path() {
    let _lock = environment_lock();
    let _environment = EnvironmentGuard::new();
    std::env::remove_var("TLS_ENABLED");
    std::env::set_var("TLS_CERT_PATH", "/path/that/does/not/exist");
    std::env::set_var("TLS_KEY_PATH", "/path/that/does/not/exist");

    let settings = TlsSettings::from_env().expect("TLS must be disabled by default");
    let config = TlsConfig::from_env().expect("disabled TLS must not read certificate files");

    assert!(!settings.enabled);
    assert!(!config.is_enabled());
    assert!(config.server_config().is_none());
}

#[test]
fn enabled_environment_requires_certificate_and_key_paths() {
    let _lock = environment_lock();
    let _environment = EnvironmentGuard::new();
    std::env::set_var("TLS_ENABLED", "true");
    std::env::remove_var("TLS_CERT_PATH");
    std::env::remove_var("TLS_KEY_PATH");

    let error = TlsSettings::from_env().expect_err("missing certificate path must fail closed");
    assert_eq!(
        error,
        TlsConfigError::MissingSetting {
            name: "TLS_CERT_PATH"
        }
    );
}

#[test]
fn invalid_enabled_setting_is_rejected() {
    let _lock = environment_lock();
    let _environment = EnvironmentGuard::new();
    std::env::set_var("TLS_ENABLED", "sometimes");

    let error = TlsSettings::from_env().expect_err("invalid TLS_ENABLED must fail closed");
    assert_eq!(
        error,
        TlsConfigError::InvalidBoolean {
            name: "TLS_ENABLED",
            value: "sometimes".to_string(),
        }
    );
}

#[test]
fn enabled_missing_certificate_file_is_rejected() {
    let _lock = environment_lock();
    let _environment = EnvironmentGuard::new();
    std::env::set_var("TLS_ENABLED", "true");
    std::env::set_var("TLS_CERT_PATH", "/path/that/does/not/exist/certificate.pem");
    std::env::set_var("TLS_KEY_PATH", "/path/that/does/not/exist/private-key.pem");

    let error = TlsConfig::from_env().expect_err("missing certificate file must fail closed");
    assert!(matches!(
        error,
        TlsConfigError::ReadFile {
            name: "TLS_CERT_PATH",
            ..
        }
    ));
}

#[test]
fn empty_certificate_or_key_is_rejected() {
    let fixture = FixtureDirectory::new();
    let certificate = fixture.path.join("empty.crt.pem");
    let key = fixture.path.join("empty.key.pem");
    fs::write(&certificate, []).expect("write empty certificate");
    fs::write(&key, []).expect("write empty key");

    let error = TlsConfig::from_settings(TlsSettings::enabled(&certificate, &key))
        .expect_err("empty certificate must fail closed");
    assert_eq!(
        error,
        TlsConfigError::EmptyFile {
            name: "TLS_CERT_PATH",
            path: certificate.clone(),
        }
    );

    let (_, valid_key) = fixture.generate_certificate("valid");
    let error = TlsConfig::from_settings(TlsSettings::enabled(&certificate, &valid_key))
        .expect_err("empty certificate must remain rejected");
    assert!(matches!(
        error,
        TlsConfigError::EmptyFile {
            name: "TLS_CERT_PATH",
            ..
        }
    ));

    let (valid_certificate, _) = fixture.generate_certificate("valid-key");
    let error = TlsConfig::from_settings(TlsSettings::enabled(&valid_certificate, &key))
        .expect_err("empty private key must fail closed");
    assert_eq!(
        error,
        TlsConfigError::EmptyFile {
            name: "TLS_KEY_PATH",
            path: key,
        }
    );
}

#[test]
fn invalid_certificate_and_protocol_are_rejected() {
    let fixture = FixtureDirectory::new();
    let (_, private_key) = fixture.generate_certificate("valid");
    let certificate = fixture.path.join("invalid.crt.pem");
    fs::write(
        &certificate,
        b"-----BEGIN CERTIFICATE-----\nnot-base64\n-----END CERTIFICATE-----\n",
    )
    .expect("write invalid certificate");

    let error = TlsConfig::from_settings(TlsSettings::enabled(&certificate, &private_key))
        .expect_err("invalid certificate must fail closed");
    assert!(matches!(error, TlsConfigError::InvalidCertificate { .. }));

    let (valid_certificate, valid_key) = fixture.generate_certificate("protocol");
    let mut settings = TlsSettings::enabled(valid_certificate, valid_key);
    settings.protocol = "tls1.2".to_string();
    let error = TlsConfig::from_settings(settings).expect_err("TLS 1.2 must not be enabled");
    assert_eq!(
        error,
        TlsConfigError::InvalidProtocol {
            value: "tls1.2".to_string()
        }
    );
}

#[test]
fn certificate_and_key_mismatch_is_rejected() {
    let fixture = FixtureDirectory::new();
    let (certificate, _) = fixture.generate_certificate("certificate");
    let (_, private_key) = fixture.generate_certificate("other-key");

    let error = TlsConfig::from_settings(TlsSettings::enabled(certificate, private_key))
        .expect_err("certificate and key mismatch must fail closed");
    assert!(matches!(
        error,
        TlsConfigError::InvalidCertificateKeyPair { .. }
    ));
}

#[test]
fn valid_synthetic_certificate_builds_tls13_server_config() {
    let fixture = FixtureDirectory::new();
    let (certificate, private_key) = fixture.generate_certificate("valid");

    let config = TlsConfig::from_settings(TlsSettings::enabled(certificate, private_key))
        .expect("valid synthetic certificate and key must build a server config");

    assert!(config.is_enabled());
    assert!(config.server_config().is_some());
    assert_eq!(config.settings().protocol, "tls1.3");
}
