//! Persist one private source of deployment secrets and copy only the files
//! needed by each service into its own volume.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rsa::rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    jwt_private: String,
    jwt_public: String,
    mfa: String,
    installation: String,
    migrator: DatabaseSecret,
    runtime: DatabaseSecret,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DatabaseSecret {
    password: String,
    key: String,
    encrypted: String,
}

impl DatabaseSecret {
    fn generate() -> Result<Self> {
        let password = random_key();
        let key = random_key();
        let cipher = Aes256Gcm::new_from_slice(&STANDARD.decode(&key)?)
            .map_err(|_| anyhow::anyhow!("Could not initialize secret encryption"))?;
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), password.as_bytes())
            .map_err(|_| anyhow::anyhow!("Could not encrypt database password"))?;
        let encrypted = format!(
            "secret:v1:aes-256-gcm:{}:{}",
            STANDARD.encode(nonce),
            STANDARD.encode(ciphertext)
        );
        Ok(Self {
            password,
            key,
            encrypted,
        })
    }
}

impl Bundle {
    fn generate() -> Result<Self> {
        let (jwt_private, jwt_public) =
            keylo::config::generate_rsa_key_pair().map_err(anyhow::Error::msg)?;
        Ok(Self {
            jwt_private,
            jwt_public,
            mfa: random_key(),
            installation: random_key(),
            migrator: DatabaseSecret::generate()?,
            runtime: DatabaseSecret::generate()?,
        })
    }

    fn files(&self, root: &Path) -> Vec<(PathBuf, &str)> {
        vec![
            (root.join("backend/jwt-private.pem"), &self.jwt_private),
            (root.join("backend/jwt-public.pem"), &self.jwt_public),
            (root.join("backend/mfa-key"), &self.mfa),
            (
                root.join("install/installation-credential"),
                &self.installation,
            ),
            (root.join("migrator/password"), &self.migrator.password),
            (root.join("migrator/password.key"), &self.migrator.key),
            (root.join("migrator/password.enc"), &self.migrator.encrypted),
            (
                root.join("migrator/runtime-password"),
                &self.runtime.password,
            ),
            (root.join("runtime/password.key"), &self.runtime.key),
            (root.join("runtime/password.enc"), &self.runtime.encrypted),
        ]
    }
}

fn random_key() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    STANDARD.encode(bytes)
}

/// A committed source bundle is never replaced. Interrupted copies can be
/// restored from it, and conflicting files stop startup for manual recovery.
pub fn bootstrap() -> Result<()> {
    bootstrap_at(Path::new("/secrets"))?;
    println!("Deployment secret files are ready");
    Ok(())
}

fn bootstrap_at(root: &Path) -> Result<()> {
    let source = root.join("source/bundle.json");
    let bundle = if source.exists() {
        let content = fs::read(&source).context("Could not read deployment secret backup")?;
        serde_json::from_slice::<Bundle>(&content)
            .map_err(|_| anyhow::anyhow!("Invalid deployment secret backup; restore it"))?
    } else {
        for directory in ["backend", "install", "migrator", "runtime"] {
            let path = root.join(directory);
            if path.exists() && fs::read_dir(path)?.next().is_some() {
                anyhow::bail!(
                    "Deployment secrets exist without their source; restore the source backup"
                );
            }
        }
        let bundle = Bundle::generate()?;
        write_atomic(&source, &serde_json::to_vec(&bundle)?)?;
        bundle
    };
    for (path, value) in bundle.files(root) {
        if path.exists() {
            let current = fs::read_to_string(&path).context("Could not read deployment secret")?;
            anyhow::ensure!(
                current == value,
                "Deployment secret differs from its source; restore matching backups"
            );
        } else {
            write_atomic(&path, value.as_bytes())?;
        }
    }
    Ok(())
}

fn write_atomic(path: &Path, value: &[u8]) -> Result<()> {
    let parent = path.parent().context("Missing secret directory")?;
    fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(".tmp-{}", uuid::Uuid::new_v4()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    file.write_all(value)?;
    file.sync_all()?;
    fs::rename(temporary, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{bootstrap_at, DatabaseSecret};
    use std::fs;

    #[test]
    fn database_secret_round_trips_through_config_decoder() {
        let secret = DatabaseSecret::generate().unwrap();
        let decoded =
            keylo::config::decrypt_database_password(&secret.encrypted, &secret.key).unwrap();
        assert!(decoded == secret.password);
    }

    #[test]
    fn bootstrap_preserves_and_recovers_secrets_without_overwriting_conflicts() {
        let root =
            std::env::temp_dir().join(format!("keylo-bootstrap-test-{}", uuid::Uuid::new_v4()));
        let result = (|| -> anyhow::Result<()> {
            bootstrap_at(&root)?;
            let source = root.join("source/bundle.json");
            let credential = root.join("install/installation-credential");
            let initial_source = fs::read(&source)?;
            let initial_credential = fs::read(&credential)?;
            bootstrap_at(&root)?;
            assert!(fs::read(&source)? == initial_source);
            assert!(fs::read(&credential)? == initial_credential);
            fs::remove_file(&credential)?;
            bootstrap_at(&root)?;
            assert!(fs::read(&credential)? == initial_credential);
            fs::write(&credential, b"conflict")?;
            assert!(bootstrap_at(&root).is_err());
            assert!(fs::read(&credential)? == b"conflict");
            fs::remove_file(&source)?;
            assert!(bootstrap_at(&root).is_err());
            Ok(())
        })();
        let cleanup = fs::remove_dir_all(root);
        result.unwrap();
        cleanup.unwrap();
    }
}
