//! Opt-in lifecycle for the native machine listener's file trust source.
//!
//! The operator supplies a public PEM bundle and its versioned manifest.
//! Startup requires a valid pair. Later invalid candidates leave the last
//! accepted listener configuration in place.

use std::{env, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{ensure, Context, Result};
use rustls::ServerConfig;
use tokio::sync::watch;

use crate::{
    machine_mtls_listener::MachineMtlsListenerConfigHandle,
    mtls::MtlsSettings,
    mtls_trust_bundle_file::reload_trust_bundle_file,
    mtls_trust_bundle_file_listener::{
        watch_trust_bundle_file_and_apply_listener_handle, TrustBundleFileListenerConfig,
    },
    mtls_trust_bundle_runtime::MachineTrustBundleRuntime,
    mtls_trust_bundle_server::build_machine_server_config_from_snapshot,
};

/// Explicit file source for the native machine listener. Disabled by default.
#[derive(Clone, Debug)]
pub struct MachineTrustBundleWatchConfig {
    bundle: PathBuf,
    manifest: PathBuf,
    interval: Duration,
}

impl MachineTrustBundleWatchConfig {
    /// Read settings only when the watcher is explicitly enabled.
    pub fn from_env() -> Result<Option<Self>> {
        match env::var("KEYLO_MACHINE_TRUST_BUNDLE_WATCH_ENABLED") {
            Err(env::VarError::NotPresent) => return Ok(None),
            Ok(value) if value == "false" || value == "0" => return Ok(None),
            Ok(value) if value == "true" || value == "1" => {}
            _ => anyhow::bail!("invalid KEYLO_MACHINE_TRUST_BUNDLE_WATCH_ENABLED"),
        }
        let bundle = required_path("KEYLO_MACHINE_TRUST_BUNDLE_PATH")?;
        let manifest = required_path("KEYLO_MACHINE_TRUST_BUNDLE_MANIFEST_PATH")?;
        ensure!(
            bundle != manifest,
            "trust bundle and manifest paths must differ"
        );
        let seconds = match env::var("KEYLO_MACHINE_TRUST_BUNDLE_POLL_SECONDS") {
            Ok(value) => value
                .parse::<u64>()
                .context("invalid trust bundle poll interval")?,
            Err(env::VarError::NotPresent) => 5,
            Err(error) => return Err(error.into()),
        };
        ensure!(
            (1..=3600).contains(&seconds),
            "invalid trust bundle poll interval"
        );
        Ok(Some(Self {
            bundle,
            manifest,
            interval: Duration::from_secs(seconds),
        }))
    }

    /// Return the PEM path used to construct the initial mTLS settings.
    pub fn bundle_path(&self) -> &std::path::Path {
        &self.bundle
    }

    /// Validate the initial files and build the listener configuration before
    /// accepting any connections. No fallback to a different trust source.
    pub fn bootstrap(self, mtls: &MtlsSettings) -> Result<MachineTrustBundleWatch> {
        ensure!(
            mtls.enabled,
            "trust bundle watcher requires native machine mTLS"
        );
        let certificate = mtls
            .certificate_path
            .clone()
            .context("machine certificate path missing")?;
        let private_key = mtls
            .private_key_path
            .clone()
            .context("machine key path missing")?;
        let runtime = MachineTrustBundleRuntime::new();
        let metadata = reload_trust_bundle_file(&runtime, &self.bundle, &self.manifest)?;
        let snapshot = runtime
            .snapshot()?
            .context("initial trust bundle snapshot missing")?;
        let server =
            build_machine_server_config_from_snapshot(&certificate, &private_key, &snapshot)?;
        tracing::info!(version = metadata.version, scope = %metadata.scope, trust_domain = %metadata.trust_domain,
            "initial machine trust bundle validated");
        Ok(MachineTrustBundleWatch {
            runtime,
            server,
            files: TrustBundleFileListenerConfig {
                bundle_path: self.bundle,
                manifest_path: self.manifest,
                server_certificate_path: certificate,
                server_private_key_path: private_key,
                poll_interval: self.interval,
            },
        })
    }
}

fn required_path(name: &str) -> Result<PathBuf> {
    let path = env::var_os(name)
        .map(PathBuf::from)
        .with_context(|| format!("{name} is required"))?;
    ensure!(path.is_absolute(), "{name} must be an absolute path");
    Ok(path)
}

/// The validated initial server configuration and its matching watcher.
pub struct MachineTrustBundleWatch {
    runtime: MachineTrustBundleRuntime,
    server: Arc<ServerConfig>,
    files: TrustBundleFileListenerConfig,
}

impl MachineTrustBundleWatch {
    pub fn server_config(&self) -> Arc<ServerConfig> {
        self.server.clone()
    }

    /// Run until shutdown. Invalid updates retain the last accepted config.
    pub async fn run(
        self,
        listener: MachineMtlsListenerConfigHandle,
        shutdown: watch::Receiver<bool>,
    ) -> Result<()> {
        watch_trust_bundle_file_and_apply_listener_handle(
            self.runtime,
            self.files,
            listener,
            shutdown,
        )
        .await?;
        Ok(())
    }
}
