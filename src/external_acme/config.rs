//! Validate the operator's explicit ACME configuration before any network call.

use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use url::Url;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    pub directory_url: Url,
    pub dns_names: Vec<String>,
    pub state_dir: PathBuf,
    pub webroot: PathBuf,
    pub csr_der: PathBuf,
    pub chain_pem: PathBuf,
    /// Optional private trust anchor for the ACME directory's HTTPS endpoint.
    pub directory_ca_pem: Option<PathBuf>,
    /// Optional private trust anchor for issued certificates in a test CA.
    pub issuer_ca_pem: Option<PathBuf>,
    pub renew_before_seconds: u64,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        ensure!(
            path.is_absolute(),
            "ACME configuration path must be absolute"
        );
        let bytes = super::store::read_bounded(path, 64 * 1024)?;
        let mut config: Self =
            serde_json::from_slice(&bytes).context("invalid external ACME configuration")?;
        config.dns_names.sort();
        ensure!(
            (1..=100).contains(&config.dns_names.len()),
            "invalid DNS name count"
        );
        ensure!(
            config.dns_names.windows(2).all(|pair| pair[0] != pair[1]),
            "duplicate DNS name"
        );
        for name in &config.dns_names {
            validate_dns(name)?;
        }
        let url = &config.directory_url;
        ensure!(
            url.scheme() == "https"
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "ACME directory must be an HTTPS URL without credentials, query or fragment"
        );
        ensure!(
            (1..=31_536_000).contains(&config.renew_before_seconds),
            "invalid renewal window"
        );
        for path in [
            &config.state_dir,
            &config.webroot,
            &config.csr_der,
            &config.chain_pem,
        ]
        .into_iter()
        .chain(config.directory_ca_pem.iter())
        .chain(config.issuer_ca_pem.iter())
        {
            ensure!(
                path.is_absolute()
                    && !path
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir)),
                "ACME paths must be absolute without parent traversal"
            );
        }
        config.validate_paths(path)?;
        Ok(config)
    }

    fn validate_paths(&self, config_path: &Path) -> Result<()> {
        let state = self
            .state_dir
            .canonicalize()
            .context("ACME state directory must exist")?;
        let webroot = self
            .webroot
            .canonicalize()
            .context("ACME webroot must exist")?;
        ensure!(
            !state.starts_with(&webroot) && !webroot.starts_with(&state),
            "ACME state and webroot must be separate directories"
        );
        let output_parent = self
            .chain_pem
            .parent()
            .context("invalid chain output path")?
            .canonicalize()?;
        let output_name = self
            .chain_pem
            .file_name()
            .context("invalid chain output filename")?;
        let output = output_parent.join(output_name);
        ensure!(
            !output.starts_with(&state) && !output.starts_with(&webroot),
            "ACME chain output must be outside state and webroot"
        );
        if let Ok(meta) = std::fs::symlink_metadata(&self.chain_pem) {
            ensure!(
                meta.is_file() && !meta.file_type().is_symlink(),
                "ACME chain output must be a regular file"
            );
        }
        for input in [config_path, &self.csr_der]
            .into_iter()
            .chain(self.directory_ca_pem.iter().map(PathBuf::as_path))
            .chain(self.issuer_ca_pem.iter().map(PathBuf::as_path))
        {
            let input = input.canonicalize().context("ACME input file must exist")?;
            ensure!(
                input != output && !input.starts_with(&state) && !input.starts_with(&webroot),
                "ACME input files must be separate from output, state and webroot"
            );
        }
        Ok(())
    }
}

fn validate_dns(name: &str) -> Result<()> {
    ensure!(
        name.parse::<std::net::IpAddr>().is_err(),
        "IP addresses are not DNS names"
    );
    ensure!(
        name.len() <= 253 && name.contains('.') && !name.ends_with('.'),
        "invalid DNS name"
    );
    for label in name.split('.') {
        ensure!(
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
            "DNS names must be lowercase ASCII without wildcards"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate_dns;

    #[test]
    fn only_explicit_dns_names_are_accepted() {
        assert!(validate_dns("www.example.test").is_ok());
        for name in [
            "*.example.test",
            "Example.test",
            "localhost",
            "a..test",
            "-a.test",
            "a.test.",
            "127.0.0.1",
        ] {
            assert!(validate_dns(name).is_err(), "{name}");
        }
    }
}
