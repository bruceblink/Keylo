use std::{env, fs, path::PathBuf};

use anyhow::{anyhow, ensure, Context, Result};
use url::Url;

pub const ACME_TEST_IDENTIFIER: &str = "keylo-acme.test";

#[derive(Clone, Debug)]
pub struct PebbleInteropConfig {
    pub directory_url: Url,
    pub challenge_api_url: Url,
    pub root_ca_path: PathBuf,
    pub issuer_root_path: PathBuf,
}

impl PebbleInteropConfig {
    pub fn from_environment() -> Result<Self> {
        let directory_url =
            validate_directory_url(&required_environment("KEYLO_ACME_TEST_DIRECTORY_URL")?)?;

        let challenge_api_url =
            validate_challenge_api_url(&required_environment("KEYLO_ACME_TEST_CHALLTESTSRV_URL")?)?;

        let root_ca_path = PathBuf::from(required_environment("KEYLO_ACME_TEST_ROOT_CA")?);
        let metadata = fs::metadata(&root_ca_path).with_context(|| {
            format!(
                "Pebble test root is unavailable: {}",
                root_ca_path.display()
            )
        })?;
        ensure!(metadata.is_file(), "Pebble test root must be a file");
        ensure!(
            (1..=16 * 1024).contains(&metadata.len()),
            "Pebble test root size is outside the accepted bound"
        );

        let issuer_root_path = PathBuf::from(required_environment("KEYLO_ACME_TEST_ISSUER_ROOT")?);
        let issuer_metadata = fs::metadata(&issuer_root_path).with_context(|| {
            format!(
                "Pebble issued-certificate root is unavailable: {}",
                issuer_root_path.display()
            )
        })?;
        ensure!(
            issuer_metadata.is_file(),
            "Pebble issuer root must be a file"
        );
        ensure!(
            (1..=16 * 1024).contains(&issuer_metadata.len()),
            "Pebble issuer root size is outside the accepted bound"
        );

        Ok(Self {
            directory_url,
            challenge_api_url,
            root_ca_path,
            issuer_root_path,
        })
    }
}

pub fn validate_directory_url(value: &str) -> Result<Url> {
    let url = Url::parse(value).context("ACME test directory URL must be valid")?;
    validate_loopback_url(&url, "https", Some("/dir"))?;
    Ok(url)
}

pub fn validate_challenge_api_url(value: &str) -> Result<Url> {
    let url = Url::parse(value).context("ACME challenge API URL must be valid")?;
    validate_loopback_url(&url, "http", Some("/"))?;
    Ok(url)
}

fn required_environment(name: &str) -> Result<String> {
    env::var(name).map_err(|_| anyhow!("required local ACME test variable is missing: {name}"))
}

fn validate_loopback_url(url: &Url, expected_scheme: &str, path: Option<&str>) -> Result<()> {
    ensure!(
        url.scheme() == expected_scheme,
        "ACME test endpoint uses an unexpected URL scheme"
    );
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "ACME test endpoint must not contain credentials"
    );
    ensure!(
        url.query().is_none() && url.fragment().is_none(),
        "ACME test endpoint must not contain a query or fragment"
    );

    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("ACME test endpoint has no host"))?;
    let local_host = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback());
    ensure!(local_host, "ACME test endpoint must use a loopback host");
    ensure!(
        url.port().is_some(),
        "ACME test endpoint must use a dynamic port"
    );
    if let Some(expected_path) = path {
        ensure!(
            url.path() == expected_path,
            "ACME test endpoint has an unexpected path"
        );
    }
    Ok(())
}
