//! Non-interactive installation uses the same service as the browser.

use anyhow::{Context, Result};
use keylo::config::{build_database_url, database_password_from_env_result, Config};
use keylo::keylo_console::installation::{self, InstallationRequest};
use std::io::{IsTerminal, Read};

/// Read the installation request from stdin. The configured credential can be
/// omitted from the input when its protected file is already available.
pub async fn initialize() -> Result<()> {
    keylo::config::load_dotenv();
    let config = Config::from_env_checked().map_err(anyhow::Error::msg)?;
    config
        .validate_for_database_startup()
        .map_err(anyhow::Error::msg)?;
    let request = read_request(config.installation_credential.as_deref())?;
    if request.totp.is_some() {
        anyhow::ensure!(
            std::io::stdout().is_terminal(),
            "TOTP installation requires an interactive terminal for one-time recovery codes"
        );
    }
    let url = build_database_url(
        config.database_url.clone(),
        database_password_from_env_result().map_err(anyhow::Error::msg)?,
    );
    let pool = keylo::db::init_db_pool(&url)
        .await
        .map_err(|_| anyhow::anyhow!("Could not connect to the installation database"))?;
    anyhow::ensure!(
        keylo::db::migration_status(&pool).await?.current,
        "Database migrations are incomplete; run provision-migrate first"
    );
    let result = installation::install(&pool, &config, request, "cli-init").await;
    pool.close().await;
    let result = result.map_err(|error| match error {
        installation::InstallError::AlreadyInstalled => {
            anyhow::anyhow!("Keylo is already installed")
        }
        installation::InstallError::Forbidden => {
            anyhow::anyhow!("Installation credential rejected")
        }
        installation::InstallError::Invalid(field) => {
            anyhow::anyhow!("Invalid installation field: {field}")
        }
        installation::InstallError::Unavailable => {
            anyhow::anyhow!("Installation service unavailable")
        }
        installation::InstallError::ClientUpgradeRequired => {
            anyhow::anyhow!("Use platform mode without organization_name for SaaS; set recovery_codes to true when enrolling TOTP")
        }
    })?;
    if result.recovery_codes.is_some() {
        eprintln!("Recovery codes are displayed once. Save them offline now.");
    }
    println!("{}", serde_json::to_string(&result)?);
    Ok(())
}

fn read_request(credential: Option<&str>) -> Result<InstallationRequest> {
    let mut input = String::new();
    std::io::stdin()
        .take(65_537)
        .read_to_string(&mut input)
        .context("Could not read installation request from stdin")?;
    parse_request(&input, credential)
}

fn parse_request(input: &str, credential: Option<&str>) -> Result<InstallationRequest> {
    anyhow::ensure!(input.len() <= 65_536, "Installation request exceeds 64 KiB");
    let mut value: serde_json::Value =
        serde_json::from_str(input).map_err(|_| anyhow::anyhow!("Invalid installation JSON"))?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("Installation request must be a JSON object"))?;
    if !object.contains_key("installation_credential") {
        let credential = credential
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!("Installation credential is not configured"))?;
        object.insert("installation_credential".into(), credential.into());
    }
    serde_json::from_value(value)
        .map_err(|_| anyhow::anyhow!("Invalid installation request fields"))
}

#[cfg(test)]
mod tests {
    use super::parse_request;

    #[test]
    fn cli_request_uses_configured_credential_and_shared_validation() {
        let input = r#"{"mode":"platform","deployment_mode":"saas-platform","site_name":"Site","public_url":"http://localhost:8080","administrator":{"username":"admin","password":"Example1!"}}"#;
        let request = parse_request(input, Some("synthetic")).unwrap();
        assert!(request.installation_credential == "synthetic");
        assert!(request.validate().is_ok());
        let invalid = input.replace("Example1!", "weak");
        let request = parse_request(&invalid, Some("synthetic")).unwrap();
        assert!(request.validate() == Err("administrator.password"));
        assert!(parse_request(input, None).is_err());
        assert!(parse_request("{", Some("synthetic")).is_err());
        assert!(parse_request("[]", Some("synthetic")).is_err());
        assert!(parse_request(&" ".repeat(65_537), Some("synthetic")).is_err());
    }
}
