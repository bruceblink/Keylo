use anyhow::{ensure, Context, Result};
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};

use super::private_acme_dns_grants::DomainSetup;

const ADMIN_PASSWORD: &str = "Synthetic-Process-Test-123!";

/// Verify the real HTTPS process exposes grant create/read only when configured.
pub(crate) async fn create_and_read_grant(
    client: &Client,
    base_url: &str,
    username: &str,
    setup: &DomainSetup,
    run_id: &str,
) -> Result<()> {
    let token = admin_token(client, base_url, username).await?;
    let path = format!(
        "/v1/admin/private-ca/trust-domains/{}/acme/dns-grants",
        setup.trust_domain_id
    );
    let payload = json!({
        "account_id": setup.account_id,
        "profile_id": setup.profile_id,
        "profile_version": setup.profile_version,
        "issuer_provider_id": setup.issuer_provider_id,
        "dns_name": format!("process-{run_id}.test"),
        "approval_reference": format!("process-approval-{run_id}"),
        "expires_at": (chrono::Utc::now() + chrono::Duration::hours(2))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    });
    let created = client
        .post(format!("{base_url}{path}"))
        .bearer_auth(&token)
        .json(&payload)
        .send()
        .await?;
    ensure!(
        created.status() == StatusCode::CREATED,
        "real HTTPS DNS grant create failed with {}",
        created.status()
    );
    let grant_id = created.json::<Value>().await?["id"]
        .as_str()
        .context("real HTTPS grant response must contain an ID")?
        .to_owned();
    let read = client
        .get(format!("{base_url}{path}/{grant_id}"))
        .bearer_auth(&token)
        .send()
        .await?;
    ensure!(
        read.status() == StatusCode::OK,
        "real HTTPS DNS grant read failed with {}",
        read.status()
    );
    ensure!(read.json::<Value>().await?["id"] == grant_id);
    Ok(())
}

/// Verify an authenticated request still gets 404 when the ACME opt-in is off.
pub(crate) async fn assert_grant_route_absent(
    client: &Client,
    base_url: &str,
    username: &str,
    trust_domain_id: &str,
) -> Result<()> {
    let token = admin_token(client, base_url, username).await?;
    let response = client
        .post(format!(
            "{base_url}/v1/admin/private-ca/trust-domains/{trust_domain_id}/acme/dns-grants"
        ))
        .bearer_auth(token)
        .json(&json!({}))
        .send()
        .await?;
    ensure!(
        response.status() == StatusCode::NOT_FOUND,
        "default-off DNS grant route returned {}",
        response.status()
    );
    Ok(())
}

async fn admin_token(client: &Client, base_url: &str, username: &str) -> Result<String> {
    let response = client
        .post(format!("{base_url}/v1/auth/token"))
        .json(&json!({
            "client_id": username,
            "client_secret": ADMIN_PASSWORD
        }))
        .send()
        .await?;
    ensure!(
        response.status() == StatusCode::OK,
        "named admin login failed with {}",
        response.status()
    );
    response.json::<Value>().await?["access_token"]
        .as_str()
        .map(str::to_owned)
        .context("named admin login must return an access token")
}
