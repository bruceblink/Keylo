//! Read and remove only messages addressed to this test's unique synthetic mailbox.
//! Credentials remain in memory and are never included in errors.

use anyhow::{ensure, Context, Result};
use reqwest::{Client, Url};
use serde_json::{json, Value};
use std::time::Duration;

pub(crate) struct Mailpit {
    client: Client,
    base: Url,
    pub(crate) smtp_port: u16,
}

impl Mailpit {
    pub(crate) fn from_environment() -> Result<Self> {
        let smtp_port: u16 = std::env::var("KEYLO_CONSOLE_TEST_SMTP_PORT")
            .context("test SMTP port is required")?
            .parse()
            .context("invalid test SMTP port")?;
        let base = Url::parse(
            &std::env::var("KEYLO_CONSOLE_TEST_MAILPIT_URL")
                .context("test Mailpit URL is required")?,
        )
        .context("invalid test Mailpit URL")?;
        ensure!(
            smtp_port != 0
                && base.scheme() == "http"
                && base.host_str() == Some("127.0.0.1")
                && base.port().is_some()
                && base.username().is_empty()
                && base.password().is_none()
                && base.path() == "/"
                && base.query().is_none()
                && base.fragment().is_none(),
            "test mail services must use explicit loopback addresses"
        );
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .context("build local Mailpit client")?;
        Ok(Self {
            client,
            base,
            smtp_port,
        })
    }

    async fn matching_ids(&self, recipient: &str) -> Result<Vec<String>> {
        let suffix = recipient
            .strip_prefix("invite-")
            .and_then(|s| s.strip_suffix("@example.test"));
        ensure!(
            suffix.is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())),
            "invalid synthetic mailbox"
        );
        let url = self.base.join("api/v1/search")?;
        let response = self
            .client
            .get(url)
            .query(&[("query", format!("to:{recipient}"))])
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("local Mailpit search failed"))?;
        ensure!(
            response.status().is_success(),
            "local Mailpit search rejected"
        );
        let data: Value = response
            .json()
            .await
            .map_err(|_| anyhow::anyhow!("invalid Mailpit search response"))?;
        let messages = data["messages"]
            .as_array()
            .context("missing Mailpit messages")?;
        Ok(messages
            .iter()
            .filter(|message| {
                message["To"].as_array().is_some_and(|addresses| {
                    addresses.iter().any(|address| {
                        address["Address"]
                            .as_str()
                            .is_some_and(|s| s.eq_ignore_ascii_case(recipient))
                    })
                })
            })
            .filter_map(|message| message["ID"].as_str())
            .filter(|id| {
                !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            .map(str::to_owned)
            .collect())
    }

    pub(crate) async fn assert_empty(&self, recipient: &str) -> Result<()> {
        let ids = self.matching_ids(recipient).await?;
        if !ids.is_empty() {
            self.delete_messages(&ids).await?;
            anyhow::bail!("unexpected duplicate mail");
        }
        Ok(())
    }

    async fn delete_messages(&self, ids: &[String]) -> Result<()> {
        ensure!(!ids.is_empty(), "refusing empty Mailpit deletion");
        let deleted = self
            .client
            .delete(self.base.join("api/v1/messages")?)
            .json(&json!({"IDs": ids}))
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("local Mailpit cleanup failed"))?;
        ensure!(
            deleted.status().is_success(),
            "local Mailpit cleanup rejected"
        );
        Ok(())
    }

    pub(crate) async fn take_credential(&self, recipient: &str) -> Result<String> {
        let mut ids = Vec::new();
        for _ in 0..30 {
            ids = self.matching_ids(recipient).await?;
            if !ids.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if ids.len() > 1 {
            self.delete_messages(&ids).await?;
        }
        ensure!(
            ids.len() == 1,
            "expected exactly one synthetic invitation email"
        );
        let url = self.base.join(&format!("api/v1/message/{}", ids[0]))?;
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("local Mailpit message read failed"))?;
        ensure!(
            response.status().is_success(),
            "local Mailpit message read rejected"
        );
        let message: Value = response
            .json()
            .await
            .map_err(|_| anyhow::anyhow!("invalid Mailpit message"))?;
        self.delete_messages(&ids).await?;
        let text = message["Text"]
            .as_str()
            .context("missing invitation text")?;
        let mut credentials = text
            .lines()
            .filter_map(|line| line.strip_prefix("邀请凭据 / Invitation credential: "));
        let credential = credentials
            .next()
            .context("missing invitation credential")?
            .trim();
        ensure!(
            !credential.is_empty() && credentials.next().is_none(),
            "invalid invitation credential line"
        );
        Ok(credential.to_owned())
    }
}
