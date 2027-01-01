//! Invitation acceptance through the product router and a restricted PostgreSQL role.
//! The test creates one isolated database and uses only synthetic local mailboxes.

#[path = "support/keylo_console_invitation_boundaries.rs"]
mod boundaries;
#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_invitation_fixture.rs"]
mod fixture;
#[path = "support/keylo_console_invitation_flow.rs"]
mod flow;
#[path = "support/keylo_console_invitation_history.rs"]
mod history;
#[path = "support/keylo_console_org_http.rs"]
mod http;
#[path = "support/keylo_console_invitation_mail.rs"]
mod mail;
#[path = "support/keylo_console_invitation_mfa.rs"]
mod mfa;

use anyhow::{Context, Result};

#[tokio::test]
#[ignore = "requires isolated PostgreSQL and loopback SMTP/Mailpit"]
async fn organization_invitations_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = fixture::Fixture::create(admin, runtime)
            .await
            .context("prepare invitation environment")?;
        history::acceptance(&fixture)
            .await
            .context("check invitation history")?;
        boundaries::browser_and_permissions(&fixture)
            .await
            .context("check browser and permission boundaries")?;
        flow::delivery_and_replay(&fixture)
            .await
            .context("check delivery and replay")?;
        flow::replacement_and_expiration(&fixture)
            .await
            .context("check replacement and expiration")?;
        flow::account_conflicts(&fixture)
            .await
            .context("check account conflicts")?;
        flow::concurrent_acceptance(&fixture)
            .await
            .context("check concurrent acceptance")?;
        boundaries::concurrent_creation(&fixture)
            .await
            .context("check concurrent creation")?;
        boundaries::failed_delivery(&fixture)
            .await
            .context("check failed delivery")?;
        mfa::step_up(&fixture)
            .await
            .context("check invitation step-up")
    })
    .await
}
