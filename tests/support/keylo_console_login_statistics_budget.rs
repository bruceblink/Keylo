//! Verify that a blocked statistics query releases its connection and recovers.

use super::{expect, fixture::SessionFixture, login_statistics::platform_browser};
use anyhow::{Context, Result};
use std::time::Duration;

const PLATFORM: &str = "/api/v1/platform/dashboard/login-statistics";

pub(crate) async fn check(f: &SessionFixture) -> Result<()> {
    let browser = platform_browser(f).await?;
    let mut lock = f.admin.begin().await?;
    sqlx::query("LOCK TABLE console_login_attempts IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await?;
    let blocked = tokio::time::timeout(Duration::from_secs(10), browser.get(&f.router, PLATFORM))
        .await
        .context("statistics query exceeded its timeout budget")?;
    lock.rollback().await?;
    expect(&blocked?, 503, Some("unavailable"))?;
    expect(&browser.get(&f.router, PLATFORM).await?, 200, None)
}
