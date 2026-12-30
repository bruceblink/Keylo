//! Generate an unused synthetic TOTP code for browser acceptance tests.

use anyhow::Result;
use keylo::{db, models::verify_totp_code};
use sqlx::PgPool;
use totp_rs::{Algorithm, Secret, TOTP};

pub(crate) async fn next_code(admin: &PgPool, user: &str, seed: &str) -> Result<String> {
    let mut tx = admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let last: Option<i64> = sqlx::query_scalar(
        "SELECT last_verified_step FROM mfa_totp_credentials WHERE user_id = $1",
    )
    .bind(user)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    let secret = Secret::Encoded(seed.to_owned())
        .to_bytes()
        .map_err(|_| anyhow::anyhow!("invalid test seed"))?;
    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        0,
        30,
        secret,
        Some("Keylo".into()),
        "test".into(),
    )
    .map_err(|_| anyhow::anyhow!("invalid test TOTP"))?;
    let now = chrono::Utc::now().timestamp() as u64;
    let current = (now / 30) as i64;
    for step in current.max(last.unwrap_or(0) + 1)..=current + 1 {
        let code = totp.generate(step as u64 * 30);
        if verify_totp_code(seed, &code, now).map_err(|_| anyhow::anyhow!("verify test TOTP"))?
            == Some(step)
        {
            return Ok(code);
        }
    }
    anyhow::bail!("no unused TOTP step is currently valid")
}
