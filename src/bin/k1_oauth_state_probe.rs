//! K1.5 隔离验收进程，用于验证两个独立进程对 OAuth state 的原子消费。

use keylo::db::{init_db_pool, PostgresOAuthTransactionStore};
use std::env;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut arguments = env::args().skip(1);
    let first = arguments
        .next()
        .ok_or("usage: k1_oauth_state_probe [--close-before-consume] <state>")?;
    let close_before_consume = first == "--close-before-consume";
    let state = if close_before_consume {
        arguments
            .next()
            .ok_or("usage: k1_oauth_state_probe [--close-before-consume] <state>")?
    } else {
        first
    };
    if arguments.next().is_some() {
        return Err("usage: k1_oauth_state_probe [--close-before-consume] <state>".into());
    }
    let database_url = env::var("TEST_DATABASE_URL")?;
    let pool = init_db_pool(&database_url).await?;
    if close_before_consume {
        pool.close().await;
        println!("closed");
        return Ok(());
    }
    let result = PostgresOAuthTransactionStore::new(pool.clone())
        .consume(&state)
        .await
        .map_err(|error| format!("OAuth transaction consume failed: {error:?}"))?;
    println!(
        "{}",
        if result.is_some() {
            "consumed"
        } else {
            "missing"
        }
    );
    pool.close().await;
    Ok(())
}
