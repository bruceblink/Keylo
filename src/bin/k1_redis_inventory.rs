//! 只读 Redis 状态盘点入口。

use keylo::redis_inventory::scan_inventory;
use std::env;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let redis_url = env::var("REDIS_URL").or_else(|_| env::var("TEST_REDIS_URL"))?;
    let key_prefix = env::var("REDIS_KEY_PREFIX").unwrap_or_else(|_| "keylo".to_owned());
    let report = scan_inventory(&redis_url, &key_prefix).await?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
