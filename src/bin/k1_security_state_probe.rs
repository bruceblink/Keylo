//! K1.2 隔离验收进程；不属于生产服务启动路径。

use keylo::db::{init_db_pool, PostgresSecurityStateStore, RateDecision};
use std::env;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut arguments = env::args().skip(1);
    let digest_hex = arguments
        .next()
        .ok_or("usage: k1_security_state_probe <32-byte-digest-hex>")?;
    if arguments.next().is_some() {
        return Err("usage: k1_security_state_probe <32-byte-digest-hex>".into());
    }

    let digest = hex::decode(digest_hex)?;
    if digest.len() != 32 {
        return Err("security-state digest must contain 32 bytes".into());
    }
    let database_url = env::var("TEST_DATABASE_URL")?;
    let pool = init_db_pool(&database_url).await?;
    let decision = PostgresSecurityStateStore::new(&pool)
        .consume_rate("principal", &digest, 3600, 1)
        .await;
    println!("{}", render_decision(decision));
    pool.close().await;
    Ok(())
}

/// 将进程间竞争结果压缩为不含连接信息的固定输出。
fn render_decision(decision: RateDecision) -> String {
    match decision {
        RateDecision::Allowed { count } => format!("allowed:{count}"),
        RateDecision::Exhausted { count } => format!("exhausted:{count}"),
        RateDecision::Unavailable => "unavailable".to_owned(),
    }
}
