//! K2.2 真实进程验收探针；每次运行只处理一个合成 refresh token。

use keylo::db::{consume_and_rotate_refresh_session, init_db_pool, ConsumeRefreshSessionResult};
use std::env;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments = env::args().skip(1).collect::<Vec<_>>();
    if arguments.len() != 5 {
        return Err(
            "usage: k2_refresh_session_process_probe <refresh_token> <new_token_id> <new_token> <new_access_jti> <expected_organization_id_or_empty>"
                .into(),
        );
    }

    let database_url = env::var("TEST_DATABASE_URL")?;
    let pool = init_db_pool(&database_url).await?;
    let expected_organization_id = (!arguments[4].is_empty()).then_some(arguments[4].as_str());
    let result = consume_and_rotate_refresh_session(
        &pool,
        &arguments[0],
        expected_organization_id,
        &arguments[1],
        &arguments[2],
        &arguments[3],
    )
    .await?;

    // 进程输出只保留固定结果，避免把数据库连接或 token 内容写入验收日志。
    println!("{}", render_result(result));
    pool.close().await;
    Ok(())
}

fn render_result(result: ConsumeRefreshSessionResult) -> &'static str {
    match result {
        ConsumeRefreshSessionResult::Consumed(_) => "consumed",
        ConsumeRefreshSessionResult::Replayed { .. } => "replayed",
        ConsumeRefreshSessionResult::NotFound => "missing",
        ConsumeRefreshSessionResult::OrganizationScopeMismatch => "scope_mismatch",
        ConsumeRefreshSessionResult::OrganizationContextInactive => "context_inactive",
    }
}
