# K1.1 超时预算复核

状态：预算已登记并由 Rust 代码测试，真实 HTTP 端到端预算和生产网络仍需后续验收。

## 1. PostgreSQL 安全状态适配器

`security_state_timeout_budget()` 返回适配器实际使用的固定预算：

| 阶段 | 预算 | 代码位置 | 失败结果 |
| --- | --- | --- | --- |
| 连接池获取和事务建立 | 1 秒 | `src/db/security_state.rs` | `Unavailable` |
| PostgreSQL 行锁等待 | 1 秒 | `SET LOCAL lock_timeout` | `Unavailable` |
| 事务内 SQL 执行 | 3 秒 | `SET LOCAL statement_timeout` | `Unavailable` |

每次安全状态操作在建立事务后设置两个 PostgreSQL 会话级事务参数。锁等待预算不超过 SQL 执行预算。提交结果无法确认时继续返回 `Unavailable`，调用方不得把客户端 I/O 错误解释为回滚。

Rust 验收入口：

```sh
cargo test --locked --lib security_state::tests::exposes_the_fixed_security_state_timeout_budget
cargo test --locked --test k1_timeout_budget
```

## 2. 相关运行时预算

这些预算属于不同调用边界，不能直接相加为 HTTP 请求时限：

| 组件 | 当前预算 | 代码位置 |
| --- | --- | --- |
| PostgreSQL 普通连接池建立 | 5 秒 | `src/db/mod.rs` |
| readiness 数据库探针 | 2 秒 | `src/handlers/common.rs` |
| setup 数据库连接 | 5 秒 | `src/handlers/setup.rs` |
| setup Redis 探针 | 2 秒 | `src/handlers/setup.rs` |
| Redis 限流、登录锁定和 OAuth 状态操作 | 3 秒 | `src/state.rs` |
| PostgreSQL 启动重试 | 30 次，每次间隔 1 秒 | `src/startup.rs` |

`scripts/check_k1_dynamic_dependencies.py` 检查这些常量仍由登记模块持有。K0 运行证据中记录的旧认证池耗尽延迟约 30 秒，不能替代 PostgreSQL 安全状态的 1/1/3 秒预算，也不能作为生产 HTTP SLA。

## 3. 未完成验收

- PostgreSQL 适配器的连接池耗尽、锁等待和事务取消已有隔离 Rust 测试；固定向量全矩阵已由 Rust PostgreSQL 17 验收覆盖 RATE-01 至 RATE-09 和 LOCK-01 至 LOCK-08。该结果仍只证明隔离测试环境中的适配器行为。
- 真实业务 HTTP 请求的端到端期限、代理断连、生产 TLS 和跨节点网络仍需 K1.2、K1.5 与 K10 验收。
- 当前预算只适用于隔离 PostgreSQL 适配器。运行时仍使用 Redis，生产切换条件保持不变。
