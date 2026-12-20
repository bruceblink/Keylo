# Keylo K4 最后平台管理员保护

## 术语和命名

- `Operation`（操作）：表示本次可能移除管理员的动作。它只包含
  `RevokeRole`（撤销角色）和 `DeactivateUser`（停用用户）。本模块不执行动作。
- `Decision`（决定）：表示保护检查的结果。`Allow` 表示可以继续，`Reject`
  表示本次操作会移除最后一名活跃平台管理员。
- `GuardError`（保护检查错误）：表示输入状态无效。它不表示业务拒绝。
- 活跃平台管理员（active platform administrator）：由调用方统计并传入的当前活跃
  平台管理员数量。本模块不查询数据库，也不判断角色绑定的来源。

## 目标和边界

K4 需要在撤销平台管理员角色和停用平台管理员用户前保留至少一名活跃平台管理员。
`src/k4_admin_guard.rs` 提供一个纯 Rust 检查函数。该函数不读取数据库，不修改用户或
角色，不执行认证或授权，也不替代写入操作的事务检查。

## 接口

```rust
pub fn evaluate(
    active_admin_count: u32,
    target_is_admin: bool,
    operation: Operation,
) -> Result<Decision, GuardError>
```

输入含义如下：

| 输入 | 约束 |
| --- | --- |
| `active_admin_count` | 活跃平台管理员数量。必须大于 `0`。 |
| `target_is_admin` | 目标是否是平台管理员。 |
| `operation` | `RevokeRole` 或 `DeactivateUser`。两种操作使用相同的最后管理员不变量。 |

## 决策矩阵

| 活跃管理员数量 | 目标是管理员 | 返回值 | 说明 |
| ---: | :---: | --- | --- |
| `0` | 任意 | `Err(InvalidActiveAdminCount)` | 输入状态无效，调用方必须停止写操作。 |
| `1` | `true` | `Ok(Reject { reason: "last_platform_admin" })` | 不能移除最后一名活跃平台管理员。 |
| `1` | `false` | `Ok(Allow)` | 操作不会减少活跃平台管理员数量。 |
| `>1` | 任意 | `Ok(Allow)` | 移除目标后仍有其他活跃平台管理员。 |

`last_platform_admin` 是稳定拒绝原因。调用方可以把它写入结构化错误响应或审计事件；
该字符串不会携带用户标识、凭据或其他敏感数据。`active_admin_count_must_be_positive`
是无效输入错误的稳定文本。

## 调用要求

调用方必须在同一写入边界内重新读取并核对管理员数量，再执行角色撤销或用户停用。
本纯函数只检查调用方提供的快照，不能单独防止并发写入。数据库事务、行锁、审计和
接口错误映射仍由各自的写入路径负责。

验收测试位于 `tests/k4_last_admin_guard.rs`，覆盖两种操作、零管理员输入、最后管理员
拒绝、非管理员目标和保留其他管理员时的允许结果。

## 运行时接入和 PostgreSQL 验收

`enforce_last_platform_admin_guard` 位于 `src/db/rbac.rs`。它在同一 PostgreSQL
写入事务中先按稳定的用户 ID 顺序锁定活跃内部员工，再通过平台角色继承关系重新计算
活跃平台管理员数量和目标状态。角色撤销路径还会模拟移除目标绑定后的有效角色集合，
只有目标会失去全部平台管理员来源时才执行最后管理员拒绝。普通角色撤销和非管理员
停用保持原有行为。它已接入以下写路径：

- `revoke_role_from_user`
- `revoke_role_from_principal`
- `update_user(active = false)`
- `set_user_active(false)`
- `delete_user`

拒绝时事务不会执行目标写入，并返回 `last_platform_admin`。RBAC、Principal 和用户
管理 HTTP 路由把该原因映射为 HTTP 409。`tests/k4_last_admin_runtime.rs` 在隔离
PostgreSQL 17 中覆盖最后管理员撤销、主体角色撤销、保留第二名管理员时的停用、最后
管理员停用拒绝，以及拒绝后的用户状态和角色保持不变。

定向验收命令如下：

```text
TEST_DATABASE_URL=<fresh PostgreSQL 17 URL> cargo test --locked --test k4_last_admin_runtime -- --ignored --nocapture --test-threads=1
```
