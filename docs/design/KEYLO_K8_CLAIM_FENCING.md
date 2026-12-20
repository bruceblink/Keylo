# K8 任务认领与 fencing 设计

状态：K8 实施切片。本文只说明持久化任务认领记录和并发边界，不表示 K8 阶段已经完成。

## 术语和命名

| 术语 | English | 职责 | 不负责的内容 |
| --- | --- | --- | --- |
| 任务认领记录 | task claim | 保存一个任务当前的 worker、处理期限和 fencing token | 不保存任务输入或业务结果 |
| 处理期限 | lease | 规定当前 worker 可以继续写入的时间范围 | 不保证任务一定在期限内完成 |
| fencing token | fencing token | 每次重新认领递增的并发版本号，拒绝旧 worker 写入 | 不是身份认证凭据 |
| worker | worker | 使用当前 worker ID 和 token 执行任务 | 不绕过数据库校验直接更新认领记录 |

## 持久化状态

`scheduler_claims` 为每个任务保存一行，主键是 `task_id`。记录至少包含：

- `worker_id`：当前认领者的标识。
- `fencing_token`：首次认领从 `1` 开始。租期到期或上一次认领已经进入终态时，新的认领将它递增。
- `lease_expires_at`：处理期限的到期时间。
- `state`：`claimed`、`succeeded`、`failed` 或 `cancelled`。
- `attempt`：认领次数。它与任务目录中的执行次数分开保存。

表启用并强制使用 PostgreSQL RLS。调度数据库操作在显式 `Global` transaction 中执行。连接归还连接池时，transaction commit 或 rollback 会清理作用域设置；测试使用非超级用户、非 `BYPASSRLS` 角色复核这一点。

## 并发规则

1. `claim_scheduler_task` 使用 PostgreSQL 的唯一键冲突更新。没有记录时创建 token `1`；已有记录只有在租期到期或记录为终态时才允许替换。冲突更新在同一行上串行化，因此同一任务的同时认领只有一个成功结果。
2. 新认领使用数据库时钟计算到期时间。认领等待行锁时，过期判断仍以执行语句的当前时钟为准。
3. `renew_scheduler_task` 只接受当前 `task_id`、`worker_id` 和 `fencing_token`，并且要求状态为 `claimed` 且租期尚未到期。
4. `complete_scheduler_task` 和 `cancel_scheduler_task` 使用相同的 fencing 条件。旧 token、错误 worker、已到期租期或终态记录都会返回 `false`，不修改记录。
5. 认领替换后，旧 worker 即使仍在运行也不能续约、完成或取消新记录。调用方必须将 `false` 视为失去执行权，并停止后续受保护写入。
6. 取消分为两类：排队任务由任务目录的取消路径处理；正在执行的任务由当前 fencing token 调用 `cancel_scheduler_task`。租期到期后，旧 worker 的取消请求会被拒绝，新的 worker 可以重新认领后再决定是否取消。

该设计不承诺恰好一次执行。业务副作用仍必须使用任务幂等键或业务侧去重记录；fencing token 只保护调度记录和接入了该 token 校验的写入路径。

任务执行状态和结果写入使用 `start_scheduler_task` 与
`complete_scheduler_task_with_result`。这两个函数在同一 PostgreSQL
transaction 中校验 `task_id`、当前 `worker_id`、当前 `fencing_token` 和未到期的
`claimed` 状态；结果写入和 claim 完成同时提交。只更新 `scheduler_tasks` 而不校验
claim 的路径不满足 K8 退出条件。

## Rust 验收

`tests/scheduler_claims.rs` 使用两个独立 `PgPool` 连接 PostgreSQL 17，并覆盖：

- 两个连接同时争抢两个任务时每个任务只有一个成功认领者。
- 当前 token 续约成功，错误 worker 续约或完成失败。
- 处理期限到期后 token 从 `1` 递增到 `2`，旧 token 的完成和取消均失败。
- 终态记录可以重新认领，token 继续递增，当前 worker 可以取消。
- 非 `Global` 作用域看不到记录，显式 `Global` 作用域可以读取记录；连接池复用不会泄漏作用域。
- 迁移重复执行不会改变结果。

在新建的 PostgreSQL 17 数据库中执行：

```text
TEST_DATABASE_URL=<postgresql-17-url> cargo test --locked --test scheduler_claims -- --ignored --test-threads=1
```
