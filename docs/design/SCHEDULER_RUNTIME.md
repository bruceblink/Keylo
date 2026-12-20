# Scheduler Runtime Lifecycle

## 范围

`scheduler_runtime` 只负责进程内运行时生命周期。任务目录、任务状态、领取记录、租约到期时间、fencing token、重试计数和幂等记录均由 PostgreSQL 调度器保存。

运行时接收持久化领取结果中的 `task_id`、`worker_id`、`fencing_token` 和 `attempt`。它把同一个领取对象传给执行函数。执行函数完成业务副作用后，调用持久化调度器的 fenced completion 操作，并继续使用相同的 `fencing_token`。运行时不自行确认任务完成，也不保存本地幂等状态。

## 生命周期

- `spawn_claimed` 使用 Tokio `Semaphore` 限制并发任务数。
- 每个任务使用 Tokio `CancellationToken` 子令牌。服务停止时先取消根令牌，再等待任务完成。
- 执行函数 panic 会转换为 `Panicked` 结果。执行函数返回错误会转换为 `Failed` 结果。
- 在处理期限内不能完成的任务会被中止，并返回 `Aborted`。调用方必须按持久化 claim 的 fencing token 写入受控失败状态。
- `shutdown` 使用一个总等待期限。它返回每个任务的结果，并按任务 ID 排序，便于日志和验收复核。

## 恢复扫描

数据库恢复查询负责识别租约已过期且仍可处理的记录，并将记录转换为 `RecoveryCandidate`。`recover_scan` 逐条执行受控并发接入：重复运行中的任务会被跳过，容量不足和服务停止会被报告为跳过原因。扫描报告只表示任务已提交到进程内执行队列，不表示数据库任务已完成。

恢复执行仍需通过同一 fencing token 完成数据库状态写入。旧 worker 的迟到完成会被持久化 claim 层拒绝。任务重试次数和幂等副作用记录由数据库任务状态和业务事务保存。

## Rust 验收

`scheduler_runtime` 单元测试覆盖：

- 恢复扫描向执行函数传递 fencing token 和 attempt；
- worker panic 被转换为 `Panicked`；
- 可取消 worker 在优雅关闭时被回收；
- 不响应取消的 worker 在等待期限到期后被中止；
- 重复恢复候选在已有运行实例时被跳过。

这些测试不替代 PostgreSQL 双实例领取、租约过期、fencing completion 和幂等副作用测试。后者由调度器数据库验收专项负责。
