# K1.2 PostgreSQL 安全状态实现说明（历史记录）

当前开发源码使用 PostgreSQL 保存安全状态。现行部署和配置见 [部署手册](../operations/DEPLOYMENT.md)与[环境变量](../reference/ENVIRONMENT_VARIABLES.md)。

日期：2026-12-18。状态：K1.2 核心隔离适配器和普通密码认证入口已完成验收；生产切换保持独立边界。

本文件记录 K1.2 当时的实现和验收范围。当前运行时使用 PostgreSQL 安全状态、OAuth 事务和清理服务。生产部署仍需独立验收。

## 0. 当时的实现进展

2026-12-18 已在 `src/db/security_state.rs` 中完成隔离 PostgreSQL 适配器的边界补齐，并在独立 PostgreSQL 17 容器中执行 29 项 ignored 验收测试，结果为 29/29 通过；另用两个独立 probe 进程完成共享桶竞争验收。此次实现包括：

- `limit <= 0`、重复额度键和计数溢出均返回 `Unavailable`，不产生新写入。
- 成对额度保持两项都计数的事务语义；第二项锁等待失败时回滚首项；顺序额度首项超限时只提交首项并跳过后项。
- 无活动锁的登录状态返回 `Unlocked`，不会因可空锁定时间误报为存储不可用。
- 成功认证复核接收失败阈值；失败计数达到阈值但缺少活动锁时保留状态并拒绝清除。
- 两个独立 probe 进程分别创建连接池并竞争同一额度桶，最终结果为一次 `allowed:1`、一次 `exhausted:2`，数据库计数为 2。
- 隔离非超级用户角色只获得两张安全状态表的 DML；无关表读取、迁移 ledger 写入、`TRUNCATE`、建表和改表均被拒绝，临时角色已清理。
- 当时普通密码认证和 OIDC 密码登录已接入 PostgreSQL 安全状态复核。MFA、服务认证和管理认证尚未接入该切片。

本地 PostgreSQL 17 结果证明当前 K1.2 核心适配器在隔离环境的测试范围内通过。角色测试使用合成临时角色，不代表真实生产角色；独立 CI、生产角色授权和生产切换保持独立边界，K1.2 核心阶段退出记录见线性阶段状态文档。

2026-12-18 UTC 在当前主线补充 Rust 固定向量验收。`tests/k1_postgres_fixed_vectors.rs` 读取固定
向量文件，并在一次性 PostgreSQL 17.12 容器中执行两个 Rust 集成测试，覆盖 RATE-01 至 RATE-09
和 LOCK-01 至 LOCK-08，共 17 个向量。固定时间只通过
`PostgresSecurityStateStore::new_with_fixed_time` 注入测试事务；生产构造函数 `new(pool)` 仍使用
PostgreSQL 当前时间。结果为固定矩阵 2/2 通过，既有 `k1_postgres_security_state` 故障和并发测试
29/29 通过。`cargo fmt --all -- --check`、严格 Clippy 和差异检查均通过。测试使用的容器已删除，
并确认没有遗留资源。

LOCK-08 中 `check_login_lock` 的连接关闭路径已经由固定矩阵实际执行。新增的
`lock09_postgres_lost_commit_ack_preserves_active_lock` Rust 集成测试在活动锁分支注入
`COMMIT` 应答丢失，实际得到 `Unavailable`，并确认失败状态和活动锁保留，成功复核审计未写入。
`lock10_postgres_lost_commit_ack_marks_unlocked_recheck_unavailable` 和
`lock08_postgres_complete_success_lost_commit_ack_is_unavailable` 已在 PostgreSQL 17 中实际注入
未锁定 `complete_success` 路径。两项测试只确认存储层返回 `Unavailable`，允许失败状态和复核审计按
`0` 或 `1` 观察，并确认连接池可恢复；不能把未知提交写成保留或清除通过。存储层不会从该结果产生凭据。

### 当时 HEAD 的隔离验收记录

K1.2 核心证据提交为 `b021c4188ac7168033fde1226f7e1f99f97d6220`；当时仓库 HEAD 为 `1e506181e8b1b0a8d2b6dcb0127345e65b78704a`。在 PostgreSQL `17.12` loopback 隔离服务中，Rust 验收结果如下：

- `k1_postgres_fixed_vectors`：2/2，覆盖 RATE-01 至 RATE-09 和 LOCK-01 至 LOCK-08。
- `k1_postgres_security_state`：29/29，覆盖限流、登录锁定、清理、并发、锁等待、取消和 `COMMIT` 应答丢失。
- K1.2 范围内的双进程竞争：1/1；`k1_postgres_appstate_security_dual`：3/3，包含直接复核、过期快照拒绝和 HTTP token 签发前复核；`k1_postgres_role_boundary`：1/1。
- Rust lib 回归为 244 passed、13 ignored；`cargo check --locked --workspace --all-targets`、`cargo fmt --all -- --check`、严格 Clippy 和 `git diff --check` 通过。测试使用本地 PostgreSQL 17.12 服务并完成实际连接核验。

这些结果证明当时隔离适配器和普通密码认证复核的 Rust/PostgreSQL 核心验收范围已通过。它们不表示运行时已切换到真实生产数据库，也不表示生产运行角色或生产切换已验收；这些保持独立部署边界。K0/K1 核心阶段验收和 K2 授权记录见线性阶段状态文档。

## 1. 交付范围

K1.2 只覆盖以下安全状态：

- 普通认证、管理认证、OIDC 密码入口、服务认证、MFA、邮件和密码恢复使用的限流额度。
- 登录失败计数、活动锁定、失败计数过期和成功认证前的锁定复核。
- RATE-01 至 RATE-09 和 LOCK-01 至 LOCK-08 固定向量的 PostgreSQL 适配器。
- 受控连接池、数据库锁等待、事务提交不确定和两实例竞争测试。

K1.2 不覆盖以下范围：

- OAuth state 的持久化、原子消费、浏览器证明和账户关联。这些内容进入 K1.3。
- readiness、setup、Compose 和镜像不属于该切片的验收范围。
- 密码哈希执行期间持有数据库行锁。


## 2. 当时的数据设计

以下字段描述当时的设计边界。当前表和约束以 SQLx 迁移及 `src/db/security_state.rs` 为准。

### 2.1 限流桶

每个限流记录至少包含：

- key_digest：固定键编码生成的 32 字节摘要。不得存储原始主体、IP、服务标识或可逆拼接键。
- scope：有限登记值，例如 source、principal、service 或 machine。未知值拒绝。
- bucket_start：由 PostgreSQL 数据库时间和窗口计算的桶起点。
- count：非负、受上界保护的计数。
- expires_at：由窗口和数据库时间计算的过期时间。
- 创建和更新时间字段。

唯一约束必须覆盖 scope、key_digest 和 bucket_start。查询必须使用同一索引。应用运行角色只能访问本表所需的 DML 权限，不能执行 DDL 或修改迁移表。

### 2.2 登录状态

每个登录状态记录至少包含：

- key_digest：与当前共享锁定命名空间一致的固定摘要。
- failed_count：非负失败计数。
- locked_until：活动锁的绝对数据库时间；无活动锁时为 NULL。
- failure_expires_at：失败窗口的绝对数据库时间。
- credential_version 或等价版本字段，用于成功认证事务复核。
- 创建和更新时间字段。

key_digest 必须唯一。活动锁和失败窗口必须由索引支持。不能用缓存淘汰、进程重启或清理任务删除未过期的权威状态。

## 3. 结果和事务语义

存储层不得继续用单一 Boolean 表示所有结果。候选结果至少区分：

- Allowed：本次计数已确认提交，且未超过限额。
- Exhausted：本次拒绝已确认提交，计数仍按既定语义记账。
- Locked：活动锁已确认，不能清除或延长。
- Cleared：失败计数已确认删除或归零。
- Unavailable：连接、锁、SQL、超时或提交结果无法确认。不得签发凭据，不得自动补偿或重试未知写入。

每个操作使用数据库时间。应用节点本地时间只用于日志，不用于安全决策。

单额度操作在一个短事务内完成。成对额度操作必须在同一事务内完成两项计数和限额判断。事务失败时回滚已确认的同一事务写入；提交应答丢失时返回 Unavailable，不能根据客户端 I/O 错误推断回滚，也不能反向扣减或重复补偿。

普通认证入口将 Exhausted 和 Locked 映射为现有 429 契约，将 Unavailable 映射为 503。用户内省保留既有 200/active=false 兼容语义，任何改变必须另行评审。

## 4. 登录成功复核

密码验证和 bcrypt 执行不得持有登录状态行锁。认证流程必须在签发凭据前重新进入短事务，并按固定顺序：

1. 读取并锁定主体和登录状态。
2. 复核活动锁、主体状态和凭据版本。
3. 只有在复核仍允许时清除失败状态并写入会话或审计。
4. 提交成功后才向调用者返回凭据。

迟到的旧密码验证不能清除新锁，不能覆盖新凭据版本，不能签发已失效主体的凭据。事务取消、连接断开和提交不确定都必须拒绝本次认证，并保留可确认的安全状态。

## 5. 时间、锁和清理

PostgreSQL 安全状态适配器使用 1 秒连接池获取预算、3 秒 statement_timeout 和 1 秒 lock_timeout。statement_timeout 是事务内语句上限，lock_timeout 是锁等待子上限。连接池获取单独不超过 1 秒。超时后不执行无界重试。

清理任务只能按索引分批处理已过期记录，并设置每批上限。清理失败不改变在线决策。清理与在线写入使用相容锁序。清理不能删除有效窗口、活动锁或尚未确认提交的记录。

## 6. 权限边界

迁移角色与运行角色分离。运行角色需要业务表 DML 和序列使用权限，不应拥有建表、修改迁移账本、截断表或绕过行级安全策略的权限。使用隔离数据库中的实际运行角色连接，验证允许和拒绝的操作。部署权限见 [部署手册](../operations/DEPLOYMENT.md)。

## 7. 验收矩阵

实现 PR 至少需要以下真实 PostgreSQL 证据：

- RATE-01 至 RATE-09：固定时间、阈值包含、独立键、成对计数、顺序拒绝、配置边界、溢出、故障恢复和内省兼容。
- LOCK-01 至 LOCK-08：阈值锁定、失败窗口滑动、活动锁保持、成功清除、迟到凭据复核、异常恢复、并发迟到清除和命令/提交故障。
- 两个独立 Keylo 进程共享同一数据库的竞争和恢复。
- 连接池耗尽、锁等待超时、事务取消、提交应答丢失和旧状态清理竞态。
- 正确凭据、错误凭据、禁用主体和过期凭据的 HTTP 结果、令牌字段、会话、审计和计数状态。
- 正常路径、拒绝路径和 Unavailable 路径的固定指标与脱敏日志。

每项证据必须记录提交 SHA、测试命令、数据库版本、运行角色权限、测试数量、失败分类、清理结果和未验证边界。内存模型、静态 SQL 文本检查和 Redis 旧后端结果不能替代 PostgreSQL 证据。

## 8. 历史验收边界

K1.2 的固定向量、故障和双实例测试只证明对应候选的隔离行为。当前版本的数据库角色、备份恢复及生产环境仍须分别验收。
