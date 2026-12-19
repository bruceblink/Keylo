# Keylo 线性阶段验收状态

## 术语和状态规则

- **阶段退出条件（stage exit criteria）**：某阶段在开发计划中列出的实现、测试、外部证据和回滚要求。局部测试通过不等于阶段退出条件满足。
- **隔离证据（isolated evidence）**：在本机 Docker、合成数据或独立 Router 中取得的证据。它不能证明实际生产实例或真实外部消费者行为。
- **仓库初始化证据（repository initialization evidence）**：迁移 SQL、部署角色初始化脚本和 Rust seed 路径。它证明仓库记录的初始化约定与执行路径，不单独证明当前生产数据内容。
- **外部证据（external evidence）**：责任方提供的生产数据迁移、外部消费者边界或其他不能从当前仓库推导的事实。
- **阶段状态**：`待开始`、`实施中`、`等待外部证据`、`阶段验收`。只有状态为 `阶段验收` 时，才允许进入下一阶段。

线性执行规则：

1. 主会话只协调当前阶段的任务。子代理不得启动后续阶段功能。
2. Rust 测试、格式检查和 Clippy 只能证明它们覆盖的范围。它们不能替代生产或外部证据。
3. 阶段存在未完成项时，继续修复当前阶段或等待证据，不用下一阶段的代码掩盖缺口。
4. 计划需要修改时，先核实当前事实和退出条件，再更新计划。计划更新不能自动授予生产切换权限。
5. 当前未验收的 K4 角色继承 runtime 修改保存在 Git stash `paused-k4-role-inheritance-before-linear-gates`，不参与当前阶段。

## 当前线性位置

当前线性位置是 **K0/K1**。K0 和 K1 的本地 Rust 证据已经有多项通过，但阶段退出条件仍未全部满足。K2 及其后阶段不允许继续开发。

## 当前 HEAD 核心隔离验收记录

当前 HEAD 为 `59487bb3ca21a20d79781ff5212e8273aef33dd3`（2026-12-19）。以下结果是当前源码树上的 Rust 和真实 PostgreSQL 隔离证据。它们记录 K0/K1 核心范围的验收结果，不代表生产切换、K1 全阶段退出或 K2 启动授权。

- **K0 初始化与基础 schema**：`k0_schema_baseline` 1/1；SQLx migration ledger、checksum、失败记录和 6 张核心表通过。`k4_default_ordinary_role` Rust 验收 1/1，核对 `ordinary_user` 稳定身份、三项只读菜单、注册和管理员创建时的默认角色、`super_admin` seed、`admin.full` 及幂等初始化。该测试仅作为 K0 初始化证据，不启动 K4 功能开发。
- **K0 失败和恢复路径**：`rate11_postgres_transaction_cancellation_does_not_commit_partial_state`、`rate12_postgres_pool_exhaustion_returns_unavailable_and_recovers`、`rate13_postgres_lost_commit_ack_returns_unavailable_without_replay`、`lock08_postgres_complete_success_lost_commit_ack_is_unavailable`、`lock08_postgres_recheck_lost_commit_ack_returns_unavailable_without_replay` 共 5/5 通过。结果覆盖取消、连接池恢复和提交应答丢失的拒绝行为；未知提交不被解释为回滚或成功。
- **K1.2 PostgreSQL 安全状态**：PostgreSQL 17.12 loopback 隔离 Compose 服务健康并完成实际连接核验，测试后已删除容器和网络。`k1_postgres_fixed_vectors` 2/2（RATE-01 至 RATE-09、LOCK-01 至 LOCK-08）；`k1_postgres_security_state` 29/29（含清理、并发、锁等待、取消和 lost COMMIT acknowledgement）；K1.2 范围内的独立进程竞争 1/1；`k1_postgres_appstate_security_dual` 1/1；`k1_postgres_role_boundary` 1/1。该轮未运行按 ignore 归入 K1.5 的其他进程测试，也未运行 K1.3 OAuth transaction 测试。
- **K1.3 AppState/OAuth transaction 回归**：在 PostgreSQL 17.12 loopback 隔离服务中，`k1_postgres_oauth_transactions` 6/6、`k1_postgres_appstate_oauth_backend` 1/1（包含跨 Router 消费和无 pool 时拒绝 local fallback）、`k1_postgres_appstate_combined` 1/1、`k1_postgres_typed_security_keys` 9/9 通过；typed metadata、跨 Router 消费/重放拒绝、错误登录失败记录持久化和 `Unavailable` 提交应答丢失边界均已核对。OIDC API mock 1/1、account recovery safe headers 1/1 通过。该轮只证明隔离 Rust/PostgreSQL 和 API mock 范围，不证明真实 IdP、生产切换或 K1 全阶段完成。
- **K1.4 OIDC metadata cache 回归**：`handlers::identity::tests` 10/10 通过，包含并发 discovery single-fill、`source.updated_at` 版本校验和缓存 JWKS；setup 的 PostgreSQL backend 不要求 Redis 1/1；metadata cache 正容量/TTL 配置 1/1；过期淘汰和迟到版本拒绝 1/1。结果只覆盖 Rust 单测/API mock 和隔离配置边界；生产镜像、多节点行为和生产配置仍未验证。
- **K1.5 PostgreSQL-only 部署边界**：`docker-compose.postgres-only.yml` 的 config/build 通过；隔离 PostgreSQL 17.12 healthy，迁移和 `seed-admin` 均以退出码 0 完成，runtime healthy；`healthz`、`readyz`、`metrics` 返回 200，`readyz` 报告 `database=ok` 和 `redis=disabled`；管理员 token 和 `/v1/admin/users` 返回 200。实际 `keylo_runtime` 角色为 `NOSUPERUSER/NOCREATEDB/NOCREATEROLE/NOBYPASSRLS/NOINHERIT`，安全状态表 DML 通过，`_sqlx_migrations` 写入和 schema CREATE 被拒绝，runtime 的 CREATE TABLE/TRUNCATE/users/ledger INSERT 均被拒绝；`ordinary_user` 1 个、默认权限 3 个、菜单资源 3 个。runtime 和 PostgreSQL 重启后 healthz/readyz 仍为 200。HTTP 回归中管理员 token 和用户列表为 200，错误认证为 401×4 后 429×2，OAuth provider create 为 200、start 为 303、无 Cookie callback 和重复 callback 均为 400。另有 Rust 进程验收 `process_competition_postgres_two_independent_oauth_consumers_allow_one` 1/1 与 `process_restart_postgres_oauth_state_survives_closed_pool_and_stays_consumed` 1/1；测试使用 PostgreSQL 17.12 loopback Compose，健康/连接核验和资源清理通过。临时 secrets、卷和网络已清理。该轮未运行独立 cargo Rust HTTP 回归；真实 IdP、生产镜像、多节点和真实生产切换仍未验收。
- **工具和清理**：`cargo fmt --all -- --check`、`cargo clippy --locked --workspace --all-targets -- -D warnings`、`git diff --check` 通过。真实数据库测试只使用 Rust 测试代码和 PostgreSQL 17.12 隔离服务。

本记录不把生产运行角色授权、生产-only 切换、远程 CI、外部消费者兼容、历史性能诊断或生产数据迁移写成当前 K0/K1 核心阻塞。生产-only 切换留在 K1.5/部署验收，生产数据迁移留在 K10，消费者迁移留在 K11；性能长尾和历史取消归因继续作为诊断记录。当前 K0/K1 仍保持实施中，K2 不允许进入。

## 阶段状态表

| 阶段 | 当前状态 | 已有证据 | 未完成项 | 是否允许进入下一阶段 |
| --- | --- | --- | --- | --- |
| K0 Architecture Foundation | 实施中 / 核心验收记录已补齐 | [K0 schema Rust 验收](../../tests/k0_schema_baseline.rs) 通过 1/1；当前 HEAD 初始化和失败恢复记录见上文；[K0 基线证据](../design/KEYLO_K0_BASELINE_EVIDENCE.md)；[基础 schema migration](../../migrations/20260405120000_create_schema.sql)；[组织与角色 schema migration](../../migrations/20260809090000_add_saas_organization_domain.sql)；[内置角色与菜单 migration](../../migrations/20261221100000_seed_default_ordinary_role_and_menus.sql)；[部署运行角色初始化 SQL](../../docker/postgres-init/01-create-runtime-role.sh)；[运行角色权限 Rust 路径](../../src/db/mod.rs#L87)；[admin seed Rust 路径](../../src/startup.rs#L224)；[消费者和数据库清单](../design/KEYLO_K0_CONSUMER_SCHEMA_INVENTORY.md) | 历史性能诊断继续保留；消费者兼容矩阵列入 K11；生产数据迁移/恢复演练列入 K10 | 否 |
| K1.1 安全状态契约 | 实施中 / 核心契约和预算证据已汇总 | [安全状态契约](../design/KEYLO_K1_SECURITY_STATE_CONTRACT.md)、[超时预算](../design/KEYLO_K1_TIMEOUT_BUDGET.md)、当前 HEAD K0/K1 核心验收记录 | K1 核心阶段仍需按线性计划完成统一记录；消费者兼容盘点列入 K11 | 否 |
| K1.2 PostgreSQL 安全状态 | 实施中 / 隔离核心验收已通过 | 已推送 `c869619`：生产 OAuth 或 security backend 任一不是 postgres 时强制 Redis 密文/ACL 校验，两者均为 postgres 时不要求 Redis；已推送 `85bfd95`：生产仅两个 backend 都是 postgres 时跳过 Redis readiness，混合 backend 强制检查 Redis readiness；startup Rust tests 2/2、配置测试 3/3；当前 HEAD 固定向量 2/2、安全状态矩阵 29/29、K1.2 进程竞争 1/1、AppState security dual 1/1、角色边界 1/1，详见上文 | 生产-only 切换归入 K1.5；生产角色和发布证据不作为本适配器核心记录的阻塞 | 否 |
| K1.3 OAuth transaction | 实施中 / 隔离证据已通过 | 已推送 `0a66eff`，Postgres AppState 强制使用 `SecurityStateKey` typed store/consume；[OAuth transaction 测试](../../tests/k1_postgres_oauth_transactions.rs) 6/6；[AppState OAuth backend 测试](../../tests/k1_postgres_appstate_oauth_backend.rs) 1/1；[AppState 组合测试](../../tests/k1_postgres_appstate_combined.rs) 1/1（断言 versioned typed metadata）；[typed SecurityStateKey 测试](../../tests/k1_postgres_typed_security_keys.rs) 9/9。当前 HEAD 另完成跨 Router 消费/重放、错误登录失败持久化、Unavailable 提交应答边界、OIDC API mock 1/1 和 account recovery safe headers 1/1。已推送 `4fa135d`：account fallback 缺少 `<div id="root"></div>`，OIDC API mock 使用 UUID `client_id`；完整 Rust 回归和工具检查通过 | 真实 IdP、生产切换和部署配置仍未验收，不作为当前核心隔离证据的替代项 | 否 |
| K1.4 OIDC metadata cache | 实施中 / 隔离 Rust 证据已通过 | `handlers::identity` 10/10；setup PostgreSQL backend no-Redis 1/1；capacity/TTL 1/1；eviction/late-version 1/1；当前 HEAD 记录见上文 | 生产镜像、多节点行为和生产配置仍缺 | 否 |
| K1.5 PostgreSQL-only 新安装 | 实施中 / 隔离部署边界已通过 | 当前 HEAD 记录见上文：Compose config/build、迁移、seed-admin、runtime/数据库重启恢复、Rust 进程竞争/重启恢复、healthz/readyz/metrics、管理员 API、HTTP 回归、运行角色权限、普通角色/菜单和 Redis disabled | 独立 cargo Rust HTTP 回归未运行；真实 IdP、生产镜像、多节点和真实生产切换仍缺 | 否 |
| K2 Cluster-ready IAM | 实施中但等待 K1 | [刷新会话 HTTP 双 Router](../../tests/k2_refresh_session_http_dual.rs)、[黑名单 HTTP 双 Router](../../tests/k2_blacklist_http_dual.rs) 等隔离证据 | 真实多进程、数据库 HA、生产密钥窗口、生产撤销时限、Passkey 和生产 IdP | 否 |
| K3 Multi-tenancy | 实施中 / 等待决策 | [Tenant 决策矩阵](../design/KEYLO_K3_TENANT_DECISION_MATRIX.md)；[组织约束测试](../../tests/k3_organization_scope_constraints.rs) | 客户到 Tenant 映射、平台对象归属、RLS 表清单、JWT/session context、事务上下文和回滚方案 | 否 |
| K4 Enterprise RBAC/API Registry | 暂停 | [候选 API registry 基线](../design/KEYLO_K4_API_REGISTRY_BASELINE.md)、候选 registry Rust 测试和角色图测试 | 全量路由分类、权限映射、默认拒绝、角色继承 runtime 接入、BOLA/BFLA、撤权并发和生产消费者 | 否；K4 stash 已暂停 |
| K5 ABAC Policy Engine | 待开始 | 无阶段退出证据 | AST、策略校验、默认拒绝、数据范围、撤权、分页和导出约束 | 否 |
| K6 Administration Console | 待开始 | 无阶段退出证据 | React/Vite 页面、真实浏览器写操作和错误状态闭环 | 否 |
| K7 Enterprise Administration | 待开始 | 无阶段退出证据 | 部门、岗位、菜单、文件、导入导出、Passkey 和浏览器验收 | 否 |
| K8 Distributed Scheduler | 待开始 | 无阶段退出证据 | 持久化任务、领取锁、fencing、恢复、幂等和双实例验收 | 否 |
| K9 SaaS Application Foundation | 待开始 | 无阶段退出证据 | 应用注册、租户自助、权益、配额和隔离验收 | 否 |
| K10 Migration and Release Acceptance | 待开始 | 无阶段退出证据 | Keystone 迁移、备份恢复、真实镜像、发布资产和回滚证据 | 否 |
| K11 Consumer Migration and Retirement | 待开始 | 无阶段退出证据 | ForgeLab/其他消费者迁移、真实浏览器、旧入口退役和归档窗口 | 否 |

## 当前下一步

生产客户清单属于运行时数据，不作为 K0/K1 阶段阻塞项。HTTP 端到端时限和正式性能判据也不作为本轮阻塞项。

1. 已完成当前 HEAD 的 K0/K1 核心 Rust/PostgreSQL 隔离验收记录；继续只处理当前阶段发现的核心缺口。
2. 保持 K1.5 生产-only 切换、K10 生产数据迁移和 K11 消费者兼容的独立范围，不把它们提前并入 K0/K1.2。
3. 只有 K0/K1 退出条件满足并完成阶段验收后，才恢复 K2；K4 stash 在此之前保持暂停。

历史 Redis journal、dual-run、旧卷转换和 Redis→PostgreSQL 迁移 CLI 不属于 3.0 全新安装范围。新安装直接使用 PostgreSQL-only 初始化。

K1.2 Rust 复核说明：首轮并发执行失败来自共享 fixture 残留和测试隔离问题，不作为实现失败；清理残留后，串行全矩阵最终通过。

K0/K1 不因历史消费者兼容或生产数据迁移暂停 3.0 新安装核心开发；这些内容仍需在 K10/K11 的独立范围内按计划验收。

本文件只记录线性推进状态，不修改主开发计划的功能要求，也不表示任何阶段已经完成。
