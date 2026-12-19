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

## 阶段状态表

| 阶段 | 当前状态 | 已有证据 | 未完成项 | 是否允许进入下一阶段 |
| --- | --- | --- | --- | --- |
| K0 Architecture Foundation | 实施中 / 核心基线已通过 | [K0 schema Rust 验收](../../tests/k0_schema_baseline.rs) 通过 1/1；[K0 基线证据](../design/KEYLO_K0_BASELINE_EVIDENCE.md)；[基础 schema migration](../../migrations/20260405120000_create_schema.sql)；[组织与角色 schema migration](../../migrations/20260809090000_add_saas_organization_domain.sql)；[内置角色与菜单 migration](../../migrations/20261221100000_seed_default_ordinary_role_and_menus.sql)；[部署运行角色初始化 SQL](../../docker/postgres-init/01-create-runtime-role.sh)；[运行角色权限 Rust 路径](../../src/db/mod.rs#L87)；[admin seed Rust 路径](../../src/startup.rs#L224)；[消费者和数据库清单](../design/KEYLO_K0_CONSUMER_SCHEMA_INVENTORY.md) | 消费者兼容矩阵列入 K11；生产数据迁移/恢复演练列入 K10；均不阻塞 3.0 新安装核心 | 否 |
| K1.1 安全状态契约 | 实施中 / 等待 K0 核心汇总 | [安全状态契约](../design/KEYLO_K1_SECURITY_STATE_CONTRACT.md)、[超时预算](../design/KEYLO_K1_TIMEOUT_BUDGET.md) | K0/K1 核心证据汇总和阶段验收仍需完成；消费者兼容盘点列入 K11 | 否 |
| K1.2 PostgreSQL 安全状态 | 实施中 / 隔离证据已通过 | 已推送 `c869619`：生产 OAuth 或 security backend 任一不是 postgres 时强制 Redis 密文/ACL 校验，两者均为 postgres 时不要求 Redis；已推送 `85bfd95`：生产仅两个 backend 都是 postgres 时跳过 Redis readiness，混合 backend 强制检查 Redis readiness；startup Rust tests 2/2、配置测试 3/3，fmt/Clippy 通过。[固定向量测试](../../tests/k1_postgres_fixed_vectors.rs) 2/2；[安全状态全矩阵](../../tests/k1_postgres_security_state.rs) 29/29（清理专用 PostgreSQL 17 fixture 残留后单线程通过）；[process competition](../../tests/k1_postgres_process_competition.rs) 3/3；[AppState security dual](../../tests/k1_postgres_appstate_security_dual.rs) 1/1；[角色边界](../../tests/k1_postgres_role_boundary.rs) 1/1 | 生产切换、独立发布证据仍缺 | 否 |
| K1.3 OAuth transaction | 实施中 / 隔离证据已通过 | 已推送 `0a66eff`，Postgres AppState 强制使用 `SecurityStateKey` typed store/consume；[OAuth transaction 测试](../../tests/k1_postgres_oauth_transactions.rs) 6/6；[AppState OAuth backend 测试](../../tests/k1_postgres_appstate_oauth_backend.rs) 1/1；[AppState 组合测试](../../tests/k1_postgres_appstate_combined.rs) 1/1（断言 versioned typed metadata）；[typed SecurityStateKey 测试](../../tests/k1_postgres_typed_security_keys.rs) 9/9。已推送 `4fa135d`：account fallback 缺少 `web/dist` 时保留 `<div id="root"></div>`，OIDC API mock 使用 UUID `client_id`；两个精确 Rust API tests 1/1 + 1/1，设置 `TEST_DATABASE_URL` 后 lib 244/244（14 ignored）、database integration 32/32、customer-support 1/1，之前两个 integration failures 已修复；fmt/Clippy 通过，未使用 Python 测试 | 生产切换仍缺；真实 IdP 留待后续部署验证，不作为当前核心阻塞 | 否 |
| K1.4 OIDC metadata cache | 实施中 / 隔离证据已通过 | 主计划记录 Rust 容量、版本和并发 miss 验收 | 生产镜像、多节点行为和生产配置仍缺 | 否 |
| K1.5 PostgreSQL-only 新安装 | 实施中 / 新安装核心验收 | [PostgreSQL-only Compose](../../docker-compose.postgres-only.yml)；[固定向量测试](../../tests/k1_postgres_fixed_vectors.rs) 2/2；[安全状态全矩阵](../../tests/k1_postgres_security_state.rs) 29/29；[AppState 组合测试](../../tests/k1_postgres_appstate_combined.rs) 1/1 | 生产镜像/配置和真实部署回归仍缺 | 否 |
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

1. 汇总 K0/K1 核心 Rust 证据并完成当前阶段验收记录；消费者兼容矩阵和生产数据迁移分别列入 K11/K10。
2. 在当前阶段继续执行 Rust PostgreSQL 17 验收和失败修复。
3. 只有 K0/K1 退出条件满足并完成阶段验收后，才恢复 K2；K4 stash 在此之前保持暂停。

历史 Redis journal、dual-run、旧卷转换和 Redis→PostgreSQL 迁移 CLI 不属于 3.0 全新安装范围。新安装直接使用 PostgreSQL-only 初始化。

K1.2 Rust 复核说明：首轮并发执行失败来自共享 fixture 残留和测试隔离问题，不作为实现失败；清理残留后，串行全矩阵最终通过。

K0/K1 不因历史消费者兼容或生产数据迁移暂停 3.0 新安装核心开发；这些内容仍需在 K10/K11 的独立范围内按计划验收。

本文件只记录线性推进状态，不修改主开发计划的功能要求，也不表示任何阶段已经完成。
