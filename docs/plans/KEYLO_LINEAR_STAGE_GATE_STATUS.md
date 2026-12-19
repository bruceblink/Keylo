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

当前线性位置是 **K3**。K0/K1 核心功能和 K2 IAM 核心功能已经完成 Rust 与 PostgreSQL 17.12 隔离验收。K3 是当前唯一线性实施阶段，未进入 K4。真实生产切换、数据库 HA、镜像 digest 发布、多节点部署、真实 Auth0/GitHub 网络和历史数据迁移仍保持独立边界。

## 当前 HEAD 核心隔离验收记录

当前代码基线为 `d10e29f`。K1.2 核心代码证据来自 `b021c41`，后续代码基线增加了 Auth0 preset、PostgreSQL-only Compose 配置修复、K2.2 HTTP 测试 fixture 修复、真实 OS 进程 refresh-session 验收和 K3 基础切片。以下结果记录 K0/K1、K2 核心隔离 Rust 验收及 K3 基础切片；数据库 HA、真实生产切换和其他外部边界保持独立。

- **K0 初始化与基础 schema**：`k0_schema_baseline` 1/1；SQLx migration ledger、checksum、失败记录和 6 张核心表通过。`k4_default_ordinary_role` Rust 验收 1/1，核对 `ordinary_user` 稳定身份、三项只读菜单、注册和管理员创建时的默认角色、`super_admin` seed、`admin.full` 及幂等初始化。该测试仅作为 K0 初始化证据，不启动 K4 功能开发。
- **K0 失败和恢复路径**：`rate11_postgres_transaction_cancellation_does_not_commit_partial_state`、`rate12_postgres_pool_exhaustion_returns_unavailable_and_recovers`、`rate13_postgres_lost_commit_ack_returns_unavailable_without_replay`、`lock08_postgres_complete_success_lost_commit_ack_is_unavailable`、`lock08_postgres_recheck_lost_commit_ack_returns_unavailable_without_replay` 共 5/5 通过。结果覆盖取消、连接池恢复和提交应答丢失的拒绝行为；未知提交不被解释为回滚或成功。
- **K1.2 PostgreSQL 安全状态**：PostgreSQL 17.12 loopback 隔离服务健康并完成实际连接核验。`k1_postgres_fixed_vectors` 2/2（RATE-01 至 RATE-09、LOCK-01 至 LOCK-08）；`k1_postgres_security_state` 29/29（含清理、并发、锁等待、取消和 lost COMMIT acknowledgement）；K1.2 范围内的独立进程竞争 1/1；`k1_postgres_appstate_security_dual` 3/3，覆盖普通密码认证签发前的用户/主体/凭据版本/锁状态复核、过期快照拒绝和 HTTP token 回归；`k1_postgres_role_boundary` 1/1。Rust lib 回归为 244 passed、13 ignored，fmt、workspace check、严格 Clippy 和差异检查通过。该轮未运行按 ignore 归入 K1.5 的其他进程测试，也未运行 K1.3 OAuth transaction 测试。
- **K1.3 AppState/OAuth transaction 回归**：在 PostgreSQL 17.12 loopback 隔离服务中，`k1_postgres_oauth_transactions` 6/6、`k1_postgres_appstate_oauth_backend` 1/1（包含跨 Router 消费和无 pool 时拒绝 local fallback）、`k1_postgres_appstate_combined` 1/1、`k1_postgres_typed_security_keys` 9/9 通过；typed metadata、跨 Router 消费/重放拒绝、错误登录失败记录持久化和 `Unavailable` 提交应答丢失边界均已核对。Auth0 identity source preset 支持 tenant/domain、默认 OIDC scopes 和 `connection=github`，`test_admin_can_create_auth0_identity_source_preset` 通过；OIDC API mock 1/1、account recovery safe headers 1/1 通过。真实 Auth0/GitHub 网络不在本地核心验收范围。
- **K1.4 OIDC metadata cache 回归**：`handlers::identity::tests` 10/10 通过，包含并发 discovery single-fill、`source.updated_at` 版本校验和缓存 JWKS；setup 的 PostgreSQL backend 不要求 Redis 1/1；metadata cache 正容量/TTL 配置 1/1；过期淘汰和迟到版本拒绝 1/1。Auth0 OIDC 示例和 GitHub connection 由 Rust API mock 覆盖。生产镜像的本地构建已在 K1.5 Compose 验收中完成；多节点属于 K2 后续范围。
- **K1.5 PostgreSQL-only 部署边界**：`docker-compose.postgres-only.yml` 的 config/build 通过；Docker 29.10.1、Compose 5.8.1 和 PostgreSQL 17-alpine 本地实测中，迁移、`seed-admin` 和 runtime 均成功，`healthz`、`readyz`、`metrics` 返回 200，`readyz` 报告 `database=ok`、`redis=disabled` 和 setup 已关闭；管理员 token 和 `/v1/admin/users` 返回 200。实际 `keylo_runtime` 角色为 `NOSUPERUSER/NOCREATEDB/NOCREATEROLE/NOBYPASSRLS/NOINHERIT`，安全状态表 DML 通过，`_sqlx_migrations` 写入和 schema CREATE 被拒绝，runtime 的 CREATE TABLE/TRUNCATE/users/ledger INSERT 均被拒绝；`ordinary_user` 1 个、默认权限 3 个、菜单资源 3 个。runtime 和 PostgreSQL 重启后 healthz/readyz 仍为 200。HTTP 回归中管理员 token 和用户列表为 200，错误认证为 401×4 后 429×2，OAuth provider create 为 200、start 为 303、无 Cookie callback 和重复 callback 均为 400。另有 Rust 进程验收 `process_competition_postgres_two_independent_oauth_consumers_allow_one` 1/1 与 `process_restart_postgres_oauth_state_survives_closed_pool_and_stays_consumed` 1/1；临时 secrets、卷和网络已清理。真实生产部署、镜像 digest、多节点和真实 Auth0/GitHub 网络不在本轮核心验收范围。
- **工具和清理**：`cargo fmt --all -- --check`、`cargo clippy --locked --workspace --all-targets -- -D warnings`、`git diff --check` 通过。真实数据库测试只使用 Rust 测试代码和 PostgreSQL 17.12 隔离服务。
- **K2.1 JWT keyset 纯校验**：`jwt_key_is_live_at` 使用严格的 `expires_at > now` 规则，`jwt_passive_key_matches` 拒绝 unknown、retired 和到期时刻的 passive `kid`。`models::jwt::tests` 9/9 通过，覆盖固定时钟边界、启动加载、过期 passive、rotation、rollback、reload、retire 和 key id 唯一性；`jwt_key_storage::tests` 7/7 通过，覆盖 persistence failure、事务文件恢复和中断恢复。`cargo fmt`、workspace check、严格 Clippy 和差异检查通过。该结果是 K2.1 的隔离 Rust 验收，不证明真实多进程、数据库 HA 或生产密钥窗口。
- **K2.2 会话、MFA 和在线撤销核心切片**：在 PostgreSQL 17.12 本地服务中，`k2_refresh_session_dual` 1/1、`k2_refresh_session_http_dual` 1/1、`k2_mfa_recovery_dual` 1/1、`k2_blacklist_dual` 1/1、`k2_blacklist_http_dual` 1/1 通过。结果覆盖 refresh token 单胜者旋转和 replay 撤销、MFA recovery code 单胜者消费、跨连接池黑名单读取及过期清理、HTTP Router 关闭后的 401 撤销核验。HTTP 双 Router 测试补充了加密 OAuth provider keyring fixture，避免在数据库策略初始化阶段提前失败。该结果是同一进程内独立 Router/连接池的隔离验收，不证明真实多进程、数据库 HA、生产撤销时限或 Passkey。
- **K2.2 真实进程边界**：`k2_refresh_session_process` 1/1 使用两个独立 Rust OS 进程和 PostgreSQL 17.12；一个进程旋转 refresh token，另一个进程观察 replay，原会话被撤销且只保留一个有效替代 token。进程输出只保留固定结果，临时数据库服务、测试数据和临时密码已清理。该结果不证明数据库 HA、生产撤销时限、Passkey 或完整生产多进程矩阵。
- **K3 Tenant 默认新安装切片**：已推送 `f3049b1`，新增可重跑 migration `20261222090000_add_default_tenant_scope.sql`，创建稳定 `tenant-default`，将 `org-internal` 映射到该 Tenant，并为 `organizations.tenant_id` 增加默认值、非空约束和外键。未映射的其他 Organization 会使 migration 明确失败，避免隐式合并旧生产客户。Rust PostgreSQL 17 测试 `k3_tenant_default` 1/1 覆盖默认 Tenant、映射、重复 migration 幂等、组织创建默认 Tenant、未知 Tenant 外键拒绝和不同 Tenant 组织无成员 role binding 拒绝。该切片不增加其他表的 `tenant_id`，不启用 RLS，不设置事务 Tenant context。
- **K3 核心对象 Tenant scope 切片**：已推送 `0bfda73`，为 `resources`、`oidc_clients`、`service_clients` 增加 `tenant_id`，按 `organization_id` 安全回填；平台对象保留 NULL；新增组织/Tenant 复合外键、NULL scope 检查、索引和自动填充/错配拒绝 trigger。Rust PostgreSQL 17 测试 `k3_core_tenant_scope` 1/1 覆盖平台/组织对象范围和错配拒绝。
- **K3 事务 Tenant context 切片**：已推送 `9bdb81c`，新增 `VerifiedTenantId` 和显式 PostgreSQL transaction helper。只有同一 transaction 内核验 active Tenant 与 principal active membership 后才能调用 `SET LOCAL keylo.tenant_id`；缺失、unknown、disabled Tenant 被拒绝。Rust PostgreSQL 17 测试 `k3_tenant_context` 1/1 覆盖读取 current_setting、commit/rollback、连接池复用和 task cancel 清理。该 helper 尚未接入所有请求路径，RLS 未启用。
- **K3 devices/machine credentials/refresh sessions Tenant scope 切片**：已推送 `531743b`，新增可重跑 migration `20261222110000_add_tenant_scope_to_machine_and_refresh.sql`，为 `device_principal_scopes`、`machine_credentials` 和 `refresh_sessions` 增加 `tenant_id`；按 `organization_id` 回填，平台行保留 NULL；未知或错配映射明确失败；新增组织/Tenant parity CHECK、复合外键、Tenant 索引、自动填充/错配拒绝 trigger 和机器/refresh scope immutable 约束。`set_tenant_context_for_organization` 由数据库 Organization 映射和 active membership 派生已核验 Tenant，并接入设备、机器凭据及 refresh 创建/更新/rotation 的部分路径。Rust PostgreSQL 17 `k3_machine_refresh_tenant_scope` 1/1 覆盖 migration body 重跑幂等、平台/组织行、跨 Tenant 拒绝、refresh rotation 和 device scope；现有 database integration 两个相关测试各 1/1。RLS 未启用。
- **K3 sessions/browser sessions/audit Tenant scope 切片**：已推送 `1b5a0e9`，新增可重跑 migration `20261222120000_add_tenant_scope_to_sessions_and_audit.sql`，为 `sessions`、`oidc_browser_sessions`、`audit_logs` 和 `authorization_audit_logs` 增加 `tenant_id`；按 user/principal membership 或 Organization 回填，平台和无租户审计记录保留 NULL，未知 Organization 与多 Tenant 歧义明确失败；新增 parity CHECK、Tenant 索引、scope trigger 和 authorization audit immutable 约束。`create_session`、`create_browser_session`、`create_audit_log` 和 `create_authorization_audit_log_in_organization` 接入已核验 Tenant context。Rust PostgreSQL 17 `k3_sessions_audit_tenant_scope` 1/1 覆盖 migration body 重跑、browser/session/audit 平台与组织范围、跨 Tenant 拒绝和 context 复用；database audit 3/3；browser integration 3/3。customer support、RLS 和 JWT/session 全流程未完成。
- **K3 customer support Tenant scope 切片**：已推送 `3b97ceb`，新增可重跑 migration `20261222130000_add_tenant_scope_to_customer_support.sql`，为 `customer_support_access_grants`、`customer_support_access_grant_operations` 和 `customer_support_audit_logs` 增加 `tenant_id`；按 Organization 回填，未知 Organization 明确失败；新增 parity CHECK、复合外键、Tenant 索引、scope trigger 和 grant/audit immutable 约束。客服 grant、operation、创建/撤销审计写入接入已核验 membership context，保留跨组织客服授权语义。Rust PostgreSQL 17 `k3_customer_support_tenant_scope` 1/1 覆盖迁移重跑、授权/操作/审计范围、跨 Tenant 拒绝、撤销审计和 context 复用；现有 customer_support integration 1/1。RLS、JWT/session 全流程和后台任务未完成。
- **K3 RLS scope preflight**：已推送 `5e8a35b`，新增 `VerifiedTenantScope::{Tenant,Global}` transaction helper；Tenant/Global 均使用 `SET LOCAL`，缺 context/未知 scope 默认拒绝，Global 只通过显式 helper 选择，连接池复用、rollback、cancel 清理通过。Rust PostgreSQL 17 `k3_tenant_scope_context` 2/2，同时核对 runtime role fixture 为 `NOSUPERUSER/NOBYPASSRLS`。本切片没有启用任何表的 RLS：现有 legacy pool 读写和全局管理路径仍未统一传入 Tenant/Global context，直接 `ENABLE/FORCE RLS` 会阻断启动和 HTTP；下一步先补齐路径接入，再按表启用 RLS。
- **K3 organization 请求路径 context 切片**：已推送 `b7c0983`。平台 organization 创建/列表/状态、成员和角色 binding 操作使用显式 Global transaction；已验证 Claims 的 active organization membership 派生 Tenant context，接入 delegated organization 成员列表/写入和组织角色读取/绑定/撤销路径。Rust PostgreSQL 17 `k3_organization_path_context` 1/1 覆盖创建/列表、成员/角色绑定、跨 Tenant 拒绝、rollback/cancel 和连接池复用；database integration 3/3；HTTP integration 2/2。`join` pending 成员路径在该基线仍使用显式 Global，因为 pending 用户没有 active membership；后续由 `5a9eb7e` 接入独立 onboarding context。RLS 未启用，其他 legacy pool 请求、后台任务和 JWT/session 全流程仍未完成。
- **K3 resource 请求路径 context 切片**：已推送 `f3ffb57` 和 `5692074`。资源 create/list/update/get/history/revert/permission 路径使用显式 Tenant/Global transaction，资源父级范围不匹配、缺少 context 或跨 Tenant 操作会拒绝；`k3_resource_path_context` 1/1，现有 HTTP `test_organization_authorization_is_live_and_cross_tenant_safe` 1/1。RLS、JWT/session 全流程和其他 legacy pool 路径仍未完成。
- **K3 OIDC/service client 请求路径 context 切片**：已推送 `0f3b227`。组织 manager 的 OIDC/service client create/list/get/update/rotate 使用已核验 Tenant context，平台对象使用显式 Global；Rust PostgreSQL 17 `oidc_and_service_paths_keep_organization_scope_in_one_tenant` 1/1，HTTP `test_organization_oidc_client_is_scoped_and_live` 1/1、`test_external_customer_owner_manages_only_organization_services` 1/1。未接入的 JWT/session 全流程、RLS、后台任务和全部 legacy pool 请求仍未完成。
- **K3 JWT/session context 切片**：已推送 `8273a62`、`7c7fc46` 和 `6131972`。refresh session 列表/撤销、JWT `tenant_id` claim 与 refresh 一致性、browser session 解析/撤销、legacy session cleanup 使用显式 Tenant/Global transaction；`k3_jwt_session_path_context` 1/1、legacy session Rust PostgreSQL 17 2/2、browser integration 8/8 通过。`join` pending onboarding 已由 `5a9eb7e` 补齐；其他 legacy pool 路径、RLS 和全部 JWT/session 请求路径仍需继续核对。
- **K3 recovery token 路径**：已推送 `60322e6`、`41e02c5`。密码重置和邮箱验证的 issue/consume/revoke 在事务内派生 Tenant 或显式 Global scope，delivery-failure revoke 不再直接使用无范围连接池写入；Rust PostgreSQL 17 定向测试 1/1 覆盖 token 消费、匿名审计 NULL、浏览器会话撤销、邮箱验证撤销、密码重置撤销和连接池上下文清理。identity cleanup、其他 legacy audit 和 RLS 仍未完成。
- **K3 identity source/principal administration paths**：已推送 `d3600b7` 和 `86fefd7`。identity source admin list/create/get、OIDC/service link 管理边界和 principal/admin/audit 列表、角色/权限及授权审计清理使用已核验 Tenant/Global scope；两个 Rust PostgreSQL 17 定向测试各 1/1。后续 `b291f82`、`5a9eb7e` 和 `d10e29f` 分别补齐 identity update/link、pending onboarding 和 public OIDC callback transaction scope；其余 identity cleanup/audit、legacy principal/user role paths、RLS 和后台任务仍未完成。
- **K3 recovery、identity link、onboarding、callback、user administration 和 JIT identity mapping paths**：已推送 `60322e6`、`41e02c5`、`b291f82`、`3c090aa`、`5a9eb7e`、`d10e29f`、`8f5676c`、`578badc`、`5fc9b83`、`87ab687`、`845f20a`、`d4e0890`、`821537a` 和 `548a11e`。password reset/email verification issue、consume、revoke、identity source update/list/link/unlink、principal/user administration、pending onboarding 和 public OIDC callback transaction、JIT membership、external subject mapping、OIDC unlink 后的 session revoke 和 audit、后台 audit cleanup、legacy role/permission writers、third-party import、machine legacy pool、service legacy pool 使用已核验 Tenant/Global scope；其中 `k3_machine_legacy_pool_context` 1/1、`k3_service_legacy_pool_context` 1/1。RLS final preflight 检查 14/14 Tenant 表、0 policy、0 ENABLE/FORCE、105 direct-pool candidates，status=blocked；recovery 定向 Rust 测试 1/1、identity source path 3/3、`k3_background_cleanup_context` 1/1、`k3_legacy_role_path_context` 1/1、`k3_third_party_import_context` 1/1、`k3_rls_final_preflight` 1/1、onboarding 1/1、callback 1/1、user listing 1/1。`TEST_DB_PORT=55455 ./scripts/run_tests.sh` 在 `3c090aa` 基线通过 lib 249/249（13 ignored）、database 32/32、integration 98/98（1 ignored）、load 3/3、customer-support 1/1、RBAC 12/12、OAuth 4/4、SMTP 4/4、user 15/15。其余 identity cleanup/audit、RLS、其他 legacy pool 和后台任务仍未完成；RLS preflight 仍为 blocked，未启用 RLS。

本批次只运行上述 K3 定向 Rust PostgreSQL 17 测试、两个 HTTP 集成测试、fmt、workspace check、严格 Clippy 和 `git diff --check`；没有重跑 `scripts/run_tests.sh` 全套测试，因此不把完整测试套件标记为通过。

本记录不把真实生产运行角色授权、远程 CI、外部消费者兼容、历史性能诊断、生产数据迁移、镜像 digest、多节点或真实 Auth0/GitHub 网络写成 K0/K1/K2 核心阻塞。K0/K1 核心阶段和 K2 IAM 核心阶段已完成验收，生产数据迁移留在 K10，消费者迁移留在 K11；数据库 HA 和生产窗口按独立部署范围核对。

## 阶段状态表

| 阶段 | 当前状态 | 已有证据 | 未完成项 | 是否允许进入下一阶段 |
| --- | --- | --- | --- | --- |
| K0 Architecture Foundation | 阶段验收 / 核心完成 | [K0 schema Rust 验收](../../tests/k0_schema_baseline.rs) 通过 1/1；初始化、失败恢复、内置角色和运行角色证据见上文 | 历史性能诊断继续保留；消费者兼容矩阵列入 K11；生产数据迁移/恢复演练列入 K10 | 是 |
| K1.1 安全状态契约 | 阶段验收 / 核心完成 | [安全状态契约](../design/KEYLO_K1_SECURITY_STATE_CONTRACT.md)、[超时预算](../design/KEYLO_K1_TIMEOUT_BUDGET.md)、固定向量和 PostgreSQL 证据见上文 | 外部消费者和生产迁移保持 K11/K10 独立范围 | 是 |
| K1.2 PostgreSQL 安全状态 | 阶段验收 / 核心完成 | 已推送 `c869619`、`85bfd95` 和 `b021c41`；固定向量 2/2、安全状态矩阵 29/29、进程竞争 1/1、AppState security dual 3/3、角色边界 1/1 | 真实生产切换不属于本地核心验收 | 是 |
| K1.3 OAuth transaction | 阶段验收 / 核心完成 | 已推送 `0a66eff`、`4fa135d`；OAuth transaction 6/6、AppState OAuth backend 1/1、组合测试 1/1、typed SecurityStateKey 9/9、Auth0 preset API mock 和 workspace 回归通过 | 真实 Auth0/GitHub 网络属于后续可选部署验证 | 是 |
| K1.4 OIDC metadata cache | 阶段验收 / 核心完成 | `handlers::identity` 10/10；setup PostgreSQL backend no-Redis 1/1；capacity/TTL 1/1；eviction/late-version 1/1；Auth0 OIDC mock 已通过 | 多节点行为和集群协调进入 K2 | 是 |
| K1.5 PostgreSQL-only 新安装 | 阶段验收 / 核心完成 | `1e50618` 的 Compose config/build、PostgreSQL 17 启动、迁移、seed-admin、runtime/数据库重启恢复、运行角色权限、healthz/readyz/metrics、管理员 API 和 HTTP 回归通过 | 真实生产切换、镜像 digest 发布和多节点部署保持独立边界 | 是 |
| K2 Cluster-ready IAM | 阶段验收 / 核心完成 | K2.1 JWT keyset 9/9 + 7/7；K2.2 refresh session 2/2、MFA recovery 1/1、blacklist 2/2；真实 OS 进程 refresh-session 1/1；真实 PostgreSQL 17 Rust 验收见上文 | 数据库 HA、生产密钥窗口、生产撤销时限、Passkey 和完整生产多进程矩阵保持独立边界 | 是 |
| K3 Multi-tenancy | 实施中 / Tenant scope 基础切片和主要请求路径已完成，RLS preflight 完成 | [Tenant 决策矩阵](../design/KEYLO_K3_TENANT_DECISION_MATRIX.md)；`f3049b1`、`0bfda73`、`9bdb81c`、`531743b`、`1b5a0e9`、`3b97ceb`、`5e8a35b`、`b7c0983`、`f3ffb57`、`5692074`、`0f3b227`、`8273a62`、`7c7fc46`、`6131972`、`60322e6`、`41e02c5`、`d3600b7`、`86fefd7`、`b291f82`、`3c090aa`、`5a9eb7e`、`d10e29f`、`8f5676c`、`578badc`、`5fc9b83`、`87ab687`、`d4e0890`、`821537a`；`k3_tenant_default`、`k3_core_tenant_scope`、`k3_tenant_context`、`k3_machine_refresh_tenant_scope`、`k3_sessions_audit_tenant_scope`、`k3_customer_support_tenant_scope`、`k3_organization_path_context`、`k3_resource_path_context`、`k3_oidc_service_path_context`、`k3_jwt_session_path_context`、`k3_legacy_security_path_context`、`k3_identity_source_path_context` 3/3、`k3_background_cleanup_context` 1/1、`k3_legacy_role_path_context` 1/1、`k3_third_party_import_context` 1/1、`k3_machine_legacy_pool_context` 1/1、`k3_service_legacy_pool_context` 1/1、`k3_rls_final_preflight` 1/1、`k3_principal_audit_path_context`、`k3_user_path_context`、`k3_onboarding_context`、`k3_identity_callback_context` 各 1/1；`k3_tenant_scope_context` 2/2；legacy session 2/2；browser integration 8/8；[组织约束测试](../../tests/k3_organization_scope_constraints.rs)；database audit 3/3；customer_support integration 1/1；organization HTTP integration 2/2；resource cross-tenant HTTP 1/1；OIDC/service HTTP 2/2；完整 Rust workspace 回归全套通过 | 其余 identity cleanup、其他 legacy pool 请求和后台任务的 Tenant/Global context 接入、RLS 启用、回滚方案仍需独立切片；RLS final preflight status 为 blocked，未启用 RLS；旧生产组织映射不在新安装切片 | 否 |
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

1. K0/K1 核心 Rust、PostgreSQL 17.12 和 PostgreSQL-only Compose 基础项已完成阶段验收。
2. 保持真实生产切换、镜像 digest、K10 生产数据迁移和 K11 消费者兼容的独立范围，不把它们扩大为 K1 核心阻塞。
3. K2.1 JWT keyset、K2.2 会话/撤销/MFA 核心切片和 refresh-session 真实进程边界已完成阶段验收。K3-D01/D02 新安装 profile、核心对象、devices/machine credentials/refresh sessions、browser sessions/audit、customer support scope、Tenant/Global context preflight、organization、resource 全部管理路径、OIDC/service client 请求路径、JWT tenant claim、legacy browser/session cleanup、recovery token、identity source link、principal/user administration、pending onboarding、public OIDC callback、JIT identity mapping、third-party import、background audit cleanup、legacy role/permission writers、machine legacy pool 和 service legacy pool 已完成定向验收，其中 `k3_machine_legacy_pool_context` 1/1、`k3_service_legacy_pool_context` 1/1；其余 identity cleanup/audit、其他 legacy pool 和后台路径的 context 仍待完成。RLS final preflight 已通过 1/1 但 status=blocked，未启用 RLS；K4 stash 继续保持暂停。

历史 Redis journal、dual-run、旧卷转换和 Redis→PostgreSQL 迁移 CLI 不属于 3.0 全新安装范围。新安装直接使用 PostgreSQL-only 初始化。

K1.2 Rust 复核说明：首轮并发执行失败来自共享 fixture 残留和测试隔离问题，不作为实现失败；清理残留后，串行全矩阵最终通过。

K0/K1 不因历史消费者兼容或生产数据迁移暂停 3.0 新安装核心开发；这些内容仍需在 K10/K11 的独立范围内按计划验收。

本文件只记录线性推进状态，不修改主开发计划的功能要求，也不表示任何阶段已经完成。
