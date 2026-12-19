# Keylo 与 Keystone Phoenix 合并迁移开发计划

日期：2026-12-14。状态：总体方向已获维护者确认；待 PR 合并成为研发基线。
唯一长期产品仓库：bruceblink/Keylo。Keystone Phoenix 即日起冻结新增功能，进入受限迁移维护；迁移完成后归档，不再作为独立产品维护。本文与[总体架构设计规范](../design/KEYLO_PLATFORM_3_ARCHITECTURE.md)共同构成目标研发基线，不构成生产切换或发布授权。

## 1. 当前事实与范围

基线快照：Keylo main 125ce404a1a984f8c8404b3a957fc0eba813b35b，稳定版 v2.2.0；Keystone Phoenix main 4ab1989481ea50f306adf1bcb220998d7b30867a，稳定版 v1.1.6。实际部署版本需从生产记录独立核对。原 Keylo 3.0.0-rc.1 发布冻结已解除，不能沿用其发布授权。Keystone Phoenix 仍服务现有 ForgeLab 接入；核查时 PR #60（ForgeLab 注销/续期并发测试）开放，须分类审查，不自动合并或关闭。
保留两个仓库的历史、Tag、Release、证据和数据库恢复能力；不直接合并 Git 历史，不移植 Elixir 运行时。Keystone Native、Admin Web 及外部应用不在本次仓库冻结授权范围，需作为兼容性消费者盘点。
阶段状态：待开始 / 实施中 / PR CI 通过 / 已合并 / 阶段验收 / 已发布 / 生产验证。只有实际证据才能推进状态；不得将合并、CI 通过、发布或生产验收混同。

## 2. 功能迁移矩阵

- 身份、密码、MFA、会话、JWT、OIDC、API Key：以 Keylo 现有能力为核心，补齐安全与行为差异；迁移 Keystone 的 Passkey、近期认证和管理员保护；不重复实现。验收：协议、撤销、密码哈希兼容、机器/人类凭据隔离、双实例。
- 角色与权限、组织、部门、岗位、数据范围：统一 Tenant/Organization/Membership、RBAC + ABAC；保留数据范围语义，禁止扩大权限。验收：固定策略向量、真实数据库 RLS 与跨租户负例。
- API、菜单和管理界面：迁移管理操作和必要交互，不照搬 LiveView 代码；全路由分类覆盖、字段和资源授权；菜单不是 PEP。保留必要客户端契约，适配层逐步淘汰。
- 字典、配置、公告、通知、文件、个人资料、Excel 导入导出、运行监控：迁移至对应领域；要求事务、权限、数据范围、移动端界面及错误状态闭环。
- 登录/操作日志：迁移历史或提供只读归档；保留时间、关联主体、租户和来源，安全脱敏及权限访问。
- 定时任务：受控调用目录、持久化执行、租约、幂等、恢复；不承诺恰好一次。
- ForgeLab：独立 SaaS 应用与后期参考集成；保留当前 Keystone 接入，未来验证 OIDC、租户、接口授权、权益和真实浏览器。非首次 3.0 发行或核心阶段强制退出条件；不要求 ForgeLab 现在实现多租户或修改本地实验运行边界。
- 其他 Keystone 客户端：建立消费者清单和契约矩阵，明确继续兼容、适配或退役决定，未经授权不冻结其他仓库。

## 3. 线性实施路线

### K0 — Architecture Foundation
交付：总体规范、迁移计划、文档索引、旧路线优先级、冻结声明；基线 SHA、功能/契约/数据库清单、现有安全未决项和依赖图。记录权限及生产数据盘点的授权边界。性能测量可以作为诊断记录保留，性能阈值不作为 K0/K1 阶段退出条件。
当前新增 Rust schema 验收 `tests/k0_schema_baseline.rs`，在隔离 PostgreSQL 17 fixture 中核对当前 56 项 SQLx 迁移全部成功、迁移摘要一致、无失败记录，并核对 6 张核心表存在；该结果只覆盖源码与隔离测试库。仓库初始化证据已覆盖[基础 schema](../../migrations/20260405120000_create_schema.sql)、[组织与角色 schema](../../migrations/20260809090000_add_saas_organization_domain.sql)、[内置角色与菜单](../../migrations/20261221100000_seed_default_ordinary_role_and_menus.sql)、[部署运行角色初始化 SQL](../../docker/postgres-init/01-create-runtime-role.sh)、[运行角色权限 Rust 路径](../../src/db/mod.rs#L87)和[管理员 seed Rust 路径](../../src/startup.rs#L224)。生产客户清单按运行时数据处理，不列为 K0/K1 阻塞项；外部消费者兼容矩阵和生产数据迁移属于 K11/K10 后续范围，不作为 3.0 新安装的当前核心阻塞。
退出：架构 PR 验收合并，冻结规则可查；每个后续切片有明确范围、依赖、验收、失败行为和回滚。

### K1 — PostgreSQL-only Runtime
K1.1 清点 Redis 调用和固定安全语义（窗口、锁定、事务、超时、错误）；定义存储接口与跨后端固定向量。
当前候选：[K1.1 安全状态契约与 Redis 依赖审计](../design/KEYLO_K1_SECURITY_STATE_CONTRACT.md)。[K0 基线证据](../design/KEYLO_K0_BASELINE_EVIDENCE.md) 已补充源码扫描、隔离 PostgreSQL schema 与初始性能测量；已完成 60 个关键词匹配路径、27 个直接调用点、25 个固定向量的逐项证据分类（见 [Redis 依赖与固定向量证据清单](../design/KEYLO_K1_REDIS_EVIDENCE_MATRIX.md)）。已登记 Redis 直接访问所有者、限流/锁定调用入口和候选适配器隔离边界；本轮补充了 [部署角色边界](../design/KEYLO_K1_DEPLOYMENT_ROLE_BOUNDARY.md)、[机器可读消费者登记](../design/fixtures/KEYLO_EXTERNAL_CONSUMER_MANIFEST.json) 和 [超时预算复核](../design/KEYLO_K1_TIMEOUT_BUDGET.md)，并完成了仓库内消费者路径、外部仓库引用、未知生产消费者边界和 PostgreSQL 安全状态 1/1/3 秒预算的 Rust 验收。消费者兼容盘点列入 K11，剩余 K1 核心基线按 Rust 验收继续；生产客户清单、HTTP 端到端时限和性能阈值不作为 K0/K1 阻塞项。2026-12-17 的独立 [main CI 50082195902](https://github.com/bruceblink/Keylo/actions/runs/50082195902) 又完成了 25 个旧 Redis 适配器向量的真实隔离执行；这不等同于 PostgreSQL 目标后端验收，不提前进入替代实现。
K1.2 PostgreSQL 原子限流、登录锁定及事务复核；清理和并发负例；Governor 本地预限流和有界密码哈希。已形成保持 Redis 运行路径不变的隔离 PostgreSQL 适配器，并完成本机 PostgreSQL 17 的 25 项候选验收、两个独立 probe 进程的共享桶竞争验收、合成非超级用户角色边界验收及隔离 Compose 的实际部署运行角色验证。当前安全状态 Rust 矩阵 29/29 通过。本次复核清理专用 PostgreSQL 17 fixture 残留后，以单线程执行 [k1_postgres_security_state](../../tests/k1_postgres_security_state.rs) 29/29；[k1_postgres_process_competition](../../tests/k1_postgres_process_competition.rs) 3/3、[k1_postgres_appstate_security_dual](../../tests/k1_postgres_appstate_security_dual.rs) 3/3、[k1_postgres_role_boundary](../../tests/k1_postgres_role_boundary.rs) 1/1。首轮并发失败来自共享 fixture 残留和测试隔离，不作为实现失败；清理后串行全矩阵最终通过。2026-12-18 又完成 Rust 固定向量全矩阵，RATE-01 至 RATE-09 和 LOCK-01 至 LOCK-08 共 17 个向量在真实 PostgreSQL 17.12 中通过，历史候选故障与并发测试 25/25 通过。K0 未闭合基线中的 PostgreSQL COMMIT 应答丢失与恢复专项也已由 Rust 集成测试补充；新增 `lock08_postgres_complete_success_lost_commit_ack_is_unavailable` 在真实 PostgreSQL 17 中通过 1/1，确认 LOCK-08 `complete_success` 提交应答丢失返回 `Unavailable`，失败状态和复核审计按 0 或 1 保留未知结果边界，并确认连接池恢复。schema、内置角色/菜单、部署运行角色和管理员初始化已由 K0 的 SQL/Rust 初始化路径覆盖；独立 CI 和生产切换仍未完成。已推送 `c869619`，生产只要 OAuth 或 security backend 任一不是 postgres，就必须通过 Redis 密文/ACL 校验；两者均为 postgres 时不要求 Redis。Rust 配置测试 3/3 通过，fmt/Clippy 通过。已推送 `85bfd95`：生产仅 OAuth 和 security 都为 postgres 时跳过 Redis readiness，混合 backend 强制检查 Redis readiness；startup Rust tests 2/2 通过。 `b021c41` 又将成功密码认证前的用户、主体、凭据版本和登录锁状态事务复核接入普通密码认证和 OIDC 密码登录；`StaleCredentialOrSubject`、`Locked` 和 `Unavailable` 均拒绝签发凭据或暴露会话，Rust lib 244 passed、13 ignored，fmt、workspace check 和严格 Clippy 通过。实现边界见 [K1.2 PostgreSQL 安全状态实现契约](../design/KEYLO_K1_2_POSTGRES_SECURITY_STATE.md)，不得据此接入运行时或删除 Redis。
K1.3 OAuth 事务持久化与原子消费；保持用途、浏览器证明、过期及失败语义；MFA/服务认证等安全额度统一。当前已新增隔离 `PostgresOAuthTransactionStore`、OAuth transaction 表迁移以及 3 项 Rust PostgreSQL 验收，覆盖上下文完整性、重复键、过期清理和竞争消费；`AppState` 已按 `OAUTH_STATE_BACKEND` 显式选择 postgres，Redis/local 运行路径保持原状。真实 OAuth HTTP 回归 1/1 通过，确认授权开始写入 transaction、首次回调消费记录、重放返回 400。已推送修复 `0a66eff`，Postgres AppState 现在强制通过 `SecurityStateKey` 执行 OAuth 状态的 typed store/consume，禁止 text-only 行和错误 namespace 作为回退。[OAuth transaction 测试](../../tests/k1_postgres_oauth_transactions.rs) 6/6、[AppState OAuth backend 测试](../../tests/k1_postgres_appstate_oauth_backend.rs) 1/1、[AppState 组合测试](../../tests/k1_postgres_appstate_combined.rs) 1/1 和 [typed SecurityStateKey 测试](../../tests/k1_postgres_typed_security_keys.rs) 9/9 已通过；组合测试断言 OAuth transaction 的 versioned typed key metadata，覆盖跨 Router 消费、重放拒绝和错误登录失败记录持久化。Auth0 内置 preset 已推送 `56b661c`，支持 tenant/domain、默认 OIDC scopes 和 `connection=github`，Rust/API mock 和 workspace 回归通过；真实 Auth0/GitHub 网络不作为 K1 核心阻塞。已推送 `4fa135d`：account fallback 在缺少 `web/dist` 时返回包含 `<div id="root"></div>` 的 shell，OIDC API mock 改用 UUID `client_id`；两个精确 Rust API tests 1/1 + 1/1。设置 `TEST_DATABASE_URL` 后完整 Rust workspace 回归为 lib 248/248（13 ignored）、database integration 32/32、customer-support 1/1，之前两个 integration failures 已修复；fmt/Clippy 通过，未使用 Python 测试。
K1.4 OIDC metadata cache 已新增容量上限和可配置 TTL，写入按 source.updated_at 拒绝迟到旧版本，Rust 容量和版本测试已通过。并发 miss 已由 Rust TCP fixture 验证同一 source 只发一次 upstream 请求；PostgreSQL backend 的 setup 检查已跳过 Redis 必需项；Auth0 OIDC mock 和 GitHub connection 参数已由 Rust 测试覆盖，生产镜像的本地构建已在 K1.5 Compose 验收中完成；多节点属于 K2 后续范围。K1.5 双进程 OAuth transaction 竞争测试已在 PostgreSQL 17 中通过 1/1，仅一个进程消费成功；连接池关闭后的替代进程恢复和已消费 state 重启后保持 missing 也已通过 1/1。
K1.5 PostgreSQL-only 全新安装，包含双实例、重启、故障注入和安全等价验收；新安装不启动 Redis，禁止运行时隐式降级。当前本地 PostgreSQL-only Compose 已验证 postgres 与 runtime healthy、Redis 未启动、healthz/readyz 200、47 项迁移完成。新增显式 seed-admin 一次性命令后，迁移、seed-admin 和 runtime 三个服务的 healthz、readyz 和 admin login 均通过 200；seed-admin 要求显式 ADMIN_CLIENT_ID 与 ADMIN_CLIENT_SECRET。Compose HTTP 回归确认 OAuth start 303、callback 首次 400 upstream failure 且 state 行 1→0、重放 400 Invalid/expired；六次错误 token 请求返回 401×5 后 429。已推送 `1e50618`：Docker 29.10.1、Compose 5.8.1 和 PostgreSQL 17-alpine 本地实测中，Compose config/build、迁移、seed-admin、runtime、healthz/readyz/metrics、管理员 API、运行角色权限和重启恢复均通过；完成 seed-admin 后 setup wizard 默认关闭。真实生产部署、镜像 digest、多节点和真实 Auth0/GitHub 网络保持独立边界，不作为 K1 核心阻塞。
历史迁移范围：旧 Redis inventory、key mapping、apply/rollback journal、dual-run、TTL 转换、Redis→PostgreSQL 迁移 CLI 和旧数据卷转换均属于历史迁移，不纳入 3.0 当前实现、K1.5 退出条件或下一步阻塞。3.0 全新安装直接使用 PostgreSQL-only 初始化；保留 PostgreSQL backend 的故障、重启、回滚和安全等价验收。

退出：真实 PostgreSQL-only 生产启动、重启、登录、OIDC、限流、故障和 PostgreSQL 初始化测试全通过；安全行为不弱于基线。旧 Redis 历史迁移不在 3.0 当前范围；新安装不清空或迁移不存在的旧状态。

### K2 — Cluster-ready IAM

K2.1 JWT keyset 纯校验切片已补充固定时钟 helper：passive `expires_at > now` 才可验签，等于、早于当前时间、unknown/retired `kid` 均拒绝；active/passive `kid` 不重复，现有 rotation/rollback/reload 和 persistence failure 保持原文件语义。Rust 单测覆盖固定边界；当前 HEAD 的 `models::jwt::tests` 9/9 和 `jwt_key_storage::tests` 7/7 通过，K2.1 隔离验收完成。双进程共享 keyset、HA 存储、生产密钥窗口和跨节点协调仍未完成。K2.2 核心切片已完成验收。K2.2 已完成 Rust/PostgreSQL 17 核心切片：`k2_refresh_session_dual` 1/1、`k2_refresh_session_http_dual` 1/1、`k2_mfa_recovery_dual` 1/1、`k2_blacklist_dual` 1/1、`k2_blacklist_http_dual` 1/1。结果覆盖 refresh token 单胜者旋转和 replay 撤销、MFA recovery code 单胜者消费、跨连接池黑名单读取和过期清理、HTTP Router 关闭后的撤销核验；HTTP fixture 使用 Rust 生成的 provider keyring，避免 OAuth credential policy 在 Router 初始化阶段提前失败。新增真实 OS 进程 `k2_refresh_session_process` 1/1：两个独立 Rust 进程共享 PostgreSQL，只有一个进程旋转 refresh token，另一个进程观察 replay，原会话被撤销。上述测试不等同数据库高可用、生产撤销窗口、真实浏览器/设备 Passkey 或生产 IdP 验收。
新增 `tests/k2_refresh_session_http_dual.rs`，由两个独立 HTTP Router 在真实 PostgreSQL 17 中并发消费同一 refresh token，验收 1/1 通过：一个请求旋转成功，另一个请求返回 `401 invalid_token`，原会话记录 `refresh_token_replay`，只保留一个有效替代 token；关闭一个 Router 后独立连接仍可读取撤销状态。该测试仍是同一进程内的独立 Router 验收，不等同真实多进程 HTTP、数据库高可用、生产密钥窗口或生产撤销时限。
新增 `tests/k2_blacklist_http_dual.rs`，由 Router A 通过 `/v1/auth/logout` 写入 PostgreSQL 黑名单，关闭 Router A 后 Router B 对同一 access token 的 `/v1/auth/me` 返回 `401`；独立连接核对 token hash 和到期时间，真实 PostgreSQL 17 验收 1/1 通过。该测试仍是同一进程内的独立 Router 验收，不等同真实多进程、数据库高可用或生产撤销窗口。
统一签名 keyset、加密根密钥、跨节点签发/轮换/回滚/恢复；统一会话、撤销、MFA、issuer/cookie；无黏性双实例，通知丢失、滚动兼容、数据库故障场景；明确离线 JWT 与在线撤销语义。密钥迁移不重生成旧密钥。K2 核心退出条件已由 Rust 9/9+7/7 keyset 测试、PostgreSQL 17 refresh/MFA/blacklist 双 Router 矩阵和两个独立 OS 进程 refresh-session 竞争验收覆盖。数据库高可用、生产密钥窗口、正式撤销时限、Passkey 和真实生产多进程矩阵另行验收，不作为当前 K2 核心阶段阻塞。下一项进入 K3 Tenant 基础。

### K3 — Multi-tenancy Foundation
建立 Tenant 与租户内 Organization/Department/Membership/Application；迁移原组织语义；默认租户同模型；复合约束、RLS 与事务租户上下文，平台角色隔离。当前 Rust PostgreSQL 17 约束验收已验证现有 Organization/Membership/organization role binding 的孤儿记录拒绝和跨组织 role binding 拒绝，Organization A 的有效 membership binding 通过。已推送 `f3049b1`，锁定新安装 profile：`tenant-default` 为稳定默认 Tenant，`org-internal` 映射到该 Tenant；新增 `organizations.tenant_id` 基础约束和 `k3_tenant_default` 1/1。已推送 `0bfda73`，为 `resources`、`oidc_clients` 和 `service_clients` 增加 `tenant_id`、复合组织/Tenant 约束和错配拒绝，`k3_core_tenant_scope` 1/1。已推送 `9bdb81c`，新增只接受 `VerifiedTenantId` 的 transaction-local context helper，`k3_tenant_context` 1/1 覆盖缺失/disabled/unknown、commit/rollback、连接池复用和取消清理。已推送 `531743b`，为 `device_principal_scopes`、`machine_credentials` 和 `refresh_sessions` 增加可重跑的 `tenant_id` migration；平台行保留 NULL，组织/Tenant 复合约束、索引和错配拒绝 trigger 生效，未知旧映射明确失败；`set_tenant_context_for_organization` 接入设备、机器凭据和 refresh session 的部分创建、更新及 rotation 路径。Rust PostgreSQL 17 `k3_machine_refresh_tenant_scope` 1/1 覆盖 migration body 重跑幂等、平台/组织行、跨 Tenant 拒绝、refresh rotation 和 device scope；现有 database integration 两个相关测试各 1/1。已推送 `1b5a0e9`，为 `sessions`、`oidc_browser_sessions`、`audit_logs` 和 `authorization_audit_logs` 增加可重跑的 `tenant_id` migration；按 user/principal membership 或 Organization 回填，平台和无租户审计记录保留 NULL，未知 Organization 与多 Tenant 歧义明确失败；`create_session`、`create_browser_session`、`create_audit_log` 和 `create_authorization_audit_log_in_organization` 接入已核验 Tenant context。Rust PostgreSQL 17 `k3_sessions_audit_tenant_scope` 1/1；database audit 3/3；browser integration 3/3。已推送 `3b97ceb`，为 `customer_support_access_grants`、`customer_support_access_grant_operations` 和 `customer_support_audit_logs` 增加可重跑的 `tenant_id` migration；按 Organization 回填，未知 Organization 明确失败；新增 parity CHECK、复合外键、Tenant 索引、scope trigger 和 grant/audit immutable 约束；客服 grant、operation、创建/撤销审计写入接入已核验 membership context。Rust PostgreSQL 17 `k3_customer_support_tenant_scope` 1/1；现有 customer_support integration 1/1。已推送 `5e8a35b`，新增 `VerifiedTenantScope::{Tenant,Global}` 和显式 `SET LOCAL` helper；缺少 scope 默认拒绝，Global scope 只通过显式 helper 选择，Rust PostgreSQL 17 `k3_tenant_scope_context` 2/2 覆盖 Tenant/Global、连接池复用、rollback、cancel 和 runtime role fixture。已推送 `b7c0983`，将 organization 管理、成员列表/写入和组织角色读取/绑定/撤销路径接入已核验 Tenant context；Rust PostgreSQL 17 `k3_organization_path_context` 1/1，database integration 3/3，HTTP integration 2/2。`join` pending 成员路径已使用独立 onboarding context：signed principal、pending invitation 和 active organization/Tenant 必须同时核验；public OIDC callback transaction 已使用 source Tenant/Global scope。Rust `k3_onboarding_context` 1/1、`k3_identity_callback_context` 1/1。已推送 `8f5676c`，JIT identity mapping 使用 active identity source 锚定的 Tenant/Global transaction；已推送 `578badc`，OIDC unlink 的 mapping 删除、session revoke 和 audit 写入使用同一 Tenant/Global transaction；`5fc9b83` 接入后台 audit cleanup 的显式 Global transaction，`87ab687` 接入 legacy role/permission writers 的显式 Global transaction；其余后台任务、第三方导入、其他 legacy pool 请求和 JWT/session 全流程仍未接入；RLS 未启用，下一步继续当前 K3，先补齐剩余请求路径，再按表启用 RLS。该切片不代表旧生产组织映射或历史数据迁移已完成。新增 [K3 Tenant 基础决策矩阵](../design/KEYLO_K3_TENANT_DECISION_MATRIX.md)，继续记录平台对象范围、NULL 兼容、JWT/session context、RLS 表清单、后台任务和 expand/contract 回滚要求。退出：数据映射无孤儿，连接池复用、跨租户、跨应用及后台操作负例全通过；默认单租户体验可用。

K3 refresh session 管理路径已推送 `8273a62`：refresh session 列表、单条撤销和 principal session 管理使用显式 Tenant/Global transaction；签名 `organization_id` 必须与请求过滤一致，普通无上下文主体拒绝，平台管理员使用显式 Global。Rust PostgreSQL 17 `k3_jwt_session_path_context` 1/1 覆盖 Tenant A 隔离、跨 Tenant list/revoke 拒绝和连接池 context 复用。后续 `7c7fc46` 增加 JWT `tenant_id` claim 并保持 refresh 一致性，`6131972` 接入 legacy browser/session cleanup，`60322e6`/`41e02c5` 接入 recovery token issue/consume/revoke，`d3600b7`/`b291f82` 接入 identity source admin、update、link/unlink，`86fefd7`/`3c090aa` 接入 principal/admin/audit 和 user administration 管理路径，`5a9eb7e` 接入 pending onboarding scope，`d10e29f` 接入 public OIDC callback transaction scope，`8f5676c` 接入 JIT identity mapping 的 source Tenant/Global transaction scope，`578badc` 接入 OIDC unlink cleanup/audit 的同一 Tenant/Global transaction，`5fc9b83` 接入后台 audit cleanup Global scope，`87ab687` 接入 legacy role/permission writers Global scope。其余后台任务、第三方导入、其他 legacy pool 路径和 RLS 仍未完成。

### K4 — Enterprise RBAC and API Registry
角色继承、组合、临时授权、职责分离、委派、最后管理员保护；实际路由注册表、operation_id、method/template、访问类型、权限映射、默认拒绝；OpenAPI 导入先审后发布，第三方 PEP 适配。当前候选基线见 [K4 API 路由注册表基线](../design/KEYLO_K4_API_REGISTRY_BASELINE.md)：现有路由由 `startup.rs` 和多个 route module 分散组装，集中注册表、稳定 `operation_id` 和完整权限映射仍未实现。已推送 Rust 候选登记切片：`src/api_registry.rs`、`tests/k4_route_inventory.rs`、`tests/k4_registry_lookup.rs` 和 `tests/k4_registry_validation.rs`，覆盖强类型解析、字段唯一性、只读查询和结构拒绝路径。当前仅登记 9 个 `review_required` 候选挂载项，不等于完整真实路由、权限映射、默认拒绝、跨租户/应用、BOLA/BFLA 或生产消费者验收。退出：100% 真实路由策略分类；公共/协议路由负例，跨租户/应用/方法、撤权、并发、BOLA/BFLA 回归。注册不等于外部执行。

### K5 — ABAC Policy Engine
强类型声明式 AST、受控属性、默认拒绝/拒绝优先、RBAC 基础授权与 ABAC 约束、数据范围、字段读写与脱敏；过滤 AST、策略校验/模拟/解释、版本/发布/回滚；安全资源状态复核。退出：固定测试向量、缺属性与类型错误、策略预算、权限撤销及查询/分页/导出约束验收；新增 API 逐项版本评审。

### K6 — Administration Console
扩展现有 React/TypeScript/Vite，前后端同镜像；IAM 管理与账户中心、三种运行模式、路由与任务禁用策略；管理员用户/角色/权限/应用/客户端/会话/身份源页面。退出：真实浏览器桌面/移动端，权限拒绝、加载/空状态/错误/重试、写操作、无独立 Node 运行时验证。

### K7 — Enterprise Administration
部门、岗位、菜单、字典、配置、公告/通知、文件、导入导出、个人资料、监控及业务审计按独立切片迁移；补齐 Passkey 及敏感操作认证（可依赖 K2 提前实现）。退出：功能与安全等价矩阵、真实 PostgreSQL、浏览器、文件持久化与备份恢复通过。多节点文件需共享存储或明确禁用。

### K8 — Distributed Scheduler
持久化任务认领、租约/fencing、续约、重试、取消、幂等和任务目录；监督与优雅关闭。退出：双实例争抢、执行中崩溃、租约超时、重复副作用控制、审计与恢复测试。

### K9 — SaaS Application Foundation
应用注册、租户自助、权益、配额；完善 API-first 集成和 SDK 样例，优先 Rust/Go，其他语言按实际需求。退出：使用合成 SaaS 应用验证多租户授权、权益变更、资源约束和隔离；不依赖 ForgeLab 接入，不新增未授权计费。

### K10 — Migration and Release Acceptance
完成隔离环境 Keystone 数据迁移演练、功能兼容、备份/还原、生产候选性能与安全、发布准备。核心 3.0 可在 ForgeLab 未切换时发行，前提是核心范围验收通过且明确兼容与未完成集成边界。发布遵守现行规范，不复用原 RC 授权。
退出：所有核心门禁、Release 资产、真实镜像、升级/回滚证据通过；生产迁移仍需独立受控窗口。

### K11 — Deferred Consumer Migration and Retirement
ForgeLab 作为独立 SaaS 后期接入：OIDC、租户成员、API 注册/授权、产品权益，真实跨站登录/刷新/退出/撤权；保留匿名本地实验，不将浏览器声明当权限依据。按实际产品需求选择接入范围，无固定提前日期。其他存量消费者逐个迁移或明确退役。
Keystone 最终归档条件：所有仍在使用的消费者迁移或有批准的替代方案；数据和文件完成验收与备份；旧生产入口退役与回滚窗口结束；Tag/Release/证据保留；获得实际生产切换和归档所需权限。不得因为 3.0 发布就自动关闭 Keystone。

## 4. 迁移与回滚规则

1. 只读盘点实际 schema、用户 ID、用户名/邮箱冲突、bcrypt 格式与成本、角色绑定、管理员、租户归属、MFA/Passkey、API Key、会话、签名密钥、文件及历史审计。未经授权不导出生产凭据。建立稳定 ID 映射及冲突处置清单，不按邮箱自动合并身份。
2. 采用版本化、可重复执行、可审计迁移程序；隔离环境 dry-run、备份还原、行数/外键/摘要/权限决策对照；禁止跳过失败记录。密码可兼容安全迁移则保留哈希，否则强制重置；MFA/Passkey 仅在加密、RP ID/origin 和所有权兼容时迁移，否则安全重登记。旧 API Key 与 refresh token 默认不直接复用，必要时设计受控轮换及重新认证。
3. 明确 issuer/audience/JWKS 变化和旧消费者兼容窗口；禁止双写作为默认，切换时控制写入、确认最终增量、验证数据和客户端，避免双权威。生产变更须受控授权，备份保护、回滚点及数据损失边界先明确。
4. 回滚不直接让旧二进制连接不兼容 schema；使用验证过的备份/恢复点，评估写入损失和撤销状态，避免恢复失效凭据。保留旧镜像、配置、密钥和迁移证据。

## 5. Keystone 冻结治理

冻结新增功能、独立路线推进、重复重构、一般依赖升级和常规新版本发布；保留只为在用服务所必需的高风险安全修复、生产故障恢复、迁移兼容及证据留存，必须单独记录必要性并按原 CI 门禁验收。开放 PR 逐项分类，不批量关闭；不因冻结而关闭 CI、停 Fly.io、删除数据/Tag/分支或取消其他项目任务。停止独立研发自动化，若由共享任务管理则仅排除 Keystone 的常规开发，保留迁移审计和必要安全监控。后续所有新功能在 Keylo 实现。归档是 K11 的最后一步，不是当前冻结的同义词。

K3 后续定向验收已补充：`5692074` 完成 resource update/get/history/revert/permission scope；`7c7fc46` 完成 JWT `tenant_id` claim 与 refresh 一致性；`6131972` 完成 legacy browser/session cleanup/revoke scope；`b291f82` 完成 identity source update/list/link/unlink；`3c090aa` 完成 principal/user administration scope，并在该基线重跑完整 Rust workspace 通过；`5a9eb7e` 完成 signed principal、pending invitation 和 active organization/Tenant 的 onboarding context；`d10e29f` 完成 public OIDC callback transaction scope；当前切片完成 JIT identity mapping、OIDC unlink cleanup/audit、后台 audit cleanup 和 legacy role/permission writers 的 Tenant/Global transaction scope，`k3_identity_source_path_context` 3/3、`k3_background_cleanup_context` 1/1、`k3_legacy_role_path_context` 1/1 通过。上述切片均使用 Rust/PostgreSQL 17 定向测试。其余 identity cleanup/audit、第三方导入、剩余 legacy pool 请求、其他后台任务和 RLS 仍未完成，因此继续停留在 K3，不进入 K4。

## 6. 工程交付与验收

每个可独立验收的功能必须完成实现及相应测试后单独 Commit 并立即 Push，禁止将多个功能积累到阶段末一次提交；每个切片独立 PR，先证据/测试再修复，验收并合并后再进入下一功能切片。前置门禁未通过时只提交该切片的修复或证据，不提前启动并行功能。CI 按相关路径触发，纯文档不触发昂贵构建但保留文档检查。Rebase 合并、合并后删除源分支；禁止绕过门禁。保留现有 Rust 锁定工具链与依赖审计，按需增量重构；不为迁移而无条件升级。
阶段报告包含 SHA、PR、CI、测试数、明确未验证项、基线对照、下一步与阻塞。性能记录按需保留，不把未要求的正式性能判据作为 K0/K1 阶段阻塞。发布准备提交 CI 通过才创建正式 Tag；核验 digest、镜像烟测、签名、SBOM、provenance、GitHub Release；不得擅自发布。
下一项实际工作：继续 K3 Tenant 剩余请求路径和事务边界切片，不进入 K4。K2.1 JWT keyset、K2.2 会话、撤销、MFA 和 refresh-session 真实进程边界已通过 Rust 验收；K3-D01/D02 新安装 profile、核心对象、设备/机器凭据/refresh session、browser sessions/audit、customer support scope、Tenant/Global context preflight、pending onboarding、public OIDC callback、JIT identity mapping、OIDC unlink cleanup/audit、后台 audit cleanup 和 legacy role/permission writers 已通过 Rust/PostgreSQL 17 验收。其余 identity cleanup/audit、第三方导入、legacy pool 请求、其他后台任务、RLS、JWT/session 全流程和所有请求路径接入仍待后续 K3 切片。先完成 context 接入，再按表启用 RLS。真实生产部署、镜像 digest、多节点发布、真实 Auth0/GitHub 网络、历史数据迁移和消费者迁移按各自阶段保持独立边界。当前隔离 PostgreSQL transaction store 使用 1 秒连接获取、3 秒 SQL、1 秒锁等待预算，所有写入、原子消费和清理均显式检测提交结果。Rust PostgreSQL 17 验收 6/6 通过，覆盖上下文完整性、重复拒绝、原子消费、并发消费、过期清理、关闭连接池、锁等待恢复和 `COMMIT` 应答丢失。未知提交只返回 `Unavailable`，测试允许记录状态为 0 或 1，不把结果解释为回滚或自动恢复；AppState 现在按 `OAUTH_STATE_BACKEND` 显式选择 local、redis 或 postgres，auto 保持现有默认行为，Redis/local 运行路径保持原状。新增 Rust 集成测试 `k1_postgres_appstate_oauth_backend`，在同一 PostgreSQL 17 中由两个独立 HTTP Router 完成 OAuth transaction 写入、跨实例消费、数据库删除和重放失败，并验证显式 postgres backend 缺少 pool 时启动失败且不回退本地 map；该测试不连接 Redis，不替代生产切换验收；真实 IdP 留待后续部署验证。同一验收批次的 Rust `k1_postgres_role_boundary` 在真实 PostgreSQL 17 中 1 项通过，覆盖 OAuth transaction 表的 DML 及 TRUNCATE/DDL 拒绝；生产切换仍未验收。OAuth 上游 token exchange 与 userinfo 的隔离停滞测试已通过；真实第三方网络、生产代理和 IdP 留待后续部署验证。固定向量、双实例竞争、K0 COMMIT 应答丢失专项、活动锁复核应答丢失和当前本机故障测试已完成，独立 CI 与真实生产切换仍未完成。部署角色分离已在新数据卷隔离 Compose 中验收；3.0 只支持全新 PostgreSQL 初始化，不承接旧数据卷。PostgreSQL backend 仅在显式配置时启用，完整生产切换仍需验收；未完成目标后端验收前，不删除 Redis 或修改生产切换边界。
