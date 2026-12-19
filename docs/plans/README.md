# 开发计划入口

2026-12-14：Keylo Platform 3.0 使用唯一新增研发调度路线，不并行推进历史路线。

- [Keylo 与 Keystone Phoenix 合并迁移开发计划](KEYLO_KEYSTONE_MIGRATION_PLAN.md)：K0–K11 的线性实施与验收。
- [Keylo Platform 3.0 总体架构设计规范](../design/KEYLO_PLATFORM_3_ARCHITECTURE.md)：目标架构与安全边界。
- [K1.1 安全状态契约与 Redis 依赖审计](../design/KEYLO_K1_SECURITY_STATE_CONTRACT.md)：当前静态审计与向量候选，不代表阶段已验收。
- [K1.1 超时预算复核](../design/KEYLO_K1_TIMEOUT_BUDGET.md)：记录 Rust 验收的固定数据库预算，不作为 HTTP 时限或阶段阻塞项。
- [K1.2 PostgreSQL 安全状态实现契约](../design/KEYLO_K1_2_POSTGRES_SECURITY_STATE.md)：记录隔离适配器的限流与登录锁定边界；不代表运行时已切换或阶段已验收。
- K1.2 Rust 复核：清理专用 PostgreSQL 17 fixture 残留后单线程全矩阵 29/29；`k1_postgres_process_competition` 3/3、`k1_postgres_appstate_security_dual` 3/3、`k1_postgres_role_boundary` 1/1。`b021c41` 已将普通密码认证和 OIDC 密码登录的成功签发前事务复核接入运行路径。首轮并发失败来自共享 fixture 残留和测试隔离，不作为实现失败。
- K1.2 生产配置保护：已推送 `c869619`；OAuth 或 security backend 任一不是 postgres 时必须通过 Redis 密文/ACL 校验，两者均为 postgres 时不要求 Redis；Rust 配置测试 3/3，fmt/Clippy 通过。
- K1.2 Redis readiness：已推送 `85bfd95`；生产仅 OAuth 和 security 都为 postgres 时跳过 Redis readiness，混合 backend 强制检查 Redis readiness；startup Rust tests 2/2，配置测试 3/3，fmt/Clippy 通过。
- K1.3 typed OAuth AppState：已推送 `0a66eff`，强制 PostgreSQL 使用 `SecurityStateKey` typed store/consume；真实 IdP 留待后续部署验证，HTTP 时限、性能判据和生产客户清单不作为当前核心阻塞。
- K1.3 Rust API/workspace 回归：已推送 `4fa135d`；account fallback 在缺少 `web/dist` 时保留 `<div id="root"></div>`，OIDC API mock 使用 UUID `client_id`；两个精确 Rust API tests 1/1 + 1/1，`TEST_DATABASE_URL` 设置后 lib 244/244（14 ignored）、database integration 32/32、customer-support 1/1，之前两个 integration failures 已修复；未使用 Python 测试。
- Auth0 内置身份源：已推送 `56b661c`；管理员创建请求支持 `source_type=auth0`，入口规范化为现有 `oidc_upstream`，支持 tenant/domain、默认 OIDC scopes 和 `connection=github`，Rust/API mock 与 workspace 回归通过；真实 Auth0/GitHub 网络不作为 K1 核心阻塞。
- K1.5 使用 PostgreSQL-only 全新安装初始化；旧 Redis 状态迁移、迁移 CLI 和旧数据卷转换不在 3.0 当前范围。
- K1.5 PostgreSQL-only Compose：已推送 `1e50618`；seed-admin 成功后默认关闭 setup wizard，Docker 29.10.1、Compose 5.8.1 和 PostgreSQL 17-alpine 的 config/build、启动、健康检查、管理员 API、运行角色权限和重启恢复通过；真实生产切换、镜像 digest 和多节点保持独立边界。
- 历史 K0 Python 研究执行器及其专用工作流已经删除；当前 K0/K1 验收只使用 Rust 测试和真实 PostgreSQL 集成测试，部署/发布 Python 工具仍按现有流程保留。
- K2.1/K2.2 核心验收已完成：JWT keyset 9/9+7/7、refresh/MFA/blacklist 双 Router 矩阵和真实 OS refresh-session 进程竞争 1/1；下一项进入 K3 Tenant 基础。数据库 HA、生产窗口和 Passkey 保持独立边界。
- K3 Tenant 第一切片已推送 `f3049b1`：新安装 profile 固定 `tenant-default`，`org-internal` 归入该 Tenant；`organizations.tenant_id` migration 和 Rust PostgreSQL 17 测试 `k3_tenant_default` 1/1 通过。该切片不启用 RLS，不改变其他表，不实现事务 Tenant context；旧生产组织映射留待独立迁移决策。
- K3 Tenant 核心对象切片已推送 `0bfda73`：`resources`、`oidc_clients`、`service_clients` 增加 tenant scope、复合约束和错配拒绝，Rust PostgreSQL 17 测试 `k3_core_tenant_scope` 1/1 通过；customer support、RLS 和 helper 的完整请求路径接入留待后续 K3 切片。
- K3 Tenant transaction context helper 已推送 `9bdb81c`：`VerifiedTenantId` 只由 active membership 核验生成，`SET LOCAL keylo.tenant_id` 在显式 transaction 内设置；Rust PostgreSQL 17 测试 `k3_tenant_context` 1/1 覆盖缺失/disabled/unknown、commit/rollback、连接池复用和取消清理。RLS、剩余对象和所有请求路径接入留待后续 K3 切片。
- K3 devices/machine credentials/refresh sessions Tenant scope 已推送 `531743b`：新增可重跑 `tenant_id` migration，按 `organization_id` 回填，平台行保留 NULL，未知/错配映射明确失败；新增组织/Tenant parity CHECK、复合外键、索引、错配拒绝 trigger 和机器/refresh scope immutable 约束。`set_tenant_context_for_organization` 接入设备、机器凭据和 refresh session 的部分创建、更新及 rotation 路径；Rust PostgreSQL 17 `k3_machine_refresh_tenant_scope` 1/1，现有 database integration 两个相关测试各 1/1。浏览器 `sessions`、audit、customer support、RLS、JWT/session 全流程和所有请求路径仍未完成。
- K3 sessions/browser sessions/audit Tenant scope 已推送 `1b5a0e9`：新增可重跑 `tenant_id` migration，按 user/principal membership 或 Organization 回填；平台和无租户审计记录保留 NULL，未知 Organization 与多 Tenant 歧义明确失败；新增 parity CHECK、索引、scope trigger 和 authorization audit immutable 约束。`create_session`、`create_browser_session`、`create_audit_log` 和 `create_authorization_audit_log_in_organization` 接入已核验 Tenant context；Rust PostgreSQL 17 `k3_sessions_audit_tenant_scope` 1/1，database audit 3/3，browser integration 3/3。customer support、RLS、JWT/session 全流程、后台任务和所有请求路径仍未完成。
- K3 customer support Tenant scope 已推送 `3b97ceb`：新增可重跑 `tenant_id` migration，按 Organization 回填，未知 Organization 明确失败；新增 parity CHECK、复合外键、Tenant 索引、scope trigger 和 grant/audit immutable 约束。客服 grant、operation、创建/撤销审计写入接入已核验 membership context；Rust PostgreSQL 17 `k3_customer_support_tenant_scope` 1/1，现有 customer_support integration 1/1。RLS、JWT/session 全流程、后台任务和所有请求路径仍未完成。
- K3 RLS scope preflight 已推送 `5e8a35b`：新增 `VerifiedTenantScope::{Tenant,Global}` 显式 transaction helper，Tenant/Global 都使用 `SET LOCAL`，缺少 scope 默认拒绝；Rust PostgreSQL 17 `k3_tenant_scope_context` 2/2 覆盖 Tenant/Global、平台 NULL global read、连接池复用、rollback、cancel 和 runtime role fixture。未启用任何表 RLS，原因是 legacy pool 请求和全局管理路径尚未统一传入 Tenant/Global context；下一步先接入这些路径再按表启用 RLS。
- K3 organization 请求路径 context 已推送 `b7c0983`：平台 organization 创建/列表/状态、成员和角色 binding 使用显式 Global transaction；delegated 成员列表/写入和组织角色读取/绑定/撤销从已验证 Claims 的 active membership 派生 Tenant context。Rust PostgreSQL 17 `k3_organization_path_context` 1/1，database integration 3/3，HTTP integration 2/2。`join` pending 成员路径仍使用显式 Global，因为 pending 用户没有 active membership，需要单独 onboarding context 决策；RLS、其他 legacy pool 请求、后台任务和 JWT/session 全流程仍未完成。
- K3 resource 请求路径 context 已推送 `f3ffb57`：资源 create/list 使用显式 Tenant/Global transaction，父级范围错配拒绝；Rust PostgreSQL 17 `resource_create_and_list_require_matching_tenant_scope` 1/1，现有 HTTP `test_organization_authorization_is_live_and_cross_tenant_safe` 1/1。resource update/history/permission 管理路径尚未全部接入 context，RLS、JWT/session 全流程和其他 legacy pool 请求仍未完成。
- K3 resource 管理路径已推送 `5692074`：resource update/get/history/revert/permission 使用显式 Tenant/Global transaction，缺少 context、版本冲突和跨 Tenant 操作均拒绝；`k3_resource_path_context` 1/1，现有跨租户 HTTP integration 1/1。剩余 legacy pool、RLS、onboarding 和后台任务范围仍未完成。
- K3 JWT/session scope 已推送 `7c7fc46`、`6131972`：JWT `tenant_id` 从已验证 membership 派生并在 refresh 保持一致；browser session 解析/撤销和 legacy session cleanup 使用显式 Tenant/Global transaction；session Rust 2/2、browser integration 8/8。pending onboarding、RLS 和其他 legacy pool 请求仍待处理。
- K3 OIDC/service client 请求路径 context 已推送 `0f3b227`：组织 manager 的 OIDC/service client create/list/get/update/rotate 使用已核验 Tenant context，平台对象使用显式 Global；Rust PostgreSQL 17 `oidc_and_service_paths_keep_organization_scope_in_one_tenant` 1/1，HTTP `test_organization_oidc_client_is_scoped_and_live` 1/1、`test_external_customer_owner_manages_only_organization_services` 1/1。RLS、JWT/session 全流程、后台任务和全部 legacy pool 请求仍未完成。
- K3 refresh session 管理路径 context 已推送 `8273a62`：refresh session 列表、单条撤销和 principal session 管理使用显式 Tenant/Global transaction；签名 `organization_id` 必须与请求过滤一致，普通无上下文主体拒绝，平台管理员使用显式 Global；Rust PostgreSQL 17 `k3_jwt_session_path_context` 1/1 覆盖 Tenant A 隔离、跨 Tenant list/revoke 拒绝和连接池 context 复用。Claims 尚未增加 `tenant_id`，legacy cleanup/browser-session/revoke 路径、RLS 和 JWT/session 全流程仍未完成。
- K3 recovery token 路径已推送 `60322e6`、`41e02c5`：password reset/email verification issue、consume、revoke 和 delivery-failure revoke 使用已核验 Tenant/Global transaction；Rust PostgreSQL 17 定向测试 1/1 覆盖 token、浏览器会话撤销、匿名审计和连接池上下文清理。
- K3 identity source/principal administration paths 已推送 `d3600b7`、`86fefd7`：identity source admin list/create/get、principal/admin/audit 列表、角色/权限和授权审计清理使用显式 Tenant/Global scope；两个定向 Rust PostgreSQL 测试各 1/1。identity update/link/public OIDC callback/cleanup、legacy principal/user role paths、RLS 和后台任务仍未完成。
- K0/K1 的消费者兼容矩阵和生产数据迁移属于 K11/K10 后续范围，不阻塞 3.0 全新安装核心。
- [K3 Tenant 基础决策矩阵](../design/KEYLO_K3_TENANT_DECISION_MATRIX.md)：记录 Tenant 映射、平台对象范围、RLS 和事务租户上下文的当前决策与待决事项；不代表 K3 已实现。
- [线性阶段验收状态](KEYLO_LINEAR_STAGE_GATE_STATUS.md)：按 K0–K11 记录阶段证据、初始化路径、未完成项和下一阶段限制；当前 K0/K1/K2 核心已阶段验收，K3 仍在实施，未进入 K4。
- [K4 API 路由注册表基线（候选）](../design/KEYLO_K4_API_REGISTRY_BASELINE.md)：记录当前路由挂载、访问检查和注册表缺口；不代表 K4 已实现。
- [Keylo 线性开发主线与功能清单](KEYLO_DEVELOPMENT_PLAN.md)：历史交付、现有能力及未决安全证据；不作为并行新增路线。

现有 API、生产部署和发布规则在替代实现实际验收前保持有效；不因文档合并获得发布或生产切换权限。
