# Keylo 统一身份、访问与信任开发计划

日期：2026-12-21。状态：T0 基线已记录，T1.1 已接入 TLS listener 并完成核心运行验收；T1.2 已把 Keylo/OIDC client-secret rotation、platform machine API-key rotation/revocation、JWT signing-key rotate/retire/rollback、platform service-secret rotation、管理员 password reset、identity-source update、OAuth provider update/delete、管理员 verify-email 以及管理员 identity unlink 接入最小人类管理员边界，既有十四项 credential/security-state 隔离 Docker PostgreSQL 17 + Mailpit 专项已完成；OAuth provider delete 专项已完成本地 Docker 验收；全局 config entry create/update/deactivate/delete/cache refresh 已完成代码接入并通过本地 Docker 验收；全局 dictionary type/data create/update/deactivate/delete/cache refresh 已完成代码接入并通过本地 Docker 验收；platform file import/delete 已完成代码接入并通过本地 Docker 验收；platform tabular user import/export 已完成代码接入并通过本地 Docker 验收（`test_admin_tabular_import_requires_human_recent_factor_and_audits` 1/1、`test_admin_tabular_export_requires_human_recent_factor_and_redacts_secrets` 1/1）；customer-support grant create/revoke 已完成代码接入并通过本地 Docker 验收（`customer_support_grant_mutations_require_human_recent_factor` 1/1、`customer_support_grant_context_rejects_other_organization` 1/1）；RBAC 14 个角色、权限和绑定写操作已完成代码接入并通过本地 Docker 验收（`test_rbac_role_mutations_require_human_recent_factor_and_audit_actor` 1/1、`test_rbac_role_permission_binding_requires_human_recent_factor` 1/1）；scheduler enqueue/cancel 已完成代码接入并通过本地 Docker 验收（`scheduler_enqueue_requires_human_recent_factor_and_is_idempotent` 1/1、`scheduler_cancel_requires_human_recent_factor_and_audits_actor` 1/1）；platform notice create/update/delete/publish/archive 已完成代码接入并通过本地 Docker 验收（`notice_mutations_require_human_recent_factor_and_audit_actor` 1/1）；admin user update/delete 已完成代码接入并通过本地 Docker 验收（`user_update_delete_require_human_recent_factor_and_audit_actor` 1/1）；admin user create/provision 已完成代码接入并通过本地 Docker 验收（`user_create_and_provision_require_human_recent_factor_and_audit_actor` 1/1），本机 Docker、Rust 和 HTTP API 验收范围已完成；真实浏览器/硬件 Passkey、生产部署、历史数据迁移、外部 CA/TLS 运维和真实消费者迁移保持独立未验证边界。设计依据：[总体架构](../design/KEYLO_PLATFORM_3_ARCHITECTURE.md)、[身份与信任规范](../design/KEYLO_IDENTITY_TRUST_ARCHITECTURE.md)。

## 1. 基线与调度

本次全新安装的 T1.2 验收边界已收敛到本机 Docker、Rust 和 HTTP API。人类管理员边界、近期 MFA、操作授权、审计 actor、operation registry/PDP 和 fresh PostgreSQL 17 + Mailpit 专项均有实际证据。真实浏览器/硬件 Passkey、生产部署、历史数据迁移、外部 CA/TLS 运维和真实消费者迁移未执行，不标记为通过，也不阻塞本次全新安装验收。

- K0–K10 的已完成核心验收与 v3.0.0-rc.2 发布证据保持不变。生产性能/安全、HA、历史数据迁移及实际部署并未由 rc.2 自动验收。
- K11 为独立、需要授权的消费者迁移与退役工作，保持未启动。ForgeLab、Admin Web 的 defer 及未知生产消费者的 manual-review 不变。参见[历史迁移计划](KEYLO_KEYSTONE_MIGRATION_PLAN.md)和[既有消费者矩阵](../design/KEYLO_CONSUMER_COMPATIBILITY_MATRIX.md)。不要求兼容 Keystone API，不为历史消费者阻塞新产品核心研发；未来消费者按 Keylo 标准接口约定重新接入或退役。
- 本计划 T0–T7 是 K10 全新安装退出后的后续新增功能研发序列，不重新开启已经验收的 K 阶段，不并行跳过验收条件。T0 的威胁模型、依赖审查、证书负例和 Rust 基线已记录；T1.1 已完成 TLS 配置边界、原生 listener 接入及核心握手验收。生产部署、历史数据迁移、多节点/HA 和外部消费者不属于本次全新安装范围。维护者明确授权的紧急安全修复独立记录，不能借此跳过验收条件。
- 不指定发版号或交付日期，不把计划当作已交付功能。分阶段小 PR，评审、真实 CI、合并后 main 核验；严格区分设计、实现、隔离验收、发布、生产验收。

## 2. T0 — 安全架构、接口与可复现基线

交付：基于实际源码的 listener、代理、OAuth/机器路径、管理员认证、密钥读写、路由分类、租户上下文、外呼及任务调用图；威胁模型、受信任组件与攻击面、模式依赖图、证书和错误接口约定、生命周期状态机。明确 bootstrap、证书持钥证明、身份映射、密钥隔离、审计脱敏、撤销时限、回滚、时钟及最小权限设计。对 rustls/Tokio-Rustls、X.509/CSR 实现、KMS/HSM provider 和 SPIFFE/ACME 候选，审查安全历史、维护状态、许可证和平台兼容。验证库必须满足 profile 与 revocation 要求，不用自行编写密码学来补齐库缺口。

基准：冻结测试环境（CPU/内存、OS、Rust、PostgreSQL、网络、连接模型、数据量、固定随机种子、负载和测量命令）、现有 rc.2 吞吐/p50/p95/p99、连接池等待、锁、CPU/内存，及新的握手/续期/签发/撤销指标。依据真实测量和产品 SLA 冻结目标/通过阈值和故障预算，包括最大容许 bundle/CRL 陈旧度、证书有效期、证书轮换 overlap、连接排空上界、RPO/RTO。数值必须可检查，不能等实现结果再调整。规范建议值不是验收结果。

退出：维护者确认威胁模型、接口约定、依赖/密钥边界、合成 CA 与负例 fixture、基准和数值门禁；PR/CI 与主线证据。缺项不进入 T1。

## 3. T1 — TLS 安全运行时与人类控制平面

切片 T1.1 已完成 TLS 配置边界和原生 listener 接入：`src/tls.rs` 读取 `TLS_ENABLED`、`TLS_CERT_PATH`、`TLS_KEY_PATH` 和 `TLS_PROTOCOL`，缺省关闭 TLS；启用时只接受 TLS 1.3，证书和私钥必须可读、非空、可解析且匹配，并构建 Rustls `ServerConfig`。`TlsListener` 在 Axum 前完成 Tokio-Rustls 握手，明文和握手错误连接被拒绝，失败后继续接受后续连接；`TLS_ADDR`、`TLS_PORT` 可独立覆盖监听地址和端口，未设置时沿用 `SERVER_ADDR`、`SERVER_PORT`。`TLS_ENABLED=false` 继续使用原有 HTTP listener 和默认端口。`tests/tls_config.rs` 的 8 个测试覆盖配置边界，`tests/tls_listener.rs` 覆盖 TLS 1.3 业务请求、明文拒绝后的继续接入、默认 HTTP 回归和错配/非法协议启动失败。该切片复用现有 `rustls 0.23.46`，没有新增直接依赖。

当前仍未实现原子加载轮换、可信反向代理、网络隔离、生产 mTLS listener 挂载、CA、证书签发、PostgreSQL TLS 或外呼 TLS。独立 mTLS transport listener、VerifiedPeerContext、URI SAN candidate 和 machine certificate binding 已在后续 T2.1 切片完成，但它们尚未接入公开服务或机器业务路由。上述项目必须继续单独实现和验收；公开服务与机器 mTLS listener 保持分离。

`keylo healthcheck` 当前仍向 `SERVER_PORT` 发送 HTTP 请求。TLS listener 启用时该探针不能作为有效的 TLS readiness 检查，后续切片必须提供使用证书验证的 TLS 探针或明确的独立健康端点；默认 `TLS_ENABLED=false` 的 Docker 和本地 HTTP 路径不受影响。

切片 T1.2：重构内置管理控制台人类认证边界，具名用户、合适的账号会话、MFA/Passkey 与近期认证、职责分离、操作授权、恢复审计。不把 client principal 或 browser-held client secret 当成人类管理员。CA 高权限路径只有在本阶段实际通过才可开放。

platform tabular user import/export 已拆到 `human_admin_tabular_user_routes`，完成代码接入并通过本地 Docker 验收：`test_admin_tabular_import_requires_human_recent_factor_and_audits` 1/1、`test_admin_tabular_export_requires_human_recent_factor_and_redacts_secrets` 1/1。测试覆盖 machine 403、human no-factor/recent TOTP、CSV 导入/导出、敏感字段脱敏和审计 actor。

customer-support grant create/revoke 已拆到 `human_admin_customer_support_grant_routes`，完成代码接入并通过本地 Docker 验收：`customer_support_grant_mutations_require_human_recent_factor` 1/1、`customer_support_grant_context_rejects_other_organization` 1/1。测试覆盖 machine 403、human no-factor/recent TOTP、grant/revoke、跨组织拒绝和审计 actor。

RBAC 14 个角色、权限和绑定写操作已拆到 `human_admin_rbac_routes`，完成代码接入并通过本地 Docker 验收：`test_rbac_role_mutations_require_human_recent_factor_and_audit_actor` 1/1、`test_rbac_role_permission_binding_requires_human_recent_factor` 1/1。测试覆盖 machine 403、human no-factor/recent TOTP、角色生命周期、权限绑定和审计 actor。全量旧 Keystone integration 中的 `test_keylo_2_0_service_principal_authorization_flow`、`test_keylo_2_0_user_menu_resource_tree_flow` 和 `test_keystone_wildcard_permission_allows_any_rbac_check_and_resource_tree` 仍因既有嵌套路由返回 `operation_not_registered`，该边界未在本切片扩展处理。

scheduler enqueue/cancel 已拆到 `human_admin_scheduler_routes`，完成代码接入并通过本地 Docker 验收：`scheduler_enqueue_requires_human_recent_factor_and_is_idempotent` 1/1、`scheduler_cancel_requires_human_recent_factor_and_audits_actor` 1/1。测试覆盖 machine 403、human no-factor/recent TOTP、幂等、取消和审计 actor。

platform notice create/update/delete/publish/archive 已拆到 `human_admin_notice_routes`，完成代码接入并通过本地 Docker 验收：`notice_mutations_require_human_recent_factor_and_audit_actor` 1/1。测试覆盖 machine 403、human no-factor/recent TOTP、完整生命周期和审计 actor。

principal role assignment/revocation、refresh-session revoke 和 authorization-audit cleanup 已拆到 `human_admin_principal_mutation_routes`，完成代码接入并通过本地 Docker 验收：`principal_role_mutations_require_human_recent_factor_and_audit_actor` 1/1、`principal_session_mutations_require_human_recent_factor_and_cleanup` 1/1。测试覆盖 machine 403、human no-factor/recent TOTP、角色撤销、会话撤销、清理和审计 actor。
admin user update/delete 已拆到 `human_admin_user_mutation_routes`，完成代码接入并通过本地 Docker 验收：`user_update_delete_require_human_recent_factor_and_audit_actor` 1/1。测试覆盖 machine 403、human no-factor/recent TOTP、用户停用、删除、last-platform-admin guard 和审计 actor。

admin user create/provision 已拆到 `human_admin_user_create_routes`，完成代码接入并通过本地 Docker 验收：`user_create_and_provision_require_human_recent_factor_and_audit_actor` 1/1。测试覆盖 machine 403、human no-factor/recent TOTP、创建、provision 和审计 actor。

admin user migration import/jobs 写操作已拆到 `human_admin_user_migration_routes`，完成代码接入并通过本地 Docker PostgreSQL 17 + Mailpit 验收（`user_migrations_require_human_recent_factor_and_audit_actor` 1/1）；读取用户、读取 migration job 状态以及既有 create/provision/update/delete 路由保持原有边界。测试覆盖 machine 403、human no-factor、recent TOTP、同一 `external_user_id` 的更新幂等、异步 job 查询和审计 actor。

platform organization create/status/membership upsert 写操作已拆到 `human_admin_organization_mutation_routes`，完成代码接入并通过本地 Docker PostgreSQL 17 + Mailpit 验收（`organization_mutations_require_human_recent_factor_and_audit_actor` 1/1）；组织读取和 delegated organization 路由保持原有边界。测试覆盖 machine 403、human no-factor/recent TOTP、组织状态和成员写入、组织类型边界及审计 actor。

platform department/post create/update/deactivate 写操作已拆到 `human_admin_department_mutation_routes` 和 `human_admin_post_mutation_routes`，完成代码接入并通过本地 Docker PostgreSQL 17 + Mailpit 验收 (`department_mutations_require_human_recent_factor_and_audit_actor`、`post_mutations_require_human_recent_factor_and_audit_actor` 均为 1/1)；平台读取和 delegated department/post 路由保持原有边界。测试覆盖 machine 403、human no-factor/recent TOTP、生命周期写入、跨组织拒绝和审计 actor。

platform entitlement/quota create/update 写操作已拆到 `human_admin_entitlement_mutation_routes` 和 `human_admin_quota_mutation_routes`，完成代码接入并新增独立 HTTP 回归（`entitlement_mutations_require_human_recent_factor_and_audit_actor`、`quota_mutations_require_human_recent_factor_and_audit_actor`）；测试覆盖 machine 403、human no-factor/recent TOTP、创建、更新、无效 Tenant 拒绝和审计 actor。本地 Docker PostgreSQL 17 + Mailpit 专项已通过：`entitlement_mutations_require_human_recent_factor_and_audit_actor` 1/1、`quota_mutations_require_human_recent_factor_and_audit_actor` 1/1（数据库端口 56032、SMTP 端口 11232、Mailpit API 端口 18232；容器和临时凭据已清理）；tenant self-service 路由保持原有边界。

platform service client register/update 写操作已拆到 `human_admin_service_mutation_routes`，完成代码接入并新增独立 HTTP 回归（`service_client_mutations_require_human_recent_factor_and_audit_actor`）；测试覆盖 machine 403、human no-factor/recent TOTP、注册、更新、secret 脱敏、非法 scope 拒绝和具名用户审计 actor。本地 Docker PostgreSQL 17 + Mailpit 专项已通过：`service_client_mutations_require_human_recent_factor_and_audit_actor` 1/1，使用 `postgres:17-alpine` 与 `axllent/mailpit:v1.21.8`（数据库端口 55592、SMTP 端口 11192、Mailpit API 端口 18192）；容器和临时凭据已清理。服务读取和 secret rotation 保持原有边界。

auth admin blacklist、audit-log cleanup、management client create/update 写操作已拆到 `human_admin_auth_mutation_routes`，完成代码接入并新增独立 HTTP 回归（`auth_admin_mutations_require_human_recent_factor_and_audit_actor`）；测试覆盖 machine 403、human no-factor/recent TOTP、客户端创建/更新、黑名单写入、审计日志清理、secret/token 脱敏和具名用户审计 actor。本地 Docker PostgreSQL 17 + Mailpit 专项已通过：`auth_admin_mutations_require_human_recent_factor_and_audit_actor` 1/1，使用 `postgres:17-alpine` 与 `axllent/mailpit:v1.21.8`（数据库端口 56042、SMTP 端口 11242、Mailpit API 端口 18242）；容器和临时凭据已清理。管理读取和 client secret rotation 保持原有边界。

resource admin 的 8 个实际 HTTP 路由已完成 operation registry 与逐方法 PDP 映射，保持 `resource_admin_routes` 的 generic middleware 以及 machine/global/组织 scope 语义；新增 registry/RBAC Rust 回归覆盖资源列表、创建、更新、变更列表、回退、权限列表、分配和撤销，既有 resource integration 继续覆盖跨组织拒绝。本切片不扩展为人类管理员 route split。

ABAC policy 管理的 6 个 POST 路由已完成 operation registry 与逐方法 PDP 映射，使用现有 `abac.policy.*` 权限和 `policy_admin_routes` generic admin middleware；registry/RBAC Rust 回归覆盖 validate、draft、publish、rollback、simulate 和 evaluate，保持 handler 内 ABAC 权限检查与现有 HTTP/持久化回归。

identity source admin 的 4 个 generic 路由已完成 operation registry 与逐方法 PDP 映射，覆盖列表、创建、OIDC discovery 和 links 列表；source get、human update/unlink 与现有 identity HTTP 回归保持原边界。

identity self 的两个用户自有上游身份入口已完成 operation registry 与逐方法 PDP 分类：`GET /v1/user/identity-sources/links` 和 `DELETE /v1/user/identity-sources/{source_id}/link` 使用 `user.identity_sources.links.list`、`user.identity_sources.unlink`、`user` access type、active organization scope、client application scope、`user.self` 权限和 `user_authorization_middleware`。处理器继续核验当前主体、identity source、外部 mapping、最后登录保护、session revoke 和审计结果；登记不扩大主体或组织访问范围。

machine admin 的 6 个 platform generic 路由已完成 operation registry 与逐方法 PDP 映射，覆盖 device 列表/创建/读取/更新和 platform API key 列表/创建；既有 API key rotate/revoke human route 与 organization machine routes 保持原边界。

organization machine 的 8 个实际 HTTP operation 已完成 operation registry 与逐方法 PDP 分类，覆盖 organization device 列表/创建/读取/更新和 organization machine Principal API key 列表/创建/轮换/撤销；使用 `organization.machine.*` operation id、`user` access type、active organization scope、client application scope 和 `user_authorization_middleware`。handler 继续核验 signed active organization context、delegated owner/admin membership、目标 Principal scope 和近期 MFA，跨组织、停用组织和 scope 迁移仍失败关闭。

OIDC admin 的 4 个 platform generic CRUD 路由已完成 operation registry 与逐方法 PDP 映射，使用 `platform.oidc.clients.read/write`；既有 secret rotation human route 和 organization OIDC routes 保持原边界。organization OIDC client 的 5 个实际 operation（list/create/get/update/secret rotate）也已完成 `organization.oidc.clients.*` registry 与逐方法 PDP 分类，使用 `user` access type、active organization scope、client application scope 和 `organization.oidc.clients.read/write` 权限；handler 继续核验 signed active organization context、delegated owner/admin membership、近期 MFA 和跨组织失败关闭。

`auth::public_router` 的十个剩余公开入口已登记为 `auth.configuration.read`、`auth.jwks.read`、`auth.register`、`auth.email_verification.confirm`、`auth.password_reset.request`、`auth.password_reset.confirm`、`auth.jit_register`、`admin.token.issue`、`auth.refresh` 和 `auth.refresh.logout`。这些入口统一使用 `public` access type、`client` application scope、空 required permissions 和 `public_protocol_handler_check`；处理器继续核验 client credentials、注册、邮件验证、密码重置、JIT、管理员凭据、refresh session 和撤销 token。登记不表示匿名请求可以跳过协议校验。

`protected_router` 的三个受保护入口已登记为 `auth.logout`、`auth.me.read` 和
`auth.organization_context.select`。它们统一使用 `authenticated` access type、`client`
application scope、空 organization scope、空 required permissions 和 `auth_middleware`；
outer middleware 继续核验 access token、黑名单、主体状态和密码变更状态，
`organization-context` handler 继续核验 user Principal、active membership 和签名组织上下文。
登记不改变现有受保护路由的处理边界。

服务集成入口 `POST /v1/auth/introspect` 已登记为 `service.auth.introspect`，使用 `service`
access type、`service` application scope、空 required permissions 和
`service_integration_middleware`。外层与专用 service middleware 继续核验 `admin-backend`
audience、read scope、服务存活状态和 introspection allowlist；登记不扩大服务 token 的实时授权范围。

`identity_public_routes` 的两个上游 OIDC 入口已登记为 `identity.upstream.login` 和 `identity.upstream.callback`。两个入口统一使用 `public` access type、`client` application scope、空 required permissions 和 `public_protocol_handler_check`；处理器继续核验 active identity source、source name、PKCE state、nonce、callback code/error 和 JIT membership。登记不表示匿名请求可以跳过上游身份协议校验。

legacy OAuth `oauth_public_routes` 的两个入口已登记为 `oauth.login` 和 `oauth.callback`，完整路径分别为 `/v1/auth/oauth/login/{provider}` 与 `/v1/auth/oauth/callback/{provider}`。两个入口统一使用 `public` access type、`client` application scope、空 required permissions 和 `public_protocol_handler_check`；处理器继续核验 provider、state、redirect 和一次性 OAuth transaction，登记不表示匿名请求可以绕过 OAuth 协议校验。

customer-support 的六个实际 route operation 已完成 registry 与逐方法 PDP 分类：context issue 使用 `user` access type、`client` application scope、空 organization scope 和 `user_authorization_middleware`，只允许当前 support Principal 将有效 grant 交换为 5 分钟内且不超过 grant 到期时间的 support token；organization、memberships、resources、authorization audit logs 和 refresh sessions 使用 `customer_support` access type、`support` application scope、path organization scope 和 `customer_support_auth_middleware`。读取 handler 继续按 customer-support token、目标 organization 和 grant 中的单项 read operation 做实时检查，并对跨组织、撤销、过期、主体停用和审计写入失败保持拒绝。

公开服务 token 签发入口 `POST /v1/service/token` 已登记为 `service.token.issue`，使用 `public` access type、`client` application scope、空 required permissions 和 `public_protocol_handler_check`。该登记只覆盖入口的 operation/PDP 分类；服务处理器继续核验 service credentials、速率限制、服务客户端状态和 live organization context，因此不表示匿名请求可以签发 token。service introspection 仍由独立的 service token middleware、audience、scope 和 live service 检查保护。

`account_routes` 中唯一 API 入口 `GET /v1/platform/mode` 已登记为 `platform.mode.read`，使用 `public` access type、空 application scope、空 organization scope、空 required permissions 和 `public_protocol_handler_check`。同一 mount 下的密码恢复、邮件验证、管理员控制台和账户中心 HTML 页面不属于 API registry；mode route matrix 继续核验三种模式、无凭据响应和 manifest 边界。

`base_public_routes` 的 `GET /metrics` 和 `GET /readyz` 已登记为 `public.metrics.read` 与
`public.readiness.read`，使用 `public` access type、空 application/organization scope、空
required permissions 和 `public_protocol_handler_check`。现有 metrics/readiness 回归继续核验
指标输出、依赖检查和故障响应；favicon 与根页面保持 API registry 外的兼容入口。

OIDC `public_routes` 的七个入口已登记为 `oidc.authorize`、`oidc.login`、`oidc.consent`、`oidc.logout`、`oidc.token`、`oidc.userinfo` 和 `oidc.discovery`。这些入口统一使用 `public` access type、`client` application scope、空 required permissions 和 `public_protocol_handler_check`；处理器继续核验 client、PKCE、浏览器会话、Bearer、token 和 discovery 响应，登记不表示匿名请求可以绕过协议校验。

OAuth generic admin 的 6 个实际 provider/account/link 路由已完成 operation registry 与逐方法 PDP 映射，使用 `platform.oauth.providers.read/write` 和 `platform.oauth.accounts.read/write`；provider get/update/delete 的既有 route group 与 human boundary 保持原边界。

authorization routes 的四个授权入口已完成 operation registry 与 PDP 分类；入口保持 `public_operation_pdp_middleware`，由 handler 继续核验 Bearer、service token 或受限 machine API key，并执行主体/组织边界检查。该 registry public/client 标识不表示匿名可用。

MFA user routes 的四个 POST 入口已完成 operation registry 与 PDP 分类，使用 `user.self` 和 `user_authorization_middleware`；TOTP enrollment/verification/reset 及 recent MFA verification 的 token-bound proof、速率限制和失败关闭行为保持不变。

setup 的五个入口已完成 operation registry 与 PDP 分类，使用 `setup` access type、`setup` application scope 和 `setup_state_handler_check`；`setup.page.read`、`setup.status_page.read`、`setup.asset.read`、`setup.status.read` 与 `setup.initialize` 保持空 required permissions。路由继续使用 `setup_operation_pdp_middleware`，由 handler 执行 setup wizard 开关、初始化状态、资源路径和数据库/依赖检查，不套用普通 human admin 边界。

当前完成 T1.2 的本机 Docker、Rust 和 HTTP API 运行边界：`/v1/admin/clients/{client_id}/rotate-secret`、`/v1/admin/oidc/clients/{client_id}/rotate-secret`、platform `/v1/admin/principals/{principal_id}/api-keys/{key_id}/rotate`、DELETE `/v1/admin/principals/{principal_id}/api-keys/{key_id}`、POST `/v1/admin/security/jwt-keys/{rotate,retire,rollback}`、POST `/v1/admin/services/{service_id}/rotate-secret`、POST `/v1/admin/users/{user_id}/reset-password`、POST `/v1/admin/users/{user_id}/verify-email`、DELETE `/v1/admin/identity-sources/{source_id}/links/{user_id}`、PUT `/v1/admin/identity-sources/{source_id}` 以及 PUT/DELETE `/api/oauth/providers/{provider_id}` 使用 `human_platform_admin_authorization_middleware`。全局 config entry create/update/deactivate/delete/cache refresh 已拆到 `human_admin_config_entry_routes`，完成代码接入并通过本地 Docker 验收；全局 dictionary type/data create/update/deactivate/delete/cache refresh 已拆到 `human_admin_dictionary_routes`，完成代码接入并通过本地 Docker 验收；platform file import/delete 已拆到 `human_admin_file_routes`，完成代码接入并通过本地 Docker 验收；customer-support grant create/revoke 已拆到 `human_admin_customer_support_grant_routes`，完成代码接入并通过本地 Docker 验收：`customer_support_grant_mutations_require_human_recent_factor` 1/1、`customer_support_grant_context_rejects_other_organization` 1/1。platform machine API-key rotation/revocation 已从 `machine_admin_routes()` 拆到独立 human route group；JWT rotate、retire 和 rollback 均在独立 human route groups，service rotation 从 `service_admin_routes()` 拆到独立 human route group，password reset 从 `admin_user_routes()` 拆到独立 human route group，identity-source update 从 `identity_admin_routes()` 拆到独立 human route group，OAuth provider update/delete 从 `oauth_admin_routes()` 拆到独立 human route groups，generic JWT management merge 已移除。具名用户必须是当前有效的 `internal_employee`，并且是 platform admin；启用 TOTP 或 Passkey 时，还必须提供绑定当前 access token 的近期验证。`/v1/admin/token` 生成的 machine client principal 对十四个高风险 credential/security-state 操作返回拒绝，但仍可按现有 generic admin middleware 使用 machine API key create/list、device 管理、identity source create/get/list/discover/links/unlink、OAuth provider create/get/list 以及其它 OIDC admin API；OAuth provider delete 使用独立人类管理员路由。十四个 credential/security-state human-bound handler 都记录具名 user audit actor；另有五个 config-entry mutation handler、九个 dictionary mutation handler、两个 file mutation handler 和两个 customer-support grant mutation handler。既有隔离 Docker PostgreSQL 17 + Mailpit HTTP 专项已执行：`test_admin_rotate_client_secret_revokes_refresh_tokens` 1/1、`test_admin_rotate_client_secret_with_supplied_secret_does_not_echo_secret` 1/1、`test_admin_oidc_rotate_secret_requires_human_recent_factor` 1/1、`test_machine_api_key_is_explicit_scoped_rotatable_and_live` 1/1、`test_inline_jwt_sources_allow_signing_but_reject_managed_file_changes` 1/1、`test_platform_admin_can_rotate_retain_and_retire_jwt_keys` 1/1（覆盖 rotate/retire/rollback 的 machine 403、human no-factor 拒绝和 recent-factor/audit 成功）、`test_jwt_lifecycle_audit_failure_reports_error_after_commit` 1/1、`test_service_rotate_secret_with_supplied_secret_does_not_echo_secret` 1/1（覆盖 machine 403、human no-factor 拒绝、recent TOTP 成功和 audit actor）以及 `test_admin_password_reset_revokes_refresh_and_oidc_browser_sessions` 1/1（覆盖 machine 403、human no-factor 拒绝、recent TOTP 成功、refresh/OIDC browser session revoke 和 audit actor）。identity-source update 的 `test_identity_source_admin_api_crud`、`test_oidc_upstream_discovery_cache_invalidates_on_source_update` 和 `test_reconfiguring_oidc_identity_source_revokes_upstream_refresh_sessions` 已补齐 HTTP 矩阵与审计断言，隔离 Docker 专项已通过。OAuth provider update 的 `test_create_oauth_provider` 1/1 已补齐 machine 403、human no-factor/recent TOTP、secret redaction、audit actor 和 keyring 路径断言，隔离 Docker 专项已通过。verify-email 的 `test_admin_verify_email_requires_human_recent_factor` 1/1 已补齐 machine 403、human no-factor/recent TOTP、email_verified 和 audit actor，隔离 Docker 专项已通过。identity unlink 的 `test_admin_identity_unlink_requires_human_recent_factor_and_preserves_last_login` 1/1 已补齐 machine 403、human no-factor/recent TOTP、external mapping/session revoke、audit actor 和 last-login guard，隔离 Docker 专项已通过；OAuth provider delete 的 `test_delete_oauth_provider_requires_human_recent_factor_and_cascades_linked_accounts` 1/1 已通过，覆盖 machine 403、human no-factor/recent TOTP、删除响应、audit actor 和 linked OAuth account 级联断言。全局 config entry mutation 的 `test_admin_config_entry_create_update_requires_human_recent_factor` 1/1 和 `test_admin_config_entry_cache_deactivate_delete_require_human_recent_factor` 1/1 已通过，覆盖 machine 403、human no-factor/recent TOTP、版本冲突、缓存刷新、停用、删除和 audit actor。全局 dictionary mutation 的 `test_admin_dictionary_create_update_requires_human_recent_factor` 1/1 和 `test_admin_dictionary_cache_deactivate_delete_require_human_recent_factor` 1/1 已通过，覆盖 machine 403、human no-factor/recent TOTP、重复/版本冲突、缓存刷新、停用、删除和 audit actor。platform file mutation 的 `test_admin_platform_file_import_requires_human_recent_factor` 1/1 和 `test_admin_platform_file_delete_requires_human_recent_factor_and_soft_deletes` 1/1 已通过，覆盖 machine 403、human no-factor/recent TOTP、导入、软删除和 audit actor；customer-support grant mutation 的 `customer_support_grant_mutations_require_human_recent_factor` 1/1 和 `customer_support_grant_context_rejects_other_organization` 1/1 已通过，覆盖 machine 403、human no-factor/recent TOTP、grant/revoke、跨组织拒绝和审计 actor。容器已清理。K4 registry 291 entries、source inventory 2/2、registry validation 3/3、operation PDP metadata/route matrix 41/41、Rust workspace check 和 strict Clippy 通过；容器已清理。本次全新安装范围的本机 Docker、Rust 和 HTTP API 验收已完成；真实浏览器/硬件 Passkey、生产部署、历史数据迁移、外部 CA/TLS 运维和真实消费者迁移未执行，不标记为通过，也不阻塞本次全新安装验收。

退出：真实 TCP/TLS 握手测试（正确/错误主机名、过期、未知链、缺私钥/错配、非法设置/协议、并发、热加载失败、无降级）；代理头注入/直连绕行负例及实际边界；远程数据库 TLS 失败拒绝；真实浏览器测试登录、MFA、权限撤销、高风险操作和审计主体区分；部署/配置样例仅限隔离环境。现有 OIDC/多租户/授权回归通过。当前核心 listener 切片仍不满足以上完整退出条件，剩余运行时边界需要后续证据。

## 4. T2 — 外部 CA 与工作负载 mTLS

T2.1 第一切片已完成独立 mTLS listener 边界：`src/mtls.rs` 提供 `MtlsSettings`、`MtlsConfig`、`MtlsListener` 和 transport-only `VerifiedPeerContext`，读取显式 `MTLS_ENABLED`、`MTLS_CERT_PATH`、`MTLS_KEY_PATH`、`MTLS_CLIENT_CA_PATH`、`MTLS_ADDR`、`MTLS_PORT` 和 TLS 1.3 协议设置；使用 Rustls `WebPkiClientVerifier` 要求客户端证书，并拒绝无证书、错误信任 CA 和错误 client EKU。该 listener 尚未挂载到 `main` 或现有业务路由，不信任请求头，也不把证书身份映射到 Principal、租户或权限。`tests/mtls_listener.rs` 的 8 项测试覆盖关闭配置、合法双向握手、三类握手拒绝以及 VerifiedPeerContext 的摘要稳定性、不同 leaf 区分和握手未完成拒绝。`src/mtls_trust_bundle.rs` 负责受校验的 client CA bundle 加载，校验非空、PEM 解析、证书数量、raw PEM SHA-256、重复 DER 摘要和 RootCertStore 写入；`tests/mtls_trust_bundle.rs` 的 3 项测试覆盖合法 bundle、坏 PEM/重复证书以及摘要和数量不匹配。该 helper 不读取私钥、不接入 trust bundle metadata，也不执行热加载。

`VerifiedPeerContext` 只在已完成的 mTLS 握手上记录远端地址、证书链长度、leaf DER 的 SHA-256 摘要和 WebPkiClientVerifier 已完成验证的事实。该结构不解析 URI SAN、不选择 TrustDomain、不映射 Principal/租户/应用，也不授予业务权限。

独立 `src/mtls_identity.rs` 已增加严格 URI SAN candidate 解析：使用锁定的 `x509-parser 0.18.1` 读取已验证 leaf DER，只接受唯一的 SPIFFE URI SAN，拒绝缺失/非 URI/重复/非法组件，并返回 raw URI、TrustDomain、workload path 和用于持久化的 canonical URI。该 candidate 不映射 Principal、租户、应用或权限，也不接入业务路由；`tests/mtls_identity.rs` 的 5 项测试覆盖合法 URI、DNS-only/缺失 SAN、坏 DER、多 URI/重复 URI 和非法 SPIFFE 组件。

`machine_certificate_bindings` 持久化切片已完成：migration `20261225120000_add_machine_certificate_bindings.sql` 保存稳定 device/service Principal、Tenant/Organization scope、TrustDomain、workload path、URI SAN、证书 SHA-256、有效期和 active/revoked/disabled 状态；复合 scope 外键、唯一指纹、范围触发器和 FORCE RLS 保持证书为可轮换凭据，不把指纹作为 Principal。`create_machine_certificate_binding`、列表、有效绑定查询、撤销、禁用和读取 API 只在 Global transaction 内运行，并拒绝 inactive/revoked/expired Principal、Organization/Tenant、跨组织 scope 和重复指纹。隔离 PostgreSQL 17 + Mailpit targeted test `machine_certificate_bindings_enforce_scope_rotation_and_rls` 1/1 已通过，覆盖 migration rerun、platform/organization/service binding、证书轮换、状态拒绝、重复指纹、跨组织拒绝和 RLS scope cleanup。该切片尚未接入 mTLS listener、业务路由或授权决策。

`lookup_active_machine_certificate_binding_for_candidate` 已把 `VerifiedPeerContext` 提供的 leaf 指纹、canonical URI SAN candidate 和期望 Organization scope 与 active binding 做严格匹配，并返回稳定 `principal_id`；candidate、状态、有效期、Principal/Organization/Tenant 任一不匹配都失败关闭。该解析仍是独立服务层能力，不接入业务路由或 PEP/PDP。

当前 T2.1 服务层范围已完成可信 bundle 版本、租户/应用约束和 machine identity state。machine identity state 的服务层检查覆盖 certificate binding、Principal、device/service、application、Tenant/Organization 的 active 状态，certificate 的 not-before/not-after、revoked/disabled 状态，URI/fingerprint、scope/audience 和 RLS；所有不匹配都 fail closed。该结论由下述两个 fresh PostgreSQL 17 targeted test 支持，不表示运行时 listener 或业务请求已接入。

`src/machine_connection.rs` 已完成连接边界切片：`MachineConnectionRegistry` 接收外部、单调递增的 binding 或 certificate revocation epoch；撤销后拒绝新请求，使在途请求进入 `Draining`，在有界时间内完成排空或强制转为 `Revoked`，并提供连接 close 清理。`src/machine_connection_runtime.rs` 已接入机器路由：每个已验证连接由 `MachineMtlsRemoteAddr` 分配 UUID，runtime 保存 UUID→handle、单调撤销 epoch 和 request lease。machine handler 每次请求仍先查询数据库；只有 binding/application constraint lifecycle 确认 revoked、disabled 或 expired 时才发布 certificate revocation signal，错误 scope/audience 不撤销证书，后续请求 fail closed。runtime-bound listener 使用 Arc lifetime guard，在所有 `ConnectInfo` 地址副本释放后调用 `runtime.close`，清理 UUID→handle；无 runtime 的兼容 bind API 保持原行为。该 runtime 不缓存 RBAC/ABAC 决策，也不自动接收跨主机数据库事件。`src/machine_mtls_listener.rs` 已完成独立 listener 切片：`MachineMtlsListener` 在 TLS 握手完成后从同一流构造 `MachineMtlsConnectionInfo`，`MachineMtlsRemoteAddr` 通过 `ConnectInfo` 保存连接证据，`machine_connection_info_middleware` 只把该证据注入请求 extension；无客户端证书、握手失败、非法 URI SAN 或缺少 listener evidence 均 fail closed。`RuntimeRouters` 现已保持 public/machine router 与共享 AppState/DB 分离；machine router 只挂载 machine workload probe、逐 operation PDP、connection-info middleware 和连接 runtime。`main.rs` 仅在 `MTLS_ENABLED=true` 且数据库初始化成功时并行绑定独立 machine listener；MTLS disabled 或 in-memory fallback 不绑定该 listener。runtime unit tests、listener lifecycle 5/5、原有 mTLS 11/11、service/runtime Docker 验收和主进程 Docker 验收均已通过。当前仍未完成跨主机事件源接入、连接排空/复用延迟上界、RootCertStore 热加载和完整运行时 PEP/PDP 验收。后续使用本机 Docker 与合成证书执行跨主机事件、连接关闭、排空和传播延迟矩阵，不依赖生产 CA 或凭据。

`MachineRevocationEvent` 已定义为传输无关的撤销事件接口，仅包含 `certificate_sha256` 和 `epoch`。构造函数校验 64 个十六进制字符的证书摘要和正数 epoch；`MachineConnectionRuntime::apply_revocation_event` 先推进本地单调 epoch，再按 registry 处理 stale/duplicate、`Draining` 和新 admission fail closed。该接口不包含 HTTP header、Principal 或 permission 字段，也不信任认证 header。`src/machine_revocation_bus.rs` 提供可选 Redis Pub/Sub transport，固定 channel 为 `keylo:machine-revocation:v1`，publish/subscribe JSON 只包含 `certificate_sha256` 与 `epoch`；未知字段或其他无效 payload 会记录 payload 长度后跳过，Redis、stream 或 runtime 错误直接返回，`CancellationToken` 控制订阅生命周期。该 transport 不自动启动、不查询数据库，也不等同跨主机事件验收。`machine_revocation_bus` 2/2 与 `machine_connection_runtime` 5/5 unit tests 已通过。跨主机事件源接入、Docker 延迟/故障矩阵和撤销延迟实测仍未完成。

`tests/machine_revocation_redis_acceptance.rs` 是 ignored 的本机 Redis transport 验收。使用 Docker `redis:8.6.2-alpine`、`REDIS_URL=redis://127.0.0.1:56346/` 和命令 `cargo test --locked --test machine_revocation_redis_acceptance -- --ignored --nocapture`，结果为 1/1。测试确认 publish 事件进入 subscribe runtime，匹配证书先进入 `Draining` 再变为 `Revoked`，其他证书保持隔离，重复或旧 epoch 不改变状态，`CancellationToken` 能使订阅正常退出；验收容器已清理。该证据只覆盖单机 Redis transport，不等同跨主机或多实例延迟、断线恢复、事件源接入和完整撤销传播矩阵。

`src/machine_revocation_stream.rs` 已提供可选 Redis Streams replay transport。固定 stream key 为 `keylo:machine-revocation-stream:v1`，记录只允许 `payload` 字段；`append` 使用 `XADD`，`read_after` 使用显式 `<u64>-<u64>` cursor，读取数量限制为 1 至 256，并返回下一游标。entry ID、字段集合、UTF-8、JSON、证书摘要和 epoch 校验失败时直接返回错误，不记录 payload。该适配器不自动启动消费者、不查询数据库、不改变事件来源，重放后的状态仍由本地 runtime 的单调 epoch 规则处理。

`apply_page` 和 `replay_page` 已接入有界重放应用。调用方控制 cursor、count、drain timeout 和 retry；运行时错误会在返回下一游标前停止，允许从上一个游标重试。返回报告区分总事件数、已推进事件数和 stale/duplicate 事件数。该实现不启动后台任务、不查询数据库，也不替调用方决定消费进度。

`tests/machine_revocation_stream_replay_consumer.rs` 的纯 Rust 页面应用测试 2/2 通过；其中 ignored Redis 验收 1/1 通过，覆盖断线重连后从上一个 cursor 继续读取、重复和旧 epoch 的 stale 结果、匹配证书排空后撤销，以及其他证书隔离。

`MachineRevocationStreamConsumer` 已提供显式 Tokio 消费状态。`new` 只校验 cursor、count、排空超时和 idle interval，不连接 Redis，也不启动任务；调用方显式调用 `poll_once` 或 `run_until_cancel`，负责重试、取消和消费进度。空页按 idle interval 等待；Redis 或 runtime 错误立即返回，并保留最后成功 cursor。累计报告包含 page、event、applied 和 stale 计数。该消费者不自动启动，不使用 watcher、数据库查询或 Supervisor。

`tests/machine_revocation_stream_consumer.rs` 的 consumer constructor 纯 Rust 测试 1/1 通过，Redis Docker ignored 验收 1/1 通过。该证据只覆盖本机显式消费、取消和 cursor 保留，不覆盖跨主机、多实例、真实网络故障或固定性能 SLA。

`src/machine_revocation_stream_runtime.rs` 已增加启动生命周期接线。`main.rs` 只在数据库初始化成功、machine mTLS listener 已启用且存在非空 Redis URL 时创建一个 Tokio consumer task；Redis 未配置或 machine listener 未启用时不创建任务。任务从 `0-0` cursor 开始，按有界 page count 读取，空页按固定 interval 轮询；Redis 或 runtime 错误保留最后成功 cursor，使用有界指数退避后重试。`CancellationToken` 控制任务退出，服务停止后等待任务，超出 shutdown timeout 才强制 abort；没有 Supervisor、watcher、数据库查询或权限决策。

`tests/machine_revocation_stream_runtime_acceptance.rs` 是 ignored 的本机 Redis Docker 验收，使用 `redis:8.6.2-alpine` 和 `REDIS_URL=redis://127.0.0.1:56379/`，命令为 `cargo test --locked --test machine_revocation_stream_runtime_acceptance -- --ignored --nocapture`，结果为 1/1。测试覆盖启动条件、合法事件重放、duplicate/stale epoch 幂等、连接从 `Draining` 到 `Revoked`、最终 cursor 保存和 cancellation/shutdown。Redis 不可用和重连后的 cursor 保留由 consumer/replay Redis 验收覆盖；跨主机、多实例故障注入、两个 OS 和固定性能 SLA 仍未验收。

`tests/machine_revocation_stream_acceptance.rs` 是 ignored 的本机 Redis Streams 验收。使用 Docker `redis:8.6.2-alpine`、`REDIS_URL=redis://127.0.0.1:56379/` 和命令 `cargo test --locked --test machine_revocation_stream_acceptance -- --ignored --nocapture`，结果为 1/1。测试使用两个独立 runtime，覆盖独立 cursor、断线重连 replay、重复事件与旧 epoch 幂等处理，以及匹配证书和其他证书的状态隔离。该证据只覆盖单机 replay adapter，不等同跨主机、多实例、延迟/故障矩阵、自动消费者、事件源接入或完整撤销传播矩阵。

`tests/machine_revocation_stream_multi_instance_matrix.rs` 使用两个独立 Redis client、runtime 和 consumer，并用 `tokio::join!` 并发消费。纯 Rust 测试 1/1 通过，Redis Docker ignored 验收 1/1 通过；本机观测 `multi_instance_propagation_ms=1.38`。测试覆盖 `Draining`/`Active` 隔离、duplicate/stale 幂等、request lease 结束后进入 `Revoked`，以及保存 cursor 后 drop/reconnect 的空页结果。该证据只覆盖同一 Redis 服务上的本机多实例模拟，不覆盖跨主机、两个 OS、真实网络故障或固定性能 SLA。

`tests/machine_connection_drain_latency_matrix.rs` 已完成 5/5 本机测试，覆盖 idle close、in-flight drain、正常排空、超时强制撤销和 8 个连接并发 close/revoke。测试记录实际耗时毫秒，但不设置或冻结性能 SLA。测试使用合成连接和本地 tokio 调度，不证明跨主机、多实例、真实网络故障或完整运行时延迟上界。

`tests/machine_revocation_redis_fault_matrix.rs` 的纯 Rust cursor 边界测试 1 项通过，Redis ignored 验收 1/1 通过。测试覆盖多客户端 append/read/reconnect、重复和旧 epoch 幂等、未知字段与非法 payload fail-fast、不可达 Redis 返回错误以及空页保持 cursor；本机观测 append/read/reconnect 约 1ms，仅作为运行记录。该证据不覆盖跨主机、多实例、真实网络故障、自动消费者或性能 SLA。

`tests/machine_runtime_negative_matrix.rs` 使用 fresh PostgreSQL 17、OpenSSL、`MachineMtlsListener`、machine router 和数据库 resolver，ignored 验收 1/1 通过，耗时约 1.42 秒。测试覆盖合法 mTLS 下伪造 header 无效、无 active application constraint 403、跨组织路径 403、错误 CA handshake fail、无客户端证书 handshake fail、未注册 workload 403，以及同一 keep-alive 连接撤销后第二请求 403 和新连接 403。该证据仍未覆盖真实跨主机/两个 OS、数据库中断和完整 PEP/PDP 退出矩阵。

`tests/machine_certificate_lifecycle_negative_matrix.rs` 使用真实 `MachineMtlsListener`、OpenSSL 和合成证书，ignored 验收 1/1 通过。错误 EKU（`serverAuth`）、过期证书、not-yet-valid 证书、错误 DNS SAN 和缺失 SAN 都在 TLS 握手或 identity boundary fail closed；每次拒绝后，listener 仍能接受合法 `clientAuth` 和 SPIFFE URI SAN 客户端。该证据只覆盖本机 listener 的证书生命周期负例，不覆盖跨主机、两个 OS 或真实网络故障。

真实 machine runtime 验收已记录在 `tests/machine_runtime_acceptance.rs`。该测试使用本机 Docker `postgres:17-alpine` 和临时 OpenSSL 证书，执行命令为 `cargo test --locked --test machine_runtime_acceptance -- --ignored --nocapture`（前置条件是 `TEST_DATABASE_URL` 指向本次独立 PostgreSQL 17 数据库），结果为 1/1。测试启动独立的 public 与 machine loopback listener；合法 mTLS probe 返回 200，并返回 device Principal、application 和 organization；伪造 header 不改变身份；public listener 的 machine path 返回 401；缺少客户端证书和非法 URI SAN fail closed；撤销 application constraint 后新请求返回 403。该证据覆盖 service/runtime 接线和每次请求的数据库身份检查，不等同于 main 二进制的两个 OS 进程验收、数据库撤销事件自动传播、连接排空、RootCertStore 热加载或完整 T2.2 退出矩阵。

主二进制验收已记录在 `tests/machine_main_process_acceptance.rs`。该测试使用同一前置条件和命令 `cargo test --locked --test machine_main_process_acceptance -- --ignored --nocapture`，通过 `CARGO_BIN_EXE_keylo` 启动真实 Keylo 进程，并确认 public 与 machine listener 同时运行。测试结果为 1/1：valid mTLS probe 返回 200，public machine path 返回 401，伪造 header 不改变身份，无客户端证书或非法 URI SAN fail closed，运行中撤销 application constraint 后新请求返回 403。该证据覆盖单机真实主进程，不覆盖跨主机或两个 OS、数据库撤销事件自动传播、连接排空/复用延迟、RootCertStore 热加载或完整 T2.2 退出矩阵。

可信 bundle 版本元数据切片已完成：migration `20261225130000_add_trust_bundle_versions.sql` 只保存 bundle SHA-256、证书数量、TrustDomain、显式 platform/Organization scope、有效期和 staged/active/retired/revoked 状态，不保存 PEM/私钥，也不自动加载 Rustls trust store。`create_trust_bundle_version`、列表、读取、activate、retire、revoke 和 `select_active_trust_bundle_version` API 使用 Global transaction；选择必须给出精确 Organization scope、TrustDomain 和版本，只有 active 且当前有效的行可返回，禁止 latest/default fallback。复合 Organization/Tenant 外键、唯一 scope/version 与 scope/fingerprint、FORCE RLS、不可变字段/禁止删除触发器和单向状态转换保护历史。隔离 PostgreSQL 17 targeted test `trust_bundle_versions_enforce_lifecycle_validity_and_rls` 覆盖 migration rerun、platform/organization RLS、唯一性、staged/overlap、状态转换、不可变/删除拒绝、expired/not-before/revoked fail closed、跨组织隔离和 scope cleanup。该切片仍未接入 RootCertStore 热加载、CA、撤销传播、业务路由或 PEP/PDP。

租户应用约束切片已完成：migration `20261225140000_add_machine_certificate_application_constraints.sql` 使用独立关系绑定 `machine_certificate_binding_id` 与 `applications.id`，保存 Organization/Tenant scope、非空 `allowed_scopes`/`allowed_audiences`、active/revoked/disabled 生命周期和时间戳；复合 scope 外键、binding/application 同 scope 触发器、active application 创建约束、唯一关系、不可变字段和 FORCE RLS 均已接入。`create_machine_certificate_application_constraint`、列表、读取、撤销、禁用及 `resolve_machine_certificate_application_identity` API 在一个 Global transaction 内检查 leaf fingerprint、严格 URI SAN candidate、期望 Organization、application、Principal/device 或 service 状态、证书有效期、Tenant/Organization 状态、scope 精确匹配和 audience 精确/`*` 匹配；任何错误或跨边界输入均返回空结果，响应只包含稳定 Principal/application 元数据。fresh PostgreSQL 17 targeted test `machine_certificate_application_constraints_fail_closed_and_enforce_rls` 1/1 已通过，覆盖 migration rerun/索引恢复、平台与组织 scope、应用停用、约束禁用/撤销、service inactive、错误 scope/audience/application、wildcard audience、重复关系和 RLS scope cleanup。该切片仍未接入 mTLS listener、CA、撤销传播、业务路由或 PEP/PDP。

上述 machine certificate binding 与 application constraint 测试共同证明 machine identity state 的服务层 fail-closed 检查已完成。它们不证明撤销状态已经传播到已建立连接或缓存，也不证明 mTLS listener、业务路由、PEP/PDP 或 CA 已接入。

切片 T2.2：通过 PEP/PDP 将证书认证结果与逐 API 的 RBAC+ABAC 链连接；完成机器证书注册/禁用/轮换数据及管理界面。只有独立验证代理链后才启用 RFC 9440 转发模式，否则继续仅原生 mTLS。

T2.2 的独立路由边界已先行完成：`AccessType::Machine` 使用稳定的 `machine` snake_case 值，已加入访问类型白名单和纯 Rust PDP 回归；候选注册表登记了 `machine.workload.probe`，固定 application scope、path organization scope、`machine.probe.read` permission 和 `machine_mtls_pep_pdp` runtime policy。`RuntimeRouters` 让 machine router 与 public router 保持独立，machine router 只挂载 machine workload probe、逐 operation PDP、connection-info middleware 和连接 runtime；`main.rs` 仅在 `MTLS_ENABLED=true` 且数据库初始化成功时启动 `MachineMtlsListener`。没有证书上下文、数据库、active binding 或 application constraint 时均 fail closed；错误 scope/audience 不触发证书撤销。`tests/machine_runtime_acceptance.rs` 和 `tests/machine_main_process_acceptance.rs` 已在本机 Docker PostgreSQL 17 上各完成 1/1 真实验收，覆盖 service/runtime 接线、真实主进程、有效 mTLS、header 注入、public listener 隔离、证书负例和撤销后的 403；这表示单机运行时接线和请求内撤销传播具有实际证据，不表示跨主机事件源接入、Redis Docker 延迟/故障矩阵、连接关闭/排空、撤销延迟上界或完整退出矩阵已经验收。

退出：两个 OS 进程实际双向握手及业务访问。证书正确但无权限、无 cert、坏签名、过期/未生效、错误锚、错误 EKU、错误 SAN、跨 tenant/domain/environment、冒充 Principal、伪造 header、未注册 workload、撤销/禁用、连接复用、数据库/信任源中断均有负例；恶意情况下受保护操作为零。对外证书状态语义和撤销延迟明确且实际测量。合成 Go/Rust 参考服务验证，不使用 ForgeLab。

`src/mtls_trust_bundle_runtime.rs` 已提供显式 trust bundle 版本容器：调用方提交递增版本、scope、TrustDomain 和 PEM bundle；组件复用 `mtls_trust_bundle` 的 PEM、hash、证书数量、重复 DER 和 RootCertStore 校验，成功后原子替换 snapshot，失败时保留旧 bundle。`tests/mtls_trust_bundle_runtime.rs` 3/3 已通过，覆盖首次/递增发布、旧版本与 scope/TrustDomain mismatch、坏 bundle 保留旧状态以及并发 snapshot。该容器不接入数据库 trust bundle 选择、文件监视、自动热加载或跨进程分发。

`MachineMtlsListener::replace_server_config` 已提供显式 listener 配置替换。调用方先构造并校验新的 `ServerConfig`，替换只影响后续 TLS 握手，已建立连接继续使用原配置。该方法不读取文件、不查询数据库、不启动 watcher 或后台任务，也不关闭旧连接。`tests/machine_mtls_listener_reload.rs` 已完成 1/1 验收，覆盖两个客户端 CA、未来握手切换和旧连接保持可用。该证据不表示文件监视、数据库版本选择、RootCertStore 自动热加载或跨主机分发已经完成。

## 5. T3 — OAuth 2.0 mTLS 与证书绑定 Token

T3 的基础工具切片已完成：`src/certificate_bound_token.rs` 提供 RFC 8705 `cnf.x5t#S256` 的 leaf DER SHA-256、无填充 base64url 编码、严格 32 字节解析、leaf DER 绑定比较和已验证 transport 十六进制摘要比较；纯 Rust 测试 5/5 通过，workspace check 和严格 Clippy 通过。

当前已完成一个不改变公开认证行为的 opt-in slice：独立 machine listener 增加 `POST /v1/machine/service-token` 和 `GET /v1/machine/bound-resource`。前者要求握手注入的 `MachineMtlsConnectionInfo`，复用 service credential、organization/status 和 scope/audience 检查，并签发含 `cnf.x5t#S256` 的 service JWT；后者要求同一 verified leaf digest、固定 audience/scope、JWT expiry、黑名单和 service context。公开 `/v1/service/token` 保持无 `cnf`，且不会为 certificate-required client 提供 bearer fallback。纯 Rust claims tests 与 ignored HTTP fixture 已加入；fixture 需要本机 Docker PostgreSQL 17 和 OpenSSL，覆盖合法 mTLS 200、无证书、另一证书、错误 cnf、公开 bearer、错误 audience/scope 的拒绝矩阵。

服务客户端现在可以通过 `certificate_auth_required` 显式关闭公开 client-secret 回退。该策略默认关闭以保持现有客户端兼容；启用后，`POST /v1/service/token` 返回拒绝，`POST /v1/machine/service-token` 还必须将已验证 leaf、严格 URI SAN 与同一 service Principal 的 active `machine_certificate_bindings`、组织/Tenant scope 和有效期匹配。binding 被撤销、禁用、过期或由同一 CA 签发但未登记时均拒绝。该策略在 service client migration、管理读写和组织服务管理中使用同一事务边界；本机 PostgreSQL 17/OpenSSL HTTP fixture 与绑定数据库测试已覆盖这些负例。

资源侧 `GET /v1/machine/bound-resource` 现在对 `certificate_auth_required=true` 的 service token 重新核对当前 binding 生命周期。它从 verified `MachineMtlsConnectionInfo` 取得 leaf digest 与 URI SAN candidate，并在每次请求检查 service Principal、组织/Tenant scope、状态和有效期；旧 Token 在 binding 被撤销、禁用或过期后均返回拒绝。`certificate_auth_required=false` 的 legacy certificate-bound token 保持原有 cnf/service-context 行为。required HTTP fixture 已覆盖匹配资源 200 以及 revoke/disable/expiry 后旧 Token 的拒绝。

machine listener 还提供标准化的 `POST /v1/machine/oauth/token` 和 `GET /.well-known/oauth-authorization-server`。Token 入口只接受 `application/x-www-form-urlencoded` 的 `grant_type=client_credentials`、`client_id`、可选 `scope` 和 `audience`；不接受 `client_secret`，并要求 required service client 的当前 mTLS binding。Discovery 只在 machine listener 上提供，声明 `client_credentials`、`tls_client_auth`、实际 service scopes/audiences 和 `token_endpoint`；公开 OIDC Discovery 保持原有 client-secret 方法。fresh PostgreSQL 17/OpenSSL acceptance 已覆盖 Discovery、合法 Token、无证书、secret 字段、错误证书、scope 和 audience 拒绝。

同一 required service 的双证书 rotation matrix 已加入：两个 active leaf/binding 分别签发 Token A/B，两个 Token 在对应证书上都能访问 bound resource；交换证书访问任一 Token 被拒绝。撤销旧 binding A 后 Token A 立即返回拒绝，Token B 继续返回 200。该证据仍是本机 PostgreSQL 17/OpenSSL 验收，不宣称跨主机撤销传播。

证书绑定 Token 的内省和吊销矩阵已加入 machine OAuth acceptance：合法 `cnf.x5t#S256` Token 通过真实 service Bearer middleware 调用 `/v1/service/introspect` 返回 `active=true` 和 `cnf`；写入 PostgreSQL blacklist 后同一内省返回 `active=false`，machine bound-resource 同时拒绝该 Token。该测试不改变 public/OIDC Discovery 行为。

该 slice 仍不等同完整 T3 验收。跨主机、两个 OS、生产 CA/信任分发、真实撤销事件传播、多个资源服务器和完整互操作尚未执行；验收 fixture 只证明本机 loopback HTTP 与本地 PostgreSQL 17 的实现行为。

实现 RFC 8705 tls_client_auth、client_credentials 及 certificate-bound access token；注册/验证 client_id 及证书身份，检查 cnf.x5t#S256、Token audience/expiry/scope 及真实对端证明。对已启用 certificate-required 客户端禁用其他认证方法回退。只更新实际实现且验收的 Discovery 元数据与 endpoint aliases。

退出：真实授权服务器与资源服务器进程；合法证书/Token、盗取 Token 无证书、同 CA 另一证书、轮换前后 Token、错误 cnf 编码/摘要、普通 bearer 入口、错误 client/aud/scope、缺失或多余 alias、内省和撤销故障均有确定性及集成证据；证明 Token 不能跨证书、租户、资源服务器复用。现有浏览器 OAuth/OIDC 流程不退化，服务自身 mTLS 与用户委派上下文独立。

## 6. T4 — 私有 CA 核心与管理控制平面

T4.1 首个持久化切片已完成：migration `20261225160000_add_private_ca_core.sql` 建立 `trust_domains`、`certificate_profiles`、`issuer_providers`、`certificate_enrollments`、`certificate_orders`、`issued_certificates` 和 `certificate_revocations` 的最小可信记录边界。记录只保存租户/组织范围、策略版本、请求摘要、序列号、证书摘要、主体和生命周期，不保存 PEM、私钥、CSR 内容或 signer 凭据。表使用复合范围约束、FORCE RLS、不可删除触发器、单向状态转换和显式 idempotency key；Rust API 对 TrustDomain、profile、provider、enrollment、order、issued certificate 和 revocation 使用显式 Global transaction。`src/private_ca_signer.rs` 只提供严格校验的 `RestrictedCertificateSigner` 请求/结果接口，signer 不生成或保存密钥。

本机 PostgreSQL 17 ignored 验收 `tests/private_ca_database.rs` 1/1 通过，覆盖 migration rerun、platform/organization scope、disabled/unknown TrustDomain、profile version、enrollment/order 重复与不一致 idempotency、issued certificate、重复 revocation、RLS 读取边界以及 signer unavailable fail closed。该切片不接入真实 CA、证书签发、RootCertStore、私钥、KMS/HSM 和生产交付；管理 API 证据见下一段。

T4.1 管理 API 已补齐：`human_admin_private_ca_routes` 经过 admin 权限和具名人类 platform admin 边界，提供 TrustDomain、profile、issuer、enrollment、order、issued certificate 和 revocation 的 metadata-only HTTP 操作。fresh PostgreSQL 17 Docker HTTP 验收 `tests/private_ca_http_acceptance.rs` 1/1 通过，覆盖 machine admin token 403、人类管理员创建/激活/登记/报名/订单/证书记录/撤销 200、重复 enrollment 幂等，以及跨 TrustDomain/Organization enrollment 400。该 API 不返回 PEM、CSR、私钥或 signer 凭据，也未接入真实 signer、根/中间 CA、RootCertStore、KMS/HSM 或生产证书交付。

切片 T4.1：TrustDomain、CertificateProfile、IssuerProvider、Enrollment、CertificateOrder、Certificate/Revocation 持久模型；租户复合约束/RLS、profile 版本、职责分离、幂等事务、审计；受限 signer 接口和外部 issuer provider。模型/控制台先用合成数据，不接触真实根或生产 KMS。

T4.2 合成结果边界已完成：`src/private_ca_synthetic_signer.rs` 提供 `SyntheticCertificateSigner`，只接受已经通过策略边界构造的 `CertificateSignRequest`，使用 issuer namespace 和请求字段的长度分隔编码生成确定性的 serial 与 `certificate_sha256` metadata。相同请求保持幂等，order/profile/subject/public key digest 和 signer namespace 的变化都会产生隔离结果。该 signer 不生成 PEM/DER，不读取或保存私钥，不调用 KMS/HSM，也不代表真实 CA 签发。

本次 T4.2 CSR 持钥证明最小切片已完成：`src/private_ca_csr.rs` 使用 `x509-parser 0.18.1` 的 `verify` feature 解析 DER PKCS#10 CSR，严格拒绝外层 parser remainder，拒绝非 v1、弱 RSA/不支持 EC 或签名算法以及重复/危险 CSR 属性，使用 CSR 中的公钥验证签名 Proof-of-Possession，并返回 metadata-only `VerifiedCertificateRequest`（subject、SPKI `public_key_sha256`、CSR `request_sha256`）。模块提供 server-side expected public-key digest 绑定方法；错误边界覆盖空输入、DER parse、trailing bytes、签名失败和 digest mismatch。CSR 的 SAN/EKU 或其他扩展不作为授权来源，profile/SAN/EKU 仍由 server policy 驱动。该模块不保存 DER/PEM，不读取或保存私钥，不生成证书，不调用 signer/KMS/HSM。

本次 T4.2 CSR ExtensionRequest 提取切片已完成：`verify_csr_and_extract_extensions` 复用 CSR v1、算法、属性和 Proof-of-Possession 校验，并返回 owned `CsrRequestedExtensions` 与既有 `VerifiedCertificateRequest`。提取器保留每个扩展的 OID 和 critical 标志，只接受 SAN 的 DNS/IP/URI、EKU 的 serverAuth/clientAuth、KeyUsage 和 BasicConstraints（presence、CA、pathLen）。重复扩展 OID、重复 SAN/EKU 值、未知或错误编码以及未处理的 critical 扩展均 fail closed；结果不保存 CSR DER 或私钥。`CertificateRequestPolicy::validate_csr_extensions` 负责在签发前绑定 profile 的 SAN/EKU/KeyUsage/CA 约束，并检查 SPIFFE TrustDomain 与可选的预期 URI。实现拆分为 `private_ca_csr.rs`（352 行）和 `private_ca_csr_extensions.rs`（340 行）；`tests/private_ca_csr_extensions.rs` 9/9 通过，覆盖有效提取、错误 SAN 类型、重复/未知/critical 扩展、签名篡改、trailing bytes 和空输入。OpenSSL 生成的 `tests/fixtures/private_ca_server_csr.der` 只包含公共 CSR DER。

本次 T4.2 证书链验证最小切片已完成：`src/private_ca_chain.rs` 接受固定 root→intermediate→leaf DER 链，拒绝空链、短链、过长链、重复证书、单证书或总链超限以及每个 DER 的外层 trailing bytes。验证器固定接受 RSA PKCS#1 SHA-256/384/512 以及匹配 P-256/P-384 曲线的 ECDSA SHA-256/384 签名，检查 TBS 与外层签名算法一致，验证 root 自签名、每个 child 使用 parent 公钥的签名、Issuer/Subject raw name 关系、注入时间的 Validity、父子有效期包含关系、critical BasicConstraints、CA 角色和 KeyUsage；仅允许 BasicConstraints 与 KeyUsage 两类已处理的 critical extension，其它 critical extension fail closed，并只返回链长度及 root/leaf SHA-256。测试 fixture 只包含 OpenSSL 生成的 DER 公共证书，不包含私钥。该模块只解析调用方提供的公有 DER，不保存或输出 DER/PEM，不读取私钥，不接入 signer/KMS/HSM/RootCertStore/DB。

本次新增 T4.2 OpenSSL 外部 CA 互操作验收已在本机通过 1/1：`tests/private_ca_openssl_interop_acceptance.rs` 使用实际 `openssl` 进程在每次测试临时目录生成 RSA-2048 root CA、online intermediate、server leaf key/CSR/certificate，并把 CSR/证书转换为 DER。测试先由 OpenSSL 验证 root→intermediate→leaf 链，再调用 `verify_csr_and_extract_extensions` 验证 CSR Proof-of-Possession 和固定 SAN/EKU/KeyUsage/BasicConstraints，调用 `CertificateRequestPolicy::validate_csr_extensions` 的 server profile，调用 `verify_certificate_chain_at` 检查签名、Issuer/Subject、有效期和顺序，最后调用 `verify_certificate_delivery_for_request_at` 与 `verify_certificate_delivery_artifact_at` 检查 issued digest、CSR subject/SPKI 绑定和 owned public DER artifact。命令为 `cargo test --locked --test private_ca_openssl_interop_acceptance -- --ignored --nocapture`，结果为 1/1。所有 key/PEM/CSR/DER/扩展文件只在临时目录存在并在测试结束删除；测试不写数据库，不接入生产 RootCertStore、KMS/HSM 或 HTTP 路由。

本次新增 T4.2 真实 OpenSSL signer 独立进程验收已在本机通过 1/1（test-only）：`tests/fixtures/private_ca_openssl_signer_process.rs` 作为 test-only binary 启动独立子进程。子进程只读取私有临时目录内的 intermediate PEM/key、CSR DER 和扩展文件，调用本机 `openssl x509 -req` 生成真实 leaf DER，解析实际 serial 与 DER SHA-256，并通过现有 metadata-only Unix signer IPC 返回结果；请求 subject 与 CSR SPKI digest 不匹配时拒绝。`tests/private_ca_openssl_signer_process_acceptance.rs` 在 `0700` 临时目录生成 RSA-2048 root/intermediate/leaf CSR，先通过 `verify_csr_and_extract_extensions` 和 server profile policy，再使用 `sign_once_with_timeout` 完成真实子进程交换。测试将返回 metadata 与实际 leaf DER 重新解析值比较，并通过 `verify_certificate_chain_at`、`verify_certificate_delivery_for_request_at`、`verify_certificate_delivery_artifact_at` 和 `build_root_store` 验证链签名、CSR subject/SPKI 绑定、owned public artifact 和 root-only trust store；子进程成功退出后 socket 被清理。命令为 `cargo test --locked --test private_ca_openssl_signer_process_acceptance -- --ignored --nocapture`，结果为 1/1；`cargo fmt --all -- --check`、workspace check 和严格 Clippy 通过。所有 key/PEM/CSR/扩展/DER/socket 只存在临时目录并由测试结束时 Drop 清理，仓库不包含密钥或证书 fixture。

本次新增 T4.2 真实 signer 到 PostgreSQL 的受限提交切片：`submit_verified_certificate_issuance` 只接受已经通过链、leaf digest、subject 和 SPKI 检查的 `VerifiedCertificateArtifact`，并比较 artifact 解析出的 leaf serial/digest 与真实 signer `CertificateSignResult`；不匹配时在启动数据库事务前返回稳定错误。`record_verified_issued_certificate` 只接受 `provider_type=external`，复用 order 锁、enrollment/profile/trust-domain/provider 生命周期和 scope 检查，在同一事务中把 order 置为 `issued` 并写入 serial、certificate SHA-256、subject 和 validity；synthetic 提交入口保持独立。`tests/private_ca_openssl_signer_postgres_acceptance.rs` 使用 fresh `postgres:17-alpine` Docker 服务和真实 OpenSSL signer 子进程，覆盖 serial mismatch 保持 pending/0 rows、external provider 成功 pending→issued、exact replay 返回同一记录且只保留一行。命令为 `TEST_DATABASE_URL=postgres://keylo_test:<temporary-password>@127.0.0.1:55442/keylo_test cargo test --locked --test private_ca_openssl_signer_postgres_acceptance -- --ignored --nocapture`，结果为 1/1；临时密钥、证书、socket 和数据库数据只在本机验收期间使用。

该 T4.2 追加切片仍未完成真实生产 CA/signer/provider、RootCertStore 运行时接入、生产 PEM/DER 或 HTTP 证书交付、跨用户/跨主机权限和对端身份、Windows named pipe、进程沙箱、操作系统或硬件故障恢复以及 KMS/HSM 互操作。上述 OpenSSL 和 PostgreSQL 证据只证明本机测试 CA、真实 OpenSSL 子进程及受限 metadata 提交边界，不代表生产 signer 或生产 CA 可用。

本次追加 T4.2 artifact 到 RootCertStore 的内存边界：`VerifiedCertificateArtifact::root_der` 返回已验证链的 root DER，`build_root_store` 只把该 root 加入 Rustls `RootCertStore`，不把 intermediate 或 leaf 当作 trust anchor。目标 Rust 测试验证 root 顺序和 store 长度为 1；该 API 不查询数据库，不执行文件监视或 listener 热加载，不跨进程分发，也不代表生产信任更新或撤销收敛。

本次新增 T4.2 trust snapshot 到 machine listener 的显式运行时应用：`src/mtls_trust_bundle_server.rs` 只读取 server certificate/private key PEM，并使用已经由 `MachineTrustBundleRuntime` 校验和发布的 `TrustBundleSnapshot.roots` 构造 TLS 1.3 `ServerConfig`；它不读取 client CA 文件，不查询数据库，不启动 watcher。`tests/mtls_trust_bundle_listener_runtime.rs` 1/1 使用 OpenSSL 生成 server/client CA 和 URI SAN leaf，验证初始 client A 连接、stale version/scope mismatch 发布拒绝且旧 snapshot 保持、递增 client B snapshot 通过 `MachineMtlsListener::replace_server_config` 只影响新连接、A 不被 listener 返回、B 被接受并携带正确 URI SAN，既有 A 连接继续读写。命令为 `cargo test --locked --test mtls_trust_bundle_listener_runtime -- --nocapture`，结果为 1/1。该切片仍不接入数据库版本选择、文件 watcher、跨进程/跨主机分发或生产信任更新。

本次新增 T4.2 数据库 active trust bundle 到 runtime snapshot 的显式发布：`src/mtls_trust_bundle_database.rs` 要求调用方显式给出 organization scope、TrustDomain、正版本和 PEM；它只调用 `select_active_trust_bundle_version` 选择当前有效的精确 `active` 行，再比较 DB 摘要和证书数量，最后调用 `MachineTrustBundleRuntime::publish`。不存在、retired、expired、revoked、错误 scope、摘要或数量不匹配都返回稳定错误并保留旧 snapshot；不执行 latest/default fallback，不保存 PEM，不启动 watcher。`tests/mtls_trust_bundle_database_runtime.rs` 使用 fresh `postgres:17-alpine` Docker 和 OpenSSL，覆盖成功发布、unknown organization、错误摘要/数量、revoked/expired/retired 及旧 snapshot 保留。命令为 `TEST_DATABASE_URL=postgres://postgres:<temporary-password>@127.0.0.1:55443/keylo_test cargo test --locked --test mtls_trust_bundle_database_runtime -- --ignored --nocapture`，结果为 1/1。该切片不接入文件监视、跨进程/跨主机分发或生产信任更新。

本次新增 T4.2 受限 metadata-only 提交切片：`src/private_ca_issuance.rs` 的 `prepare_certificate_issuance` 在通用 `RestrictedCertificateSigner` 边界执行 subject 和 CSR SPKI `public_key_sha256` 一致性检查；`submit_synthetic_certificate_issuance` 只接受 `SyntheticCertificateSigner`，先比较确定性 signer 结果，再调用 `src/db/private_ca_issuance.rs` 的单事务提交函数。提交函数锁定 order，核对 `request_digest`、enrollment subject/profile/trust-domain/provider、scope、provider 类型和状态、profile/domain 生命周期及 validity，再将 order 从 pending/processing 更新为 issued 并插入 metadata。已加入纯 Rust subject mismatch、public-key digest mismatch、signer unavailable fail-closed、result mapping 和 invalid-validity 测试。`tests/private_ca_issuance.rs` 的 PostgreSQL 17 ignored 验收已在隔离 Docker 数据库中执行并通过 1/1，覆盖真实 CSR fixture、verify_csr、SyntheticCertificateSigner、order pending→issued、exact replay 和变更 replay 不重复写入；脚本全量路由断言失败不影响该目标测试的结果。

该提交切片只保存 serial、`certificate_sha256`、subject 和 validity 等 metadata。它不生成或保存 DER/PEM，不验证或声称 `certificate_sha256` 对应真实证书。真实生产 CA/signer/provider、RootCertStore 运行时接入、生产证书交付、跨用户/跨主机权限、操作系统或硬件故障恢复和 KMS/HSM 互操作仍未完成。

本次追加 T4.2 signer IPC metadata 边界：`src/private_ca_signer_ipc.rs` 使用 Tokio `UnixListener`/`UnixStream` 和 serde JSON DTO，在请求与结果之间使用 4 字节 big-endian payload 长度。`MAX_FRAME_BYTES` 固定为 16 KiB；零长度、超限、截断、JSON 解析失败和未知字段均 fail closed。接收的请求 DTO 必须重新调用 `CertificateSignRequest::new`，接收的结果 DTO 必须重新调用 `CertificateSignResult::new`，因此传输层不能绕过既有字段和摘要校验。`serve_one` 接受一个连接并处理一个请求，`sign_once` 连接一个 socket 并完成一次请求/结果交换；模块只传输 trust domain、profile、order、subject、public key 摘要、serial 和 certificate 摘要，不传输 PEM、DER、CSR、私钥或 signer 凭据。`SignerIpcError` 的显示文本使用稳定类别，底层 I/O/JSON 错误仅保留为本地 source。

本机验证已完成：`tests/private_ca_signer_ipc.rs` 的 5 个 Tokio 测试覆盖正常 metadata round-trip、请求字段重建失败、超限 frame、零长度 frame 和结果字段重建失败，命令 `cargo test --locked --test private_ca_signer_ipc` 结果为 5/5；`cargo fmt --all -- --check` 与 `cargo clippy --locked --test private_ca_signer_ipc -- -D warnings` 通过。该证据只覆盖同一主机内的单连接协议实现，不等同于独立 signer 进程验收。

本次追加 T4.2 signer IPC 可选超时边界：`serve_one_with_timeout` 和 `sign_once_with_timeout` 使用 Tokio `timeout` 包住一次连接的 accept、frame 读写和结果交换，超时返回稳定的 `private_ca_signer_ipc_timeout`，释放当前连接；超时不会启动后台任务或改变原有无超时 API，调用方负责重试和订单幂等决策。`tests/private_ca_signer_ipc.rs` 现有 5 个协议测试外新增 server accept/read 超时、超时后 listener 复用、无响应 server 的 client timeout 和带超时的正常 round-trip，目标命令结果为 9/9；`cargo fmt --all -- --check`、workspace check 和严格 Clippy 通过。同步 signer 实现本身不能被 Tokio timeout 中断，调用方仍需为同步 signer 设置独立的执行上界；该切片不证明进程身份、ACL、真实 signer、崩溃恢复、跨主机通信或生产证书交付。

本次追加 T4.2 Unix signer peer euid 边界：`serve_one_for_user` 和 `verify_peer_uid` 在 Linux 使用 `SO_PEERCRED`、在 macOS 使用 `getpeereid`，只有当前连接的操作系统有效用户 ID 与调用方指定值相等时才读取请求并调用 signer；不匹配返回稳定的 `private_ca_signer_ipc_peer_identity_mismatch`，连接关闭，listener 可继续服务。`tests/private_ca_signer_ipc.rs` 现有 9 个 IPC 测试外新增当前 euid 成功和错误 euid/连接关闭/listener 复用测试，目标命令结果为 11/11；`cargo fmt --all -- --check`、workspace check 和严格 Clippy 通过。该检查只覆盖同一主机的 Unix peer euid，不替代受限目录、文件 ACL、服务账户、进程沙箱或应用权限；Windows named pipe、跨主机认证、操作系统/硬件故障恢复和真实 signer 仍未验证。

IPC framing/API 不负责父目录、服务账户、父目录 ACL 或进程沙箱，也不提供跨主机认证；`bind_private_socket` 已设置 `0600` owner-only 权限并只处理当前用户拥有的 stale Unix socket，`serve_one_for_user` 提供 opt-in 的同主机 peer euid 检查。部署调用方必须把 socket 放在受限目录中，配置仅 control-plane 与 signer 服务账户可访问的 ACL，让 signer 运行在独立进程和最小权限账户中，并禁止把该 Unix socket 暴露为网络 listener。当前未验证 socket ACL/进程隔离、跨用户/跨主机认证、操作系统或硬件故障恢复、真实 CA 私钥保护、RootCertStore、生产 PEM/DER 交付或 KMS/HSM provider 互操作；这些检查仍是下一项 T4.2 验收范围。

本次追加 T4.2 signer socket 父目录权限边界：`bind_private_socket` 在绑定前检查父路径是当前用户拥有的目录，并拒绝任何 group/other 权限；普通文件、符号链接、公开目录和非目录父路径返回稳定错误，受限 `0700` 目录保持正常绑定。`tests/private_ca_signer_socket.rs` 7/7 通过，覆盖 `0600` socket、stale socket、占位路径保护、父目录模式和非目录父路径。该检查只覆盖当前 Unix 主机的文件模式和 euid，不配置服务账户、ACL、沙箱、跨主机认证、Windows named pipe 或故障恢复。

本次追加 T4.2 PostgreSQL 并发提交验收：`tests/private_ca_issuance_concurrency.rs` 为同一个 pending order 同时发起两个 `submit_synthetic_certificate_issuance` 调用。两个调用使用相同的已验证 CSR 元数据、SyntheticCertificateSigner 结果和有效期；数据库 order 行锁使一个调用插入 issued metadata，另一个调用走 exact replay，并返回同一个 `issued_certificates.id`。测试随后检查该 order 只有一条 issued 记录、状态保持 `issued`，以及变更有效期的 replay 被拒绝且不增加记录。使用本机 Docker `postgres:17-alpine`，宿主端口 `127.0.0.1:55435`，命令 `TEST_DATABASE_URL=postgres://postgres:<temporary-password>@127.0.0.1:55435/keylo_test cargo test --locked --test private_ca_issuance_concurrency -- --ignored --nocapture`，结果为 1/1；测试数据库服务和临时密码在验收后清理。

该并发证据只覆盖 metadata-only SyntheticCertificateSigner 与单个 PostgreSQL 17 实例的事务锁定。它不证明真实 signer 进程、socket ACL、跨进程权限、真实 CA 私钥、响应前崩溃、崩溃恢复、RootCertStore、PEM/DER 证书交付或 KMS/HSM provider 互操作。

本次追加 T4.2 signer 退出和响应前断开验收：`tests/fixtures/private_ca_signer_process.rs` 保留默认正常模式，并提供仅测试使用的 `crash-before-request` 和 `crash-before-response` 模式。前者接受 Unix socket 连接后立即关闭，不读取请求；后者读取完整请求 frame 后在写结果前以非零状态退出。`tests/private_ca_signer_crash_acceptance.rs` 通过真实独立子进程验证两种情况下客户端只得到 `Read`/`Write` 失败，不得到签发 metadata；子进程退出状态为非零，且 helper 清理 socket。命令 `cargo test --locked --test private_ca_signer_crash_acceptance -- --nocapture` 结果为 2/2（另有 1 个 PostgreSQL ignored 测试）。

同一测试的 PostgreSQL 17 ignored 验收在新建 Docker `postgres:17-alpine`、`127.0.0.1:55435` 数据库中通过：命令为 `TEST_DATABASE_URL=postgres://postgres:<temporary-password>@127.0.0.1:55435/keylo_test cargo test --locked --test private_ca_signer_crash_acceptance -- --ignored --nocapture`，结果为 1/1。测试在 IPC 失败后不调用 metadata 提交函数，检查 order 仍为 `pending` 且 `issued_certificates` 数量为 0；临时数据库容器和密码在验收后清理。该证据验证受控测试进程在请求前/响应前退出时的 fail-closed 调用边界，不等同于操作系统信号、硬件故障、真实 signer 崩溃恢复、事务中断恢复或生产密钥隔离；socket ACL、对端身份、stale socket、重放/并发和 KMS/HSM 仍未验证。

本次追加 T4.2 issuance 负例矩阵：`tests/private_ca_issuance_negative_matrix.rs` 在独立 PostgreSQL 17 中验证非法 `certificate_sha256` 在 `record_synthetic_issued_certificate` 入口被拒绝，订单保持 `pending` 且没有 issued 记录；同一订单的 exact replay 返回原记录；第二订单复用已签发记录的 serial 或 fingerprint 时分别触发 `issued_certificates_scope_serial_unique`/`issued_certificates_scope_fingerprint_unique`，事务回滚，订单仍为 `pending` 且没有 issued 记录；变更有效期的 replay 被拒绝，原订单仍为 `issued` 且只有一条记录。命令为 `TEST_DATABASE_URL=postgres://postgres:<temporary-password>@127.0.0.1:55439/keylo_test cargo test --locked --test private_ca_issuance_negative_matrix -- --ignored --nocapture`，结果为 1/1；临时 PostgreSQL 17 容器和密码在验收后清理。该矩阵只验证 metadata-only 数据边界和数据库唯一约束，不证明真实 signer 结果、证书摘要与 DER 的对应关系、跨进程权限、崩溃恢复、RootCertStore、生产 CA 或 KMS/HSM。

本次追加 T4.2 issuance scope/lifecycle 负例验收：`tests/private_ca_issuance_scope_negative.rs` 在两个不同 Tenant/Organization/TrustDomain 中创建 active profile、synthetic provider、enrollment 和 order。把另一个 TrustDomain 或 profile 绑定到现有 order 时，数据库 parent/order binding 返回 `private_ca_issuance_order_binding_mismatch`，order 保持 `pending` 且没有 issued 记录；把 profile 更新为 `retired` 或 issuer provider 更新为 `disabled` 后再提交，均 fail closed，order 和 issued 行保持不变。命令为 `TEST_DATABASE_URL=postgres://postgres:<temporary-password>@127.0.0.1:55441/keylo_test cargo test --locked --test private_ca_issuance_scope_negative -- --ignored --nocapture`，结果为 1/1；临时 PostgreSQL 17 容器和密码在验收后清理。该测试只覆盖本机 metadata scope/lifecycle 边界，不证明真实 signer、跨主机权限、RootCertStore runtime、生产 CA、PEM/DER 交付或 KMS/HSM。

本次追加 T4.2 external issuer provider fail-closed 验收：`tests/private_ca_external_provider_acceptance.rs` 在独立 PostgreSQL 17 中登记 `provider_type=external` 的 issuer，创建绑定该 provider 的 pending order，再调用现有 synthetic metadata 提交边界。数据库在 provider 校验处返回稳定的 `private_ca_issuance_order_binding_mismatch:issuer_provider`，`CertificateIssuanceError` 不会把该 external provider 当作 synthetic signer；订单保持 `pending`，`issued_certificates` 数量为 0。命令为 `TEST_DATABASE_URL=postgres://postgres:<temporary-password>@127.0.0.1:55440/keylo_test cargo test --locked --test private_ca_external_provider_acceptance -- --ignored --nocapture`，结果为 1/1；临时 PostgreSQL 17 容器和密码在验收后清理。该测试只证明未接入 provider 的 fail-closed 边界，不证明 external CA、真实 signer、证书链交付、RootCertStore、跨进程 ACL 或 KMS/HSM 互操作。

切片 T4.2：离线生成测试根，授权 online intermediate；隔离 signer 进程、私钥独立保管，CSR 持钥证明及服务端名称/扩展授权，受限签发，一次性 bootstrap，证书链验证和提交后交付。支持内部服务器与机器 leaf profile。仅在独立 provider 互操作与安全测试通过时声明相应 HSM/KMS 支持，不把软件密钥作为所有生产场景的强制方案。

退出：合成 CA 与实际 PostgreSQL 17 双进程签发，隔离权限、重复/竞争、重复 serial、未知签名结果、事务失败、崩溃恢复、越权/危险 CSR 扩展、任意签名请求、私钥泄露路径、跨租户/环境、审批伪造、signer 不可用、签发响应前崩溃、审计原子性均通过。备份还原验证不会隐式重置根/签发状态。无法证明密钥隔离或未知结果安全处理则阻塞。

## 7. T5 — 自动轮换、撤销与信任恢复

交付：持久续期任务、抖动/退避、证书到期告警、CRL、版本化 bundle 发布与重叠轮换、issuer 禁用及撤销、短期证书与在线版本检查、多实例状态协调、信任缓存收敛；同一 profile 可适配外部 CA 的已证实能力。私有 PKI 管理式 UI/API 展示对象、责任人、审批、审计、有效期、链与故障；对未知外部 issuer 不宣称撤销成功。生产部署需要独立验证恢复和 Keylo 自身证书 bootstrap。

退出：提前续期、轮换、两实例竞争、中断恢复、时钟偏差、过期 CRL、撤销/禁用及已有连接/Token、失联恢复、旧锚移除、恶意 bundle 回滚、issuer 泄露合成演练、备份还原及 signer 不可用；按 T0 撤销传播上界、可用性及 RPO/RTO 实测，给出未收敛 verifier 和剩余风险证据。不得以客户端短期证书替代撤销演练。

## 8. T6 — 标准接入与自动化

切片 T6.1：验证外部 SPIRE 与 Keylo 之间的身份注册、X.509-SVID、bundle 和 mTLS；选择经安全评审的原生 Workload API 或外部 attestation provider 路径，明确能力等级（消费 SPIFFE 身份不等于提供 SPIFFE Workload API）。若原生，则测试本地 peer 证明、多个 workload 隔离、流更新、轮换与 federation 显式授权。未交付原生不宣称实现该接口；若选择延期须先修订本阶段范围并评审，不隐式豁免退出条件。

切片 T6.2：私有 ACME server（server certificate profile、授权名称、挑战、一次性 nonce、账户、续期和吊销）与外部 ACME client（公开 CA/测试目录）分开实现和验证。先以隔离 ACME fixture 或明确的测试 CA 服务验证；无需接触公有生产 CA、域名操作或凭据。

退出：对真实工具/协议客户端互操作，域名/SAN 越权拒绝、challenge 重放/错误主体、账户隔离、TLS 信任拒绝、任务重试/中断，协议版本与实际 Discovery/endpoint 一致；没有错误域间授权。独立正式配置及运营说明，外部网络证据缺失时标注未验证。

## 9. T7 — 产品整体验收与运维

以 Standalone Admin、Standalone IAM、SaaS Platform、Standalone PKI 四种目标能力配置分别验证启动、模块依赖、禁用路由/后台任务、单实例、双实例、PostgreSQL 唯一可信状态、原生/代理 TLS、外部和本地 issuer 的适用组合。范围矩阵在实现前冻结；不强制每个部署开启本地 signer 或所有协议。Go/Rust/Java 客户端对真实进程互操作；UI 验证具名管理员、证书生命周期、跨租户负例；不少于两套可复现独立运行环境（具体 OS/版本 T0 定义）。

完成安全评审、负载/持续运行、故障注入、先前安全回归、构建依赖/许可证审核、密钥脱敏、备份/恢复/升级/回滚、RPO/RTO 及全部冻结阈值测试，提供发布产物、镜像 digest、签名、SBOM/provenance 的独立证据；不自动创建 Tag 或 Release。通过 [Release 规范](../operations/RELEASE_POLICY.md) 而且获得明确授权后才准备下一版本。真实生产凭据、生产信任锚分发、经济性评估与生产切换留给独立授权运行窗口。

## 10. 每阶段证据清单

在 PR 记录目标、基线 SHA、最小差异、威胁项/需求 ID、风险与回滚、精确复跑命令、依赖版本、真实日志/退出码、可核验 CI 链接及 main 独立证据。为 TLS、证书、身份、Token、授权、信任分发和 signer 各维度登记输入、预期、实际、通过/失败/未执行（及原因）；固定合成证书、受控时间、固定序列种子且标明仅测试使用。证书私钥、生产配置/日志敏感值不上传。记录测量环境、原始脱敏指标和阈值对照；差异须可复现。阶段退出记录包括未解决问题、范围及责任人；不得把跳过、仅编译通过、模拟或静态扫描描述为运行验收。

消费者未来另行登记：仓库和精确 SHA、真实调用位置及链、运行责任方、协议/业务语义、目标 Keylo 接口约定与重新接入/退役决定、合成/真实非生产验证、待授权生产证据、回滚条件和撤销验证；未知生产消费者 manual-review，ForgeLab defer。没有历史接口兼容实施任务。任何实际跨仓库修改及生产迁移必须另行授权。

当前 RootCertStore 运行时范围只支持显式 publish/snapshot；listener 只支持调用方显式替换内存中的 `ServerConfig`。数据库驱动版本选择、文件监视热加载、跨主机分发、旧连接排空和完整 T5 轮换仍未完成。

## 11. 当前下一步

设计 PR 已合并，K10 全新安装退出审计已完成，T0 基线证据已记录；T1.1/T1.2 本机范围和 T2.1 transport、URI SAN candidate、machine certificate binding、candidate→stable Principal resolver、trust bundle version metadata、machine certificate application constraint resolver、machine identity state 服务层检查、`machine_connection` 连接边界、`machine_connection_runtime` 撤销传播和独立 `MachineMtlsListener`/connection-info middleware 已完成。T2.2 已完成 `AccessType::Machine`、独立 machine workload probe 路由边界、候选注册表登记、逐 operation PDP、public/machine router 分离接线、service/runtime acceptance、主二进制 acceptance、请求内数据库生命周期撤销传播、可选 Redis Pub/Sub transport adapter、Redis Streams replay adapter 和启动生命周期 consumer；本机 Docker Redis transport、Streams replay、连接排空矩阵、Redis fault matrix 和自动 consumer acceptance 证据已记录。`main.rs`/`startup.rs` 已在显式启用 mTLS 且数据库初始化成功时启动独立 machine listener，并在 Redis URL 非空时接入可取消 Streams consumer。当前仍未完成跨主机/两个 OS 业务访问、真实跨主机事件源、性能 SLA、RootCertStore 热加载和完整运行时 PEP/PDP 退出矩阵。下一项是执行跨主机/多实例事件、真实网络故障、连接排空和传播延迟矩阵；本机测试只记录耗时，不冻结 SLA。当前没有执行证书签发、生产部署、生产凭据访问或消费者迁移。历史 K 阶段的证据由原计划保管。
