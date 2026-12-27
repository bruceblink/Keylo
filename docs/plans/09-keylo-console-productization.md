# Keylo 与 Keylo Console 产品化后端实施附录：Verluma 参考与阶段 06

日期：2026-12-26。状态：设计与源码核查完成，阶段 06 尚未实现。此附录细化[统一开发计划](08-keylo-console-integration.md)的阶段 06；先补齐成熟管理台的常用能力，再实现 Keylo 特有的信任能力和可选 AI。历史验收与 Keylo T0–T7、K11 等独立计划保持不变。

## 1. 固定证据和责任边界

- Verluma：[0fa0b88244fa806cac8b59c5eebdb6b14e24b070](https://github.com/zhe-qi/verluma/commit/0fa0b88244fa806cac8b59c5eebdb6b14e24b070)，Tree `8b321a2beb929465838b2c90c69442563c19b76e`。MIT 许可证。[演示站](https://demo.zheqi.mom/)是产品信息架构与视觉参考，不是生产接口或性能证据。
- Keylo：[f7ec84dc0e50f80dc6d8ecd824bce573365e1236](https://github.com/bruceblink/Keylo/commit/f7ec84dc0e50f80dc6d8ecd824bce573365e1236)，Tree `de16e4e3cbe94226778cc9fd681b8e80d5e3944e`。MIT 许可证。
- Keylo Console：[e3ba78429ecf64b6cd9c42414c022112dbb22d0b](https://github.com/bruceblink/keylo-console/commit/e3ba78429ecf64b6cd9c42414c022112dbb22d0b)，Tree `a16cef934ea3314c2235d6874bdc8bbd90cc3871`。AGPL-3.0。前端视觉设计和交互由 Console 仓库负责。后端不复制界面实现。
- 实际 Python 结构化核查：[Keylo OpenAPI](../design/keylo.openapi.json) 1.5.0，SHA-256 `fb318f8ee506463158afc63f6b7a24b92d95502850218105e8607f960f58c42c`，51 路径、67 操作、103 个数据结构。与 `src/keylo_console/registry.rs` 中的 `PRODUCT_ROUTES` 按 operationId、完整路径和 HTTP 方法逐项比较，67/67 一致。现有产品入口由 `src/keylo_console/routes.rs` 显式绑定 Rust handler。
- 阶段 05D 最新实际有界面配对安装、审批、文件任务三项已通过，证据见[统一开发计划](08-keylo-console-integration.md)。此附录只做源码审计与设计，不把新功能标为已实现或验收。

Keylo Rust 后端是身份、权限、业务数据、审计、后台任务和执行结果的唯一负责方。Console 仅消费同源 `/api/v1` 产品接口；不引入 Better Auth、oRPC、Effect 或 Cedar 执行时，不复用旧 API 的路由映射，不启动 Verluma Node 后端，不建立第二套用户、组织和授权数据。Verluma 的业务语义、交互和测试方法可作为独立实现参考；没有必要复制其所有依赖、数据库结构或示例页面。

现有 Keylo 的独立部署模式、旧 IAM/PKI 接口及机器身份服务按各自已有计划运行；本附录不退役任何接口，也不把普通管理台强制绑定 PKI 核心。具体能力通过产品模块和操作权限控制。

## 2. 逐模块对齐审计

以下路径和符号来自上述固定源码。事实描述实际代码；新增设计描述尚未实现的范围。Verluma 管理端 RPC 从挂载 router 生成 `/api/rpc/admin/...`，证据为 `apps/api/src/http/admin-rpc-spec.ts:generateAdminRpcSpec`；该协议不是 Keylo 的迁移目标。

### 2.1 概览、工作台和真实统计

- Verluma：`apps/api/src/features/dashboard/router.ts` 的 overview、auditStats、workbench、workbenchHistory、workbenchPreview、selectWorkbench、saveWorkbench 和 workbenchReceipt；`dashboard/logic.ts` 定义活跃用户、管理操作数、登录成功率、异步任务健康度及时间桶；`dashboard/repo.ts` 负责数据库聚合，`libs/db/src/schema/dashboard.ts` 保存工作台版本和选择。
- Keylo：`GET /api/v1/workbench` 与 `GET /api/v1/organizations/{organization_id}/workbench`；`src/keylo_console/workbench.rs:counts` 按权限返回成员、字典、参数、公告数量，`workbench_activity.rs` 返回实际动态。没有上述登录/任务趋势产品接口、工作台布局持久化或完整指标定义。
- Console：当前工作台仅使用既有响应；不从演示站复制示例统计。优先扩展后端实际指标，暂无数据时明确区分零、缺失、禁用和无权访问。

### 2.2 用户、组织、角色和部门

- Verluma：`apps/api/src/features/users/router.ts`（list、getById、create、update、assignRoles、remove、resetPassword、batchStatus、batchRemove、listSessions、revokeSession、revokeAllSessions、diagnoseAccess）；roles（list、getById、create、update、remove、listMembers、assignMembers、removeMembers）；departments（list、listLevel、create、update、remove）。数据模型见 `libs/db/src/schema/auth.ts` 的 users、sessions、userRoles、twoFactors、passkeys，`roles.ts` 和 `departments.ts` 的 departments、userDepartments、roleDepartments。其按操作确定数据范围的原则见 `docs/security.md`；不照搬 Cedar 或部门等级算法。
- Keylo 产品实际提供组织成员列表、组织角色列表、成员角色读取和替换、邀请/接受、审计。缺少管理台用户详情、账号状态/档案管理、平台角色管理、组织自定义角色 CRUD、部门树/部门成员关联、真实用户会话管理与权限诊断产品接口。
- Keylo 已有基础模型：`migrations/20260809090000_add_saas_organization_domain.sql` 的 organization_memberships、organization_role_bindings；`migrations/20260405120000_create_schema.sql` 的 users、roles、role_permissions 等；`migrations/20261223100000_add_departments.sql` 的 departments、父级同组织/租户外键、循环检查。既有 `src/routes/user.rs`、`rbac.rs`（旧 `/api/rbac/roles` 等）、`department.rs`、`principal.rs` 实现不同 IAM 接口。它们不是产品会话接口，先验证共享领域服务和表的归属，再独立构建产品 handler；不得把旧 Claims 或 admin scope 当产品权限。
- Console `apps/admin/src/keylo/console-routes.ts` 仅有组织成员/角色等当前产品导航，缺独立平台用户和部门管理。用户账号与组织成员关系必须分别显示；不能把组织成员停用误实现为全平台账号停用。

### 2.3 字典、参数、文件和异步任务

- Verluma：`dicts/router.ts` 的 CRUD、条目移动、删除；`params/router.ts` 的 create/update/remove、启动参数、游标分页；`resources/router.ts` 的上传签名、确认、下载签名、删除；`imports/router.ts` 的模板、预检、确认、问题、错误报告、取消；`exports/router.ts` 的列表、任务创建、用户导出、下载和取消。模型见 `libs/db/src/schema/dicts.ts`、`params.ts`、`resources.ts`（resources、storageDeleteQueue、storageMultipartUploads）、`imports.ts`、`exports.ts`（job、record、attempt）。
- Keylo 产品已实现平台/组织字典、公开字典读取、参数读取/替换、组织文件上传/列表/读取/下载、字典 CSV 预检/导入/导出/结果/排队取消。数据见 `migrations/20261227111000_add_console_dictionaries.sql`、`20261227120000_add_console_parameters.sql`、`20261227140000_add_console_files.sql`、`20261227150000_add_console_export_jobs.sql`、`20261227160000_add_console_dictionary_import.sql`。阶段 05D 已验收本范围；不能把该任务系统宣称为任意导入导出引擎。
- 缺失/差异：字典删除、参数定义/删除、文件删除/保留策略、平台资源模型、其他业务任务、错误报告及跨业务任务目录。现有事务与文件限制优先保留；S3、多分片签名流程和任意数据导出不作为默认首期功能。

### 2.4 通知、公告、个人消息

- Verluma：`notices/router.ts` 管理公告发布、撤回和删除；`notifications/router.ts` 提供 unreadSummary、list、markRead、markAllRead、listNotices、getNotice、markNoticeRead；`libs/db/src/schema/notifications.ts:userNotifications` 保存按用户阅读状态。
- Keylo 产品有独立平台/组织公告及已发布公告读取，没有消息中心、未读数或逐条已读产品 API。旧 `src/routes/notice.rs:notification_user_routes` 和 `src/db/notice.rs` 使用 `migrations/20261223141000_add_notices_and_user_notifications.sql` 的 notices 与 user_notifications，后者主键为 (notice_id,user_id)，已读归个人；旧 notices 与产品 console_platform_announcements / console_organization_announcements 尚不是同一数据源。
- 新设计必须明确当前产品公告为主数据。优先建立基于已提交产品公告、审批事件的收件人记录和去重键；复用可证明语义相同的旧领域查询或显式迁移，禁止双写形成两份公告和两套未读数。未授权消费者不读取另一组织消息。

### 2.5 审批与流程

- Verluma：`approvals/router.ts` 的定义、草稿、发布、版本、模拟、启动、投票、撤回、提醒、重试、通知、计数；模型 `libs/db/src/schema/approvals.ts` 包含 definitions、active definitions、versions、instances、nodes、assignments、votes、events；`approvals-notifications.ts` 包含通知和业务执行。
- Keylo 产品已真实实现 `announcement-publication` 单业务流程。`migrations/20261227170000_add_console_approvals.sql` 的 console_approval_workflows、console_approval_workflow_versions、console_approval_requests 与 `approval_store.rs`、`approval_execute.rs` 等负责申请、决议、执行和到期。已有职责分离、复验、ETag、回执和版本冲突测试。
- 缺失：流程目录、多种显式业务类型、版本历史与流转轨迹、待办计数、提醒重试和一般多节点流程。先扩展真实的公告流程可读性，再引入第二类明确业务，验证共用机制。不得直接开放任意工作流脚本、任意 HTTP 调用或未实现流程模拟。

### 2.6 审计、监控与 Webhook

- Verluma：`audit-logs/router.ts` 的 list、getById、listLoginLogs，模型 auditLogs、loginLogs；`ops/router.ts` 的 runtimeStatus、cacheOverview、listCacheKeys、invalidateAuthzCache、purgeCacheByPrefix、listWebhookEvents、getWebhookEventById、replayWebhookEvent、reconcileWebhooks、dashboardStats；`ops/repo.ts`、`ops/service.ts` 读取状态/执行重放/审计。Webhook 模型 `libs/db/src/schema/webhooks.ts` 的 webhookEvents 和 webhookEventDedups。
- Keylo 产品已有平台和组织审计列表、操作回执；`src/routes/monitoring.rs` 有旧监控 summary/audit-logs，`src/handlers/common.rs` 有 healthz/readyz，scheduler 有真实任务、领取、效果表；这些不能直接当作产品运维接口。此轮没有发现产品 Webhook 接收、记录、重放或 AI 运行持久化接口。
- 优先只读监控：实际 DB/任务/会话、失败分类、审计查询及授权过滤。Webhook 是后续明确的可选模块：先定义具体消费者、方向、签名与去重，再实现入站事件接收/出站交付，不为展示空壳列表伪造事件。Redis 任意键查看、清除整个缓存、原始回调凭据/敏感载荷不应照搬。

### 2.7 个人设置与 AI 助手

- Verluma：`auth/router.ts` 的 me、updateProfile、presignAvatarUpload、changePassword、listSessions、revokeSession、revokeOtherSessions、verifyStepUp；`ai/router.ts` 的 startRun/continueRun、models、conversations/messages、审计会话与工具执行；`libs/db/src/schema/ai.ts` 的 runs、conversations、messages、tool executions、audit；`features/proposals/service.ts` 的 propose/reviewProposal 等显示显式确认/独立审批机制。
- Keylo 产品当前会话只含主体、组织、操作权限和 CSRF，登录主要为密码和 TOTP；个人账户页面不是完整的档案编辑、密码修改、会话列表和自行撤销接口。旧 `src/routes/user.rs` 含 profile/change-password，principal 管理含 refresh-session 记录；新浏览器会话表 `console_browser_sessions` 与旧 refresh_sessions 等不能混为一谈。
- AI 助手目前没有 Keylo 产品 API 或真实执行证据。可参考 Verluma 的提议、确认、审计与服务范围控制，但不把其 AI SDK 或模型代理接入作为默认依赖。AI 模块可禁用；先验证只读工具和实际运行记录，再讨论写入提议。禁止未授权的文件访问、任意 Shell 执行、凭据访问或绕过人工授权。

### 2.8 Keylo 特有信任能力

- 实际旧身份源见 `src/routes/identity.rs`、`src/handlers/identity.rs:list_identity_sources`；作用域查询并脱敏。私有 CA `src/routes/private_ca.rs`、`private_acme_admin.rs`，证书库存 `src/handlers/private_ca_certificate_inventory.rs:list_certificates`（公开元数据、成对游标、1–100 limit），启动路由的 human platform admin 中间件，及 `src/mode_manifest.rs` 的 standalone-pki 模式。已有签发、生命周期、mTLS 和机器身份的独立计划与代码。
- 产品 OpenAPI 目前没有身份源/证书/ACME 管理入口。其生命周期和签名私钥边界属于 Keylo 专业能力，不是 Verluma 管理台缺失的通用模块。待常用管理流程稳定后，从只读信任清单开始。不能沿用要求 resources 与 organization-management 同时启用的 Console 普通资源检查，因为 standalone-pki 禁用两者。

### 2.9 明确不复制

仅参考演示的导航与可用交互。不照搬 `apps/admin/src/routes/_authenticated/example.tsx`、`approval-flow_.example.tsx`、`features/_example`、`libs/db/src/seed-demo.ts` 等示例页、演示账号、固定数字、模板示例流程及假任务。无实际后端能力时关闭入口或明确“尚未实现”；不假造图表、用户、缓存命中、Webhook 或 AI 结果。打印、外部字典/公告、通用对象存储等非核心功能按真实产品需求独立评估，不因上游存在而机械复制。

## 3. 阶段 06 实施顺序

下列接口名、权限和模型字段为待评审的设计，不是已发布接口。未写完整前缀的路径均相对于 `/api/v1`。每个增量先更新 API 规格并固定可执行正反例，再实现 Rust，最后提供 Console 接入与真实配对证据。保持现有路径与字段兼容，禁止隐藏写入、副作用和回退路由。

### 06A：用户、角色、部门及个人账户

- 06A.1 账号与组织成员。先新增 `GET /api/v1/platform/users`、`GET /api/v1/platform/users/{user_id}`、组织成员详情；分别定义 `platform.users.read`、`organization.members.read`。查询仅返回允许的公开档案、账号状态与组织成员状态。用户、principal、membership 分表复用已有标识；不能通过成员页获得全平台用户列表。列表/总数必须共用相同作用域，分页稳定；测试跨组织、仅组织权限访问平台、未知/注销账号、不暴露邮箱或安全因子等敏感字段。
- 06A.2 用户状态与角色。独立设计 `PUT /platform/users/{user_id}/status`、组织成员状态修改、组织角色定义的受限创建/替换/停用、角色权限目录只读。拟用 `platform.users.manage`、`organization.members.manage`、`organization.roles.manage` 等细分权限；复用 users、principals、roles、role_permissions、organization_role_bindings，不复制身份记录。授权写入须强 ETag、当前权限复验、操作 ID/回执及事务审计。测试最后管理员保护、自我提权、系统角色删除、越权授予、并发撤权、重放、旧 ETag、跨租户与失败后无副作用。平台用户预配 `POST /platform/users`、账号重置密码及批量操作各列独立增量；优先复用现有邀请或受审管理员预配语义。验证邮箱归属、一次性凭据、重复账号、错误投递和回执，禁止默认密码、跳过身份验证或批量硬删除。
- 06A.3 部门树。新增组织下 departments 列表/详情/创建/替换/停用及成员部门归属；拟 `organization.departments.read/write`。复用已存在的 departments 及同租户外键。若成员部门关联缺失，明确单/多部门业务语义后才新增表，唯一键至少包含 organization_id、member_id、department_id，禁止跨组织关联。部门可见范围基于每项操作的实际策略，而不是组织权限自动继承或父部门名称。测试循环、跨租户父节点、并发移动、停用含有效成员、原/目标部门双重授权、空范围与列表/总数一致。
- 06A.4 个人账户。新增 `GET/PUT /api/v1/account/profile`、`POST /account/password-change`、`GET /account/sessions`、`DELETE /account/sessions/{session_id}`，自服务以当前主体为范围。档案字段白名单、密码复验与会话撤销的生效语义明确区分浏览器和服务/OIDC 会话；密码修改后按设计撤销其他会话，禁止暴露会话 token、哈希或 MFA 种子。测试伪造用户 ID、越权撤销、旧密码、CSRF、并发退出和真实重登。头像上传待既有资源策略明确后实施。

本阶段只在实际接口可用且真实数据库验收通过后开放新页面。退出条件：平台管理员、组织管理员、普通成员和多组织账号完整验证；后台不存在第二套账号数据；旧 API 仍按现有契约运行。

### 06B：消息与实际工作台

- 06B.1 个人通知：拟 `GET /account/notifications`、`GET /account/notifications/unread`、`POST /account/notifications/{notification_id}/read`；批量标记已读随后独立。收件人记录包含主体、来源类型/ID、可选组织、创建时间、已读时间、唯一去重标识；对公告和审批来源建立显式事务内事件/事务后投递，重复处理不产生重复记录。读取只能在当前会话所属主体及当前可见组织范围；撤销成员关系后不再返回受限正文。测试标记幂等、重放、跨人和跨组织访问、发布失败不产生消息以及未读数分母一致。
- 06B.2 概览指标：扩展当前 workbench 或引入明确的 `/platform/dashboard/metrics`、组织对应 metrics。先定义时间窗、时区、去重、统计来源与延迟。只允许引用真实审计/会话/任务数据；分别授权总体统计，不以高权限全局数替代组织视图。登录成功率需要有实际成功和失败事件才提供；分母为零返回不可计算；任务指标只计入已明确终态。测试合成已知窗口、零数据、缺失来源、权限撤销、不跨组织聚合、SQL 查询预算。
- 06B.3 工作台偏好：只有用户明确需要持久化、多设备同步时增加自服务布局配置。采用版本化 JSON 与 ETag，固定可用组件 ID，拒绝未知/禁用组件。前端建议布局不是后端权限定义。

### 06C：成熟管理业务补齐

- 06C.1 字典、参数、资源生命周期：保持现有审批、导出和 public dictionary 语义。先补受限停用/删除、引用约束和文件保留/清理，新增权限按操作区分，如 `organization.files.delete`、`organization.dictionaries.manage`；禁止直接删除被在途任务或已审批事实引用的对象。参数定义/值分离，禁止暴露密钥值；新平台资源范围独立设计，不能把组织文件全局化。测试幂等删除、非属主、下载与删除竞争、引用、过期清理、文件大小/类型、恶意 CSV、任务回执与恢复。
- 06C.2 任务中心：现有字典 job 数据模型、领取和恢复规则保持；新增任务目录和真实统计，任务类型通过固定注册表，按类型实现输入/输出、申请人范围、状态转移、失败分类和结果保留。优先用户导出（规划，非已实现），再评估其他导入类型。进度二次查询不得用假百分比；无进度数据则返回不确定状态。测试重复提交、领取取消竞争、断电/进程退出、权限撤销、结果文件隔离、失败报告和有界重试；真实 SQLx 与 Worker 执行。
- 06C.3 审批流程：先提供真实公告流程的版本历史、待办计数、处理轨迹和通知，后续选择第二个实际受监管操作作为业务适配器。版本不可变，申请绑定工作流版本及对象 ETag；审批人和申请人职责分离；批准不等于执行成功。若需要多节点，先定义有限状态机、分派、投票、终止和幂等业务执行再编码。测试旧版本在途、取消/撤回、并发批准、过期、权限变化、执行失败重试及原对象冲突。未支持节点类型拒绝，而非静默跳过。

### 06D：审计、监控以及可选 Webhook

- 06D.1 审计完善：扩展产品审计明细与固定过滤字段、登录事件可读接口；操作回执与审计 ID 关联，禁止跨域数据输出和密钥/密码/完整消息载荷。审计是执行证据，不提供任意编辑或删除。登录/管理操作必须分事件类型；统计来源与 06B 一致。验证同一操作的成功/拒绝/冲突记录、回执、事务一致性、时间窗口、分页、隐私脱敏及保留规则。
- 06D.2 运维监控：拟 `GET /platform/operations/health`、`GET /platform/operations/jobs`，独立 `platform.operations.read` 权限。复用实际 health/ready 诊断以及任务计数，限制系统信息和错误细节。监控不可用与无故障不相等。先只读；恢复操作按各服务现有授权和失败语义分别设计，不提供任意 SQL 或缓存清空。测试权限隔离、真实依赖故障、指标缺失、超时、过期观测和读取不会改变服务状态。
- 06D.3 Webhook（按明确消费者启用）：新建可选模块，先固定接收方/发送方与真实业务事件；模型包含作用域、事件 ID、事件版本、签名验证结果、去重、交付尝试和终态。读列表仅安全元数据，重放需专门权限、复验、幂等接收、目标允许名单及审计。先设计真实接收/交付协议，再开放产品列表；禁止向任意 URL 发起请求或将未验签事件标为成功。测试伪造签名、重复、过期、SSRF、重试、故障恢复、交付失败以及禁止跨租户。没有实际消费者则保持禁用，并非阻塞普通管理台。

### 06E：Keylo 专业信任能力（通用管理场景验收后）

- 06E.1 只读身份源/证书库存。拟 `GET /platform/trust/identity-sources` 与 `GET /platform/trust/certificates`，各自独立权限（如 `platform.identity-sources.read`、`platform.certificates.read`），以模式与依赖声明控制模块可用性；使用现有身份源与 PKI 领域数据，不直接返回旧 handler JSON。证书库存保留稳定游标及状态过滤，只返回公共元数据；身份源输出显式白名单。验证 standalone-pki/其他模式、禁用、DB 不可用、权限撤销、不泄露密钥/secret/签名内部信息、跨租户及分页边界。
- 06E.2 敏感管理写入只在 Keylo 现有 T/K 计划对应能力已验收、独立授权和风险边界明确后，逐项接入：身份源配置/启停，证书申请、吊销等。签名私钥不进入 Console，TLS/mTLS、ACME、CA 生命周期不由前端编排。旧 IAM/机器服务及独立部署能力继续保留；不把产品路由添加当成 T7/K11 或 CA 生产验收。

### 06F：AI 助手（可选，最后独立验收）

先设计实际模型/Harness 接口、权限范围、资源预算、会话及工具执行证据。拟 `/api/v1/ai/runs`、`/ai/conversations` 仅当真实 Harness 接通后启用；运行、消息、工具执行、取消状态和审计数据归 Keylo 明确的新领域，不能复制现有业务数据为 AI 专属数据库。第一增量只读、可禁用、默认无外部副作用。工具执行必须继承实际主体与当前组织权限；模型输入不成为授权。写入提议、人工确认、独立审批、复验和结果回执后续另设验收；禁止将提议当作成功执行。验证权限撤销、跨租户、提示注入、工具输入校验、输出过滤、超时/取消、重放，以及真实外部模型不可用。失败时维持全部普通管理功能，不增加伪造 AI 聊天或内置 demo 回复。

## 4. 双仓通用实现、验收与回退

1. 每个小阶段必须先确定可观察用户任务、排除范围、角色/模式、操作 ID、输入输出 Schema、错误码与实际数据来源。OpenAPI 和 `PRODUCT_ROUTES` 要求完整一致，不能提前添加空 handler。当前 bootstrap 的 `api_version: "1"` 只标主版本；新增模块需明确可用能力与客户端配对版本，未知能力不开放操作。
2. 保持产品浏览器会话、精确来源、CSRF、权限、组织/平台隔离、DB RLS、ETag、幂等操作 ID/回执、敏感复验和审计约定。新增权限先明确角色分配、既有 protected role 与默认拒绝，不默认给所有组织管理员开放。每项读写依实际主体和操作的范围求交集；管理员标签、菜单隐藏或 AI 不替代服务端授权。
3. 新表和字段先查已有数据归属、外键、状态约束、迁移版本与读写调用链；不改已共享迁移，不重复建立身份/租户/公告表。使用严格更高版本的前向迁移，验证新库、升级、失败恢复和旧消费者可读性。迁移角色与受限运行角色分离；默认真实 SQLx/TCP，使用专用测试数据库或独立 Docker 容器。
4. 每项 Rust 实现执行 `cargo fmt --all -- --check`、`cargo check --locked --workspace --all-targets`、`cargo clippy --locked --workspace --all-targets -- -D warnings`、相关真实测试与 `cargo test --locked --test keylo_console_api_spec`。固定正反例：匿名、错误 Origin/CSRF、缺权限、跨组织、模式禁用、撤权、重复操作、版本冲突、事务回滚和恢复。适用时执行实际 Worker/外部依赖测试；未执行不能标记通过。
5. Console 消费同一固定 OpenAPI，更新会话权限 Schema、按模块入口、错误/禁用/加载/空状态，不引入兼容旧接口映射或模拟成功。适用受影响领域的静态检查、合同/真实浏览器测试、真实有界面桌面和窄屏验收；固定两仓完整 SHA、工具链、API 摘要、迁移版本、真实测试结果。05D 旧浏览器结论不能替代新增功能验收。
6. 每小阶段独立 PR、准确提交、先验收后续阶段。禁止凭 demo、静态页面、编译或模拟结果提前进入下一阶段。失败时关闭新增能力，保留已提交数据、审计和操作回执，核对在途任务，必要时按已验收版本恢复。联合包、生产部署、性能及安全边界按阶段 07 和单独授权处理。

## 5. 当前可执行下一步

优先 06A.1 用户/成员只读清单。后端先提交总体规格和正反例，核对旧身份/成员模型可复用的查询职责和最小权限，确认账号全局字段与组织成员字段的不同归属；不先写新前端模拟数据。06A.1 实际源码和验收通过后，才继续 06A.2 写入及后续切片。普通管理台不等待可选 Webhook、AI 或 PKI 专业能力即可形成完整的常用流程；可选模块只在有实际需求与验收时开启。

### 06A.1 独立增量：组织成员详情（本机隔离后端验收通过，2026-12-26）

本次从 Keylo 主线 `ad43ddec9c27df65d88c73f388b80e48707322bf` 开发。新增 `GET /api/v1/organizations/{organization_id}/members/{member_id}`。使用既有 `organization.members.read`、当前选中组织、浏览器会话与来源验证、限流及租户事务。成员详情与原列表共用 SQL 过滤和四字段白名单（id、user_id、name、status），路径只接受 principal_id；不暴露角色绑定、凭据、密码哈希、邮箱或其他全局账号信息。不新增权限、迁移和写入接口。不接受查询参数；未知、移除及其他组织的成员返回 404，暂停成员保持可见且状态为 disabled。

OpenAPI 更新为 1.6.0，文件 SHA-256 为 `36b3dfe7bb4deb12aed6716556f29d3c122830cfc0bb1483aa2800c1bafaf5ff`，68 个操作、52 个路径、103 个数据结构。实际结构化比较全部已挂载路由与 OpenAPI 一致。原 67 个操作所在路径定义和全部旧 Components 完整保留，无破坏性协议变更。

最终代码使用 Rust 1.100.1 在专用 Linux ARM64 构建容器中验收；使用现行 Cargo.lock、release 无调试信息、独立临时依赖和构建目录。真实 PostgreSQL 17.12 仅在本次新建网络命名空间内监听回环地址，没有宿主端口映射。测试程序创建独立数据库和非属主、无超级用户及 BYPASSRLS 权限的运行角色，用实际 SQLx/TCP 和产品 HTTP 路由验证。实际命令：

```bash
cargo fmt --all -- --check
cargo check --release --locked --workspace --all-targets --jobs 4
cargo clippy --release --locked --workspace --all-targets --jobs 4 -- -D warnings
cargo test --release --locked --test keylo_console_api_spec --jobs 4
cargo test --release --locked --test keylo_console_organization --jobs 4 -- --ignored --test-threads=1
```

全部命令最终退出 0。规格测试 45 项通过；组织数据库及 HTTP 验收 1 项通过（1.13 秒），覆盖列表/详情完全一致、正常和暂停成员、错误用户标识、其他组织、不存在和移除成员、移除后分页总数一致、未知查询、浏览器来源、未登录及权限撤销。原受保护角色和权限检查回归仍在同一验收中运行。最初检查发现新增测试 helper 在其他共享夹具中未使用，已按职责移动至测试专用文件；最终重新独立检查和严格 Clippy 均通过，未降低 lint。数据库与运行角色残留 0|0，专用容器、网络清理。

该增量只完成组织成员详情的后端实现和本机隔离验收，平台用户列表/详情仍待实施；实际 Console 接入、准确远端 CI、联合浏览器验收、发布及生产环境尚未完成。06A.1 保持进行中，不提前进入 06A.2。

### D1 独立增量：平台审计指标后端

基于 Keylo `925b348d21fc59388a7842471ca14cb9eb860c72` 增加 `GET /api/v1/platform/dashboard/metrics`。操作 ID 为 `getPlatformDashboardMetrics`，使用现有 `platform.audit.read` 和平台会话授权。事务以全局 RLS 读取 `console_platform_audit_events`。接口只返回汇总，`scope=platform`，响应不含 `organization_id`、操作者或目标详情。周期、UTC 半开时间窗和本期/上期分桶与组织接口一致。平台审计当前仅记录成功和失败，`denied` 和 `system` 为零，无法据此推断授权拒绝次数。历史覆盖范围为 `unknown`。

OpenAPI 更新为 `1.8.0`，SHA-256 为 `73239a38ec96c57b5c8a727fe3a221e2194e8a83f182234f331f20075b4cd6ec`。未增加迁移或权限。逐项比较旧版路径和所有已有 Components，结构均保持原样。

本机使用 macOS ARM64、Rust 1.100.1 和 Docker PostgreSQL 17.12。测试通过独立数据库和非属主、无超级用户及 BYPASSRLS 权限的运行角色连接实际 SQLx/TCP 与产品 HTTP 路由。执行以下命令，规格检查 47/47 通过，数据库测试 3/3 通过。

```bash
cargo fmt --all -- --check
cargo check --offline --locked --workspace --all-targets
cargo clippy --offline --locked --workspace --all-targets -- -D warnings
cargo build --offline --locked --bin keylo
cargo test --offline --locked --test keylo_console_api_spec
cargo test --offline --locked --test keylo_console_dictionaries \
  --test keylo_console_organization -- --ignored --test-threads=1
```

平台测试通过真实平台和组织字典写入生成审计，核对空记录、三个周期、本期/上期、未来与过期事件、平台和组织数据隔离、未登录、来源错误、无平台权限及权限撤销。测试结束后隔离数据库和角色数量恢复原值。CI 已配置精确运行平台专项并检查通过数量，远端 CI 结果尚待核验。

回退前停止调用新增指标接口，保持数据库、审计和现有接口不变。平台 Console 接入、配对浏览器及生产验收尚未完成。D1 保持进行中。
