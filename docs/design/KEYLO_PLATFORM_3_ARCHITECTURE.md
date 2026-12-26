# Keylo Platform 3.0 总体架构设计规范

状态：维护者已确认总体方向；本文为规范基线，PR #91 已合并。日期：2026-12-14；修订：2026-12-21。
范围：目标架构，不代表已发布功能；不授权创建版本 Tag。当前稳定版仍以 Release 为准。

## 1. 产品与约束

Keylo Console 管理台通过 `/api/v1` 产品 API 操作业务数据。接口设计覆盖初始化、会话、组织成员角色和审计。目标接口尚未挂载。接口约定见[管理 API 设计](01-keylo-console-api.md)与 [OpenAPI](keylo.openapi.json)，分阶段验收见[统一开发计划](../plans/08-keylo-console-integration.md)。

Keylo 是唯一长期产品研发主线：Unified Identity, Access and Trust Platform（统一身份、访问与信任平台）。以全新产品设计为基线，吸收有价值的企业管理能力，不兼容 Keystone 历史接口或界面。标准 IAM 协议独立演进；新增 TLS/mTLS、工作负载身份和私有 PKI 作为原生能力，允许独立启用或使用外部 CA。单应用、单镜像、模块化单体；Rust/Axum/Tokio/Tower/SQLx、PostgreSQL、React/TypeScript/Vite、Governor、Moka、Tracing/Prometheus。默认 `backend` 单镜像只含后端，可选 `bundled` 单镜像包含前端静态资源，生产运行时不依赖 Node.js 或独立前端服务。详细部署方式见[部署手册](../operations/DEPLOYMENT.md)。PostgreSQL 是唯一强制外部应用依赖；不使用 Redis，迁移期间旧版仍按既有部署规范运行。默认单实例，支持同一镜像多实例；不要求会话黏性。部署复杂度、可靠性和可维护性优先于未经验证的吞吐量目标。

### 1.1 功能模式与部署拓扑

- Standalone Admin：内置 IAM、完整管理后台，默认租户，可隐藏切换界面。
- Standalone IAM：协议端点、IAM 管理与账户中心、第三方授权服务；禁用非必要通用后台模块。
- SaaS Platform：租户、应用、授权、权益和配额；支持租户自助及平台治理。
- Standalone PKI（目标）：独立证书及信任管理；启用管理身份、授权、审计和证书生命周期，不要求终端用户 OIDC 服务或 SaaS 业务模块。现有三种模式可选启用 Trust/PKI，外部 CA mTLS 不依赖本地签发器。
- 模式是功能配置，不是独立发行版；单实例、多实例、数据库高可用是正交的部署选项。禁用模块的路由和后台作业不得运行；启动校验模块依赖。不得禁用安全基础能力。所有模式保持统一迁移账本和核心数据模型。
- 生产 TLS、统一公开 issuer、可信代理、密钥保管、备份和恢复为必需运行条件；SMTP、对象存储、KMS、负载均衡器按实际功能或拓扑配置，不作为默认单节点的强制服务。原生 TLS、严格机器 mTLS、代理后端身份与证书校验按照[身份与信任架构规范](KEYLO_IDENTITY_TRUST_ARCHITECTURE.md)逐阶段实现；不代表当前版本已有此能力。启用自管 CA 时隔离在线 signer 角色，不将根 CA 私钥置于线上。

## 2. 领域与依赖

Identity（主体与身份源）；Authentication（密码、MFA、Passkey、OIDC/OAuth、会话、密钥）；Tenancy（租户及成员）；Organization（组织、部门、岗位）；Applications（应用、客户端、API 目录）；Authorization（RBAC、ABAC、PDP/PEP、范围和字段约束）；Administration（菜单、字典、配置、公告、文件、导入导出、监控）；Audit（安全与业务审计）；Scheduler（持久任务）；Entitlements（权益及配额）；Transport Security（TLS/PeerContext）；Workload Identity（机器主体注册、证明与映射）；Trust & PKI（信任域、证书策略与生命周期）；Signing Boundary（隔离签发器、外部 CA/KMS/HSM）。
采用垂直领域模块与明确公开接口，禁止跨领域任意写表；跨域应用服务负责事务编排。先建立模块边界，再按需要引入 Cargo workspace，不做无收益的大规模目录搬迁。HTTP、内部任务和管理命令共享领域授权规则；UI 隐藏不是权限控制。内部使用同一 PDP，不通过 HTTP 自调用。

## 3. PostgreSQL-only 安全运行时

Governor 承担实例级普通限流、预限流；Tokio Semaphore 控制 bcrypt/上传/导出/后台任务并发，密码哈希使用有界阻塞执行。限制键数量、清理过期状态、控制请求体和连接池；拒绝不可信代理头。Moka 只缓存可重建数据，按容量/权重、TTL、合并加载和指标治理；缓存键包含租户、应用和必要版本。禁止用缓存淘汰或进程重启重置唯一可信安全额度。
PostgreSQL 承担认证全局限流、登录失败及锁定、MFA/恢复操作额度、OAuth 一次性事务、会话、撤销、授权码及安全版本。迁移必须覆盖现有所有 Redis 调用、配置、就绪、setup 和测试；不得以开发模式内存实现替代生产。额度耗尽 429，安全存储故障 503，均不签发凭据。采用短事务、原子计数、明确窗口算法和数据库时间；登录成功前事务复核锁定、主体状态和凭据版本，不在密码哈希期间持有行锁。OAuth 事务原子消费并保留用途、provider、浏览器证明、过期等现有校验，错误不可重放；敏感载荷最小化并加密。清理按索引有界批量执行；持久安全状态使用有 WAL 的表。初期禁止不经评估的限流语义变化。
普通缓存提交后失效，处理迟到填充和并发写入；多节点 LISTEN/NOTIFY 只用于加速，断线重连清空/重新同步，TTL 和版本校验兜底。强安全决策读取可信版本，不靠通知或 TTL 保障撤销。所有实例共享安全策略及数据库；严格全局额度不按实例数倍增。

## 4. IAM 与集群

保留现有 Keylo Principal（user/service/device/client）、OIDC Discovery、Authorization Code + PKCE、state/nonce、JWKS、UserInfo、consent、public/confidential client、Token 内省、上游身份代理、账户恢复、TOTP、机器凭据和密钥轮换能力；未实现的协议不宣称支持。新增 WebAuthn/Passkey，绑定 RP ID/origin，挑战一次性消费；现有 TOTP step-up 语义不得隐式弱化。凭据种类、audience、issuer、client、租户及认证强度必须独立验证。禁止把 ID Token 当业务 access token。服务间默认 mTLS 认证，PDP/PEP 独立授权；按需使用 RFC 8705 证书绑定 access token。机器与人类管理员分离，敏感 CA 操作要求具名操作者、MFA/近期认证及职责分离；标准协议与签名密钥用途不混同。
所有实例共享同一 issuer、cookie 策略、稳定 MFA/加密密钥及唯一可信签名密钥集。目标采用数据库事务协调 active/passive keyset、版本及 overlap；私钥加密保存，根密钥独立注入，不与密文同存；可选 KMS。签发前确认 active 版本，缓存密钥不得绕过撤销；密钥轮换、回滚、恢复和重启需跨节点测试。旧文件密钥迁移需要备份及验证，不在启动时随意重生成。短期 JWT 离线验签无法承诺实时撤销；严格场景必须在线内省/授权或可信版本检查，并约定在途事务边界。
滚动升级使用兼容 schema 的 expand/contract；迁移任务独立协调，禁止混合不兼容版本写入。多应用实例不代表数据库高可用；数据库故障转移须验证 RPO/RTO、已提交撤销状态、写入隔离和恢复。连接池按总实例数规划。文件单节点使用持久卷，多节点必须共享存储或禁用相关模块；不可依赖节点本地文件访问。

## 5. SaaS 租户数据模型

Platform 是全局管理面；Tenant 是安全隔离边界；Organization、Department、Post 是租户内部结构；Principal 为全局稳定主体；Membership 绑定租户及组织；Application 与 Client 表示业务应用与协议客户端；Resource 表示授权对象。现有 Organization 具备租户式语义，必须通过映射迁移，不能直接改名并假设语义等价。默认租户也使用同一模型。跨租户角色不继承；切换租户重新验证成员关系并签发对应上下文；平台权限与租户权限隔离，跨租户平台操作显式授权和审计。
共享 PostgreSQL/schema：租户所有表携带 tenant_id，复合唯一约束和外键防止跨租户关联；查询、分页、统计、搜索、导出先应用范围约束。应用数据库角色非 owner、非 superuser、无 BYPASSRLS，必要表启用并 FORCE RLS；迁移角色独立。SQLx 在事务内设置可信租户上下文（SET LOCAL 或等价），缺少上下文拒绝；连接归还不得泄露上下文。全局表和平台运维路径单独设计。RLS 是纵深防御而非授权引擎替代物；验证连接复用、批量操作、外键和后台任务隔离。

## 6. 统一授权规范

授权链：验证凭据/会话/主体 → 租户和成员 → 应用及客户端范围 → API 操作权限 → RBAC → ABAC 与资源范围 → 认证强度 → 领域事务复核 → 字段读写约束 → 审计。缺省拒绝；显式拒绝优先；不可用不等同普通拒绝，均不得执行受保护操作。最终结果 Allow / Deny / Unavailable，并携带内部原因、策略版本和适用 obligations。向外暴露稳定、最小化错误，不泄露资源存在性。
RBAC：平台/租户/应用作用域、自定义角色、多角色、继承和组合（循环检查）、委派（不得越出可委派范围）、临时授权、有效期、职责分离、最后管理员保护及撤销事务。RBAC 授予基础操作，ABAC 只能约束该授权；任何允许不得突破租户硬边界或平台强制策略。多条允许策略的组合规则及适用范围必须有固定测试向量；缺属性或类型错误不得产生 allow。
ABAC：主体、资源、操作、环境四类可信属性；声明式强类型 AST，有限运算符 eq/ne/gt/gte/lt/lte/in/not_in/contains/exists/all/any/not；禁止任意脚本、SQL 或网络调用；限制深度、节点数、集合大小和求值预算。策略校验、版本发布、模拟、解释、回滚及审计。资源属性由可信服务读取，客户端提交属性仅为待校验输入。数据范围 ALL（当前授权边界）、TENANT、DEPARTMENT、DEPARTMENT_TREE、SELF、OWNER、MEMBER、CUSTOM 作为 ABAC 模板；未登记组合默认拒绝。创建检查新状态；修改检查旧状态与拟写新状态，防止资源转移越权。敏感写操作按锁序在事务内复核授权及资源版本。
字段授权区分读取、写入、脱敏、导出；搜索/排序/聚合也不能泄露隐藏字段。列表授权返回有界、类型化过滤 AST，不返回任意 SQL；第三方 PEP 必须能够完整执行约束，否则拒绝。统一 PDP、PEP、PAP、PIP、PRP 职责。策略/角色/成员/主体/租户/密钥等版本与变更事务同步递增；权限撤销在线检查，不依赖 JWT 中历史角色。

## 7. 每个 API 的访问策略（强制）

每个实际注册的路由都有唯一稳定 operation_id 和明确访问类型。目录以 application、HTTP method、规范路由模板、版本、权限标识、资源类型、租户要求、凭据类型、认证强度、审计规则为基础；权限与 URL 解耦，允许不同操作共享经明确确认的权限，不隐式继承。公共、协议、探针、静态资源、CORS/OPTIONS、HEAD 等显式分类；协议接口使用自身安全规则而非无条件公开。未知路由返回 404，已注册但缺策略的路由禁止启动/发布并默认拒绝；方法不匹配遵循 405，不产生绕行。规范化路径和框架真实匹配结果必须一致，测试编码、尾斜杠、嵌套路由等边界。
Keylo 自身采用统一受保护路由构建器（可选宏），从实际路由和声明生成目录/OpenAPI，CI 比较并要求 100% 分类覆盖率；新增 API 缺声明即失败。外部 API 可经 OpenAPI 导入或管理端注册，先生成待审目录，再发布；注册不会自动保护外部接口，必须由第三方 SDK/网关/PEP 执行。客户端无法自行指定可信权限标识或伪造资源属性；应用服务身份绑定可检查的资源与操作范围。现有 Keylo /v1/authorize/check 和 /v1/authorize/batch-check 按版本约定治理（不承诺兼容 Keystone 历史 API），新增受控 filter/explain/policy validate/simulate 等能力需独立版本评审；不强制所有业务流量经 Keylo。
验收包括匿名访问、错误凭据、方法越权、路径变体、BOLA/BFLA、租户及应用越权、字段读写、批量/导出、权限撤销、存储故障、并发 TOCTOU、多实例一致性。公开接口也须有负例和限流策略。

## 8. 企业管理、权益及任务

按 Keylo 自身模型建设部门、岗位、菜单、配置、字典、公告/通知、文件、Excel 导入导出、个人资料、审计、监控、任务。菜单仅导航；内置管理 API 同样受统一授权。产品权益与 RBAC 分离：Entitlement 决定可用产品能力，Quota 决定用量，租户隔离和操作授权仍独立成立。ForgeLab 定位为独立 SaaS 应用与后期参考集成对象，保持本地实验边界；未来接入 Keylo 3.0 的 OIDC、租户上下文、API 授权和产品权益，权益由服务端计算。ForgeLab 不作为核心架构阶段或首次 3.0 发行的强制退出条件；现有 Keystone Phoenix 接入在迁移前保持运行，不提前切换。不得将 ForgeLab 当前实现描述为已具备完整多租户能力；不引入未经批准的计费系统。
任务使用 PostgreSQL 持久队列、唯一执行标识、事务认领（FOR UPDATE SKIP LOCKED）、租约/续约、fencing token、受控任务目录、重试、取消与幂等。至少一次执行，不承诺任意外部副作用恰好一次。Tokio 任务监督、异常恢复、优雅关闭需显式设计。
安全审计记录主体、租户、应用、动作、资源、结果、策略版本、关联 ID，业务审计记录操作及必要变化；敏感值脱敏，严格访问与保留策略，重要事务审计一致性；指标避免高基数标签和个人信息。

## 9. 身份与信任安全不变量

TLS 保护每个网络 hop；严格 mTLS 验证客户端持钥身份及服务端身份。证书不直接授予业务权限。每个工作负载身份与 trust domain、tenant、Principal 显式关联；信任锚、CSR 和访问权限不能由调用者自行扩大。Keylo 私有 PKI 采用离线根 CA/外部上级 CA、独立在线中间 CA signer、受限签发、短期证书、自动续期、撤销及版本化信任分发。通过外部 CA 取得的公网 HTTPS 证书不等同 Keylo 私有 CA 可公开签发。任何未验收能力不写入当前产品声明。完整安全模型与实现边界见[身份与信任架构规范](KEYLO_IDENTITY_TRUST_ARCHITECTURE.md)。

## 10. 验收与版本治理

单实例无 Redis 真实生产 Compose；双实例跨节点登录/刷新/注销、OAuth 竞争、MFA 限流、撤销、密钥轮换、通知丢失和崩溃恢复；多租户/RLS 对抗；真实 OIDC 浏览器与 SDK；角色/ABAC 固定向量；API 目录全覆盖；任务故障；备份还原、升级/回滚。性能使用相同资源、数据和负载对照现有基线，报告 p50/p95/p99、吞吐、连接池等待、数据库锁/写入、CPU/内存、故障拒绝率；阈值在实现前冻结，不将设计目标当测试结果。
遵循现行 Release 门禁，准备提交通过 CI 后才创建 Tag；核验镜像 digest、烟测、签名、SBOM、provenance 与 GitHub Release。历史候选 3.0.0-rc.1 不构成发布授权。规范优先于旧路线的新增功能安排，现有安全承诺和已发行运维文档继续有效直至替代验收。
2026-12-21：K10 的 rc.2 发布验收作为历史基线。身份与信任研发按[身份与信任开发计划](../plans/KEYLO_IDENTITY_TRUST_DEVELOPMENT_PLAN.md) T0–T7 推进，当前状态见[线性阶段验收状态](../plans/KEYLO_LINEAR_STAGE_GATE_STATUS.md)。K11 真实消费者迁移保持未启动及独立授权，ForgeLab defer。Keylo Console 接入使用独立的[七阶段计划](../plans/08-keylo-console-integration.md)，不改变 T7 或 K11 的验收与授权要求。

关联：[合并迁移开发计划](../plans/KEYLO_KEYSTONE_MIGRATION_PLAN.md)、[既有能力边界](KEYLO_DEVELOPMENT_BLUEPRINT.md)、[现行 API](../reference/API_REFERENCE.md)、[Release 规范](../operations/RELEASE_POLICY.md)。
