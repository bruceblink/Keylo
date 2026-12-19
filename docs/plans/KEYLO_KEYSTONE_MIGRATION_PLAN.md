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
交付：总体规范、迁移计划、文档索引、旧路线优先级、冻结声明；基线 SHA、功能/契约/数据库清单、现有安全未决项和依赖图。记录权限及生产数据盘点的授权边界。初始性能基线和测试阈值须在优化前登记。
当前新增 Rust schema 验收 `tests/k0_schema_baseline.rs`，在隔离 PostgreSQL 17 fixture 中核对当前 56 项 SQLx 迁移全部成功、迁移摘要一致、无失败记录，并核对 6 张核心表存在；该结果只覆盖源码与隔离测试库。生产 schema、实际部署角色、生产客户/外部消费者、HTTP 端到端时限、性能阈值和生产数据迁移仍未完成。
退出：架构 PR 验收合并，冻结规则可查；每个后续切片有明确范围、依赖、验收、失败行为和回滚。

### K1 — PostgreSQL-only Runtime
K1.1 清点 Redis 调用和固定安全语义（窗口、锁定、事务、超时、错误）；定义存储接口与跨后端固定向量。
当前候选：[K1.1 安全状态契约与 Redis 依赖审计](../design/KEYLO_K1_SECURITY_STATE_CONTRACT.md)。[K0 基线证据](../design/KEYLO_K0_BASELINE_EVIDENCE.md) 已补充源码扫描、隔离 PostgreSQL schema 与初始性能测量；已完成 60 个关键词匹配路径、27 个直接调用点、25 个固定向量的逐项证据分类（见 [Redis 依赖与固定向量证据清单](../design/KEYLO_K1_REDIS_EVIDENCE_MATRIX.md)）。新增 [动态依赖边界审计](../design/KEYLO_K1_DYNAMIC_DEPENDENCY_AUDIT.md) 固定 Redis 直接访问所有者、限流/锁定调用入口、候选适配器隔离和超时常量；本轮补充了 [部署角色边界](../design/KEYLO_K1_DEPLOYMENT_ROLE_BOUNDARY.md)、[机器可读消费者登记](../design/fixtures/KEYLO_EXTERNAL_CONSUMER_MANIFEST.json) 和 [超时预算复核](../design/KEYLO_K1_TIMEOUT_BUDGET.md)，并完成了仓库内消费者路径、外部仓库引用、未知生产消费者边界和 PostgreSQL 安全状态 1/1/3 秒预算的 Rust 验收。真实生产客户清单、HTTP 端到端时限、生产网络和剩余基线验收仍待责任方提供证据。2026-12-17 的独立 [main CI 50082195902](https://github.com/bruceblink/Keylo/actions/runs/50082195902) 又完成了 25 个旧 Redis 适配器向量的真实隔离执行；这不等同于 PostgreSQL 目标后端验收，不提前进入替代实现。
K1.2 PostgreSQL 原子限流、登录锁定及事务复核；清理和并发负例；Governor 本地预限流和有界密码哈希。已形成保持 Redis 运行路径不变的隔离 PostgreSQL 适配器，并完成本机 PostgreSQL 17 的 25 项候选验收、两个独立 probe 进程的共享桶竞争验收、合成非超级用户角色边界验收及隔离 Compose 的实际部署运行角色验证。当前安全状态 Rust 矩阵 29/29 通过。2026-12-18 又完成 Rust 固定向量全矩阵，RATE-01 至 RATE-09 和 LOCK-01 至 LOCK-08 共 17 个向量在真实 PostgreSQL 17.12 中通过，历史候选故障与并发测试 25/25 通过。K0 未闭合基线中的 PostgreSQL COMMIT 应答丢失与恢复专项也已由 Rust 集成测试补充；新增 `lock08_postgres_complete_success_lost_commit_ack_is_unavailable` 在真实 PostgreSQL 17 中通过 1/1，确认 LOCK-08 `complete_success` 提交应答丢失返回 `Unavailable`，失败状态和复核审计按 0 或 1 保留未知结果边界，并确认连接池恢复。独立 CI、真实生产客户清单、HTTP 端到端时限和生产切换仍未完成。实现边界见 [K1.2 PostgreSQL 安全状态实现契约](../design/KEYLO_K1_2_POSTGRES_SECURITY_STATE.md)，不得据此接入运行时或删除 Redis。
K1.3 OAuth 事务持久化与原子消费；保持用途、浏览器证明、过期及失败语义；MFA/服务认证等安全额度统一。当前已新增隔离 `PostgresOAuthTransactionStore`、OAuth transaction 表迁移以及 3 项 Rust PostgreSQL 验收，覆盖上下文完整性、重复键、过期清理和竞争消费；`AppState` 已按 `OAUTH_STATE_BACKEND` 显式选择 postgres，Redis/local 运行路径保持原状。真实 OAuth HTTP 回归 1/1 通过，确认授权开始写入 transaction、首次回调消费记录、重放返回 400。新增 `tests/k1_postgres_appstate_combined.rs`，在同一配置中同时显式启用 OAuth 和 security PostgreSQL backend；真实 PostgreSQL 17 HTTP 验收 1/1 通过，覆盖错误登录失败记录持久化、跨 Router OAuth transaction 消费和重放拒绝。该测试仍是隔离环境证据，不替代真实生产角色、客户清单或生产切换验收。
K1.4 OIDC metadata cache 已新增容量上限和可配置 TTL，写入按 source.updated_at 拒绝迟到旧版本，Rust 容量和版本测试已通过。并发 miss 已由 Rust TCP fixture 验证同一 source 只发一次 upstream 请求；PostgreSQL backend 的 setup 检查已跳过 Redis 必需项；生产镜像和多节点行为仍待验收。K1.5 双进程 OAuth transaction 竞争测试已在 PostgreSQL 17 中通过 1/1，仅一个进程消费成功；连接池关闭后的替代进程恢复和已消费 state 重启后保持 missing 也已通过 1/1。
K1.5 隔离双实例及重启、故障注入、安全等价、负载对照；通过后删除 Redis 依赖和配置，生产 Compose 不启动 Redis。禁止运行时隐式降级。当前本地 PostgreSQL-only Compose 已验证 postgres 与 runtime healthy、Redis 未启动、healthz/readyz 200、47 项迁移完成。新增显式 seed-admin 一次性命令后，迁移、seed-admin 和 runtime 三个服务的 healthz、readyz 和 admin login 均通过 200；seed-admin 要求显式 ADMIN_CLIENT_ID 与 ADMIN_CLIENT_SECRET。Compose HTTP 回归确认 OAuth start 303、callback 首次 400 upstream failure 且 state 行 1→0、重放 400 Invalid/expired；六次错误 token 请求返回 401×5 后 429。
K1.5 追加证据：只读 Redis inventory Rust 预演在 Redis 8 fixture 中通过 1/1，并确认 key/value 未修改。新增 legacy Redis key mapping preflight 后，Rust Redis 8 fixture 1/1 通过，报告按 family 统计 `mapping_ready`/`mapping_invalid`，只证明 key 结构可按 v1 编码，不能证明旧状态已写入 PostgreSQL。新增 Rust-only 纯函数迁移计划分类器，已覆盖 TTL、rate/fail/lock/OAuth 值校验和目标行状态标签；随后 Redis-only scanner 在隔离 Redis 8 中通过 1/1，确认扫描前后 key/value 未改变；带 PostgreSQL target metadata 只读核对的 scanner 在 Redis 8 + PostgreSQL 17 隔离环境通过 1/1，验证 Missing/Matching/Legacy/Mismatch 计数且 Redis key/value 和 PostgreSQL 行数不变。显式 OAuth apply 入口在同一 Redis 8 + PostgreSQL 17 环境通过 3 项 Rust 验收，覆盖 dry-run、预期计划一致性、typed metadata 写入、重复 apply 幂等和 legacy target conflict 拒绝；显式 rate apply 入口通过 4 项 Rust 验收，覆盖 server TIME+PTTL expires_at、typed metadata/count 写入、重复 apply 幂等和 legacy target conflict 拒绝；显式 fail/lock apply 入口通过 5 项 Rust 验收，覆盖同 digest 合并、Unix deadline、typed metadata、重复 apply 幂等和 legacy target conflict 拒绝；三个 apply 均不删除或修改 Redis key。显式 `SECURITY_STATE_BACKEND=postgres` 的 AppState rate 单桶/成对和 lock record/check/clear 已在 PostgreSQL 17 Rust 测试通过 1/1，metadata 持久化已核对；新增 `tests/k1_postgres_appstate_combined.rs` 在同一 HTTP Router 配置中同时启用 `OAUTH_STATE_BACKEND=postgres` 和 `SECURITY_STATE_BACKEND=postgres`，真实 PostgreSQL 17 组合验收通过 1/1，确认错误登录失败记录和 OAuth transaction 均写入 PostgreSQL，跨 Router 消费及重放拒绝保持不变。该结果仅覆盖隔离测试环境，不替代真实生产角色、客户清单、真实 IdP 或生产切换证据；旧 Redis dual-run、剩余 TTL 转换策略、回滚、批量窗口和生产 AppState 切换仍未完成。该预演不执行未授权迁移写入、失效处理、回滚或 AppState 切换；`mapping_missing` 仅保留未能安全编码的 family。新增 Rust `security_state_key` 编码器，按 [KEYLO_K1_STORAGE_BOUNDARY_CONTRACT](../design/KEYLO_K1_STORAGE_BOUNDARY_CONTRACT.md) 和 [K1_SECURITY_STATE_KEY_VECTORS.json](../design/fixtures/K1_SECURITY_STATE_KEY_VECTORS.json) 验证 rate、lock、oauth 固定向量，目标测试 3/3 通过。随后新增 `SecurityStateKey` typed 构造函数及 PostgreSQL 隔离适配器 typed preflight 包装，覆盖 rate、lock、oauth 的状态族检查。OAuth `state_digest` metadata additive migration、typed OAuth 写入/消费和旧 text-only 行拒绝 typed 消费已在隔离 PostgreSQL 17 通过 5 项 typed 测试，现有 OAuth 事务测试 6 项也通过。rate bucket metadata additive migration、typed 单桶/成对/顺序写入、旧 raw 桶拒绝及错误状态族拒绝已在全新 PostgreSQL 17 卷通过 7 项 typed 测试；lock/login state metadata additive migration、typed record/check/clear/recheck、错误状态族及 legacy raw 行保持不变已通过 9 项 typed 测试。现有 `k1_postgres_security_state` 29 项测试通过，`k1_postgres_fixed_vectors` 的 RATE-01..09 与 LOCK-01..08 聚合测试 2 项通过。旧 Redis key 到 PostgreSQL digest 的迁移、旧值回滚与 AppState 全量切换仍未完成，不能宣称已迁移。
新增 K1.5 切换前摘要检查的 Rust 测试在 Redis 8 + PostgreSQL 17 中通过 2/2；OAuth journal apply/rollback 通过 1/1。测试确认 Redis key/value 未改变，重复 apply 不删除预存 Matching 行，外部 PostgreSQL/Redis 状态变化均保守拒绝，并完成临时 fixture 清理。该 journal 目前只覆盖 OAuth；rate/lock journal、旧 Redis 全量切换、失效处理、AppState 全量切换和生产 rollback 仍未完成，不能宣称 K1.5 已迁移。
新增 rate journal apply/rollback Rust 测试在 Redis 8 + PostgreSQL 17 中通过 1/1。只有本批次新增且快照仍匹配的 rate 行可以回滚；重复 apply 不删除预存 Matching 行，外部 PostgreSQL/Redis 变化会拒绝，Redis key/value/TTL 不由入口修改。该切片不覆盖 lock journal、旧 Redis 全量切换、失效处理、AppState 全量切换或生产 rollback。
新增 lock journal apply/rollback Rust 测试在 Redis 8 + PostgreSQL 17 中通过 1/1，覆盖 `auth:fail` 与 `auth:lock` 合并为同一 PostgreSQL 行、重复回滚和外部 PostgreSQL 变化拒绝；Redis key/value/TTL 不由入口修改。OAuth/rate/lock journal 均为 bounded slice，旧 Redis 全量切换、失效处理、AppState 全量切换和生产 rollback 仍未完成。
新增 `tests/k1_redis_combined_migration_journal.rs` 在同一 Redis 8 + PostgreSQL 17 fixture 中按 OAuth、rate、lock 顺序执行显式 apply，并按反向顺序 rollback，验收 1/1 通过。测试覆盖四个 Redis key 的值和剩余 TTL 保持、三类目标全部 Matching 后 `ensure_cutover_ready` 通过、回滚后目标行清理和计划恢复为 Ready；该切片不接入 AppState、不删除 Redis，也不证明生产双运行、数据库高可用或生产回滚完成。

退出：真实 PostgreSQL-only 生产启动、重启、登录、OIDC、限流、故障、迁移测试全通过；安全行为不弱于基线。旧生产 Redis 状态迁移/失效处理单独演练，不能默认清空账号锁定或额度。

### K2 — Cluster-ready IAM

K2.1 JWT keyset 纯校验切片已补充固定时钟 helper：passive `expires_at > now` 才可验签，等于、早于当前时间、unknown/retired `kid` 均拒绝；active/passive `kid` 不重复，现有 rotation/rollback/reload 和 persistence failure 保持原文件语义。Rust 单测覆盖固定边界；双进程共享 keyset、HA 存储、生产密钥窗口和跨节点协调仍未完成。K2.2 新增两个独立 `Keys` 实例共享临时 key 目录的 Rust-only 验收，覆盖 rotation、reload、旧 passive overlap、rollback、retire 和持久化文件恢复；不连接数据库/Redis，不声称 HA 或生产多节点完成。新增 Rust PostgreSQL 17 双独立连接池刷新会话并发验收 1/1：同一 refresh token 只有一个实例完成旋转，另一实例观察 replay 并撤销会话；关闭第一连接池后第二实例仍能读取已提交撤销状态。新增 Rust PostgreSQL 17 双独立连接池 MFA 恢复码并发验收 1/1：同一恢复码只有一个实例消费成功，数据库只保留一条已消费记录和一条 token 绑定的近期验证；关闭第一连接池后第二实例仍能读取已提交状态。新增 Rust PostgreSQL 17 双独立连接池在线黑名单撤销验收 1/1：一个实例写入撤销状态，另一个实例读取已生效状态；过期记录由清理函数删除而有效记录保留，关闭第一连接池后第二实例仍能读取撤销状态。上述测试不等同真实多进程 HTTP、数据库高可用、JWT 在线撤销、真实生产撤销窗口、真实浏览器/设备 Passkey 或生产 IdP 验收。
新增 `tests/k2_refresh_session_http_dual.rs`，由两个独立 HTTP Router 在真实 PostgreSQL 17 中并发消费同一 refresh token，验收 1/1 通过：一个请求旋转成功，另一个请求返回 `401 invalid_token`，原会话记录 `refresh_token_replay`，只保留一个有效替代 token；关闭一个 Router 后独立连接仍可读取撤销状态。该测试仍是同一进程内的独立 Router 验收，不等同真实多进程 HTTP、数据库高可用、生产密钥窗口或生产撤销时限。
新增 `tests/k2_blacklist_http_dual.rs`，由 Router A 通过 `/v1/auth/logout` 写入 PostgreSQL 黑名单，关闭 Router A 后 Router B 对同一 access token 的 `/v1/auth/me` 返回 `401`；独立连接核对 token hash 和到期时间，真实 PostgreSQL 17 验收 1/1 通过。该测试仍是同一进程内的独立 Router 验收，不等同真实多进程、数据库高可用或生产撤销窗口。
统一签名 keyset、加密根密钥、跨节点签发/轮换/回滚/恢复；统一会话、撤销、MFA、issuer/cookie；无黏性双实例，通知丢失、滚动兼容、数据库故障场景；明确离线 JWT 与在线撤销语义。密钥迁移不重生成旧密钥。退出：实际两个进程共享数据库通过安全与并发矩阵；数据库高可用另行验收，不夸大保证。

### K3 — Multi-tenancy Foundation
建立 Tenant 与租户内 Organization/Department/Membership/Application；迁移原组织语义；默认租户同模型；复合约束、RLS 与事务租户上下文，平台角色隔离。当前 Rust PostgreSQL 17 约束验收已验证现有 Organization/Membership/organization role binding 的孤儿记录拒绝和跨组织 role binding 拒绝，Organization A 的有效 membership binding 通过；该证据不等同 Tenant 表、tenant_id 贯穿、RLS 或事务租户上下文完成。新增 [K3 Tenant 基础决策矩阵](../design/KEYLO_K3_TENANT_DECISION_MATRIX.md)，记录旧 Organization 到 Tenant 的映射、平台对象范围、NULL 兼容、JWT/session context、RLS 表清单、后台任务和 expand/contract 回滚要求。真实客户清单和生产对象归属尚未提供，因此当前不新增 Tenant migration、不启用 RLS，也不改变运行时授权。退出：数据映射无孤儿，连接池复用、跨租户、跨应用及后台操作负例全通过；默认单租户体验可用。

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

## 6. 工程交付与验收

每个可独立验收的功能必须完成实现及相应测试后单独 Commit 并立即 Push，禁止将多个功能积累到阶段末一次提交；每个切片独立 PR，先证据/测试再修复，验收并合并后再进入下一功能切片。前置门禁未通过时只提交该切片的修复或证据，不提前启动并行功能。CI 按相关路径触发，纯文档不触发昂贵构建但保留文档检查。Rebase 合并、合并后删除源分支；禁止绕过门禁。保留现有 Rust 锁定工具链与依赖审计，按需增量重构；不为迁移而无条件升级。
阶段报告包含 SHA、PR、CI、测试数、明确未验证项、基线对照、下一步与阻塞。性能指标在实现前冻结并实际测量；不以 Rust 语言替代性能证据。发布准备提交 CI 通过才创建正式 Tag；核验 digest、镜像烟测、签名、SBOM、provenance、GitHub Release；不得擅自发布。
下一项实际工作：继续完成 K1.3 生产角色验证和 AppState 切换后的完整回归，并取得责任方提供的真实生产客户清单和生产角色证据。当前隔离 PostgreSQL transaction store 使用 1 秒连接获取、3 秒 SQL、1 秒锁等待预算，所有写入、原子消费和清理均显式检测提交结果。Rust PostgreSQL 17 验收 6/6 通过，覆盖上下文完整性、重复拒绝、原子消费、并发消费、过期清理、关闭连接池、锁等待恢复和 `COMMIT` 应答丢失。未知提交只返回 `Unavailable`，测试允许记录状态为 0 或 1，不把结果解释为回滚或自动恢复；AppState 现在按 `OAUTH_STATE_BACKEND` 显式选择 local、redis 或 postgres，auto 保持现有默认行为，Redis/local 运行路径保持原状。新增 Rust 集成测试 `k1_postgres_appstate_oauth_backend`，在同一 PostgreSQL 17 中由两个独立 HTTP Router 完成 OAuth transaction 写入、跨实例消费、数据库删除和重放失败，并验证显式 postgres backend 缺少 pool 时启动失败且不回退本地 map；该测试不连接 Redis，不替代真实生产角色和生产客户证据。同一验收批次的 Rust `k1_postgres_role_boundary` 在真实 PostgreSQL 17 中 1 项通过，覆盖 OAuth transaction 表的 DML 及 TRUNCATE/DDL 拒绝；真实生产角色和客户清单仍未验收。OAuth 上游 token exchange 与 userinfo 已由默认客户端统一使用 5 秒总超时，并由 Rust stalled TCP fixture 并行验证，目标测试 1/1 通过；真实第三方网络、生产代理和完整 HTTP 端到端链路仍未验收。固定向量、双实例竞争、K0 COMMIT 应答丢失专项、活动锁复核应答丢失和当前本机故障测试已完成，独立 CI 与真实生产切换仍未完成。部署角色分离已在新数据卷隔离 Compose 中验收，但旧数据卷转换和真实生产角色仍需独立维护窗口证据。PostgreSQL backend 仅在显式配置时启用，完整生产切换仍需验收；未完成目标后端验收前，不删除 Redis 或修改生产切换边界。
