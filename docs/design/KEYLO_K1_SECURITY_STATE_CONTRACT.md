# K1.1 安全状态说明与 Redis 依赖审计（历史记录）

本文记录 K1 阶段的历史设计与验收范围。当前开发源码已使用 PostgreSQL 保存安全状态。现行部署和配置见 [部署手册](../operations/DEPLOYMENT.md)与[环境变量](../reference/ENVIRONMENT_VARIABLES.md)。

日期：2026-12-15。以下记录 K1.1 当时的设计候选和隔离测试。历史 Redis 测量仅适用于当时的基线。

当前架构见 [Keylo Platform 3.0 总体架构](KEYLO_PLATFORM_3_ARCHITECTURE.md)。

## 1. 证据与边界

- 2026-12-17 的 [main CI 50082195902](https://github.com/bruceblink/Keylo/actions/runs/50082195902) 实际执行 17 个限流/锁定 Redis 基线测试和 8 个 OAuth Redis 基线测试，共 25 个旧后端向量，全部通过；Run Tests 报告覆盖率 74.67%（27675/37065）。这只建立旧适配器的隔离证据，不改变 candidate_unexecuted 目标契约 fixture 状态，也不替代 PostgreSQL 目标实现验收。
- 精确审计基线：`55b7ea758d1892a84533fc4485d16e11a7ebec2f`。运行时代码基线 `125ce404a1a984f8c8404b3a957fc0eba813b35b` 的独立 [main CI 49194749492](https://github.com/bruceblink/Keylo/actions/runs/49194749492) 四项作业通过。两 SHA 比较仅有 README 与五份 docs 文件变更；不将历史 CI 当作本候选的验收。
- 原专用环境仍返回 Storage not ready（503），新建独立验收环境后已在精确基线完成 git grep（297 个跟踪文件，53 个匹配路径，src/state.rs 外 27 个直接调用点）、Rust 1.100.1 Release 构建与格式检查、真实 PostgreSQL 17.12/Redis 8.6.2 隔离运行测量。证据及未验证项见 [K0 基线证据](KEYLO_K0_BASELINE_EVIDENCE.md)。扩大关键词后命中 60 个路径，逐文件迁移责任与 25 个固定向量证据分类见 [Redis 依赖与固定向量证据清单](https://github.com/bruceblink/Keylo/blob/17b2c82a3b6d65f85374f020ed32e21a8c5bf6bd/docs/design/KEYLO_K1_REDIS_EVIDENCE_MATRIX.md)；不宣称无动态依赖。
- 当时已合并 K0 文档并取得初步数据库、消费者清单和性能基线。

## 2. 当时的依赖与迁移范围

### 2.1 安全状态

- 当时 AppState 通过 Redis 保存限流、登录锁定和 OAuth 状态。该记录只描述历史基线。
- [密码及管理认证](../../src/handlers/auth.rs)：当时用户密码登录与 OIDC 登录共享 IP 和 IP+principal 额度，顺序检查来源再检查主体；管理登录对同一命名空间执行成对额度；锁定 key 使用原 principal。
- [OIDC 密码登录](../../src/handlers/oidc.rs)：复用密码限制和失败记录；凭据成功后清除失败并拒绝已观察到的活动锁。
- [服务认证](../../src/handlers/service.rs)：独立的散列 IP、IP+service、service 失败 key；顺序额度检查，成功后清除失败。服务凭据错误和未授权行为不合并。
- [MFA](../../src/routes/mfa.rs)：稳定 user ID 与来源 IP 成对额度；登记确认和近期验证共用额度，不能通过新 token、TOTP/恢复码切换重置。
- [密码重置](../../src/handlers/password_reset.rs)：标识符散列+来源 IP 成对额度，确认单独来源额度；[邮件验证](../../src/handlers/email.rs)：用户+来源 IP 成对额度，确认单独来源额度。保留恢复申请的账户存在性保护。
- [API Key 授权入口](../../src/routes/authorization.rs)：所有机器 API Key 认证共享全局额度，先于 bcrypt；已识别凭据再检查 key ID 额度。此处是跨来源共享的真正全局桶，不等同密码入口所谓的 global（按 IP）。
- [用户内省](../../src/handlers/auth.rs)：`introspect:<ip>`，60 秒/60 次独立额度；不能统一为其他默认阈值。现行 `auth_introspect` 在超额或权威存储失败时返回 HTTP 200 和 inactive 响应（active=false）。存储层必须区分 Exhausted/Unavailable；HTTP 映射须独立兼容性评审，不直接套用普通认证接口的 429/503。
- [传统 OAuth](../../src/routes/oauth.rs) 与 [事务模型](../../src/models/oauth.rs)：版本 1，canonical UUID state，provider ID/updated_at、Login/Link 用途及账户上下文、独立浏览器证明 SHA-256 摘要、绝对过期时间。最大 TTL 600 秒，Link 另受当前 token 到期时间约束。结构非法回调在消费前拒绝；合法 state 先原子消费，再验证 proof/provider/purpose，失败不恢复事务。只持久化必要上下文，不存上游 token 或 secret。
- OIDC 授权码、refresh session、MFA 凭据和黑名单使用各自的数据库路径。

### 2.2 当前启动、配置与测试

当前 Compose 运行 PostgreSQL、迁移服务和 Keylo。安全状态使用数据库。所有共享状态实例应使用相同的 `SECURITY_STATE_NAMESPACE`，默认值为 `keylo`。改变命名空间会改变状态键。部署见[部署手册](../operations/DEPLOYMENT.md)，配置见[环境变量](../reference/ENVIRONMENT_VARIABLES.md)。

## 3. 现有行为与目标契约

### 3.1 权威额度

历史 Redis 基线使用 固定时间桶：bucket=floor(unix_seconds/window_seconds)，INCR 返回正整数，EXPIRE 确认成功，count <= limit 才通过；拒绝请求亦计数。TTL 刷新不改变桶归属。开发内存为滑动窗口且只记录获准额度，不是生产等价基线；生产故障不会降级。当时的 bool 无法区分不可用与正常超额；多数认证入口把两者映射为 429，用户内省则返回 HTTP 200/active=false。这是目标存储接口必须明确区分的差异，内省 HTTP 变更另行评审。

PostgreSQL 目标：一次操作由数据库时钟取样一个时间桶，不由各节点本地时间决定；时间桶归属按该操作取样点确定。保留每个调用的原阈值、作用域、顺序与成对语义，不按实例数倍增。采用短事务、有 WAL 的表、原子计数及检查；已确认的限额拒绝也提交计数。两额度成对操作正常情况下都记账，任何一项超限则拒绝；顺序调用第一项超限时仍跳过后项。成对 SQL 事务发生明确回滚时不留下半写；未确认提交不得放行或自动补偿，重新请求视为新请求。失败后保守拒绝；不得把不确定结果映射为可用额度。等于阈值获准，超过阈值拒绝；过期旧桶不得影响新桶，清理滞后不得改变决策。非法窗口/阈值、溢出、超时、连接池耗尽、SQL 错误或状态无法确认均为不可用。使用有限的 typed scope 与有界 key，保留语义上的原共享关系；任意输入不得拼接成 SQL。清理需要索引、批量上限和容量监控，不能在有效窗口内淘汰安全状态。

### 3.2 登录锁定

历史基线：未锁定失败计数使用每次失败刷新 TTL 的窗口；达到阈值的本次错误仍按原认证错误返回，后续锁定请求拒绝。锁定有效条件为 locked_until > now；确认活动锁时失败/成功路径不得延长或删除锁。当时 Redis有单进程分片串行和 NX 锁发布，但不是跨节点原子事务。部分失败留下的达到阈值计数不得被成功清除；陈旧 Redis marker 可能阻止写入直至物理过期或修复。

PostgreSQL 目标：每个权威锁定 key 的检查、失败记录及完成成功认证共用一致事务/锁序。使用数据库时间、可判定的失败计数过期与绝对锁定期限；阈值失败原子建立锁并清理失败计数；锁到期可重新开始，不能被清理延迟永久锁死。已存在锁保持原到期时间。成功前在事务内复核锁、主体有效性、凭据版本等必要状态；不得在 bcrypt 验证期间持有锁，不允许旧哈希通过后的迟到写入清除新锁或签发凭据。迁移出现阈值计数无锁等状态必须保守恢复或拒绝并报告，不能清零放行。原行为中的未知账号、错误密码、禁用账号等公开错误/重试页及服务错误区分保持原契约。最终签发事务边界、凭据版本来源及在途操作还需结合实际各入口设计与测试。

### 3.3 OAuth 一次性事务

保留状态格式、版本、provider ID/配置版本、用途、Link 上下文及浏览器证明校验。存储不得覆盖同一 state；只有已确认提交后才发出重定向/浏览器 cookie。基于数据库时间校验 expires_at > now；超过最大 TTL、错误版本/载荷或非 canonical state 拒绝。一次消费在单条原子删除返回或等价短事务完成，并确认提交后才向上层返回已消费记录。任一结构合法的 callback 只允许至多一方取得事务；即使后续 proof/provider/purpose 不匹配也不得恢复或允许重放。未知、过期、已消费、损坏且确认消费的记录按现行无效 state 语义处理；存储或解密权威不可用返回 503。受保护载荷的最小化、认证加密、密钥版本及错误分类在 K1.3 细化。禁止存储原始浏览器证明、上游 token、secret 或把 OAuth state 记入日志。

## 4. 存储接口候选（领域语义，非 Rust ABI）

- RateStore::consume(scope, window, limit) -> Allowed | Exhausted | Unavailable。
- RateStore::consume_pair(a, b, window) -> Allowed | Exhausted | Unavailable；正常成对事务均确认计数，重复 key 是非法输入，不在调用端悄悄合并。原顺序调用仍分别执行。
- RateStore::consume_sequential(a, b, window) -> Allowed | Exhausted(first, optional second) | Unavailable；首项超限时提交首项计数，后项不写入。
- LoginLockStore::check(key) -> Unlocked | Locked | Unavailable；record_failure(key, threshold, ttl) -> Recorded | Locked | Unavailable；Recorded 包含本次达到阈值的已确认记录。完成成功认证须在凭据/主体状态的领域事务边界复核，并用当前 threshold 识别达到阈值但缺少活动锁的迁移异常，返回 Cleared | Locked | StaleCredentialOrSubject | Unavailable。业务入口仍决定本次错误响应。
- OAuthTransactionStore::insert(transaction) -> Stored | Rejected | Unavailable；consume(state) -> Consumed(record) | InvalidOrMissing | Unavailable。冲突不能覆盖，插入拒绝不得发出授权跳转。
- 以上名称是可测试契约，不表示已存在 API 或 trait。SQL schema、Rust 类型/错误、锁序、索引、数据库角色及清理作业由 K1.2/K1.3 设计。固定实现选择在启动时完成；测试 doubles 不得在生产使用。拒绝映射：普通认证入口确认额度耗尽/已锁定 429、安全存储无法确认 503；无效 OAuth state 400。用户内省既有 inactive 响应单独记录，未经兼容性评审不改变 HTTP 200/active=false。存储层结果区分不依赖 HTTP 状态，任何新增 503 契约需同步客户端、文档和 HTTP 回归。未知或未确认状态不签发凭据。审计/指标区分正常拒绝与依赖不可用，禁用敏感高基数标签。

## 5. 固定向量与验收门禁

补充设计见 [K1.1 权威安全状态存储边界契约](KEYLO_K1_STORAGE_BOUNDARY_CONTRACT.md)，包括固定键编码、单次操作截止时间、数据库权限与清理竞态的候选规则。源码入口和固定超时预算见 [K1.1 超时预算复核](KEYLO_K1_TIMEOUT_BUDGET.md)。补充向量的离线检查不等于真实后端验收。

机器可读候选：[K1_SECURITY_STATE_VECTORS.json](fixtures/K1_SECURITY_STATE_VECTORS.json)。时间是合成 Unix 秒，输入 key/主体/事务均为合成标识。向量描述正常行为、边界、故障及并发不变量；不含真实凭据。历史基线使用 Redis，PostgreSQL 目标另需真实数据库测试。故障和并发向量要求真实故障注入/受控交错；不支持的旧行为单独记录为差异，不能改动期望使其通过。逐项旧后端实际证据、待验证及目标差异见 [证据清单](https://github.com/bruceblink/Keylo/blob/17b2c82a3b6d65f85374f020ed32e21a8c5bf6bd/docs/design/KEYLO_K1_REDIS_EVIDENCE_MATRIX.md)。RATE-01 至 RATE-09 与 LOCK-01 至 LOCK-08 共 17 个目标固定向量已由 Rust PostgreSQL 17 固定矩阵覆盖；OAUTH-01 至 OAUTH-08 仍由 K1.3 负责，本文件不宣称其已执行。

K0 未闭合：[初始运行测量](KEYLO_K0_BASELINE_EVIDENCE.md) 已记录 3 轮、300 次请求和真实 Redis 故障恢复；已具备隔离可复跑执行器；独立观测已取得成功连接池获取时长分布及受控数据库锁等待时长证据（见 [K0 基线证据](KEYLO_K0_BASELINE_EVIDENCE.md)）；新版执行器已两次完成同配置重复、6 次受控锁及 10 次停机拒绝；首次第三轮长尾未归因，连续前台复跑未复现。独立 SQLx 探针已五轮验证池耗尽超时、等待期取消、复用和关闭池拒绝；真实 HTTP 单连接池受控耗尽两轮已验证 500/database_error（约 30 秒）、503/database_not_ready（约 2 秒）、无令牌和释放后恢复；旧认证超时延迟需纳入 K1.1 预算。独立新探针五轮验证明文 startup 停滞、连接交付前 permit 后取消和同池恢复。真实 HTTP 断开三轮均观察到约两秒后数据库锁等待仍存续，锁释放后恢复；取消/超时预算与资源回收须纳入 K1.2 验收。正确凭据断开六轮在用户查询前/会话插入前两个时点均发现锁释放前仍等待；释放后约两秒未出现新增 refresh session 或 Token 行，较晚时点三轮各保留一条早期 auth.token.success；阳性对照六轮均新增会话与审计。必须区分凭据校验、会话提交、响应交付；当前审计成功不证明令牌已签发给客户端。单会话强制接管取消两臂各三轮已在真实 PostgreSQL 观测到旧会话撤销而无替代会话；前三轮无接管审计，后三轮接管及认证成功审计已写入。其他策略、主体、路径和断开时点仍待验证；该一致性缺口纳入 K2。独立 TLS 探针五轮验证错误 CA、拒绝 TLS 时不降级、ClientHello 后超时和同池 VerifyFull 恢复；代理关闭均为 TCP reset，生产 TLS 配置及优雅关闭未验证。独立已建立明文 SQL 连接断线探针五轮确认客户端 IoUnexpectedEof、断线后锁仍在等待、释放锁后旧 backend 退出、未提交写入回滚及同池新连接恢复。原始运行时的自然热点登录三轮已捕获 129 个低于 20 ms 的完成 heavyweight lock 等待和 8 个更长事件；混合负载三轮无达到 1 ms 日志阈值的事件。六组日志观测开销配对已实测 1200/1200 请求，开启日志组两对出现明显长尾，1889 个观测线程间隔无达到 50ms；未确定因果关系或旧异常根因。仍需阈值以下与失败/取消、精确请求归因；隔离 handler 标记六轮已证实等待期 Drop 与仍存续的数据库锁等待并存，独立明文代理前后真实取消对照及六轮受控断开已通过，应用断开至 readiness 窗口未观测到 CancelRequest，六轮同 backend 恢复。精确内部回收时序与其他路径仍待验证。独立 SQLx COMMIT 应答丢失五组配对已确认：未转发 COMMIT 与已收到服务端 CommandComplete 但未转发应答，都返回 IoUnexpectedEof，独立查询分别为零行及一行；不得由客户端 I/O 错误推断回滚或自动补偿。实际 multi_session 密码认证 COMMIT 应答丢失六轮已通过独立真实验收：COMMIT 未转发三轮无已提交会话对、服务端已回复 CommandComplete 但应答未转发三轮各有一对，客户端均收到公开 500/database_error 且无凭据字段，均保留前置成功审计并恢复登录。不能以失败响应推断回滚，未交付会话与审计、幂等及重试策略纳入 K2；其他会话策略、refresh rotation 和真实部署网络仍待验证。现有 CI 成功不等于性能证据。未取得基线前不填写虚构数值或冻结无依据的性能阈值。[消费者、数据库与历史安全缺口清单](KEYLO_K0_CONSUMER_SCHEMA_INVENTORY.md) 已完成现有固定仓库的静态消费者与表名分类、setup 的间接依赖及历史未决项责任；Keylo 实际 public catalog 已核对列、约束、索引和 RLS 启用状态；Keystone 的 57 项真实 Ecto 迁移、39 张 public 表、列/约束/索引/RLS 启用状态已核对；两库实际隔离角色目录、关系 ACL 和回滚受限角色的正负授权行为已验收；现有 fixture 角色为超级用户，实际部署角色、未来最小权限运行角色、完整部署/客户清单仍待核查。实际生产记录只在另行批准后读取。

当前 PostgreSQL 的测试和权限边界见 [K1.2 历史验收记录](KEYLO_K1_2_POSTGRES_SECURITY_STATE.md)和[部署角色边界](KEYLO_K1_DEPLOYMENT_ROLE_BOUNDARY.md)。

本历史记录不证明当前生产部署已验收。
