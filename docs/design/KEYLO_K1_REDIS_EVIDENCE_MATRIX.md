# K1.1 Redis 依赖与固定向量证据清单

审计基线：`55b7ea758d1892a84533fc4485d16e11a7ebec2f`。日期：2026-12-15（北京时间）。只记录源码与隔离测试证据；不是 K0/K1.1 阶段通过证明，不授权生产操作。

## 1. 扫描范围和复核方法

在干净的基线 worktree 执行：

```sh
git ls-files
git grep -I -il -E 'redis|allow_auth_request|is_login_locked|record_login_failure|clear_login_failures|store_oauth_transaction|consume_oauth_transaction|readiness|oauth_state_store|auth_rate_limit' HEAD -- .
git grep -nE '\.(allow_auth_request(_pair)?|is_login_locked|record_login_failure|clear_login_failures|store_oauth_transaction|consume_oauth_transaction)\(' HEAD -- src
```

## 证据增量（2026-12-17）

提交 1c45bbcbd2630f96f0b671cf08548bccbeeb65e8 的独立 [main CI 50082195902](https://github.com/bruceblink/Keylo/actions/runs/50082195902) 已在 GitHub Actions 中完成四个 Job。Run Tests 的隔离 Redis 基线执行器实际完成 17 个限流/锁定用例和 8 个 OAuth 用例，共 25 个旧后端向量，结果为 25/25 通过、0 失败；覆盖率为 74.67%（27675/37065）。执行器同时输出每个 RATE-01 至 RATE-09、LOCK-01 至 LOCK-08 和 OAUTH-01 至 OAUTH-08 的逐项证据。

这批结果证明现有 Redis 适配器在隔离真实服务上的基线行为。它不证明 PostgreSQL 目标存储、目标类型化结果、跨进程事务、生产切换或 K1.2/K1.3 阶段退出条件。LOCK-05 仍记录为旧后端的迟到 OIDC 域复核差异，不能把旧行为当作目标事务复核通过。固定契约、证据分类和运行时代码保持不变。

297 个跟踪文件。最初 Redis/安全状态方法匹配 53 个路径，扩大到 readiness 和安全状态字段后共 60 个唯一匹配路径。以下逐文件分配责任；分类包含直接依赖、间接消费者、测试 fixture、历史记录和非 Redis 命中。搜索不能证明无未跟踪配置、动态调用或外部消费者。前端 `web/src` 未命中该表达式；`web/tests/real-service-runner.mjs` 有 readiness 消费。

## 2. 精确依赖分类（60 个路径）

### 权威安全状态及调用入口：K1.2–K1.3

- `src/state.rs`：权威实现、进程内兼容后端、Redis key/命令/超时及指标；K1.2/K1.3 替换，K1.5 移除旧实现。
- `src/handlers/auth.rs`：11 个直接调用（密码、管理、内省）；K1.2 保留顺序/成对额度、锁定和内省兼容。
- `src/handlers/email.rs`：2 个直接调用；K1.2 保留申请/确认额度。
- `src/handlers/oidc.rs`：1 个直接调用（成功清除），另经 auth helper 共享密码额度/锁；K1.2 复核会话签发边界。
- `src/handlers/password_reset.rs`：2 个直接调用；K1.2 保留恢复申请/确认额度。
- `src/handlers/service.rs`：6 个直接调用；K1.2 保留服务散列命名空间、额度和成功/失败语义。
- `src/routes/authorization.rs`：2 个直接调用；K1.2 保留全局机器 API Key 额度和 key ID 额度。
- `src/routes/mfa.rs`：1 个直接调用；K1.2 保留登记确认及近期认证共享额度。
- `src/routes/oauth.rs`：2 个直接调用；K1.3 保留插入与消费、浏览器绑定、提供者版本和用途。
- `src/db/oauth.rs`：命中测试配置 `redis_url: None`，不是 OAuth 权威 Redis 操作；K1.3/K1.4 更新 fixture，保留 PostgreSQL provider 行为。
- `src/middleware/http_log.rs`：Redis 密码字段属于脱敏列表；K1.4/K1.5 保留旧配置脱敏兼容，不因 Redis 移除而放宽日志保护。

前九个入口文件中，除 `src/state.rs` 外的 8 个文件共 27 个直接调用。精确行号见上述命令的基线结果；不要把一个 pair 调用算作两个源代码调用点。OIDC 共享 helper 的间接调用另有契约约束。

### 配置、运行时、镜像与密钥：K1.4–K1.5

- `src/config.rs`：Redis URL、密文密码、key prefix、生产限制；K1.4 更新配置 schema，K1.5 删除旧依赖。
- `src/startup.rs`：生产 Redis 连接先决条件；K1.4 改为 PostgreSQL-only 权威 store readiness。
- `src/main.rs`：进程启动及 Redis 初始化入口；K1.4 更新启动接线。
- `src/handlers/common.rs`：readiness Redis 检查及 JSON 字段；K1.4 记录 HTTP 与 JSON 兼容影响。
- `src/handlers/setup.rs`：安装向导 Redis 必需/可选状态及错误脱敏；K1.4 更新 checks 消费者。
- `Cargo.toml`：Redis crate 直接依赖；K1.5 在运行等价通过后移除。
- `Cargo.lock`：锁定依赖及传递依赖；K1.5 由 Cargo 重新解析，独立安全修复除外。
- `.env.example`：生产环境示例；K1.4 同步新配置。
- `.env.local`：本地环境配置；K1.4 同步开发配置，不读取或公开密钥值。
- `docker-compose.yml`：Redis 服务、ACL、卷、网络、依赖及密文配置；K1.5 验证无 Redis 后调整模板。
- `docker-compose.dev.yml`：开发 Redis override；K1.5 同步，保留明确的开发能力边界。
- `scripts/secret_tool.py`：Keylo 与 Keystone 密钥生成共存；K1.4/K1.5 仅收敛 Keylo 的 Redis 部分，保留 Keystone 兼容命令。

### 测试与调用者：对应阶段先迁移测试再删除旧路径

- `scripts/check_production_compose.py`：部署 Compose 验证器（非 Rust 单元测试入口），执行真实 Redis、HTTP、OAuth、锁定及命令失败探针；K1.2/K1.3/K1.5 适配等价回归，保留旧基线证据。当前 Python 测试包装器已移除。
- `src/routes/oauth.rs` 中的 Rust ignored 测试：在隔离真实 PostgreSQL 上验证 OAuth 登录和账户关联；HTTPS 传输使用 Rust loopback fixture。浏览器导航专项已经移除，不再保留 Python 测试包装器。
- `scripts/run_tests.sh`：PostgreSQL/Mailpit readiness 等待，非 Redis 权威调用；保留现有测试门禁。
- `scripts/run_tests.ps1`：Windows 同等 readiness 等待；保留现有门禁。
- `tests/authentication/log_redaction.rs`：Redis 配置 fixture；K1.4 更新 fixture，保留日志脱敏。
- `tests/authentication/oidc_login.rs`：本地安全状态 fixture、共享额度和 OIDC 竞争；K1.2 保留，增加真实 PostgreSQL 双实例覆盖。
- `tests/authorization/password_change.rs`：Redis 配置 fixture；K1.2/K1.4 保留密码与凭据版本回归。
- `tests/customer_support_integration_test.rs`：Redis 配置 fixture；K1.4 更新 fixture。
- `tests/integration_test.rs`：Redis 配置、readiness JSON、额度/锁定测试；K1.2/K1.4 扩展真实后端并更新字段。
- `tests/user_integration_test.rs`：MFA 账户和来源共享额度测试；K1.2 保留并增加真实权威 store 验收。
- `web/tests/real-service-runner.mjs`：真实服务、数据库、Mailpit readiness；K1.4 复核 `/readyz` 消费，不删除数据库 readiness。

### 活跃文档、路线及历史记录

- `README.md`：K1.4/K1.5 更新产品、依赖、部署与测试能力。
- `CONTRIBUTING.md`：K1.4/K1.5 更新开发依赖与验收方法。
- `DEVELOPMENT.md`：K1.4/K1.5 更新开发运行与调试。
- `CHANGELOG.md`：保留历史条目，只追加完成的版本变更。
- [历史能力和设计说明](https://github.com/bruceblink/Keylo/blob/673c7275b462ee6eb811790c8d6607e9fa24018a/docs/design/KEYLO_DEVELOPMENT_BLUEPRINT.md)保留 K1.4 的历史依据。
- `docs/design/KEYLO_PLATFORM_3_ARCHITECTURE.md`：目标权威规范；保留 PostgreSQL-only、无隐式降级约束。
- `docs/design/SETUP_WIZARD_DESIGN.md`：K1.4 更新 Redis 检查和 setup 字段。
- `docs/guides/END_TO_END_QUICKSTART.md`：K1.4/K1.5 更新实际启动流程。
- `docs/operations/DEPLOYMENT.md`：K1.5 更新生产容器、配置、恢复及故障处理。
- `docs/operations/KEY_ROTATION.md`：readiness 是密钥轮换验证的一部分；K1.4 保留签发与验证检查。
- `docs/operations/OAUTH_PROVIDER_CREDENTIAL_MIGRATION.md`：维护 CLI 明确不初始化 Redis；K1.3/K1.4 保留该隔离边界。
- `docs/operations/RELEASE_POLICY.md`：K1.5/K10 更新实际生产 Compose 验收对象，不降低发布门禁。
- `docs/operations/SECRET_ENCRYPTION.md`：K1.4/K1.5 更新 Keylo Redis 专用密文配置，保留历史和其他产品兼容。
- `docs/operations/SMTP_OPERATIONS.md`：SMTP readiness 与测试 fixture；不因 Redis 迁移而删改。
- `docs/operations/UPGRADE_2_2_0.md`：特定历史版本升级证据，原样保留。
- `docs/operations/UPGRADE_3_0_0_RC_1.md`：旧候选升级/回滚记录，保留，不恢复发布授权。
- [历史开发记录](https://github.com/bruceblink/Keylo/blob/673c7275b462ee6eb811790c8d6607e9fa24018a/docs/plans/KEYLO_DEVELOPMENT_PLAN.md)保留历史验收与未决安全证据。
- [历史迁移计划](https://github.com/bruceblink/Keylo/blob/673c7275b462ee6eb811790c8d6607e9fa24018a/docs/plans/KEYLO_KEYSTONE_MIGRATION_PLAN.md)记录 K0–K11 的原始顺序。当前执行见[统一开发计划](../plans/01-keylo-development-plan.md)。
- `docs/reference/API_REFERENCE.md`：K1.2/K1.3/K1.4 同步对外错误/内省/readiness 合同，仅在兼容评审后变更。
- `docs/archive/deployment/PRODUCTION_DEPLOYMENT.md`：历史部署说明，保留。
- `docs/archive/releases/RELEASE_1_0.md`：历史发布证据，保留。
- `docs/archive/releases/RELEASE_1_1.md`：历史发布证据，保留。
- `docs/archive/releases/RELEASE_1_3_1.md`：历史发布证据，保留。
- `docs/archive/releases/RELEASE_1_5_1.md`：历史发布证据，保留。
- `docs/archive/releases/RELEASE_2_1.md`：历史发布证据，保留。

## 3. 逐固定向量证据状态（25 项）

证据来源：

- **P**：历史运行时代码 `125ce404a1a984f8c8404b3a957fc0eba813b35b` 的 [Production Compose 日志](https://github.com/bruceblink/Keylo/actions/runs/49194749492/job/151338059788)。已回读实际成功用例与基线 `scripts/check_production_compose.py` 断言；该 SHA 到审计基线只变更文档。P 不代表新固定向量完整执行。
- **B**：精确审计基线的 [K0 可复跑隔离结果](fixtures/K0_RUNTIME_BASELINE_REPRODUCIBLE.json)，实际 PostgreSQL/Redis。
- **S**：精确基线源码或 fixture，不计为真实执行证据。
- 分类为 **部分实际证据**（覆盖其中部分不变量）、**待验证**（未找到精确真实证据）、**目标差异**（目标新增保证或类型/HTTP 映射，不能让旧后端伪装通过）。所有 25 个目标向量仍未以其固定输入通过真实适配器运行。

- RATE-01：待验证。S 固定桶、INCR/EXPIRE 与阈值比较；缺同一合成时间边界的真实执行。
- RATE-02：待验证。S 独立 key；缺指定两 key 的计数断言。
- RATE-03：待验证。S 成对额度分别执行两组 INCR/EXPIRE pipeline；缺首项耗尽但两计数仍递增的真实固定用例。
- RATE-04：待验证。S auth/service 顺序提前返回；缺真实后项未执行计数检查。
- RATE-05：目标差异，部分实际证据 B/P。真实 Redis outage 拒绝且不签发、恢复；旧 429，目标 503，连接池耗尽及明确无写入仍需测试。
- RATE-06：目标差异。S Redis pipeline 非 SQL 事务；确定回滚与未知提交的 PostgreSQL 原子性必须真实注入。
- RATE-07：待验证。缺两个独立 Keylo 实例同桶争抢及最终计数的真实测试。
- RATE-08：部分实际证据 P/B。真实错误/溢出计数拒绝、TTL 修复；旧 store 使用 window.max(1)，配置层要求正值，但 store 不预拒绝全部非法参数；目标非法参数无写入与 typed Unavailable 尚未执行。
- RATE-09：待验证。S 内省 60 秒/60 次，拒绝或不可用返回 200/inactive；目标存储区别及 HTTP 兼容评审仍开放。
- LOCK-01：部分实际证据 P/B。P 的 API/OIDC shared lock and expiry、B 阈值锁定；缺固定时间边界及跨实例原子性。
- LOCK-02：部分实际证据 P。各入口 expiry repair and clear；缺指定时刻滑动到期的固定用例。
- LOCK-03：部分实际证据 P。active lock、in-flight OIDC clear preserves new lock；缺直接失败不延长的完整固定向量。
- LOCK-04：部分实际证据 P。各入口 control/expiry repair and clear；目标同事务凭据版本复核仍待实现。
- LOCK-05：目标差异。S 目标新增迟到凭据/主体变化事务复核；缺真实受控 interleaving。
- LOCK-06：部分实际证据 P。Redis incomplete threshold recovery、inconsistent stale marker recovery；目标迁移异常恢复/拒绝须复跑。
- LOCK-07：部分实际证据 P。Redis in-flight OIDC clear preserves new lock 实际 PostgreSQL 阻塞与新锁注入，未跨两个 Keylo 进程。
- LOCK-08：部分实际证据 P。malformed lock、non-integer/overflow counter 返回 503；真实命令超时、提交确认丢失未验证。
- OAUTH-01：部分实际证据 P。versioned transaction record and single consumption，重放拒绝；真实同 state 重复插入不覆盖及无重定向仍待验证。
- OAUTH-02：部分实际证据 P。expired record rejected even before Redis key expiry、record lifetime cannot exceed issuance contract；固定过期/超 TTL 插入需要复跑。
- OAUTH-03：部分实际证据 P。browser proof bound to exact transaction、browser context required；固定记录两步消费结果及无签发须复跑。
- OAUTH-04：部分实际证据 P。provider revision/identity bound to issuance/transaction、disable/recreate 失效；Link 用途交叉拒绝及两记录不可重放的完整矩阵未执行。
- OAUTH-05：部分实际证据 P。duplicate callback fields rejected before consumption、malformed callback form encoding rejected before consumption；新适配器仍须验证不调用 store。
- OAUTH-06：部分实际证据 P。Redis concurrent callbacks consume exactly once，单运行服务实例；目标双进程竞争未验证。
- OAUTH-07：目标差异。P 只证明真实 Redis outage 与 command error 拒绝，非提交确认丢失；必须在真实 PostgreSQL 注入不确定提交并确认无恢复/无签发。
- OAUTH-08：部分实际证据 P。legacy marker requires authorization restart、unsupported transaction record version rejected；新后端仍需固定记录测试。

### 固定向量离线完整性检查

Rust 测试 `tests/k1_security_state_key.rs` 检查固定 key 编码向量的精确 SHA-256、非法输入和空段边界。原始向量不修改；真实后端验收仍由 K1.2/K1.3/K1.5 Rust 集成测试分别证明。固定向量测试不执行真实后端，也不关闭 K0/K1.1 或 K1.2 阶段条件。

[K1.1 Contract Evidence](../../.github/workflows/k1-contract-evidence.yml) 通过 Rust 测试独立检查消费者登记和 key 编码向量。PR 和 main push 均执行同一 Rust 检查，不要求数据库、容器或生产连接。其他普通文档修改仍不触发完整 CI。完整 CI 的原有检查及触发规则不变。

## 4. 当前超时与权限边界

源码复核：三个 Redis 安全状态常量均为 3 秒；登录锁定把分片锁获取、连接、命令置于同一预算，OAuth 插入/消费把连接及命令置于同一预算。单额度连接和命令批次分别受 3 秒限制，成对额度另有第二个命令批次；不能把所有旧调用宣称为总共 3 秒。readiness 和 setup Redis 探针各为 2 秒。PostgreSQL 初始建池/连接 5 秒、默认连接池 10；不是运行期间的 SQLx acquire 预算。生产 Redis 启动为最多 30 次重试和 1 秒间隔，源码无针对单次连接/命令的显式 timeout wrapper。

既有 Redis ACL 不授予 EVAL 或事务能力；现行安全状态操作不会依赖更高 Redis 权限。K1.2/K1.3 必须使用受限 PostgreSQL 运行角色，迁移权限与运行权限分离，清理范围受限；不以超级用户身份提供生产服务。建议每个权威逻辑存储操作（包含连接池获取、事务、提交确认）共享最多 3 秒的预算，不把多个 3 秒串接为单个无界操作；这是候选上限、不是已测量门禁。具体 statement/lock timeout 及不确定提交处理需在真实后端测试中确认。普通安全状态操作失败时拒绝，不自动重试可能已经提交的写入；readiness 单独保留 2 秒预算和脱敏返回。

## 5. 尚未关闭的门禁

本清单完成关键词匹配路径和固定向量的逐项分类；没有宣称动态/外部消费者穷尽。完全执行固定向量是 K1.2/K1.3 实现验收任务，K1.1 的契约评审须先明确超时预算、权限、输入边界及目标差异。K0 已有独立实验的成功连接池获取分布及受控实际数据库锁等待时长证据；新版执行器已完成两次同配置重复运行、6 次受控锁等待和 10 次 Redis 停机拒绝；首次长尾未归因，连续前台复跑未复现。独立 SQLx 探针已五轮验证池耗尽超时、等待期取消、复用和关闭池拒绝；真实 HTTP 受控单连接池耗尽已两轮验证认证和 readiness 超时拒绝、无令牌及释放后恢复；旧认证实测约 30 秒。独立新探针五轮验证明文 startup 停滞、连接交付前 permit 后取消和同池恢复；HTTP 主动断开三轮均观察到约两秒后锁等待仍存续，已记录旧运行时缺口；独立 TLS 探针五轮验证错误 CA、拒绝 TLS 无明文降级、握手停滞超时及同池 VerifyFull 恢复；生产 TLS 配置、优雅关闭未验证；独立明文 SQL 断线五轮验证客户端错误、锁释放后旧 backend 退出、未提交写入回滚及同池新连接恢复，断线后原锁等待仍存在；自然热点登录三轮实测 129 个低于 20 ms 完成锁等待与 8 个更长事件；混合负载未捕获达到 1 ms 日志阈值的等待；六组日志开关配对 1200 请求均符合预期，开启组两对长尾，观测线程无大间隔；无法确定因果；仍缺阈值以下、未完成等待、请求级长尾归因、数据库取消信号和其他断开时点副作用；隔离 handler 标记六轮证实等待期 Drop 与数据库等待存续并存；正确凭据断开六轮已实测两个时点无新增 session/Token，较晚时点三轮保留早期成功审计，独立取消协议前后阳性对照及六轮受控断开通过，受控应用窗口未观测到 CancelRequest，原 backend 恢复；单会话强制接管取消六轮观测到旧会话撤销、无替代会话与审计差异，缺口纳入 K2；通用 SQLx COMMIT 五组配对已确认同类 I/O 错误对应不同持久状态，真实 multi_session 密码登录 COMMIT 应答丢失专项六轮通过，同一公开 500/无凭据响应分别对应零或一个活跃会话对，均保留成功审计并恢复登录；其他业务事务、策略与 refresh rotation 未验证；性能阈值及实际部署角色授权/外部消费者核查仍开放。两库隔离角色目录、ACL 和回滚受限角色的允许/拒绝行为已验收；未来运行角色仍需设计与验证。当前不进入 K1.2 运行时代码修改。
