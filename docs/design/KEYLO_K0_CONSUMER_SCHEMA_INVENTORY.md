# K0 消费者、数据库与历史安全缺口清单（部分证据）

记录日期为 2026-12-15（北京时间）。本文件补充 [K0 基线证据](https://github.com/bruceblink/Keylo/blob/3afc0abc7d5d98cd7df5df3ef6792e9e2039d268/docs/design/KEYLO_K0_BASELINE_EVIDENCE.md) 与 [迁移计划](https://github.com/bruceblink/Keylo/blob/673c7275b462ee6eb811790c8d6607e9fa24018a/docs/plans/KEYLO_KEYSTONE_MIGRATION_PLAN.md)，不改变现行接口或授权生产迁移。以下包含已检出干净源码的只读检查，以及 Keylo 和 Keystone 真实隔离数据库聚合结果。未运行外部客户端或访问生产数据，不把源码声明或 catalog 元数据等同完整集成验收。

> **历史执行器说明**：本文保留历史 catalog 证据和结果。文中 `scripts/check_k0_*.py` 及其专用工作流已经移除，不再提供可执行的 Python 验收入口。当前 K0/K1 验收只使用 Rust 测试和真实 PostgreSQL 集成测试；本文中的 Python 命令仅用于说明历史证据来源。

机器可读的 [外部消费者登记](fixtures/KEYLO_EXTERNAL_CONSUMER_MANIFEST.json) 已登记仓库内可核对的 Keylo 页面和 OIDC 样例、已知外部仓库引用，以及一个必须保留的未知生产消费者项。Rust 测试 `tests/k1_external_consumer_manifest.rs` 只验证登记字段、路径存在性、外部提交引用和未验证边界；通过不表示真实客户或生产部署已核验。

## 1. 核对版本与实际消费者

- Keylo：`55b7ea758d1892a84533fc4485d16e11a7ebec2f`，297 个跟踪文件。生产运行时代码另有已合并的 ECDSA 安全依赖修复 `43b96131ae185ec8b3124c9529afe6575217e568`，不借用其候选 CI 作为本清单的证据。
- Keystone Phoenix：`284fed58a37ebfcc8a01feeedb83b5e56bf11945`，616 个跟踪文件。
- Keystone Admin Web：`20441fed1e3082d73ac0645461c2f46b6c0b20f3`，124 个跟踪文件。
- Keystone Native：`35888288540031fa3dfac2b3f4099878da6f271f`，386 个跟踪文件。
- ForgeLab：`3d1203b420afdaa49c9d8eb428fcf60439b09cf8`，446 个跟踪文件。

### ForgeLab（K11；保持当前 Keystone 服务）

实际消费者是 ForgeLab 的浏览器代码。证据：该 SHA 的 `web/src/auth.ts`、`web/src/keystone-auth.ts`、`web/src/keystone-bridge.ts`、`web/tests/keystone-auth.test.mjs`、`web/tests/browser/keystone-auth.spec.mjs`；Phoenix 对应 `lib/keystone_phoenix_web/router.ex`、`controllers/forgelab_controller.ex` 和 `controllers/forgelab_session_controller.ex`。

- 登录弹窗 `/login?forgelab_origin=…`、iframe 会话 `GET /forgelab/session?target_origin=…`；必须对 message type、source window、origin、targetOrigin 做精确校验。新后端若不兼容该 bridge，先完成显式适配并验证，不改为无条件信任浏览器权限。
- `POST /forgelab/session/logout` 使用 cookie、JSON target_origin、禁止 GET fallback；仅接受严格的 200/logged_out 或 503/unavailable + service_unavailable 结果，无 token 字段。注销未确认不能报告服务端注销成功。
- `GET /api/v1/forgelab/access` 实时校验 bearer token；仅消费 success/data envelope、provider=keystone、userId、username、roles、plan（free/pro）、entitlements、四项布尔 capabilities；bridge 和 REST 的 userId 必须一致。401、403、503 与无效 payload 均不能授权。
- token 到期只作为本地提示，接近到期重新 bridge；generation 和 logout 状态阻止迟到结果恢复权限。K11 迁移验收保留这些不变量、失效/重放/跨源/并发注销续期负例以及真实浏览器，不把 ForgeLab 视为 K1.2 依赖。

### Keystone Admin Web（K4–K7；K11 联调）

实际为 Native/Phoenix 的管理前端。证据：该 SHA 的 `src/shared/api/client.ts`、`src/shared/api/schemas.ts`、`src/shared/api/errors.ts`、`src/shared/state/session.ts`、`src/shared/api/client.test.ts`、`src/shared/state/session.test.ts`、`src/shared/auth/useMfaStepUp.test.tsx`；两后端路由与契约见 Phoenix router 及 Native `src/main/java/app/keystone/auth/AuthResource.java`。

- `/api/v1` 前缀与 success/data/message/error envelope；登录 `POST /auth/login`、首次改密 `POST /auth/change-initial-password`、`POST /auth/refresh`、`POST /auth/logout`、`GET /auth/me/capabilities`。refresh 操作使用 refreshToken/clientId，不发送旧 access token；同时到达的刷新共享一个 Promise，401 仅重试一次，失败清空会话。DTO 验证与会话 revision 阻止迟到界面更新。
- `POST /auth/mfa/verify` 登录 challenge；`POST /auth/mfa/step-up`、`POST /auth/mfa/step-up/verify` 近期认证，挑战绑定当前人类会话；在线会话 `DELETE /monitor/onlineUser/:sessionId` 必须区别撤销当前会话。
- 401 与 challenge DTO、403 权限/数据范围/step-up、409 active_session_conflict、503 依赖不可用的错误码分别处理。保持稳定机器错误码，不以可读 message 文本等同接口。管理 API 的权限、数据范围及表单错误按相应领域逐路由验收；不能仅以登录兼容宣布整个管理平台可替换。

### Keystone Native（并行后端，不是浏览器客户端）

修正此前消费者清单的分类：Native README 明确为独立 Quarkus Native + MySQL/Flyway 后端，需要搭配 admin-web；兼容 Phoenix 的 /api/v1、响应 envelope 与错误码，不是调用 Phoenix 的普通客户端。证据：该 SHA 的 README、`docs/02-auth-authorization-parity-architecture.md`、`docs/03-business-error-code-catalog.md` 和 `AuthResource.java`（路径见上）。其独立发行或冻结不在本次授权内。Native 对照密码传输、MFA、API Key、会话轮换等语义；不假定 MySQL schema 可自动使用 PostgreSQL，也不导入其数据或修改仓库。

### Keylo 自身及样例（K1.4、K2、K4、K10）

- Keylo `web/src/main.tsx` 读取 `/setup/status`、提交 `/setup/initialize`，以 checks 中 required/ok 筛出阻塞项；`src/handlers/setup.rs` 正常生成 Redis check，`src/models/setup.rs` 定义 key/label/ok/required 等通用结构。虽然 UI 不直接使用 Redis 名称，却是间接消费者。K1.4 需要验证 PostgreSQL-only 的 checks、初始化、失败与重启状态；`web/tests/real-service-runner.mjs` 的 readiness 流程仍保留。
- 跟踪的 Go net/http、Node Express、Rust Axum、Spring Boot OIDC 样例分别是外部 RP 的参考实现，依赖 Discovery、issuer、audience、JWKS、授权码/PKCE、回调校验；Spring Boot 资源服务器的 `ResourceServerConfig.java` 校验 issuer/audience 后调用 `/v1/authorize/check`，`KeyloAuthorizationClient.java` 处理授权结果。K2/K4 验收协议及拒绝语义，不能把样例 CI 当真实外部消费者验收。
- 未识别的实际部署、客户软件、动态代理配置以及旧版本消费者仍未知，需要责任方登记并批准独立核查。不读取生产连接、配置值、凭据、行数据或网络端点。未经评审不改变用户内省的 200/inactive 兼容响应。

## 2. 数据库对象归类

Keylo 两份已提交真实 PostgreSQL 17.12 聚合结果均记录 46 项迁移、相同 45 张 public 表（含 SQLx ledger）；见 [可复跑结果](fixtures/K0_RUNTIME_BASELINE_REPRODUCIBLE.json) 及 [初始结果](fixtures/K0_RUNTIME_BASELINE_20261214.json)。下面逐一归类，领域分配不是自动表映射：

- 迁移治理：`_sqlx_migrations`（1）。
- 身份、凭据、组织及角色：`clients`、`users`、`principals`、`machine_credentials`、`service_clients`、`identity_sources`、`external_user_mappings`、`device_principal_scopes`、`organizations`、`organization_memberships`、`organization_role_bindings`、`principal_roles`、`user_roles`（13；K2/K3/K4）。
- 会话撤销与一次性凭据：`sessions`、`refresh_tokens`、`refresh_sessions`、`refresh_session_tokens`、`blacklisted_tokens`、`email_verification_tokens`、`password_reset_tokens`、`mfa_totp_credentials`、`mfa_recovery_codes`、`mfa_recent_verifications`（10；K1/K2）。
- OAuth/OIDC：`oauth_providers`、`user_oauth_accounts`、`oauth_provider_credential_policy`、`oidc_authorization_codes`、`oidc_browser_sessions`、`oidc_clients`、`oidc_upstream_authorizations`（7；K1.3/K2）。
- 授权：`roles`、`permissions`、`role_permissions`、`resources`、`resource_permissions`（5；K4/K5）。
- 审计与客服授权：`audit_logs`、`authorization_audit_logs`、`role_change_history`、`permission_change_history`、`resource_change_history`、`customer_support_access_grants`、`customer_support_access_grant_operations`、`customer_support_audit_logs`（8；K4/K5/K7）。
- 配置：`system_settings`（1；K6/K7）。

Keystone 精确 SHA 的 `priv/repo/migrations` 下有 58 个跟踪文件，其中 57 个实际 .exs 迁移与一个 .formatter.exs；修正早期误把 formatter 计作迁移的数字。静态扫描 create table、create_if_not_exists table 及显式 CREATE TABLE 匹配 38 个唯一创建名称；`lib/keystone_phoenix` 中有 34 个字面 Ecto schema 名称。后者不是全部库表；前者也可能包括重建/回滚临时定义，均不是最终数据库 schema。38 个创建名称按领域分类：

- 身份与认证：`sys_user`、`sys_user_mfa`、`sys_auth_challenge`、`sys_mfa_recovery_code`、`sys_mfa_rate_limit`、`sys_service_subject`、`sys_api_key`、`sys_api_key_rate_limit`、`auth_jwt_keys`、`auth_oidc_authorization_codes`、`auth_sessions`、`auth_refresh_tokens`、`auth_refresh_token_events`（13；K1/K2/K4）。
- Passkey：`auth_passkey_accounts`、`auth_passkey_bootstrap`、`auth_passkey_challenges`、`auth_passkey_keys`、`auth_passkey_recovery_codes`、`auth_passkey_sessions`、`auth_passkey_setup_codes`（7；K2/K7）。
- 领域权限：`sys_dept`、`sys_post`、`sys_role`、`sys_user_role`、`sys_permission`、`sys_role_permission`、`sys_menu`、`sys_role_menu`、`sys_menu_permission`（9；K3/K4/K5）。
- 管理：`sys_config`、`sys_dict_type`、`sys_dict_data`、`sys_notice`、`sys_user_notification`（5；K7）。
- 审计与任务：`sys_login_info`、`sys_operation_log`、`sys_job`、`sys_job_log`（4；K7/K8）。

### Keylo 真实 catalog 验收补充

固定原基线 `55b7ea758d1892a84533fc4485d16e11a7ebec2f` 的实际独立 Keylo Release 启动，PostgreSQL 17.12/Redis 8.6.2 新建 fixture，46 项成功 SQLx 迁移与源文件数量一致。新增 schema-only 模式（历史脚本 `check_k0_runtime_baseline.py` 已删除），确认 readiness 后用 PostgreSQL 只读、可重复读事务查询 public catalog，不运行负载测试。不读取应用表数据和外部连接；查询字段固定，输出仅 schema 元数据。退出码 0，清理完成，45 张表与两份既有运行记录完全一致。

[Keylo 实际 catalog 证据](fixtures/K0_KEYLO_SCHEMA_CATALOG.json) 为原聚合结果的无损列式行编码：每组 fields 与 rows 可恢复原对象，已做相等性检查；原始输出保留于隔离环境 `/home/sprite/keylo-acceptance/k0-keylo-schema-catalog.json`，SHA-256 `6cfdd9aa1df31096befe82bac7934c1ac6f94e48c12dd5787cea4f90a01cc0cc`。执行器 SHA-256 `abdff3a38f079dac90f002eccce7c77aee6ebf61f0e2e1a8a26d49622b88be70`；运行二进制 SHA-256 `506f215674f231f322ad5061778714e0756b6dbc703a057623ca1db05f426505`。

- 45 张 public 表、352 列（含名称、类型、not-null、默认值、identity/generated）。
- 144 项约束：45 个主键、48 个外键、24 个唯一约束、27 个检查约束；均为 validated。
- 159 个索引：45 个主键索引、29 个其他唯一索引、85 个非唯一索引；均 valid。
- 0 张表启用或强制 RLS，0 项 RLS policy（仅本次实际新建 public schema；不是生产配置证明）。K3 必须新增真实角色、RLS 与连接池复用负例；不得把目标多租户隔离当作现有能力。
- 未盘点角色授权、非 public schema、trigger/sequence 定义及替代运行角色实际 RLS 行为。静态 metadata 不代替权限/迁移行为测试。

以下命令仅记录[固定版本基线](https://github.com/bruceblink/Keylo/blob/3afc0abc7d5d98cd7df5df3ef6792e9e2039d268/docs/design/KEYLO_K0_BASELINE_EVIDENCE.md)使用的独立环境。历史执行器已退役，不能作为当前验收入口。

```bash
git worktree add --detach /tmp/keylo-k0-schema-source 55b7ea758d1892a84533fc4485d16e11a7ebec2f
.baseline-venv/bin/python scripts/check_k0_runtime_baseline.py \
  --schema-only --source /tmp/keylo-k0-schema-source \
  --expected-sha 55b7ea758d1892a84533fc4485d16e11a7ebec2f \
  --output /tmp/keylo-k0-schema-catalog.json \
  --confirm-disposable-local-docker
```

需要 sudo 的专用环境可添加 `--docker-sudo`。新增 catalog 检查 2 项（执行器单元测试总计 17 项）通过，不把单元测试模拟当作实际 catalog。

### Keystone Phoenix 真实 catalog 验收补充

固定冻结提交 `284fed58a37ebfcc8a01feeedb83b5e56bf11945`（tree `0b939df574a2c9de95b763f80060e65dfc203d34`）。在独立 worktree 准备锁定依赖，mix.lock SHA-256 `8ca93b13bb8c207b60b87af9f9f719d0a955ff4f0e84bf2cd5ff8c2dad7156b8` 未变化。实际 Elixir 1.20.4、Erlang/OTP 28、PostgreSQL 17.12（与 Keylo 同固定镜像，用于结构对照；不同于 Keystone CI 的 Elixir 1.20.5/OTP 29.1.2）。严格 `mix compile --warnings-as-errors`、真实 `mix ecto.migrate`、只读可重复读 catalog 获证及清理全部成功，最终退出码 0；冻结仓库没有 tracked diff。未运行 seeds、服务或外部消费者。

[Keystone 实际 catalog 证据](fixtures/K0_KEYSTONE_SCHEMA_CATALOG.json) 与 Keylo 使用相同字段集合，采用 fields/rows 无损编码并验证 roundtrip。原始结果保留于隔离环境 `/home/sprite/keylo-acceptance/k0-keystone-schema-catalog.json`，SHA-256 `813995ca7445871a1059d9024464ef788f40bdf015bdb651b26ef52730d768ee`。执行器 SHA-256 `fd10967007d6522cb94579f754c4467aa7ffb25fc8e87826797dccfa75d20b5b`，共用 catalog helper SHA-256 `abdff3a38f079dac90f002eccce7c77aee6ebf61f0e2e1a8a26d49622b88be70`。

- 57 项实际 Ecto 迁移，ledger 版本逐项与跟踪文件一致（首项 20261101170000、末项 20261206140000）；39 张 public 表，正好是上述 38 个静态创建名称加 `schema_migrations`。
- 385 列；93 项约束（36 主键、47 外键、10 CHECK），全部 validated。
- 123 个索引（36 主键索引、32 其他唯一索引、55 非唯一索引），全部 valid；`sys_menu_permission`、`sys_role_menu`、`sys_role_permission` 无主键约束，但各有组合唯一索引。K4/K5 必须保留关系唯一性及权限语义，不能误判为没有唯一性限制。
- 0 张表启用/强制 RLS，0 个 RLS policy，与 Keylo 新建 public schema 的实测结果相同；不能视为现有多租户隔离通过。
- 不读取应用行、凭据、真实部署 schema；角色授权、非 public schema、trigger/sequence、实际权限行为及应用种子仍不在验证范围。

可复跑工具：Keystone 隔离 schema 验收（历史脚本 `check_k0_keystone_schema.py` 已删除）。在独立环境预先准备固定 SHA 的干净工作树、项目锁定依赖、Elixir/Erlang、相同 PostgreSQL 固定镜像及 K0 Python venv。以下变量仅为合成测试目录，MIX_HOME 与 HEX_HOME 的路径明确隔离；不继承生产数据库配置到编译或迁移子进程：

```bash
git -C /path/to/keystone-phoenix worktree add --detach /tmp/keystone-k0-schema-source 284fed58a37ebfcc8a01feeedb83b5e56bf11945
mkdir -p /tmp/keystone-k0-mix /tmp/keystone-k0-hex /tmp/keystone-k0-home
(
  cd /tmp/keystone-k0-schema-source
  export HOME=/tmp/keystone-k0-home MIX_HOME=/tmp/keystone-k0-mix HEX_HOME=/tmp/keystone-k0-hex MIX_ENV=test
  export HEX_CACERTS_PATH=/etc/ssl/certs/ca-certificates.crt
  mix local.hex --force
  mix local.rebar --force
  mix deps.get
  git diff --exit-code -- mix.lock
)
.baseline-venv/bin/python scripts/check_k0_keystone_schema.py \
  --source /tmp/keystone-k0-schema-source \
  --expected-sha 284fed58a37ebfcc8a01feeedb83b5e56bf11945 \
  --mix-home /tmp/keystone-k0-mix --hex-home /tmp/keystone-k0-hex \
  --output /tmp/keystone-k0-schema-catalog.json \
  --confirm-disposable-local-docker
```

需要 sudo 的专用环境追加 `--docker-sudo`，只允许新建本地 Docker fixture。新增 3 项无 Docker 单元测试（总计 20 项）验证版本集合、ledger 不一致拒绝及环境隔离。该真实运行仅结构验收，不取代 Keystone CI 或生产迁移授权。

### 实际隔离数据库角色和权限行为

在与上文相同的固定源码和 PostgreSQL 17.12 fixture 上，完成真实角色目录与 ACL 验收。Keylo 的 46 项迁移和 Keystone 的 57 项 Ecto 迁移均通过后采集。角色目录使用 read-only repeatable read 事务，独立回滚事务中的受限角色行为不读取实际应用行，不持久化任何授权。

- [Keylo 角色原始证据](fixtures/K0_KEYLO_ROLE_EVIDENCE.json)，SHA-256 `5e937f017477842c9915835e6de287ed53abd7ea7dcdc4038038b5efd937f454`。45 张表，均属 fixture 启动角色 postgres。无 public 序列。
- [Keystone 角色原始证据](fixtures/K0_KEYSTONE_ROLE_EVIDENCE.json)，SHA-256 `a48c9acbec5b577646b7d6a47f77987eef23ac62cd32a3f0d91e23d7873fff32`。39 张表、9 个序列，均属 fixture 启动角色 postgres。Elixir 1.20.4、OTP 28，本次实测工具链不替代项目正式 CI。
- 两库均只有 postgres 一个非 pg_ 预定义角色；无涉及该类角色的成员关系。当前角色等于登录角色，具有 superuser、BYPASSRLS、CREATEROLE、CREATEDB 权限。public schema 属于 pg_database_owner，PUBLIC 有 USAGE、无 CREATE；数据库默认 ACL 允许 PUBLIC CONNECT/TEMP。所有采集的 public 关系均使用默认 ACL；无额外列 ACL、无 global/public 默认 ACL 配置。两库的本次独立 fixture 不证明实际部署拥有相同角色。
- 按固定脚本创建独立 NOLOGIN、NOSUPERUSER、NOBYPASSRLS 的受限角色；目标分别为 users 与 sys_user，其他表为各自迁移 ledger。授权前 SELECT 拒绝（SQLSTATE 42501），仅明确 GRANT SELECT 后允许零行 SELECT。未授权 ledger SELECT、目标表 DELETE、public CREATE TABLE 均返回 42501；INSERT/UPDATE/DELETE/TRUNCATE 的有效表授权检查均为 false。全部为回滚事务，复核角色不存在；容器清理通过。此受限角色用于证实数据库权限机制，不是已经设计或部署的运行角色。
- 静态配置缺口已收敛为部署升级边界：Keylo 当前 Compose 模板将 `keylo_migrator` 与 `keylo_runtime` 分离，并由隔离 Compose 验收确认运行身份的实际正负授权。PostgreSQL init 脚本只对新数据卷执行，旧 `keylo_user` 数据卷的角色创建、对象所有权和授权转换仍需维护窗口内的独立证据。Keystone 的实际生产角色仍待部署方事实核查。K3 仍需设计并验证最小权限角色、清理权限与 RLS/跨租户负例。

复跑 Keylo 时在上文 schema-only 命令追加 `--role-evidence`；可追加 `--verified-binary-evidence docs/design/fixtures/K0_KEYLO_SCHEMA_CATALOG.json` 校验并复用历史真实运行二进制。Keystone 使用上文 Ecto schema 执行器追加 `--role-evidence`。必须使用全新输出文件和专用 Docker fixture。共新增一项单元测试（25/25 通过），CI scope 测试 12/12 通过。

生产角色及完整授权、routine privileges、非 public schema、未来运行角色和 RLS/租户行为仍待核查；对主键及标识符重建、历史用户/业务权限、凭据/密钥、session、事件日志逐项设计可逆映射。45 张 Keylo 表与 39 张 Keystone 表不能被解释为一一等价。生产数据冲突、数据库版本、实际行数及备份只允许另行审批的脱敏盘点。

## 3. 历史安全缺口责任

依据 [旧开发计划](https://github.com/bruceblink/Keylo/blob/673c7275b462ee6eb811790c8d6607e9fa24018a/docs/plans/KEYLO_DEVELOPMENT_PLAN.md)、[历史 OAuth 上游凭据盘点](../operations/OAUTH_CREDENTIAL_INVENTORY.md)、[Provider 密文迁移](../operations/OAUTH_PROVIDER_CREDENTIAL_MIGRATION.md) 及 [K1 向量证据](https://github.com/bruceblink/Keylo/blob/17b2c82a3b6d65f85374f020ed32e21a8c5bf6bd/docs/design/KEYLO_K1_REDIS_EVIDENCE_MATRIX.md)。

- R15：跨账户、同账户不同 access token、跨用途负向端到端专项曾获维护者明确豁免，属于未覆盖，不是通过。真实第三方身份提供商、MFA 关联浏览器和混合版本滚动部署仍缺专项证据。K1.3 变更事务绑定时重新评估，K2/K10 验证会话/滚动契约。
- R16-A/B1：已合并响应最小化及正常路径停止读写上游 token；不能宣称现有历史行或备份已删除。R16-B2 的只读及合成处置证据不授权生产盘点、上游撤销、清理、保留期限审批；K10/K11 由责任方确认维护窗口、备份恢复与可逆性。
- R16-C：统一 Keylo session/refresh 签发和撤销尚待 K2；保留 Principal、会话、MFA、凭据版本并发与过期负例。禁止使用遗留 token 路径规避新版安全限制。
- Provider 密文迁移、事务轮换和隔离逻辑备份恢复已有历史 PR 证据。实际远程 TLS、生产身份权限、维护停机、1024 条容量以及提交应答丢失注入未完成，生产 WAL/PITR/物理备份和真实恢复仍待 K10；未授权迁移或密钥退役。
- Redis 真实命令失败已有部分证据，独立 SQLx 探针已验证池耗尽超时及等待期取消；真实 HTTP 单连接池耗尽已两轮验证超时拒绝和恢复；独立新探针已五轮验证明文 startup 停滞和连接交付前 permit 后取消及同池恢复；真实 HTTP 主动断开三轮均观察到约两秒后锁等待仍存续；独立 TLS 探针完成错误 CA、TLS 拒绝不降级、握手停滞超时及同池 VerifyFull 恢复五轮；实际远程 TLS 仍未验证；独立明文 SQL 断线五轮验证客户端错误、锁释放后回滚及新连接恢复，断线后锁等待仍存在；自然热点登录三轮已观测 129 个短锁完成事件及 8 个更长事件，混合组无达到 1 ms 阈值事件；六组日志开关配对已完成 1200 请求，开启组两对长尾，无观测线程大间隔；阈值以下和精确请求归因、正确凭据断开六轮实测两个时点无新增 session/Token，较晚时点三轮保留早期成功审计；隔离 handler 标记六轮证实等待期 Drop 与数据库等待存续并存；独立取消协议实验六轮及前后阳性对照通过，受控应用窗口未观测到 CancelRequest，原 backend 恢复；单用户会话强制接管取消六轮复现旧会话撤销无替代会话和审计差异（K2），通用 SQLx COMMIT 五组配对验证不确定提交；实际 multi_session 密码登录 COMMIT 应答丢失六轮已验收，相同公开 500/无凭据响应对应零或一个已提交活跃会话对，前置成功审计均保留，未交付会话及审计语义纳入 K2；其他实际业务事务、强制接管的 COMMIT 应答丢失及 refresh rotation 未覆盖；精确连接清理时序、其他路径与策略、跨实例固定向量及 K1.2/K1.3 真实后端不确定提交仍待相应阶段；R17 出站限制及外部 TLS/SMTP 验证由相应安全边界与 K10 接续，不能宣布关闭。
- 必须先完成 K0 剩余真实证据和 K1.1 契约审查；K1.2/K1.3 才实现、执行 PostgreSQL 适配器固定向量。完整外部客户名单不可能从当前仓库静态分析证明；其未知项需在对应迁移前关闭。

## 4. 复核方法与本切片边界

读取各固定 checkout 的 `git rev-parse HEAD`、`git status --porcelain`、`git ls-files`；对跟踪源码通过 git grep 检索明确路由、刷新、会话、错误、setup/readiness、schema 和迁移关键字，读取命中文件进行分类；与已提交真实隔离聚合表名作集合匹配。没有运行真实第三方客户端、访问生产数据库或修改其他仓库。此清单的完成不等于 K0 阶段验收完成。
