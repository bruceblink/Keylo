# 数据表精简与退役评估

## 范围与结论

本评估对应 Keylo `2829cda12057eaf1c3a5f6d3f4ce4732afd89ef1`。表清单及用途见[数据库表清单](04-database-table-inventory.md)。
范围包括现存表的运行入口、迁移、外键、触发器、后台处理及审计边界。测试库目录列出 116 张表和 2 个序列，外键目录有 194 条约束、180 个引用表对，非内部触发器有 85 个。目录只证明该测试库的结构，不能证明生产数据量或调用频率。

在上述评估基线，可以直接删除的表为 **0 张**。原方案按条件全部成立计算，最多减少 **7 张**表，分别为 1、1、1、2、2 张。此数是方案上限，尚未验证部署数据或迁移结果。六张安全状态迁移记录表已经由 `20261229120000_drop_legacy_state_migration_journals.sql` 删除，不计入可减少数量。序列不计为表。

本轮已确认无外部调用，已实现 P1–P5。下文保留原评估依据。当前实现、升级条件和回退要求见
「本轮实施与验收」。原评估末尾的未验证说明适用于当时基线。

| 优先级 | 候选 | 条件成立后的净减少 | 建议 |
| --- | --- | ---: | --- |
| P1 | `sessions` | 1 | 核查旧函数和外部调用后退役 |
| P2 | `refresh_tokens` | 1 | 先停止旧表写入，再等待兼容窗口结束 |
| P3 | `user_roles` | 1 | 平台角色绑定迁至 `principal_roles` 后评估删除 |
| P4 | `role_change_history`、`permission_change_history`、`resource_change_history` | 2 | 可选合并为一张带对象类型的历史表 |
| P5 | 四张 Console 字典表 | 2 | 可选合并为两张带范围的表，改造成本较高 |
| 保留 | 其余表 | 0 | 先解决职责、数据及约束差异，再另行评估 |

## P1 旧会话

`sessions` 的读写集中在 [src/db/mod.rs](../../src/db/mod.rs) 的 `create_session`、`revoke_session`、`get_user_sessions`。在当前仓库的 Rust 运行代码中，未找到这些函数的其他调用。名称相同的 Console `sessions::create_session` 属于另一个模块。`sessions` 引用 `users`，目录中无入向外键，但有 `set_user_tenant_scope` 触发器。见 `20260405120000_create_schema.sql` 和 `20261222120000_add_tenant_scope_to_sessions_and_audit.sql`。

先核查作为库使用的消费者、运维脚本、旧版本实例和保留期限。确认没有仍需读取的记录或外部调用后，先删除旧函数及其导出，测试登录、撤销和审计，再通过新迁移删除表及其附属对象。若发现调用，先迁移到符合该调用方语义的会话存储。无法确认时保留。

## P2 刷新令牌兼容

`refresh_tokens` 仍有实际读写。`src/handlers/auth.rs` 的管理客户端令牌签发仍调用 `create_refresh_token`，客户端密钥轮换和停用会撤销该表记录。刷新处理先查询 `refresh_sessions`，找不到时在兼容路径调用 `consume_refresh_token`，随后创建新会话。退出也会尝试撤销旧令牌。`refresh_session_tokens` 引用 `refresh_sessions`，用于令牌轮换和重复使用检测。见 `src/db/refresh_session.rs` 和 `20260606100000_add_refresh_sessions.sql`。

先确定所有签发入口都能建立对应的刷新会话。以双写数据核对、轮换、重放、撤销及密钥轮换测试确认新路径。随后停止写入 `refresh_tokens`，保留旧读取直到最后一枚旧令牌到期，并核对所有实例已升级。确认无未过期旧令牌和恢复需求后，删除兼容分支和表，净减 1 张。`blacklisted_tokens` 仍被访问令牌鉴权、注销和管理接口使用，不能随之删除。

## P3 平台角色绑定

`user_roles` 与 `principal_roles` 对平台用户角色存在双写和联合读取。`src/db/rbac.rs` 的角色授予、撤销及权限查询和 `src/db/principal.rs` 的同步函数均使用这些表。`organization_role_bindings` 关联组织成员、主体、角色和组织，承担组织内授权，继续独立保留。

`user_roles` 有角色归属检查触发器和安装授权撤销触发器。`20261227230000_add_console_owned_organization_roles.sql` 区分平台与组织角色，`20270101000000_add_console_installation_platform_grants.sql` 的安装授权依赖原始管理员绑定及撤权事件。迁移前须逐项核对用户与主体映射、重复绑定、平台角色继承、最后管理员保护、安装授权撤销及审计。先把所有读取、写入和数据库触发器迁到统一的主体绑定，比较新旧有效权限，确认组织绑定仍隔离，再停旧写。全部消费者迁移后才可删除 `user_roles`，净减 1 张。无法证明安装授权撤销等价时保留双表。

## P4 变更历史合并

`role_change_history`、`permission_change_history`、`resource_change_history` 的列结构相同，区别是对象 ID 分别为 `role_id`、`permission_id`、`resource_id`。三个建表迁移分别为 `20260731130000_add_role_change_history.sql`、`20260731140000_add_permission_change_history.sql` 和 `20260731150000_add_resource_change_history.sql`。三表均保存版本、操作者、原因、变更前后 JSON 快照和时间，按对象 ID 与版本唯一。测试库目录中三表无入向或出向外键、无触发器，行级安全未启用。

`src/db/rbac.rs` 的历史创建、列表和按版本读取函数分别操作角色与权限历史。`src/db/resource.rs` 对资源历史执行同类操作，带范围的读取还关联 `resources` 检查组织。历史快照用于恢复，角色、权限与资源各自使用类型化反序列化和恢复逻辑。

可合为一张历史表，净减 2 张。增加对象类型和统一对象 ID，保留原记录 ID、版本、时间、操作者、原因及完整前后快照。以对象类型、对象 ID、版本建立唯一约束，保留按对象和版本倒序查询的索引。迁移前检查旧记录 ID 是否跨表重复，必要时以类型和记录 ID 组成主键。按类型校验快照并分派恢复，保留版本冲突检查。资源历史继续核验资源归属和组织权限，明确资源删除后的历史访问规则。禁止让角色或权限查询读到资源历史。

回填后逐类核对数量、唯一性和快照内容，验证旧接口的分页、按版本读取、权限拒绝及恢复结果。双读核对并切换写入后保留旧表，待回退窗口结束再删除。保留历史的期限由审计要求决定，不能因合表而清空。

## P5 Console 数据域

`console_platform_dictionaries`、`console_platform_dictionary_items` 与 `console_organization_dictionaries`、`console_organization_dictionary_items` 分别存平台和组织字典。`src/keylo_console/dictionary_store.rs` 对两组表分别读写。`20261227111000_add_console_dictionaries.sql` 定义平台全局范围、组织复合外键、顺序与值唯一约束以及强制行级安全策略。

可选方案将两张字典表合为一张，两个明细表合为一张，净减 2 张。合并须引入明确的范围字段和稳定标识。平台代码唯一，组织代码在所属组织内唯一。明细必须引用同一范围的字典，并分别保证位置和值唯一。平台访问需显式全局范围，组织访问须同时匹配租户和组织。迁移 `dictionary_store.rs`、字典删除、任务引用及所有查询，验证跨组织同名代码、并发版本冲突、跨范围拒绝和回退。无法保留上述约束时保留四张表。

`dictionary_types`、`dictionary_data` 仍由 `src/db/dictionary.rs` 和 `src/routes/dictionary.rs` 提供平台接口。旧模型含标识、状态、默认值及软删除，Console 模型使用代码和位置。若计划统一这两张表，须先迁移接口语义、身份和数据，验证消费者后退役其中一组。该额外方案不计入上表的 7 张。优先复用校验和查询代码，避免提前改表。

`console_platform_announcements` 和 `console_organization_announcements` 共享部分业务概念，但收件记录引用两者，组织公告还被 `console_approval_requests` 引用。`console_platform_parameters` 是默认目录，`console_organization_parameter_values` 保存覆盖及版本，见 `src/keylo_console/parameter_store.rs`。这些表先复用代码，暂不合表。`notices`、`user_notifications` 和 `posts` 仍有独立路由及读写，见 `src/db/notice.rs`、`src/db/post.rs` 和 `src/startup.rs`。退役须确认旧消费者及保留要求，当前不计减少数。

## 本轮实施与验收

| 阶段 | 当前实现 | 升级与验收条件 |
| --- | --- | --- |
| P1 | `20270101060000` 删除旧 `sessions`，移除无运行调用的旧数据库函数。保留 OIDC 浏览器会话仍使用的触发器函数。 | 未过期旧会话存在时停止迁移。停旧实例，等待到期后重试。核对新刷新会话、OIDC 和 Console 会话。 |
| P2 | `20270101070000` 删除 `refresh_tokens`。签发只写 `refresh_sessions` 和 `refresh_session_tokens`。刷新及退出只使用新链。 | 旧有效记录须能按令牌 ID、摘要、客户端和主体映射到新链。旧记录已撤销或过期且关联新会话仍有效时停止。核查冲突并撤销对应会话，或等待到期。验证轮换、重放、停用和密钥轮换。 |
| P3 | `20270101080000` 将平台角色绑定统一到 `principal_roles`，删除 `user_roles`。组织角色继续使用组织绑定。 | 核查主体映射、角色范围、安装授权和撤权。验证有效权限、最后管理员保护、撤权后访问和账户停用。不得根据旧审计恢复已撤销授权。 |
| P4 | `20270101090000` 合并为 `object_change_history`，按对象类型区分角色、权限和资源。 | 核对原记录 ID、对象、版本、时间、操作者及前后快照。验证按类型恢复、版本冲突和资源租户隔离。 |
| P5 | `20270101100000` 合并为 `console_dictionaries` 和 `console_dictionary_items`。 | 核对平台和组织范围、软删除、版本、明细顺序和值。验证跨组织同名代码、唯一约束、复合外键和行级安全。 |

本轮两套 Neon 测试库均从 159 条迁移升级至 164 条，19 组数据一致。升级后目录为 109 张表和 2 个序列。
K2、K3、K4、旧会话退役及两类恢复演练共 21 项通过。本地全新安装后的真实 TOTP、OIDC 授权码及
UserInfo 联调通过。该证据覆盖测试库和本地环境，生产数据及部署仍须单独核验。

迁移使用 SQLx 事务和迁移账本。升级前停止旧实例和后台写入，备份数据库及匹配的密钥和配置。
按[部署手册](../operations/DEPLOYMENT.md)执行迁移，并在独立数据库核对迁移前后的账号、授权和审计。
迁移检查失败时保留数据库及错误信息，核查冲突记录。禁止手工恢复旧权限或从旧令牌重建会话。
迁移后重新启动旧实例会访问已删除的表。回退须先停止写入，评估升级后的业务和撤权变化，
再用已验证的备份恢复匹配的数据库、程序和配置。恢复会丢失备份之后的写入，须先制定处理方案。

## 应保留的边界

- **安全状态。** `security_rate_buckets` 保存限流计数，`security_login_states` 保存失败次数、锁定及凭据版本。`src/db/security_state/rate.rs`、`login.rs`、`lock.rs` 执行各自的并发更新，`maintenance.rs` 和 `src/security_state_cleanup.rs` 清理过期记录。合表会引入不同的键、过期和锁定语义。已删除的迁移批次与明细不承担运行时状态，禁止重复计算。
- **不同会话。** `console_browser_sessions`、`console_browser_verifications`、`console_step_up_proofs` 分别保存 Console 会话、登录验证请求和敏感操作验证证明。后两者绑定会话或用户，使用一次性验证及过期检查。`oidc_browser_sessions` 服务 OIDC 浏览器登录，`oidc_authorization_codes` 保存授权码，`refresh_sessions` 与 `refresh_session_tokens` 服务原生刷新。`mfa_totp_credentials`、`mfa_recovery_codes`、`mfa_recent_verifications` 和 `passkey_credentials`、`passkey_challenges` 分别保存认证材料或短期验证状态。见 `src/keylo_console/verification.rs`、`step_up.rs`、`src/db/oidc/browser.rs`、`src/db/mfa.rs` 和 `src/db/passkey.rs`。可复用过期清理代码，不能合并凭据有效性和用途检查。
- **身份与资源。** `users` 是人类账号，`principals` 统一人类和服务主体。`clients`、`service_clients`、`oidc_clients` 分别服务现有管理客户端、服务主体和 OIDC 客户端，仍有各自入口。`identity_sources` 与 `oauth_providers` 分别用于身份源和 OAuth 提供方，后者还涉及 `oauth_provider_credential_policy` 与 `src/db/oauth_provider_migration.rs` 的凭据迁移。不能凭名称合并。`applications` 关联组织和 OIDC 客户端，`machine_credentials`、`machine_certificate_bindings`、`machine_certificate_application_constraints` 和 `device_principal_scopes` 保存不同的机器身份约束。
- **租户与组织。** `tenants` 是隔离范围，`organizations` 属于租户，`organization_memberships` 与 `organization_role_bindings` 分别保存成员关系和组织内角色。`tenant_entitlements` 与 `tenant_quotas` 分别控制功能和配额。大量表使用组织与租户复合外键及行级安全策略，见 `20261222090000_add_default_tenant_scope.sql` 至 `20261222140000_enable_tenant_rls.sql` 和 `src/db/organization.rs`。不要因当前部署只有一个组织就合并。
- **证书与 ACME。** `trust_domains`、`certificate_profiles`、`issuer_providers` 分别定义信任范围、签发策略和签发方。`certificate_enrollments`、`certificate_orders`、`issued_certificates`、`certificate_revocations` 保留申请、订单、证书和撤销记录，存在限制删除的外键和生命周期触发器。`private_acme_accounts`、`private_acme_nonces`、`private_acme_orders`、`private_acme_order_names`、`private_acme_dns_challenges`、`private_acme_dns_grants` 保存协议状态。`private_acme_finalize_admissions`、`private_acme_signer_calls`、`private_acme_certificates`、`private_acme_certificate_revocations` 保留签发准入、签名调用、交付与撤销证据。`private_ca_renewal_signer_calls` 支持续签恢复，`private_ca_crl_publications` 保存发布结果。见 `20261225160000_add_private_ca_core.sql`、`20261225200000_add_private_acme_state.sql` 至 `20261226040000_add_private_acme_certificate_revocations.sql` 和 `src/db/private_acme_signer_call.rs`。后台签发及撤销恢复完成前不得合表。`machine_revocation_outbox` 与 `machine_revocation_stream` 分别负责事务内记录和可重试发布，见 `20261227040000_add_machine_revocation_outbox.sql` 与 `src/machine_revocation_outbox.rs`。
- **任务处理。** `scheduler_task_catalog`、`scheduler_tasks`、`scheduler_claims`、`scheduler_task_effects` 分别保存任务定义、任务、领取期限及执行结果。`src/db/scheduler_worker.rs` 使用处理期限和防止旧任务执行者写回的编号。`console_dictionary_jobs` 另存用户任务和结果，关联 `console_files`。保留重试、并发控制及结果下载所需记录，按任务类型复用执行代码。

## 审计与保留

`audit_logs`、`authorization_audit_logs`、`customer_support_audit_logs` 和两张 `console_*_audit_events` 的记录范围不同。`src/db/mod.rs`、`src/db/principal.rs`、`src/db/customer_support.rs` 和 `src/keylo_console/audit.rs` 均有写入或查询。`src/startup.rs` 启动阶段按配置清理前两类审计；不能据此推定 Console、客户支持、证书记录采用相同期限。

`console_organization_operations` 保存操作回执，关联平台或组织审计事件。`20261227090000_add_console_organization_operations.sql` 和 `20261227110000_add_console_business_foundation.sql` 定义双向引用及范围约束。操作回执过期不代表审计可删除。先由责任方确定各类记录的保留、导出、冻结和恢复要求，再设计按范围归档及清理顺序。不得用级联删除绕过审计与回执关联。当前未核实生产留存要求和真实数据量。

## 实施、验证与回退

1. 先核对运行入口、外部消费者、部署版本和保留要求。按表检查数据量、最后写入时间、入向外键、触发器及策略。没有调用证据时仍须检查动态 SQL、任务、数据库函数及库调用方。仅在获准的隔离库读取必要统计。
2. 每项单独实施。先增加目标结构和迁移检查，回填并核对主键、范围、权限、版本及审计。过渡期保留旧数据，切换读写后验证新旧结果。先停旧写，再按兼容期退役。已共享的迁移文件保持不变，使用更高版本迁移。
3. 验证 PostgreSQL 空库及 3.0.2 原库升级，覆盖管理员和 TOTP 保留、用户与机器权限、跨租户拒绝、令牌轮换与重放、会话撤销、审计查询、证书撤销和后台重试。对每个受影响表核对外键、触发器、强制行级安全及运行角色权限。运行 `cargo test --workspace` 和项目对应集成测试，保存迁移前后目录与结果。
4. 回退前核对旧程序能否读取新结构。保留原库备份、迁移账本、密钥及对应镜像，在隔离环境验证恢复。已发生新写入时先评估数据差异，禁止直接降级迁移或删除新记录。迁移失败保留现场，修复后按项目流程重试。

本次只完成源码和测试库目录的静态核对。未执行合并迁移、生产消费者调查、数据量采样或恢复演练。上述数量须在各项验证通过后重新核算。
