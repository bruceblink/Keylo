# Keylo 数据库表清单

## 1. 范围与读法

本文按模块列出 PostgreSQL `public` schema 的候选结构。本轮本机 PostgreSQL 17.12 核对得到 112 张表和 2 个序列，表数包含 SQLx 迁移账本。清单只记录结构，不包含业务记录或凭据。迁移编号链接指向表的首次建表 SQL。后续迁移仍可修改该表。

RLS 是 PostgreSQL 行级安全策略。表中“启用且强制”表示目录中的 `relrowsecurity` 和 `relforcerowsecurity` 均为真。强制 RLS 也约束普通表所有者，超级用户和具有 `BYPASSRLS` 的角色仍可绕过。策略可能要求租户、组织或全局上下文，须结合具体迁移检查。`未启用` 不表示允许公开访问。运行身份的数据库权限、应用层授权和事务上下文仍须分别检查。

本轮候选有 81 张启用且强制 RLS 的表，31 张未启用。序列另列，不计入表数。
历史两套 Neon 隔离测试库均从 159 条迁移升级到 164 条迁移并提交成功。目录核对得到 189 条外键、175 对外键列和 84 个非内部触发器。逐项比较升级前后的合成账号、TOTP、授权和审计记录，结果一致。此证据限于当时的隔离测试库。
历史本机 PostgreSQL 17.12 的 166 条迁移全部成功。目录有 191 条外键，涉及 177 对不同来源和目标表，
共 267 个外键列位置，另有 85 个非内部触发器。此证据限于本轮本机候选。
K31-02 候选的 167 条迁移在隔离 PostgreSQL 17.12 执行成功。目录有 194 条外键，
涉及 180 对不同来源和目标表，共 271 个外键列位置，另有 87 个非内部触发器。

### 版本变化

v3.0.2 对应 153 条迁移、115 张表。v3.0.3 对应 157 条迁移、116 张表。新增迁移如下。

- [20270101000000](../../migrations/20270101000000_add_console_installation_platform_grants.sql) 创建安装者专用平台权限表，并按安装审计和撤权记录判断是否补授。
- [20270101010000](../../migrations/20270101010000_add_console_platform_ca_creation_audit.sql) 扩展平台证书策略等创建操作的审计约束。
- [20270101020000](../../migrations/20270101020000_add_console_platform_workload_creation_audit.sql) 扩展工作负载身份创建审计约束。
- [20270101030000](../../migrations/20270101030000_add_console_platform_identity_source_management.sql) 增加受管 OIDC 身份源凭据保护和审计动作约束。

后三条迁移不新增表。字典任务表在更早的迁移中由导出任务表改名，清单使用现名和首次建表迁移。

v3.0.4 基线含以下后续迁移，合计 165 条。

- [20270101040000](../../migrations/20270101040000_add_console_session_lifetime.sql) 保存管理台会话空闲截止、固定时限和登录标识。
- [20270101050000](../../migrations/20270101050000_add_console_session_policy_audit.sql) 扩展会话策略审计约束。
- [20270101060000](../../migrations/20270101060000_drop_legacy_sessions.sql) 核对过期状态后删除旧原生会话表。
- [20270101070000](../../migrations/20270101070000_drop_legacy_refresh_tokens.sql) 核对刷新会话链后删除旧刷新令牌表。
- [20270101080000](../../migrations/20270101080000_use_principal_roles.sql) 将平台角色统一到主体绑定，删除 `user_roles`。
- [20270101090000](../../migrations/20270101090000_consolidate_object_change_history.sql) 合并角色、权限和资源变更历史。
- [20270101100000](../../migrations/20270101100000_consolidate_console_dictionaries.sql) 合并平台和组织管理台字典及字典项，保留范围限制。
- [20270101110000](../../migrations/20270101110000_add_console_totp_enrollment.sql) 在管理台会话表增加加密的待绑定 TOTP 密钥、登记标识摘要、截止时间和尝试次数。迁移不新增表或序列。

K31-01 候选增加 [20270101120000](../../migrations/20270101120000_add_totp_recovery.sql)，合计 166 条。
迁移新增本人换绑和安全通知表，在用户表增加凭据版本。TOTP 变更触发器推进版本，撤销旧会话和验证证明。
已有 TOTP 账号的旧原生刷新会话在升级时撤销。新表均强制 RLS。

K31-02 候选增加 [20270101130000](../../migrations/20270101130000_add_account_email_recovery.sql)，
新增本人邮箱请求表，并在用户及邮件令牌表增加版本和验证证据。邮件令牌表启用并强制 RLS。
迁移遇到规范化邮箱碰撞时停止，须先由账号所有者分别解决地址冲突。

### 易混名称

- 用户保存人类账号，主体提供统一授权标识。平台角色分配和组织成员角色分配使用不同记录。
- 原生客户端、服务客户端和 OIDC 客户端各有用途。组织应用是目录记录，可关联 OIDC 客户端。
- 原生刷新会话、OIDC 浏览器会话和 Console 浏览器会话分别保存不同协议的状态。
- 传统字典与配置表和 Console 产品字典与参数表分别服务不同接口。统一后的管理台字典仍区分平台和组织范围。
- 通用审计、授权审计和 Console 产品审计分别记录各自操作。审计记录不能代替当前权限检查。

## 2. 表清单

### 身份与外部身份源

| 表 | 用途与边界 | 首次建表迁移 | RLS |
| --- | --- | --- | --- |
| `users` | 保存人类账号、密码摘要、启用状态和用户类别。账号与主体分开维护。 | [20260405120000](../../migrations/20260405120000_create_schema.sql) | 未启用 |
| `clients` | 保存原生客户端身份、凭据摘要及管理客户端标记。与 OIDC 客户端配置分开。 | [20260405120000](../../migrations/20260405120000_create_schema.sql) | 未启用 |
| `principals` | 统一表示用户和机器等主体，关联原始身份并提供授权使用的主体标识。 | [20260606090000](../../migrations/20260606090000_keylo_2_0_principals_resources.sql) | 未启用 |
| `external_user_mappings` | 保存外部身份与本地用户的映射，供外部登录时定位账号。 | [20260416110000](../../migrations/20260416110000_add_external_user_mappings.sql) | 未启用 |
| `user_oauth_accounts` | 保存本地用户关联的 OAuth 外部账号标识。 | [20260405120000](../../migrations/20260405120000_create_schema.sql) | 未启用 |
| `identity_sources` | 保存身份源配置、启停和身份映射策略。管理操作须保护凭据。 | [20260516100000](../../migrations/20260516100000_add_identity_sources.sql) | 未启用 |
| `oauth_providers` | 保存传统外部 OAuth 提供方配置及客户端凭据格式。 | [20260405120000](../../migrations/20260405120000_create_schema.sql) | 未启用 |
| `oauth_provider_credential_policy` | 记录传统提供方凭据存储策略，限制加密启用后的明文写入。 | [20261213160000](../../migrations/20261213160000_add_oauth_provider_credential_storage.sql) | 未启用 |
| `oidc_upstream_authorizations` | 保存上游 OIDC 登录关联的短期授权事务。 | [20260728110000](../../migrations/20260728110000_add_oidc_upstream_authorizations.sql) | 未启用 |

### 组织与授权

| 表 | 用途与边界 | 首次建表迁移 | RLS |
| --- | --- | --- | --- |
| `tenants` | 保存租户标识及租户级范围。组织属于租户。 | [20261222090000](../../migrations/20261222090000_add_default_tenant_scope.sql) | 未启用 |
| `organizations` | 保存组织及其租户归属，区分组织类型。 | [20260809090000](../../migrations/20260809090000_add_saas_organization_domain.sql) | 启用且强制 |
| `organization_memberships` | 保存主体加入组织的成员关系和状态。关系本身不授予角色。 | [20260809090000](../../migrations/20260809090000_add_saas_organization_domain.sql) | 未启用 |
| `organization_role_bindings` | 保存组织内主体的角色分配，限制角色所属组织。 | [20260809090000](../../migrations/20260809090000_add_saas_organization_domain.sql) | 未启用 |
| `departments` | 保存组织部门及父子关系，受组织和租户范围约束。 | [20261223100000](../../migrations/20261223100000_add_departments.sql) | 启用且强制 |
| `roles` | 保存角色定义、范围、可分配对象及组织所有权。 | [20260405120000](../../migrations/20260405120000_create_schema.sql) | 未启用 |
| `permissions` | 保存权限代码和说明。权限定义与角色授予分开。 | [20260405120000](../../migrations/20260405120000_create_schema.sql) | 未启用 |
| `role_permissions` | 关联角色与权限，定义角色包含的动作。 | [20260405120000](../../migrations/20260405120000_create_schema.sql) | 未启用 |
| `principal_roles` | 关联统一主体与平台角色，覆盖用户和非人类主体。组织角色仍由组织成员绑定管理。 | [20260606090000](../../migrations/20260606090000_keylo_2_0_principals_resources.sql) | 未启用 |
| `role_inheritances` | 保存平台角色继承关系，阻止继承环。 | [20261222150000](../../migrations/20261222150000_add_platform_role_inheritance.sql) | 未启用 |
| `resources` | 保存授权检查使用的资源定义和所属范围。应用目录单独保存。 | [20260606090000](../../migrations/20260606090000_keylo_2_0_principals_resources.sql) | 启用且强制 |
| `resource_permissions` | 关联资源与允许使用的权限定义。 | [20260606090000](../../migrations/20260606090000_keylo_2_0_principals_resources.sql) | 未启用 |
| `abac_policy_versions` | 保存属性访问策略的版本及生命周期，供策略评估使用。 | [20261223090000](../../migrations/20261223090000_add_abac_policy_versions.sql) | 未启用 |
| `applications` | 保存组织应用目录、状态和租户归属，可关联 OIDC 客户端。 | [20261225080000](../../migrations/20261225080000_add_applications.sql) | 启用且强制 |
| `tenant_entitlements` | 保存租户已开通的产品权益。 | [20261225100000](../../migrations/20261225100000_add_tenant_entitlements.sql) | 启用且强制 |
| `tenant_quotas` | 保存租户配额配置，供资源数量等限制检查。 | [20261225110000](../../migrations/20261225110000_add_tenant_quotas.sql) | 启用且强制 |

### 协议、会话与认证因素

| 表 | 用途与边界 | 首次建表迁移 | RLS |
| --- | --- | --- | --- |
| `refresh_sessions` | 保存原生刷新会话及撤销状态。旧原生会话和刷新令牌表已由后续迁移删除。 | [20260606100000](../../migrations/20260606100000_add_refresh_sessions.sql) | 启用且强制 |
| `refresh_session_tokens` | 保存刷新会话中的令牌轮换记录，支持重复使用检测。 | [20260606100000](../../migrations/20260606100000_add_refresh_sessions.sql) | 未启用 |
| `blacklisted_tokens` | 保存已列入黑名单的令牌记录及有效期限。 | [20260405120000](../../migrations/20260405120000_create_schema.sql) | 未启用 |
| `oidc_clients` | 保存 OIDC 客户端注册、回调地址、授权方式和应用关联。 | [20260727090000](../../migrations/20260727090000_add_oidc_clients.sql) | 启用且强制 |
| `oidc_authorization_codes` | 保存短期 OIDC 授权码及消费状态，限制重复换取。 | [20260728090000](../../migrations/20260728090000_add_oidc_authorization_codes.sql) | 未启用 |
| `oidc_browser_sessions` | 保存 OIDC 浏览器会话及其租户上下文。 | [20260728093000](../../migrations/20260728093000_add_oidc_browser_sessions.sql) | 启用且强制 |
| `oauth_authorization_transactions` | 保存 OAuth 授权事务的短期状态和到期时间。 | [20261219090000](../../migrations/20261219090000_add_oauth_authorization_transactions.sql) | 未启用 |
| `mfa_totp_credentials` | 保存用户的 TOTP 加密种子、启用状态及已验证步数。 | [20260728100000](../../migrations/20260728100000_add_mfa_credentials.sql) | 未启用 |
| `mfa_recovery_codes` | 保存多因素恢复码摘要和使用状态。 | [20260728100000](../../migrations/20260728100000_add_mfa_credentials.sql) | 未启用 |
| `mfa_recent_verifications` | 保存绑定令牌的近期多因素验证记录。 | [20260728103000](../../migrations/20260728103000_add_mfa_recent_verifications.sql) | 未启用 |
| `passkey_credentials` | 保存通行密钥凭据、公钥和使用状态。 | [20261223160000](../../migrations/20261223160000_add_passkeys.sql) | 启用且强制 |
| `passkey_challenges` | 保存通行密钥认证或登记的短期验证请求。 | [20261223160000](../../migrations/20261223160000_add_passkeys.sql) | 启用且强制 |
| `account_email_requests` | 保存本人待验证地址、会话、版本和复验期限。每账号最多一个待处理请求。 | [20270101130000](../../migrations/20270101130000_add_account_email_recovery.sql) | 启用且强制 |
| `email_verification_tokens` | 保存邮箱验证令牌摘要、地址版本、请求关联、期限和使用状态。 | [20260920100000](../../migrations/20260920100000_add_email_verification_tokens.sql) | 启用且强制 |
| `password_reset_tokens` | 保存密码重置令牌摘要、地址版本、期限和撤销状态。 | [20260921100000](../../migrations/20260921100000_add_password_reset_tokens.sql) | 启用且强制 |

### 安全状态、审计与客户支持

| 表 | 用途与边界 | 首次建表迁移 | RLS |
| --- | --- | --- | --- |
| `security_login_states` | 保存登录失败计数和锁定期限，供跨进程检查。 | [20261218090000](../../migrations/20261218090000_add_security_state_storage.sql) | 未启用 |
| `security_rate_buckets` | 保存限流键及固定时间窗口内的请求计数。 | [20261218090000](../../migrations/20261218090000_add_security_state_storage.sql) | 未启用 |
| `audit_logs` | 保存通用安全与身份操作审计事件。 | [20260405190000](../../migrations/20260405190000_add_audit_logs.sql) | 启用且强制 |
| `authorization_audit_logs` | 保存授权决策相关审计记录，与通用操作审计分开。 | [20260606090000](../../migrations/20260606090000_keylo_2_0_principals_resources.sql) | 启用且强制 |
| `customer_support_access_grants` | 保存客户支持获准访问的范围、期限和状态。 | [20260809150000](../../migrations/20260809150000_add_customer_support_access.sql) | 启用且强制 |
| `customer_support_access_grant_operations` | 保存支持访问授权允许执行的具体操作。 | [20260809150000](../../migrations/20260809150000_add_customer_support_access.sql) | 启用且强制 |
| `customer_support_audit_logs` | 记录客户支持访问及操作审计。 | [20260809150000](../../migrations/20260809150000_add_customer_support_access.sql) | 启用且强制 |
| `console_login_attempts` | 保存管理台登录尝试和相关限制状态。 | [20261227180000](../../migrations/20261227180000_add_console_login_attempts.sql) | 启用且强制 |
| `object_change_history` | 按对象类型和标识保存角色、权限及资源变更历史。资源历史保留租户范围，角色和权限历史限平台访问。 | [20270101090000](../../migrations/20270101090000_consolidate_object_change_history.sql) | 启用且强制 |

### 机器身份与证书

| 表 | 用途与边界 | 首次建表迁移 | RLS |
| --- | --- | --- | --- |
| `service_clients` | 保存服务客户端及服务身份配置，和人类账号分开。 | [20260408000000](../../migrations/20260408000000_add_service_clients.sql) | 启用且强制 |
| `device_principal_scopes` | 保存设备主体获准使用的范围。 | [20260810100000](../../migrations/20260810100000_add_machine_credentials.sql) | 启用且强制 |
| `machine_credentials` | 保存机器凭据及其状态，供机器身份认证使用。 | [20260810100000](../../migrations/20260810100000_add_machine_credentials.sql) | 启用且强制 |
| `trust_domains` | 保存平台或组织信任域及状态。 | [20261225160000](../../migrations/20261225160000_add_private_ca_core.sql) | 启用且强制 |
| `certificate_profiles` | 保存信任域下的证书签发策略及版本。 | [20261225160000](../../migrations/20261225160000_add_private_ca_core.sql) | 启用且强制 |
| `issuer_providers` | 保存签发方提供者的元数据和关联信息，不保存签发私钥。 | [20261225160000](../../migrations/20261225160000_add_private_ca_core.sql) | 启用且强制 |
| `certificate_enrollments` | 保存证书登记请求及处理状态。 | [20261225160000](../../migrations/20261225160000_add_private_ca_core.sql) | 启用且强制 |
| `certificate_orders` | 保存证书签发订单和处理进度。 | [20261225160000](../../migrations/20261225160000_add_private_ca_core.sql) | 启用且强制 |
| `issued_certificates` | 保存已签发证书的标识、有效期和状态等元数据。 | [20261225160000](../../migrations/20261225160000_add_private_ca_core.sql) | 启用且强制 |
| `certificate_revocations` | 保存证书撤销记录和原因。 | [20261225160000](../../migrations/20261225160000_add_private_ca_core.sql) | 启用且强制 |
| `machine_certificate_bindings` | 关联机器主体与证书，记录绑定和撤销状态。 | [20261225120000](../../migrations/20261225120000_add_machine_certificate_bindings.sql) | 启用且强制 |
| `machine_certificate_application_constraints` | 限制机器证书绑定可用于的应用范围。 | [20261225140000](../../migrations/20261225140000_add_machine_certificate_application_constraints.sql) | 启用且强制 |
| `machine_revocation_outbox` | 保存待发布的机器证书撤销事件。 | [20261227040000](../../migrations/20261227040000_add_machine_revocation_outbox.sql) | 启用且强制 |
| `machine_revocation_stream` | 保存已发布撤销事件的连续读取序列，避免提交顺序造成遗漏。 | [20261230120000](../../migrations/20261230120000_add_machine_revocation_stream.sql) | 启用且强制 |
| `trust_bundle_versions` | 保存信任包版本及公开信任材料的发布记录。 | [20261225130000](../../migrations/20261225130000_add_trust_bundle_versions.sql) | 启用且强制 |
| `private_ca_crl_publications` | 保存私有 CA 吊销列表发布状态和版本信息。 | [20261227030000](../../migrations/20261227030000_add_private_ca_crl_publications.sql) | 启用且强制 |
| `private_ca_renewal_signer_calls` | 保存续期签名调用标识和状态，支持失败恢复。 | [20261227010000](../../migrations/20261227010000_add_renewal_signer_call_identity.sql) | 启用且强制 |

### 私有 ACME

| 表 | 用途与边界 | 首次建表迁移 | RLS |
| --- | --- | --- | --- |
| `private_acme_accounts` | 保存私有 ACME 账号及其密钥标识和状态。 | [20261225200000](../../migrations/20261225200000_add_private_acme_state.sql) | 启用且强制 |
| `private_acme_nonces` | 保存 ACME 防重放随机值的使用状态。 | [20261225200000](../../migrations/20261225200000_add_private_acme_state.sql) | 启用且强制 |
| `private_acme_orders` | 保存 ACME 订单、状态和有效期。 | [20261225210000](../../migrations/20261225210000_add_private_acme_order_state.sql) | 启用且强制 |
| `private_acme_order_names` | 保存订单请求的标识名称。 | [20261225210000](../../migrations/20261225210000_add_private_acme_order_state.sql) | 启用且强制 |
| `private_acme_dns_grants` | 保存 DNS 验证允许的范围和期限。 | [20261225210000](../../migrations/20261225210000_add_private_acme_order_state.sql) | 启用且强制 |
| `private_acme_dns_challenges` | 保存 DNS 验证请求及处理状态。 | [20261225230000](../../migrations/20261225230000_add_private_acme_dns_challenge_state.sql) | 启用且强制 |
| `private_acme_finalize_admissions` | 保存订单最终提交的受理记录，限制重复处理。 | [20261226000000](../../migrations/20261226000000_add_private_acme_finalize_admission.sql) | 启用且强制 |
| `private_acme_signer_calls` | 保存 ACME 签名调用状态和关联标识。 | [20261226010000](../../migrations/20261226010000_add_private_acme_signer_call_state.sql) | 启用且强制 |
| `private_acme_certificates` | 保存 ACME 证书交付记录及其关联信息。 | [20261226030000](../../migrations/20261226030000_add_private_acme_certificate_delivery.sql) | 启用且强制 |
| `private_acme_certificate_revocations` | 保存通过 ACME 发起的证书撤销记录。 | [20261226040000](../../migrations/20261226040000_add_private_acme_certificate_revocations.sql) | 启用且强制 |

### 传统业务目录与通知

| 表 | 用途与边界 | 首次建表迁移 | RLS |
| --- | --- | --- | --- |
| `dictionary_types` | 保存传统字典类型及范围。 | [20261223120000](../../migrations/20261223120000_add_global_dictionaries.sql) | 启用且强制 |
| `dictionary_data` | 保存传统字典类型下的字典项。 | [20261223120000](../../migrations/20261223120000_add_global_dictionaries.sql) | 启用且强制 |
| `config_entries` | 保存有类型的配置项及组织范围。 | [20261223130000](../../migrations/20261223130000_add_config_entries.sql) | 启用且强制 |
| `posts` | 保存业务帖子及组织归属。 | [20261223110000](../../migrations/20261223110000_add_posts.sql) | 启用且强制 |
| `notices` | 保存通知公告内容和发布状态。 | [20261223141000](../../migrations/20261223141000_add_notices_and_user_notifications.sql) | 启用且强制 |
| `user_notifications` | 保存用户通知关系及本人读取状态。 | [20261223141000](../../migrations/20261223141000_add_notices_and_user_notifications.sql) | 启用且强制 |
| `platform_files` | 保存传统平台文件的元数据与访问范围。 | [20261223150000](../../migrations/20261223150000_add_platform_files.sql) | 启用且强制 |

### 管理台会话与操作

| 表 | 用途与边界 | 首次建表迁移 | RLS |
| --- | --- | --- | --- |
| `console_browser_sessions` | 保存管理台浏览器会话、选定组织和固定的空闲及绝对时限。仅活动请求延长空闲时限。 | [20261227070000](../../migrations/20261227070000_add_console_installation.sql) | 启用且强制 |
| `console_totp_rebindings` | 每个账号最多保存一条短期换绑登记，包含密钥密文、浏览器绑定摘要、凭据版本和尝试次数。 | [20270101120000](../../migrations/20270101120000_add_totp_recovery.sql) | 启用且强制 |
| `console_account_security_notifications` | 保存本人验证器安全事件和时间。本人可读，全局服务上下文可写。 | [20270101120000](../../migrations/20270101120000_add_totp_recovery.sql) | 启用且强制 |
| `console_browser_verifications` | 保存短期登录或敏感操作验证请求。 | [20261227080000](../../migrations/20261227080000_add_console_session_verification.sql) | 启用且强制 |
| `console_step_up_proofs` | 保存绑定会话和操作的短期一次性验证证明。 | [20261227080000](../../migrations/20261227080000_add_console_session_verification.sql) | 启用且强制 |
| `console_installation_platform_grants` | 保存经安装证据确认的个人平台专用权限，不参与角色继承。 | [20270101000000](../../migrations/20270101000000_add_console_installation_platform_grants.sql) | 未启用 |
| `console_organization_invitations` | 保存组织邀请、凭据摘要和接受状态。 | [20261227100000](../../migrations/20261227100000_add_console_organization_invitations.sql) | 启用且强制 |
| `console_organization_operations` | 保存组织写操作的幂等信息和可查询回执，也承载平台操作记录。 | [20261227090000](../../migrations/20261227090000_add_console_organization_operations.sql) | 启用且强制 |
| `console_organization_audit_events` | 保存产品管理操作审计事件，包含组织范围。 | [20261227090000](../../migrations/20261227090000_add_console_organization_operations.sql) | 启用且强制 |
| `console_platform_audit_events` | 保存平台产品管理操作审计事件。 | [20261227110000](../../migrations/20261227110000_add_console_business_foundation.sql) | 启用且强制 |
| `console_inbox_messages` | 保存管理台收件箱消息及接收状态。 | [20261228050000](../../migrations/20261228050000_add_console_inbox.sql) | 启用且强制 |
| `console_inbox_delivery_observations` | 保存收件箱投递观察记录，供健康统计使用。 | [20261229010000](../../migrations/20261229010000_add_console_inbox_delivery_observations.sql) | 启用且强制 |
| `console_files` | 保存组织管理台文件元数据及文件内容。 | [20261227140000](../../migrations/20261227140000_add_console_files.sql) | 启用且强制 |
| `console_dictionary_jobs` | 保存组织字典导入和导出任务、状态及结果。原表名为 console_export_jobs。 | [20261227150000](../../migrations/20261227150000_add_console_export_jobs.sql) | 启用且强制 |
| `console_approval_workflows` | 保存组织公告审批流程的草稿和当前版本引用。 | [20261227170000](../../migrations/20261227170000_add_console_approvals.sql) | 启用且强制 |
| `console_approval_workflow_versions` | 保存已发布的审批流程版本和审核人。 | [20261227170000](../../migrations/20261227170000_add_console_approvals.sql) | 启用且强制 |
| `console_approval_requests` | 保存公告审批请求、决定及执行结果。 | [20261227170000](../../migrations/20261227170000_add_console_approvals.sql) | 启用且强制 |

### 管理台业务配置

| 表 | 用途与边界 | 首次建表迁移 | RLS |
| --- | --- | --- | --- |
| `console_dictionaries` | 保存平台和组织字典定义及状态。范围类型和标识区分平台与组织。 | [20270101100000](../../migrations/20270101100000_consolidate_console_dictionaries.sql) | 启用且强制 |
| `console_dictionary_items` | 保存字典项及顺序，限定在对应范围的字典内。 | [20270101100000](../../migrations/20270101100000_consolidate_console_dictionaries.sql) | 启用且强制 |
| `console_platform_parameters` | 保存平台参数定义、类型和值。 | [20261227120000](../../migrations/20261227120000_add_console_parameters.sql) | 启用且强制 |
| `console_organization_parameter_values` | 保存组织允许覆盖的平台参数值。 | [20261227120000](../../migrations/20261227120000_add_console_parameters.sql) | 启用且强制 |
| `console_platform_announcements` | 保存平台公告及发布状态。 | [20261227130000](../../migrations/20261227130000_add_console_announcements.sql) | 启用且强制 |
| `console_organization_announcements` | 保存组织公告及发布状态，审批流程单独记录。 | [20261227130000](../../migrations/20261227130000_add_console_announcements.sql) | 启用且强制 |

### 后台任务与数据库管理

| 表 | 用途与边界 | 首次建表迁移 | RLS |
| --- | --- | --- | --- |
| `scheduler_task_catalog` | 保存后台任务类型和执行配置目录。 | [20261224080000](../../migrations/20261224080000_add_scheduler_task_catalog.sql) | 启用且强制 |
| `scheduler_tasks` | 保存待执行及已处理的后台任务实例。 | [20261224080000](../../migrations/20261224080000_add_scheduler_task_catalog.sql) | 启用且强制 |
| `scheduler_claims` | 保存任务领取锁和处理期限，协调执行者。 | [20261224090000](../../migrations/20261224090000_add_scheduler_claims.sql) | 启用且强制 |
| `scheduler_task_effects` | 保存任务执行效果及去重记录。 | [20261224100000](../../migrations/20261224100000_add_scheduler_effects.sql) | 启用且强制 |
| `_sqlx_migrations` | 由 SQLx 维护迁移版本、校验和与执行结果，不存放业务数据。 | SQLx 自动创建 | 未启用 |
| `system_settings` | 保存系统级设置、安装完成标记和管理台会话安全策略。 | [20260516113000](../../migrations/20260516113000_add_system_settings.sql) | 未启用 |

## 3. 序列

| 序列 | 用途 | 创建来源 |
| --- | --- | --- |
| `machine_revocation_outbox_id_seq` | 为撤销待发布记录生成标识。 | [20261227040000](../../migrations/20261227040000_add_machine_revocation_outbox.sql) 中的 identity 列 |
| `machine_revocation_stream_id_seq` | 为撤销发布流生成连续读取序列。 | [20261230120000](../../migrations/20261230120000_add_machine_revocation_stream.sql) 中的 identity 列 |

## 4. 复核方法

在获准的隔离数据库中执行以下只读结构查询。第一条按对象类型列出表和序列。第二条核对迁移账本。第三条检查外键目标和约束定义。查询不读取业务表内容。

```sql
SELECT c.relname AS name, c.relkind AS kind,
       c.relrowsecurity AS rls, c.relforcerowsecurity AS forced
FROM pg_class AS c
JOIN pg_namespace AS n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'S')
ORDER BY c.relkind, c.relname;

SELECT version, description, success
FROM public._sqlx_migrations
ORDER BY version;

SELECT con.conrelid::regclass AS source_table,
       con.confrelid::regclass AS target_table,
       con.conname, pg_get_constraintdef(con.oid) AS definition
FROM pg_constraint AS con
JOIN pg_namespace AS n ON n.oid = con.connamespace
WHERE n.nspname = 'public' AND con.contype = 'f'
ORDER BY con.conrelid::regclass::text, con.conname;
```

将第一条查询中 `r` 和 `p` 的数量与表清单比较，将 `S` 单独计数。迁移账本须全部成功，并与对应版本的迁移文件核对。外键和触发器须结合迁移定义审查。仅有 RLS 标记不能证明策略正确。

运行权限、策略和迁移顺序的检查见[数据库整合设计](05-database-consolidation.md)。产品职责见[产品领域设计](02-keylo-product-domains.md)。
