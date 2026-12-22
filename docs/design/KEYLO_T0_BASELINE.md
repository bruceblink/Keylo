# Keylo T0 安全架构与可复现基线

## 术语和命名规则

| Term | 中文 | 职责 | 排除项 |
| --- | --- | --- | --- |
| IAM | 身份与访问管理 | 管理主体、认证、会话和访问策略 | 不负责 CA 私钥管理或业务服务内部授权实现 |
| Principal | 主体 | 表示人类、服务、设备或客户端的稳定身份 | 不等同于一次性证书、令牌或浏览器会话 |
| PEP | 策略执行点 | 在请求入口执行认证后的访问检查 | 不以页面隐藏代替入口检查 |
| PDP | 策略决策点 | 根据主体、资源、操作和范围计算访问结果 | 不接受调用方自报的可信属性 |
| Trust boundary | 信任边界 | 定义网络、凭据、数据库和任务之间的信任转换位置 | 不表示边界内的所有输入都已验证 |
| Proxy headers | 代理转发头 | 由受控代理传递客户端网络信息的 HTTP 头 | 普通客户端提供的头不能改变身份或安全决策 |
| Secret / key | 密文凭据 / 密钥材料 | 用于认证、加密或签名的敏感输入 | 不进入日志、响应、指标或普通审计明细 |

命名规则：固定协议名使用 HTTP、TLS、mTLS、OAuth、OIDC、JWT、PKI、CA、PEP 和 PDP。使用 `Principal` 表示稳定主体，使用 `tenant_id` 表示数据库映射得到的租户标识，使用 `operation_id` 表示接口登记标识。源码标识符保持原样。

日期：2026-12-21。源码基线提交：`ebbd2d60b7c422ab556530804ee0e9b301a33758`。该 SHA 用于说明 T0 源码起点，不包含本次 listener 改动；当前 T1.1/T1.2 验收以主线后续提交及本文列出的实际测试结果为准。状态：T0 设计与证据切片已记录；T1.1 已接入 TLS listener 并完成核心握手验收；T1.2 已把 Keylo/OIDC client-secret rotation、platform machine API-key rotation/revocation、JWT signing-key rotate/retire/rollback、platform service-secret rotation、管理员 password reset、identity-source update、OAuth provider update/delete、管理员 verify-email 以及管理员 identity unlink 接入最小人类管理员边界，既有十四项 credential/security-state 隔离 Docker PostgreSQL 17 + Mailpit 专项已完成；OAuth provider delete 专项已完成本地 Docker 验收；全局 config entry create/update/deactivate/delete/cache refresh 已完成代码接入并通过本地 Docker 验收；全局 dictionary type/data create/update/deactivate/delete/cache refresh 已完成代码接入并通过本地 Docker 验收；platform file import/delete 已完成代码接入并通过本地 Docker 验收；customer-support grant create/revoke 已完成代码接入并通过本地 Docker 验收（`customer_support_grant_mutations_require_human_recent_factor` 1/1、`customer_support_grant_context_rejects_other_organization` 1/1）；RBAC 14 个角色、权限和绑定写操作已完成代码接入并通过本地 Docker 验收（`test_rbac_role_mutations_require_human_recent_factor_and_audit_actor` 1/1、`test_rbac_role_permission_binding_requires_human_recent_factor` 1/1）；scheduler enqueue/cancel 已完成代码接入并通过本地 Docker 验收（`scheduler_enqueue_requires_human_recent_factor_and_is_idempotent` 1/1、`scheduler_cancel_requires_human_recent_factor_and_audits_actor` 1/1）；platform notice create/update/delete/publish/archive 已完成代码接入并通过本地 Docker 验收（`notice_mutations_require_human_recent_factor_and_audit_actor` 1/1）；admin user update/delete 已完成代码接入并通过本地 Docker 验收（`user_update_delete_require_human_recent_factor_and_audit_actor` 1/1）；admin user create/provision 已完成代码接入并通过本地 Docker 验收（`user_create_and_provision_require_human_recent_factor_and_audit_actor` 1/1）；独立 mTLS listener、VerifiedPeerContext 和严格 URI SAN candidate 解析已实现并通过 Rust 验收；mTLS 业务路由接入、CA 和 PKI 仍未实现。

## 1. 范围和证据边界

本文只整理当前源码中的安全入口、数据流和已存在的保护措施。本文不授予生产访问权限，不声明新协议已经支持，也不替代实际互操作验收。证据来自源码、现有 Rust 测试、隔离 Docker Compose 验收和当前部署文档。未执行生产网络、生产凭据、外部 CA、真实代理或真实工作负载身份测试。

T0 的当前目标是冻结威胁模型、依赖审查范围、可复现测量环境和最小安全不变量。T1.1 在验证配置后将 Rustls `ServerConfig` 接入公开 TLS listener；`TLS_ENABLED=false` 保留原有 HTTP listener 和默认端口。独立 `MtlsListener` 仅作为未挂载的传输边界；未完成的 RootCertStore 加载、CA/PKI 生命周期、撤销传播和业务授权能力不得写入 Discovery、API 参考、部署能力清单或 Release 说明。

## 2. 当前系统入口盘点

| 领域 | 当前源码事实 | 已有保护 | 仍需在 T0/T1 明确的边界 |
| --- | --- | --- | --- |
| Listener | `src/main.rs` 在关闭 TLS 时使用 `tokio::net::TcpListener` 绑定 `SERVER_ADDR`/`SERVER_PORT`；启用 TLS 时使用 `TlsListener`，可由 `TLS_ADDR`/`TLS_PORT` 独立覆盖地址和端口，并交给 `axum::serve`。独立 `MtlsListener` 读取 `MTLS_*` 配置并要求 Rustls 客户端证书，但当前不由启动流程挂载。`VerifiedPeerContext` 在已完成握手后记录远端地址、证书链长度、leaf DER 摘要和 verifier 已完成验证的事实。 | 启动时先解析配置并检查数据库、Redis 和模式依赖；生产配置失败时退出。TLS 配置模块在关闭时不读取证书路径。启用 TLS 后先完成 TLS 1.3 握手，明文和错误握手连接被拒绝，失败后继续接受连接；mTLS 边界在独立 Rust 测试中验证合法双向握手和无证书/错误 CA/错误 EKU 拒绝；VerifiedPeerContext 测试验证摘要稳定、不同 leaf 摘要不同和握手未完成时拒绝；默认 HTTP 路径保持不变。 | 证书轮换、可信代理、业务 PeerContext 约束、RootCertStore 加载、CA/PKI、撤销传播、连接缓存/排空和业务路由接入仍未完成；machine identity state、trust bundle version metadata 和租户/应用约束的服务层检查已完成；完整错误主机名、过期、未知链、并发和热加载负例仍需独立验收。 |
| Human admin boundary | `/v1/auth/token` 生成 `principal_type=user` 的人类 token；`/v1/admin/token` 生成 `principal_type=client` 的机器管理 token。Keylo client-secret rotation、platform OIDC client-secret rotation、platform machine API-key rotation/revocation、JWT signing-key rotate/retire/rollback、platform service-secret rotation、管理员 password reset、identity-source update、OAuth provider update/delete、管理员 verify-email 以及管理员 identity unlink 仅要求当前有效的 internal employee 平台管理员用户及绑定 token 的近期 TOTP/Passkey（已启用时）。 | 机器管理 token 调用十四个高风险 credential/security-state 操作默认拒绝；十四个 credential/security-state human-bound handler 的审计使用签发 token 的 user Principal；另有五个 config-entry mutation handler、九个 dictionary mutation handler 和两个 file mutation handler。机器 API key create/list、device 管理、identity source create/get/list/discover/links/unlink 和 OAuth provider create/get/list 继续使用原有 generic admin middleware；OAuth provider delete 使用独立人类管理员路由；全局 config entry create/update/deactivate/delete/cache refresh 使用独立人类管理员路由，Docker 专项已通过本地验收；全局 dictionary type/data create/update/deactivate/delete/cache refresh 使用独立人类管理员路由，Docker 专项已通过本地验收；platform file import/delete 使用独立人类管理员路由，Docker 专项已通过本地验收；customer-support grant create/revoke 使用独立人类管理员路由，Docker 专项已通过本地验收；不能据此声明完整人类控制平面。十四项隔离 Docker PostgreSQL 17 + Mailpit HTTP 专项已通过，其中 `test_admin_verify_email_requires_human_recent_factor` 1/1 覆盖 machine 403、human no-factor/recent TOTP、email_verified 和 audit actor，`test_admin_identity_unlink_requires_human_recent_factor_and_preserves_last_login` 1/1 覆盖 machine 403、human no-factor/recent TOTP、external mapping/session revoke、audit actor 和 last-login guard。OAuth provider delete 的 `test_delete_oauth_provider_requires_human_recent_factor_and_cascades_linked_accounts` 1/1 已通过，覆盖 machine 403、human no-factor/recent TOTP、删除响应、audit actor 和 linked OAuth account 级联断言。全局 config entry mutation 的 `test_admin_config_entry_create_update_requires_human_recent_factor` 1/1 和 `test_admin_config_entry_cache_deactivate_delete_require_human_recent_factor` 1/1 已通过，覆盖 machine 403、human no-factor/recent TOTP、版本冲突、缓存刷新、停用、删除和 audit actor。 K4 registry 11/11、source inventory 2/2、registry validation 3/3、RBAC permission unit 10/10，容器已清理。 | 真实浏览器、真实 Passkey、其它高风险操作、职责分离、恢复审计和 CA 高权限路径仍需独立切片和验收。 |
RBAC 写操作边界：14 个角色、权限和绑定写操作使用独立 `human_admin_rbac_routes`；两个 HTTP 回归测试已添加，Docker PostgreSQL 17 + Mailpit 专项待验收。

scheduler 写操作边界：enqueue/cancel 使用独立 `human_admin_scheduler_routes`；两个 HTTP 回归测试已通过 Docker PostgreSQL 17 + Mailpit。

notice 写操作边界：create/update/delete/publish/archive 使用独立 `human_admin_notice_routes`；`notice_mutations_require_human_recent_factor_and_audit_actor` 1/1 已通过 Docker PostgreSQL 17 + Mailpit。
| HTTP proxy headers | `src/handlers/auth.rs` 的 `extract_client_ip` 只有在 `TRUST_PROXY_HEADERS=true` 时读取 `x-forwarded-for` 和 `x-real-ip`，否则使用 `ConnectInfo<SocketAddr>`。 | 代理头值必须能解析为 IP；无效值回退到对端地址；默认不信任代理头。 | 需要登记受控代理网络、直连绕过、代理链和 header 注入负例。代理头不得构造 Principal、租户或证书身份。 |
| Bearer authentication | 认证入口使用 `Authorization: Bearer`，并在路由或 middleware 中执行 JWT、主体、租户和权限检查。 | `operation_id` 登记、路由 PDP、中间件和数据库租户范围共同限制访问；匿名和错误凭据有回归测试。 | 需要明确证书身份与 Bearer Token 的组合规则。未来 mTLS 不得自动提升业务权限。 |
| Client credentials | `/v1/auth/token`、`/v1/admin/token`、服务令牌和 OIDC token 路径当前使用 client secret 认证。 | secret 使用哈希或密文存储边界，轮换会撤销相关会话；敏感字段有脱敏测试。 | 人类管理员、工作负载和客户端凭据需要分开建模。RFC 8705 及证书绑定 Token 尚未实现。 |
| JWT keys | `src/config.rs` 从显式环境变量或指定文件读取 JWT 密钥；缺少配置时可按配置生成文件。 | 显式路径不会静默回退；空或不可读文件失败；调试格式会隐藏密钥；生产 Compose 使用受保护的 key 目录。 | 需要冻结密钥来源、轮换、恢复和文件权限矩阵。新 CA 私钥不能复用 JWT key 目录或普通 HTTP handler。 |
| OAuth/OIDC | OAuth state、browser proof、provider secret 和 callback 由 `src/routes/oauth.rs`、`src/routes/oidc.rs`、`src/handlers/identity.rs` 处理。 | state 绑定用途、provider、版本和 browser proof；重放、过期、错误 provider 和 Redis 故障有测试。 | 上游 TLS、代理、外呼证书验证和外部身份映射仍需 T0 记录；不能把 client secret 认证写成证书认证。 |
| Tenant context | 组织 membership 经过数据库查询后映射到 `tenant_id`；RLS 和显式 Tenant/Global scope 已接入多个路径。 | 跨租户请求、缺少 scope、disabled membership 和未知组织默认拒绝；数据库触发器和 Rust 测试覆盖主要路径。 | 需要列出所有外呼、后台任务和新 TLS 身份路径的租户来源，禁止从证书 SAN 或 HTTP 头直接接受租户。 |
| Route authorization | `src/api_registry.rs` 登记 `operation_id`、方法、路径、来源和策略；`src/routes/authorization.rs` 提供授权检查入口。 | 运行时 PDP、RBAC、ABAC、BOLA/BFLA 和方法/路径矩阵已完成核心验收。 | 新的 Trust/PKI 路由必须先登记 operation、认证强度、租户要求、审计和失败行为。 |
| Background tasks | `src/scheduler_runtime.rs` 使用 Tokio task、取消令牌、持久认领和 fencing；部分 handler 使用 `tokio::spawn` 写审计或发送异步任务。 | 持久任务有取消、恢复、fencing 和幂等测试；审计异步失败会记录固定警告。 | 需要为签发、证书续期、撤销分发和 trust bundle 更新定义任务领取、处理期限、重试和未知结果处理。 |
| Outbound dependencies | PostgreSQL、Redis、SMTP 和 OIDC 上游通过配置连接；启动检查会验证数据库和必要的 Redis readiness。 | DSN 日志脱敏，生产数据库使用 migrator/runtime 分离；OAuth state 和安全状态可选择 PostgreSQL backend。 | 外呼 TLS、CA bundle、服务器名称验证、代理配置和失败时的拒绝策略未形成统一矩阵。 |

## 3. 资产和信任边界

### 3.1 资产

- JWT active/passive key、MFA seed、数据库加密密钥、Redis 凭据、SMTP/OIDC provider secret。
- User、Principal、Organization、Tenant、Membership、client、service 和 device 身份记录。
- OAuth state、browser proof、refresh session、撤销记录、授权审计和任务状态。
- API route registry、operation policy、ABAC policy、RLS scope 和配置模式。
- 未来的 trust domain、certificate profile、issuer、CSR、证书、CRL 和 trust bundle。

### 3.2 边界

1. **网络入口边界**：客户端到 Axum listener；`TLS_ENABLED=true` 时由 TLS 1.3 listener 保护，`TLS_ENABLED=false` 时保留原有 TCP/HTTP 路径；mTLS 尚未启用。
2. **代理边界**：受控代理到 Keylo 的 HTTP hop；只有显式配置时才接受代理转发头，必须阻止直连绕过。
3. **身份边界**：请求中的 client secret、Bearer Token、Principal 和租户映射；调用方输入不能直接成为授权属性。
4. **数据边界**：Keylo runtime、migrator、PostgreSQL、Redis 和密钥文件之间的权限分离；runtime 不应获得迁移写入能力。
5. **任务边界**：HTTP 请求、持久任务、signer 或外部 CA provider 之间的任务输入和结果确认；未知签名结果必须隔离并查证。
6. **审计边界**：安全事件、业务审计和运行日志；敏感值只保留固定脱敏结果和必要的关联标识。

`keylo healthcheck` 仍使用 HTTP 请求检查 `SERVER_PORT`。TLS listener 启用时该命令不能证明 TLS readiness；TLS 探针属于后续切片。默认 TLS 关闭时现有探针行为保持不变。

## 4. 威胁场景和当前处置

| 编号 | 场景 | 当前处置 | T0 未决项 |
| --- | --- | --- | --- |
| T0-01 | 客户端伪造 `X-Forwarded-For`，影响限流、锁定或审计来源。 | 默认不信任代理头；仅在显式配置下解析合法 IP。 | 定义受控代理地址、可信 hop 数和直连拒绝矩阵。 |
| T0-02 | client secret、admin secret 或 service secret 泄露后获取过高权限。 | secret 通过哈希/密文边界保存，轮换撤销会话；admin 路由有 operation PDP。 | 人类管理员与工作负载身份分离；高风险操作需要近期认证和独立审计。 |
| T0-03 | JWT 私钥路径错误、空文件或启动时静默生成新密钥。 | 显式路径错误失败；生成行为受配置控制；日志隐藏密钥材料。TLS 配置边界在启用时拒绝缺失、空文件、无效证书、无效私钥和错配。 | 冻结生产密钥来源、轮换和恢复策略；设计 CA 私钥隔离。 |
| T0-04 | OAuth state、browser proof 或 callback 被重放、替换或跨 provider 使用。 | state 绑定用途、provider、版本和 browser proof；过期、重放、错误版本拒绝。 | 统一记录外呼 TLS、代理和身份映射条件；未来机器证书不能绕过 state 规则。 |
| T0-05 | 请求携带任意 `tenant_id`，读取或修改其他租户数据。 | Tenant 从 active membership 和数据库组织映射派生；RLS、scope helper 和跨租户负例已覆盖主要路径。 | 新 workload identity 必须从注册记录映射租户，不接受 SAN 或请求体自报。 |
| T0-06 | 路由存在但缺少 operation policy，或方法变体绕过 PDP。 | API registry 检查 operation、方法、路径和 policy；HTTP/Rust 矩阵已覆盖核心路由。 | 新 Trust/PKI 模块必须在启动和发布前完成 registry、policy、audit 和方法矩阵。 |
| T0-07 | 后台任务重复执行、取消后写入或 signer 结果未知。 | scheduler 使用持久认领、fencing、取消和幂等；现有任务有恢复测试。 | 证书签发任务必须区分安全重试、未知签名结果和撤销补偿。 |
| T0-08 | 外呼连接不验证服务身份，或错误代理改变远端身份。 | 当前配置记录外呼 URL 和 provider；已有部分 TLS fixture。 | 冻结 PostgreSQL、Redis、SMTP、OIDC 和未来 signer 的 TLS/代理配置矩阵。 |
| T0-09 | 日志、错误、指标或审计泄露 secret、Token、私钥或个人信息。 | 敏感字段脱敏、错误边界和 Release 日志诊断已有测试。 | 统一字段分类、保留期限、关联标识和 CA/CSR/证书私钥禁止清单。 |

## 5. 最小安全不变量

1. 未验证的客户端输入不能直接决定 Principal、Tenant、角色、证书身份或签发 profile。
2. 证书或 TLS 握手成功不能直接授予业务权限；业务操作仍必须经过 PEP/PDP、租户范围和审计规则。
3. 生产运行角色不能执行 SQLx 迁移或创建/删除业务表；迁移由独立的一次性角色执行。
4. 私钥、client secret、browser proof、Token 和备份密钥不写入日志、响应、指标或普通审计明细。
5. 认证状态存储、撤销状态、Tenant scope 和授权策略出现未知结果时默认拒绝或保留未知状态，禁止解释为成功。
6. 代理转发头只有在受控代理边界成立时才可用于来源诊断或限流，不能用于身份升级。
7. 新 API、后台任务和外呼必须有稳定 operation_id、认证类型、权限策略、租户范围、审计动作和失败行为。
8. 密钥、信任包、证书和策略版本替换必须先验证新内容，失败不能覆盖有效旧内容。

## 6. 依赖候选审查范围

以下是候选审查范围，不是已选库或已实现功能：

- Rustls/Tokio-Rustls：TLS 1.3、受限 TLS 1.2 互操作、证书链、主机名、客户端证书和热加载边界。
- X.509/CSR 库：SAN、EKU、Basic Constraints、pathLen、名称限制、序列号和时间偏差验证。
- KMS/HSM provider：不可导出私钥、签名请求最小权限、超时、未知结果、审计和恢复。
- SPIFFE/SPIRE：X.509-SVID、Workload API、trust bundle 和 federation 的实际互操作范围。
- ACME 库或服务：私有 server profile、challenge、账户隔离、nonce 重放和外部 client 的范围。

每个候选都必须检查维护状态、安全历史、许可证、平台支持、默认验证行为、异步取消和错误分类。T0 不引入依赖，不自写密码学，不声明任何候选已支持生产场景。T1.1 直接复用现有 `rustls 0.23.46` 及其公开的 `rustls::pki_types` PEM API，并显式使用已有 `ring` provider；没有新增 `rustls-pemfile`、X.509 或证书生成依赖。

## 7. 可复现基线

### 7.1 工具和环境

- 主机目标：`aarch64-apple-darwin`。
- Rust：`rustup run stable rustc -Vv`；当前记录为 Rust `1.100.1`。
- 数据库：隔离 PostgreSQL 17；Redis 仅在选定 backend 或 Compose matrix 需要时启用。
- Docker：29.10.1；Docker Compose：5.8.1；本机 Compose 验收使用仓库 `.venv` Python 3.13.18。
- 固定候选：`ghcr.io/bruceblink/keylo@sha256:6396a7a5c95893b6369000491ce08ee5260d66ba659abea6312d1f09bdf033cb`。

### 7.2 复跑命令

```bash
rustup run stable rustc -Vv
cargo fmt --all -- --check
cargo check --locked --workspace --all-targets
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --test load_test -- --nocapture
.venv/bin/python scripts/check_production_compose.py \
  --image ghcr.io/bruceblink/keylo@sha256:6396a7a5c95893b6369000491ce08ee5260d66ba659abea6312d1f09bdf033cb
```

当前命令证明代码格式、workspace 编译、严格 Clippy、进程内负载诊断和隔离 Docker Compose matrix 的范围。它不证明生产部署、历史数据迁移、外部 CA、真实代理或真实消费者互操作。

### 7.3 已有基线结果

- Rust `load_test`：3/3；health/error/mixed 的 p50/p95/p99/max 见 K10 计划；当前测试固定 p95/p99 1000 ms、max 2000 ms 的隔离诊断预算，不是生产 SLA。
- 本机 Docker Compose matrix：exit 0；启动、setup、readiness、角色边界、重启/回滚、Redis 故障/ACL、OAuth state、锁定和授权接口约定均通过；临时资源已清理。
- Release 证据：rc.2 Tag、GHCR digest、SBOM/provenance、Cosign 和四个 Release 资产已独立验收。

## 8. T0 退出条件和下一步

T0 的文档、依赖审查、威胁模型、证书负例和 Rust 基线证据已形成。T1.1 已接入 listener 并完成核心握手验收，以下完整退出证据仍需在主线验收记录中保持可复核：

1. 维护者确认本文件和[机器可读威胁模型 fixture](fixtures/KEYLO_T0_THREAT_MODEL.json)中的资产、边界、攻击面和最小安全不变量；Rust [`t0_threat_model`](../../tests/t0_threat_model.rs) 测试验证 fixture 的结构、唯一标识和确定性排序。
2. 冻结 listener、代理、外呼、密钥读取、OAuth/机器路径、管理员认证和任务调用图。
3. 形成依赖候选矩阵，记录安全历史、许可证、平台、默认验证行为和未知结果处理。
4. 固定[合成 CA/CSR/证书负例 fixture](fixtures/KEYLO_T0_CERTIFICATE_NEGATIVE_CASES.json)设计；Rust [`t0_certificate_negative_cases`](../../tests/t0_certificate_negative_cases.rs) 验证 14 个稳定 case 的结构和预期拒绝/隔离状态，但不生成生产密钥或修改生产 trust bundle。
5. 固定测量环境、负载命令、p50/p95/p99、CPU/内存、连接池/锁等待和故障预算记录格式。
6. 为 T1 TLS listener 和人类管理身份切片定义最小差异、回滚和真实进程验收命令。

配置和 listener 的局部验收证据：`cargo fmt --all -- --check`、`cargo check --locked --workspace --all-targets`、`cargo clippy --locked --workspace --all-targets -- -D warnings` 均通过；`cargo test --locked --test tls_config -- --nocapture` 通过 8/8，`cargo test --locked --test tls_listener -- --nocapture` 通过 4/4，`cargo test --locked --test mtls_listener -- --nocapture` 通过 8/8，`cargo test --locked --test mtls_identity -- --nocapture` 通过 5/5，machine certificate binding 的 fresh PostgreSQL 17 targeted test 通过 1/1，trust bundle version metadata 的 fresh PostgreSQL 17 targeted test `trust_bundle_versions_enforce_lifecycle_validity_and_rls` 通过 1/1，machine certificate application constraint 的 fresh PostgreSQL 17 targeted test `machine_certificate_application_constraints_fail_closed_and_enforce_rls` 通过 1/1（均使用 `postgres:17-alpine`，容器已清理）。证据覆盖 TLS 1.3 真实 TCP 握手、明文拒绝后的继续接入、默认 HTTP 回归、独立 mTLS 合法双向握手、无证书/错误 CA/错误 EKU 拒绝、VerifiedPeerContext 摘要稳定性和握手未完成拒绝、严格 URI SAN candidate 解析、证书绑定的 Principal 解析、machine identity state 的服务层 fail-closed 检查、trust bundle 版本生命周期与 RLS、应用约束解析与 RLS 以及缺失/重复/错误组件拒绝；不覆盖 CA/PKI、RootCertStore 加载、撤销传播、连接缓存/排空、业务 PEP/PDP、完整错误主机名/过期/未知链矩阵、并发、热加载、业务路由接入、代理、数据库或外呼 TLS。

machine certificate binding 的 PostgreSQL 17 targeted evidence：`machine_certificate_bindings_enforce_scope_rotation_and_rls` 1/1。该测试覆盖 versioned migration rerun、platform/organization/service Principal binding、重复指纹、证书轮换、撤销/禁用/过期/inactive 状态拒绝、跨组织 scope 拒绝、FORCE RLS 可见性和连接池 scope 清理；不证明 mTLS listener 已挂载或业务授权已接入。

machine certificate application constraint 的 PostgreSQL 17 targeted evidence：`machine_certificate_application_constraints_fail_closed_and_enforce_rls` 1/1。该测试覆盖 migration rerun/partial index convergence、Organization/Tenant scope、application active 状态、constraint revoke/disable、service inactive、certificate/application/scope/audience mismatch、exact scope、audience wildcard、重复关系、FORCE RLS 可见性和连接池 scope 清理；不证明 mTLS listener 已挂载或业务授权已接入。

machine identity state 的服务层验收已完成。上述两个 targeted test 共同覆盖 binding 和 application constraint 的 active/revoked/disabled、not-before/expired、Principal/device/service、application、Tenant/Organization 状态、scope/audience 和 RLS fail-closed 条件；撤销传播、连接缓存/排空、mTLS listener、业务路由和 PEP/PDP 仍未实现或验收。

platform tabular user import/export 已接入 `human_admin_tabular_user_routes`，Docker PostgreSQL 17 + Mailpit 专项已通过：`test_admin_tabular_import_requires_human_recent_factor_and_audits` 1/1、`test_admin_tabular_export_requires_human_recent_factor_and_redacts_secrets` 1/1；测试覆盖机器拒绝、无近期因子拒绝、近期 TOTP、CSV 导入/导出、敏感字段脱敏和审计 actor。

customer-support grant create/revoke 已接入 `human_admin_customer_support_grant_routes`，Docker PostgreSQL 17 + Mailpit 专项已通过：`customer_support_grant_mutations_require_human_recent_factor` 1/1、`customer_support_grant_context_rejects_other_organization` 1/1；测试覆盖 machine 403、human no-factor/recent TOTP、grant/revoke、跨组织拒绝和审计 actor。

RBAC 14 个角色、权限和绑定写操作已接入 `human_admin_rbac_routes`；`test_rbac_role_mutations_require_human_recent_factor_and_audit_actor` 1/1、`test_rbac_role_permission_binding_requires_human_recent_factor` 1/1 已通过 Docker PostgreSQL 17 + Mailpit，覆盖 machine 403、human no-factor/recent TOTP、角色生命周期、权限绑定和审计 actor。旧 Keystone 嵌套路由的三个 `operation_not_registered` 失败保持为既有未扩展边界。

scheduler enqueue/cancel 已接入 `human_admin_scheduler_routes`；`scheduler_enqueue_requires_human_recent_factor_and_is_idempotent` 1/1、`scheduler_cancel_requires_human_recent_factor_and_audits_actor` 1/1 已通过 Docker PostgreSQL 17 + Mailpit，覆盖 machine 403、human no-factor/recent TOTP、幂等、取消和审计 actor。

platform notice create/update/delete/publish/archive 已接入 `human_admin_notice_routes`；`notice_mutations_require_human_recent_factor_and_audit_actor` 1/1 已通过 Docker PostgreSQL 17 + Mailpit，覆盖 machine 403、human no-factor/recent TOTP、完整生命周期和审计 actor。

principal role assignment/revocation、refresh-session revoke 和 authorization-audit cleanup 已接入 `human_admin_principal_mutation_routes`；`principal_role_mutations_require_human_recent_factor_and_audit_actor` 1/1、`principal_session_mutations_require_human_recent_factor_and_cleanup` 1/1 已通过 Docker PostgreSQL 17 + Mailpit，覆盖 machine 403、human no-factor/recent TOTP、角色撤销、会话撤销、清理和审计 actor。
admin user update/delete 已接入 `human_admin_user_mutation_routes`；`user_update_delete_require_human_recent_factor_and_audit_actor` 1/1 已通过 Docker PostgreSQL 17 + Mailpit，覆盖 machine 403、human no-factor/recent TOTP、用户停用、删除、last-platform-admin guard 和审计 actor。

admin user create/provision 已接入 `human_admin_user_create_routes`；`user_create_and_provision_require_human_recent_factor_and_audit_actor` 1/1 已通过 Docker PostgreSQL 17 + Mailpit，覆盖 machine 403、human no-factor/recent TOTP、创建、provision 和审计 actor。

admin user migration import/jobs 写操作已接入 `human_admin_user_migration_routes`；`user_migrations_require_human_recent_factor_and_audit_actor` 1/1 已通过本地 Docker PostgreSQL 17 + Mailpit，覆盖 machine 403、human no-factor、recent TOTP、同一 `external_user_id` 的更新幂等、异步 job 查询和审计 actor。代码接入、registry/source inventory 和 HTTP 回归已更新。

platform organization create/status/membership upsert 写操作已接入 `human_admin_organization_mutation_routes`；`organization_mutations_require_human_recent_factor_and_audit_actor` 1/1 已通过本地 Docker PostgreSQL 17 + Mailpit，覆盖 machine 403、human no-factor/recent TOTP、组织状态和成员写入、组织类型边界及审计 actor。组织读取和 delegated organization 路由保持原边界。

platform department/post create/update/deactivate 写操作已接入 `human_admin_department_mutation_routes` 和 `human_admin_post_mutation_routes`；`department_mutations_require_human_recent_factor_and_audit_actor`、`post_mutations_require_human_recent_factor_and_audit_actor` 均已通过本地 Docker PostgreSQL 17 + Mailpit，覆盖 machine 403、human no-factor/recent TOTP、生命周期写入、跨组织拒绝和审计 actor。平台读取和 delegated department/post 路由保持原边界。

platform entitlement/quota create/update 写操作已接入 `human_admin_entitlement_mutation_routes` 和 `human_admin_quota_mutation_routes`；`entitlement_mutations_require_human_recent_factor_and_audit_actor`、`quota_mutations_require_human_recent_factor_and_audit_actor` 已新增独立 HTTP 回归，覆盖 machine 403、human no-factor/recent TOTP、创建、更新、无效 Tenant 拒绝和审计 actor。本地 Docker PostgreSQL 17 + Mailpit 专项待主会话验收；tenant self-service 路由保持原边界。

platform service client register/update 写操作已接入 `human_admin_service_mutation_routes`；`service_client_mutations_require_human_recent_factor_and_audit_actor` 已新增独立 HTTP 回归，覆盖 machine 403、human no-factor/recent TOTP、注册、更新、secret 脱敏、非法 scope 拒绝和具名用户审计 actor。本地 Docker PostgreSQL 17 + Mailpit 专项待主会话验收；服务读取和 secret rotation 保持原边界。

auth admin blacklist、audit-log cleanup、management client create/update 写操作已接入 `human_admin_auth_mutation_routes`；`auth_admin_mutations_require_human_recent_factor_and_audit_actor` 已新增独立 HTTP 回归，覆盖 machine 403、human no-factor/recent TOTP、客户端创建/更新、黑名单写入、审计日志清理、secret/token 脱敏和具名用户审计 actor。本地 Docker PostgreSQL 17 + Mailpit 专项待主会话验收；管理读取和 client secret rotation 保持原边界。

authorization routes 的四个入口已完成 operation registry/PDP 分类：权限检查、批量检查、当前主体 effective permissions 和 resource tree。入口继续使用 `public_operation_pdp_middleware`，registry 的 public/client 组合只表示入口层，handler 仍强制核验 Bearer、service token 或受限 machine API key，以及主体和组织上下文；不表示匿名可用。

MFA protected user routes 的四个 POST 入口已完成 operation registry/PDP 分类：TOTP enrollment、TOTP verification、TOTP reset 和 recent MFA verification。它们继续使用 `self_user_routes` 与 `user_authorization_middleware`，保持 token-bound proof、速率限制、恢复码消费和失败关闭语义。

setup 的五个入口已完成 operation registry/PDP 分类：setup 页面、只读状态页面、静态资源、状态接口和初始化接口分别使用稳定 `setup.*` operation id，`setup` access type、`setup` application scope、空 required permissions 以及 `setup_state_handler_check`。它们继续使用 `setup_operation_pdp_middleware`，处理器保留 `ENABLE_SETUP_WIZARD`、初始化状态、资源路径和数据库/依赖检查；该分类不把 setup 控制面改成普通 human admin 路由。

公开服务 token 签发入口 `POST /v1/service/token` 已登记为 `service.token.issue`，使用
`public`/`client` 入口分类和 `public_protocol_handler_check`。该分类只描述入口边界；处理器
仍核验服务凭据、速率限制、服务客户端状态和组织上下文，不把登记项当作匿名签发权限。

OIDC `public_routes` 的七个入口已登记为 `oidc.authorize`、`oidc.login`、`oidc.consent`、
`oidc.logout`、`oidc.token`、`oidc.userinfo` 和 `oidc.discovery`，统一使用 `public`/`client`
入口分类、空权限和 `public_protocol_handler_check`。处理器继续执行 client、PKCE、浏览器会话、
Bearer、token 和 discovery 响应校验；该登记不扩大匿名访问能力。

`auth::public_router` 中的十个剩余公开入口已登记为 `auth.configuration.read`、
`auth.jwks.read`、`auth.register`、`auth.email_verification.confirm`、
`auth.password_reset.request`、`auth.password_reset.confirm`、`auth.jit_register`、
`admin.token.issue`、`auth.refresh` 和 `auth.refresh.logout`，与既有 `auth.token.issue`
一起使用 `public`/`client` 入口分类、空权限和 `public_protocol_handler_check`。处理器继续
执行 client credentials、注册、邮件验证、密码重置、JIT、管理员凭据、refresh session 和
撤销 token 校验；该登记不扩大匿名访问能力。

`protected_router` 的三个入口已登记为 `auth.logout`、`auth.me.read` 和
`auth.organization_context.select`，统一使用 `authenticated`/`client` 入口分类、空组织范围、
空权限和 `auth_middleware`。outer middleware 继续检查 access token、黑名单、主体状态和
密码变更状态；`organization-context` handler 继续检查 user Principal、active membership 和
签名组织上下文，该登记不扩大受保护入口的访问能力。

`identity_public_routes` 的两个上游 OIDC 入口已登记为 `identity.upstream.login` 和
`identity.upstream.callback`，使用 `public`/`client` 入口分类、空权限和
`public_protocol_handler_check`。处理器继续核验 active identity source、source name、PKCE
state、nonce、callback code/error 和 JIT membership；该登记不扩大匿名或跨 source 访问能力。

legacy OAuth `oauth_public_routes` 的两个入口已登记为 `oauth.login` 和 `oauth.callback`，
完整路径为 `/v1/auth/oauth/login/{provider}` 与 `/v1/auth/oauth/callback/{provider}`，使用
`public`/`client` 入口分类、空权限和 `public_protocol_handler_check`。处理器继续核验 provider、
state、redirect 和一次性 OAuth transaction；嵌套 path 登记不扩大匿名协议能力。

服务集成入口 `POST /v1/auth/introspect` 已登记为 `service.auth.introspect`，使用
`service`/`service` 入口分类、空权限和 `service_integration_middleware`。外层服务 middleware
和专用 integration middleware 继续执行 audience、read scope、服务状态和 introspection
allowlist 检查；该登记不替代 live service authorization。

`account_routes` 中唯一 API 入口 `GET /v1/platform/mode` 已登记为 `platform.mode.read`，使用
`public` access type、空 application scope、空组织范围、空权限和
`public_protocol_handler_check`。同一 mount 下的密码恢复、邮件验证、管理员控制台和账户中心
HTML 页面继续排除在 API registry 之外；mode route matrix 继续核验三种模式、无凭据响应和
manifest 边界。

`base_public_routes` 的 `GET /metrics` 和 `GET /readyz` 已登记为 `public.metrics.read` 与
`public.readiness.read`，使用 `public` access type、空 application/organization scope、空权限和
`public_protocol_handler_check`。metrics/readiness handler 的指标输出、依赖检查和故障响应保持
原有语义；favicon 与根页面继续排除在 API registry 外。

resource admin 的 8 个实际 HTTP 路由已完成 operation registry 与 PDP 权限映射；`resource_admin_routes` 保持现有 generic middleware 及 machine/global/组织 scope 语义。`resource_admin_routes_have_explicit_policy_metadata` 和 RBAC unit mapping 覆盖资源列表、创建、更新、变更列表、回退、权限列表、分配和撤销；既有 resource integration 继续覆盖跨组织拒绝。本切片不声明完整 resource BOLA/BFLA 验收。

ABAC policy 管理的 6 个实际 POST 路由已完成 operation registry 与 PDP 权限映射；保持 `policy_admin_routes` 的 generic admin middleware 和 handler 内 `require_policy_permission` 检查。registry/RBAC Rust 回归覆盖 validate、draft、publish、rollback、simulate 和 evaluate，既有 ABAC HTTP/持久化回归保持不变。

identity source admin 的 4 个实际 generic 路由已完成 operation registry 与 PDP 权限映射；列表、创建、OIDC discovery 和 links 列表保持原有 generic admin middleware，既有 source get、human update/unlink 及 identity HTTP 回归保持不变。

identity self 的两个用户自有上游身份入口已完成 operation registry 与逐方法 PDP 分类：`GET /v1/user/identity-sources/links` 和 `DELETE /v1/user/identity-sources/{source_id}/link` 使用 `user.identity_sources.links.list`、`user.identity_sources.unlink`、`user` access type、active organization scope、client application scope、`user.self` 权限和 `user_authorization_middleware`。handler 继续执行当前主体、source、外部 mapping、最后登录保护、session revoke 和审计检查；登记不扩大主体或组织访问范围。

machine admin 的 6 个实际 platform generic 路由已完成 operation registry 与 PDP 权限映射；device 列表/创建/读取/更新和 platform API key 列表/创建保持现有 generic middleware，既有 API key rotate/revoke human route 与 organization machine routes 保持原边界。

organization machine 的 8 个实际 operation 已完成 operation registry 与 PDP 分类：device 列表/创建/读取/更新和 organization machine Principal API key 列表/创建/轮换/撤销使用 `organization.machine.*` operation id、`user` access type、active organization scope、client application scope 和 `user_authorization_middleware`。signed active organization context、delegated owner/admin membership、目标 Principal scope、近期 MFA、跨组织拒绝和 scope 不可迁移语义保持不变。

organization OIDC client 的 5 个实际 operation 已完成 operation registry 与 PDP 分类：list、create、get、update 和 secret rotate 使用 `organization.oidc.clients.*` operation id、`user` access type、active organization scope、client application scope 以及 `organization.oidc.clients.read/write` 权限。handler 继续核验 signed active organization context、delegated owner/admin membership 和目标 client 的组织范围；create、update、secret rotate 保持近期 MFA 要求，跨组织、停用组织和 scope 不可迁移请求继续失败关闭。

customer-support 的六个实际入口已完成 operation registry 与 PDP 分类：`customer_support.context.issue` 使用 `user` access type、`client` application scope、空 organization scope 和 `user_authorization_middleware`，只把当前 support Principal 的有效 grant 交换为短期 support token；organization、memberships、resources、authorization audit logs 和 refresh sessions 使用 `customer_support` access type、`support` application scope、path organization scope 和 `customer_support_auth_middleware`。handler 继续实时核验 customer-support token、grant、目标 organization 和单项 read operation，跨组织、撤销、过期或停用主体请求保持失败关闭；该登记不扩大 support grant，也不替代审计写入。

OIDC admin 的 4 个实际 platform generic CRUD 路由已完成 operation registry 与 PDP 权限映射；list/create/get/update 使用 `platform.oidc.clients.read/write`，既有 secret rotation human route 和 organization OIDC routes 保持原边界。

OAuth generic admin 的 6 个未登记实际路由已完成 operation registry 与 PDP 权限映射；provider list/create、account list、link start/link/unlink 使用 `platform.oauth.providers.read/write` 和 `platform.oauth.accounts.read/write`，既有 provider get/update/delete route group 保持原边界。OAuth provider/account integration tests 继续覆盖本地行为。

T1.2 最小边界的代码检查证据：本切片已执行 `cargo fmt --all -- --check`、workspace check、严格 Clippy、RBAC unit、source inventory、registry validation/coverage 和 integration `--no-run`。十四项隔离 Docker PostgreSQL 17 + Mailpit HTTP 专项已通过：`test_admin_rotate_client_secret_revokes_refresh_tokens` 1/1、`test_admin_rotate_client_secret_with_supplied_secret_does_not_echo_secret` 1/1、`test_admin_oidc_rotate_secret_requires_human_recent_factor` 1/1、`test_machine_api_key_is_explicit_scoped_rotatable_and_live` 1/1、`test_inline_jwt_sources_allow_signing_but_reject_managed_file_changes` 1/1、`test_platform_admin_can_rotate_retain_and_retire_jwt_keys` 1/1、`test_jwt_lifecycle_audit_failure_reports_error_after_commit` 1/1、`test_service_rotate_secret_with_supplied_secret_does_not_echo_secret` 1/1 和 `test_admin_password_reset_revokes_refresh_and_oidc_browser_sessions` 1/1；JWT 测试覆盖 rotate/retire/rollback 的 machine 403、human no-factor 拒绝和 recent-factor/audit 成功，service rotation 覆盖 machine 403、human no-factor 拒绝、recent TOTP 成功和 audit actor，password reset 覆盖 machine 403、human no-factor 拒绝、recent TOTP 成功、refresh/OIDC browser session revoke 和 audit actor。`test_identity_source_admin_api_crud` 1/1、`test_oidc_upstream_discovery_cache_invalidates_on_source_update` 1/1、`test_reconfiguring_oidc_identity_source_revokes_upstream_refresh_sessions` 1/1 覆盖 machine 403、human no-factor/recent TOTP、secret redaction、cache/session invalidation 和 audit actor；CRUD 的 `oauth2 active=false` 不作生命周期 audit 断言。OAuth provider update 的 `test_create_oauth_provider` 1/1 覆盖 machine 403、human no-factor/recent TOTP、secret redaction、audit actor 和 keyring 路径。verify-email 的 `test_admin_verify_email_requires_human_recent_factor` 1/1 覆盖 machine 403、human no-factor/recent TOTP、email_verified 和 audit actor。identity unlink 的 `test_admin_identity_unlink_requires_human_recent_factor_and_preserves_last_login` 1/1 覆盖 machine 403、human no-factor/recent TOTP、external mapping/session revoke、audit actor 和 last-login guard；OAuth provider delete 的 `test_delete_oauth_provider_requires_human_recent_factor_and_cascades_linked_accounts` 1/1 已通过；全局 config entry mutation 的 `test_admin_config_entry_create_update_requires_human_recent_factor` 1/1 和 `test_admin_config_entry_cache_deactivate_delete_require_human_recent_factor` 1/1 已通过；全局 dictionary mutation 的 `test_admin_dictionary_create_update_requires_human_recent_factor` 1/1 和 `test_admin_dictionary_cache_deactivate_delete_require_human_recent_factor` 1/1 已通过，覆盖 machine 403、human no-factor/recent TOTP、重复/版本冲突、缓存刷新、停用、删除和 audit actor；platform file mutation 的 `test_admin_platform_file_import_requires_human_recent_factor` 1/1 和 `test_admin_platform_file_delete_requires_human_recent_factor_and_soft_deletes` 1/1 已通过，覆盖 machine 403、human no-factor/recent TOTP、导入、软删除和 audit actor；Docker PostgreSQL 17 + Mailpit 容器已清理。K4 registry 11/11、source inventory 2/2、registry validation 3/3、RBAC permission unit 10/10，容器已清理。上述证据不覆盖真实浏览器/硬件 Passkey、其它高风险操作、恢复或 CA。

以上条件的主线审查记录仍需完整保留。缺少任一项时，不将 T0 标记为完整退出，也不将 T1.1 标记为完整安全运行时交付，不更新 API/Discovery/部署能力声明，也不生成新版本发布证据。

## 9. 未验证项

- 入站 TLS listener、明文拒绝和 TLS 1.3 真实 TCP 握手已经完成核心验收；完整错误主机名/过期/未知链矩阵、并发、热加载、可信代理链和 RFC 8705 尚未实现或验收。
- T1.2 当前保护 Keylo/OIDC client-secret rotation、platform machine API-key rotation/revocation、JWT signing-key rotate/retire/rollback、platform service-secret rotation、管理员 password reset、identity-source update、OAuth provider update/delete、管理员 verify-email 以及管理员 identity unlink；其它机器管理接口，包括 machine API key create/list、device 管理、identity source create/get/list/discover/links/unlink 和 OAuth provider create/get/list，仍保持现有边界。OAuth provider delete 已接入独立人类管理员边界，Docker 专项已通过；全局 config entry mutation 已接入独立人类管理员边界，Docker 专项已通过本地验收；全局 dictionary mutation 已接入独立人类管理员边界，Docker 专项已通过本地验收；platform file mutation 已接入独立人类管理员边界，Docker 专项已通过本地验收；customer-support grant mutation 已接入独立人类管理员边界，Docker 专项已通过本地验收。identity-source update、OAuth provider update、verify-email 和 identity unlink 的隔离 PostgreSQL 17 HTTP 专项均已通过，其中 `test_create_oauth_provider` 1/1 覆盖 machine 403、human no-factor/recent TOTP、secret redaction、audit actor 和 keyring 路径，`test_admin_verify_email_requires_human_recent_factor` 1/1 覆盖 machine 403、human no-factor/recent TOTP、email_verified 和 audit actor，`test_admin_identity_unlink_requires_human_recent_factor_and_preserves_last_login` 1/1 覆盖 machine 403、human no-factor/recent TOTP、external mapping/session revoke、audit actor 和 last-login guard；十四项 credential/security-state 专项及两个 config-entry HTTP 专项均已通过；两个 dictionary HTTP 专项均已通过。真实浏览器/硬件 Passkey 流程、其它高风险操作、恢复和职责分离验收尚未完成。
- 外部 CA、私有 CA、signer、KMS/HSM、SPIFFE、ACME 和证书撤销传播尚未实现或验收。
- platform tabular user import/export 已接入独立人类管理员边界，Docker 专项已通过；真实浏览器和外部消费者不属于本切片。
- RBAC 14 个角色、权限和绑定写操作已接入独立人类管理员边界；`test_rbac_role_mutations_require_human_recent_factor_and_audit_actor` 1/1、`test_rbac_role_permission_binding_requires_human_recent_factor` 1/1 已通过 Docker PostgreSQL 17 + Mailpit。旧 Keystone 嵌套路由的三个 `operation_not_registered` 失败保持为既有未扩展边界。
- scheduler enqueue/cancel 已接入独立人类管理员边界；两个 HTTP 回归测试均已通过 Docker PostgreSQL 17 + Mailpit。
- platform notice lifecycle 已接入独立人类管理员边界；`notice_mutations_require_human_recent_factor_and_audit_actor` 1/1 已通过 Docker PostgreSQL 17 + Mailpit。
- principal role assignment/revocation、refresh-session revoke 和 authorization-audit cleanup 已接入独立人类管理员边界；两个 HTTP 回归测试均已通过 Docker PostgreSQL 17 + Mailpit。
- admin user update/delete 已接入独立人类管理员边界；`user_update_delete_require_human_recent_factor_and_audit_actor` 1/1 已通过 Docker PostgreSQL 17 + Mailpit。
- admin user create/provision 已接入独立人类管理员边界；`user_create_and_provision_require_human_recent_factor_and_audit_actor` 1/1 已通过 Docker PostgreSQL 17 + Mailpit。
- admin user migration import/jobs 写操作已接入独立人类管理员边界；`user_migrations_require_human_recent_factor_and_audit_actor` 1/1 已通过 Docker PostgreSQL 17 + Mailpit，覆盖 machine 403、human no-factor/recent TOTP、同一 `external_user_id` 的更新幂等、异步 job 和审计 actor。
- platform organization create/status/membership upsert 已接入独立人类管理员边界；`organization_mutations_require_human_recent_factor_and_audit_actor` 1/1 已通过 Docker PostgreSQL 17 + Mailpit，覆盖 machine 403、human no-factor/recent TOTP、组织状态和成员写入、组织类型边界及审计 actor。
- platform entitlement/quota create/update 已接入独立人类管理员边界；两个独立 HTTP 回归已覆盖 machine 403、human no-factor/recent TOTP、创建、更新、无效 Tenant 拒绝和审计 actor，本地 Docker 专项待主会话验收。
- 真实第三方 IdP、真实浏览器硬件、跨进程 workload 身份和多节点 HA 不属于本切片。
- 生产凭据、生产数据、生产网络和生产运维日志未访问。

本文是 T0 设计与源码基线、T1.1 TLS listener 核心接入以及 T1.2 credential rotation/revocation 人类管理员边界的证据，不是完整 TLS 安全运行时或人类控制平面交付，也不是生产验收。
