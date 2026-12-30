# Keylo 统一身份、访问与信任架构规范

## 术语和命名规则

| Term | 中文 | 职责 | 排除项 |
| --- | --- | --- | --- |
| IAM | 统一身份与访问管理 | 管理人类和机器主体、认证、会话与访问策略 | 不持有 CA 根私钥，不替代业务服务的本地 PEP |
| Trust | 信任管理 | 管理信任域、信任包、证书状态和分发版本 | 证书信任不直接授予业务权限 |
| PKI | 公钥基础设施 | 管理 CA、证书配置、签发、续期和撤销流程 | 不成为公有 CA，不自行实现密码算法 |
| CA | 证书颁发机构 | 根据受限配置签发和撤销证书 | 不提供任意字节签名接口 |
| Signer | 隔离签发器 | 在独立身份和最小权限下执行已批准的签发任务 | 不直接暴露公网，不由普通 HTTP handler 持有根私钥 |
| Workload Identity | 工作负载身份 | 将服务或工作负载映射到已验证的 Principal | 不把证书本身当作业务角色或租户声明 |
| Principal | 主体 | 表示稳定的人类、服务、设备或客户端身份 | 不等同于一次性证书或 access token |
| PEP / PDP | 策略执行点 / 策略决策点 | PEP 执行访问检查，PDP 计算策略结果 | 不以 UI 隐藏替代权限检查，不绕过租户边界 |

命名规则：使用 IAM、PKI、CA、PEP、PDP、TLS、mTLS、SPIFFE、ACME 的标准缩写；使用 `Principal` 表示稳定主体，使用 `certificate` 表示可轮换凭据，使用 `TrustDomain` 表示信任范围。文中“控制平面”只表示注册、策略和审计职责，“数据平面”只表示连接和业务请求处理职责。

日期：2026-12-23。审查基线：文档审查基线 `117f756`；源码功能基线 `c170230`；`main` 与 `origin/main` 已同步到 `117f756`。状态：T0–T4.2 和 T5.1–T5.39 已有代码与本机证据记录；T5.40/T5.41 已完成，T5.42 核心失败/事务矩阵已完成本机验收；T5.43 因续期 signer input/order/replay contract 缺口而设计阻塞，T5.44、T6、T7 和 K11 未开始。

本文顶部状态和第 2.1 节路线属于 `117f756` 的历史设计快照。当前阶段和下一步见[统一开发计划](../plans/01-keylo-development-plan.md)。

私有 CA 证书库存列表复用具名管理员的 `platform.private_ca.certificates.read` 权限，只返回公开证书元数据。分页与筛选的本机证据见[验收矩阵 §7.51](../acceptance/07-t7-product-acceptance-matrix.md#751-私有-ca-证书库存接口验收)。外部 ACME 客户端恢复原订单前核验公开链、CSR 和名称，过期链不会输出。相关证据见[§7.52](../acceptance/07-t7-product-acceptance-matrix.md#752-外部-acme-签发结果恢复修复)。

提交 [`69458a4`](https://github.com/bruceblink/Keylo/commit/69458a4d70d2b7be98d6f9c986610e3f9ae5455a) 已提供独立的外部 ACME 客户端。构建选项 `external-acme` 默认关闭。操作员通过 `keylo external-acme` 使用显式目录和信任配置，读取外部 CSR，通过 HTTP-01 webroot 申请证书并输出公开链。命令保存订单状态以支持恢复和续期。普通 Keylo 服务不加载 ACME 账户密钥。该实现支持非通配 DNS 名称。生产 CA、公网域名、DNS-01 和证书自动部署仍需独立验收。操作方式见[外部 ACME 客户端说明](../operations/EXTERNAL_ACME_CLIENT.md)，本机证据见[验收矩阵 §7.42](../acceptance/07-t7-product-acceptance-matrix.md#742-外部-acme-客户端本机验收)。

## 1. 产品定位和非目标

Keylo 是 Unified Identity, Access and Trust Platform（统一身份、访问与信任平台）。从产品能力出发重新设计，不以 Keystone 的路由、请求格式、数据库结构或管理界面作为兼容目标。继承有价值的管理能力和安全不变量，而不是旧接口。现有 Keylo 标准协议、已发布版本的安全接口约定和可恢复性仍须受版本治理保护；必要的破坏性演进通过独立版本约定和验收完成。

产品由三个协作能力组成：人类与机器 IAM、统一访问策略、私有 PKI（Public Key Infrastructure，公钥基础设施）与证书生命周期管理。IAM 和 PKI 可以分别启用，也可以共享身份目录、授权、审计和租户基础。Keylo 可以成为内部 CA（Certificate Authority，证书颁发机构）及证书管理控制中心，不要求用户采用 Keylo CA 才能使用 mTLS。

非目标包括成为浏览器默认信任的公有 CA、默认在线保存根 CA 私钥、通用密钥或秘密保险库、自研密码算法或 TLS 协议。Keylo 不强制接管业务流量，不替代服务网格或 API 网关，不承诺支持所有企业 PKI 协议，也不为旧 Keystone 接口构建服务端兼容层。公网 HTTPS 证书由受信任外部 CA 签发。Keylo 提供可选的外部 ACME 客户端，不能自行授予公有信任。

## 2. 当前事实与设计边界

源码审查基线 main：`c170230`；当前文档 HEAD：`117f756`。v3.0.0-rc.2 已通过预发布验收，不等同生产部署。源码观察：

- [服务启动](../../src/main.rs#L204-L224) 使用 TCP listener 和 axum::serve；[Cargo.toml](../../Cargo.toml) 存在 Rustls 相关依赖，但依赖存在不能证明入站 TLS 或 mTLS。
- [机器主体模型](../../src/models/machine.rs)、[机器路由](../../src/routes/machine.rs) 与 [API 参考](../reference/API_REFERENCE.md) 覆盖机器凭据和服务 Token；不能据此声明证书身份或 RFC 8705 已实现。
- [Discovery 注册](../../src/startup.rs#L1162-L1163) 当前声明 client secret 方法；证书客户端认证和证书绑定 Token 只在独立 machine listener opt-in slice 中提供，不改变公开 Discovery 或普通 service token 行为。`src/certificate_bound_token.rs` 提供严格的 `x5t#S256` 计算、解析和 leaf DER 比较工具；实际 JWT 绑定由 machine service-token handler 和 resource helper 完成。
- [管理控制台](https://github.com/bruceblink/Keylo/blob/85ddd858dabf7ee5309d571ea1a214e77fdd123e/web/src/main.tsx#L432-L439) 当前通过管理客户端凭据获取 Token；[认证 handler](../../src/handlers/auth.rs#L912-L929) 创建 client principal。后续改为具名操作者、人类身份与 step-up，不将该凭据模式扩大至 CA 管理。

上述为源码盘点，不是运行/生产测试。当前新增的 `src/mtls.rs`、`src/mtls_trust_bundle.rs`、`src/mtls_identity.rs`、`src/machine_mtls_listener.rs`、`src/machine_connection_runtime.rs`、`machine_certificate_bindings`、`trust_bundle_versions` 和 `machine_certificate_application_constraints` 提供独立的 mTLS 配置、listener、transport-only `VerifiedPeerContext`、严格 URI SAN candidate 解析、candidate→stable Principal/application resolver、不含证书材料的信任 bundle 元数据以及 machine identity state 的服务层 fail-closed 检查。`MtlsConfig` 通过 `mtls_trust_bundle` 从显式 PEM client CA bundle 加载 Rustls `RootCertStore`；helper 校验 bundle 非空、PEM 解析、证书数量、raw PEM SHA-256、重复 DER 摘要和 RootCertStore 写入，不读取私钥；`trust_bundle_versions` 元数据仍不自动驱动该加载，也不定义 CA 签发或跨主机撤销事件传播。`src/startup.rs` 构造 public/machine 分离的 `RuntimeRouters`，`src/main.rs` 仅在 `MTLS_ENABLED=true` 且数据库初始化成功时启动独立 machine listener；in-memory fallback 不启动该 listener。当前代码已接入 machine route、逐 operation PDP、connection-info middleware 和连接状态撤销传播：每个已接受连接有 UUID、连接句柄和单调撤销 epoch；machine handler 每次请求继续查询数据库，只有匹配 binding/constraint lifecycle revoked、disabled 或 expired 时才发布证书撤销信号，错误 scope/audience 不触发证书撤销。runtime-bound `MachineMtlsListener` 还在所有 `ConnectInfo` 地址副本释放后使用 Arc lifetime guard 调用 `runtime.close`；该行为由 listener lifecycle test 验证。真实跨进程业务验收已完成单机证据，但跨主机事件总线、连接排空集成和撤销延迟上界仍未完成。以下仍是目标设计约定；不得提前写入已支持功能清单、Discovery 或 Release 能力声明。启动、配置、API 路径、库选择和部署细节须在相应阶段通过最小实现与互操作评审冻结。

`src/mtls_trust_bundle_runtime.rs` 提供显式的运行时 trust bundle 版本容器。调用方必须提交递增版本、scope、TrustDomain 和 PEM bundle；组件先复用 `mtls_trust_bundle` 的 hash、数量、PEM、重复证书和 RootCertStore 校验，再以原子 snapshot 替换 `Arc<RootCertStore>`。发布失败时保留旧 bundle。该容器不接入数据库、文件监视或跨进程分发。

`src/certificate_bound_token.rs` 只处理 RFC 8705 `cnf.x5t#S256` 的基础绑定值：从调用方已经验证的 leaf DER 计算 SHA-256 并使用无填充 base64url 编码，严格解析 32 字节摘要，并比较实际 leaf DER；也提供对 `VerifiedPeerContext`/`MachineMtlsConnectionInfo` 已记录的 64 位小写十六进制 leaf 摘要的严格比较。比较使用固定长度字节累积，错误不包含证书内容或摘要值。当前 T3 已增加一个明确 opt-in 的 machine listener slice：`POST /v1/machine/service-token` 只接受握手注入的 `MachineMtlsConnectionInfo`，复用 service credential、service scope、organization/status 检查，并在 service JWT 写入 `cnf.x5t#S256`；`GET /v1/machine/bound-resource` 要求同一 verified leaf、固定 audience、scope、JWT 签名、有效期、黑名单和 service context。公开 `/v1/service/token` 继续签发不带 `cnf` 的普通 service token，不能作为 certificate-required client 的回退入口。该 slice 不改变公开 service route，不信任请求 header 或 token payload 中的证书指纹，也不自动扩大其他 service route 的 certificate-bound 要求。

该 slice 已有纯 Rust claims 测试和 ignored 的本机 HTTP 验收 fixture（`tests/certificate_bound_service_token_acceptance.rs`）。fixture 使用 Docker PostgreSQL 17 和临时 OpenSSL CA，在独立 public/machine loopback listener 上验证合法 mTLS token/resource 200、public token 无 `cnf`、无证书握手拒绝、同 CA 另一证书和错误 cnf 拒绝、错误 audience/scope 拒绝。跨主机、两个 OS、生产 CA/信任分发、真实撤销事件传播和完整 T3 互操作仍未验收；该 fixture 也不替代生产 CA 与多进程部署验收。

service client 的 `certificate_auth_required` 是显式的发行策略。默认值为 false；启用后，公开 client-secret 发行入口 fail closed，machine 发行入口必须在同一 service client、Principal、organization/Tenant scope 下找到 active、未过期且未撤销/禁用的 `machine_certificate_bindings`，并将真实握手 leaf digest 与 URI SAN candidate 传入绑定查询。匹配失败不会签发 Token。该策略只约束启用它的 service client，不改变 legacy client 或公开 service route 的普通行为。

资源验证对 required client 不缓存签发时的绑定结果。每次访问都会使用当前 verified leaf 与 URI SAN candidate 执行 binding/service 查询，因此同一旧 Token 在 binding revoke、disable 或 expiry 后不能继续访问资源。legacy client 只执行现有 cnf、JWT、黑名单和 live service context 检查，不自动获得新的 binding 生命周期约束。

machine listener 的 OAuth 入口与公开 OIDC 入口分离。`POST /v1/machine/oauth/token` 使用 URL encoded client-credentials 请求，不读取或接受 `client_secret`；`GET /.well-known/oauth-authorization-server` 必须先通过 mTLS binding，返回实际支持的 token endpoint、grant type、`tls_client_auth` 和当前 service scope/audience。该 Discovery 不挂载到 public router，也不改变 `/.well-known/openid-configuration` 的 client-secret 元数据。

证书轮换使用独立 binding 记录。两个 active leaf 可以为同一 required service 分别签发 sender-constrained Token；每个 Token 只能由其对应 verified leaf 使用。撤销旧 binding 只使旧 Token 的资源访问失败，保留新 binding 和 Token 的访问能力。

内省继续使用现有 `/v1/service/introspect` 及 service Bearer middleware。合法 certificate-bound Token 的内省响应保留 `active` 和 `cnf.x5t#S256`；Token 加入 blacklist 后，内省返回 inactive，资源侧也拒绝同一 Token。该行为只增加 T3 验收证据，不扩展 public/OIDC Discovery 能力。

T4.1 已增加私有 CA 核心的 metadata-only 持久边界：`trust_domains`、`certificate_profiles`、`issuer_providers`、`certificate_enrollments`、`certificate_orders`、`issued_certificates` 和 `certificate_revocations` 使用显式 platform/Organization scope、Tenant RLS、profile version、请求摘要、序列号、证书摘要和单向生命周期。触发器拒绝跨 TrustDomain scope、重复或不一致 idempotency、非法状态回退、删除和 revoked/retired 复活。该切片不保存 PEM、CSR、私钥或 signer 凭据；`src/private_ca_signer.rs` 只定义 `RestrictedCertificateSigner` 请求/结果边界，真实 CA signer、根证书、中间证书、RootCertStore、KMS/HSM 和签发流程仍未接入。

T4.1 已接入独立的 human admin private CA HTTP 路由组：`human_admin_private_ca_routes` 提供 TrustDomain、CertificateProfile、IssuerProvider、Enrollment、CertificateOrder、IssuedCertificate 和 revocation 的创建、读取、激活、撤销入口。路由同时经过普通 admin 权限检查和具名人类 platform admin 边界；machine admin token 不能调用这些入口。HTTP 响应只返回 metadata 和生命周期状态，不返回 PEM、CSR、私钥、签名材料或 KMS/HSM 凭据。fresh PostgreSQL 17 Docker HTTP 验收 `tests/private_ca_http_acceptance.rs` 1/1 通过，覆盖 machine token 403、人类管理员完整创建到撤销 200、重复 enrollment 返回相同 ID，以及跨 TrustDomain/Organization enrollment 拒绝。真实 signer、PEM 交付、根/中间 CA、RootCertStore、KMS/HSM 和生产证书签发仍未接入。

## 2.1 T5 signer 与 CRL execution 历史设计快照（基线 `117f756`）

本节状态记录固定于 `117f756`。当前阶段和下一步见[统一开发计划](../plans/01-keylo-development-plan.md)。

源码功能基线 `c170230` 已实现 T5.33–T5.40 的 Unix signer client、peer UID 检查、CRL execution/worker 接线、freshness policy，以及 certificate signer client 到 verified issuance metadata 的适配器。`submit_verified_certificate_issuance_with_signer_client` 先执行 subject/SPKI request binding，再调用受保护的 `PrivateCaSignerClient`，最后复用已有的 `submit_verified_certificate_issuance` 完成 policy、CSR extension、public artifact、validity 和 external-provider metadata transaction。适配器只传递 metadata；它不读取或持有 CSR、DER、PEM、private key 或 signer credentials。

T5.40 当前状态是“实现与验收完成”，T5.41 已完成验收。`tests/private_ca_signer_execution.rs` 普通目标测试 6/6 通过，覆盖 IPC round-trip、binding preflight、missing socket retryability 和 wrong peer UID；`tests/private_ca_signer_issuance_acceptance.rs` 的显式 ignored fresh PostgreSQL 17 acceptance 在隔离 `postgres:17-alpine`（宿主端口 `55441`）中通过 1/1，覆盖 pending→issued、exact replay 单行/单 audit、serial/digest mismatch、wrong peer UID 和 public metadata allowlist。已运行 `cargo fmt --all -- --check`、目标 Clippy、普通测试 6/6 和 fresh PostgreSQL 17 ignored acceptance 1/1。该证据只覆盖本机隔离 Docker、Unix socket 和 test-only signer；provider/policy/extension failure 矩阵及数据库事务边界属于下一步 T5.42，生产 signer/CA/KMS/HSM 和跨主机能力仍未验收。

T5.42 核心失败/事务矩阵已完成本机验收，commit outcome failure 与完整 adapter I/O 组合仍是收口边界。T5.43 当前为设计阻塞：`CertificateRenewalCandidate`/renewal task 只有 `trust_domain_id`、`profile_id`、`order_id`、subject、serial、`certificate_sha256` 和 validity（另有候选 ID/租户组织范围），没有 TrustDomain 名称、SPKI `public_key_sha256`、CSR `request_sha256`、批准的 CSR extensions 或可核验 public certificate artifact。`certificate_sha256` 只表示 leaf certificate digest，禁止把它当作或替代 SPKI digest；原 renewal order 已是 `issued`，禁止直接复用 `record_verified_issued_certificate`。必须先完成 renewal signer input contract、新 renewal order/persistence API 和确定性的 replay identity，再接 worker signer client。T5.44、T6、T7 和 K11 未开始。任何拒绝改变 order/issued 状态、replay 产生重复记录、错误分类允许不安全重试、peer UID/owner-only socket 未通过、敏感材料进入结果或日志，均停止当前切片。不得把 test-only OpenSSL、Unix socket 或本机 Docker 证据写成生产 signer/CA/KMS/HSM 能力。

T6.1 已有外部 SPIRE 的本机身份与信任包轮换证据。T6.2 私有 ACME 服务端和外部 ACME 客户端分别配置和验收。外部客户端的当前范围见本节开头。T7 依赖 T5 收口和至少一个标准接入路径，需按四种运行模式分别记录本机 Docker/PostgreSQL 17、真实浏览器和客户端、双实例与高可用、发布产物和生产环境证据。K11 依赖 T7 核心验收、消费者清单和单独迁移授权。ForgeLab 继续延期，未知消费者继续人工评审。上述路线不授予生产访问、生产密钥、CA 信任修改或消费者迁移权限。

## 3. 体系结构与信任边界

```mermaid
flowchart TD
  Human[具名人类管理员 / 用户] -->|TLS + OIDC / Passkey| Edge[公开 TLS 入口]
  Machine[服务 / 工作负载] -->|mTLS| MTLS[严格机器 TLS 入口]
  Edge --> IAM[Identity / AuthN / Session]
  MTLS --> Verify[Transport / Peer Verification]
  Verify --> WI[Workload Identity]
  IAM --> PDP[Authorization / PDP]
  WI --> PDP
  PDP --> Admin[API / Admin / PKI Control Plane]
  Admin --> DB[(PostgreSQL 唯一可信状态)]
  Admin -->|受限签发请求| Signer[隔离 CA Signer]
  Root[离线根 CA / 外部上级 CA] -. 中间 CA 授权 .-> Signer
  Signer -->|签发结果| Admin
  Ext[外部 CA / SPIRE] <-->|受限 Provider| Admin
  Admin --> Trust[证书链 / Trust Bundle / CRL]
  Trust --> Machine
  Machine -->|点对点 mTLS| Service[目标业务服务 / PEP]
  Service -->|可选在线授权 / 内省| PDP
```

控制平面负责注册、审核、证书策略、签发状态、撤销、信任分发与审计。数据平面负责 TLS 握手及每次业务操作的认证与授权。业务服务间的 TLS 握手不要求经过 Keylo；由服务 SDK 或网格本地进行验证，并按 API 策略使用本地 PEP（Policy Enforcement Point，策略执行点）或 Keylo PDP（Policy Decision Point，策略决策点）。Keylo 不作为所有 RPC 的转发瓶颈。

沿用模块化 Rust 单体、单发行物、PostgreSQL-only 可信记录、内置控制台原则。逻辑模块：

- Transport Security：listener、TLS 配置、可信代理、PeerContext、证书热加载。
- Workload Identity：机器主体、注册/证明、身份映射、证书凭据状态。与人类 identity 共享 Principal 标识但不共享认证凭据。
- Trust & PKI：TrustDomain、TrustBundle、CertificateProfile、IssuerProvider、Enrollment、Certificate、Revocation。
- Signing Boundary：受限签发器接口与隔离进程/外部 CA、KMS/HSM provider。IAM 不拥有 CA 私钥或任意签名能力。
- Authorization、Tenancy、Audit、Scheduler：复用既有领域，通过类型化接口提供权限、租户隔离、证据及持久化任务；禁止跨域任意写表。

单镜像可启动多个受限角色，不能为追求单进程而把 CA 私钥暴露给公开 HTTP handler。生产自管 CA 的在线签名角色必须与 IAM/Web 进程隔离，使用独立身份与最小权限，禁止直接网络公开；离线根 CA 不属于在线角色。外部 CA 模式无需部署本地 signer。默认单实例、可多实例；HA 与可选能力分别配置。PKI-only 不要求打开终端用户 OIDC 服务或 SaaS 业务管理，其管理员仍须独立强身份认证。任何模式不得禁用审计、租户边界、权限检查或密钥保护。

## 4. TLS 传输与代理

TLS 是加密与服务端身份验证；mTLS 在此基础上验证客户端持钥身份，不等同业务授权。

当前实现状态：`MtlsConfig` 使用显式 `MTLS_*` 配置和 Rustls `WebPkiClientVerifier`；`mtls_trust_bundle` 在 client CA 加载前校验 PEM bundle 非空、证书数量、raw PEM SHA-256、重复 DER 摘要和 RootCertStore 写入；`MtlsListener` 在握手阶段要求客户端证书；`MachineMtlsListener` 使用相同的严格 mTLS 配置，在独立 listener 上完成握手后再解析机器 URI SAN。`VerifiedPeerContext` 在握手完成后记录远端地址、证书链长度、leaf DER SHA-256 摘要和客户端证书已通过 verifier 的事实。`mtls_identity` 只从已验证 leaf DER 中提取唯一且严格规范的 SPIFFE URI SAN candidate；`machine_certificate_bindings` 保存经过输入校验的 candidate 与稳定 device/service Principal 的可轮换凭据记录，并使用 Tenant/Organization scope、唯一指纹和状态检查；独立解析器只在 fingerprint、canonical URI、状态、有效期和期望组织范围全部匹配时返回稳定 Principal。`trust_bundle_versions` 保存显式 scope、TrustDomain、正整数版本、bundle SHA-256、有效期和 staged/active/retired/revoked 生命周期；API 只允许显式版本选择，过期、未生效和 revoked 状态 fail closed，并禁止删除、复活及 identity 字段修改。`machine_certificate_application_constraints` 使用独立关系绑定 certificate binding 与 tenant application，保存 Organization/Tenant scope、非空 scope/audience 列表及 active/revoked/disabled 生命周期；解析器在同一事务中校验证书指纹、URI SAN、Principal/device 或 service 状态、应用状态、证书有效期、Tenant/Organization 状态、scope 和 audience 精确或 wildcard 约束，返回稳定 Principal/application 元数据。上述元数据和解析器共同完成 machine identity state 的服务层 fail-closed 检查，但不保存 PEM/私钥，不自动加载信任或分发撤销。operation registry 已提供稳定的 `machine` access type，并登记独立的 `machine.workload.probe` route boundary；`RuntimeRouters` 让 public router 与 machine router 共享 AppState/DB 但保持 listener 隔离。machine router 只挂载 `machine_workload_routes`、`machine_operation_pdp_middleware`、`machine_connection_info_middleware` 和连接 runtime；`machine_probe` 只接受握手注入的 `MachineMtlsConnectionInfo`，并使用固定 application scope、organization path、scope 和 audience 查询 active application constraint。`main.rs` 仅在 `MTLS_ENABLED=true` 且数据库初始化成功时并行启动 public listener 与独立 machine listener；MTLS disabled 或 in-memory fallback 不绑定 machine listener。缺失连接上下文、数据库或约束均 fail closed，握手无客户端证书、握手失败或非法 URI SAN 也会被拒绝。`machine_connection` 负责 Active/Draining/Revoked 状态、请求 admission、有限排空/超时和 connection close 清理；`machine_connection_runtime` 为每个 verified connection 保存 UUID→handle、单调撤销 epoch 和 request lease。runtime-bound listener 为每个 accepted connection 保存 Arc lifetime guard，在所有 `ConnectInfo` 地址副本释放后调用 `runtime.close`；兼容的无 runtime bind API 保持原行为。machine handler 每次请求继续查询数据库；只有 binding/application constraint lifecycle 确认 revoked、disabled 或 expired 时才发布 certificate revocation signal，错误 scope/audience 不撤销证书。listener lifecycle test 5/5、原有 mTLS listener test 11/11、`tests/machine_runtime_acceptance.rs` 和 `tests/machine_main_process_acceptance.rs` 的 Docker PostgreSQL 17 真实验收各 1/1 均通过。上述业务验收不覆盖跨主机/两个 OS、事件源接入、RootCertStore 热加载或完整运行时 PEP/PDP 退出矩阵；新增的连接排空和 Redis 故障矩阵只提供本机合成负载证据，不冻结性能 SLA，也不替代真实网络故障验收。

`MachineRevocationEvent` 是传输无关的撤销事件接口，仅包含 `certificate_sha256` 和 `epoch` 两个字段。构造函数校验 64 个十六进制字符的证书摘要和正数 epoch；`MachineConnectionRuntime::apply_revocation_event` 先推进本地单调 epoch，再按 registry 处理 stale/duplicate、`Draining` 和新 admission fail closed。该接口不包含 HTTP header、Principal 或 permission 字段，也不信任认证 header。

机器绑定从 `active` 进入 `revoked` 或 `disabled` 时，数据库触发器在同一事务中写入 outbox。发布器在独立 PostgreSQL 事务中取得发布锁，分配 `machine_revocation_stream.id` 并标记 outbox。这样可以按提交顺序读取事件，避免跳过较晚提交的绑定事务。事件的 `epoch` 使用对应的 outbox ID。

启用机器监听或可信代理时，每个实例独立读取已提交的 stream。消费失败保留上次成功位置并重试。进程重启后从起点重放。数据库运行角色需要对应表和序列权限。当前没有自动清理 stream 的功能。运行 `scripts/machine_revocation_outbox_acceptance.sh` 检查发布失败、迟提交、消费者重启和双进程 TLS 关闭。跨主机传播和生产故障恢复需单独验收。

## 历史机器撤销传输验收

以下记录对应当时的 Redis 实现。当前源码使用 PostgreSQL outbox 和独立重放序列。运行 `scripts/machine_revocation_outbox_acceptance.sh` 验证当前实现。旧记录不能证明当前版本或跨主机环境已通过验收。

`tests/machine_revocation_redis_acceptance.rs` 是 ignored 的本机 Redis transport 验收。使用 Docker `redis:8.6.2-alpine`、`REDIS_URL=redis://127.0.0.1:56346/` 和命令 `cargo test --locked --test machine_revocation_redis_acceptance -- --ignored --nocapture`，结果为 1/1。测试确认 publish 事件进入 subscribe runtime，匹配证书先进入 `Draining` 再变为 `Revoked`，其他证书保持隔离，重复或旧 epoch 不改变状态，`CancellationToken` 能使订阅正常退出；验收容器已清理。该证据只覆盖单机 Redis transport，不等同跨主机或多实例延迟、断线恢复、事件源接入和完整撤销传播矩阵。

`src/machine_revocation_stream.rs` 提供可选 Redis Streams replay transport，固定 stream key 为 `keylo:machine-revocation-stream:v1`，每条记录只使用 `payload` 字段。`append` 使用 `XADD` 写入已验证事件；`read_after` 使用显式 `<u64>-<u64>` cursor 和 1 至 256 的读取上限，返回下一游标与事件。entry ID、字段集合、UTF-8、JSON、证书摘要和 epoch 任一校验失败都会 fail fast，并且错误信息不包含 payload。该适配器不自动启动消费者、不查询数据库、不改变事件来源，也不替代本地 runtime 的单调 epoch 处理。

`apply_page` 和 `replay_page` 只处理一个有界页面。调用方负责 cursor、读取数量、排空超时和重试；运行时错误会在返回下一游标前停止，调用方可以从上一个游标重试。返回报告区分总事件数、实际推进的事件数和 stale/duplicate 事件数。上述函数不启动后台任务、不查询数据库，也不替调用方决定消费进度。

`tests/machine_revocation_stream_replay_consumer.rs` 的纯 Rust 页面应用测试 2/2 通过；其中 ignored Redis 验收 1/1 通过，覆盖断线后从上一个 cursor 继续读取、重复和旧 epoch 只产生 stale 结果、匹配证书进入排空并在请求结束后撤销，以及其他证书保持 active。

`MachineRevocationStreamConsumer` 提供显式的 Tokio 消费状态。`new` 只校验 cursor、count、排空超时和 idle interval，不连接 Redis，也不启动任务；调用方显式调用 `poll_once` 或 `run_until_cancel`，并负责重试、取消和消费进度。空页按 idle interval 等待；Redis 或 runtime 错误立即返回，并保留最后成功 cursor。累计报告包含 page、event、applied 和 stale 计数。该消费者不自动启动，不使用 watcher、数据库查询或 Supervisor。

`tests/machine_revocation_stream_consumer.rs` 的 consumer constructor 纯 Rust 测试 1/1 通过，Redis Docker ignored 验收 1/1 通过。该证据只覆盖本机显式消费、取消和 cursor 保留，不覆盖跨主机、多实例、真实网络故障或固定性能 SLA。

`tests/machine_revocation_stream_acceptance.rs` 是 ignored 的本机 Redis Streams 验收。使用 Docker `redis:8.6.2-alpine` 和 `REDIS_URL=redis://127.0.0.1:56379/` 运行 `cargo test --locked --test machine_revocation_stream_acceptance -- --ignored --nocapture`，结果为 1/1。测试使用两个独立 runtime，覆盖独立 cursor、断线后从游标重放、重复事件与旧 epoch 幂等处理，以及匹配证书和其他证书的状态隔离。该证据只覆盖单机 replay adapter，不等同跨主机、多实例、延迟/故障矩阵、自动消费者、事件源接入或完整撤销传播矩阵。

`tests/machine_revocation_stream_multi_instance_matrix.rs` 使用两个独立 Redis client、runtime 和 consumer，并用 `tokio::join!` 并发消费。纯 Rust 测试 1/1 通过，Redis Docker ignored 验收 1/1 通过；本机观测 `multi_instance_propagation_ms=1.38`。测试覆盖 `Draining`/`Active` 隔离、duplicate/stale 幂等、request lease 结束后进入 `Revoked`，以及保存 cursor 后 drop/reconnect 的空页结果。该证据只覆盖同一 Redis 服务上的本机多实例模拟，不覆盖跨主机、两个 OS、真实网络故障或固定性能 SLA。

`tests/machine_connection_drain_latency_matrix.rs` 的 5/5 本机测试覆盖 idle close、in-flight drain、正常排空、超时强制撤销和 8 个连接并发 close/revoke。测试记录实际耗时毫秒，但不设置或冻结性能 SLA。测试使用合成连接和本地 tokio 调度，不证明跨主机、多实例、真实网络故障或完整运行时延迟上界。

`tests/machine_revocation_redis_fault_matrix.rs` 的纯 Rust cursor 边界测试 1 项通过，Redis ignored 验收 1/1 通过。测试覆盖多客户端 append/read/reconnect、重复和旧 epoch 幂等、未知字段与非法 payload fail-fast、不可达 Redis 返回错误以及空页保持 cursor；本机观测 append/read/reconnect 约 1ms，仅作为运行记录。该证据不覆盖跨主机、多实例、真实网络故障、自动消费者或性能 SLA。

`tests/machine_runtime_negative_matrix.rs` 使用 fresh PostgreSQL 17、OpenSSL、`MachineMtlsListener`、machine router 和数据库 resolver，ignored 验收 1/1 通过，耗时约 1.42 秒。测试确认合法 mTLS 下伪造 header 不改变身份；缺少 active application constraint、跨组织路径和未注册 workload 返回 403；错误 CA 和无客户端证书在握手阶段失败；同一 keep-alive 连接撤销后第二个请求返回 403，新连接也返回 403。该证据仍未覆盖真实跨主机/两个 OS、数据库中断和完整 PEP/PDP 退出矩阵。

`tests/machine_certificate_lifecycle_negative_matrix.rs` 使用真实 `MachineMtlsListener`、OpenSSL 和合成证书，ignored 验收 1/1 通过。错误 EKU（`serverAuth`）、过期证书、not-yet-valid 证书、错误 DNS SAN 和缺失 SAN 都在 TLS 握手或 identity boundary fail closed；每次拒绝后，listener 仍能接受合法 `clientAuth` 和 SPIFFE URI SAN 客户端。该证据只覆盖本机 listener 的证书生命周期负例，不覆盖跨主机、两个 OS 或真实网络故障。

`mtls_trust_bundle_runtime` 的替换动作只由受控调用方显式触发。当前没有文件监视、数据库版本选择、自动热加载或跨主机分发。RootCertStore snapshot 不能单独证明 listener 已切换或旧连接已经排空。

`MachineMtlsListener::replace_server_config` 提供显式的 listener 配置替换。调用方必须先构造并校验新的 `ServerConfig`；方法只替换内存中的 TLS acceptor，后续握手使用新配置，已完成握手的连接继续使用原连接。该方法不读取文件、不查询数据库、不启动 watcher 或后台任务，也不关闭旧连接。`tests/machine_mtls_listener_reload.rs` 的 1/1 验收覆盖两个客户端 CA、未来握手切换和旧连接保持可用。该证据不表示已完成文件监视、数据库驱动版本选择、RootCertStore 自动热加载或跨主机分发。

- 新建受控机器接口使用 TLS 1.3；公众浏览器/API 的 TLS 1.3 为优先配置，确有互操作需求才显式支持安全 TLS 1.2 配置，独立验收；拒绝更早版本。使用 Rustls 等经审查的库，不自行实现握手或验证。禁止关闭主机名、有效期、签名、链路验证；服务器 DNS/IP SAN 与预期服务名匹配，禁止 CN fallback。
- 公开 TLS 与严格 mTLS 使用独立 listener/authority，机器入口在握手阶段要求经过指定信任域验证的客户端证书；不使用 optional client-auth 后根据 header 猜测身份。限制握手/连接/读写超时、并发、证书链长度和输入大小。初期关闭 0-RTT 和严格 mTLS 会话恢复，后续只有证明身份、证书状态、重放边界正确才启用。
- 允许可信 Nginx/Envoy 等代理终止外部 TLS。生产网络 hop 必须 TLS；内部服务间默认 mTLS。若代理终止客户端 mTLS，只能在受隔离且双向认证的后端链路上采用 RFC 9440 语义，代理删除客户端自带的 Client-Cert/Client-Cert-Chain 后生成，应用确认代理身份、证书来源以及验证策略。禁止普通公网 header、X-Forwarded-* 或未认证代理构造 PeerContext；后端直接访问受限。代理 hop 不等于客户端到最终服务的端到端 mTLS；无法证明代理链时拒绝机器认证。首期原生 mTLS 优先，代理桥接单独验收。
- TLS 证书、私钥和 bundle 原子验证后替换，非法新配置不能覆盖有效旧配置；过期或无有效证书时不可启动受保护监听器。退出旧配置前考虑存量连接及撤销边界。冷启动通过部署者提供可信根/固定外部来源，不从尚未认证的 Keylo 下载根并自动信任。
- PostgreSQL 和其他远程基础设施连接启用 TLS 并验证服务器名称/链，支持客户端证书时可独立启用 mTLS。开发 HTTP 只允许显式隔离 loopback/测试模式；生产不提供网络明文降级。同主机受权限约束的 Unix socket 可作为单独评审的本地信任边界。

## 5. 统一机器身份与访问链

机器主体使用稳定内部 Principal ID，由租户、信任域和注册的 workload 标识共同映射。证书只是可轮换的凭据，不是主体本身。外部 CA 或本地 CA 签发的证书均要求受信任链、有效期、签名、Basic Constraints、Key Usage/Extended Key Usage、适用的名称及证书配置约束。机器身份采用规范化 URI SAN；SPIFFE profile 必须满足 X.509-SVID 的标识与约束。非 SPIFFE 外部 profile 使用显式注册的 SAN 映射。不得通过 CN、任意 SAN、issuer 显示名称或 CSR 自报租户获得权限。公有 Web CA 不自动成为机器身份信任锚。

注册由已授权的管理者、外部工作负载证明（attestation）或一次性有范围的 bootstrap 凭据触发；预登记 identity、环境、租户、应用、目标 profile、证明策略及过期时间。持钥证明与身份授权分别验证。证明来源及强度不可由调用方自报。普通操作不能自行扩展信任域、签发权限或身份。本地生成 leaf 私钥，提交 CSR，私钥默认不上传 Keylo、不出现在 API/日志中。初次注册不依赖尚未签发的客户端证书；bootstrap 凭据一次性消费，泄露时可撤销，不能用于业务访问。

服务 A 到服务 B：

1. A 验证 B 的服务名或指定 SPIFFE ID 及其信任域、证书链、状态。B 从已认证 TLS 会话获取 A 的证书与验证上下文。
2. B 将 A 映射至受信任的机器 Principal，结合目标 API 的 tenant/application、操作、资源及 Principal 状态执行 PEP。证书有效不意味着具备任何角色。
3. 仅依赖身份的直接 RPC 不强制 JWT。需要 OAuth scope、受众、委派上下文或跨服务 API 授权时，另行取得短期 access token，并绑定证书。用户授权上下文与调用服务的机器身份分别验证；机器身份不得自动代替用户或提升权限。
4. 长连接和连接池按对端身份、信任域及凭据代次隔离；信任/身份撤销或证书失效后按明确的时限拒绝新请求并排空旧连接。对严格操作每次在线复核安全版本；不可用时拒绝。不以成功握手永久授权。

## 6. OAuth 2.0 mTLS（RFC 8705）

对启用证书模式的 confidential client 支持标准 PKI 方法 tls_client_auth。首期仅该方法与 client_credentials；self_signed_tls_client_auth、其他 grant 和委派协议需后续独立设计，不默认宣称支持。client_id 是注册索引，不是机密；服务端比较已验证证书的身份与注册客户端、租户、授权 grant。mTLS-required client 不得回退到 client secret 或 API key。

- 证书绑定 access token（sender-constrained）必须使用实际握手的 leaf DER SHA-256，经 base64url 无填充编码，置于 cnf.x5t#S256；内省结果在适用时同样提供 cnf。不能以 SPKI、设备 ID 或客户端传入的指纹替代。只在真正支持且验收后声明 tls_client_certificate_bound_access_tokens、token_endpoint_auth_methods_supported 和适用的 mtls_endpoint_aliases。
- 资源服务器同时验证 TLS 持钥证明、证书匹配、Token 签名或内省、iss/aud/exp、客户端及权限。证书绑定 Token 不能在普通 bearer 入口继续使用；缺失/错误 cnf 拒绝。Token 有效期不得超过用于绑定的 leaf 的剩余有效期和策略上限。证书轮换后取新 Token，不能直接重绑定旧 Token。
- 证书绑定降低 Token 被单独窃取后的利用风险，不消除私钥泄露、授权错误或代理误配置。刷新/内省/撤销等 mTLS endpoint 按实际能力分别验收；不得发布未实现的 alias。
- 管理员走具名人类登录、MFA/Passkey、近期认证、细粒度授权与审计。高风险 CA 指令要求职责分离/双人批准；恢复账户有受控流程。自动化管理独立机器主体及权限，不复用平台管理员 browser secret。

## 7. 私有 PKI 生命周期与数据边界

### 7.1 Authority、信任域与证书配置

默认选择分层 CA：离线根 CA 或外部根 CA 授权一个或多个在线 issuing intermediate CA。不同环境（生产、测试）必须有独立根信任配置、签名身份与权限；租户信任域逻辑隔离，需独立密码学隔离时使用专属 issuer/根。共享根下的租户不能仅靠 CA 显示名称区分，必须绑定已验证的 trust domain 和 profile；跨域 federation 显式批准，不隐式信任同一数据库中的所有根。

建议首期提供三类最小 profile：内部 TLS server（DNS/IP SAN）、内部 TLS client（URI SAN）、工作负载 mTLS（适用的双用途 EKU / SPIFFE 约束）。根/中间 CA 不使用 leaf profile；按 RFC 5280 校验 pathLen、名称约束与关键扩展；leaf 禁止 CA=true/keyCertSign。签名算法使用经过验证的标准实现（首期 ECDSA P-256、RSA 2048/3072 互操作集合，SHA-256 或更强；实际算法矩阵由 T0 评审冻结），禁用弱算法。证书有效期从短期策略出发：建议工作负载 1 小时、基础设施证书 24 小时至 30 天，最终按自动续期、吊销能力及离线需求确定，不用统一长有效期替代运营能力。签发时不得超出 issuer 有效期、租户授权或 profile 上限，时钟偏差上限显式测试。CSR 只能提供被允许的参数，证书主体与扩展由服务端策略确定。

### 7.2 管理模型及签发一致性

PostgreSQL 数据模型（概念名称而非已实现表）是唯一可信记录来源：trust_domains、trust_bundles/version、issuer_providers、certificate_profiles/version、workload_registrations、enrollments、certificate_orders、certificates、revocations、signing_jobs、audit events。租户所有记录携带 tenant_id 并有复合外键/约束/RLS；系统信任根与平台运维操作单独授权。证书按 issuer 实例及唯一正 serial 标识，保存 DER/SPKI 摘要、有效期、规范 identity、profile/bundle 版本、状态、签名结果引用及审计关联。不得跨租户查询、签发、续期或撤销。

签发流程：验证调用者/证明和 CSR → 数据库事务创建幂等 order、预留 serial、冻结 profile 与批准状态 → 持久签发任务 → 隔离 signer 复核受限订单并签名（不提供任意字节签名接口）→ 验证结果与 order 一致 → 提交 certificate/审计记录后才返回证书。网络/KMS/数据库故障要区分可安全重试与未知签名结果。未知结果必须查证并隔离，不能盲目再次签发或复用 serial；可能泄露的证书按 issuer 能力撤销。采用至少一次任务与持久化幂等性，不假设外部签名恰好一次。

Signer 具独立进程身份、私有访问通道、最小限度 profile、签发速率限制和监控。软件密钥只在经过授权的 signer 中以受保护存储加载；优先支持不可导出的 HSM/KMS（硬件安全模块/密钥管理服务）。根私钥离线、独立备份、分权操作；中间 CA key 与 Token/JWT、OAuth 加密、应用 TLS、数据库密钥用途严格分离。私钥不进普通表、日志、响应、审计、指标或测试 fixture。所有恢复操作验证密钥对应的公钥与证书链；不得在重启时静默替换 CA。

### 7.3 续期、撤销、证书与信任分发

续期重新证明主体、验证授权和 profile，可提前在带随机抖动的窗口执行并优先轮换 leaf key；失败有退避和到期告警。支持 CA 控制权限范围内撤销；外部 CA 仅在 provider 提供权限和证据时声称撤销成功，否则记录 pending/external review。撤销凭据与禁用 Principal 是不同动作，可组合。CA 私钥泄露需禁用 issuer、撤销/移除信任、重新签发并演练恢复，不能只撤销单张 leaf。

提供签名、版本化、可验证的 trust bundle 与 CRL（证书撤销列表）；可选 OCSP 需独立可靠性评审。强制验证撤销信息签名、issuer、时间及最大允许陈旧度。对严格操作，状态或可信时间不可用时 fail closed。短期证书及 CRL 不能保证离线 verifier 实时撤销；定义证书到期、最大 CRL/bundle 陈旧度、在线查询时限、连接排空和 Token/Principal 安全版本共同决定的撤销传播上界，并记录可用性取舍。不得宣传无限期缓存、立即全网撤销或无故障切换。

轮换：先发布并验证新 bundle，等待指定验证者覆盖 → 启用新 issuer 签发 → 保持新旧信任重叠至旧凭据过期或撤销且收敛 → 移除旧信任。信任版本回退不得复活撤销状态。启动依赖初始可信 bundle、时钟和证书；提供有权限的离线恢复流程，避免 Keylo 自身证书过期产生无法解锁的循环依赖。实际额外的 RPO/RTO 和可观测门禁见开发计划。

## 8. 互操作与用户体验

- 标准私有 PKI 支持 Keylo 管理的 issuer、已授权的外部中间 CA、外部 CA provider 管理模式。SPIFFE/SPIRE 首期可作为外部工作负载 attestation/issuer 来源，验证真实互操作后再提供 Keylo 原生 SPIFFE Workload API；本地 Workload API 通过受保护的 Unix socket 或经证明的等价边界授权工作负载，不将其暴露为普通公开网关。Trust domain federation 需显式对端锚与范围审批。
- ACME（Automatic Certificate Management Environment）：私有 ACME 服务端限制可签发名称、验证请求和账户权限。公网网页通过独立的外部 ACME 客户端申请证书。两者分开配置和审计。不使用域名控制证明作为一般 workload 身份证明。
- 管理 UI 按身份、应用、策略、信任、证书和审计组织。支持签发/续期/吊销、证书链和到期告警、issuer 与 bundle 状态、操作审批、只读盘点及可追踪故障。导入外部证书仅记录实际所有权与到期证据，不能绕过授权或宣称能够撤销未知外部证书；默认不收集 leaf 私钥。安全相关操作具有正式 API、operation_id、错误模型和完整 PEP。
- Go、Rust、Java 参考客户端验证 TLS/mTLS、JWT/内省、轮换、错误证书与代理拒绝，不通过硬编码共享 secret 模拟身份。SDK 在业务服务建立安全连接和执行 PEP，不能借此绕过标准库验证。ForgeLab 仍 defer，采用独立合成应用验证，不切换任何生产消费者。

## 9. 标准依据与版本治理

规范来源（实现前复核当前勘误、更新与库支持情况）：

- [RFC 8446 TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html)、[RFC 9325 TLS 安全建议](https://www.rfc-editor.org/rfc/rfc9325.html)
- [RFC 5280 X.509 PKI](https://www.rfc-editor.org/rfc/rfc5280.html)、[RFC 2986 PKCS #10 CSR](https://www.rfc-editor.org/rfc/rfc2986.html)、[RFC 9525 服务身份验证](https://www.rfc-editor.org/rfc/rfc9525.html)
- [RFC 8705 OAuth mTLS](https://www.rfc-editor.org/rfc/rfc8705.html)、[RFC 9700 OAuth 安全最佳实践](https://www.rfc-editor.org/rfc/rfc9700.html)、[RFC 9440 代理 Client-Cert](https://www.rfc-editor.org/rfc/rfc9440.html)
- [SPIFFE X.509-SVID](https://spiffe.io/docs/latest/spiffe-specs/x509-svid/)、[SPIFFE Workload API](https://spiffe.io/docs/latest/spiffe-specs/spiffe_workload_api/)
- [RFC 8555 ACME](https://www.rfc-editor.org/rfc/rfc8555.html)

本设计不授予任何生产访问、密钥生成/导入、CA 信任修改、生产切换或发布权限。合成测试根只能用于独立测试，绝不能混入生产 trust bundle。每个阶段证明具体能力后才更新 API、部署手册、运行模式与版本能力；未通过独立实际部署验收时不得声明生产可用。
