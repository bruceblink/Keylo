# Keylo T0 依赖候选审查矩阵

本文件保存 2026-12-21 的 T0 依赖审查快照。下文的版本、能力状态和“当前”均指该基线。后续实现和依赖已变化。当前依赖以 `Cargo.toml`、`Cargo.lock` 和源码为准。安全状态使用 PostgreSQL，部署要求见 [部署手册](../operations/DEPLOYMENT.md)。

## 术语和命名规则

| Term | 中文 | 职责 | 排除项 |
| --- | --- | --- | --- |
| TLS library | TLS 库 | 提供协议握手、证书验证和加密算法接口 | 不代表 Keylo 已提供 TLS listener 或 mTLS API |
| X.509 / CSR | X.509 证书 / 证书签名请求 | 描述证书链、主体、扩展和持钥申请 | 不把 CSR 中的自报字段当作授权结果 |
| PKI provider | PKI 提供方 | 提供 CA、KMS、HSM 或外部 issuer 的受限签发能力 | 不提供任意字节签名接口 |
| Workload identity | 工作负载身份 | 将服务身份映射到已注册 Principal | 不等同于证书或 access token |
| SPIFFE / ACME | SPIFFE / 自动证书管理环境 | 分别描述工作负载身份和证书自动化协议 | 当前未接入 Keylo 运行路径 |

命名规则：使用 TLS、mTLS、X.509、CSR、PKI、CA、KMS、HSM、SPIFFE、ACME、PEP、PDP 的标准缩写。使用 `Principal` 表示稳定主体，使用 `certificate` 表示可轮换凭据，使用 `issuer` 表示签发来源。库名、Cargo feature、API 和固定字段保持原样。

日期：2026-12-21。基线提交：`7abe1f9`。状态：T0 只读依赖审查，未选择新依赖，未实现 TLS/mTLS/PKI。

## 1. 证据范围

本矩阵来自 `Cargo.toml`、`Cargo.lock`、`cargo metadata --locked --format-version 1`、`cargo tree --locked` 和源码引用扫描。许可证字段来自本地 Cargo registry metadata。2026-12-21 UTC 对指定依赖查阅了官方 crate 文档、官方仓库和公开安全公告。该检查不是完整的 RustSec/Cargo.lock 扫描，也不替代目标平台构建和互操作测试。

“已核实”只表示本地仓库证据成立。“待核实”表示需要网络、供应商资料、实际互操作或独立安全评审。“未选择”表示当前没有把候选加入产品依赖，不能写入能力清单、Discovery 或 Release 说明。

### 1.1 官方网络证据（检查日期：2026-12-21 UTC）

| 依赖 | 官方版本与平台事实 | 安全或维护事实 | 对当前锁定版本的结论 |
| --- | --- | --- | --- |
| [`rustls 0.23.46`](https://docs.rs/crate/rustls/0.23.46) | 官方文档说明支持 TLS 1.2/1.3、Rust 1.71+，并可选择 `ring` 或 `aws-lc-rs` provider。 | [Rustls 安全公告](https://github.com/rustls/rustls/security/advisories)中，GHSA-c8m5-c952-6cm4、GHSA-h2v8-394m-p7vv、GHSA-w44r-93j7-qv28 的修复版本均为 `>=0.23.46`；GHSA-2mjx-qc3c-rqvc 的修复版本为 `0.23.45`。官方版本列表已出现 `0.23.49`。 | `0.23.46` 达到上述公告的修复下限，但不是当前最新版本。未执行升级；仍需做完整锁文件安全扫描。 |
| [`tokio-rustls 0.26.4`](https://docs.rs/crate/tokio-rustls/0.26.4) | 官方文档定义为 Tokio 的异步 Rustls 流，依赖 Rustls `^0.23.27`；文档版本列表已出现 `0.26.6`。 | [tokio-rustls 安全公告页](https://github.com/rustls/tokio-rustls/security/advisories)在检查时没有已发布公告。该页面不覆盖其 Rustls 间接依赖的公告。 | 本地锁定版本早于 `0.26.6`，未升级。Rustls 的安全公告仍需按实际解析到的版本检查。 |
| [`rustls-webpki 0.103.16`](https://docs.rs/crate/rustls-webpki/0.103.16) | 官方文档说明调用方必须提供 trust anchors；只做 Web PKI 证书路径、名称和用途验证，不生成证书或密钥。版本列表已出现 `0.103.17`。 | [webpki 安全公告页](https://github.com/rustls/webpki/security/advisories)列出的修复下限包括 `0.103.10`、`0.103.12` 和 `0.103.13`，当前版本高于这些下限。 | 当前 pin 已越过已查公告的修复版本，但不是最新 patch。撤销策略和 CRL/OCSP 使用仍未由 Keylo 验收。 |
| [`reqwest 0.12.28`](https://docs.rs/crate/reqwest/0.12.28) | 官方文档列出 `rustls-tls`、手工根证书、系统根证书和代理功能；系统代理默认启用。版本列表已出现 `0.13.5`。 | [reqwest 安全公告页](https://github.com/seanmonstar/reqwest/security/advisories)在检查时没有已发布公告。 | 版本早于当前 `0.13.5`，未升级。每个外呼仍需单独设置主机名、信任根、代理、超时、重定向和响应大小策略。 |
| [`sqlx 0.9.1`](https://docs.rs/crate/sqlx/latest) | 官方文档记录 `0.9.1`、Rust 1.94+、PostgreSQL/MySQL/SQLite 支持和 `tls-rustls-ring-webpki` 选项；许可证为 MIT OR Apache-2.0。 | [SQLx 安全公告页](https://github.com/transact-rs/sqlx/security/advisories)在检查时没有已发布公告。 | 本地锁定版本与官方最新稳定版本一致。数据库服务器 TLS、连接池、迁移权限和证书链仍需目标环境验收。 |
| [`jsonwebtoken 10.3.0`](https://docs.rs/crate/jsonwebtoken/10.3.0) | 官方源文件记录 Rust 1.85+、MIT 许可证，并标记为 `passively-maintained`；文档提供 JWT/JWK API 和显式的 `dangerous` 解码模块。 | [GHSA-h395-gr6q-cpjc](https://github.com/Keats/jsonwebtoken/security/advisories/GHSA-h395-gr6q-cpjc)说明 `<10.3.0` 存在 claim 类型混淆，`10.3.0` 为修复版本。官方版本列表已出现 `12.0.0`。 | `10.3.0` 达到该公告的修复版本，但版本已落后且维护状态有限。未升级；必须继续由 Keylo 校验 issuer、audience、`kid`、时间和撤销规则。 |
| [`webauthn-rs 0.6.3`](https://docs.rs/crate/webauthn-rs/latest) | 官方源文件记录 `0.6.3`、MPL-2.0、Rust 1.89+；官方文档强调 challenge state 必须保存在服务端，`danger-allow-state-serialisation` 会重新启用序列化风险。 | [项目安全策略](https://github.com/kanidm/webauthn-rs/blob/master/SECURITY.md)通常只支持最新 release 和主分支；[GHSA-22w3-693w-x895](https://github.com/kanidm/webauthn-rs/security/advisories/GHSA-22w3-693w-x895)的修复线为 `webauthn-rs-core >=0.6.1-dev`。 | `0.6.3` 高于公告修复线。当前 feature 仍需要服务端存储、origin/RP ID 和重放回归测试；不表示浏览器或硬件互操作已完成。 |

版本列表中出现更高版本只用于记录上游状态，不表示本次允许或建议升级。上述公告查询没有覆盖所有间接依赖，也没有生成生产安全结论。

## 2. T0 基线直接依赖

| 依赖 | 锁定版本 | License 字段 | 当前使用 | 默认安全边界 | 状态 |
| --- | --- | --- | --- | --- | --- |
| `rustls` | 0.23.46 | Apache-2.0 OR ISC OR MIT | `reqwest`、SQLx 和测试链路使用 Rustls；应用没有直接 TLS listener | `default-features=false`、`ring`、`std`、`tls12`；主机名、链、客户端证书策略仍需应用显式配置 | 已核实依赖配置；listener/mTLS 未实现 |
| `tokio-rustls` | 0.26.4 | MIT OR Apache-2.0 | 主要出现在 legacy HTTPS fixture | `ring`、`logging`、`tls12`；异步握手、超时、取消和证书策略仍需调用方定义 | 已核实 fixture 使用；生产入口未实现 |
| `rustls-webpki` | 0.103.16 | ISC | 由 Rustls/SQLx Rustls 链接使用，仓库显式 pin 修复版本 | 负责 WebPKI 验证组件，不自动决定受信根、主机名或撤销运营策略 | 已核实版本 pin；运营策略待核实 |
| `reqwest` | 0.12.28 | MIT OR Apache-2.0 | OIDC discovery、JWKS、OAuth 外呼和 SMTP 测试辅助 | `default-features=false`、`rustls-tls`、`json`；重定向、代理、超时和服务端身份需要逐调用方设置 | 已核实调用；统一外呼矩阵待 T0/T1 |
| `sqlx` | 0.9.1 | MIT OR Apache-2.0 | PostgreSQL 访问、migration、事务和租户/RLS 路径 | `runtime-tokio`、`tls-rustls-ring-webpki`、PostgreSQL；数据库名称验证、证书信任和连接池边界由配置与调用方负责 | 已核实生产依赖；远程 TLS 运行验收待执行 |
| `jsonwebtoken` | 10.3.0 | MIT | JWT 签发、解析和 keyset 校验 | 启用 `aws_lc_rs`；issuer、audience、kid、过期和撤销语义由 Keylo 代码负责 | 已核实当前 JWT；证书绑定 token 未实现 |
| `rsa` | 0.9.10 | MIT OR Apache-2.0 | JWT/密钥和加密相关代码，功能启用 `pem` | 不等同于 CA 签发器；密钥用途、文件权限和轮换由 Keylo 代码负责 | 已核实当前使用；PKI signer 未实现 |
| `aes-gcm` | 0.10.3 | Apache-2.0 OR MIT | 数据库密码、provider 凭据和 MFA 相关加密 | `std`；nonce、密钥来源和恢复边界由调用方负责 | 已核实当前使用 |
| `webauthn-rs` | 0.6.3 | MPL-2.0 | Passkey 注册、认证和凭据状态 | 启用 `danger-allow-state-serialisation`；必须由调用方限定 challenge、origin、RP ID 和序列化边界 | 已核实当前使用；许可证/feature 复核仍需保留 |
| `oauth2` | 5.0.0 | MIT OR Apache-2.0 | OAuth/OIDC 请求和 PKCE 辅助 | 具体 state、nonce、redirect、provider TLS 和 token 约束由 Keylo 代码负责 | 已核实当前使用 |
| `lettre` | 0.11.26 | MIT | SMTP 账户恢复和通知 | 启用 Tokio + Rustls TLS；服务器名称、证书信任、超时和重试由 SMTP 配置负责 | 已核实当前使用；真实 SMTP 互操作待部署验收 |
| `redis` | 1.2.0 | BSD-3-Clause | T0 基线的 Redis 后端和 Compose 故障矩阵 | 历史依赖的 TLS、ACL 和连接恢复由当时的配置负责 | 仅对应 T0 基线 |
| `tokio` / `tokio-util` | 1.51.0 / 0.7.18 | MIT | HTTP、数据库、任务运行和取消 | 使用 full/rt feature；取消、处理期限、任务锁和资源上限由业务代码负责 | 已核实当前使用 |

许可证字段是本地 metadata 结果，不是法律意见。T0 时 `keylo` 包自身没有填写 license 字段。
当前项目已在 `Cargo.toml` 声明 `AGPL-3.0-or-later`。依赖许可证清单仍需单独审查。

## 3. 开发和测试依赖

| 依赖 | 锁定版本 | License 字段 | 用途 | 边界 |
| --- | --- | --- | --- | --- |
| `openidconnect` | 4.1.0 | MIT | 仅 dev-dependency，用于 OIDC 测试和 fixture | 不代表生产 binary 已直接链接该 crate；真实 IdP 互操作仍需单独验收 |
| `axum-test` | 19.1.1 | MIT OR Apache-2.0 | 进程内 HTTP 测试 | 不代表真实 TCP/TLS、代理或浏览器行为 |
| `tower` | 0.5.3 | MIT OR Apache-2.0 | 测试和 middleware 组合 | 不代表部署拓扑行为 |
| `parking_lot` | 0.12.5 | MIT OR Apache-2.0 | 测试同步工具 | 不属于生产认证或 PKI 依赖 |

## 4. T0 候选方向

### 4.1 Rustls、X.509 和 CSR

`rustls`、`tokio-rustls` 和 `rustls-webpki` 是当前最接近的 TLS 组合。T0 只确认版本和 feature，不选定 listener 设计。T1 需要实际验证 TLS 1.3、受控 TLS 1.2 互操作、服务器名称、SAN、链、EKU、客户端证书、超时、连接排空、非法配置和取消行为。当前依赖树中没有直接的 CSR 生成、证书签发或证书解析产品模块；`rsa`、`pem` 和 `ring` 不能替代 X.509/CSR 设计。

官方 `rustls-webpki` 文档明确说明它不支持自签名证书、证书或密钥生成，也不提供任意扩展和主体展示；文档将 [`x509-parser`](https://docs.rs/x509-parser/latest/x509_parser/) 和 [`rcgen`](https://github.com/rustls/rcgen) 作为可组合的解析与生成候选。`x509-parser` 提供 RFC 5280 解析、可选签名验证和结构校验，但不承担 CA 签发；`rcgen` 可生成证书和 PKCS#10 CSR，且其文档提示不会自动校验证书签发者的 CA 约束。两者均未加入 `Cargo.toml`。当前 `asn1-rs` 只作为 `webauthn-rs-core` 的间接依赖出现，不代表 Keylo 已有 X.509/CSR 能力。

候选 X.509/CSR 库尚未加入 Cargo。选择前需要比较 API 约束、关键扩展处理、路径长度、名称限制、时间偏差、错误分类、许可证、维护状态和目标平台。不得先写入依赖再补安全评审。

### 4.2 KMS/HSM 与 signer

当前 `Cargo.toml` 没有 AWS KMS、PKCS#11、云 HSM 或独立 signer provider。`aws-lc-rs` 作为 `jsonwebtoken` 可选实现的间接依赖，不表示 KMS/HSM 集成，也不表示 FIPS 场景已验收。官方 [`aws-sdk-kms`](https://docs.rs/aws-sdk-kms/latest/aws_sdk_kms/) 是访问 AWS KMS 的异步服务客户端；AWS 文档说明 KMS 明文密钥材料不会离开 HSM 安全边界。官方 [`cryptoki`](https://docs.rs/cryptoki/latest/cryptoki/) 是 PKCS#11 Rust 封装，需要外部 PKCS#11 动态库或 SoftHSM；[OASIS PKCS#11 3.1](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/pkcs11-spec-v3.1.html) 是接口标准。上述资料只说明候选接口和外部前提，不表示 Keylo 已接入或已完成平台验证。

后续 provider 必须独立定义：不可导出密钥、最小签名接口、超时、取消、未知签名结果、审计、恢复和测试替身。T0 不生成根密钥，不导入生产密钥，不连接供应商服务。

### 4.3 SPIFFE/SPIRE

当前没有 SPIFFE/SPIRE crate 或 Workload API 实现。SPIFFE 官方概念文档说明 SVID 可是 X.509 证书或 JWT，Workload API 通过本地接口提供短期凭据和 trust bundle，并支持轮换；[Workload API 规范](https://spiffe.io/docs/latest/spiffe-specs/spiffe_workload_api/)定义了 gRPC 流式更新。SPIRE 官方文档将其描述为 SPIFFE API 的实现，包含 Server、Agent、工作负载证明和密钥管理插件（见 [SPIRE Concepts](https://spiffe.io/docs/latest/spire-about/spire-concepts/)）。

候选互操作需要确认 X.509-SVID、bundle、federation、Unix socket 权限、流更新、轮换和错误状态。消费外部 SPIFFE 身份不等于提供原生 Workload API。未通过跨进程互操作前不更新产品能力声明。

### 4.4 ACME

当前没有 ACME server/client crate 或实现。IETF [RFC 8555](https://datatracker.ietf.org/doc/html/rfc8555)定义客户端、服务器、账户密钥、域名控制 challenge、签发和撤销；Let's Encrypt 的[协议更新说明](https://letsencrypt.org/docs/acme-protocol-updates/)记录了生产与测试目录地址及兼容性要求。Rust 候选 [`instant-acme`](https://docs.rs/instant-acme/latest/instant_acme/)提供异步 RFC 8555 client，并覆盖续期信息、外部账户绑定、密钥轮换和撤销等可选能力，但未选入 Keylo。

私有 ACME server 与外部公有 CA client 是不同范围。候选审查要覆盖账户、nonce、challenge、名称限制、重放、续期、撤销、TLS 和外部服务故障。不得把域名控制证明当成一般工作负载身份。

## 5. 默认验证和错误边界

- Rustls、Reqwest、SQLx 和 Lettre 使用 Rustls feature，但它们的组合不能自动证明主机名、信任根、代理链或客户端证书验证符合产品要求。
- `rustls-webpki` 负责证书路径验证的库组件；撤销信息新鲜度、CRL/OCSP、bundle 分发和缓存收敛需要产品设计。
- `jsonwebtoken` 只处理 token 编解码和签名算法；issuer、audience、证书绑定、租户和在线撤销由 Keylo 入口负责。
- `webauthn-rs` 的危险序列化 feature 需要固定存储格式、challenge 生命周期和恢复测试；它不提供 CA 或工作负载 mTLS。
- 异步库返回的错误、取消和超时必须在 T1/T2/T4 逐项映射到拒绝、可重试、未知结果或人工核验。不得把网络超时解释为签发失败，也不得在未知签名结果时盲目重试。

## 6. 已核实、待核实和未选择

### 已核实

- Cargo.lock 中的版本和 Cargo metadata 的 license 字段如上。
- T0 基线使用 Reqwest/Rustls、SQLx/Rustls、JWT、RSA、AES-GCM、WebAuthn、OAuth、SMTP、Redis 和 Tokio。
- T0 基线没有直接的 CA、CSR、SPIFFE、ACME 或 KMS/HSM provider 依赖。
- 已在 2026-12-21 UTC 查阅本节 1.1 中列出的官方版本页、维护页和安全公告页。
- `rustls 0.23.46`、`rustls-webpki 0.103.16`、`jsonwebtoken 10.3.0` 和 `webauthn-rs 0.6.3` 均达到本次列出的已知公告修复下限；这不是完整依赖扫描结论。

### 待核实

- Cargo.lock 全量 RustSec/Cargo audit 结果、所有间接依赖的许可证与安全公告，以及本地构建目标之外的平台支持。
- 上游版本继续变化后的维护状态、许可证变更和公告影响。当前记录的更高版本只作为上游状态，不代表允许升级。
- Rustls/Reqwest/SQLx 外呼的真实服务器名称、代理和证书链失败行为。
- X.509/CSR 库的关键扩展限制、签名结果错误分类和序列号安全。
- KMS/HSM provider 的不可导出密钥、未知结果和恢复行为。
- SPIFFE/SPIRE、ACME 与真实跨进程客户端的互操作。

### 未选择

- 不添加任何新 Cargo 依赖。
- 不声明 TLS listener、mTLS、RFC 8705、私有 CA、SPIFFE Workload API 或 ACME 已支持。
- 不为 T0 生成生产证书、根密钥、CSR 或 trust bundle。

## 7. T0 后续门禁

1. 维护者确认本矩阵和许可证边界。
2. 完成候选库安全历史、维护状态、平台和默认验证行为的网络复核。
3. 冻结 TLS/X.509/CSR、signer、SPIFFE 和 ACME 的最小候选集合。
4. 为每个候选定义合成 fixture、负例、超时、取消、错误分类和独立互操作命令。
5. 在没有上述证据前，不修改 Cargo 依赖，不进入 T1 实现，不更新 API/Discovery/Release 能力声明。

本文是 T0 依赖审查证据，不是新功能实现或生产验收。
