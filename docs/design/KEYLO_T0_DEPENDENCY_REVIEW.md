# Keylo T0 依赖候选审查矩阵

## 术语和命名规则

| Term | 中文 | 职责 | 排除项 |
| --- | --- | --- | --- |
| TLS library | TLS 库 | 提供协议握手、证书验证和加密算法接口 | 不代表 Keylo 已提供 TLS listener 或 mTLS API |
| X.509 / CSR | X.509 证书 / 证书签名请求 | 描述证书链、主体、扩展和持钥申请 | 不把 CSR 中的自报字段当作授权结果 |
| PKI provider | PKI 提供方 | 提供 CA、KMS、HSM 或外部 issuer 的受限签发能力 | 不提供任意字节签名接口 |
| Workload identity | 工作负载身份 | 将服务身份映射到已注册 Principal | 不等同于证书或 access token |
| SPIFFE / ACME | SPIFFE / 自动证书管理环境 | 分别描述工作负载身份和证书自动化协议 | 当前未接入 Keylo 运行路径 |

命名规则：使用 TLS、mTLS、X.509、CSR、PKI、CA、KMS、HSM、SPIFFE、ACME、PEP、PDP 的标准缩写。使用 `Principal` 表示稳定主体，使用 `certificate` 表示可轮换凭据，使用 `issuer` 表示签发来源。库名、Cargo feature、API 和固定字段保持原样。

日期：2026-12-21。基线提交：`5455a8a`。状态：T0 只读依赖审查，未选择新依赖，未实现 TLS/mTLS/PKI。

## 1. 证据范围

本矩阵来自 `Cargo.toml`、`Cargo.lock`、`cargo metadata --locked --format-version 1`、`cargo tree --locked` 和源码引用扫描。许可证字段来自本地 Cargo registry metadata。没有访问外部漏洞数据库、维护者公告、供应商支持矩阵或网络服务，因此维护状态、近期安全历史和跨平台实机兼容仍标为待核实。

“已核实”只表示本地仓库证据成立。“待核实”表示需要网络、供应商资料、实际互操作或独立安全评审。“未选择”表示当前没有把候选加入产品依赖，不能写入能力清单、Discovery 或 Release 说明。

## 2. 当前直接依赖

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
| `redis` | 1.2.0 | BSD-3-Clause | 当前 Redis backend 和 Compose 故障矩阵 | TLS/ACL/连接恢复由 URL、secret 和调用方配置负责；不代表 PostgreSQL-only 运行时必须启用 | 已核实当前使用 |
| `tokio` / `tokio-util` | 1.51.0 / 0.7.18 | MIT | HTTP、数据库、任务运行和取消 | 使用 full/rt feature；取消、处理期限、任务锁和资源上限由业务代码负责 | 已核实当前使用 |

许可证字段是本地 metadata 结果，不是法律意见。`keylo` 包自身没有填写 license 字段，发布前仍需补齐项目许可证决策和依赖清单审查。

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

候选 X.509/CSR 库尚未加入 Cargo。选择前需要比较 API 约束、关键扩展处理、路径长度、名称限制、时间偏差、错误分类、许可证、维护状态和目标平台。不得先写入依赖再补安全评审。

### 4.2 KMS/HSM 与 signer

当前 `Cargo.toml` 没有 AWS KMS、PKCS#11、云 HSM 或独立 signer provider。`aws-lc-rs` 作为 `jsonwebtoken` 可选实现的间接依赖，不表示 KMS/HSM 集成，也不表示 FIPS 场景已验收。后续 provider 必须独立定义：不可导出密钥、最小签名接口、超时、取消、未知签名结果、审计、恢复和测试替身。T0 不生成根密钥，不导入生产密钥，不连接供应商服务。

### 4.3 SPIFFE/SPIRE

当前没有 SPIFFE/SPIRE crate 或 Workload API 实现。候选互操作需要确认 X.509-SVID、bundle、federation、Unix socket 权限、流更新、轮换和错误状态。消费外部 SPIFFE 身份不等于提供原生 Workload API。未通过跨进程互操作前不更新产品能力声明。

### 4.4 ACME

当前没有 ACME server/client crate 或实现。私有 ACME server 与外部公有 CA client 是不同范围。候选审查要覆盖账户、nonce、challenge、名称限制、重放、续期、撤销、TLS 和外部服务故障。不得把域名控制证明当成一般工作负载身份。

## 5. 默认验证和错误边界

- Rustls、Reqwest、SQLx 和 Lettre 使用 Rustls feature，但它们的组合不能自动证明主机名、信任根、代理链或客户端证书验证符合产品要求。
- `rustls-webpki` 负责证书路径验证的库组件；撤销信息新鲜度、CRL/OCSP、bundle 分发和缓存收敛需要产品设计。
- `jsonwebtoken` 只处理 token 编解码和签名算法；issuer、audience、证书绑定、租户和在线撤销由 Keylo 入口负责。
- `webauthn-rs` 的危险序列化 feature 需要固定存储格式、challenge 生命周期和恢复测试；它不提供 CA 或工作负载 mTLS。
- 异步库返回的错误、取消和超时必须在 T1/T2/T4 逐项映射到拒绝、可重试、未知结果或人工核验。不得把网络超时解释为签发失败，也不得在未知签名结果时盲目重试。

## 6. 已核实、待核实和未选择

### 已核实

- Cargo.lock 中的版本和 Cargo metadata 的 license 字段如上。
- 当前生产运行使用 Reqwest/Rustls、SQLx/Rustls、JWT、RSA、AES-GCM、WebAuthn、OAuth、SMTP、Redis 和 Tokio 依赖。
- 当前不存在直接的 CA、CSR、SPIFFE、ACME 或 KMS/HSM provider 依赖。

### 待核实

- 所有候选库当前安全公告、维护状态、许可证变更和目标平台矩阵。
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
