# T7 四运行模式产品验收矩阵

## 1. 范围与前置证据

本文按[身份与信任开发计划](KEYLO_IDENTITY_TRUST_DEVELOPMENT_PLAN.md)第 9、13 节和[身份与信任架构](../design/KEYLO_IDENTITY_TRUST_ARCHITECTURE.md)定义 T7 范围。本文冻结 Standalone PKI 第一实现切片，并列出 T7 后续验收证据。

T6.1-C 已在提交 `0b5ccaf` 完成本机 SPIRE 流更新、SVID 轮换、信任包更新和 `spire-agent` 重启恢复验收。[计划记录](README.md#L38)列出运行环境、结果、[验收脚本](../../scripts/spire_rotation_stream_acceptance.sh)和[Rust 验收测试](../../tests/spire_rotation_acceptance.rs)。标记为 `#[ignore]` 的 Rust 验收测试通过 1/1。

T6.1-D 已在提交 `bd5624b` 完成本机双信任域联邦授权和撤销验收。[计划记录](README.md#L45)列出运行结果、[验收脚本](../../scripts/spire_federation_acceptance.sh)和[Rust 验收测试](../../tests/spire_federation_acceptance.rs)。撤销前后测试各通过 1/1。提交 `c61614b` 将 C、D 结果写入[开发计划入口](README.md)。

这些结果来自本机 ARM64 Docker、SPIRE 1.17.0 和测试信任域。T7 的模式和生产证据仍需分别记录。

现有模式的源代码见 [KeyloMode](../../src/config.rs#L85)、[模式路由过滤](../../src/middleware/mode.rs#L11)、[模块清单](../../src/mode_manifest.rs#L118)、[任务清单](../../src/task_catalog.rs#L1)、[private CA 路由](../../src/routes/private_ca.rs#L12)和[服务路由组装](../../src/startup.rs#L1016)。

## 2. 四模式范围矩阵

| 模式 | 当前行为与第一切片范围 |
| --- | --- |
| Standalone Admin / `standalone-admin` | 保持当前路由、任务和默认模式。`ThirdPartyUserImport` 继续允许。当前 private CA API 入口继续挂载。 |
| Standalone IAM / `standalone-iam` | 保持当前共享 IAM 路由、8 组组织/资源/客服路径 404 和 `ThirdPartyUserImport` 拒绝行为。当前 private CA API 入口继续挂载。 |
| SaaS Platform / `saas-platform` | 保持当前路由、SaaS 模块和 `ThirdPartyUserImport` 行为。当前 private CA API 入口继续挂载。 |
| Standalone PKI / `standalone-pki` | 当前尚未实现。第一切片新增该配置值和模块清单。PostgreSQL 是启动必需项。保留必要的初始化、就绪状态和具名管理员认证。复用现有 private CA API。继续核验已有 Organization scope 的 PKI 配置。关闭组织管理、资源、客服、租户自助、权益、配额及 `ThirdPartyUserImport`。不新增组织管理路由。 |

### 2.1 兼容与禁用规则

- 未设置 `KEYLO_MODE` 时继续使用 `standalone-admin`。
- Standalone PKI 保留必要的初始化页面、状态和初始化入口。就绪状态反映 PostgreSQL 连接和 PKI 模块状态。
- Standalone PKI 的私有 CA API 使用现有具名管理员认证、授权和审计边界。已有 Organization scope 仍由 PKI 入口核验。第一切片不挂载组织管理路由。
- Standalone PKI 对组织管理、资源、客服、租户自助、权益、配额和 `ThirdPartyUserImport` 返回 404。禁用路由先于身份验证和业务处理函数拒绝请求。
- Standalone Admin、Standalone IAM 和 SaaS Platform 保持已有路由及任务许可。特别保留 Standalone IAM 当前可访问的 private CA API。
- 新模式不自动启动机器 mTLS listener。`MTLS_ENABLED` 继续单独控制 listener。
- 新模式不启动新的证书续期或 CRL 后台任务进程。任务接线另行实现和验收。
- 无效 `KEYLO_MODE` 保持 fail closed。`/setup/status` 和 `/v1/platform/mode` 返回实际模式和模块、依赖状态，不返回凭据。

### 2.2 依赖与任务矩阵

T7 的身份、证书、授权和调度持久状态以 PostgreSQL 17 作为唯一可信来源。所有模式的数据库验收都使用隔离 PostgreSQL 17。

| 能力 | Standalone Admin | Standalone IAM | SaaS Platform | Standalone PKI 第一切片 |
| --- | --- | --- | --- | --- |
| PostgreSQL | 保持当前启动设置 | 保持当前启动设置 | 保持当前启动设置 | 必须配置且可连接。就绪检查验证实际连接。显式内存 fallback 不算通过。 |
| scheduler、entitlement、quota | 保持当前模块状态 | 保持当前模块状态 | 保持当前模块状态 | 关闭 SaaS 模块。PKI 状态仍写入 PostgreSQL。 |
| SMTP / Mailpit | 只用于需要邮件的验收流程 | 同左 | 同左 | 只用于需要邮件的认证或通知流程 |
| Redis 8 | 只用于已选的 Redis 路径 | 同左 | 同左 | 只用于已选的事件路径。无需为模式启动自动增加 Redis 依赖。 |
| `ThirdPartyUserImport` | 允许 | 禁止 | 允许 | 禁止 |
| `private-ca-certificate-renewal`、`private-ca-crl-refresh` | 保持当前未接入状态 | 保持当前未接入状态 | 保持当前未接入状态 | 第一切片不启动。后台任务接线另行验收。 |
| 签发服务与签名程序 | 按当前行为 | 按当前行为 | 按当前行为 | 不要求每个部署启用本地签名程序。测试分开覆盖 synthetic metadata、临时 OpenSSL 测试签名进程和外部签发服务。 |

`available` 是模块清单的静态信息。就绪状态和实际进程状态分别记录。

### 2.3 TLS 与证书签发边界

| 路径 | 本机可验收内容 | T7 未覆盖的内容 |
| --- | --- | --- |
| 原生 TLS | TLS 1.3 listener、测试证书和握手拒绝行为 | 生产主机名、生产证书链、生产根证书分发和生产网络拓扑 |
| 机器 mTLS | `MachineMtlsListener`、本机测试 CA、URI SAN、双 workload、信任包更新和旧证书拒绝 | 跨主机传播、跨操作系统 ACL、真实网络故障和生产信任分发 |
| TLS 代理 | 本机可测试公开 TLS 终止和可信来源配置 | RFC 9440 代理身份核验链仍需单独验收。普通转发头只提供网络来源信息。 |
| 本地签发服务 | synthetic metadata 边界。临时目录中的 OpenSSL 测试 CA、独立测试签名进程及 PostgreSQL 提交 | 生产 CA、生产私钥、KMS/HSM、生产服务账户和生产故障恢复 |
| 外部签发服务 | 可在本机测试 provider metadata、失败分类和测试响应 | 真实外部签发服务凭据、生产端点、正式 CA 信任关系和获准的生产签发 |

## 3. 实例、故障与恢复验收

### 3.1 单实例和双实例

- 每个模式使用单个 Keylo 进程连接隔离 PostgreSQL 17。记录启动、readiness、模式路由和当前许可任务。
- 双实例验收启动两个真实 Keylo 进程，并让两者连接同一个真实隔离 PostgreSQL 17。检查并发写入、同一请求重复提交、租户范围和现有任务领取结果。
- Redis stream 测试单独记录跨实例事件消费和恢复情况。PostgreSQL 故障切换另行验收。
- PostgreSQL HA、节点切换和生产恢复指标需要对应的多节点环境和运行结果。

### 3.2 故障与恢复矩阵

| 场景 | 目标结果 |
| --- | --- |
| PostgreSQL 暂停或不可连接 | readiness 返回不可用。数据库恢复后 readiness 返回可用。 |
| Redis 中断，且所选路径使用 Redis | 消费者按当前重连行为恢复。记录两个进程各自处理的事件和清理结果。 |
| 签名进程 socket 或签发服务不可用 | 记录稳定错误和重试分类。失败操作不产生不完整签发记录。 |
| 证书或 CRL 输入被拒绝 | 检查 order、issued、revocation 和 audit 记录的实际状态。 |
| 备份、恢复、升级或回滚 | 使用合成数据检查恢复后的 schema、记录、权限和迁移结果。记录运行时间和数据范围。 |

### 3.3 已记录的测量值与待确定目标

| 类别 | 当前记录 | 仍待确定 |
| --- | --- | --- |
| 本机负载 | T0 记录 `load_test` 通过 3/3。T0 给 p95、p99 设了 1000 ms 隔离诊断预算，给最大值设了 2000 ms 隔离诊断预算。 | health、error 和 mixed 场景的 p50、p95、p99、最大值见[历史计划记录](KEYLO_DEVELOPMENT_PLAN.md)。该预算只适用于本机隔离诊断。 |
| RPO / RTO | T0 没有给出生产 RPO 或 RTO 数值。 | 产品目标、备份/恢复测量、数据丢失范围和故障切换时间仍需实际证据。通过阈值须按身份与信任计划冻结。 |
| PostgreSQL HA | 本机双 Keylo 进程共享一个 PostgreSQL 17 实例，可证明应用层并发和共享数据行为。 | 数据库 HA、跨节点恢复及其 RPO/RTO 需要获准的多节点环境。 |

## 4. 浏览器、客户端与发布证据

- 本机 UI 验收使用运行中的 Keylo 服务和真实浏览器。检查具名管理员登录、PKI 生命周期操作、跨租户拒绝、错误提示和权限边界。模拟 API 结果单独记录。真实服务结果引用浏览器对实际 HTTP 服务的请求。
- 硬件 Passkey 验收使用真实兼容浏览器、实际硬件验证器和用户交互。记录浏览器、操作系统、RP ID、origin 和结果。
- Go、Rust 和 Java 客户端连接真实 Keylo 进程。记录客户端版本、服务端 SHA、TLS/mTLS 配置、请求结果和拒绝例。
- T7 需要至少两套独立运行环境。按 T0 记录操作系统和版本。本机 ARM64 Docker 只记录为一套环境。
- 本机可构建候选镜像、计算 digest、生成 SBOM/provenance 并检查字段关联。Release 证据引用受信 Release 工作流、独立 main CI、Cosign 签名验证、Git Tag 和 Release 资产的远端结果。
- 生产凭据、生产信任锚分发和生产切换按单独授权窗口处理。Tag、Release 和部署按[Release 规范](../operations/RELEASE_POLICY.md)及[Release 产物元数据检查](../operations/RELEASE_ARTIFACT_GATE.md)执行。

## 5. 验收顺序与命令

1. 扩展现有模式测试，覆盖 Standalone PKI 的解析、模块清单、启动依赖、禁用路由和任务拒绝。
2. 对四种模式分别运行单进程 PostgreSQL 17 验收。对共享状态流程运行两个真实 Keylo 进程，并让两者连接同一 PostgreSQL 17 实例。
3. 运行私有 CA HTTP、签发服务、TLS、备份和恢复的定向测试。Redis 8 只用于已选定的事件路径。
4. 完成真实浏览器、Go/Rust/Java 客户端和两套运行环境验收。发布证据单独引用远端结果。
5. 记录模式、依赖版本、端口、命令、退出码、数据库结果和清理结果。

### 5.1 现有模式和依赖测试

全套 Rust、PostgreSQL 17 和 Mailpit 测试使用 `./scripts/run_tests.sh`。默认宿主机端口为 PostgreSQL `55432`、Mailpit SMTP `11025` 和 API `18025`。脚本执行普通测试，不运行 `#[ignore]` 用例。

```sh
cargo fmt --all -- --check
cargo check --locked --workspace --all-targets
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --test mode_route_matrix -- --nocapture
cargo test --locked --lib mode_manifest::tests -- --nocapture
cargo test --locked --lib task_catalog::tests -- --nocapture
cargo test --locked --test readiness_fault_matrix -- --nocapture
cargo test --locked --test integration_test test_platform_mode_manifest_endpoint_reports_mode_boundaries -- --nocapture
cargo test --locked --test tls_config -- --nocapture
cargo test --locked --test tls_listener -- --nocapture
```

### 5.2 隔离 PKI、备份和实例测试

以下数据库验收使用 `TEST_DATABASE_URL` 指向隔离 PostgreSQL 17。OpenSSL 测试签名进程在临时目录生成测试材料。

```sh
cargo test --locked --test private_ca_http_acceptance -- --ignored --nocapture
cargo test --locked --test private_ca_signer_issuance_acceptance -- --ignored --nocapture
cargo test --locked --test private_ca_openssl_signer_postgres_acceptance -- --ignored --nocapture
cargo test --locked --test private_ca_openssl_signer_process_acceptance -- --ignored --nocapture
cargo test --locked --test backup_restore_acceptance -- --ignored --nocapture
cargo test --locked --test upgrade_rollback_rehearsal -- --ignored --nocapture
```

多实例撤销事件测试需单独提供隔离 Redis 8。

```sh
REDIS_URL=redis://127.0.0.1:<isolated-port> cargo test --locked --test machine_revocation_stream_multi_instance_matrix -- --ignored --nocapture
```

执行前把尖括号中的端口替换为空闲端口。现有 Redis Stream 测试覆盖消费者之间的事件传播。完整双 Keylo 进程 HTTP 验收尚无现成命令，需在独立实现切片中新增明确的测试目标和运行命令。

## 6. 候选回滚边界

- Standalone PKI 的模式解析、模块清单、PostgreSQL 必需依赖、初始化/就绪状态、private CA 路由和禁用路由作为一个独立代码切片。
- 验收失败时回退该切片，恢复原三模式的解析、路由和任务行为。保留已有 PostgreSQL 数据和审计记录。
- 证书续期和 CRL 后台任务进程启动接线另行实现和验收。后续若接线验收失败，停止新进程并保留已存任务记录。
- 需要 schema migration 时，为迁移单独定义验收和回退步骤。
