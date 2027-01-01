# T7 四运行模式产品验收矩阵

## 1. 范围与前置证据

本文按[历史身份与信任开发计划](https://github.com/bruceblink/Keylo/blob/673c7275b462ee6eb811790c8d6607e9fa24018a/docs/plans/KEYLO_IDENTITY_TRUST_DEVELOPMENT_PLAN.md)第 9、13 节和[身份与信任架构](../design/KEYLO_IDENTITY_TRUST_ARCHITECTURE.md)定义 T7 范围。第 2–6 节的 Standalone PKI 第一实现切片范围在提交 `ecf2f35` 冻结。第 7 节追加后续本机实测结果，不扩大冻结范围，也不把本机证据列为生产验收。

T6.1-C 已在提交 `0b5ccaf` 完成本机 SPIRE 流更新、SVID 轮换、信任包更新和 `spire-agent` 重启恢复验收。[本机验收记录](https://github.com/bruceblink/Keylo/blob/673c7275b462ee6eb811790c8d6607e9fa24018a/docs/plans/README.md#t61-c-本机验收提交-0b5ccaf旧基线-0869b28)列出运行环境、结果、[验收脚本](../../scripts/spire_rotation_stream_acceptance.sh)和[Rust 验收测试](../../tests/spire_rotation_acceptance.rs)。标记为 `#[ignore]` 的 Rust 验收测试通过 1/1。

T6.1-D 已在提交 `bd5624b` 完成本机双信任域联邦授权和撤销验收。[本机验收记录](https://github.com/bruceblink/Keylo/blob/673c7275b462ee6eb811790c8d6607e9fa24018a/docs/plans/README.md#t61-d-双域联邦本机验收提交-bd5624b旧基线-0869b28)列出运行结果、[验收脚本](../../scripts/spire_federation_acceptance.sh)和[Rust 验收测试](../../tests/spire_federation_acceptance.rs)。撤销前后测试各通过 1/1。提交 `c61614b` 将 C、D 结果写入[历史开发计划入口](https://github.com/bruceblink/Keylo/blob/673c7275b462ee6eb811790c8d6607e9fa24018a/docs/plans/README.md)。

这些结果来自本机 ARM64 Docker、SPIRE 1.17.0 和测试信任域。T7 的模式和生产证据仍需分别记录。

CRL 发布已在提交 `3786abef` 完成本机验收。续期签发和结果查询已在提交 `75003198` 完成本机验收。可信代理已在提交 `4d0150cc` 完成本机验收。范围和证据见 §7.28。T7 候选 `39460c6` 的本机证据见 §7.29。

SPIRE 监听器信任包刷新和机器证书撤销传播已分别完成本机验收。提交与边界见 §7.30。

续期告警与只查询恢复已在提交 `bc71227` 完成本机验收。组合候选的专项结果见 §7.31。

双实例同时启动的管理员初始化修复已在提交 `e7dc681` 完成本机验收。详见 §7.32。

机器连接排空期限修复、数据库切换和跨语言 TLS 的候选证据见 §7.33。完整 T7 验收仍未完成。

签发机构停用与信任更新演练见 §7.34。

PostgreSQL 备份恢复、迁移和升级回滚专项见 §7.35。

证书与 CRL 时间边界测试见 §7.36。

私有 CA 快照恢复演练见 §7.37。

机器证书撤销的跨集群恢复和真实 HAProxy 可信机器代理的本机结果见
[当时的候选计划 08.33](https://github.com/bruceblink/Keylo/blob/3afc0abc7d5d98cd7df5df3ef6792e9e2039d268/docs/plans/01-keylo-development-plan.md#0833-机器证书撤销跨集群恢复验收)和
[08.34](https://github.com/bruceblink/Keylo/blob/3afc0abc7d5d98cd7df5df3ef6792e9e2039d268/docs/plans/01-keylo-development-plan.md#0834-haproxy-可信机器代理验收)记录对应验收证据。

现有模式的源代码见 [KeyloMode](../../src/config.rs#L85)、[模式路由过滤](../../src/middleware/mode.rs#L11)、[模块清单](../../src/mode_manifest.rs#L118)、[任务清单](../../src/task_catalog.rs#L1)、[private CA 路由](../../src/routes/private_ca.rs#L12)和[服务路由组装](../../src/startup.rs#L1016)。

## 2. 四模式范围矩阵

| 模式 | 当前行为与第一切片范围 |
| --- | --- |
| Standalone Admin / `standalone-admin` | 保持当前路由、任务和默认模式。`ThirdPartyUserImport` 继续允许。当前 private CA API 入口继续挂载。 |
| Standalone IAM / `standalone-iam` | 保持当前共享 IAM 路由、8 组组织/资源/客服路径 404 和 `ThirdPartyUserImport` 拒绝行为。当前 private CA API 入口继续挂载。 |
| SaaS Platform / `saas-platform` | 保持当前路由、SaaS 模块和 `ThirdPartyUserImport` 行为。当前 private CA API 入口继续挂载。 |
| Standalone PKI / `standalone-pki` | 提交 `ed5168d` 已新增该配置值和模块清单。第一切片要求 PostgreSQL 作为启动必需项，保留必要的初始化、就绪状态和具名管理员认证，复用现有 private CA API，并核验已有 Organization scope 的 PKI 配置。关闭组织管理、资源、客服、租户自助、权益、配额及 `ThirdPartyUserImport`。不新增组织管理路由。 |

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
| 机器撤销重放 | 使用 PostgreSQL | 同左 | 同左 | 启用机器监听或可信代理时使用 PostgreSQL |
| `ThirdPartyUserImport` | 允许 | 禁止 | 允许 | 禁止 |
| `private-ca-certificate-renewal`、`private-ca-crl-refresh` | 保持当前未接入状态 | 保持当前未接入状态 | 保持当前未接入状态 | 第一切片不启动。后台任务接线另行验收。 |
| 签发服务与签名程序 | 按当前行为 | 按当前行为 | 按当前行为 | 不要求每个部署启用本地签名程序。测试分开覆盖 synthetic metadata、临时 OpenSSL 测试签名进程和外部签发服务。 |

`available` 是模块清单的静态信息。就绪状态和实际进程状态分别记录。

### 2.3 TLS 与证书签发边界

| 路径 | 本机可验收内容 | T7 未覆盖的内容 |
| --- | --- | --- |
| 原生 TLS | TLS 1.3 listener、测试证书和握手拒绝行为 | 生产主机名、生产证书链、生产根证书分发和生产网络拓扑 |
| 机器 mTLS | `MachineMtlsListener`、本机测试 CA、URI SAN、双 workload、信任包更新和旧证书拒绝 | 跨主机传播、跨操作系统 ACL、真实网络故障和生产信任分发 |
| TLS 代理 | 本机测试公开 TLS 终止和可信来源配置。HAProxy 3.2 专项使用测试根直接签发及两级中间 CA 签发的证书，验证 RFC 9440 身份与链转发、双向 TLS、代理摘要和客户端绑定撤销。客户端和代理转发的链缺少证书时，请求被拒绝。 | 跨主机网络、生产代理配置、其他代理兼容性和证书分发需分别验收。测试代理关闭会话恢复。普通转发头只提供网络来源信息。 |
| 本地签发服务 | synthetic metadata 边界。临时目录中的 OpenSSL 测试 CA、独立测试签名进程及 PostgreSQL 提交 | 生产 CA、生产私钥、KMS/HSM、生产服务账户和生产故障恢复 |
| 外部签发服务 | 可在本机测试 provider metadata、失败分类和测试响应 | 真实外部签发服务凭据、生产端点、正式 CA 信任关系和获准的生产签发 |

## 3. 实例、故障与恢复验收

### 3.1 单实例和双实例

- 每个模式使用单个 Keylo 进程连接隔离 PostgreSQL 17。记录启动、readiness、模式路由和当前许可任务。
- 双实例验收启动两个真实 Keylo 进程，并让两者连接同一个真实隔离 PostgreSQL 17。检查并发写入、同一请求重复提交、租户范围和现有任务领取结果。
- 两个续期进程处理六张合成源证书的批量扫描、签发和重复扫描结果见[当时的候选计划 08.36](https://github.com/bruceblink/Keylo/blob/3afc0abc7d5d98cd7df5df3ef6792e9e2039d268/docs/plans/01-keylo-development-plan.md#0836-双进程证书续期批量验收)。测试使用同一签发策略和 CSR。
- 不同租户的续期策略、签发结果和未批准主题对照见[当时的候选计划 08.37](https://github.com/bruceblink/Keylo/blob/3afc0abc7d5d98cd7df5df3ef6792e9e2039d268/docs/plans/01-keylo-development-plan.md#0837-双进程续期策略隔离验收)。
- 机器撤销测试单独记录 PostgreSQL 发布、各实例重放和失败恢复。PostgreSQL 故障切换另行验收。
- PostgreSQL HA、节点切换和生产恢复指标需要对应的多节点环境和运行结果。

### 3.2 故障与恢复矩阵

| 场景 | 目标结果 |
| --- | --- |
| PostgreSQL 暂停或不可连接 | readiness 返回不可用。数据库恢复后 readiness 返回可用。 |
| 机器撤销发布事务失败 | outbox 保持待发布，恢复后发布并由各实例重放。检查撤销连接关闭及其他连接不受影响。 |
| 签名进程 socket 或签发服务不可用 | 记录稳定错误和重试分类。失败操作不产生不完整签发记录。 |
| 证书或 CRL 输入被拒绝 | 检查 order、issued、revocation 和 audit 记录的实际状态。 |
| 备份、恢复、升级或回滚 | 使用合成数据检查恢复后的 schema、记录、权限和迁移结果。记录运行时间和数据范围。 |

四模式本机 PostgreSQL 正常停服和恢复、原 Console 会话继续使用的结果见
[当时的候选计划 08.40](https://github.com/bruceblink/Keylo/blob/3afc0abc7d5d98cd7df5df3ef6792e9e2039d268/docs/plans/01-keylo-development-plan.md#0840-四模式-postgresql-停服与恢复验收)记录对应结果。
本项使用同一容器和数据集群。跨主机切换及生产恢复目标仍需单独验收。
首个管理员的 TOTP 绑定在独立 PostgreSQL 集群恢复后继续生效的结果见
[当时的候选计划 08.42](https://github.com/bruceblink/Keylo/blob/3afc0abc7d5d98cd7df5df3ef6792e9e2039d268/docs/plans/01-keylo-development-plan.md#0842-首个管理员双因素认证的跨集群恢复验收)。该项使用原认证器和原 MFA 密钥。
Keylo `v3.0.1` 的 Fly.io 单机部署、Cloudflare 代理和 Neon 数据库检查见
[当时的候选计划 08.43](https://github.com/bruceblink/Keylo/blob/3afc0abc7d5d98cd7df5df3ef6792e9e2039d268/docs/plans/01-keylo-development-plan.md#0843-keylo-v301-在线部署与发布验收)。
在线首位管理员尚未完成绑定，真实账号登录仍待验证。

### 3.3 已记录的测量值与待确定目标

| 类别 | 当前记录 | 仍待确定 |
| --- | --- | --- |
| 本机负载 | T0 记录 `load_test` 通过 3/3。T0 给 p95、p99 设了 1000 ms 隔离诊断预算，给最大值设了 2000 ms 隔离诊断预算。 | health、error 和 mixed 场景的 p50、p95、p99、最大值见[历史计划记录](https://github.com/bruceblink/Keylo/blob/673c7275b462ee6eb811790c8d6607e9fa24018a/docs/plans/KEYLO_DEVELOPMENT_PLAN.md)。该预算只适用于本机隔离诊断。 |
| 续期持续负载 | 双进程分批处理合成源证书，运行结果见[当时的候选计划 08.38](https://github.com/bruceblink/Keylo/blob/3afc0abc7d5d98cd7df5df3ef6792e9e2039d268/docs/plans/01-keylo-development-plan.md#0838-双进程持续续期负载与锁顺序修复)。 | 大规模负载、长期运行和生产签发服务的性能目标需分别验收。 |
| RPO / RTO | T0 没有给出生产 RPO 或 RTO 数值。 | 产品目标、备份/恢复测量、数据丢失范围和故障切换时间仍需实际证据。通过阈值须按身份与信任计划冻结。 |
| PostgreSQL HA | 本机双 Keylo 进程共享一个 PostgreSQL 17 实例，可证明应用层并发和共享数据行为。 | 数据库 HA、跨节点恢复及其 RPO/RTO 需要获准的多节点环境。 |

## 4. 浏览器、客户端与发布证据

- 当时双仓候选的本机回归、安装 MFA 专项和真实 Chromium 结果见[候选计划 08.39](https://github.com/bruceblink/Keylo/blob/3afc0abc7d5d98cd7df5df3ef6792e9e2039d268/docs/plans/01-keylo-development-plan.md#0839-双仓当前候选本机验证)。普通测试、显式数据库专项、模拟浏览器和真实服务浏览器结果分别记录。
- 首个管理员在 MFA 验证前后的双实例 HTTP 会话检查见[当时的候选计划 08.41](https://github.com/bruceblink/Keylo/blob/3afc0abc7d5d98cd7df5df3ef6792e9e2039d268/docs/plans/01-keylo-development-plan.md#0841-首个管理员双因素登录会话验收)。
- 本机 UI 验收使用运行中的 Keylo 服务和真实浏览器。检查具名管理员登录、PKI 生命周期操作、跨租户拒绝、错误提示和权限边界。模拟 API 结果单独记录。真实服务结果引用浏览器对实际 HTTP 服务的请求。
- 硬件 Passkey 验收使用真实兼容浏览器、实际硬件验证器和用户交互。记录浏览器、操作系统、RP ID、origin 和结果。
- Go、Rust 和 Java 客户端连接真实 Keylo 进程。记录客户端版本、服务端 SHA、TLS/mTLS 配置、请求结果和拒绝例。
- T7 需要至少两套独立运行环境。按 T0 记录操作系统和版本。本机 ARM64 Docker 只记录为一套环境。
- 本机可构建候选镜像、计算 digest、生成 SBOM/provenance 并检查字段关联。Release 证据引用受信 Release 工作流、独立 main CI、Cosign 签名验证、Git Tag 和 Release 资产的远端结果。
- 生产凭据、生产信任锚分发和生产切换按单独授权窗口处理。Tag、Release 和部署按[Release 规范](../operations/RELEASE_POLICY.md)及[Release 产物元数据检查](../operations/RELEASE_ARTIFACT_GATE.md)执行。

## 5. 验收顺序与命令

1. 扩展现有模式测试，覆盖 Standalone PKI 的解析、模块清单、启动依赖、禁用路由和任务拒绝。
2. 对四种模式分别运行单进程 PostgreSQL 17 验收。对共享状态流程运行两个真实 Keylo 进程，并让两者连接同一 PostgreSQL 17 实例。
3. 运行私有 CA HTTP、签发服务、TLS、备份和恢复的定向测试。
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
cargo test --locked --test private_ca_crl_http_acceptance -- --ignored --nocapture
cargo test --locked --test release_migration_rehearsal -- --ignored --nocapture
cargo test --locked --test standalone_pki_acceptance -- --ignored --nocapture
cargo test --locked --test backup_restore_acceptance -- --ignored --nocapture
cargo test --locked --test upgrade_rollback_rehearsal -- --ignored --nocapture
```

机器撤销测试使用专属 PostgreSQL Compose 服务和 OpenSSL。脚本负责创建和清理测试资源。

```sh
scripts/machine_revocation_outbox_acceptance.sh
```

测试覆盖发布失败回滚、迟提交顺序、独立消费者恢复和双进程 TLS 连接关闭。真实双 Keylo 进程 HTTP 验收使用[验收脚本](../../scripts/t7_dual_process_acceptance.sh)和[集成测试](../../tests/t7_dual_process_acceptance.rs)，历史结果见第 7.1 节。

## 6. 候选回滚边界

- Standalone PKI 的模式解析、模块清单、PostgreSQL 必需依赖、初始化/就绪状态、private CA 路由和禁用路由作为一个独立代码切片。
- 验收失败时回退该切片，恢复原三模式的解析、路由和任务行为。保留已有 PostgreSQL 数据和审计记录。
- 证书续期和 CRL 后台任务进程启动接线另行实现和验收。后续若接线验收失败，停止新进程并保留已存任务记录。
- 需要 schema migration 时，为迁移单独定义验收和回退步骤。

## 7. 本机实际验收证据

本节按对应提交记录本机候选与 CI 结果。早期记录来自 macOS ARM64 主机和 Linux ARM64 Docker。第 7.5–7.7 节补充固定 main `1aabd48` 的后续证据。第 7.8 节保留旧计划对 T6.2-C 数据状态切片的历史命名。第 7.9 节补充 `55b93a0` 代理和 `49d4112` D2-A 证据。第 7.10 节记录 `49d4112` 之后的 D2-B、Passkey 和容器证据。第 7.11 节记录包装验收。第 7.12 节记录 D2-C 和后续 CI。第 7.19 节记录 D3-C 真实签发和领取。第 7.20 节记录 T6.2-A 同名新订单验收。第 7.21 节记录 T6.2-B 撤销 metadata 与 CRL snapshot 绑定。第 7.22 节记录 T6.2-C1 签发账户撤销。第 7.23 节记录 T6.2-C2a 证书私钥 JWK 撤销。第 7.24 节记录 T6.2-C2b 其他账户全部 identifier 授权撤销。第 7.25 节记录 T5 CRL worker 独立进程。每节结果只适用于对应提交和环境。T5.46 可信根与 CSR 前置验收见 §7.26，单次领取见 §7.27，续期进程和结果查询见 §7.28。完整阶段状态见[统一开发计划](../plans/01-keylo-development-plan.md)。

### 7.1 ACME、四模式和共享状态

- 提交 `1086e2b` 使用 Pebble 2.10.1 验证 Rust ACME 客户端：一项测试完成 HTTP-01 和证书签发，另一项拒绝错误信任根；两项均通过，结果为 2/2。[验收脚本](../../scripts/acme_client_interop_acceptance.sh)会启动隔离 Pebble Compose 环境并运行[集成测试](../../tests/acme_client_interop.rs)。这是测试客户端互操作证据；生产外部自动化尚未接入。
- 提交 `e9e3458` 在 PostgreSQL 17.12（本机端口 `59699`）验证私有 ACME 账户、一次性 nonce、信任域隔离和普通运行角色不能绕过 RLS，结果为 1/1。[状态验收脚本](../../scripts/private_acme_state_acceptance.sh)运行[数据库验收测试](../../tests/private_acme_state_acceptance.rs)。该次验收未发起 HTTP 请求。
- 提交 `ed5168d` 实现 Standalone PKI 模式。四种模式各启动一个真实 Keylo 进程并检查 readiness，同时检查禁用路由；Standalone PKI 缺少 PostgreSQL 时，即使允许 memory fallback 也以非零状态退出。相关检查见[Standalone PKI 验收测试](../../tests/standalone_pki_acceptance.rs)。本机记录包含单元测试 70/70、route/K4 测试 12/12、PostgreSQL ignored 目标 4/4 和双进程测试 1/1。该实现包含 18 条 private CA 方法/路径；机器 mTLS listener、证书续期和 CRL 进程不会因该模式自动启动。专用 Web 管理页面仍在开发。
- 提交 `2d12ff5` 在真实 PostgreSQL 17.12 上启动两个 Keylo 进程。并发使用同一键只保留一条任务和一条记录，Organization 不匹配请求被拒绝；进程退出并重启后仍可读取共享数据，结果为 1/1。[验收脚本](../../scripts/t7_dual_process_acceptance.sh)启动[双进程集成测试](../../tests/t7_dual_process_acceptance.rs)。该证据覆盖同机共享数据库，不覆盖跨主机运行。

### 7.2 浏览器、OIDC 客户端和授权

- 提交 `ceabc02` 修复 OIDC 回跳 CSP。真实后端 Playwright 套件为 12/12，包含 desktop 和 mobile consent；mock 测试为 55/55。Playwright 用例见[OIDC consent 测试](https://github.com/bruceblink/Keylo/blob/85ddd858dabf7ee5309d571ea1a214e77fdd123e/web/tests/oidc-consent.real.spec.ts)，真实服务入口见[runner](https://github.com/bruceblink/Keylo/blob/85ddd858dabf7ee5309d571ea1a214e77fdd123e/web/tests/real-service-runner.mjs)。12/12 是自动化后端测试结果，不是人工真实窗口验收。
- 提交 `05f91f3` 修复 Go 示例的 OIDC profile session 持久化。Go 1.27.5、Rust 1.100.1 和 Java 25/Spring 三个客户端实例均连接真实 Keylo，完成 OIDC 授权、身份验证和拒绝回调重放。本机服务使用 localhost HTTP；该结果只覆盖 OIDC。[Go 示例](../../examples/go-net-http-oidc/README.md)、[Rust 示例](../../examples/rust-axum-oidc/README.md)和[Spring Boot 示例](../../examples/spring-boot-oidc/README.md)可查看客户端入口和本地运行说明。
- 提交 `01f2a0c` 将运行时授权切换为内嵌注册表。该提交的干净 `git archive` 使用隔离 PostgreSQL 17.12 和 Mailpit，实际运行 `cargo test --locked --lib --tests --no-fail-fast -- --test-threads=1`，结果为 994 passed、0 failed、271 ignored，覆盖 256 个测试目标。另有 private CA 与 CRL HTTP 专项结果 4/4。测试入口见[全套本机测试脚本](../../scripts/run_tests.sh)、[private CA HTTP 测试](../../tests/private_ca_http_acceptance.rs)和[CRL HTTP 测试](../../tests/private_ca_crl_http_acceptance.rs)。这些是隔离候选结果，不代表生产环境验收。
- 提交 `c758564` 更新 8 项 Rust 依赖。锁定依赖树下 389 项测试通过、13 项 ignored；安全审计发现从 9 项降为 1 项。剩余 `chrono` 项当时没有可用修复版本，因此保留既有 CI 规则。Windows 只检查锁定依赖树，没有 Windows 构建或运行证据。[依赖锁文件](../../Cargo.lock)

### 7.3 Compose、恢复和本机负载

- `c3be8b7` 的 [Production Compose 检查脚本](../../scripts/check_production_compose.py)搭配 `c758564` 源码构建的 Linux ARM64 scratch 镜像，摘要为 `sha256:4ad710a5e2ab5dd46ed99b2ed69ebbd1b4e0f5042913b912b6e2d15a6628fb90`。完整隔离 Compose 验收退出码为 0。脚本用合成具名用户和 TOTP，覆盖机器主体拒绝、未完成 TOTP 验证时的拒绝，以及启动和 readiness、JWT 轮换重启、MFA、生产模板 PostgreSQL 角色、Redis 断连与恢复、真实 lockout 和 OAuth。这是本机隔离验收，不是部署证据。
- 干净提交 `c3be8b7cd924cbaf66553d58aa5eee7bd5aaad8c` 的本机 Buildx 成功导出 Linux ARM64 OCI。OCI 索引为 `sha256:949e9162c361aae19f6f641714921b0eb7c7bc259e6e20788bfd596f5d5aae9d`，镜像 manifest 为 `sha256:f73eb22bef152531f66ba4a884bd374b8a64564ba6347adb600a45e95d1e8ac2`。已核对 blobs 的 SHA-256，并确认 SPDX SBOM 和 SLSA provenance 的 subject 均指向该 manifest；临时归档已清理。该本机 OCI 没有 Cosign 签名或远端 Release 结果。
- 同一提交的 `--platform linux/amd64` 本机尝试在 Dockerfile `rustc --version` 预检处因 QEMU signal 11 退出，应用编译没有开始。未更改 Docker 工具链，也未绕过版本检查。Linux AMD64 仍缺本机原生构建和验收证据。
- 在 `e9e3458` 候选上，本机 backup/restore、release migration 和 upgrade rollback 验收各为 1/1。[备份恢复](../../tests/backup_restore_acceptance.rs)、[release migration](../../tests/release_migration_rehearsal.rs)和[升级回滚](../../tests/upgrade_rollback_rehearsal.rs)测试均使用合成数据；这些结果不构成生产 HA 或恢复时间承诺。
- 当时的 Redis 8.12.2 故障处理验收和双 consumer 事件传播验收各为 1/1。对应测试见[历史 Redis 故障矩阵](https://github.com/bruceblink/Keylo/blob/17b2c82a3b6d65f85374f020ed32e21a8c5bf6bd/tests/machine_revocation_redis_fault_matrix.rs)和[历史多实例事件矩阵](https://github.com/bruceblink/Keylo/blob/17b2c82a3b6d65f85374f020ed32e21a8c5bf6bd/tests/machine_revocation_stream_multi_instance_matrix.rs)。它们验证当时的本机隔离服务行为，不证明当前实现或生产多节点 HA。
- 提交 `ecf2f35` 的 60.05 秒只读负载记录中，`/readyz` 和 mode endpoint 各有 360 次 HTTP 200。`/readyz` 的 p95、p99、最大值分别为 65.025、66.546、80.043 ms；mode endpoint 分别为 63.115、63.828、64.669 ms。该测量只用于本机诊断，不是生产阈值或 SLA。

### 7.4 未覆盖的验收范围

本段记录提交 `c3be8b7` 历史快照中未覆盖的范围。后续记录见第 7.5–7.8 节。该候选使用本机 macOS ARM64 和 Linux ARM64 Docker。生产 Linux AMD64 结果需单独记录。硬件 Passkey、跨主机 machine mTLS、生产 TLS/代理、PostgreSQL HA、生产 RPO/RTO、签名及正式 Release 证据仍未验收。K11 真实消费者验收仍未启动，需另行授权后开始。Standalone PKI 的专用 Web UI、生产外部 ACME 自动化、机器 mTLS listener 自动启用、续期和 CRL 进程自动启用也不属于已完成范围。

### 7.5 Private ACME 与 PKI 界面

- 提交 `2f145ae` 的 private ACME 只在单独启用原生 TLS 后接收请求。本机验收覆盖 directory、一次性 nonce 的 GET/HEAD、账户创建/更新/停用和 ES256 JWS。[HTTP 验收脚本](../../scripts/private_acme_http_acceptance.sh)运行[HTTP 测试](../../tests/private_acme_http_acceptance.rs)。HTTP 建单、控制证明、签发、交付和撤销尚未上线。T6.2-C 的数据库状态验收见第 7.8 节。
- 提交 `0e72ef0` 新增 Standalone PKI 管理界面。人工 Chrome 窗口只检查首屏显示和键盘操作。其他界面流程没有人工窗口证据。真实后端 Playwright 桌面与移动界面生命周期为 2/2。默认真实后端套件为 12/12，mock 套件为 58/58。[PKI Playwright 测试](https://github.com/bruceblink/Keylo/blob/85ddd858dabf7ee5309d571ea1a214e77fdd123e/web/tests/standalone-pki-console.real.spec.ts)、[mock 测试](https://github.com/bruceblink/Keylo/blob/85ddd858dabf7ee5309d571ea1a214e77fdd123e/web/tests/standalone-pki-console.spec.ts)和[真实服务 runner](https://github.com/bruceblink/Keylo/blob/85ddd858dabf7ee5309d571ea1a214e77fdd123e/web/tests/real-service-runner.mjs)记录自动化范围。

### 7.6 Rust、数据库、客户端和负载

- 提交 `3472f3e` 在独立 macOS ARM64 上使用 Rust 1.100.1、PostgreSQL 17.12（端口 `56289`）和 Mailpit v1.21.8（端口 `56290`、`56291`）运行 `cargo test --locked --lib --tests --no-fail-fast -- --test-threads=1`，退出码为 0。结果为 1001 passed、0 failed、273 ignored、258 个测试目标。private CA HTTP、signer、CRL 和续期专项合计 15/15。备份、迁移和回滚专项合计 3/3。目标测试路径见[private CA HTTP](../../tests/private_ca_http_acceptance.rs)、[signer](../../tests/private_ca_signer_issuance_acceptance.rs)、[CRL HTTP](../../tests/private_ca_crl_http_acceptance.rs)、[续期](../../tests/private_ca_renewal_worker_signer_acceptance.rs)、[备份恢复](../../tests/backup_restore_acceptance.rs)、[迁移](../../tests/release_migration_rehearsal.rs)和[回滚](../../tests/upgrade_rollback_rehearsal.rs)。
- 同一候选的双进程验收首次从通用数据库账号启动时，在 Keylo 启动前因账号不符合仓库脚本前提而退出。随后使用[仓库专用脚本](../../scripts/t7_dual_process_acceptance.sh)和独立 PostgreSQL 17.12（端口 `57146`）重新运行，结果为 1/1。该结果保留了初次启动失败原因，也记录了符合测试前提后的完成结果。
- 同一提交的 300 秒只读负载共发出 3600 个请求。`/readyz`、`/v1/platform/mode` 和匿名 private CA GET 各 1200 次。HTTP 结果分别为 1200×200、1200×200、1200×401。p95 分别为 10.445 ms、8.564 ms 和 3.307 ms。PostgreSQL 17.12（端口 `56733`）暂停和恢复后，同一 Keylo 进程的 readiness 依次返回 200、503、200，清理通过。这些数值只描述本机运行。它们没有定义或验证生产 SLA。
- 提交 `0525f74` 并由 `1aabd48` 的补正脚本运行 Rust 1.100.1、Go 1.27.5 和 OpenJDK 25.0.5.0.3 客户端的原生 HTTPS/mTLS 矩阵。三个客户端各运行六项。可信根和已登记机器证书请求成功。错误根、主机名不匹配、缺少机器证书及不可信机器证书请求被拒绝。独立 PostgreSQL 17.12 使用端口 `63906`。[验收脚本](../../scripts/t7_tls_client_acceptance.sh)退出码为 0。临时口令及 Compose 容器、数据卷和网络均已清理。

### 7.7 Web 工具链、Linux ARM64 Compose 与 CI

- 提交 `a36dec9` 使用 Vite 7.3.8 和 semver 6.3.2 执行 `npm ci`、依赖版本检查、完整 `npm audit`、`npm audit --omit=dev` 和生产构建，命令均退出 0。mock 58/58、默认真实后端 12/12、PKI 真实后端 2/2 通过。对应文件见 [web package.json](https://github.com/bruceblink/Keylo/blob/85ddd858dabf7ee5309d571ea1a214e77fdd123e/web/package.json)和[lockfile](https://github.com/bruceblink/Keylo/blob/85ddd858dabf7ee5309d571ea1a214e77fdd123e/web/package-lock.json)。
- 同一提交的本机原生 Linux ARM64 runtime image 与 Compose 验收退出码为 0。运行使用 Docker 29.10.1、Compose v5.8.1、内部 PostgreSQL 17.12/Redis 8.6.2 和回环 HTTP 端口 `55286`。它验证启动、重启、JWT 与 MFA 恢复、Redis 故障恢复和 OAuth。之后清理临时镜像标签、卷、网络和容器。Docker 镜像配置摘要为 `sha256:09b51e0b202887a05faf68f6f5e1aa495784c138824ae6dfa748a7d4e7a8e5dd`。这是本机 Linux ARM64 结果，不是生产部署。
- Linux AMD64 的 [GitHub Actions run 51416214352](https://github.com/bruceblink/Keylo/actions/runs/51416214352) 使用 Ubuntu 26.04.1 runner 2.338.2。实际镜像与 Compose job [158875043909](https://github.com/bruceblink/Keylo/actions/runs/51416214352/job/158875043909)、普通 Rust 测试、安全审计和 Integration Examples 均通过。整体 CI 因 K1 job [158875043823](https://github.com/bruceblink/Keylo/actions/runs/51416214352/job/158875043823) 中旧清理测试对整表执行维护而失败。该测试实际删除 11 行。严格断言只允许删除 2 行。该 run 中 AMD64 镜像与 Compose job 通过。整套 CI 未通过。
- 提交 `eea4cf8` 将两个清理测试改为使用独立 UUID 数据库，并保留原有严格断言。在 PostgreSQL 17.12（端口 `62647`）上的 K1.2 结果为 29/29。竞争测试为 1/1，角色测试为 1/1。旁路检查确认 rate 和 login 两类既有记录各保留 2 条。临时数据库与服务清理通过。[修复提交](https://github.com/bruceblink/Keylo/commit/eea4cf8)。
- 固定 main `1aabd48` 的 push CI run [51444031269](https://github.com/bruceblink/Keylo/actions/runs/51444031269) 中，Production Compose job [158968808572](https://github.com/bruceblink/Keylo/actions/runs/51444031269/job/158968808572) 已用 Ubuntu 原生 Linux AMD64 验证本机镜像和启动/重启。Security Audit job [158968507717](https://github.com/bruceblink/Keylo/actions/runs/51444031269/job/158968507717) 与 Integration Examples job [158968808680](https://github.com/bruceblink/Keylo/actions/runs/51444031269/job/158968808680) 已通过。Run Tests job [158968808636](https://github.com/bruceblink/Keylo/actions/runs/51444031269/job/158968808636) 的全量 Rust/coverage 步骤被后续候选自动取消。整个 run 的终态是 cancelled。整套 CI 未通过。
- 固定提交 `1aabd48` 时，本机运行[发布产物检查脚本测试](../../scripts/test_release_artifact_gate.py)为 11/11、[发布检查脚本测试](../../scripts/test_release_gate.py)为 13/13、[Compose 诊断测试](../../scripts/test_production_compose_diagnostics.py)为 5/5。它们只检查本机脚本和合成产物清单规则。它们没有验证可信签名或正式发布。PowerShell 本机不可用。本任务的相对链接检查只核对 Markdown 链接指向的本地文件是否存在。

### 7.8 T6.2-C 私有 ACME 数据状态（提交 `e94521e`）

- 在 clean `1aabd48` 基础上加入 C 切片后，[private ACME order 状态验收脚本](../../scripts/private_acme_order_state_acceptance.sh)使用隔离 PostgreSQL 17（loopback 端口 `65084`）退出 0，数据库验收为 1/1。三项 DNS 名称规范化与排序单测通过。`cargo fmt --all -- --check`、`cargo check --locked --workspace`、`cargo clippy --locked --workspace --all-targets -- -D warnings` 和 workspace build 均通过。
- 该实现保存 pending order 与名称授权数据库状态。验收覆盖 FORCE RLS 与 `NOBYPASSRLS`、迁移重复应用、DNS 名称规范化、账户名/信任域/server profile version/issuer approval 核验、幂等与过期、同名后续重新申请、账户和信任域停用及清理。HTTP 建单、控制证明、签发、交付和撤销尚未上线。下一项是具名管理员名称授权入口。[数据库验收测试](../../tests/private_acme_order_state_acceptance.rs)
- 主会话对提交 `e94521e` 做独立冷归档复验。`scripts/private_acme_http_acceptance.sh` 为 2/2，数据库状态脚本为 1/1。四个数据库测试目标共 5 项。Standalone PKI 目标内有两项。备份、迁移和升级回滚目标各一项。五项均退出 0。四个数据库目标使用隔离 PostgreSQL 17.12（端口 `49243`）。清理核对通过。目标代码和测试见[private ACME HTTP](../../tests/private_acme_http_acceptance.rs)、[private ACME order state](../../tests/private_acme_order_state_acceptance.rs)、[Standalone PKI](../../tests/standalone_pki_acceptance.rs)、[备份恢复](../../tests/backup_restore_acceptance.rs)、[迁移](../../tests/release_migration_rehearsal.rs)和[升级回滚](../../tests/upgrade_rollback_rehearsal.rs)。

### 7.9 后续候选实测（截至 `49d4112`）

- 提交 `24bf1bc` 在 clean `b47d12a` 上加入 HA 切片，代码基线为 `e94521e`。验收使用 PostgreSQL 17.12 主库端口 `53420`、备库端口 `53421` 和入口端口 `54265`。PostgreSQL streaming replication 正常。备库拒绝写入。停止旧主库后，同一 Keylo 进程的 `/readyz` 从 200 变为 503，提升新主库后恢复为 200。停止旧主库到 503 用时 643 ms。停止完成到 503 用时 7 ms。503 到 200 用时 238 ms。已有 1 条任务和 1 条审计记录经过重放后保留。切换后每类新写入各为 1 条。已确认的 1 条任务样本损失为 0/1。[验收脚本](../../scripts/t7_postgres_failover_acceptance.sh)和[测试](../../tests/t7_postgres_failover_acceptance.rs)结果为 1/1。`cargo fmt --all -- --check`、`cargo check --locked --workspace --all-targets`、`cargo clippy --locked --workspace --all-targets -- -D warnings` 和 `cargo build --locked --workspace --all-targets` 均通过。清理通过。单次本机测量与生产目标分开记录。
- 提交 `4fb1f4e` 增加 T6.2-D1 DNS grant 管理。只有原生 TLS、`standalone-pki` 和匹配 trust domain 同时满足时，具名管理员的近期 MFA 会话才可创建或读取 grant。功能默认禁用，禁用时返回 404。machine token、缺少近期 MFA 和错误 scope 均被拒绝。首次 grant 与审计记录在同一事务写入。重放不会增加审计记录。[D1 脚本](../../scripts/private_acme_dns_grant_http_acceptance.sh)和[测试](../../tests/private_acme_dns_grant_http_acceptance.rs)的 PostgreSQL 17 数据库测试为 1/1，数据库端口为 `55517`。真实 HTTPS Keylo 进程测试为 1/1，listener 端口为 `55673`。另有 C 1/1、K4 58/58、mode 6/6。格式、workspace 检查、严格 Clippy、build 和清理均通过。HTTP signed `newOrder`、DNS proof 和签发尚未完成。
- 提交 `23852d4` 修复 OAuth 验收中的管理员身份。生产 OAuth 源码 487 行逐字节未变。测试用具名管理员签名 JWT 绑定合成近期 MFA 状态。`TestServer` 实测 machine 和无近期 MFA 请求返回 403，具名管理员请求返回 200。加密存储、防降级和读取检查保留。独立 PostgreSQL 17.12 端口 `53271` 上，storage 为 1/1，应用状态读取为 1/1。实际 PostgreSQL 容器客户端运行迁移、轮换和加密恢复专项，结果为 4/4。数据库和容器均已清理。[OAuth 应用状态测试](../../tests/k1_postgres_appstate_oauth_backend.rs)和[事务存储测试](../../tests/k1_postgres_oauth_transactions.rs)记录相邻测试范围。
- 主会话对提交 `23852d4` 的 clean archive 使用 PostgreSQL 17.12 端口 `58137` 和 Mailpit v1.21.8 端口 `58138`、`58139`。实际运行 `cargo test --locked --lib --tests --no-fail-fast -- --test-threads=1`，结果为 262 targets、1007 passed、0 failed、277 ignored。D1 为 2/2，storage 为 1/1，应用状态读取为 1/1。隔离服务清理通过。[全套本机测试入口](../../scripts/run_tests.sh)。提交 `b47d12a` 补跑的 UI mock 为 58/58，默认真实后端为 12/12，PKI 真实后端为 2/2。这三项按 `b47d12a` 记录。
- K1.1 旧 3 分钟窗口任务的取消原因没有公布。提交 `116b722` 只把窗口从 3 分钟改为 6 分钟。[run 51454108076](https://github.com/bruceblink/Keylo/actions/runs/51454108076)和提交 `23852d4` 的 [run 51457775436](https://github.com/bruceblink/Keylo/actions/runs/51457775436)均通过 3 项 Rust 测试和 3 项接口规则检查。提交 `23852d4` 的主 [CI run 51457775344](https://github.com/bruceblink/Keylo/actions/runs/51457775344)最终成功。Run Tests job [159015473781](https://github.com/bruceblink/Keylo/actions/runs/51457775344/job/159015473781) 的 Docker recovery 步骤 21 于 23:19:31 UTC 成功，Codecov upload 步骤 22 于 23:19:34 UTC 成功。其他三个 job 和前序步骤均通过。
- 提交 `55b93a0` 的代理专项使用提交 `23852d4` 的 clean archive、Keylo ARM64 rc.2、Nginx 1.31.9 和 PostgreSQL 17.12。唯一宿主入口映射到 loopback 端口 `55322`。Keylo 和 PostgreSQL 没有宿主端口。两段 TLS 均使用 TLS 1.3。前端信任正确 CA 和主机名时 readiness 返回 200。错误前端根证书被拒绝。错误上游根证书导致 502，重新载入正确配置后恢复为 200。普通 `Client-Cert` header 和无 header 请求都返回 401。系统 curl 的 TLS 1.3 选项退出码为 4。[代理验收脚本](../../scripts/t7_proxy_tls_acceptance.sh)改用 OpenSSL，并以命令 `scripts/t7_proxy_tls_acceptance.sh 23852d4` 完整通过。脚本清理了容器、卷、网络、临时镜像和合成材料。
- 提交 `49d4112` 增加 D2-A DNS 名称授权数据库状态。[协议状态验收脚本](../../scripts/private_acme_protocol_order_state_acceptance.sh)和[测试](../../tests/private_acme_protocol_order_state_acceptance.rs)验证所有授权要求满足后，状态才从 `pending` 变为 `ready`。测试覆盖平台与组织范围隔离、重复迁移、并发请求、授权过期、错误账号拒绝和之后重新申请相同名称。D2-A PostgreSQL 17.12 测试为 1/1，端口 `61354`。当前没有 DNS 证明流程或新 HTTP 路由。
- 主会话对 `23852d4` 做 clean archive 复验，并核对十个文件的 SHA-256。格式、全目标检查、严格 Clippy 和全目标构建均通过。D2-A 数据库测试为 1/1，端口 `61354`。C 测试为 1/1，端口 `61403`。D1 测试为 2/2，端口 `61426`。D2-A 本机验收源码与推送提交的生产代码一致。`55b93a0` 只增加代理测试脚本。
- 代理专项只覆盖本机两段 TLS 和服务故障响应。RFC 9440 身份代理、生产拓扑和信任分发尚未验收。身份代理功能尚未实现。硬件 Passkey、生产 CA/KMS、生产代理、数据库 HA 与生产 RPO/RTO、可信签名发布仍待验收。K11 仍未启动，需另行授权。

### 7.10 后续本机证据（截至 `496d617`）

- 提交 `49d4112` 的主 CI run [51462754727](https://github.com/bruceblink/Keylo/actions/runs/51462754727) 四个 job 均通过，覆盖原生 Linux AMD64 Compose、Rust、K1.2、OAuth、Docker 浏览器和 Codecov。独立 K1.1 run [51462754869](https://github.com/bruceblink/Keylo/actions/runs/51462754869) 也通过。同一归档的本机 Linux ARM64 Compose 检查退出码为 0。Docker 镜像配置摘要为 `sha256:b5ae31761bb56f829a926b81d9233bcb2c40486eaf80bb66d304a2b763dded71`。独立 OCI 检查确认索引 `sha256:a6222c00b34ee41063350a5ed423dce903a40edc2f3a4cf209dfb8ffa3c2ce5b`、Linux ARM64 manifest `sha256:e6947e5232e4b670655baa1d862d06b67d0acb527e774a4858bea599d2fe28cf`，SPDX SBOM 与 SLSA v1 provenance 的 subject 均匹配 manifest。34 项本机 release gate、artifact、deployment 和诊断脚本测试通过。这些结果没有验证可信签名、registry 或正式 Release。
- 提交 `523875d` 完成 T6.2-D2-B DNS-01 查询和结果持久化验收。[D2-B 提交](https://github.com/bruceblink/Keylo/commit/523875d) 的本机 PostgreSQL 17 与回环 DNS 测试为 1/1。主会话和 DNS agent 各自使用的 PostgreSQL 回环端口分别为 `51210` 和 `50905`。DNS 测试服务使用本机动态端口。之前 D2-A 数据库验收为 1/1。既有 HTTPS 协议测试和真实主进程测试各为 1/1，PostgreSQL 端口为 `51377`。私有 ACME Rust 单测为 9/9。格式、workspace 检查、严格 Clippy、build、安全审计和清理均通过。审计只保留既有 `chrono` 提示。没有据此声明新增 HTTP 路由。下一项为 D2-C。
- 提交 `2ad8935` 增加 Passkey 注册开始和完成校验。已启用 MFA 的用户需要同一 access token JTI 的近期证明。首次注册仍可用。`596e0f3` clean archive 加两份验证文件的 PostgreSQL 17.12 验收使用 agent 端口 `55476` 和 root 端口 `64797`。两个实例中的原路径和新路径各通过 1/1。Passkey Rust library 测试为 3/3。格式、全目标检查、严格 Clippy、build 和两套清理均通过。
- 提交 `496d617` 的桌面和移动 Passkey 自动化验收为 2/2。测试覆盖注册、TOTP 近期验证、重新登录读取、Passkey 验证和撤销。自动化使用虚拟 CTAP2 认证器。Web `npm ci`、build 和 audit 通过，audit 未发现漏洞。mock 套件为 60/60，默认真实后端套件为 12/12，PKI 真实后端套件为 2/2。实际 Chrome 159.0.8154.113 窗口检查了登录、页面显示和 Tab/Shift+Tab 键盘操作。窗口检查没有使用虚拟认证器，也没有进行硬件 Passkey 操作。独立 runner 退出码为 0，临时资源已清理。硬件 Passkey 操作仍未验收。
- `2ad8935` 的主 CI run [51469134446](https://github.com/bruceblink/Keylo/actions/runs/51469134446) 终态为 cancelled。Rust 全量和 K1.2 步骤 13–15 实际通过。覆盖率步骤 16 运行时被取消，步骤 17–22 跳过。Security Audit、Integration Examples 和原生 Linux AMD64 Production Compose 均通过。独立 K1.1 run [51469134685](https://github.com/bruceblink/Keylo/actions/runs/51469134685) 的 3 项 Rust 测试和 3 项接口规则检查通过。`496d617` 主 CI run [51473429309](https://github.com/bruceblink/Keylo/actions/runs/51473429309) 于 00:56:36 UTC 总体成功，四个 job 均通过，包含原生 Linux AMD64 Compose、Rust、K1.2、OAuth、真实 Docker 账户恢复和 Codecov。

### 7.11 默认后端包与可选前后端合包验收（提交 `cc7e497`）

- 提交 `cc7e497` 在 macOS 主机和本机 Linux ARM64 Engine 上验收两种镜像。环境使用 Docker Engine 29.10.1、Buildx 0.39.0 和 Compose 5.8.1。默认后端目标没有 `target` 时跳过 npm/Node 阶段，镜像文件系统不包含 `web/dist`。显式 bundled 目标包含实际 `index` 和带 hash 的 JS/CSS。`Dockerfile-local` 的两个本机构建目标和运行时 alias 均构建通过。
- 两种模式的 `type=tar` 导出文件和 Docker `type=docker` 可导入镜像均已核对。两种 production-template Compose 的启动、重启和恢复验收通过。合包模式使用 loopback 端口 `55362`，`/setup/admin/` 和实际 JS/CSS 均返回 HTTP 200。
- 主会话对 `4a5f4a7` 加包装文件组成的精确工作树组合另作核验。两种本地镜像配置摘要为 `sha256:090cec5abfec5d8366bf0d980652735ac79e63bb7873b9cf8accb062f7d8d420` 和 `sha256:148b245f8c5da9af64f4719777838e4a9f5185ad684f12a250750402e4154fd1`。Python 测试 40/40 通过。YAML 和 Compose 两服务模式切换检查通过。相对文档链接检查通过。测试容器和镜像标签已清理。
- Registry、可信签名、正式 Release 和线上环境尚未验收。`cc7e497` 的完整 CI 结果见第 7.12 节。实现说明见[根 README](../../README.md)和[部署手册](../archive/deployment/PRODUCTION_DEPLOYMENT.md)。

### 7.12 D2-C 本机验收与包装 CI（候选 `f4ea1a0`）

- 提交 `f4ea1a0` 使用隔离 `instant-acme` 0.8.6、真实 TLS、回环 DNS 和 PostgreSQL 17 完成订单进入 `ready` 状态的流程。[DNS 证明验收脚本](../../scripts/private_acme_dns_proof_acceptance.sh)运行[DNS 证明验收测试](../../tests/private_acme_dns_proof_acceptance.rs)。HTTP 支持真正空载荷 POST-as-GET 和 `{}` DNS 激活。负例覆盖错误 account/name、nonce 重放、错误 TXT、CNAME、过期、resolver 中止后恢复，以及部分初始化重试幂等。
- 两套 final wire 验收各为 2/2，production gate 各为 1/1。PostgreSQL 17 端口为 `59401` 和 `59497`。D2-B 回归在独立 PostgreSQL 17 端口 `58599` 和 `58905` 上各为 1/1。私有 ACME library 测试为 11/11。格式、workspace 检查、严格 Clippy 和 build 均通过。隔离服务清理通过。当前真实目录仍只公布账户能力。签发、续期和撤销尚未实现。D3-A 临时归档预检正在进行，结果待确认。
- 提交 `cc7e497` 的主 [CI run 51478144736](https://github.com/bruceblink/Keylo/actions/runs/51478144736) 于 01:24:46 UTC 终态成功，四个 job 均通过。Ubuntu 26.04.1 原生 Linux AMD64 runner 使用 Docker 29.4.2。Production Compose job [159084053099](https://github.com/bruceblink/Keylo/actions/runs/51478144736/job/159084053099) 的六项 rootfs 检查、默认后端和可选合包的构建及内容检查、Production Compose 启动和重启均通过。Run Tests 的步骤 12–22 均通过，覆盖 Rust、K1.2、OAuth、账户恢复和覆盖率。独立 K1.1 run [51478144627](https://github.com/bruceblink/Keylo/actions/runs/51478144627) 的 3 项 Rust 测试和 3 项接口规则检查通过。
- `f4ea1a0` 的 CI 结果尚未确认。未据此声明 CI 通过。Registry、可信签名、正式 Release 和线上环境尚未验收。

### 7.13 D3-A PKCS#10 只读预检（提交 `7ff34aa`）

- 提交 [`7ff34aa`](https://github.com/bruceblink/Keylo/commit/7ff34aaccb8e5268de4e5251cc3dcbf0093baf1e) 已推送。`cargo test --locked --test private_acme_finalize_csr` 为 5/5。[预检验收脚本](../../scripts/private_acme_finalize_preflight_acceptance.sh)运行[PostgreSQL 验收测试](../../tests/private_acme_finalize_preflight_acceptance.rs)，使用 PostgreSQL 17.12（端口 `61555`）通过 1/1。
- 同一 11 文件隔离归档还通过 D2-C 回归：HTTPS 测试 2/2、Keylo 正常进程测试 1/1，PostgreSQL 端口 `61572`。D2-B 回归 1/1，PostgreSQL 端口 `61655`。`cargo fmt --all -- --check`、严格 Clippy、workspace 全目标检查、全目标 build 和安全审计通过。审计保留既有 `chrono` 维护提示。清理检查通过。
- `7ff34aa` 的主 Linux CI run [51490405029](https://github.com/bruceblink/Keylo/actions/runs/51490405029) 在本记录时仍在运行。Production Compose job [159124765151](https://github.com/bruceblink/Keylo/actions/runs/51490405029/job/159124765151) 于 02:29:06 UTC 通过。rootfs 检查、两种打包镜像核验以及 Compose 启动和重启均通过。Security Audit job 已成功。独立 K1.1 run [51490405006](https://github.com/bruceblink/Keylo/actions/runs/51490405006) 于 02:22:55 UTC 成功。主 CI 尚无终态。上述本机验收不启用签名，不增加 ACME HTTP 路由，也不代表证书签发或交付已完成。

### 7.14 D3-B 订单绑定 CSR 摘要（提交 `e95ff32`）

- 提交 [`e95ff321b64534c9c6a1b52ca40ee09a5aabdfaa`](https://github.com/bruceblink/Keylo/commit/e95ff321b64534c9c6a1b52ca40ee09a5aabdfaa) 已提交并推送。`main` 与 `origin/main` 均指向该提交，没有领先或落后提交。`scripts/private_acme_finalize_record_acceptance.sh` 使用 PostgreSQL 17.12（端口 `63476`）运行[`private_acme_finalize_record_acceptance`](../../tests/private_acme_finalize_record_acceptance.rs)，结果为 1/1。
- 验收覆盖相同 CSR 重试返回原记录、相同 CSR 并发和不同 CSR 并发、数据库真实提交点被测试触发器拒绝后重试、无 scope 的非 superuser 运行角色隐藏、拒绝旧版非协议订单、过期和停用状态、迁移重复执行两次以及没有新增签发记录或审计记录。测试清理通过。本切片只完成准入记录和订单绑定 CSR 摘要，不调用 signer，也不增加 HTTP 路由。
- 同一独立复核归档还通过 D3-A PostgreSQL 17.12（端口 `63378`）1/1 和 CSR 单测 5/5。D2-C PostgreSQL 17.12（端口 `63400`）HTTPS 测试 2/2、正常 Keylo 进程测试 1/1。D2-B PostgreSQL 17.12（端口 `63390`）1/1。格式、严格 Clippy、全目标检查、全目标构建和 `cargo audit` 均通过。审计仅保留现有 `chrono 0.4.44` unmaintained 提示。没有新增依赖。
- `e95ff32` 主 CI run [51494089533](https://github.com/bruceblink/Keylo/actions/runs/51494089533) 在本记录时仍在运行，Security Audit 已成功。独立 K1.1 run [51494089677](https://github.com/bruceblink/Keylo/actions/runs/51494089677) 于 02:46:56 UTC 成功。CI 验收结果待终态。

后续监测确认旧 `7ff34aa` 主 CI run [51490405029](https://github.com/bruceblink/Keylo/actions/runs/51490405029) 于 02:44:29 UTC 终态为 cancelled。Run Tests 步骤 12 取消，步骤 13–22 未执行。Production Compose、Security Audit、Integration Examples 和独立 K1.1 均成功。该终态补充旧快照状态，不改写第 7.13 节记录时的状态。

### 7.15 D3-B 受限 ACME signer 元数据边界（提交 `ff9dab5`）

- 提交 [`ff9dab55a495ad0a77d2df6f93638dfa087399c3`](https://github.com/bruceblink/Keylo/commit/ff9dab55a495ad0a77d2df6f93638dfa087399c3) 已提交并推送。`scripts/private_acme_signer_boundary_acceptance.sh` 使用 PostgreSQL 17.12（端口 `51583`）和独立 Unix 子进程通过 1/1。它在数据库事务中复核持久准入并绑定 signer 元数据。边界检查 Unix peer UID。测试接受空 subject 和 critical DNS SAN，并区分“尚未发送”和“结果未知”。
- `cargo test --locked --lib private_acme_signer` 为 3/3。通用 signer 目标测试共 37/37。真实 OpenSSL signer 子进程测试 3/3。D3-B 订单记录验收 1/1（PostgreSQL 端口 `51438`）。D3-A 预检验收 1/1（端口 `51448`）。D2-C HTTPS 测试 2/2，正常 Keylo 进程测试 1/1（PostgreSQL 端口 `51461`）。格式、严格 Clippy、全目标检查与构建、安全审计和服务清理通过。审计保留既有 `chrono 0.4.44` unmaintained 提示。验收归档共 13 个文件，没有新增依赖或迁移。
- 该切片只覆盖 signer IPC 和元数据边界，没有签发或交付证书。D3-C 继续负责实际签发和客户端领取。下一独立切片已开始持久化调用状态，确保并发只领取一次。已知结果可重放。结果未知时先核验 signer 证据，不直接重发。
- `e95ff32` 主 CI run [51494089533](https://github.com/bruceblink/Keylo/actions/runs/51494089533) 的 Run Tests 步骤 12–20 通过。步骤 21 账户恢复为 12/12，清理完成后 run 被取消。步骤 22 未执行。`1bc0e41` 主 CI run [51499365916](https://github.com/bruceblink/Keylo/actions/runs/51499365916) 终态为 cancelled。Run Tests 步骤 12 被取消，步骤 13–22 未执行。其余三个 job，包括双打包和 Compose，均成功。`ff9dab5` 主 CI run [51501820008](https://github.com/bruceblink/Keylo/actions/runs/51501820008) 在本记录时仍在运行，Security Audit 和 Integration Examples 已通过。独立 K1.1 run [51501820062](https://github.com/bruceblink/Keylo/actions/runs/51501820062) 于 03:39:23 UTC 通过。

### 7.16 D3-B 原生 Linux CI 与 PostgreSQL signer 回归（提交 `ff9dab5`）

- 提交 [`ff9dab55a495ad0a77d2df6f93638dfa087399c3`](https://github.com/bruceblink/Keylo/commit/ff9dab55a495ad0a77d2df6f93638dfa087399c3) 的原生 Linux AMD64 主 CI run [51501820008](https://github.com/bruceblink/Keylo/actions/runs/51501820008) 于 04:02:06 UTC 成功，四个 job 均成功。环境为 Ubuntu 26.04.1 LTS 和 Docker Engine 29.4.2。Production Compose job [159162297598](https://github.com/bruceblink/Keylo/actions/runs/51501820008/job/159162297598) 的 rootfs 检查、两种打包内容、启动和重启均通过。独立 K1.1 run [51501820062](https://github.com/bruceblink/Keylo/actions/runs/51501820062) 成功，两组各 3 项通过。
- Run Tests 步骤 12–22 的 action 状态均为成功。步骤 21 使用 `postgres:17-alpine`、Mailpit v1.21.8 和真实 Rust Keylo 进程完成停止恢复。Playwright 为 12/12。容器、匿名卷和临时密钥配置已清理。步骤 16 生成的 LLVM 行覆盖率为 63.75%（49,775/78,082），覆盖率报告和行覆盖率检查通过。
- 步骤 22 找到 7 份覆盖率文件。Codecov CLI 报错 `Token required - not valid tokenless upload`，因此 Codecov 没有收到报告。`fail_ci_if_error: false` 使 action 不阻断 CI。仓库级 `CODECOV_TOKEN` 未配置，本次只检查变量是否存在，没有读取变量值。没有调整权限或外部配置。
- 同一精确 `ff9dab5` 归档的 PostgreSQL 17.12 本机 signer 回归使用端口 `52439`。`private_ca_issuance_concurrency` 为 1/1。`private_ca_openssl_signer_postgres_acceptance` 为 1/1。`private_ca_signer_crash_acceptance` 为 1/1。`private_ca_signer_failure_db_acceptance` 为 2/2，包含 lost COMMIT ACK 结果未知用例。共 5/5，服务清理通过。该项扩展本机签发一致性和失败恢复证据，不代表生产 HA 或外部签名发布。

### 7.17 D3-B signer 调用状态持久化（提交 `6ccd1f8`）

- 提交 [`6ccd1f8a22a5adca51f40edfe4eadd4f88f8a336`](https://github.com/bruceblink/Keylo/commit/6ccd1f8a22a5adca51f40edfe4eadd4f88f8a336) 的代码和 SQL 已推送。readback 结果为 0/0。共享迁移 `20261226010000` 不回改或删除。`scripts/private_acme_signer_call_state_acceptance.sh` 使用 PostgreSQL 17.12（端口 `53325`）通过 1/1，测试为 `acme_signer_call_state_prevents_unsafe_replay`。
- 验收覆盖并发请求只领取一次、已知结果重放不连接 signer socket、可证明请求未发送时允许重试、发送后中止或超时以及写库失败时不重发。还覆盖无 scope 运行角色隔离、错误账户和不同 CSR 拒绝、迁移重复执行两次。ACME signer 单测为 3/3。
- 同一精确归档的 signer boundary PostgreSQL 验收为 1/1（端口 `53438`）。D3-B order record 验收 1/1（`53447`）。D3-A 预检 1/1（`53508`）。D2-C HTTPS 2/2，真实 Keylo 主程序 1/1（`53607`）。常规 signer 数据库、OpenSSL 和提交 ACK 回归共 5/5（`53692`），包含 lost COMMIT ACK 结果未知用例。相关 PostgreSQL 服务清理通过。格式、全目标检查与构建、严格 Clippy、安全审计通过。审计只保留既有 `chrono` 维护提示。
- 回退时保留迁移和账本。运行旧二进制时，需同时恢复与该版本匹配的备份数据库。旧二进制不得访问新的 SQLx schema。真实证书尚未签发或交付。下一独立切片已开始按稳定 ID 从受限 signer 只读查询可核验结果。
- `6ccd1f8` 主 CI run [51506797674](https://github.com/bruceblink/Keylo/actions/runs/51506797674) 在本记录时仍在运行，Security Audit 已成功。独立 K1.1 run [51506797596](https://github.com/bruceblink/Keylo/actions/runs/51506797596) 于 04:13:45 UTC 成功，两组 Rust contract 测试各为 3/3。

### 7.18 D3-B signer 结果恢复（提交 `34b2786`）

- 提交 [`34b278631d7ead7cc68b0a4262d783eaa45741b9`](https://github.com/bruceblink/Keylo/commit/34b278631d7ead7cc68b0a4262d783eaa45741b9) 已推送。迁移 `20261226020000` 已共享。恢复查询核验可信 UID、确切策略摘要、原准入记录和调用代次。测试 signer 持久化公开测试结果后重启。Keylo 按稳定 ID 只读查询并核验结果。错误绑定和未知状态不触发重发。
- `scripts/private_acme_signer_result_recovery_acceptance.sh` 使用 PostgreSQL 17.12（端口 `56843`）和真实 Unix 进程通过 1/1。B3 调用状态 `56475`、B2 边界 `56485`、准入记录 `56502` 和 D3-A 预检 `56520` 各通过 1/1。D2-C HTTPS 2/2，真实 Keylo 主程序 1/1（`56538`）。
- 通用 signer 测试 37/37。PostgreSQL 签发与失败回归 5/5（端口 `56613`），包含 lost COMMIT ACK。ACME signer 单测 3/3。格式、严格 Clippy、全目标检查与构建、安全审计和环境清理通过。审计只保留既有 `chrono` 维护提示。
- 真实证书签发和交付尚未完成。D3-C 首步使用真实 CA 测试签发的证书核验公开链，并按叶证书优先顺序输出。可信根、叶证书 SAN 和 PEM 响应要求见[历史阶段验收状态](https://github.com/bruceblink/Keylo/blob/673c7275b462ee6eb811790c8d6607e9fa24018a/docs/plans/KEYLO_LINEAR_STAGE_GATE_STATUS.md)。
- `6ccd1f8` 主 CI run [51506797674](https://github.com/bruceblink/Keylo/actions/runs/51506797674) 于 04:41:03 UTC 成功，四个主 job、双模式打包和 Compose 均通过。隔离浏览器测试 12/12。LLVM 行覆盖率为 63.48%（49,775/78,406）。Codecov action 未阻断 CI，实际上传因缺少认证失败。独立 K1.1 成功。
- `34b2786` 主 CI run [51512204551](https://github.com/bruceblink/Keylo/actions/runs/51512204551) 的 Run Tests 步骤 12 在本记录时正在执行。独立 K1.1 run [51512204587](https://github.com/bruceblink/Keylo/actions/runs/51512204587) 已成功，两个 Rust contract 目标各为 3/3。

### 7.19 D3-C ACME 真实签发与证书领取

- 提交 [`25ff6e92d8883f5f83c8b97f502175c74708c604`](https://github.com/bruceblink/Keylo/commit/25ff6e92d8883f5f83c8b97f502175c74708c604) 已推送到 `main`。新增迁移 `20261226030000` 保存已核验的公开证书链和签发 metadata。证书链只从真实独立 CA 进程读取。Keylo 核验配置批准根、链签名和有效期、CSR subject/SPKI、完整 DNS SAN 集合、用途和 signer receipt，再用单个事务写入证书、订单 `valid` 和一次签发审计。响应使用 `application/pem-certificate-chain`，以叶证书开始，且不包含 CA 私钥或内部凭据。
- 独立归档验收运行 Rust 1.100.1、PostgreSQL 17 和 OpenSSL 3.5.9。命令为 `PATH=/opt/homebrew/opt/openssl@3/bin:$PATH scripts/private_acme_http_acceptance.sh`。fresh PostgreSQL 17 动态端口为 `50573`。ACME HTTPS listener 为 `50579`、`50591`，正常 Keylo 进程 listener 为 `50616`、`50630`。HTTP 目标 2/2，Keylo process 目标 1/1。实际 `instant-acme 0.8.6` 通过 Keylo TLS 完成 DNS-01、finalize 和 `Order::certificate()`。
- 独立 OpenSSL CA 进程先签发并持久保存 DER 链，再将 issue response 延迟 11 秒，超过 Keylo 的 10 秒等待时间。Keylo 使用同一 UID 校验 Unix socket 的只读 result query 恢复。进程计数是 issue 1 次、result query 1 次、artifact read 1 次，证书没有重复签发。测试同时验证并行 finalize、并行 certificate POST-as-GET、签发结果回放、错误 CSR 拒绝、证书行数 1、订单状态 `valid` 和签发审计行数 1。测试 CA 私钥和证书只在 0700 临时目录中，socket、进程和 PostgreSQL 17 Docker 项目清理通过。
- C1 证书产物 3/3、D3-A finalize CSR 5/5、证书交付 12/12、PEM 2/2、证书链 10/10、CSR 10/10、CSR extensions 9/9，共 51/51。K4 method/path 5/5、registry 48/48、source inventory 2/2、policy review 3/3。D3-B signer result recovery 使用 fresh PostgreSQL 17 动态端口 `50670`，通过 1/1。`cargo fmt --all -- --check`、`cargo check --locked --workspace --all-targets`、`cargo clippy --locked --workspace --all-targets -- -D warnings`、`cargo build --locked --workspace --all-targets` 和 `cargo audit --ignore RUSTSEC-2023-0071` 均退出 0。依赖审计保留 chrono 0.4.44 RUSTSEC-2026-0543 未维护警告，目前没有修复版本。
- 本机默认 OpenSSL 4.1.0 执行 C1 artifact test 时，两项根签名正例失败，错误为 `private_acme_certificate_root_signature`。最终通过结果明确绑定 OpenSSL 3.5.9。OpenSSL 4.1.0 测试生成根证书的兼容问题未解决，不记录为该版本通过。
- D3-C 不代表生产 CA 已部署。生产 issuer、根密钥服务、KMS/HSM、跨主机认证、生产 TLS 和公网浏览器信任未验收。`KEYLO_PRIVATE_ACME_ISSUANCE_ENABLED` 默认关闭。迁移 `20261226030000` 和 `20261226040000` 已推送，不回改。T6.2-A 新订单验收见 §7.20，T6.2-B 数据绑定见 §7.21，T6.2-C1 issuing-account revokeCert 验收见 §7.22。T6.2-C2a 证书私钥 JWK 路径和 C2b 其他授权账户路径、T5 worker 运行时 CRL 发布、生产 issuer 和公网浏览器信任仍未完成。

独立复验的选定命令如下。

```bash
PATH=/opt/homebrew/opt/openssl@3/bin:$PATH cargo test --locked \
  --test private_acme_certificate_artifact \
  --test private_acme_finalize_csr \
  --test private_ca_certificate_delivery \
  --test private_ca_certificate_pem \
  --test private_ca_chain \
  --test private_ca_csr \
  --test private_ca_csr_extensions \
  -- --nocapture
cargo test --locked --test k4_route_method_path_review -- --nocapture
cargo test --locked --test k4_route_registry_coverage -- --nocapture
cargo test --locked --test k4_route_source_inventory -- --nocapture
cargo test --locked --test k4_route_policy_review -- --nocapture
PATH=/opt/homebrew/opt/openssl@3/bin:$PATH scripts/private_acme_signer_result_recovery_acceptance.sh
```

### 7.20 T6.2-A ACME 同名新订单证书更新

- 提交 [`fc3c2f3b0c7f29b23baf397b4f4ffaeef4f7fd7e`](https://github.com/bruceblink/Keylo/commit/fc3c2f3b0c7f29b23baf397b4f4ffaeef4f7fd7e) 已推送。该切片增加真实 ACME 同名新订单验收，没有新增 schema 或生产 worker。
- 本次按 [RFC 8555 §7.4](https://www.rfc-editor.org/rfc/rfc8555#section-7.4) 创建新订单，并按 [§7.4.2](https://www.rfc-editor.org/rfc/rfc8555#section-7.4.2) 的 certificate POST-as-GET 领取更新证书。该验收不代表后台续期 worker 已接线。
- 独立归档验收使用 Rust 1.100.1、PostgreSQL 17 和 OpenSSL 3.5.9。命令为 `PATH=/opt/homebrew/opt/openssl@3/bin:$PATH scripts/private_acme_http_acceptance.sh`。PostgreSQL 动态端口为 `52991`，ACME HTTPS listener 为 `53086` 和 `53098`，正常 Keylo 进程 listener 为 `53134` 和 `53148`。ACME HTTP 2/2，Keylo process 1/1，脚本清理通过。
- 真实 `instant-acme 0.8.6` 使用同一账户和 DNS 名称创建第二个独立订单，完成第二轮 DNS-01、finalize 和 certificate POST-as-GET。新旧 CSR 公钥、叶证书摘要和序列号均不同。两个订单均为 `valid`，数据库有 2 条证书记录，每个订单各有 1 条签发审计。
- 第二个订单完成后，旧订单 refresh 和 certificate POST-as-GET 仍返回原 PEM，新订单返回独立新 PEM。新 CA 进程计数为 issue 1 次、result query 0 次、artifact read 1 次。首订单 D3-C 的 lost-ACK 恢复仍计 issue 1 次、result query 1 次、artifact read 1 次。
- K4 method/path 5/5、registry 48/48、source inventory 2/2、policy review 3/3。`cargo fmt --all -- --check`、`cargo +1.100.1 check --locked --workspace --all-targets`、`cargo +1.100.1 clippy --locked --workspace --all-targets -- -D warnings`、`cargo +1.100.1 build --locked --workspace --all-targets` 和 `cargo audit --ignore RUSTSEC-2023-0071` 均通过。审计保留 chrono 0.4.44 RUSTSEC-2026-0543 未维护警告，目前没有修复版本。
- T6.2-A 只验证 ACME client 通过新订单领取更新证书。它不接入续期 worker。T6.2-B 数据绑定和 CRL snapshot 证据见 §7.21。T6.2-C1 验收见 §7.22，T6.2-C2a 证书私钥 JWK 验收见 §7.23。下一步为 T6.2-C2b，验收持有目标证书全部 identifier 有效授权的其他账户和部分授权拒绝。两项都完成前，不声明覆盖 RFC 8555 §7.6 的完整授权模型。OpenSSL 4.1.0 测试根签名问题见 §7.19。

### 7.21 T6.2-B ACME 撤销状态与 CRL snapshot 绑定

- 提交 [`555cecafac5af1ba3763b436012efac338144748`](https://github.com/bruceblink/Keylo/commit/555cecafac5af1ba3763b436012efac338144748) 已推送。迁移 `20261226040000_add_private_acme_certificate_revocations.sql` 新增不可变 ACME 撤销 metadata，并以外键和数据库触发器绑定证书、订单、账户、issuer provider、批准根、证书摘要和 serial。已共享迁移没有回改。
- `list_certificate_revocation_list_snapshot` 加入 `private_acme_certificate_revocations`，只读取撤销 metadata。snapshot model 和数据库 snapshot API 都拒绝跨 PKI/ACME 来源的重复 serial，稳定错误码为 `private_ca_crl_snapshot_duplicate_serial`。旧 PKI-only snapshot 的 canonical digest 保持不变。相同撤销原因重放保留一条记录；原因不一致会失败。
- PostgreSQL 17 验收脚本通过迁移重跑、真实 D3-C 两张 ACME 证书的撤销 metadata 记录、正确绑定和 snapshot 读取、错误绑定拒绝、相同原因重放、原因不一致拒绝，以及跨来源重复 serial 拒绝。重复 serial 负例为同一 `issuer_provider_id` 和 serial 写入一条 PKI 测试撤销记录及一条 ACME 撤销记录，snapshot API 按稳定错误码失败。该 PKI 行由 `record_issued_certificate` 测试路径创建，没有经过真实 PKI signer。
- 主会话在基于提交 `555ceca` 的干净归档运行 `PATH=/opt/homebrew/opt/openssl@3/bin:$PATH scripts/private_acme_http_acceptance.sh`，退出码为 0。PostgreSQL 17 动态端口 `56686`。ACME HTTP 2/2，Keylo 进程 1/1。脚本还通过 D3-C 签发结果超时恢复、T6.2-A 同名第二订单、T6.2-B snapshot、PKI CRL signer worker、CRL 刷新执行、执行器重验、scheduler 和 worker 回归。Docker 容器、数据卷、网络和验收密钥清理通过。
- `cargo +1.100.1 test --locked --test private_ca_crl crl_snapshot_validation_rejects_duplicate_serials_across_sources -- --exact --nocapture` 通过 1/1。`cargo +1.100.1 test --locked --test private_ca_crl --test private_ca_crl_artifact -- --nocapture` 的 snapshot model 测试为 4/4，artifact 测试为 5/5。两个目标各有一个需要环境的测试保持 ignored。
- `cargo +1.100.1 fmt --all -- --check`、`cargo +1.100.1 check --locked --workspace --all-targets`、`cargo +1.100.1 clippy --locked --workspace --all-targets -- -D warnings` 和 `cargo +1.100.1 build --locked --workspace --all-targets` 均通过。`cargo audit --ignore RUSTSEC-2023-0071` 退出 0，仍报告 chrono 0.4.44 RUSTSEC-2026-0543 未维护警告，目前没有修复版本。Rust 1.100.1、OpenSSL 3.5.9 和 PostgreSQL 17 是本机验收环境。本提交未记录 GitHub Actions 验收结果。
- T6.2-B 不提供 `revokeCert` HTTP 路由，不接收真实 ACME 撤销请求，也不写撤销审计。T6.2-C1 已实现签发账户 `kid` 路径。事务在提交前调用真实 Unix CRL signer，并核验 DER 与当前 snapshot 绑定。验收没有保存或发布 DER，因此不证明运行时 CRL 已发布。C1 和 C2a 均只接受省略 `reason` 的请求。由于现有 signer IPC 不传递 reason code，任何显式 reason 都返回 `badRevocationReason`。T6.2-C2a 的证书私钥 JWK 验收见 §7.23。下一步是 T6.2-C2b，验收持有目标证书全部 identifiers 有效授权的其他账户和部分授权拒绝。T5 worker 进程接线负责后续运行时 CRL 发布。T7 和 K11 仍未完成。

### 7.22 T6.2-C1 ACME revokeCert 签发账户路径

- 提交 [`9898e893c46271b7c85341d64d8d77de9e1ddd7b`](https://github.com/bruceblink/Keylo/commit/9898e893c46271b7c85341d64d8d77de9e1ddd7b) 已推送。C1 新增 `/acme/revoke-cert`。目录字段和路由要求 D3-C issuance opt-in、TLS、Unix CRL signer socket 路径和预期 peer UID。没有新增 migration。
- `revokeCert` 只接受签发账户的 active `kid` JWS。handler 验证账户 JWS 和 URL 后，先在撤销事务外消费请求 nonce，再验证证书 payload 的 DER digest/serial。撤销事务写撤销记录与单条审计，生成包含目标 serial 的 snapshot，调用真实 signer，核验签名 DER 与该 snapshot 的绑定，最后插入成功响应 nonce。任一事务内步骤失败都会回滚撤销记录和审计，且不返回成功响应。此回滚不会恢复此前消费的请求 nonce，客户端需要取得新 nonce 后重试。DER 只在内存核验，不保存、不发布。该路由不能替代后续 T5 worker 的运行时 CRL 发布。
- C1 只接受省略 `reason` 的请求。当前 CRL signer IPC 不传递 reason code。所有显式 `reason` 都返回 `badRevocationReason`，避免记录并发布不一致的撤销原因。
- 基于提交 `9898e893c46271b7c85341d64d8d77de9e1ddd7b` 的干净归档运行 `PATH=/opt/homebrew/opt/openssl@3/bin:$PATH scripts/private_acme_http_acceptance.sh`，PostgreSQL 17 动态端口 `60783`，退出码为 0。ACME HTTP 2/2，Keylo process 1/1。真实 `instant-acme 0.8.6` 通过 Keylo TLS 撤销之前领取的证书。真实 CRL signer 生成包含目标 serial 的 CRL，Keylo 验证签名 DER 与撤销后 snapshot 完全绑定。PostgreSQL、CRL signer、测试证书、Docker 容器、volume 和 network 清理通过。
- 负向验收包括 signer 不可用时撤销与 audit 回滚、错误账户、错误证书、无效签名、unknown/reused nonce、显式 reason、非法 DER、尾随 DER、非 canonical padded base64url 和重复撤销。失败请求没有新增撤销或审计。signer 失败不会恢复已消费的请求 nonce；客户端需要取得新 nonce 后重试。成功后撤销行和 audit 各 1 条。重复请求返回 `alreadyRevoked`。
- K4 method/path 5/5、policy 3/3、registry 49/49、source inventory 2/2，总计 59/59。`cargo +1.100.1 test --locked --lib routes::private_acme::tests::issuance_routes_are_hidden_without_opt_in_and_mounted_with_opt_in -- --exact --nocapture` 为 1/1。`cargo +1.100.1 fmt --all -- --check`、workspace all-target check、严格 Clippy、all-target build 和 `cargo audit --ignore RUSTSEC-2023-0071` 通过。Audit 仍报告 chrono 0.4.44 `RUSTSEC-2026-0543` 未维护警告，目前没有修复版本。
- 本机验收使用 Rust 1.100.1、PostgreSQL 17 和 OpenSSL 3.5.9。OpenSSL 4.1.0 的既有 C1 root-signature fixture 问题仍未解决。Windows GNU target 因本机缺 `x86_64-w64-mingw32-gcc` 在 `ring` build script 处停止，未到 Keylo 源码编译阶段。Windows 目标未验证。未运行 workspace 全量测试，也未记录 GitHub Actions 结果。
- C1 只验证 issuing-account 授权。T6.2-C2a 已在 `revokeCert` 中实现目标证书私钥 JWK 路径，完整证据见 §7.23。C2a 验收覆盖 P-256/ES256、P-384/ES384 和 RSA 2048–8192 bit/RS256、RS384、RS512，并核验每个 JWK 与目标证书 SPKI 精确匹配。C2a 使用真实签发的 P-384 证书和 Keylo TLS 撤销请求。C2b 仍需验收持有目标证书全部 identifiers 有效授权的其他账户，并拒绝授权不完整的账户。只有 C2a 和 C2b 都完成后才可以声明完整 RFC 8555 §7.6 授权覆盖。生产 CA、生产 signer、运行时 CRL worker 发布、T7 和 K11 仍未验收。

### 7.23 T6.2-C2a ACME revokeCert 证书私钥 JWK

- 提交 [`a4735a76ccb1bb3a67fa646e9ecb07533e61cfde`](https://github.com/bruceblink/Keylo/commit/a4735a76ccb1bb3a67fa646e9ecb07533e61cfde) 已推送。账户 `kid` 请求仍使用现有 P-256/ES256 验证路径。证书私钥 JWK 使用独立的 revokeCert parser，支持 EC P-256/ES256、EC P-384/ES384 和 RSA 2048–8192 bit/RS256、RS384、RS512。每个 JWK 都与请求中的目标证书 SPKI 精确匹配。使用证书私钥的请求，其审计主体记录为证书 SHA-256。系统不会把证书持有人账户记为请求者。
- 正向算法测试生成 P-256、P-384 和 RSA-2048 公私钥及测试证书，覆盖 ES256、ES384、RS256、RS384 和 RS512 的签名验证与 SPKI 比对。目标测试 `cargo +1.100.1 test --locked --lib private_acme::jws::tests -- --nocapture` 通过 4/4。其他 JWS 路径仍只接受现有账户算法。
- 真实 HTTP 验收在第二张证书上进行。真实 `instant-acme 0.8.6` 通过 Keylo TLS 完成 ACME 签发流程。独立 OpenSSL CA 子进程签发 P-384 证书后，测试使用该证书私钥生成 ES384 `revokeCert` JWS 并经 Keylo TLS 提交。该撤销请求由测试用证书私钥自行签名。真实 `instant-acme` 客户端负责前序证书签发流程。
- C2a 负向验收覆盖错误 JWK/目标证书组合、错误算法、错误签名、未知或不支持的 JWK 类型、未识别 nonce 和显式 reason。显式 reason 返回 `badRevocationReason`。成功撤销后，带新 nonce 的重复请求返回 `alreadyRevoked`，同一 JWS 再次发送返回 `badNonce`。失败请求不增加撤销或审计记录。成功后只增加一条目标撤销和一条审计记录。真实 CRL signer 结果的 serial 集合与 snapshot 完全匹配，两个 CRL reasonCode 都是 `unspecified`。
- 独立归档验收使用 Rust 1.100.1、OpenSSL 3.5.9 和 PostgreSQL 17。命令为 `PATH=/opt/homebrew/opt/openssl@3/bin:$PATH scripts/private_acme_http_acceptance.sh`。PostgreSQL 动态端口是 `50252`，脚本退出码为 0。HTTP acceptance 2/2、process 1/1、CRL 1/1、CRL revalidation 1/1、worker 2/2、OpenSSL signer 1/1、refresh execution 1/1、refresh executor 1/1、scheduler 1/1，共 11/11。Docker 测试环境、容器、数据卷和网络清理通过。
- K4 method/path 5/5、policy 3/3、registry 49/49、source inventory 2/2，总计 59/59。ACME route unit test 1/1。格式、workspace all-target check、严格 Clippy、all-target build 和 `cargo audit --ignore RUSTSEC-2023-0071` 通过。Audit 仍报告 chrono 0.4.44 的 RUSTSEC-2026-0543 unmaintained warning，目前没有修复版本。
- 本机 Unix/macOS 范围通过。Windows GNU target 检查因缺少 `x86_64-w64-mingw32-gcc` 在 `ring` build script 阶段停止，未进入 Keylo 源码编译。Windows 未验收。workspace 全量测试套件未运行，未记录 GitHub Actions 结果。OpenSSL 4.1.0 的既有 C1 测试根签名问题仍未解决。
- C2a 的授权范围是证书私钥签名路径。C2b 将验收其他账户对目标证书所有 identifiers 的有效授权，并拒绝部分授权。C2a 和 C2b 均通过前，不声明完整 RFC 8555 §7.6 授权覆盖。T5 worker 运行时 CRL 发布、生产 CA 和 K11 仍未验收。

### 7.24 T6.2-C2b ACME revokeCert 其他账户全量授权

- 提交 [`bdc56e28feaa07176b11f38ebbf4aac74d37aace`](https://github.com/bruceblink/Keylo/commit/bdc56e28feaa07176b11f38ebbf4aac74d37aace) 已推送。`revokeCert` 账户签名路径允许证书签发账户，或同一 trust domain、tenant 和 organization 中对目标证书全部 DNS identifier 持有未过期有效 authorization 的其他账户。撤销记录继续绑定证书 owner，审计 actor 记录真实请求账户。授权状态在撤销事务中核验。
- 真实正例使用独立 OpenSSL CA 子进程签发含两个 DNS 名称的 P-384 证书。第二个真实 `instant-acme 0.8.6` account 通过 Keylo TLS 创建两个名称的订单并分别完成 DNS-01，再用 `kid` `revokeCert` JWS 撤销证书。请求成功。CRL signer 结果与包含 C1、C2a、C2b 三条 ACME 撤销记录的 snapshot 绑定。撤销行属于签发账户，审计 actor 属于第二账户。
- 负例覆盖 partial valid+pending、valid+invalid、全 expired 和无授权账户。它们均被拒绝且未新增目标撤销或 audit。错误 trust-domain 负例在同一 tenant/organization 下以数据库状态构造另一 trust domain 的两条有效 authorization，再向原 trust-domain endpoint 提交 account JWS，返回 `accountDoesNotExist`。此负例没有真实执行 DNS-01 HTTP 流程。
- 完整验收命令为 `PATH=/opt/homebrew/opt/openssl@3/bin:$PATH scripts/private_acme_http_acceptance.sh`。共享 checkout PostgreSQL 17 动态端口为 `54446`，脚本退出码为 0。HTTP 2/2、process 1/1、CRL 1/1、CRL revalidation 1/1、worker 2/2、OpenSSL signer 1/1、refresh execution 1/1、refresh executor 1/1、scheduler 1/1，共 11/11。Docker 测试环境、容器、数据卷和网络清理通过。C2b staged flow 约 24 秒。
- JWS tests 4/4、K4 method/path 5/5、policy 3/3、registry 49/49、source inventory 2/2，总计 59/59。ACME route unit 1/1。`cargo +1.100.1 fmt --all -- --check`、`cargo +1.100.1 check --locked --workspace --all-targets`、严格 Clippy、all-target build 和 `cargo +1.100.1 audit --ignore RUSTSEC-2023-0071` 通过。Audit 仍报告 chrono 0.4.44 的 `RUSTSEC-2026-0543` unmaintained warning，目前没有修复版本。
- 本机范围是 Rust 1.100.1、OpenSSL 3.5.9、PostgreSQL 17 和本机 Unix。workspace 全量测试、Windows acceptance、公有 DNS、生产 CA/KMS 和 GitHub Actions 结果未执行或未记录。Windows GNU 检查因缺少 `x86_64-w64-mingw32-gcc` 在 `ring` build script 停止，未进入 Keylo 源码编译。OpenSSL 4.1.0 的既有 C1 root-signature 问题仍未解决。
- C1 issuer-account、C2a certificate-key JWK 和 C2b all-identifier account authorization 三条路径均有已验收 profile 的本机切片证据。这不是整体 RFC 8555 完全合规结论。C1、C2a、C2b 只接受省略 `reason` 的请求。signer DER 不保存或发布。下一项按线性顺序先做 T5 CRL worker 进程切片。renewal worker process wiring 仍缺 runtime provider，不能从已存 metadata 重建 `RenewalSignerRequestContext` 或 public artifact。T5 runtime CRL 发布、T6.1-C/D、T6.1 完整阶段、T7、生产 CA/KMS 和 K11 仍未完成。

### 7.25 T5 CRL worker 独立进程

- 提交 [`4532bfdd4c8f3a6c24b9c163d74296a6a252c940`](https://github.com/bruceblink/Keylo/commit/4532bfdd4c8f3a6c24b9c163d74296a6a252c940) 已推送。专用命令 `keylo private-ca-crl-worker` 还需要 `KEYLO_PRIVATE_CA_CRL_WORKER_ENABLED=true`。普通 HTTP 服务即使设置该变量也不会启动 worker。专用命令在 Web 配置初始化前分发，不需要 JWT key，不启动 HTTP 或 mTLS listener。
- 进程需要 `DATABASE_URL`、绝对路径的 `KEYLO_PRIVATE_CA_CRL_SIGNER_SOCKET` 和 `KEYLO_PRIVATE_CA_CRL_SIGNER_UID`。可配置 worker ID、轮询间隔、任务领取期限和关停宽限时间。进程要求数据库迁移已完成，复用 `run_private_ca_crl_refresh_once_with_signer_client_with_freshness`。SIGINT 或 SIGTERM 后在规定时间内关停。启动失败时退出并保留任务和审计。
- 真实进程测试覆盖默认关闭、无 Web 配置启动、普通 HTTP 的任务领取次数保持 0、SIGINT 后未完成任务保留并在领取期限到期后恢复。两个 worker 竞争同一任务时只签名一次，成功审计只有一条。实际处理超时后任务回到 queued，首次尝试记录 `scheduler_timeout`、失败领取记录和一条重试审计。恢复配置后第二次尝试成功，完成审计只有一条。两个进程测试均通过。
- `PATH=/opt/homebrew/opt/openssl@3/bin:$PATH scripts/private_acme_http_acceptance.sh` 在 PostgreSQL 17.12、动态端口 `58318` 和 OpenSSL 3.5.9 下退出 0。ACME HTTP 2/2、Keylo process 1/1、CRL 1/1、OpenSSL signer 1/1、refresh execution 1/1、refresh executor 1/1、revalidation 1/1、scheduler 1/1、worker 2/2、worker process 2/2，共 13/13。Docker 测试环境、容器、数据卷和网络清理通过。C1、C2a 和 C2b 的本机回归也通过。
- Rust 1.100.1 的 JWS 测试 4/4、K4 四目标 59/59、ACME route unit 1/1、格式、workspace all-target check、严格 Clippy 和 all-target build 均通过。`cargo +1.100.1 audit --ignore RUSTSEC-2023-0071` 退出 0。Audit 仍报告 chrono 0.4.44 的 RUSTSEC-2026-0543 未维护警告，目前没有修复版本。未运行 workspace 全量测试，没有记录 GitHub Actions 结果。Windows GNU 检查曾因缺少 `x86_64-w64-mingw32-gcc` 在 `ring` build script 停止。OpenSSL 4.1.0 的既有 C1 测试根签名问题仍未解决。
- 以下为 `4532bfdd` 候选的历史状态。本切片没有接入运行时公开 CRL 的 HTTP 交付或发布。renewal worker 进程仍缺可信输入来源。下一步 T5.46 先设计每个 issuer 的可信根绑定和外部 CSR 来源约定。Keylo 需自行验证原始 CSR 和策略，可信根须独立配置。后续签发结果查询需处理未知结果并防止重复签发，之后才接入 renewal 进程。该候选尚无 T5.46 验收证据。后续 T5.46 两个前置切片见 §7.26。T6.1-C/D 本机结果见开发计划入口。

### 7.26 T5.46 续期可信根与 CSR 来源预检

- 提交 [`546f932e`](https://github.com/bruceblink/Keylo/commit/546f932e2dae72f7768b214edca17e4381380b47) 增加 UID 核验的 Unix socket 只读 CSR 来源客户端。消息上限为 96 KiB，客户端同时限制 CSR 大小和整个交换的时间。Keylo 比较任务、源证书、组织、域、issuer、profile 和主体绑定，验证 CSR 签名及扩展策略。
- `cargo test --locked --test private_ca_renewal_csr_source -- --nocapture` 通过 2/2，其中一项为来源子进程辅助测试。测试用 OpenSSL 生成 CSR，通过真实子进程交换消息，覆盖正确输入、错误 UID、绑定不匹配、签名损坏、策略拒绝、超长响应和超时。该测试只验证签名前的来源预检。
- 提交 [`32898efd`](https://github.com/bruceblink/Keylo/commit/32898efd4d20e05cdc00df9075bf509ade035b7b) 为 external issuer 注册增加可选的 `trusted_root_sha256`。数据库禁止修改根摘要。旧记录保持未绑定，续期时拒绝使用。根轮换需新 issuer 或单独批准的迁移。现有续期回调在创建订单和调用 signer 前核验数据库范围、根摘要、主体、策略和公开证书链。
- 在 macOS ARM64、Rust 1.100.1、OpenSSL 3.5.9 和 PostgreSQL 17.12 上，端口 `61485` 的 `cargo test --locked --test private_ca_http_acceptance -- --ignored --test-threads=1 --nocapture` 通过 3/3，`cargo test --locked --test private_ca_renewal_worker_signer_acceptance -- --ignored --test-threads=1 --nocapture` 通过 5/5。迁移重跑、旧 issuer 未绑定、根不可变、错误根和范围拒绝均有测试。正向续期测试使用固定公开测试证书链与受保护的 metadata signer。
- `cargo fmt --all -- --check`、`cargo check --locked --workspace --all-targets`、`cargo clippy --locked --workspace --all-targets -- -D warnings`、`cargo build --locked --workspace --all-targets` 均通过。使用 OpenSSL 3.5.9 运行 `scripts/private_acme_http_acceptance.sh`，PostgreSQL 端口为 `61489`，结果为 13/13。两个 PostgreSQL Compose 测试项目均已清理。
- 来源测试和根绑定测试分别执行。真实来源进程与独立测试 CA 组成的完整续期验收仍待执行。错误 CSR、根或范围不得产生成功签发记录。结果查询与 renewal 独立进程尚未接线。本节记录当时的后续计划。持久标识、范围绑定和领取状态的后续验收见 §7.27。签名服务需保存可查询的持久记录。运行时公开 CRL 交付与发布、T7 总体验收和生产 CA 仍未验收。

### 7.27 T5.46 续期签发请求单次领取

- 提交 [`e6c1092f`](https://github.com/bruceblink/Keylo/commit/e6c1092f48dafa12ce17a798ce0c06c9bb6ed2ab) 增加持久领取记录。每个源证书只允许一个领取记录。记录绑定续期订单、源证书、租户、组织、域、profile、issuer、可信根及请求和策略摘要。数据库拒绝修改、删除和错误绑定。记录按现有租户范围隔离。
- 领取前核验源证书和关联记录的当前状态、有效期、撤销状态及 issuer 根绑定。并发调用只有一个返回 Start。重新连接数据库后，同一绑定返回 Existing。Existing 不授予再次签发的权限。取消订单后不能领取。测试覆盖错误范围、摘要、替代订单、直接写入拒绝和租户可见性。
- macOS ARM64 上使用 PostgreSQL 17.12，端口 `62319`。以下目标均使用 `cargo test --locked --test <目标> -- --ignored --test-threads=1 --nocapture`。结果为 `private_ca_http_acceptance` 3/3、`private_ca_renewal_order` 1/1、`private_ca_renewal_signer_call` 1/1、`private_ca_renewal_worker_signer_acceptance` 5/5，共 10/10。测试资源已清理。
- `cargo fmt --all -- --check`、`cargo check --locked --workspace --all-targets`、`cargo clippy --locked --workspace --all-targets -- -D warnings` 和 `cargo build --locked --workspace --all-targets` 均通过。
- 领取 API 尚未接入实际签发。下一步实现版本化签发与只读结果查询，要求 signer 持久保存与请求精确绑定的结果。未知结果需要查询原请求。随后验收真实来源与独立测试 CA 的恢复流程及 renewal 进程。当前领取记录不提供结果查询或重发许可。

### 7.28 续期与发布本机验收

下表列出已验收范围和待补证据。本节记录各独立提交的本机结果。T7 完整验收仍需绑定同一候选。

| 范围 | 验收条件 | 当前记录 |
| --- | --- | --- |
| T5.46 续期 | 独立来源稳定返回原 CSR。受保护的 Unix 签发接口核验身份、策略和根。签发结果持久保存。超时或进程重启后只查询原请求，未知状态不再次签发。 | 提交 `75003198` 已完成本机验收。 |
| T5 CRL 发布 | 独立 worker 发布已核验的 CRL。按域和 issuer 返回有效公开 DER。错误根、签发 CA、过期或变更的记录不得作为当前 CRL 返回。 | 提交 `3786abef` 已完成本机验收。 |
| 可信机器代理 | 代理与 Keylo 双向 TLS，核验代理证书摘要和有效绑定。Keylo 独立核验转发的客户端证书。代理清除外部证书头，再写入已核验值。 | 提交 `4d0150cc` 已完成本机验收。 |
| T7 产品验收 | 对同一提交核验浏览器桌面和移动、虚拟 Passkey、Standalone PKI、容器打包、数据库切换及其他适用产品条件。 | 待绑定同一提交并汇总证据。 |

续期 issuer 提供库接口和持久结果存储。测试使用独立 OpenSSL 测试 CA 进程。测试不覆盖生产 CA、KMS 或 HSM。代理在配置的信任范围内可代表不同组织的客户端。部署者必须保护代理私钥并正确清除外来证书头。当前续期链核验限定根、签发 CA、叶证书三级。配置见[运维说明](../operations/PRIVATE_CA_RENEWAL_CRL_PROXY.md)。

T7 浏览器运行器在提交 `1f7d2b1` 增加真实合并镜像模式。开发测试使用既有镜像 `keylo-plan-check-bundled:4a0c16a`。桌面和移动 12/12、虚拟 Passkey 2/2、Standalone PKI 2/2 通过，测试资源已清理。原生 Standalone PKI 回归 2/2。该镜像不是当前候选，不能作为当前候选的浏览器证据。提交 `47c1e7e` 修正数据库切换脚本，使其从显式完整 SHA 读取隔离归档。脚本语法和错误参数检查通过。数据库切换实测需绑定候选 SHA。

**CRL 发布已验收。** 提交 [`3786abefc8e27d620caeb467063d2fdcf247e32b`](https://github.com/bruceblink/Keylo/commit/3786abefc8e27d620caeb467063d2fdcf247e32b) 已推送。隔离归档通过 `cargo fmt --all -- --check`、`cargo check --locked --workspace --all-targets`、`cargo clippy --locked --workspace --all-targets -- -D warnings` 和 `cargo build --locked --workspace --all-targets`。K4 四个目标合计 62/62。PostgreSQL 17 的 `private_ca_crl_publication` ignored 测试通过 1/1。运行 `scripts/private_acme_http_acceptance.sh` 后，ACME/CRL 回归通过 13/13。

**T5.46 续期已验收。** 提交 [`75003198e90b056e5101f9d4e12a605acec278b6`](https://github.com/bruceblink/Keylo/commit/75003198e90b056e5101f9d4e12a605acec278b6) 已推送。隔离归档树 `dded774` 的格式、全目标检查、严格 Clippy 和构建通过。PostgreSQL 17.12 使用动态端口 `53283`。issuer 测试 8/8、续期订单 1/1、运行进程 5/5、signer call 1/1、worker signer 5/5、scheduler 领取 1/1、scheduler worker 1/1、worker 单元测试 4/4 均通过，测试资源清理通过。

续期测试覆盖签发超时后的结果查询、签发服务重启、单次签名、CSR 变化拒绝，以及获取数据库锁后重新核验过期和撤销状态。测试中的独立 CA 进程不代表生产 CA 已部署。生产签发服务需要实现库接口并独立验收密钥保护和恢复流程。

续期主要验证入口如下。数据库测试使用隔离 PostgreSQL 17，并通过 `TEST_DATABASE_URL` 提供连接。测试需要 OpenSSL 和已构建的 Keylo 可执行文件。

```sh
cargo test --locked --test private_ca_renewal_issuer
cargo test --locked --test private_ca_renewal_runtime_acceptance -- --include-ignored --test-threads=1
cargo test --locked --test private_ca_renewal_order -- --ignored --test-threads=1
cargo test --locked --test private_ca_renewal_signer_call -- --ignored --test-threads=1
```

**可信代理已完成本机验收。** 提交 [`4d0150cc8a2c56f819f4878b71275a26940ebf58`](https://github.com/bruceblink/Keylo/commit/4d0150cc8a2c56f819f4878b71275a26940ebf58) 已推送。隔离归档树 `bf756c` 的格式、全目标检查、严格 Clippy 和构建通过。PostgreSQL 17.12 使用动态端口 `53963`。真实 Python TLS 代理和客户端的测试通过 2/2，覆盖外部证书头清洗、错误 CA、身份撤销、连接存续时撤销，以及原生 mTLS 忽略伪造头。原生 mTLS 相关回归 5/5、11/11、1/1、1/1、1/1 通过，测试资源已清理。

代理拥有配置的全局代表权限，可代表信任范围内不同组织的已核验客户端。生产 Nginx 或 Envoy 的头清洗、证书分发和私钥保护尚未实际部署验收。T6.1 跨主机和生产信任分发、T7 生产条件及 K11 迁移仍需独立验收或授权。

### 7.29 T7 候选 39460c6 本机验收

本节将本机结果绑定候选 [`39460c690680fbef419409420d4bedac0a45de7d`](https://github.com/bruceblink/Keylo/commit/39460c690680fbef419409420d4bedac0a45de7d)，归档树为 `a3826a8f33627c2e45cf785e32f2c8e3ec703a12`。各项使用该提交的隔离归档或等同内容。格式、workspace 全目标检查、严格 Clippy 和全目标构建通过。以下结果只覆盖本机隔离环境。

| 范围 | 运行结果 | 边界 |
| --- | --- | --- |
| Linux ARM64 镜像 | 默认 backend 与可选 bundled 构建及 rootfs 核验均通过 | backend 本地镜像 ID 为 `sha256:9978c7a1c3ea860c08875bc99049e5bd7979acc54ea551e9b4fdff4cc97dc18a`。bundled 本地镜像 ID 为 `sha256:866e2af2d209cfa1d5b59be8c560737704febe1eb7b1fe1723838bbda1716a24`。未推送 registry。 |
| 真实浏览器 | 桌面和移动 12/12，虚拟 Passkey 2/2，Standalone PKI 2/2 | bundled 提供页面和两个静态资产，未启动独立 Vite。PostgreSQL 停止和恢复时 readiness 正确变化。虚拟认证器不覆盖硬件 Passkey。 |
| 数据库恢复与迁移 | `backup_restore_acceptance`、`release_migration_rehearsal`、`upgrade_rollback_rehearsal` 各 1/1 | PostgreSQL 17.12，动态端口 `54788`。隔离归档测试及资源清理通过。 |
| 跨语言 TLS | Go、Rust、Java 对真实服务的测试 1/1 | PostgreSQL 17，动态端口 `54821`。只覆盖本机测试证书和 TLS。 |
| 代理 TLS | Nginx 外部与上游 TLS、错误根拒绝和恢复通过。普通 `Client-Cert` 无授权时返回 401。 | Nginx 1.31.9、OpenSSL 3.5.9、PostgreSQL 17.12，代理地址 `127.0.0.1:55617`。该测试与 §7.28 的 RFC 9440 机器身份测试分别记录。 |
| workspace 测试 | 285 套件，1043 通过，0 失败，299 项 ignored | ignored 项未执行，不计为通过。独立归档和独立构建目录使用 PostgreSQL 17.12、Mailpit 1.21.8。 |
| 双进程 | `t7_dual_process_acceptance` 1/1 | PostgreSQL 17，动态端口 `55304`。两个 Keylo 进程使用同一数据库。 |
| PostgreSQL 手动切换 | `t7_postgres_failover_acceptance` 1/1 | 主库、备库和代理端口为 `54515`、`54516`、`55113`。已确认的任务保留 1 条，测试数据丢失 0 条。readiness 从 503 恢复至 200 用时 205 ms。该值仅为本次本机测量。 |

镜像使用 `docker build --platform linux/arm64` 和 `--target bundled` 构建。使用 `scripts/verify_package_mode.py` 分别核验 backend 和 bundled。浏览器通过 `npm --prefix web run test:e2e:real -- --bundled-image <镜像>` 运行，并分别追加 `--passkey` 和 `--mode standalone-pki`。浏览器、数据库和进程测试的隔离资源已清理。镜像标签和归档已移除，保留本地验收日志。

跨语言、双进程和手动切换的验证入口分别为 [TLS 客户端脚本](../../scripts/t7_tls_client_acceptance.sh)、[双进程脚本](../../scripts/t7_dual_process_acceptance.sh)和[数据库切换脚本](../../scripts/t7_postgres_failover_acceptance.sh)。数据库恢复和迁移使用隔离 PostgreSQL，连接通过测试环境提供。

代理 TLS 使用 [验收脚本](../../scripts/t7_proxy_tls_acceptance.sh)固定候选 `39460c6`。归档 SHA-256 为 `a9c7d0df763d42791fa1d252a009739e8e324c6294da286495b99de2511d55a8`。Linux ARM64 测试镜像本地 ID 为 `sha256:59c90fd6136ee75a96e53b069fcc8702e7a5c5bd16218d7cd35c234abc80798d`。测试资源已清理。该结果不证明生产代理配置已验收。

workspace 测试退出码为 0。PostgreSQL、SMTP 和 Mailpit API 分别使用回环端口 `59944`、`59945`、`59946`。运行耗时 1008.72 秒。专用容器、数据卷和网络已清理。此前动态端口导致 SMTP 重启失败，共享构建目录中的旧归档产物导致清单文件缺失。隔离归档和构建目录后重新执行通过。此前两次环境失败不计为通过。

**仍待核验。** T5 需继续核对生产 CA 和密钥服务、跨主机撤销传播、旧锚移除、信任恢复与时钟偏差的完整证据。T6 需核对跨主机、双 OS、传播时限、标准接入范围和外部协议互操作。T7 需核对 ignored 项的专项证据、第二套独立运行环境、冻结的负载与恢复目标、安全评审、硬件 Passkey、生产 TLS 与 HA，以及远端签名、SBOM、provenance 和 Release 证据。K11 的真实消费者迁移仍需单独授权。T5、T6 和 T7 均未完成完整阶段验收。

### 7.30 SPIRE 信任刷新与机器撤销传播本机验收

提交 [`bc08222cc5149160d9b5d389ec8c4efb79655f08`](https://github.com/bruceblink/Keylo/commit/bc08222cc5149160d9b5d389ec8c4efb79655f08) 增加原生机器监听器的可选信任包文件刷新。启动时核验 PEM 和版本清单。后续文件无效时保留上次有效配置。默认不启用文件监听。隔离归档的 Rust 格式、全目标检查、严格 Clippy 和构建通过。`scripts/spire_rotation_stream_acceptance.sh` 使用真实 SPIRE 1.17 流、文件监听和 Keylo TLS，覆盖非法快照保留、agent 重连、新旧根重叠及旧根撤除后的拒绝。测试资源清理通过。该结果不证明跨主机生产信任分发或传播时限已验收。

提交 [`05458fe780674e1169241af53d1d47b75c2417bc`](https://github.com/bruceblink/Keylo/commit/05458fe780674e1169241af53d1d47b75c2417bc) 在机器证书绑定进入终态的数据库事务中记录撤销事件。发布器将事件写入 Redis。各实例消费事件并关闭对应的空闲 TLS 连接。隔离树 `e1f627b` 的 `cargo fmt --all -- --check`、`cargo check --locked --workspace --all-targets`、`cargo clippy --locked --workspace --all-targets -- -D warnings` 和 `cargo build --locked` 均通过。`scripts/machine_revocation_outbox_acceptance.sh` 通过 2/2，使用 PostgreSQL 17.12 端口 `50695`、Redis 端口 `50693`，清理通过。测试覆盖 Redis 断连恢复、XADD 成功但数据库确认失败后的同序号重发、同一证书的双应用权限隔离，以及两个进程关闭空闲 TLS 连接。

Redis 必须持久保存已确认的 stream。Redis 丢失已确认数据时需恢复 stream 或重新发布数据库记录。故障期间的传播时间没有固定上界。两项提交的本机证据不能替代跨主机和生产环境验收。

以上记录对应当时的 Redis 实现。当前实现使用 PostgreSQL 发布事务和独立重放序列。旧记录不证明当前候选版本已通过验收。运行 `scripts/machine_revocation_outbox_acceptance.sh` 可检查双进程传播、发布失败恢复、事务回滚、迟提交顺序和消费者重启。跨主机传播与生产恢复仍需单独验证。

**候选 `39460c6` 补充专项。** 在隔离归档和独立构建目录中，13 个 CRL、续期和可信代理测试目标共通过 39/39，包含显式执行的 24 项 ignored 测试和 15 项普通测试。PostgreSQL 17.12 使用端口 `63043`。`scripts/private_acme_http_acceptance.sh` 的 ACME/CRL 回归通过 13/13。测试资源清理通过。原 workspace 测试的 299 项 ignored 仍保持原统计，专项结果仅覆盖实际执行的项目。日志分别保存在本机 `/tmp/keylo-trust-special-412a58a0dd0e.log` 和 `/tmp/keylo-acme-crl-special-054dfc2c4579.log`。

### 7.31 续期告警与只查询恢复组合验收

提交 [`bc71227c3ae4241fd2357d057b22371c83f4f77e`](https://github.com/bruceblink/Keylo/commit/bc71227c3ae4241fd2357d057b22371c83f4f77e) 增加管理员续期告警查询和恢复入口。告警按证书到期时间和 ID 分页。恢复任务查询原有签发记录，核验原请求和证书后才尝试保存结果。恢复不会重新发起签发。结果为 unknown 或 notfound 时，操作员仍需核查签发服务的记录。

组合树 `53b929c` 的 `cargo fmt --all -- --check`、`cargo check --locked --workspace --all-targets`、`cargo clippy --locked --workspace --all-targets -- -D warnings` 和 `cargo build --locked --workspace --all-targets` 均通过。K4 59/59、模式检查 6/6、权限检查 1/1 通过。PostgreSQL 17.12 端口 `52138` 上，续期、CRL、RFC 9440 和 Standalone PKI 的 HTTP 与进程专项共通过 35/35。机器撤销组合复验 2/2 通过，PostgreSQL 和 Redis 分别使用端口 `52416` 和 `52414`。测试资源清理通过。

首次数据库测试因 `TEST_DATABASE_URL` 包含不支持的 query 参数而失败。移除该参数后，组合候选的专项测试通过。此结果仅覆盖上述本机测试，生产 CA、跨主机传播和完整 T7 验收仍需独立证据。

### 7.32 双实例管理员初始化并发修复

提交 [`e7dc681cea3b0d0b3a97392ba647d0df928d3f6f`](https://github.com/bruceblink/Keylo/commit/e7dc681cea3b0d0b3a97392ba647d0df928d3f6f) 使用 PostgreSQL 事务级锁串行执行可选的超级管理员初始化。修复前，真实两个 Keylo 进程同时初始化可稳定触发 `roles_name_key` 唯一键冲突。修复后，PostgreSQL 17.12 上的双进程测试通过 1/1，角色、用户和绑定各保留一条记录。

组合树 `8a3a431` 的 `cargo fmt --all -- --check`、`cargo check --locked --workspace --all-targets`、`cargo clippy --locked --workspace --all-targets -- -D warnings` 和 `cargo build --locked --workspace --all-targets` 均通过。专项命令 `cargo test --locked --test super_admin_bootstrap_concurrency -- --ignored --nocapture --test-threads=1` 通过。该结果验证本机共享数据库的同时启动，不覆盖生产 HA 或数据库故障切换。

### 7.33 连接排空修复与 T7 候选专项

提交 [`810d013`](https://github.com/bruceblink/Keylo/commit/810d013d95c6d800830452afd135dabca220b8b2) 修复无 Tokio runtime 时过早结束机器连接排空的问题。候选 `9fd7460` 的首次 workspace 测试中，两项 lib 测试失败，预期为 `Draining`，实际为 `Revoked`。原因是无 runtime 分支按未来时间提前执行过期处理。修复后树 `8946a06` 的格式、workspace 全目标检查、严格 Clippy、全目标构建和目标测试 6/6 均通过。

候选 `9fd7460` 的 PostgreSQL 17.12 真实切换测试通过 1/1。主库、备库和代理分别使用端口 `52687`、`52688`、`52920`。readiness 从 503 恢复到 200 用时 200 ms。1 条已确认样本保留，丢失 0 条。测试资源清理通过。该耗时仅代表本次本机测量。

候选 `810d013` 的跨语言 TLS 测试通过 1/1，使用 Rust 1.100.1、Go 1.27.5、Java 25.0.5 和 PostgreSQL 17.12（端口 `54585`）。测试资源清理通过。两项测试分别绑定各自候选，不代表完整 T7 已验收。

候选 `810d013` 的隔离归档和全新构建目录执行 `cargo test --locked --workspace --all-targets -- --test-threads=1`。287 套件中 1045 项通过，0 项失败，306 项 ignored 未执行。环境为 Rust 1.100.1、OpenSSL 3.5.9、PostgreSQL 17.12 和 Mailpit 1.21.8。数据库、SMTP 和 Mailpit API 使用端口 `59944`、`59945`、`59946`。专用 Compose 容器、卷和网络清理通过。日志保存在本机 `/tmp/keylo-machine-drain-acceptance-wh89nn.log`。此全量结果不包含后续 `cfa70e8`。

### 7.34 签发机构停用与信任更新演练

提交 [`cfa70e8a0848f70fa731c699c5163268559fc663`](https://github.com/bruceblink/Keylo/commit/cfa70e8a0848f70fa731c699c5163268559fc663) 的真实签发机构演练通过 1/1。停用前的 pending 订单不能完成，停用后的新 enrollment 被拒绝。替代签发机构 B 签发成功。原根仍受信时，旧 A 链仍可完成 TLS 握手。显式将信任锚替换为 B 中间证书后，A 链被拒绝，B 链成功。

组合树 `7e321d7` 的格式、workspace 全目标检查、严格 Clippy 和全目标构建通过。专项使用 PostgreSQL 17.12（端口 `54722`）和 OpenSSL 3.5.9，资源清理通过。停用不会自动停止外部 CA 签名，也不会自动移除旧链信任。生产签发服务和信任分发需单独验证。

### 7.35 PostgreSQL 备份恢复与升级回滚专项

候选 [`90b43502b854109828fb6b9851ccaab061b4f74c`](https://github.com/bruceblink/Keylo/commit/90b43502b854109828fb6b9851ccaab061b4f74c) 使用 Rust 1.100.1、OpenSSL 3.5.9 和 PostgreSQL 17.12（端口 `58061`）。备份恢复、迁移演练和升级回滚演练各通过 1/1。专属 Compose 资源清理通过。日志保存在本机 `/tmp/keylo-backup-recovery-log-qmp0kmwg.log`。

验证命令如下。

```sh
cargo test --locked --test backup_restore_acceptance --test release_migration_rehearsal --test upgrade_rollback_rehearsal -- --ignored --nocapture --test-threads=1
```

测试使用合成数据和同一 PostgreSQL 集群内的数据库模板快照。回滚可能丢失备份后写入的数据。生产灾备的恢复目标、跨集群恢复和实际数据完整性仍需独立验收。

### 7.36 证书与 CRL 时间边界测试

提交 [`0a1fad4e324c2ac574d4033c1b8e6c15afe9857b`](https://github.com/bruceblink/Keylo/commit/0a1fad4e324c2ac574d4033c1b8e6c15afe9857b) 增加真实签名 DER 的时间边界测试。测试覆盖证书有效期端点及前后 1 秒和 60 秒、CRL 验签、`thisUpdate`、`nextUpdate` 与陈旧上限。组合树 `844c190` 的格式、workspace 全目标检查、严格 Clippy 和全目标构建通过。

`cargo test --locked --test private_ca_chain --test private_ca_crl_artifact -- --test-threads=1` 中 17 项通过，0 项失败，1 项 ignored 未执行。测试在本机显式指定验证时间，跨主机系统时钟偏差仍需独立验收。

### 7.37 私有 CA 快照恢复演练

提交 [`9569286fde0224848ee9f4474b480891f95d92a9`](https://github.com/bruceblink/Keylo/commit/9569286fde0224848ee9f4474b480891f95d92a9) 的私有 CA 恢复专项通过 1/1。测试使用真实 CA、签名 CRL 和持久化的签发与撤销记录。通过同一集群内的 `CREATE DATABASE ... TEMPLATE` 创建快照后，核对根与 issuer 指纹、状态、订单、签发、撤销及 CRL 源记录。恢复后，停用的 issuer 被拒绝，替代 issuer 可以签发和撤销。

组合树 `2f54aec` 的格式、workspace 全目标检查、严格 Clippy 和全目标构建通过。环境为 Rust 1.100.1、OpenSSL 3.5.9 和 PostgreSQL 17.12（端口 `59081`）。专属 Compose 资源清理通过。

```sh
cargo test --locked --test private_ca_backup_restore_acceptance -- --ignored --nocapture --test-threads=1
```

首次测试因临时 CA 默认禁止同主体重复签发而失败。将临时 CA 的 `unique_subject` 设为 `no` 后测试通过。结果只覆盖快照时已提交的数据。外部备份、跨集群和生产恢复，以及快照后的数据仍需独立验收。

### 7.38 本机短时负载与恢复测量

候选 [`206d5a6`](https://github.com/bruceblink/Keylo/commit/206d5a664e63dd7d0bc2c8b474a193d3150b1699) 于 2026-12-25（UTC+08）使用独立 Git 归档和构建目录。环境为 Rust 1.100.1、OpenSSL 3.5.9、PostgreSQL 17.12 和 Redis 8.6.2。专属 Compose 项目 `keylo-load-3fe12d83aff0cfef` 的数据库、Redis 和 Standalone Admin 服务使用回环端口 `61642`、`61639` 和 `61640`。

先运行 `scripts/check_runtime_candidate.py`，100 次健康请求和安全检查通过。此前两轮使用 Standalone PKI 时，通用探针因该模式未开放 `/metrics` 而失败。改用支持该探针的 Standalone Admin 后，探针与负载测量通过。健康请求的 p50、p95 和最大耗时分别为 5.740、6.055 和 15.828 ms。

负载使用 8 个线程，每线程每秒最多 10 次请求。各线程按固定顺序访问三个路径，每次新建 HTTP TCP 连接。实际运行 30.63 秒，共 2263 次请求，平均每秒 73.89 次。各路径均返回预期状态。

| 路径 | 状态码 | 数量 | p50 / p95 / p99 / 最大值（ms） |
| --- | --- | ---: | --- |
| `/readyz` | 200 | 754 | 8.944 / 14.578 / 20.097 / 36.172 |
| `/v1/platform/mode` | 200 | 755 | 6.467 / 11.359 / 12.734 / 25.428 |
| `/protected` | 401 | 754 | 0.680 / 5.726 / 7.077 / 10.756 |

约每秒采集一次 Keylo 的 `ps` CPU 百分比、RSS 和数据库连接与锁等待数。采样间隔包含命令执行时间。CPU 是 `ps` 的进程统计值。CPU 采样最大值为 62.4%，RSS 为 38000 KiB。数据库连接基线为 2，采样峰值为 3，锁等待采样峰值为 0。采样可能遗漏短时等待，未测量连接池获取耗时。

暂停专属 PostgreSQL 容器后，`/readyz` 返回 503。恢复容器后返回 200。恢复操作和探测共 91.876 ms。暂停专属 Redis 后，PING 失败。恢复后 PING 成功。恢复操作和 PING 共 163.649 ms。Redis 测试只验证服务连接，未验证 Keylo 业务恢复或撤销事件传播。专属容器、卷、网络和进程已清理。

本次短时 HTTP 测量未覆盖 TLS 握手、签发、续期、撤销、持续运行或生产 RPO/RTO。结果不定义产品 SLA。

### 7.39 产品模式真实浏览器验收

提交 [`ea90b0e`](https://github.com/bruceblink/Keylo/commit/ea90b0eabb3d46ed1cefd11e04b9a432a384c574) 增加 Standalone IAM 和 SaaS Platform 的真实服务浏览器测试。隔离树 `63074ca` 与 `bfc5c9b` 的 Web 和运行源码相同。使用真实 Keylo、PostgreSQL 17 和 Mailpit 时，IAM 2/2、SaaS 2/2、默认管理 12/12、Standalone PKI 2/2 通过。测试资源已清理。

本机合包镜像为 Linux ARM64，镜像 ID 为 `sha256:c9afddfd4f1eb6688567e7483206cc0e83ca2778733c0557b396923cfe362e27`。镜像文件系统的 `verify_package_mode bundled` 检查通过。使用该镜像时 IAM 和 SaaS 各通过 2/2。`npm --prefix web run build`、两个运行脚本的 `node --check` 通过。`CI=1 npm --prefix web run test:e2e -- --workers=4` 通过 60/60。真实服务上的虚拟 Passkey 测试通过 2/2。

Chrome 窗口检查了 IAM 页面模式和禁用控件。浏览器专项覆盖模块可用性、具名管理员 TOTP、API 授权与租户上下文。虚拟认证器不证明硬件 Passkey 可用。上述结果不覆盖四模式全部功能或生产环境。

### 7.40 独立模式兼容接口说明与验证

提交 [`ccafbf3`](https://github.com/bruceblink/Keylo/commit/ccafbf34847cb00714e5690f69b493c30d035969) 澄清 Standalone Admin 和 IAM 的 `tenant-self-service`、`scheduler`、`entitlements`、`quota` 不属于标准模块。原有兼容 API 仍执行授权检查。租户自助要求有效组织成员身份。修改操作还要求委派管理权限和适用的 MFA 验证。原路由和模块启用状态保持不变。Standalone PKI 仍拒绝这些接口。

隔离树 `0407011` 的 Web 构建和模拟浏览器测试通过 64/64。Rust 同源树 `68613c2` 的格式、workspace 全目标检查、严格 Clippy 和 workspace 构建通过。模式单测通过 1/1，真实 PostgreSQL 租户自助测试通过 1/1，IAM 和 PKI 真实浏览器各通过 2/2。两树的差异仅为模拟测试断言。全目标构建已中止，未记为通过。

IAM 使用 PostgreSQL 端口 `55292` 和 Keylo 端口 `55298`。PKI 分别使用 `55933` 和 `55938`。专属测试资源清理通过。Chrome 窗口检查了 IAM 页面，截图保存在本机 `/tmp/keylo-mode-compat-9Jgfh1/iam-chrome.png`。结果覆盖兼容路由的权限与租户上下文，以及页面模块说明。生产环境仍需独立验收。

### 7.41 ACME 互操作与双包装本机验收

候选 [`799eebf`](https://github.com/bruceblink/Keylo/commit/799eebf1abb05395ffc1090d552464f8ee2f2388) 使用独立 Git 归档和构建目录。Rust 为 1.100.1，OpenSSL 为 3.5.9，Docker Compose 为 5.8.1。测试资源已清理。

`scripts/acme_client_interop_acceptance.sh` 使用 Pebble 2.10.1，2/2 通过。测试客户端完成 HTTP-01 签发，并拒绝错误的 TLS 根。目录、管理、验证和 DNS 端口分别为 `56212`、`56211`、`56210`、`52077`。此测试验证测试客户端访问 Pebble，不证明 Keylo 产品已实现外部 ACME 客户端。

`scripts/private_acme_http_acceptance.sh` 在 PostgreSQL 17（端口 `56281`）上通过 13/13。真实 `instant-acme 0.8.6` 测试客户端通过 Keylo HTTPS 完成 DNS-01、签发、证书领取、续期新订单和三种撤销授权路径。独立测试 CA 签发证书，CRL 结果与撤销记录绑定。正常 Keylo 进程还验证了启动限制和 TLS DNS 授权。生产 CA 与密钥服务仍需单独验收。

同一候选的 Linux ARM64 默认后端镜像为 `sha256:7b30b556c6e1baba2d726e878d2dff935fe2654cbda27ee71eb9251dd72a1817`。前后端合包镜像为 `sha256:e625011fb7ac172024a67e5bb91116326f3bd65a13c8b47f13b95c55f16ec979`。两种镜像的 `verify_package_mode`、`docker save` 和 `docker load`、`check_production_compose` 检查均通过。合包浏览器测试通过 12/12。首次 Python 检查因缺少 `cryptography` 失败，使用临时虚拟环境后通过。专属资源和镜像已清理。

原生 AMD64、镜像仓库、签名和正式 Release 仍需独立验收。以上结果不代表完整 T7 已完成。

### 7.42 外部 ACME 客户端本机验收

提交 [`69458a4`](https://github.com/bruceblink/Keylo/commit/69458a4d70d2b7be98d6f9c986610e3f9ae5455a) 提供默认关闭的 `external-acme` 构建选项和独立 `keylo external-acme` 命令。命令通过 HTTP-01 webroot 使用显式目录与信任配置。操作员提供 CSR，命令核验并输出公开证书链。订单状态持久保存，支持恢复与续期。普通 Keylo 服务不加载 ACME 账户密钥。配置与操作见[外部 ACME 客户端说明](../operations/EXTERNAL_ACME_CLIENT.md)。

`scripts/external_acme_client_acceptance.sh` 使用独立 Pebble、DNS 和 Nginx。Nginx 从实际 webroot 提供验证文件。测试通过首次签发、同订单恢复和 CSR 公钥匹配。90 秒短证书在等待 65 秒后进入续期窗口，客户端完成新订单。错误信任根、凭据目录、未知状态和冲突等负例通过。专属资源已清理。

候选树 `ecfb533` 的默认与启用功能两组 Rust 全目标检查、严格 Clippy、构建及格式检查通过。单测 3/3、打包测试 6/6 通过。两个 Dockerfile 的 Linux ARM64 功能镜像构建、命令帮助和静态 ELF 检查通过。镜像分别为 `sha256:0f017470e7fc47b2ed9ad2bf3af0cd4017cf6dbfb40191a656c442a0f760742f` 和 `sha256:f5b4b3784b2af9f2855818db7e32eaa33da541d1ce39a94e41f127aa40b45c56`。专属构建资源已清理。

本机测试范围为 HTTP-01、非通配 DNS 名称、操作员提供 CSR 和 webroot，以及受控运行文件系统。生产 CA、公网域名、DNS-01 和证书自动部署仍需独立验收。该结果不代表 T6.2 或 T7 完整阶段已完成。

### 7.43 候选 ce24d74 本机验收

隔离归档的 `cargo fmt --all -- --check`、`cargo check --locked --workspace --all-targets`、`cargo clippy --locked --workspace --all-targets -- -D warnings`、`cargo build --locked --workspace --all-targets` 和 `cargo test --locked --workspace --all-targets -- --test-threads=1` 均通过。全量共 289 套件，1048 项通过，0 项失败，308 项 ignored 未执行。环境为 Rust 1.100.1、OpenSSL 3.5.9、Compose 5.8.1、PostgreSQL 17.12 和 Mailpit 1.21.8。数据库、SMTP 和 Mailpit API 端口分别为 `59944`、`59945`、`59946`。首次准备时 Compose 项目名包含点，修正后完整测试通过。专属资源已清理。日志保存在本机 `/tmp/keylo-full-ce24d74.tvnb3o.log`。

候选 [`ce24d74`](https://github.com/bruceblink/Keylo/commit/ce24d74099d31f3893095aa504153938f6b25c04) 的 Linux ARM64 默认后端镜像为 `sha256:5be8ec41def5ad0e0a4c46bfe8631b2a72c645f3371b5b9188280789c48a3f03`，前后端合包镜像为 `sha256:d6f81d8ac1e843918c5f5ff8de1a20f3641702308a39cddadf761a767a420d1e`。两者的 `verify_package_mode` 和 `check_production_compose` 均通过。合包真实浏览器测试通过 12/12。首次系统 Python 检查因缺少 `cryptography` 失败，使用临时虚拟环境后通过。

启用 `external-acme` 的镜像 `sha256:046f56d05a25853c68fa25ef37a9877b82bfe3bd7939117448ef254b431db31f` 通过命令帮助检查。默认镜像拒绝该命令，包装测试通过 6/6。外部 ACME 功能的格式、全目标检查、严格 Clippy 和单测 3/3 通过。独立 Pebble 和 Nginx 使用实际 webroot 完成首次签发、原订单恢复和 65 秒后的续期测试。相关负例通过。测试范围限 HTTP-01 和操作员提供的 CSR。

PostgreSQL 17.12 主备切换专项通过 1/1。主库、备库与代理端口为 `62774`、`62775`、`63895`。`/readyz` 从 503 恢复至 200 用时 206 ms。1 条已确认样本保留，丢失 0 条。独立 PostgreSQL 17 双进程测试使用端口 `63865`，通过 1/1，状态与审计记录保留。专属测试资源已清理。

以上结果适用于本机测试。原生 AMD64、生产环境、镜像仓库、签名和正式发布仍需独立验收。单次切换耗时不代表生产 RPO 或 RTO。

### 7.44 PKI 生命周期与模式浏览器验收

提交 [`11884c5`](https://github.com/bruceblink/Keylo/commit/11884c5375ffc220436d8b03890cc17b633ba555) 的隔离树 `98bee3c` 使用真实 Keylo、PostgreSQL 17 和 Mailpit。具名管理员登录后核对缺失签发机构的 404 页面提示，登记和读取签发机构，提交证书申请并创建和读取订单，随后记录、读取和撤销合成公开证书元数据。测试没有执行真实 CA 签名。

标准浏览器和 Chrome 有窗口测试的桌面与移动端各通过 2/2。Web 构建、`cargo build --locked --bin keylo`、Rust 格式、全目标检查和严格 Clippy 均通过。首次有窗口移动测试因多个测试复用合成 serial 和 digest 触发唯一键冲突。改为每次生成唯一值后测试通过。专属资源已清理。

候选 [`f15777e`](https://github.com/bruceblink/Keylo/commit/f15777e633db5bca99def42780168175a36e0b98) 的 IAM、SaaS 和 PKI 真实模式测试各通过 2/2。PostgreSQL 故障测试确认 `/readyz` 从 200 变为 503，恢复后返回 200。专属资源已清理。上述测试仅证明各候选的本机行为。生产 CA 和完整 T7 仍需独立验收。

### 7.45 跨集群恢复与 TLS 专项

提交 [`ddeb6cd`](https://github.com/bruceblink/Keylo/commit/ddeb6cdd6b6de72706f1d095d82c99a5660f2d51) 使用两个独立 PostgreSQL 17 集群，端口为 `56265` 和 `56276`。隔离树 `0c26cd2` 的 seed、after_snapshot 和 verify 测试各通过 1/1。测试使用 `pg_dump -Fc` 和 `pg_restore --exit-on-error`，核对迁移校验和、用户与角色、审计记录，以及非 bypass 角色在无范围和各租户范围下的读写与跨租户拒绝。恢复库可以继续写入。源库在快照后的写入不在恢复库中。

恢复使用 `--no-owner --no-acl`。测试在目标集群重建角色并授予所需权限。测试不覆盖自动备份、集群角色备份或生产恢复目标。格式、全目标检查、严格 Clippy、全目标构建和资源清理均通过。首次两轮因测试数据不符合账号类别和审计租户唯一性限制而失败。修正测试数据后通过。

候选 [`46601bf`](https://github.com/bruceblink/Keylo/commit/46601bf584ce05b45c9fe959fe3d1f57f016b0fd) 的 `scripts/t7_tls_client_acceptance.sh` 通过 1/1。Rust、Go 和 Java 客户端连接真实 Keylo TLS 与 mTLS，验证可信和错误根、名称及客户端证书。环境为 Rust 1.100.1、Go 1.27.5、Java 25.0.5、OpenSSL 3.5.9 和 PostgreSQL 17.12，数据库回环端口为 `54473`。Go 官方版本列表将 1.27.5 标记为稳定版。

同一候选的 `scripts/t7_proxy_tls_acceptance.sh 46601bf584ce05b45c9fe959fe3d1f57f016b0fd` 通过。Nginx 代理使用回环端口 `55726`。测试验证 TLS 1.3 双跳、错误根拒绝、上游恢复后返回 200，以及普通证书头不能授权请求。两个专项的专属容器、卷、网络、镜像和临时归档已清理。结果仅覆盖本机环境，跨主机和生产代理仍需独立验收。

### 7.46 外部 ACME 过期与恢复修复

在 `46601bf` 的独立 Pebble 和 Nginx 环境中，公开链缺失且证书过期后，两次 `run` 均停留在旧订单。提交 [`1a3233b`](https://github.com/bruceblink/Keylo/commit/1a3233b6272d90fd66370e7b3dda9e92c26cc82c) 修复此路径。客户端持久保存经核验的到期时间。旧状态只查询原订单，按原 `issued_at` 核验证书并取得到期时间。客户端不会输出过期证书链。

组合树 `8aead5e` 的真实 Pebble 测试覆盖有效期内恢复原链、续期窗口、过期且缺链后的新订单、旧状态迁移和损坏状态拒绝。错误信任根时保留旧链。修正信任后，客户端恢复同一订单。

格式、默认与 `external-acme` 配置的 workspace 全目标检查和严格 Clippy、启用功能的 workspace 构建、功能单测 3/3 和真实验收脚本均通过。专属测试资源已清理。生产 CA 和公网域名仍需独立验收。

### 7.47 续期告警与生命周期负载验收

提交 [`2b38466`](https://github.com/bruceblink/Keylo/commit/2b3846607451903ee4727cef2c68dec9e394d90e) 为具名管理员提供续期告警和只查询恢复入口。页面支持 1、7、30 和 365 天查询、分页、过期和临期状态及任务状态。网络失败后使用同一 UUID 重试。页面处理 401、403、409 和无法生成安全 UUID 的情况。首次无 UUID 测试发现旧页面初始化时崩溃，现已保护该调用并保留可编辑的幂等键。

隔离树 `74904ea` 的 `npm --prefix web run build` 和模拟浏览器测试 69/69 通过。真实 Keylo、PostgreSQL 17 和 Mailpit 上，标准浏览器及 Chrome 有窗口测试的桌面和移动端各通过 2/2。真实测试创建合成过期和临期公开元数据，并验证 401 和无领取记录时的 409。成功恢复任务与写权限变更仅有模拟测试证据。本项没有执行真实 CA 签发。专属测试资源已清理。

提交 [`a002f00`](https://github.com/bruceblink/Keylo/commit/a002f0091b55416f6e5f75b06ce3251b18eeac07) 增加 `scripts/t7_lifecycle_load_acceptance.sh`。组合树 `a19c588` 的 Rust 格式、workspace 全目标检查、严格 Clippy 和全目标构建通过。脚本测试通过 1/1。独立 PostgreSQL 17 使用端口 `50064`，Redis 使用端口 `50062`。首次测试因测试 CA 的 `unique_subject` 设置失败，修正测试 CA 后通过。

30 秒负载期间完成 298 次真实 mTLS 请求、30 次合成 OpenSSL CA 签发和撤销。Keylo 验证写入和撤销各 30 次，签名 CRL 与 30 条数据库撤销记录一致。Redis 重启至 outbox 发布和空闲 TLS 关闭用时 1747.997 ms。各操作耗时如下。

| 操作 | p50 / p95 / p99 / 最大值（ms） |
| --- | --- |
| mTLS 握手与请求 | 26.830 / 29.140 / 30.650 / 31.267 |
| 测试 CA 签名 | 26.784 / 32.345 / 32.690 / 32.690 |
| Keylo 验证写入 | 14.770 / 18.784 / 20.106 / 20.106 |
| 测试 CA 撤销 | 7.303 / 8.457 / 8.818 / 8.818 |
| Keylo 撤销 | 3.811 / 6.257 / 7.149 / 7.149 |
| 测试池获取连接 | 0.545 / 1.230 / 1.305 / 1.305 |

30 次资源采样的 CPU 峰值为 84.2%，RSS 峰值为 36912 KiB。PostgreSQL 连接采样峰值为 4，锁等待采样峰值为 0。测试池获取耗时仅代表测试池。采样可能遗漏短时等待。测试资源已清理。此结果仅覆盖本机 30 秒负载，续期、长时间运行和生产性能目标仍需验收。

### 7.48 续期告警交互修复

提交 [`d394196`](https://github.com/bruceblink/Keylo/commit/d394196a06fbfc8ad1ef429da59e41f0919f3e19) 修复续期告警的三个交互问题。更改时间范围后，旧页面的分页仍使用原范围。页面现在显示已应用范围，并在范围变更且尚未刷新时禁用分页。会话过期提示在面板卸载后仍可见，且与主动退出区分。恢复请求返回 403 时保留可读取的告警列表。读取告警返回 403 时仍清除列表。

组合树 `53f08b4` 的 Web 构建通过，目标模拟测试 9/9、全套模拟测试 73/73 通过。标准浏览器与 Chrome 有窗口自动化在真实 Keylo 和 PostgreSQL 17 的 PKI 模式下，桌面和移动端各通过 2/2。PostgreSQL 故障测试确认 `/readyz` 从 200 变为 503，恢复后返回 200。专属测试资源已清理。此次有窗口测试使用自动化执行，未保留截图。

真实测试验证过期与临期告警、未登录和无领取记录的响应。恢复任务成功和写权限变更仍仅有模拟测试证据。真实 CA 签发由独立专项验证。

### 7.49 续期告警权限与会话验收

提交 [`5d46aa1`](https://github.com/bruceblink/Keylo/commit/5d46aa1a5f13438e05beca31ab81ee7925d922e0) 的隔离树 `f94f8d2` 使用专属 PostgreSQL 17 和 Mailpit。只读内部管理员通过真实 Keylo 登录并完成 TOTP 验证。告警 GET 返回 200，恢复 POST 返回 403 后列表保留。撤销读取权限后，告警 GET 返回 403，页面清除列表。桌面令牌使用 `TOKEN_EXPIRY_SECONDS=90` 测试配置，等待令牌到期及库的 60 秒容差后，测试验证 401 和会话失效提示。移动端验证退出后会话失效。

真实 `--grep=renewal` 测试在标准浏览器和本机可见 Chrome 的桌面、移动端各通过 2/2。默认 PKI 和反选 PKI 各通过 2/2，默认管理通过 12/12。首次移动测试复用了 TOTP 时间步而失败。错开时间步后通过。专属资源已清理。

Web 构建、模拟浏览器 73/73、Node 选择器测试 2/2、`node --check`、Rust 格式、workspace 全目标检查和严格 Clippy 均通过。完整源码树 `f94f8d2` 在独立归档中执行 `cargo build --locked --workspace --all-targets`，退出码为 0。临时资源已清理。构建日志保存在本机 `/tmp/keylo-pki-reader-check.zLwAuE/accepted-all-target-build.log`。选择器测试对照 Playwright 的 10 组筛选。运行器按职责拆分以满足文件行数要求，清理范围和参数保持不变。

本项验证真实权限和会话行为。真实恢复任务成功入队及 UUID 幂等重试仍需具备签发领取记录的测试环境。相关成功和重试行为目前有模拟测试证据。

### 7.50 跨集群恢复后的真实应用验收

提交 [`7b6aaee`](https://github.com/bruceblink/Keylo/commit/7b6aaee960128c91f2d3478cd0ba881e7ce01d57) 的隔离树 `38998b4` 使用两个独立 PostgreSQL 17 集群，回环端口为 `57379` 和 `57380`。`scripts/t7_cross_cluster_restore_acceptance.sh` 的 seed、after_snapshot 和 verify 各通过 1/1。

测试用 `pg_dump` 和 `pg_restore` 生成并恢复逻辑备份。恢复使用 `--no-owner --no-acl`，在目标集群重建运行角色并授予所需权限。真实 Keylo 进程以非超级用户、无 `BYPASSRLS` 的角色连接恢复库。原账户登录后可访问组织 A，组织 B 的登录、读取和写入均被拒绝。新应用写入产生审计记录，重启后仍可读取。快照后写入源库的账户和审计记录未出现在恢复库中。

隔离归档的 `cargo fmt --all -- --check`、`cargo check --locked --workspace --all-targets`、`cargo clippy --locked --workspace --all-targets -- -D warnings` 和 `cargo build --locked --workspace` 均通过。专属容器、卷、网络、归档和构建目录已清理。测试仅覆盖本机逻辑备份恢复，未验证生产备份调度、WAL 恢复或生产恢复时间。

### 7.51 私有 CA 证书库存接口验收

提交 [`87cfe5a`](https://github.com/bruceblink/Keylo/commit/87cfe5a7799d839861913e9eb2c25c795fee82e2) 的隔离树 `af0d7a5` 增加 `GET /v1/admin/private-ca/certificates`。接口只返回公开证书元数据，按 `created_at` 和 `id` 稳定倒序分页，支持状态与信任域筛选。读取要求已有的 `platform.private_ca.certificates.read` 权限，默认角色未增加权限。

真实 PostgreSQL 17.12 在回环端口 `57344` 上通过库存专项 1/1。测试覆盖跨范围列表、分页、筛选、无效参数和具名管理员权限。未登录与机器凭据被拒绝，撤销读取权限后请求被拒绝。K4 路由、模式和策略相关测试共通过 66/66。创建两个索引的迁移连续执行两次成功。格式、workspace 全目标检查、严格 Clippy 和 workspace 构建均通过，专属资源已清理。

本项仅验收后端公开元数据接口。界面交互和真实浏览器验收另行记录。生产部署与完整 T7 阶段仍需独立验收。

### 7.52 外部 ACME 签发结果恢复修复

提交 [`1adc678`](https://github.com/bruceblink/Keylo/commit/1adc67885f7809e66ed57a6e23166327cba7459e) 的隔离树 `6f9a48c` 修复远端订单为 `Valid`、本地状态仍为 `Finalizing` 时的恢复问题。原证书已进入续期窗口或已过期时，旧流程会停留在原订单。客户端先核验原订单、公开证书链、CSR 和名称。历史核验仅确认原订单，过期链不会输出。

刚收到的新证书已进入续期窗口时，客户端记录 `rejected`。重复运行不会再次签发。修正窗口配置且证书仍有效时，客户端可以恢复同一订单。

真实 Pebble HTTP-01 测试覆盖签发、恢复、续期窗口、过期、拒绝和配置修正。专属容器、网络和卷已清理。格式、`bash -n`、默认与 `external-acme` 功能配置的 workspace 全目标检查和严格 Clippy、workspace 构建及功能单测 3/3 均通过。首次组合验证中，并行默认构建覆盖了功能测试所用的二进制。改为串行运行后通过。

测试仅覆盖本机测试 CA 和 HTTP-01。公网域名与生产 CA 仍需独立验收。

### 7.53 私有 CA 证书库存界面验收

提交 [`23ae3c6`](https://github.com/bruceblink/Keylo/commit/23ae3c6ec53e366aacbcece982133b8537528233) 的隔离树 `6458518cffdc17cea707c1d5c489238e66690554` 的证书库存界面在桌面和移动端真实浏览器测试中通过 2/2。独立 Chrome 窗口人工复核了信任域筛选、详情与有效期显示及返回列表，主会话核对截图。

真实权限专项复跑通过 2/2。撤销读取权限后，接口返回 403，页面清除结果。桌面测试验证令牌实际过期，移动端测试验证退出后返回登录页。首次隔离运行 1 项通过、1 项超时，首次编译和等待令牌到期超过 240 秒。缓存就绪后按原条件复跑通过。

`npm --prefix web run test:e2e -- --workers=2` 通过 76/76，选择逻辑测试通过 2/2。Web 构建和独立索引的差异格式检查通过。后端接口与权限证据见 §7.51。

### 7.54 候选综合验收

提交 [`23ae3c6`](https://github.com/bruceblink/Keylo/commit/23ae3c6ec53e366aacbcece982133b8537528233) 的隔离树 `6458518cffdc17cea707c1d5c489238e66690554` 完成 Linux ARM64 默认后端与可选前后端合包镜像构建。镜像分别为 `sha256:d48a2d91f8f77e867914ae6a40903d8e9f04a4be4ba6400166c6b916eb5ae282` 和 `sha256:9bcab942771a389534f5370af9c68c5c8996c82427785eb542310c2dea7cd7aa`。两种镜像的根文件系统检查通过，打包检查单测通过 6/6。两种镜像经 `docker save` 和 `docker load` 后，镜像 ID 保持一致，`verify_package_mode.py` 再次通过。验收用 tar 已清理。

合包镜像上的 `npm --prefix web run test:e2e:real -- --bundled-image <image> --mode standalone-pki` 通过桌面和移动端 2/2。镜像自行提供页面和两个静态资源，无独立 Vite 服务。PostgreSQL 17 正常时 readiness 返回 200，暂停后返回 503，恢复后返回 200。专属资源和临时凭据已清理。

同一合包镜像的真实浏览器测试通过默认管理 12/12、独立 IAM 2/2、SaaS 2/2、独立 PKI 2/2。`--passkey` 的桌面和移动端虚拟认证器测试通过 2/2，共 20/20。虚拟认证器测试不能证明硬件 Passkey 可用。浏览器运行器已清理专属依赖和合成凭据。

两种镜像的 `scripts/check_production_compose.py --image <image>` 均退出 0。检查覆盖真实启动、初始化、重启后的状态保持、Redis 错误时拒绝和恢复。专属镜像标签已删除。

Rust 全量测试绑定源码 `1adc678` 的树 `6f9a48c`。`cargo test --locked --workspace --all-targets -- --test-threads=1` 退出 0。294 套件共 1049 项通过、0 项失败、312 项 ignored 未执行。环境为 PostgreSQL 17.12（`59944`）和 Mailpit 1.21.8（SMTP `59945`、HTTP `59946`）。专属 Compose 容器、卷和网络已清理。

本节镜像和浏览器绑定 `23ae3c6` 的树 `6458518`。两树之间仅有 8 个 Web 文件变化。上述 Rust 全量结果不包含这 8 个文件的浏览器检查。各自的 Web 和镜像结果见本节前述记录。第二套独立运行环境、硬件 Passkey、跨主机和正式签名发布仍需独立验收。

### 7.55 当前源码的本机数据库与 TLS 专项

源码 `449bd1c367430214164d975ed760f24e18441636` 的独立 Git 归档中，`bash scripts/t7_dual_process_acceptance.sh` 通过 1/1（PostgreSQL 端口 `53829`，21.57 秒）。`bash scripts/t7_cross_cluster_restore_acceptance.sh` 的 seed、after_snapshot、verify 各通过 1/1，两个独立数据库端口为 `54043` 和 `54044`。真实恢复服务验证见 §7.50。

`cargo test --locked --test backup_restore_acceptance --test release_migration_rehearsal --test upgrade_rollback_rehearsal -- --ignored --nocapture --test-threads=1` 通过 3/3。PostgreSQL 17.12 使用端口 `54074`。测试使用合成数据，核验 ACL、旧记录、累计迁移和快照点回退边界。专属依赖已清理。

`bash scripts/t7_postgres_failover_acceptance.sh 449bd1c367430214164d975ed760f24e18441636` 通过 1/1。PostgreSQL 17.12 主库、备库和代理端口分别为 `53770`、`53771` 和 `54194`。停止至 503 为 637 ms，观测 503 至 200 为 242 ms，提升至 200 探测为 38 ms。唯一已确认的合成任务保留，已确认任务丢失 0 条，切换后写入和审计写入各 1 条，旧审计保留。该测量仅代表本机一次人工切换。格式、全目标检查、严格 Clippy 和全目标构建均通过。

`bash scripts/t7_proxy_tls_acceptance.sh 449bd1c367430214164d975ed760f24e18441636` 退出 0。Linux ARM64 镜像为 `sha256:e83a44d692eaf1422d74145b34cbb670dba98077601da87473d752c8b97ed279`，代理端口为 `55834`。Nginx 双跳 TLS 1.3 测试覆盖客户端和上游拒绝错误根、恢复信任后返回 200，以及公开入口未获得机器身份时返回 401。两组候选归档 SHA-256 为 `5d223f9270651f20d6f8fdc7547f1ef5c2f19d1f845e34a66ef85c68e387485c`，专属环境已清理。

`bash scripts/t7_tls_client_acceptance.sh 449bd1c367430214164d975ed760f24e18441636` 通过 1/1（8.38 秒）。PostgreSQL 17.12 使用端口 `54089`。Rust 1.100.1、Go 1.27.5 和 OpenJDK 25.0.5.0.3 客户端连接真实 Keylo 原生 TLS 与机器 mTLS，负例通过。workspace 全目标检查、严格 Clippy 和 workspace 构建通过。脚本核验专属容器、卷和网络均已清除。

`23ae3c6` 到 `449bd1c` 仅变更 5 个 Markdown 文件，源码和测试入口相同。以上结果绑定 `449bd1c` 的归档，覆盖本机测试环境。生产 TLS、跨主机切换和生产恢复目标仍需单独验收。

### 7.56 独立 Linux AMD64 环境的部分验收

[GitHub Actions run 51872337542](https://github.com/bruceblink/Keylo/actions/runs/51872337542) 使用 GitHub 托管 Ubuntu 26.04.1 LTS、x86_64。准确源码为 [`23ae3c6`](https://github.com/bruceblink/Keylo/commit/23ae3c6ec53e366aacbcece982133b8537528233)。

[Production Compose](https://github.com/bruceblink/Keylo/actions/runs/51872337542/job/160372530896) 已通过默认后端和合包 AMD64 镜像构建及根文件系统核验。默认镜像的 Compose 启动、初始化和重启检查通过。[Integration Examples](https://github.com/bruceblink/Keylo/actions/runs/51872337542/job/160372530915) 使用 Go 1.27.3 和 Rust 1.100.1 的 x86_64 Linux 工具链，OIDC 示例与 Spring Boot resource server 验证通过。

[Run Tests](https://github.com/bruceblink/Keylo/actions/runs/51872337542/job/160372530920) 在 Ubuntu 26.04.1 LTS、Rust `x86_64-unknown-linux-gnu` 和 PostgreSQL 17.12 上通过格式、严格 Clippy、全量 Rust、K1.2 三个专项、OAuth 升级与恢复，以及账号恢复真实 Docker 浏览器测试。LLVM 行覆盖为 59.83%（51190/85562）。本次 run 的四项作业均通过。

独立环境的真实合包浏览器、硬件 Passkey、PostgreSQL 主备切换及生产部署仍需独立验收。上述结果不代表完整 T7 或正式 Release 通过。

各隔离归档只使用对应提交的内容。被拦截的签发机构绑定工作区改动未进入候选。已提交的续期测试原版仍保留，未提交的绑定测试支持文件不在候选树中。

### 7.57 续期恢复真实入队与幂等重试

提交 [`2d35ade`](https://github.com/bruceblink/Keylo/commit/2d35ade6e839143b601b3bc83217d08747931c2a) 的树 `fa603daaa8e03ed51a84ae9b8c2528856c052c0b` 的真实浏览器桌面和移动端权限与恢复专项通过 2/2。测试建立合成的前置领取记录，不调用 signer。恢复请求成功入队后模拟响应丢失，客户端用同一 UUID 重试。两个真实响应返回相同任务 ID，数据库仅有一条排队记录。

标准真实组合测试 2/2、原 PKI 测试 2/2、Web 测试 76/76 和选择逻辑测试 2/2 通过。格式、Rust 全目标检查、严格 workspace Clippy、all-target build 和项目 `npm run build` 通过。额外单独对项目 `tsconfig` 未包含的测试入口执行 `tsc` 时缺少 `@types/node`，该检查未通过。真实 CA 签发由独立专项验证。
