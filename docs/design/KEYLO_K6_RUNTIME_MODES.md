# K6 运行模式声明切片

## 术语与命名

| 名称 | 英文标识 | 责任 | 当前切片的排除项 |
| --- | --- | --- | --- |
| 独立管理模式 | Standalone Admin / `standalone-admin` | 作为默认功能模式标识 | 不改变现有路由和后台任务 |
| 独立 IAM 模式 | Standalone IAM / `standalone-iam` | 提供协议、IAM 管理和账户中心 | 不包含 customer-support、组织和资源管理路径 |
| SaaS 平台模式 | SaaS Platform / `saas-platform` | 提供租户、应用、租户自助、权益、配额、调度和平台治理路由 | 不声明生产部署、数据库 HA 或外部消费者已完成 |
| 运行模式 | `KEYLO_MODE` | 由启动配置声明当前功能模式 | 不是发行版、凭据或授权结果 |

## 当前实现

服务读取 `KEYLO_MODE`。支持以下值：

- `standalone-admin`
- `standalone-iam`
- `saas-platform`

未设置 `KEYLO_MODE` 时使用 `standalone-admin`，因此现有部署行为保持不变。未知值会保存在 typed `Config` 的无效状态中，并在数据库启动、内存启动和 setup 初始化的配置校验中失败。

`GET /setup/status` 返回 `mode` 字段。该字段只用于运维和前端识别当前配置，不包含凭据或策略数据。

`GET /setup/status` 同时返回 `mode_manifest`。清单包含当前模式的模块状态和依赖状态。`enabled` 只表示当前代码已经提供该模块的路由集合，不表示生产部署已完成；`unavailable` 明确表示该能力尚未实现或在当前模式中禁用。

当前清单中的共享模块包括 `authentication`、`authorization`、`administration`、`account-center` 和 `applications`。Standalone IAM 将 `organization-management`、`resources` 和 `customer-support` 标记为 unavailable，并与路由 middleware 的 404 边界一致。Standalone Admin 和 SaaS Platform 保留这些当前路由集合。

在 `saas-platform` 下，`tenant-self-service`、`scheduler`、`entitlements` 和 `quota` 标记为 enabled；依赖清单将 PostgreSQL、`scheduler-catalog`、`entitlement-engine` 和 `quota-store` 标记为 available。Standalone Admin 和 Standalone IAM 仍将这些 SaaS 模块标记为 unavailable。`enabled` 和 `available` 只表示当前代码和迁移已经提供对应能力，不代表生产部署、数据库 HA 或外部消费者已经完成。

当前路由边界使用统一 middleware 执行。`standalone-iam` 在 handler 和认证 middleware 之前返回 404，禁用以下显式前缀：

- `/v1/customer-support` 和 `/v1/admin/customer-support`
- `/v1/admin/organizations` 和 `/v1/organizations`
- `/v1/admin/resources`
- `/v1/principals/me/resource-tree`

`standalone-admin` 和 `saas-platform` 保持当前已注册路由。路径前缀按完整路径或带 `/` 的子路径匹配，不拦截相似名称的路径。无效模式默认拒绝所有路径。

## 验收证据

- `config::tests::keylo_mode_parses_supported_values_and_preserves_invalid_values`：覆盖三个值、大小写规范化和未知值保留。
- `config::tests::keylo_mode_validation_accepts_declared_modes_and_rejects_unknown`：覆盖配置校验失败行为。
- `test_setup_wizard_status_and_initialize`：核对默认模式通过 `/setup/status` 返回 `standalone-admin`。
- `middleware::mode::tests`：覆盖 Standalone IAM 的显式禁用前缀、保留的 IAM/协议路径、Standalone Admin/SaaS Platform 的当前路由面、无效模式 fail closed，以及禁用路径在 handler 前返回 404。
- `mode_manifest::tests`：覆盖 SaaS 模式的 tenant self-service、scheduler、entitlements、quota enabled 状态和可用依赖、Standalone IAM 模块边界、可选依赖 readiness 以及无效模式 fail closed，8/8 通过。
- `startup::tests`：核对 SaaS 依赖校验通过，startup 定向测试 17/17 通过。
- `readiness_fault_matrix`：核对显式内存 fallback 下 SaaS readiness 200、scheduler 依赖 ready，以及 invalid mode fail closed；1 passed + 1 ignored（健康 PostgreSQL 需要独立 fixture）。
- `test_platform_mode_manifest_endpoint_reports_mode_boundaries`：核对三模式 `/v1/platform/mode` 返回和 SaaS scheduler dependency availability，1/1 通过。

## 未完成边界

当前实现完成模式声明、只读返回、typed module manifest、Standalone IAM 的显式路由边界、SaaS Platform 模块声明和依赖 readiness。`ThirdPartyUserImport` 任务只在 Standalone Admin 与 SaaS Platform 中允许启动；Standalone IAM 和无效模式在真实导入与批次任务 handler 中返回稳定 404，且不会创建后台任务。SaaS Platform 的租户自助、权益、配额和调度能力已有 K9/K8 Rust 验收；生产部署、数据库 HA、多节点、真实消费者和外部运维仍需后续阶段或独立运行验收。
