# K6 运行模式声明切片

## 术语与命名

| 名称 | 英文标识 | 责任 | 当前切片的排除项 |
| --- | --- | --- | --- |
| 独立管理模式 | Standalone Admin / `standalone-admin` | 作为默认功能模式标识 | 不改变现有路由和后台任务 |
| 独立 IAM 模式 | Standalone IAM / `standalone-iam` | 提供协议、IAM 管理和账户中心 | 不包含 customer-support、组织和资源管理路径 |
| SaaS 平台模式 | SaaS Platform / `saas-platform` | 表示租户、应用和平台治理部署意图 | 不声明权益、配额或租户自助已完成 |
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

`tenant-self-service`、`scheduler`、`entitlements` 和 `quota` 目前标记为 unavailable。依赖清单将 PostgreSQL 标记为 available，并将 `scheduler-catalog`、`entitlement-engine` 和 `quota-store` 标记为 unavailable。该结果明确记录 K8/K9 依赖没有被当前 K6 实现替代。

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
- `mode_manifest::tests`：覆盖 Standalone IAM 模块边界、SaaS 模式的 K8/K9 unavailable 依赖和无效模式 fail closed。
- `test_setup_wizard_status_and_initialize`：核对 `/setup/status.mode_manifest` 的默认模式、共享认证模块和 scheduler unavailable 依赖。

## 未完成边界

当前切片完成模式声明、只读返回、typed module manifest、Standalone IAM 的显式路由边界和空任务目录边界。`ThirdPartyUserImport` 任务只在 Standalone Admin 与 SaaS Platform 中允许启动；Standalone IAM 和无效模式在真实导入与批次任务 handler 中返回稳定 404，且不会创建后台任务。K8 持久任务领取、恢复和幂等机制仍未实现，运行时依赖启动校验仍未完成。SaaS Platform 的权益、配额、租户自助及其他模块化路由边界仍需后续 K9 切片实现和验收。
