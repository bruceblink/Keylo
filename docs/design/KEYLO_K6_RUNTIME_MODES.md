# K6 运行模式声明切片

## 术语与命名

| 名称 | 英文标识 | 责任 | 当前切片的排除项 |
| --- | --- | --- | --- |
| 独立管理模式 | Standalone Admin / `standalone-admin` | 作为默认功能模式标识 | 不改变现有路由和后台任务 |
| 独立 IAM 模式 | Standalone IAM / `standalone-iam` | 表示协议、IAM 管理和账户中心部署意图 | 不声明模块路由已禁用 |
| SaaS 平台模式 | SaaS Platform / `saas-platform` | 表示租户、应用和平台治理部署意图 | 不声明权益、配额或租户自助已完成 |
| 运行模式 | `KEYLO_MODE` | 由启动配置声明当前功能模式 | 不是发行版、凭据或授权结果 |

## 当前实现

服务读取 `KEYLO_MODE`。支持以下值：

- `standalone-admin`
- `standalone-iam`
- `saas-platform`

未设置 `KEYLO_MODE` 时使用 `standalone-admin`，因此现有部署行为保持不变。未知值会保存在 typed `Config` 的无效状态中，并在数据库启动、内存启动和 setup 初始化的配置校验中失败。

`GET /setup/status` 返回 `mode` 字段。该字段只用于运维和前端识别当前配置，不包含凭据或策略数据。

## 验收证据

- `config::tests::keylo_mode_parses_supported_values_and_preserves_invalid_values`：覆盖三个值、大小写规范化和未知值保留。
- `config::tests::keylo_mode_validation_accepts_declared_modes_and_rejects_unknown`：覆盖配置校验失败行为。
- `test_setup_wizard_status_and_initialize`：核对默认模式通过 `/setup/status` 返回 `standalone-admin`。

## 未完成边界

本切片只建立模式声明和只读返回。三种模式的路由清单、模块依赖、后台任务禁用、启动依赖校验和前端入口仍需后续 K6 切片先冻结接口约定，再实现和验收。
