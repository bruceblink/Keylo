# Keystone 到 Keylo 映射预演说明

## 术语和命名规则

| 术语 | English | 职责 | 排除项 |
| --- | --- | --- | --- |
| 源表 | source table | 冻结 Keystone schema catalog 中的一张 public 表 | 不表示生产表或当前 Keystone 工作树 |
| 目标表 | target table | Keylo 中可能接收转换结果的领域表 | 不表示本文件会写入目标库 |
| 映射预演 | mapping dry-run | 读取固定 schema 证据并生成稳定的处理计划 | 不执行数据转换、迁移或删除 |
| 处置 | disposition | 为源表或字段指定 `migrate`、`derive`、`archive`、`reject` 或 `manual-review` | 不等于已批准的生产动作 |

## 冻结证据

映射计划使用冻结 Keystone 提交 `284fed58a37ebfcc8a01feeedb83b5e56bf11945`，对应 tree `0b939df574a2c9de95b763f80060e65dfc203d34`。源 schema catalog 的 SHA-256 为 `343f3d9901622eb980c0c488907bde381884fdfc4e6897006f2c07db2ab86236`。

catalog 描述隔离 PostgreSQL 17.12 fixture。它包含 39 张 public 表、385 个字段、93 个已验证约束和 123 个有效索引。catalog 明确没有生产数据、角色授权、非 public schema、trigger、sequence、其他角色的有效权限和应用 seed。当前本地 Keystone checkout 不是该冻结提交，因此预演不读取本地 Keystone 工作树。

## 映射计划

`docs/design/fixtures/KEYLO_KEYSTONE_MAPPING_MANIFEST.json` 逐项列出 39 张源表和 385 个字段。每张表和字段都有处置、原因和可选目标字段。

- `migrate`：类型、唯一性、Tenant 归属和冲突检查通过后，才可进入后续转换器。
- `derive`：从已批准的主体、Tenant、角色或关系映射重新生成，不直接复制外部 ID。
- `archive`：保留为只读历史记录，不把旧会话、令牌或日志当作活动状态。
- `reject`：源内容包含可执行或不安全行为，默认拒绝自动导入。
- `manual-review`：需要人工确认语义、凭据兼容性、Tenant 归属或冲突处理。

预演覆盖身份、Tenant/组织、RBAC、应用/API key、会话、文件、审计和冲突处理。catalog 没有文件表，因此文件域显式标记为 `manual-review`，不会被推断为已完成。

## 运行边界

Rust 模块 `keystone_mapping` 只加载并校验 JSON 计划。它验证冻结提交、tree、catalog digest、39 张源表、处置词汇、字段覆盖和领域缺口。`dry_run_json()` 的输出由固定 JSON 生成，重复运行结果相同。

预演满足以下条件：

- 不连接数据库。
- 不执行 SQL。
- 不写入源库或目标库。
- 不读取源行值、密码、令牌、密钥或其他敏感内容。
- 未知源表、未知必需字段、缺少 Tenant 映射和写入动作均失败关闭。

## 适用边界

该计划只证明冻结 schema 证据的分类完整性和稳定输出。它不证明 Keystone 数据转换、生产数据兼容、跨集群备份恢复、WAL/PITR、真实镜像、Release 资产、生产回滚或外部消费者切换。后续转换器必须使用独立的合成数据、冲突清单、备份和回滚验收，并在获得明确授权后运行。
