# Keystone 到 Keylo 合成转换预演

## 目标

本切片使用冻结的 Keystone schema mapping manifest 处理合成行。它生成稳定的转换计划。它不执行数据转换。

## 输入和输出

输入包含以下内容：

- 按源表分组的合成 JSON 行。
- `tenant_map` 和 `organization_map` 显式映射。
- `id_map` 显式关系映射。
- 已存在的目标唯一键集合。

输出按源表和行键排序。每行包含处置、动作、目标、计划字段、冲突代码和固定原因。输出不包含源行值。

## 处置规则

- `planned_migrate` 只用于配置、字典、公告、权限、岗位和角色。必需字段、状态、Tenant 映射和目标唯一键必须通过。
- `planned_derive` 只用于关系表。所有关系 ID 必须存在于 `id_map`。
- 用户、部门、MFA、API Key 和服务主体返回 `manual_review`。
- 会话和令牌返回 `archive`。定时任务返回 `reject`。
- 缺少 Tenant、关系或唯一键冲突返回 `blocked`。未知源表直接失败关闭。

## 安全边界

转换器只使用内存中的合成输入。它不连接数据库，不执行 SQL，不写源库或目标库。密码、MFA、令牌和密钥哈希不会进入输出。该预演不证明真实 Keystone 数据、生产兼容、消费者切换、WAL/PITR 或发布验收。
