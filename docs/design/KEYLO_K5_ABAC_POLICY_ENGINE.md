# K5 ABAC Policy Engine 首个切片

## 术语和命名

| 术语 | 英文 | 职责 | 不包含的职责 |
| --- | --- | --- | --- |
| 属性 | Attribute | 表示请求边界已经核验的字符串、布尔值、整数或字符串集合 | 不负责从 HTTP、数据库或令牌提取数据 |
| 策略表达式 | Policy expression | 描述属性比较、集合操作和逻辑组合 | 不直接执行路由或数据库查询 |
| 解释结果 | Explain result | 记录表达式结果、子表达式和失败原因 | 不替代审计日志存储 |
| 预算 | Evaluation budget | 限制评估步数和嵌套深度 | 不表示请求超时配置 |

## 当前实现

`src/abac_policy.rs` 提供纯 Rust 策略评估器。调用方先构造 `Attributes`，再传入 `Policy` 和 `EvaluationBudget`。策略包含显式拒绝规则和允许规则。评估顺序固定为拒绝规则、允许规则、默认拒绝。

`src/abac_runtime.rs` 提供首个运行时适配入口。客服授权操作在数据库边界完成 live grant、主体和组织状态检查后，将已验证的 grant operation 列表转换为 typed attributes，再通过 ABAC 策略复核请求 operation。缺失 operation、类型错误或策略评估错误都返回拒绝。

`src/abac_policy_lifecycle.rs` 提供纯 Rust 策略版本目录。目录只允许 draft 发布，发布新版本会把当前版本转为 rolled_back，rollback 只能恢复已经发布过的版本。模拟不改变目录状态，使用同一 `EvaluationOutcome` 和解释树返回确定性结果。未知版本、非法状态转换和无 published 版本都失败关闭。

`src/abac_policy_service.rs` 提供类型化策略管理服务层。服务层使用已经核验的权限集合，统一处理策略校验、草稿创建、模拟、发布、回滚和当前版本评估，并返回稳定的请求/响应类型。权限缺失、策略无效和生命周期状态错误都失败关闭。

`src/abac_field_access.rs` 提供字段读写和脱敏适配器。每个字段具有独立的读策略、写策略和可选原值显示策略。拒绝结果不携带原始值，敏感字段在显示策略不允许时返回固定脱敏标记。缺少属性、类型错误和拒绝优先规则都保持失败关闭。

`src/db/abac_policy.rs` 和 `20261223090000_add_abac_policy_versions.sql` 提供 PostgreSQL 策略版本持久化。版本 JSON 使用固定 schema version，草稿、发布和回滚状态在事务内更新，同一 policy_id 通过事务级 advisory lock 串行化版本分配和状态切换，并由唯一索引保证最多一个 published 版本。读取时重新校验 JSON policy 和 schema version。

`src/routes/abac.rs` 提供最小管理员 HTTP 策略管理入口。每个操作使用独立权限检查，处理策略校验、草稿创建、模拟、发布、回滚和已发布版本评估。成功和拒绝事件只记录 policy_id，不记录策略属性或策略 JSON。未知版本和非法生命周期状态返回稳定的 404 或 409 错误。

`src/abac_data_filter.rs` 提供有界数据范围过滤适配器。调用方提供已类型化的行属性和 `FilterLimits`，适配器按策略生成稳定的 included IDs、逐行解释和分页元数据。重复行 ID、超过行数上限、缺少属性、类型错误和评估预算耗尽都失败关闭。适配器不生成 SQL，也不读取数据库。

当前表达式支持字符串、布尔值、整数和字符串集合。支持相等、不等、字符串集合成员、集合包含、集合交集、整数比较、`AND`、`OR` 和 `NOT`。表达式使用受控类型，属性类型不匹配时返回错误结果。

## 安全边界

- 拒绝规则命中时立即返回 `Deny`。
- 任何规则缺少属性、出现类型错误或超过步数/深度预算时返回 `Deny`，并在 `EvaluationOutcome.reason` 中保留错误。
- 没有允许规则命中时返回 `Deny`。
- `ExplainNode` 按固定遍历顺序记录已执行的表达式和子表达式。属性集合使用有序集合，便于稳定测试和审计复核。
- 当前模块不连接数据库，不读取 HTTP 请求，不改变现有 RBAC 判定，也不授予调用方权限。

## Rust 验收

`tests/k5_policy_engine.rs` 已覆盖以下固定向量：

- 正确类型和集合操作允许。
- 拒绝规则优先于允许规则。
- 缺少属性和类型错误失败关闭。
- 没有匹配项时默认拒绝。
- 步数预算和嵌套深度预算耗尽时拒绝。
- 空策略标识、空属性名和无效预算被拒绝。

本切片的验证结果为 `cargo test --test k5_policy_engine -- --nocapture` 通过 6/6，`cargo fmt --all` 通过，`cargo clippy --locked --workspace --all-targets -- -D warnings` 通过。

运行时入口测试位于 `tests/k5_runtime_entry.rs`，覆盖允许的 grant operation、缺失 operation 和缺少属性时的默认拒绝。

版本生命周期测试位于 `tests/k5_policy_lifecycle.rs`，覆盖发布、回滚、非法转换、模拟和 published 评估。

策略管理服务测试位于 `tests/k5_policy_management.rs`，覆盖权限边界、权限撤销后的后续拒绝、策略校验、模拟、发布和回滚。

数据范围过滤测试位于 `tests/k5_data_scope_filter.rs`，覆盖拒绝优先、稳定分页、重复 ID、行数上限、缺少属性和评估预算。

字段访问测试位于 `tests/k5_field_access.rs`，覆盖读写策略、敏感字段脱敏、原值显示、拒绝优先、缺少属性和未知字段。

HTTP 策略管理测试位于 `tests/integration_test.rs`，覆盖权限边界、无效策略、草稿、模拟、发布、评估和未知版本。

PostgreSQL 持久化测试位于 `tests/k5_policy_persistence.rs`，覆盖迁移重复执行、版本持久化、发布/回滚、published 评估和同一草稿的并发发布单成功者。

## 未完成范围

以下工作仍属于 K5 或后续阶段：

- 增加策略版本的 HTTP 管理入口和持久化权限审计。
- 将更多策略评估接入实际授权路由和资源过滤。
- 增加字段读写控制、脱敏、数据范围和分页/导出约束。
- 将策略管理 HTTP API 接入持久化权限审计和管理界面。
- 完成版本化 API 注册表评审、跨 Tenant 负例和生产消费者验收。
- 未创建发布 Tag，也未发布镜像或 Release 资产。
