# K4 路由策略评审登记

## 术语和命名规则

| 术语 | 英文 | 职责 | 不包含的职责 |
| --- | --- | --- | --- |
| 路由策略评审登记 | Route policy review fixture | 按源码文件和行号记录待审查的路由策略字段 | 不执行认证、授权或路由分派 |
| 源码身份 | Source identity | 使用 `source_path` 和 `line` 指向一条源码登记记录 | 不代表运行时路由已经挂载 |
| 待审查 | `review_required` | 表示字段仍需维护者根据运行时证据确认 | 不表示请求已经允许或拒绝 |

命名规则如下：

- `operation_id` 使用 `route.<source path segments>.<line>.get`，由源码路径和行号稳定生成。
- `path_template` 使用 `/review-required/<line>` 的占位路径。它不表示真实 HTTP 路径。
- `method`、`access_type`、`organization_scope`、`application_scope` 和
  `required_permissions` 都是待审查的显式初始值。

## 当前切片

`docs/design/fixtures/K4_ROUTE_POLICY_REVIEW.json` 根据
`K4_ROUTE_SOURCE_INVENTORY.json` 生成。文件包含 306 条记录，每条记录保留一个
`source_path` 与 `line` 源码身份。顶层 `entry_count` 为 306，顶层和每条记录的
`status` 都是 `review_required`。

当前记录统一使用以下待审查值：

| 字段 | 当前值 | 含义 |
| --- | --- | --- |
| `method` | 默认 `GET` | 已知的 POST 源码声明保留为 `POST`；字段仍是待审查值 |
| `path_template` | `/review-required/<line>` | 评审占位路径，不是运行时路径 |
| `access_type` | `authenticated` | 暂定访问类型，仍需运行时证据确认 |
| `organization_scope` | `none` | 暂不声明组织范围 |
| `application_scope` | `unknown` | 应用边界尚未确认 |
| `required_permissions` | `[]` | 尚未登记权限，不表示没有权限要求 |

## Rust 验收

```text
cargo fmt --all
cargo test --locked --test k4_route_policy_review -- --nocapture
```

`tests/k4_route_policy_review.rs` 检查 JSON 可解析、条目数量为 306、
`operation_id` 唯一、源码身份完整覆盖、字段非空，以及所有记录保持
`review_required` 状态和上述待审查初始值。

## 证据边界

本切片只证明评审登记文件与源码登记文件的身份集合一致，并证明登记文件的结构和
占位值符合当前格式。它不证明以下内容已经完成：

- `GET` 或 `/review-required/<line>` 是真实的 HTTP method 或路径。
- `authenticated` 是真实访问类型，或请求会经过有效的认证检查。
- 空权限列表代表允许访问，或运行时已经执行默认拒绝。
- 组织、应用、Tenant、资源和对象范围已经正确绑定。
- BOLA/BFLA、跨 Tenant 访问、角色继承、撤权并发或最后管理员保护已经通过运行时验收。
- 外部消费者兼容、生产环境部署、真实浏览器行为或跨平台检查已经完成。

K4 仍处于 `review_required` 状态。下一步需要逐条审查源码声明，替换占位策略字段，
并用运行时授权回归测试验证每个已确认的策略。
