# K4 API 路由注册表基线

## 术语和命名规则

- **路由注册表（Route Registry）**：集中记录 HTTP method、路径模板、`operation_id`、访问类型和所需权限的数据集。它负责描述接口，不代替实际授权执行。
- **策略执行点（PEP）**：执行认证、角色、组织和资源访问检查的中间件或处理器。
- **策略决策点（PDP）**：根据主体、组织、应用和资源状态计算允许、拒绝或不可用结果的组件。当前仓库没有独立 PDP 组件。
- **访问类型（access type）**：本文件使用 `public`、`authenticated`、`user`、`admin`、`platform_admin`、`service`、`customer_support` 和 `setup`。固定 API 标识保留英文。

命名规则：路径模板使用实际 Axum 路径；`operation_id` 使用稳定的小写点分隔标识；权限字段使用现有 permission 名称；同一 method 和模板只允许一个注册项。路由注册表不授予权限。实际 PEP 仍必须拒绝未满足条件的请求。

## 当前事实

本基线根据 `src/startup.rs` 和 `src/routes/*.rs` 的当前代码整理。注册表包含 77 项真实路由声明。每项有稳定的 `operation_id`、真实 method/path、访问类型、组织范围、应用范围、权限字段和 `runtime_policy` 证据。授权检查同时分布在 route layer、认证中间件和处理器内。

| 挂载组 | 主要构造函数 | 当前访问检查 | 主要范围 |
| --- | --- | --- | --- |
| public | `base_public_routes`、各模块 `public_router`/`public_routes` | 公开接口自己的输入校验和限流 | 登录、注册、OIDC、OAuth、JWKS、健康检查、账户恢复 |
| authenticated | `protected_routes` 外层 `auth_middleware` | access token、主体状态和黑名单复核 | 普通登录后接口、刷新、注销、用户自助接口 |
| user | `self_user_routes`、`identity_self_routes` | `user_authorization_middleware` 和处理器中的主体检查 | 当前用户资料、身份源和 MFA 操作 |
| admin | `admin_router`、RBAC、OAuth admin、service admin、user admin 等 | `admin_authorization_middleware` | 管理客户端、RBAC、OAuth provider、用户和服务管理 |
| platform_admin | JWT key management、OIDC admin、organization admin、machine admin、customer support admin | admin + platform admin middleware | 平台密钥、身份源、组织、机器凭据和支持操作 |
| service | `service_integration_routes`、service introspection | service auth、audience、scope 和 live organization/client 检查 | 服务调用和 token introspection |
| customer_support | `customer_support_access_routes` | 专用 support token、grant、组织和操作检查 | 客户支持只读接口 |
| setup | `setup_routes` | setup 状态和启动检查 | 首次配置和运行检查 |

## 已确认的缺口

1. 运行时授权仍由多个 middleware 和 handler 组成。注册表已统一记录 operation、method、范围和 `runtime_policy`，但还没有独立 PDP。
2. `startup.rs` 的 mount 层和处理器内的组织/资源检查没有共同的机器可读登记。新增路由可能只挂载认证中间件而遗漏 operation-specific 权限检查。
3. public、service、customer-support 和 setup 路由的访问规则不同。不能用一个通用 admin 检查替代各自的协议和生命周期检查。
4. 当前测试覆盖若干授权负例，但没有一个 Rust 检查把注册项、实际 Axum 路由和每个 method 的默认拒绝结果逐项对应。
5. OpenAPI 或外部消费者清单没有提供当前 K4 所需的完整 route registry。已有 API 文档不能证明运行时 mount 与文档完全一致。

## K4 最小注册表字段

首个实现切片应新增机器可读登记，至少包含：

| 字段 | 约束 |
| --- | --- |
| `operation_id` | 稳定且唯一；修改需要兼容性记录 |
| `method` | 固定 HTTP method |
| `path_template` | 使用 Axum 实际模板，不接受任意路径片段 |
| `access_type` | 使用本文件登记的访问类型 |
| `required_permissions` | 可为空；公共协议路由必须说明为空的原因 |
| `organization_scope` | `none`、`active` 或 `path_resource` |
| `application_scope` | 明确客户端或应用边界 |
| `handler_module` | 指向实际 route/handler 模块 |
| `status` | `active`、`deprecated` 或 `review_required` |

登记表只描述接口和检查要求。它不执行权限，也不允许通过登记绕过 PEP。未知 `operation_id`、未分类访问类型、重复 method/template 或缺少 handler 归属都必须在构建/验收时拒绝。

## 下一项可验证工作

新增 Rust-only route inventory 检查，先覆盖 `src/startup.rs` 中已知 mount 组和每个 route constructor 的登记完整性。检查应验证：

- 每个登记项有唯一 `operation_id` 和唯一 method/template。
- 每个访问类型都有对应 PEP 或明确的公开协议检查。
- admin、platform admin、service 和 customer support 路由至少有一个授权负例。
- 未登记或 method 不匹配的请求不能获得受保护操作结果。

该检查只能关闭已登记范围。它不能把当前分散的 route layer 自动变成完整 K4，也不能代替真实浏览器、跨租户、BOLA/BFLA、撤权并发和生产消费者验收。

## 当前边界

本文件是 K4 候选基线，不表示 K4 已实现或已完成。K4 仍需要维护者确定 operation 命名、权限映射、组织/应用范围和外部消费者兼容策略，再进入生产路由注册和全量负例验收。

已新增 `docs/design/fixtures/K4_API_ROUTE_REGISTRY_CANDIDATE.json`、只读的
`src/api_registry.rs` 和 `tests/k4_route_inventory.rs`。该 Rust 模块把候选登记表解析为
强类型访问类型、组织范围、HTTP method 和路由登记项，并校验 `operation_id` 唯一、
method/path template 唯一、字段白名单、处理器模块文件、挂载构造函数、路径和 Axum
method-handler 声明。登记项缺少源文件中的实际 route declaration 时，Rust 校验会拒绝。
该模块提供按 `operation_id` 或 method/path template 查询登记项的只读 API，但不执行认证、
授权或路由分派。当前候选登记表包含 77 项，其中 37 项覆盖
`rbac_routes` 和 `principal_admin_routes` 的全部源码声明，32 项覆盖用户和组织管理路由。
嵌套路由使用
`mount_prefix` 保存外部路径前缀，验证器会检查源码中的局部路径和完整的外部路径。
当前 77 项登记均为 `active`。`runtime_policy` 记录每条路由已经核验的运行时边界。
admin/platform_admin 路由由 operation permission mapping 和 `admin.full` 回退保护。
user、service、customer_support、setup、public 和 authenticated 路由分别由现有专用
middleware 或 handler 检查保护。Rust coverage 测试逐项检查 active 状态、runtime_policy
和源码声明。该登记记录运行时证据，不能替代生产外部消费者、生产 ACL、部署 schema 和真实
外部 IdP 验收。
新增 `tests/k4_registry_validation.rs` 覆盖重复 `operation_id`、重复 method/path template、
绝对或路径穿越的源码路径、缺失挂载构造函数以及未审查状态的拒绝结果。该负例检查只证明
候选数据的结构校验，不证明实际路由或授权行为。

`tests/k4_route_registry_coverage.rs` 还检查了 37 项 RBAC 和 Principal 登记都具有
`admin` 访问类型、`admin` 应用范围、`active` 组织范围和单个显式权限名称，并验证
`/api/rbac` 嵌套挂载的路径前缀记录。该测试还检查了 32 项用户和组织登记的访问类型、
组织范围、应用范围和显式权限字段。

新增只读候选角色图模块 `src/rbac_role_graph.rs` 和 `tests/k4_role_graph.rs`。该模块使用强类型
角色/权限标识，拒绝重复或成环的 `parent -> child` 继承边，并按稳定顺序计算权限闭包；未知角色、
未知权限和遍历预算超限都返回拒绝错误。该模块不读取数据库、不连接 PEP/PDP，也不改变当前运行时
RBAC 查询。它只证明角色继承/组合模型的固定行为，不证明生产角色继承、临时授权、职责分离或最后
管理员保护已经接入。
