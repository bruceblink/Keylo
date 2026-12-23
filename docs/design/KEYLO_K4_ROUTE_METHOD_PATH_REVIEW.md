# K4 路由方法和路径评审

## 术语和命名规则

| 术语 | 英文 | 职责 | 不包含的职责 |
| --- | --- | --- | --- |
| 路由源码登记 | Route source inventory | 提供源码文件、行号和声明文本的输入清单 | 不执行路由分派或授权 |
| 方法和路径声明 | Method/path declaration | 表示一个 Axum HTTP 方法与路径组合 | 不表示访问权限或运行时可达性 |
| 有界源码窗口 | Bounded source window | 从登记行开始读取该行及后续最多 8 行 | 不推断窗口外的源码行为 |

## 范围

`tests/k4_route_method_path_review.rs` 读取
`docs/design/fixtures/K4_ROUTE_SOURCE_INVENTORY.json`，然后读取登记中的源码文件。
测试覆盖清单中的 302 条 `.route(` 声明。每条声明检查登记行和后续最多 8 行，要求窗口中的
`.route(` 调用前缀包含至少一个 Axum 方法标识符（`get(`、`post(`、`put(`、`patch(` 或
`delete(`）和一个带引号的路径字符串。

测试还会逐项核对 `src/routes/private_ca.rs` 的 18 个 method/path 与候选注册表 operation，
并确认注册项指向同一个路由构造函数和源码声明。运行时权限检查由 K4 注册表与 PDP 测试覆盖。

如果 `.route(...)` 的闭括号位于窗口内，测试只解析该完整调用。两个测试内联闭包的调用超过
窗口长度，测试只解析有界前缀。这两个调用的路径和方法均在窗口内。测试不会读取窗口外的代码
来补充方法或路径，也不会启动 HTTP 服务。

## 预期结果

测试把一个路由调用中的每个 Axum 方法都计为一条方法和路径声明。因此预期结果如下：

| 项目 | 数量 | 说明 |
| --- | ---: | --- |
| 路由源码登记 | 302 | 来自 `K4_ROUTE_SOURCE_INVENTORY.json` |
| 方法和路径声明 | 329 | 允许一个 `.route(...)` 调用包含多个方法 |
| 唯一方法和路径组合 | 327 | 按大小写规范化的 HTTP 方法和路径统计 |

重复组合只有以下两项，并且测试会检查其源码身份：

- `GET /protected` 出现在 `src/startup.rs:346` 和 `src/startup.rs:390`。
- `POST /v1/auth/token` 出现在 `src/routes/auth.rs:100`，以及 OAuth 隔离测试中的
  `src/routes/oauth.rs:2394`。后一项是测试专用路由，声明文本为
  `.route("/v1/auth/token", post(crate::handlers::auth_token))`。

## 验收命令

```text
cargo fmt --all -- --check
cargo check --locked --test k4_route_method_path_review
cargo test --locked --test k4_route_method_path_review -- --nocapture
git diff --check
```

该评审只证明源码登记中的方法和路径结构满足当前检查规则。它不证明认证、授权、Tenant
隔离、默认拒绝、运行时路由覆盖或生产环境可达性。
