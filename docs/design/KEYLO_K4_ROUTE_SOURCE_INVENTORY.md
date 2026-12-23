# K4 路由源码登记记录

## 术语和边界

| 术语 | 英文 | 职责 | 不包含的职责 |
| --- | --- | --- | --- |
| 路由源码登记 | Route source inventory | 记录 Axum `.route()` 声明的文件、行号和原始声明文本 | 不执行认证、授权或路由分派 |
| 路由挂载组 | Route mount group | 表示路由构造函数所在的组，供后续策略分类使用 | 不授予访问权限 |
| 运行时授权 | Runtime authorization | 根据令牌、角色、权限和租户上下文决定请求是否允许 | 不由源码登记测试替代 |

## 当前切片

`docs/design/fixtures/K4_ROUTE_SOURCE_INVENTORY.json` 登记当前
`src/startup.rs` 和 `src/routes/*.rs` 中的 306 个 Axum `.route()` 源码声明。每条记录包含
`source_path`、`line_number` 和 `declaration_text`。测试会扫描相同的源码目录，并检查登记数量、
文件、行号、原始声明文本和源码登记唯一性。

## Rust 验收

```text
cargo fmt --all
cargo test --locked --test k4_route_source_inventory -- --nocapture
cargo check --locked --test k4_route_source_inventory
```

当前结果为 2/2 测试通过，格式检查、编译检查和 `git diff --check` 通过。

## 证据边界

本切片只证明源码登记与当前文件一致。它不证明以下内容已经完成：

- 稳定 `operation_id` 和完整访问类型分类。
- 真实权限映射、默认拒绝和公共协议路由负例。
- 跨 Tenant、跨应用、跨对象和跨功能访问控制。
- BOLA/BFLA、角色继承完整运行时接入、临时授权、职责分离、委派和最后管理员保护。
- 撤权并发、生产消费者兼容和外部运行环境验收。

K4 仍处于实施阶段。下一步需要把源码登记与可审查的策略分类和运行时授权回归连接起来，再按退出条件完成阶段验收。
