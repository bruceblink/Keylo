# K1 动态依赖审计

本文保留 K1 阶段的审计边界。历史 Python 源码检查器和对应的工作流步骤已退役。旧检查器只输出路径、行号和分类，不连接数据库，也不验证运行角色权限。

## 当前实现

PostgreSQL 保存限流、登录锁定和 OAuth 一次性事务。运行时通过 `AppState` 使用数据库存储。连接同一数据库的实例须配置相同的 `SECURITY_STATE_NAMESPACE`，默认值为 `keylo`。

安全状态的连接获取、语句执行和锁等待预算见 [超时预算](KEYLO_K1_TIMEOUT_BUDGET.md)。运行角色权限和迁移顺序见 [部署角色边界](KEYLO_K1_DEPLOYMENT_ROLE_BOUNDARY.md)。实际配置见[环境变量](../reference/ENVIRONMENT_VARIABLES.md)。

## 验证边界

`cargo test --locked --test k1_timeout_budget` 检查固定的安全状态预算。该测试不连接生产数据库，不能证明目标环境的网络、权限或恢复行为。实际数据库和跨实例验收须使用隔离 PostgreSQL 服务。
