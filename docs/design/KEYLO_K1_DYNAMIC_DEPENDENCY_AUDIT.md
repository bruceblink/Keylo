# K1.1 动态依赖边界审计

状态：可重复的源码边界检查已实现；不代表 K1.1 阶段通过，不代表数据库角色权限或生产部署已验收。

## 1. 检查范围

`scripts/check_k1_dynamic_dependencies.py` 读取 Git 已跟踪文件，检查以下边界：

- Redis 直接访问只保留在配置、启动、readiness/setup、`AppState` 和旧 OAuth 测试入口的登记路径。
- 限流、登录锁定和 OAuth state 调用只能出现在已登记的入口和存储模块。
- `PostgresSecurityStateStore` 只能出现在候选适配器和隔离验收测试中，不能进入认证 handler、路由、启动或 `AppState` 运行路径。
- Redis、PostgreSQL、readiness 和 setup 的当前超时常量保持固定值。

检查器只输出路径、行号和固定分类，不输出源代码行或配置值。它不连接 Redis/PostgreSQL，不读取生产配置，不验证数据库角色权限，也不改变运行时。

## 2. 使用和 CI

在仓库根目录执行：

```sh
python3 scripts/check_k1_dynamic_dependencies.py
python3 -m unittest discover -s scripts -p test_check_k1_dynamic_dependencies.py -v
```

K1 合同证据工作流在相关源代码、配置、脚本和本审计文件变化时执行相同检查。失败表示新增路径或超时边界需要单独分类和评审；不能通过删除匹配内容来隐藏依赖。

## 3. 当前限制

- 检查器证明源码所有者和固定超时没有漂移，不证明 Redis 命令级故障、数据库权限、外部消费者或生产网络行为。
- `permission_evidence=false` 和 `postgres_runtime_enabled=false` 是固定输出，分别表示权限证据仍待真实环境核查、候选适配器保持未接入。
- K1.2 的 PostgreSQL 固定向量、故障、双进程和 HTTP 证据仍按 [K1.2 实现契约](KEYLO_K1_2_POSTGRES_SECURITY_STATE.md) 单独验收。
