# 本地运行候选检查

## 目的和边界

`scripts/check_runtime_candidate.py` 用于在本机隔离服务上执行有界的运行检查。它检查以下内容：

- `/healthz` 连续请求的延迟预算；
- `/readyz` 的稳定成功或未就绪响应；
- `/metrics` 的固定标签集合；
- 未认证访问保护路由的拒绝结果；
- 缺少凭据的 token 请求的拒绝结果；
- 响应中不出现数据库地址、Redis 地址、凭据字段和值或 Bearer 头。

脚本只接受 `localhost`、`127.0.0.1` 和 `::1`。它禁用环境代理，并且不会访问远程主机。默认检查 20 次健康请求，p95 延迟上限为 1000 ms，最大延迟上限为 2000 ms。这里的延迟预算是本机候选检查预算，不是生产 SLA，也不能证明生产容量、跨节点性能或外部网络行为。

## 执行

先启动一个本机候选服务。服务可以来自隔离 Compose 项目，也可以来自本机调试实例。然后执行：

```bash
python3 scripts/check_runtime_candidate.py \
  http://127.0.0.1:2345 \
  --requests 20 \
  --p95-ms 1000 \
  --max-ms 2000 \
  --json /tmp/keylo-runtime-candidate-report.json
```

成功输出只包含主机名、延迟摘要、HTTP 状态和安全检查结果。`--json` 使用独占创建方式写入文件。如果目标文件已存在，脚本失败，避免覆盖以前的证据。

如果服务仍处于首次 setup，`/readyz` 返回 503 也可以通过检查；脚本要求响应状态为 `error`，并继续验证其他公开边界。健康检查、固定基数 metrics、匿名保护路由和无凭据 token 请求必须通过。

## 离线测试

测试脚本只启动进程内的 loopback HTTP fixture，不连接 Docker、数据库、Redis、GitHub 或其他外部服务：

```bash
python3 scripts/test_runtime_candidate.py
python3 -m py_compile scripts/check_runtime_candidate.py scripts/test_runtime_candidate.py
```

这组测试验证 URL 范围限制、metrics 标签拒绝、延迟预算失败关闭和完整 probe 流程。它们不能替代真实隔离 Compose 检查；真实候选检查的输出应与镜像摘要、配置版本和运行环境一并保存。
