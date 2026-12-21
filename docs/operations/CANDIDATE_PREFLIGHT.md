# 候选镜像前置检查

## 目的和边界

`scripts/check_candidate_preflight.py` 对 digest 固定的 Keylo 候选镜像执行隔离前置检查。检查包括：

- OCI index 只包含一个 `linux/amd64` 镜像，并包含 BuildKit attestation；
- 现有 disposable Production Compose 矩阵；
- 固定 `512m` 内存和 `1.0` CPU 的 standalone Compose 启动和健康检查；
- 20 次 `/healthz` 请求的本机延迟预算，`/readyz`、固定标签 metrics、匿名保护路由、无效 token 请求和响应敏感字段拒绝。

standalone Compose 使用 development mode、显式 in-memory fallback 和临时 loopback 端口。它只证明候选镜像在隔离容器中的启动、就绪和公开安全边界。该检查不是生产部署、生产数据迁移、跨节点性能或生产 SLA 验收。Production Compose 矩阵仍使用独立的临时项目和临时数据，完成后清理。

## 执行

镜像必须使用完整 SHA-256 digest，不接受 tag：

```bash
python3 scripts/check_candidate_preflight.py \
  --image ghcr.io/bruceblink/keylo@sha256:6396a7a5c95893b6369000491ce08ee5260d66ba659abea6312d1f09bdf033cb \
  --json /tmp/keylo-candidate-preflight.json
```

默认边界为启动等待 90 秒、Production Compose 矩阵 900 秒、20 次请求、单次请求 2 秒、p95 1000 毫秒和最大 2000 毫秒。失败只输出固定步骤和退出码，不输出 Compose 日志、响应体、凭据、路径或远端错误内容。

## 离线测试

```bash
python3 -m unittest scripts.test_candidate_preflight -v
python3 -m py_compile scripts/check_candidate_preflight.py scripts/test_candidate_preflight.py
```

离线测试不连接 Docker、GHCR、数据库或 Redis。真实候选检查的 JSON 报告应与镜像 digest、执行主机和运行时间一并保存。
