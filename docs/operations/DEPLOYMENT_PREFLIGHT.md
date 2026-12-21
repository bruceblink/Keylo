# 生产部署前检查

`scripts/check_deployment_preflight.py` 只检查发布输入、Compose 配置约定和部署文档。它不连接生产服务，不启动容器，不执行数据库迁移，也不改变密钥、数据卷或部署状态。

## 检查内容

- 镜像必须使用完整的小写 GHCR SHA-256 digest，不接受 `latest`、候选标签或源码构建镜像。
- `keylo` 只使用 `keylo_runtime`，`keylo-migrate` 只使用 `keylo_migrator`。迁移服务和运行服务的迁移开关、密码密文和健康依赖必须保持分离。
- Release overlay 必须清除两个服务的 `build`，并让两个服务使用同一个 `KEYLO_IMAGE` digest。
- Compose 只能通过 `config --quiet` 渲染检查。检查使用临时环境变量，不读取或打印生产凭据。
- 部署手册必须同时记录已验收 Tag、digest、备份/恢复要求和“生产部署未执行”边界。Release 规范必须要求生产部署单独验收。

## 执行

下面的命令只渲染 Compose 配置。它不会拉取镜像或启动服务：

```bash
python3 scripts/check_deployment_preflight.py \
  --tag v3.0.0-rc.2 \
  --image ghcr.io/bruceblink/keylo@sha256:6396a7a5c95893b6369000491ce08ee5260d66ba659abea6312d1f09bdf033cb \
  --json /tmp/keylo-deployment-preflight.json
```

通过结果只证明配置和发布输入满足当前文档约定。生产部署仍需独立授权、备份确认、维护窗口、真实 secret、真实角色权限、健康检查和回滚点核验。历史数据迁移、生产性能和安全验收也不能由该检查替代。

## 离线测试

```bash
python3 -m unittest scripts.test_deployment_preflight -v
python3 -m py_compile scripts/check_deployment_preflight.py scripts/test_deployment_preflight.py
```

