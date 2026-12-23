# T6.1-D 双域 federation 验收

本地验收使用固定版本 SPIRE 1.17.0 和两个独立 trust domain：`keylo.test` 与 `partner.test`。两个 SPIRE server 使用各自的临时 CA、数据库卷和 agent。bundle endpoint 只在本次隔离 Compose 网络内访问。

运行完整验收：

```sh
scripts/spire_federation_acceptance.sh
```

脚本会先验证同一 peer trust domain 的错误 endpoint SPIFFE ID 被拒绝，再建立双向 `https_spiffe` server relationship。注册 entry 中只有明确带有 `federatesWith` 的 workload 才能取得对端 bundle；脚本通过 Workload API 分别读取授权与未授权 workload 的 bundle。

撤销阶段先删除 `keylo.test` 到 `partner.test` 的 server relationship，并确认导入的 partner bundle 仍存在。然后脚本用 `bundle delete -mode dissociate` 删除该 bundle，并确认 workload entry 不再引用 `partner.test`、Workload API 也不再返回其 bundle。脚本把读取到的 bundle 和 SVID 写入临时目录，再运行真实 Keylo mTLS 验收。

Rust mTLS 验收使用带 `DNS:keylo.test` 的 A 域 server SVID，以及单独的 `local-client` A 域客户端 SVID。客户端 SVID 只含 SPIFFE URI SAN，符合 Keylo 对 mTLS 客户端证书的要求；Rustls 客户端仍按 `keylo.test` 校验服务器名称。

脚本为本次运行生成随机 Compose project 名称，并将 CA 私钥、join token、SVID 私钥、证书和 bundle 放在本目录下独立的临时 `.runtime` 目录。成功或失败时，脚本删除本次 Compose project、volumes 和临时文件。该验收只覆盖本机 Docker 与固定 SPIRE 镜像，不代表生产部署或跨主机 federation。
