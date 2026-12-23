# Keylo T6.2 ACME 客户端互操作测试环境

本环境使用 Let's Encrypt 官方 Pebble 测试服务器和 `pebble-challtestsrv`。
两个镜像均固定为 `2.10.1`。本环境的适用范围是本机隔离的 ACME 客户端互操作。
`pebble-challtestsrv` 管理接口没有认证，只能在本机隔离测试中运行。

验收脚本为每次运行建立独立 Compose 项目。ACME、管理和 DNS 端口由 Docker
动态分配，并且只发布到 `127.0.0.1`。脚本从容器中复制 Pebble 测试根证书到
临时目录。客户端必须使用该根证书验证目录 TLS。脚本不关闭 TLS 校验。

测试只使用 `keylo-acme.test`。脚本先把该名称的 A 记录指向同一个 Compose
项目里的 `pebble-challtestsrv` 容器，再从本机 DNS 客户端核对结果。Pebble
使用该测试 DNS 服务，并通过 HTTP-01 向本地验证请求服务核对名称控制权。测试不会
连接公有 CA，不使用真实域名或生产凭据。

Rust 客户端使用开发依赖 `instant-acme 0.8.6`，启用 `hyper-rustls`、`ring`
和 `rcgen`。该依赖只用于测试，不进入 Keylo 生产依赖。测试在内存中生成
ACME 账户密钥和证书私钥，不把私钥写入文件或日志。验收核对账户注册、
HTTP-01 授权、订单完成、证书返回、DNS SAN 和签发链。客户端另用错误的
Pebble 签发根证书请求目录，并要求错误明确来自 TLS 证书验证。网络协议
流程设置总时限，避免测试无限等待。

Pebble 测试环境只证明本机 Rust ACME 客户端与测试 CA 的互操作。另一个验收脚本
会运行正常 `keylo` 进程，核对私有 ACME 的默认关闭、mode/TLS 启动限制、账户目录和
一次性 nonce。该服务当前只支持账户与 nonce 阶段。订单、名称授权、HTTP-01、CSR
校验、证书签发、续期和撤销仍待实现。

从仓库根目录运行：

```sh
bash -n scripts/acme_client_interop_acceptance.sh
docker compose -f tests/fixtures/acme/compose.yaml config --quiet
cargo test --locked --test acme_client_interop
scripts/acme_client_interop_acceptance.sh
scripts/private_acme_http_acceptance.sh
```
