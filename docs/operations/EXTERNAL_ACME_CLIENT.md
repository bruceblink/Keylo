# 外部 ACME 公网 TLS 证书操作说明

## 适用范围

Keylo 提供独立运行的 `external-acme` 命令。命令使用 HTTP-01 向配置的 ACME 目录申请和续期公网网页证书。部署者负责 DNS、端口 80 和网页服务的 HTTP-01 文件路径。命令只输出经过验证的公开证书链。网页 TLS 私钥由原 TLS 服务管理，命令读取该服务提供的 DER CSR。

该命令默认不编译进 Keylo。Unix 部署可使用 `cargo build --locked --release --features external-acme --bin keylo`。构建镜像时传入 `--build-arg KEYLO_EXTERNAL_ACME=1`。`backend` 和 `bundled` 镜像均支持该参数。两个目标原有的前端打包方式保持不变。`Dockerfile-local` 使用相同参数。

普通 Keylo HTTP 服务不会读取 ACME 账户凭据或自动执行该命令。部署者使用独立服务账户运行命令，并由现有调度系统定期调用 `run`。账户目录、CSR 和证书输出目录应按职责分别授权。TLS 服务在确认新证书和私钥匹配后执行自己的加载流程。

## 配置

配置使用 JSON。以下路径均为示例。操作员应替换域名、目录和路径。

```json
{
  "directory_url": "https://acme.example.org/directory",
  "dns_names": ["www.example.org"],
  "state_dir": "/var/lib/keylo-acme/account",
  "webroot": "/srv/www/public",
  "csr_der": "/run/keylo-acme/request.der",
  "chain_pem": "/srv/tls-public/chain.pem",
  "directory_ca_pem": null,
  "issuer_ca_pem": null,
  "renew_before_seconds": 2592000
}
```

`directory_url` 必须使用 HTTPS。DNS 名称使用小写 ASCII，不能使用 IP 或通配符。CSR 的 DNS SAN 必须与配置完全一致。命令验证 CSR 签名并拒绝其他 SAN 类型和 CA 请求。配置路径使用绝对路径。状态目录、webroot、CSR 和证书输出必须相互分离。

状态目录必须事先建立，归运行账户所有，权限为 `0700`。命令将账户凭据、订单状态和锁文件存入该目录。账户凭据包含私钥。备份和访问权限应按私钥保护。账户注册响应不明时，保留登记密钥并使用同一密钥重新查询或登记。账户凭据成功持久保存后，命令会核对并删除多余的登记密钥副本。

部署者应事先创建 `webroot/.well-known/acme-challenge`，并让公网 HTTP 服务从该目录提供文件。运行账户需要写入权限。网页服务需要读取权限。该目录所在文件系统必须支持同目录硬链接和原子创建。创建失败时命令保留订单，不覆盖已有验证文件或证书。不要将状态目录或 CSR 放入 webroot。

`directory_ca_pem` 和 `issuer_ca_pem` 默认为 `null`。前者只用于验证 ACME 目录 HTTPS。后者只用于验证签发链。隔离测试 CA 可分别配置这两个文件。公有 CA 使用默认信任根。命令核验证书链、有效期、服务器用途、DNS SAN 和 CSR 公钥。输出文件仅包含公开证书。

## 注册与运行

先核查 CA 的服务条款，再执行一次注册。配置文件应由操作员控制。

```sh
keylo external-acme register /etc/keylo-acme/config.json --agree-terms
keylo external-acme run /etc/keylo-acme/config.json
```

`run` 在证书进入续期窗口后申请新订单。续期窗口必须短于 CA 实际签发的证书有效期。命令在窗口外核验证书并保留当前输出。公开链文件丢失时，命令在窗口外从原订单恢复有效链。在续期窗口内或证书过期后，命令为已完成的订单创建续期订单。CSR 在待处理订单期间必须保持不变。需要轮换叶密钥时，由 TLS 服务先生成新密钥和对应 CSR，并按自己的流程管理旧证书和新密钥。

命令保存已核验链的到期时间。旧版完成状态缺少该时间时，命令先查询原订单，并按记录的签发时间核验原链、名称和 CSR 公钥。该历史核验只用于确定原订单的到期时间。原链过期时不会写入公开输出。原订单或历史信任无法核验时，命令保留状态并停止，操作员需核查 CA 记录。

命令先持久保存创建或签发阶段，再发送相应请求。网络超时或进程中断后，命令从已保存的订单查询结果。创建请求结果不明且没有订单 URL 时，命令停止。签发结果不明且订单仍为 `ready` 时，命令也会停止。操作员应先核查 CA 账户中的订单和签发记录，再按获准流程处理状态。不要删除状态来强制重试。链验证失败时保留原输出。文件替换后若目录同步失败，操作员需检查实际输出和订单状态。

HTTP-01 文件通过同目录临时文件完整发布。已有同名文件内容不同时，命令拒绝覆盖。订单完成后，命令只删除内容仍与本次记录一致的文件。中断后再次运行会继续使用原订单并清理已完成订单的文件。

## 本机验收

```sh
scripts/external_acme_client_acceptance.sh
```

脚本启动独立 Pebble、测试 DNS 和 Nginx。Nginx 从 CLI 写入的 webroot 提供 HTTP-01 文件。脚本使用合成 CSR 和测试根证书，检查首次签发、重复运行、订单恢复、错误配置、旧链保留和进入续期窗口后的新订单。测试资源和临时密钥在结束后清理。测试结果不证明公有 CA 凭据、域名运营或实际部署已验收。
