# 私有 CA 续期、CRL 发布与可信机器代理运维说明

## 适用范围

本文说明 Keylo 的独立续期进程、CRL 发布进程和可信机器代理监听器。默认情况下，这些进程和监听器均不启用。启用前，操作员需要完成数据库迁移，配置可信来源和签发服务，并核验网络与文件权限。

续期 issuer 提供库接口和持久结果存储。当前测试使用独立 OpenSSL CA 子进程。生产签发服务需实现该接口，并完成独立部署和验收。生产 CA、密钥服务、实际代理部署和跨主机信任分发需要单独验收。Keylo 不接收 CA 私钥。本文中的配置不能证明生产环境已通过验收。

## 续期进程

使用专用进程命令 `keylo private-ca-renewal-worker`。普通 HTTP 进程不会启动续期任务。独立进程需要数据库连接和以下配置。

| 配置 | 作用 |
| --- | --- |
| `KEYLO_PRIVATE_CA_RENEWAL_WORKER_ENABLED` | 设置为 `true` 才启动。默认关闭。 |
| `KEYLO_PRIVATE_CA_RENEWAL_CSR_SOCKET` | CSR 来源的绝对 Unix socket 路径。 |
| `KEYLO_PRIVATE_CA_RENEWAL_CSR_UID` | 允许的 CSR 来源进程 UID。 |
| `KEYLO_PRIVATE_CA_RENEWAL_ISSUER_SOCKET` | 续期签发服务的绝对 Unix socket 路径。 |
| `KEYLO_PRIVATE_CA_RENEWAL_ISSUER_UID` | 允许的签发服务进程 UID。 |
| `KEYLO_PRIVATE_CA_RENEWAL_POLICY_FILE` | 操作员批准的策略 JSON 文件绝对路径。 |
| `KEYLO_PRIVATE_CA_RENEWAL_WORKER_ID` | 可选的进程标识。默认使用进程 PID。 |
| `KEYLO_PRIVATE_CA_RENEWAL_WORKER_POLL_INTERVAL_SECONDS` | 轮询间隔，默认 2 秒，范围 1 至 3600 秒。 |
| `KEYLO_PRIVATE_CA_RENEWAL_WORKER_LEASE_SECONDS` | 任务领取期限，默认 60 秒，范围 1 至 86400 秒。 |
| `KEYLO_PRIVATE_CA_RENEWAL_WORKER_SHUTDOWN_GRACE_SECONDS` | 关停等待时间，默认 5 秒，范围 1 至 60 秒。 |
| `KEYLO_PRIVATE_CA_RENEWAL_WINDOW_SECONDS` | 续期窗口，默认 3600 秒，范围 1 至 31536000 秒。 |
| `KEYLO_PRIVATE_CA_RENEWAL_SCAN_LIMIT` | 单次扫描上限，默认 100，范围 1 至 1000。 |

通过现有密钥管理方式提供 `DATABASE_URL` 及数据库密码。生产环境遵守现有数据库密码保护要求。不要把密码写入命令、仓库或日志。

策略文件是 JSON 数组。每项包含 `issuer_provider_id`、`profile_id`、`subject`、`max_validity_seconds`、`validity_seconds`、`expected_spiffe_uri` 和 `approved_extensions`。有效期不能超过策略上限，且必须大于续期窗口。`approved_extensions` 包含 `extensions`、`dns_names`、`ip_addresses`、`uri_sans`、`eku`、`key_usage` 和 `basic_constraints`。扩展项包含 `oid` 和 `critical`。基本约束可为空，非空时包含 `is_ca` 和 `path_len_constraint`。

文件最大为 64 KiB。文件必须由进程用户或 root 拥有，且组和其他用户不能写入。使用独立配置维护签发服务的策略和可信根。两端的策略摘要必须一致。只向所需进程开放 socket 目录和文件权限。来源和签发服务也应核验连接方身份。

### CSR 与签发结果恢复

CSR 来源必须为同一任务、源证书和范围稳定返回相同的原始 CSR 字节。即使公钥和主体相同，重新生成 CSR 也可能改变签名字节和摘要。来源应保存原始 CSR，并在重试时返回原值。私钥留在来源控制的安全存储中。

Keylo 在发送签发请求前保存领取记录。签发服务核验范围、根、策略和 CSR，并持久保存结果。请求发送后如发生超时、断线或进程退出，worker 只查询原请求的结果。没有确认结果时，操作员应核查签发服务的持久记录及 CA 审计。不要直接重新签发，也不要删除领取记录来强制重试。确认处理方案后按单独批准的恢复流程操作。

## issuer 与证书链

注册外部 issuer 时，在 `POST /v1/admin/private-ca/issuers` 的请求中提供 `trusted_root_sha256`。需要发布 CRL 时，还需提供 `issuing_ca_sha256`。两项均为证书 DER 的 64 位小写十六进制 SHA-256。签发 CA 摘要必须与可信根一起配置。通过独立可信渠道核对证书和摘要。

绑定后的摘要不可原地修改。旧记录没有绑定根或签发 CA 时，相关续期或 CRL 发布会拒绝使用。轮换时注册新 issuer，或另行批准并验证数据迁移。保留旧记录和审计。当前续期链核验要求根、签发 CA、叶证书三级。CRL 发布核验根直接签发的 CA 证书，并使用该 CA 的公钥核验 CRL。该范围支持上述三级证书链。更深的 CA 链需要单独设计和验收。

## CRL 发布

使用 `keylo private-ca-crl-worker`。设置 `KEYLO_PRIVATE_CA_CRL_WORKER_ENABLED=true` 启动专用进程。设置 `KEYLO_PRIVATE_CA_CRL_PUBLICATION_ENABLED=true` 才执行发布。还需配置 `DATABASE_URL`、绝对路径的 `KEYLO_PRIVATE_CA_CRL_SIGNER_SOCKET` 和 `KEYLO_PRIVATE_CA_CRL_SIGNER_UID`。

可选配置为 `KEYLO_PRIVATE_CA_CRL_WORKER_ID`、`KEYLO_PRIVATE_CA_CRL_WORKER_POLL_INTERVAL_SECONDS`、`KEYLO_PRIVATE_CA_CRL_WORKER_LEASE_SECONDS` 和 `KEYLO_PRIVATE_CA_CRL_WORKER_SHUTDOWN_GRACE_SECONDS`。进程只发布与当前撤销记录、根和签发 CA 匹配且仍有效的 CRL。签发服务保管私钥。Keylo 核验公开签名结果。

读取 `GET /v1/private-ca/trust-domains/{trust_domain_id}/issuers/{issuer_id}/crl`。成功响应的类型为 `application/pkix-crl`。没有发布记录时返回 404。记录过期、无法核验或服务不可用时可能返回 503。核查 worker 状态、issuer 摘要、签名服务和撤销记录。不要继续分发过期 CRL。

## 可信机器代理

设置 `KEYLO_MACHINE_PROXY_ENABLED=true` 启用独立监听器。配置 `KEYLO_MACHINE_PROXY_ADDR`、`KEYLO_MACHINE_PROXY_CERT_PATH`、`KEYLO_MACHINE_PROXY_KEY_PATH`、`KEYLO_MACHINE_PROXY_CA_PATH`、`KEYLO_MACHINE_PROXY_CLIENT_CA_PATH` 和 `KEYLO_MACHINE_PROXY_CERT_SHA256`。证书和密钥文件使用绝对路径。代理摘要为代理客户端证书 DER 的小写 SHA-256。

`CA_PATH` 指定 Keylo 核验代理 TLS 客户端证书所用的 CA。`CLIENT_CA_PATH` 指定 Keylo 核验转发客户端证书所用的 CA。代理证书还必须有有效的机器身份绑定。Keylo 每次请求核验代理证书和转发客户端身份。配置的代理具有全局代表权限，可代表信任范围内任一组织的已核验客户端。Keylo 不要求代理与客户端属于同一组织。因此，应限制代理的管理权限和网络访问。

代理必须先验证客户端 TLS 证书。清除外部请求中的全部 `Client-Cert` 和 `Client-Cert-Chain` 头，再用实际核验的证书生成符合 RFC 9440 的头。不得直接转发外部提供的证书头。Keylo 会独立核验证书链，并在处理业务请求前移除这些头。`TRUST_PROXY_HEADERS` 只涉及客户端 IP 识别，不能代替证书验证。

代理到 Keylo 的连接必须使用双向 TLS。限制私钥文件读取权限，只授权对应服务账户。使用受控的密钥分发和轮换流程。不要把私钥、证书头或请求凭据写入日志。轮换代理证书时，先核验新证书的有效绑定，再更新固定摘要并检查连接。撤销或禁用代理绑定后，后续请求应被拒绝。

## 本机验证与故障处理

续期测试使用真实 Unix socket、独立测试 CA 和 PostgreSQL。CRL 与代理测试需要隔离的 PostgreSQL 17 和 OpenSSL。运行前按测试目标要求配置测试数据库。可使用以下目标核查对应功能。

```sh
cargo test --locked --test private_ca_renewal_issuer
cargo test --locked --test private_ca_renewal_runtime_acceptance -- --ignored --test-threads=1
cargo test --locked --test private_ca_crl_publication -- --ignored --test-threads=1
cargo test --locked --test machine_trusted_proxy_acceptance -- --ignored --test-threads=1
```

测试通过后仍需对实际代理的头清理、证书分发、私钥保护、生产签发服务和故障恢复进行部署验收。停用 worker 时保留数据库记录、签发服务持久记录和审计。涉及迁移回退时，使用与目标二进制匹配且已验证的数据库备份。
