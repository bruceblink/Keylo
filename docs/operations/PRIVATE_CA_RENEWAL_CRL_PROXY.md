# 私有 CA 续期、CRL 与机器身份运维说明

## 适用范围

本文说明 Keylo 的独立续期进程、CRL 发布进程、原生机器监听器信任包刷新、机器证书撤销事件和可信机器代理。默认情况下，独立进程和可选监听功能均不启用。启用前，操作员需要完成数据库迁移，配置可信来源和签发服务，并核验网络与文件权限。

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

Keylo 在发送签发请求前保存领取记录。签发服务核验范围、根、策略和 CSR，并持久保存结果。请求发送后如发生超时、断线或进程退出，worker 只查询原请求的结果。没有确认结果时，操作员应核查签发服务的持久记录及 CA 审计。不要直接重新签发，也不要删除领取记录来强制重试。

### 查询续期告警与提交恢复任务

`GET /v1/admin/private-ca/renewals/alerts` 返回平台范围内已过期或即将到期、且没有撤销记录的证书。接口要求具名人类平台管理员和 `platform.private_ca.certificates.read` 权限。机器管理员不能使用该接口。人类管理员还需满足当前 MFA 配置的验证要求。

`within_seconds` 默认为 86400，范围为 1 至 31536000 秒。`limit` 默认为 100，范围为 1 至 1000。响应的 `data.items` 包含证书标识、范围、到期时间、`severity` 和最近的续期及恢复任务状态，不含证书内容。`severity` 为 `expired` 或 `expiring`。有下一页时，`data.next_cursor` 包含 `not_after` 和 `id`。将两项分别作为 `after_not_after` 和 `after_id` 一起提交。没有下一页时，`next_cursor` 为 null。分页时保持相同的窗口参数。

检查告警中的 `renewal_task_id`、`renewal_status` 和 `renewal_error_code`。对于失败且存在原签发领取记录的任务，具备 `platform.private_ca.certificates.write` 权限的人类平台管理员可调用 `POST /v1/admin/private-ca/renewals/{task_id}/recover`。请求体为 `{"request_id":"<UUID>"}`。使用同一个请求 ID 重试 HTTP 请求会返回同一个任务。新的恢复尝试使用新的请求 ID。响应中的 `data.task` 是调度任务摘要，`data.idempotent` 表示是否复用了已有任务。收到响应只表示任务已入队或已存在。通过告警和任务状态检查实际结果。

恢复任务只查询原签发结果。续期进程必须启用，并配置匹配的来源、签发服务和策略。原任务缺少可恢复的领取记录时，接口返回 409。查询结果为 unknown、notfound 或仍在处理时，恢复不会重新签发。先核查签发服务持久记录、原请求绑定和 CA 审计。确认原结果后再决定是否提交新的查询任务。源证书已撤销或过期时，即使查询到结果，Keylo 仍会在保存前核验并拒绝不符合条件的结果。

## issuer 与证书链

注册外部 issuer 时，在 `POST /v1/admin/private-ca/issuers` 的请求中提供 `trusted_root_sha256`。需要发布 CRL 时，还需提供 `issuing_ca_sha256`。两项均为证书 DER 的 64 位小写十六进制 SHA-256。签发 CA 摘要必须与可信根一起配置。通过独立可信渠道核对证书和摘要。

绑定后的摘要不可原地修改。旧记录没有绑定根或签发 CA 时，相关续期或 CRL 发布会拒绝使用。轮换时注册新 issuer，或另行批准并验证数据迁移。保留旧记录和审计。当前续期链核验要求根、签发 CA、叶证书三级。CRL 发布核验根直接签发的 CA 证书，并使用该 CA 的公钥核验 CRL。该范围支持上述三级证书链。更深的 CA 链需要单独设计和验收。

## CRL 发布

使用 `keylo private-ca-crl-worker`。设置 `KEYLO_PRIVATE_CA_CRL_WORKER_ENABLED=true` 启动专用进程。设置 `KEYLO_PRIVATE_CA_CRL_PUBLICATION_ENABLED=true` 才执行发布。还需配置 `DATABASE_URL`、绝对路径的 `KEYLO_PRIVATE_CA_CRL_SIGNER_SOCKET` 和 `KEYLO_PRIVATE_CA_CRL_SIGNER_UID`。

可选配置为 `KEYLO_PRIVATE_CA_CRL_WORKER_ID`、`KEYLO_PRIVATE_CA_CRL_WORKER_POLL_INTERVAL_SECONDS`、`KEYLO_PRIVATE_CA_CRL_WORKER_LEASE_SECONDS` 和 `KEYLO_PRIVATE_CA_CRL_WORKER_SHUTDOWN_GRACE_SECONDS`。进程只发布与当前撤销记录、根和签发 CA 匹配且仍有效的 CRL。签发服务保管私钥。Keylo 核验公开签名结果。

读取 `GET /v1/private-ca/trust-domains/{trust_domain_id}/issuers/{issuer_id}/crl`。成功响应的类型为 `application/pkix-crl`。没有发布记录时返回 404。记录过期、无法核验或服务不可用时可能返回 503。核查 worker 状态、issuer 摘要、签名服务和撤销记录。不要继续分发过期 CRL。

## 原生机器监听器的信任包刷新

原生 mTLS 监听器可从文件定期读取公开信任包。默认关闭。先配置 `MTLS_ENABLED=true`、`MTLS_CERT_PATH`、`MTLS_KEY_PATH`、`MTLS_ADDR` 和 `MTLS_PORT`，并确保数据库支持机器路由。然后设置以下变量。

| 配置 | 作用 |
| --- | --- |
| `KEYLO_MACHINE_TRUST_BUNDLE_WATCH_ENABLED` | 设置为 `true` 或 `1` 启用文件刷新。未设置、`false` 或 `0` 表示关闭。 |
| `KEYLO_MACHINE_TRUST_BUNDLE_PATH` | 公开 CA 证书 PEM 文件的绝对路径。启用刷新时用作初始客户端信任来源。 |
| `KEYLO_MACHINE_TRUST_BUNDLE_MANIFEST_PATH` | 版本清单 JSON 文件的绝对路径。必须与 PEM 路径不同。 |
| `KEYLO_MACHINE_TRUST_BUNDLE_POLL_SECONDS` | 轮询间隔。默认 5 秒，范围 1 至 3600 秒。 |

清单只接受 `version`、`scope`、`trust_domain`、`bundle_sha256` 和 `certificate_count`。`version` 为正整数。`bundle_sha256` 是 PEM 文件原始字节的 SHA-256。`certificate_count` 为包内证书数量。PEM 最大 512 KiB，清单最大 16 KiB。文件不能包含私钥或 CSR。只允许可信的分发程序写入文件和目录。操作员应通过独立可信渠道核对证书和摘要。

启动时必须能读取并核验文件。启用刷新时，无效的初始文件会阻止机器监听器启动。运行期间，刷新只接受范围和信任域不变、版本递增且摘要与数量匹配的文件。更新失败时保留上次有效配置，并记录警告。新配置用于后续 TLS 握手。已建立的连接不会因信任包刷新而自动关闭。发现持续警告时，核查文件权限、两份文件的版本和摘要，以及服务证书与私钥是否可读。修复后等待下一次轮询，并用测试客户端确认新链和已移除根的实际握手结果。

版本检查保存在进程内。重启后，监听器以启动时提供的有效文件建立初始版本。分发方必须保护文件和版本记录，防止重启时加载旧文件。轮换时先分发包含新旧根的版本，验证新链，再发布移除旧根的更高版本。跨主机分发和传播时间需在实际环境另行验证。

## 机器证书撤销事件

配置 PostgreSQL 后，Keylo HTTP 进程会启动撤销事件发布器。启用机器监听器或可信机器代理时，进程还会启动独立的 PostgreSQL 消费者。所有相关实例必须连接同一个数据库。

机器证书绑定从 `active` 变为 `revoked` 或 `disabled` 时，数据库在同一事务中记录事件。发布器在独立事务中写入 `machine_revocation_stream` 并标记 outbox 记录。发布事务按锁顺序分配重放序列，避免跳过较晚提交的绑定撤销。发布失败时，两项写入一起回滚，发布器会重试。各实例按自己的位置读取事件。消费者重连后继续读取，进程重启后从起点重放。撤销会关闭对应的空闲原生 TLS 连接，在途请求按排空期限处理。

数据库必须保留重放记录。当前实现没有自动清理机器撤销 stream 的功能。恢复数据库备份后，应核查撤销记录、各实例的消费状态和连接状态。不要手工修改发布标记或删除事件来强制重试。

出现发布或消费错误时，先检查 PostgreSQL 的可用性、运行角色的表和序列权限及全局范围访问，再检查各实例日志。发布器会重试未确认记录，消费者会重连。故障期间的传播时间没有固定上界。恢复后应核验各实例拒绝已撤销证书，并确认相关空闲连接已关闭。仅看到发布成功不能证明所有实例已处理事件。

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
cargo test --locked --test private_ca_renewal_operations_policy
cargo test --locked --test private_ca_crl_publication -- --ignored --test-threads=1
cargo test --locked --test machine_trusted_proxy_acceptance -- --ignored --test-threads=1
bash scripts/t7_machine_haproxy_acceptance.sh "$(git rev-parse HEAD)"
scripts/spire_rotation_stream_acceptance.sh
scripts/machine_revocation_outbox_acceptance.sh
```

续期告警和恢复的数据库验收使用 `cargo test --locked --test private_ca_renewal_runtime_acceptance -- --include-ignored --test-threads=1`，并提供隔离 PostgreSQL 17 的 `TEST_DATABASE_URL`。该地址不能包含查询参数或片段。信任刷新与撤销脚本需要本机 Docker。按脚本输出核查测试结果和资源清理。

HAProxy 可信机器代理专项使用本机 Docker、Rust、OpenSSL 和 Python。脚本使用指定 Keylo 提交构建后端镜像，在隔离环境中启动 PostgreSQL、Keylo 和 HAProxy 3.2。测试使用测试根直接签发的客户端证书和经过两级中间 CA 签发的客户端证书。代理核验客户端证书，清除外部证书头并写入实际证书链，再通过双向 TLS 连接 Keylo。Keylo 独立核验证书链。测试检查链完整时的身份、客户端链不完整时的拒绝、代理漏传链时的拒绝和绑定撤销后的访问结果。

测试配置的 Lua 脚本按 DER 长度分离 HAProxy 提供的证书，使用 HAProxy 的 Base64 转换生成 `Client-Cert-Chain`。证书验证由 HAProxy 和 Keylo 分别执行。测试代理关闭会话恢复，并拒绝使用恢复会话的请求。HAProxy 的链读取接口无法为恢复的会话提供证书链。跨主机网络、生产代理配置、其他代理的兼容性和生产证书分发需分别验收。结束后核查脚本报告的容器、卷、网络、临时镜像和证书目录清理结果。

测试通过后仍需对实际代理的头清理、证书分发、私钥保护、生产签发服务和故障恢复进行部署验收。停用 worker 时保留数据库记录、签发服务持久记录和审计。涉及迁移回退时，使用与目标二进制匹配且已验证的数据库备份。
