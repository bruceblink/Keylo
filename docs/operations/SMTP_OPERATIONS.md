# 账户邮件运维

本文说明 Keylo 账户邮箱验证和密码重置的邮件配置、轮换、故障恢复和本机验收边界。

## 术语

- **SMTP relay**：负责接受并转发 Keylo 账户邮件的邮件传输服务；它不负责生成或验证 Keylo 的一次性 token。
- **Mailpit**：本机 Docker 测试服务，用于检查 SMTP 消息是否真正到达；它不代表外部邮件供应商的 TLS、信誉或投递互操作性。
- **一次性 token 撤销**：SMTP 投递失败后，Keylo 将本次新建 token 标记为不可消费；Keylo 不在邮件适配器内自动重试。

## 生产配置

本人邮箱和密码恢复的开关默认为启用。邮件提供方默认为 `disabled`，未配置时不提供邮件恢复能力。
需要关闭账户邮件时设置 `ACCOUNT_EMAIL_ENABLED=false` 并重启。启动时须配置明确的 HTTPS
`OIDC_PUBLIC_ISSUER` 和可用的邮件提供方，才能提供账户邮件功能。
开发和测试环境可使用 `ALLOW_INSECURE_INTERNAL_HTTP` 开关访问本机回环 HTTP 地址。生产环境始终要求 HTTPS。浏览器访问公开地址的
`/account/email-verification`、`/account/password-reset` 页面，并将
`/api/v1`、`/v1/auth` 请求转发至 Keylo。核对允许的浏览器来源和 Cookie、CSRF 配置。
链接凭据放在 URL 片段中。页面须清除地址栏片段，禁止第三方脚本和引用来源泄露，用户明确确认后才提交。

关闭开关并重启所有实例可停止新申请及密码重置确认。回退前撤销未完成的待验证请求和邮件令牌，
保留已生效邮箱、凭据版本及会话撤销结果。回退到无法识别新字段和撤销规则的旧版本前，须停止相关写入，
核对数据兼容性。已签发的自包含 OIDC access token 由接收方按原期限处理。
密码变更立即使原生访问令牌失效，并撤销刷新会话、OIDC 浏览器会话和未消费授权码。

使用 SMTP 的生产环境须配置 `MAIL_PROVIDER=smtp`、`SMTP_TLS_MODE=starttls` 或 `tls`，
并将认证密码配置为 AES-256-GCM 密文来源：

```env
MAIL_PROVIDER=smtp
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_TLS_MODE=starttls
SMTP_FROM=Keylo <no-reply@example.com>
SMTP_USERNAME=keylo@example.com
SMTP_PASSWORD_ENC_FILE=/run/secrets/.smtp_password.enc
SMTP_PASSWORD_KEY_FILE=/run/secrets/.smtp_password.key
SMTP_TIMEOUT_SECONDS=10
```

服务启动时会检查主机、发送地址、端口、TLS 模式、超时和凭据成对关系。生产环境拒绝明文
`SMTP_PASSWORD`、`SMTP_PASSWORD_FILE` 和 `SMTP_TLS_MODE=plain`。配置错误会阻止启动，
避免服务在无法发送账户安全邮件时继续接受恢复请求。

### Resend HTTPS API

在 Resend 添加并验证事务邮件子域后，将发件地址设为该子域下的地址。参见
[域名说明](https://resend.com/docs/dashboard/domains/introduction)。Fly 候选配置使用以下参数。

```env
MAIL_PROVIDER=resend
RESEND_FROM=Keylo <no-reply@accounts.likanug.top>
RESEND_API_URL=https://api.resend.com/emails
```

通过获准的凭据渠道将 `RESEND_API_KEY` 设置为 Fly secret。Keylo 使用该值调用 Resend HTTPS API，
请求超时使用提供方默认值。`RESEND_API_URL` 为完整投递端点，生产环境须使用无凭据和查询参数的
HTTPS 地址。优先使用限制到发件域的发送权限。禁止在命令参数或日志中记录凭据值。
在 Resend 域名配置中关闭点击跟踪，避免验证和密码重置链接经过跟踪跳转。
在获准的测试环境完成真实收信和链接验收。生产部署期间保持维护模式，验收通过后开放服务。
轮换时通过获准的凭据渠道更新 `RESEND_API_KEY`，重启后核对投递，再撤销旧密钥。
此配置示例不代表已完成 Resend 投递验收。

## 密文轮换

1. 使用仓库内 `scripts/secret_tool.py` 为新密码生成或准备新的密文和解密 key，不把明文密码提交到仓库或写入日志。
2. 将新 `.smtp_password.enc` 和 `.smtp_password.key` 以只读 secret 挂载到服务使用的路径，并限制文件权限。
3. 保留旧密文直到新文件完成部署检查，然后重启 Keylo，使进程重新读取配置。
4. 检查启动日志只出现配置成功或稳定失败分类，再调用一次测试环境的账户邮件流程确认投递结果。
5. 确认所有实例完成切换后，按部署系统的 secret 清理流程移除旧密文和旧 key；不要删除仍被运行实例引用的文件。

Keylo 进程只在内存中持有解密后的 SMTP 密码。日志、metrics、审计详情和 SMTP 失败结果不得包含密码、收件人、用户标识、token、邮件正文或 relay 原始回复。

## 证书和超时

- `starttls` 和 `tls` 使用 `SMTP_HOST` 参与 relay 证书校验；证书更新时必须同时确认主机名、证书链和运行环境的 CA bundle。
- `SMTP_TIMEOUT_SECONDS` 必须为正数。先检查 DNS、网络策略和 relay 响应时间，再调整超时，不能用无限等待掩盖 relay 故障。
- TLS/证书失败、超时、网络不可用、临时不可用和永久拒绝会分别写入稳定的 `error_category` 与 `next_action` 字段；不会写入原始 SMTP 错误。

## 监控和故障恢复

`/metrics` 暴露固定基数的 `keylo_mail_deliveries_total`，`outcome` 只包含以下值：

| outcome | 含义 | 处理动作 |
| --- | --- | --- |
| `success` | relay 接受消息 | 观察正常投递和队列状态。 |
| `not_configured` | 邮件 provider 被禁用 | 检查 `MAIL_PROVIDER` 和部署环境是否符合预期。 |
| `timeout` | 单次投递超时 | 检查提供方延迟和网络路径。SMTP 另检查 `SMTP_TIMEOUT_SECONDS`。 |
| `temporarily_unavailable` | relay 暂时不可用或 TLS/证书握手失败 | 检查 relay 状态、主机名、证书链、CA bundle 和网络策略。 |
| `rejected` | relay 永久拒绝消息 | 检查发送地址、收件人策略、relay 授权和账号状态。 |
| `invalid_message` | 消息在 provider 边界校验失败 | 检查服务版本和调用方构造逻辑，不重放原 token。 |

投递失败后，邮箱验证或密码重置请求产生的 token 会立即撤销。恢复步骤是修复配置、证书或
relay 可用性后重新发起用户请求；系统不在适配器内自动重试，也不把未确认的消息加入 outbox。
公开密码恢复请求对未知账号、未取得恢复资格的账号和投递失败返回相同结果。后台同时处理的账户邮件任务上限为 16，
容量耗尽时不投递并记录告警。用户可稍后重新请求。安全通知失败不撤销已经提交的凭据变更。

## 本机 Docker 验收

Windows PowerShell 使用：

```powershell
.\scripts\run_tests.ps1
```

脚本使用 PostgreSQL `17-alpine` 和 `axllent/mailpit:v1.21.8`，默认端口为 PostgreSQL
`127.0.0.1:55432 -> 5432`、Mailpit SMTP `127.0.0.1:11025 -> 1025`、Mailpit API
`127.0.0.1:18025 -> 8025`。脚本会等待 readiness，运行 workspace、HTTP、账户和 SMTP
测试，并在结束时删除临时容器、匿名卷、端口映射和临时密钥目录。

恢复回归包括：

- Mailpit 容器重启后，使用同一个 provider 再次投递；
- SMTP 端口不可达时保持通用响应并撤销密码重置 token；
- SMTP 黑洞导致超时时保持通用响应并撤销密码重置 token；
- 无效 TLS 配置在启动配置阶段被拒绝。

本机 Mailpit 结果只证明 Keylo 与该测试服务的本地 SMTP 边界，不证明外部邮件供应商、真实证书、信誉策略或浏览器互操作性。

