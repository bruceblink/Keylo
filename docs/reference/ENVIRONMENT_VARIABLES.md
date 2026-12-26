# Keylo 环境变量参考

以下是常用配置。完整配置以当前版本的 [环境变量示例](../../.env.example)、配置实现和[部署手册](../operations/DEPLOYMENT.md)为准。不要将真实凭据写入仓库。

| 变量 | 默认值 | 说明 |
| ------ | -------- | ------ |
| `JWT_ISSUER` | `keylo` | JWT 签发方 |
| `JWT_KEY_ID` | `keylo-rs256-1`（未配置时的初始回退值） | 显式设置时覆盖文件中的 active kid，仅用于固定密钥部署；不允许管理轮换 |
| `JWT_AUDIENCES` | `admin-backend,crawler` | 用户/管理 access token 可接受的 audience 白名单 |
| `JWT_PRIVATE_KEY_PATH` | `./keys/private.pem` | RSA 私钥文件路径 |
| `JWT_PUBLIC_KEY_PATH` | `./keys/public.pem` | RSA 公钥文件路径 |
| `JWT_PRIVATE_KEY_PEM` | `` | RSA 私钥 PEM 内容，可替代路径 |
| `JWT_PUBLIC_KEY_PEM` | `` | RSA 公钥 PEM 内容，可替代路径 |
| `JWT_KEY_ID_PATH` | `./keys/key-id` | 管理轮换时持久化当前 active `kid` 的文件路径 |
| `JWT_PASSIVE_PRIVATE_KEY_PATH` | `./keys/passive-private.pem` | 回滚用的 passive RSA 私钥文件路径，可选 |
| `JWT_PASSIVE_PUBLIC_KEY_PATH` | `./keys/passive-public.pem` | overlap 期间发布的 passive RSA 公钥文件路径，可选 |
| `JWT_PASSIVE_KEY_ID_PATH` | `./keys/passive-key-id` | passive `kid` 文件路径，可选 |
| `JWT_PASSIVE_KEY_EXPIRES_AT_PATH` | `./keys/passive-key-expires-at` | passive 绝对 Unix 到期时间文件路径；重启时缺失则不恢复 passive key |
| `JWT_PASSIVE_PRIVATE_KEY_PEM` | `` | passive 私钥 PEM 内容，可替代路径 |
| `JWT_PASSIVE_PUBLIC_KEY_PEM` | `` | passive 公钥 PEM 内容，可替代路径 |
| `JWT_PASSIVE_KEY_ID` | `` | passive `kid`，必须与 passive 公钥一起配置 |
| `JWT_KEY_OVERLAP_SECONDS` | `300` | 轮换后旧 key 保留为 passive 的秒数，范围 `1..2592000` |
| `DATABASE_URL` | `` | 数据库连接字符串（数据库模式必填） |
| `SERVER_ADDR` | `127.0.0.1`（容器镜像为 `0.0.0.0`） | 服务器监听地址 |
| `SERVER_PORT` | `2345` | 服务器监听端口 |
| `TLS_ENABLED` | `false` | 是否启用入站 TLS listener；启用时只接受 TLS 1.3 |
| `TLS_CERT_PATH` | `` | TLS 服务器证书 PEM 路径；启用 TLS 时必填 |
| `TLS_KEY_PATH` | `` | TLS 服务器私钥 PEM 路径；启用 TLS 时必填 |
| `TLS_PROTOCOL` | `tls1.3` | 入站 TLS 协议；当前只允许 TLS 1.3 |
| `TLS_ADDR` | `SERVER_ADDR` | TLS listener 地址覆盖；未设置时使用 `SERVER_ADDR` |
| `TLS_PORT` | `SERVER_PORT` | TLS listener 端口覆盖；未设置时使用 `SERVER_PORT` |
| `ENVIRONMENT` | `development` | 运行环境 |
| `TOKEN_EXPIRY_SECONDS` | `900` | Token 过期时间（秒） |
| `REFRESH_TOKEN_EXPIRY_SECONDS` | `2592000` | 刷新 Token 过期时间（秒） |
| `MAX_FAILED_LOGIN_ATTEMPTS` | `5` | 连续登录失败锁定阈值 |
| `LOGIN_LOCKOUT_SECONDS` | `300` | 登录锁定时长（秒） |
| `AUTH_RATE_LIMIT_WINDOW_SECONDS` | `60` | 登录限流窗口（秒） |
| `AUTH_RATE_LIMIT_MAX_REQUESTS` | `30` | 限流窗口内单主体最大请求数 |
| `AUTH_GLOBAL_RATE_LIMIT_MAX_REQUESTS` | `300` | 限流窗口内全局最大请求数 |
| `SESSION_POLICY` | `multi_session` | 浏览器会话独立执行此策略。两种单会话模式撤销该用户的旧浏览器会话 |
| `MFA_REQUIRE_FOR_ADMINS` | `false` | 是否对内部员工类平台管理员要求多因素认证。已启用 TOTP 的用户仍须验证 |
| `TRUST_PROXY_HEADERS` | `false` | 是否信任 `X-Forwarded-For` / `X-Real-IP`；关闭时使用连接 peer IP |
| `CORS_ALLOWED_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173` | 允许浏览器跨域携带凭证访问的 Origin 白名单，逗号分隔 |
| `KEYLO_INSTALLATION_CREDENTIAL` | 空 | Console 首次安装凭据。非空时优先于文件配置。与 `ENABLE_SUPER_ADMIN_BOOTSTRAP=true` 互斥。仅通过安全的部署环境提供 |
| `KEYLO_INSTALLATION_CREDENTIAL_FILE` | 空 | 安装凭据文件路径。环境变量未提供非空值时读取。文件不可读或内容为空时数据库启动检查失败。文件应仅允许服务账号读取 |
| `ADMIN_CLIENT_ID` | `cli-admin-root` | 管理员客户端 ID |
| `REDIS_HOST` | `redis` | Redis 主机名或 IP |
| `REDIS_PORT` | `6379` | Redis 端口 |
| `REDIS_USERNAME` | `keylo` | Redis ACL 用户名 |
| `REDIS_DATABASE` | `` | Redis database 编号（可选） |
| `REDIS_PASSWORD_ENC` | `` | AES-256-GCM 加密后的 Redis 密码；生产环境必须使用 |
| `REDIS_PASSWORD_ENC_FILE` | `./.secrets/.redis_password.enc` / `/run/secrets/.redis_password.enc` | Redis 密码密文文件路径 |
| `REDIS_PASSWORD_KEY` | `` | Redis 密码解密 key；建议改用文件路径 |
| `REDIS_PASSWORD_KEY_FILE` | `./.secrets/.redis_password.key` / `/run/secrets/.redis_password.key` | Redis 密码解密 key 文件路径 |
| `REDIS_URL` | `` | 明文 Redis 地址；仅用于非生产调试 |
| `REDIS_URL_FILE` | `` | 明文 Redis 地址文件；仅用于非生产调试 |
| `REDIS_KEY_PREFIX` | `keylo` | Redis key 前缀（多环境隔离） |
| `DB_POOL_SIZE` | `10` | 数据库连接池最大连接数 |
| `ALLOW_IN_MEMORY_FALLBACK` | `false` | 非生产环境是否允许数据库初始化失败后启动无数据库路由；默认关闭 |
| `AUDIT_LOG_RETENTION_DAYS` | `30` | 审计日志保留天数 |
| `SERVICE_TOKEN_EXPIRY_SECONDS` | `3600` | 服务 Token 过期时间（秒） |
| `ENABLE_SUPER_ADMIN_BOOTSTRAP` | `false` | 是否启用超级管理员首启引导。不能与 Console 安装凭据同时启用 |
| `SUPER_ADMIN_USERNAME` | `` | 超级管理员用户名（引导启用时） |
| `SUPER_ADMIN_EMAIL` | `` | 超级管理员邮箱（引导启用时） |
| `SUPER_ADMIN_PASSWORD` | `` | 超级管理员初始密码（引导启用时） |
| `RUST_LOG` | `keylo=debug,axum=info` | 日志级别；HTTP 访问日志由 `keylo::middleware::http_log` 输出 |
| `LOG_TO_FILE` | `true` | 是否同时写入文件日志 |
| `LOG_DIR` | `./logs` | 文件日志目录；Docker Compose 中为 `/app/logs` |
| `LOG_FILE_PREFIX` | `keylo` | 文件日志名前缀，按天滚动归档 |
| `HTTP_LOG_BODY_MAX_BYTES` | `8192` | HTTP 访问日志中请求/响应报文体的最大记录字节数；`0` 表示不记录报文体 |

HTTP 访问日志默认记录请求者 IP、请求方法、URI、HTTP 版本、响应状态码、耗时、请求头摘要、请求体和响应体。`Authorization`、Cookie、密码、secret、access token、refresh token 等敏感字段会在写入日志前脱敏；客户端 IP 默认使用 TCP peer IP，只有 `TRUST_PROXY_HEADERS=true` 时才信任 `X-Forwarded-For` / `X-Real-IP`。
