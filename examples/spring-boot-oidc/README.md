# Keylo Spring Boot OIDC Relying Party

这是一个可运行的 Spring Boot OIDC relying party（RP）示例。Spring Security 从 Keylo 的 `issuer-uri` 执行 Discovery，以 Authorization Code + PKCE 完成登录，并使用 Discovery 公布的 JWKS 验证 ID Token。

## 前置条件

- JDK 21 或更高版本。项目已携带 Gradle Wrapper，首次运行会下载已固定的 Gradle 发行版。
- 在 Keylo 注册 confidential OIDC client，允许 `openid profile email`，回调地址登记为 `http://127.0.0.1:8080/login/oauth2/code/keylo`。
- 生产环境使用 HTTPS。内网 HTTP 只适用于浏览器、RP 和 Keylo 均处于完全受控网络且不暴露给不受信任网络的部署。

## 启动

在 macOS 或 Linux 的 zsh 中运行。使用 Keylo 公布的实际 issuer 地址。

~~~zsh
export KEYLO_ISSUER="http://localhost:5173"
export OIDC_CLIENT_ID="example-web"
read -rs 'OIDC_CLIENT_SECRET?Client secret: '
export OIDC_CLIENT_SECRET
sh ./gradlew bootRun
~~~

Windows 可通过安全凭据管理工具设置进程环境变量，再运行 ./gradlew.bat bootRun。不要把密钥写进命令历史、配置文件或日志。

访问 `http://127.0.0.1:8080` 会被 Spring 引导至标准 authorization endpoint。成功回调默认路径为 `/login/oauth2/code/keylo`；示例在 Spring 兑换 code 前额外精确校验 Keylo 返回的 `iss`，防止 authorization response mix-up。

公开客户端设置 `OIDC_CLIENT_AUTH_METHOD=none`，清除 `OIDC_CLIENT_SECRET`，并在向导中选择公开客户端。示例对两种类型都使用 S256 PKCE。反向代理终止 TLS 时，须覆盖客户端传入的转发头，并确保生成的回调与登记地址完全一致。

机密客户端轮换后，旧密钥立即失效。若未收到创建或轮换响应，先查询原操作回执和客户端配置，确认结果后再轮换。

## 验证

```powershell
.\gradlew.bat test
```

测试覆盖 callback `iss` 拒绝规则，以及两种客户端的 S256 请求和 verifier。完整浏览器验证需要运行中的 Keylo 与已登记客户端，并应检查成功登录、拒绝授权、错误 `state`/`nonce`/`iss` 和回调重放。
