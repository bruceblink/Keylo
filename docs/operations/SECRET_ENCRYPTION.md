# 统一密文配置格式

本文档定义 Keylo 及周边服务统一使用的部署密文格式。它适用于数据库密码、Redis 密码、服务客户端密钥、管理客户端密钥等“配置密文 at rest”场景。

JWT 签名仍然使用 Keylo 的 RSA/JWKS 体系。RSA 公钥不用于配置密文加密，避免把身份认证密钥和部署 secret 管理混在一起。

## 标准格式

统一密文格式为：

```text
secret:v1:aes-256-gcm:<nonce_base64>:<ciphertext_base64>
```

约定：

- 算法：AES-256-GCM
- key：32 bytes，文件中保存为标准 base64
- nonce：12 bytes，每次加密随机生成
- tag：16 bytes GCM tag，追加在 ciphertext 末尾
- AAD：空
- 明文编码：UTF-8
- base64：标准 base64，不使用 urlsafe base64
- 文件读取：允许末尾换行，读取后 trim

## 为什么选择 AES-256-GCM

AES-256-GCM 是跨语言支持最好的认证加密方案之一：

- Rust：`aes-gcm`
- Python：`cryptography`
- Java：JDK `Cipher.getInstance("AES/GCM/NoPadding")`
- .NET：`System.Security.Cryptography.AesGcm`
- C++：OpenSSL/BoringSSL/LibreSSL、Botan、Crypto++

它同时提供机密性和完整性校验。相比 RSA，它更适合加密部署配置；相比 AES-ECB，它不会暴露重复明文模式。

## 生成密钥和密文

推荐统一使用仓库内 Python 工具生成。当前 `scripts/secret_tool.py` 已合并 Keylo 与 docker-compose-all 使用到的密钥生成能力，统一入口如下：

```bash
python -m pip install cryptography
python scripts/secret_tool.py --help
```

常用子命令：

- `generate-deployment`：生成 Keylo 迁移身份数据库密码密文、数据库解密 key、`keylo_runtime` 密码密文和初始化用明文、Redis ACL、Redis 密码密文和 Redis 密码解密 key。
- `generate-redis`：只生成 Keylo Redis ACL、Redis 密码密文和 Redis 密码解密 key。
- `generate-keylo-deployment`、`generate-keylo-redis`：与上面两个 Keylo 命令等价，命名上与 Keystone 命令保持区分。
- `generate-rsa`：生成 RSA 密钥对；默认 PEM 文件格式，适用于 Keylo JWT 签名。
- `generate-jwt-secret`：生成对称 JWT secret，供仍使用共享 secret 的周边服务使用。
- `generate-keystone-deployment`：生成 docker-compose-all / Keystone 部署所需的数据库与 Redis 密钥文件。
- `generate-key`、`encrypt`、`decrypt`、`encrypt-file-and-remove`：低阶 AES key、加密、解密和明文清理操作。

Keylo 和 Keystone 的 Redis secret 使用方式保持一致：Redis 服务读取 `.redis.acl`，应用读取 `.redis_password.enc` 和 `.redis_password.key`，密文内容都是 Redis 密码本身，不是完整 Redis URL。

Keylo 部署推荐一条命令生成：

```bash
python scripts/secret_tool.py generate-deployment
```

默认行为：

- 如果 `.secrets/.database_password` 存在且内容非空，使用其中的自定义明文密码。
- 如果 `.secrets/.database_password` 不存在或为空，生成包含字母、数字和特殊字符的随机密码。
- 生成 `.secrets/.database_password.key`、`.secrets/.database_password.enc`、`.secrets/.redis.acl`、`.secrets/.redis_password.enc` 和 `.secrets/.redis_password.key`。
- 默认删除 `.secrets/.database_password`，避免明文密码长期留在磁盘。
- 生成 `.secrets/.database_runtime_password`、`.secrets/.database_runtime_password.key` 和 `.secrets/.database_runtime_password.enc`。运行身份明文只供 PostgreSQL 新数据卷的 init 脚本创建角色使用，因此在可能重新创建数据卷前必须保留并保护该文件。

注意：如果使用仓库内置 PostgreSQL 容器首次初始化数据库，PostgreSQL 仍需要读取 `.secrets/.database_password`。这种场景使用：

```bash
python scripts/secret_tool.py generate-deployment --keep-database-plain
```

确认数据库初始化成功后再删除 `.secrets/.database_password`。外部数据库或已初始化数据库可以直接使用默认命令，让脚本生成迁移身份密文；只有确认不会再创建新的内置 PostgreSQL 数据卷后，才可以删除 `.database_runtime_password` 明文。

也可以直接加密命令行文本：

```bash
python scripts/secret_tool.py encrypt \
  --text "your-secret" \
  --key-file .secrets/.database_password.key \
  --out .secrets/.your_secret.enc
```

需要保留明文文件时，可以使用低阶命令：

```bash
python scripts/secret_tool.py generate-key --out .secrets/.database_password.key
python scripts/secret_tool.py encrypt \
  --text-file .secrets/.database_password \
  --key-file .secrets/.database_password.key \
  --out .secrets/.database_password.enc
```

如果需要验证密文和 key 是否匹配，可以直接解密到终端：

```bash
python scripts/secret_tool.py decrypt \
  --text-file .secrets/.database_password.enc \
  --key-file .secrets/.database_password.key
```

也可以把解密结果写到临时文件，便于和预期明文比对：

```bash
python scripts/secret_tool.py decrypt \
  --text-file .secrets/.database_password.enc \
  --key-file .secrets/.database_password.key \
  --out .secrets/.database_password.plain
```

验证完成后不要长期保留解出的明文文件。

## Redis 密码与 ACL

Redis 有两个配置面：

- Redis 服务启动读取 `.secrets/.redis.acl`，其中只保存密码 SHA-256 hash。
- Keylo 启动读取 `.secrets/.redis_password.enc` 和 `.secrets/.redis_password.key`，在内存中解密出 Redis 密码；Redis host/port/database 通过普通环境变量配置。
- 生成的 ACL 会显式允许 `INFO` 命令，即包含 `+info`，用于健康检查、客户端库或运维探测读取 Redis 基础状态。

推荐使用专用命令生成，过程中不会把明文 Redis 密码写入文件：

```bash
python scripts/secret_tool.py generate-redis
```

默认生成：

```text
.secrets/.redis.acl
.secrets/.redis_password.enc
.secrets/.redis_password.key
```

`.redis.acl` 形如：

```text
user default off
user keylo on #<sha256-password-hex> ~keylo:* +@read +@write +@connection +info
```

本地开发时如果 Keylo 运行在宿主机、Redis 通过 `docker-compose.dev.yml` 绑定到 `127.0.0.1:63790`，直接配置 host/port：

```env
REDIS_HOST=127.0.0.1
REDIS_PORT=63790
REDIS_USERNAME=keylo
REDIS_PASSWORD_ENC_FILE=./.secrets/.redis_password.enc
REDIS_PASSWORD_KEY_FILE=./.secrets/.redis_password.key
```

生产环境不要配置 `REDIS_URL` 或 `REDIS_URL_FILE`。它们属于明文来源，只保留给非生产排障和临时调试。

## SMTP 账户邮件投递

账户邮箱验证和密码重置通过 `MailProvider` 发送文本邮件。默认配置为
`MAIL_PROVIDER=disabled`，不会发送邮件；启用真实投递时配置 `smtp`：

```env
MAIL_PROVIDER=smtp
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_TLS_MODE=starttls
SMTP_FROM=Keylo <no-reply@example.com>
SMTP_USERNAME=keylo@example.com
SMTP_PASSWORD_ENC_FILE=./.secrets/.smtp_password.enc
SMTP_PASSWORD_KEY_FILE=./.secrets/.smtp_password.key
SMTP_TIMEOUT_SECONDS=10
```

`SMTP_TLS_MODE` 支持 `starttls`、`tls` 和 `plain`。`plain` 仅允许开发和测试环境，
生产环境必须使用 TLS；生产环境的认证密码必须来自 `SMTP_PASSWORD_ENC` 或
`SMTP_PASSWORD_ENC_FILE`，不能使用 `SMTP_PASSWORD` 或 `SMTP_PASSWORD_FILE`。
服务启动时只把解密后的密码保留在进程内存，日志、配置调试输出和投递错误都不会包含密码、
邮件正文或 SMTP 原始错误。

可以使用统一 AES-256-GCM 格式生成 SMTP 密文并移除明文文件：

```bash
mkdir -p .secrets
python scripts/secret_tool.py generate-key --out .secrets/.smtp_password.key
python scripts/secret_tool.py encrypt-file-and-remove \
  --text-file .secrets/.smtp_password \
  --key-file .secrets/.smtp_password.key \
  --out .secrets/.smtp_password.enc
```

使用仓库 Compose 服务时，可以在设置 `SMTP_HOST`、`SMTP_FROM` 和
`SMTP_USERNAME` 后，通过可选覆盖文件挂载这两个密文文件：

```bash
docker compose -f docker-compose.yml -f docker-compose.smtp.yml up -d
```

覆盖文件不会修改默认的禁用邮件配置；它要求 `.secrets/.smtp_password.enc` 和
`.secrets/.smtp_password.key` 已存在，并将它们只读挂载到 Keylo 容器。

账户安全流程只尝试一次投递，不在邮件适配器内部重试。若 SMTP 投递失败，刚生成的一次性
验证或密码重置令牌会立即撤销，接口仍返回不暴露账户存在性的通用结果。

服务的 `/metrics` endpoint 会暴露固定基数的 `keylo_mail_deliveries_total` counter，
其 `outcome` 只使用 `success`、`invalid_message`、`not_configured`、`timeout`、
`temporarily_unavailable` 和 `rejected` 六个值。指标不包含收件人、用户标识、令牌、
邮件正文或 SMTP 原始回复；应使用这些结果判断投递故障类别，再结合脱敏服务日志执行恢复。

SMTP 配置在启动阶段检查。配置错误日志只包含稳定的 `error_category` 和 `next_action`；
运行时投递日志将超时、TLS/证书、网络、暂时不可用和永久拒绝分别分类，不能从日志中看到
SMTP 凭据、原始回复、收件人或邮件内容。修复配置、证书或网络后重启服务，未引入自动重试。

完整的轮换、证书更新、故障恢复和本机 Docker 验收步骤见
[SMTP 账户邮件运维](SMTP_OPERATIONS.md)。

## RSA 与 JWT Secret

Keylo 使用 RS256，推荐生成 PEM 文件：

```bash
python scripts/secret_tool.py generate-rsa
```

默认写入：

```text
keys/private.pem
keys/public.pem
```

需要直接打印 PEM 内容时：

```bash
python scripts/secret_tool.py generate-rsa --stdout
```

需要给 Keystone 这类使用 base64 DER 环境变量的服务生成值时：

```bash
python scripts/secret_tool.py generate-rsa --format der-env
```

仍使用共享 secret 的周边服务可以生成随机 `TOKEN_SECRET`：

```bash
python scripts/secret_tool.py generate-jwt-secret
python scripts/secret_tool.py generate-jwt-secret --env-name KEYSTONE_TOKEN_SECRET
python scripts/secret_tool.py generate-jwt-secret --raw
```

## Keystone / docker-compose-all 密钥

如果在 docker-compose-all 部署中需要生成 Keystone 侧的共享数据库和 Redis 密钥，可以使用：

```bash
python scripts/secret_tool.py generate-keystone-deployment --secret-dir .secrets
```

该命令会生成：

```text
.secrets/.database_password.enc
.secrets/.database_password.key
.secrets/.redis.acl
.secrets/.redis_password.enc
.secrets/.redis_password.key
```

如果 `.secrets/.database_password` 或 `.secrets/.redis_password` 已存在且内容非空，脚本会使用已有明文生成密文；Redis 明文密码不会长期保留在磁盘。

Keystone Redis ACL 同样显式允许 `INFO` 命令，默认形如：

```text
user default off
user keystone on #<sha256-password-hex> ~* +@read +@write +@connection +@scripting +info
```

## 解密流程

所有语言的解密流程一致：

1. 读取密文并 trim。
2. 按 `:` 分割，校验前缀为 `secret:v1:aes-256-gcm`。
3. base64 解码 key，结果必须是 32 bytes。
4. base64 解码 nonce，结果必须是 12 bytes。
5. base64 解码 ciphertext，内容为 `ciphertext || tag`。
6. 使用 AES-256-GCM、空 AAD 解密。
7. 将明文按 UTF-8 转为字符串。

## Rust

Keylo 当前实现使用 `aes-gcm`：

```rust
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};

let cipher = Aes256Gcm::new_from_slice(&key_bytes)?;
let plaintext = cipher.decrypt(Nonce::from_slice(&nonce), ciphertext_and_tag.as_ref())?;
```

## Python

Python 使用 `cryptography`：

```python
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

plaintext = AESGCM(key_bytes).decrypt(nonce, ciphertext_and_tag, None)
```

## Java

Java 使用 JDK 内置 JCE：

```java
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
GCMParameterSpec spec = new GCMParameterSpec(128, nonce);
cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), spec);
byte[] plaintext = cipher.doFinal(ciphertextAndTag);
```

注意：`ciphertextAndTag` 是密文和 16-byte tag 拼在一起的完整字节数组。

## .NET

.NET 使用 `AesGcm`：

```csharp
using var aes = new AesGcm(keyBytes, 16);
byte[] ciphertext = ciphertextAndTag[..^16];
byte[] tag = ciphertextAndTag[^16..];
byte[] plaintext = new byte[ciphertext.Length];
aes.Decrypt(nonce, ciphertext, tag, plaintext);
```

## C++

C++ 推荐使用 OpenSSL 3.x EVP 接口：

```cpp
EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, nonce_len, nullptr);
EVP_DecryptInit_ex(ctx, nullptr, nullptr, key, nonce);
EVP_DecryptUpdate(ctx, plaintext, &out_len, ciphertext, ciphertext_len);
EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag);
int ok = EVP_DecryptFinal_ex(ctx, plaintext + out_len, &final_len);
```

其中 `ciphertext_base64` 解码后需要拆成两段：前面是 ciphertext，最后 16 bytes 是 tag。

## 运维建议

- 每个 secret 可以使用独立 key，也可以按部署域共享一个 key；高敏 secret 建议独立 key。
- key 文件权限建议为 `600`，只允许部署用户或容器运行用户读取。
- 密文文件可以进入部署工件，但 key 文件不应进入 Git 仓库。
- 轮换密码时，先用新明文重新生成密文，再同步更新目标系统中的实际密码。
- 不要把明文密码写入 `DATABASE_URL`、Compose 文件、Shell 历史或日志。
