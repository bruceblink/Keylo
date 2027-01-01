# Provider 凭据密钥环与认证加密

## 1. 范围与状态

本切片依赖传统 OAuth Provider 元数据与凭据分离（PR #36），提供可测试的 Rust 密钥环与认证加密原语（src/provider_credentials.rs）以及显式密钥文件加载器（src/provider_keyring_file.rs）。可选启动配置快照、传统 OAuth Provider 加密持久化与显式历史迁移均已合并并通过独立 main CI。事务轮换 PR #41 已通过 PR CI、Rebase 合并及独立 main CI；密文跨轮换逻辑备份恢复已通过本地 PostgreSQL 18.3 和 PR #44 PostgreSQL 17 完整 CI 并合并，独立 main CI 已通过。OIDC upstream 与实际部署仍待验收。

传统 OAuth Provider 新存储格式及兼容边界见 [凭据加密持久化与升级边界](OAUTH_PROVIDER_CREDENTIAL_STORAGE.md)。本切片不表示历史凭据已加密，也未改变真实生产 ACL、数据库、Compose 或发布版本。禁止把测试材料用作生产密钥。

## 2. 密钥环配置版本 1

输入为 UTF-8 JSON 字节，最大 8192 字节。顶层对象仅允许 version（整数 1）、active_key_id（字符串）和 keys（数组）。每个数组元素仅允许 key_id 和 key 两个字符串字段。未知字段、重复 JSON 字段、缺失字段及不合法类型均拒绝。

- key_id 必须为 1–32 个 ASCII 小写字母、数字、连字符或下划线。
- key 使用 RFC 4648 Base64URL 无填充的规范编码，解码后恰为 32 字节。
- 密钥数量为 1–8。禁止重复 key_id、禁止同一密钥材料使用不同标识。
- active_key_id 必须明确指向其中一个密钥。禁止隐式选择、自动生成或回退到 JWT、MFA 或配置加密密钥。

文件来源及启动策略见第 7 节。生产密钥分发、真实数据迁移及密文备份恢复仍待独立验收；本版本不承诺内存零化。

## 3. 加密信封版本 1

文本格式为：

    provider-secret:v1:<key_id>:<nonce>:<ciphertext_and_tag>

使用 AES-256-GCM，nonce 为 OS 随机源生成的 12 字节值。随机源失败时停止加密。密文包含 16 字节认证标签。nonce 与密文均采用规范 Base64URL 无填充编码。信封最大 5600 字节；明文为 UTF-8，最大 4096 字节，允许空字符串以保持已有存储语义。

AAD（附加认证数据）为以下四个字段按顺序拼接，每个字段由 4 字节无符号大端长度及原始字节组成：

1. 固定 ASCII 字节 keylo/provider-client-secret/v1。
2. 域标识 legacy-oauth 或 oidc-upstream。
3. 不可变 Provider ID 的原始 UTF-8 字节（1–256 字节，无控制字符）。
4. 信封中的 key_id 的 ASCII 字节。

长度按字节计，不做 Unicode 归一化或大小写转换。认证绑定域、Provider ID、格式及密钥标识；重命名 Provider 不改变不可变 ID。不能跨 Provider、跨域或重新标记 key_id 使用旧密文。

加密只使用活动密钥；解密只使用信封指定的已配置密钥。未知或已退役密钥、非法信封、未知格式版本、非规范编码、认证失败、非 UTF-8 明文均拒绝。不得按其他密钥重试，不得把失败信封解释为明文。错误与 Debug 不回显密钥、明文或解析器原始输入。

随机 nonce 不等于数学上的全局唯一；实际上线前需评估每把密钥的加密次数、生命周期及轮换策略。

## 4. 固定测试向量（仅测试）

由 Python cryptography AESGCM 独立生成，测试密钥为字节 0 到 31，nonce 为字节 0 到 11。

- 域：legacy-oauth
- Provider ID：fixture-provider
- key_id：key-a
- 明文：synthetic-vector-secret
- 预期信封：

      provider-secret:v1:key-a:AAECAwQFBgcICQoL:NHu4b62AtnLubOHu0p0XH66l4leCHiuN-EVyLkf14ZtGqsjXTXfF

Rust 测试必须能认证解密该固定信封。随机 nonce 的加密路径不要求重复生成相同密文。

## 5. 轮换边界

配置可同时保留旧解密密钥并指定新活动密钥。新写入只使用新活动密钥。旧信封只有在显式保留原 key_id 及其密钥材料时才能解密。

密钥退役前必须先验证在用数据、备份、恢复点及回滚要求；后续迁移切片须设计独立格式标记、事务性迁移、审计、停机或兼容策略以及恢复验证。禁止复用旧 key_id 表示新密钥，禁止无条件自动退役。

[显式历史凭据事务迁移](OAUTH_PROVIDER_CREDENTIAL_MIGRATION.md) 已验收合并。当前 [事务轮换](OAUTH_PROVIDER_CREDENTIAL_ROTATION.md) 复用维护边界，只允许完成迁移的加密库进行认证重加密；不提供自动密钥生成、文件修改或删除。密文跨轮换逻辑备份恢复已完成代码验收；生产启用与旧密钥退役仍是独立门禁。

## 6. 验收

- 严格配置解析及错误脱敏。
- 独立固定 AES-GCM 测试向量。
- UTF-8、空值、长度边界及随机 nonce。
- 篡改、跨 Provider、跨域、错误 key_id、错误密钥、明文回退拒绝。
- 显式密钥保留、新活动密钥写入及退役拒绝。

密钥环 [PR #37](https://github.com/bruceblink/Keylo/pull/37)、安全文件加载 [PR #38](https://github.com/bruceblink/Keylo/pull/38)、加密持久化 [PR #39](https://github.com/bruceblink/Keylo/pull/39) 及历史事务迁移 [PR #40](https://github.com/bruceblink/Keylo/pull/40) 均已合并且独立 main CI 通过。最终基线 5f82af62c2e33d6273b8a8c29f8287f63c867950。轮换候选仍须独立 PR 与 main CI。不宣称真实历史凭据已完成加密。

## 7. 受保护文件与启动策略

- 可选环境变量 PROVIDER_CREDENTIAL_KEYRING_FILE 仅指定绝对文件路径。不读取内联密钥，不查找默认文件，不自动生成密钥，不回退 JWT/MFA 或其他配置加密密钥。变量缺失且数据库加密策略尚未启用时维持兼容行为；显式空值、无效路径、不可读文件、非法 JSON 或安全检查失败时终止正常服务启动。
- Unix 实现从根目录描述符出发逐级打开路径；拒绝父目录遍历及任何路径组成部分的符号链接。每个目录必须由 root 或服务有效 UID 拥有，不允许组或其他用户写入；仅允许 root 所有的 sticky 共享目录作为例外，每个后续目录与文件仍独立验证。要求受信任的本地文件系统及 root/服务 UID 为可信管理主体；不承诺抵御具有这些权限的恶意进程、恶意文件系统或任意挂载变更。
- 仅接受 regular file，所有者为 root 或服务有效 UID，实际打开权限必须允许服务读取，POSIX 模式严格为 0400 或 0600，硬链接数为 1。文件大小最大 8192 字节，读取也限制为上限加 1。拒绝 FIFO、目录、设备等特殊文件；读取使用已验证的文件描述符，前后核查文件属性与时间戳，拒绝可检测的原地修改。POSIX mode 检查不等同于跨平台 ACL、SELinux 或容器挂载策略审计。
- 正常服务入口先加载配置快照，再初始化 JWT、日志及数据库。Config 克隆共享同一 Arc 密钥环，不把路径、密钥内容或底层 I/O 异常放入错误/Debug。通过受保护的文件替换及重启才能采用新快照，不进行自动热加载。原地修改不受支持；描述符打开后的可信管理者替换可能仍读取旧文件快照，这不是跨进程轮换事务。
- 非 Unix 平台不支持配置该文件；未配置时不影响既有运行。Linux 实测；其他 Unix 平台、实际容器文件挂载模式与服务 UID 仍须验证。Kubernetes 常见符号链接投影和默认可公开读取的 secret mount 不符合本契约，不能直接使用。部署时须另行审查以普通受保护文件提供密钥的方式。
- --version 和健康探针保持轻量，不加载密钥文件或启动服务。首次成功写入密文或显式历史迁移可启用持久化加密要求。之后缺失密钥环将拒绝数据库支持的初始化。加载有效文件不会批量迁移历史凭据。OIDC upstream 凭据使用独立的存储和密钥边界，不由此密钥环管理。

新增直接 Unix 依赖 libc 0.2.191，使用 Cargo.lock 中已经锁定的同一版本；无第三方依赖版本升级。必要 unsafe 仅用于 POSIX 描述符和文件属性系统调用。新增原生文件权限、链接、容量、格式和快照测试，以及真实二进制的启动失败/版本探针回归。
