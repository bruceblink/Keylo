# Provider 凭据密钥环与认证加密契约（开发候选）

## 1. 范围与状态

本切片依赖传统 OAuth Provider 元数据与凭据分离（PR #36），只提供可测试的 Rust 密钥环与认证加密原语，位于 src/provider_credentials.rs。它尚未接入服务启动、实际配置文件加载、OAuth/OIDC 数据库读写、迁移或部署。

当前数据库仍使用原有凭据存储格式。本切片不表示历史凭据已加密，也不改变生产 ACL、数据库、Compose 或发布版本。禁止把测试材料用作生产密钥。

## 2. 密钥环配置版本 1

输入为 UTF-8 JSON 字节，最大 8192 字节。顶层对象仅允许 version（整数 1）、active_key_id（字符串）和 keys（数组）。每个数组元素仅允许 key_id 和 key 两个字符串字段。未知字段、重复 JSON 字段、缺失字段及不合法类型均拒绝。

- key_id 必须为 1–32 个 ASCII 小写字母、数字、连字符或下划线。
- key 使用 RFC 4648 Base64URL 无填充的规范编码，解码后恰为 32 字节。
- 密钥数量为 1–8。禁止重复 key_id、禁止同一密钥材料使用不同标识。
- active_key_id 必须明确指向其中一个密钥。禁止隐式选择、自动生成或回退到 JWT、MFA 或配置加密密钥。

本契约只定义内存解析。后续必须单独实现受保护文件来源、权限与符号链接策略、稳定密钥分发、启动失败条件及恢复验证；本版本不承诺内存零化。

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

本切片不提供生产生成、轮换、删除或数据库迁移命令。实际写入加密与旧记录处置必须另行验收。

## 6. 验收

- 严格配置解析及错误脱敏。
- 独立固定 AES-GCM 测试向量。
- UTF-8、空值、长度边界及随机 nonce。
- 篡改、跨 Provider、跨域、错误 key_id、错误密钥、明文回退拒绝。
- 显式密钥保留、新活动密钥写入及退役拒绝。

在 R16 Provider 元数据候选的精确基础提交 ff1b703a1d5d3d3096697ea23fb990e2b7cd93c0 上开发。本地专项测试和 Rustfmt、严格 Clippy 通过后仍须独立 PR CI 与合并后 main CI。未接入生产密钥读取，不宣称已完成静态存储加密。
