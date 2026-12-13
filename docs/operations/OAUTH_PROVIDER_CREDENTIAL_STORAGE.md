# 传统 OAuth Provider 凭据加密持久化与升级边界（开发候选）

## 1. 适用范围

本切片仅覆盖传统 OAuth Provider 的 client secret。它依赖前置 Provider 元数据分离、独立密钥环与受保护文件加载。OIDC upstream 的 identity_sources.config 不在本次存储改造范围。

本切片属于解除原 RC1 发布冻结后的研发收敛阶段；[PR #39](https://github.com/bruceblink/Keylo/pull/39) 已通过四项 PR CI、Rebase 合并及独立 main CI。没有执行实际生产数据库迁移或读取真实凭据。

## 2. 数据结构与迁移

新增 SQLx 迁移 20261213160000_add_oauth_provider_credential_storage.sql：

- 原 oauth_providers.client_secret 重命名为 client_secret_value。原有 TEXT NOT NULL 属性保留，历史值不读取、不重新加密、不更新 updated_at。
- 新增 NOT NULL 字段 client_secret_format。既有记录标记为 plaintext-v0；之后取消默认值，要求写入方明确指定格式。
- 允许 plaintext-v0 和 aes-256-gcm-v1 两种格式。未知格式拒绝。
- 新增单行表 oauth_provider_credential_policy。encryption_required 初始为 false。
- 数据库触发器保护不可变 Provider ID、拒绝密文降级及启用后的新明文写入。禁止删除、截断策略表，或将已经启用的策略改回 false。数据库所有者仍可以修改结构或禁用触发器，不在该 DML 防护威胁模型之内。

凭据数据和格式在同一 INSERT/UPDATE 内写入。触发器使用策略行锁序列化凭据变更；启用策略和对应密文写入在同一个数据库事务中提交或回滚。数据库约束不负责 AES-GCM 认证；读取时仍须验证完整信封。

## 3. 配置及写入语义

使用 [Provider 凭据密钥环与认证加密契约](PROVIDER_CREDENTIAL_KEYRING.md) 定义的 PROVIDER_CREDENTIAL_KEYRING_FILE。

- 策略未启用且未配置密钥环：保持兼容模式，明确写入 plaintext-v0。此模式不提供 Provider 静态加密保护。
- 配置有效密钥环：新建 Provider 或显式替换 client_secret 时，加密后绑定数据库参数，写入 aes-256-gcm-v1。加密失败停止请求，不写入明文替代。
- 首次成功写入密文：encryption_required 同事务变为 true。配置密钥文件本身不改变策略；失败的写入不启用策略。
- 策略已启用：缺失密钥环时拒绝数据库支持的服务初始化及 Provider 创建、更新、凭据交换。即使所有密文记录已删除，也不会恢复兼容写入模式。
- 仅修改普通元数据、未提交 client_secret：保持原凭据内容及格式不变，仍按既有规则推进 updated_at。
- 显式替换某个历史 Provider 的 client_secret 会加密新值，不会自动解密或重新加密其他记录。

普通管理接口、授权签发和账号关联查询仍使用原有 11 字段 Provider 元数据，不返回密文或存储格式。内部公开 Rust create_oauth_provider、update_oauth_provider 的参数增加显式可选密钥环；调用方须同步。HTTP 请求与成功响应格式保持不变。

## 4. 凭据读取边界

只在已验证 OAuth 授权事务及回调结果后的授权码交换路径读取凭据。查询绑定 Provider ID、updated_at 和 active 条件，并在同一个语句快照读取持久化策略。

- 明确标记 plaintext-v0 的历史记录仍可在兼容期使用，即使内容看起来像加密信封，也不按前缀猜测格式。
- aes-256-gcm-v1 必须由密钥环认证解密，使用不可变 Provider ID 和 legacy-oauth 域绑定。未知/错误密钥、非法信封、认证失败一律拒绝。不得把失败的密文发送给上游或解释为明文。
- 策略行缺失或已启用但没有密钥环时拒绝读取。
- 读取时的配置版本校验不等于后续外部 HTTP 交换的分布式原子性。尚未承诺进程间热轮换或启动时逐条解密验证所有记录；错误但结构合法的密钥环可能在具体交换时被发现。

## 5. 升级、回退与数据保护

这是有意引入的 schema 不兼容变更。旧二进制引用原 client_secret 列的 SQL 将失败，不能使用旧版本读取新密文。停止旧运行时，核对完整数据库备份及 SQLx 迁移账本，在隔离环境按精确候选版本演练后才能部署；禁止混合版本滚动运行。

- 迁移仅建立格式与策略边界，不清理已有明文。
- 首次加密写入之前先配置稳定的密钥文件和独立密钥备份；密钥文件丢失不能通过重新生成同名密钥解决。
- 切换旧版本只能使用明确验证过的升级前恢复点、匹配的旧 schema、配置与密钥。不得为启动旧版重命名列、删除迁移账本或关闭策略触发器。评估恢复点之后写入损失。
- 旧备份、WAL、数据库日志及物理页面中的历史明文不因本切片自动消失。后续需单独设计历史迁移、事务性重加密、备份/恢复与密钥退役验收。禁止依据当前行数自动退役旧密钥。
- 现有业务数据库角色权限不作修改；实际生产角色、容器挂载、真实备份和恢复流程需要另外验证。本切片不是针对具有数据库所有者权限的恶意进程的完整防护。

## 6. 候选验收

在真实 PostgreSQL 17.12 的独立空数据库中通过 SQLx 正常执行 45 个历史迁移，写入合成旧 Provider 和账号关联，再执行新迁移。核验完整迁移账本、旧值及配置版本保留、旧字段读写失败。

新增显式专项 encrypted_provider_storage_upgrade_and_no_downgrade 覆盖：

- 首次加密写入失败后的策略回滚。
- 实际数据库锁竞争及并发明文写入拒绝。
- 加密创建与替换、元数据保持、错误/缺失密钥和损坏密文拒绝。
- 旧值保持、不可变 ID、格式/策略降级拒绝、删除最后一条密文后仍要求加密。
- 实际数据库支持的启动适配器拒绝缺失密钥环，认证管理 HTTP API 创建、替换、列表及详情保持原成功响应边界。

原显式 OAuth 元数据兼容专项仍执行。真实 HTTPS 登录、账户关联、Chromium 导航专项使用合成加密 Provider。原生只读盘点与合成备份恢复仍执行完整迁移链（现为 46 个 SQL 文件）。新增 CI 步骤通过既有隔离数据库生命周期执行器创建独立随机库，执行明确命名测试，并清理自有资源。必须待前置切片及本切片各自的 PR CI 和独立 main CI 后才能合并。

[历史凭据事务迁移](OAUTH_PROVIDER_CREDENTIAL_MIGRATION.md) 已随 PR #40 合并且独立 main CI 通过，不会自动执行。后续 [事务轮换](OAUTH_PROVIDER_CREDENTIAL_ROTATION.md) 已随 PR #41 合并并通过独立 main CI。真实生产迁移、生产恢复及旧二进制实际回退仍不在本轮验收范围。
