# 平台信任域与证书签发策略创建

平台管理员使用 Console 创建平台信任域和策略。请求不接受组织或租户字段。

- `POST /api/v1/platform/trust-domains` 接收 `{"name":"example.test"}`。名称去除首尾空格并转为 ASCII 小写。成功返回启用中的信任域。
- `POST /api/v1/platform/certificate-profiles` 接收 `trust_domain_id`、`name`、`version` 和 `profile_type`。版本使用正 BIGINT 十进制字符串。类型为 `server`、`client`、`machine` 或 `intermediate`。成功返回草稿详情。

两者返回 201 和强 ETag。创建要求对应读写权限、本人已绑定 TOTP，并使用现有二次验证流程。创建策略还要求信任域读取权限。重试时复用操作 ID 和正文。重名信任域、同域同名同版本策略或停用的父域返回 409。不存在的平台父域返回 404。

创建后的信任域名称和策略版本不可修改。维护策略时创建新版本，再使用状态接口激活。目录的 `q` 参数按名称查询，策略目录同时查询父域名称。目录支持状态筛选和分页。
