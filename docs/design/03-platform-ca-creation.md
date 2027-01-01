# 平台信任域与证书签发策略管理

平台管理员通过 Console 查询、创建和管理平台信任域与证书签发策略。请求不接受组织或租户字段。
路径、字段和权限以[OpenAPI](keylo.openapi.json)为准。状态变更和审计规则见[管理 API 说明](01-keylo-console-api.md)。

- `POST /api/v1/platform/trust-domains` 接收 `{"name":"example.test"}`。名称去除首尾空格并转为 ASCII 小写。成功返回启用中的信任域。
- `POST /api/v1/platform/certificate-profiles` 接收 `trust_domain_id`、`name`、`version` 和 `profile_type`。版本使用正 BIGINT 十进制字符串。类型为 `server`、`client`、`machine` 或 `intermediate`。成功返回草稿详情。

两者返回 201 和强 ETag。创建要求对应读写权限、本人已绑定 TOTP，并使用现有二次验证流程。创建策略还要求信任域读取权限。重试时复用操作 ID 和正文。重名信任域、同域同名同版本策略或停用的父域返回 409。不存在的平台父域返回 404。

列表和详情分别检查读取权限。信任域停用和策略激活使用各自的状态接口，要求对应读写权限、TOTP、版本和操作 ID。
创建后的信任域名称和策略版本不可修改。维护策略时创建新版本，再使用状态接口激活。
目录支持状态筛选和分页。各目录的查询参数以 OpenAPI 为准。
