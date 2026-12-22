use serde::{Deserialize, Serialize};

/// 服务间鉴权的 JWT Claims（sub 格式为 "service:<service_id>"）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceClaims {
    /// Subject：服务身份，格式 "service:<service_id>"
    pub sub: String,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_type: Option<String>,

    /// Signed tenant boundary for an organization-scoped service token.
    /// Platform services omit this value; callers must never infer a tenant
    /// from a missing claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,

    /// Optional RFC 8705 confirmation data. The public service-token endpoint
    /// leaves this absent; the isolated machine mTLS token endpoint sets it to
    /// the verified leaf certificate thumbprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<CertificateConfirmation>,

    /// Issuer：签发方
    pub iss: String,

    /// Audience：目标服务（具体服务 ID 或 "*" 表示通配）
    pub aud: String,

    /// Scope：授权给该服务的权限集合
    pub scope: Vec<String>,

    /// Role：授权角色，固定为 service
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,

    /// Token 类型固定为 "service_access"
    pub token_type: String,

    /// 过期时间（unix timestamp）
    pub exp: i64,

    /// 签发时间（unix timestamp）
    pub iat: i64,

    /// JWT ID（用于审计与吊销）
    pub jti: String,
}

/// JOSE confirmation data for a certificate-bound service token.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct CertificateConfirmation {
    #[serde(rename = "x5t#S256")]
    pub x5t_s256: String,
}

/// 获取服务 Token 的请求体（Client Credentials Flow）
#[derive(Debug, Deserialize)]
pub struct ServiceTokenRequest {
    /// 服务 ID
    pub service_id: String,
    /// 服务密钥
    pub service_secret: String,
    /// 可选：请求的目标 audience（必须在 allowed_audiences 范围内）
    pub audience: Option<String>,
    /// 可选：请求的 scope 子集（必须在 allowed_scopes 范围内）
    pub scope: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ServiceTokenPolicy {
    pub allowed_scopes: Vec<String>,
    pub allowed_audiences: Vec<String>,
    pub introspection_allowed: bool,
    pub token_ttl_seconds: Option<i64>,
    /// Require a verified machine certificate for service-token issuance.
    pub certificate_auth_required: bool,
}

/// 服务 Token 响应
#[derive(Debug, Serialize)]
pub struct ServiceTokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: i64,
    pub scope: String,
}

impl ServiceTokenResponse {
    pub fn new(access_token: String, expires_in: i64, scopes: &[String]) -> Self {
        Self {
            access_token,
            token_type: "Bearer".to_string(),
            expires_in,
            scope: scopes.join(" "),
        }
    }
}

/// Token 内省请求
#[derive(Debug, Deserialize)]
pub struct IntrospectRequest {
    pub token: String,
}

/// Token 内省响应（遵循 RFC 7662）
#[derive(Debug, Serialize)]
pub struct IntrospectResponse {
    /// Token 是否有效
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnf: Option<CertificateConfirmation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
}

impl IntrospectResponse {
    pub fn inactive() -> Self {
        Self {
            active: false,
            sub: None,
            principal_id: None,
            principal_type: None,
            organization_id: None,
            cnf: None,
            scope: None,
            role: None,
            aud: None,
            exp: None,
            iat: None,
            jti: None,
            token_type: None,
        }
    }

    pub fn from_claims(claims: &ServiceClaims) -> Self {
        Self {
            active: true,
            sub: Some(claims.sub.clone()),
            principal_id: claims.principal_id.clone(),
            principal_type: claims.principal_type.clone(),
            organization_id: claims.organization_id.clone(),
            cnf: claims.cnf.clone(),
            scope: Some(claims.scope.join(" ")),
            role: claims.role.clone(),
            aud: Some(claims.aud.clone()),
            exp: Some(claims.exp),
            iat: Some(claims.iat),
            jti: Some(claims.jti.clone()),
            token_type: Some(claims.token_type.clone()),
        }
    }
}

/// 注册新服务的请求（管理接口）
#[derive(Debug, Deserialize)]
pub struct RegisterServiceRequest {
    pub service_id: String,
    pub service_secret: String,
    pub name: String,
    pub description: Option<String>,
    /// Optional tenant owner. When present, the client is organization-scoped
    /// and its service tokens carry this signed organization context.
    pub organization_id: Option<String>,
    /// 允许该服务申请的 scope 列表
    pub allowed_scopes: Vec<String>,
    /// 允许该服务访问的目标 audience 列表（"*" 表示不限）
    pub allowed_audiences: Vec<String>,
    /// 集成类型：internal、third_party、gateway、job 等，默认 internal
    pub integration_type: Option<String>,
    /// 是否允许该服务调用内省接口，默认 true
    pub introspection_allowed: Option<bool>,
    /// 该服务 token TTL（秒）。为空时使用全局 SERVICE_TOKEN_EXPIRY_SECONDS
    pub token_ttl_seconds: Option<i64>,
    /// 服务负责人
    pub owner: Option<String>,
    /// 服务联系信息
    pub contact: Option<String>,
    /// Require the certificate-bound machine token route and disable the
    /// public client-secret fallback for this service client.
    #[serde(default)]
    pub certificate_auth_required: bool,
}

/// Registration payload for an owner/admin creating a service in its active organization.
///
/// The route path supplies the organization boundary, so this payload
/// deliberately has no `organization_id` field for callers to override.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterOrganizationServiceRequest {
    pub service_id: String,
    pub service_secret: String,
    pub name: String,
    pub description: Option<String>,
    pub allowed_scopes: Vec<String>,
    pub allowed_audiences: Vec<String>,
    pub integration_type: Option<String>,
    pub token_ttl_seconds: Option<i64>,
    pub owner: Option<String>,
    pub contact: Option<String>,
    /// Require verified machine mTLS for service-token issuance.
    #[serde(default)]
    pub certificate_auth_required: bool,
}

/// 更新服务配置的请求（管理接口）
#[derive(Debug, Deserialize)]
pub struct UpdateServiceRequest {
    pub name: Option<String>,
    pub description: Option<String>,
    pub allowed_scopes: Option<Vec<String>>,
    pub allowed_audiences: Option<Vec<String>>,
    pub active: Option<bool>,
    pub integration_type: Option<String>,
    pub introspection_allowed: Option<bool>,
    pub token_ttl_seconds: Option<i64>,
    pub owner: Option<String>,
    pub contact: Option<String>,
    /// Change whether this service requires certificate-bound token issuance.
    pub certificate_auth_required: Option<bool>,
}

/// Mutable metadata accepted from an organization owner/admin.
///
/// Scope and introspection capability are intentionally absent: tenant service
/// clients have an immutable organization boundary and cannot inspect tokens.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateOrganizationServiceRequest {
    pub name: Option<String>,
    pub description: Option<String>,
    pub allowed_scopes: Option<Vec<String>>,
    pub allowed_audiences: Option<Vec<String>>,
    pub active: Option<bool>,
    pub integration_type: Option<String>,
    pub token_ttl_seconds: Option<i64>,
    pub owner: Option<String>,
    pub contact: Option<String>,
    /// Change whether this service requires certificate-bound token issuance.
    pub certificate_auth_required: Option<bool>,
}

/// 服务信息（管理接口响应）
#[derive(Debug, Serialize)]
pub struct ServiceInfo {
    pub service_id: String,
    pub name: String,
    pub description: Option<String>,
    /// Immutable boundary: `platform` or `organization`.
    pub scope_kind: String,
    /// Present only when `scope_kind` is `organization`.
    pub organization_id: Option<String>,
    pub allowed_scopes: Vec<String>,
    pub allowed_audiences: Vec<String>,
    pub active: bool,
    pub integration_type: String,
    pub introspection_allowed: bool,
    /// Whether public client-secret token fallback is disabled.
    pub certificate_auth_required: bool,
    pub token_ttl_seconds: Option<i64>,
    pub owner: Option<String>,
    pub contact: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// 轮换服务密钥请求
#[derive(Debug, Deserialize)]
pub struct RotateServiceSecretRequest {
    pub new_secret: Option<String>,
}
