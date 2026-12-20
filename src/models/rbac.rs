use serde::{Deserialize, Serialize};
use sqlx::FromRow;

/// Stable system role used for ordinary registrations and administrator-created users.
pub const ORDINARY_USER_ROLE_NAME: &str = "ordinary_user";
pub const ORDINARY_USER_ROLE_ID: &str = "3f0f6f62-24bb-4d39-8fcb-2c6d66a4a5b5";

/// 角色模型
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Role {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub assignable_to: String,
    pub system: bool,
    pub version: i64,
    pub created_at: chrono::NaiveDateTime,
    pub updated_at: chrono::NaiveDateTime,
}

/// 创建角色的请求
#[derive(Debug, Deserialize)]
pub struct CreateRoleRequest {
    pub name: String,
    pub description: Option<String>,
    pub assignable_to: Option<String>,
    pub system: Option<bool>,
}

/// 更新角色的请求
#[derive(Debug, Deserialize)]
pub struct UpdateRoleRequest {
    pub name: Option<String>,
    pub description: Option<String>,
    pub assignable_to: Option<String>,
    pub system: Option<bool>,
    pub expected_version: Option<i64>,
    pub change_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct RoleChangeHistory {
    pub id: String,
    pub role_id: String,
    pub version: i64,
    pub actor: Option<String>,
    pub change_reason: Option<String>,
    pub before_state: serde_json::Value,
    pub after_state: serde_json::Value,
    pub created_at: chrono::NaiveDateTime,
}

#[derive(Debug, Deserialize)]
pub struct RevertRoleChangeRequest {
    pub expected_version: i64,
    pub change_reason: String,
}

/// 权限模型
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Permission {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub version: i64,
    pub created_at: chrono::NaiveDateTime,
    pub updated_at: chrono::NaiveDateTime,
}

/// 创建权限的请求
#[derive(Debug, Deserialize)]
pub struct CreatePermissionRequest {
    pub name: String,
    pub description: Option<String>,
}

/// 更新权限的请求
#[derive(Debug, Deserialize)]
pub struct UpdatePermissionRequest {
    pub name: Option<String>,
    pub description: Option<String>,
    pub expected_version: Option<i64>,
    pub change_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, FromRow)]
pub struct PermissionChangeHistory {
    pub id: String,
    pub permission_id: String,
    pub version: i64,
    pub actor: Option<String>,
    pub change_reason: Option<String>,
    pub before_state: serde_json::Value,
    pub after_state: serde_json::Value,
    pub created_at: chrono::NaiveDateTime,
}

#[derive(Debug, Deserialize)]
pub struct RevertPermissionChangeRequest {
    pub expected_version: i64,
    pub change_reason: String,
}

/// 用户角色关系
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct UserRole {
    pub user_id: String,
    pub role_id: String,
    pub assigned_at: chrono::NaiveDateTime,
}

/// 角色权限关系
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct RolePermission {
    pub role_id: String,
    pub permission_id: String,
    pub assigned_at: chrono::NaiveDateTime,
}

/// Platform role inheritance edge. Organization roles do not use this table.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct RoleInheritance {
    pub parent_role_id: String,
    pub child_role_id: String,
    pub scope: String,
    pub created_at: chrono::NaiveDateTime,
}

/// 分配角色的请求
#[derive(Debug, Deserialize)]
pub struct AssignRoleRequest {
    pub role_id: String,
}

/// 批量分配角色请求
#[derive(Debug, Deserialize)]
pub struct AssignRolesBatchRequest {
    pub role_ids: Vec<String>,
}

/// 分配权限的请求
#[derive(Debug, Deserialize)]
pub struct AssignPermissionRequest {
    pub permission_id: String,
}

/// 批量分配权限请求
#[derive(Debug, Deserialize)]
pub struct AssignPermissionsBatchRequest {
    pub permission_ids: Vec<String>,
}

/// 角色详情（含权限）
#[derive(Debug, Clone, Serialize)]
pub struct RoleDetail {
    pub role: Role,
    pub permissions: Vec<Permission>,
}

/// 用户最终有效权限
#[derive(Debug, Clone, Serialize)]
pub struct EffectivePermissionsResponse {
    pub user_id: String,
    pub roles: Vec<Role>,
    pub permissions: Vec<Permission>,
}
