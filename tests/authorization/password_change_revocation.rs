use super::{json, models, StatusCode, TestServer};

/// 密码变更使旧凭据版本失效，所有授权入口都应拒绝旧令牌。
pub(super) async fn assert_revoked_authorization(
    server: &TestServer,
    token: &str,
    permission: &models::Permission,
    resource: &models::Resource,
) {
    let bearer = format!("Bearer {token}");
    let responses = [
        server
            .post("/v1/authorize/check")
            .add_header("Authorization", bearer.as_str())
            .json(&json!({"permission": permission.name}))
            .await,
        server
            .post("/v1/authorize/batch-check")
            .add_header("Authorization", bearer.as_str())
            .json(
                &json!({"checks": [{"app": resource.app, "resource_type": resource.resource_type,
                "resource_code": resource.code}]}),
            )
            .await,
        server
            .get("/v1/principals/me/effective-permissions")
            .add_header("Authorization", bearer.as_str())
            .await,
        server
            .get(&format!(
                "/v1/principals/me/resource-tree?app={}&type=menu",
                resource.app
            ))
            .add_header("Authorization", bearer.as_str())
            .await,
    ];
    for response in responses {
        assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
    }
}
