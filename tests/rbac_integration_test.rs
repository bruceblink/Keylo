#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use axum_test::TestServer;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use keylo::startup::init_app_router_with_db_and_admin;
    use keylo::{config::Config, db};
    use serde_json::json;
    use std::time::{SystemTime, UNIX_EPOCH};

    const RBAC_ADMIN_CLIENT_ID: &str = "cli-rbac-test";
    const RBAC_ADMIN_CLIENT_SECRET: &str = "CliRbacTest#123";
    const RBAC_HUMAN_USERNAME: &str = "rbac-human-admin";
    const RBAC_HUMAN_PASSWORD: &str = "RbacHumanAdmin#123";

    async fn setup_test_server() -> TestServer {
        let config = Config {
            enable_super_admin_bootstrap: true,
            super_admin_username: Some(RBAC_HUMAN_USERNAME.to_owned()),
            super_admin_email: Some("rbac-human-admin@example.test".to_owned()),
            super_admin_password: Some(RBAC_HUMAN_PASSWORD.to_owned()),
            ..Config::default()
        };
        let db_url = std::env::var("TEST_DATABASE_URL")
            .expect("RBAC PostgreSQL integration tests require TEST_DATABASE_URL");
        let router = init_app_router_with_db_and_admin(
            config,
            &db_url,
            RBAC_ADMIN_CLIENT_ID,
            RBAC_ADMIN_CLIENT_SECRET,
        )
        .await
        .unwrap_or_else(|error| {
            panic!(
                "RBAC test failed to connect, apply migrations, or initialize the application using TEST_DATABASE_URL: {error}"
            )
        });

        TestServer::new(router)
    }

    async fn get_access_token(server: &TestServer) -> String {
        let login_response = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": RBAC_HUMAN_USERNAME,
                "client_secret": RBAC_HUMAN_PASSWORD
            }))
            .await;

        login_response.assert_status_ok();
        let body: serde_json::Value = login_response.json();
        body["access_token"].as_str().unwrap().to_string()
    }

    async fn get_machine_access_token(server: &TestServer) -> String {
        let login_response = server
            .post("/v1/admin/token")
            .json(&json!({
                "client_id": RBAC_ADMIN_CLIENT_ID,
                "client_secret": RBAC_ADMIN_CLIENT_SECRET
            }))
            .await;

        login_response.assert_status_ok();
        let body: serde_json::Value = login_response.json();
        body["access_token"].as_str().unwrap().to_string()
    }

    fn token_jti(token: &str) -> String {
        let payload = token
            .split('.')
            .nth(1)
            .expect("JWT must contain a payload segment");
        let payload = URL_SAFE_NO_PAD
            .decode(payload)
            .expect("JWT payload must be URL-safe base64");
        let claims: serde_json::Value =
            serde_json::from_slice(&payload).expect("JWT payload must be JSON");
        claims["jti"]
            .as_str()
            .expect("JWT must contain jti")
            .to_owned()
    }

    async fn setup_human_boundary_server() -> (TestServer, sqlx::PgPool, String, String) {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be valid")
            .as_nanos();
        let username = format!("rbac-boundary-{suffix}");
        let password = "RbacBoundaryAdmin#123".to_owned();
        let config = Config {
            enable_super_admin_bootstrap: true,
            super_admin_username: Some(username.clone()),
            super_admin_email: Some(format!("{username}@example.test")),
            super_admin_password: Some(password.clone()),
            mfa_require_for_admins: true,
            ..Config::default()
        };
        let db_url = std::env::var("TEST_DATABASE_URL")
            .expect("RBAC PostgreSQL integration tests require TEST_DATABASE_URL");
        let router = init_app_router_with_db_and_admin(
            config,
            &db_url,
            RBAC_ADMIN_CLIENT_ID,
            RBAC_ADMIN_CLIENT_SECRET,
        )
        .await
        .expect("RBAC boundary router should initialize");
        let pool = db::init_db_pool(&db_url)
            .await
            .expect("RBAC boundary pool should initialize");
        (TestServer::new(router), pool, username, password)
    }

    async fn human_login(server: &TestServer, username: &str, password: &str) -> String {
        let response = server
            .post("/v1/auth/token")
            .json(&json!({"client_id": username, "client_secret": password}))
            .await;
        response.assert_status_ok();
        response.json::<serde_json::Value>()["access_token"]
            .as_str()
            .expect("human access token should be returned")
            .to_owned()
    }

    async fn enable_recent_mfa(pool: &sqlx::PgPool, username: &str, token: &str) {
        let user = db::get_user_by_username(pool, username)
            .await
            .expect("RBAC boundary user lookup should succeed")
            .expect("RBAC boundary user should exist");
        db::save_pending_totp_credential(pool, &user.id, "rbac-boundary-test-seed")
            .await
            .expect("RBAC boundary TOTP enrollment should save");
        assert!(db::enable_totp_credential(pool, &user.id, 0)
            .await
            .expect("RBAC boundary TOTP enrollment should enable"));
        sqlx::query(
            "INSERT INTO mfa_recent_verifications (user_id, token_jti, expires_at)
             VALUES ($1, $2, NOW() + INTERVAL '10 minutes')
             ON CONFLICT (user_id, token_jti) DO UPDATE
             SET verified_at = NOW(), expires_at = EXCLUDED.expires_at",
        )
        .bind(&user.id)
        .bind(token_jti(token))
        .execute(pool)
        .await
        .expect("RBAC boundary recent MFA should save");
    }

    #[tokio::test]
    async fn test_rbac_role_mutations_require_human_recent_factor_and_audit_actor() {
        let (server, pool, username, password) = setup_human_boundary_server().await;
        let machine_token = get_machine_access_token(&server).await;
        let human_token = human_login(&server, &username, &password).await;
        let role_name = format!(
            "boundary-role-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock must be valid")
                .as_nanos()
        );
        let create_payload = json!({
            "name": role_name,
            "description": "Human boundary role"
        });

        let machine_create = server
            .post("/api/rbac/roles")
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .json(&create_payload)
            .await;
        assert_eq!(machine_create.status_code(), StatusCode::FORBIDDEN);

        let human_without_factor = server
            .post("/api/rbac/roles")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&create_payload)
            .await;
        assert_eq!(human_without_factor.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            human_without_factor.json::<serde_json::Value>()["error"],
            "mfa_enrollment_required"
        );

        enable_recent_mfa(&pool, &username, &human_token).await;
        let created = server
            .post("/api/rbac/roles")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&create_payload)
            .await;
        created.assert_status_ok();
        let created_body = created.json::<serde_json::Value>();
        let role_id = created_body["data"]["id"]
            .as_str()
            .expect("role create should return id")
            .to_owned();
        let version = created_body["data"]["version"]
            .as_i64()
            .expect("role create should return version");

        let updated = server
            .put(&format!("/api/rbac/roles/{role_id}"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({
                "description": "Updated boundary role",
                "expected_version": version,
                "change_reason": "human boundary regression"
            }))
            .await;
        updated.assert_status_ok();
        let updated_version = updated.json::<serde_json::Value>()["data"]["version"]
            .as_i64()
            .expect("role update should return version");

        let reverted = server
            .post(&format!(
                "/api/rbac/roles/{role_id}/changes/{updated_version}/revert"
            ))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({
                "expected_version": updated_version,
                "change_reason": "restore boundary role"
            }))
            .await;
        reverted.assert_status_ok();

        let deleted = server
            .delete(&format!("/api/rbac/roles/{role_id}"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .await;
        deleted.assert_status_ok();

        let expected_actor = format!("user:{username}");
        let logs = db::get_recent_audit_logs(&pool, 100).await.unwrap();
        for event_type in [
            "rbac.role.created",
            "rbac.role.updated",
            "rbac.role.reverted",
            "rbac.role.deleted",
        ] {
            assert!(
                logs.iter().any(|(event, actor, detail, _)| {
                    event == event_type
                        && actor.as_deref() == Some(expected_actor.as_str())
                        && detail
                            .as_deref()
                            .is_some_and(|value| value.contains(&role_id))
                }),
                "missing RBAC audit actor for {event_type}"
            );
        }
    }

    #[tokio::test]
    async fn test_rbac_role_permission_binding_requires_human_recent_factor() {
        let (server, pool, username, password) = setup_human_boundary_server().await;
        let machine_token = get_machine_access_token(&server).await;
        let human_token = human_login(&server, &username, &password).await;
        enable_recent_mfa(&pool, &username, &human_token).await;
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be valid")
            .as_nanos();

        let role = server
            .post("/api/rbac/roles")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({"name": format!("binding-role-{suffix}")}))
            .await;
        role.assert_status_ok();
        let role_id = role.json::<serde_json::Value>()["data"]["id"]
            .as_str()
            .expect("binding role should return id")
            .to_owned();
        let permission = server
            .post("/api/rbac/permissions")
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({
                "name": format!("binding.permission.{suffix}"),
                "description": "Human binding boundary permission"
            }))
            .await;
        permission.assert_status_ok();
        let permission_id = permission.json::<serde_json::Value>()["data"]["id"]
            .as_str()
            .expect("binding permission should return id")
            .to_owned();

        let machine_assign = server
            .post(&format!("/api/rbac/roles/{role_id}/permissions"))
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .json(&json!({"permission_id": permission_id}))
            .await;
        assert_eq!(machine_assign.status_code(), StatusCode::FORBIDDEN);
        let assigned = server
            .post(&format!("/api/rbac/roles/{role_id}/permissions"))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .json(&json!({"permission_id": permission_id}))
            .await;
        assigned.assert_status_ok();

        let machine_revoke = server
            .delete(&format!(
                "/api/rbac/roles/{role_id}/permissions/{permission_id}"
            ))
            .add_header("Authorization", format!("Bearer {machine_token}"))
            .await;
        assert_eq!(machine_revoke.status_code(), StatusCode::FORBIDDEN);
        let revoked = server
            .delete(&format!(
                "/api/rbac/roles/{role_id}/permissions/{permission_id}"
            ))
            .add_header("Authorization", format!("Bearer {human_token}"))
            .await;
        revoked.assert_status_ok();

        let expected_actor = format!("user:{username}");
        let logs = db::get_recent_audit_logs(&pool, 100).await.unwrap();
        for event_type in [
            "rbac.role.permission_assigned",
            "rbac.role.permission_revoked",
        ] {
            assert!(
                logs.iter().any(|(event, actor, detail, _)| {
                    event == event_type
                        && actor.as_deref() == Some(expected_actor.as_str())
                        && detail
                            .as_deref()
                            .is_some_and(|value| value.contains(&role_id))
                }),
                "missing RBAC binding audit actor for {event_type}"
            );
        }
    }

    async fn get_or_create_permission_id(
        server: &TestServer,
        token: &str,
        permission_name: &str,
        description: &str,
    ) -> String {
        let create_resp = server
            .post("/api/rbac/permissions")
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "name": permission_name,
                "description": description
            }))
            .await;

        if create_resp.status_code().is_success() {
            let body: serde_json::Value = create_resp.json();
            return body["data"]["id"].as_str().unwrap().to_string();
        }

        let list_resp = server
            .get(&format!("/api/rbac/permissions?prefix={}", permission_name))
            .add_header("Authorization", format!("Bearer {}", token))
            .await;
        list_resp.assert_status_ok();
        let body: serde_json::Value = list_resp.json();
        body["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|permission| permission["name"] == permission_name)
            .and_then(|permission| permission["id"].as_str())
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn test_create_role() {
        let server = setup_test_server().await;
        let token = get_access_token(&server).await;
        let role_name = format!(
            "admin-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis()
        );

        let response = server
            .post("/api/rbac/roles")
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "name": role_name,
                "description": "Administrator role"
            }))
            .await;

        assert_eq!(response.status_code(), 200);

        let body: serde_json::Value = response.json();
        assert!(body["success"].as_bool().unwrap());
        assert_eq!(body["data"]["name"], role_name);
    }

    #[tokio::test]
    async fn test_role_change_history_records_before_and_after_snapshots() {
        let server = setup_test_server().await;
        let token = get_access_token(&server).await;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let role_resp = server
            .post("/api/rbac/roles")
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({ "name": format!("history_role_{}", ts) }))
            .await;
        role_resp.assert_status_ok();
        let role: serde_json::Value = role_resp.json();
        let role_id = role["data"]["id"].as_str().unwrap();
        let version = role["data"]["version"].as_i64().unwrap();

        let update_resp = server
            .put(&format!("/api/rbac/roles/{}", role_id))
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "description": "Auditable role update",
                "expected_version": version,
                "change_reason": "approved operator scope clarification",
            }))
            .await;
        update_resp.assert_status_ok();

        let changes_resp = server
            .get(&format!("/api/rbac/roles/{}/changes", role_id))
            .add_header("Authorization", format!("Bearer {}", token))
            .await;
        changes_resp.assert_status_ok();
        let changes: serde_json::Value = changes_resp.json();
        let change = changes["data"].as_array().unwrap().first().unwrap();
        assert_eq!(change["version"], version + 1);
        assert_eq!(
            change["change_reason"],
            "approved operator scope clarification"
        );
        assert_eq!(
            change["before_state"]["description"],
            serde_json::Value::Null
        );
        assert_eq!(
            change["after_state"]["description"],
            "Auditable role update"
        );

        let revert_resp = server
            .post(&format!(
                "/api/rbac/roles/{}/changes/{}/revert",
                role_id,
                version + 1
            ))
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "expected_version": version + 1,
                "change_reason": "restore original role definition",
            }))
            .await;
        revert_resp.assert_status_ok();
        let reverted: serde_json::Value = revert_resp.json();
        assert_eq!(reverted["data"]["version"], version + 2);
        assert_eq!(reverted["data"]["description"], serde_json::Value::Null);
    }

    #[tokio::test]
    async fn test_get_roles() {
        let server = setup_test_server().await;
        let token = get_access_token(&server).await;

        let response = server
            .get("/api/rbac/roles?limit=1&offset=0")
            .add_header("Authorization", format!("Bearer {}", token))
            .await;

        assert_eq!(response.status_code(), 200);

        let body: serde_json::Value = response.json();
        assert!(body["success"].as_bool().unwrap());
        assert!(body["data"].is_array());
        assert_eq!(body["pagination"]["limit"], 1);
        assert_eq!(body["pagination"]["offset"], 0);
    }

    #[tokio::test]
    async fn test_create_permission() {
        let server = setup_test_server().await;
        let token = get_access_token(&server).await;
        let permission_name = format!(
            "user.manage.{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis()
        );

        let response = server
            .post("/api/rbac/permissions")
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "name": permission_name,
                "description": "Manage users permission"
            }))
            .await;

        assert_eq!(response.status_code(), 200);

        let body: serde_json::Value = response.json();
        assert!(body["success"].as_bool().unwrap());
        assert_eq!(body["data"]["name"], permission_name);
        let permission_id = body["data"]["id"].as_str().unwrap();
        let version = body["data"]["version"].as_i64().unwrap();

        let update_response = server
            .put(&format!("/api/rbac/permissions/{}", permission_id))
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "description": "Updated permission description",
                "expected_version": version,
                "change_reason": "clarify delegated access",
            }))
            .await;
        update_response.assert_status_ok();
        let updated: serde_json::Value = update_response.json();
        assert_eq!(updated["data"]["version"], version + 1);

        let changes_response = server
            .get(&format!("/api/rbac/permissions/{}/changes", permission_id))
            .add_header("Authorization", format!("Bearer {}", token))
            .await;
        changes_response.assert_status_ok();
        let changes: serde_json::Value = changes_response.json();
        let change = changes["data"].as_array().unwrap().first().unwrap();
        assert_eq!(change["version"], version + 1);
        assert_eq!(change["change_reason"], "clarify delegated access");
        assert_eq!(
            change["before_state"]["description"],
            "Manage users permission"
        );
        assert_eq!(
            change["after_state"]["description"],
            "Updated permission description"
        );

        let revert_response = server
            .post(&format!(
                "/api/rbac/permissions/{}/changes/{}/revert",
                permission_id,
                version + 1
            ))
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "expected_version": version + 1,
                "change_reason": "restore approved permission description",
            }))
            .await;
        revert_response.assert_status_ok();
        let reverted: serde_json::Value = revert_response.json();
        assert_eq!(reverted["data"]["version"], version + 2);
        assert_eq!(reverted["data"]["description"], "Manage users permission");

        let stale_update_response = server
            .put(&format!("/api/rbac/permissions/{}", permission_id))
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "description": "Stale permission description",
                "expected_version": version,
            }))
            .await;
        assert_eq!(
            stale_update_response.status_code(),
            axum::http::StatusCode::CONFLICT
        );
        let stale_update: serde_json::Value = stale_update_response.json();
        assert_eq!(stale_update["error"], "permission_version_conflict");
    }

    #[tokio::test]
    async fn test_get_permissions() {
        let server = setup_test_server().await;
        let token = get_access_token(&server).await;

        let response = server
            .get("/api/rbac/permissions?limit=1&offset=0")
            .add_header("Authorization", format!("Bearer {}", token))
            .await;

        assert_eq!(response.status_code(), 200);

        let body: serde_json::Value = response.json();
        assert!(body["success"].as_bool().unwrap());
        assert!(body["data"].is_array());
        assert_eq!(body["pagination"]["limit"], 1);
        assert_eq!(body["pagination"]["offset"], 0);
    }

    #[tokio::test]
    async fn test_batch_bindings_and_effective_permissions() {
        let server = setup_test_server().await;
        let token = get_access_token(&server).await;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();

        let role_name = format!("ssc_dispatcher_{}", ts);
        let permission_read = format!("ssc.camera.read.{}", ts);
        let permission_write = format!("ssc.camera.write.{}", ts);
        let username = format!("prov_user_{}", ts);
        let email = format!("prov_user_{}@example.com", ts);

        let role_resp = server
            .post("/api/rbac/roles")
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "name": role_name,
                "description": "dispatcher role"
            }))
            .await;
        role_resp.assert_status_ok();
        let role_body: serde_json::Value = role_resp.json();
        let role_id = role_body["data"]["id"].as_str().unwrap().to_string();

        let perm_read_resp = server
            .post("/api/rbac/permissions")
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "name": permission_read,
                "description": "camera read"
            }))
            .await;
        perm_read_resp.assert_status_ok();
        let perm_read_body: serde_json::Value = perm_read_resp.json();
        let perm_read_id = perm_read_body["data"]["id"].as_str().unwrap().to_string();

        let perm_write_resp = server
            .post("/api/rbac/permissions")
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "name": permission_write,
                "description": "camera write"
            }))
            .await;
        perm_write_resp.assert_status_ok();
        let perm_write_body: serde_json::Value = perm_write_resp.json();
        let perm_write_id = perm_write_body["data"]["id"].as_str().unwrap().to_string();

        let bind_perm_resp = server
            .post(&format!("/api/rbac/roles/{}/permissions/batch", role_id))
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "permission_ids": [perm_read_id, perm_write_id]
            }))
            .await;
        bind_perm_resp.assert_status_ok();

        let provision_resp = server
            .post("/v1/admin/users/provision")
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "username": username,
                "email": email,
                "password": "ProvisionPass123!",
                "user_class": "internal_employee",
                "role_ids": [role_id]
            }))
            .await;
        provision_resp.assert_status_ok();
        let provision_body: serde_json::Value = provision_resp.json();
        let user_id = provision_body["data"]["user"]["id"]
            .as_str()
            .unwrap()
            .to_string();

        let detail_resp = server
            .get(&format!("/api/rbac/roles/{}", role_id))
            .add_header("Authorization", format!("Bearer {}", token))
            .await;
        detail_resp.assert_status_ok();
        let detail_body: serde_json::Value = detail_resp.json();
        assert!(detail_body["data"]["permissions"].is_array());
        assert!(detail_body["data"]["permissions"].as_array().unwrap().len() >= 2);

        let effective_resp = server
            .get(&format!(
                "/v1/admin/users/{}/effective-permissions",
                user_id
            ))
            .add_header("Authorization", format!("Bearer {}", token))
            .await;
        effective_resp.assert_status_ok();
        let effective_body: serde_json::Value = effective_resp.json();
        assert!(effective_body["data"]["roles"].is_array());
        assert!(effective_body["data"]["permissions"].is_array());

        let prefix_resp = server
            .get("/api/rbac/permissions?prefix=ssc.camera")
            .add_header("Authorization", format!("Bearer {}", token))
            .await;
        prefix_resp.assert_status_ok();
        let prefix_body: serde_json::Value = prefix_resp.json();
        assert!(prefix_body["data"].is_array());
    }

    #[tokio::test]
    async fn test_user_role_assignment_rejects_service_only_roles_without_lingering_binding() {
        let server = setup_test_server().await;
        let token = get_access_token(&server).await;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();

        let role_name = format!("service_only_{}", ts);
        let role_resp = server
            .post("/api/rbac/roles")
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "name": role_name,
                "description": "service-only role",
                "assignable_to": "service"
            }))
            .await;
        role_resp.assert_status_ok();
        let role_body: serde_json::Value = role_resp.json();
        let role_id = role_body["data"]["id"].as_str().unwrap().to_string();

        let rejected_provision_resp = server
            .post("/v1/admin/users/provision")
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "username": format!("invalid_prov_{}", ts),
                "email": format!("invalid_prov_{}@example.com", ts),
                "password": "ProvisionPass123!",
                "role_ids": [role_id.clone()]
            }))
            .await;
        assert_eq!(
            rejected_provision_resp.status_code(),
            axum::http::StatusCode::BAD_REQUEST
        );
        let rejected_provision_body: serde_json::Value = rejected_provision_resp.json();
        assert_eq!(rejected_provision_body["error"], "invalid_role_assignment");

        let provision_resp = server
            .post("/v1/admin/users/provision")
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "username": format!("assign_target_{}", ts),
                "email": format!("assign_target_{}@example.com", ts),
                "password": "ProvisionPass123!"
            }))
            .await;
        provision_resp.assert_status_ok();
        let provision_body: serde_json::Value = provision_resp.json();
        let user_id = provision_body["data"]["user"]["id"]
            .as_str()
            .unwrap()
            .to_string();

        let assign_resp = server
            .post(&format!("/api/rbac/users/{}/roles", user_id))
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({ "role_id": role_id.clone() }))
            .await;
        assert_eq!(
            assign_resp.status_code(),
            axum::http::StatusCode::BAD_REQUEST
        );
        let assign_body: serde_json::Value = assign_resp.json();
        assert_eq!(assign_body["error"], "invalid_role_assignment");

        let roles_resp = server
            .get(&format!("/api/rbac/users/{}/roles", user_id))
            .add_header("Authorization", format!("Bearer {}", token))
            .await;
        roles_resp.assert_status_ok();
        let roles_body: serde_json::Value = roles_resp.json();
        assert!(!roles_body["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|role| role["id"] == role_id));
    }

    #[tokio::test]
    async fn test_external_users_cannot_receive_platform_roles_or_partial_batches() {
        let server = setup_test_server().await;
        let token = get_access_token(&server).await;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let role_resp = server
            .post("/api/rbac/roles")
            .add_header("Authorization", format!("Bearer {token}"))
            .json(&json!({
                "name": format!("platform_operator_{}", ts),
                "description": "Platform operator role"
            }))
            .await;
        role_resp.assert_status_ok();
        let role_id = role_resp.json::<serde_json::Value>()["data"]["id"]
            .as_str()
            .unwrap()
            .to_string();

        let rejected_provision = server
            .post("/v1/admin/users/provision")
            .add_header("Authorization", format!("Bearer {token}"))
            .json(&json!({
                "username": format!("external-platform-{}", ts),
                "email": format!("external-platform-{}@example.test", ts),
                "password": "ExternalPlatform#123",
                "role_ids": [role_id.clone()]
            }))
            .await;
        assert_eq!(
            rejected_provision.status_code(),
            axum::http::StatusCode::BAD_REQUEST
        );
        let rejected_body: serde_json::Value = rejected_provision.json();
        assert_eq!(rejected_body["error"], "invalid_role_assignment");

        let external_provision = server
            .post("/v1/admin/users/provision")
            .add_header("Authorization", format!("Bearer {token}"))
            .json(&json!({
                "username": format!("external-target-{}", ts),
                "email": format!("external-target-{}@example.test", ts),
                "password": "ExternalTarget#123"
            }))
            .await;
        external_provision.assert_status_ok();
        let external_body: serde_json::Value = external_provision.json();
        let external_user_id = external_body["data"]["user"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            external_body["data"]["user"]["user_class"],
            "external_customer"
        );

        let rejected_batch = server
            .post(&format!("/api/rbac/users/{external_user_id}/roles/batch"))
            .add_header("Authorization", format!("Bearer {token}"))
            .json(&json!({ "role_ids": [role_id.clone(), "missing-role"] }))
            .await;
        assert_eq!(
            rejected_batch.status_code(),
            axum::http::StatusCode::BAD_REQUEST
        );
        let roles_after_batch = server
            .get(&format!("/api/rbac/users/{external_user_id}/roles"))
            .add_header("Authorization", format!("Bearer {token}"))
            .await;
        roles_after_batch.assert_status_ok();
        let roles_after_batch_body: serde_json::Value = roles_after_batch.json();
        let roles_after_batch = roles_after_batch_body["data"]
            .as_array()
            .expect("role list response must contain an array");
        // 批量分配失败时不得写入请求的平台角色，但外部用户的默认普通角色必须保留。
        assert!(roles_after_batch
            .iter()
            .any(|role| role["name"] == "ordinary_user"));
        assert!(!roles_after_batch.iter().any(|role| role["id"] == role_id));

        let internal_provision = server
            .post("/v1/admin/users/provision")
            .add_header("Authorization", format!("Bearer {token}"))
            .json(&json!({
                "username": format!("internal-target-{}", ts),
                "email": format!("internal-target-{}@example.test", ts),
                "password": "InternalTarget#123",
                "user_class": "internal_employee",
                "role_ids": [role_id]
            }))
            .await;
        internal_provision.assert_status_ok();
        let internal_body: serde_json::Value = internal_provision.json();
        assert_eq!(
            internal_body["data"]["user"]["user_class"],
            "internal_employee"
        );
        assert_eq!(internal_body["data"]["roles"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn test_role_assignable_to_update_rejects_existing_incompatible_bindings() {
        let server = setup_test_server().await;
        let token = get_access_token(&server).await;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();

        let role_name = format!("user_bound_then_service_{}", ts);
        let role_resp = server
            .post("/api/rbac/roles")
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "name": role_name,
                "description": "role with existing user binding"
            }))
            .await;
        role_resp.assert_status_ok();
        let role_body: serde_json::Value = role_resp.json();
        let role_id = role_body["data"]["id"].as_str().unwrap().to_string();
        let initial_version = role_body["data"]["version"].as_i64().unwrap();

        let provision_resp = server
            .post("/v1/admin/users/provision")
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "username": format!("role_update_target_{}", ts),
                "email": format!("role_update_target_{}@example.com", ts),
                "password": "ProvisionPass123!",
                "user_class": "internal_employee",
                "role_ids": [role_id.clone()]
            }))
            .await;
        provision_resp.assert_status_ok();

        let update_resp = server
            .put(&format!("/api/rbac/roles/{}", role_id))
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "assignable_to": "service",
                "expected_version": initial_version
            }))
            .await;
        assert_eq!(update_resp.status_code(), axum::http::StatusCode::CONFLICT);
        let update_body: serde_json::Value = update_resp.json();
        assert_eq!(update_body["error"], "role_assignment_conflict");

        let get_role_resp = server
            .get(&format!("/api/rbac/roles/{}", role_id))
            .add_header("Authorization", format!("Bearer {}", token))
            .await;
        get_role_resp.assert_status_ok();
        let get_role_body: serde_json::Value = get_role_resp.json();
        assert_eq!(get_role_body["data"]["role"]["assignable_to"], "all");

        let version_conflict_resp = server
            .put(&format!("/api/rbac/roles/{}", role_id))
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "description": "stale update",
                "expected_version": initial_version - 1
            }))
            .await;
        assert_eq!(
            version_conflict_resp.status_code(),
            axum::http::StatusCode::CONFLICT
        );
        let version_conflict_body: serde_json::Value = version_conflict_resp.json();
        assert_eq!(version_conflict_body["error"], "role_version_conflict");
    }

    #[tokio::test]
    async fn test_keylo_2_0_service_principal_authorization_flow() {
        let server = setup_test_server().await;
        let token = get_access_token(&server).await;
        let machine_token = get_machine_access_token(&server).await;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();

        let service_id = format!("svc-2-0-{}", ts);
        let denied_service_id = format!("svc-2-0-denied-{}", ts);
        let service_secret = "ServiceSecret123!";
        let role_name = format!("crawler_service_{}", ts);
        let permission_name = format!("service:crawler:invoke:{}", ts);
        let resource_code = format!("crawler:invoke:{}", ts);

        let role_resp = server
            .post("/api/rbac/roles")
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "name": role_name,
                "description": "Crawler service role",
                "assignable_to": "service"
            }))
            .await;
        role_resp.assert_status_ok();
        let role_body: serde_json::Value = role_resp.json();
        let role_id = role_body["data"]["id"].as_str().unwrap().to_string();

        let permission_resp = server
            .post("/api/rbac/permissions")
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "name": permission_name,
                "description": "Invoke crawler service"
            }))
            .await;
        permission_resp.assert_status_ok();
        let permission_body: serde_json::Value = permission_resp.json();
        let permission_id = permission_body["data"]["id"].as_str().unwrap().to_string();

        let bind_permission_resp = server
            .post(&format!("/api/rbac/roles/{}/permissions", role_id))
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({ "permission_id": permission_id }))
            .await;
        bind_permission_resp.assert_status_ok();

        let wrong_audience_service_id = format!("svc-2-0-wrong-aud-{}", ts);
        for id in [&service_id, &denied_service_id] {
            let service_resp = server
                .post("/v1/admin/services")
                .add_header("Authorization", format!("Bearer {}", machine_token))
                .json(&json!({
                    "service_id": id,
                    "service_secret": service_secret,
                    "name": id,
                    "allowed_scopes": ["read"],
                    "allowed_audiences": ["admin-backend"]
                }))
                .await;
            service_resp.assert_status_ok();
        }

        let wrong_audience_service_resp = server
            .post("/v1/admin/services")
            .add_header("Authorization", format!("Bearer {}", machine_token))
            .json(&json!({
                "service_id": wrong_audience_service_id,
                "service_secret": service_secret,
                "name": wrong_audience_service_id,
                "allowed_scopes": ["read"],
                "allowed_audiences": ["inventory-svc"]
            }))
            .await;
        wrong_audience_service_resp.assert_status_ok();

        let principals_resp = server
            .get("/v1/admin/principals?principal_type=service")
            .add_header("Authorization", format!("Bearer {}", machine_token))
            .await;
        principals_resp.assert_status_ok();
        let principals_body: serde_json::Value = principals_resp.json();
        let service_principal_id = principals_body["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|principal| principal["ref_id"] == service_id)
            .and_then(|principal| principal["id"].as_str())
            .unwrap()
            .to_string();

        let assign_role_resp = server
            .post(&format!(
                "/v1/admin/principals/{}/roles",
                service_principal_id
            ))
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({ "role_id": role_id }))
            .await;
        assign_role_resp.assert_status_ok();

        let effective_resp = server
            .get(&format!(
                "/v1/admin/principals/{}/effective-permissions",
                service_principal_id
            ))
            .add_header("Authorization", format!("Bearer {}", machine_token))
            .await;
        effective_resp.assert_status_ok();
        let effective_body: serde_json::Value = effective_resp.json();
        assert!(effective_body["data"]["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|permission| permission["name"] == permission_name));

        let resource_resp = server
            .post("/v1/admin/resources")
            .add_header("Authorization", format!("Bearer {}", machine_token))
            .json(&json!({
                "app": "crawler",
                "resource_type": "service",
                "code": resource_code,
                "name": "Crawler invoke",
                "permission_ids": [permission_id]
            }))
            .await;
        resource_resp.assert_status_ok();
        let resource_body: serde_json::Value = resource_resp.json();
        let resource_id = resource_body["data"]["id"].as_str().unwrap();
        let resource_version = resource_body["data"]["version"].as_i64().unwrap();

        let resource_update_resp = server
            .put(&format!("/v1/admin/resources/{}", resource_id))
            .add_header("Authorization", format!("Bearer {}", machine_token))
            .json(&json!({
                "name": "Crawler invoke v2",
                "expected_version": resource_version,
                "change_reason": "rename published capability",
            }))
            .await;
        resource_update_resp.assert_status_ok();
        let resource_update: serde_json::Value = resource_update_resp.json();
        assert_eq!(resource_update["data"]["version"], resource_version + 1);

        let resource_changes_resp = server
            .get(&format!("/v1/admin/resources/{}/changes", resource_id))
            .add_header("Authorization", format!("Bearer {}", machine_token))
            .await;
        resource_changes_resp.assert_status_ok();
        let resource_changes: serde_json::Value = resource_changes_resp.json();
        let resource_change = resource_changes["data"]
            .as_array()
            .unwrap()
            .first()
            .unwrap();
        assert_eq!(resource_change["version"], resource_version + 1);
        assert_eq!(
            resource_change["change_reason"],
            "rename published capability"
        );
        assert_eq!(resource_change["before_state"]["name"], "Crawler invoke");
        assert_eq!(resource_change["after_state"]["name"], "Crawler invoke v2");

        let resource_revert_resp = server
            .post(&format!(
                "/v1/admin/resources/{}/changes/{}/revert",
                resource_id,
                resource_version + 1
            ))
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "expected_version": resource_version + 1,
                "change_reason": "restore original crawler capability name",
            }))
            .await;
        resource_revert_resp.assert_status_ok();
        let resource_reverted: serde_json::Value = resource_revert_resp.json();
        assert_eq!(resource_reverted["data"]["version"], resource_version + 2);
        assert_eq!(resource_reverted["data"]["name"], "Crawler invoke");

        let stale_resource_update_resp = server
            .put(&format!("/v1/admin/resources/{}", resource_id))
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({
                "name": "Stale crawler capability",
                "expected_version": resource_version,
            }))
            .await;
        assert_eq!(
            stale_resource_update_resp.status_code(),
            axum::http::StatusCode::CONFLICT
        );

        let service_token_resp = server
            .post("/v1/service/token")
            .json(&json!({
                "service_id": service_id,
                "service_secret": service_secret,
                "audience": "admin-backend",
                "scope": "read"
            }))
            .await;
        service_token_resp.assert_status_ok();
        let service_token_body: serde_json::Value = service_token_resp.json();
        let service_token = service_token_body["access_token"].as_str().unwrap();

        let check_resp = server
            .post("/v1/authorize/check")
            .add_header("Authorization", format!("Bearer {}", service_token))
            .json(&json!({ "permission": permission_name }))
            .await;
        check_resp.assert_status_ok();
        let check_body: serde_json::Value = check_resp.json();
        assert_eq!(check_body["data"]["allowed"], true);
        assert_eq!(check_body["data"]["decision"], "allow");
        assert_eq!(check_body["data"]["reason"], "permission_granted");

        let resource_check_resp = server
            .post("/v1/authorize/check")
            .add_header("Authorization", format!("Bearer {}", service_token))
            .json(&json!({
                "app": "crawler",
                "resource_type": "service",
                "resource_code": resource_code,
            }))
            .await;
        resource_check_resp.assert_status_ok();

        let authorization_audits_resp = server
            .get(&format!(
                "/v1/admin/authorization-audit-logs?resource_id={}",
                resource_id
            ))
            .add_header("Authorization", format!("Bearer {}", token))
            .await;
        authorization_audits_resp.assert_status_ok();
        let authorization_audits: serde_json::Value = authorization_audits_resp.json();
        assert!(authorization_audits["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|audit| {
                audit["resource_id"] == resource_id
                    && audit["permission_name"] == permission_name
                    && audit["decision"] == "allow"
            }));

        let tree_resp = server
            .get("/v1/principals/me/resource-tree?app=crawler&type=service")
            .add_header("Authorization", format!("Bearer {}", service_token))
            .await;
        tree_resp.assert_status_ok();
        let tree_body: serde_json::Value = tree_resp.json();
        assert!(tree_body["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|node| node["resource"]["code"] == resource_code));

        let revoke_resource_permission_resp = server
            .delete(&format!(
                "/v1/admin/resources/{}/permissions/{}",
                resource_id, permission_id
            ))
            .add_header("Authorization", format!("Bearer {}", token))
            .json(&json!({ "change_reason": "retire crawler capability" }))
            .await;
        revoke_resource_permission_resp.assert_status_ok();

        let revoked_resource_check_resp = server
            .post("/v1/authorize/check")
            .add_header("Authorization", format!("Bearer {}", service_token))
            .json(&json!({
                "app": "crawler",
                "resource_type": "service",
                "resource_code": resource_code,
            }))
            .await;
        revoked_resource_check_resp.assert_status_ok();
        let revoked_resource_check: serde_json::Value = revoked_resource_check_resp.json();
        assert_eq!(revoked_resource_check["data"]["allowed"], false);
        assert_eq!(
            revoked_resource_check["data"]["reason"],
            "permission_not_resolved"
        );

        let audit_logs_resp = server
            .get("/v1/admin/audit-logs?limit=200")
            .add_header("Authorization", format!("Bearer {}", token))
            .await;
        audit_logs_resp.assert_status_ok();
        let audit_logs: serde_json::Value = audit_logs_resp.json();
        assert!(audit_logs["data"].as_array().unwrap().iter().any(|audit| {
            audit["event_type"] == "resource.permission_revoked"
                && audit["detail"]
                    .as_str()
                    .is_some_and(|detail| detail.contains("reason=retire crawler capability"))
        }));

        let denied_token_resp = server
            .post("/v1/service/token")
            .json(&json!({
                "service_id": denied_service_id,
                "service_secret": service_secret,
                "audience": "admin-backend",
                "scope": "read"
            }))
            .await;
        denied_token_resp.assert_status_ok();
        let denied_token_body: serde_json::Value = denied_token_resp.json();
        let denied_token = denied_token_body["access_token"].as_str().unwrap();

        let denied_check_resp = server
            .post("/v1/authorize/check")
            .add_header("Authorization", format!("Bearer {}", denied_token))
            .json(&json!({ "permission": permission_name }))
            .await;
        denied_check_resp.assert_status_ok();
        let denied_check_body: serde_json::Value = denied_check_resp.json();
        assert_eq!(denied_check_body["data"]["allowed"], false);
        assert_eq!(denied_check_body["data"]["decision"], "deny");
        assert_eq!(denied_check_body["data"]["reason"], "permission_not_bound");

        let wrong_audience_token_resp = server
            .post("/v1/service/token")
            .json(&json!({
                "service_id": wrong_audience_service_id,
                "service_secret": service_secret,
                "audience": "inventory-svc",
                "scope": "read"
            }))
            .await;
        wrong_audience_token_resp.assert_status_ok();
        let wrong_audience_token_body: serde_json::Value = wrong_audience_token_resp.json();
        let wrong_audience_token = wrong_audience_token_body["access_token"].as_str().unwrap();

        let wrong_audience_check_resp = server
            .post("/v1/authorize/check")
            .add_header("Authorization", format!("Bearer {}", wrong_audience_token))
            .json(&json!({ "permission": permission_name }))
            .await;
        assert_eq!(
            wrong_audience_check_resp.status_code(),
            axum::http::StatusCode::UNAUTHORIZED
        );
        let wrong_audience_check_body: serde_json::Value = wrong_audience_check_resp.json();
        assert_eq!(wrong_audience_check_body["error"], "invalid_audience");
    }

    #[tokio::test]
    async fn test_keylo_2_0_user_menu_resource_tree_flow() {
        let server = setup_test_server().await;
        let admin_token = get_access_token(&server).await;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();

        let role_name = format!("keystone_operator_{}", ts);
        let permission_name = format!("keystone:system:user:list:{}", ts);
        let username = format!("keystone_user_{}", ts);
        let email = format!("keystone_user_{}@example.com", ts);
        let password = "KeystoneUser123!";
        let resource_code = format!("system:user:{}", ts);

        let role_resp = server
            .post("/api/rbac/roles")
            .add_header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({
                "name": role_name,
                "description": "Keystone operator",
                "assignable_to": "user"
            }))
            .await;
        role_resp.assert_status_ok();
        let role_body: serde_json::Value = role_resp.json();
        let role_id = role_body["data"]["id"].as_str().unwrap().to_string();

        let permission_resp = server
            .post("/api/rbac/permissions")
            .add_header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({
                "name": permission_name,
                "description": "Keystone user list"
            }))
            .await;
        permission_resp.assert_status_ok();
        let permission_body: serde_json::Value = permission_resp.json();
        let permission_id = permission_body["data"]["id"].as_str().unwrap().to_string();

        let bind_permission_resp = server
            .post(&format!("/api/rbac/roles/{}/permissions", role_id))
            .add_header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "permission_id": permission_id }))
            .await;
        bind_permission_resp.assert_status_ok();

        let provision_resp = server
            .post("/v1/admin/users/provision")
            .add_header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({
                "username": username,
                "email": email,
                "password": password,
                "user_class": "internal_employee",
                "role_ids": [role_id]
            }))
            .await;
        provision_resp.assert_status_ok();

        let resource_resp = server
            .post("/v1/admin/resources")
            .add_header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({
                "app": "keystone",
                "resource_type": "menu",
                "code": resource_code,
                "name": "用户管理",
                "metadata": {
                    "router_name": "SystemUser",
                    "path": "/system/user",
                    "component": "system/user/index",
                    "meta": {
                        "title": "用户管理",
                        "icon": "user",
                        "showLink": true
                    }
                },
                "permission_ids": [permission_id]
            }))
            .await;
        resource_resp.assert_status_ok();

        let login_resp = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": username,
                "client_secret": password
            }))
            .await;
        login_resp.assert_status_ok();
        let login_body: serde_json::Value = login_resp.json();
        let user_token = login_body["access_token"].as_str().unwrap();
        assert!(login_body["refresh_token"].as_str().is_some());

        let check_resp = server
            .post("/v1/authorize/check")
            .add_header("Authorization", format!("Bearer {}", user_token))
            .json(&json!({ "permission": permission_name }))
            .await;
        check_resp.assert_status_ok();
        let check_body: serde_json::Value = check_resp.json();
        assert_eq!(check_body["data"]["allowed"], true);

        let tree_resp = server
            .get("/v1/principals/me/resource-tree?app=keystone&type=menu")
            .add_header("Authorization", format!("Bearer {}", user_token))
            .await;
        tree_resp.assert_status_ok();
        let tree_body: serde_json::Value = tree_resp.json();
        let user_menu_node = tree_body["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|node| node["resource"]["code"] == resource_code)
            .unwrap();
        assert_eq!(
            user_menu_node["resource"]["metadata"]["path"],
            "/system/user"
        );
        assert_eq!(
            user_menu_node["resource"]["metadata"]["meta"]["title"],
            "用户管理"
        );
    }

    #[tokio::test]
    async fn test_keystone_wildcard_permission_allows_any_rbac_check_and_resource_tree() {
        let server = setup_test_server().await;
        let admin_token = get_access_token(&server).await;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();

        let role_name = format!("keystone_super_admin_{}", ts);
        let username = format!("keystone_root_{}", ts);
        let email = format!("keystone_root_{}@example.com", ts);
        let password = "KeystoneRoot123!";
        let resource_code = format!("system:audit:{}", ts);
        let arbitrary_permission = format!("keystone:system:audit:export:{}", ts);

        let role_resp = server
            .post("/api/rbac/roles")
            .add_header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({
                "name": role_name,
                "description": "Keystone wildcard admin",
                "assignable_to": "user"
            }))
            .await;
        role_resp.assert_status_ok();
        let role_body: serde_json::Value = role_resp.json();
        let role_id = role_body["data"]["id"].as_str().unwrap().to_string();

        let wildcard_permission_id =
            get_or_create_permission_id(&server, &admin_token, "*:*:*", "Keystone wildcard").await;

        let bind_permission_resp = server
            .post(&format!("/api/rbac/roles/{}/permissions", role_id))
            .add_header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({ "permission_id": wildcard_permission_id }))
            .await;
        bind_permission_resp.assert_status_ok();

        let provision_resp = server
            .post("/v1/admin/users/provision")
            .add_header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({
                "username": username,
                "email": email,
                "password": password,
                "user_class": "internal_employee",
                "role_ids": [role_id]
            }))
            .await;
        provision_resp.assert_status_ok();

        let resource_resp = server
            .post("/v1/admin/resources")
            .add_header("Authorization", format!("Bearer {}", admin_token))
            .json(&json!({
                "app": "keystone",
                "resource_type": "menu",
                "code": resource_code,
                "name": "审计导出",
                "display_order": 99
            }))
            .await;
        resource_resp.assert_status_ok();

        let login_resp = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": username,
                "client_secret": password
            }))
            .await;
        login_resp.assert_status_ok();
        let login_body: serde_json::Value = login_resp.json();
        let user_token = login_body["access_token"].as_str().unwrap();

        let check_resp = server
            .post("/v1/authorize/check")
            .add_header("Authorization", format!("Bearer {}", user_token))
            .json(&json!({ "permission": arbitrary_permission }))
            .await;
        check_resp.assert_status_ok();
        let check_body: serde_json::Value = check_resp.json();
        assert_eq!(check_body["data"]["allowed"], true);

        let tree_resp = server
            .get("/v1/principals/me/resource-tree?app=keystone&type=menu")
            .add_header("Authorization", format!("Bearer {}", user_token))
            .await;
        tree_resp.assert_status_ok();
        let tree_body: serde_json::Value = tree_resp.json();
        assert!(tree_body["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|node| node["resource"]["code"] == resource_code));
    }

    #[tokio::test]
    async fn test_k4_default_deny_and_revocation_are_live_for_user_role() {
        let server = setup_test_server().await;
        let admin_token = get_access_token(&server).await;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let role_name = format!("k4_bola_user_role_{ts}");
        let permission_name = format!("k4:tenant:read:{ts}");
        let username = format!("k4_bola_user_{ts}");
        let password = "K4BolaUser123!";

        let role_response = server
            .post("/api/rbac/roles")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "name": role_name,
                "description": "K4 default deny regression role",
                "assignable_to": "user"
            }))
            .await;
        role_response.assert_status_ok();
        let role_id = role_response.json::<serde_json::Value>()["data"]["id"]
            .as_str()
            .unwrap()
            .to_string();

        let permission_response = server
            .post("/api/rbac/permissions")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "name": permission_name,
                "description": "K4 default deny regression permission"
            }))
            .await;
        permission_response.assert_status_ok();
        let permission_id = permission_response.json::<serde_json::Value>()["data"]["id"]
            .as_str()
            .unwrap()
            .to_string();

        let bind_response = server
            .post(&format!("/api/rbac/roles/{role_id}/permissions"))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({ "permission_id": permission_id }))
            .await;
        bind_response.assert_status_ok();

        let provision_response = server
            .post("/v1/admin/users/provision")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "username": username,
                "email": format!("{username}@example.test"),
                "password": password,
                "user_class": "internal_employee",
                "role_ids": [role_id]
            }))
            .await;
        provision_response.assert_status_ok();

        let login_response = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": username,
                "client_secret": password
            }))
            .await;
        login_response.assert_status_ok();
        let user_token = login_response.json::<serde_json::Value>()["access_token"]
            .as_str()
            .unwrap()
            .to_string();

        let unknown_permission_response = server
            .post("/v1/authorize/check")
            .add_header("Authorization", format!("Bearer {user_token}"))
            .json(&json!({ "permission": format!("k4:unknown:{ts}") }))
            .await;
        unknown_permission_response.assert_status_ok();
        let unknown_permission_body: serde_json::Value = unknown_permission_response.json();
        assert_eq!(unknown_permission_body["data"]["allowed"], false);
        assert_eq!(
            unknown_permission_body["data"]["reason"],
            "permission_not_bound"
        );

        let granted_response = server
            .post("/v1/authorize/check")
            .add_header("Authorization", format!("Bearer {user_token}"))
            .json(&json!({ "permission": permission_name }))
            .await;
        granted_response.assert_status_ok();
        assert_eq!(
            granted_response.json::<serde_json::Value>()["data"]["allowed"],
            true
        );

        let revoke_response = server
            .delete(&format!(
                "/api/rbac/roles/{role_id}/permissions/{permission_id}"
            ))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .await;
        revoke_response.assert_status_ok();

        let revoked_response = server
            .post("/v1/authorize/check")
            .add_header("Authorization", format!("Bearer {user_token}"))
            .json(&json!({ "permission": permission_name }))
            .await;
        revoked_response.assert_status_ok();
        let revoked_body: serde_json::Value = revoked_response.json();
        assert_eq!(revoked_body["data"]["allowed"], false);
        assert_eq!(revoked_body["data"]["reason"], "permission_not_bound");

        let admin_route_response = server
            .get("/api/rbac/roles")
            .add_header("Authorization", format!("Bearer {user_token}"))
            .await;
        assert_eq!(admin_route_response.status_code().as_u16(), 403);
    }
}
