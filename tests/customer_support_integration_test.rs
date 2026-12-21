#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use axum_test::TestServer;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use chrono::{Duration, Utc};
    use keylo::{config::Config, db, startup};
    use serde_json::{json, Value};
    use sqlx::PgPool;

    const SUPPORT_TEST_ADMIN_CLIENT_ID: &str = "customer-support-integration-client";
    const SUPPORT_TEST_ADMIN_CLIENT_SECRET: &str = "CustomerSupportIntegration#123";
    const SUPPORT_USER_PASSWORD: &str = "CustomerSupportUser#123";

    /// Open the explicitly configured PostgreSQL test database and apply migrations.
    async fn setup_support_test_pool() -> PgPool {
        let database_url = std::env::var("TEST_DATABASE_URL")
            .expect("customer-support integration test requires TEST_DATABASE_URL");
        let pool = db::init_db_pool(&database_url)
            .await
            .unwrap_or_else(|error| {
                panic!("customer-support test could not connect using TEST_DATABASE_URL: {error}")
            });
        db::run_migrations(&pool).await.unwrap_or_else(|error| {
            panic!("customer-support migrations failed using TEST_DATABASE_URL: {error}")
        });
        pool
    }

    /// Configure one isolated human platform administrator for this test run.
    fn support_test_config(username: String, email: String) -> Config {
        Config {
            environment: "test".to_string(),
            redis_url: None,
            auth_rate_limit_max_requests: 1_000,
            auth_global_rate_limit_max_requests: 10_000,
            enable_setup_wizard: false,
            enable_super_admin_bootstrap: true,
            super_admin_username: Some(username),
            super_admin_email: Some(email),
            super_admin_password: Some("CustomerSupportAdmin#123".to_string()),
            ..Default::default()
        }
    }

    /// Decode only the signed JWT payload so the test can bind an MFA proof to its JTI.
    fn jwt_payload(token: &str) -> Value {
        let encoded_payload = token
            .split('.')
            .nth(1)
            .expect("JWT must contain a payload segment");
        let payload = URL_SAFE_NO_PAD
            .decode(encoded_payload)
            .expect("JWT payload must use URL-safe base64 without padding");
        serde_json::from_slice(&payload).expect("JWT payload must be JSON")
    }

    /// Persist a test-only recent MFA proof after the normal MFA checks are covered elsewhere.
    async fn enable_recent_mfa_for_token(pool: &PgPool, user_id: &str, token_jti: &str) {
        db::save_pending_totp_credential(pool, user_id, "customer-support-test-seed")
            .await
            .expect("Test administrator MFA enrollment should be saved");
        assert!(db::enable_totp_credential(pool, user_id, 0)
            .await
            .expect("Test administrator MFA enrollment should be enabled"));
        sqlx::query(
            "INSERT INTO mfa_recent_verifications (user_id, token_jti, expires_at)
             VALUES ($1, $2, NOW() + INTERVAL '10 minutes')
             ON CONFLICT (user_id, token_jti) DO UPDATE
             SET verified_at = NOW(), expires_at = EXCLUDED.expires_at",
        )
        .bind(user_id)
        .bind(token_jti)
        .execute(pool)
        .await
        .expect("Test administrator MFA proof should be recorded");
    }

    struct SupportGrantBoundaryFixture {
        server: TestServer,
        pool: PgPool,
        admin_username: String,
        admin_password: String,
        human_token: String,
        machine_token: String,
        support_username: String,
        support_password: String,
        support_principal_id: String,
        organization_id: String,
        other_organization_id: String,
        admin_principal_id: String,
    }

    struct SupportGrantBoundaryActors {
        support_username: String,
        support_password: String,
        support_principal_id: String,
        organization_id: String,
        other_organization_id: String,
    }

    async fn create_support_grant_boundary_actors(
        pool: &PgPool,
        suffix: &str,
    ) -> SupportGrantBoundaryActors {
        let support_username = format!("customer-support-boundary-user-{suffix}");
        let support_password = "CustomerSupportBoundaryUser#123".to_string();
        let support_user = db::create_user(
            pool,
            &support_username,
            &format!("{support_username}@example.test"),
            Some(&support_password),
        )
        .await
        .expect("support user should be created");
        let support_user = db::set_user_class(
            pool,
            &support_user.id,
            keylo::models::USER_CLASS_INTERNAL_EMPLOYEE,
            Some("customer-support-boundary-test"),
        )
        .await
        .expect("support user class should be set")
        .expect("support user should still exist");
        let support_principal = db::get_principal_by_ref(pool, "user", &support_user.id)
            .await
            .expect("support principal lookup should succeed")
            .expect("support principal should exist");
        let support_role = db::get_role_by_name(pool, "customer_support")
            .await
            .expect("customer support role lookup should succeed")
            .expect("customer support role should exist");
        db::assign_role_to_user(pool, &support_user.id, &support_role.id)
            .await
            .expect("support role should be assigned");
        let organization = db::create_organization(
            pool,
            &format!("customer-support-boundary-a-{suffix}"),
            "Customer support boundary organization A",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("boundary organization A should be created");
        let other_organization = db::create_organization(
            pool,
            &format!("customer-support-boundary-b-{suffix}"),
            "Customer support boundary organization B",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("boundary organization B should be created");
        SupportGrantBoundaryActors {
            support_username,
            support_password,
            support_principal_id: support_principal.id,
            organization_id: organization.id,
            other_organization_id: other_organization.id,
        }
    }

    async fn setup_support_grant_boundary_fixture() -> SupportGrantBoundaryFixture {
        let pool = setup_support_test_pool().await;
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let admin_username = format!("customer-support-boundary-admin-{suffix}");
        let admin_password = "CustomerSupportBoundaryAdmin#123".to_string();
        let mut config = support_test_config(
            admin_username.clone(),
            format!("{admin_username}@example.test"),
        );
        config.super_admin_password = Some(admin_password.clone());
        config.mfa_require_for_admins = true;
        let database_url = std::env::var("TEST_DATABASE_URL").expect("test database URL exists");
        let server = TestServer::new(
            startup::init_app_router_with_db_and_admin(
                config,
                &database_url,
                SUPPORT_TEST_ADMIN_CLIENT_ID,
                SUPPORT_TEST_ADMIN_CLIENT_SECRET,
            )
            .await
            .expect("customer-support boundary application should initialize"),
        );
        let human_login = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": admin_username,
                "client_secret": admin_password
            }))
            .await;
        human_login.assert_status_ok();
        let human_token = human_login.json::<Value>()["access_token"]
            .as_str()
            .expect("human administrator login should return an access token")
            .to_string();
        let admin_user = db::get_user_by_username(&pool, &admin_username)
            .await
            .expect("boundary administrator lookup should succeed")
            .expect("boundary administrator should exist");
        let admin_principal = db::get_principal_by_ref(&pool, "user", &admin_user.id)
            .await
            .expect("boundary administrator principal lookup should succeed")
            .expect("boundary administrator principal should exist");

        let machine_login = server
            .post("/v1/admin/token")
            .json(&json!({
                "client_id": SUPPORT_TEST_ADMIN_CLIENT_ID,
                "client_secret": SUPPORT_TEST_ADMIN_CLIENT_SECRET
            }))
            .await;
        machine_login.assert_status_ok();
        let machine_token = machine_login.json::<Value>()["access_token"]
            .as_str()
            .expect("machine administrator login should return an access token")
            .to_string();
        let actors = create_support_grant_boundary_actors(&pool, &suffix).await;

        SupportGrantBoundaryFixture {
            server,
            pool,
            admin_username,
            admin_password,
            human_token,
            machine_token,
            support_username: actors.support_username,
            support_password: actors.support_password,
            support_principal_id: actors.support_principal_id,
            organization_id: actors.organization_id,
            other_organization_id: actors.other_organization_id,
            admin_principal_id: admin_principal.id,
        }
    }

    fn support_grant_payload(fixture: &SupportGrantBoundaryFixture) -> Value {
        json!({
            "support_principal_id": fixture.support_principal_id,
            "organization_id": fixture.organization_id,
            "reason": "Investigate a customer-reported sign-in failure",
            "operations": ["organization.read"],
            "expires_at": (Utc::now() + Duration::minutes(10)).to_rfc3339()
        })
    }

    #[tokio::test]
    async fn customer_support_grant_mutations_require_human_recent_factor() {
        let fixture = setup_support_grant_boundary_fixture().await;
        let payload = support_grant_payload(&fixture);
        let machine_create = fixture
            .server
            .post("/v1/admin/customer-support-grants")
            .add_header("Authorization", format!("Bearer {}", fixture.machine_token))
            .json(&payload)
            .await;
        assert_eq!(machine_create.status_code(), StatusCode::FORBIDDEN);

        let human_without_factor = fixture
            .server
            .post("/v1/admin/customer-support-grants")
            .add_header("Authorization", format!("Bearer {}", fixture.human_token))
            .json(&payload)
            .await;
        assert_eq!(human_without_factor.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            human_without_factor.json::<Value>()["error"],
            "mfa_enrollment_required"
        );

        let human_claims = jwt_payload(&fixture.human_token);
        let human_jti = human_claims["jti"]
            .as_str()
            .expect("human token should contain jti");
        let admin_user = db::get_user_by_username(&fixture.pool, &fixture.admin_username)
            .await
            .expect("boundary administrator lookup should succeed")
            .expect("boundary administrator should exist");
        enable_recent_mfa_for_token(&fixture.pool, &admin_user.id, human_jti).await;
        let created = fixture
            .server
            .post("/v1/admin/customer-support-grants")
            .add_header("Authorization", format!("Bearer {}", fixture.human_token))
            .json(&payload)
            .await;
        created.assert_status_ok();
        let grant_id = created.json::<Value>()["data"]["id"]
            .as_str()
            .expect("grant creation should return id")
            .to_string();

        let no_factor_login = fixture
            .server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": fixture.admin_username,
                "client_secret": fixture.admin_password
            }))
            .await;
        no_factor_login.assert_status_ok();
        let no_factor_token = no_factor_login.json::<Value>()["access_token"]
            .as_str()
            .expect("new human token should be returned")
            .to_string();
        let machine_revoke = fixture
            .server
            .delete(&format!("/v1/admin/customer-support-grants/{grant_id}"))
            .add_header("Authorization", format!("Bearer {}", fixture.machine_token))
            .json(&json!({"reason": "machine must not revoke"}))
            .await;
        assert_eq!(machine_revoke.status_code(), StatusCode::FORBIDDEN);
        let human_without_recent_factor = fixture
            .server
            .delete(&format!("/v1/admin/customer-support-grants/{grant_id}"))
            .add_header("Authorization", format!("Bearer {no_factor_token}"))
            .json(&json!({"reason": "recent factor required"}))
            .await;
        assert_eq!(
            human_without_recent_factor.status_code(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            human_without_recent_factor.json::<Value>()["error"],
            "mfa_required"
        );

        let revoked = fixture
            .server
            .delete(&format!("/v1/admin/customer-support-grants/{grant_id}"))
            .add_header("Authorization", format!("Bearer {}", fixture.human_token))
            .json(&json!({"reason": "Investigation is complete"}))
            .await;
        revoked.assert_status_ok();
        let logs = db::list_customer_support_audit_logs(
            &fixture.pool,
            None,
            Some(&fixture.admin_principal_id),
            Some(&grant_id),
            None,
            None,
            20,
            0,
        )
        .await
        .expect("grant audit logs should be queryable");
        assert!(logs.iter().any(|log| log.operation == "grant.created"));
        assert!(logs.iter().any(|log| log.operation == "grant.revoked"));
    }

    #[tokio::test]
    async fn customer_support_grant_context_rejects_other_organization() {
        let fixture = setup_support_grant_boundary_fixture().await;
        let human_claims = jwt_payload(&fixture.human_token);
        let human_jti = human_claims["jti"]
            .as_str()
            .expect("human token should contain jti");
        let admin_user = db::get_user_by_username(&fixture.pool, &fixture.admin_username)
            .await
            .expect("boundary administrator lookup should succeed")
            .expect("boundary administrator should exist");
        enable_recent_mfa_for_token(&fixture.pool, &admin_user.id, human_jti).await;
        let created = fixture
            .server
            .post("/v1/admin/customer-support-grants")
            .add_header("Authorization", format!("Bearer {}", fixture.human_token))
            .json(&support_grant_payload(&fixture))
            .await;
        created.assert_status_ok();
        let grant_id = created.json::<Value>()["data"]["id"]
            .as_str()
            .expect("grant creation should return id")
            .to_string();
        let support_login = fixture
            .server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": fixture.support_username,
                "client_secret": fixture.support_password
            }))
            .await;
        support_login.assert_status_ok();
        let support_token = support_login.json::<Value>()["access_token"]
            .as_str()
            .expect("support token should be returned")
            .to_string();
        let context = fixture
            .server
            .post("/v1/customer-support/context")
            .add_header("Authorization", format!("Bearer {support_token}"))
            .json(&json!({"grant_id": grant_id}))
            .await;
        context.assert_status_ok();
        let context_token = context.json::<Value>()["access_token"]
            .as_str()
            .expect("support context token should be returned")
            .to_string();
        let cross_organization = fixture
            .server
            .get(&format!(
                "/v1/customer-support/organizations/{}",
                fixture.other_organization_id
            ))
            .add_header("Authorization", format!("Bearer {context_token}"))
            .await;
        assert_eq!(cross_organization.status_code(), StatusCode::FORBIDDEN);
        let audit_logs = db::list_customer_support_audit_logs(
            &fixture.pool,
            Some(&fixture.other_organization_id),
            None,
            Some(&grant_id),
            Some("organization.read"),
            Some("deny"),
            20,
            0,
        )
        .await
        .expect("cross-organization audit logs should be queryable");
        assert!(!audit_logs.is_empty());
    }

    #[tokio::test]
    async fn customer_support_grant_is_live_tenant_bound_and_audited() {
        let pool = setup_support_test_pool().await;
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let admin_username = format!("customer-support-admin-{suffix}");
        let admin_email = format!("{admin_username}@example.test");
        let config = support_test_config(admin_username.clone(), admin_email);
        let database_url = std::env::var("TEST_DATABASE_URL").expect("test database URL exists");
        let server = TestServer::new(
            startup::init_app_router_with_db_and_admin(
                config,
                &database_url,
                SUPPORT_TEST_ADMIN_CLIENT_ID,
                SUPPORT_TEST_ADMIN_CLIENT_SECRET,
            )
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "customer-support test application initialization failed using TEST_DATABASE_URL: {error}"
                )
            }),
        );

        let admin_login = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": admin_username,
                "client_secret": "CustomerSupportAdmin#123"
            }))
            .await;
        admin_login.assert_status_ok();
        let admin_token = admin_login.json::<Value>()["access_token"]
            .as_str()
            .expect("human administrator login must return an access token")
            .to_string();
        let admin_user = db::get_user_by_username(&pool, &admin_username)
            .await
            .expect("bootstrap administrator should be queryable")
            .expect("bootstrap administrator should exist");
        let admin_jti = jwt_payload(&admin_token)["jti"]
            .as_str()
            .expect("administrator access token should contain jti")
            .to_string();
        enable_recent_mfa_for_token(&pool, &admin_user.id, &admin_jti).await;

        let introspection_service_id = format!("customer-support-introspection-{suffix}");
        let service_scopes = vec!["read".to_string()];
        let service_audiences = vec!["admin-backend".to_string()];
        db::create_service_client(
            &pool,
            db::CreateServiceClientParams {
                service_id: &introspection_service_id,
                service_secret: "CustomerSupportIntrospection#123",
                name: "Customer support introspection service",
                description: None,
                organization_id: None,
                allowed_scopes: &service_scopes,
                allowed_audiences: &service_audiences,
                integration_type: "third_party",
                introspection_allowed: true,
                token_ttl_seconds: None,
                owner: None,
                contact: None,
            },
        )
        .await
        .expect("platform introspection service should be created");
        let service_login = server
            .post("/v1/service/token")
            .json(&json!({
                "service_id": introspection_service_id,
                "service_secret": "CustomerSupportIntrospection#123",
                "audience": "admin-backend",
                "scope": "read"
            }))
            .await;
        service_login.assert_status_ok();
        let introspection_service_token = service_login.json::<Value>()["access_token"]
            .as_str()
            .expect("introspection service token endpoint should return an access token")
            .to_string();

        let support_user = db::create_user(
            &pool,
            &format!("customer-support-user-{suffix}"),
            &format!("customer-support-user-{suffix}@example.test"),
            Some(SUPPORT_USER_PASSWORD),
        )
        .await
        .expect("support user should be created");
        let support_user = db::set_user_class(
            &pool,
            &support_user.id,
            keylo::models::USER_CLASS_INTERNAL_EMPLOYEE,
            Some("customer-support-integration-test"),
        )
        .await
        .expect("support user should be promoted to an internal employee")
        .expect("support user should still exist");
        let support_principal = db::get_principal_by_ref(&pool, "user", &support_user.id)
            .await
            .expect("support user principal should be queryable")
            .expect("support user principal should exist");
        let customer_support_role = db::get_role_by_name(&pool, "customer_support")
            .await
            .expect("customer_support role should be queryable")
            .expect("customer_support role should be installed by migration");
        db::assign_role_to_user(&pool, &support_user.id, &customer_support_role.id)
            .await
            .expect("internal support user should receive the fixed support role");

        let organization_a = db::create_organization(
            &pool,
            &format!("customer-support-a-{suffix}"),
            "Customer support organization A",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("first customer organization should be created");
        let organization_b = db::create_organization(
            &pool,
            &format!("customer-support-b-{suffix}"),
            "Customer support organization B",
            keylo::models::ORGANIZATION_KIND_CUSTOMER,
        )
        .await
        .expect("second customer organization should be created");

        let mut customer_principal_ids = Vec::new();
        for index in 1..=2 {
            let customer = db::create_user(
                &pool,
                &format!("customer-support-member-{index}-{suffix}"),
                &format!("customer-support-member-{index}-{suffix}@example.test"),
                Some("CustomerSupportMember#123"),
            )
            .await
            .expect("customer member should be created");
            let principal = db::get_principal_by_ref(&pool, "user", &customer.id)
                .await
                .expect("customer member principal should be queryable")
                .expect("customer member principal should exist");
            db::upsert_organization_membership(
                &pool,
                &organization_a.id,
                &principal.id,
                "active",
                Some("customer-support-integration-test"),
                None,
            )
            .await
            .expect("customer member should have an active organization membership");
            customer_principal_ids.push(principal.id);
        }

        let resource_app = format!("customer-support-resource-{suffix}");
        let no_permission_ids = Vec::new();
        for index in 1..=2 {
            db::create_resource_in_organization(
                &pool,
                Some(&organization_a.id),
                db::CreateResourceParams {
                    app: &resource_app,
                    resource_type: "diagnostic",
                    code: &format!("resource-{index}"),
                    name: &format!("Customer support resource {index}"),
                    parent_id: None,
                    display_order: index,
                    description: None,
                    metadata: None,
                    permission_ids: &no_permission_ids,
                },
            )
            .await
            .expect("customer-support resource should be created");
        }

        let authorization_permission = format!("customer-support.pagination.{suffix}");
        for principal_id in &customer_principal_ids {
            db::create_authorization_audit_log_in_organization(
                &pool,
                Some(&organization_a.id),
                Some(principal_id),
                "allow",
                Some(&authorization_permission),
                None,
                Some("customer-support pagination integration test"),
            )
            .await
            .expect("customer-support authorization audit should be created");
        }

        let refresh_client_id = format!("customer-support-refresh-client-{suffix}");
        for (index, principal_id) in customer_principal_ids.iter().enumerate() {
            db::create_refresh_session(
                &pool,
                db::CreateRefreshSessionParams {
                    session_id: &format!("customer-support-session-{index}-{suffix}"),
                    principal_id,
                    client_id: &refresh_client_id,
                    organization_id: Some(&organization_a.id),
                    refresh_token_id: &format!("customer-support-token-id-{index}-{suffix}"),
                    refresh_token: &format!("customer-support-token-{index}-{suffix}"),
                    access_jti: &format!("customer-support-access-{index}-{suffix}"),
                    login_ip: Some("127.0.0.1"),
                    user_agent: Some("customer-support-pagination-test"),
                    expires_at: Utc::now().timestamp() + 600,
                },
            )
            .await
            .expect("customer-support refresh session should be created");
        }
        assert!(
            db::get_active_organization_membership(
                &pool,
                &organization_a.id,
                &support_principal.id
            )
            .await
            .expect("support membership lookup should succeed")
            .is_none(),
            "customer support access must not be represented as customer membership"
        );

        let same_actor_error = db::create_customer_support_access_grant(
            &pool,
            keylo::models::CreateCustomerSupportAccessGrantParams {
                support_principal_id: &support_principal.id,
                organization_id: &organization_a.id,
                reason: "same actor separation of duties check",
                granted_by_principal_id: &support_principal.id,
                expires_at: (Utc::now() + Duration::minutes(10)).naive_utc(),
                operations: &["organization.read".to_string()],
            },
        )
        .await
        .expect_err("support actor must not approve its own temporary grant");
        assert_eq!(
            same_actor_error.to_string(),
            "customer_support_separation_of_duties_required"
        );

        let grant_response = server
            .post("/v1/admin/customer-support-grants")
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({
                "support_principal_id": support_principal.id,
                "organization_id": organization_a.id,
                "reason": "Investigate a customer-reported sign-in failure",
                "operations": [
                    "organization.read",
                    "membership.read",
                    "resource.read",
                    "authorization_audit.read",
                    "refresh_session.read"
                ],
                "expires_at": (Utc::now() + Duration::minutes(10)).to_rfc3339()
            }))
            .await;
        grant_response.assert_status_ok();
        let grant_body = grant_response.json::<Value>();
        let grant_id = grant_body["data"]["id"]
            .as_str()
            .expect("grant creation should return its identifier")
            .to_string();
        assert_eq!(
            grant_body["data"]["operations"],
            json!([
                "authorization_audit.read",
                "membership.read",
                "organization.read",
                "refresh_session.read",
                "resource.read"
            ])
        );

        let grant_list_response = server
            .get(&format!(
                "/v1/admin/customer-support-grants?organization_id={}&limit=1&offset=0",
                organization_a.id
            ))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .await;
        grant_list_response.assert_status_ok();
        let grant_list_body = grant_list_response.json::<Value>();
        assert_eq!(grant_list_body["pagination"]["limit"], 1);
        assert_eq!(grant_list_body["pagination"]["offset"], 0);
        assert_eq!(grant_list_body["pagination"]["has_more"], false);

        let support_login = server
            .post("/v1/auth/token")
            .json(&json!({
                "client_id": support_user.username,
                "client_secret": SUPPORT_USER_PASSWORD
            }))
            .await;
        support_login.assert_status_ok();
        let support_access_token = support_login.json::<Value>()["access_token"]
            .as_str()
            .expect("support user login should return an access token")
            .to_string();
        let context_response = server
            .post("/v1/customer-support/context")
            .add_header("Authorization", format!("Bearer {support_access_token}"))
            .json(&json!({ "grant_id": grant_id }))
            .await;
        context_response.assert_status_ok();
        let context_body = context_response.json::<Value>();
        assert!(
            context_body.get("refresh_token").is_none(),
            "the support context exchange must never mint a refresh token"
        );
        let context_token = context_body["access_token"]
            .as_str()
            .expect("context exchange should return a dedicated access token")
            .to_string();
        let context_claims = jwt_payload(&context_token);
        assert_eq!(context_claims["token_type"], "customer_support_access");
        assert_eq!(context_claims["organization_id"], organization_a.id);
        let organization_tenant_id: String =
            sqlx::query_scalar("SELECT tenant_id FROM organizations WHERE id = $1")
                .bind(&organization_a.id)
                .fetch_one(&pool)
                .await
                .expect("customer-support organization Tenant should be queryable");
        assert_eq!(context_claims["tenant_id"], organization_tenant_id);
        assert_eq!(context_claims["customer_support_grant_id"], grant_id);
        assert_eq!(
            context_claims["scope"],
            json!([
                "authorization_audit.read",
                "membership.read",
                "organization.read",
                "refresh_session.read",
                "resource.read"
            ])
        );

        let active_introspection = server
            .post("/v1/auth/introspect")
            .add_header(
                "Authorization",
                format!("Bearer {introspection_service_token}"),
            )
            .json(&json!({ "token": context_token }))
            .await;
        active_introspection.assert_status_ok();
        assert_eq!(active_introspection.json::<Value>()["active"], true);

        let allowed_read = server
            .get(&format!(
                "/v1/customer-support/organizations/{}",
                organization_a.id
            ))
            .add_header("Authorization", format!("Bearer {context_token}"))
            .await;
        allowed_read.assert_status_ok();
        assert_eq!(
            allowed_read.json::<Value>()["data"]["id"],
            organization_a.id
        );

        let membership_page = server
            .get(&format!(
                "/v1/customer-support/organizations/{}/memberships?limit=1&offset=0",
                organization_a.id
            ))
            .add_header("Authorization", format!("Bearer {context_token}"))
            .await;
        membership_page.assert_status_ok();
        let membership_page_body = membership_page.json::<Value>();
        assert_eq!(membership_page_body["data"].as_array().unwrap().len(), 1);
        assert_eq!(membership_page_body["pagination"]["limit"], 1);
        assert_eq!(membership_page_body["pagination"]["offset"], 0);
        assert_eq!(membership_page_body["pagination"]["has_more"], true);
        assert_eq!(membership_page_body["pagination"]["next_offset"], 1);

        let membership_last_page = server
            .get(&format!(
                "/v1/customer-support/organizations/{}/memberships?limit=1&offset=1",
                organization_a.id
            ))
            .add_header("Authorization", format!("Bearer {context_token}"))
            .await;
        membership_last_page.assert_status_ok();
        let membership_last_page_body = membership_last_page.json::<Value>();
        assert_eq!(
            membership_last_page_body["data"].as_array().unwrap().len(),
            1
        );
        assert_eq!(membership_last_page_body["pagination"]["has_more"], false);
        assert!(membership_last_page_body["pagination"]["next_offset"].is_null());

        let resource_page = server
            .get(&format!(
                "/v1/customer-support/organizations/{}/resources?app={}&limit=1&offset=0",
                organization_a.id, resource_app
            ))
            .add_header("Authorization", format!("Bearer {context_token}"))
            .await;
        resource_page.assert_status_ok();
        let resource_page_body = resource_page.json::<Value>();
        assert_eq!(resource_page_body["data"].as_array().unwrap().len(), 1);
        assert_eq!(resource_page_body["pagination"]["limit"], 1);
        assert_eq!(resource_page_body["pagination"]["offset"], 0);
        assert_eq!(resource_page_body["pagination"]["has_more"], true);
        assert_eq!(resource_page_body["pagination"]["next_offset"], 1);

        let resource_last_page = server
            .get(&format!(
                "/v1/customer-support/organizations/{}/resources?app={}&limit=1&offset=1",
                organization_a.id, resource_app
            ))
            .add_header("Authorization", format!("Bearer {context_token}"))
            .await;
        resource_last_page.assert_status_ok();
        let resource_last_page_body = resource_last_page.json::<Value>();
        assert_eq!(resource_last_page_body["data"].as_array().unwrap().len(), 1);
        assert_eq!(resource_last_page_body["pagination"]["has_more"], false);
        assert!(resource_last_page_body["pagination"]["next_offset"].is_null());

        let authorization_audit_page = server
            .get(&format!(
                "/v1/customer-support/organizations/{}/authorization-audit-logs?permission_name={}&limit=1&offset=0",
                organization_a.id, authorization_permission
            ))
            .add_header("Authorization", format!("Bearer {context_token}"))
            .await;
        authorization_audit_page.assert_status_ok();
        let authorization_audit_page_body = authorization_audit_page.json::<Value>();
        assert_eq!(
            authorization_audit_page_body["data"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(authorization_audit_page_body["pagination"]["limit"], 1);
        assert_eq!(authorization_audit_page_body["pagination"]["offset"], 0);
        assert_eq!(
            authorization_audit_page_body["pagination"]["has_more"],
            true
        );
        assert_eq!(
            authorization_audit_page_body["pagination"]["next_offset"],
            1
        );

        let authorization_audit_last_page = server
            .get(&format!(
                "/v1/customer-support/organizations/{}/authorization-audit-logs?permission_name={}&limit=1&offset=1",
                organization_a.id, authorization_permission
            ))
            .add_header("Authorization", format!("Bearer {context_token}"))
            .await;
        authorization_audit_last_page.assert_status_ok();
        let authorization_audit_last_page_body = authorization_audit_last_page.json::<Value>();
        assert_eq!(
            authorization_audit_last_page_body["data"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            authorization_audit_last_page_body["pagination"]["has_more"],
            false
        );
        assert!(authorization_audit_last_page_body["pagination"]["next_offset"].is_null());

        let refresh_session_page = server
            .get(&format!(
                "/v1/customer-support/organizations/{}/refresh-sessions?client_id={}&limit=1&offset=0",
                organization_a.id, refresh_client_id
            ))
            .add_header("Authorization", format!("Bearer {context_token}"))
            .await;
        refresh_session_page.assert_status_ok();
        let refresh_session_page_body = refresh_session_page.json::<Value>();
        assert_eq!(
            refresh_session_page_body["data"].as_array().unwrap().len(),
            1
        );
        assert_eq!(refresh_session_page_body["pagination"]["limit"], 1);
        assert_eq!(refresh_session_page_body["pagination"]["offset"], 0);
        assert_eq!(refresh_session_page_body["pagination"]["has_more"], true);
        assert_eq!(refresh_session_page_body["pagination"]["next_offset"], 1);

        let refresh_session_last_page = server
            .get(&format!(
                "/v1/customer-support/organizations/{}/refresh-sessions?client_id={}&limit=1&offset=1",
                organization_a.id, refresh_client_id
            ))
            .add_header("Authorization", format!("Bearer {context_token}"))
            .await;
        refresh_session_last_page.assert_status_ok();
        let refresh_session_last_page_body = refresh_session_last_page.json::<Value>();
        assert_eq!(
            refresh_session_last_page_body["data"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            refresh_session_last_page_body["pagination"]["has_more"],
            false
        );
        assert!(refresh_session_last_page_body["pagination"]["next_offset"].is_null());

        let cross_organization_read = server
            .get(&format!(
                "/v1/customer-support/organizations/{}",
                organization_b.id
            ))
            .add_header("Authorization", format!("Bearer {context_token}"))
            .await;
        assert_eq!(cross_organization_read.status_code(), StatusCode::FORBIDDEN);

        let revoke_response = server
            .delete(&format!("/v1/admin/customer-support-grants/{grant_id}"))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .json(&json!({ "reason": "Customer investigation is complete" }))
            .await;
        revoke_response.assert_status_ok();
        assert!(revoke_response.json::<Value>()["data"]["revoked_at"].is_string());

        let revoked_read = server
            .get(&format!(
                "/v1/customer-support/organizations/{}",
                organization_a.id
            ))
            .add_header("Authorization", format!("Bearer {context_token}"))
            .await;
        assert_eq!(revoked_read.status_code(), StatusCode::FORBIDDEN);

        let revoked_introspection = server
            .post("/v1/auth/introspect")
            .add_header(
                "Authorization",
                format!("Bearer {introspection_service_token}"),
            )
            .json(&json!({ "token": context_token }))
            .await;
        revoked_introspection.assert_status_ok();
        assert_eq!(revoked_introspection.json::<Value>()["active"], false);

        let audit_list_response = server
            .get(&format!(
                "/v1/admin/customer-support-audit-logs?grant_id={grant_id}"
            ))
            .add_header("Authorization", format!("Bearer {admin_token}"))
            .await;
        audit_list_response.assert_status_ok();
        let audit_list_body = audit_list_response.json::<Value>();
        assert!(audit_list_body["data"]
            .as_array()
            .is_some_and(|entries| entries.len() >= 5));
        assert_eq!(audit_list_body["pagination"]["limit"], 50);
        assert_eq!(audit_list_body["pagination"]["offset"], 0);
        assert_eq!(audit_list_body["pagination"]["has_more"], false);

        let audit_logs = db::list_customer_support_audit_logs(
            &pool,
            None,
            None,
            Some(&grant_id),
            None,
            None,
            100,
            0,
        )
        .await
        .expect("support audit logs should be queryable");
        assert!(audit_logs.iter().any(|entry| {
            entry.operation == "grant.created"
                && entry.outcome == "allow"
                && entry.target_id.as_deref() == Some(grant_id.as_str())
        }));
        assert!(audit_logs.iter().any(|entry| {
            entry.operation == "context.issued"
                && entry.outcome == "allow"
                && entry.actor_principal_id.as_deref() == Some(support_principal.id.as_str())
        }));
        assert!(audit_logs.iter().any(|entry| {
            entry.operation == "organization.read"
                && entry.outcome == "allow"
                && entry.organization_id == organization_a.id
        }));
        assert!(audit_logs.iter().any(|entry| {
            entry.operation == "organization.read"
                && entry.outcome == "deny"
                && entry.organization_id == organization_b.id
                && entry.denial_reason.as_deref() == Some("customer_support_organization_mismatch")
        }));
        assert!(audit_logs.iter().any(|entry| {
            entry.operation == "grant.revoked"
                && entry.outcome == "allow"
                && entry.target_id.as_deref() == Some(grant_id.as_str())
        }));
    }
}
