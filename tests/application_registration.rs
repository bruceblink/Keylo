//! Application registration acceptance against a disposable PostgreSQL 17 database.
//!
//! The test exercises the organization-manager API boundary, tenant isolation,
//! lifecycle transitions, audit redaction, and the non-bypass RLS policy.

#[path = "support/application_registration.rs"]
mod support;

use anyhow::{Context, Result};
use keylo::{
    db,
    models::{CreateApplicationRequest, UpdateApplicationRequest},
};
use serde_json::{json, Value};
use support::{
    application_count_with_scope, assert_generated_role_name, create_member, create_runtime_role,
    create_tenant_organization, drop_database, drop_runtime_role, fresh_database,
    login_platform_admin, login_user, test_server,
};
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the application registration Rust acceptance step"]
async fn application_registration_enforces_scope_lifecycle_and_http_boundaries() -> Result<()> {
    let (maintenance_url, database_name, database_url, pool) = fresh_database().await?;
    let role_name = format!(
        "application_registration_runtime_{}",
        Uuid::new_v4().simple()
    );
    assert_generated_role_name(&role_name);

    let result = async {
        db::run_migrations(&pool).await?;
        db::run_migrations(&pool)
            .await
            .context("all migrations must be replayable")?;
        let migration = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/migrations/20261225080000_add_applications.sql"
        ))?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(migration))
            .execute(&pool)
            .await
            .context("application migration body must be safe to replay")?;
        assert!(db::migration_status(&pool).await?.current);

        let suffix = Uuid::new_v4().simple().to_string();
        let (tenant_a, organization_a) = create_tenant_organization(&pool, &suffix, "a").await?;
        let (tenant_b, organization_b) = create_tenant_organization(&pool, &suffix, "b").await?;
        let (owner_a, principal_a) =
            create_member(&pool, &organization_a, &suffix, "owner-a", "owner").await?;
        let (member_a, principal_member_a) =
            create_member(&pool, &organization_a, &suffix, "member-a", "member").await?;
        let (owner_b, principal_b) =
            create_member(&pool, &organization_b, &suffix, "owner-b", "owner").await?;

        let app_a = db::create_application_as_organization_manager(
            &pool,
            &organization_a,
            &principal_a.id,
            &CreateApplicationRequest {
                slug: "tenant-a-app".to_owned(),
                name: "Tenant A Application".to_owned(),
                description: Some("private-description-marker".to_owned()),
                kind: "web".to_owned(),
                contact_email: Some("owner-a@example.test".to_owned()),
                api_base_url: Some("https://tenant-a.example.test/api".to_owned()),
            },
        )
        .await?;
        assert_eq!(app_a.tenant_id, tenant_a);
        assert_eq!(app_a.organization_id, organization_a);
        assert_eq!(app_a.status, "active");
        let app_b = db::create_application_as_organization_manager(
            &pool,
            &organization_b,
            &principal_b.id,
            &CreateApplicationRequest {
                slug: "tenant-b-app".to_owned(),
                name: "Tenant B Application".to_owned(),
                description: None,
                kind: "api".to_owned(),
                contact_email: None,
                api_base_url: None,
            },
        )
        .await?;
        assert_eq!(app_b.tenant_id, tenant_b);
        assert_ne!(app_a.tenant_id, app_b.tenant_id);

        let duplicate = db::create_application_as_organization_manager(
            &pool,
            &organization_a,
            &principal_a.id,
            &CreateApplicationRequest {
                slug: "tenant-a-app".to_owned(),
                name: "Duplicate Application".to_owned(),
                description: None,
                kind: "web".to_owned(),
                contact_email: None,
                api_base_url: None,
            },
        )
        .await;
        assert!(duplicate.is_err(), "duplicate organization slug must fail");

        let member_denied = db::create_application_as_organization_manager(
            &pool,
            &organization_a,
            &principal_member_a.id,
            &CreateApplicationRequest {
                slug: "member-denied".to_owned(),
                name: "Member denied".to_owned(),
                description: None,
                kind: "web".to_owned(),
                contact_email: None,
                api_base_url: None,
            },
        )
        .await
        .expect_err("organization member cannot register an application");
        assert_eq!(
            member_denied.to_string(),
            "organization_manager_role_required"
        );

        let cross_organization_denied = db::create_application_as_organization_manager(
            &pool,
            &organization_a,
            &principal_b.id,
            &CreateApplicationRequest {
                slug: "cross-organization-denied".to_owned(),
                name: "Cross organization denied".to_owned(),
                description: None,
                kind: "web".to_owned(),
                contact_email: None,
                api_base_url: None,
            },
        )
        .await
        .expect_err("Tenant B manager cannot create in Tenant A");
        assert_eq!(
            cross_organization_denied.to_string(),
            "organization_manager_membership_not_found"
        );

        let disabled = db::update_application_as_organization_manager(
            &pool,
            &organization_a,
            &principal_a.id,
            &app_a.id,
            &UpdateApplicationRequest {
                name: None,
                description: None,
                kind: None,
                contact_email: None,
                api_base_url: None,
                status: Some("disabled".to_owned()),
            },
        )
        .await?
        .context("application disable result")?;
        assert_eq!(disabled.status, "disabled");
        let restored = db::update_application_as_organization_manager(
            &pool,
            &organization_a,
            &principal_a.id,
            &app_a.id,
            &UpdateApplicationRequest {
                name: None,
                description: None,
                kind: None,
                contact_email: None,
                api_base_url: None,
                status: Some("active".to_owned()),
            },
        )
        .await?
        .context("application restore result")?;
        assert_eq!(restored.status, "active");

        create_runtime_role(&pool, &role_name).await?;
        assert_eq!(
            application_count_with_scope(&pool, &role_name, "", None).await?,
            0,
            "non-bypass role must not read applications without a scope"
        );
        assert_eq!(
            application_count_with_scope(&pool, &role_name, "tenant", Some(&tenant_a)).await?,
            1,
            "Tenant A scope must expose only Tenant A applications"
        );
        assert_eq!(
            application_count_with_scope(&pool, &role_name, "tenant", Some(&tenant_b)).await?,
            1,
            "Tenant B scope must expose only Tenant B applications"
        );

        let server = test_server(&database_url).await?;
        let owner_a_token = login_user(&server, &owner_a.username, &organization_a).await?;
        let member_a_token = login_user(&server, &member_a.username, &organization_a).await?;
        let owner_b_token = login_user(&server, &owner_b.username, &organization_b).await?;
        let platform_token = login_platform_admin(&server).await?;

        let path = format!("/v1/organizations/{organization_a}/applications");
        let anonymous = server.get(&path).await;
        assert_eq!(anonymous.status_code(), 401);

        let platform_without_context = server
            .get(&path)
            .add_header("Authorization", format!("Bearer {platform_token}"))
            .await;
        assert_eq!(platform_without_context.status_code(), 403);

        let created = server
            .post(&path)
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({
                "slug": "http-application",
                "name": "HTTP Application",
                "description": "HTTP registration",
                "kind": "api",
                "contact_email": "http-owner@example.test",
                "api_base_url": "https://http.example.test/api"
            }))
            .await;
        assert_eq!(created.status_code(), 200);
        let created_body: Value = created.json();
        let created_text = created_body.to_string();
        assert!(!created_text.contains("secret"));
        assert!(!created_text.contains("token"));
        let http_application_id = created_body["data"]["id"]
            .as_str()
            .context("HTTP application id")?
            .to_owned();

        let duplicate_http = server
            .post(&path)
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({
                "slug": "http-application",
                "name": "Duplicate HTTP Application",
                "kind": "web"
            }))
            .await;
        assert_eq!(duplicate_http.status_code(), 409);

        let invalid_secret_field = server
            .post(&path)
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({
                "slug": "unknown-secret-field",
                "name": "Unknown secret field",
                "kind": "web",
                "client_secret": "must-not-be-accepted"
            }))
            .await;
        assert_eq!(invalid_secret_field.status_code(), 422);

        let member_forbidden = server
            .get(&format!("{path}/{http_application_id}"))
            .add_header("Authorization", format!("Bearer {member_a_token}"))
            .await;
        assert_eq!(member_forbidden.status_code(), 403);

        let cross_organization = server
            .get(&format!("{path}/{http_application_id}"))
            .add_header("Authorization", format!("Bearer {owner_b_token}"))
            .await;
        assert_eq!(cross_organization.status_code(), 403);

        let unknown_application = server
            .get(&format!("{path}/{}", Uuid::new_v4().simple()))
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .await;
        assert_eq!(unknown_application.status_code(), 404);

        let disabled_http = server
            .put(&format!("{path}/{http_application_id}"))
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({"status": "disabled"}))
            .await;
        assert_eq!(disabled_http.status_code(), 200);
        let disabled_body: Value = disabled_http.json();
        assert_eq!(disabled_body["data"]["status"], "disabled");
        let disabled_text = disabled_body.to_string();
        assert!(!disabled_text.contains("secret"));
        assert!(!disabled_text.contains("token"));

        let listed_disabled = server
            .get(&format!("{path}?status=disabled"))
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .await;
        assert_eq!(listed_disabled.status_code(), 200);
        assert_eq!(
            listed_disabled.json::<Value>()["data"][0]["status"],
            "disabled"
        );

        let restored_http = server
            .put(&format!("{path}/{http_application_id}"))
            .add_header("Authorization", format!("Bearer {owner_a_token}"))
            .json(&json!({"status": "active"}))
            .await;
        assert_eq!(restored_http.status_code(), 200);

        let pool_a = pool.clone();
        let pool_b = pool.clone();
        let update_a = UpdateApplicationRequest {
            name: Some("Concurrent name A".to_owned()),
            description: None,
            kind: None,
            contact_email: None,
            api_base_url: None,
            status: None,
        };
        let update_b = UpdateApplicationRequest {
            name: Some("Concurrent name B".to_owned()),
            description: Some("Concurrent description".to_owned()),
            kind: None,
            contact_email: None,
            api_base_url: None,
            status: None,
        };
        let (concurrent_a, concurrent_b) = tokio::join!(
            db::update_application_as_organization_manager(
                &pool_a,
                &organization_a,
                &principal_a.id,
                &app_a.id,
                &update_a,
            ),
            db::update_application_as_organization_manager(
                &pool_b,
                &organization_a,
                &principal_a.id,
                &app_a.id,
                &update_b,
            )
        );
        assert!(concurrent_a?.is_some());
        assert!(concurrent_b?.is_some());
        let final_application = db::get_application_as_organization_manager(
            &pool,
            &organization_a,
            &principal_a.id,
            &app_a.id,
        )
        .await?
        .context("concurrent application remains readable")?;
        assert_eq!(final_application.status, "active");

        let mut audit_transaction = pool.begin().await?;
        db::set_global_scope(&mut audit_transaction).await?;
        let audit_details: Vec<String> = sqlx::query_scalar(
            "SELECT detail FROM audit_logs
             WHERE event_type LIKE 'application.%'
             ORDER BY created_at, id",
        )
        .fetch_all(&mut *audit_transaction)
        .await?;
        audit_transaction.commit().await?;
        assert!(!audit_details.is_empty());
        assert!(audit_details
            .iter()
            .all(|detail| !detail.contains("private-description-marker")));
        assert!(audit_details
            .iter()
            .all(|detail| !detail.contains("owner-a@example.test")));
        Ok::<(), anyhow::Error>(())
    }
    .await;

    pool.close().await;
    let role_cleanup = drop_runtime_role(&maintenance_url, &role_name).await;
    let database_cleanup = drop_database(&maintenance_url, &database_name).await;
    role_cleanup?;
    database_cleanup?;
    result
}
