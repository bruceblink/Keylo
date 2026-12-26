//! PostgreSQL-backed certificate inventory and human permission acceptance.

use axum::http::StatusCode;
use axum_test::TestServer;
use chrono::{Duration, Utc};
use keylo::{
    config::{Config, KeyloMode},
    db,
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, RecordCertificateParams, RevokeCertificateParams,
        USER_CLASS_INTERNAL_EMPLOYEE,
    },
    startup,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

const PATH: &str = "/v1/admin/private-ca/certificates";
const HUMAN_PASSWORD: &str = "InventoryHumanTest#123";
const MACHINE_ID: &str = "inventory-test-machine";
const MACHINE_PASSWORD: &str = "InventoryMachineTest#123";

struct Fixture {
    server: TestServer,
    admin_server: TestServer,
    pool: PgPool,
    username: String,
}

async fn setup() -> Fixture {
    let url = std::env::var("TEST_DATABASE_URL").expect("fresh PostgreSQL 17 is required");
    let username = format!("inventory-{}", Uuid::new_v4().simple());
    let config = Config {
        environment: "test".into(),
        mode: KeyloMode::StandalonePki,
        database_url: url.clone(),
        redis_url: None,
        oauth_state_backend: "postgres".into(),
        security_state_backend: "postgres".into(),
        enable_setup_wizard: false,
        enable_super_admin_bootstrap: true,
        super_admin_username: Some(username.clone()),
        super_admin_email: Some(format!("{username}@example.test")),
        super_admin_password: Some(HUMAN_PASSWORD.into()),
        mfa_require_for_admins: false,
        ..Config::default()
    };
    let mut admin_config = config.clone();
    admin_config.mode = KeyloMode::StandaloneAdmin;
    admin_config.enable_super_admin_bootstrap = false;
    let app =
        startup::init_app_router_with_db_and_admin(config, &url, MACHINE_ID, MACHINE_PASSWORD)
            .await
            .expect("initialize Keylo");
    let admin_app = startup::init_app_router_with_db_and_admin(
        admin_config,
        &url,
        MACHINE_ID,
        MACHINE_PASSWORD,
    )
    .await
    .expect("initialize admin token issuer");
    let pool = db::init_db_pool(&url)
        .await
        .expect("initialize database pool");
    Fixture {
        server: TestServer::new(app),
        admin_server: TestServer::new(admin_app),
        pool,
        username,
    }
}

async fn token(server: &TestServer, path: &str, username: &str, password: &str) -> String {
    let response = server
        .post(path)
        .json(&json!({"client_id": username, "client_secret": password}))
        .await;
    response.assert_status_ok();
    response.json::<Value>()["access_token"]
        .as_str()
        .unwrap()
        .into()
}

async fn organization(pool: &PgPool) -> String {
    let id = Uuid::new_v4().to_string();
    let tenant = format!("inventory-tenant-{id}");
    sqlx::query("INSERT INTO tenants (id, slug, name, status) VALUES ($1, $1, $1, 'active')")
        .bind(&tenant)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO organizations (id, slug, name, kind, status, tenant_id) VALUES ($1, $1, $1, 'customer', 'active', $2)")
        .bind(&id).bind(tenant).execute(pool).await.unwrap();
    id
}

async fn seed_certificate(pool: &PgPool, organization: Option<&str>) -> (String, String) {
    let id = Uuid::new_v4().simple().to_string();
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: organization,
            name: &format!("{id}.test"),
        },
    )
    .await
    .unwrap();
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "inventory",
            version: 1,
            profile_type: "server",
        },
    )
    .await
    .unwrap();
    db::activate_certificate_profile(pool, &profile.id)
        .await
        .unwrap();
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: &domain.id,
            profile_id: &profile.id,
            issuer_provider_id: None,
            subject: "CN=inventory",
            idempotency_key: &id,
        },
    )
    .await
    .unwrap();
    let digest = hex::encode(Sha256::digest(id.as_bytes()));
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: &digest,
            idempotency_key: &id,
        },
    )
    .await
    .unwrap();
    let now = Utc::now().naive_utc();
    let cert = db::record_issued_certificate(
        pool,
        RecordCertificateParams {
            order_id: &order.id,
            serial_number: &id,
            certificate_sha256: &digest,
            subject: "CN=inventory",
            not_before: now - Duration::hours(1),
            not_after: now + Duration::days(30),
        },
    )
    .await
    .unwrap();
    (cert.id, domain.id)
}

async fn get(fixture: &Fixture, token: &str, query: &[(&str, &str)]) -> (StatusCode, Value) {
    let response = fixture
        .server
        .get(PATH)
        .add_header("Authorization", format!("Bearer {token}"))
        .add_query_params(query)
        .await;
    (response.status_code(), response.json())
}

async fn seed_inventory(fixture: &Fixture) -> (String, String, String, String) {
    let org_a = organization(&fixture.pool).await;
    let org_b = organization(&fixture.pool).await;
    let (global, _) = seed_certificate(&fixture.pool, None).await;
    let (first, domain_a) = seed_certificate(&fixture.pool, Some(&org_a)).await;
    let (second, _) = seed_certificate(&fixture.pool, Some(&org_b)).await;
    db::revoke_certificate(
        &fixture.pool,
        RevokeCertificateParams {
            certificate_id: &second,
            reason: "inventory test",
        },
    )
    .await
    .unwrap()
    .unwrap();

    // Equal creation times exercise the ID tie breaker on every page.
    let mut tx = fixture.pool.begin().await.unwrap();
    db::set_global_scope(&mut tx).await.unwrap();
    sqlx::query(
        "UPDATE issued_certificates SET created_at = '2026-01-01 00:00:00' WHERE id = ANY($1)",
    )
    .bind([&global, &first, &second])
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    (global, first, second, domain_a)
}

async fn verify_global_pages(fixture: &Fixture, human: &str, mut expected: Vec<String>) {
    let (status, page) = get(fixture, human, &[("limit", "1")]).await;
    assert_eq!(status, StatusCode::OK);
    let mut seen = Vec::new();
    let mut page = page;
    loop {
        let items = page["data"]["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        seen.push(items[0]["id"].as_str().unwrap().to_owned());
        assert!(items[0].get("certificate_pem").is_none());
        assert!(items[0].get("private_key").is_none());
        let cursor = &page["data"]["next_cursor"];
        if cursor.is_null() {
            break;
        }
        let time = cursor["created_at"].as_str().unwrap();
        let id = cursor["id"].as_str().unwrap();
        let (status, next) = get(
            fixture,
            human,
            &[("limit", "1"), ("after_created_at", time), ("after_id", id)],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        page = next;
        assert!(seen.len() < 4, "cursor must make progress");
    }
    expected.sort_by(|a, b| b.cmp(a));
    assert_eq!(seen, expected);
}

async fn verify_filters_and_invalid_queries(
    fixture: &Fixture,
    human: &str,
    first: &str,
    second: &str,
    domain_a: &str,
) {
    let (status, filtered) = get(fixture, human, &[("status", "revoked")]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(filtered["data"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(filtered["data"]["items"][0]["id"], second);
    let (status, filtered) = get(fixture, human, &[("trust_domain_id", domain_a)]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(filtered["data"]["items"][0]["id"], first);
    assert_eq!(filtered["data"]["items"].as_array().unwrap().len(), 1);
    let (_, empty) = get(fixture, human, &[("trust_domain_id", "missing")]).await;
    assert_eq!(empty["data"]["items"], json!([]));
    for query in [
        vec![("limit", "0")],
        vec![("limit", "101")],
        vec![("status", "unknown")],
        vec![("after_id", "abc")],
        vec![("after_created_at", "not-a-date"), ("after_id", "abc")],
        vec![("unexpected", "value")],
    ] {
        assert_eq!(get(fixture, human, &query).await.0, StatusCode::BAD_REQUEST);
    }
}

async fn verify_reader_permissions(fixture: &Fixture) {
    let permission =
        match db::get_permission_by_name(&fixture.pool, "platform.private_ca.certificates.read")
            .await
            .unwrap()
        {
            Some(permission) => permission,
            None => {
                db::create_permission(&fixture.pool, "platform.private_ca.certificates.read", None)
                    .await
                    .unwrap()
            }
        };
    let role = match db::get_role_by_name(&fixture.pool, "admin").await.unwrap() {
        Some(role) => role,
        None => db::create_role_with_options(&fixture.pool, "admin", None, "user", false)
            .await
            .unwrap(),
    };
    db::assign_permission_to_role(&fixture.pool, &role.id, &permission.id)
        .await
        .unwrap();
    let reader = format!("inventory-reader-{}", Uuid::new_v4().simple());
    let user = db::provision_user_with_roles_as_class(
        &fixture.pool,
        &reader,
        &format!("{reader}@example.test"),
        Some(HUMAN_PASSWORD),
        USER_CLASS_INTERNAL_EMPLOYEE,
        std::slice::from_ref(&role.id),
        &[],
    )
    .await
    .unwrap()
    .0;
    let reader_token = token(&fixture.server, "/v1/auth/token", &reader, HUMAN_PASSWORD).await;
    assert_eq!(get(fixture, &reader_token, &[]).await.0, StatusCode::OK);
    let denied_write = fixture
        .server
        .post(PATH)
        .add_header("Authorization", format!("Bearer {reader_token}"))
        .json(&json!({}))
        .await;
    assert_eq!(denied_write.status_code(), StatusCode::FORBIDDEN);
    assert!(db::revoke_role_from_user(&fixture.pool, &user.id, &role.id)
        .await
        .unwrap());
    assert_eq!(
        get(fixture, &reader_token, &[]).await.0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database"]
async fn inventory_is_global_paginated_filtered_and_permission_protected() {
    let fixture = setup().await;
    let (global, first, second, domain_a) = seed_inventory(&fixture).await;
    let human = token(
        &fixture.server,
        "/v1/auth/token",
        &fixture.username,
        HUMAN_PASSWORD,
    )
    .await;
    let machine = token(
        &fixture.admin_server,
        "/v1/admin/token",
        MACHINE_ID,
        MACHINE_PASSWORD,
    )
    .await;
    assert_eq!(
        fixture.server.get(PATH).await.status_code(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(get(&fixture, &machine, &[]).await.0, StatusCode::FORBIDDEN);
    verify_global_pages(
        &fixture,
        &human,
        vec![global, first.clone(), second.clone()],
    )
    .await;
    verify_filters_and_invalid_queries(&fixture, &human, &first, &second, &domain_a).await;
    verify_reader_permissions(&fixture).await;
    fixture.pool.close().await;
}
