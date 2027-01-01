//! Check the platform workload directory against isolated PostgreSQL records.

use super::{app, business::BusinessFixture, config, http};
use anyhow::{ensure, Context, Result};
use chrono::{Duration, Utc};
use keylo::{
    config::KeyloMode,
    db::{self, CreateDeviceParams, CreateServiceClientParams},
    models::{CreateMachineCertificateBindingParams, MachineCertificateBinding},
};
use serde_json::{json, Value};
use sqlx::PgPool;

const PATH: &str = "/api/v1/platform/workload-identities";
const PERMISSION: &str = "platform.workload_identities.read";
const PERMISSION_ID: &str = "keylo-console-platform-workload-identities-read";
const MIGRATION: &str = include_str!(
    "../../migrations/20261229060000_add_console_platform_workload_identities_read.sql"
);

async fn read(f: &BusinessFixture, query: &str) -> Result<http::Reply> {
    f.platform
        .get(&f.org.router, &format!("{PATH}{query}"))
        .await
}

async fn device(pool: &PgPool, name: &str, org: Option<&str>) -> Result<String> {
    Ok(db::create_device(
        pool,
        CreateDeviceParams {
            device_id: name,
            display_name: name,
            organization_id: org,
        },
    )
    .await?
    .principal_id)
}

async fn service(pool: &PgPool) -> Result<String> {
    let secret = uuid::Uuid::new_v4().to_string();
    db::create_service_client(
        pool,
        CreateServiceClientParams {
            service_id: "workload-test-service",
            service_secret: &secret,
            name: "Workload test service",
            description: None,
            organization_id: None,
            allowed_scopes: &["authorization".into()],
            allowed_audiences: &["admin-backend".into()],
            integration_type: "internal",
            introspection_allowed: true,
            token_ttl_seconds: None,
            owner: None,
            contact: None,
        },
    )
    .await?;
    Ok(sqlx::query_scalar(
        "SELECT id FROM principals WHERE principal_type = 'service' AND ref_id = $1",
    )
    .bind("workload-test-service")
    .fetch_one(pool)
    .await?)
}

async fn binding(
    pool: &PgPool,
    principal: &str,
    org: Option<&str>,
    name: &str,
    fingerprint: u8,
) -> Result<MachineCertificateBinding> {
    let path = format!("/workload/{name}");
    let uri = format!("spiffe://example.test{path}");
    let hash = format!("{fingerprint:02x}").repeat(32);
    let now = Utc::now().naive_utc();
    db::create_machine_certificate_binding(
        pool,
        CreateMachineCertificateBindingParams {
            principal_id: principal,
            organization_id: org,
            trust_domain: "example.test",
            workload_path: &path,
            uri_san: &uri,
            certificate_sha256: &hash,
            not_before: now - Duration::hours(2),
            not_after: now - Duration::hours(1),
        },
    )
    .await
}

fn entry(binding: &MachineCertificateBinding, kind: &str, status: &str) -> Value {
    json!({
        "id":binding.id, "principal_id":binding.principal_id, "principal_type":kind,
        "trust_domain":binding.trust_domain, "workload_path":binding.workload_path,
        "status":status, "not_before":binding.not_before.and_utc(),
        "not_after":binding.not_after.and_utc()
    })
}

async fn seed(f: &BusinessFixture) -> Result<Vec<Value>> {
    let pool = &f.org.admin;
    let principal = device(pool, "workload-device", None).await?;
    let service = service(pool).await?;
    let first = binding(pool, &principal, None, "first", 1).await?;
    let rotated = binding(pool, &principal, None, "rotated", 2).await?;
    let service = binding(pool, &service, None, "service", 3).await?;
    ensure!(db::revoke_machine_certificate_binding(pool, &first.id, Some("rotation")).await?);
    ensure!(db::disable_machine_certificate_binding(pool, &service.id, Some("disabled")).await?);
    for (index, org) in [
        &f.org.organization,
        &f.org.same_tenant,
        &f.org.foreign_tenant,
    ]
    .into_iter()
    .enumerate()
    {
        let scoped = device(pool, &format!("scoped-workload-{index}"), Some(org)).await?;
        binding(
            pool,
            &scoped,
            Some(org),
            &format!("scoped-{index}"),
            10 + index as u8,
        )
        .await?;
    }
    // Equal timestamps exercise the ID tie breaker independently of insertion order.
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("UPDATE machine_certificate_bindings SET created_at = TIMESTAMP '2026-01-01 00:00:00' WHERE organization_id IS NULL AND tenant_id IS NULL")
        .execute(&mut *tx).await?;
    tx.commit().await?;
    let mut expected = vec![
        entry(&first, "device", "revoked"),
        entry(&rotated, "device", "active"),
        entry(&service, "service", "disabled"),
    ];
    expected.sort_by(|a, b| b["id"].as_str().cmp(&a["id"].as_str()));
    Ok(expected)
}

async fn directory(f: &BusinessFixture, expected: &[Value]) -> Result<()> {
    if expected.is_empty() {
        let response = read(f, "").await?;
        http::expect(&response, 200, None)?;
        ensure!(
            response.body
                == json!({"items":[],"pagination":{"page":1,"page_size":20,"total":0,"total_pages":0}})
        );
        return Ok(());
    }
    let status = |name: &str| {
        expected
            .iter()
            .find(|entry| entry["status"] == name)
            .unwrap()
    };
    let cases = [
        ("", json!(expected), 1, 20, 3, 1),
        ("?page_size=1", json!([expected[0]]), 1, 1, 3, 3),
        ("?page=2&page_size=1", json!([expected[1]]), 2, 1, 3, 3),
        ("?page=4&page_size=1", json!([]), 4, 1, 3, 3),
        ("?status=active", json!([status("active")]), 1, 20, 1, 1),
        ("?status=revoked", json!([status("revoked")]), 1, 20, 1, 1),
        ("?status=disabled", json!([status("disabled")]), 1, 20, 1, 1),
        (
            "?q=ROTATED&status=active",
            json!([status("active")]),
            1,
            20,
            1,
            1,
        ),
        (
            "?q=WORKLOAD%20TEST%20SERVICE",
            json!([status("disabled")]),
            1,
            20,
            1,
            1,
        ),
        ("?q=scoped", json!([]), 1, 20, 0, 0),
    ];
    for (query, items, page, size, total, pages) in cases {
        let response = read(f, query).await?;
        http::expect(&response, 200, None)?;
        ensure!(
            response.body
                == json!({"items":items,"pagination":{
                    "page":page, "page_size":size, "total":total, "total_pages":pages
                }}),
            "unexpected scope, fields or page for {query}"
        );
    }
    for query in [
        "?status=",
        "?status=expired",
        "?status=active&status=revoked",
        "?page=0",
        "?page=2&page=1",
        "?page_size=101",
        "?organization_id=foreign",
        "?tenant_id=foreign",
        "?q=",
        "?q=test&q=other",
    ] {
        http::expect(&read(f, query).await?, 400, Some("validation_failed"))?;
    }
    Ok(())
}

async fn access(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    http::expect(
        &http::anonymous_get(&f.org.router, PATH).await?,
        401,
        Some("unauthenticated"),
    )?;
    for browser in [
        &f.org.browser,
        &f.foreign,
        &f.member,
        &f.internal_without_role,
    ] {
        http::expect(
            &browser.get(&f.org.router, PATH).await?,
            403,
            Some("permission_denied"),
        )?;
    }
    let config = config::configuration("unused-test-credential", http::ORIGIN)?;
    for (mode, code, error) in [
        (KeyloMode::SaasPlatform, 401, "unauthenticated"),
        (KeyloMode::StandaloneIam, 404, "not_found"),
        (KeyloMode::StandalonePki, 404, "not_found"),
    ] {
        let mut mode_config = config.clone();
        mode_config.mode = mode.clone();
        let router = app(mode_config, runtime)?;
        http::expect(
            &http::anonymous_get(&router, PATH).await?,
            code,
            Some(error),
        )
        .with_context(|| format!("mode boundary for {}", mode.as_str()))?;
    }
    Ok(())
}

async fn permission(f: &BusinessFixture, granted: bool) -> Result<()> {
    let session = f.platform.get(&f.org.router, "/api/v1/session").await?;
    http::expect(&session, 200, None)?;
    ensure!(session.body["platform_permissions"]
        .as_array()
        .is_some_and(|p| p.contains(&json!(PERMISSION)) == granted));
    let (code, error) = if granted {
        (200, None)
    } else {
        (403, Some("permission_denied"))
    };
    http::expect(&read(f, "").await?, code, error)
}

async fn permissions(f: &BusinessFixture) -> Result<()> {
    let roles: Vec<String> =
        sqlx::query_scalar("SELECT role_id FROM role_permissions WHERE permission_id = $1")
            .bind(PERMISSION_ID)
            .fetch_all(&f.org.admin)
            .await?;
    ensure!(
        roles == [super::business::PLATFORM_ADMIN],
        "unexpected default grants"
    );
    permission(f, true).await?;
    ensure!(
        db::revoke_permission_from_role(
            &f.org.admin,
            super::business::PLATFORM_ADMIN,
            PERMISSION_ID
        )
        .await?
    );
    permission(f, false).await?;
    http::expect(
        &f.platform
            .get(&f.org.router, "/api/v1/platform/certificates")
            .await?,
        200,
        None,
    )?;
    db::assign_permission_to_role(&f.org.admin, super::business::PLATFORM_ADMIN, PERMISSION_ID)
        .await?;
    permission(f, true).await
}

async fn migration(pool: &PgPool) -> Result<()> {
    ensure!(
        db::revoke_permission_from_role(pool, super::business::PLATFORM_ADMIN, PERMISSION_ID)
            .await?
    );
    apply_migration(pool).await?;
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("DELETE FROM role_permissions WHERE permission_id = $1")
        .bind(PERMISSION_ID)
        .execute(&mut *tx)
        .await?;
    let removed = sqlx::query("DELETE FROM permissions WHERE id = $1")
        .bind(PERMISSION_ID)
        .execute(&mut *tx)
        .await?;
    ensure!(removed.rows_affected() == 1);
    tx.commit().await?;
    apply_migration(pool).await?;
    apply_migration(pool).await
}

async fn apply_migration(pool: &PgPool) -> Result<()> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::raw_sql(MIGRATION).execute(&mut *tx).await?;
    let roles: Vec<String> =
        sqlx::query_scalar("SELECT role_id FROM role_permissions WHERE permission_id = $1")
            .bind(PERMISSION_ID)
            .fetch_all(&mut *tx)
            .await?;
    ensure!(
        roles == [super::business::PLATFORM_ADMIN],
        "migration must grant only the platform administrator"
    );
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn check(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    directory(f, &[])
        .await
        .context("empty platform directory")?;
    let expected = seed(f).await.context("seed machine bindings")?;
    directory(f, &expected)
        .await
        .context("scope, rotation, pagination and validation")?;
    access(f, runtime).await.context("access boundaries")?;
    permissions(f).await.context("current authorization")?;
    migration(&f.org.admin)
        .await
        .context("migration recovery and rerun")
}
