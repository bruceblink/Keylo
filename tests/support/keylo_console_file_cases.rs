//! File acceptance uses synthetic text and checks responses without printing content.

use super::{
    business::BusinessFixture,
    fixture,
    http::{self, Browser, Reply},
};
use anyhow::{ensure, Context, Result};
use axum::{
    body::Body,
    http::{header, Method, Request},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use keylo::db;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

fn path(org: &str) -> String {
    format!("/api/v1/organizations/{org}/files")
}

fn body(name: &str, media_type: &str, bytes: &[u8]) -> Value {
    json!({"name":name, "media_type":media_type, "content_base64":STANDARD.encode(bytes)})
}

fn key() -> String {
    Uuid::new_v4().simple().to_string()
}

async fn create(
    f: &BusinessFixture,
    browser: &Browser,
    path: &str,
    body: &Value,
    key: &str,
) -> Result<Reply> {
    browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            path,
            body,
            &[("idempotency-key", key)],
        )
        .await
}

async fn read(f: &BusinessFixture, browser: &Browser, path: &str) -> Result<Reply> {
    browser.get(&f.org.router, path).await
}

pub(crate) async fn input(f: &BusinessFixture) -> Result<()> {
    check_actors(f).await?;
    let path = path(&f.org.organization);
    let valid = body("示例.csv", "text/csv", b"a,b\r\n1,2\t3\n");
    for (name, media) in [
        ("", "text/csv"),
        (".csv", "text/csv"),
        ("a/b.csv", "text/csv"),
        ("a\\b.csv", "text/csv"),
        (" a.csv", "text/csv"),
        ("a.csv ", "text/csv"),
        ("a\u{7f}.csv", "text/csv"),
        ("a.txt", "text/csv"),
        ("a.csv", "text/plain"),
        ("a.json", "text/plain"),
        ("a.csv", "application/octet-stream"),
    ] {
        let invalid = body(name, media, b"a,b");
        http::expect(
            &create(f, &f.org.browser, &path, &invalid, &key()).await?,
            400,
            Some("validation_failed"),
        )?;
    }
    let long_name = format!("{}.csv", "名".repeat(84));
    let invalid = body(&long_name, "text/csv", b"a");
    http::expect(
        &create(f, &f.org.browser, &path, &invalid, &key()).await?,
        400,
        Some("validation_failed"),
    )?;
    for (field, value) in [
        ("content_base64", json!("")),
        ("content_base64", json!("data:text/plain;base64,YQ==")),
        ("content_base64", json!("!!!!")),
        ("content_base64", json!(STANDARD.encode([0xff]))),
        ("content_base64", json!(STANDARD.encode(b"a\0b"))),
        ("content_base64", json!(STANDARD.encode(b"a\x7fb"))),
        ("extra", json!(true)),
    ] {
        let mut invalid = valid.clone();
        invalid[field] = value;
        http::expect(
            &create(f, &f.org.browser, &path, &invalid, &key()).await?,
            400,
            Some("validation_failed"),
        )?;
    }
    let oversized = body("large.txt", "text/plain", &vec![b'a'; 1_048_577]);
    http::expect(
        &create(f, &f.org.browser, &path, &oversized, &key()).await?,
        400,
        Some("validation_failed"),
    )?;
    request_boundaries(f, &path, &valid).await
}

async fn check_actors(f: &BusinessFixture) -> Result<()> {
    let path = path(&f.org.organization);
    for browser in [&f.platform, &f.internal_without_role] {
        http::expect(&read(f, browser, &path).await?, 404, Some("not_found"))?;
    }
    let session = read(f, &f.platform, "/api/v1/session").await?;
    http::expect(&session, 200, None)?;
    ensure!(
        session.body["user"]["id"] == f.platform_user,
        "incorrect platform actor"
    );
    let members = read(f, &f.org.browser, &f.org.members_path()).await?;
    http::expect(&members, 200, None)?;
    let items = members.body["items"]
        .as_array()
        .context("missing fixture members")?;
    ensure!(
        items
            .iter()
            .any(|m| m["id"] == f.org.target && m["user_id"] == f.org.target_user)
            && items
                .iter()
                .any(|m| m["id"] == f.org.disabled && m["status"] == "disabled")
            && !items.iter().any(|m| m["id"] == f.org.foreign_member),
        "file test actors have incorrect organization boundaries"
    );
    http::expect(
        &read(f, &f.org.browser, &f.org.roles_path()).await?,
        200,
        None,
    )?;
    http::expect(
        &read(f, &f.org.browser, &f.org.member_roles_path()).await?,
        200,
        None,
    )?;
    http::expect(
        &http::anonymous_get(&f.org.router, &path).await?,
        401,
        Some("unauthenticated"),
    )
}

async fn request_boundaries(f: &BusinessFixture, path: &str, valid: &Value) -> Result<()> {
    let id = key();
    let (status, _, bytes) = f
        .org
        .browser
        .write_raw(
            &f.org.router,
            Method::POST,
            path,
            valid.to_string(),
            "text/plain",
            &[("idempotency-key", &id)],
        )
        .await?;
    ensure!(
        status.as_u16() == 415
            && serde_json::from_slice::<Value>(&bytes)?["code"] == "unsupported_media_type",
        "wrong media type response"
    );
    let (status, _, bytes) = f
        .org
        .browser
        .write_raw(
            &f.org.router,
            Method::POST,
            path,
            " ".repeat(1_468_001),
            "application/json",
            &[("idempotency-key", &id)],
        )
        .await?;
    ensure!(
        status.as_u16() == 413
            && serde_json::from_slice::<Value>(&bytes)?["code"] == "payload_too_large",
        "wrong oversized request response"
    );
    let oversized_body = " ".repeat(1_468_001);
    let (status, _, _) = f
        .member
        .write_raw(
            &f.org.router,
            Method::POST,
            path,
            oversized_body.clone(),
            "application/json",
            &[("idempotency-key", &id)],
        )
        .await?;
    ensure!(
        status.as_u16() == 403,
        "unauthorized member reached file body validation"
    );
    let request = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(oversized_body))?;
    let response = f.org.router.clone().oneshot(request).await?;
    ensure!(
        response.status().as_u16() == 401,
        "anonymous caller reached file body validation"
    );
    http::expect(
        &create(f, &f.member, path, valid, &key()).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &read(f, &f.member, path).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &read(f, &f.org.browser, &format!("{path}?page=0")).await?,
        400,
        Some("validation_failed"),
    )?;
    Ok(())
}

pub(crate) async fn lifecycle(f: &BusinessFixture) -> Result<()> {
    let path = path(&f.org.organization);
    let content = "列一,列二\r\n1,2\t3\n".as_bytes();
    let input = body("示例.CSV", "text/csv", content);
    let operation = key();
    let (first, replay) = tokio::join!(
        create(f, &f.org.browser, &path, &input, &operation),
        create(f, &f.org.browser, &path, &input, &operation)
    );
    let (first, replay) = (first?, replay?);
    http::expect(&first, 201, None)?;
    http::expect(&replay, 201, None)?;
    ensure!(
        first.body == replay.body,
        "replay returned different metadata"
    );
    let metadata = &first.body;
    let id = metadata["id"].as_str().context("missing file ID")?;
    ensure!(
        Uuid::parse_str(id)?.hyphenated().to_string() == id,
        "invalid file ID format"
    );
    ensure!(
        metadata.as_object().is_some_and(|m| m.len() == 6)
            && metadata["name"] == "示例.CSV"
            && metadata["media_type"] == "text/csv"
            && metadata["size_bytes"] == content.len()
            && metadata["status"] == "ready"
            && metadata["created_at"]
                .as_str()
                .is_some_and(|t| t.ends_with('Z') || t.ends_with("+00:00")),
        "incorrect file metadata"
    );
    let detail = format!("{path}/{id}");
    let read_back = read(f, &f.org.browser, &detail).await?;
    http::expect(&read_back, 200, None)?;
    ensure!(read_back.body == first.body, "file detail differs");
    let page = read(f, &f.org.browser, &format!("{path}?page=1&page_size=1")).await?;
    http::expect(&page, 200, None)?;
    ensure!(
        page.body["items"] == json!([metadata]) && page.body["pagination"]["total"] == 1,
        "incorrect file page"
    );
    let (status, headers, bytes) = f
        .org
        .browser
        .get_raw(&f.org.router, &format!("{detail}/content"), &[])
        .await?;
    let header_value = |name| headers.get(name).and_then(|v| v.to_str().ok());
    let disposition = format!(
        "attachment; filename*=UTF-8''{}",
        urlencoding::encode("示例.CSV")
    );
    ensure!(
        status.as_u16() == 200 && bytes.as_ref() == content,
        "incorrect file content"
    );
    ensure!(
        header_value(header::CONTENT_TYPE) == Some("application/octet-stream")
            && header_value(header::CONTENT_DISPOSITION) == Some(disposition.as_str())
            && header_value(header::CACHE_CONTROL) == Some("no-store")
            && headers
                .get("x-content-type-options")
                .is_some_and(|v| v == "nosniff")
            && header_value(header::CONTENT_LENGTH).is_some_and(|v| v == content.len().to_string()),
        "incorrect download headers"
    );
    for changed in [
        body("示例.CSV", "text/csv", b"different"),
        body("other.csv", "text/csv", content),
    ] {
        http::expect(
            &create(f, &f.org.browser, &path, &changed, &operation).await?,
            409,
            Some("idempotency_conflict"),
        )?;
    }
    let receipt = read(
        f,
        &f.org.browser,
        &format!("/api/v1/operations/{operation}"),
    )
    .await?;
    http::expect(&receipt, 200, None)?;
    ensure!(
        receipt.body["status"] == "completed"
            && receipt.body["resource_id"] == id
            && receipt.body.get("content_base64").is_none(),
        "incorrect file receipt"
    );
    let audit = read(
        f,
        &f.org.browser,
        &format!(
            "/api/v1/organizations/{}/audit-events?operation_id={operation}",
            f.org.organization
        ),
    )
    .await?;
    http::expect(&audit, 200, None)?;
    let events = audit.body["items"]
        .as_array()
        .context("missing audit events")?;
    ensure!(
        events.len() == 1
            && events[0]["action"] == "file.create"
            && events[0]["target_type"] == "file"
            && events[0]["target_id"] == id
            && !events[0].to_string().contains("示例.CSV"),
        "incorrect file audit"
    );
    http::expect(
        &read(f, &f.member, &detail).await?,
        403,
        Some("permission_denied"),
    )?;
    Ok(())
}

pub(crate) async fn isolation(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    let selection = f
        .org
        .unselected
        .write(
            &f.org.router,
            Method::PUT,
            "/api/v1/session/organization",
            &json!({"organization_id":f.org.same_tenant}),
        )
        .await?;
    http::expect(&selection, 200, None)?;
    let other = Browser::from_reply(&selection)?;
    let other_path = path(&f.org.same_tenant);
    let created = create(
        f,
        &other,
        &other_path,
        &body("other.txt", "text/plain", b"other"),
        &key(),
    )
    .await?;
    http::expect(&created, 201, None)?;
    let id = created.body["id"]
        .as_str()
        .context("missing other file ID")?;
    http::expect(
        &read(f, &f.org.browser, &format!("{other_path}/{id}")).await?,
        404,
        Some("not_found"),
    )?;
    http::expect(
        &read(f, &f.foreign, &path(&f.org.organization)).await?,
        404,
        Some("not_found"),
    )?;
    let own_path = path(&f.org.organization);
    http::expect(
        &read(f, &f.org.browser, &format!("{own_path}/{id}")).await?,
        404,
        Some("not_found"),
    )?;
    let (status, _, _) = f
        .org
        .browser
        .get_raw(&f.org.router, &format!("{own_path}/{id}/content"), &[])
        .await?;
    ensure!(
        status.as_u16() == 404,
        "cross-organization download exposed content"
    );
    let mut tx = runtime.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let global: i64 = sqlx::query_scalar("SELECT count(*) FROM console_files")
        .fetch_one(&mut *tx)
        .await?;
    db::set_tenant_context_for_organization(&mut tx, &f.org.actor, &f.org.organization).await?;
    sqlx::query("SELECT set_config('keylo.console_organization_id', $1, true)")
        .bind(&f.org.organization)
        .execute(&mut *tx)
        .await?;
    let other_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM console_files WHERE organization_id = $1")
            .bind(&f.org.same_tenant)
            .fetch_one(&mut *tx)
            .await?;
    let changed = sqlx::query("DELETE FROM console_files WHERE organization_id = $1")
        .bind(&f.org.same_tenant)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    tx.rollback().await?;
    ensure!(
        global == 0 && other_count == 0 && changed == 0,
        "file RLS crossed scope"
    );
    Ok(())
}

pub(crate) async fn download_permission(f: &BusinessFixture) -> Result<()> {
    let path = path(&f.org.organization);
    let created = create(
        f,
        &f.org.browser,
        &path,
        &body("permission.txt", "text/plain", b"test"),
        &key(),
    )
    .await?;
    http::expect(&created, 201, None)?;
    let id = created.body["id"].as_str().context("missing file ID")?;
    let detail = format!("{path}/{id}");
    let content = format!("{detail}/content");
    set_permission(f, "organization.files.download", false).await?;
    http::expect(&read(f, &f.org.browser, &detail).await?, 200, None)?;
    let (status, _, _) = f.org.browser.get_raw(&f.org.router, &content, &[]).await?;
    ensure!(
        status.as_u16() == 403,
        "download allowed without download permission"
    );
    set_permission(f, "organization.files.download", true).await?;
    set_permission(f, "organization.files.read", false).await?;
    let (status, _, _) = f.org.browser.get_raw(&f.org.router, &content, &[]).await?;
    ensure!(
        status.as_u16() == 403,
        "download allowed without read permission"
    );
    set_permission(f, "organization.files.read", true).await?;
    Ok(())
}

async fn set_permission(f: &BusinessFixture, name: &str, enabled: bool) -> Result<()> {
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let query = if enabled {
        "INSERT INTO role_permissions (role_id, permission_id)
         SELECT $1, id FROM permissions WHERE name = $2 ON CONFLICT DO NOTHING"
    } else {
        "DELETE FROM role_permissions WHERE role_id = $1
         AND permission_id IN (SELECT id FROM permissions WHERE name = $2)"
    };
    let changed = sqlx::query(query)
        .bind(fixture::ADMIN_ROLE)
        .bind(name)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    ensure!(
        changed == 1,
        "test permission change did not affect one binding"
    );
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn revocation(f: &BusinessFixture) -> Result<()> {
    let path = path(&f.org.organization);
    let operation = key();
    let created = create(
        f,
        &f.org.browser,
        &path,
        &body("revoked.txt", "text/plain", b"test"),
        &operation,
    )
    .await?;
    http::expect(&created, 201, None)?;
    let id = created.body["id"].as_str().context("missing file ID")?;
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3")
        .bind(&f.org.organization).bind(&f.org.actor).bind(fixture::ADMIN_ROLE).execute(&mut *tx).await?;
    tx.commit().await?;
    for endpoint in [
        path.clone(),
        format!("{path}/{id}"),
        format!("/api/v1/operations/{operation}"),
    ] {
        http::expect(
            &read(f, &f.org.browser, &endpoint).await?,
            403,
            Some("permission_denied"),
        )?;
    }
    let (status, _, _) = f
        .org
        .browser
        .get_raw(&f.org.router, &format!("{path}/{id}/content"), &[])
        .await?;
    ensure!(status.as_u16() == 403, "revoked download allowed");
    http::expect(
        &create(
            f,
            &f.org.browser,
            &path,
            &body("revoked.txt", "text/plain", b"test"),
            &operation,
        )
        .await?,
        403,
        Some("permission_denied"),
    )?;
    Ok(())
}
