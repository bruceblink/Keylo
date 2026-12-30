//! Exercise permission changes, public receipts and transaction rollback.

use super::{
    fixture::OrganizationFixture as Fixture,
    http::{self, Reply},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use serde_json::{json, Value};
use uuid::Uuid;

fn operation() -> String {
    Uuid::new_v4().simple().to_string()
}

fn input(kind: &str, id: &str) -> Value {
    json!({"client_id":id,"client_type":kind,"redirect_uris":["https://portal.example.test/callback"],"scopes":["openid","profile"]})
}

fn path(f: &Fixture, application: &str) -> String {
    format!(
        "/api/v1/organizations/{}/applications/{application}/oidc-client",
        f.organization
    )
}

fn etag(reply: &Reply) -> Result<&str> {
    let value = reply
        .headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .context("missing ETag")?;
    ensure!(
        value.len() == 66 && value.starts_with('"') && value.ends_with('"'),
        "invalid ETag"
    );
    Ok(value)
}

async fn write(
    f: &Fixture,
    method: Method,
    path: &str,
    key: &str,
    tag: &str,
    body: &Value,
) -> Result<Reply> {
    f.browser
        .write_with_headers(
            &f.router,
            method,
            path,
            body,
            &[("idempotency-key", key), ("if-match", tag)],
        )
        .await
}

async fn application(f: &Fixture, slug: &str) -> Result<String> {
    let reply = f
        .browser
        .write_with_headers(
            &f.router,
            Method::POST,
            &format!("/api/v1/organizations/{}/applications", f.organization),
            &json!({"slug":slug,"name":"Portal","kind":"web"}),
            &[("idempotency-key", &operation())],
        )
        .await?;
    http::expect(&reply, 201, None)?;
    Ok(reply.body["id"]
        .as_str()
        .context("missing application")?
        .into())
}

async fn admin_execute(f: &Fixture, sql: &'static str, args: &[&str]) -> Result<u64> {
    let mut tx = f.admin.begin().await?;
    keylo::db::set_global_scope(&mut tx).await?;
    let mut query = sqlx::query(sql);
    for arg in args {
        query = query.bind(*arg);
    }
    let rows = query.execute(&mut *tx).await?.rows_affected();
    tx.commit().await?;
    Ok(rows)
}

async fn permission(f: &Fixture, name: &str, grant: bool) -> Result<()> {
    let sql = if grant {
        "INSERT INTO role_permissions (role_id, permission_id)
         SELECT 'keylo-console-org-admin', id FROM permissions WHERE name = $1"
    } else {
        "DELETE FROM role_permissions WHERE role_id = 'keylo-console-org-admin'
         AND permission_id IN (SELECT id FROM permissions WHERE name = $1)"
    };
    ensure!(
        admin_execute(f, sql, &[name]).await? == 1,
        "permission missing: {name}"
    );
    Ok(())
}

pub(crate) async fn permissions(f: &Fixture) -> Result<()> {
    let app = application(f, "permissions").await?;
    let path = path(f, &app);
    let initial = f.browser.get(&f.router, &path).await?;
    http::expect(&initial, 200, None)?;
    http::expect(&http::anonymous_get(&f.router, &path).await?, 401, None)?;
    http::expect(&f.unselected.get(&f.router, &path).await?, 404, None)?;
    for organization in [&f.same_tenant, &f.foreign_tenant] {
        let other = format!("/api/v1/organizations/{organization}/applications/{app}/oidc-client");
        http::expect(&f.browser.get(&f.router, &other).await?, 404, None)?;
    }
    ensure!(
        initial.body["client"].is_null(),
        "new application already bound"
    );
    let tag = etag(&initial)?;
    for name in [
        "organization.applications.read",
        "organization.oidc_clients.read",
        "organization.oidc_clients.write",
    ] {
        permission(f, name, false).await?;
        let read = f.browser.get(&f.router, &path).await?;
        http::expect(
            &read,
            if name.ends_with(".write") { 200 } else { 403 },
            None,
        )?;
        let denied = write(
            f,
            Method::POST,
            &path,
            &operation(),
            tag,
            &input("public", "permission-client"),
        )
        .await?;
        http::expect(&denied, 403, Some("permission_denied"))?;
        permission(f, name, true).await?;
    }
    Ok(())
}

async fn secret_hash(f: &Fixture, client_id: &str) -> Result<String> {
    let mut tx = f.admin.begin().await?;
    keylo::db::set_global_scope(&mut tx).await?;
    let hash =
        sqlx::query_scalar("SELECT client_secret_hash FROM oidc_clients WHERE client_id = $1")
            .bind(client_id)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(hash)
}

async fn receipt(f: &Fixture, key: &str, secret: &str, action: &str) -> Result<()> {
    let mut tx = f.admin.begin().await?;
    keylo::db::set_global_scope(&mut tx).await?;
    let body: String = sqlx::query_scalar(
        "SELECT response_body::text FROM console_organization_operations WHERE operation_id = $1",
    )
    .bind(key)
    .fetch_one(&mut *tx)
    .await?;
    let audit: String = sqlx::query_scalar(
        "SELECT row_to_json(a)::text FROM console_organization_audit_events a WHERE operation_id = $1"
    ).bind(key).fetch_one(&mut *tx).await?;
    let actual_action: String = sqlx::query_scalar(
        "SELECT action FROM console_organization_audit_events WHERE operation_id = $1",
    )
    .bind(key)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    ensure!(
        !body.contains(secret)
            && !audit.contains(secret)
            && !body.contains("client_secret")
            && actual_action == action,
        "credential entered receipt or audit action differs"
    );
    let result = f
        .browser
        .get(&f.router, &format!("/api/v1/operations/{key}"))
        .await?;
    http::expect(&result, 200, None)?;
    ensure!(
        result.body["status"] == "completed" && !result.body.to_string().contains(secret),
        "unsafe or incomplete receipt"
    );
    Ok(())
}

pub(crate) async fn lifecycle(f: &Fixture) -> Result<()> {
    let app = application(f, "portal").await?;
    let path = path(f, &app);
    let initial = f.browser.get(&f.router, &path).await?;
    let tag = etag(&initial)?;
    let key = operation();
    let body = input("confidential", "portal-oidc");
    let created = write(f, Method::POST, &path, &key, tag, &body).await?;
    http::expect(&created, 201, None)?;
    let secret = created.body["client_secret"]
        .as_str()
        .context("missing initial credential")?;
    ensure!(
        bcrypt::verify(secret, &secret_hash(f, "portal-oidc").await?)?,
        "credential hash mismatch"
    );
    receipt(f, &key, secret, "application.oidc-client.create").await?;
    let replay = write(f, Method::POST, &path, &key, tag, &body).await?;
    http::expect(&replay, 201, None)?;
    ensure!(
        replay.body.get("client_secret").is_none()
            && replay.body["client"] == created.body["client"],
        "replay disclosed a credential or changed the client"
    );
    let current = f.browser.get(&f.router, &path).await?;
    http::expect(&current, 200, None)?;
    ensure!(
        current.body.get("client_secret").is_none()
            && current.body["client"] == created.body["client"]
            && etag(&current)? == etag(&created)?,
        "unsafe or inconsistent client view"
    );
    http::expect(&write(f, Method::PUT, &path, &operation(), tag,
        &json!({"redirect_uris":["https://portal.example.test/callback"],"scopes":["openid"],"active":true})).await?,
        412, Some("version_conflict"))?;
    http::expect(&write(f, Method::PUT, &path, &operation(), etag(&current)?,
        &json!({"redirect_uris":["https://portal.example.test/callback?code=x"],"scopes":["openid"],"active":true})).await?,
        400, None)?;
    let replaced = write(f, Method::PUT, &path, &operation(), etag(&current)?,
        &json!({"redirect_uris":["https://portal.example.test/new"],"scopes":["openid"],"active":true})).await?;
    http::expect(&replaced, 200, None)?;
    ensure!(
        etag(&replaced)? != etag(&current)?,
        "replacement did not change version"
    );
    let rotate_path = format!("{path}/rotate-secret");
    let rotate_key = operation();
    let rotated = write(
        f,
        Method::POST,
        &rotate_path,
        &rotate_key,
        etag(&replaced)?,
        &json!({}),
    )
    .await?;
    http::expect(&rotated, 200, None)?;
    let new_secret = rotated.body["client_secret"]
        .as_str()
        .context("missing rotated credential")?;
    let hash = secret_hash(f, "portal-oidc").await?;
    ensure!(
        secret != new_secret
            && bcrypt::verify(new_secret, &hash)?
            && !bcrypt::verify(secret, &hash)?,
        "rotation failed to replace credential"
    );
    receipt(f, &rotate_key, new_secret, "application.oidc-client.rotate").await?;
    let replay = write(
        f,
        Method::POST,
        &rotate_path,
        &rotate_key,
        etag(&replaced)?,
        &json!({}),
    )
    .await?;
    http::expect(&replay, 200, None)?;
    ensure!(
        replay.body.get("client_secret").is_none()
            && replay.body["client"] == rotated.body["client"],
        "rotation replay disclosed a credential"
    );
    Ok(())
}

pub(crate) async fn public_and_duplicate(f: &Fixture) -> Result<()> {
    let app = application(f, "public").await?;
    let path = path(f, &app);
    let initial = f.browser.get(&f.router, &path).await?;
    let tag = etag(&initial)?;
    let key = operation();
    let duplicate = write(
        f,
        Method::POST,
        &path,
        &key,
        tag,
        &input("public", "portal-oidc"),
    )
    .await?;
    http::expect(&duplicate, 409, Some("conflict"))?;
    let replay = write(
        f,
        Method::POST,
        &path,
        &key,
        tag,
        &input("public", "portal-oidc"),
    )
    .await?;
    http::expect(&replay, 409, Some("conflict"))?;
    let created = write(
        f,
        Method::POST,
        &path,
        &operation(),
        tag,
        &input("public", "public-oidc"),
    )
    .await?;
    http::expect(&created, 201, None)?;
    ensure!(
        created.body.get("client_secret").is_none(),
        "public client received a credential"
    );
    http::expect(
        &write(
            f,
            Method::POST,
            &format!("{path}/rotate-secret"),
            &operation(),
            etag(&created)?,
            &json!({}),
        )
        .await?,
        409,
        Some("invalid_transition"),
    )?;
    Ok(())
}

pub(crate) async fn rollback(f: &Fixture) -> Result<()> {
    let app = application(f, "rollback").await?;
    let path = path(f, &app);
    let initial = f.browser.get(&f.router, &path).await?;
    let created = write(
        f,
        Method::POST,
        &path,
        &operation(),
        etag(&initial)?,
        &input("confidential", "rollback-oidc"),
    )
    .await?;
    http::expect(&created, 201, None)?;
    let original_hash = secret_hash(f, "rollback-oidc").await?;
    for audit in [true, false] {
        let function = if audit {
            "CREATE FUNCTION public.reject_oidc_test() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN IF NEW.action = 'application.oidc-client.rotate' THEN RAISE EXCEPTION 'test failure'; END IF; RETURN NEW; END $$"
        } else {
            "CREATE FUNCTION public.reject_oidc_test() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN IF NEW.status = 'completed' THEN RAISE EXCEPTION 'test failure'; END IF; RETURN NEW; END $$"
        };
        admin_execute(f, function, &[]).await?;
        let trigger = if audit {
            "CREATE TRIGGER reject_oidc_test BEFORE INSERT ON console_organization_audit_events
             FOR EACH ROW EXECUTE FUNCTION public.reject_oidc_test()"
        } else {
            "CREATE TRIGGER reject_oidc_test BEFORE UPDATE ON console_organization_operations
             FOR EACH ROW EXECUTE FUNCTION public.reject_oidc_test()"
        };
        admin_execute(f, trigger, &[]).await?;
        let key = operation();
        let response = write(
            f,
            Method::POST,
            &format!("{path}/rotate-secret"),
            &key,
            etag(&created)?,
            &json!({}),
        )
        .await;
        let drop_trigger = if audit {
            "DROP TRIGGER reject_oidc_test ON console_organization_audit_events"
        } else {
            "DROP TRIGGER reject_oidc_test ON console_organization_operations"
        };
        admin_execute(f, drop_trigger, &[]).await?;
        admin_execute(f, "DROP FUNCTION public.reject_oidc_test()", &[]).await?;
        http::expect(&response?, 503, None)?;
        let current = f.browser.get(&f.router, &path).await?;
        ensure!(
            etag(&current)? == etag(&created)?
                && secret_hash(f, "rollback-oidc").await? == original_hash,
            "failed rotation changed client or credential"
        );
        let count: i64 = sqlx::query_scalar(
            "SELECT (SELECT count(*) FROM console_organization_operations WHERE operation_id = $1)
                  + (SELECT count(*) FROM console_organization_audit_events WHERE operation_id = $1)"
        ).bind(&key).fetch_one(&f.admin).await?;
        ensure!(count == 0, "failed rotation left an operation or audit");
    }
    Ok(())
}
