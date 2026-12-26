//! Verify role replacement input, authorization, concurrency and atomic writes.

use super::{
    fixture::{OrganizationFixture, ADMIN_ROLE, CUSTOM_ROLE, HIDDEN_ROLE, MEMBER_ROLE},
    http,
    support::{
        count, create_actor, etag, execute_global, key, number_global, replace, same_result,
    },
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use serde_json::json;

pub(crate) async fn check_input_and_boundaries(f: &OrganizationFixture) -> Result<()> {
    let members = f.browser.get(&f.router, &f.members_path()).await?;
    http::expect(&members, 200, None)?;
    let items = members.body["items"]
        .as_array()
        .context("missing members")?;
    ensure!(
        items.iter().any(|m| m["user_id"] == f.target_user)
            && items
                .iter()
                .any(|m| m["id"] == f.disabled && m["status"] == "disabled"),
        "fixture members missing"
    );
    http::expect(&f.browser.get(&f.router, &f.roles_path()).await?, 200, None)?;
    let path = f.member_roles_path();
    let version = etag(f, &path).await?;
    let operation = key();
    let body = json!({"role_ids": [MEMBER_ROLE]});
    for extra in [
        ("origin", "https://other.example.test"),
        ("origin", http::ORIGIN),
        ("x-csrf-token", "invalid"),
    ] {
        let rejected = f
            .browser
            .write_with_headers(
                &f.router,
                Method::PUT,
                &path,
                &body,
                &[
                    ("if-match", &version),
                    ("idempotency-key", &operation),
                    extra,
                ],
            )
            .await?;
        http::expect(&rejected, 403, Some("permission_denied"))?;
    }
    let missing = f
        .browser
        .write_with_headers(
            &f.router,
            Method::PUT,
            &path,
            &body,
            &[("idempotency-key", &operation)],
        )
        .await?;
    http::expect(&missing, 428, Some("version_required"))?;
    for headers in [
        vec![("if-match", "*"), ("idempotency-key", operation.as_str())],
        vec![
            ("if-match", version.as_str()),
            ("if-match", version.as_str()),
            ("idempotency-key", operation.as_str()),
        ],
        vec![("if-match", version.as_str()), ("idempotency-key", "short")],
        vec![
            ("if-match", version.as_str()),
            ("idempotency-key", operation.as_str()),
            ("idempotency-key", operation.as_str()),
        ],
        vec![("if-match", version.as_str())],
    ] {
        let reply = f
            .browser
            .write_with_headers(&f.router, Method::PUT, &path, &body, &headers)
            .await?;
        http::expect(&reply, 400, Some("validation_failed"))?;
    }
    for invalid in [
        json!({"role_ids":[MEMBER_ROLE, MEMBER_ROLE]}),
        json!({"role_ids":"admin"}),
        json!({"role_ids":[], "unexpected":true}),
    ] {
        let reply = f
            .browser
            .write_with_headers(
                &f.router,
                Method::PUT,
                &path,
                &invalid,
                &[("if-match", &version), ("idempotency-key", &operation)],
            )
            .await?;
        http::expect(&reply, 400, Some("validation_failed"))?;
    }
    for org in [&f.same_tenant, &f.foreign_tenant] {
        let other = format!("/api/v1/organizations/{org}/members/{}/roles", f.target);
        http::expect(
            &replace(f, &other, &version, &key(), &[], None).await?,
            404,
            Some("not_found"),
        )?;
    }
    let foreign = format!(
        "/api/v1/organizations/{}/members/{}/roles",
        f.organization, f.foreign_member
    );
    http::expect(
        &replace(f, &foreign, &version, &key(), &[], None).await?,
        404,
        Some("not_found"),
    )?;
    http::expect(
        &replace(f, &path, &version, &key(), &[CUSTOM_ROLE], None).await?,
        403,
        Some("permission_denied"),
    )?;
    ensure!(
        count(f, "operations", &operation).await? == 0,
        "invalid input created an operation"
    );
    Ok(())
}

pub(crate) async fn check_last_admin(f: &OrganizationFixture) -> Result<()> {
    let invalid_admins = invalid_admins(f).await?;
    let path = format!(
        "/api/v1/organizations/{}/members/{}/roles",
        f.organization, f.actor
    );
    let version = etag(f, &path).await?;
    let operation = key();
    let failed = replace(f, &path, &version, &operation, &[], None).await?;
    http::expect(&failed, 409, Some("last_admin"))?;
    let replay = replace(f, &path, &version, &operation, &[], None).await?;
    http::expect(&replay, 409, Some("last_admin"))?;
    ensure!(
        failed.body["message"] == replay.body["message"],
        "failed replay changed its message"
    );
    ensure!(
        etag(f, &path).await? == version,
        "last administrator was changed"
    );
    ensure!(
        count(f, "operations", &operation).await? == 1,
        "failed receipt missing"
    );
    check_failed_audit(f, &operation, "last_admin").await?;
    for principal in invalid_admins {
        execute_global(&f.admin, "DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3",
            &[&f.organization, &principal, ADMIN_ROLE]).await?;
    }
    Ok(())
}

// These accounts cannot sign in to the product and cannot be backup administrators.
async fn invalid_admins(f: &OrganizationFixture) -> Result<Vec<String>> {
    let mut principals = Vec::new();
    for forced in [false, true] {
        let username = format!("unavailable-{}", key());
        let password = format!("Aa1!{}", key());
        let user = keylo::db::create_user(
            &f.admin,
            &username,
            &format!("{username}@example.test"),
            forced.then_some(password.as_str()),
        )
        .await?;
        if forced {
            execute_global(
                &f.admin,
                "UPDATE users SET password_change_required = TRUE WHERE id = $1",
                &[&user.id],
            )
            .await?;
        }
        let principal = super::fixture::principal(&f.admin, &user.id).await?;
        keylo::db::upsert_organization_membership(
            &f.admin,
            &f.organization,
            &principal,
            "active",
            None,
            None,
        )
        .await?;
        keylo::db::assign_organization_role(
            &f.admin,
            &f.organization,
            &principal,
            ADMIN_ROLE,
            None,
        )
        .await?;
        principals.push(principal);
    }
    Ok(principals)
}

async fn check_failed_audit(f: &OrganizationFixture, operation: &str, code: &str) -> Result<()> {
    ensure!(
        count(f, "audit", operation).await? == 1,
        "failed audit missing or duplicated"
    );
    let receipt = f
        .browser
        .get(&f.router, &super::support::receipt(operation))
        .await?;
    http::expect(&receipt, 200, None)?;
    ensure!(
        receipt.body["status"] == "failed" && receipt.body["error"]["code"] == code,
        "failed receipt has incorrect result"
    );
    let events = f
        .browser
        .get(
            &f.router,
            &format!("{}?operation_id={operation}", super::support::audit(f)),
        )
        .await?;
    http::expect(&events, 200, None)?;
    let items = events.body["items"]
        .as_array()
        .context("missing failed audit")?;
    ensure!(
        items.len() == 1 && items[0]["result"] == "failed" && items[0].get("role_change").is_none(),
        "failure audit includes successful role changes"
    );
    Ok(())
}

pub(crate) async fn check_concurrent_admin_removal(f: &OrganizationFixture) -> Result<()> {
    let (other, principal, _) = create_actor(f).await?;
    let own_path = format!(
        "/api/v1/organizations/{}/members/{}/roles",
        f.organization, f.actor
    );
    let other_path = format!(
        "/api/v1/organizations/{}/members/{principal}/roles",
        f.organization
    );
    let own_version = etag(f, &own_path).await?;
    let other_read = other.get(&f.router, &other_path).await?;
    http::expect(&other_read, 200, None)?;
    let other_version = other_read
        .headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .context("missing ETag")?;
    let own_key = key();
    let other_key = key();
    let other_body = json!({"role_ids":[]});
    let other_headers = [("if-match", other_version), ("idempotency-key", &other_key)];
    let (own, other) = tokio::join!(
        replace(f, &own_path, &own_version, &own_key, &[], None),
        other.write_with_headers(
            &f.router,
            Method::PUT,
            &other_path,
            &other_body,
            &other_headers
        )
    );
    let (own, other) = (own?, other?);
    if own.status.as_u16() == 200 {
        http::expect(&own, 200, None)?;
        http::expect(&other, 409, Some("last_admin"))?;
    } else {
        http::expect(&other, 200, None)?;
        http::expect(&own, 409, Some("last_admin"))?;
    }
    let admins = number_global(&f.admin, "SELECT count(*) FROM organization_role_bindings WHERE organization_id = $1 AND role_id = $2",
        &[&f.organization, ADMIN_ROLE]).await?;
    ensure!(
        admins == 1,
        "concurrent removal lost the last administrator"
    );
    // Restore the original fixture actor before the remaining checks.
    execute_global(&f.admin, "INSERT INTO organization_role_bindings (organization_id, principal_id, role_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        &[&f.organization, &f.actor, ADMIN_ROLE]).await?;
    execute_global(&f.admin, "DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3",
        &[&f.organization, &principal, ADMIN_ROLE]).await?;
    Ok(())
}

pub(crate) async fn check_self_demotion(f: &OrganizationFixture) -> Result<()> {
    let (browser, principal, _) = create_actor(f).await?;
    let path = format!(
        "/api/v1/organizations/{}/members/{principal}/roles",
        f.organization
    );
    let read = browser.get(&f.router, &path).await?;
    http::expect(&read, 200, None)?;
    let version = read
        .headers
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .context("missing ETag")?;
    let reply = browser
        .write_with_headers(
            &f.router,
            Method::PUT,
            &path,
            &json!({"role_ids":[MEMBER_ROLE]}),
            &[("if-match", version), ("idempotency-key", &key())],
        )
        .await?;
    http::expect(&reply, 200, None)?;
    ensure!(
        reply.body["role_ids"] == json!([])
            && reply.body["protected_roles"] == json!([])
            && reply.body["has_protected_roles"] == true
            && !reply.body.to_string().contains(MEMBER_ROLE),
        "self-demotion response used revoked role visibility"
    );
    http::expect(
        &browser.get(&f.router, &path).await?,
        403,
        Some("permission_denied"),
    )?;
    Ok(())
}

pub(crate) async fn check_replay_and_atomicity(
    f: &OrganizationFixture,
) -> Result<(String, String)> {
    let path = f.member_roles_path();
    let version = etag(f, &path).await?;
    let operation = key();
    fail_audit(f, true).await?;
    let failed = replace(f, &path, &version, &operation, &[], None).await?;
    http::expect(&failed, 503, Some("unavailable"))?;
    ensure!(
        etag(f, &path).await? == version,
        "role change survived audit failure"
    );
    ensure!(
        count(f, "operations", &operation).await? == 0 && count(f, "audit", &operation).await? == 0,
        "partial operation survived audit failure"
    );
    fail_audit(f, false).await?;
    let (first, second) = tokio::join!(
        replace(f, &path, &version, &operation, &[], None),
        replace(f, &path, &version, &operation, &[], None)
    );
    let first = first?;
    let second = second?;
    http::expect(&first, 200, None)?;
    http::expect(&second, 200, None)?;
    same_result(&first, &second)?;
    ensure!(
        first.body["role_ids"] == json!([])
            && first.body["has_protected_roles"] == true
            && first.body["protected_roles"]
                .as_array()
                .is_some_and(|roles| roles.iter().any(|r| r["id"] == CUSTOM_ROLE))
            && !first.body.to_string().contains(HIDDEN_ROLE),
        "protected roles were exposed or removed"
    );
    let preserved = number_global(&f.admin, "SELECT count(*) FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id IN ($3, $4)",
        &[&f.organization, &f.target, CUSTOM_ROLE, HIDDEN_ROLE]).await?;
    ensure!(preserved == 2, "protected assignments were not preserved");
    ensure!(
        count(f, "operations", &operation).await? == 1 && count(f, "audit", &operation).await? == 1,
        "replay duplicated persisted changes"
    );
    let stale_operation = key();
    let changed_version = etag(f, &path).await?;
    http::expect(
        &replace(f, &path, &version, &stale_operation, &[MEMBER_ROLE], None).await?,
        412,
        Some("version_conflict"),
    )?;
    check_failed_audit(f, &stale_operation, "version_conflict").await?;
    ensure!(
        etag(f, &path).await? == changed_version,
        "stale request changed roles"
    );
    http::expect(
        &replace(f, &path, &version, &operation, &[MEMBER_ROLE], None).await?,
        409,
        Some("idempotency_conflict"),
    )?;
    Ok((operation, version))
}

async fn fail_audit(f: &OrganizationFixture, enabled: bool) -> Result<()> {
    let sql = if enabled {
        "CREATE FUNCTION test_reject_console_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test audit failure'; END $$;
         CREATE TRIGGER test_reject_console_audit BEFORE INSERT ON console_organization_audit_events
         FOR EACH ROW EXECUTE FUNCTION test_reject_console_audit();"
    } else {
        "DROP TRIGGER test_reject_console_audit ON console_organization_audit_events;
         DROP FUNCTION test_reject_console_audit();"
    };
    sqlx::raw_sql(sql)
        .execute(&f.admin)
        .await
        .context("configure test audit failure")?;
    Ok(())
}
