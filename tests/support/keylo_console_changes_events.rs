//! Verify receipt ownership, audit filtering and current permission checks.

use super::{
    fixture::{OrganizationFixture, ADMIN_ROLE, HIDDEN_ROLE},
    http::{self, Browser},
    support::{audit, create_actor, execute_global, key, receipt, replace, text_global},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use serde_json::json;

const AUDITOR: &str = "keylo-console-test-auditor";

pub(crate) async fn check_receipts_and_audit(
    f: &OrganizationFixture,
    operation: &str,
) -> Result<()> {
    let result = f.browser.get(&f.router, &receipt(operation)).await?;
    http::expect(&result, 200, None)?;
    ensure!(
        result.body["operation_id"] == operation
            && result.body["status"] == "completed"
            && result.body["resource_id"] == f.target
            && result.body["audit_event_id"].is_string(),
        "incorrect completed receipt"
    );
    let (other, _, _) = create_actor(f).await?;
    http::expect(
        &other.get(&f.router, &receipt(operation)).await?,
        404,
        Some("not_found"),
    )?;
    let version = super::support::etag(f, &f.member_roles_path()).await?;
    let collision = other
        .write_with_headers(
            &f.router,
            Method::PUT,
            &f.member_roles_path(),
            &json!({"role_ids":[]}),
            &[("if-match", &version), ("idempotency-key", operation)],
        )
        .await?;
    http::expect(&collision, 409, Some("idempotency_conflict"))?;
    let selected = f
        .unselected
        .write(
            &f.router,
            Method::PUT,
            "/api/v1/session/organization",
            &json!({"organization_id":f.same_tenant}),
        )
        .await?;
    http::expect(&selected, 200, None)?;
    let other_org = Browser::from_reply(&selected)?;
    http::expect(
        &other_org.get(&f.router, &receipt(operation)).await?,
        404,
        Some("not_found"),
    )?;
    http::expect(
        &other_org.get(&f.router, &audit(f)).await?,
        404,
        Some("not_found"),
    )?;
    http::expect(
        &http::anonymous_get(&f.router, &receipt(operation)).await?,
        401,
        Some("unauthenticated"),
    )?;
    http::expect(
        &http::anonymous_get(&f.router, &audit(f)).await?,
        401,
        Some("unauthenticated"),
    )?;
    http::expect(
        &f.browser.get(&f.router, &receipt("short")).await?,
        400,
        Some("validation_failed"),
    )?;
    check_audit_filters(
        f,
        operation,
        result.body["audit_event_id"]
            .as_str()
            .context("missing audit ID")?,
    )
    .await
}

async fn check_audit_filters(
    f: &OrganizationFixture,
    operation: &str,
    event_id: &str,
) -> Result<()> {
    let path = audit(f);
    let all = f.browser.get(&f.router, &path).await?;
    http::expect(&all, 200, None)?;
    let items = all.body["items"]
        .as_array()
        .context("missing audit items")?;
    ensure!(items.len() >= 2, "concurrent change audit missing");
    let event = items
        .iter()
        .find(|item| item["id"] == event_id)
        .context("missing operation audit")?;
    let actor_id = text_global(
        &f.admin,
        "SELECT ref_id FROM principals WHERE id = $1",
        &[&f.actor],
    )
    .await?;
    ensure!(
        event["organization_id"] == f.organization
            && event["actor_id"] == actor_id
            && event["action"] == "member.roles.replace"
            && event["target_type"] == "member"
            && event["target_id"] == f.target
            && event["result"] == "success"
            && event["operation_id"] == operation
            && event["request_id"].is_string()
            && event["role_change"].is_object()
            && !event.to_string().contains(HIDDEN_ROLE),
        "incorrect or sensitive audit event"
    );
    let request_id = event["request_id"].as_str().context("missing request ID")?;
    for (field, value) in [
        ("operation_id", operation),
        ("request_id", request_id),
        ("actor_id", &actor_id),
        ("target_id", &f.target),
    ] {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair(field, value)
            .finish();
        let reply = f.browser.get(&f.router, &format!("{path}?{query}")).await?;
        http::expect(&reply, 200, None)?;
        let filtered = reply.body["items"]
            .as_array()
            .context("missing filtered items")?;
        ensure!(
            !filtered.is_empty() && filtered.iter().all(|item| item[field] == value),
            "audit filter ignored"
        );
    }
    let first = f
        .browser
        .get(&f.router, &format!("{path}?page=1&page_size=1"))
        .await?;
    let second = f
        .browser
        .get(&f.router, &format!("{path}?page=2&page_size=1"))
        .await?;
    http::expect(&first, 200, None)?;
    http::expect(&second, 200, None)?;
    ensure!(
        first.body["items"][0] == items[0]
            && second.body["items"][0] == items[1]
            && first.body["pagination"]["total"] == items.len(),
        "audit pagination is inconsistent"
    );
    let empty = f
        .browser
        .get(&f.router, &format!("{path}?from=2999-01-01T00%3A00%3A00Z"))
        .await?;
    http::expect(&empty, 200, None)?;
    ensure!(
        empty.body["items"] == json!([]),
        "audit time filter ignored"
    );
    for query in [
        "page=0",
        "page=1&page=2",
        "unknown=x",
        "operation_id=short",
        "from=bad",
        "from=2026-01-02T00%3A00%3A00Z&to=2026-01-01T00%3A00%3A00Z",
    ] {
        http::expect(
            &f.browser.get(&f.router, &format!("{path}?{query}")).await?,
            400,
            Some("validation_failed"),
        )?;
    }
    Ok(())
}

pub(crate) async fn check_expiry(
    f: &OrganizationFixture,
    operation: &str,
    version: &str,
) -> Result<()> {
    let mut tx = f.admin.begin().await?;
    keylo::db::set_global_scope(&mut tx).await?;
    let updated = sqlx::query("UPDATE console_organization_operations SET created_at = clock_timestamp() - INTERVAL '26 hours', expires_at = clock_timestamp() - INTERVAL '1 hour' WHERE operation_id = $1")
        .bind(operation).execute(&mut *tx).await?.rows_affected();
    tx.commit().await?;
    ensure!(updated == 1, "could not expire test operation");
    http::expect(
        &f.browser.get(&f.router, &receipt(operation)).await?,
        410,
        Some("operation_expired"),
    )?;
    http::expect(
        &replace(f, &f.member_roles_path(), version, operation, &[], None).await?,
        410,
        Some("operation_expired"),
    )?;
    Ok(())
}

pub(crate) async fn check_revocation(f: &OrganizationFixture, operation: &str) -> Result<()> {
    execute_global(&f.admin, "INSERT INTO roles (id, name, assignable_to, system, scope) VALUES ($1, 'test_auditor', 'user', FALSE, 'organization')", &[AUDITOR]).await?;
    execute_global(&f.admin, "INSERT INTO role_permissions (role_id, permission_id) SELECT $1, id FROM permissions WHERE name = 'organization.audit.read'", &[AUDITOR]).await?;
    keylo::db::assign_organization_role(&f.admin, &f.organization, &f.actor, AUDITOR, None).await?;
    execute_global(&f.admin, "DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3",
        &[&f.organization, &f.actor, ADMIN_ROLE]).await?;
    let reply = f.browser.get(&f.router, &audit(f)).await?;
    http::expect(&reply, 200, None)?;
    ensure!(
        reply.body["items"]
            .as_array()
            .is_some_and(|items| !items.is_empty()
                && items.iter().all(|item| item.get("role_change").is_none())),
        "audit role details leaked after role read permission was revoked"
    );
    http::expect(
        &f.browser.get(&f.router, &receipt(operation)).await?,
        403,
        Some("permission_denied"),
    )?;
    http::expect(
        &replace(
            f,
            &f.member_roles_path(),
            &format!("\"{}\"", "a".repeat(64)),
            &key(),
            &[],
            None,
        )
        .await?,
        403,
        Some("permission_denied"),
    )?;
    execute_global(&f.admin, "DELETE FROM organization_role_bindings WHERE organization_id = $1 AND principal_id = $2 AND role_id = $3",
        &[&f.organization, &f.actor, AUDITOR]).await?;
    http::expect(
        &f.browser.get(&f.router, &audit(f)).await?,
        403,
        Some("permission_denied"),
    )?;
    Ok(())
}
