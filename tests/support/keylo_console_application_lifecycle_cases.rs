//! Exercise real application writes, receipts and legacy version changes.

use super::{
    fixture::OrganizationFixture,
    http,
    requests::{count, create_body, etag, get, key, path, same_result, update_body, write},
};
use anyhow::{ensure, Context, Result};
use serde_json::json;

async fn receipt(f: &OrganizationFixture, operation: &str, id: &str, action: &str) -> Result<()> {
    let reply = f
        .browser
        .get(&f.router, &format!("/api/v1/operations/{operation}"))
        .await?;
    http::expect(&reply, 200, None)?;
    ensure!(
        reply.body["operation_id"] == operation
            && reply.body["status"] == "completed"
            && reply.body["resource_id"] == id
            && reply.body["audit_event_id"].as_str().is_some(),
        "incorrect operation receipt"
    );
    ensure!(
        count(f, false, operation).await? == 1 && count(f, true, operation).await? == 1,
        "operation or audit missing or duplicated"
    );
    let audit = f
        .browser
        .get(
            &f.router,
            &format!(
                "/api/v1/organizations/{}/audit-events?operation_id={operation}",
                f.organization
            ),
        )
        .await?;
    http::expect(&audit, 200, None)?;
    let items = audit.body["items"]
        .as_array()
        .context("missing audit events")?;
    ensure!(
        items.len() == 1
            && items[0]["action"] == action
            && items[0]["target_type"] == "application"
            && items[0]["target_id"] == id
            && items[0]["id"] == reply.body["audit_event_id"],
        "incorrect application audit"
    );
    Ok(())
}

async fn concurrent_creation(f: &OrganizationFixture) -> Result<()> {
    let base = path(&f.organization, None);
    let body = create_body("concurrent");
    let (a, b) = (key(), key());
    let (first, second) = tokio::join!(
        write(f, &f.browser, &base, &a, None, &body),
        write(f, &f.browser, &base, &b, None, &body)
    );
    let (first, second) = (first?, second?);
    let (winner, loser, operation) = match (first.status.as_u16(), second.status.as_u16()) {
        (201, 409) => (&first, &second, &a),
        (409, 201) => (&second, &first, &b),
        codes => anyhow::bail!("unexpected concurrent creation statuses {codes:?}"),
    };
    http::expect(loser, 409, Some("conflict"))?;
    let id = winner.body["id"]
        .as_str()
        .context("missing concurrent application ID")?;
    receipt(f, operation, id, "application.create").await?;
    let replay = write(f, &f.browser, &base, operation, None, &body).await?;
    same_result(winner, &replay)
}

async fn creation(f: &OrganizationFixture) -> Result<(String, String)> {
    concurrent_creation(f).await?;
    let base = path(&f.organization, None);
    let create_key = key();
    let input = create_body("portal");
    let created = write(f, &f.browser, &base, &create_key, None, &input).await?;
    http::expect(&created, 201, None)?;
    let id = created.body["id"]
        .as_str()
        .context("missing application ID")?;
    let initial = etag(&created)?;
    ensure!(
        created.body["status"] == "active"
            && created.body["slug"] == "portal"
            && created
                .body
                .as_object()
                .is_some_and(|fields| fields.len() == 8),
        "incorrect creation detail"
    );
    let detail = get(f, id).await?;
    http::expect(&detail, 200, None)?;
    ensure!(
        detail.body == created.body && etag(&detail)? == initial,
        "detail differs from creation"
    );
    same_result(
        &created,
        &write(f, &f.browser, &base, &create_key, None, &input).await?,
    )?;
    let mut different = input.clone();
    different["name"] = json!("Different");
    http::expect(
        &write(f, &f.browser, &base, &create_key, None, &different).await?,
        409,
        Some("idempotency_conflict"),
    )?;
    http::expect(
        &write(f, &f.browser, &base, &key(), None, &input).await?,
        409,
        Some("conflict"),
    )?;
    receipt(f, &create_key, id, "application.create").await?;
    Ok((id.to_owned(), initial))
}

async fn editing(f: &OrganizationFixture, id: &str, initial: &str) -> Result<String> {
    let target = path(&f.organization, Some(id));
    let edit_key = key();
    let edited = write(
        f,
        &f.browser,
        &target,
        &edit_key,
        Some(initial),
        &update_body("Portal v2"),
    )
    .await?;
    http::expect(&edited, 200, None)?;
    let version = etag(&edited)?;
    ensure!(
        version != initial
            && edited.body["name"] == "Portal v2"
            && edited.body["description"].is_null()
            && edited.body["contact_email"].is_null()
            && edited.body["api_base_url"].is_null()
            && edited.body["slug"] == "portal",
        "replacement did not update or clear fields"
    );
    same_result(
        &edited,
        &write(
            f,
            &f.browser,
            &target,
            &edit_key,
            Some(initial),
            &update_body("Portal v2"),
        )
        .await?,
    )?;
    http::expect(
        &write(
            f,
            &f.browser,
            &target,
            &key(),
            Some(initial),
            &update_body("Stale"),
        )
        .await?,
        412,
        Some("version_conflict"),
    )?;
    http::expect(
        &write(
            f,
            &f.browser,
            &target,
            &key(),
            None,
            &update_body("Missing"),
        )
        .await?,
        428,
        Some("version_required"),
    )?;
    for invalid in ["*", "W/\"weak\""] {
        http::expect(
            &write(
                f,
                &f.browser,
                &target,
                &key(),
                Some(invalid),
                &update_body("Invalid"),
            )
            .await?,
            400,
            Some("validation_failed"),
        )?;
    }
    receipt(f, &edit_key, id, "application.replace").await?;
    Ok(version)
}

async fn status_changes(f: &OrganizationFixture, id: &str, version: &str) -> Result<()> {
    let target = path(&f.organization, Some(id));
    let status_path = format!("{target}/status");
    let disable_key = key();
    let disabled = write(
        f,
        &f.browser,
        &status_path,
        &disable_key,
        Some(version),
        &json!({"status":"disabled"}),
    )
    .await?;
    http::expect(&disabled, 200, None)?;
    ensure!(
        disabled.body["status"] == "disabled" && etag(&disabled)? != version,
        "disable failed"
    );
    receipt(f, &disable_key, id, "application.disable").await?;
    let disabled_edit = write(
        f,
        &f.browser,
        &target,
        &key(),
        Some(&etag(&disabled)?),
        &update_body("Disabled edit"),
    )
    .await?;
    http::expect(&disabled_edit, 200, None)?;
    let enable_key = key();
    let enabled = write(
        f,
        &f.browser,
        &status_path,
        &enable_key,
        Some(&etag(&disabled_edit)?),
        &json!({"status":"active"}),
    )
    .await?;
    http::expect(&enabled, 200, None)?;
    ensure!(enabled.body["status"] == "active", "enable failed");
    receipt(f, &enable_key, id, "application.enable").await
}

pub(crate) async fn lifecycle(f: &OrganizationFixture) -> Result<()> {
    let (id, initial) = creation(f).await?;
    let version = editing(f, &id, &initial).await?;
    status_changes(f, &id, &version).await
}

async fn legacy_token(f: &OrganizationFixture) -> Result<String> {
    let username = format!("legacy-manager-{}", key());
    let password = format!("Aa1!{}", key());
    let user = keylo::db::create_user_with_email_verified_as_class(
        &f.admin,
        &username,
        &format!("{username}@example.test"),
        Some(&password),
        false,
        "external_customer",
    )
    .await?;
    let principal = super::fixture::principal(&f.admin, &user.id).await?;
    keylo::db::upsert_organization_membership(
        &f.admin,
        &f.organization,
        &principal,
        "active",
        None,
        Some("admin"),
    )
    .await?;
    let login = f
        .browser
        .post(
            &f.router,
            "/v1/auth/token",
            &json!({
                "client_id": username, "client_secret": password, "organization_id": f.organization
            }),
        )
        .await?;
    ensure!(login.status.as_u16() == 200, "legacy manager login failed");
    Ok(login.body["access_token"]
        .as_str()
        .context("missing legacy access token")?
        .into())
}

async fn legacy_update(
    f: &OrganizationFixture,
    id: &str,
    token: &str,
    body: &serde_json::Value,
) -> Result<()> {
    let reply = f
        .browser
        .write_with_headers(
            &f.router,
            axum::http::Method::PUT,
            &format!("/v1/organizations/{}/applications/{id}", f.organization),
            body,
            &[("authorization", &format!("Bearer {token}"))],
        )
        .await?;
    let code = match reply.body["error"].as_str() {
        Some("forbidden") => "forbidden",
        Some("insufficient_role") => "insufficient_role",
        Some("insufficient_scope") => "insufficient_scope",
        Some("invalid_audience") => "invalid_audience",
        Some("database_error") => "database_error",
        Some("invalid_token") => "invalid_token",
        Some("invalid_request") => "invalid_request",
        _ => "other",
    };
    ensure!(
        reply.status.as_u16() == 200 && reply.body["success"] == true,
        "legacy update failed: HTTP {}, code {code}",
        reply.status.as_u16()
    );
    Ok(())
}

pub(crate) async fn legacy_version(f: &OrganizationFixture) -> Result<()> {
    let created = write(
        f,
        &f.browser,
        &path(&f.organization, None),
        &key(),
        None,
        &create_body("legacy"),
    )
    .await?;
    http::expect(&created, 201, None)?;
    let id = created.body["id"]
        .as_str()
        .context("missing application ID")?;
    let token = legacy_token(f).await?;
    legacy_update(
        f,
        id,
        &token,
        &json!({"name":"Legacy update",
        "api_base_url":"https://example.test/api?legacy=1"}),
    )
    .await?;
    let current = get(f, id).await?;
    http::expect(&current, 200, None)?;
    ensure!(
        current.body["name"] == "Legacy update"
            && current.body["api_base_url"].is_null()
            && etag(&current)? != etag(&created)?,
        "legacy update did not invalidate product version"
    );
    let stale = write(
        f,
        &f.browser,
        &path(&f.organization, Some(id)),
        &key(),
        Some(&etag(&created)?),
        &update_body("Stale"),
    )
    .await?;
    http::expect(&stale, 412, Some("version_conflict"))?;
    let cleared = write(
        f,
        &f.browser,
        &path(&f.organization, Some(id)),
        &key(),
        Some(&etag(&current)?),
        &update_body("Legacy update"),
    )
    .await?;
    http::expect(&cleared, 200, None)?;
    let mut tx = f.admin.begin().await?;
    keylo::db::set_global_scope(&mut tx).await?;
    let url: Option<String> = sqlx::query_scalar(
        "SELECT api_base_url FROM applications WHERE id = $1 AND organization_id = $2",
    )
    .bind(id)
    .bind(&f.organization)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    ensure!(url.is_none(), "replacement did not clear legacy unsafe URL");
    legacy_update(f, id, &token, &json!({"status":"archived"})).await?;
    let archived = get(f, id).await?;
    http::expect(&archived, 200, None)?;
    ensure!(
        archived.body["status"] == "archived",
        "legacy archive missing"
    );
    for (target, body) in [
        (path(&f.organization, Some(id)), update_body("Forbidden")),
        (
            format!("{}/status", path(&f.organization, Some(id))),
            json!({"status":"active"}),
        ),
    ] {
        http::expect(
            &write(
                f,
                &f.browser,
                &target,
                &key(),
                Some(&etag(&archived)?),
                &body,
            )
            .await?,
            409,
            Some("invalid_transition"),
        )?;
    }
    Ok(())
}
