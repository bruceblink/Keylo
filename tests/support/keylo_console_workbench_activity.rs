//! Verify personal activity, its order, resource permissions and scope.

use super::{
    business::{self, BusinessFixture},
    http, requests as w,
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::db;
use serde_json::json;

const ROLE: &str = "workbench-test-role";

async fn create_role(f: &BusinessFixture) -> Result<()> {
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("INSERT INTO roles (id, name, assignable_to, system, scope) VALUES ($1, $1, 'user', false, 'organization')")
        .bind(ROLE).execute(&mut *tx).await?;
    let permissions = [
        "organization.dictionaries.read",
        "organization.dictionaries.write",
        "organization.parameters.read",
        "organization.parameters.write",
        "organization.announcements.read",
        "organization.announcements.write",
        "organization.roles.read",
        "organization.members.roles.read",
        "organization.members.roles.write",
    ];
    let names: Vec<_> = permissions.iter().map(|p| p.to_string()).collect();
    let count = sqlx::query("INSERT INTO role_permissions (role_id, permission_id) SELECT $1, id FROM permissions WHERE name = ANY($2)")
        .bind(ROLE).bind(&names).execute(&mut *tx).await?.rows_affected();
    ensure!(count == names.len() as u64, "missing test permissions");
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    let org = format!("/api/v1/organizations/{}", f.org.organization);
    audit_dependency(f, false).await?;
    let enabled = w::replace_parameter(
        f,
        &f.org.browser,
        &format!("{org}/parameters"),
        "workbench.show_activity",
        &json!({"value":true}),
    )
    .await?;
    http::expect(&enabled, 200, None)?;
    audit_dependency(f, true).await?;
    create_role(f).await?;
    let (actor, _) = business::actor(
        &f.org,
        "external_customer",
        Some(&f.org.organization),
        Some(ROLE),
    )
    .await?;
    let mut keys = Vec::new();
    make_events(f, &actor, &org, &mut keys).await?;
    let tied = tie_latest_events(f, &keys).await?;
    let other = w::replace_parameter(
        f,
        &f.org.browser,
        &format!("{org}/parameters"),
        "workbench.welcome_message",
        &json!({"value":"Other actor"}),
    )
    .await?;
    http::expect(&other, 200, None)?;
    let path = w::path(Some(&f.org.organization));
    let view = w::read(f, &actor, &path).await?;
    http::expect(&view, 200, None)?;
    let expected: Vec<_> = tied
        .iter()
        .map(String::as_str)
        .chain([keys[3].as_str(), keys[2].as_str(), keys[1].as_str()])
        .collect();
    check_events(&view, &expected)?;
    revoke_dictionary_read(f).await?;
    let restricted = w::read(f, &actor, &path).await?;
    http::expect(&restricted, 200, None)?;
    ensure!(
        restricted.body["counts"].get("dictionaries").is_none(),
        "revoked dictionary count remained visible"
    );
    let expected: Vec<_> = [5, 3, 2, 1].iter().map(|i| keys[*i].as_str()).collect();
    check_events(&restricted, &expected)?;
    platform_activity(f).await?;
    Ok(())
}

async fn tie_latest_events(f: &BusinessFixture, keys: &[String]) -> Result<Vec<String>> {
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let latest = &keys[4..6];
    sqlx::query("UPDATE console_organization_audit_events SET occurred_at =
        (SELECT max(occurred_at) FROM console_organization_audit_events WHERE operation_id = ANY($1))
        WHERE operation_id = ANY($1)")
        .bind(latest).execute(&mut *tx).await?;
    let ordered = sqlx::query_scalar(
        "SELECT operation_id FROM console_organization_audit_events
        WHERE operation_id = ANY($1) ORDER BY id DESC",
    )
    .bind(latest)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(ordered)
}

async fn audit_dependency(f: &BusinessFixture, enabled: bool) -> Result<()> {
    sqlx::raw_sql("ALTER TABLE console_organization_audit_events RENAME TO test_hidden_organization_audit_events")
        .execute(&f.org.admin).await?;
    let response = w::read(f, &f.org.browser, &w::path(Some(&f.org.organization))).await;
    sqlx::raw_sql("ALTER TABLE test_hidden_organization_audit_events RENAME TO console_organization_audit_events")
        .execute(&f.org.admin).await?;
    let response = response?;
    if enabled {
        http::expect(&response, 503, Some("unavailable"))
    } else {
        http::expect(&response, 200, None)?;
        ensure!(
            response.body["recent_activity"] == json!([]),
            "disabled activity was queried"
        );
        Ok(())
    }
}

async fn platform_activity(f: &BusinessFixture) -> Result<()> {
    let (actor, _) = business::actor(
        &f.org,
        "internal_employee",
        None,
        Some(business::PLATFORM_ADMIN),
    )
    .await?;
    let key = w::key();
    let created = w::create(
        f,
        &actor,
        "/api/v1/platform/dictionaries",
        &w::dictionary("platform_activity", true),
        &key,
    )
    .await?;
    http::expect(&created, 201, None)?;
    let view = w::read(f, &actor, &w::path(None)).await?;
    http::expect(&view, 200, None)?;
    check_events(&view, &[&key])
}

async fn make_events(
    f: &BusinessFixture,
    actor: &http::Browser,
    org: &str,
    keys: &mut Vec<String>,
) -> Result<()> {
    let dicts = format!("{org}/dictionaries");
    let body = w::dictionary("activity", true);
    let key = w::key();
    let created = w::create(f, actor, &dicts, &body, &key).await?;
    http::expect(&created, 201, None)?;
    keys.push(key);
    let key = w::key();
    http::expect(
        &w::create(
            f,
            actor,
            &format!("{org}/announcements"),
            &w::announcement(),
            &key,
        )
        .await?,
        201,
        None,
    )?;
    keys.push(key);
    parameter_event(f, actor, org, "First", keys).await?;
    role_event(f, actor, keys).await?;
    let key = w::key();
    http::expect(
        &w::create(f, actor, &dicts, &body, &key).await?,
        409,
        Some("duplicate_code"),
    )?;
    keys.push(key);
    parameter_event(f, actor, org, "Second", keys).await
}

async fn parameter_event(
    f: &BusinessFixture,
    actor: &http::Browser,
    org: &str,
    value: &str,
    keys: &mut Vec<String>,
) -> Result<()> {
    let path = format!("{org}/parameters/workbench.welcome_message");
    let read = w::read(f, actor, &path).await?;
    http::expect(&read, 200, None)?;
    let key = w::key();
    let result = w::write(
        f,
        actor,
        Method::PUT,
        &path,
        &json!({"value":value}),
        Some(w::etag(&read)?),
        &key,
    )
    .await?;
    http::expect(&result, 200, None)?;
    keys.push(key);
    Ok(())
}

async fn role_event(
    f: &BusinessFixture,
    actor: &http::Browser,
    keys: &mut Vec<String>,
) -> Result<()> {
    let path = f.org.member_roles_path();
    let read = w::read(f, actor, &path).await?;
    http::expect(&read, 200, None)?;
    let key = w::key();
    let result = w::write(
        f,
        actor,
        Method::PUT,
        &path,
        &json!({"role_ids":[]}),
        Some(w::etag(&read)?),
        &key,
    )
    .await?;
    http::expect(&result, 200, None)?;
    keys.push(key);
    Ok(())
}

fn check_events(view: &http::Reply, expected: &[&str]) -> Result<()> {
    let events = view.body["recent_activity"]
        .as_array()
        .context("missing workbench activity")?;
    ensure!(events.len() == expected.len(), "incorrect activity count");
    for (event, key) in events.iter().zip(expected) {
        let fields = event.as_object().context("invalid activity")?;
        ensure!(
            fields.len() == 7
                && [
                    "id",
                    "action",
                    "result",
                    "target_type",
                    "target_id",
                    "occurred_at",
                    "operation_id"
                ]
                .iter()
                .all(|field| fields.contains_key(*field))
                && event["operation_id"] == *key
                && !event.to_string().contains("Workbench private content"),
            "incorrect activity fields or order"
        );
    }
    Ok(())
}

async fn revoke_dictionary_read(f: &BusinessFixture) -> Result<()> {
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("DELETE FROM role_permissions WHERE role_id = $1 AND permission_id IN (SELECT id FROM permissions WHERE name = 'organization.dictionaries.read')")
        .bind(ROLE).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}
