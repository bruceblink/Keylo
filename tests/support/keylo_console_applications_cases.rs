//! Exercise the product directory using synthetic rows and live browser permissions.

use super::{
    fixture::{self, OrganizationFixture},
    http::{self, Browser},
};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::db;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const READ: &str = "organization.applications.read";
const READER_ROLE: &str = "application-acceptance-reader";
type QueryPairs<'a> = &'a [(&'a str, &'a str)];

fn path(organization: &str) -> String {
    format!("/api/v1/organizations/{organization}/applications")
}

fn query(organization: &str, pairs: QueryPairs<'_>) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.extend_pairs(pairs.iter().copied());
    format!("{}?{}", path(organization), serializer.finish())
}

async fn global(pool: &PgPool) -> Result<sqlx::Transaction<'_, sqlx::Postgres>> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    Ok(tx)
}

/// Private values deliberately differ from the public directory fields.
pub(crate) async fn seed(f: &OrganizationFixture) -> Result<Vec<Value>> {
    let rows = [
        ("Alpha 100%", "alpha-one", "web", "active"),
        ("Alpha 100%", "alpha-two", "api", "disabled"),
        ("Beta_Desk", "beta-desk", "worker", "archived"),
        ("Delta", "delta-route", "api", "active"),
        ("Gamma", "gamma-route", "web", "disabled"),
    ];
    let mut tx = global(&f.admin).await?;
    let mut expected = Vec::new();
    for (name, slug, kind, status) in rows {
        let id = Uuid::new_v4().to_string();
        insert(&mut tx, &f.organization, &id, name, slug, kind, status).await?;
        expected.push(json!({"id":id,"name":name,"slug":slug,"kind":kind,"status":status}));
    }
    for organization in [&f.same_tenant, &f.foreign_tenant] {
        insert(
            &mut tx,
            organization,
            &Uuid::new_v4().to_string(),
            "Alpha 100%",
            "foreign-alpha",
            "web",
            "active",
        )
        .await?;
    }
    tx.commit().await?;
    expected.sort_by(|a, b| {
        (a["name"].as_str(), a["id"].as_str()).cmp(&(b["name"].as_str(), b["id"].as_str()))
    });
    Ok(expected)
}

async fn insert(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization: &str,
    id: &str,
    name: &str,
    slug: &str,
    kind: &str,
    status: &str,
) -> Result<()> {
    let result = sqlx::query(
        "INSERT INTO applications (id, tenant_id, organization_id, name, slug, kind, status,
         description, contact_email, api_base_url, created_by)
         SELECT $1, tenant_id, id, $3, $4, $5, $6, 'private-description-marker',
         'private-contact@example.test', 'https://private-api.example.test', 'private-actor-marker'
         FROM organizations WHERE id = $2",
    )
    .bind(id)
    .bind(organization)
    .bind(name)
    .bind(slug)
    .bind(kind)
    .bind(status)
    .execute(&mut **tx)
    .await?;
    ensure!(result.rows_affected() == 1, "missing seed organization");
    Ok(())
}

async fn read(f: &OrganizationFixture, path: &str) -> Result<Value> {
    let reply = f.browser.get(&f.router, path).await?;
    http::expect(&reply, 200, None)?;
    Ok(reply.body)
}

fn page(body: &Value, expected: &[Value], number: usize, size: usize, total: usize) -> Result<()> {
    ensure!(
        body["items"] == json!(expected),
        "directory entries differ from the expected public fields"
    );
    ensure!(
        body["pagination"]
            == json!({"page":number,"page_size":size,"total":total,
            "total_pages":total.div_ceil(size)}),
        "incorrect directory pagination"
    );
    ensure!(
        body.as_object().is_some_and(|object| object.len() == 2),
        "unexpected directory response fields"
    );
    Ok(())
}

pub(crate) async fn directory(f: &OrganizationFixture, expected: &[Value]) -> Result<()> {
    let full = read(f, &path(&f.organization)).await?;
    page(&full, expected, 1, 20, 5)?;
    for (number, entries) in expected.chunks(2).enumerate() {
        let url = query(
            &f.organization,
            &[("page", &(number + 1).to_string()), ("page_size", "2")],
        );
        page(&read(f, &url).await?, entries, number + 1, 2, 5)?;
    }
    let beyond = query(&f.organization, &[("page", "1000000"), ("page_size", "2")]);
    page(&read(f, &beyond).await?, &[], 1000000, 2, 5)?;
    filters(f, expected).await?;
    validation(f).await
}

async fn filters(f: &OrganizationFixture, expected: &[Value]) -> Result<()> {
    let cases: &[(QueryPairs<'_>, &[&str])] = &[
        (&[("q", "  aLpHa  ")], &["alpha-one", "alpha-two"]),
        (&[("q", "GAMMA-ROUTE")], &["gamma-route"]),
        (&[("q", "%")], &["alpha-one", "alpha-two"]),
        (&[("q", "_")], &["beta-desk"]),
        (&[("status", "active")], &["alpha-one", "delta-route"]),
        (&[("status", "disabled")], &["alpha-two", "gamma-route"]),
        (&[("status", "archived")], &["beta-desk"]),
        (&[("q", "alpha"), ("status", "disabled")], &["alpha-two"]),
        (&[("q", "no-such-application")], &[]),
    ];
    for (pairs, slugs) in cases {
        let entries: Vec<_> = expected
            .iter()
            .filter(|item| {
                item["slug"]
                    .as_str()
                    .is_some_and(|slug| slugs.contains(&slug))
            })
            .cloned()
            .collect();
        let body = read(f, &query(&f.organization, pairs)).await?;
        page(&body, &entries, 1, 20, entries.len())?;
    }
    Ok(())
}

async fn validation(f: &OrganizationFixture) -> Result<()> {
    for raw in [
        "q=",
        "q=%20%20",
        "q=%00",
        "q=one&q=two",
        "status=unknown",
        "status=",
        "status=active&status=disabled",
        "page=0",
        "page=1000001",
        "page=-1",
        "page=abc",
        "page_size=0",
        "page_size=101",
        "page=1&page=2",
        "unknown=1",
    ] {
        let reply = f
            .browser
            .get(&f.router, &format!("{}?{raw}", path(&f.organization)))
            .await?;
        http::expect(&reply, 400, Some("validation_failed"))?;
    }
    let long = "x".repeat(101);
    let reply = f
        .browser
        .get(&f.router, &query(&f.organization, &[("q", &long)]))
        .await?;
    http::expect(&reply, 400, Some("validation_failed"))?;
    let valid = "x".repeat(100);
    let body = read(f, &query(&f.organization, &[("q", &valid)])).await?;
    page(&body, &[], 1, 20, 0)
}

pub(crate) async fn boundaries(f: &OrganizationFixture) -> Result<()> {
    let local = path(&f.organization);
    http::expect(
        &http::anonymous_get(&f.router, &local).await?,
        401,
        Some("unauthenticated"),
    )?;
    for organization in [&f.same_tenant, &f.foreign_tenant, "unknown-organization"] {
        http::expect(
            &f.browser.get(&f.router, &path(organization)).await?,
            404,
            None,
        )?;
    }
    http::expect(&f.unselected.get(&f.router, &local).await?, 404, None)?;
    http::expect(
        &f.browser
            .get_with_headers(
                &f.router,
                &local,
                &[("origin", "https://other.example.test")],
            )
            .await?,
        403,
        Some("permission_denied"),
    )?;
    let selected = f
        .unselected
        .write(
            &f.router,
            Method::PUT,
            "/api/v1/session/organization",
            &json!({"organization_id": f.same_tenant}),
        )
        .await?;
    http::expect(&selected, 200, None)?;
    let other = Browser::from_reply(&selected)?;
    let reply = other.get(&f.router, &path(&f.same_tenant)).await?;
    http::expect(&reply, 200, None)?;
    let items = reply.body["items"]
        .as_array()
        .context("missing other directory")?;
    ensure!(
        items.len() == 1
            && items[0]["slug"] == "foreign-alpha"
            && reply.body["pagination"]["total"] == 1,
        "selected organization exposed incorrect applications"
    );
    http::expect(&other.get(&f.router, &local).await?, 404, None)
}

async fn permission(f: &OrganizationFixture, grant: bool) -> Result<()> {
    let mut tx = global(&f.admin).await?;
    let sql = if grant {
        "INSERT INTO role_permissions (role_id, permission_id)
         SELECT $1, id FROM permissions WHERE name = $2"
    } else {
        "DELETE FROM role_permissions WHERE role_id = $1
         AND permission_id IN (SELECT id FROM permissions WHERE name = $2)"
    };
    let result = sqlx::query(sql)
        .bind(READER_ROLE)
        .bind(READ)
        .execute(&mut *tx)
        .await?;
    ensure!(
        result.rows_affected() == 1,
        "missing application permission"
    );
    tx.commit().await?;
    Ok(())
}

/// A custom role has only the directory permission, which changes during the session.
async fn reader(f: &OrganizationFixture) -> Result<Browser> {
    let mut tx = global(&f.admin).await?;
    sqlx::query(
        "INSERT INTO roles (id, name, assignable_to, system, scope)
         VALUES ($1, $1, 'user', false, 'organization')",
    )
    .bind(READER_ROLE)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let username = format!("apps-reader-{}", Uuid::new_v4().simple());
    let password = format!("Aa1!{}", Uuid::new_v4().simple());
    let user = db::create_user_with_email_verified_as_class(
        &f.admin,
        &username,
        &format!("{username}@example.test"),
        Some(&password),
        false,
        "external_customer",
    )
    .await?;
    let principal = fixture::principal(&f.admin, &user.id).await?;
    db::upsert_organization_membership(&f.admin, &f.organization, &principal, "active", None, None)
        .await?;
    db::assign_organization_role(&f.admin, &f.organization, &principal, READER_ROLE, None).await?;
    let anonymous = http::bootstrap(&f.router).await?;
    let login = anonymous
        .post(
            &f.router,
            "/api/v1/session",
            &json!({"username":username,"password":password}),
        )
        .await?;
    http::expect(&login, 200, None)?;
    ensure!(
        login.body["active_organization_id"] == f.organization,
        "reader organization was not selected"
    );
    Browser::from_reply(&login)
}

pub(crate) async fn permissions(f: &OrganizationFixture) -> Result<()> {
    let browser = reader(f).await?;
    let local = path(&f.organization);
    http::expect(
        &browser.get(&f.router, &local).await?,
        403,
        Some("permission_denied"),
    )?;
    permission(f, true).await?;
    http::expect(&browser.get(&f.router, &local).await?, 200, None)?;
    http::expect(
        &browser.get(&f.router, &path(&f.same_tenant)).await?,
        404,
        None,
    )?;
    permission(f, false).await?;
    http::expect(
        &browser.get(&f.router, &local).await?,
        403,
        Some("permission_denied"),
    )?;
    permission(f, true).await?;
    http::expect(&browser.get(&f.router, &local).await?, 200, None)
}
