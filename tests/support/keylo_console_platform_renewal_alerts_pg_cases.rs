//! Exercise the live browser session and the restricted PostgreSQL read path.

use super::{
    app,
    business::BusinessFixture,
    config, http,
    seed::{Alert, Data},
};
use anyhow::{ensure, Context, Result};
use chrono::DateTime;
use keylo::{config::KeyloMode, db};
use serde_json::{json, Value};
use sqlx::PgPool;

const PATH: &str = "/api/v1/platform/certificate-renewal-alerts";
const PERMISSION: &str = "keylo-console-platform-certificates-read";

async fn read(f: &BusinessFixture, query: &str) -> Result<http::Reply> {
    f.platform
        .get(&f.org.router, &format!("{PATH}{query}"))
        .await
}

pub(crate) async fn access(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    http::expect(
        &http::anonymous_get(&f.org.router, PATH).await?,
        401,
        Some("unauthenticated"),
    )?;
    for browser in [
        &f.org.browser,
        &f.org.unselected,
        &f.member,
        &f.foreign,
        &f.internal_without_role,
    ] {
        http::expect(
            &browser.get(&f.org.router, PATH).await?,
            403,
            Some("permission_denied"),
        )?;
    }
    let platform = f.platform.get(&f.org.router, "/api/v1/session").await?;
    http::expect(&platform, 200, None)?;
    ensure!(
        platform.body["user"]["id"] == f.platform_user,
        "incorrect platform actor"
    );
    let members = f
        .org
        .browser
        .get(&f.org.router, &f.org.members_path())
        .await?;
    http::expect(&members, 200, None)?;
    let members = members.body["items"]
        .as_array()
        .context("missing organization members")?;
    ensure!(
        members.iter().any(|m| m["id"] == f.org.actor)
            && members
                .iter()
                .any(|m| m["id"] == f.org.target && m["user_id"] == f.org.target_user)
            && members
                .iter()
                .any(|m| m["id"] == f.org.disabled && m["status"] == "disabled")
            && !members.iter().any(|m| m["id"] == f.org.foreign_member),
        "incorrect organization actor scope"
    );
    for path in [f.org.roles_path(), f.org.member_roles_path()] {
        http::expect(&f.org.browser.get(&f.org.router, &path).await?, 200, None)?;
    }
    let config = config::configuration("unused-test-credential", http::ORIGIN)?;
    for (mode, status, error) in [
        (KeyloMode::SaasPlatform, 401, "unauthenticated"),
        (KeyloMode::StandaloneIam, 404, "not_found"),
        (KeyloMode::StandalonePki, 404, "not_found"),
    ] {
        let mut config = config.clone();
        config.mode = mode.clone();
        let router = app(config, runtime)?;
        http::expect(
            &http::anonymous_get(&router, PATH).await?,
            status,
            Some(error),
        )
        .with_context(|| format!("mode boundary for {}", mode.as_str()))?;
    }
    Ok(())
}

fn check_item(actual: &Value, expected: &Alert) -> Result<()> {
    let timestamp = actual["not_after"].as_str().context("missing UTC expiry")?;
    let parsed = DateTime::parse_from_rfc3339(timestamp).context("invalid RFC3339 expiry")?;
    ensure!(parsed.offset().local_minus_utc() == 0, "expiry must be UTC");
    ensure!(
        parsed.naive_utc() == expected.certificate.not_after,
        "incorrect expiry"
    );
    ensure!(
        actual
            == &json!({
                "certificate_id": expected.certificate.id,
                "subject": expected.certificate.subject,
                "trust_domain": expected.domain,
                "not_after": timestamp,
                "severity": expected.severity,
                "renewal_status": expected.renewal,
                "recovery_status": expected.recovery,
            }),
        "unexpected alert fields or values for {}",
        expected.domain
    );
    Ok(())
}

async fn check_page(
    f: &BusinessFixture,
    query: &str,
    expected: &[&Alert],
    page: u32,
    size: u32,
) -> Result<()> {
    let response = read(f, query).await?;
    http::expect(&response, 200, None)?;
    let pagination = json!({
        "page": page, "page_size": size, "total": expected.len(),
        "total_pages": (expected.len() as u64).div_ceil(u64::from(size)),
    });
    ensure!(
        response.body["pagination"] == pagination,
        "incorrect pagination for {query}"
    );
    let start = ((page - 1) as usize * size as usize).min(expected.len());
    let end = (start + size as usize).min(expected.len());
    let items = response.body["items"]
        .as_array()
        .context("missing alert items")?;
    ensure!(
        items.len() == end - start,
        "incorrect page length for {query}"
    );
    for (actual, expected) in items.iter().zip(&expected[start..end]) {
        check_item(actual, expected).with_context(|| format!("query {query}"))?;
    }
    ensure!(
        response.body.as_object().is_some_and(|v| v.len() == 2),
        "unexpected page fields"
    );
    Ok(())
}

pub(crate) async fn directory(f: &BusinessFixture, data: &Data) -> Result<()> {
    // The two equal expiries must be ordered by certificate ID.
    let mut default: Vec<_> = data.alerts.iter().collect();
    default.sort_by_key(|a| (a.certificate.not_after, &a.certificate.id));
    check_page(f, "", &default, 1, 20).await?;
    check_page(f, "?page_size=2", &default, 1, 2).await?;
    check_page(f, "?page=2&page_size=2", &default, 2, 2).await?;
    check_page(f, "?page=5&page_size=2", &default, 5, 2).await?;

    let week: Vec<_> = default
        .iter()
        .copied()
        .filter(|a| a.certificate.not_after <= data.alerts[3].certificate.not_after)
        .collect();
    check_page(f, "?within_days=7", &week, 1, 20).await?;
    check_page(
        f,
        "?within_days=7&severity=expiring&page=2&page_size=2",
        &week
            .iter()
            .copied()
            .filter(|a| a.severity == "expiring")
            .collect::<Vec<_>>(),
        2,
        2,
    )
    .await?;
    let expired: Vec<_> = default
        .iter()
        .copied()
        .filter(|a| a.severity == "expired")
        .collect();
    check_page(f, "?severity=expired&within_days=1", &expired, 1, 20).await?;
    let mut year = default;
    year.extend([&data.beyond_default, &data.last_in_range]);
    check_page(f, "?within_days=365", &year, 1, 20).await?;
    Ok(())
}

pub(crate) async fn queries(f: &BusinessFixture) -> Result<()> {
    for query in [
        "?within_days=0",
        "?within_days=366",
        "?within_days=-1",
        "?within_days=",
        "?within_days=7&within_days=30",
        "?severity=",
        "?severity=unknown",
        "?severity=expired&severity=expiring",
        "?page=0",
        "?page=2&page=1",
        "?page_size=101",
        "?tenant_id=foreign",
        "?organization_id=foreign",
    ] {
        http::expect(&read(f, query).await?, 400, Some("validation_failed"))
            .with_context(|| format!("query {query}"))?;
    }
    Ok(())
}

async fn permission_state(f: &BusinessFixture, granted: bool) -> Result<()> {
    let session = f.platform.get(&f.org.router, "/api/v1/session").await?;
    http::expect(&session, 200, None)?;
    ensure!(session.body["platform_permissions"]
        .as_array()
        .is_some_and(|p| p.contains(&json!("platform.private_ca.certificates.read")) == granted));
    let response = read(f, "").await?;
    if granted {
        http::expect(&response, 200, None)
    } else {
        http::expect(&response, 403, Some("permission_denied"))
    }
}

pub(crate) async fn permissions(f: &BusinessFixture) -> Result<()> {
    ensure!(
        db::revoke_permission_from_role(&f.org.admin, super::business::PLATFORM_ADMIN, PERMISSION)
            .await?
    );
    permission_state(f, false).await?;
    db::assign_permission_to_role(&f.org.admin, super::business::PLATFORM_ADMIN, PERMISSION)
        .await?;
    permission_state(f, true).await
}
