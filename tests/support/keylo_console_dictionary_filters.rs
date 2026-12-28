//! Check list filters through the product router against PostgreSQL.

use super::{business::BusinessFixture, dictionary_http as d, http};
use anyhow::{ensure, Context, Result};
use serde_json::Value;

async fn page(f: &BusinessFixture, browser: &http::Browser, path: &str) -> Result<Value> {
    let reply = d::read(f, browser, path).await?;
    http::expect(&reply, 200, None)?;
    Ok(reply.body)
}

fn items(page: &Value) -> Result<&Vec<Value>> {
    page["items"].as_array().context("missing list items")
}

async fn dictionaries(f: &BusinessFixture, browser: &http::Browser, path: &str) -> Result<()> {
    let first = page(
        f,
        browser,
        &format!("{path}?q=Filter%20Match&enabled=true&is_public=true&page_size=20"),
    )
    .await?;
    let second = page(
        f,
        browser,
        &format!("{path}?q=filter_match_&enabled=true&is_public=true&page_size=20&page=2"),
    )
    .await?;
    ensure!(
        items(&first)?.len() == 20
            && first["pagination"]["total"] == 21
            && first["pagination"]["total_pages"] == 2,
        "incorrect first dictionary page"
    );
    ensure!(
        items(&second)?.len() == 1
            && second["pagination"]["total"] == 21
            && items(&second)?[0]["code"] == "filter_match_21",
        "incorrect final dictionary page"
    );
    ensure!(
        items(&first)?
            .iter()
            .all(|row| row["enabled"] == true && row["is_public"] == true),
        "dictionary flags ignored"
    );
    let private = page(
        f,
        browser,
        &format!("{path}?q=FILTER_OTHER&enabled=false&is_public=false"),
    )
    .await?;
    ensure!(
        items(&private)?.len() == 1
            && private["pagination"]["total"] == 1
            && items(&private)?[0]["code"] == "filter_other",
        "private dictionary filter ignored"
    );
    let empty = page(f, browser, &format!("{path}?q=filter_other&enabled=true")).await?;
    ensure!(
        items(&empty)?.is_empty() && empty["pagination"]["total"] == 0,
        "dictionary filters do not intersect"
    );
    for query in [
        "q=x&q=y",
        "enabled=1",
        "is_public=TRUE",
        "q=%00",
        "unknown=1",
    ] {
        http::expect(
            &d::read(f, browser, &format!("{path}?{query}")).await?,
            400,
            Some("validation_failed"),
        )?;
    }
    Ok(())
}

async fn jobs(f: &BusinessFixture) -> Result<()> {
    let path = format!("/api/v1/organizations/{}/jobs", f.org.organization);
    let first = page(
        f,
        &f.org.browser,
        &format!("{path}?q=FILTER_MATCH_&kind=dictionary_csv_export&status=succeeded&page_size=20"),
    )
    .await?;
    let second = page(f, &f.org.browser, &format!("{path}?q=filter_match_&kind=dictionary_csv_export&status=succeeded&page_size=20&page=2")).await?;
    ensure!(
        items(&first)?.len() == 20
            && first["pagination"]["total"] == 21
            && first["pagination"]["total_pages"] == 2
            && items(&second)?.len() == 1
            && second["pagination"]["total"] == 21,
        "incorrect job pagination"
    );
    ensure!(
        items(&first)?
            .iter()
            .all(|row| row["kind"] == "dictionary_csv_export"
                && row["status"] == "succeeded"
                && row["dictionary_code"]
                    .as_str()
                    .is_some_and(|v| v.starts_with("filter_match_"))),
        "job filters ignored"
    );
    for (kind, status) in [
        ("dictionary_csv_import", "failed"),
        ("dictionary_csv_export", "cancelled"),
    ] {
        let result = page(
            f,
            &f.org.browser,
            &format!("{path}?q=filter_other&kind={kind}&status={status}"),
        )
        .await?;
        ensure!(
            items(&result)?.len() == 1
                && result["pagination"]["total"] == 1
                && items(&result)?[0]["kind"] == kind
                && items(&result)?[0]["status"] == status,
            "job kind or status filter ignored"
        );
    }
    for query in [
        "kind=unknown",
        "status=unknown",
        "q=a&q=b",
        "q=bad%20code",
        "page=0",
    ] {
        http::expect(
            &d::read(f, &f.org.browser, &format!("{path}?{query}")).await?,
            400,
            Some("validation_failed"),
        )?;
    }
    http::expect(
        &d::read(f, &f.foreign, &path).await?,
        404,
        Some("not_found"),
    )?;
    http::expect(
        &d::read(f, &f.member, &path).await?,
        403,
        Some("permission_denied"),
    )?;
    Ok(())
}

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    dictionaries(f, &f.platform, &d::platform()).await?;
    dictionaries(f, &f.org.browser, &d::organization(&f.org.organization)).await?;
    jobs(f).await
}
