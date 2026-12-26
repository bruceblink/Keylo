//! Verify export-to-import round trips through the real HTTP and worker paths.

use super::{business::BusinessFixture, http, imports as i, jobs as j};
use anyhow::{ensure, Result};
use keylo::keylo_console::dictionary_job_worker;
use serde_json::json;
use sqlx::PgPool;

pub(crate) async fn round_trip(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    let code = "import_round_trip";
    let version = j::create_dictionary(f, code).await?;
    let (original, _) = i::dictionary(f, code).await?;
    let csv = i::export(f, runtime, code, &version).await?;
    let file = i::upload(f, &f.org.browser, &f.org.organization, &csv).await?;
    let mut fewer = original.clone();
    fewer["items"].as_array_mut().unwrap().pop();
    let version = i::replace(f, code, &fewer, &version).await?;
    let preview = i::preview(f, &f.org.browser, &file, code, &version).await?;
    http::expect(&preview, 200, None)?;
    ensure!(
        preview.body["added_items"] == 1
            && preview.body["removed_items"] == 0
            && preview.body["changed_items"] == 0
            && preview.body["order_changed"] == false,
        "adding an item changed the relative order"
    );
    ensure!(
        i::dictionary(f, code).await? == (fewer, version.clone()),
        "preview wrote data"
    );
    let mut changed = original.clone();
    let items = original["items"].as_array().expect("dictionary items");
    let mut modified = items[0].clone();
    modified["label"] = json!("Changed");
    changed["name"] = json!("Changed dictionary");
    changed["items"] = json!([
        items[1], modified, {"value":"new","label":"New","enabled":true,"is_public":false}
    ]);
    let version = i::replace(f, code, &changed, &version).await?;
    let preview = i::preview(f, &f.org.browser, &file, code, &version).await?;
    http::expect(&preview, 200, None)?;
    ensure!(
        preview.body["file_id"] == file
            && preview.body["dictionary_code"] == code
            && preview.body["current"]["name"] == "Changed dictionary"
            && preview.body["incoming"]["name"] == original["name"]
            && preview.body["added_items"] == 1
            && preview.body["removed_items"] == 1
            && preview.body["changed_items"] == 1
            && preview.body["order_changed"] == true,
        "incorrect import preview"
    );
    let (before, before_version) = i::dictionary(f, code).await?;
    ensure!(
        before == changed && before_version == version,
        "preview changed the dictionary"
    );
    let key = j::key();
    let body = i::request(&file, code);
    let created = j::submit(f, &f.org.browser, &body, &key, &version).await?;
    http::expect(&created, 202, None)?;
    ensure!(
        created.body["kind"] == "dictionary_csv_import"
            && created.body["file_id"] == file
            && created.body.get("applied_version").is_none(),
        "incorrect queued import"
    );
    let id = j::id(&created)?;
    let replay = j::submit(f, &f.org.browser, &body, &key, &version).await?;
    http::expect(&replay, 202, None)?;
    ensure!(
        created.body == replay.body,
        "import submission did not replay"
    );
    ensure!(
        dictionary_job_worker::run_once(runtime).await?,
        "import worker did not finish"
    );
    let job = j::read(f, &f.org.browser, &format!("{}/{id}", j::base(f))).await?;
    http::expect(&job, 200, None)?;
    ensure!(
        job.body["status"] == "succeeded" && job.body["applied_version"] == 4,
        "import did not record the applied version"
    );
    let (restored, restored_version) = i::dictionary(f, code).await?;
    ensure!(
        restored == original && restored_version != version,
        "dictionary did not round trip"
    );
    check_audit(f, code).await
}

async fn check_audit(f: &BusinessFixture, code: &str) -> Result<()> {
    let path = format!(
        "/api/v1/organizations/{}/audit-events?target_id={code}",
        f.org.organization
    );
    let audit = j::read(f, &f.org.browser, &path).await?;
    http::expect(&audit, 200, None)?;
    let items = audit.body["items"].as_array().expect("audit events");
    ensure!(
        items
            .iter()
            .filter(|e| e["action"] == "dictionary.import"
                && e["target_id"] == code
                && e["result"] == "success")
            .count()
            == 1,
        "missing or duplicate import audit"
    );
    Ok(())
}

pub(crate) async fn empty_dictionary(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    let code = "import_empty";
    let path = format!("/api/v1/organizations/{}/dictionaries", f.org.organization);
    let mut empty = j::dictionary(code);
    empty["items"] = json!([]);
    let created = f
        .org
        .browser
        .write_with_headers(
            &f.org.router,
            axum::http::Method::POST,
            &path,
            &empty,
            &[("idempotency-key", &j::key())],
        )
        .await?;
    http::expect(&created, 201, None)?;
    let version = created.headers.get("etag").unwrap().to_str()?.to_owned();
    let csv = i::export(f, runtime, code, &version).await?;
    let file = i::upload(f, &f.org.browser, &f.org.organization, &csv).await?;
    let full = j::dictionary(code);
    let version = i::replace(f, code, &full, &version).await?;
    let preview = i::preview(f, &f.org.browser, &file, code, &version).await?;
    http::expect(&preview, 200, None)?;
    ensure!(
        preview.body["incoming"]["item_count"] == 0 && preview.body["removed_items"] == 3,
        "empty dictionary preview incorrect"
    );
    let job = j::submit(
        f,
        &f.org.browser,
        &i::request(&file, code),
        &j::key(),
        &version,
    )
    .await?;
    http::expect(&job, 202, None)?;
    ensure!(
        dictionary_job_worker::run_once(runtime).await?,
        "empty import did not finish"
    );
    let (result, _) = i::dictionary(f, code).await?;
    ensure!(result == empty, "empty dictionary was not restored");
    Ok(())
}
