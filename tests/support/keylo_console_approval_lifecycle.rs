//! Exercise workflow versions, decisions and publication through the product router.

use super::{announcements as a, approvals as p, business::BusinessFixture, http, inbox_approval};
use anyhow::{ensure, Result};
use axum::http::Method;
use serde_json::json;

pub(crate) async fn check(
    f: &BusinessFixture,
    reviewer: &str,
    runtime: &sqlx::PgPool,
) -> Result<()> {
    let initial = p::read(f, &f.org.browser, &p::workflow(f)).await?;
    http::expect(&initial, 200, None)?;
    ensure!(
        initial.body == json!({"revision":0}),
        "workflow should start inactive"
    );
    let direct = p::announcement(f, "Before approval").await?;
    http::expect(&p::direct(f, &direct).await?, 200, None)?;
    let platform = a::create(
        f,
        &f.platform,
        &a::platform(),
        &a::body("Platform", "all"),
        &a::key(),
    )
    .await?;
    http::expect(&platform, 201, None)?;
    p::configure(f, reviewer).await?;
    let platform_path = format!("{}/{}/status", a::platform(), a::id(&platform)?);
    let published_platform = p::write(
        f,
        &f.platform,
        Method::PUT,
        &platform_path,
        &json!({"status":"published"}),
        a::etag(&platform)?,
        &a::key(),
    )
    .await?;
    http::expect(&published_platform, 200, None)?;
    let draft = p::announcement(f, "Approval lifecycle").await?;
    http::expect(&p::direct(f, &draft).await?, 409, Some("approval_required"))?;
    let key = a::key();
    let submitted = p::submit(f, &f.org.browser, &draft, &key).await?;
    http::expect(&submitted, 201, None)?;
    a::same(
        &submitted,
        &p::submit(f, &f.org.browser, &draft, &key).await?,
    )?;
    inbox_approval::unpublished(f, a::id(&draft)?).await?;
    http::expect(
        &p::submit(f, &f.org.browser, &draft, &a::key()).await?,
        409,
        Some("approval_already_exists"),
    )?;
    let detail = p::detail(f, &f.member, &submitted).await?;
    http::expect(&detail, 200, None)?;
    ensure!(
        detail.body["announcement"]["title"] == "Approval lifecycle",
        "missing snapshot"
    );
    assigned(f, &submitted, true).await?;
    let decision_key = a::key();
    let decision_body = json!({"decision":"approve"});
    let (first, second) = tokio::join!(
        p::change(
            f,
            &f.member,
            &submitted,
            "decision",
            &decision_body,
            &decision_key
        ),
        p::change(
            f,
            &f.member,
            &submitted,
            "decision",
            &decision_body,
            &decision_key
        )
    );
    let (first, second) = (first?, second?);
    http::expect(&first, 200, None)?;
    a::same(&first, &second)?;
    ensure!(first.body["status"] == "approved", "decision not recorded");
    assigned(f, &first, false).await?;
    let execution_key = a::key();
    let executed = p::change(
        f,
        &f.org.browser,
        &first,
        "execution",
        &json!({}),
        &execution_key,
    )
    .await?;
    http::expect(&executed, 200, None)?;
    ensure!(
        executed.body["execution_status"] == "succeeded",
        "execution did not succeed"
    );
    a::same(
        &executed,
        &p::change(
            f,
            &f.org.browser,
            &first,
            "execution",
            &json!({}),
            &execution_key,
        )
        .await?,
    )?;
    inbox_approval::published(f, runtime, a::id(&draft)?).await?;
    let path = a::item(&a::organization(&f.org.organization), a::id(&draft)?);
    let published = p::read(f, &f.org.browser, &path).await?;
    http::expect(&published, 200, None)?;
    ensure!(
        published.body["status"] == "published",
        "approved announcement was not published"
    );
    let events = p::read(
        f,
        &f.org.browser,
        &format!(
            "/api/v1/organizations/{}/audit-events?operation_id={execution_key}",
            f.org.organization
        ),
    )
    .await?;
    http::expect(&events, 200, None)?;
    ensure!(
        events.body["items"][0]["action"] == "approval.execute",
        "missing execution audit"
    );
    let reader = p::read(f, &f.org.browser, &a::published(Some(&f.org.organization))).await?;
    http::expect(&reader, 200, None)?;
    withdrawal_and_rejection(f).await?;
    deactivation(f).await
}

async fn assigned(f: &BusinessFixture, request: &http::Reply, present: bool) -> Result<()> {
    let page = p::read(f, &f.member, &format!("{}?view=assigned", p::collection(f))).await?;
    http::expect(&page, 200, None)?;
    let items = page.body["items"].as_array().expect("approval items");
    ensure!(
        items.iter().any(|item| item["id"] == request.body["id"]) == present,
        "incorrect assigned queue"
    );
    Ok(())
}

async fn withdrawal_and_rejection(f: &BusinessFixture) -> Result<()> {
    let draft = p::announcement(f, "Withdraw").await?;
    let request = p::submit(f, &f.org.browser, &draft, &a::key()).await?;
    http::expect(&request, 201, None)?;
    let withdrawn = p::change(
        f,
        &f.org.browser,
        &request,
        "withdrawal",
        &json!({}),
        &a::key(),
    )
    .await?;
    http::expect(&withdrawn, 200, None)?;
    ensure!(
        withdrawn.body["status"] == "withdrawn",
        "withdrawal not recorded"
    );
    assigned(f, &withdrawn, false).await?;
    let rejected = p::submit(f, &f.org.browser, &draft, &a::key()).await?;
    http::expect(&rejected, 201, None)?;
    for body in [
        json!({"decision":"reject"}),
        json!({"decision":"reject","comment":"  "}),
        json!({"decision":"reject","comment":"bad\ntext"}),
        json!({"decision":"reject","comment":"字".repeat(501)}),
    ] {
        http::expect(
            &p::change(f, &f.member, &rejected, "decision", &body, &a::key()).await?,
            400,
            Some("validation_failed"),
        )?;
    }
    let decision = p::change(
        f,
        &f.member,
        &rejected,
        "decision",
        &json!({"decision":"reject","comment":"  请补充说明  "}),
        &a::key(),
    )
    .await?;
    http::expect(&decision, 200, None)?;
    inbox_approval::unpublished(f, a::id(&draft)?).await?;
    let detail = p::detail(f, &f.org.browser, &decision).await?;
    http::expect(&detail, 200, None)?;
    ensure!(
        detail.body["decision_comment"] == "请补充说明"
            && decision.body.get("decision_comment").is_none(),
        "decision comment leaked or was not normalized"
    );
    assigned(f, &decision, false).await
}

async fn deactivation(f: &BusinessFixture) -> Result<()> {
    let draft = p::announcement(f, "In flight").await?;
    let request = p::submit(f, &f.org.browser, &draft, &a::key()).await?;
    http::expect(&request, 201, None)?;
    let base = p::workflow(f);
    let current = p::read(f, &f.org.browser, &base).await?;
    let stopped = p::write(
        f,
        &f.org.browser,
        Method::POST,
        &format!("{base}/deactivation"),
        &json!({}),
        a::etag(&current)?,
        &a::key(),
    )
    .await?;
    http::expect(&stopped, 200, None)?;
    http::expect(&p::direct(f, &draft).await?, 409, Some("approval_required"))?;
    let other = p::announcement(f, "No pending approval").await?;
    http::expect(&p::direct(f, &other).await?, 200, None)?;
    let approved = p::change(
        f,
        &f.member,
        &request,
        "decision",
        &json!({"decision":"approve"}),
        &a::key(),
    )
    .await?;
    http::expect(&approved, 200, None)?;
    http::expect(&p::direct(f, &draft).await?, 409, Some("approval_required"))?;
    http::expect(
        &p::change(
            f,
            &f.org.browser,
            &approved,
            "execution",
            &json!({}),
            &a::key(),
        )
        .await?,
        200,
        None,
    )?;
    Ok(())
}
