//! Verify operation binding and replay with a real second factor.

use super::*;

pub(crate) async fn step_up(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    let version = j::create_dictionary(f, "cleanup_mfa").await?;
    let (browser, user, seed) = business_mfa::sign_in(f, true).await?;
    let create_key = j::key();
    let body = j::request("cleanup_mfa");
    let required = j::submit(f, &browser, &body, &create_key, &version).await?;
    http::expect(&required, 428, Some("step_up_required"))?;
    let proof = verify(f, &browser, &user, &seed, &required).await?;
    let submitted = browser
        .write_with_headers(
            &f.org.router,
            Method::POST,
            &j::base(f),
            &body,
            &[
                ("idempotency-key", &create_key),
                ("if-match", &version),
                ("x-step-up-proof", &proof),
            ],
        )
        .await?;
    http::expect(&submitted, 202, None)?;
    ensure!(
        dictionary_job_worker::run_once(runtime).await?,
        "MFA export was not processed"
    );
    let path = format!("{}/{}", j::base(f), j::id(&submitted)?);
    let view = j::read(f, &browser, &path).await?;
    http::expect(&view, 200, None)?;
    let operation = j::key();
    let headers = [
        ("idempotency-key", operation.as_str()),
        ("if-match", etag(&view)?),
    ];
    let required = remove(f, &browser, &path, &headers).await?;
    http::expect(&required, 428, Some("step_up_required"))?;
    let proof = verify(f, &browser, &user, &seed, &required).await?;
    http::expect(
        &remove(
            f,
            &browser,
            &path,
            &[
                ("idempotency-key", &j::key()),
                ("if-match", etag(&view)?),
                ("x-step-up-proof", &proof),
            ],
        )
        .await?,
        403,
        Some("permission_denied"),
    )?;
    let verified_headers = [
        ("idempotency-key", operation.as_str()),
        ("if-match", etag(&view)?),
        ("x-step-up-proof", proof.as_str()),
    ];
    let result = remove(f, &browser, &path, &verified_headers).await?;
    http::expect(&result, 200, None)?;
    let replay = remove(f, &browser, &path, &verified_headers).await?;
    http::expect(&replay, 200, None)?;
    ensure!(result.body == replay.body, "step-up replay changed");
    Ok(())
}

/// Wait for a new time step if the synthetic account just used its last code.
async fn verify(
    f: &BusinessFixture,
    browser: &http::Browser,
    user: &str,
    seed: &str,
    required: &http::Reply,
) -> Result<String> {
    let id = required.body["verification_id"]
        .as_str()
        .context("missing verification ID")?;
    let mut code = None;
    for _ in 0..35 {
        match business_mfa::next_code(&f.org.admin, user, seed).await {
            Ok(value) => {
                code = Some(value);
                break;
            }
            Err(error) if error.to_string() == "no unused TOTP step is currently valid" => {}
            Err(error) => return Err(error),
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    let code = code.context("no unused test TOTP step within 35 seconds")?;
    let verified = browser
        .post(
            &f.org.router,
            "/api/v1/session/step-up",
            &json!({"verification_id":id,"code":code}),
        )
        .await?;
    http::expect(&verified, 200, None)?;
    Ok(verified.body["proof"]
        .as_str()
        .context("missing proof")?
        .to_owned())
}
