//! Verify platform source creation, maintenance, encryption and isolation.

use super::{business::BusinessFixture, business_mfa, config, http, support::*};
use anyhow::{ensure, Context, Result};
use axum::http::Method;
use keylo::provider_credentials::ProviderCredentialDomain::OidcUpstream;
use serde_json::{json, Value};

const PATH: &str = "/api/v1/platform/identity-sources";
const MIGRATION: &str = include_str!(
    "../../migrations/20270101030000_add_console_platform_identity_source_management.sql"
);
const POLICY_AUDIT_MIGRATION: &str =
    include_str!("../../migrations/20270101050000_add_console_session_policy_audit.sql");
const SECRET: &str = "synthetic-create-credential";
const ROTATED: &str = "synthetic-rotated-credential";

fn body() -> Value {
    json!({"name":"staff-login","display_name":"Staff login","issuer":"https://idp.example.test",
        "client_id":"console","client_secret":SECRET,
        "redirect_uri":format!("{}/v1/upstream/oidc/callback", http::ORIGIN)})
}

pub(crate) async fn request(
    f: &BusinessFixture,
    browser: &http::Browser,
    method: Method,
    path: &str,
    body: &Value,
    operation: &str,
    (version, proof): (Option<&str>, Option<&str>),
) -> Result<http::Reply> {
    let mut headers = vec![("idempotency-key", operation)];
    if let Some(version) = version {
        headers.push(("if-match", version));
    }
    if let Some(proof) = proof {
        headers.push(("x-step-up-proof", proof));
    }
    browser
        .write_with_headers(&f.org.router, method, path, body, &headers)
        .await
}

pub(crate) async fn verify(
    f: &BusinessFixture,
    actor: (&http::Browser, &str, &str),
    reply: http::Reply,
) -> Result<String> {
    http::expect(&reply, 428, Some("step_up_required"))?;
    let verification = reply.body["verification_id"]
        .as_str()
        .context("verification ID")?;
    let (browser, user, seed) = actor;
    let mut code = None;
    for _ in 0..3 {
        match business_mfa::next_code(&f.org.admin, user, seed).await {
            Ok(value) => {
                code = Some(value);
                break;
            }
            Err(error) if error.to_string() == "no unused TOTP step is currently valid" => {
                let seconds = 30 - chrono::Utc::now().timestamp().rem_euclid(30) + 1;
                tokio::time::sleep(std::time::Duration::from_secs(seconds as u64)).await;
            }
            Err(error) => return Err(error),
        }
    }
    let reply = browser
        .post(
            &f.org.router,
            "/api/v1/session/step-up",
            &json!({"verification_id":verification,"code":code.context("unused TOTP step")?}),
        )
        .await?;
    http::expect(&reply, 200, None)?;
    Ok(reply.body["proof"].as_str().context("proof")?.to_owned())
}

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    keylo::db::assign_permission_to_role(
        &f.org.admin,
        super::business::PLATFORM_ADMIN,
        "keylo-console-platform-identity-sources-write",
    )
    .await?;
    let (browser, user, seed) = business_mfa::sign_in(f, false).await?;
    let actor = (&browser, user.as_str(), seed.as_str());
    let (created, operation) = create_source(f, actor).await?;
    edit_source(f, actor, &created, &operation).await?;
    rotate_legacy_source(f, actor).await
}

async fn rotate_legacy_source(
    f: &BusinessFixture,
    actor: (&http::Browser, &str, &str),
) -> Result<()> {
    let mut tx = global(&f.org.admin).await?;
    let config = json!({"issuer":"https://legacy.example.test","client_id":"legacy-client",
        "client_secret":"synthetic-legacy-credential","redirect_uri":format!("{}/v1/upstream/oidc/callback", http::ORIGIN)});
    sqlx::query(
        "INSERT INTO identity_sources (id, name, display_name, source_type, active, config)
        VALUES ('legacy-oidc', 'legacy-oidc', 'Legacy OIDC', 'oidc_upstream', true, $1)",
    )
    .bind(config)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let path = format!("{PATH}/legacy-oidc");
    let detail = actor.0.get(&f.org.router, &path).await?;
    http::expect(&detail, 200, None)?;
    ensure!(
        detail.body["connection"]["credential_configured"] == true,
        "legacy metadata missing"
    );
    let version = etag(&detail)?;
    let operation = key();
    let input = json!({"display_name":"Legacy OIDC","client_secret":ROTATED});
    let required = request(
        f,
        actor.0,
        Method::PUT,
        &path,
        &input,
        &operation,
        (Some(version), None),
    )
    .await?;
    let proof = verify(f, actor, required).await?;
    let updated = request(
        f,
        actor.0,
        Method::PUT,
        &path,
        &input,
        &operation,
        (Some(version), Some(&proof)),
    )
    .await?;
    http::expect(&updated, 200, None)?;
    let mut tx = global(&f.org.admin).await?;
    let envelope: String = sqlx::query_scalar(
        "SELECT config->>'client_secret' FROM identity_sources WHERE id = 'legacy-oidc'",
    )
    .fetch_one(&mut *tx)
    .await?;
    let secret =
        super::fixture::provider_keyring().decrypt(OidcUpstream, "legacy-oidc", &envelope)?;
    ensure!(secret.expose() == ROTATED, "legacy rotation failed");
    tx.commit().await?;
    Ok(())
}

async fn create_source(
    f: &BusinessFixture,
    actor: (&http::Browser, &str, &str),
) -> Result<(http::Reply, String)> {
    let browser = actor.0;
    let operation = key();
    for denied in [&f.platform, &f.member, &f.internal_without_role] {
        http::expect(
            &request(f, denied, Method::POST, PATH, &body(), &key(), (None, None)).await?,
            403,
            Some("permission_denied"),
        )?;
    }
    let mut invalid = body();
    invalid["issuer"] = json!("https://user:secret@idp.example.test");
    http::expect(
        &request(
            f,
            browser,
            Method::POST,
            PATH,
            &invalid,
            &key(),
            (None, None),
        )
        .await?,
        400,
        Some("validation_failed"),
    )?;
    let required = request(
        f,
        browser,
        Method::POST,
        PATH,
        &body(),
        &operation,
        (None, None),
    )
    .await?;
    ensure!(
        count(&f.org.admin, &operation, false).await? == 0,
        "unconfirmed write created receipt"
    );
    let proof = verify(f, actor, required).await?;
    let created = request(
        f,
        browser,
        Method::POST,
        PATH,
        &body(),
        &operation,
        (None, Some(&proof)),
    )
    .await?;
    http::expect(&created, 201, None)?;
    ensure!(
        created.body["active"] == false
            && created.body["connection"]["credential_configured"] == true,
        "unexpected initial state"
    );
    ensure!(
        !created.body.to_string().contains(SECRET),
        "credential exposed"
    );
    let replay = request(
        f,
        browser,
        Method::POST,
        PATH,
        &body(),
        &operation,
        (None, None),
    )
    .await?;
    http::expect(&replay, 201, None)?;
    ensure!(
        replay.body == created.body && etag(&replay)? == etag(&created)?,
        "replay changed"
    );
    Ok((created, operation))
}

async fn edit_source(
    f: &BusinessFixture,
    actor: (&http::Browser, &str, &str),
    created: &http::Reply,
    operation: &str,
) -> Result<()> {
    let browser = actor.0;
    let id = created.body["id"].as_str().context("source ID")?;
    let path = format!("{PATH}/{id}");
    let version = etag(created)?;
    seed_pending(f, id).await?;
    let edit = json!({"display_name":"Updated staff","client_secret":ROTATED});
    let edit_op = key();
    let required = request(
        f,
        browser,
        Method::PUT,
        &path,
        &edit,
        &edit_op,
        (Some(version), None),
    )
    .await?;
    let proof = verify(f, actor, required).await?;
    let mut changed = edit.clone();
    changed["client_secret"] = json!("different-synthetic-credential");
    http::expect(
        &request(
            f,
            browser,
            Method::PUT,
            &path,
            &changed,
            &edit_op,
            (Some(version), Some(&proof)),
        )
        .await?,
        403,
        Some("permission_denied"),
    )?;
    let updated = request(
        f,
        browser,
        Method::PUT,
        &path,
        &edit,
        &edit_op,
        (Some(version), Some(&proof)),
    )
    .await?;
    http::expect(&updated, 200, None)?;
    ensure!(
        etag(&updated)? != version && updated.body["display_name"] == "Updated staff",
        "edit did not change version"
    );
    let replay = request(
        f,
        browser,
        Method::PUT,
        &path,
        &edit,
        &edit_op,
        (Some(version), None),
    )
    .await?;
    http::expect(&replay, 200, None)?;
    ensure!(replay.body == updated.body, "edit replay changed");
    http::expect(
        &request(
            f,
            browser,
            Method::PUT,
            &path,
            &edit,
            &key(),
            (Some(version), None),
        )
        .await?,
        412,
        Some("version_conflict"),
    )?;
    check_storage(f, id, [operation, &edit_op]).await
}

pub(crate) async fn without_keyring(f: &mut BusinessFixture, runtime: &sqlx::PgPool) -> Result<()> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let mut settings = config::configuration("synthetic-installation", http::ORIGIN)?;
    settings.mfa_secret_key = Some(STANDARD.encode(super::fixture::MFA_KEY));
    let router = super::app(settings, runtime)?;
    let original = std::mem::replace(&mut f.org.router, router);
    let result = check_without_keyring(f).await;
    f.org.router = original;
    result
}

async fn check_without_keyring(f: &BusinessFixture) -> Result<()> {
    let (browser, user, seed) = business_mfa::sign_in(f, false).await?;
    http::expect(
        &request(
            f,
            &browser,
            Method::POST,
            PATH,
            &body(),
            &key(),
            (None, None),
        )
        .await?,
        503,
        Some("credential_keyring_required"),
    )?;
    let version = format!("\"{}\"", "a".repeat(64));
    http::expect(
        &request(
            f,
            &browser,
            Method::PUT,
            &format!("{PATH}/missing"),
            &json!({"display_name":"Changed"}),
            &key(),
            (Some(&version), None),
        )
        .await?,
        503,
        Some("credential_keyring_required"),
    )?;
    let mut tx = global(&f.org.admin).await?;
    sqlx::query(
        "INSERT INTO identity_sources (id, name, display_name, source_type, active, config)
        VALUES ('legacy-source', 'legacy-source', 'Legacy source', 'local_password', false, '{}')",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let path = format!("{PATH}/legacy-source");
    let detail = browser.get(&f.org.router, &path).await?;
    http::expect(&detail, 200, None)?;
    ensure!(
        detail.body["connection"].is_null(),
        "legacy connection exposed"
    );
    let version = etag(&detail)?;
    let operation = key();
    let body = json!({"active":true});
    let required = request(
        f,
        &browser,
        Method::PUT,
        &format!("{path}/status"),
        &body,
        &operation,
        (Some(version), None),
    )
    .await?;
    let proof = verify(f, (&browser, &user, &seed), required).await?;
    let result = request(
        f,
        &browser,
        Method::PUT,
        &format!("{path}/status"),
        &body,
        &operation,
        (Some(version), Some(&proof)),
    )
    .await?;
    http::expect(&result, 200, None)?;
    ensure!(
        result.body["active"] == true,
        "legacy status unavailable without keyring"
    );
    Ok(())
}

async fn seed_pending(f: &BusinessFixture, id: &str) -> Result<()> {
    let mut tx = global(&f.org.admin).await?;
    sqlx::query("INSERT INTO oidc_upstream_authorizations
        (id, state_hash, source_id, nonce_hash, code_verifier_encrypted, expires_at)
        VALUES ('managed-pending', 'managed-state', $1, 'nonce', 'test', NOW() + INTERVAL '1 hour')")
        .bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

async fn check_storage(f: &BusinessFixture, id: &str, operations: [&str; 2]) -> Result<()> {
    let mut tx = global(&f.org.admin).await?;
    let (stored, active, jit, link, org): (Value, bool, bool, bool, Option<String>) = sqlx::query_as(
        "SELECT config, active, jit_enabled, auto_link_enabled, organization_id FROM identity_sources WHERE id = $1")
        .bind(id).fetch_one(&mut *tx).await?;
    ensure!(!active && !jit && !link && org.is_none(), "unsafe defaults");
    let envelope = stored["client_secret"]
        .as_str()
        .context("encrypted credential")?;
    ensure!(!envelope.contains(ROTATED), "plaintext stored");
    let secret = super::fixture::provider_keyring().decrypt(OidcUpstream, id, envelope)?;
    ensure!(secret.expose() == ROTATED, "rotation failed");
    let pending: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM oidc_upstream_authorizations WHERE id = 'managed-pending'",
    )
    .fetch_one(&mut *tx)
    .await?;
    ensure!(
        pending == 0,
        "old authorization survived credential rotation"
    );
    for operation in operations {
        let body: Value = sqlx::query_scalar(
            "SELECT response_body FROM console_organization_operations WHERE operation_id = $1",
        )
        .bind(operation)
        .fetch_one(&mut *tx)
        .await?;
        ensure!(
            !body.to_string().contains(SECRET) && !body.to_string().contains(ROTATED),
            "receipt exposed credential"
        );
        ensure!(
            count(&f.org.admin, operation, true).await? == 1,
            "missing audit"
        );
    }
    sqlx::query("SAVEPOINT source_guard")
        .execute(&mut *tx)
        .await?;
    ensure!(sqlx::query("UPDATE identity_sources SET config = jsonb_set(config, '{issuer}', '\"https://other.example.test\"') WHERE id = $1")
        .bind(id).execute(&mut *tx).await.is_err(), "issuer changed");
    sqlx::query("ROLLBACK TO SAVEPOINT source_guard")
        .execute(&mut *tx)
        .await?;
    // The superseded migration must reject the newer constraint. A savepoint
    // preserves the surrounding storage checks after the expected error.
    sqlx::query("SAVEPOINT old_source_migration")
        .execute(&mut *tx)
        .await?;
    let error = sqlx::raw_sql(MIGRATION)
        .execute(&mut *tx)
        .await
        .expect_err("older audit migration accepted the latest constraint");
    ensure!(
        error
            .to_string()
            .contains("platform audit constraint has an incompatible definition"),
        "unexpected migration error: {error}"
    );
    sqlx::query("ROLLBACK TO SAVEPOINT old_source_migration")
        .execute(&mut *tx)
        .await?;
    let definition = "SELECT pg_get_expr(conbin, conrelid) FROM pg_constraint
        WHERE conrelid = 'public.console_platform_audit_events'::regclass
          AND conname = 'console_platform_audit_actions_check' AND convalidated";
    let before: String = sqlx::query_scalar(definition).fetch_one(&mut *tx).await?;
    sqlx::raw_sql(POLICY_AUDIT_MIGRATION)
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(POLICY_AUDIT_MIGRATION)
        .execute(&mut *tx)
        .await?;
    let after: String = sqlx::query_scalar(definition).fetch_one(&mut *tx).await?;
    ensure!(
        before == after,
        "current audit migration changed its constraint"
    );
    tx.rollback().await?;
    Ok(())
}
