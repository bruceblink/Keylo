use super::*;

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn installation_regeneration_and_expiration_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let credential = secret();
        let password = format!("Aa1!{}", secret());
        let mut config = config::configuration(&credential, http::ORIGIN)?;
        let key = hex::decode(secret()).map_err(|_| anyhow::anyhow!("invalid synthetic key"))?;
        config.mfa_secret_key = Some(base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD, key
        ));
        let router = app(config, &runtime)?;
        let anon = anonymous(&router).await?;
        let seed = keylo::models::generate_totp_seed();
        let mut body = json!({
            "installation_credential": credential, "mode": "platform",
            "deployment_mode": "standalone-admin", "site_name": "Test",
            "public_url": http::ORIGIN, "organization_name": "Test organization",
            "administrator": {"username":"first-admin","password":password},
            "totp": {"secret":seed, "code":code(&seed, -1)?}
        });
        let old = post(&anon, &router, "/api/v1/installation", body.clone()).await?;
        expect(&old, 409, Some("client_upgrade_required"))?;
        body["recovery_codes"] = json!(true);
        let installed = post(&anon, &router, "/api/v1/installation", body).await?;
        expect(&installed, 201, None)?;
        let codes = installed.body["recovery_codes"].as_array().context("missing installation recovery codes")?;
        ensure!(codes.len() == 10, "invalid installation recovery code count");
        let recovery = codes[0].as_str().context("invalid recovery code")?.to_owned();
        let user = value(&installed.body, "administrator_id")?;
        let oidc = secret();
        keylo::db::create_browser_session(&admin, &oidc, &keylo::models::OidcBrowserSession {
            user_id: user.clone(), expires_at: chrono::Utc::now().timestamp() + 3600,
        }).await?;
        ensure!(keylo::db::resolve_browser_session(&admin, &oidc).await?.is_some(), "OIDC session setup failed");
        let signed = login_totp(&router, "first-admin", &password, &code(&seed, 0)?).await?;
        let pending = post(&anon, &router, "/api/v1/account/totp/rebind",
            json!({"username":"first-admin","password":password,"recovery_code":recovery})).await?;
        expect(&pending, 200, None)?;
        let pending_id = value(&pending.body, "enrollment_id")?;
        let pending_seed = value(&pending.body, "secret")?;
        let regenerated = post(&signed, &router, "/api/v1/account/totp/recovery-codes",
            json!({"password":password,"code":code(&seed, 1)?})).await?;
        expect(&regenerated, 200, None)?;
        let new_codes = regenerated.body["recovery_codes"].as_array().context("missing regenerated codes")?;
        ensure!(new_codes.len() == 10, "invalid regenerated code count");
        let remaining = signed.get(&router, "/api/v1/account/totp/recovery-codes").await?;
        expect(&remaining, 200, None)?;
        ensure!(remaining.body["remaining"] == 10, "incorrect remaining count");
        expect(&post(&anon, &router, "/api/v1/account/totp/rebind/confirm",
            json!({"enrollment_id":pending_id,"code":code(&pending_seed, 0)?})).await?,
            409, Some("enrollment_conflict"))?;
        let next = post(&anon, &router, "/api/v1/account/totp/rebind",
            json!({"username":"first-admin","password":password,"recovery_code":new_codes[0]})).await?;
        expect(&next, 200, None)?;
        let next_id = value(&next.body, "enrollment_id")?;
        let next_seed = value(&next.body, "secret")?;
        let mut tx = admin.begin().await?;
        keylo::db::set_global_scope(&mut tx).await?;
        sqlx::query("UPDATE console_totp_rebindings SET expires_at = clock_timestamp() - INTERVAL '1 second' WHERE user_id = $1")
            .bind(&user).execute(&mut *tx).await?;
        tx.commit().await?;
        expect(&post(&anon, &router, "/api/v1/account/totp/rebind/confirm",
            json!({"enrollment_id":next_id,"code":code(&next_seed, 0)?})).await?,
            410, Some("enrollment_expired"))?;
        expect(&signed.get(&router, "/api/v1/session").await?, 200, None)?;
        ensure!(keylo::db::resolve_browser_session(&admin, &oidc).await?.is_some(), "expired rebind revoked OIDC session");
        let final_start = post(&anon, &router, "/api/v1/account/totp/rebind",
            json!({"username":"first-admin","password":password,"recovery_code":new_codes[1]})).await?;
        expect(&final_start, 200, None)?;
        let final_seed = value(&final_start.body, "secret")?;
        let final_id = value(&final_start.body, "enrollment_id")?;
        let confirmed = post(&anon, &router, "/api/v1/account/totp/rebind/confirm",
            json!({"enrollment_id":final_id,"code":code(&final_seed, 0)?})).await?;
        expect(&confirmed, 200, None)?;
        ensure!(keylo::db::resolve_browser_session(&admin, &oidc).await?.is_none(), "OIDC session survived rebind");
        expect(&signed.get(&router, "/api/v1/session").await?, 401, None)?;
        Ok(())
    }).await
}
