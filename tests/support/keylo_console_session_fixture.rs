//! Create native Keylo identities and organizations for session acceptance.

use super::{app, config, http, secret};
use anyhow::{ensure, Context, Result};
use axum::Router;
use base64::{engine::general_purpose::STANDARD, Engine};
use keylo::{
    config::Config,
    db,
    models::{encrypt_totp_seed, generate_totp_seed},
};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

pub(crate) struct SessionFixture {
    pub(crate) admin: PgPool,
    pub(crate) runtime: PgPool,
    pub(crate) config: Config,
    pub(crate) router: Router,
    pub(crate) factor_router: Router,
    pub(crate) user_id: String,
    pub(crate) username: String,
    pub(crate) password: String,
    pub(crate) organization_id: String,
    pub(crate) second_organization_id: String,
    pub(crate) foreign_organization_id: String,
    pub(crate) mfa: MfaAccount,
}

pub(crate) struct MfaAccount {
    pub(crate) id: String,
    pub(crate) username: String,
    pub(crate) password: String,
    pub(crate) seed: String,
}

impl SessionFixture {
    pub(crate) async fn create(admin: &PgPool, runtime: &PgPool) -> Result<Self> {
        let credential = secret();
        let password = format!("Aa1!{}", secret());
        let username = "session-admin".to_owned();
        let mut config = config::configuration(&credential, http::ORIGIN)?;
        let key = hex::decode(secret()).context("could not generate MFA key")?;
        config.mfa_secret_key = Some(STANDARD.encode(&key));
        config.max_failed_login_attempts = 2;
        let router = app(config.clone(), runtime)?;
        // Exercise the per-request limit of five independently from the
        // password lock threshold of two. A second challenge tests account lockout.
        let mut factor_config = config.clone();
        factor_config.max_failed_login_attempts = 10;
        let factor_router = app(factor_config, runtime)?;
        let bootstrap = http::bootstrap(&router).await?;
        let browser = http::Browser::from_bootstrap(&bootstrap)?;
        let reply = browser.post(&router, "/api/v1/installation", json!({
            "installation_credential": credential, "organization_name": "Session organization",
            "administrator": {"username": username, "password": password}
        })).await?;
        super::expect(&reply, 201, None).context("install session fixture")?;
        let user_id = reply.body["administrator_id"]
            .as_str()
            .context("missing installed user")?
            .to_owned();
        let organization_id = reply.body["organization_id"]
            .as_str()
            .context("missing installed organization")?
            .to_owned();
        let principal = principal_id(admin, &user_id).await?;
        let second_organization_id = create_organization(admin).await?;
        let foreign_organization_id = create_organization(admin).await?;
        grant_admin(admin, &second_organization_id, &principal).await?;

        let mfa = create_mfa_account(admin, &organization_id, &key).await?;
        Ok(Self {
            admin: admin.clone(),
            runtime: runtime.clone(),
            config,
            router,
            factor_router,
            user_id,
            username,
            password,
            organization_id,
            second_organization_id,
            foreign_organization_id,
            mfa,
        })
    }
}

pub(crate) async fn create_mfa_account(
    admin: &PgPool,
    organization: &str,
    key: &[u8],
) -> Result<MfaAccount> {
    let username = format!("session-mfa-{}", Uuid::new_v4().simple());
    let password = format!("Aa1!{}", secret());
    let user = db::create_user(
        admin,
        &username,
        &format!("{username}@example.test"),
        Some(&password),
    )
    .await
    .map_err(|_| anyhow::anyhow!("could not create synthetic MFA user"))?;
    let principal = principal_id(admin, &user.id).await?;
    grant_admin(admin, organization, &principal).await?;
    let seed = generate_totp_seed();
    let encrypted = encrypt_totp_seed(&seed, key)
        .map_err(|_| anyhow::anyhow!("could not encrypt test seed"))?;
    db::save_pending_totp_credential(admin, &user.id, &encrypted)
        .await
        .map_err(|_| anyhow::anyhow!("could not save test MFA enrollment"))?;
    ensure!(
        db::enable_totp_credential(admin, &user.id, 0).await?,
        "could not enable test MFA"
    );
    Ok(MfaAccount {
        id: user.id,
        username,
        password,
        seed,
    })
}

pub(crate) async fn principal_id(admin: &PgPool, user: &str) -> Result<String> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM principals WHERE principal_type = 'user' AND ref_id = $1",
    )
    .bind(user)
    .fetch_one(admin)
    .await?)
}

async fn grant_admin(admin: &PgPool, organization: &str, principal: &str) -> Result<()> {
    db::upsert_organization_membership(
        admin,
        organization,
        principal,
        "active",
        None,
        Some("admin"),
    )
    .await?;
    db::assign_organization_role(
        admin,
        organization,
        principal,
        "keylo-console-org-admin",
        None,
    )
    .await?;
    Ok(())
}

async fn create_organization(admin: &PgPool) -> Result<String> {
    let tenant = Uuid::new_v4().to_string();
    let organization = Uuid::new_v4().to_string();
    let mut tx = admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("INSERT INTO tenants (id, slug, name) VALUES ($1, $1, 'Session test tenant')")
        .bind(&tenant)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO organizations (id, slug, name, kind, tenant_id) VALUES ($1, $1, 'Session test organization', 'customer', $2)")
        .bind(&organization).bind(&tenant).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(organization)
}

pub(crate) async fn add_same_tenant_organization(
    fixture: &SessionFixture,
    user: &str,
) -> Result<String> {
    let organization = Uuid::new_v4().to_string();
    let mut tx = fixture.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let inserted = sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, tenant_id)
         SELECT $1, $1, 'Other organization', 'customer', tenant_id FROM organizations WHERE id = $2",
    ).bind(&organization).bind(&fixture.organization_id).execute(&mut *tx).await?.rows_affected();
    ensure!(inserted == 1, "could not create same-tenant organization");
    tx.commit().await?;
    let principal = principal_id(&fixture.admin, user).await?;
    grant_admin(&fixture.admin, &organization, &principal).await?;
    Ok(organization)
}
