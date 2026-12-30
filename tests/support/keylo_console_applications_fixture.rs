//! Create a synthetic installation and three organizations for catalog tests.

use super::{
    app, config,
    http::{self, Browser},
};
use anyhow::{ensure, Context, Result};
use axum::{http::Method, Router};
use keylo::db;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

pub(crate) const MFA_KEY: [u8; 32] = [42; 32];

pub(crate) struct OrganizationFixture {
    pub admin: PgPool,
    pub router: Router,
    pub browser: Browser,
    pub unselected: Browser,
    pub organization: String,
    pub same_tenant: String,
    pub foreign_tenant: String,
}

impl OrganizationFixture {
    pub(crate) async fn create(admin: &PgPool, runtime: &PgPool) -> Result<Self> {
        let credential = Uuid::new_v4().to_string();
        let password = format!("Aa1!{}", Uuid::new_v4());
        let mut config = config::configuration(&credential, http::ORIGIN)?;
        use base64::{engine::general_purpose::STANDARD, Engine};
        config.mfa_secret_key = Some(STANDARD.encode(MFA_KEY));
        config.auth_rate_limit_max_requests = 1000;
        config.auth_global_rate_limit_max_requests = 5000;
        let router = app(config, runtime)?;
        let anonymous = http::bootstrap(&router).await?;
        let installed = anonymous.post(&router, "/api/v1/installation", &json!({
            "installation_credential":credential, "organization_name":"Application acceptance",
            "administrator":{"username":"applications-admin", "password":password}
        })).await?;
        http::expect(&installed, 201, None)?;
        let organization = installed.body["organization_id"]
            .as_str()
            .context("missing installed organization")?
            .to_owned();
        let user = installed.body["administrator_id"]
            .as_str()
            .context("missing administrator")?;
        let actor = principal(admin, user).await?;
        let same_tenant = Uuid::new_v4().to_string();
        let foreign_tenant = Uuid::new_v4().to_string();
        create_other_organizations(admin, &organization, &actor, &same_tenant, &foreign_tenant)
            .await?;

        let anonymous = http::bootstrap(&router).await?;
        let login = anonymous
            .post(
                &router,
                "/api/v1/session",
                &json!({
                    "username":"applications-admin", "password":password
                }),
            )
            .await?;
        http::expect(&login, 200, None)?;
        ensure!(
            login.body["active_organization_id"].is_null(),
            "unexpected automatic selection"
        );
        let unselected = Browser::from_reply(&login)?;
        let selected = unselected
            .write(
                &router,
                Method::PUT,
                "/api/v1/session/organization",
                &json!({"organization_id":organization}),
            )
            .await?;
        http::expect(&selected, 200, None)?;
        let browser = Browser::from_reply(&selected)?;
        // Selection rotates the session. Keep a separate unselected session for boundary tests.
        let anonymous = http::bootstrap(&router).await?;
        let login = anonymous
            .post(
                &router,
                "/api/v1/session",
                &json!({"username":"applications-admin", "password":password}),
            )
            .await?;
        http::expect(&login, 200, None)?;
        let unselected = Browser::from_reply(&login)?;
        Ok(Self {
            admin: admin.clone(),
            router,
            browser,
            unselected,
            organization,
            same_tenant,
            foreign_tenant,
        })
    }
}

pub(crate) async fn principal(admin: &PgPool, user: &str) -> Result<String> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM principals WHERE principal_type = 'user' AND ref_id = $1",
    )
    .bind(user)
    .fetch_one(admin)
    .await?)
}

async fn create_other_organizations(
    admin: &PgPool,
    primary: &str,
    actor: &str,
    same: &str,
    foreign: &str,
) -> Result<()> {
    let mut tx = admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let tenant: String = sqlx::query_scalar("SELECT tenant_id FROM organizations WHERE id = $1")
        .bind(primary)
        .fetch_one(&mut *tx)
        .await?;
    let foreign_id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO tenants (id, slug, name) VALUES ($1, $1, 'Application acceptance tenant')",
    )
    .bind(&foreign_id)
    .execute(&mut *tx)
    .await?;
    for (organization, tenant) in [(same, tenant.as_str()), (foreign, foreign_id.as_str())] {
        sqlx::query(
            "INSERT INTO organizations (id, tenant_id, slug, name, kind)
            VALUES ($1, $2, $1, 'Application acceptance organization', 'customer')",
        )
        .bind(organization)
        .bind(tenant)
        .execute(&mut *tx)
        .await?;
        sqlx::query("INSERT INTO organization_memberships (organization_id, principal_id, status, management_role)
            VALUES ($1, $2, 'active', 'admin')")
            .bind(organization).bind(actor).execute(&mut *tx).await?;
        sqlx::query(
            "INSERT INTO organization_role_bindings (organization_id, principal_id, role_id)
            VALUES ($1, $2, 'keylo-console-org-admin')",
        )
        .bind(organization)
        .bind(actor)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}
