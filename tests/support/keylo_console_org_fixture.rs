//! Synthetic organization data for the product HTTP acceptance test.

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

pub(crate) const ADMIN_ROLE: &str = "keylo-console-org-admin";
pub(crate) const MEMBER_ROLE: &str = "keylo-console-org-member";
pub(crate) const CUSTOM_ROLE: &str = "org-acceptance-custom";
pub(crate) const HIDDEN_ROLE: &str = "org-acceptance-service";
pub(crate) const MFA_KEY: [u8; 32] = [42; 32];

/// Synthetic provider keyring for local Console integration tests only.
pub(crate) fn provider_keyring() -> keylo::provider_credentials::ProviderKeyring {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let value = json!({"version":1,"active_key_id":"test",
        "keys":[{"key_id":"test","key":URL_SAFE_NO_PAD.encode([7_u8;32])}]});
    keylo::provider_credentials::ProviderKeyring::parse(&serde_json::to_vec(&value).unwrap())
        .unwrap()
}

pub(crate) struct OrganizationFixture {
    pub(crate) admin: PgPool,
    pub(crate) router: Router,
    pub(crate) browser: Browser,
    pub(crate) unselected: Browser,
    pub(crate) organization: String,
    pub(crate) same_tenant: String,
    pub(crate) foreign_tenant: String,
    pub(crate) actor: String,
    pub(crate) target: String,
    pub(crate) target_user: String,
    pub(crate) disabled: String,
    pub(crate) foreign_member: String,
}

impl OrganizationFixture {
    pub(crate) async fn create(admin: &PgPool, runtime: &PgPool) -> Result<Self> {
        let credential = Uuid::new_v4().to_string();
        let password = format!("Aa1!{}", Uuid::new_v4());
        let mut config = config::configuration(&credential, http::ORIGIN)?;
        use base64::{engine::general_purpose::STANDARD, Engine};
        config.mfa_secret_key = Some(STANDARD.encode(MFA_KEY));
        config.provider_credential_keyring = Some(std::sync::Arc::new(provider_keyring()));
        config.auth_rate_limit_max_requests = 1000;
        config.auth_global_rate_limit_max_requests = 5000;
        let router = app(config, runtime)?;
        let anonymous = http::bootstrap(&router).await?;
        let installed = anonymous
            .post(
                &router,
                "/api/v1/installation",
                &json!({
                    "installation_credential": credential,
                    "organization_name": "Organization acceptance",
                    "administrator": {"username": "org-acceptance-admin", "password": password}
                }),
            )
            .await?;
        http::expect(&installed, 201, None)?;
        let organization = installed.body["organization_id"]
            .as_str()
            .context("missing installed organization")?
            .to_owned();
        let user = installed.body["administrator_id"]
            .as_str()
            .context("missing installed administrator")?;
        let actor = principal(admin, user).await?;
        let same_tenant = create_organization(admin, Some(&organization)).await?;
        let foreign_tenant = create_organization(admin, None).await?;
        for org in [&same_tenant, &foreign_tenant] {
            db::upsert_organization_membership(admin, org, &actor, "active", None, None).await?;
            db::assign_organization_role(admin, org, &actor, ADMIN_ROLE, None).await?;
        }
        let target_user = create_member(admin, &organization, "org-target", "active").await?;
        let target = principal(admin, &target_user).await?;
        let disabled_user =
            create_member(admin, &organization, "org-disabled", "suspended").await?;
        let disabled = principal(admin, &disabled_user).await?;
        let foreign_user = create_member(admin, &foreign_tenant, "org-foreign", "active").await?;
        let foreign_member = principal(admin, &foreign_user).await?;
        create_roles(admin, &organization, &target).await?;

        // Multiple memberships require explicit selection, even when the actor
        // has the same permissions in every organization.
        let anonymous = http::bootstrap(&router).await?;
        let login = anonymous
            .post(
                &router,
                "/api/v1/session",
                &json!({
                    "username": "org-acceptance-admin", "password": password
                }),
            )
            .await?;
        http::expect(&login, 200, None)?;
        ensure!(
            login.body["active_organization_id"].is_null(),
            "unexpected automatic selection"
        );
        let selection_session = Browser::from_reply(&login)?;
        let selection = selection_session
            .write(
                &router,
                Method::PUT,
                "/api/v1/session/organization",
                &json!({"organization_id": organization}),
            )
            .await?;
        http::expect(&selection, 200, None)?;
        let browser = Browser::from_reply(&selection)?;
        let anonymous = http::bootstrap(&router).await?;
        let login = anonymous
            .post(
                &router,
                "/api/v1/session",
                &json!({
                    "username": "org-acceptance-admin", "password": password
                }),
            )
            .await?;
        http::expect(&login, 200, None)?;
        ensure!(
            login.body["active_organization_id"].is_null(),
            "unexpected automatic selection"
        );
        let unselected = Browser::from_reply(&login)?;
        Ok(Self {
            admin: admin.clone(),
            router,
            browser,
            unselected,
            organization,
            same_tenant,
            foreign_tenant,
            actor,
            target,
            target_user,
            disabled,
            foreign_member,
        })
    }

    pub(crate) fn members_path(&self) -> String {
        format!("/api/v1/organizations/{}/members", self.organization)
    }

    pub(crate) fn roles_path(&self) -> String {
        format!("/api/v1/organizations/{}/roles", self.organization)
    }

    pub(crate) fn member_roles_path(&self) -> String {
        format!(
            "/api/v1/organizations/{}/members/{}/roles",
            self.organization, self.target
        )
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

async fn create_organization(admin: &PgPool, same_as: Option<&str>) -> Result<String> {
    let organization = Uuid::new_v4().to_string();
    let mut tx = admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let tenant = if let Some(existing) = same_as {
        sqlx::query_scalar::<_, String>("SELECT tenant_id FROM organizations WHERE id = $1")
            .bind(existing)
            .fetch_one(&mut *tx)
            .await?
    } else {
        let tenant = Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO tenants (id, slug, name) VALUES ($1, $1, 'Acceptance tenant')")
            .bind(&tenant)
            .execute(&mut *tx)
            .await?;
        tenant
    };
    sqlx::query("INSERT INTO organizations (id, slug, name, kind, tenant_id) VALUES ($1, $1, 'Acceptance organization', 'customer', $2)")
        .bind(&organization).bind(tenant).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(organization)
}

async fn create_member(admin: &PgPool, org: &str, username: &str, status: &str) -> Result<String> {
    let user = db::create_user(admin, username, &format!("{username}@example.test"), None).await?;
    let principal = principal(admin, &user.id).await?;
    db::upsert_organization_membership(admin, org, &principal, status, None, None).await?;
    Ok(user.id)
}

async fn create_roles(admin: &PgPool, org: &str, target: &str) -> Result<()> {
    let mut tx = admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query(
        "INSERT INTO roles (id, name, assignable_to, system, scope) VALUES
        ($1, 'acceptance_custom', 'user', FALSE, 'organization'),
        ($2, 'acceptance_service', 'service', FALSE, 'organization')",
    )
    .bind(CUSTOM_ROLE)
    .bind(HIDDEN_ROLE)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO role_permissions (role_id, permission_id)
        SELECT $1, id FROM permissions WHERE name = 'organization.audit.read'",
    )
    .bind(CUSTOM_ROLE)
    .execute(&mut *tx)
    .await?;
    // A structurally valid legacy binding to a service-only role must never
    // expose that role to a user administrator.
    sqlx::query(
        "INSERT INTO organization_role_bindings (organization_id, principal_id, role_id)
        VALUES ($1, $2, $3), ($1, $2, $4), ($1, $2, $5)",
    )
    .bind(org)
    .bind(target)
    .bind(MEMBER_ROLE)
    .bind(CUSTOM_ROLE)
    .bind(HIDDEN_ROLE)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}
