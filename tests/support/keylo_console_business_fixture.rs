//! Synthetic business actors use the same browser login as product users.

use super::{
    fixture::{self, OrganizationFixture},
    http::{self, Browser},
};
use anyhow::{ensure, Result};
use keylo::db;
use serde_json::json;

pub(crate) const PLATFORM_ADMIN: &str = "keylo-console-platform-admin";

pub(crate) struct BusinessFixture {
    pub org: OrganizationFixture,
    pub platform: Browser,
    pub platform_user: String,
    pub member: Browser,
    pub foreign: Browser,
    pub internal_without_role: Browser,
}

impl BusinessFixture {
    pub async fn create(admin: &sqlx::PgPool, runtime: &sqlx::PgPool) -> Result<Self> {
        let org = OrganizationFixture::create(admin, runtime).await?;
        let (platform, platform_user) =
            actor(&org, "internal_employee", None, Some(PLATFORM_ADMIN)).await?;
        let (internal_without_role, _) = actor(&org, "internal_employee", None, None).await?;
        let (member, _) = actor(
            &org,
            "external_customer",
            Some(&org.organization),
            Some(fixture::MEMBER_ROLE),
        )
        .await?;
        let (foreign, _) = actor(
            &org,
            "external_customer",
            Some(&org.foreign_tenant),
            Some(fixture::ADMIN_ROLE),
        )
        .await?;
        Ok(Self {
            org,
            platform,
            platform_user,
            member,
            foreign,
            internal_without_role,
        })
    }
}

pub(crate) async fn actor(
    org: &OrganizationFixture,
    class: &str,
    organization: Option<&str>,
    role: Option<&str>,
) -> Result<(Browser, String)> {
    let username = format!("business-{}", uuid::Uuid::new_v4().simple());
    let password = format!("Aa1!{}", uuid::Uuid::new_v4().simple());
    let user = db::create_user_with_email_verified_as_class(
        &org.admin,
        &username,
        &format!("{username}@example.test"),
        Some(&password),
        false,
        class,
    )
    .await?;
    if let Some(organization) = organization {
        let principal = fixture::principal(&org.admin, &user.id).await?;
        db::upsert_organization_membership(
            &org.admin,
            organization,
            &principal,
            "active",
            None,
            None,
        )
        .await?;
        if let Some(role) = role {
            db::assign_organization_role(&org.admin, organization, &principal, role, None).await?;
        }
    } else if let Some(role) = role {
        db::assign_role_to_user(&org.admin, &user.id, role).await?;
    }
    let browser = http::bootstrap(&org.router).await?;
    let login = browser
        .post(
            &org.router,
            "/api/v1/session",
            &json!({"username": username, "password": password}),
        )
        .await?;
    http::expect(&login, 200, None)?;
    ensure!(
        organization == login.body["active_organization_id"].as_str(),
        "incorrect selected organization"
    );
    Ok((Browser::from_reply(&login)?, user.id))
}
