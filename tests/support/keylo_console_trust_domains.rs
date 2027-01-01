//! Check trust-domain metadata, authorization and pagination with actual PostgreSQL rows.

use super::{app, business::BusinessFixture, config, http};
use anyhow::{ensure, Context, Result};
use keylo::{config::KeyloMode, db};
use serde_json::json;
use sqlx::PgPool;

const PATH: &str = "/api/v1/platform/trust-domains";
const PERMISSION: &str = "platform.private_ca.trust_domains.read";
const PERMISSION_ID: &str = "keylo-console-platform-trust-domains-read";
const ROLE: &str = super::business::PLATFORM_ADMIN;

async fn read(f: &BusinessFixture, query: &str) -> Result<http::Reply> {
    f.platform
        .get(&f.org.router, &format!("{PATH}{query}"))
        .await
}

async fn seed(f: &BusinessFixture) -> Result<()> {
    let mut tx = f.org.admin.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query(
        "INSERT INTO trust_domains (id, name, status) VALUES
         ('trust-4', 'delta.example.test', 'active'),
         ('trust-2', 'beta.example.test', 'disabled'),
         ('trust-3', 'core.example.test', 'retired'),
         ('trust-1', 'alpha.example.test', 'active')",
    )
    .execute(&mut *tx)
    .await?;
    let result = sqlx::query(
        "INSERT INTO trust_domains (id, name, status, organization_id, tenant_id)
         SELECT 'organization-' || id, 'alpha.example.test', 'active', id, tenant_id
         FROM organizations WHERE id = ANY($1)",
    )
    .bind(
        &[
            f.org.organization.as_str(),
            f.org.same_tenant.as_str(),
            f.org.foreign_tenant.as_str(),
        ][..],
    )
    .execute(&mut *tx)
    .await?;
    ensure!(result.rows_affected() == 3, "missing scoped test domains");
    tx.commit().await?;
    Ok(())
}

async fn directory(f: &BusinessFixture) -> Result<()> {
    let expected = [
        json!({"id":"trust-1","name":"alpha.example.test","status":"active"}),
        json!({"id":"trust-2","name":"beta.example.test","status":"disabled"}),
        json!({"id":"trust-3","name":"core.example.test","status":"retired"}),
        json!({"id":"trust-4","name":"delta.example.test","status":"active"}),
    ];
    for (query, indices, page, size, total) in [
        ("", &[0, 1, 2, 3][..], 1, 20, 4),
        ("?page_size=2", &[0, 1][..], 1, 2, 4),
        ("?page=2&page_size=2", &[2, 3][..], 2, 2, 4),
        ("?page=3&page_size=2", &[][..], 3, 2, 4),
        ("?status=disabled", &[1][..], 1, 20, 1),
        ("?status=retired", &[2][..], 1, 20, 1),
        ("?status=active&page=2&page_size=1", &[3][..], 2, 1, 2),
        ("?q=ALPHA", &[0][..], 1, 20, 1),
    ] {
        let response = read(f, query).await?;
        http::expect(&response, 200, None)?;
        let items: Vec<_> = indices.iter().map(|&i| &expected[i]).collect();
        ensure!(
            response.body
                == json!({
                    "items": items,
                    "pagination": {"page":page,"page_size":size,"total":total,"total_pages":(total as u64).div_ceil(size)}
                }),
            "unexpected scope, fields or page for {query}"
        );
    }
    for query in [
        "?status=",
        "?status=revoked",
        "?status=active&status=disabled",
        "?page=0",
        "?page=2&page=1",
        "?page_size=101",
        "?organization_id=foreign",
        "?tenant_id=foreign",
        "?q=",
        "?q=one&q=two",
    ] {
        http::expect(&read(f, query).await?, 400, Some("validation_failed"))?;
    }
    Ok(())
}

async fn access(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    http::expect(
        &http::anonymous_get(&f.org.router, PATH).await?,
        401,
        Some("unauthenticated"),
    )?;
    for browser in [
        &f.org.browser,
        &f.foreign,
        &f.member,
        &f.internal_without_role,
    ] {
        http::expect(
            &browser.get(&f.org.router, PATH).await?,
            403,
            Some("permission_denied"),
        )?;
    }
    let config = config::configuration("unused-test-credential", http::ORIGIN)?;
    for (mode, code, error) in [
        (KeyloMode::SaasPlatform, 401, "unauthenticated"),
        (KeyloMode::StandaloneIam, 404, "not_found"),
        (KeyloMode::StandalonePki, 404, "not_found"),
    ] {
        let mut mode_config = config.clone();
        mode_config.mode = mode.clone();
        let router = app(mode_config, runtime)?;
        http::expect(
            &http::anonymous_get(&router, PATH).await?,
            code,
            Some(error),
        )
        .with_context(|| format!("mode boundary for {}", mode.as_str()))?;
    }
    Ok(())
}

async fn check_permission(f: &BusinessFixture, granted: bool) -> Result<()> {
    let session = f.platform.get(&f.org.router, "/api/v1/session").await?;
    http::expect(&session, 200, None)?;
    ensure!(session.body["platform_permissions"]
        .as_array()
        .is_some_and(|permissions| permissions.contains(&json!(PERMISSION)) == granted));
    let (status, code) = if granted {
        (200, None)
    } else {
        (403, Some("permission_denied"))
    };
    http::expect(&read(f, "").await?, status, code)
}

async fn permission_lifecycle(f: &BusinessFixture) -> Result<()> {
    let roles: Vec<String> =
        sqlx::query_scalar("SELECT role_id FROM role_permissions WHERE permission_id = $1")
            .bind(PERMISSION_ID)
            .fetch_all(&f.org.admin)
            .await?;
    ensure!(
        roles == [ROLE],
        "fresh installation must grant only the platform role"
    );
    check_permission(f, true).await?;
    ensure!(db::revoke_permission_from_role(&f.org.admin, ROLE, PERMISSION_ID).await?);
    check_permission(f, false).await?;
    http::expect(
        &f.platform
            .get(&f.org.router, "/api/v1/platform/certificates")
            .await?,
        200,
        None,
    )?;
    db::assign_permission_to_role(&f.org.admin, ROLE, PERMISSION_ID).await?;
    check_permission(f, true).await
}

pub(crate) async fn check(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    seed(f).await.context("seed trust domains")?;
    directory(f)
        .await
        .context("directory scope and pagination")?;
    access(f, runtime).await.context("directory access")?;
    permission_lifecycle(f)
        .await
        .context("default authorization, revocation and restoration")
}
