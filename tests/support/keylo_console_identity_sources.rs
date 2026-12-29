//! Exercise the browser directory using the restricted runtime identity and real rows.

use super::{app, business::BusinessFixture, config, http};
use anyhow::{ensure, Context, Result};
use keylo::{config::KeyloMode, db};
use serde_json::json;
use sqlx::PgPool;

const PATH: &str = "/api/v1/platform/identity-sources";
const PERMISSION: &str = "platform.identity_sources.read";
const PERMISSION_ID: &str = "keylo-console-platform-identity-sources-read";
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
        "INSERT INTO identity_sources
            (id, name, display_name, source_type, active, config, claim_mapping, organization_strategy, organization_id)
         VALUES
            ('source-4', 'catalog-zeta', 'Directory', 'ldap', false, '{\"url\": \"https://private.example.test\"}', '{}', 'none', NULL),
            ('source-2', 'catalog-beta', 'Display %_ Desk', 'oauth2', false, '{\"client_secret\": \"fixture-only\"}', '{\"sub\": \"private-subject\"}', 'none', NULL),
            ('source-1', 'catalog-alpha', 'Local password', 'local_password', true, '{}', '{}', 'none', NULL),
            ('source-3', 'catalog-gamma', 'Upstream', 'oidc_upstream', true, '{}', '{}', 'none', NULL),
            ('source-5', 'catalog-org', 'Display %_ Desk', 'oidc_upstream', false, '{}', '{}', 'fixed', $1)",
    )
    .bind(&f.org.organization)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO oauth_providers (id, name, client_id, client_secret_value, client_secret_format,
            authorization_url, token_url, user_info_url, scope, redirect_url)
         VALUES ('source-6', 'catalog-legacy', 'fixture-client', 'fixture-only', 'plaintext-v0',
            'https://legacy.example.test/authorize', 'https://legacy.example.test/token',
            'https://legacy.example.test/user', 'openid', 'https://legacy.example.test/redirect')",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn directory(f: &BusinessFixture) -> Result<()> {
    let expected = [
        json!({"id":"source-1","name":"catalog-alpha","display_name":"Local password","source_type":"local_password","active":true}),
        json!({"id":"source-2","name":"catalog-beta","display_name":"Display %_ Desk","source_type":"oauth2","active":false}),
        json!({"id":"source-3","name":"catalog-gamma","display_name":"Upstream","source_type":"oidc_upstream","active":true}),
        json!({"id":"source-4","name":"catalog-zeta","display_name":"Directory","source_type":"ldap","active":false}),
    ];
    for (query, indices, page, size, total) in [
        ("?q=cAtALog&page_size=2", &[0, 1][..], 1, 2, 4),
        ("?q=catalog&page=2&page_size=2", &[2, 3][..], 2, 2, 4),
        ("?q=catalog&page=3&page_size=2", &[][..], 3, 2, 4),
        ("?q=catalog&status=active", &[0, 2][..], 1, 20, 2),
        ("?q=%20%25_%20DeSk%20&status=disabled", &[1][..], 1, 20, 1),
        ("?q=%25_%20DeSk&status=active", &[][..], 1, 20, 0),
        ("?q=catalog-org", &[][..], 1, 20, 0),
        ("?q=catalog-legacy", &[][..], 1, 20, 0),
        ("?q=private-subject", &[][..], 1, 20, 0),
        ("?q=source-1", &[][..], 1, 20, 0),
    ] {
        let reply = read(f, query).await?;
        http::expect(&reply, 200, None)?;
        let items: Vec<_> = indices.iter().map(|&index| &expected[index]).collect();
        ensure!(
            reply.body
                == json!({
                    "items": items,
                    "pagination": {"page":page,"page_size":size,"total":total,"total_pages":(total as u64).div_ceil(size)}
                }),
            "unexpected directory fields, scope or pagination for {query}"
        );
    }
    for query in [
        "?q=",
        "?q=%20",
        "?q=a%00b",
        "?q=a%0Ab",
        "?q=x&q=y",
        "?status=true",
        "?status=active&status=disabled",
        "?page=0",
        "?page=1000001",
        "?page=1&page=2",
        "?page_size=101",
        "?organization_id=org",
        "?source_type=ldap",
    ] {
        http::expect(&read(f, query).await?, 400, Some("validation_failed"))?;
    }
    for (length, code) in [(128, 200), (129, 400)] {
        let q = "x".repeat(length);
        http::expect(
            &read(f, &format!("?q={q}")).await?,
            code,
            (code == 400).then_some("validation_failed"),
        )?;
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
        &f.member,
        &f.foreign,
        &f.internal_without_role,
    ] {
        http::expect(
            &browser.get(&f.org.router, PATH).await?,
            403,
            Some("permission_denied"),
        )?;
    }
    let config = config::configuration("unused-test-credential", http::ORIGIN)?;
    // A supported mode reaches the session gate. A disabled mode hides the route first.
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
    let (status, error) = if granted {
        (200, None)
    } else {
        (403, Some("permission_denied"))
    };
    http::expect(&read(f, "").await?, status, error)?;
    http::expect(
        &f.platform
            .get(&f.org.router, "/api/v1/platform/accounts")
            .await?,
        200,
        None,
    )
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
    db::assign_permission_to_role(&f.org.admin, ROLE, PERMISSION_ID).await?;
    check_permission(f, true).await
}

pub(crate) async fn check(f: &BusinessFixture, runtime: &PgPool) -> Result<()> {
    seed(f).await.context("seed identity source rows")?;
    access(f, runtime).await.context("directory access")?;
    directory(f)
        .await
        .context("directory data and pagination")?;
    permission_lifecycle(f)
        .await
        .context("default authorization, revocation and restoration")
}
