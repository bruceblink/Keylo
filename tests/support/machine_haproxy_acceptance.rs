//! Provision and revoke identities for the isolated HAProxy acceptance stack.

use anyhow::{ensure, Context, Result};
use keylo::db;
use serde_json::{json, Value};
use std::{env, fs, path::Path};

use super::{certificates, seed_machine, Fixture, Machine};

/// Restrict destructive fixture operations to the script's loopback database.
fn validate_database(database: &str) -> Result<String> {
    let url = url::Url::parse(database).context("invalid test database URL")?;
    let name = url.path().trim_start_matches('/');
    let suffix = name
        .strip_prefix("keylo_haproxy_")
        .context("unexpected test database name")?;
    ensure!(
        url.scheme() == "postgres"
            && url.host_str() == Some("127.0.0.1")
            && url.port().is_some()
            && url.username() == "keylo_t7"
            && url.query().is_none()
            && url.fragment().is_none()
            && suffix.len() == 12
            && suffix.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "refusing to use a database outside the isolated HAProxy fixture"
    );
    Ok(name.to_owned())
}

fn copy_file(fixture: &Fixture, name: &str, directory: &Path, destination: &str) -> Result<()> {
    fs::copy(fixture.path(name), directory.join(destination))?;
    Ok(())
}

fn combined_pem(fixture: &Fixture, name: &str, destination: &Path) -> Result<()> {
    let mut bytes = fs::read(fixture.path(&format!("{name}.pem")))?;
    bytes.extend_from_slice(&fs::read(fixture.path(&format!("{name}.key")))?);
    fs::write(destination, bytes)?;
    Ok(())
}

fn export_certificates(fixture: &Fixture, directory: &Path) -> Result<()> {
    let keylo = directory.join("keylo");
    let proxy = directory.join("proxy");
    let client = directory.join("client");
    for name in ["server.pem", "server.key", "proxy-ca.pem", "client-ca.pem"] {
        copy_file(fixture, name, &keylo, name)?;
    }
    for name in ["server-ca.pem", "client-ca.pem"] {
        copy_file(fixture, name, &proxy, name)?;
    }
    combined_pem(fixture, "front", &proxy.join("front-combined.pem"))?;
    combined_pem(fixture, "proxy", &proxy.join("proxy-combined.pem"))?;
    for name in [
        "front-ca.pem",
        "client.pem",
        "client.key",
        "unregistered.pem",
        "unregistered.key",
        "wrong-ca.pem",
        "wrong-ca.key",
    ] {
        copy_file(fixture, name, &client, name)?;
    }
    let mut chain = fs::read(fixture.path("intermediate-client.pem"))?;
    for name in ["lower-ca.pem", "upper-ca.pem"] {
        chain.extend_from_slice(&fs::read(fixture.path(name))?);
    }
    fs::write(client.join("intermediate-client.pem"), chain)?;
    copy_file(
        fixture,
        "intermediate-client.key",
        &client,
        "intermediate-client.key",
    )?;
    let mut incomplete = fs::read(fixture.path("intermediate-client.pem"))?;
    incomplete.extend_from_slice(&fs::read(fixture.path("lower-ca.pem"))?);
    fs::write(client.join("incomplete-client.pem"), incomplete)?;
    copy_file(
        fixture,
        "intermediate-client.key",
        &client,
        "incomplete-client.key",
    )?;
    fs::write(directory.join("proxy-pin"), fixture.fingerprint("proxy")?)?;
    Ok(())
}

async fn identity(pool: &sqlx::PgPool, machine: &Machine) -> Result<Value> {
    let (principal, tenant): (String, String) = sqlx::query_as(
        "SELECT principal_id, tenant_id FROM machine_certificate_bindings WHERE id = $1",
    )
    .bind(&machine.binding)
    .fetch_one(pool)
    .await?;
    Ok(json!({
        "organization": machine.organization,
        "application": machine.application,
        "principal": principal,
        "tenant": tenant,
        "client_binding": machine.binding,
    }))
}

async fn seed(pool: &sqlx::PgPool, directory: &Path) -> Result<()> {
    let password =
        env::var("KEYLO_HAPROXY_RUNTIME_PASSWORD").context("runtime password missing")?;
    ensure!(
        password.len() == 64 && password.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "runtime password must be generated hexadecimal"
    );
    db::run_migrations(pool).await?;
    let role = format!(
        "CREATE ROLE keylo_haproxy_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '{password}'"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(role))
        .execute(pool)
        .await?;
    db::grant_runtime_database_permissions(pool, "keylo_haproxy_runtime").await?;

    let fixture = certificates()?;
    fixture.ca("front")?;
    fixture.leaf("front", "front", "serverAuth", "DNS:localhost")?;
    fixture.intermediate_ca("upper", "client", 1)?;
    fixture.intermediate_ca("lower", "upper", 0)?;
    fixture.leaf(
        "intermediate-client",
        "lower",
        "clientAuth",
        "URI:spiffe://example.test/workload/intermediate",
    )?;
    let client = seed_machine(
        pool,
        &fixture.fingerprint("client")?,
        "example.test",
        "/workload/negative",
    )
    .await?;
    let proxy = seed_machine(
        pool,
        &fixture.fingerprint("proxy")?,
        "proxy.test",
        "/workload/proxy",
    )
    .await?;
    let intermediate = seed_machine(
        pool,
        &fixture.fingerprint("intermediate-client")?,
        "example.test",
        "/workload/intermediate",
    )
    .await?;
    let mut identities = identity(pool, &client).await?;
    identities["intermediate"] = identity(pool, &intermediate).await?;
    identities["proxy_binding"] = json!(proxy.binding);
    export_certificates(&fixture, directory)?;
    fs::write(
        directory.join("identities.json"),
        serde_json::to_vec(&identities)?,
    )?;
    Ok(())
}

async fn revoke(pool: &sqlx::PgPool, directory: &Path, field: &str) -> Result<()> {
    let identities: Value = serde_json::from_slice(&fs::read(directory.join("identities.json"))?)?;
    let binding = identities[field].as_str().context("missing binding")?;
    db::revoke_machine_certificate_binding(pool, binding, Some("HAProxy acceptance")).await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires the isolated HAProxy Compose stack"]
async fn provision_or_revoke() -> Result<()> {
    let stage = env::var("KEYLO_HAPROXY_STAGE").context("missing HAProxy stage")?;
    let directory = env::var("KEYLO_HAPROXY_RUNTIME_DIR").context("missing runtime directory")?;
    let database = env::var("TEST_DATABASE_URL").context("missing test database")?;
    let expected_database = validate_database(&database)?;
    let pool = db::init_db_pool(&database).await?;
    let actual_database: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&pool)
        .await?;
    ensure!(
        actual_database == expected_database,
        "test database name mismatch"
    );
    let result = match stage.as_str() {
        "seed" => seed(&pool, Path::new(&directory)).await,
        "revoke-client" => revoke(&pool, Path::new(&directory), "client_binding").await,
        _ => anyhow::bail!("unknown HAProxy acceptance stage"),
    };
    pool.close().await;
    result
}
