//! Verify machine revocation state across the logical restore boundary.

use super::revocation_outbox_cases::{
    connect, request_status, reserve_listener_ports, start_listener,
};
use super::{client_config, pem_certificates, seed_fixture, CertificateFixture, ChildGuard};
use anyhow::{ensure, Context, Result};
use keylo::{db, machine_revocation_outbox::publish_one};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::{
    fs,
    io::ErrorKind,
    mem::ManuallyDrop,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use url::Url;
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
struct Actor {
    binding: String,
    organization: String,
    application: String,
}

#[derive(Serialize, Deserialize)]
struct Evidence {
    actors: [Actor; 3],
    published_outbox: i64,
    published_sequence: i64,
    pending_outbox: i64,
}

fn runtime_directory() -> Result<PathBuf> {
    Ok(std::env::var_os("T7_BACKUP_RUNTIME_DIR")
        .context("runtime directory required")?
        .into())
}

fn fixture() -> Result<ManuallyDrop<CertificateFixture>> {
    Ok(ManuallyDrop::new(CertificateFixture {
        path: runtime_directory()?.join("machine"),
    }))
}

fn isolated_url(stage: &str) -> Result<String> {
    let url = std::env::var("TEST_DATABASE_URL").context("test database required")?;
    let parsed = Url::parse(&url).context("invalid test database URL")?;
    let variable = match stage {
        "seed" => "T7_BACKUP_SOURCE_PORT",
        "verify" => "T7_BACKUP_TARGET_PORT",
        _ => anyhow::bail!("unknown machine restore stage"),
    };
    let port: u16 = std::env::var(variable)?.parse()?;
    ensure!(
        matches!(parsed.scheme(), "postgres" | "postgresql")
            && parsed.host_str() == Some("127.0.0.1")
            && parsed.port() == Some(port)
            && parsed.path() == "/keylo_test"
            && parsed.username() == "postgres"
            && parsed.query().is_none()
            && parsed.fragment().is_none(),
        "expected isolated PostgreSQL test database"
    );
    Ok(url)
}

async fn actor(pool: &PgPool, certificate: &Path, workload: &str) -> Result<Actor> {
    let (organization, application, _) = seed_fixture(pool, certificate, workload).await;
    let fingerprint = hex::encode(Sha256::digest(pem_certificates(certificate)[0].as_ref()));
    let binding = db::lookup_active_machine_certificate_binding(pool, &fingerprint)
        .await?
        .context("missing machine binding")?;
    Ok(Actor {
        binding: binding.id,
        organization,
        application,
    })
}

async fn event(pool: &PgPool, binding: &str) -> Result<(i64, Option<i64>, bool)> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let row = sqlx::query_as(
        "SELECT o.id, s.id, o.published_at IS NOT NULL
         FROM machine_revocation_outbox o
         LEFT JOIN machine_revocation_stream s ON s.outbox_id = o.id
         WHERE o.binding_id = $1",
    )
    .bind(binding)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(row)
}

async fn seed(pool: &PgPool) -> Result<()> {
    let directory = runtime_directory()?.join("machine");
    fs::create_dir(&directory)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
    let ca = fixture()?;
    let (root, key) = ca.ca();
    ca.leaf("server", &root, &key, "serverAuth", "DNS:localhost");
    let mut actors = Vec::new();
    for (name, workload) in [
        ("a", "/workload/a"),
        ("b", "/workload/b"),
        ("c", "/workload/c"),
    ] {
        let (cert, _) = ca.leaf(
            name,
            &root,
            &key,
            "clientAuth",
            &format!("URI:spiffe://example.test{workload}"),
        );
        actors.push(actor(pool, &cert, workload).await?);
    }
    let actors: [Actor; 3] = actors
        .try_into()
        .map_err(|_| anyhow::anyhow!("machine actor count"))?;
    ensure!(
        db::revoke_machine_certificate_binding(pool, &actors[0].binding, None).await?,
        "revoke A"
    );
    ensure!(publish_one(pool).await?, "publish A");
    let (published_outbox, sequence, published) = event(pool, &actors[0].binding).await?;
    ensure!(published, "A outbox not acknowledged");
    let published_sequence = sequence.context("A stream entry missing")?;
    ensure!(
        db::revoke_machine_certificate_binding(pool, &actors[1].binding, None).await?,
        "revoke B"
    );
    let (pending_outbox, sequence, published) = event(pool, &actors[1].binding).await?;
    ensure!(!published && sequence.is_none(), "B must remain pending");
    let evidence = Evidence {
        actors,
        published_outbox,
        published_sequence,
        pending_outbox,
    };
    fs::write(
        directory.join("evidence.json"),
        serde_json::to_vec(&evidence)?,
    )?;
    Ok(())
}

async fn assert_binding(pool: &PgPool, actor: &Actor, status: &str) -> Result<()> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let actual: String =
        sqlx::query_scalar("SELECT status FROM machine_certificate_bindings WHERE id = $1")
            .bind(&actor.binding)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    ensure!(actual == status, "restored machine binding status differs");
    Ok(())
}

async fn runtime_database(pool: &PgPool, database: &str) -> Result<String> {
    let role = format!("t7_machine_restore_{}", Uuid::new_v4().simple());
    let password = Uuid::new_v4().simple().to_string();
    let statement = format!(
        "CREATE ROLE \"{role}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '{password}'"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(statement))
        .execute(pool)
        .await?;
    db::grant_runtime_database_permissions(pool, &role).await?;
    let mut url = Url::parse(database)?;
    url.set_username(&role)
        .map_err(|_| anyhow::anyhow!("invalid runtime role"))?;
    url.set_password(Some(&password))
        .map_err(|_| anyhow::anyhow!("invalid runtime password"))?;
    let runtime = db::init_db_pool(url.as_str()).await?;
    let restricted: bool = sqlx::query_scalar(
        "SELECT NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreatedb
            AND NOT r.rolcreaterole AND d.datdba <> r.oid
         FROM pg_roles r JOIN pg_database d ON d.datname = current_database()
         WHERE r.rolname = current_user",
    )
    .fetch_one(&runtime)
    .await?;
    runtime.close().await;
    ensure!(restricted, "restored machine role is not restricted");
    Ok(url.into())
}

async fn wait_ready(processes: &mut [&mut ChildGuard; 2], ports: [u16; 4]) -> Result<()> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        for process in processes.iter_mut() {
            let child = process.0.as_mut().context("missing Keylo process")?;
            ensure!(child.try_wait()?.is_none(), "Keylo exited before readiness");
        }
        let mut ready = true;
        for port in [ports[0], ports[2]] {
            ready &= client
                .get(format!("http://127.0.0.1:{port}/readyz"))
                .send()
                .await
                .is_ok_and(|reply| reply.status().is_success());
        }
        for port in [ports[1], ports[3]] {
            ready &= tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok();
        }
        if ready {
            return Ok(());
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "Keylo readiness timed out"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn connection_closed(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionReset
            | ErrorKind::BrokenPipe
            | ErrorKind::NotConnected
    )
}

async fn trusted_tls(
    fixture: &CertificateFixture,
    name: &str,
    port: u16,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let root = fixture.path.join("ca.crt.pem");
    let certificate = fixture.path.join(format!("{name}.crt.pem"));
    let key = fixture.path.join(format!("{name}.key.pem"));
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
    TlsConnector::from(client_config(&root, Some(&certificate), Some(&key)))
        .connect(rustls::pki_types::ServerName::try_from("localhost")?, tcp)
        .await
        .context("trusted machine TLS handshake failed")
}

/// A revoked identity may be disconnected before the HTTP response is written.
async fn check_rejected(
    fixture: &CertificateFixture,
    actor: &Actor,
    name: &str,
    port: u16,
    phase: &str,
) -> Result<()> {
    let result = tokio::time::timeout(Duration::from_secs(8), async {
        let mut tls = trusted_tls(fixture, name, port).await?;
        let request = format!(
            "GET /v1/machine/organizations/{}/applications/{}/probe HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            actor.organization, actor.application
        );
        if let Err(error) = tls.write_all(request.as_bytes()).await {
            ensure!(connection_closed(&error), "machine request write failed");
            return Ok(());
        }
        let mut response = Vec::new();
        let read = (&mut tls).take(8192).read_to_end(&mut response).await;
        if let Err(error) = read {
            ensure!(connection_closed(&error), "machine response read failed");
        }
        ensure!(response.len() < 8192, "machine response exceeded limit");
        ensure!(
            response.is_empty() || response.starts_with(b"HTTP/1.1 403 "),
            "revoked machine returned an unexpected response"
        );
        Ok::<(), anyhow::Error>(())
    }).await.with_context(|| format!("machine {name} rejection {phase} timed out"))?;
    result.with_context(|| format!("machine {name} rejection {phase}"))
}

/// Observe stream replay on a fresh process without sending an HTTP request.
async fn check_replayed_close(fixture: &CertificateFixture, name: &str, port: u16) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut tls = trusted_tls(fixture, name, port).await?;
        let mut byte = [0];
        match tls.read(&mut byte).await {
            Ok(0) => Ok(()),
            Err(error) if connection_closed(&error) => Ok(()),
            _ => anyhow::bail!("replayed machine connection did not close"),
        }
    })
    .await
    .with_context(|| format!("machine {name} replay timed out"))?
    .with_context(|| format!("machine {name} replay failed"))
}

async fn check_requests(
    fixture: &CertificateFixture,
    evidence: &Evidence,
    ports: [u16; 2],
    phase: &str,
) -> Result<()> {
    let root = fixture.path.join("ca.crt.pem");
    for port in ports {
        check_rejected(fixture, &evidence.actors[0], "a", port, phase).await?;
        check_rejected(fixture, &evidence.actors[1], "b", port, phase).await?;
        let mut stream = connect(
            port,
            &root,
            &fixture.path.join("c.crt.pem"),
            &fixture.path.join("c.key.pem"),
        )
        .await;
        let actor = &evidence.actors[2];
        let status = request_status(&mut stream, &actor.organization, &actor.application).await;
        ensure!(status == 200, "machine c returned HTTP {status} {phase}");
    }
    Ok(())
}

async fn verify(pool: &PgPool, database: &str) -> Result<()> {
    let evidence: Evidence = serde_json::from_slice(&fs::read(
        runtime_directory()?.join("machine/evidence.json"),
    )?)?;
    let ca = fixture()?;
    assert_binding(pool, &evidence.actors[0], "revoked").await?;
    assert_binding(pool, &evidence.actors[1], "revoked").await?;
    assert_binding(pool, &evidence.actors[2], "active").await?;
    ensure!(
        event(pool, &evidence.actors[0].binding).await?
            == (
                evidence.published_outbox,
                Some(evidence.published_sequence),
                true
            ),
        "A publication differs"
    );
    ensure!(
        event(pool, &evidence.actors[1].binding).await? == (evidence.pending_outbox, None, false),
        "B must remain pending at restore"
    );
    let runtime = runtime_database(pool, database).await?;
    let mut lock = pool.begin().await?;
    sqlx::query("LOCK TABLE machine_revocation_stream IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await?;
    let ports = reserve_listener_ports();
    eprintln!(
        "Machine restore loopback listeners: HTTP {} {}, mTLS {} {}",
        ports[0], ports[2], ports[1], ports[3]
    );
    let jwt = (
        runtime_directory()?.join("jwt-private.pem"),
        runtime_directory()?.join("jwt-public.pem"),
    );
    let tls = (
        ca.path.join("server.crt.pem"),
        ca.path.join("server.key.pem"),
        ca.path.join("ca.crt.pem"),
    );
    let tls = (tls.0.as_path(), tls.1.as_path(), tls.2.as_path());
    let mut first = start_listener(&runtime, &ca, &jwt, tls, ports[0], ports[1], false);
    let mut second = start_listener(&runtime, &ca, &jwt, tls, ports[2], ports[3], false);
    wait_ready(&mut [&mut first, &mut second], ports).await?;
    check_requests(&ca, &evidence, [ports[1], ports[3]], "before publication").await?;
    let pending: bool = sqlx::query_scalar(
        "SELECT published_at IS NULL FROM machine_revocation_outbox WHERE id = $1",
    )
    .bind(evidence.pending_outbox)
    .fetch_one(pool)
    .await?;
    ensure!(pending, "B published while stream was locked");
    lock.commit().await?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let sequence = loop {
        let (id, sequence, published) = event(pool, &evidence.actors[1].binding).await?;
        ensure!(id == evidence.pending_outbox, "B outbox identity differs");
        if published {
            break sequence.context("B publication has no stream record")?;
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "B publication did not recover"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    ensure!(
        sequence > evidence.published_sequence,
        "B publication order differs"
    );
    ensure!(
        event(pool, &evidence.actors[0].binding).await?
            == (
                evidence.published_outbox,
                Some(evidence.published_sequence),
                true
            ),
        "A publication changed"
    );
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM machine_revocation_stream WHERE outbox_id = $1")
            .bind(evidence.pending_outbox)
            .fetch_one(pool)
            .await?;
    ensure!(count == 1, "B stream entry must occur once");
    check_requests(&ca, &evidence, [ports[1], ports[3]], "after publication").await?;

    // A fresh instance receives no machine HTTP requests before the idle
    // connections close. The persisted stream supplies its revocation state.
    drop(first);
    let mut restarted = start_listener(&runtime, &ca, &jwt, tls, ports[0], ports[1], false);
    wait_ready(&mut [&mut restarted, &mut second], ports).await?;
    let mut active = connect(
        ports[1],
        &ca.path.join("ca.crt.pem"),
        &ca.path.join("c.crt.pem"),
        &ca.path.join("c.key.pem"),
    )
    .await;
    check_replayed_close(&ca, "a", ports[1]).await?;
    check_replayed_close(&ca, "b", ports[1]).await?;
    let actor = &evidence.actors[2];
    ensure!(
        request_status(&mut active, &actor.organization, &actor.application).await == 200,
        "active machine c failed after restart"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run scripts/t7_cross_cluster_restore_acceptance.sh"]
async fn machine_restore_stage() -> Result<()> {
    let stage = std::env::var("T7_MACHINE_STAGE").context("machine stage required")?;
    let url = isolated_url(&stage)?;
    let pool = db::init_db_pool(&url).await?;
    let result = match stage.as_str() {
        "seed" => seed(&pool).await,
        "verify" => verify(&pool, &url).await,
        _ => anyhow::bail!("unknown machine restore stage"),
    };
    pool.close().await;
    result
}
