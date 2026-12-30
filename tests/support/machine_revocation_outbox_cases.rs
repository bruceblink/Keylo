//! Exercise durable publication through two real Keylo machine listeners.
//! Both established TLS clients remain idle after the binding is revoked.

use super::*;
use std::io::Read;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream as ClientTlsStream;

pub(super) fn start_listener(
    database_url: &str,
    fixture: &CertificateFixture,
    jwt_keys: &(PathBuf, PathBuf),
    server_tls: (&Path, &Path, &Path),
    public_port: u16,
    machine_port: u16,
    run_migrations: bool,
) -> ChildGuard {
    let (server_certificate, server_key, ca) = server_tls;
    ChildGuard(Some(
        Command::new(env!("CARGO_BIN_EXE_keylo"))
            .current_dir(&fixture.path)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", &fixture.path)
            .env("DATABASE_URL", database_url)
            .env("RUN_DATABASE_MIGRATIONS", run_migrations.to_string())
            .env("ENVIRONMENT", "test")
            .env("SERVER_ADDR", "127.0.0.1")
            .env("SERVER_PORT", public_port.to_string())
            .env(
                "OIDC_PUBLIC_ISSUER",
                format!("http://127.0.0.1:{public_port}"),
            )
            .env("ALLOW_INSECURE_INTERNAL_HTTP", "true")
            .env("ALLOW_IN_MEMORY_FALLBACK", "false")
            .env("ENABLE_SETUP_WIZARD", "false")
            .env("MAIL_PROVIDER", "disabled")
            .env("MFA_SECRET_KEY", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .env("JWT_PRIVATE_KEY_PATH", &jwt_keys.0)
            .env("JWT_PUBLIC_KEY_PATH", &jwt_keys.1)
            .env("MTLS_ENABLED", "true")
            .env("MTLS_CERT_PATH", server_certificate)
            .env("MTLS_KEY_PATH", server_key)
            .env("MTLS_CLIENT_CA_PATH", ca)
            .env("MTLS_ADDR", "127.0.0.1")
            .env("MTLS_PORT", machine_port.to_string())
            .env("LOG_TO_FILE", "false")
            .env("RUST_LOG", "error")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start real Keylo listener"),
    ))
}

pub(super) fn reserve_listener_ports() -> [u16; 4] {
    // Keep all sockets bound until every port is selected to avoid selecting
    // the same port for two listeners in this test.
    let sockets: Vec<_> = (0..4)
        .map(|_| std::net::TcpListener::bind(("127.0.0.1", 0)).expect("reserve port"))
        .collect();
    std::array::from_fn(|index| sockets[index].local_addr().expect("port address").port())
}

pub(super) async fn connect(
    port: u16,
    ca: &Path,
    certificate: &Path,
    key: &Path,
) -> ClientTlsStream<TcpStream> {
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    TlsConnector::from(client_config(ca, Some(certificate), Some(key)))
        .connect(ServerName::try_from("localhost").unwrap(), stream)
        .await
        .expect("verified machine TLS")
}

async fn wait_listeners(ports: [u16; 2], processes: &mut [&mut ChildGuard; 2], database_url: &str) {
    for _ in 0..120 {
        if ports
            .iter()
            .all(|port| std::net::TcpStream::connect(("127.0.0.1", *port)).is_ok())
        {
            return;
        }
        sleep(Duration::from_millis(250)).await;
    }
    for process in processes {
        if let Some(mut child) = process.0.take() {
            let _ = child.kill();
            let status = child.wait().expect("reap Keylo process");
            let mut error = String::new();
            if let Some(mut stderr) = child.stderr.take() {
                let _ = stderr.read_to_string(&mut error);
            }
            error = error.replace(database_url, "[redacted database URL]");
            if let Ok(url) = url::Url::parse(database_url) {
                if let Some(password) = url.password() {
                    error = error.replace(password, "[redacted]");
                }
            }
            eprintln!("Keylo status {status}, startup error {error}");
        }
    }
    panic!("Keylo machine listeners did not start");
}

pub(super) async fn request_status(
    stream: &mut ClientTlsStream<TcpStream>,
    org: &str,
    app: &str,
) -> u16 {
    let request = format!(
        "GET /v1/machine/organizations/{org}/applications/{app}/probe HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n"
    );
    timeout(Duration::from_secs(10), async {
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write probe");
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream
                .read_exact(&mut byte)
                .await
                .expect("read response headers");
            headers.push(byte[0]);
            assert!(headers.len() < 16384, "response headers too large");
        }
        let headers = String::from_utf8(headers).expect("HTTP headers");
        let status = headers
            .split_whitespace()
            .nth(1)
            .expect("HTTP status")
            .parse()
            .expect("numeric HTTP status");
        let length: usize = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse().expect("content length"))
            })
            .expect("content length is present");
        let mut body = vec![0; length];
        stream
            .read_exact(&mut body)
            .await
            .expect("read response body");
        status
    })
    .await
    .expect("probe deadline")
}

async fn probe(stream: &mut ClientTlsStream<TcpStream>, org: &str, app: &str) {
    assert_eq!(request_status(stream, org, app).await, 200);
}

async fn assert_closed(stream: &mut ClientTlsStream<TcpStream>) {
    let mut byte = [0];
    let result = timeout(Duration::from_secs(30), stream.read(&mut byte))
        .await
        .expect("idle TLS connection must close without another request");
    assert!(
        matches!(result, Ok(0) | Err(_)),
        "revoked TLS connection remained open"
    );
}

async fn assert_rollback_has_no_event(pool: &PgPool, binding_id: &str) {
    let mut transaction = pool.begin().await.unwrap();
    db::set_global_scope(&mut transaction).await.unwrap();
    sqlx::query("UPDATE machine_certificate_bindings SET status = 'revoked' WHERE id = $1")
        .bind(binding_id)
        .execute(&mut *transaction)
        .await
        .unwrap();
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM machine_revocation_outbox WHERE binding_id = $1")
            .bind(binding_id)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
    assert_eq!(count, 1);
    transaction.rollback().await.unwrap();
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM machine_revocation_outbox WHERE binding_id = $1")
            .bind(binding_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(count, 0);
}

async fn wait_published(pool: &PgPool, binding_id: &str) -> u64 {
    timeout(Duration::from_secs(30), async {
        loop {
            let row: (i64, Option<chrono::NaiveDateTime>) = sqlx::query_as(
                "SELECT id, published_at FROM machine_revocation_outbox WHERE binding_id = $1",
            )
            .bind(binding_id)
            .fetch_one(pool)
            .await
            .unwrap();
            if row.1.is_some() {
                break row.0 as u64;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("publisher must recover without a new request")
}

async fn assert_application_scope(
    pool: &PgPool,
    binding_id: &str,
    constraint_id: &str,
    org: &str,
    app: &str,
    a: &mut ClientTlsStream<TcpStream>,
    b: &mut ClientTlsStream<TcpStream>,
) {
    let owner: String = sqlx::query_scalar(
        "SELECT principal_id FROM organization_memberships
         WHERE organization_id = $1 AND management_role = 'owner' AND status = 'active'",
    )
    .bind(org)
    .fetch_one(pool)
    .await
    .expect("organization owner");
    let second = db::create_application_as_organization_manager(
        pool,
        org,
        &owner,
        &CreateApplicationRequest {
            slug: format!("second-{}", Uuid::new_v4().simple()),
            name: "Second machine application".to_owned(),
            description: None,
            kind: "api".to_owned(),
            contact_email: None,
            api_base_url: None,
        },
    )
    .await
    .expect("create second application");
    let scopes = vec![MACHINE_PROBE_SCOPE.to_owned()];
    let audiences = vec![MACHINE_PROBE_AUDIENCE.to_owned()];
    db::create_machine_certificate_application_constraint(
        pool,
        CreateMachineCertificateApplicationConstraintParams {
            machine_certificate_binding_id: binding_id,
            application_id: &second.id,
            organization_id: org,
            allowed_scopes: &scopes,
            allowed_audiences: &audiences,
        },
    )
    .await
    .expect("bind second application");
    assert!(
        db::revoke_machine_certificate_application_constraint(pool, constraint_id, None)
            .await
            .expect("revoke first application constraint")
    );
    assert_eq!(request_status(a, org, app).await, 403);
    probe(a, org, &second.id).await;
    probe(b, org, &second.id).await;
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM machine_revocation_outbox WHERE binding_id = $1")
            .bind(binding_id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(count, 0, "application denial is not certificate revocation");
}

/// Reject publication in PostgreSQL until the test removes the failure.
async fn reject_publication(pool: &PgPool) {
    sqlx::raw_sql(
        "CREATE FUNCTION test_reject_machine_publication() RETURNS trigger
         LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test_publication_failure'; END $$;
         CREATE TRIGGER test_reject_machine_publication
         BEFORE INSERT ON machine_revocation_stream
         FOR EACH ROW EXECUTE FUNCTION test_reject_machine_publication();",
    )
    .execute(pool)
    .await
    .unwrap();
}

async fn allow_publication(pool: &PgPool) {
    sqlx::raw_sql(
        "DROP TRIGGER test_reject_machine_publication ON machine_revocation_stream;
         DROP FUNCTION test_reject_machine_publication();",
    )
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and OpenSSL; use scripts/machine_revocation_outbox_acceptance.sh"]
async fn committed_revocation_recovers_after_publication_failure_and_closes_idle_tls() {
    let database_url = database_fixture_url();
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL");
    db::run_migrations(&pool).await.expect("apply migrations");
    let fixture = CertificateFixture::new();
    let jwt_keys = fixture.jwt_keys();
    let (ca, ca_key) = fixture.ca();
    let (server_cert, server_key) =
        fixture.leaf("server", &ca, &ca_key, "serverAuth", "DNS:localhost");
    let (client_cert, client_key) = fixture.leaf(
        "client",
        &ca,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/main",
    );
    let (other_cert, other_key) = fixture.leaf(
        "other",
        &ca,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/other",
    );
    let (org, app, constraint) = seed_fixture(&pool, &client_cert, "/workload/main").await;
    let (other_org, other_app, _) = seed_fixture(&pool, &other_cert, "/workload/other").await;
    let fingerprint = hex::encode(Sha256::digest(pem_certificates(&client_cert)[0].as_ref()));
    let binding = db::lookup_active_machine_certificate_binding(&pool, &fingerprint)
        .await
        .expect("lookup binding")
        .expect("active binding");
    assert_rollback_has_no_event(&pool, &binding.id).await;
    let [public_a, port_a, public_b, port_b] = reserve_listener_ports();
    let mut process_a = start_listener(
        &database_url,
        &fixture,
        &jwt_keys,
        (&server_cert, &server_key, &ca),
        public_a,
        port_a,
        true,
    );
    let mut process_b = start_listener(
        &database_url,
        &fixture,
        &jwt_keys,
        (&server_cert, &server_key, &ca),
        public_b,
        port_b,
        true,
    );
    wait_listeners(
        [port_a, port_b],
        &mut [&mut process_a, &mut process_b],
        &database_url,
    )
    .await;
    let mut a = connect(port_a, &ca, &client_cert, &client_key).await;
    let mut b = connect(port_b, &ca, &client_cert, &client_key).await;
    let mut other = connect(port_a, &ca, &other_cert, &other_key).await;
    probe(&mut a, &org, &app).await;
    probe(&mut b, &org, &app).await;
    probe(&mut other, &other_org, &other_app).await;
    assert_application_scope(&pool, &binding.id, &constraint, &org, &app, &mut a, &mut b).await;
    reject_publication(&pool).await;
    assert!(
        db::revoke_machine_certificate_binding(&pool, &binding.id, Some("outbox acceptance"))
            .await
            .expect("commit revocation")
    );
    assert!(
        !db::revoke_machine_certificate_binding(&pool, &binding.id, None)
            .await
            .unwrap()
    );
    sleep(Duration::from_secs(2)).await;
    let pending: bool = sqlx::query_scalar(
        "SELECT published_at IS NULL FROM machine_revocation_outbox WHERE binding_id = $1",
    )
    .bind(&binding.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(pending, "failed publication must leave the outbox pending");
    allow_publication(&pool).await;
    wait_published(&pool, &binding.id).await;
    let ((), ()) = tokio::join!(assert_closed(&mut a), assert_closed(&mut b));
    probe(&mut other, &other_org, &other_app).await;
}

#[tokio::test]
#[ignore = "requires dedicated PostgreSQL and OpenSSL; use scripts/machine_revocation_outbox_acceptance.sh"]
async fn failed_publication_rolls_back_stream_and_acknowledgement() {
    let pool = db::init_db_pool(&database_fixture_url()).await.unwrap();
    db::run_migrations(&pool).await.unwrap();
    let fixture = CertificateFixture::new();
    let (ca, ca_key) = fixture.ca();
    let (certificate, _) = fixture.leaf(
        "client",
        &ca,
        &ca_key,
        "clientAuth",
        "URI:spiffe://example.test/workload/ack-failure",
    );
    seed_fixture(&pool, &certificate, "/workload/ack-failure").await;
    let fingerprint = hex::encode(Sha256::digest(pem_certificates(&certificate)[0].as_ref()));
    let binding = db::lookup_active_machine_certificate_binding(&pool, &fingerprint)
        .await
        .unwrap()
        .unwrap();
    assert!(
        db::revoke_machine_certificate_binding(&pool, &binding.id, None)
            .await
            .unwrap()
    );
    // Fail after inserting the stream row, when acknowledging the outbox.
    sqlx::raw_sql(
        "CREATE FUNCTION test_reject_machine_ack() RETURNS trigger
         LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test_ack_failure'; END $$;
         CREATE TRIGGER test_reject_machine_ack BEFORE UPDATE OF published_at ON machine_revocation_outbox
         FOR EACH ROW EXECUTE FUNCTION test_reject_machine_ack();",
    ).execute(&pool).await.unwrap();
    assert!(keylo::machine_revocation_outbox::publish_one(&pool)
        .await
        .is_err());
    let (pending, count): (bool, i64) = sqlx::query_as(
        "SELECT published_at IS NULL, (SELECT count(*) FROM machine_revocation_stream s
          WHERE s.outbox_id = o.id) FROM machine_revocation_outbox o WHERE binding_id = $1",
    )
    .bind(&binding.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(pending);
    assert_eq!(count, 0);
    sqlx::raw_sql(
        "DROP TRIGGER test_reject_machine_ack ON machine_revocation_outbox;
         DROP FUNCTION test_reject_machine_ack();",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(keylo::machine_revocation_outbox::publish_one(&pool)
        .await
        .unwrap());
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM machine_revocation_stream s JOIN machine_revocation_outbox o
         ON o.id = s.outbox_id WHERE o.binding_id = $1",
    )
    .bind(&binding.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 1);
}

#[path = "machine_revocation_replay_cases.rs"]
mod replay_cases;
