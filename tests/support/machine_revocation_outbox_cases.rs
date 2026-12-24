//! Exercise durable publication through two real Keylo machine listeners.
//! The dedicated Compose Redis service is stopped and restarted during the
//! test. Both established TLS clients remain idle after the binding is revoked.

use super::*;
use std::io::Read;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream as ClientTlsStream;

fn start_listener(
    database_url: &str,
    redis_url: &str,
    server_certificate: &Path,
    server_key: &Path,
    ca: &Path,
    public_port: u16,
    machine_port: u16,
) -> ChildGuard {
    let directory = std::env::current_dir().expect("test source directory");
    ChildGuard(Some(
        Command::new(env!("CARGO_BIN_EXE_keylo"))
            .current_dir(&directory)
            .env("DATABASE_URL", database_url)
            .env("REDIS_URL", redis_url)
            .env("RUN_DATABASE_MIGRATIONS", "true")
            .env("ENVIRONMENT", "test")
            .env("SERVER_ADDR", "127.0.0.1")
            .env("SERVER_PORT", public_port.to_string())
            .env(
                "OIDC_PUBLIC_ISSUER",
                format!("http://127.0.0.1:{public_port}"),
            )
            .env("ALLOW_INSECURE_INTERNAL_HTTP", "true")
            .env("OAUTH_STATE_BACKEND", "postgres")
            .env("SECURITY_STATE_BACKEND", "postgres")
            .env("ALLOW_IN_MEMORY_FALLBACK", "false")
            .env("ENABLE_SETUP_WIZARD", "false")
            .env("MAIL_PROVIDER", "disabled")
            .env("MFA_SECRET_KEY", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .env("JWT_PRIVATE_KEY_PATH", directory.join("keys/private.pem"))
            .env("JWT_PUBLIC_KEY_PATH", directory.join("keys/public.pem"))
            .env("MTLS_ENABLED", "true")
            .env("MTLS_CERT_PATH", server_certificate)
            .env("MTLS_KEY_PATH", server_key)
            .env("MTLS_CLIENT_CA_PATH", ca)
            .env("MTLS_ADDR", "127.0.0.1")
            .env("MTLS_PORT", machine_port.to_string())
            .env_remove("KEYLO_MACHINE_TRUST_BUNDLE_WATCH_ENABLED")
            .env("LOG_TO_FILE", "false")
            .env("RUST_LOG", "error")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start real Keylo listener"),
    ))
}

fn reserve_listener_ports() -> [u16; 4] {
    // Keep all sockets bound until every port is selected to avoid selecting
    // the same port for two listeners in this test.
    let sockets: Vec<_> = (0..4)
        .map(|_| std::net::TcpListener::bind(("127.0.0.1", 0)).expect("reserve port"))
        .collect();
    std::array::from_fn(|index| sockets[index].local_addr().expect("port address").port())
}

async fn connect(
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

async fn request_status(stream: &mut ClientTlsStream<TcpStream>, org: &str, app: &str) -> u16 {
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

fn redis_control(action: &str) {
    let id = std::env::var("TEST_REDIS_CONTAINER_ID").expect("dedicated Redis container ID");
    let project = std::env::var("TEST_REDIS_COMPOSE_PROJECT").expect("dedicated Compose project");
    assert!(project.starts_with("keylo-revocation-outbox-"));
    let labels = Command::new("docker")
        .args(["inspect", "--format",
            "{{ index .Config.Labels \"com.docker.compose.project\" }}|{{ index .Config.Labels \"com.docker.compose.service\" }}", &id])
        .output().expect("inspect dedicated Redis");
    assert!(labels.status.success());
    assert_eq!(
        String::from_utf8(labels.stdout).unwrap().trim(),
        format!("{project}|redis")
    );
    assert!(Command::new("docker")
        .args([action, &id])
        .stdout(Stdio::null())
        .status()
        .expect("control dedicated Redis")
        .success());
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

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL/Redis Compose acceptance service"]
async fn committed_revocation_recovers_after_redis_restart_and_closes_idle_tls() {
    let database_url = database_fixture_url();
    let redis_url = std::env::var("REDIS_URL").expect("dedicated Redis URL");
    let pool = db::init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL");
    db::run_migrations(&pool).await.expect("apply migrations");
    let fixture = CertificateFixture::new();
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

    // A rolled-back status change must not leave a publishable event.
    assert_rollback_has_no_event(&pool, &binding.id).await;

    let [public_a, port_a, public_b, port_b] = reserve_listener_ports();
    let mut process_a = start_listener(
        &database_url,
        &redis_url,
        &server_cert,
        &server_key,
        &ca,
        public_a,
        port_a,
    );
    let mut process_b = start_listener(
        &database_url,
        &redis_url,
        &server_cert,
        &server_key,
        &ca,
        public_b,
        port_b,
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

    redis_control("stop");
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
    sleep(Duration::from_secs(3)).await;
    let pending: (i64, Option<chrono::NaiveDateTime>) = sqlx::query_as(
        "SELECT id, published_at FROM machine_revocation_outbox WHERE binding_id = $1",
    )
    .bind(&binding.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        pending.1.is_none(),
        "Redis outage must leave the event pending"
    );
    redis_control("start");

    let epoch = wait_published(&pool, &binding.id).await;
    assert_eq!(epoch, pending.0 as u64);
    let ((), ()) = tokio::join!(assert_closed(&mut a), assert_closed(&mut b));

    // Replaying a lost-ack duplicate keeps the same epoch and does not close
    // an unrelated connection.
    let client = redis::Client::open(redis_url).unwrap();
    let event =
        keylo::machine_connection_runtime::MachineRevocationEvent::new(fingerprint, epoch).unwrap();
    keylo::machine_revocation_stream::append(&client, &event)
        .await
        .unwrap();
    sleep(Duration::from_secs(2)).await;
    probe(&mut other, &other_org, &other_app).await;
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL/Redis Compose acceptance service"]
async fn publication_retries_the_same_epoch_after_database_acknowledgement_failure() {
    let pool = db::init_db_pool(&database_fixture_url()).await.unwrap();
    db::run_migrations(&pool).await.unwrap();
    let redis = redis::Client::open(std::env::var("REDIS_URL").unwrap()).unwrap();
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

    // Redis accepts the append, then PostgreSQL rejects the acknowledgement.
    sqlx::raw_sql(
        "CREATE FUNCTION test_reject_machine_revocation_ack() RETURNS trigger
         LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test_ack_failure'; END $$;
         CREATE TRIGGER test_reject_machine_revocation_ack
         BEFORE UPDATE OF published_at ON machine_revocation_outbox
         FOR EACH ROW EXECUTE FUNCTION test_reject_machine_revocation_ack();",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(keylo::machine_revocation_outbox::publish_one(&pool, &redis)
        .await
        .is_err());
    sqlx::raw_sql(
        "DROP TRIGGER test_reject_machine_revocation_ack ON machine_revocation_outbox;
         DROP FUNCTION test_reject_machine_revocation_ack();",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(keylo::machine_revocation_outbox::publish_one(&pool, &redis)
        .await
        .unwrap());
    let page = keylo::machine_revocation_stream::read_after(
        &redis,
        keylo::machine_revocation_stream::INITIAL_CURSOR,
        64,
    )
    .await
    .unwrap();
    let events: Vec<_> = page
        .events()
        .iter()
        .filter(|event| event.certificate_sha256() == fingerprint)
        .collect();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].epoch(), events[1].epoch());
    let published: bool = sqlx::query_scalar(
        "SELECT published_at IS NOT NULL FROM machine_revocation_outbox WHERE binding_id = $1",
    )
    .bind(&binding.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(published);
}
