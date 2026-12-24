//! Real TLS reverse-proxy acceptance for forwarded machine certificates.

use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{Duration as ChronoDuration, Utc};
use keylo::{
    config::Config,
    db,
    machine_connection::MachineRevocationResult,
    machine_connection_runtime::MachineConnectionRuntime,
    machine_mtls_listener::{MachineMtlsListener, MachineMtlsRemoteAddr},
    machine_trusted_proxy::TrustedMachineProxyConfig,
    models::{
        CreateApplicationRequest, CreateMachineCertificateApplicationConstraintParams,
        CreateMachineCertificateBindingParams,
    },
    routes::machine_workload::{MACHINE_PROBE_AUDIENCE, MACHINE_PROBE_SCOPE},
    startup,
};
use uuid::Uuid;

#[path = "support/machine_trusted_proxy_fixture.rs"]
mod fixture;
use fixture::Fixture;

struct Machine {
    organization: String,
    application: String,
    constraint: String,
    binding: String,
}

async fn seed_machine(
    pool: &sqlx::PgPool,
    fingerprint: &str,
    domain: &str,
    workload: &str,
) -> Result<Machine> {
    let suffix = Uuid::new_v4().simple().to_string();
    let org = db::create_organization(
        pool,
        &format!("proxy-org-{suffix}"),
        "Proxy test",
        "customer",
    )
    .await?;
    let user = db::create_user(
        pool,
        &format!("proxy-owner-{suffix}"),
        &format!("{suffix}@example.test"),
        None,
    )
    .await?;
    let owner = db::get_principal_by_ref(pool, "user", &user.id)
        .await?
        .context("owner")?;
    db::upsert_organization_membership(pool, &org.id, &owner.id, "active", None, Some("owner"))
        .await?;
    let app = db::create_application_as_organization_manager(
        pool,
        &org.id,
        &owner.id,
        &CreateApplicationRequest {
            slug: format!("proxy-app-{suffix}"),
            name: "Proxy application".into(),
            description: None,
            kind: "api".into(),
            contact_email: None,
            api_base_url: None,
        },
    )
    .await?;
    let device = db::create_device_as_organization_manager(
        pool,
        &org.id,
        &owner.id,
        db::CreateDeviceParams {
            device_id: &format!("proxy-device-{suffix}"),
            display_name: "Proxy device",
            organization_id: Some(&org.id),
        },
    )
    .await?;
    let binding = db::create_machine_certificate_binding(
        pool,
        CreateMachineCertificateBindingParams {
            principal_id: &device.principal_id,
            organization_id: Some(&org.id),
            trust_domain: domain,
            workload_path: workload,
            uri_san: &format!("spiffe://{domain}{workload}"),
            certificate_sha256: fingerprint,
            not_before: (Utc::now() - ChronoDuration::minutes(1)).naive_utc(),
            not_after: (Utc::now() + ChronoDuration::hours(1)).naive_utc(),
        },
    )
    .await?;
    let constraint = db::create_machine_certificate_application_constraint(
        pool,
        CreateMachineCertificateApplicationConstraintParams {
            machine_certificate_binding_id: &binding.id,
            application_id: &app.id,
            organization_id: &org.id,
            allowed_scopes: &[MACHINE_PROBE_SCOPE.into()],
            allowed_audiences: &[MACHINE_PROBE_AUDIENCE.into()],
        },
    )
    .await?;
    Ok(Machine {
        organization: org.id,
        application: app.id,
        constraint: constraint.id,
        binding: binding.id,
    })
}

async fn origin(
    fixture: &Fixture,
    database_url: &str,
    pool: &sqlx::PgPool,
) -> Result<(
    std::net::SocketAddr,
    tokio::task::JoinHandle<()>,
    MachineConnectionRuntime,
)> {
    let config = Config {
        environment: "test".into(),
        database_url: database_url.into(),
        redis_url: None,
        oauth_state_backend: "postgres".into(),
        security_state_backend: "postgres".into(),
        enable_setup_wizard: false,
        ..Config::default()
    };
    let routers = startup::init_runtime_routers_with_db(config, database_url).await?;
    let address = "127.0.0.1:0".parse()?;
    let proxy = TrustedMachineProxyConfig::from_files(
        address,
        &fixture.path("server.pem"),
        &fixture.path("server.key"),
        &fixture.path("proxy-ca.pem"),
        &fixture.path("client-ca.pem"),
        &fixture.fingerprint("proxy")?,
    )?;
    let listener = MachineMtlsListener::bind(address, proxy.server_config()).await?;
    let address = listener.local_addr()?;
    let runtime = routers.machine_runtime;
    let router = proxy.wrap(
        routers.machine,
        runtime.clone(),
        std::sync::Arc::new(pool.clone()),
    );
    let task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<MachineMtlsRemoteAddr>(),
        )
        .await;
    });
    Ok((address, task, runtime))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires PostgreSQL 17, OpenSSL and Python 3"]
async fn native_listener_ignores_forwarded_certificate_headers() -> Result<()> {
    let database_url = std::env::var("TEST_DATABASE_URL").context("TEST_DATABASE_URL")?;
    let pool = db::init_db_pool(&database_url).await?;
    db::run_migrations(&pool).await?;
    let fixture = certificates()?;
    fixture.leaf(
        "native-client",
        "client",
        "clientAuth",
        "URI:spiffe://native.test/workload/native",
    )?;
    let machine = seed_machine(
        &pool,
        &fixture.fingerprint("native-client")?,
        "native.test",
        "/workload/native",
    )
    .await?;
    let config = Config {
        environment: "test".into(),
        database_url: database_url.clone(),
        redis_url: None,
        oauth_state_backend: "postgres".into(),
        security_state_backend: "postgres".into(),
        enable_setup_wizard: false,
        ..Config::default()
    };
    let routers = startup::init_runtime_routers_with_db(config, &database_url).await?;
    let tls = keylo::mtls::MtlsConfig::from_settings(keylo::mtls::MtlsSettings::enabled(
        fixture.path("server.pem"),
        fixture.path("server.key"),
        fixture.path("client-ca.pem"),
        "127.0.0.1:0".parse()?,
    ))?;
    let listener = MachineMtlsListener::bind(
        "127.0.0.1:0".parse()?,
        tls.server_config().context("native TLS configuration")?,
    )
    .await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            routers
                .machine
                .into_make_service_with_connect_info::<MachineMtlsRemoteAddr>(),
        )
        .await;
    });
    let path = format!(
        "/v1/machine/organizations/{}/applications/{}/probe",
        machine.organization, machine.application
    );
    let forged = [("Client-Cert", fixture.header("native-client")?)];
    assert_eq!(
        fixture.request(
            address.port(),
            Some("native-client"),
            &path,
            &[("Client-Cert", "invalid".into())]
        )?,
        Some(200)
    );
    assert_eq!(
        fixture.request(address.port(), Some("unregistered"), &path, &forged)?,
        Some(403)
    );
    assert_eq!(fixture.request(address.port(), None, &path, &forged)?, None);
    assert_eq!(
        fixture.request(address.port(), Some("proxy"), &path, &forged)?,
        None
    );
    db::revoke_machine_certificate_binding(&pool, &machine.binding, Some("native acceptance"))
        .await?;
    assert_eq!(
        fixture.request(address.port(), Some("native-client"), &path, &forged)?,
        Some(403)
    );
    server.abort();
    let _ = server.await;
    pool.close().await;
    Ok(())
}

fn certificates() -> Result<Fixture> {
    let fixture = Fixture::new()?;
    for ca in ["server", "proxy", "client", "other"] {
        fixture.ca(ca)?;
    }
    fixture.leaf("server", "server", "serverAuth", "DNS:localhost")?;
    fixture.leaf(
        "proxy",
        "proxy",
        "clientAuth",
        "URI:spiffe://proxy.test/workload/proxy",
    )?;
    fixture.leaf(
        "wrong-proxy",
        "proxy",
        "clientAuth",
        "URI:spiffe://proxy.test/workload/other",
    )?;
    fixture.leaf(
        "client",
        "client",
        "clientAuth",
        "URI:spiffe://example.test/workload/negative",
    )?;
    fixture.leaf(
        "unregistered",
        "client",
        "clientAuth",
        "URI:spiffe://example.test/workload/negative",
    )?;
    fixture.leaf(
        "wrong-ca",
        "other",
        "clientAuth",
        "URI:spiffe://example.test/workload/negative",
    )?;
    Ok(fixture)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires PostgreSQL 17, OpenSSL and Python 3"]
async fn authenticated_proxy_forwards_only_verified_live_machine_identity() -> Result<()> {
    let database_url = std::env::var("TEST_DATABASE_URL").context("TEST_DATABASE_URL")?;
    let pool = db::init_db_pool(&database_url).await?;
    db::run_migrations(&pool).await?;
    let fixture = certificates()?;
    let machine = seed_machine(
        &pool,
        &fixture.fingerprint("client")?,
        "example.test",
        "/workload/negative",
    )
    .await?;
    let proxy_identity = seed_machine(
        &pool,
        &fixture.fingerprint("proxy")?,
        "proxy.test",
        "/workload/proxy",
    )
    .await?;
    let path = format!(
        "/v1/machine/organizations/{}/applications/{}/probe",
        machine.organization, machine.application
    );
    let (origin, server, runtime) = origin(&fixture, &database_url, &pool).await?;
    let proxy = fixture.start_proxy(origin.port())?;
    let spoof = fixture.header("client")?;
    let forged = [
        ("Client-Cert", spoof.clone()),
        ("Client-Cert-Chain", "invalid".to_owned()),
    ];
    assert_eq!(
        fixture.request(proxy.port, Some("client"), &path, &forged)?,
        Some(200)
    );
    assert_eq!(
        fixture.request(proxy.port, Some("unregistered"), &path, &forged)?,
        Some(403)
    );
    assert_eq!(
        fixture.request(proxy.port, Some("wrong-ca"), &path, &[])?,
        None
    );
    assert_eq!(
        fixture.request(origin.port(), Some("client"), &path, &forged)?,
        None
    );
    assert_eq!(fixture.request(origin.port(), None, &path, &forged)?, None);
    assert_eq!(
        fixture.request(origin.port(), Some("wrong-proxy"), &path, &forged)?,
        Some(403)
    );
    assert_eq!(
        fixture.request(origin.port(), Some("proxy"), &path, &[])?,
        Some(400)
    );
    assert_eq!(
        fixture.request(
            origin.port(),
            Some("proxy"),
            &path,
            &[("Client-Cert", "bad".into())]
        )?,
        Some(400)
    );
    assert_eq!(
        fixture.request(
            origin.port(),
            Some("proxy"),
            &path,
            &[
                ("Client-Cert", spoof.clone()),
                ("Client-Cert", spoof.clone())
            ]
        )?,
        Some(400)
    );
    assert_eq!(
        fixture.request(
            origin.port(),
            Some("proxy"),
            &path,
            &[("Client-Cert", fixture.header("wrong-ca")?)]
        )?,
        Some(403)
    );
    assert_eq!(
        fixture.request(
            origin.port(),
            Some("proxy"),
            &path,
            &[
                ("Client-Cert", spoof.clone()),
                ("Client-Cert-Chain", fixture.header("client-ca")?)
            ]
        )?,
        Some(200)
    );
    db::revoke_machine_certificate_application_constraint(
        &pool,
        &machine.constraint,
        Some("proxy acceptance"),
    )
    .await?;
    assert_eq!(
        fixture.request(proxy.port, Some("client"), &path, &[])?,
        Some(403)
    );
    let revoked =
        runtime.revoke_certificate(&fixture.fingerprint("client")?, Duration::from_secs(1))?;
    assert!(matches!(
        revoked,
        MachineRevocationResult::Applied {
            affected_connections: 0,
            ..
        }
    ));
    let persistent = fixture.start_persistent_request(origin.port(), &path)?;
    db::revoke_machine_certificate_binding(&pool, &proxy_identity.binding, Some("proxy revoked"))
        .await?;
    std::fs::write(fixture.path("client-continue"), b"continue")?;
    let result = persistent.wait_with_output()?;
    assert!(result.status.success());
    assert_eq!(std::str::from_utf8(&result.stdout)?.trim(), "400 403");
    assert_eq!(
        fixture.request(origin.port(), Some("proxy"), &path, &[])?,
        Some(403)
    );
    drop(proxy);
    server.abort();
    let _ = server.await;
    pool.close().await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    Ok(())
}
