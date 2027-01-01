//! JWT Authorization and Authentication Service (Keylo)
//!
//! Run with:
//! ```not_rust
//! JWT_PRIVATE_KEY_PATH=./keys/private.pem JWT_PUBLIC_KEY_PATH=./keys/public.pem cargo run
//! DATABASE_URL=postgres://user@localhost/keylo DATABASE_PASSWORD_ENC_FILE=./.secrets/.database_password.enc DATABASE_PASSWORD_KEY_FILE=./.secrets/.database_password.key cargo run
//! ```
//!
//! Quick instructions:
//!
//! - Get a user authorization token:
//!
//! ```bash
//! curl -s -X POST -H 'Content-Type: application/json' \
//!   -d '{"client_id":"alice","client_secret":"password123"}' \
//!   http://localhost:2345/v1/auth/token
//! ```
//!
//! - Get an admin management token:
//!
//! ```bash
//! curl -s -X POST -H 'Content-Type: application/json' \
//!   -d '{"client_id":"admin-console","client_secret":"admin-secret"}' \
//!   http://localhost:2345/v1/admin/token
//! ```
//!
//! - Get current user info (replace TOKEN with your access_token):
//!
//! ```bash
//! curl -s -H 'Authorization: Bearer TOKEN' \
//!   http://localhost:2345/v1/auth/me
//! ```
//!
//! - Logout:
//!
//! ```bash
//! curl -s -X POST -H 'Authorization: Bearer TOKEN' \
//!   http://localhost:2345/v1/auth/logout
//! ```
//!
//! ## Service-to-Service Authentication
//!
//! - Register a service (admin token required):
//!
//! ```bash
//! curl -s -X POST -H 'Content-Type: application/json' \
//!   -H 'Authorization: Bearer ADMIN_TOKEN' \
//!   -d '{"service_id":"order-svc","service_secret":"strong-secret","name":"Order Service",
//!        "allowed_scopes":["read","write"],"allowed_audiences":["inventory-svc","payment-svc"]}' \
//!   http://localhost:2345/v1/admin/services
//! ```
//!
//! - Obtain a service-to-service token:
//!
//! ```bash
//! curl -s -X POST -H 'Content-Type: application/json' \
//!   -d '{"service_id":"order-svc","service_secret":"strong-secret",
//!        "audience":"inventory-svc","scope":"read"}' \
//!   http://localhost:2345/v1/service/token
//! ```
//!
//! - Introspect a service token (requires a valid service token itself):
//!
//! ```bash
//! curl -s -X POST -H 'Content-Type: application/json' \
//!   -H 'Authorization: Bearer SERVICE_TOKEN' \
//!   -d '{"token":"TARGET_TOKEN"}' \
//!   http://localhost:2345/v1/service/introspect
//! ```

mod console_workers;
mod deployment;
mod installation_cli;

use anyhow::Context;
use axum::{
    extract::{ConnectInfo, Request},
    middleware::Next,
    response::Response,
    Router,
};
use keylo::config::Config;
use keylo::machine_connection_runtime::MachineConnectionRuntime;
use keylo::machine_mtls_listener::{MachineMtlsListener, MachineMtlsRemoteAddr};
use keylo::machine_revocation_stream_runtime::MachineRevocationStreamRuntime;
use keylo::mtls::{MtlsConfig, MtlsSettings};
use keylo::mtls_trust_bundle_watch_runtime::MachineTrustBundleWatchConfig;
use keylo::private_acme::PrivateAcmeServiceConfig;
use keylo::release_maintenance::MaintenanceMode;
use keylo::startup;
use keylo::tls::{TlsConfig, TlsListener, TlsRemoteAddr};
use std::net::SocketAddr;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

/// Probe the local readiness endpoint without loading service configuration,
/// opening key files, connecting to the database, or starting a second server.
/// No shell, curl executable, or externally configurable probe URL is needed.
async fn healthcheck() -> Result<(), anyhow::Error> {
    let port = std::env::var("SERVER_PORT")
        .unwrap_or_else(|_| "2345".to_string())
        .parse::<u16>()?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(4))
        .build()?;
    let response = client
        .get(format!("http://127.0.0.1:{port}/readyz"))
        .send()
        .await?;
    anyhow::ensure!(
        response.status() == reqwest::StatusCode::OK,
        "Keylo readiness probe returned {}",
        response.status()
    );
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    if let Ok(mut terminate) =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! {
            result = tokio::signal::ctrl_c() => {
                if let Err(error) = result {
                    tracing::warn!(%error, "failed to install Ctrl-C shutdown listener");
                }
            }
            _ = terminate.recv() => {}
        }
        return;
    }
    if let Err(error) = tokio::signal::ctrl_c().await {
        tracing::warn!(%error, "failed to install Ctrl-C shutdown listener");
    }
}

fn configured_http_addr(config: &Config) -> SocketAddr {
    SocketAddr::from((
        config
            .server_addr
            .parse::<std::net::IpAddr>()
            .unwrap_or_else(|_| "127.0.0.1".parse().unwrap()),
        config.server_port,
    ))
}

fn configured_tls_addr(config: &Config) -> Result<SocketAddr, anyhow::Error> {
    let address = std::env::var("TLS_ADDR").unwrap_or_else(|_| config.server_addr.clone());
    let ip = address
        .parse::<std::net::IpAddr>()
        .map_err(|error| anyhow::anyhow!("TLS_ADDR '{}' is invalid: {}", address, error))?;
    let port = match std::env::var("TLS_PORT") {
        Ok(value) => value
            .parse::<u16>()
            .map_err(|error| anyhow::anyhow!("TLS_PORT '{}' is invalid: {}", value, error))?,
        Err(std::env::VarError::NotPresent) => config.server_port,
        Err(error) => return Err(anyhow::anyhow!("TLS_PORT could not be read: {}", error)),
    };
    anyhow::ensure!(port > 0, "TLS_PORT must be greater than zero");
    Ok(SocketAddr::from((ip, port)))
}

async fn restore_socket_addr_connect_info(request: Request, next: Next) -> Response {
    let mut request = request;
    let socket_addr = request
        .extensions()
        .get::<ConnectInfo<TlsRemoteAddr>>()
        .map(|connect_info| connect_info.0.socket_addr());
    if let Some(socket_addr) = socket_addr {
        request.extensions_mut().insert(ConnectInfo(socket_addr));
    }
    next.run(request).await
}

async fn serve_public_app(
    config: &Config,
    tls_config: TlsConfig,
    app: Router,
) -> Result<(), anyhow::Error> {
    if let Some(server_config) = tls_config.server_config() {
        let addr = configured_tls_addr(config)?;
        let listener = TlsListener::bind(addr, server_config)
            .await
            .map_err(|error| {
                anyhow::anyhow!("Failed to bind TLS listener to {}: {}", addr, error)
            })?;
        tracing::info!("🚀 TLS server listening on {}", addr);
        let app = app.layer(axum::middleware::from_fn(restore_socket_addr_connect_info));
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<TlsRemoteAddr>(),
        )
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|error| anyhow::anyhow!("TLS server error: {}", error))
    } else {
        let addr = configured_http_addr(config);
        let listener = tokio::net::TcpListener::bind(&addr)
            .await
            .map_err(|error| anyhow::anyhow!("Failed to bind to {}: {}", addr, error))?;
        tracing::info!("🚀 Server listening on {}", addr);
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|error| anyhow::anyhow!("Server error: {}", error))
    }
}

fn machine_listener_enabled(mtls_config: &MtlsConfig, machine_router_present: bool) -> bool {
    machine_router_present && mtls_config.is_enabled()
}

struct MachineListenerConfig {
    tls: MtlsConfig,
    watcher: Option<MachineTrustBundleWatchConfig>,
    maintenance: MaintenanceMode,
}

async fn serve_machine_app(
    mtls_config: MtlsConfig,
    watch_config: Option<MachineTrustBundleWatchConfig>,
    machine_router: Router,
    machine_runtime: MachineConnectionRuntime,
) -> Result<(), anyhow::Error> {
    let watcher = watch_config
        .map(|config| config.bootstrap(mtls_config.settings()))
        .transpose()?;
    let server_config = watcher
        .as_ref()
        .map(|watch| watch.server_config())
        .or_else(|| mtls_config.server_config())
        .ok_or_else(|| anyhow::anyhow!("machine mTLS listener is disabled"))?;
    let address = mtls_config.settings().listen_addr;
    let listener = MachineMtlsListener::bind_with_runtime(address, server_config, machine_runtime)
        .await
        .map_err(|error| {
            anyhow::anyhow!(
                "Failed to bind machine mTLS listener to {}: {}",
                address,
                error
            )
        })?;
    tracing::info!("🚀 Machine mTLS server listening on {}", address);
    let handle = listener.config_handle();
    let server = async move {
        axum::serve(
            listener,
            machine_router.into_make_service_with_connect_info::<MachineMtlsRemoteAddr>(),
        )
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|error| anyhow::anyhow!("Machine mTLS server error: {}", error))
    };
    let Some(watcher) = watcher else {
        return server.await;
    };
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    let mut task = tokio::spawn(watcher.run(handle, shutdown));
    tokio::pin!(server);
    tokio::select! {
        result = &mut server => {
            let _ = stop.send(true);
            task.await.context("trust bundle watcher task failed")??;
            result
        }
        result = &mut task => {
            result.context("trust bundle watcher task failed")??;
            anyhow::bail!("trust bundle watcher stopped while listener was active")
        }
    }
}

async fn serve_trusted_machine_proxy(
    config: keylo::machine_trusted_proxy::TrustedMachineProxyConfig,
    machine_router: Router,
    runtime: MachineConnectionRuntime,
    database: std::sync::Arc<sqlx::PgPool>,
    maintenance: MaintenanceMode,
) -> Result<(), anyhow::Error> {
    let address = config.listen_addr();
    // The physical connection authenticates the proxy. Request identities get
    // independent lifetimes after the forwarded certificate is verified.
    let listener = MachineMtlsListener::bind(address, config.server_config()).await?;
    let router = maintenance.wrap(config.wrap(machine_router, runtime, database));
    tracing::info!(%address, "Trusted machine proxy listener started");
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<MachineMtlsRemoteAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    Ok(())
}

async fn serve_app(
    config: &Config,
    tls_config: TlsConfig,
    machine_config: MachineListenerConfig,
    app: Router,
    machine_router: Option<Router>,
    machine_runtime: Option<MachineConnectionRuntime>,
    machine_db: Option<std::sync::Arc<sqlx::PgPool>>,
) -> Result<(), anyhow::Error> {
    let MachineListenerConfig {
        tls: mtls_config,
        watcher,
        maintenance,
    } = machine_config;
    let app = maintenance.wrap(app);
    let proxy_config = keylo::machine_trusted_proxy::TrustedMachineProxyConfig::from_env()?;
    if proxy_config.is_some() && machine_router.is_none() {
        anyhow::bail!("Trusted machine proxy requires the database-backed machine router");
    }
    let native_enabled = machine_listener_enabled(&mtls_config, machine_router.is_some());
    if watcher.is_some() && !native_enabled {
        anyhow::bail!("Trust bundle watcher requires the database-backed native machine listener");
    }
    if native_enabled || proxy_config.is_some() {
        let machine_router = machine_router.expect("machine router was checked as present");
        let machine_runtime = machine_runtime.expect("machine runtime was checked as present");
        let pool = machine_db
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Machine revocation requires PostgreSQL"))?;
        let mut stream_runtime =
            MachineRevocationStreamRuntime::start(pool.as_ref().clone(), machine_runtime.clone())
                .map_err(|error| {
                anyhow::anyhow!("Failed to start machine revocation stream: {error}")
            })?;
        let native_router = maintenance.wrap(machine_router.clone());
        let native_runtime = machine_runtime.clone();
        let native = async move {
            if native_enabled {
                serve_machine_app(mtls_config, watcher, native_router, native_runtime).await?;
            }
            Ok::<(), anyhow::Error>(())
        };
        let proxy = async move {
            if let Some(proxy_config) = proxy_config {
                let database = machine_db
                    .ok_or_else(|| anyhow::anyhow!("Trusted machine proxy requires PostgreSQL"))?;
                serve_trusted_machine_proxy(
                    proxy_config,
                    machine_router,
                    machine_runtime,
                    database,
                    maintenance,
                )
                .await?;
            }
            Ok::<(), anyhow::Error>(())
        };
        let result = tokio::try_join!(serve_public_app(config, tls_config, app), native, proxy);
        stream_runtime.shutdown().await;
        result.map(|_| ())
    } else {
        if machine_router.is_some() && !mtls_config.is_enabled() {
            tracing::info!("Machine mTLS listener is disabled; public listener only");
        }
        serve_public_app(config, tls_config, app).await
    }
}

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    match std::env::args_os().nth(1).as_deref() {
        Some(argument) if argument == "external-acme" => {
            #[cfg(all(feature = "external-acme", unix))]
            return keylo::external_acme::run(std::env::args_os().skip(2)).await;
            #[cfg(not(all(feature = "external-acme", unix)))]
            anyhow::bail!("external ACME requires the external-acme feature on Unix");
        }
        Some(argument) if argument == "oauth-provider-credentials" => {
            return keylo::provider_migration_cli::run(std::env::args_os().skip(2))
                .await
                .map_err(anyhow::Error::msg);
        }
        Some(argument) if argument == "healthcheck" => return healthcheck().await,
        Some(argument) if argument == "bootstrap-secrets" => return deployment::bootstrap(),
        Some(argument) if argument == "provision-migrate" => {
            return deployment::provision_and_migrate().await;
        }
        Some(argument) if argument == "init" => return installation_cli::initialize().await,
        Some(argument) if argument == "serve" => {}
        Some(argument) if argument == "migrate" => return startup::run_database_migrations().await,
        Some(argument) if argument == "seed-admin" => {
            return startup::run_admin_client_seed().await;
        }
        Some(argument) if argument == "private-ca-crl-worker" => {
            #[cfg(unix)]
            return keylo::private_ca_crl_worker_process::run_from_environment().await;
            #[cfg(not(unix))]
            anyhow::bail!("private CA CRL worker process requires Unix");
        }
        Some(argument) if argument == "private-ca-renewal-worker" => {
            #[cfg(unix)]
            return keylo::private_ca_renewal_worker_process::run_from_environment().await;
            #[cfg(not(unix))]
            anyhow::bail!("private CA renewal worker process requires Unix");
        }
        Some(argument) if argument == "--version" => {
            println!("keylo {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        _ => {}
    }
    run_service().await
}

fn initialize_service_logging(
    config: &Config,
) -> Result<Option<tracing_appender::non_blocking::WorkerGuard>, anyhow::Error> {
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "keylo=debug,axum=info,tower_http=info".into());

    let guard = if config.log_to_file {
        std::fs::create_dir_all(&config.log_dir).map_err(|e| {
            anyhow::anyhow!("Failed to create log directory '{}': {}", config.log_dir, e)
        })?;
        let file_appender =
            tracing_appender::rolling::daily(&config.log_dir, &config.log_file_prefix);
        let (non_blocking, guard) = tracing_appender::non_blocking(file_appender);
        tracing_subscriber::registry()
            .with(env_filter)
            .with(tracing_subscriber::fmt::layer())
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(non_blocking),
            )
            .init();
        Some(guard)
    } else {
        tracing_subscriber::registry()
            .with(env_filter)
            .with(tracing_subscriber::fmt::layer())
            .init();
        None
    };

    tracing::info!("Starting Keylo service");
    tracing::info!("Environment: {}", config.environment);
    tracing::info!("Server: {}", config.server_url());
    tracing::info!(
        log_to_file = config.log_to_file,
        log_dir = %config.log_dir,
        log_file_prefix = %config.log_file_prefix,
        "Logging initialized with daily rolling file appender"
    );
    tracing::info!(
        setup_wizard_enabled = config.enable_setup_wizard,
        "Setup wizard configuration loaded"
    );
    tracing::info!(
        in_memory_fallback_allowed = config.allow_in_memory_fallback,
        "Runtime dependency configuration loaded"
    );
    Ok(guard)
}

async fn run_service() -> Result<(), anyhow::Error> {
    keylo::config::load_dotenv();

    let maintenance = MaintenanceMode::from_env()?;
    let config = Config::from_env_checked()?;
    let tls_config = TlsConfig::from_env()?;
    let trust_watch = MachineTrustBundleWatchConfig::from_env()?;
    let mtls_settings = MtlsSettings::from_env_with_client_ca(
        trust_watch.as_ref().map(|watch| watch.bundle_path()),
    )?;
    let mtls_config = MtlsConfig::from_settings(mtls_settings)?;
    if trust_watch.is_some() && !mtls_config.is_enabled() {
        anyhow::bail!("Trust bundle watcher requires native machine mTLS");
    }
    let private_acme_enabled = PrivateAcmeServiceConfig::from_environment(&config.mode)?.is_some();
    PrivateAcmeServiceConfig::validate_tls_enabled(private_acme_enabled, tls_config.is_enabled())?;

    let _log_guard = initialize_service_logging(&config)?;
    if maintenance.is_enabled() {
        tracing::warn!("HTTP maintenance mode enabled");
    }

    if config.allow_in_memory_fallback {
        config
            .validate_for_in_memory_startup()
            .map_err(anyhow::Error::msg)?;
        startup::validate_mode_startup_dependencies(&config)?;
    } else {
        config
            .validate_for_database_startup()
            .map_err(anyhow::Error::msg)?;
    }

    // Try to initialize the app with database. In development we can fall back to in-memory mode,
    // but production must fail fast if startup requirements are not satisfied.
    let (app, machine_router, machine_runtime, machine_db) =
        match startup::init_runtime_routers_with_db(config.clone(), &config.database_url).await {
            Ok(routers) => {
                tracing::info!("Database initialized successfully");
                (
                    routers.public,
                    Some(routers.machine),
                    Some(routers.machine_runtime),
                    routers.machine_db,
                )
            }
            Err(e) => {
                if config.is_production() || !config.allow_in_memory_fallback {
                    tracing::error!("Failed to initialize Keylo: {}", e);
                    return Err(anyhow::anyhow!("Failed to initialize Keylo: {}", e));
                }

                tracing::warn!(
                    "Failed to initialize database: {}. Using in-memory mode.",
                    e
                );
                if mtls_config.is_enabled() {
                    tracing::warn!(
                        "Machine mTLS listener is not started because database initialization failed"
                    );
                }
                (
                    startup::init_app_router_with_config(config.clone()),
                    None,
                    None,
                    None,
                )
            }
        };

    let publisher = machine_db
        .as_ref()
        .filter(|_| !maintenance.is_enabled())
        .map(|pool| {
            keylo::machine_revocation_outbox::MachineRevocationPublisher::start(
                std::sync::Arc::clone(pool),
            )
        });
    let security_state_cleanup = machine_db
        .as_ref()
        .filter(|_| !maintenance.is_enabled())
        .map(|pool| {
            keylo::security_state_cleanup::SecurityStateCleanup::start(std::sync::Arc::clone(pool))
        });
    let workers = if maintenance.is_enabled() {
        None
    } else {
        console_workers::ConsoleWorkers::start(&config.mode, machine_db.as_ref())
    };
    let result = serve_app(
        &config,
        tls_config,
        MachineListenerConfig {
            tls: mtls_config,
            watcher: trust_watch,
            maintenance,
        },
        app,
        machine_router,
        machine_runtime,
        machine_db,
    )
    .await;
    if let Some(workers) = workers {
        workers.stop().await;
    }
    if let Some(publisher) = publisher {
        publisher.shutdown().await;
    }
    if let Some(cleanup) = security_state_cleanup {
        cleanup.shutdown().await;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::machine_listener_enabled;
    use keylo::mtls::{MtlsConfig, MtlsSettings};

    #[test]
    fn disabled_machine_mtls_never_binds_a_machine_listener() {
        let config = MtlsConfig::from_settings(MtlsSettings::disabled())
            .expect("disabled mTLS settings must be valid");
        assert!(!machine_listener_enabled(&config, true));
        assert!(!machine_listener_enabled(&config, false));
    }
}
