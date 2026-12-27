use crate::config::{build_database_url, database_password_from_env_result, Config};
use crate::handlers::{favicon, healthz, index, metrics, protected, readyz};
use crate::machine_connection_runtime::MachineConnectionRuntime;
use crate::machine_mtls_listener::machine_connection_info_middleware;
use crate::mail::{provider_from_config, MailProvider};
use crate::middleware::{auth, http_log, mode};
use crate::private_acme::PrivateAcmeServiceConfig;
use crate::routes;
use crate::state::AppState;
use axum::extract::Extension;
use axum::http::HeaderValue;
use axum::middleware;
use axum::routing::get;
use axum::Router;
use redis::AsyncCommands;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::sleep;
use tower_http::cors::{AllowHeaders, AllowMethods, AllowOrigin, CorsLayer};

const STARTUP_RETRY_ATTEMPTS: u32 = 30;
const STARTUP_RETRY_DELAY: Duration = Duration::from_secs(1);

fn redact_dsn(input: &str) -> String {
    if let Some((scheme, rest)) = input.split_once("://") {
        if let Some((_, tail)) = rest.split_once('@') {
            return format!("{}://***@{}", scheme, tail);
        }
    }
    input.to_string()
}

fn is_allowed_cors_origin(origin: &HeaderValue, allowed_origins: &[String]) -> bool {
    let Ok(origin_str) = origin.to_str() else {
        return false;
    };
    let Ok(uri) = origin_str.parse::<http::Uri>() else {
        return false;
    };

    if let Some(path_and_query) = uri.path_and_query() {
        if path_and_query.as_str() != "/" {
            return false;
        }
    }

    allowed_origins.iter().any(|allowed| allowed == origin_str)
}

fn cors_layer(cors_allowed_origins: Vec<String>) -> CorsLayer {
    CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(move |origin, _| {
            is_allowed_cors_origin(origin, &cors_allowed_origins)
        }))
        .allow_methods(AllowMethods::list([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::PUT,
            axum::http::Method::DELETE,
            axum::http::Method::OPTIONS,
        ]))
        .allow_headers(AllowHeaders::mirror_request())
        .allow_credentials(true)
}

fn resolve_database_url(database_url: &str) -> Result<String, anyhow::Error> {
    Ok(build_database_url(
        database_url.to_string(),
        database_password_from_env_result().map_err(anyhow::Error::msg)?,
    ))
}

fn validate_database_startup_config(
    config: &Config,
    database_url: &str,
) -> Result<(), anyhow::Error> {
    let mut startup_config = config.clone();
    startup_config.database_url = database_url.to_string();
    startup_config
        .validate_for_database_startup()
        .map_err(anyhow::Error::msg)
}

/// Reject a mode whose required dependencies are not implemented before a
/// runtime router is exposed. This check is intentionally separate from the
/// static mode manifest and from database connectivity probing: valid mode
/// declarations remain inspectable, while unsupported required capabilities
/// fail closed at actual startup.
pub fn validate_mode_startup_dependencies(config: &Config) -> Result<(), anyhow::Error> {
    let private_acme = PrivateAcmeServiceConfig::from_environment(&config.mode)?;
    anyhow::ensure!(
        private_acme.is_none() || !config.allow_in_memory_fallback,
        "KEYLO_PRIVATE_ACME_ENABLED requires database-only startup"
    );
    let database_configured = !config.database_url.trim().is_empty();
    let database_disabled = config.allow_in_memory_fallback && !database_configured;
    let health = config.mode.startup_dependency_health(
        database_configured,
        database_configured,
        database_disabled,
    );
    let Some(blocking) = health.blocking_dependency() else {
        return Ok(());
    };

    anyhow::bail!(
        "Keylo mode '{}' cannot start: required dependency '{}' is {}",
        health.mode,
        blocking.key,
        blocking.state.as_str()
    )
}

fn warn_if_jwt_keys_were_generated(config: &Config) {
    if config.jwt_keys_generated {
        tracing::warn!(
            private_key_path = std::env::var("JWT_PRIVATE_KEY_PATH")
                .unwrap_or_else(|_| "./keys/private.pem".to_string()),
            public_key_path = std::env::var("JWT_PUBLIC_KEY_PATH")
                .unwrap_or_else(|_| "./keys/public.pem".to_string()),
            "JWT RSA key pair was generated because no key configuration was found"
        );
    }
}

async fn require_redis_ready_in_production(config: &Config) -> Result<(), anyhow::Error> {
    if !requires_redis_readiness(config) {
        return Ok(());
    }

    let redis_url = config.redis_url.as_deref().unwrap_or_default();
    let redis_url_log = redact_dsn(redis_url);
    let redis_client = redis::Client::open(redis_url)
        .map_err(|e| anyhow::anyhow!("Invalid Redis URL '{}': {}", redis_url_log, e))?;

    let mut last_redis_err: Option<String> = None;
    for attempt in 1..=STARTUP_RETRY_ATTEMPTS {
        match redis_client.get_multiplexed_async_connection().await {
            Ok(mut conn) => match conn.ping::<String>().await {
                Ok(_) => return Ok(()),
                Err(e) => last_redis_err = Some(e.to_string()),
            },
            Err(e) => last_redis_err = Some(e.to_string()),
        }

        tracing::warn!(
            "Redis not ready (attempt {}/30, url={}): {}",
            attempt,
            redis_url_log,
            last_redis_err.as_deref().unwrap_or("unknown error")
        );
        sleep(STARTUP_RETRY_DELAY).await;
    }

    anyhow::bail!(
        "Redis connection failed after 30 attempts (url={}): {}",
        redis_url_log,
        last_redis_err.as_deref().unwrap_or("unknown error")
    )
}

// 只有两个安全状态后端都使用 PostgreSQL 时，生产启动才可以跳过 Redis readiness。
fn requires_redis_readiness(config: &Config) -> bool {
    config.is_production()
        && (config.oauth_state_backend != "postgres" || config.security_state_backend != "postgres")
}

async fn connect_postgres_with_retry(database_url: &str) -> Result<sqlx::PgPool, anyhow::Error> {
    let mut last_db_err: Option<String> = None;
    let database_url_log = redact_dsn(database_url);

    for attempt in 1..=STARTUP_RETRY_ATTEMPTS {
        match crate::db::init_db_pool(database_url).await {
            Ok(pool) => return Ok(pool),
            Err(e) => {
                last_db_err = Some(e.to_string());
                tracing::warn!(
                    "Postgres not ready (attempt {}/30, url={}): {}",
                    attempt,
                    database_url_log,
                    last_db_err.as_deref().unwrap_or("unknown error")
                );
                sleep(STARTUP_RETRY_DELAY).await;
            }
        }
    }

    anyhow::bail!(
        "Postgres connection failed after 30 attempts (url={}): {}",
        database_url_log,
        last_db_err.as_deref().unwrap_or("unknown error")
    )
}

async fn initialize_database(pool: &sqlx::PgPool, config: &Config) -> Result<(), anyhow::Error> {
    if !database_migrations_enabled() {
        let status = crate::db::migration_status(pool).await?;
        anyhow::ensure!(
            status.current,
            "Database migrations are incomplete; run the keylo migrate command before starting the runtime role"
        );
        crate::db::require_oauth_provider_keyring(
            pool,
            config.provider_credential_keyring.as_deref(),
        )
        .await?;
        tracing::info!(
            applied_migrations = status.applied,
            "Database migration check completed for runtime role"
        );
        return Ok(());
    }

    crate::db::run_migrations(pool).await?;
    if let Ok(runtime_role) = std::env::var("DATABASE_RUNTIME_ROLE") {
        if !runtime_role.trim().is_empty() {
            crate::db::grant_runtime_database_permissions(pool, runtime_role.trim()).await?;
            tracing::info!(runtime_role = %runtime_role, "Database runtime role permissions applied");
        }
    }
    crate::db::require_oauth_provider_keyring(pool, config.provider_credential_keyring.as_deref())
        .await?;
    tracing::info!("Database migrations completed");

    crate::db::seed_default_clients(pool, config).await?;
    tracing::info!("Default clients seeded");

    crate::db::seed_super_admin_user(pool, config).await?;
    tracing::info!("Super admin bootstrap checked");

    warn_if_management_client_is_missing(pool, config).await;
    cleanup_audit_logs(pool, config.audit_log_retention_days).await;

    Ok(())
}

pub(crate) fn database_migrations_enabled() -> bool {
    std::env::var("RUN_DATABASE_MIGRATIONS")
        .map(|value| {
            matches!(
                value.to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(true)
}

/// Run database initialization as a one-shot migration process.
pub async fn run_database_migrations() -> Result<(), anyhow::Error> {
    crate::config::load_dotenv();
    anyhow::ensure!(
        database_migrations_enabled(),
        "RUN_DATABASE_MIGRATIONS=true is required for the migrate command"
    );
    let config = Config::from_env_checked().map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let database_url = resolve_database_url(&config.database_url)?;
    validate_database_startup_config(&config, &database_url)?;
    let db = connect_postgres_with_retry(&database_url).await?;
    initialize_database(&db, &config).await?;
    db.close().await;
    Ok(())
}

/// Run the explicitly configured admin-client bootstrap after migrations.
/// This command never invents a secret and refuses an incomplete migration ledger.
pub async fn run_admin_client_seed() -> Result<(), anyhow::Error> {
    crate::config::load_dotenv();
    let config = Config::from_env_checked().map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let (client_id, client_secret) = explicit_admin_credentials(&config)?;
    let database_url = resolve_database_url(&config.database_url)?;
    let db = connect_postgres_with_retry(&database_url).await?;
    let status = crate::db::migration_status(&db).await?;
    anyhow::ensure!(
        status.current,
        "Database migrations are incomplete; run the keylo migrate command before seed-admin"
    );
    crate::db::seed_default_clients_with_admin(&db, Some(client_id), Some(client_secret)).await?;
    tracing::info!(client_id = %client_id, "Explicit admin client seed completed");
    db.close().await;
    Ok(())
}

/// Require explicit admin credentials for the one-shot bootstrap command.
fn explicit_admin_credentials(config: &Config) -> Result<(&str, &str), anyhow::Error> {
    let client_id = config
        .admin_client_id
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("ADMIN_CLIENT_ID is required for seed-admin"))?;
    let client_secret = config
        .admin_client_secret
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("ADMIN_CLIENT_SECRET is required for seed-admin"))?;
    Ok((client_id, client_secret))
}

async fn warn_if_management_client_is_missing(pool: &sqlx::PgPool, config: &Config) {
    if config.is_production() {
        return;
    }

    let has_admin_client = crate::db::has_active_admin_client(pool)
        .await
        .unwrap_or(false);
    if !has_admin_client && !config.enable_super_admin_bootstrap {
        tracing::warn!(
            "No active admin client found and SUPER_ADMIN bootstrap is disabled. \
             /v1/admin/token and admin management APIs may be unavailable."
        );
    }
}

async fn cleanup_audit_logs(pool: &sqlx::PgPool, retention_days: i64) {
    match crate::db::cleanup_old_audit_logs(pool, retention_days).await {
        Ok(deleted) => tracing::info!("Audit logs cleanup completed, deleted={}", deleted),
        Err(e) => tracing::warn!("Audit logs cleanup failed: {}", e),
    }
    match crate::db::cleanup_old_authorization_audit_logs(pool, retention_days).await {
        Ok(deleted) => tracing::info!(
            "Authorization audit logs cleanup completed, deleted={}",
            deleted
        ),
        Err(e) => tracing::warn!("Authorization audit logs cleanup failed: {}", e),
    }
}

fn base_public_routes(include_oauth: bool) -> Router<AppState> {
    let routes = Router::new()
        .merge(routes::auth::public_router())
        .merge(routes::authorization::authorization_routes())
        .merge(routes::service::service_public_routes())
        .merge(routes::oidc::public_routes())
        .merge(routes::identity::identity_public_routes())
        .merge(routes::setup::platform_mode_routes())
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        .route("/readyz", get(readyz))
        .route("/favicon.ico", get(favicon))
        .route("/", get(index));

    let routes = if include_oauth {
        routes.nest("/v1/auth/oauth", routes::oauth::oauth_public_routes())
    } else {
        routes
    };
    routes.layer(middleware::from_fn(auth::public_operation_pdp_middleware))
}

fn in_memory_protected_routes() -> Router<AppState> {
    Router::new()
        .route("/protected", get(protected))
        .merge(routes::auth::protected_router())
}

fn service_protected_routes(app_state: &AppState) -> Router<AppState> {
    // service_integration_routes requires audience="admin-backend"; the dedicated
    // middleware validates that audience at JWT decode time.
    let service_integration_routes = routes::auth::service_integration_routes()
        .route_layer(middleware::from_fn_with_state(
            app_state.clone(),
            auth::service_integration_authorization_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            app_state.clone(),
            auth::service_integration_auth_middleware,
        ));

    Router::new()
        .merge(service_integration_routes)
        .merge(routes::service::service_introspect_routes().route_layer(
            middleware::from_fn_with_state(
                app_state.clone(),
                auth::service_read_authorization_middleware,
            ),
        ))
        .layer(middleware::from_fn_with_state(
            app_state.clone(),
            auth::service_auth_middleware,
        ))
}

/// Mounts the support-only read surface behind its own token middleware.
///
/// These routes intentionally sit outside `protected_routes`: generic access
/// middleware accepts only normal access tokens, while a support token must
/// never become usable by ordinary admin or authorization endpoints.
fn customer_support_protected_routes(app_state: &AppState) -> Router<AppState> {
    routes::customer_support::customer_support_access_routes().layer(
        middleware::from_fn_with_state(app_state.clone(), auth::customer_support_auth_middleware),
    )
}

fn protected_routes(app_state: &AppState) -> Router<AppState> {
    Router::new()
        .route("/protected", get(protected))
        .merge(routes::auth::protected_router())
        .merge(
            routes::customer_support::customer_support_context_routes()
                .route_layer(middleware::from_fn(auth::user_authorization_middleware)),
        )
        .merge(
            routes::user::self_user_routes()
                .route_layer(middleware::from_fn(auth::user_authorization_middleware)),
        )
        .merge(
            routes::menu::menu_routes()
                .route_layer(middleware::from_fn(auth::user_authorization_middleware)),
        )
        .merge(
            routes::passkey::passkey_user_routes()
                .route_layer(middleware::from_fn(auth::user_authorization_middleware)),
        )
        .merge(
            routes::identity::identity_self_routes()
                .route_layer(middleware::from_fn(auth::user_authorization_middleware)),
        )
        .merge(
            routes::notice::notification_user_routes()
                .route_layer(middleware::from_fn(auth::user_authorization_middleware)),
        )
        .merge(
            routes::auth::admin_router().route_layer(middleware::from_fn_with_state(
                app_state.clone(),
                auth::admin_authorization_middleware,
            )),
        )
        .merge(
            routes::auth::human_admin_auth_mutation_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::auth::human_admin_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::abac::policy_admin_routes().route_layer(middleware::from_fn_with_state(
                app_state.clone(),
                auth::admin_authorization_middleware,
            )),
        )
        .merge(
            routes::auth::human_admin_jwt_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::platform_admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::auth::human_admin_jwt_lifecycle_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::platform_admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::oidc::admin_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::oidc::human_admin_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::platform_admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::machine::human_admin_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::platform_admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(routes::principal::principal_admin_routes().route_layer(
            middleware::from_fn_with_state(app_state.clone(), auth::admin_authorization_middleware),
        ))
        .merge(
            routes::principal::human_admin_principal_mutation_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::machine::machine_admin_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::platform_admin_authorization_middleware,
                )),
        )
        .merge(routes::resource::resource_admin_routes().route_layer(
            middleware::from_fn_with_state(app_state.clone(), auth::admin_authorization_middleware),
        ))
        .merge(
            routes::organization::organization_admin_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::organization::human_admin_organization_mutation_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::department::department_admin_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::department::human_admin_department_mutation_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::post::post_admin_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::post::human_admin_post_mutation_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::dictionary::dictionary_admin_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::dictionary::human_admin_dictionary_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::config_entry::config_entry_admin_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::config_entry::human_admin_config_entry_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::tabular::human_admin_tabular_user_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::file::file_admin_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::file::human_admin_file_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::notice::notice_admin_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::notice::human_admin_notice_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(routes::monitoring::monitoring_admin_routes().route_layer(
            middleware::from_fn_with_state(app_state.clone(), auth::admin_authorization_middleware),
        ))
        .merge(
            routes::scheduler::scheduler_admin_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::scheduler::human_admin_scheduler_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::customer_support::customer_support_admin_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::customer_support::human_admin_customer_support_grant_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::entitlement::entitlement_admin_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::entitlement::human_admin_entitlement_mutation_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::quota::quota_admin_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::quota::human_admin_quota_mutation_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::organization::organization_member_routes()
                .route_layer(middleware::from_fn(auth::user_authorization_middleware)),
        )
        .merge(
            routes::application::organization_routes()
                .route_layer(middleware::from_fn(auth::user_authorization_middleware)),
        )
        .merge(
            routes::tenant_self_service::tenant_self_service_routes()
                .route_layer(middleware::from_fn(auth::user_authorization_middleware)),
        )
        .merge(
            routes::entitlement::entitlement_tenant_routes()
                .route_layer(middleware::from_fn(auth::user_authorization_middleware)),
        )
        .merge(
            routes::quota::quota_tenant_routes()
                .route_layer(middleware::from_fn(auth::user_authorization_middleware)),
        )
        .merge(
            routes::department::department_member_routes()
                .route_layer(middleware::from_fn(auth::user_authorization_middleware)),
        )
        .merge(
            routes::post::post_member_routes()
                .route_layer(middleware::from_fn(auth::user_authorization_middleware)),
        )
        .merge(routes::oidc::organization_routes())
        .merge(routes::machine::organization_machine_routes())
        .nest(
            "/api/oauth",
            routes::oauth::oauth_admin_routes().route_layer(middleware::from_fn_with_state(
                app_state.clone(),
                auth::admin_authorization_middleware,
            )),
        )
        .merge(
            routes::oauth::human_admin_oauth_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::oauth::human_admin_oauth_delete_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::rbac::rbac_routes().route_layer(middleware::from_fn_with_state(
                app_state.clone(),
                auth::admin_authorization_middleware,
            )),
        )
        .merge(
            routes::rbac::human_admin_rbac_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::service::service_admin_routes().route_layer(middleware::from_fn_with_state(
                app_state.clone(),
                auth::admin_authorization_middleware,
            )),
        )
        .merge(
            routes::service::human_admin_service_mutation_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::service::human_admin_service_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::platform_admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(routes::identity::identity_admin_routes().route_layer(
            middleware::from_fn_with_state(app_state.clone(), auth::admin_authorization_middleware),
        ))
        .merge(
            routes::identity::human_admin_identity_source_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::identity::human_admin_identity_unlink_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::user::admin_user_routes().route_layer(middleware::from_fn_with_state(
                app_state.clone(),
                auth::admin_authorization_middleware,
            )),
        )
        .merge(
            routes::user::human_admin_user_create_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::user::human_admin_user_migration_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::user::human_admin_user_mutation_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::user::human_admin_password_reset_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .merge(
            routes::user::human_admin_verify_email_routes()
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::admin_authorization_middleware,
                ))
                .route_layer(middleware::from_fn_with_state(
                    app_state.clone(),
                    auth::human_platform_admin_authorization_middleware,
                )),
        )
        .layer(middleware::from_fn_with_state(
            app_state.clone(),
            auth::auth_middleware,
        ))
}

fn human_admin_private_ca_routes(
    app_state: &AppState,
    private_acme: Option<&PrivateAcmeServiceConfig>,
) -> Router<AppState> {
    let mut routes = routes::private_ca::human_admin_private_ca_routes();
    if let Some(config) = private_acme {
        routes = routes.merge(
            routes::private_acme_admin::human_admin_private_acme_dns_grant_routes(config.clone()),
        );
    }
    routes
        .route_layer(middleware::from_fn_with_state(
            app_state.clone(),
            auth::admin_authorization_middleware,
        ))
        .route_layer(middleware::from_fn_with_state(
            app_state.clone(),
            auth::human_platform_admin_authorization_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            app_state.clone(),
            auth::auth_middleware,
        ))
}

fn database_router(
    app_state: AppState,
    cors_allowed_origins: Vec<String>,
    private_acme: Option<PrivateAcmeServiceConfig>,
) -> Router {
    let router = Router::new()
        .merge(base_public_routes(true))
        .merge(crate::keylo_console::routes())
        .merge(routes::private_ca_crl_publication::private_ca_crl_publication_routes())
        .merge(
            routes::setup::setup_routes()
                .route_layer(middleware::from_fn(auth::setup_operation_pdp_middleware)),
        )
        .merge(service_protected_routes(&app_state))
        .merge(customer_support_protected_routes(&app_state))
        .merge(protected_routes(&app_state))
        .merge(human_admin_private_ca_routes(
            &app_state,
            private_acme.as_ref(),
        ));
    let router = if let Some(config) = private_acme {
        router.merge(routes::private_acme::private_acme_routes(config))
    } else {
        router
    };
    router
        .layer(cors_layer(cors_allowed_origins))
        .layer(middleware::from_fn_with_state(
            app_state.clone(),
            http_log::request_response_logging_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            app_state.clone(),
            mode::mode_route_middleware,
        ))
        .with_state(app_state)
}

/// The public and machine routers share the same application state but remain
/// separate listener surfaces. The machine router is never merged into the
/// public database router.
pub struct RuntimeRouters {
    pub public: Router,
    pub machine: Router,
    pub machine_runtime: MachineConnectionRuntime,
    pub machine_db: Option<std::sync::Arc<sqlx::PgPool>>,
}

fn machine_router(app_state: AppState, connection_runtime: MachineConnectionRuntime) -> Router {
    routes::machine_workload::machine_workload_routes()
        .route_layer(middleware::from_fn(
            routes::machine_workload::machine_operation_pdp_middleware,
        ))
        .layer(middleware::from_fn(machine_connection_info_middleware))
        .layer(Extension(connection_runtime))
        .with_state(app_state)
}

fn runtime_routers(
    app_state: AppState,
    cors_allowed_origins: Vec<String>,
    private_acme: Option<PrivateAcmeServiceConfig>,
) -> RuntimeRouters {
    let machine_runtime = MachineConnectionRuntime::new();
    let machine_db = app_state.db.clone();
    RuntimeRouters {
        public: database_router(app_state.clone(), cors_allowed_origins, private_acme),
        machine: machine_router(app_state, machine_runtime.clone()),
        machine_runtime,
        machine_db,
    }
}

pub fn init_app_router() -> Router {
    let config = Config::default();
    let cors_allowed_origins = config.cors_allowed_origins.clone();
    let app_state =
        AppState::new(config, None).expect("Default Config must always produce valid JWT keys");
    Router::new()
        .merge(base_public_routes(false))
        .merge(crate::keylo_console::routes())
        .merge(in_memory_protected_routes())
        .merge(
            routes::setup::setup_routes()
                .route_layer(middleware::from_fn(auth::setup_operation_pdp_middleware)),
        )
        .layer(cors_layer(cors_allowed_origins))
        .layer(middleware::from_fn_with_state(
            app_state.clone(),
            http_log::request_response_logging_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            app_state.clone(),
            mode::mode_route_middleware,
        ))
        .with_state(app_state)
}

pub fn init_app_router_with_config(config: Config) -> Router {
    let cors_allowed_origins = config.cors_allowed_origins.clone();
    let app_state = AppState::new(config, None)
        .expect("Failed to initialize AppState: invalid JWT key configuration");
    Router::new()
        .merge(base_public_routes(true))
        .merge(crate::keylo_console::routes())
        .merge(in_memory_protected_routes())
        .merge(
            routes::setup::setup_routes()
                .route_layer(middleware::from_fn(auth::setup_operation_pdp_middleware)),
        )
        .layer(cors_layer(cors_allowed_origins))
        .layer(middleware::from_fn_with_state(
            app_state.clone(),
            http_log::request_response_logging_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            app_state.clone(),
            mode::mode_route_middleware,
        ))
        .with_state(app_state)
}

pub async fn init_app_router_with_db(
    config: Config,
    database_url: &str,
) -> Result<Router, anyhow::Error> {
    Ok(init_runtime_routers_with_db(config, database_url)
        .await?
        .public)
}

/// Initialize both the public database router and the isolated machine router
/// from one shared database pool. Callers decide whether to bind the machine
/// listener; constructing the router alone never exposes it publicly.
pub async fn init_runtime_routers_with_db(
    config: Config,
    database_url: &str,
) -> Result<RuntimeRouters, anyhow::Error> {
    let database_url = resolve_database_url(database_url)?;
    validate_database_startup_config(&config, &database_url)?;
    let mut startup_config = config.clone();
    startup_config.database_url = database_url.clone();
    validate_mode_startup_dependencies(&startup_config)?;
    let private_acme = PrivateAcmeServiceConfig::from_environment(&startup_config.mode)?;
    warn_if_jwt_keys_were_generated(&config);
    require_redis_ready_in_production(&config).await?;

    let db = connect_postgres_with_retry(&database_url).await?;
    initialize_database(&db, &config).await?;

    let cors_allowed_origins = config.cors_allowed_origins.clone();
    let app_state = AppState::new(config, Some(Arc::new(db)))?;
    Ok(runtime_routers(
        app_state,
        cors_allowed_origins,
        private_acme,
    ))
}

/// 测试专用：显式传入 admin 凭据，避免 std::env::set_var 的并发竞态。
/// 每次调用都会 upsert admin client，确保密码始终与传入参数一致。
pub async fn init_app_router_with_db_and_admin(
    config: Config,
    database_url: &str,
    admin_client_id: &str,
    admin_client_secret: &str,
) -> Result<Router, anyhow::Error> {
    let mail_provider = provider_from_config(&config).map_err(anyhow::Error::msg)?;
    init_app_router_with_db_and_admin_and_mail_provider(
        config,
        database_url,
        admin_client_id,
        admin_client_secret,
        mail_provider,
    )
    .await
}

/// Test and embedding entry point that injects the mail adapter without changing production defaults.
pub async fn init_app_router_with_db_and_admin_and_mail_provider(
    config: Config,
    database_url: &str,
    admin_client_id: &str,
    admin_client_secret: &str,
    mail_provider: Arc<dyn MailProvider>,
) -> Result<Router, anyhow::Error> {
    validate_test_database_startup_config(&config)?;

    let database_url = resolve_database_url(database_url)?;
    let db = crate::db::init_db_pool(&database_url).await?;
    crate::db::run_migrations(&db).await?;
    crate::db::require_oauth_provider_keyring(&db, config.provider_credential_keyring.as_deref())
        .await?;
    crate::db::seed_default_clients_with_admin(
        &db,
        Some(admin_client_id),
        Some(admin_client_secret),
    )
    .await?;
    crate::db::seed_super_admin_user(&db, &config).await?;

    let cors_allowed_origins = config.cors_allowed_origins.clone();
    let private_acme = PrivateAcmeServiceConfig::from_environment(&config.mode)?;
    let app_state = AppState::new_with_mail_provider(config, Some(Arc::new(db)), mail_provider)?;
    Ok(database_router(
        app_state,
        cors_allowed_origins,
        private_acme,
    ))
}

fn validate_test_database_startup_config(config: &Config) -> Result<(), anyhow::Error> {
    let mut validation_config = config.clone();
    validation_config.admin_client_id = Some("test-admin-client".to_string());
    validation_config.admin_client_secret = Some("test-admin-secret".to_string());
    if validation_config.database_url.trim().is_empty() {
        validation_config.database_url = "postgres://keylo_user@localhost:5432/keylo".to_string();
    }
    validation_config
        .validate_for_database_startup()
        .map_err(anyhow::Error::msg)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::config::default_cors_allowed_origins;
    use axum::extract::connect_info::MockConnectInfo;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use std::net::SocketAddr;
    use tokio::net::TcpListener;
    use tower::{Service, ServiceExt};

    const TEST_JWT_PRIVATE_KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCsrVdCePdLh6/8
Xazk597DtrPS2rRHG/T8M9kfIequXrlRaYhwQkHLoGLK0Pn2wBmW5Ep81M3CRHCJ
Jzosqs6MYLfk2fr0Iwra0iBkNQx2vwEWmSZ3KZ4wGGRrlQI45vXOOAA2J6a1I6Ik
t8bV9N21jQ/pYDpI9SyHLvvHutZmyZHp0PGHNainUEddHsUqPUgwNpDsBl+v9fLV
OChsB382RTfX5tSd9s7IqhFROlOoWqdZm6+jRzIpusCYoKda6fxeBPC00E5eZNsV
PDBKbASFOrLTPvInucys4NiXY23e3U+OiZ6hSpWwMSy95HQOkVo34KGFWV0ZgaBv
K79AgyvDAgMBAAECggEAHEvljj+LasWn+aeSIwq6LwE8E5QCUdrLeR63+EmTDxL3
tFciZB7/cDJurgSzyZMuPlNXv4AR3cFgXaFff51X7poU2Hw+Cw7JAxXG+BTXX4gq
Uf0z1/gqc4AzyItpC1ERu8Liif1SbMGTmwfAniQbxtoAXwKFWppOuzJgURkVdE9T
WNd+waklRNBNO7abQBfP/qptyfRgaiGWT8ZNAWvlrwEY3MPcONfb9cvrIj4Oo4wK
MANT/vQOjMkvovtgkDH31WVAWdHWFZc7Weoo0b1edgwgc/pjMUVBXiPj0Ui9YH12
xPFOd3b9jTXmKmt5neXNLHJI9AaRtFXSG88fIGax6QKBgQDuCMhZxElQIgY9HRrz
Un5oQIxJ2AtMDuqW44zyBBwMxVRDaWDj6i2JN8H39KGPqMRNEzTzSYGPxaSRLRpB
1eWtAFpaVIkf02ruCbo9rdsFLaMoJY1SmIwk1AKTZ7GIqB00hlEr83H2Vy/JrWmq
zxYqAVKTakL1TFxokAxzs7th2wKBgQC5tb+4VM835n7r/QMkJeHv7naTZU85qUSn
P8fewEljF6PndKThm8StBBRCW6B0uaUE1ESsEClPRjaFtPF/BhIlmCkxaWpI0DEr
jfr/4SE1OmzNMZznl3aI4pNmBJiHWWneQuTgdHue/0uPOifbAn7elqfcfjzrxD3X
7HEYGMHGOQKBgF7YDwR9inysYfH949wp9YYSmhNeSvoOQ3jFyEYyTv7jrXSCy4Fk
sKopFld3GNzF8RmI2qNJmZ8wsCbMYtbypGYvatDtOAn/Um7wX03uNQO2MHlxpQLR
F54g/7m+KmX6HlDsZ/FsOe9exALG3wCZLQqlpkJop69XssZTBzMe3T3bAoGAJDym
sF08IfhEA+BW4JLTx3GMia5XCzVQRCJZ6ckziLZwMRW9ppgyhGArY9dlM+GVpZ+V
1s1Agkt9EBICnXqdx+AtCYs8RgD51znZJFzVkgFYgaGQsFAJvSQZBusWqDJ2Sfxb
lMCl7px6LfR3GnEeOGjFUG0Bji+4sY1ddApApWECgYBVjoNyfgQ/1vvJB3ZDXRrV
OdInx2dqATy+v1XXzSmHSkkE59SpDBex0mgDpBKfn1GJDCXeb5U9MAB7oAtGi8iJ
jwC3vnjXgXp6i1O/s7YjI4kfHYFZvKrYnDmjc2Ns/G2LgQF8LlRj+MJ4PVOqCIjr
RNDrJSwOaC4JLXavN61F6g==
-----END PRIVATE KEY-----"#;

    const TEST_JWT_PUBLIC_KEY_PEM: &str = r#"-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArK1XQnj3S4ev/F2s5Ofe
w7az0tq0Rxv0/DPZHyHqrl65UWmIcEJBy6BiytD59sAZluRKfNTNwkRwiSc6LKrO
jGC35Nn69CMK2tIgZDUMdr8BFpkmdymeMBhka5UCOOb1zjgANiemtSOiJLfG1fTd
tY0P6WA6SPUshy77x7rWZsmR6dDxhzWop1BHXR7FKj1IMDaQ7AZfr/Xy1TgobAd/
NkU31+bUnfbOyKoRUTpTqFqnWZuvo0cyKbrAmKCnWun8XgTwtNBOXmTbFTwwSmwE
hTqy0z7yJ7nMrODYl2Nt3t1PjomeoUqVsDEsveR0DpFaN+ChhVldGYGgbyu/QIMr
wwIDAQAB
-----END PUBLIC KEY-----"#;

    pub(crate) fn test_config() -> Config {
        Config {
            jwt_issuer: "keylo".to_string(),
            jwt_key_id: "keylo-rs256-1".to_string(),
            jwt_inline_key_overrides: false,
            jwt_audiences: vec!["admin-backend".to_string(), "crawler".to_string()],
            jwt_private_key_pem: TEST_JWT_PRIVATE_KEY_PEM.to_string(),
            jwt_public_key_pem: TEST_JWT_PUBLIC_KEY_PEM.to_string(),
            jwt_private_key_path: "./keys/private.pem".to_string(),
            jwt_public_key_path: "./keys/public.pem".to_string(),
            jwt_passive_public_key_pem: None,
            jwt_passive_private_key_pem: None,
            jwt_passive_key_id: None,
            jwt_passive_key_expires_at: None,
            jwt_key_id_path: "./keys/key-id".to_string(),
            jwt_passive_key_id_path: "./keys/passive-key-id".to_string(),
            jwt_passive_key_expires_at_path: "./keys/passive-key-expires-at".to_string(),
            jwt_passive_private_key_path: "./keys/passive-private.pem".to_string(),
            jwt_passive_public_key_path: "./keys/passive-public.pem".to_string(),
            jwt_key_overlap_seconds: 300,
            jwt_keys_generated: false,
            database_url: String::new(),
            server_addr: "127.0.0.1".to_string(),
            server_port: 2345,
            oidc_public_issuer: None,
            oidc_metadata_cache_capacity: 256,
            oidc_metadata_cache_ttl_seconds: 300,
            allow_insecure_internal_http: false,
            mfa_secret_key: None,
            provider_credential_keyring: None,
            mfa_require_for_admins: false,
            environment: "development".to_string(),
            mode: crate::config::KeyloMode::StandaloneAdmin,
            token_expiry_seconds: 900,
            refresh_token_expiry_seconds: 2_592_000,
            session_policy: "multi_session".to_string(),
            max_failed_login_attempts: 5,
            login_lockout_seconds: 300,
            auth_rate_limit_window_seconds: 60,
            auth_rate_limit_max_requests: 30,
            auth_global_rate_limit_max_requests: 300,
            mail_provider: "disabled".to_string(),
            smtp_host: None,
            smtp_port: 587,
            smtp_username: None,
            smtp_password: None,
            smtp_from: None,
            smtp_tls_mode: "starttls".to_string(),
            smtp_timeout_seconds: 10,
            trust_proxy_headers: false,
            cors_allowed_origins: default_cors_allowed_origins(),
            installation_credential: None,
            admin_client_id: Some("cli-admin-root".to_string()),
            admin_client_secret: Some("test-admin-secret".to_string()),
            redis_url: None,
            redis_key_prefix: "keylo".to_string(),
            oauth_state_backend: "auto".to_string(),
            security_state_backend: "auto".to_string(),
            audit_log_retention_days: 30,
            service_token_expiry_seconds: 3600,
            enable_super_admin_bootstrap: false,
            super_admin_username: None,
            super_admin_email: None,
            super_admin_password: None,
            log_to_file: false,
            log_dir: "./logs".to_string(),
            log_file_prefix: "keylo".to_string(),
            http_log_body_max_bytes: 8192,
            allow_in_memory_fallback: false,
            enable_setup_wizard: false,
            setup_keys_dir: "./keys".to_string(),
        }
    }

    #[test]
    fn config_loads_admin_client_credentials_from_environment() {
        let _env_guard = crate::config::test_process_env_lock();
        std::env::set_var("ADMIN_CLIENT_ID", "env-admin-client");
        std::env::set_var("ADMIN_CLIENT_SECRET", "env-admin-secret");

        let config = Config::from_env();

        assert_eq!(config.admin_client_id.as_deref(), Some("env-admin-client"));
        assert_eq!(
            config.admin_client_secret.as_deref(),
            Some("env-admin-secret")
        );

        std::env::remove_var("ADMIN_CLIENT_ID");
        std::env::remove_var("ADMIN_CLIENT_SECRET");
    }

    #[test]
    fn seed_admin_requires_both_explicit_credentials() {
        let mut config = test_config();
        assert_eq!(
            explicit_admin_credentials(&config).unwrap(),
            ("cli-admin-root", "test-admin-secret")
        );
        config.admin_client_secret = None;
        let error = explicit_admin_credentials(&config).unwrap_err().to_string();
        assert!(error.contains("ADMIN_CLIENT_SECRET"));
        config.admin_client_id = None;
        config.admin_client_secret = Some("secret".to_string());
        let error = explicit_admin_credentials(&config).unwrap_err().to_string();
        assert!(error.contains("ADMIN_CLIENT_ID"));
    }

    #[test]
    fn startup_dependency_validation_preserves_standalone_modes() {
        for mode in [
            crate::config::KeyloMode::StandaloneAdmin,
            crate::config::KeyloMode::StandaloneIam,
        ] {
            let mut config = test_config();
            config.database_url = "postgres://keylo@localhost/keylo".to_string();
            config.mode = mode;

            assert!(validate_mode_startup_dependencies(&config).is_ok());
        }
    }

    #[test]
    fn startup_dependency_validation_accepts_saas_dependencies() {
        let mut config = test_config();
        config.database_url = "postgres://keylo@localhost/keylo".to_string();
        config.mode = crate::config::KeyloMode::SaasPlatform;

        assert!(validate_mode_startup_dependencies(&config).is_ok());
    }

    #[test]
    fn startup_dependency_validation_rejects_invalid_mode() {
        let mut config = test_config();
        config.database_url = "postgres://keylo@localhost/keylo".to_string();
        config.mode = crate::config::KeyloMode::Invalid("unknown".to_string());

        let error = validate_mode_startup_dependencies(&config)
            .unwrap_err()
            .to_string();
        assert!(error.contains("unknown"));
        assert!(error.contains("invalid_mode"));
    }

    #[test]
    fn postgres_backends_skip_redis_readiness() {
        let mut config = test_config();
        config.environment = "production".to_string();
        config.oauth_state_backend = "postgres".to_string();
        config.security_state_backend = "postgres".to_string();

        assert!(!requires_redis_readiness(&config));
    }

    #[test]
    fn mixed_backends_require_redis_readiness() {
        let mut config = test_config();
        config.environment = "production".to_string();
        config.oauth_state_backend = "postgres".to_string();
        config.security_state_backend = "redis".to_string();

        assert!(requires_redis_readiness(&config));
    }

    #[test]
    fn cors_origin_validation_matrix() {
        let allowed_origins = test_config().cors_allowed_origins;

        assert!(is_allowed_cors_origin(
            &HeaderValue::from_static("http://localhost:5173"),
            &allowed_origins
        ));
        assert!(is_allowed_cors_origin(
            &HeaderValue::from_static("http://127.0.0.1:5173"),
            &allowed_origins
        ));

        assert!(!is_allowed_cors_origin(
            &HeaderValue::from_static("https://example.com"),
            &allowed_origins
        ));
        assert!(!is_allowed_cors_origin(
            &HeaderValue::from_static("http://localhost.evil.com"),
            &allowed_origins
        ));
        assert!(!is_allowed_cors_origin(
            &HeaderValue::from_static("http://127.0.0.1.evil.com"),
            &allowed_origins
        ));
        assert!(!is_allowed_cors_origin(
            &HeaderValue::from_static("http://example.com"),
            &allowed_origins
        ));
        assert!(!is_allowed_cors_origin(
            &HeaderValue::from_static("http://localhost:5173/path"),
            &allowed_origins
        ));
    }

    #[test]
    fn cors_origin_validation_allows_explicit_https_origin() {
        assert!(is_allowed_cors_origin(
            &HeaderValue::from_static("https://example.com"),
            &["https://example.com".to_string()]
        ));
        assert!(is_allowed_cors_origin(
            &HeaderValue::from_static("https://example.com:8443"),
            &["https://example.com:8443".to_string()]
        ));

        assert!(!is_allowed_cors_origin(
            &HeaderValue::from_static("https://example.com/path"),
            &["https://example.com".to_string()]
        ));
    }

    #[tokio::test]
    async fn test_index() {
        let app = init_app_router_with_config(test_config());

        let response = app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["status"], "ok");
        assert_eq!(body["service"], "keylo");
    }

    #[tokio::test]
    async fn metrics_endpoint_exposes_fixed_cardinality_prometheus_metrics() {
        let app = init_app_router_with_config(test_config());

        let health_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health_response.status(), StatusCode::OK);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/plain; version=0.0.4"));
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body = std::str::from_utf8(&body).unwrap();
        assert!(body.contains("keylo_http_requests_total 2"));
        assert!(body.contains("keylo_http_responses_total{status_class=\"2xx\"} 1"));
        assert!(body.contains("keylo_http_requests_in_flight 1"));
    }

    #[tokio::test]
    async fn oidc_discovery_advertises_only_supported_code_flow() {
        let app = init_app_router_with_config(test_config());
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/.well-known/openid-configuration")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            body["authorization_endpoint"],
            "http://127.0.0.1:2345/v1/oidc/authorize"
        );
        assert_eq!(
            body["code_challenge_methods_supported"],
            serde_json::json!(["S256"])
        );
        assert_eq!(
            body["userinfo_endpoint"],
            "http://127.0.0.1:2345/v1/oidc/userinfo"
        );
        assert_eq!(
            body["token_endpoint_auth_methods_supported"],
            serde_json::json!(["client_secret_basic", "client_secret_post"])
        );
        assert_eq!(
            body["response_modes_supported"],
            serde_json::json!(["query"])
        );
        assert_eq!(
            body["claims_supported"],
            serde_json::json!(["sub", "name", "email", "email_verified", "organization_id"])
        );
        assert_eq!(body["authorization_response_iss_parameter_supported"], true);
    }

    #[tokio::test]
    async fn readiness_fails_without_database_unless_fallback_is_explicit() {
        let app = init_app_router_with_config(test_config());

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error_code"], "database_not_configured");
        assert!(body["next_action"]
            .as_str()
            .unwrap()
            .contains("DATABASE_URL"));
    }

    #[tokio::test]
    async fn readiness_allows_disabled_database_when_fallback_is_explicit() {
        let mut config = test_config();
        config.allow_in_memory_fallback = true;
        config.redis_url = None;
        let app = init_app_router_with_config(config);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn in_memory_router_includes_service_token_route() {
        let app = init_app_router_with_config(test_config());

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/service/token")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"service_id":"","service_secret":"","audience":"admin-backend","scope":"read"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn public_router_does_not_mount_machine_workload_route() {
        let app = init_app_router_with_config(test_config());
        let response = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/machine/organizations/org-1/applications/app-1/probe")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn the_real_deal() {
        let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            axum::serve(listener, init_app_router_with_config(test_config()))
                .await
                .unwrap_or_default();
        });

        let client =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build_http();

        let response = client
            .request(
                Request::builder()
                    .uri(format!("http://127.0.0.1:{port}"))
                    .header("Host", "localhost")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["status"], "ok");
        assert_eq!(body["service"], "keylo");
    }

    #[tokio::test]
    async fn with_into_make_service_with_connect_info() {
        let mut app = init_app_router_with_config(test_config())
            .layer(MockConnectInfo(SocketAddr::from(([0, 0, 0, 0], 3001))))
            .into_service();

        let request = Request::builder().uri("/").body(Body::empty()).unwrap();
        let response = app.ready().await.unwrap().call(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
}
