//! Prepare a restricted login on the isolated primary and verify it across promotion.

use keylo::{config::Config, db};
use serde_json::Value;
use sqlx::{postgres::PgPoolOptions, ConnectOptions, Connection, PgConnection, PgPool};
use url::Url;
use uuid::Uuid;

use super::process::{RuntimeConfig, ADMIN_PASSWORD};

pub struct RestrictedRole {
    role: String,
    application_name: String,
    ledger: Vec<Value>,
}

impl RestrictedRole {
    /// All schema and bootstrap writes use the owner connection before the process starts.
    pub async fn prepare(owner: &PgPool, config: &mut RuntimeConfig) -> Self {
        db::run_migrations(owner)
            .await
            .expect("migrate isolated primary");
        let seed = Config {
            enable_super_admin_bootstrap: true,
            super_admin_username: Some(config.username.clone()),
            super_admin_email: Some(format!("{}@example.test", config.username)),
            super_admin_password: Some(ADMIN_PASSWORD.to_owned()),
            admin_client_id: Some("t7-dual-process-machine".to_owned()),
            admin_client_secret: Some("T7DualProcessMachine#Acceptance123".to_owned()),
            ..super::console_config::configuration(
                "unused-test-credential",
                "http://localhost:5173",
            )
            .expect("create isolated seed configuration")
        };
        db::seed_default_clients(owner, &seed)
            .await
            .expect("seed synthetic clients");
        db::seed_super_admin_user(owner, &seed)
            .await
            .expect("seed synthetic administrator");

        let role = format!("keylo_t7_rt_{}", Uuid::new_v4().simple());
        let password = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        create_login(owner, &role, &password).await;
        db::grant_runtime_database_permissions(owner, &role)
            .await
            .expect("grant Keylo runtime permissions");

        let mut url = Url::parse(&config.database_url).expect("parse isolated database URL");
        url.set_username(&role).expect("set isolated runtime role");
        url.set_password(Some(&password))
            .expect("set isolated runtime password");
        config.database_url = url.into();
        config.runtime_only = true;
        Self {
            role,
            application_name: format!("keylo-t7-{}", config.run_id),
            ledger: ledger_snapshot(owner).await,
        }
    }

    /// Use a separate genuine login to check privileges; inspect the process's own sessions
    /// through the owner connection so the verifier cannot count itself as the application.
    pub async fn verify(&self, owner: &PgPool, config: &RuntimeConfig) {
        let runtime = PgPoolOptions::new()
            .max_connections(1)
            .connect(&config.database_url)
            .await
            .unwrap_or_else(|_| panic!("connect as isolated runtime login"));
        let identity: (bool, bool, bool, bool, bool, bool, bool, bool, bool) = sqlx::query_as(
            "SELECT session_user = $1 AND current_user = $1, r.rolcanlogin,
                    r.rolsuper, r.rolbypassrls, r.rolcreatedb, r.rolcreaterole,
                    r.rolinherit, r.rolreplication, d.datdba = r.oid
             FROM pg_roles r JOIN pg_database d ON d.datname = current_database()
             WHERE r.rolname = current_user",
        )
        .bind(&self.role)
        .fetch_one(&runtime)
        .await
        .expect("read runtime role flags");
        assert_eq!(
            identity,
            (true, true, false, false, false, false, false, false, false)
        );

        let can_write_ledger: bool = sqlx::query_scalar(
            "SELECT has_table_privilege(current_user, 'public._sqlx_migrations',
                                        'INSERT,UPDATE,DELETE,TRUNCATE')
                 OR (SELECT relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
                     FROM pg_class WHERE oid = 'public._sqlx_migrations'::regclass)",
        )
        .fetch_one(&runtime)
        .await
        .expect("check migration ledger privileges");
        assert!(
            !can_write_ledger,
            "runtime must not own or write the migration ledger"
        );
        let error =
            sqlx::query("UPDATE public._sqlx_migrations SET description = description WHERE false")
                .execute(&runtime)
                .await
                .expect_err("runtime must not update the migration ledger");
        assert_eq!(
            error
                .as_database_error()
                .and_then(|error| error.code())
                .as_deref(),
            Some("42501"),
            "migration ledger update must fail for lack of permission"
        );
        runtime.close().await;

        assert!(
            self.has_session(owner).await,
            "Keylo must connect as the restricted login"
        );
        self.verify_ledger(owner).await;
    }

    /// Identify the application process without counting the verifier's login.
    pub async fn has_session(&self, owner: &PgPool) -> bool {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
             WHERE application_name = $1 AND usename = $2 AND backend_type = 'client backend')",
        )
        .bind(&self.application_name)
        .bind(&self.role)
        .fetch_one(owner)
        .await
        .expect("inspect Keylo database sessions")
    }

    /// Compare the replicated ledger to its owner-prepared state.
    pub async fn verify_ledger(&self, owner: &PgPool) {
        assert_eq!(
            ledger_snapshot(owner).await,
            self.ledger,
            "migration ledger changed"
        );
    }
}

/// PostgreSQL quotes both values. Disable SQL logging and hide errors that could contain
/// the generated statement; the random password never enters a file or command argument.
async fn create_login(owner: &PgPool, role: &str, password: &str) {
    let options = owner
        .connect_options()
        .as_ref()
        .clone()
        .disable_statement_logging();
    let mut connection = PgConnection::connect_with(&options)
        .await
        .unwrap_or_else(|_| panic!("connect for isolated role provisioning"));
    let statement: String = sqlx::query_scalar(
        "SELECT format('CREATE ROLE %I LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION PASSWORD %L',
                       $1::text, $2::text)",
    )
    .bind(role)
    .bind(password)
    .fetch_one(&mut connection)
    .await
    .unwrap_or_else(|_| panic!("quote isolated role parameters"));
    sqlx::raw_sql(sqlx::AssertSqlSafe(statement))
        .execute(&mut connection)
        .await
        .unwrap_or_else(|_| panic!("create isolated restricted login"));
    connection
        .close()
        .await
        .expect("close role provisioning connection");
}

async fn ledger_snapshot(owner: &PgPool) -> Vec<Value> {
    sqlx::query_scalar("SELECT to_jsonb(m) FROM public._sqlx_migrations m ORDER BY version")
        .fetch_all(owner)
        .await
        .expect("read migration ledger fingerprint")
}
