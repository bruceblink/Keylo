use keylo::db::{init_db_pool, run_migrations};
use sqlx::{postgres::PgPoolOptions, PgPool};
use url::Url;

async fn owner_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect to PostgreSQL test database");
    run_migrations(&pool)
        .await
        .expect("run PostgreSQL migrations");
    pool
}

fn runtime_database_url(owner_url: &str, role: &str, password: &str) -> String {
    let mut url = Url::parse(owner_url).expect("parse PostgreSQL test URL");
    url.set_username(role).expect("set runtime role");
    url.set_password(Some(password))
        .expect("set runtime password");
    url.to_string()
}

async fn expect_runtime_denied(database_url: &str, statement: &'static str) {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(database_url)
        .await
        .expect("connect with restricted runtime role");
    assert!(
        sqlx::query(statement).execute(&pool).await.is_err(),
        "restricted runtime role unexpectedly succeeded: {statement}"
    );
    pool.close().await;
}

async fn drop_role(owner: &PgPool, role: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "REVOKE ALL ON SCHEMA public FROM \"{role}\";
         REVOKE ALL ON TABLE public.security_rate_buckets, public.security_login_states,
             public.oauth_authorization_transactions,
             public.users, public._sqlx_migrations FROM \"{role}\";
         DROP ROLE IF EXISTS \"{role}\""
    )))
    .execute(owner)
    .await
    .expect("drop temporary runtime role");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL database; run in the K1.2 acceptance step"]
async fn security_state_runtime_role_has_minimal_dml_and_no_ddl_access() {
    let owner = owner_pool().await;
    let owner_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let role = format!("k1_runtime_{}", uuid::Uuid::new_v4().simple());
    let password = format!("K1Runtime{}", uuid::Uuid::new_v4().simple());
    let runtime_url = runtime_database_url(&owner_url, &role, &password);
    let create_role = format!(
        "CREATE ROLE \"{role}\" LOGIN PASSWORD '{password}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS"
    );

    let result = async {
        sqlx::raw_sql(sqlx::AssertSqlSafe(create_role))
            .execute(&owner)
            .await
            .expect("create restricted runtime role");
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "GRANT USAGE ON SCHEMA public TO \"{role}\";
             GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
               public.security_rate_buckets, public.security_login_states,
               public.oauth_authorization_transactions TO \"{role}\";
             REVOKE ALL ON TABLE public.users, public._sqlx_migrations FROM \"{role}\""
        )))
        .execute(&owner)
        .await
        .expect("grant only security-state DML");

        let runtime = PgPoolOptions::new()
            .max_connections(2)
            .connect(&runtime_url)
            .await
            .expect("connect as restricted runtime role");
        let identity: (String, bool, bool) = sqlx::query_as(
            "SELECT current_user, rolsuper, rolbypassrls
             FROM pg_roles WHERE rolname = current_user",
        )
        .fetch_one(&runtime)
        .await
        .expect("read restricted role identity");
        assert_eq!(identity, (role.clone(), false, false));

        for table in [
            "security_rate_buckets",
            "security_login_states",
            "oauth_authorization_transactions",
        ] {
            let privileges: (bool, bool, bool, bool, bool) = sqlx::query_as(
                "SELECT has_table_privilege(current_user, $1, 'SELECT'),
                        has_table_privilege(current_user, $1, 'INSERT'),
                        has_table_privilege(current_user, $1, 'UPDATE'),
                        has_table_privilege(current_user, $1, 'DELETE'),
                        has_table_privilege(current_user, $1, 'TRUNCATE')",
            )
            .bind(format!("public.{table}"))
            .fetch_one(&runtime)
            .await
            .expect("read security-state privileges");
            assert_eq!(privileges, (true, true, true, true, false));
        }

        // 使用一个事务验证两张表的 DML。事务回滚保证不留下测试状态。
        let mut transaction = runtime.begin().await.expect("begin runtime DML transaction");
        let rate_digest = [0xD1_u8; 32];
        let login_digest = [0xD2_u8; 32];
        let oauth_state = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO public.security_rate_buckets
             (scope, key_digest, bucket_start, \"count\", expires_at)
             VALUES ('source', $1, CURRENT_TIMESTAMP,
                     1, CURRENT_TIMESTAMP + INTERVAL '1 hour')",
        )
        .bind(rate_digest)
        .execute(&mut *transaction)
        .await
        .expect("runtime role can insert rate state");
        sqlx::query(
            "INSERT INTO public.security_login_states (key_digest, failed_count)
             VALUES ($1, 1)",
        )
        .bind(login_digest)
        .execute(&mut *transaction)
        .await
        .expect("runtime role can insert login state");
        sqlx::query(
            "UPDATE public.security_login_states
             SET failed_count = 2 WHERE key_digest = $1",
        )
        .bind(login_digest)
        .execute(&mut *transaction)
        .await
        .expect("runtime role can update login state");
        sqlx::query("DELETE FROM public.security_login_states WHERE key_digest = $1")
            .bind(login_digest)
            .execute(&mut *transaction)
            .await
            .expect("runtime role can delete login state");
        // 使用回滚事务验证 OAuth transaction 的完整 DML 权限，不留下测试状态。
        sqlx::query(
            "INSERT INTO public.oauth_authorization_transactions
             (state, transaction, expires_at)
             VALUES ($1, '{\"provider\":\"role-boundary\"}'::jsonb,
                     CURRENT_TIMESTAMP + INTERVAL '1 hour')",
        )
        .bind(&oauth_state)
        .execute(&mut *transaction)
        .await
        .expect("runtime role can insert OAuth transaction");
        sqlx::query(
            "UPDATE public.oauth_authorization_transactions
             SET transaction = '{\"updated\":true}'::jsonb
             WHERE state = $1",
        )
        .bind(&oauth_state)
        .execute(&mut *transaction)
        .await
        .expect("runtime role can update OAuth transaction");
        sqlx::query("DELETE FROM public.oauth_authorization_transactions WHERE state = $1")
            .bind(&oauth_state)
            .execute(&mut *transaction)
            .await
            .expect("runtime role can delete OAuth transaction");
        transaction.rollback().await.expect("rollback runtime DML probe");
        runtime.close().await;

        expect_runtime_denied(&runtime_url, "SELECT 1 FROM public.users LIMIT 0").await;
        expect_runtime_denied(
            &runtime_url,
            "INSERT INTO public._sqlx_migrations (version, description, installed_on, success, checksum, execution_time, installed_rank)
             VALUES (99999999999999, 'probe', CURRENT_TIMESTAMP, TRUE, decode('00', 'hex'), 0, 999999)",
        )
        .await;
        expect_runtime_denied(
            &runtime_url,
            "CREATE TABLE public.k1_runtime_role_denied (id INTEGER)",
        )
        .await;
        expect_runtime_denied(
            &runtime_url,
            "ALTER TABLE public.security_rate_buckets ADD COLUMN k1_runtime_role_denied INTEGER",
        )
        .await;
        expect_runtime_denied(
            &runtime_url,
            "TRUNCATE TABLE public.oauth_authorization_transactions",
        )
        .await;
        expect_runtime_denied(
            &runtime_url,
            "ALTER TABLE public.oauth_authorization_transactions ADD COLUMN k1_runtime_role_denied INTEGER",
        )
        .await;
    }
    .await;

    drop_role(&owner, &role).await;
    owner.close().await;
    result
}
