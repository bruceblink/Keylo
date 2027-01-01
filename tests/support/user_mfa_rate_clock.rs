//! Keep HTTP MFA tests inside a known PostgreSQL fixed-rate window.

use keylo::db;

// Ten seconds into a UTC minute, and well inside a 600-second window.
const NOW: i64 = 1_900_000_030;

/// SQLx passes this option to every connection, including replacement connections.
/// The security store reads the setting only for its own timestamp decisions.
pub(super) fn fixed_database_url(database_url: &str) -> String {
    let mut url =
        url::Url::parse(database_url).expect("TEST_DATABASE_URL must be a PostgreSQL URL");
    let now = chrono::DateTime::from_timestamp(NOW, 0)
        .expect("fixed test timestamp must be valid")
        .to_rfc3339();
    url.query_pairs_mut()
        .append_pair("options[keylo.security_state_now]", &now);
    url.to_string()
}

/// Check that all five requests used the same persisted account and source buckets.
pub(super) async fn check_account_window(database_url: &str, namespace: &str) {
    let pool = db::init_db_pool(database_url)
        .await
        .expect("test database must be reachable");
    let buckets: Vec<(String, i64, i64, i64)> = sqlx::query_as(
        "SELECT scope, extract(epoch FROM bucket_start)::bigint,
                extract(epoch FROM expires_at)::bigint, \"count\"
         FROM public.security_rate_buckets
         WHERE key_namespace = $1 AND key_logical_key LIKE 'mfa:%'
         ORDER BY scope, bucket_start",
    )
    .bind(namespace)
    .fetch_all(&pool)
    .await
    .expect("read persisted MFA rate buckets");
    let start = NOW - NOW.rem_euclid(60);
    assert_eq!(
        buckets,
        vec![
            ("principal".into(), start, start + 60, 5),
            ("source".into(), start, start + 60, 5),
        ]
    );
    pool.close().await;
}
