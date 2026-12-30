//! PostgreSQL fixed-window HTTP regressions. Only these tests use a controlled security clock.

use super::*;
use sqlx::{postgres::PgPoolOptions, PgConnection};
use std::sync::atomic::{AtomicI64, Ordering};

// This is ten seconds into a UTC minute. Advancing by 60 seconds expires the entire window.
const INITIAL_TIME: i64 = 1_900_000_030;

pub(super) struct RateWindowClock(Arc<AtomicI64>);

impl RateWindowClock {
    fn new() -> Self {
        Self(Arc::new(AtomicI64::new(INITIAL_TIME)))
    }

    fn advance_window(&self) {
        self.0.fetch_add(60, Ordering::SeqCst);
    }

    pub(super) async fn pool(&self, database_url: &str) -> PgPool {
        let on_connect = self.0.clone();
        let on_acquire = self.0.clone();
        PgPoolOptions::new()
            .after_connect(move |connection, _| {
                let clock = on_connect.clone();
                Box::pin(async move { set_clock(connection, clock.load(Ordering::SeqCst)).await })
            })
            .before_acquire(move |connection, _| {
                let clock = on_acquire.clone();
                Box::pin(async move {
                    set_clock(connection, clock.load(Ordering::SeqCst)).await?;
                    Ok(true)
                })
            })
            .connect(database_url)
            .await
            .expect("The explicitly configured PostgreSQL test database must be reachable")
    }
}

// The PostgreSQL security store reads this session setting inside each transaction.
// Refresh it on every checkout so replacement connections observe the same clock.
async fn set_clock(connection: &mut PgConnection, time: i64) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT set_config('keylo.security_state_now', to_timestamp($1::double precision)::text, false)")
        .bind(time as f64)
        .execute(connection)
        .await?;
    Ok(())
}

type Bucket = (
    String,
    chrono::DateTime<chrono::Utc>,
    chrono::DateTime<chrono::Utc>,
    i64,
);

async fn buckets(context: &TestContext) -> Vec<Bucket> {
    sqlx::query_as(
        "SELECT key_logical_key, bucket_start, expires_at, \"count\"
         FROM public.security_rate_buckets WHERE key_namespace = $1
         ORDER BY bucket_start, key_logical_key",
    )
    .bind(&context.state.config.security_state_namespace)
    .fetch_all(&context.pool)
    .await
    .expect("Read the fixture's persisted rate windows")
}

#[tokio::test]
async fn expired_rate_limit_entries_allow_a_new_http_request() {
    let clock = RateWindowClock::new();
    let context = TestContext::with_clock(20, 30, 1, 1_000, Some(&clock)).await;
    let user = context
        .user("rate-window-expiry", Some(USER_PASSWORD))
        .await;

    assert_api_wrong_credentials(context.api_login(&user.username, WRONG_PASSWORD).await);
    assert_json_rate_limited(context.api_login(&user.username, USER_PASSWORD).await);
    let previous = buckets(&context).await;
    assert_eq!(previous.len(), 2);
    assert!(previous.iter().all(|(_, _, _, count)| *count == 2));

    clock.advance_window();
    let recovered = context.api_login(&user.username, USER_PASSWORD).await;
    assert_eq!(recovered.status_code(), StatusCode::OK);

    let current = buckets(&context).await;
    assert_eq!(current.len(), 4);
    assert_eq!(&current[..2], previous.as_slice());
    for (old, new) in previous.iter().zip(&current[2..]) {
        assert_eq!(old.0, new.0);
        assert_eq!(old.2, new.1);
        assert_eq!(new.3, 1);
    }
}

#[tokio::test]
async fn api_and_oidc_share_scoped_and_global_ip_rate_limits() {
    let clock = RateWindowClock::new();
    let scoped = TestContext::with_clock(20, 30, 2, 1_000, Some(&clock)).await;
    let scoped_user = scoped.user("scoped-rate", Some(USER_PASSWORD)).await;

    assert_api_wrong_credentials(
        scoped
            .api_login(&scoped_user.username, WRONG_PASSWORD)
            .await,
    );
    assert_oidc_retry(
        scoped
            .oidc_login(&scoped_user.username, WRONG_PASSWORD)
            .await,
        &scoped_user.username,
        WRONG_PASSWORD,
    );
    assert_json_rate_limited(
        scoped
            .oidc_login(&scoped_user.username, USER_PASSWORD)
            .await,
    );

    let global = TestContext::with_clock(20, 30, 100, 2, Some(&clock)).await;
    let first_username = format!("oidc-login-unknown-first-{}", global.suffix);
    let second_username = format!("oidc-login-unknown-second-{}", global.suffix);
    let third_user = global.user("global-rate-target", Some(USER_PASSWORD)).await;

    assert_api_wrong_credentials(global.api_login(&first_username, WRONG_PASSWORD).await);
    assert_oidc_retry(
        global.oidc_login(&second_username, WRONG_PASSWORD).await,
        &second_username,
        WRONG_PASSWORD,
    );
    assert_json_rate_limited(global.oidc_login(&third_user.username, USER_PASSWORD).await);
}

#[tokio::test]
async fn forwarded_headers_cannot_bypass_the_real_peer_ip_quota() {
    let clock = RateWindowClock::new();
    let context = TestContext::with_clock(20, 30, 100, 2, Some(&clock)).await;
    let first_username = format!("oidc-login-forwarded-first-{}", context.suffix);
    let second_username = format!("oidc-login-forwarded-second-{}", context.suffix);
    let target = context.user("forwarded-target", Some(USER_PASSWORD)).await;

    assert_api_wrong_credentials(context.api_login(&first_username, WRONG_PASSWORD).await);
    assert_oidc_retry(
        post_oidc_login_with_forwarded_for(
            &context.server,
            &context.oidc_client_id,
            &second_username,
            WRONG_PASSWORD,
            "203.0.113.41",
        )
        .await,
        &second_username,
        WRONG_PASSWORD,
    );
    assert_json_rate_limited(
        post_oidc_login_with_forwarded_for(
            &context.server,
            &context.oidc_client_id,
            &target.username,
            USER_PASSWORD,
            "192.0.2.99",
        )
        .await,
    );
    let rate_keys: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT key_logical_key FROM public.security_rate_buckets
         WHERE key_namespace = $1 AND key_family = 1",
    )
    .bind(&context.state.config.security_state_namespace)
    .fetch_all(&context.pool)
    .await
    .expect("Read the persisted fixture rate keys");
    assert!(rate_keys.iter().any(|key| key == "global:198.51.100.17"));
    assert!(!rate_keys.iter().any(|key| key == "global:203.0.113.41"));
    assert!(!rate_keys.iter().any(|key| key == "global:192.0.2.99"));
    let metrics = context.state.runtime_metrics.prometheus_text();
    assert!(metrics.contains("keylo_rate_limit_rejections_total 1"));
    assert!(!metrics.contains(&target.username));
    assert!(!metrics.contains("198.51.100.17"));

    let events: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT event_type, detail FROM audit_logs WHERE actor = $1 ORDER BY created_at",
    )
    .bind(&target.username)
    .fetch_all(&context.pool)
    .await
    .expect("OIDC rate-limit audit must persist");
    assert!(events
        .iter()
        .any(|(event, _)| event == "oidc.login.rate_limited.global"));
    for (_, detail) in events {
        let detail = detail.unwrap_or_default();
        assert!(!detail.contains(USER_PASSWORD));
        assert!(!detail.contains(WRONG_PASSWORD));
        assert!(!detail.contains("198.51.100.17"));
    }
}
