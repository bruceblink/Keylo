//! Opt-in K1.1 baseline for the current Redis-backed rate API.
//! Run with scripts/check_k1_redis_rate_baseline.sh; no deployed service is needed.
use chrono::Utc;
use keylo::{config::Config, state::AppState};
use serde_json::Value;
use std::{sync::Arc, time::Duration};
use tokio::{sync::Barrier, task::JoinSet};
use uuid::Uuid;

fn isolated_state(url: &str, prefix: &str) -> Arc<AppState> {
    Arc::new(
        AppState::new(
            Config {
                environment: "production".into(),
                redis_url: Some(url.into()),
                redis_key_prefix: prefix.into(),
                mail_provider: "disabled".into(),
                ..Config::default()
            },
            None,
        )
        .expect("initialize isolated application state"),
    )
}

#[tokio::test]
#[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
async fn rate07_shared_bucket_and_command_failure_baseline() {
    let port = std::env::var("KEYLO_K1_TEST_REDIS_PORT")
        .expect("isolated Redis port required")
        .parse::<u16>()
        .expect("valid loopback port");
    assert_ne!(port, 0);
    let password =
        std::env::var("KEYLO_K1_TEST_REDIS_PASSWORD").expect("synthetic Redis password required");
    assert!(password.len() == 48 && password.bytes().all(|b| b.is_ascii_hexdigit()));
    let url = format!("redis://:{password}@127.0.0.1:{port}/");
    let prefix = format!("keylo-k1-baseline-{}", Uuid::new_v4());
    let client = redis::Client::open(url.as_str()).expect("loopback Redis URL");
    let mut observer = tokio::time::timeout(
        Duration::from_secs(5),
        client.get_multiplexed_async_connection(),
    )
    .await
    .expect("bounded observer connection")
    .expect("isolated Redis connection");

    let vectors: Value = serde_json::from_str(include_str!(
        "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
    ))
    .expect("frozen fixture JSON");
    let vector = vectors["cases"]
        .as_array()
        .expect("fixture vectors")
        .iter()
        .find(|v| v["id"] == "RATE-07")
        .expect("RATE-07 fixture");
    let parallel = &vector["parallel"];
    assert_eq!(parallel["instances"], 2);
    assert_eq!(parallel["requests"], 5);
    let principal = parallel["key"].as_str().expect("fixture principal");
    let window = parallel["window"].as_i64().expect("fixture window");
    let limit =
        u32::try_from(parallel["limit"].as_u64().expect("fixture limit")).expect("limit fits u32");
    assert_eq!(window, 60);
    assert_eq!(limit, 2);

    let states = [isolated_state(&url, &prefix), isolated_state(&url, &prefix)];

    // The old public API uses wall time, not the fixture's injected timestamp.
    // Start away from a bucket boundary, and fail if it moves during observation.
    let remaining = window - Utc::now().timestamp().rem_euclid(window);
    if remaining < 20 {
        tokio::time::sleep(Duration::from_secs((remaining + 1) as u64)).await;
    }
    let bucket = Utc::now().timestamp().div_euclid(window);
    let key = format!("{prefix}:auth:rate:{principal}:{bucket}");
    let fault_principal = "invalid-counter";
    let fault_key = format!("{prefix}:auth:rate:{fault_principal}:{bucket}");

    tokio::time::timeout(Duration::from_secs(12), async {
        let initial: Option<i64> = redis::cmd("GET")
            .arg(&key)
            .query_async(&mut observer)
            .await
            .expect("read fresh counter");
        assert_eq!(initial, None);

        // Independent AppState instances (and Redis clients), not clones of one state.
        // All five tasks start from one barrier and contend for the same Redis key.
        let barrier = Arc::new(Barrier::new(6));
        let mut tasks = JoinSet::new();
        for i in 0..5 {
            let state = Arc::clone(&states[i % 2]);
            let barrier = Arc::clone(&barrier);
            let principal = principal.to_owned();
            tasks.spawn(async move {
                barrier.wait().await;
                state.allow_auth_request(&principal, window, limit).await
            });
        }
        barrier.wait().await;
        let mut allowed = 0;
        let mut denied = 0;
        while let Some(result) = tasks.join_next().await {
            if result.expect("rate request task") {
                allowed += 1;
            } else {
                denied += 1;
            }
        }
        let count: i64 = redis::cmd("GET")
            .arg(&key)
            .query_async(&mut observer)
            .await
            .expect("read final counter");
        let ttl: i64 = redis::cmd("TTL")
            .arg(&key)
            .query_async(&mut observer)
            .await
            .expect("read counter TTL");
        assert_eq!(vector["expect"]["allowed"], allowed);
        // Count denied responses; the legacy bool does not distinguish
        // exhaustion from backend unavailability.
        assert_eq!(vector["expect"]["exhausted"], denied);
        assert_eq!(vector["expect"]["final_count"], count);
        assert!((1..=window).contains(&ttl), "invalid counter TTL: {ttl}");

        // A non-integer value makes INCR fail. Verify no quota is granted and the
        // stored value survives. We do not infer that EXPIRE had no side effect.
        redis::cmd("SET")
            .arg(&fault_key)
            .arg("not-a-counter")
            .arg("EX")
            .arg(window)
            .query_async::<()>(&mut observer)
            .await
            .expect("seed synthetic command fault");
        for state in &states {
            assert!(!state.allow_auth_request(fault_principal, window, limit).await);
        }
        let fault_value: String = redis::cmd("GET")
            .arg(&fault_key)
            .query_async(&mut observer)
            .await
            .expect("read fault value");
        assert_eq!(fault_value, "not-a-counter");
        assert_eq!(Utc::now().timestamp().div_euclid(window), bucket, "bucket changed");
        println!("RATE-07 baseline: allowed={allowed} denied={denied} final_count={count} ttl={ttl}; malformed counter denied by both states");
    })
    .await
    .expect("bounded shared-bucket observation");
}
