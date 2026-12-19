//! Opt-in K1.1 baseline for the current Redis-backed rate and lockout APIs.
//! Run with scripts/check_k1_redis_rate_baseline.sh; no deployed service is needed.
use chrono::Utc;
use keylo::{config::Config, state::AppState};
use serde_json::Value;
use std::{sync::Arc, time::Duration};
use tokio::{sync::Barrier, task::JoinSet};
use uuid::Uuid;

#[path = "support/redis_reply_relay.rs"]
mod redis_reply_relay;
use redis_reply_relay::{withhold_reply, Exchange};

fn isolated_state(url: &str, prefix: &str) -> Arc<AppState> {
    Arc::new(
        AppState::new(
            Config {
                environment: "production".into(),
                redis_url: Some(url.into()),
                redis_key_prefix: prefix.into(),
                oauth_state_backend: "auto".to_string(),
                mail_provider: "disabled".into(),
                ..Config::default()
            },
            None,
        )
        .expect("initialize isolated application state"),
    )
}

fn isolated_redis_url() -> String {
    let port = std::env::var("KEYLO_K1_TEST_REDIS_PORT")
        .expect("isolated Redis port required")
        .parse::<u16>()
        .expect("valid loopback port");
    assert_ne!(port, 0);
    let password =
        std::env::var("KEYLO_K1_TEST_REDIS_PASSWORD").expect("synthetic Redis password required");
    assert!(password.len() == 48 && password.bytes().all(|b| b.is_ascii_hexdigit()));
    format!("redis://:{password}@127.0.0.1:{port}/")
}

async fn isolated_observer(url: &str) -> redis::aio::MultiplexedConnection {
    let client = redis::Client::open(url).expect("loopback Redis URL");
    tokio::time::timeout(
        Duration::from_secs(5),
        client.get_multiplexed_async_connection(),
    )
    .await
    .expect("bounded observer connection")
    .expect("isolated Redis connection")
}

#[tokio::test]
#[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
async fn rate07_shared_bucket_and_command_failure_baseline() {
    let url = isolated_redis_url();
    let prefix = format!("keylo-k1-baseline-{}", Uuid::new_v4());
    let mut observer = isolated_observer(&url).await;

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

#[tokio::test]
#[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
async fn rate03_pair_exhaustion_baseline() {
    let url = isolated_redis_url();
    let prefix = format!("keylo-k1-rate03-{}", Uuid::new_v4());
    let state = isolated_state(&url, &prefix);
    let mut observer = isolated_observer(&url).await;

    let vectors: Value = serde_json::from_str(include_str!(
        "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
    ))
    .expect("frozen fixture JSON");
    let vector = vectors["cases"]
        .as_array()
        .expect("fixture vectors")
        .iter()
        .find(|v| v["id"] == "RATE-03")
        .expect("RATE-03 fixture");
    let step = &vector["steps"][0];
    assert_eq!(step["op"], "consume_pair");
    assert_eq!(step["expect"]["outcome"], "Exhausted");
    let window = step["window"].as_i64().expect("fixture window");
    assert_eq!(window, 60);
    let a = step["a"]["key"].as_str().expect("fixture account key");
    let b = step["b"]["key"].as_str().expect("fixture source key");
    assert_ne!(a, b);
    let limit_a = u32::try_from(step["a"]["limit"].as_u64().expect("fixture account limit"))
        .expect("account limit fits u32");
    let limit_b = u32::try_from(step["b"]["limit"].as_u64().expect("fixture source limit"))
        .expect("source limit fits u32");
    let fixture_bucket = step["time"]
        .as_i64()
        .expect("fixture time")
        .div_euclid(window);
    let fixture_key_a = format!("{a}@{fixture_bucket}");
    let fixture_key_b = format!("{b}@{fixture_bucket}");
    let initial_a = vector["initial"]["counts"][fixture_key_a.as_str()]
        .as_i64()
        .expect("fixture account count");
    let initial_b = vector["initial"]["counts"][fixture_key_b.as_str()]
        .as_i64()
        .expect("fixture source count");

    // The current API uses wall time rather than the fixture's fixed timestamp.
    // A bool denial does not expose the target typed outcome or HTTP status.
    let remaining = window - Utc::now().timestamp().rem_euclid(window);
    if remaining < 20 {
        tokio::time::sleep(Duration::from_secs((remaining + 1) as u64)).await;
    }
    let bucket = Utc::now().timestamp().div_euclid(window);
    let key_a = format!("{prefix}:auth:rate:{a}:{bucket}");
    let key_b = format!("{prefix}:auth:rate:{b}:{bucket}");

    tokio::time::timeout(Duration::from_secs(12), async {
        for (key, count) in [(&key_a, initial_a), (&key_b, initial_b)] {
            redis::cmd("SET")
                .arg(key)
                .arg(count)
                .arg("EX")
                .arg(window)
                .query_async::<()>(&mut observer)
                .await
                .expect("seed isolated fixture count");
        }
        let allowed = state
            .allow_auth_request_pair(a, limit_a, b, limit_b, window)
            .await;
        assert!(!allowed);
        let count_a: i64 = redis::cmd("GET")
            .arg(&key_a)
            .query_async(&mut observer)
            .await
            .expect("read final account counter");
        let count_b: i64 = redis::cmd("GET")
            .arg(&key_b)
            .query_async(&mut observer)
            .await
            .expect("read final source counter");
        assert_eq!(step["expect"]["count_a"], count_a);
        assert_eq!(step["expect"]["count_b"], count_b);
        for key in [&key_a, &key_b] {
            let ttl: i64 = redis::cmd("TTL")
                .arg(key)
                .query_async(&mut observer)
                .await
                .expect("read rate counter TTL");
            assert!((1..=window).contains(&ttl), "invalid counter TTL: {ttl}");
        }
        assert_eq!(
            Utc::now().timestamp().div_euclid(window),
            bucket,
            "bucket changed"
        );
        println!("RATE-03 baseline: allowed={allowed} count_a={count_a} count_b={count_b}");
    })
    .await
    .expect("bounded paired-quota observation");
}

#[tokio::test]
#[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
async fn rate02_independent_keys_baseline() {
    let url = isolated_redis_url();
    let prefix = format!("keylo-k1-rate02-{}", Uuid::new_v4());
    let state = isolated_state(&url, &prefix);
    let mut observer = isolated_observer(&url).await;
    let vectors: Value = serde_json::from_str(include_str!(
        "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
    ))
    .expect("frozen fixture JSON");
    let vector = vectors["cases"]
        .as_array()
        .expect("fixture vectors")
        .iter()
        .find(|v| v["id"] == "RATE-02")
        .expect("RATE-02 fixture");
    let steps = vector["steps"].as_array().expect("fixture steps");
    assert_eq!(steps.len(), 2);
    let fresh = &steps[0];
    let exhausted = &steps[1];
    assert_eq!(fresh["op"], "consume");
    assert_eq!(exhausted["op"], "consume");
    assert_eq!(fresh["expect"]["outcome"], "Allowed");
    assert_eq!(exhausted["expect"]["outcome"], "Exhausted");
    let a = exhausted["key"].as_str().expect("exhausted principal");
    let b = fresh["key"].as_str().expect("fresh principal");
    assert_ne!(a, b);
    let window = fresh["window"].as_i64().expect("fixture window");
    assert_eq!(window, 60);
    assert_eq!(exhausted["window"], window);
    let limit =
        u32::try_from(fresh["limit"].as_u64().expect("fixture limit")).expect("limit fits u32");
    assert_eq!(exhausted["limit"], limit);
    let fixture_time = fresh["time"].as_i64().expect("fixture timestamp");
    assert_eq!(exhausted["time"], fixture_time);
    let fixture_bucket = fixture_time.div_euclid(window);
    assert_eq!(fresh["expect"]["bucket"], fixture_bucket);
    assert_eq!(exhausted["expect"]["bucket"], fixture_bucket);
    let seed_key = format!("{a}@{fixture_bucket}");
    let initial_a = vector["initial"]["counts"][seed_key.as_str()]
        .as_i64()
        .expect("exhausted counter seed");

    // Translate fixture bucket identity to the current wall-clock bucket.
    // This is not the fixed-time target adapter; keep the observation in one bucket.
    let remaining = window - Utc::now().timestamp().rem_euclid(window);
    if remaining < 20 {
        tokio::time::sleep(Duration::from_secs((remaining + 1) as u64)).await;
    }
    let bucket = Utc::now().timestamp().div_euclid(window);
    let key_for = |principal: &str, bucket: i64| format!("{prefix}:auth:rate:{principal}:{bucket}");
    let key_a = key_for(a, bucket);
    let key_b = key_for(b, bucket);

    tokio::time::timeout(Duration::from_secs(12), async {
        redis::cmd("SET")
            .arg(&key_a)
            .arg(initial_a)
            .arg("EX")
            .arg(window)
            .query_async::<()>(&mut observer)
            .await
            .expect("seed exhausted counter");
        let before_b: Option<i64> = redis::cmd("GET")
            .arg(&key_b)
            .query_async(&mut observer)
            .await
            .expect("fresh principal initially absent");
        assert_eq!(before_b, None);

        let fresh_allowed = state.allow_auth_request(b, window, limit).await;
        assert!(fresh_allowed);
        let count_after_fresh: i64 = redis::cmd("GET")
            .arg(&key_b)
            .query_async(&mut observer)
            .await
            .expect("read fresh counter");
        let a_after_fresh: i64 = redis::cmd("GET")
            .arg(&key_a)
            .query_async(&mut observer)
            .await
            .expect("read untouched exhausted counter");
        assert_eq!(fresh["expect"]["count"], count_after_fresh);
        assert_eq!(a_after_fresh, initial_a);

        let exhausted_allowed = state.allow_auth_request(a, window, limit).await;
        assert!(!exhausted_allowed);
        let final_a: i64 = redis::cmd("GET")
            .arg(&key_a)
            .query_async(&mut observer)
            .await
            .expect("read final exhausted counter");
        let final_b: i64 = redis::cmd("GET")
            .arg(&key_b)
            .query_async(&mut observer)
            .await
            .expect("read unchanged fresh counter");
        assert_eq!(exhausted["expect"]["count"], final_a);
        assert_eq!(final_b, count_after_fresh);

        for key in [&key_a, &key_b] {
            let ttl: i64 = redis::cmd("TTL")
                .arg(key)
                .query_async(&mut observer)
                .await
                .expect("read counter TTL");
            assert!((1..=window).contains(&ttl), "invalid counter TTL: {ttl}");
        }
        // With a unique prefix the adjacent keys must stay absent.
        for principal in [a, b] {
            for neighbor in [bucket - 1, bucket + 1] {
                let exists: bool = redis::cmd("EXISTS")
                    .arg(key_for(principal, neighbor))
                    .query_async(&mut observer)
                    .await
                    .expect("inspect adjacent bucket");
                assert!(!exists, "unexpected neighboring bucket write");
            }
        }
        assert_eq!(Utc::now().timestamp().div_euclid(window), bucket, "bucket changed");
        println!("RATE-02 baseline: fresh_allowed={fresh_allowed} exhausted_allowed={exhausted_allowed} count_a={final_a} count_b={final_b}; adjacent buckets absent");
    })
    .await
    .expect("bounded independent-quota observation");
}

#[tokio::test]
#[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
async fn rate01_bucket_rollover_baseline() {
    let url = isolated_redis_url();
    let prefix = format!("keylo-k1-rate01-{}", Uuid::new_v4());
    let state = isolated_state(&url, &prefix);
    let mut observer = isolated_observer(&url).await;
    let vectors: Value = serde_json::from_str(include_str!(
        "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
    ))
    .expect("frozen fixture JSON");
    let vector = vectors["cases"]
        .as_array()
        .expect("fixture vectors")
        .iter()
        .find(|v| v["id"] == "RATE-01")
        .expect("RATE-01 fixture");
    let steps = vector["steps"].as_array().expect("fixture steps");
    assert_eq!(steps.len(), 4);
    let principal = steps[0]["key"].as_str().expect("fixture principal");
    let window = steps[0]["window"].as_i64().expect("fixture window");
    assert_eq!(window, 60);
    let limit =
        u32::try_from(steps[0]["limit"].as_u64().expect("fixture limit")).expect("limit fits u32");
    assert_eq!(limit, 2);
    let fixture_bucket = steps[0]["expect"]["bucket"]
        .as_i64()
        .expect("fixture bucket");
    for (i, step) in steps.iter().enumerate() {
        assert_eq!(step["op"], "consume");
        assert_eq!(step["key"], principal);
        assert_eq!(step["window"], window);
        assert_eq!(step["limit"], limit);
        let synthetic_bucket = step["time"]
            .as_i64()
            .expect("fixture time")
            .div_euclid(window);
        assert_eq!(step["expect"]["bucket"], synthetic_bucket);
        assert_eq!(synthetic_bucket, fixture_bucket + i64::from(i == 3));
        assert_eq!(
            step["expect"]["outcome"],
            if i == 2 { "Exhausted" } else { "Allowed" }
        );
    }

    // Keep the fixture window and limit, but group the first three calls near
    // a real wall-clock boundary. Do not substitute a synthetic runtime clock.
    // At most one window of alignment/crossing wait, plus command deadlines.
    tokio::time::timeout(Duration::from_secs(85), async {
        let remaining = window - Utc::now().timestamp().rem_euclid(window);
        let target_remaining = 15;
        let align_seconds = if remaining > target_remaining {
            remaining - target_remaining
        } else if remaining < 10 {
            remaining + window - target_remaining
        } else {
            0
        };
        if align_seconds > 0 {
            tokio::time::sleep(Duration::from_secs(align_seconds as u64)).await;
        }
        let start = Utc::now().timestamp();
        let old_bucket = start.div_euclid(window);
        let remaining = window - start.rem_euclid(window);
        assert!((8..=20).contains(&remaining), "missed safe boundary window");
        let key_for = |bucket: i64| format!("{prefix}:auth:rate:{principal}:{bucket}");
        let old_key = key_for(old_bucket);
        let new_key = key_for(old_bucket + 1);

        let old_count = tokio::time::timeout(Duration::from_secs(6), async {
            let initial: Option<i64> = redis::cmd("GET")
                .arg(&old_key)
                .query_async(&mut observer)
                .await
                .expect("initial bucket counter");
            assert_eq!(initial, None);
            for (i, step) in steps.iter().take(3).enumerate() {
                let allowed = state.allow_auth_request(principal, window, limit).await;
                assert_eq!(allowed, i < 2);
                let count: i64 = redis::cmd("GET")
                    .arg(&old_key)
                    .query_async(&mut observer)
                    .await
                    .expect("read current bucket counter");
                assert_eq!(step["expect"]["count"], count);
                assert_eq!(Utc::now().timestamp().div_euclid(window), old_bucket, "bucket changed early");
            }
            let before_next: Option<i64> = redis::cmd("GET")
                .arg(&new_key)
                .query_async(&mut observer)
                .await
                .expect("check next bucket before rollover");
            assert_eq!(before_next, None);
            steps[2]["expect"]["count"].as_i64().expect("fixture final old count")
        })
        .await
        .expect("bounded same-bucket observation");

        // Wait until the next actual bucket, with a one-second margin.
        let now = Utc::now().timestamp();
        assert_eq!(now.div_euclid(window), old_bucket, "unexpected rollover before wait");
        let remaining = window - now.rem_euclid(window);
        tokio::time::sleep(Duration::from_secs((remaining + 1) as u64)).await;
        assert_eq!(Utc::now().timestamp().div_euclid(window), old_bucket + 1, "missed adjacent bucket");

        tokio::time::timeout(Duration::from_secs(6), async {
            let allowed = state.allow_auth_request(principal, window, limit).await;
            assert!(allowed);
            let new_count: i64 = redis::cmd("GET")
                .arg(&new_key)
                .query_async(&mut observer)
                .await
                .expect("new bucket counter");
            let retained_old: i64 = redis::cmd("GET")
                .arg(&old_key)
                .query_async(&mut observer)
                .await
                .expect("retained old bucket counter");
            assert_eq!(steps[3]["expect"]["count"], new_count);
            assert_eq!(retained_old, old_count);
            for key in [&old_key, &new_key] {
                let ttl: i64 = redis::cmd("TTL")
                    .arg(key)
                    .query_async(&mut observer)
                    .await
                    .expect("bucket TTL");
                assert!((1..=window).contains(&ttl), "invalid bucket TTL: {ttl}");
            }
            assert_eq!(Utc::now().timestamp().div_euclid(window), old_bucket + 1, "next bucket changed");
            println!("RATE-01 baseline: within_bucket=allowed,allowed,denied old_count={retained_old} next_allowed={allowed} next_count={new_count}; adjacent rollover observed");
        })
        .await
        .expect("bounded next-bucket observation");
    })
    .await
    .expect("bounded real wall-clock rollover");
}

#[tokio::test]
#[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
async fn rate04_service_sequential_rejection_baseline() {
    use axum::{
        body::{to_bytes, Body},
        extract::ConnectInfo,
        http::{header::CONTENT_TYPE, Request},
    };
    use sha2::{Digest, Sha256};
    use std::net::SocketAddr;
    use tower::ServiceExt;

    let vectors: Value = serde_json::from_str(include_str!(
        "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
    ))
    .expect("frozen fixture JSON");
    let vector = vectors["cases"]
        .as_array()
        .expect("fixture vectors")
        .iter()
        .find(|v| v["id"] == "RATE-04")
        .expect("RATE-04 fixture");
    let step = &vector["steps"][0];
    assert_eq!(step["op"], "consume_sequential");
    assert_eq!(step["expect"]["outcome"], "Exhausted");
    let window = step["window"].as_i64().expect("fixture window");
    assert_eq!(window, 60);
    let source = step["a"]["key"].as_str().expect("fixture source");
    let service = step["b"]["key"].as_str().expect("fixture scoped principal");
    let limit_a = u32::try_from(step["a"]["limit"].as_u64().expect("fixture source limit"))
        .expect("source limit fits u32");
    let limit_b = u32::try_from(step["b"]["limit"].as_u64().expect("fixture scoped limit"))
        .expect("scoped limit fits u32");
    let fixture_bucket = step["time"]
        .as_i64()
        .expect("fixture time")
        .div_euclid(window);
    assert_eq!(step["expect"]["bucket"], fixture_bucket);
    let fixture_key_a = format!("{source}@{fixture_bucket}");
    let fixture_key_b = format!("{service}@{fixture_bucket}");
    let initial_a = vector["initial"]["counts"][fixture_key_a.as_str()]
        .as_i64()
        .expect("fixture source count");
    let initial_b = vector["initial"]["counts"][fixture_key_b.as_str()]
        .as_i64()
        .expect("fixture scoped count");
    let expected_http = u16::try_from(step["expect"]["http"].as_u64().expect("fixture HTTP"))
        .expect("HTTP status fits u16");

    let url = isolated_redis_url();
    let prefix = format!("keylo-k1-rate04-{}", Uuid::new_v4());
    let mut observer = isolated_observer(&url).await;
    let state = AppState::new(
        Config {
            environment: "production".into(),
            redis_url: Some(url),
            redis_key_prefix: prefix.clone(),
            oauth_state_backend: "auto".to_string(),
            mail_provider: "disabled".into(),
            trust_proxy_headers: false,
            auth_rate_limit_window_seconds: window,
            auth_global_rate_limit_max_requests: limit_a,
            auth_rate_limit_max_requests: limit_b,
            ..Config::default()
        },
        None,
    )
    .expect("initialize isolated service state");
    // Map abstract source-A to a reserved documentation IP and account-A to a
    // synthetic service identifier. Use actual route and handler key derivation.
    assert_eq!(source, "source-A");
    let peer: SocketAddr = "192.0.2.10:12345".parse().expect("synthetic peer");
    let ip_hash = hex::encode(Sha256::digest(peer.ip().to_string().as_bytes()));
    let service_hash = hex::encode(Sha256::digest(service.as_bytes()));
    let app = keylo::routes::service::service_public_routes().with_state(state);
    let request = Request::builder()
        .method("POST")
        .uri("/v1/service/token")
        .header(CONTENT_TYPE, "application/json")
        .extension(ConnectInfo(peer))
        .body(Body::from(
            serde_json::json!({
                "service_id": service,
                "service_secret": "synthetic-never-used-secret"
            })
            .to_string(),
        ))
        .expect("synthetic service token request");

    // The legacy runtime uses wall time, so hold one actual bucket rather
    // than replacing the fixture's synthetic time with a production clock hook.
    let remaining = window - Utc::now().timestamp().rem_euclid(window);
    if remaining < 20 {
        tokio::time::sleep(Duration::from_secs((remaining + 1) as u64)).await;
    }
    let bucket = Utc::now().timestamp().div_euclid(window);
    let key_a = format!("{prefix}:auth:rate:service-token:ip:{ip_hash}:{bucket}");
    let key_b =
        format!("{prefix}:auth:rate:service-token:ip:{ip_hash}:service:{service_hash}:{bucket}");

    tokio::time::timeout(Duration::from_secs(12), async {
        for (key, count) in [(&key_a, initial_a), (&key_b, initial_b)] {
            redis::cmd("SET")
                .arg(key)
                .arg(count)
                .arg("EX")
                .arg(window)
                .query_async::<()>(&mut observer)
                .await
                .expect("seed isolated sequential quota");
        }
        let response = app.oneshot(request).await.expect("service route response");
        let status = response.status().as_u16();
        assert_eq!(status, expected_http);
        let bytes = to_bytes(response.into_body(), 4096)
            .await
            .expect("bounded error response body");
        let body: Value = serde_json::from_slice(&bytes).expect("JSON error response");
        assert_eq!(body["error"], "too_many_requests");
        assert!(body.get("access_token").is_none(), "rejected request returned credentials");

        let count_a: i64 = redis::cmd("GET")
            .arg(&key_a)
            .query_async(&mut observer)
            .await
            .expect("read exhausted global counter");
        let count_b: i64 = redis::cmd("GET")
            .arg(&key_b)
            .query_async(&mut observer)
            .await
            .expect("read untouched scoped counter");
        assert_eq!(step["expect"]["count_a"], count_a);
        assert_eq!(step["expect"]["count_b"], count_b);
        assert_eq!(count_b, initial_b, "scoped quota must not be consumed");
        for key in [&key_a, &key_b] {
            let ttl: i64 = redis::cmd("TTL")
                .arg(key)
                .query_async(&mut observer)
                .await
                .expect("read sequential quota TTL");
            assert!((1..=window).contains(&ttl), "invalid counter TTL: {ttl}");
        }
        assert_eq!(Utc::now().timestamp().div_euclid(window), bucket, "bucket changed");
        println!("RATE-04 baseline: service_http={status} count_a={count_a} count_b={count_b}; no access token returned");
    })
    .await
    .expect("bounded sequential-service observation");
}

#[tokio::test]
#[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
async fn rate09_introspection_http_compatibility_baseline() {
    use axum::{
        body::{to_bytes, Body},
        extract::ConnectInfo,
        http::{header::CONTENT_TYPE, Request},
    };
    use keylo::models::Claims;
    use std::net::SocketAddr;
    use tower::ServiceExt;

    let vectors: Value = serde_json::from_str(include_str!(
        "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
    ))
    .expect("frozen fixture JSON");
    let vector = vectors["cases"]
        .as_array()
        .expect("fixture vectors")
        .iter()
        .find(|v| v["id"] == "RATE-09")
        .expect("RATE-09 fixture");
    let allowed = &vector["steps"][0];
    let exhausted = &vector["steps"][1];
    assert_eq!(allowed["expect"]["outcome"], "Allowed");
    assert_eq!(exhausted["expect"]["outcome"], "Exhausted");
    assert_eq!(allowed["key"], "introspect:source-A");
    assert_eq!(exhausted["key"], allowed["key"]);
    let window = allowed["window"].as_i64().expect("fixture window");
    assert_eq!(window, 60);
    assert_eq!(allowed["limit"], 60);
    assert_eq!(exhausted["limit"], allowed["limit"]);
    assert_eq!(exhausted["window"], window);
    let fixture_bucket = allowed["time"]
        .as_i64()
        .expect("fixture time")
        .div_euclid(window);
    let fixture_key = format!("introspect:source-A@{fixture_bucket}");
    let initial = vector["initial"]["counts"][fixture_key.as_str()]
        .as_i64()
        .expect("fixture seed");

    let url = isolated_redis_url();
    let prefix = format!("keylo-k1-rate09-{}", Uuid::new_v4());
    let mut observer = isolated_observer(&url).await;
    let state = AppState::new(
        Config {
            environment: "production".into(),
            redis_url: Some(url),
            redis_key_prefix: prefix.clone(),
            oauth_state_backend: "auto".to_string(),
            mail_provider: "disabled".into(),
            trust_proxy_headers: false,
            ..Config::default()
        },
        None,
    )
    .expect("initialize isolated introspection state");

    // Mint a valid synthetic subject token locally; an invalid token would
    // return inactive even when rate limiting was inadvertently bypassed.
    let now = Utc::now().timestamp();
    let subject = "client:rate09-synthetic";
    let token = state
        .jwt_keys
        .sign_token(&Claims {
            sub: subject.into(),
            uid: None,
            principal_id: None,
            principal_type: None,
            organization_id: None,
            tenant_id: None,
            customer_support_grant_id: None,
            iss: state.config.jwt_issuer.clone(),
            aud: state.config.jwt_audiences[0].clone(),
            scope: vec!["read".into()],
            role: vec![],
            token_type: "access".into(),
            password_change_required: false,
            exp: now + 300,
            iat: now,
            jti: Uuid::new_v4().to_string(),
        })
        .expect("sign synthetic token");
    assert_eq!(
        state
            .jwt_keys
            .decode_token(&token)
            .expect("valid synthetic token")
            .sub,
        subject
    );
    // Test the actual route and handler, without the startup authorization
    // middleware, whose separate database-backed tests remain unchanged.
    let app = keylo::routes::auth::service_integration_routes().with_state(state);
    let peer: SocketAddr = "192.0.2.20:12345".parse().expect("synthetic peer");
    let fault_peer: SocketAddr = "192.0.2.21:12345".parse().expect("synthetic fault peer");
    let request = |peer: SocketAddr| {
        Request::builder()
            .method("POST")
            .uri("/v1/auth/introspect")
            .header(CONTENT_TYPE, "application/json")
            .extension(ConnectInfo(peer))
            .body(Body::from(serde_json::json!({"token": &token}).to_string()))
            .expect("synthetic introspection request")
    };

    let remaining = window - Utc::now().timestamp().rem_euclid(window);
    if remaining < 20 {
        tokio::time::sleep(Duration::from_secs((remaining + 1) as u64)).await;
    }
    let bucket = Utc::now().timestamp().div_euclid(window);
    let key = format!("{prefix}:auth:rate:introspect:{}:{bucket}", peer.ip());
    let fault_key = format!("{prefix}:auth:rate:introspect:{}:{bucket}", fault_peer.ip());
    let malformed = "not-an-integer";

    tokio::time::timeout(Duration::from_secs(12), async {
        redis::cmd("SET")
            .arg(&key)
            .arg(initial)
            .arg("EX")
            .arg(window)
            .query_async::<()>(&mut observer)
            .await
            .expect("seed isolated introspection quota");
        redis::cmd("SET")
            .arg(&fault_key)
            .arg(malformed)
            .arg("EX")
            .arg(window)
            .query_async::<()>(&mut observer)
            .await
            .expect("seed isolated Redis command fault");
        for (step, expected_active) in [(allowed, true), (exhausted, false)] {
            let response = app.clone().oneshot(request(peer)).await.expect("route response");
            assert_eq!(response.status().as_u16(), 200);
            if !expected_active {
                assert_eq!(vector["legacy_http_contract"]["exhausted"]["http"], response.status().as_u16());
            }
            let bytes = to_bytes(response.into_body(), 4096).await.expect("bounded response body");
            let body: Value = serde_json::from_slice(&bytes).expect("JSON response");
            assert_eq!(body["active"], expected_active);
            if expected_active {
                assert_eq!(body["sub"], subject);
            } else {
                assert_eq!(body, serde_json::json!({"active": vector["legacy_http_contract"]["exhausted"]["active"]}));
            }
            let count: i64 = redis::cmd("GET")
                .arg(&key)
                .query_async(&mut observer)
                .await
                .expect("read introspection quota");
            assert_eq!(step["expect"]["count"], count);
        }

        let response = app.oneshot(request(fault_peer)).await.expect("fault route response");
        let contract = &vector["legacy_http_contract"]["unavailable"];
        assert_eq!(contract["http"], response.status().as_u16());
        let bytes = to_bytes(response.into_body(), 4096).await.expect("bounded fault response");
        let body: Value = serde_json::from_slice(&bytes).expect("JSON fault response");
        assert_eq!(body, serde_json::json!({"active": contract["active"]}));
        let retained: String = redis::cmd("GET")
            .arg(&fault_key)
            .query_async(&mut observer)
            .await
            .expect("read malformed counter");
        assert_eq!(retained, malformed);
        let final_count: i64 = redis::cmd("GET")
            .arg(&key)
            .query_async(&mut observer)
            .await
            .expect("read unaffected original counter");
        assert_eq!(exhausted["expect"]["count"], final_count);
        let ttl: i64 = redis::cmd("TTL")
            .arg(&key)
            .query_async(&mut observer)
            .await
            .expect("read introspection TTL");
        assert!((1..=window).contains(&ttl), "invalid counter TTL: {ttl}");
        assert_eq!(Utc::now().timestamp().div_euclid(window), bucket, "bucket changed");
        println!("RATE-09 baseline: allowed_http=200 active=true count=60; exhausted_http=200 active=false count={final_count}; malformed_counter_http=200 active=false; subject fields absent from inactive responses");
    })
    .await
    .expect("bounded introspection observation");
}

#[tokio::test]
#[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
async fn rate06_pair_command_failure_baseline() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
    ))
    .expect("frozen fixture JSON");
    let vector = vectors["cases"]
        .as_array()
        .expect("fixture vectors")
        .iter()
        .find(|v| v["id"] == "RATE-06")
        .expect("RATE-06 fixture");
    let steps = vector["steps"].as_array().expect("fixture steps");
    assert_eq!(steps.len(), 2);
    let rollback = &steps[0];
    let unknown = &steps[1];
    assert_eq!(rollback["op"], "consume_pair");
    assert_eq!(rollback["fault"], "confirmed_rollback");
    assert_eq!(unknown["fault"], "commit_ack_lost");
    assert_eq!(unknown["expect"]["no_compensating_decrement"], true);
    assert_eq!(rollback["expect"]["outcome"], "Unavailable");
    assert_eq!(unknown["expect"]["outcome"], "Unavailable");

    let window = rollback["window"].as_i64().expect("fixture window");
    assert_eq!(window, 60);
    assert_eq!(rollback["a"], unknown["a"]);
    assert_eq!(rollback["b"], unknown["b"]);
    let a = rollback["a"]["key"].as_str().expect("fixture account");
    let b = rollback["b"]["key"].as_str().expect("fixture source");
    assert_ne!(a, b);
    let limit_a = u32::try_from(rollback["a"]["limit"].as_u64().expect("account limit"))
        .expect("account limit fits u32");
    let limit_b = u32::try_from(rollback["b"]["limit"].as_u64().expect("source limit"))
        .expect("source limit fits u32");
    let fixture_bucket = rollback["time"]
        .as_i64()
        .expect("fixture time")
        .div_euclid(window);
    let seed_a = vector["initial"]["counts"][format!("{a}@{fixture_bucket}").as_str()]
        .as_i64()
        .expect("fixture account count");
    let seed_b = vector["initial"]["counts"][format!("{b}@{fixture_bucket}").as_str()]
        .as_i64()
        .expect("fixture source count");
    assert_eq!((seed_a, seed_b), (0, 0));

    // These are real Redis command faults in the legacy sequential pair,
    // not the target PostgreSQL confirmed rollback or lost COMMIT ACK.
    let url = isolated_redis_url();
    let mut observer = isolated_observer(&url).await;
    let prefixes = [
        format!("keylo-k1-rate06-first-{}", Uuid::new_v4()),
        format!("keylo-k1-rate06-second-{}", Uuid::new_v4()),
    ];
    let first_state = isolated_state(&url, &prefixes[0]);
    let second_state = isolated_state(&url, &prefixes[1]);

    // Two cases use separate prefixes and the same wall-clock bucket.
    let remaining = window - Utc::now().timestamp().rem_euclid(window);
    if remaining < 25 {
        tokio::time::sleep(Duration::from_secs((remaining + 1) as u64)).await;
    }
    let bucket = Utc::now().timestamp().div_euclid(window);
    let keys = prefixes.map(|prefix| {
        [
            format!("{prefix}:auth:rate:{a}:{bucket}"),
            format!("{prefix}:auth:rate:{b}:{bucket}"),
        ]
    });
    let malformed = "not-an-integer";

    tokio::time::timeout(Duration::from_secs(18), async {
        for (key, value) in [
            (&keys[0][0], malformed.to_owned()),
            (&keys[0][1], seed_b.to_string()),
            (&keys[1][0], seed_a.to_string()),
            (&keys[1][1], malformed.to_owned()),
        ] {
            redis::cmd("SET")
                .arg(key)
                .arg(value)
                .arg("EX")
                .arg(window)
                .query_async::<()>(&mut observer)
                .await
                .expect("seed isolated command-failure case");
        }

        let first_allowed = first_state.allow_auth_request_pair(a, limit_a, b, limit_b, window).await;
        assert!(!first_allowed);
        let first_a: String = redis::cmd("GET").arg(&keys[0][0]).query_async(&mut observer).await.expect("read malformed first counter");
        let first_b: i64 = redis::cmd("GET").arg(&keys[0][1]).query_async(&mut observer).await.expect("read untouched second counter");
        assert_eq!(first_a, malformed);
        assert_eq!(first_b, seed_b);

        let second_allowed = second_state.allow_auth_request_pair(a, limit_a, b, limit_b, window).await;
        assert!(!second_allowed);
        let second_a: i64 = redis::cmd("GET").arg(&keys[1][0]).query_async(&mut observer).await.expect("read retained first consumption");
        let second_b: String = redis::cmd("GET").arg(&keys[1][1]).query_async(&mut observer).await.expect("read malformed second counter");
        assert_eq!(second_a, seed_a + 1, "the first confirmed increment must not be compensated");
        assert_eq!(second_b, malformed);

        // Repair only the malformed synthetic second counter. A new explicit
        // request must continue from the previously retained consumption.
        redis::cmd("SET")
            .arg(&keys[1][1])
            .arg(seed_b)
            .arg("EX")
            .arg(window)
            .query_async::<()>(&mut observer)
            .await
            .expect("repair synthetic second counter");
        let recovered = second_state.allow_auth_request_pair(a, limit_a, b, limit_b, window).await;
        assert!(recovered);
        let recovered_a: i64 = redis::cmd("GET").arg(&keys[1][0]).query_async(&mut observer).await.expect("read first counter after recovery");
        let recovered_b: i64 = redis::cmd("GET").arg(&keys[1][1]).query_async(&mut observer).await.expect("read second counter after recovery");
        assert_eq!((recovered_a, recovered_b), (seed_a + 2, seed_b + 1));
        for pair in &keys {
            for key in pair {
                let ttl: i64 = redis::cmd("TTL").arg(key).query_async(&mut observer).await.expect("read paired counter TTL");
                assert!((1..=window).contains(&ttl), "invalid counter TTL: {ttl}");
            }
        }
        assert_eq!(Utc::now().timestamp().div_euclid(window), bucket, "bucket changed");
        println!("RATE-06 baseline: first_fault_allowed={first_allowed} second_untouched={first_b}; second_fault_allowed={second_allowed} first_retained={second_a}; recovered={recovered} recovered_counts={recovered_a}/{recovered_b}");
    })
    .await
    .expect("bounded paired-command-failure observation");
}

#[tokio::test]
#[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
async fn rate05_connection_stall_before_write_baseline() {
    use axum::{
        body::{to_bytes, Body},
        extract::ConnectInfo,
        http::{header::CONTENT_TYPE, Request},
    };
    use sha2::{Digest, Sha256};
    use std::net::SocketAddr;
    use tokio::{
        io::copy_bidirectional,
        net::{TcpListener, TcpStream},
        sync::oneshot,
        time::Instant,
    };
    use tower::ServiceExt;

    let vectors: Value = serde_json::from_str(include_str!(
        "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
    ))
    .expect("frozen fixture JSON");
    let vector = vectors["cases"]
        .as_array()
        .expect("fixture vectors")
        .iter()
        .find(|v| v["id"] == "RATE-05")
        .expect("RATE-05 fixture");
    let step = &vector["steps"][0];
    assert_eq!(step["op"], "consume");
    assert_eq!(step["key"], "source-A");
    assert_eq!(step["fault"], "unavailable_before_write");
    assert_eq!(step["expect"]["outcome"], "Unavailable");
    assert_eq!(step["expect"]["http"], 503);
    assert_eq!(step["expect"]["count"], 0);
    assert_eq!(step["expect"]["credential_issued"], false);
    assert!(vector["initial"]["counts"]
        .as_object()
        .expect("fixture initial counts")
        .is_empty());
    let window = step["window"].as_i64().expect("fixture window");
    assert_eq!(window, 60);
    let limit = u32::try_from(step["limit"].as_u64().expect("fixture limit"))
        .expect("fixture limit fits u32");

    let url = isolated_redis_url();
    let prefix = format!("keylo-k1-rate05-{}", Uuid::new_v4());
    let mut observer = isolated_observer(&url).await;
    let backend_port = std::env::var("KEYLO_K1_TEST_REDIS_PORT")
        .expect("isolated Redis port required")
        .parse::<u16>()
        .expect("valid loopback port");
    let backend = SocketAddr::from(([127, 0, 0, 1], backend_port));
    let password =
        std::env::var("KEYLO_K1_TEST_REDIS_PASSWORD").expect("synthetic Redis password required");

    // Accept the first TCP connection but never forward or answer it. The
    // isolated real backend cannot receive a write from that connection.
    // After the failure has been observed, relay the next explicit request.
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind loopback fault listener");
    let proxy_port = listener.local_addr().expect("proxy address").port();
    let (accepted_tx, accepted_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let (relayed_tx, relayed_rx) = oneshot::channel();
    let mut proxy_tasks = JoinSet::new();
    proxy_tasks.spawn(async move {
        let (stalled, _) = listener.accept().await.expect("accept stalled connection");
        accepted_tx.send(()).expect("report stalled connection");
        release_rx.await.expect("release stalled connection");
        drop(stalled);
        let (mut inbound, _) = listener.accept().await.expect("accept recovery connection");
        let mut outbound = TcpStream::connect(backend)
            .await
            .expect("connect isolated Redis");
        relayed_tx.send(()).expect("report recovery relay");
        copy_bidirectional(&mut inbound, &mut outbound).await
    });

    let state = AppState::new(
        Config {
            environment: "production".into(),
            redis_url: Some(format!("redis://:{password}@127.0.0.1:{proxy_port}/")),
            redis_key_prefix: prefix.clone(),
            oauth_state_backend: "auto".to_string(),
            mail_provider: "disabled".into(),
            trust_proxy_headers: false,
            auth_rate_limit_window_seconds: window,
            auth_global_rate_limit_max_requests: limit,
            auth_rate_limit_max_requests: limit,
            ..Config::default()
        },
        None,
    )
    .expect("initialize isolated service state");
    let peer: SocketAddr = "192.0.2.30:12345".parse().expect("synthetic peer");
    let service = "rate05-synthetic";
    let ip_hash = hex::encode(Sha256::digest(peer.ip().to_string().as_bytes()));
    let service_hash = hex::encode(Sha256::digest(service.as_bytes()));
    let principal = format!("service-token:ip:{ip_hash}");
    let app = keylo::routes::service::service_public_routes().with_state(state.clone());
    let request = Request::builder()
        .method("POST")
        .uri("/v1/service/token")
        .header(CONTENT_TYPE, "application/json")
        .extension(ConnectInfo(peer))
        .body(Body::from(
            serde_json::json!({
                "service_id": service,
                "service_secret": "synthetic-never-used-secret"
            })
            .to_string(),
        ))
        .expect("synthetic token request");

    let remaining = window - Utc::now().timestamp().rem_euclid(window);
    if remaining < 25 {
        tokio::time::sleep(Duration::from_secs((remaining + 1) as u64)).await;
    }
    let bucket = Utc::now().timestamp().div_euclid(window);
    let global = format!("{prefix}:auth:rate:{principal}:{bucket}");
    let scoped = format!("{prefix}:auth:rate:{principal}:service:{service_hash}:{bucket}");

    tokio::time::timeout(Duration::from_secs(18), async {
        for key in [&global, &scoped] {
            let initial: Option<i64> = redis::cmd("GET").arg(key).query_async(&mut observer).await.expect("read fresh quota");
            assert_eq!(initial, None);
        }
        let started = Instant::now();
        let response = tokio::time::timeout(Duration::from_secs(8), app.oneshot(request))
            .await
            .expect("bounded stalled route response")
            .expect("service token route response");
        let elapsed = started.elapsed();
        accepted_rx.await.expect("connection actually accepted by fault listener");
        // Locked redis 1.2.0 defaults to a one-second connection timeout.
        // That inner deadline can fire before Keylo's three-second cap.
        // The accepted, unanswered socket proves the injected stall; the
        // lower bound excludes an immediate rejection, not the outer cap.
        assert!(elapsed >= Duration::from_millis(750), "request returned before the expected connection timeout: {elapsed:?}");
        let status = response.status().as_u16();
        assert_eq!(status, 429, "legacy HTTP contract, not target 503");
        let bytes = to_bytes(response.into_body(), 4096).await.expect("bounded error body");
        let body: Value = serde_json::from_slice(&bytes).expect("JSON error response");
        assert_eq!(body["error"], "too_many_requests");
        assert!(body.get("access_token").is_none());
        assert!(body.get("refresh_token").is_none());

        for key in [&global, &scoped] {
            let count: Option<i64> = redis::cmd("GET").arg(key).query_async(&mut observer).await.expect("read quota after pre-write fault");
            assert_eq!(count, None, "stalled request unexpectedly wrote quota");
        }

        // Same application state and same quota key, with a fresh request
        // after enabling the relay. This tests storage recovery, not a
        // successful service credential exchange (no DB or real credential).
        release_tx.send(()).expect("enable recovery relay");
        let recovered = state.allow_auth_request(&principal, window, limit).await;
        relayed_rx.await.expect("recovery connection forwarded to Redis");
        assert!(recovered);
        let count: i64 = redis::cmd("GET").arg(&global).query_async(&mut observer).await.expect("read recovered global count");
        assert_eq!(count, 1);
        let untouched: Option<i64> = redis::cmd("GET").arg(&scoped).query_async(&mut observer).await.expect("read untouched scoped counter");
        assert_eq!(untouched, None);
        let ttl: i64 = redis::cmd("TTL").arg(&global).query_async(&mut observer).await.expect("read recovered counter TTL");
        assert!((1..=window).contains(&ttl), "invalid recovery TTL: {ttl}");
        assert_eq!(Utc::now().timestamp().div_euclid(window), bucket, "bucket changed");
        println!("RATE-05 baseline: stalled_http={status} elapsed_ms={}; global_absent=true scoped_absent=true no_credentials=true; recovered={recovered} count={count}", elapsed.as_millis());
    })
    .await
    .expect("bounded pre-write fault and recovery observation");
    // JoinSet also aborts on assertion/panic; no listener survives this test.
    proxy_tasks.shutdown().await;
}

#[tokio::test]
#[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
async fn rate08_configuration_and_overflow_baseline() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
    ))
    .expect("frozen fixture JSON");
    let vector = vectors["cases"]
        .as_array()
        .expect("fixture vectors")
        .iter()
        .find(|v| v["id"] == "RATE-08")
        .expect("RATE-08 fixture");
    let steps = vector["steps"].as_array().expect("fixture steps");
    assert_eq!(steps.len(), 3);
    let zero_window = &steps[0];
    let zero_limit = &steps[1];
    let overflow = &steps[2];
    for step in steps {
        assert_eq!(step["op"], "consume");
        assert_eq!(step["expect"]["outcome"], "Unavailable");
        assert_eq!(step["expect"]["http"], 503);
        assert_eq!(step["expect"]["no_write"], true);
    }
    let invalid_window = zero_window["window"].as_i64().expect("fixture zero window");
    assert_eq!(invalid_window, 0);
    let invalid_limit = u32::try_from(zero_limit["limit"].as_u64().expect("fixture zero limit"))
        .expect("fixture limit fits u32");
    assert_eq!(invalid_limit, 0);
    let window = overflow["window"].as_i64().expect("fixture valid window");
    assert_eq!(window, 60);
    assert_eq!(zero_limit["window"], window);
    let limit = u32::try_from(overflow["limit"].as_u64().expect("fixture valid limit"))
        .expect("fixture limit fits u32");
    assert_eq!(zero_window["limit"], limit);
    let fixture_principal = overflow["key"]
        .as_str()
        .expect("fixture overflow principal");
    let fixture_bucket = overflow["time"]
        .as_i64()
        .expect("fixture time")
        .div_euclid(window);
    let fixture_key = format!("{fixture_principal}@{fixture_bucket}");
    let seed = vector["initial"]["counts"][fixture_key.as_str()]
        .as_str()
        .expect("fixture exact i64 string")
        .parse::<i64>()
        .expect("fixture count fits i64");
    assert_eq!(seed, i64::MAX);

    // Check the actual common startup validation, not merely a test-local
    // predicate. Use synthetic values and assert the specific diagnostics;
    // unrelated environment configuration is outside this observation.
    let base_config = Config {
        environment: "development".into(),
        allow_in_memory_fallback: true,
        auth_rate_limit_window_seconds: window,
        auth_rate_limit_max_requests: limit,
        auth_global_rate_limit_max_requests: limit,
        ..Config::default()
    };
    let window_error = "AUTH_RATE_LIMIT_WINDOW_SECONDS must be greater than 0";
    let scoped_error = "AUTH_RATE_LIMIT_MAX_REQUESTS must be greater than 0";
    let global_error = "AUTH_GLOBAL_RATE_LIMIT_MAX_REQUESTS must be greater than 0";
    let positive_errors = base_config
        .validate_for_in_memory_startup()
        .err()
        .unwrap_or_default();
    for message in [window_error, scoped_error, global_error] {
        assert!(
            !positive_errors.contains(message),
            "valid quota setting rejected"
        );
    }
    let invalid_configs = [
        (
            Config {
                auth_rate_limit_window_seconds: invalid_window,
                ..base_config.clone()
            },
            window_error,
        ),
        (
            Config {
                auth_rate_limit_max_requests: invalid_limit,
                ..base_config.clone()
            },
            scoped_error,
        ),
        (
            Config {
                auth_global_rate_limit_max_requests: invalid_limit,
                ..base_config
            },
            global_error,
        ),
    ];
    for (config, expected) in invalid_configs {
        for errors in [
            config.validate_for_in_memory_startup(),
            config.validate_for_database_startup(),
            config.validate_for_setup_initialization(),
        ] {
            let diagnostic =
                errors.expect_err("invalid rate setting must not pass startup validation");
            assert!(
                diagnostic.contains(expected),
                "missing quota diagnostic: {expected}"
            );
        }
    }

    let url = isolated_redis_url();
    let prefix = format!("keylo-k1-rate08-{}", Uuid::new_v4());
    let mut observer = isolated_observer(&url).await;
    let state = isolated_state(&url, &prefix);
    let invalid_window_principal = format!(
        "{}-zero-window",
        zero_window["key"].as_str().expect("fixture principal")
    );
    let invalid_limit_principal = format!(
        "{}-zero-limit",
        zero_limit["key"].as_str().expect("fixture principal")
    );

    // These direct calls intentionally bypass startup validation with
    // synthetic parameters. They characterize the old storage API, not
    // permission to use invalid settings in a deployed service.
    let zero_window_allowed = tokio::time::timeout(
        Duration::from_secs(8),
        state.allow_auth_request(&invalid_window_principal, invalid_window, limit),
    )
    .await
    .expect("bounded zero-window observation");
    assert!(
        zero_window_allowed,
        "legacy direct API clamps window to one second"
    );
    // Do not race the one-second TTL to assert presence after the response.
    // A true result here requires acknowledged INCR/EXPIRE; the exact
    // post-response count and TTL are not independently observed.

    let remaining = window - Utc::now().timestamp().rem_euclid(window);
    if remaining < 25 {
        tokio::time::sleep(Duration::from_secs((remaining + 1) as u64)).await;
    }
    let bucket = Utc::now().timestamp().div_euclid(window);
    let zero_key = format!("{prefix}:auth:rate:{invalid_limit_principal}:{bucket}");
    let overflow_key = format!("{prefix}:auth:rate:{fixture_principal}:{bucket}");

    tokio::time::timeout(Duration::from_secs(18), async {
        let initial: Option<i64> = redis::cmd("GET").arg(&zero_key).query_async(&mut observer).await.expect("read fresh zero-limit key");
        assert_eq!(initial, None);
        let zero_limit_allowed = state.allow_auth_request(&invalid_limit_principal, window, invalid_limit).await;
        assert!(!zero_limit_allowed);
        let zero_count: i64 = redis::cmd("GET").arg(&zero_key).query_async(&mut observer).await.expect("read zero-limit counter");
        assert_eq!(zero_count, 1, "legacy zero-limit denial still consumes a count");

        // A maximum signed 64-bit value without TTL creates a real Redis
        // overflow on INCR. The non-transactional EXPIRE may still succeed.
        redis::cmd("SET").arg(&overflow_key).arg(seed).query_async::<()>(&mut observer).await.expect("seed exact overflow counter");
        let initial_ttl: i64 = redis::cmd("TTL").arg(&overflow_key).query_async(&mut observer).await.expect("read initial overflow TTL");
        assert_eq!(initial_ttl, -1);
        let overflow_allowed = state.allow_auth_request(fixture_principal, window, limit).await;
        assert!(!overflow_allowed);
        let retained: i64 = redis::cmd("GET").arg(&overflow_key).query_async(&mut observer).await.expect("read overflow value");
        assert_eq!(retained, seed);
        let repaired_ttl: i64 = redis::cmd("TTL").arg(&overflow_key).query_async(&mut observer).await.expect("read repaired overflow TTL");
        assert!((1..=window).contains(&repaired_ttl), "overflow command still repairs TTL");
        let zero_ttl: i64 = redis::cmd("TTL").arg(&zero_key).query_async(&mut observer).await.expect("read zero-limit TTL");
        assert!((1..=window).contains(&zero_ttl), "invalid zero-limit TTL");

        redis::cmd("SET").arg(&overflow_key).arg(0_i64).arg("EX").arg(window).query_async::<()>(&mut observer).await.expect("repair synthetic overflow counter");
        let recovered = state.allow_auth_request(fixture_principal, window, limit).await;
        assert!(recovered);
        let recovered_count: i64 = redis::cmd("GET").arg(&overflow_key).query_async(&mut observer).await.expect("read recovered counter");
        assert_eq!(recovered_count, 1);
        let final_zero: i64 = redis::cmd("GET").arg(&zero_key).query_async(&mut observer).await.expect("read independent zero-limit counter");
        assert_eq!(final_zero, zero_count);
        assert_eq!(Utc::now().timestamp().div_euclid(window), bucket, "bucket changed");
        println!("RATE-08 baseline: startup_zero_values_rejected=true; direct_zero_window_allowed={zero_window_allowed}; zero_limit_allowed={zero_limit_allowed} zero_count={zero_count}; overflow_allowed={overflow_allowed} retained={retained} repaired_ttl={repaired_ttl}; recovered={recovered} count={recovered_count}");
    })
    .await
    .expect("bounded configuration and overflow observation");
}

#[tokio::test]
#[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
async fn lock01_shared_threshold_and_real_expiry_baseline() {
    let url = isolated_redis_url();
    let prefix = format!("keylo-k1-lock-baseline-{}", Uuid::new_v4());
    let mut observer = isolated_observer(&url).await;
    let states = [isolated_state(&url, &prefix), isolated_state(&url, &prefix)];
    let vectors: Value = serde_json::from_str(include_str!(
        "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
    ))
    .expect("frozen fixture JSON");
    let vector = vectors["cases"]
        .as_array()
        .expect("fixture vectors")
        .iter()
        .find(|v| v["id"] == "LOCK-01")
        .expect("LOCK-01 fixture");
    let steps = vector["steps"].as_array().expect("LOCK-01 steps");
    assert_eq!(steps.len(), 5);
    let principal = steps[0]["key"].as_str().expect("fixture principal");
    let threshold = u32::try_from(steps[0]["threshold"].as_u64().expect("threshold"))
        .expect("threshold fits u32");
    let ttl = steps[0]["ttl"].as_i64().expect("lockout TTL");
    let first_count = steps[0]["expect"]["failure_count"]
        .as_i64()
        .expect("first count");
    let gap = steps[1]["time"].as_u64().expect("second timestamp")
        - steps[0]["time"].as_u64().expect("first timestamp");
    assert_eq!((threshold, ttl, first_count, gap), (2, 30, 1, 10));
    assert_eq!(vector["initial"]["failure_count"], 0);
    assert_eq!(steps[1]["expect"]["failure_count"], 0);
    assert_eq!(steps[2]["expect"]["outcome"], "Locked");
    assert_eq!(steps[3]["expect"]["outcome"], "Unlocked");
    assert_eq!(steps[4]["expect"]["failure_count"], first_count);
    let fail_key = format!("{prefix}:auth:fail:{principal}");
    let lock_key = format!("{prefix}:auth:lock:{principal}");

    tokio::time::timeout(Duration::from_secs(60), async {
        let initial: (Option<i64>, Option<i64>) = redis::cmd("MGET")
            .arg(&fail_key)
            .arg(&lock_key)
            .query_async(&mut observer)
            .await
            .expect("read fresh lockout keys");
        assert_eq!(initial, (None, None));
        assert_eq!(states[0].is_login_locked(principal).await, Ok(false));
        states[0]
            .record_login_failure(principal, threshold, ttl)
            .await
            .expect("record first failure on instance A");
        let first: (Option<i64>, Option<i64>, i64) = redis::pipe()
            .cmd("GET").arg(&fail_key)
            .cmd("GET").arg(&lock_key)
            .cmd("TTL").arg(&fail_key)
            .query_async(&mut observer)
            .await
            .expect("observe first failure and expiry");
        assert_eq!((first.0, first.1), (Some(first_count), None));
        assert!((1..=ttl).contains(&first.2));
        assert_eq!(states[1].is_login_locked(principal).await, Ok(false));

        // Preserve the fixture's relative ten-second gap, but use actual wall time.
        tokio::time::sleep(Duration::from_secs(gap)).await;
        let before = Utc::now().timestamp();
        states[1]
            .record_login_failure(principal, threshold, ttl)
            .await
            .expect("record threshold failure on independent instance B");
        let after = Utc::now().timestamp();
        let locked: (Option<i64>, i64, i64) = redis::pipe()
            .cmd("GET").arg(&fail_key)
            .cmd("GET").arg(&lock_key)
            .cmd("TTL").arg(&lock_key)
            .query_async(&mut observer)
            .await
            .expect("observe retired counter, lock marker and expiry");
        assert_eq!(locked.0, None);
        assert!((before + ttl..=after + ttl).contains(&locked.1));
        assert!((1..=ttl).contains(&locked.2));
        assert_eq!(states[0].is_login_locked(principal).await, Ok(true));
        assert_eq!(states[1].is_login_locked(principal).await, Ok(true));

        // Do not shorten the TTL or rewrite the marker. Wait for real Redis expiry.
        // Physical expiry may follow the second-resolution marker deadline by <1 s.
        let expired = tokio::time::timeout(Duration::from_secs((ttl + 5) as u64), async {
            loop {
                let present: bool = redis::cmd("EXISTS")
                    .arg(&lock_key)
                    .query_async(&mut observer)
                    .await
                    .expect("poll physical lock expiry");
                if !present {
                    break Utc::now().timestamp();
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await
        .expect("lock expires within the fixture TTL plus scheduling margin");
        assert!(expired >= locked.1);
        assert_eq!(states[0].is_login_locked(principal).await, Ok(false));
        assert_eq!(states[1].is_login_locked(principal).await, Ok(false));

        states[0]
            .record_login_failure(principal, threshold, ttl)
            .await
            .expect("start a fresh failure window after expiry");
        let recovered: (Option<i64>, Option<i64>, i64) = redis::pipe()
            .cmd("GET").arg(&fail_key)
            .cmd("GET").arg(&lock_key)
            .cmd("TTL").arg(&fail_key)
            .query_async(&mut observer)
            .await
            .expect("observe fresh failure window");
        assert_eq!((recovered.0, recovered.1), (Some(first_count), None));
        assert!((1..=ttl).contains(&recovered.2));
        assert_eq!(states[1].is_login_locked(principal).await, Ok(false));
        println!(
            "LOCK-01 baseline threshold={threshold} first_count={} first_ttl={} lock_ttl={} physical_expiry_observed=true recovery_count={} recovery_ttl={}",
            first.0.unwrap(), first.2, locked.2, recovered.0.unwrap(), recovered.2
        );
    })
    .await
    .expect("bounded real lockout lifecycle");
}

#[tokio::test]
#[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
async fn lock02_sliding_failure_expiry_baseline() {
    let url = isolated_redis_url();
    let prefix = format!("keylo-k1-lock-baseline-{}", Uuid::new_v4());
    let mut observer = isolated_observer(&url).await;
    let states = [isolated_state(&url, &prefix), isolated_state(&url, &prefix)];
    let vectors: Value = serde_json::from_str(include_str!(
        "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
    ))
    .expect("frozen fixture JSON");
    let vector = vectors["cases"]
        .as_array()
        .expect("fixture vectors")
        .iter()
        .find(|v| v["id"] == "LOCK-02")
        .expect("LOCK-02 fixture");
    let steps = vector["steps"].as_array().expect("LOCK-02 steps");
    assert_eq!(steps.len(), 2);
    let principal = steps[0]["key"].as_str().expect("fixture principal");
    let threshold = u32::try_from(steps[0]["threshold"].as_u64().expect("threshold"))
        .expect("threshold fits u32");
    let ttl = steps[0]["ttl"].as_i64().expect("failure TTL");
    let initial_count = vector["initial"]["failure_count"]
        .as_i64()
        .expect("initial count");
    let renewed_count = steps[0]["expect"]["failure_count"]
        .as_i64()
        .expect("renewed count");
    let fresh_count = steps[1]["expect"]["failure_count"]
        .as_i64()
        .expect("fresh count");
    let remaining = vector["initial"]["failures_expire_at"]
        .as_i64()
        .expect("initial deadline")
        - steps[0]["time"].as_i64().expect("first timestamp");
    assert_eq!(
        (
            threshold,
            ttl,
            initial_count,
            renewed_count,
            fresh_count,
            remaining
        ),
        (3, 30, 1, 2, 1, 1)
    );
    assert_eq!(steps[0]["expect"]["outcome"], "Recorded");
    assert_eq!(steps[1]["expect"]["outcome"], "Recorded");
    assert_eq!(steps[0]["expect"]["failures_expire_at"], steps[1]["time"]);
    assert_eq!(
        steps[1]["expect"]["failures_expire_at"].as_i64().unwrap()
            - steps[1]["time"].as_i64().unwrap(),
        ttl
    );
    let fail_key = format!("{prefix}:auth:fail:{principal}");
    let lock_key = format!("{prefix}:auth:lock:{principal}");

    async fn redis_time_ms(conn: &mut redis::aio::MultiplexedConnection) -> i64 {
        let (secs, micros): (i64, i64) = redis::cmd("TIME")
            .query_async(conn)
            .await
            .expect("observe Redis server time");
        secs * 1000 + micros / 1000
    }

    tokio::time::timeout(Duration::from_secs(50), async {
        let initial: (Option<i64>, Option<i64>) = redis::cmd("MGET")
            .arg(&fail_key)
            .arg(&lock_key)
            .query_async(&mut observer)
            .await
            .expect("read fresh lockout keys");
        assert_eq!(initial, (None, None));

        // The frozen clock has one second left. Seed a five-second real TTL
        // to avoid a scheduler race; observe a strictly longer renewed TTL.
        // No production clock or deadline is altered.
        let seed_ttl_ms = (remaining + 4) * 1000;
        let _: () = redis::cmd("SET")
            .arg(&fail_key)
            .arg(initial_count)
            .arg("PX")
            .arg(seed_ttl_ms)
            .query_async(&mut observer)
            .await
            .expect("seed below-threshold failure counter with short TTL");
        let seeded: (i64, i64, Option<i64>) = redis::pipe()
            .cmd("PTTL").arg(&fail_key)
            .cmd("PEXPIRETIME").arg(&fail_key)
            .cmd("GET").arg(&lock_key)
            .query_async(&mut observer)
            .await
            .expect("observe original expiry");
        assert!((1..=seed_ttl_ms).contains(&seeded.0));
        assert!(seeded.1 > 0);
        assert_eq!(seeded.2, None);
        let renewed_before = redis_time_ms(&mut observer).await;
        states[0]
            .record_login_failure(principal, threshold, ttl)
            .await
            .expect("renew below-threshold counter");
        let renewed_after = redis_time_ms(&mut observer).await;
        let renewed: (Option<i64>, i64, i64, Option<i64>) = redis::pipe()
            .cmd("GET").arg(&fail_key)
            .cmd("PTTL").arg(&fail_key)
            .cmd("PEXPIRETIME").arg(&fail_key)
            .cmd("GET").arg(&lock_key)
            .query_async(&mut observer)
            .await
            .expect("observe refreshed failure count and deadline");
        assert_eq!((renewed.0, renewed.3), (Some(renewed_count), None));
        assert!((seed_ttl_ms + 1..=ttl * 1000).contains(&renewed.1));
        assert!(renewed.2 > seeded.1);
        assert!((renewed_before + ttl * 1000..=renewed_after + ttl * 1000).contains(&renewed.2));
        assert_eq!(states[1].is_login_locked(principal).await, Ok(false));

        // Preserve the entire renewed TTL. A fresh failure must start at 1
        // only after Redis actually expires the previous count.
        tokio::time::timeout(Duration::from_secs((ttl + 5) as u64), async {
            loop {
                let present: bool = redis::cmd("EXISTS")
                    .arg(&fail_key)
                    .query_async(&mut observer)
                    .await
                    .expect("poll real failure counter expiry");
                if !present {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await
        .expect("renewed failure counter expires naturally");
        assert!(redis_time_ms(&mut observer).await >= renewed.2, "counter disappeared before its observed deadline");
        assert_eq!(states[1].is_login_locked(principal).await, Ok(false));
        let fresh_before = redis_time_ms(&mut observer).await;
        states[1]
            .record_login_failure(principal, threshold, ttl)
            .await
            .expect("record new failure on independent instance");
        let fresh_after = redis_time_ms(&mut observer).await;
        let fresh: (Option<i64>, i64, i64, Option<i64>) = redis::pipe()
            .cmd("GET").arg(&fail_key)
            .cmd("PTTL").arg(&fail_key)
            .cmd("PEXPIRETIME").arg(&fail_key)
            .cmd("GET").arg(&lock_key)
            .query_async(&mut observer)
            .await
            .expect("observe fresh counter and no lock");
        assert_eq!((fresh.0, fresh.3), (Some(fresh_count), None));
        assert!((1..=ttl * 1000).contains(&fresh.1));
        assert!((fresh_before + ttl * 1000..=fresh_after + ttl * 1000).contains(&fresh.2));
        assert_eq!(states[0].is_login_locked(principal).await, Ok(false));
        println!(
            "LOCK-02 baseline threshold={threshold} seed_ttl_ms={} renewed_count={} renewed_ttl_ms={} expiry_extended=true physical_expiry_observed=true fresh_count={} fresh_ttl_ms={} lock_absent=true",
            seeded.0, renewed.0.unwrap(), renewed.1, fresh.0.unwrap(), fresh.1
        );
    })
    .await
    .expect("bounded sliding failure expiry lifecycle");
}

#[tokio::test]
#[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
async fn lock03_active_lock_preservation_baseline() {
    use keylo::state::LoginLockoutError;

    let url = isolated_redis_url();
    let prefix = format!("keylo-k1-lock-baseline-{}", Uuid::new_v4());
    let mut observer = isolated_observer(&url).await;
    let vectors: Value = serde_json::from_str(include_str!(
        "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
    ))
    .expect("frozen fixture JSON");
    let vector = vectors["cases"]
        .as_array()
        .expect("fixture vectors")
        .iter()
        .find(|v| v["id"] == "LOCK-03")
        .expect("LOCK-03 fixture");
    let steps = vector["steps"].as_array().expect("LOCK-03 steps");
    assert_eq!(steps.len(), 2);
    let principal = steps[0]["key"].as_str().expect("fixture principal");
    let threshold = u32::try_from(steps[0]["threshold"].as_u64().expect("threshold"))
        .expect("threshold fits u32");
    let ttl = steps[0]["ttl"].as_i64().expect("lockout TTL");
    let fixture_deadline = vector["initial"]["locked_until"]
        .as_i64()
        .expect("initial deadline");
    let remaining = fixture_deadline - steps[0]["time"].as_i64().expect("first timestamp");
    let gap = steps[1]["time"].as_i64().expect("second timestamp")
        - steps[0]["time"].as_i64().expect("first timestamp");
    assert_eq!((threshold, ttl, remaining, gap), (2, 30, 20, 1));
    assert_eq!(vector["initial"]["failure_count"], 0);
    assert_eq!(steps[0]["expect"]["outcome"], "Locked");
    assert_eq!(steps[1]["expect"]["outcome"], "Locked");
    assert_eq!(steps[0]["expect"]["locked_until"], fixture_deadline);
    assert_eq!(steps[1]["expect"]["locked_until"], fixture_deadline);
    assert_eq!(steps[1]["subject_active"], true);
    assert_eq!(steps[1]["verified_version"], steps[1]["current_version"]);
    assert_eq!(steps[1]["expect"]["credential_issued"], false);
    let state = || {
        AppState::new(
            Config {
                environment: "production".into(),
                redis_url: Some(url.clone()),
                redis_key_prefix: prefix.clone(),
                oauth_state_backend: "auto".to_string(),
                max_failed_login_attempts: threshold,
                login_lockout_seconds: ttl,
                mail_provider: "disabled".into(),
                ..Config::default()
            },
            None,
        )
        .expect("initialize independent isolated lockout state")
    };
    let states = [state(), state()];
    let fail_key = format!("{prefix}:auth:fail:{principal}");
    let lock_key = format!("{prefix}:auth:lock:{principal}");

    tokio::time::timeout(Duration::from_secs(15), async {
        let initial: (Option<i64>, Option<i64>) = redis::cmd("MGET")
            .arg(&fail_key)
            .arg(&lock_key)
            .query_async(&mut observer)
            .await
            .expect("read fresh lockout keys");
        assert_eq!(initial, (None, None));

        // Translate the frozen active lock to a real 20-second remaining window.
        // Keep the exact observed physical expiry as well as its logical marker.
        let deadline = Utc::now().timestamp() + remaining;
        let _: () = redis::cmd("SET")
            .arg(&lock_key)
            .arg(deadline)
            .arg("EX")
            .arg(remaining)
            .query_async(&mut observer)
            .await
            .expect("seed an active synthetic lock");
        let seeded: (i64, i64, i64, Option<i64>) = redis::pipe()
            .cmd("GET").arg(&lock_key)
            .cmd("PEXPIRETIME").arg(&lock_key)
            .cmd("PTTL").arg(&lock_key)
            .cmd("GET").arg(&fail_key)
            .query_async(&mut observer)
            .await
            .expect("observe logical marker, absolute expiry and counter");
        assert_eq!(seeded.0, deadline);
        assert!(seeded.1 > 0);
        assert!((1..=remaining * 1000).contains(&seeded.2));
        assert_eq!(seeded.3, None);
        assert_eq!(states[0].is_login_locked(principal).await, Ok(true));
        assert_eq!(states[1].is_login_locked(principal).await, Ok(true));

        // The legacy record API acknowledges with () even when already locked.
        // Require storage not to extend the lock or create a failure counter.
        assert_eq!(
            states[0].record_login_failure(principal, threshold, ttl).await,
            Ok(())
        );
        let after_failure: (i64, i64, i64, Option<i64>) = redis::pipe()
            .cmd("GET").arg(&lock_key)
            .cmd("PEXPIRETIME").arg(&lock_key)
            .cmd("PTTL").arg(&lock_key)
            .cmd("GET").arg(&fail_key)
            .query_async(&mut observer)
            .await
            .expect("observe unchanged active lock after failure");
        assert_eq!((after_failure.0, after_failure.1, after_failure.3), (seeded.0, seeded.1, None));
        assert!((1..=seeded.2).contains(&after_failure.2));
        assert_eq!(states[1].is_login_locked(principal).await, Ok(true));

        tokio::time::sleep(Duration::from_secs(gap as u64)).await;
        // This direct storage clear is the legacy completion primitive, not
        // verified credentials or the target complete_success transaction.
        assert_eq!(
            states[1].clear_login_failures(principal).await,
            Err(LoginLockoutError::Locked)
        );
        let after_clear: (i64, i64, i64, Option<i64>) = redis::pipe()
            .cmd("GET").arg(&lock_key)
            .cmd("PEXPIRETIME").arg(&lock_key)
            .cmd("PTTL").arg(&lock_key)
            .cmd("GET").arg(&fail_key)
            .query_async(&mut observer)
            .await
            .expect("observe unchanged active lock after rejected clear");
        assert_eq!((after_clear.0, after_clear.1, after_clear.3), (seeded.0, seeded.1, None));
        assert!((1..=after_failure.2).contains(&after_clear.2));
        assert_eq!(states[0].is_login_locked(principal).await, Ok(true));
        assert_eq!(states[1].is_login_locked(principal).await, Ok(true));
        assert!(deadline > Utc::now().timestamp());
        println!(
            "LOCK-03 baseline threshold={threshold} seed_ttl_ms={} after_failure_ttl_ms={} after_clear_ttl_ms={} marker_unchanged=true absolute_expiry_unchanged=true failure_counter_absent=true clear_locked=true",
            seeded.2, after_failure.2, after_clear.2
        );
    })
    .await
    .expect("bounded active lock preservation observation");
}

#[tokio::test]
#[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
async fn lock04_unlocked_failure_clear_baseline() {
    let url = isolated_redis_url();
    let prefix = format!("keylo-k1-lock-baseline-{}", Uuid::new_v4());
    let mut observer = isolated_observer(&url).await;
    let vectors: Value = serde_json::from_str(include_str!(
        "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
    ))
    .expect("frozen fixture JSON");
    let vector = vectors["cases"]
        .as_array()
        .expect("fixture vectors")
        .iter()
        .find(|v| v["id"] == "LOCK-04")
        .expect("LOCK-04 fixture");
    let steps = vector["steps"].as_array().expect("LOCK-04 steps");
    assert_eq!(steps.len(), 1);
    let step = &steps[0];
    let principal = step["key"].as_str().expect("fixture principal");
    let initial_count = vector["initial"]["failure_count"]
        .as_i64()
        .expect("initial count");
    let remaining = vector["initial"]["failures_expire_at"]
        .as_i64()
        .expect("fixture deadline")
        - step["time"].as_i64().expect("completion timestamp");
    assert_eq!((initial_count, remaining), (1, 20));
    assert_eq!(step["op"], "complete_success");
    assert_eq!(step["subject_active"], true);
    assert_eq!(step["verified_version"], step["current_version"]);
    assert_eq!(step["expect"]["outcome"], "Cleared");
    assert_eq!(step["expect"]["failure_count"], 0);

    // LOCK-04 has no threshold/TTL parameters. Use explicit, valid test
    // configuration; its initial count must be below the selected threshold.
    let (threshold, ttl) = (2_u32, 30_i64);
    assert!(initial_count < i64::from(threshold));
    let state = || {
        AppState::new(
            Config {
                environment: "production".into(),
                redis_url: Some(url.clone()),
                redis_key_prefix: prefix.clone(),
                oauth_state_backend: "auto".to_string(),
                max_failed_login_attempts: threshold,
                login_lockout_seconds: ttl,
                mail_provider: "disabled".into(),
                ..Config::default()
            },
            None,
        )
        .expect("initialize independent isolated lockout state")
    };
    let states = [state(), state()];
    let fail_key = format!("{prefix}:auth:fail:{principal}");
    let lock_key = format!("{prefix}:auth:lock:{principal}");
    let control_principal = format!("{principal}-control");
    let control_fail_key = format!("{prefix}:auth:fail:{control_principal}");
    let control_lock_key = format!("{prefix}:auth:lock:{control_principal}");

    tokio::time::timeout(Duration::from_secs(15), async {
        let initial: (Option<i64>, Option<i64>, Option<i64>, Option<i64>) = redis::cmd("MGET")
            .arg(&fail_key)
            .arg(&lock_key)
            .arg(&control_fail_key)
            .arg(&control_lock_key)
            .query_async(&mut observer)
            .await
            .expect("read fresh keys");
        assert_eq!(initial, (None, None, None, None));
        // Translate the fixture's remaining lifetime to Redis's real clock.
        // A second principal makes accidental cross-key clearing observable.
        for key in [&fail_key, &control_fail_key] {
            let _: () = redis::cmd("SET")
                .arg(key)
                .arg(initial_count)
                .arg("EX")
                .arg(remaining)
                .query_async(&mut observer)
                .await
                .expect("seed an unexpired below-threshold counter");
        }
        let seeded: (i64, i64, i64, i64) = redis::pipe()
            .cmd("GET").arg(&fail_key)
            .cmd("PTTL").arg(&fail_key)
            .cmd("GET").arg(&control_fail_key)
            .cmd("PEXPIRETIME").arg(&control_fail_key)
            .query_async(&mut observer)
            .await
            .expect("observe both seeded counters");
        assert_eq!((seeded.0, seeded.2), (initial_count, initial_count));
        assert!((1..=remaining * 1000).contains(&seeded.1));
        assert!(seeded.3 > 0);
        assert_eq!(states[0].is_login_locked(principal).await, Ok(false));
        assert_eq!(states[1].is_login_locked(principal).await, Ok(false));

        // Exercise the legacy clear primitive, not credential verification or
        // the future complete_success transaction with version revalidation.
        assert_eq!(states[0].clear_login_failures(principal).await, Ok(()));
        let cleared: (Option<i64>, i64, Option<i64>) = redis::pipe()
            .cmd("GET").arg(&fail_key)
            .cmd("PTTL").arg(&fail_key)
            .cmd("GET").arg(&lock_key)
            .query_async(&mut observer)
            .await
            .expect("observe cleared counter, absent TTL and lock");
        assert_eq!(cleared, (None, -2, None));
        assert_eq!(states[1].is_login_locked(principal).await, Ok(false));

        // An independent instance can clear again without creating state.
        assert_eq!(states[1].clear_login_failures(principal).await, Ok(()));
        let cleared_again: (Option<i64>, Option<i64>) = redis::cmd("MGET")
            .arg(&fail_key).arg(&lock_key)
            .query_async(&mut observer)
            .await
            .expect("observe idempotent clear");
        assert_eq!(cleared_again, (None, None));

        states[1]
            .record_login_failure(principal, threshold, ttl)
            .await
            .expect("record a fresh below-threshold failure after clear");
        let fresh: (Option<i64>, i64, Option<i64>) = redis::pipe()
            .cmd("GET").arg(&fail_key)
            .cmd("PTTL").arg(&fail_key)
            .cmd("GET").arg(&lock_key)
            .query_async(&mut observer)
            .await
            .expect("observe fresh counter and no lock");
        assert_eq!((fresh.0, fresh.2), (Some(initial_count), None));
        assert!((1..=ttl * 1000).contains(&fresh.1));
        assert_eq!(states[0].is_login_locked(principal).await, Ok(false));
        let control: (i64, i64, Option<i64>) = redis::pipe()
            .cmd("GET").arg(&control_fail_key)
            .cmd("PEXPIRETIME").arg(&control_fail_key)
            .cmd("GET").arg(&control_lock_key)
            .query_async(&mut observer)
            .await
            .expect("observe untouched control principal");
        assert_eq!(control, (seeded.2, seeded.3, None));
        println!(
            "LOCK-04 baseline initial_count={} initial_ttl_ms={} clear_ok=true cleared_counter_absent=true cleared_ttl=-2 idempotent_clear=true fresh_count={} fresh_ttl_ms={} control_unchanged=true lock_absent=true",
            seeded.0, seeded.1, fresh.0.unwrap(), fresh.1
        );
    })
    .await
    .expect("bounded unlocked failure clear observation");
}

#[tokio::test]
#[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
async fn lock06_incomplete_threshold_recovery_baseline() {
    use keylo::state::LoginLockoutError;

    let url = isolated_redis_url();
    let prefix = format!("keylo-k1-lock-baseline-{}", Uuid::new_v4());
    let mut observer = isolated_observer(&url).await;
    let vectors: Value = serde_json::from_str(include_str!(
        "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
    ))
    .expect("frozen fixture JSON");
    let vector = vectors["cases"]
        .as_array()
        .expect("fixture vectors")
        .iter()
        .find(|v| v["id"] == "LOCK-06")
        .expect("LOCK-06 fixture");
    let steps = vector["steps"].as_array().expect("LOCK-06 steps");
    assert_eq!(steps.len(), 1);
    let step = &steps[0];
    let principal = step["key"].as_str().expect("fixture principal");
    let threshold =
        u32::try_from(step["threshold"].as_u64().expect("threshold")).expect("threshold fits u32");
    let ttl = step["ttl"].as_i64().expect("lockout TTL");
    let initial_count = vector["initial"]["failure_count"]
        .as_i64()
        .expect("initial count");
    let remaining = vector["initial"]["failures_expire_at"]
        .as_i64()
        .expect("fixture deadline")
        - step["time"].as_i64().expect("completion timestamp");
    assert_eq!((threshold, ttl, initial_count, remaining), (2, 30, 2, 20));
    assert_eq!(vector["initial"]["locked_until"], Value::Null);
    assert_eq!(step["op"], "complete_success");
    assert_eq!(step["subject_active"], true);
    assert_eq!(step["verified_version"], step["current_version"]);
    assert_eq!(
        step["expect"]["allowed_outcomes"],
        serde_json::json!(["Locked", "Unavailable"])
    );
    assert_eq!(step["expect"]["credential_issued"], false);
    assert_eq!(step["expect"]["must_not_clear_and_allow"], true);
    let state = || {
        AppState::new(
            Config {
                environment: "production".into(),
                redis_url: Some(url.clone()),
                redis_key_prefix: prefix.clone(),
                oauth_state_backend: "auto".to_string(),
                max_failed_login_attempts: threshold,
                login_lockout_seconds: ttl,
                mail_provider: "disabled".into(),
                ..Config::default()
            },
            None,
        )
        .expect("initialize independent isolated lockout state")
    };
    let states = [state(), state()];
    let fail_key = format!("{prefix}:auth:fail:{principal}");
    let lock_key = format!("{prefix}:auth:lock:{principal}");
    let stale_principal = format!("{principal}-stale");
    let stale_fail_key = format!("{prefix}:auth:fail:{stale_principal}");
    let stale_lock_key = format!("{prefix}:auth:lock:{stale_principal}");

    tokio::time::timeout(Duration::from_secs(15), async {
        let initial: (Option<i64>, Option<i64>, Option<i64>, Option<i64>) = redis::cmd("MGET")
            .arg(&fail_key).arg(&lock_key).arg(&stale_fail_key).arg(&stale_lock_key)
            .query_async(&mut observer)
            .await
            .expect("read fresh lockout keys");
        assert_eq!(initial, (None, None, None, None));
        let _: () = redis::cmd("SET")
            .arg(&fail_key).arg(initial_count).arg("EX").arg(remaining)
            .query_async(&mut observer)
            .await
            .expect("seed incomplete threshold transition");
        let seeded: (i64, i64, Option<i64>) = redis::pipe()
            .cmd("GET").arg(&fail_key)
            .cmd("PTTL").arg(&fail_key)
            .cmd("GET").arg(&lock_key)
            .query_async(&mut observer)
            .await
            .expect("observe exhausted counter without lock");
        assert_eq!((seeded.0, seeded.2), (initial_count, None));
        assert!((1..=remaining * 1000).contains(&seeded.1));
        // Legacy check examines the marker only; the completion primitive
        // must repair/deny rather than treating this as permission to clear.
        assert_eq!(states[0].is_login_locked(principal).await, Ok(false));
        let before = Utc::now().timestamp();
        assert_eq!(states[0].clear_login_failures(principal).await, Err(LoginLockoutError::Locked));
        let after = Utc::now().timestamp();
        let repaired: (Option<i64>, i64, i64, i64) = redis::pipe()
            .cmd("GET").arg(&fail_key)
            .cmd("GET").arg(&lock_key)
            .cmd("PEXPIRETIME").arg(&lock_key)
            .cmd("PTTL").arg(&lock_key)
            .query_async(&mut observer)
            .await
            .expect("observe published lock and retired counter");
        assert_eq!(repaired.0, None);
        assert!((before + ttl..=after + ttl).contains(&repaired.1));
        assert!(repaired.2 > 0);
        assert!((1..=ttl * 1000).contains(&repaired.3));
        assert_eq!(states[1].is_login_locked(principal).await, Ok(true));
        assert_eq!(states[1].clear_login_failures(principal).await, Err(LoginLockoutError::Locked));
        let repeated: (Option<i64>, i64, i64) = redis::pipe()
            .cmd("GET").arg(&fail_key)
            .cmd("GET").arg(&lock_key)
            .cmd("PEXPIRETIME").arg(&lock_key)
            .query_async(&mut observer)
            .await
            .expect("observe unchanged repaired lock after repeated clear");
        assert_eq!(repeated, (None, repaired.1, repaired.2));

        // Adjacent legacy negative control: stale logical marker with live
        // physical TTL prevents SET NX. Preserve the fixture counter and
        // both absolute expiries when lock installation cannot be confirmed.
        let stale_deadline = Utc::now().timestamp() - 1;
        let _: () = redis::pipe()
            .cmd("SET").arg(&stale_fail_key).arg(initial_count).arg("EX").arg(remaining).ignore()
            .cmd("SET").arg(&stale_lock_key).arg(stale_deadline).arg("EX").arg(remaining).ignore()
            .query_async(&mut observer)
            .await
            .expect("seed stale marker and exhausted counter");
        let stale_seeded: (i64, i64, i64, i64) = redis::pipe()
            .cmd("GET").arg(&stale_fail_key)
            .cmd("PEXPIRETIME").arg(&stale_fail_key)
            .cmd("GET").arg(&stale_lock_key)
            .cmd("PEXPIRETIME").arg(&stale_lock_key)
            .query_async(&mut observer)
            .await
            .expect("observe stale-marker control");
        assert_eq!((stale_seeded.0, stale_seeded.2), (initial_count, stale_deadline));
        assert!(stale_seeded.1 > 0 && stale_seeded.3 > 0);
        assert_eq!(states[1].is_login_locked(&stale_principal).await, Ok(false));
        for state in &states {
            assert_eq!(state.clear_login_failures(&stale_principal).await, Err(LoginLockoutError::Unavailable));
        }
        let stale_after: (i64, i64, i64, i64) = redis::pipe()
            .cmd("GET").arg(&stale_fail_key)
            .cmd("PEXPIRETIME").arg(&stale_fail_key)
            .cmd("GET").arg(&stale_lock_key)
            .cmd("PEXPIRETIME").arg(&stale_lock_key)
            .query_async(&mut observer)
            .await
            .expect("observe retained stale marker and counter after rejection");
        assert_eq!(stale_after, stale_seeded);
        assert_eq!(states[0].is_login_locked(principal).await, Ok(true));
        println!(
            "LOCK-06 baseline threshold={threshold} initial_count={} initial_ttl_ms={} marker_only_check_unlocked=true recovered_clear_locked=true retired_counter_absent=true lock_ttl_ms={} repeated_clear_locked=true recovered_marker_unchanged=true stale_clear_unavailable=true stale_count={} stale_expiries_unchanged=true",
            seeded.0, seeded.1, repaired.3, stale_after.0
        );
    })
    .await
    .expect("bounded incomplete threshold recovery observation");
}

#[tokio::test]
#[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
async fn lock07_late_clear_interleaving_baseline() {
    use keylo::state::LoginLockoutError;
    use tokio::sync::oneshot;

    let url = isolated_redis_url();
    let prefix = format!("keylo-k1-lock-baseline-{}", Uuid::new_v4());
    let mut observer = isolated_observer(&url).await;
    let vectors: Value = serde_json::from_str(include_str!(
        "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
    ))
    .expect("frozen fixture JSON");
    let vector = vectors["cases"]
        .as_array()
        .expect("fixture vectors")
        .iter()
        .find(|v| v["id"] == "LOCK-07")
        .expect("LOCK-07 fixture");
    assert_eq!(
        vector["schedule"],
        serde_json::json!([
            "instance-B verifies correct old password outside lock",
            "instance-A commits threshold failure at time 110",
            "instance-B completes success transaction at time 111"
        ])
    );
    let initial_count = vector["initial"]["failure_count"]
        .as_i64()
        .expect("initial count");
    // The schedule fixes threshold crossing, not explicit configuration.
    let threshold = u32::try_from(initial_count + 1).expect("threshold fits u32");
    let remaining = vector["initial"]["failures_expire_at"]
        .as_i64()
        .expect("fixture failure expiry")
        - 110;
    let ttl = vector["expect"]["locked_until"]
        .as_i64()
        .expect("fixture lock deadline")
        - 110;
    assert_eq!((initial_count, threshold, remaining, ttl), (1, 2, 20, 30));
    assert_eq!(vector["expect"]["instance_b_outcome"], "Locked");
    assert_eq!(vector["expect"]["instance_b_credential_issued"], false);
    let principal = "lock07-synthetic";
    let state = || {
        AppState::new(
            Config {
                environment: "production".into(),
                redis_url: Some(url.clone()),
                redis_key_prefix: prefix.clone(),
                oauth_state_backend: "auto".to_string(),
                max_failed_login_attempts: threshold,
                login_lockout_seconds: ttl,
                mail_provider: "disabled".into(),
                ..Config::default()
            },
            None,
        )
        .expect("initialize independent isolated lockout state")
    };
    let states = [state(), state()];
    let fail_key = format!("{prefix}:auth:fail:{principal}");
    let lock_key = format!("{prefix}:auth:lock:{principal}");

    tokio::time::timeout(Duration::from_secs(15), async {
        let initial: (Option<i64>, Option<i64>) = redis::cmd("MGET")
            .arg(&fail_key).arg(&lock_key)
            .query_async(&mut observer)
            .await
            .expect("observe fresh synthetic principal");
        assert_eq!(initial, (None, None));
        let _: () = redis::cmd("SET")
            .arg(&fail_key).arg(initial_count).arg("EX").arg(remaining)
            .query_async(&mut observer)
            .await
            .expect("seed below-threshold failure");
        let seeded: (i64, i64, Option<i64>) = redis::pipe()
            .cmd("GET").arg(&fail_key)
            .cmd("PTTL").arg(&fail_key)
            .cmd("GET").arg(&lock_key)
            .query_async(&mut observer)
            .await
            .expect("observe initial below-threshold state");
        assert_eq!((seeded.0, seeded.2), (initial_count, None));
        assert!((1..=remaining * 1000).contains(&seeded.1));

        let (prechecked_tx, prechecked_rx) = oneshot::channel::<()>();
        let (installed_tx, installed_rx) = oneshot::channel::<()>();
        let a = async {
            prechecked_rx.await.expect("B observed unlocked first");
            let before = Utc::now().timestamp();
            states[0]
                .record_login_failure(principal, threshold, ttl)
                .await
                .expect("A records threshold failure");
            let after = Utc::now().timestamp();
            let installed: (Option<i64>, i64, i64, i64) = redis::pipe()
                .cmd("GET").arg(&fail_key)
                .cmd("GET").arg(&lock_key)
                .cmd("PEXPIRETIME").arg(&lock_key)
                .cmd("PTTL").arg(&lock_key)
                .query_async(&mut observer)
                .await
                .expect("independently confirm A's threshold lock");
            assert_eq!(installed.0, None);
            assert!((before + ttl..=after + ttl).contains(&installed.1));
            assert!(installed.2 > 0);
            assert!((1..=ttl * 1000).contains(&installed.3));
            installed_tx.send(()).expect("release B only after confirmed lock");
            installed
        };
        let b = async {
            // This is the storage API precheck, not password verification.
            assert_eq!(states[1].is_login_locked(principal).await, Ok(false));
            prechecked_tx.send(()).expect("signal completed precheck");
            installed_rx.await.expect("A confirmed threshold lock");
            // Match the relative gap in the fixture; channels enforce order.
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(
                states[1].clear_login_failures(principal).await,
                Err(LoginLockoutError::Locked)
            );
        };
        let (installed, ()) = tokio::join!(a, b);
        let final_state: (Option<i64>, i64, i64, i64) = redis::pipe()
            .cmd("GET").arg(&fail_key)
            .cmd("GET").arg(&lock_key)
            .cmd("PEXPIRETIME").arg(&lock_key)
            .cmd("PTTL").arg(&lock_key)
            .query_async(&mut observer)
            .await
            .expect("observe lock after B's rejected late clear");
        assert_eq!((final_state.0, final_state.1, final_state.2), (None, installed.1, installed.2));
        assert!((1..=installed.3).contains(&final_state.3));
        for state in &states {
            assert_eq!(state.is_login_locked(principal).await, Ok(true));
        }
        println!(
            "LOCK-07 baseline initial_count={} initial_ttl_ms={} b_precheck_unlocked=true a_threshold_confirmed=true installed_lock_ttl_ms={} b_clear_locked=true marker_unchanged=true absolute_expiry_unchanged=true failure_counter_absent=true both_locked=true final_lock_ttl_ms={}",
            seeded.0, seeded.1, installed.3, final_state.3
        );
    })
    .await
    .expect("bounded late-clear interleaving observation");
}

#[tokio::test]
#[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
async fn lock08_command_timeout_and_ack_loss_baseline() {
    use keylo::state::LoginLockoutError;
    use std::net::SocketAddr;
    use tokio::{
        io::copy_bidirectional,
        net::{TcpListener, TcpStream},
        sync::oneshot,
        time::Instant,
    };

    let vectors: Value = serde_json::from_str(include_str!(
        "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
    ))
    .expect("frozen fixture JSON");
    let vector = vectors["cases"]
        .as_array()
        .expect("fixture vectors")
        .iter()
        .find(|v| v["id"] == "LOCK-08")
        .expect("LOCK-08 fixture");
    let steps = vector["steps"].as_array().expect("fixture steps");
    assert_eq!(steps.len(), 2);
    assert_eq!(steps[0]["op"], "check");
    assert_eq!(steps[0]["fault"], "timeout");
    assert_eq!(steps[1]["op"], "complete_success");
    assert_eq!(steps[1]["fault"], "commit_ack_lost");
    let principal = steps[0]["key"].as_str().expect("fixture principal");
    assert_eq!(steps[1]["key"], principal);
    for step in steps {
        assert_eq!(step["expect"]["outcome"], "Unavailable");
        assert_eq!(step["expect"]["http"], 503);
        assert_eq!(step["expect"]["credential_issued"], false);
    }
    let count = vector["initial"]["failure_count"]
        .as_i64()
        .expect("initial count");
    let remaining = vector["initial"]["failures_expire_at"]
        .as_i64()
        .expect("fixture expiry")
        - steps[0]["time"].as_i64().expect("fixture check time");
    let gap = steps[1]["time"].as_i64().expect("fixture completion time")
        - steps[0]["time"].as_i64().expect("fixture check time");
    assert_eq!((count, remaining, gap), (1, 20, 1));
    // LOCK-08 does not specify threshold or TTL; choose valid settings
    // so the completion reaches the ordinary below-threshold DEL path.
    let (threshold, ttl) = (2, 30);
    let url = isolated_redis_url();
    let prefix = format!("keylo-k1-lock08-{}", Uuid::new_v4());
    let mut observer = isolated_observer(&url).await;
    let backend_port = std::env::var("KEYLO_K1_TEST_REDIS_PORT")
        .expect("isolated Redis port required")
        .parse::<u16>()
        .expect("valid loopback port");
    let backend = SocketAddr::from(([127, 0, 0, 1], backend_port));
    let password = std::env::var("KEYLO_K1_TEST_REDIS_PASSWORD").expect("synthetic Redis password");
    let fail_key = format!("{prefix}:auth:fail:{principal}");
    let lock_key = format!("{prefix}:auth:lock:{principal}");

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind local fault relay");
    let proxy_port = listener.local_addr().expect("proxy address").port();
    let (check_observed_tx, check_observed_rx) = oneshot::channel();
    let (check_release_tx, check_release_rx) = oneshot::channel();
    let (clear_observed_tx, clear_observed_rx) = oneshot::channel();
    let (clear_release_tx, clear_release_rx) = oneshot::channel();
    let (relay_fail_key, relay_lock_key) = (fail_key.clone(), lock_key.clone());
    let mut proxy_tasks = JoinSet::new();
    proxy_tasks.spawn(async move {
        withhold_reply(
            &listener,
            backend,
            &[Exchange {
                command: &[b"GET", relay_lock_key.as_bytes()],
                reply: b"$-1\r\n",
            }],
            check_observed_tx,
            check_release_rx,
        )
        .await;
        withhold_reply(
            &listener,
            backend,
            &[
                Exchange {
                    command: &[b"GET", relay_lock_key.as_bytes()],
                    reply: b"$-1\r\n",
                },
                Exchange {
                    command: &[b"GET", relay_fail_key.as_bytes()],
                    reply: b"$1\r\n1\r\n",
                },
                Exchange {
                    command: &[b"DEL", relay_fail_key.as_bytes()],
                    reply: b":1\r\n",
                },
            ],
            clear_observed_tx,
            clear_release_rx,
        )
        .await;
        let (mut inbound, _) = listener
            .accept()
            .await
            .expect("accept explicit recovery check");
        let mut outbound = TcpStream::connect(backend)
            .await
            .expect("connect disposable Redis");
        copy_bidirectional(&mut inbound, &mut outbound)
            .await
            .expect("relay recovery check");
    });
    let state = AppState::new(
        Config {
            environment: "production".into(),
            redis_url: Some(format!("redis://:{password}@127.0.0.1:{proxy_port}/")),
            redis_key_prefix: prefix.clone(),
            oauth_state_backend: "auto".to_string(),
            mail_provider: "disabled".into(),
            max_failed_login_attempts: threshold,
            login_lockout_seconds: ttl,
            ..Config::default()
        },
        None,
    )
    .expect("initialize isolated lockout state");

    tokio::time::timeout(Duration::from_secs(15), async {
        let initial: (Option<i64>, Option<i64>) = redis::cmd("MGET")
            .arg(&fail_key).arg(&lock_key)
            .query_async(&mut observer).await.expect("read fresh synthetic keys");
        assert_eq!(initial, (None, None));
        let _: () = redis::cmd("SET")
            .arg(&fail_key).arg(count).arg("EX").arg(remaining)
            .query_async(&mut observer).await.expect("seed below-threshold count");
        let seeded: (i64, i64, i64) = redis::pipe()
            .cmd("GET").arg(&fail_key)
            .cmd("PEXPIRETIME").arg(&fail_key)
            .cmd("PTTL").arg(&fail_key)
            .query_async(&mut observer).await.expect("observe initial count and expiry");
        assert_eq!(seeded.0, count);
        assert!(seeded.1 > 0);
        assert!((1..=remaining * 1000).contains(&seeded.2));

        let started = Instant::now();
        let check = tokio::time::timeout(Duration::from_secs(6), state.is_login_locked(principal))
            .await.expect("bounded command timeout");
        let check_elapsed = started.elapsed();
        check_observed_rx.await.expect("real GET reply was withheld");
        assert_eq!(check, Err(LoginLockoutError::Unavailable));
        // The inner Redis response timeout may fire before Keylo's cap.
        // A real reply was withheld with the socket still open; this
        // sanity bound only excludes immediate connection rejection.
        assert!(check_elapsed >= Duration::from_millis(250));
        let after_check: (i64, i64, Option<i64>) = redis::pipe()
            .cmd("GET").arg(&fail_key)
            .cmd("PEXPIRETIME").arg(&fail_key)
            .cmd("GET").arg(&lock_key)
            .query_async(&mut observer).await.expect("observe state after read timeout");
        assert_eq!(after_check, (seeded.0, seeded.1, None));
        check_release_tx.send(()).expect("release first fault after rejection");

        // Separate explicit operation; no automatic retry or compensation.
        tokio::time::sleep(Duration::from_secs(gap as u64)).await;
        let started = Instant::now();
        let clear = tokio::time::timeout(Duration::from_secs(6), state.clear_login_failures(principal))
            .await.expect("bounded DEL acknowledgment loss");
        let clear_elapsed = started.elapsed();
        clear_observed_rx.await.expect("real DEL acknowledgment was withheld");
        assert_eq!(clear, Err(LoginLockoutError::Unavailable));
        assert!(clear_elapsed >= Duration::from_millis(250));
        let after_clear: (Option<i64>, i64, Option<i64>) = redis::pipe()
            .cmd("GET").arg(&fail_key)
            .cmd("PTTL").arg(&fail_key)
            .cmd("GET").arg(&lock_key)
            .query_async(&mut observer).await.expect("observe confirmed DEL side effect");
        assert_eq!(after_clear, (None, -2, None));
        clear_release_tx.send(()).expect("release second fault after rejection");

        assert_eq!(state.is_login_locked(principal).await, Ok(false));
        let after_recovery: (Option<i64>, Option<i64>) = redis::cmd("MGET")
            .arg(&fail_key).arg(&lock_key)
            .query_async(&mut observer).await.expect("observe explicit recovery state");
        assert_eq!(after_recovery, (None, None));
        println!(
            "LOCK-08 baseline initial_count={} initial_ttl_ms={} check_get_reply_withheld=true check_unavailable=true check_elapsed_ms={} counter_expiry_unchanged=true del_ack_withheld=true clear_unavailable=true clear_elapsed_ms={} counter_deleted=true lock_absent=true explicit_recovery_unlocked=true",
            seeded.0, seeded.2, check_elapsed.as_millis(), clear_elapsed.as_millis()
        );
    }).await.expect("bounded command timeout, acknowledgment loss and recovery");

    proxy_tasks.shutdown().await;
}

/// Characterize the legacy domain gap, not the target LOCK-05 outcome.
/// Only the isolated runner's disposable PostgreSQL and Redis are used.
#[tokio::test]
#[ignore = "requires isolated loopback Redis and PostgreSQL; run scripts/check_k1_redis_rate_baseline.sh"]
async fn lock05_legacy_oidc_domain_recheck_difference() {
    use axum::{
        body::Body,
        extract::ConnectInfo,
        http::{header, Request, StatusCode},
    };
    use keylo::{db, models::CreateOidcClientRequest};
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use std::net::SocketAddr;
    use tokio::time::{sleep, timeout};
    use tower::ServiceExt;

    let vectors: Value = serde_json::from_str(include_str!(
        "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
    ))
    .expect("frozen fixture JSON");
    let vector = vectors["cases"]
        .as_array()
        .expect("fixture vectors")
        .iter()
        .find(|v| v["id"] == "LOCK-05")
        .expect("LOCK-05 fixture");
    let steps = vector["steps"].as_array().expect("LOCK-05 steps");
    assert_eq!(steps.len(), 2);
    assert_eq!(vector["initial"]["failure_count"], 1);
    assert_eq!(vector["initial"]["failures_expire_at"], 130);
    for (step, active, verified, current, time) in
        [(&steps[0], true, 7, 8, 110), (&steps[1], false, 8, 8, 111)]
    {
        assert_eq!(step["op"], "complete_success");
        assert_eq!(step["key"], "principal-A");
        assert_eq!(step["time"], time);
        assert_eq!(step["subject_active"], active);
        assert_eq!(step["verified_version"], verified);
        assert_eq!(step["current_version"], current);
        assert_eq!(step["expect"]["outcome"], "StaleCredentialOrSubject");
        assert_eq!(step["expect"]["credential_issued"], false);
        assert_eq!(step["expect"]["failure_count"], 1);
    }

    let url = isolated_redis_url();
    let prefix = format!("keylo-k1-baseline-{}", Uuid::new_v4());
    let mut observer = isolated_observer(&url).await;
    let port = std::env::var("KEYLO_K1_TEST_PG_PORT")
        .expect("isolated PostgreSQL port required")
        .parse::<u16>()
        .expect("valid loopback port");
    assert_ne!(port, 0);
    let password =
        std::env::var("KEYLO_K1_TEST_PG_PASSWORD").expect("synthetic PostgreSQL password required");
    assert!(password.len() == 48 && password.bytes().all(|b| b.is_ascii_hexdigit()));
    let options = PgConnectOptions::new()
        .host("127.0.0.1")
        .port(port)
        .username("postgres")
        .password(&password)
        .database("keylo_lock05");
    let pool = timeout(Duration::from_secs(45), async {
        loop {
            if let Ok(pool) = PgPoolOptions::new()
                .max_connections(8)
                .acquire_timeout(Duration::from_secs(2))
                .connect_with(options.clone())
                .await
            {
                break pool;
            }
            sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("disposable PostgreSQL readiness");
    // Refuse a reused database before modifying schema or creating fixtures.
    assert!(
        !sqlx::query_scalar::<_, bool>("SELECT to_regclass('public.users') IS NOT NULL")
            .fetch_one(&pool)
            .await
            .expect("inspect isolated database")
    );
    timeout(Duration::from_secs(30), db::run_migrations(&pool))
        .await
        .expect("bounded migrations")
        .expect("apply actual legacy migrations");

    let state = AppState::new(
        Config {
            environment: "production".into(),
            redis_url: Some(url.clone()),
            redis_key_prefix: prefix.clone(),
            oauth_state_backend: "auto".to_string(),
            mail_provider: "disabled".into(),
            max_failed_login_attempts: 2,
            login_lockout_seconds: 30,
            ..Config::default()
        },
        Some(Arc::new(pool.clone())),
    )
    .expect("initialize isolated database-backed AppState");
    let app = keylo::routes::oidc::public_routes().with_state(state);
    let client_id = format!("lock05-{}", Uuid::new_v4());
    let redirect_uri = "https://client.example.test/callback";
    db::create_oidc_client(
        &pool,
        &CreateOidcClientRequest {
            client_id: client_id.clone(),
            client_secret: None,
            name: "LOCK-05 disposable client".into(),
            description: None,
            client_type: "public".into(),
            redirect_uris: vec![redirect_uri.into()],
            grant_types: None,
            scopes: None,
        },
    )
    .await
    .expect("create disposable OIDC client");

    // A BEFORE INSERT advisory gate allows the actual password change or
    // deactivation transaction to commit, including revocation statements
    // against the session table, while this particular insert is suspended.
    // A table SHARE lock would instead block those revocation statements.
    sqlx::raw_sql(
        "CREATE FUNCTION keylo_lock05_gate() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN PERFORM pg_advisory_xact_lock(590520260); RETURN NEW; END;
         $$;",
    )
    .execute(&pool)
    .await
    .expect("install disposable gate function");

    let remaining = vector["initial"]["failures_expire_at"].as_i64().unwrap()
        - steps[0]["time"].as_i64().unwrap();
    assert_eq!(remaining, 20);
    for (index, step) in steps.iter().enumerate() {
        // The two target operations retain count 1 on one principal. In the
        // legacy characterization the first clear removes it, so use two
        // independent users. No pretend credential version exists in users.
        let username = format!("lock05-{}", Uuid::new_v4());
        let old_password = format!("OldAa1!{}", Uuid::new_v4());
        let new_password = format!("NewAa1!{}", Uuid::new_v4());
        let user = db::user::create_user(
            &pool,
            &username,
            &format!("{username}@example.test"),
            Some(&old_password),
        )
        .await
        .expect("create disposable user");
        let fixture_user_id = Uuid::parse_str(&user.id).expect("synthetic user UUID");
        let trigger = format!(
            "CREATE TRIGGER keylo_lock05_gate BEFORE INSERT ON oidc_browser_sessions
             FOR EACH ROW WHEN (NEW.user_id = '{fixture_user_id}')
             EXECUTE FUNCTION keylo_lock05_gate()"
        );
        // The sole interpolated value was parsed as a UUID above.
        sqlx::raw_sql(sqlx::AssertSqlSafe(trigger))
            .execute(&pool)
            .await
            .expect("gate only the fixture user's insert");
        let mut gate = pool.begin().await.expect("start fixture gate transaction");
        let gate_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *gate)
            .await
            .expect("gate backend PID");
        sqlx::query("SELECT pg_advisory_xact_lock(590520260)")
            .execute(&mut *gate)
            .await
            .expect("hold test advisory gate");

        let fail_key = format!("{prefix}:auth:fail:{username}");
        let lock_key = format!("{prefix}:auth:lock:{username}");
        let session_count = || {
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM oidc_browser_sessions WHERE user_id = $1 AND revoked_at IS NULL",
            )
            .bind(&user.id)
            .fetch_one(&pool)
        };
        assert_eq!(session_count().await.expect("initial session count"), 0);
        let ttl_ms = (remaining - (step["time"].as_i64().unwrap() - 110)) * 1000;
        let seeded: Option<String> = redis::cmd("SET")
            .arg(&fail_key)
            .arg(1)
            .arg("NX")
            .arg("PX")
            .arg(ttl_ms)
            .query_async(&mut observer)
            .await
            .expect("seed single unexpired failure");
        assert_eq!(seeded.as_deref(), Some("OK"));
        let initial_expiry: i64 = redis::cmd("PEXPIRETIME")
            .arg(&fail_key)
            .query_async(&mut observer)
            .await
            .expect("initial absolute expiry");
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", &client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", "openid profile")
            .append_pair("state", "lock05")
            .append_pair("nonce", "lock05")
            .append_pair("code_challenge", &"a".repeat(43))
            .append_pair("code_challenge_method", "S256")
            .append_pair("username", &username)
            .append_pair("password", &old_password)
            .finish();
        let peer: SocketAddr = "192.0.2.50:12345".parse().unwrap();
        let request = Request::builder()
            .method("POST")
            .uri("/v1/oidc/login")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .extension(ConnectInfo(peer))
            .body(Body::from(form))
            .expect("synthetic login request");
        let pending = tokio::spawn(app.clone().oneshot(request));
        timeout(Duration::from_secs(12), async {
            loop {
                let blocked: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity a
                     JOIN pg_locks l ON l.pid = a.pid
                     WHERE l.locktype = 'advisory' AND NOT l.granted
                       AND $1 = ANY(pg_blocking_pids(a.pid))
                       AND a.query LIKE 'INSERT INTO oidc_browser_sessions%')",
                )
                .bind(gate_pid)
                .fetch_one(&pool)
                .await
                .expect("observe actual gated session insert");
                if blocked {
                    break;
                }
                assert!(!pending.is_finished(), "login completed before gate");
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("login reached insert after actual password/context checks");

        // The actual domain operations, not synthetic SQL updates, commit
        // before the delayed insert is released. No target version is inferred
        // from wall time or from the changed hash.
        if index == 0 {
            assert!(timeout(
                Duration::from_secs(10),
                db::user::change_user_password(&pool, &user.id, &old_password, &new_password, None),
            )
            .await
            .expect("bounded password change")
            .expect("actual password change committed"));
        } else {
            assert!(timeout(
                Duration::from_secs(10),
                db::user::set_user_active(&pool, &user.id, false),
            )
            .await
            .expect("bounded deactivation")
            .expect("actual deactivation committed"));
        }
        let changed = db::user::get_user_by_username(&pool, &username)
            .await
            .expect("read committed user")
            .expect("fixture user exists");
        assert_eq!(changed.active, step["subject_active"].as_bool().unwrap());
        assert_eq!(changed.password_hash != user.password_hash, index == 0);
        assert!(!pending.is_finished());
        assert_eq!(session_count().await.expect("pre-release session count"), 0);
        let count: i64 = redis::cmd("GET")
            .arg(&fail_key)
            .query_async(&mut observer)
            .await
            .expect("unexpired failure before release");
        let expiry: i64 = redis::cmd("PEXPIRETIME")
            .arg(&fail_key)
            .query_async(&mut observer)
            .await
            .expect("unchanged physical deadline");
        let ttl: i64 = redis::cmd("PTTL")
            .arg(&fail_key)
            .query_async(&mut observer)
            .await
            .expect("remaining lifetime before release");
        assert_eq!(count, 1);
        assert_eq!(expiry, initial_expiry);
        assert!((1..=ttl_ms).contains(&ttl));
        gate.rollback().await.expect("release advisory gate");
        let response = timeout(Duration::from_secs(5), pending)
            .await
            .expect("bounded late response")
            .expect("login task completed")
            .expect("actual OIDC route response");
        // This intentionally documents a legacy difference, not desirable
        // target behavior. It must be replaced by a target rejection test
        // when the gated transactional recheck is implemented.
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response.headers()[header::SET_COOKIE]
            .to_str()
            .expect("browser session cookie");
        let raw_session = cookie
            .split(';')
            .next()
            .unwrap()
            .strip_prefix("keylo_oidc_session=")
            .expect("opaque session cookie");
        assert!(!raw_session.is_empty());
        assert!(!response.headers().contains_key(header::LOCATION));
        assert_eq!(
            session_count().await.expect("late unrevoked session count"),
            1
        );
        let resolves = db::resolve_browser_session(&pool, raw_session)
            .await
            .expect("actual browser session resolution")
            .is_some();
        assert_eq!(resolves, index == 0);
        let final_count: Option<i64> = redis::cmd("GET")
            .arg(&fail_key)
            .query_async(&mut observer)
            .await
            .expect("late failure counter");
        assert_eq!(final_count, None);
        let final_ttl: i64 = redis::cmd("PTTL")
            .arg(&fail_key)
            .query_async(&mut observer)
            .await
            .expect("late counter TTL");
        assert_eq!(final_ttl, -2);
        let lock_exists: bool = redis::cmd("EXISTS")
            .arg(&lock_key)
            .query_async(&mut observer)
            .await
            .expect("observe no lock");
        assert!(!lock_exists);
        assert!(db::revoke_browser_session(&pool, raw_session)
            .await
            .expect("retire disposable browser session"));
        assert_eq!(session_count().await.expect("retired session count"), 0);
        sqlx::query("DROP TRIGGER keylo_lock05_gate ON oidc_browser_sessions")
            .execute(&pool)
            .await
            .expect("remove fixture user's gate");
        println!(
            "LOCK-05 legacy difference arm={} mutation_committed=true gated_insert=true pre_release_count=1 pre_release_ttl_ms={} http=200 cookie_issued=true unrevoked_session=1 session_resolves={} fail_counter_absent=true final_ttl=-2 no_lock=true fixture_session_retired=true",
            if index == 0 { "password_change" } else { "subject_disabled" },
            ttl,
            resolves
        );
    }
    sqlx::query("DROP FUNCTION keylo_lock05_gate()")
        .execute(&pool)
        .await
        .expect("remove disposable gate function");
    pool.close().await;
}
