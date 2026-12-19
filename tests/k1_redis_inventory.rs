use keylo::redis_inventory::{map_legacy_suffix, scan_inventory, LegacyKeyMapping};
use redis::AsyncCommands;
use serde_json::json;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires an isolated Redis 8 fixture; run in the K1.5 Rust acceptance step"]
async fn redis_inventory_is_read_only_and_classifies_state_keys() {
    let redis_url = std::env::var("TEST_REDIS_URL").expect("TEST_REDIS_URL must be set");
    let prefix = format!("keylo-inventory-{}", Uuid::new_v4().simple());
    let client = redis::Client::open(redis_url.as_str()).expect("open Redis fixture");
    let mut connection = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect Redis fixture");

    let valid_state = Uuid::new_v4().to_string();
    let unknown_state = Uuid::new_v4().to_string();
    let keys = vec![
        format!("{prefix}:auth:rate:logical:with:colon:42"),
        format!("{prefix}:auth:rate:logical:no-bucket"),
        format!("{prefix}:auth:fail:synthetic"),
        format!("{prefix}:auth:fail:"),
        format!("{prefix}:auth:lock:synthetic"),
        format!("{prefix}:auth:lock:"),
        format!("{prefix}:oauth:state:{valid_state}"),
        format!("{prefix}:oauth:state:{unknown_state}"),
        format!("{prefix}:oauth:state:not-canonical"),
        format!("{prefix}:unknown:raw-value"),
    ];
    let values = vec![
        "5".to_owned(),
        "6".to_owned(),
        "2".to_owned(),
        "3".to_owned(),
        "1".to_owned(),
        "4".to_owned(),
        json!({"version": 1, "state": valid_state}).to_string(),
        json!({"version": 99, "state": unknown_state}).to_string(),
        "malformed".to_owned(),
        "unknown".to_owned(),
    ];
    for (key, value) in keys.iter().zip(values.iter()) {
        redis::cmd("SET")
            .arg(key)
            .arg(value)
            .arg("PX")
            .arg(60_000)
            .query_async::<()>(&mut connection)
            .await
            .expect("seed Redis inventory key");
    }

    let before: Vec<Option<String>> = futures_read_values(&mut connection, &keys).await;
    let report = scan_inventory(&redis_url, &prefix)
        .await
        .expect("scan Redis inventory");
    let after: Vec<Option<String>> = futures_read_values(&mut connection, &keys).await;

    assert_eq!(before, after);
    assert_eq!(report.total_keys, 10);
    assert_eq!(report.families["auth"].key_count, 6);
    assert_eq!(report.families["oauth"].key_count, 3);
    assert_eq!(report.families["unknown"].key_count, 1);
    assert_eq!(report.oauth.total_keys, 3);
    assert_eq!(report.oauth.canonical_state_keys, 2);
    assert_eq!(report.oauth.noncanonical_state_keys, 1);
    assert_eq!(report.oauth.valid_payloads, 1);
    assert_eq!(report.oauth.unknown_version_payloads, 1);
    assert_eq!(report.oauth.malformed_payloads, 1);
    assert_eq!(report.mapping_ready["auth:rate"], 1);
    assert_eq!(report.mapping_ready["auth:fail"], 1);
    assert_eq!(report.mapping_ready["auth:lock"], 1);
    assert_eq!(report.mapping_ready["oauth:state"], 1);
    assert_eq!(report.mapping_invalid["auth:rate"], 1);
    assert_eq!(report.mapping_invalid["auth:fail"], 1);
    assert_eq!(report.mapping_invalid["auth:lock"], 1);
    assert_eq!(report.mapping_invalid["oauth:state"], 2);
    assert_eq!(report.mapping_invalid["unknown"], 1);
    assert_eq!(
        report.mapping_missing,
        vec![
            "auth:fail",
            "auth:lock",
            "auth:rate",
            "oauth:state",
            "unknown"
        ]
    );
    let fail = map_legacy_suffix(&prefix, "auth:fail:synthetic");
    let lock = map_legacy_suffix(&prefix, "auth:lock:synthetic");
    let (
        LegacyKeyMapping::Lock {
            digest: fail_digest,
            family: _fail_family,
        },
        LegacyKeyMapping::Lock {
            digest: lock_digest,
            family: _lock_family,
        },
    ) = (fail, lock)
    else {
        panic!("fail and lock mappings must be lock digests");
    };
    assert_eq!(fail_digest, lock_digest);
    let json_report = serde_json::to_string(&report).expect("serialize redacted inventory");
    assert!(!json_report.contains("synthetic"));
    assert!(!json_report.contains(&valid_state));
    assert!(report
        .families
        .values()
        .all(|summary| summary.min_ttl_ms.is_some()));

    let _: usize = redis::cmd("DEL")
        .arg(&keys)
        .query_async(&mut connection)
        .await
        .expect("clean Redis inventory keys");
}

async fn futures_read_values(
    connection: &mut redis::aio::MultiplexedConnection,
    keys: &[String],
) -> Vec<Option<String>> {
    let mut values = Vec::with_capacity(keys.len());
    for key in keys {
        values.push(
            connection
                .get(key)
                .await
                .expect("read Redis inventory value"),
        );
    }
    values
}
