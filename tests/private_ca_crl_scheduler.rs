//! Metadata-only CRL refresh task construction and scheduler acceptance.

use keylo::{
    db,
    models::{
        CertificateRevocationListEntry, CertificateRevocationListSnapshot,
        EnqueueSchedulerTaskRequest,
    },
    private_ca_crl_scheduler::{
        build_private_ca_crl_refresh_task_input, enqueue_private_ca_crl_refresh_task,
        parse_private_ca_crl_refresh_task_input, private_ca_crl_refresh_idempotency_key,
        PrivateCaCrlRefreshTaskError, PRIVATE_CA_CRL_ACTOR_INVALID,
        PRIVATE_CA_CRL_CANONICAL_FINGERPRINT_INVALID, PRIVATE_CA_CRL_METADATA_INVALID,
        PRIVATE_CA_CRL_REFRESH_TASK_TYPE, SCHEDULER_IDEMPOTENCY_CONFLICT, SCHEDULER_TASK_DISABLED,
        SCHEDULER_TASK_UNKNOWN,
    },
};
use serde_json::json;

#[path = "support/private_ca_crl.rs"]
mod private_ca_support;

use private_ca_support::{drop_database, fixed_time, fresh_database};

fn snapshot() -> CertificateRevocationListSnapshot {
    CertificateRevocationListSnapshot::new(
        "domain-1".to_owned(),
        "example.test".to_owned(),
        Some("tenant-1".to_owned()),
        Some("organization-1".to_owned()),
        vec![CertificateRevocationListEntry {
            id: "revocation-1".to_owned(),
            tenant_id: Some("tenant-1".to_owned()),
            organization_id: Some("organization-1".to_owned()),
            trust_domain_id: "domain-1".to_owned(),
            trust_domain: "example.test".to_owned(),
            certificate_id: "certificate-1".to_owned(),
            serial_number: "serial-1".to_owned(),
            certificate_sha256: "a".repeat(64),
            revoked_at: fixed_time("2026-12-25T17:30:00"),
            reason: "keyCompromise".to_owned(),
        }],
    )
}

#[test]
fn crl_refresh_input_is_strict_metadata_and_key_is_stable() {
    let snapshot = snapshot();
    let input = build_private_ca_crl_refresh_task_input(&snapshot).expect("snapshot is valid");
    assert_eq!(input.as_object().expect("input must be an object").len(), 6);
    assert_eq!(input["trust_domain_id"], "domain-1");
    assert_eq!(input["trust_domain"], "example.test");
    assert_eq!(input["tenant_id"], "tenant-1");
    assert_eq!(input["organization_id"], "organization-1");
    assert_eq!(input["revoked_entry_count"], 1);
    let fingerprint = input["snapshot_sha256"]
        .as_str()
        .expect("snapshot fingerprint is a string");
    assert_eq!(fingerprint.len(), 64);
    assert_eq!(
        private_ca_crl_refresh_idempotency_key(&snapshot).expect("key must be valid"),
        format!("private-ca-crl:domain-1:{fingerprint}")
    );
    for forbidden in [
        "cert_bytes",
        "certificate_pem",
        "der",
        "csr",
        "private_key",
        "signing_material",
    ] {
        assert!(!input
            .as_object()
            .expect("metadata object")
            .contains_key(forbidden));
    }
}

#[test]
fn crl_refresh_fingerprint_and_metadata_errors_are_stable() {
    let mut invalid_snapshot = snapshot();
    invalid_snapshot.entries[0].certificate_sha256 = "A".repeat(64);
    let canonical_error = build_private_ca_crl_refresh_task_input(&invalid_snapshot)
        .expect_err("invalid source metadata must fail closed");
    assert_eq!(
        canonical_error.to_string(),
        PRIVATE_CA_CRL_CANONICAL_FINGERPRINT_INVALID
    );

    let mut input = build_private_ca_crl_refresh_task_input(&snapshot()).expect("valid input");
    input["unexpected"] = json!(true);
    let metadata_error = parse_private_ca_crl_refresh_task_input(&input)
        .expect_err("unknown metadata must fail closed");
    assert_eq!(metadata_error.to_string(), PRIVATE_CA_CRL_METADATA_INVALID);

    let actor_error = PrivateCaCrlRefreshTaskError::ActorInvalid;
    assert_eq!(actor_error.to_string(), PRIVATE_CA_CRL_ACTOR_INVALID);
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the CRL refresh scheduler acceptance step"]
async fn crl_refresh_enqueue_is_idempotent_and_fail_closed() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        let migration = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/migrations/20261225190000_add_crl_refresh_scheduler_task.sql"
        ))?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(migration))
            .execute(&pool)
            .await
            .map_err(|error| anyhow::anyhow!(error))?;

        let catalog = db::list_scheduler_task_catalog(&pool).await?;
        let entry = catalog
            .iter()
            .find(|entry| entry.task_type == PRIVATE_CA_CRL_REFRESH_TASK_TYPE)
            .expect("CRL refresh catalog entry must exist");
        assert_eq!(entry.input_schema["additionalProperties"], false);
        assert_eq!(
            entry.input_schema["required"].as_array().map(Vec::len),
            Some(6)
        );
        assert!(!entry.input_schema.to_string().contains("private_key"));

        let snapshot = snapshot();
        let first = enqueue_private_ca_crl_refresh_task(&pool, &snapshot, "crl-test").await?;
        assert!(!first.idempotent);
        let second = enqueue_private_ca_crl_refresh_task(&pool, &snapshot, "crl-test").await?;
        assert!(second.idempotent);
        assert_eq!(first.task.id, second.task.id);
        let stored_input: serde_json::Value =
            sqlx::query_scalar("SELECT input FROM scheduler_tasks WHERE id = $1")
                .bind(&first.task.id)
                .fetch_one(&pool)
                .await?;
        assert_eq!(
            stored_input,
            build_private_ca_crl_refresh_task_input(&snapshot)?
        );

        let mut changed_input = stored_input.clone();
        changed_input["trust_domain"] = json!("changed.example.test");
        let conflict = db::enqueue_scheduler_task(
            &pool,
            &EnqueueSchedulerTaskRequest {
                task_type: PRIVATE_CA_CRL_REFRESH_TASK_TYPE.to_owned(),
                input: changed_input,
                idempotency_key: Some(private_ca_crl_refresh_idempotency_key(&snapshot)?),
            },
            "crl-test",
        )
        .await
        .expect_err("same key with changed metadata must conflict");
        assert_eq!(conflict.to_string(), SCHEDULER_IDEMPOTENCY_CONFLICT);

        let unknown = db::enqueue_scheduler_task(
            &pool,
            &EnqueueSchedulerTaskRequest {
                task_type: "private-ca-unknown-task".to_owned(),
                input: json!({"trust_domain_id": "domain-1"}),
                idempotency_key: Some("unknown-crl-refresh".to_owned()),
            },
            "crl-test",
        )
        .await
        .expect_err("unknown task type must fail closed");
        assert_eq!(unknown.to_string(), SCHEDULER_TASK_UNKNOWN);

        let mut transaction = pool.begin().await?;
        db::set_global_scope(&mut transaction).await?;
        sqlx::query(
            "UPDATE scheduler_task_catalog SET enabled = FALSE
             WHERE task_type = $1",
        )
        .bind(PRIVATE_CA_CRL_REFRESH_TASK_TYPE)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        let disabled = enqueue_private_ca_crl_refresh_task(&pool, &snapshot, "crl-test")
            .await
            .expect_err("disabled task type must fail closed");
        assert_eq!(disabled.to_string(), SCHEDULER_TASK_DISABLED);
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}
