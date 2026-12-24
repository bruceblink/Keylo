use super::*;

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run with TEST_DATABASE_URL"]
async fn trusted_root_migration_preserves_legacy_issuers_and_reruns() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        sqlx::query("ALTER TABLE issuer_providers DROP COLUMN trusted_root_sha256")
            .execute(&pool).await?;
        let domain = db::create_trust_domain(&pool, CreateTrustDomainParams {
            organization_id: None, name: "legacy-root.test",
        }).await?;
        let id = Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO issuer_providers (id, trust_domain_id, name, provider_type) VALUES ($1, $2, 'legacy', 'external')")
            .bind(&id).bind(&domain.id).execute(&pool).await?;
        let migration = include_str!("../../migrations/20261227000000_add_issuer_trusted_root.sql");
        for _ in 0..2 {
            sqlx::raw_sql(sqlx::AssertSqlSafe(migration)).execute(&pool).await?;
            let provider = db::get_issuer_provider(&pool, &id).await?.context("legacy issuer")?;
            assert_eq!(provider.trusted_root_sha256, None);
        }
        assert!(sqlx::query("UPDATE issuer_providers SET trusted_root_sha256 = $1 WHERE id = $2")
            .bind("0".repeat(64)).bind(&id).execute(&pool).await.is_err());
        Ok::<(), anyhow::Error>(())
    }.await;
    pool.close().await;
    let cleanup = drop_database(&maintenance_url, &database_name).await;
    result?;
    cleanup
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run with TEST_DATABASE_URL"]
async fn renewal_rejects_unbound_wrong_root_and_wrong_scope_before_signing() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        let as_of = NaiveDateTime::parse_from_str("2027-01-21T14:30:00", "%Y-%m-%dT%H:%M:%S")?;
        let verified = verified_request();
        let artifact = artifact_and_validity(&verified, &requested_extensions());
        let worker = SchedulerWorker::new(pool.clone(), "renewal-root-test", 1, 30)?;
        let client = PrivateCaSignerClient::new_with_peer_uid(
            PathBuf::from("/nonexistent/keylo-renewal-test.sock"), Duration::from_secs(1), current_uid(),
        );
        for (root, wrong_scope, expected) in [
            (None, false, "private_ca_renewal_issuer_root_missing"),
            (Some("0000000000000000000000000000000000000000000000000000000000000000"), false, "private_ca_renewal_issuer_root_mismatch"),
            (Some("0000000000000000000000000000000000000000000000000000000000000000"), true, "private_ca_renewal_issuer_scope_mismatch"),
        ] {
            let (source, mut policy, extensions) = create_source_certificate_with_root(
                &pool, &Uuid::new_v4().simple().to_string(), &verified, &artifact, root,
            ).await?;
            let candidate = db::list_certificates_due_for_renewal(&pool, as_of, chrono::Duration::hours(1), 100)
                .await?.into_iter().find(|candidate| candidate.id == source.id).context("due source")?;
            let task = enqueue_certificate_renewal_task(&pool, &candidate, "renewal-root-test").await?;
            if wrong_scope {
                policy.profile_id = "wrong-profile".to_owned();
            }
            let context = RenewalSignerRequestContext::new(
                source.id.clone(), certificate_renewal_idempotency_key(&candidate), verified.clone(),
                policy, extensions, None, artifact.clone(), artifact.leaf_not_before(), artifact.leaf_not_after(),
            );
            let report = run_private_ca_renewal_once_with_signer_client(
                &worker, &pool, &client, move |_| { let context = context.clone(); async move { Ok(context) } }, as_of,
            ).await?.context("claimed task")?;
            assert_eq!(report.task_id, task.task.id);
            assert!(!report.requeued);
            let code: Option<String> = sqlx::query_scalar("SELECT error_code FROM scheduler_tasks WHERE id = $1")
                .bind(&task.task.id).fetch_one(&pool).await?;
            assert_eq!(code.as_deref(), Some(expected));
            let orders: i64 = sqlx::query_scalar("SELECT count(*) FROM certificate_orders WHERE enrollment_id = (SELECT enrollment_id FROM certificate_orders WHERE id = $1)")
                .bind(&source.order_id).fetch_one(&pool).await?;
            assert_eq!(orders, 1, "rejected preflight must not create a renewal order");
            let mutation = sqlx::query("UPDATE issuer_providers SET trusted_root_sha256 = $1 WHERE id = (SELECT issuer_provider_id FROM certificate_orders WHERE id = $2)")
                .bind("1111111111111111111111111111111111111111111111111111111111111111")
                .bind(&source.order_id).execute(&pool).await;
            assert!(mutation.is_err(), "registered root must be immutable, including null");
        }
        worker.shutdown(Duration::from_secs(1)).await;
        Ok::<(), anyhow::Error>(())
    }.await;
    pool.close().await;
    let cleanup = drop_database(&maintenance_url, &database_name).await;
    result?;
    cleanup
}

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run with TEST_DATABASE_URL"]
async fn renewal_worker_marks_signer_artifact_mismatch_permanent() -> anyhow::Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(MIGRATION))
            .execute(&pool)
            .await?;
        let as_of = NaiveDateTime::parse_from_str("2027-01-21T14:30:00", "%Y-%m-%dT%H:%M:%S")?;
        let verified = verified_request();
        let extensions = requested_extensions();
        let artifact = artifact_and_validity(&verified, &extensions);
        let (source, policy, extensions) = create_source_certificate(
            &pool,
            &Uuid::new_v4().simple().to_string(),
            &verified,
            &artifact,
        )
        .await?;
        let candidate =
            db::list_certificates_due_for_renewal(&pool, as_of, chrono::Duration::hours(1), 10)
                .await?
                .into_iter()
                .find(|candidate| candidate.id == source.id)
                .context("source certificate must be due for renewal")?;
        let task =
            enqueue_certificate_renewal_task(&pool, &candidate, "renewal-permanent-test").await?;
        let (root, socket) = socket_path();
        let listener = Arc::new(bind_private_socket(&socket)?);
        let server_listener = Arc::clone(&listener);
        let signer = tokio::spawn(async move {
            serve_one(
                &server_listener,
                Arc::new(StaticMetadataSigner {
                    result: CertificateSignResult::new(
                        "wrong-renewal-serial",
                        artifact_and_validity(&verified_request(), &requested_extensions())
                            .metadata()
                            .leaf_sha256(),
                    )
                    .expect("mismatched signer result must validate its own metadata"),
                }),
            )
            .await
        });
        let client = PrivateCaSignerClient::new_with_peer_uid(
            socket.clone(),
            Duration::from_secs(1),
            current_uid(),
        );
        let context = RenewalSignerRequestContext::new(
            source.id.clone(),
            certificate_renewal_idempotency_key(&candidate),
            verified,
            policy,
            extensions,
            None,
            artifact.clone(),
            artifact.leaf_not_before(),
            artifact.leaf_not_after(),
        );
        let context_for_source = context.clone();
        let worker = SchedulerWorker::new(pool.clone(), "renewal-permanent-worker", 1, 30)?;
        let report = run_private_ca_renewal_once_with_signer_client(
            &worker,
            &pool,
            &client,
            move |_input| {
                let context = context_for_source.clone();
                async move { Ok(context) }
            },
            as_of,
        )
        .await?
        .context("permanent mismatch task must be claimed")?;
        assert_eq!(report.task_id, task.task.id);
        assert_eq!(report.attempt, 1);
        assert!(report.persisted);
        assert!(!report.requeued);
        assert!(matches!(report.outcome, WorkerOutcome::Failed(_)));
        worker.shutdown(Duration::from_secs(1)).await;
        signer.await??;
        drop(listener);

        let state = sqlx::query(
            "SELECT status, attempts, error_code
             FROM scheduler_tasks WHERE id = $1",
        )
        .bind(&task.task.id)
        .fetch_one(&pool)
        .await?;
        assert_eq!(state.try_get::<String, _>("status")?, "failed");
        assert_eq!(state.try_get::<i32, _>("attempts")?, 1);
        assert_eq!(
            state.try_get::<Option<String>, _>("error_code")?,
            Some("private_ca_signer_issuance_artifact".to_owned())
        );
        let order_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM certificate_orders
             WHERE enrollment_id = (SELECT enrollment_id FROM certificate_orders WHERE id = $1)",
        )
        .bind(&source.order_id)
        .fetch_one(&pool)
        .await?;
        assert_eq!(order_count, 2);
        let renewal_status: String = sqlx::query_scalar(
            "SELECT status FROM certificate_orders
             WHERE enrollment_id = (SELECT enrollment_id FROM certificate_orders WHERE id = $1)
             ORDER BY created_at DESC, id DESC LIMIT 1",
        )
        .bind(&source.order_id)
        .fetch_one(&pool)
        .await?;
        assert_eq!(renewal_status, "pending");
        let issued_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM issued_certificates")
            .fetch_one(&pool)
            .await?;
        assert_eq!(
            issued_count, 1,
            "permanent mismatch must not issue renewal metadata"
        );
        if socket.exists() {
            fs::remove_file(&socket)?;
        }
        fs::remove_dir(root)?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    let cleanup = drop_database(&maintenance_url, &database_name).await;
    result?;
    cleanup
}
