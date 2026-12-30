//! Run the real CRL scheduler and worker against a protected test signer socket.

use std::{collections::HashMap, sync::Arc, time::Duration};

use anyhow::{ensure, Context, Result};
use chrono::Utc;
use keylo::{
    private_ca_crl_publication::{run_crl_refresh_with_publication, schedule_due_crl_publications},
    private_ca_crl_signer_client::PrivateCaCrlSignerClient,
    private_ca_crl_signer_ipc::{bind_private_socket, serve_one_for_user},
    scheduler_runtime::WorkerOutcome,
    scheduler_worker::SchedulerWorker,
};
use sqlx::PgPool;

use super::{
    super::crl_signer::{response, Responder},
    CaFixture,
};

/// Publish exactly the scheduled issuer snapshots using the restricted runtime pool.
pub(super) async fn publish(
    pool: &PgPool,
    ca: &CaFixture,
    domain: &str,
    issuers: &[(&str, &str)],
) -> Result<()> {
    let mut responses = HashMap::new();
    for (issuer, name) in issuers {
        responses.insert(
            (*issuer).to_owned(),
            response(pool, ca, domain, issuer, name).await?,
        );
    }
    schedule_due_crl_publications(pool, Utc::now().timestamp()).await?;
    let socket = ca.0.join("signer.sock");
    let listener = bind_private_socket(&socket)?;
    let uid = unsafe { libc::geteuid() };
    let client = PrivateCaCrlSignerClient::new_with_peer_uid(&socket, Duration::from_secs(5), uid);
    let worker = SchedulerWorker::new(pool.clone(), "console-revocation-crl-test", 1, 60)?;
    let responder = Arc::new(Responder(responses));
    let serve = async {
        for _ in issuers {
            serve_one_for_user(&listener, uid, responder.clone()).await?;
        }
        Ok::<(), anyhow::Error>(())
    };
    let run = async {
        for _ in issuers {
            let report = run_crl_refresh_with_publication(&worker, pool, &client)
                .await?
                .context("no CRL publication task claimed")?;
            ensure!(
                report.outcome == WorkerOutcome::Succeeded && report.persisted && !report.requeued,
                "CRL publication worker failed: {:?}",
                report.outcome
            );
        }
        Ok::<(), anyhow::Error>(())
    };
    let result = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(serve, run)?;
        Ok::<(), anyhow::Error>(())
    })
    .await;
    worker.shutdown(Duration::from_secs(1)).await;
    result.context("CRL publication timed out")??;
    std::fs::remove_file(socket)?;
    Ok(())
}
