//! Start and stop Console workers with the public service.

use keylo::config::KeyloMode;
use sqlx::PgPool;
use std::sync::Arc;
use tokio::{sync::watch, task::JoinHandle};

pub(super) struct ConsoleWorkers {
    stop: watch::Sender<bool>,
    dictionary: JoinHandle<()>,
    approval: JoinHandle<()>,
}

impl ConsoleWorkers {
    /// Start workers only for modes that enable organization management.
    pub(super) fn start(mode: &KeyloMode, pool: Option<&Arc<PgPool>>) -> Option<Self> {
        let (KeyloMode::StandaloneAdmin | KeyloMode::SaasPlatform, Some(pool)) = (mode, pool)
        else {
            return None;
        };
        let (stop, shutdown) = watch::channel(false);
        let dictionary = tokio::spawn(keylo::keylo_console::dictionary_job_worker::run(
            Arc::clone(pool),
            shutdown.clone(),
        ));
        let approval = tokio::spawn(keylo::keylo_console::approval_expiry::run(
            Arc::clone(pool),
            shutdown,
        ));
        Some(Self {
            stop,
            dictionary,
            approval,
        })
    }

    pub(super) async fn stop(self) {
        let _ = self.stop.send(true);
        for (name, task) in [("dictionary", self.dictionary), ("approval", self.approval)] {
            if let Err(error) = task.await {
                tracing::warn!(worker = name, %error, "Console worker stopped unexpectedly");
            }
        }
    }
}
