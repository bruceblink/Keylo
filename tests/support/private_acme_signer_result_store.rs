use anyhow::{Context, Result};
use keylo::private_acme_signer::AcmeFinalizeSignerPolicy;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::{fs::OpenOptionsExt, fs::PermissionsExt},
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct TestSignerResultRecord {
    pub(crate) version: u8,
    pub(crate) admission_id: String,
    pub(crate) attempt: i64,
    pub(crate) request_sha256: String,
    pub(crate) public_key_sha256: String,
    pub(crate) policy_sha256: String,
    pub(crate) status: String,
    pub(crate) serial_number: Option<String>,
    pub(crate) certificate_sha256: Option<String>,
    pub(crate) error_code: Option<String>,
    pub(crate) sign_count: u32,
}

pub(crate) struct TestResultStore {
    directory: PathBuf,
    path: PathBuf,
}

impl TestResultStore {
    pub(crate) fn new() -> Result<Self> {
        let directory = PathBuf::from("/tmp").join(format!(
            "klo-acme-{}",
            &Uuid::new_v4().simple().to_string()[..12]
        ));
        fs::create_dir(&directory)?;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        Ok(Self {
            path: directory.join("result.json"),
            directory,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn write_new(&self, record: &TestSignerResultRecord) -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&self.path)?;
        serde_json::to_writer(&mut file, record)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    }

    pub(crate) fn replace(&self, record: &TestSignerResultRecord) -> Result<()> {
        if self.path.exists() {
            fs::remove_file(&self.path)?;
        }
        self.write_new(record)
    }

    pub(crate) fn read(&self) -> Result<TestSignerResultRecord> {
        let bytes = fs::read(&self.path).context("test signer result record must exist")?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub(crate) fn write_pending(
        &self,
        policy: &AcmeFinalizeSignerPolicy,
        attempt: i64,
    ) -> Result<()> {
        self.write_new(&TestSignerResultRecord {
            version: 1,
            admission_id: policy.admission_id().to_owned(),
            attempt,
            request_sha256: policy.request_sha256().to_owned(),
            public_key_sha256: policy.public_key_sha256().to_owned(),
            policy_sha256: policy.policy_sha256(),
            status: "pending".to_owned(),
            serial_number: None,
            certificate_sha256: None,
            error_code: None,
            sign_count: 0,
        })
    }
}

impl Drop for TestResultStore {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let _ = fs::remove_dir(&self.directory);
    }
}
