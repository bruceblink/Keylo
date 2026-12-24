#![cfg(unix)]

use std::{fs, path::PathBuf, process::Command, time::Duration};

use anyhow::{ensure, Result};
use keylo::{
    db::private_ca_renewal_signer_call::RenewalSignerCallIdentity,
    private_ca_csr::verify_csr_and_extract_extensions,
    private_ca_policy::{CertificateRequestPolicy, ProfileType},
    private_ca_renewal_issuer::{
        renewal_issuer_policy_sha256, RenewalIssuerClient, RenewalIssuerLookup, RenewalIssuerPolicy,
    },
};
use sha2::{Digest, Sha256};

#[path = "support/renewal_issuer_process.rs"]
mod renewal_issuer_process;
use renewal_issuer_process::TestRenewalCa;

fn csr() -> Result<Vec<u8>> {
    let output = Command::new("openssl")
        .args([
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            "/dev/null",
            "-outform",
            "DER",
            "-subj",
            "/CN=server.keylo.test",
            "-addext",
            "subjectAltName=DNS:server.keylo.test",
            "-addext",
            "extendedKeyUsage=serverAuth",
            "-addext",
            "keyUsage=critical,digitalSignature",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
        ])
        .output()?;
    ensure!(output.status.success(), "test CSR generation failed");
    Ok(output.stdout)
}

fn policy(ca: &TestRenewalCa, csr: &[u8]) -> Result<RenewalIssuerPolicy> {
    let (request, _) = verify_csr_and_extract_extensions(csr).expect("valid test CSR");
    let policy = CertificateRequestPolicy::for_profile(
        "keylo.test",
        "profile-1",
        ProfileType::Server,
        86400,
    );
    let identity = RenewalSignerCallIdentity {
        order_id: "order-1".into(),
        source_certificate_id: "source-1".into(),
        tenant_id: Some("tenant-1".into()),
        organization_id: Some("organization-1".into()),
        trust_domain_id: "domain-1".into(),
        profile_id: "profile-1".into(),
        issuer_provider_id: "issuer-1".into(),
        trusted_root_sha256: ca.root_sha256().into(),
        request_sha256: request.request_sha256().into(),
        policy_sha256: renewal_issuer_policy_sha256(&policy, None, 86400),
    };
    Ok(RenewalIssuerPolicy::new(identity, policy, None, 86400)?)
}

#[tokio::test]
async fn timeout_recovers_saved_result_after_issuer_restart_without_resigning() -> Result<()> {
    let ca = TestRenewalCa::new()?;
    let csr = csr()?;
    let policy = policy(&ca, &csr)?;
    let uid = unsafe { libc::geteuid() };
    let client = RenewalIssuerClient::new(ca.socket_path(), uid, Duration::from_secs(5));
    let process = ca.start(&policy, 600)?;
    assert_eq!(client.query(&policy).await?, RenewalIssuerLookup::NotFound);
    let short = RenewalIssuerClient::new(ca.socket_path(), uid, Duration::from_millis(150));
    assert!(short.issue(&policy, &csr).await.is_err());
    assert_eq!(client.query(&policy).await?, RenewalIssuerLookup::Pending);
    let receipt = wait_for_result(&client, &policy).await?;
    let chain = client.artifact(&policy, &receipt).await?;
    assert_eq!(chain.len(), 3);
    assert_eq!(ca.sign_count()?, 1);
    drop(process);
    let _process = ca.start(&policy, 0)?;
    let recovered = wait_for_result(&client, &policy).await?;
    assert_eq!(receipt, recovered);
    assert_eq!(chain, client.artifact(&policy, &recovered).await?);
    assert_eq!(client.issue(&policy, &csr).await?, receipt);
    assert_eq!(ca.sign_count()?, 1);
    Ok(())
}

async fn wait_for_result(
    client: &RenewalIssuerClient,
    policy: &RenewalIssuerPolicy,
) -> Result<keylo::private_ca_renewal_issuer::RenewalIssuerReceipt> {
    for _ in 0..100 {
        if let RenewalIssuerLookup::Completed(receipt) = client.query(policy).await? {
            return Ok(receipt);
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    anyhow::bail!("issuer result remained unresolved")
}

#[tokio::test]
async fn wrong_peer_and_csr_never_sign() -> Result<()> {
    let ca = TestRenewalCa::new()?;
    let csr = csr()?;
    let policy = policy(&ca, &csr)?;
    let _process = ca.start(&policy, 0)?;
    let uid = unsafe { libc::geteuid() };
    let wrong_peer = RenewalIssuerClient::new(
        ca.socket_path(),
        uid.wrapping_add(1),
        Duration::from_secs(2),
    );
    assert!(wrong_peer.issue(&policy, &csr).await.is_err());
    let client = RenewalIssuerClient::new(ca.socket_path(), uid, Duration::from_secs(2));
    let mut damaged = csr.clone();
    *damaged.last_mut().expect("CSR bytes") ^= 1;
    assert!(client.issue(&policy, &damaged).await.is_err());
    assert_eq!(client.query(&policy).await?, RenewalIssuerLookup::NotFound);
    assert_eq!(ca.sign_count()?, 0);
    Ok(())
}

#[tokio::test]
async fn interrupted_issuer_keeps_claim_pending_without_resigning() -> Result<()> {
    let ca = TestRenewalCa::new()?;
    let csr = csr()?;
    let policy = policy(&ca, &csr)?;
    let uid = unsafe { libc::geteuid() };
    let process = ca.start(&policy, 5000)?;
    let short = RenewalIssuerClient::new(ca.socket_path(), uid, Duration::from_millis(150));
    assert!(short.issue(&policy, &csr).await.is_err());
    let client = RenewalIssuerClient::new(ca.socket_path(), uid, Duration::from_secs(2));
    assert_eq!(client.query(&policy).await?, RenewalIssuerLookup::Pending);
    drop(process);
    let _restarted = ca.start(&policy, 0)?;
    assert_eq!(client.query(&policy).await?, RenewalIssuerLookup::Pending);
    assert!(client.issue(&policy, &csr).await.is_err());
    assert_eq!(ca.sign_count()?, 0);
    Ok(())
}

#[tokio::test]
async fn preconnected_session_sends_nothing_until_used() -> Result<()> {
    let ca = TestRenewalCa::new()?;
    let csr = csr()?;
    let policy = policy(&ca, &csr)?;
    let _process = ca.start(&policy, 0)?;
    let uid = unsafe { libc::geteuid() };
    let client = RenewalIssuerClient::new(ca.socket_path(), uid, Duration::from_secs(2));
    let session = client.connect_issue(&policy).await?;
    assert_eq!(client.query(&policy).await?, RenewalIssuerLookup::NotFound);
    drop(session);
    assert_eq!(ca.sign_count()?, 0);
    let receipt = client.connect_issue(&policy).await?.issue(&csr).await?;
    assert_eq!(
        client.query(&policy).await?,
        RenewalIssuerLookup::Completed(receipt)
    );
    assert_eq!(ca.sign_count()?, 1);
    Ok(())
}

fn store_path(ca: &TestRenewalCa, policy: &RenewalIssuerPolicy, suffix: &str) -> PathBuf {
    let key = hex::encode(Sha256::digest(policy.identity().order_id.as_bytes()));
    ca.socket_path()
        .parent()
        .expect("CA directory")
        .join("store")
        .join(format!("{key}.{suffix}"))
}

#[tokio::test]
async fn recovers_verified_temporary_result_and_rejects_corruption() -> Result<()> {
    let ca = TestRenewalCa::new()?;
    let csr = csr()?;
    let policy = policy(&ca, &csr)?;
    let uid = unsafe { libc::geteuid() };
    let process = ca.start(&policy, 0)?;
    let client = RenewalIssuerClient::new(ca.socket_path(), uid, Duration::from_secs(5));
    let receipt = client.issue(&policy, &csr).await?;
    drop(process);
    let result = store_path(&ca, &policy, "result");
    let temporary = store_path(&ca, &policy, "result-tmp");
    fs::rename(&result, &temporary)?;
    let original = fs::read(&temporary)?;
    let mut corrupted: serde_json::Value = serde_json::from_slice(&original)?;
    corrupted["serial"] = serde_json::json!("wrong-serial");
    fs::write(&temporary, serde_json::to_vec(&corrupted)?)?;
    let _process = ca.start(&policy, 0)?;
    assert!(client.query(&policy).await.is_err());
    assert!(!result.exists());
    assert_eq!(ca.sign_count()?, 1);
    fs::write(&temporary, original)?;
    assert_eq!(
        client.query(&policy).await?,
        RenewalIssuerLookup::Completed(receipt.clone())
    );
    assert!(result.exists());
    assert!(!temporary.exists());
    assert_eq!(client.issue(&policy, &csr).await?, receipt);
    assert_eq!(ca.sign_count()?, 1);
    Ok(())
}

#[tokio::test]
async fn shared_store_allows_only_one_signer_process() -> Result<()> {
    let ca = TestRenewalCa::new()?;
    let csr = csr()?;
    let policy = policy(&ca, &csr)?;
    let _first = ca.start_named(&policy, 300, "issuer.sock")?;
    let _second = ca.start_named(&policy, 300, "issuer-2.sock")?;
    let uid = unsafe { libc::geteuid() };
    let first = RenewalIssuerClient::new(ca.socket_path(), uid, Duration::from_secs(5));
    let second = RenewalIssuerClient::new(
        ca.socket_path().with_file_name("issuer-2.sock"),
        uid,
        Duration::from_secs(5),
    );
    let (a, b) = tokio::join!(first.issue(&policy, &csr), second.issue(&policy, &csr));
    assert!(a.is_ok() || b.is_ok());
    let recovered = wait_for_result(&first, &policy).await?;
    for receipt in [a.ok(), b.ok()].into_iter().flatten() {
        assert_eq!(receipt, recovered);
    }
    assert_eq!(ca.sign_count()?, 1);
    Ok(())
}

#[tokio::test]
async fn incomplete_staging_is_ignored_and_incomplete_claim_fails_closed() -> Result<()> {
    let ca = TestRenewalCa::new()?;
    let csr = csr()?;
    let policy = policy(&ca, &csr)?;
    let store = store_path(&ca, &policy, "claim");
    fs::write(
        store.parent().expect("store").join(".renewal-incomplete"),
        b"{",
    )?;
    let _process = ca.start(&policy, 0)?;
    let client = RenewalIssuerClient::new(
        ca.socket_path(),
        unsafe { libc::geteuid() },
        Duration::from_secs(5),
    );
    assert_eq!(client.query(&policy).await?, RenewalIssuerLookup::NotFound);
    fs::write(&store, b"{")?;
    assert!(client.query(&policy).await.is_err());
    assert!(client.issue(&policy, &csr).await.is_err());
    assert_eq!(ca.sign_count()?, 0);
    Ok(())
}
