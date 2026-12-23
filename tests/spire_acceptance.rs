//! Acceptance scaffold for consuming an external SPIRE X.509-SVID and bundle.
//!
//! The ordinary tests only inspect the tracked fixture and exercise the same
//! URI and trust-bundle adapters used by the machine mTLS path. The ignored
//! Docker target checks the Compose configuration. The complete local runtime
//! smoke is implemented by scripts/spire_fixture_acceptance.sh.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use keylo::{
    mtls_identity::parse_spiffe_uri, mtls_trust_bundle_runtime::MachineTrustBundleRuntime,
};
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf, process::Command};

const SPIRE_VERSION: &str = "1.17.0";
const SPIFFE_TRUST_DOMAIN: &str = "keylo.test";
const STATIC_SVID_URI: &str = "spiffe://keylo.test/workload/keylo-acceptance";
const AGENT_WORKLOAD_API_SOCKET: &str = "/run/spire/agent/public/api.sock";
const SPIRE_SMOKE_SCRIPT: &str = "scripts/spire_fixture_acceptance.sh";

fn spire_fixture_path(file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/spire")
        .join(file)
}

fn fixture_text(file: &str) -> String {
    let path = spire_fixture_path(file);
    fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!("SPIRE fixture {} must be readable: {error}", path.display())
    })
}

fn der_as_pem_bundle(der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let body = encoded
        .as_bytes()
        .chunks(64)
        .map(|chunk| std::str::from_utf8(chunk).expect("base64 output is UTF-8"))
        .collect::<Vec<_>>()
        .join("\n");
    format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n")
}

#[test]
fn spire_fixture_pins_official_images_and_unix_workload_api() {
    for file in ["compose.yaml", "server.conf", "agent.conf"] {
        assert!(
            spire_fixture_path(file).is_file(),
            "SPIRE fixture file is missing: {}",
            spire_fixture_path(file).display()
        );
    }

    let compose = fixture_text("compose.yaml");
    assert!(compose.contains(&format!(
        "image: ghcr.io/spiffe/spire-server:{SPIRE_VERSION}"
    )));
    assert!(compose.contains(&format!(
        "image: ghcr.io/spiffe/spire-agent:{SPIRE_VERSION}"
    )));
    assert!(compose.contains(AGENT_WORKLOAD_API_SOCKET));
    assert!(compose.contains("/opt/spire/bin/spire-agent\n        - healthcheck"));

    let smoke_script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(SPIRE_SMOKE_SCRIPT);
    assert!(
        smoke_script.is_file(),
        "SPIRE smoke script is missing: {}",
        smoke_script.display()
    );

    let server = fixture_text("server.conf");
    assert!(server.contains(&format!("trust_domain = \"{SPIFFE_TRUST_DOMAIN}\"")));
    assert!(server.contains("socket_path = \"/run/spire/server/private/api.sock\""));

    let agent = fixture_text("agent.conf");
    assert!(agent.contains(&format!("trust_domain = \"{SPIFFE_TRUST_DOMAIN}\"")));
    assert!(agent.contains(&format!("socket_path = \"{AGENT_WORKLOAD_API_SOCKET}\"")));
    assert!(agent.contains("WorkloadAttestor \"unix\""));
}

#[test]
fn static_svid_uri_and_bundle_metadata_are_consumable() {
    let candidate = parse_spiffe_uri(STATIC_SVID_URI).expect("static X.509-SVID URI must parse");
    assert_eq!(candidate.trust_domain(), SPIFFE_TRUST_DOMAIN);
    assert_eq!(candidate.workload_path(), "/workload/keylo-acceptance");
    assert_eq!(candidate.canonical_uri(), STATIC_SVID_URI);

    let root_der = include_bytes!("fixtures/root.der");
    let bundle_pem = der_as_pem_bundle(root_der);
    let expected_sha256 = hex::encode(Sha256::digest(bundle_pem.as_bytes()));
    let runtime = MachineTrustBundleRuntime::new();
    let metadata = runtime
        .publish(
            1,
            "platform",
            candidate.trust_domain(),
            bundle_pem.as_bytes(),
            Some(&expected_sha256),
            Some(1),
        )
        .expect("static SPIRE trust bundle must publish");

    assert_eq!(metadata.version, 1);
    assert_eq!(metadata.scope, "platform");
    assert_eq!(metadata.trust_domain, SPIFFE_TRUST_DOMAIN);
    assert_eq!(metadata.bundle.certificate_count, 1);
    assert_eq!(metadata.bundle.sha256, expected_sha256);

    let snapshot = runtime
        .snapshot()
        .expect("trust bundle snapshot must be readable")
        .expect("trust bundle snapshot must exist");
    assert_eq!(snapshot.metadata, metadata);
    assert_eq!(snapshot.roots.len(), 1);
}

#[test]
#[ignore = "requires Docker and the local SPIRE smoke environment"]
fn spire_docker_runtime_acceptance() {
    let fixture_dir = spire_fixture_path("");
    let status = Command::new("docker")
        .args(["compose", "-f", "compose.yaml", "config", "--quiet"])
        .current_dir(&fixture_dir)
        .status()
        .expect("Docker is required for the SPIRE runtime acceptance");
    assert!(
        status.success(),
        "SPIRE Docker Compose configuration is invalid"
    );
}
