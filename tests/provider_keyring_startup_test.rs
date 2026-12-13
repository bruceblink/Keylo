//! Process-level checks of the real service entry point. Never connect to a
//! database, bind a listener, or use the caller's configuration.

#[cfg(unix)]
mod unix {
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        path::{Path, PathBuf},
        process::{Command, Output},
    };

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().canonicalize().unwrap();
            let path = root.join(format!(
                "keylo-keyring-startup-{}",
                uuid::Uuid::new_v4().simple()
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }

        fn run(&self, keyring: &Path, args: &[&str]) -> Output {
            Command::new(env!("CARGO_BIN_EXE_keylo"))
                .args(args)
                .current_dir(&self.0)
                .env_clear()
                .env("HOME", &self.0)
                .env("ENVIRONMENT", "test")
                .env("DATABASE_URL", "")
                .env("ALLOW_IN_MEMORY_FALLBACK", "false")
                .env("PROVIDER_CREDENTIAL_KEYRING_FILE", keyring)
                .output()
                .expect("launch isolated Keylo executable")
        }

        fn assert_no_startup_side_effects(&self) {
            for path in ["keys", "logs", ".secrets"] {
                assert!(
                    !self.0.join(path).exists(),
                    "unexpected startup side effect"
                );
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn configured_invalid_file_fails_before_service_initialization() {
        let fixture = Fixture::new();
        let malformed = fixture.0.join("synthetic-sensitive-keyring-path");
        fs::write(&malformed, b"synthetic-sensitive-keyring-content").unwrap();
        fs::set_permissions(&malformed, fs::Permissions::from_mode(0o600)).unwrap();
        for (path, expected) in [
            (
                PathBuf::new(),
                "Provider keyring requires an absolute file path without parent traversal",
            ),
            (
                PathBuf::from("relative"),
                "Provider keyring requires an absolute file path without parent traversal",
            ),
            (
                fixture.0.join("missing"),
                "Could not open provider keyring file or directory",
            ),
            (
                malformed.clone(),
                "Provider keyring configuration rejected: Invalid provider keyring configuration",
            ),
        ] {
            let output = fixture.run(&path, &[]);
            assert!(!output.status.success());
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains(expected),
                "expected stable provider keyring error"
            );
            assert!(!stderr.contains("synthetic-sensitive"));
            assert!(!String::from_utf8_lossy(&output.stdout).contains("Starting Keylo service"));
            fixture.assert_no_startup_side_effects();
        }
        fs::set_permissions(&malformed, fs::Permissions::from_mode(0o644)).unwrap();
        let output = fixture.run(&malformed, &[]);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr)
            .contains("Provider keyring file must have mode 0400 or 0600"));
        fixture.assert_no_startup_side_effects();
    }

    #[test]
    fn version_probe_does_not_load_keyring_or_initialize_service() {
        let fixture = Fixture::new();
        let output = fixture.run(&fixture.0.join("missing"), &["--version"]);
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            concat!("keylo ", env!("CARGO_PKG_VERSION"))
        );
        assert!(output.stderr.is_empty());
        fixture.assert_no_startup_side_effects();
    }
}
