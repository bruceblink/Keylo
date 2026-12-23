use super::{test_process_env_lock, Config};
use std::{env, fs, process::Command, sync::mpsc, time::Duration};

const CHILD_MODE: &str = "KEYLO_TEST_CONFIG_ENV_LOCK_CHILD";
const TEST_NAME: &str =
    "config::env_lock_tests::config_from_env_waits_for_global_environment_mutations";

/// Ensure ordinary configuration readers wait while another test mutates the process environment.
#[test]
fn config_from_env_waits_for_global_environment_mutations() {
    if env::var_os(CHILD_MODE).is_none() {
        run_isolated_test_process();
        return;
    }

    let guard = test_process_env_lock();
    env::set_var("REDIS_PASSWORD_ENC", "invalid-test-ciphertext");
    let (started_tx, started_rx) = mpsc::channel();
    let (completed_tx, completed_rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        started_tx.send(()).expect("Test reader should start");
        let _ = Config::from_env();
        completed_tx
            .send(())
            .expect("Test reader should report completion");
    });

    started_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("Test reader should reach the configuration read");
    assert!(
        completed_rx
            .recv_timeout(Duration::from_millis(100))
            .is_err(),
        "configuration read must wait while another test mutates process environment"
    );

    env::remove_var("REDIS_PASSWORD_ENC");
    drop(guard);
    completed_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("Configuration reader should continue after environment restoration");
    reader
        .join()
        .expect("Configuration reader should not panic after environment restoration");
}

fn run_isolated_test_process() {
    let child_dir = env::temp_dir().join(format!(
        "keylo-config-env-lock-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir(&child_dir).expect("Create isolated config test directory");
    let output = Command::new(env::current_exe().expect("Read current Rust test executable"))
        .env_clear()
        .env(CHILD_MODE, "1")
        .env("TMPDIR", env::temp_dir())
        .env("JWT_PRIVATE_KEY_PEM", "synthetic-private-key")
        .env("JWT_PUBLIC_KEY_PEM", "synthetic-public-key")
        .current_dir(&child_dir)
        .args(["--exact", TEST_NAME, "--test-threads=1"])
        .output();
    fs::remove_dir_all(&child_dir).expect("Remove isolated config test directory");
    let output = output.expect("Launch isolated config test subprocess");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("test result: ok. 1 passed; 0 failed;"),
        "Isolated config environment-lock test did not pass exactly once\nstdout:\n{stdout}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
