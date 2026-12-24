//! Disposable signer process used by the local T4.2 IPC acceptance.
//!
//! The process exposes only the metadata-only signer boundary. It does not
//! read keys, certificates, CSRs, or provider credentials.

#[cfg(unix)]
#[path = "private_acme_signer_result_store.rs"]
mod result_store;

#[cfg(unix)]
use keylo::{
    private_acme_signer::AcmeFinalizeSignerPolicy,
    private_acme_signer_ipc::{
        serve_acme_finalize_one_for_user, serve_acme_finalize_result_query_one_for_user,
        MAX_ACME_SIGNER_FRAME_BYTES,
    },
    private_ca_signer_ipc::{bind_private_socket, serve_one, verify_peer_uid},
    private_ca_synthetic_signer::SyntheticCertificateSigner,
};
#[cfg(unix)]
use std::time::Duration;
#[cfg(unix)]
use std::{env, error::Error, fs, path::PathBuf, sync::Arc};
#[cfg(unix)]
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    time::sleep,
};

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProcessMode {
    Normal,
    CrashBeforeRequest,
    CrashBeforeResponse,
    Acme,
    AcmeCrashAfterRead,
    AcmeDelayResponse,
    AcmePersistCompletedThenClose,
    AcmePersistRejectedThenClose,
    AcmeResultQuery,
    AcmeResultQueryDelay,
    AcmeResultQueryWrongBinding,
}

#[cfg(unix)]
struct ProcessArguments {
    socket_path: PathBuf,
    mode: ProcessMode,
    policy_json: Option<String>,
    expected_uid: Option<u32>,
    result_store: Option<(i64, PathBuf)>,
}

#[cfg(unix)]
#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let ProcessArguments {
        socket_path,
        mode,
        policy_json,
        expected_uid,
        result_store,
    } = socket_arguments()?;
    let listener = bind_private_socket(&socket_path)?;
    let signer = Arc::new(SyntheticCertificateSigner::new("process-acceptance")?);
    let result: Result<(), Box<dyn Error>> = match mode {
        ProcessMode::Normal => serve_one(&listener, signer)
            .await
            .map_err(|error| Box::new(error) as Box<dyn Error>),
        ProcessMode::CrashBeforeRequest => crash_before_request(&listener)
            .await
            .map_err(|error| Box::new(error) as Box<dyn Error>),
        ProcessMode::CrashBeforeResponse => crash_before_response(&listener)
            .await
            .map_err(|error| Box::new(error) as Box<dyn Error>),
        ProcessMode::Acme => {
            let policy = AcmeFinalizeSignerPolicy::from_config_json(
                policy_json
                    .as_deref()
                    .ok_or("ACME policy config is missing")?,
            )?;
            serve_acme_finalize_one_for_user(
                &listener,
                &policy,
                signer,
                expected_uid.ok_or("ACME expected client UID is missing")?,
            )
            .await
            .map_err(|error| Box::new(error) as Box<dyn Error>)
        }
        ProcessMode::AcmeCrashAfterRead => acme_crash_after_read(
            &listener,
            expected_uid.ok_or("ACME expected client UID is missing")?,
        )
        .await
        .map_err(|error| Box::new(error) as Box<dyn Error>),
        ProcessMode::AcmeDelayResponse => acme_delay_response(
            &listener,
            expected_uid.ok_or("ACME expected client UID is missing")?,
        )
        .await
        .map_err(|error| Box::new(error) as Box<dyn Error>),
        ProcessMode::AcmePersistCompletedThenClose | ProcessMode::AcmePersistRejectedThenClose => {
            serve_persist_then_close(
                &listener,
                policy_json
                    .as_deref()
                    .ok_or("ACME policy config is missing")?,
                expected_uid.ok_or("ACME expected client UID is missing")?,
                result_store.ok_or("ACME result store is missing")?,
                mode == ProcessMode::AcmePersistRejectedThenClose,
            )
            .await
        }
        ProcessMode::AcmeResultQuery | ProcessMode::AcmeResultQueryDelay => {
            serve_result_query(
                &listener,
                policy_json
                    .as_deref()
                    .ok_or("ACME policy config is missing")?,
                expected_uid.ok_or("ACME expected client UID is missing")?,
                result_store.ok_or("ACME result store is missing")?,
                mode == ProcessMode::AcmeResultQueryDelay,
            )
            .await
        }
        ProcessMode::AcmeResultQueryWrongBinding => wrong_result_query_binding(
            &listener,
            expected_uid.ok_or("ACME expected client UID is missing")?,
        )
        .await
        .map_err(|error| Box::new(error) as Box<dyn Error>),
    };
    drop(listener);
    let cleanup_result = fs::remove_file(&socket_path);

    match (result, cleanup_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), _) => Err(error),
        (Ok(()), Err(error)) => Err(Box::new(error) as Box<dyn Error>),
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("private_ca_signer_process requires a Unix platform");
    std::process::exit(1);
}

#[cfg(unix)]
fn socket_arguments() -> Result<ProcessArguments, Box<dyn Error>> {
    let mut arguments = env::args_os().skip(1);
    let Some(path) = arguments.next() else {
        return Err(
            "usage: private_ca_signer_process <unix_socket_path> [crash-before-request|crash-before-response]"
                .into(),
        );
    };
    let mode = match arguments.next().as_deref() {
        None => ProcessMode::Normal,
        Some(mode) if mode == "normal" => ProcessMode::Normal,
        Some(mode) if mode == "crash-before-request" => ProcessMode::CrashBeforeRequest,
        Some(mode) if mode == "crash-before-response" => ProcessMode::CrashBeforeResponse,
        Some(mode) if mode == "acme" => ProcessMode::Acme,
        Some(mode) if mode == "acme-crash-after-read" => ProcessMode::AcmeCrashAfterRead,
        Some(mode) if mode == "acme-delay-response" => ProcessMode::AcmeDelayResponse,
        Some(mode) if mode == "acme-persist-completed-then-close" => {
            ProcessMode::AcmePersistCompletedThenClose
        }
        Some(mode) if mode == "acme-persist-rejected-then-close" => {
            ProcessMode::AcmePersistRejectedThenClose
        }
        Some(mode) if mode == "acme-result-query" => ProcessMode::AcmeResultQuery,
        Some(mode) if mode == "acme-result-query-delay" => ProcessMode::AcmeResultQueryDelay,
        Some(mode) if mode == "acme-result-query-wrong-binding" => {
            ProcessMode::AcmeResultQueryWrongBinding
        }
        Some(_) => return Err(
            "usage: private_ca_signer_process <socket> [mode [ACME-policy-json ACME-client-uid]]"
                .into(),
        ),
    };
    let (policy_json, expected_uid) = if matches!(
        mode,
        ProcessMode::Acme
            | ProcessMode::AcmeCrashAfterRead
            | ProcessMode::AcmeDelayResponse
            | ProcessMode::AcmePersistCompletedThenClose
            | ProcessMode::AcmePersistRejectedThenClose
            | ProcessMode::AcmeResultQuery
            | ProcessMode::AcmeResultQueryDelay
            | ProcessMode::AcmeResultQueryWrongBinding
    ) {
        let config = arguments
            .next()
            .ok_or("ACME signer mode requires its expected policy config")?
            .into_string()
            .map_err(|_| "ACME policy config must be UTF-8")?;
        let uid = arguments
            .next()
            .ok_or("ACME signer mode requires an expected client UID")?
            .to_string_lossy()
            .parse::<u32>()?;
        (Some(config), Some(uid))
    } else {
        (None, None)
    };
    let result_store = if matches!(
        mode,
        ProcessMode::AcmePersistCompletedThenClose
            | ProcessMode::AcmePersistRejectedThenClose
            | ProcessMode::AcmeResultQuery
            | ProcessMode::AcmeResultQueryDelay
            | ProcessMode::AcmeResultQueryWrongBinding
    ) {
        let attempt = arguments
            .next()
            .ok_or("ACME result store requires an attempt")?
            .to_string_lossy()
            .parse::<i64>()?;
        let path = arguments
            .next()
            .ok_or("ACME result store path is missing")?;
        Some((attempt, path.into()))
    } else {
        None
    };
    if arguments.next().is_some() {
        return Err(
            "usage: private_ca_signer_process <socket> [mode [ACME-policy-json ACME-client-uid]]"
                .into(),
        );
    }
    Ok(ProcessArguments {
        socket_path: path.into(),
        mode,
        policy_json,
        expected_uid,
        result_store,
    })
}

#[cfg(unix)]
async fn serve_persist_then_close(
    listener: &UnixListener,
    policy_json: &str,
    expected_uid: u32,
    store: (i64, PathBuf),
    reject: bool,
) -> Result<(), Box<dyn Error>> {
    let policy = AcmeFinalizeSignerPolicy::from_config_json(policy_json)?;
    let signer = result_store::PersistThenCloseSigner::new(store.1, store.0, reject)?;
    serve_acme_finalize_one_for_user(listener, &policy, Arc::new(signer), expected_uid)
        .await
        .map_err(|error| Box::new(error) as Box<dyn Error>)
}

#[cfg(unix)]
async fn serve_result_query(
    listener: &UnixListener,
    policy_json: &str,
    expected_uid: u32,
    store: (i64, PathBuf),
    delay: bool,
) -> Result<(), Box<dyn Error>> {
    let policy = AcmeFinalizeSignerPolicy::from_config_json(policy_json)?;
    let reader = result_store::FileResultReader::new(store.1, store.0);
    if delay {
        sleep(Duration::from_secs(2)).await;
    }
    serve_acme_finalize_result_query_one_for_user(listener, &policy, &reader, expected_uid)
        .await
        .map_err(|error| Box::new(error) as Box<dyn Error>)
}

#[cfg(unix)]
async fn crash_before_request(listener: &UnixListener) -> std::io::Result<()> {
    let (stream, _) = listener.accept().await?;
    drop(stream);
    Err(std::io::Error::other(
        "test signer exit before request processing",
    ))
}

#[cfg(unix)]
async fn crash_before_response(listener: &UnixListener) -> std::io::Result<()> {
    let (mut stream, _) = listener.accept().await?;
    read_one_request_frame(&mut stream, keylo::private_ca_signer_ipc::MAX_FRAME_BYTES).await?;
    Err(std::io::Error::other(
        "test signer exit before response write",
    ))
}

#[cfg(unix)]
async fn read_one_request_frame(stream: &mut UnixStream, max_bytes: usize) -> std::io::Result<()> {
    let mut header = [0_u8; 4];
    stream.read_exact(&mut header).await?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "request frame length outside the test boundary",
        ));
    }
    let mut payload = vec![0_u8; length];
    stream.read_exact(&mut payload).await?;
    Ok(())
}

#[cfg(unix)]
async fn acme_crash_after_read(listener: &UnixListener, expected_uid: u32) -> std::io::Result<()> {
    let (mut stream, _) = listener.accept().await?;
    verify_peer_uid(&stream, expected_uid).map_err(|error| {
        std::io::Error::new(std::io::ErrorKind::PermissionDenied, error.to_string())
    })?;
    read_one_request_frame(&mut stream, MAX_ACME_SIGNER_FRAME_BYTES).await?;
    Err(std::io::Error::other(
        "test ACME signer exit after request read",
    ))
}

#[cfg(unix)]
async fn acme_delay_response(listener: &UnixListener, expected_uid: u32) -> std::io::Result<()> {
    let (mut stream, _) = listener.accept().await?;
    verify_peer_uid(&stream, expected_uid).map_err(|error| {
        std::io::Error::new(std::io::ErrorKind::PermissionDenied, error.to_string())
    })?;
    read_one_request_frame(&mut stream, MAX_ACME_SIGNER_FRAME_BYTES).await?;
    sleep(Duration::from_secs(2)).await;
    Ok(())
}

#[cfg(unix)]
async fn wrong_result_query_binding(
    listener: &UnixListener,
    expected_uid: u32,
) -> std::io::Result<()> {
    let (mut stream, _) = listener.accept().await?;
    verify_peer_uid(&stream, expected_uid).map_err(|error| {
        std::io::Error::new(std::io::ErrorKind::PermissionDenied, error.to_string())
    })?;
    let mut header = [0_u8; 4];
    stream.read_exact(&mut header).await?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > 4096 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "test result query frame is outside the boundary",
        ));
    }
    let mut bytes = vec![0_u8; length];
    stream.read_exact(&mut bytes).await?;
    let mut binding: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(std::io::Error::other)?;
    binding["admission_id"] = serde_json::json!("different-admission");
    let response = serde_json::to_vec(&serde_json::json!({
        "status": "not_found",
        "binding": binding,
    }))
    .map_err(std::io::Error::other)?;
    let length = u32::try_from(response.len()).map_err(std::io::Error::other)?;
    stream.write_all(&length.to_be_bytes()).await?;
    stream.write_all(&response).await?;
    Ok(())
}
