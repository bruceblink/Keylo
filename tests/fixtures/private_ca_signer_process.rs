//! Disposable signer process used by the local T4.2 IPC acceptance.
//!
//! The process exposes only the metadata-only signer boundary. It does not
//! read keys, certificates, CSRs, or provider credentials.

#[cfg(unix)]
use keylo::{
    private_ca_signer_ipc::serve_one, private_ca_synthetic_signer::SyntheticCertificateSigner,
};
#[cfg(unix)]
use std::{env, error::Error, fs, path::PathBuf, sync::Arc};
#[cfg(unix)]
use tokio::{
    io::AsyncReadExt,
    net::{UnixListener, UnixStream},
};

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProcessMode {
    Normal,
    CrashBeforeRequest,
    CrashBeforeResponse,
}

#[cfg(unix)]
#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let (socket_path, mode) = socket_arguments()?;
    if socket_path.exists() {
        return Err(format!("signer socket already exists: {}", socket_path.display()).into());
    }

    let listener = UnixListener::bind(&socket_path)?;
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
fn socket_arguments() -> Result<(PathBuf, ProcessMode), Box<dyn Error>> {
    let mut arguments = env::args_os().skip(1);
    let Some(path) = arguments.next() else {
        return Err(
            "usage: private_ca_signer_process <unix_socket_path> [crash-before-request|crash-before-response]"
                .into(),
        );
    };
    let mode = match arguments.next().as_deref() {
        None => ProcessMode::Normal,
        Some(mode) if mode == "crash-before-request" => ProcessMode::CrashBeforeRequest,
        Some(mode) if mode == "crash-before-response" => ProcessMode::CrashBeforeResponse,
        Some(_) => {
            return Err(
                "usage: private_ca_signer_process <unix_socket_path> [crash-before-request|crash-before-response]"
                    .into(),
            )
        }
    };
    if arguments.next().is_some() {
        return Err(
            "usage: private_ca_signer_process <unix_socket_path> [crash-before-request|crash-before-response]"
                .into(),
        );
    }
    Ok((path.into(), mode))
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
    read_one_request_frame(&mut stream).await?;
    Err(std::io::Error::other(
        "test signer exit before response write",
    ))
}

#[cfg(unix)]
async fn read_one_request_frame(stream: &mut UnixStream) -> std::io::Result<()> {
    let mut header = [0_u8; 4];
    stream.read_exact(&mut header).await?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > keylo::private_ca_signer_ipc::MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "request frame length outside the test boundary",
        ));
    }
    let mut payload = vec![0_u8; length];
    stream.read_exact(&mut payload).await?;
    Ok(())
}
