//! OAuth 传输回归使用的 Rust loopback HTTPS 本地测试服务。
//!
//! 服务使用本机 OpenSSL 创建临时私有 CA，并通过 rustls 提供 provider
//! 端点。启动清单和请求计数通过标准输出与 Rust 测试进程通信，所有网络
//! 连接只监听 loopback，不访问外部网络。

use base64::{engine::general_purpose::STANDARD, Engine as _};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    ServerConfig,
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{oneshot, Mutex},
};
use tokio_rustls::{server::TlsStream, TlsAcceptor};
use uuid::Uuid;

#[derive(Debug)]
struct FixtureState {
    client_id: String,
    client_secret: String,
    code: String,
    token: String,
    redirect_uri: String,
    username: String,
    subject: String,
    issued: bool,
    exchange: u64,
    userinfo: u64,
}

struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

struct Response {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
}

/// 使用 OpenSSL 生成测试证书材料；输出和错误都不写入测试日志。
fn run_openssl(directory: &Path, args: &[&str]) {
    let status = Command::new("openssl")
        .args(args)
        .current_dir(directory)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("OpenSSL is required by the Rust HTTPS fixture");
    assert!(status.success(), "OpenSSL fixture command failed: {args:?}");
}

/// 创建只用于本次进程的 CA、服务器密钥和带 DNS SAN 的服务器证书。
fn generate_certificates(directory: &Path) {
    fs::write(
        directory.join("server.ext"),
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,DNS:keylo-r15.test,DNS:provider-r15.test\n",
    )
    .expect("write HTTPS fixture extensions");
    run_openssl(
        directory,
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-sha256",
            "-days",
            "1",
            "-subj",
            "/CN=Keylo isolated OAuth test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
        ],
    );
    run_openssl(
        directory,
        &[
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-sha256",
            "-subj",
            "/CN=localhost",
            "-keyout",
            "server.key",
            "-out",
            "server.csr",
        ],
    );
    run_openssl(
        directory,
        &[
            "x509",
            "-req",
            "-in",
            "server.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "1",
            "-sha256",
            "-extfile",
            "server.ext",
            "-out",
            "server.pem",
        ],
    );
}

/// 从 PEM 文件读取 DER 内容，供 rustls 构造服务器配置。
fn pem_der(path: &Path, label: &str) -> Vec<u8> {
    let text = fs::read_to_string(path).expect("read fixture PEM");
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let encoded = text
        .split_once(&begin)
        .and_then(|(_, rest)| rest.split_once(&end).map(|(body, _)| body))
        .expect("fixture PEM markers")
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect::<Vec<_>>();
    STANDARD.decode(encoded).expect("decode fixture PEM")
}

/// 构造只接受服务器端 TLS 连接的本地测试服务配置。
fn load_tls_acceptor(directory: &Path) -> TlsAcceptor {
    let certificate = CertificateDer::from(pem_der(&directory.join("server.pem"), "CERTIFICATE"));
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pem_der(
        &directory.join("server.key"),
        "PRIVATE KEY",
    )));
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .expect("build fixture rustls configuration");
    TlsAcceptor::from(Arc::new(config))
}

/// 读取一条有限大小的 HTTP/1.1 请求，并按 Content-Length 读取请求体。
async fn read_request(stream: &mut TlsStream<TcpStream>) -> Option<Request> {
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 4096];
    let header_end = loop {
        let count = stream.read(&mut chunk).await.ok()?;
        if count == 0 {
            return None;
        }
        bytes.extend_from_slice(&chunk[..count]);
        if let Some(position) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
        // 限制请求头大小，避免测试服务因异常输入无限增长内存。
        if bytes.len() > 64 * 1024 {
            return None;
        }
    };
    let header_text = std::str::from_utf8(&bytes[..header_end]).ok()?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next()?.split_whitespace().collect::<Vec<_>>();
    if request_line.len() != 3 {
        return None;
    }
    let mut headers = Vec::new();
    let mut content_length = 0_usize;
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':')?;
        let value = value.trim().to_owned();
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value.parse().ok()?;
        }
        headers.push((name.to_ascii_lowercase(), value));
    }
    let mut body = bytes[header_end..].to_vec();
    while body.len() < content_length {
        let count = stream.read(&mut chunk).await.ok()?;
        if count == 0 {
            return None;
        }
        body.extend_from_slice(&chunk[..count]);
    }
    body.truncate(content_length);
    Some(Request {
        method: request_line[0].to_owned(),
        path: request_line[1].to_owned(),
        headers,
        body,
    })
}

/// 按不区分大小写的名称读取请求头。
fn header<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request
        .headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// 将结构化响应编码为本地测试服务使用的 JSON HTTP 响应。
fn json_response(status: u16, value: serde_json::Value) -> Response {
    Response {
        status,
        content_type: "application/json",
        body: serde_json::to_vec(&value).expect("serialize fixture JSON"),
    }
}

/// 处理 OAuth token 和 userinfo 两个端点，并记录成功或失败请求次数。
async fn handle_request(request: Request, state: &Arc<Mutex<FixtureState>>) -> Response {
    if request.method == "POST" && request.path == "/token" {
        let form = url::form_urlencoded::parse(&request.body)
            .into_owned()
            .collect::<std::collections::HashMap<_, _>>();
        let mut state = state.lock().await;
        state.exchange += 1;
        let valid = !state.issued
            && form.get("client_id") == Some(&state.client_id)
            && form.get("client_secret") == Some(&state.client_secret)
            && form.get("code") == Some(&state.code)
            && form.get("grant_type") == Some(&"authorization_code".to_owned())
            && form.get("redirect_uri") == Some(&state.redirect_uri);
        if valid {
            state.issued = true;
            return json_response(
                200,
                serde_json::json!({
                    "access_token": state.token,
                    "token_type": "Bearer",
                    "refresh_token": "synthetic-fixture-refresh",
                    "scope": "profile email",
                    "expires_in": 60
                }),
            );
        }
        return json_response(400, serde_json::json!({"error": "invalid_grant"}));
    }
    if request.method == "GET" && request.path == "/userinfo" {
        let mut state = state.lock().await;
        state.userinfo += 1;
        let expected_authorization = format!("Bearer {}", state.token);
        let valid = state.issued
            && header(&request, "authorization") == Some(expected_authorization.as_str());
        if valid {
            return json_response(
                200,
                serde_json::json!({
                    "id": state.subject,
                    "login": state.username,
                    "email": format!("{}@example.test", state.username),
                    "name": "Fixture User"
                }),
            );
        }
        return json_response(401, serde_json::json!({"error": "invalid_token"}));
    }
    json_response(404, serde_json::json!({"error": "not_found"}))
}

/// 返回短连接响应，避免连接复用影响请求计数和服务退出。
async fn write_response(
    stream: &mut TlsStream<TcpStream>,
    response: Response,
) -> std::io::Result<()> {
    let reason = match response.status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        _ => "Not Found",
    };
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        response.status,
        reason,
        response.content_type,
        response.body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&response.body).await
}

/// 处理单个 TLS 连接；请求解析失败时直接关闭连接。
async fn serve_connection(stream: TlsStream<TcpStream>, state: Arc<Mutex<FixtureState>>) {
    let mut stream = stream;
    if let Some(request) = read_request(&mut stream).await {
        let response = handle_request(request, &state).await;
        let _ = write_response(&mut stream, response).await;
    }
}

/// 监听 loopback、接受 TLS 连接，并在父测试关闭 stdin 后停止。
async fn run_server(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    state: Arc<Mutex<FixtureState>>,
    mut shutdown: oneshot::Receiver<()>,
) {
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            result = listener.accept() => {
                let Ok((stream, _)) = result else { continue };
                let acceptor = acceptor.clone();
                let state = state.clone();
                tokio::spawn(async move {
                    if let Ok(stream) = acceptor.accept(stream).await {
                        serve_connection(stream, state).await;
                    }
                });
            }
        }
    }
}

/// 生成清单、启动服务并在 stdin EOF 后输出请求计数。
#[tokio::main]
async fn main() {
    let mut args = std::env::args_os().skip(1);
    let directory = PathBuf::from(args.next().expect("fixture directory argument"));
    let suffix = args
        .next()
        .map(|value| value.to_string_lossy().into_owned());
    fs::create_dir_all(&directory).expect("create fixture directory");
    generate_certificates(&directory);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture listener");
    let port = listener
        .local_addr()
        .expect("fixture listener address")
        .port();
    let suffix = suffix.map(|value| format!("-{value}")).unwrap_or_default();
    let state = Arc::new(Mutex::new(FixtureState {
        client_id: "fixture+client".to_owned(),
        client_secret: Uuid::new_v4().simple().to_string(),
        code: Uuid::new_v4().simple().to_string(),
        token: Uuid::new_v4().simple().to_string(),
        redirect_uri: "https://keylo.example.test/callback".to_owned(),
        username: format!("fixture-user{suffix}"),
        subject: format!("isolated-fixture-subject{suffix}"),
        issued: false,
        exchange: 0,
        userinfo: 0,
    }));
    let manifest = serde_json::json!({
        "port": port,
        "client_id": state.lock().await.client_id,
        "client_secret": state.lock().await.client_secret,
        "code": state.lock().await.code,
        "redirect_uri": state.lock().await.redirect_uri
    });
    println!("{}", manifest);
    use std::io::Read as _;
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let task = tokio::spawn(run_server(
        listener,
        load_tls_acceptor(&directory),
        state.clone(),
        shutdown_rx,
    ));
    let mut input = Vec::new();
    std::io::stdin()
        .read_to_end(&mut input)
        .expect("read fixture shutdown");
    let _ = shutdown_tx.send(());
    let _ = task.await;
    let state = state.lock().await;
    println!(
        "{}",
        serde_json::json!({"exchange": state.exchange, "userinfo": state.userinfo})
    );
}
