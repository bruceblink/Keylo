//! Test-only narrow RESP2 reply withholding relay.
async fn resp_line<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> Vec<u8> {
    use tokio::io::AsyncBufReadExt;
    let mut line = Vec::new();
    reader
        .read_until(b'\n', &mut line)
        .await
        .expect("read RESP line");
    assert!(
        line.len() <= 4096 && line.ends_with(b"\r\n"),
        "invalid test RESP line"
    );
    line
}

fn resp_length(line: &[u8], marker: u8) -> usize {
    assert_eq!(line.first(), Some(&marker));
    std::str::from_utf8(&line[1..line.len() - 2])
        .expect("RESP length UTF-8")
        .parse::<usize>()
        .expect("nonnegative RESP length")
}

// Narrow RESP2 relay for authenticated, isolated Redis. Forward original
// request/reply bytes; never synthesize an application command or its reply.
// Unexpected protocol shapes fail the test instead of silently forwarding.
pub struct Exchange<'a> {
    pub command: &'a [&'a [u8]],
    pub reply: &'a [u8],
}

pub async fn withhold_reply(
    listener: &tokio::net::TcpListener,
    backend: std::net::SocketAddr,
    expected: &[Exchange<'_>],
    observed: tokio::sync::oneshot::Sender<()>,
    release: tokio::sync::oneshot::Receiver<()>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
    let (inbound, _) = listener.accept().await.expect("accept fault connection");
    let outbound = tokio::net::TcpStream::connect(backend)
        .await
        .expect("connect authenticated disposable Redis");
    let mut client = BufReader::new(inbound);
    let mut server = BufReader::new(outbound);
    let mut index = 0;
    loop {
        let mut request = resp_line(&mut client).await;
        let count = resp_length(&request, b'*');
        assert!((1..=16).contains(&count));
        let mut args = Vec::with_capacity(count);
        for _ in 0..count {
            let header = resp_line(&mut client).await;
            let len = resp_length(&header, b'$');
            assert!(len <= 4096);
            let mut payload = vec![0; len + 2];
            client
                .read_exact(&mut payload)
                .await
                .expect("read exact RESP argument");
            assert_eq!(&payload[len..], b"\r\n");
            request.extend_from_slice(&header);
            request.extend_from_slice(&payload);
            payload.truncate(len);
            args.push(payload);
        }
        let command = &args[0];
        let setup = index == 0
            && (command.eq_ignore_ascii_case(b"AUTH")
                || command.eq_ignore_ascii_case(b"CLIENT")
                || command.eq_ignore_ascii_case(b"SELECT")
                || command.eq_ignore_ascii_case(b"PING"));
        if !setup {
            let exchange = &expected[index];
            assert!(
                command.eq_ignore_ascii_case(exchange.command[0]),
                "unexpected application command"
            );
            assert!(
                args.len() == exchange.command.len()
                    && args[1..]
                        .iter()
                        .zip(&exchange.command[1..])
                        .all(|(actual, expected)| actual.as_slice() == *expected),
                "unexpected application arguments"
            );
        }
        server
            .get_mut()
            .write_all(&request)
            .await
            .expect("forward original RESP command");
        let mut reply = resp_line(&mut server).await;
        match reply[0] {
            b'+' | b'-' | b':' => {}
            b'$' if reply == b"$-1\r\n" => {}
            b'$' => {
                let len = resp_length(&reply, b'$');
                assert!(len <= 4096);
                let mut payload = vec![0; len + 2];
                server
                    .read_exact(&mut payload)
                    .await
                    .expect("read exact Redis bulk reply");
                assert_eq!(&payload[len..], b"\r\n");
                reply.extend_from_slice(&payload);
            }
            _ => panic!("unexpected RESP2 reply type"),
        }
        if !setup {
            assert_eq!(
                reply, expected[index].reply,
                "unexpected actual Redis command reply"
            );
            index += 1;
            if index == expected.len() {
                // The server answered, but the application must never see
                // this reply. Keep both sockets open until its timeout.
                observed
                    .send(())
                    .expect("report actual backend reply withheld");
                release
                    .await
                    .expect("application returned before releasing fault");
                return;
            }
        }
        client
            .get_mut()
            .write_all(&reply)
            .await
            .expect("forward unmodified Redis reply");
    }
}
