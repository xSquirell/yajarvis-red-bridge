use super::*;
use bytes::Bytes;
use http::{Method, Response, StatusCode, Version, header};
use h2::server;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn tls_alpn(protocols: &[&[u8]]) -> tokio_rustls::TlsAcceptor {
    let certificate = rcgen::generate_simple_self_signed(vec!["vpn.example.org".into()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());
    let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![certificate.cert.der().clone()], key.into())
    .unwrap();
    server.alpn_protocols = protocols.iter().map(|protocol| protocol.to_vec()).collect();
    tokio_rustls::TlsAcceptor::from(Arc::new(server))
}

fn verify_padding(headers: &http::HeaderMap) {
    let referer = headers[header::REFERER].to_str().unwrap();
    let (_, query) = referer.split_once('?').unwrap();
    let padding = query
        .split('&')
        .find_map(|part| part.strip_prefix("x_padding="))
        .unwrap();
    assert!((100..=1000).contains(&padding.len()));
    assert!(padding.bytes().all(|byte| byte == b'X'));
}

fn response(status: StatusCode, end_stream: bool) -> (Response<()>, bool) {
    (Response::builder().status(status).body(()).unwrap(), end_stream)
}

async fn mock_xhttp(listener: TcpListener, acceptor: tokio_rustls::TlsAcceptor, expected: Vec<u8>) {
    let (socket, _) = listener.accept().await.unwrap();
    let socket = acceptor.accept(socket).await.unwrap();
    assert_eq!(socket.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let mut connection = server::handshake(socket).await.unwrap();
    let mut get_path = None::<String>;
    let mut downlink = None::<h2::SendStream<Bytes>>;
    let mut uploaded = Vec::new();
    let mut sequence = 0u64;
    let mut response_header_sent = false;
    let mut app_bytes_sent = false;

    while let Some(Ok((request, mut respond))) = connection.accept().await {
        assert_eq!(request.version(), Version::HTTP_2);
        assert!(request.headers().get(header::CONTENT_TYPE).is_none());
        verify_padding(request.headers());
        let method = request.method().clone();
        let path = request.uri().path().to_string();
        if method == Method::GET {
            assert!(get_path.is_none(), "one downlink GET per XHTTP session");
            assert!(path.starts_with("/edge/") && !path.ends_with('/'));
            assert_eq!(request.uri().query(), Some("token=hidden"));
            get_path = Some(path.clone());
            let (response, end_stream) = response(StatusCode::OK, false);
            downlink = Some(respond.send_response(response, end_stream).unwrap());
            continue;
        }

        assert_eq!(method, Method::POST);
        let base = get_path.as_ref().expect("GET request must open the session");
        let session = base.strip_prefix("/edge/").unwrap();
        let expected_path = format!("/edge/{session}/{sequence}");
        assert_eq!(path, expected_path, "upload requests must be ordered");
        assert_eq!(request.uri().query(), Some("token=hidden"));
        let content_length: usize = request.headers()[header::CONTENT_LENGTH]
            .to_str().unwrap().parse().unwrap();
        let mut body = request.into_body();
        let mut packet = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            body.flow_control().release_capacity(chunk.len()).unwrap();
            packet.extend_from_slice(&chunk);
        }
        assert_eq!(packet.len(), content_length);
        assert!(!packet.is_empty() && packet.len() <= 32 * 1024);
        let previous_len = uploaded.len();
        uploaded.extend_from_slice(&packet);

        if !response_header_sent && uploaded.len() >= expected.len() {
            assert_eq!(&uploaded[..expected.len()], expected.as_slice());
            downlink.as_mut().expect("downlink stream").send_data(Bytes::from_static(&[0, 0]), false).unwrap();
            response_header_sent = true;
        }
        if response_header_sent && !app_bytes_sent {
            let app_start = previous_len.max(expected.len());
            if uploaded.len() > app_start {
                assert_eq!(&uploaded[app_start..], b"ping");
                downlink.as_mut().expect("downlink stream").send_data(Bytes::from_static(b"pong"), true).unwrap();
                app_bytes_sent = true;
            }
        }

        let (response, end_stream) = response(StatusCode::OK, true);
        let _ = respond.send_response(response, end_stream).unwrap();
        sequence += 1;
        if app_bytes_sent {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), connection.accept()).await;
            break;
        }
    }
    assert!(response_header_sent && app_bytes_sent);
}

async fn mock_xhttp_stream_one(
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    expected: Vec<u8>,
) {
    let (socket, _) = listener.accept().await.unwrap();
    let socket = acceptor.accept(socket).await.unwrap();
    assert_eq!(socket.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let mut connection = server::handshake(socket).await.unwrap();
    let (request, mut respond) = connection.accept().await.unwrap().unwrap();
    assert_eq!(request.version(), Version::HTTP_2);
    assert_eq!(request.method(), Method::POST);
    assert_eq!(request.uri().path(), "/edge/");
    assert_eq!(request.uri().query(), Some("token=hidden"));
    assert_eq!(request.headers()[header::CONTENT_TYPE], "application/grpc");
    verify_padding(request.headers());

    let mut body = request.into_body();
    let (response, end_stream) = response(StatusCode::OK, false);
    let mut downlink = respond.send_response(response, end_stream).unwrap();
    let driver = tokio::spawn(async move {
        if let Some(next) = connection.accept().await {
            let (request, _) = next.unwrap();
            panic!("unexpected stream-one HTTP/2 request: {}", request.uri());
        }
    });
    let mut uploaded = Vec::new();
    let mut response_header_sent = false;
    let mut app_bytes_sent = false;
    while !app_bytes_sent {
        let chunk = tokio::time::timeout(std::time::Duration::from_secs(3), body.data())
            .await
            .unwrap()
            .expect("stream-one request body must remain open")
            .unwrap();
        body.flow_control().release_capacity(chunk.len()).unwrap();
        uploaded.extend_from_slice(&chunk);
        if !response_header_sent && uploaded.len() >= expected.len() {
            assert_eq!(&uploaded[..expected.len()], expected.as_slice());
            downlink
                .send_data(Bytes::from_static(&[0, 0]), false)
                .unwrap();
            response_header_sent = true;
        }
        if response_header_sent && uploaded.len() >= expected.len() + 4 {
            assert_eq!(&uploaded[expected.len()..], b"ping");
            downlink
                .send_data(Bytes::from_static(b"pong"), true)
                .unwrap();
            app_bytes_sent = true;
        }
    }
    assert!(response_header_sent && app_bytes_sent);
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while let Some(chunk) = body.data().await {
            assert!(
                chunk.unwrap().is_empty(),
                "stream-one upload sent unexpected trailing data"
            );
        }
    })
    .await
    .unwrap();
    driver.await.unwrap();
}

async fn xhttp_interoperates_with_h2_packet_session(mode: &str) {
    tokio::time::timeout(std::time::Duration::from_secs(8), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let expected = protocol::Target {
            address: protocol::Address::Domain(b"no-local-dns.invalid.xx".to_vec()),
            port: 443,
        }
        .vless_header(&hex::decode(UUID.replace('-', "")).unwrap().try_into().unwrap())
        .unwrap();
        let peer = tokio::spawn(mock_xhttp(listener, tls_alpn(&[b"h2"]), expected));
        let vpn = Vpn::new();
        let mode_param = if mode.is_empty() {
            String::new()
        } else {
            format!("&mode={mode}")
        };
        let link = format!(
            "vless://{UUID}@127.0.0.1:{port}?type=xhttp&security=tls&sni=vpn.example.org&host=front.example.org&path=%2Fedge%3Ftoken%3Dhidden&allowInsecure=1{mode_param}"
        );
        let state = vpn.request(json!({"link":link})).await.unwrap();
        assert_eq!(state["udp"], false);
        let mut socket = socks(&state, "no-local-dns.invalid.xx", 443).await;
        socket.write_all(b"ping").await.unwrap();
        socket.shutdown().await.unwrap();
        let mut response = [0; 4];
        let received = socket.read_exact(&mut response).await;
        if let Err(error) = received {
            vpn.stop().await;
            let peer_result = peer.await;
            panic!("XHTTP echo failed: {error}; fixture result: {peer_result:?}");
        }
        assert_eq!(&response, b"pong");
        vpn.stop().await;
        peer.await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn xhttp_default_mode_keeps_the_packet_up_wire() {
    xhttp_interoperates_with_h2_packet_session("").await;
}

#[tokio::test]
async fn xhttp_auto_mode_keeps_the_packet_up_wire() {
    xhttp_interoperates_with_h2_packet_session("auto").await;
}

#[tokio::test]
async fn xhttp_packet_up_mode_keeps_the_packet_up_wire() {
    xhttp_interoperates_with_h2_packet_session("packet-up").await;
}

#[tokio::test]
async fn xhttp_stream_one_uses_one_bidirectional_h2_request() {
    tokio::time::timeout(std::time::Duration::from_secs(8), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let expected = protocol::Target {
            address: protocol::Address::Domain(b"no-local-dns.invalid.xx".to_vec()),
            port: 443,
        }
        .vless_header(&hex::decode(UUID.replace('-', "")).unwrap().try_into().unwrap())
        .unwrap();
        let peer = tokio::spawn(mock_xhttp_stream_one(listener, tls_alpn(&[b"h2"]), expected));
        let vpn = Vpn::new();
        let link = format!(
            "vless://{UUID}@127.0.0.1:{port}?type=xhttp&security=tls&sni=vpn.example.org&host=front.example.org&path=%2Fedge%3Ftoken%3Dhidden&allowInsecure=1&mode=stream-one"
        );
        let state = vpn.request(json!({"link":link})).await.unwrap();
        assert_eq!(state["udp"], false);
        assert_eq!(state["info"]["mode"], "stream-one");
        let mut socket = socks(&state, "no-local-dns.invalid.xx", 443).await;
        socket.write_all(b"ping").await.unwrap();
        socket.shutdown().await.unwrap();
        let mut response = [0; 4];
        let received = socket.read_exact(&mut response).await;
        if let Err(error) = received {
            vpn.stop().await;
            let peer_result = peer.await;
            panic!("XHTTP stream-one echo failed: {error}; fixture result: {peer_result:?}");
        }
        assert_eq!(&response, b"pong");
        vpn.stop().await;
        peer.await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn xhttp_refuses_tls_without_h2_instead_of_downgrading() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = tls_alpn(&[b"http/1.1"]);
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let _ = acceptor.accept(socket).await;
        });
        let vpn = Vpn::new();
        let link = format!(
            "vless://{UUID}@127.0.0.1:{port}?type=xhttp&security=tls&sni=vpn.example.org&allowInsecure=1"
        );
        let state = vpn.request(json!({"link":link})).await.unwrap();
        drop(socks_expect(&state, "no-local-dns.invalid.xx", 443, 5).await);
        let updated = vpn.request(json!({"link":link})).await.unwrap();
        assert_eq!(updated["info"]["tcp_tunnel_health"]["status"], "setup_failed");
        vpn.stop().await;
        server.abort();
        let _ = server.await;
    }).await.unwrap();
}

// The same TLS configuration must recover after the station's wall clock jumps
// from the boot epoch to the synchronized time; never disable certificate checks.
#[tokio::test]
async fn xhttp_tls_retries_after_clock_sync_without_recreating_config() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use reality_tls::{pki_types::UnixTime, time_provider::TimeProvider};
    #[derive(Debug)]
    struct Clock(AtomicBool);
    impl TimeProvider for Clock {
        fn current_time(&self) -> Option<UnixTime> {
            Some(if self.0.load(Ordering::Acquire) {
                UnixTime::now()
            } else {
                UnixTime::since_unix_epoch(Duration::from_secs(60))
            })
        }
    }
    tokio::time::timeout(Duration::from_secs(8), async {
        let cert = rcgen::generate_simple_self_signed(vec!["vpn.example.org".into()]).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        )).with_safe_default_protocol_versions().unwrap().with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key.into()).unwrap();
        server.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = Config::parse(&format!("vless://{UUID}@127.0.0.1:{}?type=xhttp&security=tls&sni=vpn.example.org&mode=stream-one", listener.local_addr().unwrap().port())).unwrap();
        let mut tls = (*transport::tls_config_with_extra_root(&config, cert.cert.der().clone()).unwrap()).clone();
        let clock = Arc::new(Clock(AtomicBool::new(false)));
        tls.time_provider = clock.clone();
        let tls = Arc::new(tls);
        let peer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            assert!(acceptor.accept(socket).await.is_err());
            let (socket, _) = listener.accept().await.unwrap();
            let socket = acceptor.accept(socket).await.unwrap();
            assert_eq!(socket.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        });
        let name = reality_tls::pki_types::ServerName::try_from("vpn.example.org").unwrap();
        let mut first = crate::tls_io::TlsIo::new(Box::new(TcpStream::connect((config.host.as_str(),config.port)).await.unwrap()), reality_tls::ClientConnection::new(tls.clone(), name.clone()).unwrap());
        let err = first.handshake().await.unwrap_err();
        assert!(err.to_string().contains("certificate_not_yet_valid"), "{err}");
        drop(first);
        clock.0.store(true, Ordering::Release);
        let mut second = crate::tls_io::TlsIo::new(Box::new(TcpStream::connect((config.host.as_str(),config.port)).await.unwrap()), reality_tls::ClientConnection::new(tls, name).unwrap());
        second.handshake().await.unwrap();
        assert_eq!(second.alpn_protocol(), Some(b"h2".as_slice()));
        peer.await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn xhttp_udp_associate_is_reported_as_unsupported() {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let vpn = Vpn::new();
        let state = vpn.request(json!({"link":format!(
            "vless://{UUID}@127.0.0.1:443?type=xhttp&security=tls&sni=vpn.example.org"
        )})).await.unwrap();
        assert_eq!(state["udp"], false);
        let mut socket = TcpStream::connect(state["socks"].as_str().unwrap()).await.unwrap();
        socket.write_all(&[5, 1, 2]).await.unwrap();
        let mut reply = [0; 2];
        socket.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 2]);
        let user = state["user"].as_str().unwrap().as_bytes();
        let pass = state["pass"].as_str().unwrap().as_bytes();
        let mut auth = vec![1, user.len() as u8];
        auth.extend(user);
        auth.push(pass.len() as u8);
        auth.extend(pass);
        socket.write_all(&auth).await.unwrap();
        socket.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [1, 0]);
        socket.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut response = [0; 10];
        socket.read_exact(&mut response).await.unwrap();
        assert_eq!(response[1], 7);
        vpn.stop().await;
    }).await.unwrap();
}

async fn xhttp_interoperates_with_independent_xray_fixture(mode: &str) {
    let Ok(fixture_path) = std::env::var("JARVIS_XHTTP_FIXTURE_READY") else {
        eprintln!("JARVIS_XHTTP_FIXTURE_READY unset; skipping independent Xray XHTTP interop");
        return;
    };
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        use reality_tls::pki_types::CertificateDer;
        let fixture: serde_json::Value = serde_json::from_slice(&std::fs::read(fixture_path).unwrap()).unwrap();
        let port = fixture["vless_port"].as_u64().unwrap() as u16;
        let echo_port = fixture["echo_port"].as_u64().unwrap() as u16;
        let uuid = fixture["uuid"].as_str().unwrap();
        let certificate_path = std::env::var("JARVIS_XHTTP_FIXTURE_CERT").unwrap();
        let root = CertificateDer::from(std::fs::read(certificate_path).unwrap());
        let link = format!(
            "vless://{uuid}@127.0.0.1:{port}?type=xhttp&security=tls&sni=localhost&path=%2Fxhttp-fixture&mode={mode}"
        );
        let config = Config::parse(&link).unwrap();
        let target = protocol::Target {
            address: protocol::Address::Ip("127.0.0.1".parse().unwrap()),
            port: echo_port,
        };

        let wrong = rcgen::generate_simple_self_signed(vec!["wrong.example.org".into()]).unwrap();
        let wrong_root = CertificateDer::from(wrong.cert.der().to_vec());
        let wrong_tls = transport::tls_config_with_extra_root(&config, wrong_root).unwrap();
        assert!(transport::dial(&config, wrong_tls, &target).await.is_err(), "unrelated test root must not authenticate the fixture");

        let trusted_tls = transport::tls_config_with_extra_root(&config, root).unwrap();
        let mut tunnel = transport::dial(&config, trusted_tls, &target).await.unwrap();
        let payload: Vec<u8> = (0..(2 * 1024 * 1024 + 37)).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();
        let mut received = vec![0; expected.len()];
        let (mut reader, mut writer) = tokio::io::split(&mut tunnel);
        let send = async {
            writer.write_all(&payload).await.unwrap();
            writer.flush().await.unwrap();
        };
        let receive = async {
            reader.read_exact(&mut received).await.unwrap();
        };
        tokio::join!(send, receive);
        assert_eq!(received, expected);
        drop(reader);
        drop(writer);
        drop(tunnel);
    }).await.unwrap();
}

#[tokio::test]
async fn xhttp_interoperates_with_independent_xray_auto_fixture() {
    xhttp_interoperates_with_independent_xray_fixture("auto").await;
}

#[tokio::test]
async fn xhttp_interoperates_with_independent_xray_packet_up_fixture() {
    xhttp_interoperates_with_independent_xray_fixture("packet-up").await;
}

#[tokio::test]
async fn xhttp_interoperates_with_independent_xray_stream_one_fixture() {
    xhttp_interoperates_with_independent_xray_fixture("stream-one").await;
}
