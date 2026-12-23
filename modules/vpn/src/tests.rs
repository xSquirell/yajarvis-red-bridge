use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
mod peer;
mod proxy;
mod vision;
mod udp;
mod xhttp;

#[test]
fn parses_vless_and_rejects_unsupported_or_ambiguous_settings() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let valid_pbk = URL_SAFE_NO_PAD.encode([1u8; 32]);
    let c = Config::parse(&format!("vless://{UUID}@[::1]:8443?type=ws&security=tls&sni=example.org&host=front.example.org&path=%2Fproxy%3Fx%3D1#My%20VPN")).unwrap();
    assert_eq!(c.host, "::1");
    assert_eq!(c.port, 8443);
    assert_eq!(c.ws_path, "/proxy?x=1");
    assert_eq!(c.info()["name"], "My VPN");
    assert!(c.tls && c.websocket);
    assert!(!c.info().to_string().contains(UUID));
    let bogus_fp = format!("?security=reality&pbk={valid_pbk}&sni=example.org&fp=bogus");
    for suffix in [
        "?security=reality",
        "?flow=xtls-rprx-vision",
        "?type=grpc",
        "?type=ws&type=tcp",
        "?encryption=secret",
        "?type=ws&security=tls&alpn=h2",
        "?security=tls&alpn=h3",
        bogus_fp.as_str(),
        "?type=ws&host=evil%0D%0Ax:y",
        "?type=ws&path=http://elsewhere",
        "?insecure=yes",
    ] {
        assert!(
            Config::parse(&format!("vless://{UUID}@example.org:443{suffix}")).is_err(),
            "{suffix}"
        );
    }
    for raw in [
        "ftp://example.org:21",
        "trojan://secret@example.org:443",
        "vless://bad@example.org:443",
        "vless://00112233445566778899aabbccddeeff@example.org:0",
        "vless://00112233445566778899aabbccddeeff@example.org",
    ] {
        assert!(Config::parse(raw).is_err());
    }
    let tls_edge = Config::parse(&format!(
        "vless://{UUID}@example.org:443?security=tls&flow=xtls-rprx-vision&fp=edge&alpn=h2"
    ))
    .unwrap();
    assert_eq!(tls_edge.info()["fingerprint"], "rustls");
    let tls_chrome = Config::parse(&format!(
        "vless://{UUID}@example.org:443?security=tls&fp=chrome&alpn=h2%2Chttp%2F1.1"
    ))
    .unwrap();
    assert_eq!(tls_chrome.info()["fingerprint"], "rustls");
    let reality_default = Config::parse(&format!(
        "vless://{UUID}@example.org:443?security=reality&pbk={valid_pbk}&sni=example.org"
    ))
    .unwrap();
    assert_eq!(reality_default.info()["fingerprint"], "chrome133");
    let reality_rustls = Config::parse(&format!(
        "vless://{UUID}@example.org:443?security=reality&pbk={valid_pbk}&sni=example.org&fp=rustls"
    ))
    .unwrap();
    assert_eq!(reality_rustls.info()["fingerprint"], "rustls");
    for fp in ["edge", "randomized", "safari"] {
        let reality = Config::parse(&format!(
            "vless://{UUID}@example.org:443?security=reality&pbk={valid_pbk}&sni=example.org&fp={fp}&alpn=h2"
        ))
        .unwrap();
        assert_eq!(reality.info()["fingerprint"], "chrome133");
    }
}

#[test]
fn raw_tcp_tls_accepts_redundant_subscription_transport_metadata() {
    use base64::Engine;

    // These fixtures hit the former error for serviceName/mode even though the
    // connection itself is ordinary raw TCP with TLS.
    for transport in ["", "&type=tcp", "&type=raw"] {
        let base =
            format!("vless://{UUID}@example.org:443?security=tls&sni=example.org{transport}");
        let expected = Config::parse(&base).unwrap();
        for metadata in [
            "&mode=auto",
            "&serviceName=cdn.example.org",
            "&mode=gun&serviceName=cdn.example.org",
        ] {
            let actual = Config::parse(&format!("{base}{metadata}")).unwrap();
            assert_eq!(actual.info(), expected.info(), "{transport}{metadata}");
            assert_eq!(actual.uuid, expected.uuid, "{transport}{metadata}");
            assert_eq!(
                actual.server_name, expected.server_name,
                "{transport}{metadata}"
            );
            assert!(actual.tls && !actual.websocket && !actual.insecure);
        }
    }

    for transport in ["grpc", "xhttp", "http", "ws"] {
        let link = format!(
            "vless://{UUID}@example.org:443?type={transport}&security=tls&mode=auto&serviceName=cdn.example.org"
        );
        assert!(Config::parse(&link).is_err(), "{transport}");
    }
    for suffix in [
        "?security=none&mode=auto",
        "?security=tls&encryption=aes-128-gcm&mode=auto",
        "?security=tls&headerType=http&mode=auto",
        "?security=tls&mode=auto&mode=gun",
        "?security=tls&serviceName=one&serviceName=two",
    ] {
        assert!(
            Config::parse(&format!("vless://{UUID}@example.org:443{suffix}")).is_err(),
            "{suffix}"
        );
    }

    let reality_key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([1u8; 32]);
    let reality = format!(
        "vless://{UUID}@example.org:443?security=reality&pbk={reality_key}&sid=0102&sni=example.org&mode=auto"
    );
    assert!(Config::parse(&reality).is_err());
}

#[test]
fn xhttp_parses_supported_tls_h2_modes() {
    let base = format!(
        "vless://{UUID}@127.0.0.1:443?type=xhttp&security=tls&sni=vpn.example.org&host=front.example.org&path=%2Fedge%3Ftoken%3Dhidden&alpn=h2"
    );
    for mode in ["", "&mode=auto", "&mode=packet-up", "&mode=stream-one"] {
        let config = Config::parse(&format!("{base}{mode}")).unwrap();
        let xhttp = config.xhttp.as_ref().unwrap();
        assert!(config.tls && !config.websocket && !config.vision);
        assert_eq!(xhttp.authority, "front.example.org");
        assert_eq!(xhttp.path, "/edge/");
        assert_eq!(xhttp.query, "token=hidden");
        assert_eq!(config.info()["network"], "xhttp");
        let stream_one = mode == "&mode=stream-one";
        assert_eq!(xhttp.stream_one, stream_one);
        assert_eq!(config.info()["mode"], if stream_one { "stream-one" } else { "packet-up" });
        if stream_one {
            let validated = Vpn::validate(json!({"link":format!("{base}{mode}")})).unwrap();
            assert_eq!(validated["mode"], "stream-one");
        }
        assert!(!config.info().to_string().contains("hidden"));
        assert!(!config.info().to_string().contains(UUID));
    }
    let default = Config::parse(&format!(
        "vless://{UUID}@127.0.0.1:443?type=xhttp&security=tls&sni=vpn.example.org"
    )).unwrap();
    let default_xhttp = default.xhttp.as_ref().unwrap();
    assert_eq!(default_xhttp.path, "/");
    assert_eq!(default_xhttp.authority, "vpn.example.org");
    assert!(Config::parse(&format!("{base}&extra=%7B%7D")).is_err());

    let standard_extra = "%7B%22futureExtraFieldForTest%22%3A%7B%22opaque%22%3Atrue%7D%2C%22NoSSEHeader%22%3Atrue%2C%22Xmux%22%3A%7B%22futureXmuxOptionForTest%22%3A%22opaque%22%2C%22MaxConcurrency%22%3A%7B%22from%22%3A2%2C%22to%22%3A4%7D%7D%2C%22downloadSettings%22%3Anull%7D";
    let stream_one_with_extra =
        Config::parse(&format!("{base}&mode=stream-one&extra={standard_extra}")).unwrap();
    assert!(stream_one_with_extra.xhttp.as_ref().unwrap().stream_one);

    for suffix in [
        "&mode=stream-up",
        "&mode=unknown",
        "&alpn=http%2F1.1",
        "&flow=xtls-rprx-vision",
        "&serviceName=grpc",
        "&ed=1",
    ] {
        assert!(Config::parse(&format!("{base}{suffix}")).is_err(), "{suffix}");
    }
    for link in [
        format!("vless://{UUID}@127.0.0.1:443?type=xhttp&sni=vpn.example.org"),
        format!("vless://{UUID}@127.0.0.1:443?type=xhttp&security=reality&sni=vpn.example.org"),
        format!("vless://{UUID}@127.0.0.1:443?type=xhttp&security=tls&sni=vpn.example.org&host=bad%2Fhost"),
        format!("vless://{UUID}@127.0.0.1:443?type=xhttp&security=tls&sni=vpn.example.org&path=%2Fbad%20path"),
    ] {
        assert!(Config::parse(&link).is_err(), "{link}");
    }
}

async fn socks(state: &Value, host: &str, port: u16) -> TcpStream {
    socks_expect(state, host, port, 0).await
}
async fn socks_expect(state: &Value, host: &str, port: u16, expected: u8) -> TcpStream {
    let mut socket = TcpStream::connect(state["socks"].as_str().unwrap())
        .await
        .unwrap();
    socket.write_all(&[5, 2, 0, 2]).await.unwrap();
    let mut response = [0; 2];
    socket.read_exact(&mut response).await.unwrap();
    assert_eq!(response, [5, 2]);
    let user = state["user"].as_str().unwrap().as_bytes();
    let pass = state["pass"].as_str().unwrap().as_bytes();
    let mut auth = vec![1, user.len() as u8];
    auth.extend(user);
    auth.push(pass.len() as u8);
    auth.extend(pass);
    socket.write_all(&auth).await.unwrap();
    socket.read_exact(&mut response).await.unwrap();
    assert_eq!(response, [1, 0]);
    let mut connect = vec![5, 1, 0, 3, host.len() as u8];
    connect.extend(host.as_bytes());
    connect.extend(port.to_be_bytes());
    socket.write_all(&connect).await.unwrap();
    let mut response = [0; 10];
    socket.read_exact(&mut response).await.unwrap();
    assert_eq!(response[1], expected);
    socket
}

async fn mock_vless(mut io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin) {
    let mut prefix = [0; 23];
    io.read_exact(&mut prefix).await.unwrap();
    assert_eq!(prefix[0], 0);
    assert_eq!(&prefix[1..17], &hex::decode(UUID.replace('-', "")).unwrap());
    assert_eq!(&prefix[17..], &[0, 1, 1, 187, 2, 23]);
    let mut domain = [0; 23];
    io.read_exact(&mut domain).await.unwrap();
    assert_eq!(&domain, b"no-local-dns.invalid.xx");
    // Wait for application data before replying, as a real server can do.
    let mut payload = [0; 4];
    io.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"ping");
    // Fragment the response header and addons to exercise streaming decoding.
    for byte in [0, 3, 9, 8, 7] {
        io.write_all(&[byte]).await.unwrap();
        tokio::task::yield_now().await;
    }
    io.write_all(b"pong").await.unwrap();
    io.flush().await.unwrap();
    let mut rest = Vec::new();
    let _ = io.read_to_end(&mut rest).await;
}

#[tokio::test]
async fn tcp_remote_dns_reuse_replacement_and_shutdown() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            mock_vless(socket).await;
        });
        let vpn = Vpn::new();
        let link = format!("vless://{UUID}@127.0.0.1:{port}");
        let state = vpn.request(json!({"link":link})).await.unwrap();
        assert_eq!(state, vpn.request(json!({"link":link})).await.unwrap());
        assert_eq!(state["info"]["tcp_tunnel_health"]["status"], "untested");
        let mut socket = socks(&state, "no-local-dns.invalid.xx", 443).await;
        socket.write_all(b"ping").await.unwrap();
        let mut bytes = [0; 4];
        socket.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"pong");
        let updated = vpn.request(json!({"link":link})).await.unwrap();
        assert_eq!(updated["info"]["tcp_tunnel_health"]["status"], "traffic_ok");
        assert_eq!(updated["socks"], state["socks"]);
        assert!(
            vpn.request(json!({"link":"vless://invalid"}))
                .await
                .is_err()
        );
        let mut byte = [0];
        assert!(matches!(socket.read(&mut byte).await, Ok(0) | Err(_)));
        server.await.unwrap();
        let state2 = vpn.request(json!({"link":link})).await.unwrap();
        assert_ne!(state["pass"], state2["pass"]);
        vpn.stop().await;
        assert!(
            TcpStream::connect(state2["socks"].as_str().unwrap())
                .await
                .is_err()
        );
        assert!(
            vpn.request(json!({"link":link}))
                .await
                .unwrap_err()
                .contains("остановлен")
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_authentication_is_required_and_wrong_password_never_dials() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let vpn = Vpn::new();
        let state = vpn
            .request(json!({"link":format!("vless://{UUID}@127.0.0.1:{port}")}))
            .await
            .unwrap();
        let mut socket = TcpStream::connect(state["socks"].as_str().unwrap())
            .await
            .unwrap();
        socket.write_all(&[5, 1, 0]).await.unwrap();
        let mut reply = [0; 2];
        socket.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 255]);
        let mut socket = TcpStream::connect(state["socks"].as_str().unwrap())
            .await
            .unwrap();
        socket.write_all(&[5, 1, 2]).await.unwrap();
        socket.read_exact(&mut reply).await.unwrap();
        socket.write_all(&[1, 1, b'x', 1, b'y']).await.unwrap();
        socket.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [1, 1]);
        assert!(
            tokio::time::timeout(Duration::from_millis(75), listener.accept())
                .await
                .is_err()
        );
        vpn.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vless_response_rejects_truncation_and_wrong_version() {
    use protocol::VlessIo;
    for bytes in [vec![], vec![0], vec![1, 0], vec![0, 2, 1]] {
        let (client, mut server) = tokio::io::duplex(16);
        server.write_all(&bytes).await.unwrap();
        drop(server);
        let mut io = VlessIo::new(Box::new(client));
        assert!(io.read_u8().await.is_err());
    }
}

fn test_tls() -> tokio_rustls::TlsAcceptor {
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
    server.cert_compressors.clear();
    tokio_rustls::TlsAcceptor::from(Arc::new(server))
}

#[tokio::test]
async fn vpn_receives_brotli_compressed_tls_certificate_without_client_encoder() {
    use rustls::compress::{CertCompressor, CompressionFailed, CompressionLevel, BROTLI_COMPRESSOR};
    use std::sync::atomic::{AtomicUsize, Ordering};
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    #[derive(Debug)]
    struct CountingCompressor;
    impl CertCompressor for CountingCompressor {
        fn compress(&self, input: Vec<u8>, level: CompressionLevel) -> Result<Vec<u8>, CompressionFailed> {
            CALLS.fetch_add(1, Ordering::SeqCst);
            BROTLI_COMPRESSOR.compress(input, level)
        }
        fn algorithm(&self) -> rustls::CertificateCompressionAlgorithm { BROTLI_COMPRESSOR.algorithm() }
    }
    static COMPRESSOR: CountingCompressor = CountingCompressor;
    assert!(reality_tls::compress::default_cert_compressors().is_empty());
    assert_eq!(reality_tls::compress::default_cert_decompressors().len(), 1);
    tokio::time::timeout(Duration::from_secs(8), async {
        let certificate = rcgen::generate_simple_self_signed(vec!["vpn.example.org".into()]).unwrap();
        let cert = certificate.cert.der().clone();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());
        let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13]).unwrap().with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key.into()).unwrap();
        server.cert_compressors = vec![&COMPRESSOR];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            mock_vless(acceptor.accept(socket).await.unwrap()).await;
        });
        let config = Config::parse(&format!("vless://{UUID}@127.0.0.1:{port}?security=tls&sni=vpn.example.org")).unwrap();
        let tls = transport::tls_config_with_extra_root(&config, cert).unwrap();
        let target = protocol::Target { address: protocol::Address::Domain(b"no-local-dns.invalid.xx".to_vec()), port:443 };
        let mut io = transport::dial(&config,tls,&target).await.unwrap();
        io.write_all(b"ping").await.unwrap(); io.flush().await.unwrap();
        let mut result = [0;4]; io.read_exact(&mut result).await.unwrap(); assert_eq!(&result,b"pong");
        assert_eq!(CALLS.load(Ordering::SeqCst),1);
        drop(io); task.await.unwrap();
    }).await.unwrap();
}

#[tokio::test]
async fn tls_requires_trusted_certificate_unless_explicitly_insecure() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let acceptor = test_tls();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            assert!(acceptor.accept(socket).await.is_err());
            let (socket, _) = listener.accept().await.unwrap();
            mock_vless(acceptor.accept(socket).await.unwrap()).await;
        });
        let vpn = Vpn::new();
        let link = format!("vless://{UUID}@127.0.0.1:{port}?security=tls&sni=vpn.example.org");
        let state = vpn.request(json!({"link":link})).await.unwrap();
        drop(socks_expect(&state, "no-local-dns.invalid.xx", 443, 5).await);
        let state = vpn
            .request(json!({"link":format!("{link}&allowInsecure=1")}))
            .await
            .unwrap();
        let mut socket = socks(&state, "no-local-dns.invalid.xx", 443).await;
        socket.write_all(b"ping").await.unwrap();
        let mut response = [0; 4];
        socket.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"pong");
        vpn.stop().await;
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn websocket_and_secure_websocket_keep_target_remote_and_check_host_path() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{
        Message,
        handshake::server::{Request, Response},
    };
    tokio::time::timeout(Duration::from_secs(8), async {
        for secure in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap(); let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let io: protocol::BoxIo = if secure { Box::new(test_tls().accept(socket).await.unwrap()) } else { Box::new(socket) };
                let mut ws = tokio_tungstenite::accept_hdr_async(io, |req: &Request, res: Response| {
                    assert_eq!(req.uri().path_and_query().unwrap().as_str(), "/vless?token=path");
                    assert_eq!(req.headers()["host"], "front.example.org");
                    Ok(res)
                }).await.unwrap();
                let header = ws.next().await.unwrap().unwrap().into_data();
                assert_eq!(&header[..1], &[0]); assert_eq!(&header[17..23], &[0, 1, 1, 187, 2, 23]);
                assert_eq!(&header[23..], b"no-local-dns.invalid.xx");
                assert_eq!(&ws.next().await.unwrap().unwrap().into_data()[..], b"ping");
                ws.send(Message::Ping(b"control".as_slice().into())).await.unwrap();
                ws.send(Message::binary(vec![0])).await.unwrap();
                ws.send(Message::binary(vec![2, 8])).await.unwrap();
                ws.send(Message::binary(vec![7, b'p', b'o', b'n', b'g'])).await.unwrap();
                // Keep the peer alive until the plugin closes the tunnel.
                while let Some(message) = ws.next().await { if !matches!(message, Ok(Message::Pong(_))) { break; } }
            });
            let vpn = Vpn::new();
            let link = format!("vless://{UUID}@127.0.0.1:{port}?type=ws&path=%2Fvless%3Ftoken%3Dpath&host=front.example.org{}", if secure {"&security=tls&allowInsecure=1&sni=vpn.example.org"} else {""});
            let state = vpn.request(json!({"link":link})).await.unwrap();
            let mut socket = socks(&state, "no-local-dns.invalid.xx", 443).await;
            socket.write_all(b"ping").await.unwrap(); let mut response = [0; 4]; socket.read_exact(&mut response).await.unwrap(); assert_eq!(&response, b"pong");
            vpn.stop().await; server.await.unwrap();
        }
    }).await.unwrap();
}

#[tokio::test]
async fn socks_rejects_bind_and_unknown_address_types() {
    for request in [[5, 2, 0, 1], [5, 1, 0, 9]] {
        let (mut client, mut server) = tokio::io::duplex(128);
        let task =
            tokio::spawn(async move { protocol::socks_handshake(&mut server, b"u", b"p").await });
        client.write_all(&[5, 1, 2]).await.unwrap();
        let mut auth = [0; 2];
        client.read_exact(&mut auth).await.unwrap();
        client.write_all(&[1, 1, b'u', 1, b'p']).await.unwrap();
        client.read_exact(&mut auth).await.unwrap();
        client.write_all(&request).await.unwrap();
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], if request[1] == 1 { 8 } else { 7 });
        assert!(task.await.unwrap().is_err());
    }
}

#[test]
fn vless_ip_address_families_use_protocol_not_socks_tags() {
    use protocol::{Address, Target};
    let ipv4 = Target {
        address: Address::Ip("127.1.2.3".parse().unwrap()),
        port: 80,
    }
    .vless_header(&[0; 16])
    .unwrap();
    assert_eq!(&ipv4[19..], &[0, 80, 1, 127, 1, 2, 3]);
    let ipv6 = Target {
        address: Address::Ip("::1".parse().unwrap()),
        port: 443,
    }
    .vless_header(&[0; 16])
    .unwrap();
    assert_eq!(&ipv6[19..22], &[1, 187, 3]);
    assert_eq!(ipv6.len(), 38);
}

#[tokio::test]
async fn connection_limit_counts_incomplete_handshakes_and_stop_closes_them() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let vpn = Vpn::new();
        let state = vpn
            .request(json!({"link":format!("vless://{UUID}@127.0.0.1:443")}))
            .await
            .unwrap();
        let mut clients = Vec::new();
        for _ in 0..64 {
            let mut socket = TcpStream::connect(state["socks"].as_str().unwrap())
                .await
                .unwrap();
            socket.write_all(&[5, 1, 2]).await.unwrap();
            let mut response = [0; 2];
            socket.read_exact(&mut response).await.unwrap();
            assert_eq!(response, [5, 2]);
            clients.push(socket);
        }
        let mut extra = TcpStream::connect(state["socks"].as_str().unwrap())
            .await
            .unwrap();
        assert!(extra.read_u8().await.is_err());
        vpn.stop().await;
        for mut socket in clients {
            assert!(socket.read_u8().await.is_err());
        }
    })
    .await
    .unwrap();
}

#[test]
fn stage_errors_include_stage_and_redact_server_host() {
    let raw = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "connect to secret-vpn.example.org:8443 failed");
    let err = transport::sanitize_err("reality_tls", &raw, &["secret-vpn.example.org"]);
    let msg = err.to_string();
    assert!(msg.starts_with("[reality_tls] "));
    assert!(!msg.contains("secret-vpn.example.org"));
    assert!(msg.contains("<redacted>"));
}

#[tokio::test]
async fn probe_measures_reachability_without_touching_tunnel() {
    tokio::time::timeout(Duration::from_secs(6), async {
        assert!(Vpn::probe(json!({"link": ""})).await.is_err());
        assert!(Vpn::probe(json!({"link": "trojan://secret@not-vless:443"})).await.is_err());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            // Read VLESS TCP header + HTTP request up to empty line without failing on framing differences.
            let mut req = Vec::new();
            let mut tmp = [0u8; 256];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 { break; }
                req.extend_from_slice(&tmp[..n]);
            }
            assert!(req.len() > 20 && req[0] == 0);
            sock.write_all(&[0, 0]).await.unwrap();
            sock.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").await.unwrap();
        });
        let res = Vpn::probe(json!({
            "link": format!("vless://{UUID}@127.0.0.1:{port}"),
            "timeout_ms": 3000
        }))
        .await
        .unwrap();
        assert_eq!(res["ok"], true, "{res:?}");
        assert_eq!(res["code"], 204);
        assert_eq!(res["mode"], "vless");
        assert!(res["ms"].is_u64());
        server.await.unwrap();

        let closed = Vpn::probe(json!({
            "link": format!("vless://{UUID}@127.0.0.1:{port}"),
            "timeout_ms": 4000
        }))
        .await
        .unwrap();
        assert_eq!(closed["ok"], false);
        assert_eq!(closed["mode"], "vless");
        assert!(closed["error"].as_str().is_some_and(|e| e.contains("[tcp]")));
    })
    .await
    .unwrap();
}
