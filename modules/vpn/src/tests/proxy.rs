use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::net::Ipv6Addr;

#[test]
fn proxy_parse_accepts_supported_links_and_hides_credentials() {
    let s = Config::parse("socks5://192.168.1.10:1080#Home%20Proxy").unwrap();
    assert!(!s.supports_udp());
    assert_eq!(s.probe_mode(), "socks5");
    assert_eq!(
        s.info(),
        json!({
            "host": "192.168.1.10",
            "port": 1080,
            "name": "Home Proxy",
            "network": "socks5",
            "security": "none",
            "flow": "",
            "fingerprint": ""
        })
    );

    let sh = Config::parse("socks5h://user%40lan:p%3Ass@[::1]:1081#IPv6").unwrap();
    assert_eq!(sh.host, "::1");
    assert_eq!(sh.port, 1081);
    assert_eq!(sh.probe_mode(), "socks5");
    let sh_info = sh.info();
    assert_eq!(sh_info["network"], "socks5");
    assert_eq!(sh_info["security"], "auth");
    assert!(!sh_info.to_string().contains("user"));
    assert!(!sh_info.to_string().contains("p:ss"));

    let h_default = Config::parse("http://proxy.lan").unwrap();
    assert_eq!(h_default.port, 80);
    assert_eq!(h_default.probe_mode(), "http");
    assert_eq!(h_default.info()["security"], "none");

    let h_auth = Config::parse("http://alice:secret123@10.0.0.2:8080").unwrap();
    assert_eq!(h_auth.port, 8080);
    assert_eq!(h_auth.info()["network"], "http");
    assert_eq!(h_auth.info()["security"], "auth");
    assert!(!h_auth.info().to_string().contains("secret123"));
    assert!(!h_auth.info().to_string().contains("alice"));

    let hs = Config::parse("https://u:pw@tls.proxy.lan?sni=edge.proxy.lan&allowInsecure=1#TLS")
        .unwrap();
    assert_eq!(hs.port, 443);
    assert!(hs.tls && hs.insecure);
    assert_eq!(hs.server_name, "edge.proxy.lan");
    assert_eq!(hs.probe_mode(), "https");
    assert_eq!(hs.info()["network"], "https");
    assert_eq!(hs.info()["security"], "tls");
    assert_eq!(hs.info()["fingerprint"], "rustls");
    assert!(!hs.info().to_string().contains("pw"));

    let long_256 = "a".repeat(256);
    for bad in [
        "socks5://192.168.1.10",
        "socks5://192.168.1.10:0",
        "http://192.168.1.10:0",
        "https://192.168.1.10:0",
        "http://proxy.lan/sub/token",
        "https://sub.example.org/token",
        "socks5://proxy.lan:1080/path",
        "socks5://proxy.lan:1080?foo=bar",
        "http://proxy.lan:8080?foo=bar",
        "https://proxy.lan:443?foo=bar",
        "https://proxy.lan:443?allowInsecure=maybe",
        "http://bad%3Auser:pass@proxy.lan:8080",
        "socks5://user%0D%0A:pass@proxy.lan:1080",
        "http://user:pass%0A@proxy.lan:8080",
        &format!("socks5://{long_256}:pw@proxy.lan:1080"),
        &format!("socks5://user:{long_256}@proxy.lan:1080"),
    ] {
        assert!(Config::parse(bad).is_err(), "unexpectedly accepted {bad}");
    }
}

#[tokio::test]
async fn socks5_upstream_supports_no_auth_and_auth_keeps_domain_remote_and_rejects_udp() {
    tokio::time::timeout(Duration::from_secs(6), async {
        for (scheme, use_auth) in [("socks5", false), ("socks5h", true)] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut head = [0u8; 2];
                sock.read_exact(&mut head).await.unwrap();
                assert_eq!(head[0], 5);
                let mut methods = vec![0u8; head[1] as usize];
                sock.read_exact(&mut methods).await.unwrap();
                if use_auth {
                    assert!(methods.contains(&2));
                    sock.write_all(&[5, 2]).await.unwrap();
                    sock.read_exact(&mut head).await.unwrap();
                    assert_eq!(head[0], 1);
                    let mut u = vec![0u8; head[1] as usize];
                    sock.read_exact(&mut u).await.unwrap();
                    let plen = sock.read_u8().await.unwrap();
                    let mut p = vec![0u8; plen as usize];
                    sock.read_exact(&mut p).await.unwrap();
                    assert_eq!(u, b"alice");
                    assert_eq!(p, b"s3cret:pw");
                    sock.write_all(&[1, 0]).await.unwrap();
                } else {
                    assert_eq!(methods, vec![0]);
                    sock.write_all(&[5, 0]).await.unwrap();
                }

                let mut req = [0u8; 4];
                sock.read_exact(&mut req).await.unwrap();
                assert_eq!(&req[..3], &[5, 1, 0]);
                assert_eq!(req[3], 3, "upstream SOCKS5 must receive ATYP=domain");
                let dlen = sock.read_u8().await.unwrap() as usize;
                let mut domain = vec![0u8; dlen];
                sock.read_exact(&mut domain).await.unwrap();
                assert_eq!(domain, b"no-local-dns.invalid.xx");
                let target_port = sock.read_u16().await.unwrap();
                assert_eq!(target_port, 443);

                sock.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0x1f, 0x90])
                    .await
                    .unwrap();
                let mut payload = [0u8; 4];
                sock.read_exact(&mut payload).await.unwrap();
                assert_eq!(&payload, b"ping");
                sock.write_all(b"pong").await.unwrap();
                sock.shutdown().await.unwrap();
            });

            let link = if use_auth {
                format!("{scheme}://alice:s3cret%3Apw@127.0.0.1:{port}#S5Auth")
            } else {
                format!("{scheme}://127.0.0.1:{port}#S5Open")
            };
            let vpn = Vpn::new();
            let state = vpn.request(json!({"link": link})).await.unwrap();
            assert_eq!(state["udp"], false);
            assert_eq!(state["info"]["network"], "socks5");

            // Local UDP ASSOCIATE must be rejected with command not supported (7).
            let mut udp_ctl = TcpStream::connect(state["socks"].as_str().unwrap())
                .await
                .unwrap();
            udp_ctl.write_all(&[5, 1, 2]).await.unwrap();
            let mut rep = [0u8; 2];
            udp_ctl.read_exact(&mut rep).await.unwrap();
            let user = state["user"].as_str().unwrap().as_bytes();
            let pass = state["pass"].as_str().unwrap().as_bytes();
            let mut auth_msg = vec![1, user.len() as u8];
            auth_msg.extend_from_slice(user);
            auth_msg.push(pass.len() as u8);
            auth_msg.extend_from_slice(pass);
            udp_ctl.write_all(&auth_msg).await.unwrap();
            udp_ctl.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep, [1, 0]);
            udp_ctl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
            let mut assoc_rep = [0u8; 10];
            udp_ctl.read_exact(&mut assoc_rep).await.unwrap();
            assert_eq!(assoc_rep[1], 7);
            drop(udp_ctl);

            let mut socket = socks(&state, "no-local-dns.invalid.xx", 443).await;
            socket.write_all(b"ping").await.unwrap();
            let mut out = [0u8; 4];
            socket.read_exact(&mut out).await.unwrap();
            assert_eq!(&out, b"pong");

            server.await.unwrap();
            vpn.stop().await;
        }
    })
    .await
    .unwrap();
}

async fn read_http_head(io: &mut (impl tokio::io::AsyncRead + Unpin)) -> String {
    let mut raw = Vec::new();
    let mut tmp = [0u8; 256];
    while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = io.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF reading HTTP CONNECT");
        raw.extend_from_slice(&tmp[..n]);
        assert!(raw.len() <= 8192);
    }
    String::from_utf8(raw).unwrap()
}

#[tokio::test]
async fn http_connect_handles_auth_pipelined_trailing_bytes_and_rejections() {
    tokio::time::timeout(Duration::from_secs(6), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            // 1) Basic Auth + pipelined trailing payload right after \r\n\r\n
            let (mut s1, _) = listener.accept().await.unwrap();
            let req1 = read_http_head(&mut s1).await;
            assert!(req1.starts_with("CONNECT no-local-dns.invalid.xx:443 HTTP/1.1\r\n"));
            let expected_auth = format!(
                "Proxy-Authorization: Basic {}",
                STANDARD.encode("bob:topsecret")
            );
            assert!(
                req1.lines()
                    .any(|l| l.eq_ignore_ascii_case(&expected_auth)),
                "missing Basic auth header in {req1}"
            );
            // Send CONNECT response AND first tunnel bytes in a single write.
            s1.write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: test\r\n\r\npong")
                .await
                .unwrap();
            s1.flush().await.unwrap();
            let mut ping = [0u8; 4];
            s1.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"ping");
            s1.write_all(b"pong2").await.unwrap();
            s1.shutdown().await.unwrap();

            // 2) HTTP 407 rejection
            let (mut s2, _) = listener.accept().await.unwrap();
            let _ = read_http_head(&mut s2).await;
            s2.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await
                .unwrap();
        });

        let vpn = Vpn::new();
        let state = vpn
            .request(json!({"link": format!("http://bob:topsecret@127.0.0.1:{port}#Corp")}))
            .await
            .unwrap();
        assert_eq!(state["udp"], false);
        assert_eq!(state["info"]["network"], "http");
        assert_eq!(state["info"]["security"], "auth");

        let mut socket = socks(&state, "no-local-dns.invalid.xx", 443).await;
        socket.write_all(b"ping").await.unwrap();
        let mut resp = [0u8; 9];
        socket.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pongpong2");
        drop(socket);

        drop(socks_expect(&state, "example.org", 443, 5).await);
        server.await.unwrap();
        vpn.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn https_connect_verifies_tls_unless_allow_insecure_and_forwards_ipv6_authority() {
    tokio::time::timeout(Duration::from_secs(6), async {
        let acceptor = test_tls();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (raw1, _) = listener.accept().await.unwrap();
            assert!(acceptor.accept(raw1).await.is_err());

            let (raw2, _) = listener.accept().await.unwrap();
            let mut tls_stream = acceptor.accept(raw2).await.unwrap();
            let req = read_http_head(&mut tls_stream).await;
            assert!(req.starts_with("CONNECT [::1]:8443 HTTP/1.1\r\n"));
            let expected_auth =
                format!("Proxy-Authorization: Basic {}", STANDARD.encode("u:pw"));
            assert!(req.lines().any(|l| l.eq_ignore_ascii_case(&expected_auth)));
            tls_stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut payload = [0u8; 4];
            tls_stream.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"ping");
            tls_stream.write_all(b"pong").await.unwrap();
            tls_stream.shutdown().await.unwrap();
        });

        let vpn = Vpn::new();
        let strict_link = format!("https://u:pw@127.0.0.1:{port}?sni=vpn.example.org");
        let strict_state = vpn.request(json!({"link": strict_link})).await.unwrap();
        assert_eq!(strict_state["info"]["network"], "https");
        assert_eq!(strict_state["info"]["security"], "tls");
        drop(socks_expect(&strict_state, "example.org", 443, 5).await);

        let insecure_link =
            format!("https://u:pw@127.0.0.1:{port}?sni=vpn.example.org&allowInsecure=1");
        let state = vpn.request(json!({"link": insecure_link})).await.unwrap();
        let mut socket = TcpStream::connect(state["socks"].as_str().unwrap())
            .await
            .unwrap();
        socket.write_all(&[5, 1, 2]).await.unwrap();
        let mut buf = [0u8; 2];
        socket.read_exact(&mut buf).await.unwrap();
        let user = state["user"].as_str().unwrap().as_bytes();
        let pass = state["pass"].as_str().unwrap().as_bytes();
        let mut auth = vec![1, user.len() as u8];
        auth.extend_from_slice(user);
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass);
        socket.write_all(&auth).await.unwrap();
        socket.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, [1, 0]);
        let mut req = vec![5, 1, 0, 4];
        req.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        req.extend_from_slice(&8443u16.to_be_bytes());
        socket.write_all(&req).await.unwrap();
        let mut reply = [0u8; 10];
        socket.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0);

        socket.write_all(b"ping").await.unwrap();
        let mut out = [0u8; 4];
        socket.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"pong");

        server.await.unwrap();
        vpn.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn probe_works_with_socks5_and_http_proxies() {
    tokio::time::timeout(Duration::from_secs(6), async {
        // SOCKS5 probe
        let s5_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s5_port = s5_listener.local_addr().unwrap().port();
        let s5_server = tokio::spawn(async move {
            let (mut sock, _) = s5_listener.accept().await.unwrap();
            let mut g = [0u8; 3];
            sock.read_exact(&mut g).await.unwrap();
            sock.write_all(&[5, 0]).await.unwrap();
            let mut h = [0u8; 4];
            sock.read_exact(&mut h).await.unwrap();
            let dlen = sock.read_u8().await.unwrap() as usize;
            let mut rest = vec![0u8; dlen + 2];
            sock.read_exact(&mut rest).await.unwrap();
            sock.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80]).await.unwrap();
            let req = read_http_head(&mut sock).await;
            assert!(req.starts_with("GET /generate_204 HTTP/1.1\r\n"));
            sock.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await.unwrap();
        });
        let s5_res = Vpn::probe(json!({
            "link": format!("socks5://127.0.0.1:{s5_port}"),
            "timeout_ms": 3000
        }))
        .await
        .unwrap();
        assert_eq!(s5_res["ok"], true, "{s5_res:?}");
        assert_eq!(s5_res["code"], 204);
        assert_eq!(s5_res["mode"], "socks5");
        s5_server.await.unwrap();

        // HTTP CONNECT probe
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let http_server = tokio::spawn(async move {
            let (mut sock, _) = http_listener.accept().await.unwrap();
            let connect_req = read_http_head(&mut sock).await;
            assert!(connect_req.starts_with("CONNECT www.gstatic.com:80 HTTP/1.1\r\n"));
            sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let probe_req = read_http_head(&mut sock).await;
            assert!(probe_req.starts_with("GET /generate_204 HTTP/1.1\r\n"));
            sock.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await.unwrap();
        });
        let http_res = Vpn::probe(json!({
            "link": format!("http://127.0.0.1:{http_port}"),
            "timeout_ms": 3000
        }))
        .await
        .unwrap();
        assert_eq!(http_res["ok"], true, "{http_res:?}");
        assert_eq!(http_res["code"], 204);
        assert_eq!(http_res["mode"], "http");
        http_server.await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn redacted_secrets_masks_proxy_host_and_credentials() {
    let config = Config::parse("http://myuser:supersecret@secret-proxy.lan:8080").unwrap();
    let redact = config.redacted_secrets();
    let raw = std::io::Error::other(
        "failed dialing secret-proxy.lan:8080 as myuser with password supersecret",
    );
    let err = transport::sanitize_err("http_proxy", &raw, &redact);
    let msg = err.to_string();
    assert!(msg.starts_with("[http_proxy] "));
    assert!(!msg.contains("secret-proxy.lan"));
    assert!(!msg.contains("myuser"));
    assert!(!msg.contains("supersecret"));
}
