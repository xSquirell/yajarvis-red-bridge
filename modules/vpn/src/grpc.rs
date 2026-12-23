//! Bidirectional Xray Tun / TunMulti client, one HTTP/2 stream per TCP tunnel.
//! TLS authentication and the VLESS handshake are provided by jarvis-vpn.
use crate::protocol::{BoxIo, VlessIo};
use bytes::{Buf, Bytes, BytesMut};
use http::{Request, Uri, Version};
use std::{
    future::poll_fn,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{self as tio, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    task::JoinHandle,
};
const MAX_MESSAGE: usize = 1024 * 1024;
const CHUNK: usize = 16 * 1024;
fn invalid() -> io::Error {
    io::Error::other("invalid gRPC stream")
}
fn closed<T>(_: T) -> io::Error {
    io::Error::other("gRPC stream closed")
}

fn segment(text: &str) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~$&+:=@".contains(&b) {
            s.push(b as char)
        } else {
            let _ = write!(s, "%{b:02X}");
        }
    }
    s
}
pub(super) fn endpoint(
    service: &str,
    mode: &str,
    multi_flag: &str,
    authority: &str,
    sni: &str,
) -> Result<Uri, String> {
    let multi = match (mode, multi_flag) {
        ("" | "gun", "" | "false" | "0") => false,
        ("multi", "") | ("" | "multi", "true" | "1") => true,
        _ => return Err("Проверь mode и multiMode в ссылке gRPC".into()),
    };
    if service.len() > 2048 || service.chars().any(char::is_control) {
        return Err("Неверное имя службы gRPC".into());
    }
    let path = if let Some(custom) = service.strip_prefix('/') {
        let (prefix, methods) = custom.rsplit_once('/').unwrap_or(("", custom));
        let prefix = prefix.split('/').map(segment).collect::<Vec<_>>().join("/");
        let method = match methods.split_once('|') {
            Some((a, b)) => {
                if multi {
                    b
                } else {
                    a
                }
            }
            None => methods,
        };
        if method.is_empty() {
            return Err("Пустой метод gRPC".into());
        }
        format!("/{prefix}/{}", segment(method))
    } else {
        format!(
            "/{}/{}",
            segment(service),
            if multi { "TunMulti" } else { "Tun" }
        )
    };
    let authority = if !authority.is_empty() {
        authority.to_owned()
    } else if sni.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{sni}]")
    } else {
        sni.to_owned()
    };
    let err = || "Неверное поле authority gRPC".to_string();
    if authority.len() > 1024
        || authority
            .bytes()
            .any(|b| b <= 32 || b >= 127 || b"/@?#\\".contains(&b))
    {
        return Err(err());
    }
    let a = authority
        .parse::<http::uri::Authority>()
        .map_err(|_| err())?;
    if a.host().is_empty() {
        return Err(err());
    }
    Uri::builder()
        .scheme("https")
        .authority(a)
        .path_and_query(path)
        .build()
        .map_err(|_| err())
}

// Both messages carry field 1 (bytes). A one-item repeated field is a valid MultiHunk.
fn message(data: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(data.len() + 10);
    out.extend([0, 0, 0, 0, 0, 10]);
    let mut n = data.len();
    while n >= 128 {
        out.push((n as u8 & 127) | 128);
        n >>= 7;
    }
    out.push(n as u8);
    out.extend_from_slice(data);
    let len = (out.len() - 5) as u32;
    out[1..5].copy_from_slice(&len.to_be_bytes());
    Bytes::from(out)
}

fn unpack(mut data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    while !data.is_empty() {
        if data.get_u8() != 10 {
            return Err(invalid());
        }
        let mut length = 0usize;
        for shift in (0..=21).step_by(7) {
            if data.is_empty() {
                return Err(invalid());
            }
            let b = data.get_u8();
            length |= usize::from(b & 127) << shift;
            if b < 128 {
                break;
            }
            if shift == 21 {
                return Err(invalid());
            }
        }
        if length > data.len() {
            return Err(invalid());
        }
        out.extend_from_slice(&data[..length]);
        data.advance(length);
    }
    Ok(out)
}

fn pop(buf: &mut BytesMut) -> io::Result<Option<Vec<u8>>> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let n = (&buf[1..5]).get_u32() as usize;
    if buf[0] != 0 || n > MAX_MESSAGE {
        return Err(invalid());
    }
    if buf.len() < 5 + n {
        return Ok(None);
    }
    buf.advance(5);
    unpack(&buf.split_to(n)).map(Some)
}

async fn send(stream: &mut h2::SendStream<Bytes>, data: &[u8]) -> io::Result<()> {
    let mut packet = message(data);
    while !packet.is_empty() {
        stream.reserve_capacity(packet.len());
        while stream.capacity() == 0 {
            poll_fn(|cx| stream.poll_capacity(cx))
                .await
                .ok_or_else(invalid)?
                .map_err(closed)?;
        }
        let count = stream.capacity().min(packet.len());
        stream
            .send_data(packet.split_to(count), false)
            .map_err(closed)?;
    }
    Ok(())
}
async fn upload(
    mut source: impl AsyncRead + Unpin,
    mut tx: h2::SendStream<Bytes>,
) -> io::Result<()> {
    let mut buf = vec![0; CHUNK];
    loop {
        let n = source.read(&mut buf).await?;
        if n == 0 {
            return tx.send_data(Bytes::new(), true).map_err(closed);
        }
        send(&mut tx, &buf[..n]).await?;
    }
}
async fn download(
    mut dest: impl AsyncWrite + Unpin,
    res: h2::client::ResponseFuture,
) -> io::Result<()> {
    let response = tokio::time::timeout(Duration::from_secs(30), res)
        .await
        .map_err(closed)?
        .map_err(closed)?;
    let hdr = response.headers();
    if response.status() != http::StatusCode::OK
        || !hdr
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| {
                matches!(
                    s.split(';').next(),
                    Some("application/grpc" | "application/grpc+proto")
                )
            })
        || hdr.get("grpc-status").is_some_and(|v| v != "0")
        || hdr.get("grpc-encoding").is_some_and(|v| v != "identity")
    {
        return Err(invalid());
    }
    let mut rx = response.into_body();
    let mut buf = BytesMut::new();
    while let Some(data) = rx.data().await {
        let data = data.map_err(closed)?;
        buf.extend_from_slice(&data);
        rx.flow_control()
            .release_capacity(data.len())
            .map_err(closed)?;
        while let Some(bytes) = pop(&mut buf)? {
            dest.write_all(&bytes).await?;
        }
    }
    let trailers = rx.trailers().await.map_err(closed)?;
    if !buf.is_empty()
        || trailers
            .as_ref()
            .and_then(|h| h.get("grpc-status"))
            .is_some_and(|v| v != "0")
    {
        return Err(invalid());
    }
    dest.shutdown().await
}

struct Abort(JoinHandle<()>);
impl Drop for Abort {
    fn drop(&mut self) {
        self.0.abort();
    }
}
struct Tunnel {
    socket: DuplexStream,
    _pump: Abort,
    _driver: Abort,
    failed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}
impl AsyncRead for Tunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.socket).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(())))
            && before == buf.filled().len()
            && buf.remaining() != 0
            && self.failed.load(std::sync::atomic::Ordering::Acquire)
        {
            return Poll::Ready(Err(invalid()));
        }
        result
    }
}
impl AsyncWrite for Tunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

pub(super) async fn connect(uri: Uri, header: Vec<u8>, io: BoxIo) -> io::Result<BoxIo> {
    let request = Request::post(uri)
        .version(Version::HTTP_2)
        .header("te", "trailers")
        .header("content-type", "application/grpc")
        .header("user-agent", "grpc-rust/red-bridge-0.1")
        .body(())
        .map_err(closed)?;
    let (client, connection) = h2::client::Builder::new()
        .max_header_list_size(16 * 1024)
        .enable_push(false)
        .handshake::<_, Bytes>(io)
        .await
        .map_err(closed)?;
    let driver = Abort(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let mut client = client.ready().await.map_err(closed)?;
    let (res, mut tx) = client.send_request(request, false).map_err(closed)?;
    send(&mut tx, &header).await?;
    // Xray may send response headers only after the first payload. Never wait here.
    let (socket, backend) = tio::duplex(32 * 1024);
    let (read, write) = tio::split(backend);
    let failed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = failed.clone();
    let pump = Abort(tokio::spawn(async move {
        let down = download(write, res);
        tokio::pin!(down);
        let result = tokio::select! {
            r=&mut down=>r,
            r=upload(read,tx)=>match r{
                Err(e)=>Err(e),
                Ok(())=>tokio::time::timeout(Duration::from_secs(60),down).await.unwrap_or_else(|_|Err(invalid()))
            }
        };
        flag.store(result.is_err(), std::sync::atomic::Ordering::Release);
    }));
    Ok(Box::new(VlessIo::new(Box::new(Tunnel {
        socket,
        _pump: pump,
        _driver: driver,
        failed,
    }))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::Config,
        protocol::{Address, Target},
        transport,
    };
    use std::sync::Arc;
    #[test]
    fn default_and_custom_service_names() {
        for (service, mode, path) in [
            ("", "", "//Tun"),
            ("grpc/a b", "gun", "/grpc%2Fa%20b/Tun"),
            ("svc", "multi", "/svc/TunMulti"),
            ("/foo/bar/my%path|abc", "gun", "/foo/bar/my%25path"),
            ("/foo/bar/def|abc", "multi", "/foo/bar/abc"),
            ("/svc/method", "", "/svc/method"),
        ] {
            let u = endpoint(service, mode, "", "", "vpn.example.org").unwrap();
            assert_eq!(u.path(), path);
            assert_eq!(u.authority().unwrap(), "vpn.example.org");
        }
        let u = endpoint("svc", "", "true", "node.example:8443", "vpn.example.org").unwrap();
        assert_eq!(u.path(), "/svc/TunMulti");
        assert_eq!(u.authority().unwrap(), "node.example:8443");
    }
    #[test]
    fn profile_checks() {
        let link = "vless://00112233445566778899aabbccddeeff@localhost:12345?type=grpc&security=tls&serviceName=a%2Fb";
        let cfg = Config::parse(link).unwrap();
        assert!(!cfg.supports_udp());
        assert_eq!(cfg.info()["network"], "grpc");
        assert_eq!(cfg.grpc.unwrap().path(), "/a%2Fb/Tun");
        for bad in [
            "&authority=bad@bad",
            "&mode=multi&multiMode=0",
            "&mode=bogus",
            "&alpn=http%2F1.1",
            "&insecure=1",
            "&allowInsecure=true",
            "&serviceName=dup",
            "&flow=xtls-rprx-vision",
            "&authority=foo%0Abar",
            "&sid=1234",
            "&pbk=bad",
        ] {
            assert!(Config::parse(&format!("{link}{bad}")).is_err());
        }
        assert!(Config::parse(&link.replace("security=tls", "security=none")).is_err());
    }
    #[test]
    fn frame_fragmentation_and_coalescing() {
        for n in [0, 1, 127, 128, 255, 16383, 16384, 70000] {
            let data = vec![42; n];
            let encoded = message(&data);
            let mut buf = BytesMut::new();
            for byte in &encoded[..encoded.len() - 1] {
                buf.extend_from_slice(&[*byte]);
                assert_eq!(pop(&mut buf).unwrap(), None);
            }
            buf.extend_from_slice(&encoded[encoded.len() - 1..]);
            buf.extend_from_slice(&message(b"next"));
            assert_eq!(pop(&mut buf).unwrap(), Some(data));
            assert_eq!(pop(&mut buf).unwrap().unwrap(), b"next");
            assert!(buf.is_empty());
        }
        assert_eq!(
            unpack(&[10, 2, 1, 2, 10, 0, 10, 2, 3, 4]).unwrap(),
            [1, 2, 3, 4]
        );
    }
    #[test]
    fn malformed_gzip_oversize_and_invalid_varints_are_rejected() {
        for msg in [
            &[1, 0, 0, 0, 0][..],
            &[0, 0, 16, 0, 1],
            &[0, 0, 0, 0, 1, 99],
            &[0, 0, 0, 0, 2, 10, 7],
            &[0, 0, 0, 0, 5, 10, 128, 128, 128, 128],
        ] {
            assert!(pop(&mut BytesMut::from(msg)).is_err());
        }
        assert!(unpack(&[10, 255]).is_err());
    }
    #[tokio::test]
    async fn tls_h2_with_local_root_and_deferred_grpc_response() {
        let local = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = local.local_addr().unwrap().port();
        let certificate =
            rcgen::generate_simple_self_signed(vec!["vpn.example.org".into()]).unwrap();
        let cert = certificate.cert.der().clone();
        let key =
            rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());
        let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key.into())
        .unwrap();
        server.alpn_protocols = vec![b"h2".to_vec()];
        let accept = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let cfg=Config::parse(&format!("vless://00112233445566778899aabbccddeeff@127.0.0.1:{port}?type=grpc&security=tls&serviceName=Echo&sni=vpn.example.org")).unwrap();
        let tls = transport::tls_config_with_extra_root(&cfg, cert).unwrap();
        let dest = Target {
            address: Address::Domain(b"lab.invalid".to_vec()),
            port: 443,
        };
        let prefix = dest.vless_header(&cfg.uuid).unwrap();
        let handle = tokio::spawn(async move {
            let socket = accept
                .accept(local.accept().await.unwrap().0)
                .await
                .unwrap();
            let mut conn = h2::server::handshake(socket).await.unwrap();
            let (request, mut respond) = conn.accept().await.unwrap().unwrap();
            assert_eq!(request.uri().path(), "/Echo/Tun");
            assert_eq!(request.headers()["te"], "trailers");
            assert_eq!(request.headers()["content-type"], "application/grpc");
            let driver = tokio::spawn(async move { while conn.accept().await.is_some() {} });
            let mut rx = request.into_body();
            let mut buf = BytesMut::new();
            let mut data = Vec::new();
            while data.len() < prefix.len() + 4 {
                let part = rx.data().await.unwrap().unwrap();
                rx.flow_control().release_capacity(part.len()).unwrap();
                buf.extend_from_slice(&part);
                while let Some(d) = pop(&mut buf).unwrap() {
                    data.extend_from_slice(&d);
                }
            }
            assert_eq!(data, [prefix, b"ping".to_vec()].concat());
            let response = http::Response::builder()
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut tx = respond.send_response(response, false).unwrap();
            // The upstream VLESS reply spans messages and HTTP/2 frames.
            send(&mut tx, &[0]).await.unwrap();
            send(&mut tx, &[0, b'p', b'o', b'n', b'g']).await.unwrap();
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
            tx.send_trailers(trailers).unwrap();
            drop(tx);
            drop(rx);
            Abort(driver)
        });
        tokio::time::timeout(Duration::from_secs(5), async move {
            let mut stream = transport::dial(&cfg, tls, &dest).await.unwrap();
            stream.write_all(b"ping").await.unwrap();
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf, b"pong");
            let driver = handle.await.unwrap();
            drop(stream);
            drop(driver);
        })
        .await
        .unwrap()
    }
}
