use crate::{
    config::ProxyAuth,
    protocol::{Address, BoxIo, Target},
    transport::sanitize_err,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    io,
    net::IpAddr,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const MAX_HEADER_BYTES: usize = 8192;

struct PrefixedIo {
    inner: BoxIo,
    prefix: Vec<u8>,
    pos: usize,
}

impl PrefixedIo {
    fn new(inner: BoxIo, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            pos: 0,
        }
    }
}

impl AsyncRead for PrefixedIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if me.pos < me.prefix.len() {
            let n = buf.remaining().min(me.prefix.len() - me.pos);
            buf.put_slice(&me.prefix[me.pos..me.pos + n]);
            me.pos += n;
            if me.pos >= me.prefix.len() {
                me.prefix = Vec::new();
                me.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut me.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub(crate) async fn connect_socks5(
    mut io: BoxIo,
    target: &Target,
    auth: Option<&ProxyAuth>,
    redact: &[&str],
) -> io::Result<BoxIo> {
    if target.port == 0 {
        return Err(io::Error::other("[socks5] zero target port"));
    }

    let greeting: &[u8] = if auth.is_some() {
        &[5, 2, 0, 2]
    } else {
        &[5, 1, 0]
    };
    io.write_all(greeting)
        .await
        .map_err(|e| sanitize_err("socks5", &e, redact))?;
    io.flush()
        .await
        .map_err(|e| sanitize_err("socks5", &e, redact))?;

    let mut chosen = [0u8; 2];
    io.read_exact(&mut chosen)
        .await
        .map_err(|e| sanitize_err("socks5", &e, redact))?;
    if chosen[0] != 5 {
        return Err(io::Error::other("[socks5] invalid SOCKS5 version"));
    }
    match chosen[1] {
        0 => {}
        2 => {
            let Some(auth) = auth else {
                return Err(io::Error::other("[socks5] proxy requires authentication"));
            };
            let user_len = u8::try_from(auth.user.len())
                .map_err(|_| io::Error::other("[socks5] username exceeds 255 bytes"))?;
            let pass_len = u8::try_from(auth.pass.len())
                .map_err(|_| io::Error::other("[socks5] password exceeds 255 bytes"))?;
            let mut msg = Vec::with_capacity(3 + auth.user.len() + auth.pass.len());
            msg.push(1);
            msg.push(user_len);
            msg.extend_from_slice(auth.user.as_bytes());
            msg.push(pass_len);
            msg.extend_from_slice(auth.pass.as_bytes());
            io.write_all(&msg)
                .await
                .map_err(|e| sanitize_err("socks5", &e, redact))?;
            io.flush()
                .await
                .map_err(|e| sanitize_err("socks5", &e, redact))?;

            let mut auth_reply = [0u8; 2];
            io.read_exact(&mut auth_reply)
                .await
                .map_err(|e| sanitize_err("socks5", &e, redact))?;
            if auth_reply[0] != 1 || auth_reply[1] != 0 {
                return Err(io::Error::other("[socks5] authentication failed"));
            }
        }
        _ => {
            return Err(io::Error::other(
                "[socks5] no acceptable authentication method",
            ));
        }
    }

    let mut req = Vec::with_capacity(262);
    req.extend_from_slice(&[5, 1, 0]);
    match &target.address {
        Address::Ip(IpAddr::V4(ip)) => {
            req.push(1);
            req.extend_from_slice(&ip.octets());
        }
        Address::Ip(IpAddr::V6(ip)) => {
            req.push(4);
            req.extend_from_slice(&ip.octets());
        }
        Address::Domain(domain) if !domain.is_empty() && domain.len() <= 255 => {
            req.push(3);
            req.push(domain.len() as u8);
            req.extend_from_slice(domain);
        }
        _ => return Err(io::Error::other("[socks5] invalid target domain")),
    }
    req.extend_from_slice(&target.port.to_be_bytes());
    io.write_all(&req)
        .await
        .map_err(|e| sanitize_err("socks5", &e, redact))?;
    io.flush()
        .await
        .map_err(|e| sanitize_err("socks5", &e, redact))?;

    let mut head = [0u8; 4];
    io.read_exact(&mut head)
        .await
        .map_err(|e| sanitize_err("socks5", &e, redact))?;
    if head[0] != 5 {
        return Err(io::Error::other("[socks5] invalid SOCKS5 reply version"));
    }
    if head[1] != 0 {
        return Err(io::Error::other(format!(
            "[socks5] connect rejected (code {})",
            head[1]
        )));
    }
    match head[3] {
        1 => {
            let mut rest = [0u8; 6];
            io.read_exact(&mut rest)
                .await
                .map_err(|e| sanitize_err("socks5", &e, redact))?;
        }
        4 => {
            let mut rest = [0u8; 18];
            io.read_exact(&mut rest)
                .await
                .map_err(|e| sanitize_err("socks5", &e, redact))?;
        }
        3 => {
            let len = io
                .read_u8()
                .await
                .map_err(|e| sanitize_err("socks5", &e, redact))?;
            let mut rest = vec![0u8; len as usize + 2];
            io.read_exact(&mut rest)
                .await
                .map_err(|e| sanitize_err("socks5", &e, redact))?;
        }
        _ => return Err(io::Error::other("[socks5] invalid reply address type")),
    }

    Ok(io)
}

pub(crate) async fn connect_http(
    mut io: BoxIo,
    target: &Target,
    auth: Option<&ProxyAuth>,
    tls: bool,
    redact: &[&str],
) -> io::Result<BoxIo> {
    let stage = if tls { "https_proxy" } else { "http_proxy" };
    if target.port == 0 {
        return Err(io::Error::other(format!("[{stage}] zero target port")));
    }

    let authority = match &target.address {
        Address::Ip(IpAddr::V4(ip)) => format!("{ip}:{}", target.port),
        Address::Ip(IpAddr::V6(ip)) => format!("[{ip}]:{}", target.port),
        Address::Domain(domain) => {
            if domain.is_empty()
                || domain.len() > 255
                || domain
                    .iter()
                    .any(|b| !(33..=126).contains(b) || b"/\\@?#".contains(b))
            {
                return Err(io::Error::other(format!("[{stage}] invalid target domain")));
            }
            let domain_str = std::str::from_utf8(domain)
                .map_err(|_| io::Error::other(format!("[{stage}] invalid target domain")))?;
            format!("{domain_str}:{}", target.port)
        }
    };

    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = auth {
        let token = STANDARD.encode(format!("{}:{}", auth.user, auth.pass));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");

    io.write_all(req.as_bytes())
        .await
        .map_err(|e| sanitize_err(stage, &e, redact))?;
    io.flush()
        .await
        .map_err(|e| sanitize_err(stage, &e, redact))?;

    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    let header_pos = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(io::Error::other(format!(
                "[{stage}] CONNECT response headers too large"
            )));
        }
        let allow = tmp.len().min(MAX_HEADER_BYTES - buf.len());
        let n = io
            .read(&mut tmp[..allow])
            .await
            .map_err(|e| sanitize_err(stage, &e, redact))?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("[{stage}] truncated CONNECT response"),
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head = &buf[..header_pos];
    let remainder = buf[header_pos + 4..].to_vec();
    let status_line_bytes = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .map_or(head, |end| &head[..end]);
    let status_line = std::str::from_utf8(status_line_bytes)
        .map_err(|_| io::Error::other(format!("[{stage}] invalid CONNECT status line")))?;
    let rest = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .ok_or_else(|| io::Error::other(format!("[{stage}] invalid CONNECT HTTP status")))?;
    let code = rest
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| io::Error::other(format!("[{stage}] invalid CONNECT status code")))?;

    if (200..300).contains(&code) {
        return Ok(if remainder.is_empty() {
            io
        } else {
            Box::new(PrefixedIo::new(io, remainder))
        });
    }
    if code == 407 {
        return Err(io::Error::other(format!(
            "[{stage}] proxy authentication required (HTTP 407)"
        )));
    }
    Err(io::Error::other(format!(
        "[{stage}] CONNECT rejected (HTTP {code})"
    )))
}
