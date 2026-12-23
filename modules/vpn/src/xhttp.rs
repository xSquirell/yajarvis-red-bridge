//! Xray XHTTP over TLS/HTTP/2 in packet-up and stream-one modes.
//!
//! Packet-up uses one GET for downlink and ordered POSTs for uplink. Stream-one
//! carries both directions on one long-lived POST; cancellation drops its H2 session.
use crate::{
    config::{Config, XhttpConfig, XhttpPaddingPlacement},
    protocol::{BoxIo, Target, VlessIo},
};
use bytes::{Buf, Bytes};
use h2::client::{self, SendRequest};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, Version, header};
use std::{
    future::Future,
    io,
    pin::Pin,
    str::FromStr,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
};

const MAX_UPLOAD_PACKET: usize = 32 * 1024;
const MAX_WRITE: usize = 16 * 1024;
const UPLOAD_QUEUE: usize = 4;
const BATCH_DELAY: std::time::Duration = std::time::Duration::from_millis(6);
const UPLOAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

enum UploadCommand {
    Data(Bytes),
    Flush(oneshot::Sender<Result<(), ()>>),
}

type Reserve = Pin<Box<dyn Future<Output = Result<mpsc::OwnedPermit<UploadCommand>, mpsc::error::SendError<()>>> + Send>>;

struct Writer {
    sender: mpsc::Sender<UploadCommand>,
    reserve: Option<Reserve>,
    flush: Option<oneshot::Receiver<Result<(), ()>>>,
    shutdown: bool,
}

impl Writer {
    fn new(sender: mpsc::Sender<UploadCommand>) -> Self {
        Self { sender, reserve: None, flush: None, shutdown: false }
    }

    fn poll_permit(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<mpsc::OwnedPermit<UploadCommand>>> {
        if self.reserve.is_none() {
            let sender = self.sender.clone();
            self.reserve = Some(Box::pin(sender.reserve_owned()));
        }
        let result = self.reserve.as_mut().expect("reserve future exists").as_mut().poll(cx);
        match result {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(permit)) => {
                self.reserve = None;
                Poll::Ready(Ok(permit))
            }
            Poll::Ready(Err(_)) => {
                self.reserve = None;
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "XHTTP upload stopped")))
            }
        }
    }
}

impl AsyncWrite for Writer {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if self.shutdown {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "XHTTP upload is closed")));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let size = data.len().min(MAX_WRITE);
        let permit = match self.poll_permit(cx) {
            Poll::Ready(Ok(permit)) => permit,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        };
        permit.send(UploadCommand::Data(Bytes::copy_from_slice(&data[..size])));
        Poll::Ready(Ok(size))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Some(flush) = self.flush.as_mut() {
                match Pin::new(flush).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(Ok(()))) => {
                        self.flush = None;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Ok(Err(()))) | Poll::Ready(Err(_)) => {
                        self.flush = None;
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "XHTTP upload failed")));
                    }
                }
            }
            let permit = match self.poll_permit(cx) {
                Poll::Ready(Ok(permit)) => permit,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            };
            let (send, receive) = oneshot::channel();
            permit.send(UploadCommand::Flush(send));
            self.flush = Some(receive);
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shutdown {
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut *self).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                self.shutdown = true;
                Poll::Ready(Ok(()))
            }
        }
    }
}

struct Reader {
    body: h2::RecvStream,
    current: Bytes,
}

impl AsyncRead for Reader {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, output: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.current.is_empty() {
                let size = output.remaining().min(self.current.len());
                let chunk = self.current.split_to(size);
                output.put_slice(&chunk);
                return match self.body.flow_control().release_capacity(size) {
                    Ok(()) => Poll::Ready(Ok(())),
                    Err(_) => Poll::Ready(Err(io::Error::other("XHTTP downlink flow control failed"))),
                };
            }
            match self.body.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(data))) => self.current = data,
                Poll::Ready(Some(Err(_))) => return Poll::Ready(Err(io::Error::other("XHTTP downlink failed"))),
                Poll::Ready(None) => return Poll::Ready(Ok(())),
            }
        }
    }
}

struct DuplexIo {
    reader: Reader,
    writer: Writer,
}
impl AsyncRead for DuplexIo {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, output: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, output)
    }
}
impl AsyncWrite for DuplexIo {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

struct XhttpIo {
    inner: VlessIo,
    cancel: watch::Sender<bool>,
}

impl AsyncRead for XhttpIo {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, output: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, output)
    }
}
impl AsyncWrite for XhttpIo {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
impl Drop for XhttpIo {
    fn drop(&mut self) {
        self.cancel.send_replace(true);
    }
}

struct ConnectionTask(Option<JoinHandle<()>>);
impl Drop for ConnectionTask {
    fn drop(&mut self) {
        if let Some(task) = self.0.take() { task.abort(); }
    }
}

pub(crate) async fn connect(config: &Config, target: &Target, io: BoxIo) -> io::Result<BoxIo> {
    let settings = config.xhttp.as_ref().ok_or_else(|| io::Error::other("[xhttp] unsupported transport configuration"))?;
    if !config.tls {
        return Err(io::Error::other("[xhttp] unsupported transport configuration"));
    }
    let (client, connection) = client::handshake(io).await.map_err(|_| io::Error::other("[xhttp] HTTP/2 handshake failed"))?;
    let mut connection_task = ConnectionTask(Some(tokio::spawn(async move { let _ = connection.await; })));
    if settings.stream_one {
        return connect_stream_one(client, connection_task, settings, target, &config.uuid).await;
    }
    let session = session_id()?;
    let referer = referer(settings)?;
    let get_uri = request_uri(settings, &session, None)?;
    let mut client = client;
    std::future::poll_fn(|cx| client.poll_ready(cx)).await.map_err(|_| io::Error::other("[xhttp] HTTP/2 connection closed"))?;
    let request = Request::builder()
        .version(Version::HTTP_2)
        .method(Method::GET)
        .uri(get_uri)
        .header(header::REFERER, &referer)
        .body(())
        .map_err(|_| io::Error::other("[xhttp] invalid request"))?;
    let (response, _) = client.send_request(request, true).map_err(|_| io::Error::other("[xhttp] GET request failed"))?;
    let response = response.await.map_err(|_| io::Error::other("[xhttp] GET response failed"))?;
    let body = checked_response(response)?;

    let (cancel, cancel_rx) = watch::channel(false);
    let (sender, receiver) = mpsc::channel(UPLOAD_QUEUE);
    let config_values = settings.clone();
    let task = connection_task.0.take().expect("HTTP/2 driver exists");
    tokio::spawn(upload_loop(client, receiver, task, cancel_rx, config_values, session, 0));
    let reader = Reader { body, current: Bytes::new() };
    let mut tunnel = XhttpIo {
        inner: VlessIo::new(Box::new(DuplexIo { reader, writer: Writer::new(sender) })),
        cancel,
    };
    let header = target.vless_header(&config.uuid)?;
    tokio::time::timeout(UPLOAD_TIMEOUT, async {
        tunnel.write_all(&header).await?;
        tunnel.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "[xhttp] initial upload timed out"))??;
    Ok(Box::new(tunnel))
}

async fn connect_stream_one(
    mut client: SendRequest<Bytes>,
    connection: ConnectionTask,
    settings: &XhttpConfig,
    target: &Target,
    uuid: &[u8; 16],
) -> io::Result<BoxIo> {
    let request = build_stream_one_request(settings)?;
    std::future::poll_fn(|cx| client.poll_ready(cx))
        .await
        .map_err(|_| io::Error::other("[xhttp] HTTP/2 connection closed"))?;
    let (response, writer) = client
        .send_request(request, false)
        .map_err(|_| io::Error::other("[xhttp] stream-one request failed"))?;
    let mut tunnel = StreamOneIo {
        response: Some(response),
        reader: None,
        writer: StreamWriter::new(writer),
        _connection: connection,
        _client: client,
    };
    let header = target.vless_header(uuid)?;
    tokio::time::timeout(UPLOAD_TIMEOUT, async {
        tunnel.write_all(&header).await?;
        tunnel.flush().await?;
        tunnel.wait_response().await
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "[xhttp] initial stream-one upload timed out",
        )
    })??;
    Ok(Box::new(VlessIo::new(Box::new(tunnel))))
}

struct StreamOneIo {
    response: Option<client::ResponseFuture>,
    reader: Option<Reader>,
    writer: StreamWriter,
    _connection: ConnectionTask,
    _client: SendRequest<Bytes>,
}

impl StreamOneIo {
    async fn wait_response(&mut self) -> io::Result<()> {
        let response = self
            .response
            .take()
            .ok_or_else(|| io::Error::other("[xhttp] stream-one response is missing"))?;
        let response = response
            .await
            .map_err(|_| io::Error::other("[xhttp] stream-one response failed"))?;
        let body = checked_response(response)?;
        self.reader = Some(Reader {
            body,
            current: Bytes::new(),
        });
        Ok(())
    }
}

impl AsyncRead for StreamOneIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.as_mut().get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        Pin::new(me.reader.as_mut().expect("stream-one response body exists")).poll_read(cx, output)
    }
}

impl AsyncWrite for StreamOneIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.as_mut().get_mut().writer).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().writer).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().writer).poll_shutdown(cx)
    }
}

struct StreamWriter {
    body: h2::SendStream<Bytes>,
    shutdown: bool,
}

impl StreamWriter {
    fn new(body: h2::SendStream<Bytes>) -> Self {
        Self {
            body,
            shutdown: false,
        }
    }
}

impl AsyncWrite for StreamWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.as_mut().get_mut();
        if me.shutdown {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XHTTP stream-one upload is closed",
            )));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let size = data.len().min(MAX_WRITE);
        let capacity = if me.body.capacity() == 0 {
            me.body.reserve_capacity(size);
            match me.body.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(capacity))) => capacity,
                Poll::Ready(Some(Err(_))) | Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "XHTTP stream-one upload stopped",
                    )));
                }
            }
        } else {
            me.body.capacity()
        };
        if capacity == 0 {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let size = size.min(capacity);
        if me
            .body
            .send_data(Bytes::copy_from_slice(&data[..size]), false)
            .is_err()
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XHTTP stream-one upload failed",
            )));
        }
        Poll::Ready(Ok(size))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.as_mut().get_mut();
        if !me.shutdown {
            if me.body.send_data(Bytes::new(), true).is_err() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "XHTTP stream-one upload failed",
                )));
            }
            me.shutdown = true;
        }
        Poll::Ready(Ok(()))
    }
}

fn session_id() -> io::Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| io::Error::other("[xhttp] session generation failed"))?;
    let hex = hex::encode(bytes);
    Ok(format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..]))
}

fn request_uri(config: &XhttpConfig, session: &str, sequence: Option<u64>) -> io::Result<http::Uri> {
    let path = match sequence {
        Some(sequence) => format!("{}{session}/{sequence}", config.path),
        None => format!("{}{session}", config.path),
    };
    let target = if config.query.is_empty() { path } else { format!("{path}?{}", config.query) };
    http::Uri::from_str(&format!("https://{}{target}", config.authority))
        .map_err(|_| io::Error::other("[xhttp] invalid request target"))
}

fn referer(config: &XhttpConfig) -> io::Result<http::HeaderValue> {
    let separator = if config.query.is_empty() { "?" } else { "&" };
    let query = if config.query.is_empty() { String::new() } else { format!("?{}", config.query) };
    let padding = random_padding()?;
    let url = format!("https://{}{path}{query}{separator}x_padding={padding}", config.authority, path = config.path);
    http::HeaderValue::from_str(&url).map_err(|_| io::Error::other("[xhttp] invalid Referer"))
}

fn random_padding() -> io::Result<String> {
    let mut random = [0; 4];
    getrandom::fill(&mut random).map_err(|_| io::Error::other("[xhttp] padding generation failed"))?;
    let length = 100 + (u32::from_be_bytes(random) % 901) as usize;
    Ok("X".repeat(length))
}

fn random_range(min: usize, max: usize) -> io::Result<usize> {
    if min == max {
        return Ok(min);
    }
    let span = max.saturating_sub(min).saturating_add(1);
    let mut bytes = [0; 8];
    getrandom::fill(&mut bytes)
        .map_err(|_| io::Error::other("[xhttp] random value generation failed"))?;
    Ok(min + (u64::from_ne_bytes(bytes) % span as u64) as usize)
}

fn padding_value(config: &XhttpConfig) -> io::Result<String> {
    let length = random_range(config.extra.padding_bytes.0, config.extra.padding_bytes.1)?;
    Ok("X".repeat(length))
}

fn append_cookie(headers: &mut HeaderMap, name: &str, value: &str) -> io::Result<()> {
    let old = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let cookie = if old.is_empty() {
        format!("{name}={value}")
    } else {
        format!("{old}; {name}={value}")
    };
    let value =
        HeaderValue::from_str(&cookie).map_err(|_| io::Error::other("[xhttp] invalid Cookie"))?;
    headers.insert(header::COOKIE, value);
    Ok(())
}

fn append_query_pair(target: &mut String, key: &str, value: &str) {
    let encoded = url::form_urlencoded::Serializer::new(String::new())
        .append_pair(key, value)
        .finish();
    target.push(if target.contains('?') { '&' } else { '?' });
    target.push_str(&encoded);
}

fn build_stream_one_request(config: &XhttpConfig) -> io::Result<Request<()>> {
    let target = if config.query.is_empty() {
        config.path.clone()
    } else {
        format!("{}?{}", config.path, config.query)
    };
    let uri = Uri::from_str(&format!("https://{}{}", config.authority, target))
        .map_err(|_| io::Error::other("[xhttp] invalid request target"))?;
    let mut request = Request::builder()
        .version(Version::HTTP_2)
        .method(Method::POST)
        .uri(uri)
        .body(())
        .map_err(|_| io::Error::other("[xhttp] invalid request"))?;
    let padding = padding_value(config)?;
    let mut padding_header = if padding.is_empty() {
        None
    } else if !config.extra.padding_obfs_mode {
        let mut referer = format!("https://{}{}", config.authority, target);
        append_query_pair(&mut referer, &config.extra.padding_key, &padding);
        Some((
            header::REFERER.clone(),
            HeaderValue::from_str(&referer)
                .map_err(|_| io::Error::other("[xhttp] invalid Referer"))?,
        ))
    } else {
        match config.extra.padding_placement {
            XhttpPaddingPlacement::QueryInHeader => {
                let mut url = request.uri().to_string();
                append_query_pair(&mut url, &config.extra.padding_key, &padding);
                let value = HeaderValue::from_str(&url)
                    .map_err(|_| io::Error::other("[xhttp] invalid padding URL"))?;
                Some((config.extra.padding_header.clone(), value))
            }
            XhttpPaddingPlacement::Query => {
                let mut path_and_query = format!(
                    "{}{}",
                    request.uri().path(),
                    request
                        .uri()
                        .query()
                        .map(|query| format!("?{query}"))
                        .unwrap_or_default()
                );
                append_query_pair(&mut path_and_query, &config.extra.padding_key, &padding);
                let uri = Uri::from_str(&format!("https://{}{}", config.authority, path_and_query))
                    .map_err(|_| io::Error::other("[xhttp] invalid padded URI"))?;
                *request.uri_mut() = uri;
                None
            }
            XhttpPaddingPlacement::Header => Some((
                config.extra.padding_header.clone(),
                HeaderValue::from_str(&padding)
                    .map_err(|_| io::Error::other("[xhttp] invalid padding header"))?,
            )),
            XhttpPaddingPlacement::Cookie => None,
        }
    };

    let headers = request.headers_mut();
    for (name, value) in &config.extra.headers {
        headers.insert(name.clone(), value.clone());
    }
    if !config.extra.no_grpc_header {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/grpc"),
        );
    }
    if !padding.is_empty()
        && config.extra.padding_obfs_mode
        && config.extra.padding_placement == XhttpPaddingPlacement::Cookie
    {
        append_cookie(headers, &config.extra.padding_key, &padding)?;
    } else if let Some((name, value)) = padding_header.take() {
        headers.insert(name, value);
    }
    Ok(request)
}

fn checked_response(response: Response<h2::RecvStream>) -> io::Result<h2::RecvStream> {
    if response.status() != StatusCode::OK {
        return Err(io::Error::other(format!("[xhttp] server returned HTTP {}", response.status().as_u16())));
    }
    Ok(response.into_body())
}

async fn send_packet(client: &mut SendRequest<Bytes>, config: &XhttpConfig, session: &str, sequence: u64, packet: &[u8]) -> io::Result<()> {
    std::future::poll_fn(|cx| client.poll_ready(cx)).await.map_err(|_| io::Error::other("[xhttp] HTTP/2 connection closed"))?;
    let uri = request_uri(config, session, Some(sequence))?;
    let referer = referer(config)?;
    let request = Request::builder()
        .version(Version::HTTP_2)
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_LENGTH, packet.len())
        .header(header::REFERER, referer)
        .body(())
        .map_err(|_| io::Error::other("[xhttp] invalid upload request"))?;
    let (response, mut body) = client.send_request(request, false).map_err(|_| io::Error::other("[xhttp] POST request failed"))?;
    body.send_data(Bytes::copy_from_slice(packet), true).map_err(|_| io::Error::other("[xhttp] POST upload failed"))?;
    let response = response.await.map_err(|_| io::Error::other("[xhttp] POST response failed"))?;
    if response.status() != StatusCode::OK {
        return Err(io::Error::other(format!("[xhttp] server returned HTTP {}", response.status().as_u16())));
    }
    drain_small_response(response.into_body()).await
}

async fn send_packet_with_timeout(
    client: &mut SendRequest<Bytes>,
    config: &XhttpConfig,
    session: &str,
    sequence: u64,
    packet: &[u8],
    timeout: std::time::Duration,
) -> io::Result<()> {
    tokio::time::timeout(timeout, send_packet(client, config, session, sequence, packet))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "[xhttp] POST timed out"))?
}

async fn send_packet_or_cancel(
    client: &mut SendRequest<Bytes>,
    config: &XhttpConfig,
    session: &str,
    sequence: u64,
    packet: &[u8],
    cancel: &mut watch::Receiver<bool>,
) -> Option<io::Result<()>> {
    tokio::select! {
        biased;
        _ = cancel.changed() => None,
        result = send_packet_with_timeout(client, config, session, sequence, packet, UPLOAD_TIMEOUT) => Some(result),
    }
}

async fn drain_small_response(mut body: h2::RecvStream) -> io::Result<()> {
    let mut total = 0usize;
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|_| io::Error::other("[xhttp] POST response body failed"))?;
        total = total.saturating_add(chunk.len());
        if total > 64 * 1024 {
            return Err(io::Error::other("[xhttp] oversized POST response"));
        }
        body.flow_control().release_capacity(chunk.len()).map_err(|_| io::Error::other("[xhttp] POST response flow control failed"))?;
    }
    Ok(())
}

async fn upload_loop(
    mut client: SendRequest<Bytes>,
    mut receiver: mpsc::Receiver<UploadCommand>,
    connection: JoinHandle<()>,
    mut cancel: watch::Receiver<bool>,
    config: XhttpConfig,
    session: String,
    mut sequence: u64,
) {
    let mut pending = Vec::with_capacity(MAX_UPLOAD_PACKET);
    let mut deadline = None;
    'run: loop {
        let command = if let Some(at) = deadline {
            tokio::select! {
                biased;
                _ = cancel.changed() => break,
                _ = tokio::time::sleep_until(at) => None,
                command = receiver.recv() => command,
            }
        } else {
            tokio::select! {
                biased;
                _ = cancel.changed() => break,
                command = receiver.recv() => command,
            }
        };
        match command {
            Some(UploadCommand::Data(data)) => {
                if pending.is_empty() { deadline = Some(tokio::time::Instant::now() + BATCH_DELAY); }
                let mut rest = data;
                while !rest.is_empty() {
                    if pending.is_empty() {
                        deadline = Some(tokio::time::Instant::now() + BATCH_DELAY);
                    }
                    let size = rest.len().min(MAX_UPLOAD_PACKET - pending.len());
                    pending.extend_from_slice(&rest[..size]);
                    rest.advance(size);
                    if pending.len() == MAX_UPLOAD_PACKET {
                        if !matches!(send_packet_or_cancel(&mut client, &config, &session, sequence, &pending, &mut cancel).await, Some(Ok(()))) { break 'run; }
                        sequence = sequence.saturating_add(1);
                        pending.clear();
                        deadline = None;
                    }
                }
            }
            Some(UploadCommand::Flush(reply)) => {
                let result = if pending.is_empty() { Some(Ok(())) }
                    else { send_packet_or_cancel(&mut client, &config, &session, sequence, &pending, &mut cancel).await };
                let Some(result) = result else { break 'run; };
                let ok = result.is_ok();
                let _ = reply.send(result.map_err(|_| ()));
                if !ok { break; }
                if !pending.is_empty() { sequence = sequence.saturating_add(1); pending.clear(); }
                deadline = None;
            }
            None if deadline.is_some() => {
                if !pending.is_empty() {
                    if !matches!(send_packet_or_cancel(&mut client, &config, &session, sequence, &pending, &mut cancel).await, Some(Ok(()))) { break 'run; }
                    sequence = sequence.saturating_add(1);
                    pending.clear();
                }
                deadline = None;
            }
            None => break,
        }
    }
    connection.abort();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_one_request_uses_one_post_with_only_supported_extra_headers() {
        let mut config = XhttpConfig {
            authority: "front.example".into(),
            path: "/base/".into(),
            query: "token=ok".into(),
            stream_one: true,
            extra: Default::default(),
        };
        config.extra.padding_bytes = (0, 0);
        config
            .extra
            .headers
            .push(("x-test".parse().unwrap(), "value".parse().unwrap()));

        let request = build_stream_one_request(&config).unwrap();
        assert_eq!(request.method(), Method::POST);
        assert_eq!(request.uri().path(), "/base/");
        assert_eq!(request.uri().query(), Some("token=ok"));
        assert_eq!(request.headers()["x-test"], "value");
        assert_eq!(request.headers()[header::CONTENT_TYPE], "application/grpc");
        assert!(request.headers().get(header::CONTENT_LENGTH).is_none());
        assert!(request.headers().get(header::REFERER).is_none());
        assert!(!request.uri().path().contains("session"));
        assert!(!request.uri().path().ends_with("/0"));
    }

    #[test]
    fn stream_one_can_disable_grpc_header_without_changing_request_body_mode() {
        let mut config = XhttpConfig {
            authority: "front.example".into(),
            path: "/base/".into(),
            query: String::new(),
            stream_one: true,
            extra: Default::default(),
        };
        config.extra.padding_bytes = (0, 0);
        config.extra.no_grpc_header = true;

        let request = build_stream_one_request(&config).unwrap();
        assert!(request.headers().get(header::CONTENT_TYPE).is_none());
        assert!(request.headers().get(header::CONTENT_LENGTH).is_none());
    }

    #[tokio::test]
    async fn stalled_packet_post_times_out() {
        let (client_io, server_io) = tokio::io::duplex(128 * 1024);
        let (mut client, client_connection) = client::handshake(client_io).await.unwrap();
        let client_task = tokio::spawn(async move { let _ = client_connection.await; });
        let server_task = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            assert_eq!(request.method(), Method::GET);
            let response = Response::builder().status(StatusCode::OK).body(()).unwrap();
            let _downlink = respond.send_response(response, true).unwrap();

            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            assert_eq!(request.method(), Method::POST);
            let mut body = request.into_body();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                body.flow_control().release_capacity(chunk.len()).unwrap();
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let response = Response::builder().status(StatusCode::OK).body(()).unwrap();
            let _ = respond.send_response(response, true);
        });

        let request = Request::builder()
            .version(Version::HTTP_2)
            .method(Method::GET)
            .uri("https://front.example/base/session")
            .body(())
            .unwrap();
        std::future::poll_fn(|cx| client.poll_ready(cx)).await.unwrap();
        let (response, _) = client.send_request(request, true).unwrap();
        assert_eq!(response.await.unwrap().status(), StatusCode::OK);

        let config = XhttpConfig { authority: "front.example".into(), path: "/base/".into(), query: String::new(), stream_one: false, extra: Default::default() };
        let error = send_packet_with_timeout(
            &mut client,
            &config,
            "test-session",
            0,
            b"bounded packet",
            std::time::Duration::from_millis(25),
        ).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        client_task.abort();
        server_task.abort();
    }
}
