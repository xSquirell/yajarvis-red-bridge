use crate::{
    config::{Config, Upstream},
    protocol::{BoxIo, Target, VlessIo},
};
use reality_tls::{
    ClientConfig, ClientConnection, RootCertStore,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use std::{
    io,
    sync::{Arc, LazyLock},
};
use tokio::{io::AsyncWriteExt, net::TcpStream};

static ROOTS: LazyLock<Arc<RootCertStore>> = LazyLock::new(|| {
    Arc::new(RootCertStore::from_iter(
        webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
    ))
});

pub(crate) fn root_store() -> Arc<RootCertStore> {
    ROOTS.clone()
}

pub(crate) fn tls_config(config: &Config) -> Result<Arc<ClientConfig>, String> {
    tls_config_with_roots(config, root_store())
}

#[cfg(test)]
pub(crate) fn tls_config_with_extra_root(
    config: &Config,
    certificate: CertificateDer<'static>,
) -> Result<Arc<ClientConfig>, String> {
    let mut roots = (*root_store()).clone();
    roots.add(certificate).map_err(|_| "Не добавить локальный TLS корень VPN".to_string())?;
    tls_config_with_roots(config, Arc::new(roots))
}

fn tls_config_with_roots(config: &Config, roots: Arc<RootCertStore>) -> Result<Arc<ClientConfig>, String> {
    let provider = Arc::new(reality_tls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|_| "Не настроить TLS VPN")?;
    let mut tls = if config.insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Insecure(provider)))
            .with_no_client_auth()
    } else {
        builder
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    if config.websocket || (matches!(config.upstream, Upstream::Http { .. }) && config.tls) {
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    } else if config.xhttp.is_some() || config.grpc.is_some() {
        tls.alpn_protocols = vec![b"h2".to_vec()];
    }
    Ok(Arc::new(tls))
}

async fn connect_tls(
    socket: TcpStream,
    tls: Arc<ClientConfig>,
    server_name: &str,
    redact: &[&str],
) -> io::Result<crate::tls_io::TlsIo> {
    let name = ServerName::try_from(server_name.to_string())
        .map_err(|_| io::Error::other("[tls] invalid VPN SNI"))?;
    let conn = ClientConnection::new(tls, name)
        .map_err(|e| sanitize_err("tls", &io::Error::other(e), redact))?;
    let mut stream = crate::tls_io::TlsIo::new(Box::new(socket), conn);
    stream
        .handshake()
        .await
        .map_err(|e| sanitize_err("tls", &e, redact))?;
    Ok(stream)
}

pub(crate) fn sanitize_err(stage: &'static str, err: &io::Error, redact: &[&str]) -> io::Error {
    let mut msg = err.to_string();
    for secret in redact {
        if !secret.is_empty() {
            msg = msg.replace(secret, "<redacted>");
        }
    }
    let short: String = msg.chars().take(160).collect();
    io::Error::new(err.kind(), format!("[{stage}] {short}"))
}

pub(crate) async fn dial(
    config: &Config,
    tls: Arc<ClientConfig>,
    target: &Target,
) -> io::Result<BoxIo> {
    dial_command(config, tls, target, false).await
}

pub(crate) async fn dial_command(
    config: &Config,
    tls: Arc<ClientConfig>,
    target: &Target,
    udp: bool,
) -> io::Result<BoxIo> {
    if udp && !config.supports_udp() {
        return Err(io::Error::other(
            "[vpn] UDP is not supported for this upstream",
        ));
    }
    let host = config.host.as_str();
    let redact = config.redacted_secrets();
    // Resolve only the proxy/VPN server locally. Target domains travel inside the tunnel protocol.
    let socket = TcpStream::connect((host, config.port))
        .await
        .map_err(|e| sanitize_err("tcp", &e, &redact))?;
    socket
        .set_nodelay(true)
        .map_err(|e| sanitize_err("tcp", &e, &redact))?;
    match &config.upstream {
        Upstream::Socks5 { auth } => {
            return crate::proxy::connect_socks5(
                Box::new(socket),
                target,
                auth.as_ref(),
                &redact,
            )
            .await;
        }
        Upstream::Http { auth } => {
            let io: BoxIo = if config.tls {
                Box::new(connect_tls(socket, tls, &config.server_name, &redact).await?)
            } else {
                Box::new(socket)
            };
            return crate::proxy::connect_http(
                io,
                target,
                auth.as_ref(),
                config.tls,
                &redact,
            )
            .await;
        }
        Upstream::Vless => {}
    }
    if config.reality.is_some() || config.vision {
        let stage = if config.reality.is_some() { "reality_tls" } else { "tls" };
        let session = crate::reality::client(config)
            .map_err(|e| sanitize_err(stage, &io::Error::other(e), &redact))?;
        let mut stream = crate::tls_io::TlsIo::new(Box::new(socket), session);
        stream
            .handshake()
            .await
            .map_err(|e| sanitize_err(stage, &e, &redact))?;
        if let Some(uri) = &config.grpc {
            // The authenticated REALITY listener wraps the gRPC server.
            // Xray can leave ALPN unset here and speaks h2 by prior agreement.
            // Ordinary TLS below must explicitly negotiate h2.
            if stream.alpn_protocol().is_some_and(|p| p!=b"h2") {
                return Err(io::Error::other("[grpc] server did not negotiate HTTP/2"));
            }
            let header = target.vless_header(&config.uuid)?;
            return crate::grpc::connect(uri.clone(), header, Box::new(stream)).await;
        }
        let mut header = if udp && config.vision {
            // XUDP uses VLESS command Mux. Its first frame supplies the destination.
            let mut mux = vec![0];
            mux.extend(config.uuid);
            mux.extend([0, 3]);
            mux
        } else {
            target
                .vless_header_for(&config.uuid, udp)
                .map_err(|e| sanitize_err("vless", &e, &redact))?
        };
        if config.vision {
            // Addons protobuf: field 1 (flow), using the canonical wire flow for both TCP aliases.
            let flow = b"xtls-rprx-vision";
            let mut addon = vec![(flow.len() + 2) as u8, 10, flow.len() as u8];
            addon.extend(flow);
            header.splice(17..18, addon);
        }
        stream
            .write_all(&header)
            .await
            .map_err(|e| sanitize_err("vless", &e, &redact))?;
        stream
            .flush()
            .await
            .map_err(|e| sanitize_err("vless", &e, &redact))?;
        return if config.vision {
            Ok(Box::new(crate::vision::VisionIo::new(stream, config.uuid)))
        } else {
            Ok(Box::new(VlessIo::new(Box::new(stream))))
        };
    }
    let mut io: BoxIo = if config.tls {
        let stream = connect_tls(socket, tls, &config.server_name, &redact).await?;
        if let Some(uri) = &config.grpc {
            if stream.alpn_protocol() != Some(b"h2") {
                return Err(io::Error::other("[grpc] server did not negotiate HTTP/2"));
            }
            let header = target.vless_header(&config.uuid)?;
            return crate::grpc::connect(uri.clone(), header, Box::new(stream)).await;
        }
        if config.xhttp.is_some() && stream.alpn_protocol() != Some(b"h2") {
            return Err(io::Error::other("[xhttp] server did not negotiate HTTP/2"));
        }
        Box::new(stream)
    } else {
        Box::new(socket)
    };
    if config.xhttp.is_some() {
        return crate::xhttp::connect(config, target, io).await;
    }
    if config.websocket {
        io = Box::new(
            crate::websocket::connect(io, config)
                .await
                .map_err(|e| sanitize_err("ws", &e, &redact))?,
        );
    }
    let header = if udp {
        target.vless_header_for(&config.uuid, true)
    } else {
        target.vless_header(&config.uuid)
    }
    .map_err(|e| sanitize_err("vless", &e, &redact))?;
    io.write_all(&header)
        .await
        .map_err(|e| sanitize_err("vless", &e, &redact))?;
    io.flush()
        .await
        .map_err(|e| sanitize_err("vless", &e, &redact))?;
    // Do not await the VLESS response here: some servers send it only after the first payload.
    Ok(Box::new(VlessIo::new(io)))
}

#[derive(Debug)]
struct Insecure(Arc<CryptoProvider>);
impl ServerCertVerifier for Insecure {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, reality_tls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        signature: &reality_tls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, reality_tls::Error> {
        reality_tls::crypto::verify_tls12_signature(
            msg,
            cert,
            signature,
            &self.0.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        signature: &reality_tls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, reality_tls::Error> {
        reality_tls::crypto::verify_tls13_signature(
            msg,
            cert,
            signature,
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<reality_tls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
