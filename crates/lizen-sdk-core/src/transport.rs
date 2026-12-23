#![forbid(unsafe_code)]

//! Synchronous HTTP/HTTPS and WebSocket/WSS transport with pure-Rust TLS and
//! real SPKI certificate pinning on top of full `WebPKI` validation.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs as _};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use lizen_proto::ct_eq_bytes;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError, RootCertStore,
    SignatureScheme, StreamOwned,
};
use tungstenite::protocol::WebSocketConfig;
use tungstenite::{Message as WsMessage, WebSocket};
use url::Url;

use crate::config::spki_sha256;
use crate::error::SdkError;

const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_WS_FRAME_BYTES: usize = 64 * 1024;

/// Parsed HTTP response status and body.
pub(crate) struct HttpResponse {
    pub(crate) status: u16,
    pub(crate) body: Vec<u8>,
}

/// Stream capable of carrying either plain TCP or rustls-protected traffic.
pub(crate) enum TransportStream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl std::fmt::Debug for TransportStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Plain(_) => f.write_str("TransportStream::Plain([REDACTED])"),
            Self::Tls(_) => f.write_str("TransportStream::Tls([REDACTED])"),
        }
    }
}

impl Read for TransportStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(buf),
            Self::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for TransportStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.write(buf),
            Self::Tls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

impl TransportStream {
    pub(crate) fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        match self {
            Self::Plain(stream) => stream.set_read_timeout(timeout),
            Self::Tls(stream) => stream.sock.set_read_timeout(timeout),
        }
    }

    pub(crate) fn set_write_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        match self {
            Self::Plain(stream) => stream.set_write_timeout(timeout),
            Self::Tls(stream) => stream.sock.set_write_timeout(timeout),
        }
    }
}

/// TLS verifier that first delegates complete `WebPKI` validation, then enforces
/// a leaf-or-intermediate SPKI SHA-256 pin match.
struct PinnedServerVerifier {
    inner: Arc<WebPkiServerVerifier>,
    pins: Vec<[u8; 32]>,
    mismatch: Arc<AtomicBool>,
}

impl std::fmt::Debug for PinnedServerVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinnedServerVerifier")
            .field("pin_count", &self.pins.len())
            .finish_non_exhaustive()
    }
}

impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let chain: Vec<&[u8]> = std::iter::once(end_entity.as_ref())
            .chain(intermediates.iter().map(AsRef::as_ref))
            .collect();
        if verify_spki_certificates(&chain, &self.pins).is_ok() {
            Ok(ServerCertVerified::assertion())
        } else {
            self.mismatch.store(true, Ordering::SeqCst);
            Err(TlsError::General("lizen SPKI pin mismatch".to_owned()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Synchronous transport bound to one validated client configuration.
pub(crate) struct Transport {
    base_url: Url,
    timeout: Duration,
    pins: Vec<[u8; 32]>,
    base_tls: Arc<ClientConfig>,
    webpki: Arc<WebPkiServerVerifier>,
    user_agent: String,
}

impl Transport {
    #[allow(deprecated)]
    fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
        Arc::new(rustls::crypto::ring::default_provider())
    }

    pub(crate) fn new(
        base_url: Url,
        timeout_ms: u64,
        pins: Vec<[u8; 32]>,
        user_agent: String,
    ) -> Result<Self, SdkError> {
        let provider = Self::crypto_provider();
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let webpki = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots.clone()),
            Arc::clone(&provider),
        )
        .build()
        .map_err(|error| SdkError::Internal(format!("failed to build TLS verifier: {error}")))?;
        let base_tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| SdkError::Internal(format!("TLS protocol setup failed: {error}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            base_url,
            timeout: Duration::from_millis(timeout_ms),
            pins,
            base_tls: Arc::new(base_tls),
            webpki,
            user_agent,
        })
    }

    /// Sends one encrypted request envelope to `POST {base_url}/v1/rpc`.
    pub(crate) fn post_rpc(&self, body: &[u8]) -> Result<Vec<u8>, SdkError> {
        let url = build_rpc_url(&self.base_url);

        let request_path = match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_owned(),
        };
        let authority = url.authority();
        let mut request = Vec::with_capacity(256 + body.len());
        request.extend_from_slice(
            format!(
                "POST {request_path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {}\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                self.user_agent,
                body.len()
            )
            .as_bytes(),
        );
        request.extend_from_slice(body);

        let deadline = Instant::now() + self.timeout;
        let (mut stream, mismatch) = self.connect_stream(&url)?;
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| SdkError::Network("HTTP request timed out".to_owned()))?;
        stream
            .set_write_timeout(Some(remaining))
            .map_err(|error| SdkError::Network(format!("set HTTP write timeout: {error}")))?;
        let write_result = stream.write_all(&request).and_then(|()| stream.flush());
        if let Err(error) = write_result {
            return Err(if mismatch.load(Ordering::SeqCst) {
                SdkError::TlsPinMismatch
            } else {
                SdkError::Network(format!("HTTP write failed: {error}"))
            });
        }
        let mut response_bytes = Vec::new();
        let mut buffer = [0u8; 8 * 1024];
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|remaining| !remaining.is_zero())
                .ok_or_else(|| SdkError::Network("HTTP response timed out".to_owned()))?;
            stream
                .set_read_timeout(Some(remaining))
                .map_err(|error| SdkError::Network(format!("set HTTP read timeout: {error}")))?;
            match stream.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    if response_bytes.len().saturating_add(count) > MAX_HTTP_RESPONSE_BYTES {
                        return Err(SdkError::Network(
                            "HTTP response exceeds size limit".to_owned(),
                        ));
                    }
                    response_bytes.extend_from_slice(buffer.get(..count).unwrap_or(&[]));
                }
                Err(error) => {
                    return Err(if mismatch.load(Ordering::SeqCst) {
                        SdkError::TlsPinMismatch
                    } else {
                        SdkError::Network(format!("HTTP read failed: {error}"))
                    });
                }
            }
        }
        let response = parse_http_response(&response_bytes)?;
        if response.status != 200 {
            let preview = String::from_utf8_lossy(
                response
                    .body
                    .get(..response.body.len().min(200))
                    .unwrap_or(&[]),
            );
            return Err(SdkError::Network(format!(
                "unexpected HTTP status {}: {preview}",
                response.status
            )));
        }
        Ok(response.body)
    }

    /// Opens a synchronous WebSocket connection using a one-time ticket.
    ///
    /// Returns the socket and a cloned TCP handle that can be shut down to wake
    /// a blocked reader during `ws_disconnect`.
    pub(crate) fn connect_websocket<F>(
        &self,
        ticket: &str,
        on_tcp: F,
    ) -> Result<(WebSocket<TransportStream>, TcpStream), SdkError>
    where
        F: FnOnce(TcpStream) -> Result<(), SdkError>,
    {
        if ticket.is_empty() || ticket.len() > 512 {
            return Err(SdkError::InvalidArgument(
                "invalid WebSocket ticket".to_owned(),
            ));
        }
        let url = build_websocket_url(&self.base_url, ticket)?;

        let host = url
            .host_str()
            .ok_or_else(|| SdkError::Config("WebSocket URL missing host".to_owned()))?
            .to_owned();
        let port = url
            .port_or_known_default()
            .ok_or_else(|| SdkError::Config("WebSocket URL missing port".to_owned()))?;
        let tcp = self.connect_tcp(&host, port)?;
        let shutdown = tcp
            .try_clone()
            .map_err(|error| SdkError::Network(format!("TCP clone failed: {error}")))?;
        let cancel_handle = shutdown
            .try_clone()
            .map_err(|error| SdkError::Network(format!("TCP cancel clone failed: {error}")))?;
        on_tcp(cancel_handle)?;

        let (stream, mismatch) = if url.scheme() == "wss" {
            self.tls_handshake(tcp, &host)?
        } else {
            (TransportStream::Plain(tcp), None)
        };
        let config = WebSocketConfig::default()
            .read_buffer_size(8 * 1024)
            .write_buffer_size(8 * 1024)
            .max_message_size(Some(MAX_WS_FRAME_BYTES))
            .max_frame_size(Some(MAX_WS_FRAME_BYTES));
        let handshake = tungstenite::client::client_with_config(url.as_str(), stream, Some(config));
        match handshake {
            Ok((socket, _response)) => {
                socket.get_ref().set_read_timeout(None).map_err(|error| {
                    SdkError::Network(format!("WS timeout reset failed: {error}"))
                })?;
                Ok((socket, shutdown))
            }
            Err(error) => Err(
                if mismatch.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                    SdkError::TlsPinMismatch
                } else {
                    SdkError::Network(format!("WebSocket handshake failed: {error}"))
                },
            ),
        }
    }

    fn connect_tcp(&self, host: &str, port: u16) -> Result<TcpStream, SdkError> {
        let deadline = Instant::now() + self.timeout;
        let addresses = resolve_host_bounded(host, port, deadline)?;
        if addresses.is_empty() {
            return Err(SdkError::Network(
                "DNS resolution returned no addresses".to_owned(),
            ));
        }
        let mut last_error = None;
        for address in addresses {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if remaining.is_zero() {
                break;
            }
            match TcpStream::connect_timeout(&address, remaining) {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    stream
                        .set_read_timeout(Some(self.timeout))
                        .map_err(|error| SdkError::Network(format!("set read timeout: {error}")))?;
                    stream
                        .set_write_timeout(Some(self.timeout))
                        .map_err(|error| {
                            SdkError::Network(format!("set write timeout: {error}"))
                        })?;
                    return Ok(stream);
                }
                Err(error) => last_error = Some(error),
            }
        }
        let detail = last_error.map_or_else(
            || "connection timeout".to_owned(),
            |error| error.to_string(),
        );
        Err(SdkError::Network(format!("TCP connect failed: {detail}")))
    }

    fn connect_stream(&self, url: &Url) -> Result<(TransportStream, Arc<AtomicBool>), SdkError> {
        let host = url
            .host_str()
            .ok_or_else(|| SdkError::Config("URL missing host".to_owned()))?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| SdkError::Config("URL missing port".to_owned()))?;
        let tcp = self.connect_tcp(host, port)?;
        if url.scheme() == "https" {
            let (stream, flag) = self.tls_handshake(tcp, host)?;
            Ok((
                stream,
                flag.unwrap_or_else(|| Arc::new(AtomicBool::new(false))),
            ))
        } else {
            Ok((
                TransportStream::Plain(tcp),
                Arc::new(AtomicBool::new(false)),
            ))
        }
    }

    fn tls_handshake(
        &self,
        tcp: TcpStream,
        host: &str,
    ) -> Result<(TransportStream, Option<Arc<AtomicBool>>), SdkError> {
        let mut config = (*self.base_tls).clone();
        let mismatch = if self.pins.is_empty() {
            None
        } else {
            let flag = Arc::new(AtomicBool::new(false));
            config
                .dangerous()
                .set_certificate_verifier(Arc::new(PinnedServerVerifier {
                    inner: Arc::clone(&self.webpki),
                    pins: self.pins.clone(),
                    mismatch: Arc::clone(&flag),
                }));
            Some(flag)
        };
        let host_name = host.trim_start_matches('[').trim_end_matches(']');
        let server_name = ServerName::try_from(host_name.to_owned())
            .map_err(|error| SdkError::Config(format!("invalid TLS server name: {error}")))?;
        let connection = ClientConnection::new(Arc::new(config), server_name)
            .map_err(|error| SdkError::Internal(format!("TLS client init failed: {error}")))?;
        let StreamOwned { mut conn, mut sock } = StreamOwned::new(connection, tcp);
        if let Err(error) = conn.complete_io(&mut sock) {
            return Err(
                if mismatch
                    .as_ref()
                    .is_some_and(|flag| flag.load(Ordering::SeqCst))
                {
                    SdkError::TlsPinMismatch
                } else {
                    SdkError::Network(format!("TLS handshake failed: {error}"))
                },
            );
        }
        Ok((
            TransportStream::Tls(Box::new(StreamOwned { conn, sock })),
            mismatch,
        ))
    }
}

fn join_endpoint_path(base_path: &str, suffix: &str) -> String {
    let base = base_path.trim_end_matches('/');
    if base.is_empty() {
        format!("/{suffix}")
    } else {
        format!("{base}/{suffix}")
    }
}

fn build_rpc_url(base_url: &Url) -> Url {
    let mut url = base_url.clone();
    let endpoint_path = join_endpoint_path(url.path(), "v1/rpc");
    url.set_path(&endpoint_path);
    url.set_query(None);
    url.set_fragment(None);
    url
}

fn build_websocket_url(base_url: &Url, ticket: &str) -> Result<Url, SdkError> {
    let mut url = base_url.clone();
    let ws_scheme = if url.scheme() == "https" { "wss" } else { "ws" };
    url.set_scheme(ws_scheme)
        .map_err(|()| SdkError::Internal("failed to derive WebSocket scheme".to_owned()))?;
    let endpoint_path = join_endpoint_path(url.path(), "v1/ws");
    url.set_path(&endpoint_path);
    url.set_query(None);
    url.set_fragment(None);
    url.query_pairs_mut().append_pair("ticket", ticket);
    Ok(url)
}

fn resolve_host_bounded(
    host: &str,
    port: u16,
    deadline: Instant,
) -> Result<Vec<SocketAddr>, SdkError> {
    let bare_host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare_host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| SdkError::Network("DNS resolution timed out".to_owned()))?;
    let (tx, rx) = mpsc::sync_channel(1);
    let host_owned = host.to_owned();
    thread::Builder::new()
        .name("lizen-sdk-dns".to_owned())
        .spawn(move || {
            let result = (host_owned.as_str(), port)
                .to_socket_addrs()
                .map(Iterator::collect::<Vec<_>>);
            let _ = tx.send(result);
        })
        .map_err(|error| SdkError::Network(format!("DNS worker spawn failed: {error}")))?;
    match rx.recv_timeout(remaining) {
        Ok(Ok(addresses)) => Ok(addresses),
        Ok(Err(error)) => Err(SdkError::Network(format!("DNS resolution failed: {error}"))),
        Err(_) => Err(SdkError::Network("DNS resolution timed out".to_owned())),
    }
}

fn parse_http_response(bytes: &[u8]) -> Result<HttpResponse, SdkError> {
    let header_end = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| SdkError::Network("HTTP response missing header terminator".to_owned()))?;
    let header = std::str::from_utf8(bytes.get(..header_end).unwrap_or(&[]))
        .map_err(|_| SdkError::Network("HTTP headers are not UTF-8".to_owned()))?;
    let mut lines = header.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| SdkError::Network("HTTP response missing status line".to_owned()))?;
    let mut status_parts = status_line.split_whitespace();
    let version = status_parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(SdkError::Network(format!(
            "unsupported HTTP version: {version}"
        )));
    }
    let status = status_parts
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| SdkError::Network("invalid HTTP status code".to_owned()))?;
    let mut content_length = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let lower = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if lower == "content-length" {
            content_length = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| SdkError::Network("invalid Content-Length".to_owned()))?,
            );
        } else if lower == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked") {
            chunked = true;
        }
    }
    let body_start = header_end + 4;
    let raw_body = bytes.get(body_start..).unwrap_or(&[]);
    let body = if chunked {
        decode_chunked(raw_body)?
    } else if let Some(length) = content_length {
        if raw_body.len() < length {
            return Err(SdkError::Network("truncated HTTP response body".to_owned()));
        }
        raw_body.get(..length).unwrap_or(&[]).to_vec()
    } else {
        raw_body.to_vec()
    };
    Ok(HttpResponse { status, body })
}

fn decode_chunked(mut input: &[u8]) -> Result<Vec<u8>, SdkError> {
    let mut output = Vec::new();
    loop {
        let line_end = input
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or_else(|| SdkError::Network("malformed chunked response".to_owned()))?;
        let line = input.get(..line_end).unwrap_or(&[]);
        let size_text = std::str::from_utf8(line)
            .map_err(|_| SdkError::Network("non-ASCII chunk size".to_owned()))?
            .split(';')
            .next()
            .unwrap_or_default()
            .trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| SdkError::Network("invalid chunk size".to_owned()))?;
        input = input.get(line_end + 2..).unwrap_or(&[]);
        if size == 0 {
            return Ok(output);
        }
        if output.len().saturating_add(size) > MAX_HTTP_RESPONSE_BYTES {
            return Err(SdkError::Network("chunked response too large".to_owned()));
        }
        let chunk = input
            .get(..size)
            .ok_or_else(|| SdkError::Network("truncated chunk data".to_owned()))?;
        output.extend_from_slice(chunk);
        input = input.get(size..).unwrap_or(&[]);
        if input.get(..2) != Some(b"\r\n") {
            return Err(SdkError::Network("malformed chunk terminator".to_owned()));
        }
        input = input.get(2..).unwrap_or(&[]);
    }
}

/// Extracts the exact DER-encoded `SubjectPublicKeyInfo` from a certificate.
pub(crate) fn extract_spki_der(cert_der: &[u8]) -> Result<&[u8], SdkError> {
    let (tag, cert_content, cert_end) = read_der_tlv(cert_der, 0)?;
    if tag != 0x30 || cert_end != cert_der.len() {
        return Err(SdkError::CryptoVerify(
            "invalid X.509 certificate outer sequence".to_owned(),
        ));
    }
    let (tag, tbs_content, _tbs_end) = read_der_tlv(cert_content, 0)?;
    if tag != 0x30 {
        return Err(SdkError::CryptoVerify(
            "invalid X.509 tbsCertificate".to_owned(),
        ));
    }
    let mut cursor = 0usize;
    let (first_tag, _first_value, first_end) = read_der_tlv(tbs_content, cursor)?;
    if first_tag == 0xA0 {
        cursor = first_end;
    }
    for expected in [0x02_u8, 0x30, 0x30, 0x30, 0x30] {
        let (tag, _value, next) = read_der_tlv(tbs_content, cursor)?;
        if tag != expected {
            return Err(SdkError::CryptoVerify(
                "unexpected X.509 tbsCertificate field".to_owned(),
            ));
        }
        cursor = next;
    }
    let spki_start = cursor;
    let (tag, _spki_content, spki_end) = read_der_tlv(tbs_content, cursor)?;
    if tag != 0x30 || spki_end <= spki_start {
        return Err(SdkError::CryptoVerify(
            "invalid X.509 subjectPublicKeyInfo".to_owned(),
        ));
    }
    tbs_content
        .get(spki_start..spki_end)
        .ok_or_else(|| SdkError::CryptoVerify("SPKI range out of bounds".to_owned()))
}

fn read_der_tlv(data: &[u8], offset: usize) -> Result<(u8, &[u8], usize), SdkError> {
    let tag = *data
        .get(offset)
        .ok_or_else(|| SdkError::CryptoVerify("truncated DER tag".to_owned()))?;
    let first_len = *data
        .get(offset + 1)
        .ok_or_else(|| SdkError::CryptoVerify("truncated DER length".to_owned()))?;
    let (length, header_len) = if first_len & 0x80 == 0 {
        (usize::from(first_len), 2usize)
    } else {
        let count = usize::from(first_len & 0x7f);
        if count == 0 || count > 4 {
            return Err(SdkError::CryptoVerify(
                "unsupported DER length encoding".to_owned(),
            ));
        }
        let mut length = 0usize;
        for index in 0..count {
            let byte = *data
                .get(offset + 2 + index)
                .ok_or_else(|| SdkError::CryptoVerify("truncated DER long length".to_owned()))?;
            length = length
                .checked_shl(8)
                .and_then(|value| value.checked_add(usize::from(byte)))
                .ok_or_else(|| SdkError::CryptoVerify("DER length overflow".to_owned()))?;
        }
        (length, 2 + count)
    };
    let content_start = offset
        .checked_add(header_len)
        .ok_or_else(|| SdkError::CryptoVerify("DER offset overflow".to_owned()))?;
    let content_end = content_start
        .checked_add(length)
        .ok_or_else(|| SdkError::CryptoVerify("DER length overflow".to_owned()))?;
    let content = data
        .get(content_start..content_end)
        .ok_or_else(|| SdkError::CryptoVerify("truncated DER value".to_owned()))?;
    Ok((tag, content, content_end))
}

/// Returns success only when at least one certificate's SPKI digest matches a pin.
pub(crate) fn verify_spki_certificates(
    certificates: &[&[u8]],
    pins: &[[u8; 32]],
) -> Result<(), SdkError> {
    if pins.is_empty() {
        return Ok(());
    }
    for certificate in certificates {
        let Ok(spki) = extract_spki_der(certificate) else {
            continue;
        };
        let digest = spki_sha256(spki);
        if pins.iter().any(|pin| ct_eq_bytes(&digest, pin)) {
            return Ok(());
        }
    }
    Err(SdkError::TlsPinMismatch)
}

/// Reads one text push frame from a connected WebSocket.
pub(crate) fn read_ws_text(
    socket: &mut WebSocket<TransportStream>,
) -> Result<Option<String>, SdkError> {
    loop {
        match socket.read() {
            Ok(WsMessage::Text(text)) => {
                if text.len() > MAX_WS_FRAME_BYTES {
                    return Err(SdkError::Network("WebSocket frame too large".to_owned()));
                }
                return Ok(Some(text.as_str().to_owned()));
            }
            Ok(WsMessage::Binary(bytes)) => {
                if bytes.len() > MAX_WS_FRAME_BYTES {
                    return Err(SdkError::Network("WebSocket frame too large".to_owned()));
                }
                let text = String::from_utf8(bytes.to_vec())
                    .map_err(|_| SdkError::CryptoVerify("non-UTF-8 WS push frame".to_owned()))?;
                return Ok(Some(text));
            }
            Ok(WsMessage::Ping(payload)) => {
                socket
                    .send(WsMessage::Pong(payload))
                    .map_err(|error| SdkError::Network(format!("WS pong failed: {error}")))?;
            }
            Ok(WsMessage::Pong(_) | WsMessage::Frame(_)) => {}
            Ok(WsMessage::Close(_)) => return Ok(None),
            Err(tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed) => {
                return Ok(None);
            }
            Err(error) => {
                return Err(SdkError::Network(format!("WebSocket read failed: {error}")));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if let Ok(short) = u8::try_from(content.len()) {
            if short < 128 {
                out.push(short);
            } else {
                out.push(0x81);
                out.push(short);
            }
        } else {
            let length = u16::try_from(content.len()).unwrap_or(u16::MAX);
            out.push(0x82);
            out.push(u8::try_from(length >> 8).unwrap_or(0xff));
            out.push(u8::try_from(length & 0xff).unwrap_or(0xff));
        }
        out.extend_from_slice(content);
        out
    }

    fn certificate_fixture() -> (Vec<u8>, Vec<u8>) {
        let spki = der(
            0x30,
            &[
                der(0x30, &[0x06, 0x03, 0x2a, 0x03, 0x04]).as_slice(),
                &der(0x03, &[0, 0xaa, 0xbb]),
            ]
            .concat(),
        );
        let version = der(0xA0, &der(0x02, &[2]));
        let serial = der(0x02, &[1, 2, 3]);
        let algorithm = der(0x30, &[0x06, 0x03, 0x2a, 0x03, 0x04]);
        let issuer = der(0x30, &[]);
        let validity = der(
            0x30,
            &[der(0x30, &[]).as_slice(), der(0x30, &[]).as_slice()].concat(),
        );
        let subject = der(0x30, &[]);
        let tbs_content = [
            version,
            serial,
            algorithm.clone(),
            issuer,
            validity,
            subject,
            spki.clone(),
        ]
        .concat();
        let tbs = der(0x30, &tbs_content);
        let signature = der(0x03, &[0, 1, 2, 3]);
        let cert = der(0x30, &[tbs, algorithm, signature].concat());
        (cert, spki)
    }

    #[test]
    fn extracts_exact_spki_der_from_certificate() {
        let (cert, spki) = certificate_fixture();
        assert_eq!(extract_spki_der(&cert).expect("spki"), spki.as_slice());
        assert!(extract_spki_der(&[0x30, 0x01]).is_err());
    }

    #[test]
    fn tls_spki_primary_pin_matches() {
        let (cert, spki) = certificate_fixture();
        let digest = spki_sha256(&spki);
        assert!(verify_spki_certificates(&[cert.as_slice()], &[digest]).is_ok());
    }

    #[test]
    fn tls_spki_backup_pin_matches() {
        let (cert, spki) = certificate_fixture();
        let digest = spki_sha256(&spki);
        assert!(verify_spki_certificates(&[cert.as_slice()], &[[0x55; 32], digest]).is_ok());
    }

    #[test]
    fn tls_spki_wrong_pin_returns_mismatch() {
        let (cert, _spki) = certificate_fixture();
        let error = verify_spki_certificates(&[cert.as_slice()], &[[0x99; 32]])
            .expect_err("wrong pin must fail");
        assert!(matches!(error, SdkError::TlsPinMismatch));
    }

    #[test]
    fn tls_spki_matches_intermediate_chain_certificate() {
        let (leaf, _spki) = certificate_fixture();
        let (intermediate, intermediate_spki) = certificate_fixture();
        let digest = spki_sha256(&intermediate_spki);
        assert!(
            verify_spki_certificates(&[leaf.as_slice(), intermediate.as_slice()], &[digest])
                .is_ok()
        );
    }

    #[test]
    fn rpc_and_ws_urls_preserve_base_path_and_encode_ticket() {
        let base = Url::parse("https://example.com/license").expect("https base url");
        let rpc = build_rpc_url(&base);
        assert_eq!(rpc.scheme(), "https");
        assert_eq!(rpc.path(), "/license/v1/rpc");
        assert_eq!(rpc.query(), None);

        let ticket = "ticket+/ =&";
        let ws = build_websocket_url(&base, ticket).expect("ws url");
        assert_eq!(ws.scheme(), "wss");
        assert_eq!(ws.path(), "/license/v1/ws");
        assert_eq!(ws.fragment(), None);
        assert_eq!(ws.query(), Some("ticket=ticket%2B%2F+%3D%26"));
        let pairs: Vec<(String, String)> = ws.query_pairs().into_owned().collect();
        assert_eq!(pairs, vec![("ticket".to_owned(), ticket.to_owned())]);

        let root = Url::parse("http://127.0.0.1:8080/").expect("http base url");
        assert_eq!(build_rpc_url(&root).path(), "/v1/rpc");
        let root_ws = build_websocket_url(&root, "abc").expect("root ws url");
        assert_eq!(root_ws.scheme(), "ws");
        assert_eq!(root_ws.path(), "/v1/ws");
        assert_eq!(root_ws.query(), Some("ticket=abc"));
    }
}
