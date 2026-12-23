//! Request extractors and network-origin helpers shared by Admin REST and Wire
//! gateway handlers.

use std::net::{IpAddr, SocketAddr};

use axum::extract::{FromRequest, FromRequestParts, Json, Path, Query, Request};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, Method, StatusCode};
use serde::de::DeserializeOwned;

use crate::config::ServerConfig;
use crate::error::ApiError;

/// JSON extractor that maps every rejection into the unified JSON error shape.
#[derive(Debug, Clone)]
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(request, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(rejection) => {
                if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
                    Err(ApiError::payload_too_large())
                } else {
                    Err(ApiError::bad_request(
                        "INVALID_JSON",
                        "malformed JSON request body",
                    ))
                }
            }
        }
    }
}

/// Query-string extractor with stable JSON validation errors.
#[derive(Debug, Clone)]
pub struct ApiQuery<T>(pub T);

impl<S, T> FromRequestParts<S> for ApiQuery<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Query::<T>::from_request_parts(parts, state)
            .await
            .map(|Query(value)| Self(value))
            .map_err(|_| ApiError::bad_request("INVALID_QUERY", "malformed query string"))
    }
}

/// Path-parameter extractor with stable JSON validation errors.
#[derive(Debug, Clone)]
pub struct ApiPath<T>(pub T);

impl<S, T> FromRequestParts<S> for ApiPath<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Send,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Path::<T>::from_request_parts(parts, state)
            .await
            .map(|Path(value)| Self(value))
            .map_err(|_| ApiError::bad_request("INVALID_PATH", "malformed path parameter"))
    }
}

/// Maximum characters retained in the audit-only `forwarded_for` snapshot.
const MAX_FORWARDED_FOR_SNAPSHOT_CHARS: usize = 256;

/// Authoritative network context for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClientNetworkInfo {
    /// Resolved client IP used for rate limits, blacklists and `audit_logs.ip`.
    pub client_ip: String,
    /// Direct TCP peer IP observed on the socket (never influenced by headers).
    pub peer_ip: String,
    /// Whether forwarding headers were accepted from a trusted proxy peer.
    pub via_trusted_proxy: bool,
    /// Sanitized audit snapshot of the raw `X-Forwarded-For` header(s).
    pub forwarded_for: Option<String>,
}

tokio::task_local! {
    static CURRENT_NETWORK: ClientNetworkInfo;
}

/// Runs `future` with the supplied network context available to audit writers.
pub(crate) async fn scope_request_network<F>(info: ClientNetworkInfo, future: F) -> F::Output
where
    F: std::future::Future,
{
    CURRENT_NETWORK.scope(info, future).await
}

/// Returns the current request's network context, if executing inside one.
pub(crate) fn current_request_network() -> Option<ClientNetworkInfo> {
    CURRENT_NETWORK.try_with(Clone::clone).ok()
}

fn is_trusted_proxy(config: &ServerConfig, ip: IpAddr) -> bool {
    config.trusted_proxies.iter().any(|cidr| cidr.contains(ip))
}

fn forwarded_for_snapshot(headers: &HeaderMap) -> Option<String> {
    let mut pieces = Vec::new();
    for value in headers.get_all("x-forwarded-for") {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        let cleaned: String = raw
            .chars()
            .filter(|character| !character.is_control())
            .collect();
        let trimmed = cleaned.trim();
        if !trimmed.is_empty() {
            pieces.push(trimmed.to_owned());
        }
    }
    let joined = pieces.join(", ");
    let trimmed = joined.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.chars().count() <= MAX_FORWARDED_FOR_SNAPSHOT_CHARS {
        return Some(trimmed.to_owned());
    }
    let tail: String = trimmed
        .chars()
        .rev()
        .take(MAX_FORWARDED_FOR_SNAPSHOT_CHARS)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    Some(format!("...{tail}"))
}

fn fail_closed_network(peer: IpAddr, forwarded_for: Option<String>) -> ClientNetworkInfo {
    let peer_ip = peer.to_string();
    ClientNetworkInfo {
        client_ip: peer_ip.clone(),
        peer_ip,
        via_trusted_proxy: false,
        forwarded_for,
    }
}

/// Resolves the authoritative client IP and forensic network context.
///
/// Fail-closed rules:
/// - forwarding headers are ignored unless `trust_proxy` is enabled and the
///   direct TCP peer is inside `trusted_proxies`;
/// - `X-Forwarded-For` is consumed from right to left, peeling trusted proxy
///   hops until the nearest untrusted client address is found;
/// - malformed, non-UTF-8 or conflicting forwarding headers fall back to the
///   direct TCP peer and never trust attacker-supplied left-hand entries.
pub(crate) fn extract_client_network(
    config: &ServerConfig,
    headers: &HeaderMap,
    peer: SocketAddr,
) -> ClientNetworkInfo {
    let peer_addr = peer.ip().to_canonical();
    let peer_ip = peer_addr.to_string();
    let forwarded_for = forwarded_for_snapshot(headers);

    if !config.trust_proxy || !is_trusted_proxy(config, peer_addr) {
        return fail_closed_network(peer_addr, forwarded_for);
    }

    let mut xff_present = false;
    let mut raw_xff_values: Vec<&str> = Vec::new();
    for value in headers.get_all("x-forwarded-for") {
        xff_present = true;
        let Ok(text) = value.to_str() else {
            return fail_closed_network(peer_addr, forwarded_for);
        };
        raw_xff_values.push(text);
    }
    let mut tokens: Vec<&str> = Vec::new();
    for raw in raw_xff_values {
        for token in raw.split(',') {
            let trimmed = token.trim();
            if !trimmed.is_empty() {
                tokens.push(trimmed);
            }
        }
    }

    if xff_present {
        if tokens.is_empty() {
            // A present-but-empty/whitespace-only XFF header is malformed:
            // fail closed instead of falling back to X-Real-IP.
            return fail_closed_network(peer_addr, forwarded_for);
        }
        let mut last_trusted: Option<IpAddr> = None;
        for token in tokens.iter().rev() {
            let Ok(parsed) = token.parse::<IpAddr>() else {
                return fail_closed_network(peer_addr, forwarded_for);
            };
            let canonical = parsed.to_canonical();
            if is_trusted_proxy(config, canonical) {
                last_trusted = Some(canonical);
            } else {
                return ClientNetworkInfo {
                    client_ip: canonical.to_string(),
                    peer_ip,
                    via_trusted_proxy: true,
                    forwarded_for,
                };
            }
        }
        if let Some(leftmost_trusted) = last_trusted {
            return ClientNetworkInfo {
                client_ip: leftmost_trusted.to_string(),
                peer_ip,
                via_trusted_proxy: true,
                forwarded_for,
            };
        }
    }

    let real_ip_values: Vec<&axum::http::HeaderValue> =
        headers.get_all("x-real-ip").iter().collect();
    match real_ip_values.as_slice() {
        [single] => match single
            .to_str()
            .ok()
            .map(str::trim)
            .and_then(|value| value.parse::<IpAddr>().ok())
        {
            Some(address) => ClientNetworkInfo {
                client_ip: address.to_canonical().to_string(),
                peer_ip,
                via_trusted_proxy: true,
                forwarded_for,
            },
            None => fail_closed_network(peer_addr, forwarded_for),
        },
        _ => fail_closed_network(peer_addr, forwarded_for),
    }
}

/// Thin compatibility wrapper returning only the resolved client IP.
pub(crate) fn client_ip(config: &ServerConfig, headers: &HeaderMap, peer: SocketAddr) -> String {
    extract_client_network(config, headers, peer).client_ip
}

/// Presents one credential extracted from either `Authorization: Bearer` or
/// the `lizen_admin_session` cookie.
#[derive(Debug, Clone)]
pub(crate) struct PresentedToken {
    pub token: String,
    pub from_cookie: bool,
}

/// Extracts an admin session token, preferring an explicit Bearer header over
/// the cookie so scripts can override browser cookies deliberately.
pub(crate) fn presented_session_token(headers: &HeaderMap) -> Option<PresentedToken> {
    if let Some(value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    {
        let mut parts = value.splitn(2, ' ');
        let scheme = parts.next().unwrap_or_default();
        let token = parts.next().unwrap_or_default().trim();
        if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
            return Some(PresentedToken {
                token: token.to_owned(),
                from_cookie: false,
            });
        }
    }
    for value in headers.get_all(header::COOKIE) {
        let Ok(cookie_header) = value.to_str() else {
            continue;
        };
        for pair in cookie_header.split(';') {
            let Some((name, raw_value)) = pair.split_once('=') else {
                continue;
            };
            if name.trim() == crate::auth::SESSION_COOKIE_NAME {
                let token = raw_value.trim();
                if !token.is_empty() {
                    return Some(PresentedToken {
                        token: token.to_owned(),
                        from_cookie: true,
                    });
                }
            }
        }
    }
    None
}

/// Returns whether a request method mutates state and therefore requires the
/// cookie-authenticated Origin check when an `Origin` header is present.
pub(crate) fn is_mutating_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PATCH | Method::PUT | Method::DELETE
    )
}

/// Validates a present `Origin` header against the request `Host` or configured
/// CORS allowlist. A missing `Origin` header is accepted (non-browser clients).
pub(crate) fn origin_allowed(headers: &HeaderMap, config: &ServerConfig) -> bool {
    let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|origin| !origin.is_empty())
    else {
        return true;
    };
    let normalized_origin = origin.trim_end_matches('/');
    if config.cors_origins.iter().any(|allowed| {
        allowed
            .trim_end_matches('/')
            .eq_ignore_ascii_case(normalized_origin)
    }) {
        return true;
    }
    let Some((scheme, rest)) = normalized_origin.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let Some(origin_authority) = rest.split('/').next() else {
        return false;
    };
    let Some(host_header) = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|host| !host.is_empty())
    else {
        return false;
    };
    let default_port = if scheme.eq_ignore_ascii_case("http") {
        Some(":80")
    } else if scheme.eq_ignore_ascii_case("https") {
        Some(":443")
    } else {
        None
    };
    let strip_port = |value: &str| -> String {
        default_port
            .and_then(|suffix| value.strip_suffix(suffix))
            .unwrap_or(value)
            .to_owned()
    };
    strip_port(origin_authority).eq_ignore_ascii_case(&strip_port(host_header))
}

#[cfg(test)]
mod tests {
    use super::{
        client_ip, current_request_network, extract_client_network, scope_request_network,
        ClientNetworkInfo,
    };
    use crate::config::{parse_trusted_proxies, ServerConfig};
    use axum::http::{HeaderMap, HeaderValue};
    use std::net::SocketAddr;

    fn config(trust_proxy: bool, cidrs: &str) -> ServerConfig {
        static NEXT_CONFIG_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let mut config = ServerConfig {
            database_url: format!(
                "sqlite://./extract-test-{}-{}.db",
                std::process::id(),
                NEXT_CONFIG_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ),
            trust_proxy,
            ..ServerConfig::default()
        };
        config.trusted_proxies = parse_trusted_proxies(cidrs).expect("test trusted proxies");
        config
    }

    fn peer(raw: &str) -> SocketAddr {
        raw.parse().expect("test peer address")
    }

    fn xff_headers(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(
                "x-forwarded-for",
                HeaderValue::from_str(value).expect("header value"),
            );
        }
        headers
    }

    #[test]
    fn trust_proxy_false_ignores_xff_and_x_real_ip() {
        let mut headers = xff_headers(&["203.0.113.77"]);
        headers.insert("x-real-ip", HeaderValue::from_static("203.0.113.88"));
        let info = extract_client_network(
            &config(false, "127.0.0.0/8"),
            &headers,
            peer("127.0.0.1:4000"),
        );
        assert_eq!(info.client_ip, "127.0.0.1");
        assert_eq!(info.peer_ip, "127.0.0.1");
        assert!(!info.via_trusted_proxy);
        assert_eq!(info.forwarded_for.as_deref(), Some("203.0.113.77"));
        assert_eq!(
            client_ip(
                &config(false, "127.0.0.0/8"),
                &headers,
                peer("127.0.0.1:4000")
            ),
            "127.0.0.1"
        );
    }

    #[test]
    fn untrusted_tcp_peer_fails_closed_even_when_trust_proxy_enabled() {
        let mut headers = xff_headers(&["203.0.113.77"]);
        headers.insert("x-real-ip", HeaderValue::from_static("203.0.113.88"));
        let info = extract_client_network(
            &config(true, "10.0.0.0/8"),
            &headers,
            peer("127.0.0.1:4000"),
        );
        assert_eq!(info.client_ip, "127.0.0.1");
        assert_eq!(info.peer_ip, "127.0.0.1");
        assert!(!info.via_trusted_proxy);
    }

    #[test]
    fn trusted_proxy_uses_rightmost_untrusted_xff_entry() {
        let headers = xff_headers(&["203.0.113.77, 198.51.100.9"]);
        let info = extract_client_network(
            &config(true, "127.0.0.0/8"),
            &headers,
            peer("127.0.0.1:4000"),
        );
        assert_eq!(info.client_ip, "198.51.100.9");
        assert_eq!(info.peer_ip, "127.0.0.1");
        assert!(info.via_trusted_proxy);
        assert_eq!(
            info.forwarded_for.as_deref(),
            Some("203.0.113.77, 198.51.100.9")
        );
    }

    #[test]
    fn multi_hop_trusted_chain_is_peeled_from_right_to_left() {
        let headers = xff_headers(&["203.0.113.77, 198.51.100.9, 10.0.1.5"]);
        let info = extract_client_network(
            &config(true, "127.0.0.1/32, 10.0.0.0/8"),
            &headers,
            peer("127.0.0.1:4000"),
        );
        assert_eq!(info.client_ip, "198.51.100.9");
        assert!(info.via_trusted_proxy);
    }

    #[test]
    fn multiple_xff_header_lines_are_combined_in_order() {
        let headers = xff_headers(&["203.0.113.77", "198.51.100.9"]);
        let info = extract_client_network(
            &config(true, "127.0.0.0/8"),
            &headers,
            peer("127.0.0.1:4000"),
        );
        assert_eq!(info.client_ip, "198.51.100.9");
        assert_eq!(
            info.forwarded_for.as_deref(),
            Some("203.0.113.77, 198.51.100.9")
        );
    }

    #[test]
    fn malformed_rightmost_xff_token_fails_closed_to_peer() {
        let mut headers = xff_headers(&["1.2.3.4, bogus"]);
        headers.insert("x-real-ip", HeaderValue::from_static("203.0.113.9"));
        let info = extract_client_network(
            &config(true, "127.0.0.0/8"),
            &headers,
            peer("127.0.0.1:4000"),
        );
        assert_eq!(info.client_ip, "127.0.0.1");
        assert_eq!(info.peer_ip, "127.0.0.1");
        assert!(!info.via_trusted_proxy);
    }

    #[test]
    fn all_trusted_xff_entries_return_leftmost_trusted_address() {
        let headers = xff_headers(&["127.0.0.2, 127.0.0.3, 127.0.0.4"]);
        let info = extract_client_network(
            &config(true, "127.0.0.0/8"),
            &headers,
            peer("127.0.0.1:4000"),
        );
        assert_eq!(info.client_ip, "127.0.0.2");
        assert!(info.via_trusted_proxy);
    }

    #[test]
    fn x_real_ip_requires_exactly_one_valid_header() {
        let mut single = HeaderMap::new();
        single.insert("x-real-ip", HeaderValue::from_static("203.0.113.12"));
        let info = extract_client_network(
            &config(true, "127.0.0.0/8"),
            &single,
            peer("127.0.0.1:4000"),
        );
        assert_eq!(info.client_ip, "203.0.113.12");
        assert!(info.via_trusted_proxy);

        let mut conflicting = HeaderMap::new();
        conflicting.append("x-real-ip", HeaderValue::from_static("203.0.113.10"));
        conflicting.append("x-real-ip", HeaderValue::from_static("203.0.113.11"));
        let info = extract_client_network(
            &config(true, "127.0.0.0/8"),
            &conflicting,
            peer("127.0.0.1:4000"),
        );
        assert_eq!(info.client_ip, "127.0.0.1");
        assert!(!info.via_trusted_proxy);

        let mut invalid = HeaderMap::new();
        invalid.insert("x-real-ip", HeaderValue::from_static("not-an-ip"));
        let info = extract_client_network(
            &config(true, "127.0.0.0/8"),
            &invalid,
            peer("127.0.0.1:4000"),
        );
        assert_eq!(info.client_ip, "127.0.0.1");
        assert!(!info.via_trusted_proxy);
    }

    #[test]
    fn ipv4_mapped_peer_is_canonicalized_before_allowlist_check() {
        let headers = xff_headers(&["198.51.100.9"]);
        let info = extract_client_network(
            &config(true, "127.0.0.0/8"),
            &headers,
            peer("[::ffff:127.0.0.1]:4000"),
        );
        assert_eq!(info.peer_ip, "127.0.0.1");
        assert_eq!(info.client_ip, "198.51.100.9");
        assert!(info.via_trusted_proxy);
    }

    #[test]
    fn non_utf8_xff_header_fails_closed() {
        let mut headers = HeaderMap::new();
        headers.append(
            "x-forwarded-for",
            HeaderValue::from_bytes(&[0xFF, 0xFE]).expect("obs-text header"),
        );
        let info = extract_client_network(
            &config(true, "127.0.0.0/8"),
            &headers,
            peer("127.0.0.1:4000"),
        );
        assert_eq!(info.client_ip, "127.0.0.1");
        assert!(!info.via_trusted_proxy);
    }

    #[test]
    fn empty_xff_header_fails_closed_without_x_real_ip_fallback() {
        let mut headers = xff_headers(&[" , "]);
        headers.insert("x-real-ip", HeaderValue::from_static("203.0.113.77"));
        let info = extract_client_network(
            &config(true, "127.0.0.0/8"),
            &headers,
            peer("127.0.0.1:4000"),
        );
        assert_eq!(info.client_ip, "127.0.0.1");
        assert_eq!(info.peer_ip, "127.0.0.1");
        assert!(!info.via_trusted_proxy);
    }

    #[test]
    fn oversized_xff_snapshot_keeps_rightmost_evidence_and_cleans_controls() {
        let padding = "A".repeat(2_000);
        let value = format!("{padding}, 198.51.100.9");
        let headers = xff_headers(&[value.as_str()]);
        let info = extract_client_network(
            &config(true, "127.0.0.0/8"),
            &headers,
            peer("127.0.0.1:4000"),
        );
        assert_eq!(info.client_ip, "198.51.100.9");
        let snapshot = info.forwarded_for.expect("snapshot");
        assert!(snapshot.starts_with("..."));
        assert!(snapshot.ends_with("198.51.100.9"));
        assert_eq!(snapshot.chars().count(), 256 + 3);

        let mut controls = HeaderMap::new();
        controls.insert(
            "x-forwarded-for",
            HeaderValue::from_bytes(b"203.0.113.1\t, 198.51.100.2").expect("HTAB header"),
        );
        let info = extract_client_network(
            &config(true, "127.0.0.0/8"),
            &controls,
            peer("127.0.0.1:4000"),
        );
        assert_eq!(
            info.forwarded_for.as_deref(),
            Some("203.0.113.1, 198.51.100.2")
        );
        assert_eq!(info.client_ip, "198.51.100.2");
    }

    #[tokio::test]
    async fn task_local_network_context_is_scoped() {
        assert!(current_request_network().is_none());
        let info = ClientNetworkInfo {
            client_ip: "198.51.100.9".to_owned(),
            peer_ip: "127.0.0.1".to_owned(),
            via_trusted_proxy: true,
            forwarded_for: Some("203.0.113.77, 198.51.100.9".to_owned()),
        };
        let observed =
            scope_request_network(info.clone(), async { current_request_network() }).await;
        assert_eq!(observed, Some(info));
        assert!(current_request_network().is_none());
    }
}
