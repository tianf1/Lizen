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

/// Resolves the client IP according to the `trust_proxy` policy.
///
/// When `trust_proxy` is false (the default), forwarding headers are ignored
/// completely and the TCP peer address is authoritative.
pub(crate) fn client_ip(config: &ServerConfig, headers: &HeaderMap, peer: SocketAddr) -> String {
    if !config.trust_proxy {
        return peer.ip().to_string();
    }
    if let Some(value) = headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
    {
        if let Some(first) = value
            .split(',')
            .map(str::trim)
            .find(|part| !part.is_empty())
        {
            if let Ok(ip) = first.parse::<IpAddr>() {
                return ip.to_string();
            }
        }
    }
    if let Some(value) = headers
        .get("x-real-ip")
        .and_then(|value| value.to_str().ok())
    {
        if let Ok(ip) = value.trim().parse::<IpAddr>() {
            return ip.to_string();
        }
    }
    peer.ip().to_string()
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
