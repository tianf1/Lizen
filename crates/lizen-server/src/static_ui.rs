//! Single-binary SPA static asset hosting with optional `rust-embed` assets
//! and a hardened runtime `--ui-dir` override.

use std::path::{Path, PathBuf};

use axum::body::Body;
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use lizen_domain::{DomainError, DomainResult};

use crate::error::ApiError;

#[cfg(feature = "embed-ui")]
#[derive(rust_embed::RustEmbed)]
#[folder = "../../web/dist"]
struct EmbeddedAssets;

/// Static UI source selected at startup (`--ui-dir` overrides embedded assets).
#[derive(Debug, Clone)]
pub struct StaticUi {
    root: Option<PathBuf>,
}

impl StaticUi {
    /// Builds the static UI handler. A runtime directory is canonicalized once
    /// and must contain `index.html`.
    pub fn new(ui_dir: Option<PathBuf>) -> DomainResult<Self> {
        let root = match ui_dir {
            Some(path) => {
                let canonical = std::fs::canonicalize(&path).map_err(|error| {
                    DomainError::InvalidInput(format!("invalid --ui-dir: {error}"))
                })?;
                if !canonical.is_dir() || !canonical.join("index.html").is_file() {
                    return Err(DomainError::InvalidInput(
                        "--ui-dir must be a directory containing index.html".to_owned(),
                    ));
                }
                Some(canonical)
            }
            None => None,
        };
        Ok(Self { root })
    }

    /// Returns whether compiled-in embedded UI assets are available.
    #[must_use]
    pub fn embedded_available() -> bool {
        #[cfg(feature = "embed-ui")]
        {
            EmbeddedAssets::get("index.html").is_some()
        }
        #[cfg(not(feature = "embed-ui"))]
        {
            false
        }
    }

    /// Returns whether this instance has any usable UI source.
    #[must_use]
    pub fn is_available(&self) -> bool {
        self.root.is_some() || Self::embedded_available()
    }

    /// Serves a non-reserved static request or falls back to `index.html` for
    /// SPA routes.
    pub async fn serve(&self, request_path: &str, method: &Method) -> Response {
        if *method != Method::GET && *method != Method::HEAD {
            return ApiError::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "METHOD_NOT_ALLOWED",
                "method not allowed",
            )
            .into_response();
        }
        let Some(relative) = sanitize_relative_path(request_path) else {
            return ApiError::not_found("not found").into_response();
        };
        if let Some(root) = &self.root {
            self.serve_directory(root, &relative, *method == Method::HEAD)
                .await
        } else {
            Self::serve_embedded(&relative, *method == Method::HEAD)
        }
    }

    async fn serve_directory(&self, root: &Path, relative: &str, head_only: bool) -> Response {
        if let Some((bytes, content_type)) = read_confined_file(root, relative).await {
            return static_response(relative, bytes, &content_type, head_only);
        }
        if let Some((bytes, content_type)) = read_confined_file(root, "index.html").await {
            return static_response("index.html", bytes, &content_type, head_only);
        }
        ui_unavailable()
    }

    fn serve_embedded(relative: &str, head_only: bool) -> Response {
        #[cfg(feature = "embed-ui")]
        {
            if let Some(file) = EmbeddedAssets::get(relative) {
                return static_response(
                    relative,
                    file.data.into_owned(),
                    &guess_content_type(relative),
                    head_only,
                );
            }
            if let Some(file) = EmbeddedAssets::get("index.html") {
                return static_response(
                    "index.html",
                    file.data.into_owned(),
                    "text/html; charset=utf-8",
                    head_only,
                );
            }
            ui_unavailable()
        }
        #[cfg(not(feature = "embed-ui"))]
        {
            let _ = (relative, head_only);
            ui_unavailable()
        }
    }
}

async fn read_confined_file(root: &Path, relative: &str) -> Option<(Vec<u8>, String)> {
    let candidate = root.join(relative);
    let canonical = tokio::fs::canonicalize(&candidate).await.ok()?;
    if !canonical.starts_with(root) || !canonical.is_file() {
        return None;
    }
    let bytes = tokio::fs::read(&canonical).await.ok()?;
    Some((bytes, guess_content_type(relative)))
}

fn static_response(
    relative: &str,
    bytes: Vec<u8>,
    content_type: &str,
    head_only: bool,
) -> Response {
    let cache_control = if relative.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    let body = if head_only {
        Body::empty()
    } else {
        Body::from(bytes)
    };
    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(content_type)
            .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    response
}

fn guess_content_type(relative: &str) -> String {
    let extension = Path::new(relative)
        .extension()
        .and_then(std::ffi::OsStr::to_str);
    let textual = extension.is_some_and(|ext| {
        ext.eq_ignore_ascii_case("html")
            || ext.eq_ignore_ascii_case("css")
            || ext.eq_ignore_ascii_case("js")
    });
    let mut content_type = mime_guess::from_path(relative)
        .first_or_octet_stream()
        .essence_str()
        .to_owned();
    if textual {
        content_type.push_str("; charset=utf-8");
    }
    content_type
}

fn ui_unavailable() -> Response {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "UI_NOT_AVAILABLE",
        "static UI is not available",
    )
    .into_response()
}

/// Percent-decodes a request path for routing decisions, rejecting backslash
/// and NUL before and after decoding.
pub(crate) fn decode_request_path(request_path: &str) -> Option<String> {
    if request_path.contains('\\') || request_path.contains('\0') {
        return None;
    }
    let decoded = percent_decode(request_path)?;
    if decoded.contains('\\') || decoded.contains('\0') {
        return None;
    }
    Some(decoded)
}

fn sanitize_relative_path(request_path: &str) -> Option<String> {
    let decoded = decode_request_path(request_path)?;
    let trimmed = decoded.trim_start_matches('/');
    if trimmed.is_empty() {
        return Some("index.html".to_owned());
    }
    let mut segments = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return None;
        }
        segments.push(segment);
    }
    Some(segments.join("/"))
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0_usize;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = *bytes.get(index + 1)?;
            let low = *bytes.get(index + 2)?;
            let high = hex_value(high)?;
            let low = hex_value(low)?;
            out.push((high << 4) | low);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::sanitize_relative_path;

    #[test]
    fn rejects_traversal_and_normalizes_spa_paths() {
        assert_eq!(sanitize_relative_path("/").as_deref(), Some("index.html"));
        assert_eq!(
            sanitize_relative_path("/assets/main.js").as_deref(),
            Some("assets/main.js")
        );
        assert!(sanitize_relative_path("/../secret").is_none());
        assert!(sanitize_relative_path("/%2e%2e/secret").is_none());
        assert!(sanitize_relative_path("/assets/%2e%2e/secret").is_none());
        assert!(sanitize_relative_path("/assets\\secret").is_none());
        assert!(sanitize_relative_path("/%ZZ").is_none());
    }
}
