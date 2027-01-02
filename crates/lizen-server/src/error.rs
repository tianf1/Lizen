//! Stable JSON error envelope shared by every Admin REST and HTTP gateway route.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use lizen_domain::{error_code, DomainError};
use serde::Serialize;

/// Failure response body: `{ "error": { "code": "...", "message": "..." } }`.
#[derive(Debug, Clone, Serialize)]
pub struct ErrorEnvelope {
    /// Structured error details.
    pub error: ErrorBody,
}

/// Stable machine-readable error payload.
#[derive(Debug, Clone, Serialize)]
pub struct ErrorBody {
    /// Stable uppercase error code.
    pub code: String,
    /// Safe human-readable message (never contains SQL or key material).
    pub message: String,
}

/// HTTP API error converted directly into the unified JSON error envelope.
#[derive(Debug, Clone)]
pub struct ApiError {
    /// HTTP status code.
    pub status: StatusCode,
    /// Stable machine-readable code.
    pub code: String,
    /// Safe message.
    pub message: String,
}

impl ApiError {
    /// Builds a new API error.
    #[must_use]
    pub fn new(status: StatusCode, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
        }
    }

    /// `400 Bad Request`.
    #[must_use]
    pub fn bad_request(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    /// `401 Unauthorized`.
    #[must_use]
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", message)
    }

    /// `403 Forbidden`.
    #[must_use]
    pub fn forbidden(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, code, message)
    }

    /// `404 Not Found`.
    #[must_use]
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "NOT_FOUND", message)
    }

    /// `413 Payload Too Large`.
    #[must_use]
    pub fn payload_too_large() -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "PAYLOAD_TOO_LARGE",
            "request body exceeds the allowed limit",
        )
    }

    /// `429 Too Many Requests`.
    #[must_use]
    pub fn rate_limited(message: impl Into<String>) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, "RATE_LIMITED", message)
    }

    /// `500 Internal Server Error` with a generic message.
    #[must_use]
    pub fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            "internal error",
        )
    }

    /// Maps a domain error into a stable HTTP error without leaking storage
    /// or cryptography internals.
    #[must_use]
    pub fn from_domain(error: &DomainError) -> Self {
        let status = match error {
            DomainError::NotFound { .. } => StatusCode::NOT_FOUND,
            DomainError::AlreadyExists { .. }
            | DomainError::LicenseKeyAlreadyRedeemed
            | DomainError::LicenseKeyNotRedeemable { .. }
            | DomainError::SessionRotationConflict
            | DomainError::ConcurrentModification { .. }
            | DomainError::InsufficientUsageQuota { .. }
            | DomainError::DeviceLimitReached { .. }
            | DomainError::RebindLimitExceeded { .. }
            | DomainError::ConcurrencyLimitReached { .. }
            | DomainError::ReplayDetected
            | DomainError::InvalidStatusTransition { .. }
            | DomainError::TwoFactorEnrollmentRequired => StatusCode::CONFLICT,
            DomainError::WorkspaceIsolationViolation
            | DomainError::AuthModeNotAllowed { .. }
            | DomainError::SubjectSuspended { .. }
            | DomainError::EntitlementInactive { .. }
            | DomainError::EntitlementExpired
            | DomainError::Blacklisted { .. }
            | DomainError::OfflineLeaseDisabled
            | DomainError::CloudFnDisabled
            | DomainError::CloudKvQuotaExceeded { .. }
            | DomainError::RiskBlocked { .. }
            | DomainError::RiskRuleLimitExceeded { .. } => StatusCode::FORBIDDEN,
            DomainError::CloudFnTimeout { .. } => StatusCode::REQUEST_TIMEOUT,
            DomainError::CloudFnMemoryLimitExceeded | DomainError::CloudFnRuntimeError(_) => {
                StatusCode::UNPROCESSABLE_ENTITY
            }
            DomainError::CloudFnPoolBusy => StatusCode::SERVICE_UNAVAILABLE,
            DomainError::InvalidCredentials
            | DomainError::TwoFactorRequired
            | DomainError::InvalidTwoFactorCode => StatusCode::UNAUTHORIZED,
            DomainError::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            DomainError::InvalidInput(_) => StatusCode::BAD_REQUEST,
            DomainError::Crypto(_) | DomainError::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let message = match error {
            DomainError::Crypto(_) | DomainError::Storage(_) => "internal error".to_owned(),
            other => other.to_string(),
        };
        Self::new(status, error_code(error), message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = ErrorEnvelope {
            error: ErrorBody {
                code: self.code,
                message: self.message,
            },
        };
        (self.status, Json(body)).into_response()
    }
}
