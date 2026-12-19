//! Error types shared across subsystem boundaries.
//!
//! Each variant maps to exactly one client-visible status code, so handlers
//! never translate error strings by hand. Internal details live in `detail`
//! (already truncated at the source) or in the `#[source]` chain.

use crate::blobs::BlobError;
use crate::crypto::CryptoError;
use crate::store::StoreError;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

/// Request-level failure on a client-facing endpoint (`/v1/*`).
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("invalid proxy api key")]
    InvalidKey,
    #[error("request body too large")]
    BodyTooLarge,
    #[error("request body could not be read")]
    BodyRead,
    #[error("invalid JSON body")]
    InvalidJson(#[source] serde_json::Error),
    #[error("missing required parameter: '{param}'")]
    MissingParam { param: &'static str },
    #[error("parameter '{param}' is empty")]
    EmptyParam { param: &'static str },
    #[error("'input' has no convertible content")]
    NoContent,
    #[error("request encoding failed")]
    Encode(#[source] serde_json::Error),
    #[error("conversation history lookup failed")]
    History(#[source] crate::responses::history::HistoryError),
    #[error("image blob store failed")]
    Blobs(#[source] BlobError),
    #[error("upstream response could not be decoded")]
    UpstreamBody,
}

impl ApiError {
    pub fn status(&self) -> StatusCode {
        match self {
            Self::InvalidKey => StatusCode::UNAUTHORIZED,
            Self::BodyTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::BodyRead | Self::UpstreamBody => StatusCode::BAD_GATEWAY,
            Self::InvalidJson(_)
            | Self::MissingParam { .. }
            | Self::EmptyParam { .. }
            | Self::NoContent => StatusCode::BAD_REQUEST,
            Self::Encode(_) | Self::History(_) | Self::Blobs(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        crate::http::json_error(self.status(), &self.to_string())
    }
}

/// Failure of the forwarding loop. The caller turns it into an HTTP response;
/// the status is the one the client should see, `detail` is log-friendly.
#[derive(Debug, thiserror::Error)]
pub enum ForwardError {
    #[error("no upstream slot is available (all exhausted / invalid / cooling)")]
    NoSlot,
    #[error("upstream request failed")]
    Transport { detail: Box<str> },
    #[error("upstream timed out")]
    Timeout,
    #[error("upstream rejected the request")]
    Rejected {
        status: StatusCode,
        detail: Box<str>,
    },
}

impl ForwardError {
    pub fn status(&self) -> StatusCode {
        match self {
            Self::NoSlot => StatusCode::SERVICE_UNAVAILABLE,
            Self::Transport { .. } | Self::Timeout => StatusCode::BAD_GATEWAY,
            Self::Rejected { status, .. } => *status,
        }
    }

    /// Short description for the request log.
    pub fn detail(&self) -> &str {
        match self {
            Self::NoSlot => "all slots unavailable (exhausted / invalid / cooling)",
            Self::Transport { detail } | Self::Rejected { detail, .. } => detail,
            Self::Timeout => "upstream timed out",
        }
    }

    /// Message shown to the client; the upstream snippet is included because
    /// operators rely on it when diagnosing a 4xx.
    pub fn client_message(&self) -> std::borrow::Cow<'_, str> {
        use std::borrow::Cow;
        match self {
            Self::NoSlot => {
                Cow::Borrowed("no upstream slot available (exhausted / invalid / cooling)")
            }
            Self::Transport { detail } => Cow::Owned(format!("upstream request failed: {detail}")),
            Self::Timeout => Cow::Borrowed("upstream timed out"),
            Self::Rejected { status, detail } => {
                Cow::Owned(format!("upstream returned {}: {detail}", status.as_u16()))
            }
        }
    }
}

impl IntoResponse for ForwardError {
    fn into_response(self) -> Response {
        if let Self::Rejected { detail, .. } = &self {
            tracing::warn!(%detail, "upstream rejection");
        }
        crate::http::json_error(self.status(), &self.client_message())
    }
}

/// Anything that can fail while bringing the process up.
#[derive(Debug, thiserror::Error)]
pub enum StartupError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Blobs(#[from] BlobError),
    #[error("http client setup failed")]
    Client(#[source] reqwest::Error),
    #[error("no admin password configured: set AGNES_PROXY_ADMIN_TOKEN (or admin_token in the config file) for the first start")]
    AdminConfig,
    #[error("admin account bootstrap failed")]
    Admin(#[source] StoreError),
    #[error(transparent)]
    Slots(#[from] crate::slots::SlotError),
    #[error("startup task failed")]
    Join,
    #[error("bind {addr}")]
    Bind {
        addr: String,
        #[source]
        source: std::io::Error,
    },
    #[error("server error")]
    Serve(#[source] std::io::Error),
}
