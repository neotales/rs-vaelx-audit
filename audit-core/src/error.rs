//! Error types returned by audit validation, pipelines, sinks, and queries.

use thiserror::Error;

/// Error returned when validating, enriching, persisting, or querying audit records.
#[derive(Debug, Error)]
pub enum AuditError {
    /// An [`crate::AuditRecord`] or [`crate::AuditQuery`] violated structural or field constraints.
    #[error("invalid audit record or query: {0}")]
    Validation(String),

    /// A backing audit sink failed to accept or persist one or more records.
    #[error("audit sink failure ({sink}): {message}")]
    Sink {
        /// Logical name of the failing sink.
        sink: String,
        /// Sanitized error summary.
        message: String,
    },

    /// Serializing or deserializing structured metadata/dimensions failed.
    #[error("audit serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Executing or decoding a query against an [`crate::AuditQueryStore`] failed.
    #[error("audit query failure: {0}")]
    Query(String),

    /// The asynchronous audit pipeline has already shut down or closed its channel.
    #[error("audit pipeline is closed")]
    Closed,

    /// Requested sink or dialect operation is not supported by the target backend.
    #[error("unsupported audit operation: {0}")]
    Unsupported(String),
}

impl AuditError {
    /// Convenience constructor for [`Self::Sink`].
    #[must_use]
    pub fn sink(sink: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Sink {
            sink: sink.into(),
            message: message.into(),
        }
    }
}
