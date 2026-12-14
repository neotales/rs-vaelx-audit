//! Error types returned by audit validation, pipelines, sinks, and queries.

use thiserror::Error;

/// Delivery-safety classification for a failed audit sink write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SinkErrorKind {
    /// Permanent or non-retryable rejection (for example constraint, auth, or malformed data).
    Permanent,
    /// Transient failure known not to have persisted the write (safe to retry).
    Transient,
    /// Write, commit, or rollback outcome is indeterminate; reconcile before retrying.
    Uncertain,
}

/// Error returned when validating, enriching, persisting, or querying audit records.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AuditError {
    /// An [`crate::AuditRecord`] or [`crate::AuditQuery`] violated structural or field constraints.
    #[error("invalid audit record or query: {0}")]
    Validation(String),

    /// A backing audit sink permanently rejected or failed to persist one or more records.
    #[error("audit sink failure ({sink}): {message}")]
    Sink {
        /// Logical name of the failing sink.
        sink: String,
        /// Sanitized error summary.
        message: String,
    },

    /// A backing audit sink failed with a transient error known not to have persisted the write.
    #[error("transient audit sink failure ({sink}): {message}")]
    TransientSink {
        /// Logical name of the failing sink.
        sink: String,
        /// Sanitized error summary.
        message: String,
    },

    /// A backing audit sink failed or timed out with an indeterminate persistence outcome.
    #[error("uncertain audit sink outcome ({sink}): {message}")]
    UncertainSink {
        /// Logical name of the failing sink.
        sink: String,
        /// Sanitized error summary.
        message: String,
    },

    /// A non-atomic batch write persisted a prefix before failing at `failed_index`.
    #[error(
        "partial audit batch failure ({sink}) after {persisted} record(s) at index {failed_index}: {source}"
    )]
    BatchPartial {
        /// Logical name of the failing sink.
        sink: String,
        /// Number of leading records confirmed persisted before failure.
        persisted: usize,
        /// Zero-based index of the record that failed.
        failed_index: usize,
        /// Typed error for the record at `failed_index`.
        #[source]
        source: Box<AuditError>,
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
    /// Convenience constructor for [`Self::Validation`].
    #[must_use]
    pub fn validation(message: impl Into<String>) -> Self {
        Self::Validation(message.into())
    }

    /// Convenience constructor for permanent [`Self::Sink`].
    #[must_use]
    pub fn sink(sink: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Sink {
            sink: sink.into(),
            message: message.into(),
        }
    }

    /// Convenience constructor for transient, known-unapplied [`Self::TransientSink`].
    #[must_use]
    pub fn transient_sink(sink: impl Into<String>, message: impl Into<String>) -> Self {
        Self::TransientSink {
            sink: sink.into(),
            message: message.into(),
        }
    }

    /// Convenience constructor for indeterminate [`Self::UncertainSink`].
    #[must_use]
    pub fn uncertain_sink(sink: impl Into<String>, message: impl Into<String>) -> Self {
        Self::UncertainSink {
            sink: sink.into(),
            message: message.into(),
        }
    }

    /// Convenience constructor for [`Self::BatchPartial`].
    #[must_use]
    pub fn batch_partial(
        sink: impl Into<String>,
        persisted: usize,
        failed_index: usize,
        source: Self,
    ) -> Self {
        Self::BatchPartial {
            sink: sink.into(),
            persisted,
            failed_index,
            source: Box::new(source),
        }
    }

    /// Convenience constructor for [`Self::Query`].
    #[must_use]
    pub fn query(message: impl Into<String>) -> Self {
        Self::Query(message.into())
    }

    /// Convenience constructor for [`Self::Unsupported`].
    #[must_use]
    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::Unsupported(message.into())
    }

    /// Returns `true` when this error is a transient failure known not to have persisted data.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::TransientSink { .. })
    }

    /// Returns `true` when persistence or commit/rollback outcome is unknown.
    #[must_use]
    pub fn is_outcome_unknown(&self) -> bool {
        match self {
            Self::UncertainSink { .. } => true,
            Self::BatchPartial { source, .. } => source.is_outcome_unknown(),
            _ => false,
        }
    }

    /// Classifies sink errors into [`SinkErrorKind`], returning `None` for non-sink errors.
    #[must_use]
    pub fn sink_error_kind(&self) -> Option<SinkErrorKind> {
        match self {
            Self::Sink { .. } => Some(SinkErrorKind::Permanent),
            Self::TransientSink { .. } => Some(SinkErrorKind::Transient),
            Self::UncertainSink { .. } => Some(SinkErrorKind::Uncertain),
            Self::BatchPartial { source, .. } => {
                source.sink_error_kind().or(Some(SinkErrorKind::Permanent))
            }
            _ => None,
        }
    }
}
