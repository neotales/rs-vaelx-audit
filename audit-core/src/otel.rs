//! `OpenTelemetry` W3C trace context types and context provider traits.

use serde::{Deserialize, Serialize};

/// W3C Trace Context and service identity attached to an [`crate::AuditRecord`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtelContext {
    /// Lowercase 32-character hex W3C Trace ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    /// Lowercase 16-character hex current Span ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span_id: Option<String>,
    /// Lowercase 16-character hex parent Span ID (e.g. inbound `traceparent` span).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<String>,
    /// Raw W3C `trace_flags` byte parsed from `traceparent` (commonly `0` or `1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_flags: Option<u8>,
    /// Optional W3C `tracestate` header value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_state: Option<String>,
    /// Logical `service.name` emitting the audit record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
}

impl OtelContext {
    /// Parses a W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`) and optional `tracestate`.
    ///
    /// Returns `None` if `traceparent` is malformed, uses an unsupported version, or has an
    /// all-zero trace or parent-span ID.
    ///
    /// The parsed 16-hex span identifier from the inbound `traceparent` is stored as
    /// `parent_span_id` (the upstream caller's span). Call [`Self::with_span_id`] when the local
    /// span is created.
    #[must_use]
    pub fn from_traceparent(traceparent: &str, tracestate: Option<&str>) -> Option<Self> {
        let trimmed = traceparent.trim();
        let mut parts = trimmed.split('-');
        let version = parts.next()?;
        let trace_id = parts.next()?;
        let parent_id = parts.next()?;
        let flags_hex = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        if version.len() != 2 || !version.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        if version.eq_ignore_ascii_case("ff") {
            return None;
        }
        if !is_valid_nonzero_hex(trace_id, 32) || !is_valid_nonzero_hex(parent_id, 16) {
            return None;
        }
        if flags_hex.len() != 2 || !flags_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let trace_flags = u8::from_str_radix(flags_hex, 16).ok()?;
        let parsed_state = tracestate
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        Some(Self {
            trace_id: Some(trace_id.to_ascii_lowercase()),
            span_id: None,
            parent_span_id: Some(parent_id.to_ascii_lowercase()),
            trace_flags: Some(trace_flags),
            trace_state: parsed_state,
            service_name: None,
        })
    }

    /// Sets the local 16-hex `span_id`.
    #[must_use]
    pub fn with_span_id(mut self, span_id: impl AsRef<str>) -> Self {
        self.span_id = normalize_trimmed(span_id.as_ref());
        self
    }

    /// Sets the 16-hex `parent_span_id`.
    #[must_use]
    pub fn with_parent_span_id(mut self, parent_span_id: impl AsRef<str>) -> Self {
        self.parent_span_id = normalize_trimmed(parent_span_id.as_ref());
        self
    }

    /// Sets the `service.name` resource attribute.
    #[must_use]
    pub fn with_service_name(mut self, service_name: impl AsRef<str>) -> Self {
        self.service_name = normalize_trimmed(service_name.as_ref());
        self
    }

    /// Sets `trace_flags`.
    #[must_use]
    pub const fn with_trace_flags(mut self, flags: u8) -> Self {
        self.trace_flags = Some(flags);
        self
    }

    /// Formats a W3C `traceparent` header when `trace_id` and `span_id` (or `parent_span_id`) are present.
    #[must_use]
    pub fn to_traceparent(&self) -> Option<String> {
        let trace_id = self.trace_id.as_deref()?;
        let span = self.span_id.as_deref().or(self.parent_span_id.as_deref())?;
        let flags = self.trace_flags.unwrap_or(0x01);
        Some(format!("00-{trace_id}-{span}-{flags:02x}"))
    }

    /// Returns `true` when all correlation fields are `None`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.trace_id.is_none()
            && self.span_id.is_none()
            && self.parent_span_id.is_none()
            && self.trace_flags.is_none()
            && self.trace_state.is_none()
            && self.service_name.is_none()
    }
}

/// Optional ambient `OpenTelemetry` context extractor invoked by `AuditPipeline`.
///
/// Implement this trait in applications using `tracing-opentelemetry` or custom task-local
/// trace carriers to attach trace/span IDs automatically when records leave the application.
pub trait OtelContextProvider: Send + Sync {
    /// Returns the active [`OtelContext`] for the current task, or `None` when outside a span.
    fn current(&self) -> Option<OtelContext>;
}

fn is_valid_nonzero_hex(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value.bytes().all(|b| b.is_ascii_hexdigit())
        && value.bytes().any(|b| b != b'0')
}

fn normalize_trimmed(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}
