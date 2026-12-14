//! `OpenTelemetry` W3C trace context types and context provider traits.

use serde::{Deserialize, Serialize};

use crate::error::AuditError;

/// Maximum byte length accepted for W3C `tracestate`.
pub const MAX_TRACE_STATE_BYTES: usize = 2_048;

/// Maximum byte length accepted for `service.name`.
pub const MAX_SERVICE_NAME_BYTES: usize = 128;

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
        if !is_valid_trace_id(trace_id) || !is_valid_span_id(parent_id) {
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

    /// Sets the 32-hex `trace_id` (lowercased when ASCII hex).
    #[must_use]
    pub fn with_trace_id(mut self, trace_id: impl AsRef<str>) -> Self {
        self.trace_id = normalize_hex_trimmed(trace_id.as_ref());
        self
    }

    /// Sets the local 16-hex `span_id` (lowercased when ASCII hex).
    #[must_use]
    pub fn with_span_id(mut self, span_id: impl AsRef<str>) -> Self {
        self.span_id = normalize_hex_trimmed(span_id.as_ref());
        self
    }

    /// Sets the 16-hex `parent_span_id` (lowercased when ASCII hex).
    #[must_use]
    pub fn with_parent_span_id(mut self, parent_span_id: impl AsRef<str>) -> Self {
        self.parent_span_id = normalize_hex_trimmed(parent_span_id.as_ref());
        self
    }

    /// Sets W3C `trace_state`.
    #[must_use]
    pub fn with_trace_state(mut self, trace_state: impl AsRef<str>) -> Self {
        self.trace_state = normalize_trimmed(trace_state.as_ref());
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

    /// Formats a W3C `traceparent` header when `trace_id` and `span_id` (or `parent_span_id`) are
    /// present and valid non-zero W3C hex identifiers.
    #[must_use]
    pub fn to_traceparent(&self) -> Option<String> {
        let trace_id = self
            .trace_id
            .as_deref()
            .filter(|id| is_valid_trace_id(id))?;
        let span = match self.span_id.as_deref() {
            Some(id) if is_valid_span_id(id) => id,
            Some(_) => return None,
            None => self
                .parent_span_id
                .as_deref()
                .filter(|id| is_valid_span_id(id))?,
        };
        let flags = self.trace_flags.unwrap_or(0x01);
        Some(format!(
            "00-{}-{}-{flags:02x}",
            trace_id.to_ascii_lowercase(),
            span.to_ascii_lowercase()
        ))
    }

    /// Returns `true` when any trace correlation field (excluding `service_name`) is present.
    #[must_use]
    pub fn has_trace_correlation(&self) -> bool {
        self.trace_id.is_some()
            || self.span_id.is_some()
            || self.parent_span_id.is_some()
            || self.trace_flags.is_some()
            || self.trace_state.is_some()
    }

    /// Returns `true` when all correlation and service fields are `None`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.has_trace_correlation() && self.service_name.is_none()
    }

    /// Validates W3C trace/span identifiers, `trace_state`, and `service_name` bounds.
    ///
    /// # Errors
    /// Returns [`AuditError::Validation`] if any populated ID is all-zero or malformed, or if
    /// text attributes contain NUL/control characters or exceed storage bounds.
    pub fn validate(&self) -> Result<(), AuditError> {
        if let Some(ref trace_id) = self.trace_id
            && !is_valid_trace_id(trace_id)
        {
            return Err(AuditError::Validation(
                "otel trace_id must be 32 non-zero hex characters".to_owned(),
            ));
        }
        if let Some(ref span_id) = self.span_id
            && !is_valid_span_id(span_id)
        {
            return Err(AuditError::Validation(
                "otel span_id must be 16 non-zero hex characters".to_owned(),
            ));
        }
        if let Some(ref parent_span_id) = self.parent_span_id
            && !is_valid_span_id(parent_span_id)
        {
            return Err(AuditError::Validation(
                "otel parent_span_id must be 16 non-zero hex characters".to_owned(),
            ));
        }
        if let Some(ref trace_state) = self.trace_state
            && (trace_state.is_empty()
                || trace_state.len() > MAX_TRACE_STATE_BYTES
                || trace_state.contains(['\0', '\r', '\n']))
        {
            return Err(AuditError::Validation(format!(
                "otel trace_state must be 1..={MAX_TRACE_STATE_BYTES} bytes without NUL/CR/LF"
            )));
        }
        if let Some(ref service_name) = self.service_name
            && (service_name.is_empty()
                || service_name.len() > MAX_SERVICE_NAME_BYTES
                || service_name.contains('\0'))
        {
            return Err(AuditError::Validation(format!(
                "otel service_name must be 1..={MAX_SERVICE_NAME_BYTES} bytes without NUL"
            )));
        }
        Ok(())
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

/// Returns `true` when `value` is a non-zero 32-character W3C hex `trace_id`.
#[must_use]
pub fn is_valid_trace_id(value: &str) -> bool {
    is_valid_nonzero_hex(value, 32)
}

/// Returns `true` when `value` is a non-zero 16-character W3C hex `span_id` / `parent_span_id`.
#[must_use]
pub fn is_valid_span_id(value: &str) -> bool {
    is_valid_nonzero_hex(value, 16)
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

fn normalize_hex_trimmed(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else if trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        Some(trimmed.to_owned())
    }
}
