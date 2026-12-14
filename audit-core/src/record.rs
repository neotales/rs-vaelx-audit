//! Structured audit record model and validation rules.

use std::fmt;
use std::io;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::AuditError;
use crate::otel::OtelContext;
use crate::privacy::{AuditIpMode, UserNameMode, format_ip, format_user_name};

/// Maximum UTF-8 byte length for [`AuditRecord::name`].
pub const MAX_AUDIT_NAME_BYTES: usize = 256;
/// Maximum UTF-8 byte length for [`AuditRecord::tenant_id`].
pub const MAX_AUDIT_TENANT_ID_BYTES: usize = 128;
/// Maximum UTF-8 byte length for [`AuditRecord::user_id`].
pub const MAX_AUDIT_USER_ID_BYTES: usize = 128;
/// Maximum UTF-8 byte length for [`AuditRecord::user_name`].
pub const MAX_AUDIT_USER_NAME_BYTES: usize = 320;
/// Maximum UTF-8 byte length for [`AuditRecord::ip`].
pub const MAX_AUDIT_IP_BYTES: usize = 128;
/// Maximum UTF-8 byte length for [`AuditRecord::user_agent`].
pub const MAX_AUDIT_USER_AGENT_BYTES: usize = 2_048;
/// Maximum UTF-8 byte length for [`AuditRecord::node`].
pub const MAX_AUDIT_NODE_BYTES: usize = 255;
/// Maximum serialized UTF-8 byte length for [`AuditRecord::metadata`].
pub const MAX_AUDIT_METADATA_JSON_BYTES: usize = 48 * 1024;
/// Maximum serialized UTF-8 byte length for [`AuditRecord::dimensions`].
pub const MAX_AUDIT_DIMENSIONS_JSON_BYTES: usize = 16 * 1024;
/// Maximum total encoded payload byte budget across all [`AuditRecord`] fields.
pub const MAX_AUDIT_RECORD_ENCODED_BYTES: usize = 64 * 1024;

/// Outcome of an audited operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AuditOutcome {
    /// Operation succeeded.
    #[default]
    Ok,
    /// Request or action was explicitly refused (auth failure, policy denial, rate limit).
    Denied,
    /// Unexpected internal, downstream, or storage failure occurred.
    Error,
}

impl AuditOutcome {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Denied => "denied",
            Self::Error => "error",
        }
    }

    /// Parses a lowercase outcome string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "ok" => Some(Self::Ok),
            "denied" => Some(Self::Denied),
            "error" => Some(Self::Error),
            _ => None,
        }
    }
}

impl fmt::Display for AuditOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical, sink-agnostic audit event record.
///
/// Carries identity attribution (`tenant_id`, `user_id`, redacted-by-default `user_name`),
/// network/client context (`ip`, `user_agent`), execution host (`node`), `OpenTelemetry`
/// correlation ([`OtelContext`]), and structured JSON objects for `metadata` and `dimensions`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditRecord {
    /// Monotonic `UUIDv7` record identifier.
    pub id: Uuid,
    /// Stable event name (e.g. `"auth.session.issued"`, `"billing.invoice.exported"`).
    pub name: String,
    /// Result outcome (`ok`, `denied`, or `error`).
    pub outcome: AuditOutcome,
    /// UTC timestamp when the audited action occurred.
    #[serde(with = "time::serde::rfc3339")]
    pub timestamp: OffsetDateTime,
    /// Optional tenant or workspace scope identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Optional pseudonymous actor/user identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    /// Optional email, handle, or display name — **masked by default** via [`Self::with_user_name`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    /// Optional client IP address (or `/24` / `/48` subnet under [`AuditIpMode::Truncated`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    /// Optional client `User-Agent` header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// Execution node hostname (automatically populated by `AuditPipeline` when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// `OpenTelemetry` trace, span, parent span, and service metadata.
    #[serde(default)]
    pub otel: OtelContext,
    /// Custom structured metadata stored as a JSON object (`{}` by default).
    #[serde(default = "empty_json_object")]
    pub metadata: Value,
    /// Custom structured analytics/indexing dimensions stored as a JSON object (`{}` by default).
    #[serde(default = "empty_json_object")]
    pub dimensions: Value,
}

fn empty_json_object() -> Value {
    Value::Object(Map::new())
}

fn non_empty_trimmed(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

struct ByteCounter(usize);

impl io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn json_encoded_len(value: &Value) -> Result<usize, AuditError> {
    let mut counter = ByteCounter(0);
    serde_json::to_writer(&mut counter, value)?;
    Ok(counter.0)
}

fn json_contains_nul(value: &Value) -> bool {
    match value {
        Value::String(s) => s.contains('\0'),
        Value::Array(items) => items.iter().any(json_contains_nul),
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| k.contains('\0') || json_contains_nul(v)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

fn validate_optional_text(
    field: &str,
    value: Option<&str>,
    max_bytes: usize,
) -> Result<(), AuditError> {
    if let Some(text) = value
        && (text.is_empty() || text.len() > max_bytes || text.contains('\0'))
    {
        return Err(AuditError::Validation(format!(
            "record {field} must be 1..={max_bytes} bytes without NUL"
        )));
    }
    Ok(())
}

impl AuditRecord {
    /// Creates a new `AuditRecord` with a fresh `UUIDv7` ID, current UTC timestamp, and `AuditOutcome::Ok`.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            id: Uuid::now_v7(),
            name: name.into(),
            outcome: AuditOutcome::Ok,
            timestamp: OffsetDateTime::now_utc(),
            tenant_id: None,
            user_id: None,
            user_name: None,
            ip: None,
            user_agent: None,
            node: None,
            otel: OtelContext::default(),
            metadata: empty_json_object(),
            dimensions: empty_json_object(),
        }
    }

    /// Overrides the `UUIDv7` record identifier.
    #[must_use]
    pub const fn with_id(mut self, id: Uuid) -> Self {
        self.id = id;
        self
    }

    /// Sets the event outcome (`Ok`, `Denied`, or `Error`).
    #[must_use]
    pub const fn with_outcome(mut self, outcome: AuditOutcome) -> Self {
        self.outcome = outcome;
        self
    }

    /// Sets the UTC event timestamp.
    #[must_use]
    pub const fn with_timestamp(mut self, timestamp: OffsetDateTime) -> Self {
        self.timestamp = timestamp;
        self
    }

    /// Sets `tenant_id`.
    #[must_use]
    pub fn with_tenant_id(mut self, tenant_id: impl AsRef<str>) -> Self {
        self.tenant_id = non_empty_trimmed(tenant_id.as_ref());
        self
    }

    /// Sets `user_id` as a string (`Option<String>`).
    #[must_use]
    pub fn with_user_id(mut self, user_id: impl AsRef<str>) -> Self {
        self.user_id = non_empty_trimmed(user_id.as_ref());
        self
    }

    /// Sets `user_name` with **default partial masking** (`UserNameMode::Masked`).
    #[must_use]
    pub fn with_user_name(self, user_name: impl AsRef<str>) -> Self {
        self.with_user_name_mode(user_name, UserNameMode::Masked)
    }

    /// Sets `user_name` according to an explicit [`UserNameMode`].
    #[must_use]
    pub fn with_user_name_mode(mut self, user_name: impl AsRef<str>, mode: UserNameMode) -> Self {
        self.user_name = format_user_name(Some(user_name.as_ref()), mode);
        self
    }

    /// Sets `user_name` unmasked (`UserNameMode::Full`).
    #[must_use]
    pub fn with_user_name_raw(self, user_name: impl AsRef<str>) -> Self {
        self.with_user_name_mode(user_name, UserNameMode::Full)
    }

    /// Sets `ip` using [`AuditIpMode::Full`].
    #[must_use]
    pub fn with_ip(self, ip: impl AsRef<str>) -> Self {
        self.with_ip_mode(ip, AuditIpMode::Full)
    }

    /// Sets `ip` according to an explicit [`AuditIpMode`].
    #[must_use]
    pub fn with_ip_mode(mut self, ip: impl AsRef<str>, mode: AuditIpMode) -> Self {
        self.ip = format_ip(Some(ip.as_ref()), mode);
        self
    }

    /// Sets `user_agent`.
    #[must_use]
    pub fn with_user_agent(mut self, user_agent: impl AsRef<str>) -> Self {
        self.user_agent = non_empty_trimmed(user_agent.as_ref());
        self
    }

    /// Sets execution host `node` (hostname).
    #[must_use]
    pub fn with_node(mut self, node: impl AsRef<str>) -> Self {
        self.node = non_empty_trimmed(node.as_ref());
        self
    }

    /// Attaches an [`OtelContext`].
    #[must_use]
    pub fn with_otel(mut self, otel: OtelContext) -> Self {
        self.otel = otel;
        self
    }

    /// Inserts or updates a single key in the `metadata` JSON object.
    #[must_use]
    pub fn with_metadata(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        insert_json_field(&mut self.metadata, key.into(), value.into());
        self
    }

    /// Replaces the entire `metadata` JSON object.
    #[must_use]
    pub fn with_metadata_object(mut self, metadata: Value) -> Self {
        self.metadata = metadata;
        self
    }

    /// Inserts or updates a single key in the `dimensions` JSON object.
    #[must_use]
    pub fn with_dimension(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        insert_json_field(&mut self.dimensions, key.into(), value.into());
        self
    }

    /// Replaces the entire `dimensions` JSON object.
    #[must_use]
    pub fn with_dimensions_object(mut self, dimensions: Value) -> Self {
        self.dimensions = dimensions;
        self
    }

    /// Returns the total encoded payload byte footprint across all fields and serialized JSON.
    ///
    /// # Errors
    /// Returns [`AuditError::Serialization`] if `metadata` or `dimensions` fail JSON encoding.
    pub fn encoded_bytes(&self) -> Result<usize, AuditError> {
        let meta_len = json_encoded_len(&self.metadata)?;
        let dims_len = json_encoded_len(&self.dimensions)?;
        Ok(self.encoded_bytes_with_json_lens(meta_len, dims_len))
    }

    fn encoded_bytes_with_json_lens(&self, meta_len: usize, dims_len: usize) -> usize {
        let mut total = 36_usize // UUID string representation
            .saturating_add(self.name.len())
            .saturating_add(self.outcome.as_str().len())
            .saturating_add(8); // i64 Unix ns timestamp
        for s in [
            self.tenant_id.as_deref(),
            self.user_id.as_deref(),
            self.user_name.as_deref(),
            self.ip.as_deref(),
            self.user_agent.as_deref(),
            self.node.as_deref(),
            self.otel.trace_id.as_deref(),
            self.otel.span_id.as_deref(),
            self.otel.parent_span_id.as_deref(),
            self.otel.trace_state.as_deref(),
            self.otel.service_name.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            total = total.saturating_add(s.len());
        }
        if self.otel.trace_flags.is_some() {
            total = total.saturating_add(8);
        }
        total.saturating_add(meta_len).saturating_add(dims_len)
    }

    /// Validates field bounds, NUL-byte absence, timestamp range, `OTel` IDs, and JSON object types.
    ///
    /// # Errors
    /// Returns [`AuditError::Validation`] or [`AuditError::Serialization`] if any constraint fails.
    pub fn validate(&self) -> Result<(), AuditError> {
        if self.name.trim().is_empty()
            || self.name.len() > MAX_AUDIT_NAME_BYTES
            || self.name.contains('\0')
        {
            return Err(AuditError::Validation(format!(
                "record name must be 1..={MAX_AUDIT_NAME_BYTES} bytes without NUL"
            )));
        }
        if i64::try_from(self.timestamp.unix_timestamp_nanos()).is_err() {
            return Err(AuditError::Validation(
                "record timestamp is outside the 64-bit Unix nanosecond range".to_owned(),
            ));
        }

        validate_optional_text(
            "tenant_id",
            self.tenant_id.as_deref(),
            MAX_AUDIT_TENANT_ID_BYTES,
        )?;
        validate_optional_text("user_id", self.user_id.as_deref(), MAX_AUDIT_USER_ID_BYTES)?;
        validate_optional_text(
            "user_name",
            self.user_name.as_deref(),
            MAX_AUDIT_USER_NAME_BYTES,
        )?;
        validate_optional_text("ip", self.ip.as_deref(), MAX_AUDIT_IP_BYTES)?;
        validate_optional_text(
            "user_agent",
            self.user_agent.as_deref(),
            MAX_AUDIT_USER_AGENT_BYTES,
        )?;
        validate_optional_text("node", self.node.as_deref(), MAX_AUDIT_NODE_BYTES)?;
        self.otel.validate()?;

        if !self.metadata.is_object() {
            return Err(AuditError::Validation(
                "record metadata must be a JSON object".to_owned(),
            ));
        }
        if !self.dimensions.is_object() {
            return Err(AuditError::Validation(
                "record dimensions must be a JSON object".to_owned(),
            ));
        }
        if json_contains_nul(&self.metadata) {
            return Err(AuditError::Validation(
                "record metadata must not contain NUL bytes".to_owned(),
            ));
        }
        if json_contains_nul(&self.dimensions) {
            return Err(AuditError::Validation(
                "record dimensions must not contain NUL bytes".to_owned(),
            ));
        }

        let meta_len = json_encoded_len(&self.metadata)?;
        if meta_len > MAX_AUDIT_METADATA_JSON_BYTES {
            return Err(AuditError::Validation(format!(
                "record metadata JSON must not exceed {MAX_AUDIT_METADATA_JSON_BYTES} bytes"
            )));
        }
        let dims_len = json_encoded_len(&self.dimensions)?;
        if dims_len > MAX_AUDIT_DIMENSIONS_JSON_BYTES {
            return Err(AuditError::Validation(format!(
                "record dimensions JSON must not exceed {MAX_AUDIT_DIMENSIONS_JSON_BYTES} bytes"
            )));
        }
        if self.encoded_bytes_with_json_lens(meta_len, dims_len) > MAX_AUDIT_RECORD_ENCODED_BYTES {
            return Err(AuditError::Validation(format!(
                "record encoded size must not exceed {MAX_AUDIT_RECORD_ENCODED_BYTES} bytes"
            )));
        }

        Ok(())
    }
}

fn insert_json_field(target: &mut Value, key: String, value: Value) {
    if !target.is_object() {
        *target = empty_json_object();
    }
    if let Some(obj) = target.as_object_mut() {
        obj.insert(key, value);
    }
}
