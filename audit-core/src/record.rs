//! Structured audit record model and validation rules.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::AuditError;
use crate::otel::OtelContext;
use crate::privacy::{AuditIpMode, UserNameMode, format_ip, format_user_name};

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

    /// Validates field bounds and guarantees `metadata` and `dimensions` are JSON objects.
    ///
    /// # Errors
    /// Returns [`AuditError::Validation`] if `name` is empty or exceeds 256 bytes, if `node` or
    /// `ip` exceed storage bounds, or if `metadata` / `dimensions` are not JSON objects.
    pub fn validate(&self) -> Result<(), AuditError> {
        let name = self.name.trim();
        if name.is_empty() || name.len() > 256 {
            return Err(AuditError::Validation(
                "record name must be 1..=256 bytes".to_owned(),
            ));
        }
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
        if let Some(ref ip) = self.ip
            && ip.len() > 128
        {
            return Err(AuditError::Validation(
                "record ip must not exceed 128 bytes".to_owned(),
            ));
        }
        if let Some(ref node) = self.node
            && node.len() > 255
        {
            return Err(AuditError::Validation(
                "record node must not exceed 255 bytes".to_owned(),
            ));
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
