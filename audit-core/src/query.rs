//! Query filter and paginated response types for queryable audit stores.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::error::AuditError;
use crate::record::{AuditOutcome, AuditRecord};

/// Maximum page size accepted by [`AuditQuery::effective_limit`].
pub const MAX_AUDIT_QUERY_LIMIT: u32 = 1_000;

/// Filter criteria and offset/limit pagination passed to [`crate::AuditQueryStore::query`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditQuery {
    /// Filter by exact `tenant_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Filter by exact `user_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    /// Filter by exact `user_name` (note: stored values are masked under default policy).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    /// Filter by exact event `name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Filter by literal, case-sensitive event `name` prefix (e.g. `"auth."`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_prefix: Option<String>,
    /// Filter by outcome (`ok`, `denied`, `error`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<AuditOutcome>,
    /// Filter by `OpenTelemetry` `trace_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    /// Filter by execution hostname (`node`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// Inclusive lower bound on `timestamp` (UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<OffsetDateTime>,
    /// Exclusive upper bound on `timestamp` (UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<OffsetDateTime>,
    /// Maximum items per page (default `50`, clamped to `1..=1000`).
    pub limit: u32,
    /// Zero-based item offset (`<= i64::MAX as u64`).
    pub offset: u64,
}

impl Default for AuditQuery {
    fn default() -> Self {
        Self {
            tenant_id: None,
            user_id: None,
            user_name: None,
            name: None,
            name_prefix: None,
            outcome: None,
            trace_id: None,
            node: None,
            since: None,
            until: None,
            limit: 50,
            offset: 0,
        }
    }
}

impl AuditQuery {
    /// Creates a new default query (`limit = 50`, `offset = 0`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets `tenant_id` filter.
    #[must_use]
    pub fn tenant_id(mut self, tenant_id: impl Into<String>) -> Self {
        self.tenant_id = Some(tenant_id.into());
        self
    }

    /// Sets `user_id` filter.
    #[must_use]
    pub fn user_id(mut self, user_id: impl Into<String>) -> Self {
        self.user_id = Some(user_id.into());
        self
    }

    /// Sets exact `user_name` filter.
    #[must_use]
    pub fn user_name(mut self, user_name: impl Into<String>) -> Self {
        self.user_name = Some(user_name.into());
        self
    }

    /// Sets exact event `name` filter.
    #[must_use]
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Sets literal, case-sensitive event `name_prefix` filter.
    #[must_use]
    pub fn name_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.name_prefix = Some(prefix.into());
        self
    }

    /// Sets `outcome` filter.
    #[must_use]
    pub const fn outcome(mut self, outcome: AuditOutcome) -> Self {
        self.outcome = Some(outcome);
        self
    }

    /// Sets `trace_id` filter.
    #[must_use]
    pub fn trace_id(mut self, trace_id: impl Into<String>) -> Self {
        self.trace_id = Some(trace_id.into());
        self
    }

    /// Sets execution `node` filter.
    #[must_use]
    pub fn node(mut self, node: impl Into<String>) -> Self {
        self.node = Some(node.into());
        self
    }

    /// Sets inclusive lower time bound.
    #[must_use]
    pub const fn since(mut self, since: OffsetDateTime) -> Self {
        self.since = Some(since);
        self
    }

    /// Sets exclusive upper time bound.
    #[must_use]
    pub const fn until(mut self, until: OffsetDateTime) -> Self {
        self.until = Some(until);
        self
    }

    /// Sets `limit` (clamped at query execution to `1..=1000`).
    #[must_use]
    pub const fn limit(mut self, limit: u32) -> Self {
        self.limit = limit;
        self
    }

    /// Sets zero-based `offset`.
    #[must_use]
    pub const fn offset(mut self, offset: u64) -> Self {
        self.offset = offset;
        self
    }

    /// Returns the effective bounded limit in `1..=1000`.
    #[must_use]
    pub fn effective_limit(&self) -> u32 {
        self.limit.clamp(1, MAX_AUDIT_QUERY_LIMIT)
    }

    /// Validates time range, nanosecond bounds, offset range, and absence of NUL bytes.
    ///
    /// # Errors
    /// Returns [`AuditError::Validation`] if `since >= until`, if timestamps fall outside the
    /// signed 64-bit Unix nanosecond range, if `offset > i64::MAX`, or if any string filter
    /// contains NUL bytes.
    pub fn validate(&self) -> Result<(), AuditError> {
        for (field, value) in [
            ("tenant_id", self.tenant_id.as_deref()),
            ("user_id", self.user_id.as_deref()),
            ("user_name", self.user_name.as_deref()),
            ("name", self.name.as_deref()),
            ("name_prefix", self.name_prefix.as_deref()),
            ("trace_id", self.trace_id.as_deref()),
            ("node", self.node.as_deref()),
        ] {
            if let Some(text) = value
                && text.contains('\0')
            {
                return Err(AuditError::Validation(format!(
                    "query `{field}` must not contain NUL bytes"
                )));
            }
        }
        if let Some(since) = self.since
            && i64::try_from(since.unix_timestamp_nanos()).is_err()
        {
            return Err(AuditError::Validation(
                "query `since` timestamp is outside the 64-bit Unix nanosecond range".to_owned(),
            ));
        }
        if let Some(until) = self.until
            && i64::try_from(until.unix_timestamp_nanos()).is_err()
        {
            return Err(AuditError::Validation(
                "query `until` timestamp is outside the 64-bit Unix nanosecond range".to_owned(),
            ));
        }
        if let (Some(since), Some(until)) = (self.since, self.until)
            && since >= until
        {
            return Err(AuditError::Validation(
                "query `since` must be strictly earlier than `until`".to_owned(),
            ));
        }
        if i64::try_from(self.offset).is_err() {
            return Err(AuditError::Validation(
                "query `offset` must not exceed i64::MAX".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Paginated slice of [`AuditRecord`] rows returned by [`crate::AuditQueryStore::query`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AuditPage {
    /// Matching records ordered newest-first (`timestamp DESC, id DESC`).
    pub items: Vec<AuditRecord>,
    /// Total matching rows across all pages.
    pub total: u64,
    /// Page size applied.
    pub limit: u32,
    /// Zero-based item offset applied.
    pub offset: u64,
}

impl AuditPage {
    /// Constructs a new paginated query result.
    #[must_use]
    pub const fn new(items: Vec<AuditRecord>, total: u64, limit: u32, offset: u64) -> Self {
        Self {
            items,
            total,
            limit,
            offset,
        }
    }
}
