//! Core sink, batching, enrichment, and query traits plus built-in testing/noop sinks.

use std::sync::RwLock;

use async_trait::async_trait;
use uuid::Uuid;

use crate::error::AuditError;
use crate::query::{AuditPage, AuditQuery};
use crate::record::AuditRecord;

/// Broad storage/delivery category reported by an audit sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SinkKind {
    /// Relational or analytical SQL database (`neotales-dbapi`).
    Database,
    /// Cloud log analytics service (e.g., Azure Monitor / Log Analytics Data Collector).
    LogAnalytics,
    /// Immutable Write-Once-Read-Many archive (e.g., S3 Object Lock, Azure Immutable Blob, GCS).
    Worm,
    /// Search / document index (e.g., `OpenSearch`, `Elasticsearch`, `Meilisearch`, `Tantivy`).
    SearchIndex,
    /// In-memory collector for tests.
    Memory,
    /// Structured `tracing` event stream.
    Tracing,
    /// Any custom downstream transport.
    Custom,
}

/// Runtime capability descriptor advertised by an [`AuditSink`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SinkCapabilities {
    /// Target sink category.
    pub kind: SinkKind,
    /// Whether this sink benefits from [`AuditBatchSink::write_batch`].
    pub supports_batch: bool,
    /// Whether this backend also implements [`AuditQueryStore`].
    pub supports_query: bool,
    /// Whether writes are intended for append-only / WORM storage.
    pub immutable_worm: bool,
    /// Whether [`AuditBatchSink::write_batch`] persists all-or-nothing atomically.
    pub atomic_batch: bool,
    /// Whether retrying a write with an uncertain outcome is safe/idempotent by `record.id`.
    pub idempotent_writes: bool,
}

impl SinkCapabilities {
    /// Creates a new capability descriptor for `kind`.
    #[must_use]
    pub const fn new(kind: SinkKind) -> Self {
        Self {
            kind,
            supports_batch: false,
            supports_query: false,
            immutable_worm: false,
            atomic_batch: false,
            idempotent_writes: false,
        }
    }

    /// Sets [`Self::supports_batch`].
    #[must_use]
    pub const fn with_batch(mut self, supports_batch: bool) -> Self {
        self.supports_batch = supports_batch;
        self
    }

    /// Sets [`Self::supports_query`].
    #[must_use]
    pub const fn with_query(mut self, supports_query: bool) -> Self {
        self.supports_query = supports_query;
        self
    }

    /// Sets [`Self::immutable_worm`].
    #[must_use]
    pub const fn with_immutable_worm(mut self, immutable_worm: bool) -> Self {
        self.immutable_worm = immutable_worm;
        self
    }

    /// Sets [`Self::atomic_batch`].
    #[must_use]
    pub const fn with_atomic_batch(mut self, atomic_batch: bool) -> Self {
        self.atomic_batch = atomic_batch;
        self
    }

    /// Sets [`Self::idempotent_writes`].
    #[must_use]
    pub const fn with_idempotent_writes(mut self, idempotent_writes: bool) -> Self {
        self.idempotent_writes = idempotent_writes;
        self
    }
}

/// Single-record asynchronous audit sink implemented by database, Log Analytics, WORM, and search backends.
#[async_trait]
pub trait AuditSink: Send + Sync {
    /// Stable diagnostic sink name (e.g., `"dbapi:postgres"`, `"azure-log-analytics"`, `"s3-worm"`).
    fn name(&self) -> &str;

    /// Declares sink category and capabilities.
    fn capabilities(&self) -> SinkCapabilities;

    /// Persists or emits one validated [`AuditRecord`].
    async fn write(&self, record: &AuditRecord) -> Result<(), AuditError>;
}

/// Batched asynchronous audit sink for high-throughput background workers and HTTP bulk ingestion APIs
/// (Azure Log Analytics DCE/DCR, `OpenSearch` `_bulk`, WORM object rollups).
///
/// The default implementation writes records sequentially and returns
/// [`AuditError::BatchPartial`] if a failure occurs after at least one leading record succeeds.
#[async_trait]
pub trait AuditBatchSink: AuditSink {
    /// Persists a slice of validated [`AuditRecord`] values in a transaction or bulk request.
    async fn write_batch(&self, records: &[AuditRecord]) -> Result<(), AuditError> {
        for (idx, record) in records.iter().enumerate() {
            if let Err(err) = self.write(record).await {
                if idx == 0 {
                    return Err(err);
                }
                return Err(AuditError::batch_partial(self.name(), idx, idx, err));
            }
        }
        Ok(())
    }
}

/// Query interface implemented by searchable audit stores (databases and search indexes).
#[async_trait]
pub trait AuditQueryStore: Send + Sync {
    /// Queries matching audit records sorted newest-first.
    async fn query(&self, query: &AuditQuery) -> Result<AuditPage, AuditError>;

    /// Looks up a single audit record by its `UUIDv7` identifier.
    async fn get_by_id(&self, id: Uuid) -> Result<Option<AuditRecord>, AuditError>;
}

/// Synchronous record enricher applied before final privacy enforcement, validation, and sink fan-out.
pub trait AuditEnricher: Send + Sync {
    /// Mutates `record` in place (for example, attaching deployment tags).
    fn enrich(&self, record: &mut AuditRecord);
}

/// No-op audit sink that discards every record successfully.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopAuditSink;

#[async_trait]
impl AuditSink for NoopAuditSink {
    fn name(&self) -> &'static str {
        "noop"
    }

    fn capabilities(&self) -> SinkCapabilities {
        SinkCapabilities::new(SinkKind::Custom)
            .with_batch(true)
            .with_atomic_batch(true)
            .with_idempotent_writes(true)
    }

    async fn write(&self, _record: &AuditRecord) -> Result<(), AuditError> {
        Ok(())
    }
}

#[async_trait]
impl AuditBatchSink for NoopAuditSink {
    async fn write_batch(&self, _records: &[AuditRecord]) -> Result<(), AuditError> {
        Ok(())
    }
}

/// Thread-safe in-memory [`AuditSink`], [`AuditBatchSink`], and [`AuditQueryStore`] for tests and local diagnostics.
#[derive(Debug, Default)]
pub struct MemoryAuditSink {
    records: RwLock<Vec<AuditRecord>>,
}

impl MemoryAuditSink {
    /// Creates an empty in-memory audit collector.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a cloned snapshot of all collected records in insertion order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<AuditRecord> {
        match self.records.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Removes all collected records.
    pub fn clear(&self) {
        match self.records.write() {
            Ok(mut guard) => guard.clear(),
            Err(poisoned) => poisoned.into_inner().clear(),
        }
    }
}

#[async_trait]
impl AuditSink for MemoryAuditSink {
    fn name(&self) -> &'static str {
        "memory"
    }

    fn capabilities(&self) -> SinkCapabilities {
        SinkCapabilities::new(SinkKind::Memory)
            .with_batch(true)
            .with_query(true)
            .with_atomic_batch(true)
    }

    async fn write(&self, record: &AuditRecord) -> Result<(), AuditError> {
        record.validate()?;
        let mut guard = self
            .records
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.push(record.clone());
        Ok(())
    }
}

#[async_trait]
impl AuditBatchSink for MemoryAuditSink {
    async fn write_batch(&self, records: &[AuditRecord]) -> Result<(), AuditError> {
        for record in records {
            record.validate()?;
        }
        let mut guard = self
            .records
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.extend(records.iter().cloned());
        Ok(())
    }
}

#[async_trait]
impl AuditQueryStore for MemoryAuditSink {
    async fn query(&self, query: &AuditQuery) -> Result<AuditPage, AuditError> {
        query.validate()?;
        let guard = self
            .records
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut matched: Vec<&AuditRecord> = guard
            .iter()
            .filter(|rec| matches_query(rec, query))
            .collect();
        matched.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then_with(|| b.id.cmp(&a.id)));
        let total = u64::try_from(matched.len()).unwrap_or(u64::MAX);
        let limit = query.effective_limit();
        let offset_usize = usize::try_from(query.offset).unwrap_or(usize::MAX);
        let items = matched
            .into_iter()
            .skip(offset_usize)
            .take(limit as usize)
            .cloned()
            .collect();
        Ok(AuditPage::new(items, total, limit, query.offset))
    }

    async fn get_by_id(&self, id: Uuid) -> Result<Option<AuditRecord>, AuditError> {
        let guard = self
            .records
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard.iter().find(|rec| rec.id == id).cloned())
    }
}

fn matches_query(record: &AuditRecord, query: &AuditQuery) -> bool {
    if let Some(ref tenant) = query.tenant_id
        && record.tenant_id.as_deref() != Some(tenant.as_str())
    {
        return false;
    }
    if let Some(ref user_id) = query.user_id
        && record.user_id.as_deref() != Some(user_id.as_str())
    {
        return false;
    }
    if let Some(ref user_name) = query.user_name
        && record.user_name.as_deref() != Some(user_name.as_str())
    {
        return false;
    }
    if let Some(ref name) = query.name
        && record.name != *name
    {
        return false;
    }
    if let Some(ref prefix) = query.name_prefix
        && !record.name.starts_with(prefix.as_str())
    {
        return false;
    }
    if let Some(outcome) = query.outcome
        && record.outcome != outcome
    {
        return false;
    }
    if let Some(ref trace_id) = query.trace_id
        && record.otel.trace_id.as_deref() != Some(trace_id.as_str())
    {
        return false;
    }
    if let Some(ref node) = query.node
        && record.node.as_deref() != Some(node.as_str())
    {
        return false;
    }
    if let Some(since) = query.since
        && record.timestamp < since
    {
        return false;
    }
    if let Some(until) = query.until
        && record.timestamp >= until
    {
        return false;
    }
    true
}

/// Audit sink emitting structured [`tracing`] events at `INFO`/`WARN`/`ERROR` severity.
#[cfg(feature = "tracing")]
#[derive(Debug, Default, Clone, Copy)]
pub struct TracingAuditSink;

#[cfg(feature = "tracing")]
#[async_trait]
impl AuditSink for TracingAuditSink {
    fn name(&self) -> &'static str {
        "tracing"
    }

    fn capabilities(&self) -> SinkCapabilities {
        SinkCapabilities::new(SinkKind::Tracing)
    }

    async fn write(&self, record: &AuditRecord) -> Result<(), AuditError> {
        record.validate()?;
        let trace_id = record.otel.trace_id.as_deref().unwrap_or("");
        let span_id = record.otel.span_id.as_deref().unwrap_or("");
        let parent_span_id = record.otel.parent_span_id.as_deref().unwrap_or("");
        let tenant_id = record.tenant_id.as_deref().unwrap_or("");
        let user_id = record.user_id.as_deref().unwrap_or("");
        let user_name = record.user_name.as_deref().unwrap_or("");
        let node = record.node.as_deref().unwrap_or("");
        match record.outcome {
            crate::AuditOutcome::Ok => tracing::info!(
                audit_id = %record.id,
                name = %record.name,
                outcome = record.outcome.as_str(),
                tenant_id,
                user_id,
                user_name,
                node,
                trace_id,
                span_id,
                parent_span_id,
                "audit record"
            ),
            crate::AuditOutcome::Denied => tracing::warn!(
                audit_id = %record.id,
                name = %record.name,
                outcome = record.outcome.as_str(),
                tenant_id,
                user_id,
                user_name,
                node,
                trace_id,
                span_id,
                parent_span_id,
                "audit record"
            ),
            crate::AuditOutcome::Error => tracing::error!(
                audit_id = %record.id,
                name = %record.name,
                outcome = record.outcome.as_str(),
                tenant_id,
                user_id,
                user_name,
                node,
                trace_id,
                span_id,
                parent_span_id,
                "audit record"
            ),
        }
        Ok(())
    }
}
