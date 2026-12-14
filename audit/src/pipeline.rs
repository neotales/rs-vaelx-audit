//! Multi-sink audit routing, synchronous fan-out, and bounded asynchronous batch workers.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use neotales_retry::{Delay, RetryPolicy};
use tokio::sync::{OnceCell, RwLock, mpsc, oneshot};
use tokio::task::JoinHandle;
use uuid::Uuid;
use vaelx_audit_core::{
    AuditBatchSink, AuditEnricher, AuditError, AuditRecord, AuditSink, MAX_AUDIT_NODE_BYTES,
    MAX_AUDIT_RECORD_ENCODED_BYTES, MAX_SERVICE_NAME_BYTES, OtelContext, OtelContextProvider,
    PrivacyPolicy, SinkCapabilities, SinkErrorKind, SinkKind, format_ip, format_user_name,
};

#[cfg(feature = "hash-chain")]
use crate::hash_chain::{ChainState, HashChainSink};
use crate::node::detect_hostname;

/// Default aggregate byte cap per buffered sink queue (`16 MiB`).
pub const DEFAULT_MAX_QUEUE_BYTES: usize = 16 * 1024 * 1024;
/// Default per-sink write timeout (`30s`).
pub const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Event passed to a registered [`BufferedFailureHook`] when a buffered sink drops or fails to
/// persist one or more records.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BufferedFailureEvent {
    /// Logical name of the buffered sink.
    pub sink: String,
    /// Number of affected records.
    pub record_count: usize,
    /// Identifiers of affected records.
    pub record_ids: Vec<Uuid>,
    /// Sanitized failure summary.
    pub error: String,
    /// `true` when rejected at enqueue time (full, byte-capped, oversize, or closed queue).
    pub dropped_on_enqueue: bool,
    /// Delivery-safety classification for the failure.
    pub disposition: SinkErrorKind,
}

/// Optional callback invoked when a buffered sink drops or permanently/uncertainly fails records.
pub type BufferedFailureHook = Arc<dyn Fn(&BufferedFailureEvent) + Send + Sync>;

/// Batching, byte-budget, timeout, and retry configuration for a buffered asynchronous sink worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BufferedSinkConfig {
    /// Bounded queue depth in records before callers receive a rejection.
    pub capacity: usize,
    /// Maximum records grouped into one [`AuditBatchSink::write_batch`] call.
    pub batch_size: usize,
    /// Maximum interval before a partial batch is flushed automatically.
    pub flush_interval: Duration,
    /// Additional retry attempts after an initial transient, known-unapplied failure (`0` = 1 attempt total).
    pub max_retries: u32,
    /// Minimum jittered retry backoff duration.
    pub retry_base_delay: Duration,
    /// Maximum jittered retry backoff duration.
    pub retry_max_delay: Duration,
    /// Maximum encoded byte size permitted for a single queued record.
    pub max_record_bytes: usize,
    /// Aggregate encoded byte budget across queued and currently flushing records for this worker.
    pub max_queue_bytes: usize,
    /// Maximum time allowed for a single `write_batch` or isolated `write` call before treating it
    /// as an uncertain timeout failure.
    pub write_timeout: Duration,
}

impl Default for BufferedSinkConfig {
    fn default() -> Self {
        Self {
            capacity: 2_048,
            batch_size: 64,
            flush_interval: Duration::from_secs(2),
            max_retries: 3,
            retry_base_delay: Duration::from_millis(25),
            retry_max_delay: Duration::from_secs(2),
            max_record_bytes: MAX_AUDIT_RECORD_ENCODED_BYTES,
            max_queue_bytes: DEFAULT_MAX_QUEUE_BYTES,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
        }
    }
}

impl BufferedSinkConfig {
    /// Creates a [`BufferedSinkConfig`] with default settings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets [`Self::capacity`].
    #[must_use]
    pub const fn with_capacity(mut self, capacity: usize) -> Self {
        self.capacity = capacity;
        self
    }

    /// Sets [`Self::batch_size`].
    #[must_use]
    pub const fn with_batch_size(mut self, batch_size: usize) -> Self {
        self.batch_size = batch_size;
        self
    }

    /// Sets [`Self::flush_interval`].
    #[must_use]
    pub const fn with_flush_interval(mut self, flush_interval: Duration) -> Self {
        self.flush_interval = flush_interval;
        self
    }

    /// Sets [`Self::max_retries`].
    #[must_use]
    pub const fn with_max_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries;
        self
    }

    /// Sets [`Self::retry_base_delay`].
    #[must_use]
    pub const fn with_retry_base_delay(mut self, delay: Duration) -> Self {
        self.retry_base_delay = delay;
        self
    }

    /// Sets [`Self::retry_max_delay`].
    #[must_use]
    pub const fn with_retry_max_delay(mut self, delay: Duration) -> Self {
        self.retry_max_delay = delay;
        self
    }

    /// Sets [`Self::max_record_bytes`].
    #[must_use]
    pub const fn with_max_record_bytes(mut self, bytes: usize) -> Self {
        self.max_record_bytes = bytes;
        self
    }

    /// Sets [`Self::max_queue_bytes`].
    #[must_use]
    pub const fn with_max_queue_bytes(mut self, bytes: usize) -> Self {
        self.max_queue_bytes = bytes;
        self
    }

    /// Sets [`Self::write_timeout`].
    #[must_use]
    pub const fn with_write_timeout(mut self, timeout: Duration) -> Self {
        self.write_timeout = timeout;
        self
    }
}

/// Dispatch outcome classification for one sink during [`AuditPipeline::emit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SinkDisposition {
    /// Synchronously persisted by an inline sink.
    Written,
    /// Enqueued to a buffered background worker (delivery is asynchronous and volatile in memory).
    Enqueued,
    /// Rejected, dropped, or failed before/during dispatch.
    Rejected,
}

/// Outcome observed for one sink during [`AuditPipeline::emit`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SinkDispatchResult {
    /// Logical sink name.
    pub sink: String,
    /// Delivery disposition for this sink.
    pub disposition: SinkDisposition,
    /// Sanitized failure detail when `disposition` is [`SinkDisposition::Rejected`].
    pub error: Option<String>,
}

impl SinkDispatchResult {
    /// Constructs a [`SinkDisposition::Written`] outcome.
    #[must_use]
    pub fn written(sink: impl Into<String>) -> Self {
        Self {
            sink: sink.into(),
            disposition: SinkDisposition::Written,
            error: None,
        }
    }

    /// Constructs a [`SinkDisposition::Enqueued`] outcome.
    #[must_use]
    pub fn enqueued(sink: impl Into<String>) -> Self {
        Self {
            sink: sink.into(),
            disposition: SinkDisposition::Enqueued,
            error: None,
        }
    }

    /// Constructs a [`SinkDisposition::Rejected`] outcome.
    #[must_use]
    pub fn rejected(sink: impl Into<String>, error: impl Into<String>) -> Self {
        Self {
            sink: sink.into(),
            disposition: SinkDisposition::Rejected,
            error: Some(error.into()),
        }
    }

    /// Returns `true` when the sink accepted the record (`Written` or `Enqueued`).
    #[must_use]
    pub const fn is_accepted(&self) -> bool {
        matches!(
            self.disposition,
            SinkDisposition::Written | SinkDisposition::Enqueued
        )
    }

    /// Returns `true` when the record was persisted synchronously.
    #[must_use]
    pub const fn is_written(&self) -> bool {
        matches!(self.disposition, SinkDisposition::Written)
    }

    /// Returns `true` when the record was enqueued to a background worker.
    #[must_use]
    pub const fn is_enqueued(&self) -> bool {
        matches!(self.disposition, SinkDisposition::Enqueued)
    }

    /// Returns `true` when the sink rejected or dropped the record.
    #[must_use]
    pub const fn is_rejected(&self) -> bool {
        matches!(self.disposition, SinkDisposition::Rejected)
    }
}

/// Aggregated result returned by [`AuditPipeline::emit`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DispatchReport {
    /// Identifier of the emitted [`AuditRecord`].
    pub record_id: Uuid,
    /// Per-sink dispatch summary.
    pub outcomes: Vec<SinkDispatchResult>,
}

impl DispatchReport {
    /// Creates a new dispatch report.
    #[must_use]
    pub const fn new(record_id: Uuid, outcomes: Vec<SinkDispatchResult>) -> Self {
        Self {
            record_id,
            outcomes,
        }
    }

    /// Returns `true` when every configured sink accepted (`Written` or `Enqueued`) the record.
    #[must_use]
    pub fn all_accepted(&self) -> bool {
        !self.outcomes.is_empty() && self.outcomes.iter().all(SinkDispatchResult::is_accepted)
    }

    /// Returns `true` when at least one sink rejected or dropped the record.
    #[must_use]
    pub fn has_rejections(&self) -> bool {
        self.outcomes.iter().any(SinkDispatchResult::is_rejected)
    }
}

/// Error returned by [`AuditPipeline::emit`], preserving partial per-sink [`DispatchReport`]
/// outcomes whenever dispatch began.
#[derive(Debug)]
pub struct EmitError {
    error: AuditError,
    report: DispatchReport,
}

impl fmt::Display for EmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for EmitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

impl EmitError {
    /// Constructs an [`EmitError`] carrying an [`AuditError`] and partial [`DispatchReport`].
    #[must_use]
    pub const fn new(error: AuditError, report: DispatchReport) -> Self {
        Self { error, report }
    }

    /// Returns the underlying [`AuditError`].
    #[must_use]
    pub const fn error(&self) -> &AuditError {
        &self.error
    }

    /// Returns the partial per-sink [`DispatchReport`] captured during emission.
    #[must_use]
    pub const fn report(&self) -> &DispatchReport {
        &self.report
    }

    /// Consumes this error into its underlying `(AuditError, DispatchReport)` parts.
    #[must_use]
    pub fn into_parts(self) -> (AuditError, DispatchReport) {
        (self.error, self.report)
    }

    /// Consumes this error into the underlying [`AuditError`].
    #[must_use]
    pub fn into_error(self) -> AuditError {
        self.error
    }
}

impl From<EmitError> for AuditError {
    fn from(value: EmitError) -> Self {
        value.error
    }
}

struct QueuedRecord {
    record: AuditRecord,
    bytes: usize,
}

enum WorkerMsg {
    Record(Box<QueuedRecord>),
    Flush(oneshot::Sender<()>),
    Shutdown(oneshot::Sender<()>),
}

#[derive(Debug, Default)]
struct FailureSummary {
    failed_records: u64,
    failed_batches: u64,
    first_error: Option<String>,
    first_kind: Option<SinkErrorKind>,
    panicked: bool,
}

#[derive(Debug, Default)]
struct WorkerFailureTracker {
    summary: Mutex<FailureSummary>,
}

impl WorkerFailureTracker {
    fn record_failure(&self, count: usize, kind: SinkErrorKind, error: &str) {
        let mut guard = self
            .summary
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.failed_records = guard
            .failed_records
            .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
        guard.failed_batches = guard.failed_batches.saturating_add(1);
        if guard.first_error.is_none() {
            guard.first_error = Some(error.to_owned());
            guard.first_kind = Some(kind);
        } else if kind == SinkErrorKind::Uncertain {
            guard.first_kind = Some(SinkErrorKind::Uncertain);
        }
    }

    fn record_panic(&self) {
        let mut guard = self
            .summary
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.panicked = true;
        if guard.first_error.is_none() {
            guard.first_error = Some("buffered sink worker panicked".to_owned());
            guard.first_kind = Some(SinkErrorKind::Uncertain);
        } else {
            guard.first_kind = Some(SinkErrorKind::Uncertain);
        }
    }

    fn snapshot(&self) -> Option<(SinkErrorKind, String)> {
        let guard = self
            .summary
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.failed_records == 0 && guard.failed_batches == 0 && !guard.panicked {
            return None;
        }
        let kind = guard.first_kind.unwrap_or(SinkErrorKind::Permanent);
        let detail = guard
            .first_error
            .as_deref()
            .unwrap_or("buffered worker failure");
        let summary = if guard.panicked && guard.failed_records == 0 {
            detail.to_owned()
        } else {
            format!(
                "{} record(s) failed/dropped across {} event(s): {detail}",
                guard.failed_records, guard.failed_batches
            )
        };
        Some((kind, summary))
    }

    fn as_error(&self, sink_name: &str) -> Option<AuditError> {
        let (kind, msg) = self.snapshot()?;
        Some(match kind {
            SinkErrorKind::Uncertain => AuditError::uncertain_sink(sink_name, msg),
            _ => AuditError::sink(sink_name, msg),
        })
    }
}

struct BufferedHandle {
    name: String,
    tx: mpsc::Sender<WorkerMsg>,
    task: tokio::sync::Mutex<Option<JoinHandle<()>>>,
    queued_bytes: Arc<AtomicUsize>,
    max_record_bytes: usize,
    max_queue_bytes: usize,
    tracker: Arc<WorkerFailureTracker>,
    failure_hook: Option<BufferedFailureHook>,
}

impl BufferedHandle {
    async fn ensure_joined(&self) {
        let mut guard = self.task.lock().await;
        if let Some(join_handle) = guard.take()
            && let Err(join_err) = join_handle.await
        {
            if join_err.is_panic() {
                self.tracker.record_panic();
            } else {
                self.tracker.record_failure(
                    0,
                    SinkErrorKind::Uncertain,
                    "buffered worker task cancelled unexpectedly",
                );
            }
        }
    }

    fn notify_drop(&self, record_id: Uuid, kind: SinkErrorKind, error: &str) {
        self.tracker.record_failure(1, kind, error);
        if let Some(ref hook) = self.failure_hook {
            hook(&BufferedFailureEvent {
                sink: self.name.clone(),
                record_count: 1,
                record_ids: vec![record_id],
                error: error.to_owned(),
                dropped_on_enqueue: true,
                disposition: kind,
            });
        }
    }
}

#[derive(Debug, Clone)]
struct ShutdownOutcome {
    failure: Option<(String, SinkErrorKind, String)>,
}

impl ShutdownOutcome {
    fn to_result(&self) -> Result<(), AuditError> {
        match &self.failure {
            None => Ok(()),
            Some((sink, SinkErrorKind::Uncertain, msg)) => {
                Err(AuditError::uncertain_sink(sink.clone(), msg.clone()))
            }
            Some((sink, _, msg)) => Err(AuditError::sink(sink.clone(), msg.clone())),
        }
    }
}

/// Builder for [`AuditPipeline`].
pub struct AuditPipelineBuilder {
    sync_sinks: Vec<Arc<dyn AuditSink>>,
    buffered_sinks: Vec<(Arc<dyn AuditBatchSink>, BufferedSinkConfig)>,
    #[cfg(feature = "hash-chain")]
    chained_sink: Option<Arc<HashChainSink>>,
    #[cfg(feature = "hash-chain")]
    chained_raw: Option<(Arc<dyn AuditSink>, String)>,
    #[cfg(feature = "hash-chain")]
    multiple_chained_sinks: bool,
    enrichers: Vec<Arc<dyn AuditEnricher>>,
    otel_provider: Option<Arc<dyn OtelContextProvider>>,
    privacy: PrivacyPolicy,
    node: Option<String>,
    auto_detect_node: bool,
    service_name: Option<String>,
    fail_on_sync_error: bool,
    sync_write_timeout: Option<Duration>,
    failure_hook: Option<BufferedFailureHook>,
}

impl fmt::Debug for AuditPipelineBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditPipelineBuilder")
            .field("sync_sinks", &self.sync_sinks.len())
            .field("buffered_sinks", &self.buffered_sinks.len())
            .field("enrichers", &self.enrichers.len())
            .field("privacy", &self.privacy)
            .field("node", &self.node)
            .field("auto_detect_node", &self.auto_detect_node)
            .field("service_name", &self.service_name)
            .field("fail_on_sync_error", &self.fail_on_sync_error)
            .field("sync_write_timeout", &self.sync_write_timeout)
            .finish_non_exhaustive()
    }
}

impl Default for AuditPipelineBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditPipelineBuilder {
    /// Creates an empty pipeline builder with default privacy (`Masked` username, `Full` IP)
    /// and automatic hostname detection enabled.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sync_sinks: Vec::new(),
            buffered_sinks: Vec::new(),
            #[cfg(feature = "hash-chain")]
            chained_sink: None,
            #[cfg(feature = "hash-chain")]
            chained_raw: None,
            #[cfg(feature = "hash-chain")]
            multiple_chained_sinks: false,
            enrichers: Vec::new(),
            otel_provider: None,
            privacy: PrivacyPolicy::default(),
            node: None,
            auto_detect_node: true,
            service_name: None,
            fail_on_sync_error: true,
            sync_write_timeout: Some(DEFAULT_WRITE_TIMEOUT),
            failure_hook: None,
        }
    }

    /// Registers a synchronous [`AuditSink`] executed inline on every [`AuditPipeline::emit`].
    #[must_use]
    pub fn with_sync_sink(mut self, sink: Arc<dyn AuditSink>) -> Self {
        self.sync_sinks.push(sink);
        self
    }

    /// Registers an [`AuditBatchSink`] driven by a bounded background batching worker with retries.
    #[must_use]
    pub fn with_buffered_sink(
        mut self,
        sink: Arc<dyn AuditBatchSink>,
        config: BufferedSinkConfig,
    ) -> Self {
        self.buffered_sinks.push((sink, config));
        self
    }

    /// Registers an already-constructed authoritative [`HashChainSink`] as the single serialized
    /// hash-chained sink.
    ///
    /// Other sync or buffered sinks registered on the same pipeline act as mirrors that receive
    /// the sealed record only after the authoritative chained write commits.
    #[cfg(feature = "hash-chain")]
    #[must_use]
    pub fn with_chained_sink(mut self, sink: Arc<HashChainSink>) -> Self {
        if self.chained_sink.is_some() || self.chained_raw.is_some() {
            self.multiple_chained_sinks = true;
        }
        self.chained_sink = Some(sink);
        self
    }

    /// Registers an authoritative [`AuditSink`] wrapped in a serialized [`HashChainSink`]
    /// anchored at `seed_hash` (for example `GENESIS_CHAIN_HASH`).
    #[cfg(feature = "hash-chain")]
    #[must_use]
    pub fn with_chained_sync_sink(
        mut self,
        sink: Arc<dyn AuditSink>,
        seed_hash: impl Into<String>,
    ) -> Self {
        if self.chained_sink.is_some() || self.chained_raw.is_some() {
            self.multiple_chained_sinks = true;
        }
        self.chained_raw = Some((sink, seed_hash.into()));
        self
    }

    /// Appends a custom [`AuditEnricher`] invoked before final privacy enforcement, validation, and
    /// sink delivery.
    #[must_use]
    pub fn with_enricher(mut self, enricher: Arc<dyn AuditEnricher>) -> Self {
        self.enrichers.push(enricher);
        self
    }

    /// Registers an ambient [`OtelContextProvider`] used to fill missing trace/span fields when
    /// trace identities agree or no explicit correlation exists.
    #[must_use]
    pub fn with_otel_provider(mut self, provider: Arc<dyn OtelContextProvider>) -> Self {
        self.otel_provider = Some(provider);
        self
    }

    /// Sets the [`PrivacyPolicy`] enforced after mutable enrichers and before validation/sealing.
    #[must_use]
    pub const fn with_privacy(mut self, privacy: PrivacyPolicy) -> Self {
        self.privacy = privacy;
        self
    }

    /// Sets an explicit execution node hostname instead of OS auto-detection.
    #[must_use]
    pub fn with_node(mut self, node: impl Into<String>) -> Self {
        self.node = Some(node.into().trim().to_owned());
        self
    }

    /// Enables or disables automatic hostname population when `record.node` is `None`.
    #[must_use]
    pub const fn auto_detect_node(mut self, enabled: bool) -> Self {
        self.auto_detect_node = enabled;
        self
    }

    /// Sets default `otel.service_name` when omitted by the record and `OTel` provider.
    #[must_use]
    pub fn with_service_name(mut self, service_name: impl Into<String>) -> Self {
        self.service_name = Some(service_name.into().trim().to_owned());
        self
    }

    /// Controls whether a synchronous sink error fails [`AuditPipeline::emit`] (`true` by default).
    #[must_use]
    pub const fn fail_on_sync_error(mut self, enabled: bool) -> Self {
        self.fail_on_sync_error = enabled;
        self
    }

    /// Sets an optional timeout applied to synchronous inline sink writes (`30s` by default).
    #[must_use]
    pub const fn with_sync_write_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.sync_write_timeout = timeout;
        self
    }

    /// Registers an observer hook invoked whenever a buffered sink drops or fails records.
    #[must_use]
    pub fn with_failure_handler(mut self, hook: BufferedFailureHook) -> Self {
        self.failure_hook = Some(hook);
        self
    }

    /// Validates configuration and constructs the [`AuditPipeline`], spawning background workers
    /// only after all checks pass.
    ///
    /// # Errors
    /// Returns [`AuditError::Validation`] if no sinks are configured, if any config field (capacity,
    /// batch size, timer, byte budget, retry policy, node, service name, or chain seed) is
    /// invalid, or if buffered sinks are configured without an active Tokio runtime.
    pub fn build(self) -> Result<AuditPipeline, AuditError> {
        #[cfg(feature = "hash-chain")]
        let has_chained = self.chained_sink.is_some() || self.chained_raw.is_some();
        #[cfg(not(feature = "hash-chain"))]
        let has_chained = false;

        if !has_chained && self.sync_sinks.is_empty() && self.buffered_sinks.is_empty() {
            return Err(AuditError::Validation(
                "audit pipeline requires at least one sink".to_owned(),
            ));
        }

        if let Some(ref node) = self.node
            && (node.is_empty() || node.len() > MAX_AUDIT_NODE_BYTES || node.contains('\0'))
        {
            return Err(AuditError::Validation(format!(
                "pipeline node must be 1..={MAX_AUDIT_NODE_BYTES} bytes without NUL"
            )));
        }

        if let Some(ref service_name) = self.service_name
            && (service_name.is_empty()
                || service_name.len() > MAX_SERVICE_NAME_BYTES
                || service_name.contains('\0'))
        {
            return Err(AuditError::Validation(format!(
                "pipeline service_name must be 1..={MAX_SERVICE_NAME_BYTES} bytes without NUL"
            )));
        }

        if let Some(timeout) = self.sync_write_timeout
            && timeout.is_zero()
        {
            return Err(AuditError::Validation(
                "pipeline sync_write_timeout must be greater than zero".to_owned(),
            ));
        }

        #[cfg(feature = "hash-chain")]
        let chained_sink = {
            if self.multiple_chained_sinks {
                return Err(AuditError::Validation(
                    "audit pipeline permits at most one authoritative chained sink".to_owned(),
                ));
            }
            if let Some(existing) = self.chained_sink {
                Some(existing)
            } else if let Some((raw_sink, seed)) = self.chained_raw {
                let wrapped = HashChainSink::with_seed_hash(raw_sink, seed)?
                    .with_write_timeout(self.sync_write_timeout)?;
                Some(Arc::new(wrapped))
            } else {
                None
            }
        };

        let mut validated_buffered = Vec::with_capacity(self.buffered_sinks.len());
        for (sink, cfg) in self.buffered_sinks {
            let policy = validate_buffered_config(&cfg)?;
            validated_buffered.push((sink, cfg, policy));
        }

        if !validated_buffered.is_empty() && tokio::runtime::Handle::try_current().is_err() {
            return Err(AuditError::Validation(
                "buffered audit sinks require an active Tokio runtime".to_owned(),
            ));
        }

        let detected_node = if self.node.is_some() {
            self.node
        } else if self.auto_detect_node {
            detect_hostname().filter(|n| n.len() <= MAX_AUDIT_NODE_BYTES && !n.contains('\0'))
        } else {
            None
        };

        let buffered_handles = validated_buffered
            .into_iter()
            .map(|(sink, cfg, policy)| {
                spawn_buffered_worker(sink, cfg, policy, self.failure_hook.clone())
            })
            .collect();

        Ok(AuditPipeline {
            #[cfg(feature = "hash-chain")]
            chained_sink,
            sync_sinks: self.sync_sinks,
            buffered_sinks: buffered_handles,
            enrichers: self.enrichers,
            otel_provider: self.otel_provider,
            privacy: self.privacy,
            default_node: detected_node,
            default_service_name: self.service_name,
            fail_on_sync_error: self.fail_on_sync_error,
            sync_write_timeout: self.sync_write_timeout,
            closing: AtomicBool::new(false),
            admission: RwLock::new(false),
            shutdown_result: OnceCell::new(),
        })
    }
}

fn validate_buffered_config(cfg: &BufferedSinkConfig) -> Result<RetryPolicy, AuditError> {
    if cfg.capacity == 0 {
        return Err(AuditError::Validation(
            "buffered sink capacity must be greater than zero".to_owned(),
        ));
    }
    if cfg.batch_size == 0 {
        return Err(AuditError::Validation(
            "buffered sink batch_size must be greater than zero".to_owned(),
        ));
    }
    if cfg.flush_interval.is_zero() {
        return Err(AuditError::Validation(
            "buffered sink flush_interval must be greater than zero".to_owned(),
        ));
    }
    if cfg.write_timeout.is_zero() {
        return Err(AuditError::Validation(
            "buffered sink write_timeout must be greater than zero".to_owned(),
        ));
    }
    if cfg.max_record_bytes == 0 || cfg.max_record_bytes > MAX_AUDIT_RECORD_ENCODED_BYTES {
        return Err(AuditError::Validation(format!(
            "buffered sink max_record_bytes must be 1..={MAX_AUDIT_RECORD_ENCODED_BYTES}"
        )));
    }
    if cfg.max_queue_bytes < cfg.max_record_bytes {
        return Err(AuditError::Validation(
            "buffered sink max_queue_bytes must be at least max_record_bytes".to_owned(),
        ));
    }
    let max_attempts = cfg.max_retries.checked_add(1).ok_or_else(|| {
        AuditError::Validation("buffered sink max_retries overflows u32::MAX".to_owned())
    })?;
    RetryPolicy::new(
        max_attempts,
        Delay::decorrelated_jitter(cfg.retry_base_delay, cfg.retry_max_delay),
    )
    .map_err(|err| AuditError::Validation(format!("invalid retry policy: {err}")))
}

/// Enriching, privacy-enforcing, multi-sink audit router.
pub struct AuditPipeline {
    #[cfg(feature = "hash-chain")]
    chained_sink: Option<Arc<HashChainSink>>,
    sync_sinks: Vec<Arc<dyn AuditSink>>,
    buffered_sinks: Vec<BufferedHandle>,
    enrichers: Vec<Arc<dyn AuditEnricher>>,
    otel_provider: Option<Arc<dyn OtelContextProvider>>,
    privacy: PrivacyPolicy,
    default_node: Option<String>,
    default_service_name: Option<String>,
    fail_on_sync_error: bool,
    sync_write_timeout: Option<Duration>,
    closing: AtomicBool,
    admission: RwLock<bool>,
    shutdown_result: OnceCell<ShutdownOutcome>,
}

impl fmt::Debug for AuditPipeline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditPipeline")
            .field("sync_sinks", &self.sync_sinks.len())
            .field("buffered_sinks", &self.buffered_sinks.len())
            .field("privacy", &self.privacy)
            .field("default_node", &self.default_node)
            .field("default_service_name", &self.default_service_name)
            .field("fail_on_sync_error", &self.fail_on_sync_error)
            .finish_non_exhaustive()
    }
}

impl AuditPipeline {
    /// Returns a new [`AuditPipelineBuilder`].
    #[must_use]
    pub fn builder() -> AuditPipelineBuilder {
        AuditPipelineBuilder::new()
    }

    /// Returns the current [`ChainState`] when an authoritative hash-chain sink is configured.
    #[cfg(feature = "hash-chain")]
    pub async fn chain_state(&self) -> Option<ChainState> {
        match &self.chained_sink {
            Some(sink) => Some(sink.state().await),
            None => None,
        }
    }

    /// Reconciles a halted authoritative hash-chain sink to an externally verified persisted head
    /// and record count.
    ///
    /// # Errors
    /// Returns [`AuditError::Unsupported`] if no authoritative hash-chain sink is configured, or
    /// [`AuditError::Validation`] if `confirmed_head_hash` is malformed.
    #[cfg(feature = "hash-chain")]
    pub async fn reconcile_chain(
        &self,
        confirmed_head_hash: impl Into<String>,
        confirmed_count: u64,
    ) -> Result<(), AuditError> {
        let Some(ref chained) = self.chained_sink else {
            return Err(AuditError::Unsupported(
                "pipeline has no authoritative hash-chain sink".to_owned(),
            ));
        };
        chained
            .reconcile(confirmed_head_hash, confirmed_count)
            .await
    }

    /// Enriches, enforces final privacy policy, validates, seals (if hash-chained), and dispatches
    /// `record` across all configured sinks.
    ///
    /// # Errors
    /// Returns [`EmitError`] carrying [`AuditError::Closed`] after shutdown,
    /// [`AuditError::Validation`] / [`AuditError::Serialization`] for invalid records, or the
    /// authoritative/first synchronous sink error (with partial [`DispatchReport`]) when failing.
    pub async fn emit(&self, mut record: AuditRecord) -> Result<DispatchReport, EmitError> {
        let record_id = record.id;
        let empty_report = || DispatchReport::new(record_id, Vec::new());

        if self.closing.load(Ordering::Acquire) {
            return Err(EmitError::new(AuditError::Closed, empty_report()));
        }
        let gate = self.admission.read().await;
        if *gate {
            return Err(EmitError::new(AuditError::Closed, empty_report()));
        }

        self.prepare_record(&mut record);
        if let Err(err) = record.validate() {
            return Err(EmitError::new(err, empty_report()));
        }

        #[cfg(feature = "hash-chain")]
        let chained_len = usize::from(self.chained_sink.is_some());
        #[cfg(not(feature = "hash-chain"))]
        let chained_len = 0_usize;

        let mut outcomes =
            Vec::with_capacity(chained_len + self.sync_sinks.len() + self.buffered_sinks.len());

        #[cfg(feature = "hash-chain")]
        if let Some(ref chained) = self.chained_sink
            && let Err(err) = chained.append(&mut record).await
        {
            self.record_chained_failure(chained.name(), &err.to_string(), &mut outcomes);
            return Err(EmitError::new(
                err,
                DispatchReport::new(record_id, outcomes),
            ));
        }
        #[cfg(feature = "hash-chain")]
        if let Some(ref chained) = self.chained_sink {
            outcomes.push(SinkDispatchResult::written(chained.name()));
        }

        let first_sync_err = self.dispatch_sync_sinks(&record, &mut outcomes).await;

        if !self.buffered_sinks.is_empty() {
            let encoded_bytes = match record.encoded_bytes() {
                Ok(bytes) => bytes,
                Err(err) => {
                    return Err(EmitError::new(
                        err,
                        DispatchReport::new(record_id, outcomes),
                    ));
                }
            };
            self.dispatch_buffered_sinks(&record, encoded_bytes, &mut outcomes);
        }

        drop(gate);
        let report = DispatchReport::new(record_id, outcomes);
        if self.fail_on_sync_error
            && let Some(err) = first_sync_err
        {
            return Err(EmitError::new(err, report));
        }

        Ok(report)
    }

    #[cfg(feature = "hash-chain")]
    fn record_chained_failure(
        &self,
        chained_name: &str,
        message: &str,
        outcomes: &mut Vec<SinkDispatchResult>,
    ) {
        outcomes.push(SinkDispatchResult::rejected(chained_name, message));
        for sink in &self.sync_sinks {
            outcomes.push(SinkDispatchResult::rejected(
                sink.name(),
                "skipped after authoritative chained sink failure",
            ));
        }
        for handle in &self.buffered_sinks {
            outcomes.push(SinkDispatchResult::rejected(
                &handle.name,
                "skipped after authoritative chained sink failure",
            ));
        }
    }

    async fn dispatch_sync_sinks(
        &self,
        record: &AuditRecord,
        outcomes: &mut Vec<SinkDispatchResult>,
    ) -> Option<AuditError> {
        let mut first_sync_err: Option<AuditError> = None;
        for sink in &self.sync_sinks {
            let write_res = match self.sync_write_timeout {
                Some(timeout) => {
                    if let Ok(res) = tokio::time::timeout(timeout, sink.write(record)).await {
                        res
                    } else {
                        Err(AuditError::uncertain_sink(
                            sink.name(),
                            format!("synchronous sink write timed out after {timeout:?}"),
                        ))
                    }
                }
                None => sink.write(record).await,
            };

            match write_res {
                Ok(()) => outcomes.push(SinkDispatchResult::written(sink.name())),
                Err(err) => {
                    outcomes.push(SinkDispatchResult::rejected(sink.name(), err.to_string()));
                    if first_sync_err.is_none() {
                        first_sync_err = Some(err);
                    }
                }
            }
        }
        first_sync_err
    }

    fn dispatch_buffered_sinks(
        &self,
        record: &AuditRecord,
        encoded_bytes: usize,
        outcomes: &mut Vec<SinkDispatchResult>,
    ) {
        let record_id = record.id;
        for handle in &self.buffered_sinks {
            if encoded_bytes > handle.max_record_bytes {
                let msg = format!(
                    "record encoded size ({encoded_bytes} B) exceeds sink max_record_bytes ({} B)",
                    handle.max_record_bytes
                );
                handle.notify_drop(record_id, SinkErrorKind::Permanent, &msg);
                outcomes.push(SinkDispatchResult::rejected(&handle.name, msg));
                continue;
            }

            if !try_reserve_bytes(&handle.queued_bytes, handle.max_queue_bytes, encoded_bytes) {
                let msg = format!(
                    "buffered queue byte budget ({} B) exceeded",
                    handle.max_queue_bytes
                );
                #[cfg(feature = "tracing")]
                tracing::warn!(
                    sink = %handle.name,
                    audit_id = %record_id,
                    bytes = encoded_bytes,
                    "buffered audit sink dropped record (queue byte budget full)"
                );
                handle.notify_drop(record_id, SinkErrorKind::Permanent, &msg);
                outcomes.push(SinkDispatchResult::rejected(&handle.name, msg));
                continue;
            }

            let queued = Box::new(QueuedRecord {
                record: record.clone(),
                bytes: encoded_bytes,
            });
            match handle.tx.try_send(WorkerMsg::Record(queued)) {
                Ok(()) => outcomes.push(SinkDispatchResult::enqueued(&handle.name)),
                Err(err) => {
                    handle
                        .queued_bytes
                        .fetch_sub(encoded_bytes, Ordering::AcqRel);
                    let msg = err.to_string();
                    #[cfg(feature = "tracing")]
                    tracing::warn!(
                        sink = %handle.name,
                        audit_id = %record_id,
                        error = %err,
                        "buffered audit sink dropped record"
                    );
                    handle.notify_drop(record_id, SinkErrorKind::Permanent, &msg);
                    outcomes.push(SinkDispatchResult::rejected(&handle.name, msg));
                }
            }
        }
    }

    /// Flushes all pending batches queued before this call and checks for any worker failures or
    /// dropped records.
    ///
    /// # Errors
    /// Returns [`AuditError::Closed`] if shutdown has begun, or an [`AuditError`] summarizing any
    /// buffered worker failure, drop, timeout, or panic.
    pub async fn flush(&self) -> Result<(), AuditError> {
        if self.closing.load(Ordering::Acquire) {
            return Err(AuditError::Closed);
        }
        let gate = self.admission.read().await;
        if *gate {
            return Err(AuditError::Closed);
        }

        let mut waiters = Vec::with_capacity(self.buffered_sinks.len());
        for (idx, handle) in self.buffered_sinks.iter().enumerate() {
            let (tx, rx) = oneshot::channel();
            if handle.tx.send(WorkerMsg::Flush(tx)).await.is_ok() {
                waiters.push((idx, Some(rx)));
            } else {
                waiters.push((idx, None));
            }
        }
        drop(gate);

        for (idx, maybe_rx) in waiters {
            let handle = &self.buffered_sinks[idx];
            match maybe_rx {
                Some(rx) => {
                    if rx.await.is_err() {
                        handle.ensure_joined().await;
                    }
                }
                None => {
                    handle.ensure_joined().await;
                }
            }
        }

        self.check_buffered_failures()
    }

    /// Closes admission, drains in-flight emits, flushes all remaining buffered records, joins
    /// workers once, and shares the final outcome across repeated calls.
    ///
    /// # Errors
    /// Returns an [`AuditError`] if any buffered worker experienced drops, write failures,
    /// timeouts, or panics during its lifetime.
    pub async fn shutdown(&self) -> Result<(), AuditError> {
        let outcome = self
            .shutdown_result
            .get_or_init(|| async { self.shutdown_inner().await })
            .await;
        outcome.to_result()
    }

    async fn shutdown_inner(&self) -> ShutdownOutcome {
        self.closing.store(true, Ordering::Release);
        {
            let mut gate = self.admission.write().await;
            *gate = true;
        }

        for handle in &self.buffered_sinks {
            let (tx, rx) = oneshot::channel();
            if handle.tx.send(WorkerMsg::Shutdown(tx)).await.is_ok() {
                let _ = rx.await;
            }
            handle.ensure_joined().await;
        }

        let failure = self.buffered_sinks.iter().find_map(|handle| {
            handle
                .tracker
                .snapshot()
                .map(|(kind, msg)| (handle.name.clone(), kind, msg))
        });

        ShutdownOutcome { failure }
    }

    fn check_buffered_failures(&self) -> Result<(), AuditError> {
        for handle in &self.buffered_sinks {
            if let Some(err) = handle.tracker.as_error(&handle.name) {
                return Err(err);
            }
        }
        Ok(())
    }

    fn prepare_record(&self, record: &mut AuditRecord) {
        if record.node.is_none() {
            record.node.clone_from(&self.default_node);
        }

        if let Some(ref provider) = self.otel_provider
            && let Some(ambient) = provider.current()
        {
            merge_otel(&mut record.otel, &ambient);
        }

        if record.otel.service_name.is_none() {
            record
                .otel
                .service_name
                .clone_from(&self.default_service_name);
        }

        for enricher in &self.enrichers {
            enricher.enrich(record);
        }

        // Apply privacy after mutable enrichers so no enricher can restore omitted/raw PII.
        record.user_name =
            format_user_name(record.user_name.as_deref(), self.privacy.user_name_mode);
        record.ip = format_ip(record.ip.as_deref(), self.privacy.ip_mode);
    }
}

#[async_trait]
impl AuditSink for AuditPipeline {
    fn name(&self) -> &'static str {
        "pipeline"
    }

    fn capabilities(&self) -> SinkCapabilities {
        SinkCapabilities::new(SinkKind::Custom)
    }

    async fn write(&self, record: &AuditRecord) -> Result<(), AuditError> {
        let report = self.emit(record.clone()).await?;
        if !report.all_accepted() {
            let detail = report
                .outcomes
                .iter()
                .filter(|o| o.is_rejected())
                .map(|o| format!("{}: {}", o.sink, o.error.as_deref().unwrap_or("rejected")))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(AuditError::sink("pipeline", detail));
        }
        Ok(())
    }
}

fn try_reserve_bytes(queued: &AtomicUsize, limit: usize, delta: usize) -> bool {
    queued
        .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            let next = current.checked_add(delta)?;
            (next <= limit).then_some(next)
        })
        .is_ok()
}

fn merge_otel(target: &mut OtelContext, ambient: &OtelContext) {
    let ambient_corr_ok = ambient.validate().is_ok();
    if !target.has_trace_correlation() {
        if ambient_corr_ok {
            target.trace_id.clone_from(&ambient.trace_id);
            target.span_id.clone_from(&ambient.span_id);
            target.parent_span_id.clone_from(&ambient.parent_span_id);
            target.trace_flags = ambient.trace_flags;
            target.trace_state.clone_from(&ambient.trace_state);
        }
    } else if ambient_corr_ok
        && let (Some(target_trace), Some(ambient_trace)) =
            (target.trace_id.as_deref(), ambient.trace_id.as_deref())
        && target_trace.eq_ignore_ascii_case(ambient_trace)
    {
        if target.span_id.is_none() {
            target.span_id.clone_from(&ambient.span_id);
        }
        if target.parent_span_id.is_none() {
            target.parent_span_id.clone_from(&ambient.parent_span_id);
        }
        if target.trace_flags.is_none() {
            target.trace_flags = ambient.trace_flags;
        }
        if target.trace_state.is_none() {
            target.trace_state.clone_from(&ambient.trace_state);
        }
    }

    if target.service_name.is_none() {
        target.service_name.clone_from(&ambient.service_name);
    }
}

fn spawn_buffered_worker(
    sink: Arc<dyn AuditBatchSink>,
    config: BufferedSinkConfig,
    policy: RetryPolicy,
    failure_hook: Option<BufferedFailureHook>,
) -> BufferedHandle {
    let name = sink.name().to_owned();
    let (tx, mut rx) = mpsc::channel::<WorkerMsg>(config.capacity);
    let queued_bytes = Arc::new(AtomicUsize::new(0));
    let tracker = Arc::new(WorkerFailureTracker::default());

    let worker_name = name.clone();
    let worker_bytes = Arc::clone(&queued_bytes);
    let worker_tracker = Arc::clone(&tracker);
    let worker_hook = failure_hook.clone();

    let task = tokio::spawn(async move {
        let mut ctx = WorkerCtx {
            sink: &*sink,
            sink_name: &worker_name,
            batch_size: config.batch_size,
            write_timeout: config.write_timeout,
            policy: &policy,
            rng_state: initial_rng_seed(),
            queued_bytes: &worker_bytes,
            tracker: &worker_tracker,
            failure_hook: worker_hook.as_deref(),
            buffer: Vec::with_capacity(config.batch_size),
            buffer_bytes: 0,
        };
        let mut ticker = tokio::time::interval(config.flush_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                maybe_msg = rx.recv() => {
                    match maybe_msg {
                        Some(WorkerMsg::Record(item)) => {
                            ctx.push_record(*item).await;
                        }
                        Some(WorkerMsg::Flush(ack)) => {
                            ctx.flush_buffer().await;
                            let _ = ack.send(());
                        }
                        Some(WorkerMsg::Shutdown(ack)) => {
                            let shutdown_acks = ctx.drain_shutdown(&mut rx, ack).await;
                            for pending_ack in shutdown_acks {
                                let _ = pending_ack.send(());
                            }
                            break;
                        }
                        None => {
                            ctx.flush_buffer().await;
                            break;
                        }
                    }
                }
                _ = ticker.tick() => {
                    ctx.flush_buffer().await;
                }
            }
        }
    });

    BufferedHandle {
        name,
        tx,
        task: tokio::sync::Mutex::new(Some(task)),
        queued_bytes,
        max_record_bytes: config.max_record_bytes,
        max_queue_bytes: config.max_queue_bytes,
        tracker,
        failure_hook,
    }
}

struct WorkerCtx<'a> {
    sink: &'a dyn AuditBatchSink,
    sink_name: &'a str,
    batch_size: usize,
    write_timeout: Duration,
    policy: &'a RetryPolicy,
    rng_state: u64,
    queued_bytes: &'a AtomicUsize,
    tracker: &'a WorkerFailureTracker,
    failure_hook: Option<&'a (dyn Fn(&BufferedFailureEvent) + Send + Sync)>,
    buffer: Vec<AuditRecord>,
    buffer_bytes: usize,
}

impl WorkerCtx<'_> {
    async fn push_record(&mut self, item: QueuedRecord) {
        self.buffer.push(item.record);
        self.buffer_bytes = self.buffer_bytes.saturating_add(item.bytes);
        if self.buffer.len() >= self.batch_size {
            self.flush_buffer().await;
        }
    }

    async fn drain_shutdown(
        &mut self,
        rx: &mut mpsc::Receiver<WorkerMsg>,
        first_ack: oneshot::Sender<()>,
    ) -> Vec<oneshot::Sender<()>> {
        let mut shutdown_acks = vec![first_ack];
        while let Ok(msg) = rx.try_recv() {
            match msg {
                WorkerMsg::Record(item) => self.push_record(*item).await,
                WorkerMsg::Flush(ack) => {
                    self.flush_buffer().await;
                    let _ = ack.send(());
                }
                WorkerMsg::Shutdown(ack) => {
                    shutdown_acks.push(ack);
                }
            }
        }
        self.flush_buffer().await;
        shutdown_acks
    }

    async fn flush_buffer(&mut self) {
        if self.buffer.is_empty() {
            return;
        }
        let batch = std::mem::take(&mut self.buffer);
        let batch_bytes = std::mem::take(&mut self.buffer_bytes);
        self.deliver_slice(&batch).await;
        self.queued_bytes.fetch_sub(batch_bytes, Ordering::AcqRel);
    }

    async fn deliver_slice(&mut self, slice: &[AuditRecord]) {
        if slice.is_empty() {
            return;
        }
        let idempotent = self.sink.capabilities().idempotent_writes;
        if slice.len() == 1 {
            self.deliver_single(&slice[0], idempotent).await;
            return;
        }

        let mut rng_state = self.rng_state;
        let sink = self.sink;
        let sink_name = self.sink_name;
        let write_timeout = self.write_timeout;

        let result = self
            .policy
            .run_async(
                || async {
                    if let Ok(res) =
                        tokio::time::timeout(write_timeout, sink.write_batch(slice)).await
                    {
                        res
                    } else {
                        Err(AuditError::uncertain_sink(
                            sink_name,
                            format!("buffered batch write timed out after {write_timeout:?}"),
                        ))
                    }
                },
                |err| should_retry(err, idempotent),
                || next_u64(&mut rng_state),
                tokio::time::sleep,
            )
            .await;
        self.rng_state = rng_state;

        match result {
            Ok(()) => {}
            Err(AuditError::BatchPartial {
                persisted: _,
                failed_index,
                source,
                ..
            }) => {
                // Prefix `[..failed_index]` is already persisted; never replay it.
                if let Some(failed_record) = slice.get(failed_index) {
                    if should_retry(&source, idempotent) {
                        Box::pin(self.deliver_slice(&slice[failed_index..])).await;
                    } else {
                        self.report_failed_records(std::slice::from_ref(failed_record), &source);
                        if failed_index + 1 < slice.len() {
                            Box::pin(self.deliver_slice(&slice[failed_index + 1..])).await;
                        }
                    }
                }
            }
            Err(err) => {
                if err.is_outcome_unknown() && !idempotent {
                    self.report_failed_records(slice, &err);
                } else if should_retry(&err, idempotent) {
                    // Retries already exhausted for transient whole-sink error.
                    self.report_failed_records(slice, &err);
                } else {
                    // Permanent, known-unapplied rejection inside an atomic batch: isolate records
                    // so one poison pill does not discard healthy neighbors.
                    for rec in slice {
                        self.deliver_single(rec, idempotent).await;
                    }
                }
            }
        }
    }

    async fn deliver_single(&mut self, record: &AuditRecord, idempotent: bool) {
        let mut rng_state = self.rng_state;
        let sink = self.sink;
        let sink_name = self.sink_name;
        let write_timeout = self.write_timeout;

        let result = self
            .policy
            .run_async(
                || async {
                    if let Ok(res) = tokio::time::timeout(write_timeout, sink.write(record)).await {
                        res
                    } else {
                        Err(AuditError::uncertain_sink(
                            sink_name,
                            format!("buffered record write timed out after {write_timeout:?}"),
                        ))
                    }
                },
                |err| should_retry(err, idempotent),
                || next_u64(&mut rng_state),
                tokio::time::sleep,
            )
            .await;
        self.rng_state = rng_state;

        if let Err(err) = result {
            self.report_failed_records(std::slice::from_ref(record), &err);
        }
    }

    fn report_failed_records(&self, records: &[AuditRecord], err: &AuditError) {
        if records.is_empty() {
            return;
        }
        let kind = err.sink_error_kind().unwrap_or(SinkErrorKind::Permanent);
        let message = err.to_string();
        #[cfg(feature = "tracing")]
        tracing::error!(
            sink = %self.sink_name,
            count = records.len(),
            disposition = ?kind,
            error = %message,
            "audit buffered sink write failed"
        );
        self.tracker.record_failure(records.len(), kind, &message);
        if let Some(hook) = self.failure_hook {
            hook(&BufferedFailureEvent {
                sink: self.sink_name.to_owned(),
                record_count: records.len(),
                record_ids: records.iter().map(|r| r.id).collect(),
                error: message,
                dropped_on_enqueue: false,
                disposition: kind,
            });
        }
    }
}

fn should_retry(err: &AuditError, idempotent_writes: bool) -> bool {
    match err {
        AuditError::TransientSink { .. } => true,
        AuditError::UncertainSink { .. } if idempotent_writes => true,
        _ => false,
    }
}

fn initial_rng_seed() -> u64 {
    let raw = Uuid::now_v7().as_u128();
    let folded = (u64::try_from(raw >> 64).unwrap_or(0))
        ^ (u64::try_from(raw & u128::from(u64::MAX)).unwrap_or(1));
    folded | 1
}

fn next_u64(state: &mut u64) -> u64 {
    // SplitMix64 for jittered backoff sampling without unsafe or thread_rng.
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}
