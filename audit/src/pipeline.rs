//! Multi-sink audit routing, synchronous fan-out, and bounded asynchronous batch workers.

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use neotales_retry::{Delay, RetryPolicy};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use uuid::Uuid;
use vaelx_audit_core::{
    AuditBatchSink, AuditEnricher, AuditError, AuditRecord, AuditSink, OtelContextProvider,
    PrivacyPolicy, SinkCapabilities, SinkKind, format_ip, format_user_name,
};

use crate::node::detect_hostname;

/// Batching and retry configuration for a buffered asynchronous sink worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufferedSinkConfig {
    /// Bounded queue depth before older callers receive an error or drop.
    pub capacity: usize,
    /// Maximum records grouped into one [`AuditBatchSink::write_batch`] call.
    pub batch_size: usize,
    /// Maximum interval before a partial batch is flushed automatically.
    pub flush_interval: Duration,
    /// Additional retry attempts after an initial failed batch write.
    pub max_retries: u32,
    /// Minimum jittered retry backoff duration.
    pub retry_base_delay: Duration,
    /// Maximum jittered retry backoff duration.
    pub retry_max_delay: Duration,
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
        }
    }
}

/// Outcome observed for one sink during [`AuditPipeline::emit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SinkDispatchResult {
    /// Logical sink name.
    pub sink: String,
    /// `true` when synchronously written or enqueued; `false` if failed or dropped.
    pub delivered: bool,
    /// Whether the record was queued to a background batch worker instead of written inline.
    pub queued: bool,
    /// Sanitized failure detail when `delivered` is `false`.
    pub error: Option<String>,
}

/// Aggregated result returned by [`AuditPipeline::emit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchReport {
    /// Identifier of the emitted [`AuditRecord`].
    pub record_id: Uuid,
    /// Per-sink dispatch summary.
    pub outcomes: Vec<SinkDispatchResult>,
}

impl DispatchReport {
    /// Returns `true` when every configured sync and buffered sink accepted the record.
    #[must_use]
    pub fn all_delivered(&self) -> bool {
        self.outcomes.iter().all(|o| o.delivered)
    }
}

enum WorkerMsg {
    Record(Box<AuditRecord>),
    Flush(oneshot::Sender<()>),
    Shutdown(oneshot::Sender<()>),
}

struct BufferedHandle {
    name: String,
    tx: mpsc::Sender<WorkerMsg>,
    task: Mutex<Option<JoinHandle<()>>>,
}

/// Builder for [`AuditPipeline`].
pub struct AuditPipelineBuilder {
    sync_sinks: Vec<Arc<dyn AuditSink>>,
    buffered_sinks: Vec<(Arc<dyn AuditBatchSink>, BufferedSinkConfig)>,
    enrichers: Vec<Arc<dyn AuditEnricher>>,
    otel_provider: Option<Arc<dyn OtelContextProvider>>,
    privacy: PrivacyPolicy,
    node: Option<String>,
    auto_detect_node: bool,
    service_name: Option<String>,
    fail_on_sync_error: bool,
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
            enrichers: Vec::new(),
            otel_provider: None,
            privacy: PrivacyPolicy::default(),
            node: None,
            auto_detect_node: true,
            service_name: None,
            fail_on_sync_error: true,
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

    /// Appends a custom [`AuditEnricher`] invoked before validation and sink delivery.
    #[must_use]
    pub fn with_enricher(mut self, enricher: Arc<dyn AuditEnricher>) -> Self {
        self.enrichers.push(enricher);
        self
    }

    /// Registers an ambient [`OtelContextProvider`] used to fill missing trace/span fields.
    #[must_use]
    pub fn with_otel_provider(mut self, provider: Arc<dyn OtelContextProvider>) -> Self {
        self.otel_provider = Some(provider);
        self
    }

    /// Sets the [`PrivacyPolicy`] enforced on incoming records before persistence.
    #[must_use]
    pub const fn with_privacy(mut self, privacy: PrivacyPolicy) -> Self {
        self.privacy = privacy;
        self
    }

    /// Sets an explicit execution node hostname instead of OS auto-detection.
    #[must_use]
    pub fn with_node(mut self, node: impl Into<String>) -> Self {
        let trimmed = node.into().trim().to_owned();
        if !trimmed.is_empty() {
            self.node = Some(trimmed);
        }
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
        let trimmed = service_name.into().trim().to_owned();
        if !trimmed.is_empty() {
            self.service_name = Some(trimmed);
        }
        self
    }

    /// Controls whether a synchronous sink error fails [`AuditPipeline::emit`] (`true` by default).
    #[must_use]
    pub const fn fail_on_sync_error(mut self, enabled: bool) -> Self {
        self.fail_on_sync_error = enabled;
        self
    }

    /// Builds the [`AuditPipeline`] and spawns background workers for all configured buffered sinks.
    ///
    /// Must be called inside a Tokio runtime when at least one buffered sink is registered.
    #[must_use]
    pub fn build(self) -> AuditPipeline {
        let detected_node = if self.node.is_some() {
            self.node
        } else if self.auto_detect_node {
            detect_hostname()
        } else {
            None
        };

        let buffered_handles = self
            .buffered_sinks
            .into_iter()
            .map(|(sink, cfg)| spawn_buffered_worker(sink, cfg))
            .collect();

        AuditPipeline {
            sync_sinks: self.sync_sinks,
            buffered_sinks: buffered_handles,
            enrichers: self.enrichers,
            otel_provider: self.otel_provider,
            privacy: self.privacy,
            default_node: detected_node,
            default_service_name: self.service_name,
            fail_on_sync_error: self.fail_on_sync_error,
        }
    }
}

/// Enriching, privacy-enforcing, multi-sink audit router.
pub struct AuditPipeline {
    sync_sinks: Vec<Arc<dyn AuditSink>>,
    buffered_sinks: Vec<BufferedHandle>,
    enrichers: Vec<Arc<dyn AuditEnricher>>,
    otel_provider: Option<Arc<dyn OtelContextProvider>>,
    privacy: PrivacyPolicy,
    default_node: Option<String>,
    default_service_name: Option<String>,
    fail_on_sync_error: bool,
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

    /// Enriches, validates, and dispatches `record` across all synchronous and buffered sinks.
    ///
    /// # Errors
    /// Returns [`AuditError::Validation`] for invalid records, or the first synchronous sink error
    /// when `fail_on_sync_error` is `true` (default).
    pub async fn emit(&self, mut record: AuditRecord) -> Result<DispatchReport, AuditError> {
        self.prepare_record(&mut record);
        record.validate()?;

        let mut outcomes = Vec::with_capacity(self.sync_sinks.len() + self.buffered_sinks.len());
        let mut first_sync_err: Option<AuditError> = None;

        for sink in &self.sync_sinks {
            match sink.write(&record).await {
                Ok(()) => outcomes.push(SinkDispatchResult {
                    sink: sink.name().to_owned(),
                    delivered: true,
                    queued: false,
                    error: None,
                }),
                Err(err) => {
                    let message = err.to_string();
                    outcomes.push(SinkDispatchResult {
                        sink: sink.name().to_owned(),
                        delivered: false,
                        queued: false,
                        error: Some(message),
                    });
                    if first_sync_err.is_none() {
                        first_sync_err = Some(err);
                    }
                }
            }
        }

        for handle in &self.buffered_sinks {
            match handle
                .tx
                .try_send(WorkerMsg::Record(Box::new(record.clone())))
            {
                Ok(()) => outcomes.push(SinkDispatchResult {
                    sink: handle.name.clone(),
                    delivered: true,
                    queued: true,
                    error: None,
                }),
                Err(err) => {
                    tracing::warn!(
                        sink = %handle.name,
                        audit_id = %record.id,
                        error = %err,
                        "buffered audit sink dropped record"
                    );
                    outcomes.push(SinkDispatchResult {
                        sink: handle.name.clone(),
                        delivered: false,
                        queued: true,
                        error: Some(err.to_string()),
                    });
                }
            }
        }

        if self.fail_on_sync_error
            && let Some(err) = first_sync_err
        {
            return Err(err);
        }

        Ok(DispatchReport {
            record_id: record.id,
            outcomes,
        })
    }

    /// Flushes all pending batches inside every buffered sink worker and waits for completion.
    pub async fn flush(&self) {
        for handle in &self.buffered_sinks {
            let (tx, rx) = oneshot::channel();
            if handle.tx.send(WorkerMsg::Flush(tx)).await.is_ok() {
                let _ = rx.await;
            }
        }
    }

    /// Flushes remaining records and cleanly terminates all background batch workers.
    pub async fn shutdown(&self) {
        for handle in &self.buffered_sinks {
            let (tx, rx) = oneshot::channel();
            if handle.tx.send(WorkerMsg::Shutdown(tx)).await.is_ok() {
                let _ = rx.await;
            }
            let join = handle
                .task
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(join_handle) = join {
                let _ = join_handle.await;
            }
        }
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

        record.user_name =
            format_user_name(record.user_name.as_deref(), self.privacy.user_name_mode);
        record.ip = format_ip(record.ip.as_deref(), self.privacy.ip_mode);

        for enricher in &self.enrichers {
            enricher.enrich(record);
        }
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
        let _report = self.emit(record.clone()).await?;
        Ok(())
    }
}

fn merge_otel(target: &mut vaelx_audit_core::OtelContext, ambient: &vaelx_audit_core::OtelContext) {
    if target.trace_id.is_none() {
        target.trace_id.clone_from(&ambient.trace_id);
    }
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
    if target.service_name.is_none() {
        target.service_name.clone_from(&ambient.service_name);
    }
}

fn spawn_buffered_worker(
    sink: Arc<dyn AuditBatchSink>,
    config: BufferedSinkConfig,
) -> BufferedHandle {
    let name = sink.name().to_owned();
    let capacity = config.capacity.max(1);
    let batch_size = config.batch_size.max(1);
    let flush_interval = config.flush_interval.max(Duration::from_millis(5));
    let (tx, mut rx) = mpsc::channel::<WorkerMsg>(capacity);

    let policy = RetryPolicy::new(
        config.max_retries.saturating_add(1),
        Delay::JitteredExponential {
            base: config.retry_base_delay.max(Duration::from_millis(1)),
            max: config
                .retry_max_delay
                .max(config.retry_base_delay)
                .max(Duration::from_millis(1)),
        },
    )
    .ok();

    let worker_name = name.clone();
    let task = tokio::spawn(async move {
        let mut buffer: Vec<AuditRecord> = Vec::with_capacity(batch_size);
        let mut ticker = tokio::time::interval(flush_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut rng_state = initial_rng_seed();

        loop {
            tokio::select! {
                maybe_msg = rx.recv() => {
                    match maybe_msg {
                        Some(WorkerMsg::Record(rec)) => {
                            buffer.push(*rec);
                            if buffer.len() >= batch_size {
                                drain_batch(&*sink, &worker_name, &mut buffer, policy.as_ref(), &mut rng_state).await;
                            }
                        }
                        Some(WorkerMsg::Flush(ack)) => {
                            drain_all(&*sink, &worker_name, &mut rx, &mut buffer, batch_size, policy.as_ref(), &mut rng_state).await;
                            let _ = ack.send(());
                        }
                        Some(WorkerMsg::Shutdown(ack)) => {
                            drain_all(&*sink, &worker_name, &mut rx, &mut buffer, batch_size, policy.as_ref(), &mut rng_state).await;
                            let _ = ack.send(());
                            break;
                        }
                        None => {
                            if !buffer.is_empty() {
                                drain_batch(&*sink, &worker_name, &mut buffer, policy.as_ref(), &mut rng_state).await;
                            }
                            break;
                        }
                    }
                }
                _ = ticker.tick() => {
                    if !buffer.is_empty() {
                        drain_batch(&*sink, &worker_name, &mut buffer, policy.as_ref(), &mut rng_state).await;
                    }
                }
            }
        }
    });

    BufferedHandle {
        name,
        tx,
        task: Mutex::new(Some(task)),
    }
}

async fn drain_all(
    sink: &dyn AuditBatchSink,
    sink_name: &str,
    rx: &mut mpsc::Receiver<WorkerMsg>,
    buffer: &mut Vec<AuditRecord>,
    batch_size: usize,
    policy: Option<&RetryPolicy>,
    rng_state: &mut u64,
) {
    while let Ok(msg) = rx.try_recv() {
        if let WorkerMsg::Record(rec) = msg {
            buffer.push(*rec);
            if buffer.len() >= batch_size {
                drain_batch(sink, sink_name, buffer, policy, rng_state).await;
            }
        }
    }
    if !buffer.is_empty() {
        drain_batch(sink, sink_name, buffer, policy, rng_state).await;
    }
}

async fn drain_batch(
    sink: &dyn AuditBatchSink,
    sink_name: &str,
    buffer: &mut Vec<AuditRecord>,
    policy: Option<&RetryPolicy>,
    rng_state: &mut u64,
) {
    if buffer.is_empty() {
        return;
    }
    let batch = std::mem::take(buffer);
    let result = if let Some(policy) = policy {
        policy
            .run_async(
                || sink.write_batch(&batch),
                |_| true,
                || next_u64(rng_state),
                tokio::time::sleep,
            )
            .await
    } else {
        sink.write_batch(&batch).await
    };
    if let Err(err) = result {
        tracing::error!(
            sink = %sink_name,
            count = batch.len(),
            error = %err,
            "audit batch sink write failed after retries"
        );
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
