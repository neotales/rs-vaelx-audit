#![forbid(unsafe_code)]
//! Generic multi-sink audit routing pipeline with `OpenTelemetry` enrichment,
//! automatic node detection, privacy enforcement, SHA-256 hash chaining, and
//! jittered batch retries.

#[cfg(feature = "hash-chain")]
pub mod hash_chain;
pub mod node;
pub mod pipeline;

#[cfg(feature = "hash-chain")]
pub use hash_chain::{
    GENESIS_CHAIN_HASH, HashChainEnricher, META_CHAIN_HASH, META_CHAIN_PREV_HASH,
    compute_chain_hash, verify_hash_chain,
};
pub use node::detect_hostname;
pub use pipeline::{
    AuditPipeline, AuditPipelineBuilder, BufferedSinkConfig, DispatchReport, SinkDispatchResult,
};
pub use vaelx_audit_core::*;

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use async_trait::async_trait;
    use serde_json::json;

    use super::*;

    struct FlakyBatchSink {
        attempts: AtomicUsize,
        fail_first: usize,
        inner: MemoryAuditSink,
    }

    impl FlakyBatchSink {
        fn new(fail_first: usize) -> Self {
            Self {
                attempts: AtomicUsize::new(0),
                fail_first,
                inner: MemoryAuditSink::new(),
            }
        }
    }

    #[async_trait]
    impl AuditSink for FlakyBatchSink {
        fn name(&self) -> &'static str {
            "flaky-batch"
        }

        fn capabilities(&self) -> SinkCapabilities {
            SinkCapabilities {
                kind: SinkKind::LogAnalytics,
                supports_batch: true,
                supports_query: true,
                immutable_worm: false,
            }
        }

        async fn write(&self, record: &AuditRecord) -> Result<(), AuditError> {
            self.write_batch(std::slice::from_ref(record)).await
        }
    }

    #[async_trait]
    impl AuditBatchSink for FlakyBatchSink {
        async fn write_batch(&self, records: &[AuditRecord]) -> Result<(), AuditError> {
            let n = self.attempts.fetch_add(1, Ordering::SeqCst);
            if n < self.fail_first {
                return Err(AuditError::sink("flaky-batch", "transient 503"));
            }
            self.inner.write_batch(records).await
        }
    }

    struct StaticOtelProvider;
    impl OtelContextProvider for StaticOtelProvider {
        fn current(&self) -> Option<OtelContext> {
            OtelContext::from_traceparent(
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                None,
            )
            .map(|c| c.with_span_id("aabbccddeeff0011"))
        }
    }

    #[tokio::test]
    async fn pipeline_enriches_node_otel_hash_chain_and_retries_buffered_batch() {
        let sync_mem = Arc::new(MemoryAuditSink::new());
        let batch_sink = Arc::new(FlakyBatchSink::new(1));
        let chain = Arc::new(HashChainEnricher::new());

        let pipeline = AuditPipeline::builder()
            .with_sync_sink(sync_mem.clone())
            .with_buffered_sink(
                batch_sink.clone(),
                BufferedSinkConfig {
                    batch_size: 4,
                    flush_interval: Duration::from_millis(20),
                    max_retries: 2,
                    retry_base_delay: Duration::from_millis(5),
                    retry_max_delay: Duration::from_millis(20),
                    ..BufferedSinkConfig::default()
                },
            )
            .with_enricher(chain)
            .with_otel_provider(Arc::new(StaticOtelProvider))
            .with_node("eu-west-node-01")
            .with_service_name("vaelspire-auth")
            .with_privacy(PrivacyPolicy::new(
                UserNameMode::Masked,
                AuditIpMode::Truncated,
            ))
            .build();

        let rec1 = AuditRecord::new("auth.sign_in.ok")
            .with_user_id("u-1")
            .with_user_name_raw("wfischer@acme.com")
            .with_ip("203.0.113.42")
            .with_metadata("mfa", json!(true))
            .with_dimension("env", json!("prod"));
        let rec2 = AuditRecord::new("auth.session.revoked")
            .with_user_id("u-1")
            .with_user_name("alice@acme.com");

        assert!(pipeline.emit(rec1).await.expect("emit 1").all_delivered());
        assert!(pipeline.emit(rec2).await.expect("emit 2").all_delivered());
        pipeline.shutdown().await;

        let synced = sync_mem.snapshot();
        assert_eq!(synced.len(), 2);
        assert_eq!(synced[0].node.as_deref(), Some("eu-west-node-01"));
        assert_eq!(synced[0].user_name.as_deref(), Some("wf******@acme.com"));
        assert_eq!(synced[0].ip.as_deref(), Some("203.0.113.0/24"));
        assert_eq!(
            synced[0].otel.service_name.as_deref(),
            Some("vaelspire-auth")
        );
        assert_eq!(synced[0].otel.span_id.as_deref(), Some("aabbccddeeff0011"));
        assert!(verify_hash_chain(&synced, GENESIS_CHAIN_HASH));

        let batched = batch_sink.inner.snapshot();
        assert_eq!(batched.len(), 2);
        assert!(batch_sink.attempts.load(Ordering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn pipeline_respects_omit_user_name_mode() {
        let sync_mem = Arc::new(MemoryAuditSink::new());
        let pipeline = AuditPipeline::builder()
            .with_sync_sink(sync_mem.clone())
            .with_privacy(PrivacyPolicy::new(UserNameMode::Omit, AuditIpMode::None))
            .build();

        let rec = AuditRecord::new("rbac.role.assigned")
            .with_user_id("u-99")
            .with_user_name("admin@acme.com")
            .with_ip("10.0.0.1");
        pipeline.emit(rec).await.expect("emit");

        let rows = sync_mem.snapshot();
        assert_eq!(rows[0].user_name, None);
        assert_eq!(rows[0].ip, None);
    }
}
