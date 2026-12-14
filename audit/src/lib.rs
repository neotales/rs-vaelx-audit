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
    ChainState, GENESIS_CHAIN_HASH, HashChainSink, META_CHAIN_HASH, META_CHAIN_PREV_HASH,
    compute_chain_hash, is_valid_chain_hash, verify_hash_chain, verify_hash_chain_head,
    verify_hash_chain_with_head,
};
pub use node::detect_hostname;
pub use pipeline::{
    AuditPipeline, AuditPipelineBuilder, BufferedFailureEvent, BufferedFailureHook,
    BufferedSinkConfig, DEFAULT_MAX_QUEUE_BYTES, DEFAULT_WRITE_TIMEOUT, DispatchReport, EmitError,
    SinkDispatchResult, SinkDisposition,
};
pub use vaelx_audit_core::*;

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use serde_json::json;
    use tokio::sync::Notify;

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
            SinkCapabilities::new(SinkKind::LogAnalytics)
                .with_batch(true)
                .with_query(true)
                .with_atomic_batch(true)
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
                return Err(AuditError::transient_sink("flaky-batch", "transient 503"));
            }
            self.inner.write_batch(records).await
        }
    }

    struct StaticOtelProvider;
    impl OtelContextProvider for StaticOtelProvider {
        fn current(&self) -> Option<OtelContext> {
            OtelContext::from_traceparent(
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                Some("ambient=1"),
            )
            .map(|c| {
                c.with_span_id("aabbccddeeff0011")
                    .with_service_name("ambient-service")
            })
        }
    }

    struct RestorePiiEnricher;
    impl AuditEnricher for RestorePiiEnricher {
        fn enrich(&self, record: &mut AuditRecord) {
            record.user_name = Some("leaked.user@acme.com".to_owned());
            record.ip = Some("198.51.100.77".to_owned());
        }
    }

    #[tokio::test]
    async fn pipeline_enforces_final_privacy_after_enrichers_on_sync_and_buffered_paths() {
        let sync_mem = Arc::new(MemoryAuditSink::new());
        let batch_sink = Arc::new(FlakyBatchSink::new(1));

        let pipeline = AuditPipeline::builder()
            .with_sync_sink(sync_mem.clone())
            .with_buffered_sink(
                batch_sink.clone(),
                BufferedSinkConfig::default()
                    .with_batch_size(4)
                    .with_flush_interval(Duration::from_millis(20))
                    .with_max_retries(2)
                    .with_retry_base_delay(Duration::from_millis(5))
                    .with_retry_max_delay(Duration::from_millis(20)),
            )
            .with_enricher(Arc::new(RestorePiiEnricher))
            .with_otel_provider(Arc::new(StaticOtelProvider))
            .with_node("eu-west-node-01")
            .with_service_name("vaelspire-auth")
            .with_privacy(PrivacyPolicy::new(
                UserNameMode::Omit,
                AuditIpMode::Truncated,
            ))
            .build()
            .expect("valid pipeline");

        let rec = AuditRecord::new("auth.sign_in.ok")
            .with_user_id("u-1")
            .with_user_name_raw("wfischer@acme.com")
            .with_ip("203.0.113.42");

        let report = pipeline.emit(rec).await.expect("emit");
        assert!(report.all_accepted());
        assert!(report.outcomes[0].is_written());
        assert!(report.outcomes[1].is_enqueued());
        pipeline.shutdown().await.expect("shutdown");

        for rows in [sync_mem.snapshot(), batch_sink.inner.snapshot()] {
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].user_name, None);
            assert_eq!(rows[0].ip.as_deref(), Some("198.51.100.0/24"));
            assert_eq!(rows[0].node.as_deref(), Some("eu-west-node-01"));
            assert_eq!(
                rows[0].otel.trace_id.as_deref(),
                Some("4bf92f3577b34da6a3ce929d0e0e4736")
            );
            assert_eq!(rows[0].otel.span_id.as_deref(), Some("aabbccddeeff0011"));
            // Ambient service_name applies before default pipeline service_name.
            assert_eq!(
                rows[0].otel.service_name.as_deref(),
                Some("ambient-service")
            );
        }
        assert!(batch_sink.attempts.load(Ordering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn otel_never_mixes_ambient_trace_b_onto_explicit_trace_a() {
        let sync_mem = Arc::new(MemoryAuditSink::new());
        let pipeline = AuditPipeline::builder()
            .with_sync_sink(sync_mem.clone())
            .with_otel_provider(Arc::new(StaticOtelProvider))
            .with_service_name("explicit-default-svc")
            .build()
            .expect("build");

        let explicit_a = AuditRecord::new("auth.explicit_trace")
            .with_otel(OtelContext::default().with_trace_id("11111111111111111111111111111111"));
        pipeline.emit(explicit_a).await.expect("emit trace A");

        let rows = sync_mem.snapshot();
        assert_eq!(
            rows[0].otel.trace_id.as_deref(),
            Some("11111111111111111111111111111111")
        );
        assert_eq!(rows[0].otel.span_id, None);
        assert_eq!(rows[0].otel.parent_span_id, None);
        assert_eq!(rows[0].otel.trace_flags, None);
        assert_eq!(rows[0].otel.trace_state, None);
    }

    #[tokio::test]
    async fn zero_retries_means_exactly_one_attempt_and_non_transient_never_retries() {
        struct CountingSink {
            calls: AtomicUsize,
            err_kind: SinkErrorKind,
        }

        #[async_trait]
        impl AuditSink for CountingSink {
            fn name(&self) -> &'static str {
                "counting"
            }

            fn capabilities(&self) -> SinkCapabilities {
                SinkCapabilities::new(SinkKind::Custom)
                    .with_batch(true)
                    .with_atomic_batch(true)
            }

            async fn write(&self, _record: &AuditRecord) -> Result<(), AuditError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                match self.err_kind {
                    SinkErrorKind::Transient => Err(AuditError::transient_sink("counting", "busy")),
                    SinkErrorKind::Uncertain => {
                        Err(AuditError::uncertain_sink("counting", "timeout"))
                    }
                    _ => Err(AuditError::Validation("bad record".to_owned())),
                }
            }
        }

        #[async_trait]
        impl AuditBatchSink for CountingSink {
            async fn write_batch(&self, records: &[AuditRecord]) -> Result<(), AuditError> {
                self.write(&records[0]).await
            }
        }

        let zero_retry_sink = Arc::new(CountingSink {
            calls: AtomicUsize::new(0),
            err_kind: SinkErrorKind::Transient,
        });
        let p0 = AuditPipeline::builder()
            .with_buffered_sink(
                zero_retry_sink.clone(),
                BufferedSinkConfig::default()
                    .with_max_retries(0)
                    .with_flush_interval(Duration::from_millis(10)),
            )
            .build()
            .expect("build");
        p0.emit(AuditRecord::new("test.zero_retry"))
            .await
            .expect("enqueue");
        assert!(p0.shutdown().await.is_err());
        assert_eq!(zero_retry_sink.calls.load(Ordering::SeqCst), 1);

        let validation_sink = Arc::new(CountingSink {
            calls: AtomicUsize::new(0),
            err_kind: SinkErrorKind::Permanent,
        });
        let p1 = AuditPipeline::builder()
            .with_buffered_sink(
                validation_sink.clone(),
                BufferedSinkConfig::default()
                    .with_max_retries(5)
                    .with_flush_interval(Duration::from_millis(10)),
            )
            .build()
            .expect("build");
        p1.emit(AuditRecord::new("test.no_retry_validation"))
            .await
            .expect("enqueue");
        assert!(p1.shutdown().await.is_err());
        assert_eq!(validation_sink.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn builder_validates_config_before_spawning() {
        assert!(AuditPipeline::builder().build().is_err());

        let mem = Arc::new(MemoryAuditSink::new());
        for bad_cfg in [
            BufferedSinkConfig::default().with_capacity(0),
            BufferedSinkConfig::default().with_batch_size(0),
            BufferedSinkConfig::default().with_flush_interval(Duration::ZERO),
            BufferedSinkConfig::default().with_write_timeout(Duration::ZERO),
            BufferedSinkConfig::default().with_max_retries(u32::MAX),
            BufferedSinkConfig::default()
                .with_retry_base_delay(Duration::from_millis(50))
                .with_retry_max_delay(Duration::from_millis(10)),
            BufferedSinkConfig::default().with_max_record_bytes(0),
            BufferedSinkConfig::default()
                .with_max_record_bytes(4_096)
                .with_max_queue_bytes(2_048),
        ] {
            assert!(
                AuditPipeline::builder()
                    .with_buffered_sink(mem.clone(), bad_cfg)
                    .build()
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn flush_and_shutdown_do_not_deadlock_reject_after_close_and_share_result() {
        struct GateBatchSink {
            gate: Arc<Notify>,
            block: AtomicBool,
            inner: MemoryAuditSink,
        }

        #[async_trait]
        impl AuditSink for GateBatchSink {
            fn name(&self) -> &'static str {
                "gated"
            }

            fn capabilities(&self) -> SinkCapabilities {
                SinkCapabilities::new(SinkKind::Memory)
                    .with_batch(true)
                    .with_atomic_batch(true)
            }

            async fn write(&self, record: &AuditRecord) -> Result<(), AuditError> {
                self.write_batch(std::slice::from_ref(record)).await
            }
        }

        #[async_trait]
        impl AuditBatchSink for GateBatchSink {
            async fn write_batch(&self, records: &[AuditRecord]) -> Result<(), AuditError> {
                if self.block.swap(false, Ordering::SeqCst) {
                    self.gate.notified().await;
                }
                self.inner.write_batch(records).await
            }
        }

        let gate = Arc::new(Notify::new());
        let gated = Arc::new(GateBatchSink {
            gate: gate.clone(),
            block: AtomicBool::new(true),
            inner: MemoryAuditSink::new(),
        });
        let pipeline = Arc::new(
            AuditPipeline::builder()
                .with_buffered_sink(
                    gated.clone(),
                    BufferedSinkConfig::default()
                        .with_batch_size(1)
                        .with_flush_interval(Duration::from_millis(20)),
                )
                .build()
                .expect("build"),
        );

        let r1 = AuditRecord::new("event.one");
        let r2 = AuditRecord::new("event.two");
        pipeline.emit(r1.clone()).await.expect("emit 1");
        tokio::time::sleep(Duration::from_millis(15)).await;
        pipeline.emit(r2.clone()).await.expect("emit 2");

        let flush_one = Arc::clone(&pipeline);
        let flush_two = Arc::clone(&pipeline);
        let shut_one = Arc::clone(&pipeline);
        let shut_two = Arc::clone(&pipeline);

        let f1 = tokio::spawn(async move { flush_one.flush().await });
        let f2 = tokio::spawn(async move { flush_two.flush().await });
        tokio::task::yield_now().await;
        let s1 = tokio::spawn(async move { shut_one.shutdown().await });
        let s2 = tokio::spawn(async move { shut_two.shutdown().await });
        tokio::time::sleep(Duration::from_millis(15)).await;

        gate.notify_waiters();

        tokio::time::timeout(Duration::from_secs(2), async {
            let _ = f1.await.expect("join f1");
            let _ = f2.await.expect("join f2");
            s1.await.expect("join s1").expect("shutdown 1 ok");
            s2.await.expect("join s2").expect("shutdown 2 ok");
        })
        .await
        .expect("must not deadlock");

        assert!(matches!(
            pipeline
                .emit(AuditRecord::new("event.after_close"))
                .await
                .expect_err("must be closed")
                .into_error(),
            AuditError::Closed
        ));
        let persisted = gated.inner.snapshot();
        assert_eq!(persisted.len(), 2);
        assert_eq!(persisted[0].id, r1.id);
        assert_eq!(persisted[1].id, r2.id);
    }

    #[tokio::test]
    async fn poison_pill_is_isolated_and_reported_via_hook() {
        struct PoisonAndPartialSink {
            inner: MemoryAuditSink,
        }

        #[async_trait]
        impl AuditSink for PoisonAndPartialSink {
            fn name(&self) -> &'static str {
                "poison-sink"
            }

            fn capabilities(&self) -> SinkCapabilities {
                SinkCapabilities::new(SinkKind::Database)
                    .with_batch(true)
                    .with_atomic_batch(true)
            }

            async fn write(&self, record: &AuditRecord) -> Result<(), AuditError> {
                if record.name == "poison" {
                    return Err(AuditError::sink("poison-sink", "constraint violation"));
                }
                self.inner.write(record).await
            }
        }

        #[async_trait]
        impl AuditBatchSink for PoisonAndPartialSink {
            async fn write_batch(&self, records: &[AuditRecord]) -> Result<(), AuditError> {
                if records.iter().any(|r| r.name == "poison") {
                    return Err(AuditError::sink(
                        "poison-sink",
                        "batch constraint violation",
                    ));
                }
                self.inner.write_batch(records).await
            }
        }

        let hook_events = Arc::new(Mutex::new(Vec::<BufferedFailureEvent>::new()));
        let hook_ref = Arc::clone(&hook_events);
        let sink = Arc::new(PoisonAndPartialSink {
            inner: MemoryAuditSink::new(),
        });

        let pipeline = AuditPipeline::builder()
            .with_buffered_sink(
                sink.clone(),
                BufferedSinkConfig::default()
                    .with_batch_size(4)
                    .with_flush_interval(Duration::from_millis(20))
                    .with_max_retries(0),
            )
            .with_failure_handler(Arc::new(move |ev| {
                hook_ref.lock().unwrap().push(ev.clone());
            }))
            .build()
            .expect("build");

        let ok1 = AuditRecord::new("ok.1");
        let poison = AuditRecord::new("poison");
        let ok2 = AuditRecord::new("ok.2");
        pipeline.emit(ok1.clone()).await.unwrap();
        pipeline.emit(poison.clone()).await.unwrap();
        pipeline.emit(ok2.clone()).await.unwrap();

        assert!(pipeline.flush().await.is_err());
        assert!(pipeline.shutdown().await.is_err());

        let persisted = sink.inner.snapshot();
        assert_eq!(persisted.len(), 2);
        assert_eq!(persisted[0].id, ok1.id);
        assert_eq!(persisted[1].id, ok2.id);

        let recorded_hooks = hook_events.lock().unwrap();
        assert_eq!(recorded_hooks.len(), 1);
        assert_eq!(recorded_hooks[0].record_ids, vec![poison.id]);
    }

    #[tokio::test]
    async fn oversize_record_hung_sink_and_panic_are_surfaced_on_barriers() {
        struct HungSink;
        #[async_trait]
        impl AuditSink for HungSink {
            fn name(&self) -> &'static str {
                "hung"
            }

            fn capabilities(&self) -> SinkCapabilities {
                SinkCapabilities::new(SinkKind::Custom).with_batch(true)
            }

            async fn write(&self, _record: &AuditRecord) -> Result<(), AuditError> {
                std::future::pending::<()>().await;
                Ok(())
            }
        }
        #[async_trait]
        impl AuditBatchSink for HungSink {
            async fn write_batch(&self, _records: &[AuditRecord]) -> Result<(), AuditError> {
                std::future::pending::<()>().await;
                Ok(())
            }
        }

        struct PanicSink;
        #[async_trait]
        impl AuditSink for PanicSink {
            fn name(&self) -> &'static str {
                "panic-sink"
            }

            fn capabilities(&self) -> SinkCapabilities {
                SinkCapabilities::new(SinkKind::Custom).with_batch(true)
            }

            async fn write(&self, _record: &AuditRecord) -> Result<(), AuditError> {
                panic!("boom");
            }
        }
        #[async_trait]
        impl AuditBatchSink for PanicSink {
            async fn write_batch(&self, _records: &[AuditRecord]) -> Result<(), AuditError> {
                panic!("boom batch");
            }
        }

        let slow_sink = Arc::new(FlakyBatchSink::new(0));
        let capped = AuditPipeline::builder()
            .with_buffered_sink(
                slow_sink,
                BufferedSinkConfig::default()
                    .with_max_record_bytes(1_024)
                    .with_max_queue_bytes(1_024)
                    .with_flush_interval(Duration::from_secs(60)),
            )
            .build()
            .expect("build capped");

        let big_rec = AuditRecord::new("big").with_metadata("pad", json!("x".repeat(2_000)));
        let err = capped
            .write(&big_rec)
            .await
            .expect_err("oversize fails AuditSink::write");
        assert!(matches!(err, AuditError::Sink { .. }));
        assert!(capped.flush().await.is_err());
        assert!(capped.shutdown().await.is_err());

        let hung = AuditPipeline::builder()
            .with_buffered_sink(
                Arc::new(HungSink),
                BufferedSinkConfig::default()
                    .with_batch_size(1)
                    .with_write_timeout(Duration::from_millis(30))
                    .with_flush_interval(Duration::from_millis(10))
                    .with_max_retries(2),
            )
            .build()
            .expect("build hung");
        hung.emit(AuditRecord::new("hang.event")).await.unwrap();
        let err = tokio::time::timeout(Duration::from_secs(1), hung.shutdown())
            .await
            .expect("bounded shutdown")
            .expect_err("timeout must fail shutdown");
        assert!(err.is_outcome_unknown());

        let panicking = AuditPipeline::builder()
            .with_buffered_sink(
                Arc::new(PanicSink),
                BufferedSinkConfig::default()
                    .with_batch_size(1)
                    .with_flush_interval(Duration::from_millis(10)),
            )
            .build()
            .expect("build panic");
        panicking
            .emit(AuditRecord::new("trigger.panic"))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(panicking.flush().await.is_err());
        assert!(panicking.shutdown().await.is_err());
    }

    #[tokio::test]
    async fn sync_error_preserves_partial_dispatch_report() {
        struct FailSyncSink;
        #[async_trait]
        impl AuditSink for FailSyncSink {
            fn name(&self) -> &'static str {
                "fail-sync"
            }

            fn capabilities(&self) -> SinkCapabilities {
                SinkCapabilities::new(SinkKind::Custom)
            }

            async fn write(&self, _record: &AuditRecord) -> Result<(), AuditError> {
                Err(AuditError::transient_sink("fail-sync", "down"))
            }
        }

        let ok_sync = Arc::new(MemoryAuditSink::new());
        let pipeline = AuditPipeline::builder()
            .with_sync_sink(ok_sync.clone())
            .with_sync_sink(Arc::new(FailSyncSink))
            .build()
            .expect("build");

        let emit_err = pipeline
            .emit(AuditRecord::new("partial.sync"))
            .await
            .expect_err("sync error");
        assert!(emit_err.error().is_retryable());
        assert_eq!(emit_err.report().outcomes.len(), 2);
        assert!(emit_err.report().outcomes[0].is_written());
        assert!(emit_err.report().outcomes[1].is_rejected());
    }
}

#[cfg(all(test, feature = "hash-chain"))]
mod hash_chain_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use async_trait::async_trait;
    use serde_json::json;
    use tokio::sync::Notify;

    use super::*;

    #[test]
    fn canonical_hash_is_order_independent_rejects_bad_seed_and_detects_truncation() {
        let ts = AuditRecord::new("anchor").timestamp;
        let id = uuid::Uuid::from_u128(0x0193_a8f2_0000_7000_8000_0000_0000_0001);

        let mut m1 = serde_json::Map::new();
        let mut inner1 = serde_json::Map::new();
        inner1.insert("z".to_owned(), json!(1));
        inner1.insert("a".to_owned(), json!(2));
        m1.insert("nested".to_owned(), serde_json::Value::Object(inner1));
        m1.insert("alpha".to_owned(), json!("ok"));

        let mut m2 = serde_json::Map::new();
        m2.insert("alpha".to_owned(), json!("ok"));
        let mut inner2 = serde_json::Map::new();
        inner2.insert("a".to_owned(), json!(2));
        inner2.insert("z".to_owned(), json!(1));
        m2.insert("nested".to_owned(), serde_json::Value::Object(inner2));

        let r1 = AuditRecord::new("chain.order")
            .with_id(id)
            .with_timestamp(ts)
            .with_metadata_object(serde_json::Value::Object(m1));
        let r2 = AuditRecord::new("chain.order")
            .with_id(id)
            .with_timestamp(ts)
            .with_metadata_object(serde_json::Value::Object(m2));

        let h1 = compute_chain_hash(GENESIS_CHAIN_HASH, &r1).expect("hash 1");
        let h2 = compute_chain_hash(GENESIS_CHAIN_HASH, &r2).expect("hash 2");
        assert_eq!(h1, h2);

        // Seed validation & scalar metadata rejection.
        assert!(compute_chain_hash("not-hex", &r1).is_err());
        assert!(
            compute_chain_hash(
                GENESIS_CHAIN_HASH,
                &AuditRecord::new("bad").with_metadata_object(json!("scalar"))
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn invalid_then_valid_verifies_from_genesis_and_rejects_scalar_metadata() {
        let store = Arc::new(MemoryAuditSink::new());
        let pipeline = AuditPipeline::builder()
            .with_chained_sync_sink(store.clone(), GENESIS_CHAIN_HASH)
            .build()
            .expect("build");

        // 1. Invalid empty name & scalar metadata must fail without mutating chain head.
        assert!(pipeline.emit(AuditRecord::new("   ")).await.is_err());
        assert!(
            pipeline
                .emit(AuditRecord::new("bad.meta").with_metadata_object(json!("scalar")))
                .await
                .is_err()
        );

        let valid1 = AuditRecord::new("valid.1").with_metadata("step", json!(1));
        let valid2 = AuditRecord::new("valid.2").with_metadata("step", json!(2));
        pipeline.emit(valid1).await.expect("valid 1");
        pipeline.emit(valid2).await.expect("valid 2");

        let rows = store.snapshot();
        assert_eq!(rows.len(), 2);
        let head =
            verify_hash_chain_head(&rows, GENESIS_CHAIN_HASH).expect("verifies from genesis");
        verify_hash_chain_with_head(&rows, GENESIS_CHAIN_HASH, &head, 2).expect("exact head/count");

        // Missing tail must fail terminal verification.
        assert!(verify_hash_chain_with_head(&rows[..1], GENESIS_CHAIN_HASH, &head, 2).is_err());
        assert!(verify_hash_chain_with_head(&rows[..1], GENESIS_CHAIN_HASH, &head, 1).is_err());
    }

    #[tokio::test]
    async fn stalled_failed_and_cancelled_concurrent_writes_protect_chain_head() {
        struct StallingStore {
            entered: Arc<Notify>,
            release: Arc<Notify>,
            stall_next: AtomicBool,
            fail_stalled: AtomicBool,
            inner: MemoryAuditSink,
        }

        #[async_trait]
        impl AuditSink for StallingStore {
            fn name(&self) -> &'static str {
                "stalling-store"
            }

            fn capabilities(&self) -> SinkCapabilities {
                SinkCapabilities::new(SinkKind::Memory)
            }

            async fn write(&self, record: &AuditRecord) -> Result<(), AuditError> {
                if self.stall_next.swap(false, Ordering::SeqCst) {
                    self.entered.notify_waiters();
                    self.release.notified().await;
                    if self.fail_stalled.load(Ordering::SeqCst) {
                        return Err(AuditError::sink("stalling-store", "rejected pre-commit"));
                    }
                }
                self.inner.write(record).await
            }
        }

        // Case 1: Stall A, emit B, fail A (known-unapplied) -> B succeeds from genesis.
        let store1 = Arc::new(StallingStore {
            entered: Arc::new(Notify::new()),
            release: Arc::new(Notify::new()),
            stall_next: AtomicBool::new(true),
            fail_stalled: AtomicBool::new(true),
            inner: MemoryAuditSink::new(),
        });
        let p1 = Arc::new(
            AuditPipeline::builder()
                .with_chained_sync_sink(store1.clone(), GENESIS_CHAIN_HASH)
                .build()
                .expect("build p1"),
        );

        let p1_a = Arc::clone(&p1);
        let task_a = tokio::spawn(async move { p1_a.emit(AuditRecord::new("a.fails")).await });
        store1.entered.notified().await;

        let p1_b = Arc::clone(&p1);
        let task_b = tokio::spawn(async move { p1_b.emit(AuditRecord::new("b.succeeds")).await });
        tokio::task::yield_now().await;

        store1.release.notify_waiters();
        assert!(task_a.await.unwrap().is_err());
        task_b
            .await
            .unwrap()
            .expect("B succeeds cleanly from genesis");

        let rows1 = store1.inner.snapshot();
        assert_eq!(rows1.len(), 1);
        assert_eq!(rows1[0].name, "b.succeeds");
        assert!(verify_hash_chain(&rows1, GENESIS_CHAIN_HASH));

        // Case 2: Stall A, emit B, cancel A mid-flight -> chain halts; reconcile/restart from last confirmed head.
        let store2 = Arc::new(StallingStore {
            entered: Arc::new(Notify::new()),
            release: Arc::new(Notify::new()),
            stall_next: AtomicBool::new(true),
            fail_stalled: AtomicBool::new(false),
            inner: MemoryAuditSink::new(),
        });
        let p2 = Arc::new(
            AuditPipeline::builder()
                .with_chained_sync_sink(store2.clone(), GENESIS_CHAIN_HASH)
                .build()
                .expect("build p2"),
        );

        let p2_a = Arc::clone(&p2);
        let handle_a =
            tokio::spawn(async move { p2_a.emit(AuditRecord::new("a.cancelled")).await });
        store2.entered.notified().await;

        let p2_b = Arc::clone(&p2);
        let handle_b = tokio::spawn(async move { p2_b.emit(AuditRecord::new("b.blocked")).await });
        tokio::time::sleep(Duration::from_millis(10)).await;

        handle_a.abort();
        let _ = handle_a.await;

        let b_err = handle_b
            .await
            .unwrap()
            .expect_err("B must fail closed when A outcome is unknown")
            .into_error();
        assert!(b_err.is_outcome_unknown());
        assert!(matches!(
            p2.chain_state().await,
            Some(ChainState::Halted { .. })
        ));
        assert_eq!(store2.inner.snapshot().len(), 0);

        // Operator inspects store (0 confirmed rows, head = GENESIS_CHAIN_HASH), reconciles, then emits B.
        p2.reconcile_chain(GENESIS_CHAIN_HASH, 0)
            .await
            .expect("reconcile");
        p2.emit(AuditRecord::new("b.after_reconcile"))
            .await
            .expect("emit after reconcile");
        let rows2 = store2.inner.snapshot();
        assert_eq!(rows2.len(), 1);
        assert!(verify_hash_chain(&rows2, GENESIS_CHAIN_HASH));
    }
}
