# vaelx-audit

Multi-sink audit pipeline with hostname enrichment, OpenTelemetry unit correlation, serialized SHA-256 hash chaining, and bounded batch retries.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-vaelx-audit)

By [x0craft](https://github.com/x0craft).

[![crates.io](https://img.shields.io/crates/v/vaelx-audit.svg)](https://crates.io/crates/vaelx-audit) [![docs.rs](https://docs.rs/vaelx-audit/badge.svg)](https://docs.rs/vaelx-audit) [![CI](https://github.com/neotales/rs-vaelx-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-vaelx-audit/actions/workflows/ci.yml)

## Install

```sh
cargo add vaelx-audit
cargo add tokio --features macros,rt-multi-thread
```

Features: `hash-chain` (default, enables `HashChainSink`, `compute_chain_hash`, and `verify_hash_chain_with_head`) and `tracing` (enables `TracingAuditSink` and pipeline warning/error logs).

## What you can do 🚀

**Route events to serialized chained stores and bounded buffered mirrors.** Synchronous sinks execute sequentially inline, while buffered sinks run in bounded volatile in-memory queues that enforce per-record and queue byte budgets, retry only `AuditError::TransientSink` failures (or idempotent sinks), isolate single-record failures, and surface drops, timeouts, and worker panics on `flush()` and `shutdown()`.

```rust,no_run
use std::sync::Arc;
use vaelx_audit::{
    AuditPipeline, AuditRecord, BufferedSinkConfig, GENESIS_CHAIN_HASH, MemoryAuditSink,
    verify_hash_chain_with_head,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let store = Arc::new(MemoryAuditSink::new());
    let mirror = Arc::new(MemoryAuditSink::new());

    let pipeline = AuditPipeline::builder()
        .with_chained_sync_sink(store.clone(), GENESIS_CHAIN_HASH)
        .with_buffered_sink(mirror.clone(), BufferedSinkConfig::default())
        .with_service_name("auth-service")
        .build()?;

    let report = pipeline.emit(AuditRecord::new("auth.session.issued")).await?;
    assert!(report.all_accepted());
    pipeline.shutdown().await?;

    let rows = store.snapshot();
    let head = rows[0].metadata["chain_hash"].as_str().unwrap();
    verify_hash_chain_with_head(&rows, GENESIS_CHAIN_HASH, head, 1)?;
    assert_eq!(mirror.snapshot().len(), 1);
    Ok(())
}
```

## Licence

[MIT](https://github.com/neotales/rs-vaelx-audit/blob/dev/LICENSE.md)
