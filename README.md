# rs-vaelx-audit

Multi-sink audit logging for Rust with OpenTelemetry trace correlation, username and IP minimization, node tracking, JSON metadata, and SQL storage backends.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-vaelx-audit)

By [x0craft](https://github.com/x0craft).

[![CI](https://github.com/neotales/rs-vaelx-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-vaelx-audit/actions/workflows/ci.yml) [![Crates.io](https://img.shields.io/crates/v/vaelx-audit.svg)](https://crates.io/crates/vaelx-audit) [![docs.rs](https://docs.rs/vaelx-audit/badge.svg)](https://docs.rs/vaelx-audit)

## Crates

| Crate | Purpose |
|---|---|
| `vaelx-audit-core` | Canonical `AuditRecord`, `OtelContext`, `UserNameMode` and `AuditIpMode` helpers, `AuditSink`, `AuditBatchSink`, and `AuditQueryStore` traits |
| `vaelx-audit` | Multi-sink `AuditPipeline`, hostname enrichment, serialized `HashChainSink`, and bounded jittered batch retries |
| `vaelx-audit-sink-dbapi` | Dialect-aware SQL sink and migrations over `neotales-dbapi` (runtime support for SQLite, PostgreSQL, MySQL, MariaDB, MSSQL, and libSQL; DDL only for ClickHouse and D1) |

## Install

```sh
cargo add vaelx-audit
cargo add vaelx-audit-sink-dbapi --features sqlite
cargo add serde_json
cargo add tokio --features macros,rt-multi-thread
```

## What you can do 🛡️

**Capture validated audit events with checked delivery.** `AuditRecord::with_user_name` masks emails (`wf******@acme.com`) and handles by character count, while `AuditPipeline::emit` applies the configured `PrivacyPolicy` after custom enrichers, validates field and timestamp bounds, reports per-sink `Written`, `Enqueued`, or `Rejected` outcomes, and returns `EmitError` with partial results on failure. Privacy helpers process only `user_name` and `ip`; custom `metadata` and `dimensions` JSON values are stored without PII scrubbing.

```rust,no_run
use std::sync::Arc;
use serde_json::json;
use vaelx_audit::{
    AuditOutcome, AuditPipeline, AuditRecord, BufferedSinkConfig, OtelContext,
};
use vaelx_audit_sink_dbapi::{DbapiAuditSink, open_sqlite_memory};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pool = open_sqlite_memory().await?;
    let db_sink = Arc::new(DbapiAuditSink::new(pool));

    let pipeline = AuditPipeline::builder()
        .with_buffered_sink(db_sink, BufferedSinkConfig::default())
        .with_service_name("vaelspire")
        .build()?;

    let record = AuditRecord::new("auth.session.issued")
        .with_outcome(AuditOutcome::Ok)
        .with_tenant_id("acme")
        .with_user_id("0193a8f2-0000-7000-8000-000000000001")
        .with_user_name("wfischer@acme.com")
        .with_ip("203.0.113.42")
        .with_user_agent("Mozilla/5.0")
        .with_otel(
            OtelContext::from_traceparent(
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                None,
            )
            .expect("valid traceparent")
            .with_span_id("b7ad6b7169203331"),
        )
        .with_metadata("mfa_method", json!("passkey"))
        .with_dimension("region", json!("eu-central-1"));

    let report = pipeline.emit(record).await?;
    assert!(report.all_accepted());
    pipeline.shutdown().await?;
    Ok(())
}
```

**Verify tamper-evident chains on one authoritative sink.** Enable the default `hash-chain` feature and attach `.with_chained_sync_sink(...)` or `HashChainSink` so records are validated first, linked with canonical SHA-256 hashes, and persisted serially. Buffered queues are volatile in-memory channels rather than crash-proof logs, and secondary sinks act as mirrors. See [the architecture guide](https://github.com/neotales/rs-vaelx-audit/blob/dev/docs/architecture.md) for sink contracts and recovery rules.

## Licence

[MIT](https://github.com/neotales/rs-vaelx-audit/blob/dev/LICENSE.md)
