# rs-vaelx-audit

Multi-sink audit logging for Rust with `OpenTelemetry` trace correlation, partial username masking, node tracking, JSON metadata/dimensions, and pluggable storage backends.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-vaelx-audit)

By [x0craft](https://github.com/x0craft).

[![CI](https://github.com/neotales/rs-vaelx-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-vaelx-audit/actions/workflows/ci.yml) [![Crates.io](https://img.shields.io/crates/v/vaelx-audit.svg)](https://crates.io/crates/vaelx-audit) [![docs.rs](https://docs.rs/vaelx-audit/badge.svg)](https://docs.rs/vaelx-audit)

## Crates

| Crate | Purpose |
|---|---|
| `vaelx-audit-core` | Canonical `AuditRecord`, `OtelContext`, `UserNameMode`/`AuditIpMode` privacy helpers, `AuditSink`/`AuditBatchSink`/`AuditQueryStore` traits |
| `vaelx-audit` | Multi-sink `AuditPipeline`, hostname enrichment, `SHA-256` hash chaining, and jittered batch retries |
| `vaelx-audit-sink-dbapi` | Dialect-aware SQL database sinks and migrations over `neotales-dbapi` (`SQLite`, `PostgreSQL`, `MySQL`, `MariaDB`, `MSSQL`, `ClickHouse`, `libSQL`) |

## Install

```sh
cargo add vaelx-audit
cargo add vaelx-audit-sink-dbapi --features sqlite
```

## What you can do 🛡️

**Capture rich security and domain audit trails with safe defaults.** `AuditRecord` masks emails and usernames (`wf******@acme.com`) by default, records client IP, `User-Agent`, execution hostname (`node`), `OpenTelemetry` trace/span context, and structured `metadata` and `dimensions` JSON objects.

```rust,no_run
use std::sync::Arc;
use serde_json::json;
use vaelx_audit::{AuditPipeline, BufferedSinkConfig};
use vaelx_audit_core::{AuditOutcome, AuditRecord, OtelContext};
use vaelx_audit_sink_dbapi::{DbapiAuditSink, open_sqlite_memory};

# async fn demo() -> Result<(), Box<dyn std::error::Error>> {
let pool = open_sqlite_memory().await?;
let db_sink = Arc::new(DbapiAuditSink::new(pool));

let pipeline = AuditPipeline::builder()
    .with_buffered_sink(db_sink, BufferedSinkConfig::default())
    .with_service_name("vaelspire")
    .build();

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
        .unwrap()
        .with_span_id("b7ad6b7169203331"),
    )
    .with_metadata("mfa_method", json!("passkey"))
    .with_dimension("region", json!("eu-central-1"));

pipeline.emit(record).await?;
pipeline.shutdown().await;
# Ok(())
# }
```

**Extend to Azure Log Analytics, WORM stores, and search indexes.** Implement `AuditSink`, `AuditBatchSink`, and optionally `AuditQueryStore` using the exact same `AuditRecord` contract described in [the architecture guide](docs/architecture.md).

## Licence

[MIT](LICENSE.md)
