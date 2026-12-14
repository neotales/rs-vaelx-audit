# vaelx-audit-core

Core audit record types, OpenTelemetry correlation, username and IP minimization helpers, query filters, and sink traits.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-vaelx-audit)

By [x0craft](https://github.com/x0craft).

[![crates.io](https://img.shields.io/crates/v/vaelx-audit-core.svg)](https://crates.io/crates/vaelx-audit-core) [![docs.rs](https://docs.rs/vaelx-audit-core/badge.svg)](https://docs.rs/vaelx-audit-core) [![CI](https://github.com/neotales/rs-vaelx-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-vaelx-audit/actions/workflows/ci.yml)

## Install

```sh
cargo add vaelx-audit-core
cargo add serde_json
cargo add tokio --features macros,rt-multi-thread
```

Enable `--features tracing` to include `TracingAuditSink`.

## What you can do 🧾

**Build, redact, validate, and query `AuditRecord` values.** `AuditRecord::with_user_name` masks local parts by character count (`wf******@acme.com`) and replaces ambiguous email tails with `"[redacted]"`, while `AuditIpMode::Truncated` truncates addresses to canonical `/24` or `/48` subnets. Redaction applies only to `user_name` and `ip`; `metadata` and `dimensions` are stored as JSON objects without PII filtering.

```rust,no_run
use serde_json::json;
use vaelx_audit_core::{
    AuditIpMode, AuditOutcome, AuditQuery, AuditQueryStore, AuditRecord, AuditSink,
    MemoryAuditSink,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let sink = MemoryAuditSink::new();
    let record = AuditRecord::new("auth.sign_in.ok")
        .with_outcome(AuditOutcome::Ok)
        .with_tenant_id("acme")
        .with_user_id("u-42")
        .with_user_name("wfischer@acme.com")
        .with_ip_mode("203.0.113.42", AuditIpMode::Truncated)
        .with_metadata("method", json!("passkey"));

    record.validate()?;
    sink.write(&record).await?;

    let page = sink
        .query(&AuditQuery::new().tenant_id("acme").name_prefix("auth."))
        .await?;
    assert_eq!(page.total, 1);
    assert_eq!(page.items[0].user_name.as_deref(), Some("wf******@acme.com"));
    assert_eq!(page.items[0].ip.as_deref(), Some("203.0.113.0/24"));
    Ok(())
}
```

## Licence

[MIT](https://github.com/neotales/rs-vaelx-audit/blob/dev/LICENSE.md)
