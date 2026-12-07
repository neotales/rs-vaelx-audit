# `rs-vaelx-audit` Architecture & Sink Extension Contracts

## 1. Crate Layering

```mermaid
flowchart TD
    CORE["vaelx-audit-core<br/>AuditRecord, OtelContext, PrivacyPolicy, AuditQuery, AuditSink, AuditBatchSink, AuditQueryStore"]
    PIPE["vaelx-audit<br/>AuditPipeline, detect_hostname, HashChainEnricher, neotales-retry workers"]
    DB["vaelx-audit-sink-dbapi<br/>DbapiAuditSink + SQLite/Postgres/MySQL/MariaDB/MSSQL/ClickHouse/libSQL DDL & migrations"]
    FUTURE["Future Sink Crates<br/>vaelx-audit-sink-azure-logs · vaelx-audit-sink-worm · vaelx-audit-sink-search"]

    PIPE --> CORE
    DB --> CORE
    FUTURE --> CORE
```

- **`vaelx-audit-core`** holds zero runtime or database framework dependencies. Applications and auth libraries (`vaelx-auth`) can target core types or integrate via [`AuditPipeline`](../audit/src/pipeline.rs).
- **`vaelx-audit`** orchestrates enrichment (`node`, `OtelContextProvider`, `HashChainEnricher`), privacy redaction (`UserNameMode`, `AuditIpMode`), synchronous inline fan-out, and bounded background `AuditBatchSink` workers with `neotales-retry` jittered exponential backoff.
- **`vaelx-audit-sink-dbapi`** persists records cleanly to relational and analytical databases over `neotales-dbapi`. Applications control schema ownership: audit can manage its own `vaelx_audit_schema_history` ledger table (`migrate_sqlite`, `ledger = None`), record into the application's shared `neotales-migration` ledger (`Some("app_migrations")`), or let the application execute `AuditMigrationSpec::new(dialect, table)` itself without creating any audit migration table (`DbapiAuditSink` never runs implicit DDL).

## 2. Standard Record Schema

Every `AuditRecord` captures:

| Field | Type | Default Privacy / Enrichment |
|---|---|---|
| `id` | `Uuid` (`UUIDv7`) | Fresh monotonic ID per event |
| `name` | `String` | Stable action name (`1..=256` bytes) |
| `outcome` | `AuditOutcome` | `ok`, `denied`, or `error` |
| `timestamp` | `OffsetDateTime` | UTC timestamp (stored as `i64` Unix ns in SQL) |
| `tenant_id` | `Option<String>` | Tenant or workspace scope |
| `user_id` | `Option<String>` | Pseudonymous actor ID |
| `user_name` | `Option<String>` | **Masked by default** (`wf******@acme.com`, `al*** sm***`) |
| `ip` | `Option<String>` | Full IP or `/24` / `/48` subnet via `AuditIpMode` |
| `user_agent` | `Option<String>` | Client `User-Agent` header |
| `node` | `Option<String>` | Execution hostname (auto-detected by `AuditPipeline` when omitted) |
| `otel` | `OtelContext` | `trace_id`, `span_id`, `parent_span_id`, `trace_flags`, `trace_state`, `service_name` |
| `metadata` | `serde_json::Value` | Structured JSON object (`chain_prev_hash`, `chain_hash`, request metadata) |
| `dimensions` | `serde_json::Value` | Structured JSON object (billing/tenant/region analytics facets) |

## 3. Contracts for Upcoming Sink Crates

1. **Azure Log Analytics (`SinkKind::LogAnalytics`):**
   - Implement `AuditSink` and `AuditBatchSink` using `.with_buffered_sink(...)` against Azure Monitor Logs Ingestion API (`DCR` / `DCE`), flattening `otel`, `metadata`, and `dimensions` into custom table columns (`*_s`, `*_dynamic`).
2. **WORM Immutable Archives (`SinkKind::Worm`):**
   - Set `SinkCapabilities { kind: SinkKind::Worm, supports_batch: true, supports_query: false, immutable_worm: true }`.
   - Combine `HashChainEnricher` with batched NDJSON + SHA-256 object uploads using S3 Object Lock, Azure Immutable Blob Storage, or GCS Bucket Lock retention policies.
3. **Search Indexes (`SinkKind::SearchIndex`):**
   - Implement `AuditSink`, `AuditBatchSink` (e.g., OpenSearch/Elasticsearch `_bulk` or Meilisearch document batches), and `AuditQueryStore` (`SupportsQuery = true`) mapping `AuditQuery` predicates and aggregations cleanly onto `dimensions` and `metadata`.

## 4. `vaelx-auth` Integration Seam

`vaelx-auth-core` defines `AuditHook`, `AuditHookEvent`, and `AuditTraceContext` with zero coupling to `vaelx-audit`. Applications attach an `Arc<dyn AuditHook>` implementation backed by `AuditPipeline` to route auth events across SQLite/Postgres/ClickHouse/WORM/SIEM sinks automatically.
