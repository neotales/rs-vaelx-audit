# `rs-vaelx-audit` Architecture and Sink Contracts

## 1. Crate layering

```mermaid
flowchart TD
    CORE["vaelx-audit-core<br/>AuditRecord, OtelContext, PrivacyPolicy, AuditQuery, AuditSink, AuditBatchSink, AuditQueryStore"]
    PIPE["vaelx-audit<br/>AuditPipeline, detect_hostname, HashChainSink, neotales-retry workers"]
    DB["vaelx-audit-sink-dbapi<br/>DbapiAuditSink + SQLite/Postgres/MySQL/MariaDB/MSSQL/libSQL runtime + ClickHouse/D1 DDL"]
    FUTURE["Future Sink Crates<br/>vaelx-audit-sink-azure-logs · vaelx-audit-sink-worm · vaelx-audit-sink-search"]

    PIPE --> CORE
    DB --> CORE
    FUTURE --> CORE
```

- **`vaelx-audit-core`** holds zero runtime or database framework dependencies. It defines canonical records, privacy helpers, typed errors (`AuditError` with `Permanent`, `Transient`, `Uncertain`, and `BatchPartial` semantics), and sink capability flags (`atomic_batch`, `idempotent_writes`).
- **`vaelx-audit`** orchestrates enrichment (`node`, unit-checked `OtelContextProvider`, custom `AuditEnricher` hooks), final `PrivacyPolicy` enforcement after mutable enrichers, `AuditRecord::validate`, serialized `HashChainSink` appends on one authoritative sync sink, sequential inline mirror sync writes, and bounded volatile background `AuditBatchSink` workers with `neotales-retry` decorrelated jittered backoff.
- **`vaelx-audit-sink-dbapi`** persists and queries audit records over `neotales-dbapi` for six runtime SQL engines (`SQLite`, `PostgreSQL`, `MySQL`, `MariaDB`, `MSSQL`, `libSQL`) and generates DDL (`AuditMigrationSpec`, `schema_sql`, `schema_sql_in_schema`) including `ClickHouse` and `Cloudflare D1` (DDL-only in `0.1.0`; runtime calls return `AuditError::Unsupported`).

## 2. Pipeline execution order and failure guarantees

1. **Admission:** `AuditPipeline::emit` checks the admission gate and rejects new emits with `AuditError::Closed` once `shutdown` begins.
2. **Enrichment and final privacy:** `node`, `OtelContext` (merged as a unit only when trace identities agree or no explicit trace correlation is set), `service_name`, and user `AuditEnricher` hooks run first. `PrivacyPolicy` is applied afterward so no enricher can restore omitted or raw `user_name`/`ip` fields. Free-form `metadata` and `dimensions` JSON values are not PII-filtered.
3. **Validation:** `AuditRecord::validate` checks length bounds (`name <= 256`, `tenant_id <= 128`, `user_id <= 128`, `user_name <= 320`, `ip <= 128`, `node <= 255`, `user_agent <= 2048`, `trace_state <= 2048`, `service_name <= 128`, `metadata <= 48 KiB`, `dimensions <= 16 KiB`, total encoded size `<= 64 KiB`), NUL bytes, signed 64-bit Unix nanosecond timestamp bounds, non-zero W3C hex trace/span IDs, and object-typed JSON.
4. **Hash chaining (opt-in):** `HashChainSink::append` serializes writes under an async mutex, computes `vaelx-audit/chain-hash/v1` SHA-256 over canonically sorted JSON (`Value::sort_all_objects`), advances `head_hash` only on confirmed `Ok(())`, preserves the prior head on known-unapplied failures, and enters `ChainState::Halted` on indeterminate outcomes, timeouts, or mid-write cancellation until `reconcile` is called.
5. **Buffered mirrors:** Workers enforce both record count (`capacity`) and aggregate encoded byte budgets (`max_queue_bytes`), bound hung writes with `write_timeout` (surfaced as `AuditError::UncertainSink`), retry only `TransientSink` (or `idempotent_writes` sinks), isolate poison-pill rows inside failed batches, and retain sticky failure counts so `flush()` and `shutdown()` never certify lost work.

## 3. Standard record schema

| Field | Type | Bounds and default behavior |
|---|---|---|
| `id` | `Uuid` (`UUIDv7`) | Fresh monotonic ID per event (`36` chars in SQL) |
| `name` | `String` | Stable action name (`1..=256` bytes, non-blank, no NUL) |
| `outcome` | `AuditOutcome` | `ok`, `denied`, or `error` |
| `timestamp` | `OffsetDateTime` | UTC timestamp within signed 64-bit Unix nanoseconds |
| `tenant_id` | `Option<String>` | Tenant or workspace scope (`<= 128` bytes) |
| `user_id` | `Option<String>` | Pseudonymous actor ID (`<= 128` bytes) |
| `user_name` | `Option<String>` | Masked by default (`<= 320` bytes) |
| `ip` | `Option<String>` | Full IP or canonical `/24` / `/48` subnet (`<= 128` bytes) |
| `user_agent` | `Option<String>` | Client `User-Agent` header (`<= 2048` bytes) |
| `node` | `Option<String>` | Execution hostname (`<= 255` bytes) |
| `otel` | `OtelContext` | Validated W3C `trace_id` (32 hex), `span_id` / `parent_span_id` (16 hex), `trace_flags`, `trace_state`, `service_name` |
| `metadata` | `serde_json::Value` | JSON object (`<= 48 KiB`, sorted keys for hash chaining) |
| `dimensions` | `serde_json::Value` | JSON object (`<= 16 KiB`, sorted keys for hash chaining) |

## 4. Database storage and query parity

- **Schema qualification:** `migrate_postgres` and `migrate_mssql` qualify both tables and index targets within `schema` and record managed objects (including secondary indexes on SQLite, libSQL, and PostgreSQL). Call `DbapiAuditSink::with_schema` when using non-default schemas.
- **Identifier bounds:** Audit table names are capped at `49` bytes (so `idx_{table}_tenant_ts` fits within `63` bytes), migration ledgers at `55` bytes, and reserved SQL keywords are rejected.
- **Query parity and consistency:** Exact text predicates use binary/case-sensitive collations across SQLite, PostgreSQL (`COLLATE "C"`), MySQL/MariaDB (`CAST(... AS BINARY)`), and MSSQL (`COLLATE Latin1_General_BIN2`). `name_prefix` escapes `!`, `%`, `_` (and `[` on MSSQL) with `ESCAPE '!'` (paired with `substr` on SQLite). `DbapiAuditSink::query` executes `COUNT(*)` and `SELECT` sequentially on one session, so concurrent inserts can shift `total` relative to `items`.

## 5. Contracts for upcoming sink crates

1. **Azure Log Analytics (`SinkKind::LogAnalytics`):**
   Implement `AuditSink` and `AuditBatchSink` against Azure Monitor Logs Ingestion API (`DCR` / `DCE`) using explicit `SinkErrorKind` classifications so only pre-commit transient errors auto-retry.
2. **WORM Immutable Archives (`SinkKind::Worm`):**
   Set `SinkCapabilities::new(SinkKind::Worm).with_batch(true).with_immutable_worm(true)` and verify chains with `verify_hash_chain_with_head` against a trusted terminal head hash and record count.
3. **Search Indexes (`SinkKind::SearchIndex`):**
   Implement `AuditSink`, `AuditBatchSink`, and `AuditQueryStore` preserving literal case-sensitive `name_prefix` and exact identifier semantics.

## 6. `vaelx-auth` integration seam

`vaelx-auth-core` defines `AuditHook`, `AuditHookEvent`, and `AuditTraceContext` without coupling to `vaelx-audit`. Applications attach an `Arc<dyn AuditHook>` implementation backed by `AuditPipeline` to route auth events to validated sinks.
