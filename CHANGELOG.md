# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-14

### Added

- Add `HashChainSink` (replacing `HashChainEnricher`) for serialized authoritative appends, `ChainState::Halted` cancellation/timeout protection, `reconcile`, and `verify_hash_chain_head` / `verify_hash_chain_with_head` terminal head and count verification.
- Add typed `AuditError` delivery classifications (`TransientSink`, `UncertainSink`, `BatchPartial`, `SinkErrorKind`), `SinkCapabilities::{atomic_batch, idempotent_writes}`, and `EmitError` preserving partial `DispatchReport` outcomes.
- Add `SinkDisposition` (`Written`, `Enqueued`, `Rejected`), `BufferedFailureHook`, per-record and aggregate queue byte budgets, and `write_timeout` protection on buffered and synchronous pipeline sinks.
- Add `AuditMigrationSpec::in_schema`, `schema_sql_in_schema`, `migration_for_in_schema`, and `DbapiAuditSink::with_schema` for explicit PostgreSQL and MSSQL schema qualification.
- Add isolated tests for privacy/redaction edge cases, validation bounds, OTel trace isolation, hash-chain fault injection, flush/shutdown concurrency, poison-pill batch isolation, SQL wildcard escaping, case-sensitive query parity, and SQLite readback integrity.

### Changed

- Promote `vaelx-audit-core`, `vaelx-audit`, and `vaelx-audit-sink-dbapi` to `0.1.0` with lockstep `=0.1.0` sibling workspace dependencies and `exclude = [".github/", "RELEASE.md"]` on member manifests.
- Upgrade `neotales-retry` and all `neotales-dbapi*` / `neotales-migration*` dependencies to `0.1.0` (`Delay::decorrelated_jitter`, explicit `RetryPolicy::new` validation, and `#[non_exhaustive]` `Dialect` handling).
- Make `AuditPipelineBuilder::build` fallible and make `tracing` optional in `vaelx-audit`.
- Scope `vaelx-audit-sink-dbapi` runtime support explicitly to `SQLite`, `PostgreSQL`, `MySQL`, `MariaDB`, `MSSQL`, and `libSQL`, marking `ClickHouse` and `Cloudflare D1` DDL-only (`AuditError::Unsupported` on runtime writes, queries, and `migrate_clickhouse`).
- Prune obsolete `RUSTSEC-2025-0134` (`rustls-pemfile`) ignore and unused `BSD-2-Clause` / `MPL-2.0` license allowances after upgrading `neotales-*` to `0.1.0`.
- Update `README.md`, crate READMEs, and `docs/architecture.md` to match `0.1.0` contracts and runtime support.

### Security

- Fix `mask_token` `*` redaction bypass, reject ambiguous or multi-`@` email tails in `redact_email`, keep only canonical `/24` and `/48` networks idempotent in `truncate_ip`, and enforce `PrivacyPolicy` after mutable enrichers on both sync and buffered paths.
- Validate `AuditRecord` fields (including untrimmed `name`, column bounds, NUL bytes, JSON object types and sizes, and signed 64-bit Unix nanosecond timestamps) and `AuditQuery` bounds (`offset <= i64::MAX`, filter timestamps) before chaining or SQL dispatch, and reject invalid flags or malformed JSON on DB readback.
- Escape `%`, `_`, `!`, and MSSQL `[` wildcards with `ESCAPE '!'` in `name_prefix` queries and enforce case-sensitive exact identifier comparisons independent of database default collations.
- Merge ambient `OtelContext` as a unit only when trace identities match or no explicit correlation exists, and validate non-zero trace and span IDs before `to_traceparent` formatting or emission.

### Fixed

- Fix `drain_all` in `AuditPipeline` so queued `Flush` and `Shutdown` barriers are never dropped, admission closes with `AuditError::Closed`, workers join once with shared shutdown results, and sticky worker failures (including drops, timer drains, timeouts, and panics) fail `flush()` and `shutdown()`.
- Fix non-transient retry blind spots and whole-batch poison-pill drops by retrying only `TransientSink` (or `idempotent_writes` sinks), preserving rollback and commit failure uncertainty, and isolating failing records in atomic batches.
- Fix `compute_chain_hash` feature sensitivity by adding a `vaelx-audit/chain-hash/v1` domain prefix, sorting all nested JSON objects (`Value::sort_all_objects`), validating seed hashes, and propagating JSON serialization errors.
- Fix PostgreSQL schema qualification, remove `dbo.` hardcoding and standalone `END;` in MSSQL DDL so `neotales-migration-mssql` preflight succeeds, register SQLite/PostgreSQL/libSQL secondary indexes in `managed_objects`, and enforce `table <= 49` / `ledger <= 55` bounds.
- Fix feature-gated tests and rustdoc intra-doc links across `--no-default-features` and single-feature builds in all three crates.

[0.1.0]: https://github.com/neotales/rs-vaelx-audit/releases/tag/v0.1.0
