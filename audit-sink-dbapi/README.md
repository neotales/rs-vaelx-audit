# vaelx-audit-sink-dbapi

Database `AuditSink`, `AuditBatchSink`, and `AuditQueryStore` over `neotales-dbapi` and `neotales-migration`.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-vaelx-audit)

By [x0craft](https://github.com/x0craft).

[![crates.io](https://img.shields.io/crates/v/vaelx-audit-sink-dbapi.svg)](https://crates.io/crates/vaelx-audit-sink-dbapi) [![docs.rs](https://docs.rs/vaelx-audit-sink-dbapi/badge.svg)](https://docs.rs/vaelx-audit-sink-dbapi) [![CI](https://github.com/neotales/rs-vaelx-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/neotales/rs-vaelx-audit/actions/workflows/ci.yml)

## Install

```sh
cargo add vaelx-audit-sink-dbapi --features sqlite
cargo add vaelx-audit-core
cargo add tokio --features macros,rt-multi-thread
```

Available backend features: `sqlite`, `postgres`, `mysql`, `mariadb`, `mssql`, `libsql`, `clickhouse`, and `all-databases`.

## What you can do 🗄️

**Persist and query audit logs across six SQL engines.** `DbapiAuditSink` executes parameterized writes, atomic batch transactions, and literal case-sensitive queries on `SQLite`, `PostgreSQL`, `MySQL`, `MariaDB`, `SQL Server`, and `libSQL` / `Turso`. `ClickHouse` and `Cloudflare D1` support DDL generation only in `0.1.0` and fail closed with `AuditError::Unsupported` on runtime writes, queries, and `migrate_clickhouse`.

```rust,no_run
use vaelx_audit_core::{AuditQuery, AuditQueryStore, AuditRecord, AuditSink};
use vaelx_audit_sink_dbapi::{DbapiAuditSink, open_sqlite_memory};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pool = open_sqlite_memory().await?;
    let sink = DbapiAuditSink::new(pool);

    let record = AuditRecord::new("auth.sign_in.ok")
        .with_tenant_id("acme")
        .with_user_name("wfischer@acme.com");
    sink.write(&record).await?;

    let page = sink
        .query(&AuditQuery::new().tenant_id("acme").name_prefix("auth."))
        .await?;
    assert_eq!(page.total, 1);
    assert_eq!(page.items[0].id, record.id);
    Ok(())
}
```

**Manage standalone, shared-ledger, or custom-schema migrations.** Call `migrate_sqlite`, `migrate_postgres`, `migrate_mysql`, `migrate_mariadb`, `migrate_mssql`, or `migrate_libsql` for built-in ledger migrations, or pass `AuditMigrationSpec::in_schema` to your own migration runner. For non-default schemas on PostgreSQL and MSSQL, pass the same schema name to `DbapiAuditSink::with_schema` so DDL and DML target the same relation. Automated suite tests verify SQLite in-memory round trips, MSSQL trusted-script preflight, and offline SQL rendering; testing live PostgreSQL, MySQL, MariaDB, MSSQL, and libSQL servers requires external database instances.

## Licence

[MIT](https://github.com/neotales/rs-vaelx-audit/blob/dev/LICENSE.md)
