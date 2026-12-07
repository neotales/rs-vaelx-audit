# vaelx-audit-sink-dbapi

Database `AuditSink`, `AuditBatchSink`, and `AuditQueryStore` over `neotales-dbapi` and `neotales-migration`.

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-vaelx-audit)

By [x0craft](https://github.com/x0craft).

## Install

```sh
cargo add vaelx-audit-sink-dbapi --features sqlite
```

## What you can do 🗄️

**Persist and query audit logs across 8 SQL dialects.** Enables `SQLite`, `PostgreSQL`, `MySQL`, `MariaDB`, `SQL Server`, `ClickHouse`, `libSQL`, and `D1` through one `DbapiAuditSink` backed by dialect-native DDL and `neotales-migration`.

**Choose standalone or application-managed migrations.** Call `migrate_sqlite` (or `migrate_postgres` / `migrate_mysql` / etc. with `ledger = None`) to let audit manage its own `vaelx_audit_schema_history` ledger table, pass your app's ledger table name (`Some("app_schema_history")`), or use `AuditMigrationSpec::new(dialect, table)` to apply the DDL inside your application's own migration runner. `DbapiAuditSink::new` never runs DDL implicitly.

## Licence

[MIT](LICENSE.md)
