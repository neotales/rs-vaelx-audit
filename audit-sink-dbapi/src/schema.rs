//! Multi-dialect audit table DDL, schema qualification, ledger ownership options, and
//! `neotales-migration` helpers.
//!
//! Applications choose between three schema management modes:
//! 1. **Standalone audit ledger (`DEFAULT_MIGRATION_LEDGER`):** call `migrate_sqlite` (or pass
//!    `None` as `ledger` to `migrate_postgres`, `migrate_mysql`, `migrate_mariadb`, `migrate_mssql`,
//!    or `migrate_libsql`) so audit owns its own `vaelx_audit_schema_history` table.
//! 2. **Shared application ledger:** pass a custom ledger name (`Some("app_schema_history")` or
//!    `migrate_sqlite_with_ledger`) so the application records `vaelx_audit` inside its own
//!    `neotales-migration` ledger.
//! 3. **Application-managed schema:** inspect [`AuditMigrationSpec::new`] or
//!    [`AuditMigrationSpec::in_schema`] (`.sql`, `.into_migrations()`, `.fingerprint`,
//!    `.managed_objects`) and apply DDL through your application's own migration pipeline or
//!    `MigrationRegistry`. `DbapiAuditSink` never runs DDL implicitly.
//!
//! `ClickHouse` and `Cloudflare D1` support DDL generation only in `0.1.0`; runtime writes,
//! queries, and `migrate_clickhouse` fail closed with [`AuditError::Unsupported`].

use neotales_dbapi::Dialect;
use neotales_migration::{Migration, Migrations};
use vaelx_audit_core::AuditError;

/// Default table name created and queried by `DbapiAuditSink`.
pub const DEFAULT_AUDIT_TABLE: &str = "vaelx_audit";

/// Stable module identifier recorded in `neotales-migration` ledgers.
pub const AUDIT_MIGRATION_MODULE: &str = "vaelx_audit";

/// Stable schema fingerprint for version `1` of the `vaelx_audit` DDL module.
pub const AUDIT_MIGRATION_FINGERPRINT: &str = "vaelx-audit/v1/vaelx_audit";

/// Default standalone migration ledger table when audit manages its own migrations.
pub const DEFAULT_MIGRATION_LEDGER: &str = "vaelx_audit_schema_history";

/// Maximum length permitted for generic SQL identifiers (`63` bytes for PostgreSQL parity).
pub const MAX_AUDIT_IDENTIFIER_BYTES: usize = 63;

/// Maximum length permitted for audit table names so derived index names (`idx_{table}_tenant_ts`)
/// fit within 63 bytes on every supported engine.
pub const MAX_AUDIT_TABLE_BYTES: usize = 49;

/// Maximum length permitted for migration ledger names so `{ledger}_modules` (`+8`) and
/// `{ledger}_meta` (`+5`) fit within 63 bytes on every migration backend.
pub const MAX_MIGRATION_LEDGER_BYTES: usize = 55;

const RESERVED_SQL_WORDS: &[&str] = &[
    "alter",
    "and",
    "as",
    "begin",
    "by",
    "case",
    "check",
    "constraint",
    "create",
    "database",
    "default",
    "delete",
    "drop",
    "else",
    "end",
    "exec",
    "execute",
    "false",
    "from",
    "function",
    "grant",
    "group",
    "if",
    "in",
    "index",
    "insert",
    "into",
    "join",
    "key",
    "like",
    "limit",
    "not",
    "null",
    "offset",
    "on",
    "or",
    "order",
    "primary",
    "procedure",
    "revoke",
    "schema",
    "select",
    "set",
    "table",
    "then",
    "trigger",
    "true",
    "update",
    "user",
    "values",
    "view",
    "when",
    "where",
];

/// Schema descriptor returned by [`AuditMigrationSpec::new`] or [`AuditMigrationSpec::in_schema`]
/// for applications managing migrations themselves.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuditMigrationSpec {
    /// Stable module identifier (`"vaelx_audit"`).
    pub module: &'static str,
    /// Stable fingerprint for schema drift detection.
    pub fingerprint: &'static str,
    /// Optional explicit schema (`PostgreSQL` / `MSSQL`).
    pub schema: Option<String>,
    /// Target audit table name.
    pub table: String,
    /// Dialect-specific DDL script (`CREATE TABLE` + indexes).
    pub sql: String,
    /// SQL objects (table and managed indexes where applicable) owned by this module.
    pub managed_objects: Vec<String>,
}

impl AuditMigrationSpec {
    /// Builds a dialect-specific migration specification for `table`.
    ///
    /// # Errors
    /// Returns [`AuditError::Validation`] if `table` is not a valid SQL table identifier, or
    /// [`AuditError::Unsupported`] if `dialect` is unknown.
    pub fn new(dialect: Dialect, table: impl Into<String>) -> Result<Self, AuditError> {
        Self::build(dialect, None, table.into())
    }

    /// Builds a schema-qualified migration specification for `schema.table` (`PostgreSQL` / `MSSQL`).
    ///
    /// # Errors
    /// Returns [`AuditError::Validation`] for invalid identifiers or [`AuditError::Unsupported`] for
    /// dialects without schema qualification.
    pub fn in_schema(
        dialect: Dialect,
        schema: impl Into<String>,
        table: impl Into<String>,
    ) -> Result<Self, AuditError> {
        Self::build(dialect, Some(schema.into()), table.into())
    }

    fn build(dialect: Dialect, schema: Option<String>, table: String) -> Result<Self, AuditError> {
        let sql = schema_sql_in_schema(dialect, schema.as_deref(), &table)?;
        let managed_objects = managed_object_names(dialect, &table)?;
        Ok(Self {
            module: AUDIT_MIGRATION_MODULE,
            fingerprint: AUDIT_MIGRATION_FINGERPRINT,
            schema,
            table,
            sql,
            managed_objects,
        })
    }

    /// Wraps this DDL specification in a [`Migrations`] collection for `neotales-migration` callers.
    ///
    /// # Errors
    /// Returns [`AuditError::Sink`] if constructing [`Migration`] or [`Migrations`] fails.
    pub fn into_migrations(self) -> Result<Migrations, AuditError> {
        let migration =
            Migration::new(1, format!("{}_{}", self.module, self.table), self.sql, None)
                .map_err(|err| AuditError::sink("migration", err.to_string()))?;
        Migrations::new(vec![migration])
            .map_err(|err| AuditError::sink("migration", err.to_string()))
    }
}

/// Validates that `ident` is a safe lowercase non-keyword SQL identifier (`^[a-z_][a-z0-9_]{0,62}$`).
///
/// # Errors
/// Returns [`AuditError::Validation`] if `ident` is empty, longer than 63 bytes, contains
/// disallowed characters, or is a reserved SQL keyword.
pub fn validate_identifier(ident: &str) -> Result<(), AuditError> {
    if ident.is_empty()
        || ident.len() > MAX_AUDIT_IDENTIFIER_BYTES
        || !ident.is_ascii()
        || !(ident.as_bytes()[0].is_ascii_lowercase() || ident.as_bytes()[0] == b'_')
        || ident
            .bytes()
            .any(|b| !b.is_ascii_lowercase() && !b.is_ascii_digit() && b != b'_')
    {
        return Err(AuditError::Validation(format!(
            "invalid SQL identifier '{ident}': must match ^[a-z_][a-z0-9_]{{0,62}}$"
        )));
    }
    if RESERVED_SQL_WORDS.contains(&ident) {
        return Err(AuditError::Validation(format!(
            "invalid SQL identifier '{ident}': reserved SQL keyword"
        )));
    }
    Ok(())
}

/// Validates a target audit table identifier (`<= 49` bytes so derived index names fit in 63 bytes).
///
/// # Errors
/// Returns [`AuditError::Validation`] if `table` fails identifier rules or exceeds 49 bytes.
pub fn validate_table_identifier(table: &str) -> Result<(), AuditError> {
    validate_identifier(table)?;
    if table.len() > MAX_AUDIT_TABLE_BYTES {
        return Err(AuditError::Validation(format!(
            "audit table identifier '{table}' exceeds {MAX_AUDIT_TABLE_BYTES} bytes (required for bounded index names)"
        )));
    }
    Ok(())
}

/// Validates a migration ledger identifier (`<= 55` bytes for `_modules` / `_meta` suffixes).
///
/// # Errors
/// Returns [`AuditError::Validation`] if `ledger` fails identifier rules or exceeds 55 bytes.
pub fn validate_ledger_identifier(ledger: &str) -> Result<(), AuditError> {
    validate_identifier(ledger)?;
    if ledger.len() > MAX_MIGRATION_LEDGER_BYTES {
        return Err(AuditError::Validation(format!(
            "migration ledger identifier '{ledger}' exceeds {MAX_MIGRATION_LEDGER_BYTES} bytes"
        )));
    }
    Ok(())
}

pub(crate) fn validate_schema_identifier(dialect: Dialect, schema: &str) -> Result<(), AuditError> {
    validate_identifier(schema)?;
    match dialect {
        Dialect::Postgres => {
            if schema.starts_with("pg_") || schema == "information_schema" {
                return Err(AuditError::Validation(format!(
                    "PostgreSQL schema '{schema}' cannot target system catalogs"
                )));
            }
            Ok(())
        }
        Dialect::Mssql => {
            if matches!(schema, "sys" | "information_schema") {
                return Err(AuditError::Validation(format!(
                    "MSSQL schema '{schema}' cannot target system catalogs"
                )));
            }
            Ok(())
        }
        Dialect::Sqlite
        | Dialect::LibSql
        | Dialect::MySql
        | Dialect::MariaDb
        | Dialect::ClickHouse
        | Dialect::D1 => Err(AuditError::Unsupported(format!(
            "explicit schema qualification is not supported for SQL dialect '{}'",
            dialect.as_str()
        ))),
        other => Err(AuditError::Unsupported(format!(
            "explicit schema qualification is not supported for SQL dialect '{}'",
            other.as_str()
        ))),
    }
}

/// Returns the four canonical audit secondary index names for `table`.
///
/// # Errors
/// Returns [`AuditError::Validation`] if `table` is invalid or exceeds 49 bytes.
pub fn index_names_for(table: &str) -> Result<[String; 4], AuditError> {
    validate_table_identifier(table)?;
    Ok([
        format!("idx_{table}_ts"),
        format!("idx_{table}_tenant_ts"),
        format!("idx_{table}_user_ts"),
        format!("idx_{table}_trace"),
    ])
}

fn managed_object_names(dialect: Dialect, table: &str) -> Result<Vec<String>, AuditError> {
    match dialect {
        Dialect::Sqlite | Dialect::LibSql | Dialect::D1 | Dialect::Postgres => {
            let [i1, i2, i3, i4] = index_names_for(table)?;
            Ok(vec![table.to_owned(), i1, i2, i3, i4])
        }
        Dialect::MySql | Dialect::MariaDb | Dialect::Mssql | Dialect::ClickHouse => {
            validate_table_identifier(table)?;
            Ok(vec![table.to_owned()])
        }
        other => Err(AuditError::Unsupported(format!(
            "unsupported SQL dialect '{}'",
            other.as_str()
        ))),
    }
}

/// Generates dialect-appropriate DDL (`CREATE TABLE` + secondary indexes) for `table`.
///
/// Supports `SQLite`, `PostgreSQL`, `MySQL`, `MariaDB`, `MSSQL`, `ClickHouse` (DDL-only),
/// `libSQL`, and `D1` (DDL-only). Unknown [`Dialect`] variants return [`AuditError::Unsupported`].
///
/// # Errors
/// Returns [`AuditError::Validation`] if `table` is invalid or [`AuditError::Unsupported`] for
/// unknown dialects.
pub fn schema_sql(dialect: Dialect, table: &str) -> Result<String, AuditError> {
    schema_sql_in_schema(dialect, None, table)
}

/// Generates dialect-appropriate DDL for `table`, optionally qualified within `schema`
/// (`PostgreSQL` and `MSSQL`).
///
/// # Errors
/// Returns [`AuditError::Validation`] for invalid identifiers or [`AuditError::Unsupported`] if
/// `schema` is unsupported on `dialect` or `dialect` is unknown.
pub fn schema_sql_in_schema(
    dialect: Dialect,
    schema: Option<&str>,
    table: &str,
) -> Result<String, AuditError> {
    validate_table_identifier(table)?;
    if let Some(s) = schema {
        validate_schema_identifier(dialect, s)?;
    }
    let sql = match dialect {
        Dialect::Sqlite | Dialect::LibSql | Dialect::D1 => sqlite_schema_sql(table),
        Dialect::Postgres => postgres_schema_sql(schema, table),
        Dialect::MySql | Dialect::MariaDb => mysql_schema_sql(table),
        Dialect::Mssql => mssql_schema_sql(schema.unwrap_or("dbo"), table),
        Dialect::ClickHouse => clickhouse_schema_sql(table),
        other => {
            return Err(AuditError::Unsupported(format!(
                "unsupported SQL dialect for DDL: {}",
                other.as_str()
            )));
        }
    };
    Ok(sql)
}

fn sqlite_schema_sql(table: &str) -> String {
    format!(
        "CREATE TABLE IF NOT EXISTS {table} (\n\
             id TEXT PRIMARY KEY,\n\
             name TEXT NOT NULL,\n\
             outcome TEXT NOT NULL,\n\
             timestamp INTEGER NOT NULL,\n\
             tenant_id TEXT,\n\
             user_id TEXT,\n\
             user_name TEXT,\n\
             ip TEXT,\n\
             user_agent TEXT,\n\
             node TEXT,\n\
             trace_id TEXT,\n\
             span_id TEXT,\n\
             parent_span_id TEXT,\n\
             trace_flags INTEGER,\n\
             trace_state TEXT,\n\
             service_name TEXT,\n\
             metadata_json TEXT NOT NULL,\n\
             dimensions_json TEXT NOT NULL\n\
         );\n\
         CREATE INDEX IF NOT EXISTS idx_{table}_ts ON {table} (timestamp, id);\n\
         CREATE INDEX IF NOT EXISTS idx_{table}_tenant_ts ON {table} (tenant_id, timestamp);\n\
         CREATE INDEX IF NOT EXISTS idx_{table}_user_ts ON {table} (user_id, timestamp);\n\
         CREATE INDEX IF NOT EXISTS idx_{table}_trace ON {table} (trace_id);"
    )
}

fn postgres_schema_sql(schema: Option<&str>, table: &str) -> String {
    let target = match schema {
        Some(s) => format!("\"{s}\".\"{table}\""),
        None => table.to_owned(),
    };
    format!(
        "CREATE TABLE IF NOT EXISTS {target} (\n\
             id VARCHAR(36) PRIMARY KEY,\n\
             name VARCHAR(256) NOT NULL,\n\
             outcome VARCHAR(16) NOT NULL,\n\
             timestamp BIGINT NOT NULL,\n\
             tenant_id VARCHAR(128),\n\
             user_id VARCHAR(128),\n\
             user_name VARCHAR(320),\n\
             ip VARCHAR(128),\n\
             user_agent TEXT,\n\
             node VARCHAR(255),\n\
             trace_id VARCHAR(64),\n\
             span_id VARCHAR(32),\n\
             parent_span_id VARCHAR(32),\n\
             trace_flags BIGINT,\n\
             trace_state TEXT,\n\
             service_name VARCHAR(128),\n\
             metadata_json TEXT NOT NULL,\n\
             dimensions_json TEXT NOT NULL\n\
         );\n\
         CREATE INDEX IF NOT EXISTS idx_{table}_ts ON {target} (timestamp DESC, id DESC);\n\
         CREATE INDEX IF NOT EXISTS idx_{table}_tenant_ts ON {target} (tenant_id, timestamp DESC);\n\
         CREATE INDEX IF NOT EXISTS idx_{table}_user_ts ON {target} (user_id, timestamp DESC);\n\
         CREATE INDEX IF NOT EXISTS idx_{table}_trace ON {target} (trace_id);"
    )
}

fn mysql_schema_sql(table: &str) -> String {
    format!(
        "CREATE TABLE IF NOT EXISTS {table} (\n\
             id VARCHAR(36) PRIMARY KEY,\n\
             name VARCHAR(256) NOT NULL,\n\
             outcome VARCHAR(16) NOT NULL,\n\
             timestamp BIGINT NOT NULL,\n\
             tenant_id VARCHAR(128),\n\
             user_id VARCHAR(128),\n\
             user_name VARCHAR(320),\n\
             ip VARCHAR(128),\n\
             user_agent TEXT,\n\
             node VARCHAR(255),\n\
             trace_id VARCHAR(64),\n\
             span_id VARCHAR(32),\n\
             parent_span_id VARCHAR(32),\n\
             trace_flags BIGINT,\n\
             trace_state TEXT,\n\
             service_name VARCHAR(128),\n\
             metadata_json LONGTEXT NOT NULL,\n\
             dimensions_json LONGTEXT NOT NULL,\n\
             INDEX idx_{table}_ts (timestamp, id),\n\
             INDEX idx_{table}_tenant_ts (tenant_id, timestamp),\n\
             INDEX idx_{table}_user_ts (user_id, timestamp),\n\
             INDEX idx_{table}_trace (trace_id)\n\
         );"
    )
}

fn mssql_schema_sql(schema: &str, table: &str) -> String {
    let target = format!("[{schema}].[{table}]");
    format!(
        "IF OBJECT_ID(N'{target}', N'U') IS NULL CREATE TABLE {target} (\n\
             id NVARCHAR(36) PRIMARY KEY,\n\
             name NVARCHAR(256) NOT NULL,\n\
             outcome NVARCHAR(16) NOT NULL,\n\
             timestamp BIGINT NOT NULL,\n\
             tenant_id NVARCHAR(128) NULL,\n\
             user_id NVARCHAR(128) NULL,\n\
             user_name NVARCHAR(320) NULL,\n\
             ip NVARCHAR(128) NULL,\n\
             user_agent NVARCHAR(MAX) NULL,\n\
             node NVARCHAR(255) NULL,\n\
             trace_id NVARCHAR(64) NULL,\n\
             span_id NVARCHAR(32) NULL,\n\
             parent_span_id NVARCHAR(32) NULL,\n\
             trace_flags BIGINT NULL,\n\
             trace_state NVARCHAR(MAX) NULL,\n\
             service_name NVARCHAR(128) NULL,\n\
             metadata_json NVARCHAR(MAX) NOT NULL,\n\
             dimensions_json NVARCHAR(MAX) NOT NULL\n\
         );\n\
         IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'{target}', N'U') AND name = N'idx_{table}_ts') CREATE INDEX idx_{table}_ts ON {target} (timestamp DESC, id DESC);\n\
         IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'{target}', N'U') AND name = N'idx_{table}_tenant_ts') CREATE INDEX idx_{table}_tenant_ts ON {target} (tenant_id, timestamp DESC);\n\
         IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'{target}', N'U') AND name = N'idx_{table}_user_ts') CREATE INDEX idx_{table}_user_ts ON {target} (user_id, timestamp DESC);\n\
         IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'{target}', N'U') AND name = N'idx_{table}_trace') CREATE INDEX idx_{table}_trace ON {target} (trace_id);"
    )
}

fn clickhouse_schema_sql(table: &str) -> String {
    format!(
        "CREATE TABLE IF NOT EXISTS {table} (\n\
             id String,\n\
             name String,\n\
             outcome String,\n\
             timestamp Int64,\n\
             tenant_id Nullable(String),\n\
             user_id Nullable(String),\n\
             user_name Nullable(String),\n\
             ip Nullable(String),\n\
             user_agent Nullable(String),\n\
             node Nullable(String),\n\
             trace_id Nullable(String),\n\
             span_id Nullable(String),\n\
             parent_span_id Nullable(String),\n\
             trace_flags Nullable(Int64),\n\
             trace_state Nullable(String),\n\
             service_name Nullable(String),\n\
             metadata_json String,\n\
             dimensions_json String\n\
         ) ENGINE = MergeTree()\n\
         ORDER BY (timestamp, id);"
    )
}

/// Builds a [`Migrations`] collection for `dialect` and `table`.
///
/// # Errors
/// Returns [`AuditError::Validation`] for an invalid `table` name, [`AuditError::Unsupported`]
/// for unknown dialects, or [`AuditError::Sink`] if the migration descriptor cannot be assembled.
pub fn migration_for(dialect: Dialect, table: &str) -> Result<Migrations, AuditError> {
    AuditMigrationSpec::new(dialect, table)?.into_migrations()
}

/// Builds a schema-qualified [`Migrations`] collection for `dialect`, `schema`, and `table`.
///
/// # Errors
/// Returns [`AuditError::Validation`], [`AuditError::Unsupported`], or [`AuditError::Sink`].
pub fn migration_for_in_schema(
    dialect: Dialect,
    schema: &str,
    table: &str,
) -> Result<Migrations, AuditError> {
    AuditMigrationSpec::in_schema(dialect, schema, table)?.into_migrations()
}

/// Applies the `vaelx_audit` migration to a `SQLite` pool on `ledger`.
///
/// Registers both the audit table and all four secondary indexes as managed objects so
/// `neotales-migration-sqlite` detects untracked pre-existing tables or colliding indexes.
///
/// # Errors
/// Returns [`AuditError::Validation`] or [`AuditError::Sink`] if migration fails.
#[cfg(feature = "sqlite")]
pub async fn migrate_sqlite_with_ledger(
    pool: &dyn neotales_dbapi::SqlitePool,
    table: &str,
    ledger: &str,
) -> Result<(), AuditError> {
    validate_ledger_identifier(ledger)?;
    let spec = AuditMigrationSpec::new(Dialect::Sqlite, table)?;
    let managed_owned = spec.managed_objects.clone();
    let migrations = spec.into_migrations()?;
    let managed: Vec<&str> = managed_owned.iter().map(String::as_str).collect();
    let backend = neotales_migration_sqlite::SqliteBackend::new(ledger, 5_000)
        .map_err(|err| AuditError::sink("sqlite-migration", err.to_string()))?;
    backend
        .up_with_pool(
            pool,
            AUDIT_MIGRATION_MODULE,
            &migrations,
            AUDIT_MIGRATION_FINGERPRINT,
            &managed,
        )
        .await
        .map_err(|err| AuditError::sink("sqlite-migration", err.to_string()))?;
    Ok(())
}

/// Applies the default `vaelx_audit` migration to a `SQLite` pool using [`DEFAULT_MIGRATION_LEDGER`].
///
/// # Errors
/// Returns [`AuditError::Validation`] or [`AuditError::Sink`] if migration fails.
#[cfg(feature = "sqlite")]
pub async fn migrate_sqlite(pool: &dyn neotales_dbapi::SqlitePool) -> Result<(), AuditError> {
    migrate_sqlite_with_ledger(pool, DEFAULT_AUDIT_TABLE, DEFAULT_MIGRATION_LEDGER).await
}

/// Connects to an in-memory `SQLite` database, applies audit migrations on [`DEFAULT_MIGRATION_LEDGER`],
/// and returns the pool.
///
/// # Errors
/// Returns [`AuditError::Sink`] if opening or migrating fails.
#[cfg(feature = "sqlite")]
pub async fn open_sqlite_memory()
-> Result<std::sync::Arc<neotales_dbapi_sqlite::SqlitePoolProvider>, AuditError> {
    let cfg = neotales_dbapi_sqlite::SqliteConfig::new(":memory:").max_connections(1);
    let provider = neotales_dbapi_sqlite::SqlitePoolProvider::connect(cfg)
        .await
        .map_err(|err| AuditError::sink("sqlite-open", err.to_string()))?;
    migrate_sqlite(&provider).await?;
    Ok(std::sync::Arc::new(provider))
}

/// Applies the schema-qualified audit table migration to a generic `PostgreSQL`
/// [`neotales_dbapi::Pool`] in `schema`.
///
/// When `ledger` is `None`, uses audit's own [`DEFAULT_MIGRATION_LEDGER`] table.
///
/// # Errors
/// Returns [`AuditError::Validation`] or [`AuditError::Sink`] if migration fails.
#[cfg(feature = "postgres")]
pub async fn migrate_postgres_with_pool(
    pool: &dyn neotales_dbapi::Pool,
    schema: &str,
    table: &str,
    ledger: Option<&str>,
) -> Result<(), AuditError> {
    let ledger = ledger.unwrap_or(DEFAULT_MIGRATION_LEDGER);
    validate_ledger_identifier(ledger)?;
    validate_schema_identifier(Dialect::Postgres, schema)?;
    let spec = AuditMigrationSpec::in_schema(Dialect::Postgres, schema, table)?;
    let managed_owned = spec.managed_objects.clone();
    let migrations = spec.into_migrations()?;
    let managed: Vec<(&str, &str)> = managed_owned
        .iter()
        .map(|obj| (schema, obj.as_str()))
        .collect();
    let backend = neotales_migration_postgres::PostgresBackend::new(
        schema,
        ledger,
        std::time::Duration::from_secs(30),
    )
    .map_err(|err| AuditError::sink("postgres-migration", err.to_string()))?;
    backend
        .up(
            pool,
            AUDIT_MIGRATION_MODULE,
            &migrations,
            AUDIT_MIGRATION_FINGERPRINT,
            &managed,
        )
        .await
        .map_err(|err| AuditError::sink("postgres-migration", err.to_string()))?;
    Ok(())
}

/// Applies the schema-qualified audit table migration to a
/// [`neotales_dbapi_postgres::PostgresPool`] in `schema`.
///
/// When `ledger` is `None`, uses audit's own [`DEFAULT_MIGRATION_LEDGER`] table.
///
/// # Errors
/// Returns [`AuditError::Validation`] or [`AuditError::Sink`] if migration fails.
#[cfg(feature = "postgres")]
pub async fn migrate_postgres(
    pool: &neotales_dbapi_postgres::PostgresPool,
    schema: &str,
    table: &str,
    ledger: Option<&str>,
) -> Result<(), AuditError> {
    migrate_postgres_with_pool(pool, schema, table, ledger).await
}

/// Applies the audit table migration to a `MySQL` pool in `database`.
///
/// When `ledger` is `None`, uses audit's own [`DEFAULT_MIGRATION_LEDGER`] table.
///
/// # Errors
/// Returns [`AuditError::Validation`] or [`AuditError::Sink`] if migration fails.
#[cfg(feature = "mysql")]
pub async fn migrate_mysql(
    pool: &neotales_dbapi_mysql::MySqlPoolProvider,
    database: &str,
    table: &str,
    ledger: Option<&str>,
) -> Result<(), AuditError> {
    validate_identifier(database)?;
    let ledger = ledger.unwrap_or(DEFAULT_MIGRATION_LEDGER);
    validate_ledger_identifier(ledger)?;
    let spec = AuditMigrationSpec::new(Dialect::MySql, table)?;
    let managed_owned = spec.managed_objects.clone();
    let migrations = spec.into_migrations()?;
    let managed: Vec<&str> = managed_owned.iter().map(String::as_str).collect();
    let backend = neotales_migration_mysql::MySqlBackend::new(
        database,
        ledger,
        std::time::Duration::from_secs(30),
    )
    .map_err(|err| AuditError::sink("mysql-migration", err.to_string()))?;
    backend
        .up(
            pool,
            AUDIT_MIGRATION_MODULE,
            &migrations,
            AUDIT_MIGRATION_FINGERPRINT,
            &managed,
        )
        .await
        .map_err(|err| AuditError::sink("mysql-migration", err.to_string()))?;
    Ok(())
}

/// Applies the audit table migration to a `MariaDB` pool in `database`.
///
/// When `ledger` is `None`, uses audit's own [`DEFAULT_MIGRATION_LEDGER`] table.
///
/// # Errors
/// Returns [`AuditError::Validation`] or [`AuditError::Sink`] if migration fails.
#[cfg(feature = "mariadb")]
pub async fn migrate_mariadb(
    pool: &neotales_dbapi_mariadb::MariaDbPoolProvider,
    database: &str,
    table: &str,
    ledger: Option<&str>,
) -> Result<(), AuditError> {
    validate_identifier(database)?;
    let ledger = ledger.unwrap_or(DEFAULT_MIGRATION_LEDGER);
    validate_ledger_identifier(ledger)?;
    let spec = AuditMigrationSpec::new(Dialect::MariaDb, table)?;
    let managed_owned = spec.managed_objects.clone();
    let migrations = spec.into_migrations()?;
    let managed: Vec<&str> = managed_owned.iter().map(String::as_str).collect();
    let backend = neotales_migration_mariadb::MariaDbBackend::new(
        database,
        ledger,
        std::time::Duration::from_secs(30),
    )
    .map_err(|err| AuditError::sink("mariadb-migration", err.to_string()))?;
    backend
        .up(
            pool,
            AUDIT_MIGRATION_MODULE,
            &migrations,
            AUDIT_MIGRATION_FINGERPRINT,
            &managed,
        )
        .await
        .map_err(|err| AuditError::sink("mariadb-migration", err.to_string()))?;
    Ok(())
}

/// Applies the schema-qualified audit table migration to a `SQL Server` pool in `schema`.
///
/// When `ledger` is `None`, uses audit's own [`DEFAULT_MIGRATION_LEDGER`] table.
///
/// # Errors
/// Returns [`AuditError::Validation`] or [`AuditError::Sink`] if migration fails.
#[cfg(feature = "mssql")]
pub async fn migrate_mssql(
    pool: &neotales_dbapi_mssql::MssqlPoolProvider,
    schema: &str,
    table: &str,
    ledger: Option<&str>,
) -> Result<(), AuditError> {
    let ledger = ledger.unwrap_or(DEFAULT_MIGRATION_LEDGER);
    validate_ledger_identifier(ledger)?;
    validate_schema_identifier(Dialect::Mssql, schema)?;
    let spec = AuditMigrationSpec::in_schema(Dialect::Mssql, schema, table)?;
    let managed_owned = spec.managed_objects.clone();
    let migrations = spec.into_migrations()?;
    let managed: Vec<(&str, &str)> = managed_owned
        .iter()
        .map(|obj| (schema, obj.as_str()))
        .collect();
    let backend = neotales_migration_mssql::SqlServerBackend::new(
        schema,
        ledger,
        std::time::Duration::from_secs(30),
    )
    .map_err(|err| AuditError::sink("mssql-migration", err.to_string()))?;
    backend
        .up(
            pool,
            AUDIT_MIGRATION_MODULE,
            &migrations,
            AUDIT_MIGRATION_FINGERPRINT,
            &managed,
        )
        .await
        .map_err(|err| AuditError::sink("mssql-migration", err.to_string()))?;
    Ok(())
}

/// `ClickHouse` runtime migrations are unsupported in `0.1.0` (`ClickHouse` is DDL-only).
///
/// Generate DDL with [`AuditMigrationSpec::new`] using `Dialect::ClickHouse` instead.
///
/// # Errors
/// Always returns [`AuditError::Unsupported`].
#[cfg(feature = "clickhouse")]
#[allow(clippy::unused_async)]
pub async fn migrate_clickhouse(
    _pool: &neotales_dbapi_clickhouse::ClickHousePoolProvider,
    _database: &str,
    _table: &str,
    _ledger: Option<&str>,
) -> Result<(), AuditError> {
    Err(AuditError::Unsupported(
        "ClickHouse runtime migrations are unsupported in vaelx-audit-sink-dbapi 0.1.0; use AuditMigrationSpec::new(Dialect::ClickHouse, table) for DDL"
            .to_owned(),
    ))
}

/// Applies the audit table migration to a `libSQL` / `Turso` pool.
///
/// Registers both the audit table and all four secondary indexes as managed objects. When `ledger`
/// is `None`, uses audit's own [`DEFAULT_MIGRATION_LEDGER`] table.
///
/// # Errors
/// Returns [`AuditError::Validation`] or [`AuditError::Sink`] if migration fails.
#[cfg(feature = "libsql")]
pub async fn migrate_libsql(
    pool: &neotales_dbapi_libsql::LibsqlPoolProvider,
    table: &str,
    ledger: Option<&str>,
) -> Result<(), AuditError> {
    let ledger = ledger.unwrap_or(DEFAULT_MIGRATION_LEDGER);
    validate_ledger_identifier(ledger)?;
    let spec = AuditMigrationSpec::new(Dialect::LibSql, table)?;
    let managed_owned = spec.managed_objects.clone();
    let migrations = spec.into_migrations()?;
    let managed: Vec<&str> = managed_owned.iter().map(String::as_str).collect();
    let backend = neotales_migration_libsql::LibsqlBackend::new(ledger)
        .map_err(|err| AuditError::sink("libsql-migration", err.to_string()))?;
    backend
        .up(
            pool,
            AUDIT_MIGRATION_MODULE,
            &migrations,
            AUDIT_MIGRATION_FINGERPRINT,
            &managed,
        )
        .await
        .map_err(|err| AuditError::sink("libsql-migration", err.to_string()))?;
    Ok(())
}
