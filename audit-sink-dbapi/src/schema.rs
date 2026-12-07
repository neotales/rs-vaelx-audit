//! Multi-dialect audit table DDL, ledger ownership options, and `neotales-migration` helpers.
//!
//! Applications choose between three schema management modes:
//! 1. **Standalone audit ledger (`DEFAULT_MIGRATION_LEDGER`):** call [`migrate_sqlite`] (or pass
//!    `None` as `ledger` to [`migrate_postgres`], [`migrate_mysql`], [`migrate_mariadb`],
//!    [`migrate_mssql`], [`migrate_clickhouse`], or [`migrate_libsql`]) so audit owns its own
//!    `vaelx_audit_schema_history` table.
//! 2. **Shared application ledger:** pass a custom ledger name (`Some("app_schema_history")` or
//!    [`migrate_sqlite_with_ledger`]) so the application records `vaelx_audit` inside its own
//!    `neotales-migration` ledger.
//! 3. **Application-managed schema:** inspect [`AuditMigrationSpec::new`] (`.sql`, `.into_migrations()`,
//!    `.fingerprint`, `.managed_objects`) and apply DDL through your application's own migration
//!    pipeline or `MigrationRegistry`. [`crate::DbapiAuditSink`] never runs DDL implicitly.

use neotales_dbapi::Dialect;
use neotales_migration::{Migration, Migrations};
use vaelx_audit_core::AuditError;

/// Default table name created and queried by [`crate::DbapiAuditSink`].
pub const DEFAULT_AUDIT_TABLE: &str = "vaelx_audit";

/// Stable module identifier recorded in `neotales-migration` ledgers.
pub const AUDIT_MIGRATION_MODULE: &str = "vaelx_audit";

/// Stable schema fingerprint for version `1` of the `vaelx_audit` DDL module.
pub const AUDIT_MIGRATION_FINGERPRINT: &str = "vaelx-audit/v1/vaelx_audit";

/// Default standalone migration ledger table when audit manages its own migrations.
pub const DEFAULT_MIGRATION_LEDGER: &str = "vaelx_audit_schema_history";

/// Schema descriptor returned by [`AuditMigrationSpec::new`] for applications managing migrations
/// themselves (for example via `vaelx-laravel-dbapi::MigrationRegistry` or custom SQL runners).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditMigrationSpec {
    /// Stable module identifier (`"vaelx_audit"`).
    pub module: &'static str,
    /// Stable fingerprint for schema drift detection.
    pub fingerprint: &'static str,
    /// Target audit table name.
    pub table: String,
    /// Dialect-specific DDL script (`CREATE TABLE` + indexes).
    pub sql: String,
    /// SQL objects owned by this migration module.
    pub managed_objects: Vec<String>,
}

impl AuditMigrationSpec {
    /// Builds a dialect-specific migration specification for `table`.
    ///
    /// # Errors
    /// Returns [`AuditError::Validation`] if `table` is not a valid SQL identifier.
    pub fn new(dialect: Dialect, table: impl Into<String>) -> Result<Self, AuditError> {
        let table = table.into();
        let sql = schema_sql(dialect, &table)?;
        Ok(Self {
            module: AUDIT_MIGRATION_MODULE,
            fingerprint: AUDIT_MIGRATION_FINGERPRINT,
            managed_objects: vec![table.clone()],
            table,
            sql,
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

/// Validates that `ident` is a safe lowercase SQL identifier (`[a-z_][a-z0-9_]{0,62}`).
///
/// # Errors
/// Returns [`AuditError::Validation`] if `ident` is empty, longer than 63 bytes, or contains
/// disallowed characters.
pub fn validate_identifier(ident: &str) -> Result<(), AuditError> {
    if ident.is_empty()
        || ident.len() > 63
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
    Ok(())
}

/// Generates dialect-appropriate DDL (`CREATE TABLE` + secondary indexes) for `table`.
///
/// Supports all 8 [`Dialect`] variants (`SQLite`, `PostgreSQL`, `MySQL`, `MariaDB`, `MSSQL`,
/// `ClickHouse`, `libSQL`, `D1`).
///
/// # Errors
/// Returns [`AuditError::Validation`] if `table` is not a valid SQL identifier.
pub fn schema_sql(dialect: Dialect, table: &str) -> Result<String, AuditError> {
    validate_identifier(table)?;
    let sql = match dialect {
        Dialect::Sqlite | Dialect::LibSql | Dialect::D1 => sqlite_schema_sql(table),
        Dialect::Postgres => postgres_schema_sql(table),
        Dialect::MySql | Dialect::MariaDb => mysql_schema_sql(table),
        Dialect::Mssql => mssql_schema_sql(table),
        Dialect::ClickHouse => clickhouse_schema_sql(table),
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

fn postgres_schema_sql(table: &str) -> String {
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
             metadata_json TEXT NOT NULL,\n\
             dimensions_json TEXT NOT NULL\n\
         );\n\
         CREATE INDEX IF NOT EXISTS idx_{table}_ts ON {table} (timestamp DESC, id DESC);\n\
         CREATE INDEX IF NOT EXISTS idx_{table}_tenant_ts ON {table} (tenant_id, timestamp DESC);\n\
         CREATE INDEX IF NOT EXISTS idx_{table}_user_ts ON {table} (user_id, timestamp DESC);\n\
         CREATE INDEX IF NOT EXISTS idx_{table}_trace ON {table} (trace_id);"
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

fn mssql_schema_sql(table: &str) -> String {
    format!(
        "IF OBJECT_ID(N'dbo.{table}', N'U') IS NULL\n\
         BEGIN\n\
             CREATE TABLE dbo.{table} (\n\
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
             CREATE INDEX idx_{table}_ts ON dbo.{table} (timestamp DESC, id DESC);\n\
             CREATE INDEX idx_{table}_tenant_ts ON dbo.{table} (tenant_id, timestamp DESC);\n\
             CREATE INDEX idx_{table}_user_ts ON dbo.{table} (user_id, timestamp DESC);\n\
             CREATE INDEX idx_{table}_trace ON dbo.{table} (trace_id);\n\
         END;"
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
/// Returns [`AuditError::Validation`] for an invalid `table` name or [`AuditError::Sink`] if the
/// migration descriptor cannot be assembled.
pub fn migration_for(dialect: Dialect, table: &str) -> Result<Migrations, AuditError> {
    AuditMigrationSpec::new(dialect, table)?.into_migrations()
}

/// Applies the `vaelx_audit` migration to a `SQLite` pool on `ledger`.
///
/// Pass [`DEFAULT_MIGRATION_LEDGER`] (`"vaelx_audit_schema_history"`) for a standalone audit
/// ledger, or pass the application's own migration ledger table name to share one ledger.
///
/// # Errors
/// Returns [`AuditError::Validation`] or [`AuditError::Sink`] if migration fails.
#[cfg(feature = "sqlite")]
pub async fn migrate_sqlite_with_ledger(
    pool: &dyn neotales_dbapi::SqlitePool,
    table: &str,
    ledger: &str,
) -> Result<(), AuditError> {
    validate_identifier(ledger)?;
    let migrations = migration_for(Dialect::Sqlite, table)?;
    let backend = neotales_migration_sqlite::SqliteBackend::new(ledger, 5_000)
        .map_err(|err| AuditError::sink("sqlite-migration", err.to_string()))?;
    backend
        .up_with_pool(
            pool,
            AUDIT_MIGRATION_MODULE,
            &migrations,
            AUDIT_MIGRATION_FINGERPRINT,
            &[table],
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

/// Applies the audit table migration to a generic `PostgreSQL` [`neotales_dbapi::Pool`] in `schema`.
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
    validate_identifier(ledger)?;
    let migrations = migration_for(Dialect::Postgres, table)?;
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
            &[(schema, table)],
        )
        .await
        .map_err(|err| AuditError::sink("postgres-migration", err.to_string()))?;
    Ok(())
}

/// Applies the audit table migration to a [`neotales_dbapi_postgres::PostgresPool`] in `schema`.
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
    let ledger = ledger.unwrap_or(DEFAULT_MIGRATION_LEDGER);
    validate_identifier(ledger)?;
    let migrations = migration_for(Dialect::MySql, table)?;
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
            &[table],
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
    let ledger = ledger.unwrap_or(DEFAULT_MIGRATION_LEDGER);
    validate_identifier(ledger)?;
    let migrations = migration_for(Dialect::MariaDb, table)?;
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
            &[table],
        )
        .await
        .map_err(|err| AuditError::sink("mariadb-migration", err.to_string()))?;
    Ok(())
}

/// Applies the audit table migration to a `SQL Server` pool in `schema`.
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
    validate_identifier(ledger)?;
    let migrations = migration_for(Dialect::Mssql, table)?;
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
            &[(schema, table)],
        )
        .await
        .map_err(|err| AuditError::sink("mssql-migration", err.to_string()))?;
    Ok(())
}

/// Applies the audit table migration to a `ClickHouse` pool in `database`.
///
/// When `ledger` is `None`, uses audit's own [`DEFAULT_MIGRATION_LEDGER`] table.
///
/// # Errors
/// Returns [`AuditError::Validation`] or [`AuditError::Sink`] if migration fails.
#[cfg(feature = "clickhouse")]
pub async fn migrate_clickhouse(
    pool: &neotales_dbapi_clickhouse::ClickHousePoolProvider,
    database: &str,
    table: &str,
    ledger: Option<&str>,
) -> Result<(), AuditError> {
    let ledger = ledger.unwrap_or(DEFAULT_MIGRATION_LEDGER);
    validate_identifier(ledger)?;
    let migrations = migration_for(Dialect::ClickHouse, table)?;
    let backend = neotales_migration_clickhouse::ClickHouseBackend::new(
        database,
        ledger,
        std::time::Duration::from_secs(30),
    )
    .map_err(|err| AuditError::sink("clickhouse-migration", err.to_string()))?;
    backend
        .up(
            pool,
            AUDIT_MIGRATION_MODULE,
            &migrations,
            AUDIT_MIGRATION_FINGERPRINT,
            &[table],
        )
        .await
        .map_err(|err| AuditError::sink("clickhouse-migration", err.to_string()))?;
    Ok(())
}

/// Applies the audit table migration to a `libSQL` / `Turso` pool.
///
/// When `ledger` is `None`, uses audit's own [`DEFAULT_MIGRATION_LEDGER`] table.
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
    validate_identifier(ledger)?;
    let migrations = migration_for(Dialect::LibSql, table)?;
    let backend = neotales_migration_libsql::LibsqlBackend::new(ledger)
        .map_err(|err| AuditError::sink("libsql-migration", err.to_string()))?;
    backend
        .up(
            pool,
            AUDIT_MIGRATION_MODULE,
            &migrations,
            AUDIT_MIGRATION_FINGERPRINT,
            &[table],
        )
        .await
        .map_err(|err| AuditError::sink("libsql-migration", err.to_string()))?;
    Ok(())
}
