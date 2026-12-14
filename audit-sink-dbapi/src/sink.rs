//! Multi-dialect [`AuditSink`], [`AuditBatchSink`], and [`AuditQueryStore`] over `neotales-dbapi`.

use std::fmt;
use std::fmt::Write as _;
use std::sync::Arc;

use async_trait::async_trait;
use neotales_dbapi::query::dialect_for;
use neotales_dbapi::{
    DbError, DbType, Dialect, ErrorKind, Parameter, Pool, QueryOptions, Row, RowLimit, TxOptions,
    Value,
};
use serde_json::Value as JsonValue;
use time::OffsetDateTime;
use uuid::Uuid;
use vaelx_audit_core::{
    AuditBatchSink, AuditError, AuditOutcome, AuditPage, AuditQuery, AuditQueryStore, AuditRecord,
    AuditSink, OtelContext, SinkCapabilities, SinkKind,
};

use crate::schema::{
    DEFAULT_AUDIT_TABLE, validate_identifier, validate_schema_identifier, validate_table_identifier,
};

const SELECT_COLUMNS: &str = "id, name, outcome, timestamp, tenant_id, user_id, user_name, ip, \
user_agent, node, trace_id, span_id, parent_span_id, trace_flags, trace_state, service_name, \
metadata_json, dimensions_json";

const INSERT_COLUMN_TYPES: [DbType; 18] = [
    DbType::Text, // id
    DbType::Text, // name
    DbType::Text, // outcome
    DbType::I64,  // timestamp
    DbType::Text, // tenant_id
    DbType::Text, // user_id
    DbType::Text, // user_name
    DbType::Text, // ip
    DbType::Text, // user_agent
    DbType::Text, // node
    DbType::Text, // trace_id
    DbType::Text, // span_id
    DbType::Text, // parent_span_id
    DbType::I64,  // trace_flags
    DbType::Text, // trace_state
    DbType::Text, // service_name
    DbType::Text, // metadata_json
    DbType::Text, // dimensions_json
];

/// Database-backed [`AuditSink`], [`AuditBatchSink`], and [`AuditQueryStore`] over [`Pool`].
///
/// Runtime writes, atomic batches, and queries support `SQLite`, `PostgreSQL`, `MySQL`,
/// `MariaDB`, `MSSQL`, and `libSQL` / `Turso`. `ClickHouse`, `Cloudflare D1`, and unknown
/// dialects fail closed with [`AuditError::Unsupported`].
///
/// Note on [`AuditQueryStore::query`] consistency: `total` (`SELECT COUNT(*)`) and `items`
/// (`SELECT ... ORDER BY timestamp DESC, id DESC`) are executed as two sequential queries on one
/// acquired session, so concurrent inserts between those two statements can cause `total` to
/// reflect a slightly newer row count than `items`.
#[derive(Clone)]
pub struct DbapiAuditSink {
    pool: Arc<dyn Pool>,
    schema: Option<String>,
    table: String,
    dialect_override: Option<Dialect>,
    sink_name: String,
}

impl fmt::Debug for DbapiAuditSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbapiAuditSink")
            .field("schema", &self.schema)
            .field("table", &self.table)
            .field("dialect", &self.effective_dialect())
            .field("sink_name", &self.sink_name)
            .finish_non_exhaustive()
    }
}

impl DbapiAuditSink {
    /// Creates a new database audit sink targeting [`DEFAULT_AUDIT_TABLE`] (`"vaelx_audit"`).
    #[must_use]
    pub fn new(pool: Arc<dyn Pool>) -> Self {
        let dialect = pool.dialect();
        let sink_name = format!("dbapi:{}", dialect.map_or("unknown", Dialect::as_str));
        Self {
            pool,
            schema: None,
            table: DEFAULT_AUDIT_TABLE.to_owned(),
            dialect_override: dialect,
            sink_name,
        }
    }

    /// Overrides the target SQL table name (`<= 49` bytes, `[a-z_][a-z0-9_]*`, non-keyword).
    ///
    /// # Errors
    /// Returns [`AuditError::Validation`] if `table` is not a valid audit table identifier.
    pub fn with_table(mut self, table: impl Into<String>) -> Result<Self, AuditError> {
        let table = table.into();
        validate_table_identifier(&table)?;
        self.table = table;
        Ok(self)
    }

    /// Sets an explicit target SQL schema (`PostgreSQL` or `MSSQL`).
    ///
    /// # Errors
    /// Returns [`AuditError::Validation`] if `schema` is invalid or targets a system schema, or
    /// [`AuditError::Unsupported`] if the configured dialect does not support schema qualification.
    pub fn with_schema(mut self, schema: impl Into<String>) -> Result<Self, AuditError> {
        let schema = schema.into();
        validate_identifier(&schema)?;
        if let Ok(dialect) = self.effective_dialect() {
            validate_schema_identifier(dialect, &schema)?;
        }
        self.schema = Some(schema);
        Ok(self)
    }

    /// Explicitly sets the SQL [`Dialect`] (useful for custom `Pool` wrappers returning `None`).
    #[must_use]
    pub fn with_dialect(mut self, dialect: Dialect) -> Self {
        self.dialect_override = Some(dialect);
        self.sink_name = format!("dbapi:{}", dialect.as_str());
        self
    }

    #[cfg(all(test, feature = "sqlite"))]
    pub(crate) fn pool_arc(&self) -> Arc<dyn Pool> {
        Arc::clone(&self.pool)
    }

    fn effective_dialect(&self) -> Result<Dialect, AuditError> {
        self.dialect_override
            .or_else(|| self.pool.dialect())
            .ok_or_else(|| {
                AuditError::Unsupported(
                    "dbapi pool reported no SQL dialect; call DbapiAuditSink::with_dialect"
                        .to_owned(),
                )
            })
    }
}

#[async_trait]
impl AuditSink for DbapiAuditSink {
    fn name(&self) -> &str {
        &self.sink_name
    }

    fn capabilities(&self) -> SinkCapabilities {
        let supported = self
            .effective_dialect()
            .and_then(ensure_supported_runtime_dialect)
            .is_ok();
        SinkCapabilities::new(SinkKind::Database)
            .with_batch(supported)
            .with_query(supported)
            .with_atomic_batch(supported)
    }

    async fn write(&self, record: &AuditRecord) -> Result<(), AuditError> {
        record.validate()?;
        let dialect = self.effective_dialect()?;
        ensure_supported_runtime_dialect(dialect)?;
        let sql = insert_sql_in_schema(dialect, self.schema.as_deref(), &self.table)?;
        let params = record_to_params(record)?;
        let opts = QueryOptions::new().bind_vec(params);
        let _affected =
            self.pool.execute_async(&sql, opts).await.map_err(|err| {
                map_write_db_error(&self.sink_name, err, WritePhase::ExecuteSingle)
            })?;
        Ok(())
    }
}

#[async_trait]
impl AuditBatchSink for DbapiAuditSink {
    async fn write_batch(&self, records: &[AuditRecord]) -> Result<(), AuditError> {
        if records.is_empty() {
            return Ok(());
        }
        for record in records {
            record.validate()?;
        }
        let dialect = self.effective_dialect()?;
        ensure_supported_runtime_dialect(dialect)?;
        let sql = insert_sql_in_schema(dialect, self.schema.as_deref(), &self.table)?;

        let mut session =
            self.pool.acquire_async().await.map_err(|err| {
                map_write_db_error(&self.sink_name, err, WritePhase::AcquireOrBegin)
            })?;
        let mut tx = session
            .begin_async(TxOptions::default())
            .await
            .map_err(|err| map_write_db_error(&self.sink_name, err, WritePhase::AcquireOrBegin))?;

        for record in records {
            let params = record_to_params(record)?;
            let opts = QueryOptions::new().bind_vec(params);
            if let Err(exec_err) = tx.execute_async(&sql, opts).await {
                if let Err(rb_err) = tx.rollback_async().await {
                    return Err(AuditError::uncertain_sink(
                        &self.sink_name,
                        format!(
                            "batch statement failed ({exec_err}) and rollback failed ({rb_err})"
                        ),
                    ));
                }
                return Err(map_write_db_error(
                    &self.sink_name,
                    exec_err,
                    WritePhase::ExecuteInTx,
                ));
            }
        }

        tx.commit_async()
            .await
            .map_err(|err| map_write_db_error(&self.sink_name, err, WritePhase::Commit))?;
        Ok(())
    }
}

#[async_trait]
impl AuditQueryStore for DbapiAuditSink {
    async fn query(&self, query: &AuditQuery) -> Result<AuditPage, AuditError> {
        query.validate()?;
        let dialect = self.effective_dialect()?;
        ensure_supported_runtime_dialect(dialect)?;
        let (count_sql, select_sql, params) =
            query_sql_in_schema(dialect, self.schema.as_deref(), &self.table, query)?;

        let mut session = self
            .pool
            .acquire_async()
            .await
            .map_err(|err| AuditError::Query(err.to_string()))?;

        let count_opts = QueryOptions::new()
            .bind_all(&params)
            .limit(RowLimit::limit_rows(1).map_err(|e| AuditError::Query(e.to_string()))?);
        let mut total = 0_u64;
        {
            let mut count_reader = session
                .fetch_async(&count_sql, count_opts)
                .await
                .map_err(|err| AuditError::Query(err.to_string()))?;
            if let Some(row) = count_reader
                .next_row_async()
                .await
                .map_err(|err| AuditError::Query(err.to_string()))?
            {
                let cnt = row
                    .read::<i64>("cnt")
                    .map_err(|err| AuditError::Query(err.to_string()))?;
                total = u64::try_from(cnt.max(0)).unwrap_or(0);
            }
            count_reader
                .finish_async()
                .await
                .map_err(|err| AuditError::Query(err.to_string()))?;
        }

        let limit = query.effective_limit();
        let byte_budget = (limit as usize)
            .saturating_mul(72 * 1024)
            .clamp(1_048_576, 80 * 1024 * 1024);
        let row_limit = RowLimit::new(limit as usize, byte_budget)
            .map_err(|err| AuditError::Query(err.to_string()))?;
        let select_opts = QueryOptions::new().bind_vec(params).limit(row_limit);
        let mut reader = session
            .fetch_async(&select_sql, select_opts)
            .await
            .map_err(|err| AuditError::Query(err.to_string()))?;

        let mut items = Vec::with_capacity(limit.min(64) as usize);
        while let Some(row) = reader
            .next_row_async()
            .await
            .map_err(|err| AuditError::Query(err.to_string()))?
        {
            items.push(row_to_record(&row)?);
        }
        reader
            .finish_async()
            .await
            .map_err(|err| AuditError::Query(err.to_string()))?;

        Ok(AuditPage::new(items, total, limit, query.offset))
    }

    async fn get_by_id(&self, id: Uuid) -> Result<Option<AuditRecord>, AuditError> {
        let dialect = self.effective_dialect()?;
        ensure_supported_runtime_dialect(dialect)?;
        let param = text_param(id.to_string())?;
        let sql = get_by_id_sql_in_schema(dialect, self.schema.as_deref(), &self.table, &param)?;
        let opts = QueryOptions::new()
            .bind_vec(vec![param])
            .limit(RowLimit::limit_rows(1).map_err(|e| AuditError::Query(e.to_string()))?);

        let mut session = self
            .pool
            .acquire_async()
            .await
            .map_err(|err| AuditError::Query(err.to_string()))?;
        let mut reader = session
            .fetch_async(&sql, opts)
            .await
            .map_err(|err| AuditError::Query(err.to_string()))?;
        let record = if let Some(row) = reader
            .next_row_async()
            .await
            .map_err(|err| AuditError::Query(err.to_string()))?
        {
            Some(row_to_record(&row)?)
        } else {
            None
        };
        reader
            .finish_async()
            .await
            .map_err(|err| AuditError::Query(err.to_string()))?;
        Ok(record)
    }
}

#[derive(Clone, Copy)]
enum WritePhase {
    AcquireOrBegin,
    ExecuteSingle,
    ExecuteInTx,
    Commit,
}

fn map_write_db_error(sink_name: &str, err: DbError, phase: WritePhase) -> AuditError {
    if err.kind() == ErrorKind::Unsupported {
        return AuditError::Unsupported(err.to_string());
    }
    if err.is_outcome_unknown() {
        return AuditError::uncertain_sink(sink_name, err.to_string());
    }
    match phase {
        WritePhase::AcquireOrBegin => {
            if err.is_transient_hint() || err.kind() == ErrorKind::Timeout {
                AuditError::transient_sink(sink_name, err.to_string())
            } else {
                AuditError::sink(sink_name, err.to_string())
            }
        }
        WritePhase::ExecuteSingle | WritePhase::ExecuteInTx => {
            if matches!(err.kind(), ErrorKind::Timeout | ErrorKind::Cancelled) {
                AuditError::uncertain_sink(sink_name, err.to_string())
            } else if err.is_transient_hint() {
                AuditError::transient_sink(sink_name, err.to_string())
            } else {
                AuditError::sink(sink_name, err.to_string())
            }
        }
        WritePhase::Commit => {
            if matches!(
                err.kind(),
                ErrorKind::Constraint | ErrorKind::InvalidArgument | ErrorKind::Server
            ) {
                AuditError::sink(sink_name, err.to_string())
            } else {
                // Lost commit responses, timeouts, cancellations, and post-execute transport drops
                // on commit are uncertain: never auto-replay non-idempotent inserts.
                AuditError::uncertain_sink(sink_name, err.to_string())
            }
        }
    }
}

pub(crate) fn ensure_supported_runtime_dialect(dialect: Dialect) -> Result<(), AuditError> {
    match dialect {
        Dialect::Sqlite
        | Dialect::Postgres
        | Dialect::MySql
        | Dialect::MariaDb
        | Dialect::Mssql
        | Dialect::LibSql => Ok(()),
        Dialect::ClickHouse => Err(AuditError::Unsupported(
            "ClickHouse is DDL-only in vaelx-audit-sink-dbapi 0.1.0; runtime writes and queries are unsupported"
                .to_owned(),
        )),
        Dialect::D1 => Err(AuditError::Unsupported(
            "Cloudflare D1 is DDL-only in vaelx-audit-sink-dbapi 0.1.0; runtime Pool execution is unsupported"
                .to_owned(),
        )),
        other => Err(AuditError::Unsupported(format!(
            "unsupported SQL dialect '{}'",
            other.as_str()
        ))),
    }
}

/// Builds a dialect-specific parameterized `INSERT` statement for all 18 `AuditRecord` columns.
///
/// # Errors
/// Returns [`AuditError::Validation`], [`AuditError::Unsupported`], or [`AuditError::Sink`].
pub(crate) fn insert_sql_in_schema(
    dialect: Dialect,
    schema: Option<&str>,
    table: &str,
) -> Result<String, AuditError> {
    ensure_supported_runtime_dialect(dialect)?;
    let table_name = qualified_table(dialect, schema, table)?;
    let d = dialect_for(dialect);
    let mut placeholders = Vec::with_capacity(INSERT_COLUMN_TYPES.len());
    for (idx, db_type) in INSERT_COLUMN_TYPES.iter().enumerate() {
        let probe = match db_type {
            DbType::I64 => Value::I64(0),
            _ => Value::Text(String::new()),
        };
        let ph = d
            .placeholder(idx + 1, &probe)
            .map_err(|err| AuditError::sink("sql-render", err.to_string()))?;
        placeholders.push(ph);
    }
    Ok(format!(
        "INSERT INTO {table_name} ({SELECT_COLUMNS}) VALUES ({})",
        placeholders.join(", ")
    ))
}

#[cfg(test)]
pub(crate) fn insert_sql(dialect: Dialect, table: &str) -> Result<String, AuditError> {
    insert_sql_in_schema(dialect, None, table)
}

/// Builds a dialect-specific parameterized `SELECT ... WHERE id = ...` statement.
///
/// # Errors
/// Returns [`AuditError::Validation`], [`AuditError::Unsupported`], or [`AuditError::Query`].
pub(crate) fn get_by_id_sql_in_schema(
    dialect: Dialect,
    schema: Option<&str>,
    table: &str,
    id_param: &Parameter,
) -> Result<String, AuditError> {
    ensure_supported_runtime_dialect(dialect)?;
    let table_name = qualified_table(dialect, schema, table)?;
    let ph = dialect_for(dialect)
        .placeholder(1, id_param.value())
        .map_err(|err| AuditError::Query(err.to_string()))?;
    Ok(format!(
        "SELECT {SELECT_COLUMNS} FROM {table_name} WHERE id = {ph}"
    ))
}

#[cfg(test)]
pub(crate) fn get_by_id_sql(
    dialect: Dialect,
    table: &str,
    id_param: &Parameter,
) -> Result<String, AuditError> {
    get_by_id_sql_in_schema(dialect, None, table, id_param)
}

/// Builds `(count_sql, select_sql, params)` for an [`AuditQuery`].
///
/// # Errors
/// Returns [`AuditError::Validation`], [`AuditError::Unsupported`], or [`AuditError::Query`].
pub(crate) fn query_sql_in_schema(
    dialect: Dialect,
    schema: Option<&str>,
    table: &str,
    query: &AuditQuery,
) -> Result<(String, String, Vec<Parameter>), AuditError> {
    ensure_supported_runtime_dialect(dialect)?;
    query.validate()?;
    let table_name = qualified_table(dialect, schema, table)?;
    let d = dialect_for(dialect);
    let mut clauses: Vec<String> = Vec::new();
    let mut params: Vec<Parameter> = Vec::new();

    for (col, val) in [
        ("tenant_id", query.tenant_id.as_deref()),
        ("user_id", query.user_id.as_deref()),
        ("user_name", query.user_name.as_deref()),
        ("name", query.name.as_deref()),
        ("outcome", query.outcome.map(AuditOutcome::as_str)),
        ("trace_id", query.trace_id.as_deref()),
        ("node", query.node.as_deref()),
    ] {
        if let Some(v) = val {
            push_exact_text_predicate(dialect, d, &mut clauses, &mut params, col, v)?;
        }
    }
    if let Some(ref prefix) = query.name_prefix {
        push_prefix_predicate(dialect, d, &mut clauses, &mut params, prefix)?;
    }
    if let Some(since) = query.since {
        push_predicate(
            d,
            &mut clauses,
            &mut params,
            "timestamp",
            ">=",
            i64_param(to_unix_nanos(since)?)?,
        )?;
    }
    if let Some(until) = query.until {
        push_predicate(
            d,
            &mut clauses,
            &mut params,
            "timestamp",
            "<",
            i64_param(to_unix_nanos(until)?)?,
        )?;
    }

    let where_clause = if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    };
    let count_sql = format!("SELECT COUNT(*) AS cnt FROM {table_name}{where_clause}");

    let limit = query.effective_limit();
    let offset = query.offset;
    let mut select_sql = format!(
        "SELECT {SELECT_COLUMNS} FROM {table_name}{where_clause} ORDER BY timestamp DESC, id DESC"
    );
    match dialect {
        Dialect::Mssql => {
            let _ = write!(
                select_sql,
                " OFFSET {offset} ROWS FETCH NEXT {limit} ROWS ONLY"
            );
        }
        Dialect::Sqlite
        | Dialect::LibSql
        | Dialect::Postgres
        | Dialect::MySql
        | Dialect::MariaDb => {
            let _ = write!(select_sql, " LIMIT {limit} OFFSET {offset}");
        }
        other => {
            return Err(AuditError::Unsupported(format!(
                "unsupported SQL dialect '{}'",
                other.as_str()
            )));
        }
    }

    Ok((count_sql, select_sql, params))
}

#[cfg(test)]
pub(crate) fn query_sql(
    dialect: Dialect,
    table: &str,
    query: &AuditQuery,
) -> Result<(String, String, Vec<Parameter>), AuditError> {
    query_sql_in_schema(dialect, None, table, query)
}

fn push_exact_text_predicate(
    dialect: Dialect,
    sql_dialect: &dyn neotales_dbapi::query::SqlDialect,
    clauses: &mut Vec<String>,
    params: &mut Vec<Parameter>,
    col: &str,
    value: &str,
) -> Result<(), AuditError> {
    let param = text_param(value.to_owned())?;
    let ph = sql_dialect
        .placeholder(params.len() + 1, param.value())
        .map_err(|e| AuditError::Query(e.to_string()))?;
    let expr = match dialect {
        Dialect::Sqlite | Dialect::LibSql => format!("{col} = {ph}"),
        Dialect::Postgres => format!("{col} COLLATE \"C\" = {ph}"),
        Dialect::MySql | Dialect::MariaDb => {
            format!("CAST({col} AS BINARY) = CAST({ph} AS BINARY)")
        }
        Dialect::Mssql => format!("{col} COLLATE Latin1_General_BIN2 = {ph}"),
        other => {
            return Err(AuditError::Unsupported(format!(
                "unsupported SQL dialect '{}'",
                other.as_str()
            )));
        }
    };
    clauses.push(expr);
    params.push(param);
    Ok(())
}

fn push_prefix_predicate(
    dialect: Dialect,
    sql_dialect: &dyn neotales_dbapi::query::SqlDialect,
    clauses: &mut Vec<String>,
    params: &mut Vec<Parameter>,
    prefix: &str,
) -> Result<(), AuditError> {
    let mut escaped = escape_like_prefix(prefix, dialect == Dialect::Mssql);
    escaped.push('%');
    let like_param = text_param(escaped)?;
    let ph1 = sql_dialect
        .placeholder(params.len() + 1, like_param.value())
        .map_err(|e| AuditError::Query(e.to_string()))?;
    params.push(like_param);

    match dialect {
        Dialect::Sqlite | Dialect::LibSql => {
            // SQLite `LIKE` is case-insensitive on ASCII by default, so pair `LIKE ... ESCAPE '!'`
            // with an exact `BINARY` prefix check matching `MemoryAuditSink::starts_with`.
            let char_len = i64::try_from(prefix.chars().count())
                .map_err(|_| AuditError::Validation("name_prefix too long".to_owned()))?;
            let len_param = i64_param(char_len)?;
            let ph2 = sql_dialect
                .placeholder(params.len() + 1, len_param.value())
                .map_err(|e| AuditError::Query(e.to_string()))?;
            params.push(len_param);
            let lit_param = text_param(prefix.to_owned())?;
            let ph3 = sql_dialect
                .placeholder(params.len() + 1, lit_param.value())
                .map_err(|e| AuditError::Query(e.to_string()))?;
            params.push(lit_param);
            clauses.push(format!(
                "(name LIKE {ph1} ESCAPE '!' AND substr(name, 1, {ph2}) = {ph3})"
            ));
        }
        Dialect::Postgres => {
            clauses.push(format!("name COLLATE \"C\" LIKE {ph1} ESCAPE '!'"));
        }
        Dialect::MySql | Dialect::MariaDb => {
            clauses.push(format!(
                "CAST(name AS BINARY) LIKE CAST({ph1} AS BINARY) ESCAPE '!'"
            ));
        }
        Dialect::Mssql => {
            clauses.push(format!(
                "name COLLATE Latin1_General_BIN2 LIKE {ph1} ESCAPE '!'"
            ));
        }
        other => {
            return Err(AuditError::Unsupported(format!(
                "unsupported SQL dialect '{}'",
                other.as_str()
            )));
        }
    }
    Ok(())
}

fn escape_like_prefix(prefix: &str, escape_brackets: bool) -> String {
    let mut out = String::with_capacity(prefix.len() + 8);
    for ch in prefix.chars() {
        match ch {
            '!' | '%' | '_' => {
                out.push('!');
                out.push(ch);
            }
            '[' if escape_brackets => {
                out.push('!');
                out.push('[');
            }
            _ => out.push(ch),
        }
    }
    out
}

fn push_predicate(
    dialect: &dyn neotales_dbapi::query::SqlDialect,
    clauses: &mut Vec<String>,
    params: &mut Vec<Parameter>,
    col: &str,
    op: &str,
    param: Parameter,
) -> Result<(), AuditError> {
    let ph = dialect
        .placeholder(params.len() + 1, param.value())
        .map_err(|e| AuditError::Query(e.to_string()))?;
    clauses.push(format!("{col} {op} {ph}"));
    params.push(param);
    Ok(())
}

fn qualified_table(
    dialect: Dialect,
    schema: Option<&str>,
    table: &str,
) -> Result<String, AuditError> {
    validate_table_identifier(table)?;
    if let Some(s) = schema {
        validate_schema_identifier(dialect, s)?;
    }
    match dialect {
        Dialect::Sqlite | Dialect::LibSql | Dialect::MySql | Dialect::MariaDb => {
            Ok(table.to_owned())
        }
        Dialect::Postgres => Ok(match schema {
            Some(s) => format!("\"{s}\".\"{table}\""),
            None => table.to_owned(),
        }),
        Dialect::Mssql => {
            let s = schema.unwrap_or("dbo");
            Ok(format!("[{s}].[{table}]"))
        }
        other => Err(AuditError::Unsupported(format!(
            "unsupported SQL dialect '{}'",
            other.as_str()
        ))),
    }
}

fn to_unix_nanos(ts: OffsetDateTime) -> Result<i64, AuditError> {
    i64::try_from(ts.unix_timestamp_nanos()).map_err(|_| {
        AuditError::Validation("timestamp is outside the 64-bit Unix nanosecond range".to_owned())
    })
}

fn from_unix_nanos(nanos: i64) -> Result<OffsetDateTime, AuditError> {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(nanos))
        .map_err(|err| AuditError::Query(format!("invalid timestamp in audit row: {err}")))
}

fn record_to_params(record: &AuditRecord) -> Result<Vec<Parameter>, AuditError> {
    let metadata_json = serde_json::to_string(&record.metadata)?;
    let dimensions_json = serde_json::to_string(&record.dimensions)?;

    Ok(vec![
        text_param(record.id.to_string())?,
        text_param(record.name.clone())?,
        text_param(record.outcome.as_str().to_owned())?,
        i64_param(to_unix_nanos(record.timestamp)?)?,
        opt_text_param(record.tenant_id.as_deref())?,
        opt_text_param(record.user_id.as_deref())?,
        opt_text_param(record.user_name.as_deref())?,
        opt_text_param(record.ip.as_deref())?,
        opt_text_param(record.user_agent.as_deref())?,
        opt_text_param(record.node.as_deref())?,
        opt_text_param(record.otel.trace_id.as_deref())?,
        opt_text_param(record.otel.span_id.as_deref())?,
        opt_text_param(record.otel.parent_span_id.as_deref())?,
        opt_i64_param(record.otel.trace_flags.map(i64::from))?,
        opt_text_param(record.otel.trace_state.as_deref())?,
        opt_text_param(record.otel.service_name.as_deref())?,
        text_param(metadata_json)?,
        text_param(dimensions_json)?,
    ])
}

fn row_to_record(row: &Row) -> Result<AuditRecord, AuditError> {
    let id_str: String = read_col(row, "id")?;
    let id = Uuid::parse_str(&id_str)
        .map_err(|err| AuditError::Query(format!("invalid uuid in audit row: {err}")))?;
    let name: String = read_col(row, "name")?;
    let outcome_str: String = read_col(row, "outcome")?;
    let outcome = AuditOutcome::parse(&outcome_str).ok_or_else(|| {
        AuditError::Query(format!("unknown audit outcome '{outcome_str}' in row"))
    })?;
    let ts_nanos: i64 = read_col(row, "timestamp")?;
    let timestamp = from_unix_nanos(ts_nanos)?;

    let trace_flags_i64: Option<i64> = read_col(row, "trace_flags")?;
    let trace_flags = trace_flags_i64
        .map(|v| {
            u8::try_from(v).map_err(|_| {
                AuditError::Query(format!(
                    "invalid trace_flags {v} in audit row (expected 0..=255)"
                ))
            })
        })
        .transpose()?;

    let metadata_str: String = read_col(row, "metadata_json")?;
    let dimensions_str: String = read_col(row, "dimensions_json")?;
    let metadata: JsonValue = serde_json::from_str(&metadata_str)
        .map_err(|err| AuditError::Query(format!("invalid metadata_json in audit row: {err}")))?;
    let dimensions: JsonValue = serde_json::from_str(&dimensions_str)
        .map_err(|err| AuditError::Query(format!("invalid dimensions_json in audit row: {err}")))?;

    let record = AuditRecord {
        id,
        name,
        outcome,
        timestamp,
        tenant_id: read_col(row, "tenant_id")?,
        user_id: read_col(row, "user_id")?,
        user_name: read_col(row, "user_name")?,
        ip: read_col(row, "ip")?,
        user_agent: read_col(row, "user_agent")?,
        node: read_col(row, "node")?,
        otel: OtelContext {
            trace_id: read_col(row, "trace_id")?,
            span_id: read_col(row, "span_id")?,
            parent_span_id: read_col(row, "parent_span_id")?,
            trace_flags,
            trace_state: read_col(row, "trace_state")?,
            service_name: read_col(row, "service_name")?,
        },
        metadata,
        dimensions,
    };
    record
        .validate()
        .map_err(|err| AuditError::Query(format!("invalid audit row decoded from store: {err}")))?;
    Ok(record)
}

fn read_col<T: neotales_dbapi::FromValue>(row: &Row, col: &str) -> Result<T, AuditError> {
    row.read::<T>(col)
        .map_err(|err| AuditError::Query(format!("failed reading column '{col}': {err}")))
}

fn text_param(value: String) -> Result<Parameter, AuditError> {
    Parameter::new(DbType::Text, Value::Text(value)).map_err(map_param_err)
}

fn opt_text_param(value: Option<&str>) -> Result<Parameter, AuditError> {
    match value {
        Some(v) => text_param(v.to_owned()),
        None => Parameter::new(DbType::Text, Value::Null(DbType::Text)).map_err(map_param_err),
    }
}

fn i64_param(value: i64) -> Result<Parameter, AuditError> {
    Parameter::new(DbType::I64, Value::I64(value)).map_err(map_param_err)
}

fn opt_i64_param(value: Option<i64>) -> Result<Parameter, AuditError> {
    match value {
        Some(v) => i64_param(v),
        None => Parameter::new(DbType::I64, Value::Null(DbType::I64)).map_err(map_param_err),
    }
}

fn map_param_err(err: DbError) -> AuditError {
    AuditError::Validation(err.to_string())
}
