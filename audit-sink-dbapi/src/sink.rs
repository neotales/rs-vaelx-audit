//! Multi-dialect [`AuditSink`], [`AuditBatchSink`], and [`AuditQueryStore`] over `neotales-dbapi`.

use std::fmt;
use std::fmt::Write as _;
use std::sync::Arc;

use async_trait::async_trait;
use neotales_dbapi::query::dialect_for;
use neotales_dbapi::{
    DbError, DbType, Dialect, Parameter, Pool, QueryOptions, Row, RowLimit, TxOptions, Value,
};
use serde_json::Value as JsonValue;
use time::OffsetDateTime;
use uuid::Uuid;
use vaelx_audit_core::{
    AuditBatchSink, AuditError, AuditOutcome, AuditPage, AuditQuery, AuditQueryStore, AuditRecord,
    AuditSink, OtelContext, SinkCapabilities, SinkKind,
};

use crate::schema::{DEFAULT_AUDIT_TABLE, validate_identifier};

const SELECT_COLUMNS: &str = "id, name, outcome, timestamp, tenant_id, user_id, user_name, ip, \
user_agent, node, trace_id, span_id, parent_span_id, trace_flags, trace_state, service_name, \
metadata_json, dimensions_json";

/// Database-backed [`AuditSink`], [`AuditBatchSink`], and [`AuditQueryStore`] over [`Pool`].
#[derive(Clone)]
pub struct DbapiAuditSink {
    pool: Arc<dyn Pool>,
    table: String,
    dialect_override: Option<Dialect>,
    sink_name: String,
}

impl fmt::Debug for DbapiAuditSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbapiAuditSink")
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
            table: DEFAULT_AUDIT_TABLE.to_owned(),
            dialect_override: dialect,
            sink_name,
        }
    }

    /// Overrides the target SQL table name (`[a-z_][a-z0-9_]{0,62}`).
    ///
    /// # Errors
    /// Returns [`AuditError::Validation`] if `table` is not a valid SQL identifier.
    pub fn with_table(mut self, table: impl Into<String>) -> Result<Self, AuditError> {
        let table = table.into();
        validate_identifier(&table)?;
        self.table = table;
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
        SinkCapabilities {
            kind: SinkKind::Database,
            supports_batch: true,
            supports_query: true,
            immutable_worm: false,
        }
    }

    async fn write(&self, record: &AuditRecord) -> Result<(), AuditError> {
        record.validate()?;
        let dialect = self.effective_dialect()?;
        let params = record_to_params(record)?;
        let sql = insert_sql(dialect, &self.table, &params)?;
        let opts = QueryOptions::new().bind_all(&params);
        let _affected = self
            .pool
            .execute_async(&sql, opts)
            .await
            .map_err(|err| AuditError::sink(&self.sink_name, err.to_string()))?;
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

        if matches!(dialect, Dialect::ClickHouse | Dialect::D1) {
            for record in records {
                let params = record_to_params(record)?;
                let sql = insert_sql(dialect, &self.table, &params)?;
                let opts = QueryOptions::new().bind_all(&params);
                self.pool
                    .execute_async(&sql, opts)
                    .await
                    .map_err(|err| AuditError::sink(&self.sink_name, err.to_string()))?;
            }
            return Ok(());
        }

        let mut session = self
            .pool
            .acquire_async()
            .await
            .map_err(|err| AuditError::sink(&self.sink_name, err.to_string()))?;
        let mut tx = session
            .begin_async(TxOptions::default())
            .await
            .map_err(|err| AuditError::sink(&self.sink_name, err.to_string()))?;

        for record in records {
            let params = record_to_params(record)?;
            let sql = insert_sql(dialect, &self.table, &params)?;
            let opts = QueryOptions::new().bind_all(&params);
            if let Err(err) = tx.execute_async(&sql, opts).await {
                let _ = tx.rollback_async().await;
                return Err(AuditError::sink(&self.sink_name, err.to_string()));
            }
        }

        tx.commit_async()
            .await
            .map_err(|err| AuditError::sink(&self.sink_name, err.to_string()))?;
        Ok(())
    }
}

#[async_trait]
impl AuditQueryStore for DbapiAuditSink {
    async fn query(&self, query: &AuditQuery) -> Result<AuditPage, AuditError> {
        query.validate()?;
        let dialect = self.effective_dialect()?;
        let (count_sql, select_sql, params) = query_sql(dialect, &self.table, query)?;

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
        let row_limit = RowLimit::new(limit as usize, 16 * 1024 * 1024)
            .map_err(|err| AuditError::Query(err.to_string()))?;
        let select_opts = QueryOptions::new().bind_all(&params).limit(row_limit);
        let mut reader = session
            .fetch_async(&select_sql, select_opts)
            .await
            .map_err(|err| AuditError::Query(err.to_string()))?;

        let mut items = Vec::new();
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

        Ok(AuditPage {
            items,
            total,
            limit,
            offset: query.offset,
        })
    }

    async fn get_by_id(&self, id: Uuid) -> Result<Option<AuditRecord>, AuditError> {
        let dialect = self.effective_dialect()?;
        let param = text_param(&id.to_string())?;
        let sql = get_by_id_sql(dialect, &self.table, &param)?;
        let opts = QueryOptions::new()
            .bind_all(&[param])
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

/// Builds a dialect-specific parameterized `INSERT` statement for 18 `AuditRecord` columns.
///
/// # Errors
/// Returns [`AuditError::Validation`] if `table` is invalid or [`AuditError::Sink`] if parameter
/// rendering fails.
pub(crate) fn insert_sql(
    dialect: Dialect,
    table: &str,
    params: &[Parameter],
) -> Result<String, AuditError> {
    validate_identifier(table)?;
    let d = dialect_for(dialect);
    let mut placeholders = Vec::with_capacity(params.len());
    for (idx, param) in params.iter().enumerate() {
        let ph = d
            .placeholder(idx + 1, param.value())
            .map_err(|err| AuditError::sink("sql-render", err.to_string()))?;
        placeholders.push(ph);
    }
    let table_name = qualified_table(dialect, table);
    Ok(format!(
        "INSERT INTO {table_name} ({SELECT_COLUMNS}) VALUES ({})",
        placeholders.join(", ")
    ))
}

/// Builds a dialect-specific parameterized `SELECT ... WHERE id = ...` statement.
///
/// # Errors
/// Returns [`AuditError::Validation`] or [`AuditError::Query`].
pub(crate) fn get_by_id_sql(
    dialect: Dialect,
    table: &str,
    id_param: &Parameter,
) -> Result<String, AuditError> {
    validate_identifier(table)?;
    let ph = dialect_for(dialect)
        .placeholder(1, id_param.value())
        .map_err(|err| AuditError::Query(err.to_string()))?;
    let table_name = qualified_table(dialect, table);
    Ok(format!(
        "SELECT {SELECT_COLUMNS} FROM {table_name} WHERE id = {ph}"
    ))
}

/// Builds `(count_sql, select_sql, params)` for an [`AuditQuery`].
///
/// # Errors
/// Returns [`AuditError::Validation`] or [`AuditError::Query`].
pub(crate) fn query_sql(
    dialect: Dialect,
    table: &str,
    query: &AuditQuery,
) -> Result<(String, String, Vec<Parameter>), AuditError> {
    validate_identifier(table)?;
    query.validate()?;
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
            push_predicate(d, &mut clauses, &mut params, col, "=", text_param(v)?)?;
        }
    }
    if let Some(ref prefix) = query.name_prefix {
        push_predicate(
            d,
            &mut clauses,
            &mut params,
            "name",
            "LIKE",
            text_param(&format!("{prefix}%"))?,
        )?;
    }
    if let Some(since) = query.since {
        push_predicate(
            d,
            &mut clauses,
            &mut params,
            "timestamp",
            ">=",
            i64_param(to_unix_nanos(since))?,
        )?;
    }
    if let Some(until) = query.until {
        push_predicate(
            d,
            &mut clauses,
            &mut params,
            "timestamp",
            "<",
            i64_param(to_unix_nanos(until))?,
        )?;
    }

    let where_clause = if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    };
    let table_name = qualified_table(dialect, table);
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
        _ => {
            let _ = write!(select_sql, " LIMIT {limit} OFFSET {offset}");
        }
    }

    Ok((count_sql, select_sql, params))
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

fn qualified_table(dialect: Dialect, table: &str) -> String {
    match dialect {
        Dialect::Mssql => format!("dbo.{table}"),
        _ => table.to_owned(),
    }
}

fn to_unix_nanos(ts: OffsetDateTime) -> i64 {
    i64::try_from(ts.unix_timestamp_nanos()).unwrap_or(i64::MAX)
}

fn from_unix_nanos(nanos: i64) -> Result<OffsetDateTime, AuditError> {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(nanos))
        .map_err(|err| AuditError::Query(format!("invalid timestamp in audit row: {err}")))
}

fn record_to_params(record: &AuditRecord) -> Result<Vec<Parameter>, AuditError> {
    let metadata_json = serde_json::to_string(&record.metadata)?;
    let dimensions_json = serde_json::to_string(&record.dimensions)?;

    Ok(vec![
        text_param(&record.id.to_string())?,
        text_param(&record.name)?,
        text_param(record.outcome.as_str())?,
        i64_param(to_unix_nanos(record.timestamp))?,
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
        text_param(&metadata_json)?,
        text_param(&dimensions_json)?,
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
    let trace_flags = trace_flags_i64.and_then(|v| u8::try_from(v).ok());

    let metadata_str: String = read_col(row, "metadata_json")?;
    let dimensions_str: String = read_col(row, "dimensions_json")?;
    let metadata: JsonValue = serde_json::from_str(&metadata_str)?;
    let dimensions: JsonValue = serde_json::from_str(&dimensions_str)?;

    Ok(AuditRecord {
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
    })
}

fn read_col<T: neotales_dbapi::FromValue>(row: &Row, col: &str) -> Result<T, AuditError> {
    row.read::<T>(col)
        .map_err(|err| AuditError::Query(format!("failed reading column '{col}': {err}")))
}

fn text_param(value: &str) -> Result<Parameter, AuditError> {
    Parameter::new(DbType::Text, Value::Text(value.to_owned())).map_err(map_param_err)
}

fn opt_text_param(value: Option<&str>) -> Result<Parameter, AuditError> {
    match value {
        Some(v) => text_param(v),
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
