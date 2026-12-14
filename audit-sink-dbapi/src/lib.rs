#![forbid(unsafe_code)]
//! Multi-dialect SQL database sink, query store, and migrations for `vaelx-audit` over
//! [`neotales_dbapi`].
//!
//! Runtime persistence and queries support `SQLite`, `PostgreSQL`, `MySQL`, `MariaDB`,
//! `SQL Server` (`MSSQL`), and `libSQL` / `Turso`. `ClickHouse` and `Cloudflare D1` support
//! DDL generation (`schema_sql`, `AuditMigrationSpec`) only in `0.1.0`; runtime writes,
//! queries, and migrations fail closed with `AuditError::Unsupported`.

pub mod schema;
pub mod sink;

pub use neotales_dbapi::Dialect;
#[cfg(feature = "clickhouse")]
pub use schema::migrate_clickhouse;
#[cfg(feature = "libsql")]
pub use schema::migrate_libsql;
#[cfg(feature = "mariadb")]
pub use schema::migrate_mariadb;
#[cfg(feature = "mssql")]
pub use schema::migrate_mssql;
#[cfg(feature = "mysql")]
pub use schema::migrate_mysql;
pub use schema::{
    AUDIT_MIGRATION_FINGERPRINT, AUDIT_MIGRATION_MODULE, AuditMigrationSpec, DEFAULT_AUDIT_TABLE,
    DEFAULT_MIGRATION_LEDGER, MAX_AUDIT_IDENTIFIER_BYTES, MAX_AUDIT_TABLE_BYTES,
    MAX_MIGRATION_LEDGER_BYTES, index_names_for, migration_for, migration_for_in_schema,
    schema_sql, schema_sql_in_schema, validate_identifier, validate_ledger_identifier,
    validate_table_identifier,
};
#[cfg(feature = "postgres")]
pub use schema::{migrate_postgres, migrate_postgres_with_pool};
#[cfg(feature = "sqlite")]
pub use schema::{migrate_sqlite, migrate_sqlite_with_ledger, open_sqlite_memory};
pub use sink::DbapiAuditSink;

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use neotales_dbapi::{
        Capabilities, DbError, DbFuture, Dialect, ErrorKind, Pool, QueryOptions, Reader, Session,
        Transaction, TxOptions,
    };
    use time::{Duration, OffsetDateTime};
    use vaelx_audit_core::{
        AuditBatchSink, AuditError, AuditOutcome, AuditQuery, AuditQueryStore, AuditRecord,
        AuditSink,
    };

    use crate::schema::{
        AuditMigrationSpec, DEFAULT_AUDIT_TABLE, schema_sql, schema_sql_in_schema,
        validate_identifier, validate_ledger_identifier, validate_table_identifier,
    };
    use crate::sink::{get_by_id_sql, insert_sql, query_sql, query_sql_in_schema};
    use crate::{DbapiAuditSink, index_names_for};

    #[test]
    fn generates_ddl_and_enforces_identifier_bounds_across_dialects() {
        for dialect in [
            Dialect::Sqlite,
            Dialect::Postgres,
            Dialect::MySql,
            Dialect::MariaDb,
            Dialect::Mssql,
            Dialect::ClickHouse,
            Dialect::LibSql,
            Dialect::D1,
        ] {
            let ddl = schema_sql(dialect, DEFAULT_AUDIT_TABLE).expect("ddl");
            assert!(ddl.contains("vaelx_audit"));
            assert!(ddl.contains("metadata_json"));
            assert!(ddl.contains("dimensions_json"));
        }

        // Schema-qualified Postgres & MSSQL DDL must not target pg_catalog/dbo or emit END;.
        let pg_ddl = schema_sql_in_schema(Dialect::Postgres, Some("audit_ns"), "vaelx_audit")
            .expect("pg qualified ddl");
        assert!(pg_ddl.contains("\"audit_ns\".\"vaelx_audit\""));
        assert!(pg_ddl.contains("ON \"audit_ns\".\"vaelx_audit\""));

        let mssql_ddl = schema_sql_in_schema(Dialect::Mssql, Some("audit_ns"), "vaelx_audit")
            .expect("mssql qualified ddl");
        assert!(mssql_ddl.contains("[audit_ns].[vaelx_audit]"));
        assert!(!mssql_ddl.contains("dbo."));
        assert!(!mssql_ddl.contains("END;"));

        // Schema qualification rejected for SQLite / MySQL / ClickHouse / D1.
        assert!(matches!(
            schema_sql_in_schema(Dialect::Sqlite, Some("audit_ns"), "vaelx_audit"),
            Err(AuditError::Unsupported(_))
        ));

        // Managed objects include the 4 secondary indexes on SQLite / Postgres / LibSql.
        let sqlite_spec =
            AuditMigrationSpec::new(Dialect::Sqlite, DEFAULT_AUDIT_TABLE).expect("sqlite spec");
        assert_eq!(sqlite_spec.managed_objects.len(), 5);
        assert_eq!(
            &sqlite_spec.managed_objects[1..],
            &index_names_for(DEFAULT_AUDIT_TABLE).unwrap()
        );

        // Identifier & DDL bounds.
        assert!(validate_identifier("valid_table_2").is_ok());
        assert!(validate_identifier("InvalidCaps").is_err());
        assert!(validate_identifier("bad;drop").is_err());
        assert!(validate_identifier("order").is_err());
        assert!(validate_table_identifier(&"a".repeat(49)).is_ok());
        assert!(validate_table_identifier(&"a".repeat(50)).is_err());
        assert!(validate_ledger_identifier(&"a".repeat(55)).is_ok());
        assert!(validate_ledger_identifier(&"a".repeat(56)).is_err());
    }

    #[cfg(feature = "mssql")]
    #[test]
    fn mssql_ddl_passes_preflight_trusted_script() {
        let spec = AuditMigrationSpec::in_schema(Dialect::Mssql, "audit_ns", DEFAULT_AUDIT_TABLE)
            .expect("mssql spec");
        neotales_dbapi_mssql::preflight_trusted_script(&spec.sql).expect("mssql preflight");
    }

    struct StubPool(Dialect);
    impl Pool for StubPool {
        fn capabilities(&self) -> Capabilities {
            Capabilities::new()
        }

        fn dialect(&self) -> Option<Dialect> {
            Some(self.0)
        }

        fn acquire_async(&self) -> DbFuture<'_, Box<dyn Session>> {
            panic!("must fail closed before acquiring session");
        }
    }

    #[derive(Clone, Copy)]
    enum SimFailMode {
        TransientPreDispatch,
        ConstraintInTx,
        RollbackFails,
        CommitUnknown,
    }

    struct SimTx {
        mode: SimFailMode,
        execs: Arc<AtomicUsize>,
    }
    impl<'session> Transaction<'session> for SimTx {
        fn execute_async<'a>(&'a mut self, _: &'a str, _: QueryOptions) -> DbFuture<'a, u64> {
            let n = self.execs.fetch_add(1, Ordering::SeqCst);
            let mode = self.mode;
            Box::pin(async move {
                if n == 1
                    && matches!(
                        mode,
                        SimFailMode::ConstraintInTx | SimFailMode::RollbackFails
                    )
                {
                    return Err(DbError::constraint(neotales_dbapi::ConstraintKind::Unique));
                }
                Ok(1)
            })
        }

        fn fetch_async<'a>(
            &'a mut self,
            _: &'a str,
            _: QueryOptions,
        ) -> DbFuture<'a, Box<dyn Reader + 'a>> {
            unreachable!()
        }

        fn execute_trusted_script_async<'a>(
            &'a mut self,
            _: &'a str,
            _: QueryOptions,
        ) -> DbFuture<'a, ()> {
            unreachable!()
        }

        fn commit_async(self: Box<Self>) -> DbFuture<'session, ()> {
            let mode = self.mode;
            Box::pin(async move {
                if matches!(mode, SimFailMode::CommitUnknown) {
                    return Err(DbError::new(ErrorKind::CommitOutcomeUnknown));
                }
                Ok(())
            })
        }

        fn rollback_async(self: Box<Self>) -> DbFuture<'session, ()> {
            let mode = self.mode;
            Box::pin(async move {
                if matches!(mode, SimFailMode::RollbackFails) {
                    return Err(DbError::new(ErrorKind::Connection));
                }
                Ok(())
            })
        }
    }

    struct SimSession(SimFailMode, Arc<AtomicUsize>);
    impl Session for SimSession {
        fn dialect(&self) -> Option<Dialect> {
            Some(Dialect::Postgres)
        }

        fn execute_async<'a>(&'a mut self, _: &'a str, _: QueryOptions) -> DbFuture<'a, u64> {
            unreachable!()
        }

        fn fetch_async<'a>(
            &'a mut self,
            _: &'a str,
            _: QueryOptions,
        ) -> DbFuture<'a, Box<dyn Reader + 'a>> {
            unreachable!()
        }

        fn execute_trusted_script_async<'a>(
            &'a mut self,
            _: &'a str,
            _: QueryOptions,
        ) -> DbFuture<'a, ()> {
            unreachable!()
        }

        fn begin_async<'a>(
            &'a mut self,
            _: TxOptions,
        ) -> DbFuture<'a, Box<dyn Transaction<'a> + 'a>> {
            let mode = self.0;
            let execs = Arc::clone(&self.1);
            Box::pin(async move {
                if matches!(mode, SimFailMode::TransientPreDispatch) {
                    return Err(DbError::new(ErrorKind::Busy));
                }
                Ok(Box::new(SimTx { mode, execs }) as Box<dyn Transaction<'a> + 'a>)
            })
        }
    }

    struct SimPool(SimFailMode);
    impl Pool for SimPool {
        fn capabilities(&self) -> Capabilities {
            Capabilities::new()
        }

        fn dialect(&self) -> Option<Dialect> {
            Some(Dialect::Postgres)
        }

        fn acquire_async(&self) -> DbFuture<'_, Box<dyn Session>> {
            let mode = self.0;
            Box::pin(async move {
                Ok(Box::new(SimSession(mode, Arc::new(AtomicUsize::new(0)))) as Box<dyn Session>)
            })
        }
    }

    #[tokio::test]
    async fn dml_and_queries_support_six_sql_engines_and_reject_clickhouse_and_d1() {
        for dialect in [
            Dialect::Sqlite,
            Dialect::Postgres,
            Dialect::MySql,
            Dialect::MariaDb,
            Dialect::Mssql,
            Dialect::LibSql,
        ] {
            let ins = insert_sql(dialect, DEFAULT_AUDIT_TABLE).expect("insert sql");
            assert_eq!(ins.matches(',').count(), 34); // 18 columns + 18 values - 2
            match dialect {
                Dialect::Postgres => assert!(ins.contains("$1") && ins.contains("$18")),
                Dialect::Mssql => {
                    assert!(ins.contains("[dbo].[vaelx_audit]") && ins.contains("@P18"));
                }
                _ => assert!(ins.contains('?')),
            }

            let id_param = neotales_dbapi::Parameter::new(
                neotales_dbapi::DbType::Text,
                neotales_dbapi::Value::Text(uuid::Uuid::now_v7().to_string()),
            )
            .unwrap();
            let by_id = get_by_id_sql(dialect, DEFAULT_AUDIT_TABLE, &id_param).expect("by_id");
            assert!(by_id.contains("WHERE id ="));

            let t0 = OffsetDateTime::now_utc();
            let q = AuditQuery::new()
                .tenant_id("acme")
                .name_prefix("auth.100%_!ok[x]")
                .outcome(AuditOutcome::Ok)
                .since(t0 - Duration::hours(1))
                .limit(25)
                .offset(10);
            let (cnt, sel, qparams) =
                query_sql(dialect, DEFAULT_AUDIT_TABLE, &q).expect("query sql");
            assert!(cnt.contains("COUNT(*)"));
            assert!(sel.contains("ESCAPE '!'"));
            let pattern = match qparams[2].value() {
                neotales_dbapi::Value::Text(s) => s.as_str(),
                other => panic!("expected text LIKE pattern, got {other:?}"),
            };
            if dialect == Dialect::Mssql {
                assert!(sel.contains("OFFSET 10 ROWS FETCH NEXT 25 ROWS ONLY"));
                assert_eq!(pattern, "auth.100!%!_!!ok![x]%");
            } else {
                assert!(sel.contains("LIMIT 25 OFFSET 10"));
                assert_eq!(pattern, "auth.100!%!_!!ok[x]%");
            }
        }

        let (_, pg_sel, _) = query_sql_in_schema(
            Dialect::Postgres,
            Some("custom_schema"),
            DEFAULT_AUDIT_TABLE,
            &AuditQuery::new().tenant_id("A"),
        )
        .expect("pg schema query");
        assert!(pg_sel.contains("FROM \"custom_schema\".\"vaelx_audit\""));
        assert!(pg_sel.contains("COLLATE \"C\""));

        // ClickHouse & D1 fail closed with AuditError::Unsupported at SQL render & runtime.
        for unsupported in [Dialect::ClickHouse, Dialect::D1] {
            assert!(matches!(
                insert_sql(unsupported, DEFAULT_AUDIT_TABLE),
                Err(AuditError::Unsupported(_))
            ));
            assert!(matches!(
                query_sql(unsupported, DEFAULT_AUDIT_TABLE, &AuditQuery::new()),
                Err(AuditError::Unsupported(_))
            ));
            let sink = DbapiAuditSink::new(Arc::new(StubPool(unsupported)));
            assert!(!sink.capabilities().supports_batch);
            assert!(!sink.capabilities().supports_query);
            let rec = AuditRecord::new("auth.ok");
            assert!(matches!(
                sink.write(&rec).await,
                Err(AuditError::Unsupported(_))
            ));
            assert!(matches!(
                sink.write_batch(&[rec]).await,
                Err(AuditError::Unsupported(_))
            ));
            assert!(matches!(
                sink.query(&AuditQuery::new()).await,
                Err(AuditError::Unsupported(_))
            ));
            assert!(matches!(
                sink.get_by_id(uuid::Uuid::now_v7()).await,
                Err(AuditError::Unsupported(_))
            ));
        }
    }

    #[tokio::test]
    async fn dbapi_error_disposition_distinguishes_transient_constraint_rollback_and_commit_unknown()
     {
        let recs = [AuditRecord::new("r1"), AuditRecord::new("r2")];

        let transient = DbapiAuditSink::new(Arc::new(SimPool(SimFailMode::TransientPreDispatch)))
            .write_batch(&recs)
            .await
            .expect_err("transient");
        assert!(transient.is_retryable());
        assert!(!transient.is_outcome_unknown());

        let constraint = DbapiAuditSink::new(Arc::new(SimPool(SimFailMode::ConstraintInTx)))
            .write_batch(&recs)
            .await
            .expect_err("constraint");
        assert!(!constraint.is_retryable());
        assert!(!constraint.is_outcome_unknown());

        let rb_fail = DbapiAuditSink::new(Arc::new(SimPool(SimFailMode::RollbackFails)))
            .write_batch(&recs)
            .await
            .expect_err("rollback failed");
        assert!(!rb_fail.is_retryable());
        assert!(rb_fail.is_outcome_unknown());

        let commit_unknown = DbapiAuditSink::new(Arc::new(SimPool(SimFailMode::CommitUnknown)))
            .write_batch(&recs)
            .await
            .expect_err("commit unknown");
        assert!(!commit_unknown.is_retryable());
        assert!(commit_unknown.is_outcome_unknown());
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod sqlite_tests {
    use std::sync::Arc;

    use neotales_dbapi::{Pool, QueryOptions, RowLimit};
    use serde_json::json;
    use time::{Duration as TimeDuration, OffsetDateTime};
    use vaelx_audit::{
        AuditPipeline, GENESIS_CHAIN_HASH, verify_hash_chain, verify_hash_chain_with_head,
    };
    use vaelx_audit_core::{
        AuditBatchSink, AuditIpMode, AuditOutcome, AuditQuery, AuditQueryStore, AuditRecord,
        AuditSink, MemoryAuditSink, OtelContext, PrivacyPolicy, UserNameMode,
    };

    use crate::{
        AuditMigrationSpec, DEFAULT_AUDIT_TABLE, DEFAULT_MIGRATION_LEDGER, DbapiAuditSink,
        migrate_sqlite, migrate_sqlite_with_ledger, open_sqlite_memory,
    };

    #[tokio::test]
    async fn sqlite_sink_persists_queries_and_integrates_with_chained_pipeline() {
        let pool = open_sqlite_memory().await.expect("open sqlite memory");
        // Idempotent re-migration must succeed cleanly.
        migrate_sqlite(&*pool).await.expect("idempotent migrate");
        let sink = Arc::new(DbapiAuditSink::new(pool));

        let t0 = OffsetDateTime::now_utc();
        let rec_direct = AuditRecord::new("auth.sign_in.failed")
            .with_outcome(AuditOutcome::Denied)
            .with_timestamp(t0 - TimeDuration::seconds(10))
            .with_tenant_id("acme")
            .with_user_id("u-001")
            .with_user_name("wfischer@acme.com")
            .with_ip_mode("203.0.113.99", AuditIpMode::Truncated)
            .with_user_agent("Mozilla/5.0")
            .with_node("auth-01.internal")
            .with_otel(
                OtelContext::from_traceparent(
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                    Some("rojo=00f067aa0ba902b7"),
                )
                .expect("traceparent")
                .with_span_id("1122334455667788")
                .with_service_name("vaelspire"),
            )
            .with_metadata("reason", json!("invalid_totp"))
            .with_dimension("region", json!("eu-central-1"));

        sink.write(&rec_direct).await.expect("direct write");

        let by_id = sink
            .get_by_id(rec_direct.id)
            .await
            .expect("get_by_id")
            .expect("row present");
        assert_eq!(by_id.name, "auth.sign_in.failed");
        assert_eq!(by_id.outcome, AuditOutcome::Denied);
        assert_eq!(by_id.user_name.as_deref(), Some("wf******@acme.com"));
        assert_eq!(by_id.ip.as_deref(), Some("203.0.113.0/24"));
        assert_eq!(by_id.node.as_deref(), Some("auth-01.internal"));
        assert_eq!(
            by_id.otel.trace_id.as_deref(),
            Some("4bf92f3577b34da6a3ce929d0e0e4736")
        );
        assert_eq!(by_id.otel.span_id.as_deref(), Some("1122334455667788"));
        assert_eq!(
            by_id.otel.parent_span_id.as_deref(),
            Some("00f067aa0ba902b7")
        );
        assert_eq!(by_id.metadata["reason"], json!("invalid_totp"));
        assert_eq!(by_id.dimensions["region"], json!("eu-central-1"));

        // Drive pipeline with serialized authoritative chained sink.
        let pipeline = AuditPipeline::builder()
            .with_chained_sync_sink(sink.clone(), GENESIS_CHAIN_HASH)
            .with_node("auth-02.internal")
            .with_privacy(PrivacyPolicy::new(UserNameMode::Masked, AuditIpMode::Full))
            .build()
            .expect("build");

        let r1 = AuditRecord::new("rbac.role.assigned")
            .with_timestamp(t0)
            .with_tenant_id("acme")
            .with_user_id("u-002")
            .with_user_name_raw("bob@acme.com")
            .with_metadata("nested", json!({"z": 1, "a": 2}))
            .with_dimension("role", json!("org-auditor"));
        let r2 = AuditRecord::new("auth.session.revoked")
            .with_timestamp(t0 + TimeDuration::seconds(5))
            .with_tenant_id("acme")
            .with_user_id("u-002")
            .with_user_name("bob@acme.com");

        pipeline.emit(r1.clone()).await.expect("emit r1");
        pipeline.emit(r2.clone()).await.expect("emit r2");
        pipeline.shutdown().await.expect("shutdown");

        let all_acme = sink
            .query(&AuditQuery::new().tenant_id("acme").limit(10))
            .await
            .expect("query all");
        assert_eq!(all_acme.total, 3);
        assert_eq!(all_acme.items[0].id, r2.id);

        let chained_oldest_first: Vec<AuditRecord> = vec![
            sink.get_by_id(r1.id).await.unwrap().unwrap(),
            sink.get_by_id(r2.id).await.unwrap().unwrap(),
        ];
        assert!(verify_hash_chain(&chained_oldest_first, GENESIS_CHAIN_HASH));
        let head = chained_oldest_first[1].metadata["chain_hash"]
            .as_str()
            .unwrap();
        verify_hash_chain_with_head(&chained_oldest_first, GENESIS_CHAIN_HASH, head, 2)
            .expect("round-trip SQL chain verifies against terminal head/count");

        let trace_filtered = sink
            .query(&AuditQuery::new().trace_id("4bf92f3577b34da6a3ce929d0e0e4736"))
            .await
            .expect("trace query");
        assert_eq!(trace_filtered.total, 1);
        assert_eq!(trace_filtered.items[0].id, rec_direct.id);

        sink.write_batch(&[]).await.expect("empty batch");
        assert!(sqlite_table_exists(&*pool_handle_for(&sink), DEFAULT_MIGRATION_LEDGER).await);
    }

    #[tokio::test]
    async fn sqlite_and_memory_stores_match_on_wildcards_escapes_and_case_sensitivity() {
        let pool = open_sqlite_memory().await.expect("open");
        let sql_sink = DbapiAuditSink::new(pool);
        let mem_sink = MemoryAuditSink::new();
        let t0 = OffsetDateTime::now_utc();

        let records = [
            AuditRecord::new("auth.100%_!ok\\v1")
                .with_timestamp(t0)
                .with_tenant_id("Alpha"),
            AuditRecord::new("auth.100a_!ok\\v1")
                .with_timestamp(t0 + TimeDuration::seconds(1))
                .with_tenant_id("alpha"),
            AuditRecord::new("Auth.100%_!ok\\v1")
                .with_timestamp(t0 + TimeDuration::seconds(2))
                .with_tenant_id("Alpha"),
            AuditRecord::new("auth.sign_in")
                .with_timestamp(t0 + TimeDuration::seconds(3))
                .with_tenant_id("Alpha"),
            AuditRecord::new("auth.signXin")
                .with_timestamp(t0 + TimeDuration::seconds(4))
                .with_tenant_id("Alpha"),
        ];
        sql_sink.write_batch(&records).await.expect("sql write");
        mem_sink.write_batch(&records).await.expect("mem write");

        for q in [
            AuditQuery::new().name_prefix("auth.100%_!ok\\"),
            AuditQuery::new().name_prefix("auth.sign_in"),
            AuditQuery::new().name_prefix("auth."),
            AuditQuery::new().tenant_id("Alpha"),
            AuditQuery::new().tenant_id("alpha"),
            AuditQuery::new().name_prefix("%"),
        ] {
            let s_page = sql_sink.query(&q).await.expect("sql query");
            let m_page = mem_sink.query(&q).await.expect("mem query");
            let s_ids: Vec<_> = s_page.items.iter().map(|r| r.id).collect();
            let m_ids: Vec<_> = m_page.items.iter().map(|r| r.id).collect();
            assert_eq!(s_ids, m_ids, "parity mismatch for query {q:?}");
            assert_eq!(s_page.total, m_page.total);
        }
    }

    #[tokio::test]
    async fn sqlite_readback_rejects_invalid_flags_and_malformed_or_scalar_json() {
        let pool = open_sqlite_memory().await.expect("open");
        let sink = DbapiAuditSink::new(pool.clone());
        let rec = AuditRecord::new("auth.valid");
        sink.write(&rec).await.expect("write");

        // Corrupt trace_flags to 256 -> must fail readback rather than returning None.
        let id_str = rec.id.to_string();
        pool.execute_async(
            "UPDATE vaelx_audit SET trace_flags = 256 WHERE id = ?",
            QueryOptions::new().bind_text(id_str.clone()),
        )
        .await
        .expect("corrupt flags");
        assert!(sink.get_by_id(rec.id).await.is_err());

        // Restore valid flags and set scalar JSON metadata -> must fail readback validation.
        pool.execute_async(
            "UPDATE vaelx_audit SET trace_flags = 1, metadata_json = '\"scalar\"' WHERE id = ?",
            QueryOptions::new().bind_text(id_str.clone()),
        )
        .await
        .expect("corrupt meta json");
        assert!(sink.get_by_id(rec.id).await.is_err());

        // Malformed JSON -> must fail readback.
        pool.execute_async(
            "UPDATE vaelx_audit SET metadata_json = '{bad' WHERE id = ?",
            QueryOptions::new().bind_text(id_str),
        )
        .await
        .expect("malformed meta json");
        assert!(sink.get_by_id(rec.id).await.is_err());
    }

    #[tokio::test]
    async fn sqlite_rejects_untracked_colliding_index_before_migration() {
        let cfg = neotales_dbapi_sqlite::SqliteConfig::new(":memory:").max_connections(1);
        let pool = Arc::new(
            neotales_dbapi_sqlite::SqlitePoolProvider::connect(cfg)
                .await
                .expect("connect"),
        );
        // Pre-create an unrelated table and an index whose name collides with audit's managed index.
        pool.execute_async(
            "CREATE TABLE other_table (a INTEGER, b TEXT)",
            QueryOptions::new(),
        )
        .await
        .unwrap();
        pool.execute_async(
            "CREATE INDEX idx_vaelx_audit_ts ON other_table (a, b)",
            QueryOptions::new(),
        )
        .await
        .unwrap();

        assert!(migrate_sqlite(&*pool).await.is_err());
    }

    async fn sqlite_table_exists(pool: &dyn Pool, table_name: &str) -> bool {
        let mut session = pool.acquire_async().await.expect("acquire");
        let p = neotales_dbapi::Parameter::new(
            neotales_dbapi::DbType::Text,
            neotales_dbapi::Value::Text(table_name.to_owned()),
        )
        .unwrap();
        let mut reader = session
            .fetch_async(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?",
                QueryOptions::new()
                    .bind_all(&[p])
                    .limit(RowLimit::limit_rows(1).unwrap()),
            )
            .await
            .expect("sqlite_master query");
        let exists = reader.next_row_async().await.expect("row").is_some();
        reader.finish_async().await.expect("finish");
        exists
    }

    fn pool_handle_for(sink: &DbapiAuditSink) -> Arc<dyn Pool> {
        sink.pool_arc()
    }

    #[tokio::test]
    async fn sqlite_supports_shared_app_ledger_and_app_managed_schema() {
        let cfg_shared = neotales_dbapi_sqlite::SqliteConfig::new(":memory:").max_connections(1);
        let pool_shared = Arc::new(
            neotales_dbapi_sqlite::SqlitePoolProvider::connect(cfg_shared)
                .await
                .expect("connect shared"),
        );
        migrate_sqlite_with_ledger(&*pool_shared, DEFAULT_AUDIT_TABLE, "custom_app_migrations")
            .await
            .expect("migrate custom ledger");
        assert!(sqlite_table_exists(&*pool_shared, "custom_app_migrations").await);
        assert!(!sqlite_table_exists(&*pool_shared, DEFAULT_MIGRATION_LEDGER).await);

        let shared_sink = DbapiAuditSink::new(pool_shared);
        let r_shared = AuditRecord::new("app.migration.shared_ledger");
        shared_sink.write(&r_shared).await.expect("write shared");
        assert!(shared_sink.get_by_id(r_shared.id).await.unwrap().is_some());

        let cfg_app = neotales_dbapi_sqlite::SqliteConfig::new(":memory:").max_connections(1);
        let pool_app = Arc::new(
            neotales_dbapi_sqlite::SqlitePoolProvider::connect(cfg_app)
                .await
                .expect("connect app"),
        );
        let spec = AuditMigrationSpec::new(neotales_dbapi::Dialect::Sqlite, "custom_audit_log")
            .expect("spec");
        assert_eq!(spec.managed_objects.len(), 5);
        assert!(spec.clone().into_migrations().is_ok());

        for stmt in spec.sql.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            pool_app
                .execute_async(stmt, QueryOptions::new())
                .await
                .expect("app execute ddl");
        }
        assert!(!sqlite_table_exists(&*pool_app, DEFAULT_MIGRATION_LEDGER).await);

        let app_sink = DbapiAuditSink::new(pool_app)
            .with_table("custom_audit_log")
            .expect("with_table");
        let r_app = AuditRecord::new("app.migration.app_managed")
            .with_user_name("alice@acme.com")
            .with_metadata("owned_by", json!("application"));
        app_sink.write(&r_app).await.expect("write custom table");
        let fetched = app_sink
            .get_by_id(r_app.id)
            .await
            .expect("get custom")
            .expect("present");
        assert_eq!(fetched.metadata["owned_by"], json!("application"));
    }
}
