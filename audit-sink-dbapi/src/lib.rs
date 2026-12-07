#![forbid(unsafe_code)]
//! Multi-dialect SQL database sink and query store for `vaelx-audit` over [`neotales_dbapi`].
//!
//! Supports `SQLite`, `PostgreSQL`, `MySQL`, `MariaDB`, `SQL Server` (`MSSQL`), `ClickHouse`,
//! `libSQL` / `Turso`, and `Cloudflare D1`.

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
    DEFAULT_MIGRATION_LEDGER, migration_for, schema_sql, validate_identifier,
};
#[cfg(feature = "postgres")]
pub use schema::{migrate_postgres, migrate_postgres_with_pool};
#[cfg(feature = "sqlite")]
pub use schema::{migrate_sqlite, migrate_sqlite_with_ledger, open_sqlite_memory};
pub use sink::DbapiAuditSink;

#[cfg(test)]
mod tests {
    use neotales_dbapi::Dialect;
    use time::{Duration, OffsetDateTime};
    use vaelx_audit_core::{AuditOutcome, AuditQuery, AuditRecord};

    use crate::schema::{DEFAULT_AUDIT_TABLE, schema_sql, validate_identifier};
    use crate::sink::{get_by_id_sql, insert_sql, query_sql};

    #[test]
    fn generates_ddl_and_sql_across_all_eight_dialects() {
        let sample = AuditRecord::new("auth.session.issued")
            .with_tenant_id("acme")
            .with_user_id("user-1")
            .with_user_name("wfischer@acme.com")
            .with_node("node-a");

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

            let record = sample.clone();
            let params = [
                neotales_dbapi::Parameter::new(
                    neotales_dbapi::DbType::Text,
                    neotales_dbapi::Value::Text(record.id.to_string()),
                )
                .unwrap(),
                neotales_dbapi::Parameter::new(
                    neotales_dbapi::DbType::I64,
                    neotales_dbapi::Value::I64(1),
                )
                .unwrap(),
                neotales_dbapi::Parameter::new(
                    neotales_dbapi::DbType::Text,
                    neotales_dbapi::Value::Null(neotales_dbapi::DbType::Text),
                )
                .unwrap(),
            ];
            let ins = insert_sql(dialect, DEFAULT_AUDIT_TABLE, &params).expect("insert sql");
            match dialect {
                Dialect::Postgres => assert!(ins.contains("$1") && ins.contains("$3")),
                Dialect::Mssql => {
                    assert!(ins.contains("dbo.vaelx_audit") && ins.contains("@P1"));
                }
                Dialect::ClickHouse => {
                    assert!(
                        ins.contains("{p1:String}")
                            && ins.contains("{p2:Int64}")
                            && ins.contains("{p3:Nullable(String)}")
                    );
                }
                _ => assert!(ins.contains("VALUES (?, ?, ?)")),
            }

            let by_id = get_by_id_sql(dialect, DEFAULT_AUDIT_TABLE, &params[0]).expect("by_id");
            assert!(by_id.contains("WHERE id ="));

            let t0 = OffsetDateTime::now_utc();
            let q = AuditQuery::new()
                .tenant_id("acme")
                .outcome(AuditOutcome::Ok)
                .since(t0 - Duration::hours(1))
                .limit(25)
                .offset(10);
            let (cnt, sel, qparams) =
                query_sql(dialect, DEFAULT_AUDIT_TABLE, &q).expect("query sql");
            assert_eq!(qparams.len(), 3);
            assert!(cnt.contains("COUNT(*)"));
            if dialect == Dialect::Mssql {
                assert!(sel.contains("OFFSET 10 ROWS FETCH NEXT 25 ROWS ONLY"));
            } else {
                assert!(sel.contains("LIMIT 25 OFFSET 10"));
            }
        }

        assert!(validate_identifier("valid_table_2").is_ok());
        assert!(validate_identifier("InvalidCaps").is_err());
        assert!(validate_identifier("bad;drop").is_err());
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod sqlite_tests {
    use std::sync::Arc;
    use std::time::Duration;

    use neotales_dbapi::{Pool, QueryOptions, RowLimit};
    use serde_json::json;
    use time::{Duration as TimeDuration, OffsetDateTime};
    use vaelx_audit::{AuditPipeline, BufferedSinkConfig, HashChainEnricher, verify_hash_chain};
    use vaelx_audit_core::{
        AuditBatchSink, AuditIpMode, AuditOutcome, AuditQuery, AuditQueryStore, AuditRecord,
        AuditSink, OtelContext, PrivacyPolicy, UserNameMode,
    };

    use crate::{
        AuditMigrationSpec, DEFAULT_AUDIT_TABLE, DEFAULT_MIGRATION_LEDGER, DbapiAuditSink,
        migrate_sqlite_with_ledger, open_sqlite_memory,
    };

    #[tokio::test]
    async fn sqlite_sink_persists_queries_and_integrates_with_pipeline() {
        let pool = open_sqlite_memory().await.expect("open sqlite memory");
        let sink = Arc::new(DbapiAuditSink::new(pool));
        let chain = Arc::new(HashChainEnricher::new());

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

        // Drive pipeline with buffered batch writes + hash chain.
        let pipeline = AuditPipeline::builder()
            .with_buffered_sink(
                sink.clone(),
                BufferedSinkConfig {
                    batch_size: 2,
                    flush_interval: Duration::from_millis(20),
                    ..BufferedSinkConfig::default()
                },
            )
            .with_enricher(chain)
            .with_node("auth-02.internal")
            .with_privacy(PrivacyPolicy::new(UserNameMode::Masked, AuditIpMode::Full))
            .build();

        let r1 = AuditRecord::new("rbac.role.assigned")
            .with_timestamp(t0)
            .with_tenant_id("acme")
            .with_user_id("u-002")
            .with_user_name_raw("bob@acme.com")
            .with_dimension("role", json!("org-auditor"));
        let r2 = AuditRecord::new("auth.session.revoked")
            .with_timestamp(t0 + TimeDuration::seconds(5))
            .with_tenant_id("acme")
            .with_user_id("u-002")
            .with_user_name("bob@acme.com");

        pipeline.emit(r1.clone()).await.expect("emit r1");
        pipeline.emit(r2.clone()).await.expect("emit r2");
        pipeline.shutdown().await;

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
        assert!(verify_hash_chain(
            &chained_oldest_first,
            vaelx_audit::GENESIS_CHAIN_HASH
        ));

        let trace_filtered = sink
            .query(&AuditQuery::new().trace_id("4bf92f3577b34da6a3ce929d0e0e4736"))
            .await
            .expect("trace query");
        assert_eq!(trace_filtered.total, 1);
        assert_eq!(trace_filtered.items[0].id, rec_direct.id);

        // Batch write also accepts empty slice cleanly.
        sink.write_batch(&[]).await.expect("empty batch");

        // Mode 1 check: default standalone ledger table was created.
        assert!(sqlite_table_exists(&*pool_handle_for(&sink), DEFAULT_MIGRATION_LEDGER).await);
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
        // Mode 2: Shared application ledger (`custom_app_migrations`).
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

        // Mode 3: Application-managed schema (no audit migration ledger created).
        let cfg_app = neotales_dbapi_sqlite::SqliteConfig::new(":memory:").max_connections(1);
        let pool_app = Arc::new(
            neotales_dbapi_sqlite::SqlitePoolProvider::connect(cfg_app)
                .await
                .expect("connect app"),
        );
        let spec = AuditMigrationSpec::new(neotales_dbapi::Dialect::Sqlite, "custom_audit_log")
            .expect("spec");
        assert_eq!(spec.managed_objects, vec!["custom_audit_log"]);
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
