#![forbid(unsafe_code)]
//! Framework-agnostic core audit record types, `OpenTelemetry` correlation,
//! PII-safe redaction helpers, query filters, and extensible sink traits.

pub mod error;
pub mod otel;
pub mod privacy;
pub mod query;
pub mod record;
pub mod sink;

pub use error::AuditError;
pub use otel::{OtelContext, OtelContextProvider};
pub use privacy::{
    AuditIpMode, PrivacyPolicy, UserNameMode, format_ip, format_user_name, redact_email,
    redact_user_name, truncate_ip,
};
pub use query::{AuditPage, AuditQuery, MAX_AUDIT_QUERY_LIMIT};
pub use record::{AuditOutcome, AuditRecord};
#[cfg(feature = "tracing")]
pub use sink::TracingAuditSink;
pub use sink::{
    AuditBatchSink, AuditEnricher, AuditQueryStore, AuditSink, MemoryAuditSink, NoopAuditSink,
    SinkCapabilities, SinkKind,
};

#[cfg(test)]
mod tests {
    use serde_json::json;
    use time::{Duration, OffsetDateTime};

    use super::*;

    #[test]
    fn parses_valid_w3c_traceparent_and_rejects_invalid() {
        let header = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let ctx = OtelContext::from_traceparent(header, Some("congo=t61rcWkgMzE"))
            .expect("valid traceparent")
            .with_span_id("b7ad6b7169203331")
            .with_service_name("vaelspire");

        assert_eq!(
            ctx.trace_id.as_deref(),
            Some("4bf92f3577b34da6a3ce929d0e0e4736")
        );
        assert_eq!(ctx.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert_eq!(ctx.span_id.as_deref(), Some("b7ad6b7169203331"));
        assert_eq!(ctx.trace_flags, Some(1));
        assert_eq!(ctx.trace_state.as_deref(), Some("congo=t61rcWkgMzE"));
        assert_eq!(ctx.service_name.as_deref(), Some("vaelspire"));
        assert_eq!(
            ctx.to_traceparent().as_deref(),
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-b7ad6b7169203331-01")
        );

        assert!(
            OtelContext::from_traceparent(
                "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
                None
            )
            .is_none()
        );
        assert!(
            OtelContext::from_traceparent(
                "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
                None
            )
            .is_none()
        );
        assert!(
            OtelContext::from_traceparent(
                "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                None
            )
            .is_none()
        );
    }

    #[test]
    fn redacts_emails_usernames_and_ips_with_idempotency() {
        assert_eq!(redact_user_name("wfischer@acme.com"), "wf******@acme.com");
        assert_eq!(redact_user_name("wfischer"), "wf******");
        assert_eq!(redact_user_name("alice smith"), "al*** sm***");
        assert_eq!(redact_user_name("bob"), "b**");
        assert_eq!(redact_user_name("a"), "*");

        // Idempotent once already masked.
        let masked = redact_user_name("wfischer@acme.com");
        assert_eq!(redact_user_name(&masked), masked);

        assert_eq!(
            format_user_name(Some("wfischer@acme.com"), UserNameMode::Omit),
            None
        );
        assert_eq!(
            format_user_name(Some("wfischer@acme.com"), UserNameMode::Full).as_deref(),
            Some("wfischer@acme.com")
        );

        assert_eq!(
            format_ip(Some("203.0.113.42"), AuditIpMode::Truncated).as_deref(),
            Some("203.0.113.0/24")
        );
        assert_eq!(
            format_ip(Some("2001:db8:85a3::8a2e:370:7334"), AuditIpMode::Truncated).as_deref(),
            Some("2001:db8:85a3::/48")
        );
        assert_eq!(format_ip(Some("203.0.113.42"), AuditIpMode::None), None);
    }

    #[tokio::test]
    async fn memory_sink_validates_filters_and_paginates() {
        let sink = MemoryAuditSink::new();
        let t0 = OffsetDateTime::now_utc();
        let rec1 = AuditRecord::new("auth.session.issued")
            .with_timestamp(t0)
            .with_tenant_id("acme")
            .with_user_id("user-1")
            .with_user_name("alice@acme.com")
            .with_ip_mode("203.0.113.42", AuditIpMode::Truncated)
            .with_node("auth-node-1")
            .with_otel(
                OtelContext::from_traceparent(
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                    None,
                )
                .unwrap()
                .with_span_id("1111222233334444"),
            )
            .with_metadata("method", json!("passkey"))
            .with_dimension("region", json!("us-east"));
        let rec2 = AuditRecord::new("auth.sign_in.failed")
            .with_outcome(AuditOutcome::Denied)
            .with_timestamp(t0 + Duration::seconds(5))
            .with_tenant_id("acme")
            .with_node("auth-node-2");

        sink.write_batch(&[rec1.clone(), rec2.clone()])
            .await
            .expect("write batch");

        assert_eq!(rec1.user_name.as_deref(), Some("al***@acme.com"));
        assert_eq!(rec1.ip.as_deref(), Some("203.0.113.0/24"));

        let fetched = sink
            .get_by_id(rec1.id)
            .await
            .expect("lookup")
            .expect("found");
        assert_eq!(fetched.name, "auth.session.issued");

        let denied = sink
            .query(
                &AuditQuery::new()
                    .tenant_id("acme")
                    .name_prefix("auth.")
                    .outcome(AuditOutcome::Denied),
            )
            .await
            .expect("query denied");
        assert_eq!(denied.total, 1);
        assert_eq!(denied.items[0].id, rec2.id);

        let all = sink
            .query(&AuditQuery::new().tenant_id("acme").limit(1).offset(1))
            .await
            .expect("paginated");
        assert_eq!(all.total, 2);
        assert_eq!(all.items.len(), 1);
        assert_eq!(all.items[0].id, rec1.id);
    }
}
