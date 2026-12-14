#![forbid(unsafe_code)]
//! Framework-agnostic core audit record types, `OpenTelemetry` correlation,
//! PII-safe redaction helpers, query filters, and extensible sink traits.

pub mod error;
pub mod otel;
pub mod privacy;
pub mod query;
pub mod record;
pub mod sink;

pub use error::{AuditError, SinkErrorKind};
pub use otel::{
    MAX_SERVICE_NAME_BYTES, MAX_TRACE_STATE_BYTES, OtelContext, OtelContextProvider,
    is_valid_span_id, is_valid_trace_id,
};
pub use privacy::{
    AuditIpMode, PrivacyPolicy, UserNameMode, format_ip, format_user_name, redact_email,
    redact_user_name, truncate_ip,
};
pub use query::{AuditPage, AuditQuery, MAX_AUDIT_QUERY_LIMIT};
pub use record::{
    AuditOutcome, AuditRecord, MAX_AUDIT_DIMENSIONS_JSON_BYTES, MAX_AUDIT_IP_BYTES,
    MAX_AUDIT_METADATA_JSON_BYTES, MAX_AUDIT_NAME_BYTES, MAX_AUDIT_NODE_BYTES,
    MAX_AUDIT_RECORD_ENCODED_BYTES, MAX_AUDIT_TENANT_ID_BYTES, MAX_AUDIT_USER_AGENT_BYTES,
    MAX_AUDIT_USER_ID_BYTES, MAX_AUDIT_USER_NAME_BYTES,
};
#[cfg(feature = "tracing")]
pub use sink::TracingAuditSink;
pub use sink::{
    AuditBatchSink, AuditEnricher, AuditQueryStore, AuditSink, MemoryAuditSink, NoopAuditSink,
    SinkCapabilities, SinkKind,
};

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use serde_json::json;
    use time::{Date, Duration, Month, OffsetDateTime, PrimitiveDateTime, Time};

    use super::*;

    #[test]
    fn parses_valid_w3c_traceparent_and_rejects_invalid_and_zero_ids() {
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
        assert!(ctx.validate().is_ok());

        // Zero and malformed span IDs never produce a traceparent and fail validation.
        let zero_span = ctx.clone().with_span_id("0000000000000000");
        assert!(zero_span.to_traceparent().is_none());
        assert!(matches!(
            zero_span.validate(),
            Err(AuditError::Validation(_))
        ));

        let bad_span = ctx.clone().with_span_id("not-hex");
        assert!(bad_span.to_traceparent().is_none());
        assert!(matches!(
            bad_span.validate(),
            Err(AuditError::Validation(_))
        ));

        let bad_parent = ctx.clone().with_parent_span_id("0000000000000000");
        assert!(matches!(
            bad_parent.validate(),
            Err(AuditError::Validation(_))
        ));

        let bad_trace = ctx.with_trace_id("00000000000000000000000000000000");
        assert!(bad_trace.to_traceparent().is_none());
        assert!(matches!(
            bad_trace.validate(),
            Err(AuditError::Validation(_))
        ));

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
    fn redacts_emails_usernames_and_ips_with_strict_idempotency() {
        assert_eq!(redact_user_name("wfischer@acme.com"), "wf******@acme.com");
        assert_eq!(redact_user_name("wfischer"), "wf******");
        assert_eq!(redact_user_name("alice smith"), "al*** sm***");
        assert_eq!(redact_user_name("bob"), "b**");
        assert_eq!(redact_user_name("a"), "*");

        // Raw `*` inside usernames/passwords must still mask by character count.
        assert_eq!(redact_user_name("alice*secret"), "al**********");
        assert_eq!(redact_user_name("*secret*"), "*s******");
        assert_eq!(redact_user_name("a*b"), "a**");
        assert_eq!(
            redact_user_name("alice*secret@acme.com"),
            "al**********@acme.com"
        );

        // Unicode character-count masking never panics on multi-byte boundaries.
        assert_eq!(redact_user_name("é"), "*");
        assert_eq!(redact_user_name("åäö"), "å**");
        assert_eq!(redact_user_name("üsername"), "üs******");

        // Ambiguous or multi-@ email inputs return "[redacted]" rather than leaking tails.
        assert_eq!(redact_email("alice@secret@acme.com"), "[redacted]");
        assert_eq!(redact_user_name("alice@secret@acme.com"), "[redacted]");
        assert_eq!(redact_email("alice@"), "[redacted]");
        assert_eq!(redact_email("@acme.com"), "[redacted]");
        assert_eq!(redact_email("alice smith@acme.com"), "[redacted]");
        assert_eq!(redact_email("alice@acme.com/secret"), "[redacted]");
        assert_eq!(redact_email("p@ssw0rd!"), "[redacted]");
        assert_eq!(redact_user_name("[redacted]"), "[redacted]");

        // Idempotent once already masked.
        for sample in [
            "wfischer@acme.com",
            "alice*secret",
            "alice smith",
            "alice@secret@acme.com",
            "åäö",
            "a",
        ] {
            let masked = redact_user_name(sample);
            assert_eq!(redact_user_name(&masked), masked, "sample={sample}");
        }

        assert_eq!(
            format_user_name(Some("wfischer@acme.com"), UserNameMode::Omit),
            None
        );
        assert_eq!(
            format_user_name(Some("wfischer@acme.com"), UserNameMode::Full).as_deref(),
            Some("wfischer@acme.com")
        );

        // IP truncation is idempotent ONLY for canonical /24 and /48 networks.
        let v4 = truncate_ip("203.0.113.42");
        assert_eq!(v4, "203.0.113.0/24");
        assert_eq!(truncate_ip(&v4), "203.0.113.0/24");

        let v6 = truncate_ip("2001:db8:85a3::8a2e:370:7334");
        assert_eq!(v6, "2001:db8:85a3::/48");
        assert_eq!(truncate_ip(&v6), "2001:db8:85a3::/48");
        assert_eq!(
            truncate_ip("2001:0db8:85a3:0:0:0:0:0/48"),
            "2001:db8:85a3::/48"
        );

        // Arbitrary CIDRs are redacted rather than passed through.
        assert_eq!(truncate_ip("203.0.113.42/24"), "[redacted]");
        assert_eq!(truncate_ip("203.0.113.0/16"), "[redacted]");
        assert_eq!(truncate_ip("2001:db8:85a3:1::/48"), "[redacted]");
        assert_eq!(truncate_ip("2001:db8:85a3::/64"), "[redacted]");
        assert_eq!(format_ip(Some("203.0.113.42"), AuditIpMode::None), None);
    }

    #[test]
    fn record_and_query_validation_enforce_bounds_nul_and_nanosecond_range() {
        let base = AuditRecord::new("auth.ok");
        assert!(base.validate().is_ok());

        // Padded 257-byte name must fail even though trimmed is <= 256.
        let padded_name = AuditRecord::new(format!("   {}", "a".repeat(254)));
        assert!(matches!(
            padded_name.validate(),
            Err(AuditError::Validation(_))
        ));

        // NUL bytes in fields and JSON fail.
        let nul_tenant = AuditRecord::new("auth.ok").with_tenant_id("ac\0me");
        assert!(matches!(
            nul_tenant.validate(),
            Err(AuditError::Validation(_))
        ));
        let nul_meta = AuditRecord::new("auth.ok").with_metadata("k\0", json!("v"));
        assert!(matches!(
            nul_meta.validate(),
            Err(AuditError::Validation(_))
        ));

        // Column-aligned length bounds.
        assert!(
            AuditRecord::new("auth.ok")
                .with_tenant_id("t".repeat(129))
                .validate()
                .is_err()
        );
        assert!(
            AuditRecord::new("auth.ok")
                .with_user_id("u".repeat(129))
                .validate()
                .is_err()
        );
        assert!(
            AuditRecord::new("auth.ok")
                .with_user_name_raw("u".repeat(321))
                .validate()
                .is_err()
        );
        assert!(
            AuditRecord::new("auth.ok")
                .with_user_agent("a".repeat(MAX_AUDIT_USER_AGENT_BYTES + 1))
                .validate()
                .is_err()
        );

        // Timestamp out-of-range (pre-1678 and post-2262) must fail instead of clamping.
        let pre_1678 = PrimitiveDateTime::new(
            Date::from_calendar_date(1677, Month::January, 1).unwrap(),
            Time::MIDNIGHT,
        )
        .assume_utc();
        let post_2262 = PrimitiveDateTime::new(
            Date::from_calendar_date(2263, Month::January, 1).unwrap(),
            Time::MIDNIGHT,
        )
        .assume_utc();
        assert!(
            AuditRecord::new("auth.ok")
                .with_timestamp(pre_1678)
                .validate()
                .is_err()
        );
        assert!(
            AuditRecord::new("auth.ok")
                .with_timestamp(post_2262)
                .validate()
                .is_err()
        );

        // Non-object metadata / dimensions rejected.
        assert!(
            AuditRecord::new("auth.ok")
                .with_metadata_object(json!("scalar"))
                .validate()
                .is_err()
        );
        assert!(
            AuditRecord::new("auth.ok")
                .with_dimensions_object(json!([1, 2]))
                .validate()
                .is_err()
        );

        // Oversized metadata rejected.
        assert!(
            AuditRecord::new("auth.ok")
                .with_metadata("blob", json!("x".repeat(MAX_AUDIT_METADATA_JSON_BYTES)))
                .validate()
                .is_err()
        );

        // Query validation: offset > i64::MAX, nanosecond overflow, NUL bytes.
        assert!(
            AuditQuery::new()
                .offset((i64::MAX as u64) + 1)
                .validate()
                .is_err()
        );
        assert!(AuditQuery::new().since(pre_1678).validate().is_err());
        assert!(AuditQuery::new().until(post_2262).validate().is_err());
        assert!(AuditQuery::new().tenant_id("a\0b").validate().is_err());
    }

    struct PartialFailSink {
        calls: AtomicUsize,
    }

    #[async_trait]
    impl AuditSink for PartialFailSink {
        fn name(&self) -> &'static str {
            "partial-fail"
        }

        fn capabilities(&self) -> SinkCapabilities {
            SinkCapabilities::new(SinkKind::Custom).with_batch(true)
        }

        async fn write(&self, _record: &AuditRecord) -> Result<(), AuditError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 1 {
                return Err(AuditError::sink("partial-fail", "row 2 constraint"));
            }
            Ok(())
        }
    }

    #[async_trait]
    impl AuditBatchSink for PartialFailSink {}

    #[tokio::test]
    async fn default_batch_impl_reports_partial_persistence() {
        let sink = PartialFailSink {
            calls: AtomicUsize::new(0),
        };
        let recs = [
            AuditRecord::new("e1"),
            AuditRecord::new("e2"),
            AuditRecord::new("e3"),
        ];
        let err = sink
            .write_batch(&recs)
            .await
            .expect_err("row 2 must fail batch");
        assert!(matches!(
            err,
            AuditError::BatchPartial {
                persisted: 1,
                failed_index: 1,
                ..
            }
        ));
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
