//! Canonical SHA-256 hash chaining for tamper-evident and WORM audit trails.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sha2::{Digest as _, Sha256};
use tokio::sync::Mutex;
use vaelx_audit_core::{AuditError, AuditRecord, AuditSink, SinkCapabilities};

/// 64 lowercase `'0'` hex characters representing the genesis previous-hash anchor.
pub const GENESIS_CHAIN_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Metadata key storing the previous record's SHA-256 chain hash.
pub const META_CHAIN_PREV_HASH: &str = "chain_prev_hash";
/// Metadata key storing the current record's SHA-256 chain hash.
pub const META_CHAIN_HASH: &str = "chain_hash";

const CHAIN_HASH_DOMAIN: &[u8] = b"vaelx-audit/chain-hash/v1\0";

/// Lifecycle state of a serialized [`HashChainSink`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChainState {
    /// Chain is active and anchored at `head_hash` after `appended_count` confirmed writes.
    Active {
        /// Confirmed chain head hash (initially [`GENESIS_CHAIN_HASH`] or explicit seed).
        head_hash: String,
        /// Number of confirmed chained records appended since initialization/reconciliation.
        appended_count: u64,
    },
    /// An in-flight append failed or was cancelled with an unknown persistence outcome.
    ///
    /// Subsequent appends fail closed until an operator inspects the backing store and calls
    /// [`HashChainSink::reconcile`].
    Halted {
        /// Last confirmed head hash before the uncertain write.
        last_confirmed_head: String,
        /// Confirmed count before the uncertain write.
        confirmed_count: u64,
        /// Sanitized reason for halting the chain.
        reason: String,
    },
}

#[derive(Debug)]
struct ChainHead {
    head_hash: String,
    appended_count: u64,
    halted: Option<String>,
}

struct InFlightGuard<'a> {
    head: &'a mut ChainHead,
    armed: bool,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.head.halted = Some(
                "in-flight chained write cancelled with unknown persistence outcome".to_owned(),
            );
        }
    }
}

/// Serialized authoritative hash-chaining wrapper around one [`AuditSink`].
///
/// Records are validated before acquiring the chain lock, hashed deterministically before
/// dispatch, and persisted serially while holding the chain lock. `head_hash` advances **only**
/// after the underlying sink returns `Ok(())`. Known-unapplied errors preserve the previous head;
/// indeterminate errors, timeouts, or in-flight cancellations halt the chain until
/// [`Self::reconcile`] is called from a verified persisted head.
pub struct HashChainSink {
    inner: Arc<dyn AuditSink>,
    state: Mutex<ChainHead>,
    write_timeout: Option<Duration>,
}

impl std::fmt::Debug for HashChainSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HashChainSink")
            .field("sink", &self.inner.name())
            .field("write_timeout", &self.write_timeout)
            .finish_non_exhaustive()
    }
}

impl HashChainSink {
    /// Creates a new hash-chain sink anchored at [`GENESIS_CHAIN_HASH`].
    #[must_use]
    pub fn new(inner: Arc<dyn AuditSink>) -> Self {
        Self {
            inner,
            state: Mutex::new(ChainHead {
                head_hash: GENESIS_CHAIN_HASH.to_owned(),
                appended_count: 0,
                halted: None,
            }),
            write_timeout: Some(Duration::from_secs(30)),
        }
    }

    /// Creates a hash-chain sink resuming from a persisted 64-lowercase-hex `seed_hash`.
    ///
    /// # Errors
    /// Returns [`AuditError::Validation`] if `seed_hash` is not 64 lowercase hexadecimal digits.
    pub fn with_seed_hash(
        inner: Arc<dyn AuditSink>,
        seed_hash: impl Into<String>,
    ) -> Result<Self, AuditError> {
        Self::with_seed_and_count(inner, seed_hash, 0)
    }

    /// Creates a hash-chain sink resuming from a persisted `seed_hash` and `appended_count`.
    ///
    /// # Errors
    /// Returns [`AuditError::Validation`] if `seed_hash` is not 64 lowercase hexadecimal digits.
    pub fn with_seed_and_count(
        inner: Arc<dyn AuditSink>,
        seed_hash: impl Into<String>,
        appended_count: u64,
    ) -> Result<Self, AuditError> {
        let seed = seed_hash.into();
        validate_chain_hash("seed_hash", &seed)?;
        Ok(Self {
            inner,
            state: Mutex::new(ChainHead {
                head_hash: seed,
                appended_count,
                halted: None,
            }),
            write_timeout: Some(Duration::from_secs(30)),
        })
    }

    /// Configures an optional timeout bounding each authoritative sink write.
    ///
    /// # Errors
    /// Returns [`AuditError::Validation`] if `timeout` is `Some(Duration::ZERO)`.
    pub fn with_write_timeout(mut self, timeout: Option<Duration>) -> Result<Self, AuditError> {
        if let Some(duration) = timeout
            && duration.is_zero()
        {
            return Err(AuditError::Validation(
                "hash-chain write_timeout must be greater than zero".to_owned(),
            ));
        }
        self.write_timeout = timeout;
        Ok(self)
    }

    /// Returns a reference to the wrapped authoritative sink.
    #[must_use]
    pub fn inner(&self) -> &Arc<dyn AuditSink> {
        &self.inner
    }

    /// Returns a snapshot of the current [`ChainState`].
    pub async fn state(&self) -> ChainState {
        let guard = self.state.lock().await;
        match &guard.halted {
            Some(reason) => ChainState::Halted {
                last_confirmed_head: guard.head_hash.clone(),
                confirmed_count: guard.appended_count,
                reason: reason.clone(),
            },
            None => ChainState::Active {
                head_hash: guard.head_hash.clone(),
                appended_count: guard.appended_count,
            },
        }
    }

    /// Returns the most recently confirmed chain head hash, or an error if halted.
    ///
    /// # Errors
    /// Returns [`AuditError::UncertainSink`] if the chain is halted pending reconciliation.
    pub async fn head_hash(&self) -> Result<String, AuditError> {
        let guard = self.state.lock().await;
        if let Some(ref reason) = guard.halted {
            return Err(AuditError::uncertain_sink(
                self.inner.name(),
                format!("hash chain halted pending reconciliation: {reason}"),
            ));
        }
        Ok(guard.head_hash.clone())
    }

    /// Resets a halted or active chain to an externally verified persisted head and count.
    ///
    /// # Errors
    /// Returns [`AuditError::Validation`] if `confirmed_head_hash` is not 64 lowercase hex digits.
    pub async fn reconcile(
        &self,
        confirmed_head_hash: impl Into<String>,
        confirmed_count: u64,
    ) -> Result<(), AuditError> {
        let head = confirmed_head_hash.into();
        validate_chain_hash("confirmed_head_hash", &head)?;
        let mut guard = self.state.lock().await;
        guard.head_hash = head;
        guard.appended_count = confirmed_count;
        guard.halted = None;
        Ok(())
    }

    /// Validates, seals with `chain_prev_hash` / `chain_hash`, and persists `record` serially.
    ///
    /// On success, `record.metadata` is updated with the persisted chain fields and the head
    /// advances. On known-unapplied failures, the head remains unchanged. On indeterminate outcomes,
    /// timeouts, or mid-write cancellation, the chain enters [`ChainState::Halted`].
    ///
    /// # Errors
    /// Returns [`AuditError`] if validation fails, the chain is halted, serialization fails, or
    /// the inner sink rejects or fails the write.
    pub async fn append(&self, record: &mut AuditRecord) -> Result<(), AuditError> {
        record.validate()?;

        let mut guard = self.state.lock().await;
        if let Some(ref reason) = guard.halted {
            return Err(AuditError::uncertain_sink(
                self.inner.name(),
                format!("hash chain halted pending reconciliation: {reason}"),
            ));
        }

        let prev = guard.head_hash.clone();
        let next = compute_chain_hash(&prev, record)?;

        let mut candidate = record.clone();
        let Some(map) = candidate.metadata.as_object_mut() else {
            return Err(AuditError::Validation(
                "record metadata must be a JSON object".to_owned(),
            ));
        };
        map.insert(
            META_CHAIN_PREV_HASH.to_owned(),
            serde_json::Value::String(prev),
        );
        map.insert(
            META_CHAIN_HASH.to_owned(),
            serde_json::Value::String(next.clone()),
        );
        candidate.validate()?;

        let mut inflight = InFlightGuard {
            head: &mut guard,
            armed: true,
        };

        let write_result = match self.write_timeout {
            Some(timeout) => {
                if let Ok(res) = tokio::time::timeout(timeout, self.inner.write(&candidate)).await {
                    res
                } else {
                    inflight.armed = false;
                    let msg = format!("authoritative sink write timed out after {timeout:?}");
                    inflight.head.halted = Some(msg.clone());
                    return Err(AuditError::uncertain_sink(self.inner.name(), msg));
                }
            }
            None => self.inner.write(&candidate).await,
        };
        inflight.armed = false;

        match write_result {
            Ok(()) => {
                inflight.head.head_hash = next;
                inflight.head.appended_count = inflight.head.appended_count.saturating_add(1);
                *record = candidate;
                Ok(())
            }
            Err(err) => {
                if err.is_outcome_unknown() {
                    inflight.head.halted = Some(err.to_string());
                }
                Err(err)
            }
        }
    }
}

#[async_trait]
impl AuditSink for HashChainSink {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn capabilities(&self) -> SinkCapabilities {
        self.inner.capabilities().with_batch(false)
    }

    async fn write(&self, record: &AuditRecord) -> Result<(), AuditError> {
        let mut owned = record.clone();
        self.append(&mut owned).await
    }
}

/// Returns `true` when `value` is a 64-character lowercase hexadecimal SHA-256 digest.
#[must_use]
pub fn is_valid_chain_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_chain_hash(label: &str, value: &str) -> Result<(), AuditError> {
    if !is_valid_chain_hash(value) {
        return Err(AuditError::Validation(format!(
            "{label} must be 64 lowercase hexadecimal characters"
        )));
    }
    Ok(())
}

/// Computes the deterministic, versioned SHA-256 digest linking `prev_hash` and `record`.
///
/// Recursively sorts all JSON object keys (`Value::sort_all_objects`) so the hash is identical
/// regardless of whether `serde_json/preserve_order` is enabled in a consumer build, strips
/// `chain_prev_hash` / `chain_hash` from `record.metadata` before hashing, and hashes a
/// domain-separated `vaelx-audit/chain-hash/v1` payload.
///
/// # Errors
/// Returns [`AuditError::Validation`] if `prev_hash` is not 64 lowercase hex characters, if
/// `record.metadata` or `record.dimensions` are not JSON objects, or if `record.timestamp`
/// falls outside signed 64-bit Unix nanoseconds. Returns [`AuditError::Serialization`] if
/// canonical JSON encoding fails.
pub fn compute_chain_hash(prev_hash: &str, record: &AuditRecord) -> Result<String, AuditError> {
    validate_chain_hash("prev_hash", prev_hash)?;
    if !record.metadata.is_object() {
        return Err(AuditError::Validation(
            "record metadata must be a JSON object".to_owned(),
        ));
    }
    if !record.dimensions.is_object() {
        return Err(AuditError::Validation(
            "record dimensions must be a JSON object".to_owned(),
        ));
    }
    let ts_nanos = i64::try_from(record.timestamp.unix_timestamp_nanos()).map_err(|_| {
        AuditError::Validation(
            "record timestamp is outside the 64-bit Unix nanosecond range".to_owned(),
        )
    })?;

    let mut sanitized_meta = record.metadata.clone();
    if let Some(map) = sanitized_meta.as_object_mut() {
        map.remove(META_CHAIN_PREV_HASH);
        map.remove(META_CHAIN_HASH);
    }

    let mut canonical = serde_json::json!({
        "prev_hash": prev_hash,
        "id": record.id.to_string(),
        "name": record.name,
        "outcome": record.outcome.as_str(),
        "timestamp": ts_nanos.to_string(),
        "tenant_id": record.tenant_id,
        "user_id": record.user_id,
        "user_name": record.user_name,
        "ip": record.ip,
        "user_agent": record.user_agent,
        "node": record.node,
        "otel": record.otel,
        "metadata": sanitized_meta,
        "dimensions": record.dimensions,
    });
    canonical.sort_all_objects();

    let encoded = serde_json::to_vec(&canonical)?;
    let mut hasher = Sha256::new();
    hasher.update(CHAIN_HASH_DOMAIN);
    hasher.update(&encoded);
    Ok(hex::encode(hasher.finalize()))
}

/// Verifies an ordered slice of chained records starting from `initial_prev_hash` and returns
/// the resulting terminal chain head hash.
///
/// Returns `initial_prev_hash` when `records` is empty; prefer [`verify_hash_chain_with_head`]
/// when verifying against an externally trusted terminal head and count to detect tail truncation.
///
/// # Errors
/// Returns [`AuditError::Validation`] if `initial_prev_hash` is malformed or any link breaks,
/// or [`AuditError::Serialization`] if canonical encoding fails.
pub fn verify_hash_chain_head(
    records: &[AuditRecord],
    initial_prev_hash: &str,
) -> Result<String, AuditError> {
    validate_chain_hash("initial_prev_hash", initial_prev_hash)?;
    let mut expected_prev = initial_prev_hash.to_owned();
    for (idx, record) in records.iter().enumerate() {
        let Some(prev) = record
            .metadata
            .get(META_CHAIN_PREV_HASH)
            .and_then(serde_json::Value::as_str)
        else {
            return Err(AuditError::Validation(format!(
                "record at index {idx} is missing string {META_CHAIN_PREV_HASH}"
            )));
        };
        let Some(hash) = record
            .metadata
            .get(META_CHAIN_HASH)
            .and_then(serde_json::Value::as_str)
        else {
            return Err(AuditError::Validation(format!(
                "record at index {idx} is missing string {META_CHAIN_HASH}"
            )));
        };
        validate_chain_hash(META_CHAIN_PREV_HASH, prev)?;
        validate_chain_hash(META_CHAIN_HASH, hash)?;
        if prev != expected_prev {
            return Err(AuditError::Validation(format!(
                "hash chain discontinuity at index {idx}: expected prev {expected_prev}, found {prev}"
            )));
        }
        let recomputed = compute_chain_hash(prev, record)?;
        if hash != recomputed {
            return Err(AuditError::Validation(format!(
                "hash chain digest mismatch at index {idx}"
            )));
        }
        hash.clone_into(&mut expected_prev);
    }
    Ok(expected_prev)
}

/// Verifies an ordered slice of chained records against both `initial_prev_hash` and an
/// externally trusted `expected_head_hash` and `expected_count`.
///
/// # Errors
/// Returns [`AuditError::Validation`] if counts differ, hashes are malformed, any link fails, or
/// the terminal head hash does not match `expected_head_hash`.
pub fn verify_hash_chain_with_head(
    records: &[AuditRecord],
    initial_prev_hash: &str,
    expected_head_hash: &str,
    expected_count: usize,
) -> Result<(), AuditError> {
    validate_chain_hash("expected_head_hash", expected_head_hash)?;
    if records.len() != expected_count {
        return Err(AuditError::Validation(format!(
            "hash chain length mismatch: expected {expected_count} record(s), found {}",
            records.len()
        )));
    }
    let terminal = verify_hash_chain_head(records, initial_prev_hash)?;
    if terminal != expected_head_hash {
        return Err(AuditError::Validation(format!(
            "hash chain terminal head mismatch: expected {expected_head_hash}, found {terminal}"
        )));
    }
    Ok(())
}

/// Verifies an ordered slice of records produced by [`HashChainSink`] against `initial_prev_hash`.
///
/// Note: checking only a slice prefix cannot detect tail truncation on its own; use
/// [`verify_hash_chain_with_head`] when you have a trusted terminal head hash and record count.
#[must_use]
pub fn verify_hash_chain(records: &[AuditRecord], initial_prev_hash: &str) -> bool {
    verify_hash_chain_head(records, initial_prev_hash).is_ok()
}
