//! Canonical SHA-256 hash chaining for tamper-evident and WORM audit trails.

use std::sync::Mutex;

use sha2::{Digest as _, Sha256};
use vaelx_audit_core::{AuditEnricher, AuditRecord};

/// 64 lowercase `'0'` hex characters representing the genesis previous-hash anchor.
pub const GENESIS_CHAIN_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Metadata key storing the previous record's SHA-256 chain hash.
pub const META_CHAIN_PREV_HASH: &str = "chain_prev_hash";
/// Metadata key storing the current record's SHA-256 chain hash.
pub const META_CHAIN_HASH: &str = "chain_hash";

/// Stateful [`AuditEnricher`] linking consecutive [`AuditRecord`]s via SHA-256 hashes.
///
/// Attaches `chain_prev_hash` and `chain_hash` strings inside `record.metadata` so any WORM archive,
/// database table, or search index can independently verify append-only continuity.
#[derive(Debug)]
pub struct HashChainEnricher {
    prev_hash: Mutex<String>,
}

impl Default for HashChainEnricher {
    fn default() -> Self {
        Self::new()
    }
}

impl HashChainEnricher {
    /// Creates a new hash-chain enricher anchored at [`GENESIS_CHAIN_HASH`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            prev_hash: Mutex::new(GENESIS_CHAIN_HASH.to_owned()),
        }
    }

    /// Creates a hash-chain enricher resuming from a persisted `prev_hash`.
    #[must_use]
    pub fn with_seed_hash(seed_hash: impl Into<String>) -> Self {
        Self {
            prev_hash: Mutex::new(seed_hash.into()),
        }
    }

    /// Returns the most recently emitted chain hash.
    #[must_use]
    pub fn head_hash(&self) -> String {
        self.prev_hash
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl AuditEnricher for HashChainEnricher {
    fn enrich(&self, record: &mut AuditRecord) {
        let mut guard = self
            .prev_hash
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prev = guard.clone();
        let next = compute_chain_hash(&prev, record);
        if !record.metadata.is_object() {
            record.metadata = serde_json::json!({});
        }
        if let Some(map) = record.metadata.as_object_mut() {
            map.insert(
                META_CHAIN_PREV_HASH.to_owned(),
                serde_json::Value::String(prev),
            );
            map.insert(
                META_CHAIN_HASH.to_owned(),
                serde_json::Value::String(next.clone()),
            );
        }
        *guard = next;
    }
}

/// Computes the deterministic SHA-256 digest linking `prev_hash` and `record`.
///
/// Ignores `chain_prev_hash` and `chain_hash` keys inside `record.metadata` when hashing so
/// verification yields the exact same digest after persistence round-trips.
#[must_use]
pub fn compute_chain_hash(prev_hash: &str, record: &AuditRecord) -> String {
    let mut sanitized_meta = record.metadata.clone();
    if let Some(map) = sanitized_meta.as_object_mut() {
        map.remove(META_CHAIN_PREV_HASH);
        map.remove(META_CHAIN_HASH);
    }
    let canonical = serde_json::json!({
        "prev_hash": prev_hash,
        "id": record.id.to_string(),
        "name": record.name,
        "outcome": record.outcome.as_str(),
        "timestamp": record.timestamp.unix_timestamp_nanos().to_string(),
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
    let encoded = serde_json::to_vec(&canonical).unwrap_or_default();
    let digest = Sha256::digest(&encoded);
    hex::encode(digest)
}

/// Verifies an ordered slice of records produced by [`HashChainEnricher`] against `initial_prev_hash`.
#[must_use]
pub fn verify_hash_chain(records: &[AuditRecord], initial_prev_hash: &str) -> bool {
    let mut expected_prev = initial_prev_hash.to_owned();
    for record in records {
        let Some(prev) = record
            .metadata
            .get(META_CHAIN_PREV_HASH)
            .and_then(serde_json::Value::as_str)
        else {
            return false;
        };
        let Some(hash) = record
            .metadata
            .get(META_CHAIN_HASH)
            .and_then(serde_json::Value::as_str)
        else {
            return false;
        };
        if prev != expected_prev {
            return false;
        }
        let recomputed = compute_chain_hash(prev, record);
        if hash != recomputed {
            return false;
        }
        hash.clone_into(&mut expected_prev);
    }
    true
}
