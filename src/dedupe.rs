use crate::types::Finding;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

/// Remove duplicate findings (same path, type, and stable hash of masked detail).
pub fn dedupe_findings(findings: Vec<Finding>) -> (Vec<Finding>, usize) {
    let n_in = findings.len();
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for f in findings {
        let mut h = Sha256::new();
        h.update(f.filepath.as_bytes());
        h.update(serde_json::to_string(&f.compromised_type).unwrap_or_default().as_bytes());
        h.update(f.detail_masked.as_bytes());
        let key = format!("{:x}", h.finalize());
        if seen.insert(key) {
            out.push(f);
        }
    }
    let removed = n_in.saturating_sub(out.len());
    (out, removed)
}
