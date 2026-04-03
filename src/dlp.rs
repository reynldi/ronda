//! Light DLP-style heuristics: JWT shape, high-entropy base64-like runs.

use once_cell::sync::Lazy;
use regex::Regex;

static RE_JWT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+").expect("re")
});

/// Rough base64 / base64url token (no newlines), length >= min in config.
static RE_B64_RUN: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"[A-Za-z0-9+/=_-]{48,}").expect("re")
});

pub fn contains_jwt_like(text: &str) -> bool {
    RE_JWT.is_match(text)
}

pub fn high_entropy_base64_runs(
    text: &str,
    min_len: usize,
    entropy_threshold: f64,
) -> Vec<String> {
    let mut out = Vec::new();
    for m in RE_B64_RUN.find_iter(text) {
        let s = m.as_str();
        if s.len() < min_len {
            continue;
        }
        let e = crate::patterns::shannon_entropy(s.as_bytes());
        if e >= entropy_threshold {
            out.push(format!("len={} entropy={e:.2}", s.len()));
        }
    }
    out
}
