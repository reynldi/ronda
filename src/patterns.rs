use once_cell::sync::Lazy;
use regex::Regex;

pub static RE_AKIA: Lazy<Regex> = Lazy::new(|| Regex::new(r"AKIA[0-9A-Z]{16}").expect("re"));
pub static RE_GCP_SA_JSON: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#""type"\s*:\s*"service_account""#).expect("re")
});
pub static RE_GITHUB_PAT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{82,}|gho_[a-zA-Z0-9]{36}|ghu_[a-zA-Z0-9]{36}|ghs_[a-zA-Z0-9]{36}|ghr_[a-zA-Z0-9]{36})",
    )
    .expect("re")
});

/// IPv4 rough pattern for cross-check with config IPs.
pub static RE_IPV4: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b").expect("re"));

pub fn keyword_hits(text: &str, terms: &[String], case_insensitive: bool) -> Vec<String> {
    let mut out = Vec::new();
    for t in terms {
        let hit = if case_insensitive {
            text.to_lowercase().contains(&t.to_lowercase())
        } else {
            text.contains(t.as_str())
        };
        if hit {
            out.push(t.clone());
        }
    }
    out.sort();
    out.dedup();
    out
}

pub fn matches_sensitive_ip_or_host(
    text: &str,
    ips: &[String],
    hosts: &[String],
) -> Vec<String> {
    let lower = text.to_lowercase();
    let mut hits = Vec::new();
    for ip in ips {
        if ip.is_empty() {
            continue;
        }
        if text.contains(ip) {
            hits.push(format!("ip:{ip}"));
        }
    }
    for h in hosts {
        if h.is_empty() {
            continue;
        }
        if lower.contains(&h.to_lowercase()) {
            hits.push(format!("host:{h}"));
        }
    }
    hits.sort();
    hits.dedup();
    hits
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c == 0 {
            continue;
        }
        let p = c as f64 / len;
        entropy -= p * p.log2();
    }
    entropy
}
