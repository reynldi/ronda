use once_cell::sync::Lazy;
use regex::Regex;

static AWS_KEY: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(AKIA[0-9A-Z]{16})").expect("regex")
});
static GITHUB_PAT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{82,}|gho_[a-zA-Z0-9]{36}|ghu_[a-zA-Z0-9]{36}|ghs_[a-zA-Z0-9]{36}|ghr_[a-zA-Z0-9]{36})")
        .expect("regex")
});
static PEM_BLOCK: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(-----BEGIN [A-Z ]+-----)[\s\S]*?(-----END [A-Z ]+-----)").expect("regex")
});

/// Show only the first `prefix` and last `suffix` **characters** (Unicode-safe); middle is summarized.
pub fn partial_reveal(value: &str, prefix: usize, suffix: usize) -> String {
    let chs: Vec<char> = value.chars().collect();
    let n = chs.len();
    if n == 0 {
        return String::new();
    }
    let p = prefix.max(1).min(16);
    let s = suffix.max(1).min(16);
    if n <= p + s {
        return format!("[REDACTED, {n} chars]");
    }
    let pre: String = chs[..p].iter().collect();
    let suf: String = chs[n - s..].iter().collect();
    let hidden = n - p - s;
    format!("{pre}…(+{hidden} chars hidden)…{suf}")
}

/// Full redaction (legacy / `--no-include-secrets`).
pub fn mask_secrets_line_full(input: &str) -> String {
    let mut s = input.to_string();
    s = AWS_KEY.replace_all(&s, "AKIA****************").to_string();
    s = GITHUB_PAT
        .replace_all(&s, "***GITHUB_TOKEN_REDACTED***")
        .to_string();
    s = PEM_BLOCK
        .replace_all(&s, "$1 ... $2 [PEM REDACTED]")
        .to_string();
    if s.len() > 200 {
        s.truncate(200);
        s.push_str("… [truncated]");
    }
    s
}

/// Replace known secret patterns with [partial_reveal] of each match.
pub fn mask_secrets_line_preview(input: &str, prefix: usize, suffix: usize) -> String {
    let mut s = input.to_string();
    s = AWS_KEY
        .replace_all(&s, |caps: &regex::Captures| {
            partial_reveal(caps.get(0).unwrap().as_str(), prefix, suffix)
        })
        .to_string();
    s = GITHUB_PAT
        .replace_all(&s, |caps: &regex::Captures| {
            partial_reveal(caps.get(0).unwrap().as_str(), prefix, suffix)
        })
        .to_string();
    s = PEM_BLOCK.replace_all(&s, "$1 ... $2 [PEM REDACTED]").to_string();
    if s.len() > 400 {
        s.truncate(400);
        s.push_str("… [truncated]");
    }
    s
}

pub fn apply_detail_mask(detail: &str, include_preview: bool, prefix: usize, suffix: usize) -> String {
    if include_preview {
        mask_secrets_line_preview(detail, prefix, suffix)
    } else {
        mask_secrets_line_full(detail)
    }
}

/// Backwards-compatible name: prefer [apply_detail_mask] with explicit preview flag.
pub fn mask_secrets_line(input: &str) -> String {
    mask_secrets_line_full(input)
}

pub fn mask_env_value(name: &str, value: &str) -> String {
    let lower = name.to_lowercase();
    if lower.contains("key")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("credential")
        || lower.contains("auth")
        || lower.contains("private")
    {
        let len = value.len();
        return format!("[REDACTED env value, {len} chars]");
    }
    mask_secrets_line_full(value)
}
