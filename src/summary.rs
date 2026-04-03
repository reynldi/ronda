use crate::types::{AuditSummary, Confidence, Finding, FindingSource, Severity};
use std::collections::HashMap;

pub fn build_audit_summary(findings: &[Finding], dedupe_removed: usize) -> AuditSummary {
    let mut by_compromised_type: HashMap<String, usize> = HashMap::new();
    let mut by_severity: HashMap<String, usize> = HashMap::new();
    let mut by_source: HashMap<String, usize> = HashMap::new();
    let mut trufflehog_verified_count = 0usize;

    for f in findings {
        let ct = serde_json::to_string(&f.compromised_type).unwrap_or_else(|_| "\"unknown\"".into());
        *by_compromised_type.entry(ct).or_insert(0) += 1;
        let sev = serde_json::to_string(&f.severity).unwrap_or_else(|_| "\"medium\"".into());
        *by_severity.entry(sev).or_insert(0) += 1;
        let src = serde_json::to_string(&f.source).unwrap_or_else(|_| "\"filesystem\"".into());
        *by_source.entry(src).or_insert(0) += 1;
        if f.trufflehog_verified == Some(true) {
            trufflehog_verified_count += 1;
        }
    }

    AuditSummary {
        total_findings: findings.len(),
        dedupe_removed,
        by_compromised_type,
        by_severity,
        by_source,
        trufflehog_verified_count,
    }
}

pub fn default_severity_for_type(
    t: &crate::types::CompromisedType,
    source: &FindingSource,
) -> Severity {
    use crate::types::CompromisedType::*;
    match t {
        MalwareKnownBadHash | SshPrivateKeyInsecurePermissions | AwsAccessKeyMaterial => Severity::High,
        TrufflehogCredential | GcpServiceAccountKey | GithubPersonalAccessToken | JwtLikePattern => {
            Severity::Medium
        }
        LargeSensitiveExport | PolicyCidrMatch | PolicyCustomPattern | EnvFileSensitiveHost => {
            Severity::Medium
        }
        HighEntropyToken | SensitivePatternGeneric => Severity::Low,
        _ if matches!(source, FindingSource::Environment) => Severity::Low,
        _ => Severity::Medium,
    }
}

pub fn default_confidence_for_type(
    t: &crate::types::CompromisedType,
    source: &FindingSource,
) -> Confidence {
    use crate::types::CompromisedType::*;
    match (t, source) {
        (TrufflehogCredential, FindingSource::Trufflehog) => Confidence::Medium,
        (_, FindingSource::Trufflehog) => Confidence::Medium,
        (HighEntropyToken, _) => Confidence::Low,
        (JwtLikePattern, _) => Confidence::Low,
        _ => Confidence::Medium,
    }
}
