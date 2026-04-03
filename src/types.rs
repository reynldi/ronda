use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum CompromisedType {
    EnvFileSensitiveHost,
    AwsAccessKeyMaterial,
    GcpServiceAccountKey,
    SqlFilePresent,
    GithubPersonalAccessToken,
    EnvironmentVariableSecret,
    /// Policy keyword match in process environment (name/value masked in report).
    KeywordInEnvironment,
    /// Policy IP/hostname match in an environment variable value.
    SensitiveHostInEnvironment,
    MalwareKnownBadHash,
    MalwareHeuristicSuspicious,
    SensitivePatternGeneric,
    /// Credential or secret reported by [TruffleHog](https://github.com/trufflesecurity/trufflehog) filesystem scan (detector name in detail).
    TrufflehogCredential,
    /// IPv4/IPv6 address fell inside a configured `sensitive_hosts.cidrs` range.
    PolicyCidrMatch,
    /// Matched a `[[patterns.custom]]` regex from config.
    PolicyCustomPattern,
    /// JWT-shaped bearer token (three base64url segments).
    JwtLikePattern,
    /// Long high-entropy base64-like run (possible embedded secret).
    HighEntropyToken,
    /// Large `.csv` / `.xlsx` / `.sql` (etc.) under user export paths (Downloads/Desktop).
    LargeSensitiveExport,
    /// SSH private key file readable by group/other (Unix).
    SshPrivateKeyInsecurePermissions,
    /// AWS ARN contains a configured sensitive 12-digit account id.
    AwsAccountIdInArn,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FindingSource {
    #[default]
    Filesystem,
    Environment,
    Trufflehog,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    #[default]
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    #[default]
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub filename: String,
    pub filepath: String,
    pub contains_keyword: bool,
    pub keywords_matched: Vec<String>,
    pub compromised_type: CompromisedType,
    /// Masked detail for reports and API.
    pub detail_masked: String,
    /// Reserved; reports use partial previews in `detail_masked` by default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail_full: Option<String>,
    pub line_hint: Option<u32>,
    #[serde(default)]
    pub source: FindingSource,
    #[serde(default)]
    pub severity: Severity,
    #[serde(default)]
    pub confidence: Confidence,
    /// Only set for TruffleHog rows (API verification result).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trufflehog_verified: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SoftwareEntry {
    pub name: String,
    pub version: Option<String>,
    pub publisher: Option<String>,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuditSummary {
    pub total_findings: usize,
    pub dedupe_removed: usize,
    pub by_compromised_type: HashMap<String, usize>,
    pub by_severity: HashMap<String, usize>,
    pub by_source: HashMap<String, usize>,
    pub trufflehog_verified_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuditReport {
    pub schema_version: u32,
    pub hostname: String,
    pub os: String,
    pub scan_started_at: chrono::DateTime<chrono::Utc>,
    pub scan_finished_at: chrono::DateTime<chrono::Utc>,
    pub duration_ms: u64,
    pub masked: bool,
    pub findings: Vec<Finding>,
    pub software: Vec<SoftwareEntry>,
    pub environment_scan: EnvironmentScanSummary,
    #[serde(default)]
    pub summary: AuditSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EnvironmentScanSummary {
    pub vars_scanned: usize,
    pub keyword_hits_in_env: Vec<EnvKeywordHit>,
    pub sensitive_host_hits_in_env: Vec<EnvHostHit>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvKeywordHit {
    /// Environment variable name (names are not treated as secret; values are never stored here).
    pub var_name: String,
    pub keywords_matched: Vec<String>,
    /// Character length of the variable's value when scanned.
    pub value_length_chars: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvHostHit {
    pub var_name: String,
    pub matched_target: String,
}
