use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub schema_version: u32,
    pub keywords: KeywordsConfig,
    #[serde(default)]
    pub sensitive_hosts: SensitiveHostsConfig,
    pub paths: PathsConfig,
    #[serde(default)]
    pub scan: ScanConfig,
    #[serde(default)]
    pub http: HttpConfig,
    #[serde(default)]
    pub malware: MalwareConfig,
    #[serde(default)]
    pub report: ReportConfig,
    #[serde(default)]
    pub trufflehog: TrufflehogConfig,
    #[serde(default)]
    pub patterns: PatternsConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TrufflehogConfig {
    /// Run `trufflehog filesystem` for secret detection instead of built-in regex checks (built-in checks are skipped when this is true).
    #[serde(default)]
    pub enabled: bool,
    /// TruffleHog executable name or absolute path (must be on `PATH` if not absolute).
    #[serde(default = "default_trufflehog_binary")]
    pub binary: String,
    #[serde(default = "default_trufflehog_timeout")]
    pub timeout_seconds: u64,
    /// Extra CLI args inserted before scan paths (e.g. `--concurrency=8`).
    #[serde(default)]
    pub extra_args: Vec<String>,
    #[serde(default = "default_true")]
    pub verify_secrets: bool,
    /// Passed to `--results=` (see TruffleHog docs).
    #[serde(default = "default_trufflehog_results")]
    pub results: String,
    /// Comma-separated list passed to `--exclude-detectors=` (e.g. noisy `GoogleGeminiAPIKey` in HTML/docs).
    #[serde(default)]
    pub exclude_detectors: Vec<String>,
    /// Drop TruffleHog findings where `Verified` is false (reduces false positives when verification fails or sample HTML matches `AIza...`).
    #[serde(default)]
    pub skip_unverified: bool,
    /// If any substring matches the **file path** from TruffleHog, drop that finding (does not affect the file walker). E.g. `/Downloads/` or `.htm`.
    #[serde(default)]
    pub exclude_path_substrings: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct KeywordsConfig {
    #[serde(default = "default_true")]
    pub case_insensitive: bool,
    pub terms: Vec<String>,
    /// Environment variable **names** for which policy keywords are not searched in **values**
    /// (typical path mirrors: `CARGO_*`, `PWD`, etc., which repeat filesystem matches).
    #[serde(default = "default_exclude_env_vars_for_keywords")]
    pub exclude_env_vars: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SensitiveHostsConfig {
    #[serde(default)]
    pub ips: Vec<String>,
    #[serde(default)]
    pub hosts: Vec<String>,
    /// CIDR ranges (e.g. `10.0.0.0/8`) — any IPv4 in text inside these ranges is flagged.
    #[serde(default)]
    pub cidrs: Vec<String>,
    /// 12-digit AWS account ids; ARNs containing these accounts are flagged.
    #[serde(default)]
    pub aws_account_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PatternsConfig {
    /// Named regex patterns (org URLs, internal hosts, S3 prefixes, etc.).
    #[serde(default)]
    pub custom: Vec<CustomPatternEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CustomPatternEntry {
    pub name: String,
    pub regex: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PathsConfig {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    /// Add the process current working directory (canonical) to exclusions.
    #[serde(default)]
    pub exclude_cwd: bool,
    /// Add the directory containing the `--config` file (canonical) to exclusions (typical "project root").
    #[serde(default)]
    pub exclude_config_parent: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScanConfig {
    #[serde(default = "default_max_file")]
    pub max_file_size_bytes: u64,
    #[serde(default = "default_binary_sample")]
    pub binary_sample_bytes: usize,
    #[serde(default)]
    pub max_files: usize,
    #[serde(default)]
    pub dlp: DlpConfig,
    #[serde(default)]
    pub exports: ExportScanConfig,
    #[serde(default)]
    pub ssh: SshScanConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DlpConfig {
    #[serde(default = "default_true")]
    pub enable_jwt_detection: bool,
    #[serde(default = "default_true")]
    pub enable_high_entropy_base64: bool,
    #[serde(default = "default_min_b64")]
    pub min_base64_length: usize,
    #[serde(default = "default_entropy_threshold")]
    pub entropy_threshold: f64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExportScanConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_export_min_bytes")]
    pub min_size_bytes: u64,
    #[serde(default = "default_export_extensions")]
    pub extensions: Vec<String>,
    #[serde(default = "default_export_path_substrings")]
    pub path_substrings: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SshScanConfig {
    #[serde(default = "default_true")]
    pub check_world_readable_private_keys: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct HttpConfig {
    pub endpoint: String,
    #[serde(default)]
    pub bearer_token: String,
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u64,
    #[serde(default)]
    pub fail_on_http_error: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MalwareConfig {
    #[serde(default)]
    pub malware_bazaar_api_key: String,
    #[serde(default = "default_max_hash_lookups")]
    pub max_hash_lookups: usize,
    #[serde(default = "default_true")]
    pub enable_heuristics: bool,
    #[serde(default = "default_hash_extensions")]
    pub hash_extensions: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReportConfig {
    pub output_html_path: String,
    #[serde(default = "default_json_path")]
    pub output_json_path: String,
    #[serde(default = "default_true")]
    pub mask_secrets: bool,
    /// Characters to show from the start of a detected secret when using partial preview (default run).
    #[serde(default = "default_secret_preview_edge")]
    pub secret_preview_prefix_chars: usize,
    /// Characters to show from the end of a detected secret when using partial preview.
    #[serde(default = "default_secret_preview_edge")]
    pub secret_preview_suffix_chars: usize,
    #[serde(default = "default_true")]
    pub dedupe_findings: bool,
}

fn default_true() -> bool {
    true
}

fn default_exclude_env_vars_for_keywords() -> Vec<String> {
    vec![
        "CARGO_MANIFEST_DIR".into(),
        "CARGO_MANIFEST_PATH".into(),
        "PWD".into(),
        "OLDPWD".into(),
    ]
}

fn default_max_file() -> u64 {
    5 * 1024 * 1024
}

fn default_binary_sample() -> usize {
    8192
}

fn default_timeout() -> u64 {
    120
}

fn default_max_hash_lookups() -> usize {
    50
}

fn default_hash_extensions() -> Vec<String> {
    vec![
        ".exe".into(),
        ".dll".into(),
        ".sys".into(),
        ".scr".into(),
        ".com".into(),
        ".bat".into(),
        ".cmd".into(),
        ".ps1".into(),
        ".vbs".into(),
        ".js".into(),
        ".jar".into(),
        ".app".into(),
        ".dylib".into(),
        ".so".into(),
    ]
}

fn default_json_path() -> String {
    "./employee-security-audit-report.json".into()
}

fn default_secret_preview_edge() -> usize {
    4
}

fn default_min_b64() -> usize {
    48
}

fn default_entropy_threshold() -> f64 {
    4.2
}

fn default_export_min_bytes() -> u64 {
    10_000_000
}

fn default_export_extensions() -> Vec<String> {
    vec![".csv".into(), ".xlsx".into(), ".sql".into()]
}

fn default_export_path_substrings() -> Vec<String> {
    vec![
        "Downloads".into(),
        "Desktop".into(),
        "Documents".into(),
    ]
}

impl Default for PatternsConfig {
    fn default() -> Self {
        Self { custom: Vec::new() }
    }
}

impl Default for DlpConfig {
    fn default() -> Self {
        Self {
            enable_jwt_detection: true,
            enable_high_entropy_base64: true,
            min_base64_length: default_min_b64(),
            entropy_threshold: default_entropy_threshold(),
        }
    }
}

impl Default for ExportScanConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_size_bytes: default_export_min_bytes(),
            extensions: default_export_extensions(),
            path_substrings: default_export_path_substrings(),
        }
    }
}

impl Default for SshScanConfig {
    fn default() -> Self {
        Self {
            check_world_readable_private_keys: true,
        }
    }
}

fn default_trufflehog_binary() -> String {
    "trufflehog".into()
}

fn default_trufflehog_timeout() -> u64 {
    7200
}

fn default_trufflehog_results() -> String {
    "verified,unverified,unknown".into()
}

impl Default for TrufflehogConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            binary: default_trufflehog_binary(),
            timeout_seconds: default_trufflehog_timeout(),
            extra_args: Vec::new(),
            verify_secrets: true,
            results: default_trufflehog_results(),
            exclude_detectors: Vec::new(),
            skip_unverified: false,
            exclude_path_substrings: Vec::new(),
        }
    }
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_file_size_bytes: default_max_file(),
            binary_sample_bytes: default_binary_sample(),
            max_files: 0,
            dlp: DlpConfig::default(),
            exports: ExportScanConfig::default(),
            ssh: SshScanConfig::default(),
        }
    }
}

impl Default for MalwareConfig {
    fn default() -> Self {
        Self {
            malware_bazaar_api_key: String::new(),
            max_hash_lookups: default_max_hash_lookups(),
            enable_heuristics: true,
            hash_extensions: default_hash_extensions(),
        }
    }
}

impl Default for ReportConfig {
    fn default() -> Self {
        Self {
            output_html_path: "./employee-security-audit-report.html".into(),
            output_json_path: default_json_path(),
            mask_secrets: true,
            secret_preview_prefix_chars: default_secret_preview_edge(),
            secret_preview_suffix_chars: default_secret_preview_edge(),
            dedupe_findings: true,
        }
    }
}

impl Config {
    pub fn load(path: &PathBuf) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("read config {}", path.display()))?;
        let c: Config = toml::from_str(&raw).context("parse config.toml")?;
        Ok(c)
    }

    /// Merged `[paths].exclude` plus optional `exclude_cwd` / `exclude_config_parent` (canonical paths).
    pub fn effective_path_excludes(&self, config_path: Option<&Path>) -> Vec<String> {
        let mut ex = self.paths.exclude.clone();
        if self.paths.exclude_cwd {
            if let Ok(p) = std::env::current_dir().and_then(|d| d.canonicalize()) {
                ex.push(p.to_string_lossy().into_owned());
            }
        }
        if self.paths.exclude_config_parent {
            if let Some(cp) = config_path {
                let base = match cp.parent() {
                    Some(p) if !p.as_os_str().is_empty() => p,
                    _ => Path::new("."),
                };
                if let Ok(p) = base.canonicalize() {
                    ex.push(p.to_string_lossy().into_owned());
                }
            }
        }
        ex
    }
}
