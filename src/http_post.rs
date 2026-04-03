//! HTTP receiver contract (implement the server to match):
//!
//! - **Method / URL:** `POST` to `[http].endpoint` from `config.toml`.
//! - **Headers:** `Content-Type: application/json`. Optional: `Authorization: Bearer <token>` when `[http].bearer_token` is set.
//! - **Body:** JSON serialization of [`crate::types::AuditReport`] with `detail_full` always cleared on every finding.
//! - **Schema fields (top level):** `schema_version`, `hostname`, `os`, `scan_started_at`, `scan_finished_at`,
//!   `duration_ms`, `masked`, `findings`, `software`, `environment_scan`.
//! - **Finding:** `filename`, `filepath`, `contains_keyword`, `keywords_matched`, `compromised_type` (snake_case enum,
//!   includes `trufflehog_credential` for generic TruffleHog detectors),
//!   `detail_masked` (partial secret preview by default; full redaction with `--no-include-secrets`), `line_hint` (optional).
//!   `detail_full` is not populated.
//! - **Response:** `2xx` indicates success; any other status is treated as failure (when `fail_on_http_error` is set, the process exits non-zero).

use crate::config::HttpConfig;
use crate::types::AuditReport;
use anyhow::{Context, Result};

/// POST masked JSON (strips `detail_full` fields in serialized findings).
pub fn post_report(http: &HttpConfig, report: &AuditReport) -> Result<()> {
    if http.endpoint.trim().is_empty() {
        return Ok(());
    }

    let mut sanitized = report.clone();
    for f in &mut sanitized.findings {
        f.detail_full = None;
    }

    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(http.timeout_seconds.max(5)))
        .build()?;

    let mut req = client
        .post(&http.endpoint)
        .header("Content-Type", "application/json")
        .json(&sanitized);

    if !http.bearer_token.is_empty() {
        req = req.bearer_auth(&http.bearer_token);
    }

    let resp = req.send().context("HTTP POST audit report")?;
    if !resp.status().is_success() {
        anyhow::bail!("endpoint returned {}: {}", resp.status(), resp.text().unwrap_or_default());
    }
    Ok(())
}
