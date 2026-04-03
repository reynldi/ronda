//! Runs [TruffleHog](https://github.com/trufflesecurity/trufflehog) `filesystem` scans as a subprocess
//! and maps JSON lines into [`Finding`](crate::types::Finding) rows.

use crate::config::Config;
use crate::mask;
use crate::patterns::keyword_hits;
use crate::types::{CompromisedType, Finding, FindingSource};
use anyhow::{bail, Context, Result};
use regex::escape;
use serde_json::Value;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use wait_timeout::ChildExt;

/// Invoke `trufflehog filesystem` over `[paths].include`, honoring effective path excludes via `--exclude-paths`.
pub fn run_filesystem_scan(
    cfg: &Config,
    config_path: Option<&Path>,
    include_secret_preview: bool,
) -> Result<Vec<Finding>> {
    let roots: Vec<PathBuf> = cfg
        .paths
        .include
        .iter()
        .filter(|p| Path::new(p).exists())
        .map(PathBuf::from)
        .collect();

    if roots.is_empty() {
        eprintln!("TruffleHog: no existing [paths].include roots — skipping.");
        return Ok(Vec::new());
    }

    let exclude_file = write_exclude_regex_file(&cfg.effective_path_excludes(config_path))?;

    let result = run_trufflehog_command(cfg, &roots, exclude_file.as_deref(), include_secret_preview);

    if let Some(p) = &exclude_file {
        let _ = std::fs::remove_file(p);
    }

    result
}

fn write_exclude_regex_file(excludes: &[String]) -> Result<Option<PathBuf>> {
    let mut lines: Vec<String> = excludes
        .iter()
        .filter(|s| !s.is_empty())
        .map(|s| format!(".*{}.*", escape(s)))
        .collect();
    if lines.is_empty() {
        return Ok(None);
    }
    lines.sort();
    lines.dedup();
    let path = std::env::temp_dir().join(format!(
        "employee-security-audit-exclude-{}.txt",
        std::process::id()
    ));
    std::fs::write(&path, lines.join("\n") + "\n")
        .with_context(|| format!("write exclude file {}", path.display()))?;
    Ok(Some(path))
}

fn run_trufflehog_command(
    cfg: &Config,
    roots: &[PathBuf],
    exclude_file: Option<&Path>,
    include_secret_preview: bool,
) -> Result<Vec<Finding>> {
    let th = &cfg.trufflehog;
    let mut cmd = Command::new(&th.binary);
    cmd.arg("filesystem");
    cmd.arg("--json");
    cmd.arg("--no-update");
    cmd.arg(format!("--results={}", th.results));
    if !th.verify_secrets {
        cmd.arg("--no-verification");
    }
    if !th.exclude_detectors.is_empty() {
        cmd.arg(format!("--exclude-detectors={}", th.exclude_detectors.join(",")));
    }
    for a in &th.extra_args {
        cmd.arg(a);
    }
    if let Some(p) = exclude_file {
        cmd.arg("-x");
        cmd.arg(p);
    }
    for r in roots {
        cmd.arg(r);
    }

    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    // Inherit stderr so TruffleHog progress/errors are visible and cannot deadlock the pipe.
    cmd.stderr(Stdio::inherit());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawn {} (is TruffleHog installed and on PATH?)", th.binary))?;

    let mut stdout_pipe = child.stdout.take().context("trufflehog stdout")?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        stdout_pipe
            .read_to_end(&mut buf)
            .map(|_| buf)
            .map_err(|e| e.to_string())
    });

    let timeout = Duration::from_secs(th.timeout_seconds.max(1));
    let status = match child.wait_timeout(timeout).context("wait trufflehog")? {
        Some(s) => s,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            bail!(
                "TruffleHog timed out after {}s (see [trufflehog].timeout_seconds)",
                th.timeout_seconds
            );
        }
    };

    let stdout_bytes = reader
        .join()
        .map_err(|_| anyhow::anyhow!("trufflehog stdout reader panicked"))?
        .map_err(|e| anyhow::anyhow!("read trufflehog stdout: {e}"))?;

    if !status.success() {
        bail!("TruffleHog exited with {status} (see stderr output above)");
    }

    parse_trufflehog_json_lines(
        &stdout_bytes,
        cfg,
        include_secret_preview,
    )
}

fn parse_trufflehog_json_lines(
    stdout_bytes: &[u8],
    cfg: &Config,
    include_secret_preview: bool,
) -> Result<Vec<Finding>> {
    let keyword_terms = &cfg.keywords.terms;
    let case_insensitive = cfg.keywords.case_insensitive;
    let pre = cfg.report.secret_preview_prefix_chars;
    let suf = cfg.report.secret_preview_suffix_chars;
    let text = String::from_utf8_lossy(stdout_bytes);
    let mut findings = Vec::new();

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || !line.starts_with('{') {
            continue;
        }
        let v: Value = match serde_json::from_str(line) {
            Ok(x) => x,
            Err(_) => continue,
        };

        let detector = v["DetectorName"]
            .as_str()
            .unwrap_or("Unknown")
            .to_string();
        let verified = v["Verified"].as_bool().unwrap_or(false);
        let redacted = v["Redacted"].as_str().unwrap_or("").to_string();
        let raw = v["Raw"].as_str().unwrap_or("");

        let (filepath, line_no) = extract_filesystem_location(&v["SourceMetadata"]);
        let filepath = filepath.unwrap_or_else(|| "(unknown)".into());

        if cfg.trufflehog.skip_unverified && !verified {
            continue;
        }
        if cfg
            .trufflehog
            .exclude_path_substrings
            .iter()
            .any(|s| !s.is_empty() && filepath.contains(s.as_str()))
        {
            continue;
        }

        let path = Path::new(&filepath);
        let filename = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| filepath.clone());

        let hay = format!("{filepath} {detector} {redacted}");
        let kw = keyword_hits(&hay, keyword_terms, case_insensitive);

        let kind = map_trufflehog_detector(&detector);

        let secret_preview = if !raw.is_empty() {
            mask::partial_reveal(raw, pre, suf)
        } else {
            mask::partial_reveal(&redacted, pre, suf)
        };
        let detail_public = format!(
            "TruffleHog detector={detector} verified={verified} secret_preview={secret_preview}"
        );
        let detail_masked =
            mask::apply_detail_mask(&detail_public, include_secret_preview, pre, suf);

        let source = FindingSource::Trufflehog;
        let severity = crate::summary::default_severity_for_type(&kind, &source);
        let confidence = crate::summary::default_confidence_for_type(&kind, &source);

        findings.push(Finding {
            filename,
            filepath,
            contains_keyword: !kw.is_empty(),
            keywords_matched: kw,
            compromised_type: kind,
            detail_masked,
            detail_full: None,
            line_hint: line_no,
            source,
            severity,
            confidence,
            trufflehog_verified: Some(verified),
        });
    }

    Ok(findings)
}

fn extract_filesystem_location(meta: &Value) -> (Option<String>, Option<u32>) {
    let fs = &meta["Data"]["Filesystem"];
    let file = fs["file"].as_str().map(String::from);
    let line = fs["line"]
        .as_u64()
        .or_else(|| fs["line"].as_i64().map(|n| n as u64))
        .and_then(|n| u32::try_from(n).ok());
    (file, line)
}

fn map_trufflehog_detector(detector: &str) -> CompromisedType {
    let u = detector.to_uppercase();
    if u.contains("AWS") || u.contains("AMAZON") || u.contains("S3") {
        return CompromisedType::AwsAccessKeyMaterial;
    }
    if u.contains("GITHUB") {
        return CompromisedType::GithubPersonalAccessToken;
    }
    if u.contains("GCP")
        || u.contains("GOOGLECLOUD")
        || (u.contains("GOOGLE") && (u.contains("OAUTH") || u.contains("SERVICE") || u.contains("API")))
    {
        return CompromisedType::GcpServiceAccountKey;
    }
    CompromisedType::TrufflehogCredential
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_cfg() -> Config {
        toml::from_str(
            r#"
schema_version = 1
[keywords]
terms = []
[paths]
include = ["/"]
exclude = []
[report]
output_html_path = "x.html"
"#,
        )
        .expect("config")
    }

    #[test]
    fn parses_sample_line() {
        let line = r#"{"SourceMetadata":{"Data":{"Filesystem":{"file":"/tmp/x","line":2}}},"DetectorName":"AWS","Verified":false,"Redacted":"AKIA***","Raw":"AKIAXXXXXXXXXXXXXXXX"}"#;
        let fs = parse_trufflehog_json_lines(line.as_bytes(), &minimal_cfg(), true).unwrap();
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].filepath, "/tmp/x");
        assert_eq!(fs[0].line_hint, Some(2));
    }
}
