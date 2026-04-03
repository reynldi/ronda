use anyhow::{Context, Result};
use clap::Parser;
use employee_security_audit::config::Config;
use employee_security_audit::dedupe;
use employee_security_audit::env_findings;
use employee_security_audit::env_scan;
use employee_security_audit::http_post;
use employee_security_audit::report;
use employee_security_audit::scan;
use employee_security_audit::software;
use employee_security_audit::summary;
use employee_security_audit::trufflehog;
use employee_security_audit::types::AuditReport;
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::time::Instant;

#[derive(Parser, Debug)]
#[command(name = "employee-security-audit")]
#[command(about = "Cross-platform employee endpoint security audit (run with elevated rights for full disk access).")]
struct Cli {
    /// Path to config.toml
    #[arg(long, default_value = "config.toml")]
    config: PathBuf,

    /// Fully redact secrets in reports. Default is partial preview (first/last chars); see [report] secret_preview_*_chars.
    #[arg(long = "no-include-secrets", default_value_t = false)]
    no_include_secrets: bool,

    /// Skip disk walk (only environment + software + HTTP smoke — for debugging).
    #[arg(long, default_value_t = false)]
    skip_files: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let cfg = Config::load(&cli.config)
        .with_context(|| format!("load {}", cli.config.display()))?;

    let started = chrono::Utc::now();
    let t0 = Instant::now();

    let env_summary = env_scan::scan_environment(&cfg);
    let include_preview = !cli.no_include_secrets;
    let mut env_findings = env_findings::findings_from_env_summary(
        &env_summary,
        include_preview,
        cfg.report.secret_preview_prefix_chars,
        cfg.report.secret_preview_suffix_chars,
    );

    let file_findings = if cli.skip_files {
        Vec::new()
    } else {
        let mut combined = Vec::new();
        if cfg.trufflehog.enabled {
            eprintln!("Running TruffleHog filesystem scan ([trufflehog].enabled=true)…");
            let th = trufflehog::run_filesystem_scan(
                &cfg,
                Some(cli.config.as_path()),
                include_preview,
            )
            .context("TruffleHog filesystem scan")?;
            eprintln!("TruffleHog: {} finding(s) from secret detectors.", th.len());
            combined.extend(th);
        }
        let paths = scan::collect_file_paths(&cfg, Some(cli.config.as_path()))?;
        let hash_budget = AtomicUsize::new(0);
        combined.extend(scan::scan_files_parallel(
            &cfg,
            &paths,
            include_preview,
            &hash_budget,
        ));
        combined
    };

    env_findings.extend(file_findings);

    let dedupe_removed = if cfg.report.dedupe_findings {
        let (deduped, removed) = dedupe::dedupe_findings(env_findings);
        env_findings = deduped;
        removed
    } else {
        0
    };

    let audit_summary = summary::build_audit_summary(&env_findings, dedupe_removed);

    let software = software::collect_installed_software();

    let hostname = hostname::get()
        .map(|h| h.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "(unknown)".into());

    let os = format!(
        "{} {} ({})",
        std::env::consts::OS,
        std::env::consts::ARCH,
        hostname
    );

    let finished = chrono::Utc::now();
    let report_struct = AuditReport {
        schema_version: cfg.schema_version,
        hostname,
        os,
        scan_started_at: started,
        scan_finished_at: finished,
        duration_ms: t0.elapsed().as_millis() as u64,
        // True: reports never contain full raw secrets (only partial previews or full redaction).
        masked: true,
        findings: env_findings,
        software,
        environment_scan: env_summary,
        summary: audit_summary,
    };

    let html_path = PathBuf::from(&cfg.report.output_html_path);
    report::write_html(&report_struct, &html_path)
        .with_context(|| format!("write HTML {}", html_path.display()))?;

    let json_path = PathBuf::from(&cfg.report.output_json_path);
    let mut json_out = report_struct.clone();
    for f in &mut json_out.findings {
        f.detail_full = None;
    }
    std::fs::write(
        &json_path,
        serde_json::to_string_pretty(&json_out).context("serialize JSON")?,
    )
    .with_context(|| format!("write {}", json_path.display()))?;

    if !cfg.http.endpoint.trim().is_empty() {
        match http_post::post_report(&cfg.http, &report_struct) {
            Ok(()) => eprintln!("Report posted to {}", cfg.http.endpoint),
            Err(e) => {
                eprintln!("HTTP POST failed: {e:#}");
                if cfg.http.fail_on_http_error {
                    anyhow::bail!("HTTP POST failed and fail_on_http_error=true");
                }
            }
        }
    } else {
        eprintln!("HTTP endpoint empty — skipped POST (set [http].endpoint in config).");
    }

    eprintln!(
        "Done. HTML: {}  JSON: {}",
        html_path.display(),
        json_path.display()
    );
    Ok(())
}
