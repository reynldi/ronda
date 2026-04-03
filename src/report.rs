use crate::types::AuditReport;
use anyhow::Result;
use std::fs;
use std::path::Path;

pub fn write_html(report: &AuditReport, path: &Path) -> Result<()> {
    let summary_json = serde_json::to_string_pretty(&report.summary)
        .unwrap_or_else(|_| "{}".into());

    let rows: String = report
        .findings
        .iter()
        .map(|f| {
            let verified = f
                .trufflehog_verified
                .map(|v| if v { "true" } else { "false" })
                .unwrap_or("—");
            format!(
                r#"<tr>
<td>{}</td>
<td>{}</td>
<td>{}</td>
<td>{}</td>
<td>{}</td>
<td>{}</td>
<td>{}</td>
<td>{}</td>
<td>{}</td>
<td><pre>{}</pre></td>
</tr>"#,
                html_escape::encode_text(&f.filename),
                html_escape::encode_text(&f.filepath),
                f.contains_keyword,
                html_escape::encode_text(&serde_json::to_string(&f.keywords_matched).unwrap_or_default()),
                serde_json::to_string(&f.compromised_type).unwrap_or_default(),
                serde_json::to_string(&f.source).unwrap_or_default(),
                serde_json::to_string(&f.severity).unwrap_or_default(),
                serde_json::to_string(&f.confidence).unwrap_or_default(),
                verified,
                html_escape::encode_text(&f.detail_masked),
            )
        })
        .collect::<Vec<_>>()
        .join("\n");

    let sw: String = report
        .software
        .iter()
        .take(5000)
        .map(|s| {
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html_escape::encode_text(&s.name),
                html_escape::encode_text(s.version.as_deref().unwrap_or("")),
                html_escape::encode_text(s.publisher.as_deref().unwrap_or("")),
                html_escape::encode_text(&s.source),
            )
        })
        .collect::<Vec<_>>()
        .join("\n");

    let env_kw: String = report
        .environment_scan
        .keyword_hits_in_env
        .iter()
        .map(|h| {
            format!(
                "<li><code>{}</code> (value {} chars) — keywords {:?} — <code>printenv {}</code></li>",
                html_escape::encode_text(&h.var_name),
                h.value_length_chars,
                h.keywords_matched,
                html_escape::encode_text(&h.var_name),
            )
        })
        .collect::<Vec<_>>()
        .join("");

    let env_host: String = report
        .environment_scan
        .sensitive_host_hits_in_env
        .iter()
        .map(|h| {
            format!(
                "<li><code>{}</code> — {} — <code>printenv {}</code></li>",
                html_escape::encode_text(&h.var_name),
                html_escape::encode_text(&h.matched_target),
                html_escape::encode_text(&h.var_name),
            )
        })
        .collect::<Vec<_>>()
        .join("");

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>Security Audit Result</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 24px; color: #111; }}
table {{ border-collapse: collapse; width: 100%; font-size: 13px; }}
th, td {{ border: 1px solid #ccc; padding: 8px; vertical-align: top; }}
th {{ background: #f4f4f4; text-align: left; }}
pre {{ white-space: pre-wrap; margin: 0; font-size: 12px; }}
pre.full {{ max-height: 200px; overflow: auto; background: #fafafa; }}
h1 {{ font-size: 1.25rem; }}
.meta {{ color: #444; margin-bottom: 16px; }}
</style>
</head>
<body>
<h1>Security Audit Result</h1>
<div class="meta">
<p><strong>Hostname:</strong> {hostname}</p>
<p><strong>OS:</strong> {os}</p>
<p><strong>Started:</strong> {started} &nbsp; <strong>Finished:</strong> {finished}</p>
<p><strong>Duration:</strong> {dur} ms &nbsp; <strong>Masked:</strong> {masked}</p>
<p><strong>Environment variables scanned:</strong> {evc}</p>
</div>
<h2>Audit summary</h2>
<pre class="full">{summary_json}</pre>
<h2>Environment — policy keyword hits</h2>
<ul>{env_kw}</ul>
<h2>Environment — sensitive host/IP hits</h2>
<ul>{env_host}</ul>
<h2>File &amp; credential findings</h2>
<p class="meta">Details use partial secret previews (first/last chars) unless you run with <code>--no-include-secrets</code>. Tune via <code>[report].secret_preview_*_chars</code> in config.</p>
<table>
<thead><tr>
<th>Filename</th><th>Filepath</th><th>Contains keyword</th><th>Keywords</th><th>Compromised type</th><th>Source</th><th>Severity</th><th>Confidence</th><th>TH verified</th><th>Detail (masked / partial preview)</th>
</tr></thead>
<tbody>
{rows}
</tbody>
</table>
<h2>Installed software (sample)</h2>
<table>
<thead><tr><th>Name</th><th>Version</th><th>Publisher</th><th>Source</th></tr></thead>
<tbody>
{sw}
</tbody>
</table>
</body>
</html>"#,
        hostname = html_escape::encode_text(&report.hostname),
        os = html_escape::encode_text(&report.os),
        started = report.scan_started_at,
        finished = report.scan_finished_at,
        dur = report.duration_ms,
        masked = report.masked,
        evc = report.environment_scan.vars_scanned,
        summary_json = html_escape::encode_text(&summary_json),
        env_kw = env_kw,
        env_host = env_host,
        rows = rows,
        sw = sw,
    );

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, html.as_bytes())?;
    Ok(())
}

// Minimal HTML entity escape for text nodes
mod html_escape {
    pub fn encode_text(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    }
}
