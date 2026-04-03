use crate::config::Config;
use crate::dlp::{contains_jwt_like, high_entropy_base64_runs};
use crate::malware::{self, heuristic_suspicious};
use crate::mask;
use crate::patterns::{keyword_hits, RE_AKIA, RE_GCP_SA_JSON, RE_GITHUB_PAT};
use crate::policy::{compile_custom_patterns, parse_cidrs, policy_network_hits};
use crate::types::{CompromisedType, Finding, FindingSource};
use anyhow::Result;
use ipnet::IpNet;
use rayon::prelude::*;
use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

pub fn collect_file_paths(cfg: &Config, config_path: Option<&Path>) -> Result<Vec<PathBuf>> {
    let excludes = cfg.effective_path_excludes(config_path);
    let mut paths = Vec::new();
    let max_files = cfg.scan.max_files;
    'outer: for root in &cfg.paths.include {
        let root_path = Path::new(root);
        if !root_path.exists() {
            continue;
        }
        for entry in walkdir::WalkDir::new(root_path)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path().to_path_buf();
            if should_exclude(&p, &excludes) {
                continue;
            }
            paths.push(p);
            if max_files > 0 && paths.len() >= max_files {
                break 'outer;
            }
        }
    }
    Ok(paths)
}

fn should_exclude(path: &Path, excludes: &[String]) -> bool {
    let s = path.to_string_lossy();
    for ex in excludes {
        if ex.is_empty() {
            continue;
        }
        if s.contains(ex.as_str()) {
            return true;
        }
    }
    false
}

fn read_capped(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let f = std::fs::File::open(path)?;
    let meta = f.metadata()?;
    let take = meta.len().min(max);
    let mut buf = Vec::new();
    f.take(take).read_to_end(&mut buf)?;
    Ok(buf)
}

fn is_binary_sample(sample: &[u8]) -> bool {
    sample.iter().filter(|&&b| b == 0).take(1).count() > 0
        || sample
            .iter()
            .filter(|&&b| b < 9 || (b > 13 && b < 32))
            .count()
            > sample.len() / 8
}

pub fn scan_files_parallel(
    cfg: &Config,
    paths: &[PathBuf],
    include_secrets: bool,
    hash_lookups: &AtomicUsize,
) -> Vec<Finding> {
    let cidrs: Vec<IpNet> = parse_cidrs(&cfg.sensitive_hosts.cidrs);
    let custom: Vec<(String, Regex)> =
        compile_custom_patterns(&cfg.patterns.custom).unwrap_or_else(|e| {
            eprintln!("Warning: [patterns.custom] compile failed: {e} — skipping custom patterns.");
            Vec::new()
        });

    let kw_terms = cfg.keywords.terms.clone();
    let ci = cfg.keywords.case_insensitive;
    let max_sz = cfg.scan.max_file_size_bytes;
    let bin_sample = cfg.scan.binary_sample_bytes;

    paths
        .par_iter()
        .flat_map(|path| {
            scan_one_file(
                path,
                cfg,
                &kw_terms,
                ci,
                max_sz,
                bin_sample,
                include_secrets,
                hash_lookups,
                &cidrs,
                &custom,
            )
            .unwrap_or_default()
        })
        .collect()
}

fn scan_one_file(
    path: &Path,
    cfg: &Config,
    kw_terms: &[String],
    case_insensitive: bool,
    max_sz: u64,
    bin_sample: usize,
    include_secrets: bool,
    hash_lookups: &AtomicUsize,
    cidrs: &[IpNet],
    custom: &[(String, Regex)],
) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(_) => return Ok(findings),
    };
    if !meta.is_file() {
        return Ok(findings);
    }

    let path_lossy = path.to_string_lossy();

    // Large export files (path + size only; works even when file exceeds max read size).
    if cfg.scan.exports.enabled {
        let ext_lower = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| format!(".{}", s.to_lowercase()))
            .unwrap_or_default();
        let path_ok = cfg
            .scan
            .exports
            .path_substrings
            .iter()
            .any(|p| path_lossy.contains(p.as_str()));
        let ext_ok = cfg
            .scan
            .exports
            .extensions
            .iter()
            .any(|e| e.eq_ignore_ascii_case(&ext_lower));
        if path_ok && ext_ok && meta.len() >= cfg.scan.exports.min_size_bytes {
            let detail = format!(
                "Large export-like file ({} bytes) under a watched path; extension {}",
                meta.len(),
                ext_lower
            );
            findings.push(make_finding(
                path,
                &fname(path),
                Vec::new(),
                CompromisedType::LargeSensitiveExport,
                &detail,
                include_secrets,
                cfg,
                FindingSource::Filesystem,
            ));
        }
    }

    #[cfg(unix)]
    if cfg.scan.ssh.check_world_readable_private_keys {
        use std::os::unix::fs::PermissionsExt;
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy())
            .unwrap_or_default();
        if path_lossy.contains(".ssh")
            && name.starts_with("id_")
            && !name.ends_with(".pub")
        {
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                let detail = format!(
                    "SSH private key permissions allow group/other (mode {:o}); should be 0o600 or tighter",
                    mode & 0o777
                );
                findings.push(make_finding(
                    path,
                    &fname(path),
                    Vec::new(),
                    CompromisedType::SshPrivateKeyInsecurePermissions,
                    &detail,
                    include_secrets,
                    cfg,
                    FindingSource::Filesystem,
                ));
            }
        }
    }

    if meta.len() > max_sz {
        return Ok(findings);
    }

    let data = read_capped(path, max_sz)?;
    let lossy = String::from_utf8_lossy(&data);
    let text = lossy.as_ref();
    let binary = is_binary_sample(&data[..data.len().min(bin_sample.max(512))]);

    let fname = fname(path);
    let fname_lower = fname.to_lowercase();
    let is_dot_env = fname == ".env" || fname_lower.ends_with(".env");
    let is_sql = fname_lower.ends_with(".sql");

    let kw = if binary {
        keyword_hits(
            &String::from_utf8_lossy(&data[..data.len().min(bin_sample)]),
            kw_terms,
            case_insensitive,
        )
    } else {
        keyword_hits(text, kw_terms, case_insensitive)
    };

    // .env + policy (CIDR, ARN accounts, literals)
    if is_dot_env && !binary {
        let host_hits = policy_network_hits(text, &cfg.sensitive_hosts, cidrs);
        let cidr: Vec<_> = host_hits
            .iter()
            .filter(|h| h.starts_with("cidr:"))
            .cloned()
            .collect();
        let aws: Vec<_> = host_hits
            .iter()
            .filter(|h| h.starts_with("aws_account_arn:"))
            .cloned()
            .collect();
        let rest: Vec<_> = host_hits
            .iter()
            .filter(|h| {
                !h.starts_with("cidr:") && !h.starts_with("aws_account_arn:")
            })
            .cloned()
            .collect();
        if !cidr.is_empty() {
            let detail = format!("Sensitive IP in CIDR policy: {}", cidr.join(", "));
            findings.push(make_finding(
                path,
                &fname,
                kw.clone(),
                CompromisedType::PolicyCidrMatch,
                &detail,
                include_secrets,
                cfg,
                FindingSource::Filesystem,
            ));
        }
        if !aws.is_empty() {
            let detail = format!("AWS ARN references configured account id: {}", aws.join(", "));
            findings.push(make_finding(
                path,
                &fname,
                kw.clone(),
                CompromisedType::AwsAccountIdInArn,
                &detail,
                include_secrets,
                cfg,
                FindingSource::Filesystem,
            ));
        }
        if !rest.is_empty() {
            let detail = format!("Sensitive host/IP from policy: {}", rest.join(", "));
            findings.push(make_finding(
                path,
                &fname,
                kw.clone(),
                CompromisedType::EnvFileSensitiveHost,
                &detail,
                include_secrets,
                cfg,
                FindingSource::Filesystem,
            ));
        }
    }

    // Non-.env files: still flag AWS account in ARN and CIDR hits when policy applies
    if !is_dot_env && !binary {
        let hits = policy_network_hits(text, &cfg.sensitive_hosts, cidrs);
        let cidr: Vec<_> = hits.iter().filter(|h| h.starts_with("cidr:")).cloned().collect();
        let aws: Vec<_> = hits
            .iter()
            .filter(|h| h.starts_with("aws_account_arn:"))
            .cloned()
            .collect();
        if !cidr.is_empty() {
            findings.push(make_finding(
                path,
                &fname,
                kw.clone(),
                CompromisedType::PolicyCidrMatch,
                &format!("Sensitive IP in CIDR policy: {}", cidr.join(", ")),
                include_secrets,
                cfg,
                FindingSource::Filesystem,
            ));
        }
        if !aws.is_empty() {
            findings.push(make_finding(
                path,
                &fname,
                kw.clone(),
                CompromisedType::AwsAccountIdInArn,
                &format!("AWS ARN references configured account id: {}", aws.join(", ")),
                include_secrets,
                cfg,
                FindingSource::Filesystem,
            ));
        }
    }

    // Custom org patterns (text only)
    if !binary {
        for (name, re) in custom {
            if re.is_match(text) {
                let detail = format!("Custom pattern matched: {name}");
                findings.push(make_finding(
                    path,
                    &fname,
                    kw.clone(),
                    CompromisedType::PolicyCustomPattern,
                    &detail,
                    include_secrets,
                    cfg,
                    FindingSource::Filesystem,
                ));
            }
        }
    }

    // Light DLP
    if !binary {
        let dlp = &cfg.scan.dlp;
        if dlp.enable_jwt_detection && contains_jwt_like(text) {
            findings.push(make_finding(
                path,
                &fname,
                kw.clone(),
                CompromisedType::JwtLikePattern,
                "JWT-shaped token (three base64url segments)",
                include_secrets,
                cfg,
                FindingSource::Filesystem,
            ));
        }
        if dlp.enable_high_entropy_base64 {
            let runs = high_entropy_base64_runs(
                text,
                dlp.min_base64_length,
                dlp.entropy_threshold,
            );
            if !runs.is_empty() {
                let detail = format!(
                    "High-entropy base64-like run(s): {} (possible embedded secret)",
                    runs.join("; ")
                );
                findings.push(make_finding(
                    path,
                    &fname,
                    kw.clone(),
                    CompromisedType::HighEntropyToken,
                    &detail,
                    include_secrets,
                    cfg,
                    FindingSource::Filesystem,
                ));
            }
        }
    }

    if !cfg.trufflehog.enabled {
        if RE_AKIA.is_match(text) {
            findings.push(make_finding(
                path,
                &fname,
                kw.clone(),
                CompromisedType::AwsAccessKeyMaterial,
                "AWS access key id pattern (AKIA...)",
                include_secrets,
                cfg,
                FindingSource::Filesystem,
            ));
        }

        if RE_GCP_SA_JSON.is_match(text) {
            findings.push(make_finding(
                path,
                &fname,
                kw.clone(),
                CompromisedType::GcpServiceAccountKey,
                "GCP service_account JSON material detected",
                include_secrets,
                cfg,
                FindingSource::Filesystem,
            ));
        }

        if RE_GITHUB_PAT.is_match(text) {
            findings.push(make_finding(
                path,
                &fname,
                kw.clone(),
                CompromisedType::GithubPersonalAccessToken,
                "GitHub personal access token pattern",
                include_secrets,
                cfg,
                FindingSource::Filesystem,
            ));
        }
    }

    if is_sql {
        findings.push(make_finding(
            path,
            &fname,
            kw.clone(),
            CompromisedType::SqlFilePresent,
            "SQL file present (review for credentials/schema exposure)",
            include_secrets,
            cfg,
            FindingSource::Filesystem,
        ));
    }

    if !cfg.trufflehog.enabled
        && (text.contains("BEGIN PRIVATE KEY") || text.contains("aws_secret_access_key"))
        && findings.iter().all(|f| {
            f.compromised_type != CompromisedType::AwsAccessKeyMaterial
                && f.compromised_type != CompromisedType::GcpServiceAccountKey
        })
        && (text.contains("aws") || text.contains("AKIA"))
    {
        findings.push(make_finding(
            path,
            &fname,
            kw.clone(),
            CompromisedType::SensitivePatternGeneric,
            "Possible cloud credential material (PEM or aws secret reference)",
            include_secrets,
            cfg,
            FindingSource::Filesystem,
        ));
    }

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| format!(".{}", s.to_lowercase()))
        .unwrap_or_default();
    let want_hash = cfg
        .malware
        .hash_extensions
        .iter()
        .any(|e| e.eq_ignore_ascii_case(&ext));

    if cfg.malware.enable_heuristics {
        let prefix_len = data.len().min(4096);
        let prefix = &data[..prefix_len];
        if let Some(reason) = heuristic_suspicious(path, prefix, &ext) {
            findings.push(malware::finding_from_malware(
                path,
                &format!("Heuristic: {reason}"),
                kw.clone(),
                CompromisedType::MalwareHeuristicSuspicious,
                include_secrets,
                cfg,
            ));
        }
    }

    if want_hash
        && !cfg.malware.malware_bazaar_api_key.is_empty()
        && hash_lookups.load(Ordering::Relaxed) < cfg.malware.max_hash_lookups
    {
        if let Ok(hex) = malware::hash_file(path) {
            let n = hash_lookups.fetch_add(1, Ordering::Relaxed);
            if n < cfg.malware.max_hash_lookups {
                if let Ok(Some(info)) =
                    malware::malware_bazaar_lookup(&cfg.malware.malware_bazaar_api_key, &hex)
                {
                    findings.push(malware::finding_from_malware(
                        path,
                        &info,
                        kw.clone(),
                        CompromisedType::MalwareKnownBadHash,
                        include_secrets,
                        cfg,
                    ));
                }
            }
        }
    }

    Ok(findings)
}

fn fname(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn make_finding(
    path: &Path,
    filename: &str,
    keywords_matched: Vec<String>,
    kind: CompromisedType,
    detail: &str,
    include_secret_preview: bool,
    cfg: &Config,
    source: FindingSource,
) -> Finding {
    let detail_masked = mask::apply_detail_mask(
        detail,
        include_secret_preview,
        cfg.report.secret_preview_prefix_chars,
        cfg.report.secret_preview_suffix_chars,
    );
    let severity = crate::summary::default_severity_for_type(&kind, &source);
    let confidence = crate::summary::default_confidence_for_type(&kind, &source);
    Finding {
        filename: filename.into(),
        filepath: path.display().to_string(),
        contains_keyword: !keywords_matched.is_empty(),
        keywords_matched,
        compromised_type: kind,
        detail_masked,
        detail_full: None,
        line_hint: None,
        source,
        severity,
        confidence,
        trufflehog_verified: None,
    }
}
