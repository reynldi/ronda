//! Policy matching: CIDRs, AWS account IDs in ARNs, host/IP substrings.

use crate::config::SensitiveHostsConfig;
use anyhow::Result;
use ipnet::IpNet;
use once_cell::sync::Lazy;
use regex::Regex;
use std::net::IpAddr;
use std::str::FromStr;

static RE_AWS_ARN: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"arn:aws:[^:]*:(?:[^:]*:){1,4}(\d{12})").expect("re")
});

pub fn parse_cidrs(raw: &[String]) -> Vec<IpNet> {
    raw.iter()
        .filter_map(|s| IpNet::from_str(s.trim()).ok())
        .collect()
}

fn ipv4_in_cidr(ip: &str, cidrs: &[IpNet]) -> bool {
    let Ok(addr) = IpAddr::from_str(ip.trim()) else {
        return false;
    };
    cidrs.iter().any(|n| n.contains(&addr))
}

/// All policy hits: literal `ips`, substring `hosts`, CIDR membership for IPs in text, AWS ARN account ids.
pub fn policy_network_hits(
    text: &str,
    cfg: &SensitiveHostsConfig,
    cidrs: &[IpNet],
) -> Vec<String> {
    let mut hits = Vec::new();
    let lower = text.to_lowercase();

    for ip in &cfg.ips {
        if ip.is_empty() {
            continue;
        }
        if text.contains(ip) {
            hits.push(format!("ip:{ip}"));
        }
    }
    for h in &cfg.hosts {
        if h.is_empty() {
            continue;
        }
        if lower.contains(&h.to_lowercase()) {
            hits.push(format!("host:{h}"));
        }
    }

    if !cidrs.is_empty() {
        for m in crate::patterns::RE_IPV4.find_iter(text) {
            let ip = m.as_str();
            if ipv4_in_cidr(ip, cidrs) {
                hits.push(format!("cidr:{ip}"));
            }
        }
    }

    for acct in &cfg.aws_account_ids {
        if acct.len() != 12 || !acct.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        for cap in RE_AWS_ARN.captures_iter(text) {
            if let Some(g) = cap.get(1) {
                if g.as_str() == acct {
                    hits.push(format!("aws_account_arn:{acct}"));
                }
            }
        }
    }

    hits.sort();
    hits.dedup();
    hits
}

pub fn compile_custom_patterns(
    entries: &[crate::config::CustomPatternEntry],
) -> Result<Vec<(String, regex::Regex)>> {
    let mut out = Vec::new();
    for e in entries {
        if e.name.is_empty() || e.regex.is_empty() {
            continue;
        }
        let r = regex::Regex::new(&e.regex)
            .map_err(|err| anyhow::anyhow!("bad custom regex {}: {err}", e.name))?;
        out.push((e.name.clone(), r));
    }
    Ok(out)
}
