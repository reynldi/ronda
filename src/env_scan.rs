use crate::config::Config;
use crate::patterns::keyword_hits;
use crate::policy::{parse_cidrs, policy_network_hits};
use crate::types::{EnvHostHit, EnvKeywordHit, EnvironmentScanSummary};

pub fn scan_environment(cfg: &Config) -> EnvironmentScanSummary {
    let mut keyword_hit_records = Vec::new();
    let mut host_hits = Vec::new();
    let mut n = 0usize;
    let cidrs = parse_cidrs(&cfg.sensitive_hosts.cidrs);
    for (k, v) in std::env::vars() {
        n += 1;
        let skip_keyword_on_var = cfg
            .keywords
            .exclude_env_vars
            .iter()
            .any(|ex| ex.eq_ignore_ascii_case(&k));
        if !skip_keyword_on_var {
            let kw = keyword_hits(&v, &cfg.keywords.terms, cfg.keywords.case_insensitive);
            if !kw.is_empty() {
                keyword_hit_records.push(EnvKeywordHit {
                    var_name: k.clone(),
                    keywords_matched: kw,
                    value_length_chars: v.chars().count(),
                });
            }
        }
        let hosts = policy_network_hits(&v, &cfg.sensitive_hosts, &cidrs);
        for h in hosts {
            host_hits.push(EnvHostHit {
                var_name: k.clone(),
                matched_target: h,
            });
        }
    }
    EnvironmentScanSummary {
        vars_scanned: n,
        keyword_hits_in_env: keyword_hit_records,
        sensitive_host_hits_in_env: host_hits,
    }
}
