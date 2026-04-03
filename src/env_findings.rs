use crate::mask;
use crate::types::{
    CompromisedType, EnvironmentScanSummary, Finding, FindingSource,
};

/// Convert environment scan hits into `Finding` rows (filepath = "(environment)").
pub fn findings_from_env_summary(
    summary: &EnvironmentScanSummary,
    include_secret_preview: bool,
    preview_pre: usize,
    preview_suf: usize,
) -> Vec<Finding> {
    let mut out = Vec::new();

    for h in &summary.keyword_hits_in_env {
        let detail = format!(
            "Keyword(s) [{}] matched in the **value** of `{}` (value length {} chars). The variable name does not contain the keyword — inspect the value locally: printenv {}   (macOS/Linux) or echo %{}%   (Windows cmd).",
            h.keywords_matched.join(", "),
            h.var_name,
            h.value_length_chars,
            h.var_name,
            h.var_name,
        );
        let kind = CompromisedType::KeywordInEnvironment;
        let source = FindingSource::Environment;
        let severity = crate::summary::default_severity_for_type(&kind, &source);
        let confidence = crate::summary::default_confidence_for_type(&kind, &source);
        out.push(Finding {
            filename: "(environment)".into(),
            filepath: "(environment)".into(),
            contains_keyword: true,
            keywords_matched: h.keywords_matched.clone(),
            compromised_type: kind,
            detail_masked: mask::apply_detail_mask(
                &detail,
                include_secret_preview,
                preview_pre,
                preview_suf,
            ),
            detail_full: None,
            line_hint: None,
            source,
            severity,
            confidence,
            trufflehog_verified: None,
        });
    }

    for h in &summary.sensitive_host_hits_in_env {
        let (kind, detail) = if h.matched_target.starts_with("cidr:") {
            (
                CompromisedType::PolicyCidrMatch,
                format!(
                    "Policy CIDR match in the **value** of `{}` — {}. Inspect: printenv {}",
                    h.var_name, h.matched_target, h.var_name
                ),
            )
        } else if h.matched_target.starts_with("aws_account_arn:") {
            (
                CompromisedType::AwsAccountIdInArn,
                format!(
                    "Configured AWS account id in ARN in the **value** of `{}` — {}. Inspect: printenv {}",
                    h.var_name, h.matched_target, h.var_name
                ),
            )
        } else {
            (
                CompromisedType::SensitiveHostInEnvironment,
                format!(
                    "Policy host/IP reference in the **value** of `{}` — matched: {}. Inspect: printenv {}",
                    h.var_name, h.matched_target, h.var_name
                ),
            )
        };
        let source = FindingSource::Environment;
        let severity = crate::summary::default_severity_for_type(&kind, &source);
        let confidence = crate::summary::default_confidence_for_type(&kind, &source);
        out.push(Finding {
            filename: "(environment)".into(),
            filepath: "(environment)".into(),
            contains_keyword: false,
            keywords_matched: Vec::new(),
            compromised_type: kind,
            detail_masked: mask::apply_detail_mask(
                &detail,
                include_secret_preview,
                preview_pre,
                preview_suf,
            ),
            detail_full: None,
            line_hint: None,
            source,
            severity,
            confidence,
            trufflehog_verified: None,
        });
    }

    out
}
