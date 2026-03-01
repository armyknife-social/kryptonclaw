use crate::core::{Finding, Severity};
use crate::plugins::builtin::cicd::rules::{apply_regex_rules, RegexRule};
use lazy_static::lazy_static;
use regex::Regex;
use std::path::Path;

lazy_static! {
    static ref GITLAB_CI_RULES: Vec<RegexRule> = vec![
        RegexRule {
            id: "KC-200",
            regex: Regex::new(r"(?i)include:\s*\n\s*-?\s*(remote|project):").unwrap(),
            title: "GitLab CI remote include tampering",
            severity: Severity::Medium,
            description: "Remote or cross-project includes can be tampered with if the source repo/URL is compromised.",
            remediation: "Pin remote includes to specific refs/SHAs. Prefer local includes where possible.",
            cwe_ids: &[829],
        },
        RegexRule {
            id: "KC-201",
            regex: Regex::new(r"(?i)allow_failure:\s*true").unwrap(),
            title: "GitLab CI allow_failure bypass on security stage",
            severity: Severity::Medium,
            description: "allow_failure: true on security scanning stages lets vulnerable code pass through the pipeline.",
            remediation: "Remove allow_failure: true from security-critical stages (SAST, DAST, dependency scanning).",
            cwe_ids: &[693],
        },
        RegexRule {
            id: "KC-202",
            regex: Regex::new(r"(?i)when:\s*manual").unwrap(),
            title: "Manual security gate (may be skipped)",
            severity: Severity::Low,
            description: "Manual gates on security stages may be skipped in practice, weakening the pipeline.",
            remediation: "Automate security gates. Use rules: conditions instead of manual triggers for security jobs.",
            cwe_ids: &[693],
        },
        // KC-203: Unprotected CI/CD variables
        RegexRule {
            id: "KC-203",
            regex: Regex::new(r"(?i)variables:\s*\n\s+\w+:\s*\$").unwrap(),
            title: "GitLab CI variable expansion (potential secret leak)",
            severity: Severity::Medium,
            description: "Variable expansion in GitLab CI can leak secrets if variables are not marked as protected/masked.",
            remediation: "Use protected and masked CI/CD variables for sensitive values. Avoid expanding secrets in job logs.",
            cwe_ids: &[200],
        },
        // KC-204: Shared runners with privileged containers
        RegexRule {
            id: "KC-204",
            regex: Regex::new(r"(?i)privileged:\s*true").unwrap(),
            title: "Privileged container execution in CI",
            severity: Severity::High,
            description: "Privileged containers in CI can escape to the host, compromising the runner and other jobs.",
            remediation: "Avoid privileged: true. Use rootless containers or dedicated runners for builds requiring elevated permissions.",
            cwe_ids: &[250],
        },
    ];
}

/// Apply GitLab CI specific rules.
pub fn apply_rules(path: &Path, content: &str, findings: &mut Vec<Finding>) {
    apply_regex_rules(path, content, &GITLAB_CI_RULES, findings);

    // Structural check: detect unprotected trigger tokens
    check_trigger_tokens(path, content, findings);
}

fn check_trigger_tokens(path: &Path, content: &str, findings: &mut Vec<Finding>) {
    let trigger_re = Regex::new(r"(?i)trigger:\s*\n").unwrap();
    let token_re = Regex::new(r"(?i)token:\s*\$").unwrap();

    for (line_num, line) in content.lines().enumerate() {
        if trigger_re.is_match(line) {
            // Look for token usage in nearby lines
            let nearby = content
                .lines()
                .skip(line_num)
                .take(5)
                .collect::<Vec<_>>()
                .join("\n");

            if token_re.is_match(&nearby) {
                findings.push(
                    Finding::new(
                        "KC-205".to_string(),
                        "GitLab CI trigger with token reference".to_string(),
                        Severity::Medium,
                    )
                    .with_file(path.to_path_buf())
                    .with_line((line_num + 1) as u32)
                    .with_evidence(line.trim().to_string())
                    .with_description(
                        "Pipeline trigger tokens should be stored as protected CI/CD variables, not referenced directly."
                            .to_string(),
                    )
                    .with_remediation(
                        "Store trigger tokens as masked, protected CI/CD variables.".to_string(),
                    )
                    .with_cwe(200),
                );
            }
        }
    }
}
