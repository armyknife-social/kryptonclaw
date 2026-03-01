use crate::core::{Finding, Severity};
use crate::plugins::builtin::cicd::rules::{apply_regex_rules, RegexRule};
use lazy_static::lazy_static;
use regex::Regex;
use std::path::Path;

lazy_static! {
    static ref JENKINS_RULES: Vec<RegexRule> = vec![
        // KC-300: @Grab dependency injection
        RegexRule {
            id: "KC-300",
            regex: Regex::new(r"(?i)@Grab\s*\(").unwrap(),
            title: "@Grab dependency injection in Jenkinsfile",
            severity: Severity::Critical,
            description: "@Grab in Jenkinsfile downloads arbitrary dependencies at runtime from Maven Central or configured repos, enabling supply chain attacks.",
            remediation: "Remove @Grab annotations. Use approved shared libraries and pin dependency versions in the Jenkins global config.",
            cwe_ids: &[829],
        },
        // KC-301: Shell injection via parameter interpolation
        RegexRule {
            id: "KC-301",
            regex: Regex::new(r#"(?i)sh\s+['"].*\$\{.*}"#).unwrap(),
            title: "Shell injection via parameter interpolation in Jenkins",
            severity: Severity::High,
            description: "String interpolation in sh steps enables command injection when parameters contain attacker-controlled input.",
            remediation: "Use sh(script: '...') with single quotes to prevent Groovy interpolation. Validate all parameters.",
            cwe_ids: &[78],
        },
        // KC-302: Dynamic pipeline library loading
        RegexRule {
            id: "KC-302",
            regex: Regex::new(r#"(?i)load\s+['"]"#).unwrap(),
            title: "Dynamic pipeline library loading in Jenkins",
            severity: Severity::Medium,
            description: "Dynamic pipeline library loading can execute untrusted Groovy code from the workspace.",
            remediation: "Use @Library annotations with pinned versions instead of dynamic load() calls.",
            cwe_ids: &[829],
        },
        // KC-303: Credentials binding exposure
        RegexRule {
            id: "KC-303",
            regex: Regex::new(r"(?i)withCredentials\s*\(\s*\[").unwrap(),
            title: "Jenkins credentials binding (verify scoping)",
            severity: Severity::Low,
            description: "withCredentials blocks expose secrets to all steps within the block. Minimize scope.",
            remediation: "Minimize the scope of withCredentials blocks. Only wrap the specific steps that need credentials.",
            cwe_ids: &[200],
        },
        // KC-304: Sandbox bypass risk
        RegexRule {
            id: "KC-304",
            regex: Regex::new(r"(?i)@NonCPS").unwrap(),
            title: "Jenkins Groovy sandbox bypass (@NonCPS)",
            severity: Severity::High,
            description: "@NonCPS methods bypass the Groovy sandbox, enabling arbitrary code execution on the Jenkins controller.",
            remediation: "Minimize @NonCPS usage. Review all @NonCPS methods for security implications. Use approved shared libraries.",
            cwe_ids: &[693],
        },
        // KC-305: Shared library without version pin
        RegexRule {
            id: "KC-305",
            regex: Regex::new(r#"(?i)@Library\s*\(\s*['"][^'"@]+['"]\s*\)"#).unwrap(),
            title: "Jenkins shared library without version pin",
            severity: Severity::Medium,
            description: "Shared libraries without version pins use the default branch, which can be modified by anyone with write access.",
            remediation: "Pin shared library versions: @Library('my-lib@v1.2.3') or use a specific commit SHA.",
            cwe_ids: &[829],
        },
    ];
}

/// Apply Jenkins-specific rules.
pub fn apply_rules(path: &Path, content: &str, findings: &mut Vec<Finding>) {
    apply_regex_rules(path, content, &JENKINS_RULES, findings);

    // Structural check: detect admin-level permissions in pipeline
    check_admin_permissions(path, content, findings);
}

fn check_admin_permissions(path: &Path, content: &str, findings: &mut Vec<Finding>) {
    let admin_re = Regex::new(r"(?i)(hudson\.model\.Hudson\.Administer|Jenkins\.ADMINISTER)").unwrap();

    for (line_num, line) in content.lines().enumerate() {
        if admin_re.is_match(line) {
            findings.push(
                Finding::new(
                    "KC-306".to_string(),
                    "Jenkins admin permission check in pipeline".to_string(),
                    Severity::High,
                )
                .with_file(path.to_path_buf())
                .with_line((line_num + 1) as u32)
                .with_evidence(line.trim().to_string())
                .with_description(
                    "Pipeline code referencing admin permissions may indicate privilege escalation attempts."
                        .to_string(),
                )
                .with_remediation(
                    "Pipelines should not check or require admin permissions. Use role-based access control."
                        .to_string(),
                )
                .with_cwe(269),
            );
        }
    }
}
