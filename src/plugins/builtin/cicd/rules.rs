use crate::core::{Finding, Severity};
use lazy_static::lazy_static;
use regex::Regex;
use serde::Serialize;
use std::path::Path;

/// Rule metadata for CLI/MCP display.
#[derive(Debug, Clone, Serialize)]
pub struct RuleInfo {
    pub id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub cwe_ids: Vec<u32>,
    pub remediation: String,
}

/// Return metadata for all KC-* rules.
pub fn all_rules() -> Vec<RuleInfo> {
    vec![
        RuleInfo {
            id: "KC-001".into(),
            title: "workflow_run trigger (privilege escalation chain)".into(),
            description: "workflow_run executes in the context of the default branch with access to secrets, even when triggered by a fork PR workflow.".into(),
            severity: Severity::High,
            cwe_ids: vec![269],
            remediation: "Validate the triggering workflow's conclusions and limit permissions. Never checkout untrusted code in workflow_run.".into(),
        },
        RuleInfo {
            id: "KC-002".into(),
            title: "Unpinned action reference (branch/tag instead of SHA)".into(),
            description: "Using actions/checkout@main or @v4 instead of a full SHA allows the action to be modified after your workflow pins it.".into(),
            severity: Severity::High,
            cwe_ids: vec![829],
            remediation: "Pin actions to a full commit SHA: uses: actions/checkout@<full-sha>".into(),
        },
        RuleInfo {
            id: "KC-003".into(),
            title: "Mutable tag ref (e.g., @v4 instead of @v4.1.1 or full SHA)".into(),
            description: "Short version tags like @v4 are mutable and can be force-pushed to point to a different commit.".into(),
            severity: Severity::Medium,
            cwe_ids: vec![829],
            remediation: "Use exact version tags (@v4.1.1) or full commit SHAs instead of short tags.".into(),
        },
        RuleInfo {
            id: "KC-004".into(),
            title: "Artifact upload/download without verification".into(),
            description: "actions/upload-artifact and download-artifact without checksum verification allows artifact poisoning between workflow runs.".into(),
            severity: Severity::Medium,
            cwe_ids: vec![494],
            remediation: "Add checksum verification after downloading artifacts. Consider using SLSA provenance for artifacts.".into(),
        },
        RuleInfo {
            id: "KC-005".into(),
            title: "actions/github-script with user-controlled input".into(),
            description: "github-script executes JavaScript with full GITHUB_TOKEN access. Injecting user-controlled data enables code execution.".into(),
            severity: Severity::Critical,
            cwe_ids: vec![94],
            remediation: "Never interpolate user-controlled inputs into github-script. Use environment variables and validate/sanitize inputs.".into(),
        },
        RuleInfo {
            id: "KC-006".into(),
            title: "Self-hosted runner usage (escape risk)".into(),
            description: "Self-hosted runners persist state between jobs. A compromised job can install backdoors that affect subsequent jobs.".into(),
            severity: Severity::Medium,
            cwe_ids: vec![250],
            remediation: "Use ephemeral self-hosted runners or GitHub-hosted runners. If using persistent runners, run untrusted code in containers.".into(),
        },
        RuleInfo {
            id: "KC-007".into(),
            title: "Missing permissions block (defaults to write-all)".into(),
            description: "Without an explicit permissions block, GITHUB_TOKEN gets read+write access to all scopes in many configurations.".into(),
            severity: Severity::Medium,
            cwe_ids: vec![269],
            remediation: "Add a top-level permissions block with least-privilege scopes: permissions: { contents: read }".into(),
        },
        RuleInfo {
            id: "KC-008".into(),
            title: "Composite action with unvalidated inputs".into(),
            description: "Composite actions that use ${{ inputs.* }} in run: steps without validation are vulnerable to injection.".into(),
            severity: Severity::High,
            cwe_ids: vec![20],
            remediation: "Validate and sanitize all inputs in composite actions. Pass inputs via environment variables, not direct interpolation.".into(),
        },
        RuleInfo {
            id: "KC-009".into(),
            title: "Reusable workflow with secrets: inherit".into(),
            description: "secrets: inherit passes ALL repository secrets to the called workflow, violating least-privilege.".into(),
            severity: Severity::High,
            cwe_ids: vec![200],
            remediation: "Explicitly pass only required secrets: secrets: { MY_SECRET: ${{ secrets.MY_SECRET }} }".into(),
        },
        RuleInfo {
            id: "KC-010".into(),
            title: "GITHUB_TOKEN permissions escalation via write-all".into(),
            description: "permissions: write-all grants the GITHUB_TOKEN full read/write to all scopes including packages, deployments, and admin.".into(),
            severity: Severity::High,
            cwe_ids: vec![269],
            remediation: "Use granular permissions: permissions: { contents: read, pull-requests: write }".into(),
        },
        RuleInfo {
            id: "KC-011".into(),
            title: "Expanded context object injection".into(),
            description: "GitHub context objects like github.event.discussion.body, github.event.pages.*.page_name are attacker-controlled and can inject commands.".into(),
            severity: Severity::High,
            cwe_ids: vec![94],
            remediation: "Never use attacker-controlled context objects in run: steps. Assign to env vars first and quote properly.".into(),
        },
        RuleInfo {
            id: "KC-012".into(),
            title: "Environment URL injection".into(),
            description: "environment.url can be set by the workflow and displayed in the GitHub UI, enabling phishing via controlled deployment URLs.".into(),
            severity: Severity::Medium,
            cwe_ids: vec![601],
            remediation: "Validate environment URLs against an allowlist. Don't let user-controlled inputs set environment URLs.".into(),
        },
        RuleInfo {
            id: "KC-013".into(),
            title: "Cache poisoning via predictable cache keys".into(),
            description: "actions/cache with predictable keys (e.g., based only on OS) allows a malicious PR to poison the cache for subsequent runs.".into(),
            severity: Severity::Medium,
            cwe_ids: vec![345],
            remediation: "Include content hashes in cache keys: key: ${{ runner.os }}-${{ hashFiles('**/lockfiles') }}".into(),
        },
        RuleInfo {
            id: "KC-014".into(),
            title: "OIDC token over-scoping (cloud provider access)".into(),
            description: "Overly permissive OIDC token claims can grant cloud provider access beyond what the workflow needs.".into(),
            severity: Severity::High,
            cwe_ids: vec![269],
            remediation: "Scope OIDC subject claims to specific repos, branches, and environments. Use conditions in cloud IAM policies.".into(),
        },
        // Original rules re-IDed into KC namespace
        RuleInfo {
            id: "KC-100".into(),
            title: "pull_request_target trigger".into(),
            description: "pull_request_target runs with write access and secrets from the base repo.".into(),
            severity: Severity::Critical,
            cwe_ids: vec![863],
            remediation: "Use pull_request trigger instead. If pull_request_target is needed, never checkout PR code.".into(),
        },
        RuleInfo {
            id: "KC-101".into(),
            title: "Untrusted input in GitHub Actions expression".into(),
            description: "User-controlled input directly in expression context enables injection attacks.".into(),
            severity: Severity::High,
            cwe_ids: vec![94],
            remediation: "Use environment variables instead of direct interpolation: env: TITLE: ${{ github.event.pull_request.title }}".into(),
        },
        RuleInfo {
            id: "KC-102".into(),
            title: "CI secret exfiltration via curl/wget".into(),
            description: "Secrets are being sent to an external endpoint via HTTP.".into(),
            severity: Severity::Critical,
            cwe_ids: vec![200],
            remediation: "Never pass secrets directly to curl/wget. Use official action integrations for external services.".into(),
        },
        RuleInfo {
            id: "KC-103".into(),
            title: "Reverse shell in CI pipeline".into(),
            description: "Netcat or bash /dev/tcp used for network connections in CI.".into(),
            severity: Severity::Critical,
            cwe_ids: vec![78],
            remediation: "Remove reverse shell patterns. Investigate for compromise.".into(),
        },
        RuleInfo {
            id: "KC-104".into(),
            title: "Pipe curl/wget to shell in CI".into(),
            description: "Downloading and executing remote scripts is a supply chain risk.".into(),
            severity: Severity::High,
            cwe_ids: vec![829],
            remediation: "Download scripts first, verify checksums, then execute.".into(),
        },
        RuleInfo {
            id: "KC-105".into(),
            title: "ACTIONS_RUNTIME_TOKEN exposure".into(),
            description: "ACTIONS_RUNTIME_TOKEN provides access to Actions cache and artifacts.".into(),
            severity: Severity::High,
            cwe_ids: vec![200],
            remediation: "Don't expose ACTIONS_RUNTIME_TOKEN in logs or pass it to untrusted processes.".into(),
        },
    ]
}

lazy_static! {
    /// Generic CI/CD patterns (all platforms).
    static ref GENERIC_PATTERNS: Vec<RegexRule> = vec![
        RegexRule {
            id: "KC-102",
            regex: Regex::new(r"curl\s+.*\$\{?\{?\s*secrets\.").unwrap(),
            title: "CI secret exfiltration via curl",
            severity: Severity::Critical,
            description: "Secrets are being sent to an external endpoint. CWE-200.",
            remediation: "Never pass secrets directly to curl. Use official action integrations.",
            cwe_ids: &[200],
        },
        RegexRule {
            id: "KC-102",
            regex: Regex::new(r"wget\s+.*\$\{?\{?\s*secrets\.").unwrap(),
            title: "CI secret exfiltration via wget",
            severity: Severity::Critical,
            description: "Secrets are being sent to an external endpoint. CWE-200.",
            remediation: "Never pass secrets directly to wget. Use official action integrations.",
            cwe_ids: &[200],
        },
        RegexRule {
            id: "KC-103",
            regex: Regex::new(r"(?i)(nc|ncat|netcat)\s+(-e|-c)").unwrap(),
            title: "Netcat reverse shell in CI pipeline",
            severity: Severity::Critical,
            description: "Netcat with -e/-c flag creates a reverse shell.",
            remediation: "Remove reverse shell patterns. Investigate for compromise.",
            cwe_ids: &[78],
        },
        RegexRule {
            id: "KC-103",
            regex: Regex::new(r"/dev/tcp/").unwrap(),
            title: "Bash reverse shell via /dev/tcp in CI",
            severity: Severity::Critical,
            description: "Bash /dev/tcp used for network connection, common reverse shell pattern.",
            remediation: "Remove /dev/tcp references. Investigate for compromise.",
            cwe_ids: &[78],
        },
        RegexRule {
            id: "KC-104",
            regex: Regex::new(r"(?i)curl\s+.*\|\s*(ba)?sh").unwrap(),
            title: "Pipe curl to shell in CI pipeline",
            severity: Severity::High,
            description: "Downloading and executing remote scripts in CI is a supply chain risk.",
            remediation: "Download scripts first, verify checksums, then execute.",
            cwe_ids: &[829],
        },
        RegexRule {
            id: "KC-104",
            regex: Regex::new(r"(?i)wget\s+.*\|\s*(ba)?sh").unwrap(),
            title: "Pipe wget to shell in CI pipeline",
            severity: Severity::High,
            description: "Downloading and executing remote scripts in CI is a supply chain risk.",
            remediation: "Download scripts first, verify checksums, then execute.",
            cwe_ids: &[829],
        },
    ];
}

pub struct RegexRule {
    pub id: &'static str,
    pub regex: Regex,
    pub title: &'static str,
    pub severity: Severity,
    pub description: &'static str,
    pub remediation: &'static str,
    pub cwe_ids: &'static [u32],
}

/// Apply generic rules (all CI platforms).
pub fn apply_generic_rules(path: &Path, content: &str, findings: &mut Vec<Finding>) {
    apply_regex_rules(path, content, &GENERIC_PATTERNS, findings);
}

/// Core regex matching engine.
pub fn apply_regex_rules(
    path: &Path,
    content: &str,
    rules: &[RegexRule],
    findings: &mut Vec<Finding>,
) {
    for (line_num, line) in content.lines().enumerate() {
        for rule in rules.iter() {
            if rule.regex.is_match(line) {
                findings.push(
                    Finding::new(rule.id.to_string(), rule.title.to_string(), rule.severity)
                        .with_file(path.to_path_buf())
                        .with_line((line_num + 1) as u32)
                        .with_evidence(line.trim().to_string())
                        .with_description(rule.description.to_string())
                        .with_remediation(rule.remediation.to_string())
                        .with_cwe_ids(rule.cwe_ids),
                );
            }
        }
    }
}

/// Helper trait to add multiple CWEs at once.
trait FindingCweExt {
    fn with_cwe_ids(self, ids: &[u32]) -> Self;
}

impl FindingCweExt for Finding {
    fn with_cwe_ids(mut self, ids: &[u32]) -> Self {
        self.cwe_ids.extend_from_slice(ids);
        self
    }
}
