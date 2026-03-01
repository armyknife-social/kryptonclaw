use crate::core::{Finding, Severity};
use crate::plugins::builtin::cicd::rules::{apply_regex_rules, RegexRule};
use lazy_static::lazy_static;
use regex::Regex;
use std::path::Path;

lazy_static! {
    static ref GITHUB_ACTIONS_RULES: Vec<RegexRule> = vec![
        // KC-100: pull_request_target
        RegexRule {
            id: "KC-100",
            regex: Regex::new(r"(?i)pull_request_target").unwrap(),
            title: "GitHub Actions pull_request_target trigger",
            severity: Severity::Critical,
            description: "pull_request_target runs with write access and secrets from the base repo. Combined with actions/checkout of PR code, this enables code execution with elevated privileges.",
            remediation: "Use pull_request trigger instead. If pull_request_target is needed, never checkout PR code in the same job.",
            cwe_ids: &[863],
        },
        // KC-001: workflow_run
        RegexRule {
            id: "KC-001",
            regex: Regex::new(r"(?i)on:\s*\n\s*workflow_run:|^\s*workflow_run:").unwrap(),
            title: "workflow_run trigger (privilege escalation chain)",
            severity: Severity::High,
            description: "workflow_run executes in the context of the default branch with access to secrets, even when triggered by a fork PR workflow.",
            remediation: "Validate the triggering workflow's conclusions and limit permissions. Never checkout untrusted code in workflow_run.",
            cwe_ids: &[269],
        },
        // KC-010: write-all permissions
        RegexRule {
            id: "KC-010",
            regex: Regex::new(r"(?i)permissions:\s*write-all").unwrap(),
            title: "GITHUB_TOKEN permissions escalation via write-all",
            severity: Severity::High,
            description: "write-all grants the GITHUB_TOKEN full read/write access to all scopes.",
            remediation: "Use granular permissions: permissions: { contents: read, pull-requests: write }",
            cwe_ids: &[269],
        },
        // KC-101: untrusted input in expressions
        RegexRule {
            id: "KC-101",
            regex: Regex::new(r"(?i)\$\{\{\s*github\.event\.(issue|pull_request|comment)\.body\s*\}\}").unwrap(),
            title: "Untrusted input in GitHub Actions expression",
            severity: Severity::High,
            description: "User-controlled input directly in expression context enables injection attacks.",
            remediation: "Use environment variables: env: BODY: ${{ github.event.issue.body }}, then use $BODY in scripts.",
            cwe_ids: &[94],
        },
        RegexRule {
            id: "KC-101",
            regex: Regex::new(r"(?i)\$\{\{\s*github\.event\.pull_request\.title\s*\}\}").unwrap(),
            title: "PR title injection in GitHub Actions",
            severity: Severity::High,
            description: "PR titles are attacker-controlled and can inject commands when used in run: steps.",
            remediation: "Pass via environment variable: env: PR_TITLE: ${{ github.event.pull_request.title }}",
            cwe_ids: &[78],
        },
        RegexRule {
            id: "KC-101",
            regex: Regex::new(r"(?i)\$\{\{\s*github\.head_ref\s*\}\}").unwrap(),
            title: "Branch name injection in GitHub Actions",
            severity: Severity::Medium,
            description: "Branch names are attacker-controlled in fork PRs and can inject commands.",
            remediation: "Pass via environment variable: env: BRANCH: ${{ github.head_ref }}",
            cwe_ids: &[78],
        },
        // KC-011: expanded context object injection
        RegexRule {
            id: "KC-011",
            regex: Regex::new(r"(?i)\$\{\{\s*github\.event\.(discussion\.body|discussion\.title|pages\.\*\.page_name|review\.body|review_comment\.body)\s*\}\}").unwrap(),
            title: "Expanded context object injection",
            severity: Severity::High,
            description: "Expanded GitHub context objects are attacker-controlled and can inject commands.",
            remediation: "Never interpolate these directly in run: steps. Use environment variables.",
            cwe_ids: &[94],
        },
        // KC-005: github-script with user input
        RegexRule {
            id: "KC-005",
            regex: Regex::new(r"(?i)uses:\s*actions/github-script.*\n.*\$\{\{.*github\.event").unwrap(),
            title: "actions/github-script with user-controlled input",
            severity: Severity::Critical,
            description: "github-script executes JavaScript with full GITHUB_TOKEN access. Injecting user-controlled data enables code execution.",
            remediation: "Never interpolate user inputs into github-script. Use environment variables and validate inputs.",
            cwe_ids: &[94],
        },
        // KC-009: secrets inherit
        RegexRule {
            id: "KC-009",
            regex: Regex::new(r"(?i)secrets:\s*inherit").unwrap(),
            title: "Reusable workflow with secrets: inherit",
            severity: Severity::High,
            description: "secrets: inherit passes ALL repository secrets to the called workflow, violating least-privilege.",
            remediation: "Explicitly pass only required secrets: secrets: { MY_SECRET: ${{ secrets.MY_SECRET }} }",
            cwe_ids: &[200],
        },
        // KC-105: ACTIONS_RUNTIME_TOKEN
        RegexRule {
            id: "KC-105",
            regex: Regex::new(r"(?i)ACTIONS_RUNTIME_TOKEN").unwrap(),
            title: "GitHub Actions runtime token exposure",
            severity: Severity::High,
            description: "ACTIONS_RUNTIME_TOKEN provides access to the Actions cache and artifacts.",
            remediation: "Don't expose ACTIONS_RUNTIME_TOKEN in logs or pass it to untrusted processes.",
            cwe_ids: &[200],
        },
        // KC-006: self-hosted runner
        RegexRule {
            id: "KC-006",
            regex: Regex::new(r"(?i)runs-on:\s*self-hosted").unwrap(),
            title: "Self-hosted runner usage (escape risk)",
            severity: Severity::Medium,
            description: "Self-hosted runners persist state between jobs. A compromised job can install backdoors.",
            remediation: "Use ephemeral self-hosted runners or GitHub-hosted runners for untrusted code.",
            cwe_ids: &[250],
        },
        // KC-012: environment URL injection
        RegexRule {
            id: "KC-012",
            regex: Regex::new(r"(?i)environment:\s*\n\s*url:\s*\$\{\{").unwrap(),
            title: "Environment URL injection",
            severity: Severity::Medium,
            description: "environment.url can be set by the workflow and displayed in the GitHub UI, enabling phishing.",
            remediation: "Validate environment URLs against an allowlist.",
            cwe_ids: &[601],
        },
    ];
}

/// Apply GitHub Actions specific rules.
pub fn apply_rules(path: &Path, content: &str, findings: &mut Vec<Finding>) {
    apply_regex_rules(path, content, &GITHUB_ACTIONS_RULES, findings);

    // KC-002: Unpinned actions + KC-003: Mutable tag refs
    check_unpinned_actions(path, content, findings);

    // KC-004: Artifact upload/download
    check_artifact_usage(path, content, findings);

    // KC-013: Cache poisoning
    check_cache_usage(path, content, findings);

    // KC-014: OIDC token scoping
    check_oidc_usage(path, content, findings);

    // KC-007: Missing permissions block
    check_missing_permissions(path, content, findings);
}

fn check_unpinned_actions(path: &Path, content: &str, findings: &mut Vec<Finding>) {
    let uses_re = Regex::new(r"uses:\s*([^@\s]+)@(\S+)").unwrap();

    for (line_num, line) in content.lines().enumerate() {
        if let Some(caps) = uses_re.captures(line) {
            let action = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            let ref_str = caps.get(2).map(|m| m.as_str()).unwrap_or("");

            // Skip local actions (./path)
            if action.starts_with('.') {
                continue;
            }

            // Check if ref is a branch name (not a tag or SHA)
            let is_branch = ref_str == "main"
                || ref_str == "master"
                || ref_str == "develop"
                || ref_str == "dev";

            if is_branch {
                findings.push(
                    Finding::new(
                        "KC-002".to_string(),
                        "Unpinned action reference (branch)".to_string(),
                        Severity::High,
                    )
                    .with_file(path.to_path_buf())
                    .with_line((line_num + 1) as u32)
                    .with_evidence(line.trim().to_string())
                    .with_description(format!(
                        "Action {}@{} uses a mutable branch reference. Pin to a full SHA.",
                        action, ref_str
                    ))
                    .with_remediation("Pin to a full commit SHA: uses: action@<40-char-sha>".to_string())
                    .with_cwe(829),
                );
                continue;
            }

            // KC-003: Mutable tag ref (short version tag like @v4)
            let is_sha = ref_str.len() >= 40 && ref_str.chars().all(|c| c.is_ascii_hexdigit());
            let is_exact_version = Regex::new(r"^v?\d+\.\d+\.\d+").unwrap().is_match(ref_str);

            if !is_sha && !is_exact_version {
                // It's a short tag like @v4 or @v3
                let is_short_tag = Regex::new(r"^v?\d+$").unwrap().is_match(ref_str);
                if is_short_tag {
                    findings.push(
                        Finding::new(
                            "KC-003".to_string(),
                            "Mutable tag ref".to_string(),
                            Severity::Medium,
                        )
                        .with_file(path.to_path_buf())
                        .with_line((line_num + 1) as u32)
                        .with_evidence(line.trim().to_string())
                        .with_description(format!(
                            "Action {}@{} uses a short mutable tag. Use exact version or full SHA.",
                            action, ref_str
                        ))
                        .with_remediation("Use exact version tag (e.g., @v4.1.1) or full commit SHA.".to_string())
                        .with_cwe(829),
                    );
                }
            }
        }
    }
}

fn check_artifact_usage(path: &Path, content: &str, findings: &mut Vec<Finding>) {
    let download_re =
        Regex::new(r"(?i)uses:\s*(actions/download-artifact|actions/upload-artifact)").unwrap();

    for (line_num, line) in content.lines().enumerate() {
        if download_re.is_match(line) {
            // Check if there's a checksum verification nearby (rough heuristic)
            let context_window = content
                .lines()
                .skip(line_num.saturating_sub(2))
                .take(10)
                .collect::<Vec<_>>()
                .join("\n");

            if !context_window.contains("sha256")
                && !context_window.contains("checksum")
                && !context_window.contains("digest")
            {
                findings.push(
                    Finding::new(
                        "KC-004".to_string(),
                        "Artifact upload/download without verification".to_string(),
                        Severity::Medium,
                    )
                    .with_file(path.to_path_buf())
                    .with_line((line_num + 1) as u32)
                    .with_evidence(line.trim().to_string())
                    .with_description(
                        "Artifacts without checksum verification can be poisoned between workflow runs."
                            .to_string(),
                    )
                    .with_remediation(
                        "Add checksum verification after downloading artifacts.".to_string(),
                    )
                    .with_cwe(494),
                );
            }
        }
    }
}

fn check_cache_usage(path: &Path, content: &str, findings: &mut Vec<Finding>) {
    let cache_re = Regex::new(r"(?i)uses:\s*actions/cache").unwrap();
    let predictable_key_re = Regex::new(r"key:\s*\$\{\{\s*runner\.os\s*\}\}\s*$").unwrap();

    for (line_num, line) in content.lines().enumerate() {
        if cache_re.is_match(line) {
            // Look for key: in nearby lines
            let nearby = content
                .lines()
                .skip(line_num)
                .take(5)
                .collect::<Vec<_>>()
                .join("\n");

            if predictable_key_re.is_match(&nearby) {
                findings.push(
                    Finding::new(
                        "KC-013".to_string(),
                        "Cache poisoning via predictable cache keys".to_string(),
                        Severity::Medium,
                    )
                    .with_file(path.to_path_buf())
                    .with_line((line_num + 1) as u32)
                    .with_evidence(line.trim().to_string())
                    .with_description(
                        "Cache key based only on runner.os is predictable and can be poisoned."
                            .to_string(),
                    )
                    .with_remediation(
                        "Include content hashes: key: ${{ runner.os }}-${{ hashFiles('**/lockfiles') }}"
                            .to_string(),
                    )
                    .with_cwe(345),
                );
            }
        }
    }
}

fn check_oidc_usage(path: &Path, content: &str, findings: &mut Vec<Finding>) {
    let oidc_re = Regex::new(r"(?i)id-token:\s*write").unwrap();

    for (line_num, line) in content.lines().enumerate() {
        if oidc_re.is_match(line) {
            findings.push(
                Finding::new(
                    "KC-014".to_string(),
                    "OIDC token scope (id-token: write)".to_string(),
                    Severity::High,
                )
                .with_file(path.to_path_buf())
                .with_line((line_num + 1) as u32)
                .with_evidence(line.trim().to_string())
                .with_description(
                    "OIDC id-token: write enables requesting tokens for cloud providers. Ensure claims are scoped appropriately."
                        .to_string(),
                )
                .with_remediation(
                    "Scope OIDC subject claims to specific repos, branches, and environments in cloud IAM policies."
                        .to_string(),
                )
                .with_cwe(269),
            );
        }
    }
}

fn check_missing_permissions(path: &Path, content: &str, findings: &mut Vec<Finding>) {
    // Only check if it looks like a GitHub Actions workflow
    if !content.contains("runs-on:") || !content.contains("jobs:") {
        return;
    }

    // Check for any permissions: block at the top level
    let has_permissions = content
        .lines()
        .any(|line| {
            let trimmed = line.trim();
            trimmed.starts_with("permissions:") && !line.starts_with(' ') && !line.starts_with('\t')
        });

    if !has_permissions {
        findings.push(
            Finding::new(
                "KC-007".to_string(),
                "Missing permissions block".to_string(),
                Severity::Medium,
            )
            .with_file(path.to_path_buf())
            .with_line(1)
            .with_description(
                "No top-level permissions block found. GITHUB_TOKEN may default to write-all."
                    .to_string(),
            )
            .with_remediation(
                "Add a top-level permissions block: permissions: { contents: read }".to_string(),
            )
            .with_cwe(269),
        );
    }
}
