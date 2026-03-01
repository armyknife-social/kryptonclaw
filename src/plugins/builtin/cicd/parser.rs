use crate::core::{Finding, Severity};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;

/// Parsed GitHub Actions workflow (best-effort, falls back gracefully).
#[derive(Debug, Deserialize)]
pub struct ParsedWorkflow {
    pub name: Option<String>,
    pub on: Option<serde_yaml::Value>,
    pub permissions: Option<serde_yaml::Value>,
    pub jobs: Option<HashMap<String, Job>>,
}

#[derive(Debug, Deserialize)]
pub struct Job {
    #[serde(rename = "runs-on")]
    pub runs_on: Option<serde_yaml::Value>,
    pub permissions: Option<serde_yaml::Value>,
    pub steps: Option<Vec<Step>>,
    pub environment: Option<serde_yaml::Value>,
    pub secrets: Option<serde_yaml::Value>,
    pub uses: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct Step {
    pub name: Option<String>,
    pub uses: Option<String>,
    pub run: Option<String>,
    #[serde(rename = "with")]
    pub with_params: Option<HashMap<String, serde_yaml::Value>>,
    pub env: Option<HashMap<String, serde_yaml::Value>>,
}

/// Try to parse a workflow YAML into structured form.
/// Returns None if parsing fails (malformed YAML is common in attack scenarios).
pub fn parse_workflow(content: &str) -> Option<ParsedWorkflow> {
    serde_yaml::from_str(content).ok()
}

/// Apply structural analysis rules that require parsed YAML.
/// These complement the regex rules with deeper semantic checks.
pub fn apply_structural_rules(
    path: &Path,
    workflow: &ParsedWorkflow,
    findings: &mut Vec<Finding>,
) {
    check_pull_request_target_checkout(path, workflow, findings);
    check_composite_input_injection(path, workflow, findings);
    check_workflow_dispatch_defaults(path, workflow, findings);
}

/// KC-100 enhancement: Detect pull_request_target + checkout of PR code in same job.
/// This is the exact HackerBot-Claw attack pattern.
fn check_pull_request_target_checkout(
    path: &Path,
    workflow: &ParsedWorkflow,
    findings: &mut Vec<Finding>,
) {
    // Check if workflow triggers on pull_request_target
    let has_prt = match &workflow.on {
        Some(serde_yaml::Value::Mapping(map)) => {
            map.keys().any(|k| {
                k.as_str()
                    .map(|s| s == "pull_request_target")
                    .unwrap_or(false)
            })
        }
        Some(serde_yaml::Value::String(s)) => s == "pull_request_target",
        Some(serde_yaml::Value::Sequence(seq)) => seq.iter().any(|v| {
            v.as_str()
                .map(|s| s == "pull_request_target")
                .unwrap_or(false)
        }),
        _ => false,
    };

    if !has_prt {
        return;
    }

    // Check if any job checks out PR code (actions/checkout with ref: ${{ github.event.pull_request.head.sha }})
    if let Some(jobs) = &workflow.jobs {
        for (job_name, job) in jobs {
            if let Some(steps) = &job.steps {
                let has_checkout = steps.iter().any(|s| {
                    s.uses
                        .as_ref()
                        .map(|u| u.starts_with("actions/checkout"))
                        .unwrap_or(false)
                });

                let checks_out_pr_ref = steps.iter().any(|s| {
                    if let Some(with) = &s.with_params {
                        with.get("ref")
                            .and_then(|v| v.as_str())
                            .map(|r| {
                                r.contains("github.event.pull_request.head")
                                    || r.contains("github.head_ref")
                            })
                            .unwrap_or(false)
                    } else {
                        false
                    }
                });

                if has_checkout && checks_out_pr_ref {
                    findings.push(
                        Finding::new(
                            "KC-100".to_string(),
                            "pull_request_target with PR code checkout (HackerBot-Claw pattern)"
                                .to_string(),
                            Severity::Critical,
                        )
                        .with_file(path.to_path_buf())
                        .with_line(1)
                        .with_description(format!(
                            "Job '{}' uses pull_request_target trigger AND checks out PR code. \
                             This grants the PR author write access to the repo and all secrets.",
                            job_name
                        ))
                        .with_remediation(
                            "Never checkout PR code in pull_request_target workflows. \
                             If needed, use a two-workflow pattern: pull_request for untrusted code, \
                             workflow_run for privileged operations."
                                .to_string(),
                        )
                        .with_cwe(863),
                    );
                }
            }
        }
    }
}

/// KC-008: Detect composite action inputs used directly in run: steps.
fn check_composite_input_injection(
    path: &Path,
    workflow: &ParsedWorkflow,
    findings: &mut Vec<Finding>,
) {
    if let Some(jobs) = &workflow.jobs {
        for (_job_name, job) in jobs {
            if let Some(steps) = &job.steps {
                for step in steps {
                    if let Some(run_cmd) = &step.run {
                        // Check for direct input interpolation in run commands
                        if run_cmd.contains("${{ inputs.") || run_cmd.contains("${{inputs.") {
                            findings.push(
                                Finding::new(
                                    "KC-008".to_string(),
                                    "Composite action input injection in run step".to_string(),
                                    Severity::High,
                                )
                                .with_file(path.to_path_buf())
                                .with_line(1)
                                .with_evidence(
                                    run_cmd
                                        .lines()
                                        .find(|l| l.contains("inputs."))
                                        .unwrap_or(run_cmd)
                                        .trim()
                                        .to_string(),
                                )
                                .with_description(
                                    "Direct interpolation of ${{ inputs.* }} in run: steps enables injection attacks."
                                        .to_string(),
                                )
                                .with_remediation(
                                    "Pass inputs via environment variables: env: INPUT_VAR: ${{ inputs.my_input }}, then use $INPUT_VAR in the script."
                                        .to_string(),
                                )
                                .with_cwe(20),
                            );
                        }
                    }
                }
            }
        }
    }
}

/// Check for workflow_dispatch with default values that could be abused.
fn check_workflow_dispatch_defaults(
    path: &Path,
    workflow: &ParsedWorkflow,
    findings: &mut Vec<Finding>,
) {
    let has_dispatch = match &workflow.on {
        Some(serde_yaml::Value::Mapping(map)) => map.keys().any(|k| {
            k.as_str()
                .map(|s| s == "workflow_dispatch")
                .unwrap_or(false)
        }),
        _ => false,
    };

    if !has_dispatch {
        return;
    }

    // Check if any job uses dispatch inputs directly in run: steps
    if let Some(jobs) = &workflow.jobs {
        for (_job_name, job) in jobs {
            if let Some(steps) = &job.steps {
                for step in steps {
                    if let Some(run_cmd) = &step.run {
                        if run_cmd.contains("${{ github.event.inputs.")
                            || run_cmd.contains("${{github.event.inputs.")
                        {
                            findings.push(
                                Finding::new(
                                    "KC-101".to_string(),
                                    "workflow_dispatch input used in run step".to_string(),
                                    Severity::High,
                                )
                                .with_file(path.to_path_buf())
                                .with_line(1)
                                .with_evidence(
                                    run_cmd
                                        .lines()
                                        .find(|l| l.contains("github.event.inputs."))
                                        .unwrap_or(run_cmd)
                                        .trim()
                                        .to_string(),
                                )
                                .with_description(
                                    "workflow_dispatch inputs are user-controlled and can inject commands when used in run: steps."
                                        .to_string(),
                                )
                                .with_remediation(
                                    "Pass dispatch inputs via environment variables: env: MY_INPUT: ${{ github.event.inputs.name }}"
                                        .to_string(),
                                )
                                .with_cwe(78),
                            );
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_simple_workflow() {
        let yaml = r#"
name: CI
on:
  push:
    branches: [main]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test
"#;
        let parsed = parse_workflow(yaml);
        assert!(parsed.is_some());
        let w = parsed.unwrap();
        assert_eq!(w.name, Some("CI".to_string()));
        assert!(w.jobs.is_some());
        let jobs = w.jobs.unwrap();
        assert!(jobs.contains_key("build"));
    }

    #[test]
    fn test_parse_malformed_yaml_returns_none() {
        let yaml = "this is not: valid: yaml: {{{}}}";
        let parsed = parse_workflow(yaml);
        assert!(parsed.is_none());
    }

    #[test]
    fn test_detect_prt_checkout() {
        let yaml = r#"
name: Vulnerable
on:
  pull_request_target:
    types: [opened, synchronize]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm test
"#;
        let parsed = parse_workflow(yaml).unwrap();
        let mut findings = Vec::new();
        apply_structural_rules(Path::new(".github/workflows/ci.yml"), &parsed, &mut findings);
        assert!(findings.iter().any(|f| f.id == "KC-100"
            && f.title.contains("HackerBot-Claw")));
    }

    #[test]
    fn test_detect_input_injection() {
        let yaml = r#"
name: Build
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ inputs.name }}"
"#;
        let parsed = parse_workflow(yaml).unwrap();
        let mut findings = Vec::new();
        apply_structural_rules(Path::new(".github/workflows/ci.yml"), &parsed, &mut findings);
        assert!(findings.iter().any(|f| f.id == "KC-008"));
    }
}
