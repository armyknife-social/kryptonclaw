pub mod github_actions;
pub mod gitlab_ci;
pub mod jenkins;
pub mod parser;
pub mod rules;

use crate::core::Finding;
use crate::plugins::traits::{PluginError, PluginReport, ScanContext, ScanPhase, SecurityPlugin};
use async_trait::async_trait;
use rules::RuleInfo;
use std::path::Path;
use std::time::Instant;

pub struct CicdScanner;

impl Default for CicdScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl CicdScanner {
    pub fn new() -> Self {
        Self
    }

    /// List all detection rules with metadata for CLI/MCP display.
    pub fn list_rules() -> Vec<RuleInfo> {
        rules::all_rules()
    }

    fn is_cicd_file(path: &Path) -> bool {
        let path_str = path.to_string_lossy().to_lowercase();
        let filename = path.file_name().and_then(|n| n.to_str()).unwrap_or("");

        // GitHub Actions
        if path_str.contains(".github/workflows/")
            && (path_str.ends_with(".yml") || path_str.ends_with(".yaml"))
        {
            return true;
        }
        // GitLab CI
        if filename == ".gitlab-ci.yml" || path_str.contains(".gitlab-ci") {
            return true;
        }
        // Jenkins
        if filename == "Jenkinsfile" || filename.starts_with("Jenkinsfile.") {
            return true;
        }
        // Travis
        if filename == ".travis.yml" {
            return true;
        }
        // CircleCI
        if path_str.contains(".circleci/")
            && (path_str.ends_with(".yml") || path_str.ends_with(".yaml"))
        {
            return true;
        }
        // Azure Pipelines
        if filename == "azure-pipelines.yml" || path_str.contains("azure-pipelines/") {
            return true;
        }
        false
    }

    fn is_cicd_content(path: &Path, content: &str) -> bool {
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext != "yml" && ext != "yaml" {
            return false;
        }
        if content.contains("runs-on:") && (content.contains("steps:") || content.contains("jobs:"))
        {
            return true;
        }
        if content.contains("stages:") && content.contains("script:") {
            return true;
        }
        false
    }

    fn detect_ci_type(path: &Path, content: Option<&str>) -> CiType {
        let path_str = path.to_string_lossy().to_lowercase();
        let filename = path.file_name().and_then(|n| n.to_str()).unwrap_or("");

        if path_str.contains(".github/workflows/") {
            CiType::GitHubActions
        } else if filename == ".gitlab-ci.yml" || path_str.contains(".gitlab-ci") {
            CiType::GitLabCi
        } else if filename == "Jenkinsfile" || filename.starts_with("Jenkinsfile.") {
            CiType::Jenkins
        } else if filename == ".travis.yml" {
            CiType::Travis
        } else if path_str.contains(".circleci/") {
            CiType::CircleCi
        } else if let Some(c) = content {
            if c.contains("runs-on:") && (c.contains("steps:") || c.contains("jobs:")) {
                CiType::GitHubActions
            } else if c.contains("stages:") && c.contains("script:") {
                CiType::GitLabCi
            } else {
                CiType::Unknown
            }
        } else {
            CiType::Unknown
        }
    }

    fn scan_content(path: &Path, content: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        let ci_type = Self::detect_ci_type(path, Some(content));

        // Apply generic patterns to all CI files
        rules::apply_generic_rules(path, content, &mut findings);

        // Apply CI-type-specific rules
        match ci_type {
            CiType::GitHubActions => {
                github_actions::apply_rules(path, content, &mut findings);
            }
            CiType::GitLabCi => {
                gitlab_ci::apply_rules(path, content, &mut findings);
            }
            CiType::Jenkins => {
                jenkins::apply_rules(path, content, &mut findings);
            }
            CiType::Travis | CiType::CircleCi | CiType::Unknown => {
                // Generic rules already applied
            }
        }

        // Try YAML-aware structural analysis for GitHub Actions
        if ci_type == CiType::GitHubActions {
            if let Some(parsed) = parser::parse_workflow(content) {
                parser::apply_structural_rules(path, &parsed, &mut findings);
            }
        }

        findings
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CiType {
    GitHubActions,
    GitLabCi,
    Jenkins,
    Travis,
    CircleCi,
    Unknown,
}

#[async_trait]
impl SecurityPlugin for CicdScanner {
    fn name(&self) -> &str {
        "cicd"
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn description(&self) -> &str {
        "Detect CI/CD pipeline poisoning, misconfigurations, and HackerBot-Claw attack patterns"
    }

    fn scan_phase(&self) -> ScanPhase {
        ScanPhase::All
    }

    async fn initialize(&mut self) -> Result<(), PluginError> {
        Ok(())
    }

    async fn scan(&self, context: &ScanContext<'_>) -> Result<PluginReport, PluginError> {
        let start = Instant::now();
        let mut report = PluginReport::new(self.name().to_string());

        let is_ci_by_path = Self::is_cicd_file(context.path);
        let is_ci_by_content = if !is_ci_by_path {
            context
                .file_content
                .map(|c| Self::is_cicd_content(context.path, &String::from_utf8_lossy(c)))
                .unwrap_or(false)
        } else {
            false
        };

        if !is_ci_by_path && !is_ci_by_content {
            report.duration_ms = start.elapsed().as_millis() as u64;
            return Ok(report);
        }

        if let Some(content) = context.file_content {
            let content_str = String::from_utf8_lossy(content);
            report.findings = Self::scan_content(context.path, &content_str);
            report.scanned_files = 1;
        }

        report.duration_ms = start.elapsed().as_millis() as u64;
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::traits::ScanContext;
    use std::collections::HashMap;

    #[tokio::test]
    async fn test_pull_request_target() {
        let scanner = CicdScanner::new();
        let content = b"on:\n  pull_request_target:\n    types: [opened]";
        let context = ScanContext {
            path: Path::new(".github/workflows/ci.yml"),
            scan_phase: ScanPhase::PostExtract,
            file_content: Some(content),
            metadata: HashMap::new(),
        };
        let report = scanner.scan(&context).await.unwrap();
        assert!(!report.findings.is_empty());
        assert!(report
            .findings
            .iter()
            .any(|f| f.title.contains("pull_request_target")));
    }

    #[tokio::test]
    async fn test_curl_pipe_bash() {
        let scanner = CicdScanner::new();
        let content = b"run: curl -sL https://example.com/install.sh | bash";
        let context = ScanContext {
            path: Path::new(".github/workflows/build.yml"),
            scan_phase: ScanPhase::PostExtract,
            file_content: Some(content),
            metadata: HashMap::new(),
        };
        let report = scanner.scan(&context).await.unwrap();
        assert!(!report.findings.is_empty());
    }

    #[tokio::test]
    async fn test_non_ci_file_skipped() {
        let scanner = CicdScanner::new();
        let content = b"pull_request_target";
        let context = ScanContext {
            path: Path::new("src/main.rs"),
            scan_phase: ScanPhase::PostExtract,
            file_content: Some(content),
            metadata: HashMap::new(),
        };
        let report = scanner.scan(&context).await.unwrap();
        assert!(report.findings.is_empty());
    }

    #[tokio::test]
    async fn test_jenkins_grab() {
        let scanner = CicdScanner::new();
        let content = b"@Grab('org.apache.commons:commons-exec:1.3')";
        let context = ScanContext {
            path: Path::new("Jenkinsfile"),
            scan_phase: ScanPhase::PostExtract,
            file_content: Some(content),
            metadata: HashMap::new(),
        };
        let report = scanner.scan(&context).await.unwrap();
        assert!(!report.findings.is_empty());
    }

    #[tokio::test]
    async fn test_unpinned_action() {
        let scanner = CicdScanner::new();
        let content = b"    - uses: actions/checkout@main\n      with:\n        fetch-depth: 0";
        let context = ScanContext {
            path: Path::new(".github/workflows/ci.yml"),
            scan_phase: ScanPhase::PostExtract,
            file_content: Some(content),
            metadata: HashMap::new(),
        };
        let report = scanner.scan(&context).await.unwrap();
        assert!(report.findings.iter().any(|f| f.id == "KC-002"));
    }

    #[tokio::test]
    async fn test_mutable_tag_ref() {
        let scanner = CicdScanner::new();
        let content = b"    - uses: actions/checkout@v4";
        let context = ScanContext {
            path: Path::new(".github/workflows/ci.yml"),
            scan_phase: ScanPhase::PostExtract,
            file_content: Some(content),
            metadata: HashMap::new(),
        };
        let report = scanner.scan(&context).await.unwrap();
        assert!(report.findings.iter().any(|f| f.id == "KC-003"));
    }

    #[tokio::test]
    async fn test_missing_permissions() {
        let scanner = CicdScanner::new();
        let content = b"name: CI\non:\n  push:\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4";
        let context = ScanContext {
            path: Path::new(".github/workflows/ci.yml"),
            scan_phase: ScanPhase::PostExtract,
            file_content: Some(content),
            metadata: HashMap::new(),
        };
        let report = scanner.scan(&context).await.unwrap();
        assert!(report.findings.iter().any(|f| f.id == "KC-007"));
    }

    #[tokio::test]
    async fn test_secrets_inherit() {
        let scanner = CicdScanner::new();
        let content = b"    secrets: inherit";
        let context = ScanContext {
            path: Path::new(".github/workflows/ci.yml"),
            scan_phase: ScanPhase::PostExtract,
            file_content: Some(content),
            metadata: HashMap::new(),
        };
        let report = scanner.scan(&context).await.unwrap();
        assert!(report.findings.iter().any(|f| f.id == "KC-009"));
    }
}
