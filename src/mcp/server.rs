use crate::core::{Config, ScanEngine, ScanReport, Severity};
use crate::mcp::sanitizer::sanitize_output;
use crate::mcp::types::*;
use crate::output::sarif;
use crate::platform::github::GitHubClient;
use crate::plugins::builtin::cicd::CicdScanner;
use crate::plugins::builtin::skills::SkillsScanner;
use crate::scan::{api_scan, skill_scan};
use rmcp::handler::server::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::*;
use rmcp::{tool, tool_handler, tool_router, ErrorData as McpError, ServerHandler};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub struct KryptonclawMcpServer {
    work_dir: PathBuf,
    config: Config,
    last_scan: Arc<Mutex<Option<ScanReport>>>,
    tool_router: ToolRouter<Self>,
}

#[tool_router]
impl KryptonclawMcpServer {
    pub fn new(work_dir: PathBuf) -> Self {
        Self {
            work_dir,
            config: Config::default(),
            last_scan: Arc::new(Mutex::new(None)),
            tool_router: Self::tool_router(),
        }
    }

    /// Scan a single GitHub repo for CI/CD security issues via the Contents API.
    #[tool(
        description = "Scan a single GitHub repo for CI/CD security issues via the Contents API. Provide repo in owner/repo format."
    )]
    async fn kryptonclaw_scan_repo(
        &self,
        Parameters(params): Parameters<ScanRepoParams>,
    ) -> Result<CallToolResult, McpError> {
        let token = params
            .token
            .or_else(|| std::env::var("GITHUB_TOKEN").ok())
            .or_else(|| std::env::var("GH_TOKEN").ok())
            .unwrap_or_default();

        let parts: Vec<&str> = params.repo.splitn(2, '/').collect();
        if parts.len() != 2 {
            return Ok(CallToolResult::error(vec![Content::text(format!(
                "Invalid repo: {}. Expected owner/repo",
                params.repo
            ))]));
        }

        let client = GitHubClient::new(token);
        match api_scan::scan_repo_api(&client, parts[0], parts[1], &self.config).await {
            Ok(report) => {
                let text = crate::output::text::format_text(&report);
                *self.last_scan.lock().unwrap() = Some(report);
                Ok(CallToolResult::success(vec![Content::text(
                    sanitize_output(&text),
                )]))
            }
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Scan failed: {}",
                e
            ))])),
        }
    }

    /// Scan all repos in a GitHub organization for CI/CD security issues.
    #[tool(
        description = "Scan all repos in a GitHub organization for CI/CD security issues. Lists all org repos and scans their workflow files."
    )]
    async fn kryptonclaw_scan_org(
        &self,
        Parameters(params): Parameters<ScanOrgParams>,
    ) -> Result<CallToolResult, McpError> {
        let token = params
            .token
            .or_else(|| std::env::var("GITHUB_TOKEN").ok())
            .or_else(|| std::env::var("GH_TOKEN").ok())
            .unwrap_or_default();

        let concurrency = params.concurrency.unwrap_or(4);
        let client = GitHubClient::new(token);

        let repos = match client.list_all_org_repos(&params.org).await {
            Ok(r) => r,
            Err(e) => {
                return Ok(CallToolResult::error(vec![Content::text(format!(
                    "Failed to list repos: {}",
                    e
                ))]))
            }
        };

        let repo_pairs: Vec<(String, String)> = repos
            .iter()
            .map(|r| (r.owner.clone(), r.name.clone()))
            .collect();

        match crate::scan::batch::scan_batch(&client, repo_pairs, &self.config, concurrency, None)
            .await
        {
            Ok(report) => {
                let text = crate::output::text::format_text(&report);
                *self.last_scan.lock().unwrap() = Some(report);
                Ok(CallToolResult::success(vec![Content::text(
                    sanitize_output(&text),
                )]))
            }
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Org scan failed: {}",
                e
            ))])),
        }
    }

    /// Scan raw workflow YAML content for CI/CD security issues.
    #[tool(
        description = "Scan raw workflow YAML content for CI/CD security issues. Paste the full YAML content of a GitHub Actions workflow file."
    )]
    async fn kryptonclaw_scan_workflow(
        &self,
        Parameters(params): Parameters<ScanWorkflowParams>,
    ) -> Result<CallToolResult, McpError> {
        let file_path = params
            .file_path
            .unwrap_or_else(|| ".github/workflows/workflow.yml".to_string());
        let engine = ScanEngine::new(self.config.clone());

        match engine
            .scan_workflow_content(&params.content, &file_path, "inline")
            .await
        {
            Ok(report) => {
                let text = crate::output::text::format_text(&report);
                *self.last_scan.lock().unwrap() = Some(report);
                Ok(CallToolResult::success(vec![Content::text(text)]))
            }
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Scan failed: {}",
                e
            ))])),
        }
    }

    /// Scan ClawdHub/Clawdbot skill content or a skill repo for security issues.
    #[tool(
        description = "Scan ClawdHub/Clawdbot skill files for prompt injection, credential exfiltration, and malicious code. Provide raw SKILL.md content or a GitHub repo in owner/repo format."
    )]
    async fn kryptonclaw_scan_skill(
        &self,
        Parameters(params): Parameters<ScanSkillParams>,
    ) -> Result<CallToolResult, McpError> {
        if let Some(content) = params.content {
            let file_path = params.file_path.unwrap_or_else(|| "SKILL.md".to_string());
            let engine = ScanEngine::new(self.config.clone());

            match engine
                .scan_skill_content(&content, &file_path, "inline")
                .await
            {
                Ok(report) => {
                    let text = crate::output::text::format_text(&report);
                    *self.last_scan.lock().unwrap() = Some(report);
                    Ok(CallToolResult::success(vec![Content::text(text)]))
                }
                Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                    "Skill scan failed: {}",
                    e
                ))])),
            }
        } else if let Some(repo) = params.repo {
            let token = params
                .token
                .or_else(|| std::env::var("GITHUB_TOKEN").ok())
                .or_else(|| std::env::var("GH_TOKEN").ok())
                .unwrap_or_default();

            let parts: Vec<&str> = repo.splitn(2, '/').collect();
            if parts.len() != 2 {
                return Ok(CallToolResult::error(vec![Content::text(format!(
                    "Invalid repo: {}. Expected owner/repo",
                    repo
                ))]));
            }

            let client = GitHubClient::new(token);
            match skill_scan::scan_skill_repo_api(&client, parts[0], parts[1], &self.config).await
            {
                Ok(report) => {
                    let text = crate::output::text::format_text(&report);
                    *self.last_scan.lock().unwrap() = Some(report);
                    Ok(CallToolResult::success(vec![Content::text(
                        sanitize_output(&text),
                    )]))
                }
                Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                    "Skill repo scan failed: {}",
                    e
                ))])),
            }
        } else {
            Ok(CallToolResult::error(vec![Content::text(
                "Provide either 'content' (raw SKILL.md) or 'repo' (owner/repo) to scan.",
            )]))
        }
    }

    /// Query and filter findings from the last scan.
    #[tool(
        description = "Query and filter findings from the last scan. Optionally filter by minimum severity or file path pattern."
    )]
    async fn kryptonclaw_findings(
        &self,
        Parameters(params): Parameters<FindingsParams>,
    ) -> Result<CallToolResult, McpError> {
        let scan = self.last_scan.lock().unwrap();
        let Some(report) = scan.as_ref() else {
            return Ok(CallToolResult::error(vec![Content::text(
                "No scan results cached. Run a scan first.",
            )]));
        };

        let min_sev = params
            .min_severity
            .and_then(|s| Severity::parse_str(&s))
            .unwrap_or(Severity::Low);

        let mut findings: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.severity >= min_sev)
            .collect();

        if let Some(ref pattern) = params.file_pattern {
            findings.retain(|f| {
                f.file_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().contains(pattern.as_str()))
                    .unwrap_or(false)
            });
        }

        let text = serde_json::to_string_pretty(&findings).unwrap_or_else(|_| "[]".to_string());
        Ok(CallToolResult::success(vec![Content::text(text)]))
    }

    /// List all detection rules with IDs, severity, and CWE mappings.
    #[tool(
        description = "List all detection rules with IDs, severity, CWE mappings, and descriptions."
    )]
    async fn kryptonclaw_rules(
        &self,
        Parameters(_params): Parameters<RulesParams>,
    ) -> Result<CallToolResult, McpError> {
        let mut rules = CicdScanner::list_rules();
        rules.extend(SkillsScanner::list_rules());
        let text = serde_json::to_string_pretty(&rules).unwrap_or_else(|_| "[]".to_string());
        Ok(CallToolResult::success(vec![Content::text(text)]))
    }

    /// Explain a specific finding by its rule ID with full remediation guidance.
    #[tool(
        description = "Explain a detection rule by its ID (e.g., KC-001) with full description, severity, CWE mapping, and remediation guidance."
    )]
    async fn kryptonclaw_explain(
        &self,
        Parameters(params): Parameters<ExplainParams>,
    ) -> Result<CallToolResult, McpError> {
        let mut rules = CicdScanner::list_rules();
        rules.extend(SkillsScanner::list_rules());
        let rule = rules.iter().find(|r| r.id == params.finding_id);

        match rule {
            Some(r) => {
                let text = serde_json::to_string_pretty(r).unwrap_or_else(|_| "{}".to_string());
                Ok(CallToolResult::success(vec![Content::text(text)]))
            }
            None => Ok(CallToolResult::error(vec![Content::text(format!(
                "Rule {} not found. Use kryptonclaw_rules to list all rules.",
                params.finding_id
            ))])),
        }
    }

    /// Generate a red team exploit scenario for a specific finding.
    #[tool(
        description = "Generate a red team exploit scenario for a finding from the last scan. Requires armyknife-llm-redteam-mcp on PATH."
    )]
    async fn kryptonclaw_redteam(
        &self,
        Parameters(params): Parameters<RedteamParams>,
    ) -> Result<CallToolResult, McpError> {
        let finding = {
            let scan = self.last_scan.lock().unwrap();
            let Some(report) = scan.as_ref() else {
                return Ok(CallToolResult::error(vec![Content::text(
                    "No scan results cached. Run a scan first.",
                )]));
            };
            report
                .findings
                .iter()
                .find(|f| f.id == params.finding_id)
                .cloned()
        };

        let Some(finding) = finding else {
            return Ok(CallToolResult::error(vec![Content::text(format!(
                "Finding {} not found in last scan.",
                params.finding_id
            ))]));
        };

        let bridge = crate::redteam::RedteamBridge::new(self.config.redteam.binary.clone());
        if !bridge.is_available() {
            return Ok(CallToolResult::error(vec![Content::text(
                "armyknife-llm-redteam-mcp not found on PATH. Install it to use red team mode.",
            )]));
        }

        let finding_json = serde_json::to_string(&finding).unwrap_or_default();
        match bridge.pipeline_scan(&finding_json, None).await {
            Ok(result) => Ok(CallToolResult::success(vec![Content::text(
                sanitize_output(&result),
            )])),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "Red team analysis failed: {}",
                e
            ))])),
        }
    }

    /// Export the last scan results as SARIF v2.1.0 JSON.
    #[tool(
        description = "Export the last scan results as SARIF v2.1.0 JSON for GitHub Code Scanning integration."
    )]
    async fn kryptonclaw_sarif(
        &self,
        Parameters(_params): Parameters<SarifParams>,
    ) -> Result<CallToolResult, McpError> {
        let scan = self.last_scan.lock().unwrap();
        let Some(report) = scan.as_ref() else {
            return Ok(CallToolResult::error(vec![Content::text(
                "No scan results cached. Run a scan first.",
            )]));
        };

        match sarif::to_sarif(report) {
            Ok(text) => Ok(CallToolResult::success(vec![Content::text(text)])),
            Err(e) => Ok(CallToolResult::error(vec![Content::text(format!(
                "SARIF export failed: {}",
                e
            ))])),
        }
    }

    /// Show scan status and GitHub API rate limit budget.
    #[tool(
        description = "Show scan status, cached findings count, and work directory."
    )]
    async fn kryptonclaw_status(
        &self,
        Parameters(_params): Parameters<StatusParams>,
    ) -> Result<CallToolResult, McpError> {
        let scan = self.last_scan.lock().unwrap();
        let scan_status = if let Some(report) = scan.as_ref() {
            format!(
                "Last scan: {} ({} findings, {} files, {} repos, {}ms)",
                report.target,
                report.findings.len(),
                report.scanned_files,
                report.repos_scanned,
                report.duration_ms
            )
        } else {
            "No scan results cached.".to_string()
        };

        Ok(CallToolResult::success(vec![Content::text(format!(
            "{}\nWork dir: {}",
            scan_status,
            self.work_dir.display()
        ))]))
    }

    /// Get or set kryptonclaw configuration.
    #[tool(
        description = "Get current kryptonclaw configuration. Pass a key to get a specific value, or omit to get all config."
    )]
    async fn kryptonclaw_config(
        &self,
        Parameters(params): Parameters<ConfigParams>,
    ) -> Result<CallToolResult, McpError> {
        let text = match params.key.as_deref() {
            Some("min_severity") => format!("{}", self.config.scan.min_severity),
            Some("concurrency") => format!("{}", self.config.scan.concurrency),
            Some("format") => format!("{}", self.config.output.format),
            None => serde_json::to_string_pretty(&self.config).unwrap_or_else(|_| "{}".to_string()),
            Some(key) => format!("Unknown config key: {}", key),
        };

        Ok(CallToolResult::success(vec![Content::text(text)]))
    }
}

#[tool_handler]
impl ServerHandler for KryptonclawMcpServer {
    fn get_info(&self) -> ServerInfo {
        ServerInfo {
            protocol_version: ProtocolVersion::V_2024_11_05,
            capabilities: ServerCapabilities::builder().enable_tools().build(),
            server_info: Implementation {
                name: "kryptonclaw-mcp".into(),
                title: Some("Kryptonclaw CI/CD Security Scanner".into()),
                version: env!("CARGO_PKG_VERSION").into(),
                description: Some(
                    "GitHub Actions & CI/CD security scanner with org-level batch scanning"
                        .into(),
                ),
                icons: None,
                website_url: None,
            },
            instructions: Some(
                "Kryptonclaw: GitHub Actions & CI/CD security scanner. \
                 Scan repos, orgs, or raw workflow YAML for security issues. \
                 Detects pull_request_target abuse, unpinned actions, script injection, \
                 artifact poisoning, and 20+ other CI/CD attack patterns."
                    .into(),
            ),
        }
    }
}
