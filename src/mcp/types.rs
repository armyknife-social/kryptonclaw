use schemars::JsonSchema;
use serde::Deserialize;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScanRepoParams {
    /// Repository in owner/repo format
    pub repo: String,
    /// GitHub token (optional, falls back to GITHUB_TOKEN env)
    pub token: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScanOrgParams {
    /// GitHub organization name
    pub org: String,
    /// GitHub token (optional)
    pub token: Option<String>,
    /// Maximum concurrent scans (default: 4)
    pub concurrency: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScanWorkflowParams {
    /// Raw YAML content of the workflow file
    pub content: String,
    /// File path for reporting (default: workflow.yml)
    pub file_path: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FindingsParams {
    /// Minimum severity filter: low, medium, high, critical
    pub min_severity: Option<String>,
    /// Filter by file path pattern
    pub file_pattern: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ExplainParams {
    /// Finding ID (e.g., KC-001)
    pub finding_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RedteamParams {
    /// Finding ID to generate exploit scenario for
    pub finding_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SarifParams {
    // No params — exports last scan as SARIF
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct StatusParams {
    // No params
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ConfigParams {
    /// Config key to get/set
    pub key: Option<String>,
    /// Value to set (omit to get current value)
    pub value: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RulesParams {
    // No params
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScanSkillParams {
    /// Raw SKILL.md content to scan
    pub content: Option<String>,
    /// GitHub repo in owner/repo format containing skill files
    pub repo: Option<String>,
    /// File path for reporting (default: SKILL.md)
    pub file_path: Option<String>,
    /// GitHub token (optional, falls back to GITHUB_TOKEN env)
    pub token: Option<String>,
}
