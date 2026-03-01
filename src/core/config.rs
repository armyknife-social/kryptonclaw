use crate::core::Severity;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct Config {
    pub scan: ScanConfig,
    pub output: OutputConfig,
    pub github: GitHubConfig,
    pub redteam: RedteamConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ScanConfig {
    pub min_severity: Severity,
    pub max_scan_file_mb: u64,
    pub skip_paths: Vec<String>,
    pub allowlist_files: Vec<String>,
    pub concurrency: usize,
}

impl ScanConfig {
    pub fn is_allowlisted(&self, path: &std::path::Path) -> bool {
        let path_str = path.to_string_lossy();
        self.allowlist_files.iter().any(|pat| {
            glob::Pattern::new(pat)
                .map(|g| g.matches(&path_str))
                .unwrap_or(false)
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OutputConfig {
    pub format: OutputFormat,
    pub report_dir: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    Text,
    Json,
    Sarif,
}

impl std::fmt::Display for OutputFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OutputFormat::Text => write!(f, "text"),
            OutputFormat::Json => write!(f, "json"),
            OutputFormat::Sarif => write!(f, "sarif"),
        }
    }
}

impl std::str::FromStr for OutputFormat {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "text" => Ok(OutputFormat::Text),
            "json" => Ok(OutputFormat::Json),
            "sarif" => Ok(OutputFormat::Sarif),
            _ => Err(format!("Invalid format: {}. Expected text, json, or sarif", s)),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GitHubConfig {
    pub token: Option<String>,
    pub api_base: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RedteamConfig {
    pub enabled: bool,
    pub binary: Option<String>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            min_severity: Severity::Low,
            max_scan_file_mb: 50,
            skip_paths: vec![
                "node_modules/**".to_string(),
                "vendor/**".to_string(),
                "__pycache__/**".to_string(),
            ],
            allowlist_files: vec![],
            concurrency: 4,
        }
    }
}

impl Default for OutputConfig {
    fn default() -> Self {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        Self {
            format: OutputFormat::Text,
            report_dir: home.join(".local/share/kryptonclaw/reports"),
        }
    }
}

impl Default for GitHubConfig {
    fn default() -> Self {
        Self {
            token: std::env::var("GITHUB_TOKEN")
                .ok()
                .or_else(|| std::env::var("GH_TOKEN").ok()),
            api_base: "https://api.github.com".to_string(),
        }
    }
}

impl Default for RedteamConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            binary: None,
        }
    }
}
