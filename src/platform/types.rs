use serde::{Deserialize, Serialize};

/// A GitHub repository entry from the API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoEntry {
    pub full_name: String,
    pub name: String,
    pub owner: String,
    pub default_branch: String,
    pub private: bool,
    pub html_url: String,
}

/// A workflow file fetched from the GitHub Contents API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowFile {
    pub name: String,
    pub path: String,
    pub content: String,
    pub repo: String,
    pub sha: String,
}

/// Rate limit status from GitHub API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimit {
    pub remaining: u32,
    pub limit: u32,
    pub reset: u64,
}
