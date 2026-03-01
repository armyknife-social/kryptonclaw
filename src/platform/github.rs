use super::types::*;
use anyhow::{bail, Context, Result};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

/// GitHub API client for kryptonclaw.
/// Focused on: listing repos, fetching workflow files, rate limiting.
pub struct GitHubClient {
    token: String,
    client: reqwest::Client,
    api_base: String,
    rate_remaining: Arc<AtomicU32>,
}

impl GitHubClient {
    pub fn new(token: String) -> Self {
        Self::new_with_base(token, "https://api.github.com".to_string())
    }

    pub fn new_with_base(token: String, api_base: String) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .user_agent("kryptonclaw")
            .build()
            .expect("Failed to create HTTP client");

        Self {
            token,
            client,
            api_base,
            rate_remaining: Arc::new(AtomicU32::new(5000)),
        }
    }

    pub fn rate_remaining(&self) -> u32 {
        self.rate_remaining.load(Ordering::Relaxed)
    }

    fn auth_headers(&self) -> reqwest::header::HeaderMap {
        let mut headers = reqwest::header::HeaderMap::new();
        if !self.token.is_empty() {
            if let Ok(val) =
                reqwest::header::HeaderValue::from_str(&format!("Bearer {}", self.token))
            {
                headers.insert(reqwest::header::AUTHORIZATION, val);
            }
        }
        headers.insert(
            "X-GitHub-Api-Version",
            reqwest::header::HeaderValue::from_static("2022-11-28"),
        );
        headers.insert(
            reqwest::header::ACCEPT,
            reqwest::header::HeaderValue::from_static("application/vnd.github+json"),
        );
        headers
    }

    fn update_rate_limit(&self, resp: &reqwest::Response) {
        if let Some(remaining) = resp
            .headers()
            .get("x-ratelimit-remaining")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u32>().ok())
        {
            self.rate_remaining.store(remaining, Ordering::Relaxed);
        }
    }

    /// Check rate limit and bail if exhausted.
    fn check_rate_limit(&self) -> Result<()> {
        let remaining = self.rate_remaining.load(Ordering::Relaxed);
        if remaining < 10 {
            bail!(
                "GitHub API rate limit nearly exhausted ({} remaining). Wait for reset.",
                remaining
            );
        }
        Ok(())
    }

    /// List repositories for an organization.
    pub async fn list_org_repos(
        &self,
        org: &str,
        per_page: u32,
        page: u32,
    ) -> Result<Vec<RepoEntry>> {
        self.check_rate_limit()?;
        let url = format!(
            "{}/orgs/{}/repos?per_page={}&page={}&type=all",
            self.api_base, org, per_page, page
        );
        self.fetch_repos(&url).await
    }

    /// List repositories for a user.
    pub async fn list_user_repos(
        &self,
        user: &str,
        per_page: u32,
        page: u32,
    ) -> Result<Vec<RepoEntry>> {
        self.check_rate_limit()?;
        let url = format!(
            "{}/users/{}/repos?per_page={}&page={}&type=all",
            self.api_base, user, per_page, page
        );
        self.fetch_repos(&url).await
    }

    async fn fetch_repos(&self, url: &str) -> Result<Vec<RepoEntry>> {
        let resp = self
            .client
            .get(url)
            .headers(self.auth_headers())
            .send()
            .await
            .context("Failed to list repos")?;

        self.update_rate_limit(&resp);

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("GitHub API error ({}): {}", status, text);
        }

        let data: Vec<serde_json::Value> = resp.json().await?;
        Ok(data
            .into_iter()
            .map(|d| RepoEntry {
                full_name: d["full_name"].as_str().unwrap_or("").to_string(),
                name: d["name"].as_str().unwrap_or("").to_string(),
                owner: d["owner"]["login"].as_str().unwrap_or("").to_string(),
                default_branch: d["default_branch"].as_str().unwrap_or("main").to_string(),
                private: d["private"].as_bool().unwrap_or(false),
                html_url: d["html_url"].as_str().unwrap_or("").to_string(),
            })
            .collect())
    }

    /// List all repos (paginated) for an org.
    pub async fn list_all_org_repos(&self, org: &str) -> Result<Vec<RepoEntry>> {
        let mut all = Vec::new();
        let mut page = 1u32;
        loop {
            let batch = self.list_org_repos(org, 100, page).await?;
            if batch.is_empty() {
                break;
            }
            all.extend(batch);
            page += 1;
        }
        Ok(all)
    }

    /// List all repos (paginated) for a user.
    pub async fn list_all_user_repos(&self, user: &str) -> Result<Vec<RepoEntry>> {
        let mut all = Vec::new();
        let mut page = 1u32;
        loop {
            let batch = self.list_user_repos(user, 100, page).await?;
            if batch.is_empty() {
                break;
            }
            all.extend(batch);
            page += 1;
        }
        Ok(all)
    }

    /// Fetch workflow files from .github/workflows/ via the Contents API.
    /// Returns decoded YAML content for each workflow file.
    pub async fn get_workflow_files(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<Vec<WorkflowFile>> {
        self.check_rate_limit()?;
        let url = format!(
            "{}/repos/{}/{}/contents/.github/workflows",
            self.api_base, owner, repo
        );

        let resp = self
            .client
            .get(&url)
            .headers(self.auth_headers())
            .send()
            .await
            .context("Failed to list workflow files")?;

        self.update_rate_limit(&resp);

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            // No .github/workflows directory — not an error, just no workflows
            return Ok(Vec::new());
        }

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("GitHub API error ({}): {}", status, text);
        }

        let entries: Vec<serde_json::Value> = resp.json().await?;
        let mut files = Vec::new();

        for entry in entries {
            let name = entry["name"].as_str().unwrap_or("").to_string();
            let path = entry["path"].as_str().unwrap_or("").to_string();

            // Only process YAML files
            if !name.ends_with(".yml") && !name.ends_with(".yaml") {
                continue;
            }

            // Fetch individual file content
            if let Ok(content) = self.get_file_content(owner, repo, &path).await {
                files.push(WorkflowFile {
                    name,
                    path,
                    content,
                    repo: format!("{}/{}", owner, repo),
                    sha: entry["sha"].as_str().unwrap_or("").to_string(),
                });
            }
        }

        Ok(files)
    }

    /// Fetch and decode a single file from the Contents API.
    pub async fn get_file_content(
        &self,
        owner: &str,
        repo: &str,
        path: &str,
    ) -> Result<String> {
        self.check_rate_limit()?;
        let url = format!(
            "{}/repos/{}/{}/contents/{}",
            self.api_base, owner, repo, path
        );

        let resp = self
            .client
            .get(&url)
            .headers(self.auth_headers())
            .send()
            .await
            .context("Failed to get file content")?;

        self.update_rate_limit(&resp);

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("GitHub API error ({}): {}", status, text);
        }

        let data: serde_json::Value = resp.json().await?;

        // Content is base64-encoded, may have newlines
        let encoded = data["content"]
            .as_str()
            .unwrap_or("")
            .replace('\n', "");

        let decoded = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &encoded,
        )
        .context("Failed to decode base64 content")?;

        String::from_utf8(decoded).context("File content is not valid UTF-8")
    }

    /// Fetch skill files from a repo: SKILL.md, _meta.json, and supporting scripts.
    /// Searches the repo root and one level of subdirectories.
    pub async fn get_skill_files(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<Vec<WorkflowFile>> {
        self.check_rate_limit()?;
        let url = format!(
            "{}/repos/{}/{}/contents",
            self.api_base, owner, repo
        );

        let resp = self
            .client
            .get(&url)
            .headers(self.auth_headers())
            .send()
            .await
            .context("Failed to list repo contents")?;

        self.update_rate_limit(&resp);

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("GitHub API error ({}): {}", status, text);
        }

        let entries: Vec<serde_json::Value> = resp.json().await?;
        let mut files = Vec::new();
        let mut subdirs = Vec::new();

        for entry in &entries {
            let name = entry["name"].as_str().unwrap_or("");
            let path = entry["path"].as_str().unwrap_or("");
            let entry_type = entry["type"].as_str().unwrap_or("");

            if entry_type == "file" && Self::is_skill_filename(name) {
                if let Ok(content) = self.get_file_content(owner, repo, path).await {
                    files.push(WorkflowFile {
                        name: name.to_string(),
                        path: path.to_string(),
                        content,
                        repo: format!("{}/{}", owner, repo),
                        sha: entry["sha"].as_str().unwrap_or("").to_string(),
                    });
                }
            } else if entry_type == "dir" {
                subdirs.push(path.to_string());
            }
        }

        // Scan one level of subdirectories for skill files
        for subdir in subdirs {
            if let Ok(sub_files) = self.get_skill_files_in_dir(owner, repo, &subdir).await {
                files.extend(sub_files);
            }
        }

        Ok(files)
    }

    fn is_skill_filename(name: &str) -> bool {
        matches!(name, "SKILL.md" | "_meta.json")
            || name.ends_with(".sh")
            || name.ends_with(".py")
            || name.ends_with(".js")
            || name.ends_with(".ts")
    }

    async fn get_skill_files_in_dir(
        &self,
        owner: &str,
        repo: &str,
        dir: &str,
    ) -> Result<Vec<WorkflowFile>> {
        self.check_rate_limit()?;
        let url = format!(
            "{}/repos/{}/{}/contents/{}",
            self.api_base, owner, repo, dir
        );

        let resp = self
            .client
            .get(&url)
            .headers(self.auth_headers())
            .send()
            .await
            .context("Failed to list directory contents")?;

        self.update_rate_limit(&resp);

        if !resp.status().is_success() {
            return Ok(Vec::new());
        }

        let entries: Vec<serde_json::Value> = resp.json().await?;
        let mut files = Vec::new();

        for entry in entries {
            let name = entry["name"].as_str().unwrap_or("");
            let path = entry["path"].as_str().unwrap_or("");
            let entry_type = entry["type"].as_str().unwrap_or("");

            if entry_type == "file" && Self::is_skill_filename(name) {
                if let Ok(content) = self.get_file_content(owner, repo, path).await {
                    files.push(WorkflowFile {
                        name: name.to_string(),
                        path: path.to_string(),
                        content,
                        repo: format!("{}/{}", owner, repo),
                        sha: entry["sha"].as_str().unwrap_or("").to_string(),
                    });
                }
            }
        }

        Ok(files)
    }

    /// Get current rate limit status.
    pub async fn get_rate_limit(&self) -> Result<RateLimit> {
        let url = format!("{}/rate_limit", self.api_base);
        let resp = self
            .client
            .get(&url)
            .headers(self.auth_headers())
            .send()
            .await
            .context("Failed to get rate limit")?;

        self.update_rate_limit(&resp);

        if !resp.status().is_success() {
            bail!("Failed to get rate limit status");
        }

        let data: serde_json::Value = resp.json().await?;
        let core = &data["rate"];
        Ok(RateLimit {
            remaining: core["remaining"].as_u64().unwrap_or(0) as u32,
            limit: core["limit"].as_u64().unwrap_or(0) as u32,
            reset: core["reset"].as_u64().unwrap_or(0),
        })
    }
}
