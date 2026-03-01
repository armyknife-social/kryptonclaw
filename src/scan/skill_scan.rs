use crate::core::{Config, ScanEngine, ScanReport};
use crate::platform::github::GitHubClient;
use anyhow::Result;

/// Scan a GitHub repo's skill files via the Contents API.
pub async fn scan_skill_repo_api(
    client: &GitHubClient,
    owner: &str,
    repo: &str,
    config: &Config,
) -> Result<ScanReport> {
    let target = format!("{}/{}", owner, repo);
    let engine = ScanEngine::new(config.clone());

    let files = client.get_skill_files(owner, repo).await?;

    if files.is_empty() {
        return Ok(ScanReport::new(target));
    }

    let mut combined = ScanReport::new(target);
    combined.repos_scanned = 1;

    for file in &files {
        let file_path = if file.name == "SKILL.md" {
            file.path.clone()
        } else {
            file.path.clone()
        };

        let report = engine
            .scan_skill_content(&file.content, &file_path, &file.repo)
            .await?;

        combined.findings.extend(report.findings);
        combined.scanned_files += report.scanned_files;
        combined.scanned_bytes += report.scanned_bytes;
        combined.plugin_reports.extend(report.plugin_reports);
        combined.warnings.extend(report.warnings);
    }

    Ok(combined)
}
