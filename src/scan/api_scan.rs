use crate::core::{Config, ScanEngine, ScanReport};
use crate::platform::github::GitHubClient;
use anyhow::{Context, Result};

/// Scan a single repo's workflow files via the GitHub Contents API (no clone).
pub async fn scan_repo_api(
    client: &GitHubClient,
    owner: &str,
    repo: &str,
    config: &Config,
) -> Result<ScanReport> {
    let target = format!("{}/{}", owner, repo);
    let engine = ScanEngine::new(config.clone());

    let workflows = client
        .get_workflow_files(owner, repo)
        .await
        .with_context(|| format!("Failed to fetch workflows for {}", target))?;

    let mut report = ScanReport::new(target.clone());

    for wf in &workflows {
        let file_path = format!("{}/{}", target, wf.path);
        match engine
            .scan_workflow_content(&wf.content, &file_path, &target)
            .await
        {
            Ok(wf_report) => report.merge(wf_report),
            Err(e) => {
                report
                    .warnings
                    .push(format!("Failed to scan {}: {}", wf.path, e));
            }
        }
    }

    report.repos_scanned = 1;
    Ok(report)
}
