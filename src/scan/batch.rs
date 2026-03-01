use crate::core::{Config, ScanReport};
use crate::platform::github::GitHubClient;
use crate::scan::api_scan;
use anyhow::Result;

/// Scan multiple repos sequentially with progress reporting.
pub async fn scan_batch(
    client: &GitHubClient,
    repos: Vec<(String, String)>, // (owner, repo) pairs
    config: &Config,
    _concurrency: usize,
    progress_cb: Option<Box<dyn Fn(usize, usize, &str) + Send + Sync>>,
) -> Result<ScanReport> {
    let total = repos.len();
    let mut report = ScanReport::new(format!("{} repos", total));
    let mut completed = 0usize;

    for (owner, repo) in &repos {
        match api_scan::scan_repo_api(client, owner, repo, config).await {
            Ok(repo_report) => {
                report.merge(repo_report);
            }
            Err(e) => {
                report.warnings.push(format!(
                    "Failed to scan {}/{}: {}",
                    owner, repo, e
                ));
            }
        }

        completed += 1;
        if let Some(ref cb) = progress_cb {
            cb(completed, total, &format!("{}/{}", owner, repo));
        }
    }

    report.repos_scanned = completed;
    Ok(report)
}
