use crate::core::{Config, PluginScanReport, ScanReport};
use crate::plugins::builtin::{
    cicd::CicdScanner, secrets::SecretsScanner, skills::SkillsScanner,
    supply_chain::SupplyChainScanner,
};
use crate::plugins::traits::{ScanContext, ScanPhase, SecurityPlugin};
use anyhow::Result;
use std::collections::HashMap;
use std::path::Path;
use std::time::Instant;
use walkdir::WalkDir;

pub struct ScanEngine {
    config: Config,
}

impl ScanEngine {
    pub fn new(config: Config) -> Self {
        Self { config }
    }

    fn create_plugins() -> Vec<Box<dyn SecurityPlugin>> {
        vec![
            Box::new(CicdScanner::new()),
            Box::new(SecretsScanner::new()),
            Box::new(SupplyChainScanner::new()),
            Box::new(SkillsScanner::new()),
        ]
    }

    /// Scan a directory for CI/CD security issues.
    pub async fn scan_directory(&self, path: &Path, target: &str) -> Result<ScanReport> {
        let start = Instant::now();
        let mut report = ScanReport::new(target.to_string());

        let mut plugins = Self::create_plugins();
        for plugin in &mut plugins {
            let _ = plugin.initialize().await;
        }

        for entry in WalkDir::new(path)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            let entry_path = entry.path();

            if !entry_path.is_file() {
                continue;
            }

            if self.should_skip_path(entry_path) {
                continue;
            }

            let max_bytes = self.config.scan.max_scan_file_mb * 1024 * 1024;
            if max_bytes > 0 {
                if let Ok(meta) = std::fs::metadata(entry_path) {
                    if meta.len() > max_bytes {
                        continue;
                    }
                }
            }

            if let Ok(content) = std::fs::read(entry_path) {
                report.scanned_files += 1;
                report.scanned_bytes += content.len() as u64;

                let context = ScanContext {
                    path: entry_path,
                    scan_phase: ScanPhase::PostExtract,
                    file_content: Some(&content),
                    metadata: HashMap::new(),
                };

                for plugin in &plugins {
                    match plugin.scan(&context).await {
                        Ok(plugin_report) => {
                            let mut filtered = plugin_report.findings;
                            filtered.retain(|f| {
                                f.file_path
                                    .as_ref()
                                    .map(|p| !self.config.scan.is_allowlisted(p))
                                    .unwrap_or(true)
                            });
                            let count = filtered.len();
                            report.findings.extend(filtered);
                            report.plugin_reports.push(PluginScanReport {
                                plugin_name: plugin.name().to_string(),
                                findings_count: count,
                                duration_ms: plugin_report.duration_ms,
                            });
                        }
                        Err(e) => {
                            report.warnings.push(format!(
                                "Plugin '{}' failed on {}: {}",
                                plugin.name(),
                                entry_path.display(),
                                e
                            ));
                        }
                    }
                }
            }
        }

        report.repos_scanned = 1;
        report.duration_ms = start.elapsed().as_millis() as u64;

        for plugin in &mut plugins {
            let _ = plugin.cleanup().await;
        }

        Ok(report)
    }

    /// Scan raw workflow YAML content (from API or string input).
    pub async fn scan_workflow_content(
        &self,
        content: &str,
        file_path: &str,
        target: &str,
    ) -> Result<ScanReport> {
        let start = Instant::now();
        let mut report = ScanReport::new(target.to_string());

        let mut plugins = Self::create_plugins();
        for plugin in &mut plugins {
            let _ = plugin.initialize().await;
        }

        let content_bytes = content.as_bytes();
        let path = Path::new(file_path);

        let context = ScanContext {
            path,
            scan_phase: ScanPhase::PostExtract,
            file_content: Some(content_bytes),
            metadata: HashMap::new(),
        };

        for plugin in &plugins {
            match plugin.scan(&context).await {
                Ok(plugin_report) => {
                    let count = plugin_report.findings.len();
                    report.findings.extend(plugin_report.findings);
                    report.plugin_reports.push(PluginScanReport {
                        plugin_name: plugin.name().to_string(),
                        findings_count: count,
                        duration_ms: plugin_report.duration_ms,
                    });
                }
                Err(e) => {
                    report.warnings.push(format!(
                        "Plugin '{}' failed: {}",
                        plugin.name(),
                        e
                    ));
                }
            }
        }

        report.scanned_files = 1;
        report.scanned_bytes = content_bytes.len() as u64;
        report.duration_ms = start.elapsed().as_millis() as u64;

        for plugin in &mut plugins {
            let _ = plugin.cleanup().await;
        }

        Ok(report)
    }

    /// Scan raw skill content (SKILL.md from API or string input).
    pub async fn scan_skill_content(
        &self,
        content: &str,
        file_path: &str,
        target: &str,
    ) -> Result<ScanReport> {
        let start = Instant::now();
        let mut report = ScanReport::new(target.to_string());

        let mut plugins = Self::create_plugins();
        for plugin in &mut plugins {
            let _ = plugin.initialize().await;
        }

        let content_bytes = content.as_bytes();
        let path = Path::new(file_path);

        let context = ScanContext {
            path,
            scan_phase: ScanPhase::PostExtract,
            file_content: Some(content_bytes),
            metadata: HashMap::new(),
        };

        for plugin in &plugins {
            match plugin.scan(&context).await {
                Ok(plugin_report) => {
                    let count = plugin_report.findings.len();
                    report.findings.extend(plugin_report.findings);
                    report.plugin_reports.push(PluginScanReport {
                        plugin_name: plugin.name().to_string(),
                        findings_count: count,
                        duration_ms: plugin_report.duration_ms,
                    });
                }
                Err(e) => {
                    report.warnings.push(format!(
                        "Plugin '{}' failed: {}",
                        plugin.name(),
                        e
                    ));
                }
            }
        }

        report.scanned_files = 1;
        report.scanned_bytes = content_bytes.len() as u64;
        report.duration_ms = start.elapsed().as_millis() as u64;

        for plugin in &mut plugins {
            let _ = plugin.cleanup().await;
        }

        Ok(report)
    }

    fn should_skip_path(&self, path: &Path) -> bool {
        let path_str = path.to_string_lossy();
        for skip_pattern in &self.config.scan.skip_paths {
            if path_str.contains(skip_pattern.trim_end_matches("/**")) {
                return true;
            }
        }
        false
    }
}
