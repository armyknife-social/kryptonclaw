use crate::core::{Config, OutputFormat, ScanEngine, ScanReport, Severity};
use crate::output::{sarif, text};
use crate::platform::github::GitHubClient;
use crate::plugins::builtin::cicd::CicdScanner;
use crate::plugins::builtin::skills::SkillsScanner;
use crate::scan::{api_scan, batch, skill_scan};
use anyhow::{bail, Result};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "kryptonclaw",
    about = "GitHub Actions & CI/CD security scanner",
    version,
    propagate_version = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,

    /// Enable verbose output
    #[arg(long, short, global = true)]
    pub verbose: bool,

    /// Suppress non-essential output
    #[arg(long, short, global = true)]
    pub quiet: bool,
}

#[derive(Subcommand)]
pub enum Command {
    /// Scan a repo, org, or user for CI/CD security issues
    Scan {
        /// Scan all repos in a GitHub org
        #[arg(long, group = "target")]
        org: Option<String>,

        /// Scan all repos for a GitHub user
        #[arg(long, group = "target")]
        user: Option<String>,

        /// Scan a single repo (owner/repo)
        #[arg(long, group = "target")]
        repo: Option<String>,

        /// Path to a local directory to scan
        #[arg(long, group = "target")]
        path: Option<String>,

        /// Clone and do full filesystem scan (default: API-only)
        #[arg(long)]
        deep: bool,

        /// Enable red team exploit generation
        #[arg(long)]
        redteam: bool,

        /// Output format
        #[arg(long, default_value = "text")]
        format: String,

        /// Minimum severity threshold
        #[arg(long, default_value = "low")]
        min_severity: String,

        /// GitHub token (or GITHUB_TOKEN env)
        #[arg(long, env = "GITHUB_TOKEN")]
        token: Option<String>,

        /// Parallel repo scans (default: 4)
        #[arg(long, default_value = "4")]
        concurrency: usize,

        /// Write results to file
        #[arg(short, long)]
        output: Option<String>,
    },
    /// Scan ClawdHub/Clawdbot skills for security issues
    ScanSkill {
        /// Path to a local skill directory or SKILL.md file
        #[arg(long, group = "skill_target")]
        path: Option<String>,

        /// Scan a skill repo from GitHub (owner/repo)
        #[arg(long, group = "skill_target")]
        repo: Option<String>,

        /// Scan the openclaw/skills registry
        #[arg(long, group = "skill_target")]
        registry: bool,

        /// GitHub token (or GITHUB_TOKEN env)
        #[arg(long, env = "GITHUB_TOKEN")]
        token: Option<String>,

        /// Output format
        #[arg(long, default_value = "text")]
        format: String,

        /// Minimum severity threshold
        #[arg(long, default_value = "low")]
        min_severity: String,

        /// Write results to file
        #[arg(short, long)]
        output: Option<String>,
    },
    /// List all detection rules with IDs and CWEs
    Rules,
    /// Show version
    Version,
}

pub async fn execute_command(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Scan {
            org,
            user,
            repo,
            path,
            deep: _deep,
            redteam,
            format,
            min_severity,
            token,
            concurrency,
            output,
        } => {
            let format = format.parse::<OutputFormat>().unwrap_or(OutputFormat::Text);
            let severity = Severity::parse_str(&min_severity).unwrap_or(Severity::Low);
            let token_str = token
                .or_else(|| std::env::var("GITHUB_TOKEN").ok())
                .or_else(|| std::env::var("GH_TOKEN").ok())
                .unwrap_or_default();

            let mut config = Config::default();
            config.scan.min_severity = severity;
            config.scan.concurrency = concurrency;
            config.redteam.enabled = redteam;

            let report = if let Some(org_name) = org {
                scan_org(&token_str, &org_name, &config).await?
            } else if let Some(user_name) = user {
                scan_user(&token_str, &user_name, &config).await?
            } else if let Some(repo_spec) = repo {
                scan_repo(&token_str, &repo_spec, &config).await?
            } else if let Some(dir_path) = path {
                let engine = ScanEngine::new(config.clone());
                engine
                    .scan_directory(std::path::Path::new(&dir_path), &dir_path)
                    .await?
            } else {
                // Default: scan current directory
                let cwd = std::env::current_dir()?;
                let engine = ScanEngine::new(config.clone());
                engine
                    .scan_directory(&cwd, &cwd.display().to_string())
                    .await?
            };

            // Filter by severity
            let mut report = report;
            report.findings.retain(|f| f.severity >= severity);

            // Red team mode
            if redteam && !report.findings.is_empty() {
                run_redteam(&report, &config).await?;
            }

            // Output
            let output_str = format_report(&report, format)?;

            if let Some(output_path) = output {
                std::fs::write(&output_path, &output_str)?;
                if !cli.quiet {
                    eprintln!("Results written to {}", output_path);
                }
            } else {
                println!("{}", output_str);
            }

            // Exit with non-zero if findings at or above threshold
            if report.has_findings_at_or_above(severity) {
                std::process::exit(1);
            }
        }
        Command::ScanSkill {
            path,
            repo,
            registry,
            token,
            format,
            min_severity,
            output,
        } => {
            let format = format.parse::<OutputFormat>().unwrap_or(OutputFormat::Text);
            let severity = Severity::parse_str(&min_severity).unwrap_or(Severity::Low);
            let token_str = token
                .or_else(|| std::env::var("GITHUB_TOKEN").ok())
                .or_else(|| std::env::var("GH_TOKEN").ok())
                .unwrap_or_default();

            let mut config = Config::default();
            config.scan.min_severity = severity;

            let report = if let Some(dir_path) = path {
                let engine = ScanEngine::new(config.clone());
                engine
                    .scan_directory(std::path::Path::new(&dir_path), &dir_path)
                    .await?
            } else if let Some(repo_spec) = repo {
                let parts: Vec<&str> = repo_spec.splitn(2, '/').collect();
                if parts.len() != 2 {
                    bail!(
                        "Invalid repo spec: {}. Expected owner/repo",
                        repo_spec
                    );
                }
                let client = GitHubClient::new(token_str);
                skill_scan::scan_skill_repo_api(&client, parts[0], parts[1], &config).await?
            } else if registry {
                let client = GitHubClient::new(token_str);
                skill_scan::scan_skill_repo_api(&client, "openclaw", "skills", &config).await?
            } else {
                // Default: scan current directory
                let cwd = std::env::current_dir()?;
                let engine = ScanEngine::new(config.clone());
                engine
                    .scan_directory(&cwd, &cwd.display().to_string())
                    .await?
            };

            let mut report = report;
            report.findings.retain(|f| f.severity >= severity);

            let output_str = format_report(&report, format)?;

            if let Some(output_path) = output {
                std::fs::write(&output_path, &output_str)?;
                if !cli.quiet {
                    eprintln!("Results written to {}", output_path);
                }
            } else {
                println!("{}", output_str);
            }

            if report.has_findings_at_or_above(severity) {
                std::process::exit(1);
            }
        }
        Command::Rules => {
            print_rules();
        }
        Command::Version => {
            println!("kryptonclaw {}", env!("CARGO_PKG_VERSION"));
        }
    }
    Ok(())
}

async fn scan_org(token: &str, org: &str, config: &Config) -> Result<ScanReport> {
    let client = GitHubClient::new(token.to_string());
    eprintln!("Listing repos for org: {}", org);
    let repos = client.list_all_org_repos(org).await?;
    eprintln!("Found {} repos", repos.len());

    let repo_pairs: Vec<(String, String)> = repos
        .iter()
        .map(|r| (r.owner.clone(), r.name.clone()))
        .collect();

    batch::scan_batch(
        &client,
        repo_pairs,
        config,
        config.scan.concurrency,
        Some(Box::new(|done, total, name| {
            eprintln!("[{}/{}] Scanning {}", done, total, name);
        })),
    )
    .await
}

async fn scan_user(token: &str, user: &str, config: &Config) -> Result<ScanReport> {
    let client = GitHubClient::new(token.to_string());
    eprintln!("Listing repos for user: {}", user);
    let repos = client.list_all_user_repos(user).await?;
    eprintln!("Found {} repos", repos.len());

    let repo_pairs: Vec<(String, String)> = repos
        .iter()
        .map(|r| (r.owner.clone(), r.name.clone()))
        .collect();

    batch::scan_batch(
        &client,
        repo_pairs,
        config,
        config.scan.concurrency,
        Some(Box::new(|done, total, name| {
            eprintln!("[{}/{}] Scanning {}", done, total, name);
        })),
    )
    .await
}

async fn scan_repo(token: &str, repo_spec: &str, config: &Config) -> Result<ScanReport> {
    let parts: Vec<&str> = repo_spec.splitn(2, '/').collect();
    if parts.len() != 2 {
        bail!("Invalid repo spec: {}. Expected owner/repo", repo_spec);
    }
    let (owner, repo) = (parts[0], parts[1]);
    let client = GitHubClient::new(token.to_string());
    api_scan::scan_repo_api(&client, owner, repo, config).await
}

async fn run_redteam(report: &ScanReport, config: &Config) -> Result<()> {
    let bridge = crate::redteam::RedteamBridge::new(config.redteam.binary.clone());
    if !bridge.is_available() {
        eprintln!("Warning: armyknife-llm-redteam-mcp not found on PATH. Skipping red team mode.");
        return Ok(());
    }
    let findings_json = serde_json::to_string(&report.findings)?;
    match bridge.pipeline_scan(&findings_json, None).await {
        Ok(result) => {
            eprintln!("\n--- Red Team Analysis ---");
            eprintln!("{}", result);
        }
        Err(e) => {
            eprintln!("Red team analysis failed: {}", e);
        }
    }
    Ok(())
}

fn format_report(report: &ScanReport, format: OutputFormat) -> Result<String> {
    match format {
        OutputFormat::Text => Ok(text::format_text(report)),
        OutputFormat::Json => Ok(serde_json::to_string_pretty(report)?),
        OutputFormat::Sarif => Ok(sarif::to_sarif(report)?),
    }
}

fn print_rules() {
    let mut rules = CicdScanner::list_rules();
    rules.extend(SkillsScanner::list_rules());
    println!(
        "{:<10} {:<10} {:<12} {}",
        "Rule ID", "Severity", "CWE", "Description"
    );
    println!("{}", "-".repeat(80));
    for rule in rules {
        let cwe_str = if rule.cwe_ids.is_empty() {
            "-".to_string()
        } else {
            rule.cwe_ids
                .iter()
                .map(|c| format!("CWE-{}", c))
                .collect::<Vec<_>>()
                .join(",")
        };
        println!(
            "{:<10} {:<10} {:<12} {}",
            rule.id, rule.severity, cwe_str, rule.title
        );
    }
}
