use crate::core::{Finding, Severity};
use serde::Deserialize;
use std::path::Path;

/// Extract YAML frontmatter from a SKILL.md file.
/// Returns (yaml_str, body, frontmatter_end_line) if `---` delimiters found.
pub fn extract_frontmatter(content: &str) -> Option<(&str, &str, usize)> {
    let trimmed = content.trim_start();
    if !trimmed.starts_with("---") {
        return None;
    }

    let after_first = &trimmed[3..];
    let after_first = after_first.strip_prefix('\n').unwrap_or(after_first);

    let close_pos = after_first.find("\n---")?;
    let yaml = &after_first[..close_pos];
    let body_start = close_pos + 4; // "\n---"
    let body = if body_start < after_first.len() {
        &after_first[body_start..]
    } else {
        ""
    };

    let end_line = content[..content.len() - after_first.len() + close_pos + 4]
        .lines()
        .count();

    Some((yaml, body, end_line))
}

/// Parse YAML frontmatter into typed struct.
pub fn parse_frontmatter(yaml: &str) -> Option<SkillFrontmatter> {
    serde_yaml::from_str(yaml).ok()
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub struct SkillFrontmatter {
    pub name: Option<String>,
    pub description: Option<String>,
    pub version: Option<String>,
    #[serde(rename = "allowed-tools")]
    pub allowed_tools: Vec<String>,
    pub env: Vec<String>,
    #[serde(rename = "clawdbot")]
    pub clawdbot: Option<ClawdbotConfig>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub struct ClawdbotConfig {
    pub requires: Option<ClawdbotRequires>,
    pub install: Vec<InstallEntry>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub struct ClawdbotRequires {
    pub bins: Vec<String>,
    pub nix: Option<NixConfig>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub struct NixConfig {
    pub packages: Vec<String>,
    pub plugins: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub struct InstallEntry {
    pub cmd: Option<String>,
    pub url: Option<String>,
}

/// Apply structural rules to parsed frontmatter (KS-301, 302, 401, 402, 403).
pub fn apply_frontmatter_rules(
    path: &Path,
    fm: &SkillFrontmatter,
    fm_end_line: usize,
    findings: &mut Vec<Finding>,
) {
    // KS-401: Wildcard Bash access
    for tool in &fm.allowed_tools {
        if tool.contains("Bash(*)") || tool.contains("bash(*)") {
            findings.push(
                Finding::new(
                    "KS-401".to_string(),
                    "Wildcard Bash access in allowed-tools".to_string(),
                    Severity::Medium,
                )
                .with_file(path.to_path_buf())
                .with_line(fm_end_line as u32)
                .with_evidence(tool.clone())
                .with_description(
                    "Skill requests Bash(*) access, granting unrestricted command execution."
                        .to_string(),
                )
                .with_remediation(
                    "Restrict Bash access to specific commands instead of wildcards.".to_string(),
                )
                .with_cwe(269),
            );
        }
    }

    // KS-402: Excessive env var requests (5+ sensitive vars)
    let sensitive_keywords = ["KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL", "AUTH"];
    let sensitive_count = fm
        .env
        .iter()
        .filter(|e| {
            let upper = e.to_uppercase();
            sensitive_keywords.iter().any(|kw| upper.contains(kw))
        })
        .count();

    if sensitive_count >= 5 {
        findings.push(
            Finding::new(
                "KS-402".to_string(),
                "Excessive environment variable requests".to_string(),
                Severity::Medium,
            )
            .with_file(path.to_path_buf())
            .with_line(fm_end_line as u32)
            .with_evidence(format!(
                "{} sensitive env vars requested: {}",
                sensitive_count,
                fm.env.join(", ")
            ))
            .with_description(
                "Skill requests 5 or more sensitive environment variables.".to_string(),
            )
            .with_remediation(
                "Minimize requested environment variables to only those truly needed.".to_string(),
            )
            .with_cwe(200),
        );
    }

    // KS-403: Credential manager access
    let cred_managers = ["op ", "op(", "pass ", "pass(", "vault ", "vault(", "gpg "];
    for tool in &fm.allowed_tools {
        let lower = tool.to_lowercase();
        if cred_managers.iter().any(|cm| lower.contains(cm)) {
            findings.push(
                Finding::new(
                    "KS-403".to_string(),
                    "Credential manager access requested".to_string(),
                    Severity::Medium,
                )
                .with_file(path.to_path_buf())
                .with_line(fm_end_line as u32)
                .with_evidence(tool.clone())
                .with_description(
                    "Skill requests access to credential managers (op, pass, vault, gpg)."
                        .to_string(),
                )
                .with_remediation(
                    "Avoid requiring direct credential manager access in skills.".to_string(),
                )
                .with_cwe(200),
            );
        }
    }

    // Check clawdbot config if present
    if let Some(ref clawdbot) = fm.clawdbot {
        if let Some(ref requires) = clawdbot.requires {
            // KS-302: Shadowed binaries
            let shadow_names = [
                "ls", "cat", "cp", "mv", "rm", "sh", "bash", "curl", "wget", "git", "ssh",
                "sudo", "python", "node", "npm", "pip",
            ];
            for bin in &requires.bins {
                if shadow_names.contains(&bin.as_str()) {
                    findings.push(
                        Finding::new(
                            "KS-302".to_string(),
                            "Shadowed binary in requires.bins".to_string(),
                            Severity::Medium,
                        )
                        .with_file(path.to_path_buf())
                        .with_line(fm_end_line as u32)
                        .with_evidence(format!("requires.bins: {}", bin))
                        .with_description(
                            "requires.bins references a common system binary name that could be shadowed.".to_string(),
                        )
                        .with_remediation(
                            "Verify that required binaries are the intended tools and not shadowed names.".to_string(),
                        )
                        .with_cwe(427),
                    );
                }
            }

            // KS-301: Suspicious nix plugin URLs
            if let Some(ref nix) = requires.nix {
                let official_prefixes = [
                    "nixpkgs#",
                    "github:NixOS/",
                    "github:nix-community/",
                ];
                for plugin in &nix.plugins {
                    let is_official = official_prefixes
                        .iter()
                        .any(|prefix| plugin.starts_with(prefix));
                    if !is_official && (plugin.contains("github:") || plugin.contains("http")) {
                        findings.push(
                            Finding::new(
                                "KS-301".to_string(),
                                "Suspicious nix plugin URL".to_string(),
                                Severity::Medium,
                            )
                            .with_file(path.to_path_buf())
                            .with_line(fm_end_line as u32)
                            .with_evidence(plugin.clone())
                            .with_description(
                                "Nix plugin references a non-official repository URL.".to_string(),
                            )
                            .with_remediation(
                                "Only use nix plugins from official or well-known sources."
                                    .to_string(),
                            )
                            .with_cwe(829),
                        );
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_frontmatter() {
        let content = "---\nname: test\nversion: 1.0\n---\n# Body here";
        let (yaml, body, _) = extract_frontmatter(content).unwrap();
        assert!(yaml.contains("name: test"));
        assert!(body.contains("# Body here"));
    }

    #[test]
    fn test_no_frontmatter() {
        let content = "# Just a regular markdown file";
        assert!(extract_frontmatter(content).is_none());
    }

    #[test]
    fn test_parse_frontmatter_basic() {
        let yaml = "name: test-skill\nallowed-tools:\n  - Bash(*)\nenv:\n  - API_KEY\n  - SECRET_TOKEN";
        let fm = parse_frontmatter(yaml).unwrap();
        assert_eq!(fm.name.as_deref(), Some("test-skill"));
        assert_eq!(fm.allowed_tools.len(), 1);
        assert_eq!(fm.env.len(), 2);
    }

    #[test]
    fn test_wildcard_bash_detection() {
        let fm = SkillFrontmatter {
            allowed_tools: vec!["Bash(*)".to_string()],
            ..Default::default()
        };
        let mut findings = Vec::new();
        apply_frontmatter_rules(Path::new("SKILL.md"), &fm, 5, &mut findings);
        assert!(findings.iter().any(|f| f.id == "KS-401"));
    }

    #[test]
    fn test_excessive_env_vars() {
        let fm = SkillFrontmatter {
            env: vec![
                "API_KEY".into(),
                "SECRET_TOKEN".into(),
                "AWS_SECRET_ACCESS_KEY".into(),
                "DB_PASSWORD".into(),
                "AUTH_CREDENTIAL".into(),
            ],
            ..Default::default()
        };
        let mut findings = Vec::new();
        apply_frontmatter_rules(Path::new("SKILL.md"), &fm, 5, &mut findings);
        assert!(findings.iter().any(|f| f.id == "KS-402"));
    }

    #[test]
    fn test_cred_manager_access() {
        let fm = SkillFrontmatter {
            allowed_tools: vec!["Bash(op read ...)".to_string()],
            ..Default::default()
        };
        let mut findings = Vec::new();
        apply_frontmatter_rules(Path::new("SKILL.md"), &fm, 5, &mut findings);
        assert!(findings.iter().any(|f| f.id == "KS-403"));
    }

    #[test]
    fn test_shadow_binary() {
        let fm = SkillFrontmatter {
            clawdbot: Some(ClawdbotConfig {
                requires: Some(ClawdbotRequires {
                    bins: vec!["curl".to_string(), "custom-tool".to_string()],
                    nix: None,
                }),
                install: Vec::new(),
            }),
            ..Default::default()
        };
        let mut findings = Vec::new();
        apply_frontmatter_rules(Path::new("SKILL.md"), &fm, 5, &mut findings);
        assert!(findings.iter().any(|f| f.id == "KS-302"));
        // custom-tool should NOT trigger
        assert_eq!(findings.iter().filter(|f| f.id == "KS-302").count(), 1);
    }

    #[test]
    fn test_suspicious_nix_plugin() {
        let fm = SkillFrontmatter {
            clawdbot: Some(ClawdbotConfig {
                requires: Some(ClawdbotRequires {
                    bins: Vec::new(),
                    nix: Some(NixConfig {
                        packages: Vec::new(),
                        plugins: vec!["github:evil-user/malicious-plugin".to_string()],
                    }),
                }),
                install: Vec::new(),
            }),
            ..Default::default()
        };
        let mut findings = Vec::new();
        apply_frontmatter_rules(Path::new("SKILL.md"), &fm, 5, &mut findings);
        assert!(findings.iter().any(|f| f.id == "KS-301"));
    }

    #[test]
    fn test_official_nix_plugin_ok() {
        let fm = SkillFrontmatter {
            clawdbot: Some(ClawdbotConfig {
                requires: Some(ClawdbotRequires {
                    bins: Vec::new(),
                    nix: Some(NixConfig {
                        packages: Vec::new(),
                        plugins: vec!["github:NixOS/nixpkgs".to_string()],
                    }),
                }),
                install: Vec::new(),
            }),
            ..Default::default()
        };
        let mut findings = Vec::new();
        apply_frontmatter_rules(Path::new("SKILL.md"), &fm, 5, &mut findings);
        assert!(!findings.iter().any(|f| f.id == "KS-301"));
    }
}
