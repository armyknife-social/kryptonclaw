use crate::core::ScanReport;
use anyhow::Result;
use serde_json::json;

/// Convert a ScanReport to SARIF v2.1.0 JSON string.
pub fn to_sarif(report: &ScanReport) -> Result<String> {
    // Collect unique rules from findings
    let mut rules = Vec::new();
    let mut seen_rule_ids = std::collections::HashSet::new();

    for finding in &report.findings {
        if seen_rule_ids.insert(finding.id.clone()) {
            let mut rule = json!({
                "id": finding.id,
                "name": finding.title,
                "shortDescription": {
                    "text": finding.title
                },
                "fullDescription": {
                    "text": finding.description
                },
                "defaultConfiguration": {
                    "level": severity_to_sarif_level(finding.severity)
                }
            });

            if !finding.cwe_ids.is_empty() {
                let tags: Vec<String> = finding
                    .cwe_ids
                    .iter()
                    .map(|c| format!("external/cwe/cwe-{}", c))
                    .collect();
                rule["properties"] = json!({
                    "tags": tags
                });
            }

            if let Some(ref rem) = finding.remediation {
                rule["help"] = json!({
                    "text": rem
                });
            }

            rules.push(rule);
        }
    }

    // Build results
    let results: Vec<serde_json::Value> = report
        .findings
        .iter()
        .map(|f| {
            let mut result = json!({
                "ruleId": f.id,
                "level": severity_to_sarif_level(f.severity),
                "message": {
                    "text": if f.description.is_empty() {
                        f.title.clone()
                    } else {
                        f.description.clone()
                    }
                }
            });

            if let Some(ref path) = f.file_path {
                let mut physical_location = json!({
                    "artifactLocation": {
                        "uri": path.display().to_string()
                    }
                });

                if let Some(line) = f.line_start {
                    physical_location["region"] = json!({
                        "startLine": line
                    });
                    if let Some(end_line) = f.line_end {
                        physical_location["region"]["endLine"] = json!(end_line);
                    }
                }

                result["locations"] = json!([{
                    "physicalLocation": physical_location
                }]);
            }

            result
        })
        .collect();

    let sarif = json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "kryptonclaw",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/armyknife-social/kryptonclaw",
                    "rules": rules
                }
            },
            "results": results
        }]
    });

    Ok(serde_json::to_string_pretty(&sarif)?)
}

fn severity_to_sarif_level(severity: crate::core::Severity) -> &'static str {
    match severity {
        crate::core::Severity::Critical => "error",
        crate::core::Severity::High => "error",
        crate::core::Severity::Medium => "warning",
        crate::core::Severity::Low => "note",
        crate::core::Severity::Info => "note",
    }
}
