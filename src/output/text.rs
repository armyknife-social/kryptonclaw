use crate::core::{ScanReport, Severity};

pub fn format_text(report: &ScanReport) -> String {
    let mut out = String::new();

    out.push_str(&format!(
        "Kryptonclaw Scan Report: {}\n",
        report.target
    ));
    out.push_str(&format!(
        "Scanned {} files across {} repos in {}ms\n",
        report.scanned_files, report.repos_scanned, report.duration_ms
    ));

    if report.findings.is_empty() {
        out.push_str("\nNo findings.\n");
        return out;
    }

    let critical = report.count_by_severity(Severity::Critical);
    let high = report.count_by_severity(Severity::High);
    let medium = report.count_by_severity(Severity::Medium);
    let low = report.count_by_severity(Severity::Low);

    out.push_str(&format!(
        "\nFindings: {} total (Critical: {}, High: {}, Medium: {}, Low: {})\n",
        report.findings.len(),
        critical,
        high,
        medium,
        low
    ));
    out.push_str(&format!("{}\n", "-".repeat(80)));

    for finding in &report.findings {
        let severity_tag = match finding.severity {
            Severity::Critical => "CRIT",
            Severity::High => "HIGH",
            Severity::Medium => "MED ",
            Severity::Low => "LOW ",
            Severity::Info => "INFO",
        };

        let location = match (&finding.file_path, finding.line_start) {
            (Some(path), Some(line)) => format!("{}:{}", path.display(), line),
            (Some(path), None) => format!("{}", path.display()),
            _ => "unknown".to_string(),
        };

        out.push_str(&format!(
            "[{}] {} ({})\n",
            severity_tag, finding.title, finding.id
        ));
        out.push_str(&format!("  Location: {}\n", location));

        if !finding.description.is_empty() {
            out.push_str(&format!("  {}\n", finding.description));
        }

        if !finding.evidence.is_empty() {
            out.push_str(&format!("  Evidence: {}\n", finding.evidence.join("; ")));
        }

        if let Some(ref remediation) = finding.remediation {
            out.push_str(&format!("  Fix: {}\n", remediation));
        }

        if !finding.cwe_ids.is_empty() {
            let cwes: Vec<String> = finding.cwe_ids.iter().map(|c| format!("CWE-{}", c)).collect();
            out.push_str(&format!("  CWE: {}\n", cwes.join(", ")));
        }

        out.push('\n');
    }

    if !report.warnings.is_empty() {
        out.push_str("Warnings:\n");
        for w in &report.warnings {
            out.push_str(&format!("  - {}\n", w));
        }
    }

    out
}
