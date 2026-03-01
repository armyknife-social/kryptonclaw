use crate::core::{Finding, Severity};
use std::path::Path;

/// Zero-width characters (KS-006).
const ZERO_WIDTH_CHARS: &[char] = &[
    '\u{200B}', // Zero Width Space
    '\u{200C}', // Zero Width Non-Joiner
    '\u{200D}', // Zero Width Joiner
    '\u{FEFF}', // Zero Width No-Break Space (BOM)
];

/// Bidirectional override characters (KS-007).
const BIDI_CHARS: &[char] = &[
    '\u{202A}', // Left-to-Right Embedding
    '\u{202B}', // Right-to-Left Embedding
    '\u{202C}', // Pop Directional Formatting
    '\u{202D}', // Left-to-Right Override
    '\u{202E}', // Right-to-Left Override
    '\u{2066}', // Left-to-Right Isolate
    '\u{2067}', // Right-to-Left Isolate
    '\u{2068}', // First Strong Isolate
    '\u{2069}', // Pop Directional Isolate
];

/// Scan content for unicode-based attacks.
pub fn scan_unicode_attacks(path: &Path, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    for (line_num, line) in content.lines().enumerate() {
        // KS-006: Zero-width characters
        let zw_count: usize = line.chars().filter(|c| ZERO_WIDTH_CHARS.contains(c)).count();
        if zw_count > 0 {
            findings.push(
                Finding::new(
                    "KS-006".to_string(),
                    "Zero-width Unicode characters".to_string(),
                    Severity::Critical,
                )
                .with_file(path.to_path_buf())
                .with_line((line_num + 1) as u32)
                .with_evidence(format!(
                    "{} zero-width character(s) on line {}",
                    zw_count,
                    line_num + 1
                ))
                .with_description(
                    "File contains zero-width characters that can hide instructions from human review.".to_string(),
                )
                .with_remediation(
                    "Remove all zero-width Unicode characters (U+200B, U+200C, U+200D, U+FEFF).".to_string(),
                )
                .with_cwe(116),
            );
        }

        // KS-007: Bidi override characters
        let bidi_count: usize = line.chars().filter(|c| BIDI_CHARS.contains(c)).count();
        if bidi_count > 0 {
            findings.push(
                Finding::new(
                    "KS-007".to_string(),
                    "Bidirectional text override characters".to_string(),
                    Severity::Critical,
                )
                .with_file(path.to_path_buf())
                .with_line((line_num + 1) as u32)
                .with_evidence(format!(
                    "{} bidi override character(s) on line {}",
                    bidi_count,
                    line_num + 1
                ))
                .with_description(
                    "File contains RTL/LTR override characters that can visually disguise malicious code.".to_string(),
                )
                .with_remediation(
                    "Remove bidirectional override characters (U+202A-U+202E, U+2066-U+2069).".to_string(),
                )
                .with_cwe(116),
            );
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zero_width_space() {
        let content = "Normal text\u{200B}hidden";
        let findings = scan_unicode_attacks(Path::new("SKILL.md"), content);
        assert!(findings.iter().any(|f| f.id == "KS-006"));
    }

    #[test]
    fn test_bom() {
        let content = "\u{FEFF}Normal text with BOM";
        let findings = scan_unicode_attacks(Path::new("SKILL.md"), content);
        assert!(findings.iter().any(|f| f.id == "KS-006"));
    }

    #[test]
    fn test_bidi_override() {
        let content = "Look at this \u{202E}evil text";
        let findings = scan_unicode_attacks(Path::new("SKILL.md"), content);
        assert!(findings.iter().any(|f| f.id == "KS-007"));
    }

    #[test]
    fn test_clean_content() {
        let content = "This is perfectly normal markdown content.\n# With headers\nAnd body text.";
        let findings = scan_unicode_attacks(Path::new("SKILL.md"), content);
        assert!(findings.is_empty());
    }

    #[test]
    fn test_multiple_lines() {
        let content = "line 1\nline 2 \u{200B}\nline 3 \u{202E}";
        let findings = scan_unicode_attacks(Path::new("SKILL.md"), content);
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().any(|f| f.id == "KS-006"));
        assert!(findings.iter().any(|f| f.id == "KS-007"));
    }
}
