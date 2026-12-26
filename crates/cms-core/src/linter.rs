use crate::blocks::{Block, ContentEntry};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LintIssue {
    pub code: String,
    pub severity: LintSeverity,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditReport {
    pub score: u8,
    pub issues: Vec<LintIssue>,
}

const BANNED_AI_PHRASES: &[&str] = &[
    "delve into",
    "tapestry of",
    "testament to",
    "look no further",
    "due to the fact that",
    "in order to facilitate",
    "game-changer",
    "rapidly evolving",
    "seamless",
    "leverage",
];

/// Deterministic on-page SEO & content audit (Guardrail #7 & #11: identical on native server and wasm32 browser preview).
pub fn audit_entry(entry: &ContentEntry, rendered_html: &str) -> AuditReport {
    let mut issues = Vec::new();

    // 1. Title length bounds
    let title_len = entry.seo.title.chars().count();
    if !(25..=65).contains(&title_len) {
        issues.push(LintIssue {
            code: "SEO_TITLE_LENGTH".to_string(),
            severity: LintSeverity::Warning,
            message: format!("Title length is {title_len} chars (recommended 25-65)."),
        });
    }

    // 2. Meta description length bounds
    let desc_len = entry.seo.description.chars().count();
    if !(110..=160).contains(&desc_len) {
        issues.push(LintIssue {
            code: "SEO_DESCRIPTION_LENGTH".to_string(),
            severity: LintSeverity::Warning,
            message: format!("Meta description is {desc_len} chars (recommended 110-160)."),
        });
    }

    // 3. Single <h1> check
    let h1_count = rendered_html.matches("<h1").count();
    if h1_count != 1 {
        issues.push(LintIssue {
            code: "SEO_SINGLE_H1".to_string(),
            severity: LintSeverity::Error,
            message: format!("Expected exactly 1 <h1> element, found {h1_count}."),
        });
    }

    // 4. Wikidata grounding moratorium guard
    let lower_html = rendered_html.to_ascii_lowercase();
    if lower_html.contains("wikidata.org") || lower_html.contains("/wiki/q") {
        issues.push(LintIssue {
            code: "WIKIDATA_MORATORIUM".to_string(),
            severity: LintSeverity::Error,
            message: "Wikidata entity grounding is disallowed under ZeeML guardrails.".to_string(),
        });
    }

    // 5. Image CLS & alt checks from structured blocks
    for (idx, block) in entry.blocks.iter().enumerate() {
        if let Block::MediaFigure { width, height, alt, caption, .. } = block {
            if *width == 0 || *height == 0 {
                issues.push(LintIssue {
                    code: "CLS_IMAGE_DIMENSIONS".to_string(),
                    severity: LintSeverity::Error,
                    message: format!("Block {idx} image missing explicit width/height."),
                });
            }
            if alt.trim().is_empty() {
                issues.push(LintIssue {
                    code: "A11Y_IMAGE_ALT".to_string(),
                    severity: LintSeverity::Error,
                    message: format!("Block {idx} image missing descriptive alt text."),
                });
            }
            if caption.trim().is_empty() {
                issues.push(LintIssue {
                    code: "CONTENT_MISSING_CAPTION".to_string(),
                    severity: LintSeverity::Warning,
                    message: format!("Block {idx} figure missing figcaption."),
                });
            }
        }
    }

    // 6. AI slop cliché scan
    for phrase in BANNED_AI_PHRASES {
        if lower_html.contains(phrase) {
            issues.push(LintIssue {
                code: "CONTENT_AI_CLICHE".to_string(),
                severity: LintSeverity::Warning,
                message: format!("Avoid cliché phrase '{phrase}' in editorial prose."),
            });
        }
    }

    let mut penalty: u8 = 0;
    for issue in &issues {
        penalty = penalty.saturating_add(match issue.severity {
            LintSeverity::Error => 20,
            LintSeverity::Warning => 6,
        });
    }
    AuditReport {
        score: 100u8.saturating_sub(penalty),
        issues,
    }
}
