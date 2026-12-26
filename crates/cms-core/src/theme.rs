use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ThemeTokens {
    pub name: String,
    pub bg_surface: String,
    pub bg_card: String,
    pub text_primary: String,
    pub text_muted: String,
    pub accent: String,
    pub border: String,
    pub font_sans: String,
    pub font_heading: String,
    pub radius_px: u16,
    pub max_width_px: u16,
}

impl Default for ThemeTokens {
    fn default() -> Self {
        Self {
            name: "editorial-clean".to_string(),
            bg_surface: "#f8fafc".to_string(),
            bg_card: "#ffffff".to_string(),
            text_primary: "#0f172a".to_string(),
            text_muted: "#475569".to_string(),
            accent: "#1e3a8a".to_string(),
            border: "#e2e8f0".to_string(),
            font_sans: "system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif".to_string(),
            font_heading: "Georgia, 'Times New Roman', serif".to_string(),
            radius_px: 10,
            max_width_px: 880,
        }
    }
}

fn sanitize_css_value(val: &str) -> String {
    val.chars()
        .filter(|c| !matches!(c, ';' | '{' | '}' | '<' | '>' | '\n' | '\r'))
        .collect()
}

pub fn compile_theme_css(tokens: &ThemeTokens) -> String {
    format!(
        ":root {{\n  --zcms-bg: {};\n  --zcms-card: {};\n  --zcms-text: {};\n  --zcms-muted: {};\n  --zcms-accent: {};\n  --zcms-border: {};\n  --zcms-font-sans: {};\n  --zcms-font-heading: {};\n  --zcms-radius: {}px;\n  --zcms-max-w: {}px;\n}}\n",
        sanitize_css_value(&tokens.bg_surface),
        sanitize_css_value(&tokens.bg_card),
        sanitize_css_value(&tokens.text_primary),
        sanitize_css_value(&tokens.text_muted),
        sanitize_css_value(&tokens.accent),
        sanitize_css_value(&tokens.border),
        sanitize_css_value(&tokens.font_sans),
        sanitize_css_value(&tokens.font_heading),
        tokens.radius_px.min(32),
        tokens.max_width_px.clamp(640, 1440),
    )
}
