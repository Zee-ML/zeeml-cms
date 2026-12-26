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
    /// Curated font pairing: "system-clean" | "editorial-serif" | "modern-saas" | "tech-mono" | "warm-journal" | "bold-studio"
    #[serde(default = "default_font_pairing")]
    pub font_pairing: String,
    /// "light" | "dark" | "auto"
    #[serde(default = "default_color_mode")]
    pub color_mode: String,
    /// Optional secondary brand color for gradients & highlights
    #[serde(default)]
    pub accent_secondary: Option<String>,
    #[serde(default)]
    pub hero_gradient: bool,
    /// "compact" | "balanced" | "editorial"
    #[serde(default = "default_type_scale")]
    pub type_scale: String,
    /// 600 | 700 | 800
    #[serde(default = "default_heading_weight")]
    pub heading_weight: u16,
    /// "solid" | "pill" | "outline" | "soft"
    #[serde(default = "default_button_style")]
    pub button_style: String,
    /// "bordered" | "elevated" | "flat" | "glass"
    #[serde(default = "default_card_style")]
    pub card_style: String,
    /// "compact" | "balanced" | "spacious"
    #[serde(default = "default_section_spacing")]
    pub section_spacing: String,
}

fn default_font_pairing() -> String {
    "system-clean".to_string()
}
fn default_color_mode() -> String {
    "light".to_string()
}
fn default_type_scale() -> String {
    "balanced".to_string()
}
fn default_heading_weight() -> u16 {
    700
}
fn default_button_style() -> String {
    "solid".to_string()
}
fn default_card_style() -> String {
    "bordered".to_string()
}
fn default_section_spacing() -> String {
    "balanced".to_string()
}

impl Default for ThemeTokens {
    fn default() -> Self {
        Self {
            name: "zeeml-official".to_string(),
            bg_surface: "#f8fafc".to_string(),
            bg_card: "#ffffff".to_string(),
            text_primary: "#0f172a".to_string(),
            text_muted: "#64748b".to_string(),
            accent: "#1B2F7A".to_string(),
            border: "#e2e8f0".to_string(),
            font_sans: "'Inter', system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif".to_string(),
            font_heading: "'Inter', system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif".to_string(),
            radius_px: 10,
            max_width_px: 880,
            font_pairing: default_font_pairing(),
            color_mode: default_color_mode(),
            accent_secondary: Some("#4361C2".to_string()),
            hero_gradient: false,
            type_scale: default_type_scale(),
            heading_weight: default_heading_weight(),
            button_style: default_button_style(),
            card_style: default_card_style(),
            section_spacing: default_section_spacing(),
        }
    }
}

/// Optional Tier-2 Designer HTML/CSS Layout Shell (sanitized against script injection).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct CustomThemeShell {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub custom_header_html: String,
    #[serde(default)]
    pub custom_footer_html: String,
    #[serde(default)]
    pub custom_css: String,
}

fn sanitize_css_value(val: &str) -> String {
    val.chars()
        .filter(|c| !matches!(c, ';' | '{' | '}' | '<' | '>' | '\n' | '\r'))
        .collect()
}

/// Returns Google Fonts `<link>` tags ONLY when a web-font pairing is chosen (zero requests for system-clean).
pub fn render_font_pairing_head(tokens: &ThemeTokens) -> String {
    let family_query = match tokens.font_pairing.as_str() {
        "editorial-serif" => Some("family=Playfair+Display:wght@600;700;800&family=Inter:wght@400;500;600;700"),
        "modern-saas" => Some("family=Plus+Jakarta+Sans:wght@600;700;800&family=Inter:wght@400;500;600;700"),
        "tech-mono" => Some("family=Space+Grotesk:wght@600;700&family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;600"),
        "warm-journal" => Some("family=Merriweather:wght@700;900&family=Source+Sans+3:wght@400;600;700"),
        "bold-studio" => Some("family=Outfit:wght@600;700;800&family=DM+Sans:wght@400;500;700"),
        _ => None,
    };
    let Some(q) = family_query else {
        return String::new();
    };
    format!(
        "<link rel=\"preconnect\" href=\"https://fonts.googleapis.com\">\n<link rel=\"preconnect\" href=\"https://fonts.gstatic.com\" crossorigin>\n<link rel=\"stylesheet\" href=\"https://fonts.googleapis.com/css2?{q}&display=swap\">\n"
    )
}

fn resolve_fonts(tokens: &ThemeTokens) -> (String, String) {
    match tokens.font_pairing.as_str() {
        "editorial-serif" => (
            "'Inter', system-ui, sans-serif".to_string(),
            "'Playfair Display', Georgia, serif".to_string(),
        ),
        "modern-saas" => (
            "'Inter', system-ui, sans-serif".to_string(),
            "'Plus Jakarta Sans', system-ui, sans-serif".to_string(),
        ),
        "tech-mono" => (
            "'Inter', system-ui, sans-serif".to_string(),
            "'Space Grotesk', system-ui, sans-serif".to_string(),
        ),
        "warm-journal" => (
            "'Source Sans 3', system-ui, sans-serif".to_string(),
            "'Merriweather', Georgia, serif".to_string(),
        ),
        "bold-studio" => (
            "'DM Sans', system-ui, sans-serif".to_string(),
            "'Outfit', system-ui, sans-serif".to_string(),
        ),
        _ => (
            sanitize_css_value(&tokens.font_sans),
            sanitize_css_value(&tokens.font_heading),
        ),
    }
}

pub fn compile_theme_css(tokens: &ThemeTokens) -> String {
    let (font_sans, font_heading) = resolve_fonts(tokens);
    let accent2 = tokens
        .accent_secondary
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&tokens.accent);
    let base_size = match tokens.type_scale.as_str() {
        "compact" => "15px",
        "editorial" => "18px",
        _ => "16.5px",
    };
    let sec_pad = match tokens.section_spacing.as_str() {
        "compact" => "1.5rem",
        "spacious" => "3.75rem",
        _ => "2.5rem",
    };
    let h_weight = tokens.heading_weight.clamp(500, 900);
    let btn_radius = match tokens.button_style.as_str() {
        "pill" => "999px".to_string(),
        _ => format!("{}px", tokens.radius_px.min(32)),
    };
    let btn_css = match tokens.button_style.as_str() {
        "outline" => ".zcms-btn{background:transparent;color:var(--zcms-accent);border:2px solid var(--zcms-accent)}.zcms-btn:hover{background:var(--zcms-accent);color:#fff}",
        "soft" => ".zcms-btn{background:color-mix(in srgb,var(--zcms-accent) 14%,transparent);color:var(--zcms-accent);border:1px solid color-mix(in srgb,var(--zcms-accent) 30%,transparent)}",
        _ => ".zcms-btn{background:var(--zcms-accent);color:#fff;border:1px solid transparent}",
    };
    let card_css = match tokens.card_style.as_str() {
        "elevated" => ".zcms-card{border:1px solid color-mix(in srgb,var(--zcms-border) 60%,transparent);box-shadow:0 8px 28px rgba(15,23,42,.08)}",
        "flat" => ".zcms-card{border:none;background:color-mix(in srgb,var(--zcms-card) 70%,var(--zcms-bg))}",
        "glass" => ".zcms-card{background:color-mix(in srgb,var(--zcms-card) 78%,transparent);backdrop-filter:blur(10px);border:1px solid color-mix(in srgb,var(--zcms-border) 70%,transparent);box-shadow:0 6px 24px rgba(15,23,42,.06)}",
        _ => ".zcms-card{border:1px solid var(--zcms-border)}",
    };
    let hero_grad_css = if tokens.hero_gradient {
        ".zcms-hero{background:linear-gradient(135deg,var(--zcms-accent),var(--zcms-accent-2));color:#fff;padding:3rem 2rem;border-radius:var(--zcms-radius);margin-bottom:1.5rem}.zcms-hero .zcms-lead{color:rgba(255,255,255,.9)}.zcms-hero .zcms-btn{background:#fff;color:var(--zcms-accent)}"
    } else {
        ""
    };
    let dark_block = match tokens.color_mode.as_str() {
        "dark" => ":root{--zcms-bg:#0b1120;--zcms-card:#111827;--zcms-text:#f8fafc;--zcms-muted:#94a3b8;--zcms-border:#1e293b;}\n",
        "auto" => "@media(prefers-color-scheme:dark){:root{--zcms-bg:#0b1120;--zcms-card:#111827;--zcms-text:#f8fafc;--zcms-muted:#94a3b8;--zcms-border:#1e293b;}}\n",
        _ => "",
    };

    format!(
        ":root {{\n  --zcms-bg: {};\n  --zcms-card: {};\n  --zcms-text: {};\n  --zcms-muted: {};\n  --zcms-accent: {};\n  --zcms-accent-2: {};\n  --zcms-border: {};\n  --zcms-font-sans: {};\n  --zcms-font-heading: {};\n  --zcms-radius: {}px;\n  --zcms-btn-radius: {};\n  --zcms-max-w: {}px;\n  --zcms-base-size: {};\n  --zcms-h-weight: {};\n  --zcms-sec-pad: {};\n}}\n{}{}{}{}\n",
        sanitize_css_value(&tokens.bg_surface),
        sanitize_css_value(&tokens.bg_card),
        sanitize_css_value(&tokens.text_primary),
        sanitize_css_value(&tokens.text_muted),
        sanitize_css_value(&tokens.accent),
        sanitize_css_value(accent2),
        sanitize_css_value(&tokens.border),
        font_sans,
        font_heading,
        tokens.radius_px.min(32),
        btn_radius,
        tokens.max_width_px.clamp(640, 1440),
        base_size,
        h_weight,
        sec_pad,
        dark_block,
        btn_css,
        card_css,
        hero_grad_css,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn font_pairing_zero_network_for_system_and_google_link_for_web_font() {
        let mut t = ThemeTokens::default();
        assert_eq!(render_font_pairing_head(&t), "");
        t.font_pairing = "editorial-serif".to_string();
        let head = render_font_pairing_head(&t);
        assert!(head.contains("Playfair+Display"));
        assert!(head.contains("display=swap"));

        t.color_mode = "auto".to_string();
        t.button_style = "pill".to_string();
        t.hero_gradient = true;
        let css = compile_theme_css(&t);
        assert!(css.contains("prefers-color-scheme:dark"));
        assert!(css.contains("--zcms-btn-radius: 999px"));
        assert!(css.contains("linear-gradient"));
    }
}
