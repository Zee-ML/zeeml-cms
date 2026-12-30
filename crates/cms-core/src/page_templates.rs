use crate::blocks::{is_safe_url, Block, ContentEntry};
use crate::render::validate_custom_shell_html;
use crate::schemas::ContentTypeSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum LayoutArchetype {
    #[default]
    Standard,
    Editorial,
    DocsToc,
    Brief,
    Feature,
    Landing,
}

impl LayoutArchetype {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Editorial => "editorial",
            Self::DocsToc => "docs-toc",
            Self::Brief => "brief",
            Self::Feature => "feature",
            Self::Landing => "landing",
        }
    }

    pub fn default_schema_type(&self) -> SchemaOrgType {
        match self {
            Self::Editorial => SchemaOrgType::BlogPosting,
            Self::DocsToc => SchemaOrgType::TechArticle,
            Self::Brief | Self::Feature => SchemaOrgType::Article,
            Self::Standard | Self::Landing => SchemaOrgType::WebPage,
        }
    }

    pub fn supports_implicit_h1(&self) -> bool {
        matches!(
            self,
            Self::Editorial | Self::DocsToc | Self::Brief | Self::Feature
        )
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum SchemaOrgType {
    #[default]
    WebPage,
    Article,
    BlogPosting,
    TechArticle,
}

impl SchemaOrgType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::WebPage => "WebPage",
            Self::Article => "Article",
            Self::BlogPosting => "BlogPosting",
            Self::TechArticle => "TechArticle",
        }
    }

    pub fn is_article_like(&self) -> bool {
        matches!(self, Self::Article | Self::BlogPosting | Self::TechArticle)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LayoutOverrides {
    #[serde(default)]
    pub max_width_px: Option<u16>,
    #[serde(default)]
    pub color_mode: Option<String>,
    #[serde(default)]
    pub type_scale: Option<String>,
    #[serde(default)]
    pub hide_header: Option<bool>,
    #[serde(default)]
    pub hide_footer: Option<bool>,
    #[serde(default)]
    pub schema_type: Option<SchemaOrgType>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PageTemplate {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub archetype: LayoutArchetype,
    #[serde(default)]
    pub schema_type: Option<SchemaOrgType>,
    #[serde(default)]
    pub overrides: LayoutOverrides,
    #[serde(default)]
    pub starter_blocks: Vec<Block>,
    #[serde(default)]
    pub scoped_css: String,
    #[serde(default)]
    pub wrapper_header_html: String,
    #[serde(default)]
    pub wrapper_footer_html: String,
    #[serde(default)]
    pub is_builtin: bool,
}

pub const BUILTIN_PAGE_TEMPLATE_IDS: &[&str] = &[
    "standard",
    "editorial",
    "docs-toc",
    "brief",
    "feature",
    "landing",
];

pub fn is_builtin_page_template_id(id: &str) -> bool {
    BUILTIN_PAGE_TEMPLATE_IDS.contains(&id.trim())
}

pub fn list_builtin_page_templates() -> Vec<PageTemplate> {
    vec![
        PageTemplate {
            id: "standard".to_string(),
            name: "Standard Page".to_string(),
            description: "Balanced single-column page layout inheriting your site theme and header/footer.".to_string(),
            archetype: LayoutArchetype::Standard,
            schema_type: Some(SchemaOrgType::WebPage),
            overrides: LayoutOverrides::default(),
            starter_blocks: vec![],
            scoped_css: String::new(),
            wrapper_header_html: String::new(),
            wrapper_footer_html: String::new(),
            is_builtin: true,
        },
        PageTemplate {
            id: "editorial".to_string(),
            name: "Editorial Article".to_string(),
            description: "Focused 680px reading measure with native article heading, byline, date, and read time (no hero block needed).".to_string(),
            archetype: LayoutArchetype::Editorial,
            schema_type: Some(SchemaOrgType::BlogPosting),
            overrides: LayoutOverrides {
                max_width_px: Some(680),
                type_scale: Some("editorial".to_string()),
                ..Default::default()
            },
            starter_blocks: vec![Block::RichText {
                heading: Some("Opening Section".to_string()),
                heading_level: 2,
                paragraphs: vec![
                    "Start directly with your argument or story. The page title renders automatically as the main article heading.".to_string(),
                ],
            }],
            scoped_css: String::new(),
            wrapper_header_html: String::new(),
            wrapper_footer_html: String::new(),
            is_builtin: true,
        },
        PageTemplate {
            id: "docs-toc".to_string(),
            name: "Docs with Sticky TOC".to_string(),
            description: "Two-column technical guide layout with an automatic sticky 'On This Page' outline from H2 headings.".to_string(),
            archetype: LayoutArchetype::DocsToc,
            schema_type: Some(SchemaOrgType::TechArticle),
            overrides: LayoutOverrides {
                max_width_px: Some(1120),
                ..Default::default()
            },
            starter_blocks: vec![
                Block::RichText {
                    heading: Some("Overview".to_string()),
                    heading_level: 2,
                    paragraphs: vec![
                        "Summarize what this guide covers and any prerequisites before diving into setup steps.".to_string(),
                    ],
                },
                Block::CodeBlock {
                    heading: Some("Quick Example".to_string()),
                    language: "bash".to_string(),
                    code: "./zeeml-cms start".to_string(),
                },
                Block::RichText {
                    heading: Some("Configuration".to_string()),
                    heading_level: 2,
                    paragraphs: vec![
                        "Document key options, environment variables, and edge cases in plain language.".to_string(),
                    ],
                },
            ],
            scoped_css: String::new(),
            wrapper_header_html: String::new(),
            wrapper_footer_html: String::new(),
            is_builtin: true,
        },
        PageTemplate {
            id: "brief".to_string(),
            name: "Brief Note / Changelog".to_string(),
            description: "Minimalist field-note or release update shell that opens directly into the title, date, and body with zero hero chrome.".to_string(),
            archetype: LayoutArchetype::Brief,
            schema_type: Some(SchemaOrgType::Article),
            overrides: LayoutOverrides {
                max_width_px: Some(700),
                type_scale: Some("balanced".to_string()),
                ..Default::default()
            },
            starter_blocks: vec![Block::RichText {
                heading: Some("What Changed".to_string()),
                heading_level: 2,
                paragraphs: vec![
                    "- Summarized improvement or fix\n- Link to related documentation".to_string(),
                ],
            }],
            scoped_css: String::new(),
            wrapper_header_html: String::new(),
            wrapper_footer_html: String::new(),
            is_builtin: true,
        },
        PageTemplate {
            id: "feature".to_string(),
            name: "Feature / Case Study".to_string(),
            description: "Wide magazine-style layout with roomy section spacing and strong cover-media framing.".to_string(),
            archetype: LayoutArchetype::Feature,
            schema_type: Some(SchemaOrgType::Article),
            overrides: LayoutOverrides {
                max_width_px: Some(1040),
                type_scale: Some("editorial".to_string()),
                ..Default::default()
            },
            starter_blocks: vec![Block::RichText {
                heading: Some("Key Finding".to_string()),
                heading_level: 2,
                paragraphs: vec![
                    "Present benchmarks, narrative context, or visual case-study walkthroughs across a wide reading canvas.".to_string(),
                ],
            }],
            scoped_css: String::new(),
            wrapper_header_html: String::new(),
            wrapper_footer_html: String::new(),
            is_builtin: true,
        },
        PageTemplate {
            id: "landing".to_string(),
            name: "Landing / Campaign Page".to_string(),
            description: "Wide product or campaign layout supporting hero banners, feature grids, and optional header/footer suppression.".to_string(),
            archetype: LayoutArchetype::Landing,
            schema_type: Some(SchemaOrgType::WebPage),
            overrides: LayoutOverrides {
                max_width_px: Some(1120),
                ..Default::default()
            },
            starter_blocks: vec![
                Block::Hero {
                    heading: "Ship your next campaign cleanly".to_string(),
                    subheading: "Fast static delivery, structured schema, and optional distraction-free chrome.".to_string(),
                    cta_label: Some("Get Started".to_string()),
                    cta_href: Some("/".to_string()),
                    align: Some("center".to_string()),
                    image_src: None,
                    image_alt: None,
                },
                Block::CtaBanner {
                    heading: "Ready to launch?".to_string(),
                    body: "Customize this page layout or suppress site navigation for focused conversions.".to_string(),
                    button_label: "Continue".to_string(),
                    button_href: "/".to_string(),
                },
            ],
            scoped_css: String::new(),
            wrapper_header_html: String::new(),
            wrapper_footer_html: String::new(),
            is_builtin: true,
        },
    ]
}

pub fn builtin_standard_template() -> PageTemplate {
    list_builtin_page_templates()
        .into_iter()
        .next()
        .expect("builtin standard template exists")
}

fn is_valid_template_id(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    s.len() <= 48
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

pub fn validate_layout_overrides(ov: &LayoutOverrides, prefix: &str) -> Vec<String> {
    let mut errors = Vec::new();
    if let Some(w) = ov.max_width_px {
        if !(560..=1440).contains(&w) {
            errors.push(format!("{prefix}max_width_px must be between 560 and 1440"));
        }
    }
    if let Some(ref cm) = ov.color_mode {
        let m = cm.trim().to_ascii_lowercase();
        if !m.is_empty() && !matches!(m.as_str(), "light" | "dark" | "auto") {
            errors.push(format!("{prefix}color_mode must be 'light', 'dark', or 'auto'"));
        }
    }
    if let Some(ref ts) = ov.type_scale {
        let s = ts.trim().to_ascii_lowercase();
        if !s.is_empty() && !matches!(s.as_str(), "compact" | "balanced" | "editorial") {
            errors.push(format!(
                "{prefix}type_scale must be 'compact', 'balanced', or 'editorial'"
            ));
        }
    }
    errors
}

pub fn validate_page_template(tpl: &PageTemplate) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    if !is_valid_template_id(&tpl.id) {
        errors.push(
            "Template ID must be lowercase alphanumeric/hyphen/underscore (1-48 chars, starting with a letter)."
                .to_string(),
        );
    }
    if tpl.name.trim().is_empty() || tpl.name.chars().count() > 80 {
        errors.push("Template name must be 1 to 80 characters.".to_string());
    }
    errors.extend(validate_layout_overrides(&tpl.overrides, "overrides."));

    if tpl.scoped_css.len() > 65_536 {
        errors.push("scoped_css exceeds 64 KB limit.".to_string());
    }
    let lower_css = tpl.scoped_css.to_ascii_lowercase();
    if lower_css.contains("</style")
        || lower_css.contains("<script")
        || lower_css.contains("@import")
        || lower_css.contains("expression(")
        || lower_css.contains("javascript:")
        || lower_css.contains("vbscript:")
        || lower_css.contains("data:text/html")
    {
        errors.push(
            "scoped_css contains disallowed directive (@import, </style, <script, expression, or unsafe URL)."
                .to_string(),
        );
    }

    if !tpl.wrapper_header_html.trim().is_empty() {
        if let Err(e) = validate_custom_shell_html(&tpl.wrapper_header_html) {
            errors.push(format!("wrapper_header_html: {e}"));
        }
    }
    if !tpl.wrapper_footer_html.trim().is_empty() {
        if let Err(e) = validate_custom_shell_html(&tpl.wrapper_footer_html) {
            errors.push(format!("wrapper_footer_html: {e}"));
        }
    }

    for (idx, block) in tpl.starter_blocks.iter().enumerate() {
        match block {
            Block::Hero {
                cta_href: Some(href),
                ..
            } if !href.trim().is_empty() && !is_safe_url(href) => {
                errors.push(format!("starter_blocks[{idx}]: unsafe cta_href '{href}'"));
            }
            Block::CtaBanner { button_href, .. } if !is_safe_url(button_href) => {
                errors.push(format!(
                    "starter_blocks[{idx}]: unsafe button_href '{button_href}'"
                ));
            }
            Block::MediaFigure { src, .. } if !is_safe_url(src) => {
                errors.push(format!("starter_blocks[{idx}]: unsafe media src '{src}'"));
            }
            _ => {}
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

pub fn merge_overrides(
    base: &LayoutOverrides,
    entry_ov: Option<&LayoutOverrides>,
) -> LayoutOverrides {
    let Some(ev) = entry_ov else {
        return base.clone();
    };
    LayoutOverrides {
        max_width_px: ev.max_width_px.or(base.max_width_px),
        color_mode: ev
            .color_mode
            .as_ref()
            .filter(|s| !s.trim().is_empty())
            .cloned()
            .or_else(|| base.color_mode.clone()),
        type_scale: ev
            .type_scale
            .as_ref()
            .filter(|s| !s.trim().is_empty())
            .cloned()
            .or_else(|| base.type_scale.clone()),
        hide_header: ev.hide_header.or(base.hide_header),
        hide_footer: ev.hide_footer.or(base.hide_footer),
        schema_type: ev.schema_type.or(base.schema_type),
    }
}

pub fn effective_schema_type(tpl: &PageTemplate, merged_ov: &LayoutOverrides) -> SchemaOrgType {
    merged_ov
        .schema_type
        .or(tpl.schema_type)
        .unwrap_or_else(|| tpl.archetype.default_schema_type())
}

/// Resolution precedence: Entry.template_id -> Schema.default_template_id -> built-in "standard".
pub fn resolve_effective_template(
    entry: &ContentEntry,
    schemas: &[ContentTypeSchema],
    custom_templates: &[PageTemplate],
) -> PageTemplate {
    let entry_id = entry
        .template_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let collection_default = schemas
        .iter()
        .find(|s| s.id == entry.collection)
        .and_then(|s| s.default_template_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let target_id = entry_id.or(collection_default).unwrap_or("standard");

    if !is_builtin_page_template_id(target_id) {
        if let Some(custom) = custom_templates.iter().find(|t| t.id == target_id) {
            return custom.clone();
        }
    }
    list_builtin_page_templates()
        .into_iter()
        .find(|t| t.id == target_id)
        .unwrap_or_else(builtin_standard_template)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocks::{EntryStatus, SeoMeta};

    fn base_entry() -> ContentEntry {
        ContentEntry {
            id: "e1".to_string(),
            collection: "posts".to_string(),
            slug: "/test-post".to_string(),
            status: EntryStatus::Published,
            seo: SeoMeta {
                title: "Detemplatized Article Example".to_string(),
                description: "A clean article demonstrating per-page layout resolution without forcing a hero banner block.".to_string(),
                canonical_path: "/test-post".to_string(),
                robots: None,
                og_image: None,
                og_image_alt: None,
                extra_json_ld: None,
            },
            author: Some("Editorial Team".to_string()),
            tags: vec![],
            excerpt: None,
            locale: "en".to_string(),
            translation_group: None,
            publish_at: None,
            unpublish_at: None,
            review_stage: None,
            review_note: None,
            custom_fields: Default::default(),
            template_id: None,
            layout_overrides: None,
            blocks: vec![],
            published_at: "2026-12-28T00:00:00Z".to_string(),
            updated_at: "2026-12-28T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn resolves_template_precedence_entry_then_collection_then_standard() {
        let mut entry = base_entry();
        let schemas = vec![ContentTypeSchema {
            id: "posts".to_string(),
            display_name: "Posts".to_string(),
            description: String::new(),
            is_single_type: false,
            default_template_id: Some("editorial".to_string()),
            fields: vec![],
        }];
        let custom = vec![PageTemplate {
            id: "release-note".to_string(),
            name: "Release Note".to_string(),
            description: String::new(),
            archetype: LayoutArchetype::Brief,
            schema_type: Some(SchemaOrgType::Article),
            overrides: LayoutOverrides::default(),
            starter_blocks: vec![],
            scoped_css: String::new(),
            wrapper_header_html: String::new(),
            wrapper_footer_html: String::new(),
            is_builtin: false,
        }];

        // Fallback to standard without schema default
        assert_eq!(
            resolve_effective_template(&entry, &[], &custom).id,
            "standard"
        );
        // Collection default overrides standard
        assert_eq!(
            resolve_effective_template(&entry, &schemas, &custom).id,
            "editorial"
        );
        // Entry template_id overrides collection default
        entry.template_id = Some("release-note".to_string());
        assert_eq!(
            resolve_effective_template(&entry, &schemas, &custom).id,
            "release-note"
        );
    }

    #[test]
    fn blocks_xss_and_css_injection_in_custom_page_template() {
        let bad = PageTemplate {
            id: "evil-tpl".to_string(),
            name: "Evil".to_string(),
            description: String::new(),
            archetype: LayoutArchetype::Brief,
            schema_type: None,
            overrides: LayoutOverrides {
                max_width_px: Some(200),
                ..Default::default()
            },
            starter_blocks: vec![],
            scoped_css: "</style><script>alert(1)</script>".to_string(),
            wrapper_header_html: "<script>alert(1)</script>".to_string(),
            wrapper_footer_html: String::new(),
            is_builtin: false,
        };
        let errs = validate_page_template(&bad).unwrap_err();
        assert!(errs.len() >= 3, "got: {errs:?}");
    }
}
