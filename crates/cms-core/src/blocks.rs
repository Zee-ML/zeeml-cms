use serde::{Deserialize, Serialize};

/// Canonical typed block definitions (Guardrail #4: strict typed Block JSON, no unvalidated raw script/HTML).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Block {
    Hero {
        heading: String,
        subheading: String,
        #[serde(default)]
        cta_label: Option<String>,
        #[serde(default)]
        cta_href: Option<String>,
        #[serde(default)]
        align: Option<String>,
        #[serde(default)]
        image_src: Option<String>,
        #[serde(default)]
        image_alt: Option<String>,
    },
    RichText {
        #[serde(default)]
        heading: Option<String>,
        #[serde(default = "default_heading_level")]
        heading_level: u8,
        paragraphs: Vec<String>,
    },
    FeatureGrid {
        heading: String,
        #[serde(default)]
        columns: Option<u8>,
        items: Vec<FeatureItem>,
    },
    Faq {
        heading: String,
        items: Vec<FaqItem>,
    },
    ComparisonTable {
        heading: String,
        headers: Vec<String>,
        rows: Vec<Vec<String>>,
    },
    PricingTable {
        heading: String,
        tiers: Vec<PricingTier>,
    },
    CodeBlock {
        #[serde(default)]
        heading: Option<String>,
        language: String,
        code: String,
    },
    Callout {
        tone: String,
        title: String,
        body: String,
    },
    PostList {
        heading: String,
        collection: String,
        #[serde(default = "default_post_list_max")]
        max_items: usize,
    },
    MediaFigure {
        src: String,
        alt: String,
        width: u32,
        height: u32,
        caption: String,
    },
    CtaBanner {
        heading: String,
        body: String,
        button_label: String,
        button_href: String,
    },
    AudioEmbed {
        title: String,
        #[serde(default)]
        audio_url: Option<String>,
        #[serde(default)]
        duration_sec: Option<u32>,
    },
    VideoEmbed {
        title: String,
        src: String,
        #[serde(default)]
        poster: Option<String>,
        #[serde(default)]
        caption: String,
    },
    ImageGallery {
        heading: String,
        #[serde(default = "default_gallery_cols")]
        columns: u8,
        #[serde(default = "default_gallery_aspect")]
        aspect: String,
        items: Vec<GalleryImage>,
    },
    FileDownload {
        title: String,
        #[serde(default)]
        description: String,
        file_url: String,
        #[serde(default)]
        file_label: String,
        #[serde(default)]
        file_size_label: String,
    },
    ContactForm {
        #[serde(default = "default_form_name")]
        form_name: String,
        heading: String,
        #[serde(default)]
        description: String,
        #[serde(default = "default_submit_label")]
        submit_label: String,
        #[serde(default = "default_form_success_message")]
        success_message: String,
        #[serde(default)]
        action_url: Option<String>,
        #[serde(default = "default_true_bool")]
        show_name: bool,
        #[serde(default = "default_true_bool")]
        show_email: bool,
        #[serde(default = "default_true_bool")]
        show_message: bool,
        #[serde(default)]
        message_placeholder: String,
    },
}

fn default_form_name() -> String {
    "contact".to_string()
}
fn default_submit_label() -> String {
    "Send Message".to_string()
}
fn default_form_success_message() -> String {
    "Thank you! Your message has been received.".to_string()
}
fn default_true_bool() -> bool {
    true
}

fn default_gallery_cols() -> u8 {
    3
}
fn default_gallery_aspect() -> String {
    "4:3".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GalleryImage {
    pub src: String,
    pub alt: String,
    #[serde(default)]
    pub caption: String,
}

fn default_heading_level() -> u8 {
    2
}

fn default_post_list_max() -> usize {
    6
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FeatureItem {
    pub title: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FaqItem {
    pub question: String,
    pub answer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PricingTier {
    pub name: String,
    pub price: String,
    #[serde(default)]
    pub period: String,
    #[serde(default)]
    pub badge: Option<String>,
    #[serde(default)]
    pub highlighted: bool,
    #[serde(default)]
    pub features: Vec<String>,
    #[serde(default)]
    pub cta_label: Option<String>,
    #[serde(default)]
    pub cta_href: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NavLink {
    pub label: String,
    pub href: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SiteLayout {
    pub brand_name: String,
    #[serde(default)]
    pub logo_url: Option<String>,
    #[serde(default)]
    pub favicon_url: Option<String>,
    #[serde(default = "default_header_style")]
    pub header_style: String,
    #[serde(default)]
    pub nav_links: Vec<NavLink>,
    #[serde(default)]
    pub footer_links: Vec<NavLink>,
    #[serde(default)]
    pub footer_text: String,
    #[serde(default)]
    pub verification_meta: Option<String>,
    #[serde(default)]
    pub custom_css: String,
    #[serde(default)]
    pub custom_robots_txt: String,
}

fn default_header_style() -> String {
    "split".to_string()
}

impl Default for SiteLayout {
    fn default() -> Self {
        Self {
            brand_name: "ZeeML CMS".to_string(),
            logo_url: None,
            favicon_url: None,
            header_style: "split".to_string(),
            nav_links: vec![NavLink {
                label: "Home".to_string(),
                href: "/".to_string(),
            }],
            footer_links: vec![
                NavLink {
                    label: "RSS".to_string(),
                    href: "/rss.xml".to_string(),
                },
                NavLink {
                    label: "Sitemap".to_string(),
                    href: "/sitemap.xml".to_string(),
                },
            ],
            footer_text: "Published with ZeeML CMS.".to_string(),
            verification_meta: None,
            custom_css: String::new(),
            custom_robots_txt: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SeoMeta {
    pub title: String,
    pub description: String,
    #[serde(default)]
    pub canonical_path: String,
    #[serde(default)]
    pub robots: Option<String>,
    #[serde(default)]
    pub og_image: Option<String>,
    #[serde(default)]
    pub og_image_alt: Option<String>,
    #[serde(default)]
    pub extra_json_ld: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ContentEntry {
    #[serde(default)]
    pub id: String,
    #[serde(default = "default_collection")]
    pub collection: String,
    pub slug: String,
    #[serde(default = "default_entry_status")]
    pub status: EntryStatus,
    pub seo: SeoMeta,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub excerpt: Option<String>,
    #[serde(default = "default_locale")]
    pub locale: String,
    #[serde(default)]
    pub translation_group: Option<String>,
    #[serde(default)]
    pub publish_at: Option<String>,
    #[serde(default)]
    pub unpublish_at: Option<String>,
    #[serde(default)]
    pub review_stage: Option<String>,
    #[serde(default)]
    pub review_note: Option<String>,
    #[serde(default)]
    pub custom_fields: std::collections::BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub template_id: Option<String>,
    #[serde(default)]
    pub layout_overrides: Option<crate::page_templates::LayoutOverrides>,
    #[serde(default)]
    pub blocks: Vec<Block>,
    #[serde(default)]
    pub published_at: String,
    #[serde(default)]
    pub updated_at: String,
}

pub fn default_locale() -> String {
    "en".to_string()
}

pub fn default_collection() -> String {
    "pages".to_string()
}

pub fn default_entry_status() -> EntryStatus {
    EntryStatus::Draft
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EntryStatus {
    Draft,
    Published,
    Archived,
}

/// Validates safe URLs (blocks control chars/CRLF, `javascript:`, `vbscript:`, and `data:text/html`).
pub fn is_safe_url(raw: &str) -> bool {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    let s = raw.trim();
    if s.is_empty() {
        return false;
    }
    if s.starts_with('/') && !s.starts_with("//") {
        return true;
    }
    if s.starts_with('#') {
        return true;
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") || lower.starts_with("mailto:") {
        return true;
    }
    false
}

pub fn validate_site_layout(layout: &SiteLayout) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    if layout.brand_name.trim().is_empty() {
        errors.push("brand_name must not be empty".to_string());
    }
    if let Some(ref logo) = layout.logo_url {
        if !logo.trim().is_empty() && !is_safe_url(logo) {
            errors.push(format!("unsafe logo_url '{logo}'"));
        }
    }
    if let Some(ref fav) = layout.favicon_url {
        if !fav.trim().is_empty() && !is_safe_url(fav) {
            errors.push(format!("unsafe favicon_url '{fav}'"));
        }
    }
    for (i, link) in layout.nav_links.iter().enumerate() {
        if !is_safe_url(&link.href) {
            errors.push(format!("nav_links[{i}]: unsafe href '{}'", link.href));
        }
    }
    for (i, link) in layout.footer_links.iter().enumerate() {
        if !is_safe_url(&link.href) {
            errors.push(format!("footer_links[{i}]: unsafe href '{}'", link.href));
        }
    }
    let lower_css = layout.custom_css.to_ascii_lowercase();
    if layout.custom_css.len() > 65_536 {
        errors.push("custom_css exceeds 64 KB limit".to_string());
    }
    if lower_css.contains("</style")
        || lower_css.contains("<script")
        || lower_css.contains("@import")
        || lower_css.contains("expression(")
        || lower_css.contains("javascript:")
        || lower_css.contains("vbscript:")
        || lower_css.contains("data:text/html")
    {
        errors.push("custom_css contains disallowed directive (@import, </style, <script, expression, or unsafe URL)".to_string());
    }
    if layout.custom_robots_txt.len() > 16_384 {
        errors.push("custom_robots_txt exceeds 16 KB limit".to_string());
    }
    if layout
        .custom_robots_txt
        .bytes()
        .any(|b| (b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t')) || b == 0x7f)
    {
        errors.push("custom_robots_txt contains disallowed control characters".to_string());
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Validates a ContentEntry against structural & security invariants before saving or rendering.
pub fn validate_entry(entry: &ContentEntry) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    if entry.slug.trim().is_empty() || !entry.slug.starts_with('/') {
        errors.push("slug must start with '/'".to_string());
    }
    if entry.slug.len() > 256 {
        errors.push("slug must be at most 256 characters".to_string());
    }
    if entry.seo.title.trim().is_empty() {
        errors.push("seo.title must not be empty".to_string());
    }
    if entry.seo.title.len() > 300 {
        errors.push("seo.title must be at most 300 characters".to_string());
    }
    if entry.seo.description.trim().is_empty() {
        errors.push("seo.description must not be empty".to_string());
    }
    if entry.seo.description.len() > 1000 {
        errors.push("seo.description must be at most 1000 characters".to_string());
    }
    if let Some(ref og) = entry.seo.og_image {
        if !og.trim().is_empty() && !is_safe_url(og) {
            errors.push(format!("seo.og_image: unsafe url '{og}'"));
        }
    }
    if let Some(ref extra) = entry.seo.extra_json_ld {
        let serialized = serde_json::to_string(extra).unwrap_or_default();
        if serialized.len() > 16_384 {
            errors.push("seo.extra_json_ld exceeds 16 KB limit".to_string());
        } else {
            let valid_node = |v: &serde_json::Value| {
                v.as_object()
                    .and_then(|o| o.get("@type"))
                    .and_then(|t| t.as_str())
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false)
            };
            let ok = match extra {
                serde_json::Value::Object(_) => valid_node(extra),
                serde_json::Value::Array(arr) => !arr.is_empty() && arr.iter().all(valid_node),
                _ => false,
            };
            if !ok {
                errors.push("seo.extra_json_ld must be a JSON-LD object or non-empty array of objects each with a non-empty \"@type\" string".to_string());
            }
        }
    }
    if let Some(ref ov) = entry.layout_overrides {
        errors.extend(crate::page_templates::validate_layout_overrides(
            ov,
            "layout_overrides.",
        ));
    }
    for (idx, block) in entry.blocks.iter().enumerate() {
        match block {
            Block::Hero {
                cta_href,
                image_src,
                ..
            } => {
                if let Some(href) = cta_href {
                    if !href.trim().is_empty() && !is_safe_url(href) {
                        errors.push(format!("block[{idx}]: unsafe cta_href '{href}'"));
                    }
                }
                if let Some(src) = image_src {
                    if !src.trim().is_empty() && !is_safe_url(src) {
                        errors.push(format!("block[{idx}]: unsafe image_src '{src}'"));
                    }
                }
            }
            Block::CtaBanner { button_href, .. } if !is_safe_url(button_href) => {
                errors.push(format!("block[{idx}]: unsafe button_href '{button_href}'"));
            }
            Block::PricingTable { tiers, .. } => {
                for (ti, t) in tiers.iter().enumerate() {
                    if let Some(ref href) = t.cta_href {
                        if !href.trim().is_empty() && !is_safe_url(href) {
                            errors.push(format!("block[{idx}].tiers[{ti}]: unsafe cta_href '{href}'"));
                        }
                    }
                }
            }
            Block::MediaFigure { src, alt, width, height, .. } => {
                if !is_safe_url(src) {
                    errors.push(format!("block[{idx}]: unsafe media src '{src}'"));
                }
                if alt.trim().is_empty() {
                    errors.push(format!("block[{idx}]: media figure requires non-empty alt"));
                }
                if *width == 0 || *height == 0 {
                    errors.push(format!("block[{idx}]: media figure requires explicit width and height > 0"));
                }
            }
            Block::VideoEmbed { src, poster, .. } => {
                if !is_safe_url(src) {
                    errors.push(format!("block[{idx}]: unsafe video src '{src}'"));
                }
                if let Some(ref p) = poster {
                    if !p.trim().is_empty() && !is_safe_url(p) {
                        errors.push(format!("block[{idx}]: unsafe video poster '{p}'"));
                    }
                }
            }
            Block::ImageGallery { items, .. } => {
                for (gi, img) in items.iter().enumerate() {
                    if !is_safe_url(&img.src) {
                        errors.push(format!("block[{idx}].items[{gi}]: unsafe gallery image src '{}'", img.src));
                    }
                }
            }
            Block::FileDownload { file_url, .. } => {
                if !is_safe_url(file_url) {
                    errors.push(format!("block[{idx}]: unsafe file_url '{file_url}'"));
                }
            }
            Block::ContactForm {
                form_name,
                heading,
                action_url,
                ..
            } => {
                if heading.trim().is_empty() {
                    errors.push(format!("block[{idx}]: contact_form requires non-empty heading"));
                }
                let fn_trim = form_name.trim();
                if fn_trim.is_empty()
                    || fn_trim.len() > 64
                    || !fn_trim
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    errors.push(format!(
                        "block[{idx}]: contact_form form_name must be 1-64 chars (ASCII alphanumeric, '-', '_')"
                    ));
                }
                if let Some(ref u) = action_url {
                    let ut = u.trim();
                    if !ut.is_empty()
                        && (!is_safe_url(ut) || ut.to_ascii_lowercase().starts_with("mailto:"))
                    {
                        errors.push(format!("block[{idx}]: unsafe contact_form action_url '{u}'"));
                    }
                }
            }
            Block::AudioEmbed { audio_url: Some(url), .. } if !is_safe_url(url) => {
                errors.push(format!("block[{idx}]: unsafe audio_url '{url}'"));
            }
            Block::RichText { heading_level, .. } if !(2..=6).contains(heading_level) => {
                errors.push(format!("block[{idx}]: rich_text heading_level must be between 2 and 6"));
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
