use crate::blocks::{is_safe_url, ContentEntry};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FieldType {
    Text,
    LongText,
    Number,
    Boolean,
    Email,
    Url,
    Date,
    Enum,
    Uid,
    Relation,
    Component,
    DynamicZone,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FieldCondition {
    pub field: String,
    pub equals: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ComponentSchema {
    pub id: String,
    pub display_name: String,
    #[serde(default)]
    pub category: String,
    pub fields: Vec<SchemaField>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SchemaField {
    pub name: String,
    pub label: String,
    pub field_type: FieldType,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub unique: bool,
    #[serde(default)]
    pub private: bool,
    #[serde(default)]
    pub min_len: Option<usize>,
    #[serde(default)]
    pub max_len: Option<usize>,
    #[serde(default)]
    pub enum_options: Vec<String>,
    #[serde(default)]
    pub relation_collection: Option<String>,
    #[serde(default)]
    pub relation_many: bool,
    #[serde(default)]
    pub component_id: Option<String>,
    #[serde(default)]
    pub allowed_components: Vec<String>,
    #[serde(default)]
    pub condition: Option<FieldCondition>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ContentTypeSchema {
    /// Collection identifier (lowercase slug, matches ContentEntry.collection, e.g. "products").
    pub id: String,
    pub display_name: String,
    #[serde(default)]
    pub description: String,
    /// When true, enforces at most 1 singleton entry in this collection (Single Type).
    #[serde(default)]
    pub is_single_type: bool,
    /// Optional default page layout template ID applied to entries in this collection.
    #[serde(default)]
    pub default_template_id: Option<String>,
    pub fields: Vec<SchemaField>,
}

fn is_valid_ident(s: &str) -> bool {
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

pub fn validate_schema(schema: &ContentTypeSchema) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    if !is_valid_ident(&schema.id) {
        errors.push("Schema collection ID must be lowercase alphanumeric/underscore/hyphen (1-48 chars, starting with a letter)".to_string());
    }
    if schema.display_name.trim().is_empty() || schema.display_name.len() > 80 {
        errors.push("Schema display_name must be 1 to 80 characters".to_string());
    }
    if schema.fields.is_empty() {
        errors.push("Content Type schema must define at least 1 field".to_string());
    }
    if schema.fields.len() > 64 {
        errors.push("Content Type schema may define at most 64 fields".to_string());
    }
    let mut seen = HashSet::new();
    for f in &schema.fields {
        if !is_valid_ident(&f.name) {
            errors.push(format!(
                "Field '{}' must be lowercase snake_case (starting with a letter)",
                f.name
            ));
        }
        if !seen.insert(f.name.clone()) {
            errors.push(format!("Duplicate field name '{}'", f.name));
        }
        if f.label.trim().is_empty() {
            errors.push(format!("Field '{}' must have a non-empty label", f.name));
        }
        if f.field_type == FieldType::Enum && f.enum_options.is_empty() {
            errors.push(format!(
                "Enum field '{}' must define at least 1 allowed option",
                f.name
            ));
        }
        if let (Some(min), Some(max)) = (f.min_len, f.max_len) {
            if min > max {
                errors.push(format!(
                    "Field '{}': min_len ({min}) cannot exceed max_len ({max})",
                    f.name
                ));
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

pub fn validate_component_schema(comp: &ComponentSchema) -> Result<(), Vec<String>> {
    let as_schema = ContentTypeSchema {
        id: comp.id.clone(),
        display_name: comp.display_name.clone(),
        description: comp.category.clone(),
        is_single_type: false,
        default_template_id: None,
        fields: comp.fields.clone(),
    };
    validate_schema(&as_schema)
}

fn condition_is_met(
    cond: &Option<FieldCondition>,
    fields_map: &std::collections::BTreeMap<String, Value>,
) -> bool {
    let Some(c) = cond else {
        return true;
    };
    let actual = match fields_map.get(&c.field) {
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(s)) => s.trim().to_string(),
        _ => String::new(),
    };
    actual.eq_ignore_ascii_case(c.equals.trim())
}

/// Validates an entry's `custom_fields` against its collection's `ContentTypeSchema`
/// (with optional reusable `ComponentSchema` definitions).
pub fn validate_entry_against_schema(
    entry: &ContentEntry,
    schema: &ContentTypeSchema,
    all_entries: &[ContentEntry],
) -> Result<(), Vec<String>> {
    validate_entry_against_schema_with_components(entry, schema, all_entries, &[])
}

pub fn validate_entry_against_schema_with_components(
    entry: &ContentEntry,
    schema: &ContentTypeSchema,
    all_entries: &[ContentEntry],
    components: &[ComponentSchema],
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    if schema.is_single_type {
        let other_exists = all_entries
            .iter()
            .any(|o| o.collection == entry.collection && o.slug != entry.slug);
        if other_exists {
            errors.push(format!(
                "Collection '{}' is a Single Type and already has an entry. Edit the existing singleton instead.",
                schema.display_name
            ));
        }
    }
    for field in &schema.fields {
        if !condition_is_met(&field.condition, &entry.custom_fields) {
            continue;
        }
        let val = entry.custom_fields.get(&field.name);
        let is_missing = match val {
            None | Some(Value::Null) => true,
            Some(Value::String(s)) => s.trim().is_empty(),
            _ => false,
        };

        if is_missing {
            if field.required {
                errors.push(format!(
                    "Field '{}' ({}) is required for collection '{}'",
                    field.label, field.name, schema.display_name
                ));
            }
            continue;
        }

        let Some(v) = val else {
            continue;
        };
        match field.field_type {
            FieldType::Text | FieldType::LongText | FieldType::Uid => {
                let Some(s) = v.as_str() else {
                    errors.push(format!("Field '{}' must be a string", field.label));
                    continue;
                };
                let len = s.trim().chars().count();
                if let Some(min) = field.min_len {
                    if len < min {
                        errors.push(format!(
                            "Field '{}' must be at least {min} characters",
                            field.label
                        ));
                    }
                }
                if let Some(max) = field.max_len {
                    if len > max {
                        errors.push(format!(
                            "Field '{}' must be at most {max} characters",
                            field.label
                        ));
                    }
                }
                if field.field_type == FieldType::Uid
                    && !s
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
                {
                    errors.push(format!(
                        "UID field '{}' may only contain lowercase letters, digits, '-' and '_'",
                        field.label
                    ));
                }
            }
            FieldType::Number => {
                if !v.is_number() {
                    errors.push(format!("Field '{}' must be a number", field.label));
                }
            }
            FieldType::Boolean => {
                if !v.is_boolean() {
                    errors.push(format!("Field '{}' must be a boolean", field.label));
                }
            }
            FieldType::Email => {
                let Some(s) = v.as_str() else {
                    errors.push(format!("Field '{}' must be an email string", field.label));
                    continue;
                };
                let t = s.trim();
                if !t.contains('@') || !t.contains('.') || t.contains(char::is_whitespace) {
                    errors.push(format!("Field '{}' must be a valid email address", field.label));
                }
            }
            FieldType::Url => {
                let Some(s) = v.as_str() else {
                    errors.push(format!("Field '{}' must be a URL string", field.label));
                    continue;
                };
                if !is_safe_url(s) {
                    errors.push(format!("Field '{}' must be a safe http(s) or relative URL", field.label));
                }
            }
            FieldType::Date => {
                let Some(s) = v.as_str() else {
                    errors.push(format!("Field '{}' must be a date string (YYYY-MM-DD)", field.label));
                    continue;
                };
                let bytes = s.trim().as_bytes();
                let valid = bytes.len() >= 10
                    && bytes[4] == b'-'
                    && bytes[7] == b'-'
                    && bytes[0..4].iter().all(|b| b.is_ascii_digit())
                    && bytes[5..7].iter().all(|b| b.is_ascii_digit())
                    && bytes[8..10].iter().all(|b| b.is_ascii_digit());
                if !valid {
                    errors.push(format!("Field '{}' must be an ISO date (YYYY-MM-DD)", field.label));
                }
            }
            FieldType::Enum => {
                let Some(s) = v.as_str() else {
                    errors.push(format!("Field '{}' must be one of {:?}", field.label, field.enum_options));
                    continue;
                };
                if !field.enum_options.iter().any(|opt| opt == s) {
                    errors.push(format!(
                        "Field '{}' value '{}' is not in allowed options {:?}",
                        field.label, s, field.enum_options
                    ));
                }
            }
            FieldType::Relation => {
                let target_col = field.relation_collection.as_deref().filter(|s| !s.trim().is_empty());
                let slugs_to_check: Vec<&str> = if field.relation_many {
                    let Some(arr) = v.as_array() else {
                        errors.push(format!("Relation field '{}' expects an array of entry slugs", field.label));
                        continue;
                    };
                    arr.iter().filter_map(|x| x.as_str()).collect()
                } else {
                    let Some(s) = v.as_str() else {
                        errors.push(format!("Relation field '{}' expects a target entry slug string", field.label));
                        continue;
                    };
                    vec![s]
                };
                for rel_slug in slugs_to_check {
                    let found = all_entries.iter().find(|e| e.slug == rel_slug);
                    match found {
                        None => errors.push(format!(
                            "Relation field '{}' references unknown entry '{}'",
                            field.label, rel_slug
                        )),
                        Some(target) => {
                            if let Some(col) = target_col {
                                if target.collection != col {
                                    errors.push(format!(
                                        "Relation field '{}' target '{}' belongs to '{}', expected '{}'",
                                        field.label, rel_slug, target.collection, col
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            FieldType::Component => {
                let Some(obj) = v.as_object() else {
                    errors.push(format!("Component field '{}' must be a JSON object", field.label));
                    continue;
                };
                if let Some(ref cid) = field.component_id {
                    if let Some(comp) = components.iter().find(|c| &c.id == cid) {
                        for cf in &comp.fields {
                            if cf.required {
                                let missing = match obj.get(&cf.name) {
                                    None | Some(Value::Null) => true,
                                    Some(Value::String(s)) => s.trim().is_empty(),
                                    _ => false,
                                };
                                if missing {
                                    errors.push(format!(
                                        "Component '{}' field '{}' is required",
                                        comp.display_name, cf.label
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            FieldType::DynamicZone => {
                let Some(arr) = v.as_array() else {
                    errors.push(format!("Dynamic Zone '{}' must be an array of component blocks", field.label));
                    continue;
                };
                for (i, item) in arr.iter().enumerate() {
                    let Some(cid) = item.get("component").and_then(|s| s.as_str()) else {
                        errors.push(format!("Dynamic Zone '{}' item #{i} is missing 'component' id", field.label));
                        continue;
                    };
                    if !field.allowed_components.is_empty() && !field.allowed_components.iter().any(|a| a == cid) {
                        errors.push(format!(
                            "Dynamic Zone '{}' does not allow component '{}'",
                            field.label, cid
                        ));
                    }
                }
            }
        }

        if field.unique {
            for other in all_entries {
                if other.collection == entry.collection && other.slug != entry.slug {
                    if let Some(other_v) = other.custom_fields.get(&field.name) {
                        if other_v == v {
                            errors.push(format!(
                                "Field '{}' must be unique (conflicts with '{}')",
                                field.label, other.slug
                            ));
                            break;
                        }
                    }
                }
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Removes `private: true` custom fields from an entry before returning it to public unauthenticated callers.
pub fn strip_private_fields(entry: &mut ContentEntry, schema: &ContentTypeSchema) {
    for field in &schema.fields {
        if field.private {
            entry.custom_fields.remove(&field.name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocks::{Block, EntryStatus, SeoMeta};
    use serde_json::json;
    use std::collections::BTreeMap;

    fn sample_entry(slug: &str, fields: BTreeMap<String, Value>) -> ContentEntry {
        ContentEntry {
            id: format!("e_{slug}"),
            collection: "products".to_string(),
            slug: slug.to_string(),
            status: EntryStatus::Published,
            seo: SeoMeta {
                title: "Product Page — ZeeML".to_string(),
                description: "Structured product page validated against a custom ZeeML CMS content-type schema.".to_string(),
                canonical_path: slug.to_string(),
                robots: None,
                og_image: None,
                og_image_alt: None,
                extra_json_ld: None,
            },
            author: None,
            tags: vec![],
            excerpt: None,
            locale: "en".to_string(),
            translation_group: None,
            publish_at: None,
            unpublish_at: None,
            review_stage: None,
            review_note: None,
            custom_fields: fields,
            template_id: None,
            layout_overrides: None,
            blocks: vec![Block::Hero {
                heading: "Product".to_string(),
                subheading: "Sub".to_string(),
                cta_label: None,
                cta_href: None,
                align: None,
                image_src: None,
                image_alt: None,
            }],
            published_at: "2026-12-26T00:00:00Z".to_string(),
            updated_at: "2026-12-26T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn schema_validation_uniqueness_and_private_field_stripping() {
        let schema = ContentTypeSchema {
            id: "products".to_string(),
            display_name: "Products".to_string(),
            description: "Catalog items".to_string(),
            is_single_type: false,
            default_template_id: None,
            fields: vec![
                SchemaField {
                    name: "sku".to_string(),
                    label: "SKU".to_string(),
                    field_type: FieldType::Uid,
                    required: true,
                    unique: true,
                    private: false,
                    min_len: Some(3),
                    max_len: Some(24),
                    enum_options: vec![],
                    relation_collection: None,
                    relation_many: false,
                    component_id: None,
                    allowed_components: vec![],
                    condition: None,
                },
                SchemaField {
                    name: "tier".to_string(),
                    label: "Tier".to_string(),
                    field_type: FieldType::Enum,
                    required: true,
                    unique: false,
                    private: false,
                    min_len: None,
                    max_len: None,
                    enum_options: vec!["free".to_string(), "pro".to_string()],
                    relation_collection: None,
                    relation_many: false,
                    component_id: None,
                    allowed_components: vec![],
                    condition: None,
                },
                SchemaField {
                    name: "internal_cost".to_string(),
                    label: "Internal Cost".to_string(),
                    field_type: FieldType::Number,
                    required: false,
                    unique: false,
                    private: true,
                    min_len: None,
                    max_len: None,
                    enum_options: vec![],
                    relation_collection: None,
                    relation_many: false,
                    component_id: None,
                    allowed_components: vec![],
                    condition: None,
                },
            ],
        };
        assert!(validate_schema(&schema).is_ok());

        let mut f1 = BTreeMap::new();
        f1.insert("sku".to_string(), json!("zml-pro"));
        f1.insert("tier".to_string(), json!("pro"));
        f1.insert("internal_cost".to_string(), json!(12.5));
        let mut e1 = sample_entry("/products/pro", f1);
        assert!(validate_entry_against_schema(&e1, &schema, &[]).is_ok());

        // Duplicate SKU must fail
        let e2 = sample_entry("/products/pro-2", e1.custom_fields.clone());
        assert!(validate_entry_against_schema(&e2, &schema, &[e1.clone()]).is_err());

        // Private field stripping removes internal_cost
        strip_private_fields(&mut e1, &schema);
        assert!(!e1.custom_fields.contains_key("internal_cost"));
        assert!(e1.custom_fields.contains_key("sku"));
    }

    #[test]
    fn p2_single_type_relations_and_hreflang_rendering() {
        // 1. Single Type enforces singleton
        let single_schema = ContentTypeSchema {
            id: "global_banner".to_string(),
            display_name: "Global Banner".to_string(),
            description: "Site-wide announcement".to_string(),
            is_single_type: true,
            default_template_id: None,
            fields: vec![SchemaField {
                name: "headline".to_string(),
                label: "Headline".to_string(),
                field_type: FieldType::Text,
                required: true,
                unique: false,
                private: false,
                min_len: None,
                max_len: None,
                enum_options: vec![],
                relation_collection: None,
                relation_many: false,
                component_id: None,
                allowed_components: vec![],
                condition: None,
            }],
        };
        let mut b1 = sample_entry("/banner", BTreeMap::from([("headline".to_string(), json!("Sale"))]));
        b1.collection = "global_banner".to_string();
        assert!(validate_entry_against_schema(&b1, &single_schema, &[]).is_ok());
        let mut b2 = sample_entry("/banner-2", BTreeMap::from([("headline".to_string(), json!("Dup"))]));
        b2.collection = "global_banner".to_string();
        assert!(validate_entry_against_schema(&b2, &single_schema, &[b1.clone()]).is_err());

        // 2. Relation validation (1:1 & 1:N)
        let mut author = sample_entry("/authors/jane", BTreeMap::new());
        author.collection = "authors".to_string();
        let rel_schema = ContentTypeSchema {
            id: "articles".to_string(),
            display_name: "Articles".to_string(),
            description: "".to_string(),
            is_single_type: false,
            default_template_id: None,
            fields: vec![SchemaField {
                name: "author_ref".to_string(),
                label: "Author".to_string(),
                field_type: FieldType::Relation,
                required: true,
                unique: false,
                private: false,
                min_len: None,
                max_len: None,
                enum_options: vec![],
                relation_collection: Some("authors".to_string()),
                relation_many: false,
                component_id: None,
                allowed_components: vec![],
                condition: None,
            }],
        };
        let mut good_post = sample_entry("/blog/p1", BTreeMap::from([("author_ref".to_string(), json!("/authors/jane"))]));
        good_post.collection = "articles".to_string();
        assert!(validate_entry_against_schema(&good_post, &rel_schema, &[author.clone()]).is_ok());

        let mut bad_post = sample_entry("/blog/p2", BTreeMap::from([("author_ref".to_string(), json!("/authors/missing"))]));
        bad_post.collection = "articles".to_string();
        assert!(validate_entry_against_schema(&bad_post, &rel_schema, &[author]).is_err());

        // 3. i18n hreflang in SSR HTML & Sitemap
        let mut en_page = sample_entry("/about", BTreeMap::new());
        en_page.locale = "en".to_string();
        en_page.translation_group = Some("about".to_string());
        let mut es_page = sample_entry("/es/about", BTreeMap::new());
        es_page.locale = "es".to_string();
        es_page.translation_group = Some("about".to_string());

        let all = vec![en_page.clone(), es_page.clone()];
        let html = crate::render_document_html_with_context(
            "https://example.com",
            "ZeeML",
            &es_page,
            &crate::ThemeTokens::default(),
            &crate::SiteLayout::default(),
            &all,
        );
        assert!(html.contains(r#"<html lang="es">"#));
        assert!(html.contains(r#"hreflang="en" href="https://example.com/about""#));
        assert!(html.contains(r#"hreflang="es" href="https://example.com/es/about""#));
        assert!(html.contains(r#"hreflang="x-default" href="https://example.com/about""#));

        let sitemap = crate::render_sitemap_xml("https://example.com", &all);
        assert!(sitemap.contains("xmlns:xhtml="));
        assert!(sitemap.contains(r#"xhtml:link rel="alternate" hreflang="es""#));
    }

    #[test]
    fn p3_components_dynamic_zones_and_conditional_fields() {
        let bio_comp = ComponentSchema {
            id: "author_bio".to_string(),
            display_name: "Author Bio".to_string(),
            category: "Editorial".to_string(),
            fields: vec![SchemaField {
                name: "headline".to_string(),
                label: "Headline".to_string(),
                field_type: FieldType::Text,
                required: true,
                unique: false,
                private: false,
                min_len: None,
                max_len: None,
                enum_options: vec![],
                relation_collection: None,
                relation_many: false,
                component_id: None,
                allowed_components: vec![],
                condition: None,
            }],
        };
        assert!(validate_component_schema(&bio_comp).is_ok());

        let schema = ContentTypeSchema {
            id: "guides".to_string(),
            display_name: "Guides".to_string(),
            description: "".to_string(),
            is_single_type: false,
            default_template_id: None,
            fields: vec![
                SchemaField {
                    name: "is_sponsored".to_string(),
                    label: "Sponsored".to_string(),
                    field_type: FieldType::Boolean,
                    required: false,
                    unique: false,
                    private: false,
                    min_len: None,
                    max_len: None,
                    enum_options: vec![],
                    relation_collection: None,
                    relation_many: false,
                    component_id: None,
                    allowed_components: vec![],
                    condition: None,
                },
                SchemaField {
                    name: "sponsor_name".to_string(),
                    label: "Sponsor Name".to_string(),
                    field_type: FieldType::Text,
                    required: true,
                    unique: false,
                    private: false,
                    min_len: None,
                    max_len: None,
                    enum_options: vec![],
                    relation_collection: None,
                    relation_many: false,
                    component_id: None,
                    allowed_components: vec![],
                    condition: Some(FieldCondition {
                        field: "is_sponsored".to_string(),
                        equals: "true".to_string(),
                    }),
                },
                SchemaField {
                    name: "bio".to_string(),
                    label: "Bio Card".to_string(),
                    field_type: FieldType::Component,
                    required: true,
                    unique: false,
                    private: false,
                    min_len: None,
                    max_len: None,
                    enum_options: vec![],
                    relation_collection: None,
                    relation_many: false,
                    component_id: Some("author_bio".to_string()),
                    allowed_components: vec![],
                    condition: None,
                },
                SchemaField {
                    name: "sections".to_string(),
                    label: "Dynamic Sections".to_string(),
                    field_type: FieldType::DynamicZone,
                    required: false,
                    unique: false,
                    private: false,
                    min_len: None,
                    max_len: None,
                    enum_options: vec![],
                    relation_collection: None,
                    relation_many: false,
                    component_id: None,
                    allowed_components: vec!["author_bio".to_string()],
                    condition: None,
                },
            ],
        };

        // Not sponsored -> sponsor_name not required
        let mut e1 = sample_entry(
            "/guides/1",
            BTreeMap::from([
                ("is_sponsored".to_string(), json!(false)),
                ("bio".to_string(), json!({ "headline": "Lead Editor" })),
                ("sections".to_string(), json!([{ "component": "author_bio", "data": { "headline": "Side" } }])),
            ]),
        );
        e1.collection = "guides".to_string();
        assert!(validate_entry_against_schema_with_components(&e1, &schema, &[], &[bio_comp.clone()]).is_ok());

        // Sponsored = true without sponsor_name -> must fail!
        e1.custom_fields.insert("is_sponsored".to_string(), json!(true));
        assert!(validate_entry_against_schema_with_components(&e1, &schema, &[], &[bio_comp]).is_err());
    }
}
