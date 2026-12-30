//! Pure-Rust HTML & WordPress Gutenberg to typed `zeeml_cms_core::Block` converter.

use super::{collapse_ws, decode_html_entities, BlockConversionResult};
use zeeml_cms_core::blocks::is_safe_url;
use zeeml_cms_core::{Block, FaqItem};

const MAX_HTML_DOC_BYTES: usize = 2 * 1024 * 1024;
const MAX_HTML_SCAN_STEPS: usize = 50_000;

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Converts raw HTML (including WordPress Gutenberg comments and classic markup) into typed ZeeML blocks.
pub fn html_to_blocks(raw_html: &str, default_title: &str) -> BlockConversionResult {
    let mut result = BlockConversionResult::default();
    let bounded_html = if raw_html.len() > MAX_HTML_DOC_BYTES {
        result.warnings.push(format!(
            "HTML document truncated to {MAX_HTML_DOC_BYTES} bytes for safe conversion."
        ));
        truncate_utf8_bytes(raw_html, MAX_HTML_DOC_BYTES)
    } else {
        raw_html
    };
    let cleaned = preprocess_html(bounded_html, &mut result.warnings);
    let mut parser = HtmlBlockParser {
        input: &cleaned,
        pos: 0,
        result: &mut result,
        seen_h1: false,
        pending_heading: None,
        pending_heading_level: 2,
        pending_paragraphs: Vec::new(),
        pending_faqs: Vec::new(),
    };
    parser.parse_document();
    parser.flush_rich_text();
    parser.flush_faqs(default_title);

    // Plain-text fallback when input has readable text but no block-level tags
    if result.blocks.is_empty() {
        let plain = collapse_ws(&decode_html_entities(&strip_all_tags(&cleaned)));
        if !plain.is_empty() {
            result.blocks.push(Block::RichText {
                heading: None,
                heading_level: 2,
                paragraphs: vec![plain],
            });
        }
    }

    result
}

/// Removes Gutenberg comments (`<!-- wp:... -->`), normalizes line endings, and strips WP shortcodes with warnings.
fn preprocess_html(raw: &str, warnings: &mut Vec<String>) -> String {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::with_capacity(normalized.len());
    let mut i = 0usize;
    let bytes = normalized.as_bytes();
    while i < bytes.len() {
        if normalized[i..].starts_with("<!--") {
            if let Some(end_rel) = normalized[i + 4..].find("-->") {
                i += 4 + end_rel + 3;
                continue;
            }
            break;
        }
        let Some(ch) = normalized[i..].chars().next() else { break; };
        out.push(ch);
        i += ch.len_utf8();
    }

    // Strip simple WordPress shortcodes outside <pre>/<code> tags
    strip_wp_shortcodes(&out, warnings)
}

fn strip_wp_shortcodes(input: &str, warnings: &mut Vec<String>) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut in_pre = false;
    let mut shortcode_count = 0usize;

    while i < input.len() {
        let rest = &input[i..];
        let rb = rest.as_bytes();
        if rb.len() >= 4 && rb[..4].eq_ignore_ascii_case(b"<pre") {
            in_pre = true;
        } else if rb.len() >= 5 && rb[..5].eq_ignore_ascii_case(b"</pre") {
            in_pre = false;
        }

        if !in_pre && rest.starts_with('[') {
            if let Some(close_rel) = rest.find(']') {
                let candidate = &rest[1..close_rel];
                if !candidate.contains('\n') && looks_like_wp_shortcode(candidate) {
                    // Don't strip markdown-like links `[text](url)`
                    let after_close = &rest[close_rel + 1..];
                    if !after_close.starts_with('(') {
                        shortcode_count += 1;
                        i += close_rel + 1;
                        continue;
                    }
                }
            }
        }
        let Some(ch) = rest.chars().next() else { break; };
        out.push(ch);
        i += ch.len_utf8();
    }

    if shortcode_count > 0 {
        warnings.push(format!(
            "Stripped {shortcode_count} WordPress shortcode(s) during HTML conversion."
        ));
    }
    out
}

fn looks_like_wp_shortcode(inner: &str) -> bool {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return false;
    }
    let body = trimmed.strip_prefix('/').unwrap_or(trimmed).trim();
    let tag: String = body
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    let lower = tag.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "caption"
            | "gallery"
            | "embed"
            | "audio"
            | "video"
            | "playlist"
            | "contact-form-7"
            | "wpforms"
            | "gravityform"
            | "vc_row"
            | "vc_column"
            | "vc_column_text"
            | "et_pb_section"
            | "et_pb_row"
            | "et_pb_column"
            | "et_pb_text"
            | "button"
            | "accordion"
            | "tabs"
            | "tab"
            | "toc"
            | "table"
    )
}

struct HtmlBlockParser<'a> {
    input: &'a str,
    pos: usize,
    result: &'a mut BlockConversionResult,
    seen_h1: bool,
    pending_heading: Option<String>,
    pending_heading_level: u8,
    pending_paragraphs: Vec<String>,
    pending_faqs: Vec<FaqItem>,
}

impl<'a> HtmlBlockParser<'a> {
    fn flush_rich_text(&mut self) {
        if self.pending_heading.is_some() || !self.pending_paragraphs.is_empty() {
            let heading = self.pending_heading.take();
            let heading_level = self.pending_heading_level.clamp(2, 6);
            let paragraphs = std::mem::take(&mut self.pending_paragraphs);
            self.pending_heading_level = 2;
            if heading.is_some() || !paragraphs.is_empty() {
                self.result.blocks.push(Block::RichText {
                    heading,
                    heading_level,
                    paragraphs,
                });
            }
        }
    }

    fn flush_faqs(&mut self, default_title: &str) {
        if !self.pending_faqs.is_empty() {
            let items = std::mem::take(&mut self.pending_faqs);
            let heading = if default_title.trim().is_empty() {
                "Frequently Asked Questions".to_string()
            } else {
                "Frequently Asked Questions".to_string()
            };
            self.result.blocks.push(Block::Faq { heading, items });
        }
    }

    fn parse_document(&mut self) {
        let mut loose_buf = String::new();
        let mut steps = 0usize;
        while self.pos < self.input.len() {
            steps += 1;
            if steps > MAX_HTML_SCAN_STEPS {
                self.result.warnings.push(
                    "HTML parser step budget reached; remaining content stopped safely.".to_string(),
                );
                break;
            }
            let rest = &self.input[self.pos..];
            if let Some(lt_rel) = rest.find('<') {
                if lt_rel > 0 {
                    loose_buf.push_str(&rest[..lt_rel]);
                    self.pos += lt_rel;
                }
                if let Some((tag_name, attrs, is_self_closing, is_closing, tag_end)) =
                    read_tag(&self.input[self.pos..])
                {
                    if is_closing {
                        self.pos += tag_end;
                        continue;
                    }
                    let lower = tag_name.to_ascii_lowercase();
                    if is_block_tag(&lower) {
                        self.commit_loose_inline(&mut loose_buf);
                        self.handle_block_tag(&lower, &attrs, is_self_closing, tag_end);
                    } else {
                        // Inline element at top level; accumulate into loose buffer
                        loose_buf.push_str(&self.input[self.pos..self.pos + tag_end]);
                        self.pos += tag_end;
                    }
                } else {
                    loose_buf.push('<');
                    self.pos += 1;
                }
            } else {
                loose_buf.push_str(rest);
                self.pos = self.input.len();
            }
        }
        self.commit_loose_inline(&mut loose_buf);
    }

    fn commit_loose_inline(&mut self, buf: &mut String) {
        if buf.trim().is_empty() {
            buf.clear();
            return;
        }
        let converted = convert_inline_html(buf, &mut self.result.warnings);
        buf.clear();
        if !converted.is_empty() {
            self.pending_paragraphs.push(converted);
        }
    }

    fn handle_block_tag(&mut self, tag: &str, attrs: &str, is_self_closing: bool, tag_end: usize) {
        self.pos += tag_end;
        match tag {
            "script" | "style" | "noscript" | "svg" => {
                if !is_self_closing {
                    let _ = self.read_until_closing(tag);
                }
            }
            "iframe" => {
                if !is_self_closing {
                    let _ = self.read_until_closing(tag);
                }
                self.result
                    .warnings
                    .push("Stripped unsafe <iframe> embed during HTML conversion.".to_string());
            }
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                let inner = if is_self_closing {
                    String::new()
                } else {
                    self.read_until_closing(tag)
                };
                let text = collapse_ws(&decode_html_entities(&strip_all_tags(&inner)));
                if text.is_empty() {
                    return;
                }
                if tag == "h1" {
                    if !self.seen_h1 {
                        self.seen_h1 = true;
                        self.result.extracted_h1 = Some(text);
                    } else {
                        self.result.warnings.push(format!(
                            "Downgraded extra <h1> \"{text}\" to <h2> to preserve single-H1 rule."
                        ));
                        self.flush_faqs("");
                        self.flush_rich_text();
                        self.pending_heading = Some(text);
                        self.pending_heading_level = 2;
                    }
                } else {
                    let lvl = tag.as_bytes()[1].saturating_sub(b'0').clamp(2, 6);
                    self.flush_faqs("");
                    self.flush_rich_text();
                    self.pending_heading = Some(text);
                    self.pending_heading_level = lvl;
                }
            }
            "p" => {
                let inner = if is_self_closing {
                    String::new()
                } else {
                    self.read_until_closing("p")
                };
                // If <p> wraps only an <img>, promote it to MediaFigure
                if let Some((img_attrs, _)) = extract_standalone_img(&inner) {
                    self.flush_faqs("");
                    self.flush_rich_text();
                    self.push_media_figure(&img_attrs, "");
                    return;
                }
                let text = convert_inline_html(&inner, &mut self.result.warnings);
                if !text.is_empty() {
                    self.flush_faqs("");
                    self.pending_paragraphs.push(text);
                }
            }
            "ul" | "ol" => {
                let inner = if is_self_closing {
                    String::new()
                } else {
                    self.read_until_closing(tag)
                };
                let items = extract_tag_contents(&inner, "li");
                let mut lines = Vec::new();
                for (idx, item_html) in items.into_iter().enumerate() {
                    let item = convert_inline_html(&item_html, &mut self.result.warnings);
                    if !item.is_empty() {
                        if tag == "ol" {
                            lines.push(format!("{}. {item}", idx + 1));
                        } else {
                            lines.push(format!("- {item}"));
                        }
                    }
                }
                if !lines.is_empty() {
                    self.flush_faqs("");
                    self.pending_paragraphs.push(lines.join("\n"));
                }
            }
            "pre" => {
                let inner = if is_self_closing {
                    String::new()
                } else {
                    self.read_until_closing("pre")
                };
                self.flush_faqs("");
                self.flush_rich_text();
                let mut lang = extract_lang_from_attrs(attrs);
                let code_inner = if let Some((c_attrs, c_body)) = extract_first_tag_with_attrs(&inner, "code") {
                    if lang.is_empty() {
                        lang = extract_lang_from_attrs(&c_attrs);
                    }
                    c_body
                } else {
                    inner
                };
                let code = decode_html_entities(&strip_all_tags(&code_inner))
                    .trim_matches('\n')
                    .to_string();
                if !code.is_empty() {
                    self.result.blocks.push(Block::CodeBlock {
                        heading: None,
                        language: if lang.is_empty() {
                            "text".to_string()
                        } else {
                            lang
                        },
                        code,
                    });
                }
            }
            "blockquote" => {
                let inner = if is_self_closing {
                    String::new()
                } else {
                    self.read_until_closing("blockquote")
                };
                let body = convert_inline_html(&inner, &mut self.result.warnings);
                if !body.is_empty() {
                    self.flush_faqs("");
                    self.flush_rich_text();
                    self.result.blocks.push(Block::Callout {
                        tone: "info".to_string(),
                        title: "Quote".to_string(),
                        body,
                    });
                }
            }
            "table" => {
                let inner = if is_self_closing {
                    String::new()
                } else {
                    self.read_until_closing("table")
                };
                self.flush_faqs("");
                self.flush_rich_text();
                self.push_table(&inner);
            }
            "figure" => {
                let inner = if is_self_closing {
                    String::new()
                } else {
                    self.read_until_closing("figure")
                };
                self.flush_faqs("");
                self.flush_rich_text();
                if let Some((img_attrs, _)) = find_first_tag_attrs(&inner, "img") {
                    let cap_raw = extract_tag_contents(&inner, "figcaption")
                        .into_iter()
                        .next()
                        .unwrap_or_default();
                    let caption = collapse_ws(&decode_html_entities(&strip_all_tags(&cap_raw)));
                    self.push_media_figure(&img_attrs, &caption);
                } else if let Some((v_attrs, _)) = find_first_tag_attrs(&inner, "video") {
                    self.push_video_embed(&v_attrs, &inner);
                } else if let Some((a_attrs, _)) = find_first_tag_attrs(&inner, "audio") {
                    self.push_audio_embed(&a_attrs);
                }
            }
            "img" => {
                self.flush_faqs("");
                self.flush_rich_text();
                self.push_media_figure(attrs, "");
            }
            "details" => {
                let inner = if is_self_closing {
                    String::new()
                } else {
                    self.read_until_closing("details")
                };
                self.flush_rich_text();
                let summary_raw = extract_tag_contents(&inner, "summary")
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let q = collapse_ws(&decode_html_entities(&strip_all_tags(&summary_raw)));
                let without_summary = remove_first_tag(&inner, "summary");
                let a = convert_inline_html(&without_summary, &mut self.result.warnings);
                if !q.is_empty() && !a.is_empty() {
                    self.pending_faqs.push(FaqItem {
                        question: q,
                        answer: a,
                    });
                }
            }
            "audio" => {
                let inner = if is_self_closing {
                    String::new()
                } else {
                    self.read_until_closing("audio")
                };
                self.flush_faqs("");
                self.flush_rich_text();
                let mut src = get_attr(attrs, "src");
                if src.is_none() {
                    src = find_first_tag_attrs(&inner, "source")
                        .and_then(|(s_attrs, _)| get_attr(&s_attrs, "src"));
                }
                if let Some(s) = src {
                    if is_safe_url(&s) {
                        let title = get_attr(attrs, "title")
                            .filter(|t| !t.trim().is_empty())
                            .unwrap_or_else(|| "Audio Clip".to_string());
                        self.result.blocks.push(Block::AudioEmbed {
                            title,
                            audio_url: Some(s),
                            duration_sec: None,
                        });
                    } else {
                        self.result
                            .warnings
                            .push(format!("Skipped unsafe audio src '{s}'."));
                    }
                }
            }
            "video" => {
                let inner = if is_self_closing {
                    String::new()
                } else {
                    self.read_until_closing("video")
                };
                self.flush_faqs("");
                self.flush_rich_text();
                self.push_video_embed(attrs, &inner);
            }
            "div" | "section" | "article" | "main" | "header" | "footer" | "aside" | "nav" => {
                // Transparent structural wrappers: continue parsing children inside
            }
            "hr" | "br" => {}
            _ => {}
        }
    }

    fn push_media_figure(&mut self, img_attrs: &str, caption: &str) {
        let Some(raw_src) = get_attr(img_attrs, "src") else {
            return;
        };
        let src = decode_html_entities(&raw_src).trim().to_string();
        if src.is_empty() || !is_safe_url(&src) {
            self.result
                .warnings
                .push(format!("Skipped unsafe or empty image src '{src}'."));
            return;
        }
        let alt = get_attr(img_attrs, "alt")
            .map(|a| collapse_ws(&decode_html_entities(&a)))
            .unwrap_or_default();
        let width = get_attr(img_attrs, "width")
            .and_then(|w| w.trim_end_matches("px").parse::<u32>().ok())
            .filter(|&w| w > 0)
            .unwrap_or(1200);
        let height = get_attr(img_attrs, "height")
            .and_then(|h| h.trim_end_matches("px").parse::<u32>().ok())
            .filter(|&h| h > 0)
            .unwrap_or(630);
        let final_alt = if alt.is_empty() {
            caption.to_string()
        } else {
            alt
        };
        self.result.media_urls.push((src.clone(), final_alt.clone()));
        self.result.blocks.push(Block::MediaFigure {
            src,
            alt: final_alt,
            width,
            height,
            caption: caption.to_string(),
        });
    }

    fn push_video_embed(&mut self, attrs: &str, inner: &str) {
        let mut src = get_attr(attrs, "src");
        if src.is_none() {
            src = find_first_tag_attrs(inner, "source")
                .and_then(|(s_attrs, _)| get_attr(&s_attrs, "src"));
        }
        let Some(s) = src else {
            return;
        };
        if !is_safe_url(&s) {
            self.result
                .warnings
                .push(format!("Skipped unsafe video src '{s}'."));
            return;
        }
        let poster = get_attr(attrs, "poster").filter(|p| is_safe_url(p));
        let title = get_attr(attrs, "title")
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(|| "Video".to_string());
        self.result.blocks.push(Block::VideoEmbed {
            title,
            src: s,
            poster,
            caption: String::new(),
        });
    }

    fn push_audio_embed(&mut self, attrs: &str) {
        if let Some(s) = get_attr(attrs, "src") {
            if is_safe_url(&s) {
                let title = get_attr(attrs, "title")
                    .filter(|t| !t.trim().is_empty())
                    .unwrap_or_else(|| "Audio Clip".to_string());
                self.result.blocks.push(Block::AudioEmbed {
                    title,
                    audio_url: Some(s),
                    duration_sec: None,
                });
            }
        }
    }

    fn push_table(&mut self, table_html: &str) {
        let trs = extract_tag_contents(table_html, "tr");
        let mut headers = Vec::new();
        let mut rows = Vec::new();
        for tr in trs {
            let ths = extract_tag_contents(&tr, "th");
            if !ths.is_empty() && headers.is_empty() {
                headers = ths
                    .into_iter()
                    .map(|c| collapse_ws(&decode_html_entities(&strip_all_tags(&c))))
                    .collect();
                continue;
            }
            let tds = extract_tag_contents(&tr, "td");
            if !tds.is_empty() {
                let cells: Vec<String> = tds
                    .into_iter()
                    .map(|c| collapse_ws(&decode_html_entities(&strip_all_tags(&c))))
                    .collect();
                if headers.is_empty() {
                    headers = cells;
                } else {
                    rows.push(cells);
                }
            }
        }
        if headers.is_empty() {
            return;
        }
        let col_count = headers
            .len()
            .max(rows.iter().map(|r| r.len()).max().unwrap_or(0));
        headers.resize(col_count, String::new());
        for row in &mut rows {
            row.resize(col_count, String::new());
        }
        self.result.blocks.push(Block::ComparisonTable {
            heading: "Table".to_string(),
            headers,
            rows,
        });
    }

    /// Reads until matching closing tag `</tag>` while tracking nested same-name tags.
    fn read_until_closing(&mut self, tag: &str) -> String {
        let start = self.pos;
        let mut depth = 1usize;
        while self.pos < self.input.len() {
            let rest = &self.input[self.pos..];
            let Some(lt_rel) = rest.find('<') else {
                self.pos = self.input.len();
                return self.input[start..].to_string();
            };
            let abs_lt = self.pos + lt_rel;
            if let Some((t_name, _attrs, self_close, is_close, t_end)) =
                read_tag(&self.input[abs_lt..])
            {
                if t_name.eq_ignore_ascii_case(tag) {
                    if is_close {
                        depth -= 1;
                        if depth == 0 {
                            self.pos = abs_lt + t_end;
                            return self.input[start..abs_lt].to_string();
                        }
                    } else if !self_close {
                        depth += 1;
                    }
                }
                self.pos = abs_lt + t_end;
            } else {
                self.pos = abs_lt + 1;
            }
        }
        self.input[start..].to_string()
    }
}

fn is_block_tag(lower: &str) -> bool {
    matches!(
        lower,
        "h1" | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "p"
            | "ul"
            | "ol"
            | "pre"
            | "blockquote"
            | "table"
            | "figure"
            | "img"
            | "details"
            | "audio"
            | "video"
            | "script"
            | "style"
            | "noscript"
            | "svg"
            | "iframe"
            | "div"
            | "section"
            | "article"
            | "main"
            | "header"
            | "footer"
            | "aside"
            | "nav"
            | "hr"
    )
}

/// Converts inline HTML (`<strong>`, `<em>`, `<code>`, `<a href>`, `<br>`) into safe inline Markdown.
fn convert_inline_html(html: &str, warnings: &mut Vec<String>) -> String {
    let mut out = String::with_capacity(html.len());
    let mut pos = 0usize;
    let mut link_href: Option<String> = None;
    let mut link_text = String::new();

    while pos < html.len() {
        let rest = &html[pos..];
        if let Some(lt_rel) = rest.find('<') {
            let chunk = &rest[..lt_rel];
            if link_href.is_some() {
                link_text.push_str(&decode_html_entities(chunk));
            } else {
                out.push_str(&decode_html_entities(chunk));
            }
            pos += lt_rel;
            if let Some((tag, attrs, _self_close, is_close, t_end)) = read_tag(&html[pos..]) {
                let lower = tag.to_ascii_lowercase();
                match (lower.as_str(), is_close) {
                    ("strong" | "b", false) | ("strong" | "b", true) => {
                        let target = if link_href.is_some() {
                            &mut link_text
                        } else {
                            &mut out
                        };
                        target.push_str("**");
                    }
                    ("em" | "i", false) | ("em" | "i", true) => {
                        let target = if link_href.is_some() {
                            &mut link_text
                        } else {
                            &mut out
                        };
                        target.push('*');
                    }
                    ("code", false) | ("code", true) => {
                        let target = if link_href.is_some() {
                            &mut link_text
                        } else {
                            &mut out
                        };
                        target.push('`');
                    }
                    ("br", _) => {
                        let target = if link_href.is_some() {
                            &mut link_text
                        } else {
                            &mut out
                        };
                        target.push(' ');
                    }
                    ("a", false) => {
                        if let Some(href) = get_attr(&attrs, "href") {
                            let decoded_href = decode_html_entities(&href).trim().to_string();
                            link_href = Some(decoded_href);
                            link_text.clear();
                        }
                    }
                    ("a", true) => {
                        if let Some(href) = link_href.take() {
                            let label = collapse_ws(&link_text);
                            link_text.clear();
                            if !label.is_empty() {
                                if !href.is_empty() && is_safe_url(&href) {
                                    out.push_str(&format!("[{label}]({href})"));
                                } else {
                                    warnings.push(format!(
                                        "Removed unsafe link URL '{href}' on text \"{label}\"."
                                    ));
                                    out.push_str(&label);
                                }
                            }
                        }
                    }
                    _ => {}
                }
                pos += t_end;
            } else {
                out.push('<');
                pos += 1;
            }
        } else {
            let decoded = decode_html_entities(rest);
            if link_href.is_some() {
                link_text.push_str(&decoded);
            } else {
                out.push_str(&decoded);
            }
            break;
        }
    }

    if let Some(href) = link_href.take() {
        let label = collapse_ws(&link_text);
        if !label.is_empty() {
            if !href.is_empty() && is_safe_url(&href) {
                out.push_str(&format!("[{label}]({href})"));
            } else {
                out.push_str(&label);
            }
        }
    }

    collapse_ws(&out)
}

/// Parses an HTML tag at byte offset 0 of `s`: `(name, attrs, self_closing, is_closing, end_offset)`.
pub(crate) fn read_tag(s: &str) -> Option<(String, String, bool, bool, usize)> {
    if !s.starts_with('<') {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes.len() < 3 {
        return None;
    }
    let mut i = 1usize;
    let is_closing = if bytes[i] == b'/' {
        i += 1;
        true
    } else {
        false
    };
    if i >= bytes.len() || !bytes[i].is_ascii_alphabetic() {
        return None;
    }
    let name_start = i;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-' || bytes[i] == b'_' || bytes[i] == b':') {
        i += 1;
    }
    let name = s[name_start..i].to_string();
    let attrs_start = i;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            let raw_attrs = &s[attrs_start..i];
            let self_closing = raw_attrs.trim_end().ends_with('/');
            let attrs = raw_attrs
                .trim_end()
                .strip_suffix('/')
                .unwrap_or(raw_attrs)
                .trim()
                .to_string();
            return Some((name, attrs, self_closing, is_closing, i + 1));
        }
        i += 1;
    }
    None
}

pub(crate) fn get_attr(attrs: &str, name: &str) -> Option<String> {
    let bytes = attrs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let k_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let key = &attrs[k_start..i];
        if key.is_empty() {
            i += 1;
            continue;
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let v_start = i;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                let v = &attrs[v_start..i];
                if i < bytes.len() {
                    i += 1;
                }
                v.to_string()
            } else {
                let v_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                attrs[v_start..i].to_string()
            }
        } else {
            String::new()
        };
        if key.eq_ignore_ascii_case(name) {
            return Some(val);
        }
    }
    None
}

fn extract_lang_from_attrs(attrs: &str) -> String {
    let class = get_attr(attrs, "class").unwrap_or_default();
    for tok in class.split_whitespace() {
        if let Some(l) = tok.strip_prefix("language-") {
            return l.trim().to_ascii_lowercase();
        }
        if let Some(l) = tok.strip_prefix("lang-") {
            return l.trim().to_ascii_lowercase();
        }
    }
    String::new()
}

pub(crate) fn strip_all_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut pos = 0usize;
    while pos < html.len() {
        let rest = &html[pos..];
        if let Some(lt) = rest.find('<') {
            out.push_str(&rest[..lt]);
            pos += lt;
            if let Some((_, _, _, _, t_end)) = read_tag(&html[pos..]) {
                out.push(' ');
                pos += t_end;
            } else {
                out.push('<');
                pos += 1;
            }
        } else {
            out.push_str(rest);
            break;
        }
    }
    out
}

fn extract_tag_contents(html: &str, target_tag: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut pos = 0usize;
    while pos < html.len() {
        let rest = &html[pos..];
        let Some(lt) = rest.find('<') else { break };
        let abs_lt = pos + lt;
        if let Some((name, _attrs, self_close, is_close, t_end)) = read_tag(&html[abs_lt..]) {
            if !is_close && !self_close && name.eq_ignore_ascii_case(target_tag) {
                let inner_start = abs_lt + t_end;
                let mut scan = inner_start;
                let mut depth = 1usize;
                let mut found_end = html.len();
                while scan < html.len() {
                    let Some(next_lt) = html[scan..].find('<') else {
                        scan = html.len();
                        break;
                    };
                    let n_abs = scan + next_lt;
                    if let Some((tn, _, sc, ic, te)) = read_tag(&html[n_abs..]) {
                        if tn.eq_ignore_ascii_case(target_tag) {
                            if ic {
                                depth -= 1;
                                if depth == 0 {
                                    found_end = n_abs;
                                    scan = n_abs + te;
                                    break;
                                }
                            } else if !sc {
                                depth += 1;
                            }
                        }
                        scan = n_abs + te;
                    } else {
                        scan = n_abs + 1;
                    }
                }
                items.push(html[inner_start..found_end].to_string());
                pos = scan;
                continue;
            }
            pos = abs_lt + t_end;
        } else {
            pos = abs_lt + 1;
        }
    }
    items
}

fn extract_first_tag_with_attrs(html: &str, target_tag: &str) -> Option<(String, String)> {
    let mut pos = 0usize;
    while pos < html.len() {
        let lt = html[pos..].find('<')?;
        let abs_lt = pos + lt;
        if let Some((name, attrs, self_close, is_close, t_end)) = read_tag(&html[abs_lt..]) {
            if !is_close && name.eq_ignore_ascii_case(target_tag) {
                if self_close {
                    return Some((attrs, String::new()));
                }
                let inner_start = abs_lt + t_end;
                let close_pat = format!("</{}", target_tag.to_ascii_lowercase());
                let end = html[inner_start..]
                    .to_ascii_lowercase()
                    .find(&close_pat)
                    .map(|rel| inner_start + rel)
                    .unwrap_or(html.len());
                return Some((attrs, html[inner_start..end].to_string()));
            }
            pos = abs_lt + t_end;
        } else {
            pos = abs_lt + 1;
        }
    }
    None
}

fn find_first_tag_attrs(html: &str, target_tag: &str) -> Option<(String, usize)> {
    let mut pos = 0usize;
    while pos < html.len() {
        let lt = html[pos..].find('<')?;
        let abs_lt = pos + lt;
        if let Some((name, attrs, _, is_close, t_end)) = read_tag(&html[abs_lt..]) {
            if !is_close && name.eq_ignore_ascii_case(target_tag) {
                return Some((attrs, abs_lt + t_end));
            }
            pos = abs_lt + t_end;
        } else {
            pos = abs_lt + 1;
        }
    }
    None
}

fn extract_standalone_img(inner: &str) -> Option<(String, String)> {
    let trimmed = inner.trim();
    if !trimmed.to_ascii_lowercase().starts_with("<img") {
        return None;
    }
    let (name, attrs, _, is_close, t_end) = read_tag(trimmed)?;
    if is_close || !name.eq_ignore_ascii_case("img") {
        return None;
    }
    if trimmed[t_end..].trim().is_empty() {
        Some((attrs, String::new()))
    } else {
        None
    }
}

fn remove_first_tag(html: &str, target_tag: &str) -> String {
    let mut pos = 0usize;
    while pos < html.len() {
        let Some(lt) = html[pos..].find('<') else { break };
        let abs_lt = pos + lt;
        if let Some((name, _, self_close, is_close, t_end)) = read_tag(&html[abs_lt..]) {
            if !is_close && name.eq_ignore_ascii_case(target_tag) {
                if self_close {
                    return format!("{}{}", &html[..abs_lt], &html[abs_lt + t_end..]);
                }
                let inner_start = abs_lt + t_end;
                let close_pat = format!("</{}", target_tag.to_ascii_lowercase());
                if let Some(rel) = html[inner_start..].to_ascii_lowercase().find(&close_pat) {
                    let close_start = inner_start + rel;
                    if let Some((_, _, _, _, c_end)) = read_tag(&html[close_start..]) {
                        return format!("{}{}", &html[..abs_lt], &html[close_start + c_end..]);
                    }
                }
            }
            pos = abs_lt + t_end;
        } else {
            pos = abs_lt + 1;
        }
    }
    html.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use zeeml_cms_core::{validate_entry, ContentEntry, EntryStatus, SeoMeta};

    #[test]
    fn converts_gutenberg_html_into_typed_blocks_and_passes_validation() {
        let html = r#"
        <!-- wp:heading {"level":1} -->
        <h1>Migrating to Rust CMS</h1>
        <!-- /wp:heading -->
        <!-- wp:paragraph -->
        <p>Read the <strong>official</strong> guide at <a href="https://zeeml.com/cms">ZeeML CMS</a>.</p>
        <!-- /wp:paragraph -->
        <h2>Benchmark Table</h2>
        <table>
          <thead><tr><th>Metric</th><th>Value</th></tr></thead>
          <tbody><tr><td>Binary</td><td>4.5 MB</td></tr><tr><td>Latency</td></tr></tbody>
        </table>
        <pre><code class="language-rust">fn main() { println!(&quot;hi&quot;); }</code></pre>
        <blockquote><p>Fast, safe, portable.</p></blockquote>
        <figure><img src="https://zeeml.com/assets/logo.webp" alt="Logo" width="800" height="400"><figcaption>Official logo</figcaption></figure>
        <details><summary>Is it fast?</summary><p>Yes, under 5 MB single binary.</p></details>
        "#;

        let res = html_to_blocks(html, "Migrating");
        assert_eq!(res.extracted_h1.as_deref(), Some("Migrating to Rust CMS"));
        assert_eq!(res.media_urls.len(), 1);
        assert!(res.blocks.iter().any(|b| matches!(b, Block::RichText { .. })));
        assert!(res.blocks.iter().any(|b| matches!(b, Block::ComparisonTable { rows, .. } if rows[1].len() == 2)));
        assert!(res.blocks.iter().any(|b| matches!(b, Block::CodeBlock { language, code, .. } if language == "rust" && code.contains("\"hi\""))));
        assert!(res.blocks.iter().any(|b| matches!(b, Block::Callout { .. })));
        assert!(res.blocks.iter().any(|b| matches!(b, Block::MediaFigure { width: 800, height: 400, .. })));
        assert!(res.blocks.iter().any(|b| matches!(b, Block::Faq { items, .. } if items.len() == 1)));

        let entry = ContentEntry {
            id: "test-html".to_string(),
            collection: "posts".to_string(),
            slug: "/migrating-to-rust-cms".to_string(),
            status: EntryStatus::Draft,
            seo: SeoMeta {
                title: "Migrating to Rust CMS".to_string(),
                description: "Guide to migrating structured content into ZeeML CMS.".to_string(),
                canonical_path: "/migrating-to-rust-cms".to_string(),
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
            custom_fields: BTreeMap::new(),
            template_id: None,
            layout_overrides: None,
            blocks: res.blocks,
            published_at: "2026-12-30T10:00:00Z".to_string(),
            updated_at: "2026-12-30T10:00:00Z".to_string(),
        };
        assert!(validate_entry(&entry).is_ok());
    }

    #[test]
    fn neutralizes_xss_iframes_scripts_unsafe_links_and_shortcodes() {
        let html = r#"
        <h1>Main</h1>
        <h1>Second H1</h1>
        <script>alert('xss')</script>
        <iframe src="https://evil.example/embed"></iframe>
        <p>Click <a href="javascript:alert(1)">bad</a> and [contact-form-7 id="1"].</p>
        <img src="javascript:alert(2)" alt="Bad">
        "#;
        let res = html_to_blocks(html, "Test");
        let joined = serde_json::to_string(&res.blocks).unwrap();
        assert!(!joined.contains("alert("), "unsafe JS leaked: {joined}");
        assert!(!joined.contains("contact-form-7"), "shortcode leaked: {joined}");
        assert!(!joined.contains("iframe"), "iframe leaked: {joined}");
        assert!(res.warnings.iter().any(|w| w.contains("<h1>")));
        assert!(res.warnings.iter().any(|w| w.contains("iframe")));
        assert!(res.warnings.iter().any(|w| w.contains("shortcode")));
        assert!(res.warnings.iter().any(|w| w.contains("unsafe link")));
        assert!(res.warnings.iter().any(|w| w.contains("unsafe or empty image")));
    }

    #[test]
    fn falls_back_to_plain_text_when_no_block_tags_present() {
        let res = html_to_blocks("Just plain migrated copy &amp; notes.", "Plain");
        assert_eq!(res.blocks.len(), 1);
        match &res.blocks[0] {
            Block::RichText { paragraphs, .. } => {
                assert_eq!(paragraphs[0], "Just plain migrated copy & notes.");
            }
            other => panic!("expected RichText, got {other:?}"),
        }
    }

    #[test]
    fn converts_lists_audio_and_video_embeds() {
        let html = r#"
        <ul><li>One</li><li>Two</li></ul>
        <ol><li>First</li><li>Second</li></ol>
        <audio src="https://cdn.example.com/ep1.mp3" title="Episode 1"></audio>
        <video src="https://cdn.example.com/demo.mp4" poster="https://cdn.example.com/p.jpg" title="Demo"></video>
        "#;
        let res = html_to_blocks(html, "Media");
        assert!(res.blocks.iter().any(|b| matches!(b, Block::AudioEmbed { title, .. } if title == "Episode 1")));
        assert!(res.blocks.iter().any(|b| matches!(b, Block::VideoEmbed { title, poster: Some(_), .. } if title == "Demo")));
        if let Block::RichText { paragraphs, .. } = &res.blocks[0] {
            assert_eq!(paragraphs.len(), 2);
            assert!(paragraphs[0].starts_with("- One"));
            assert!(paragraphs[1].starts_with("1. First"));
        } else {
            panic!("expected leading RichText with lists");
        }
    }

    #[test]
    fn strip_wp_shortcodes_handles_multibyte_utf8_without_panicking() {
        let html = "<p>Price ₹49,999 — fast 🚀 [gallery ids=\"1,2\"]</p><pre>₹ — [keep_in_pre]</pre><p>End ₹</p>";
        let res = html_to_blocks(html, "UTF8");
        let joined = serde_json::to_string(&res.blocks).unwrap();
        assert!(joined.contains("₹49,999"), "got: {joined}");
        assert!(joined.contains('—'), "got: {joined}");
        assert!(!joined.contains("[gallery"), "shortcode should be stripped: {joined}");
        assert!(joined.contains("[keep_in_pre]"), "pre shortcode should remain: {joined}");
    }
}
