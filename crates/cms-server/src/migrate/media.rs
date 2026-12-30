//! Media Asset Downloader, Local Folder Importer & Document URL Rewriter.

use super::{ConvertedDocument, MediaPolicy};
use crate::http_client::http_get_bytes;
use crate::storage::CmsStorage;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::Instant;
use zeeml_cms_core::Block;

const MAX_MIGRATED_IMAGE_BYTES: usize = 5 * 1024 * 1024;
const MEDIA_TIMEOUT_SECS: u64 = 10;
const MAX_MIGRATED_IMAGES: usize = 250;
const MAX_MEDIA_TOTAL_SECS: u64 = 90;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MediaMigrationReport {
    pub downloaded: usize,
    pub imported_local: usize,
    pub failed: Vec<(String, String)>,
    pub url_map: HashMap<String, String>,
    #[serde(default)]
    pub asset_ids: Vec<String>,
}

/// Imports referenced media from `local_media_dir` and/or downloads remote images (SSRF-safe)
/// into `/migrated/{source_tag}`, then rewrites matching URLs inside all converted documents.
pub fn migrate_media_for_documents(
    docs: &mut [ConvertedDocument],
    storage: &CmsStorage,
    source_tag: &str,
    media_policy: MediaPolicy,
    local_media_dir: Option<&Path>,
    require_https: bool,
    allow_local_http_for_test: bool,
) -> MediaMigrationReport {
    let mut report = MediaMigrationReport::default();
    if media_policy == MediaPolicy::KeepExternal && local_media_dir.is_none() {
        return report;
    }

    let folder = format!("/migrated/{}", source_tag.trim_matches('/'));
    let unique_urls = collect_unique_image_urls(docs);
    let started = Instant::now();
    let mut processed = 0usize;

    for (url, alt) in unique_urls {
        if processed >= MAX_MIGRATED_IMAGES {
            report.failed.push((
                url,
                format!("Skipped: exceeded per-migration image cap ({MAX_MIGRATED_IMAGES})"),
            ));
            continue;
        }
        if started.elapsed().as_secs() >= MAX_MEDIA_TOTAL_SECS {
            report.failed.push((
                url,
                format!("Skipped: exceeded per-migration media deadline ({MAX_MEDIA_TOTAL_SECS}s)"),
            ));
            continue;
        }
        // Skip already-local /media/ assets
        if url.starts_with("/media/") {
            continue;
        }
        processed += 1;

        // 1. Try local_media_dir first (air-gapped / wp-content/uploads import)
        if let Some(local_dir) = local_media_dir {
            if let Some(local_path) = resolve_safe_local_file(local_dir, &url) {
                let size_ok = fs::metadata(&local_path)
                    .map(|m| m.len() <= MAX_MIGRATED_IMAGE_BYTES as u64)
                    .unwrap_or(false);
                if !size_ok {
                    report.failed.push((
                        url.clone(),
                        format!("Local media file exceeds {MAX_MIGRATED_IMAGE_BYTES} byte limit"),
                    ));
                    continue;
                }
                if let Ok(bytes) = fs::read(&local_path) {
                    let fname = local_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("image.png");
                    let mime = sniff_image_mime(&bytes, fname);
                    if let Some(m) = mime {
                        match storage.save_media_in_folder(fname, m, &alt, "", &folder, &bytes) {
                            Ok(asset) => {
                                report
                                    .url_map
                                    .insert(url.clone(), format!("/media/{}", asset.id));
                                report.asset_ids.push(asset.id);
                                report.imported_local += 1;
                                continue;
                            }
                            Err(e) => report.failed.push((url.clone(), e)),
                        }
                    }
                }
            }
        }

        // 2. Remote download when MediaPolicy::Download is active
        if media_policy == MediaPolicy::Download
            && (url.starts_with("https://") || url.starts_with("http://"))
        {
            match http_get_bytes(
                &url,
                "image/*",
                &[],
                MAX_MIGRATED_IMAGE_BYTES,
                MEDIA_TIMEOUT_SECS,
                require_https,
                allow_local_http_for_test,
            ) {
                Ok(resp) if resp.status == 200 && !resp.body.is_empty() => {
                    let fname = url
                        .split('?')
                        .next()
                        .unwrap_or(&url)
                        .rsplit('/')
                        .next()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("migrated-image.png");
                    let mime = if is_allowed_image_mime(&resp.content_type) {
                        Some(resp.content_type.as_str())
                    } else {
                        sniff_image_mime(&resp.body, fname)
                    };
                    match mime {
                        Some(m) => {
                            match storage.save_media_in_folder(fname, m, &alt, "", &folder, &resp.body)
                            {
                                Ok(asset) => {
                                    report
                                        .url_map
                                        .insert(url.clone(), format!("/media/{}", asset.id));
                                    report.asset_ids.push(asset.id);
                                    report.downloaded += 1;
                                }
                                Err(e) => report.failed.push((url, e)),
                            }
                        }
                        None => report
                            .failed
                            .push((url, "Unsupported image format/MIME type".to_string())),
                    }
                }
                Ok(resp) => report
                    .failed
                    .push((url, format!("HTTP {} downloading image", resp.status))),
                Err(e) => report.failed.push((url, e)),
            }
        }
    }

    if !report.url_map.is_empty() {
        rewrite_document_urls(docs, &report.url_map);
    }

    report
}

fn collect_unique_image_urls(docs: &[ConvertedDocument]) -> Vec<(String, String)> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut push = |url: &str, alt: &str| {
        let u = url.trim();
        if !u.is_empty() && seen.insert(u.to_string()) {
            out.push((u.to_string(), alt.to_string()));
        }
    };

    for doc in docs {
        if let Some(ref og) = doc.entry.seo.og_image {
            push(og, doc.entry.seo.og_image_alt.as_deref().unwrap_or(""));
        }
        for block in &doc.entry.blocks {
            match block {
                Block::MediaFigure { src, alt, .. } => push(src, alt),
                Block::Hero {
                    image_src: Some(src),
                    image_alt,
                    ..
                } => push(src, image_alt.as_deref().unwrap_or("")),
                Block::VideoEmbed {
                    poster: Some(p),
                    title,
                    ..
                } => push(p, title),
                _ => {}
            }
        }
    }
    out
}

fn rewrite_document_urls(docs: &mut [ConvertedDocument], map: &HashMap<String, String>) {
    for doc in docs {
        if let Some(ref og) = doc.entry.seo.og_image {
            if let Some(new_u) = map.get(og) {
                doc.entry.seo.og_image = Some(new_u.clone());
            }
        }
        for block in &mut doc.entry.blocks {
            match block {
                Block::MediaFigure { src, .. } => {
                    if let Some(new_u) = map.get(src.as_str()) {
                        *src = new_u.clone();
                    }
                }
                Block::Hero {
                    image_src: Some(src),
                    ..
                } => {
                    if let Some(new_u) = map.get(src.as_str()) {
                        *src = new_u.clone();
                    }
                }
                Block::VideoEmbed {
                    poster: Some(p), ..
                } => {
                    if let Some(new_u) = map.get(p.as_str()) {
                        *p = new_u.clone();
                    }
                }
                _ => {}
            }
        }
    }
}

fn resolve_safe_local_file(local_dir: &Path, raw_url: &str) -> Option<std::path::PathBuf> {
    let path_part = super::extract_url_path(raw_url)?;
    let trimmed = path_part.trim_start_matches('/');
    if trimmed.is_empty() || trimmed.contains("..") {
        return None;
    }
    let direct = local_dir.join(trimmed);
    if direct.is_file() {
        return Some(direct);
    }
    // Also try basename inside local_dir
    let base_name = Path::new(trimmed).file_name()?;
    let flat = local_dir.join(base_name);
    flat.is_file().then_some(flat)
}

fn is_allowed_image_mime(mime: &str) -> bool {
    matches!(
        mime,
        "image/png" | "image/jpeg" | "image/webp" | "image/gif"
    )
}

fn sniff_image_mime(bytes: &[u8], filename: &str) -> Option<&'static str> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some("image/png");
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    let low = filename.to_ascii_lowercase();
    if low.ends_with(".png") {
        Some("image/png")
    } else if low.ends_with(".jpg") || low.ends_with(".jpeg") {
        Some("image/jpeg")
    } else if low.ends_with(".webp") {
        Some("image/webp")
    } else if low.ends_with(".gif") {
        Some("image/gif")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::{SystemTime, UNIX_EPOCH};
    use zeeml_cms_core::{ContentEntry, EntryStatus, SeoMeta};

    fn tiny_png() -> Vec<u8> {
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        png.extend_from_slice(&[0, 0, 0, 13, b'I', b'H', b'D', b'R']);
        png.extend_from_slice(&16u32.to_be_bytes());
        png.extend_from_slice(&16u32.to_be_bytes());
        png
    }

    fn make_doc_with_img(img_url: &str) -> ConvertedDocument {
        ConvertedDocument {
            entry: ContentEntry {
                id: "m1".to_string(),
                collection: "posts".to_string(),
                slug: "/img-test".to_string(),
                status: EntryStatus::Draft,
                seo: SeoMeta {
                    title: "Img Test".to_string(),
                    description: "Testing migrated media download and URL rewriting.".to_string(),
                    canonical_path: "/img-test".to_string(),
                    robots: None,
                    og_image: Some(img_url.to_string()),
                    og_image_alt: Some("Alt".to_string()),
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
                blocks: vec![Block::MediaFigure {
                    src: img_url.to_string(),
                    alt: "Alt".to_string(),
                    width: 16,
                    height: 16,
                    caption: "Cap".to_string(),
                }],
                published_at: "2026-12-30T10:00:00Z".to_string(),
                updated_at: "2026-12-30T10:00:00Z".to_string(),
            },
            source_url: None,
            redirects: vec![],
            media_refs: vec![],
            warnings: vec![],
        }
    }

    #[test]
    fn imports_local_media_and_rewrites_urls() {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("zeeml_media_mig_{nonce}"));
        let uploads = dir.join("uploads");
        fs::create_dir_all(&uploads).unwrap();
        fs::write(uploads.join("cover.png"), tiny_png()).unwrap();
        let store = CmsStorage::open(&dir.join("db")).unwrap();

        let mut docs = vec![make_doc_with_img("https://old.example/uploads/cover.png")];
        let report = migrate_media_for_documents(
            &mut docs,
            &store,
            "wp",
            MediaPolicy::KeepExternal,
            Some(&uploads),
            false,
            false,
        );
        assert_eq!(report.imported_local, 1);
        assert!(docs[0].entry.seo.og_image.as_deref().unwrap().starts_with("/media/"));
        if let Block::MediaFigure { src, .. } = &docs[0].entry.blocks[0] {
            assert!(src.starts_with("/media/"));
        } else {
            panic!("expected MediaFigure");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn downloads_remote_image_and_blocks_ssrf_when_disallowed() {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("zeeml_media_dl_{nonce}"));
        fs::create_dir_all(&dir).unwrap();
        let store = CmsStorage::open(&dir.join("db")).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let png = tiny_png();
        let srv = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                png.len()
            );
            let _ = stream.write_all(hdr.as_bytes());
            let _ = stream.write_all(&png);
        });

        let url = format!("http://127.0.0.1:{port}/pic.png");
        // SSRF blocked when allow_local_http_for_test = false
        let mut docs_blocked = vec![make_doc_with_img(&url)];
        let r_blocked = migrate_media_for_documents(
            &mut docs_blocked,
            &store,
            "ghost",
            MediaPolicy::Download,
            None,
            true,
            false,
        );
        assert_eq!(r_blocked.downloaded, 0);
        assert_eq!(r_blocked.failed.len(), 1);

        // Succeeds when allow_local_http_for_test = true
        let mut docs_ok = vec![make_doc_with_img(&url)];
        let r_ok = migrate_media_for_documents(
            &mut docs_ok,
            &store,
            "ghost",
            MediaPolicy::Download,
            None,
            false,
            true,
        );
        let _ = srv.join();
        assert_eq!(r_ok.downloaded, 1);
        assert!(docs_ok[0].entry.seo.og_image.as_deref().unwrap().starts_with("/media/"));
        let _ = fs::remove_dir_all(&dir);
    }
}
