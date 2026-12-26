/// Pure-Rust media helpers: Base64 decoder, safe MIME allowlist, and PNG/GIF/WebP/JPEG header dimension extraction.

pub fn is_allowed_media_mime(mime: &str) -> bool {
    matches!(
        mime.trim().to_ascii_lowercase().as_str(),
        "image/png"
            | "image/jpeg"
            | "image/webp"
            | "image/gif"
            | "video/mp4"
            | "video/webm"
            | "audio/mpeg"
            | "audio/mp3"
            | "audio/wav"
            | "audio/x-wav"
            | "audio/ogg"
            | "application/pdf"
    )
}

pub fn classify_media_kind(mime: &str) -> &'static str {
    let m = mime.trim().to_ascii_lowercase();
    if m.starts_with("video/") {
        "video"
    } else if m.starts_with("audio/") {
        "audio"
    } else if m == "application/pdf" {
        "document"
    } else {
        "image"
    }
}

pub fn max_bytes_for_mime(mime: &str) -> usize {
    match classify_media_kind(mime) {
        "video" => 50 * 1024 * 1024,
        "audio" => 25 * 1024 * 1024,
        "document" => 20 * 1024 * 1024,
        _ => 5 * 1024 * 1024,
    }
}

/// Verifies that raw file bytes actually start with the expected magic signature for `mime`
/// (blocks HTML/SVG/JS polyglots disguised as media uploads).
pub fn verify_media_magic_bytes(mime: &str, bytes: &[u8]) -> bool {
    match mime.trim().to_ascii_lowercase().as_str() {
        "image/png" => bytes.len() >= 24 && &bytes[0..8] == b"\x89PNG\r\n\x1a\n",
        "image/jpeg" => bytes.len() >= 4 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF,
        "image/gif" => bytes.len() >= 10 && (&bytes[0..6] == b"GIF87a" || &bytes[0..6] == b"GIF89a"),
        "image/webp" => bytes.len() >= 16 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP",
        "video/mp4" => bytes.len() >= 12 && &bytes[4..8] == b"ftyp",
        "video/webm" => bytes.len() >= 4 && &bytes[0..4] == b"\x1a\x45\xdf\xa3",
        "audio/mpeg" | "audio/mp3" => {
            (bytes.len() >= 3 && &bytes[0..3] == b"ID3")
                || (bytes.len() >= 2 && bytes[0] == 0xFF && (bytes[1] & 0xE0) == 0xE0)
        }
        "audio/wav" | "audio/x-wav" => bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE",
        "audio/ogg" => bytes.len() >= 4 && &bytes[0..4] == b"OggS",
        "application/pdf" => bytes.len() >= 5 && &bytes[0..5] == b"%PDF-",
        _ => false,
    }
}

pub fn mime_to_ext(mime: &str) -> Option<&'static str> {
    match mime.trim().to_ascii_lowercase().as_str() {
        "image/png" => Some("png"),
        "image/jpeg" => Some("jpg"),
        "image/webp" => Some("webp"),
        "image/gif" => Some("gif"),
        "video/mp4" => Some("mp4"),
        "video/webm" => Some("webm"),
        "audio/mpeg" | "audio/mp3" => Some("mp3"),
        "audio/wav" | "audio/x-wav" => Some("wav"),
        "audio/ogg" => Some("ogg"),
        "application/pdf" => Some("pdf"),
        _ => None,
    }
}

pub fn sanitize_media_id(raw: &str) -> Option<String> {
    let clean: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .collect();
    if clean.is_empty() || clean.contains("..") || clean.starts_with('.') {
        None
    } else {
        Some(clean)
    }
}

pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => 64,
            b' ' | b'\n' | b'\r' | b'\t' => continue,
            _ => return Err("Invalid base64 byte".to_string()),
        };
        vals.push(v);
    }
    if vals.len() % 4 != 0 {
        return Err("Invalid base64 length".to_string());
    }
    let mut out = Vec::with_capacity((vals.len() / 4) * 3);
    for chunk in vals.chunks_exact(4) {
        let a = chunk[0];
        let b = chunk[1];
        let c = chunk[2];
        let d = chunk[3];
        if a == 64 || b == 64 {
            return Err("Invalid base64 padding".to_string());
        }
        out.push((a << 2) | (b >> 4));
        if c != 64 {
            out.push(((b & 0x0f) << 4) | (c >> 2));
            if d != 64 {
                out.push(((c & 0x03) << 6) | d);
            }
        }
    }
    Ok(out)
}

/// Extracts `(width, height)` from PNG, GIF, WebP, or JPEG headers without external image crates.
pub fn detect_image_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    // PNG: 8-byte signature + IHDR chunk (width @ 16..20, height @ 20..24 big-endian)
    if bytes.len() >= 24 && &bytes[0..8] == b"\x89PNG\r\n\x1a\n" {
        let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        return Some((w, h));
    }
    // GIF: GIF87a / GIF89a (width @ 6..8, height @ 8..10 little-endian)
    if bytes.len() >= 10 && (&bytes[0..6] == b"GIF87a" || &bytes[0..6] == b"GIF89a") {
        let w = u16::from_le_bytes([bytes[6], bytes[7]]) as u32;
        let h = u16::from_le_bytes([bytes[8], bytes[9]]) as u32;
        return Some((w, h));
    }
    // WebP: RIFF....WEBP
    if bytes.len() >= 30 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        if &bytes[12..16] == b"VP8X" {
            let w = 1 + (bytes[24] as u32 | ((bytes[25] as u32) << 8) | ((bytes[26] as u32) << 16));
            let h = 1 + (bytes[27] as u32 | ((bytes[28] as u32) << 8) | ((bytes[29] as u32) << 16));
            return Some((w, h));
        }
        if &bytes[12..16] == b"VP8 " && bytes.len() >= 30 {
            let w = (u16::from_le_bytes([bytes[26], bytes[27]]) & 0x3fff) as u32;
            let h = (u16::from_le_bytes([bytes[28], bytes[29]]) & 0x3fff) as u32;
            return Some((w, h));
        }
        if &bytes[12..16] == b"VP8L" && bytes.len() >= 25 {
            let bits = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]);
            let w = (bits & 0x3fff) + 1;
            let h = ((bits >> 14) & 0x3fff) + 1;
            return Some((w, h));
        }
    }
    // JPEG: scan SOF0/SOF1/SOF2 markers
    if bytes.len() >= 4 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        let mut i = 2usize;
        while i + 9 < bytes.len() {
            if bytes[i] != 0xFF {
                i += 1;
                continue;
            }
            let marker = bytes[i + 1];
            if marker == 0xD9 || marker == 0xDA {
                break;
            }
            let seg_len = u16::from_be_bytes([bytes[i + 2], bytes[i + 3]]) as usize;
            if seg_len < 2 || i + 2 + seg_len > bytes.len() {
                break;
            }
            if matches!(marker, 0xC0 | 0xC1 | 0xC2) && i + 9 < bytes.len() {
                let h = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as u32;
                let w = u16::from_be_bytes([bytes[i + 7], bytes[i + 8]]) as u32;
                return Some((w, h));
            }
            i += 2 + seg_len;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_base64_and_detects_png_dimensions() {
        // 1x1 PNG header
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        png.extend_from_slice(&[0, 0, 0, 13, b'I', b'H', b'D', b'R']);
        png.extend_from_slice(&1200u32.to_be_bytes());
        png.extend_from_slice(&628u32.to_be_bytes());
        assert_eq!(detect_image_dimensions(&png), Some((1200, 628)));
        assert!(verify_media_magic_bytes("image/png", &png));
        assert!(!verify_media_magic_bytes("image/png", b"<html><script>alert(1)</script></html>"));
        assert!(!verify_media_magic_bytes("image/jpeg", &png));
        assert!(verify_media_magic_bytes("video/mp4", b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00"));
        assert!(verify_media_magic_bytes("audio/mpeg", b"ID3\x03\x00\x00"));
        assert!(verify_media_magic_bytes("application/pdf", b"%PDF-1.7\n"));
        assert_eq!(classify_media_kind("video/mp4"), "video");
        assert_eq!(classify_media_kind("application/pdf"), "document");
        assert_eq!(decode_base64("SGVsbG8=").unwrap(), b"Hello");
        assert!(sanitize_media_id("../evil.png").is_none());
        assert_eq!(sanitize_media_id("hero_01.png").as_deref(), Some("hero_01.png"));
    }
}
