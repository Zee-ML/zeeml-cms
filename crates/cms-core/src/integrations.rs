use crate::blocks::is_safe_url;
use crate::render::escape_html;
use serde::{Deserialize, Serialize};

/// Strict ID-only third-party analytics, search verification, and form integrations.
/// Never accepts raw <script> HTML (prevents XSS while emitting 0 bytes when unset).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SiteIntegrations {
    #[serde(default)]
    pub ga4_id: Option<String>,
    #[serde(default)]
    pub gtm_id: Option<String>,
    #[serde(default)]
    pub plausible_domain: Option<String>,
    #[serde(default)]
    pub plausible_script_url: Option<String>,
    #[serde(default)]
    pub umami_website_id: Option<String>,
    #[serde(default)]
    pub umami_script_url: Option<String>,
    #[serde(default)]
    pub cloudflare_beacon_token: Option<String>,
    #[serde(default)]
    pub clarity_id: Option<String>,
    #[serde(default)]
    pub bing_verification: Option<String>,
    #[serde(default)]
    pub indexnow_key: Option<String>,
    #[serde(default)]
    pub respect_dnt: bool,
    #[serde(default)]
    pub form_webhook_url: Option<String>,
}

fn is_valid_ga4(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("G-") else {
        return false;
    };
    (6..=16).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn is_valid_gtm(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("GTM-") else {
        return false;
    };
    (5..=12).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn is_valid_domain(dom: &str) -> bool {
    (3..=128).contains(&dom.len())
        && dom.contains('.')
        && dom
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

fn is_valid_alnum_dash(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_valid_hex(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn validate_integrations(cfg: &SiteIntegrations) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    if let Some(ref id) = cfg.ga4_id {
        if !id.trim().is_empty() && !is_valid_ga4(id.trim()) {
            errors.push("ga4_id must match G-XXXXXXXXXX (uppercase alphanumeric)".to_string());
        }
    }
    if let Some(ref id) = cfg.gtm_id {
        if !id.trim().is_empty() && !is_valid_gtm(id.trim()) {
            errors.push("gtm_id must match GTM-XXXXXXX (uppercase alphanumeric)".to_string());
        }
    }
    if let Some(ref dom) = cfg.plausible_domain {
        if !dom.trim().is_empty() && !is_valid_domain(dom.trim()) {
            errors.push("plausible_domain must be a valid hostname (e.g. example.com)".to_string());
        }
    }
    if let Some(ref url) = cfg.plausible_script_url {
        if !url.trim().is_empty() && !is_safe_url(url) {
            errors.push("plausible_script_url must be a safe http(s) URL".to_string());
        }
    }
    if let Some(ref id) = cfg.umami_website_id {
        if !id.trim().is_empty() && !is_valid_alnum_dash(id.trim(), 8, 64) {
            errors.push("umami_website_id must be alphanumeric/UUID".to_string());
        }
    }
    if let Some(ref url) = cfg.umami_script_url {
        if !url.trim().is_empty() && !is_safe_url(url) {
            errors.push("umami_script_url must be a safe http(s) URL".to_string());
        }
    }
    if let Some(ref tok) = cfg.cloudflare_beacon_token {
        if !tok.trim().is_empty() && !is_valid_hex(tok.trim(), 16, 64) {
            errors.push("cloudflare_beacon_token must be a hex token".to_string());
        }
    }
    if let Some(ref id) = cfg.clarity_id {
        if !id.trim().is_empty() && !is_valid_alnum_dash(id.trim(), 6, 20) {
            errors.push("clarity_id must be 6-20 alphanumeric characters".to_string());
        }
    }
    if let Some(ref bing) = cfg.bing_verification {
        if !bing.trim().is_empty() && !is_valid_hex(bing.trim(), 16, 64) {
            errors.push("bing_verification must be a 16-64 char hex string".to_string());
        }
    }
    if let Some(ref key) = cfg.indexnow_key {
        if !key.trim().is_empty() && !is_valid_alnum_dash(key.trim(), 8, 128) {
            errors.push("indexnow_key must be 8-128 alphanumeric/hyphen characters".to_string());
        }
    }
    if let Some(ref url) = cfg.form_webhook_url {
        if !url.trim().is_empty() && !is_safe_url(url) {
            errors.push("form_webhook_url must be a safe http(s) URL".to_string());
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

pub fn render_integrations_head(cfg: &SiteIntegrations) -> String {
    let mut out = String::new();

    if let Some(ref bing) = cfg.bing_verification {
        let b = bing.trim();
        if is_valid_hex(b, 16, 64) {
            out.push_str(&format!("<meta name=\"msvalidate.01\" content=\"{b}\">\n"));
        }
    }

    if let Some(ref gtm) = cfg.gtm_id {
        let id = gtm.trim();
        if is_valid_gtm(id) {
            let guard = if cfg.respect_dnt { "if(navigator.doNotTrack!=='1')" } else { "" };
            out.push_str(&format!(
                "<script>{guard}(function(w,d,s,l,i){{w[l]=w[l]||[];w[l].push({{'gtm.start':new Date().getTime(),event:'gtm.js'}});var f=d.getElementsByTagName(s)[0],j=d.createElement(s),dl=l!='dataLayer'?'&l='+l:'';j.async=true;j.src='https://www.googletagmanager.com/gtm.js?id='+i+dl;f.parentNode.insertBefore(j,f);}})(window,document,'script','dataLayer','{id}');</script>\n"
            ));
        }
    }

    if let Some(ref ga4) = cfg.ga4_id {
        let id = ga4.trim();
        if is_valid_ga4(id) {
            let guard = if cfg.respect_dnt { "if(navigator.doNotTrack!=='1'){" } else { "" };
            let guard_end = if cfg.respect_dnt { "}" } else { "" };
            out.push_str(&format!(
                "<script async src=\"https://www.googletagmanager.com/gtag/js?id={id}\"></script>\n<script>{guard}window.dataLayer=window.dataLayer||[];function gtag(){{dataLayer.push(arguments);}}gtag('js',new Date());gtag('config','{id}');{guard_end}</script>\n"
            ));
        }
    }

    if let Some(ref dom) = cfg.plausible_domain {
        let d = dom.trim();
        if is_valid_domain(d) {
            let src = cfg
                .plausible_script_url
                .as_deref()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty() && is_safe_url(s))
                .unwrap_or("https://plausible.io/js/script.js");
            out.push_str(&format!(
                "<script defer data-domain=\"{}\" src=\"{}\"></script>\n",
                escape_html(d),
                escape_html(src)
            ));
        }
    }

    if let (Some(ref wid), Some(ref url)) = (&cfg.umami_website_id, &cfg.umami_script_url) {
        let w = wid.trim();
        let u = url.trim();
        if is_valid_alnum_dash(w, 8, 64) && is_safe_url(u) {
            out.push_str(&format!(
                "<script defer src=\"{}\" data-website-id=\"{}\"></script>\n",
                escape_html(u),
                escape_html(w)
            ));
        }
    }

    if let Some(ref cf) = cfg.cloudflare_beacon_token {
        let tok = cf.trim();
        if is_valid_hex(tok, 16, 64) {
            out.push_str(&format!(
                "<script defer src=\"https://static.cloudflareinsights.com/beacon.min.js\" data-cf-beacon='{{\"token\":\"{tok}\"}}'></script>\n"
            ));
        }
    }

    if let Some(ref cl) = cfg.clarity_id {
        let id = cl.trim();
        if is_valid_alnum_dash(id, 6, 20) {
            let guard = if cfg.respect_dnt { "if(navigator.doNotTrack!=='1')" } else { "" };
            out.push_str(&format!(
                "<script>{guard}(function(c,l,a,r,i,t,y){{c[a]=c[a]||function(){{(c[a].q=c[a].q||[]).push(arguments)}};t=l.createElement(r);t.async=1;t.src=\"https://www.clarity.ms/tag/\"+i;y=l.getElementsByTagName(r)[0];y.parentNode.insertBefore(t,y);}})(window,document,\"clarity\",\"script\",\"{id}\");</script>\n"
            ));
        }
    }

    out
}

pub fn render_integrations_body_start(cfg: &SiteIntegrations) -> String {
    if let Some(ref gtm) = cfg.gtm_id {
        let id = gtm.trim();
        if is_valid_gtm(id) {
            return format!(
                "<noscript><iframe src=\"https://www.googletagmanager.com/ns.html?id={id}\" height=\"0\" width=\"0\" style=\"display:none;visibility:hidden\"></iframe></noscript>\n"
            );
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ids_and_rejects_xss_in_integrations() {
        let good = SiteIntegrations {
            ga4_id: Some("G-ABC1234567".to_string()),
            gtm_id: Some("GTM-ABCDEF1".to_string()),
            plausible_domain: Some("example.com".to_string()),
            cloudflare_beacon_token: Some("0123456789abcdef0123456789abcdef".to_string()),
            bing_verification: Some("0123456789ABCDEF0123456789ABCDEF".to_string()),
            indexnow_key: Some("84da467f719649eba682938b35370d99".to_string()),
            respect_dnt: true,
            ..Default::default()
        };
        assert!(validate_integrations(&good).is_ok());
        let head = render_integrations_head(&good);
        assert!(head.contains("googletagmanager.com/gtag/js?id=G-ABC1234567"));
        assert!(head.contains("GTM-ABCDEF1"));
        assert!(head.contains("navigator.doNotTrack!=='1'"));
        assert!(head.contains("msvalidate.01"));
        assert!(render_integrations_body_start(&good).contains("ns.html?id=GTM-ABCDEF1"));

        let bad = SiteIntegrations {
            ga4_id: Some("G-123\"><script>alert(1)</script>".to_string()),
            ..Default::default()
        };
        assert!(validate_integrations(&bad).is_err());
        assert!(render_integrations_head(&bad).is_empty());
    }
}
