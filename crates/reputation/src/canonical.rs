use sha2::{Digest, Sha256};
use url::Url;

/// `evil.example.` and `evil.example` are the same host.
fn canonical_host(url: &Url) -> String {
    url.host_str()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Canonicalize a URL consistently across feed ingestion and runtime lookups
/// so minor formatting variations (case, default port, fragment, query ordering) cannot bypass exact matching.
pub fn canonicalize_url(url: &Url) -> String {
    let scheme = url.scheme().to_ascii_lowercase();
    let host = canonical_host(url);
    let port_part = match (scheme.as_str(), url.port()) {
        ("http", Some(80)) | ("https", Some(443)) | (_, None) => String::new(),
        (_, Some(p)) => format!(":{p}"),
    };

    let path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };

    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    pairs.sort();

    let mut out = format!("{scheme}://{host}{port_part}{path}");
    if !pairs.is_empty() {
        out.push('?');
        for (idx, (k, v)) in pairs.iter().enumerate() {
            if idx > 0 {
                out.push('&');
            }
            out.push_str(
                &percent_encoding::utf8_percent_encode(k, percent_encoding::NON_ALPHANUMERIC)
                    .to_string(),
            );
            if !v.is_empty() {
                out.push('=');
                out.push_str(
                    &percent_encoding::utf8_percent_encode(v, percent_encoding::NON_ALPHANUMERIC)
                        .to_string(),
                );
            }
        }
    }
    out
}

/// Canonicalize URL without query string or fragment (used for privacy-preserving local lookups on sensitive URLs).
pub fn canonicalize_url_without_query(url: &Url) -> String {
    let scheme = url.scheme().to_ascii_lowercase();
    let host = canonical_host(url);
    let port_part = match (scheme.as_str(), url.port()) {
        ("http", Some(80)) | ("https", Some(443)) | (_, None) => String::new(),
        (_, Some(p)) => format!(":{p}"),
    };
    let path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    format!("{scheme}://{host}{port_part}{path}")
}

/// Canonical origin (`scheme://host[:non_default_port]`).
pub fn canonical_origin(url: &Url) -> String {
    let scheme = url.scheme().to_ascii_lowercase();
    let host = canonical_host(url);
    let port_part = match (scheme.as_str(), url.port()) {
        ("http", Some(80)) | ("https", Some(443)) | (_, None) => String::new(),
        (_, Some(p)) => format!(":{p}"),
    };
    format!("{scheme}://{host}{port_part}")
}

pub fn sha256_bytes(input: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Extract registrable domain (eTLD+1 approximation supporting common multi-part public suffixes).
pub fn extract_registrable_domain(host: &str) -> &str {
    let trimmed = host.trim_end_matches('.');
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() <= 2 {
        return trimmed;
    }

    const TWO_PART_SUFFIXES: &[(&str, &str)] = &[
        ("co", "uk"),
        ("org", "uk"),
        ("ac", "uk"),
        ("gov", "uk"),
        ("me", "uk"),
        ("net", "uk"),
        ("com", "au"),
        ("net", "au"),
        ("org", "au"),
        ("edu", "au"),
        ("gov", "au"),
        ("com", "br"),
        ("net", "br"),
        ("org", "br"),
        ("gov", "br"),
        ("co", "jp"),
        ("ne", "jp"),
        ("or", "jp"),
        ("go", "jp"),
        ("ac", "jp"),
        ("com", "cn"),
        ("net", "cn"),
        ("org", "cn"),
        ("gov", "cn"),
        ("co", "in"),
        ("net", "in"),
        ("org", "in"),
        ("com", "ua"),
        ("net", "ua"),
        ("org", "ua"),
        ("kiev", "ua"),
        ("com", "ru"),
        ("net", "ru"),
        ("org", "ru"),
        ("spb", "ru"),
        ("msk", "ru"),
        ("com", "tr"),
        ("com", "mx"),
        ("co", "nz"),
        ("co", "za"),
        ("com", "sg"),
        ("com", "hk"),
        ("co", "kr"),
        ("com", "ar"),
        ("com", "pl"),
        ("com", "es"),
        ("com", "tw"),
        ("co", "il"),
        ("co", "id"),
        ("com", "my"),
        ("com", "vn"),
        ("com", "ph"),
        ("com", "ng"),
        ("com", "eg"),
        ("com", "sa"),
        ("com", "co"),
    ];

    let n = labels.len();
    let suffix_len = if TWO_PART_SUFFIXES
        .iter()
        .any(|&(a, b)| labels[n - 2] == a && labels[n - 1] == b)
        || (matches!(labels[n - 2], "co" | "com") && labels[n - 1].len() == 2)
    {
        3
    } else {
        2
    };

    if n <= suffix_len {
        return trimmed;
    }

    let start_label = n - suffix_len;
    let mut byte_offset = 0usize;
    for label in &labels[..start_label] {
        byte_offset += label.len() + 1;
    }
    &trimmed[byte_offset..]
}

/// Multi-tenant / shared-hosting domains where blocking the whole domain because of one
/// user-uploaded malicious URL would cause massive collateral damage.
/// For these hosts, local feeds only match exact canonical URL hashes, never whole-domain blocks.
/// A customer's own subdomain (`name.pages.dev`) is not shared.
pub fn is_shared_hosting_domain(host: &str) -> bool {
    const SHARED_HOSTS: &[&str] = &[
        "docs.google.com",
        "drive.google.com",
        "sites.google.com",
        "forms.gle",
        "storage.googleapis.com",
        "firebasestorage.googleapis.com",
        "github.com",
        "raw.githubusercontent.com",
        "gist.github.com",
        "gitlab.com",
        "bitbucket.org",
        "amazonaws.com",
        "onedrive.live.com",
        "1drv.ms",
        "dropbox.com",
        "dl.dropboxusercontent.com",
        "box.com",
        "notion.so",
        "discord.com",
        "cdn.discordapp.com",
        "media.discordapp.net",
        "t.me",
        "telegram.me",
        "vk.com",
        "yandex.ru",
        "disk.yandex.ru",
        "mega.nz",
        "mediafire.com",
        "pastebin.com",
        "telegra.ph",
        "medium.com",
        "linktr.ee",
        "forms.office.com",
        "sway.office.com",
    ];

    // Every subdomain here belongs to one customer, so it is judged like a domain of its own
    const TENANT_PLATFORMS: &[&str] = &[
        "firebaseapp.com",
        "web.app",
        "github.io",
        "gitlab.io",
        "cloudfront.net",
        "s3.amazonaws.com",
        "blob.core.windows.net",
        "azurewebsites.net",
        "sharepoint.com",
        "notion.site",
        "pages.dev",
        "workers.dev",
        "r2.dev",
        "vercel.app",
        "netlify.app",
        "herokuapp.com",
        "onrender.com",
        "fly.dev",
        "surge.sh",
        "glitch.me",
        "replit.app",
        "substack.com",
        "wordpress.com",
        "blogspot.com",
        "wixsite.com",
        "webflow.io",
        "squarespace.com",
        "canva.site",
    ];

    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if TENANT_PLATFORMS.contains(&h.strip_prefix("www.").unwrap_or(&h)) {
        return true;
    }
    if TENANT_PLATFORMS
        .iter()
        .any(|&platform| h.ends_with(&format!(".{platform}")))
    {
        return false;
    }
    SHARED_HOSTS
        .iter()
        .any(|&shared| h == shared || h.ends_with(&format!(".{shared}")))
}

/// Compute Shannon entropy in bits/character.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn looks_like_jwt(val: &str) -> bool {
    if !val.starts_with("eyJ") || val.len() < 32 {
        return false;
    }
    let mut parts = val.split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(a), Some(b), Some(c), None) => a.len() >= 10 && b.len() >= 10 && c.len() >= 8,
        _ => false,
    }
}

fn looks_like_uuid(seg: &str) -> bool {
    if seg.len() != 36 {
        return false;
    }
    let b = seg.as_bytes();
    b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && seg
            .bytes()
            .enumerate()
            .all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

/// Detect whether a URL likely contains private credentials, signed parameters, JWTs,
/// high-entropy secret path tokens, or invite secrets so we never exfiltrate them
/// to third-party scanners without explicit consent.
pub fn has_sensitive_query_or_path(url: &Url) -> bool {
    const SENSITIVE_KEYS: &[&str] = &[
        "token",
        "access_token",
        "id_token",
        "refresh_token",
        "auth",
        "auth_token",
        "authorization",
        "bearer",
        "sig",
        "signature",
        "x-amz-signature",
        "x-amz-credential",
        "x-amz-security-token",
        "x-goog-signature",
        "x-goog-credential",
        "googleaccessid",
        "awsaccesskeyid",
        "sv",
        "ss",
        "sp",
        "se",
        "st",
        "key",
        "api_key",
        "apikey",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "pass",
        "pwd",
        "invite",
        "invitation",
        "reset",
        "reset_token",
        "recovery",
        "session",
        "session_id",
        "sid",
        "jwt",
        "code",
        "oauth",
        "hmac",
        "nonce",
        "otp",
        "magic",
        "private",
    ];

    for (k, v) in url.query_pairs() {
        let kl = k.to_ascii_lowercase();
        if SENSITIVE_KEYS.iter().any(|&s| {
            kl == s
                || kl.ends_with("_token")
                || kl.ends_with("_secret")
                || kl.ends_with("_key")
                || kl.ends_with("_sig")
                || kl.starts_with("x-amz-")
                || kl.starts_with("x-goog-")
        }) {
            return true;
        }
        if looks_like_jwt(&v) {
            return true;
        }
        if v.len() >= 40 && !looks_like_uuid(&v) && shannon_entropy(&v) > 4.4 {
            return true;
        }
    }

    // Check path segments for JWTs, secret invite/reset paths, or long high-entropy bearer tokens
    const SENSITIVE_PATH_PREFIXES: &[&str] = &[
        "reset-password",
        "password-reset",
        "magic-link",
        "verify-email",
        "confirm-email",
        "oauth",
        "callback",
        "sso",
    ];

    if let Some(segments) = url.path_segments() {
        for seg in segments {
            if seg.is_empty() {
                continue;
            }
            let lower = seg.to_ascii_lowercase();
            if SENSITIVE_PATH_PREFIXES.contains(&lower.as_str()) {
                return true;
            }
            if looks_like_jwt(seg) {
                return true;
            }
            // Secret capability / share token in path (e.g. >= 32 chars with very high entropy)
            if seg.len() >= 32
                && !seg.contains('.')
                && !looks_like_uuid(seg)
                && shannon_entropy(seg) > 4.3
            {
                return true;
            }
        }
    }

    // Sensitive fragments (e.g. #access_token=..., #key=..., or high-entropy client-side decryption keys)
    if let Some(frag) = url.fragment() {
        let fl = frag.to_ascii_lowercase();
        if fl.contains("token=")
            || fl.contains("key=")
            || fl.contains("secret=")
            || fl.contains("password=")
            || looks_like_jwt(frag)
            || (frag.len() >= 32 && !looks_like_uuid(frag) && shannon_entropy(frag) > 4.3)
        {
            return true;
        }
    }

    false
}

/// Detect whether a hostname has a high-entropy unique subdomain (e.g. tenant/invite secret subdomain)
/// that shouldn't even be sent to domain-only external lookups when the URL is sensitive.
pub fn has_sensitive_subdomain(host: &str) -> bool {
    let reg = extract_registrable_domain(host);
    if host.len() <= reg.len() + 1 {
        return false;
    }
    let prefix = &host[..host.len() - reg.len() - 1];
    prefix
        .split('.')
        .any(|label| label.len() >= 24 && shannon_entropy(label) > 4.0)
}
