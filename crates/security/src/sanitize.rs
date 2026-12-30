use std::collections::BTreeMap;
use url::Url;

pub const MAX_REFERRER_HOST_LEN: usize = 128;
pub const MAX_ATTR_KEY_LEN: usize = 32;
pub const MAX_ATTR_VAL_LEN: usize = 64;
pub const MAX_ATTR_PARAMS_PER_EVENT: usize = 5;
pub const MAX_ABUSE_DETAILS_LEN: usize = 500;
pub const MAX_ADMIN_NOTE_LEN: usize = 500;
pub const MAX_ADMIN_SEARCH_LEN: usize = 64;

/// Normalize a raw `document.referrer` value strictly down to a safe lowercase ASCII hostname.
/// Discards path, query parameters (secrets/tokens), fragments, credentials, and XSS payloads.
pub fn normalize_referrer_host(raw: Option<&str>) -> Option<String> {
    let raw = raw?.trim();
    if raw.is_empty() || raw.len() > 2048 {
        return None;
    }
    if raw.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        return None;
    }
    let parsed = Url::parse(raw).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    if host.is_empty() || host.len() > MAX_REFERRER_HOST_LEN {
        return None;
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return None;
    }
    Some(host)
}

/// Sanitize a single attribution label (key or value) strictly to safe alphanumeric/dash/underscore.
/// Prevents Stored/Reflected/DOM XSS, HTML injection, header injection, control chars, and SQLi.
pub fn sanitize_attribution_label(raw: &str, max_len: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > max_len {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Filter incoming attribution query parameters against the link's allowed keys.
pub fn sanitize_attribution_params(
    incoming: &BTreeMap<String, String>,
    allowed_keys: &[String],
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (k, v) in incoming {
        if out.len() >= MAX_ATTR_PARAMS_PER_EVENT {
            break;
        }
        let Some(clean_k) = sanitize_attribution_label(k, MAX_ATTR_KEY_LEN) else {
            continue;
        };
        if !allowed_keys
            .iter()
            .any(|ak| ak.eq_ignore_ascii_case(&clean_k))
        {
            continue;
        }
        if let Some(clean_v) = sanitize_attribution_label(v, MAX_ATTR_VAL_LEN) {
            out.push((clean_k, clean_v));
        }
    }
    out
}

/// Strict allowlist validator for abuse report category.
pub fn validate_abuse_category(raw: &str) -> Option<&'static str> {
    match raw.trim() {
        "phishing" => Some("phishing"),
        "malware" => Some("malware"),
        "scam" => Some("scam"),
        "spam" => Some("spam"),
        "illegal" => Some("illegal"),
        "other" => Some("other"),
        _ => None,
    }
}

/// Strict allowlist validator for abuse report moderation status.
pub fn validate_abuse_status(raw: &str) -> Option<&'static str> {
    match raw.trim() {
        "open" => Some("open"),
        "reviewing" => Some("reviewing"),
        "actioned" => Some("actioned"),
        "dismissed" => Some("dismissed"),
        _ => None,
    }
}

/// Hard-sanitize free-text notes (abuse report details or moderator notes):
/// - Strips matched HTML tag blocks (`<...>`) without swallowing trailing text on unclosed `<`
/// - Strips stray `<`, `>`, `` ` ``, Unicode control characters, bidi overrides, and zero-width characters
/// - Strips dangerous script URI prefixes (`javascript:`, `vbscript:`, `data:`) to a fixed point
/// - Strips leading formula-injection triggers (`=`, `+`, `-`, `@`)
/// - Collapses runs of whitespace and strictly clamps to `max_len` characters
pub fn sanitize_plain_text_note(raw: &str, max_len: usize) -> String {
    // 1. Remove matched `<...>` HTML tags without letting an unclosed `<` swallow the remainder
    let chars: Vec<char> = raw.chars().collect();
    let mut no_tags = String::with_capacity(raw.len().min(max_len * 2));
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '<' {
            let mut close_idx = None;
            let limit = (i + 128).min(chars.len());
            for (j, &c) in chars.iter().enumerate().take(limit).skip(i + 1) {
                if c == '<' {
                    break;
                }
                if c == '>' {
                    close_idx = Some(j);
                    break;
                }
            }
            if let Some(end) = close_idx {
                no_tags.push(' ');
                i = end + 1;
                continue;
            }
            no_tags.push(' ');
            i += 1;
            continue;
        }
        if chars[i] == '>' {
            no_tags.push(' ');
            i += 1;
            continue;
        }
        no_tags.push(chars[i]);
        i += 1;
    }

    // 2. Strip control, bidi, zero-width, and unsafe punctuation (`<`, `>`, `` ` ``)
    let mut filtered = String::with_capacity(no_tags.len());
    let mut prev_space = false;
    for ch in no_tags.chars() {
        if is_bidi_control(ch) || is_zero_width(ch) || matches!(ch, '<' | '>' | '`') {
            continue;
        }
        if ch == '\n' || ch == '\r' || ch == '\t' || ch == ' ' {
            if !prev_space {
                filtered.push(' ');
                prev_space = true;
            }
            continue;
        }
        if ch.is_control() {
            continue;
        }
        filtered.push(ch);
        prev_space = false;
    }

    // 3. Neutralize dangerous inline URI schemes case-insensitively to a fixed point
    let mut cleaned = filtered.trim().to_string();
    loop {
        let mut changed = false;
        for bad in ["javascript:", "vbscript:", "data:"] {
            while let Some(pos) = cleaned.to_ascii_lowercase().find(bad) {
                cleaned.replace_range(pos..pos + bad.len(), "");
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // 4. Strip leading spreadsheet/formula trigger characters (`=`, `+`, `-`, `@`)
    let cleaned = cleaned.trim_start_matches(['=', '+', '-', '@', ' ']).trim();

    cleaned.chars().take(max_len).collect()
}

/// Validate raw note length before hard sanitization (rejects oversized payloads with error).
pub fn validate_and_sanitize_note(raw: &str, max_len: usize) -> Result<String, &'static str> {
    if raw.chars().count() > max_len {
        return Err("Text exceeds maximum allowed length.");
    }
    Ok(sanitize_plain_text_note(raw, max_len))
}

/// Hard-sanitize abuse report details (strict 500-char cap).
pub fn sanitize_abuse_details(raw: &str) -> String {
    sanitize_plain_text_note(raw, MAX_ABUSE_DETAILS_LEN)
}

/// Strictly validate and sanitize admin search query (max 64 chars; strips SQL LIKE wildcards & control chars).
pub fn sanitize_admin_search_query(raw: &str) -> Result<Option<String>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_ADMIN_SEARCH_LEN {
        return Err("Search query exceeds maximum length of 64 characters.");
    }
    let cleaned: String = trimmed
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !is_bidi_control(c)
                && !is_zero_width(c)
                && !matches!(c, '%' | '_' | '\\' | '<' | '>' | '`' | '\'' | '"' | ';')
        })
        .take(MAX_ADMIN_SEARCH_LEN)
        .collect::<String>()
        .trim()
        .to_string();
    if cleaned.is_empty() {
        Ok(None)
    } else {
        Ok(Some(cleaned))
    }
}

/// Neutralize spreadsheet CSV formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`) when exporting.
pub fn escape_csv_cell(cell: &str) -> String {
    let cleaned: String = cell
        .chars()
        .filter(|&c| !c.is_control() && !is_bidi_control(c))
        .collect();
    let needs_prefix = cleaned
        .chars()
        .next()
        .map(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r'))
        .unwrap_or(false);
    let guarded = if needs_prefix {
        format!("'{cleaned}")
    } else {
        cleaned
    };
    format!("\"{}\"", guarded.replace('"', "\"\""))
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
    )
}

fn is_zero_width(c: char) -> bool {
    matches!(c, '\u{200B}'..='\u{200D}' | '\u{FEFF}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn referrer_strips_path_secrets_and_xss() {
        assert_eq!(
            normalize_referrer_host(Some("https://t.me/secret_channel?token=abc#frag")),
            Some("t.me".to_string())
        );
        assert_eq!(normalize_referrer_host(Some("javascript:alert(1)")), None);
        assert_eq!(
            normalize_referrer_host(Some("https://<script>alert(1)</script>.com")),
            None
        );
        assert_eq!(
            normalize_referrer_host(Some("https://evil.com\r\nX-Injected: 1")),
            None
        );
    }

    #[test]
    fn attribution_blocks_xss_and_sqli() {
        let mut incoming = BTreeMap::new();
        incoming.insert("source".into(), "telegram".into());
        incoming.insert("xss".into(), "<img src=x onerror=alert(1)>".into());
        incoming.insert("sqli".into(), "'; DROP TABLE links; --".into());
        let allowed = vec!["source".to_string(), "xss".to_string(), "sqli".to_string()];
        let out = sanitize_attribution_params(&incoming, &allowed);
        assert_eq!(out, vec![("source".to_string(), "telegram".to_string())]);
    }

    #[test]
    fn csv_injection_neutralized() {
        assert_eq!(
            escape_csv_cell("=CMD|' /C calc'!A0"),
            "\"'=CMD|' /C calc'!A0\""
        );
        assert_eq!(escape_csv_cell("+1+1"), "\"'+1+1\"");
        assert_eq!(escape_csv_cell("telegram"), "\"telegram\"");
    }

    #[test]
    fn hard_sanitizes_abuse_notes_and_enforces_length() {
        let dirty = "=HYPERLINK(\"x\") <script>alert(1)</script> JaVaScRiPt:evil \u{202E}phish\u{200B} note";
        let clean = sanitize_abuse_details(dirty);
        assert!(!clean.contains("<script>"));
        assert!(!clean.to_ascii_lowercase().contains("javascript:"));
        assert!(!clean.starts_with('='));
        assert!(!clean.contains('\u{202E}'));
        assert!(!clean.contains('\u{200B}'));

        let too_long = "a".repeat(MAX_ABUSE_DETAILS_LEN + 1);
        assert!(validate_and_sanitize_note(&too_long, MAX_ABUSE_DETAILS_LEN).is_err());

        assert!(sanitize_admin_search_query(&"x".repeat(65)).is_err());
        assert_eq!(
            sanitize_admin_search_query("phish%_';--").unwrap(),
            Some("phish--".to_string())
        );

        // Unclosed `<` must NOT eat trailing text
        let unclosed = sanitize_abuse_details("score < 50 looks like phishing");
        assert!(unclosed.contains("score"));
        assert!(unclosed.contains("50 looks like phishing"));
        assert!(!unclosed.contains('<'));

        // Nested URI scheme obfuscation must be eliminated completely
        let nested = sanitize_abuse_details("javajavascript:script:alert(1)");
        assert!(!nested.to_ascii_lowercase().contains("javascript:"));
    }

    #[test]
    fn attribution_counts_only_allowed_valid_pairs_toward_the_event_limit() {
        let mut incoming = BTreeMap::from([
            ("!bad".into(), "value".into()),
            ("A".into(), "bad value".into()),
            ("B".into(), "private".into()),
        ]);
        let mut allowed = vec!["!bad".to_string(), "a".to_string()];
        for key in ["C", "D", "E", "F", "G", "H"] {
            incoming.insert(key.into(), " News_1 ".into());
            allowed.push(key.to_lowercase());
        }
        let pairs = sanitize_attribution_params(&incoming, &allowed);
        assert_eq!(
            pairs,
            ["c", "d", "e", "f", "g"].map(|k| (k.into(), "news_1".into()))
        );
    }

    #[test]
    fn admin_search_limits_characters_before_stripping_unsafe_input() {
        let limit = "é".repeat(64);
        assert_eq!(
            sanitize_admin_search_query(&format!(" {limit} ")),
            Ok(Some(limit.clone()))
        );
        assert!(sanitize_admin_search_query(&format!("{limit}%")).is_err());
        for blank in ["  ", "_%<>'\";\u{200b}\u{202e}"] {
            assert_eq!(sanitize_admin_search_query(blank), Ok(None));
        }
        assert_eq!(
            sanitize_admin_search_query(" a\\b_%\n\u{202e}c "),
            Ok(Some("abc".into()))
        );
    }

    #[test]
    fn report_categories_and_moderation_states_are_separate_allowlists() {
        for category in ["phishing", "malware", "scam", "spam", "illegal", "other"] {
            assert_eq!(
                validate_abuse_category(&format!(" {category} ")),
                Some(category)
            );
            assert_eq!(validate_abuse_status(category), None);
        }
        for state in ["open", "reviewing", "actioned", "dismissed"] {
            assert_eq!(validate_abuse_status(&format!(" {state} ")), Some(state));
            assert_eq!(validate_abuse_category(state), None);
        }
    }
}
