use iced_common::{ApiError, ErrorCode};
use percent_encoding::percent_decode_str;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use url::{Host, Url};

pub const MAX_URL_LENGTH: usize = 2048;

/// Well-known third-party URL shorteners blocked to prevent shortener-chaining evasion.
const NESTED_SHORTENER_DOMAINS: &[&str] = &[
    "bit.ly",
    "bitly.com",
    "j.mp",
    "tinyurl.com",
    "tiny.cc",
    "tiny.one",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "v.gd",
    "cutt.ly",
    "rb.gy",
    "rebrand.ly",
    "short.io",
    "shorturl.at",
    "shrtco.de",
    "clck.ru",
    "buff.ly",
    "s.id",
    "bl.ink",
    "bc.vc",
    "adf.ly",
    "ouo.io",
    "vk.cc",
    "urlz.fr",
    "q.gs",
    "su.pr",
    "tr.im",
    "x.co",
    "u.to",
    "l.ead.me",
];

/// Direct executable, script, installer, macro-enabled, and disk-image extensions blocked at creation.
/// Double extensions such as `invoice.pdf.exe` are automatically caught because matching checks the final suffix.
const DANGEROUS_FILE_EXTENSIONS: &[&str] = &[
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".pif",
    ".hta",
    ".jse",
    ".vbs",
    ".vbe",
    ".wsf",
    ".wsh",
    ".ps1",
    ".psm1",
    ".msi",
    ".msp",
    ".mst",
    ".apk",
    ".jar",
    ".dll",
    ".lnk",
    ".iso",
    ".img",
    ".dmg",
    ".pkg",
    ".application",
    ".msc",
    ".reg",
    ".cpl",
    ".docm",
    ".xlsm",
    ".pptm",
    ".chm",
    ".scf",
    ".url",
];

#[derive(Debug, Clone)]
pub struct ValidatedUrl {
    pub url: Url,
    pub scheme: String,
    pub is_http: bool,
    pub warnings: Vec<String>,
}

/// Strictly parse and validate a destination URL using standard `url::Url` + `idna`.
/// Rejects:
/// - Non-HTTP(S) schemes (javascript, data, blob, file, ftp, etc.)
/// - Non-standard ports (only 80 and 443 allowed)
/// - Embedded credentials (user:pass@host)
/// - Control characters & CRLF / Unicode bidi overrides
/// - Excessive length (> 2048)
/// - Cyclic self-referential links (pointing to iced.cloud / configured public host)
/// - Nested third-party URL shorteners (bit.ly, tinyurl.com, etc.)
/// - Direct links to dangerous executable/installer/script/disk-image files (.exe, .apk, .msi, .iso, etc.)
/// - Bare IPv4 / IPv6 literals (both private/loopback/metadata and raw public IP hosts)
/// - Ambiguous numeric/octal/hex IP host representations
/// - Mixed-script IDN homograph labels
pub fn validate_destination_url(
    raw: &str,
    own_public_host: &str,
) -> Result<ValidatedUrl, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError::new(ErrorCode::InvalidUrl, "URL cannot be empty."));
    }
    if trimmed.len() > MAX_URL_LENGTH {
        return Err(ApiError::new(
            ErrorCode::InvalidUrl,
            format!("URL exceeds maximum length of {MAX_URL_LENGTH} characters."),
        ));
    }

    // Reject control characters, CRLF, NUL, and Unicode bidi overrides
    if trimmed.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{0000}'
            )
    }) {
        return Err(ApiError::new(
            ErrorCode::InvalidUrl,
            "URL contains forbidden control or bidirectional characters.",
        ));
    }

    // Reject backslashes in authority (parser confusion vector)
    if let Some(after_scheme) = trimmed.split("://").nth(1) {
        let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('\\') {
            return Err(ApiError::new(
                ErrorCode::InvalidUrl,
                "URL authority contains ambiguous backslash characters.",
            ));
        }
        // Reject raw ambiguous integer/octal/hex IPv4 hostnames before normalization hides them
        let raw_host = authority
            .rsplit('@')
            .next()
            .unwrap_or(authority)
            .split(':')
            .next()
            .unwrap_or("");
        if is_ambiguous_numeric_host(raw_host) {
            return Err(ApiError::new(
                ErrorCode::InvalidUrl,
                "Ambiguous numeric or octal IP hostname representation is forbidden.",
            ));
        }
    }

    let parsed = Url::parse(trimmed)
        .map_err(|_| ApiError::new(ErrorCode::InvalidUrl, "Malformed URL syntax."))?;

    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(ApiError::new(
            ErrorCode::InvalidUrl,
            format!("Unsupported or unsafe URL scheme: {scheme}:"),
        ));
    }

    // Restrict ports to standard web ports 80 / 443 only (prevents C2/phishing kit non-standard ports)
    if let Some(port) = parsed.port() {
        if port != 80 && port != 443 {
            return Err(ApiError::new(
                ErrorCode::UnsafeDestination,
                "Destination URLs using non-standard ports are not allowed.",
            ));
        }
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ApiError::new(
            ErrorCode::InvalidUrl,
            "URLs containing embedded credentials are not allowed.",
        ));
    }

    let Some(host) = parsed.host() else {
        return Err(ApiError::new(
            ErrorCode::InvalidUrl,
            "URL must include a valid host.",
        ));
    };

    let mut warnings = Vec::new();
    let is_http = scheme == "http";
    if is_http {
        warnings.push(
            "This URL uses unencrypted HTTP instead of HTTPS. Visitors will be warned before redirect."
                .to_string(),
        );
    }

    match host {
        Host::Ipv4(v4) => {
            if is_disallowed_ipv4(v4) {
                return Err(ApiError::new(
                    ErrorCode::InvalidUrl,
                    "Links pointing to localhost, loopback, or private network addresses are forbidden.",
                ));
            }
            return Err(ApiError::new(
                ErrorCode::UnsafeDestination,
                "Links pointing directly to bare IP addresses are not allowed. Use a domain name instead.",
            ));
        }
        Host::Ipv6(v6) => {
            if is_disallowed_ipv6(v6) {
                return Err(ApiError::new(
                    ErrorCode::InvalidUrl,
                    "Links pointing to localhost, loopback, or private IPv6 addresses are forbidden.",
                ));
            }
            return Err(ApiError::new(
                ErrorCode::UnsafeDestination,
                "Links pointing directly to bare IPv6 addresses are not allowed. Use a domain name instead.",
            ));
        }
        Host::Domain(domain) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if lower.is_empty()
                || lower == "localhost"
                || lower.ends_with(".localhost")
                || lower.ends_with(".local")
                || lower.ends_with(".internal")
                || lower.ends_with(".arpa")
                || !lower.contains('.')
            {
                return Err(ApiError::new(
                    ErrorCode::InvalidUrl,
                    "Links to localhost, single-label, or internal network hostnames are forbidden.",
                ));
            }

            // Cyclic self-referential check
            let own = own_public_host.to_ascii_lowercase();
            if !own.is_empty() && (lower == own || lower.ends_with(&format!(".{own}"))) {
                return Err(ApiError::new(
                    ErrorCode::InvalidUrl,
                    "Cyclic shortened links pointing to iced.cloud are not allowed.",
                ));
            }

            // Block nested third-party URL shorteners (shortener-chaining evasion vector)
            if is_nested_shortener(&lower) {
                return Err(ApiError::new(
                    ErrorCode::UnsafeDestination,
                    "Shortening links from another URL shortener is not allowed. Please provide the final destination URL.",
                ));
            }

            // Detect IDN / Punycode / potential homograph domains (per-label mixed script check)
            if lower.contains("xn--") {
                let (unicode_host, _res) = idna::domain_to_unicode(&lower);
                if has_mixed_scripts_in_any_label(&unicode_host) {
                    return Err(ApiError::new(
                        ErrorCode::UnsafeDestination,
                        "Potentially deceptive mixed-script internationalized domain (homograph) rejected.",
                    ));
                }
                warnings.push(format!(
                    "Internationalized domain normalized to Punycode ({lower}). Verify the destination carefully."
                ));
            }
        }
    }

    // Block direct links to dangerous executable/installer/script/disk-image files
    if has_dangerous_file_extension(parsed.path()) {
        return Err(ApiError::new(
            ErrorCode::UnsafeDestination,
            "Direct links to executable, script, installer, or disk image files are not allowed.",
        ));
    }

    Ok(ValidatedUrl {
        url: parsed,
        scheme,
        is_http,
        warnings,
    })
}

pub fn is_nested_shortener(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    NESTED_SHORTENER_DOMAINS
        .iter()
        .any(|&s| h == s || h.ends_with(&format!(".{s}")))
}

pub fn has_dangerous_file_extension(raw_path: &str) -> bool {
    file_name_ends_with(raw_path, DANGEROUS_FILE_EXTENSIONS)
}

pub(crate) fn file_name_ends_with(raw_path: &str, extensions: &[&str]) -> bool {
    let decoded = percent_decode_str(raw_path)
        .decode_utf8_lossy()
        .to_ascii_lowercase();
    let last_segment = decoded.rsplit('/').next().unwrap_or("").trim();
    if last_segment.is_empty() {
        return false;
    }
    extensions.iter().any(|ext| last_segment.ends_with(ext))
}

/// An IPv4 address in any other form than four plain decimal numbers, like `0x7f.1` or `0177.0.0.1`.
/// As in the URL standard, the last label decides whether a host is an address or a name.
fn is_ambiguous_numeric_host(raw_host: &str) -> bool {
    let host = raw_host.strip_suffix('.').unwrap_or(raw_host);
    let last = host.rsplit('.').next().unwrap_or("");
    let is_number = match last.strip_prefix("0x").or(last.strip_prefix("0X")) {
        Some(hex) => hex.bytes().all(|b| b.is_ascii_hexdigit()),
        None => !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()),
    };
    is_number && host.parse::<std::net::Ipv4Addr>().is_err()
}

fn is_disallowed_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_documentation()
        // CGNAT 100.64.0.0/10
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        // Current network 0.0.0.0/8
        || o[0] == 0
        // Benchmarking 198.18.0.0/15
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // Reserved 240.0.0.0/4
        || o[0] >= 240
}

fn is_disallowed_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_disallowed_ipv4(v4);
    }
    if let Some(v4) = ip.to_ipv4() {
        return is_disallowed_ipv4(v4);
    }
    let seg = ip.segments();
    let seg0 = seg[0];
    // Reject 6to4 (2002::/16), Teredo (2001:0000::/32), NAT64 well-known/local prefixes (64:ff9b::/96, 64:ff9b:1::/48),
    // IPv4-translated (::ffff:0:0:0/96), discard-only (100::/64), benchmarking (2001:2::/48), ORCHID/ORCHIDv2 (2001:10::/28, 2001:20::/28),
    // and RFC 9637 documentation (3fff::/20).
    if seg0 == 0x2002
        || (seg0 == 0x2001 && seg[1] == 0x0000)
        || (seg0 == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000)
        || (seg0 == 0x2001 && (seg[1] & 0xfff0) == 0x0010)
        || (seg0 == 0x2001 && (seg[1] & 0xfff0) == 0x0020)
        || (seg0 == 0x0064
            && seg[1] == 0xff9b
            && ((seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0) || seg[2] == 0x0001))
        || (seg0 == 0
            && seg[1] == 0
            && seg[2] == 0
            && seg[3] == 0
            && seg[4] == 0xffff
            && seg[5] == 0)
        || (seg0 == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0)
        || (seg0 == 0x3fff && (seg[1] & 0xf000) == 0x0000)
    {
        return true;
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // Unique Local Addresses fc00::/7
        || (seg0 & 0xfe00) == 0xfc00
        // Link-local fe80::/10
        || (seg0 & 0xffc0) == 0xfe80
        // Deprecated Site-Local fec0::/10 (RFC 3879)
        || (seg0 & 0xffc0) == 0xfec0
        // Documentation 2001:db8::/32
        || (seg0 == 0x2001 && seg[1] == 0x0db8)
}

/// The standard library passes on only the text of a `getaddrinfo` error (glibc, macOS). Everything
/// but "no such name" and "no address" is an outage and says nothing about the destination.
fn lookup_failure(error: &std::io::Error) -> ApiError {
    let text = error.to_string();
    if text.contains("not known") || text.contains("No address associated") {
        return ApiError::new(
            ErrorCode::InvalidUrl,
            "Destination hostname could not be resolved.",
        );
    }
    dns_unavailable()
}

fn dns_unavailable() -> ApiError {
    ApiError::new(
        ErrorCode::ReputationCheckUnavailable,
        "The destination's DNS records cannot be checked right now. Please try again shortly.",
    )
}

/// Resolve domain A/AAAA records, verify every returned IP is public, and return the validated `SocketAddr` list
/// (used both for DNS verification and for DNS-pinned HTTP connections in redirect inspection).
pub async fn resolve_public_socket_addrs(url: &Url) -> Result<Vec<SocketAddr>, ApiError> {
    let Some(Host::Domain(domain)) = url.host() else {
        return Err(ApiError::new(
            ErrorCode::InvalidUrl,
            "Destination URL must specify a valid public domain.",
        ));
    };
    let port = url.port_or_known_default().unwrap_or(443);
    let addrs = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::net::lookup_host((domain, port)),
    )
    .await
    .map_err(|_| dns_unavailable())?
    .map_err(|e| lookup_failure(&e))?;

    let mut validated = Vec::new();
    for sock in addrs {
        if !is_public_ip(sock.ip()) {
            return Err(ApiError::new(
                ErrorCode::InvalidUrl,
                "Destination hostname resolves to a private, loopback, or restricted network address.",
            ));
        }
        validated.push(sock);
    }
    if validated.is_empty() {
        return Err(ApiError::new(
            ErrorCode::InvalidUrl,
            "Destination hostname returned no IP addresses.",
        ));
    }
    Ok(validated)
}

/// Resolve domain A/AAAA records and reject if any resolved address is private, loopback, or metadata.
pub async fn verify_dns_resolves_public(url: &Url) -> Result<(), ApiError> {
    let _ = resolve_public_socket_addrs(url).await?;
    Ok(())
}

/// Verify domain liveness and protective DNS blocking directly against:
///
/// - `1.1.1.3` (Cloudflare Family)
/// - `94.140.14.15` (AdGuard Family)
///
/// Rejects inactive/non-existent domains, private IPs, and domains blocked by protective DNS.
pub async fn verify_dns_dual_public(
    url: &Url,
) -> Result<iced_reputation::DnsThreatSignals, ApiError> {
    let Some(Host::Domain(domain)) = url.host() else {
        return Err(ApiError::new(
            ErrorCode::InvalidUrl,
            "Destination URL must specify a valid public domain.",
        ));
    };
    match iced_reputation::check_domain_dns_dual(domain).await {
        iced_reputation::DnsLivenessOutcome::Active {
            cf_malware_blocked,
            adguard_blocked,
            ..
        } => Ok(iced_reputation::DnsThreatSignals {
            cf_malware_blocked,
            adguard_blocked,
        }),
        iced_reputation::DnsLivenessOutcome::ProtectiveDnsBlocked { providers, .. } => {
            Err(ApiError::new(
                ErrorCode::UnsafeDestination,
                format!(
                    "This destination domain is blocked by protective DNS ({}).",
                    providers.join(", ")
                ),
            ))
        }
        iced_reputation::DnsLivenessOutcome::Inactive { .. } => Err(ApiError::new(
            ErrorCode::InvalidUrl,
            "Destination domain is inactive or does not exist (no active IP address found via 1.1.1.3 and 94.140.14.15).",
        )),
        iced_reputation::DnsLivenessOutcome::PrivateIpBlocked => Err(ApiError::new(
            ErrorCode::InvalidUrl,
            "Destination hostname resolves to a private, loopback, or restricted network address.",
        )),
        iced_reputation::DnsLivenessOutcome::TemporaryFailure { .. } => {
            verify_dns_resolves_public(url).await?;
            Ok(iced_reputation::DnsThreatSignals::default())
        }
    }
}

/// Check if any individual domain label mixes Latin, Cyrillic, and/or Greek scripts (homograph spoofing),
/// while allowing legitimate pure single-script IDN labels like `пример.рф`.
fn has_mixed_scripts_in_any_label(domain: &str) -> bool {
    for label in domain.split('.') {
        let mut has_latin = false;
        let mut has_cyrillic = false;
        let mut has_greek = false;
        for ch in label.chars() {
            let cp = ch as u32;
            if ch.is_ascii_alphabetic() || (0x00C0..=0x024F).contains(&cp) {
                has_latin = true;
            } else if (0x0400..=0x04FF).contains(&cp) {
                has_cyrillic = true;
            } else if (0x0370..=0x03FF).contains(&cp) {
                has_greek = true;
            }
        }
        if (u8::from(has_latin) + u8::from(has_cyrillic) + u8::from(has_greek)) >= 2 {
            return true;
        }
    }
    false
}

pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !is_disallowed_ipv4(v4),
        IpAddr::V6(v6) => !is_disallowed_ipv6(v6),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_definite_dns_answer_blames_the_destination() {
        for (text, code) in [
            ("Name or service not known", ErrorCode::InvalidUrl),
            ("No address associated with hostname", ErrorCode::InvalidUrl),
            (
                "Temporary failure in name resolution",
                ErrorCode::ReputationCheckUnavailable,
            ),
            (
                "Non-recoverable failure in name resolution",
                ErrorCode::ReputationCheckUnavailable,
            ),
            ("System error", ErrorCode::ReputationCheckUnavailable),
        ] {
            let text = format!("failed to lookup address information: {text}");
            let err = lookup_failure(&std::io::Error::other(text.clone()));
            assert_eq!(err.code, code, "{text}");
        }
    }

    #[test]
    fn validates_safe_and_blocks_dangerous_urls() {
        assert!(validate_destination_url("https://example.com/path?q=1", "iced.cloud").is_ok());
        assert!(validate_destination_url("https://example.com:443/path", "iced.cloud").is_ok());

        let http_res = validate_destination_url("http://example.com/page", "iced.cloud").unwrap();
        assert!(http_res.is_http);
        assert!(!http_res.warnings.is_empty());

        let forbidden = [
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "blob:https://example.com/123",
            "file:///etc/passwd",
            "ftp://example.com/file",
            "https://user:pass@example.com/",
            "https://example.com/\r\nX-Evil: 1",
            "https://iced.cloud/l#ahJ2bG3",
            "https://sub.iced.cloud/test",
            "http://localhost:8080/admin",
            "http://127.0.0.1/secret",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/internal",
            "http://192.168.1.1/",
            "http://[::1]/",
            "http://[fd00::1]/",
            "http://2130706433/",
            "http://0177.0.0.1/",
            "http://0x7f000001/",
            "http://127.1/",
            // New Layer 0 hard security rules:
            "https://93.184.216.34/payload",
            "https://[2606:2800:220:1:248:1893:25c8:1946]/payload",
            "https://example.com:8443/phish",
            "http://example.com:8080/login",
            "https://bit.ly/3abcXYZ",
            "https://tinyurl.com/abc123",
            "https://clck.ru/abc12",
            "https://example.com/files/setup.exe",
            "https://example.com/files/invoice.pdf.exe",
            "https://example.com/files/app.apk",
            "https://example.com/files/install%2Emsi",
            "https://example.com/files/script.ps1",
            "https://example.com/files/disk.iso",
        ];

        for bad in forbidden {
            assert!(
                validate_destination_url(bad, "iced.cloud").is_err(),
                "Expected URL to be rejected: {bad}"
            );
        }
    }

    #[test]
    fn only_numeric_hosts_are_refused_as_disguised_addresses() {
        for name in [
            "0xstudio.example.org",
            "0xab.de",
            "0815.de",
            "00.example",
            "123.example.org",
            "93.184.216.34",
            "[::1",
        ] {
            assert!(!is_ambiguous_numeric_host(name), "{name}");
        }
        for address in [
            "2130706433",
            "0x7f000001",
            "0X7F.1",
            "127.1",
            "0177.0.0.1",
            "0x7f.0.0.0x1",
            "127.0.0.1.1",
            "127.1.",
            "0x",
        ] {
            assert!(is_ambiguous_numeric_host(address), "{address}");
        }
        assert!(validate_destination_url("https://0xab.de/", "iced.cloud").is_ok());
    }

    #[test]
    fn accepts_pages_whose_name_ends_like_a_script() {
        for ok in [
            "https://github.com/vercel/next.js",
            "https://en.wikipedia.org/wiki/Node.js",
            "https://web.archive.org/web/2020/https://example.com",
        ] {
            assert!(validate_destination_url(ok, "iced.cloud").is_ok(), "{ok}");
        }
    }

    #[test]
    fn rejects_mixed_script_homograph() {
        // Mixed Latin 'a' + Cyrillic 'а' (U+0430) in domain label
        let spoof = "https://p\u{0430}ypal.com/login";
        assert!(validate_destination_url(spoof, "iced.cloud").is_err());

        // Pure Cyrillic domain (no mixed scripts within a label) is allowed with punycode warning
        let pure_cyrillic = "https://пример.рф/страница";
        let ok = validate_destination_url(pure_cyrillic, "iced.cloud").unwrap();
        assert!(!ok.warnings.is_empty());
    }

    #[test]
    fn rejects_site_local_fec0_and_special_ipv6_ranges() {
        for bad in [
            "fec0::1",
            "fed0::1",
            "feff:ffff::1",
            "::ffff:0:127.0.0.1",
            "100::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "3fff::1",
        ] {
            let ip: IpAddr = bad.parse().unwrap();
            assert!(!is_public_ip(ip), "Expected IPv6 {bad} to be rejected");
        }
        let public_v6: IpAddr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();
        assert!(is_public_ip(public_v6));
    }

    #[test]
    fn rejects_internal_and_ambiguous_authorities_and_limits_the_input_length() {
        let base = "https://files.example/";
        let max = format!("{base}{}", "a".repeat(2048 - base.len()));
        assert_eq!(
            validate_destination_url(&max, "iced.cloud")
                .unwrap()
                .url
                .as_str(),
            max
        );
        for raw in [
            " ",
            "https://[",
            "https://host/",
            "http://localhost./",
            "https://printer.local/",
            "https://service.internal/",
            "https://home.arpa/",
            r"https://site.example\@other.example/",
            &(max + "x"),
        ] {
            assert_eq!(
                validate_destination_url(raw, "iced.cloud")
                    .unwrap_err()
                    .code,
                ErrorCode::InvalidUrl,
                "{raw}"
            );
        }
        assert_eq!(
            validate_destination_url("https://gοogle.example/", "iced.cloud")
                .unwrap_err()
                .code,
            ErrorCode::UnsafeDestination
        );
        let greek = validate_destination_url("https://δοκιμή.example/", "iced.cloud").unwrap();
        assert!(greek.warnings.iter().any(|w| w.contains("Punycode")));
    }

    #[tokio::test]
    async fn literal_addresses_are_rejected_before_public_dns_resolution() {
        for raw in ["https://93.184.215.14/", "https://[::1]/"] {
            let url = Url::parse(raw).unwrap();
            assert_eq!(
                verify_dns_resolves_public(&url).await.unwrap_err().code,
                ErrorCode::InvalidUrl
            );
        }
        for ip in [
            "64:ff9b::1",
            "64:ff9b:1::1",
            "::ffff:10.1.2.3",
            "::127.0.0.1",
        ] {
            assert!(!is_public_ip(ip.parse().unwrap()), "{ip}");
        }
        assert!(is_public_ip("8.8.8.8".parse().unwrap()));
    }
}
