use iced_common::{DeviceCategory, OsPlatform};

#[derive(Debug, Clone)]
pub struct ClientEnvInfo {
    pub os: OsPlatform,
    pub browser_family: String,
    pub device_category: DeviceCategory,
    pub is_known_bot: bool,
    pub consistency_risk_score: u8,
}

/// Server-side heuristic OS, browser, and consistency analyzer using User-Agent
/// and User-Agent Client Hints (Sec-CH-UA-Platform / Sec-CH-UA-Mobile).
///
/// NOTE: Browser-supplied headers are heuristics and can be spoofed by determined clients;
/// this is never represented as hardware device attestation.
pub struct UserAgentAnalyzer;

impl UserAgentAnalyzer {
    pub fn analyze(
        user_agent: Option<&str>,
        sec_ch_ua_platform: Option<&str>,
        sec_ch_ua_mobile: Option<&str>,
        reported_platform_hint: Option<&str>,
    ) -> ClientEnvInfo {
        let ua = user_agent.unwrap_or("").trim();
        let ua_lower = ua.to_ascii_lowercase();

        let is_known_bot = is_bot_ua(&ua_lower);

        let ua_os = detect_os_from_ua(&ua_lower);
        // A platform without a name here, such as "Chromium OS" or "FreeBSD amd64", contradicts nothing
        let named = |raw| detect_os_from_ch(raw).filter(|os| *os != OsPlatform::Other);
        let ch_os = sec_ch_ua_platform.and_then(named);
        let hint_os = reported_platform_hint.and_then(named);

        let mut consistency_risk_score: u8 = 0;

        if ua.is_empty() {
            consistency_risk_score = consistency_risk_score.saturating_add(40);
        }
        if is_known_bot {
            consistency_risk_score = consistency_risk_score.saturating_add(80);
        }

        // Cross-check Client Hints vs User-Agent
        if let Some(ch) = ch_os {
            if ua_os != OsPlatform::Other && ch != ua_os {
                consistency_risk_score = consistency_risk_score.saturating_add(45);
            }
        }
        // Cross-check JS-reported platform hint vs HTTP headers
        if let Some(h) = hint_os {
            // `navigator.platform` of a browser on Android names the kernel, such as "Linux armv8l"
            let android = ua_os == OsPlatform::Android && h == OsPlatform::Linux;
            if ua_os != OsPlatform::Other && h != ua_os && !android {
                consistency_risk_score = consistency_risk_score.saturating_add(35);
            }
        }

        // Prefer the Client Hints platform when it is present; otherwise fall back to UA.
        // If conflicting, classify as Other if conflict is severe, or prefer server HTTP header.
        let os = match (ch_os, ua_os) {
            (Some(ch), ua_p) if ua_p == OsPlatform::Other || ch == ua_p => ch,
            (Some(_), _) => OsPlatform::Other, // Conflicting UA vs Sec-CH-UA-Platform -> untrusted/Other
            (None, ua_p) => ua_p,
        };

        let browser_family = detect_browser_family(&ua_lower);
        let device_category = if is_known_bot {
            DeviceCategory::Bot
        } else if ua_lower.contains("ipad") || ua_lower.contains("tablet") {
            DeviceCategory::Tablet
        } else if sec_ch_ua_mobile == Some("?1")
            || ua_lower.contains("mobile")
            || matches!(os, OsPlatform::Android | OsPlatform::Ios)
        {
            DeviceCategory::Mobile
        } else if matches!(
            os,
            OsPlatform::Windows | OsPlatform::Macos | OsPlatform::Linux
        ) {
            DeviceCategory::Desktop
        } else {
            DeviceCategory::Unknown
        };

        ClientEnvInfo {
            os,
            browser_family,
            device_category,
            is_known_bot,
            consistency_risk_score,
        }
    }
}

fn is_bot_ua(ua: &str) -> bool {
    const BOT_SIGNATURES: &[&str] = &[
        "telegrambot",
        "whatsapp",
        "discordbot",
        "slackbot",
        "twitterbot",
        "facebookexternalhit",
        "facebot",
        "linkedinbot",
        "googlebot",
        "bingbot",
        "yandexbot",
        "duckduckbot",
        "baiduspider",
        "applebot",
        "crawler",
        "spider",
        "headlesschrome",
        "phantomjs",
        "python-requests",
        "curl/",
        "wget/",
        "go-http-client",
        "scrapy",
        "ahrefsbot",
        "semrushbot",
        "mj12bot",
        "preview",
    ];
    BOT_SIGNATURES.iter().any(|sig| ua.contains(sig))
}

fn detect_os_from_ch(raw: &str) -> Option<OsPlatform> {
    let cleaned = raw.trim().trim_matches('"').to_ascii_lowercase();
    if cleaned.is_empty() {
        return None;
    }
    if cleaned.contains("windows") || cleaned == "win32" || cleaned == "win64" {
        Some(OsPlatform::Windows)
    } else if cleaned.contains("macos") || cleaned.contains("mac os") || cleaned == "macintel" {
        Some(OsPlatform::Macos)
    } else if cleaned.contains("android") {
        Some(OsPlatform::Android)
    } else if cleaned.contains("ios")
        || cleaned.contains("ipados")
        || cleaned.contains("iphone")
        || cleaned.contains("ipad")
    {
        Some(OsPlatform::Ios)
    } else if cleaned.contains("linux") || cleaned.contains("chrome os") || cleaned.contains("cros")
    {
        Some(OsPlatform::Linux)
    } else {
        Some(OsPlatform::Other)
    }
}

fn detect_os_from_ua(ua: &str) -> OsPlatform {
    if ua.contains("iphone") || ua.contains("ipad") || ua.contains("ipod") || ua.contains("cpu os")
    {
        OsPlatform::Ios
    } else if ua.contains("android") {
        OsPlatform::Android
    } else if ua.contains("windows") {
        OsPlatform::Windows
    } else if ua.contains("mac os x") || ua.contains("macintosh") {
        OsPlatform::Macos
    } else if ua.contains("linux")
        || ua.contains("x11")
        || ua.contains("ubuntu")
        || ua.contains("fedora")
    {
        OsPlatform::Linux
    } else {
        OsPlatform::Other
    }
}

fn detect_browser_family(ua: &str) -> String {
    if ua.contains("edg/") || ua.contains("edga/") || ua.contains("edgios/") {
        "Edge".to_string()
    } else if ua.contains("opr/") || ua.contains("opera") {
        "Opera".to_string()
    } else if ua.contains("firefox/") || ua.contains("fxios/") {
        "Firefox".to_string()
    } else if ua.contains("chrome/") || ua.contains("crios/") || ua.contains("chromium/") {
        "Chrome".to_string()
    } else if ua.contains("safari/") {
        "Safari".to_string()
    } else {
        "Other".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_platforms_and_bots() {
        let win = UserAgentAnalyzer::analyze(
            Some("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"),
            Some("\"Windows\""),
            Some("?0"),
            None,
        );
        assert_eq!(win.os, OsPlatform::Windows);
        assert_eq!(win.browser_family, "Chrome");
        assert_eq!(win.device_category, DeviceCategory::Desktop);
        assert!(!win.is_known_bot);
        assert_eq!(win.consistency_risk_score, 0);

        let tg =
            UserAgentAnalyzer::analyze(Some("TelegramBot (like TwitterBot)"), None, None, None);
        assert!(tg.is_known_bot);
        assert_eq!(tg.device_category, DeviceCategory::Bot);

        // Inconsistent UA (Windows) vs Client Hint (macOS) increases risk and falls to Other
        let spoof = UserAgentAnalyzer::analyze(
            Some("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0"),
            Some("\"macOS\""),
            None,
            None,
        );
        assert!(spoof.consistency_risk_score >= 45);
        assert_eq!(spoof.os, OsPlatform::Other);
    }

    #[test]
    fn a_hint_counts_only_when_it_contradicts_the_browser() {
        let android = "Mozilla/5.0 (Linux; Android 16; Pixel 9) AppleWebKit/537.36 Chrome/143.0.0.0 Mobile Safari/537.36";
        let windows = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/143.0.0.0 Safari/537.36";
        let bsd = "Mozilla/5.0 (X11; FreeBSD amd64; rv:146.0) Gecko/20100101 Firefox/146.0";
        for (ua, hint, consistent) in [
            (bsd, "FreeBSD amd64", true),
            (bsd, "Win32", false),
            (android, "Linux armv8l", true),
            (android, "Linux aarch64", true),
            (android, "Win32", false),
            (windows, "Win32", true),
            (windows, "Linux x86_64", false),
        ] {
            let env = UserAgentAnalyzer::analyze(Some(ua), None, None, Some(hint));
            assert_eq!(env.consistency_risk_score == 0, consistent, "{ua} {hint}");
        }
        let chrome_os = "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) Chrome/143.0.0.0 Safari/537.36";
        for platform in ["\"Chromium OS\"", "\"Chrome OS\"", "\"Unknown\""] {
            let env = UserAgentAnalyzer::analyze(Some(chrome_os), Some(platform), None, None);
            assert_eq!(env.consistency_risk_score, 0, "{platform}");
            assert_eq!(env.os, OsPlatform::Linux, "{platform}");
        }
    }

    #[test]
    fn mobile_and_desktop_variants_take_precedence_over_compatibility_tokens() {
        for (ua, hint, os, browser, device) in [
            (
                "iPad CPU OS like Mac OS X Mobile Safari/17",
                "iPadOS",
                OsPlatform::Ios,
                "Safari",
                DeviceCategory::Tablet,
            ),
            (
                "iPhone FxiOS/122 Mobile Safari/17",
                "iOS",
                OsPlatform::Ios,
                "Firefox",
                DeviceCategory::Mobile,
            ),
            (
                "Macintosh Chrome/123 Safari/17 Edg/123",
                "MacIntel",
                OsPlatform::Macos,
                "Edge",
                DeviceCategory::Desktop,
            ),
            (
                "Windows Chrome/123 Safari/17 OPR/100",
                "Win64",
                OsPlatform::Windows,
                "Opera",
                DeviceCategory::Desktop,
            ),
        ] {
            let client = UserAgentAnalyzer::analyze(Some(ua), Some(hint), None, None);
            assert_eq!(client.os, os);
            assert_eq!(client.browser_family, browser);
            assert_eq!(client.device_category, device);
            assert_eq!(client.consistency_risk_score, 0);
        }
        let missing = UserAgentAnalyzer::analyze(None, Some("  "), None, None);
        assert_eq!(missing.device_category, DeviceCategory::Unknown);
        assert_eq!(missing.consistency_risk_score, 40);
    }
}
