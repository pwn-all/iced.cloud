use crate::canonical::{extract_registrable_domain, shannon_entropy};
use crate::{ReputationError, ReputationProvider, UrlCheckTarget};
use async_trait::async_trait;
use iced_common::ReputationVerdict;
use percent_encoding::percent_decode_str;
use url::Url;

pub const HEURISTIC_SUSPICIOUS_THRESHOLD: u8 = 40;
pub const HEURISTIC_MALICIOUS_THRESHOLD: u8 = 80;

#[derive(Debug, Clone)]
pub struct HeuristicReport {
    pub score: u8,
    pub verdict: ReputationVerdict,
    pub reasons: Vec<String>,
}

struct ProtectedBrand {
    brand: &'static str,
    official_domains: &'static [&'static str],
}

const PROTECTED_BRANDS: &[ProtectedBrand] = &[
    ProtectedBrand {
        brand: "paypal",
        official_domains: &["paypal.com", "paypal.me", "paypalobjects.com"],
    },
    ProtectedBrand {
        brand: "apple",
        official_domains: &["apple.com", "icloud.com", "mzstatic.com", "apple.co"],
    },
    ProtectedBrand {
        brand: "icloud",
        official_domains: &["icloud.com", "apple.com"],
    },
    ProtectedBrand {
        brand: "microsoft",
        official_domains: &[
            "microsoft.com",
            "live.com",
            "office.com",
            "microsoftonline.com",
            "msn.com",
            "azure.com",
        ],
    },
    ProtectedBrand {
        brand: "google",
        official_domains: &[
            "google.com",
            "googleapis.com",
            "googleusercontent.com",
            "googlevideo.com",
            "google.co.uk",
            "google.de",
            "google.ru",
            "g.co",
            "googleblog.com",
        ],
    },
    ProtectedBrand {
        brand: "amazon",
        official_domains: &[
            "amazon.com",
            "amazon.co.uk",
            "amazon.de",
            "amazon.fr",
            "amazon.co.jp",
            "amazonaws.com",
            "amzn.to",
            "aboutamazon.com",
        ],
    },
    ProtectedBrand {
        brand: "facebook",
        official_domains: &["facebook.com", "fb.com", "fbcdn.net", "meta.com"],
    },
    ProtectedBrand {
        brand: "instagram",
        official_domains: &["instagram.com", "cdninstagram.com"],
    },
    ProtectedBrand {
        brand: "whatsapp",
        official_domains: &["whatsapp.com", "wa.me", "whatsapp.net"],
    },
    ProtectedBrand {
        brand: "telegram",
        official_domains: &["telegram.org", "t.me", "telegram.me", "telegra.ph"],
    },
    ProtectedBrand {
        brand: "binance",
        official_domains: &["binance.com", "binance.us", "binance.org"],
    },
    ProtectedBrand {
        brand: "coinbase",
        official_domains: &["coinbase.com"],
    },
    ProtectedBrand {
        brand: "steam",
        official_domains: &[
            "steampowered.com",
            "steamcommunity.com",
            "steamstatic.com",
            "s.team",
        ],
    },
    ProtectedBrand {
        brand: "netflix",
        official_domains: &["netflix.com", "nflxext.com"],
    },
    ProtectedBrand {
        brand: "dhl",
        official_domains: &["dhl.com", "dhl.de"],
    },
    ProtectedBrand {
        brand: "github",
        official_domains: &[
            "github.com",
            "githubusercontent.com",
            "github.io",
            "githubassets.com",
            "github.blog",
            "github.dev",
        ],
    },
    ProtectedBrand {
        brand: "dropbox",
        official_domains: &["dropbox.com", "dropboxusercontent.com", "db.tt"],
    },
    ProtectedBrand {
        brand: "docusign",
        official_domains: &["docusign.com", "docusign.net"],
    },
    ProtectedBrand {
        brand: "stripe",
        official_domains: &["stripe.com", "stripe.network", "stripe.dev"],
    },
    ProtectedBrand {
        brand: "revolut",
        official_domains: &["revolut.com"],
    },
    ProtectedBrand {
        brand: "sberbank",
        official_domains: &["sberbank.ru", "sberbank.com", "sber.ru"],
    },
    ProtectedBrand {
        brand: "gosuslugi",
        official_domains: &["gosuslugi.ru"],
    },
    ProtectedBrand {
        brand: "iced",
        official_domains: &["iced.cloud"],
    },
];

/// Names of real sites that are one typo away from a protected brand.
const ORDINARY_NAMES: &[&str] = &[
    "cloud", "team", "stream", "strike", "strip", "stripes", "apply", "apples", "ample", "goggle",
    "finance", "revolt", "paypay",
];

const HIGH_RISK_TLDS: &[&str] = &[
    "zip", "mov", "top", "xyz", "click", "country", "gq", "ml", "cf", "tk", "ga", "buzz", "work",
    "support", "loan", "racing", "rest", "cfd", "sbs", "icu", "cam", "monster", "quest", "beauty",
];

/// Country endings that are sold to everybody and used like generic ones.
const OPEN_COUNTRY_TLDS: &[&str] = &[
    "ac", "ad", "ai", "as", "bz", "cc", "cd", "co", "dj", "fm", "gg", "im", "io", "la", "ly", "me",
    "ms", "nu", "pw", "sc", "sh", "sr", "su", "to", "tv", "vc", "ws",
];

/// Also as a part of a word ("myaccount"). "auth" counts only as a whole one, because of "author".
const AUTH_LURE_KEYWORDS: &[&str] = &[
    "login",
    "signin",
    "verify",
    "verification",
    "secure",
    "security",
    "account",
    "update",
    "wallet",
    "confirm",
    "billing",
    "recover",
    "recovery",
    "oauth",
    "authenticat",
    "authoriz",
    "webscr",
    "banking",
    "unlock",
    "suspended",
    "validate",
    "credential",
    "passcode",
    "seedphrase",
    "airdrop",
    "claim",
];

const OPEN_REDIRECT_PARAMS: &[&str] = &[
    "url",
    "redirect",
    "redirect_uri",
    "redirect_url",
    "next",
    "dest",
    "destination",
    "goto",
    "return",
    "return_to",
    "returnurl",
    "continue",
    "target",
    "r",
    "u",
    "out",
    "forward",
];

const ARCHIVE_EXTENSIONS: &[&str] = &[".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".cab"];

const LURE_DOC_EXTENSIONS: &[&str] = &[
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg", ".png", ".txt",
    ".mp4", ".mp3",
];

const DANGEROUS_PARAM_EXTENSIONS: &[&str] = &[
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".hta", ".vbs", ".vbe", ".js", ".jse", ".ps1",
    ".msi", ".msp", ".apk", ".jar", ".dll", ".lnk", ".iso", ".img", ".dmg", ".pkg", ".docm",
    ".xlsm", ".pptm",
];

const RAW_FILE_HOSTS: &[&str] = &[
    "raw.githubusercontent.com",
    "cdn.discordapp.com",
    "media.discordapp.net",
    "catbox.moe",
    "files.catbox.moe",
    "gofile.io",
    "file.io",
    "pixeldrain.com",
    "transfer.sh",
    "anonfiles.com",
    "mediafire.com",
    "mega.nz",
    "dropboxusercontent.com",
    "0x0.st",
    "uguu.se",
    "pomf2.lain.la",
];

/// Evaluate deterministic local risk heuristics (zero network calls, safe for sensitive URLs).
pub fn evaluate_url_heuristics(url: &Url) -> HeuristicReport {
    // Browsers open "paypal.top." like "paypal.top"
    let host = url
        .host_str()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let reg_domain = extract_registrable_domain(&host);
    let reg_label = reg_domain.split('.').next().unwrap_or(reg_domain);
    let subdomain_part = if host.len() > reg_domain.len() + 1 {
        &host[..host.len() - reg_domain.len() - 1]
    } else {
        ""
    };

    let decoded_path = percent_decode_str(url.path())
        .decode_utf8_lossy()
        .to_ascii_lowercase();
    let mut reasons: Vec<String> = Vec::new();

    // Category scores with per-category caps so correlated signals don't runaway
    let mut brand_score: u8 = 0;
    let mut redirect_score: u8 = 0;
    let mut download_score: u8 = 0;
    let mut host_score: u8 = 0;

    // 1. Brand impersonation, typosquatting, and confusables (cap 80)
    let unicode_reg_label = decode_label_to_skeleton(reg_label);
    // The title of an article may hold any word. A login page has an address of nothing else.
    let path_lure = decoded_path.split('/').any(is_lure_segment);

    for pb in PROTECTED_BRANDS {
        let host_lure = host
            .replace(pb.brand, ".")
            .replace("sign-in", "signin")
            .replace("log-in", "login")
            .split(['.', '-'])
            .any(is_lure_word);
        let has_auth_lure = host_lure || path_lure;
        let is_official = pb
            .official_domains
            .iter()
            .any(|&off| reg_domain == off || host == off || host.ends_with(&format!(".{off}")));
        if is_official {
            continue;
        }

        // The brand's own name under another ending. Brands hold their country domains, so only
        // endings that anybody can register count.
        if reg_label == pb.brand {
            let tld = host.rsplit('.').next().unwrap_or("");
            let pts = match (HIGH_RISK_TLDS.contains(&tld), has_auth_lure) {
                (true, true) => 80,
                (true, false) => 40,
                (false, true) if tld.len() > 2 || OPEN_COUNTRY_TLDS.contains(&tld) => 40,
                _ => 0,
            };
            if pts > 0 {
                brand_score = brand_score.max(pts);
                reasons.push(format!("Brand name on an unofficial domain ({})", pb.brand));
            }
            break;
        }

        // Confusable/leet skeleton match on registrable domain label (e.g., paypa1.com, micros0ft.com)
        if unicode_reg_label == pb.brand {
            brand_score = brand_score.max(80);
            reasons.push(format!("Brand confusable impersonation ({})", pb.brand));
            break;
        }

        // Brand combined with lure/hyphen in registrable label (e.g., paypal-verify.com, apple-support-id.net)
        if mentions_brand(reg_label, &unicode_reg_label, pb.brand)
            && (has_auth_lure || reg_label.contains('-'))
        {
            let has_hyphen = reg_label.contains('-');
            let pts = match (host_lure || (has_hyphen && path_lure), has_hyphen) {
                (true, _) => 80,
                (false, true) => 50,
                (false, false) => 40,
            };
            brand_score = brand_score.max(pts);
            reasons.push(format!("Suspected brand phishing domain ({})", pb.brand));
            break;
        }

        // Damerau-Levenshtein distance 1 typosquatting for brands >= 5 chars (e.g., payapl.com, gogle.com)
        if pb.brand.len() >= 5
            && !ORDINARY_NAMES.contains(&reg_label)
            && unicode_reg_label.len().abs_diff(pb.brand.len()) <= 1
            && damerau_levenshtein(&unicode_reg_label, pb.brand) == 1
        {
            brand_score = brand_score.max(if has_auth_lure { 80 } else { 40 });
            reasons.push(format!("Brand typosquatting domain ({})", pb.brand));
            break;
        }

        // Brand token inside subdomain of an unrelated host (e.g., paypal.com.evil.xyz). The name
        // alone is common on real platforms (google.github.io), so it only adds to other signals.
        if !subdomain_part.is_empty() {
            let sub_skeleton = decode_label_to_skeleton(subdomain_part);
            if mentions_brand(subdomain_part, &sub_skeleton, pb.brand) {
                let whole_domain = pb
                    .official_domains
                    .iter()
                    .any(|off| spells_domain(subdomain_part, off));
                let pts = match (host_lure || (whole_domain && path_lure), whole_domain) {
                    (true, _) => 65,
                    (false, true) => 40,
                    (false, false) if path_lure => 40,
                    (false, false) => 20,
                };
                brand_score = brand_score.max(pts);
                reasons.push(format!("Brand impersonation in subdomain ({})", pb.brand));
            }
        }
    }

    // 2. Open-redirect / embedded dangerous scheme in query parameters (cap 80)
    for (k, v) in url.query_pairs() {
        let kl = k.to_ascii_lowercase();
        if !OPEN_REDIRECT_PARAMS.contains(&kl.as_str()) {
            continue;
        }
        let decoded_v = percent_decode_str(&v)
            .decode_utf8_lossy()
            .trim()
            .to_string();
        let lower_v = decoded_v.to_ascii_lowercase();
        if lower_v.starts_with("javascript:")
            || lower_v.starts_with("data:")
            || lower_v.starts_with("vbscript:")
            || lower_v.starts_with("file:")
        {
            redirect_score = 80;
            reasons.push("Dangerous script/data scheme embedded in redirect parameter".into());
            break;
        }
        if lower_v.starts_with("http://") || lower_v.starts_with("https://") {
            if let Ok(nested) = Url::parse(&decoded_v) {
                let nested_host = nested.host_str().unwrap_or("").to_ascii_lowercase();
                let nested_reg = extract_registrable_domain(&nested_host);
                if !nested_reg.is_empty() && nested_reg != reg_domain {
                    redirect_score = redirect_score.max(40);
                    reasons.push("External open-redirect URL in query parameter".into());
                }
            }
        }
    }

    // 3. Suspicious download / archive / disguised double extension / raw host abuse (cap 65)
    let last_segment = decoded_path.rsplit('/').next().unwrap_or("");
    let is_raw_host = RAW_FILE_HOSTS
        .iter()
        .any(|&rh| host == rh || host.ends_with(&format!(".{rh}")));

    if ARCHIVE_EXTENSIONS
        .iter()
        .any(|ext| last_segment.ends_with(ext))
    {
        // Check disguised double extension like invoice.pdf.zip or contract.docx.rar
        let without_archive = ARCHIVE_EXTENSIONS
            .iter()
            .find_map(|ext| last_segment.strip_suffix(ext))
            .unwrap_or(last_segment);
        if LURE_DOC_EXTENSIONS
            .iter()
            .any(|doc| without_archive.ends_with(doc))
        {
            download_score = download_score.saturating_add(50);
            reasons.push("Disguised double-extension archive download".into());
        } else {
            download_score = download_score.saturating_add(40);
            reasons.push("Direct archive file download".into());
        }
        if is_raw_host {
            download_score = download_score.saturating_add(15);
            reasons.push("Archive hosted on raw/anonymous file host".into());
        }
    }

    // Executable filename hidden in query values (e.g. ?file=update.exe or ?download=app.apk)
    for (_, v) in url.query_pairs() {
        let lower_v = percent_decode_str(&v)
            .decode_utf8_lossy()
            .to_ascii_lowercase();
        if DANGEROUS_PARAM_EXTENSIONS
            .iter()
            .any(|ext| lower_v.ends_with(ext))
        {
            download_score = download_score.saturating_add(50);
            reasons.push("Executable/installer filename referenced in query parameter".into());
            break;
        }
    }
    download_score = download_score.min(65);

    // 4. Host / TLD / structural anomalies (cap 40)
    if let Some(tld) = host.rsplit('.').next() {
        if HIGH_RISK_TLDS.contains(&tld) {
            host_score = host_score.saturating_add(25);
            reasons.push(format!("High-risk phishing-abused TLD (.{tld})"));
        }
    }

    if !subdomain_part.is_empty() {
        let sub_label_count = subdomain_part.split('.').count();
        if sub_label_count >= 4 {
            host_score = host_score.saturating_add(20);
            reasons.push("Excessive subdomain depth".into());
        }
    }

    let hyphen_count = host.bytes().filter(|&b| b == b'-').count();
    if hyphen_count >= 4 {
        host_score = host_score.saturating_add(15);
        reasons.push("Excessive hyphens in hostname".into());
    }

    if host.len() > 60 {
        host_score = host_score.saturating_add(15);
        reasons.push("Unusually long hostname".into());
    }

    // High-entropy obfuscated path segment (only small signal, never blocks alone)
    if let Some(segs) = url.path_segments() {
        for seg in segs {
            if seg.len() > 28 && !seg.contains('-') && shannon_entropy(seg) > 4.2 {
                host_score = host_score.saturating_add(15);
                reasons.push("High-entropy obfuscated path segment".into());
                break;
            }
        }
    }
    host_score = host_score.min(40);

    let total_score = brand_score
        .saturating_add(redirect_score)
        .saturating_add(download_score)
        .saturating_add(host_score)
        .min(100);

    let verdict = if total_score >= HEURISTIC_MALICIOUS_THRESHOLD {
        ReputationVerdict::Malicious
    } else if total_score >= HEURISTIC_SUSPICIOUS_THRESHOLD {
        ReputationVerdict::Suspicious
    } else {
        ReputationVerdict::Safe
    };

    HeuristicReport {
        score: total_score,
        verdict,
        reasons,
    }
}

fn is_lure_word(word: &str) -> bool {
    word == "auth" || AUTH_LURE_KEYWORDS.iter().any(|kw| word.contains(kw))
}

/// One part of a path that consists of login words, such as `verify-account` or `login.php`.
fn is_lure_segment(segment: &str) -> bool {
    let name = segment
        .split('.')
        .next()
        .unwrap_or("")
        .replace("sign-in", "signin")
        .replace("log-in", "login");
    let mut words = name
        .split(['-', '_', ' '])
        .filter(|word| !word.bytes().all(|b| b.is_ascii_digit()))
        .peekable();
    words.peek().is_some() && words.all(is_lure_word)
}

/// Whether a subdomain contains this domain as it is read: `paypal.com`, `www-paypal-com`, `paypa1.com`.
fn spells_domain(subdomain: &str, domain: &str) -> bool {
    let words: Vec<String> = subdomain
        .split('.')
        .flat_map(|label| match label.starts_with("xn--") {
            true => vec![label],
            false => label.split('-').collect(),
        })
        .map(decode_label_to_skeleton)
        .collect();
    let labels: Vec<&str> = domain.split('.').collect();
    words.windows(labels.len()).any(|part| part == labels)
}

/// Four-letter brands count only as a whole word: "iced" is also part of "spiced" and "serviced".
fn mentions_brand(raw: &str, skeleton: &str, brand: &str) -> bool {
    match brand.len() {
        0..=3 => false,
        4 => raw.split(['-', '.']).any(|word| word == brand),
        _ => skeleton.contains(brand),
    }
}

/// Convert punycode/unicode/leet-speak label into an ASCII confusable skeleton for brand comparison.
fn decode_label_to_skeleton(label: &str) -> String {
    let unicode = if label.contains("xn--") {
        let (u, _) = idna::domain_to_unicode(label);
        u
    } else {
        label.to_string()
    };

    let mut out = String::with_capacity(unicode.len());
    for ch in unicode.chars() {
        let mapped = match ch {
            // Digits / leet-speak confusables
            '0' => 'o',
            '1' | '!' | '|' => 'l',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            // Cyrillic lookalikes
            'а' | 'А' => 'a',
            'е' | 'Е' => 'e',
            'о' | 'О' => 'o',
            'р' | 'Р' => 'p',
            'с' | 'С' => 'c',
            'х' | 'Х' => 'x',
            'у' | 'У' => 'y',
            'і' | 'І' => 'i',
            'ј' | 'Ј' => 'j',
            'к' | 'К' => 'k',
            'м' | 'М' => 'm',
            'т' | 'Т' => 't',
            'в' | 'В' => 'b',
            'н' | 'Н' => 'h',
            'ѕ' | 'Ѕ' => 's',
            // Greek lookalikes
            'α' | 'Α' => 'a',
            'ε' | 'Ε' => 'e',
            'ο' | 'Ο' => 'o',
            'ρ' | 'Ρ' => 'p',
            'ι' | 'Ι' => 'i',
            'κ' | 'Κ' => 'k',
            'ν' => 'v',
            'τ' | 'Τ' => 't',
            'χ' | 'Χ' => 'x',
            'υ' => 'u',
            // Common Latin diacritics
            'á' | 'à' | 'â' | 'ä' | 'ã' | 'å' | 'ā' => 'a',
            'é' | 'è' | 'ê' | 'ë' | 'ē' => 'e',
            'í' | 'ì' | 'î' | 'ï' | 'ī' | 'ı' => 'i',
            'ó' | 'ò' | 'ô' | 'ö' | 'õ' | 'ō' | 'ø' => 'o',
            'ú' | 'ù' | 'û' | 'ü' | 'ū' => 'u',
            'ñ' => 'n',
            'ç' => 'c',
            'ý' | 'ÿ' => 'y',
            other => other.to_ascii_lowercase(),
        };
        if mapped.is_ascii_alphanumeric() {
            out.push(mapped);
        }
    }
    // Common multi-character visual confusables
    out.replace("rn", "m").replace("vv", "w")
}

/// Optimal string alignment (restricted Damerau-Levenshtein) distance.
fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let m = a.len();
    let n = b.len();
    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }
    let mut d = vec![vec![0usize; n + 1]; m + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate().take(n + 1) {
        *cell = j;
    }
    for i in 1..=m {
        for j in 1..=n {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut best = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = best;
        }
    }
    d[m][n]
}

/// Pluggable local heuristic risk scoring provider (zero network, safe for sensitive URLs).
#[derive(Default)]
pub struct HeuristicProvider;

#[async_trait]
impl ReputationProvider for HeuristicProvider {
    fn name(&self) -> &'static str {
        "local_heuristics"
    }

    fn safe_for_sensitive_urls(&self) -> bool {
        true
    }

    async fn check(
        &self,
        target: &UrlCheckTarget,
    ) -> Result<(ReputationVerdict, Option<String>), ReputationError> {
        let Ok(parsed) = Url::parse(&target.full_url) else {
            return Ok((ReputationVerdict::Safe, None));
        };
        let report = evaluate_url_heuristics(&parsed);
        let reason = if report.reasons.is_empty() {
            None
        } else {
            Some(format!(
                "Heuristic risk score {}/100: {}",
                report.score,
                report.reasons.join("; ")
            ))
        };
        Ok((report.verdict, reason))
    }
}
