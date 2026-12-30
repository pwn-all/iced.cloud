use crate::canonical::{
    canonicalize_url, canonicalize_url_without_query, is_shared_hosting_domain, sha256_bytes,
};
use crate::{ReputationError, ReputationProvider, UrlCheckTarget};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use iced_common::ReputationVerdict;
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

const MAX_FEED_FILE_BYTES: u64 = 50 * 1024 * 1024; // 50 MiB safety cap per feed file
const MAX_ENTRIES_PER_FILE: usize = 600_000;

const SEED_BLOCKED_DOMAINS: &[&str] = &[
    "malware.testing.google.test",
    "phishing.iced.test",
    "malware.iced.test",
    "scam.iced.test",
    "testsafebrowsing.appspot.com",
];

#[derive(Debug, Clone, Default)]
pub struct FeedSnapshot {
    pub generation: u64,
    pub malware_urls: HashSet<[u8; 32]>,
    pub phishing_urls: HashSet<[u8; 32]>,
    pub blocked_hosts: HashSet<String>,
    pub blocked_suffixes: HashSet<String>,
    pub loaded_files: usize,
    pub oldest_mtime_unix: Option<u64>,
    pub newest_mtime_unix: Option<u64>,
}

impl FeedSnapshot {
    pub fn with_seed_domains() -> Self {
        let mut snap = Self::default();
        for &d in SEED_BLOCKED_DOMAINS {
            snap.blocked_suffixes.insert(d.to_string());
        }
        snap
    }

    /// O(number of labels) domain suffix check (never does linear iteration over the whole set).
    pub fn matches_domain(&self, host: &str) -> Option<String> {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() {
            return None;
        }
        if self.blocked_hosts.contains(&h) {
            return Some(h);
        }
        let mut current = h.as_str();
        loop {
            if self.blocked_suffixes.contains(current) {
                return Some(current.to_string());
            }
            match current.split_once('.') {
                Some((_, parent)) if parent.contains('.') => current = parent,
                _ => return None,
            }
        }
    }

    pub fn stats(&self) -> FeedStats {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let oldest_feed_age_secs = self.oldest_mtime_unix.map(|m| now.saturating_sub(m));
        FeedStats {
            generation: self.generation,
            loaded_files: self.loaded_files,
            malware_url_count: self.malware_urls.len(),
            phishing_url_count: self.phishing_urls.len(),
            blocked_domain_count: self.blocked_hosts.len() + self.blocked_suffixes.len(),
            oldest_feed_age_secs,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FeedStats {
    pub generation: u64,
    pub loaded_files: usize,
    pub malware_url_count: usize,
    pub phishing_url_count: usize,
    pub blocked_domain_count: usize,
    pub oldest_feed_age_secs: Option<u64>,
}

/// Lock-free atomic threat-intelligence feed store backed by `ArcSwap`.
/// Reads never block; background reloads parse into a fresh snapshot and swap atomically.
pub struct ThreatFeedStore {
    feed_dir: Option<PathBuf>,
    snapshot: ArcSwap<FeedSnapshot>,
    manual_domains: Mutex<HashSet<String>>,
    manual_urls: Mutex<HashSet<[u8; 32]>>,
    last_file_fingerprints: Mutex<BTreeMap<String, (u64, u64)>>,
}

impl Default for ThreatFeedStore {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl ThreatFeedStore {
    pub fn in_memory() -> Self {
        Self {
            feed_dir: None,
            snapshot: ArcSwap::from_pointee(FeedSnapshot::with_seed_domains()),
            manual_domains: Mutex::new(HashSet::new()),
            manual_urls: Mutex::new(HashSet::new()),
            last_file_fingerprints: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn from_dir(dir: Option<PathBuf>) -> Self {
        let store = Self {
            feed_dir: dir,
            snapshot: ArcSwap::from_pointee(FeedSnapshot::with_seed_domains()),
            manual_domains: Mutex::new(HashSet::new()),
            manual_urls: Mutex::new(HashSet::new()),
            last_file_fingerprints: Mutex::new(BTreeMap::new()),
        };
        let _ = store.reload_if_changed();
        store
    }

    pub fn snapshot(&self) -> Arc<FeedSnapshot> {
        self.snapshot.load_full()
    }

    pub fn stats(&self) -> FeedStats {
        self.snapshot.load().stats()
    }

    pub fn has_loaded_external_feeds(&self) -> bool {
        self.snapshot.load().loaded_files > 0
    }

    pub fn add_blocked_domain(&self, domain: &str) {
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm.is_empty() {
            return;
        }
        {
            let mut m = self.manual_domains.lock().unwrap();
            m.insert(norm.clone());
        }
        let mut next = (**self.snapshot.load()).clone();
        next.generation += 1;
        next.blocked_suffixes.insert(norm);
        self.snapshot.store(Arc::new(next));
    }

    /// Undo `add_blocked_domain`, like a feed that drops a wrong entry.
    pub fn remove_blocked_domain(&self, domain: &str) {
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        self.manual_domains.lock().unwrap().remove(&domain);
        let mut next = (**self.snapshot.load()).clone();
        next.generation += 1;
        next.blocked_suffixes.remove(&domain);
        self.snapshot.store(Arc::new(next));
    }

    pub fn add_blocked_url(&self, raw_url: &str) {
        if let Ok(parsed) = Url::parse(raw_url) {
            let hash = sha256_bytes(&canonicalize_url(&parsed));
            {
                let mut m = self.manual_urls.lock().unwrap();
                m.insert(hash);
            }
            let mut next = (**self.snapshot.load()).clone();
            next.generation += 1;
            next.malware_urls.insert(hash);
            self.snapshot.store(Arc::new(next));
        }
    }

    /// Inspect `feed_dir` and atomically swap in a fresh `FeedSnapshot` if any feed file changed.
    /// Never clears a working snapshot if directory is missing or all files fail to parse.
    pub fn reload_if_changed(&self) -> Result<bool, String> {
        let Some(ref dir) = self.feed_dir else {
            return Ok(false);
        };
        if !dir.exists() {
            return Ok(false);
        }

        let entries = std::fs::read_dir(dir).map_err(|e| format!("read_dir failed: {e}"))?;
        let mut files: Vec<(String, PathBuf, u64, u64)> = Vec::new();
        let mut fingerprints = BTreeMap::new();

        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            // Skip hidden/temp files being written atomically by the systemd updater
            if name.starts_with('.') || name.ends_with(".tmp") || name.ends_with(".part") {
                continue;
            }
            if !(name.ends_with(".txt") || name.ends_with(".csv") || name.ends_with(".hosts")) {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let len = meta.len();
            if len == 0 || len > MAX_FEED_FILE_BYTES {
                tracing::warn!(
                    file = name,
                    bytes = len,
                    "Skipping empty or oversized feed file"
                );
                continue;
            }
            // Not in the fingerprints, so it is loaded as soon as the API may read it
            if let Err(e) = File::open(&path) {
                tracing::warn!(file = name, error = %e, "Skipping unreadable feed file");
                continue;
            }
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            fingerprints.insert(name.to_string(), (mtime, len));
            files.push((name.to_string(), path, mtime, len));
        }

        {
            let prev = self.last_file_fingerprints.lock().unwrap();
            if *prev == fingerprints && !files.is_empty() {
                return Ok(false);
            }
        }

        if files.is_empty() {
            return Ok(false);
        }

        let current_gen = self.snapshot.load().generation;
        let mut next = FeedSnapshot::with_seed_domains();
        next.generation = current_gen + 1;

        // Re-apply manual runtime additions
        for d in self.manual_domains.lock().unwrap().iter() {
            next.blocked_suffixes.insert(d.clone());
        }
        for h in self.manual_urls.lock().unwrap().iter() {
            next.malware_urls.insert(*h);
        }

        let mut oldest_mtime: Option<u64> = None;
        let mut newest_mtime: Option<u64> = None;
        let mut loaded_files = 0usize;

        for (name, path, mtime, _) in &files {
            match ingest_feed_file(name, path, &mut next) {
                Ok(count) => {
                    if count > 0 {
                        loaded_files += 1;
                        oldest_mtime = Some(match oldest_mtime {
                            Some(old) => old.min(*mtime),
                            None => *mtime,
                        });
                        newest_mtime = Some(match newest_mtime {
                            Some(new) => new.max(*mtime),
                            None => *mtime,
                        });
                        tracing::info!(feed = name.as_str(), entries = count, "Loaded threat feed");
                    } else {
                        tracing::warn!(feed = name.as_str(), "Threat feed has no usable entries");
                    }
                }
                Err(e) => {
                    tracing::warn!(feed = name.as_str(), error = %e, "Failed to parse threat feed file");
                }
            }
        }

        if loaded_files == 0 {
            return Ok(false);
        }

        next.loaded_files = loaded_files;
        next.oldest_mtime_unix = oldest_mtime;
        next.newest_mtime_unix = newest_mtime;

        let stats = next.stats();
        self.snapshot.store(Arc::new(next));
        *self.last_file_fingerprints.lock().unwrap() = fingerprints;

        tracing::info!(
            generation = stats.generation,
            loaded_files = stats.loaded_files,
            malware_urls = stats.malware_url_count,
            phishing_urls = stats.phishing_url_count,
            blocked_domains = stats.blocked_domain_count,
            "Swapped threat-intelligence feed snapshot"
        );
        Ok(true)
    }
}

fn ingest_feed_file(name: &str, path: &Path, snap: &mut FeedSnapshot) -> Result<usize, String> {
    let file = File::open(path).map_err(|e| e.to_string())?;
    let reader = BufReader::new(file);
    let lower_name = name.to_ascii_lowercase();
    let is_csv = lower_name.ends_with(".csv");
    let is_phishing = lower_name.contains("phish");

    let mut count = 0usize;
    for (idx, line_res) in reader.lines().enumerate() {
        if count >= MAX_ENTRIES_PER_FILE {
            break;
        }
        let Ok(raw_line) = line_res else {
            continue;
        };
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with('!')
            || line.starts_with(';')
        {
            continue;
        }

        if is_csv {
            // Skip CSV header row
            if idx == 0 && (line.contains("phish_id") || line.contains("url,")) {
                continue;
            }
            if let Some(url_str) = parse_phishtank_or_urlhaus_csv_line(line, is_phishing) {
                if index_url_entry(&url_str, is_phishing, snap) {
                    count += 1;
                }
            }
            continue;
        }

        if line.starts_with("http://") || line.starts_with("https://") {
            if index_url_entry(line, is_phishing, snap) {
                count += 1;
            }
            continue;
        }

        // Hosts-file / adblock / plain domain list line
        if let Some(domain) = parse_domain_entry(line) {
            if !is_shared_hosting_domain(&domain) {
                snap.blocked_suffixes.insert(domain);
                count += 1;
            }
        }
    }

    Ok(count)
}

fn index_url_entry(raw_url: &str, is_phishing: bool, snap: &mut FeedSnapshot) -> bool {
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    let canon = canonicalize_url(&parsed);
    let hash = sha256_bytes(&canon);
    if is_phishing {
        snap.phishing_urls.insert(hash);
    } else {
        snap.malware_urls.insert(hash);
    }
    // Also index host for dedicated malicious hosts (NEVER for shared multi-tenant hosts!)
    if let Some(host) = parsed.host_str() {
        let lower_host = host.trim_end_matches('.').to_ascii_lowercase();
        if !lower_host.is_empty()
            && lower_host.contains('.')
            && !is_shared_hosting_domain(&lower_host)
            && parsed.path() == "/"
        {
            snap.blocked_hosts.insert(lower_host);
        }
    }
    true
}

fn parse_domain_entry(line: &str) -> Option<String> {
    // Strip inline comments
    let without_comment = line.split('#').next()?.trim();
    if without_comment.is_empty() {
        return None;
    }

    // Handle AdBlock syntax: ||evil.example^
    if let Some(rest) = without_comment.strip_prefix("||") {
        let dom = rest.trim_end_matches('^').trim().to_ascii_lowercase();
        return validate_domain_token(&dom);
    }

    // Handle hosts-file syntax: `0.0.0.0 evil.example` or `127.0.0.1 evil.example`
    let mut parts = without_comment.split_whitespace();
    let first = parts.next()?;
    let candidate = if first == "0.0.0.0" || first == "127.0.0.1" || first == "::1" || first == "::"
    {
        parts.next()?
    } else {
        first
    };

    let dom = candidate
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    validate_domain_token(&dom)
}

fn validate_domain_token(dom: &str) -> Option<String> {
    if dom.is_empty()
        || dom.len() > 253
        || !dom.contains('.')
        || dom == "localhost"
        || dom == "localhost.localdomain"
        || dom.ends_with(".local")
        || dom.ends_with(".localhost")
    {
        return None;
    }
    if dom
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        Some(dom.to_string())
    } else {
        None
    }
}

/// Minimal dependency-free CSV line parser supporting PhishTank (`phish_id,url,...,verified,...,online,...`)
/// and URLhaus (`id,dateadded,url,url_status,...`) formats.
fn parse_phishtank_or_urlhaus_csv_line(line: &str, is_phishtank: bool) -> Option<String> {
    let fields = split_csv_fields(line);
    if is_phishtank {
        // PhishTank CSV columns: 0=phish_id, 1=url, 2=phish_detail_url, 3=submission_time, 4=verified, 5=verification_time, 6=online, 7=target
        if fields.len() >= 7 {
            let verified = fields[4].trim().eq_ignore_ascii_case("yes");
            let online = fields[6].trim().eq_ignore_ascii_case("yes");
            if verified && online {
                let u = fields[1].trim();
                if u.starts_with("http://") || u.starts_with("https://") {
                    return Some(u.to_string());
                }
            }
        }
        None
    } else {
        // URLhaus CSV columns: 0=id, 1=dateadded, 2=url, 3=url_status, ...
        if fields.len() >= 4 {
            let status = fields[3].trim();
            if status.eq_ignore_ascii_case("online") {
                let u = fields[2].trim();
                if u.starts_with("http://") || u.starts_with("https://") {
                    return Some(u.to_string());
                }
            }
        }
        None
    }
}

fn split_csv_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    current.push('"');
                    chars.next();
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' if !in_quotes => {
                fields.push(std::mem::take(&mut current));
            }
            other => current.push(other),
        }
    }
    fields.push(current);
    fields
}

/// Local high-speed denylist & threat-feed provider (zero external network leakage; always runs first).
pub struct LocalDenylistProvider {
    store: Arc<ThreatFeedStore>,
}

impl Default for LocalDenylistProvider {
    fn default() -> Self {
        Self {
            store: Arc::new(ThreatFeedStore::in_memory()),
        }
    }
}

impl LocalDenylistProvider {
    pub fn with_store(store: Arc<ThreatFeedStore>) -> Self {
        Self { store }
    }

    pub fn store(&self) -> Arc<ThreatFeedStore> {
        self.store.clone()
    }

    pub fn add_blocked_domain(&self, domain: &str) {
        self.store.add_blocked_domain(domain);
    }

    pub fn add_blocked_url(&self, url: &str) {
        self.store.add_blocked_url(url);
    }
}

#[async_trait]
impl ReputationProvider for LocalDenylistProvider {
    fn name(&self) -> &'static str {
        "local_threat_feeds"
    }

    fn safe_for_sensitive_urls(&self) -> bool {
        true
    }

    async fn check(
        &self,
        target: &UrlCheckTarget,
    ) -> Result<(ReputationVerdict, Option<String>), ReputationError> {
        let snap = self.store.snapshot();

        // 1. Exact canonical URL hash match (works for both dedicated and shared hosting!)
        if snap.malware_urls.contains(&target.canonical_url_sha256) {
            return Ok((
                ReputationVerdict::Malicious,
                Some("Matched active local malware URL feed".into()),
            ));
        }
        if snap.phishing_urls.contains(&target.canonical_url_sha256) {
            return Ok((
                ReputationVerdict::Malicious,
                Some("Matched active local phishing URL feed".into()),
            ));
        }

        // For sensitive URLs (or query-stripped matches), also check query-less URL hash
        if target.canonical_url_no_query_sha256 != target.canonical_url_sha256 {
            if snap
                .malware_urls
                .contains(&target.canonical_url_no_query_sha256)
            {
                return Ok((
                    ReputationVerdict::Malicious,
                    Some("Matched active local malware URL feed".into()),
                ));
            }
            if snap
                .phishing_urls
                .contains(&target.canonical_url_no_query_sha256)
            {
                return Ok((
                    ReputationVerdict::Malicious,
                    Some("Matched active local phishing URL feed".into()),
                ));
            }
        }

        // 2. Domain/host match (skipping shared multi-tenant hosts)
        if !is_shared_hosting_domain(&target.host) {
            if let Some(_matched) = snap.matches_domain(&target.host) {
                return Ok((
                    ReputationVerdict::Malicious,
                    Some("Matched local malicious domain denylist".into()),
                ));
            }
        }

        // Also check canonical URL parsed directly if host was exact-blocked via seed
        if let Ok(parsed) = Url::parse(&target.full_url) {
            let no_q_hash = sha256_bytes(&canonicalize_url_without_query(&parsed));
            if snap.malware_urls.contains(&no_q_hash) || snap.phishing_urls.contains(&no_q_hash) {
                return Ok((
                    ReputationVerdict::Malicious,
                    Some("Matched active local threat feed".into()),
                ));
            }
        }

        Ok((ReputationVerdict::Safe, None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn removing_a_manual_block_accepts_the_same_spelling_as_adding_it() {
        let provider = LocalDenylistProvider::default();
        let target =
            UrlCheckTarget::from_url(&Url::parse("https://sub.review.example/").unwrap(), false);
        let domain = " Review.Example. ";
        provider.add_blocked_domain(domain);
        assert_eq!(
            provider.check(&target).await.unwrap().0,
            ReputationVerdict::Malicious
        );
        provider.store().remove_blocked_domain(domain);
        assert_eq!(
            provider.check(&target).await.unwrap(),
            (ReputationVerdict::Safe, None)
        );
    }

    async fn lookup(
        provider: &LocalDenylistProvider,
        raw: &str,
    ) -> (ReputationVerdict, Option<String>) {
        provider
            .check(&UrlCheckTarget::from_url(&Url::parse(raw).unwrap(), false))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn csv_feeds_require_active_verified_urls_and_preserve_shared_host_neighbors() {
        let dir = std::env::temp_dir().join(format!("iced-csv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("phishtank.csv"),
            concat!(
                "phish_id,url,details,time,verified,date,online,target\n",
                "1,\"https://github.com/account/a,b\",,,YES,,yes,Example\n",
                "2,https://fake.example/unverified,,,no,,yes,Example\n",
                "3,https://fake.example/offline,,,yes,,no,Example\n",
                "4,ftp://fake.example/,,,yes,,yes,Example\n",
                "5,https://fake.example/incomplete\n"
            ),
        )
        .unwrap();
        std::fs::write(
            dir.join("urlhaus.csv"),
            concat!(
                "# id,dateadded,url,url_status\n",
                "1,\"a \"\"quoted\"\" date\",https://files.example/download,online\n",
                "2,,https://files.example/other,offline\n",
                "3,,https://danger.example/,ONLINE\n",
                "4,,https://[,online\n",
                "5,,https://files.example/missing\n"
            ),
        )
        .unwrap();
        let store = Arc::new(ThreatFeedStore::from_dir(Some(dir.clone())));
        std::fs::remove_dir_all(&dir).unwrap();
        let stats = store.stats();
        assert_eq!(
            (
                stats.loaded_files,
                stats.phishing_url_count,
                stats.malware_url_count
            ),
            (2, 1, 2)
        );
        let provider = LocalDenylistProvider::with_store(store);
        for (url, reason) in [
            ("https://github.com/account/a,b", "phishing URL"),
            ("https://github.com/account/a,b?token=x", "phishing URL"),
            ("https://files.example/download?key=private", "malware URL"),
            ("https://danger.example/another", "domain denylist"),
        ] {
            let (verdict, why) = lookup(&provider, url).await;
            assert_eq!(verdict, ReputationVerdict::Malicious, "{url}");
            assert!(why.unwrap().contains(reason));
        }
        for url in [
            "https://github.com/other",
            "https://fake.example/unverified",
            "https://fake.example/offline",
            "https://files.example/other",
            "https://sub.danger.example/",
        ] {
            assert_eq!(
                lookup(&provider, url).await,
                (ReputationVerdict::Safe, None),
                "{url}"
            );
        }
    }

    #[tokio::test]
    async fn reload_keeps_the_last_usable_feed_and_reapplies_manual_blocks() {
        let dir = std::env::temp_dir().join(format!("iced-reload-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("domains.hosts");
        for name in [
            ".pending.txt",
            "pending.txt.part",
            "pending.json",
            "stale.tmp",
        ] {
            std::fs::write(dir.join(name), "pending.example").unwrap();
        }
        std::fs::write(&file,"# hosts\n0.0.0.0 EXAMPLE.org. # entry\n||ads.example^\n*.wild.example\nbad!name.example\nlocal.local\n").unwrap();
        let store = Arc::new(ThreatFeedStore::from_dir(Some(dir.clone())));
        let provider = LocalDenylistProvider::with_store(store.clone());
        assert_eq!(store.stats().loaded_files, 1);
        assert!(!store.reload_if_changed().unwrap());
        for url in [
            "https://sub.example.org/",
            "https://ads.example/",
            "https://sub.wild.example/",
        ] {
            assert_eq!(
                lookup(&provider, url).await.0,
                ReputationVerdict::Malicious,
                "{url}"
            );
        }
        assert_eq!(
            lookup(&provider, "https://pending.example/").await.0,
            ReputationVerdict::Safe
        );
        provider.add_blocked_domain("removed.example");
        assert_eq!(
            lookup(&provider, "https://removed.example/").await.0,
            ReputationVerdict::Malicious
        );
        store.remove_blocked_domain(" Removed.Example. ");
        provider.add_blocked_domain("manual.example");
        provider.add_blocked_url("https://github.com/blocked");
        let generation = store.stats().generation;
        for unusable in ["", "! empty\n; header\nlocalhost\n"] {
            std::fs::write(&file, unusable).unwrap();
            assert!(!store.reload_if_changed().unwrap());
            assert_eq!(store.stats().generation, generation);
            assert_eq!(
                lookup(&provider, "https://ads.example/").await.0,
                ReputationVerdict::Malicious
            );
        }
        std::fs::write(&file, "https://next.example/download\n").unwrap();
        assert!(store.reload_if_changed().unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(!store.reload_if_changed().unwrap());
        assert_eq!(
            lookup(&provider, "https://ads.example/").await.0,
            ReputationVerdict::Safe
        );
        assert_eq!(
            lookup(&provider, "https://removed.example/").await.0,
            ReputationVerdict::Safe
        );
        for url in [
            "https://manual.example/",
            "https://github.com/blocked",
            "https://next.example/download",
        ] {
            assert_eq!(
                lookup(&provider, url).await.0,
                ReputationVerdict::Malicious,
                "{url}"
            );
        }
    }
}
