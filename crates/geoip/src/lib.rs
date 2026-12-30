use async_trait::async_trait;
use iced_common::{CountryCode, IpClassification};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::SystemTime;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GeoIpError {
    #[error("GeoIP database unavailable: {0}")]
    Unavailable(String),
    #[error("GeoIP lookup error: {0}")]
    Lookup(String),
}

#[derive(Debug, Clone)]
pub struct IpIntelReport {
    pub classification: IpClassification,
    pub is_tor_exit: bool,
    pub is_vpn: bool,
    pub is_hosting: bool,
    pub is_public_proxy: bool,
    pub is_residential_proxy: bool,
    pub tor_source_available: bool,
    pub vpn_source_available: bool,
}

#[async_trait]
pub trait GeoIpProvider: Send + Sync {
    async fn lookup_country(&self, ip: IpAddr) -> Result<Option<CountryCode>, GeoIpError>;
    fn is_available(&self) -> bool;
}

#[async_trait]
pub trait IpIntelligenceProvider: Send + Sync {
    async fn classify(&self, ip: IpAddr) -> Result<IpIntelReport, GeoIpError>;
}

type Mmdb = maxminddb::Reader<Vec<u8>>;

/// A data file that the update job replaces while the API runs.
struct WatchedFile<T> {
    path: PathBuf,
    parse: fn(&Path) -> Result<T, String>,
    /// Modification time and size of the copy in use. A file that could not be read is tried again
    /// even if only its permissions change.
    seen: Mutex<Option<(SystemTime, u64)>>,
    current: RwLock<Option<Arc<T>>>,
}

impl<T> WatchedFile<T> {
    fn open(path: &str, parse: fn(&Path) -> Result<T, String>) -> Self {
        let file = Self {
            path: path.into(),
            parse,
            seen: Mutex::new(None),
            current: RwLock::new(None),
        };
        file.reload_if_changed();
        file
    }

    fn get(&self) -> Option<Arc<T>> {
        self.current.read().unwrap().clone()
    }

    /// Keeps the last good copy when the new file is missing or damaged.
    fn reload_if_changed(&self) {
        let stamp = std::fs::metadata(&self.path)
            .and_then(|m| Ok((m.modified()?, m.len())))
            .ok();
        let mut seen = self.seen.lock().unwrap();
        if stamp.is_none() || *seen == stamp {
            return;
        }
        match (self.parse)(&self.path) {
            Ok(data) => {
                *seen = stamp;
                *self.current.write().unwrap() = Some(Arc::new(data));
                tracing::info!(file = %self.path.display(), "Loaded IP data file");
            }
            Err(e) => {
                tracing::warn!(file = %self.path.display(), error = %e, "IP data file not loaded");
            }
        }
    }
}

fn open_mmdb(path: &Path) -> Result<Mmdb, String> {
    maxminddb::Reader::open_readfile(path).map_err(|e| e.to_string())
}

/// MaxMind GeoLite2/GeoIP2 Country MMDB reader (supports IPv4 & IPv6, zero external per-request leakage).
pub struct MaxMindGeoIpProvider {
    db: Option<WatchedFile<Mmdb>>,
}

impl MaxMindGeoIpProvider {
    pub fn from_path(path: Option<&str>) -> Self {
        let provider = Self {
            db: path.map(|p| WatchedFile::open(p, open_mmdb)),
        };
        if !provider.is_available() {
            tracing::warn!("MaxMind Country MMDB not loaded; geo-policies will fail closed");
        }
        provider
    }

    pub fn reload_if_changed(&self) {
        if let Some(db) = &self.db {
            db.reload_if_changed();
        }
    }
}

#[async_trait]
impl GeoIpProvider for MaxMindGeoIpProvider {
    async fn lookup_country(&self, ip: IpAddr) -> Result<Option<CountryCode>, GeoIpError> {
        let Some(reader) = self.db.as_ref().and_then(WatchedFile::get) else {
            return Err(GeoIpError::Unavailable(
                "MaxMind Country MMDB is not configured or loaded".into(),
            ));
        };
        let lookup = reader
            .lookup(ip)
            .map_err(|e| GeoIpError::Lookup(e.to_string()))?;
        match lookup.decode::<maxminddb::geoip2::Country>() {
            Ok(Some(rec)) => Ok(rec.country.iso_code.and_then(CountryCode::parse)),
            Ok(None) => Ok(None),
            Err(e) => Err(GeoIpError::Lookup(e.to_string())),
        }
    }

    fn is_available(&self) -> bool {
        self.db.as_ref().is_some_and(|db| db.get().is_some())
    }
}

#[derive(Debug, Deserialize)]
struct MaxMindAnonymousIp {
    #[serde(default)]
    is_anonymous_vpn: bool,
    #[serde(default)]
    is_hosting_provider: bool,
    #[serde(default)]
    is_public_proxy: bool,
    #[serde(default)]
    is_residential_proxy: bool,
    #[serde(default)]
    is_tor_exit_node: bool,
}

/// Composite IP Intelligence combining:
/// 1. Local MaxMind Anonymous IP MMDB (distinguishes VPN, Tor, Hosting, Public Proxy, Residential Proxy)
/// 2. Official Tor exit node list file
///
/// NOTE: Hosting provider IPs are NOT automatically treated as VPNs.
pub struct CompositeIpIntelligence {
    anonymous_ips: Option<WatchedFile<Mmdb>>,
    tor_exits: Option<WatchedFile<HashSet<IpAddr>>>,
}

impl CompositeIpIntelligence {
    pub fn from_paths(anon_db_path: Option<&str>, tor_list_path: Option<&str>) -> Self {
        Self {
            anonymous_ips: anon_db_path.map(|p| WatchedFile::open(p, open_mmdb)),
            tor_exits: tor_list_path.map(|p| WatchedFile::open(p, load_tor_list)),
        }
    }

    pub fn reload_if_changed(&self) {
        if let Some(db) = &self.anonymous_ips {
            db.reload_if_changed();
        }
        if let Some(list) = &self.tor_exits {
            list.reload_if_changed();
        }
    }
}

fn load_tor_list(path: &Path) -> Result<HashSet<IpAddr>, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut set = HashSet::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Supports plain IP-per-line or Tor Project exit-addresses format ("ExitAddress <ip> ...")
        let candidate = if let Some(rest) = trimmed.strip_prefix("ExitAddress ") {
            rest.split_whitespace().next().unwrap_or("")
        } else {
            trimmed
        };
        if let Ok(ip) = candidate.parse::<IpAddr>() {
            set.insert(ip);
        }
    }
    // Tor always has exits, so this is an error page or a cut-off download
    if set.is_empty() {
        return Err("no addresses in the Tor exit list".into());
    }
    Ok(set)
}

#[async_trait]
impl IpIntelligenceProvider for CompositeIpIntelligence {
    async fn classify(&self, ip: IpAddr) -> Result<IpIntelReport, GeoIpError> {
        let mut is_tor_exit = false;
        let mut is_vpn = false;
        let mut is_hosting = false;
        let mut is_public_proxy = false;
        let mut is_residential_proxy = false;

        let mut tor_source_available = false;
        let mut vpn_source_available = false;

        if let Some(exits) = self.tor_exits.as_ref().and_then(WatchedFile::get) {
            tor_source_available = true;
            is_tor_exit = exits.contains(&ip);
        }

        if let Some(reader) = self.anonymous_ips.as_ref().and_then(WatchedFile::get) {
            vpn_source_available = true;
            tor_source_available = true;
            let lookup = reader
                .lookup(ip)
                .map_err(|e| GeoIpError::Lookup(e.to_string()))?;
            match lookup.decode::<MaxMindAnonymousIp>() {
                Ok(Some(rec)) => {
                    is_tor_exit |= rec.is_tor_exit_node;
                    is_vpn |= rec.is_anonymous_vpn;
                    is_hosting |= rec.is_hosting_provider;
                    is_public_proxy |= rec.is_public_proxy;
                    is_residential_proxy |= rec.is_residential_proxy;
                }
                Ok(None) => {}
                Err(e) => return Err(GeoIpError::Lookup(e.to_string())),
            }
        }

        let classification = if is_tor_exit {
            IpClassification::TorExit
        } else if is_vpn {
            IpClassification::Vpn
        } else if is_public_proxy {
            IpClassification::PublicProxy
        } else if is_residential_proxy {
            IpClassification::ResidentialProxy
        } else if is_hosting {
            // Hosting provider is classified distinctly, NOT automatically treated as VPN.
            IpClassification::Hosting
        } else if tor_source_available || vpn_source_available {
            IpClassification::Clean
        } else {
            IpClassification::Unknown
        };

        Ok(IpIntelReport {
            classification,
            is_tor_exit,
            is_vpn,
            is_hosting,
            is_public_proxy,
            is_residential_proxy,
            tor_source_available,
            vpn_source_available,
        })
    }
}

/// Deterministic test provider (for unit/integration tests only).
#[derive(Default)]
pub struct TestGeoIpProvider {
    pub countries: RwLock<HashMap<IpAddr, CountryCode>>,
    pub available: RwLock<bool>,
}

impl TestGeoIpProvider {
    pub fn new() -> Self {
        Self {
            countries: RwLock::new(HashMap::new()),
            available: RwLock::new(true),
        }
    }

    pub fn insert(&self, ip: IpAddr, code: &str) {
        self.countries
            .write()
            .unwrap()
            .insert(ip, CountryCode::parse(code).unwrap());
    }
}

#[async_trait]
impl GeoIpProvider for TestGeoIpProvider {
    async fn lookup_country(&self, ip: IpAddr) -> Result<Option<CountryCode>, GeoIpError> {
        if !*self.available.read().unwrap() {
            return Err(GeoIpError::Unavailable("test unavailable".into()));
        }
        Ok(self.countries.read().unwrap().get(&ip).cloned())
    }

    fn is_available(&self) -> bool {
        *self.available.read().unwrap()
    }
}

/// Deterministic test IP intelligence provider (for unit/integration tests only).
pub struct TestIpIntelligence {
    pub reports: RwLock<HashMap<IpAddr, IpIntelReport>>,
    pub tor_available: RwLock<bool>,
    pub vpn_available: RwLock<bool>,
}

impl Default for TestIpIntelligence {
    fn default() -> Self {
        Self {
            reports: RwLock::new(HashMap::new()),
            tor_available: RwLock::new(true),
            vpn_available: RwLock::new(true),
        }
    }
}

impl TestIpIntelligence {
    pub fn set_tor(&self, ip: IpAddr) {
        self.reports.write().unwrap().insert(
            ip,
            IpIntelReport {
                classification: IpClassification::TorExit,
                is_tor_exit: true,
                is_vpn: false,
                is_hosting: false,
                is_public_proxy: false,
                is_residential_proxy: false,
                tor_source_available: true,
                vpn_source_available: true,
            },
        );
    }

    pub fn set_vpn(&self, ip: IpAddr) {
        self.reports.write().unwrap().insert(
            ip,
            IpIntelReport {
                classification: IpClassification::Vpn,
                is_tor_exit: false,
                is_vpn: true,
                is_hosting: false,
                is_public_proxy: false,
                is_residential_proxy: false,
                tor_source_available: true,
                vpn_source_available: true,
            },
        );
    }

    pub fn set_hosting(&self, ip: IpAddr) {
        self.reports.write().unwrap().insert(
            ip,
            IpIntelReport {
                classification: IpClassification::Hosting,
                is_tor_exit: false,
                is_vpn: false,
                is_hosting: true,
                is_public_proxy: false,
                is_residential_proxy: false,
                tor_source_available: true,
                vpn_source_available: true,
            },
        );
    }
}

#[async_trait]
impl IpIntelligenceProvider for TestIpIntelligence {
    async fn classify(&self, ip: IpAddr) -> Result<IpIntelReport, GeoIpError> {
        let tor_avail = *self.tor_available.read().unwrap();
        let vpn_avail = *self.vpn_available.read().unwrap();
        if let Some(mut rep) = self.reports.read().unwrap().get(&ip).cloned() {
            rep.tor_source_available = tor_avail;
            rep.vpn_source_available = vpn_avail;
            return Ok(rep);
        }
        Ok(IpIntelReport {
            classification: IpClassification::Clean,
            is_tor_exit: false,
            is_vpn: false,
            is_hosting: false,
            is_public_proxy: false,
            is_residential_proxy: false,
            tor_source_available: tor_avail,
            vpn_source_available: vpn_avail,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_that_could_not_be_loaded_is_tried_again() {
        let path = std::env::temp_dir().join(format!("iced-retry-{}.txt", std::process::id()));
        let write = |text: &str| {
            std::fs::write(&path, text).unwrap();
            let file = std::fs::File::options().write(true).open(&path).unwrap();
            file.set_modified(SystemTime::UNIX_EPOCH).unwrap();
        };
        write("not a list\n");
        let list = WatchedFile::open(path.to_str().unwrap(), load_tor_list);
        assert!(list.get().is_none());
        write("192.0.2.10\n"); // Same size and time
        list.reload_if_changed();
        std::fs::remove_file(&path).unwrap();
        assert!(list.get().is_some());
    }

    #[tokio::test]
    async fn a_new_tor_list_is_used_without_a_restart_and_a_damaged_one_is_not() {
        let path = std::env::temp_dir().join(format!("iced-tor-{}.txt", std::process::id()));
        std::fs::write(&path, "198.51.100.1\n").unwrap();
        let intel = CompositeIpIntelligence::from_paths(None, path.to_str());
        let is_exit = |ip: &'static str| {
            let intel = &intel;
            async move {
                intel
                    .classify(ip.parse().unwrap())
                    .await
                    .unwrap()
                    .is_tor_exit
            }
        };
        assert!(is_exit("198.51.100.1").await);

        std::fs::write(
            &path,
            "198.51.100.1\nExitAddress 198.51.100.22 2026-12-01\n",
        )
        .unwrap();
        intel.reload_if_changed();
        assert!(is_exit("198.51.100.22").await);

        std::fs::write(&path, "<html>temporarily unavailable</html>").unwrap();
        intel.reload_if_changed();
        assert!(is_exit("198.51.100.22").await);

        std::fs::remove_file(&path).unwrap();
        intel.reload_if_changed();
        assert!(is_exit("198.51.100.22").await);
    }

    // A one-node IPv4 MaxMind database. The low half has no record and
    // the high half points past the 16-byte separator to the supplied map.
    fn mmdb(record: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0, 0, 1, 0, 0, 17];
        bytes.extend([0; 16]);
        bytes.extend(record);
        bytes.extend(b"\xab\xcd\xefMaxMind.com\xe8");
        for (key, value) in [
            ("binary_format_major_version", &b"\xa1\x02"[..]),
            ("binary_format_minor_version", b"\xa0"),
            ("build_epoch", b"\x01\x02\x01"),
            ("database_type", b"\x44Test"),
            ("description", b"\xe0"),
            ("ip_version", b"\xa1\x04"),
            ("node_count", b"\xc1\x01"),
            ("record_size", b"\xa1\x18"),
        ] {
            bytes.push(0x40 + key.len() as u8);
            bytes.extend(key.as_bytes());
            bytes.extend(value);
        }
        bytes
    }

    #[tokio::test]
    async fn country_lookup_distinguishes_unavailable_unlisted_and_known_addresses() {
        let path = std::env::temp_dir().join(format!("iced-country-{}.mmdb", std::process::id()));
        std::fs::write(&path, b"broken").unwrap();
        let db = MaxMindGeoIpProvider::from_path(path.to_str());
        let addr = "192.0.2.1".parse().unwrap();
        assert!(!db.is_available());
        assert!(matches!(
            db.lookup_country(addr).await,
            Err(GeoIpError::Unavailable(_))
        ));
        std::fs::write(&path, mmdb(b"\xe1\x47country\xe1\x48iso_code\x42DE")).unwrap();
        db.reload_if_changed();
        assert!(db.is_available());
        assert_eq!(
            db.lookup_country(addr).await.unwrap(),
            CountryCode::parse("DE")
        );
        assert_eq!(
            db.lookup_country("10.0.0.1".parse().unwrap())
                .await
                .unwrap(),
            None
        );
        std::fs::write(&path, b"cut off").unwrap();
        db.reload_if_changed();
        std::fs::remove_file(path).unwrap();
        assert_eq!(
            db.lookup_country(addr).await.unwrap(),
            CountryCode::parse("DE")
        );
    }

    #[tokio::test]
    async fn anonymous_ip_flags_keep_hosting_distinct_and_tor_takes_priority() {
        use IpClassification::*;
        let path = std::env::temp_dir().join(format!("iced-anon-{}.mmdb", std::process::id()));
        std::fs::write(&path, b"broken").unwrap();
        let intel = CompositeIpIntelligence::from_paths(path.to_str(), None);
        let addr = "192.0.2.1".parse().unwrap();
        let missing = intel.classify(addr).await.unwrap();
        assert_eq!(missing.classification, Unknown);
        assert!(!missing.vpn_source_available && !missing.tor_source_available);

        let mut record = vec![0xe0];
        for (flag, expected) in [
            ("is_hosting_provider", Hosting),
            ("is_residential_proxy", ResidentialProxy),
            ("is_public_proxy", PublicProxy),
            ("is_anonymous_vpn", Vpn),
            ("is_tor_exit_node", TorExit),
        ] {
            record[0] += 1;
            record.push(0x40 + flag.len() as u8);
            record.extend(flag.as_bytes());
            record.extend([1, 7]); // true
            std::fs::write(&path, mmdb(&record)).unwrap();
            intel.reload_if_changed();
            let report = intel.classify(addr).await.unwrap();
            assert!(report.vpn_source_available && report.tor_source_available);
            assert_eq!(report.classification, expected);
            assert!(report.is_hosting);
            assert_eq!(report.is_vpn, matches!(expected, Vpn | TorExit));
            assert_eq!(report.is_tor_exit, expected == TorExit);
        }
        std::fs::remove_file(path).unwrap();
        let other = intel.classify("10.0.0.1".parse().unwrap()).await.unwrap();
        assert_eq!(other.classification, Clean);
    }
}
