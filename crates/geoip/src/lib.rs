use async_trait::async_trait;
use iced_common::{CountryCode, IpClassification};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, RwLock};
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

/// MaxMind GeoLite2/GeoIP2 Country MMDB reader (supports IPv4 & IPv6, zero external per-request leakage).
pub struct MaxMindGeoIpProvider {
    reader: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
}

impl MaxMindGeoIpProvider {
    pub fn from_path(path: Option<&str>) -> Self {
        let reader = path.and_then(|p| match maxminddb::Reader::open_readfile(p) {
            Ok(r) => {
                tracing::info!(db = "geoip_country", "Loaded MaxMind Country MMDB");
                Some(Arc::new(r))
            }
            Err(e) => {
                tracing::warn!(error = %e, "MaxMind Country MMDB not loaded; geo-policies will fail closed");
                None
            }
        });
        Self { reader }
    }
}

#[async_trait]
impl GeoIpProvider for MaxMindGeoIpProvider {
    async fn lookup_country(&self, ip: IpAddr) -> Result<Option<CountryCode>, GeoIpError> {
        let Some(reader) = &self.reader else {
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
        self.reader.is_some()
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
/// 2. Official Tor exit node list file (hot-reloadable without restart)
///
/// NOTE: Hosting provider IPs are NOT automatically treated as VPNs.
pub struct CompositeIpIntelligence {
    anon_reader: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
    tor_exits: Arc<RwLock<Option<HashSet<IpAddr>>>>,
}

impl CompositeIpIntelligence {
    pub fn from_paths(anon_db_path: Option<&str>, tor_list_path: Option<&str>) -> Self {
        let anon_reader = anon_db_path.and_then(|p| match maxminddb::Reader::open_readfile(p) {
            Ok(r) => {
                tracing::info!(db = "geoip_anonymous", "Loaded MaxMind Anonymous IP MMDB");
                Some(Arc::new(r))
            }
            Err(e) => {
                tracing::warn!(error = %e, "MaxMind Anonymous IP MMDB not loaded");
                None
            }
        });

        let tor_set = tor_list_path.and_then(|p| load_tor_list(Path::new(p)).ok());
        Self {
            anon_reader,
            tor_exits: Arc::new(RwLock::new(tor_set)),
        }
    }

    /// Hot-refresh the local Tor exit node set (called by periodic background updater).
    pub fn update_tor_exit_nodes(&self, ips: HashSet<IpAddr>) {
        if let Ok(mut guard) = self.tor_exits.write() {
            *guard = Some(ips);
        }
    }
}

fn load_tor_list(path: &Path) -> Result<HashSet<IpAddr>, std::io::Error> {
    let raw = std::fs::read_to_string(path)?;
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

        if let Ok(guard) = self.tor_exits.read() {
            if let Some(ref set) = *guard {
                tor_source_available = true;
                if set.contains(&ip) {
                    is_tor_exit = true;
                }
            }
        }

        if let Some(ref reader) = self.anon_reader {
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
