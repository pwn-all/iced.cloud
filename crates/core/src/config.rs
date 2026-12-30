use iced_common::SecretString;
use ipnet::IpNet;
use std::env;
use std::net::SocketAddr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing required environment variable: {0}")]
    MissingEnv(&'static str),
    #[error("invalid environment variable {0}: {1}")]
    InvalidEnv(&'static str, String),
}

#[derive(Clone)]
pub struct AppConfig {
    pub bind_addr: SocketAddr,
    pub public_base_url: String,
    pub allowed_origins: Vec<String>,
    pub database_url: SecretString,
    pub valkey_url: Option<SecretString>,
    /// 32-byte Master Key Encryption Key (KEK) for destination URL envelope encryption.
    pub master_kek: [u8; 32],
    pub kek_version: i16,
    /// 32-byte HMAC pepper for administrative capability verifiers.
    pub admin_verifier_pepper: [u8; 32],
    /// 32-byte HMAC pepper for IP rate-limit anonymization.
    pub rate_limit_pepper: [u8; 32],
    /// 32-byte HMAC key for signing PoW & session tokens.
    pub token_signing_key: [u8; 32],
    /// Trusted reverse proxy CIDRs allowed to supply X-Forwarded-For / X-Real-IP.
    pub trusted_proxies: Vec<IpNet>,
    /// GeoIP MaxMind Country MMDB path.
    pub geoip_country_db_path: Option<String>,
    /// GeoIP MaxMind Anonymous IP MMDB path.
    pub geoip_anonymous_db_path: Option<String>,
    /// Local Tor exit node list file path.
    pub tor_exit_list_path: Option<String>,
    /// Optional external URL/domain reputation API keys & local feed settings.
    pub reputation_feed_dir: Option<String>,
    pub google_safe_browsing_api_key: Option<SecretString>,
    pub google_webrisk_api_key: Option<SecretString>,
    pub urlhaus_auth_key: Option<SecretString>,
    pub phishtank_api_key: Option<SecretString>,
    pub virustotal_api_key: Option<SecretString>,
    /// Minimum domain registration age in days before flagging as newly registered (default 30).
    pub domain_min_age_days: i64,
    /// Per-domain PostgreSQL scan cache TTL in hours (default 24 — do not re-scan same domain within 24h).
    pub domain_cache_ttl_hours: i64,
    /// Retention period in days for per-domain cache rows before cleanup deletes them (default 30).
    pub domain_cache_retention_days: i64,
    /// Enable RDAP fallback when VirusTotal doesn't return domain creation_date (default true in prod).
    pub rdap_enabled: bool,
    /// Shared VirusTotal API rate limits (per minute & per day).
    pub virustotal_rate_per_min: u64,
    pub virustotal_rate_per_day: u64,
    /// Enable safe SSRF-protected redirect unrolling on link creation (default true in production).
    pub redirect_unroll_enabled: bool,
    /// Maximum redirect hops to follow during link creation check (default 5).
    pub redirect_unroll_max_hops: usize,
    /// Base Mini PoW difficulty in leading zero bits (14..=22, adaptive).
    pub pow_base_difficulty: u8,
    /// Configurable STUN servers for Direct P2P mode.
    pub stun_servers: Vec<String>,
    /// Comma-separated TURN URLs. The web app requests hosted fallback by default.
    pub turn_server_url: Option<String>,
    /// Shared secret for ephemeral coturn REST API HMAC-SHA1 TURN credentials.
    pub turn_shared_secret: Option<SecretString>,
    /// Default max file sharing room lifetime in seconds (24h = 86400).
    pub max_room_lifetime_secs: u64,
    /// Reconnect timeout for host-less room cleanup in seconds.
    pub room_host_reconnect_timeout_secs: u64,
    /// Limit per minute for all clients together, once for new rooms and once for joining receivers
    /// (default 12,000 = 200 per second; the limits per client are far lower).
    pub room_admit_global_per_min: u64,
    pub relay_max_pairs: usize,
    /// PostgreSQL connection pool size per `iced-api` replica (default 40).
    pub pg_max_connections: u32,
    /// WebAuthn RP ID (e.g. "iced.cloud" or "localhost").
    pub webauthn_rp_id: String,
    /// WebAuthn RP Origin (e.g. "https://iced.cloud" or "http://localhost:5173").
    pub webauthn_rp_origin: String,
    /// Enforce Secure flag on cookies (true in production HTTPS).
    pub cookie_secure: bool,
    /// Unique cluster replica identifier (defaults to `ICED_NODE_ID` or random `node-<id>`).
    pub node_id: String,
    /// Enable Prometheus `/metrics` endpoint (default true; zero PII/room_id/URL labels).
    pub metrics_enabled: bool,
    /// Optional Bearer token required for `/metrics` (if unset in production, restricted to loopback/private CIDRs).
    pub metrics_bearer_token: Option<SecretString>,
    /// Deployment bootstrap secret required for one-time `/admin/setup` in production (`ICED_ADMIN_SETUP_TOKEN`).
    pub admin_setup_token: Option<SecretString>,
    /// Strict production mode (disallows missing required reputation/geo providers silently).
    pub production_mode: bool,
    /// Toggle new Passkey account registration (ICED_REGISTRATION_ENABLED, default false while disabled).
    pub registration_enabled: bool,
}

impl AppConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let production_mode = env::var("ICED_ENV")
            .map(|v| v.eq_ignore_ascii_case("production"))
            .unwrap_or(false);

        let bind_addr: SocketAddr = env::var("ICED_BIND_ADDR")
            .unwrap_or_else(|_| "0.0.0.0:8080".to_string())
            .parse()
            .map_err(|e| ConfigError::InvalidEnv("ICED_BIND_ADDR", format!("{e}")))?;

        let public_base_url = env::var("ICED_PUBLIC_BASE_URL")
            .unwrap_or_else(|_| "https://iced.cloud".to_string())
            .trim_end_matches('/')
            .to_string();

        let allowed_origins: Vec<String> = env::var("ICED_ALLOWED_ORIGINS")
            .unwrap_or_else(|_| public_base_url.clone())
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let database_url = SecretString::new(
            env::var("DATABASE_URL").map_err(|_| ConfigError::MissingEnv("DATABASE_URL"))?,
        );

        let valkey_url = env::var("VALKEY_URL")
            .ok()
            .filter(|s| !s.is_empty())
            .map(SecretString::new);

        let master_kek = parse_hex_32("ICED_MASTER_KEK_HEX", !production_mode)?;
        let admin_verifier_pepper =
            parse_hex_32("ICED_ADMIN_VERIFIER_PEPPER_HEX", !production_mode)?;
        let rate_limit_pepper = parse_hex_32("ICED_RATE_LIMIT_PEPPER_HEX", !production_mode)?;
        let token_signing_key = parse_hex_32("ICED_TOKEN_SIGNING_KEY_HEX", !production_mode)?;

        let kek_version = env::var("ICED_KEK_VERSION")
            .unwrap_or_else(|_| "1".to_string())
            .parse::<i16>()
            .map_err(|e| ConfigError::InvalidEnv("ICED_KEK_VERSION", format!("{e}")))?;

        let trusted_proxies = env::var("ICED_TRUSTED_PROXIES")
            .unwrap_or_else(|_| "127.0.0.1/32,::1/128".to_string())
            .split(',')
            .filter(|s| !s.trim().is_empty())
            .map(|s| {
                s.trim()
                    .parse::<IpNet>()
                    .map_err(|e| ConfigError::InvalidEnv("ICED_TRUSTED_PROXIES", format!("{e}")))
            })
            .collect::<Result<Vec<_>, _>>()?;

        let pow_base_difficulty = env::var("ICED_POW_DIFFICULTY")
            .unwrap_or_else(|_| "16".to_string())
            .parse::<u8>()
            .map_err(|e| ConfigError::InvalidEnv("ICED_POW_DIFFICULTY", format!("{e}")))?
            .clamp(8, 24);

        let stun_servers: Vec<String> = env::var("ICED_STUN_SERVERS")
            .unwrap_or_else(|_| {
                "stun:stun.iced.cloud:3478,stun:stun.l.google.com:19302".to_string()
            })
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let webauthn_rp_origin =
            env::var("ICED_WEBAUTHN_RP_ORIGIN").unwrap_or_else(|_| public_base_url.clone());
        let webauthn_rp_id = env::var("ICED_WEBAUTHN_RP_ID").unwrap_or_else(|_| {
            extract_origin_hostname(&webauthn_rp_origin)
                .filter(|host| host.parse::<std::net::IpAddr>().is_err())
                .unwrap_or_else(|| {
                    if production_mode {
                        "iced.cloud".to_string()
                    } else {
                        "localhost".to_string()
                    }
                })
        });

        let cookie_secure = env::var("ICED_COOKIE_SECURE")
            .map(|v| v != "false" && v != "0")
            .unwrap_or(production_mode);

        let node_id = env::var("ICED_NODE_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("node-{}", &iced_common::generate_token()[..12]));
        if node_id.len() > 128
            || !node_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
        {
            return Err(ConfigError::InvalidEnv(
                "ICED_NODE_ID",
                "must be 1..=128 ASCII characters from [A-Za-z0-9_.:-]".to_string(),
            ));
        }

        let metrics_enabled = env::var("ICED_METRICS_ENABLED")
            .map(|v| v != "false" && v != "0")
            .unwrap_or(true);

        let metrics_bearer_token = env::var("ICED_METRICS_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(SecretString::new);

        let admin_setup_token = env::var("ICED_ADMIN_SETUP_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(SecretString::new);

        let registration_enabled = env::var("ICED_REGISTRATION_ENABLED")
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(false);

        let config = Self {
            bind_addr,
            public_base_url,
            allowed_origins,
            database_url,
            valkey_url,
            master_kek,
            kek_version,
            admin_verifier_pepper,
            rate_limit_pepper,
            token_signing_key,
            trusted_proxies,
            geoip_country_db_path: env::var("ICED_GEOIP_COUNTRY_DB")
                .ok()
                .filter(|s| !s.is_empty()),
            geoip_anonymous_db_path: env::var("ICED_GEOIP_ANONYMOUS_DB")
                .ok()
                .filter(|s| !s.is_empty()),
            tor_exit_list_path: env::var("ICED_TOR_EXIT_LIST_PATH")
                .ok()
                .filter(|s| !s.is_empty()),
            reputation_feed_dir: env::var("ICED_REPUTATION_FEED_DIR")
                .ok()
                .filter(|s| !s.is_empty()),
            google_safe_browsing_api_key: env::var("ICED_GOOGLE_SAFE_BROWSING_KEY")
                .ok()
                .filter(|s| !s.is_empty())
                .map(SecretString::new),
            google_webrisk_api_key: env::var("ICED_GOOGLE_WEBRISK_KEY")
                .ok()
                .filter(|s| !s.is_empty())
                .map(SecretString::new),
            urlhaus_auth_key: env::var("ICED_URLHAUS_KEY")
                .ok()
                .filter(|s| !s.is_empty())
                .map(SecretString::new),
            phishtank_api_key: env::var("ICED_PHISHTANK_KEY")
                .ok()
                .filter(|s| !s.is_empty())
                .map(SecretString::new),
            virustotal_api_key: env::var("ICED_VIRUSTOTAL_API_KEY")
                .ok()
                .filter(|s| !s.is_empty())
                .map(SecretString::new),
            domain_min_age_days: env::var("ICED_DOMAIN_MIN_AGE_DAYS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(30)
                .clamp(1, 365),
            domain_cache_ttl_hours: env::var("ICED_DOMAIN_CACHE_TTL_HOURS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(24)
                .clamp(1, 168),
            domain_cache_retention_days: env::var("ICED_DOMAIN_CACHE_RETENTION_DAYS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(30)
                .clamp(1, 365),
            rdap_enabled: env::var("ICED_RDAP_ENABLED")
                .map(|v| v != "false" && v != "0")
                .unwrap_or(production_mode),
            virustotal_rate_per_min: env::var("ICED_VT_RATE_PER_MIN")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(4)
                .max(1),
            virustotal_rate_per_day: env::var("ICED_VT_RATE_PER_DAY")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(500)
                .max(1),
            redirect_unroll_enabled: env::var("ICED_REDIRECT_UNROLL_ENABLED")
                .map(|v| v != "false" && v != "0")
                .unwrap_or(production_mode),
            redirect_unroll_max_hops: env::var("ICED_REDIRECT_UNROLL_MAX_HOPS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(5)
                .clamp(1, 10),
            pow_base_difficulty,
            stun_servers,
            turn_server_url: env::var("ICED_TURN_SERVER_URL")
                .ok()
                .filter(|s| !s.is_empty()),
            turn_shared_secret: env::var("ICED_TURN_SHARED_SECRET")
                .ok()
                .filter(|s| !s.is_empty())
                .map(SecretString::new),
            max_room_lifetime_secs: env::var("ICED_MAX_ROOM_LIFETIME_SECS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(86_400)
                // Rooms live at least five minutes; the year keeps date arithmetic in range
                .clamp(300, 31_536_000),
            room_host_reconnect_timeout_secs: env::var("ICED_ROOM_HOST_RECONNECT_SECS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(120)
                .min(31_536_000),
            room_admit_global_per_min: env::var("ICED_ROOM_ADMIT_GLOBAL_PER_MIN")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(12_000)
                .clamp(60, 600_000),
            relay_max_pairs: env::var("ICED_RELAY_MAX_PAIRS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(512)
                // Leave descriptors for 50,000 signaling sockets and HTTP under a 65,536 limit.
                .clamp(1, 4096),
            pg_max_connections: env::var("ICED_PG_MAX_CONNECTIONS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(40)
                .clamp(4, 200),
            webauthn_rp_id,
            webauthn_rp_origin,
            cookie_secure,
            node_id,
            metrics_enabled,
            metrics_bearer_token,
            admin_setup_token,
            production_mode,
            registration_enabled,
        };
        if production_mode && config.turn_server_url.is_some() {
            config.turn_server()?;
        }
        Ok(config)
    }

    pub fn turn_server(&self) -> Result<(Vec<String>, &SecretString), ConfigError> {
        let raw = self
            .turn_server_url
            .as_deref()
            .ok_or(ConfigError::MissingEnv("ICED_TURN_SERVER_URL"))?;
        let mut urls = Vec::new();
        for url in raw.split(',').map(str::trim) {
            if !valid_turn_url(url) {
                return Err(ConfigError::InvalidEnv(
                    "ICED_TURN_SERVER_URL",
                    "expected turn: or turns: with host, optional port and optional ?transport=udp or ?transport=tcp".into(),
                ));
            }
            urls.push(url.to_owned());
        }
        let secret = self
            .turn_shared_secret
            .as_ref()
            .filter(|secret| secret.len() >= 16)
            .ok_or_else(|| {
                ConfigError::InvalidEnv(
                    "ICED_TURN_SHARED_SECRET",
                    "must be at least 16 bytes when ICED_TURN_SERVER_URL is set".into(),
                )
            })?;
        Ok((urls, secret))
    }

    /// Construct a deterministic test configuration (never used in production).
    pub fn for_testing() -> Self {
        Self {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            public_base_url: "https://iced.cloud".to_string(),
            allowed_origins: vec![
                "https://iced.cloud".to_string(),
                "http://localhost:5173".to_string(),
            ],
            database_url: SecretString::new("postgres://iced:iced@localhost:5432/iced_test"),
            valkey_url: None,
            master_kek: [0x11; 32],
            kek_version: 1,
            admin_verifier_pepper: [0x22; 32],
            rate_limit_pepper: [0x33; 32],
            token_signing_key: [0x44; 32],
            trusted_proxies: vec!["127.0.0.1/32".parse().unwrap(), "::1/128".parse().unwrap()],
            geoip_country_db_path: None,
            geoip_anonymous_db_path: None,
            tor_exit_list_path: None,
            reputation_feed_dir: None,
            google_safe_browsing_api_key: None,
            google_webrisk_api_key: None,
            urlhaus_auth_key: None,
            phishtank_api_key: None,
            virustotal_api_key: None,
            domain_min_age_days: 30,
            domain_cache_ttl_hours: 24,
            domain_cache_retention_days: 30,
            rdap_enabled: false,
            virustotal_rate_per_min: 4,
            virustotal_rate_per_day: 500,
            redirect_unroll_enabled: false,
            redirect_unroll_max_hops: 5,
            pow_base_difficulty: 8,
            stun_servers: vec!["stun:stun.iced.cloud:3478".to_string()],
            turn_server_url: None,
            turn_shared_secret: None,
            max_room_lifetime_secs: 86_400,
            room_host_reconnect_timeout_secs: 120,
            room_admit_global_per_min: 12_000,
            relay_max_pairs: 512,
            pg_max_connections: 20,
            webauthn_rp_id: "localhost".to_string(),
            webauthn_rp_origin: "http://localhost:5173".to_string(),
            cookie_secure: false,
            node_id: format!("test-node-{}", &iced_common::generate_token()[..8]),
            metrics_enabled: true,
            metrics_bearer_token: None,
            admin_setup_token: None,
            production_mode: false,
            registration_enabled: true,
        }
    }
}

impl std::fmt::Debug for AppConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppConfig")
            .field("bind_addr", &self.bind_addr)
            .field("public_base_url", &self.public_base_url)
            .field("allowed_origins", &self.allowed_origins)
            .field("master_kek", &"[REDACTED]")
            .field("kek_version", &self.kek_version)
            .field("admin_verifier_pepper", &"[REDACTED]")
            .field("rate_limit_pepper", &"[REDACTED]")
            .field("token_signing_key", &"[REDACTED]")
            .field(
                "admin_setup_token",
                &self.admin_setup_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("production_mode", &self.production_mode)
            .field("registration_enabled", &self.registration_enabled)
            .finish()
    }
}

fn parse_hex_32(name: &'static str, allow_dev_default: bool) -> Result<[u8; 32], ConfigError> {
    match env::var(name) {
        Ok(val) if !val.trim().is_empty() => {
            let bytes = hex::decode(val.trim())
                .map_err(|e| ConfigError::InvalidEnv(name, format!("invalid hex: {e}")))?;
            if bytes.len() != 32 {
                return Err(ConfigError::InvalidEnv(
                    name,
                    format!(
                        "expected 32 bytes (64 hex chars), got {} bytes",
                        bytes.len()
                    ),
                ));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            if !allow_dev_default && arr.iter().all(|&b| b == 0) {
                return Err(ConfigError::InvalidEnv(
                    name,
                    "all-zero cryptographic key is forbidden in production mode; generate with `openssl rand -hex 32`".into(),
                ));
            }
            Ok(arr)
        }
        _ if allow_dev_default => {
            // Deterministic dev-only fallback derived from env name; forbidden in production_mode.
            let mut arr = [0u8; 32];
            for (i, b) in name.bytes().enumerate() {
                arr[i % 32] ^= b.wrapping_mul(31);
            }
            Ok(arr)
        }
        _ => Err(ConfigError::MissingEnv(name)),
    }
}

fn extract_origin_hostname(origin: &str) -> Option<String> {
    let rest = origin
        .trim()
        .strip_prefix("https://")
        .or_else(|| origin.trim().strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = if authority.starts_with('[') {
        authority.strip_prefix('[')?.split(']').next()?
    } else {
        authority.split(':').next()?
    };
    let host = host.trim();
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

fn valid_turn_url(url: &str) -> bool {
    let Some(("turn" | "turns", rest)) = url.split_once(':') else {
        return false;
    };
    let address = match rest.split_once('?') {
        Some((addr, query)) => {
            let Some(transport) = query.strip_prefix("transport=") else {
                return false;
            };
            if !transport.eq_ignore_ascii_case("udp") && !transport.eq_ignore_ascii_case("tcp") {
                return false;
            }
            addr
        }
        None => rest,
    };
    let host = match address.rsplit_once(':') {
        Some((host, port)) if !address.ends_with(']') => {
            if !port.bytes().all(|b| b.is_ascii_digit())
                || port.parse::<std::num::NonZeroU16>().is_err()
            {
                return false;
            }
            host
        }
        _ => address,
    };
    if let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return ip.parse::<std::net::Ipv6Addr>().is_ok();
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turn_checks_every_uri_before_advertising_it() {
        let mut config = AppConfig::for_testing();
        config.turn_shared_secret = Some(SecretString::new("0123456789abcdef"));
        let valid = "turn:turn_server.example, turns:[2001:db8::1]:5349?transport=TCP,turn:127.0.0.1:3478?transport=udp";
        config.turn_server_url = Some(valid.into());
        assert_eq!(config.turn_server().unwrap().0.len(), 3);
        for bad in [
            "relay.example:3478?transport=tls",
            "",
            ":3478",
            "//relay",
            "user@relay",
            "relay/path",
            "relay#bad",
            "bad host",
            "relay..example",
            "-relay",
            "[bad]",
            "2001:db8::1",
            "[::1]extra",
            "relay:",
            "relay:0",
            "relay:+1",
            "relay:65536",
            "relay?tcp",
            "relay?transport=tcp&x",
            "relay?transport=udp?transport=tcp",
        ] {
            config.turn_server_url = Some(format!("{valid},turn:{bad}"));
            assert!(config.turn_server().is_err(), "{bad}");
        }
    }

    #[test]
    fn room_lifetimes_stay_within_what_rooms_can_use() {
        // The only test of this crate that touches the environment
        env::set_var("DATABASE_URL", "postgres://localhost/unused");
        for (configured, effective) in [
            ("120", 300),
            ("300", 300),
            ("604800", 604_800),
            ("18446744073709551615", 31_536_000),
        ] {
            env::set_var("ICED_MAX_ROOM_LIFETIME_SECS", configured);
            env::set_var("ICED_ROOM_HOST_RECONNECT_SECS", configured);
            let config = AppConfig::from_env().unwrap();
            assert_eq!(config.max_room_lifetime_secs, effective);
            assert!(config.room_host_reconnect_timeout_secs <= 31_536_000);
        }
    }
}
