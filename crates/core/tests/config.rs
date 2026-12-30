use iced_core::{config::ConfigError, AppConfig};
use std::env;

// Keep all environment mutations in one test in a dedicated executable.
#[test]
fn production_startup_checks_keys_and_limits_without_logging_secrets() {
    for (key, _) in env::vars_os() {
        if key.to_string_lossy().starts_with("ICED_") {
            env::remove_var(key);
        }
    }
    env::remove_var("DATABASE_URL");
    assert!(matches!(
        AppConfig::from_env(),
        Err(ConfigError::MissingEnv("DATABASE_URL"))
    ));
    env::set_var("DATABASE_URL", "postgres://private-db");
    env::set_var("ICED_ENV", "Production");
    for (i, name) in [
        "ICED_MASTER_KEK_HEX",
        "ICED_ADMIN_VERIFIER_PEPPER_HEX",
        "ICED_RATE_LIMIT_PEPPER_HEX",
        "ICED_TOKEN_SIGNING_KEY_HEX",
    ]
    .iter()
    .enumerate()
    {
        assert!(matches!(AppConfig::from_env(), Err(ConfigError::MissingEnv(key)) if key == *name));
        for (invalid, reason) in [
            ("zz".into(), "invalid hex"),
            ("ab".repeat(31), "expected 32 bytes"),
            ("00".repeat(32), "all-zero"),
        ] {
            env::set_var(name, invalid);
            assert!(
                matches!(AppConfig::from_env(), Err(ConfigError::InvalidEnv(key, msg)) if key == *name && msg.contains(reason))
            );
        }
        env::set_var(name, format!("a{i}").repeat(32));
    }
    for (name, value) in [
        ("ICED_TRUSTED_PROXIES", "127.0.0.1/32,::1/129"),
        ("ICED_BIND_ADDR", "invalid"),
        ("ICED_NODE_ID", "bad node"),
        ("ICED_NODE_ID", &"a".repeat(129)),
        ("ICED_KEK_VERSION", "32768"),
        ("ICED_POW_DIFFICULTY", "-1"),
        ("ICED_TURN_SERVER_URL", "https://example.org"),
    ] {
        env::set_var(name, value);
        assert!(
            matches!(AppConfig::from_env(), Err(ConfigError::InvalidEnv(key, _)) if key == name)
        );
        env::remove_var(name);
    }
    env::set_var("ICED_TURN_SERVER_URL", "turn:relay.example.org");
    env::set_var("ICED_TURN_SHARED_SECRET", "too-short");
    assert!(matches!(
        AppConfig::from_env(),
        Err(ConfigError::InvalidEnv("ICED_TURN_SHARED_SECRET", _))
    ));
    env::set_var("ICED_TURN_SHARED_SECRET", "private-turn-secret");
    env::set_var("ICED_ADMIN_SETUP_TOKEN", "  private-setup  ");
    env::set_var("ICED_PUBLIC_BASE_URL", "https://App.Example.org:8443/");
    env::set_var("ICED_RELAY_MAX_PAIRS", "4097");
    env::set_var("ICED_PG_MAX_CONNECTIONS", "0");
    env::set_var("ICED_ROOM_ADMIT_GLOBAL_PER_MIN", "1");
    let cfg = AppConfig::from_env().unwrap();
    assert!(
        cfg.production_mode && cfg.cookie_secure && cfg.rdap_enabled && cfg.redirect_unroll_enabled
    );
    assert!(!cfg.registration_enabled);
    assert_eq!(cfg.allowed_origins, ["https://App.Example.org:8443"]);
    assert_eq!(cfg.webauthn_rp_id, "app.example.org");
    assert_eq!(
        cfg.admin_setup_token.as_ref().unwrap().expose(),
        "private-setup"
    );
    assert_eq!(cfg.relay_max_pairs, 4096);
    assert_eq!(cfg.pg_max_connections, 4);
    assert_eq!(cfg.room_admit_global_per_min, 60);
    let log = format!("{cfg:?}");
    assert!(log.contains("App.Example.org"));
    assert!(!log.contains("private-"));
    for (i, key) in [
        cfg.master_kek,
        cfg.admin_verifier_pepper,
        cfg.rate_limit_pepper,
        cfg.token_signing_key,
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(*key, [0xa0 + i as u8; 32]);
        assert!(!log.contains(&format!("{key:?}")));
        assert!(!log.contains(&hex::encode(key)));
    }
}
