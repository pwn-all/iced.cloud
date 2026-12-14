-- iced.cloud PostgreSQL Schema v1.0
-- Principles:
-- 1. Destination URLs are envelope-encrypted at rest (never plaintext).
-- 2. Admin secrets, admin panel URL hash, and passwords are stored ONLY as cryptographic digests.
-- 3. Issued 7-char Base58 IDs are tracked minimally to prevent reassignment.
-- 4. Aggregated analytics & abuse deduplication contain zero raw IP addresses or visitor profiles.
-- 5. Zero file contents, file names, or directory structures are ever stored.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Registered user accounts (optional; anonymous users need no account)
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    handle TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- WebAuthn / Passkey credentials
CREATE TABLE IF NOT EXISTS passkey_credentials (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id BYTEA NOT NULL UNIQUE,
    passkey_json JSONB NOT NULL,
    label TEXT NOT NULL DEFAULT 'Passkey',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_passkey_credentials_user_id ON passkey_credentials(user_id);

-- Minimal non-reassignment registry for previously issued 7-char Base58 IDs.
-- Holds zero destination content, zero user references, zero analytics.
CREATE TABLE IF NOT EXISTS issued_ids (
    id VARCHAR(7) PRIMARY KEY,
    resource_type VARCHAR(16) NOT NULL CHECK (resource_type IN ('link', 'room')),
    issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Shortened links
CREATE TABLE IF NOT EXISTS links (
    id VARCHAR(7) PRIMARY KEY REFERENCES issued_ids(id),
    owner_user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    status VARCHAR(24) NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'paused', 'expired', 'blocked_malicious', 'deleted')),

    -- Envelope-encrypted destination URL (NULL once expired/deleted)
    destination_ciphertext BYTEA,
    destination_nonce BYTEA,
    wrapped_dek BYTEA,
    wrapped_dek_nonce BYTEA,
    kek_version SMALLINT NOT NULL DEFAULT 1,
    destination_scheme VARCHAR(8) NOT NULL DEFAULT 'https' CHECK (destination_scheme IN ('https', 'http')),

    -- Domain-separated HMAC-SHA-256 verifier for !ADMIN_SECRET (32 bytes)
    admin_verifier BYTEA NOT NULL,
    admin_key_version INTEGER NOT NULL DEFAULT 1,

    -- Access policies (strictly enforced server-side)
    geo_allow_countries TEXT[] NOT NULL DEFAULT '{}',
    geo_block_countries TEXT[] NOT NULL DEFAULT '{}',
    block_tor BOOLEAN NOT NULL DEFAULT FALSE,
    block_vpn BOOLEAN NOT NULL DEFAULT FALSE,
    allowed_os TEXT[] NOT NULL DEFAULT ARRAY['windows','macos','linux','android','ios','other'],
    allow_tracking_params BOOLEAN NOT NULL DEFAULT FALSE,
    allowed_attribution_keys TEXT[] NOT NULL DEFAULT ARRAY['source'],

    -- Expiration & open limits
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    max_expires_at TIMESTAMPTZ NOT NULL,
    max_opens BIGINT CHECK (max_opens IS NULL OR max_opens > 0),
    successful_opens BIGINT NOT NULL DEFAULT 0 CHECK (successful_opens >= 0),

    -- Reputation screening metadata
    reputation_verdict VARCHAR(16) NOT NULL DEFAULT 'safe'
        CHECK (reputation_verdict IN ('safe', 'suspicious', 'malicious', 'unknown')),
    reputation_checked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    -- Guarantee allowlist and denylist are mutually exclusive at DB level
    CONSTRAINT chk_geo_exclusive CHECK (
        NOT (cardinality(geo_allow_countries) > 0 AND cardinality(geo_block_countries) > 0)
    ),
    -- Guarantee expires_at never exceeds original max_expires_at
    CONSTRAINT chk_expires_within_max CHECK (expires_at <= max_expires_at)
);

CREATE INDEX IF NOT EXISTS idx_links_owner_user_id ON links(owner_user_id) WHERE owner_user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_links_expires_at ON links(expires_at) WHERE status = 'active';
CREATE INDEX IF NOT EXISTS idx_links_max_expires_at ON links(max_expires_at);
CREATE INDEX IF NOT EXISTS idx_links_reputation_checked ON links(reputation_checked_at) WHERE status = 'active';

-- Aggregated link analytics (retained strictly until links.max_expires_at, deleted on manual delete)
CREATE TABLE IF NOT EXISTS link_analytics_totals (
    link_id VARCHAR(7) PRIMARY KEY REFERENCES links(id) ON DELETE CASCADE,
    total_successful_opens BIGINT NOT NULL DEFAULT 0,
    allowed_requests BIGINT NOT NULL DEFAULT 0,
    blocked_requests BIGINT NOT NULL DEFAULT 0,
    rejected_bot_requests BIGINT NOT NULL DEFAULT 0,
    direct_traffic BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Time-bucketed (hourly UTC) aggregated open counts
CREATE TABLE IF NOT EXISTS link_analytics_timeseries (
    link_id VARCHAR(7) NOT NULL REFERENCES links(id) ON DELETE CASCADE,
    bucket_hour TIMESTAMPTZ NOT NULL,
    successful_opens BIGINT NOT NULL DEFAULT 0,
    blocked_requests BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (link_id, bucket_hour)
);

-- Minute-level aggregated analytics buckets for short-window traffic graphs
CREATE TABLE IF NOT EXISTS link_analytics_timeseries_minute (
    link_id VARCHAR(7) NOT NULL REFERENCES links(id) ON DELETE CASCADE,
    bucket_minute TIMESTAMPTZ NOT NULL,
    successful_opens BIGINT NOT NULL DEFAULT 0,
    blocked_requests BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (link_id, bucket_minute)
);

CREATE INDEX IF NOT EXISTS idx_link_analytics_minute_bucket
    ON link_analytics_timeseries_minute(link_id, bucket_minute DESC);

-- Categorical aggregated breakdown (country, os, browser, device, referrer, attribution)
CREATE TABLE IF NOT EXISTS link_analytics_dimensions (
    link_id VARCHAR(7) NOT NULL REFERENCES links(id) ON DELETE CASCADE,
    dimension VARCHAR(24) NOT NULL
        CHECK (dimension IN ('country', 'os', 'browser', 'device', 'referrer', 'attribution')),
    label VARCHAR(128) NOT NULL,
    count BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (link_id, dimension, label)
);

-- Persistent per-domain reputation cache (24h scan deduplication + 30-day inactivity purge).
-- Stores ONLY normalized domain/host metadata — never full URLs, paths, or query secrets.
CREATE TABLE IF NOT EXISTS domain_reputation_cache (
    host VARCHAR(255) PRIMARY KEY,
    registrable_domain VARCHAR(255) NOT NULL,
    verdict VARCHAR(16) NOT NULL,
    reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
    registered_at TIMESTAMPTZ,
    domain_age_days INTEGER,
    vt_malicious INTEGER,
    vt_suspicious INTEGER,
    gsb_flagged BOOLEAN NOT NULL DEFAULT FALSE,
    quad9_blocked BOOLEAN NOT NULL DEFAULT FALSE,
    cf_malware_blocked BOOLEAN NOT NULL DEFAULT FALSE,
    last_scanned_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_domain_reputation_last_scanned
    ON domain_reputation_cache (last_scanned_at);

-- Hidden admin panel singleton configuration (one-time /admin/setup -> /{hash}/admin).
-- Raw admin URL hash and password are NEVER stored in plaintext.
CREATE TABLE IF NOT EXISTS admin_panel_config (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    url_hash_digest BYTEA NOT NULL CHECK (octet_length(url_hash_digest) = 32),
    password_salt BYTEA NOT NULL CHECK (octet_length(password_salt) = 32),
    password_hash BYTEA NOT NULL CHECK (octet_length(password_hash) = 32),
    pbkdf2_iterations INTEGER NOT NULL CHECK (pbkdf2_iterations >= 100000),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Hardened abuse reports with strict length limits & anonymized reporter hash (never raw IPs)
CREATE TABLE IF NOT EXISTS abuse_reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    resource_id VARCHAR(7) NOT NULL CHECK (char_length(resource_id) = 7),
    resource_type VARCHAR(16) NOT NULL CHECK (resource_type IN ('link', 'room')),
    category VARCHAR(32) NOT NULL
        CHECK (category IN ('phishing', 'malware', 'scam', 'spam', 'illegal', 'other')),
    details TEXT NOT NULL DEFAULT '' CHECK (char_length(details) <= 500),
    status VARCHAR(24) NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'reviewing', 'actioned', 'dismissed')),
    moderator_notes TEXT NOT NULL DEFAULT '' CHECK (char_length(moderator_notes) <= 500),
    reporter_ip_hash TEXT NOT NULL DEFAULT '' CHECK (char_length(reporter_ip_hash) <= 64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_abuse_reports_resource ON abuse_reports(resource_id);
CREATE INDEX IF NOT EXISTS idx_abuse_reports_created ON abuse_reports(created_at);
CREATE INDEX IF NOT EXISTS idx_abuse_reports_status_created
    ON abuse_reports (status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_abuse_reports_category_created
    ON abuse_reports (category, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_abuse_resource_latest
    ON abuse_reports (resource_type, resource_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_abuse_open_resource
    ON abuse_reports (resource_type, resource_id, created_at DESC)
    WHERE status IN ('open', 'reviewing');
CREATE INDEX IF NOT EXISTS idx_abuse_closed_retention
    ON abuse_reports (updated_at, id)
    WHERE status IN ('actioned', 'dismissed');

-- Dynamic runtime security & link lifetime settings editable from the admin panel without server restart
CREATE TABLE IF NOT EXISTS runtime_security_settings (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    create_link_pow_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    create_link_pow_difficulty SMALLINT NOT NULL DEFAULT 16
        CHECK (create_link_pow_difficulty BETWEEN 8 AND 22),
    abuse_report_pow_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    abuse_report_pow_difficulty SMALLINT NOT NULL DEFAULT 18
        CHECK (abuse_report_pow_difficulty BETWEEN 8 AND 22),
    resolve_link_pow_difficulty SMALLINT NOT NULL DEFAULT 16
        CHECK (resolve_link_pow_difficulty BETWEEN 8 AND 22),
    anonymous_link_lifetime_days INTEGER NOT NULL DEFAULT 1
        CHECK (anonymous_link_lifetime_days BETWEEN 1 AND 3650),
    registered_link_lifetime_days INTEGER NOT NULL DEFAULT 31
        CHECK (registered_link_lifetime_days BETWEEN 1 AND 3650),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO runtime_security_settings (
    id,
    create_link_pow_enabled,
    create_link_pow_difficulty,
    abuse_report_pow_enabled,
    abuse_report_pow_difficulty,
    resolve_link_pow_difficulty,
    anonymous_link_lifetime_days,
    registered_link_lifetime_days
) VALUES (1, TRUE, 16, TRUE, 18, 16, 1, 31)
ON CONFLICT (id) DO NOTHING;
