# ADR-005: Fail-Closed IP Intelligence & Privacy-Preserving URL Reputation

- **Status:** Accepted
- **Date:** 2026-12-12

## Context
Link policies include GeoIP allow/deny lists, independent Tor and VPN blocking, and malicious URL detection. External APIs or local databases can be temporarily unavailable, and sending private URLs containing signed tokens to third-party scanners risks leaking user secrets.

## Decision
1. **GeoIP & Tor/VPN:** Use local MaxMind MMDB (`GeoLite2-Country` / `GeoIP2-Anonymous-IP`) plus periodically refreshed official Tor exit node lists behind abstract provider traits. Distinguishing `Tor`, `Vpn`, `Hosting`, `PublicProxy`, `ResidentialProxy`, and `Unknown` prevents treating generic hosting IPs as VPNs. If a link enables Geo/Tor/VPN policy and the required data source is unavailable or the country cannot be resolved, **fail closed** (return `GEO_BLOCKED` or temporary verification error — never silently bypass).
2. **Multi-Layer URL Reputation Engine:** Layered defense combining:
   - **Layer 0 (Deterministic Hard Rules):** HTTP(S) only, ports 80/443 only, no embedded credentials, no bare IP literals, no nested third-party shorteners, no direct executable/installer/script/disk-image extensions (`.exe`, `.apk`, `.msi`, `.ps1`, `.iso`, etc.), no mixed-script IDN homographs, and public DNS verification.
   - **Layer 1 (Local Heuristic Risk Scoring):** Zero-network capped-category scoring for brand impersonation / confusables / Damerau-Levenshtein typosquatting, open-redirect query parameters, risky TLDs, disguised double-extension archives, raw file host abuse, and excessive subdomain/hyphen patterns.
   - **Layer 2 (Atomic Local Threat Feeds):** Lock-free `ArcSwap` in-memory snapshot loaded read-only from `/var/lib/iced/reputation` (updated out-of-band by `iced-reputation-feeds.timer`), with shared-hosting protection (exact URL hash only on `docs.google.com`, `github.com`, `dropbox.com`, etc.). Local layers always execute BEFORE remote cache so newly added blocks take effect immediately.
   - **Layer 3 (Optional External APIs):** Parallel bounded-timeout lookups against Google Web Risk, VirusTotal v3 (with shared Valkey quota enforcement and domain-only fallback for sensitive URLs), URLhaus, and PhishTank, cached via HMAC-keyed Valkey entries.
3. **Sensitive URL Protection:** Detect URLs containing likely private credentials/tokens (`token`, `sig`, `signature`, `key`, `secret`, `auth`, `jwt`, `invite`, `X-Amz-Signature`, JWT path segments, high-entropy secret path tokens, sensitive fragments). Only local checks (and optional non-unique domain-only fallback) run automatically; full-URL third-party scanning and active redirect probing are skipped unless the user explicitly consents.
4. **SSRF & DNS-Rebinding Protection:** No active HTTP probing ever happens on `resolve_link`. On `create_link` (non-sensitive URLs only), optional redirect unrolling (`crates/links/src/redirect_guard.rs`) uses `redirect::Policy::none()`, re-validates every hop, and pins the verified public `SocketAddr` via DNS pinning to prevent DNS rebinding and SSRF.
5. **Resolve-Time Defense & Abuse Reports:** `resolve_link` peek-decrypts and re-runs local validation, DNS check, and local threat feeds BEFORE `atomic_consume_open` so newly malicious links are refused without burning one-time opens. The refusal lasts as long as the finding: DNS answers and feed entries can be wrong for a while. Abuse reports are deduplicated per anonymized IP hash and never block a link by themselves, because reports are easy to forge; a moderator decides.

## Consequences
- Zero visitor IP leakage to third-party APIs during link resolution.
- Explicit operational dependency on keeping MaxMind MMDB and Tor exit lists refreshed; documented false-positive/false-negative caveats.
