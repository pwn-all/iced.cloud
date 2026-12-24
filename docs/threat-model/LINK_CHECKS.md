# Link checks

Every shortened link passes through a **5-layer defense pipeline** designed to stop phishing, malware droppers, and shortener-chaining immediately while preserving URL privacy:

```mermaid
flowchart LR
  A["URL Submission"] --> B["Layer 0<br/>Hard Validator &amp;<br/>1.1.1.3 / 94.140.14.15 DNS"]
  B --> C["Layer 1<br/>Local Heuristics<br/>(Brands, Redirects, Archives)"]
  C --> D["Layer 2<br/>Atomic Local Feeds<br/>(460k+ Domains &amp; URL Hashes)"]
  D --> E["Layer 3<br/>24h PostgreSQL Domain Cache<br/>VT v3 · GSB v4 · RDAP &lt;30d"]
  E --> F["Layer 4<br/>DNS-Pinned Redirect Guard<br/>(Create-Time, Non-Sensitive)"]
  F --> G["Envelope Encrypt<br/>&amp; Issue Short Link"]
```

- **Layer 0 — Hard Deterministic Rules & Protective DNS (`1.1.1.3` + `94.140.14.15`):**
  - Blocks non-HTTP(S) schemes, non-standard ports (only `80`/`443`), bare IP literals, nested URL shorteners (`bit.ly`, `tinyurl.com`, `t.co`, `clck.ru`, etc.), direct executable/installer/disk-image downloads (`.exe`, `.apk`, `.msi`, `.ps1`, `.iso`, `.dmg`, double extensions like `.pdf.exe`), embedded credentials, and mixed-script IDN homographs.
  - Resolves every domain live against **Cloudflare Family (`1.1.1.3`)** and **AdGuard Family (`94.140.14.15`)**: immediately rejects inactive/non-existent domains, private/loopback/metadata IPs, and domains blocked by protective DNS sinkholes. If neither they nor the system resolver answer, nothing is known about the destination: creating or opening a link then fails with `REPUTATION_CHECK_UNAVAILABLE` (503) and works again after the outage.
- **Layer 1 — Local Heuristic Risk Scoring:** Zero-network scoring for brand impersonation / Unicode confusables / Damerau-Levenshtein typosquatting, open-redirect query payloads (`javascript:` / external hosts), risky TLDs, disguised double-extension archives, and raw-host abuse.
- **Layer 2 — Atomic Local Threat Feeds (`ArcSwap`):** Lock-free in-memory snapshots (URLhaus, Phishing.Database, Phishing Army, malware-filter) reloaded every 60s without downtime. Shared multi-tenant hosts (`docs.google.com`, `github.com`, `dropbox.com`, etc.) are matched strictly by exact canonical URL hash so one bad link never blocks an entire platform. A customer's own subdomain, such as `name.pages.dev`, counts as a domain of its own.
- **Layer 3 — Domain-Only External Scanning & 24h/30d PostgreSQL Cache:**
  - External checks scan **only the domain** — never full URL paths, query strings, or secret tokens (`GET /api/v3/domains/{host}` on VirusTotal, root domain on Google Safe Browsing v4).
  - **Domain Age `< 30 days`**: checks registration date via VirusTotal `creation_date` with automatic RDAP fallback; newly registered domains are blocked for anonymous users (and hard-blocked for everyone when combined with any second risk signal).
  - **24-hour deduplication & 30-day auto-purge**: results are stored in `domain_reputation_cache` so the same domain is never re-scanned more than once per 24 hours, and unused rows older than 30 days are automatically purged. A scan in which a source did not answer is repeated after 10 minutes; what that source found earlier counts until it answers again. Requests for a domain that is being scanned wait for that result, and scan it themselves if the scan was broken off. Findings about one URL are not stored for its whole domain. Fresh local feeds always override cached `Safe` verdicts.
- **Layer 4 — Create-Time DNS-Pinned Redirect Guard:** Unrolls up to 5 hops on non-sensitive URLs with per-hop SSRF re-validation, `SocketAddr` DNS pinning (anti-DNS-rebinding), and `Content-Type`/`Content-Disposition` executable inspection. The page at the end is scanned like the destination itself, including protective DNS. A redirect back to an earlier page usually waits for a cookie, which the guard does not send: the probe ends there, and every page of the loop is scanned.
- **Layer 5 — Resolve-Time Recheck, Dynamic PoW & Admin Moderation Console:** On every visit (`/api/v1/links/resolve`), the destination is peek-decrypted and re-checked against fresh local feeds and protective DNS **before** consuming one-time opens. A finding refuses that visit, not the link for good: the link opens again once the destination is no longer listed. Link creation, abuse reporting, and link opening are protected by dynamic Proof-of-Work configurable live (without restarting the server) from the hidden, password-protected moderation console (initialized once at `/admin/setup` → `/{hash}/admin`), where abuse reports are existence-checked, hard-sanitized, deduplicated, and grouped per URL/room.

## Tracking parameters

Known click IDs and campaign parameters (`fbclid`, `gclid`, `utm_source`, `mc_eid` …) are removed from the destination before the link is stored. The list in `crates/links/src/tracking_sanitizer.rs` contains exact names only. Names that mean tracking on one service, such as `feature` and `pp` on YouTube, are removed only there. A parameter that can decide which page opens, such as `ad_id`, stays. The answer lists what was removed, and signed-in users can keep everything. If a removal would break a signed URL, the link is refused with `TRACKING_POLICY_CONFLICT`.
