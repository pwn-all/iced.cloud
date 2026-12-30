use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

/// Protective DNS resolvers used for both domain liveness and threat/content blocking:
/// - `1.1.1.3`      : Cloudflare for Families (blocks malware + adult/phishing via `0.0.0.0` / `::`)
/// - `94.140.14.15` : AdGuard DNS Family Protection (blocks malware/phishing/adult via `0.0.0.0`/`::`, AdGuard sinkhole IPs, or NXDOMAIN)
pub const CLOUDFLARE_FAMILY_DNS: &str = "1.1.1.3:53";
pub const ADGUARD_FAMILY_DNS: &str = "94.140.14.15:53";

const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;

const RCODE_NOERROR: u8 = 0;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_NXDOMAIN: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsLivenessOutcome {
    /// Domain is active, passed both protective DNS resolvers, and resolves to public IP address(es).
    Active {
        public_ips: Vec<IpAddr>,
        cf_malware_blocked: bool,
        adguard_blocked: bool,
    },
    /// Domain was actively blocked by `1.1.1.3` (Cloudflare Family) and/or `94.140.14.15` (AdGuard Family).
    ProtectiveDnsBlocked {
        providers: Vec<&'static str>,
        cf_malware_blocked: bool,
        adguard_blocked: bool,
    },
    /// Domain does not exist (NXDOMAIN) or has no active A/AAAA IP records across `1.1.1.3` and `94.140.14.15`.
    Inactive { reason: String },
    /// Domain resolved to a private, loopback, link-local, CGNAT, or restricted IP address.
    PrivateIpBlocked,
    /// Temporary DNS failure (SERVFAIL / timeout) across both resolvers; retryable.
    TemporaryFailure { reason: String },
}

#[derive(Debug, Clone)]
struct ResolverAnswer {
    rcode: u8,
    ips: Vec<IpAddr>,
}

/// Detect Cloudflare `1.1.1.3` block response (`0.0.0.0` or `::`).
fn is_cloudflare_block(ans: &ResolverAnswer) -> bool {
    ans.rcode == RCODE_NOERROR
        && !ans.ips.is_empty()
        && ans.ips.iter().all(|ip| ip.is_unspecified())
}

/// Detect AdGuard Family `94.140.14.15` block response (`0.0.0.0`, `::`, or AdGuard blockpage sinkhole IPs).
fn is_adguard_block_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_unspecified()
                || matches!(
                    v4.octets(),
                    [94, 140, 14, 33] | [94, 140, 14, 35] | [94, 140, 15, 33] | [94, 140, 15, 35]
                )
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                return true;
            }
            let s = v6.segments();
            s[0] == 0x2a10 && s[1] == 0x50c0 && (s[6] == 0xbad1 || s[6] == 0xbad2)
        }
    }
}

fn is_adguard_block(ans: &ResolverAnswer) -> bool {
    ans.rcode == RCODE_NOERROR
        && !ans.ips.is_empty()
        && ans.ips.iter().all(|&ip| is_adguard_block_ip(ip))
}

/// Check domain liveness and protective DNS blocking directly against:
/// - Cloudflare Family (`1.1.1.3`)
/// - AdGuard Family (`94.140.14.15`)
pub async fn check_domain_dns_dual(host: &str) -> DnsLivenessOutcome {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() || !norm.contains('.') {
        return DnsLivenessOutcome::Inactive {
            reason: "Invalid or empty domain name.".into(),
        };
    }

    let timeout = Duration::from_millis(1800);
    let (cf_res, ag_res) = tokio::join!(
        query_a_and_aaaa(CLOUDFLARE_FAMILY_DNS, &norm, timeout),
        query_a_and_aaaa(ADGUARD_FAMILY_DNS, &norm, timeout),
    );

    if cf_res.is_err() && ag_res.is_err() {
        return DnsLivenessOutcome::TemporaryFailure {
            reason: "Both protective DNS resolvers (1.1.1.3, 94.140.14.15) timed out or failed."
                .into(),
        };
    }

    // 1. Check explicit sinkhole blocks from Cloudflare 1.1.1.3 and AdGuard 94.140.14.15
    let cf_blocked = cf_res.as_ref().map(is_cloudflare_block).unwrap_or(false);
    let ag_sinkhole_blocked = ag_res.as_ref().map(is_adguard_block).unwrap_or(false);

    // 2. Collect real (non-sinkhole) IPs from both resolvers and reject any private/loopback/metadata IP
    let mut public_ips: Vec<IpAddr> = Vec::new();
    let mut cf_has_real_ip = false;
    let mut ag_has_real_ip = false;

    if let Ok(ref ans) = cf_res {
        if !cf_blocked {
            for &ip in &ans.ips {
                if !is_public_ip(ip) {
                    return DnsLivenessOutcome::PrivateIpBlocked;
                }
                cf_has_real_ip = true;
                if !public_ips.contains(&ip) {
                    public_ips.push(ip);
                }
            }
        }
    }

    if let Ok(ref ans) = ag_res {
        if !ag_sinkhole_blocked {
            for &ip in &ans.ips {
                if !is_public_ip(ip) {
                    return DnsLivenessOutcome::PrivateIpBlocked;
                }
                ag_has_real_ip = true;
                if !public_ips.contains(&ip) {
                    public_ips.push(ip);
                }
            }
        }
    }

    // AdGuard NXDOMAIN block when Cloudflare resolved a real IP
    let ag_blocked = ag_sinkhole_blocked
        || (ag_res
            .as_ref()
            .map(|a| !ag_has_real_ip && a.rcode == RCODE_NXDOMAIN)
            .unwrap_or(false)
            && cf_has_real_ip);

    // 3. If EITHER protective DNS blocked the domain -> ProtectiveDnsBlocked
    if cf_blocked || ag_blocked {
        let mut providers = Vec::new();
        if cf_blocked {
            providers.push("1.1.1.3 (Cloudflare Family)");
        }
        if ag_blocked {
            providers.push("94.140.14.15 (AdGuard Family)");
        }
        return DnsLivenessOutcome::ProtectiveDnsBlocked {
            providers,
            cf_malware_blocked: cf_blocked,
            adguard_blocked: ag_blocked,
        };
    }

    // 4. If at least one resolver returned valid public IP(s) -> Active
    if !public_ips.is_empty() {
        return DnsLivenessOutcome::Active {
            public_ips,
            cf_malware_blocked: false,
            adguard_blocked: false,
        };
    }

    // 5. Zero IPs across responding resolvers: distinguish NXDOMAIN/empty (inactive) vs SERVFAIL (temporary)
    let answers: Vec<&ResolverAnswer> = [&cf_res, &ag_res]
        .into_iter()
        .filter_map(|r| r.as_ref().ok())
        .collect();

    if !answers.is_empty() && answers.iter().all(|a| a.rcode == RCODE_SERVFAIL) {
        return DnsLivenessOutcome::TemporaryFailure {
            reason: "Temporary DNS SERVFAIL across resolvers.".into(),
        };
    }

    if answers.iter().any(|a| a.rcode == RCODE_NXDOMAIN) {
        DnsLivenessOutcome::Inactive {
            reason: "Domain does not exist (NXDOMAIN via 1.1.1.3 and 94.140.14.15).".into(),
        }
    } else {
        DnsLivenessOutcome::Inactive {
            reason: "Domain is inactive — no active IP address (A/AAAA) found via 1.1.1.3 or 94.140.14.15."
                .into(),
        }
    }
}

async fn query_a_and_aaaa(
    resolver: &str,
    host: &str,
    timeout: Duration,
) -> Result<ResolverAnswer, String> {
    let (a_res, aaaa_res) = tokio::join!(
        udp_dns_query(resolver, host, QTYPE_A, timeout),
        udp_dns_query(resolver, host, QTYPE_AAAA, timeout),
    );

    match (a_res, aaaa_res) {
        (Ok(a), Ok(aaaa)) => {
            let mut ips = a.ips;
            for ip in aaaa.ips {
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
            let rcode = if !ips.is_empty() {
                RCODE_NOERROR
            } else if a.rcode == RCODE_NXDOMAIN || aaaa.rcode == RCODE_NXDOMAIN {
                RCODE_NXDOMAIN
            } else if a.rcode == RCODE_NOERROR && aaaa.rcode == RCODE_NOERROR {
                RCODE_NOERROR
            } else {
                RCODE_SERVFAIL // One failed query is enough: the address may be behind it
            };
            Ok(ResolverAnswer { rcode, ips })
        }
        // An empty answer for one address family says nothing about the other
        (Ok(one), Err(e)) | (Err(e), Ok(one))
            if one.ips.is_empty() && one.rcode != RCODE_NXDOMAIN =>
        {
            Err(e)
        }
        (Ok(one), Err(_)) | (Err(_), Ok(one)) => Ok(one),
        (Err(e1), Err(_)) => Err(e1),
    }
}

async fn udp_dns_query(
    resolver: &str,
    host: &str,
    qtype: u16,
    timeout: Duration,
) -> Result<ResolverAnswer, String> {
    let server: SocketAddr = resolver.parse().map_err(|_| "invalid resolver addr")?;
    let mut tx_id = [0u8; 2];
    getrandom::fill(&mut tx_id).map_err(|e| format!("rng: {e}"))?;
    let tx_id = u16::from_be_bytes(tx_id);
    let packet = build_dns_query(tx_id, host, qtype)?;

    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("udp bind: {e}"))?;
    sock.connect(server)
        .await
        .map_err(|e| format!("udp connect: {e}"))?;

    sock.send(&packet)
        .await
        .map_err(|e| format!("udp send: {e}"))?;

    let mut buf = [0u8; 1500];
    let len = tokio::time::timeout(timeout, sock.recv(&mut buf))
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| format!("udp recv: {e}"))?;

    parse_dns_response(&buf[..len], tx_id)
}

fn build_dns_query(tx_id: u16, host: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&tx_id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());

    for label in host.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err("invalid DNS label length".into());
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    Ok(out)
}

fn parse_dns_response(pkt: &[u8], expected_tx_id: u16) -> Result<ResolverAnswer, String> {
    if pkt.len() < 12 {
        return Err("truncated DNS header".into());
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if tx_id != expected_tx_id {
        return Err("DNS transaction ID mismatch".into());
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) == 0 {
        return Err("packet is not a DNS response".into());
    }
    let rcode = (flags & 0x000F) as u8;
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 4 > pkt.len() {
            return Err("truncated DNS question".into());
        }
        pos += 4;
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return Err("truncated DNS answer header".into());
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlength = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlength > pkt.len() {
            return Err("truncated DNS rdata".into());
        }
        if rclass == 1 {
            if rtype == QTYPE_A && rdlength == 4 {
                let ip = Ipv4Addr::new(pkt[pos], pkt[pos + 1], pkt[pos + 2], pkt[pos + 3]);
                ips.push(IpAddr::V4(ip));
            } else if rtype == QTYPE_AAAA && rdlength == 16 {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(&pkt[pos..pos + 16]);
                ips.push(IpAddr::V6(Ipv6Addr::from(arr)));
            }
        }
        pos += rdlength;
    }

    Ok(ResolverAnswer { rcode, ips })
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Result<usize, String> {
    let mut jumps = 0usize;
    loop {
        if pos >= pkt.len() {
            return Err("DNS name out of bounds".into());
        }
        let len = pkt[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 2 > pkt.len() {
                return Err("truncated DNS pointer".into());
            }
            return Ok(pos + 2);
        }
        if (len & 0xC0) != 0 {
            return Err("invalid DNS label flags".into());
        }
        pos += 1 + (len as usize);
        jumps += 1;
        if jumps > 128 {
            return Err("DNS name too long".into());
        }
    }
}

fn is_disallowed_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_documentation()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        || o[0] == 0
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || o[0] >= 240
}

fn is_disallowed_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_disallowed_ipv4(v4);
    }
    if let Some(v4) = ip.to_ipv4() {
        return is_disallowed_ipv4(v4);
    }
    let seg = ip.segments();
    let seg0 = seg[0];
    if seg0 == 0x2002
        || (seg0 == 0x2001 && seg[1] == 0x0000)
        || (seg0 == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000)
        || (seg0 == 0x2001 && (seg[1] & 0xfff0) == 0x0010)
        || (seg0 == 0x2001 && (seg[1] & 0xfff0) == 0x0020)
        || (seg0 == 0x0064
            && seg[1] == 0xff9b
            && ((seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0) || seg[2] == 0x0001))
        || (seg0 == 0
            && seg[1] == 0
            && seg[2] == 0
            && seg[3] == 0
            && seg[4] == 0xffff
            && seg[5] == 0)
        || (seg0 == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0)
        || (seg0 == 0x3fff && (seg[1] & 0xf000) == 0x0000)
    {
        return true;
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00
        || (seg0 & 0xffc0) == 0xfe80
        || (seg0 & 0xffc0) == 0xfec0
        || (seg0 == 0x2001 && seg[1] == 0x0db8)
}

pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !is_disallowed_ipv4(v4),
        IpAddr::V6(v6) => !is_disallowed_ipv6(v6),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_parses_dns_a_response() {
        let q = build_dns_query(0x1234, "example.com", QTYPE_A).unwrap();
        assert_eq!(&q[0..2], &[0x12, 0x34]);

        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 1;
        resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);

        let parsed = parse_dns_response(&resp, 0x1234).unwrap();
        assert_eq!(parsed.rcode, RCODE_NOERROR);
        assert_eq!(
            parsed.ips,
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
        );
    }

    /// A resolver that answers without addresses, with one RCODE per address family. `None` stays
    /// silent.
    async fn empty_resolver(a: Option<u8>, aaaa: Option<u8>) -> String {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((len, from)) = socket.recv_from(&mut buf).await {
                let qtype = u16::from_be_bytes([buf[len - 4], buf[len - 3]]);
                if let Some(rcode) = if qtype == QTYPE_A { a } else { aaaa } {
                    buf[2] = 0x81;
                    buf[3] = 0x80 | rcode;
                    let _ = socket.send_to(&buf[..len], from).await;
                }
            }
        });
        addr
    }

    #[tokio::test]
    async fn a_failed_query_does_not_prove_that_a_domain_has_no_address() {
        let (none, failed) = (Some(RCODE_NOERROR), Some(RCODE_SERVFAIL));
        for (a, aaaa, expected) in [
            (None, none, None),
            (none, None, None),
            (failed, None, None),
            (failed, none, failed),
            (none, failed, failed),
            (none, Some(5), failed),
            (none, none, none),
            (None, Some(RCODE_NXDOMAIN), Some(RCODE_NXDOMAIN)),
        ] {
            let resolver = empty_resolver(a, aaaa).await;
            let timeout = Duration::from_millis(100);
            let answer = query_a_and_aaaa(&resolver, "example.org", timeout).await;
            let rcode = answer.ok().map(|r| r.rcode);
            assert_eq!(rcode, expected, "A: {a:?}, AAAA: {aaaa:?}");
        }
    }

    #[test]
    fn detects_cloudflare_and_adguard_block_sinkholes() {
        let cf_block = ResolverAnswer {
            rcode: RCODE_NOERROR,
            ips: vec![IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))],
        };
        assert!(is_cloudflare_block(&cf_block));

        let ag_block = ResolverAnswer {
            rcode: RCODE_NOERROR,
            ips: vec![IpAddr::V4(Ipv4Addr::new(94, 140, 14, 35))],
        };
        assert!(is_adguard_block(&ag_block));

        let normal = ResolverAnswer {
            rcode: RCODE_NOERROR,
            ips: vec![IpAddr::V4(Ipv4Addr::new(104, 20, 26, 136))],
        };
        assert!(!is_cloudflare_block(&normal));
        assert!(!is_adguard_block(&normal));
    }

    #[test]
    fn rejects_site_local_fec0_and_special_ipv6_ranges() {
        for bad in [
            "fec0::1",
            "fed0::1",
            "feff:ffff::1",
            "::ffff:0:127.0.0.1",
            "100::1",
            "3fff::1",
        ] {
            let ip: IpAddr = bad.parse().unwrap();
            assert!(!is_public_ip(ip), "Expected IPv6 {bad} to be rejected");
        }
        let public_v6: IpAddr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();
        assert!(is_public_ip(public_v6));
    }

    #[tokio::test]
    async fn resolver_combines_ipv4_and_ipv6_answers_for_the_requested_name() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap().to_string();
        let v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let serve = async {
            for _ in 0..2 {
                let mut buf = [0; 512];
                let (n, from) = socket.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[12..n - 4], b"\x05files\x07example\0");
                let mut reply = buf[..n].to_vec();
                reply[2] = 0x81;
                reply[3] = 0x80;
                reply[7] = 1;
                reply.extend([0xc0, 12]);
                reply.extend(&buf[n - 4..n]);
                reply.extend([0, 0, 0, 30]);
                match buf[n - 4..n] {
                    [0, 1, 0, 1] => reply.extend([0, 4, 1, 1, 1, 1]),
                    [0, 28, 0, 1] => {
                        reply.extend([0, 16]);
                        reply.extend(v6.octets());
                    }
                    _ => panic!("expected an IN A or AAAA question"),
                }
                socket.send_to(&reply, from).await.unwrap();
            }
        };
        let (answer, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(
                query_a_and_aaaa(&addr, "files.example.", Duration::from_secs(1)),
                serve
            )
        })
        .await
        .unwrap();
        let answer = answer.unwrap();
        assert_eq!(answer.rcode, RCODE_NOERROR);
        assert_eq!(answer.ips, [IpAddr::from([1, 1, 1, 1]), IpAddr::V6(v6)]);
    }

    #[test]
    fn incomplete_or_unrelated_dns_packets_are_errors_instead_of_empty_answers() {
        let mut reply = build_dns_query(7, "files.example", QTYPE_A).unwrap();
        assert_eq!(
            parse_dns_response(&reply, 7).unwrap_err(),
            "packet is not a DNS response"
        );
        reply[2] = 0x81;
        reply[7] = 1;
        assert_eq!(
            parse_dns_response(&reply, 8).unwrap_err(),
            "DNS transaction ID mismatch"
        );
        let question = reply.len();
        reply.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 1, 1, 1, 1]);
        for (len, error) in [
            (11, "truncated DNS header"),
            (12, "DNS name out of bounds"),
            (question - 1, "truncated DNS question"),
            (question + 1, "truncated DNS pointer"),
            (question + 11, "truncated DNS answer header"),
            (reply.len() - 1, "truncated DNS rdata"),
        ] {
            assert_eq!(parse_dns_response(&reply[..len], 7).unwrap_err(), error);
        }
        reply[12] = 0x80;
        assert_eq!(
            parse_dns_response(&reply, 7).unwrap_err(),
            "invalid DNS label flags"
        );
    }

    #[tokio::test]
    async fn invalid_names_fail_before_any_resolver_request() {
        for name in ["", "localhost."] {
            assert!(matches!(
                check_domain_dns_dual(name).await,
                DnsLivenessOutcome::Inactive { .. }
            ));
        }
        for name in ["bad..example".into(), format!("{}.example", "a".repeat(64))] {
            let error = query_a_and_aaaa("127.0.0.1:53", &name, Duration::from_secs(1))
                .await
                .unwrap_err();
            assert_eq!(error, "invalid DNS label length");
        }
    }

    #[test]
    fn mapped_addresses_respect_the_ipv4_public_range_boundaries() {
        for (address, public) in [
            ("100.63.255.255", true),
            ("100.64.0.0", false),
            ("100.127.255.255", false),
            ("100.128.0.0", true),
            ("198.18.0.1", false),
            ("198.19.255.255", false),
            ("198.20.0.1", true),
            ("127.0.0.1", false),
        ] {
            for prefix in ["", "::ffff:", "::"] {
                let ip = format!("{prefix}{address}").parse().unwrap();
                assert_eq!(is_public_ip(ip), public, "{ip}");
            }
        }
    }
}
