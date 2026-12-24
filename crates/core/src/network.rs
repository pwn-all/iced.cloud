use ipnet::IpNet;
use std::net::{IpAddr, Ipv6Addr};

/// Extract the authentic client IP address.
///
/// Security rule: Never trust arbitrary client-supplied `X-Forwarded-For` headers.
/// Only inspect forwarded headers when the direct TCP peer (`peer_ip`) belongs to
/// `trusted_proxies`, and walk `X-Forwarded-For` right-to-left stripping trusted hops.
pub fn extract_client_ip(
    peer_ip: IpAddr,
    x_forwarded_for: Option<&str>,
    x_real_ip: Option<&str>,
    trusted_proxies: &[IpNet],
) -> IpAddr {
    let is_trusted = |ip: IpAddr| trusted_proxies.iter().any(|net| net.contains(&ip));

    if !is_trusted(peer_ip) {
        return peer_ip;
    }

    if let Some(xff) = x_forwarded_for {
        // Walk right-to-left: skip trusted proxies, return the first untrusted client IP.
        // If every hop is trusted, the last one is what our own proxy saw. X-Real-IP is no
        // alternative here, because a proxy that writes X-Forwarded-For may pass it on unchecked.
        let mut nearest_hop = None;
        for hop in xff.rsplit(',') {
            let Ok(ip) = hop.trim().parse::<IpAddr>() else {
                break;
            };
            if !is_trusted(ip) {
                return ip;
            }
            nearest_hop.get_or_insert(ip);
        }
        return nearest_hop.unwrap_or(peer_ip);
    }

    if let Some(real) = x_real_ip {
        if let Ok(ip) = real.trim().parse::<IpAddr>() {
            return ip;
        }
    }

    peer_ip
}

/// Normalize an IP address for rate-limiting buckets:
/// - IPv4: exact /32 address (or mapped IPv4 from ::ffff:a.b.c.d)
/// - IPv6: /64 subnet prefix to prevent trivial /128 address rotation bypasses.
pub fn ip_rate_limit_bucket(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.to_string();
            }
            let seg = v6.segments();
            let prefix = Ipv6Addr::new(seg[0], seg[1], seg[2], seg[3], 0, 0, 0, 0);
            format!("{prefix}/64")
        }
    }
}

/// How many times the limit of one IPv6 /64 a whole /48 may use.
pub const IPV6_SITE_SHARES: usize = 8;

/// The /48 of an IPv6 address. Hosters and tunnel brokers hand out one to a single customer, who
/// then has 65,536 networks of /64: limits that protect something shared must count it as well.
pub fn ipv6_site(ip: IpAddr) -> Option<IpAddr> {
    match ip.to_canonical() {
        IpAddr::V4(_) => None,
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            Some(Ipv6Addr::new(seg[0], seg[1], seg[2], 0, 0, 0, 0, 0).into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_peer_ignores_spoofed_xff() {
        let proxies = vec!["10.0.0.0/8".parse().unwrap()];
        let peer: IpAddr = "203.0.113.5".parse().unwrap();
        let ip = extract_client_ip(peer, Some("198.51.100.1"), Some("198.51.100.2"), &proxies);
        assert_eq!(ip, peer);
    }

    #[test]
    fn trusted_proxy_extracts_rightmost_untrusted_hop() {
        let proxies = vec!["10.0.0.0/8".parse().unwrap()];
        let peer: IpAddr = "10.0.0.2".parse().unwrap();
        let ip = extract_client_ip(
            peer,
            Some("1.1.1.1, 203.0.113.42, 10.0.0.5"),
            None,
            &proxies,
        );
        assert_eq!(ip, "203.0.113.42".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn client_headers_never_replace_what_the_proxy_saw() {
        let proxies = vec!["172.16.0.0/12".parse().unwrap()];
        let peer: IpAddr = "172.18.0.5".parse().unwrap();
        let client_ip = |xff, real| extract_client_ip(peer, xff, real, &proxies).to_string();
        // Docker shows IPv6 visitors as the bridge gateway, which is a trusted address
        assert_eq!(
            client_ip(Some("172.18.0.1"), Some("198.51.100.9")),
            "172.18.0.1"
        );
        assert_eq!(
            client_ip(Some("172.30.1.1, 172.18.0.1"), None),
            "172.18.0.1"
        );
        // An entry that is not an address must not uncover the client's own ones
        assert_eq!(client_ip(Some("198.51.100.9, unknown"), None), "172.18.0.5");
        // A proxy that only sets X-Real-IP keeps working
        assert_eq!(client_ip(None, Some("198.51.100.9")), "198.51.100.9");
    }

    #[test]
    fn ipv6_buckets_by_slash_64() {
        let ip1: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
        let ip2: IpAddr = "2001:db8:abcd:1234:ffff::99".parse().unwrap();
        assert_eq!(ip_rate_limit_bucket(ip1), "2001:db8:abcd:1234::/64");
        assert_eq!(ip_rate_limit_bucket(ip1), ip_rate_limit_bucket(ip2));
    }

    #[test]
    fn an_ipv6_site_is_a_slash_48() {
        let site = |ip: &str| ipv6_site(ip.parse().unwrap()).map(|s| s.to_string());
        assert_eq!(site("2001:db8:1:2::9").as_deref(), Some("2001:db8:1::"));
        assert_eq!(site("2001:db8:1:ffff::9").as_deref(), Some("2001:db8:1::"));
        assert_eq!(site("2001:db8:2::9").as_deref(), Some("2001:db8:2::"));
        assert_eq!(site("192.0.2.7"), None);
        assert_eq!(site("::ffff:192.0.2.7"), None);
    }
}
