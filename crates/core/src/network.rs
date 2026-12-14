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
        let hops: Vec<IpAddr> = xff
            .split(',')
            .filter_map(|s| s.trim().parse::<IpAddr>().ok())
            .collect();
        // Walk right-to-left: skip trusted proxies, return the first untrusted client IP.
        for ip in hops.into_iter().rev() {
            if !is_trusted(ip) {
                return ip;
            }
        }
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
    fn ipv6_buckets_by_slash_64() {
        let ip1: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
        let ip2: IpAddr = "2001:db8:abcd:1234:ffff::99".parse().unwrap();
        assert_eq!(ip_rate_limit_bucket(ip1), "2001:db8:abcd:1234::/64");
        assert_eq!(ip_rate_limit_bucket(ip1), ip_rate_limit_bucket(ip2));
    }
}
