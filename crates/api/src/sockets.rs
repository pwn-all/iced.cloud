//! Limits on open WebSockets and on the messages one of them may send.

use iced_core::{ipv6_site, IPV6_SITE_SHARES};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// One address per IPv4 host and per IPv6 /64, the smallest common customer
/// allocation.
pub(crate) fn ip_prefix(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

#[derive(Default)]
struct Open {
    total: usize,
    per_prefix: HashMap<IpAddr, usize>,
    per_site: HashMap<IpAddr, usize>,
}

fn count_down(counts: &mut HashMap<IpAddr, usize>, key: IpAddr) {
    if let Some(n) = counts.get_mut(&key) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            counts.remove(&key);
        }
    }
}

/// Open sockets of one endpoint, bounded in total, per client and per IPv6 /48.
pub(crate) struct SocketLimit {
    max: usize,
    max_per_prefix: usize,
    open: Mutex<Open>,
}

impl SocketLimit {
    pub(crate) fn new(max: usize, max_per_prefix: usize) -> Self {
        Self {
            max,
            max_per_prefix,
            open: Mutex::default(),
        }
    }

    fn open(&self) -> MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn acquire(&'static self, prefix: IpAddr) -> Option<SocketGuard> {
        let mut open = self.open();
        let from_prefix = open.per_prefix.get(&prefix).copied().unwrap_or(0);
        let site = ipv6_site(prefix);
        let from_site = site.and_then(|s| open.per_site.get(&s).copied());
        if open.total >= self.max
            || from_prefix >= self.max_per_prefix
            || from_site.unwrap_or(0) >= self.max_per_prefix * IPV6_SITE_SHARES
        {
            return None;
        }
        open.total += 1;
        *open.per_prefix.entry(prefix).or_insert(0) += 1;
        if let Some(site) = site {
            *open.per_site.entry(site).or_insert(0) += 1;
        }
        Some(SocketGuard {
            limit: self,
            prefix,
        })
    }
}

/// Counts a socket from upgrade to close.
pub(crate) struct SocketGuard {
    limit: &'static SocketLimit,
    prefix: IpAddr,
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        let mut open = self.limit.open();
        open.total = open.total.saturating_sub(1);
        count_down(&mut open.per_prefix, self.prefix);
        if let Some(site) = ipv6_site(self.prefix) {
            count_down(&mut open.per_site, site);
        }
    }
}

/// Approving many receivers at once sends an offer and about ten candidates per lane.
const MESSAGE_BURST: f64 = 1024.0;
const MESSAGES_PER_SEC: f64 = 50.0;

/// Token bucket for the inbound messages of one socket. An empty bucket delays
/// the next message instead of closing the socket, so an honest burst only
/// takes longer.
pub(crate) struct MessageBudget {
    tokens: f64,
    refilled: Instant,
}

impl MessageBudget {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            tokens: MESSAGE_BURST,
            refilled: now,
        }
    }

    /// Count one message and return how long to wait before handling it.
    pub(crate) fn take(&mut self, now: Instant) -> Duration {
        let earned = now.duration_since(self.refilled).as_secs_f64() * MESSAGES_PER_SEC;
        self.tokens = (self.tokens + earned).min(MESSAGE_BURST) - 1.0;
        self.refilled = now;
        Duration::from_secs_f64((-self.tokens / MESSAGES_PER_SEC).max(0.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::LazyLock;

    #[test]
    fn groups_ipv6_by_64_and_unmaps_ipv4() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(ip_prefix(a), ip_prefix(b));
        assert_ne!(ip_prefix(a), ip_prefix(c));
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        assert_eq!(ip_prefix(mapped), "192.0.2.7".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn counts_sockets_per_prefix_and_in_total() {
        static LIMIT: LazyLock<SocketLimit> = LazyLock::new(|| SocketLimit::new(3, 2));
        let (a, b): (IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        let first = LIMIT.acquire(a).unwrap();
        let _second = LIMIT.acquire(a).unwrap();
        assert!(LIMIT.acquire(a).is_none(), "one client holds its share");
        let _third = LIMIT.acquire(b).unwrap();
        assert!(LIMIT.acquire(b).is_none(), "the endpoint is full");
        drop(first);
        assert!(
            LIMIT.acquire(b).is_some(),
            "a closed socket frees its place"
        );
    }

    /// One IPv6 customer can hold 65,536 networks, enough to take every socket.
    #[test]
    fn an_ipv6_site_holds_no_more_than_its_share() {
        static LIMIT: LazyLock<SocketLimit> = LazyLock::new(|| SocketLimit::new(1_000, 2));
        let network =
            |site: u16, n: u16| ip_prefix(IpAddr::from([0x2001, 0xdb8, site, n, 0, 0, 0, 1]));
        let mut held: Vec<_> = (0..100)
            .filter_map(|n| LIMIT.acquire(network(1, n)))
            .collect();
        assert_eq!(held.len(), 2 * IPV6_SITE_SHARES);
        assert!(LIMIT.acquire(network(2, 0)).is_some(), "another site");
        // The first network of a site has the same address as the site
        assert!(LIMIT.acquire(network(1, 0)).is_none());
        held.pop();
        assert!(LIMIT.acquire(network(1, 200)).is_some(), "a closed socket");
        drop(held);
        let open = LIMIT.open();
        assert_eq!(
            (open.total, open.per_prefix.len(), open.per_site.len()),
            (0, 0, 0)
        );
    }

    #[test]
    fn a_burst_passes_and_a_flood_is_slowed_down() {
        let start = Instant::now();
        let mut budget = MessageBudget::new(start);
        for _ in 0..MESSAGE_BURST as usize {
            assert_eq!(budget.take(start), Duration::ZERO);
        }
        // A sender that never pauses is held to the steady rate
        let mut now = start;
        for _ in 0..100 {
            now += budget.take(now);
        }
        assert!(now - start >= Duration::from_millis(1_900));
        // Ten seconds of silence earn 500 messages
        now += Duration::from_secs(10);
        let free = (0..).take_while(|_| budget.take(now).is_zero()).count();
        assert!((498..=500).contains(&free), "{free}");
    }
}
