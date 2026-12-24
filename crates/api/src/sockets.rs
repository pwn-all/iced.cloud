//! Limits on open WebSockets and on the messages one of them may send.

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
}

/// Open sockets of one endpoint, bounded in total and per client.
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
        if open.total >= self.max || from_prefix >= self.max_per_prefix {
            return None;
        }
        open.total += 1;
        *open.per_prefix.entry(prefix).or_insert(0) += 1;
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
        if let Some(n) = open.per_prefix.get_mut(&self.prefix) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                open.per_prefix.remove(&self.prefix);
            }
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
