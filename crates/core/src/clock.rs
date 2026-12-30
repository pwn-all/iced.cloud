use chrono::{DateTime, Utc};
use std::sync::RwLock;

/// Abstraction over system UTC clock for deterministic expiration & rate-limit testing.
pub trait Clock: Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}

#[derive(Debug, Default, Clone)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

#[derive(Debug)]
pub struct FixedClock(RwLock<DateTime<Utc>>);

impl FixedClock {
    pub fn new(ts: DateTime<Utc>) -> Self {
        Self(RwLock::new(ts))
    }

    pub fn advance(&self, delta: chrono::Duration) {
        let mut guard = self.0.write().expect("clock lock poisoned");
        *guard += delta;
    }

    pub fn set(&self, ts: DateTime<Utc>) {
        let mut guard = self.0.write().expect("clock lock poisoned");
        *guard = ts;
    }
}

impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.read().expect("clock lock poisoned")
    }
}

#[test]
fn resetting_a_shared_clock_replaces_the_elapsed_time() {
    let start = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
    let clock = FixedClock::new(start);
    let reader: &dyn Clock = &clock;
    clock.advance(chrono::Duration::minutes(1));
    assert_eq!(reader.now(), start + chrono::Duration::seconds(60));
    clock.set(start);
    assert_eq!(reader.now(), start);
}
