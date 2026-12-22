//! Slows down repeated failures, for each client address and account.
//!
//! It only makes the next try wait. Nothing is ever blocked for good, and one
//! client's failures do not slow down another client.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::auth::token_hash;

/// Tries without a wait, for somebody who mistypes.
const FREE_TRIES: u32 = 5;
/// Per-IP aggregate tries across distinct usernames before slowing down.
const FREE_IP_TRIES: u32 = FREE_TRIES * 4;
const MAX_WAIT: Duration = Duration::from_secs(30);
const FORGET_AFTER: Duration = Duration::from_secs(15 * 60);
/// Upper bound for memory: about 150 bytes for each entry.
const MAX_ENTRIES: usize = 4096;
/// Sentinel bucket for per-IP aggregate throttling across all usernames.
const IP_AGGREGATE_ACCOUNT: &str = "\0ip-aggregate";

/// The account is kept as a hash, so a long name takes no more room.
type Key = (Option<IpAddr>, String);

struct Tries {
    count: u32,
    last: Instant,
}

#[derive(Default)]
pub struct Throttle {
    tries: Mutex<HashMap<Key, Tries>>,
}

impl Throttle {
    /// Counts a try before its password is checked, so that many at once do
    /// not slip through. Err says how long to wait; such a try is not counted.
    pub fn begin(&self, client: Option<IpAddr>, account: &str) -> Result<(), Duration> {
        self.begin_at(Instant::now(), client, account)
    }

    fn begin_at(
        &self,
        now: Instant,
        client: Option<IpAddr>,
        account: &str,
    ) -> Result<(), Duration> {
        let mut tries = self.tries.lock().unwrap_or_else(|p| p.into_inner());
        let acct_key = key(client, account);
        let ip_key = client.map(|ip| key(Some(ip), IP_AGGREGATE_ACCOUNT));

        // Check both per-(IP, account) and per-IP aggregate limits before mutating.
        if let Some(wait) = remaining_wait(&tries, &acct_key, now, FREE_TRIES) {
            return Err(wait);
        }
        if let Some(ref ik) = ip_key {
            if let Some(wait) = remaining_wait(&tries, ik, now, FREE_IP_TRIES) {
                return Err(wait);
            }
        }
        record_try(&mut tries, acct_key, now);
        if let Some(ik) = ip_key {
            record_try(&mut tries, ik, now);
        }
        Ok(())
    }

    /// The try was no wrong guess: the next one starts without a wait.
    pub fn clear(&self, client: Option<IpAddr>, account: &str) {
        let mut tries = self.tries.lock().unwrap_or_else(|p| p.into_inner());
        tries.remove(&key(client, account));
        if let Some(ip) = client {
            tries.remove(&key(Some(ip), IP_AGGREGATE_ACCOUNT));
        }
    }
}

fn remaining_wait(
    tries: &HashMap<Key, Tries>,
    key: &Key,
    now: Instant,
    free_tries: u32,
) -> Option<Duration> {
    let entry = tries.get(key)?;
    let since = now.duration_since(entry.last);
    if since >= FORGET_AFTER {
        return None;
    }
    let wait = wait_after(entry.count, free_tries);
    (since < wait).then(|| wait - since)
}

fn record_try(tries: &mut HashMap<Key, Tries>, key: Key, now: Instant) {
    if let Some(entry) = tries.get_mut(&key) {
        if now.duration_since(entry.last) < FORGET_AFTER {
            entry.count = entry.count.saturating_add(1);
            entry.last = now;
            return;
        }
    }
    if tries.len() >= MAX_ENTRIES {
        make_room(tries, now);
    }
    tries.insert(key, Tries { count: 1, last: now });
}

fn key(client: Option<IpAddr>, account: &str) -> Key {
    (client, token_hash(&account.to_lowercase()))
}

/// 2, 4, 8, 16, then 30 seconds, once the free tries are used up.
fn wait_after(count: u32, free_tries: u32) -> Duration {
    if count < free_tries {
        return Duration::ZERO;
    }
    let doublings = (count - free_tries + 1).min(5);
    Duration::from_secs(1 << doublings).min(MAX_WAIT)
}

fn make_room(tries: &mut HashMap<Key, Tries>, now: Instant) {
    tries.retain(|_, entry| now.duration_since(entry.last) < FORGET_AFTER);
    if tries.len() >= MAX_ENTRIES {
        // Evict unthrottled entries first so dummy-username floods cannot evict
        // an actively throttled account.
        let victim = tries
            .iter()
            .filter(|(_, e)| e.count < FREE_TRIES)
            .min_by_key(|(_, e)| e.last)
            .or_else(|| tries.iter().min_by_key(|(_, e)| e.last))
            .map(|(key, _)| key.clone());
        if let Some(victim) = victim {
            tries.remove(&victim);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADMIN: &str = "localhost";

    fn ip(last: u8) -> Option<IpAddr> {
        Some(IpAddr::from([192, 0, 2, last]))
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn waits_grow_up_to_a_limit_and_are_forgotten() {
        let throttle = Throttle::default();
        let mut now = Instant::now();
        for _ in 0..FREE_TRIES {
            assert_eq!(throttle.begin_at(now, ip(1), ADMIN), Ok(()));
        }
        for expected in [2, 4, 8, 16, 30, 30] {
            assert_eq!(throttle.begin_at(now, ip(1), ADMIN), Err(secs(expected)));
            // Trying during the wait does not make it longer.
            now += secs(expected - 1);
            assert_eq!(throttle.begin_at(now, ip(1), "LocalHost"), Err(secs(1)));
            now += secs(1);
            assert_eq!(throttle.begin_at(now, ip(1), ADMIN), Ok(()));
        }
        now += FORGET_AFTER;
        for _ in 0..FREE_TRIES {
            assert_eq!(throttle.begin_at(now, ip(1), ADMIN), Ok(()));
        }
    }

    #[test]
    fn one_client_does_not_slow_down_another_client_or_account() {
        let throttle = Throttle::default();
        let now = Instant::now();
        for _ in 0..FREE_TRIES {
            let _ = throttle.begin_at(now, ip(1), ADMIN);
        }
        assert!(throttle.begin_at(now, ip(1), ADMIN).is_err());
        assert!(throttle.begin_at(now, ip(2), ADMIN).is_ok());
        assert!(throttle.begin_at(now, ip(1), "someadmin").is_ok());
    }

    #[test]
    fn a_right_password_clears_the_count() {
        let throttle = Throttle::default();
        let now = Instant::now();
        for _ in 0..FREE_TRIES {
            let _ = throttle.begin_at(now, ip(1), ADMIN);
        }
        throttle.clear(ip(1), ADMIN);
        assert!(throttle.begin_at(now, ip(1), ADMIN).is_ok());
    }

    #[test]
    fn memory_stays_bounded_and_the_oldest_entry_goes_first() {
        let throttle = Throttle::default();
        let now = Instant::now();
        // Use distinct client IPs so the per-IP aggregate throttle does not fire.
        for i in 0..(MAX_ENTRIES + 10) {
            let at = now + Duration::from_millis(i as u64);
            let addr = Some(IpAddr::from([10, 0, (i / 256) as u8, (i % 256) as u8]));
            assert!(throttle.begin_at(at, addr, &format!("user{i}")).is_ok());
        }
        let tries = throttle.tries.lock().unwrap();
        assert_eq!(tries.len(), MAX_ENTRIES);
        assert!(!tries.contains_key(&key(Some(IpAddr::from([10, 0, 0, 0])), "user0")));
    }

    #[test]
    fn dummy_username_flood_triggers_per_ip_throttle_and_keeps_throttled_target() {
        let throttle = Throttle::default();
        let now = Instant::now();
        for _ in 0..FREE_TRIES {
            assert!(throttle.begin_at(now, ip(1), ADMIN).is_ok());
        }
        assert!(throttle.begin_at(now, ip(1), ADMIN).is_err());
        // Rotating usernames from the same IP hits the aggregate cap.
        let mut throttled = false;
        for i in 0..(FREE_IP_TRIES + 5) {
            if throttle.begin_at(now, ip(1), &format!("spray{i}")).is_err() {
                throttled = true;
                break;
            }
        }
        assert!(throttled, "per-IP aggregate throttle must stop username spraying");
        assert!(throttle.begin_at(now, ip(2), ADMIN).is_ok(), "other IPs unaffected");
    }
}
