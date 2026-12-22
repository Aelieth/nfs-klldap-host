//! When to reload: a change of directoryRevision, a timer, or a safety net.

use std::time::{Duration, Instant};

/// KLLDAP 0.8.6 and later put this on the base entry. A counter, kept as text.
pub(super) const DIRECTORY_REVISION_ATTR: &str = "directoryRevision";

/// The directoryRevision of the data this host holds. `changes` rises each
/// time the value is replaced, a KLLDAP restart included, so whoever reports
/// it can tell "new since I looked" without comparing revisions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeldRevision {
    pub value: Option<String>,
    pub changes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadReason {
    /// The revision differs from the held one.
    Changed,
    /// No revision to go by.
    Timed,
    /// The revision stands, but an edit made outside KLLDAP does not move it.
    SafetyNet,
}

/// Decides when a full reload is due. Holds no connection and does no I/O.
#[derive(Debug)]
pub struct ReloadSchedule {
    poll: Duration,
    timed: Duration,
    safety: Duration,
    last_try: Instant,
    last_good: Option<Instant>,
    failures: u32,
}

impl ReloadSchedule {
    /// `poll` zero means never ask for the revision. `loaded` says whether the
    /// first load, made before this schedule, succeeded.
    pub fn new(
        poll: Duration,
        timed: Duration,
        safety: Duration,
        loaded: bool,
        now: Instant,
    ) -> Self {
        Self {
            poll,
            timed,
            safety: safety.max(timed),
            last_try: now,
            last_good: loaded.then_some(now),
            failures: 0,
        }
    }

    pub fn asks_for_revision(&self) -> bool {
        !self.poll.is_zero()
    }

    /// How long to sleep before the next look. A server known to have no
    /// revision is asked for one only along with each timed reload.
    pub fn wait(&self, offered: Option<bool>) -> Duration {
        if self.poll.is_zero() || offered == Some(false) {
            self.timed
        } else {
            self.poll.min(self.timed)
        }
    }

    /// Whether to reload now. `read` is this poll's answer: a revision, none
    /// offered, or no answer from the server. `held` is the revision held.
    pub fn due(
        &self,
        read: &Result<Option<String>, String>,
        held: Option<&str>,
        now: Instant,
    ) -> Option<ReloadReason> {
        let since_try = now.saturating_duration_since(self.last_try);
        if self.failures > 0 && since_try < self.retry_wait() {
            return None;
        }
        match read {
            // Different, never larger: a restart may start lower.
            Ok(Some(rev)) if held != Some(rev.as_str()) => Some(ReloadReason::Changed),
            Ok(Some(_)) => self
                .last_good
                .is_none_or(|t| now.saturating_duration_since(t) >= self.safety)
                .then_some(ReloadReason::SafetyNet),
            // The server is up and nothing was ever loaded: do not wait.
            Ok(None) if self.last_good.is_none() => Some(ReloadReason::Timed),
            Ok(None) | Err(_) => (since_try >= self.timed).then_some(ReloadReason::Timed),
        }
    }

    /// Notes how a reload ended. `answered` says whether the revision read
    /// before it got an answer. Without one the server was simply away, and
    /// that must not slow the first reload after it is back.
    pub fn record(&mut self, loaded: bool, answered: bool, now: Instant) {
        self.last_try = now;
        if loaded {
            self.last_good = Some(now);
        }
        self.failures = if loaded || !answered { 0 } else { self.failures.saturating_add(1) };
    }

    /// One poll after the first failure, then twice as long each time, up to
    /// the timed interval.
    fn retry_wait(&self) -> Duration {
        if self.poll.is_zero() {
            return self.timed;
        }
        let doubled = 2u32.pow(self.failures.saturating_sub(1).min(8));
        (self.poll * doubled).min(self.timed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLL: Duration = Duration::from_secs(30);
    const TIMED: Duration = Duration::from_secs(180);
    const SAFETY: Duration = Duration::from_secs(900);

    fn rev(s: &str) -> Result<Option<String>, String> {
        Ok(Some(s.to_string()))
    }

    #[test]
    fn unchanged_revision_waits_for_the_safety_net() {
        let t0 = Instant::now();
        let s = ReloadSchedule::new(POLL, TIMED, SAFETY, true, t0);
        assert_eq!(s.due(&rev("41"), Some("41"), t0 + TIMED), None);
        assert_eq!(s.due(&rev("41"), Some("41"), t0 + SAFETY), Some(ReloadReason::SafetyNet));
    }

    #[test]
    fn any_difference_reloads_even_a_smaller_number() {
        let t0 = Instant::now();
        let s = ReloadSchedule::new(POLL, TIMED, SAFETY, true, t0);
        assert_eq!(s.due(&rev("42"), Some("41"), t0 + POLL), Some(ReloadReason::Changed));
        assert_eq!(s.due(&rev("7"), Some("41"), t0 + POLL), Some(ReloadReason::Changed));
        assert_eq!(s.due(&rev("7"), None, t0 + POLL), Some(ReloadReason::Changed));
    }

    #[test]
    fn without_a_revision_the_timer_decides() {
        let t0 = Instant::now();
        let s = ReloadSchedule::new(POLL, TIMED, SAFETY, true, t0);
        assert_eq!(s.wait(Some(false)), TIMED, "ask again only with each timed reload");
        assert_eq!(s.wait(Some(true)), POLL);
        assert_eq!(s.wait(None), POLL);
        assert_eq!(s.due(&Ok(None), None, t0 + POLL), None);
        assert_eq!(s.due(&Ok(None), None, t0 + TIMED), Some(ReloadReason::Timed));
        // No answer at all: still only the timer, never "changed".
        assert_eq!(s.due(&Err("down".into()), Some("41"), t0 + POLL), None);
        assert_eq!(s.due(&Err("down".into()), Some("41"), t0 + TIMED), Some(ReloadReason::Timed));
    }

    #[test]
    fn a_late_directory_is_loaded_as_soon_as_it_answers() {
        let t0 = Instant::now();
        let s = ReloadSchedule::new(POLL, TIMED, SAFETY, false, t0);
        assert_eq!(s.due(&Err("down".into()), None, t0 + POLL), None);
        assert_eq!(s.due(&Ok(None), None, t0 + POLL), Some(ReloadReason::Timed));
    }

    #[test]
    fn failed_reloads_back_off_to_the_timed_interval() {
        let mut t = Instant::now();
        let mut s = ReloadSchedule::new(POLL, TIMED, SAFETY, true, t);
        for wait in [30, 60, 120, 180, 180] {
            s.record(false, true, t);
            let wait = Duration::from_secs(wait);
            assert_eq!(s.due(&rev("42"), Some("41"), t + wait - Duration::from_secs(1)), None);
            t += wait;
            assert_eq!(s.due(&rev("42"), Some("41"), t), Some(ReloadReason::Changed));
        }
        s.record(true, true, t);
        assert_eq!(s.due(&rev("42"), Some("42"), t + POLL), None);
    }

    #[test]
    fn an_outage_does_not_delay_the_first_reload_after_it() {
        let mut t = Instant::now();
        let mut s = ReloadSchedule::new(POLL, TIMED, SAFETY, true, t);
        for _ in 0..5 {
            t += TIMED;
            assert_eq!(s.due(&Err("down".into()), Some("41"), t), Some(ReloadReason::Timed));
            s.record(false, false, t);
        }
        assert_eq!(s.due(&rev("7"), Some("41"), t + POLL), Some(ReloadReason::Changed));
    }
}
