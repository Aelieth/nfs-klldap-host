//! One search on one bound connection, and what may follow a failure.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ldap3::{LdapConn, LdapConnSettings, Scope, SearchEntry, SearchResult};

#[derive(Debug, Clone)]
pub(super) struct SearchRequest {
    pub base: String,
    pub scope: Scope,
    pub filter: String,
    pub attrs: Vec<String>,
}

/// Why a search gave no entries.
#[derive(Debug, Clone)]
pub(super) struct SearchError {
    pub message: String,
    /// The server answered with an error code, so it is up and another base may
    /// work. False means there was no usable answer at all.
    pub rejected: bool,
}

/// A bound connection; tests also have one into a FakeDirectory, numbered by
/// the server start it was made in.
pub(super) enum Conn {
    Ldap(Box<LdapConn>),
    #[cfg(any(test, feature = "test-support"))]
    Fake(u64),
}

impl Conn {
    pub fn close(self) {
        match self {
            Conn::Ldap(mut c) => {
                let _ = c.with_timeout(Duration::from_secs(2)).unbind();
            }
            #[cfg(any(test, feature = "test-support"))]
            Conn::Fake(_) => {}
        }
    }
}

/// Where a search gets its connection.
pub(super) enum Start {
    Pooled(Conn),
    Fresh(LdapConnSettings),
}

/// How one attempt ended.
pub(super) enum Outcome {
    Answered(Vec<SearchEntry>, Conn),
    /// An error code for the search. The connection is still good, so a
    /// refused search does not cost a bind the next time.
    Rejected(String, Conn),
    /// The server refused the credentials. Never retried on the spot.
    BindRefused(String),
    /// The connection failed; a fresh one may work.
    Broken(String),
    /// No answer in time; a retry would only wait again.
    Stalled(String),
}

/// Result codes that say "not now" rather than "not you".
fn is_passing_trouble(rc: u32) -> bool {
    // operationsError, busy, unavailable, other.
    matches!(rc, 1 | 51 | 52 | 80)
}

fn is_timeout_error(err: &ldap3::LdapError) -> bool {
    match err {
        ldap3::LdapError::Io { source } => source.kind() == std::io::ErrorKind::TimedOut,
        other => other.to_string().to_ascii_lowercase().contains("timeout"),
    }
}

/// Binds when needed, then searches. Runs on the caller's worker thread;
/// `did_bind` is set once a bind is sent.
pub(super) fn run_search(
    start: Start,
    uri: &str,
    bind_dn: &str,
    bind_pw: &str,
    request: SearchRequest,
    op_timeout: Duration,
    did_bind: &AtomicBool,
) -> Outcome {
    let reused = matches!(start, Start::Pooled(_));
    let mut ldap = match start {
        Start::Pooled(Conn::Ldap(c)) => c,
        #[cfg(any(test, feature = "test-support"))]
        Start::Pooled(Conn::Fake(_)) => {
            return Outcome::Broken("fake connection outside a FakeDirectory".into())
        }
        Start::Fresh(settings) => {
            let mut fresh = match LdapConn::with_settings(settings, uri) {
                Ok(c) => c,
                Err(e) if is_timeout_error(&e) => return Outcome::Stalled(format!("connect: {e}")),
                Err(e) => return Outcome::Broken(format!("connect: {e}")),
            };
            did_bind.store(true, Ordering::Relaxed);
            match fresh.with_timeout(op_timeout).simple_bind(bind_dn, bind_pw) {
                Ok(res) if res.rc == 0 => Box::new(fresh),
                Ok(res) if is_passing_trouble(res.rc) => {
                    return Outcome::Broken(format!("bind: {res}"))
                }
                Ok(res) => return Outcome::BindRefused(format!("bind refused: {res}")),
                Err(e) if is_timeout_error(&e) => return Outcome::Stalled(format!("bind: {e}")),
                Err(e) => return Outcome::Broken(format!("bind: {e}")),
            }
        }
    };

    match ldap
        .with_timeout(op_timeout)
        .search(&request.base, request.scope, &request.filter, request.attrs)
    {
        Ok(SearchResult(entries, res)) if res.rc == 0 => Outcome::Answered(
            entries.into_iter().map(SearchEntry::construct).collect(),
            Conn::Ldap(ldap),
        ),
        // strongerAuthRequired (session expired), busy, unavailable; plus
        // insufficientAccessRights on a reused bind (rebind once to pick up
        // restored group rights, while a fresh bind keeps Rejected so older
        // servers without directoryRevision still settle on their timer).
        Ok(SearchResult(_, res)) if matches!(res.rc, 8 | 51 | 52) || (res.rc == 50 && reused) => {
            Outcome::Broken(format!("search: {res}"))
        }
        // Any other code, sizeLimitExceeded included: a partial list is no list.
        Ok(SearchResult(_, res)) => {
            Outcome::Rejected(format!("search: {res}"), Conn::Ldap(ldap))
        }
        Err(e) if is_timeout_error(&e) => Outcome::Stalled(format!("search: {e}")),
        Err(e) => Outcome::Broken(format!("search: {e}")),
    }
}

/// Waits after each refused bind in a row. A directory policy (lockout, login
/// hours, allowed networks) looks exactly like a wrong password, and asking
/// again at once is what locks an account.
const BIND_RETRY_SECS: [u64; 3] = [60, 300, 900];

/// A refused bind, remembered so that no caller repeats it too soon.
#[derive(Debug)]
pub(super) struct BindRefusal {
    creds: u64,
    refusals: usize,
    retry_at: Instant,
    message: String,
}

impl BindRefusal {
    pub fn after(previous: Option<&Self>, creds: u64, message: &str, now: Instant) -> Self {
        let refusals = previous.filter(|p| p.creds == creds).map_or(1, |p| p.refusals + 1);
        let step = (refusals - 1).min(BIND_RETRY_SECS.len() - 1);
        Self {
            creds,
            refusals,
            retry_at: now + Duration::from_secs(BIND_RETRY_SECS[step]),
            message: message.to_string(),
        }
    }

    /// The reason not to bind now. None lets this caller try, and holds back
    /// the others until its answer is in.
    pub fn hold_back(&mut self, creds: u64, now: Instant) -> Option<String> {
        if self.creds != creds {
            return None;
        }
        if now < self.retry_at {
            let secs = self.retry_at.saturating_duration_since(now).as_secs();
            return Some(format!("{}; next try in {secs}s", self.message));
        }
        self.retry_at = now + Duration::from_secs(BIND_RETRY_SECS[0]);
        None
    }
}

/// Tells credentials apart, so a corrected password is tried at once.
pub(super) fn creds_key(bind_dn: &str, bind_pw: &str) -> u64 {
    let mut h = DefaultHasher::new();
    (bind_dn, bind_pw).hash(&mut h);
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_bind_waits_longer_each_time() {
        let key = creds_key("cn=svc", "wrong");
        let mut now = Instant::now();
        let mut refusal: Option<BindRefusal> = None;
        for wait in [60, 300, 900, 900] {
            let mut next = BindRefusal::after(refusal.as_ref(), key, "bind refused", now);
            let early = now + Duration::from_secs(wait - 1);
            assert!(next.hold_back(key, early).is_some(), "must wait {wait}s");
            now += Duration::from_secs(wait);
            assert!(next.hold_back(key, now).is_none(), "may retry after {wait}s");
            assert!(next.hold_back(key, now).is_some(), "one caller retries, not all");
            refusal = Some(next);
        }
    }

    #[test]
    fn corrected_password_is_tried_at_once() {
        let now = Instant::now();
        let wrong = creds_key("cn=svc", "wrong");
        let right = creds_key("cn=svc", "right");
        let mut refusal = BindRefusal::after(None, wrong, "bind refused", now);
        assert!(refusal.hold_back(wrong, now).is_some());
        assert!(refusal.hold_back(right, now).is_none());
    }

    /// Answers one bind and one search with these result codes. The search also
    /// gets one entry, so an accepted partial list would show.
    fn server(bind_rc: u8, search_rc: u8) -> String {
        use std::io::{Read, Write};
        fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag, u8::try_from(content.len()).unwrap()];
            out.extend_from_slice(content);
            out
        }
        fn message(id: u8, op: &[u8]) -> Vec<u8> {
            tlv(0x30, &[&[0x02, 0x01, id], op].concat())
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let uri = format!("ldap://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else { return };
            let mut head = [0u8; 2];
            while stream.read_exact(&mut head).is_ok() {
                let mut body = vec![0u8; usize::from(head[1])];
                if stream.read_exact(&mut body).is_err() {
                    return;
                }
                let (id, op) = (body[2], body[3]);
                let (tag, rc) = match op {
                    0x60 => (0x61, bind_rc),
                    0x63 => (0x65, search_rc),
                    _ => return,
                };
                let mut reply = Vec::new();
                if op == 0x63 {
                    let entry = [tlv(0x04, b"uid=alice,dc=t"), tlv(0x30, &[])].concat();
                    reply = message(id, &tlv(0x64, &entry));
                }
                reply.extend(message(id, &tlv(tag, &[0x0a, 0x01, rc, 0x04, 0x00, 0x04, 0x00])));
                if stream.write_all(&reply).is_err() {
                    return;
                }
            }
        });
        uri
    }

    /// What one search over a fresh connection comes to.
    fn outcome(bind_rc: u8, search_rc: u8) -> String {
        let request = SearchRequest {
            base: "dc=t".into(),
            scope: Scope::Subtree,
            filter: "(objectClass=*)".into(),
            attrs: vec!["1.1".into()],
        };
        let uri = server(bind_rc, search_rc);
        let start = Start::Fresh(LdapConnSettings::new());
        let wait = Duration::from_secs(5);
        match run_search(start, &uri, "cn=svc", "pw", request, wait, &AtomicBool::new(false)) {
            Outcome::Answered(entries, _) => format!("{} entries", entries.len()),
            Outcome::Rejected(..) => "rejected".into(),
            Outcome::BindRefused(_) => "bind refused".into(),
            Outcome::Broken(_) => "broken".into(),
            Outcome::Stalled(_) => "stalled".into(),
        }
    }

    #[test]
    fn result_codes_of_a_real_server_are_told_apart() {
        assert_eq!(outcome(0, 0), "1 entries");
        // Wrong password, locked account: never tried again on the spot.
        for rc in [48, 49, 50, 53] {
            assert_eq!(outcome(rc, 0), "bind refused", "bind code {rc}");
        }
        for rc in [1, 51, 52, 80] {
            assert_eq!(outcome(rc, 0), "broken", "bind code {rc}");
        }
        // Size and time limits: a partial list is no list.
        for rc in [3, 4, 11, 32, 50] {
            assert_eq!(outcome(0, rc), "rejected", "search code {rc}");
        }
        for rc in [8, 51, 52] {
            assert_eq!(outcome(0, rc), "broken", "search code {rc}");
        }
    }
}
