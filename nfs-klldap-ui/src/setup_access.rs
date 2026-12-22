//! First-run access: the setup token and the cookie it is exchanged for.
//!
//! The token exists in memory and in the container log, never on disk. The
//! cookies are kept as SHA-256 in a 0600 sidecar beside nfs-klldap.conf, so
//! that a restart during the first run does not ask for the link again.

use nfs_klldap_config::atomic_write_secret;
use rand::{rngs::OsRng, Rng};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime};
use subtle::ConstantTimeEq;

use crate::auth::{hex_encode, token_hash};

const SIDECAR_FILENAME: &str = "webui-setup";
/// 32 characters that cannot be mistaken for each other: no 0/O and no 1/I.
const TOKEN_ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
/// 16 characters of 5 bits each: 80 random bits.
const TOKEN_LEN: usize = 16;
/// How long the setup link opens the first run in one browser.
pub const SETUP_COOKIE_TTL: Duration = Duration::from_secs(3600);

#[derive(Default)]
struct Inner {
    /// SHA-256 of the current token. None accepts no token at all.
    token: Option<String>,
    /// SHA-256 of each cookie value, with its expiry in unix seconds.
    cookies: HashMap<String, u64>,
}

pub struct SetupAccess {
    sidecar: PathBuf,
    inner: Mutex<Inner>,
}

impl SetupAccess {
    /// `open` says whether the first run still has something to do: the setup
    /// page, or the localhost password. Then this makes a token and returns it for
    /// the log. Otherwise there is no token, and leftovers are removed.
    pub fn new(config_path: impl AsRef<Path>, open: bool) -> (Self, Option<String>) {
        let parent = config_path.as_ref().parent().unwrap_or_else(|| Path::new("."));
        let access = Self {
            sidecar: parent.join(SIDECAR_FILENAME),
            inner: Mutex::new(Inner::default()),
        };
        if !open {
            access.finish();
            return (access, None);
        }
        let token = new_token();
        {
            let mut inner = access.lock();
            inner.token = Some(token_hash(&normalize(&token)));
            inner.cookies = load_cookies(&access.sidecar);
        }
        (access, Some(token))
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Swaps the token for a cookie value; None when it is not the current
    /// token. It stays valid until setup ends, so an expired cookie or a second
    /// browser needs no restart. The caller limits the tries.
    pub fn exchange(&self, submitted: &str) -> Option<String> {
        let mut inner = self.lock();
        // Both sides are hashes of equal length, compared in constant time.
        let given = token_hash(&normalize(submitted));
        let matches = inner
            .token
            .as_ref()
            .is_some_and(|expected| bool::from(expected.as_bytes().ct_eq(given.as_bytes())));
        if !matches {
            return None;
        }

        let mut raw = [0u8; 32];
        OsRng.fill(&mut raw);
        let cookie = hex_encode(&raw);
        let now = unix_now();
        inner.cookies.retain(|_, expires| *expires > now);
        inner
            .cookies
            .insert(token_hash(&cookie), now + SETUP_COOKIE_TTL.as_secs());
        self.save_cookies(&inner.cookies);
        Some(cookie)
    }

    /// True for a cookie value this host issued that has not expired.
    pub fn is_valid(&self, cookie: &str) -> bool {
        self.lock()
            .cookies
            .get(&token_hash(cookie))
            .is_some_and(|expires| *expires > unix_now())
    }

    /// Ends first-run access: no token, no cookies, no sidecar.
    pub fn finish(&self) {
        let mut inner = self.lock();
        inner.token = None;
        inner.cookies.clear();
        if let Err(e) = fs::remove_file(&self.sidecar) {
            if e.kind() != std::io::ErrorKind::NotFound {
                eprintln!("WARN: could not remove {}: {e}", self.sidecar.display());
            }
        }
    }

    fn save_cookies(&self, cookies: &HashMap<String, u64>) {
        let saved = serde_json::to_vec(cookies)
            .map_err(std::io::Error::from)
            .and_then(|json| atomic_write_secret(&self.sidecar, &json));
        if let Err(e) = saved {
            eprintln!(
                "WARN: could not save {}: {e}. After a restart, open the newest setup link.",
                self.sidecar.display()
            );
        }
    }
}

/// Unexpired cookies from the previous WebUI process. An unreadable file means
/// none, and the token is asked for again.
fn load_cookies(sidecar: &Path) -> HashMap<String, u64> {
    let now = unix_now();
    let mut cookies: HashMap<String, u64> = fs::read(sidecar)
        .ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or_default();
    cookies.retain(|_, expires| *expires > now);
    cookies
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A new token in groups of four, as in ABCD-EFGH-JKLM-NPQR.
fn new_token() -> String {
    let mut token = String::with_capacity(TOKEN_LEN + TOKEN_LEN / 4);
    for i in 0..TOKEN_LEN {
        if i > 0 && i % 4 == 0 {
            token.push('-');
        }
        token.push(TOKEN_ALPHABET[OsRng.gen_range(0..TOKEN_ALPHABET.len())] as char);
    }
    token
}

/// Takes the token alone or the whole link. Case, dashes and spaces do not matter.
fn normalize(submitted: &str) -> String {
    let token = submitted
        .rsplit_once("token=")
        .map_or(submitted, |(_, token)| token);
    token
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// The log line with the setup link, once per address of this WebUI.
fn setup_line(urls: &[String], token: &str) -> String {
    let links: Vec<String> = urls
        .iter()
        .map(|url| format!("{url}/setup?token={token}"))
        .collect();
    format!("Finish setup here: {}", links.join("  or  "))
}

/// Prints the setup link where `docker logs` shows it. The supervisor sends
/// this process's stdout to a file, so the line also goes to the supervisor's
/// own stdout, which is the container log.
pub fn announce(urls: &[String], token: &str) {
    let line = setup_line(urls, token);
    println!("\n{line}");

    let container_log = format!("/proc/{}/fd/1", std::os::unix::process::parent_id());
    if fs::read_link(&container_log).ok() == fs::read_link("/proc/self/fd/1").ok() {
        return;
    }
    // Its own thread: a pipe that nobody reads would block the write.
    std::thread::spawn(move || {
        let written = OpenOptions::new()
            .append(true)
            .open(&container_log)
            .and_then(|mut log| log.write_all(format!("{line}\n").as_bytes()));
        if let Err(e) = written {
            eprintln!("WARN: could not write the setup link to the container log: {e}");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn open_access(dir: &tempfile::TempDir) -> (SetupAccess, String) {
        let (access, token) = SetupAccess::new(dir.path().join("nfs-klldap.conf"), true);
        (access, token.expect("an open first run has a token"))
    }

    #[test]
    fn token_is_long_random_and_easy_to_type() {
        let tmp = tempfile::tempdir().unwrap();
        let (access, token) = open_access(&tmp);
        assert_eq!(normalize(&token).len(), TOKEN_LEN);
        assert_eq!(token.len(), TOKEN_LEN + 3, "{token}");
        assert_ne!(token, open_access(&tmp).1, "every start makes a new token");

        let typed = format!("  {} ", token.to_lowercase().replace('-', " "));
        assert!(access.exchange(&typed).is_some(), "case, dashes and spaces do not matter");
        let link = format!("https://nas.test:9630/setup?token={token}");
        assert!(access.exchange(&link).is_some(), "the whole link may be pasted");
    }

    #[test]
    fn the_log_line_has_one_link_for_each_address() {
        let urls = ["https://nas.test:9630".to_string(), "https://192.0.2.7:9630".to_string()];
        assert_eq!(
            setup_line(&urls, "ABCD-EFGH"),
            "Finish setup here: https://nas.test:9630/setup?token=ABCD-EFGH  or  \
             https://192.0.2.7:9630/setup?token=ABCD-EFGH"
        );
    }

    #[test]
    fn wrong_and_empty_tokens_get_the_same_refusal() {
        let tmp = tempfile::tempdir().unwrap();
        let (access, _token) = open_access(&tmp);
        for wrong in ["", "-", "AAAA-AAAA-AAAA-AAAA", "not a token"] {
            assert_eq!(access.exchange(wrong), None, "{wrong:?}");
        }
        assert!(!access.is_valid(""));
        assert!(!access.is_valid("made-up"));
    }

    #[test]
    fn a_cookie_survives_the_restart_but_the_old_token_does_not() {
        let tmp = tempfile::tempdir().unwrap();
        let (before, old_token) = open_access(&tmp);
        let cookie = before.exchange(&old_token).unwrap();

        let sidecar = tmp.path().join(SIDECAR_FILENAME);
        let raw = fs::read_to_string(&sidecar).unwrap();
        assert!(!raw.contains(&cookie), "only the hash is stored: {raw}");
        assert!(!raw.contains(&old_token) && !raw.contains(&normalize(&old_token)));
        let mode = fs::metadata(&sidecar).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        let (after, _new_token) = open_access(&tmp);
        assert!(after.is_valid(&cookie));
        assert_eq!(after.exchange(&old_token), None);
    }

    #[test]
    fn expired_cookies_are_refused_and_not_loaded() {
        let tmp = tempfile::tempdir().unwrap();
        let sidecar = tmp.path().join(SIDECAR_FILENAME);
        fs::write(&sidecar, format!("{{\"{}\":1}}", token_hash("old"))).unwrap();
        let (access, _token) = open_access(&tmp);
        assert!(!access.is_valid("old"));
        assert!(access.lock().cookies.is_empty());
    }

    #[test]
    fn finishing_ends_the_token_the_cookies_and_the_file() {
        let tmp = tempfile::tempdir().unwrap();
        let (access, token) = open_access(&tmp);
        let cookie = access.exchange(&token).unwrap();
        access.finish();
        assert!(!access.is_valid(&cookie));
        assert_eq!(access.exchange(&token), None);
        assert!(!tmp.path().join(SIDECAR_FILENAME).exists());
    }

    #[test]
    fn a_finished_host_gets_no_token_and_loses_leftovers() {
        let tmp = tempfile::tempdir().unwrap();
        let (before, token) = open_access(&tmp);
        let cookie = before.exchange(&token).unwrap();

        let (access, none) = SetupAccess::new(tmp.path().join("nfs-klldap.conf"), false);
        assert!(none.is_none(), "nothing to print");
        assert!(!access.is_valid(&cookie));
        assert_eq!(access.exchange(""), None);
        assert!(!tmp.path().join(SIDECAR_FILENAME).exists());
    }

    #[test]
    fn a_cookie_runs_out_while_the_webui_runs() {
        let tmp = tempfile::tempdir().unwrap();
        let (access, token) = open_access(&tmp);
        let cookie = access.exchange(&token).unwrap();
        assert!(access.is_valid(&cookie));
        for expires in access.lock().cookies.values_mut() {
            *expires = unix_now();
        }
        assert!(!access.is_valid(&cookie));
    }
}
