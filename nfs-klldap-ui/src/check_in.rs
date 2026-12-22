//! Check-in: tells KLLDAP that this host exists and which shares it serves.
//! It only reads the config, so no failure here can touch a share.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, Request, Uri};
use hyper_util::rt::TokioIo;
use nfs_klldap_config::MountinfoSnapshot;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{watch, Notify};
use tokio::time::Instant;

use crate::web::share_list::{share_list, ShareInfo};
use crate::web::AppState;

// What KLLDAP expects on the wire.
// An open page that tells KLLDAP's web address apart from other web servers.
const PROBE_PATH: &str = "/settings";
const PROBE_FIELD: &str = "password_reset_enabled";
const HTTPS_PORT: u16 = 443;
const KLLDAP_HTTP_PORT: u16 = 17170;
pub(crate) const PLAIN_HTTP_WARNING: &str = "This address is not encrypted. The service \
     account's password can be read on your network.";
const LOGIN_PATH: &str = "/auth/simple/login";
const GRAPHQL_PATH: &str = "/api/graphql";
const LOGIN_USER_FIELD: &str = "username";
const LOGIN_PASSWORD_FIELD: &str = "password";
const LOGIN_TOKEN_FIELD: &str = "token";
const LOGIN_MFA_FIELD: &str = "mfaEnrollmentRequired";
const TOKEN_SCHEME: &str = "Bearer";
const MUTATION: &str = "checkInNfsHost";
const INPUT_TYPE: &str = "NfsHostCheckInInput";
const QUERY: &str = "mutation($input: NfsHostCheckInInput!) \
                     { checkInNfsHost(input: $input) { ok warnings } }";
const NO_PERMISSION: &str = "You can't check in a host with this account.";
const MAX_SHARES: usize = 64;
const MAX_NAME_CHARS: usize = 255;
const MAX_PSEUDO_CHARS: usize = 1024;

// Passwords and host names that mean setup is not finished.
const PLACEHOLDER_PASSWORDS: [&str; 2] = ["CHANGE_THIS_TO_A_STRONG_SECRET", "SET_ME"];
const PLACEHOLDER_LDAP_HOST: &str = "klldap.example.com";
const PLACEHOLDER_HOST_NAME: &str = "your-container-hostname";

/// The revision is KLLDAP's own: a whole number that fits 64 bits.
fn is_revision(text: &str) -> bool {
    text.bytes().all(|b| b.is_ascii_digit()) && text.parse::<u64>().is_ok()
}

/// True for the error an older KLLDAP gives. Kept loose across versions.
fn is_unknown_mutation(message: &str) -> bool {
    message.contains("Unknown") && (message.contains(MUTATION) || message.contains(INPUT_TYPE))
}

/// What the search for a blank klldap_web_url found.
#[derive(Clone, Default, PartialEq, Debug)]
pub(crate) enum WebAddress {
    #[default]
    NotSearched,
    Secure(String),
    /// Only plain http answered, so the admin has to save it first.
    PlainOnly(String),
    NotFound,
}

/// Handle for asking for a check-in and reading how the last one went.
#[derive(Clone)]
pub struct CheckIn {
    revision: Arc<watch::Sender<Option<String>>>,
    poke: Arc<Notify>,
    status: Arc<Mutex<Option<String>>>,
    address: Arc<Mutex<WebAddress>>,
    offered: Arc<Mutex<Option<bool>>>,
}

impl Default for CheckIn {
    fn default() -> Self {
        Self {
            revision: Arc::new(watch::Sender::new(None)),
            poke: Arc::new(Notify::new()),
            status: Arc::new(Mutex::new(None)),
            address: Arc::default(),
            offered: Arc::new(Mutex::new(None)),
        }
    }
}

/// Shown in the Settings panel and logged once when KLLDAP predates the
/// NFS-host list (no directoryRevision). The shares work without it.
pub(crate) const KLLDAP_NO_HOST_LIST: &str =
    "This KLLDAP has no list of NFS servers; needs KLLDAP 0.8.6+. The shares work without it.";

impl CheckIn {
    /// Asks for a check-in that reports this KLLDAP revision. Cheap to call
    /// often: calls close together are joined.
    pub fn check_in_now(&self, revision: &str) {
        if is_revision(revision) {
            self.revision.send_replace(Some(revision.to_string()));
        }
    }

    /// One line for the Overview page; None while there is nothing to say.
    pub fn status_line(&self) -> Option<String> {
        self.status
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Read by the Settings page while klldap_web_url is blank.
    pub(crate) fn web_address(&self) -> WebAddress {
        self.address
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn set_web_address(&self, address: WebAddress) {
        *self.address.lock().unwrap_or_else(|p| p.into_inner()) = address;
    }

    fn set_status(&self, line: Option<String>) {
        *self.status.lock().unwrap_or_else(|p| p.into_inner()) = line;
    }

    /// Wakes the check-in loop right away (e.g. after a share list reload).
    pub(crate) fn poke(&self) {
        self.poke.notify_one();
    }

    /// Drops any standing status line and wakes the check-in loop right away
    /// so a newly saved klldap_web_url or share list is applied immediately
    /// without waiting for the next timer tick.
    pub(crate) fn clear_status(&self) {
        self.set_status(None);
        self.poke();
    }

    /// Records whether the directory offers a revision, so the Settings panel
    /// and the log can note a pre-0.8.6 KLLDAP. None (not asked yet, or a
    /// failed/unreachable read) is ignored, so a swapped client or a down
    /// server never clears the flag or re-logs the line.
    pub fn note_revision_offered(&self, offered: Option<bool>) {
        let Some(has) = offered else { return };
        let mut slot = self.offered.lock().unwrap_or_else(|p| p.into_inner());
        let was = *slot;
        *slot = Some(has);
        if !has && was != Some(false) {
            eprintln!("INFO: check-in: {KLLDAP_NO_HOST_LIST}");
        }
    }

    /// True once KLLDAP has answered but offers no NFS-host list (before 0.8.6).
    pub fn klldap_lacks_host_list(&self) -> bool {
        *self.offered.lock().unwrap_or_else(|p| p.into_inner()) == Some(false)
    }
}

/// What one check-in would send, read fresh from the running config.
struct Job {
    web_url: Option<String>,
    ldap_uri: String,
    bind_identity: String,
    password: String,
    host_name: String,
    shares: Vec<ShareInfo>,
}

type Source = Arc<dyn Fn() -> Job + Send + Sync>;

#[derive(Clone, Copy)]
struct Timings {
    connect: Duration,
    exchange: Duration,
    join: Duration,
    probe: Duration,
    tick: Duration,
    retry_first: Duration,
    retry_max: Duration,
    refresh: Duration,
    body_cap: usize,
}

impl Default for Timings {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            exchange: Duration::from_secs(30),
            join: Duration::from_secs(2),
            probe: Duration::from_secs(5),
            tick: Duration::from_secs(15),
            retry_first: Duration::from_secs(60),
            retry_max: Duration::from_secs(15 * 60),
            refresh: Duration::from_secs(12 * 60 * 60),
            body_cap: 64 * 1024,
        }
    }
}

/// Starts the check-in loop and returns at once. `use_klldap` is false on a
/// plain NFS server, where nothing runs and nothing is logged.
pub(crate) fn start(state: &AppState, trusted: &[CertificateDer<'static>], use_klldap: bool) {
    if !use_klldap {
        return;
    }
    let source_state = state.clone();
    let source: Source = Arc::new(move || job_from(&source_state));
    let checker = Checker::new(state.check_in.clone(), trusted, Timings::default(), source);
    let revisions = state.check_in.revision.subscribe();
    tokio::spawn(checker.run(revisions));
}

fn job_from(state: &AppState) -> Job {
    // Clone so that no lock is held while filesystems are probed.
    let cfg = state
        .config
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    let snap = MountinfoSnapshot::capture(state.fs_probe_mountinfo_path.as_deref());
    let mut shares = share_list(&cfg, &state.acl_caps, &snap);
    for share in &mut shares {
        if share.security.trim().is_empty() {
            share.security = nfs_klldap_config::GANESHA_DEFAULT_SECTYPE.to_string();
        }
    }
    let (bind_identity, password) = crate::config::ldap_service_creds(&cfg);
    // An empty password keeps the loop quiet if a reload turns standalone on.
    let password = if cfg.standalone {
        String::new()
    } else {
        password
    };
    Job {
        web_url: cfg.klldap_web_url,
        ldap_uri: cfg.ldap_uri,
        bind_identity,
        password,
        host_name: state.keytab_hostname.clone(),
        shares,
    }
}

/// The address used when klldap_web_url is blank.
pub(crate) fn default_web_url(ldap_uri: &str) -> Option<String> {
    let host = nfs_klldap_config::extract_host_from_uri(ldap_uri.trim());
    if host.is_empty() {
        None
    } else if host.contains(':') {
        Some(format!("https://[{host}]"))
    } else {
        Some(format!("https://{host}"))
    }
}

#[derive(Clone, PartialEq)]
struct Target {
    tls: bool,
    host: String,
    port: u16,
    authority: String,
    base: String,
}

impl Target {
    fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let full = if text.contains("://") {
            text.to_string()
        } else {
            format!("https://{text}")
        };
        let uri: Uri = full.parse().ok()?;
        let tls = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => return None,
        };
        let authority = uri.authority()?;
        // A password inside the address would end up in logs.
        if authority.as_str().contains('@') {
            return None;
        }
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if host.is_empty() {
            return None;
        }
        Some(Self {
            tls,
            host: host.to_string(),
            port: authority.port_u16().unwrap_or(if tls { 443 } else { 80 }),
            authority: authority.as_str().to_string(),
            base: uri.path().trim_end_matches('/').to_string(),
        })
    }

    /// The same host on another scheme and port.
    fn at(&self, tls: bool, port: u16) -> Self {
        let name = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let authority = if tls && port == HTTPS_PORT {
            name
        } else {
            format!("{name}:{port}")
        };
        Self {
            tls,
            port,
            authority,
            ..self.clone()
        }
    }

    fn url(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        format!("{scheme}://{}{}", self.authority, self.base)
    }
}

/// The sign-in name in a bind DN (`uid=name,...`) or a bare name.
fn username_from_bind(bind: &str) -> Option<String> {
    let bind = bind.trim();
    if !bind.contains('=') {
        return (!bind.is_empty()).then(|| bind.to_string());
    }
    let (attribute, rest) = bind.split_once('=')?;
    if !attribute.trim().eq_ignore_ascii_case("uid") {
        return None;
    }
    let mut value = Vec::new();
    // Length up to the last byte that trailing-space trimming must keep.
    let mut kept = 0;
    let mut bytes = rest.trim_start().bytes();
    while let Some(b) = bytes.next() {
        match b {
            b',' => break,
            b'+' => return None,
            b'\\' => {
                let first = bytes.next()?;
                if first.is_ascii_hexdigit() {
                    let pair = [first, bytes.next()?];
                    let pair = std::str::from_utf8(&pair).ok()?;
                    value.push(u8::from_str_radix(pair, 16).ok()?);
                } else {
                    value.push(first);
                }
                kept = value.len();
            }
            b' ' => value.push(b),
            _ => {
                value.push(b);
                kept = value.len();
            }
        }
    }
    value.truncate(kept);
    String::from_utf8(value).ok().filter(|v| !v.is_empty())
}

/// Server text made safe for one log or page line.
fn clip(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(200).collect()
}

/// The shares KLLDAP will take, and whether any had to be left out.
fn share_input(shares: &[ShareInfo]) -> (Vec<Value>, bool) {
    let fits = |text: &str, max: usize| !text.is_empty() && text.chars().count() <= max;
    let list: Vec<Value> = shares
        .iter()
        .filter(|s| {
            fits(&s.name, MAX_NAME_CHARS)
                && fits(&s.pseudo, MAX_PSEUDO_CHARS)
                && fits(&s.security, MAX_NAME_CHARS)
        })
        .take(MAX_SHARES)
        .map(|s| {
            json!({
                "name": s.name,
                "pseudo": s.pseudo,
                "security": s.security,
                "rw": s.rw,
                "acl": s.acl,
            })
        })
        .collect();
    let left_out = list.len() < shares.len();
    (list, left_out)
}

enum Outcome {
    /// KLLDAP took the check-in; holds its warnings.
    Done(Vec<String>),
    /// No further attempt until the address or credentials change.
    Stop(String),
    /// KLLDAP said no to this one; try again at the next trigger.
    Refused(String),
    /// A passing fault; try again after a growing delay.
    Later(String),
}

struct Reply {
    status: u16,
    body: Vec<u8>,
}

/// Aborts the connection task when the exchange ends or times out.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn send<S>(io: S, request: Request<Body>, cap: usize) -> Result<Reply, String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|e| e.to_string())?;
    let _connection = AbortOnDrop(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let response = sender
        .send_request(request)
        .await
        .map_err(|e| e.to_string())?;
    let status = response.status().as_u16();
    let body = axum::body::to_bytes(Body::new(response.into_body()), cap)
        .await
        .map_err(|_| "the answer was too long or cut off".to_string())?;
    Ok(Reply {
        status,
        body: body.to_vec(),
    })
}

/// Sign-in name and password, with the address they are for.
#[derive(Clone, PartialEq)]
struct Account {
    target: Target,
    user: String,
    password: String,
}

struct Checker {
    handle: CheckIn,
    tls_config: Result<Arc<rustls::ClientConfig>, String>,
    timings: Timings,
    source: Source,
    account: Option<Account>,
    token: Option<String>,
    stopped: bool,
    /// Host name and share list of the last answered attempt.
    sent: Option<String>,
    refresh_at: Option<Instant>,
    retry_at: Option<Instant>,
    delay: Duration,
    logged: Option<String>,
    warned_http: bool,
    warned_shares: bool,
    /// The https address found for this ldap_uri.
    found: Option<(String, Target)>,
    /// The last ldap_uri searched in vain, and when to search again.
    missed: Option<(String, Instant)>,
    probe_delay: Duration,
    /// The https and http ports tried, in that order.
    probe_ports: (u16, u16),
}

impl Checker {
    fn new(
        handle: CheckIn,
        trusted: &[CertificateDer<'static>],
        timings: Timings,
        source: Source,
    ) -> Self {
        Self {
            handle,
            tls_config: nfs_klldap_identity::ldap::trust::verifying_client_config(trusted),
            timings,
            source,
            account: None,
            token: None,
            stopped: false,
            sent: None,
            refresh_at: None,
            retry_at: None,
            delay: timings.retry_first,
            logged: None,
            warned_http: false,
            warned_shares: false,
            found: None,
            missed: None,
            probe_delay: timings.retry_first,
            probe_ports: (HTTPS_PORT, KLLDAP_HTTP_PORT),
        }
    }

    async fn run(mut self, mut revisions: watch::Receiver<Option<String>>) {
        let poke = self.handle.poke.clone();
        loop {
            let (mut called, poked) = tokio::select! {
                changed = revisions.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    tokio::time::sleep(self.timings.join).await;
                    (true, false)
                }
                _ = poke.notified() => (true, true),
                _ = tokio::time::sleep(self.timings.tick) => (false, false),
            };
            called |= revisions.has_changed().unwrap_or(false);
            let revision = revisions.borrow_and_update().clone();
            if poked {
                self.retry_at = None;
                self.missed = None;
            }
            self.step(revision, called).await;
        }
    }

    /// Checks in if one is due. Without a revision it does nothing at all.
    async fn step(&mut self, revision: Option<String>, called: bool) {
        let Some(revision) = revision else { return };
        let source = self.source.clone();
        let Ok(job) = tokio::task::spawn_blocking(move || source()).await else {
            return;
        };

        let password = job.password.trim();
        let unfinished = job.bind_identity.trim().is_empty()
            || password.is_empty()
            || PLACEHOLDER_PASSWORDS.contains(&password)
            || nfs_klldap_config::extract_host_from_uri(&job.ldap_uri)
                .eq_ignore_ascii_case(PLACEHOLDER_LDAP_HOST)
            || job.host_name.is_empty()
            || job.host_name.starts_with(PLACEHOLDER_HOST_NAME);
        if unfinished {
            self.handle.set_status(None);
            return;
        }

        let Some(user) = username_from_bind(&job.bind_identity) else {
            self.report(
                "Cannot check in: in Settings, write sssd.bind_dn as \
                 uid=name,ou=people,dc=... or as the name alone."
                    .into(),
            );
            return;
        };
        let saved = job
            .web_url
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty());
        let target = match saved {
            Some(address) => {
                self.found = None;
                self.missed = None;
                self.handle.set_web_address(WebAddress::NotSearched);
                let Some(target) = Target::parse(address) else {
                    self.report(
                        "Cannot check in: klldap_web_url is not a web address. In Settings, \
                         write it like https://klldap.example.com, or leave it blank."
                            .into(),
                    );
                    return;
                };
                target
            }
            None => match self.find_web_address(&job.ldap_uri).await {
                Some(target) => target,
                None => return,
            },
        };

        let account = Account {
            target,
            user,
            password: job.password.clone(),
        };
        if self.account.as_ref() != Some(&account) {
            self.account = Some(account.clone());
            self.token = None;
            self.stopped = false;
            self.sent = None;
            self.retry_at = None;
            self.delay = self.timings.retry_first;
        }
        if self.stopped {
            if self.handle.status_line().is_none() {
                self.handle.set_status(self.logged.clone());
            }
            return;
        }

        let (shares, left_out) = share_input(&job.shares);
        let fingerprint = json!([job.host_name, shares]).to_string();
        let now = Instant::now();
        let due = match self.retry_at {
            Some(at) => now >= at,
            None => {
                called
                    || self.sent.as_ref() != Some(&fingerprint)
                    || !matches!(self.refresh_at, Some(at) if now < at)
            }
        };
        if !due {
            return;
        }
        if left_out && !self.warned_shares {
            self.warned_shares = true;
            eprintln!(
                "WARNING: check-in leaves out some shares (KLLDAP takes {MAX_SHARES}, with \
                 limits on name, pseudo path and security)"
            );
        }
        if !account.target.tls && !self.warned_http {
            self.warned_http = true;
            eprintln!("WARNING: klldap_web_url: {PLAIN_HTTP_WARNING}");
        }

        let input = json!({ "name": job.host_name, "revision": revision, "shares": shares });
        match self.attempt(&account, input).await {
            Outcome::Done(warnings) => {
                self.finished(now, fingerprint);
                let time = time::OffsetDateTime::now_utc();
                let mut said = "Checked in with KLLDAP".to_string();
                let noted = if warnings.is_empty() {
                    String::new()
                } else {
                    format!(". KLLDAP says: {}", clip(&warnings.join("; ")))
                };
                let line = format!(
                    "{said} at {:02}:{:02} UTC{noted}",
                    time.hour(),
                    time.minute()
                );
                said.push_str(&noted);
                self.log_once(said);
                self.handle.set_status(Some(line));
            }
            Outcome::Refused(line) => {
                self.finished(now, fingerprint);
                self.report(line);
            }
            Outcome::Stop(line) => {
                self.stopped = true;
                self.token = None;
                self.report(line);
            }
            Outcome::Later(line) => {
                self.retry_at = Some(Instant::now() + self.delay);
                self.delay = (self.delay * 2).min(self.timings.retry_max);
                self.report(line);
            }
        }
    }

    /// The https address, or None. A plain http one is only ever suggested.
    async fn find_web_address(&mut self, ldap_uri: &str) -> Option<Target> {
        if let Some((uri, target)) = &self.found {
            if uri == ldap_uri {
                return Some(target.clone());
            }
        }
        match &self.missed {
            Some((uri, again)) if uri == ldap_uri && Instant::now() < *again => return None,
            Some((uri, _)) if uri == ldap_uri => {}
            _ => self.probe_delay = self.timings.retry_first,
        }
        let base = default_web_url(ldap_uri).and_then(|u| Target::parse(&u))?;
        let secure = base.at(true, self.probe_ports.0);
        if self.is_klldap(&secure).await {
            self.found = Some((ldap_uri.to_string(), secure.clone()));
            self.missed = None;
            self.handle
                .set_web_address(WebAddress::Secure(secure.url()));
            return Some(secure);
        }
        let plain = base.at(false, self.probe_ports.1);
        if self.is_klldap(&plain).await {
            self.handle
                .set_web_address(WebAddress::PlainOnly(plain.url()));
            self.report(
                "Not checking in yet: confirm KLLDAP's web address in Settings (klldap_web_url)."
                    .into(),
            );
        } else {
            self.handle.set_web_address(WebAddress::NotFound);
            self.handle.set_status(None);
        }
        self.missed = Some((ldap_uri.to_string(), Instant::now() + self.probe_delay));
        self.probe_delay = (self.probe_delay * 2).min(self.timings.retry_max);
        None
    }

    /// Asks the open settings page, without credentials. A certificate that is
    /// not trusted counts as no answer.
    async fn is_klldap(&self, target: &Target) -> bool {
        let ask = self.exchange(target, "GET", PROBE_PATH, None, String::new());
        let Ok(Ok(reply)) = tokio::time::timeout(self.timings.probe, ask).await else {
            return false;
        };
        reply.status == 200
            && serde_json::from_slice::<Value>(&reply.body)
                .is_ok_and(|v| v.get(PROBE_FIELD).is_some())
    }

    fn finished(&mut self, now: Instant, fingerprint: String) {
        self.sent = Some(fingerprint);
        self.refresh_at = Some(now + self.timings.refresh);
        self.retry_at = None;
        self.delay = self.timings.retry_first;
    }

    fn report(&mut self, line: String) {
        self.log_once(line.clone());
        self.handle.set_status(Some(line));
    }

    fn log_once(&mut self, line: String) {
        if self.logged.as_ref() != Some(&line) {
            eprintln!("INFO: check-in: {line}");
            self.logged = Some(line);
        }
    }

    async fn attempt(&mut self, account: &Account, input: Value) -> Outcome {
        let body = json!({ "query": QUERY, "variables": { "input": input } }).to_string();
        // A second round happens only when GraphQL rejects the token.
        for _ in 0..2 {
            let token = match self.token.clone() {
                Some(token) => token,
                None => match self.sign_in(account).await {
                    Ok(token) => token,
                    Err(outcome) => return outcome,
                },
            };
            self.token = Some(token.clone());
            let reply = self
                .post(&account.target, GRAPHQL_PATH, Some(&token), body.clone())
                .await;
            match reply {
                Ok(reply) if reply.status == 401 => self.token = None,
                Ok(reply) => return self.read_answer(account, &reply),
                Err(why) => return unreachable_outcome(&account.target, &why),
            }
        }
        Outcome::Refused(format!(
            "KLLDAP at {} did not accept its own sign-in. Check for a proxy that drops the \
             Authorization header.",
            account.target.url()
        ))
    }

    /// Signs in. Only faults that cannot be a counted failure are retried,
    /// because SSSD shares the account's lockout counter.
    async fn sign_in(&self, account: &Account) -> Result<String, Outcome> {
        let mut body = serde_json::Map::new();
        body.insert(LOGIN_USER_FIELD.into(), account.user.clone().into());
        body.insert(LOGIN_PASSWORD_FIELD.into(), account.password.clone().into());
        let url = account.target.url();
        let reply = self
            .post(
                &account.target,
                LOGIN_PATH,
                None,
                Value::Object(body).to_string(),
            )
            .await
            .map_err(|why| unreachable_outcome(&account.target, &why))?;
        let answer: Value = serde_json::from_slice(&reply.body).unwrap_or(Value::Null);
        let user = &account.user;
        let body_lower = String::from_utf8_lossy(&reply.body).to_ascii_lowercase();
        let mfa_required = answer[LOGIN_MFA_FIELD] == Value::Bool(true)
            || (matches!(reply.status, 401 | 403)
                && (body_lower.contains("mfa enrollment required")
                    || body_lower.contains("totp code required")));
        if mfa_required {
            return Err(Outcome::Stop(format!(
                "KLLDAP wants account '{user}' to set up two-factor sign-in, so it cannot check \
                 in. In KLLDAP, add it to the lldap_mfa_disabled group (see KLLDAP's \
                 docs/mfa.md), then use Restart and apply."
            )));
        }
        let token = answer[LOGIN_TOKEN_FIELD].as_str().filter(|t| !t.is_empty());
        match (reply.status, token) {
            (200..=299, Some(token)) => Ok(token.to_string()),
            (429 | 500..=599, _) => Err(busy_outcome(&account.target)),
            (401 | 403, _) => Err(Outcome::Stop(format!(
                "KLLDAP refused the sign-in for account '{user}'. Check the bind password in \
                 Settings (SSSD) and whether KLLDAP has locked or limited the account, then use \
                 Restart and apply."
            ))),
            (300..=399, _) => Err(redirect_outcome(&account.target)),
            (status, _) => Err(Outcome::Later(format!(
                "{url} answered the sign-in with HTTP {status}, which does not look like KLLDAP. \
                 Set klldap_web_url in Settings to KLLDAP's web address. Trying again."
            ))),
        }
    }

    fn read_answer(&mut self, account: &Account, reply: &Reply) -> Outcome {
        if matches!(reply.status, 429 | 500..=599) {
            return busy_outcome(&account.target);
        }
        if (300..=399).contains(&reply.status) {
            return redirect_outcome(&account.target);
        }
        let answer: Value = serde_json::from_slice(&reply.body).unwrap_or(Value::Null);
        let messages: Vec<&str> = answer["errors"]
            .as_array()
            .map(|errors| {
                errors
                    .iter()
                    .filter_map(|e| e["message"].as_str())
                    .collect()
            })
            .unwrap_or_default();
        if answer["data"].is_null() && messages.iter().any(|m| is_unknown_mutation(m)) {
            return Outcome::Stop(
                "This KLLDAP does not accept check-ins yet. Update KLLDAP, then use Restart and \
                 apply."
                    .into(),
            );
        }
        if let Some(message) = messages.first() {
            if *message == NO_PERMISSION {
                // The next token will carry any group added since this one.
                self.token = None;
                return Outcome::Refused(format!(
                    "KLLDAP says account '{}' may not check in. In KLLDAP, add it to the \
                     lldap_strict_readonly group.",
                    account.user
                ));
            }
            return Outcome::Refused(format!("KLLDAP refused the check-in: {}", clip(message)));
        }
        let result = &answer["data"][MUTATION];
        match result["ok"].as_bool() {
            Some(true) => Outcome::Done(
                result["warnings"]
                    .as_array()
                    .map(|w| {
                        w.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default(),
            ),
            Some(false) => Outcome::Refused(
                "KLLDAP did not accept the check-in. Look at KLLDAP's log for the reason.".into(),
            ),
            None => Outcome::Later(format!(
                "{} did not answer like KLLDAP. Check klldap_web_url in Settings. Trying again.",
                account.target.url()
            )),
        }
    }

    async fn post(
        &self,
        target: &Target,
        path: &str,
        token: Option<&str>,
        body: String,
    ) -> Result<Reply, String> {
        tokio::time::timeout(
            self.timings.exchange,
            self.exchange(target, "POST", path, token, body),
        )
        .await
        .map_err(|_| "no answer in time".to_string())?
    }

    async fn exchange(
        &self,
        target: &Target,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: String,
    ) -> Result<Reply, String> {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("{}{path}", target.base))
            .header(header::HOST, target.authority.as_str())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("{TOKEN_SCHEME} {token}"));
        }
        let request = request
            .body(Body::from(body))
            .map_err(|_| "the request could not be built".to_string())?;

        let connect = TcpStream::connect((target.host.as_str(), target.port));
        let stream = tokio::time::timeout(self.timings.connect, connect)
            .await
            .map_err(|_| "no connection in time".to_string())?
            .map_err(|e| e.to_string())?;
        if !target.tls {
            return send(stream, request, self.timings.body_cap).await;
        }
        let config = self.tls_config.clone()?;
        let name = ServerName::try_from(target.host.clone())
            .map_err(|_| "the host name is not valid for TLS".to_string())?;
        let stream = tokio_rustls::TlsConnector::from(config)
            .connect(name, stream)
            .await
            .map_err(|e| e.to_string())?;
        send(stream, request, self.timings.body_cap).await
    }
}

fn unreachable_outcome(target: &Target, why: &str) -> Outcome {
    let url = target.url();
    let why = clip(why);
    Outcome::Later(if why.contains("certificate") {
        format!("KLLDAP's certificate at {url} is not trusted ({why}). Trying again.")
    } else {
        format!(
            "Cannot reach KLLDAP at {url} ({why}). Check that it is running, or set \
             klldap_web_url in Settings. Trying again."
        )
    })
}

fn busy_outcome(target: &Target) -> Outcome {
    Outcome::Later(format!("KLLDAP at {} is busy. Trying again.", target.url()))
}

fn redirect_outcome(target: &Target) -> Outcome {
    Outcome::Stop(format!(
        "{} sends visitors to another address, and check-in does not follow. Set klldap_web_url \
         in Settings to KLLDAP's final address.",
        target.url()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    type Seen = Arc<Mutex<Vec<String>>>;

    /// Serves one canned reply per connection; an empty reply stalls.
    async fn server(replies: Vec<String>) -> (String, Seen) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen: Seen = Arc::default();
        let log = seen.clone();
        tokio::spawn(async move {
            let mut replies = replies.into_iter();
            let mut stalled = Vec::new();
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let request = read_request(&mut socket).await;
                log.lock().unwrap().push(request);
                match replies.next() {
                    Some(reply) if reply.is_empty() => stalled.push(socket),
                    reply => {
                        let reply = reply.unwrap_or_else(|| plain(500, ""));
                        let _ = socket.write_all(reply.as_bytes()).await;
                        let _ = socket.shutdown().await;
                    }
                }
            }
        });
        (url, seen)
    }

    async fn read_request<S: AsyncReadExt + Unpin>(socket: &mut S) -> String {
        let mut data = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            let text = String::from_utf8_lossy(&data).into_owned();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head
                    .lines()
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if body.len() >= length {
                    return text;
                }
            }
            match socket.read(&mut buffer).await {
                Ok(0) | Err(_) => return text,
                Ok(n) => data.extend_from_slice(&buffer[..n]),
            }
        }
    }

    fn plain(status: u16, body: &str) -> String {
        format!(
            "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn chunked(status: u16, body: &str) -> String {
        let (a, b) = body.split_at(body.len() / 2);
        format!(
            "HTTP/1.1 {status} X\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
             {:x}\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\n\r\n",
            a.len(),
            b.len()
        )
    }

    fn token() -> String {
        plain(200, r#"{"token":"tok-1","refreshToken":"r"}"#)
    }

    const OK: &str = r#"{"data":{"checkInNfsHost":{"ok":true,"warnings":[]}}}"#;

    fn job(url: &str) -> Job {
        Job {
            web_url: Some(url.to_string()),
            ldap_uri: "ldaps://klldap.test:6360".into(),
            bind_identity: "uid=svc,ou=people,dc=test".into(),
            password: "pw-secret".into(),
            host_name: "nas.test".into(),
            shares: vec![ShareInfo {
                name: "media".into(),
                pseudo: "/media".into(),
                security: "krb5p".into(),
                rw: true,
                acl: false,
                acl_state: String::new(),
                navahi: false,
                collab_group: None,
            }],
        }
    }

    fn fast() -> Timings {
        Timings {
            connect: Duration::from_secs(2),
            probe: Duration::from_secs(1),
            exchange: Duration::from_millis(500),
            join: Duration::from_millis(100),
            tick: Duration::from_secs(30),
            body_cap: 1024,
            ..Timings::default()
        }
    }

    fn checker(url: &str) -> Checker {
        let url = url.to_string();
        Checker::new(CheckIn::default(), &[], fast(), Arc::new(move || job(&url)))
    }

    /// Runs one called check-in and returns the status line and request count.
    async fn once(replies: Vec<String>) -> (Checker, String, Seen) {
        let (url, seen) = server(replies).await;
        let mut c = checker(&url);
        c.step(Some("7".into()), true).await;
        let line = c.handle.status_line().unwrap_or_default();
        (c, line, seen)
    }

    fn count(seen: &Seen) -> usize {
        seen.lock().unwrap().len()
    }

    #[tokio::test]
    async fn plain_and_chunked_answers_check_in() {
        for reply in [plain(200, OK), chunked(200, OK)] {
            let (_, line, seen) = once(vec![token(), reply]).await;
            assert!(line.starts_with("Checked in with KLLDAP at "), "{line}");
            let seen = seen.lock().unwrap();
            assert!(seen[0].starts_with("POST /auth/simple/login "));
            assert!(seen[0].contains(r#""username":"svc""#));
            assert!(seen[1].starts_with("POST /api/graphql "));
            assert!(seen[1].contains("Bearer tok-1"));
            assert!(seen[1].contains(r#""revision":"7""#));
        }
    }

    #[tokio::test]
    async fn oversized_body_and_stalled_server_are_retried() {
        let big = plain(200, &"x".repeat(5000));
        for first in [big, String::new()] {
            let (c, line, _) = once(vec![first]).await;
            assert!(line.starts_with("Cannot reach KLLDAP at "), "{line}");
            assert!(c.retry_at.is_some() && !c.stopped);
            assert!(!line.contains("pw-secret"));
        }
    }

    #[tokio::test]
    async fn redirect_is_not_followed() {
        let moved = "HTTP/1.1 302 Found\r\nLocation: /x\r\nContent-Length: 0\r\n\r\n";
        let (c, line, seen) = once(vec![moved.to_string()]).await;
        assert!(line.contains("another address") && c.stopped, "{line}");
        assert_eq!(count(&seen), 1);
    }

    #[tokio::test]
    async fn refused_sign_in_stops_until_the_password_changes() {
        let (url, seen) = server(vec![plain(401, ""), token(), plain(200, OK)]).await;
        let password = Arc::new(Mutex::new("wrong".to_string()));
        let (shared, address) = (password.clone(), url.clone());
        let source: Source = Arc::new(move || Job {
            password: shared.lock().unwrap().clone(),
            ..job(&address)
        });
        let mut c = Checker::new(CheckIn::default(), &[], fast(), source);
        c.step(Some("7".into()), true).await;
        c.step(Some("8".into()), true).await;
        assert_eq!(count(&seen), 1);
        *password.lock().unwrap() = "right".into();
        c.step(Some("8".into()), false).await;
        assert_eq!(count(&seen), 3);
    }

    #[tokio::test]
    async fn rejected_token_signs_in_only_once_more() {
        let no = plain(401, "");
        let (_, line, seen) = once(vec![token(), no.clone(), token(), no]).await;
        assert!(line.contains("did not accept its own sign-in"), "{line}");
        assert_eq!(count(&seen), 4);
    }

    #[tokio::test]
    async fn unknown_mutation_goes_quiet() {
        let old =
            r#"{"errors":[{"message":"Unknown field \"checkInNfsHost\" on type \"Mutation\""}]}"#;
        let (mut c, line, seen) = once(vec![token(), plain(400, old)]).await;
        assert!(line.contains("does not accept check-ins yet"), "{line}");
        c.step(Some("8".into()), true).await;
        assert_eq!(count(&seen), 2);
    }

    #[tokio::test]
    async fn account_without_the_right_is_told_the_group() {
        let no = r#"{"data":null,"errors":[{"message":"You can't check in a host with this account."}]}"#;
        let (c, line, _) = once(vec![token(), plain(200, no)]).await;
        assert!(
            line.contains("lldap_strict_readonly") && !c.stopped,
            "{line}"
        );
    }

    #[tokio::test]
    async fn second_factor_requirement_stops() {
        let mfa = r#"{"token":"t","mfaEnrollmentRequired":true}"#;
        let (c, line, seen) = once(vec![plain(200, mfa)]).await;
        assert!(line.contains("lldap_mfa_disabled") && c.stopped, "{line}");
        assert_eq!(count(&seen), 1);

        // KLLDAP 0.8.6 can also answer HTTP 401 plain text for MFA/TOTP.
        for text in ["MFA enrollment required", "TOTP code required"] {
            let (c, line, seen) = once(vec![plain(401, text)]).await;
            assert!(line.contains("lldap_mfa_disabled") && c.stopped, "{line}");
            assert_eq!(count(&seen), 1);
        }
    }

    #[tokio::test]
    async fn unexpected_404_during_startup_retries_later_instead_of_stopping() {
        let (c, line, _) = once(vec![plain(404, "starting")]).await;
        assert!(line.contains("HTTP 404") && !c.stopped && c.retry_at.is_some(), "{line}");
    }

    #[tokio::test]
    async fn clear_status_while_stopped_restores_message_without_retrying_login() {
        let (mut c, line, seen) = once(vec![plain(401, "")]).await;
        assert!(c.stopped && line.contains("refused the sign-in"), "{line}");
        assert_eq!(count(&seen), 1);
        c.handle.clear_status();
        assert_eq!(c.handle.status_line(), None);
        // Same address/account: status is restored without repeating a refused login.
        c.step(Some("8".into()), true).await;
        assert_eq!(count(&seen), 1);
        assert_eq!(c.handle.status_line().as_deref(), Some(line.as_str()));
    }

    #[tokio::test]
    async fn busy_server_waits_before_retrying() {
        let (mut c, line, seen) = once(vec![plain(503, "server busy")]).await;
        assert!(line.contains("is busy"), "{line}");
        c.step(Some("8".into()), true).await;
        assert_eq!(count(&seen), 1);
        assert_eq!(c.delay, Duration::from_secs(120));
    }

    #[tokio::test]
    async fn no_revision_and_placeholders_send_nothing() {
        let (url, seen) = server(Vec::new()).await;
        let mut c = checker(&url);
        c.step(None, true).await;
        let address = url.clone();
        let source: Source = Arc::new(move || Job {
            password: "SET_ME".into(),
            ..job(&address)
        });
        let mut unset = Checker::new(CheckIn::default(), &[], fast(), source);
        unset.step(Some("7".into()), true).await;
        assert_eq!(count(&seen), 0);
        assert_eq!(c.handle.status_line(), None);
        assert_eq!(unset.handle.status_line(), None);
    }

    #[tokio::test]
    async fn calls_close_together_are_joined() {
        let (url, seen) = server(vec![token(), plain(200, OK)]).await;
        let c = checker(&url);
        let handle = c.handle.clone();
        let revisions = handle.revision.subscribe();
        let task = tokio::spawn(c.run(revisions));
        for revision in ["1", "2", "3"] {
            handle.check_in_now(revision);
        }
        handle.check_in_now("not-a-number");
        tokio::time::sleep(Duration::from_millis(600)).await;
        task.abort();
        assert_eq!(count(&seen), 2);
        assert!(seen.lock().unwrap()[1].contains(r#""revision":"3""#));
    }

    #[test]
    fn default_address_follows_ldap_uri() {
        assert_eq!(
            default_web_url("ldaps://dir.test:6360").as_deref(),
            Some("https://dir.test")
        );
        assert_eq!(default_web_url(""), None);
        let target = Target::parse("https://dir.test").unwrap();
        assert_eq!((target.port, target.tls), (443, true));
        assert_eq!(
            Target::parse("http://dir.test:17170/k/").unwrap().base,
            "/k"
        );
        assert!(Target::parse("https://me:pw@dir.test").is_none());
        assert!(Target::parse("ftp://dir.test").is_none());
    }

    #[test]
    fn bind_names_are_read_or_refused() {
        let name = username_from_bind;
        assert_eq!(name("UID = a\\2Cb ,ou=x").as_deref(), Some("a,b"));
        assert_eq!(name("svc").as_deref(), Some("svc"));
        assert_eq!(name("cn=svc,ou=x"), None);
        assert_eq!(name("uid=a+cn=b,ou=x"), None);
    }

    const PROBE: &str = r#"{"password_reset_enabled":false}"#;

    /// A port with nothing listening on it.
    fn closed_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn port_of(url: &str) -> u16 {
        url.rsplit(':').next().unwrap().parse().unwrap()
    }

    /// A checker with a blank klldap_web_url and a directory on this machine.
    fn searching(ports: (u16, u16), trusted: &[CertificateDer<'static>]) -> Checker {
        let source: Source = Arc::new(|| Job {
            web_url: None,
            ldap_uri: "ldaps://localhost:6360".into(),
            ..job("")
        });
        let mut c = Checker::new(CheckIn::default(), trusted, fast(), source);
        c.probe_ports = ports;
        c
    }

    /// Like `server`, over TLS with its own certificate for localhost.
    async fn tls_server(replies: Vec<String>) -> (u16, CertificateDer<'static>, Seen) {
        let signed = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = signed.cert.der().clone();
        let key =
            rustls::pki_types::PrivateKeyDer::Pkcs8(signed.signing_key.serialize_der().into());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen: Seen = Arc::default();
        let log = seen.clone();
        tokio::spawn(async move {
            let mut replies = replies.into_iter();
            while let Ok((socket, _)) = listener.accept().await {
                let Ok(mut socket) = acceptor.accept(socket).await else {
                    continue;
                };
                let request = read_request(&mut socket).await;
                log.lock().unwrap().push(request);
                let reply = replies.next().unwrap_or_else(|| plain(500, ""));
                let _ = socket.write_all(reply.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        (port, cert, seen)
    }

    #[tokio::test]
    async fn trusted_https_is_preferred() {
        let (port, cert, secure) =
            tls_server(vec![plain(200, PROBE), token(), plain(200, OK)]).await;
        let (url, unused) = server(vec![plain(200, PROBE)]).await;
        let mut c = searching((port, port_of(&url)), &[cert]);
        c.step(Some("7".into()), true).await;
        let line = c.handle.status_line().unwrap_or_default();
        assert!(line.starts_with("Checked in"), "{line}");
        assert_eq!(count(&secure), 3);
        assert_eq!(count(&unused), 0);
        assert!(matches!(c.handle.web_address(), WebAddress::Secure(_)));
    }

    #[tokio::test]
    async fn plain_http_is_only_suggested() {
        let (url, seen) = server(vec![plain(200, PROBE), plain(200, PROBE)]).await;
        let mut c = searching((closed_port(), port_of(&url)), &[]);
        c.step(Some("7".into()), true).await;
        c.step(Some("8".into()), true).await;
        let suggested = format!("http://localhost:{}", port_of(&url));
        assert_eq!(c.handle.web_address(), WebAddress::PlainOnly(suggested));
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].starts_with("GET /settings "), "{}", seen[0]);
        assert!(!seen[0].contains("pw-secret") && !seen[0].contains("svc"));
    }

    #[tokio::test]
    async fn nothing_found_stays_quiet() {
        let mut c = searching((closed_port(), closed_port()), &[]);
        c.step(Some("7".into()), true).await;
        assert_eq!(c.handle.web_address(), WebAddress::NotFound);
        assert_eq!(c.handle.status_line(), None);
        assert_eq!(c.logged, None);
    }

    #[tokio::test]
    async fn path_in_the_address_is_kept() {
        let (url, seen) = server(vec![token(), plain(200, OK)]).await;
        let mut c = checker(&format!("{url}/klldap/"));
        c.step(Some("7".into()), true).await;
        let seen = seen.lock().unwrap();
        assert!(
            seen[0].starts_with("POST /klldap/auth/simple/login "),
            "{}",
            seen[0]
        );
        assert!(
            seen[1].starts_with("POST /klldap/api/graphql "),
            "{}",
            seen[1]
        );
    }

    #[tokio::test]
    async fn another_web_page_is_not_taken_for_klldap() {
        for (reply, is_klldap) in [
            (plain(200, r#"{"password_reset_enabled":false}"#), true),
            (plain(200, r#"{"status":"ok"}"#), false),
            (plain(200, "<html>Welcome to your router</html>"), false),
            (plain(404, r#"{"password_reset_enabled":false}"#), false),
        ] {
            let (url, _) = server(vec![reply.clone()]).await;
            let c = searching((1, 1), &[]);
            assert_eq!(c.is_klldap(&Target::parse(&url).unwrap()).await, is_klldap, "{reply}");
        }
    }
}
