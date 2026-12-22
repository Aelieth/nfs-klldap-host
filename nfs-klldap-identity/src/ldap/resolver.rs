//! Sync LDAP-backed ID resolution (idhelper + shared UI fallback path).

use ldap3::{LdapConnSettings, Scope, SearchEntry};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::constants::IDENTITY_CACHE_TTL_SECS;
use crate::constants::IDENTITY_NEGATIVE_TTL_SECS;
use crate::constants::MACHINE_GID;
use crate::krb5::{
    classify_principal, machine_short_name, principal_local_part,
};
use crate::ldap::conn::{
    creds_key, run_search, BindRefusal, Conn, Outcome, SearchError, SearchRequest, Start,
};
#[cfg(any(test, feature = "test-support"))]
use crate::ldap::fake::FakeDirectory;
use crate::ldap::filter::escape_ldap_filter;
use crate::ldap::held::{HeldGroup, HeldSet, HeldUser};
use crate::ldap::posix::{
    effective_ldap_search_bases, resolve_posix_attribute_mapping, LdapSearchBasesInput,
    PosixAttributeMapping, PosixMappingInput,
};
use crate::ldap::revision::{HeldRevision, DIRECTORY_REVISION_ATTR};

const IDENTITY_CACHE_TTL: Duration = Duration::from_secs(IDENTITY_CACHE_TTL_SECS);
/// Misses are remembered briefly so unknown names cannot generate an LDAP
/// query (with its full connect+bind) on every single lookup.
const NEGATIVE_TTL: Duration = Duration::from_secs(IDENTITY_NEGATIVE_TTL_SECS);

/// Inputs for constructing an IdLdapResolver without TOML/serde dependencies.
#[derive(Debug, Clone, Default)]
pub struct LdapResolverInputs {
    pub ldap_uri: String,
    pub realm: String,
    pub search_bases: LdapSearchBasesInput,
    pub posix_mapping: PosixMappingInput,
    pub ldap_tls_reqcert: Option<String>,
    pub ldap_tls_cacert: Option<String>,
    pub ldap_id_use_start_tls: Option<bool>,
}

/// Small sync resolver used by nfs-klldap-idhelper (and diagnostics).
pub struct IdLdapResolver {
    ldap_uri: String,
    search_base: Option<String>,
    user_base: String,
    group_base: String,
    posix_attributes: PosixAttributeMapping,
    no_tls_verify: bool,
    start_tls: bool,
    tls_cacert: Option<String>,
    cached_tls_config: Mutex<Option<Arc<rustls::ClientConfig>>>,

    /// The last good full load. The caches below hold only what was looked up
    /// one by one since then.
    held: Mutex<HeldState>,
    /// One full load at a time, so an older answer cannot replace a newer one.
    load_gate: Mutex<()>,
    last_load_try: Mutex<Option<Instant>>,

    user_cache: Mutex<HashMap<String, CachedUser>>,
    group_cache: Mutex<HashMap<String, CachedGroup>>,
    user_by_uid_cache: Mutex<HashMap<i32, CachedUser>>,
    group_by_gid_cache: Mutex<HashMap<i32, CachedGroup>>,
    /// memberOf group DN -> gid (misses cached too, at NEGATIVE_TTL).
    group_gid_by_dn_cache: Mutex<HashMap<String, CachedDnGid>>,
    /// username -> (dn, memberOf list) for the groups-for-principal path.
    memberof_cache: Mutex<HashMap<String, CachedMemberOf>>,
    /// Keys of recent authoritative misses (u:/g:/uid:/gid: prefixed).
    negative_cache: Mutex<HashMap<String, Instant>>,
    /// Bound connections reused across searches (up to POOL_MAX_CONNS —
    /// resolves run concurrently since the outer client mutex was dissolved,
    /// 2026-07-17 audit); an entry is dropped when its bind DN differs, it
    /// idles past POOL_IDLE_MAX, or an operation on it fails.
    conn_pool: Mutex<Vec<PooledConn>>,
    /// Set while the server refuses our credentials; see conn::BindRefusal.
    bind_refusal: Mutex<Option<BindRefusal>>,
    #[cfg(any(test, feature = "test-support"))]
    fake: Option<Arc<FakeDirectory>>,
    /// Last full evict sweep; gates the O(n) 7-map retain to once per 5s.
    last_evict: Mutex<Option<Instant>>,

    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    bind_count: AtomicU64,
}

/// The held identities, how far they can be trusted, and their revision.
#[derive(Default)]
struct HeldState {
    set: Arc<HeldSet>,
    /// When the set was loaded, or last shown to be current by the revision.
    confirmed_at: Option<Instant>,
    /// Rises each time a load brings different identities.
    changes: u64,
    revision: HeldRevision,
    /// Most recent directoryRevision observed by `read_directory_revision`.
    last_seen_revision: Option<String>,
    /// Whether the server has a directoryRevision. None until it was asked.
    offers_revision: Option<bool>,
}

/// What a full load brought.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityCounts {
    pub users: usize,
    pub groups: usize,
}

/// A live bound connection plus the credentials hash it authenticated with and
/// when it was last used, so an idle or re-credentialed connection is dropped.
struct PooledConn {
    conn: Conn,
    creds: u64,
    last_used: Instant,
}

/// Idle ceiling for a pooled connection. Past this a fresh bind is cheaper than
/// gambling on a connection the server may already have closed; the retry loop
/// still heals a connection that dies sooner.
const POOL_IDLE_MAX: Duration = Duration::from_secs(300);
/// Pool depth: enough for the panel's concurrent resolves without holding a
/// fleet of idle binds against LLDAP.
const POOL_MAX_CONNS: usize = 4;

/// Default upper bound on one connect+bind+search attempt. The 10s connect
/// timeout only covers the TCP/TLS handshake; this catches a server that
/// answers the handshake then stalls the search, hanging the caller otherwise.
const LDAP_OP_TIMEOUT_SECS: u64 = 15;

/// Per-attempt operation timeout, overridable via
/// `NFS_KLLDAP_LDAP_OP_TIMEOUT_SECS` (0 or unset falls back to the default).
fn ldap_op_timeout() -> Duration {
    let secs = std::env::var("NFS_KLLDAP_LDAP_OP_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&s| s > 0)
        .unwrap_or(LDAP_OP_TIMEOUT_SECS);
    Duration::from_secs(secs)
}

/// True when a pooled connection has sat unused long enough that it should be
/// rebound rather than reused.
fn pool_entry_stale(last_used: Instant, now: Instant) -> bool {
    now.duration_since(last_used) > POOL_IDLE_MAX
}

#[derive(Debug, Clone)]
struct CachedDnGid {
    gid: Option<i32>,
    fetched_at: Instant,
}

#[derive(Debug, Clone)]
struct CachedMemberOf {
    dn: String,
    memberofs: Vec<String>,
    fetched_at: Instant,
}

impl std::fmt::Debug for IdLdapResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdLdapResolver")
            .field("ldap_uri", &self.ldap_uri)
            .field("user_base", &self.user_base)
            .field("group_base", &self.group_base)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
struct CachedUser {
    id: String,
    uid_number: Option<i32>,
    primary_gid: Option<i32>,
    display_name: String,
    fetched_at: Instant,
}

#[derive(Debug, Clone)]
struct CachedGroup {
    id: String,
    gid_number: Option<i32>,
    display_name: String,
    members: Vec<String>,
    fetched_at: Instant,
}

#[derive(Debug, Clone, Default)]
pub struct IdMapSnapshot {
    pub users: HashMap<String, PosixUserEntry>,
    pub groups: HashMap<String, PosixGroupEntry>,
    pub by_uid: HashMap<i32, String>,
    pub by_gid: HashMap<i32, String>,
}

#[derive(Debug, Clone)]
pub struct PosixUserEntry {
    pub uid: i32,
    pub gid: i32,
    pub display: String,
}

#[derive(Debug, Clone)]
pub struct PosixGroupEntry {
    pub gid: i32,
    pub display: String,
    /// Member login names (from LDAP member / uniqueMember preload).
    pub members: Vec<String>,
}

/// Raw autocomplete list row from LDAP: (id, numeric uid/gid, display, dn).
pub type PosixListRow = (String, Option<i32>, String, String);

/// Parameters for list search (avoids clippy::too_many_arguments on the helper).
struct PosixListParams<'a> {
    base: &'a str,
    filter: &'a str,
    name_attr: &'a str,
    num_attr: &'a str,
    display_attr: &'a str,
    bind_dn: &'a str,
    bind_pw: &'a str,
}

impl IdLdapResolver {
    pub fn new(
        ldap_uri: &str,
        user_base: &str,
        group_base: &str,
        posix_attributes: PosixAttributeMapping,
        no_tls_verify: bool,
        start_tls: bool,
        tls_cacert: Option<String>,
    ) -> Self {
        Self {
            ldap_uri: ldap_uri.to_string(),
            search_base: None,
            user_base: user_base.to_string(),
            group_base: group_base.to_string(),
            posix_attributes,
            no_tls_verify,
            start_tls,
            tls_cacert,
            cached_tls_config: Mutex::new(None),
            held: Mutex::new(HeldState::default()),
            load_gate: Mutex::new(()),
            last_load_try: Mutex::new(None),
            user_cache: Mutex::new(HashMap::new()),
            group_cache: Mutex::new(HashMap::new()),
            user_by_uid_cache: Mutex::new(HashMap::new()),
            group_by_gid_cache: Mutex::new(HashMap::new()),
            group_gid_by_dn_cache: Mutex::new(HashMap::new()),
            memberof_cache: Mutex::new(HashMap::new()),
            negative_cache: Mutex::new(HashMap::new()),
            conn_pool: Mutex::new(Vec::new()),
            bind_refusal: Mutex::new(None),
            #[cfg(any(test, feature = "test-support"))]
            fake: None,
            last_evict: Mutex::new(None),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            bind_count: AtomicU64::new(0),
        }
    }

    /// A resolver that asks `directory` instead of a server.
    #[cfg(any(test, feature = "test-support"))]
    pub fn over_fake(directory: Arc<FakeDirectory>) -> Self {
        let root = directory.root();
        let mut resolver = Self::new(
            "ldap://fake",
            &format!("ou=people,{root}"),
            &format!("ou=groups,{root}"),
            resolve_posix_attribute_mapping(&PosixMappingInput::default()),
            true,
            false,
            None,
        );
        resolver.search_base = Some(root.to_string());
        resolver.fake = Some(directory);
        resolver
    }

    /// The TEST_REBULK_POPULATE stub, unless a FakeDirectory is there to ask.
    #[cfg(feature = "test-support")]
    fn test_spec(&self) -> Option<String> {
        match self.fake {
            Some(_) => None,
            None => std::env::var("TEST_REBULK_POPULATE").ok(),
        }
    }

    fn held(&self) -> MutexGuard<'_, HeldState> {
        self.held.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The held set, and whether it is recent enough to answer without asking
    /// the server. An older one is still the answer when the server has none.
    fn held_set(&self) -> (Arc<HeldSet>, bool) {
        let held = self.held();
        let fresh = held.confirmed_at.is_some_and(|t| t.elapsed() < IDENTITY_CACHE_TTL);
        (Arc::clone(&held.set), fresh)
    }

    /// True when `key` was marked as an authoritative miss within NEGATIVE_TTL.
    fn negative_hit(&self, key: &str) -> bool {
        self.negative_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(key)
            .is_some_and(|t| t.elapsed() < NEGATIVE_TTL)
    }

    /// Remember an authoritative miss (also shields the KDC-side LDAP during
    /// outages: repeated failures back off to one query per NEGATIVE_TTL).
    fn mark_negative(&self, key: String) {
        self.negative_cache.lock().unwrap_or_else(|p| p.into_inner()).insert(key, Instant::now());
    }

    /// TLS decisions delegate to the shared ldap_tls_policy (cacert-aware).
    pub fn from_inputs(inputs: &LdapResolverInputs) -> Self {
        let explicit_search_base = inputs
            .search_bases
            .ldap_search_base
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let (user_base, group_base) =
            effective_ldap_search_bases(&inputs.search_bases, &inputs.realm);
        let attrs = resolve_posix_attribute_mapping(&inputs.posix_mapping);

        let (no_tls_verify, start_tls) = crate::ldap::tls::ldap_tls_policy(
            &inputs.ldap_uri,
            inputs.ldap_tls_reqcert.as_deref(),
            inputs.ldap_tls_cacert.as_deref(),
            inputs.ldap_id_use_start_tls,
        );

        let mut resolver = Self::new(
            &inputs.ldap_uri,
            &user_base,
            &group_base,
            attrs,
            no_tls_verify,
            start_tls,
            inputs.ldap_tls_cacert.clone(),
        );
        resolver.search_base = explicit_search_base;
        resolver
    }

    pub fn held_is_fresh(&self) -> bool {
        self.held_set().1
    }

    pub fn revision_moved_for_empty_groups(&self) -> bool {
        let held = self.held();
        held.offers_revision == Some(true)
            && held.last_seen_revision.is_some()
            && held.last_seen_revision != held.revision.value
    }

    pub fn user_base(&self) -> &str {
        &self.user_base
    }

    pub fn group_base(&self) -> &str {
        &self.group_base
    }

    pub fn posix_attributes(&self) -> &PosixAttributeMapping {
        &self.posix_attributes
    }

    /// Makes the next lookups ask the server. The held set stays as the answer
    /// for when the server has none.
    pub fn clear_caches(&self) {
        {
            let mut held = self.held();
            held.confirmed_at = None;
            held.revision.value = None;
            held.last_seen_revision = None;
        }
        self.clear_lookups();
    }

    /// Drops what was looked up one by one, misses included.
    fn clear_lookups(&self) {
        self.user_cache.lock().unwrap_or_else(|p| p.into_inner()).clear();
        self.group_cache.lock().unwrap_or_else(|p| p.into_inner()).clear();
        self.user_by_uid_cache.lock().unwrap_or_else(|p| p.into_inner()).clear();
        self.group_by_gid_cache.lock().unwrap_or_else(|p| p.into_inner()).clear();
        self.group_gid_by_dn_cache.lock().unwrap_or_else(|p| p.into_inner()).clear();
        self.memberof_cache.lock().unwrap_or_else(|p| p.into_inner()).clear();
        self.negative_cache.lock().unwrap_or_else(|p| p.into_inner()).clear();
    }

    /// Evict expired (exposed for shared use by UI wrapper). 1 sentence.
    pub fn evict_expired(&self) {
        let now = Instant::now();
        // Callers invoke this at every public entry point; full 7-map retain
        // sweeps are O(n), so throttle to one sweep per 5s (TTLs are minutes).
        {
            let mut last = self.last_evict.lock().unwrap_or_else(|p| p.into_inner());
            if last.is_some_and(|t| now.duration_since(t) < Duration::from_secs(5)) {
                return;
            }
            *last = Some(now);
        }
        self.user_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|_, v| now.duration_since(v.fetched_at) < IDENTITY_CACHE_TTL);
        self.group_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|_, v| now.duration_since(v.fetched_at) < IDENTITY_CACHE_TTL);
        self.user_by_uid_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|_, v| now.duration_since(v.fetched_at) < IDENTITY_CACHE_TTL);
        self.group_by_gid_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|_, v| now.duration_since(v.fetched_at) < IDENTITY_CACHE_TTL);
        // DN->gid entries: positive results live the full TTL, misses briefly.
        self.group_gid_by_dn_cache.lock().unwrap_or_else(|p| p.into_inner()).retain(|_, v| {
            let age = now.duration_since(v.fetched_at);
            if v.gid.is_some() { age < IDENTITY_CACHE_TTL } else { age < NEGATIVE_TTL }
        });
        self.memberof_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|_, v| now.duration_since(v.fetched_at) < IDENTITY_CACHE_TTL);
        self.negative_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|_, t| now.duration_since(*t) < NEGATIVE_TTL);
    }

    fn build_conn_settings(&self) -> LdapConnSettings {
        if self.no_tls_verify {
            return crate::ldap::tls::ldap_conn_settings_with_config(
                true,
                self.start_tls,
                self.tls_cacert.as_deref(),
                None,
            );
        }
        let cached = {
            self.cached_tls_config
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
        };
        if let Some(cfg) = cached {
            return crate::ldap::tls::ldap_conn_settings_with_config(
                false,
                self.start_tls,
                self.tls_cacert.as_deref(),
                Some(&cfg),
            );
        }
        match crate::ldap::tls::build_verifying_client_config(self.tls_cacert.as_deref()) {
            Ok(cfg) => {
                *self.cached_tls_config.lock().unwrap_or_else(|p| p.into_inner()) =
                    Some(Arc::clone(&cfg));
                crate::ldap::tls::ldap_conn_settings_with_config(
                    false,
                    self.start_tls,
                    self.tls_cacert.as_deref(),
                    Some(&cfg),
                )
            }
            Err(_) => crate::ldap::tls::ldap_conn_settings_with_config(
                false,
                self.start_tls,
                self.tls_cacert.as_deref(),
                None,
            ),
        }
    }

    fn extract_first_attr(se: &SearchEntry, name: &str) -> Option<String> {
        se.attrs
            .get(name)
            .and_then(|v| v.first().cloned())
            .or_else(|| {
                se.attrs
                    .get(&name.to_lowercase())
                    .and_then(|v| v.first().cloned())
            })
    }

    fn extract_display_name(se: &SearchEntry, full_name_attr: &str, fallback: &str) -> String {
        Self::extract_first_attr(se, full_name_attr)
            .or_else(|| Self::extract_first_attr(se, "displayName"))
            .or_else(|| Self::extract_first_attr(se, "cn"))
            .unwrap_or_else(|| fallback.to_string())
    }

    /// Returns member login names from member, uniqueMember, and memberUid.
    fn extract_group_members(se: &SearchEntry, member_attr: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for attr in [member_attr, "uniqueMember", "memberUid", "memberuid"] {
            let values = se
                .attrs
                .get(attr)
                .or_else(|| se.attrs.get(&attr.to_lowercase()))
                .cloned()
                .unwrap_or_default();
            for raw in values {
                let name = if raw.contains('=') {
                    raw.split(',')
                        .next()
                        .and_then(|r| r.split('=').nth(1))
                        .unwrap_or(raw.as_str())
                        .trim()
                        .to_string()
                } else {
                    raw.trim().to_string()
                };
                if name.is_empty() {
                    continue;
                }
                if seen.insert(name.clone()) {
                    out.push(name);
                }
            }
        }
        out
    }

    /// Root search base: explicit configured `search_base` when present (handles
    /// non-`dc=` trees like `o=company`), else the first `dc=` suffix of `base`.
    fn directory_root(&self, configured: &str) -> String {
        if let Some(root) = self
            .search_base
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return root.to_string();
        }
        self.dc_base_from(configured)
    }

    /// Builds a fallback search base from the first dc= suffix in the DN.
    /// Supports principal-style lookups when the primary base does not match.
    fn dc_base_from(&self, base: &str) -> String {
        if let Some(pos) = base.to_ascii_lowercase().find("dc=") {
            base[pos..].to_string()
        } else {
            base.to_string()
        }
    }

    /// Takes the pooled connection when it is bound with `creds` and has not
    /// gone idle; foreign-credential or stale entries are closed after the pool
    /// lock is dropped.
    fn take_pooled_conn(&self, creds: u64) -> Option<Conn> {
        let now = Instant::now();
        let (taken, stale) = {
            let mut pool = self.conn_pool.lock().unwrap_or_else(|p| p.into_inner());
            let (mut keep, stale): (Vec<_>, Vec<_>) = pool
                .drain(..)
                .partition(|p| p.creds == creds && !pool_entry_stale(p.last_used, now));
            let taken = keep.pop();
            *pool = keep;
            (taken, stale)
        };
        for p in stale {
            p.conn.close();
        }
        taken.map(|p| p.conn)
    }

    fn store_pooled_conn(&self, conn: Conn, creds: u64) {
        let surplus = {
            let mut pool = self.conn_pool.lock().unwrap_or_else(|p| p.into_inner());
            if pool.len() >= POOL_MAX_CONNS {
                Some(conn)
            } else {
                pool.push(PooledConn { conn, creds, last_used: Instant::now() });
                None
            }
        };
        if let Some(c) = surplus {
            c.close();
        }
    }

    /// One dead pooled connection means the server closed them all, and each
    /// one left would cost a search one of its tries.
    fn close_pooled_conns(&self) {
        let drained = std::mem::take(&mut *self.conn_pool.lock().unwrap_or_else(|p| p.into_inner()));
        for p in drained {
            p.conn.close();
        }
    }

    fn bind_refusal(&self) -> MutexGuard<'_, Option<BindRefusal>> {
        self.bind_refusal.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// True when a bound connection is currently pooled (surfaced in stats).
    pub fn pool_is_warm(&self) -> bool {
        self.conn_pool.lock().map(|s| !s.is_empty()).unwrap_or(false)
    }

    /// Whole-tree search below `base`.
    fn service_search(
        &self,
        base: &str,
        filter: &str,
        attrs: Vec<String>,
        bind_dn: &str,
        bind_pw: &str,
    ) -> Result<Vec<SearchEntry>, String> {
        let request =
            SearchRequest { base: base.into(), scope: Scope::Subtree, filter: filter.into(), attrs };
        self.search(&request, bind_dn, bind_pw).map_err(|e| e.message)
    }

    /// Searches over a pooled bound connection. A bind happens only on first
    /// use, DN change, or after a connection failed, so identity resolution
    /// does not produce one KLLDAP login per query. A refused bind is not
    /// repeated here, and holds back later ones for a while.
    fn search(
        &self,
        request: &SearchRequest,
        bind_dn: &str,
        bind_pw: &str,
    ) -> Result<Vec<SearchEntry>, SearchError> {
        let creds = creds_key(bind_dn, bind_pw);
        let unanswered = |message: String| SearchError { message, rejected: false };
        let mut last = String::new();
        for attempt in 0..3u64 {
            let pooled = self.take_pooled_conn(creds);
            let reused = pooled.is_some();
            let start = match pooled {
                Some(conn) => Start::Pooled(conn),
                None => {
                    let now = Instant::now();
                    let wait = self.bind_refusal().as_mut().and_then(|r| r.hold_back(creds, now));
                    if let Some(why) = wait {
                        return Err(unanswered(why));
                    }
                    Start::Fresh(self.build_conn_settings())
                }
            };
            let outcome = self.attempt(start, request, bind_dn, bind_pw);
            if !reused && matches!(outcome, Outcome::Answered(..) | Outcome::Rejected(..)) {
                *self.bind_refusal() = None;
            }
            match outcome {
                Outcome::Answered(entries, conn) => {
                    self.store_pooled_conn(conn, creds);
                    return Ok(entries);
                }
                Outcome::Rejected(message, conn) => {
                    self.store_pooled_conn(conn, creds);
                    return Err(SearchError { message, rejected: true });
                }
                Outcome::BindRefused(message) => {
                    let mut refusal = self.bind_refusal();
                    let next =
                        BindRefusal::after(refusal.as_ref(), creds, &message, Instant::now());
                    *refusal = Some(next);
                    return Err(unanswered(message));
                }
                // Hung post-connect: don't retry (a wedged socket won't
                // recover in 200ms and each retry leaks another worker).
                Outcome::Stalled(message) => return Err(unanswered(message)),
                // The connection was old. Try a new one at once.
                Outcome::Broken(message) if reused => {
                    self.close_pooled_conns();
                    last = message;
                }
                Outcome::Broken(message) => {
                    last = message;
                    if attempt < 2 {
                        std::thread::sleep(Duration::from_millis(200 * (attempt + 1)));
                    }
                }
            }
        }
        Err(unanswered(last))
    }

    /// Runs one try on a worker thread, because callers may sit on an async
    /// runtime. The result comes over a channel, so a server that accepts and
    /// then never answers cannot hold the caller past the timeout. A timed-out
    /// worker is left detached; it is bounded work and drops its connection
    /// when it unblocks.
    fn attempt(
        &self,
        start: Start,
        request: &SearchRequest,
        bind_dn: &str,
        bind_pw: &str,
    ) -> Outcome {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(fake) = &self.fake {
            return fake.answer(start, request);
        }
        let op_timeout = ldap_op_timeout();
        let did_bind = Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let (uri, dn, pw) = (self.ldap_uri.clone(), bind_dn.to_string(), bind_pw.to_string());
        let (request, did_bind2) = (request.clone(), Arc::clone(&did_bind));
        std::thread::spawn(move || {
            let _ = tx.send(run_search(start, &uri, &dn, &pw, request, op_timeout, &did_bind2));
        });
        let outcome = rx.recv_timeout(op_timeout).unwrap_or_else(|_| {
            Outcome::Stalled(format!("ldap operation timed out after {}s", op_timeout.as_secs()))
        });
        if did_bind.load(Ordering::Relaxed) {
            self.bind_count.fetch_add(1, Ordering::Relaxed);
        }
        outcome
    }

    /// Finds a user by login name or Kerberos principal.
    pub fn resolve_user(
        &self,
        name: &str,
        bind_dn: &str,
        bind_pw: &str,
    ) -> Option<(i32, Option<i32>, String)> {
        let (held, fresh) = self.held_set();
        let known = held.user(name).map(|(_, u)| (u.uid, Some(u.gid), u.display.clone()));
        self.held_or(known, fresh, || self.find_user(name, bind_dn, bind_pw))
    }

    /// Answers from the held set when that is fresh. Otherwise asks, and falls
    /// back on the held answer: no answer is never "this identity is gone".
    fn held_or<T>(
        &self,
        known: Option<T>,
        fresh: bool,
        find: impl FnOnce() -> Option<T>,
    ) -> Option<T> {
        if fresh && known.is_some() {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
            return known;
        }
        self.evict_expired();
        find().or(known)
    }

    fn find_user(
        &self,
        name: &str,
        bind_dn: &str,
        bind_pw: &str,
    ) -> Option<(i32, Option<i32>, String)> {
        if let Some(hit) = self.user_cache.lock().unwrap_or_else(|p| p.into_inner()).get(name).cloned() {
            if let Some(uid) = hit.uid_number {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                return Some((uid, hit.primary_gid, hit.display_name.clone()));
            }
        }
        self.cache_misses.fetch_add(1, Ordering::Relaxed);

        // test-support: seeded snapshot is authoritative; cache miss = LDAP miss.
        #[cfg(feature = "test-support")]
        if self.test_spec().is_some() {
            return None;
        }

        if self.negative_hit(&format!("u:{name}")) {
            return None;
        }

        let uid_attr = self.posix_attributes.user_uid_number.clone();
        let gid_attr = self.posix_attributes.user_gid_number.clone();
        let name_attr = self.posix_attributes.user_name.clone();
        let obj = self.posix_attributes.user_object_class.clone();
        let full_attr = self.posix_attributes.user_full_name.clone();
        let principal_attr = self.posix_attributes.user_principal_name.clone();

        let name_filter = format!(
            "(&(objectClass={})({}={}))",
            obj,
            name_attr,
            escape_ldap_filter(name)
        );
        let attrs: Vec<String> = vec![
            name_attr.clone(),
            uid_attr.clone(),
            gid_attr.clone(),
            "cn".into(),
            "displayName".into(),
            full_attr.clone(),
            principal_attr.clone(),
        ];

        let bases = {
            let mut v = vec![self.user_base.clone()];
            let dc = self.directory_root(&self.user_base);
            if dc != self.user_base {
                v.push(dc);
            }
            v
        };

        // Set when a search returns a hard error (server unreachable): all bases
        // share one connection, so trying the rest — or the UPN pass — only
        // repeats the same ~10s×3 stall. A server-side rejection (e.rejected)
        // still lets the next base try.
        let mut unreachable = false;
        for base in &bases {
            let req = SearchRequest {
                base: base.clone(),
                scope: Scope::Subtree,
                filter: name_filter.clone(),
                attrs: attrs.clone(),
            };
            match self.search(&req, bind_dn, bind_pw) {
                Ok(entries) => {
                    for se in entries {
                        let canonical = Self::extract_first_attr(&se, &name_attr)
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| name.to_string());
                        let display = Self::extract_display_name(&se, &full_attr, &canonical);
                        if let Some(uid_str) = Self::extract_first_attr(&se, &uid_attr) {
                            if let Ok(u) = uid_str.parse::<i32>() {
                                let g = Self::extract_first_attr(&se, &gid_attr)
                                    .and_then(|s| s.trim().parse::<i32>().ok());
                                let user = CachedUser {
                                    id: canonical.clone(),
                                    uid_number: Some(u),
                                    primary_gid: g,
                                    display_name: display.clone(),
                                    fetched_at: Instant::now(),
                                };
                                {
                                    let mut cache = self
                                        .user_cache
                                        .lock()
                                        .unwrap_or_else(|p| p.into_inner());
                                    cache.insert(canonical.clone(), user.clone());
                                    if name != canonical {
                                        cache.insert(name.to_string(), user.clone());
                                    }
                                }
                                if let Some(uid) = user.uid_number {
                                    self.user_by_uid_cache
                                        .lock()
                                        .unwrap_or_else(|p| p.into_inner())
                                        .insert(uid, user);
                                }
                                return Some((u, g, display));
                            }
                        }
                    }
                }
                Err(e) if e.rejected => continue,
                Err(_) => {
                    unreachable = true;
                    break;
                }
            }
        }

        // If username looks like UPN, retry search on krbPrincipalName.
        if name.contains('@') && !unreachable {
            let p_filter = format!(
                "(&(objectClass={})({}={}))",
                obj,
                principal_attr,
                escape_ldap_filter(name)
            );
            for base in &bases {
                let req = SearchRequest {
                    base: base.clone(),
                    scope: Scope::Subtree,
                    filter: p_filter.clone(),
                    attrs: attrs.clone(),
                };
                match self.search(&req, bind_dn, bind_pw) {
                    Ok(entries) => {
                        for se in entries {
                            let canonical = Self::extract_first_attr(&se, &name_attr)
                                .filter(|s| !s.trim().is_empty())
                                .unwrap_or_else(|| principal_local_part(name).to_string());
                            let display = Self::extract_display_name(&se, &full_attr, &canonical);
                            if let Some(uid_str) = Self::extract_first_attr(&se, &uid_attr) {
                                if let Ok(u) = uid_str.parse::<i32>() {
                                    let g = Self::extract_first_attr(&se, &gid_attr)
                                        .and_then(|s| s.trim().parse::<i32>().ok());
                                    let user = CachedUser {
                                        id: canonical.clone(),
                                        uid_number: Some(u),
                                        primary_gid: g,
                                        display_name: display.clone(),
                                        fetched_at: Instant::now(),
                                    };
                                    {
                                        let mut cache = self
                                            .user_cache
                                            .lock()
                                            .unwrap_or_else(|p| p.into_inner());
                                        cache.insert(canonical.clone(), user.clone());
                                        if name != canonical {
                                            cache.insert(name.to_string(), user.clone());
                                        }
                                    }
                                    if let Some(uid) = user.uid_number {
                                        self.user_by_uid_cache
                                            .lock()
                                            .unwrap_or_else(|p| p.into_inner())
                                            .insert(uid, user);
                                    }
                                    return Some((u, g, display));
                                }
                            }
                        }
                    }
                    Err(e) if e.rejected => continue,
                    Err(_) => break,
                }
            }
        }
        self.mark_negative(format!("u:{name}"));
        None
    }

    pub fn resolve_group(&self, name: &str, bind_dn: &str, bind_pw: &str) -> Option<(i32, String)> {
        let (held, fresh) = self.held_set();
        let known = held.groups.get(name).map(|g| (g.gid, g.display.clone()));
        self.held_or(known, fresh, || self.find_group(name, bind_dn, bind_pw))
    }

    fn find_group(&self, name: &str, bind_dn: &str, bind_pw: &str) -> Option<(i32, String)> {
        if let Some(hit) = self.group_cache.lock().unwrap_or_else(|p| p.into_inner()).get(name).cloned() {
            if let Some(gid) = hit.gid_number {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                return Some((gid, hit.display_name.clone()));
            }
        }
        if self.negative_hit(&format!("g:{name}")) {
            return None;
        }
        self.cache_misses.fetch_add(1, Ordering::Relaxed);

        let gid_attr = self.posix_attributes.group_gid_number.clone();
        let name_attr = self.posix_attributes.group_name.clone();
        let obj = self.posix_attributes.group_object_class.clone();

        let filter = format!(
            "(&(objectClass={})({}={}))",
            obj,
            name_attr,
            escape_ldap_filter(name)
        );
        let attrs: Vec<String> = vec![
            name_attr.clone(),
            gid_attr.clone(),
            self.posix_attributes.group_member.clone(),
            "uniqueMember".into(),
            "memberUid".into(),
            "cn".into(),
            "displayName".into(),
        ];

        // Errors mark the key too: during an LDAP outage lookups back off to
        // one attempt per NEGATIVE_TTL instead of hammering the server.
        let entries = match self.service_search(&self.group_base, &filter, attrs, bind_dn, bind_pw)
        {
            Ok(e) => e,
            Err(_) => {
                self.mark_negative(format!("g:{name}"));
                return None;
            }
        };

        for se in entries {
            let display = Self::extract_display_name(&se, &name_attr, name);
            if let Some(gid_str) = Self::extract_first_attr(&se, &gid_attr) {
                if let Ok(g) = gid_str.parse::<i32>() {
                    let members = Self::extract_group_members(
                        &se,
                        &self.posix_attributes.group_member,
                    );
                    let group = CachedGroup {
                        id: name.to_string(),
                        gid_number: Some(g),
                        display_name: display.clone(),
                        members,
                        fetched_at: Instant::now(),
                    };
                    self.group_cache
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .insert(name.to_string(), group.clone());
                    if let Some(gid) = group.gid_number {
                        self.group_by_gid_cache.lock().unwrap_or_else(|p| p.into_inner()).insert(gid, group);
                    }
                    return Some((g, display));
                }
            }
        }
        self.mark_negative(format!("g:{name}"));
        None
    }

    pub fn resolve_user_by_uid(
        &self,
        uid: i32,
        bind_dn: &str,
        bind_pw: &str,
    ) -> Option<(String, String)> {
        let (held, fresh) = self.held_set();
        let known = held
            .user_by_uid
            .get(&uid)
            .and_then(|id| held.users.get_key_value(id))
            .map(|(id, u)| (id.clone(), u.display.clone()));
        self.held_or(known, fresh, || self.find_user_by_uid(uid, bind_dn, bind_pw))
    }

    fn find_user_by_uid(
        &self,
        uid: i32,
        bind_dn: &str,
        bind_pw: &str,
    ) -> Option<(String, String)> {
        if let Some(hit) = self.user_by_uid_cache.lock().unwrap_or_else(|p| p.into_inner()).get(&uid).cloned() {
            if hit.uid_number.is_some() {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                return Some((hit.id.clone(), hit.display_name.clone()));
            }
        }
        if self.negative_hit(&format!("uid:{uid}")) {
            return None;
        }
        self.cache_misses.fetch_add(1, Ordering::Relaxed);

        let uid_attr = self.posix_attributes.user_uid_number.clone();
        let name_attr = self.posix_attributes.user_name.clone();
        let obj = self.posix_attributes.user_object_class.clone();
        let full_attr = self.posix_attributes.user_full_name.clone();
        let gid_attr = self.posix_attributes.user_gid_number.clone();

        let filter = format!("(&(objectClass={})({}={}))", obj, uid_attr, uid);
        let attrs: Vec<String> = vec![
            name_attr.clone(),
            uid_attr.clone(),
            gid_attr.clone(),
            "cn".into(),
            "displayName".into(),
            full_attr.clone(),
        ];

        let entries = match self.service_search(&self.user_base, &filter, attrs, bind_dn, bind_pw)
        {
            Ok(e) => e,
            Err(_) => {
                self.mark_negative(format!("uid:{uid}"));
                return None;
            }
        };

        for se in entries {
            let id = Self::extract_first_attr(&se, &name_attr).unwrap_or_else(|| uid.to_string());
            let display = Self::extract_display_name(&se, &full_attr, &id);
            if let Some(uid_str) = Self::extract_first_attr(&se, &uid_attr) {
                if let Ok(u) = uid_str.parse::<i32>() {
                    if u == uid {
                        let cu = CachedUser {
                            id: id.clone(),
                            uid_number: Some(u),
                            primary_gid: Self::extract_first_attr(&se, &gid_attr)
                                .and_then(|s| s.trim().parse::<i32>().ok()),
                            display_name: display.clone(),
                            fetched_at: Instant::now(),
                        };
                        self.user_cache.lock().unwrap_or_else(|p| p.into_inner()).insert(id.clone(), cu.clone());
                        self.user_by_uid_cache.lock().unwrap_or_else(|p| p.into_inner()).insert(uid, cu);
                        return Some((id, display));
                    }
                }
            }
        }
        self.mark_negative(format!("uid:{uid}"));
        None
    }

    pub fn resolve_group_by_gid(
        &self,
        gid: i32,
        bind_dn: &str,
        bind_pw: &str,
    ) -> Option<(String, String)> {
        let (held, fresh) = self.held_set();
        let known = held
            .group_by_gid
            .get(&gid)
            .and_then(|id| held.groups.get_key_value(id))
            .map(|(id, g)| (id.clone(), g.display.clone()));
        self.held_or(known, fresh, || self.find_group_by_gid(gid, bind_dn, bind_pw))
    }

    /// Looks a group up so that the next snapshot has its name. A fresh full
    /// load has every group already, so then nothing is asked: a user's
    /// private gid, which has no group, would cost a search each time.
    pub fn warm_group(&self, gid: i32, bind_dn: &str, bind_pw: &str) {
        if !self.held_set().1 {
            let _ = self.resolve_group_by_gid(gid, bind_dn, bind_pw);
        }
    }

    fn find_group_by_gid(
        &self,
        gid: i32,
        bind_dn: &str,
        bind_pw: &str,
    ) -> Option<(String, String)> {
        if let Some(hit) = self.group_by_gid_cache.lock().unwrap_or_else(|p| p.into_inner()).get(&gid).cloned() {
            if hit.gid_number.is_some() {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                return Some((hit.id.clone(), hit.display_name.clone()));
            }
        }
        self.cache_misses.fetch_add(1, Ordering::Relaxed);

        // test-support: seed primary-gid groups for the rebulk loop without live LDAP.
        #[cfg(feature = "test-support")]
        if self.test_spec().is_some() {
            let (name, disp) = if gid == 1001 { ("staff", "staff") } else if gid == 600 { ("oldgrp", "oldgrp") } else if gid == 500 { ("devs", "devs") } else { ("g", "g") };
            if name != "g" {
                let cg = CachedGroup { id: name.to_string(), gid_number: Some(gid), display_name: disp.to_string(), members: vec![], fetched_at: Instant::now() };
                self.group_cache.lock().unwrap_or_else(|p| p.into_inner()).insert(name.to_string(), cg.clone());
                self.group_by_gid_cache.lock().unwrap_or_else(|p| p.into_inner()).insert(gid, cg);
                return Some((name.to_string(), disp.to_string()));
            }
        }

        if self.negative_hit(&format!("gid:{gid}")) {
            return None;
        }

        let gid_attr = self.posix_attributes.group_gid_number.clone();
        let name_attr = self.posix_attributes.group_name.clone();
        let obj = self.posix_attributes.group_object_class.clone();

        let filter = format!("(&(objectClass={})({}={}))", obj, gid_attr, gid);
        let attrs: Vec<String> = vec![
            name_attr.clone(),
            gid_attr.clone(),
            self.posix_attributes.group_member.clone(),
            "uniqueMember".into(),
            "memberUid".into(),
            "cn".into(),
            "displayName".into(),
        ];

        let entries = match self.service_search(&self.group_base, &filter, attrs, bind_dn, bind_pw)
        {
            Ok(e) => e,
            Err(_) => {
                self.mark_negative(format!("gid:{gid}"));
                return None;
            }
        };

        for se in entries {
            let id = Self::extract_first_attr(&se, &name_attr).unwrap_or_else(|| gid.to_string());
            let display = Self::extract_display_name(&se, &name_attr, &id);
            if let Some(gid_str) = Self::extract_first_attr(&se, &gid_attr) {
                if let Ok(g) = gid_str.parse::<i32>() {
                    if g == gid {
                        let members = Self::extract_group_members(
                            &se,
                            &self.posix_attributes.group_member,
                        );
                        let cg = CachedGroup {
                            id: id.clone(),
                            gid_number: Some(g),
                            display_name: display.clone(),
                            members,
                            fetched_at: Instant::now(),
                        };
                        self.group_cache.lock().unwrap_or_else(|p| p.into_inner()).insert(id.clone(), cg.clone());
                        self.group_by_gid_cache.lock().unwrap_or_else(|p| p.into_inner()).insert(gid, cg);
                        return Some((id, display));
                    }
                }
            }
        }
        self.mark_negative(format!("gid:{gid}"));
        None
    }

    fn group_gid_from_dn(&self, group_dn: &str, bind_dn: &str, bind_pw: &str) -> Option<i32> {
        let (held, fresh) = self.held_set();
        let known = held.gid_of_group_dn(group_dn);
        self.held_or(known, fresh, || self.find_gid_of_group_dn(group_dn, bind_dn, bind_pw))
    }

    fn find_gid_of_group_dn(&self, group_dn: &str, bind_dn: &str, bind_pw: &str) -> Option<i32> {
        // test-support: gid from the TEST spec for the GRPS memberOf path.
        // Unmatched DNs fall through to the cache-backed path (spec-driven).
        #[cfg(feature = "test-support")]
        if let Some(spec) = self.test_spec() {
            for tok in spec.split(';') {
                let f: Vec<&str> = tok.split(':').collect();
                if f.len() >= 3 && f[0] == "g" && group_dn.contains(f[1]) {
                    if let Ok(g) = f[2].parse::<i32>() { return Some(g); }
                }
            }
        }
        // The group is usually already cached (bulk load / prior resolve):
        // answer from the DN's RDN value without touching LDAP.
        if let Some(rdn) = group_dn
            .split(',')
            .next()
            .and_then(|r| r.split('=').nth(1))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let groups = self.group_cache.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(g) = groups.get(rdn).and_then(|c| c.gid_number) {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                return Some(g);
            }
            if let Some(g) = groups
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(rdn))
                .and_then(|(_, c)| c.gid_number)
            {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                return Some(g);
            }
        }
        // Whole-DN cache (positive full TTL, misses at NEGATIVE_TTL).
        if let Some(hit) = self.group_gid_by_dn_cache.lock().unwrap_or_else(|p| p.into_inner()).get(group_dn) {
            let ttl = if hit.gid.is_some() { IDENTITY_CACHE_TTL } else { NEGATIVE_TTL };
            if hit.fetched_at.elapsed() < ttl {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                return hit.gid;
            }
        }
        self.cache_misses.fetch_add(1, Ordering::Relaxed);
        let gid_attr = self.posix_attributes.group_gid_number.clone();
        // Errors cache as a short-TTL miss too (outage back-off, see above).
        let found = self
            .read_group_entry(group_dn, bind_dn, bind_pw)
            .ok()
            .and_then(|entries| Self::first_number(entries.first()?, &gid_attr));
        self.group_gid_by_dn_cache.lock().unwrap_or_else(|p| p.into_inner()).insert(
            group_dn.to_string(),
            CachedDnGid { gid: found, fetched_at: Instant::now() },
        );
        found
    }

    /// Reads one group by its DN: base scope, so exactly one entry.
    fn read_group_entry(
        &self,
        group_dn: &str,
        bind_dn: &str,
        bind_pw: &str,
    ) -> Result<Vec<SearchEntry>, SearchError> {
        let request = SearchRequest {
            base: group_dn.into(),
            scope: Scope::Base,
            filter: "(objectClass=*)".into(),
            attrs: vec![self.posix_attributes.group_gid_number.clone()],
        };
        self.search(&request, bind_dn, bind_pw)
    }

    fn first_number(se: &SearchEntry, attr: &str) -> Option<i32> {
        Self::extract_first_attr(se, attr)?.trim().parse().ok()
    }

    /// Every gid of a principal by the held set alone, primary first.
    fn held_gids(held: &HeldSet, name_or_principal: &str) -> Option<Vec<i32>> {
        let (id, user) = held
            .user(name_or_principal)
            .or_else(|| held.user(principal_local_part(name_or_principal)))?;
        Some(held.gids_of(user, &[id, name_or_principal]))
    }

    /// Every held user's gids, primary first, by login name. Never searches.
    pub fn held_group_gids(&self) -> HashMap<String, Vec<i32>> {
        let (held, _) = self.held_set();
        held.users.iter().map(|(id, u)| (id.clone(), held.gids_of(u, &[id.as_str()]))).collect()
    }

    /// Resolve gids for principal (primary + supp) via memberOf + member/gidNumber after RESOLVE uid.
    pub fn resolve_groups_for_principal(&self, name_or_principal: &str, bind_dn: &str, bind_pw: &str) -> Vec<i32> {
        let (is_machine, _) = classify_principal(name_or_principal, "", &[]);
        if is_machine {
            let snap = self.snapshot();
            return machine_group_gids_for_principal(name_or_principal, &snap);
        }
        let (held, fresh) = self.held_set();
        let known = Self::held_gids(&held, name_or_principal);
        if let (true, Some(gids)) = (fresh, &known) {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
            return gids.clone();
        }
        let (found, complete) = self.find_groups(name_or_principal, bind_dn, bind_pw);
        match known {
            Some(gids) if !complete => gids,
            _ => found,
        }
    }

    /// The gids, and whether the memberOf list was there to complete them.
    fn find_groups(
        &self,
        name_or_principal: &str,
        bind_dn: &str,
        bind_pw: &str,
    ) -> (Vec<i32>, bool) {
        let mut gids: Vec<i32> = vec![];
        let short = principal_local_part(name_or_principal);
        let primary = self
            .resolve_user(name_or_principal, bind_dn, bind_pw)
            .or_else(|| {
                (short != name_or_principal)
                    .then(|| self.resolve_user(short, bind_dn, bind_pw))
                    .flatten()
            });
        if let Some((_, Some(g), _)) = primary {
            if !gids.contains(&g) {
                gids.push(g);
            }
        }
        let try_memberof = |n: &str| -> Option<Vec<String>> {
            self.lookup_user_dn_and_memberof(n, bind_dn, bind_pw).map(|(_, m)| m)
        };
        let mut memberofs = try_memberof(name_or_principal);
        if memberofs.is_none() {
            let short = principal_local_part(name_or_principal);
            if short != name_or_principal {
                memberofs = try_memberof(short);
            }
        }
        let complete = memberofs.is_some();
        if let Some(mofs) = memberofs {
            for gdn in mofs {
                if let Some(g) = self.group_gid_from_dn(&gdn, bind_dn, bind_pw) {
                    if !gids.contains(&g) {
                        gids.push(g);
                    }
                }
            }
        }
        let short = principal_local_part(name_or_principal);
        let snap = self.snapshot();
        for ge in snap.groups.values() {
            if ge.members.iter().any(|m| m.eq_ignore_ascii_case(short) || m.eq_ignore_ascii_case(name_or_principal))
                && !gids.contains(&ge.gid)
            {
                gids.push(ge.gid);
            }
        }
        (gids, complete)
    }

    /// Filter for exact user name lookup (permission editor resolve paths).
    pub fn user_filter_by_name(&self, name: &str) -> String {
        format!(
            "(&(objectClass={})({}={}))",
            self.posix_attributes.user_object_class,
            self.posix_attributes.user_name,
            escape_ldap_filter(name)
        )
    }

    /// Filter for exact group name lookup.
    pub fn group_filter_by_name(&self, name: &str) -> String {
        format!(
            "(&(objectClass={})({}={}))",
            self.posix_attributes.group_object_class,
            self.posix_attributes.group_name,
            escape_ldap_filter(name)
        )
    }

    /// Presence filter for the full POSIX user/group list. The permission-editor
    /// autocomplete fetches the whole list and matches queries client-side, so no
    /// query is ever interpolated here (the old query pathway produced exact-only
    /// numeric clauses and substring assertions on integer attributes that LLDAP
    /// rejects — both wrong for autocomplete).
    pub(crate) fn build_posix_list_filter(obj_class: &str, num_attr: &str) -> String {
        format!("(&(objectClass={})({}=*))", obj_class, num_attr)
    }

    fn search_list_posix(
        &self,
        p: &PosixListParams,
        limit: usize,
    ) -> Result<Vec<PosixListRow>, String> {
        let attrs = vec![
            p.name_attr.into(),
            p.num_attr.into(),
            "cn".into(),
            "displayName".into(),
            p.display_attr.into(),
        ];
        let entries = self.service_search(p.base, p.filter, attrs, p.bind_dn, p.bind_pw)?;
        let mut out = Vec::new();
        for se in entries {
            let id = Self::extract_first_attr(&se, p.name_attr).unwrap_or_default();
            if id.is_empty() {
                continue;
            }
            let display = Self::extract_display_name(&se, p.display_attr, &id);
            let num = Self::extract_first_attr(&se, p.num_attr).and_then(|s| s.parse::<i32>().ok());
            out.push((id, num, display, se.dn));
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    /// Full user list (up to `limit`) for permission-editor autocomplete; the
    /// caller filters client-side. Err = LDAP unreachable/rejected, distinct
    /// from an empty directory.
    pub fn search_list_users(
        &self,
        bind_dn: &str,
        bind_pw: &str,
        limit: usize,
    ) -> Result<Vec<PosixListRow>, String> {
        let pa = &self.posix_attributes;
        let filter = Self::build_posix_list_filter(&pa.user_object_class, &pa.user_uid_number);
        let params = PosixListParams {
            base: &self.user_base,
            filter: &filter,
            name_attr: &pa.user_name,
            num_attr: &pa.user_uid_number,
            display_attr: &pa.user_full_name,
            bind_dn,
            bind_pw,
        };
        self.search_list_posix(&params, limit)
    }

    /// Returns the DN of the first LDAP entry matching filter under base.
    pub fn lookup_first_dn(
        &self,
        base: &str,
        filter: &str,
        bind_dn: &str,
        bind_pw: &str,
    ) -> Option<String> {
        let entries = self
            .service_search(base, filter, vec!["1.1".into()], bind_dn, bind_pw)
            .ok()?;
        entries.into_iter().next().map(|se| se.dn)
    }

    /// Lookup user DN and memberOf values for WebUI credential verify.
    pub fn lookup_user_dn_and_memberof(
        &self,
        username: &str,
        bind_dn: &str,
        bind_pw: &str,
    ) -> Option<(String, Vec<String>)> {
        // test-support: fixed memberOf answer for GRPS tests.
        #[cfg(feature = "test-support")]
        if self.test_spec().is_some() {
            return Some(("uid=test,ou=people".into(), vec!["cn=staff,ou=groups".into()]));
        }
        if let Some(hit) = self.memberof_cache.lock().unwrap_or_else(|p| p.into_inner()).get(username) {
            if hit.fetched_at.elapsed() < IDENTITY_CACHE_TTL {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                return Some((hit.dn.clone(), hit.memberofs.clone()));
            }
        }
        if self.negative_hit(&format!("mo:{username}")) {
            return None;
        }
        self.cache_misses.fetch_add(1, Ordering::Relaxed);
        let filter = self.user_filter_by_name(username);
        let name_attr = self.posix_attributes.user_name.clone();
        let entries = match self.service_search(
            &self.user_base,
            &filter,
            vec![name_attr, "memberOf".into()],
            bind_dn,
            bind_pw,
        ) {
            Ok(e) => e,
            Err(_) => {
                self.mark_negative(format!("mo:{username}"));
                return None;
            }
        };
        let Some(se) = entries.into_iter().next() else {
            self.mark_negative(format!("mo:{username}"));
            return None;
        };
        let memberofs = se
            .attrs
            .get("memberOf")
            .or_else(|| se.attrs.get("memberof"))
            .cloned()
            .unwrap_or_default();
        self.memberof_cache.lock().unwrap_or_else(|p| p.into_inner()).insert(
            username.to_string(),
            CachedMemberOf {
                dn: se.dn.clone(),
                memberofs: memberofs.clone(),
                fetched_at: Instant::now(),
            },
        );
        Some((se.dn, memberofs))
    }

    /// Lookup group DN by name for membership checks.
    pub fn lookup_group_dn(&self, group_name: &str, bind_dn: &str, bind_pw: &str) -> Option<String> {
        let filter = self.group_filter_by_name(group_name);
        self.lookup_first_dn(&self.group_base, &filter, bind_dn, bind_pw)
    }

    /// Is this user, by name, a member of the group with this DN? One search
    /// that distinguishes an LDAP failure (Err) from a definitive miss, so
    /// privileged callers can fail closed with an accurate reason. Uncached:
    /// every call is a live directory query.
    pub fn user_memberof_check(
        &self,
        username: &str,
        group_dn: &str,
        bind_dn: &str,
        bind_pw: &str,
    ) -> Result<bool, String> {
        let filter = format!(
            "(&{}(memberOf={}))",
            self.user_filter_by_name(username),
            escape_ldap_filter(group_dn)
        );
        let entries =
            self.service_search(&self.user_base, &filter, vec!["1.1".into()], bind_dn, bind_pw)?;
        Ok(!entries.is_empty())
    }

    /// Full group list (up to `limit`) for permission-editor autocomplete; the
    /// caller filters client-side. Err = LDAP unreachable/rejected, distinct
    /// from an empty directory.
    pub fn search_list_groups(
        &self,
        bind_dn: &str,
        bind_pw: &str,
        limit: usize,
    ) -> Result<Vec<PosixListRow>, String> {
        let pa = &self.posix_attributes;
        let filter = Self::build_posix_list_filter(&pa.group_object_class, &pa.group_gid_number);
        let params = PosixListParams {
            base: &self.group_base,
            filter: &filter,
            name_attr: &pa.group_name,
            num_attr: &pa.group_gid_number,
            display_attr: &pa.group_name,
            bind_dn,
            bind_pw,
        };
        self.search_list_posix(&params, limit)
    }

    pub fn cache_stats(&self) -> (u64, u64) {
        (
            self.cache_hits.load(Ordering::Relaxed),
            self.cache_misses.load(Ordering::Relaxed),
        )
    }

    /// Total LDAP binds performed since start (each is a KLLDAP "login").
    pub fn bind_stats(&self) -> u64 {
        self.bind_count.load(Ordering::Relaxed)
    }

    /// (user, group) entry counts for UI stats display.
    pub fn cache_entry_counts(&self) -> (usize, usize) {
        let (held, _) = self.held_set();
        let users = self.user_cache.lock().unwrap_or_else(|p| p.into_inner());
        let groups = self.group_cache.lock().unwrap_or_else(|p| p.into_inner());
        (
            held.users.len() + users.keys().filter(|k| !held.users.contains_key(*k)).count(),
            held.groups.len() + groups.keys().filter(|k| !held.groups.contains_key(*k)).count(),
        )
    }

    /// Loads every user and group, and returns the number of users, or 0 when
    /// the load failed and the held identities stay. Group numbers that the
    /// group list leaves out are not looked up; see `reload_identities`.
    pub fn load_full_identities(&self, bind_dn: &str, bind_pw: &str) -> usize {
        let _gate = self.load_gate.lock().unwrap_or_else(|p| p.into_inner());
        self.load(bind_dn, bind_pw, false).map_or(0, |c| c.users)
    }

    /// Loads every user and group in two searches and replaces the held set.
    /// On any failure, or an answer that cannot be right, nothing changes.
    ///
    /// A server without directoryRevision may leave numbered groups out of its
    /// group list. Those that a memberOf names are then read once each.
    pub fn reload_identities(
        &self,
        bind_dn: &str,
        bind_pw: &str,
    ) -> Result<IdentityCounts, String> {
        let _gate = self.load_gate.lock().unwrap_or_else(|p| p.into_inner());
        self.load(bind_dn, bind_pw, true)
    }

    /// Loads when no fresh set is held, but not again within NEGATIVE_TTL of
    /// the last try. True when it loaded.
    pub fn load_if_missing(&self, bind_dn: &str, bind_pw: &str) -> bool {
        let _gate = self.load_gate.lock().unwrap_or_else(|p| p.into_inner());
        let tried = *self.last_load_try.lock().unwrap_or_else(|p| p.into_inner());
        if self.held_set().1 || tried.is_some_and(|t| t.elapsed() < NEGATIVE_TTL) {
            return false;
        }
        self.load(bind_dn, bind_pw, true).is_ok()
    }

    /// The caller holds `load_gate`.
    fn load(
        &self,
        bind_dn: &str,
        bind_pw: &str,
        read_unlisted: bool,
    ) -> Result<IdentityCounts, String> {
        *self.last_load_try.lock().unwrap_or_else(|p| p.into_inner()) = Some(Instant::now());
        let result = self
            .fetch_identities(bind_dn, bind_pw, read_unlisted)
            .and_then(|set| self.hold(set));
        if result.is_err() {
            // A session keeps the rights it had when it was bound. If those are
            // what is wrong, only a new one shows that they were given back.
            self.close_pooled_conns();
        }
        result
    }

    fn fetch_identities(
        &self,
        bind_dn: &str,
        bind_pw: &str,
        read_unlisted: bool,
    ) -> Result<HeldSet, String> {
        // test-support: drive rebulk + primary loop without live LDAP.
        #[cfg(feature = "test-support")]
        if let Some(spec) = self.test_spec() {
            return Ok(HeldSet::from_test_spec(&spec));
        }

        let (before, _) = self.held_set();
        let mut set = HeldSet::default();
        let pa = &self.posix_attributes;

        let attrs: Vec<String> = vec![
            pa.user_name.clone(),
            pa.user_uid_number.clone(),
            pa.user_gid_number.clone(),
            "cn".into(),
            "displayName".into(),
            pa.user_full_name.clone(),
            "memberOf".into(),
            pa.user_principal_name.clone(),
        ];
        let filter = format!("(objectClass={})", pa.user_object_class);
        let (entries, from_root) = self
            .list_all(
                &self.user_base,
                &filter,
                attrs,
                before.users_from_root,
                false,
                (bind_dn, bind_pw),
            )
            .map_err(|e| format!("users: {e}"))?;
        // A service account that lost its reader group still sees itself.
        let norm_bind = normalize_dn(bind_dn);
        let only_self = !entries.is_empty()
            && entries.iter().all(|se| normalize_dn(&se.dn) == norm_bind);
        if only_self && before.users.len() > 1 {
            return Err("users: the service account sees only itself".into());
        }
        set.users_from_root = from_root;
        for se in &entries {
            self.hold_user(&mut set, se);
        }

        let attrs: Vec<String> = vec![
            pa.group_name.clone(),
            pa.group_gid_number.clone(),
            pa.group_member.clone(),
            "uniqueMember".into(),
            "memberUid".into(),
            "cn".into(),
            "displayName".into(),
        ];
        let filter = format!("(objectClass={})", pa.group_object_class);
        let allow_empty_groups = self.revision_moved_for_empty_groups();
        let (entries, from_root) = self
            .list_all(
                &self.group_base,
                &filter,
                attrs,
                before.groups_from_root,
                allow_empty_groups,
                (bind_dn, bind_pw),
            )
            .map_err(|e| format!("groups: {e}"))?;
        set.groups_from_root = from_root;
        for se in &entries {
            self.hold_group(&mut set, se);
        }

        if read_unlisted && self.held().offers_revision != Some(true) {
            for dn in set.unlisted_group_dns() {
                let gid = match self.read_group_entry(&dn, bind_dn, bind_pw) {
                    Ok(entries) if !entries.is_empty() => {
                        Self::first_number(&entries[0], &pa.group_gid_number)
                    }
                    // Not shown to us, which is not the same as gone.
                    Ok(_) => before.gid_of_group_dn(&dn),
                    Err(e) if e.rejected => before.gid_of_group_dn(&dn),
                    Err(e) => return Err(format!("group {dn}: {}", e.message)),
                };
                set.set_group_gid(&dn, gid);
            }
        }
        Ok(set)
    }

    /// Lists a whole tree in one search from the directory root, where custom
    /// OUs are seen too. The configured base lies below the root, so it is
    /// asked only when the root gives nothing, and never to replace a list
    /// that did come from the root. Also returns whether this one did.
    fn list_all(
        &self,
        configured: &str,
        filter: &str,
        attrs: Vec<String>,
        held_from_root: bool,
        allow_empty_from_root: bool,
        (bind_dn, bind_pw): (&str, &str),
    ) -> Result<(Vec<SearchEntry>, bool), String> {
        let mut request = SearchRequest {
            base: self.directory_root(configured),
            scope: Scope::Subtree,
            filter: filter.into(),
            attrs,
        };
        let is_root = request.base == configured;
        let why = match self.search(&request, bind_dn, bind_pw) {
            Ok(entries) if !entries.is_empty() || is_root || allow_empty_from_root => {
                return Ok((entries, true))
            }
            Ok(_) => "empty answer from the directory root".to_string(),
            Err(e) if e.rejected && !is_root => e.message,
            Err(e) => return Err(e.message),
        };
        if held_from_root {
            return Err(why);
        }
        request.base = configured.to_string();
        let entries = self.search(&request, bind_dn, bind_pw).map_err(|e| e.message)?;
        Ok((entries, false))
    }

    fn hold_user(&self, set: &mut HeldSet, se: &SearchEntry) {
        let pa = &self.posix_attributes;
        let id = Self::extract_first_attr(se, &pa.user_name).unwrap_or_default();
        let Some(uid) = Self::first_number(se, &pa.user_uid_number).filter(|_| !id.is_empty())
        else {
            return;
        };
        let user = HeldUser {
            uid,
            gid: Self::first_number(se, &pa.user_gid_number).unwrap_or(uid),
            display: Self::extract_display_name(se, &pa.user_full_name, &id),
            member_of: Self::all_values(se, "memberOf"),
        };
        set.insert_user(&id, user, &Self::all_values(se, &pa.user_principal_name));
    }

    fn hold_group(&self, set: &mut HeldSet, se: &SearchEntry) {
        let pa = &self.posix_attributes;
        let name = Self::extract_first_attr(se, &pa.group_name).unwrap_or_default();
        match Self::first_number(se, &pa.group_gid_number) {
            Some(gid) if !name.is_empty() => {
                let group = HeldGroup {
                    gid,
                    display: Self::extract_display_name(se, &pa.group_name, &name),
                    members: Self::extract_group_members(se, &pa.group_member),
                };
                set.insert_group(&name, &se.dn, group);
            }
            // Listed without a number, so there is no need to read it again.
            gid => set.set_group_gid(&se.dn, gid),
        }
    }

    fn all_values(se: &SearchEntry, name: &str) -> Vec<String> {
        se.attrs
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .flat_map(|(_, values)| values.iter().cloned())
            .collect()
    }

    /// Puts a loaded set in force, unless it is empty where the held one is
    /// not: an empty answer is never "these identities are gone" unless KLLDAP
    /// explicitly answered Ok(empty) for groups after advancing directoryRevision.
    fn hold(&self, set: HeldSet) -> Result<IdentityCounts, String> {
        let counts = IdentityCounts { users: set.users.len(), groups: set.groups.len() };
        {
            let mut held = self.held();
            if counts.users == 0 && !held.set.users.is_empty() {
                return Err(format!("no users in the answer, {} held", held.set.users.len()));
            }
            let revision_moved = held.offers_revision == Some(true)
                && held.last_seen_revision.is_some()
                && held.last_seen_revision != held.revision.value;
            if counts.groups == 0 && !held.set.groups.is_empty() && !revision_moved {
                return Err(format!("no groups in the answer, {} held", held.set.groups.len()));
            }
            if !held.set.same_identities(&set) {
                held.changes += 1;
            }
            held.set = Arc::new(set);
            held.confirmed_at = Some(Instant::now());
        }
        // Everything looked up before this, memberOf and misses included, is
        // older than the new set. Left in place it would mask a changed
        // membership for ten minutes.
        self.clear_lookups();
        Ok(counts)
    }

    /// Rises each time a load brought different identities.
    pub fn identity_changes(&self) -> u64 {
        self.held().changes
    }

    /// Reads directoryRevision from the base entry. None means this server has
    /// none (KLLDAP before 0.8.6, or another server). An Err says nothing
    /// about the directory: neither "changed" nor "not offered".
    ///
    /// When the answer is the held revision, the held set counts as fresh.
    pub fn read_directory_revision(
        &self,
        bind_dn: &str,
        bind_pw: &str,
    ) -> Result<Option<String>, String> {
        #[cfg(feature = "test-support")]
        if self.test_spec().is_some() {
            return Ok(None);
        }
        let request = SearchRequest {
            base: self.directory_root(&self.user_base),
            scope: Scope::Base,
            filter: "(objectClass=*)".into(),
            attrs: vec![DIRECTORY_REVISION_ATTR.into()],
        };
        // Some servers refuse this search or show no base entry. From one that
        // did offer a revision before, that is trouble and not a downgrade.
        let offered = self.revision_offered() == Some(true);
        let entries = match self.search(&request, bind_dn, bind_pw) {
            Ok(entries) if entries.is_empty() && offered => {
                return Err("the base entry is not shown".into())
            }
            Ok(entries) => entries,
            Err(e) if e.rejected && !offered => vec![],
            Err(e) => return Err(e.message),
        };
        let found = entries
            .first()
            .and_then(|se| Self::all_values(se, DIRECTORY_REVISION_ATTR).into_iter().next())
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let mut held = self.held();
        held.offers_revision = Some(found.is_some());
        held.last_seen_revision = found.clone();
        if found.is_some() && found == held.revision.value {
            held.confirmed_at = Some(Instant::now());
        }
        Ok(found)
    }

    /// Whether the server has a directoryRevision. None until it was asked.
    pub fn revision_offered(&self) -> Option<bool> {
        self.held().offers_revision
    }

    /// The revision of the held identities, and how often it was replaced.
    pub fn held_revision(&self) -> HeldRevision {
        self.held().revision.clone()
    }

    /// Records the revision that was read BEFORE a load that has succeeded. A
    /// change made during the load then differs at the next read.
    pub fn hold_revision(&self, revision: Option<String>) {
        let mut held = self.held();
        if held.revision.value != revision {
            held.revision.value = revision;
            held.revision.changes += 1;
        }
    }

    pub fn snapshot(&self) -> IdMapSnapshot {
        self.evict_expired();
        let (held, _) = self.held_set();
        let mut snap = IdMapSnapshot {
            users: held
                .users
                .iter()
                .map(|(id, u)| {
                    let entry =
                        PosixUserEntry { uid: u.uid, gid: u.gid, display: u.display.clone() };
                    (id.clone(), entry)
                })
                .collect(),
            groups: held
                .groups
                .iter()
                .map(|(id, g)| {
                    let entry = PosixGroupEntry {
                        gid: g.gid,
                        display: g.display.clone(),
                        members: g.members.clone(),
                    };
                    (id.clone(), entry)
                })
                .collect(),
            by_uid: held.user_by_uid.clone(),
            by_gid: held.group_by_gid.clone(),
        };

        // The held rows win: a group looked up by itself comes without members.
        for (name, cu) in self.user_cache.lock().unwrap_or_else(|p| p.into_inner()).iter() {
            if let Some(uid) = cu.uid_number {
                snap.users.entry(name.clone()).or_insert_with(|| PosixUserEntry {
                    uid,
                    gid: cu.primary_gid.unwrap_or(uid),
                    display: cu.display_name.clone(),
                });
                snap.by_uid.entry(uid).or_insert_with(|| name.clone());
            }
        }
        for (name, cg) in self.group_cache.lock().unwrap_or_else(|p| p.into_inner()).iter() {
            if let Some(gid) = cg.gid_number {
                snap.groups.entry(name.clone()).or_insert_with(|| PosixGroupEntry {
                    gid,
                    display: cg.display_name.clone(),
                    members: cg.members.clone(),
                });
                snap.by_gid.entry(gid).or_insert_with(|| name.clone());
            }
        }
        snap
    }

}

/// Normalizes DN whitespace around `,` and `=` and lowercases for comparison.
fn normalize_dn(dn: &str) -> String {
    dn.split(',')
        .map(|rdn| {
            rdn.split('=')
                .map(str::trim)
                .collect::<Vec<_>>()
                .join("=")
                .to_ascii_lowercase()
        })
        .collect::<Vec<_>>()
        .join(",")
}

impl Drop for IdLdapResolver {
    fn drop(&mut self) {
        // Each pooled `ldap3::LdapConn` owns an internal Tokio runtime; dropping
        // one directly on a Tokio async worker thread panics. Offload live LDAP
        // connections to a detached OS thread so any caller may drop safely.
        let conns: Vec<PooledConn> = self
            .conn_pool
            .get_mut()
            .map(std::mem::take)
            .unwrap_or_default();
        let has_ldap = conns.iter().any(|p| matches!(p.conn, Conn::Ldap(_)));
        if has_ldap {
            let _ = std::thread::Builder::new()
                .name("ldap-pool-drop".into())
                .spawn(move || {
                    for p in conns {
                        p.conn.close();
                    }
                });
        }
    }
}

/// Supplemental gids from LDAP snapshot group membership for a machine principal.
/// Includes groups listing the host short/local/principal forms or login `root` (uid0 getgrouplist path).
pub fn machine_supplemental_gids_from_snapshot(
    principal: &str,
    snap: &IdMapSnapshot,
) -> Vec<i32> {
    let short = machine_short_name(principal);
    let local = principal_local_part(principal);
    let mut supps = Vec::new();
    for entry in snap.groups.values() {
        let g = entry.gid;
        if g == 0 {
            continue;
        }
        let member_hit = entry.members.iter().any(|m| {
            let m = m.trim();
            m.eq_ignore_ascii_case(short)
                || m.eq_ignore_ascii_case(local)
                || m.eq_ignore_ascii_case(principal)
                || m.eq_ignore_ascii_case("root")
        });
        if member_hit && !supps.contains(&g) {
            supps.push(g);
        }
    }
    supps.sort_unstable();
    supps
}

/// Primary (0) + supplemental gids for a machine Kerberos principal.
pub fn machine_group_gids_for_principal(principal: &str, snap: &IdMapSnapshot) -> Vec<i32> {
    let mut gids = vec![MACHINE_GID as i32];
    for g in machine_supplemental_gids_from_snapshot(principal, snap) {
        if g != MACHINE_GID as i32 && !gids.contains(&g) {
            gids.push(g);
        }
    }
    gids
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{FALLBACK_NOBODY_GID, MACHINE_GID};
    use crate::ldap::fake::Fault;

    #[test]
    fn pool_entry_stale_after_idle_max() {
        let now = Instant::now();
        // Fresh and just-under-ceiling connections are reused.
        assert!(!pool_entry_stale(now, now));
        assert!(!pool_entry_stale(now - (POOL_IDLE_MAX / 2), now));
        // Past the ceiling it is rebound instead.
        assert!(pool_entry_stale(now - POOL_IDLE_MAX - Duration::from_secs(1), now));
    }

    #[test]
    fn group_gid_from_dn_answers_from_group_cache_without_ldap() {
        // Unreachable URI: any accidental LDAP path would return None fast.
        let r = IdLdapResolver::new(
            "ldaps://127.0.0.1:1",
            "ou=people,dc=t",
            "ou=groups,dc=t",
            resolve_posix_attribute_mapping(&PosixMappingInput::default()),
            true,
            false,
            None,
        );
        r.group_cache.lock().unwrap_or_else(|p| p.into_inner()).insert(
            "media".into(),
            CachedGroup {
                id: "media".into(),
                gid_number: Some(3005),
                display_name: "media".into(),
                members: vec![],
                fetched_at: Instant::now(),
            },
        );
        assert_eq!(
            r.group_gid_from_dn("cn=media,ou=groups,dc=t", "dn", "pw"),
            Some(3005),
            "RDN short-circuit must resolve from the loaded group cache"
        );
        assert_eq!(
            r.group_gid_from_dn("cn=MEDIA,ou=groups,dc=t", "dn", "pw"),
            Some(3005),
            "case-insensitive RDN match must also short-circuit"
        );
    }

    #[test]
    fn service_search_times_out_on_a_stalled_server() {
        // A server that accepts the TCP connection but never answers the bind
        // must not hang the caller forever: the op timeout bounds it.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            // Accept and hold the connection open without ever replying.
            if let Ok((stream, _)) = listener.accept() {
                std::thread::sleep(Duration::from_secs(10));
                drop(stream);
            }
        });

        std::env::set_var("NFS_KLLDAP_LDAP_OP_TIMEOUT_SECS", "2");
        let r = IdLdapResolver::new(
            &format!("ldap://127.0.0.1:{port}"),
            "ou=people,dc=t",
            "ou=groups,dc=t",
            resolve_posix_attribute_mapping(&PosixMappingInput::default()),
            false,
            false,
            None,
        );
        let start = Instant::now();
        let got = r.resolve_user("stalled", "dn", "pw");
        let elapsed = start.elapsed();
        std::env::remove_var("NFS_KLLDAP_LDAP_OP_TIMEOUT_SECS");

        assert!(got.is_none(), "a stalled server yields no result");
        assert!(
            elapsed < Duration::from_secs(9),
            "resolve must be bounded by the op timeout, took {elapsed:?}"
        );
    }

    #[test]
    fn negative_cache_blocks_repeat_ldap_misses_briefly() {
        let r = IdLdapResolver::new(
            "ldaps://127.0.0.1:1",
            "ou=people,dc=t",
            "ou=groups,dc=t",
            resolve_posix_attribute_mapping(&PosixMappingInput::default()),
            true,
            false,
            None,
        );
        // First miss walks the (refused) LDAP path and marks the key.
        assert!(r.resolve_group("nosuch", "dn", "pw").is_none());
        assert!(r.negative_hit("g:nosuch"), "miss must be remembered");
        let (_, misses_after_first) = r.cache_stats();
        // Second call must be answered by the negative cache, not LDAP.
        assert!(r.resolve_group("nosuch", "dn", "pw").is_none());
        let (_, misses_after_second) = r.cache_stats();
        assert_eq!(
            misses_after_first, misses_after_second,
            "negative hit must not re-enter the LDAP miss path"
        );
    }

    #[test]
    fn a_good_load_clears_membership_and_related_caches() {
        // Regression: a load must drop the memberOf / DN->gid / negative
        // caches (not just user/group), or a group-membership change stays
        // masked for the 10-min TTL even after a rebulk — the 2026-07-11
        // propagation failure. A load that fails keeps them, with the rest.
        let (dir, r) = fake_with_alice();
        let stale = |r: &IdLdapResolver| {
            r.memberof_cache.lock().unwrap_or_else(|p| p.into_inner()).insert(
                "alice".into(),
                CachedMemberOf {
                    dn: "uid=alice,ou=people,dc=t".into(),
                    memberofs: vec!["cn=oldgroup,ou=groups,dc=t".into()],
                    fetched_at: Instant::now(),
                },
            );
            r.group_gid_by_dn_cache.lock().unwrap_or_else(|p| p.into_inner()).insert(
                "cn=oldgroup,ou=groups,dc=t".into(),
                CachedDnGid { gid: Some(500), fetched_at: Instant::now() },
            );
            r.mark_negative("g:ghost".into());
        };
        let left = |r: &IdLdapResolver| {
            (
                r.memberof_cache.lock().unwrap_or_else(|p| p.into_inner()).len(),
                r.group_gid_by_dn_cache.lock().unwrap_or_else(|p| p.into_inner()).len(),
                r.negative_hit("g:ghost"),
            )
        };

        stale(&r);
        dir.set_fault(Some(Fault::GroupsRefused));
        assert_eq!(r.load_full_identities("dn", "pw"), 0);
        assert_eq!(left(&r), (1, 1, true), "a failed load must change nothing");

        dir.set_fault(None);
        assert_eq!(r.load_full_identities("dn", "pw"), 1);
        assert_eq!(left(&r), (0, 0, false), "a good load must drop all three");
    }

    /// alice is in media by memberOf only, and in staff, which has no number.
    fn fake_with_alice() -> (Arc<FakeDirectory>, IdLdapResolver) {
        let dir = Arc::new(FakeDirectory::new("dc=t"));
        dir.put_user("alice", 3001, 3000, &["media", "staff"]);
        dir.put_group("users", 3000, &[]);
        dir.put_group("media", 3005, &[]);
        dir.set_revision(Some("41"));
        let r = IdLdapResolver::over_fake(Arc::clone(&dir));
        (dir, r)
    }

    /// Makes the held set too old to answer by itself.
    fn age(r: &IdLdapResolver) {
        r.held().confirmed_at = None;
    }

    #[test]
    fn full_load_is_two_searches_and_answers_everything_after() {
        let (dir, r) = fake_with_alice();
        for i in 0..20 {
            // Private gids without a group must not cost a search each either.
            dir.put_user(&format!("user{i}"), 4000 + i, 4000 + i, &["media", "staff"]);
        }
        assert_eq!(r.read_directory_revision("dn", "pw"), Ok(Some("41".into())));
        dir.take_searches();

        let counts = r.reload_identities("dn", "pw").expect("load");
        assert_eq!(counts, IdentityCounts { users: 21, groups: 2 });
        assert_eq!(
            dir.take_searches(),
            ["dc=t Subtree (objectClass=posixAccount)", "dc=t Subtree (objectClass=posixGroup)"]
        );

        for (id, gids) in r.held_group_gids() {
            let principal = format!("{id}@EX.COM");
            assert!(gids.contains(&3005), "{id}: memberOf must come from the user search");
            assert_eq!(r.resolve_groups_for_principal(&principal, "dn", "pw"), gids);
            assert!(r.resolve_user(&principal, "dn", "pw").is_some(), "{id}: by principal");
            r.warm_group(gids[0], "dn", "pw");
        }
        assert_eq!(dir.take_searches(), Vec::<String>::new(), "no search after the load");
        assert_eq!(dir.binds(), 1);

        let snap = r.snapshot();
        assert_eq!(snap.users.len(), 21, "principals are not extra users");
        assert_eq!(snap.by_uid[&3001], "alice");
    }

    #[test]
    fn older_server_reads_each_unlisted_group_once() {
        let (dir, r) = fake_with_alice();
        dir.set_revision(None);
        // The posixGroup search leaves sudo out although it has a number.
        dir.put("cn=sudo,ou=groups,dc=t", &[("objectClass", &["groupOfNames"]), ("gidNumber", &["3004"])]);
        dir.put("cn=staff,ou=groups,dc=t", &[("objectClass", &["groupOfNames"])]);
        // A posixGroup that is listed without a number needs no second look.
        dir.put("cn=plain,ou=groups,dc=t", &[("objectClass", &["posixGroup"]), ("cn", &["plain"])]);
        for id in ["bob", "carol"] {
            dir.put_user(id, 3010, 3000, &["sudo", "staff", "plain"]);
        }
        r.reload_identities("dn", "pw").expect("load");
        let mut reads = dir.take_searches().split_off(2);
        reads.sort();
        assert_eq!(
            reads,
            [
                "cn=staff,ou=groups,dc=t Base (objectClass=*)",
                "cn=sudo,ou=groups,dc=t Base (objectClass=*)"
            ]
        );
        assert_eq!(r.held_group_gids()["bob"], [3000, 3004]);
    }

    #[test]
    fn load_finds_custom_ous_and_never_narrows() {
        let (dir, r) = fake_with_alice();
        dir.put_user_in("staff", "dora", 3020, 3000, &[]);
        // Nothing held: the configured base is better than no answer.
        dir.set_fault(Some(Fault::RootRefused));
        assert_eq!(r.reload_identities("dn", "pw").map(|c| c.users), Ok(1));
        dir.set_fault(None);
        assert_eq!(r.reload_identities("dn", "pw").map(|c| c.users), Ok(2), "dora has her own OU");
        // Now the configured base alone would lose dora.
        dir.set_fault(Some(Fault::RootRefused));
        assert!(r.reload_identities("dn", "pw").is_err());
        assert!(r.snapshot().users.contains_key("dora"));
    }

    #[test]
    fn no_failed_or_empty_load_drops_an_identity() {
        let (dir, r) = fake_with_alice();
        dir.put_user("svc", 3099, 3000, &[]);
        r.reload_identities("dn", "pw").expect("first load");
        let gids = r.held_group_gids();
        let still_there = |why: &str| {
            assert!(r.reload_identities("uid=svc,ou=people,dc=t", "pw").is_err(), "{why}");
            assert_eq!(r.held_group_gids(), gids, "{why}");
            assert_eq!(r.identity_changes(), 1, "{why}");
            // Even too old to trust, the held answer beats none.
            age(&r);
            assert_eq!(
                r.resolve_user("alice", "dn", "pw"),
                Some((3001, Some(3000), "alice".into())),
                "{why}"
            );
            assert!(r.resolve_groups_for_principal("alice@EX.COM", "dn", "pw").contains(&3005), "{why}");
        };

        for fault in [Fault::Down, Fault::GroupsRefused, Fault::Truncated] {
            dir.set_fault(Some(fault));
            still_there(&format!("{fault:?}"));
        }
        dir.set_fault(None);

        dir.remove("cn=users,ou=groups,dc=t");
        dir.remove("cn=media,ou=groups,dc=t");
        still_there("empty group list without revision move");
        // When KLLDAP advances directoryRevision and explicitly returns 0 groups,
        // deleting the last group must propagate.
        dir.set_revision(Some("42"));
        assert_eq!(r.read_directory_revision("dn", "pw"), Ok(Some("42".into())));
        assert_eq!(
            r.reload_identities("uid=svc,ou=people,dc=t", "pw"),
            Ok(IdentityCounts { users: 2, groups: 0 })
        );
        assert!(r.snapshot().groups.is_empty());
        r.hold_revision(Some("42".into()));

        dir.put_group("users", 3000, &[]);
        dir.set_revision(Some("43"));
        assert_eq!(r.read_directory_revision("dn", "pw"), Ok(Some("43".into())));
        r.reload_identities("dn", "pw").expect("restore users group");
        r.hold_revision(Some("43".into()));
        dir.remove("uid=alice,ou=people,dc=t");
        assert!(r.reload_identities("uid=svc, ou=people, dc=t", "pw").is_err(), "only_self with spaces");
        dir.remove("uid=svc,ou=people,dc=t");
        assert!(r.reload_identities("uid=svc,ou=people,dc=t", "pw").is_err(), "empty user list");
    }

    #[test]
    fn non_dc_search_base_is_used_for_revision_and_full_load() {
        let dir = Arc::new(FakeDirectory::new("o=acme"));
        dir.put_user("alice", 3001, 3000, &[]);
        dir.put_group("users", 3000, &[]);
        dir.set_revision(Some("9"));
        let r = IdLdapResolver::over_fake(Arc::clone(&dir));
        assert_eq!(r.read_directory_revision("dn", "pw"), Ok(Some("9".into())));
        let counts = r.reload_identities("dn", "pw").expect("non-dc load");
        assert_eq!(counts, IdentityCounts { users: 1, groups: 1 });
        assert_eq!(
            dir.take_searches(),
            [
                "o=acme Base (objectClass=*)",
                "o=acme Subtree (objectClass=posixAccount)",
                "o=acme Subtree (objectClass=posixGroup)"
            ]
        );
    }

    #[test]
    fn clear_caches_drops_held_revision_and_pool_distinguishes_passwords() {
        let (dir, r) = fake_with_alice();
        assert_eq!(r.read_directory_revision("dn", "pw1"), Ok(Some("41".into())));
        r.reload_identities("dn", "pw1").expect("load");
        r.hold_revision(Some("41".into()));
        assert_eq!(r.held_revision().value.as_deref(), Some("41"));
        r.clear_caches();
        assert_eq!(r.held_revision().value, None);
        // Changing password with the same bind DN must not reuse the old pool entry.
        assert_eq!(dir.binds(), 1);
        assert!(r.read_directory_revision("dn", "pw2").is_ok());
        assert_eq!(dir.binds(), 2);
    }

    #[test]
    fn refused_bind_keeps_identities_and_is_not_repeated() {
        let (dir, r) = fake_with_alice();
        r.reload_identities("dn", "pw").expect("first load");
        assert_eq!(dir.binds(), 1);

        // The policy refuses new binds; the open connection still works.
        dir.set_fault(Some(Fault::BindRefused));
        assert!(r.read_directory_revision("dn", "pw").is_ok());
        assert_eq!(dir.binds(), 1);

        dir.restart();
        for _ in 0..5 {
            assert!(r.read_directory_revision("dn", "pw").is_err());
            assert!(r.reload_identities("dn", "pw").is_err());
        }
        assert_eq!(dir.binds(), 2, "one refused bind, then wait");
        assert_eq!(r.snapshot().users.len(), 1);
        assert!(r.resolve_groups_for_principal("alice", "dn", "pw").contains(&3005));

        // A corrected password does not wait.
        dir.set_fault(None);
        assert!(r.reload_identities("dn", "corrected").is_ok());
        assert_eq!(dir.binds(), 3);
    }

    #[test]
    fn refused_search_keeps_the_session_but_a_failed_load_ends_it() {
        let (dir, r) = fake_with_alice();
        for _ in 0..3 {
            assert!(r.group_gid_from_dn("cn=nosuch,ou=groups,dc=t", "dn", "pw").is_none());
            r.clear_caches();
        }
        assert_eq!(dir.binds(), 1);
        dir.set_fault(Some(Fault::Truncated));
        assert!(r.reload_identities("dn", "pw").is_err());
        dir.set_fault(None);
        assert!(r.reload_identities("dn", "pw").is_ok());
        assert_eq!(dir.binds(), 2);
    }

    #[test]
    fn server_restart_costs_one_bind_and_no_failure() {
        let (dir, r) = fake_with_alice();
        let creds = creds_key("dn", "pw");
        for _ in 0..POOL_MAX_CONNS {
            r.store_pooled_conn(Conn::Fake(0), creds);
        }
        dir.restart();
        assert!(r.reload_identities("dn", "pw").is_ok());
        assert_eq!(dir.binds(), 1);
    }

    #[test]
    fn revision_is_read_from_the_base_entry_without_a_new_bind() {
        let (dir, r) = fake_with_alice();
        assert_eq!(r.revision_offered(), None);
        for _ in 0..3 {
            assert_eq!(r.read_directory_revision("dn", "pw"), Ok(Some("41".into())));
        }
        assert_eq!(dir.take_searches(), ["dc=t Base (objectClass=*)"; 3]);
        assert_eq!(dir.binds(), 1);

        dir.set_fault(Some(Fault::Down));
        assert!(r.read_directory_revision("dn", "pw").is_err());
        assert_eq!(r.revision_offered(), Some(true), "no answer is not a downgrade");
        dir.set_fault(None);
        dir.set_revision(None);
        assert_eq!(r.read_directory_revision("dn", "pw"), Ok(None));
        assert_eq!(r.revision_offered(), Some(false));
    }

    #[test]
    fn same_revision_keeps_the_held_set_fresh() {
        let (dir, r) = fake_with_alice();
        r.reload_identities("dn", "pw").expect("load");
        r.hold_revision(Some("41".into()));
        age(&r);
        assert!(!r.held_set().1);
        r.read_directory_revision("dn", "pw").expect("read");
        assert!(r.held_set().1, "41 is what we hold");
        age(&r);
        dir.set_revision(Some("42"));
        r.read_directory_revision("dn", "pw").expect("read");
        assert!(!r.held_set().1, "42 is not");
    }

    #[test]
    fn held_revision_counts_every_replacement() {
        let (_dir, r) = fake_with_alice();
        assert_eq!(r.held_revision(), HeldRevision::default());
        r.hold_revision(Some("41".into()));
        r.hold_revision(Some("41".into()));
        assert_eq!(r.held_revision().changes, 1);
        // A restarted KLLDAP may count from a lower number.
        r.hold_revision(Some("7".into()));
        assert_eq!(r.held_revision(), HeldRevision { value: Some("7".into()), changes: 2 });
    }

    #[test]
    fn group_lookup_by_dn_reads_one_entry() {
        let (dir, r) = fake_with_alice();
        assert_eq!(r.group_gid_from_dn("cn=media,ou=groups,dc=t", "dn", "pw"), Some(3005));
        assert_eq!(dir.take_searches(), ["cn=media,ou=groups,dc=t Base (objectClass=*)"]);
    }

    #[test]
    fn resolver_constructs_from_minimal_inputs() {
        let r = IdLdapResolver::from_inputs(&LdapResolverInputs {
            ldap_uri: "ldaps://ldap.example:636".into(),
            realm: "ex.com".into(),
            search_bases: LdapSearchBasesInput {
                ldap_user_search_base: Some("ou=people,dc=ex,dc=com".into()),
                ..Default::default()
            },
            ..Default::default()
        });
        assert!(r.user_base().contains("people"));
    }

    #[test]
    fn differing_realm_uses_user_base_dc_not_realm_for_directory_root() {
        let r = IdLdapResolver::from_inputs(&LdapResolverInputs {
            ldap_uri: "ldaps://ldap.example.com:6360".into(),
            realm: "KRB.EXAMPLE.COM".into(),
            search_bases: LdapSearchBasesInput {
                ldap_search_base: None,
                ldap_user_search_base: Some("ou=people,dc=example,dc=com".into()),
                ldap_group_search_base: Some("ou=groups,dc=example,dc=com".into()),
            },
            ..Default::default()
        });
        assert_eq!(r.directory_root(r.user_base()), "dc=example,dc=com");

        let explicit = IdLdapResolver::from_inputs(&LdapResolverInputs {
            ldap_uri: "ldaps://ldap.example.com:6360".into(),
            realm: "KRB.EXAMPLE.COM".into(),
            search_bases: LdapSearchBasesInput {
                ldap_search_base: Some("o=acme".into()),
                ldap_user_search_base: Some("ou=people,o=acme".into()),
                ldap_group_search_base: Some("ou=groups,o=acme".into()),
            },
            ..Default::default()
        });
        assert_eq!(explicit.directory_root(explicit.user_base()), "o=acme");
    }

    #[test]
    fn snapshot_default_is_empty() {
        let s = IdMapSnapshot::default();
        assert!(s.users.is_empty());
        assert!(s.groups.is_empty());
    }

    #[test]
    fn posix_list_filter_is_presence_only() {
        let users = IdLdapResolver::build_posix_list_filter("posixAccount", "uidNumber");
        assert_eq!(users, "(&(objectClass=posixAccount)(uidNumber=*))");
        let groups = IdLdapResolver::build_posix_list_filter("posixGroup", "gidNumber");
        assert_eq!(groups, "(&(objectClass=posixGroup)(gidNumber=*))");
    }

    #[test]
    fn resolve_groups_for_principal_host_blue_lt_returns_root_gid() {
        let r = IdLdapResolver::from_inputs(&LdapResolverInputs::default());
        let gs = r.resolve_groups_for_principal("host/client-a@TESTLAB.LOCAL", "dn", "pw");
        assert_eq!(gs, vec![MACHINE_GID as i32]);
        assert!(!gs.contains(&(FALLBACK_NOBODY_GID as i32)));
    }

    #[test]
    fn machine_supplemental_gids_from_snapshot_includes_root_and_host_members() {
        let mut snap = IdMapSnapshot::default();
        snap.groups.insert(
            "admins".into(),
            PosixGroupEntry {
                gid: 3005,
                display: "admins".into(),
                members: vec!["root".into()],
            },
        );
        snap.groups.insert(
            "hosts".into(),
            PosixGroupEntry {
                gid: 3007,
                display: "hosts".into(),
                members: vec!["client-a".into()],
            },
        );
        let supps =
            machine_supplemental_gids_from_snapshot("host/client-a@TESTLAB.LOCAL", &snap);
        assert_eq!(supps, vec![3005, 3007]);
        let gids = machine_group_gids_for_principal("host/client-a@TESTLAB.LOCAL", &snap);
        assert_eq!(gids, vec![0, 3005, 3007]);
    }

    // Runs when the workspace enables test-support (config dev-deps); skipped standalone.
    #[cfg(feature = "test-support")]
    #[test]
    fn user_principal_groups_unchanged_via_ldap_shim() {
        std::env::set_var("TEST_REBULK_POPULATE", "u:testuser1:3001:100;g:staff:2002");
        let r = IdLdapResolver::from_inputs(&LdapResolverInputs::default());
        let _ = r.load_full_identities("dn", "pw");
        let gs = r.resolve_groups_for_principal("testuser1@REALM", "dn", "pw");
        std::env::remove_var("TEST_REBULK_POPULATE");
        assert!(!gs.is_empty());
        assert!(gs.contains(&2002));
    }

    #[test]
    fn an_answer_without_users_never_empties_the_held_set() {
        let (dir, r) = fake_with_alice();
        r.reload_identities("dn", "pw").expect("first load");
        r.hold_revision(Some("41".into()));
        dir.remove("uid=alice,ou=people,dc=t");
        // Not even when KLLDAP says that something changed.
        dir.set_revision(Some("42"));
        assert_eq!(r.read_directory_revision("dn", "pw"), Ok(Some("42".into())));
        assert!(r.reload_identities("dn", "pw").is_err());
        assert!(r.snapshot().users.contains_key("alice"));
    }
}
