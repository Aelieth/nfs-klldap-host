//! LdapClient wraps IdLdapResolver with UI search caches and admin verify.

use ldap3::LdapConnSettings;
#[cfg(test)]
use nfs_klldap_config::PosixAttributeMapping;
use nfs_klldap_config::{IdLdapResolver, IdMapSnapshot};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::sign_in::{check_sign_in, LdapDirectory, SignInError};

#[derive(Debug)]
pub enum LdapError {
    Auth(String),
}

impl std::fmt::Display for LdapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LdapError::Auth(e) => write!(f, "Authentication error: {}", e),
        }
    }
}

impl std::error::Error for LdapError {}

/// Why a live membership check did not say yes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MembershipError {
    /// The directory answered: not in the group, or no such POSIX user.
    NotMember(String),
    /// No answer: unreachable, no service account, or the group was not found.
    Unknown(String),
}

impl std::fmt::Display for MembershipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotMember(why) | Self::Unknown(why) => f.write_str(why),
        }
    }
}

#[derive(Debug)]
pub struct LdapClient {
    /// LDAP URI from central config (ldap:// or ldaps://, same as SSSD).
    ldap_uri: String,

    username: Option<String>,
    password: Option<String>,
    last_auth_time: Option<Instant>,
    no_tls_verify: bool,
    start_tls: bool,
    tls_cacert: Option<String>,

    // UI-only full-list caches (short TTL) for the permission-editor autocomplete;
    // queries are matched locally against these. Main POSIX caches live in identity_resolver.
    full_user_list: Mutex<Option<CachedSearch>>,
    full_group_list: Mutex<Option<CachedSearch>>,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    cache_clears: AtomicU64,
    last_cache_clear: Mutex<Option<Instant>>,
    /// Shared IdLdapResolver (caches + resolve). Deduped from prior UI mirrors.
    // Lock-free handle (2026-07-17 audit): IdLdapResolver is &self with
    // per-cache internal mutexes and a 15s LDAP op timeout — an outer Mutex
    // held across every round-trip serialized ALL identity resolution behind
    // one slow bind (dir-perms alone issues 2+K resolves per panel).
    identity_resolver: Arc<IdLdapResolver>,

    /// Answers the live membership check in tests, which have no directory.
    #[cfg(test)]
    pub live_check_answer: Mutex<Option<Result<(), MembershipError>>>,
}

#[derive(Debug, Clone)]
pub struct User {
    pub id: String,
    pub display_name: Option<String>,
    pub uid_number: Option<i32>,
}

#[derive(Debug, Clone)]
pub struct Group {
    pub id: String,
    pub display_name: Option<String>,
    pub gid_number: Option<i32>,
}

// UI-only full-list cache TTL. Main identity caches live in IdLdapResolver.
// Kept short (independent of the periodic-refresh cadence): binds are the
// scarce resource, and a TTL-expiry fetch between refresh ticks rides the
// pooled connection (one search, zero binds), so there is no reason to stretch
// it to match the refresh interval.
const SEARCH_CACHE_TTL: Duration = Duration::from_secs(2 * 60);
/// Max rows fetched from LDAP for the full autocomplete list. Client-side memory
/// bound only — the resolver sends no server-side size limit.
const FULL_LIST_FETCH_LIMIT: usize = 1000;
/// Max autocomplete rows for the permission editor.
/// The dropdown is scrollable.
const LIST_RESULT_LIMIT: usize = 25;

/// One autocomplete row: (id, numeric uid/gid, display label).
type ListRow = (String, Option<i32>, String);

/// Lightweight stats for the settings UI (visible cache effectiveness).
#[derive(Debug, Clone, Default)]
pub struct LdapCacheStats {
    pub user_entries: usize,
    pub group_entries: usize,
    pub recent_search_entries: usize,
    pub hits: u64,
    pub misses: u64,
    pub clears: u64,
    pub last_cleared_ago_secs: Option<u64>,
    /// LDAP binds since start — the KLLDAP-login pressure gauge. Low is good:
    /// the pooled connection means steady state is near zero.
    pub binds: u64,
    /// True when a bound connection is currently pooled.
    pub pool_warm: bool,
}

#[derive(Debug, Clone)]
struct CachedSearch {
    results: Vec<ListRow>,
    fetched_at: Instant,
}

impl LdapClient {
    /// Build a client using effective LDAP search bases and subtree scope.
    #[cfg(test)]
    pub fn new_with_attributes(
        ldap_uri: &str,
        user_base: &str,
        group_base: &str,
        posix_attributes: PosixAttributeMapping,
        no_tls_verify: bool,
        start_tls: bool,
        tls_cacert: Option<String>,
    ) -> Self {
        let identity_resolver = Arc::new(IdLdapResolver::new(
            ldap_uri,
            user_base,
            group_base,
            posix_attributes,
            no_tls_verify,
            start_tls,
            tls_cacert.clone(),
        ));
        Self {
            ldap_uri: ldap_uri.to_string(),
            username: None,
            password: None,
            last_auth_time: None,
            no_tls_verify,
            start_tls,
            tls_cacert,
            full_user_list: Mutex::new(None),
            full_group_list: Mutex::new(None),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            cache_clears: AtomicU64::new(0),
            last_cache_clear: Mutex::new(None),
            identity_resolver,
            #[cfg(test)]
            live_check_answer: Mutex::new(None),
        }
    }

    /// Build a client from the central config: reuses the resolver built by
    /// `from_sssd_section` directly (preserving explicit `search_base` and
    /// avoiding a throwaway resolver instance).
    pub fn from_config(cfg: &nfs_klldap_config::NfsKlldapConfig) -> (Self, bool) {
        let realm = cfg.display_realm();
        let identity_resolver =
            Arc::new(nfs_klldap_config::from_sssd_section(&cfg.ldap_uri, &cfg.sssd, &realm));
        let ca_file = cfg.sssd.tls_ca_file();
        let (no_tls_verify, start_tls) = nfs_klldap_config::ldap_tls_policy(
            &cfg.ldap_uri,
            cfg.sssd.ldap_tls_reqcert.as_deref(),
            ca_file.as_deref(),
            cfg.sssd.ldap_id_use_start_tls,
        );
        let client = Self {
            ldap_uri: cfg.ldap_uri.clone(),
            username: None,
            password: None,
            last_auth_time: None,
            no_tls_verify,
            start_tls,
            tls_cacert: ca_file,
            full_user_list: Mutex::new(None),
            full_group_list: Mutex::new(None),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            cache_clears: AtomicU64::new(0),
            last_cache_clear: Mutex::new(None),
            identity_resolver,
            #[cfg(test)]
            live_check_answer: Mutex::new(None),
        };
        (client, no_tls_verify)
    }

    fn service_bind_creds(&self) -> Option<(String, String)> {
        match (&self.username, &self.password) {
            (Some(u), Some(p)) => Some((u.clone(), p.clone())),
            _ => None,
        }
    }

    async fn with_identity<T, F>(&self, f: F) -> Option<T>
    where
        T: Send + 'static,
        F: FnOnce(&IdLdapResolver, &str, &str) -> Option<T> + Send + 'static,
    {
        let (bind_dn, bind_pw) = self.service_bind_creds()?;
        let inner = Arc::clone(&self.identity_resolver);
        tokio::task::spawn_blocking(move || f(&inner, &bind_dn, &bind_pw))
        .await
        .ok()
        .flatten()
    }

    // Connection settings (sync ldap3).

    fn build_conn_settings(&self) -> LdapConnSettings {
        // TLS provider is installed early at application startup (main.rs).
        nfs_klldap_config::ldap_conn_settings(
            self.no_tls_verify,
            self.start_tls,
            self.tls_cacert.as_deref(),
        )
    }

    // These tests cover cache helpers (private). all callers must have.

    fn evict_expired(&self) {
        // Delegate POSIX user/group caches to shared IdLdapResolver (dedup). Keep UI-only full lists here.
        self.identity_resolver.evict_expired();
        let now = Instant::now();
        for slot in [&self.full_user_list, &self.full_group_list] {
            let mut guard = slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.as_ref().is_some_and(|c| now.duration_since(c.fetched_at) >= SEARCH_CACHE_TTL) {
                *guard = None;
            }
        }
    }

    fn store_full_list(&self, is_user: bool, rows: &[ListRow]) {
        let slot = if is_user { &self.full_user_list } else { &self.full_group_list };
        *slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(CachedSearch {
            results: rows.to_vec(),
            fetched_at: Instant::now(),
        });
    }

    fn cached_full_list(&self, is_user: bool) -> Option<Vec<ListRow>> {
        self.evict_expired();
        let slot = if is_user { &self.full_user_list } else { &self.full_group_list };
        let hit = slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).as_ref().map(|c| c.results.clone());
        if hit.is_some() {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.cache_misses.fetch_add(1, Ordering::Relaxed);
        }
        hit
    }

    pub fn clear_cache(&self) {
        // Flush cached identities but KEEP the resolver instance: its pooled,
        // bound connection is the single long-lived LDAP session, and the
        // resolver's own clear_caches() empties the entry caches without
        // dropping it. Rebuilding here would throw away the pool (and the
        // bind/hit counters) on every manual clear. LDAP settings changes build
        // a whole new LdapClient (reload_nfs_client), so nothing needs the
        // connection inputs re-read here.
        self.identity_resolver.clear_caches();
        *self.full_user_list.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        *self.full_group_list.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        self.cache_clears.fetch_add(1, Ordering::Relaxed);
        *self.last_cache_clear.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Instant::now());
    }

    pub fn cache_stats_summary(&self) -> LdapCacheStats {
        // Report resolver-backed counts + UI search recents only (after dedup). 1 sentence.
        let last_ago = self.last_cache_clear.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).map(|t| Instant::now().duration_since(t).as_secs());
        let r = &self.identity_resolver;
        let (user_entries, group_entries, binds, pool_warm) =
            (r.cache_entry_counts().0, r.cache_entry_counts().1, r.bind_stats(), r.pool_is_warm());
        LdapCacheStats {
            user_entries,
            group_entries,
            recent_search_entries: [&self.full_user_list, &self.full_group_list]
                .iter()
                .filter(|s| s.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).is_some())
                .count(),
            hits: self.cache_hits.load(Ordering::Relaxed),
            misses: self.cache_misses.load(Ordering::Relaxed),
            clears: self.cache_clears.load(Ordering::Relaxed),
            last_cleared_ago_secs: last_ago,
            binds,
            pool_warm,
        }
    }

    async fn get_or_bind_service(&mut self) -> Result<(), LdapError> {
        // Only validates + records service creds. The resolver owns the actual
        // connection: it binds lazily on first use and pools the bound conn, so
        // there is no connect/bind to do here.
        if self.username.is_none() || self.password.is_none() {
            return Err(LdapError::Auth("no service credentials".into()));
        }
        self.last_auth_time = Some(Instant::now());
        Ok(())
    }

    /// Strip permission-editor values like `Alice (1000)` down to `1000` or `Alice`.
    /// The field is prefilled "Name (id)", so mid-edit fragments with an unclosed
    /// paren ("Alice (10", "Alice (UID 10", "Alice (") are normalized the same way —
    /// otherwise partial backspace-edits would match nothing.
    pub(crate) fn normalize_editor_search_query(q: Option<&str>) -> Option<String> {
        let s = q.map(str::trim).filter(|s| !s.is_empty())?;
        if let Some(open) = s.rfind('(') {
            let closed = s.ends_with(')');
            let inner = if closed { &s[open + 1..s.len() - 1] } else { &s[open + 1..] }.trim();
            let digits = inner
                .strip_prefix("UID")
                .or_else(|| inner.strip_prefix("uid"))
                .or_else(|| inner.strip_prefix("GID"))
                .or_else(|| inner.strip_prefix("gid"))
                .map(str::trim)
                .unwrap_or(inner);
            let name = s[..open].trim();
            if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
                return Some(digits.to_string());
            }
            if (closed || digits.is_empty()) && !name.is_empty() {
                return Some(name.to_string());
            }
        }
        Some(s.to_string())
    }

    fn matches_list_query(q_lower: &str, id: &str, display: &str, num: Option<i32>) -> bool {
        if q_lower.is_empty() {
            return true;
        }
        id.to_lowercase().contains(q_lower)
            || display.to_lowercase().contains(q_lower)
            || num
                .map(|n| n.to_string())
                .unwrap_or_default()
                .contains(q_lower)
    }

    /// Pure: raw resolver rows (id, num, display, dn) → clean list rows.
    /// Drops rows without a numeric id, dedups by id, falls back empty display → id,
    /// sorts by lowercase (display, id).
    fn build_full_rows(raw: Vec<(String, Option<i32>, String, String)>) -> Vec<ListRow> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut rows: Vec<ListRow> = raw
            .into_iter()
            .filter(|(id, num, _, _)| num.is_some() && !id.is_empty())
            .filter(|(id, _, _, _)| seen.insert(id.clone()))
            .map(|(id, num, display, _dn)| {
                let display = if display.is_empty() { id.clone() } else { display };
                (id, num, display)
            })
            .collect();
        rows.sort_by(|a, b| {
            (a.2.to_lowercase(), a.0.to_lowercase()).cmp(&(b.2.to_lowercase(), b.0.to_lowercase()))
        });
        rows
    }

    /// Pure: case-insensitive substring match on id/display plus decimal-substring
    /// match on the numeric id ("300" matches 3002 and 3003); capped at `limit`.
    fn filter_list_rows(rows: &[ListRow], query: &str, limit: usize) -> Vec<ListRow> {
        let q_lower = query.to_lowercase();
        rows.iter()
            .filter(|(id, num, display)| Self::matches_list_query(&q_lower, id, display, *num))
            .take(limit)
            .cloned()
            .collect()
    }

    pub async fn authenticate(&mut self, username: &str, password: &str) -> Result<(), LdapError> {
        self.username = Some(username.to_string());
        self.password = Some(password.to_string());
        self.clear_cache();
        self.get_or_bind_service().await?;
        Ok(())
    }

    pub async fn resolve_user(&self, name: &str) -> Option<(i32, String)> {
        // Direct delegate to shared resolver (caches deduped out of UI). 1 sentence.
        let name_owned = name.to_string();
        let resolved = self
            .with_identity(move |resolver, bind_dn, bind_pw| {
                resolver.resolve_user(&name_owned, bind_dn, bind_pw)
            })
            .await?;

        let (uid, _, display) = resolved;
        Some((uid, display))
    }

    // List/resolve (Subtree + shared PosixAttributeMapping).

    pub async fn resolve_group(&self, name: &str) -> Option<(i32, String)> {
        // Delegate to shared resolver (deduped cache). 1 sentence.
        let name_owned = name.to_string();
        self.with_identity(move |resolver, bind_dn, bind_pw| {
            resolver.resolve_group(&name_owned, bind_dn, bind_pw)
        })
        .await
    }

    /// Resolves uidNumber to a user name and fills caches via subtree search.
    pub async fn resolve_user_by_uid(&self, uid: i32) -> Option<(String, String)> {
        // Delegate uid lookup to resolver (caches deduped). 1 sentence.
        let resolved = self
            .with_identity(move |resolver, bind_dn, bind_pw| {
                resolver.resolve_user_by_uid(uid, bind_dn, bind_pw)
            })
            .await?;

        let (id, display) = resolved;
        Some((id, display))
    }

    /// Resolves gidNumber to group name and display_name via subtree search.
    /// Uses dedicated 10m cache.
    pub async fn resolve_group_by_gid(&self, gid: i32) -> Option<(String, String)> {
        // gid cache delegated.
        let resolved = self
            .with_identity(move |resolver, bind_dn, bind_pw| {
                resolver.resolve_group_by_gid(gid, bind_dn, bind_pw)
            })
            .await?;

        let (id, display) = resolved;
        Some((id, display))
    }

    /// Cached full list, fresh held snapshot, or one LDAP fetch (presence
    /// filter). Serving from a fresh `HeldSet` avoids redundant 2-minute LDAP
    /// list queries when the background directory refresh is already current.
    async fn full_list_rows(&self, is_user: bool) -> Option<Vec<ListRow>> {
        if let Some(rows) = self.cached_full_list(is_user) {
            return Some(rows);
        }
        if self.identity_resolver.held_is_fresh() {
            let (users, groups) = Self::list_rows_from_snapshot(&self.identity_resolver.snapshot());
            self.store_full_list(true, &users);
            self.store_full_list(false, &groups);
            return Some(if is_user { users } else { groups });
        }
        self.fetch_and_store_full_list(is_user).await
    }

    /// One presence-filter LDAP fetch (bypassing the cache), stored into the
    /// short-TTL full list. Shared by the cache-miss path and the periodic
    /// refresher; a fetch error is logged and returned as `None` uncached.
    async fn fetch_and_store_full_list(&self, is_user: bool) -> Option<Vec<ListRow>> {
        let raw = self
            .with_identity(move |resolver, bind_dn, bind_pw| {
                let res = if is_user {
                    resolver.search_list_users(bind_dn, bind_pw, FULL_LIST_FETCH_LIMIT)
                } else {
                    resolver.search_list_groups(bind_dn, bind_pw, FULL_LIST_FETCH_LIMIT)
                };
                match res {
                    Ok(rows) => Some(rows),
                    Err(e) => {
                        eprintln!(
                            "LDAP {} list fetch failed: {e}",
                            if is_user { "user" } else { "group" }
                        );
                        None
                    }
                }
            })
            .await?;
        let rows = Self::build_full_rows(raw);
        self.store_full_list(is_user, &rows);
        Some(rows)
    }

    /// Looks at directoryRevision and reloads when `schedule` says so. Returns
    /// the revision of a reload that has just succeeded (including when the
    /// directory currently has 0 POSIX users so host check-in still runs).
    pub async fn follow_directory(
        &self,
        schedule: &mut nfs_klldap_identity::ReloadSchedule,
    ) -> Option<String> {
        let read = self
            .with_identity(|resolver, dn, pw| Some(resolver.read_directory_revision(dn, pw)))
            .await?;
        let held = self.identity_resolver.held_revision().value;
        schedule.due(&read, held.as_deref(), Instant::now())?;
        let loaded = self.refresh_identity_counts().await.is_ok();
        schedule.record(loaded, read.is_ok(), Instant::now());
        if !loaded {
            return None;
        }
        let revision = read.ok().flatten();
        self.identity_resolver.hold_revision(revision.clone());
        revision
    }

    /// Whether KLLDAP has a directoryRevision. None until it was asked.
    pub fn revision_offered(&self) -> Option<bool> {
        self.identity_resolver.revision_offered()
    }

    /// Bulk-reload the resolver's identity caches via `reload_identities` so an
    /// empty directory (`Ok(0)`) is distinct from an LDAP failure (`Err`), and
    /// rebuild the autocomplete lists from the snapshot without another search.
    pub async fn refresh_identity_counts(
        &self,
    ) -> Result<nfs_klldap_identity::IdentityCounts, String> {
        let (bind_dn, bind_pw) = self
            .service_bind_creds()
            .ok_or_else(|| "LDAP service credentials are not configured".to_string())?;
        let inner = Arc::clone(&self.identity_resolver);
        let (result, snapshot) = tokio::task::spawn_blocking(move || {
            let res = inner.reload_identities(&bind_dn, &bind_pw);
            let snap = res.as_ref().ok().map(|_| inner.snapshot());
            (res, snap)
        })
        .await
        .map_err(|e| e.to_string())?;
        let counts = result?;
        if let Some(snapshot) = snapshot {
            let (users, groups) = Self::list_rows_from_snapshot(&snapshot);
            self.store_full_list(true, &users);
            self.store_full_list(false, &groups);
        }
        Ok(counts)
    }

    /// Bulk-reload returning loaded user count, or `None` when credentials are
    /// missing or the reload failed.
    #[cfg(test)]
    pub async fn refresh_identity_data(&self) -> Option<usize> {
        self.refresh_identity_counts().await.ok().map(|c| c.users)
    }

    /// Pure: the user and group lists out of a resolver snapshot. The resolver
    /// also keys a user by Kerberos principal (name@REALM); such a second name
    /// for a uid that has a plain one is no row of its own.
    fn list_rows_from_snapshot(snapshot: &IdMapSnapshot) -> (Vec<ListRow>, Vec<ListRow>) {
        let plain_uids: HashSet<i32> = snapshot
            .users
            .iter()
            .filter(|(name, _)| !name.contains('@'))
            .map(|(_, user)| user.uid)
            .collect();
        let users = snapshot
            .users
            .iter()
            .filter(|(name, user)| !name.contains('@') || !plain_uids.contains(&user.uid))
            .map(|(name, user)| (name.clone(), Some(user.uid), user.display.clone(), String::new()))
            .collect();
        let groups = snapshot
            .groups
            .iter()
            .map(|(name, group)| (name.clone(), Some(group.gid), group.display.clone(), String::new()))
            .collect();
        let build = |raw| {
            let mut rows = Self::build_full_rows(raw);
            rows.truncate(FULL_LIST_FETCH_LIMIT);
            rows
        };
        (build(users), build(groups))
    }

    /// Autocomplete rows for the permission editor. Queries are matched locally
    /// (case-insensitive name substring + numeric substring) against the cached
    /// full list. `None` = LDAP unavailable; `Some(vec![])` = no match.
    pub async fn list_users(&self, filter: Option<&str>) -> Option<Vec<User>> {
        let q = Self::normalize_editor_search_query(filter).unwrap_or_default();
        let rows = self.full_list_rows(true).await?;
        Some(
            Self::filter_list_rows(&rows, &q, LIST_RESULT_LIMIT)
                .into_iter()
                .map(|(id, uid, display)| User {
                    id,
                    display_name: Some(display),
                    uid_number: uid,
                })
                .collect(),
        )
    }

    pub async fn list_groups(&self, filter: Option<&str>) -> Option<Vec<Group>> {
        let q = Self::normalize_editor_search_query(filter).unwrap_or_default();
        let rows = self.full_list_rows(false).await?;
        Some(
            Self::filter_list_rows(&rows, &q, LIST_RESULT_LIMIT)
                .into_iter()
                .map(|(id, gid, display)| Group {
                    id,
                    display_name: Some(display),
                    gid_number: gid,
                })
                .collect(),
        )
    }

    pub fn authenticated_as(&self) -> Option<&str> {
        self.username.as_deref()
    }

    pub fn last_auth_time(&self) -> Option<Instant> {
        self.last_auth_time
    }

    /// Checks the password and the admin group for a WebUI sign-in, on a
    /// connection of its own and without any cache. A check that could not
    /// finish is an Err like any other.
    pub async fn verify_user_is_admin(
        &self,
        username: &str,
        password: &str,
        admin_group: &str,
    ) -> Result<(), SignInError> {
        let service = self
            .service_bind_creds()
            .filter(|(dn, pw)| !dn.trim().is_empty() && !pw.trim().is_empty())
            .ok_or(SignInError::NoServiceAccount)?;
        let uri = self.ldap_uri.clone();
        let settings = self.build_conn_settings();
        let resolver = Arc::clone(&self.identity_resolver);
        let user = username.to_string();
        let password = password.to_string();
        let group = admin_group.to_string();
        tokio::task::spawn_blocking(move || {
            let mut dir = LdapDirectory::connect(&uri, settings, resolver, service)?;
            let verdict = check_sign_in(&mut dir, &user, &password, &group);
            dir.close();
            verdict
        })
        .await
        .unwrap_or_else(|e| Err(SignInError::Internal(e.to_string())))
    }

    /// Live admin-group re-check for an existing session (no user password
    /// involved). Two uncached searches over the service bind: the group's DN,
    /// which also proves that it is still a POSIX group, then the user with
    /// that group in memberOf. Callers that grant something must refuse on
    /// both errors; only `NotMember` is an answer from the directory.
    pub async fn verify_admin_group_membership_live(
        &self,
        username: &str,
        admin_group: &str,
    ) -> Result<(), MembershipError> {
        #[cfg(test)]
        if let Some(answer) = self.live_check_answer.lock().unwrap().clone() {
            return answer;
        }
        if self.service_bind_creds().is_none() {
            return Err(MembershipError::Unknown(
                "LDAP service credentials are not configured; cannot verify admin membership"
                    .to_string(),
            ));
        }
        let user = username.to_string();
        let group = admin_group.to_string();
        self.with_identity(move |resolver, bind_dn, bind_pw| {
            let group_dn = resolver
                .lookup_group_dn(&group, bind_dn, bind_pw)
                .filter(|dn| !dn.is_empty());
            Some(match group_dn {
                None => Err(MembershipError::Unknown(format!(
                    "could not resolve admin group '{group}' (LDAP unreachable or group missing)"
                ))),
                Some(dn) => match resolver.user_memberof_check(&user, &dn, bind_dn, bind_pw) {
                    Ok(true) => Ok(()),
                    Ok(false) => Err(MembershipError::NotMember(format!(
                        "'{user}' is not a member of '{group}'"
                    ))),
                    Err(e) => Err(MembershipError::Unknown(format!(
                        "LDAP membership check failed: {e}"
                    ))),
                },
            })
        })
        .await
        .unwrap_or_else(|| Err(MembershipError::Unknown("LDAP membership query failed".into())))
    }
}

#[cfg(test)]
mod list_search_tests {
    use super::*;

    #[test]
    fn normalize_editor_search_query_strips_friendly_labels() {
        assert_eq!(
            LdapClient::normalize_editor_search_query(Some("Alice (1000)")),
            Some("1000".into())
        );
        assert_eq!(
            LdapClient::normalize_editor_search_query(Some("Bob (UID 2001)")),
            Some("2001".into())
        );
        assert_eq!(
            LdapClient::normalize_editor_search_query(Some("admins (GID 3000)")),
            Some("3000".into())
        );
        assert_eq!(
            LdapClient::normalize_editor_search_query(Some("carol")),
            Some("carol".into())
        );
        assert_eq!(LdapClient::normalize_editor_search_query(Some("")), None);
        assert_eq!(LdapClient::normalize_editor_search_query(None), None);
    }

    #[tokio::test]
    async fn live_admin_check_fails_closed_without_service_creds() {
        // A fresh unauthenticated client has no service bind: the live
        // re-check must err (deny) rather than fall through to "member".
        let client = crate::create_test_lldap();
        let err = client
            .verify_admin_group_membership_live("someadmin", "lldap_admin")
            .await
            .unwrap_err();
        assert!(
            matches!(&err, MembershipError::Unknown(why) if why.contains("service credentials")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn refresh_identity_data_bulk_loads_cache_offline() {
        // test-support stub: one user + one group, no live LDAP.
        std::env::set_var("TEST_REBULK_POPULATE", "u:testuser1:3002:3000;g:staff:3000");
        let mut client = crate::create_test_lldap();
        client.authenticate("uid=admin,dc=test", "pw").await.unwrap();
        assert_eq!(client.refresh_identity_data().await, Some(1), "one stub user");
        // The uid now resolves straight from the cache the bulk load filled.
        let resolved = client.resolve_user_by_uid(3002).await;
        assert_eq!(resolved.map(|(id, _)| id), Some("testuser1".to_string()));
        // The lists came out of the same load, so they need no search either.
        let users = client.list_users(None).await.expect("user list is cached");
        assert_eq!(users.len(), 1);
        assert_eq!((users[0].id.as_str(), users[0].uid_number), ("testuser1", Some(3002)));
        let groups = client.list_groups(None).await.expect("group list is cached");
        assert_eq!(groups.len(), 1);
        assert_eq!((groups[0].id.as_str(), groups[0].gid_number), ("staff", Some(3000)));
        assert_eq!(client.cache_stats_summary().binds, 0, "nothing went to a server");
        std::env::remove_var("TEST_REBULK_POPULATE");
    }

    #[test]
    fn stats_expose_bind_count_and_pool_state() {
        // A fresh offline client has never bound and holds no pooled connection.
        let client = crate::create_test_lldap();
        let stats = client.cache_stats_summary();
        assert_eq!(stats.binds, 0, "no binds before any LDAP op");
        assert!(!stats.pool_warm, "no pooled connection before any LDAP op");
    }

    #[test]
    fn clear_cache_keeps_resolver_instance_and_counts_clears() {
        // The pooled connection lives inside the resolver, so clear_cache must
        // empty the caches WITHOUT swapping the resolver Arc (which would drop
        // the pool). Compare the Arc pointer to prove the instance is kept.
        let client = crate::create_test_lldap();
        let before = Arc::as_ptr(&client.identity_resolver);
        client.clear_cache();
        client.clear_cache();
        let after = Arc::as_ptr(&client.identity_resolver);
        assert_eq!(before, after, "clear_cache must not rebuild the resolver");
        assert_eq!(client.cache_stats_summary().clears, 2);
    }

    #[test]
    fn matches_list_query_name_and_uid_substring() {
        assert!(LdapClient::matches_list_query("ali", "alice", "Alice Smith", Some(1001)));
        assert!(LdapClient::matches_list_query("100", "bob", "Bob", Some(1001)));
        assert!(!LdapClient::matches_list_query("zzz", "alice", "Alice", Some(1001)));
        assert!(LdapClient::matches_list_query("", "any", "Any", Some(42)));
    }

    #[test]
    fn normalize_editor_search_query_handles_mid_edit_fragments() {
        // Backspace-edits of the "Name (id)" prefill leave an unclosed paren;
        // they must normalize the same way as the closed form.
        assert_eq!(
            LdapClient::normalize_editor_search_query(Some("Testuser1 (300")),
            Some("300".into())
        );
        assert_eq!(
            LdapClient::normalize_editor_search_query(Some("Test User 2 (UID 30")),
            Some("30".into())
        );
        assert_eq!(
            LdapClient::normalize_editor_search_query(Some("admins (GID 3")),
            Some("3".into())
        );
        assert_eq!(
            LdapClient::normalize_editor_search_query(Some("Testuser1 (")),
            Some("Testuser1".into())
        );
        assert_eq!(
            LdapClient::normalize_editor_search_query(Some("Testuser1 (UID ")),
            Some("Testuser1".into())
        );
        // Non-id paren content without a closing paren stays conservative.
        assert_eq!(
            LdapClient::normalize_editor_search_query(Some("foo (bar")),
            Some("foo (bar".into())
        );
    }

    fn fixture_rows() -> Vec<ListRow> {
        vec![
            ("testuser1".into(), Some(3002), "Testuser1".into()),
            ("testuser2".into(), Some(3003), "Test User 2".into()),
        ]
    }

    #[test]
    fn filter_list_rows_matches_names_and_numeric_substrings() {
        let rows = fixture_rows();
        assert_eq!(LdapClient::filter_list_rows(&rows, "test", 25).len(), 2);
        assert_eq!(LdapClient::filter_list_rows(&rows, "TEST", 25).len(), 2);
        assert_eq!(LdapClient::filter_list_rows(&rows, "300", 25).len(), 2);
        let exact = LdapClient::filter_list_rows(&rows, "3002", 25);
        assert_eq!(exact.len(), 1);
        assert_eq!(exact[0].0, "testuser1");
        assert_eq!(LdapClient::filter_list_rows(&rows, "", 25).len(), 2);
        assert_eq!(LdapClient::filter_list_rows(&rows, "zzz", 25).len(), 0);
    }

    #[test]
    fn filter_list_rows_caps_at_limit() {
        let rows: Vec<ListRow> = (0..30)
            .map(|i| (format!("user{i}"), Some(1000 + i), format!("User {i}")))
            .collect();
        assert_eq!(LdapClient::filter_list_rows(&rows, "user", 25).len(), 25);
    }

    #[test]
    fn build_full_rows_drops_missing_nums_dedups_and_sorts() {
        let raw = vec![
            ("zed".into(), Some(3), "Zed".into(), "dn3".into()),
            ("noid".into(), None, "No Id".into(), "dn0".into()),
            ("".into(), Some(9), "Empty Id".into(), "dn9".into()),
            ("alice".into(), Some(1), "".into(), "dn1".into()), // empty display -> id
            ("zed".into(), Some(3), "Zed Dup".into(), "dn3b".into()),
        ];
        let rows = LdapClient::build_full_rows(raw);
        assert_eq!(rows.len(), 2, "no-num, empty-id and duplicate rows must drop: {rows:?}");
        assert_eq!(rows[0], ("alice".to_string(), Some(1), "alice".to_string()));
        assert_eq!(rows[1].0, "zed");
        assert_eq!(rows[1].2, "Zed");
    }

    #[test]
    fn snapshot_lists_show_each_user_once_under_the_plain_name() {
        let user = |uid, display: &str| nfs_klldap_config::PosixUserEntry {
            uid,
            gid: uid,
            display: display.into(),
        };
        let mut snapshot = IdMapSnapshot::default();
        snapshot.users.insert("zoe".into(), user(1001, "Zoe"));
        snapshot.users.insert("zoe@EXAMPLE.TEST".into(), user(1001, "Zoe"));
        snapshot.users.insert("ann".into(), user(1002, ""));
        // A login name that is an address stays: it is this uid's only name.
        snapshot.users.insert("bob@mail.test".into(), user(1003, "Bob"));

        let (users, groups) = LdapClient::list_rows_from_snapshot(&snapshot);
        let ids: Vec<&str> = users.iter().map(|(id, _, _)| id.as_str()).collect();
        assert_eq!(ids, ["ann", "bob@mail.test", "zoe"]);
        assert!(groups.is_empty());
    }

    #[test]
    fn prefill_label_roundtrip_selects_exact_user() {
        // Focusing the prefilled "Testuser1 (3002)" field must suggest exactly that user.
        let q = LdapClient::normalize_editor_search_query(Some("Testuser1 (3002)")).unwrap();
        let hits = LdapClient::filter_list_rows(&fixture_rows(), &q, 25);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0, "testuser1");
    }
}

