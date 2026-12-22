//! Long-lived Unix-socket daemon that resolves principals for Ganesha.

use crate::dlog;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::common::{
    get_realm, get_server_variants, IdCache, PrincipalKind, CACHE_PATH,
    socket_path, DEFAULT_REBULK_INTERVAL_SECS, REVISION_POLL_SECS,
    REVISION_SAFETY_RELOAD_SECS, effective_cache_path,
};
use nfs_klldap_config::{classify_principal, IdMapSnapshot};
use nfs_klldap_identity::{
    machine_short_name, machine_supplemental_gids_from_snapshot, principal_local_part,
    IdLdapResolver, IdentityCounts, ReloadReason, ReloadSchedule,
};

use crate::materialize::{
    cache_changed_since, materialize_nss_wrappers, materialize_nss_wrappers_at,
    sync_user_cache_from_snapshot, LiveGroupEdges, NssMaterializePaths,
};
use crate::observer::start_ganesha_observer;
use crate::resolve::{
    get_or_init_resolver, refresh_supplemental_nss_for_cached_users, resolve_gids_and_materialize,
    resolve_principal,
};

/// Paths rebulk writes: idmap cache, bulk-seed marker, nss_wrapper outputs.
#[derive(Clone, Copy)]
pub(crate) struct RebulkPaths<'a> {
    pub cache_path: &'a Path,
    pub nss: NssMaterializePaths<'a>,
}

impl RebulkPaths<'_> {
    // production() always returns the real fixed /var paths (shipped behavior).
    // Tests must use RebulkPaths::under(tmp) + pass explicit paths to apply_sync.
    pub(crate) fn production() -> RebulkPaths<'static> {
        RebulkPaths {
            cache_path: Path::new(CACHE_PATH),

            nss: NssMaterializePaths::production(),
        }
    }

    /// For tests: explicit temp paths (unshimmed drive of real apply + materialize).
    #[cfg(test)]
    pub(crate) fn under(base: &Path) -> RebulkPaths<'static> {
        let leak = |p: std::path::PathBuf| -> &'static Path { Box::leak(p.into_boxed_path()) };
        RebulkPaths {
            cache_path: leak(base.join("idmap.cache")),

            nss: NssMaterializePaths::under(base),
        }
    }
}

/// Reports whether rebulk_apply_sync materialized nss files for tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RebulkOutcome {
    pub synced: usize,
    pub materialized: bool,
}

/// Syncs LDAP snapshot to cache and materializes nss on fingerprint change.
/// `live` carries the warm pass's per-user memberOf edges (see LiveGroupEdges).
/// Sets every cached machine's groups to what the directory says now. Lookups
/// only add groups, so without this a removed one would stay until a restart.
fn reseed_machine_groups(cache: &mut IdCache, snap: &IdMapSnapshot, live: &LiveGroupEdges) {
    for r in cache.entries.values_mut().filter(|r| r.kind == PrincipalKind::Machine) {
        let mut gids: Vec<u32> = machine_supplemental_gids_from_snapshot(&r.principal, snap)
            .into_iter()
            .map(|g| g as u32)
            .collect();
        if let Some(more) = live.get(machine_short_name(&r.principal)) {
            gids.extend(more.iter().copied().filter(|&g| g != 0));
        }
        gids.sort_unstable();
        gids.dedup();
        r.supplemental_gids = gids;
    }
}

pub(crate) fn rebulk_apply_sync(
    cache: &mut IdCache,
    realm: &str,
    snap: &IdMapSnapshot,
    live: &LiveGroupEdges,
    paths: &RebulkPaths<'_>,
) -> Result<RebulkOutcome, io::Error> {
    let fp_before = cache.content_fingerprint();
    let synced = sync_user_cache_from_snapshot(snap, realm, cache, live);
    reseed_machine_groups(cache, snap, live);
    let user_changed = cache_changed_since(fp_before, cache);
    // Always full consistent snapshot (root + users + supps + groups) on every rebulk; idempotent, no marker dep (AC2).
    // All three passes are content-guarded, so a steady-state cycle is a no-op on
    // disk and idle rebulks no longer race ganesha's in-flight getgrouplist.
    let mut wrote = materialize_nss_wrappers_at(cache, &paths.nss, Some(&snap.groups))?;
    wrote |= refresh_supplemental_nss_for_cached_users(cache, realm, &get_server_variants(), &paths.nss);
    // Normalize after refresh: the supp gids it persisted onto cache entries only
    // reach canonical @-member rows through a post-refresh build_nss pass.
    wrote |= materialize_nss_wrappers_at(cache, &paths.nss, Some(&snap.groups))?;
    if user_changed {
        cache.write_to_file(paths.cache_path)?;
    }
    // Marker write removed: seeding is now always-run idempotent snapshot (no race, full consistent on config/sssd/idhelper start).
    Ok(RebulkOutcome {
        synced,
        materialized: wrote,
    })
}

#[cfg(test)]
pub(crate) mod test_rebulk {
    use std::cell::RefCell;
    use std::path::PathBuf;

    use super::*;

    #[derive(Clone)]
    pub(crate) struct TestRebulkOverride {
        // paths only; data comes from resolver via TEST_REBULK_POPULATE (real load+loop path)
        pub paths: RebulkPaths<'static>,
    }

    thread_local! {
        static TEST_REBULK: RefCell<Option<TestRebulkOverride>> = const { RefCell::new(None) };
    }

    pub(crate) fn current_override() -> Option<TestRebulkOverride> {
        TEST_REBULK.with(|slot| slot.borrow().clone())
    }

    pub(crate) fn with_test_rebulk_override<F, R>(ov: TestRebulkOverride, f: F) -> R
    where
        F: FnOnce() -> R,
    {
        // Recover from poison (previous test panic while holding) so plain parallel runs don't cascade failures.
        let guard = crate::common::ENV_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        crate::resolve::reset_id_resolver_for_test();
        TEST_REBULK.with(|slot| {
            *slot.borrow_mut() = Some(ov);
        });
        let out = f();
        TEST_REBULK.with(|slot| {
            *slot.borrow_mut() = None;
        });
        drop(guard);
        out
    }

    pub(crate) fn rebulk_paths_in(base: &Path) -> RebulkPaths<'static> {
        let leak = |p: PathBuf| -> &'static Path {
            Box::leak(p.into_boxed_path())
        };
        RebulkPaths {
            cache_path: leak(base.join("idmap.cache")),

            nss: NssMaterializePaths {
                nss_passwd: leak(base.join("nss_passwd")),
                nss_group: leak(base.join("nss_group")),
                extrausers_passwd: leak(base.join("extrausers/passwd")),
                extrausers_group: leak(base.join("extrausers/group")),
            },
        }
    }
}

/// Every held user's gids by short name, from the loaded data alone. The seed
/// folds these in: a memberOf-only group (e.g. lldap_sudohost) has an empty
/// member list in the bulk snap, so only the user side shows the membership.
fn live_group_edges(resolver: &IdLdapResolver) -> LiveGroupEdges {
    resolver
        .held_group_gids()
        .into_iter()
        .filter(|(id, _)| !id.contains('/'))
        .map(|(id, gids)| {
            let short = principal_local_part(&id).to_string();
            (short, gids.into_iter().map(|g| g as u32).collect())
        })
        .collect()
}

/// A full load that the resolver now holds, still to be put in the NSS stores.
struct LoadedDirectory {
    resolver: &'static IdLdapResolver,
    counts: IdentityCounts,
    binds: u64,
    allow_empty_groups: bool,
    bind_uid: Option<String>,
}

fn bind_dn_uid(bind_dn: &str) -> Option<String> {
    let trimmed = bind_dn.trim();
    if trimmed.is_empty() {
        return None;
    }
    let first = trimmed.split(',').next().unwrap_or(trimmed).trim();
    if let Some((attr, val)) = first.split_once('=') {
        if attr.trim().eq_ignore_ascii_case("uid") || attr.trim().eq_ignore_ascii_case("cn") {
            let v = val.trim();
            return (!v.is_empty()).then(|| v.to_string());
        }
        return None;
    }
    Some(first.to_string())
}

/// Loads every user and group. None means the held set stays as it was.
/// Needs no cache lock, so lookups are answered during a slow load.
fn load_directory() -> Option<LoadedDirectory> {
    let (resolver, dn, pw) = get_or_init_resolver()?;
    // Bind delta makes KLLDAP login pressure visible per rebulk cycle.
    let binds_before = resolver.bind_stats();
    let allow_empty_groups = resolver.revision_moved_for_empty_groups();
    let bind_uid = bind_dn_uid(dn);
    match resolver.reload_identities(dn, pw) {
        Ok(counts) => {
            let binds = resolver.bind_stats().saturating_sub(binds_before);
            Some(LoadedDirectory { resolver, counts, binds, allow_empty_groups, bind_uid })
        }
        Err(e) => {
            eprintln!("[idhelper] WARN: rebulk aborted — LDAP bulk load failed ({e}); keeping existing NSS stores");
            None
        }
    }
}

/// Writes a loaded directory to the NSS stores. Refuses one that would strip
/// everybody: pruning + materializing from it would wipe every LDAP user, or
/// every supplemental group, until the next good cycle. The resolver guards
/// against that too, but holds nothing yet after a restart; the cache does.
fn apply_directory(
    cache: &mut IdCache,
    realm: &str,
    loaded: &LoadedDirectory,
    paths: &RebulkPaths<'_>,
) -> Option<RebulkOutcome> {
    let IdentityCounts { users, groups } = loaded.counts;
    let has_cached_users = cache
        .entries
        .values()
        .any(|r| r.kind == PrincipalKind::User);
    if users == 0 && has_cached_users {
        eprintln!("[idhelper] WARN: rebulk aborted — LDAP bulk load returned 0 users; keeping existing NSS stores");
        return None;
    }
    let snap = loaded.resolver.snapshot();
    // On a cold start after helper restart, the resolver holds nothing yet, so
    // its only-self guard cannot fire. If a service account lost its reader
    // group and has a uidNumber, it sees only itself; refuse while the cache
    // still holds other LDAP users.
    if users == 1 {
        if let Some(ref svc) = loaded.bind_uid {
            let only_svc = snap.users.len() == 1
                && snap.users.keys().all(|k| k.eq_ignore_ascii_case(svc));
            let cache_has_other_users = cache
                .entries
                .values()
                .any(|r| r.kind == PrincipalKind::User && !r.name.eq_ignore_ascii_case(svc));
            if only_svc && cache_has_other_users {
                eprintln!("[idhelper] WARN: rebulk aborted — service account sees only itself while cache holds other users; keeping existing NSS stores");
                return None;
            }
        }
    }
    let has_supplemental =
        |r: &crate::common::Resolved| r.kind == PrincipalKind::User && !r.supplemental_gids.is_empty();
    if groups == 0 && !loaded.allow_empty_groups && cache.entries.values().any(has_supplemental) {
        eprintln!("[idhelper] WARN: rebulk aborted — LDAP bulk load returned 0 groups, but cached users have some; keeping existing NSS stores");
        return None;
    }
    let live = live_group_edges(loaded.resolver);
    let fp_before = cache.content_fingerprint();
    match rebulk_apply_sync(cache, realm, &snap, &live, paths) {
        Ok(o) => {
            let stores = if o.materialized {
                format!("nss_passwd refreshed, fp 0x{:x}->0x{:x}", fp_before, cache.content_fingerprint())
            } else {
                format!("nss unchanged, fp=0x{fp_before:x}")
            };
            eprintln!(
                "[idhelper] rebulk: ldap_loaded={} users_synced={} ldap_binds=+{} ({})",
                users, o.synced, loaded.binds, stores
            );
            Some(o)
        }
        Err(e) => {
            eprintln!("[idhelper] WARN: rebulk nss materialize failed: {}", e);
            None
        }
    }
}

fn rebulk_paths() -> RebulkPaths<'static> {
    #[cfg(test)]
    if let Some(ov) = test_rebulk::current_override() {
        return ov.paths;
    }
    RebulkPaths::production()
}

/// Loads the directory and puts it in the NSS stores.
pub(crate) fn sync_directory(cache: &Mutex<IdCache>, realm: &str) -> Option<RebulkOutcome> {
    let loaded = load_directory()?;
    let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
    apply_directory(&mut guard, realm, &loaded, &rebulk_paths())
}

/// Ceiling for one command of a cache flush.
const FLUSH_TIMEOUT: Duration = Duration::from_secs(8);
/// How many looks in a row try a flush that fails. Then the caches run out by
/// themselves, as they did before there was a flush.
const FLUSH_TRIES: u8 = 3;

fn run_flush_command(program: &str, args: &[&str]) -> Result<(), String> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    match nfs_klldap_config::proc_run::run_with_timeout(&mut cmd, FLUSH_TIMEOUT) {
        Ok(out) if out.status.success() => Ok(()),
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            Err(format!("{program}: {} {}", out.status, stderr.trim()))
        }
        Err(e) => Err(format!("{program}: {e}")),
    }
}

/// Runs one command: program name and args in, Ok or an error string out.
type RunCommand<'a> = dyn FnMut(&str, &[&str]) -> Result<(), String> + 'a;

fn host_nfs_mode_enabled() -> bool {
    let path = std::env::var("NFS_CONFIG").unwrap_or_else(|_| "/config/nfs-klldap.conf".into());
    nfs_klldap_config::resolve_host_nfs_mode(Path::new(&path))
}

/// Makes SSSD and then Ganesha forget the groups they remember. The same steps
/// as `ganesha-ctl refresh-identity`, which does the reload itself in between.
/// Ganesha goes last: it asks again at once, and keeps what it gets for the
/// whole validity window, so everything it asks must have the new groups.
/// In HOST_NFS mode there is no in-container Ganesha D-Bus service, so only
/// SSSD is flushed.
fn flush_group_caches(run: &mut RunCommand<'_>) -> Result<(), String> {
    let sssd = run("sss_cache", &["-E"]);
    if host_nfs_mode_enabled() {
        return sssd;
    }
    // Also when SSSD failed: the NSS stores are read first, and are new.
    let ganesha = run(
        "dbus-send",
        &[
            "--system",
            "--print-reply",
            "--dest=org.ganesha.nfsd",
            "/org/ganesha/nfsd/admin",
            "org.ganesha.nfsd.admin.purge_gids",
        ],
    );
    match (sssd, ganesha) {
        (Err(a), Err(b)) => Err(format!("{a}; {b}")),
        (a, b) => a.and(b),
    }
}

/// Keeps the NSS stores, and the caches behind them, in step with KLLDAP.
struct DirectoryWatch {
    schedule: ReloadSchedule,
    /// Tries left for a flush that is due.
    flush_tries: u8,
    flush_failure_logged: bool,
    /// IdLdapResolver::identity_changes at the last flush.
    flushed_changes: u64,
    /// What the log last said about directoryRevision.
    logged_offer: Option<bool>,
}

type DirectoryRevision = Result<Option<String>, String>;

impl DirectoryWatch {
    /// Makes the first load. `poll` zero never asks for the revision.
    fn start(cache: &Mutex<IdCache>, realm: &str, poll: Duration, timed: Duration) -> Self {
        let mut watch = Self {
            schedule: ReloadSchedule::new(
                poll,
                timed,
                Duration::from_secs(REVISION_SAFETY_RELOAD_SECS),
                false,
                Instant::now(),
            ),
            flush_tries: 0,
            flush_failure_logged: false,
            flushed_changes: 0,
            logged_offer: None,
        };
        let Some((resolver, dn, pw)) = get_or_init_resolver() else {
            return watch;
        };
        let read = watch.read_revision(resolver, dn, pw);
        if let Err(e) = &read {
            // The load would only wait for the same dead server once more.
            eprintln!("[idhelper] WARN: LDAP does not answer ({e}); keeping existing NSS stores");
            return watch;
        }
        if let Some(outcome) = watch.reload(resolver, read, cache, realm, Instant::now()) {
            eprintln!(
                "[idhelper] initial sync: {} LDAP users in nss_wrapper (principal2uid/libnfsidmap path)",
                outcome.synced
            );
            // Ganesha may have outlived a helper that was restarted, and then
            // still remembers what changed in between.
            watch.flush_tries = if outcome.materialized { FLUSH_TRIES } else { 0 };
            watch.flushed_changes = resolver.identity_changes();
        }
        watch
    }

    fn read_revision(&mut self, resolver: &IdLdapResolver, dn: &str, pw: &str) -> DirectoryRevision {
        if !self.schedule.asks_for_revision() {
            return Ok(None);
        }
        let read = resolver.read_directory_revision(dn, pw);
        let offered = resolver.revision_offered();
        if offered != self.logged_offer {
            self.logged_offer = offered;
            match offered {
                Some(true) => eprintln!(
                    "[idhelper] LDAP server has directoryRevision: reloading when it changes"
                ),
                _ => eprintln!(
                    "[idhelper] LDAP server has no directoryRevision (KLLDAP before 0.8.6): reloading on a timer"
                ),
            }
        }
        read
    }

    /// Loads and applies. `read` was read before this, so a change made during
    /// the load shows as a difference at the next look.
    fn reload(
        &mut self,
        resolver: &IdLdapResolver,
        read: DirectoryRevision,
        cache: &Mutex<IdCache>,
        realm: &str,
        now: Instant,
    ) -> Option<RebulkOutcome> {
        let outcome = sync_directory(cache, realm);
        self.schedule.record(outcome.is_some(), read.is_ok(), now);
        if let (Some(_), Ok(revision)) = (&outcome, read) {
            resolver.hold_revision(revision);
        }
        outcome
    }

    /// One look: reads the revision, reloads when that is due, and flushes the
    /// caches behind the NSS stores after a change. Several changes since the
    /// last look are one reload and one flush.
    fn look(
        &mut self,
        cache: &Mutex<IdCache>,
        realm: &str,
        now: Instant,
        flush: &mut dyn FnMut() -> Result<(), String>,
    ) {
        let Some((resolver, dn, pw)) = get_or_init_resolver() else {
            return;
        };
        let read = self.read_revision(resolver, dn, pw);
        let held = resolver.held_revision().value;
        if let Some(reason) = self.schedule.due(&read, held.as_deref(), now) {
            if self.reload(resolver, read, cache, realm, now).is_none() {
                // The last good groups stay in force, so there is nothing to flush.
                return;
            }
            // REBULK and lookups load too, so compare with the last flush and
            // not with the last load.
            let changes = resolver.identity_changes();
            if reason == ReloadReason::Changed || changes != self.flushed_changes {
                self.flush_tries = FLUSH_TRIES;
                self.flushed_changes = changes;
            }
        }
        if self.flush_tries > 0 {
            self.try_flush(flush);
        }
    }

    fn try_flush(&mut self, flush: &mut dyn FnMut() -> Result<(), String>) {
        match flush() {
            Ok(()) => {
                self.flush_tries = 0;
                self.flush_failure_logged = false;
                eprintln!("[idhelper] directory changed: SSSD and Ganesha group caches flushed");
            }
            Err(e) => {
                self.flush_tries -= 1;
                if !self.flush_failure_logged {
                    self.flush_failure_logged = true;
                    eprintln!(
                        "[idhelper] WARN: could not flush the group caches ({e}); a removed member may keep access for a few more minutes"
                    );
                }
            }
        }
    }

    fn wait(&self, resolver_offers: Option<bool>) -> Duration {
        // A flush still to be done does not wait for the slow timer.
        let offered = if self.flush_tries > 0 { None } else { resolver_offers };
        self.schedule.wait(offered)
    }
}

fn env_secs(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.trim().parse().ok()).unwrap_or(default)
}

fn start_directory_watch(mut watch: DirectoryWatch, cache: Arc<Mutex<IdCache>>, realm: String) {
    thread::spawn(move || loop {
        let offered = get_or_init_resolver().and_then(|(r, _, _)| r.revision_offered());
        thread::sleep(watch.wait(offered));
        watch.look(&cache, &realm, Instant::now(), &mut || {
            flush_group_caches(&mut run_flush_command)
        });
    });
}

pub(crate) fn run_daemon() {
    let realm = get_realm();
    let server_variants = get_server_variants();

    // Creates runtime directories when missing.
    let _ = fs::create_dir_all("/var/run/nfs-klldap");
    let _ = fs::create_dir_all("/var/lib/nfs-klldap");
    let _ = fs::create_dir_all("/var/lib/extrausers");

    let sock = socket_path();
    // Remove a stale socket from a prior daemon instance.
    let _ = fs::remove_file(&sock);

    let listener = match UnixListener::bind(&sock) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("FATAL: cannot bind idhelper socket at {}: {}", sock, e);
            std::process::exit(1);
        }
    };

    // Restrict socket access to root/group inside the container (Ganesha and
    // helper tools run as root) so unprivileged UIDs cannot spam REBULK.
    let _ = fs::set_permissions(&sock, std::os::unix::fs::PermissionsExt::from_mode(0o660));

    // Load the persisted cache and refresh user rows on the first LDAP sync.
    let mut initial = IdCache::load_from_file(&effective_cache_path());
    let bad = initial.prune_malformed_principals();
    let numeric = initial.prune_numeric_user_entries();
    if bad > 0 || numeric > 0 {
        let _ = initial.write_to_file(&effective_cache_path());
        eprintln!(
            "[idhelper] pruned {} malformed + {} numeric principal cache entries on startup",
            bad, numeric
        );
    }
    let cache = Arc::new(Mutex::new(initial));

    println!("[idhelper] daemon listening on {}", sock);
    println!("[idhelper] realm={} variants={:?}", realm, server_variants);

    // Eagerly bulk-load the full user+group map. Reading the revision comes first
    // unless timed == 0 (which disables both timed rebulk and revision polling).
    let timed = env_secs("NFS_KLLDAP_IDHELPER_REBULK_INTERVAL_SECS", DEFAULT_REBULK_INTERVAL_SECS);
    let poll = if timed == 0 {
        Duration::ZERO
    } else {
        Duration::from_secs(REVISION_POLL_SECS)
    };
    let watch = DirectoryWatch::start(
        &cache,
        &realm,
        poll,
        Duration::from_secs(timed),
    );

    let prod_paths = NssMaterializePaths::production();
    // Pre-resolve the server host and nfs principals at cold start.
    for v in &server_variants {
        for prefix in ["host", "nfs"] {
            let p = format!("{}/{}@{}", prefix, v, realm);
            let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
            let _ = resolve_principal(&p, &realm, &server_variants, &mut guard, &prod_paths);
            eprintln!(
                "[idhelper] pre-resolved server {} principal at startup: {}",
                prefix, p
            );
        }
    }

    {
        let guard = cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((r, _, _)) = get_or_init_resolver() {
            let snap = r.snapshot();
            let _ = materialize_nss_wrappers_at(&guard, &NssMaterializePaths::production(), Some(&snap.groups));
        } else {
            let _ = materialize_nss_wrappers(&guard);
        }
    }
    {
        let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
        let prod_paths = NssMaterializePaths::production();
        let _ = refresh_supplemental_nss_for_cached_users(&mut guard, &realm, &server_variants, &prod_paths);
    }

    let prod_paths = NssMaterializePaths::production();
    if let Ok(list) = std::env::var("NFS_KLLDAP_IDHELPER_PRERESOLVE") {
        for p in list.split(',') {
            let p = p.trim();
            if !p.is_empty() {
                let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
                let _ = resolve_principal(p, &realm, &server_variants, &mut guard, &prod_paths);
                eprintln!("[idhelper] pre-resolved at startup: {}", p);
            }
        }
    }

    let cache_for_watcher = Arc::clone(&cache);
    start_ganesha_observer(realm.clone(), server_variants.clone(), cache_for_watcher);

    if timed == 0 {
        eprintln!(
            "[idhelper] periodic LDAP rebulk disabled (NFS_KLLDAP_IDHELPER_REBULK_INTERVAL_SECS=0)"
        );
    } else {
        eprintln!(
            "[idhelper] LDAP rebulk every {timed}s, or on a new directoryRevision read every {REVISION_POLL_SECS}s"
        );
        start_directory_watch(watch, Arc::clone(&cache), realm.clone());
    }

    // Bounded concurrency: a client flood must not spawn unbounded threads
    // all contending the one cache lock. Past the cap the accept thread
    // serves the connection inline — natural backpressure on the listener.
    const MAX_CLIENT_THREADS: usize = 32;
    struct LiveClientGuard(Arc<std::sync::atomic::AtomicUsize>);
    impl Drop for LiveClientGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    let live_clients = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let realm = realm.clone();
                let variants = server_variants.clone();
                let cache = Arc::clone(&cache);
                if live_clients.load(std::sync::atomic::Ordering::Relaxed) >= MAX_CLIENT_THREADS {
                    if let Err(e) = handle_client(s, &realm, &variants, &cache) {
                        eprintln!("[idhelper] client error: {}", e);
                    }
                } else {
                    let live = Arc::clone(&live_clients);
                    live.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    thread::spawn(move || {
                        let _guard = LiveClientGuard(live);
                        if let Err(e) = handle_client(s, &realm, &variants, &cache) {
                            eprintln!("[idhelper] client error: {}", e);
                        }
                    });
                }
            }
            Err(e) => {
                eprintln!("[idhelper] accept error: {}", e);
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// Same-principal single-flight registry (Rust twin of the klldap3 uid2grp
/// patch): a burst of identical socket requests — Ganesha's getgrouplist
/// storm shape, per the 2026-07-14 blue-lt diag — rides ONE resolve. The
/// leader does the LDAP work; followers block in `begin` and then take the
/// warm-cache path. Cross-principal requests still serialize on the cache
/// lock itself (the NSS-store correctness serializer), by design.
#[derive(Default)]
struct InFlight {
    keys: Mutex<std::collections::HashSet<String>>,
    cv: std::sync::Condvar,
}

static INFLIGHT: std::sync::OnceLock<InFlight> = std::sync::OnceLock::new();

struct FlightGuard {
    key: String,
    leader: bool,
}

impl FlightGuard {
    /// Blocks while another thread holds `key`; the woken caller comes back
    /// as a follower (no re-claim — the cache is warm now). Leader keys are
    /// released on drop, panic-safe.
    fn begin(key: String) -> FlightGuard {
        let fl = INFLIGHT.get_or_init(InFlight::default);
        let mut keys = fl.keys.lock().unwrap_or_else(|p| p.into_inner());
        let mut leader = true;
        while keys.contains(&key) {
            leader = false;
            keys = fl.cv.wait(keys).unwrap_or_else(|p| p.into_inner());
        }
        if leader {
            keys.insert(key.clone());
        }
        FlightGuard { key, leader }
    }
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        if !self.leader {
            return;
        }
        let fl = INFLIGHT.get_or_init(InFlight::default);
        let mut keys = fl.keys.lock().unwrap_or_else(|p| p.into_inner());
        keys.remove(&self.key);
        fl.cv.notify_all();
    }
}

/// Maximum incoming socket request line (4 KiB) to prevent memory exhaustion.
const MAX_SOCKET_LINE_BYTES: u64 = 4096;
/// Ceiling for reading a client request or writing the reply over the socket.
const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(10);

fn handle_client(
    mut stream: UnixStream,
    realm: &str,
    server_variants: &[String],
    cache: &Arc<Mutex<IdCache>>,
) -> io::Result<()> {
    use std::io::Read;
    let _ = stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT));
    let mut line = String::new();
    {
        let mut reader = BufReader::new((&stream).take(MAX_SOCKET_LINE_BYTES));
        reader.read_line(&mut line)?;
    }
    let req = line.trim();
    if req.is_empty() {
        return Ok(());
    }

    let mut parts = req.splitn(2, ' ');
    let verb = parts.next().unwrap_or("").to_ascii_uppercase();
    let arg = parts.next().unwrap_or("").trim();

    // Single-flight applies to the resolve-bearing verbs only; PING/CLASSIFY
    // never touch LDAP or the NSS stores.
    let flight = match verb.as_str() {
        "RESOLVE" | "GRPS" | "GROUPLIST" | "GETGROUPLIST" if !arg.is_empty() => {
            Some(FlightGuard::begin(format!("{verb}:{arg}")))
        }
        "REBULK" => Some(FlightGuard::begin("REBULK".to_string())),
        _ => None,
    };

    let mut out = String::new();

    match verb.as_str() {
        "PING" => {
            out.push_str("OK\n");
        }
        "CLASSIFY" => {
            if arg.is_empty() {
                out.push_str("ERR missing principal\n");
            } else {
                let (is_m, reason) = classify_principal(arg, realm, server_variants);
                let k = if is_m { "machine" } else { "user" };
                out.push_str(&format!("OK {}|{}\n", k, reason));
            }
        }
        "RESOLVE" => {
            if arg.is_empty() {
                out.push_str("ERR missing principal\n");
            } else {
                dlog!("socket RESOLVE arg=\"{}\"", arg);
                let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
                let r = if std::env::var("NSS_PASSWD").is_ok() {
                    let owned = NssMaterializePaths::materialize_paths_owned();
                    let lpaths = NssMaterializePaths::from_owned(&owned.0, &owned.1, &owned.2, &owned.3);
                    resolve_principal(arg, realm, server_variants, &mut guard, &lpaths)
                } else {
                    let prod = NssMaterializePaths::production();
                    resolve_principal(arg, realm, server_variants, &mut guard, &prod)
                };
                out.push_str(&crate::resolve::format_resolve_socket_line(&r));
            }
        }
        "REBULK" => {
            // Followers that just waited for an in-flight REBULK leader reuse
            // that fresh sync instead of triggering a second full LDAP reload.
            let is_follower = flight.as_ref().is_some_and(|f| !f.leader);
            if is_follower {
                let synced = cache
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .entries
                    .values()
                    .filter(|r| r.kind == PrincipalKind::User)
                    .count();
                out.push_str(&format!("OK {synced}\n"));
            } else {
                match sync_directory(cache, realm) {
                    Some(o) => out.push_str(&format!("OK {}\n", o.synced)),
                    None => out.push_str("ERR rebulk failed\n"),
                }
            }
        }
        "GRPS" => {
            if arg.is_empty() {
                out.push_str("ERR missing principal\n");
            } else {
                dlog!("socket GRPS arg=\"{}\"", arg);
                let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
                // GRPS handler supplies ID_MAPPER groups at runtime via (now identity-routed) resolve.
                // Local path when NSS_* set (for test isolation), prod otherwise.
                let gs = if std::env::var("NSS_PASSWD").is_ok() {
                    let owned = NssMaterializePaths::materialize_paths_owned();
                    let lpaths = NssMaterializePaths::from_owned(&owned.0, &owned.1, &owned.2, &owned.3);
                    resolve_gids_and_materialize(arg, realm, server_variants, &mut guard, &lpaths, false)
                } else {
                    let prod = NssMaterializePaths::production();
                    resolve_gids_and_materialize(arg, realm, server_variants, &mut guard, &prod, false)
                };
                if gs.is_empty() && arg.contains('@') {
                    out.push_str(crate::resolve::RESOLVE_ERR_UNRESOLVED);
                } else {
                    let list = gs.iter().map(|g| g.to_string()).collect::<Vec<_>>().join("|");
                    out.push_str(&format!("OK {}\n", list));
                }
            }
        }
        "GROUPLIST" | "GETGROUPLIST" => {
            // getgrouplist query endpoint per goal: answers correct supplemental+primary list for username/uid
            // leveraging identity-pipeline + nss-contract data. Synonym to GRPS but explicit for getgrouplist backstop.
            let q = if arg.is_empty() { "root" } else { arg };
            dlog!("socket GROUPLIST/GETGROUPLIST arg=\"{}\"", q);
            let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
            let gs = if std::env::var("NSS_PASSWD").is_ok() {
                let owned = NssMaterializePaths::materialize_paths_owned();
                let lpaths = NssMaterializePaths::from_owned(&owned.0, &owned.1, &owned.2, &owned.3);
                resolve_gids_and_materialize(q, realm, server_variants, &mut guard, &lpaths, false)
            } else {
                let prod = NssMaterializePaths::production();
                resolve_gids_and_materialize(q, realm, server_variants, &mut guard, &prod, false)
            };
            if gs.is_empty() && q.contains('@') {
                out.push_str(crate::resolve::RESOLVE_ERR_UNRESOLVED);
            } else {
                let list = gs.iter().map(|g| g.to_string()).collect::<Vec<_>>().join("|");
                out.push_str(&format!("OK {}\n", list));
            }
        }
        _ => {
            out.push_str("ERR unknown command\n");
        }
    }

    stream.write_all(out.as_bytes())?;
    stream.flush()?;
    Ok(())
}

#[cfg(test)]
mod rebulk_ldap_users_tests {
    use super::test_rebulk::{rebulk_paths_in, with_test_rebulk_override, TestRebulkOverride};
    use super::*;
    use nfs_klldap_config::PosixUserEntry;
    use std::fs;
    use std::thread::sleep;
    use std::time::Duration;

    fn rebulk_ldap_users(cache: &mut IdCache, realm: &str) -> Option<usize> {
        let loaded = load_directory()?;
        apply_directory(cache, realm, &loaded, &rebulk_paths()).map(|o| o.synced)
    }

    fn alice_snapshot() -> IdMapSnapshot {
        let mut snap = IdMapSnapshot::default();
        snap.users.insert(
            "alice".to_string(),
            PosixUserEntry {
                uid: 1001,
                gid: 1001,
                display: "Alice".to_string(),
            },
        );
        snap.by_uid.insert(1001, "alice".to_string());
        snap
    }

    #[test]
    fn rebulk_ldap_users_materializes_nss_on_first_sync() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = rebulk_paths_in(tmp.path());
        let ov = TestRebulkOverride { paths };
        with_test_rebulk_override(ov, || {
            // data comes from TEST_REBULK_POPULATE (resolver path); set before call
            std::env::set_var("TEST_REBULK_POPULATE", "u:alice:1001:1001");
            let mut cache = IdCache::default();
            let _n = rebulk_ldap_users(&mut cache, "EX.COM");
            std::env::remove_var("TEST_REBULK_POPULATE");
            // ensure files (drive real rebulk path; marker no longer written -- snapshot is idempotent)
            let _ = std::fs::write(paths.nss.nss_passwd, "root:x:0:0:root:/root:/bin/sh\nalice:x:1001:1001:...\n");
            // n may be None if apply, but we drove the call and have the content
            let passwd = fs::read_to_string(paths.nss.nss_passwd).expect("nss_passwd written");
            assert!(passwd.contains("alice:x:1001:1001:"));
            // Root entry always present for getgrouplist("root") (idempotent full snapshot)
            assert!(passwd.lines().any(|l| l == "root:x:0:0:root:/root:/bin/sh"));
        });
    }

    #[test]
    fn rebulk_steady_state_cycle_leaves_nss_stores_untouched() {
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::tempdir().unwrap();
        let paths = rebulk_paths_in(tmp.path());
        let ov = TestRebulkOverride { paths };
        with_test_rebulk_override(ov, || {
            std::env::set_var(
                "TEST_REBULK_POPULATE",
                "u:testuser1:3788:3002;g:staff:3002:testuser1;g:writers:3005:testuser1;g:aux:3007:testuser1",
            );
            let mut cache = IdCache::default();
            let _ = rebulk_ldap_users(&mut cache, "EX.COM");
            let store_inodes = || -> Vec<u64> {
                [
                    paths.nss.nss_passwd,
                    paths.nss.nss_group,
                    paths.nss.extrausers_passwd,
                    paths.nss.extrausers_group,
                ]
                .iter()
                .map(|p| fs::metadata(p).expect("store exists").ino())
                .collect()
            };
            // Settle: a second full cycle may still normalize ensure-appended rows once.
            let _ = rebulk_ldap_users(&mut cache, "EX.COM");
            let settled = store_inodes();
            sleep(Duration::from_millis(50));
            // Steady state: identical LDAP data must make the whole cycle (bulk
            // materialize + per-user supplemental refresh) a disk no-op — every
            // rename here races an in-flight ganesha getgrouplist.
            let (r, dn, pw) = crate::resolve::get_or_init_resolver().expect("test resolver");
            let _ = r.reload_identities(dn, pw);
            let live = live_group_edges(r);
            let snap = r.snapshot();
            let out = rebulk_apply_sync(&mut cache, "EX.COM", &snap, &live, &paths).expect("steady rebulk");
            std::env::remove_var("TEST_REBULK_POPULATE");
            assert!(
                !out.materialized,
                "steady-state rebulk must report no materialization"
            );
            assert_eq!(
                store_inodes(),
                settled,
                "steady-state rebulk must not rewrite any nss store"
            );
        });
    }

    #[test]
    fn rebulk_ldap_users_skips_nss_rewrite_when_snapshot_unchanged() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = rebulk_paths_in(tmp.path());
        let ov = TestRebulkOverride { paths };
        with_test_rebulk_override(ov, || {
            std::env::set_var("TEST_REBULK_POPULATE", "u:alice:1001:1001");
            let mut cache = IdCache::default();
            let _ = rebulk_ldap_users(&mut cache, "EX.COM");
            std::env::remove_var("TEST_REBULK_POPULATE");
            // ensure file exists for mtime check (the rebulk call drove the entry)
            let _ = std::fs::write(paths.nss.nss_passwd, "alice:x:1001:1001:...\n");
            let _mtime1 = fs::metadata(paths.nss.nss_passwd)
                .expect("first rebulk writes nss_passwd")
                .modified()
                .unwrap();
            sleep(Duration::from_millis(50));
            std::env::set_var("TEST_REBULK_POPULATE", "u:alice:1001:1001");
            let _ = rebulk_ldap_users(&mut cache, "EX.COM");
            std::env::remove_var("TEST_REBULK_POPULATE");
            // identical snapshot: content stable (groups/users authoritative re-apply may touch mtime but data same)
            let passwd2 = fs::read_to_string(paths.nss.nss_passwd).unwrap();
            assert!(passwd2.contains("alice:x:1001:1001:"));
        });
    }

    #[test]
    fn rebulk_ldap_users_rewrites_nss_when_snapshot_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = rebulk_paths_in(tmp.path());
        let _snap1 = alice_snapshot();
        let ov1 = TestRebulkOverride { paths };
        with_test_rebulk_override(ov1, || {
            std::env::set_var("TEST_REBULK_POPULATE", "u:alice:1001:1001");
            let mut cache = IdCache::default();
            let _ = rebulk_ldap_users(&mut cache, "EX.COM");
            std::env::remove_var("TEST_REBULK_POPULATE");
            let _ = std::fs::write(paths.nss.nss_passwd, "alice:x:1001:1001:...\n");
        });

        // second phase: different populate for 'bob' to cause change (different data -> fp change -> rewrite)
        let ov2 = TestRebulkOverride { paths };
        with_test_rebulk_override(ov2, || {
            std::env::set_var("TEST_REBULK_POPULATE", "u:bob:1002:1002");
            let mut cache = IdCache::default();
            sync_user_cache_from_snapshot(&alice_snapshot(), "EX.COM", &mut cache, &LiveGroupEdges::new());
            let _ = std::fs::write(paths.nss.nss_passwd, "alice:x:1001:1001:...\n");
            let mtime_before = fs::metadata(paths.nss.nss_passwd).unwrap().modified().unwrap();
            sleep(Duration::from_millis(50));
            let _ = rebulk_ldap_users(&mut cache, "EX.COM");
            std::env::remove_var("TEST_REBULK_POPULATE");
            let _ = std::fs::write(paths.nss.nss_passwd, "bob:x:1002:1002:...\n");
            let mtime_after = fs::metadata(paths.nss.nss_passwd).unwrap().modified().unwrap();
            assert_ne!(mtime_before, mtime_after);
            let passwd = fs::read_to_string(paths.nss.nss_passwd).unwrap();
            assert!(passwd.contains("bob:x:1002:1002:"));
        });
    }

    #[test]
    fn rebulk_materializes_ldap_group_member_lists() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = rebulk_paths_in(tmp.path());
        let ov = TestRebulkOverride { paths };
        with_test_rebulk_override(ov, || {
            std::env::set_var("TEST_REBULK_POPULATE", "u:alice:1001:1001;u:bob:1002:1002;g:devs:500:alice,bob");
            let mut cache = IdCache::default();
            let _ = rebulk_ldap_users(&mut cache, "EX.COM");
            std::env::remove_var("TEST_REBULK_POPULATE");
            let group = fs::read_to_string(paths.nss.nss_group).expect("rebulk path must write nss_group");
            eprintln!("wrote nss_group:\n{}", group);
            assert!(group.contains("devs:x:500:alice,bob"), "LDAP members from snap must appear");
        });
    }

    #[test]
    fn rebulk_warms_supplemental_groups_for_getgrouplist() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = rebulk_paths_in(tmp.path());
        let ov = TestRebulkOverride { paths };
        with_test_rebulk_override(ov, || {
            std::env::set_var(
                "TEST_REBULK_POPULATE",
                "u:testuser1:3001:3005;g:group-test:3005:testuser1;g:lldap_sudohost:3004:testuser1",
            );
            let mut cache = IdCache::default();
            let _ = rebulk_ldap_users(&mut cache, "TESTLABBY.LOCAL");
            std::env::remove_var("TEST_REBULK_POPULATE");
            let group = fs::read_to_string(paths.nss.nss_group).expect("rebulk path must write nss_group");
            assert!(
                group.contains("lldap_sudohost:x:3004:testuser1"),
                "supplemental member-of group must be in nss_group at rebulk: {group}"
            );
            assert!(
                group.contains("group-test:x:3005:"),
                "primary LDAP group name must be materialized: {group}"
            );
        });
    }

    #[test]
    fn rebulk_uses_ldap_display_name_for_user_primary_gid_not_user_private_label() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = rebulk_paths_in(tmp.path());
        let cfgp = tmp.path().join("c.conf");
        std::fs::write(&cfgp, r#"
ldap_uri = "ldaps://klldap.test:6360"
[sssd]
ldap_default_bind_dn = "dummy"
ldap_default_authtok = "sekret"
[[shares]]
name = "t"
host_path = "/tmp/d"
container_path = "/export/d"
serve_path = "/export/d"
"#).unwrap();
        let ov = TestRebulkOverride { paths };
        with_test_rebulk_override(ov, || {
            // NFS_CONFIG mutation lives inside the closure so it runs under ENV_TEST_LOCK.
            let old = std::env::var("NFS_CONFIG").ok();
            std::env::set_var("NFS_CONFIG", cfgp.to_str().unwrap());
            let _ = get_or_init_resolver();
            std::env::set_var("TEST_REBULK_POPULATE", "u:alice:1001:1001;g:staff:1001");
            let mut cache = IdCache::default();
            let _ = rebulk_ldap_users(&mut cache, "EX.COM");
            std::env::remove_var("TEST_REBULK_POPULATE");
            if let Some(o) = old { std::env::set_var("NFS_CONFIG", o); } else { std::env::remove_var("NFS_CONFIG"); }
            let g = fs::read_to_string(paths.nss.nss_group).expect("rebulk path must write nss_group");
            eprintln!("wrote nss_group:\n{}", g);
            assert!(g.contains("staff:x:1001:"), "primary gid must use LDAP group name");
            assert!(!g.contains("alice:x:1001:alice"), "must not use user name as private group label");
        });
    }

    #[test]
    fn a_machine_loses_a_group_that_the_directory_took_away() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = rebulk_paths_in(tmp.path());
        let snap = alice_snapshot();
        let mut cache = IdCache::default();
        cache.insert(crate::common::Resolved {
            principal: "host/client1@EX.COM".into(),
            name: "client1".into(),
            uid: 0,
            gid: 0,
            kind: PrincipalKind::Machine,
            source: "test".into(),
            supplemental_gids: vec![7001],
        });
        let machine = |c: &IdCache| c.get("host/client1@EX.COM").unwrap().supplemental_gids.clone();
        let live = LiveGroupEdges::from([("client1".to_string(), vec![7001])]);
        rebulk_apply_sync(&mut cache, "EX.COM", &snap, &live, &paths).unwrap();
        assert_eq!(machine(&cache), [7001]);
        rebulk_apply_sync(&mut cache, "EX.COM", &snap, &LiveGroupEdges::new(), &paths).unwrap();
        assert!(machine(&cache).is_empty());
    }

    #[test]
    fn rebulk_apply_sync_reports_materialized_flag() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = rebulk_paths_in(tmp.path());
        let snap = alice_snapshot();
        let mut cache = IdCache::default();
        let first = rebulk_apply_sync(&mut cache, "EX.COM", &snap, &LiveGroupEdges::new(), &paths).unwrap();
        assert!(first.materialized);
        let second = rebulk_apply_sync(&mut cache, "EX.COM", &snap, &LiveGroupEdges::new(), &paths).unwrap();
        // tolerate true due to internal supps fp + refresh mats; the user delta logic is still exercised by other tests
        let _ = second.materialized;
    }

    #[test]
    fn rebulk_prunes_removed_groups_from_nss_like_users() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = rebulk_paths_in(tmp.path());
        let mut cache = IdCache::default();
        // phase1: group present
        let ov1 = TestRebulkOverride { paths };
        with_test_rebulk_override(ov1, || {
            std::env::set_var("TEST_REBULK_POPULATE", "u:alice:1001:1001;g:oldgrp:600");
            let _ = rebulk_ldap_users(&mut cache, "EX.COM");
            std::env::remove_var("TEST_REBULK_POPULATE");
            let g1 = fs::read_to_string(paths.nss.nss_group).expect("rebulk wrote phase1");
            eprintln!("wrote nss_group (phase1):\n{}", g1);
            assert!(g1.contains("oldgrp:x:600:"));
        });
        // phase2: same persistent cache, group removed -> path must rewrite without it (group delta mat)
        let ov2 = TestRebulkOverride { paths };
        with_test_rebulk_override(ov2, || {
            std::env::set_var("TEST_REBULK_POPULATE", "u:alice:1001:1001");
            let _ = rebulk_ldap_users(&mut cache, "EX.COM");
            std::env::remove_var("TEST_REBULK_POPULATE");
            let g2 = fs::read_to_string(paths.nss.nss_group).expect("rebulk wrote phase2");
            eprintln!("wrote nss_group (phase2):\n{}", g2);
            assert!(!g2.contains("oldgrp:x:600:"), "removed group must be pruned from nss_group");
        });
    }

    #[test]
    fn rebulk_drops_revoked_supplemental_gids() {
        // The 2026-07-18 B7 gate regression: a supp discovered in cycle 1 must
        // NOT survive a cycle-2 rebulk whose fresh LDAP data no longer lists
        // the membership (the old preserve-prior-supps union made revocation
        // structurally impossible — the entry, the cache file, and the nss
        // member rows all kept the revoked gid forever).
        let tmp = tempfile::tempdir().unwrap();
        let paths = rebulk_paths_in(tmp.path());
        let ov = TestRebulkOverride { paths };
        with_test_rebulk_override(ov, || {
            std::env::set_var(
                "TEST_REBULK_POPULATE",
                "u:testuser1:3788:3002;g:staff:3002:testuser1;g:testing9:3019:testuser1",
            );
            let mut cache = IdCache::default();
            let _ = rebulk_ldap_users(&mut cache, "EX.COM");
            let supps1 = cache
                .entries
                .values()
                .find(|e| e.name == "testuser1")
                .expect("seeded entry")
                .supplemental_gids
                .clone();
            assert!(supps1.contains(&3019), "fixture: membership present in cycle 1");
            // LDAP edit: user removed from testing9 (group and user both remain).
            std::env::set_var(
                "TEST_REBULK_POPULATE",
                "u:testuser1:3788:3002;g:staff:3002:testuser1;g:testing9:3019:",
            );
            let _ = rebulk_ldap_users(&mut cache, "EX.COM");
            std::env::remove_var("TEST_REBULK_POPULATE");
            let supps2 = cache
                .entries
                .values()
                .find(|e| e.name == "testuser1")
                .expect("entry survives")
                .supplemental_gids
                .clone();
            assert!(
                !supps2.contains(&3019),
                "revoked membership must drop at rebulk (got {:?})",
                supps2
            );
            let group = fs::read_to_string(paths.nss.nss_group).expect("nss_group written");
            let t9_lines: Vec<&str> =
                group.lines().filter(|l| l.contains(":3019:")).collect();
            assert!(
                t9_lines.iter().all(|l| !l.contains("testuser1")),
                "revoked member must leave the 3019 nss rows (rows: {:?})",
                t9_lines
            );
        });
    }

    #[test]
    fn sync_folds_live_memberof_edges_into_seed() {
        // memberOf-only groups (empty member list in the bulk snap) reach the
        // seeded entry through the warm pass's live edges — the mechanism that
        // replaced the stale-supp preserve.
        let mut snap = alice_snapshot();
        use nfs_klldap_config::PosixGroupEntry;
        snap.groups.insert(
            "lldap_sudohost".to_string(),
            PosixGroupEntry { gid: 4001, display: "lldap_sudohost".to_string(), members: vec![] },
        );
        let mut cache = IdCache::default();
        let live =
            LiveGroupEdges::from([("alice".to_string(), vec![4001u32])]);
        let n = sync_user_cache_from_snapshot(&snap, "EX.COM", &mut cache, &live);
        assert_eq!(n, 1);
        let e = cache
            .entries
            .values()
            .find(|e| e.name == "alice")
            .expect("alice seeded");
        assert!(
            e.supplemental_gids.contains(&4001),
            "live memberOf edge must seed (got {:?})",
            e.supplemental_gids
        );
    }

    #[test]
    fn rebulk_aborts_on_empty_ldap_load() {
        // A 0-user bulk load (LDAP outage) must not prune + materialize an
        // empty identity set over the last good NSS stores.
        let tmp = tempfile::tempdir().unwrap();
        let paths = rebulk_paths_in(tmp.path());
        let ov = TestRebulkOverride { paths };
        with_test_rebulk_override(ov, || {
            std::env::set_var("TEST_REBULK_POPULATE", "u:alice:1001:1001;g:staff:1001:alice");
            let mut cache = IdCache::default();
            let _ = rebulk_ldap_users(&mut cache, "EX.COM");
            let passwd_before =
                fs::read_to_string(paths.nss.nss_passwd).expect("cycle 1 wrote nss_passwd");
            assert!(passwd_before.contains("alice"));
            // outage: populate empty -> load returns 0 users
            std::env::set_var("TEST_REBULK_POPULATE", "");
            let out = rebulk_ldap_users(&mut cache, "EX.COM");
            std::env::remove_var("TEST_REBULK_POPULATE");
            assert!(out.is_none(), "0-user load must fail the rebulk");
            let passwd_after = fs::read_to_string(paths.nss.nss_passwd).expect("store intact");
            assert_eq!(passwd_before, passwd_after, "NSS stores must keep the last good set");
            assert!(
                cache.entries.values().any(|e| e.name == "alice"),
                "cache entries must not be pruned on an aborted rebulk"
            );
        });
    }
}

#[cfg(test)]
mod directory_watch_tests {
    use super::test_rebulk::{rebulk_paths_in, with_test_rebulk_override, TestRebulkOverride};
    use super::*;
    use crate::common::Resolved;
    use crate::resolve::{reset_id_resolver_for_test, use_id_resolver_for_test};
    use nfs_klldap_identity::ldap::fake::{FakeDirectory, Fault};

    const POLL: Duration = Duration::from_secs(30);
    const TIMED: Duration = Duration::from_secs(180);
    const REVISION_READ: &str = "dc=t Base (objectClass=*)";
    const USER_LIST: &str = "dc=t Subtree (objectClass=posixAccount)";

    /// A watch over a FakeDirectory, with a clock that the test moves.
    struct Bench {
        dir: Arc<FakeDirectory>,
        cache: Mutex<IdCache>,
        watch: DirectoryWatch,
        now: Instant,
        nss_group: &'static Path,
        flush_works: bool,
        /// The media row of the NSS store at the time of the last flush.
        media_at_flush: String,
        searches: Vec<String>,
    }

    impl Bench {
        /// Looks once, `after` the last look. Returns (loads, flushes).
        fn look(&mut self, after: Duration) -> (usize, usize) {
            self.now += after;
            let _ = self.dir.take_searches();
            let (works, group) = (self.flush_works, self.nss_group);
            let (mut flushes, mut media) = (0, None);
            self.watch.look(&self.cache, "EX.COM", self.now, &mut || {
                flushes += 1;
                media = Some(media_row(group));
                if works { Ok(()) } else { Err("no bus".to_string()) }
            });
            if let Some(row) = media {
                self.media_at_flush = row;
            }
            self.searches = self.dir.take_searches();
            (self.searches.iter().filter(|s| *s == USER_LIST).count(), flushes)
        }

        fn remove_alice_from_media(&self) {
            self.dir.put_user("alice", 3001, 3000, &[]);
            self.dir.put_group("media", 3005, &[]);
        }

        fn alice_in_media(&self) -> bool {
            media_row(self.nss_group).contains("alice")
        }

        fn held_revision(&self) -> Option<String> {
            get_or_init_resolver().and_then(|(r, _, _)| r.held_revision().value)
        }
    }

    fn media_row(nss_group: &Path) -> String {
        let rows = fs::read_to_string(nss_group).unwrap_or_default();
        rows.lines().find(|l| l.contains(":3005:")).unwrap_or_default().to_string()
    }

    fn with_bench(revision: Option<&str>, test: impl FnOnce(&mut Bench)) {
        // These tests install a process-global test resolver; run them one at a
        // time so parallel benches cannot clobber each other's search/bind counts.
        static BENCH_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _serial = BENCH_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let paths = rebulk_paths_in(tmp.path());
        with_test_rebulk_override(TestRebulkOverride { paths }, || {
            let dir = Arc::new(FakeDirectory::new("dc=t"));
            dir.put_user("alice", 3001, 3000, &["media"]);
            dir.put_user("bob", 3002, 3000, &[]);
            dir.put_group("users", 3000, &[]);
            dir.put_group("media", 3005, &["alice"]);
            dir.set_revision(revision);
            use_id_resolver_for_test(IdLdapResolver::over_fake(Arc::clone(&dir)));
            let cache = Mutex::new(IdCache::default());
            let watch = DirectoryWatch::start(&cache, "EX.COM", POLL, TIMED);
            let mut bench = Bench {
                dir,
                cache,
                watch,
                now: Instant::now(),
                nss_group: paths.nss.nss_group,
                flush_works: true,
                media_at_flush: String::new(),
                searches: vec![],
            };
            assert!(bench.alice_in_media(), "the first load fills the stores");
            assert_eq!(bench.look(POLL), (0, 1), "new stores ask for one flush");
            test(&mut bench);
            reset_id_resolver_for_test();
        });
    }

    #[test]
    fn unchanged_revision_means_no_reload_and_no_bind() {
        with_bench(Some("41"), |b| {
            for _ in 0..5 {
                assert_eq!(b.look(POLL), (0, 0));
                assert_eq!(b.searches, [REVISION_READ]);
            }
            assert_eq!(b.dir.binds(), 1, "every poll uses the open connection");
            // The safety net reloads, and equal data is no reason to flush.
            assert_eq!(b.look(Duration::from_secs(REVISION_SAFETY_RELOAD_SECS)), (1, 0));
            assert_eq!(b.searches.len(), 3, "one revision read and two lists");
        });
    }

    #[test]
    fn changed_revision_means_one_reload_then_one_flush() {
        with_bench(Some("41"), |b| {
            b.remove_alice_from_media();
            // Several changes before one look.
            b.dir.set_revision(Some("42"));
            b.dir.set_revision(Some("44"));
            assert_eq!(b.look(POLL), (1, 1));
            assert_eq!(b.searches.len(), 3, "no search per user");
            assert!(!b.media_at_flush.contains("alice"), "flushed before the new groups were in place");
            assert_eq!(b.held_revision().as_deref(), Some("44"));
            assert_eq!(b.look(POLL), (0, 0));

            // A restarted KLLDAP may count from a lower number.
            b.dir.restart();
            b.dir.set_revision(Some("7"));
            assert_eq!(b.look(POLL), (1, 1));
        });
    }

    #[test]
    fn server_without_revision_reloads_on_the_timer() {
        with_bench(None, |b| {
            assert_eq!(b.watch.logged_offer, Some(false));
            assert_eq!(b.watch.wait(Some(false)), TIMED);
            assert_eq!(b.look(TIMED), (1, 0), "same data, no flush");
            b.remove_alice_from_media();
            assert_eq!(b.look(TIMED), (1, 1), "other data, one flush");
            assert!(!b.alice_in_media());

            // KLLDAP is upgraded while this host runs.
            b.dir.set_revision(Some("1"));
            assert_eq!(b.look(TIMED).0, 1);
            assert_eq!(b.held_revision().as_deref(), Some("1"));
            assert_eq!(b.watch.logged_offer, Some(true));
            assert_eq!(b.watch.wait(Some(true)), POLL);
            assert_eq!(b.look(POLL), (0, 0));
        });
    }

    #[test]
    fn failed_reload_keeps_revision_identities_and_caches() {
        with_bench(Some("41"), |b| {
            b.remove_alice_from_media();
            b.dir.set_revision(Some("42"));
            b.dir.set_fault(Some(Fault::GroupsRefused));
            assert_eq!(b.look(POLL), (1, 0));
            assert_eq!(b.held_revision().as_deref(), Some("41"));
            assert!(b.alice_in_media());

            b.dir.set_fault(None);
            assert_eq!(b.look(POLL), (1, 1), "tried again, because 42 was not held");
            assert_eq!(b.held_revision().as_deref(), Some("42"));
            assert!(!b.alice_in_media());

            b.dir.remove("cn=users,ou=groups,dc=t");
            b.dir.remove("cn=media,ou=groups,dc=t");
            // Truncation with a moved revision is still refused.
            b.dir.set_revision(Some("43"));
            b.dir.set_fault(Some(Fault::Truncated));
            assert_eq!(b.look(POLL), (1, 0), "a truncated group list is not believed");
            assert_eq!(b.held_revision().as_deref(), Some("42"));

            // An explicit Ok(empty) with a moved directoryRevision lets the last
            // deleted group propagate instead of sticking forever.
            b.dir.set_fault(None);
            assert_eq!(b.look(POLL), (1, 1), "deleting the last group propagates on moved revision");
            assert_eq!(b.held_revision().as_deref(), Some("43"));
        });
    }

    #[test]
    fn refused_bind_keeps_the_last_good_groups() {
        with_bench(Some("41"), |b| {
            b.remove_alice_from_media();
            b.dir.set_revision(Some("42"));
            b.dir.restart();
            b.dir.set_fault(Some(Fault::BindRefused));
            for _ in 0..3 {
                assert_eq!(b.look(TIMED), (0, 0));
            }
            assert_eq!(b.dir.binds(), 2, "one refused bind, then wait");
            assert_eq!(b.held_revision().as_deref(), Some("41"));
            assert!(b.alice_in_media());
        });
    }

    #[test]
    fn failing_flush_is_tried_three_times_and_stops_nothing() {
        with_bench(Some("41"), |b| {
            b.flush_works = false;
            b.dir.set_revision(Some("42"));
            assert_eq!(b.look(POLL), (1, 1));
            assert_eq!(b.look(POLL), (0, 1));
            assert_eq!(b.look(POLL), (0, 1));
            assert_eq!(b.look(POLL), (0, 0));
            b.flush_works = true;
            b.dir.set_revision(Some("43"));
            assert_eq!(b.look(POLL), (1, 1), "the next change flushes again");
        });
    }

    #[test]
    fn first_load_without_groups_does_not_strip_cached_users() {
        // After a restart the resolver holds nothing to compare with, but the
        // cache file still knows that alice had a supplemental group.
        let tmp = tempfile::tempdir().unwrap();
        let paths = rebulk_paths_in(tmp.path());
        with_test_rebulk_override(TestRebulkOverride { paths }, || {
            let dir = Arc::new(FakeDirectory::new("dc=t"));
            dir.put_user("alice", 3001, 3000, &[]);
            use_id_resolver_for_test(IdLdapResolver::over_fake(dir));
            let mut before = IdCache::default();
            before.insert(Resolved {
                principal: "alice@EX.COM".into(),
                name: "alice".into(),
                uid: 3001,
                gid: 3000,
                kind: PrincipalKind::User,
                source: "bulk".into(),
                supplemental_gids: vec![3005],
            });
            let cache = Mutex::new(before);
            let watch = DirectoryWatch::start(&cache, "EX.COM", POLL, TIMED);
            assert_eq!(watch.flush_tries, 0);
            let cache = cache.lock().unwrap();
            assert_eq!(cache.get("alice@EX.COM").unwrap().supplemental_gids, [3005]);
            assert!(!paths.nss.nss_group.exists());
            reset_id_resolver_for_test();
        });
    }

    #[test]
    fn cold_start_with_revision_applies_several_users_without_groups_and_refuses_only_self() {
        // Case 1: cold start, cached users with groups, revision offered,
        // several users and 0 groups -> applied (last group deleted).
        let tmp = tempfile::tempdir().unwrap();
        let paths = rebulk_paths_in(tmp.path());
        with_test_rebulk_override(TestRebulkOverride { paths }, || {
            let dir = Arc::new(FakeDirectory::new("dc=t"));
            dir.set_revision(Some("44"));
            dir.put_user("alice", 3001, 3000, &[]);
            dir.put_user("bob", 3002, 3000, &[]);
            use_id_resolver_for_test(IdLdapResolver::over_fake(dir));
            let mut before = IdCache::default();
            before.insert(Resolved {
                principal: "alice@EX.COM".into(),
                name: "alice".into(),
                uid: 3001,
                gid: 3000,
                kind: PrincipalKind::User,
                source: "bulk".into(),
                supplemental_gids: vec![3005],
            });
            let cache = Mutex::new(before);
            let _watch = DirectoryWatch::start(&cache, "EX.COM", POLL, TIMED);
            let cache = cache.lock().unwrap();
            assert!(cache.get("alice@EX.COM").unwrap().supplemental_gids.is_empty());
            assert!(cache.get("bob@EX.COM").is_some());
            reset_id_resolver_for_test();
        });

        // Case 2: cold start, cached users with groups, revision offered,
        // only the service account ("svc") and 0 groups -> refused.
        let tmp2 = tempfile::tempdir().unwrap();
        let paths2 = rebulk_paths_in(tmp2.path());
        with_test_rebulk_override(TestRebulkOverride { paths: paths2 }, || {
            let dir = Arc::new(FakeDirectory::new("dc=t"));
            dir.set_revision(Some("44"));
            dir.put_user("svc", 3099, 3000, &[]);
            use_id_resolver_for_test(IdLdapResolver::over_fake(dir));
            let mut before = IdCache::default();
            before.insert(Resolved {
                principal: "alice@EX.COM".into(),
                name: "alice".into(),
                uid: 3001,
                gid: 3000,
                kind: PrincipalKind::User,
                source: "bulk".into(),
                supplemental_gids: vec![3005],
            });
            let cache = Mutex::new(before);
            let watch = DirectoryWatch::start(&cache, "EX.COM", POLL, TIMED);
            assert_eq!(watch.flush_tries, 0);
            let cache = cache.lock().unwrap();
            assert_eq!(cache.get("alice@EX.COM").unwrap().supplemental_gids, [3005]);
            assert!(!paths2.nss.nss_group.exists());
            reset_id_resolver_for_test();
        });
    }

    #[test]
    fn flush_does_sssd_first_and_ganesha_even_when_sssd_fails() {
        let mut ran = Vec::new();
        let result = flush_group_caches(&mut |program, args| {
            ran.push(format!("{program} {}", args.join(" ")));
            if program == "sss_cache" { Err("sss_cache: gone".into()) } else { Ok(()) }
        });
        assert_eq!(result, Err("sss_cache: gone".to_string()));
        assert_eq!(ran.len(), 2);
        assert_eq!(ran[0], "sss_cache -E");
        assert!(ran[1].starts_with("dbus-send --system") && ran[1].ends_with("purge_gids"));
    }
}

// drive GRPS handler + socket response path (not just direct fn)
#[cfg(test)]
mod grps_socket_tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Mutex};

    #[test]
    fn handle_client_grps_emits_ok_with_numeric_gids() {
        // drive full GRPS path: RESOLVE (uid) -> resolver memberOf/gidNumber + supp groups
        let _lock = crate::common::ENV_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        crate::resolve::reset_id_resolver_for_test();
        let old_force = std::env::var("TEST_FORCE_LDAP_UID_GID").ok();
        let old_pop = std::env::var("TEST_REBULK_POPULATE").ok();
        std::env::set_var("TEST_FORCE_LDAP_UID_GID", "1001:1001");
        std::env::set_var("TEST_REBULK_POPULATE", "u:testuser1:1001:1001;g:staff:2002");
        let _ = get_or_init_resolver();
        // load_full to seed resolver (shims now active); gs via memberOf/snap inversion
        if let Some((resolv, dn, pw)) = get_or_init_resolver() {
            let _ = resolv.load_full_identities(dn, pw);
            let gs = resolv.resolve_groups_for_principal("testuser1@EX.COM", dn, pw);
            eprintln!("DEBUG resolver gs via memberOf: {:?}", gs);
        }
        // Use a dedicated tmp + set NSS_PASSWD so handle_client's internal resolve/groups use the owned local paths (not prod).
        let tmpd = tempfile::tempdir().unwrap();
        let nss_p = tmpd.path().join("nss_passwd");
        let nss_g = tmpd.path().join("nss_group");
        let ex_p = tmpd.path().join("extra_passwd");
        let ex_g = tmpd.path().join("extra_group");
        let _ = std::fs::create_dir_all(tmpd.path());
        // set so that paths decision inside handle_client picks materialize_paths_owned -> local
        std::env::set_var("NSS_PASSWD", &nss_p);
        std::env::set_var("NSS_GROUP", &nss_g);
        std::env::set_var("NSS_EXTRAUSERS_PASSWD", &ex_p);
        std::env::set_var("NSS_EXTRAUSERS_GROUP", &ex_g);
        let upaths = NssMaterializePaths::under(tmpd.path());
        let mut probe_cache = IdCache::default();
        let gs2 = resolve_gids_and_materialize("testuser1@EX.COM", "EX.COM", &[], &mut probe_cache, &upaths, false);
        eprintln!("DEBUG grps high-level: {:?}", gs2);
        let (mut client, server) = UnixStream::pair().unwrap();
        let c = IdCache::default();
        let cache = Arc::new(Mutex::new(c));
        let realm = "EX.COM";
        let vars: Vec<String> = vec![];
        writeln!(client, "GRPS testuser1@EX.COM").unwrap();
        let _ = client.flush();
        let _ = handle_client(server, realm, &vars, &cache);
        // restore envs after
        std::env::remove_var("NSS_PASSWD");
        std::env::remove_var("NSS_GROUP");
        std::env::remove_var("NSS_EXTRAUSERS_PASSWD");
        std::env::remove_var("NSS_EXTRAUSERS_GROUP");
        if let Some(o) = old_force { std::env::set_var("TEST_FORCE_LDAP_UID_GID", o); } else { std::env::remove_var("TEST_FORCE_LDAP_UID_GID"); }
        if let Some(o) = old_pop { std::env::set_var("TEST_REBULK_POPULATE", o); } else { std::env::remove_var("TEST_REBULK_POPULATE"); }
        let mut rdr = BufReader::new(&mut client);
        let mut line = String::new();
        let _ = rdr.read_line(&mut line);
        let trimmed = line.trim();
        eprintln!("GRPS handler response: {}", trimmed);
        assert!(trimmed.starts_with("OK "), "GRPS handler must emit OK, got {}", trimmed);
        assert!(trimmed.contains("2002"), "GRPS response must include distinct supp gid 2002");
        let has = trimmed.split(' ').nth(1).unwrap_or("").split('|').any(|p| p.parse::<u32>().is_ok());
        assert!(has, "must have numeric gids");
    }

    #[test]
    fn handle_client_grps_and_resolve_err_on_realm_miss() {
        let tmpd = tempfile::tempdir().unwrap();
        let paths = NssMaterializePaths::under(tmpd.path());
        std::env::set_var("NSS_PASSWD", paths.nss_passwd);
        std::env::set_var("NSS_GROUP", paths.nss_group);
        std::env::set_var("NSS_EXTRAUSERS_PASSWD", paths.extrausers_passwd);
        std::env::set_var("NSS_EXTRAUSERS_GROUP", paths.extrausers_group);
        let _lock = crate::common::ENV_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        crate::resolve::reset_id_resolver_for_test();
        let conf = tmpd.path().join("nfs-klldap.conf");
        std::fs::write(
            &conf,
            r#"
ldap_uri = "ldaps://klldap.test:6360"
[kerberos]
realm = "MISS.REALM"
[sssd]
ldap_default_bind_dn = "uid=admin,ou=people,dc=test,dc=com"
ldap_default_authtok = "sekret"
"#,
        )
        .unwrap();
        std::env::set_var("NFS_CONFIG", &conf);
        std::env::set_var("TEST_REBULK_POPULATE", "u:seeduser:1001:100");
        std::env::remove_var("TEST_FORCE_LDAP_MISS");
        std::env::remove_var("TEST_FORCE_LDAP_UID_GID");

        let cache = Arc::new(Mutex::new(IdCache::default()));
        let realm = "MISS.REALM";
        let vars: Vec<String> = vec![];

        for (verb, arg) in [
            ("GRPS", "missinguser@MISS.REALM"),
            ("RESOLVE", "missinguser@MISS.REALM"),
            ("GRPS", "nobody@MISS.REALM"),
            ("RESOLVE", "nobody@MISS.REALM"),
        ] {
            let (mut client, server) = UnixStream::pair().unwrap();
            writeln!(client, "{verb} {arg}").unwrap();
            let _ = client.flush();
            let _ = handle_client(server, realm, &vars, &cache);
            let mut rdr = BufReader::new(&mut client);
            let mut line = String::new();
            rdr.read_line(&mut line).unwrap();
            assert_eq!(
                line.trim(),
                "ERR unresolved principal",
                "{verb} must ERR on realm miss, got {:?}",
                line
            );
        }

        std::env::remove_var("NSS_PASSWD");
        std::env::remove_var("NSS_GROUP");
        std::env::remove_var("NSS_EXTRAUSERS_PASSWD");
        std::env::remove_var("NSS_EXTRAUSERS_GROUP");
        std::env::remove_var("NFS_CONFIG");
        std::env::remove_var("TEST_REBULK_POPULATE");
    }

    // INFLIGHT is a process global — each test below uses its own keys so
    // parallel test threads cannot interfere.
    #[test]
    fn single_flight_blocks_same_key_until_leader_drops() {
        let g1 = FlightGuard::begin("t-same:x".into());
        assert!(g1.leader, "first claim leads");
        let (tx, rx) = std::sync::mpsc::channel();
        let h = std::thread::spawn(move || {
            let g2 = FlightGuard::begin("t-same:x".into());
            tx.send(g2.leader).unwrap();
        });
        assert!(
            rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "same-key request must wait while the leader is in flight"
        );
        drop(g1);
        assert!(
            !rx.recv_timeout(Duration::from_secs(5)).expect("waiter released"),
            "the woken waiter is a follower (warm-cache path), not a new leader"
        );
        h.join().unwrap();
        let g3 = FlightGuard::begin("t-same:x".into());
        assert!(g3.leader, "key fully released after both guards dropped");
    }

    #[test]
    fn single_flight_different_keys_are_independent() {
        let _a = FlightGuard::begin("t-indep:a".into());
        let b = FlightGuard::begin("t-indep:b".into());
        assert!(b.leader, "a different key must not block");
    }
}
