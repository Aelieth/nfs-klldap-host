//! Axum router + AppState; handlers in auth/permission_tree/settings/setup.

use axum::{
    body::Body,
    extract::State,
    http::{
        header::{CACHE_CONTROL, CONTENT_TYPE},
        HeaderMap, Request, Response, StatusCode,
    },
    middleware::{self, Next},
    response::{IntoResponse, Redirect},
    routing::{get, post},
    Router,
};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::sync::Mutex as StdMutex;
use tokio::sync::Mutex;
use tower_http::normalize_path::NormalizePathLayer;

use crate::{auth::AuthManager, config::Config, fs::FsManager};

pub mod acl_capability;
pub(crate) mod acl_status;
pub mod acl_watch;
mod auth;
mod group_share;
pub(crate) mod certificate;
pub(crate) mod keytab;
mod manifest;
mod origin;
mod permission_tree;
pub(crate) mod share_list;
mod settings_form;
mod settings;
pub mod setup;

// Pub(crate) re-exports for router assembly and in-module integration tests.
pub(crate) use auth::{
    check_localhost_password, current_session_token, end_first_run, enter_setup_token,
    has_setup_proof, login, login_page, logout, open_setup_link, require_auth, setup_password,
    setup_token_page, setup_token_refused, store_localhost_password,
};
pub(crate) use permission_tree::{
    acl_apply, apply_permissions, apply_progress, cancel_apply, dir_perms, index,
    search_groups, search_users, tree_fragment,
};
pub(crate) use settings::{
    clear_ldap_cache, lldap_status, reload_nfs_client, restart_status, settings_change_password,
    settings_page, settings_refresh_identity, settings_reprobe_filesystems, settings_save_raw,
    settings_save_structured, settings_save_shares, settings_test_bind, settings_test_ldap,
    share_card_blank, system_restart, webui_display_urls,
};

/// Which supervisor recycle a caller wants: the graceful shares/export apply
/// (SIGHUP: Ganesha export reread + WebUI in-process reload) or the forced
/// full recycle behind "Restart and apply" (SIGUSR1: every service restarts,
/// applying staged identity and main-conf/WebUI settings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecycleKind {
    SharesApply,
    FullRestart,
}

/// Shared state for all handlers.
///
/// Lock order when `config` and `fs` are BOTH held: config first, fs second
/// (acl_apply_gate is the canonical nesting). Hot read paths should instead
/// snapshot (`FsManager` is Clone; acl_watch clones the share list) and drop
/// the guard before subprocess or I/O work — never hold either lock across a
/// getfacl/probe.
#[derive(Clone)]
pub struct AppState {
    pub fs: Arc<RwLock<FsManager>>,
    pub lldap: Arc<tokio::sync::RwLock<Arc<crate::ldap::LdapClient>>>,
    pub config: Arc<RwLock<Config>>,
    pub auth: Arc<AuthManager>,
    pub config_path: PathBuf,
    pub keytab_hostname: String,
    pub keytab_realm: String,
    /// Shows a display-only keytab mismatch banner when the invariant fails.
    pub keytab_alert: Arc<StdMutex<Option<String>>>,
    /// Tracks in-flight apply state for /apply-progress and cancel_apply.
    pub apply_progress: Arc<Mutex<Option<Arc<crate::fs::ApplyProgress>>>>,
    /// Holds the recycle kind in flight to dedupe supervisor signals; a
    /// pending SharesApply can be upgraded to FullRestart (never the reverse).
    pub restart_requested: Arc<Mutex<Option<RecycleKind>>>,
    /// Rises with each accepted request, so that a superseded one stands down.
    pub restart_generation: Arc<std::sync::atomic::AtomicU64>,
    /// Returns true when the WebUI terminates TLS internally.
    pub direct_tls: bool,
    /// WebUI bind address:port as launched (NFS_KLLDAP_WEBUI_BIND).
    pub webui_bind: String,
    /// Best-effort primary local IP resolved once at startup (kernel route
    /// choice, no packet sent); None on routeless hosts. Overview webui row.
    pub webui_ip: Option<std::net::IpAddr>,
    /// Whether the setup page is still needed.
    pub setup: Arc<setup::SetupState>,
    /// The token in the setup link and the cookies it was exchanged for.
    pub setup_access: Arc<crate::setup_access::SetupAccess>,
    /// Slows down repeated wrong passwords and setup links.
    pub tries: Arc<crate::throttle::Throttle>,
    /// Enables HOST_NFS mode where the sidecar writes Ganesha fragments.
    pub host_nfs_mode: bool,
    /// Points at a mountinfo fixture that drives fs_warning badges in tests.
    pub fs_probe_mountinfo_path: Option<PathBuf>,
    /// Per-mount ACL write-probe verdict cache, shared by every UI surface.
    pub acl_caps: Arc<acl_capability::AclCapabilityCache>,
    /// Persistent banner set by the ACL re-probe loop when an explicit-ACL
    /// share lands on a filesystem that can no longer store ACLs.
    pub acl_alert: Arc<StdMutex<Option<String>>>,
    /// Notice shown when custom WebUI TLS files could not be loaded and the
    /// server fell back to its managed self-signed certificate.
    pub webui_cert_alert: Arc<StdMutex<Option<String>>>,
    /// Serializes read-modify-write saves to `nfs-klldap.conf` across handlers.
    pub config_write_lock: Arc<Mutex<()>>,
    /// Asks for a KLLDAP check-in and holds its status line.
    pub check_in: crate::check_in::CheckIn,
}

impl AppState {
    /// False on a standalone server, where no directory is contacted.
    pub(crate) fn directory_in_use(&self) -> bool {
        !self.config.read().unwrap_or_else(|p| p.into_inner()).standalone
    }

    /// Returns true for direct TLS or X-Forwarded-Proto https (cookie Secure).
    pub fn is_https(&self, headers: &HeaderMap) -> bool {
        self.direct_tls
            || headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|s| s.eq_ignore_ascii_case("https"))
    }

    /// Snapshot of keytab display fields for settings/permission templates.
    pub fn keytab_display(&self) -> KeytabDisplayContext {
        KeytabDisplayContext {
            hostname: self.keytab_hostname.clone(),
            realm: self.keytab_realm.clone(),
            alert: self.keytab_alert.lock().unwrap().clone(),
        }
    }

    /// Re-read nfs-klldap.conf during first-run setup, where the chosen mode
    /// (`standalone`, `navahi_discovery`) takes effect immediately before the
    /// initial service bring-up.
    pub fn reload_config_after_setup(&self) -> Result<(), String> {
        let cfg = crate::config::load_config_from(&self.config_path)?;
        let fs = FsManager::new(cfg.clone());
        *self
            .config
            .write()
            .map_err(|e| format!("config lock poisoned: {e}"))? = cfg;
        *self
            .fs
            .write()
            .map_err(|e| format!("fs lock poisoned: {e}"))? = fs;
        self.acl_caps.invalidate_all();
        self.check_in.poke();
        Ok(())
    }

    /// Re-read nfs-klldap.conf and rebuild the in-memory FsManager (share paths / allow-list).
    /// Scope: config snapshot, FsManager, and ACL verdict cache only — the
    /// AuthManager admin group, LDAP client, keytab banner, and TLS/bind are
    /// process-start facts that only the forced full restart refreshes.
    pub fn reload_config_and_fs(&self) -> Result<(), String> {
        let mut cfg = crate::config::load_config_from(&self.config_path)?;
        // Restart-gated flags keep their process-start values until a full
        // restart so SIGHUP never flips directory_in_use() or navahi live.
        {
            let live = self
                .config
                .read()
                .map_err(|e| format!("config lock poisoned: {e}"))?;
            cfg.standalone = live.standalone;
            cfg.navahi_discovery = live.navahi_discovery;
        }
        let fs = FsManager::new(cfg.clone());
        *self
            .config
            .write()
            .map_err(|e| format!("config lock poisoned: {e}"))? = cfg;
        *self
            .fs
            .write()
            .map_err(|e| format!("fs lock poisoned: {e}"))? = fs;
        // Share paths may now sit on different mounts; drop stale verdicts.
        self.acl_caps.invalidate_all();
        self.check_in.poke();
        Ok(())
    }

    /// Narrow hot-apply for the KLLDAP web address (N6). After a Settings save
    /// writes the config file, copy ONLY `klldap_web_url` from disk into the
    /// in-memory config, so the check-in loop (which re-reads this config each
    /// tick) and the Settings status panel pick up a corrected address without
    /// a "Restart and apply". This deliberately does not call
    /// `reload_config_and_fs`: every other setting — bind credentials,
    /// identity, TLS — stays staged exactly as before. It runs on every
    /// successful save, so a later correction of a typo, or a clear back to
    /// blank, applies the same way.
    ///
    /// The in-container supervisor only reloads the WebUI when the exports or
    /// shares fingerprint moves (see `plan_from_changes`); the web address
    /// moves neither, so without this the address stays staged until a full
    /// "Restart and apply" even in the full container, not only a bare WebUI.
    ///
    /// Returns whether the value changed, so a save handler can tell the admin
    /// the web address applied now only when it actually did.
    pub fn hot_apply_klldap_web_url(&self) -> bool {
        let Ok(disk) = crate::config::load_config_from(&self.config_path) else {
            return false;
        };
        let changed = {
            let mut live = self.config.write().unwrap_or_else(|p| p.into_inner());
            // Only hot-apply when the directory address and service account on
            // disk match the running ones (prevents a raw-TOML save that swaps
            // accounts or ldap_uri from sending the running password elsewhere).
            let same_directory = live.ldap_uri.trim() == disk.ldap_uri.trim()
                && crate::config::ldap_service_creds(&live)
                    == crate::config::ldap_service_creds(&disk);
            if !same_directory {
                return false;
            }
            let changed = live.klldap_web_url != disk.klldap_web_url;
            live.klldap_web_url = disk.klldap_web_url;
            changed
        };
        if changed {
            // The standing status complained about the address that just
            // changed; drop it so the panel stops nagging about an address the
            // admin has fixed. The loop re-evaluates right away.
            self.check_in.clear_status();
        }
        changed
    }
}

/// Keytab hostname/realm/alert bundle passed into settings templates.
#[derive(Clone, Debug)]
pub struct KeytabDisplayContext {
    pub hostname: String,
    pub realm: String,
    pub alert: Option<String>,
}

/// Serves the vendored htmx build so the UI needs no CDN/internet access.
async fn htmx_js() -> impl IntoResponse {
    (
        [
            (CONTENT_TYPE, "application/javascript"),
            (CACHE_CONTROL, "public, max-age=31536000, immutable"),
        ],
        include_str!("../../assets/htmx-1.9.12.min.js"),
    )
}

/// Serves the Share Permissions app script (compiled in like the templates).
/// Unversioned filename, so no immutable caching — a redeploy must always win.
async fn permissions_js() -> impl IntoResponse {
    (
        [
            (CONTENT_TYPE, "application/javascript"),
            (CACHE_CONTROL, "no-cache"),
        ],
        include_str!("../../assets/permissions.js"),
    )
}

/// Serves the shared stylesheet (compiled in like the templates).
/// Unversioned filename with a short public cache: repeat page loads skip
/// the ~25KB payload while a redeploy wins within the hour. When a deploy
/// pairs HTML structure changes with CSS, bump the `?v=` query on the
/// base.html link instead — the route matches the path only.
async fn style_css() -> impl IntoResponse {
    (
        [
            (CONTENT_TYPE, "text/css"),
            (CACHE_CONTROL, "public, max-age=3600"),
        ],
        include_str!("../../assets/style.css"),
    )
}

/// Stamps Cache-Control: no-store on HTML responses that set no cache policy.
/// Auth-sensitive pages (login, setup) must never be replayed from browser
/// cache: a cached first-run form re-posts to /setup-password after the
/// password exists and dead-ends on a 400.
async fn html_no_store(req: Request<Body>, next: Next) -> Response<Body> {
    let mut res = next.run(req).await;
    let is_html = res
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("text/html"));
    if is_html && !res.headers().contains_key(CACHE_CONTROL) {
        res.headers_mut().insert(
            CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        );
    }
    res
}

/// Answers without sign-in at any time, and only with two words.
const SETUP_STATUS_PATH: &str = "/setup/status";

/// The setup page's own routes, matched by prefix so that a route added later
/// is covered too. /setup-password and /setup-complete are not among them:
/// they are used once the setup file is complete.
fn is_setup_path(path: &str) -> bool {
    path == "/setup" || path.starts_with("/setup/")
}

/// Setup runs once. When it has finished, every setup route is answered here,
/// for every method and every visitor, and its handler does not run.
fn refuse_finished_setup(state: &AppState, req: &Request<Body>) -> Option<Response<Body>> {
    if !is_setup_path(req.uri().path()) || !state.setup.finished() {
        return None;
    }
    Some(if req.method().is_safe() {
        Redirect::to("/login").into_response()
    } else {
        setup_closed()
    })
}

pub(crate) fn setup_closed() -> Response<Body> {
    (
        StatusCode::FORBIDDEN,
        "Setup is already finished. Sign in at /login to change settings.\n",
    )
        .into_response()
}

/// First-run routes need proof that the visitor runs this host: the cookie
/// that the setup link gives, or an admin's session. This is the only place
/// that asks for it. /setup-password needs it only while no password exists;
/// after that its handler refuses everybody.
fn refuse_setup_without_proof(state: &AppState, req: &Request<Body>) -> Option<Response<Body>> {
    let path = req.uri().path();
    let guarded = is_setup_path(path)
        || (path == "/setup-password" && !state.auth.has_simple_password());
    if !guarded || has_setup_proof(state, req.headers()) {
        return None;
    }
    Some(if req.method().is_safe() {
        Redirect::to("/setup-token").into_response()
    } else {
        setup_token_refused(state)
    })
}

/// Leads every page to /setup until the setup file is complete.
async fn require_setup_complete(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response<Body> {
    if req.uri().path() == SETUP_STATUS_PATH {
        return next.run(req).await;
    }
    if let Some(answer) = open_setup_link(&state, &req) {
        return answer;
    }
    if let Some(refusal) = refuse_finished_setup(&state, &req) {
        return refusal;
    }
    if let Some(refusal) = refuse_setup_without_proof(&state, &req) {
        return refusal;
    }
    let path = req.uri().path();
    if is_setup_path(path)
        || path.starts_with("/assets/")
        || path == "/login"
        || path == "/setup-password"
        || path == "/setup-token"
        || path == "/restart-status"
        || path == "/logout"
        // Machine endpoint: clients need JSON even pre-setup (it then reports
        // the empty share set), never a redirect to a page.
        || path == "/client-manifest.json"
    {
        return next.run(req).await;
    }
    if !state.setup.finished() {
        return Redirect::to("/setup").into_response();
    }
    next.run(req).await
}

pub fn router(state: AppState) -> Router {
    let setup_gate_state = state.clone();
    let membership_state = state.clone();
    let app = Router::new()
        // Public routes that do not require authentication.
        .route("/assets/htmx-1.9.12.min.js", get(htmx_js))
        .route("/assets/permissions.js", get(permissions_js))
        .route("/assets/style.css", get(style_css))
        .route("/login", get(login_page).post(login))
        .route("/setup-token", get(setup_token_page).post(enter_setup_token))
        .route("/setup-password", post(setup_password))
        .route("/logout", post(logout))
        // Public status for the post-restart poller (no auth required).
        .route("/restart-status", get(restart_status))
        // Public per-share ACL/Non-ACL manifest for the client setup script
        // (clients cannot detect the class over NFSv4; the host declares it).
        .route("/client-manifest.json", get(manifest::client_manifest))
        // First run: open to whoever has the setup link, until it is finished
        // (see require_setup_complete). Only the status is open to everybody.
        .route("/setup", get(setup::setup_page).post(setup::finish_setup))
        .route("/setup/check", post(setup::check_address))
        .route(SETUP_STATUS_PATH, get(setup::setup_status))
        .route("/setup/1", get(setup::old_setup_page))
        .route("/setup/2", get(setup::old_setup_page))
        .route("/setup/3", get(setup::old_setup_page))
        .route("/setup-complete", get(setup::setup_complete))

        // The === protected is Main permission tree UI (/) ===.
        .route("/", get(index))
        .route("/tree", get(tree_fragment))
        // Lazy-loading (1-level only, cheap) for tree expands.
        // Detached Permissions panel body (POSIX + named ACL), replaces dir-meta/dir-editor/dir-acl.
        .route("/dir-perms", get(dir_perms))
        .route("/users/search", get(search_users))
        .route("/groups/search", get(search_groups))
        .route("/apply", post(apply_permissions))
        .route("/apply-progress", get(apply_progress))
        .route("/cancel-apply", post(cancel_apply))
        // ACL apply (reuses search + Apply Log; distinct from POSIX apply).
        .route("/acl-apply", post(acl_apply))

        // The === protected is System Settings + LLDAP client management ===.
        .route("/settings", get(settings_page))
        .route("/settings/share-card", get(share_card_blank))
        .route("/settings/group-share", get(group_share::preview).post(group_share::create_share))
        .route("/settings/save-raw", post(settings_save_raw))
        .route("/settings/save", post(settings_save_structured))
        .route("/settings/save-shares", post(settings_save_shares))
        .route("/settings/lldap-status", get(lldap_status))
        .route(
            "/certificate",
            get(certificate::certificate_card).post(certificate::trust_certificate),
        )
        .route("/keytab", get(keytab::keytab_card).post(keytab::import_keytab))
        .route("/settings/reload-nfs-client", post(reload_nfs_client))
        .route("/settings/clear-ldap-cache", post(clear_ldap_cache))
        .route("/settings/restart", post(system_restart))
        .route("/settings/test-ldap", post(settings_test_ldap))
        .route("/settings/test-bind", post(settings_test_bind))
        // Admin pane: local password + one-click maintenance actions.
        .route("/settings/change-password", post(settings_change_password))
        .route("/settings/reprobe-filesystems", post(settings_reprobe_filesystems))
        .route("/settings/refresh-identity", post(settings_refresh_identity))

        .with_state(state);

    app.layer(middleware::from_fn_with_state(
        setup_gate_state,
        require_setup_complete,
    ))
    // Before the setup gate, which also accepts an admin's session.
    .layer(middleware::from_fn_with_state(
        membership_state,
        auth::recheck_membership,
    ))
    .layer(middleware::from_fn(origin::own_pages_only))
    .layer(middleware::from_fn(html_no_store))
    .layer(NormalizePathLayer::trim_trailing_slash())
}



// Integration tests (auth flows, settings, apply, cookie policy).
#[cfg(test)]
mod tests;
