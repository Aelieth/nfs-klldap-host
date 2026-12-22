//! Public share manifest for client provisioning.
//!
//! Clients cannot detect a share's ACL class over NFSv4 — GETATTR synthesizes
//! an ACL from mode and owner SETATTR-ACL lands on both classes (audit A8 in
//! docs/ganesha-architecture.md) — so the host declares it here and the client
//! setup script consumes it. Open by design: bootstrap data only (share name,
//! pseudo path, security flavor, rw, ACL class, Navahi exposure);
//! server-internal paths never appear in the payload. Probe load from anonymous hits is bounded by the
//! shared verdict cache because `share_acl_status` hardwires
//! force_refresh=false.

use axum::extract::State;
use axum::http::header::CACHE_CONTROL;
use axum::response::IntoResponse;
use axum::Json;

use super::share_list::share_list;
use super::AppState;

#[derive(serde::Serialize)]
struct ClientManifest {
    manifest_version: u32,
    server: String,
    generated_at: String,
    shares: Vec<ManifestShare>,
}

#[derive(serde::Serialize)]
struct ManifestShare {
    name: String,
    pseudo: String,
    security: String,
    rw: bool,
    /// "acl" | "noacl" — the same per-share classification the UI renders.
    acl: &'static str,
    /// Resolved enable_acl state label ("on", "auto (on)", …) for diagnostics.
    acl_state: String,
    /// True when the share is currently advertised over mDNS (global
    /// `navahi_discovery` && per-share `navahi_insecure`) — the same
    /// effective-exposure rule as the UI chip. Lets client tooling cross-check
    /// the advertised set it sees in avahi-browse against the flagged set.
    navahi: bool,
    /// The KLLDAP group a group-share was made from, so the client kit can
    /// set umask 002 for its members. Absent on an ordinary share.
    #[serde(skip_serializing_if = "Option::is_none")]
    collab_group: Option<String>,
}

/// GET /client-manifest.json. Deliberately unauthenticated (never calls
/// require_auth) and exempt from the redirect to /setup: machine clients
/// need JSON, not a 303 to an HTML page.
pub(crate) async fn client_manifest(State(state): State<AppState>) -> impl IntoResponse {
    // Snapshot config out of the read lock and run mountinfo/ACL probes on
    // the blocking pool so anonymous hits never block Tokio workers or hold
    // the config lock across subprocesses.
    let st = state.clone();
    let shares: Vec<ManifestShare> = tokio::task::spawn_blocking(move || {
        let cfg = st
            .config
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let snap = nfs_klldap_config::MountinfoSnapshot::capture(
            st.fs_probe_mountinfo_path.as_deref(),
        );
        share_list(&cfg, &st.acl_caps, &snap)
            .into_iter()
            .map(|s| ManifestShare {
                name: s.name,
                pseudo: s.pseudo,
                security: s.security,
                rw: s.rw,
                acl: if s.acl { "acl" } else { "noacl" },
                acl_state: s.acl_state,
                navahi: s.navahi,
                collab_group: s.collab_group,
            })
            .collect()
    })
    .await
    .unwrap_or_default();
    let manifest = ClientManifest {
        manifest_version: 1,
        server: state.keytab_hostname.clone(),
        generated_at: now_rfc3339_utc(),
        shares,
    };
    // no-store: the classes are live-computed and no intermediary may pin a
    // stale one onto a freshly provisioned client.
    ([(CACHE_CONTROL, "no-store")], Json(manifest))
}

/// Hand-formatted RFC 3339 UTC stamp (the workspace `time` crate ships
/// without the `formatting` feature; matches format_mtime_utc's approach).
fn now_rfc3339_utc() -> String {
    let odt = time::OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        odt.year(),
        u8::from(odt.month()),
        odt.day(),
        odt.hour(),
        odt.minute(),
        odt.second()
    )
}
