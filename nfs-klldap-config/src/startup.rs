//! Shared first-run step machine and LDAP reachability/bind probes.
//! Used by nfs-klldap-startup diagnostics and the WebUI setup wizard.

use std::path::{Path, PathBuf};
use std::process::Command;

use nfs_klldap_identity::{
    certs_from_pem, check_bind_with_bases, ldap_conn_settings, ldap_conn_settings_trusting,
    ldap_tls_policy, BindProblem, CertRefusal,
};

use crate::{extract_host_from_uri, host_is_ip, is_persistent_config, NfsKlldapConfig};

/// Default Kerberos keytab path inside the container image.
pub const DEFAULT_KEYTAB_PATH: &str = "/etc/krb5.keytab";

/// Returns the keytab path with optional NFS_KLLDAP_KEYTAB_PATH override.
pub fn resolve_keytab_path() -> PathBuf {
    std::env::var("NFS_KLLDAP_KEYTAB_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_KEYTAB_PATH))
}

/// Where the WebUI puts an uploaded keytab: beside the setup file, so that it
/// is on the same volume.
pub fn uploaded_keytab_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("krb5.keytab")
}

/// Makes every program read the uploaded keytab, by a link at `system`.
/// A keytab that was mounted there always wins. True when the link is in place.
pub fn use_uploaded_keytab(config_path: &Path, system: &Path) -> std::io::Result<bool> {
    let raw = uploaded_keytab_path(config_path);
    if !raw.is_file() {
        return Ok(false);
    }
    // Resolve relative paths to absolute so the symlink at `system` never
    // points relative to `system`'s own parent directory (symlink loop).
    let uploaded = if raw.is_relative() {
        std::env::current_dir()?.join(&raw)
    } else {
        raw
    };
    match std::fs::symlink_metadata(system) {
        Ok(_) => Ok(std::fs::read_link(system).is_ok_and(|to| to == uploaded)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::os::unix::fs::symlink(&uploaded, system)?;
            Ok(true)
        }
        Err(e) => Err(e),
    }
}

/// Marker written when the WebUI setup wizard completes.
/// Avoids per-request LDAP probes.
pub const SETUP_WIZARD_MARKER: &str = "/var/lib/nfs-klldap/.setup_wizard_done";

/// Path to the setup-complete marker.
/// Override via NFS_KLLDAP_SETUP_MARKER for tests.
pub fn setup_wizard_marker_path() -> PathBuf {
    std::env::var("NFS_KLLDAP_SETUP_MARKER")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(SETUP_WIZARD_MARKER))
}

/// True when the wizard marker file exists.
pub fn is_setup_wizard_complete() -> bool {
    setup_wizard_marker_path().is_file()
}

#[cfg(test)]
static SETUP_MARKER_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Serializes tests that override NFS_KLLDAP_SETUP_MARKER.
/// Env is shared process-global.
#[cfg(test)]
fn lock_setup_marker_for_tests() -> std::sync::MutexGuard<'static, ()> {
    SETUP_MARKER_TEST_LOCK
        .lock()
        .expect("setup marker test lock")
}

/// Record successful wizard completion (step 3 verify or supervisor on Ready).
pub fn mark_setup_wizard_complete() -> Result<(), String> {
    let path = setup_wizard_marker_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create setup marker dir: {e}"))?;
    }
    std::fs::write(&path, "ok\n").map_err(|e| format!("write setup marker: {e}"))
}

/// Ordered startup steps before the main WebUI (login/password) is available.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupStep {
    WaitForPersistentVolume,
    SetLdapUri,
    AddBindCredentials,
    Ready,
}

impl StartupStep {
    /// Return the one-based wizard URL step index when applicable.
    pub fn wizard_index(self) -> Option<u8> {
        match self {
            Self::WaitForPersistentVolume => Some(1),
            Self::SetLdapUri => Some(2),
            Self::AddBindCredentials => Some(3),
            Self::Ready => None,
        }
    }

    /// Human label for progress UI.
    pub fn label(self) -> &'static str {
        match self {
            Self::WaitForPersistentVolume => "Persistent config volume",
            Self::SetLdapUri => "LDAP server (ldap_uri)",
            Self::AddBindCredentials => "LLDAP bind credentials",
            Self::Ready => "Ready",
        }
    }
}

/// Returns true when `step` is complete relative to the current startup step.
pub fn is_step_complete(step: StartupStep, current: StartupStep) -> bool {
    if step == current {
        return false;
    }
    if current == StartupStep::Ready {
        return true;
    }
    matches!(
        (step, current),
        (StartupStep::WaitForPersistentVolume, StartupStep::SetLdapUri)
            | (StartupStep::WaitForPersistentVolume, StartupStep::AddBindCredentials)
            | (StartupStep::SetLdapUri, StartupStep::AddBindCredentials)
    )
}

/// Persistent bind mount at the config path plus a root writability probe.
pub fn check_persistent_writable(path: &Path) -> bool {
    // Tests set NFS_KLLDAP_TEST_PERSISTENT=1 to skip inode bind-mount.
    if std::env::var("NFS_KLLDAP_TEST_PERSISTENT").is_ok_and(|v| v == "1") {
        let parent = path.parent().unwrap_or(Path::new("/config"));
        let test_file = parent.join(".nfs-klldap-persist-test");
        let can_write = std::fs::File::create(&test_file).is_ok();
        if can_write {
            let _ = std::fs::remove_file(&test_file);
        }
        return can_write;
    }
    if !is_persistent_config(path) {
        return false;
    }
    let parent = path.parent().unwrap_or(Path::new("/config"));
    let test_file = parent.join(".nfs-klldap-persist-test");
    let can_write = std::fs::File::create(&test_file).is_ok();
    if can_write {
        let _ = std::fs::remove_file(&test_file);
    }
    can_write
}

/// Result of a DNS + TCP reachability probe against the ldap_uri host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LdapReachability {
    Reachable,
    DnsFailure { detail: String },
    Unreachable { detail: String },
}

impl LdapReachability {
    pub fn is_reachable(&self) -> bool {
        matches!(self, Self::Reachable)
    }

    pub fn user_message(&self) -> String {
        match self {
            Self::Reachable => "LDAP server is reachable (DNS + TCP port open).".to_string(),
            Self::DnsFailure { detail } => format!("DNS lookup failed: {detail}"),
            Self::Unreachable { detail } => format!("Port unreachable: {detail}"),
        }
    }
}

/// Default LDAP/LDAPS port from ldap_uri (389 for ldap://, 636 for ldaps://).
pub fn ldap_uri_port(uri: &str) -> u16 {
    let trimmed = uri.trim();
    let lower = trimmed.to_ascii_lowercase();
    let default_port = if lower.starts_with("ldap://") { 389 } else { 636 };
    let after_scheme = trimmed
        .split_once("://")
        .map_or(trimmed, |(_, rest)| rest);
    let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
    let port_str = if let Some(rest) = authority.strip_prefix('[') {
        rest.split_once("]:").map(|(_, p)| p)
    } else {
        authority.rsplit_once(':').map(|(_, p)| p)
    };
    port_str
        .and_then(|s| {
            let digits = s.trim_end_matches(|c: char| !c.is_ascii_digit());
            (!digits.is_empty()).then(|| digits.parse::<u16>().ok()).flatten()
        })
        .unwrap_or(default_port)
}

/// Formats an apply-log-style reachability report with setup-wizard hints.
pub fn format_reachability_probe(host: &str, uri: &str, result: &LdapReachability) -> String {
    let port = ldap_uri_port(uri);
    let mut out = format!(
        "<strong>Command</strong>\ngetent hosts {host}\ntimeout 4 nc -w 3 -zv {host} {port}\n\n<strong>Status</strong>\n"
    );
    match result {
        LdapReachability::Reachable => {
            out.push_str("✓ Basic TCP reachability OK (DNS + port open)");
        }
        LdapReachability::DnsFailure { detail } => {
            out.push_str(&format!(
                "❌ DNS FAILURE\nCould not resolve hostname '{host}'\nDetail: {detail}\n\n→ Common fixes:\n  - Check spelling / DNS records on the Docker host\n  - Container may need --network=host or --dns=...\n  - Test from host: getent hosts {host}"
            ));
        }
        LdapReachability::Unreachable { detail } => {
            out.push_str(&format!(
                "❌ PORT UNREACHABLE (resolved successfully)\nDetail: {detail}\n\n→ Common fixes:\n  - Is the port correct? (ldaps usually 636, ldap usually 389)\n  - Firewall / SELinux blocking from Docker host?\n  - Try from the Docker host: nc -zv {host} {port}"
            ));
        }
    }
    out
}

/// What a failed account test means, and what to do about it.
pub fn bind_problem_text(problem: &BindProblem) -> String {
    match problem {
        BindProblem::NoPassword => "The password is empty. Enter the account's password.".into(),
        BindProblem::NotAccepted => "KLLDAP did not accept this account. Check the name and the \
             password. If both are right, look in KLLDAP whether the account is locked, or limited \
             to certain hours or networks."
            .into(),
        BindProblem::CannotReadDirectory => "This account signed in, but it can only see itself \
             in KLLDAP. Add it to the lldap_strict_readonly group in KLLDAP and try again."
            .into(),
        BindProblem::Certificate(refusal) => certificate_problem_text(refusal),
        BindProblem::Unreachable(detail) => format!(
            "KLLDAP could not be reached. Check that it is running, and that the address and port \
             are right. ({detail})"
        ),
        BindProblem::Refused { code, text } => format!(
            "KLLDAP answered with an error: {} (code {code}).",
            if text.is_empty() { "no further detail" } else { text }
        ),
    }
}

/// Why KLLDAP's certificate was refused, and what to do about it.
pub fn certificate_problem_text(refusal: &CertRefusal) -> String {
    match refusal {
        CertRefusal::UnknownIssuer => {
            "KLLDAP's certificate is not trusted yet. Trust it on the overview page.".into()
        }
        CertRefusal::Expired => {
            "KLLDAP's certificate has expired. Give KLLDAP a new one, then try again.".into()
        }
        CertRefusal::NotYetValid => {
            "KLLDAP's certificate is not valid yet. Check the date and time on both servers.".into()
        }
        CertRefusal::WrongName { presented } if presented.is_empty() => {
            "KLLDAP's certificate is made out to another name. Use the name it was made for as \
             the address, or give KLLDAP a certificate for this address."
                .into()
        }
        CertRefusal::WrongName { presented } => format!(
            "KLLDAP's certificate is made out to another name: {}. Use that name as the address, \
             or give KLLDAP a certificate for this address.",
            presented.join(", ")
        ),
        CertRefusal::Other(detail) => {
            format!("KLLDAP's certificate could not be checked. ({detail})")
        }
    }
}

/// Report on an account test, as plain text without the password.
pub fn format_bind_probe(cfg: &NfsKlldapConfig, result: Result<(), String>) -> String {
    let outcome = match result {
        Ok(()) => "✓ KLLDAP accepted the account.".to_string(),
        Err(problem) => format!("❌ {problem}"),
    };
    format!(
        "Sign in to {} as {}\n\n{outcome}",
        cfg.ldap_uri.trim(),
        cfg.sssd.ldap_default_bind_dn.trim()
    )
}

/// Apply-log-style persistent volume check for setup step 1.
pub fn format_volume_probe(config_path: &Path, ok: bool) -> String {
    let parent = config_path
        .parent()
        .unwrap_or(Path::new("/config"))
        .display();
    let mut out = format!(
        "<strong>Command</strong>\ncheck persistent writable config at {parent}\n\n<strong>Status</strong>\n"
    );
    if ok {
        out.push_str("✓ Persistent volume detected and writable.");
    } else {
        out.push_str("❌ Persistent volume not detected or not writable.\n\n→ Common fixes:\n  - Bind-mount a host directory at /config (e.g. -v /path/on/host:/config)\n  - Ephemeral overlay storage loses changes on restart\n  - Ensure the mount is writable by root inside the container");
    }
    out
}

/// DNS (getent) then TCP (nc) probe for the host extracted from ldap_uri.
pub fn check_ldap_reachability(host: &str, uri: &str) -> LdapReachability {
    let port = ldap_uri_port(uri);

    if let Ok(out) = crate::command_with_timeout(4, "getent")
        .args(["hosts", host])
        .output()
    {
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return LdapReachability::DnsFailure {
                detail: if msg.is_empty() {
                    "Host not found in DNS".to_string()
                } else {
                    msg
                },
            };
        }
    }

    match Command::new("timeout")
        .args(["4", "nc", "-w", "3", "-zv", host, &port.to_string()])
        .output()
    {
        Ok(out) => {
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
            .trim()
            .to_string();
            if out.status.success() {
                LdapReachability::Reachable
            } else {
                LdapReachability::Unreachable {
                    detail: if combined.is_empty() {
                        "Connection failed with no specific error from nc".to_string()
                    } else {
                        combined
                    },
                }
            }
        }
        Err(e) => LdapReachability::Unreachable {
            detail: format!("Failed to execute timeout/nc: {e}"),
        },
    }
}

/// Signs in with the service account, with the same certificate rules as the
/// running services. Blocking: call it off the async runtime.
pub fn check_ldap_bind(cfg: &NfsKlldapConfig) -> Result<(), BindProblem> {
    let s = &cfg.sssd;
    let ca_file = s.tls_ca_file();
    let (no_verify, start_tls) = ldap_tls_policy(
        &cfg.ldap_uri,
        s.ldap_tls_reqcert.as_deref(),
        ca_file.as_deref(),
        s.ldap_id_use_start_tls,
    );
    let has_explicit_cacert = s
        .ldap_tls_cacert
        .as_deref()
        .is_some_and(|v| !v.trim().is_empty());
    let confirmed = match (has_explicit_cacert, &s.ldap_tls_certificate) {
        (false, Some(pem)) if !no_verify => certs_from_pem(pem.as_bytes()),
        _ => Vec::new(),
    };
    let settings = if confirmed.is_empty() {
        ldap_conn_settings(no_verify, start_tls, ca_file.as_deref())
    } else {
        ldap_conn_settings_trusting(start_tls, &confirmed)
            .map_err(|e| BindProblem::Certificate(CertRefusal::Other(e)))?
    };
    let fallback_dc = fallback_domain_base(cfg);
    let user_base = s
        .ldap_user_search_base
        .as_deref()
        .or(s.ldap_search_base.as_deref())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
        .or_else(|| fallback_dc.as_deref().map(|dc| format!("ou=people,{dc}")));
    let group_base = s
        .ldap_group_search_base
        .as_deref()
        .or(s.ldap_search_base.as_deref())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
        .or_else(|| fallback_dc.as_deref().map(|dc| format!("ou=groups,{dc}")));
    check_bind_with_bases(
        cfg.ldap_uri.trim(),
        settings,
        s.ldap_default_bind_dn.trim(),
        &s.ldap_default_authtok,
        user_base.as_deref(),
        group_base.as_deref(),
    )
}

/// Derives a `dc=...` base for lenient/unvalidated configs (such as first-run
/// setup or Settings bind tests) so the reader-permission check still runs
/// even when `[sssd] ldap_user_search_base` was not written explicitly.
fn fallback_domain_base(cfg: &NfsKlldapConfig) -> Option<String> {
    let bind_dn = cfg.sssd.ldap_default_bind_dn.trim();
    if let Some(pos) = bind_dn.to_ascii_lowercase().find("dc=") {
        let suffix = bind_dn[pos..].trim();
        if !suffix.is_empty() {
            return Some(suffix.to_string());
        }
    }
    let realm = cfg
        .kerberos
        .realm
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty() && !r.eq_ignore_ascii_case("YOUR.REALM"))
        .map(str::to_string)
        .or_else(|| nfs_klldap_identity::derive_realm_from_uri(&cfg.ldap_uri))
        .or_else(|| {
            let host = extract_host_from_uri(&cfg.ldap_uri);
            (!host.is_empty() && !host_is_ip(&host)).then_some(host)
        });
    realm.map(|r| {
        r.to_ascii_lowercase()
            .split('.')
            .filter(|part| !part.is_empty())
            .map(|part| format!("dc={part}"))
            .collect::<Vec<_>>()
            .join(",")
    })
}

/// Wizard step from on-disk structure only (no live LDAP probes).
///
/// Gates on field *presence* + structural ldap_uri validity, not full validation.
/// The first-run config is deliberately incomplete, so realm/ganesha/share validation
/// (done by the strict `load`) must not run here — that belongs at service bring-up
/// (`compute_startup_step`). Uses `load_lenient` (parse + env overrides, no validation).
pub fn compute_wizard_step(config_path: &Path) -> StartupStep {
    if !check_persistent_writable(config_path) {
        return StartupStep::WaitForPersistentVolume;
    }

    let cfg = match NfsKlldapConfig::load_lenient(config_path) {
        Ok(c) => c,
        Err(_) => return StartupStep::SetLdapUri,
    };

    if cfg.standalone {
        return StartupStep::Ready;
    }

    if !ldap_uri_is_structurally_valid(&cfg.ldap_uri) {
        return StartupStep::SetLdapUri;
    }

    if cfg.sssd.ldap_default_bind_dn.trim().is_empty()
        || cfg.sssd.ldap_default_authtok.trim().is_empty()
    {
        return StartupStep::AddBindCredentials;
    }

    if is_setup_wizard_complete() {
        return StartupStep::Ready;
    }
    // Fields on disk but marker absent — remain on step 3 until Test+Continue.
    StartupStep::AddBindCredentials
}

/// True when the setup file holds everything a start needs. This alone decides
/// whether services start. A directory that is down, slow or refuses the
/// account is a problem to report, never a reason to keep the shares offline.
///
/// The setup page saves the account only after it has worked once, so a
/// complete file also means that setup was completed.
///
/// A mistake elsewhere in the file does not undo that, not even one that makes
/// it unreadable. The start then fails with the reason in the log, and the
/// admin gets the normal WebUI to fix it, not a first run.
pub fn setup_is_finished(config_path: &Path) -> bool {
    check_persistent_writable(config_path)
        && match NfsKlldapConfig::load_lenient(config_path) {
            Ok(cfg) => cfg.standalone || config_has_required_startup_fields(&cfg),
            Err(crate::ConfigError::Parse { .. }) => true,
            Err(_) => false,
        }
}

/// Current step from persistent volume, ldap_uri reachability, and bind probe.
/// For diagnostics only: the supervisor asks `setup_is_finished`.
pub fn compute_startup_step(config_path: &Path) -> StartupStep {
    if !check_persistent_writable(config_path) {
        return StartupStep::WaitForPersistentVolume;
    }

    let cfg = match NfsKlldapConfig::load(config_path) {
        Ok(c) => c,
        Err(_) => return StartupStep::SetLdapUri,
    };

    if cfg.standalone {
        return StartupStep::Ready;
    }

    // Lightweight id resolution check on the main startup path (compute_startup_step)
    {
        let realm = cfg.effective_realm();
        let hs = crate::get_consistent_hostname().map(|h| h.hostname.split('.').next().unwrap_or(&h.hostname).to_string()).unwrap_or_else(|_| "localhost".to_string());
        let (ok, msg) = crate::check_idhelper_sample_resolutions(Some(&cfg), &realm, &hs);
        crate::emit_idhelper_check_log(ok, &msg);
    }

    if cfg.ldap_uri.trim().is_empty() {
        return StartupStep::SetLdapUri;
    }

    let host = extract_host_from_uri(&cfg.ldap_uri);
    if !check_ldap_reachability(&host, &cfg.ldap_uri).is_reachable() {
        return StartupStep::SetLdapUri;
    }

    if cfg.sssd.ldap_default_bind_dn.trim().is_empty()
        || cfg.sssd.ldap_default_authtok.trim().is_empty()
    {
        return StartupStep::AddBindCredentials;
    }

    if check_ldap_bind(&cfg).is_err() {
        return StartupStep::AddBindCredentials;
    }

    StartupStep::Ready
}

/// True when ldap_uri has a valid scheme (ldap://|ldaps://) and a non-IP DNS host.
/// Structural only — does not derive the realm or probe reachability, so it never
/// rejects a first-run URI just because the realm auto-derives to a placeholder.
pub fn ldap_uri_is_structurally_valid(uri: &str) -> bool {
    let uri = uri.trim();
    if uri.is_empty() || !crate::has_ldap_scheme(uri) {
        return false;
    }
    let host = extract_host_from_uri(uri);
    !host.is_empty() && !host_is_ip(&host)
}

/// True when ldap_uri and SSSD bind fields are present and structurally valid.
/// Does not probe LDAP reachability — used for pre-defined conf+keytab bypass.
pub fn config_has_required_startup_fields(cfg: &NfsKlldapConfig) -> bool {
    if !ldap_uri_is_structurally_valid(&cfg.ldap_uri) {
        return false;
    }
    if cfg.sssd.ldap_default_bind_dn.trim().is_empty()
        || cfg.sssd.ldap_default_authtok.trim().is_empty()
    {
        return false;
    }
    true
}

/// True when the supervisor may start Ganesha/SSSD.
/// Wizard finished and config probes pass.
pub fn should_bring_up_services(
    services_started: bool,
    wizard_complete: bool,
    step: StartupStep,
) -> bool {
    !services_started && wizard_complete && step == StartupStep::Ready
}

/// Action the supervisor loop should take on one tick (pure decision, no I/O).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupervisorLoopAction {
    ProcessSighup,
    ProcessFullRecycle,
    BringUpServices,
    Idle,
}

/// Handles one supervisor-loop tick and triggers bring-up on HUP when needed.
/// A pending full recycle supersedes a simultaneous SIGHUP (its work is a
/// strict superset; both flags were already consumed for this tick), and
/// coalesces into `BringUpServices` while services are still down — a cold
/// bring-up from freshly generated configs IS the full recycle.
pub fn supervisor_loop_tick(
    services_started: bool,
    sighup_pending: bool,
    full_recycle_pending: bool,
    wizard_complete: bool,
    startup_step: StartupStep,
) -> (SupervisorLoopAction, bool) {
    if full_recycle_pending {
        if should_bring_up_services(services_started, wizard_complete, startup_step) {
            return (SupervisorLoopAction::BringUpServices, true);
        }
        return (SupervisorLoopAction::ProcessFullRecycle, true);
    }
    if sighup_pending {
        return (SupervisorLoopAction::ProcessSighup, true);
    }
    if should_bring_up_services(services_started, wizard_complete, startup_step) {
        return (SupervisorLoopAction::BringUpServices, true);
    }
    (SupervisorLoopAction::Idle, services_started)
}

/// Returns Ready on preconf bypass or the live probe result otherwise.
pub fn effective_startup_step(config_path: &Path, keytab_path: &Path) -> StartupStep {
    if is_preconfigured_deployment(config_path, keytab_path) {
        StartupStep::Ready
    } else {
        compute_startup_step(config_path)
    }
}

/// True when keytab and complete config skip the wizard (structural only).
pub fn is_preconfigured_deployment(config_path: &Path, keytab_path: &Path) -> bool {
    keytab_path.is_file() && setup_is_finished(config_path)
}

/// Short operator-facing hint for the active wizard step.
pub fn startup_step_hint(step: StartupStep) -> &'static str {
    match step {
        StartupStep::WaitForPersistentVolume => {
            "Bind-mount a host directory at /config (e.g. -v /path/on/host:/config) and verify."
        }
        StartupStep::SetLdapUri => {
            "Set ldap_uri to a DNS name (not an IP), test settings, then save and continue."
        }
        StartupStep::AddBindCredentials => {
            "Set ldap_default_bind_dn and ldap_default_authtok in [sssd], test settings, then save and continue."
        }
        StartupStep::Ready => "All startup checks passed.",
    }
}

/// Tolerant ldap_uri scan for realm display before full validation.
pub fn attempt_realm_from_config(config_path: &Path) -> Option<String> {
    if !config_path.exists() {
        return None;
    }
    let contents = std::fs::read_to_string(config_path).ok()?;
    for line in contents.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("ldap_uri") {
            if let Some(eq_pos) = rest.find('=') {
                let val = rest[eq_pos + 1..]
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'');
                if crate::has_ldap_scheme(val) {
                    if let Some(r) = crate::derive_realm_from_uri(val) {
                        if !r.eq_ignore_ascii_case("EXAMPLE.COM")
                            && !r.eq_ignore_ascii_case("EXAMPLE")
                        {
                            return Some(r);
                        }
                    }
                }
            }
        }
    }
    None
}

/// Resolve config path from NFS_CONFIG or the container default.
pub fn default_config_path() -> PathBuf {
    std::env::var("NFS_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/config/nfs-klldap.conf"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn startup_step_wizard_index_maps_three_steps() {
        assert_eq!(StartupStep::WaitForPersistentVolume.wizard_index(), Some(1));
        assert_eq!(StartupStep::SetLdapUri.wizard_index(), Some(2));
        assert_eq!(StartupStep::AddBindCredentials.wizard_index(), Some(3));
        assert_eq!(StartupStep::Ready.wizard_index(), None);
    }

    #[test]
    fn should_bring_up_services_requires_wizard_marker_and_ready() {
        assert!(!should_bring_up_services(true, true, StartupStep::Ready));
        assert!(!should_bring_up_services(false, false, StartupStep::Ready));
        assert!(!should_bring_up_services(false, true, StartupStep::AddBindCredentials));
        assert!(should_bring_up_services(false, true, StartupStep::Ready));
    }

    #[test]
    fn supervisor_loop_tick_hup_sets_started_and_next_tick_is_idle() {
        let (action, started) =
            supervisor_loop_tick(false, true, false, true, StartupStep::Ready);
        assert_eq!(action, SupervisorLoopAction::ProcessSighup);
        assert!(started);
        let (next, _) = supervisor_loop_tick(started, false, false, true, StartupStep::Ready);
        assert_eq!(next, SupervisorLoopAction::Idle);
    }

    #[test]
    fn supervisor_loop_tick_brings_up_without_hup_when_ready() {
        let (action, started) =
            supervisor_loop_tick(false, false, false, true, StartupStep::Ready);
        assert_eq!(action, SupervisorLoopAction::BringUpServices);
        assert!(started);
    }

    #[test]
    fn supervisor_loop_tick_full_recycle_when_services_up() {
        let (action, started) =
            supervisor_loop_tick(true, false, true, true, StartupStep::Ready);
        assert_eq!(action, SupervisorLoopAction::ProcessFullRecycle);
        assert!(started);
    }

    #[test]
    fn supervisor_loop_tick_full_recycle_supersedes_simultaneous_hup() {
        let (action, _) = supervisor_loop_tick(true, true, true, true, StartupStep::Ready);
        assert_eq!(action, SupervisorLoopAction::ProcessFullRecycle);
    }

    #[test]
    fn supervisor_loop_tick_full_recycle_coalesces_into_cold_bring_up() {
        let (action, started) =
            supervisor_loop_tick(false, false, true, true, StartupStep::Ready);
        assert_eq!(action, SupervisorLoopAction::BringUpServices);
        assert!(started);
    }

    #[test]
    fn supervisor_loop_tick_full_recycle_cold_but_step_not_ready_still_recycles() {
        let (action, _) =
            supervisor_loop_tick(false, false, true, true, StartupStep::AddBindCredentials);
        assert_eq!(action, SupervisorLoopAction::ProcessFullRecycle);
    }

    #[test]
    fn is_step_complete_follows_ordering() {
        assert!(!is_step_complete(
            StartupStep::WaitForPersistentVolume,
            StartupStep::WaitForPersistentVolume
        ));
        assert!(is_step_complete(
            StartupStep::WaitForPersistentVolume,
            StartupStep::SetLdapUri
        ));
        assert!(is_step_complete(
            StartupStep::SetLdapUri,
            StartupStep::AddBindCredentials
        ));
        assert!(is_step_complete(
            StartupStep::AddBindCredentials,
            StartupStep::Ready
        ));
    }

    #[test]
    fn compute_startup_step_non_persistent_stays_before_ready() {
        let _env = TestPersistentEnv::unset();
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nfs-klldap.conf");
        fs::write(&path, "ldap_uri = \"ldaps://x.test:6360\"\n").unwrap();
        if !check_persistent_writable(&path) {
            assert_eq!(
                compute_startup_step(&path),
                StartupStep::WaitForPersistentVolume
            );
        } else {
            // Bind-mount dev environments may treat temp paths as persistent.
            assert_ne!(compute_startup_step(&path), StartupStep::Ready);
        }
    }

    #[test]
    fn compute_startup_step_missing_ldap_uri_is_step_two() {
        let _env = TestPersistentEnv::unset();
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nfs-klldap.conf");
        fs::write(&path, "[sssd]\nldap_default_bind_dn = \"uid=a,dc=x\"\n").unwrap();
        // Ephemeral path still hits step 1 first test ordering via Direct.
        let step = compute_startup_step(&path);
        assert!(
            step == StartupStep::WaitForPersistentVolume || step == StartupStep::SetLdapUri
        );
    }

    #[test]
    fn check_ldap_bind_refuses_an_empty_password_before_connecting() {
        let cfg = NfsKlldapConfig {
            // Nothing listens here, so reaching it would give another message.
            ldap_uri: "ldap://127.0.0.1:9".into(),
            sssd: crate::SssdSection {
                ldap_default_bind_dn: "uid=nas,ou=people,dc=test".into(),
                ldap_default_authtok: String::new(),
                ..Default::default()
            },
            ..Default::default()
        };
        let problem = check_ldap_bind(&cfg).unwrap_err();
        assert!(matches!(problem, BindProblem::NoPassword), "{}", bind_problem_text(&problem));
    }

    fn complete_preconf_toml() -> &'static str {
        r#"
ldap_uri = "ldaps://klldap.test:6360"
[sssd]
ldap_default_bind_dn = "uid=admin,ou=people,dc=test,dc=com"
ldap_default_authtok = "sekret"
"#
    }

    struct TestPersistentEnv {
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    impl TestPersistentEnv {
        fn set() -> Self {
            let unset = Self::unset();
            std::env::set_var("NFS_KLLDAP_TEST_PERSISTENT", "1");
            unset
        }

        /// Keeps the variable away for as long as this lives.
        fn unset() -> Self {
            static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
            let lock = LOCK.lock().unwrap_or_else(|p| p.into_inner());
            std::env::remove_var("NFS_KLLDAP_TEST_PERSISTENT");
            Self { _lock: lock }
        }
    }

    impl Drop for TestPersistentEnv {
        fn drop(&mut self) {
            std::env::remove_var("NFS_KLLDAP_TEST_PERSISTENT");
        }
    }

    /// Clears core env overrides so incomplete on-disk TOML cannot validate.
    struct TestCoreEnvClean;

    impl TestCoreEnvClean {
        fn set() -> Self {
            for key in [
                "NFS_KLLDAP_LDAP_URI",
                "NFS_KLLDAP_SSSD_LDAP_DEFAULT_BIND_DN",
                "NFS_KLLDAP_SSSD_LDAP_DEFAULT_AUTHTOK",
                "NFS_KLLDAP_LLDAP_USER",
                "NFS_KLLDAP_LLDAP_PW",
                "NFS_KLLDAP_KERBEROS_REALM",
            ] {
                std::env::remove_var(key);
            }
            Self
        }
    }

    /// Isolates NFS_KLLDAP_SETUP_MARKER from parallel tests and host installs.
    struct TestSetupMarkerEnv {
        previous: Option<String>,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    impl TestSetupMarkerEnv {
        fn set(path: &Path) -> Self {
            let lock = super::lock_setup_marker_for_tests();
            let previous = std::env::var("NFS_KLLDAP_SETUP_MARKER").ok();
            std::env::set_var("NFS_KLLDAP_SETUP_MARKER", path);
            Self {
                previous,
                _lock: lock,
            }
        }
    }

    impl Drop for TestSetupMarkerEnv {
        fn drop(&mut self) {
            match &self.previous {
                Some(v) => std::env::set_var("NFS_KLLDAP_SETUP_MARKER", v),
                None => std::env::remove_var("NFS_KLLDAP_SETUP_MARKER"),
            }
        }
    }

    #[test]
    fn compute_wizard_step_skips_live_ldap_probes() {
        let _persist = TestPersistentEnv::set();
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nfs-klldap.conf");
        let marker = tmp.path().join(".setup_wizard_done");
        let _marker_env = TestSetupMarkerEnv::set(&marker);
        fs::write(&path, complete_preconf_toml()).unwrap();
        assert_eq!(compute_wizard_step(&path), StartupStep::AddBindCredentials);
        assert_ne!(compute_startup_step(&path), StartupStep::Ready);
    }

    #[test]
    fn compute_wizard_step_ready_when_marker_complete() {
        let _persist = TestPersistentEnv::set();
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nfs-klldap.conf");
        let marker = tmp.path().join(".setup_wizard_done");
        fs::write(&path, complete_preconf_toml()).unwrap();
        fs::write(&marker, "ok\n").unwrap();
        let _marker_env = TestSetupMarkerEnv::set(&marker);
        assert_eq!(compute_wizard_step(&path), StartupStep::Ready);
    }

    /// Regression guard for the first-run stall: the default template must be free
    /// of the refactor's `ldaps:// ` / `Kllap` corruption and land a fresh install on
    /// step 2; then a valid ldap_uri whose realm auto-derives to the EXAMPLE.COM
    /// placeholder (the exact trap) must advance to step 3 rather than bounce back —
    /// the strict-`load` wizard gate this replaced pinned it to step 2.
    #[test]
    fn wizard_advances_past_step_two_and_template_is_uncorrupted() {
        let tmpl = crate::generate_default_template();
        assert!(
            !tmpl.contains("ldaps:// ") && !tmpl.contains("Kllap"),
            "default template must not carry the refactor's space/Kllap corruption"
        );

        let _persist = TestPersistentEnv::set();
        let _env = TestCoreEnvClean::set();
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nfs-klldap.conf");
        let marker = tmp.path().join(".setup_wizard_done");
        let _marker_env = TestSetupMarkerEnv::set(&marker);

        // Fresh default template lands cleanly on step 2.
        fs::write(&path, &tmpl).unwrap();
        assert_eq!(compute_wizard_step(&path), StartupStep::SetLdapUri);

        // Placeholder-realm host with full creds advances to step 3, not step 2.
        fs::write(
            &path,
            "ldap_uri = \"ldaps://klldap.example.com:6360\"\n\
             [sssd]\n\
             ldap_default_bind_dn = \"uid=admin,ou=people,dc=example,dc=com\"\n\
             ldap_default_authtok = \"secret\"\n",
        )
        .unwrap();
        assert_eq!(compute_wizard_step(&path), StartupStep::AddBindCredentials);
    }

    #[test]
    fn config_has_required_startup_fields_accepts_complete_config() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nfs-klldap.conf");
        fs::write(&path, complete_preconf_toml()).unwrap();
        let cfg = NfsKlldapConfig::load(&path).expect("load");
        assert!(config_has_required_startup_fields(&cfg));
    }

    #[test]
    fn config_has_required_startup_fields_rejects_missing_bind() {
        let cfg = NfsKlldapConfig {
            ldap_uri: "ldaps://klldap.test:6360".into(),
            sssd: crate::SssdSection {
                ldap_default_bind_dn: String::new(),
                ldap_default_authtok: String::new(),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(!config_has_required_startup_fields(&cfg));
    }

    /// Mirrors supervisor bypass: keytab + structural conf skips wizard gate.
    #[test]
    fn supervisor_preconf_bypass_skips_wizard_without_ldap_ready() {
        let _persist = TestPersistentEnv::set();
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nfs-klldap.conf");
        let keytab = tmp.path().join("krb5.keytab");
        fs::write(&path, complete_preconf_toml()).unwrap();
        fs::write(&keytab, b"fake-keytab").unwrap();
        std::env::set_var("NFS_KLLDAP_KEYTAB_PATH", keytab.to_str().unwrap());
        let bypass = is_preconfigured_deployment(&path, &crate::startup::resolve_keytab_path());
        std::env::remove_var("NFS_KLLDAP_KEYTAB_PATH");
        assert!(bypass, "supervisor must take preconf path without live LDAP");
        assert_ne!(compute_startup_step(&path), StartupStep::Ready);
    }

    #[test]
    fn effective_startup_step_ready_for_preconf_without_ldap() {
        let _persist = TestPersistentEnv::set();
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nfs-klldap.conf");
        let keytab = tmp.path().join("krb5.keytab");
        fs::write(&path, complete_preconf_toml()).unwrap();
        fs::write(&keytab, b"fake-keytab").unwrap();
        assert_eq!(
            effective_startup_step(&path, &keytab),
            StartupStep::Ready
        );
        assert_ne!(compute_startup_step(&path), StartupStep::Ready);
    }

    #[test]
    fn is_preconfigured_true_without_live_ldap_probes() {
        let _persist = TestPersistentEnv::set();
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nfs-klldap.conf");
        let keytab = tmp.path().join("krb5.keytab");
        fs::write(&path, complete_preconf_toml()).unwrap();
        fs::write(&keytab, b"fake-keytab").unwrap();
        assert!(
            is_preconfigured_deployment(&path, &keytab),
            "preconf bypass must not require live LDAP"
        );
        assert_ne!(
            compute_startup_step(&path),
            StartupStep::Ready,
            "compute_startup_step still probes LDAP; bypass is separate"
        );
    }

    #[test]
    fn an_uploaded_keytab_is_linked_but_never_replaces_a_mounted_one() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("nfs-klldap.conf");
        let system = tmp.path().join("system.keytab");
        assert!(!use_uploaded_keytab(&config, &system).unwrap());
        assert!(!system.exists());

        fs::write(uploaded_keytab_path(&config), "uploaded").unwrap();
        assert!(use_uploaded_keytab(&config, &system).unwrap());
        assert!(use_uploaded_keytab(&config, &system).unwrap(), "a second start is fine");
        assert_eq!(fs::read_to_string(&system).unwrap(), "uploaded");

        fs::remove_file(&system).unwrap();
        fs::write(&system, "mounted").unwrap();
        assert!(!use_uploaded_keytab(&config, &system).unwrap());
        assert_eq!(fs::read_to_string(&system).unwrap(), "mounted");
    }

    #[test]
    fn setup_is_finished_needs_no_keytab_no_marker_and_no_live_directory() {
        let _parallel = crate::ENV_TEST_LOCK.lock().unwrap();
        let _persist = TestPersistentEnv::set();
        let _env = TestCoreEnvClean::set();
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nfs-klldap.conf");
        let finished = |toml: &str| {
            fs::write(&path, toml).unwrap();
            setup_is_finished(&path)
        };
        assert!(finished(complete_preconf_toml()));
        assert!(finished("standalone = true\n"));
        assert!(!finished(""), "an untouched file is not a finished setup");
        assert!(!finished("ldap_uri = \"ldaps://x.test:6360\"\n"), "the account is missing");
        assert!(!finished("standalone = false\n"));
        let mistake = format!("{}\n[[shares]]\nname = \"a\"\nsecurity = \"krb5x\"\n", complete_preconf_toml());
        assert!(finished(&mistake), "a mistake in a share is not a first run");
        assert!(finished("this is not toml"), "neither is a file that can't be read");
        fs::remove_file(&path).unwrap();
        assert!(!setup_is_finished(&path));
    }

    #[test]
    fn is_preconfigured_false_without_keytab() {
        let _persist = TestPersistentEnv::set();
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nfs-klldap.conf");
        fs::write(&path, complete_preconf_toml()).unwrap();
        assert!(!is_preconfigured_deployment(
            &path,
            Path::new("/nonexistent/keytab")
        ));
    }

    #[test]
    fn is_preconfigured_false_with_incomplete_config() {
        let _parallel = crate::ENV_TEST_LOCK.lock().unwrap();
        let _persist = TestPersistentEnv::set();
        let _env = TestCoreEnvClean::set();
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nfs-klldap.conf");
        let keytab = tmp.path().join("krb5.keytab");
        fs::write(&path, "ldap_uri = \"ldaps://x.test:6360\"\n").unwrap();
        fs::write(&keytab, b"fake").unwrap();
        assert!(!is_preconfigured_deployment(&path, &keytab));
    }

    #[test]
    fn ldap_reachability_user_message_formats() {
        let r = LdapReachability::DnsFailure {
            detail: "not found".into(),
        };
        assert!(r.user_message().contains("DNS"));
        assert!(LdapReachability::Reachable.user_message().contains("reachable"));
    }

    #[test]
    fn format_reachability_probe_includes_commands_and_fixes() {
        let log = format_reachability_probe(
            "ldap.example.com",
            "ldaps://ldap.example.com:6360",
            &LdapReachability::DnsFailure {
                detail: "not found".into(),
            },
        );
        assert!(log.contains("getent hosts"));
        assert!(log.contains("Common fixes"));
        assert!(log.contains("6360"));
    }

    #[test]
    fn format_bind_probe_masks_password() {
        let cfg = NfsKlldapConfig {
            ldap_uri: "ldaps://klldap.test:6360".into(),
            sssd: crate::SssdSection {
                ldap_default_bind_dn: "uid=admin,dc=test".into(),
                ldap_default_authtok: "sekret".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let log = format_bind_probe(&cfg, Err("no".into()));
        assert!(log.contains("uid=admin,dc=test"));
        assert!(!log.contains("sekret"));
    }

    #[test]
    fn format_volume_probe_reports_failure_hints() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nfs-klldap.conf");
        let log = format_volume_probe(&path, false);
        assert!(log.contains("/config"));
        assert!(log.contains("Bind-mount"));
    }

    #[test]
    fn attempt_realm_from_config_skips_placeholder() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("c.conf");
        fs::write(
            &path,
            "ldap_uri = \"ldaps://ldap.myrealm.example:6360\"\n",
        )
        .unwrap();
        assert_eq!(
            attempt_realm_from_config(&path).as_deref(),
            Some("MYREALM.EXAMPLE")
        );
    }

    #[test]
    fn ldap_uri_port_honors_scheme_defaults_and_ipv6() {
        assert_eq!(ldap_uri_port("ldap://dir.test"), 389);
        assert_eq!(ldap_uri_port("ldaps://dir.test"), 636);
        assert_eq!(ldap_uri_port("ldaps://dir.test:6360"), 6360);
        assert_eq!(ldap_uri_port("ldap://[::1]"), 389);
        assert_eq!(ldap_uri_port("ldaps://[::1]:6360"), 6360);
    }
}
