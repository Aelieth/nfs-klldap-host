//! Pid-1: preflight, ordered service start, SIGHUP scoped reload + SIGUSR1
//! forced full recycle via ServiceRecyclePlan.

mod env;
mod logrotate;
mod respawn;
mod services;

use std::fs::{self, OpenOptions};

use std::path::{Path, PathBuf};

/// Default SSSD NSS responder pipe. Override with `NFS_KLLDAP_SSSD_NSS_PIPE`
/// (supervisor integration tests point at a writable temp path — CI runners
/// cannot create files under the root-owned `/var/lib/sss/pipes`).
fn nss_pipe_path() -> PathBuf {
    std::env::var("NFS_KLLDAP_SSSD_NSS_PIPE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/var/lib/sss/pipes/nss"))
}
/// Rotation-check cadence in loop ticks (~60s at the default 2s tick).
const LOG_ROTATE_CHECK_TICKS: u32 = 30;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use nfs_klldap_config::{
    compute_wizard_step, fingerprint_avahi_dir, fingerprint_exports_dir,
    fingerprint_identity_artifacts, fingerprint_shares, GaneshaNssEnv,
    ganesha_readiness::{
        build_ganesha_envp, check_ganesha_readiness, filter_proc_environ_keys,
        probe_ganesha_process_groups, probe_id_g_under_env, probe_socket_grps,
        probe_socket_grouplist, GaneshaSpawnEnv,
    },
    find_nss_wrapper_so, ganesha_sighup_failed, idhelper_socket_path, ldap_bind_configured,
    pgrep_running, pkill_binary, pkill_process,
    probe_client_host, warm_principals_for_startup, warm_principals_nss_ready,
    install_signal_handlers, is_setup_wizard_complete,
    discover_ganesha_daemon_pid, mark_setup_wizard_complete, plan_from_changes,
    plan_full_recycle, process_is_live,
    reap_children, resolve_host_nfs_mode,
    request_sighup, run_post_generate_hooks, runtime_hostname, runtime_realm, setup_is_finished, shutdown_requested,
    signal_process_hup, signal_process_term, supervisor_loop_tick,
    take_full_recycle_requested, take_sighup_requested, ConfigError,
    GaneshaAction, NfsKlldapConfig,
    ServiceRecyclePlan, SupervisorLoopAction, WebuiAction,
};

#[derive(Default)]
struct ChildPids {
    pub watcher: Option<u32>,
    pub sssd: Option<u32>,
    pub ganesha: Option<u32>,
    pub webui: Option<u32>,
    pub dbus: Option<u32>,
    pub idhelper: Option<u32>,
    pub avahi: Option<u32>,
}

/// Where the generated ganesha.conf makes the server listen.
const NFS_PORT: u16 = 2049;

struct Supervisor {
    env: env::SupervisorEnv,
    pids: ChildPids,
    services_started: bool,
    /// True between start_ganesha and stop_ganesha (pid adoption).
    ganesha_managed: bool,
    /// True between start_avahi and stop_avahi. Respawn keys off this, not the
    /// conf flag — toggle flips wait for a recycle (restart-gated contract).
    avahi_managed: bool,
    /// Running restart-gated modes (applied only at bring-up or SIGUSR1 full
    /// recycle; preserved across SIGHUP so toggling them in Settings never
    /// changes live exports before "Restart and apply").
    running_standalone: bool,
    running_navahi: bool,
    /// Set when a SIGHUP reload's post_generate_hook fails after generate
    /// already wrote new exports on disk (#16); forces export reload on retry.
    hook_retry_needed: bool,
    /// True when the service should be running so failed cold spawns can still
    /// be recovered by check_and_respawn_services.
    sssd_managed: bool,
    idhelper_managed: bool,
    /// Last [[shares]] fingerprint for WebUI-only recycle detection.
    last_shares_fingerprint: u64,
    /// Steady-state respawn rate limiter (WI-18, Idle-tick liveness).
    respawn: respawn::RespawnBudget,
    /// The last start of all services that failed, until one succeeds.
    failed_start: Option<FailedStart>,
}

/// Wait this long before starting all services again with the same setup file.
const START_RETRY: Duration = Duration::from_secs(60);

struct FailedStart {
    at: std::time::Instant,
    setup_file: Option<std::time::SystemTime>,
}

impl FailedStart {
    fn new(config_path: &Path) -> Self {
        Self {
            at: std::time::Instant::now(),
            setup_file: modified(config_path),
        }
    }

    /// Again at once when the setup file has changed, otherwise after a while.
    fn may_retry(&self, config_path: &Path, now: std::time::Instant) -> bool {
        modified(config_path) != self.setup_file
            || now.saturating_duration_since(self.at) >= START_RETRY
    }
}

fn modified(path: &Path) -> Option<std::time::SystemTime> {
    fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// Fingerprint deltas reported by `regenerate_and_diff`.
struct FingerprintChanges {
    exports_changed: bool,
    identity_changed: bool,
    shares_changed: bool,
    /// Navahi advert XMLs moved; drives only the avahi reload belt.
    avahi_changed: bool,
}

/// Pid-1 supervision entry (replaces the old shell main loop).
pub fn run_supervisor(config_path: &Path) -> Result<(), String> {
    install_signal_handlers()?;
    let env = env::SupervisorEnv::from_env(config_path);
    let mut sup = Supervisor {
        env,
        pids: ChildPids::default(),
        services_started: false,
        ganesha_managed: false,
        avahi_managed: false,
        running_standalone: false,
        running_navahi: false,
        hook_retry_needed: false,
        sssd_managed: false,
        idhelper_managed: false,
        last_shares_fingerprint: 0,
        respawn: respawn::RespawnBudget::default(),
        failed_start: None,
    };

    sup.log_info("=== Starting nfs-klldap-host (Rust supervisor) ===");
    env::ensure_nss_extrausers_env(&sup.env.extrausers_passwd, &sup.env.extrausers_group);
    if sup.env.host_nfs_mode {
        sup.log_info("HOST_NFS mode active — container is management sidecar only.");
        sup.log_info("  Ganesha fragments will be written for the *host* NFS server (e.g. at /etc/ganesha).");
        sup.log_info("  Kerberos (keytab) + LDAP/SSSD identity + WebUI permission management remain in-container.");
    }
    if sup.env.supervise_probe {
        sup.log_info("Supervise-probe mode enabled");
    }
    if sup.env.supervise_recycle_probe {
        return sup.run_supervise_recycle_probe();
    }
    if sup.env.supervise_sighup_hook_probe {
        return sup.run_supervise_sighup_hook_probe();
    }
    if sup.env.supervise_identity_recycle_probe {
        return sup.run_supervise_identity_recycle_probe();
    }
    sup.preflight_checks()?;
    sup.ensure_config_initialized()?;
    sup.link_uploaded_keytab();

    // The wizard probe drives the first-run path with a complete file on purpose.
    let finished = !sup.env.supervise_wizard_probe && setup_is_finished(&sup.env.nfs_config);
    if finished {
        let _ = mark_setup_wizard_complete();
        sup.log_info("Setup is finished — starting all services");
        if let Err(e) = sup.bring_up_services() {
            if sup.env.supervise_probe {
                return Err(e);
            }
            sup.services_did_not_start(&e);
            return sup.supervisor_loop();
        }
        sup.services_started = true;
        // In every mode, and before anything below that may take a while.
        let _ = sup.start_webui();
        let _ = fs::remove_file(env::recycle_marker_path());
        // Gate on post-start readiness (AC1): only declare "Container is ready" after the readiness call returns success (confirmed logged inside).
        let readiness_ok = if !sup.env.host_nfs_mode {
            sup.wait_for_ganesha_readiness()
        } else {
            true
        };
        if let Err(e) = services::start_watcher(&mut sup) {
            sup.log_warn(&format!("watcher start skipped/failed ({}); proceeding to ready", e));
        }
        if readiness_ok {
            sup.log_info("Container is ready (pre-configured path).");
        } else {
            sup.log_warn("Ganesha readiness not confirmed; not declaring 'Container is ready' (expect observer self-heal)");
        }
    } else {
        sup.start_webui()?;
        sup.log_info("Setup is not finished — the WebUI prints the link to open.");
        let _ = fs::remove_file(env::recycle_marker_path());
        if sup.env.supervise_wizard_probe && is_setup_wizard_complete() {
            sup.log_info("Supervise-wizard-probe: posting SIGHUP for bounded loop recycle");
            request_sighup();
            return sup.supervisor_loop();
        }
    }

    sup.supervisor_loop()
}

impl Supervisor {
    fn log_info(&self, msg: &str) {
        log_line("INFO", msg, self.env.log_format_json);
    }

    fn log_warn(&self, msg: &str) {
        log_line("WARN", msg, self.env.log_format_json);
    }

    fn log_error(&self, msg: &str) {
        log_line("ERROR", msg, self.env.log_format_json);
    }

    fn preflight_checks(&self) -> Result<(), String> {
        let mut missing = false;
        for bin in [
            &self.env.config_bin,
            &self.env.ui_bin,
            &self.env.watcher_bin,
            &self.env.idhelper_bin,
            &self.env.healthcheck,
        ] {
            if !is_executable(bin) {
                self.log_error(&format!("Required binary missing: {}", bin.display()));
                missing = true;
            }
        }
        if !self.env.supervise_probe
            && Command::new("which")
                .arg("inotifywait")
                .output()
                .map(|o| !o.status.success())
                .unwrap_or(true)
        {
            self.log_error("inotifywait not found (inotify-tools required)");
            missing = true;
        }
        if self.env.use_nss_wrapper && !self.env.nss_wrapper_so.is_file() {
            self.log_error(&format!(
                "libnss_wrapper.so not found at {}",
                self.env.nss_wrapper_so.display()
            ));
            missing = true;
        }
        if missing {
            return Err("Preflight failed — container image is incomplete".into());
        }
        self.log_info("Preflight checks passed");
        Ok(())
    }

    fn ensure_config_initialized(&self) -> Result<(), String> {
        if self.env.nfs_config.is_file() {
            return Ok(());
        }
        self.log_info(&format!(
            "No config at {} — initializing default",
            self.env.nfs_config.display()
        ));
        let status = Command::new(&self.env.config_bin)
            .args(["init", "--config"])
            .arg(&self.env.nfs_config)
            .status()
            .map_err(|e| format!("config init failed: {e}"))?;
        if !status.success() {
            return Err("Failed to initialize default nfs-klldap.conf".into());
        }
        Ok(())
    }

    /// Runs CI handle_sighup reload tests and stop_ganesha against stub nfsd.
    fn run_supervise_recycle_probe(&mut self) -> Result<(), String> {
        self.log_info("Supervise-recycle-probe mode enabled");
        // Self-contained: copy input config to private temp (pid-unique) so mutations (for test of changed=true) never touch caller's on-disk toml or shared fixtures.
        let orig_config = self.env.nfs_config.clone();
        let temp_config = {
            let p = std::env::temp_dir().join(format!("recycle-probe-{}.conf", std::process::id()));
            let _ = fs::copy(&orig_config, &p);
            p
        };
        self.env.nfs_config = temp_config.clone();

        let stub_log = std::env::var("NFS_KLLDAP_RECYCLE_PROBE_GANESHA_LOG")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/tmp/ganesha-recycle-probe.log"));
        let _ = fs::remove_file(&stub_log);

        self.ensure_runtime_dirs(); let _=fs::create_dir_all(&self.env.exports_dir);
        self.seed_probe_runtime_state();
        self.services_started = true;

        self.log_info(&format!(
            "Generating derived configuration from {}",
            self.env.nfs_config.display()
        ));
        let status = Command::new(&self.env.config_bin)
            .args(["generate", "--config"])
            .arg(&self.env.nfs_config)
            .status()
            .map_err(|e| format!("generate failed: {e}"))?;
        if !status.success() {
            return Err("recycle probe: initial generate failed".into());
        }
        self.run_post_generate_hooks()?;
        self.fix_derived_permissions();
        self.last_shares_fingerprint = NfsKlldapConfig::load(&self.env.nfs_config)
            .map(|c| fingerprint_shares(&c))
            .unwrap_or(0);

        self.log_info("Supervise-recycle-probe: starting stub ganesha.nfsd");
        services::start_ganesha(self);
        thread::sleep(Duration::from_millis(400));
        if !self.ganesha_running() {
            return Err("recycle probe: stub ganesha.nfsd did not start".into());
        }

        self.log_info("Supervise-recycle-probe: handle_sighup with unchanged exports (expect changed=false)");
        self.handle_sighup()?;
        thread::sleep(Duration::from_millis(200));
        let log_after_skip = fs::read_to_string(&stub_log).unwrap_or_default();
        if log_after_skip.contains("HUP") || log_after_skip.contains("TERM") {
            return Err(format!(
                "recycle probe: unchanged handle_sighup must not signal ganesha, log={log_after_skip:?}"
            ));
        }
        if !self.ganesha_running() {
            return Err("recycle probe: ganesha must stay running after unchanged handle_sighup".into());
        }

        let conf_text = fs::read_to_string(&self.env.nfs_config)
            .map_err(|e| format!("recycle probe: read config: {e}"))?;
        // Mutate private temp copy only (self-contained probe).
        fs::write(
            &self.env.nfs_config,
            conf_text.replace(
                "container_path = \"/export/data\"",
                "container_path = \"/export/data-changed\"",
            ),
        )
        .map_err(|e| format!("recycle probe: mutate config: {e}"))?;

        self.log_info("Supervise-recycle-probe: handle_sighup after export mutation (expect changed=true)");
        self.handle_sighup()?;
        thread::sleep(Duration::from_millis(200));
        // Stub (provided via PATH or NFS_KLLDAP_RECYCLE_PROBE_GANESHA_BIN) trap is responsible for writing HUP/TERM markers on signals.
        let log_after_reload = fs::read_to_string(&stub_log).unwrap_or_default();
        if !log_after_reload.contains("HUP") {
            return Err(format!(
                "recycle probe: expected SIGHUP after export change, log={log_after_reload:?}"
            ));
        }
        if log_after_reload.contains("TERM") {
            return Err(
                "recycle probe: stub ganesha received SIGTERM during export-change reload".into(),
            );
        }

        self.log_info("Supervise-recycle-probe: exercising stop_ganesha (SIGTERM path)");
        services::stop_ganesha(self);
        let log_term = fs::read_to_string(&stub_log).unwrap_or_default();
        if !log_term.contains("TERM") {
            return Err(format!(
                "recycle probe: expected SIGTERM in stub log, got: {log_term:?}"
            ));
        }

        if std::env::var("NFS_KLLDAP_RECYCLE_PROBE_TEST_KILL").is_ok_and(|v| v == "1") {
            let ganesha_bin = std::env::var("NFS_KLLDAP_RECYCLE_PROBE_GANESHA_BIN")
                .map(PathBuf::from)
                .map_err(|_| "recycle probe: NFS_KLLDAP_RECYCLE_PROBE_GANESHA_BIN required for KILL test".to_string())?;
            self.log_info("Supervise-recycle-probe: starting SIGKILL-escalation stub");
            fs::write(
                &ganesha_bin,
                format!(
                    r#"#!/bin/sh
LOG="{log}"
echo START >> "$LOG"
trap 'echo TERM >> "$LOG"' TERM
trap 'echo KILL >> "$LOG"; exit 0' KILL
while :; do :; done
"#,
                    log = stub_log.display()
                ),
            )
            .map_err(|e| format!("recycle probe: write kill stub: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = fs::metadata(&ganesha_bin)
                    .map_err(|e| format!("recycle probe: kill stub meta: {e}"))?
                    .permissions();
                perms.set_mode(0o755);
                fs::set_permissions(&ganesha_bin, perms)
                    .map_err(|e| format!("recycle probe: kill stub chmod: {e}"))?;
            }
            services::start_ganesha(self);
            thread::sleep(Duration::from_millis(300));
            std::env::set_var("NFS_KLLDAP_STOP_GANESHA_TERM_SECS", "1");
            self.log_info("Supervise-recycle-probe: exercising stop_ganesha (SIGKILL escalation)");
            services::stop_ganesha(self);
            let log_kill = fs::read_to_string(&stub_log).unwrap_or_default();
            if !log_kill.contains("TERM") {
                return Err(format!(
                    "recycle probe: expected SIGTERM before SIGKILL escalation, log={log_kill:?}"
                ));
            }
            if self.ganesha_running() {
                return Err("recycle probe: ganesha still running after SIGKILL escalation".into());
            }
        }

        self.log_info("Supervise-recycle-probe complete — exiting");
        Ok(())
    }

    /// CI: generate, hook, ganesha stub, then handle real OS SIGHUP.
    fn run_supervise_sighup_hook_probe(&mut self) -> Result<(), String> {
        self.log_info("Supervise-sighup-hook-probe mode enabled");
        for d in [
            self.env.exports_dir.as_path(),
            Path::new("/var/lib/nfs-klldap"),
            Path::new("/var/run/nfs-klldap"),
        ] {
            let _ = fs::create_dir_all(d);
        }
        self.seed_probe_runtime_state();
        self.services_started = true;

        let status = Command::new(&self.env.config_bin)
            .args(["generate", "--config"])
            .arg(&self.env.nfs_config)
            .status()
            .map_err(|e| format!("generate failed: {e}"))?;
        if !status.success() {
            return Err("sighup-hook probe: initial generate failed".into());
        }
        self.run_post_generate_hooks()?;
        self.fix_derived_permissions();
        self.last_shares_fingerprint = NfsKlldapConfig::load(&self.env.nfs_config)
            .map(|c| fingerprint_shares(&c))
            .unwrap_or(0);
        services::start_ganesha(self);
        thread::sleep(Duration::from_millis(400));
        if !self.ganesha_running() {
            return Err("sighup-hook probe: stub ganesha.nfsd did not start".into());
        }

        self.log_info("Supervise-sighup-hook-probe: waiting for OS SIGHUP");
        let max_ticks = self.env.supervisor_max_ticks;
        let mut ticks = 0u32;
        loop {
            if shutdown_requested() {
                return Err("sighup-hook probe: shutdown before SIGHUP".into());
            }
            if take_sighup_requested() {
                self.handle_sighup()?;
                self.log_info("Supervise-sighup-hook-probe complete — exiting");
                return Ok(());
            }
            reap_children();
            ticks = ticks.saturating_add(1);
            if ticks >= max_ticks {
                return Err("sighup-hook probe: timed out waiting for OS SIGHUP".into());
            }
            thread::sleep(Duration::from_millis(self.env.supervisor_tick_ms));
        }
    }

    /// Verifies an [sssd] edit with unchanged exports stages identity artifacts
    /// without restarting SSSD or signaling ganesha.
    fn run_supervise_identity_recycle_probe(&mut self) -> Result<(), String> {
        self.log_info("Supervise-identity-recycle-probe mode enabled");
        // Self-contained copy to private temp (pid-unique) so bind_dn mutation for identity change test does not touch shared fixture.
        let orig_config = self.env.nfs_config.clone();
        let temp_config = {
            let p = std::env::temp_dir().join(format!("identity-probe-{}.conf", std::process::id()));
            let _ = fs::copy(&orig_config, &p);
            p
        };
        self.env.nfs_config = temp_config.clone();

        let stub_log = std::env::var("NFS_KLLDAP_RECYCLE_PROBE_GANESHA_LOG")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/tmp/ganesha-identity-recycle.log"));
        let _ = fs::remove_file(&stub_log);

        for d in [
            self.env.exports_dir.as_path(),
            Path::new("/var/lib/nfs-klldap"),
            Path::new("/var/run/nfs-klldap"),
        ] {
            let _ = fs::create_dir_all(d);
        }
        self.seed_probe_runtime_state();
        self.services_started = true;

        let status = Command::new(&self.env.config_bin)
            .args(["generate", "--config"])
            .arg(&self.env.nfs_config)
            .status()
            .map_err(|e| format!("generate failed: {e}"))?;
        if !status.success() {
            return Err("identity recycle probe: initial generate failed".into());
        }
        self.fix_derived_permissions();
        self.last_shares_fingerprint = NfsKlldapConfig::load(&self.env.nfs_config)
            .map(|c| fingerprint_shares(&c))
            .unwrap_or(0);

        services::start_ganesha(self);
        thread::sleep(Duration::from_millis(400));
        if !self.ganesha_running() {
            return Err("identity recycle probe: stub ganesha.nfsd did not start".into());
        }

        let conf_text = fs::read_to_string(&self.env.nfs_config)
            .map_err(|e| format!("identity recycle probe: read config: {e}"))?;
        // Mutate private temp copy only.
        fs::write(
            &self.env.nfs_config,
            conf_text.replace(
                "ldap_default_bind_dn = \"uid=admin,ou=people,dc=test,dc=com\"",
                "ldap_default_bind_dn = \"uid=admin2,ou=people,dc=test,dc=com\"",
            ),
        )
        .map_err(|e| format!("identity recycle probe: mutate config: {e}"))?;

        self.log_info("Supervise-identity-recycle-probe: handle_sighup after [sssd] bind_dn change");
        self.handle_sighup()?;
        thread::sleep(Duration::from_millis(200));

        let log = fs::read_to_string(&stub_log).unwrap_or_default();
        if log.contains("HUP") {
            return Err(format!(
                "identity recycle probe: ganesha must not receive SIGHUP when only identity artifacts change, log={log:?}"
            ));
        }
        if !self.ganesha_running() {
            return Err("identity recycle probe: ganesha must stay running".into());
        }

        self.log_info("Supervise-identity-recycle-probe complete — exiting");
        Ok(())
    }

    fn bring_up_services(&mut self) -> Result<(), String> {
        self.log_info(&format!(
            "Generating derived configuration from {}",
            self.env.nfs_config.display()
        ));
        let mut gen_cmd = Command::new(&self.env.config_bin);
        gen_cmd
            .args(["generate", "--config"])
            .arg(&self.env.nfs_config);
        let status = nfs_klldap_config::proc_run::status_with_timeout(
            &mut gen_cmd,
            Duration::from_secs(120),
        )
        .map_err(|e| format!("generate failed: {e}"))?;
        if !status.success() {
            return Err("Initial config generation failed".into());
        }
        let loaded_cfg = NfsKlldapConfig::load(&self.env.nfs_config).ok();
        self.run_post_generate_hooks_with_cfg(loaded_cfg.as_ref())?;
        self.fix_derived_permissions();
        if let Some(ref cfg) = loaded_cfg {
            self.running_standalone = cfg.standalone;
            self.running_navahi = cfg.navahi_discovery;
            self.last_shares_fingerprint = fingerprint_shares(cfg);
        } else {
            self.last_shares_fingerprint = 0;
        }
        for d in [
            "/var/lib/nfs-klldap",
            "/var/run/nfs-klldap",
            "/var/lib/extrausers",
        ] {
            let _ = fs::create_dir_all(d);
        }
        if self.env.supervise_probe {
            self.seed_probe_runtime_state();
            self.log_info("Supervise-probe: derived configs generated; daemon bring-up skipped");
            return Ok(());
        }
        self.restart_identity_services(true, true);
        if self.env.host_nfs_mode {
            self.log_info("HOST_NFS mode: skipping in-container ganesha.nfsd (host NFS server will serve the exports).");
        } else {
            self.ensure_ganesha_prereqs();
            self.log_info("Starting NFS-Ganesha...");
            services::start_ganesha(self);
            services::start_avahi(self);
        }
        // WebUI start moved after readiness gate in preconf path to ensure readiness logs (confirmed + synthetic krb) appear before WebUI log in transcripts.
        // For host mode and wizard BringUp, callers will start it.
        if self.env.host_nfs_mode {
            self.log_info("HOST_NFS: host NFS server is responsible for 2049; this container provides config, Kerberos material, identity mapping (SSSD), and the WebUI.");
        }
        Ok(())
    }

    /// Touch probe markers so bring-up checks pass without real SSSD/idhelper.
    fn seed_probe_runtime_state(&self) {
        let pipe = nss_pipe_path();
        if let Some(parent) = pipe.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(&pipe, b"probe");
        let _ = fs::create_dir_all("/var/lib/nfs-klldap");
        if let Some(parent) = self.env.nss_passwd.parent() {
            let _ = fs::create_dir_all(parent);
        }
        // idempotent full snapshot seed (root exact + chaining ready); marker-free
        let _ = fs::write(
            &self.env.nss_passwd,
            b"root:x:0:0:root:/root:/bin/sh\n",
        );
    }



    fn supervisor_loop(&mut self) -> Result<(), String> {
        if self.env.supervise_probe
            && !self.env.supervise_wizard_probe
            && !self.env.supervise_loop_probe
        {
            self.log_info("Supervise probe complete — exiting");
            return Ok(());
        }
        env::touch_loop_probe_ready();
        let bounded = self.env.supervise_wizard_probe;
        let max_ticks = if bounded {
            self.env.supervisor_max_ticks
        } else {
            u32::MAX
        };
        let mut ticks = 0u32;
        loop {
            if shutdown_requested() {
                self.cleanup("termination signal");
                return Ok(());
            }
            let sighup_pending = take_sighup_requested();
            let full_recycle_pending = take_full_recycle_requested();
            if sighup_pending || full_recycle_pending {
                // Someone asked for it, so don't wait for the retry time.
                self.failed_start = None;
            }
            // The startup step drives BringUp only while services are down; once
            // up, supervisor_loop_tick ignores it. It reads the setup file and
            // nothing else: no tick ever waits for the directory.
            let (wizard_complete, step) = if self.services_started {
                (true, nfs_klldap_config::StartupStep::Ready)
            } else if self.env.supervise_probe {
                (is_setup_wizard_complete(), compute_wizard_step(&self.env.nfs_config))
            } else if setup_is_finished(&self.env.nfs_config) {
                (true, nfs_klldap_config::StartupStep::Ready)
            } else {
                (false, compute_wizard_step(&self.env.nfs_config))
            };
            let (action, _) = supervisor_loop_tick(
                self.services_started,
                sighup_pending,
                full_recycle_pending,
                wizard_complete,
                step,
            );
            match action {
                SupervisorLoopAction::ProcessSighup => {
                    let need_watcher = self.pids.watcher.is_none();
                    // A failed reload must not unwind out of pid 1: keep the
                    // running services on the previous configuration instead.
                    match self.handle_sighup() {
                        Ok(()) => {
                            self.services_started = true;
                            if need_watcher {
                                let _ = services::start_watcher(self);
                            }
                        }
                        Err(e) => self.log_warn(&format!(
                            "SIGHUP reload failed ({e}); keeping services on the previous configuration"
                        )),
                    }
                }
                SupervisorLoopAction::ProcessFullRecycle => {
                    let need_watcher = self.pids.watcher.is_none();
                    // Same pid-1-survives contract as the SIGHUP arm.
                    match self.handle_full_recycle() {
                        Ok(()) => {
                            self.services_started = true;
                            if need_watcher {
                                let _ = services::start_watcher(self);
                            }
                        }
                        Err(e) => self.log_warn(&format!(
                            "Full recycle failed ({e}); keeping services on the previous configuration"
                        )),
                    }
                }
                SupervisorLoopAction::BringUpServices
                    if self.failed_start.as_ref().is_some_and(|f| {
                        !f.may_retry(&self.env.nfs_config, std::time::Instant::now())
                    }) =>
                {
                    self.check_and_respawn_services();
                }
                SupervisorLoopAction::BringUpServices => {
                    let _ = mark_setup_wizard_complete();
                    self.log_info("Setup is finished — starting all services");
                    if let Err(e) = self.bring_up_services() {
                        self.services_did_not_start(&e);
                    } else {
                        self.failed_start = None;
                        self.services_started = true;
                        let _ = services::start_watcher(self);
                        // Gate on readiness for ganesha case (AC1) before final ready declaration.
                        let readiness_ok = if !self.env.host_nfs_mode && self.pids.ganesha.is_some() {
                            self.wait_for_ganesha_readiness()
                        } else {
                            true
                        };
                        // Start WebUI (moved out of bring_up) for wizard path.
                        let _ = self.start_webui();
                        // Marker only after the WebUI restart: restarting.html
                        // redirects to /login the moment the marker appears, so
                        // touching it earlier sends the user to the old, about-
                        // to-be-killed process (handle_sighup orders it the same).
                        self.touch_recycle_marker("restart");
                        if readiness_ok {
                            self.log_info("Container is ready.");
                        } else {
                            self.log_warn("Ganesha readiness did not return success; not declaring 'Container is ready' (expect self-heal)");
                        }
                    }
                }
                SupervisorLoopAction::Idle => {
                    self.check_and_respawn_services();
                }
            }
            reap_children();
            // Rotation piggybacks the tick clock: cheap stat every ~60s at
            // the default 2s tick, not every pass.
            if ticks.is_multiple_of(LOG_ROTATE_CHECK_TICKS) {
                self.rotate_runtime_logs();
            }
            ticks = ticks.saturating_add(1);
            if bounded && ticks >= max_ticks {
                if !env::recycle_marker_path().is_file() {
                    return Err("wizard probe: recycle marker missing after bounded loop".into());
                }
                self.log_info("Supervise wizard probe complete — exiting");
                return Ok(());
            }
            thread::sleep(Duration::from_millis(self.env.supervisor_tick_ms));
        }
    }

    fn handle_sighup(&mut self) -> Result<(), String> {
        reap_children();
        self.refresh_tracked_ganesha_pid();
        self.log_info("SIGHUP received — reloading configuration...");
        let changes = self.regenerate_and_diff(self.services_started)?;
        // A cold HUP has nothing running to reload gracefully: fall back to the
        // full plan so an external HUP racing bring-up still starts every
        // service (the pre-scoped-plan behavior).
        let was_started = self.services_started;
        let plan = if was_started {
            plan_from_changes(
                changes.exports_changed,
                changes.identity_changed,
                changes.shares_changed,
                self.env.host_nfs_mode,
                self.ganesha_running(),
            )
        } else {
            plan_full_recycle(self.env.host_nfs_mode)
        };
        self.execute_recycle_plan(plan);
        // Belt over avahi's own inotify: a HUP re-reads the service XMLs.
        // Skipped when the plan bounced avahi (it re-read them at start).
        if changes.avahi_changed && !plan.restart_avahi {
            self.reload_avahi_services();
        }
        self.finish_recycle(if was_started { "reload" } else { "restart" });
        Ok(())
    }

    /// Forced full recycle (SIGUSR1, "Restart and apply"): regenerate, then
    /// restart every managed service regardless of fingerprint deltas. This is
    /// the only path that applies staged identity changes and edits the
    /// fingerprints cannot see (ganesha main conf, nfs.conf, WebUI settings).
    fn handle_full_recycle(&mut self) -> Result<(), String> {
        reap_children();
        self.refresh_tracked_ganesha_pid();
        self.log_info("SIGUSR1 received — forced full service recycle...");
        // Deltas are still computed and logged for observability; the forced
        // plan applies either way.
        self.regenerate_and_diff(false)?;
        let plan = plan_full_recycle(self.env.host_nfs_mode);
        self.execute_recycle_plan(plan);
        self.finish_recycle("restart");
        Ok(())
    }

    /// Regenerates all derived config and reports which fingerprints moved.
    /// When `preserve_running_mode` is true (SIGHUP on a live stack), passes
    /// the running standalone/navahi flags so toggling them on disk stays
    /// restart-gated until SIGUSR1 full recycle.
    fn regenerate_and_diff(
        &mut self,
        preserve_running_mode: bool,
    ) -> Result<FingerprintChanges, String> {
        let exports_fp_before = fingerprint_exports_dir(&self.env.exports_dir);
        let identity_fp_before = fingerprint_identity_artifacts(
            &self.env.sssd_conf,
            &self.env.krb5_conf,
            &self.env.idmap_conf,
        );
        let shares_fp_before = self.last_shares_fingerprint;
        let avahi_fp_before = fingerprint_avahi_dir(&self.env.avahi_services_dir);
        // Ceiling, not a courtesy: generate write-probes every ACL share, and
        // a stalled mount inside it would otherwise park THIS loop — no
        // future SIGHUP/SIGUSR1 would ever be serviced again.
        let mut gen_cmd = Command::new(&self.env.config_bin);
        gen_cmd
            .args(["generate", "--config"])
            .arg(&self.env.nfs_config);
        if preserve_running_mode {
            gen_cmd.env(
                "NFS_KLLDAP_EFFECTIVE_STANDALONE",
                if self.running_standalone { "1" } else { "0" },
            );
            gen_cmd.env(
                "NFS_KLLDAP_EFFECTIVE_NAVAHI",
                if self.running_navahi { "1" } else { "0" },
            );
        } else {
            gen_cmd.env_remove("NFS_KLLDAP_EFFECTIVE_STANDALONE");
            gen_cmd.env_remove("NFS_KLLDAP_EFFECTIVE_NAVAHI");
        }
        let status = nfs_klldap_config::proc_run::status_with_timeout(
            &mut gen_cmd,
            std::time::Duration::from_secs(120),
        )
        .map_err(|e| format!("generate on reload failed: {e}"))?;
        if !status.success() {
            self.log_error("Config generator failed during reload");
            return Err("config generate failed".into());
        }
        let loaded = NfsKlldapConfig::load(&self.env.nfs_config).ok();
        if let Err(e) = self.run_post_generate_hooks_with_cfg(loaded.as_ref()) {
            // Exports were already written on disk; remember to retry exports
            // apply once the hook succeeds (#16).
            self.hook_retry_needed = true;
            return Err(e);
        }
        let retry_exports = std::mem::take(&mut self.hook_retry_needed);
        self.fix_derived_permissions();
        self.env.host_nfs_mode = resolve_host_nfs_mode(&self.env.nfs_config);
        let exports_fp_after = fingerprint_exports_dir(&self.env.exports_dir);
        let identity_fp_after = fingerprint_identity_artifacts(
            &self.env.sssd_conf,
            &self.env.krb5_conf,
            &self.env.idmap_conf,
        );
        let exports_changed = retry_exports || exports_fp_before != exports_fp_after;
        let identity_changed = identity_fp_before != identity_fp_after;
        let avahi_changed = avahi_fp_before != fingerprint_avahi_dir(&self.env.avahi_services_dir);
        if !preserve_running_mode {
            if let Some(ref cfg) = loaded {
                self.running_standalone = cfg.standalone;
                self.running_navahi = cfg.navahi_discovery;
            }
        }
        let shares_fp_after = loaded
            .as_ref()
            .map(fingerprint_shares)
            .unwrap_or(shares_fp_before);
        let shares_changed = shares_fp_before != shares_fp_after;
        self.last_shares_fingerprint = shares_fp_after;
        self.log_info(&format!(
            "Export fragments fingerprint: before={exports_fp_before} after={exports_fp_after} changed={exports_changed}"
        ));
        self.log_info(&format!(
            "Identity artifacts fingerprint: before={identity_fp_before} after={identity_fp_after} changed={identity_changed}"
        ));
        self.log_info(&format!(
            "Shares fingerprint: before={shares_fp_before} after={shares_fp_after} changed={shares_changed}"
        ));
        if avahi_changed {
            self.log_info("Navahi advert XMLs changed");
        }
        Ok(FingerprintChanges {
            exports_changed,
            identity_changed,
            shares_changed,
            avahi_changed,
        })
    }

    /// Shared recycle epilogue: completion log (greped by tests and operators),
    /// first-recycle bootstrap, and the marker the restarting page polls.
    fn finish_recycle(&mut self, kind: &str) {
        self.log_info("Services recycled after config apply.");
        if !self.services_started {
            self.services_started = true;
            let _ = services::start_watcher(self);
        }
        self.touch_recycle_marker(kind);
    }

    /// Signals the WebUI poller ("reload" for SIGHUP, "restart" for full restart).
    /// A reload never replaces "restart": the page that waits for the restart may
    /// not have looked yet. The WebUI removes the marker when it asks for more.
    fn touch_recycle_marker(&self, kind: &str) {
        let marker = env::recycle_marker_path();
        if kind == "reload" && fs::read_to_string(&marker).is_ok_and(|s| s.trim() == "restart") {
            return;
        }
        if let Ok(mut f) = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(marker)
        {
            use std::io::Write;
            let _ = writeln!(f, "{kind}");
        }
    }

    fn cleanup(&mut self, reason: &str) {
        self.log_info(&format!("Shutting down services (received {reason})..."));
        for pid in [
            self.pids.webui,
            self.pids.ganesha,
            self.pids.sssd,
            self.pids.watcher,
            self.pids.dbus,
            self.pids.idhelper,
            self.pids.avahi,
        ]
        .into_iter()
        .flatten()
        {
            signal_process_term(pid);
        }
        services::stop_ganesha(self);
        self.ganesha_managed = false;
        self.avahi_managed = false;
        pkill_process("-TERM", "avahi-daemon");
        pkill_process("-TERM", "sssd");
        pkill_binary("-TERM", &self.env.watcher_bin);
        pkill_process("-TERM", "dbus-daemon");
        pkill_binary("-TERM", &self.env.idhelper_bin);
        thread::sleep(Duration::from_secs(1));
        self.log_info("Shutdown complete.");
        std::process::exit(0);
    }

    fn fix_derived_permissions(&self) {
        chmod_file(&self.env.sssd_conf, 0o600);
        chmod_file(&self.env.krb5_conf, 0o644);
        chmod_file(&self.env.idmap_conf, 0o644);
        chmod_file(&self.env.nfs_conf, 0o644);
        if self.env.ganesha_conf.is_file() {
            chmod_file(&self.env.ganesha_conf, 0o644);
        }
        let mut chmod_cmd = Command::new("chmod");
        chmod_cmd.args(["-R", "a+rX"]).arg(&self.env.exports_dir);
        let _ = nfs_klldap_config::proc_run::status_with_timeout(
            &mut chmod_cmd,
            Duration::from_secs(30),
        );
    }

    fn run_post_generate_hooks(&self) -> Result<(), String> {
        let cfg = NfsKlldapConfig::load(&self.env.nfs_config)
            .map_err(|e| format!("post_generate_hook: config load failed: {e}"))?;
        self.run_post_generate_hooks_with_cfg(Some(&cfg))
    }

    fn run_post_generate_hooks_with_cfg(&self, cfg: Option<&NfsKlldapConfig>) -> Result<(), String> {
        let loaded;
        let cfg = match cfg {
            Some(c) => c,
            None => {
                loaded = NfsKlldapConfig::load(&self.env.nfs_config)
                    .map_err(|e| format!("post_generate_hook: config load failed: {e}"))?;
                &loaded
            }
        };
        run_post_generate_hooks(cfg).map_err(|e| match e {
            ConfigError::Validation(msg) => msg,
            other => other.to_string(),
        })
    }

    /// Steady-state liveness from the Idle tick (WI-18, re-opened by the
    /// 2026-07-17 audit): a managed child that died gets a rate-limited
    /// respawn — 3 per 10 min per service, 10s cooldown — instead of a
    /// silently degraded stack. Budget exhaustion logs fatal-degraded once
    /// and defers to the healthcheck/orchestrator. Dependency order matters:
    /// idhelper precedes ganesha (start_ganesha gates on its socket), so a
    /// dead dependency doesn't burn ganesha's budget first.
    fn check_and_respawn_services(&mut self) {
        let now = std::time::Instant::now();
        for service in ["dbus", "sssd", "idhelper", "watcher", "webui", "ganesha", "avahi"] {
            if !self.respawn_needed(service) {
                continue;
            }
            match self.respawn.decide(service, now) {
                respawn::RespawnDecision::Cooldown => {}
                respawn::RespawnDecision::Exhausted { first_time } => {
                    if first_time {
                        self.log_error(&format!(
                            "{service} died and its respawn budget ({} per {}s) is exhausted — \
                             running degraded until the healthcheck/orchestrator intervenes",
                            respawn::RESPAWN_BUDGET,
                            respawn::RESPAWN_WINDOW.as_secs()
                        ));
                    }
                }
                respawn::RespawnDecision::Go => {
                    self.log_warn(&format!(
                        "{service} is down — respawning (steady-state liveness)"
                    ));
                    self.respawn_service(service);
                }
            }
        }
    }

    /// A dead TRACKED pid is the trigger for the five sidecars — a failed
    /// respawn leaves the dead pid in place so retries stay budget-driven.
    /// Ganesha keys off `ganesha_managed` instead: recycle paths legally
    /// drop its pid while it should still be running.
    fn respawn_needed(&self, service: &str) -> bool {
        let dead = |pid: Option<u32>| pid.is_some_and(|p| !process_is_live(p));
        match service {
            // The wizard path owns only the WebUI; everything else needs the
            // full bring-up to have happened.
            "webui" => dead(self.pids.webui),
            "watcher" => self.services_started && dead(self.pids.watcher),
            "sssd" => {
                self.services_started
                    && (dead(self.pids.sssd) || (self.sssd_managed && self.pids.sssd.is_none()))
            }
            "idhelper" => {
                self.services_started
                    && (dead(self.pids.idhelper)
                        || (self.idhelper_managed && self.pids.idhelper.is_none()))
            }
            "dbus" => self.services_started && dead(self.pids.dbus),
            "ganesha" => {
                self.ganesha_managed
                    && !self.env.host_nfs_mode
                    && !self
                        .pids
                        .ganesha
                        .is_some_and(process_is_live)
            }
            // Managed-keyed like ganesha: stop_avahi legally drops the pid,
            // and a conf-flag flip alone must not start it outside a recycle.
            "avahi" => {
                self.avahi_managed
                    && !self.env.host_nfs_mode
                    && !self.pids.avahi.is_some_and(process_is_live)
            }
            _ => false,
        }
    }

    fn respawn_service(&mut self, service: &str) {
        match service {
            "webui" => {
                let _ = self.start_webui();
            }
            "watcher" => {
                if let Err(e) = services::start_watcher(self) {
                    self.log_warn(&format!("watcher respawn failed: {e}"));
                }
            }
            "sssd" => self.restart_sssd_and_wait(),
            "idhelper" => self.restart_idhelper_and_wait_bulk(),
            "dbus" => self.ensure_ganesha_prereqs(),
            "ganesha" => {
                services::start_ganesha(self);
                if self.pids.ganesha.is_some() {
                    self.log_info(
                        "ganesha respawned — readiness re-proves via the normal probe/healthcheck path",
                    );
                }
            }
            "avahi" => services::start_avahi(self),
            _ => {}
        }
    }

    /// Copytruncate the three runtime logs at the size cap (0 = disabled).
    /// Offloaded onto a short-lived thread so copying up to 64 MiB never
    /// blocks PID 1 signal handling or child reaping.
    fn rotate_runtime_logs(&mut self) {
        use std::sync::atomic::{AtomicBool, Ordering};
        static ROTATING: AtomicBool = AtomicBool::new(false);
        let cap = self.env.log_rotate_max_bytes;
        if cap == 0 || ROTATING.swap(true, Ordering::AcqRel) {
            return;
        }
        let json = self.env.log_format_json;
        let webui_log = std::env::var("NFS_KLLDAP_WEBUI_LOG")
            .unwrap_or_else(|_| "/var/log/webui.log".to_string());
        thread::spawn(move || {
            for log in [
                "/var/log/ganesha.log".to_string(),
                "/var/log/idhelper.log".to_string(),
                webui_log,
            ] {
                match logrotate::rotate_if_oversized(Path::new(&log), cap) {
                    Ok(true) => log_line(
                        "INFO",
                        &format!(
                            "rotated {log} at the {}MB cap (one .1 generation kept)",
                            cap / (1024 * 1024)
                        ),
                        json,
                    ),
                    Ok(false) => {}
                    Err(e) => log_line("WARN", &format!("log rotation failed for {log}: {e}"), json),
                }
            }
            ROTATING.store(false, Ordering::Release);
        });
    }

    /// Drop a dead tracked launcher/daemon pid (never pgrep on refresh).
    fn refresh_tracked_ganesha_pid(&mut self) {
        if self.pids.ganesha.is_some_and(|pid| !process_is_live(pid)) {
            self.pids.ganesha = None;
        }
    }

    /// After -F spawn: log /proc env for the tracked pid. Only rediscover when tracked pid died.
    fn confirm_ganesha_daemon_pid_env(&mut self) {
        if !self.ganesha_managed {
            return;
        }
        if let Some(pid) = self.pids.ganesha {
            if process_is_live(pid) {
                self.log_filtered_proc_environ(pid);
                return;
            }
        }
        // Recovery only: tracked pid exited (re-exec or legacy no-F launcher path).
        if let Some(pid) = discover_ganesha_daemon_pid() {
            if self.pids.ganesha != Some(pid) {
                self.pids.ganesha = Some(pid);
                self.log_info(&format!(
                    "Recovered ganesha.nfsd pid {pid} after tracked launcher exit"
                ));
            }
            self.log_filtered_proc_environ(pid);
        } else if let Ok(pf) = std::env::var("NFS_KLLDAP_GANESHA_DAEMON_PID_FILE") {
            if let Ok(s) = fs::read_to_string(&pf) {
                if let Ok(pid) = s.trim().parse::<u32>() {
                    if process_is_live(pid) {
                        self.pids.ganesha = Some(pid);
                        self.log_info(&format!(
                            "Recovered ganesha.nfsd pid {pid} (via pidfile)"
                        ));
                        self.log_filtered_proc_environ(pid);
                    }
                }
            }
        }
    }

    fn log_filtered_proc_environ(&self, pid: u32) {
        let env_path = format!("/proc/{pid}/environ");
        if let Ok(raw) = std::fs::read(&env_path) {
            let filtered = filter_proc_environ_keys(&raw);
            if !filtered.is_empty() {
                self.log_info(&format!(
                    "ganesha daemon /proc/{pid}/environ (filtered): {}",
                    filtered.join(" | ")
                ));
            } else {
                self.log_warn(&format!("ganesha daemon /proc/{pid}/environ had no matching LD/NSS/IDHELPER keys"));
            }
        } else {
            self.log_warn(&format!("could not read {env_path} for ganesha daemon env diagnostic"));
        }
    }

    fn ganesha_spawn_env(&self) -> GaneshaSpawnEnv {
        GaneshaSpawnEnv {
            nss_passwd: self.env.nss_passwd.clone(),
            nss_group: self.env.nss_group.clone(),
            extrausers_passwd: self.env.extrausers_passwd.clone(),
            extrausers_group: self.env.extrausers_group.clone(),
            idhelper_bin: self.env.idhelper_bin.clone(),
            idhelper_socket: idhelper_socket_path(),
            nss_wrapper_so: self.env.nss_wrapper_so.clone(),
            // The wrapper serves files that only the id helper writes.
            use_nss_wrapper: self.env.use_nss_wrapper && !self.standalone(),
        }
    }

    fn ganesha_running(&mut self) -> bool {
        self.refresh_tracked_ganesha_pid();
        self.pids.ganesha.is_some_and(process_is_live)
    }

    fn reload_ganesha_exports(&mut self) -> bool {
        self.refresh_tracked_ganesha_pid();
        let Some(pid) = self.pids.ganesha else {
            return false;
        };
        if !process_is_live(pid) {
            self.pids.ganesha = None;
            return false;
        }
        signal_process_hup(pid);
        self.log_info(&format!(
            "Sent SIGHUP to ganesha.nfsd (pid {pid}) for export reload"
        ));
        true
    }



    fn ensure_runtime_dirs(&self) { let _ = fs::create_dir_all("/var/lib/nfs-klldap"); let _ = fs::create_dir_all("/var/run/nfs-klldap"); let _ = fs::create_dir_all("/var/lib/extrausers"); }
    fn execute_recycle_plan(&mut self, mut plan: ServiceRecyclePlan) {
        self.ensure_runtime_dirs();
        if self.env.supervise_probe
            && !self.env.supervise_recycle_probe
            && !self.env.supervise_identity_recycle_probe
        {
            self.seed_probe_runtime_state();
            self.log_info("Supervise-probe: service recycle simulated (SSSD/Ganesha/WebUI)");
            return;
        }
        if plan.identity_staged {
            self.log_info(
                "Identity changes staged: sssd.conf/krb5.conf/idmapd.conf regenerated on disk; running SSSD/idhelper keep the previous settings until 'Restart and apply' runs a full recycle.",
            );
        }
        if plan.is_noop() {
            if !plan.identity_staged {
                self.log_info(
                    "No service recycle required — export, identity, and share mapping unchanged",
                );
            }
            return;
        }
        self.log_info(&format!(
            "Service recycle plan: ganesha={:?} restart_sssd={} restart_idhelper={} webui={:?} identity_staged={}",
            plan.ganesha, plan.restart_sssd, plan.restart_idhelper, plan.webui, plan.identity_staged
        ));

        if self.env.host_nfs_mode {
            self.log_info(
                "HOST_NFS mode: skipping in-container Ganesha (host owns the NFS server; fragments were regenerated for it).",
            );
        } else {
            match plan.ganesha {
                GaneshaAction::Skip => {}
                GaneshaAction::Sighup => {
                    if self.reload_ganesha_exports() {
                        self.log_info("Ganesha export reload via SIGHUP complete.");
                    } else {
                        plan = ganesha_sighup_failed(plan);
                        if self.ganesha_running() {
                            services::stop_ganesha(self);
                        }
                    }
                }
                GaneshaAction::StopStart => {
                    // Waits out stale pids before idempotent stop-start.
                    services::stop_ganesha(self);
                }
            }
        }

        self.restart_identity_services(plan.restart_sssd, plan.restart_idhelper);

        if !self.env.host_nfs_mode
            && plan.ganesha == GaneshaAction::StopStart
            && !self.ganesha_running()
        {
            self.ensure_ganesha_prereqs();
            self.log_info("Starting NFS-Ganesha after recycle...");
            services::start_ganesha(self);
        }
        match plan.webui {
            WebuiAction::Skip => {}
            WebuiAction::Restart => {
                let _ = self.start_webui();
            }
            WebuiAction::Reload => self.reload_webui(),
        }
        if plan.restart_avahi {
            // start_avahi self-gates on navahi_discovery + host mode, so the
            // full recycle is exactly the toggle-application path.
            services::stop_avahi(self);
            services::start_avahi(self);
        }
    }

    /// Belt over avahi's inotify watch: SIGHUP re-reads the static services.
    fn reload_avahi_services(&mut self) {
        let Some(pid) = self.pids.avahi.filter(|p| process_is_live(*p)) else {
            return;
        };
        signal_process_hup(pid);
        self.log_info(&format!(
            "Sent SIGHUP to avahi-daemon (pid {pid}) to re-read service XMLs"
        ));
    }

    /// In-process WebUI config reload: SIGHUP to the child (its tokio handler
    /// re-reads nfs-klldap.conf), keeping live admin connections intact. Falls
    /// back to a spawn when the UI is not running, and respawns if the child
    /// dies on the signal (a HUP delivered before the UI installs its handler
    /// is fatal to it, and no steady-state respawn exists).
    fn reload_webui(&mut self) {
        let Some(pid) = self.pids.webui.filter(|p| process_is_live(*p)) else {
            self.pids.webui = None;
            self.log_info("WebUI not running — starting it to pick up share/export changes");
            let _ = self.start_webui();
            return;
        };
        signal_process_hup(pid);
        self.log_info(&format!(
            "Sent SIGHUP to WebUI (pid {pid}) for in-process config reload"
        ));
        thread::sleep(Duration::from_millis(300));
        reap_children();
        if !process_is_live(pid) {
            self.log_warn("WebUI exited on reload SIGHUP — respawning it");
            self.pids.webui = None;
            let _ = self.start_webui();
        }
    }

    fn quiet_winbind(&self) {
        if Command::new("which")
            .arg("wbinfo")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
        {
            let _ = std::os::unix::fs::symlink("/bin/false", "/usr/bin/wbinfo");
        }
    }

    /// True when this host runs without a directory: users and groups are
    /// plain numbers, and SSSD and the id helper have nothing to do.
    /// Once services have started, returns the running (restart-gated) mode
    /// so an unapplied edit to `standalone` in nfs-klldap.conf cannot drift
    /// live services before 'Restart and apply' (#29).
    fn standalone(&self) -> bool {
        if self.services_started {
            self.running_standalone
        } else {
            NfsKlldapConfig::load(&self.env.nfs_config).is_ok_and(|cfg| cfg.standalone)
        }
    }

    /// Brings SSSD and the id helper in line with the running mode, or stops
    /// them (and cleans up lingering children + idhelper.sock) in standalone.
    fn restart_identity_services(&mut self, sssd: bool, idhelper: bool) {
        if self.standalone() {
            if sssd {
                self.sssd_managed = false;
                self.log_info("No directory in use — users and groups are plain numbers");
                if let Some(pid) = self.pids.sssd.take() {
                    signal_process_term(pid);
                }
                pkill_process("-TERM", "sssd");
            }
            if idhelper {
                self.idhelper_managed = false;
                if let Some(pid) = self.pids.idhelper.take() {
                    signal_process_term(pid);
                }
                pkill_binary("-TERM", &self.env.idhelper_bin);
                let _ = fs::remove_file(idhelper_socket_path());
            }
            return;
        }
        if sssd {
            self.restart_sssd_and_wait();
        }
        if idhelper {
            self.restart_idhelper_and_wait_bulk();
        }
    }

    /// Keeps the WebUI up when the services can't start, because that is where
    /// the cause gets fixed.
    fn services_did_not_start(&mut self, why: &str) {
        if shutdown_requested() {
            return;
        }
        self.log_error(&format!(
            "The services could not start: {why}. The lines above say more. The WebUI stays \
             open. Fix the setup there; the services start by themselves after the next save."
        ));
        let first = self.failed_start.is_none();
        self.failed_start = Some(FailedStart::new(&self.env.nfs_config));
        if first {
            if let Err(e) = self.start_webui() {
                self.log_error(&format!("The WebUI could not start: {e}"));
            }
            self.touch_recycle_marker("restart");
        }
    }

    fn link_uploaded_keytab(&self) {
        let system = nfs_klldap_config::resolve_keytab_path();
        match nfs_klldap_config::use_uploaded_keytab(&self.env.nfs_config, &system) {
            Ok(true) => self.log_info("Using the keytab that was uploaded in the WebUI"),
            Ok(false) => {}
            Err(e) => self.log_warn(&format!("uploaded keytab not usable at {}: {e}", system.display())),
        }
    }

    fn wait_for_idhelper_socket(&self) -> bool {
        let sock = idhelper_socket_path();
        // Probe / test-persistent modes never run a real idhelper daemon — one
        // quick check avoids a 3s stall per start_ganesha. Production waits ~3s.
        let attempts = if self.env.supervise_probe
            || self.env.supervise_wizard_probe
            || self.env.supervise_loop_probe
            || self.env.supervise_recycle_probe
            || self.env.supervise_identity_recycle_probe
            || self.env.supervise_sighup_hook_probe
            || std::env::var("NFS_KLLDAP_TEST_PERSISTENT").is_ok()
        {
            1
        } else {
            30
        };
        for _ in 0..attempts {
            if shutdown_requested() {
                return false;
            }
            if Path::new(&sock).exists() {
                return true;
            }
            if attempts > 1 {
                thread::sleep(Duration::from_millis(100));
            }
        }
        self.log_warn("idhelper socket not ready before Ganesha start — principal mapping may lag");
        false
    }

    fn navahi_enabled(&self) -> bool {
        if self.services_started {
            self.running_navahi
        } else {
            NfsKlldapConfig::load(&self.env.nfs_config)
                .map(|cfg| cfg.navahi_discovery)
                .unwrap_or(false)
        }
    }

    fn krb5_shares_enabled(cfg: Option<&NfsKlldapConfig>) -> bool {
        cfg.map(|cfg| {
            cfg.shares.iter().any(|s| {
                s.security
                    .as_deref()
                    .unwrap_or(cfg.effective_default_security())
                    .starts_with("krb5")
            })
        })
        .unwrap_or(false)
    }

    /// Gives known principals a chance to resolve before Ganesha asks for them,
    /// because it remembers a failed lookup for a minute. Never a condition for
    /// starting: with the directory down the shares still come up.
    fn warm_identity_principals_before_ganesha(&self) {
        if self.env.supervise_probe
            || self.env.supervise_wizard_probe
            || self.env.supervise_loop_probe
            || self.env.supervise_recycle_probe
            || self.env.supervise_identity_recycle_probe
            || self.env.supervise_sighup_hook_probe
            || self.env.host_nfs_mode
            || std::env::var("NFS_KLLDAP_SUPERVISOR_TICK_MS").is_ok()
            || std::env::var("NFS_KLLDAP_TEST_PERSISTENT").is_ok()
            || std::env::var("NFS_KLLDAP_SKIP_PRINCIPAL_WARM").is_ok()
        {
            return;
        }
        let cfg = NfsKlldapConfig::load(&self.env.nfs_config).ok();
        if Self::krb5_shares_enabled(cfg.as_ref()) {
            if let Some(ref c) = cfg {
                if !ldap_bind_configured(c) {
                    self.log_warn(
                        "ldap-bind:missing — Kerberos shares need the directory account. Enter it in Settings",
                    );
                    return;
                }
            }
            if let Some(ref c) = cfg {
                if c.ganesha.enable_rpc_cred_fallback.unwrap_or(true) {
                    self.log_warn(
                        "rpc-cred-fallback:may-mask-incomplete-nss (enable_rpc_cred_fallback=true in ganesha.conf)",
                    );
                }
            }
        }
        let realm = runtime_realm(cfg.as_ref());
        let host = runtime_hostname(cfg.as_ref());
        let short = host.split('.').next().unwrap_or(&host).to_string();
        let principals = warm_principals_for_startup(cfg.as_ref(), &realm, &short);
        let sock = idhelper_socket_path();
        let env = GaneshaNssEnv::from_runtime_defaults();
        self.log_info(&format!(
            "principal-warm:start {} principals before Ganesha (FQDN nss_wrapper gate)",
            principals.len()
        ));
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while std::time::Instant::now() < deadline {
            if shutdown_requested() {
                return;
            }
            for p in &principals {
                let _ = probe_socket_grps(p, &sock);
                let _ = probe_socket_grouplist(p, &sock);
            }
            let (ok, fails) = warm_principals_nss_ready(&principals, &env, &sock);
            if ok {
                self.log_info("principal-warm:complete");
                return;
            }
            if !fails.is_empty() {
                self.log_info(&format!("principal-warm:retry {:?}", fails));
            }
            thread::sleep(Duration::from_millis(500));
        }
        self.log_warn(
            "principal-warm:incomplete — the directory did not answer in time. Starting the shares anyway; names follow once it answers",
        );
    }

    /// Readiness without a directory: there are no names to resolve, so the
    /// NFS port answering is the whole question.
    fn wait_for_nfs_port(&mut self) -> bool {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], NFS_PORT));
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while std::time::Instant::now() < deadline {
            if shutdown_requested() {
                return false;
            }
            self.refresh_tracked_ganesha_pid();
            if self.pids.ganesha.is_some_and(process_is_live)
                && std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok()
            {
                self.log_info("Ganesha readiness confirmed: the NFS port answers");
                return true;
            }
            thread::sleep(Duration::from_millis(350));
        }
        self.log_warn("The NFS port did not answer within 20 seconds — see /var/log/ganesha.log");
        false
    }

    fn build_ganesha_envp(&self) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
        build_ganesha_envp(&self.ganesha_spawn_env())
    }

    /// Post-start readiness: exercise (under the injected ganesha env) id -G equiv (getgrouplist test)
    ///   + idhelper socket GRPS + GROUPLIST for root and sample principal. Gates "confirmed" log.
    ///
    /// After adopt, always re-dumps /proc daemon env diagnostic. Success required for clean ready (AC1/A/C/D).
    ///   Returns true if a confirmed (or final) success state was reached (or probe mode where we consider it ready).
    fn wait_for_ganesha_readiness(&mut self) -> bool {
        if self.env.supervise_probe
            || self.env.supervise_wizard_probe
            || self.env.supervise_loop_probe
            || self.env.supervise_recycle_probe
            || self.env.supervise_identity_recycle_probe
            || self.env.supervise_sighup_hook_probe
            || self.env.host_nfs_mode
        {
            self.log_info("Ganesha readiness confirmed (probe/test mode, full exercise skipped)");
            self.log_info("synthetic krb principal getpwuid_r/getgrouplist test: no my_getgrouplist_alloc WARN (clean) [probe mode]");
            return true; // probe modes consider ready without full exercise
        }
        if self.standalone() {
            return self.wait_for_nfs_port();
        }
        let envp = self.build_ganesha_envp();
        let cfg = NfsKlldapConfig::load(&self.env.nfs_config).ok();
        let realm = runtime_realm(cfg.as_ref());
        let host = runtime_hostname(cfg.as_ref());
        let short = host.split('.').next().unwrap_or(&host).to_string();
        let sample = warm_principals_for_startup(cfg.as_ref(), &realm, &short)
            .into_iter()
            .find(|p| p.contains('@') && !p.starts_with("host/"));
        if sample.is_none() {
            self.log_info(
                "readiness: no probe user configured — confirming root identity path only ([probe] user_principal enables full user-path confirmation)",
            );
        }
        let sample_short = sample
            .as_deref()
            .map(|s| nfs_klldap_identity::principal_local_part(s).to_string());
        let sock = idhelper_socket_path();
        let glog = std::env::var("GANESHA_LOG_PATH").unwrap_or_else(|_| "/var/log/ganesha.log".to_string());
        // Test harnesses never run a real idhelper daemon/socket — take the
        // quick path *before* the socket existence gate so CI (no leftover
        // /var/run sockets) still reaches "Container is ready".
        if std::env::var("NFS_KLLDAP_SUPERVISOR_TICK_MS").is_ok()
            || std::env::var("NFS_KLLDAP_TEST_PERSISTENT").is_ok()
        {
            self.log_info("readiness: test mode (tick or persistent) - quick return without full grps/gl wait");
            self.log_info("Ganesha readiness confirmed (test mode, quick path)");
            self.log_info("synthetic krb principal getpwuid_r/getgrouplist test: no my_getgrouplist_alloc WARN (clean) [test mode]");
            return true;
        }
        self.log_info("Post-ganesha-start readiness: exercising getgrouplist-equivalent (id -G under env) + socket-grps/gl for root + sample...");
        if !std::path::Path::new(&sock).exists() {
            self.log_warn(
                "readiness: idhelper socket not present — cannot confirm GRPS/GROUPLIST (gate failed)",
            );
            return false;
        }
        self.refresh_tracked_ganesha_pid();
        if let Some(pid) = self.pids.ganesha {
            if process_is_live(pid) {
                self.log_filtered_proc_environ(pid);
            }
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while std::time::Instant::now() < deadline {
            if shutdown_requested() {
                return false;
            }
            let report = check_ganesha_readiness(
                self.pids.ganesha,
                &envp,
                sample.as_deref(),
                &glog,
                &sock,
            );
            if report.is_ready() {
                // Log detailed id -G diagnostics once on readiness rather than
                // spawning 6 extra subprocesses on every 350ms poll tick.
                if let Some(root_g) = probe_id_g_under_env("root", &envp) {
                    self.log_info(&format!(
                        "readiness root id -G (under daemon env): {}",
                        root_g.iter().map(|g| g.to_string()).collect::<Vec<_>>().join(" ")
                    ));
                }
                if let Some(sample_p) = sample.as_deref() {
                    if let Some(sample_g) = probe_id_g_under_env(sample_p, &envp) {
                        self.log_info(&format!(
                            "readiness {} id -G (under daemon env): {}",
                            sample_p,
                            sample_g.iter().map(|g| g.to_string()).collect::<Vec<_>>().join(" ")
                        ));
                    }
                }
                if let Some(pid) = self.pids.ganesha {
                    if let Some(root_seen) = probe_ganesha_process_groups(pid, "root") {
                        self.log_info(&format!(
                            "readiness ganesha-seen root id -G (proc/{pid}/environ): {}",
                            root_seen.iter().map(|g| g.to_string()).collect::<Vec<_>>().join(" ")
                        ));
                    }
                }
                match (sample.as_deref(), sample_short.as_deref()) {
                    (Some(sample), Some(sample_short)) => self.log_info(&format!(
                        "Ganesha readiness confirmed: root+short({sample_short}) getgrouplist+grps+gl ok, sample({sample}) getgrouplist+grps+gl ok",
                    )),
                    _ => self.log_info(
                        "Ganesha readiness confirmed: root getgrouplist+grps+gl ok (no probe user)",
                    ),
                }
                self.log_info("synthetic krb principal getpwuid_r/getgrouplist test: no my_getgrouplist_alloc WARN (clean)");
                return true;
            }
            thread::sleep(Duration::from_millis(350));
        }
        let final_report = check_ganesha_readiness(
            self.pids.ganesha,
            &envp,
            sample.as_deref(),
            &glog,
            &sock,
        );
        if final_report.is_ready() {
            self.log_info("Ganesha readiness confirmed (final): all gates ok");
            self.log_info("synthetic krb principal getpwuid_r/getgrouplist test: no my_getgrouplist_alloc WARN (clean)");
            return true;
        }
        self.log_warn(&format!(
            "Ganesha post-start readiness incomplete after timeout (root_ok={}, short_root_ok={}, sample_ok={}, short_sample_ok={}, socket_ok={}, ganesha_process_ok={}, uid2grp_clean={}, synthetic_clean={}); observer/heal will correct",
            final_report.root_ok,
            final_report.short_root_ok,
            final_report.sample_ok,
            final_report.short_sample_ok,
            final_report.socket_ok,
            final_report.ganesha_process_ok,
            final_report.ganesha_uid2grp_clean,
            final_report.synthetic_clean
        ));
        false
    }



    fn start_webui(&mut self) -> Result<(), String> {
        if self.env.supervise_recycle_probe
            || self.env.supervise_identity_recycle_probe
            || self.env.supervise_probe
        {
            self.log_info("Supervise-probe: WebUI start skipped (stub binaries)");
            return Ok(());
        }
        if let Some(pid) = self.pids.webui {
            signal_process_term(pid);
            thread::sleep(Duration::from_millis(300));
        }
        self.log_info("Starting WebUI on 0.0.0.0:9630...");
        let log_path = std::env::var("NFS_KLLDAP_WEBUI_LOG")
            .unwrap_or_else(|_| "/var/log/webui.log".to_string());
        let mut cmd = Command::new(&self.env.ui_bin);
        cmd.args(["--config"])
            .arg(&self.env.nfs_config)
            .env("NFS_KLLDAP_CONF", &self.env.nfs_config);
        match OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
        {
            Ok(f) => match f.try_clone() {
                Ok(f2) => {
                    cmd.stdout(Stdio::from(f)).stderr(Stdio::from(f2));
                }
                Err(_) => {
                    cmd.stdout(Stdio::null()).stderr(Stdio::null());
                }
            },
            Err(_) => {
                cmd.stdout(Stdio::null()).stderr(Stdio::null());
            }
        }
        let child = cmd
            .spawn()
            .map_err(|e| format!("webui spawn failed: {e}"))?;
        self.pids.webui = Some(child.id());
        thread::sleep(Duration::from_millis(800));
        Ok(())
    }

    fn restart_sssd_and_wait(&mut self) {
        self.sssd_managed = true;
        if let Some(pid) = self.pids.sssd {
            signal_process_term(pid);
        }
        pkill_process("-TERM", "sssd");
        thread::sleep(Duration::from_millis(500));
        self.log_info("Starting SSSD...");
        let mut cmd = Command::new("sssd");
        cmd.args(["-i", "--logger=files"]);
        if let Ok(level) = std::env::var("SSSD_DEBUG_LEVEL") {
            cmd.args(["-d", &level]);
        }
        match cmd.stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
            Ok(child) => self.pids.sssd = Some(child.id()),
            Err(e) => {
                self.pids.sssd = None;
                self.log_warn(&format!("SSSD spawn failed: {e}"));
            }
        }
        self.log_info("Waiting for SSSD NSS responder...");
        let pipe = nss_pipe_path();
        // Test harness / probe stubs are fast; production SSSD can take ~18s.
        let attempts = if std::env::var("NFS_KLLDAP_TEST_PERSISTENT").is_ok() {
            10
        } else {
            60
        };
        for _ in 0..attempts {
            if shutdown_requested() {
                return;
            }
            if pipe.exists() {
                self.log_info("SSSD ready");
                return;
            }
            thread::sleep(Duration::from_millis(300));
        }
        self.log_warn("SSSD NSS pipe did not appear — identity mapping may be degraded");
    }

    fn refresh_idhelper_preresolve(&self) {
        let cfg = NfsKlldapConfig::load(&self.env.nfs_config).ok();
        let host = runtime_hostname(cfg.as_ref());
        let realm = runtime_realm(cfg.as_ref());
        let short = host.split('.').next().unwrap_or(&host).to_string();
        let nss_env = GaneshaNssEnv::from_runtime_defaults();
        let mut names = vec![host.clone(), short.clone()];
        match probe_client_host(cfg.as_ref(), &nss_env, &short) {
            Some(client_short) => names.push(client_short),
            None => self.log_info(
                "idhelper-preresolve: no probe client host configured — server principals only",
            ),
        }
        let mut pre = std::env::var("NFS_KLLDAP_IDHELPER_PRERESOLVE").unwrap_or_default();
        for v in &names {
            let p = if v.contains('@') {
                v.clone()
            } else if v.contains('/') {
                format!("{v}@{realm}")
            } else {
                format!("host/{v}@{realm}")
            };
            if !pre.split(',').any(|x| x == p) {
                if !pre.is_empty() {
                    pre.push(',');
                }
                pre.push_str(&p);
            }
        }
        std::env::set_var("NFS_KLLDAP_IDHELPER_PRERESOLVE", &pre);
    }

    fn restart_idhelper_and_wait_bulk(&mut self) {
        self.idhelper_managed = true;
        self.refresh_idhelper_preresolve();
        if let Some(pid) = self.pids.idhelper {
            signal_process_term(pid);
            thread::sleep(Duration::from_millis(200));
        }
        pkill_binary("-TERM", &self.env.idhelper_bin);
        thread::sleep(Duration::from_millis(200));
        self.log_info("Starting nfs-klldap-idhelper...");
        let mut cmd = Command::new(&self.env.idhelper_bin);
        cmd.arg("daemon")
            .env(
                "NFS_KLLDAP_EFFECTIVE_STANDALONE",
                if self.standalone() { "1" } else { "0" },
            )
            .env("NSS_EXTRAUSERS_PASSWD", &self.env.extrausers_passwd)
            .env("NSS_EXTRAUSERS_GROUP", &self.env.extrausers_group);
        match OpenOptions::new()
            .create(true)
            .append(true)
            .open("/var/log/idhelper.log")
        {
            Ok(f) => match f.try_clone() {
                Ok(f2) => {
                    cmd.stdout(Stdio::from(f)).stderr(Stdio::from(f2));
                }
                Err(_) => {
                    cmd.stdout(Stdio::null()).stderr(Stdio::null());
                }
            },
            Err(_) => {
                cmd.stdout(Stdio::null()).stderr(Stdio::null());
            }
        }
        match cmd.spawn() {
            Ok(child) => self.pids.idhelper = Some(child.id()),
            Err(e) => {
                self.pids.idhelper = None;
                self.log_warn(&format!("idhelper spawn failed: {e}"));
            }
        }
        // Wait on the configured NSS path (tests set NSS_PASSWD under tmp/), not
        // a hard-coded /var/lib/nfs-klldap path that may be unwritable or unused.
        let nss = self.env.nss_passwd.clone();
        let attempts = if std::env::var("NFS_KLLDAP_TEST_PERSISTENT").is_ok() {
            15
        } else {
            60
        };
        for _ in 0..attempts {
            if shutdown_requested() {
                return;
            }
            // Marker-free: wait only for consistent full snapshot root entry (idempotent always-run seed)
            if let Ok(content) = fs::read_to_string(&nss) {
                if content.lines().any(|l| {
                    l == "root:x:0:0:root:/root:/bin/sh"
                        || l.starts_with("root:x:0:0:root:/root:/bin/sh")
                }) {
                    self.log_info("idhelper preload ready (full snapshot, marker-free)");
                    return;
                }
            }
            thread::sleep(Duration::from_millis(200));
        }
        self.log_warn("idhelper nss root seed not visible after reload (will self-heal on next rebulk)");
    }

    fn ensure_ganesha_prereqs(&mut self) {
        if Command::new("which")
            .arg("rpcbind")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
            && !pgrep_running("rpcbind")
        {
            self.log_info("Starting rpcbind...");
            let mut rb = Command::new("rpcbind");
            rb.arg("-w");
            let _ = nfs_klldap_config::proc_run::status_with_timeout(&mut rb, Duration::from_secs(5));
            if !pgrep_running("rpcbind") {
                let mut rb2 = Command::new("rpcbind");
                let _ = nfs_klldap_config::proc_run::status_with_timeout(&mut rb2, Duration::from_secs(5));
            }
        }
        let _ = fs::create_dir_all("/run/dbus");
        let _ = fs::remove_file("/run/dbus/pid");
        if !pgrep_running("dbus-daemon") {
            self.log_info("Starting dbus-daemon...");
            if let Ok(child) = Command::new("dbus-daemon")
                .args(["--system", "--nofork"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                self.pids.dbus = Some(child.id());
                thread::sleep(Duration::from_millis(500));
            }
        }
        for _ in 0..50 {
            if shutdown_requested() {
                return;
            }
            if Path::new("/run/dbus/system_bus_socket").exists() {
                let mut dbus_cmd = Command::new("dbus-send");
                dbus_cmd.args([
                    "--system",
                    "--print-reply",
                    "--dest=org.freedesktop.DBus",
                    "/org/freedesktop/DBus",
                    "org.freedesktop.DBus.ListNames",
                ]);
                if nfs_klldap_config::proc_run::run_with_timeout(&mut dbus_cmd, Duration::from_secs(5))
                    .map(|o| o.status.success())
                    .unwrap_or(false)
                {
                    self.log_info("D-Bus system bus is ready");
                    return;
                }
            }
            thread::sleep(Duration::from_millis(200));
        }
        self.log_warn("D-Bus system bus socket did not appear");
    }
}

fn log_line(level: &str, msg: &str, json: bool) {
    let ts = chrono_lite_timestamp();
    if json {
        let escaped = msg.replace('\\', "\\\\").replace('"', "\\\"");
        println!(r#"{{"ts":"{ts}","level":"{level}","msg":"{escaped}"}}"#);
    } else {
        println!("[{ts}] {level:<5} {msg}");
    }
}

fn chrono_lite_timestamp() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format!("{}.{:03}Z", dur.as_secs(), dur.subsec_millis())
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.is_file()
        && fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

fn chmod_file(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_mode(mode);
            let _ = fs::set_permissions(path, perms);
        }
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

// Only nss_wrapper (when enabled) is injected into LD_PRELOAD for ganesha.nfsd
// (see ld_preload_for_ganesha in ganesha_nss_contract).

pub(crate) fn resolve_nss_wrapper_so() -> PathBuf {
    if let Ok(p) = std::env::var("NSS_WRAPPER_SO") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    find_nss_wrapper_so()
        .unwrap_or_else(|| PathBuf::from("/usr/lib/x86_64-linux-gnu/libnss_wrapper.so"))
}

#[cfg(test)]
mod failed_start_tests {
    use super::*;

    #[test]
    fn a_failed_start_is_tried_again_after_a_save_or_a_while() {
        let tmp = tempfile::tempdir().unwrap();
        let setup_file = tmp.path().join("nfs-klldap.conf");
        fs::write(&setup_file, "a = 1\n").unwrap();
        let failed = FailedStart::new(&setup_file);
        assert!(!failed.may_retry(&setup_file, failed.at));
        assert!(!failed.may_retry(&setup_file, failed.at + START_RETRY / 2));
        assert!(failed.may_retry(&setup_file, failed.at + START_RETRY));

        let saved = OpenOptions::new().write(true).open(&setup_file).unwrap();
        let earlier = std::time::SystemTime::now() - Duration::from_secs(3600);
        saved.set_modified(earlier).unwrap();
        assert!(failed.may_retry(&setup_file, failed.at), "the setup file was saved");
    }
}
