//! In-container WebUI (default 0.0.0.0:9630): setup, permissions, settings.

#![deny(unsafe_code, dead_code)]

mod auth;
mod certs;
mod check_in;
mod config;
mod escape;
mod fs;
mod ldap;
mod privileged;
mod setup_access;
mod sign_in;
mod throttle;
mod share_handle;

mod web;

/// How often the WebUI reads directoryRevision.
const REVISION_POLL: std::time::Duration = std::time::Duration::from_secs(30);
/// Reload this often even when the revision stands still, because an edit made
/// directly in KLLDAP's database does not move it.
const REVISION_SAFETY_RELOAD: std::time::Duration = std::time::Duration::from_secs(900);

/// Keeps the WebUI's users and groups current: reloads when directoryRevision
/// changed, or on a timer when this KLLDAP has none. A successful reload is
/// also the moment to check in. `NFS_KLLDAP_WEBUI_LDAP_REFRESH_INTERVAL_SECS`
/// sets the timer (default 180); 0 turns all of this off.
fn spawn_webui_ldap_refresh(
    lldap: std::sync::Arc<tokio::sync::RwLock<std::sync::Arc<crate::ldap::LdapClient>>>,
    check_in: crate::check_in::CheckIn,
) {
    let secs = std::env::var("NFS_KLLDAP_WEBUI_LDAP_REFRESH_INTERVAL_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(180);
    if secs == 0 {
        eprintln!("INFO: WebUI LDAP refresh disabled (NFS_KLLDAP_WEBUI_LDAP_REFRESH_INTERVAL_SECS=0)");
        return;
    }
    tokio::spawn(async move {
        let mut schedule = nfs_klldap_identity::ReloadSchedule::new(
            REVISION_POLL,
            std::time::Duration::from_secs(secs),
            REVISION_SAFETY_RELOAD,
            false,
            std::time::Instant::now(),
        );
        loop {
            // The settings page can replace the client, so take it anew each time.
            let client = lldap.read().await.clone();
            if let Some(revision) = client.follow_directory(&mut schedule).await {
                check_in.check_in_now(&revision);
            }
            check_in.note_revision_offered(client.revision_offered());
            tokio::time::sleep(schedule.wait(client.revision_offered())).await;
        }
    });
}

/// Installs the SIGHUP listener that reloads nfs-klldap.conf in place (config
/// snapshot, share allow-list, ACL verdict cache) without bouncing the
/// process — the supervisor sends this HUP on share/export changes so live
/// admin sessions and connections survive. Registering the handler also
/// replaces the default terminate-on-HUP disposition. TLS/bind, LDAP client,
/// and admin-group changes still require the forced full restart.
fn spawn_sighup_reload_listener(state: crate::web::AppState) {
    #[cfg(unix)]
    {
        let mut hup =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!(
                        "WARNING: SIGHUP reload listener unavailable ({e}); config reloads require a WebUI restart"
                    );
                    return;
                }
            };
        tokio::spawn(async move {
            while hup.recv().await.is_some() {
                match state.reload_config_and_fs() {
                    Ok(()) => eprintln!(
                        "INFO: SIGHUP — reloaded nfs-klldap.conf (shares and allow-list refreshed in place)"
                    ),
                    Err(e) => eprintln!(
                        "WARNING: SIGHUP config reload failed ({e}); keeping the previous in-memory config"
                    ),
                }
            }
        });
    }
    #[cfg(not(unix))]
    let _ = state;
}

/// Best-effort primary local IP for the Overview webui row: the kernel's
/// route choice toward a documentation-range address (UDP connect assigns a
/// source address without sending a packet). None on routeless hosts.
fn primary_local_ip() -> Option<std::net::IpAddr> {
    fn probe(bind: &str, dst: &str) -> Option<std::net::IpAddr> {
        let sock = std::net::UdpSocket::bind(bind).ok()?;
        sock.connect(dst).ok()?;
        sock.local_addr().ok().map(|a| a.ip())
    }
    probe("0.0.0.0:0", "192.0.2.1:9").or_else(|| probe("[::]:0", "[2001:db8::1]:9"))
}

/// Resolves the runtime hostname and logs diagnostics when sources disagree.
fn resolve_runtime_hostname_for_banner() -> String {
    match get_consistent_hostname() {
        Ok(c) => c.hostname,
        Err(e) => {
            eprintln!("\n{}", e);
            eprintln!("WARNING: Using best-effort fallback for keytab reminder because the two hostname sources disagreed.");
            // Best-effort fallback so the UI can still start.
            std::env::var("HOSTNAME").unwrap_or_else(|_| "your-container-hostname".into())
        }
    }
}

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use tokio::sync::Mutex;

use nfs_klldap_config::get_consistent_hostname;

#[tokio::main]
async fn main() {
    println!("=== nfs-klldap-ui (in-container WebUI) ===\n");

    // Install ring CryptoProvider before any LDAPS (KLLDAP/rustls compat).
    let _ = rustls::crypto::ring::default_provider().install_default();

    // Support --config /path or NFS_KLLDAP_CONF env. Uses the shared volume.
    let mut config_path: Option<PathBuf> = std::env::var("NFS_KLLDAP_CONF").ok().map(PathBuf::from);
    let args: Vec<String> = std::env::args().collect();
    for i in 0..args.len() {
        if (args[i] == "--config" || args[i] == "-c") && i + 1 < args.len() {
            config_path = Some(PathBuf::from(&args[i + 1]));
            break;
        }
    }
    let config_path = config_path.unwrap_or_else(|| PathBuf::from("nfs-klldap.conf"));

    let loaded_config = match crate::config::load_config_from(&config_path) {
        Ok(c) => {
            println!("Loaded central config from {}", config_path.display());
            c
        }
        Err(e) => {
            eprintln!(
                "Warning: {} — using minimal defaults. Point --config at your nfs-klldap.conf",
                e
            );
            crate::config::Config::default()
        }
    };

    println!("Configured shares: {}", loaded_config.shares.len());
    for (idx, s) in loaded_config.shares.iter().enumerate() {
        let default_ep = format!("/{}", s.name);
        let ep = s.pseudo_path.as_deref().unwrap_or(&default_ep);
        println!("  - {} → {} (host: {})", s.name, ep, s.host_path.display());
        if let Some(w) = nfs_klldap_config::ShareFieldWarning::for_share(
            &loaded_config.share_warnings,
            idx,
            &s.name,
        ) {
            println!("    WARN: {}", w.display_message());
        }
        let serve = loaded_config.serve_path_for(s);
        println!("    serve: {} (exists={})", serve, std::path::Path::new(&serve).is_dir());
    }

    let config = std::sync::Arc::new(std::sync::RwLock::new(loaded_config.clone()));

    // Keytab host: [server] override, else two-tier consistent hostname.
    // Realm qualifies a short UTS name into the Kerberos DNS FQDN for principals.
    let keytab_host = if let Some(h) = &loaded_config.server.hostname {
        if !h.trim().is_empty() {
            h.trim().to_string()
        } else {
            resolve_runtime_hostname_for_banner()
        }
    } else {
        resolve_runtime_hostname_for_banner()
    };

    // Prefer validated realm; fall back to display (setup not finished).
    let keytab_realm = loaded_config
        .kerberos
        .realm
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .map(|r| r.to_string())
        .unwrap_or_else(|| loaded_config.display_realm());
    let host_id =
        nfs_klldap_config::resolve_nfs_host_identity(&keytab_host, &keytab_realm);
    let keytab_display_host = host_id.preferred().to_string();

    // A standalone server has no directory, keytab or check-in.
    let directory = !loaded_config.standalone;

    if directory {
        let principals =
            nfs_klldap_config::format_nfs_principal_list(&keytab_host, &keytab_realm);
        println!("\nKeytab reminder: include {principals}");
        println!("(Use --uts=host; optional [server] hostname or --hostname to override.)");
    }

    // Filesystem manager (real-time, no DB) — driven by central shares config.
    let fs = Arc::new(std::sync::RwLock::new(crate::fs::FsManager::new(
        loaded_config.clone(),
    )));

    let (mut lldap, no_tls_verify) = crate::ldap::LdapClient::from_config(&loaded_config);
    if directory {
        if no_tls_verify {
            eprintln!(
                "WARNING: KLLDAP's certificate is not being checked. \
                 Open the WebUI and trust it on the overview page."
            );
        } else {
            println!("Outbound LDAPS/StartTLS: verification ENABLED");
        }

        // Loads bind credentials from NFS_KLLDAP_LLDAP_* env or [sssd] verbatim.
        let (lldap_user, lldap_pass) = crate::config::ldap_service_creds(&loaded_config);
        if lldap_pass.trim().is_empty()
            || lldap_pass == "CHANGE_THIS_TO_A_STRONG_SECRET"
            || lldap_pass == "SET_ME"
        {
            eprintln!(
                "WARNING: LLDAP credentials not configured (see sssd.ldap_default_authtok or NFS_KLLDAP_LLDAP_PW). \
                 User/group searches and permission lookups will be non-functional."
            );
        }

        if let Err(e) = lldap.authenticate(&lldap_user, &lldap_pass).await {
            eprintln!("Warning: KLLDAP auth failed at startup: {}", e);
        }
    }

    let lldap = Arc::new(tokio::sync::RwLock::new(Arc::new(lldap)));

    // Hybrid auth manager (localhost simple-pw sidecar + LLDAP + admin group).
    let admin_group = loaded_config.management.webui_admin_group.clone();
    let session_ttl = loaded_config
        .webui
        .session_timeout_minutes
        .map(|m| std::time::Duration::from_secs(u64::from(m) * 60));
    let auth = Arc::new(crate::auth::AuthManager::new(
        &config_path,
        admin_group,
        session_ttl,
    ));

    // First run: a new token on every start, until setup is finished and the
    // localhost password exists.
    let setup = crate::web::setup::SetupState::new(&config_path);
    let (setup_access, setup_token) = crate::setup_access::SetupAccess::new(
        &config_path,
        !setup.finished() || !auth.has_simple_password(),
    );

    // Keytab banner off-thread so file I/O cannot block startup.
    let keytab_alert: Arc<StdMutex<Option<String>>> = Arc::new(StdMutex::new(None));
    if directory {
        let alert_slot = keytab_alert.clone();
        let h = keytab_host.clone();
        let r = keytab_realm.clone();
        tokio::task::spawn_blocking(move || {
            // get_keytab_info expands short host + realm into expected nfs/* list.
            let alert = nfs_klldap_config::get_keytab_info(&h, &r).alert;
            if let Some(ref msg) = alert {
                eprintln!("WARNING: {}", msg);
            }
            if let Ok(mut slot) = alert_slot.lock() {
                *slot = alert;
            }
        });
    }

    // NFS_KLLDAP_WEBUI_BIND is used for TLS and plain-http modes. Plain-http.
    let addr = std::env::var("NFS_KLLDAP_WEBUI_BIND").unwrap_or_else(|_| "0.0.0.0:9630".to_string());
    // Enables TLS when NFS_KLLDAP_WEBUI_TLS or [webui].tls requests it.
    let webui_tls_off =
        nfs_klldap_config::webui_tls_disabled() || loaded_config.webui.tls.is_some_and(|t| !t);

    let host_nfs_mode = nfs_klldap_config::host_nfs_active(&loaded_config);

    let state = crate::web::AppState {
        fs,
        lldap,
        config: config.clone(),
        auth,
        config_path: config_path.clone(),
        // Prefer FQDN for Overview URLs / settings when synthesized from realm.
        keytab_hostname: keytab_display_host.clone(),
        keytab_realm: keytab_realm.clone(),
        keytab_alert,
        apply_progress: Arc::new(Mutex::new(None)),
        restart_requested: Arc::new(Mutex::new(None)),
        restart_generation: Arc::default(),
        direct_tls: !webui_tls_off,
        webui_bind: addr.clone(),
        webui_ip: primary_local_ip(),
        setup: Arc::new(setup),
        setup_access: Arc::new(setup_access),
        tries: Arc::new(crate::throttle::Throttle::default()),
        host_nfs_mode,
        fs_probe_mountinfo_path: None,
        acl_caps: Arc::new(crate::web::acl_capability::AclCapabilityCache::new_from_env()),
        acl_alert: Arc::new(std::sync::Mutex::new(None)),
        webui_cert_alert: Arc::new(std::sync::Mutex::new(None)),
        config_write_lock: Arc::new(Mutex::new(())),
        check_in: crate::check_in::CheckIn::default(),
    };

    // The certificate the admin confirmed counts for KLLDAP's web address too.
    let trusted = crate::web::certificate::stored_certificates(
        &state.config.read().unwrap_or_else(|p| p.into_inner()),
    );
    crate::check_in::start(&state, &trusted, directory);
    if directory {
        spawn_webui_ldap_refresh(state.lldap.clone(), state.check_in.clone());
    }

    // Reconcile stored ACL/NOACL decisions with live filesystem capability.
    crate::web::acl_watch::spawn_acl_reprobe_loop(state.clone());

    // Supervisor-driven in-process config reload (graceful shares apply).
    spawn_sighup_reload_listener(state.clone());

    let webui_cert_alert_slot = state.webui_cert_alert.clone();
    let app = crate::web::router(state);

    // Last thing before serving, so that the link ends the startup output.
    // The IP address comes first: it opens from any machine on the network, and
    // a short host name may not.
    let mut setup_urls =
        crate::web::webui_display_urls(&addr, &keytab_display_host, primary_local_ip(), !webui_tls_off);
    setup_urls.reverse();
    let announce_setup = || {
        if let Some(token) = &setup_token {
            crate::setup_access::announce(&setup_urls, token);
        }
    };

    if webui_tls_off {
        // Plain HTTP — do not call ensure_webui_tls_certs.
        println!("\nTLS: disabled (reverse proxy mode)");
        println!("Listening on http://{addr}");
        let listener = tokio::net::TcpListener::bind(&addr)
            .await
            .expect("failed to bind plain HTTP listener");
        announce_setup();
        axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>())
            .await
            .expect("WebUI HTTP server failed");
    } else {
        // TLS CN/SANs use the same host + realm identity as the keytab reminder.
        let cert_hostname = keytab_host.clone();
        let cert_realm = keytab_realm.clone();
        let cert_display = keytab_display_host.clone();

        // Uses stable absolute cert paths in the container when env is unset.
        let default_cert = crate::certs::DEFAULT_CERT_PATH.to_string();
        let default_key = crate::certs::DEFAULT_KEY_PATH.to_string();
        let cert_path = std::env::var("NFS_KLLDAP_WEBUI_TLS_CERT")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| loaded_config.webui.tls_cert.clone())
            .unwrap_or(default_cert);
        let key_path = std::env::var("NFS_KLLDAP_WEBUI_TLS_KEY")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| loaded_config.webui.tls_key.clone())
            .unwrap_or(default_key);

        let fallback_to_self_signed = |reason: &str| {
            let notice = format!(
                "Custom WebUI TLS certificate/key ({cert_path} / {key_path}) could not be loaded \
                 ({reason}). Your files were left untouched, and a temporary self-signed \
                 certificate is being served so you can still open the WebUI and fix the paths."
            );
            eprintln!("WARNING: {notice}");
            *webui_cert_alert_slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(notice);
            crate::certs::ensure_managed_self_signed_certs(&cert_hostname, &cert_realm)
                .expect("failed to ensure fallback self-signed WebUI TLS certificates")
        };

        let mut tls_paths = match crate::certs::ensure_webui_tls_certs(
            &cert_path,
            &key_path,
            &cert_hostname,
            &cert_realm,
        ) {
            Ok(paths) => paths,
            Err(crate::certs::CertError::InvalidExternal { .. }) => {
                fallback_to_self_signed("missing, mismatched, or invalid PEM")
            }
            Err(e) => panic!("failed to ensure WebUI TLS certificates: {e}"),
        };

        println!("\nTLS: enabled (self-signed or custom)");
        println!("Certificate: {}", tls_paths.cert.display());

        let rustls_config =
            match axum_server::tls_rustls::RustlsConfig::from_pem_file(
                &tls_paths.cert,
                &tls_paths.key,
            )
            .await
            {
                Ok(c) => c,
                Err(first_err) => {
                    if !crate::certs::is_managed_self_signed_path(&tls_paths.cert, &tls_paths.key) {
                        tls_paths = fallback_to_self_signed(&first_err.to_string());
                    } else {
                        eprintln!(
                            "WARNING: TLS material at {} failed to load ({first_err}); regenerating self-signed cert",
                            tls_paths.cert.display()
                        );
                        tls_paths = crate::certs::regenerate_webui_tls_certs(
                            &tls_paths.cert,
                            &tls_paths.key,
                            &cert_hostname,
                            &cert_realm,
                        )
                        .expect("failed to regenerate WebUI TLS certificates after load failure");
                    }
                    match axum_server::tls_rustls::RustlsConfig::from_pem_file(
                        &tls_paths.cert,
                        &tls_paths.key,
                    )
                    .await
                    {
                        Ok(c) => c,
                        Err(e) => {
                            eprintln!("FATAL: Failed to load TLS certificate and key:");
                            eprintln!("  cert: {}", tls_paths.cert.display());
                            eprintln!("  key : {}", tls_paths.key.display());
                            eprintln!("  error: {e}");
                            eprintln!("The WebUI cannot start without valid TLS material.");
                            std::process::exit(1);
                        }
                    }
                }
            };

        let webui_port = addr
            .split(':')
            .nth(1)
            .unwrap_or("9630");
        let sans = crate::certs::cert_sans_for_host(&cert_hostname, &cert_realm);
        println!("Listening on https://{addr} (TLS enabled via axum-server)");
        println!(
            "Open https://{}:{webui_port} (self-signed; accept the browser warning if prompted)",
            cert_display
        );
        if sans.len() > 1 {
            println!("Certificate SANs: {}", sans.join(", "));
        }
        println!(
            "If you use a different hostname or IP, ensure it appears in the SAN list above."
        );

        announce_setup();
        axum_server::bind_rustls(addr.parse().expect("invalid bind address"), rustls_config)
            .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
            .await
            .expect("WebUI HTTPS server failed");
    }
}

#[cfg(test)]
pub fn create_test_lldap() -> crate::ldap::LdapClient {
    crate::ldap::LdapClient::new_with_attributes(
        "ldaps://localhost:6360",
        "ou=people,dc=test,dc=com",
        "ou=groups,dc=test,dc=com",
        nfs_klldap_config::PosixAttributeMapping {
            user_object_class: "posixAccount".to_string(),
            group_object_class: "posixGroup".to_string(),
            user_name: "uid".to_string(),
            user_uid_number: "uidNumber".to_string(),
            user_gid_number: "gidNumber".to_string(),
            user_home_directory: "homeDirectory".to_string(),
            user_shell: "loginShell".to_string(),
            user_full_name: "displayName".to_string(),
            group_name: "cn".to_string(),
            group_gid_number: "gidNumber".to_string(),
            group_member: "member".to_string(),
            user_principal_name: "krbPrincipalName".to_string(),
        },
        true,
        false,
        None,
    )
}
