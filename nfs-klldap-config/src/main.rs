#![deny(unsafe_code, dead_code)]

//! The nfs-klldap-config CLI provides init, generate, and validate.

use std::env;
use std::path::{Path, PathBuf};
use std::process::exit;

use nfs_klldap_config::{
    check_idhelper_sample_resolutions, compute_effective_flags, emit_idhelper_check_log,
    generate_all, get_consistent_hostname, limited_fs_warnings_only, probe_fs_capabilities,
    write_default_config_if_missing, ConfigError, FsCapabilities, GenerationPaths,
    NfsKlldapConfig, Share,
};

fn usage() {
    eprintln!(
        "nfs-klldap-config v{} — type-safe config tool for nfs-klldap-host

Usage:
  nfs-klldap-config init     --config <path>
  nfs-klldap-config generate --config <path> [--dry-run]
  nfs-klldap-config validate --config <path>
  nfs-klldap-config fs-warnings --config <path>

Companion binary:
  nfs-klldap-startup         (pid-1 supervise + diagnostics; entrypoint.sh execs it)

The binaries are intended to be called by the container entrypoint and the host UI.",
        env!("NFS_KLLDAP_BUILD_VERSION")
    );
}

/// Emit share warnings exactly once for loaded config.
fn log_config_warnings(cfg: &NfsKlldapConfig) {
    for w in &cfg.share_warnings {
        eprintln!("WARN [nfs-klldap-config] {}", w.display_message());
    }
    for w in limited_fs_warnings_only(cfg) {
        if !w.message.is_empty() {
            eprintln!("WARN [nfs-klldap-config] {}", w.message);
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
        exit(1);
    }

    let cmd = &args[1];
    let mut config_path = PathBuf::from("/config/nfs-klldap.conf");
    let mut dry_run = false;

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--config" | "-c" => {
                if i + 1 < args.len() {
                    config_path = PathBuf::from(&args[i + 1]);
                    i += 2;
                } else {
                    eprintln!("--config requires a path");
                    exit(1);
                }
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            _ => {
                eprintln!("Unknown arg: {}", args[i]);
                usage();
                exit(1);
            }
        }
    }

    let result = match cmd.as_str() {
        "init" => handle_init(&config_path),
        "generate" => handle_generate(&config_path, dry_run),
        "validate" => handle_validate(&config_path),
        "fs-warnings" => handle_fs_warnings(&config_path),
        "help" | "--help" | "-h" => {
            usage();
            Ok(())
        }
        _ => {
            usage();
            exit(1);
        }
    };

    if let Err(e) = result {
        eprintln!("ERROR: {}", e);
        exit(2);
    }
}

fn handle_init(path: &Path) -> Result<(), ConfigError> {
    match write_default_config_if_missing(path) {
        Ok(true) => {
            println!("Created default config at {}", path.display());
            println!("Edit it, then use the WebUI 'Restart and apply' (or send SIGHUP to the running container) so Ganesha/SSSD/WebUI pick it up.");
            Ok(())
        }
        Ok(false) => {
            println!(
                "Config already exists at {} — not overwriting.",
                path.display()
            );
            Ok(())
        }
        Err(e) => Err(e),
    }
}

fn effective_standalone_override() -> Option<bool> {
    match std::env::var("NFS_KLLDAP_EFFECTIVE_STANDALONE")
        .ok()
        .as_deref()
        .map(str::trim)
    {
        Some("1" | "true" | "yes" | "on") => Some(true),
        Some("0" | "false" | "no" | "off") => Some(false),
        _ => None,
    }
}

fn load_config_for_generate(path: &Path) -> Result<NfsKlldapConfig, ConfigError> {
    let Some(running_standalone) = effective_standalone_override() else {
        return NfsKlldapConfig::load(path);
    };
    let mut cfg = NfsKlldapConfig::load_unchecked(path)?;
    let disk_standalone = cfg.standalone;
    if disk_standalone != running_standalone {
        // Apply the running standalone mode BEFORE validate_and_derive so
        // share security (sys vs krb5), DomainName, krb5.conf, idmapd.conf,
        // and sssd.conf all stay in the running mode until SIGUSR1 recycle (#29).
        cfg.standalone = running_standalone;
        eprintln!(
            "INFO [nfs-klldap-config] standalone changed in {} ({} -> {}); keeping running mode until 'Restart and apply'",
            path.display(),
            running_standalone,
            disk_standalone
        );
    }
    cfg.validate_and_derive().map_err(|e| {
        if disk_standalone != running_standalone {
            ConfigError::Validation(format!(
                "standalone mode changed in config (requires 'Restart and apply'); keeping existing generated files until restart ({e})"
            ))
        } else {
            e
        }
    })?;
    Ok(cfg)
}

fn handle_generate(path: &Path, dry_run: bool) -> Result<(), ConfigError> {
    let cfg = load_config_for_generate(path)?;
    log_config_warnings(&cfg);

    if dry_run {
        println!("=== DRY RUN — would generate from {} ===", path.display());
        println!(
            "hostname (from config or best-effort): {}",
            cfg.effective_hostname()
        );

        match get_consistent_hostname() {
            Ok(c) => {
                println!(
                    "hostname (two-tier confirmed):         {}   [primary+secondary agree]",
                    c.hostname
                );
            }
            Err(e) => {
                println!("hostname (two-tier):                   INCONSISTENT");
                eprintln!("{}", e);
            }
        }

        println!("realm:    {}", cfg.effective_realm());
        println!("idmap domain (would use /etc/idmapd.conf): {}", cfg.nfsv4_domain());
        println!("shares:   {}", cfg.shares.len());
        for s in &cfg.shares {
            print_share_probe_line(&cfg, s, true);
        }
        return Ok(());
    }

    let paths = GenerationPaths::from_env();
    if !dry_run {
        for p in [
            &paths.sssd_conf,
            &paths.krb5_conf,
            &paths.ganesha_conf,
            &paths.idmap_conf,
        ] {
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let _ = std::fs::create_dir_all(&paths.exports_dir);
    }
    generate_all(&cfg, &paths)?;

    println!("Generated configs from {}", path.display());
    println!("  sssd:    {}", paths.sssd_conf.display());
    println!("  krb5:    {}", paths.krb5_conf.display());
    println!("  idmap:   {}", paths.idmap_conf.display());
    println!("  ganesha: {}", paths.ganesha_conf.display());
    println!(
        "  exports: {} ({} share fragments)",
        paths.exports_dir.display(),
        cfg.shares.len()
    );
    Ok(())
}

fn handle_validate(path: &Path) -> Result<(), ConfigError> {
    let cfg = NfsKlldapConfig::load(path)?;
    log_config_warnings(&cfg);
    let realm = cfg.effective_realm();
    let host_short = get_consistent_hostname()
        .map(|h| h.hostname.split('.').next().unwrap_or(&h.hostname).to_string())
        .unwrap_or_else(|_| "localhost".to_string());
    let (id_ok, id_msg) = check_idhelper_sample_resolutions(Some(&cfg), &realm, &host_short);
    emit_idhelper_check_log(id_ok, &id_msg);
    println!("OK: {} is valid", path.display());
    println!("  ldap_uri : {}", cfg.ldap_uri);
    println!("  realm    : {}", cfg.effective_realm());
    println!("  shares   : {}", cfg.shares.len());
    for s in &cfg.shares {
        print_share_probe_line(&cfg, s, false);
    }
    Ok(())
}

fn handle_fs_warnings(path: &Path) -> Result<(), ConfigError> {
    let cfg = NfsKlldapConfig::load(path)?;
    for w in limited_fs_warnings_only(&cfg) {
        println!("{}", w.format_line());
    }
    Ok(())
}

fn print_share_probe_line(cfg: &NfsKlldapConfig, s: &Share, dry_run: bool) {
    let serve = cfg.serve_path_for(s);
    // Display fallback: unprobeable = quiet (generator emission fails safe to false instead).
    let caps = probe_fs_capabilities(Path::new(&serve)).unwrap_or_else(|_| FsCapabilities {
        fstype: "unknown".into(),
        mount_options: vec![],
        acl_capable: true,
    });
    if !caps.acl_capable {
        let eff = compute_effective_flags(s, &caps);
        println!(
            "  - {} → host:{}  serve:{}  fs:{} acl_capable=false effective_enable_acl={} effective_manage_gids={}",
            s.name,
            s.host_path.display(),
            serve,
            caps.fstype,
            eff.enable_acl,
            eff.manage_gids
        );
        return;
    }
    if dry_run {
        println!(
            "  - {} → host:{}  serve:{}",
            s.name,
            s.host_path.display(),
            serve
        );
    } else {
        println!("    {} (host: {})", s.name, s.host_path.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn effective_standalone_override_keeps_running_directory_mode_and_strips_sys() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let conf = tmp.path().join("nfs-klldap.conf");
        std::fs::write(
            &conf,
            r#"standalone = true
ldap_uri = "ldaps://klldap.test.example:6360"
[sssd]
ldap_default_bind_dn = "uid=svc,ou=people,dc=test,dc=example"
ldap_default_authtok = "sekret"
[[shares]]
name = "data"
host_path = "/srv/data"
container_path = "/export/data"
security = "sys"
"#,
        )
        .unwrap();
        std::env::set_var("NFS_KLLDAP_EFFECTIVE_STANDALONE", "0");
        let cfg = load_config_for_generate(&conf).expect("loads under running directory mode");
        std::env::remove_var("NFS_KLLDAP_EFFECTIVE_STANDALONE");
        assert!(!cfg.standalone, "running directory mode must win before validate_and_derive");
        assert!(cfg.shares[0].security.is_none(), "security=sys must be cleared under running directory mode");
        assert_eq!(cfg.nfsv4_domain(), "TEST.EXAMPLE");
    }

    #[test]
    fn effective_standalone_override_keeps_running_standalone_mode_when_file_turns_klldap_on() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let conf = tmp.path().join("nfs-klldap.conf");
        std::fs::write(
            &conf,
            r#"standalone = false
ldap_uri = "ldaps://klldap.test.example:6360"
[sssd]
ldap_default_bind_dn = "uid=svc,ou=people,dc=test,dc=example"
ldap_default_authtok = "sekret"
[[shares]]
name = "data"
host_path = "/srv/data"
container_path = "/export/data"
"#,
        )
        .unwrap();
        std::env::set_var("NFS_KLLDAP_EFFECTIVE_STANDALONE", "1");
        let cfg = load_config_for_generate(&conf).expect("loads under running standalone mode");
        std::env::remove_var("NFS_KLLDAP_EFFECTIVE_STANDALONE");
        assert!(cfg.standalone, "running standalone mode must stay active until full restart");
    }
}
