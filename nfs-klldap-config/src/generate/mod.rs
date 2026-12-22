//! Generate sssd, krb5, idmapd, nfs.conf, ganesha main, and export fragments.

use std::fs;
use std::path::Path;

use crate::ignored_attributes;

use crate::{
    constants, sssd_resolver_inputs, ConfigError, GenerationPaths, NfsKlldapConfig,
};
use nfs_klldap_identity::{
    effective_ldap_search_bases, resolve_posix_attribute_mapping, PosixAttributeMapping,
};

mod avahi;
mod directives;
mod fragments;

pub(crate) use directives::fragment_basename;
use directives::{escape_double_quoted, ganesha_value};
pub use avahi::write_avahi_services;





/// Running restart-gated mode passed by the supervisor on SIGHUP reloads.
#[derive(Debug, Clone, Copy)]
pub(crate) struct EffectiveMode {
    pub standalone: bool,
    pub navahi_discovery: bool,
}

impl EffectiveMode {
    pub fn for_config(cfg: &NfsKlldapConfig) -> Self {
        let env_bool = |key: &str, default: bool| -> bool {
            match std::env::var(key).ok().as_deref().map(str::trim) {
                Some("1" | "true" | "yes" | "on") => true,
                Some("0" | "false" | "no" | "off") => false,
                _ => default,
            }
        };
        Self {
            standalone: env_bool("NFS_KLLDAP_EFFECTIVE_STANDALONE", cfg.standalone),
            navahi_discovery: env_bool("NFS_KLLDAP_EFFECTIVE_NAVAHI", cfg.navahi_discovery),
        }
    }

    pub fn default_security<'a>(&self, cfg: &'a NfsKlldapConfig) -> &'a str {
        if self.standalone {
            "sys"
        } else {
            &cfg.ganesha.default_security
        }
    }

    pub fn share_is_exported(&self, share: &crate::Share) -> bool {
        let kerberos = share
            .security
            .as_deref()
            .is_some_and(|s| s.trim().starts_with("krb5"));
        !(self.standalone && kerberos)
    }

    pub fn manage_gids(&self, share: &crate::Share) -> bool {
        share.manage_gids.unwrap_or(!self.standalone)
    }

    pub fn share_navahi(&self, share: &crate::Share) -> bool {
        self.navahi_discovery && share.navahi_insecure == Some(true) && self.share_is_exported(share)
    }
}

pub fn generate_all(cfg: &NfsKlldapConfig, paths: &GenerationPaths) -> Result<(), ConfigError> {
    fs::create_dir_all(&paths.exports_dir)?;
    let mode = EffectiveMode::for_config(cfg);
    if !cfg.standalone {
        if let Some(pem) = cfg
            .sssd
            .ldap_tls_certificate
            .as_deref()
            .filter(|p| !p.trim().is_empty())
        {
            write_trusted_certificate(pem, &crate::config::trusted_certificate_path())?;
        }
    }
    write_sssd_conf(cfg, mode, &paths.sssd_conf)?;
    write_krb5_conf(cfg, &paths.krb5_conf)?;
    write_idmap_conf(cfg, &paths.idmap_conf)?;
    write_nfs_conf(&paths.nfs_conf)?;
    fragments::write_export_fragments_with_mode(cfg, mode, &paths.exports_dir)?;
    write_ganesha_main(cfg, mode, &paths.ganesha_conf, &paths.exports_dir)?;
    avahi::write_avahi_services_with_mode(cfg, mode, &paths.avahi_services_dir)?;
    Ok(())
}

/// Writes the confirmed certificate and the system's own for SSSD.
/// SSSD reads this file only, so a later public certificate needs them too.
fn write_trusted_certificate(pem: &str, out: &Path) -> Result<(), ConfigError> {
    let mut all = format!("{}\n", pem.trim());
    all.push_str(&fs::read_to_string("/etc/ssl/certs/ca-certificates.crt").unwrap_or_default());
    if let Some(dir) = out.parent() {
        fs::create_dir_all(dir)?;
    }
    crate::atomic_write(out, all.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(out, fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}

fn write_sssd_conf(
    cfg: &NfsKlldapConfig,
    mode: EffectiveMode,
    out: &Path,
) -> Result<(), ConfigError> {
    if cfg.standalone {
        if !mode.standalone {
            // Keep running directory sssd.conf intact until full restart.
            return Ok(());
        }
        // A file left from directory mode would still be picked up.
        return match fs::remove_file(out) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        };
    }
    let realm = cfg.effective_realm();
    let search_base = cfg
        .sssd
        .ldap_search_base
        .clone()
        .filter(|v| !v.trim().is_empty())
        // The keytab's realm can be another domain, so prefer the user base.
        .or_else(|| cfg.sssd.ldap_user_search_base.clone())
        .unwrap_or_else(|| format!("dc={}", realm.to_lowercase().replace('.', ",dc=")));

    let inputs = sssd_resolver_inputs(&cfg.ldap_uri, &cfg.sssd, &realm);
    let mapping = resolve_posix_attribute_mapping(&inputs.posix_mapping);
    let (user_base, group_base) = effective_ldap_search_bases(&inputs.search_bases, &realm);

    let domain_name = cfg
        .sssd
        .domain
        .clone()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "default".to_string());

    let is_plain_ldap = cfg
        .ldap_uri
        .trim()
        .to_ascii_lowercase()
        .starts_with("ldap://");
    let auth_provider = cfg
        .sssd
        .auth_provider
        .clone()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "ldap".to_string());

    let enumerate = cfg.sssd.enumerate.unwrap_or(false);

    let header = format!(
        r#"# GENERATED by nfs-klldap-config — do not edit (source: nfs-klldap.conf)
# Realm: {realm} | domain: {domain} | auth: {auth} | enumerate: {enumerate}

"#,
        realm = realm,
        domain = domain_name,
        auth = auth_provider,
        enumerate = enumerate,
    );

    let mut content = header;
    content.push_str(&format!(
        r#"[sssd]
config_file_version = 2
services = nss, pam
domains = {domain_name}

[nss]
filter_users = root
filter_groups = root

[domain/{domain_name}]
id_provider = ldap
auth_provider = {auth_provider}
ldap_uri = {ldap_uri}
ldap_search_base = {search_base}
ldap_default_bind_dn = {bind_dn}
ldap_default_authtok = {bind_pw}
cache_credentials = true
# SSSD entry cache timeouts from nfs-klldap.conf (defaults below)
entry_cache_timeout = {entry_cache_timeout}
entry_negative_timeout = {entry_negative_timeout}
"#,
        domain_name = domain_name,
        auth_provider = auth_provider,
        ldap_uri = cfg.ldap_uri,
        search_base = search_base,
        bind_dn = cfg.sssd.ldap_default_bind_dn,
        bind_pw = cfg.sssd.ldap_default_authtok,
        entry_cache_timeout = cfg.sssd.entry_cache_timeout.unwrap_or(180),
        entry_negative_timeout = cfg.sssd.entry_negative_timeout.unwrap_or(60),
    ));

    content.push_str(&build_ldap_domain_options(
        cfg,
        &user_base,
        &group_base,
        is_plain_ldap,
        &mapping,
    ));

    crate::persist::atomic_write_secret(out, content.as_bytes())?;
    Ok(())
}

fn build_ldap_domain_options(
    cfg: &NfsKlldapConfig,
    user_base: &str,
    group_base: &str,
    is_plain_ldap: bool,
    mapping: &PosixAttributeMapping,
) -> String {
    let s = &cfg.sssd;
    let user_attr_list = {
        let mut a = vec![
            mapping.user_name.as_str(),
            mapping.user_uid_number.as_str(),
            mapping.user_gid_number.as_str(),
            mapping.user_home_directory.as_str(),
            mapping.user_shell.as_str(),
            "objectClass",
        ];
        if let Some(f) = s
            .ldap_user_fullname
            .as_ref()
            .filter(|v| !v.trim().is_empty())
        {
            let f = f.trim();
            if !a.iter().any(|x| x.eq_ignore_ascii_case(f)) {
                a.push(f);
            }
        }
        a.join(",")
    };
    let group_attr_list = {
        let a = [
            mapping.group_name.as_str(),
            mapping.group_gid_number.as_str(),
            mapping.group_member.as_str(),
            "objectClass",
        ];
        a.join(",")
    };

    let enumerate = if s.enumerate.unwrap_or(false) {
        "true"
    } else {
        "false"
    };

    let ldap_schema = s
        .ldap_schema
        .as_ref()
        .filter(|v| !v.trim().is_empty())
        .map(|v| v.trim().to_string())
        .unwrap_or_else(|| "rfc2307bis".to_string());

    let auth_provider = s
        .auth_provider
        .as_ref()
        .filter(|v| !v.trim().is_empty())
        .map(|v| v.trim().to_string())
        .unwrap_or_else(|| "ldap".to_string());

    let mut out = format!(
        r#"ldap_user_search_base = {user_base}
ldap_user_search_scope = sub
ldap_user_object_class = {user_obj}
ldap_user_name = {u_name}
ldap_user_uid_number = {u_uid}
ldap_user_gid_number = {u_gid}
ldap_user_home_directory = {u_home}
ldap_user_shell = {u_shell}

ldap_group_search_base = {group_base}
ldap_group_search_scope = sub
ldap_group_object_class = {group_obj}
ldap_group_name = {g_name}
ldap_group_gid_number = {g_gid}
# For KLLDAP + rfc2307bis we recommend "member" (DNs) or "uniqueMember\"
# Defaults to "member" when kllldap_ignored_attributes is active.
ldap_group_member = {g_member}

ldap_schema = {ldap_schema}
ldap_pwd_policy = none
ldap_id_mapping = false
enumerate = {enumerate}
access_provider = {access}"#,
        user_base = user_base,
        user_obj = mapping.user_object_class,
        u_name = mapping.user_name,
        u_uid = mapping.user_uid_number,
        u_gid = mapping.user_gid_number,
        u_home = mapping.user_home_directory,
        u_shell = mapping.user_shell,
        group_base = group_base,
        group_obj = mapping.group_object_class,
        g_name = mapping.group_name,
        g_gid = mapping.group_gid_number,
        g_member = mapping.group_member,
        ldap_schema = ldap_schema,
        enumerate = enumerate,
        access = s
            .access_provider
            .as_deref()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or("permit"),
    );


    out.push_str(&format!(
        "
# Informational (computed from active POSIX attribute mappings above):
# ldap_user_extra_attrs only *adds* (it does not restrict).
# Shown for reference/debugging only:
#ldap_user_attributes = {}
#ldap_group_attributes = {}",
        user_attr_list, group_attr_list
    ));

    if auth_provider == "krb5" {
        out.push_str("\nchpass_provider = krb5");
        if s.krb5_validate.is_none() {
            out.push_str("\nkrb5_validate = false");
        }
    }

    let kdc_host = crate::extract_host_from_uri(&cfg.ldap_uri);
    let realm = cfg.effective_realm();

    out.push_str(&format!("\nkrb5_realm = {}", realm));

    let krb5_server_val = s
        .krb5_server
        .as_ref()
        .filter(|v| !v.trim().is_empty())
        .map(|v| v.trim().to_string())
        .unwrap_or_else(|| kdc_host.clone());

    out.push_str(&format!("\nkrb5_server = {}", krb5_server_val));

    let krb5_kpasswd_val = s
        .krb5_kpasswd
        .as_ref()
        .filter(|v| !v.trim().is_empty())
        .map(|v| v.trim().to_string())
        .unwrap_or_else(|| kdc_host.clone());
    out.push_str(&format!(
        "\nkrb5_kpasswd = {}", krb5_kpasswd_val));

    let ca_file = s.tls_ca_file();
    let (no_verify, _) = nfs_klldap_identity::ldap_tls_policy(
        &cfg.ldap_uri,
        s.ldap_tls_reqcert.as_deref(),
        ca_file.as_deref(),
        s.ldap_id_use_start_tls,
    );
    if let Some(v) = s.ldap_tls_reqcert.as_deref().filter(|v| !v.trim().is_empty()) {
        out.push_str(&format!("\nldap_tls_reqcert = {}", v.trim()));
    } else if no_verify {
        eprintln!(
            "WARN [nfs-klldap-config] ldap_uri uses ldaps:// with no CA configured; \
             writing ldap_tls_reqcert = never for SSSD until KLLDAP's certificate is trusted in the WebUI."
        );
        out.push_str("\nldap_tls_reqcert = never");
    }
    if let Some(file) = ca_file {
        out.push_str(&format!("\nldap_tls_cacert = {file}"));
    }
    if let Some(v) = s.ldap_id_use_start_tls {
        out.push_str(&format!(
            "\nldap_id_use_start_tls = {}",
            if v { "true" } else { "false" }
        ));
    }
    if let Some(v) = s
        .ldap_user_fullname
        .as_ref()
        .filter(|v| !v.trim().is_empty())
    {
        out.push_str(&format!(
            "\nldap_user_fullname = {}", v.trim()));
    }

    if let Some(v) = s.krb5_validate {
        out.push_str(&format!(
            "\nkrb5_validate = {}",
            if v { "true" } else { "false" }
        ));
    }
    if let Some(v) = s.krb5_store_password_if_offline {
        out.push_str(&format!(
            "\nkrb5_store_password_if_offline = {}",
            if v { "true" } else { "false" }
        ));
    }

    if is_plain_ldap
        && s.ldap_auth_disable_tls_never_use_in_production
            .unwrap_or(true)
    {
        out.push_str("\nldap_auth_disable_tls_never_use_in_production = true");
    }


    let emit_ignores = s.kllldap_ignored_attributes.unwrap_or(true);
    if emit_ignores {
        out.push('\n');
        out.push_str(&ignored_attributes::get_kllldap_ignored_attributes_comment_block());
    }

    out
}

const STANDALONE_KRB5_CONF: &str = r#"[libdefaults]
    dns_lookup_kdc = false
    rdns = false
"#;

fn write_krb5_conf(cfg: &NfsKlldapConfig, out: &Path) -> Result<(), ConfigError> { 
    let realm = cfg.effective_realm();
    let kdc_host = crate::extract_host_from_uri(&cfg.ldap_uri);

    let content = if cfg.standalone {
        STANDALONE_KRB5_CONF.to_string()
    } else {
        format!(
        r#"[libdefaults]
    default_realm = {realm}
    dns_lookup_realm = false
    dns_lookup_kdc = false
    rdns = false
    ticket_lifetime = 24h
    renew_lifetime = 7d
    forwardable = true

[realms]
    {realm} = {{
        kdc = {kdc_host}
        admin_server = {kdc_host}
    }}

[domain_realm]
    .{realm_lower} = {realm}
    {realm_lower} = {realm}
"#,
        realm = realm,
        realm_lower = realm.to_lowercase(),
        kdc_host = kdc_host,
        )
    };

    crate::atomic_write(out, content.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(out, fs::Permissions::from_mode(0o644));
    }
    Ok(())
}

/// Write /etc/nfs.conf with use-machine-creds=0 for krb5p user TGT clients.
fn write_nfs_conf(out: &Path) -> Result<(), ConfigError> {
    let content = r#"# GENERATED by nfs-klldap-config — do not edit (source: nfs-klldap.conf)
[general]
pipefs-directory=/run/rpc_pipefs

[gssd]
use-machine-creds=0
"#;
    crate::atomic_write(out, content.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(out, fs::Permissions::from_mode(0o644));
    }
    Ok(())
}

/// Writes /etc/idmapd.conf with Domain from effective_realm and GSS nsswitch.
fn write_idmap_conf(cfg: &NfsKlldapConfig, out: &Path) -> Result<(), ConfigError> {
    let realm = cfg.nfsv4_domain();
    let spelled = cfg.effective_realm();
    let local_realms = if spelled == realm {
        realm.clone()
    } else {
        format!("{realm},{spelled}")
    };

    let content = if cfg.standalone {
        format!(
            "[General]\nVerbosity = 0\nDomain = {realm}\n\n\
             [Mapping]\nNobody-User = {}\nNobody-Group = {}\n\n\
             [Translation]\nMethod = {}\n",
            constants::IDMAPD_NOBODY_USER,
            constants::IDMAPD_NOBODY_GROUP,
            constants::IDMAPD_TRANSLATION_METHOD,
        )
    } else {
        format!(
        r#"# GENERATED by nfs-klldap-config — do not edit (source: nfs-klldap.conf)
# Routes user@REALM via nsswitch + getpwnam (nss_wrapper/sssd) for krb5*.

[General]
Verbosity = 0
Domain = {realm}
Local-Realms = {local_realms}

[Mapping]
Nobody-User = {nobody_u}
Nobody-Group = {nobody_g}

[Translation]
Method = {method}
GSS-Methods = {gss}
# krb5/krb5p/krb5i: nsswitch + UseGetpwnam=true (getpwuid_r + getgrouplist LogInfo); see ganesha-ctl id-resolve
"#,
        realm = realm,
        nobody_u = constants::IDMAPD_NOBODY_USER,
        nobody_g = constants::IDMAPD_NOBODY_GROUP,
        method = constants::IDMAPD_TRANSLATION_METHOD,
        gss = constants::IDMAPD_GSS_METHODS,
        )
    };

    crate::atomic_write(out, content.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(out, fs::Permissions::from_mode(0o644));
    }
    Ok(())
}

fn ganesha_debug_enabled() -> bool {
    std::env::var("GANESHA_DEBUG")
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "true" | "1" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

/// Standalone output drops the comments and the principal setting.
fn without_directory_text(conf: &str) -> String {
    conf.lines()
        .filter(|l| !l.trim_start().starts_with('#') && !l.contains("Root_Kerberos_Principal"))
        .map(|l| l.split("  #").next().unwrap_or(l))
        .map(|l| format!("{l}\n"))
        .collect()
}

fn write_ganesha_main(
    cfg: &NfsKlldapConfig,
    mode: EffectiveMode,
    out: &Path,
    exports_dir: &Path,
) -> Result<(), ConfigError> {
    let sec = mode.default_security(cfg);
    let realm = if mode.standalone {
        "localdomain".to_string()
    } else if cfg.standalone {
        cfg.display_realm().to_ascii_uppercase()
    } else {
        cfg.nfsv4_domain()
    };

    let includes: String = cfg
        .shares
        .iter()
        .enumerate()
        .filter(|(_, s)| mode.share_is_exported(s))
        .map(|(i, s)| {
            let name = fragment_basename(i, &s.name);
            format!("%include {}/{}\n", exports_dir.display(), name)
        })
        .collect();

    let rpc_cred_fallback = cfg
        .ganesha
        .enable_rpc_cred_fallback
        .unwrap_or(true);
    let rpc_cred_line = if rpc_cred_fallback {
        "    enable_rpc_cred_fallback = true;  # RPC token gids when uid2grp fails; may mask incomplete nss_wrapper membership.\n"
    } else {
        "    enable_rpc_cred_fallback = false;  # fail closed on uid2grp miss (idhelper authoritative).\n"
    };
    // Manage-gids knobs feed Idmapped_*; idmapped_validity_secs wins (9.13).
    let idmap_validity = cfg
        .ganesha
        .idmapped_validity_secs
        .or_else(|| {
            cfg.ganesha
                .manage_gids_expiration_secs
                .or_else(|| cfg.shares.iter().filter_map(|s| s.manage_gids_expiration).min())
                .map(|v| u32::try_from(v).unwrap_or(u32::MAX))
        })
        .unwrap_or(constants::GANESHA_IDMAPPED_VALIDITY_SECS);
    let negative_cache = cfg
        .ganesha
        .negative_cache_validity_secs
        .unwrap_or(constants::GANESHA_NEGATIVE_CACHE_VALIDITY_SECS);
    let max_uid_to_group_reqs = cfg
        .ganesha
        .max_uid_to_group_reqs
        .unwrap_or(constants::GANESHA_MAX_UID_TO_GROUP_REQS);
    let readdir_res_size = cfg
        .ganesha
        .readdir_res_size
        .unwrap_or(constants::GANESHA_READDIR_RES_SIZE);
    let readdir_max_count_line = cfg
        .ganesha
        .readdir_max_count
        .map(|v| format!("    Readdir_Max_Count = {};\n", v))
        .unwrap_or_default();
    let getattrs_in_complete_read = cfg.ganesha.getattrs_in_complete_read.unwrap_or(false);
    let malloc_trim = cfg.ganesha.malloc_trim.unwrap_or(true);
    let malloc_trim_mb = cfg
        .ganesha
        .malloc_trim_min_threshold_mb
        .unwrap_or(constants::GANESHA_MALLOC_TRIM_MIN_MB);
    let root_krb = cfg
        .ganesha
        .root_kerberos_principals
        .as_deref()
        .unwrap_or(constants::GANESHA_ROOT_KRB_PRINCIPALS);
    // Deliberate 60 default: the out-of-band-change staleness bound.
    let attr_expiry = cfg.ganesha.attr_expiration_secs.unwrap_or(60);

    // Navahi opens the v3 core; off output must stay byte-identical.
    let core_proto = if mode.navahi_discovery {
        "3,4"
    } else {
        constants::GANESHA_PROTOCOLS
    };
    // Core Protocols is start-time-only in ganesha — the restart gate itself.
    let navahi_core_lines = if mode.navahi_discovery {
        "    # Navahi: v3 MOUNT namespace = Pseudo; fixed MNT port for firewalls.\n    Mount_Path_Pseudo = true;\n    MNT_Port = 20048;\n"
    } else {
        ""
    };

    let krb5_body = if mode.standalone {
        "    Active_krb5 = FALSE;\n".to_string()
    } else {
        let keytab = std::env::var("NFS_KLLDAP_KEYTAB_PATH")
            .ok()
            .and_then(|s| s.trim().split(['\r', '\n']).next().map(|l| l.trim().to_string()))
            .filter(|s| !s.is_empty())
            .map(|s| escape_double_quoted(&s))
            .unwrap_or_else(|| "/etc/krb5.keytab".to_string());
        format!(
            "    PrincipalName = \"nfs\";\n    KeytabPath = \"{keytab}\";\n    \
             Active_krb5 = TRUE;\n"
        )
    };

    let mut content = format!(
        r#"NFS_CORE_PARAM {{
    Protocols = {core_proto};
    Enable_UDP = false;
    Bind_addr = 0.0.0.0;
    NFS_Port = 2049;
    Enable_RQUOTA = false;
    Enable_NLM = false;
{navahi_core_lines}    Allow_Set_Io_Flusher_Fail = true;
{rpc_cred_line}    # Bound concurrent uid->groups resolutions hitting SSSD/LLDAP (0 = unlimited).
    Max_Uid_To_Group_Reqs = {uid2grp_reqs};
    Readdir_Res_Size = {readdir_res};
{readdir_max_count_line}    # Extra getattr-per-READ is an ESXi EOF workaround; fleet is Fedora immutable.
    Getattrs_In_Complete_Read = {gicr};
    # Return freed heap to the OS on long-running operation (threshold in MB).
    Enable_malloc_trim = {mtrim};
    Malloc_trim_MinThreshold = {mtrim_mb};
}}

DIRECTORY_SERVICES {{
    DomainName = {realm};
    Pwnam_Implementation = {pwnam};
    Pwutils_Use_Fully_Qualified_Names = true;  # principal2uid uses user@ form; getgrouplist uses passwd login from getpwuid_r.
    # Principal service-name parts granted root. Deliberately excludes `host`
    # so enrolled client machine keytabs cannot act as root on exports.
    Root_Kerberos_Principal = {root_krb};
    # Seconds identity lookups AND getgroups() results under Manage_Gids stay
    # trusted — the single group-trust window on 9.13 (the old core-param
    # spelling warns and is no longer emitted). Group-change propagation =
    # SSSD entry_cache_timeout + this value.
    Idmapped_User_Time_Validity = {idmap_validity};
    Idmapped_Group_Time_Validity = {idmap_validity};
    # Failed-lookup memory: new LDAP users/groups become visible within this window.
    Negative_Cache_Time_Validity = {neg_cache};
}}

NFS_KRB5 {{
{krb5_body}}}

NFSV4 {{
    Only_Numeric_Owners = true;
    Allow_Numeric_Owners = true;
    UseGetpwnam = true;
    RecoveryBackend = fs;
    # Must be volume-backed (nfs-klldap-host.yaml) so clients reclaim locks/opens
    # through grace after a container recreate, not just a process restart.
    RecoveryRoot = {recovery_root};
    Lease_Lifetime = 60;
    # Grace must be >= lease or a restarting server can refuse reclaims
    # (9.13 warns on 45/60); 90/60 is the upstream pairing.
    Grace_Period = 90;
}}

EXPORT_DEFAULTS {{
    SecType = {sec};
    Protocols = {proto};
    # Attribute/ACL cache window; 0 = always fresh (getattr per op).
    Attr_Expiration_Time = {attr_expiry};
}}
"#,
        realm = ganesha_value(&realm),
        sec = sec,
        attr_expiry = attr_expiry,
        proto = constants::GANESHA_PROTOCOLS,
        core_proto = core_proto,
        navahi_core_lines = navahi_core_lines,
        pwnam = constants::GANESHA_PWNAM_IMPL,
        root_krb = root_krb,
        idmap_validity = idmap_validity,
        rpc_cred_line = rpc_cred_line,
        uid2grp_reqs = max_uid_to_group_reqs,
        readdir_res = readdir_res_size,
        readdir_max_count_line = readdir_max_count_line,
        gicr = getattrs_in_complete_read,
        mtrim = malloc_trim,
        mtrim_mb = malloc_trim_mb,
        neg_cache = negative_cache,
        recovery_root = constants::GANESHA_RECOVERY_ROOT,
        krb5_body = krb5_body,
    );

    if mode.standalone {
        content = without_directory_text(&content);
    }

    if ganesha_debug_enabled() {
        // Ganesha 9.13 has no RPCSEC_GSS LOG component; DISPATCH covers GSS.
        content.push_str(
            r#"LOG {
    Default_Log_Level = DEBUG;
    Components {
        CLIENTID = FULL_DEBUG;
        SESSIONS = FULL_DEBUG;
        IDMAPPER = FULL_DEBUG;
        NFS_V4_ACL = DEBUG;
        NFS4 = DEBUG;
        DISPATCH = DEBUG;
        XPRT = DEBUG;
    }
}

"#,
        );
    } else {
        content.push_str(
            r#"LOG {
    Default_Log_Level = INFO;
    Components {
        CLIENTID = EVENT;
        SESSIONS = EVENT;
        IDMAPPER = EVENT;
        XPRT = EVENT;
    }
}

"#,
        );
    }

    content.push_str(&includes);

    crate::atomic_write(out, content.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod value_output_tests {
    use super::*;
    use crate::{Share, SssdSection};
    use std::path::PathBuf;

    fn generate(cfg: &mut NfsKlldapConfig, dir: &Path) -> GenerationPaths {
        cfg.validate_and_derive().expect("valid");
        let paths = GenerationPaths {
            sssd_conf: dir.join("sssd.conf"),
            krb5_conf: dir.join("krb5.conf"),
            ganesha_conf: dir.join("ganesha.conf"),
            exports_dir: dir.join("exports.d"),
            idmap_conf: dir.join("idmapd.conf"),
            nfs_conf: dir.join("nfs.conf"),
            avahi_services_dir: dir.join("avahi-services"),
        };
        generate_all(cfg, &paths).expect("generate");
        paths
    }

    fn config(name: &str, container_path: &str, password: &str) -> NfsKlldapConfig {
        NfsKlldapConfig {
            ldap_uri: "ldaps://klldap.example.org:6360".into(),
            sssd: SssdSection {
                ldap_default_bind_dn: "uid=svc+nfs,ou=people,dc=example,dc=org".into(),
                ldap_default_authtok: password.into(),
                ..Default::default()
            },
            shares: vec![Share {
                name: name.into(),
                host_path: PathBuf::from("/srv/data"),
                container_path: container_path.into(),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn unusual_1_0_values_generate_unchanged_output() {
        let _lock = crate::ENV_TEST_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let password = r#"p@ss ;#{}[]="'\ $word"#;
        let mut cfg = config("Movies_v2.old", "/export/tank-1/My.Movies_v2/", password);
        cfg.shares[0].pseudo_path = Some("/media/movies-4k".into());
        let paths = generate(&mut cfg, tmp.path());

        let sssd = fs::read_to_string(&paths.sssd_conf).unwrap();
        assert!(sssd.contains(&format!("\nldap_default_authtok = {password}\n")));
        let export = fs::read_to_string(paths.exports_dir.join("10-Movies_v2-old.conf")).unwrap();
        assert!(export.contains("\n    Path = /export/tank-1/My.Movies_v2/;\n"), "{export}");
        assert!(export.contains("\n    Pseudo = /media/movies-4k;\n"), "{export}");
        let main = fs::read_to_string(&paths.ganesha_conf).unwrap();
        assert!(main.contains("\n    DomainName = EXAMPLE.ORG;\n"), "{main}");
        assert!(main.contains("KeytabPath = \""), "{main}");
    }

    #[test]
    fn values_outside_the_unquoted_set_are_quoted() {
        let _lock = crate::ENV_TEST_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = config("Caf\u{e9} #1; {new}", "/export/My Movies", "secret");
        cfg.shares[0].pseudo_path = Some("/it's here".into());
        let paths = generate(&mut cfg, tmp.path());

        let export = fs::read_to_string(paths.exports_dir.join("10-Caf---1---new-.conf")).unwrap();
        assert!(export.contains("\n    Path = '/export/My Movies';\n"), "{export}");
        assert!(export.contains("\n    Pseudo = \"/it's here\";\n"), "{export}");
    }

    const NFS_1_0: &str = r#"# GENERATED by nfs-klldap-config — do not edit (source: nfs-klldap.conf)
[general]
pipefs-directory=/run/rpc_pipefs

[gssd]
use-machine-creds=0
"#;

    /// Everything above the ignored-attributes comment block.
    const SSSD_1_0: &str = r#"# GENERATED by nfs-klldap-config — do not edit (source: nfs-klldap.conf)
# Realm: EXAMPLE.ORG | domain: default | auth: ldap | enumerate: false

[sssd]
config_file_version = 2
services = nss, pam
domains = default

[nss]
filter_users = root
filter_groups = root

[domain/default]
id_provider = ldap
auth_provider = ldap
ldap_uri = ldaps://klldap.example.org:6360
ldap_search_base = dc=example,dc=org
ldap_default_bind_dn = uid=svc+nfs,ou=people,dc=example,dc=org
ldap_default_authtok = secret
cache_credentials = true
# SSSD entry cache timeouts from nfs-klldap.conf (defaults below)
entry_cache_timeout = 180
entry_negative_timeout = 60
ldap_user_search_base = dc=example,dc=org
ldap_user_search_scope = sub
ldap_user_object_class = posixAccount
ldap_user_name = uid
ldap_user_uid_number = uidNumber
ldap_user_gid_number = gidNumber
ldap_user_home_directory = homeDirectory
ldap_user_shell = loginShell

ldap_group_search_base = dc=example,dc=org
ldap_group_search_scope = sub
ldap_group_object_class = posixGroup
ldap_group_name = cn
ldap_group_gid_number = gidNumber
# For KLLDAP + rfc2307bis we recommend "member" (DNs) or "uniqueMember\"
# Defaults to "member" when kllldap_ignored_attributes is active.
ldap_group_member = member

ldap_schema = rfc2307bis
ldap_pwd_policy = none
ldap_id_mapping = false
enumerate = false
access_provider = permit
# Informational (computed from active POSIX attribute mappings above):
# ldap_user_extra_attrs only *adds* (it does not restrict).
# Shown for reference/debugging only:
#ldap_user_attributes = uid,uidNumber,gidNumber,homeDirectory,loginShell,objectClass
#ldap_group_attributes = cn,gidNumber,member,objectClass
krb5_realm = EXAMPLE.ORG
krb5_server = klldap.example.org
krb5_kpasswd = klldap.example.org
ldap_tls_reqcert = never
"#;

    const KRB5_1_0: &str = r#"[libdefaults]
    default_realm = EXAMPLE.ORG
    dns_lookup_realm = false
    dns_lookup_kdc = false
    rdns = false
    ticket_lifetime = 24h
    renew_lifetime = 7d
    forwardable = true

[realms]
    EXAMPLE.ORG = {
        kdc = klldap.example.org
        admin_server = klldap.example.org
    }

[domain_realm]
    .example.org = EXAMPLE.ORG
    example.org = EXAMPLE.ORG
"#;

    const IDMAPD_1_0: &str = r#"# GENERATED by nfs-klldap-config — do not edit (source: nfs-klldap.conf)
# Routes user@REALM via nsswitch + getpwnam (nss_wrapper/sssd) for krb5*.

[General]
Verbosity = 0
Domain = EXAMPLE.ORG
Local-Realms = EXAMPLE.ORG

[Mapping]
Nobody-User = nobody
Nobody-Group = nogroup

[Translation]
Method = nsswitch
GSS-Methods = nsswitch
# krb5/krb5p/krb5i: nsswitch + UseGetpwnam=true (getpwuid_r + getgrouplist LogInfo); see ganesha-ctl id-resolve
"#;

    const GANESHA_1_0: &str = r#"NFS_CORE_PARAM {
    Protocols = 4;
    Enable_UDP = false;
    Bind_addr = 0.0.0.0;
    NFS_Port = 2049;
    Enable_RQUOTA = false;
    Enable_NLM = false;
    Allow_Set_Io_Flusher_Fail = true;
    enable_rpc_cred_fallback = true;  # RPC token gids when uid2grp fails; may mask incomplete nss_wrapper membership.
    # Bound concurrent uid->groups resolutions hitting SSSD/LLDAP (0 = unlimited).
    Max_Uid_To_Group_Reqs = 64;
    Readdir_Res_Size = 32768;
    # Extra getattr-per-READ is an ESXi EOF workaround; fleet is Fedora immutable.
    Getattrs_In_Complete_Read = false;
    # Return freed heap to the OS on long-running operation (threshold in MB).
    Enable_malloc_trim = true;
    Malloc_trim_MinThreshold = 1024;
}

DIRECTORY_SERVICES {
    DomainName = EXAMPLE.ORG;
    Pwnam_Implementation = nsswitch;
    Pwutils_Use_Fully_Qualified_Names = true;  # principal2uid uses user@ form; getgrouplist uses passwd login from getpwuid_r.
    # Principal service-name parts granted root. Deliberately excludes `host`
    # so enrolled client machine keytabs cannot act as root on exports.
    Root_Kerberos_Principal = nfs, root;
    # Seconds identity lookups AND getgroups() results under Manage_Gids stay
    # trusted — the single group-trust window on 9.13 (the old core-param
    # spelling warns and is no longer emitted). Group-change propagation =
    # SSSD entry_cache_timeout + this value.
    Idmapped_User_Time_Validity = 180;
    Idmapped_Group_Time_Validity = 180;
    # Failed-lookup memory: new LDAP users/groups become visible within this window.
    Negative_Cache_Time_Validity = 60;
}

NFS_KRB5 {
    PrincipalName = "nfs";
    KeytabPath = "/etc/krb5.keytab";
    Active_krb5 = TRUE;
}

NFSV4 {
    Only_Numeric_Owners = true;
    Allow_Numeric_Owners = true;
    UseGetpwnam = true;
    RecoveryBackend = fs;
    # Must be volume-backed (nfs-klldap-host.yaml) so clients reclaim locks/opens
    # through grace after a container recreate, not just a process restart.
    RecoveryRoot = /var/lib/nfs/ganesha;
    Lease_Lifetime = 60;
    # Grace must be >= lease or a restarting server can refuse reclaims
    # (9.13 warns on 45/60); 90/60 is the upstream pairing.
    Grace_Period = 90;
}

EXPORT_DEFAULTS {
    SecType = krb5p;
    Protocols = 4;
    # Attribute/ACL cache window; 0 = always fresh (getattr per op).
    Attr_Expiration_Time = 60;
}
LOG {
    Default_Log_Level = INFO;
    Components {
        CLIENTID = EVENT;
        SESSIONS = EVENT;
        IDMAPPER = EVENT;
        XPRT = EVENT;
    }
}

"#;

    const EXPORT_1_0: &str = r#"# Generated from nfs-klldap.conf share "movies"
EXPORT {
    Export_Id = 53310;
    Path = /export/movies;
    Pseudo = /movies;
    Disable_ACL = true;
    SecType = krb5p;
    Squash = root_squash;
    Manage_Gids = true;
    Read_Access_Check_Policy = pre;
    PrefRead = 1048576;
    PrefWrite = 1048576;

    CLIENT {
        Clients = *;
        Access_Type = RW;
        Protocols = 4;
    }

    FSAL {
        Name = VFS;
    }
}
"#;

    fn directory_cfg() -> NfsKlldapConfig {
        let mut cfg = config("movies", "/export/movies", "secret");
        cfg.ldap_uri = "ldaps://klldap.example.org:6360".into();
        cfg.shares[0].enable_acl = Some(false);
        cfg
    }

    /// The expected text is the 1.0 templates filled in by hand.
    #[test]
    fn directory_mode_output_is_byte_for_byte_as_before() {
        let _lock = crate::ENV_TEST_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let paths = generate(&mut directory_cfg(), tmp.path());
        let read = |p: &Path| fs::read_to_string(p).unwrap();

        let ignored = ignored_attributes::get_kllldap_ignored_attributes_comment_block();
        assert_eq!(read(&paths.sssd_conf), format!("{SSSD_1_0}{ignored}"));
        assert_eq!(read(&paths.nfs_conf), NFS_1_0);
        assert_eq!(read(&paths.krb5_conf), KRB5_1_0);
        assert_eq!(read(&paths.idmap_conf), IDMAPD_1_0);
        let include = format!("%include {}/10-movies.conf\n", paths.exports_dir.display());
        assert_eq!(read(&paths.ganesha_conf), format!("{GANESHA_1_0}{include}"));
        assert_eq!(read(&paths.exports_dir.join("10-movies.conf")), EXPORT_1_0);

        let mut verified = directory_cfg();
        verified.sssd.ldap_tls_cacert = Some("/etc/ssl/certs/ca-certificates.crt".into());
        let verified_paths = generate(&mut verified, tmp.path());
        let sssd_verified = read(&verified_paths.sssd_conf);
        assert!(sssd_verified.contains("ldap_tls_cacert = /etc/ssl/certs/ca-certificates.crt"));
        assert!(!sssd_verified.contains("ldap_tls_reqcert = never"));
    }

    #[test]
    fn standalone_output_has_no_directory_text() {
        let _lock = crate::ENV_TEST_LOCK.lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let mut before = directory_cfg();
        before.shares.push(Share {
            name: "secure".into(),
            host_path: PathBuf::from("/srv/secure"),
            container_path: "/export/secure".into(),
            security: Some("krb5p".into()),
            enable_acl: Some(false),
            ..Default::default()
        });
        let paths = generate(&mut before, tmp.path());
        assert!(paths.sssd_conf.exists());
        assert!(paths.exports_dir.join("11-secure.conf").exists());

        let mut cfg = NfsKlldapConfig {
            standalone: true,
            shares: before.shares.clone(),
            navahi_discovery: true,
            ..Default::default()
        };
        cfg.shares[0].navahi_insecure = Some(true);
        cfg.shares[1].navahi_insecure = Some(true);
        let paths = generate(&mut cfg, tmp.path());

        assert!(!paths.sssd_conf.exists());
        assert!(!paths.exports_dir.join("11-secure.conf").exists());
        let export = fs::read_to_string(paths.exports_dir.join("10-movies.conf")).unwrap();
        assert!(export.contains("\n    SecType = sys;\n"), "{export}");
        assert!(export.contains("\n    Manage_Gids = false;\n"), "{export}");
        let main = fs::read_to_string(&paths.ganesha_conf).unwrap();
        assert!(main.contains("Active_krb5 = FALSE;"), "{main}");
        assert!(main.contains("DomainName = localdomain;"), "{main}");
        assert!(main.contains("Only_Numeric_Owners = true;"), "{main}");
        assert!(!main.contains("11-secure"), "{main}");

        let mut files = vec![paths.krb5_conf, paths.idmap_conf, paths.nfs_conf, paths.ganesha_conf];
        for dir in [&paths.exports_dir, &paths.avahi_services_dir] {
            files.extend(fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()));
        }
        for file in files {
            let text = fs::read_to_string(&file).unwrap().to_ascii_lowercase();
            let text = text.replace("klldap", "");
            for word in ["ldap", "sssd", "realm", "keytab", "principal"] {
                assert!(!text.contains(word), "{word} in {}: {text}", file.display());
            }
        }
    }

    #[test]
    fn export_id_is_stable_across_share_reordering_and_mode_is_restart_gated() {
        let _lock = crate::ENV_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let mk_share = |name: &str| Share {
            name: name.into(),
            host_path: PathBuf::from(format!("/srv/{name}")),
            container_path: format!("/export/{name}"),
            enable_acl: Some(false),
            navahi_insecure: Some(true),
            ..Default::default()
        };
        let mut a = NfsKlldapConfig {
            ldap_uri: "ldaps://dir.example.test:6360".into(),
            sssd: SssdSection {
                ldap_default_bind_dn: "uid=svc,ou=people,dc=example,dc=test".into(),
                ldap_default_authtok: "secret".into(),
                ..Default::default()
            },
            shares: vec![mk_share("alpha"), mk_share("beta")],
            ..Default::default()
        };
        let paths = generate(&mut a, dir.path());
        let id_line = |p: &Path| {
            fs::read_to_string(p)
                .unwrap()
                .lines()
                .find(|l| l.contains("Export_Id"))
                .unwrap()
                .to_string()
        };
        let beta_before = id_line(&paths.exports_dir.join("11-beta.conf"));

        // Reordering puts beta first without shifting its Export_Id.
        a.shares.reverse();
        generate_all(&a, &paths).unwrap();
        let beta_after = id_line(&paths.exports_dir.join("10-beta.conf"));
        assert_eq!(beta_before, beta_after);

        // SIGHUP keeps running mode even when disk toggles standalone+navahi.
        assert!(paths.sssd_conf.is_file());
        a.standalone = true;
        a.navahi_discovery = true;
        std::env::set_var("NFS_KLLDAP_EFFECTIVE_STANDALONE", "0");
        std::env::set_var("NFS_KLLDAP_EFFECTIVE_NAVAHI", "0");
        let res = generate_all(&a, &paths);
        std::env::remove_var("NFS_KLLDAP_EFFECTIVE_STANDALONE");
        std::env::remove_var("NFS_KLLDAP_EFFECTIVE_NAVAHI");
        res.unwrap();
        assert!(paths.sssd_conf.is_file(), "SIGHUP must not delete running sssd.conf");
        let frag = fs::read_to_string(paths.exports_dir.join("10-beta.conf")).unwrap();
        assert!(frag.contains("SecType = krb5p;"), "SIGHUP must not leak sys: {frag}");
        assert!(!paths.avahi_services_dir.join("nfs-klldap-beta.service").exists());
    }
}
