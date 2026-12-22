//! Data model for nfs-klldap.conf (validate + generate are separate modules).

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Top-level config (nfs-klldap.conf).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NfsKlldapConfig {
    #[serde(default)]
    pub ldap_uri: String,

    /// Plain NFS server with no directory: owners and groups are numbers.
    #[serde(default)]
    pub standalone: bool,

    /// KLLDAP web address for check-in; blank searches the ldap_uri host for
    /// https. An http:// address is how plain http is allowed.
    #[serde(default)]
    pub klldap_web_url: Option<String>,

    /// Navahi Network Discovery: advertise flagged shares over mDNS and open
    /// their NFSv3/AUTH_SYS click-mount path. Restart-gated — applies on full
    /// recycle / container start, never on SIGHUP.
    #[serde(default)]
    pub navahi_discovery: bool,

    #[serde(default)]
    pub storage: StorageSection,

    #[serde(default)]
    pub server: ServerSection,

    #[serde(default)]
    pub sssd: SssdSection,

    #[serde(default)]
    pub kerberos: KerberosSection,

    #[serde(default)]
    pub ganesha: GaneshaSection,

    #[serde(default)]
    pub management: ManagementSection,

    #[serde(default)]
    pub probe: ProbeSection,

    #[serde(default)]
    pub host: HostSection,

    #[serde(default)]
    pub webui: WebuiSection,

    #[serde(default)]
    pub shares: Vec<Share>,

    /// Populated at load time from raw TOML (not serialized).
    #[serde(skip)]
    pub share_warnings: Vec<ShareFieldWarning>,

    /// Values cut to one line while loading (not serialized).
    #[serde(skip)]
    pub load_repairs: Vec<LoadRepair>,
}

/// The value a setting had before loading cut it to one line.
#[derive(Debug, Clone)]
pub struct LoadRepair {
    pub key: &'static str,
    pub original: String,
}

/// Recognized keys inside each `[[shares]]` table in nfs-klldap.conf.
pub const SHARE_KNOWN_KEYS: &[&str] = &[
    "name",
    "host_path",
    "pseudo_path",
    "security",
    "rw",
    "squash",
    "cache_profile",
    "pref_read",
    "pref_write",
    "enable_acl",
    "manage_gids",
    "read_access_policy",
    "manage_gids_expiration",
    "container_path",
    "source_path",
    "umask",
    "attr_expiration_secs",
    "navahi_insecure",
    "collab_group",
];

/// Warning for unrecognized keys in a `[[shares]]` table (config still loads).
#[derive(Debug, Clone)]
pub struct ShareFieldWarning {
    pub share_index: usize,
    pub share_name: Option<String>,
    pub unknown_keys: Vec<String>,
}

impl ShareFieldWarning {
    /// Find a warning for a loaded share (match by index, then by name).
    pub fn for_share<'a>(
        warnings: &'a [Self],
        share_index: usize,
        share_name: &str,
    ) -> Option<&'a Self> {
        warnings
            .iter()
            .find(|w| w.share_index == share_index || w.share_name.as_deref() == Some(share_name))
    }

    pub fn display_message(&self) -> String {
        let label = self
            .share_name
            .as_deref()
            .map(|n| format!("\"{}\"", n))
            .unwrap_or_else(|| format!("index {}", self.share_index));
        if self.unknown_keys.iter().any(|k| k == "ganesha_path") {
            return format!(
                "share {} (index {}): `ganesha_path` was renamed to required `container_path` — \
                 set `container_path` to the directory inside the container (maps to Ganesha Path=).",
                label, self.share_index
            );
        }
        format!(
            "share {} (index {}): unrecognized [[shares]] key(s) {:?} — ignored by generator. \
             Remove from nfs-klldap.conf or delete this share and re-add via System Settings → Shares.",
            label, self.share_index, self.unknown_keys
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StorageSection {
    #[serde(default = "default_container_root")]
    pub container_root: String,
}

fn default_container_root() -> String {
    "/export".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ServerSection {
    pub hostname: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SssdSection {
    #[serde(default)]
    pub ldap_default_bind_dn: String,
    #[serde(default)]
    pub ldap_default_authtok: String,
    /// Derived 636/389 port is reference only because SSSD uses ldap_uri.
    pub port: Option<u16>,
    pub ldap_user_search_base: Option<String>,
    pub ldap_group_search_base: Option<String>,

    /// Optional explicit override for the main ldap_search_base.
    /// When unset, it is derived from the Kerberos realm (recommended).
    pub ldap_search_base: Option<String>,

    /// TLS options emitted verbatim into generated sssd.conf.
    pub ldap_tls_reqcert: Option<String>,
    pub ldap_tls_cacert: Option<String>,
    /// PEM text of the certificate the admin confirmed in the WebUI. Kept in
    /// this file so that it stays the only one to back up.
    pub ldap_tls_certificate: Option<String>,
    pub ldap_id_use_start_tls: Option<bool>,

    // POSIX attribute mapping uses LLDAP defaults unless overridden here.
    pub enumerate: Option<bool>,

    // Object classes (LLDAP typical is inetOrgPerson + posixAccount aux).
    pub ldap_user_object_class: Option<String>,
    pub ldap_group_object_class: Option<String>,

    // User attr mappings (for UID/GID + home/shell).
    pub ldap_user_name: Option<String>,
    pub ldap_user_uid_number: Option<String>,
    pub ldap_user_gid_number: Option<String>,
    pub ldap_user_home_directory: Option<String>,
    pub ldap_user_shell: Option<String>,
    pub ldap_user_fullname: Option<String>,

    // Group attribute mappings override LLDAP defaults when set.
    pub ldap_group_name: Option<String>,
    pub ldap_group_gid_number: Option<String>,
    pub ldap_group_member: Option<String>,

    pub domain: Option<String>,
    pub kllldap_ignored_attributes: Option<bool>,
    pub auth_provider: Option<String>,
    pub chpass_provider: Option<String>,
    pub ldap_schema: Option<String>,
    pub ldap_id_mapping: Option<bool>,
    pub ldap_auth_disable_tls_never_use_in_production: Option<bool>,
    pub access_provider: Option<String>,
    pub use_fully_qualified_names: Option<bool>,
    pub krb5_server: Option<String>,
    pub krb5_kpasswd: Option<String>,
    pub krb5_validate: Option<bool>,
    pub krb5_store_password_if_offline: Option<bool>,
    /// Names the krbPrincipalName LDAP attribute for Kerberos principals.
    pub ldap_user_principal_name: Option<String>,

    pub entry_cache_timeout: Option<u32>,
    pub entry_negative_timeout: Option<u32>,
}

pub use nfs_klldap_identity::PosixAttributeMapping;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct KerberosSection {
    pub realm: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GaneshaSection {
    #[serde(default = "default_security")]
    pub default_security: String,
    /// Runs an optional executable after each successful generate pass.
    pub post_generate_hook: Option<String>,
    /// Extra krb5 principals to materialize in nss_wrapper before Ganesha accepts clients.
    #[serde(default)]
    pub warm_principals: Vec<String>,
    /// When false, omit enable_rpc_cred_fallback in ganesha.conf (fail closed on uid2grp miss).
    pub enable_rpc_cred_fallback: Option<bool>,
    /// Override Idmapped_*_Time_Validity (default 180; also getgroups window on 9.13).
    /// Wins over manage_gids_expiration_secs and per-share manage_gids_expiration.
    pub idmapped_validity_secs: Option<u32>,
    /// Root_Kerberos_Principal tokens (none|nfs|root|host|all). Default "nfs, root".
    pub root_kerberos_principals: Option<String>,
    /// Seeds Idmapped_* when idmapped_validity_secs is unset (default 180, max 604800).
    /// Core Manage_Gids_Expiration is not emitted on 9.13.
    pub manage_gids_expiration_secs: Option<u64>,
    /// DIRECTORY_SERVICES Negative_Cache_Time_Validity seconds (default 60):
    /// how long a failed user/group lookup is remembered.
    pub negative_cache_validity_secs: Option<u32>,
    /// NFS_CORE_PARAM Max_Uid_To_Group_Reqs — concurrent uid→groups lookups
    /// allowed against SSSD/LDAP (default 64; 0 = unlimited).
    pub max_uid_to_group_reqs: Option<u32>,
    /// NFS_CORE_PARAM Readdir_Res_Size response bytes (default 32768).
    pub readdir_res_size: Option<u32>,
    /// NFS_CORE_PARAM Readdir_Max_Count entries (emitted only when set).
    pub readdir_max_count: Option<u32>,
    /// Extra getattr after each READ to revalidate EOF — only ESXi clients
    /// need it; default false (upstream default is true).
    pub getattrs_in_complete_read: Option<bool>,
    /// Enable_malloc_trim for flat long-running memory (default true).
    pub malloc_trim: Option<bool>,
    /// Malloc_trim_MinThreshold in MB (default 1024; upstream 15360 never
    /// fires under the 4 GB container memory limit).
    pub malloc_trim_min_threshold_mb: Option<u32>,
    /// EXPORT_DEFAULTS Attr_Expiration_Time seconds (default 60 — Ganesha's
    /// default made deliberate). Bounds how stale served attributes/ACLs can
    /// be after out-of-band chown/chmod/setfacl (WebUI edits). 0 disables
    /// attribute caching entirely: always fresh, one getattr per op.
    pub attr_expiration_secs: Option<i32>,
}

fn default_security() -> String {
    "krb5p".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ManagementSection {
    pub webui_admin_group: Option<String>,
}

/// Startup identity-probe identities; unset auto-picks from the directory.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProbeSection {
    /// Sample LDAP user probed at startup (name@REALM or bare name).
    pub user_principal: Option<String>,
    /// Enrolled client machine probed as host/<name>@REALM.
    pub client_host: Option<String>,
}

/// Host deployment mode runs WebUI and SSSD only when host_nfs is true.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HostSection {
    /// In sidecar mode the host nfsd reads bind-mounted export fragments.
    pub host_nfs: Option<bool>,
}

/// WebUI runtime options come from [webui] but NFS_KLLDAP_WEBUI_* env wins.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WebuiSection {
    /// Setting tls to false disables TLS for reverse-proxy mode.
    pub tls: Option<bool>,
    /// Sets custom cert PEM unless NFS_KLLDAP_WEBUI_TLS_CERT wins.
    pub tls_cert: Option<String>,
    /// Sets custom key PEM unless NFS_KLLDAP_WEBUI_TLS_KEY wins.
    pub tls_key: Option<String>,
    /// WebUI auto-logout in minutes (default 720 = 12h, minimum 5). Governs
    /// sessions created after the next full restart; existing sessions keep
    /// their stored expiry.
    pub session_timeout_minutes: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Share {
    pub name: String,
    /// Host-visible path: UI allow-list and ownership (see architecture docs).
    pub host_path: PathBuf,
    /// Client Pseudo path; default `/{name}`. Alias: `export_path`.
    #[serde(alias = "export_path")]
    pub pseudo_path: Option<String>,
    pub security: Option<String>,
    pub rw: Option<bool>,
    pub squash: Option<String>,
    /// UI profile name → PrefRead/PrefWrite (wins over raw pref_*).
    pub cache_profile: Option<String>,
    /// Raw PrefRead when cache_profile is absent.
    pub pref_read: Option<u64>,
    /// Raw PrefWrite when cache_profile is absent.
    pub pref_write: Option<u64>,
    /// Tri-state ACL class: true / false / unset=auto (probe-proven).
    pub enable_acl: Option<bool>,
    pub manage_gids: Option<bool>,
    pub read_access_policy: Option<String>,
    /// Deprecated seed for global Idmapped_* when [ganesha] knobs unset.
    pub manage_gids_expiration: Option<u64>,
    /// In-container serve path (Ganesha EXPORT Path=).
    pub container_path: String,
    /// Optional staging source; hook syncs source → container_path when set.
    pub source_path: Option<String>,
    /// Per-export Attr_Expiration_Time override (0 = always fresh).
    pub attr_expiration_secs: Option<i32>,
    /// Advertise over mDNS + NFSv3/AUTH_SYS click-mount; acts only while the
    /// top-level navahi_discovery toggle is on.
    pub navahi_insecure: Option<bool>,
    /// Retired: hard generate error; use Inherit-tab default ACLs + setgid.
    pub umask: Option<String>,
    /// The KLLDAP group a "share for a group" was made from. Set by that
    /// feature; carried to the client manifest so the kit can set umask 002
    /// for its members. None for an ordinary share.
    pub collab_group: Option<String>,
}

/// Derive the Ganesha NFSv4 Pseudo path from `pseudo_path`, or `/{name}` when unset.
pub fn derive_share_pseudo(share: &Share) -> String {
    let default = format!("/{}", share.name);
    let raw = share.pseudo_path.as_deref().unwrap_or(&default);
    if raw.starts_with('/') {
        raw.to_string()
    } else {
        format!("/{}", raw)
    }
}

/// Single Navahi gate for every surface (generator, avahi XML set, UI): the
/// per-share flag acts only while the global toggle is on.
pub fn share_navahi_effective(cfg: &NfsKlldapConfig, share: &Share) -> bool {
    cfg.navahi_discovery && share.navahi_insecure == Some(true) && cfg.share_is_exported(share)
}

impl Default for Share {
    fn default() -> Self {
        Self {
            name: String::new(),
            host_path: PathBuf::new(),
            pseudo_path: None,
            security: None,
            rw: Some(true),
            squash: Some("root_squash".to_string()),
            cache_profile: Some("Default".to_string()),
            pref_read: None,
            pref_write: None,
            enable_acl: None,
            manage_gids: None,
            read_access_policy: None,
            manage_gids_expiration: None,
            container_path: String::new(),
            source_path: None,
            umask: None,
            attr_expiration_secs: None,
            navahi_insecure: None,
            collab_group: None,
        }
    }
}

/// Output paths for generated configuration (container namespace).
#[derive(Debug, Clone)]
pub struct GenerationPaths {
    pub sssd_conf: PathBuf,
    pub krb5_conf: PathBuf,
    pub ganesha_conf: PathBuf,
    pub exports_dir: PathBuf,
    /// Holds the output path for generated idmapd.conf.
    pub idmap_conf: PathBuf,
    /// Holds the output path for nfs-utils client defaults.
    pub nfs_conf: PathBuf,
    /// Navahi mDNS service XMLs; regenerated/pruned per apply.
    pub avahi_services_dir: PathBuf,
}

/// Where the generator writes the confirmed certificate for SSSD to read.
pub fn trusted_certificate_path() -> PathBuf {
    std::env::var("NFS_KLLDAP_TRUSTED_CERT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/var/lib/nfs-klldap/klldap-ca.pem"))
}

impl SssdSection {
    /// The file that vouches for the directory's certificate: the admin's own
    /// if one is named, else the one written from `ldap_tls_certificate`.
    pub fn tls_ca_file(&self) -> Option<String> {
        let own = self.ldap_tls_cacert.as_deref().map(str::trim).filter(|v| !v.is_empty());
        if let Some(own) = own {
            return Some(own.to_string());
        }
        self.ldap_tls_certificate
            .as_deref()
            .filter(|pem| !pem.trim().is_empty())
            .map(|_| trusted_certificate_path().display().to_string())
    }
}

impl Default for GenerationPaths {
    fn default() -> Self {
        Self::from_env()
    }
}

impl GenerationPaths {
    /// Resolves output paths from env vars or container defaults.
    pub fn from_env() -> Self {
        let env_path = |key: &str, default: &str| -> PathBuf {
            std::env::var(key)
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from(default))
        };
        Self {
            sssd_conf: env_path("SSSD_CONF", "/etc/sssd/sssd.conf"),
            krb5_conf: env_path("KRB5_CONF", "/etc/krb5.conf"),
            ganesha_conf: env_path("GANESHA_CONF", "/etc/ganesha/ganesha.conf"),
            exports_dir: env_path("EXPORTS_DIR", "/etc/ganesha/exports.d"),
            idmap_conf: env_path("IDMAP_CONF", "/etc/idmapd.conf"),
            nfs_conf: env_path("NFS_CONF", "/etc/nfs.conf"),
            avahi_services_dir: env_path("AVAHI_SERVICES_DIR", "/etc/avahi/services"),
        }
    }
}

// Cache profile names in [[shares]] resolve to Ganesha PrefRead and PrefWrite.

pub const CACHE_PROFILES: &[&str] = &[
    "Default",
    "Read - Basic",
    "Read - Heavy",
    "Mixed Use",
    "Write - Heavy",
];

/// Resolves a cache profile to Ganesha PrefRead and PrefWrite byte counts.
pub fn resolve_cache_profile(profile: &str) -> Option<(u64, u64)> {
    match profile.trim() {
        "Default" => Some((1048576, 1048576)),
        "Read - Basic" => Some((4194304, 4194304)),
        "Read - Heavy" => Some((16777216, 8388608)),
        "Mixed Use" => Some((4194304, 4194304)),
        "Write - Heavy" => Some((2097152, 16777216)),
        _ => None,
    }
}
