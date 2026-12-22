//! Validates config and builds realm, bases.

use std::collections::HashSet;
use std::path::PathBuf;

use crate::{
    config::{ShareFieldWarning, SHARE_KNOWN_KEYS},
    ConfigError, NfsKlldapConfig, Share,
};

/// True for empty realm or uppercase placeholder sentinels (EXAMPLE.COM / EXA.
/// Lowercase FQDN-style realms (e.g. example.com) are real values, not placeh.
pub(crate) fn is_kerberos_placeholder_realm(r: &str) -> bool {
    let t = r.trim();
    if t.is_empty() {
        return true;
    }
    if t.chars().any(|c| c.is_ascii_lowercase()) {
        return false;
    }
    t.eq_ignore_ascii_case("EXAMPLE.COM") || t.eq_ignore_ascii_case("EXAMPLE")
}

/// Scan a parsed TOML document for unrecognized keys in `[[shares]]` tables
/// (single-parse load path).
fn detect_share_unknown_keys_value(root: &toml::Value) -> Vec<ShareFieldWarning> {
    let Some(shares) = root.get("shares").and_then(|s| s.as_array()) else {
        return vec![];
    };

    let mut warnings = Vec::new();
    for (idx, entry) in shares.iter().enumerate() {
        let Some(table) = entry.as_table() else {
            continue;
        };
        let unknown_keys: Vec<String> = table
            .keys()
            .filter(|k| {
                let ks = k.as_str();
                !SHARE_KNOWN_KEYS.contains(&ks) && ks != "export_path"
            })
            .cloned()
            .collect();
        if unknown_keys.is_empty() {
            continue;
        }
        let share_name = table
            .get("name")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        warnings.push(ShareFieldWarning {
            share_index: idx,
            share_name,
            unknown_keys,
        });
    }
    warnings
}

/// A tab is the one control character that cannot end a line.
fn is_refused_control(c: char) -> bool {
    c.is_control() && c != '\t'
}

const LINE_BREAKS: [char; 2] = ['\r', '\n'];

/// The first line with text in it, used when a value holds a line break.
fn first_text_line(value: &str) -> &str {
    value
        .split(LINE_BREAKS)
        .find(|line| !line.trim().is_empty())
        .unwrap_or("")
}

/// True for realm text that krb5.conf cannot hold as a section key.
fn is_odd_realm(realm: &str) -> bool {
    realm
        .trim()
        .contains(|c: char| c.is_whitespace() || "{}[]=\"".contains(c))
}

/// True when `uri` starts with `ldap://` or `ldaps://` (ASCII case-insensitive).
pub fn has_ldap_scheme(uri: &str) -> bool {
    let low = uri.trim().to_ascii_lowercase();
    low.starts_with("ldap://") || low.starts_with("ldaps://")
}

/// One config string that reaches a generated file.
struct GeneratedString<'a> {
    key: &'static str,
    share: Option<(usize, String)>,
    value: &'a mut String,
}

impl GeneratedString<'_> {
    fn label(&self) -> String {
        match &self.share {
            Some((i, _)) => format!("shares[{i}].{}", self.key),
            None => self.key.to_string(),
        }
    }

    /// Stable key across share deletions/reorders for check_for_save diffing.
    fn concern_key(&self) -> String {
        match &self.share {
            Some((_, name)) => format!("share:{name}.{}", self.key),
            None => self.key.to_string(),
        }
    }
}

/// A setting that loads but is not accepted as a new value on save.
struct SaveConcern {
    key: String,
    value: String,
    message: String,
}

fn has_parent_component(path: &str) -> bool {
    path.split('/').any(|c| c == "..")
}

fn normalize_blank(field: &mut Option<String>) {
    if let Some(v) = field {
        if v.trim().is_empty() {
            *field = None;
        } else {
            *field = Some(v.trim().to_string());
        }
    }
}

impl NfsKlldapConfig {
    pub fn load(path: &std::path::Path) -> Result<Self, ConfigError> {
        let mut cfg = Self::load_unchecked(path)?;
        cfg.validate_and_derive()?;
        Ok(cfg)
    }

    /// Parse nfs-klldap.conf without validation.
    /// For first-run WebUI before realm/bind are set.
    pub fn load_unchecked(path: &std::path::Path) -> Result<Self, ConfigError> {
        let contents = std::fs::read_to_string(path).map_err(ConfigError::Io)?;
        Self::parse_str(&path.display().to_string(), &contents)
    }

    /// Parse + env overrides, no validation, for wizard-stage consumers
    /// (step gating, bind probes). The first-run config is deliberately
    /// incomplete, so the strict `load` would reject it for missing the very
    /// fields the wizard is about to supply.
    pub fn load_lenient(path: &std::path::Path) -> Result<Self, ConfigError> {
        let mut cfg = Self::load_unchecked(path)?;
        cfg.apply_core_env_overrides();
        Ok(cfg)
    }

    /// Parse config text without validation (no file read): one string parse
    /// serves both the struct and the unknown-key scan. A failed tree
    /// deserialize re-parses the string only to keep the span-rich message.
    pub fn parse_str(path_label: &str, contents: &str) -> Result<Self, ConfigError> {
        let root: toml::Value = toml::from_str(contents).map_err(|e| ConfigError::Parse {
            path: path_label.to_string(),
            msg: e.to_string(),
        })?;
        let share_warnings = detect_share_unknown_keys_value(&root);
        let mut cfg: Self = match root.try_into() {
            Ok(c) => c,
            Err(_) => toml::from_str(contents).map_err(|e| ConfigError::Parse {
                path: path_label.to_string(),
                msg: e.to_string(),
            })?,
        };
        cfg.share_warnings = share_warnings;
        Ok(cfg)
    }

    pub fn validate_and_derive(&mut self) -> Result<(), ConfigError> {
        self.apply_core_env_overrides();

        if !self.standalone && self.ldap_uri.trim().is_empty() {
            return Err(ConfigError::Validation("ldap_uri is required".into()));
        }
        if !self.standalone {
            let uri = self.ldap_uri.trim();
            if !uri.is_empty() && !has_ldap_scheme(uri) {
                eprintln!(
                    "WARN [nfs-klldap-config] ldap_uri '{uri}' is missing a scheme; \
                     use ldaps:// or ldap://."
                );
            }
        }
        if self.standalone && !self.ldap_uri.trim().is_empty() {
            eprintln!(
                "INFO [nfs-klldap-config] standalone = true: ldap_uri and the other \
                 directory settings are kept in the file but not used."
            );
        }

        {
            let s = &mut self.sssd;
            normalize_blank(&mut s.ldap_search_base);
            normalize_blank(&mut s.ldap_user_search_base);
            normalize_blank(&mut s.ldap_group_search_base);
            normalize_blank(&mut s.ldap_tls_reqcert);
            normalize_blank(&mut s.ldap_tls_cacert);
            normalize_blank(&mut s.ldap_tls_certificate);
            normalize_blank(&mut s.ldap_user_object_class);
            normalize_blank(&mut s.ldap_group_object_class);
            normalize_blank(&mut s.ldap_user_name);
            normalize_blank(&mut s.ldap_user_uid_number);
            normalize_blank(&mut s.ldap_user_gid_number);
            normalize_blank(&mut s.ldap_user_home_directory);
            normalize_blank(&mut s.ldap_user_shell);
            normalize_blank(&mut s.ldap_user_fullname);
            normalize_blank(&mut s.ldap_group_name);
            normalize_blank(&mut s.ldap_group_gid_number);
            normalize_blank(&mut s.ldap_group_member);

            normalize_blank(&mut s.domain);
            normalize_blank(&mut s.auth_provider);
            normalize_blank(&mut s.chpass_provider);
            normalize_blank(&mut s.ldap_schema);
            normalize_blank(&mut s.krb5_server);
            normalize_blank(&mut s.krb5_kpasswd);
        }

        normalize_blank(&mut self.webui.tls_cert);
        normalize_blank(&mut self.webui.tls_key);
        normalize_blank(&mut self.klldap_web_url);

        if let Some(m) = self.webui.session_timeout_minutes {
            if m < 5 {
                return Err(ConfigError::Validation(
                    "webui.session_timeout_minutes must be at least 5 (minutes)".into(),
                ));
            }
        }

        if self.standalone {
            self.check_standalone_security();
        } else {
            self.derive_directory_settings()?;
            self.check_default_security()?;
        }

        if self.storage.container_root.trim().is_empty() {
            self.storage.container_root = "/export".to_string();
        }

        let mut seen = HashSet::new();
        for share in &mut self.shares {
            if share.name.trim().is_empty() {
                return Err(ConfigError::Validation("share name cannot be empty".into()));
            }
            if !seen.insert(share.name.clone()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate share name '{}' — names must be unique for short clean NFS paths",
                    share.name
                )));
            }
            if share.host_path.as_os_str().is_empty() {
                return Err(ConfigError::Validation(format!(
                    "share '{}' requires host_path (absolute path on the Docker host)",
                    share.name
                )));
            }
            share.container_path = share.container_path.trim().to_string();
            {
                let ep = share.pseudo_path.take();
                let normalized = match ep {
                    Some(v) => {
                        let t = v.trim();
                        if t.is_empty() {
                            format!("/{}", share.name)
                        } else if t.starts_with('/') {
                            t.to_string()
                        } else {
                            format!("/{}", t)
                        }
                    }
                    None => format!("/{}", share.name),
                };
                share.pseudo_path = Some(normalized);
            }
            // Left over from a time without KLLDAP. The share must not stop the
            // others from being served, so it gets the default instead.
            normalize_blank(&mut share.security);
            normalize_blank(&mut share.squash);
            if !self.standalone && share.security.as_deref() == Some("sys") {
                eprintln!(
                    "WARN [nfs-klldap-config] share '{}': security = \"sys\" only works without \
                     KLLDAP. The share now uses ganesha.default_security.",
                    share.name
                );
                share.security = None;
            }
            if let Some(ref sec) = share.security {
                let standalone_sys = self.standalone && sec == "sys";
                if !standalone_sys
                    && !crate::constants::GANESHA_ALLOWED_SECTYPES.contains(&sec.as_str())
                {
                    return Err(ConfigError::Validation(format!(
                        "share '{}' security must be one of {} (got '{}')",
                        share.name,
                        crate::constants::GANESHA_ALLOWED_SECTYPES.join(", "),
                        sec
                    )));
                }
            }
            if let Some(ref sq) = share.squash {
                if !crate::constants::GANESHA_ALLOWED_SQUASH.contains(&sq.as_str()) {
                    return Err(ConfigError::Validation(format!(
                        "share '{}' squash must be one of {} (got '{}')",
                        share.name,
                        crate::constants::GANESHA_ALLOWED_SQUASH.join(", "),
                        sq
                    )));
                }
            }
            if let Some(v) = share.pref_read {
                const MIN: u64 = 512;
                const MAX: u64 = 64 * 1024 * 1024;
                if !(MIN..=MAX).contains(&v) {
                    return Err(ConfigError::Validation(format!(
                        "share '{}' pref_read must be between {} and {} bytes (got {}) — use e.g. 1048576 for 1 MiB (Min/ISO) or 16777216 for 16 MiB (Max/streaming)",
                        share.name, MIN, MAX, v
                    )));
                }
            }
            if let Some(v) = share.pref_write {
                const MIN: u64 = 512;
                const MAX: u64 = 64 * 1024 * 1024;
                if !(MIN..=MAX).contains(&v) {
                    return Err(ConfigError::Validation(format!(
                        "share '{}' pref_write must be between {} and {} bytes (got {})",
                        share.name, MIN, MAX, v
                    )));
                }
            }
            if let Some(p) = &share.cache_profile {
                if crate::config::resolve_cache_profile(p).is_none() {
                    return Err(ConfigError::Validation(format!(
                        "share '{}' cache_profile must be one of: {} (got '{}')",
                        share.name,
                        crate::config::CACHE_PROFILES.join(", "),
                        p
                    )));
                }
            }
            if let Some(v) = share.attr_expiration_secs {
                if v < 0 {
                    return Err(ConfigError::Validation(format!(
                        "share '{}' attr_expiration_secs must be >= 0 (0 = attribute caching off), got {}",
                        share.name, v
                    )));
                }
                if v == 0 {
                    eprintln!(
                        "WARN [nfs-klldap-config] share '{}': attr_expiration_secs = 0 disables \
                         attribute caching on this export — every operation stats (and on ACL \
                         paths getfacls) the backing filesystem. Deliberate for coherency-critical \
                         shares; measurable cost elsewhere.",
                        share.name
                    );
                }
            }
        }

        let container_root = self.storage.container_root.trim_end_matches('/').to_string();
        for share in &mut self.shares {
            if share.container_path.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "share '{}' requires container_path (absolute path inside the container; maps to Ganesha Path=)",
                    share.name
                )));
            }
            if !share.container_path.starts_with('/') {
                return Err(ConfigError::Validation(format!(
                    "share '{}' container_path must be absolute (got '{}')",
                    share.name, share.container_path
                )));
            }
            let under_root = share.container_path == container_root
                || share.container_path.starts_with(&format!("{container_root}/"));
            if !under_root {
                return Err(ConfigError::Validation(format!(
                    "share '{}' container_path '{}' must be under storage.container_root '{}'",
                    share.name, share.container_path, container_root
                )));
            }
            if let Some(src) = share.source_path.as_mut() {
                *src = src.trim().to_string();
                if src.is_empty() {
                    share.source_path = None;
                } else {
                    if !src.starts_with('/') {
                        return Err(ConfigError::Validation(format!(
                            "share '{}' source_path must be absolute (got '{}')",
                            share.name, src
                        )));
                    }
                    let src_under_root = *src == container_root
                        || src.starts_with(&format!("{container_root}/"));
                    if !src_under_root {
                        return Err(ConfigError::Validation(format!(
                            "share '{}' source_path '{}' must be under storage.container_root '{}'",
                            share.name, src, container_root
                        )));
                    }
                }
            }
        }

        // Reject exact duplicate Pseudo paths and duplicate serve paths at load
        // (1.0 behavior), and warn when two shares differ only by trailing
        // slashes (check_for_save refuses new trailing-slash collisions).
        let mut seen_pseudo_raw = HashSet::new();
        let mut seen_serve_raw = HashSet::new();
        let mut seen_pseudo_norm = HashSet::new();
        let mut seen_serve_norm = HashSet::new();
        for share in &self.shares {
            let pseudo_raw = crate::derive_share_pseudo(share);
            let pseudo_norm = crate::normalize_path(&pseudo_raw);
            if pseudo_raw == "/" || pseudo_norm == "/" {
                return Err(ConfigError::Validation(format!(
                    "share '{}': pseudo_path '/' collides with the NFSv4 pseudo-fs root; use a distinct path like /{}",
                    share.name, share.name
                )));
            }
            if !seen_pseudo_raw.insert(pseudo_raw.clone()) {
                return Err(ConfigError::Validation(format!(
                    "share '{}': duplicate Pseudo path '{}' — each export needs a unique pseudo_path",
                    share.name, pseudo_raw
                )));
            }
            if !seen_pseudo_norm.insert(pseudo_norm.clone()) {
                eprintln!(
                    "WARN [nfs-klldap-config] share '{}': pseudo_path '{}' collides with another \
                     share once trailing slashes are removed; make each pseudo_path unique.",
                    share.name, pseudo_raw
                );
            }
            let serve_raw = self.serve_path_for(share);
            let serve_norm = crate::normalize_path(&serve_raw);
            if !seen_serve_raw.insert(serve_raw.clone()) {
                return Err(ConfigError::Validation(format!(
                    "share '{}': duplicate container_path '{}' — two exports cannot serve the same Path",
                    share.name, serve_raw
                )));
            }
            if !seen_serve_norm.insert(serve_norm.clone()) {
                eprintln!(
                    "WARN [nfs-klldap-config] share '{}': container_path '{}' collides with \
                     another share once trailing slashes are removed; make each container_path unique.",
                    share.name, serve_raw
                );
            }
        }

        for share in &self.shares {
            if let Some(ref rap) = share.read_access_policy {
                let policy = rap.trim().to_ascii_lowercase();
                if !crate::constants::GANESHA_READ_ACCESS_POLICIES.contains(&policy.as_str()) {
                    return Err(ConfigError::Validation(format!(
                        "share '{}' read_access_policy must be one of {} (got '{}')",
                        share.name,
                        crate::constants::GANESHA_READ_ACCESS_POLICIES.join(", "),
                        rap
                    )));
                }
                if policy == "post" {
                    let serve = self.serve_path_for(share);
                    let caps = crate::probe_fs_capabilities(std::path::Path::new(&serve))
                        .unwrap_or(crate::FsCapabilities {
                            fstype: "unknown".into(),
                            mount_options: vec![],
                            acl_capable: false,
                        });
                    let eff = crate::compute_effective_flags(share, &caps);
                    if !eff.enable_acl {
                        // Not fatal: the share is NOACL (ACL is opt-in), so
                        // `read_access_policy = post` is meaningless here and is
                        // normalized to `pre` at emit time. Warn loudly so the operator
                        // can set `enable_acl = true` if they actually wanted the ACL path.
                        eprintln!(
                            "WARN [nfs-klldap-config] share '{}': read_access_policy = post \
                             only applies to ACL exports; this share is NOACL (enable_acl is not \
                             true), so post is ignored and pre is emitted. Set enable_acl = true \
                             (and an ACL-capable serve path) to use post.",
                            share.name
                        );
                    }
                }
            }
        }

        if !self.standalone && self.sssd.ldap_default_bind_dn.trim().is_empty() {
            return Err(ConfigError::Validation(
                "sssd.ldap_default_bind_dn is required".into(),
            ));
        }
        if !self.standalone && self.sssd.ldap_default_authtok.trim().is_empty() {
            return Err(ConfigError::Validation(
                "sssd.ldap_default_authtok is required (use a strong secret)".into(),
            ));
        }

        self.validate_ganesha_tuning()?;

        // Loading only repairs and reports. check_for_save is what refuses.
        for concern in self.path_concerns() {
            eprintln!("WARN [nfs-klldap-config] {}", concern.message);
        }
        self.make_safe_for_generation();

        Ok(())
    }

    /// Every config string that reaches a generated file. Fixed-list keys such
    /// as security and squash are covered by their own list checks.
    fn generated_strings_mut(&mut self) -> Vec<GeneratedString<'_>> {
        let s = &mut self.sssd;
        let mut plain: Vec<(&'static str, &mut String)> = vec![
            ("ldap_uri", &mut self.ldap_uri),
            ("sssd.ldap_default_bind_dn", &mut s.ldap_default_bind_dn),
            ("sssd.ldap_default_authtok", &mut s.ldap_default_authtok),
        ];
        let optional = [
            ("sssd.ldap_search_base", &mut s.ldap_search_base),
            ("sssd.ldap_user_search_base", &mut s.ldap_user_search_base),
            ("sssd.ldap_group_search_base", &mut s.ldap_group_search_base),
            ("sssd.ldap_tls_reqcert", &mut s.ldap_tls_reqcert),
            ("sssd.ldap_tls_cacert", &mut s.ldap_tls_cacert),
            ("sssd.ldap_user_object_class", &mut s.ldap_user_object_class),
            ("sssd.ldap_group_object_class", &mut s.ldap_group_object_class),
            ("sssd.ldap_user_name", &mut s.ldap_user_name),
            ("sssd.ldap_user_uid_number", &mut s.ldap_user_uid_number),
            ("sssd.ldap_user_gid_number", &mut s.ldap_user_gid_number),
            ("sssd.ldap_user_home_directory", &mut s.ldap_user_home_directory),
            ("sssd.ldap_user_shell", &mut s.ldap_user_shell),
            ("sssd.ldap_user_fullname", &mut s.ldap_user_fullname),
            ("sssd.ldap_group_name", &mut s.ldap_group_name),
            ("sssd.ldap_group_gid_number", &mut s.ldap_group_gid_number),
            ("sssd.ldap_group_member", &mut s.ldap_group_member),
            ("sssd.domain", &mut s.domain),
            ("sssd.auth_provider", &mut s.auth_provider),
            ("sssd.ldap_schema", &mut s.ldap_schema),
            ("sssd.access_provider", &mut s.access_provider),
            ("sssd.krb5_server", &mut s.krb5_server),
            ("sssd.krb5_kpasswd", &mut s.krb5_kpasswd),
            ("kerberos.realm", &mut self.kerberos.realm),
            ("server.hostname", &mut self.server.hostname),
        ];
        plain.extend(
            optional
                .into_iter()
                .filter_map(|(key, value)| value.as_mut().map(|v| (key, v))),
        );

        let mut all: Vec<GeneratedString<'_>> = plain
            .into_iter()
            .map(|(key, value)| GeneratedString { key, share: None, value })
            .collect();
        for (i, share) in self.shares.iter_mut().enumerate() {
            let share_tag = first_text_line(&share.name).trim().to_string();
            let share_fields = [
                ("name", Some(&mut share.name)),
                ("container_path", Some(&mut share.container_path)),
                ("pseudo_path", share.pseudo_path.as_mut()),
            ];
            for (key, value) in share_fields {
                if let Some(value) = value {
                    all.push(GeneratedString {
                        key,
                        share: Some((i, share_tag.clone())),
                        value,
                    });
                }
            }
        }
        all
    }

    /// Runs after every check, so it can never turn a loading file away.
    /// A value is cut to one line; anything else unusual is only reported.
    fn make_safe_for_generation(&mut self) {
        const FIX: &str = "Fix it in nfs-klldap.conf, or in the NFS_KLLDAP_* \
                           variable that sets it.";
        let mut repairs = Vec::new();
        for field in self.generated_strings_mut() {
            let key = field.key;
            let label = field.label();
            let value = field.value;
            if value.contains(LINE_BREAKS) {
                if value.trim_end_matches(LINE_BREAKS).contains(LINE_BREAKS) {
                    eprintln!(
                        "WARN [nfs-klldap-config] {label} has a line break, so only \
                         one line of it is used. {FIX}"
                    );
                }
                let line = first_text_line(value).to_string();
                let original = std::mem::replace(value, line);
                repairs.push(crate::config::LoadRepair { key, original });
            }
            if value.chars().any(is_refused_control) {
                eprintln!(
                    "WARN [nfs-klldap-config] {label} has a control character, \
                     which is kept as written. {FIX}"
                );
            }
        }
        self.load_repairs.extend(repairs);
        if self.kerberos.realm.as_deref().is_some_and(is_odd_realm) {
            eprintln!(
                "WARN [nfs-klldap-config] kerberos.realm has a space, quote, \
                 bracket, brace or '=', so Kerberos is unlikely to work. {FIX}"
            );
        }
        if self.sssd.domain.as_deref().is_some_and(is_odd_realm) {
            eprintln!(
                "WARN [nfs-klldap-config] sssd.domain has a space, quote, \
                 bracket, brace or '=', so SSSD may fail to parse sssd.conf. {FIX}"
            );
        }
        let keytab = std::env::var("NFS_KLLDAP_KEYTAB_PATH").unwrap_or_default();
        if keytab.trim().contains(LINE_BREAKS) {
            eprintln!(
                "WARN [nfs-klldap-config] NFS_KLLDAP_KEYTAB_PATH has a line break, \
                 so only one line of it is used."
            );
        }
        let trusted_cert = std::env::var("NFS_KLLDAP_TRUSTED_CERT").unwrap_or_default();
        if trusted_cert.trim().contains(LINE_BREAKS) {
            eprintln!(
                "WARN [nfs-klldap-config] NFS_KLLDAP_TRUSTED_CERT has a line break, \
                 which is not valid for a file path."
            );
        }
    }

    fn path_concerns(&self) -> Vec<SaveConcern> {
        let mut concerns = Vec::new();
        let mut add = |key: &str, value: &str, message: String| {
            concerns.push(SaveConcern {
                key: key.to_string(),
                value: value.trim().to_string(),
                message,
            })
        };
        let root = self.storage.container_root.trim();
        if !root.is_empty() && root.trim_end_matches('/').is_empty() {
            add(
                "storage.container_root",
                root,
                "storage.container_root is '/', so any path in the container is \
                 accepted for a share. Set it to the directory your data is \
                 mounted under, for example /export."
                    .to_string(),
            );
        } else if has_parent_component(root) {
            add(
                "storage.container_root",
                root,
                "storage.container_root contains '..'. Write the directory out \
                 directly."
                    .to_string(),
            );
        }
        for (i, share) in self.shares.iter().enumerate() {
            let share_tag = first_text_line(&share.name).trim();
            for (key, value) in [
                ("container_path", Some(share.container_path.as_str())),
                ("source_path", share.source_path.as_deref()),
            ] {
                if let Some(value) = value.filter(|v| has_parent_component(v)) {
                    let stable_key = format!("share:{share_tag}.{key}");
                    add(
                        &stable_key,
                        value,
                        format!(
                            "shares[{i}].{key} contains '..'. Write the directory \
                             out directly."
                        ),
                    );
                }
            }
        }
        concerns
    }

    fn save_concerns(&self) -> Vec<SaveConcern> {
        let mut concerns = self.path_concerns();
        // Normalized trailing-slash collisions load in 1.0 compat mode with a
        // warning, but new saves refuse them.
        let mut seen_pseudo_norm = HashSet::new();
        let mut seen_serve_norm = HashSet::new();
        for share in &self.shares {
            let share_tag = first_text_line(&share.name).trim();
            let pseudo_norm = crate::normalize_path(&crate::derive_share_pseudo(share));
            if !seen_pseudo_norm.insert(pseudo_norm.clone()) {
                concerns.push(SaveConcern {
                    key: format!("share:{share_tag}.pseudo_path.dup"),
                    value: pseudo_norm.clone(),
                    message: format!(
                        "share '{}': duplicate Pseudo path '{}' — each export needs a unique pseudo_path.",
                        share.name, pseudo_norm
                    ),
                });
            }
            let serve_norm = crate::normalize_path(&self.serve_path_for(share));
            if !seen_serve_norm.insert(serve_norm.clone()) {
                concerns.push(SaveConcern {
                    key: format!("share:{share_tag}.container_path.dup"),
                    value: serve_norm.clone(),
                    message: format!(
                        "share '{}': duplicate container_path '{}' — two exports cannot serve the same Path.",
                        share.name, serve_norm
                    ),
                });
            }
        }
        let mut copy = self.clone();
        for field in copy.generated_strings_mut() {
            // A loaded config holds the cut value, so look at the original.
            let value = self
                .load_repairs
                .iter()
                .find(|r| r.key == field.key && first_text_line(&r.original) == *field.value)
                .map_or(field.value.as_str(), |r| r.original.as_str())
                .trim_end_matches(LINE_BREAKS);
            let problem = if value.contains(LINE_BREAKS) {
                "a line break. Write it on one line."
            } else if value.chars().any(is_refused_control) {
                "a control character. Type the value again."
            } else {
                continue;
            };
            let label = field.label();
            concerns.push(SaveConcern {
                key: field.concern_key(),
                value: value.to_string(),
                message: format!("{label} has {problem}"),
            });
        }
        if !self.standalone {
            let uri = self.ldap_uri.trim();
            if !uri.is_empty() && !has_ldap_scheme(uri) {
                concerns.push(SaveConcern {
                    key: "ldap_uri".to_string(),
                    value: uri.to_string(),
                    message: "ldap_uri must start with ldaps:// or ldap://.".to_string(),
                });
            }
        }
        if let Some(realm) = self.kerberos.realm.as_deref() {
            if is_odd_realm(realm) {
                concerns.push(SaveConcern {
                    key: "kerberos.realm".to_string(),
                    value: realm.trim().to_string(),
                    message: "kerberos.realm has a space, quote, bracket, brace or \
                              '='. Enter the realm name alone, for example \
                              KRB.EXAMPLE.COM."
                        .to_string(),
                });
            }
        }
        if let Some(domain) = self.sssd.domain.as_deref() {
            if is_odd_realm(domain) {
                concerns.push(SaveConcern {
                    key: "sssd.domain".to_string(),
                    value: domain.trim().to_string(),
                    message: "sssd.domain has a space, quote, bracket, brace or \
                              '='. Use a simple name such as default."
                        .to_string(),
                });
            }
        }
        concerns
    }

    /// The stricter check for code about to save. `self` is the new config as
    /// parsed, and `on_disk` the file being replaced, parsed or loaded.
    ///
    /// A problem this save introduces or changes is an error. One already on
    /// disk is returned as a warning to show, so it never blocks other edits.
    pub fn check_for_save(&self, on_disk: Option<&Self>) -> Result<Vec<String>, ConfigError> {
        let before = on_disk.map(Self::save_concerns).unwrap_or_default();
        let (old, new): (Vec<_>, Vec<_>) = self.save_concerns().into_iter().partition(|c| {
            before.iter().any(|b| b.key == c.key && b.value == c.value)
        });
        if new.is_empty() {
            Ok(old.into_iter().map(|c| c.message).collect())
        } else {
            let messages: Vec<String> = new.into_iter().map(|c| c.message).collect();
            Err(ConfigError::Validation(messages.join(" ")))
        }
    }

    /// Realm, port and search bases, all of which come from the directory.
    fn derive_directory_settings(&mut self) -> Result<(), ConfigError> {
        let host = crate::extract_host_from_uri(&self.ldap_uri);
        if nfs_klldap_identity::host_is_ip(&host) {
            return Err(ConfigError::Validation(
                "LDAP IP addresses are not supported, DNS resolution is required for operation."
                    .into(),
            ));
        }

        if let Ok(env_realm) = std::env::var("NFS_KLLDAP_KERBEROS_REALM") {
            let t = env_realm.trim();
            if !t.is_empty() {
                self.kerberos.realm = Some(t.to_string());
            }
        }

        let derived = crate::derive_realm_from_uri(&self.ldap_uri);
        // The search base follows the address, even when the keytab's realm
        // is another domain.
        let base_realm = self
            .kerberos
            .realm
            .clone()
            .filter(|r| !r.trim().is_empty())
            .or(derived)
            .unwrap_or_default();
        let in_keytab = nfs_klldap_identity::read_keytab_realms(&crate::resolve_keytab_path());
        self.kerberos.realm = nfs_klldap_identity::choose_realm(
            self.kerberos.realm.as_deref(),
            &in_keytab,
            &self.ldap_uri,
        );
        {
            let r = self.kerberos.realm.as_deref().unwrap_or("").trim();
            if is_kerberos_placeholder_realm(r) && !in_keytab.iter().any(|k| k == r) {
                return Err(ConfigError::Validation(
                    "kerberos.realm is required (auto-derivation from ldap_uri failed or produced a placeholder).\n\
                     Set [kerberos] realm = \"YOUR.REALM\" in nfs-klldap.conf, or provide NFS_KLLDAP_KERBEROS_REALM env var.\n\
                     Example: realm = \"KRB.EXAMPLE.COM\"".into(),
                ));
            }
        }

        if self.sssd.port.is_none() {
            self.sssd.port = Some(
                if self.ldap_uri.trim().to_ascii_lowercase().starts_with("ldaps://") {
                    636
                } else {
                    389
                },
            );
        }

        let base_dn = format!(
            "dc={}",
            base_realm.trim().to_lowercase().replace('.', ",dc=")
        );
        let main_search_base = self
            .sssd
            .ldap_search_base
            .clone()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| base_dn.clone());

        if self.sssd.ldap_user_search_base.is_none() {
            self.sssd.ldap_user_search_base = Some(main_search_base.clone());
        }
        if self.sssd.ldap_group_search_base.is_none() {
            self.sssd.ldap_group_search_base = Some(main_search_base);
        }

        Ok(())
    }

    fn check_default_security(&mut self) -> Result<(), ConfigError> {
        if self.ganesha.default_security.trim().is_empty() {
            self.ganesha.default_security = crate::constants::GANESHA_DEFAULT_SECTYPE.to_string();
        }
        if !crate::constants::GANESHA_ALLOWED_SECTYPES
            .contains(&self.ganesha.default_security.as_str())
        {
            return Err(ConfigError::Validation(format!(
                "ganesha.default_security must be one of {} (got '{}')",
                crate::constants::GANESHA_ALLOWED_SECTYPES.join(", "),
                self.ganesha.default_security
            )));
        }

        Ok(())
    }

    /// Standalone always serves "sys". The stored value is left as written.
    fn check_standalone_security(&self) {
        if !matches!(self.ganesha.default_security.trim(), "" | "sys" | "krb5p") {
            eprintln!(
                "WARN [nfs-klldap-config] standalone = true: \
                 ganesha.default_security is not used, the default is sys."
            );
        }
        for share in self.shares.iter().filter(|s| !self.share_is_exported(s)) {
            eprintln!(
                "WARN [nfs-klldap-config] share '{}' is not exported: it asks for \
                 Kerberos security, which standalone mode does not have. Set \
                 security = \"sys\" on the share to serve it.",
                share.name
            );
        }
    }

    /// Validates [ganesha] identity/runtime tuning fields against Ganesha 9.6
    /// parameter ranges (nfs_read_conf.c ground truth; see constants.rs).
    fn validate_ganesha_tuning(&mut self) -> Result<(), ConfigError> {
        normalize_blank(&mut self.ganesha.root_kerberos_principals);
        if let Some(ref raw) = self.ganesha.root_kerberos_principals {
            let tokens: Vec<String> = raw
                .split(',')
                .map(|t| t.trim().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect();
            if tokens.is_empty() {
                return Err(ConfigError::Validation(
                    "ganesha.root_kerberos_principals must contain at least one token \
                     (none|nfs|root|host|all); use \"none\" to grant root to no principal"
                        .into(),
                ));
            }
            for t in &tokens {
                if !crate::constants::GANESHA_ROOT_KRB_PRINCIPAL_TOKENS.contains(&t.as_str()) {
                    return Err(ConfigError::Validation(format!(
                        "ganesha.root_kerberos_principals token '{}' invalid — allowed: {}",
                        t,
                        crate::constants::GANESHA_ROOT_KRB_PRINCIPAL_TOKENS.join(", ")
                    )));
                }
            }
            if tokens.iter().any(|t| t == "host" || t == "all") {
                eprintln!(
                    "WARN [nfs-klldap-config] ganesha.root_kerberos_principals includes \
                     '{}' — every enrolled client machine keytab (host/...) can act as \
                     root on all exports. Default \"nfs, root\" closes this.",
                    if tokens.iter().any(|t| t == "all") { "all" } else { "host" }
                );
            }
            // Canonical comma-space form for the emitted directive.
            self.ganesha.root_kerberos_principals = Some(tokens.join(", "));
        }
        if let Some(v) = self.ganesha.attr_expiration_secs {
            if v < 0 {
                return Err(ConfigError::Validation(format!(
                    "ganesha.attr_expiration_secs must be >= 0 (0 = attribute caching off), got {}",
                    v
                )));
            }
        }
        if let Some(v) = self.ganesha.manage_gids_expiration_secs {
            if v > crate::constants::GANESHA_MANAGE_GIDS_EXPIRATION_MAX {
                return Err(ConfigError::Validation(format!(
                    "ganesha.manage_gids_expiration_secs must be <= {} (7 days), got {}",
                    crate::constants::GANESHA_MANAGE_GIDS_EXPIRATION_MAX,
                    v
                )));
            }
        }
        if let Some(v) = self.ganesha.readdir_res_size {
            let (min, max) = (
                crate::constants::GANESHA_READDIR_RES_SIZE_MIN,
                crate::constants::GANESHA_READDIR_RES_SIZE_MAX,
            );
            if !(min..=max).contains(&v) {
                return Err(ConfigError::Validation(format!(
                    "ganesha.readdir_res_size must be between {} and {} bytes, got {}",
                    min, max, v
                )));
            }
        }
        if let Some(v) = self.ganesha.readdir_max_count {
            let (min, max) = (
                crate::constants::GANESHA_READDIR_MAX_COUNT_MIN,
                crate::constants::GANESHA_READDIR_MAX_COUNT_MAX,
            );
            if !(min..=max).contains(&v) {
                return Err(ConfigError::Validation(format!(
                    "ganesha.readdir_max_count must be between {} and {} entries, got {}",
                    min, max, v
                )));
            }
        }
        if self.ganesha.malloc_trim_min_threshold_mb == Some(0) {
            return Err(ConfigError::Validation(
                "ganesha.malloc_trim_min_threshold_mb must be >= 1 (value is in MB)".into(),
            ));
        }
        for share in &self.shares {
            if share.manage_gids_expiration.is_some() {
                eprintln!(
                    "WARN [nfs-klldap-config] share '{}': manage_gids_expiration is \
                     deprecated here — the group-trust window is global (Ganesha 9.13 \
                     routes it through DIRECTORY_SERVICES Idmapped_*_Time_Validity). \
                     Move it to [ganesha] manage_gids_expiration_secs; until then the \
                     smallest share value seeds the global.",
                    share.name
                );
            }
        }
        Ok(())
    }

    /// Hostname from [server] or best-effort container value.
    /// Prefer get_consistent_hostname for production.
    pub fn effective_hostname(&self) -> String {
        self.server.hostname.clone().unwrap_or_else(|| {
            crate::hostname::internal::get()
                .map(|h| h.to_string_lossy().into_owned())
                .unwrap_or_else(|_| "nfs-host".to_string())
        })
    }

    pub fn effective_realm(&self) -> String {
        if self.standalone {
            return String::new();
        }
        self.kerberos
            .realm
            .clone()
            .expect("effective_realm called on config that did not pass validation")
    }

    /// Short + FQDN for keytab / Navahi / certs (synthesizes FQDN from realm when UTS is short).
    pub fn effective_nfs_host_identity(&self) -> nfs_klldap_identity::NfsHostIdentity {
        nfs_klldap_identity::resolve_nfs_host_identity(
            &self.effective_hostname(),
            &self.effective_realm(),
        )
    }

    /// Uppercase NFSv4 domain for ganesha.conf DomainName and idmapd.conf.
    /// Realm strings must match case because libnfsidmap is case-sensitive.
    pub fn nfsv4_domain(&self) -> String {
        if self.standalone {
            return "localdomain".to_string();
        }
        self.effective_realm().to_ascii_uppercase()
    }

    /// Returns the realm string shown in banners after validation completes.
    pub fn display_realm(&self) -> String {
        if self.standalone {
            return String::new();
        }
        self.kerberos
            .realm
            .as_deref()
            .map(str::trim)
            .filter(|r| {
                !r.is_empty()
                    && !r.eq_ignore_ascii_case("EXAMPLE.COM")
                    && !r.eq_ignore_ascii_case("EXAMPLE")
            })
            .map(|r| r.to_string())
            .unwrap_or_else(|| "YOUR.REALM".to_string())
    }

    /// Apply NFS_KLLDAP_* env overrides for core options (env wins)
    pub(crate) fn apply_core_env_overrides(&mut self) {
        if let Ok(v) = std::env::var("NFS_KLLDAP_LDAP_URI") {
            let t = v.trim();
            if !t.is_empty() {
                self.ldap_uri = t.to_string();
            }
        }

        if let Ok(v) = std::env::var("NFS_KLLDAP_KLLDAP_WEB_URL") {
            let t = v.trim();
            if !t.is_empty() {
                self.klldap_web_url = Some(t.to_string());
            }
        }

        if let Ok(v) = std::env::var("NFS_KLLDAP_KERBEROS_REALM") {
            let t = v.trim();
            if !t.is_empty() {
                self.kerberos.realm = Some(t.to_string());
            }
        }

        if let Ok(v) = std::env::var("NFS_KLLDAP_SSSD_LDAP_DEFAULT_BIND_DN") {
            let t = v.trim();
            if !t.is_empty() {
                self.sssd.ldap_default_bind_dn = t.to_string();
            }
        }
        if let Ok(v) = std::env::var("NFS_KLLDAP_LLDAP_USER") {
            let t = v.trim();
            if !t.is_empty() {
                self.sssd.ldap_default_bind_dn = t.to_string();
            }
        }
        if let Ok(v) = std::env::var("NFS_KLLDAP_SSSD_LDAP_DEFAULT_AUTHTOK") {
            let t = v.trim();
            if !t.is_empty() {
                self.sssd.ldap_default_authtok = t.to_string();
            }
        }
        if let Ok(v) = std::env::var("NFS_KLLDAP_LLDAP_PW") {
            let t = v.trim();
            if !t.is_empty() {
                self.sssd.ldap_default_authtok = t.to_string();
            }
        }

        if let Ok(v) = std::env::var("NFS_KLLDAP_SERVER_HOSTNAME") {
            let t = v.trim();
            self.server.hostname = if t.is_empty() { None } else { Some(t.to_string()) };
        }

        if let Some(val) = crate::host_nfs_from_env() {
            self.host.host_nfs = Some(val);
        }

        if let Ok(v) = std::env::var("NFS_KLLDAP_STORAGE_CONTAINER_ROOT") {
            let t = v.trim();
            if !t.is_empty() {
                self.storage.container_root = t.to_string();
            }
        }

        if let Ok(v) = std::env::var("NFS_KLLDAP_GANESHA_DEFAULT_SECURITY") {
            let t = v.trim();
            if !t.is_empty() {
                self.ganesha.default_security = t.to_string();
            }
        }
        if let Ok(v) = std::env::var("NFS_KLLDAP_POST_GENERATE_HOOK") {
            let t = v.trim();
            self.ganesha.post_generate_hook = if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            };
        }

        if let Ok(v) = std::env::var("NFS_KLLDAP_MANAGEMENT_WEBUI_ADMIN_GROUP") {
            let t = v.trim();
            self.management.webui_admin_group = if t.is_empty() { None } else { Some(t.to_string()) };
        }

        if let Ok(v) = std::env::var("NFS_KLLDAP_SSSD_KLLLDAP_IGNORED_ATTRIBUTES") {
            let t = v.trim().to_ascii_lowercase();
            if !t.is_empty() {
                self.sssd.kllldap_ignored_attributes =
                    Some(t == "true" || t == "1" || t == "yes" || t == "on");
            }
        }

        if let Ok(v) = std::env::var("NFS_KLLDAP_SSSD_LDAP_TLS_REQCERT") {
            let t = v.trim();
            if !t.is_empty() {
                self.sssd.ldap_tls_reqcert = Some(t.to_string());
            }
        }
        if let Ok(v) = std::env::var("NFS_KLLDAP_SSSD_LDAP_TLS_CACERT") {
            let t = v.trim();
            if !t.is_empty() {
                self.sssd.ldap_tls_cacert = Some(t.to_string());
            }
        }
        if let Ok(v) = std::env::var("NFS_KLLDAP_SSSD_LDAP_ID_USE_START_TLS") {
            let t = v.trim().to_ascii_lowercase();
            if !t.is_empty() {
                self.sssd.ldap_id_use_start_tls =
                    Some(t == "true" || t == "1" || t == "yes" || t == "on");
            }
        }

        if std::env::var("NFS_KLLDAP_WEBUI_TLS").is_ok() {
            let disabled = crate::webui_tls_disabled();
            self.webui.tls = Some(!disabled);
        }
        if let Ok(v) = std::env::var("NFS_KLLDAP_WEBUI_TLS_CERT") {
            let t = v.trim();
            if !t.is_empty() {
                self.webui.tls_cert = Some(t.to_string());
            }
        }
        if let Ok(v) = std::env::var("NFS_KLLDAP_WEBUI_TLS_KEY") {
            let t = v.trim();
            if !t.is_empty() {
                self.webui.tls_key = Some(t.to_string());
            }
        }
    }

    /// The security flavor of a share that names none.
    pub fn effective_default_security(&self) -> &str {
        if self.standalone {
            "sys"
        } else {
            &self.ganesha.default_security
        }
    }

    /// False for a share asking for Kerberos on a standalone server.
    pub fn share_is_exported(&self, share: &Share) -> bool {
        let kerberos = share
            .security
            .as_deref()
            .is_some_and(|s| s.trim().starts_with("krb5"));
        !(self.standalone && kerberos)
    }

    /// Standalone leaves group lists to the client unless the share says so.
    pub fn effective_manage_gids(&self, share: &Share) -> bool {
        share.manage_gids.unwrap_or(!self.standalone)
    }

    /// Returns the Ganesha EXPORT Path and fs probe target for a share.
    pub fn serve_path_for(&self, share: &Share) -> String {
        share.container_path.trim().to_string()
    }

    pub fn host_paths(&self) -> Vec<PathBuf> {
        self.shares.iter().map(|s| s.host_path.clone()).collect()
    }

    /// True when HOST_NFS sidecar mode is enabled.
    /// Container generates configs and runs WebUI + SSSD; host runs Ganesha.
    pub fn is_host_nfs(&self) -> bool {
        self.host.host_nfs.unwrap_or(false)
    }
}

#[cfg(test)]
mod container_path_validation_tests {
    use super::*;
    use std::path::PathBuf;

    fn minimal_share() -> Share {
        Share {
            name: "movies".into(),
            host_path: PathBuf::from("/media/movies"),
            container_path: "/export/movies".into(),
            ..Default::default()
        }
    }

    fn minimal_cfg_with_share(share: Share) -> NfsKlldapConfig {
        NfsKlldapConfig {
            ldap_uri: "ldaps://klldap.test:6360".into(),
            sssd: crate::SssdSection {
                ldap_default_bind_dn: "uid=admin,ou=people,dc=test,dc=com".into(),
                ldap_default_authtok: "sekret".into(),
                ..Default::default()
            },
            shares: vec![share],
            ..Default::default()
        }
    }

    #[test]
    fn container_path_required() {
        let mut share = minimal_share();
        share.container_path.clear();
        let mut cfg = minimal_cfg_with_share(share);
        let err = cfg.validate_and_derive().unwrap_err().to_string();
        assert!(err.contains("container_path"));
    }

    #[test]
    fn container_path_must_be_under_container_root() {
        let mut share = minimal_share();
        share.container_path = "/other/movies".into();
        let mut cfg = minimal_cfg_with_share(share);
        assert!(cfg.validate_and_derive().is_err());
    }

    #[test]
    fn schemeless_ldap_uri_loads_with_warning_but_save_refuses_it() {
        let mut cfg = minimal_cfg_with_share(minimal_share());
        cfg.ldap_uri = "klldap.test:6360".into();
        assert!(cfg.check_for_save(None).is_err());
        // Already on disk unchanged must not block unrelated edits.
        assert!(cfg.check_for_save(Some(&cfg)).is_ok());
        // Load still succeeds for 1.0 backwards compatibility.
        cfg.kerberos.realm = Some("TEST.COM".into());
        assert!(cfg.validate_and_derive().is_ok());
    }

    #[test]
    fn trailing_slash_duplicate_paths_load_for_1_0_compat_but_save_refuses_new() {
        let mut a = minimal_share();
        a.name = "a".into();
        a.container_path = "/export/shared".into();
        a.pseudo_path = Some("/shared".into());
        let mut b = minimal_share();
        b.name = "b".into();
        b.container_path = "/export/shared/".into();
        b.pseudo_path = Some("/shared/".into());
        let mut cfg = minimal_cfg_with_share(a);
        cfg.shares.push(b);
        assert!(cfg.validate_and_derive().is_ok(), "1.0 trailing-slash config must still load");
        assert!(cfg.check_for_save(None).is_err(), "new trailing-slash duplicate must be refused on save");
        assert!(cfg.check_for_save(Some(&cfg)).is_ok(), "unchanged on-disk duplicate only warns");
    }

    #[test]
    fn deleting_first_share_keeps_second_share_existing_concern_non_fatal() {
        let mut first = minimal_share();
        first.name = "first".into();
        first.container_path = "/export/first".into();
        let mut second = minimal_share();
        second.name = "second".into();
        second.container_path = "/export/a/../second".into();
        let mut on_disk = minimal_cfg_with_share(first);
        on_disk.shares.push(second.clone());

        let after_delete = minimal_cfg_with_share(second);
        let warnings = after_delete
            .check_for_save(Some(&on_disk))
            .expect("deleting share 0 must not turn share 1's existing concern into an error");
        assert_eq!(warnings.len(), 1);
    }

    #[test]
    fn uppercase_ldaps_scheme_passes_both_save_and_startup_checks() {
        assert!(has_ldap_scheme("LDAPS://klldap.test:6360"));
        assert!(crate::startup::ldap_uri_is_structurally_valid("LDAPS://klldap.test:6360"));
        let mut cfg = minimal_cfg_with_share(minimal_share());
        cfg.ldap_uri = "LDAPS://klldap.test:6360".into();
        assert!(cfg.check_for_save(None).is_ok());
    }

    #[test]
    fn blank_start_tls_env_does_not_clobber_file_value() {
        let _lock = crate::ENV_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let mut cfg = minimal_cfg_with_share(minimal_share());
        cfg.sssd.ldap_id_use_start_tls = Some(true);
        std::env::set_var("NFS_KLLDAP_SSSD_LDAP_ID_USE_START_TLS", "   ");
        cfg.apply_core_env_overrides();
        std::env::remove_var("NFS_KLLDAP_SSSD_LDAP_ID_USE_START_TLS");
        assert_eq!(cfg.sssd.ldap_id_use_start_tls, Some(true));
    }

    #[test]
    fn serve_path_for_returns_container_path() {
        let share = minimal_share();
        let mut cfg = minimal_cfg_with_share(share);
        cfg.validate_and_derive().expect("valid");
        assert_eq!(cfg.serve_path_for(&cfg.shares[0]), "/export/movies");
    }

    #[test]
    fn session_timeout_minutes_enforces_minimum() {
        let mut cfg = minimal_cfg_with_share(minimal_share());
        cfg.webui.session_timeout_minutes = Some(4);
        let err = cfg.validate_and_derive().unwrap_err().to_string();
        assert!(err.contains("session_timeout_minutes"), "{err}");

        cfg.webui.session_timeout_minutes = Some(5);
        cfg.validate_and_derive().expect("5 minutes is the floor");

        cfg.webui.session_timeout_minutes = None;
        cfg.validate_and_derive().expect("unset means the default");
    }

    type Edit = fn(&mut NfsKlldapConfig);

    fn edited(edit: Edit) -> NfsKlldapConfig {
        let mut cfg = minimal_cfg_with_share(minimal_share());
        edit(&mut cfg);
        cfg
    }

    const UNUSUAL: [(&str, Edit); 8] = [
        ("ldap_uri", |c| c.ldap_uri = "ldaps://klldap.test:636\nx".into()),
        ("sssd.ldap_default_bind_dn", |c| c.sssd.ldap_default_bind_dn = "uid=a\nb".into()),
        ("sssd.ldap_default_authtok", |c| c.sssd.ldap_default_authtok = "one\ntwo".into()),
        ("sssd.ldap_user_search_base", |c| {
            c.sssd.ldap_user_search_base = Some("ou=a\rou=b".into())
        }),
        ("shares[0].name", |c| c.shares[0].name = "a\nb".into()),
        ("shares[0].pseudo_path", |c| c.shares[0].pseudo_path = Some("/a\nb".into())),
        ("shares[0].container_path", |c| c.shares[0].container_path = "/export/a\u{1}".into()),
        ("kerberos.realm", |c| c.kerberos.realm = Some("TEST COM".into())),
    ];

    #[test]
    fn unusual_values_load() {
        let _lock = crate::ENV_TEST_LOCK.lock().unwrap();
        for (field, edit) in UNUSUAL {
            edited(edit).validate_and_derive().expect(field);
        }
    }

    #[test]
    fn loading_keeps_one_line_and_other_control_characters() {
        let _lock = crate::ENV_TEST_LOCK.lock().unwrap();
        let mut cfg = minimal_cfg_with_share(minimal_share());
        cfg.sssd.ldap_default_authtok = "\none\ntwo".into();
        cfg.sssd.ldap_default_bind_dn = "uid=a\u{1b}\tb\r\n".into();
        cfg.validate_and_derive().expect("loads");
        assert_eq!(cfg.sssd.ldap_default_authtok, "one");
        assert_eq!(cfg.sssd.ldap_default_bind_dn, "uid=a\u{1b}\tb");
    }

    #[test]
    fn shares_that_cut_to_the_same_name_still_load() {
        let _lock = crate::ENV_TEST_LOCK.lock().unwrap();
        let mut cfg = minimal_cfg_with_share(minimal_share());
        let mut second = minimal_share();
        second.name = "movies\nb".into();
        second.container_path = "/export/other".into();
        cfg.shares[0].name = "movies\na".into();
        cfg.shares.push(second);
        cfg.validate_and_derive().expect("loads");
    }

    #[test]
    fn saving_refuses_a_new_problem_and_names_only_the_field() {
        for (field, edit) in UNUSUAL {
            let clean = minimal_cfg_with_share(minimal_share());
            let err = edited(edit)
                .check_for_save(Some(&clean))
                .unwrap_err()
                .to_string();
            assert!(err.contains(field), "{field}: {err}");
            assert!(!err.contains("two"), "{err}");
        }
    }

    #[test]
    fn saving_only_warns_about_a_problem_already_on_disk() {
        for (field, edit) in UNUSUAL {
            let disk = edited(edit);
            let mut next = edited(edit);
            next.navahi_discovery = true;
            let warnings = next.check_for_save(Some(&disk)).expect(field);
            assert_eq!(warnings.len(), 1, "{field}: {warnings:?}");
        }
    }

    #[test]
    fn a_loaded_config_keeps_its_old_problems_in_view() {
        let _lock = crate::ENV_TEST_LOCK.lock().unwrap();
        for (field, edit) in UNUSUAL {
            let mut loaded = edited(edit);
            loaded.validate_and_derive().expect(field);
            let mut clean = minimal_cfg_with_share(minimal_share());
            clean.validate_and_derive().expect("valid");
            assert!(loaded.check_for_save(Some(&clean)).is_err(), "{field}");
            assert!(!loaded.check_for_save(Some(&loaded)).expect(field).is_empty());
            let parsed = edited(edit);
            assert!(!parsed.check_for_save(Some(&loaded)).expect(field).is_empty());
        }
    }

    #[test]
    fn parent_components_load_and_save_refuses_only_changes() {
        let _lock = crate::ENV_TEST_LOCK.lock().unwrap();
        let disk = edited(|c| c.shares[0].container_path = "/export/a/../movies".into());
        disk.clone().validate_and_derive().expect("loading keeps the share");
        assert_eq!(disk.check_for_save(Some(&disk)).unwrap().len(), 1);
        assert!(disk.check_for_save(None).is_err());
        let changed = edited(|c| c.shares[0].container_path = "/export/b/../movies".into());
        assert!(changed.check_for_save(Some(&disk)).is_err());
    }

    #[test]
    fn root_as_container_root_loads_but_is_not_newly_saved() {
        let _lock = crate::ENV_TEST_LOCK.lock().unwrap();
        let next = edited(|c| c.storage.container_root = "/".into());
        next.clone().validate_and_derive().expect("loading keeps the share");
        let clean = minimal_cfg_with_share(minimal_share());
        let err = next.check_for_save(Some(&clean)).unwrap_err().to_string();
        assert!(err.contains("container_root"), "{err}");
    }

    #[test]
    fn ordinary_paths_pass_the_save_check() {
        let cfg = edited(|c| c.shares[0].container_path = "/export/..hidden/a..b".into());
        assert!(cfg.check_for_save(None).unwrap().is_empty());
    }

    fn standalone_cfg() -> NfsKlldapConfig {
        NfsKlldapConfig {
            standalone: true,
            shares: vec![minimal_share()],
            ..Default::default()
        }
    }

    #[test]
    fn standalone_needs_no_directory_settings() {
        let _lock = crate::ENV_TEST_LOCK.lock().unwrap();
        let mut cfg = standalone_cfg();
        cfg.validate_and_derive().expect("valid");
        assert_eq!(cfg.effective_default_security(), "sys");
        assert_eq!(cfg.nfsv4_domain(), "localdomain");
        assert_eq!(cfg.effective_realm(), "");
    }

    #[test]
    fn empty_ldap_uri_without_standalone_is_still_unfinished() {
        let _lock = crate::ENV_TEST_LOCK.lock().unwrap();
        let mut cfg = standalone_cfg();
        cfg.standalone = false;
        let err = cfg.validate_and_derive().unwrap_err().to_string();
        assert!(err.contains("ldap_uri"), "{err}");
    }

    #[test]
    fn standalone_keeps_the_directory_settings_and_exports_by_security() {
        let _lock = crate::ENV_TEST_LOCK.lock().unwrap();
        let mut cfg = minimal_cfg_with_share(minimal_share());
        cfg.standalone = true;
        cfg.ganesha.default_security = "krb5p".into();
        cfg.validate_and_derive().expect("valid");
        assert_eq!(cfg.ldap_uri, "ldaps://klldap.test:6360");
        assert_eq!(cfg.ganesha.default_security, "krb5p");
        assert!(cfg.share_is_exported(&cfg.shares[0]));
        assert!(!cfg.effective_manage_gids(&cfg.shares[0]));

        cfg.shares[0].security = Some("krb5i".into());
        cfg.validate_and_derive().expect("the share is left out, not refused");
        assert!(!cfg.share_is_exported(&cfg.shares[0]));

        cfg.shares[0].security = Some("sys".into());
        cfg.shares[0].manage_gids = Some(true);
        cfg.validate_and_derive().expect("valid");
        assert!(cfg.share_is_exported(&cfg.shares[0]));
        assert!(cfg.effective_manage_gids(&cfg.shares[0]));
    }
}
