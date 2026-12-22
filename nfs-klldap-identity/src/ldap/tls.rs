//! Single source of truth for LDAP TLS policy and custom-CA connection settings.

use std::sync::Arc;

use ldap3::LdapConnSettings;
use rustls::pki_types::CertificateDer;

use super::trust::{
    certs_from_pem, rejecting_client_config, verifying_client_config, verifying_client_config_only,
};

/// (no_tls_verify, start_tls) from [sssd] TLS fields and ldap_uri scheme.
/// A custom CA cert means "verify against it" unless reqcert=never explicitly opts out.
pub fn ldap_tls_policy(
    ldap_uri: &str,
    reqcert: Option<&str>,
    cacert: Option<&str>,
    id_use_start_tls: Option<bool>,
) -> (bool, bool) {
    let uri_lower = ldap_uri.trim().to_ascii_lowercase();
    let is_ldaps = uri_lower.starts_with("ldaps://");
    let has_custom = cacert.is_some_and(|s| !s.trim().is_empty());
    let no_verify = if has_custom {
        reqcert.is_some_and(|v| v.trim().eq_ignore_ascii_case("never"))
    } else if is_ldaps {
        reqcert.is_none_or(|v| v.trim().eq_ignore_ascii_case("never"))
    } else {
        reqcert.is_some_and(|v| v.trim().eq_ignore_ascii_case("never"))
    };
    let start_tls = !is_ldaps && id_use_start_tls.unwrap_or(false);
    (no_verify, start_tls)
}

/// rustls ClientConfig trusting only the PEM certs in `cacert_path` (matches SSSD).
fn client_config_with_cacert(cacert_path: &str) -> std::io::Result<Arc<rustls::ClientConfig>> {
    let trusted = certs_from_pem(&std::fs::read(cacert_path)?);
    if trusted.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("no usable PEM certificates in {cacert_path}"),
        ));
    }
    verifying_client_config_only(&trusted).map_err(std::io::Error::other)
}

/// Verifying settings that trust the system roots plus `trusted`, for a
/// certificate that is not stored in a file yet.
pub fn ldap_conn_settings_trusting(
    start_tls: bool,
    trusted: &[CertificateDer<'static>],
) -> Result<LdapConnSettings, String> {
    Ok(LdapConnSettings::new()
        .set_conn_timeout(std::time::Duration::from_secs(10))
        .set_starttls(start_tls)
        .set_config(verifying_client_config(trusted)?))
}

/// LdapConnSettings honoring the shared policy; uses a cached TLS config when
/// provided, or builds one from `tls_cacert` / system roots.
pub(crate) fn ldap_conn_settings_with_config(
    no_tls_verify: bool,
    start_tls: bool,
    tls_cacert: Option<&str>,
    cached_config: Option<&Arc<rustls::ClientConfig>>,
) -> LdapConnSettings {
    // Bounded connect so a dead/filtered LDAP host cannot hang a resolver
    // worker thread (pooled-connection path has no other watchdog).
    let mut s = LdapConnSettings::new().set_conn_timeout(std::time::Duration::from_secs(10));
    if start_tls {
        s = s.set_starttls(true);
    }
    if no_tls_verify {
        return s.set_no_tls_verify(true);
    }
    if let Some(cfg) = cached_config {
        return s.set_config(Arc::clone(cfg));
    }
    match build_verifying_client_config(tls_cacert) {
        Ok(cfg) => s.set_config(cfg),
        Err(_) => s.set_config(rejecting_client_config()),
    }
}

/// Builds a verifying rustls ClientConfig for `tls_cacert` (isolated to that
/// file, matching SSSD) or system roots when unset.
pub(crate) fn build_verifying_client_config(
    tls_cacert: Option<&str>,
) -> Result<Arc<rustls::ClientConfig>, String> {
    if let Some(ca) = tls_cacert.filter(|c| !c.trim().is_empty()) {
        return client_config_with_cacert(ca).map_err(|e| {
            eprintln!(
                "WARN [nfs-klldap-identity] cannot read certificate file '{ca}' ({e}); \
                 directory lookups will fail until the file is restored or updated in Settings \
                 (shares stay up)"
            );
            e.to_string()
        });
    }
    verifying_client_config(&[])
}

/// LdapConnSettings honoring the shared policy; loads the custom CA when verifying.
pub fn ldap_conn_settings(
    no_tls_verify: bool,
    start_tls: bool,
    tls_cacert: Option<&str>,
) -> LdapConnSettings {
    ldap_conn_settings_with_config(no_tls_verify, start_tls, tls_cacert, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cacert_enables_verification_on_ldaps_without_reqcert() {
        let (no_verify, _) = ldap_tls_policy("ldaps://kl.example:636", None, Some("/ca.pem"), None);
        assert!(!no_verify, "custom CA must enable verification");
        // Without a CA, bare ldaps:// keeps the self-signed-friendly default.
        let (no_verify, _) = ldap_tls_policy("ldaps://kl.example:636", None, None, None);
        assert!(no_verify);
    }

    #[test]
    fn reqcert_never_wins_even_with_cacert() {
        let (no_verify, start) =
            ldap_tls_policy("ldaps://kl:636", Some("never"), Some("/ca.pem"), Some(true));
        assert!(no_verify);
        assert!(!start, "StartTLS must not be enabled on ldaps://");
        let (no_verify_plain, start_plain) =
            ldap_tls_policy("ldap://kl:389", Some("never"), Some("/ca.pem"), Some(true));
        assert!(no_verify_plain);
        assert!(start_plain);
    }

    #[test]
    fn plain_ldap_verifies_unless_reqcert_never() {
        assert!(!ldap_tls_policy("ldap://kl:389", None, None, None).0);
        assert!(ldap_tls_policy("ldap://kl:389", Some("NEVER"), None, None).0);
    }

    #[test]
    fn client_config_rejects_missing_or_empty_pem() {
        assert!(client_config_with_cacert("/nonexistent/ca.pem").is_err());
        let tmp = tempfile::NamedTempFile::new().unwrap();
        assert!(client_config_with_cacert(tmp.path().to_str().unwrap()).is_err());
    }
}
