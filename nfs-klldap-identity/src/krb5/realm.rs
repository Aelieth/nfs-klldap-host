//! Kerberos realm derivation from ldap/ldaps URIs.

/// Extract host from ldap/ldaps URI.
pub fn extract_host_from_uri(uri: &str) -> String {
    let after = uri.split("://").nth(1).unwrap_or(uri);
    if let Some(rest) = after.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_string();
        }
    }
    after
        .split([':', '/'])
        .next()
        .unwrap_or("localhost")
        .to_string()
}

/// Derive a Kerberos realm from an ldap/ldaps URI host. Example:.
/// ldaps://klldap.example.com:6360 → "EXAMPLE.COM".
pub fn derive_realm_from_uri(uri: &str) -> Option<String> {
    let host = extract_host_from_uri(uri);
    if host.is_empty() {
        return None;
    }
    let domain = host.split_once('.').map(|(_, d)| d).unwrap_or(&host);
    Some(domain.to_uppercase())
}

/// The realm to use. What the admin set counts, but spelled as in the keytab,
/// because Kerberos tells upper and lower case apart. Without a setting, the
/// keytab's own realm is used, then the one derived from the address.
pub fn choose_realm(configured: Option<&str>, in_keytab: &[String], uri: &str) -> Option<String> {
    let as_in_keytab = |realm: &str| {
        in_keytab
            .iter()
            .find(|k| *k == realm)
            .or_else(|| in_keytab.iter().find(|k| k.eq_ignore_ascii_case(realm)))
            .cloned()
    };
    if let Some(set) = configured.map(str::trim).filter(|r| !r.is_empty()) {
        return Some(as_in_keytab(set).unwrap_or_else(|| set.to_string()));
    }
    let derived = derive_realm_from_uri(uri);
    match (in_keytab, derived) {
        ([only], _) => Some(only.clone()),
        (_, Some(derived)) => Some(as_in_keytab(&derived).unwrap_or(derived)),
        (_, None) => None,
    }
}

/// Returns true if the host portion is a literal IP address (v4 or v6).
pub fn host_is_ip(host: &str) -> bool {
    let h = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    h.parse::<std::net::IpAddr>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_host_ipv4_and_port() {
        assert_eq!(
            extract_host_from_uri("ldaps://klldap.example.com:6360"),
            "klldap.example.com"
        );
    }

    #[test]
    fn extract_host_ipv6_literal() {
        assert_eq!(
            extract_host_from_uri("ldaps://[2001:db8::1]:636"),
            "2001:db8::1"
        );
    }

    #[test]
    fn derive_realm_from_fqdn() {
        assert_eq!(
            derive_realm_from_uri("ldaps://klldap.example.com:6360"),
            Some("EXAMPLE.COM".into())
        );
    }

    #[test]
    fn realm_is_spelled_as_in_the_keytab() {
        let uri = "ldaps://klldap.home.lan:6360";
        let one = ["home.Lan".to_string()];
        let two = ["OLD.LAN".to_string(), "home.Lan".to_string()];
        let pick = |set, keytab: &[String]| choose_realm(set, keytab, uri).unwrap();
        assert_eq!(pick(None, &[]), "HOME.LAN");
        assert_eq!(pick(None, &one), "home.Lan");
        assert_eq!(pick(None, &two), "home.Lan");
        assert_eq!(pick(Some("HOME.LAN"), &one), "home.Lan");
        assert_eq!(pick(Some(" "), &one), "home.Lan");
        // A realm the keytab does not have is still the admin's choice.
        assert_eq!(pick(Some("OTHER.lan"), &one), "OTHER.lan");
        // The keytab may belong to another domain than the address.
        assert_eq!(pick(None, &["CORP.TEST".to_string()]), "CORP.TEST");
    }

    #[test]
    fn host_is_ip_detects_v4_and_v6() {
        assert!(host_is_ip("192.168.1.1"));
        assert!(host_is_ip("[::1]"));
        assert!(!host_is_ip("ldap.example.com"));
    }
}
