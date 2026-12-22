//! Tries one directory account, to tell an admin what is wrong with it.

use std::time::Duration;

use ldap3::{LdapConn, LdapConnSettings, LdapError, Scope, SearchEntry};

use super::trust::CertRefusal;

const STEP_TIMEOUT: Duration = Duration::from_secs(10);

const LDAP_INVALID_CREDENTIALS: u32 = 49;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindProblem {
    NoPassword,
    /// A wrong name or password. Server rules such as login hours, a lock or
    /// allowed networks give the same answer.
    NotAccepted,
    /// The account signed in, but can only see itself in the directory.
    CannotReadDirectory,
    Certificate(CertRefusal),
    Unreachable(String),
    /// Any other answer from the server.
    Refused { code: u32, text: String },
}

fn problem(err: LdapError) -> BindProblem {
    if let Some(refusal) = CertRefusal::from_ldap(&err) {
        return BindProblem::Certificate(refusal);
    }
    match err {
        LdapError::LdapResult { result } if result.rc == LDAP_INVALID_CREDENTIALS => {
            BindProblem::NotAccepted
        }
        LdapError::LdapResult { result } => BindProblem::Refused {
            code: result.rc,
            text: result.text,
        },
        other => BindProblem::Unreachable(other.to_string()),
    }
}

fn normalize_dn(dn: &str) -> String {
    dn.split(',')
        .map(|part| {
            let trimmed = part.trim();
            match trimmed.split_once('=') {
                Some((k, v)) => format!("{}={}", k.trim().to_ascii_lowercase(), v.trim().to_ascii_lowercase()),
                None => trimmed.to_ascii_lowercase(),
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// Signs in with `dn` and reads that one entry back, as the services will.
/// Blocking: call it off the async runtime.
pub fn check_bind(
    ldap_uri: &str,
    settings: LdapConnSettings,
    dn: &str,
    password: &str,
) -> Result<(), BindProblem> {
    check_bind_with_bases(ldap_uri, settings, dn, password, None, None)
}

/// Signs in with `dn`, verifies its own entry, and (when search bases are
/// provided) verifies the account can read beyond itself in the directory.
/// Blocking: call it off the async runtime.
pub fn check_bind_with_bases(
    ldap_uri: &str,
    settings: LdapConnSettings,
    dn: &str,
    password: &str,
    user_base: Option<&str>,
    group_base: Option<&str>,
) -> Result<(), BindProblem> {
    // Some servers answer a bind without a password with success.
    if password.is_empty() {
        return Err(BindProblem::NoPassword);
    }
    let mut ldap = LdapConn::with_settings(settings, ldap_uri).map_err(problem)?;
    let outcome = ldap
        .with_timeout(STEP_TIMEOUT)
        .simple_bind(dn, password)
        .and_then(|r| r.success())
        .and_then(|_| {
            ldap.with_timeout(STEP_TIMEOUT)
                .search(dn, Scope::Base, "(objectClass=*)", vec!["1.1"])
        })
        .and_then(|r| r.success());
    if let Err(err) = outcome {
        let _ = ldap.unbind();
        return Err(problem(err));
    }

    // Verify the service account is not restricted to seeing only itself:
    // in KLLDAP/LLDAP an ordinary user outside lldap_strict_readonly /
    // lldap_admin returns only its own DN when searching users and cannot see
    // KLLDAP's reader/admin groups.
    let ubase = user_base.map(str::trim).filter(|s| !s.is_empty());
    if let Some(base) = ubase {
        if let Ok(Ok((entries, _))) = ldap
            .with_timeout(STEP_TIMEOUT)
            .search(base, Scope::Subtree, "(objectClass=person)", vec!["1.1"])
            .map(ldap3::SearchResult::success)
        {
            let target = normalize_dn(dn);
            let only_self = entries.len() == 1
                && normalize_dn(&SearchEntry::construct(entries[0].clone()).dn) == target;
            if only_self {
                let gbase = group_base
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(base);
                let sees_reader_group = ldap
                    .with_timeout(STEP_TIMEOUT)
                    .search(
                        gbase,
                        Scope::Subtree,
                        "(|(cn=lldap_strict_readonly)(cn=lldap_admin)(cn=lldap_password_manager))",
                        vec!["1.1"],
                    )
                    .ok()
                    .and_then(|r| r.success().ok())
                    .is_some_and(|(g_entries, _)| !g_entries.is_empty());
                if !sees_reader_group {
                    let _ = ldap.unbind();
                    return Err(BindProblem::CannotReadDirectory);
                }
            }
        }
    }

    let _ = ldap.unbind();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_password_is_refused_without_connecting() {
        // Nothing listens on port 1, so a connection attempt would answer Unreachable.
        let r = check_bind("ldap://127.0.0.1:1", LdapConnSettings::new(), "uid=a,dc=x", "");
        assert_eq!(r, Err(BindProblem::NoPassword));
    }

    #[test]
    fn a_dead_server_is_unreachable() {
        let r = check_bind("ldap://127.0.0.1:1", LdapConnSettings::new(), "uid=a,dc=x", "pw");
        assert!(matches!(r, Err(BindProblem::Unreachable(_))), "{r:?}");
    }
}
