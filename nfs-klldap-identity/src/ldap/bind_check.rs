//! Tries one directory account, to tell an admin what is wrong with it.

use std::time::Duration;

use ldap3::{LdapConn, LdapConnSettings, LdapError, Scope};

use super::trust::CertRefusal;

const STEP_TIMEOUT: Duration = Duration::from_secs(10);

const LDAP_INVALID_CREDENTIALS: u32 = 49;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindProblem {
    NoPassword,
    /// A wrong name or password. Server rules such as login hours, a lock or
    /// allowed networks give the same answer.
    NotAccepted,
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

/// Signs in with `dn` and reads that one entry back, as the services will.
/// Blocking: call it off the async runtime.
pub fn check_bind(
    ldap_uri: &str,
    settings: LdapConnSettings,
    dn: &str,
    password: &str,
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
    let _ = ldap.unbind();
    outcome.map(|_| ()).map_err(problem)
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
