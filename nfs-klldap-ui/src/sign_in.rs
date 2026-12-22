//! Admin sign-in against KLLDAP: one connection, nothing cached, and a typed
//! reason for every refusal.
//!
//! Signing in is for POSIX accounts in a POSIX admin group. An unknown user
//! and a wrong password give one answer. What is wrong with an account or with
//! the admin group is only said once that account's password was proven.

use ldap3::{
    dn_escape, ldap_escape, LdapConn, LdapConnSettings, LdapError, Scope, SearchEntry,
};
use nfs_klldap_config::{certificate_problem_text, CertRefusal, IdLdapResolver};
use std::sync::Arc;
use std::time::Duration;

/// Limit for each LDAP operation; connecting has its own limit.
const OP_TIMEOUT: Duration = Duration::from_secs(15);

/// Why a sign-in was refused. The text inside is for the log; the visitor
/// reads `user_message`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignInError {
    NoServiceAccount,
    Unreachable(String),
    CertificateRefused(CertRefusal),
    ServiceAccountRefused(String),
    ServiceAccountCannotSearch(String),
    /// Unknown user or wrong password. Never tell the visitor which.
    Refused(String),
    NoPosixAttributes(String),
    AdminGroupMissing(String),
    AdminGroupNotPosix(String),
    /// The name of the admin group.
    NotMember(String),
    /// The check itself failed, so nobody is signed in.
    Internal(String),
}

impl SignInError {
    /// Plain words for a home admin: what is wrong and what to do about it.
    pub fn user_message(&self) -> String {
        match self {
            Self::NoServiceAccount => "This host has no KLLDAP service account yet. Sign in as \
                localhost and enter one in System Settings under SSSD."
                .into(),
            Self::Unreachable(_) => "KLLDAP cannot be reached. Check that KLLDAP is running. If \
                it is, sign in as localhost and check ldap_uri in System Settings."
                .into(),
            Self::CertificateRefused(CertRefusal::Other(_)) => {
                "KLLDAP's certificate could not be checked. The container's log has the reason. \
                 Until that is done, only localhost can sign in."
                    .into()
            }
            Self::CertificateRefused(refusal) => format!(
                "{} Until that is done, only localhost can sign in.",
                certificate_problem_text(refusal)
            ),
            Self::ServiceAccountRefused(_) => "KLLDAP refused this host's service account. Its \
                password is wrong, or a KLLDAP policy refuses the account. KLLDAP's log says \
                which. To enter the password again, sign in as localhost and open System \
                Settings, SSSD."
                .into(),
            Self::ServiceAccountCannotSearch(_) => "This host's service account may not search \
                KLLDAP. In KLLDAP, add it to the group lldap_strict_readonly."
                .into(),
            Self::Refused(_) => "Sign-in refused. Check the user name and the password. If both \
                are right, a KLLDAP policy may refuse the sign-in; KLLDAP's log has the reason."
                .into(),
            Self::NoPosixAttributes(user) => format!(
                "The user '{user}' has no POSIX attributes, so it cannot sign in here. In KLLDAP, \
                 give the user a uidNumber and a gidNumber, then sign in again."
            ),
            Self::AdminGroupMissing(group) => format!(
                "KLLDAP has no group '{group}', which this host uses for its admins. Create the \
                 group in KLLDAP, or set webui_admin_group to a group that exists."
            ),
            Self::AdminGroupNotPosix(group) => format!(
                "The admin group '{group}' has no gidNumber. In KLLDAP, give the group a \
                 gidNumber, then sign in again."
            ),
            Self::NotMember(group) => format!(
                "Your password is right, but you are not a member of the admin group '{group}'. \
                 Ask a KLLDAP admin to add you."
            ),
            Self::Internal(_) => "The sign-in check failed on this host. Try again. If it keeps \
                failing, restart the container."
                .into(),
        }
    }
}

fn connection_error(error: LdapError) -> SignInError {
    match CertRefusal::from_ldap(&error) {
        Some(refusal) => SignInError::CertificateRefused(refusal),
        None => SignInError::Unreachable(error.to_string()),
    }
}

pub(crate) struct FoundUser {
    pub dn: String,
    pub member_of: Vec<String>,
}

/// The directory questions behind a sign-in. `posix_only` applies the same
/// objectClass filter as everywhere else on this host.
pub(crate) trait Directory {
    fn bind_service(&mut self) -> Result<(), SignInError>;
    fn find_user(&mut self, name: &str, posix_only: bool) -> Result<Option<FoundUser>, SignInError>;
    fn find_group(&mut self, name: &str, posix_only: bool) -> Result<Option<String>, SignInError>;
    fn is_member(&mut self, user: &str, group_dn: &str) -> Result<bool, SignInError>;
    /// Where KLLDAP keeps a user of this name, for one that was not found.
    fn usual_dn(&self, name: &str) -> String;
    /// `Refused` when the server says no, whatever its reason.
    fn bind_user(&mut self, dn: &str, password: &str) -> Result<(), SignInError>;
}

/// The whole decision. The service account's searches come first, because the
/// user's own bind takes the connection over. Their results are only spoken of
/// after that bind has succeeded.
pub(crate) fn check_sign_in(
    dir: &mut impl Directory,
    user: &str,
    password: &str,
    admin_group: &str,
) -> Result<(), SignInError> {
    dir.bind_service()?;

    let posix_user = dir.find_user(user, true)?;
    let has_posix = posix_user.is_some();
    let found = match posix_user {
        Some(found) => Some(found),
        None => dir.find_user(user, false)?,
    };
    let group_dn = dir.find_group(admin_group, true)?;
    let group_exists = group_dn.is_some() || dir.find_group(admin_group, false)?.is_some();
    let is_member = match (&found, &group_dn) {
        (Some(found), Some(group_dn)) if has_posix => {
            found.member_of.iter().any(|dn| dn.eq_ignore_ascii_case(group_dn))
                || dir.is_member(user, group_dn)?
        }
        _ => false,
    };

    let known = found.is_some();
    let user_dn = match found {
        Some(found) => found.dn,
        None => dir.usual_dn(user),
    };
    dir.bind_user(&user_dn, password).map_err(|e| match e {
        SignInError::Refused(why) if !known => {
            SignInError::Refused(format!("no such user for the service account; {why}"))
        }
        other => other,
    })?;

    // The password is right. From here on the cause may be named.
    if !known {
        return Err(SignInError::ServiceAccountCannotSearch(format!(
            "'{user_dn}' can bind, but the service account does not find it"
        )));
    }
    if !has_posix {
        return Err(SignInError::NoPosixAttributes(user.to_string()));
    }
    match group_dn {
        Some(_) if is_member => Ok(()),
        Some(_) => Err(SignInError::NotMember(admin_group.to_string())),
        None if group_exists => Err(SignInError::AdminGroupNotPosix(admin_group.to_string())),
        None => Err(SignInError::AdminGroupMissing(admin_group.to_string())),
    }
}

/// `Directory` over one live connection. Blocking: use it off the async threads.
pub(crate) struct LdapDirectory {
    conn: LdapConn,
    resolver: Arc<IdLdapResolver>,
    bind_dn: String,
    bind_pw: String,
}

impl LdapDirectory {
    pub fn connect(
        uri: &str,
        settings: LdapConnSettings,
        resolver: Arc<IdLdapResolver>,
        (bind_dn, bind_pw): (String, String),
    ) -> Result<Self, SignInError> {
        let conn = LdapConn::with_settings(settings, uri).map_err(connection_error)?;
        Ok(Self {
            conn,
            resolver,
            bind_dn,
            bind_pw,
        })
    }

    /// Best-effort clean end of the TLS session.
    pub fn close(mut self) {
        let _ = self.conn.unbind();
    }

    /// The inner Err is the server's reason for refusing this DN and password.
    /// An empty password is refused here and not sent: a server may answer
    /// such a bind with success (RFC 4513, 5.1.2), which would prove nothing.
    fn try_simple_bind(&mut self, dn: &str, pw: &str) -> Result<Result<(), String>, SignInError> {
        if pw.is_empty() {
            return Ok(Err("empty password".into()));
        }
        self.conn.with_timeout(OP_TIMEOUT);
        let answer = self.conn.simple_bind(dn, pw).map_err(connection_error)?;
        Ok(answer.success().map(|_| ()).map_err(|e| e.to_string()))
    }

    fn first_entry(
        &mut self,
        base: &str,
        filter: &str,
        attrs: Vec<&str>,
    ) -> Result<Option<SearchEntry>, SignInError> {
        self.conn.with_timeout(OP_TIMEOUT);
        let (entries, _) = self
            .conn
            .search(base, Scope::Subtree, filter, attrs)
            .map_err(connection_error)?
            .success()
            .map_err(|e| SignInError::ServiceAccountCannotSearch(e.to_string()))?;
        Ok(entries
            .into_iter()
            .find(|entry| !entry.is_ref() && !entry.is_intermediate())
            .map(SearchEntry::construct))
    }
}

impl Directory for LdapDirectory {
    fn bind_service(&mut self) -> Result<(), SignInError> {
        let (dn, pw) = (self.bind_dn.clone(), self.bind_pw.clone());
        self.try_simple_bind(&dn, &pw)?
            .map_err(SignInError::ServiceAccountRefused)
    }

    fn find_user(&mut self, name: &str, posix_only: bool) -> Result<Option<FoundUser>, SignInError> {
        let base = self.resolver.user_base().to_string();
        let filter = if posix_only {
            self.resolver.user_filter_by_name(name)
        } else {
            let attr = &self.resolver.posix_attributes().user_name;
            format!("({attr}={})", ldap_escape(name))
        };
        let entry = self.first_entry(&base, &filter, vec!["memberOf"])?;
        Ok(entry.map(|entry| FoundUser {
            dn: entry.dn,
            member_of: entry
                .attrs
                .into_iter()
                .filter(|(attr, _)| attr.eq_ignore_ascii_case("memberOf"))
                .flat_map(|(_, values)| values)
                .collect(),
        }))
    }

    fn find_group(&mut self, name: &str, posix_only: bool) -> Result<Option<String>, SignInError> {
        let base = self.resolver.group_base().to_string();
        let filter = if posix_only {
            self.resolver.group_filter_by_name(name)
        } else {
            let attr = &self.resolver.posix_attributes().group_name;
            format!("({attr}={})", ldap_escape(name))
        };
        let entry = self.first_entry(&base, &filter, vec!["1.1"])?;
        Ok(entry.map(|entry| entry.dn))
    }

    fn is_member(&mut self, user: &str, group_dn: &str) -> Result<bool, SignInError> {
        let base = self.resolver.user_base().to_string();
        let filter = format!(
            "(&{}(memberOf={}))",
            self.resolver.user_filter_by_name(user),
            ldap_escape(group_dn)
        );
        Ok(self.first_entry(&base, &filter, vec!["1.1"])?.is_some())
    }

    fn usual_dn(&self, name: &str) -> String {
        let attr = &self.resolver.posix_attributes().user_name;
        let base = self.resolver.user_base();
        let name = dn_escape(name);
        if base.to_ascii_lowercase().starts_with("ou=") {
            format!("{attr}={name},{base}")
        } else {
            format!("{attr}={name},ou=people,{base}")
        }
    }

    fn bind_user(&mut self, dn: &str, password: &str) -> Result<(), SignInError> {
        self.try_simple_bind(dn, password)?
            .map_err(SignInError::Refused)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROUP: &str = "admins";
    const GROUP_DN: &str = "cn=admins,ou=groups,dc=x";

    /// A directory in memory with one user, "ann", whose password is "right".
    struct Fake {
        service: Result<(), SignInError>,
        /// What the service account sees of ann: None, or whether she is POSIX.
        ann: Option<bool>,
        /// None, or whether the admin group is POSIX.
        group: Option<bool>,
        member_of: Vec<String>,
        member_by_search: bool,
        binds: Vec<String>,
    }

    impl Fake {
        fn healthy() -> Self {
            Self {
                service: Ok(()),
                ann: Some(true),
                group: Some(true),
                member_of: vec![GROUP_DN.to_uppercase()],
                member_by_search: false,
                binds: Vec::new(),
            }
        }

        fn sign_in(&mut self, user: &str, password: &str) -> Result<(), SignInError> {
            check_sign_in(self, user, password, GROUP)
        }
    }

    impl Directory for Fake {
        fn bind_service(&mut self) -> Result<(), SignInError> {
            self.service.clone()
        }
        fn find_user(&mut self, name: &str, posix_only: bool) -> Result<Option<FoundUser>, SignInError> {
            let seen = name == "ann" && self.ann.is_some_and(|posix| posix || !posix_only);
            Ok(seen.then(|| FoundUser {
                dn: self.usual_dn(name),
                member_of: self.member_of.clone(),
            }))
        }
        fn find_group(&mut self, name: &str, posix_only: bool) -> Result<Option<String>, SignInError> {
            let seen = name == GROUP && self.group.is_some_and(|posix| posix || !posix_only);
            Ok(seen.then(|| GROUP_DN.to_string()))
        }
        fn is_member(&mut self, _user: &str, _group_dn: &str) -> Result<bool, SignInError> {
            Ok(self.member_by_search)
        }
        fn usual_dn(&self, name: &str) -> String {
            format!("uid={name},ou=people,dc=x")
        }
        fn bind_user(&mut self, dn: &str, password: &str) -> Result<(), SignInError> {
            self.binds.push(dn.to_string());
            if dn == "uid=ann,ou=people,dc=x" && password == "right" {
                Ok(())
            } else {
                Err(SignInError::Refused("rc=49".into()))
            }
        }
    }

    #[test]
    fn a_member_signs_in_by_attribute_or_by_search() {
        assert_eq!(Fake::healthy().sign_in("ann", "right"), Ok(()));

        let mut by_search = Fake::healthy();
        by_search.member_of.clear();
        by_search.member_by_search = true;
        assert_eq!(by_search.sign_in("ann", "right"), Ok(()));
    }

    #[test]
    fn unknown_user_and_wrong_password_read_the_same_whatever_else_is_wrong() {
        let expected = SignInError::Refused(String::new()).user_message();
        let broken: [fn(&mut Fake); 5] = [
            |_| {},
            |f| f.ann = Some(false),
            |f| f.ann = None,
            |f| f.group = Some(false),
            |f| {
                f.group = None;
                f.member_of.clear();
            },
        ];
        for (case, breaks) in broken.iter().enumerate() {
            for (user, password) in [("ann", "wrong"), ("nobody", "right"), ("nobody", "wrong")] {
                let mut dir = Fake::healthy();
                breaks(&mut dir);
                let refused = dir.sign_in(user, password).unwrap_err();
                assert_eq!(refused.user_message(), expected, "case {case}: {user}/{password}");
                assert_eq!(dir.binds.len(), 1, "an unknown user costs a bind too");
            }
        }
    }

    #[test]
    fn causes_are_named_once_the_password_is_proven() {
        let mut dir = Fake::healthy();
        dir.member_of.clear();
        assert_eq!(dir.sign_in("ann", "right"), Err(SignInError::NotMember(GROUP.into())));

        let mut dir = Fake::healthy();
        dir.ann = Some(false);
        assert_eq!(dir.sign_in("ann", "right"), Err(SignInError::NoPosixAttributes("ann".into())));

        let mut dir = Fake::healthy();
        dir.group = Some(false);
        assert_eq!(dir.sign_in("ann", "right"), Err(SignInError::AdminGroupNotPosix(GROUP.into())));

        let mut dir = Fake::healthy();
        dir.group = None;
        assert_eq!(dir.sign_in("ann", "right"), Err(SignInError::AdminGroupMissing(GROUP.into())));

        let mut dir = Fake::healthy();
        dir.ann = None;
        assert!(matches!(
            dir.sign_in("ann", "right"),
            Err(SignInError::ServiceAccountCannotSearch(_))
        ));
    }

    #[test]
    fn a_failing_service_account_stops_before_the_user_is_tried() {
        for error in [
            SignInError::Unreachable("refused".into()),
            SignInError::ServiceAccountRefused("rc=49".into()),
            SignInError::CertificateRefused(CertRefusal::Expired),
        ] {
            let mut dir = Fake::healthy();
            dir.service = Err(error.clone());
            assert_eq!(dir.sign_in("ann", "right"), Err(error));
            assert!(dir.binds.is_empty());
        }
    }

    #[test]
    fn an_empty_password_is_refused_without_asking_the_server() {
        // The listener never answers, so a bind that was sent would time out.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let uri = format!("ldap://{}", listener.local_addr().unwrap());
        let resolver =
            nfs_klldap_config::from_sssd_section(&uri, &Default::default(), "EXAMPLE.TEST");
        let service = ("uid=svc".to_string(), String::new());
        let mut dir =
            LdapDirectory::connect(&uri, LdapConnSettings::new(), Arc::new(resolver), service)
                .expect("a TCP connection is enough for ldap://");

        let empty = "empty password".to_string();
        assert_eq!(dir.bind_user("uid=ann", ""), Err(SignInError::Refused(empty.clone())));
        assert_eq!(dir.bind_service(), Err(SignInError::ServiceAccountRefused(empty)));
    }

    #[test]
    fn certificate_problems_are_told_apart_from_a_dead_server() {
        let tls = |reason| {
            let error = rustls::Error::InvalidCertificate(reason);
            connection_error(LdapError::from(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                error,
            )))
        };
        for (reason, refusal) in [
            (
                rustls::CertificateError::NotValidForName,
                CertRefusal::WrongName { presented: Vec::new() },
            ),
            (rustls::CertificateError::Expired, CertRefusal::Expired),
            (rustls::CertificateError::UnknownIssuer, CertRefusal::UnknownIssuer),
        ] {
            let error = tls(reason);
            assert_eq!(error, SignInError::CertificateRefused(refusal.clone()));
            let message = error.user_message();
            assert!(message.starts_with(&certificate_problem_text(&refusal)), "{message}");
            assert!(message.contains("localhost"), "{message}");
        }
        let dead = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        assert!(matches!(
            connection_error(LdapError::from(dead)),
            SignInError::Unreachable(_)
        ));
    }

    #[test]
    fn messages_keep_the_technical_detail_for_the_log() {
        for error in [
            SignInError::Unreachable("DETAIL".into()),
            SignInError::CertificateRefused(CertRefusal::Other("DETAIL".into())),
            SignInError::ServiceAccountRefused("DETAIL".into()),
            SignInError::ServiceAccountCannotSearch("DETAIL".into()),
            SignInError::Refused("DETAIL".into()),
            SignInError::Internal("DETAIL".into()),
        ] {
            assert!(!error.user_message().contains("DETAIL"), "{error:?}");
            assert!(format!("{error:?}").contains("DETAIL"));
        }
    }
}
