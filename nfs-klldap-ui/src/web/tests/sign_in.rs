//! Router tests for signing in, and for requests that change something.

use super::first_run::send;
use super::*;
use crate::ldap::MembershipError;

#[tokio::test]
async fn an_empty_password_never_signs_in() {
    let (state, _tmp) = make_test_state_with_limited_fs_mountinfo();
    state.auth.set_simple_password("long-enough").unwrap();
    let app = router(state);
    let r = send(&app, "POST", "/login", &[], "username=someadmin&password=").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // The page escapes the message (KLLDAP's -> KLLDAP&#x27;s), so match the
    // part of the "Sign-in refused" text that has no escaped characters.
    assert!(
        r.body.contains("Sign-in refused. Check the user name and the password.")
            && r.cookies.is_empty(),
        "{}",
        r.body
    );
    let r = send(&app, "POST", "/login", &[], "username=localhost&password=").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.cookies.is_empty());
}

#[tokio::test]
async fn a_failed_sign_in_shows_the_cause_on_the_sign_in_form() {
    // The offline test client has no service account.
    let (state, _tmp) = make_test_state_with_limited_fs_mountinfo();
    let app = router(state);
    let r = send(&app, "POST", "/login", &[], "username=someadmin&password=pw").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.body.contains("no KLLDAP service account yet"), "{}", r.body);
    assert!(r.body.contains(r#"action="/login""#), "not the first-run form: {}", r.body);
}

#[tokio::test]
async fn requests_from_other_pages_change_nothing() {
    let (state, _tmp) = make_test_state_with_limited_fs_mountinfo();
    let config_path = state.config_path.clone();
    let before = std::fs::read_to_string(&config_path).unwrap();
    let auth = state.auth.clone();
    let session = auth.create_privileged_session("localhost");
    let cookie = format!("session={session}; own-page=1");
    let app = router(state);

    let form = "webui_session_timeout_minutes=45";
    for foreign in [
        [("sec-fetch-site", "cross-site"), ("host", "nas.test:9630")],
        [("sec-fetch-site", "same-site"), ("host", "nas.test:9630")],
        [("origin", "http://nas.test:8080"), ("host", "nas.test:9630")],
        [("origin", "null"), ("host", "nas.test:9630")],
    ] {
        let headers = [foreign[0], foreign[1], ("cookie", cookie.as_str())];
        for uri in ["/settings/save", "/logout", "/login", "/setup-token", "/setup"] {
            let r = send(&app, "POST", uri, &headers, form).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{uri} {:?}", foreign[0]);
        }
    }
    assert_eq!(std::fs::read_to_string(&config_path).unwrap(), before);
    assert!(auth.validate(&session).is_some(), "still signed in");

    // Our own page and a script without browser headers both work.
    let own = [
        ("origin", "http://nas.test:9630"),
        ("host", "nas.test:9630"),
        ("cookie", cookie.as_str()),
    ];
    let r = send(&app, "POST", "/settings/save", &own, form).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_ne!(std::fs::read_to_string(&config_path).unwrap(), before);
    let r = send(&app, "POST", "/logout", &[("cookie", &cookie)], "").await;
    assert_eq!((r.status, r.location.as_str()), (StatusCode::SEE_OTHER, "/login"));
    assert!(auth.validate(&session).is_none());
}

#[tokio::test]
async fn an_admin_behind_a_proxy_that_replaces_the_host_can_sign_in() {
    let (state, _tmp) = make_test_state_with_limited_fs_mountinfo();
    state.auth.set_simple_password("long-enough").unwrap();
    let app = router(state);
    let page = send(&app, "GET", "/login", &[("host", "127.0.0.1:9630")], "").await;
    let marker = page.cookies.iter().find(|c| c.starts_with("own-page=")).expect("marker");
    assert!(marker.contains("SameSite=Strict"), "{marker}");
    let marker = marker.split(';').next().unwrap();

    let headers = [("host", "127.0.0.1:9630"), ("origin", "http://nas.test"), ("cookie", marker)];
    let form = "username=localhost&password=long-enough";
    let r = send(&app, "POST", "/login", &headers, form).await;
    assert_eq!((r.status, r.location.as_str()), (StatusCode::SEE_OTHER, "/"), "{}", r.body);
}

#[tokio::test]
async fn signing_out_is_not_a_link() {
    let (state, _tmp) = make_test_state_with_limited_fs_mountinfo();
    let auth = state.auth.clone();
    let session = auth.create_privileged_session("localhost");
    let app = router(state);
    let r = send(&app, "GET", "/logout", &[("cookie", &format!("session={session}"))], "").await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(auth.validate(&session).is_some());
}

/// Signs in from a given address, optionally through a proxy header.
async fn sign_in_from(app: &axum::Router, peer: &str, forwarded: &str, form: &str) -> StatusCode {
    let peer: std::net::SocketAddr = peer.parse().unwrap();
    let req = Request::builder()
        .method("POST")
        .uri("/login")
        .extension(axum::extract::ConnectInfo(peer))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("x-forwarded-for", forwarded)
        .body(Body::from(form.to_string()))
        .unwrap();
    app.clone().oneshot(req).await.unwrap().status()
}

#[tokio::test]
async fn wrong_passwords_slow_down_one_client_and_not_the_admin() {
    let (state, _tmp) = make_test_state_with_limited_fs_mountinfo();
    state.auth.set_simple_password("long-enough").unwrap();
    let app = router(state);
    let wrong = "username=localhost&password=wrong";
    let right = "username=localhost&password=long-enough";

    // The header changes with every try, but this client is no proxy.
    for i in 0..5 {
        let forwarded = format!("198.51.100.{i}");
        let status = sign_in_from(&app, "192.0.2.1:5000", &forwarded, wrong).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let status = sign_in_from(&app, "192.0.2.1:5001", "198.51.100.9", right).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let status = sign_in_from(&app, "192.0.2.2:5000", "198.51.100.9", right).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "another client is not affected");

    // Behind a proxy on this machine the header tells the clients apart.
    for _ in 0..5 {
        let _ = sign_in_from(&app, "127.0.0.1:5000", "192.0.2.3", wrong).await;
    }
    let status = sign_in_from(&app, "127.0.0.1:5000", "192.0.2.3", right).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let status = sign_in_from(&app, "127.0.0.1:5000", "192.0.2.3, 192.0.2.4", right).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
}

/// A state whose sessions come from before a restart, so they are due for a
/// lookup: (state, directory session, localhost session).
fn state_with_due_sessions() -> (AppState, String, String, tempfile::TempDir) {
    let (mut state, tmp) = make_test_state_with_limited_fs_mountinfo();
    let admin = state.auth.create_privileged_session("someadmin");
    let local = state.auth.create_privileged_session("localhost");
    state.auth = Arc::new(AuthManager::new(&state.config_path, None, None));
    (state, admin, local, tmp)
}

#[tokio::test]
async fn a_former_admin_is_signed_out_at_the_next_change() {
    let (state, admin, local, _tmp) = state_with_due_sessions();
    let auth = state.auth.clone();
    let client = state.lldap.read().await.clone();
    *client.live_check_answer.lock().unwrap() =
        Some(Err(MembershipError::NotMember("'someadmin' is not a member".into())));
    let config_path = state.config_path.clone();
    let before = std::fs::read_to_string(&config_path).unwrap();
    let app = router(state);
    let form = "webui_session_timeout_minutes=45";

    let admin_cookie = format!("session={admin}");
    let r = send(&app, "GET", "/settings", &[("cookie", &admin_cookie)], "").await;
    assert_eq!(r.status, StatusCode::OK, "reading asks no directory");
    let r = send(&app, "POST", "/settings/save", &[("cookie", &admin_cookie)], form).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.location.starts_with("/login"), "{}", r.location);
    assert_eq!(std::fs::read_to_string(&config_path).unwrap(), before);
    assert!(auth.validate(&admin).is_none());

    let local_cookie = format!("session={local}");
    let r = send(&app, "POST", "/settings/save", &[("cookie", &local_cookie)], form).await;
    assert_eq!(r.status, StatusCode::OK, "localhost is not in the directory");
    assert!(auth.validate(&local).is_some());
}

#[tokio::test]
async fn an_admin_stays_signed_in_while_the_directory_is_down() {
    let (state, admin, _local, _tmp) = state_with_due_sessions();
    let auth = state.auth.clone();
    let client = state.lldap.read().await.clone();
    *client.live_check_answer.lock().unwrap() =
        Some(Err(MembershipError::Unknown("no answer".into())));
    let app = router(state);
    let cookie = format!("session={admin}");
    let form = "webui_session_timeout_minutes=45";

    assert_eq!(auth.membership_due(&admin).as_deref(), Some("someadmin"));
    let r = send(&app, "POST", "/settings/save", &[("cookie", &cookie)], form).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(auth.validate(&admin).is_some());
    assert!(auth.membership_due(&admin).is_none(), "the next lookup waits a moment");

    // Within that time a new answer is not asked for.
    *client.live_check_answer.lock().unwrap() =
        Some(Err(MembershipError::NotMember("'someadmin' is not a member".into())));
    let r = send(&app, "POST", "/settings/save", &[("cookie", &cookie)], form).await;
    assert_eq!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn setup_password_requires_setup_proof_or_live_admin_membership() {
    let (state, _tmp) = make_test_state_with_limited_fs_mountinfo();
    let admin = state.auth.create_privileged_session("someadmin");
    let client = state.lldap.read().await.clone();
    let app = router(state.clone());

    // Unauthenticated POST /setup-password must be refused.
    let r = send(
        &app,
        "POST",
        "/setup-password",
        &[],
        "username=localhost&password=newpassword123",
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(!state.auth.has_simple_password());

    // Revoked LDAP admin session must fail closed on POST /setup-password.
    *client.live_check_answer.lock().unwrap() =
        Some(Err(MembershipError::NotMember("'someadmin' is not a member".into())));
    let cookie = format!("session={admin}");
    let r = send(
        &app,
        "POST",
        "/setup-password",
        &[("cookie", &cookie)],
        "username=localhost&password=newpassword123",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(!state.auth.has_simple_password());
}

#[test]
fn wrong_password_for_klldap_admin_is_refused() {
    use crate::sign_in::{check_sign_in, Directory, FoundUser, SignInError};
    struct MockDir {
        good_pw: &'static str,
    }
    impl Directory for MockDir {
        fn bind_service(&mut self) -> Result<(), SignInError> {
            Ok(())
        }
        fn find_user(&mut self, name: &str, _posix_only: bool) -> Result<Option<FoundUser>, SignInError> {
            Ok((name == "admin").then(|| FoundUser {
                dn: "uid=admin,ou=people,dc=test".into(),
                member_of: vec!["cn=lldap_admin,ou=groups,dc=test".into()],
            }))
        }
        fn find_group(&mut self, name: &str, _posix_only: bool) -> Result<Option<String>, SignInError> {
            Ok((name == "lldap_admin").then(|| "cn=lldap_admin,ou=groups,dc=test".into()))
        }
        fn is_member(&mut self, _user: &str, _group_dn: &str) -> Result<bool, SignInError> {
            Ok(true)
        }
        fn usual_dn(&self, name: &str) -> String {
            format!("uid={name},ou=people,dc=test")
        }
        fn bind_user(&mut self, dn: &str, password: &str) -> Result<(), SignInError> {
            if dn == "uid=admin,ou=people,dc=test" && password == self.good_pw {
                Ok(())
            } else {
                Err(SignInError::Refused("invalidCredentials".into()))
            }
        }
    }
    let mut dir = MockDir { good_pw: "correct-horse" };
    assert!(matches!(
        check_sign_in(&mut dir, "admin", "wrong-pass", "lldap_admin"),
        Err(SignInError::Refused(_))
    ));
    assert!(matches!(
        check_sign_in(&mut dir, "ghost", "correct-horse", "lldap_admin"),
        Err(SignInError::Refused(_))
    ));
    assert_eq!(check_sign_in(&mut dir, "admin", "correct-horse", "lldap_admin"), Ok(()));
}
