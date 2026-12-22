//! Router tests for the first run: the setup page, the setup token and the
//! localhost password.

use super::keytab::{base64, keytab_for};
use super::*;
use std::io::{Read, Write};

/// Every setup route. The last two do not exist today: the rules go by path
/// prefix, so a route added later must already be covered.
const SETUP_ROUTES: &[(&str, &str)] = &[
    ("GET", "/setup"),
    ("POST", "/setup"),
    ("POST", "/setup/check"),
    ("GET", "/setup/1"),
    ("GET", "/setup/2"),
    ("GET", "/setup/3"),
    ("GET", "/setup/later"),
    ("POST", "/setup/later"),
];

const PASSWORD: &str = "long-enough";
const NO_KLLDAP: &str = "use_klldap=no&webui_password=long-enough";

#[derive(Debug, PartialEq)]
pub(super) struct Reply {
    pub status: StatusCode,
    pub location: String,
    pub cookies: Vec<String>,
    pub body: String,
}

pub(super) async fn send(
    app: &axum::Router,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    form: &str,
) -> Reply {
    let mut req = Request::builder().method(method).uri(uri);
    if method == "POST" {
        req = req.header("content-type", "application/x-www-form-urlencoded");
    }
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::from(form.to_string())).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let location = resp
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let cookies = resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::to_string)
        .collect();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    Reply {
        status,
        location,
        cookies,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

fn form(fields: &[(&str, &str)]) -> String {
    fields
        .iter()
        .map(|(name, value)| format!("{name}={}", urlencoding::encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// The secret of the one account that the stand-in accepts.
const SECRET: &str = "account-secret";

/// Stands in for KLLDAP on this machine, over TLS with its own certificate.
struct FakeKlldap {
    address: String,
    /// Every account test it received, as sent.
    binds: Arc<StdMutex<Vec<String>>>,
}

impl FakeKlldap {
    fn start() -> Self {
        Self::start_with_mode(false)
    }

    /// Simulates a non-reader KLLDAP account: bind succeeds, subtree user
    /// search returns ONLY the bound DN itself, and reader-group search returns
    /// zero entries.
    fn start_self_only() -> Self {
        Self::start_with_mode(true)
    }

    fn start_with_mode(self_only: bool) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let made = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(made.signing_key.serialize_der().into());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![made.cert.der().clone()], key)
            .unwrap();
        let config = Arc::new(config);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("localhost:{}", listener.local_addr().unwrap().port());
        let binds: Arc<StdMutex<Vec<String>>> = Arc::default();
        let log = binds.clone();
        std::thread::spawn(move || {
            for socket in listener.incoming().flatten() {
                let _ = socket.set_read_timeout(Some(std::time::Duration::from_secs(20)));
                let tls = rustls::ServerConnection::new(config.clone()).unwrap();
                answer_ldap(rustls::StreamOwned::new(tls, socket), &log, self_only);
            }
        });
        Self { address, binds }
    }

    fn binds(&self) -> Vec<String> {
        self.binds.lock().unwrap().clone()
    }
}

/// Accepts a bind with SECRET, refuses any other, and answers searches. When
/// `self_only` is true, `(objectClass=person)` subtree searches return only
/// the bound DN so `check_bind_with_bases` sees a restricted non-reader account.
fn answer_ldap(mut stream: impl Read + Write, binds: &StdMutex<Vec<String>>, self_only: bool) {
    let mut head = [0u8; 2];
    let mut last_bind_dn = String::new();
    while stream.read_exact(&mut head).is_ok() {
        let mut len = usize::from(head[1]);
        if len > 127 {
            let mut long = vec![0u8; len - 128];
            if stream.read_exact(&mut long).is_err() {
                return;
            }
            len = long.iter().fold(0, |n, b| (n << 8) | usize::from(*b));
        }
        let mut message = vec![0u8; len];
        if stream.read_exact(&mut message).is_err() || message.len() < 4 {
            return;
        }
        // A message is: integer tag, length 1, the message id, the operation.
        let (id, operation) = (message[2], message[3]);
        match operation {
            0x60 => {
                let text = String::from_utf8_lossy(&message).into_owned();
                if let Some(pos) = text.find("uid=") {
                    let end = text[pos..]
                        .find(|c: char| c.is_control() || c == '\u{FFFD}')
                        .map_or(text.len(), |off| pos + off);
                    last_bind_dn = text[pos..end].to_string();
                }
                let code = if text.contains(SECRET) { 0 } else { 49 };
                binds.lock().unwrap().push(text);
                let answer = [0x30, 12, 2, 1, id, 0x61, 7, 10, 1, code, 4, 0, 4, 0];
                if stream.write_all(&answer).is_err() || stream.flush().is_err() {
                    return;
                }
            }
            0x63 => {
                let text = String::from_utf8_lossy(&message).to_ascii_lowercase();
                if self_only && text.contains("person") && !last_bind_dn.is_empty() {
                    // Send a single SearchResultEntry (0x64) for last_bind_dn with empty attributes.
                    let dn_bytes = last_bind_dn.as_bytes();
                    let mut entry = Vec::with_capacity(dn_bytes.len() + 16);
                    let entry_body_len = 2 + dn_bytes.len() + 2;
                    let msg_body_len = 3 + 2 + entry_body_len;
                    entry.extend_from_slice(&[
                        0x30,
                        msg_body_len as u8,
                        2,
                        1,
                        id,
                        0x64,
                        entry_body_len as u8,
                        0x04,
                        dn_bytes.len() as u8,
                    ]);
                    entry.extend_from_slice(dn_bytes);
                    entry.extend_from_slice(&[0x30, 0x00]);
                    if stream.write_all(&entry).is_err() {
                        return;
                    }
                }
                let done = [0x30, 12, 2, 1, id, 0x65, 7, 10, 1, 0, 4, 0, 4, 0];
                if stream.write_all(&done).is_err() || stream.flush().is_err() {
                    return;
                }
            }
            _ => return,
        }
    }
}

/// Gives the state a token whose text the test knows, as a fresh start would.
fn with_token(mut state: AppState) -> (AppState, String) {
    let (access, token) = crate::setup_access::SetupAccess::new(&state.config_path, true);
    state.setup_access = Arc::new(access);
    (state, token.unwrap())
}

/// A new host: the untouched setup file and no password.
fn new_host() -> (AppState, String, tempfile::TempDir) {
    let (mut state, tmp) = make_test_state_with_limited_fs_mountinfo();
    reopen_setup(&mut state);
    let (state, token) = with_token(state);
    (state, token, tmp)
}

/// Opens the setup link and returns the "name=value" part of the setup cookie.
async fn open_link(app: &axum::Router, token: &str) -> String {
    let r = send(app, "GET", &format!("/setup?token={token}"), &[], "").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location, "/setup");
    let cookie = r.cookies.first().expect("the link gives a cookie");
    for flag in ["HttpOnly", "SameSite=Lax", "Path=/", "Max-Age=3600", "Secure"] {
        assert!(cookie.contains(flag), "{flag} missing in {cookie}");
    }
    cookie.split(';').next().unwrap().to_string()
}

/// A new host whose setup link was opened in this browser.
async fn opened_host() -> (AppState, axum::Router, String, tempfile::TempDir) {
    let (state, token, tmp) = new_host();
    let app = router(state.clone());
    let cookie = open_link(&app, &token).await;
    (state, app, cookie, tmp)
}

/// Presses Check and returns the fingerprint that the page asks about.
async fn fingerprint(app: &axum::Router, cookie: &str, address: &str) -> String {
    let typed = form(&[("address", address)]);
    let r = send(app, "POST", "/setup/check", &[("cookie", cookie)], &typed).await;
    assert_eq!(r.status, StatusCode::OK);
    let (_, rest) = r
        .body
        .split_once(r#"name="certificate_sha256" value=""#)
        .unwrap_or_else(|| panic!("no fingerprint: {}", r.body));
    rest.split('"').next().unwrap().to_string()
}

fn cookie_of(reply: &Reply, name: &str) -> String {
    let start = format!("{name}=");
    let cookie = reply.cookies.iter().find(|c| c.starts_with(&start));
    cookie.expect(name).split(';').next().unwrap().to_string()
}

/// The setup file as the services load it.
fn saved_config(state: &AppState) -> nfs_klldap_config::NfsKlldapConfig {
    nfs_klldap_config::NfsKlldapConfig::load(&state.config_path).unwrap()
}

/// Sends every setup route and checks that each is refused and changes nothing.
async fn assert_setup_is_closed(state: AppState, headers: &[(&str, &str)]) {
    let config_path = state.config_path.clone();
    let before = std::fs::read_to_string(&config_path).unwrap();
    let app = router(state);
    for (method, uri) in SETUP_ROUTES {
        let r = send(&app, method, uri, headers, NO_KLLDAP).await;
        if *method == "GET" {
            assert_eq!(r.status, StatusCode::SEE_OTHER, "{method} {uri}");
            assert_eq!(r.location, "/login", "{method} {uri}");
        } else {
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{method} {uri}");
            assert!(r.body.contains("already finished"), "{method} {uri}: {}", r.body);
        }
    }
    assert_eq!(std::fs::read_to_string(&config_path).unwrap(), before);
    assert!(!config_path.with_file_name("webui-password").exists());
}

#[tokio::test]
async fn a_finished_setup_refuses_every_setup_route() {
    let (state, _tmp) = make_test_state_with_limited_fs_mountinfo();
    assert_setup_is_closed(state, &[]).await;
}

#[tokio::test]
async fn a_finished_setup_is_closed_to_a_signed_in_admin_too() {
    let (state, _tmp) = make_test_state_with_limited_fs_mountinfo();
    let cookie = format!("session={}", state.auth.create_privileged_session("localhost"));
    assert_setup_is_closed(state, &[("cookie", &cookie)]).await;
}

#[tokio::test]
async fn setup_stays_closed_while_the_webui_runs() {
    let (state, _tmp) = make_test_state_with_limited_fs_mountinfo();
    std::fs::write(&state.config_path, "ldap_uri = \"\"\n").unwrap();
    assert_setup_is_closed(state, &[]).await;
}

#[tokio::test]
async fn a_setup_file_that_cannot_be_read_as_toml_is_never_replaced() {
    let (mut state, _tmp) = make_test_state_with_limited_fs_mountinfo();
    std::fs::write(&state.config_path, "ldap_uri = \"ldaps://klldap.test\nstandalone").unwrap();
    state.setup = setup_state(&state.config_path);
    assert_setup_is_closed(state, &[]).await;
}

#[tokio::test]
async fn settings_save_keeps_the_stored_password_with_its_own_address() {
    let (state, _tmp) = make_test_state_with_limited_fs_mountinfo();
    let config_path = state.config_path.clone();
    let before = std::fs::read_to_string(&config_path).unwrap();
    let cookie = format!("session={}", state.auth.create_privileged_session("localhost"));
    let app = router(state);
    let headers = [("cookie", cookie.as_str())];

    let form = "ldap_uri=ldaps%3A%2F%2Fother.test%3A6360&sssd_bind_pw=";
    let r = send(&app, "POST", "/settings/save", &headers, form).await;
    assert!(r.body.contains("Not saved. You changed ldap_uri"), "{}", r.body);
    assert_eq!(std::fs::read_to_string(&config_path).unwrap(), before);

    let form = "ldap_uri=ldaps%3A%2F%2Fother.test%3A6360&sssd_bind_pw=typed-again";
    let _ = send(&app, "POST", "/settings/save", &headers, form).await;
    let after = std::fs::read_to_string(&config_path).unwrap();
    assert!(after.contains("ldaps://other.test:6360") && after.contains("typed-again"), "{after}");
}

#[tokio::test]
async fn first_run_routes_ask_for_the_link_and_do_nothing_without_it() {
    let (state, _token, tmp) = new_host();
    let config_path = state.config_path.clone();
    let before = std::fs::read_to_string(&config_path).unwrap();
    let app = router(state);

    let mut routes = SETUP_ROUTES.to_vec();
    routes.push(("POST", "/setup-password"));
    let fields = format!("{NO_KLLDAP}&username=localhost&password={PASSWORD}");
    for (method, uri) in routes {
        let missing = send(&app, method, uri, &[], &fields).await;
        if method == "GET" {
            assert_eq!(missing.status, StatusCode::SEE_OTHER, "{method} {uri}");
            assert_eq!(missing.location, "/setup-token", "{method} {uri}");
        } else {
            assert_eq!(missing.status, StatusCode::UNAUTHORIZED, "{method} {uri}");
            assert!(missing.body.contains("setup link is missing or no longer valid"), "{uri}");
        }
        let wrong = send(&app, method, uri, &[("cookie", "setup=wrong")], &fields).await;
        assert_eq!(wrong, missing, "{method} {uri}: wrong and missing must look the same");
    }
    assert_eq!(std::fs::read_to_string(&config_path).unwrap(), before);
    assert!(!tmp.path().join("webui-password").exists());
}

#[tokio::test]
async fn wrong_empty_and_missing_tokens_get_one_answer_and_a_limit() {
    let (state, token, _tmp) = new_host();
    let app = router(state);
    let missing = send(&app, "POST", "/setup-token", &[], "").await;
    assert_eq!(missing.status, StatusCode::UNAUTHORIZED);
    assert!(missing.cookies.is_empty());
    for form in ["token=", "token=AAAA-AAAA-AAAA-AAAA", "other=field", "token=x"] {
        assert_eq!(send(&app, "POST", "/setup-token", &[], form).await, missing, "{form}");
    }

    let r = send(&app, "POST", "/setup-token", &[], &format!("token={token}")).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(r.body.contains("Wait 2 seconds"), "{}", r.body);
    assert!(r.cookies.is_empty());
}

#[tokio::test]
async fn the_link_is_answered_without_passing_the_token_on() {
    let (state, token, _tmp) = new_host();
    let app = router(state);
    let page = send(&app, "POST", "/setup-token", &[], &format!("token={token}")).await;
    assert_eq!((page.status, page.location.as_str()), (StatusCode::SEE_OTHER, "/setup"));

    for (uri, status) in [
        (format!("/setup?token={token}"), StatusCode::SEE_OTHER),
        ("/setup?token=WRONG".to_string(), StatusCode::UNAUTHORIZED),
    ] {
        let req = Request::builder().uri(&uri).body(Body::empty()).unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), status);
        let header = |name: &str| resp.headers().get(name).and_then(|v| v.to_str().ok());
        assert_eq!(header("referrer-policy"), Some("no-referrer"));
        assert_eq!(header("cache-control"), Some("no-store"));
        assert_ne!(header("location"), Some(uri.as_str()));
    }
}

#[tokio::test]
async fn the_link_opens_the_setup_page() {
    let (state, token, _tmp) = new_host();
    let app = router(state);

    // Every page leads to the one that asks for the link; none tells how far setup is.
    for (uri, target) in [("/", "/setup"), ("/login", "/setup"), ("/setup", "/setup-token")] {
        assert_eq!(send(&app, "GET", uri, &[], "").await.location, target, "{uri}");
    }
    let page = send(&app, "GET", "/setup-token", &[], "").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("docker logs"), "{}", page.body);

    let cookie = open_link(&app, &token).await;
    let headers = [("cookie", cookie.as_str())];
    let page = send(&app, "GET", "/setup", &headers, "").await;
    assert_eq!(page.status, StatusCode::OK);
    for part in ["Do you use KLLDAP?", r#"name="address""#, r#"name="webui_password""#] {
        assert!(page.body.contains(part), "{part}: {}", page.body);
    }
    for old in ["/setup/1", "/setup/2", "/setup/3"] {
        let r = send(&app, "GET", old, &headers, "").await;
        assert_eq!((r.status, r.location.as_str()), (StatusCode::SEE_OTHER, "/setup"), "{old}");
    }

    // The cookie is for setup only; it is no sign-in.
    for uri in ["/settings", "/setup-complete"] {
        assert_eq!(send(&app, "GET", uri, &headers, "").await.location, "/setup", "{uri}");
    }
}

#[tokio::test]
async fn setup_without_klldap_takes_one_answer_and_a_password() {
    let (state, app, cookie, tmp) = opened_host().await;
    let r = send(&app, "POST", "/setup", &[("cookie", &cookie)], NO_KLLDAP).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location, "/setup-complete");
    assert!(r.cookies.iter().any(|c| c.starts_with("setup=;") && c.contains("Max-Age=0")));

    let text = std::fs::read_to_string(&state.config_path).unwrap();
    assert!(text.contains("standalone = true") && text.contains("# ldap_tls_reqcert"), "{text}");
    assert!(saved_config(&state).standalone);
    assert!(!state.directory_in_use(), "the running WebUI knows it at once");
    assert!(state.auth.validate_simple_password("localhost", PASSWORD).is_ok());
    assert!(!tmp.path().join("webui-setup").exists());

    // The session survives the restart that follows.
    let session = cookie_of(&r, "session");
    let mut restarted = state.clone();
    restarted.auth = Arc::new(AuthManager::new(&state.config_path, None, None));
    let page = send(&router(restarted), "GET", "/setup-complete", &[("cookie", &session)], "").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Add your first share"), "{}", page.body);
    assert!(!page.body.contains("keytab"), "nothing about Kerberos here: {}", page.body);
    assert_eq!(send(&app, "GET", "/setup-complete", &[], "").await.location, "/login");

    assert_setup_is_closed_after(&app, &cookie).await;
}

/// The link's cookie opens nothing any more.
async fn assert_setup_is_closed_after(app: &axum::Router, cookie: &str) {
    let headers = [("cookie", cookie)];
    let r = send(app, "POST", "/setup", &headers, NO_KLLDAP).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(send(app, "GET", "/setup", &headers, "").await.location, "/login");
    assert_eq!(send(app, "GET", "/setup-token", &headers, "").await.location, "/login");
}

#[tokio::test]
async fn setup_with_klldap_takes_a_plain_name_and_a_confirmed_certificate() {
    let klldap = FakeKlldap::start();
    let (state, app, cookie, _tmp) = opened_host().await;
    let sha256 = fingerprint(&app, &cookie, &klldap.address).await;
    assert!(klldap.binds().is_empty(), "Check signs in nowhere");

    let fields = form(&[
        ("use_klldap", "yes"),
        ("address", &klldap.address),
        ("certificate_sha256", &sha256),
        ("account", " nfs-server "),
        ("account_password", SECRET),
        ("webui_password", PASSWORD),
    ]);
    let r = send(&app, "POST", "/setup", &[("cookie", &cookie)], &fields).await;
    assert_eq!((r.status, r.location.as_str()), (StatusCode::SEE_OTHER, "/setup-complete"), "{}", r.body);

    let dn = "uid=nfs-server,ou=people,dc=localhost";
    let binds = klldap.binds();
    assert_eq!(binds.len(), 1);
    assert!(binds[0].contains(dn), "{binds:?}");

    let cfg = saved_config(&state);
    assert_eq!(cfg.ldap_uri, format!("ldaps://{}", klldap.address));
    assert_eq!(cfg.sssd.ldap_default_bind_dn, dn);
    assert_eq!(cfg.sssd.ldap_default_authtok, SECRET);
    assert!(cfg.sssd.ldap_tls_certificate.is_some_and(|pem| pem.contains("BEGIN CERTIFICATE")));
    assert_eq!(cfg.sssd.ldap_tls_reqcert, None);
    assert!(!cfg.standalone && state.directory_in_use());

    // No keytab yet: that stops nothing, but the last page says so.
    let session = cookie_of(&r, "session");
    let page = send(&app, "GET", "/setup-complete", &[("cookie", &session)], "").await;
    assert!(page.body.contains("still needs its keytab"), "{}", page.body);
}

#[tokio::test]
async fn setup_with_klldap_takes_a_full_dn_and_a_keytab() {
    let klldap = FakeKlldap::start();
    let (state, app, cookie, tmp) = opened_host().await;
    let template = std::fs::read_to_string(&state.config_path).unwrap();
    let named = template.replace("[server]\n", "[server]\nhostname = \"nas\"\n");
    std::fs::write(&state.config_path, named).unwrap();
    let sha256 = fingerprint(&app, &cookie, &klldap.address).await;

    let keytab = keytab_for("nas", "HOME.LAN");
    let dn = "uid=reader,ou=service,dc=home,dc=lan";
    let fields = form(&[
        ("use_klldap", "yes"),
        ("address", &format!("ldaps://{}", klldap.address)),
        ("certificate_sha256", &sha256),
        ("account", dn),
        ("account_password", SECRET),
        ("keytab", &base64(&keytab)),
        ("webui_password", PASSWORD),
    ]);
    let r = send(&app, "POST", "/setup", &[("cookie", &cookie)], &fields).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(saved_config(&state).sssd.ldap_default_bind_dn, dn);

    let uploaded = tmp.path().join("krb5.keytab");
    assert_eq!(std::fs::read(&uploaded).unwrap(), keytab);
    assert_eq!(std::fs::read_link(&state.setup.keytab_path).unwrap(), uploaded);
}

#[tokio::test]
async fn an_unconfirmed_certificate_means_that_no_password_is_sent() {
    let klldap = FakeKlldap::start();
    let (state, app, cookie, tmp) = opened_host().await;
    let before = std::fs::read_to_string(&state.config_path).unwrap();

    for (sha256, expected) in [
        ("", "Look at the fingerprint below and confirm it."),
        ("AA:BB", "KLLDAP now shows another certificate than before."),
    ] {
        let fields = form(&[
            ("use_klldap", "yes"),
            ("address", &klldap.address),
            ("certificate_sha256", sha256),
            ("account", "nfs-server"),
            ("account_password", SECRET),
            ("webui_password", PASSWORD),
        ]);
        let r = send(&app, "POST", "/setup", &[("cookie", &cookie)], &fields).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert!(r.body.contains(expected), "{}", r.body);
        assert!(r.body.contains(r#"name="certificate_sha256""#), "{}", r.body);
        assert!(r.body.contains(r#"value="nfs-server""#), "other fields are kept: {}", r.body);
        assert!(!r.body.contains(SECRET) && !r.body.contains(PASSWORD), "{}", r.body);
    }
    assert!(klldap.binds().is_empty(), "{:?}", klldap.binds());
    assert_eq!(std::fs::read_to_string(&state.config_path).unwrap(), before);
    assert!(!tmp.path().join("webui-password").exists());
}

#[tokio::test]
async fn an_error_is_shown_at_its_field_and_nothing_is_written() {
    let klldap = FakeKlldap::start();
    let (state, app, cookie, tmp) = opened_host().await;
    let sha256 = fingerprint(&app, &cookie, &klldap.address).await;
    let before = std::fs::read_to_string(&state.config_path).unwrap();
    let good = [
        ("use_klldap", "yes"),
        ("address", klldap.address.as_str()),
        ("certificate_sha256", sha256.as_str()),
        ("account", "nfs-server"),
        ("account_password", SECRET),
        ("webui_password", PASSWORD),
    ];

    for (field, value, at) in [
        ("use_klldap", "", "error-use_klldap"),
        ("address", "", "error-address"),
        ("address", "192.0.2.5", "error-address"),
        ("address", "ldap://localhost", "error-address"),
        // Nothing listens on port 1.
        ("address", "localhost:1", "error-certificate"),
        ("certificate_pem", "no certificate", "error-certificate"),
        ("account", " ", "error-account"),
        ("account_password", "", "error-account_password"),
        // Wrong for the account, so the answer comes from KLLDAP.
        ("account_password", "wrong", "error-account"),
        ("keytab", "bm8ga2V5dGFi", "error-keytab"),
        ("webui_password", "short", "error-webui_password"),
        ("webui_password", "", "error-webui_password"),
    ] {
        let mut fields: Vec<(&str, &str)> =
            good.iter().filter(|(name, _)| *name != field).copied().collect();
        fields.push((field, value));
        let r = send(&app, "POST", "/setup", &[("cookie", &cookie)], &form(&fields)).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{field}={value}");
        assert!(r.body.contains(&format!(r#"id="{at}""#)), "{field}={value}: {}", r.body);
        assert_eq!(r.body.matches(r#"id="error-"#).count(), 1, "{field}={value}: {}", r.body);
        assert!(r.cookies.iter().all(|c| !c.starts_with("session=")), "{field}={value}");
        assert_eq!(std::fs::read_to_string(&state.config_path).unwrap(), before);
        for file in ["webui-password", "krb5.keytab", "system.keytab"] {
            assert!(!tmp.path().join(file).exists(), "{field}={value}: {file}");
        }
    }
    assert_eq!(klldap.binds().len(), 1, "only the wrong password got as far as KLLDAP");
    assert!(!state.setup.finished());
}

#[tokio::test]
async fn an_existing_password_is_kept_and_is_still_needed_to_sign_in() {
    let (state, token, _tmp) = new_host();
    state.auth.set_simple_password("the-old-one").unwrap();
    let app = router(state.clone());
    let page = send(&app, "GET", "/setup-token", &[], "").await;
    assert!(page.body.contains(r#"href="/login""#), "{}", page.body);

    let cookie = open_link(&app, &token).await;
    let headers = [("cookie", cookie.as_str())];
    let page = send(&app, "GET", "/setup", &headers, "").await;
    assert!(!page.body.contains(r#"name="webui_password""#), "{}", page.body);
    let r = send(&app, "POST", "/setup", &headers, NO_KLLDAP).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("already has a password"), "{}", r.body);

    let r = send(&app, "POST", "/setup", &headers, "use_klldap=no").await;
    assert_eq!((r.status, r.location.as_str()), (StatusCode::SEE_OTHER, "/setup-complete"));
    assert!(r.cookies.iter().all(|c| !c.starts_with("session=")), "{:?}", r.cookies);
    assert!(state.auth.validate_simple_password("localhost", "the-old-one").is_ok());
}

#[tokio::test]
async fn a_folder_that_is_not_kept_is_the_only_thing_on_the_page() {
    let (state, app, cookie, tmp) = opened_host().await;
    tmp.close().unwrap();
    let headers = [("cookie", cookie.as_str())];
    let page = send(&app, "GET", "/setup", &headers, "").await;
    assert!(page.body.contains(r#"id="error-folder""#), "{}", page.body);
    assert!(!page.body.contains("<form id=\"setup\""), "{}", page.body);
    let r = send(&app, "POST", "/setup", &headers, NO_KLLDAP).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains(r#"id="error-folder""#), "{}", r.body);
    assert!(!state.config_path.exists());
}

#[tokio::test]
async fn the_status_is_open_to_everybody_and_says_two_words() {
    let (state, app, cookie, _tmp) = opened_host().await;
    let r = send(&app, "GET", "/setup/status", &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body, r#"{"setup":"needed","services":"starting"}"#);

    let r = send(&app, "POST", "/setup", &[("cookie", &cookie)], NO_KLLDAP).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let r = send(&app, "GET", "/setup/status", &[], "").await;
    assert_eq!(r.body, r#"{"setup":"finished","services":"starting"}"#);

    // The WebUI that is started after the services, on a host with its own NFS.
    let mut restarted = state;
    restarted.setup = setup_state(&restarted.config_path);
    restarted.host_nfs_mode = true;
    let r = send(&router(restarted), "GET", "/setup/status", &[], "").await;
    assert_eq!(r.body, r#"{"setup":"finished","services":"running"}"#);
}

#[tokio::test]
async fn an_upgraded_host_shows_the_login_page() {
    // From version 1.0: the setup file is complete, and nothing else is left.
    let (state, tmp) = make_test_state_with_limited_fs_mountinfo();
    let (state, token) = with_token(state);
    let app = router(state);

    // KLLDAP's admins sign in as always, without the link.
    assert_eq!(send(&app, "GET", "/", &[], "").await.location, "/login");
    let page = send(&app, "GET", "/login", &[], "").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains(r#"action="/login""#), "{}", page.body);
    assert!(page.body.contains("open the setup link"), "{}", page.body);
    let form = "username=localhost&password=long-enough";
    let r = send(&app, "POST", "/setup-password", &[], form).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "the first password needs the link");

    // The link leads to the form for the localhost password.
    let cookie = open_link(&app, &token).await;
    let headers = [("cookie", cookie.as_str())];
    assert_eq!(send(&app, "GET", "/setup", &headers, "").await.location, "/login");
    let page = send(&app, "GET", "/login", &headers, "").await;
    assert!(page.body.contains(r#"action="/setup-password""#), "{}", page.body);
    let r = send(&app, "POST", "/setup-password", &headers, form).await;
    assert_eq!((r.status, r.location.as_str()), (StatusCode::SEE_OTHER, "/?first_run=1"));
    assert!(r.cookies.iter().any(|c| c.starts_with("session=") && !c.starts_with("session=;")));
    assert!(!tmp.path().join("webui-setup").exists());

    // The link and the cookie are over.
    let r = send(&app, "GET", &format!("/setup?token={token}"), &[], "").await;
    assert_eq!((r.location.as_str(), r.cookies.len()), ("/login", 0));
    let r = send(&app, "POST", "/setup-token", &[], &format!("token={token}")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // And without the password file, the old cookie does not come back.
    std::fs::remove_file(tmp.path().join("webui-password")).unwrap();
    let r = send(&app, "POST", "/setup-password", &headers, form).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_standalone_host_without_a_password_asks_for_the_link() {
    let tmp = tempfile::TempDir::new().unwrap();
    let (state, _root) = standalone_state(&tmp, "");
    let (state, token) = with_token(state);
    let app = router(state);
    assert_eq!(send(&app, "GET", "/login", &[], "").await.location, "/setup-token");
    let page = send(&app, "GET", "/setup-token", &[], "").await;
    assert!(!page.body.contains(r#"href="/login""#), "nobody can sign in yet: {}", page.body);
    let cookie = open_link(&app, &token).await;
    let page = send(&app, "GET", "/login", &[("cookie", &cookie)], "").await;
    assert!(page.body.contains(r#"action="/setup-password""#), "{}", page.body);
    assert!(!page.body.contains("KLLDAP group"), "{}", page.body);
}

#[tokio::test]
async fn a_host_with_a_password_behaves_as_before() {
    let (state, _tmp) = make_test_state_with_limited_fs_mountinfo();
    state.auth.set_simple_password("long-enough").unwrap();
    let app = router(state);
    let r = send(&app, "GET", "/login", &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains(r#"action="/login""#), "{}", r.body);
    assert_eq!(send(&app, "GET", "/", &[], "").await.location, "/login");
    assert_eq!(send(&app, "GET", "/setup-token", &[], "").await.location, "/login");

    let form = "username=localhost&password=another-one";
    let r = send(&app, "POST", "/setup-password", &[], form).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("already been set"), "{}", r.body);
}

#[tokio::test]
async fn setup_with_klldap_refuses_account_that_can_only_see_itself() {
    let klldap = FakeKlldap::start_self_only();
    let (state, app, cookie, _tmp) = opened_host().await;
    let before = std::fs::read_to_string(&state.config_path).unwrap();
    let sha256 = fingerprint(&app, &cookie, &klldap.address).await;

    let fields = form(&[
        ("use_klldap", "yes"),
        ("address", &klldap.address),
        ("certificate_sha256", &sha256),
        ("account", "plain-user"),
        ("account_password", SECRET),
        ("webui_password", PASSWORD),
    ]);
    let r = send(&app, "POST", "/setup", &[("cookie", &cookie)], &fields).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(
        r.body.contains("only see itself") && r.body.contains("lldap_strict_readonly"),
        "must reject non-reader account on /setup: {}",
        r.body
    );
    assert_eq!(std::fs::read_to_string(&state.config_path).unwrap(), before);
    assert!(!state.setup.finished());
}

/// The Settings page with KLLDAP set up, but its certificate not yet trusted.
fn host_with(klldap: &FakeKlldap) -> (AppState, String, tempfile::TempDir) {
    let (state, _token, tmp) = new_host();
    let conf = format!(
        "ldap_uri = \"ldaps://{}\"\n[sssd]\nldap_default_bind_dn = \"uid=svc\"\n\
         ldap_default_authtok = \"{SECRET}\"\n",
        klldap.address
    );
    std::fs::write(&state.config_path, conf).unwrap();
    let session = state.auth.create_privileged_session("localhost");
    (state, format!("session={session}"), tmp)
}

#[tokio::test]
async fn settings_trust_only_the_certificate_that_was_shown() {
    std::env::set_var("NFS_KLLDAP_SUPERVISOR_PID", "0");
    let klldap = FakeKlldap::start();
    let (state, cookie, _tmp) = host_with(&klldap);
    assert!(state.setup.finished());
    let before = std::fs::read_to_string(&state.config_path).unwrap();
    let app = router(state.clone());
    let headers = [("cookie", cookie.as_str())];

    let card = send(&app, "GET", "/certificate", &headers, "").await.body;
    let at = card.find("name=\"sha256\"").expect("the card asks to confirm");
    let shown = card[at..].split("value=\"").nth(1).unwrap().split('"').next().unwrap();
    assert_eq!(shown.len(), 95, "{card}");

    for wrong in ["", "AA:BB"] {
        send(&app, "POST", "/certificate", &headers, &form(&[("sha256", wrong)])).await;
        assert_eq!(std::fs::read_to_string(&state.config_path).unwrap(), before, "{wrong:?}");
    }
    send(&app, "POST", "/certificate", &headers, &form(&[("sha256", shown)])).await;
    assert!(saved_config(&state).sssd.ldap_tls_certificate.is_some_and(|c| c.contains("BEGIN")));
    assert!(klldap.binds().is_empty(), "no password was sent");
}

#[tokio::test]
async fn a_setup_that_was_not_saved_leaves_no_new_password_behind() {
    use crate::web::setup::{save, Ready, SetupForm};
    let form: SetupForm = serde_json::from_value(serde_json::json!({ "webui_password": PASSWORD })).unwrap();
    // One is refused, the other is written but cannot start this server.
    for text in ["not a setup file", "ldap_uri = \"\"\n"] {
        let (state, _token, _tmp) = new_host();
        let ready = Ready { setup_file: text.into(), keytab: None };
        assert!(save(&state, &form, &ready, true).is_err(), "{text}");
        assert!(!state.auth.has_simple_password(), "{text}: the page asks for it again");

        state.auth.set_simple_password(PASSWORD).unwrap();
        assert!(save(&state, &form, &ready, false).is_err(), "{text}");
        assert!(state.auth.has_simple_password(), "{text}: an older password stays");
    }
}

#[test]
fn the_restarting_page_waits_for_a_restart_and_not_for_a_reload() {
    use crate::web::settings::full_restart_finished;
    let tmp = tempfile::tempdir().unwrap();
    let marker = tmp.path().join("marker");
    assert!(!full_restart_finished(&marker));
    for (text, finished) in [("reload\n", false), ("restart\n", true), ("", false)] {
        std::fs::write(&marker, text).unwrap();
        assert_eq!(full_restart_finished(&marker), finished, "{text:?}");
    }
    std::fs::write(&marker, "restart\n").unwrap();
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(11 * 60);
    std::fs::File::options().write(true).open(&marker).unwrap().set_modified(old).unwrap();
    assert!(!full_restart_finished(&marker), "an old restart");
}

#[tokio::test]
async fn restart_status_answers_during_the_first_run() {
    let (state, _token, _tmp) = new_host();
    let r = send(&router(state), "GET", "/restart-status", &[], "").await;
    assert!(matches!(r.status, StatusCode::OK | StatusCode::SERVICE_UNAVAILABLE));
}
