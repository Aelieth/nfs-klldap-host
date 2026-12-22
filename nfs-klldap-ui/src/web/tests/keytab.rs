//! Checking, storing and showing the server's keytab.

use super::first_run::send;
use super::*;
use crate::web::keytab::{
    check_upload, check_upload_for_realm, look_at, render_card, store_at,
    uploaded_keytab_backup_path, KeytabPlace, KeytabView,
};
use std::path::Path;

const HOST: &str = "nas";
const REALM: &str = "HOME.LAN";
const ADDRESS_ONLY: &str = "ldap_uri = \"ldaps://klldap.home.lan:6360\"\n";

/// One keytab entry with a dummy key.
fn entry(realm: &str, names: &[&str]) -> Vec<u8> {
    let mut e = (names.len() as u16).to_be_bytes().to_vec();
    for part in std::iter::once(&realm).chain(names) {
        e.extend((part.len() as u16).to_be_bytes());
        e.extend(part.as_bytes());
    }
    // Name type, time, key version, key type, key length, key.
    e.extend([0, 0, 0, 3, 0, 0, 0, 0, 2, 0, 18, 0, 4, 1, 2, 3, 4]);
    let mut out = (e.len() as i32).to_be_bytes().to_vec();
    out.extend(e);
    out
}

pub(super) fn keytab_for(host: &str, realm: &str) -> Vec<u8> {
    [vec![5, 2], entry(realm, &["nfs", host])].concat()
}

pub(super) fn base64(bytes: &[u8]) -> String {
    const SET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut n = 0u32;
        for i in 0..3 {
            n = (n << 8) | u32::from(*chunk.get(i).unwrap_or(&0));
        }
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(SET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn refusal(bytes: &[u8], host: &str, realm: &str) -> String {
    check_upload(&base64(bytes), host, realm).unwrap_err()
}

/// A setup file path and the path standing in for /etc/krb5.keytab.
fn places() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().join("nfs-klldap.conf");
    std::fs::write(&config, ADDRESS_ONLY).unwrap();
    let system = tmp.path().join("system.keytab");
    (tmp, config, system)
}

fn view(config: &Path, system: &Path) -> KeytabView {
    look_at(config, system, HOST, REALM)
}

#[test]
fn an_upload_for_this_server_is_accepted_under_any_of_its_names() {
    for name in ["nas", "nas.home.lan", "NAS.Home.LAN"] {
        let upload = base64(&keytab_for(name, REALM));
        let checked = check_upload(&upload, HOST, REALM).expect(name);
        assert_eq!(checked.principals, [format!("nfs/{name}@{REALM}")]);
        assert!(!format!("{checked:?}").contains("bytes"));
    }
}

#[test]
fn the_keytab_supplies_the_realm_when_none_is_set() {
    for (name, realm) in [("nas", "home.Lan"), ("nas", "CORP.TEST"), ("nas.corp.test", "CORP.TEST")] {
        let upload = base64(&keytab_for(name, realm));
        assert!(check_upload(&upload, HOST, REALM).is_ok(), "{name}@{realm}");
    }
}

#[test]
fn an_explicit_realm_refuses_a_keytab_for_another_realm() {
    use crate::web::keytab::RealmSource;
    // Same realm differing only in case is accepted.
    let same_case_folded = base64(&keytab_for("nas", "home.Lan"));
    assert!(check_upload_for_realm(
        &same_case_folded,
        HOST,
        REALM,
        Some((REALM, RealmSource::SetupFile)),
    )
    .is_ok());
    // A genuinely different realm is refused with source-accurate wording.
    let wrong_realm = base64(&keytab_for("nas", "CORP.TEST"));
    let why_file = check_upload_for_realm(
        &wrong_realm,
        HOST,
        REALM,
        Some((REALM, RealmSource::SetupFile)),
    )
    .unwrap_err();
    assert!(
        why_file.contains("The setup file") && why_file.contains(REALM) && why_file.contains("CORP.TEST"),
        "{why_file}"
    );
    let why_env = check_upload_for_realm(
        &wrong_realm,
        HOST,
        REALM,
        Some((REALM, RealmSource::Env)),
    )
    .unwrap_err();
    assert!(
        why_env.contains("NFS_KLLDAP_KERBEROS_REALM") && why_env.contains(REALM) && why_env.contains("CORP.TEST"),
        "{why_env}"
    );
}

#[test]
fn another_realm_is_mentioned_only_when_the_admin_set_one() {
    let (_tmp, config, system) = places();
    std::fs::write(&system, keytab_for("nas", "CORP.TEST")).unwrap();
    assert!(view(&config, &system).problem.is_none());

    let set = |realm: &str| {
        let text = format!("{ADDRESS_ONLY}[kerberos]\nrealm = \"{realm}\"\n");
        std::fs::write(&config, text).unwrap();
    };
    set("corp.test");
    assert!(view(&config, &system).problem.is_none(), "only the spelling differs");
    set(REALM);
    let hint = view(&config, &system).problem.unwrap();
    assert!(hint.contains("CORP.TEST") && hint.contains(REALM), "{hint}");
}

#[test]
fn a_keytab_for_another_server_says_which() {
    let why = refusal(&keytab_for("other.home.lan", REALM), HOST, REALM);
    assert_eq!(
        why,
        "This keytab is for nfs/other.home.lan. This server is nas.home.lan."
    );
    let host_only = [vec![5, 2], entry(REALM, &["host", "nas"])].concat();
    assert!(refusal(&host_only, HOST, REALM).contains("no nfs/ entry"));
}

#[test]
fn files_that_are_not_keytabs_are_refused() {
    assert!(check_upload("", HOST, REALM).unwrap_err().contains("Choose"));
    assert!(check_upload("%%%%", HOST, REALM).unwrap_err().contains("whole"));
    assert!(refusal(b"hello", HOST, REALM).contains("not a keytab"));
    assert!(refusal(&[5, 2], HOST, REALM).contains("not a keytab"));
    assert!(refusal(&vec![0; 64 * 1024 + 1], HOST, REALM).contains("too large"));
    assert!(refusal(&vec![0; 200 * 1024], HOST, REALM).contains("too large"));
}

#[test]
fn a_stored_keytab_is_private_linked_and_reported_as_uploaded() {
    use std::os::unix::fs::PermissionsExt;
    let (_tmp, config, system) = places();
    let missing = view(&config, &system);
    assert_eq!(missing.place, KeytabPlace::Missing);
    assert_eq!(missing.expected, ["nfs/nas.home.lan", "nfs/nas"]);
    assert!(missing.problem.is_none() && missing.found.is_empty());

    let checked = check_upload(&base64(&keytab_for("nas", REALM)), HOST, REALM).unwrap();
    store_at(&config, &system, &checked).unwrap();
    let kept = nfs_klldap_config::uploaded_keytab_path(&config);
    assert_eq!(std::fs::read_link(&system).unwrap(), kept);
    let mode = std::fs::metadata(&kept).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let now = view(&config, &system);
    assert_eq!(now.place, KeytabPlace::Uploaded);
    assert_eq!(now.found, ["nfs/nas@HOME.LAN"]);
    assert!(now.problem.is_none());

    // A refused upload never reaches the stored file.
    let before = std::fs::read(&kept).unwrap();
    assert!(check_upload(&base64(&keytab_for("other", REALM)), HOST, REALM).is_err());
    assert_eq!(std::fs::read(&kept).unwrap(), before);
    // A second good one replaces it, keeps one 0600 backup of the prior upload,
    // and leaves the system symlink intact.
    let next = check_upload(&base64(&keytab_for("nas.home.lan", REALM)), HOST, REALM).unwrap();
    store_at(&config, &system, &next).unwrap();
    assert_eq!(std::fs::read(&system).unwrap(), next.bytes);
    let bak = uploaded_keytab_backup_path(&config);
    assert_eq!(std::fs::read(&bak).unwrap(), before);
    assert_eq!(std::fs::metadata(&bak).unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn a_keytab_can_be_stored_before_the_setup_file_exists() {
    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().join("new").join("nfs-klldap.conf");
    let system = tmp.path().join("system.keytab");
    let checked = check_upload(&base64(&keytab_for("nas", REALM)), HOST, REALM).unwrap();
    store_at(&config, &system, &checked).unwrap();
    assert_eq!(view(&config, &system).place, KeytabPlace::Uploaded);
    assert!(!config.exists());
}

#[test]
fn a_mounted_keytab_or_a_folder_is_never_replaced() {
    let (_tmp, config, system) = places();
    let checked = check_upload(&base64(&keytab_for("nas", REALM)), HOST, REALM).unwrap();
    std::fs::write(&system, keytab_for("other", REALM)).unwrap();
    let mounted = view(&config, &system);
    assert_eq!(mounted.place, KeytabPlace::Mounted);
    assert!(mounted.problem.as_deref().unwrap().contains("nfs/other"));
    let why = store_at(&config, &system, &checked).unwrap_err();
    assert!(why.contains("Replace it on the host"), "{why}");
    assert_eq!(std::fs::read(&system).unwrap(), keytab_for("other", REALM));
    assert!(!nfs_klldap_config::uploaded_keytab_path(&config).exists());

    // It also wins over one that was imported earlier.
    let kept = nfs_klldap_config::uploaded_keytab_path(&config);
    std::fs::write(&kept, keytab_for("nas", REALM)).unwrap();
    let both = view(&config, &system);
    assert_eq!(both.place, KeytabPlace::Mounted);
    assert_eq!(both.found, ["nfs/other@HOME.LAN"]);

    std::fs::remove_file(&system).unwrap();
    std::fs::create_dir(&system).unwrap();
    let folder = view(&config, &system);
    assert_eq!(folder.place, KeytabPlace::Folder);
    assert!(folder.problem.as_deref().unwrap().contains("folder"));
    assert!(store_at(&config, &system, &checked).is_err());
}

#[test]
fn the_card_guides_when_needed_and_escapes_what_the_file_says() {
    let (_tmp, config, system) = places();
    let missing = render_card(&view(&config, &system), false);
    assert!(missing.contains("needs its keytab") && missing.contains("Import keytab"));
    assert!(missing.contains("nfs/nas.home.lan") && missing.contains("Rotate keys"));

    std::fs::write(&system, keytab_for("nas", REALM)).unwrap();
    let good = view(&config, &system);
    assert!(render_card(&good, false).is_empty());
    let shown = render_card(&good, true);
    assert!(shown.contains("Keytab found") && shown.contains("nfs/nas@HOME.LAN"));
    assert!(!shown.contains("Import keytab"), "{shown}");

    std::fs::write(&system, keytab_for("<b>", REALM)).unwrap();
    let wrong = render_card(&view(&config, &system), false);
    assert!(wrong.contains("on the host") && !wrong.contains("<b>"), "{wrong}");
}

#[tokio::test]
async fn the_routes_need_a_signed_in_page_of_our_own() {
    let (state, _tmp) = make_test_state_with_limited_fs_mountinfo();
    let session = state.auth.create_privileged_session("localhost");
    let cookie = format!("session={session}");
    let app = router(state);

    let form = "keytab=aGVsbG8%3D";
    let unsigned = send(&app, "POST", "/keytab", &[], form).await;
    assert!(unsigned.status.is_redirection(), "{}", unsigned.body);
    let headers = [("cookie", cookie.as_str()), ("sec-fetch-site", "cross-site")];
    let cross = send(&app, "POST", "/keytab", &headers, form).await;
    assert_eq!(cross.status, StatusCode::FORBIDDEN);

    let headers = [("cookie", cookie.as_str())];
    let refused = send(&app, "POST", "/keytab", &headers, form).await;
    assert!(refused.body.contains("not a keytab"), "{}", refused.body);
}

#[tokio::test]
async fn a_standalone_server_shows_no_card() {
    let (state, _tmp) = make_test_state_with_limited_fs_mountinfo();
    let session = state.auth.create_privileged_session("localhost");
    let cookie = format!("session={session}");
    state.config.write().unwrap().standalone = true;
    let app = router(state);

    let headers = [("cookie", cookie.as_str())];
    let card = send(&app, "GET", "/keytab?always=1", &headers, "").await;
    assert_eq!((card.status, card.body.as_str()), (StatusCode::OK, ""));
}
