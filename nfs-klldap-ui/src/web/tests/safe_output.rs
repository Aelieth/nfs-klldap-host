//! Text from forms, the config and the directory stays text in our pages, and
//! files that hold the bind password are private.

use super::first_run::send;
use super::*;
use crate::web::settings::{save_config_text, transcript_html};

const MARKUP: &str = "%3Cimg+src%3Dx%3E";

#[test]
fn a_transcript_keeps_only_its_headings_as_markup() {
    assert_eq!(
        transcript_html("<strong>Status</strong>\n<img src=x> &lt;strong&gt;"),
        "<strong>Status</strong>\n&lt;img src=x&gt; &amp;lt;strong&amp;gt;"
    );
}

#[tokio::test]
async fn test_answers_and_status_boxes_escape_what_was_typed() {
    let (state, _tmp) = make_test_state_with_limited_fs_mountinfo();
    let session = state.auth.create_privileged_session("localhost");
    let cookie = format!("session={session}");
    let headers = [("cookie", cookie.as_str())];
    let config_path = state.config_path.clone();
    let app = router(state);

    // An address that fails validation, so nothing is contacted.
    let form = format!("ldap_uri={MARKUP}");
    let r = send(&app, "POST", "/settings/test-ldap", &headers, &form).await;
    let answer: serde_json::Value = serde_json::from_str(&r.body).unwrap();
    let log = answer["log"].as_str().unwrap();
    assert!(log.contains("<strong>Status</strong>") && !log.contains("<img"), "{log}");

    let form = format!("raw_content={MARKUP}");
    let r = send(&app, "POST", "/settings/save-raw", &headers, &form).await;
    assert!(r.body.contains("not saving") && !r.body.contains("<img"), "{}", r.body);

    let text = std::fs::read_to_string(&config_path).unwrap();
    let mut doc: toml_edit::DocumentMut = text.parse().unwrap();
    doc["sssd"]["ldap_default_bind_dn"] = toml_edit::value("uid=<img src=x>");
    std::fs::write(&config_path, doc.to_string()).unwrap();
    let r = send(&app, "GET", "/settings/lldap-status", &headers, "").await;
    assert!(r.body.contains("uid=&lt;img src=x&gt;"), "{}", r.body);
    assert!(!r.body.contains("<img"), "{}", r.body);
}

#[test]
fn a_saved_config_is_private_and_leaves_no_copy() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("nfs-klldap.conf");
    std::fs::write(&path, "old").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    // A leftover from a crash must not lend its mode to the new file.
    std::fs::write(tmp.path().join("nfs-klldap.conf.klldap-tmp"), "left over").unwrap();

    save_config_text(&path, "standalone = true\n").unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "standalone = true\n");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
}
