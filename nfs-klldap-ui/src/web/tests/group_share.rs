//! A share made from a group: names, folders, the setup file and the routes.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use super::first_run::send;
use super::*;
use crate::web::group_share::{
    create, host_parent, in_container_layer, mounted_from_guess, number_of, remove_new_folder,
    share_name,
};

struct Setup {
    _tmp: tempfile::TempDir,
    config: PathBuf,
    /// The container root.
    export: PathBuf,
    gid: u32,
}

fn setup(shares: &str) -> Setup {
    let tmp = tempfile::TempDir::new().unwrap();
    let export = tmp.path().join("export");
    std::fs::create_dir(&export).unwrap();
    let gid = std::fs::metadata(&export).unwrap().gid();
    let config = tmp.path().join("c");
    let shares = shares.replace("ROOT", export.to_str().unwrap());
    let text = format!(
        "# the admin's own note\nldap_uri = \"ldaps://klldap.test:6360\"\n[storage]\n\
         container_root = \"{}\"\n[sssd]\nldap_default_bind_dn = \"uid=admin\"\n\
         ldap_default_authtok = \"s\"\n{shares}",
        export.display()
    );
    std::fs::write(&config, text).unwrap();
    Setup {
        _tmp: tmp,
        config,
        export,
        gid,
    }
}

const ONE_SHARE: &str = "\n# films\n[[shares]]\nname = \"films\"  # keep\n\
                         host_path = \"/media/films\"\ncontainer_path = \"ROOT/films\"\n";

impl Setup {
    fn text(&self) -> String {
        std::fs::read_to_string(&self.config).unwrap()
    }

    fn make(&self, group: &str, host: &str) -> Result<crate::web::group_share::Made, String> {
        create(&self.config, "", self.gid, group, host)
    }
}

#[test]
fn a_group_name_becomes_one_plain_name() {
    assert_eq!(share_name("family").as_deref(), Some("family"));
    assert_eq!(share_name("  My  Family!  ").as_deref(), Some("My-Family"));
    assert_eq!(share_name("../etc/x").as_deref(), Some("etc-x"));
    assert_eq!(share_name("a\nb").as_deref(), Some("a-b"));
    for nothing in ["", "  ", ".", "..", "/", "-.-"] {
        assert_eq!(share_name(nothing), None, "{nothing:?}");
    }
}

#[test]
fn a_group_without_a_number_is_refused_with_its_reason() {
    assert_eq!(number_of("family", Some(3000), true), Ok(3000));
    for found in [None, Some(0), Some(-1)] {
        let why = number_of("family", found, true).unwrap_err();
        assert!(
            why.starts_with("This group has no group number (gidNumber)"),
            "{why}"
        );
    }
    assert!(number_of("family", None, false)
        .unwrap_err()
        .contains("did not answer"));
}

#[test]
fn a_new_folder_and_share_are_made_and_comments_survive() {
    let s = setup(ONE_SHARE);
    let before = s.text();
    let made = s.make("family", "").unwrap();
    assert_eq!((made.name.as_str(), made.folder_existed), ("family", false));

    let meta = std::fs::metadata(s.export.join("family")).unwrap();
    assert_eq!(meta.mode() & 0o7777, 0o2770);
    assert_eq!(meta.gid(), s.gid);

    let text = s.text();
    assert!(text.starts_with(&before), "{text}");
    let added = &text[before.len()..];
    let expected = format!(
        "\n[[shares]]\nname = \"family\"\nhost_path = \"/media/family\"\n\
         container_path = \"{}/family\"\nrw = true\nsquash = \"root_squash\"\n\
         collab_group = \"family\"\n",
        s.export.display()
    );
    assert_eq!(added, expected);
}

#[test]
fn the_first_share_asks_for_the_host_folder_and_keeps_closing_comments() {
    let s = setup("\n# [[shares]]\n# an example\n");
    assert!(s
        .make("family", "")
        .unwrap_err()
        .contains("Say which folder"));
    assert!(s.make("family", "media").unwrap_err().contains("full path"));
    assert!(s
        .make("family", "/media/../x")
        .unwrap_err()
        .contains("full path"));
    assert!(!s.export.join("family").exists());

    s.make("family", "/media/").unwrap();
    let text = s.text();
    assert!(text.contains("host_path = \"/media/family\""), "{text}");
    assert!(text.find("# an example").unwrap() < text.find("name = \"family\"").unwrap());
}

#[test]
fn a_share_of_that_name_or_folder_stops_everything() {
    let s = setup(ONE_SHARE);
    let before = s.text();
    assert!(s.make("films", "").unwrap_err().contains("already exists"));
    assert!(!s.export.join("films").exists());

    // Another name serving the same folder.
    let s2 = setup(
        "\n[[shares]]\nname = \"other\"\nhost_path = \"/m/family\"\n\
                    container_path = \"ROOT/family\"\n",
    );
    assert!(s2.make("family", "").is_err());
    assert!(!s2.export.join("family").exists());
    assert_eq!(s.text(), before);
}

#[test]
fn an_existing_folder_is_not_changed() {
    let s = setup(ONE_SHARE);
    let folder = s.export.join("family");
    std::fs::create_dir(&folder).unwrap();
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(s.make("family", "").unwrap().folder_existed);
    assert_eq!(std::fs::metadata(&folder).unwrap().mode() & 0o7777, 0o700);
    assert!(s.text().contains("name = \"family\""));
}

#[test]
fn a_link_or_a_file_in_the_way_is_refused() {
    let s = setup(ONE_SHARE);
    let before = s.text();
    let elsewhere = s._tmp.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    let mode = std::fs::metadata(&elsewhere).unwrap().mode();
    std::os::unix::fs::symlink(&elsewhere, s.export.join("family")).unwrap();
    assert!(s.make("family", "").unwrap_err().contains("never followed"));
    assert_eq!(std::fs::metadata(&elsewhere).unwrap().mode(), mode);
    assert!(s.export.join("family").is_symlink());

    std::fs::write(s.export.join("notes"), "x").unwrap();
    assert!(s.make("notes", "").unwrap_err().contains("not a folder"));
    assert_eq!(s.text(), before);
}

#[test]
fn a_failed_save_removes_only_a_new_empty_folder() {
    let tmp = tempfile::TempDir::new().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let export = tmp.path().join("export");
    std::fs::create_dir(&cfg_dir).unwrap();
    std::fs::create_dir(&export).unwrap();
    let gid = std::fs::metadata(&export).unwrap().gid();
    let config = cfg_dir.join("c");
    let shares = ONE_SHARE.replace("ROOT", export.to_str().unwrap());
    let text = format!(
        "# the admin's own note\nldap_uri = \"ldaps://klldap.test:6360\"\n[storage]\n\
         container_root = \"{}\"\n[sssd]\nldap_default_bind_dn = \"uid=admin\"\n\
         ldap_default_authtok = \"s\"\n{shares}",
        export.display()
    );
    std::fs::write(&config, &text).unwrap();
    let s = Setup {
        _tmp: tmp,
        config,
        export,
        gid,
    };
    let before = s.text();
    // Make the config directory read-only so reading succeeds but atomic temp
    // file creation fails (independent of temp file naming).
    std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    let first = s.make("family", "");
    std::fs::create_dir(s.export.join("kept")).unwrap();
    let second = s.make("kept", "");
    std::fs::set_permissions(&cfg_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    assert!(first.unwrap_err().contains("Could not save"));
    assert!(!s.export.join("family").exists());
    assert!(second.is_err());
    assert!(s.export.join("kept").exists(), "it was there before");
    assert_eq!(s.text(), before);

    let root = crate::share_handle::ShareHandle::share_root(&s.export).unwrap();
    std::fs::write(s.export.join("kept/file"), "x").unwrap();
    remove_new_folder(&root, "kept");
    assert!(s.export.join("kept/file").exists(), "a filled folder stays");
}

#[test]
fn host_folders_come_only_from_shares_that_agree() {
    let parent = |shares: &str| {
        let s = setup(shares);
        let cfg = nfs_klldap_config::NfsKlldapConfig::load(&s.config).unwrap();
        host_parent(&cfg, &s.export)
    };
    let share = |name: &str, host: &str, inside: &str| {
        format!("\n[[shares]]\nname = \"{name}\"\nhost_path = \"{host}\"\ncontainer_path = \"{inside}\"\n")
    };
    assert_eq!(parent(ONE_SHARE), Some(PathBuf::from("/media")));
    assert_eq!(parent(""), None);
    // Deeper than the root, or named differently inside.
    assert_eq!(parent(&share("a", "/media/x/a", "ROOT/x/a")), None);
    assert_eq!(parent(&share("a", "/mnt/disk1", "ROOT/a")), None);
    let two = share("a", "/media/a", "ROOT/a") + &share("b", "/srv/b", "ROOT/b");
    assert_eq!(parent(&two), None);
}

#[test]
fn the_mount_table_gives_a_guess_and_spots_the_container_layer() {
    let at = |from: &str, kind: &str, point: &str| {
        format!("36 35 0:59 {from} {point} rw - {kind} dev rw\n")
    };
    let export = Path::new("/export");
    let guess = |from| mounted_from_guess(&at(from, "ext4", "/export"), export);
    assert_eq!(guess("/media").as_deref(), Some("/media"));
    for useless in ["/", "/@home/x", "/my\\040files"] {
        assert_eq!(guess(useless), None, "{useless}");
    }
    let only_root = at("/", "overlay", "/");
    assert!(in_container_layer(&only_root, export));
    assert!(in_container_layer(&at("/", "fuse-overlayfs", "/"), export));
    assert!(in_container_layer(&at("/", "fuse.fuse-overlayfs", "/"), export));
    assert!(in_container_layer(&at("/", "tmpfs", "/"), export));
    assert!(in_container_layer(&at("/var/lib/docker/btrfs/subvolumes/abc", "btrfs", "/"), export));
    assert!(in_container_layer(&at("/var/lib/containers/storage/vfs/dir/abc", "ext4", "/"), export));
    assert!(!in_container_layer(
        &(only_root + &at("/", "ext4", "/export")),
        export
    ));
    assert!(!in_container_layer(&at("/", "ext4", "/"), export));
}

#[test]
fn nothing_is_made_in_the_container_layer() {
    let s = setup(ONE_SHARE);
    let overlay = "36 35 0:59 / / rw - overlay overlay rw\n";
    let why = create(&s.config, overlay, s.gid, "family", "").unwrap_err();
    assert!(why.contains("not mounted from the host"), "{why}");
    assert!(!s.export.join("family").exists());
}

#[tokio::test]
async fn the_routes_take_only_a_signed_in_admin_on_our_own_page() {
    let (state, _tmp) = make_test_state_with_limited_fs_mountinfo();
    let session = state.auth.create_privileged_session("localhost");
    let cookie = format!("session={session}");
    let config = state.config_path.clone();
    let before = std::fs::read_to_string(&config).unwrap();
    let app = router(state.clone());

    let foreign = [
        ("origin", "http://evil.test"),
        ("host", "nas.test:9630"),
        ("cookie", &cookie),
    ];
    let r = send(
        &app,
        "POST",
        "/settings/group-share",
        &foreign,
        "group=family",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = send(&app, "POST", "/settings/group-share", &[], "group=family").await;
    assert_ne!(r.status, StatusCode::OK);

    // The test directory has no service account, so it cannot answer.
    let own = [("cookie", cookie.as_str())];
    let r = send(&app, "POST", "/settings/group-share", &own, "group=family").await;
    assert!(r.body.contains("did not answer"), "{}", r.body);
    assert_eq!(std::fs::read_to_string(&config).unwrap(), before);

    let r = send(&app, "GET", "/settings", &own, "").await;
    assert!(r.body.contains("+ Share for a group"));
    state.config.write().unwrap().standalone = true;
    let r = send(&app, "POST", "/settings/group-share", &own, "group=family").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}
