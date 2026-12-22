//! What the supervisor starts: everything but the directory services on a
//! server without KLLDAP, and only the WebUI when the services cannot start.

mod common;

use common::{complete_toml_with_hook, Supervised, TestDirs};
use std::fs;
use std::process::Command;
use std::time::Duration;

const STANDALONE_TOML: &str = r#"
standalone = true
[[shares]]
name = "data"
host_path = "/srv/nfs/data"
container_path = "/export/data"
"#;

/// Stubs for every service. SSSD and the id helper note each start.
fn supervise(dirs: &TestDirs) -> Command {
    let keytab = dirs.keytab();
    let marker = dirs.recycle_marker();
    dirs.stub_ganesha_trap_log();
    dirs.stub_webui_trap_log();
    for name in ["sssd", "nfs-klldap-idhelper"] {
        let log = dirs.tmp.path().join(format!("{name}.log"));
        let body = format!("#!/bin/sh\necho START >> {}\nexec sleep 3600\n", log.display());
        dirs.stub_script(name, &body);
    }
    dirs.stub_sleeper("nfs-klldap-conf-watcher");
    dirs.stub_exit0("healthcheck.sh");
    dirs.stub_sleeper("inotifywait");
    let mut cmd = dirs.base_cmd("supervise");
    dirs.service_bins_env(&mut cmd);
    dirs.nss_env(&mut cmd);
    cmd.env("NFS_KLLDAP_SUPERVISOR_TICK_MS", "100")
        .env("NFS_KLLDAP_STOP_GANESHA_TERM_SECS", "2")
        .env("NFS_KLLDAP_KEYTAB_PATH", keytab)
        .env("NFS_KLLDAP_WEBUI_LOG", dirs.out.join("webui.log"))
        .env("NFS_KLLDAP_RECYCLE_MARKER", marker);
    cmd
}

#[test]
fn a_server_without_klldap_starts_neither_sssd_nor_the_id_helper() {
    let dirs = TestDirs::new(STANDALONE_TOML);
    let sup = Supervised::spawn(&mut supervise(&dirs));
    // The directory services would come first, the WebUI last.
    sup.wait_for(Duration::from_secs(30), "bring-up did not complete", |log| {
        log.contains("Starting NFS-Ganesha...") && log.contains("Starting WebUI on")
    });
    std::thread::sleep(Duration::from_millis(500));
    let log = sup.stop_and_log();
    assert!(log.contains("No directory in use"), "{log}");
    for name in ["sssd", "nfs-klldap-idhelper"] {
        assert!(!dirs.tmp.path().join(format!("{name}.log")).exists(), "{name} was started; {log}");
    }
    let ganesha = fs::read_to_string(dirs.ganesha_stub_log()).unwrap_or_default();
    assert!(ganesha.contains("START"), "{ganesha:?}; {log}");
}

#[test]
fn a_failed_start_leaves_the_webui_open_and_says_why() {
    let dirs = TestDirs::new("");
    let hook = dirs.stub_script("hook.sh", "#!/bin/sh\nexit 3\n");
    fs::write(&dirs.conf, complete_toml_with_hook(&hook)).unwrap();
    let sup = Supervised::spawn(&mut supervise(&dirs));
    sup.wait_for(Duration::from_secs(30), "the failure was not reported", |log| {
        log.contains("The services could not start") && log.contains("Starting WebUI on")
    });
    // Still there a moment later, so the cause can be fixed in the browser.
    std::thread::sleep(Duration::from_millis(1500));
    let running = Command::new("kill").args(["-0", &sup.pid().to_string()]).status().unwrap();
    let log = sup.stop_and_log();
    assert!(running.success(), "the supervisor ended; {log}");
    let webui = fs::read_to_string(dirs.webui_stub_log()).unwrap_or_default();
    assert!(webui.contains("START") && !webui.contains("TERM"), "{webui:?}; {log}");
    assert!(!dirs.ganesha_stub_log().exists(), "no share is served; {log}");
}
