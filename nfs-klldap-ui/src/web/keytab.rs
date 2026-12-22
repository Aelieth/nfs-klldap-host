//! The keytab card: which Kerberos key file this server has, and importing one.
//! Only principal names are ever shown or logged, never key material.

use std::path::Path;

use askama::Template;
use axum::extract::{Form, Query, State};
use axum::http::HeaderMap;
use axum::response::{Html, IntoResponse, Redirect, Response};
use nfs_klldap_config::{
    atomic_write_secret, resolve_keytab_path, resolve_nfs_host_identity, runtime_hostname,
    uploaded_keytab_path, use_uploaded_keytab, NfsKlldapConfig,
};
use nfs_klldap_identity::{derive_realm_from_uri, keytab_principals};
use serde::Deserialize;

use super::settings::{render_restarting_page, try_schedule_service_recycle};
use super::{require_auth, AppState, RecycleKind};

/// A keytab is a few hundred bytes; this is far more than any needs.
const MAX_BYTES: usize = 64 * 1024;

const FOLDER_TEXT: &str = "There is a folder where the keytab file should be. Docker makes one \
    when the keytab file named in the container settings does not exist on the host. Put the file \
    there, or remove that line from the container settings, and start the container again.";

const MOUNTED_TEXT: &str = "A keytab is mounted into the container. Replace it on the host.";

/// Where the server's keytab comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeytabPlace {
    /// Given to the container from the host, which always wins.
    Mounted,
    /// Imported here and kept beside the setup file.
    Uploaded,
    Missing,
    /// A folder sits where the file should be.
    Folder,
}

#[derive(Debug, Clone)]
pub(crate) struct KeytabView {
    pub place: KeytabPlace,
    /// Principals in the keytab, with realm.
    pub found: Vec<String>,
    /// nfs/<name> for this server, the preferred name first.
    pub expected: Vec<String>,
    /// What is wrong with it. None when it is good, or plainly missing.
    pub problem: Option<String>,
}

/// An upload that passed every check.
pub(crate) struct CheckedKeytab {
    pub bytes: Vec<u8>,
    pub principals: Vec<String>,
}

impl std::fmt::Debug for CheckedKeytab {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckedKeytab")
            .field("principals", &self.principals)
            .finish_non_exhaustive()
    }
}

/// Where an explicitly configured Kerberos realm came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RealmSource {
    Env,
    SetupFile,
}

impl RealmSource {
    fn subject(self) -> &'static str {
        match self {
            Self::Env => "The container setting NFS_KLLDAP_KERBEROS_REALM",
            Self::SetupFile => "The setup file",
        }
    }
}

/// The realm the admin has set, in the environment or the setup file, together
/// with which source set it.
pub(crate) fn explicit_realm_with_source(config_path: &Path) -> Option<(String, RealmSource)> {
    if let Some(r) = std::env::var("NFS_KLLDAP_KERBEROS_REALM")
        .ok()
        .map(|r| r.trim().to_string())
        .filter(|r| !real_realm(r).is_empty())
    {
        return Some((r, RealmSource::Env));
    }
    NfsKlldapConfig::load_unchecked(config_path)
        .ok()?
        .kerberos
        .realm
        .map(|r| r.trim().to_string())
        .filter(|r| !real_realm(r).is_empty())
        .map(|r| (r, RealmSource::SetupFile))
}

fn set_realm(config_path: &Path) -> Option<String> {
    explicit_realm_with_source(config_path).map(|(r, _)| r)
}

/// This server's host name, and the realm for building its full name: the
/// one set, or else the one KLLDAP's address gives.
pub(crate) fn server_names(config_path: &Path) -> (String, String) {
    let cfg = NfsKlldapConfig::load_unchecked(config_path).ok();
    let realm = set_realm(config_path)
        .or_else(|| derive_realm_from_uri(&cfg.as_ref()?.ldap_uri))
        .unwrap_or_default();
    (runtime_hostname(cfg.as_ref()), realm)
}

fn real_realm(realm: &str) -> &str {
    let realm = realm.trim();
    if realm.eq_ignore_ascii_case("YOUR.REALM") {
        ""
    } else {
        realm
    }
}

/// The names clients may use for this server, the full name first.
fn host_names(host: &str, realm: &str) -> Vec<String> {
    let mut names = resolve_nfs_host_identity(host, real_realm(realm)).variants();
    names.reverse();
    names
}

/// The principals in a keytab. Names with control characters are not names.
fn principals_in(bytes: &[u8]) -> Vec<(String, String)> {
    let mut found = keytab_principals(bytes);
    found.retain(|(name, realm)| !name.chars().chain(realm.chars()).any(char::is_control));
    found.sort();
    found.dedup();
    found
}

fn with_realms(entries: &[(String, String)]) -> Vec<String> {
    entries
        .iter()
        .map(|(name, realm)| format!("{name}@{realm}"))
        .collect()
}

/// The realms under which the keytab has nfs/<this server>, or why it has
/// none. Host names are compared without case. The keytab's realm is never a
/// reason to refuse: loading the setup takes the realm from the keytab.
fn realms_for_host<'a>(
    entries: &'a [(String, String)],
    host: &str,
    realm: &str,
) -> Result<Vec<&'a str>, String> {
    let nfs: Vec<(&str, &str)> = entries
        .iter()
        .filter_map(|(name, realm)| Some((name.strip_prefix("nfs/")?, realm.as_str())))
        .collect();
    let this_server = host_names(host, realm)
        .into_iter()
        .next()
        .unwrap_or_else(|| host.to_string());
    if nfs.is_empty() {
        return Err(format!(
            "This keytab has no nfs/ entry. This server needs nfs/{this_server}."
        ));
    }
    let ours: Vec<&str> = nfs
        .iter()
        .filter(|(entry_host, entry_realm)| {
            host_names(host, realm)
                .iter()
                .chain(host_names(host, entry_realm).iter())
                .any(|n| n.eq_ignore_ascii_case(entry_host))
        })
        .map(|(_, entry_realm)| *entry_realm)
        .collect();
    if ours.is_empty() {
        let mut others: Vec<String> = nfs.iter().map(|(h, _)| format!("nfs/{h}")).collect();
        others.dedup();
        return Err(format!(
            "This keytab is for {}. This server is {this_server}.",
            others.join(", ")
        ));
    }
    Ok(ours)
}

/// Standard base64, padded or not; line breaks and spaces are skipped.
fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut bits, mut held, mut padded) = (0u32, 0u32, false);
    for c in text.bytes().filter(|c| !c.is_ascii_whitespace()) {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                padded = true;
                continue;
            }
            _ => return None,
        };
        if padded {
            return None;
        }
        bits = (bits << 6) | u32::from(value);
        held += 6;
        if held >= 8 {
            held -= 8;
            out.push((bits >> held) as u8);
            bits &= (1 << held) - 1;
        }
    }
    // Six bits left over means a character is missing.
    (held < 6).then_some(out)
}

/// Checks an uploaded file for this server. Writes nothing. `realm` helps
/// build the expected host names; `explicit_realm`, when set by the admin in
/// `[kerberos] realm` or env, must match at least one `nfs/<this server>` entry
/// (case-insensitively).
#[cfg(test)]
pub(crate) fn check_upload(base64: &str, host: &str, realm: &str) -> Result<CheckedKeytab, String> {
    check_upload_for_realm(base64, host, realm, None)
}

pub(crate) fn check_upload_for_realm(
    base64: &str,
    host: &str,
    realm: &str,
    explicit_realm: Option<(&str, RealmSource)>,
) -> Result<CheckedKeytab, String> {
    const TOO_LARGE: &str = "That file is too large to be a keytab (more than 64 KiB).";
    if base64.trim().is_empty() {
        return Err("Choose the keytab file first.".into());
    }
    if base64.len() > MAX_BYTES * 2 {
        return Err(TOO_LARGE.into());
    }
    let bytes = decode_base64(base64).ok_or("The file did not arrive whole. Choose it again.")?;
    if bytes.len() > MAX_BYTES {
        return Err(TOO_LARGE.into());
    }
    let entries = principals_in(&bytes);
    if entries.is_empty() {
        return Err("That file is not a keytab.".into());
    }
    let ours = realms_for_host(&entries, host, realm)?;
    if let Some((set, source)) = explicit_realm
        .map(|(r, s)| (real_realm(r), s))
        .filter(|(r, _)| !r.is_empty())
    {
        if !ours.iter().any(|r| r.eq_ignore_ascii_case(set)) {
            return Err(format!(
                "{} names the realm {set}, but this keytab is for {}. \
                 Correct the realm, or get a keytab for {set}.",
                source.subject(),
                ours.first().copied().unwrap_or_default()
            ));
        }
    }
    let principals = with_realms(&entries);
    Ok(CheckedKeytab { bytes, principals })
}

fn place_of(config_path: &Path, system: &Path) -> KeytabPlace {
    let uploaded = uploaded_keytab_path(config_path);
    let mounted = system != uploaded
        && std::fs::symlink_metadata(system).is_ok()
        && !std::fs::read_link(system).is_ok_and(|to| to == uploaded);
    if system.is_dir() {
        KeytabPlace::Folder
    } else if mounted {
        KeytabPlace::Mounted
    } else if uploaded.is_file() {
        KeytabPlace::Uploaded
    } else {
        KeytabPlace::Missing
    }
}

/// What this server has now. Blocking.
pub(crate) fn look(config_path: &Path, host: &str, realm: &str) -> KeytabView {
    look_at(config_path, &resolve_keytab_path(), host, realm)
}

pub(super) fn look_at(config_path: &Path, system: &Path, host: &str, realm: &str) -> KeytabView {
    let place = place_of(config_path, system);
    let mut view = KeytabView {
        place,
        found: Vec::new(),
        expected: host_names(host, realm)
            .iter()
            .map(|n| format!("nfs/{n}"))
            .collect(),
        problem: None,
    };
    let file = match place {
        KeytabPlace::Mounted => system.to_path_buf(),
        KeytabPlace::Uploaded => uploaded_keytab_path(config_path),
        KeytabPlace::Missing => return view,
        KeytabPlace::Folder => {
            view.problem = Some(FOLDER_TEXT.to_string());
            return view;
        }
    };
    let bytes = match std::fs::read(&file) {
        Ok(bytes) => bytes,
        Err(e) => {
            view.problem = Some(format!("The keytab cannot be read: {e}"));
            return view;
        }
    };
    let entries = principals_in(&bytes);
    view.found = with_realms(&entries);
    view.problem = if entries.is_empty() {
        Some("The keytab file on this server is not a keytab.".to_string())
    } else {
        match realms_for_host(&entries, host, realm) {
            Err(why) => Some(why),
            // A realm set by hand wins over the keytab's, unless only the
            // spelling differs.
            Ok(ours) => explicit_realm_with_source(config_path)
                .filter(|(set, _)| !ours.iter().any(|r| r.eq_ignore_ascii_case(set)))
                .map(|(set, source)| {
                    format!(
                        "{} names the realm {set}, but this keytab is for {}. \
                         Correct the realm, or get a keytab for {set}.",
                        source.subject(),
                        ours.first().copied().unwrap_or_default()
                    )
                }),
        }
    };
    view
}

/// Saves a checked keytab beside the setup file and links it into place. The
/// setup file itself need not exist yet.
pub(crate) fn store(config_path: &Path, keytab: &CheckedKeytab) -> Result<(), String> {
    store_at(config_path, &resolve_keytab_path(), keytab)
}

/// Single backup copy of the previously uploaded keytab (0600, overwritten on
/// each replace; never created for a host-mounted keytab).
pub(crate) fn uploaded_keytab_backup_path(config_path: &Path) -> std::path::PathBuf {
    let mut name = uploaded_keytab_path(config_path)
        .file_name()
        .unwrap_or_default()
        .to_os_string();
    name.push(".bak");
    uploaded_keytab_path(config_path).with_file_name(name)
}

pub(super) fn store_at(
    config_path: &Path,
    system: &Path,
    keytab: &CheckedKeytab,
) -> Result<(), String> {
    match place_of(config_path, system) {
        KeytabPlace::Mounted => return Err(MOUNTED_TEXT.into()),
        KeytabPlace::Folder => return Err(FOLDER_TEXT.into()),
        KeytabPlace::Uploaded | KeytabPlace::Missing => {}
    }
    let uploaded = uploaded_keytab_path(config_path);
    let cannot_save = |e: std::io::Error| format!("The keytab could not be saved: {e}");
    if let Some(folder) = uploaded.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(folder).map_err(cannot_save)?;
    }
    // Keep one 0600 backup copy when replacing a previously uploaded keytab;
    // refuse to overwrite the active keytab if the backup cannot be written.
    if uploaded.is_file() {
        let prev = std::fs::read(&uploaded)
            .map_err(|e| format!("The existing keytab could not be backed up: {e}"))?;
        if prev != keytab.bytes {
            let bak = uploaded_keytab_backup_path(config_path);
            atomic_write_secret(&bak, &prev)
                .map_err(|e| format!("The existing keytab could not be backed up: {e}"))?;
        }
    }
    atomic_write_secret(&uploaded, &keytab.bytes).map_err(cannot_save)?;
    if system == uploaded {
        return Ok(());
    }
    match use_uploaded_keytab(config_path, system) {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!(
            "The keytab was saved, but {} holds another file.",
            system.display()
        )),
        Err(e) => Err(format!(
            "The keytab was saved, but could not be linked at {}: {e}",
            system.display()
        )),
    }
}

#[derive(Template)]
#[template(path = "keytab_card.html")]
struct KeytabCard {
    /// "Keytab found" line; None when the keytab will not do.
    good: Option<String>,
    problem: Option<String>,
    /// The name to enter in KLLDAP.
    principal: String,
    mounted: bool,
    can_import: bool,
}

/// The card's markup. Unless `always`, a good keytab needs no card.
pub(super) fn render_card(view: &KeytabView, always: bool) -> String {
    let missing = view.place == KeytabPlace::Missing;
    let good = (!missing && view.problem.is_none()).then(|| {
        let nfs: Vec<&str> = view
            .found
            .iter()
            .filter(|p| p.starts_with("nfs/"))
            .map(String::as_str)
            .collect();
        nfs.join(", ")
    });
    if good.is_some() && !always {
        return String::new();
    }
    KeytabCard {
        good,
        problem: view.problem.clone(),
        principal: view.expected.first().cloned().unwrap_or_default(),
        mounted: view.place == KeytabPlace::Mounted,
        can_import: matches!(view.place, KeytabPlace::Missing | KeytabPlace::Uploaded),
    }
    .render()
    .unwrap_or_default()
}

#[derive(Deserialize)]
pub(crate) struct CardQuery {
    #[serde(default)]
    always: Option<String>,
}

/// GET /keytab — the card, or nothing when there is nothing to say.
pub(crate) async fn keytab_card(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<CardQuery>,
) -> Result<Html<String>, Redirect> {
    require_auth(&state, &headers).await?;
    if !state.directory_in_use() {
        return Ok(Html(String::new()));
    }
    let path = state.config_path.clone();
    let view = tokio::task::spawn_blocking(move || {
        let (host, realm) = server_names(&path);
        look(&path, &host, &realm)
    })
    .await;
    Ok(Html(view.map_or_else(
        |_| String::new(),
        |v| render_card(&v, query.always.is_some()),
    )))
}

#[derive(Deserialize)]
pub(crate) struct ImportForm {
    #[serde(default)]
    keytab: String,
}

/// POST /keytab — check and store the file, then restart so that every service
/// reads it. Loading the setup again takes the realm's spelling from it.
pub(crate) async fn import_keytab(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<ImportForm>,
) -> Result<Response, Redirect> {
    let user = require_auth(&state, &headers).await?;
    let path = state.config_path.clone();
    let directory = state.directory_in_use();
    let stored = tokio::task::spawn_blocking(move || {
        if !directory {
            return Err("This server does not use Kerberos.".to_string());
        }
        let (host, realm) = server_names(&path);
        let explicit = explicit_realm_with_source(&path);
        let keytab = check_upload_for_realm(
            &form.keytab,
            &host,
            &realm,
            explicit.as_ref().map(|(r, s)| (r.as_str(), *s)),
        )?;
        store(&path, &keytab)?;
        Ok(keytab.principals)
    })
    .await
    .unwrap_or_else(|_| Err("Something went wrong. Nothing was changed.".into()));
    let principals = match stored {
        Ok(principals) => principals,
        Err(why) => {
            let mut page =
                super::settings::build_settings_template_async(&state, Some(user.0), Some(why))
                    .await;
            page.message_is_error = true;
            return Ok(Html(page.render().unwrap_or_default()).into_response());
        }
    };
    println!("Keytab imported by '{}': {}", user.0, principals.join(", "));
    let _ = try_schedule_service_recycle(
        &state,
        RecycleKind::FullRestart,
        &format!("keytab imported by '{}'", user.0),
    )
    .await;
    Ok(render_restarting_page().into_response())
}
