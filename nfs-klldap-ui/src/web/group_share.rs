//! A new share made from a KLLDAP group: one folder and one [[shares]] entry,
//! both or neither.
//!
//! The entry is appended to the setup file as one new table, so everything
//! already in the file stays as it was written.

use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use nfs_klldap_config::NfsKlldapConfig;
use serde::{Deserialize, Serialize};

use super::auth::require_auth;
use super::settings::{
    notes_text, record_webui_sighup_sig, save_config_text, try_schedule_service_recycle,
};
use super::AppState;
use crate::share_handle::ShareHandle;

/// Group members may read and write, others get nothing. The setgid bit hands
/// the group on to everything made inside.
const FOLDER_MODE: u32 = 0o2770;

const NOT_CHANGED: &str = "The folder already exists. Its permissions were not changed.";

#[derive(Deserialize, Default)]
pub(crate) struct GroupShareForm {
    #[serde(default)]
    group: String,
    /// Sent only when the setup file cannot tell which host folder is mounted.
    #[serde(default)]
    host_folder: String,
}

/// What the form shows before the button is pressed.
#[derive(Serialize, Default)]
struct Preview {
    ok: bool,
    /// The one line that says what will happen, or why it cannot.
    line: String,
    /// True when the admin has to name the host folder.
    ask: bool,
    guess: String,
    container_root: String,
}

#[derive(Serialize)]
struct Answer {
    ok: bool,
    message: String,
    name: String,
}

/// The setup file as it is on disk now.
pub(crate) struct Ground {
    text: String,
    cfg: NfsKlldapConfig,
    root: PathBuf,
    /// The host folder behind the container root, when existing shares tell.
    pub(crate) host_parent: Option<PathBuf>,
}

/// A share that may be created, and the setup file text that holds it.
pub(crate) struct Entry {
    pub(crate) name: String,
    pub(crate) host_path: PathBuf,
    pub(crate) container_path: PathBuf,
    new_text: String,
}

/// A created share.
#[derive(Debug)]
pub(crate) struct Made {
    pub(crate) name: String,
    pub(crate) folder_existed: bool,
    pub(crate) notes: Vec<String>,
}

/// The share and folder name for a group. Letters, digits, '-', '_' and '.'
/// stay, everything else becomes '-', so the result is always one plain name.
pub(crate) fn share_name(group: &str) -> Option<String> {
    let mut name = String::new();
    for c in group.trim().chars() {
        if c.is_alphanumeric() || c == '_' || c == '.' {
            name.push(c);
        } else if !name.ends_with('-') {
            name.push('-');
        }
    }
    let name = name.trim_matches(|c| c == '-' || c == '.');
    (!name.is_empty()).then(|| name.to_string())
}

/// The group's number, or what to tell the admin. The directory lookup finds
/// only groups that have one, so a missing group and a missing number look alike.
pub(crate) fn number_of(
    group: &str,
    found: Option<i32>,
    directory_answers: bool,
) -> Result<u32, String> {
    match found
        .and_then(|gid| u32::try_from(gid).ok())
        .filter(|gid| *gid > 0)
    {
        Some(gid) => Ok(gid),
        None if !directory_answers => {
            Err("KLLDAP did not answer, so the group could not be checked.".to_string())
        }
        None => Err(format!(
            "This group has no group number (gidNumber) in KLLDAP. Give it one there \
             first. (If there is no group named \"{group}\", pick one from the list.)"
        )),
    }
}

/// Both parents of the shares that sit directly under the container root,
/// provided they agree and each folder has the same name on both sides.
pub(crate) fn host_parent(cfg: &NfsKlldapConfig, root: &Path) -> Option<PathBuf> {
    let mut found: Option<&Path> = None;
    for share in &cfg.shares {
        let inside = Path::new(&share.container_path);
        if inside.parent() != Some(root) || inside.file_name() != share.host_path.file_name() {
            continue;
        }
        let parent = share.host_path.parent()?;
        if found.is_some_and(|other| other != parent) {
            return None;
        }
        found = Some(parent);
    }
    found.map(Path::to_path_buf)
}

/// The fields of one mountinfo line: root in the filesystem, mount point, type.
fn mount_fields(line: &str) -> Option<(&str, &str, &str)> {
    let (left, right) = line.split_once(" - ")?;
    let mut left = left.split(' ').skip(3);
    Some((left.next()?, left.next()?, right.split(' ').next()?))
}

/// A first guess at the host folder mounted at `root`. The mount table names
/// the folder within its own filesystem, which is the host path only when that
/// filesystem is the host's root, so the admin is asked to check it.
pub(crate) fn mounted_from_guess(mountinfo: &str, root: &Path) -> Option<String> {
    let (from, _, _) = mountinfo
        .lines()
        .filter_map(mount_fields)
        .rfind(|(_, at, _)| Path::new(at) == root)?;
    // "/" says nothing, "/@..." is a btrfs subvolume, '\' an escaped character.
    let usable = from != "/" && !from.starts_with("/@") && !from.contains('\\');
    usable.then(|| from.to_string())
}

/// True when `dir` is part of the container's own filesystem, where anything
/// made is lost once the container is recreated.
pub(crate) fn in_container_layer(mountinfo: &str, dir: &Path) -> bool {
    let Some((from, at, kind)) = mountinfo
        .lines()
        .filter_map(mount_fields)
        .filter(|(_, at, _)| dir.starts_with(at))
        // The longest mount point covers the folder; of equals, the last one.
        .max_by_key(|(_, at, _)| at.len())
    else {
        return false;
    };
    if at != "/" {
        return false;
    }
    matches!(
        kind,
        "overlay"
            | "overlayfs"
            | "fuse-overlayfs"
            | "fuse.fuse-overlayfs"
            | "aufs"
            | "tmpfs"
            | "rootfs"
    ) || from.contains("/docker/")
        || from.contains("/containers/storage/")
        || from.contains("/containerd/")
}

pub(crate) fn ground(config_path: &Path) -> Result<Ground, String> {
    let problem = |e: &dyn std::fmt::Display| format!("The setup file has a problem: {e}");
    let text = std::fs::read_to_string(config_path).map_err(|e| problem(&e))?;
    let cfg = parse_checked(config_path, &text).map_err(|e| problem(&e))?;
    let trimmed = cfg.storage.container_root.trim().trim_end_matches('/');
    let root = PathBuf::from(if trimmed.is_empty() { "/" } else { trimmed });
    let host_parent = host_parent(&cfg, &root);
    Ok(Ground {
        text,
        cfg,
        root,
        host_parent,
    })
}

fn parse_checked(config_path: &Path, text: &str) -> Result<NfsKlldapConfig, String> {
    let label = config_path.display().to_string();
    let mut cfg = NfsKlldapConfig::parse_str(&label, text).map_err(|e| e.to_string())?;
    cfg.validate_and_derive().map_err(|e| e.to_string())?;
    Ok(cfg)
}

fn typed_host_folder(typed: &str, root: &Path) -> Result<PathBuf, String> {
    let typed = typed.trim();
    let path = Path::new(typed);
    if typed.is_empty() {
        return Err(format!(
            "Say which folder on the host is mounted at {}.",
            root.display()
        ));
    }
    if !path.is_absolute()
        || typed.chars().any(char::is_control)
        || path.components().any(|c| c == Component::ParentDir)
    {
        return Err("Write the host folder as a full path, for example /media.".to_string());
    }
    // Rebuilt from its parts, which drops doubled and trailing slashes.
    Ok(path.components().collect())
}

/// The setup file text with one more [[shares]] table at the end.
fn with_share(text: &str, name: &str, host: &str, container: &str, group: &str) -> Result<String, String> {
    let mut doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|e| format!("The setup file has a problem: {e}"))?;
    let mut table = toml_edit::Table::new();
    table["name"] = toml_edit::value(name);
    table["host_path"] = toml_edit::value(host);
    table["container_path"] = toml_edit::value(container);
    table["rw"] = toml_edit::value(true);
    table["squash"] = toml_edit::value("root_squash");
    // Lets the client kit set umask 002 for this group (item 7, Option A).
    table["collab_group"] = toml_edit::value(group);

    let mut before = "\n".to_string();
    let no_shares = match doc.get("shares") {
        None => true,
        Some(item) => item.as_array().is_some_and(|a| a.is_empty()),
    };
    if no_shares {
        doc.as_table_mut().remove("shares");
        // Comments at the end of the file stay above the first share.
        let tail = doc.trailing().as_str().unwrap_or("").to_string();
        if !tail.trim().is_empty() {
            doc.set_trailing("");
            before = format!("{}\n\n", tail.trim_end());
        }
    }
    table.decor_mut().set_prefix(before);
    doc.as_table_mut()
        .entry("shares")
        .or_insert(toml_edit::Item::ArrayOfTables(Default::default()))
        .as_array_of_tables_mut()
        .ok_or("Write the shares in the setup file as [[shares]] blocks first.")?
        .push(table);
    Ok(doc.to_string())
}

/// Everything that can be decided before anything is changed.
pub(crate) fn entry(
    config_path: &Path,
    ground: &Ground,
    group: &str,
    typed_host: &str,
) -> Result<Entry, String> {
    let name =
        share_name(group).ok_or("The group's name has no letter or digit to name a share with.")?;
    if ground.cfg.shares.iter().any(|share| share.name == name) {
        return Err(format!("A share named \"{name}\" already exists."));
    }
    let host_parent = match &ground.host_parent {
        Some(parent) => parent.clone(),
        None => typed_host_folder(typed_host, &ground.root)?,
    };
    let host_path = host_parent.join(&name);
    let container_path = ground.root.join(&name);
    let (Some(host), Some(container)) = (host_path.to_str(), container_path.to_str()) else {
        return Err("The folder's path is not readable text.".to_string());
    };
    let new_text = with_share(&ground.text, &name, host, container, group)?;
    // Catches another share that already serves this folder or mount path.
    parse_checked(config_path, &new_text)?;
    Ok(Entry {
        name,
        host_path,
        container_path,
        new_text,
    })
}

/// Removes the folder only while it is empty.
pub(crate) fn remove_new_folder(root: &ShareHandle, name: &str) {
    if let Err(e) = std::fs::remove_dir(root.path().join(name)) {
        eprintln!("WARN [group-share] the new folder {name} was left in place: {e}");
    }
}

/// Gives a folder made just now to the group, strips any inherited default
/// POSIX ACL so group-share semantics stay clean, and checks that it took.
fn hand_to_group(folder: &ShareHandle, gid: u32) -> Result<(), String> {
    let failed = |e: std::io::Error| format!("The folder's permissions could not be set: {e}");
    crate::privileged::strip_default_acl(&folder.path()).map_err(failed)?;
    // The group first: a change of owner or group clears setgid.
    chown(folder.path(), None, Some(gid)).map_err(failed)?;
    std::fs::set_permissions(folder.path(), std::fs::Permissions::from_mode(FOLDER_MODE))
        .map_err(failed)?;
    let meta = folder.metadata().map_err(failed)?;
    let owner = nix::unistd::geteuid().as_raw();
    if meta.uid() != owner || meta.gid() != gid || meta.mode() & 0o7777 != FOLDER_MODE {
        return Err(format!(
            "This filesystem did not keep the folder's owner and group: it shows owner {}, \
             group {} and mode {:o} instead of {owner}, {gid} and {FOLDER_MODE:o}. No share \
             was made.",
            meta.uid(),
            meta.gid(),
            meta.mode() & 0o7777
        ));
    }
    Ok(())
}

/// Makes the folder and the share, or neither. A folder that is already there
/// is left exactly as it is.
pub(crate) fn create(
    config_path: &Path,
    mountinfo: &str,
    gid: u32,
    group: &str,
    typed_host: &str,
) -> Result<Made, String> {
    let ground = ground(config_path)?;
    let entry = entry(config_path, &ground, group, typed_host)?;
    let shown = entry.container_path.display();
    let failed = |e: std::io::Error| format!("The folder {shown} could not be used: {e}");

    if in_container_layer(mountinfo, &ground.root) {
        return Err(format!(
            "{} is not mounted from the host, so a folder made there would be lost. Mount \
             a host folder there first.",
            ground.root.display()
        ));
    }
    let root = ShareHandle::share_root(&ground.root).map_err(failed)?;
    // Create new folders 0700 first so they are never momentarily world-readable
    // before stripping default ACLs and handing ownership + 2770 to the group.
    let mut builder = std::fs::DirBuilder::new();
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    let folder_existed = match builder.create(root.path().join(&entry.name)) {
        Ok(()) => false,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => true,
        Err(e) => return Err(failed(e)),
    };
    let saved = ShareHandle::share_root(&ground.root)
        .and_then(|h| h.descend(Path::new(&entry.name)))
        .map_err(failed)
        .and_then(|folder| -> Result<Vec<String>, String> {
            if !folder.metadata().map_err(failed)?.is_dir() {
                return Err(format!("{shown} exists and is not a folder."));
            }
            if !folder_existed {
                hand_to_group(&folder, gid)?;
            }
            save_config_text(config_path, &entry.new_text)
        });
    match saved {
        Ok(notes) => Ok(Made {
            name: entry.name,
            folder_existed,
            notes,
        }),
        Err(e) => {
            if !folder_existed {
                remove_new_folder(&root, &entry.name);
            }
            Err(e)
        }
    }
}

fn mountinfo(state: &AppState) -> String {
    let path = state
        .fs_probe_mountinfo_path
        .clone()
        .unwrap_or_else(|| PathBuf::from("/proc/self/mountinfo"));
    std::fs::read_to_string(path).unwrap_or_default()
}

/// The group's number as the directory has it.
async fn group_number(state: &AppState, group: &str) -> Result<u32, String> {
    let lldap = state.lldap.read().await.clone();
    let found = lldap.resolve_group(group).await.map(|(gid, _)| gid);
    let answers = found.is_some() || lldap.list_groups(None).await.is_some();
    number_of(group, found, answers)
}

/// The name clients mount from.
fn server_name(state: &AppState, cfg: &NfsKlldapConfig) -> String {
    cfg.server
        .hostname
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .unwrap_or(&state.keytab_hostname)
        .to_string()
}

/// Why this request is turned away, if it is.
async fn turned_away(state: &AppState, headers: &HeaderMap) -> Option<Response> {
    let (status, message) = if require_auth(state, headers).await.is_err() {
        (StatusCode::UNAUTHORIZED, "Please sign in again.")
    } else if !state.directory_in_use() {
        (StatusCode::NOT_FOUND, "This server runs without KLLDAP.")
    } else {
        return None;
    };
    let answer = Answer {
        ok: false,
        message: message.to_string(),
        name: String::new(),
    };
    Some((status, Json(answer)).into_response())
}

pub(crate) async fn preview(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(form): Query<GroupShareForm>,
) -> Response {
    if let Some(refusal) = turned_away(&state, &headers).await {
        return refusal;
    }
    let st = state.clone();
    let loaded = tokio::task::spawn_blocking(move || {
        let g = ground(&st.config_path)?;
        let ask = g.host_parent.is_none();
        let guess = if ask {
            mounted_from_guess(&mountinfo(&st), &g.root).unwrap_or_default()
        } else {
            String::new()
        };
        Ok::<_, String>((g, ask, guess))
    })
    .await
    .unwrap_or_else(|_| Err("Something went wrong checking the setup file.".into()));
    let (ground, ask, guess) = match loaded {
        Ok(v) => v,
        Err(line) => {
            return Json(Preview {
                line,
                ..Default::default()
            })
            .into_response()
        }
    };
    let mut answer = Preview {
        ask,
        guess,
        container_root: ground.root.display().to_string(),
        ..Default::default()
    };
    let group = form.group.trim();
    if !group.is_empty() {
        let typed = if form.host_folder.trim().is_empty() {
            answer.guess.clone()
        } else {
            form.host_folder.clone()
        };
        let planned = match group_number(&state, group).await {
            Ok(_) => {
                let config_path = state.config_path.clone();
                let group_owned = group.to_string();
                let st2 = state.clone();
                tokio::task::spawn_blocking(move || {
                    let e = entry(&config_path, &ground, &group_owned, &typed)?;
                    let exists = e.container_path.symlink_metadata().is_ok();
                    let srv = server_name(&st2, &ground.cfg);
                    Ok::<_, String>((e, exists, srv))
                })
                .await
                .unwrap_or_else(|_| Err("Something went wrong planning the share.".into()))
            }
            Err(e) => Err(e),
        };
        match planned {
            Ok((entry, exists, srv)) => {
                let host = entry.host_path.display();
                let mount = format!("{}:/{}", srv, entry.name);
                answer.ok = true;
                answer.line = if exists {
                    format!(
                        "The folder {host} already exists. Its permissions will not be \
                         changed. Mount it as {mount}."
                    )
                } else {
                    format!(
                        "Creates the folder {host}. Members of {group} can open it, add files \
                         and read them; no one else can. To change each other's files, their \
                         computers must use umask 002. Mount it as {mount}."
                    )
                };
            }
            Err(line) => answer.line = line,
        }
    }
    Json(answer).into_response()
}

pub(crate) async fn create_share(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<GroupShareForm>,
) -> Response {
    if let Some(refusal) = turned_away(&state, &headers).await {
        return refusal;
    }
    let group = form.group.trim().to_string();
    let host_folder = form.host_folder.clone();
    let st = state.clone();
    let outcome = tokio::spawn(async move {
        let _one_at_a_time = st.config_write_lock.clone().lock_owned().await;
        let made = match group_number(&st, &group).await {
            Ok(gid) => {
                let st2 = st.clone();
                let group_owned = group.clone();
                tokio::task::spawn_blocking(move || {
                    create(&st2.config_path, &mountinfo(&st2), gid, &group_owned, &host_folder)
                })
                .await
                .unwrap_or_else(|_| Err("Something went wrong creating the share.".into()))
            }
            Err(e) => Err(e),
        }?;
        let mut message = format!("Share {} created.", made.name);
        if made.folder_existed {
            message = format!("{message} {NOT_CHANGED}");
        }
        message.push_str(&notes_text(&made.notes));
        let reload_state = st.clone();
        let reload_res = tokio::task::spawn_blocking(move || reload_state.reload_config_and_fs())
            .await
            .unwrap_or_else(|_| Err("reload task failed".into()));
        if let Err(e) = reload_res {
            message = format!("{message} (in-memory reload failed: {e})");
        }
        let log = format!("Share '{}' created from a group", made.name);
        if try_schedule_service_recycle(&st, super::RecycleKind::SharesApply, &log).await {
            let cfg_path = st.config_path.clone();
            let _ = tokio::task::spawn_blocking(move || record_webui_sighup_sig(&cfg_path)).await;
        }
        Ok::<_, String>((made.name, message))
    })
    .await
    .unwrap_or_else(|_| Err("Something went wrong creating the share.".into()));

    let (name, message) = match outcome {
        Ok(v) => v,
        Err(message) => {
            return Json(Answer {
                ok: false,
                message,
                name: String::new(),
            })
            .into_response();
        }
    };
    Json(Answer {
        ok: true,
        message,
        name,
    })
    .into_response()
}
