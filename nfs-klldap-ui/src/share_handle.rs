//! Open handles on files and directories inside a share.
//!
//! A path can come to mean something else between the moment it is selected
//! and the moment it is used. A handle cannot. Below the share's own folder
//! every step is opened by name without following links, and all further work
//! goes through the open handle.

use std::ffi::OsStr;
use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::ops::ControlFlow;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

use nix::fcntl::OFlag;

/// Shown to the admin in the Apply Log.
const LINK_REFUSED: &str =
    "this is a link, or lies behind one. Links inside a share are never followed";

#[derive(Debug)]
pub(crate) struct ShareHandle {
    file: File,
}

#[cfg(test)]
thread_local! {
    static LIVE_HANDLES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
impl Drop for ShareHandle {
    fn drop(&mut self) {
        LIVE_HANDLES.with(|c| c.set(c.get().saturating_sub(1)));
    }
}

impl ShareHandle {
    fn from_file(file: File) -> Self {
        #[cfg(test)]
        LIVE_HANDLES.with(|c| c.set(c.get() + 1));
        Self { file }
    }

    // O_PATH names the object without opening its contents: no read permission
    // is needed, and a pipe or device is never activated.
    fn open(path: &Path, extra: OFlag) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags((OFlag::O_PATH | extra).bits())
            .open(path)?;
        Ok(Self::from_file(file))
    }

    /// The share's own folder. Its path comes from the setup file, so links in
    /// it are the admin's choice and are followed.
    pub fn share_root(serve_path: &Path) -> io::Result<Self> {
        Self::open(serve_path, OFlag::empty())
    }

    /// Opens one name in this directory. A link comes back as the link itself.
    fn child_or_link(&self, name: &OsStr) -> io::Result<(Self, Metadata)> {
        let mut parts = Path::new(name).components();
        let (Some(Component::Normal(name)), None) = (parts.next(), parts.next()) else {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        };
        let child = Self::open(&self.path().join(name), OFlag::O_NOFOLLOW)?;
        let meta = child.metadata()?;
        Ok((child, meta))
    }

    /// Opens one direct non-symlink child in this directory without moving
    /// `self`. Links are rejected with `LINK_REFUSED`.
    pub fn open_child(&self, name: &OsStr) -> io::Result<Self> {
        let (child, meta) = self.child_or_link(name)?;
        if meta.file_type().is_symlink() {
            return Err(io::Error::other(LINK_REFUSED));
        }
        Ok(child)
    }

    /// Opens `rel` below this directory, one name at a time. Any link on the
    /// way, or at the end, is an error.
    pub fn descend(self, rel: &Path) -> io::Result<Self> {
        let mut here = self;
        for part in rel.components() {
            match part {
                Component::Normal(name) => {
                    let (next, meta) = here.child_or_link(name)?;
                    if meta.file_type().is_symlink() {
                        return Err(io::Error::other(LINK_REFUSED));
                    }
                    here = next;
                }
                Component::CurDir => {}
                _ => return Err(io::Error::from(io::ErrorKind::InvalidInput)),
            }
        }
        Ok(here)
    }

    pub fn metadata(&self) -> io::Result<Metadata> {
        self.file.metadata()
    }

    fn duplicate(&self) -> io::Result<Self> {
        Ok(Self::from_file(self.file.try_clone()?))
    }

    /// A path that always leads to this open object, for system calls and for
    /// tools such as setfacl. It names our own process rather than "self", so
    /// it means the same thing in a child process. Valid while the handle lives.
    pub fn path(&self) -> PathBuf {
        PathBuf::from(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            self.file.as_raw_fd()
        ))
    }
}

/// `base.join(rel)`, without the trailing slash an empty `rel` would add.
pub(crate) fn join_below(base: &Path, rel: &Path) -> PathBuf {
    if rel.as_os_str().is_empty() {
        base.to_path_buf()
    } else {
        base.join(rel)
    }
}

/// Puts the real names back into a tool's message, which can only name the
/// handle paths it was given.
pub(crate) fn name_handles(message: &str, handles: &[(ShareHandle, PathBuf)]) -> String {
    let mut message = message.to_string();
    for (handle, shown) in handles {
        // The colon keeps fd/1 from matching inside fd/12.
        message = message.replace(
            &format!("{}:", handle.path().display()),
            &format!("{}:", shown.display()),
        );
    }
    message
}

pub(crate) struct WalkEntry {
    pub handle: ShareHandle,
    /// The path to show and to log. Never use it to reach the object.
    pub shown: PathBuf,
    pub is_dir: bool,
    pub is_file: bool,
    pub depth: usize,
}

pub(crate) enum Walked {
    Entry(WalkEntry),
    /// A link: never followed, never changed.
    Link,
    Failed(PathBuf, io::Error),
}

/// Visits `start` and everything below it down to `max_depth`. A directory is
/// always visited before what it holds. The visitor stops the walk with Break.
///
/// Directories still to be read are remembered by name and opened again from
/// `start`, so the number of open handles does not grow with the depth.
pub(crate) fn walk(
    start: &ShareHandle,
    shown: &Path,
    max_depth: usize,
    visit: &mut dyn FnMut(Walked) -> ControlFlow<()>,
) {
    let first = start.metadata().and_then(|meta| {
        Ok(WalkEntry {
            handle: start.duplicate()?,
            shown: shown.to_path_buf(),
            is_dir: meta.is_dir(),
            is_file: meta.is_file(),
            depth: 0,
        })
    });
    let first = match first {
        Ok(entry) => entry,
        Err(e) => {
            let _ = visit(Walked::Failed(shown.to_path_buf(), e));
            return;
        }
    };
    let has_children = first.is_dir;
    if visit(Walked::Entry(first)).is_break() || !has_children || max_depth == 0 {
        return;
    }

    let mut pending: Vec<(PathBuf, usize)> = vec![(PathBuf::new(), 0)];
    while let Some((rel, depth)) = pending.pop() {
        let dir_shown = join_below(shown, &rel);
        let opened = start.duplicate().and_then(|h| h.descend(&rel));
        let (dir, listing) = match opened.and_then(|d| {
            let listing = std::fs::read_dir(d.path())?;
            Ok((d, listing))
        }) {
            Ok(pair) => pair,
            Err(e) => {
                if visit(Walked::Failed(dir_shown, e)).is_break() {
                    return;
                }
                continue;
            }
        };
        for item in listing {
            let step = match item {
                Ok(item) => {
                    let name = item.file_name();
                    let child_shown = dir_shown.join(&name);
                    match dir.child_or_link(&name) {
                        Ok((_, meta)) if meta.file_type().is_symlink() => Walked::Link,
                        Ok((handle, meta)) => {
                            if meta.is_dir() && depth + 1 < max_depth {
                                pending.push((rel.join(&name), depth + 1));
                            }
                            Walked::Entry(WalkEntry {
                                handle,
                                shown: child_shown,
                                is_dir: meta.is_dir(),
                                is_file: meta.is_file(),
                                depth: depth + 1,
                            })
                        }
                        Err(e) => Walked::Failed(child_shown, e),
                    }
                }
                Err(e) => Walked::Failed(dir_shown.clone(), e),
            };
            if visit(step).is_break() {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use tempfile::TempDir;

    fn tree() -> (TempDir, PathBuf, PathBuf) {
        let tmp = TempDir::new().unwrap();
        let share = tmp.path().join("share");
        let other = tmp.path().join("other");
        std::fs::create_dir_all(share.join("sub/deep")).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(share.join("sub/file"), b"f").unwrap();
        std::fs::write(other.join("file"), b"o").unwrap();
        (tmp, share, other)
    }

    fn collect(start: &ShareHandle, shown: &Path, max_depth: usize) -> (Vec<PathBuf>, usize, usize) {
        let (mut seen, mut links, mut failed) = (Vec::new(), 0, 0);
        walk(start, shown, max_depth, &mut |step| {
            match step {
                Walked::Entry(e) => seen.push(e.shown),
                Walked::Link => links += 1,
                Walked::Failed(..) => failed += 1,
            }
            ControlFlow::Continue(())
        });
        (seen, links, failed)
    }

    #[test]
    fn descend_reaches_files_and_refuses_links_anywhere() {
        let (_tmp, share, other) = tree();
        symlink(&other, share.join("dirlink")).unwrap();
        symlink(other.join("file"), share.join("sub/filelink")).unwrap();
        let open = |rel: &str| ShareHandle::share_root(&share).unwrap().descend(Path::new(rel));
        assert!(open("sub/file").unwrap().metadata().unwrap().is_file());
        assert!(open("").unwrap().metadata().unwrap().is_dir());
        for rel in ["dirlink", "dirlink/file", "sub/filelink"] {
            let e = open(rel).unwrap_err().to_string();
            assert!(e.contains("never followed"), "{rel}: {e}");
        }
        assert!(open("../other/file").is_err());
        assert!(open("missing").is_err());
    }

    #[test]
    fn a_handle_keeps_its_object_when_the_name_is_reused() {
        let (_tmp, share, other) = tree();
        let sub = ShareHandle::share_root(&share).unwrap().descend(Path::new("sub")).unwrap();
        std::fs::rename(share.join("sub"), share.join("moved")).unwrap();
        symlink(&other, share.join("sub")).unwrap();
        let file = sub.descend(Path::new("file")).unwrap();
        std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(0o600)).unwrap();
        let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(share.join("moved/file")), 0o600);
        assert_ne!(mode(other.join("file")), 0o600, "the new target stays as it was");
    }

    #[test]
    fn a_link_in_the_configured_share_path_is_followed() {
        let (tmp, share, _other) = tree();
        let by_link = tmp.path().join("by-link");
        symlink(&share, &by_link).unwrap();
        let root = ShareHandle::share_root(&by_link).unwrap();
        assert!(root.descend(Path::new("sub/file")).is_ok());
    }

    #[test]
    fn walk_respects_depth_and_counts_links_without_entering_them() {
        let (_tmp, share, other) = tree();
        symlink(&other, share.join("dirlink")).unwrap();
        let root = ShareHandle::share_root(&share).unwrap();
        let (seen, links, failed) = collect(&root, Path::new("/s"), usize::MAX);
        assert_eq!(seen.len(), 4, "{seen:?}");
        assert_eq!((links, failed), (1, 0));
        assert_eq!(seen[0], Path::new("/s"));
        let at = |p: &str| seen.iter().position(|s| s == Path::new(p)).expect("visited");
        assert!(at("/s/sub") < at("/s/sub/deep"), "a directory comes before its contents");
        assert_eq!(collect(&root, Path::new("/s"), 0).0.len(), 1);
        assert_eq!(collect(&root, Path::new("/s"), 1).0.len(), 2);
    }

    #[test]
    fn walk_of_a_deep_tree_keeps_few_handles_open() {
        let (_tmp, share, _other) = tree();
        let mut dir = share.join("sub/deep");
        for _ in 0..60 {
            dir.push("d");
        }
        std::fs::create_dir_all(&dir).unwrap();
        let root = ShareHandle::share_root(&share).unwrap();
        let mut peak_handles = 0usize;
        walk(&root, Path::new("/s"), usize::MAX, &mut |step| {
            if let Walked::Entry(_) = step {
                let live = LIVE_HANDLES.with(|c| c.get());
                peak_handles = peak_handles.max(live);
            }
            ControlFlow::Continue(())
        });
        drop(root);
        // The walker keeps only O(1) handles open at once regardless of depth.
        assert!(
            peak_handles <= 8,
            "deep tree walk kept too many live handles open: {peak_handles}"
        );
        assert_eq!(LIVE_HANDLES.with(|c| c.get()), 0, "all handles closed after walk");
    }

    #[test]
    fn tool_messages_get_the_real_names_back() {
        let (_tmp, share, _other) = tree();
        let h = ShareHandle::share_root(&share).unwrap();
        let raw = format!("setfacl: {}: Operation not supported", h.path().display());
        let shown = name_handles(&raw, &[(h, PathBuf::from("/export/media"))]);
        assert_eq!(shown, "setfacl: /export/media: Operation not supported");
    }
}
