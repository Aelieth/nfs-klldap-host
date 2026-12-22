//! Persistent config detection is tolerant.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(test)]
use crate::ConfigError;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Writes `bytes` to `path` atomically: a unique same-directory temp file is
/// created, written, flushed, fsync'd, then renamed over the target so
/// concurrent writers never clobber each other and crashes never truncate.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    write_and_rename(path, bytes, &options)
}

/// atomic_write for files holding secrets: the file is created with mode 0600.
pub fn atomic_write_secret(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    write_and_rename(path, bytes, &options)?;
    // Clean up any legacy fixed-name temp file left by an older crash.
    let mut legacy_name = path.file_name().unwrap_or_default().to_os_string();
    legacy_name.push(".klldap-tmp");
    let legacy = path.with_file_name(legacy_name);
    if legacy.is_file() {
        let _ = std::fs::remove_file(&legacy);
    }
    Ok(())
}

fn write_and_rename(
    path: &Path,
    bytes: &[u8],
    options: &std::fs::OpenOptions,
) -> io::Result<()> {
    // Retry on AlreadyExists so a stale temp file left by a prior crash
    // (when PID + counter repeat across container restarts) never fails a save.
    let (mut f, tmp) = {
        let mut attempts = 0u32;
        loop {
            let candidate = tmp_sibling(path);
            match options.open(&candidate) {
                Ok(file) => break (file, candidate),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempts < 64 => {
                    attempts += 1;
                }
                Err(e) => return Err(e),
            }
        }
    };
    let write_res: io::Result<()> = (|| {
        f.write_all(bytes)?;
        f.flush()?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// A unique temp path beside `path` on the same filesystem (keeps rename atomic).
fn tmp_sibling(path: &Path) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{}.{}.klldap-tmp", std::process::id(), seq));
    path.with_file_name(name)
}

/// True when config path is on a host bind mount, not container rootfs.
#[cfg(unix)]
pub fn is_persistent_config(path: &Path) -> bool {
    if !path.exists() {
        return false;
    }

    use std::os::unix::fs::MetadataExt;

    let config_meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(_) => return false,
    };
    let root_meta = match std::fs::metadata("/") {
        Ok(m) => m,
        Err(_) => return false,
    };

    config_meta.dev() != root_meta.dev()
}

#[cfg(not(unix))]
pub fn is_persistent_config(_path: &Path) -> bool {
    true
}

/// Loads [[shares]] host_path entries only and tolerates incomplete config.
#[cfg(test)]
pub fn load_host_paths_only(path: &Path) -> Result<Vec<PathBuf>, ConfigError> {
    if !path.exists() {
        return Ok(vec![]);
    }
    let contents = std::fs::read_to_string(path).map_err(ConfigError::Io)?;

    #[derive(serde::Deserialize)]
    struct SharesOnly {
        #[serde(default)]
        shares: Vec<RawShare>,
    }
    #[derive(serde::Deserialize)]
    struct RawShare {
        host_path: Option<PathBuf>,
    }

    let partial: SharesOnly = toml::from_str(&contents).map_err(|e| ConfigError::Parse {
        path: path.display().to_string(),
        msg: e.to_string(),
    })?;

    Ok(partial
        .shares
        .into_iter()
        .filter_map(|s| s.host_path)
        .filter(|p| !p.as_os_str().is_empty())
        .collect())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn secret_write_is_owner_only_and_uses_unique_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sssd.conf");
        std::fs::write(&path, "old").unwrap();
        let stale = path.with_file_name("sssd.conf.klldap-tmp");
        std::fs::write(&stale, "leftover").unwrap();
        std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o644)).unwrap();

        atomic_write_secret(&path, b"new").unwrap();

        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // Unique temp file was renamed away cleanly.
        assert_eq!(
            std::fs::read_dir(dir.path())
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().contains(&format!(".{}.", std::process::id())))
                .count(),
            0
        );
    }

    #[test]
    fn only_a_file_on_another_filesystem_than_the_root_is_persistent() {
        assert!(is_persistent_config(Path::new("/proc/version")));
        assert!(!is_persistent_config(Path::new("/")));
        assert!(!is_persistent_config(Path::new("/no/such/file")));
    }
}
