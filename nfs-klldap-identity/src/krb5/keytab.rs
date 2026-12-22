//! Unified keytab inspection via klist output parsing.

use std::path::Path;
use std::process::Command;

use super::hostname::{format_nfs_principal_list, nfs_keytab_host_matches};

const DEFAULT_KEYTAB_PATH: &str = "/etc/krb5.keytab";

/// Parses nfs/* service principals from klist stdout.
/// Handles `klist -k` column 2 and `klist -k -t` trailing principal output.
pub fn parse_klist_nfs_principals(stdout: &str) -> Vec<String> {
    let mut found = Vec::new();

    for line in stdout.lines() {
        if !line.contains("nfs/") {
            continue;
        }
        for token in line.split_whitespace() {
            if token.starts_with("nfs/") && token.contains('@') {
                found.push(token.to_string());
            }
        }
    }

    found.sort();
    found.dedup();
    found
}

/// Realms of the nfs/ entries in a keytab, spelled as in the file; of all
/// entries when none is for nfs/. Empty when the file cannot be read.
pub fn read_keytab_realms(keytab_path: &Path) -> Vec<String> {
    let entries = std::fs::read(keytab_path)
        .map(|bytes| keytab_principals(&bytes))
        .unwrap_or_default();
    let realms_of = |only_nfs: bool| {
        let mut realms: Vec<String> = entries
            .iter()
            .filter(|(name, _)| !only_nfs || name.split('/').next() == Some("nfs"))
            .map(|(_, realm)| realm.clone())
            .collect();
        realms.sort();
        realms.dedup();
        realms
    };
    let nfs = realms_of(true);
    if nfs.is_empty() {
        realms_of(false)
    } else {
        nfs
    }
}

/// (principal without realm, realm) of every entry in a version 5.2 keytab,
/// never the keys. Validates the full MIT v5.2 entry layout (principal +
/// name_type + timestamp + vno8 + keytype + keylen + key bytes) and rejects
/// empty realms or components. Stops at the first entry that does not fit.
pub fn keytab_principals(bytes: &[u8]) -> Vec<(String, String)> {
    fn text(entry: &[u8], at: &mut usize) -> Option<String> {
        let len = u16::from_be_bytes(entry.get(*at..*at + 2)?.try_into().ok()?) as usize;
        if len == 0 {
            return None;
        }
        let value = entry.get(*at + 2..*at + 2 + len)?;
        *at += 2 + len;
        String::from_utf8(value.to_vec()).ok()
    }
    fn principal(entry: &[u8]) -> Option<(String, String)> {
        // MIT v5.2 entry: component count (2), realm, components,
        // name_type (4), timestamp (4), vno8 (1), keytype (2), keylen (2),
        // key[keylen], plus optional 32-bit vno / flags tail.
        let count = u16::from_be_bytes(entry.get(..2)?.try_into().ok()?);
        if count == 0 {
            return None;
        }
        let mut at = 2;
        let realm = text(entry, &mut at)?;
        let parts = (0..count)
            .map(|_| text(entry, &mut at))
            .collect::<Option<Vec<_>>>()?;
        // Validate name_type(4) + timestamp(4) + vno8(1) + keytype(2) + keylen(2).
        let keylen_off = at.checked_add(11)?;
        let keylen = u16::from_be_bytes(entry.get(keylen_off..keylen_off + 2)?.try_into().ok()?)
            as usize;
        let key_end = keylen_off.checked_add(2)?.checked_add(keylen)?;
        if keylen == 0 || key_end > entry.len() {
            return None;
        }
        Some((parts.join("/"), realm))
    }
    let mut found = Vec::new();
    let Some(mut rest) = bytes.strip_prefix(&[5, 2]) else {
        return found;
    };
    while let Some((size, after)) = rest.split_first_chunk::<4>() {
        let size = i32::from_be_bytes(*size);
        // A negative size marks a deleted entry of that length.
        let Some(entry) = after.get(..size.unsigned_abs() as usize) else {
            break;
        };
        rest = &after[entry.len()..];
        if size > 0 {
            match principal(entry) {
                Some(p) => found.push(p),
                None => break,
            }
        }
        if size == 0 {
            break;
        }
    }
    found
}

/// Extract host portion from nfs/<host>@REALM principals.
pub fn parse_klist_nfs_hosts(stdout: &str) -> Vec<String> {
    let mut hosts: Vec<String> = parse_klist_nfs_principals(stdout)
        .into_iter()
        .filter_map(|p| {
            p.strip_prefix("nfs/")?
                .split_once('@')
                .map(|(host, _)| host.to_string())
        })
        .collect();

    hosts.sort();
    hosts.dedup();
    hosts
}

/// Run klist against a keytab and return nfs/* principals.
pub fn read_keytab_nfs_principals(
    keytab_path: &Path,
    include_timestamps: bool,
) -> Result<Vec<String>, String> {
    if !keytab_path.exists() {
        return Err(format!("keytab not found at {}", keytab_path.display()));
    }

    let mut args = vec!["-k"];
    if include_timestamps {
        args.push("-t");
    }
    let path_str = keytab_path.to_string_lossy();
    args.push(&path_str);

    // Bound klist so a wedged invocation can't hang the caller (belt-and-braces:
    // it only reads a local keytab, no KDC contact).
    let mut cmd = if std::path::Path::new("/usr/bin/timeout").exists() {
        let mut c = Command::new("/usr/bin/timeout");
        c.arg("8").arg("klist");
        c
    } else {
        Command::new("klist")
    };
    let output = cmd
        .args(&args)
        .output()
        .map_err(|e| format!("klist not available: {}", e))?;

    if !output.status.success() {
        return Ok(vec![]);
    }

    let text = String::from_utf8_lossy(&output.stdout);
    Ok(parse_klist_nfs_principals(&text))
}

/// Pure-Rust read of `nfs/*@REALM` principals from a keytab file.
fn read_keytab_nfs_principals_direct(keytab_path: &Path) -> Result<Vec<String>, String> {
    let bytes = std::fs::read(keytab_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!("keytab not found at {}", keytab_path.display())
        } else {
            format!("unable to read {}: {e}", keytab_path.display())
        }
    })?;
    let mut found: Vec<String> = keytab_principals(&bytes)
        .into_iter()
        .filter(|(name, realm)| {
            name.starts_with("nfs/")
                && !name.chars().chain(realm.chars()).any(char::is_control)
        })
        .map(|(name, realm)| format!("{name}@{realm}"))
        .collect();
    found.sort();
    found.dedup();
    Ok(found)
}

/// Rich keytab status for operator UIs and diagnostics.
#[derive(Debug, Clone, Default)]
pub struct KeytabInfo {
    pub keytab_path: String,
    pub expected_host: String,
    pub expected_realm: String,
    pub found_nfs_principals: Vec<String>,
    pub alert: Option<String>,
}

/// Build keytab info and optional user-visible alert. Reads the keytab directly
/// in pure Rust (honoring `NFS_KLLDAP_KEYTAB_PATH`, defaulting to `/etc/krb5.keytab`).
pub fn get_keytab_info(expected_host: &str, expected_realm: &str) -> KeytabInfo {
    let expected_list = format_nfs_principal_list(expected_host, expected_realm);
    let path = std::env::var("NFS_KLLDAP_KEYTAB_PATH")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_KEYTAB_PATH.to_string());

    let (found, alert) = match read_keytab_nfs_principals_direct(Path::new(&path)) {
        Ok(principals) => {
            let matching: Vec<&String> = principals
                .iter()
                .filter(|p| principal_matches_host(p, expected_host, expected_realm))
                .collect();

            let alert = if !matching.is_empty() {
                None
            } else {
                let found_str = if principals.is_empty() {
                    "none found".to_string()
                } else {
                    principals.join(", ")
                };
                Some(format!(
                    "Keytab: no match for {}. Found: {}.",
                    expected_list, found_str
                ))
            };
            (principals, alert)
        }
        Err(err) => (
            vec![],
            Some(format!(
                "Keytab: expected {} (unable to read keytab: {}).",
                expected_list, err
            )),
        ),
    };

    KeytabInfo {
        keytab_path: path,
        expected_host: expected_host.to_string(),
        expected_realm: expected_realm.to_string(),
        found_nfs_principals: found,
        alert,
    }
}

fn principal_matches_host(principal: &str, expected_host: &str, expected_realm: &str) -> bool {
    let Some(rest) = principal.strip_prefix("nfs/") else {
        return false;
    };
    let Some((host_part, realm_part)) = rest.split_once('@') else {
        return false;
    };
    if !realm_part.eq_ignore_ascii_case(expected_realm) {
        return false;
    }
    nfs_keytab_host_matches(host_part, expected_host)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn realms(entries: &[Vec<u8>]) -> Vec<String> {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), [vec![5, 2], entries.concat()].concat()).unwrap();
        read_keytab_realms(file.path())
    }

    #[test]
    fn realm_is_read_from_the_nfs_entries_as_spelled() {
        assert_eq!(
            realms(&[
                entry("OTHER.TEST", &["host", "nas"]),
                entry("home.Lan", &["nfs", "nas.home.lan"]),
                entry("home.Lan", &["nfs", "nas"]),
            ]),
            ["home.Lan"]
        );
        assert_eq!(realms(&[entry("ONLY.HOST", &["host", "nas"])]), ["ONLY.HOST"]);
    }

    #[test]
    fn deleted_and_cut_off_entries_do_no_harm() {
        let mut deleted = entry("GONE.TEST", &["nfs", "nas"]);
        let size = i32::from_be_bytes(deleted[..4].try_into().unwrap());
        deleted[..4].copy_from_slice(&(-size).to_be_bytes());
        let kept = entry("KEPT.TEST", &["nfs", "nas"]);
        let mut cut = entry("CUT.TEST", &["nfs", "nas"]);
        cut.truncate(12);
        assert_eq!(realms(&[deleted, kept, cut]), ["KEPT.TEST"]);
        assert!(realms(&[vec![0x7f, 0xff, 0xff, 0xff, 1]]).is_empty());
        assert!(read_keytab_realms(Path::new("/nonexistent/keytab")).is_empty());
    }

    const KLIST_K: &str = r#"Keytab name: FILE:/etc/krb5.keytab
KVNO Principal
---- ----------
   2 nfs/aurora@TEST.COM
   1 nfs/aurora.test.com@TEST.COM
"#;

    const KLIST_KT: &str = r#"Keytab name: FILE:/etc/krb5.keytab
KVNO Timestamp           Principal
---- ------------------- ----------
   2 01/01/70 00:00:00   nfs/aurora@TEST.COM
   1 01/01/70 00:00:00   host/aurora@TEST.COM
"#;

    #[test]
    fn parse_klist_k_format() {
        let princs = parse_klist_nfs_principals(KLIST_K);
        assert_eq!(princs.len(), 2);
        assert!(princs.iter().any(|p| p == "nfs/aurora@TEST.COM"));
    }

    #[test]
    fn parse_klist_kt_format_uses_last_nfs_token() {
        let princs = parse_klist_nfs_principals(KLIST_KT);
        assert_eq!(princs, vec!["nfs/aurora@TEST.COM"]);
    }

    #[test]
    fn parse_hosts_extracts_host_portion() {
        let hosts = parse_klist_nfs_hosts(KLIST_K);
        assert!(hosts.iter().any(|i| i == "aurora"));
        assert!(hosts.iter().any(|i| i == "aurora.test.com"));
    }

    #[test]
    fn principal_matches_host_checks_realm() {
        assert!(principal_matches_host(
            "nfs/aurora@TEST.COM",
            "aurora.test.com",
            "TEST.COM"
        ));
        assert!(!principal_matches_host(
            "nfs/aurora@OTHER.COM",
            "aurora",
            "TEST.COM"
        ));
    }

    #[test]
    fn keytab_principals_rejects_missing_key_tail_and_empty_components() {
        // Principal header only, missing name_type/timestamp/vno/key bytes.
        let mut hdr = (2u16).to_be_bytes().to_vec();
        for part in ["TEST.COM", "nfs", "nas"] {
            hdr.extend((part.len() as u16).to_be_bytes());
            hdr.extend(part.as_bytes());
        }
        let mut bad = vec![5, 2];
        bad.extend((hdr.len() as i32).to_be_bytes());
        bad.extend(&hdr);
        assert!(keytab_principals(&bad).is_empty(), "header without key block must be rejected");

        // Empty component or empty realm must be rejected.
        let empty_realm = [vec![5, 2], entry("", &["nfs", "nas"])].concat();
        assert!(keytab_principals(&empty_realm).is_empty());
        let empty_comp = [vec![5, 2], entry("TEST.COM", &["nfs", ""])].concat();
        assert!(keytab_principals(&empty_comp).is_empty());
    }
}
