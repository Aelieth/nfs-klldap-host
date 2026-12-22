//! Pure directive builders for ACL/NOACL. Explicit branches.

use std::borrow::Cow;

use crate::{
    compute_read_access_policy_emit, EffectiveShareFlags, FsCapabilities, ReadAccessPolicyEmit,
};

pub fn sanitize_name(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// True when Ganesha 9.13 reads the value as one unquoted path or word.
/// The rules are PATHNAME, LONGPATH and TOKEN_CHARS in its conf_lex.l.
fn is_unquoted_value(v: &str) -> bool {
    let plain = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
    if let Some(rest) = v.strip_prefix('/') {
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        return v == "/" || rest.split('/').all(|seg| !seg.is_empty() && seg.chars().all(plain));
    }
    v.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && v.chars().all(plain)
}

/// Escapes text placed between double quotes in ganesha.conf.
pub(super) fn escape_double_quoted(v: &str) -> String {
    v.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Returns a ganesha.conf value unchanged when it reads correctly unquoted.
/// Other values are quoted, and single quotes take the text literally.
pub(super) fn ganesha_value(v: &str) -> Cow<'_, str> {
    if is_unquoted_value(v.trim()) {
        Cow::Borrowed(v)
    } else if !v.contains('\'') {
        Cow::Owned(format!("'{v}'"))
    } else {
        Cow::Owned(format!("\"{}\"", escape_double_quoted(v)))
    }
}

pub fn derive_export_id(name: &str, base: u16) -> u16 {
    let mut h: u32 = 0x811c9dc5;
    for b in name.as_bytes() {
        h = h.wrapping_mul(16777619) ^ (*b as u32);
    }
    // Fold the id into range with u32 math so a large base can't overflow u16.
    let floor = base as u32;
    let span = 55000u32.min((u16::MAX as u32).saturating_sub(floor).max(1));
    (floor + (h % span)) as u16
}

pub fn fragment_basename(index: usize, name: &str) -> String {
    // Ganesha %include takes ASCII file names only.
    let safe = sanitize_name(name).replace(|c: char| !c.is_ascii(), "-");
    format!("{:02}-{safe}.conf", index + 10)
}

pub fn export_fs_directives(
    _share: &crate::Share,
    caps: &FsCapabilities,
    eff: &EffectiveShareFlags,
) -> (String, String, String, String) {
    let manage_gids_line = if eff.manage_gids {
        "    Manage_Gids = true;\n".to_string()
    } else {
        "    Manage_Gids = false;\n".to_string()
    };

    let (disable_acl_line, auto_comment) = if !eff.enable_acl {
        let disable = "    Disable_ACL = true;\n".to_string();
        let opts = if caps.mount_options.is_empty() {
            String::new()
        } else {
            format!(" ({})", caps.mount_options.join(","))
        };
        let comment = if eff.auto_applied {
            format!(
                "# Auto-detected: {}{opts} — cannot store POSIX ACLs. The 9.13 VFS backend
# fetches ACLs on every attribute refresh, so exports on this filesystem are
# expected to fail attribute fetches regardless of Disable_ACL; stage onto an
# ACL-capable serve tree. See docs/ganesha-architecture.md#acl-and-filesystem-compatibility\n",
                caps.fstype, opts = opts
            )
        } else {
            String::new()
        };
        (disable, comment)
    } else {
        // Auto-enabled fragments name the proof for operators.
        let comment = if eff.auto_enabled {
            format!(
                "# Auto-enabled: enable_acl unset and the ACL write probe passed on {}.
# See docs/ganesha-architecture.md#acl-and-filesystem-compatibility\n",
                caps.fstype
            )
        } else {
            String::new()
        };
        // ACL exports declare Disable_ACL = false explicitly, never inherited.
        ("    Disable_ACL = false;\n".to_string(), comment)
    };

    // No per-export FSAL Umask on 9.13; use Inherit ACLs + setgid.
    let umask_line = String::new();
    (disable_acl_line, manage_gids_line, umask_line, auto_comment)
}

pub fn export_read_access_line(share: &crate::Share, eff: &EffectiveShareFlags) -> String {
    match compute_read_access_policy_emit(share, eff) {
        ReadAccessPolicyEmit::Omit => String::new(),
        ReadAccessPolicyEmit::Pre => "    Read_Access_Check_Policy = pre;\n".to_string(),
        ReadAccessPolicyEmit::Post => "    Read_Access_Check_Policy = post;\n".to_string(),
    }
}

pub fn export_pseudo_line(pseudo: &str) -> String {
    format!("    Pseudo = {};\n", ganesha_value(pseudo))
}

#[cfg(test)]
mod value_tests {
    use super::ganesha_value;

    #[test]
    fn unquoted_values_are_left_as_written() {
        for v in ["/", "/a", "/a/", "/export/tank-1/a.b_c", "EXAMPLE.ORG", "example.org"] {
            assert_eq!(ganesha_value(v), v);
        }
    }

    #[test]
    fn other_values_are_quoted() {
        for v in ["/a b", "/a;b", "/a#b", "/a{b}", "/a,b", "/a//b", "/a*", "/caf\u{e9}", "3M.COM"] {
            assert_eq!(ganesha_value(v), format!("'{v}'"));
        }
        assert_eq!(ganesha_value(r#"/a'b"c\d"#), r#""/a'b\"c\\d""#);
    }
}
