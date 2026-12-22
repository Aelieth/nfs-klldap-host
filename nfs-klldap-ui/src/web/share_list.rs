//! The share list as clients and KLLDAP see it, built in one place.

use nfs_klldap_config::{MountinfoSnapshot, NfsKlldapConfig};

use super::acl_capability::AclCapabilityCache;

/// One share with its live ACL class.
pub(crate) struct ShareInfo {
    pub name: String,
    pub pseudo: String,
    pub security: String,
    pub rw: bool,
    pub acl: bool,
    pub acl_state: String,
    pub navahi: bool,
    /// KLLDAP group a group-share was made from; None otherwise.
    pub collab_group: Option<String>,
}

/// Returns every exported share in config order.
pub(crate) fn share_list(
    cfg: &NfsKlldapConfig,
    acl_caps: &AclCapabilityCache,
    snap: &MountinfoSnapshot,
) -> Vec<ShareInfo> {
    cfg.shares
        .iter()
        .filter(|s| cfg.share_is_exported(s))
        .map(|s| {
            let status = super::acl_status::share_acl_status(acl_caps, snap, cfg, s);
            ShareInfo {
                name: s.name.clone(),
                pseudo: nfs_klldap_config::derive_share_pseudo(s),
                security: s
                    .security
                    .clone()
                    .unwrap_or_else(|| cfg.effective_default_security().to_string()),
                rw: s.rw.unwrap_or(true),
                acl: status.effective_acl_capable,
                acl_state: status.state_label,
                navahi: nfs_klldap_config::share_navahi_effective(cfg, s),
                collab_group: s.collab_group.clone(),
            }
        })
        .collect()
}
