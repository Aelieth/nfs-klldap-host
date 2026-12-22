mod conn;
#[cfg(any(test, feature = "test-support"))]
pub mod fake;
pub mod bind_check;
pub mod filter;
mod held;
pub mod posix;
pub mod resolver;
pub mod revision;
pub mod tls;
pub mod trust;

pub use filter::escape_ldap_filter;
pub use bind_check::{check_bind, check_bind_with_bases, BindProblem};
pub use tls::{ldap_conn_settings, ldap_conn_settings_trusting, ldap_tls_policy};
pub use trust::{
    certs_from_pem, holds_root, probe_server, probe_server_with_custom_ca, to_pem, CertRefusal,
    ServerTrust,
};
pub use posix::{
    effective_ldap_search_bases, resolve_posix_attribute_mapping, LdapSearchBasesInput,
    PosixAttributeMapping, PosixMappingInput,
};
pub use resolver::{
    machine_group_gids_for_principal,
    machine_supplemental_gids_from_snapshot, IdLdapResolver, IdMapSnapshot, IdentityCounts,
    LdapResolverInputs, PosixGroupEntry, PosixUserEntry,
};
pub use revision::{HeldRevision, ReloadReason, ReloadSchedule};
