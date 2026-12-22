//! Ensure WebUI TLS: env override (NFS_KLLDAP_WEBUI_TLS_*) or rcgen.
//! Self-signed. Self-signed certs use SANs for host and localhost.

use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};

use rcgen::{CertificateParams, DistinguishedName, DnType};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls_pemfile::Item;
use thiserror::Error;

pub(crate) const DEFAULT_CERT_PATH: &str = "/var/lib/nfs-klldap/webui-certs/webui.crt";
pub(crate) const DEFAULT_KEY_PATH: &str = "/var/lib/nfs-klldap/webui-certs/webui.key";
const MAX_SANS: usize = 10;

/// Errors that can occur while ensuring or loading WebUI TLS material.
#[derive(Debug, Error)]
pub enum CertError {
    #[error("failed to generate self-signed certificate: {0}")]
    Generation(#[from] rcgen::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("WebUI TLS is disabled (NFS_KLLDAP_WEBUI_TLS=off)")]
    TlsDisabled,

    #[error("custom WebUI TLS material at {cert} / {key} is missing or invalid; refusing to overwrite operator files")]
    InvalidExternal { cert: PathBuf, key: PathBuf },
}

/// Paths to the certificate and private key files.
#[derive(Debug, Clone)]
pub struct TlsPaths {
    pub cert: PathBuf,
    pub key: PathBuf,
}

/// Ensures WebUI TLS certs from env paths or generates self-signed ones.
/// `realm` qualifies a short hostname into an FQDN for SANs (empty = no synthesis).
pub fn ensure_webui_tls_certs(
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
    hostname: &str,
    realm: &str,
) -> Result<TlsPaths, CertError> {
    if nfs_klldap_config::webui_tls_disabled() {
        return Err(CertError::TlsDisabled);
    }

    let cert_path = cert_path.as_ref().to_path_buf();
    let key_path = key_path.as_ref().to_path_buf();
    let external_env = external_tls_env_set();
    let managed_self_signed = is_managed_self_signed_path(&cert_path, &key_path);

    // Operator-provided material via NFS_KLLDAP_WEBUI_TLS_* env or custom [webui] paths
    // must never be silently overwritten with self-signed certificates.
    if !managed_self_signed {
        let (cert, key) = if external_env {
            (
                PathBuf::from(std::env::var("NFS_KLLDAP_WEBUI_TLS_CERT").unwrap_or_default()),
                PathBuf::from(std::env::var("NFS_KLLDAP_WEBUI_TLS_KEY").unwrap_or_default()),
            )
        } else {
            (cert_path, key_path)
        };
        if cert.exists()
            && key.exists()
            && existing_material_usable(&cert, &key, hostname, realm, false)
        {
            return Ok(TlsPaths { cert, key });
        }
        return Err(CertError::InvalidExternal { cert, key });
    }

    if cert_path.exists()
        && key_path.exists()
        && existing_material_usable(&cert_path, &key_path, hostname, realm, true)
    {
        return Ok(TlsPaths {
            cert: cert_path,
            key: key_path,
        });
    }

    write_self_signed_material(&cert_path, &key_path, hostname, realm)
}

/// Ensures the managed self-signed certificate pair at the default path
/// (ignoring any external env override), used as a safe fallback when custom
/// operator cert/key files fail to load so the WebUI stays reachable without
/// ever touching operator files.
pub fn ensure_managed_self_signed_certs(
    hostname: &str,
    realm: &str,
) -> Result<TlsPaths, CertError> {
    let cert_path = PathBuf::from(DEFAULT_CERT_PATH);
    let key_path = PathBuf::from(DEFAULT_KEY_PATH);
    if cert_path.exists()
        && key_path.exists()
        && existing_material_usable(&cert_path, &key_path, hostname, realm, true)
    {
        return Ok(TlsPaths {
            cert: cert_path,
            key: key_path,
        });
    }
    write_self_signed_material(&cert_path, &key_path, hostname, realm)
}

/// Deletes existing material and writes a fresh self-signed cert/key pair.
pub fn regenerate_webui_tls_certs(
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
    hostname: &str,
    realm: &str,
) -> Result<TlsPaths, CertError> {
    let cert_path = cert_path.as_ref();
    let key_path = key_path.as_ref();
    let _ = std::fs::remove_file(cert_path);
    let _ = std::fs::remove_file(key_path);
    let _ = std::fs::remove_file(san_metadata_path(cert_path));
    let _ = std::fs::remove_file(hostname_metadata_path(cert_path));
    write_self_signed_material(cert_path, key_path, hostname, realm)
}

fn write_self_signed_material(
    cert_path: &Path,
    key_path: &Path,
    hostname: &str,
    realm: &str,
) -> Result<TlsPaths, CertError> {
    let id = nfs_klldap_config::resolve_nfs_host_identity(hostname, realm);
    let cn = id.preferred();
    let sans = cert_sans_for_host(hostname, realm);
    let (cert_pem, key_pem) = generate_self_signed(cn, &sans)?;

    if let Some(parent) = cert_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    if let Some(parent) = key_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }

    nfs_klldap_config::atomic_write(cert_path, cert_pem.as_bytes())?;
    nfs_klldap_config::atomic_write_secret(key_path, key_pem.as_bytes())?;
    write_hostname_metadata(cert_path, cn)?;
    write_san_metadata(cert_path, &sans)?;

    Ok(TlsPaths {
        cert: cert_path.to_path_buf(),
        key: key_path.to_path_buf(),
    })
}

fn external_tls_env_set() -> bool {
    let non_empty = |k: &str| std::env::var(k).ok().is_some_and(|v| !v.trim().is_empty());
    non_empty("NFS_KLLDAP_WEBUI_TLS_CERT") && non_empty("NFS_KLLDAP_WEBUI_TLS_KEY")
}

pub(crate) fn is_managed_self_signed_path(cert_path: &Path, key_path: &Path) -> bool {
    !external_tls_env_set()
        && cert_path == Path::new(DEFAULT_CERT_PATH)
        && key_path == Path::new(DEFAULT_KEY_PATH)
}

fn existing_material_usable(
    cert_path: &Path,
    key_path: &Path,
    hostname: &str,
    realm: &str,
    check_sans: bool,
) -> bool {
    let Ok(cert_pem) = std::fs::read_to_string(cert_path) else {
        return false;
    };
    let Ok(key_pem) = std::fs::read_to_string(key_path) else {
        return false;
    };
    if !tls_material_valid(&cert_pem, &key_pem) {
        return false;
    }

    let preferred = nfs_klldap_config::resolve_nfs_host_identity(hostname, realm)
        .preferred()
        .to_string();

    if let Some(stored_host) = read_hostname_metadata(cert_path) {
        return hosts_equivalent(&stored_host, &preferred);
    }

    if let Some(stored) = read_san_metadata(cert_path) {
        let current = cert_sans_for_host(hostname, realm);
        return stored == current;
    }

    if check_sans {
        // Legacy managed self-signed material without metadata — regenerate once.
        return false;
    }

    true
}

fn hosts_equivalent(left: &str, right: &str) -> bool {
    let l = left.trim().trim_matches('.').to_ascii_lowercase();
    let r = right.trim().trim_matches('.').to_ascii_lowercase();
    !l.is_empty() && l == r
}

/// SAN entries for the self-signed WebUI certificate (also the startup banner).
/// `realm` qualifies a short hostname into an FQDN SAN (empty = split-only).
pub fn cert_sans_for_host(hostname: &str, realm: &str) -> Vec<String> {
    let mut sans = Vec::new();
    let mut add = |value: &str| {
        let t = value.trim().trim_matches('.');
        if t.is_empty() || sans.iter().any(|s| s == t) {
            return;
        }
        if sans.len() < MAX_SANS {
            sans.push(t.to_string());
        }
    };

    for host in nfs_klldap_config::nfs_keytab_host_variants(hostname, realm) {
        add(&host);
        if let Ok(addrs) = (host.as_str(), 0).to_socket_addrs() {
            for addr in addrs {
                match addr.ip() {
                    std::net::IpAddr::V4(v4) => add(&v4.to_string()),
                    std::net::IpAddr::V6(v6) => add(&v6.to_string()),
                }
            }
        }
    }

    add("localhost");
    add("127.0.0.1");

    if let Some(ip) = nfs_klldap_config::container_primary_ipv4() {
        if !nfs_klldap_config::is_docker_bridge_ipv4(&ip) {
            add(&ip);
        }
    }

    sans
}

fn generate_self_signed(hostname: &str, sans: &[String]) -> Result<(String, String), CertError> {
    let mut params = CertificateParams::new(sans.to_vec())?;

    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, hostname);
    params.distinguished_name = dn;

    let now = time::OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + time::Duration::days(3650);

    let key_pair = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;

    Ok((cert.pem(), key_pair.serialize_pem()))
}

/// Validates PEM material the same way axum-server loads it at serve time.
fn tls_material_valid(cert_pem: &str, key_pem: &str) -> bool {
    let certs: Vec<Vec<u8>> = match rustls_pemfile::certs(&mut cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(certs) if !certs.is_empty() => certs.into_iter().map(|c| c.to_vec()).collect(),
        _ => return false,
    };

    let mut key_vec: Vec<Vec<u8>> = rustls_pemfile::read_all(&mut key_pem.as_bytes())
        .filter_map(|item| match item.ok()? {
            Item::Sec1Key(key) => Some(key.secret_sec1_der().to_vec()),
            Item::Pkcs1Key(key) => Some(key.secret_pkcs1_der().to_vec()),
            Item::Pkcs8Key(key) => Some(key.secret_pkcs8_der().to_vec()),
            _ => None,
        })
        .collect();

    if key_vec.len() != 1 {
        return false;
    }

    let cert_chain: Vec<CertificateDer<'static>> =
        certs.into_iter().map(CertificateDer::from).collect();
    let key = match PrivateKeyDer::try_from(key_vec.pop().unwrap()) {
        Ok(k) => k,
        Err(_) => return false,
    };

    rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .is_ok()
}

fn san_metadata_path(cert_path: &Path) -> PathBuf {
    metadata_sidecar_path(cert_path, "sans")
}

fn hostname_metadata_path(cert_path: &Path) -> PathBuf {
    metadata_sidecar_path(cert_path, "host")
}

fn metadata_sidecar_path(cert_path: &Path, suffix: &str) -> PathBuf {
    let stem = cert_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "webui".to_string());
    cert_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!("{stem}.{suffix}"))
}

fn write_hostname_metadata(cert_path: &Path, hostname: &str) -> Result<(), CertError> {
    std::fs::write(hostname_metadata_path(cert_path), format!("{hostname}\n"))?;
    Ok(())
}

fn read_hostname_metadata(cert_path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(hostname_metadata_path(cert_path)).ok()?;
    let host = text.lines().next()?.trim();
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

fn write_san_metadata(cert_path: &Path, sans: &[String]) -> Result<(), CertError> {
    let body = sans.join("\n");
    std::fs::write(san_metadata_path(cert_path), format!("{body}\n"))?;
    Ok(())
}

fn read_san_metadata(cert_path: &Path) -> Option<Vec<String>> {
    let text = std::fs::read_to_string(san_metadata_path(cert_path)).ok()?;
    let sans: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    if sans.is_empty() {
        None
    } else {
        Some(sans)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_external_tls_files_are_never_overwritten_when_invalid() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("custom.crt");
        let key = dir.path().join("custom.key");
        std::fs::write(&cert, "operator-cert-placeholder").unwrap();
        std::fs::write(&key, "operator-key-placeholder").unwrap();
        let err = ensure_webui_tls_certs(&cert, &key, "nas.test", "TEST").unwrap_err();
        assert!(matches!(err, CertError::InvalidExternal { .. }), "{err}");
        assert_eq!(std::fs::read_to_string(&cert).unwrap(), "operator-cert-placeholder");
        assert_eq!(std::fs::read_to_string(&key).unwrap(), "operator-key-placeholder");
    }
}


