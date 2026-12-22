//! Trust in the directory server's certificate: the system store first, then
//! the certificate the admin confirmed.

use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use ldap3::{LdapConn, LdapConnSettings, LdapError};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{verify_server_name, WebPkiServerVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use x509_parser::prelude::{ASN1Time, FromDer, X509Certificate};

/// System roots, read once. Unreadable entries are skipped, so one bad file
/// does not leave the store empty.
static SYSTEM_ROOTS: LazyLock<RootCertStore> = LazyLock::new(|| {
    let mut store = RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = store.add(cert);
    }
    store
});

/// Why a server certificate was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertRefusal {
    /// The certificate is for other names than the one in ldap_uri.
    WrongName { presented: Vec<String> },
    Expired,
    NotYetValid,
    /// Nothing in the trust store vouches for it.
    UnknownIssuer,
    Other(String),
}

impl CertRefusal {
    /// None when the error is not about the certificate.
    fn from_tls(err: &rustls::Error) -> Option<Self> {
        let rustls::Error::InvalidCertificate(cause) = err else {
            return None;
        };
        Some(match cause {
            CertificateError::NotValidForNameContext { presented, .. } => Self::WrongName {
                presented: presented.iter().map(|n| plain_name(n)).collect(),
            },
            CertificateError::NotValidForName => Self::WrongName {
                presented: Vec::new(),
            },
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => Self::Expired,
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                Self::NotYetValid
            }
            CertificateError::UnknownIssuer => Self::UnknownIssuer,
            // webpki reports a self-signed server certificate marked as a CA
            // this way, before it looks at any trust anchor.
            other if format!("{other:?}").contains("CaUsedAsEndEntity") => Self::UnknownIssuer,
            other => Self::Other(format!("{other:?}")),
        })
    }

    /// Certificate refusal behind an LDAP connection error, if there is one.
    pub fn from_ldap(err: &LdapError) -> Option<Self> {
        let LdapError::Io { source } = err else {
            return None;
        };
        Self::from_tls(source.get_ref()?.downcast_ref::<rustls::Error>()?)
    }
}

/// webpki hands names over in debug form, as `DnsName("a.b")`.
fn plain_name(debug: &str) -> String {
    debug
        .strip_prefix("DnsName(\"")
        .and_then(|n| n.strip_suffix("\")"))
        .unwrap_or(debug)
        .to_string()
}

/// SHA-256 of a certificate, written as `openssl x509 -fingerprint -sha256` does.
pub fn fingerprint_sha256(cert: &CertificateDer<'_>) -> String {
    Sha256::digest(cert.as_ref())
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Certificates in PEM text. Anything that does not parse as exactly one
/// certificate is skipped, so no other data can slip in with it.
pub fn certs_from_pem(pem: &[u8]) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(pem)
        .flatten()
        .filter(|c| X509Certificate::from_der(c.as_ref()).is_ok_and(|(rest, _)| rest.is_empty()))
        .collect()
}

/// True when the text holds a certificate that issued itself. SSSD accepts
/// nothing less as the end of a chain.
pub fn holds_root(pem: &str) -> bool {
    certs_from_pem(pem.as_bytes()).iter().any(is_self_issued)
}

/// PEM text for one certificate.
pub fn to_pem(cert: &CertificateDer<'_>) -> String {
    let body = data_encoding::BASE64.encode(cert.as_ref());
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for start in (0..body.len()).step_by(64) {
        pem.push_str(&body[start..body.len().min(start + 64)]);
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

/// True when a certificate names itself as its issuer.
fn is_self_issued(cert: &CertificateDer<'_>) -> bool {
    X509Certificate::from_der(cert.as_ref())
        .is_ok_and(|(_, c)| c.subject().as_raw() == c.issuer().as_raw())
}

fn check_dates(cert: &CertificateDer<'_>, now: UnixTime) -> Result<(), rustls::Error> {
    let bad = || rustls::Error::InvalidCertificate(CertificateError::BadEncoding);
    let (_, parsed) = X509Certificate::from_der(cert.as_ref()).map_err(|_| bad())?;
    let secs = i64::try_from(now.as_secs()).map_err(|_| bad())?;
    let now = ASN1Time::from_timestamp(secs).map_err(|_| bad())?;
    if now < parsed.validity().not_before {
        return Err(CertificateError::NotValidYet.into());
    }
    if now > parsed.validity().not_after {
        return Err(CertificateError::Expired.into());
    }
    Ok(())
}

/// The usual checks, plus one exception: a self-signed server certificate that
/// is itself in the trust file. webpki refuses those when they are marked as a
/// CA, which `openssl req -x509` does by default; SSSD accepts them.
#[derive(Debug)]
struct StoredCertVerifier {
    webpki: Arc<WebPkiServerVerifier>,
    stored: Vec<CertificateDer<'static>>,
}

impl StoredCertVerifier {
    fn new(mut roots: RootCertStore, trusted: &[CertificateDer<'static>]) -> Result<Self, String> {
        let mut added_trusted = 0usize;
        for cert in trusted {
            if roots.add(cert.clone()).is_ok() {
                added_trusted += 1;
            }
        }
        if !trusted.is_empty() && added_trusted == 0 && !trusted.iter().any(is_self_issued) {
            return Err("none of the configured certificates are usable trust anchors".into());
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let webpki = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|e| format!("no usable certificate to verify against: {e}"))?;
        let stored = trusted.iter().filter(|c| is_self_issued(c)).cloned().collect();
        Ok(Self { webpki, stored })
    }
}

impl ServerCertVerifier for StoredCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let refused = match self.webpki.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(ok) => return Ok(ok),
            Err(e) => e,
        };
        let pinned_fallback_allowed = matches!(
            &refused,
            rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer)
        ) || format!("{refused:?}").contains("CaUsedAsEndEntity");
        if !pinned_fallback_allowed || !self.stored.iter().any(|c| c.as_ref() == end_entity.as_ref())
        {
            return Err(refused);
        }
        check_dates(end_entity, now)?;
        verify_server_name(&ParsedCertificate::try_from(end_entity)?, server_name)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.webpki.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.webpki.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.webpki.supported_verify_schemes()
    }
}

fn config_with(verifier: Arc<dyn ServerCertVerifier>) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
    )
}

/// Client config trusting the system roots plus `trusted`.
pub fn verifying_client_config(
    trusted: &[CertificateDer<'static>],
) -> Result<Arc<ClientConfig>, String> {
    let verifier = StoredCertVerifier::new(SYSTEM_ROOTS.clone(), trusted)?;
    Ok(config_with(Arc::new(verifier)))
}

/// Client config trusting only `trusted` (matches SSSD `ldap_tls_cacert`).
pub fn verifying_client_config_only(
    trusted: &[CertificateDer<'static>],
) -> Result<Arc<ClientConfig>, String> {
    let verifier = StoredCertVerifier::new(RootCertStore::empty(), trusted)?;
    Ok(config_with(Arc::new(verifier)))
}

/// Fail-closed verifier used when a configured CA file cannot be loaded.
#[derive(Debug)]
struct RejectingVerifier;

impl ServerCertVerifier for RejectingVerifier {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Err(CertificateError::UnknownIssuer.into())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(CertificateError::UnknownIssuer.into())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(CertificateError::UnknownIssuer.into())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub(crate) fn rejecting_client_config() -> Arc<ClientConfig> {
    config_with(Arc::new(RejectingVerifier))
}

/// What to do about the certificate a server presented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerTrust {
    /// Verifies already; nothing to ask.
    Trusted,
    /// Not trusted by the stored custom CA alone, but trusted by the system
    /// store (e.g. KLLDAP switched from a private CA to a public certificate).
    TrustedBySystemStore,
    /// Would verify once the admin confirms this certificate.
    NeedsConfirmation {
        anchor: CertificateDer<'static>,
        sha256: String,
        /// The server certificate itself, not a CA that issued it.
        is_server_cert: bool,
    },
    /// The server did not send its root, so the admin must supply the CA file.
    NeedsCaFile,
    /// Confirming would not help; the certificate must be fixed.
    Refused(CertRefusal),
}

fn check_chain(
    verifier: &StoredCertVerifier,
    chain: &[CertificateDer<'static>],
    host: &ServerName<'_>,
    now: UnixTime,
) -> Result<(), CertRefusal> {
    let (leaf, rest) = chain
        .split_first()
        .ok_or_else(|| CertRefusal::Other("the server sent no certificate".into()))?;
    match verifier.verify_server_cert(leaf, rest, host, &[], now) {
        Ok(_) => Ok(()),
        Err(e) => Err(CertRefusal::from_tls(&e).unwrap_or_else(|| CertRefusal::Other(e.to_string()))),
    }
}

/// Judges a presented chain against `roots` plus `trusted`. A certificate is
/// offered for confirmation only if it is enough on its own, because SSSD
/// reads nothing but the trust file.
fn judge_chain(
    roots: RootCertStore,
    trusted: &[CertificateDer<'static>],
    chain: &[CertificateDer<'static>],
    host: &ServerName<'_>,
    now: UnixTime,
) -> ServerTrust {
    let refusal = match StoredCertVerifier::new(roots, trusted) {
        Ok(verifier) => match check_chain(&verifier, chain, host, now) {
            Ok(()) => return ServerTrust::Trusted,
            Err(refusal) => refusal,
        },
        // An empty trust store vouches for nothing.
        Err(_) => CertRefusal::UnknownIssuer,
    };
    if refusal != CertRefusal::UnknownIssuer {
        return ServerTrust::Refused(refusal);
    }
    let candidates: Vec<usize> = chain
        .iter()
        .enumerate()
        .rev()
        .filter(|(_, c)| is_self_issued(c))
        .map(|(idx, _)| idx)
        .collect();
    if candidates.is_empty() {
        return ServerTrust::NeedsCaFile;
    }
    let mut last_refusal = refusal;
    for position in candidates {
        let anchor = chain[position].clone();
        let alone = StoredCertVerifier::new(RootCertStore::empty(), std::slice::from_ref(&anchor))
            .map_err(CertRefusal::Other)
            .and_then(|verifier| check_chain(&verifier, chain, host, now));
        match alone {
            Ok(()) => {
                return ServerTrust::NeedsConfirmation {
                    sha256: fingerprint_sha256(&anchor),
                    anchor,
                    is_server_cert: position == 0,
                };
            }
            Err(r) => last_refusal = r,
        }
    }
    ServerTrust::Refused(last_refusal)
}

/// Records the chain and lets the handshake finish. Only for `probe_server`,
/// which sends nothing over the connection. The signature checks stay on, so
/// the recorded certificate belongs to the server that answered.
#[derive(Debug)]
struct RecordingVerifier {
    algorithms: WebPkiSupportedAlgorithms,
    chain: Mutex<Vec<CertificateDer<'static>>>,
}

impl RecordingVerifier {
    fn new() -> Self {
        Self {
            algorithms: rustls::crypto::ring::default_provider().signature_verification_algorithms,
            chain: Mutex::new(Vec::new()),
        }
    }

    fn take_chain(&self) -> Vec<CertificateDer<'static>> {
        std::mem::take(&mut *self.chain.lock().unwrap_or_else(|p| p.into_inner()))
    }
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let chain = std::iter::once(end_entity)
            .chain(intermediates)
            .map(|c| c.clone().into_owned())
            .collect();
        *self.chain.lock().unwrap_or_else(|p| p.into_inner()) = chain;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn probe_chain(
    ldap_uri: &str,
    start_tls: bool,
) -> Result<(Vec<CertificateDer<'static>>, ServerName<'static>), String> {
    let host = crate::krb5::extract_host_from_uri(ldap_uri);
    let name = ServerName::try_from(host.clone())
        .map_err(|_| format!("'{host}' is not a name a certificate can carry"))?;
    let recorder = Arc::new(RecordingVerifier::new());
    let settings = LdapConnSettings::new()
        .set_conn_timeout(Duration::from_secs(10))
        .set_starttls(start_tls)
        .set_config(config_with(recorder.clone()));
    let connected = LdapConn::with_settings(settings, ldap_uri);
    let chain = recorder.take_chain();
    match connected {
        Ok(mut conn) => {
            let _ = conn.unbind();
        }
        Err(e) => return Err(e.to_string()),
    }
    if chain.is_empty() {
        return Err("the connection is not encrypted".into());
    }
    Ok((chain, name))
}

/// Connects, reads the server's certificate and judges it. Sends no name and
/// no password. Blocking: call it off the async runtime. Err means no TLS
/// connection could be made.
pub fn probe_server(
    ldap_uri: &str,
    start_tls: bool,
    trusted: &[CertificateDer<'static>],
) -> Result<ServerTrust, String> {
    let (chain, name) = probe_chain(ldap_uri, start_tls)?;
    Ok(judge_chain(
        SYSTEM_ROOTS.clone(),
        trusted,
        &chain,
        &name,
        UnixTime::now(),
    ))
}

/// Like `probe_server`, for an active custom CA config: verifies against
/// `trusted` alone first (matching SSSD and runtime TLS isolation). If that
/// fails while the system store trusts the chain, returns
/// `ServerTrust::TrustedBySystemStore` so the UI can offer a one-click switch.
pub fn probe_server_with_custom_ca(
    ldap_uri: &str,
    start_tls: bool,
    trusted: &[CertificateDer<'static>],
) -> Result<ServerTrust, String> {
    let (chain, name) = probe_chain(ldap_uri, start_tls)?;
    Ok(judge_chain_custom(trusted, &chain, &name, UnixTime::now()))
}

fn judge_chain_custom(
    trusted: &[CertificateDer<'static>],
    chain: &[CertificateDer<'static>],
    host: &ServerName<'_>,
    now: UnixTime,
) -> ServerTrust {
    if !trusted.is_empty() {
        if let Ok(verifier) = StoredCertVerifier::new(RootCertStore::empty(), trusted) {
            if check_chain(&verifier, chain, host, now).is_ok() {
                return ServerTrust::Trusted;
            }
        }
    }
    if let Ok(sys) = StoredCertVerifier::new(SYSTEM_ROOTS.clone(), &[]) {
        if check_chain(&sys, chain, host, now).is_ok() {
            return ServerTrust::TrustedBySystemStore;
        }
    }
    judge_chain(RootCertStore::empty(), trusted, chain, host, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};

    const HOST: &str = "ldap.example.test";

    fn params(name: &str, ca: bool) -> CertificateParams {
        let mut p = CertificateParams::new(vec![name.to_string()]).unwrap();
        p.distinguished_name.push(rcgen::DnType::CommonName, name);
        if ca {
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        }
        p
    }

    fn self_signed(p: CertificateParams) -> CertificateDer<'static> {
        p.self_signed(&KeyPair::generate().unwrap()).unwrap().der().clone()
    }

    /// Root, intermediate and server certificate, in that order.
    fn chain() -> [CertificateDer<'static>; 3] {
        let root =
            CertifiedIssuer::self_signed(params("root.test", true), KeyPair::generate().unwrap())
                .unwrap();
        let inter = CertifiedIssuer::signed_by(
            params("inter.test", true),
            KeyPair::generate().unwrap(),
            &root,
        )
        .unwrap();
        let leaf = params(HOST, false)
            .signed_by(&KeyPair::generate().unwrap(), &inter)
            .unwrap();
        [root.der().clone(), inter.der().clone(), leaf.der().clone()]
    }

    fn judge(
        trusted: &[CertificateDer<'static>],
        sent: &[CertificateDer<'static>],
        host: &str,
    ) -> ServerTrust {
        let host = ServerName::try_from(host.to_string()).unwrap();
        judge_chain(RootCertStore::empty(), trusted, sent, &host, UnixTime::now())
    }

    #[test]
    fn private_ca_is_offered_as_its_root_then_trusted() {
        let [root, inter, leaf] = chain();
        let sent = [leaf, inter, root.clone()];
        let ServerTrust::NeedsConfirmation {
            anchor,
            sha256,
            is_server_cert,
        } = judge(&[], &sent, HOST)
        else {
            panic!("the root should be offered");
        };
        assert_eq!(anchor, root);
        assert_eq!(sha256, fingerprint_sha256(&root));
        assert!(!is_server_cert);
        // Once stored, the server no longer has to send its root.
        assert_eq!(judge(&[root], &sent[..2], HOST), ServerTrust::Trusted);
    }

    #[test]
    fn pem_text_reads_back_as_the_same_certificate() {
        let certs = chain();
        let text: String = certs.iter().map(to_pem).collect();
        assert_eq!(certs_from_pem(text.as_bytes()), certs);
        assert!(text.lines().all(|l| l.len() <= 64));
    }

    #[test]
    fn missing_root_asks_for_the_ca_file() {
        let [_, inter, leaf] = chain();
        assert_eq!(judge(&[], &[leaf, inter], HOST), ServerTrust::NeedsCaFile);
    }

    #[test]
    fn missing_intermediate_is_not_trusted_even_with_the_root() {
        let [root, _, leaf] = chain();
        assert_ne!(judge(&[root], &[leaf], HOST), ServerTrust::Trusted);
    }

    #[test]
    fn self_signed_certificate_is_accepted_once_stored() {
        // Marked as a CA is what `openssl req -x509` makes by default.
        for marked_as_ca in [true, false] {
            let cert = self_signed(params(HOST, marked_as_ca));
            let sent = [cert.clone()];
            let ServerTrust::NeedsConfirmation { is_server_cert, .. } = judge(&[], &sent, HOST)
            else {
                panic!("self-signed certificate should be offered (CA: {marked_as_ca})");
            };
            assert!(is_server_cert);
            assert_eq!(judge(&[cert], &sent, HOST), ServerTrust::Trusted);
        }
    }

    #[test]
    fn storing_one_self_signed_certificate_trusts_no_other() {
        let stored = self_signed(params(HOST, true));
        let other = self_signed(params(HOST, true));
        assert_ne!(judge(&[stored], &[other], HOST), ServerTrust::Trusted);
    }

    #[test]
    fn stored_certificate_still_needs_the_right_name_and_dates() {
        let cert = self_signed(params(HOST, true));
        assert!(matches!(
            judge(std::slice::from_ref(&cert), std::slice::from_ref(&cert), "other.example.test"),
            ServerTrust::Refused(CertRefusal::WrongName { .. })
        ));
        for marked_as_ca in [true, false] {
            let mut old = params(HOST, marked_as_ca);
            old.not_after = rcgen::date_time_ymd(2020, 1, 1);
            let old = self_signed(old);
            assert_eq!(
                judge(std::slice::from_ref(&old), std::slice::from_ref(&old), HOST),
                ServerTrust::Refused(CertRefusal::Expired)
            );
            let mut future = params(HOST, marked_as_ca);
            future.not_before = rcgen::date_time_ymd(2099, 1, 1);
            future.not_after = rcgen::date_time_ymd(2100, 1, 1);
            let future = self_signed(future);
            assert_eq!(
                judge(std::slice::from_ref(&future), std::slice::from_ref(&future), HOST),
                ServerTrust::Refused(CertRefusal::NotYetValid)
            );
        }
    }

    #[test]
    fn fingerprint_matches_the_openssl_format() {
        let print = fingerprint_sha256(&CertificateDer::from(b"abc".to_vec()));
        assert!(print.starts_with("BA:78:16:BF:"));
        assert_eq!(print.len(), 32 * 3 - 1);
    }

    #[test]
    fn probe_server_rejects_broken_tls_handshake() {
        use std::io::{Read, Write};
        // Server sends a real certificate (so RecordingVerifier captures a
        // non-empty chain) and then aborts the handshake before completion
        // (requiring a client cert the prober never sends).
        let signed = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let cert = signed.cert.der().clone();
        let key =
            rustls::pki_types::PrivateKeyDer::Pkcs8(signed.signing_key.serialize_der().into());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut client_roots = RootCertStore::empty();
        client_roots.add(cert.clone()).unwrap();
        let client_verifier =
            rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(client_roots),
                provider.clone(),
            )
            .build()
            .unwrap();
        let srv_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_client_cert_verifier(client_verifier)
                .with_single_cert(vec![cert], key)
                .unwrap(),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut conn = rustls::ServerConnection::new(srv_cfg).unwrap();
                let mut tls = rustls::Stream::new(&mut conn, &mut stream);
                let mut buf = [0u8; 16];
                let _ = tls.read(&mut buf);
                let _ = tls.flush();
            }
        });
        assert!(probe_server(&format!("ldaps://127.0.0.1:{port}"), false, &[]).is_err());
    }

    #[test]
    fn a_stored_certificate_is_good_only_between_its_dates() {
        let at = |year| {
            let t = rcgen::date_time_ymd(year, 6, 1).unix_timestamp();
            UnixTime::since_unix_epoch(std::time::Duration::from_secs(t.try_into().unwrap()))
        };
        let mut p = params(HOST, true);
        p.not_before = rcgen::date_time_ymd(2030, 1, 1);
        p.not_after = rcgen::date_time_ymd(2032, 1, 1);
        let cert = self_signed(p);
        assert_eq!(check_dates(&cert, at(2029)), Err(CertificateError::NotValidYet.into()));
        assert_eq!(check_dates(&cert, at(2031)), Ok(()));
        assert_eq!(check_dates(&cert, at(2033)), Err(CertificateError::Expired.into()));
    }
}
