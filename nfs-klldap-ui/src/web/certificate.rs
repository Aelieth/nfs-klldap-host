//! "Trust this certificate": shows what KLLDAP presents, stores the admin's
//! decision in the setup file.

use std::path::Path;

use askama::Template;
use axum::extract::{Form, State};
use axum::http::HeaderMap;
use axum::response::{Html, IntoResponse, Redirect, Response};
use nfs_klldap_config::{
    certificate_problem_text, certs_from_pem, holds_root, ldap_tls_policy, probe_server,
    probe_server_with_custom_ca, to_pem, NfsKlldapConfig, ServerTrust,
};
use rustls::pki_types::CertificateDer;
use serde::Deserialize;

use super::settings::{
    build_settings_template_async, render_restarting_page, save_config_text,
    try_schedule_service_recycle,
};
use super::{require_auth, AppState, RecycleKind};

/// The certificates the image itself trusts.
const SYSTEM_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

const REQCERT_ENV: &str = "NFS_KLLDAP_SSSD_LDAP_TLS_REQCERT";
const CACERT_ENV: &str = "NFS_KLLDAP_SSSD_LDAP_TLS_CACERT";

/// What the admin has to know or do about KLLDAP's certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Finding {
    /// Checked and in order.
    Checked,
    /// ldap:// without StartTLS has no certificate.
    NotEncrypted,
    /// The certificate is in order, but nothing checks it yet.
    CheckIsOff,
    /// A stored custom CA does not match (or its file is unreadable), while the
    /// system store already trusts KLLDAP's certificate.
    SwitchToSystemStore {
        missing_file: Option<String>,
    },
    /// The admin must confirm this one. `pem` is what gets stored.
    Confirm {
        sha256: String,
        pem: String,
        is_server_cert: bool,
    },
    /// KLLDAP does not send its CA certificate, so the admin must supply it.
    NeedsCaFile,
    /// Trusting it would not help.
    Refused(String),
    NoAnswer(String),
}

/// What gets written into the setup file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Decision {
    /// The image's own trust store vouches for KLLDAP.
    SystemStore,
    /// These certificates, as PEM text.
    Certificate(String),
    /// What is stored already is enough; only turn the check on.
    KeepStored,
}

/// The certificates in the setup file, or in the file it names.
pub(crate) fn stored_certificates(cfg: &NfsKlldapConfig) -> Vec<CertificateDer<'static>> {
    certs_from_pem(stored_pem(cfg).as_bytes())
}

fn stored_pem(cfg: &NfsKlldapConfig) -> String {
    match cfg
        .sssd
        .ldap_tls_cacert
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(file) => std::fs::read_to_string(file).unwrap_or_default(),
        None => cfg.sssd.ldap_tls_certificate.clone().unwrap_or_default(),
    }
}

fn custom_ca_configured(cfg: &NfsKlldapConfig) -> (bool, Option<String>) {
    if let Some(file) = cfg
        .sssd
        .ldap_tls_cacert
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        if file == SYSTEM_BUNDLE {
            return (false, None);
        }
        let readable = std::fs::read(file)
            .ok()
            .is_some_and(|bytes| !certs_from_pem(&bytes).is_empty());
        return (true, (!readable).then(|| file.to_string()));
    }
    let has_inline = cfg
        .sssd
        .ldap_tls_certificate
        .as_deref()
        .is_some_and(|p| !p.trim().is_empty());
    (has_inline, None)
}

/// Asks KLLDAP for its certificate and judges it. Sends no password.
/// Blocking: call it off the async runtime.
pub(crate) fn examine(cfg: &NfsKlldapConfig) -> Finding {
    let uri = cfg.ldap_uri.trim();
    let s = &cfg.sssd;
    let (unchecked, start_tls) = ldap_tls_policy(
        uri,
        s.ldap_tls_reqcert.as_deref(),
        s.tls_ca_file().as_deref(),
        s.ldap_id_use_start_tls,
    );
    if !uri.to_ascii_lowercase().starts_with("ldaps://") && !start_tls {
        return Finding::NotEncrypted;
    }
    let (has_custom_ca, missing_file) = custom_ca_configured(cfg);
    let stored = stored_certificates(cfg);
    let probed = if has_custom_ca && !unchecked {
        probe_server_with_custom_ca(uri, start_tls, &stored)
    } else {
        probe_server(uri, start_tls, &stored)
    };
    match probed {
        Ok(ServerTrust::Trusted) if unchecked => Finding::CheckIsOff,
        Ok(ServerTrust::Trusted) => Finding::Checked,
        Ok(ServerTrust::TrustedBySystemStore) => Finding::SwitchToSystemStore { missing_file },
        Ok(ServerTrust::NeedsConfirmation {
            anchor,
            sha256,
            is_server_cert,
        }) => Finding::Confirm {
            sha256,
            pem: to_pem(&anchor),
            is_server_cert,
        },
        Ok(ServerTrust::NeedsCaFile) => Finding::NeedsCaFile,
        Ok(ServerTrust::Refused(why)) => Finding::Refused(certificate_problem_text(&why)),
        Err(why) => Finding::NoAnswer(why),
    }
}

/// Turns what the admin sent into a decision. The certificate is fetched
/// again, so the stored one is the one whose fingerprint was on the page.
/// Blocking.
pub(crate) fn decide(
    cfg: &NfsKlldapConfig,
    confirmed_sha256: &str,
    ca_text: &str,
) -> Result<Decision, String> {
    if !ca_text.trim().is_empty() {
        // Only certificates are kept, whatever else was in the pasted text.
        let pem: String = certs_from_pem(ca_text.as_bytes()).iter().map(to_pem).collect();
        if pem.is_empty() {
            return Err("That text holds no certificate. Paste the whole file, from \
                        -----BEGIN CERTIFICATE----- to -----END CERTIFICATE-----."
                .into());
        }
        if !holds_root(&pem) {
            return Err("That certificate was itself issued by another authority. Paste that \
                        authority's certificate below it as well, up to the one that issued itself."
                .into());
        }
        let mut with_ca = cfg.clone();
        with_ca.sssd.ldap_tls_cacert = None;
        with_ca.sssd.ldap_tls_certificate = Some(pem.clone());
        return match examine(&with_ca) {
            Finding::Checked | Finding::CheckIsOff => Ok(Decision::Certificate(pem)),
            Finding::Refused(why) => Err(why),
            Finding::NoAnswer(why) => Err(no_answer_text(&why)),
            _ => Err("KLLDAP's certificate was not issued by this one. Paste the certificate \
                      of the authority that issued it."
                .into()),
        };
    }
    match examine(cfg) {
        Finding::Checked => Ok(Decision::KeepStored),
        Finding::SwitchToSystemStore { .. } => Ok(Decision::SystemStore),
        Finding::CheckIsOff if stored_pem(cfg).trim().is_empty() => Ok(Decision::SystemStore),
        Finding::CheckIsOff if cfg.sssd.ldap_tls_cacert.is_some() => {
            // SSSD reads only the named file, not the system's store.
            let mut system_only = cfg.clone();
            system_only.sssd.ldap_tls_cacert = None;
            system_only.sssd.ldap_tls_certificate = None;
            Ok(match examine(&system_only) {
                Finding::CheckIsOff | Finding::Checked => Decision::SystemStore,
                _ => Decision::KeepStored,
            })
        }
        Finding::CheckIsOff => Ok(Decision::KeepStored),
        Finding::Confirm { sha256, pem, .. } if sha256 == confirmed_sha256.trim() => {
            Ok(Decision::Certificate(pem))
        }
        Finding::Confirm { .. } => Err("KLLDAP now shows a different certificate than the one \
                                        on the page. Check the new fingerprint below."
            .into()),
        Finding::NeedsCaFile => Err("Paste the certificate of the authority first.".into()),
        Finding::NotEncrypted => Err("This connection has no certificate to trust.".into()),
        Finding::Refused(why) => Err(why),
        Finding::NoAnswer(why) => Err(no_answer_text(&why)),
    }
}

fn no_answer_text(why: &str) -> String {
    format!("KLLDAP could not be reached, so nothing was changed. ({why})")
}

/// Writes the decision into the setup file and turns the check on.
pub(crate) fn store(path: &Path, decision: &Decision) -> Result<(), String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("Cannot read the setup file: {e}"))?;
    let mut doc: toml_edit::DocumentMut = raw
        .parse()
        .map_err(|e| format!("Not saved. The setup file has an error: {e}"))?;
    apply_decision(&mut doc, decision)?;
    save_config_text(path, &doc.to_string()).map(|_| ())
}

/// The same in a document that the caller saves.
pub(crate) fn apply_decision(
    doc: &mut toml_edit::DocumentMut,
    decision: &Decision,
) -> Result<(), String> {
    let sssd = doc
        .entry("sssd")
        .or_insert(toml_edit::table())
        .as_table_like_mut()
        .ok_or("Not saved. [sssd] in the setup file is not a section.")?;
    match decision {
        Decision::SystemStore => {
            sssd.insert("ldap_tls_cacert", toml_edit::value(SYSTEM_BUNDLE));
            sssd.remove("ldap_tls_certificate");
        }
        Decision::Certificate(pem) => {
            sssd.insert("ldap_tls_certificate", toml_edit::value(pem.as_str()));
            sssd.remove("ldap_tls_cacert");
        }
        Decision::KeepStored => {}
    }
    sssd.remove("ldap_tls_reqcert");
    Ok(())
}

#[derive(Template, Default)]
#[template(path = "certificate_card.html")]
struct CertificateCard {
    check_is_off: bool,
    switch_to_system_store: bool,
    missing_ca_file: Option<String>,
    fingerprint: Option<String>,
    is_server_cert: bool,
    needs_ca_file: bool,
    not_encrypted: bool,
    refused: Option<String>,
    /// The container's environment turns the check off, which wins over the file.
    off_by_environment: bool,
}

/// The card's markup; empty when the admin has nothing to do.
fn render_card(finding: Finding, off_by_environment: bool) -> String {
    let mut card = CertificateCard {
        off_by_environment,
        ..Default::default()
    };
    match finding {
        Finding::Checked | Finding::NoAnswer(_) => return String::new(),
        Finding::NotEncrypted => card.not_encrypted = true,
        Finding::CheckIsOff => card.check_is_off = true,
        Finding::SwitchToSystemStore { missing_file } => {
            card.switch_to_system_store = true;
            card.missing_ca_file = missing_file;
        }
        Finding::Confirm {
            sha256,
            is_server_cert,
            ..
        } => {
            card.fingerprint = Some(sha256);
            card.is_server_cert = is_server_cert;
        }
        Finding::NeedsCaFile => card.needs_ca_file = true,
        Finding::Refused(why) => card.refused = Some(why),
    }
    card.render().unwrap_or_default()
}

fn off_by_environment() -> bool {
    std::env::var(REQCERT_ENV).is_ok_and(|v| v.trim().eq_ignore_ascii_case("never"))
}

/// GET /certificate — the card, or nothing when there is nothing to do.
pub(crate) async fn certificate_card(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Html<String>, Redirect> {
    require_auth(&state, &headers).await?;
    let path = state.config_path.clone();
    let finding = tokio::task::spawn_blocking(move || {
        NfsKlldapConfig::load_lenient(&path)
            .ok()
            .filter(|cfg| !cfg.standalone && !cfg.ldap_uri.trim().is_empty())
            .map(|cfg| examine(&cfg))
    })
    .await
    .ok()
    .flatten();
    Ok(Html(finding.map_or_else(String::new, |f| {
        render_card(f, off_by_environment())
    })))
}

#[derive(Deserialize)]
pub(crate) struct TrustForm {
    #[serde(default)]
    sha256: String,
    #[serde(default)]
    ca_text: String,
}

/// POST /certificate — store the decision, then restart so that every service
/// uses it.
pub(crate) async fn trust_certificate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<TrustForm>,
) -> Result<Response, Redirect> {
    let user = require_auth(&state, &headers).await?;
    let st = state.clone();
    let actor = user.0.clone();
    let stored = tokio::spawn(async move {
        let _write_guard = st.config_write_lock.clone().lock_owned().await;
        let path = st.config_path.clone();
        tokio::task::spawn_blocking(move || {
            if off_by_environment() {
                return Err(format!(
                    "The container setting {REQCERT_ENV} turns the certificate check off. Remove it \
                     and start the container again."
                ));
            }
            let cfg = NfsKlldapConfig::load_lenient(&path).map_err(|e| e.to_string())?;
            let decision = decide(&cfg, &form.sha256, &form.ca_text)?;
            // The environment wins over the file, so storing would change nothing.
            let fixed = std::env::var(CACERT_ENV).is_ok_and(|v| !v.trim().is_empty());
            if fixed && !matches!(decision, Decision::KeepStored) {
                return Err(format!(
                    "The container setting {CACERT_ENV} names the certificate file. Remove it and \
                     start the container again."
                ));
            }
            store(&path, &decision)
        })
        .await
        .unwrap_or_else(|_| Err("Something went wrong. Nothing was changed.".into()))?;
        let _ = try_schedule_service_recycle(
            &st,
            RecycleKind::FullRestart,
            &format!("KLLDAP's certificate trusted by '{actor}'"),
        )
        .await;
        Ok::<(), String>(())
    })
    .await
    .unwrap_or_else(|_| Err("Something went wrong. Nothing was changed.".into()));
    if let Err(why) = stored {
        let mut page = build_settings_template_async(&state, Some(user.0), Some(why)).await;
        page.message_is_error = true;
        return Ok(Html(page.render().unwrap_or_default()).into_response());
    }
    Ok(render_restarting_page().into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BEFORE: &str = "# my notes\nldap_uri = \"ldaps://ldap.example.test:6360\"\n\n[sssd]\n\
                          ldap_default_bind_dn = \"uid=a,dc=x\" # the account\n\
                          ldap_default_authtok = \"pw\"\nldap_tls_reqcert = \"never\"\n";

    fn certificate() -> String {
        let made = rcgen::generate_simple_self_signed(vec!["ldap.example.test".to_string()]);
        to_pem(made.unwrap().cert.der())
    }

    fn after(before: &str, decision: &Decision) -> (String, NfsKlldapConfig) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nfs-klldap.conf");
        std::fs::write(&path, before).unwrap();
        store(&path, decision).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let cfg = NfsKlldapConfig::parse_str("test", &text).unwrap();
        (text, cfg)
    }

    fn is_checked(cfg: &NfsKlldapConfig) -> bool {
        let s = &cfg.sssd;
        let (unchecked, _) = ldap_tls_policy(
            &cfg.ldap_uri,
            s.ldap_tls_reqcert.as_deref(),
            s.tls_ca_file().as_deref(),
            None,
        );
        !unchecked
    }

    #[test]
    fn a_confirmed_certificate_lands_in_the_setup_file_and_turns_the_check_on() {
        let pem = certificate();
        let (text, cfg) = after(BEFORE, &Decision::Certificate(pem.clone()));
        assert_eq!(cfg.sssd.ldap_tls_certificate.as_deref(), Some(pem.as_str()));
        assert_eq!(cfg.sssd.ldap_tls_reqcert, None);
        assert!(is_checked(&cfg));
        assert!(text.contains("# my notes") && text.contains("# the account"));
    }

    #[test]
    fn a_new_certificate_replaces_an_older_ca_file() {
        let before = format!("{BEFORE}ldap_tls_cacert = \"/config/old.pem\"\n");
        let (_, cfg) = after(&before, &Decision::Certificate(certificate()));
        assert_eq!(cfg.sssd.ldap_tls_cacert, None);
        assert!(cfg.sssd.ldap_tls_certificate.is_some());
    }

    #[test]
    fn the_system_store_is_named_in_the_setup_file() {
        let (_, cfg) = after(BEFORE, &Decision::SystemStore);
        assert_eq!(cfg.sssd.tls_ca_file().as_deref(), Some(SYSTEM_BUNDLE));
        assert!(is_checked(&cfg));
    }

    #[test]
    fn a_broken_setup_file_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nfs-klldap.conf");
        std::fs::write(&path, "[sssd\nldap_default_authtok = \"pw\"\n").unwrap();
        assert!(store(&path, &Decision::SystemStore).is_err());
        assert!(std::fs::read_to_string(&path).unwrap().contains("[sssd\n"));
    }

    #[test]
    fn pasted_text_without_a_certificate_is_refused_before_any_connection() {
        let cfg = NfsKlldapConfig::default();
        let err = decide(&cfg, "", "-----BEGIN PRIVATE KEY-----").unwrap_err();
        assert!(err.contains("holds no certificate"), "{err}");
    }

    #[test]
    fn an_authority_that_did_not_issue_itself_is_refused_before_any_connection() {
        let root_key = rcgen::KeyPair::generate().unwrap();
        let root = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        let root_issuer = rcgen::Issuer::new(root, root_key);
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "issuing authority");
        let middle = to_pem(params.signed_by(&key, &root_issuer).unwrap().der());
        let err = decide(&NfsKlldapConfig::default(), "", &middle).unwrap_err();
        assert!(err.contains("issued by another authority"), "{err}");
    }

    #[test]
    fn the_card_shows_the_fingerprint_and_escapes_the_reason() {
        let html = render_card(
            Finding::Confirm {
            sha256: "AB:CD".into(),
            pem: String::new(),
            is_server_cert: true,
            },
            false,
        );
        assert!(html.contains("AB:CD") && html.contains("Trust this certificate"));
        let refused = render_card(Finding::Refused("<b>x</b>".into()), false);
        assert!(refused.contains("x") && !refused.contains("<b>x</b>"));
        assert!(render_card(Finding::Checked, false).is_empty());
        assert!(render_card(Finding::NotEncrypted, false).contains("not encrypted"));
    }

    #[test]
    fn the_needs_ca_card_names_the_ca_that_signed_klldaps_certificate() {
        // The stable phrase survives any later tweak to the sentence lead-in.
        let html = render_card(Finding::NeedsCaFile, false);
        assert!(
            html.contains("signed KLLDAP's certificate"),
            "the needs-CA card must tell the admin where the authority comes from: {html}"
        );
        // Control: an unrelated finding must not carry the CA sentence.
        assert!(
            !render_card(Finding::NotEncrypted, false).contains("signed KLLDAP's certificate"),
            "only the needs-CA card may mention KLLDAP's certificate signer"
        );
        let env_off = render_card(Finding::NeedsCaFile, true);
        assert!(
            env_off.contains("NFS_KLLDAP_SSSD_LDAP_TLS_REQCERT") && !env_off.contains("<form"),
            "REQCERT env override must hide the trust form on NeedsCaFile: {env_off}"
        );
    }

    #[test]
    fn blank_cacert_falls_back_to_inline_certificate() {
        let mut cfg = NfsKlldapConfig::default();
        cfg.sssd.ldap_tls_cacert = Some("   ".into());
        cfg.sssd.ldap_tls_certificate = Some(certificate());
        assert!(!stored_certificates(&cfg).is_empty());
    }

    #[test]
    fn switch_to_system_store_card_shows_plain_message_and_missing_path() {
        let moved = render_card(Finding::SwitchToSystemStore { missing_file: None }, false);
        assert!(moved.contains("standard authority") && moved.contains("Use built-in certificates"));
        let missing = render_card(
            Finding::SwitchToSystemStore {
                missing_file: Some("/config/old-ca.pem".into()),
            },
            false,
        );
        assert!(missing.contains("/config/old-ca.pem") && missing.contains("could not be read"));
    }
}
