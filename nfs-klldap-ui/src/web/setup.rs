//! First run: one page at /setup. It checks everything first and writes the
//! setup file last, because that file is what makes the services start.
//! The account and address tests here also serve the settings page.

use askama::Template;
use axum::{
    extract::{Form, State},
    http::{header::CACHE_CONTROL, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Json, Redirect, Response},
};
use nfs_klldap_config::{
    bind_problem_text, check_ldap_bind, check_persistent_writable, derive_realm_from_uri,
    extract_host_from_uri, format_bind_probe, host_is_ip, is_persistent_config, ldap_tls_policy,
    resolve_keytab_path, setup_is_finished, BindProblem, CertRefusal, NfsKlldapConfig,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use toml_edit::DocumentMut;

use super::certificate::{self, Decision, Finding};
use super::keytab::{self, CheckedKeytab, KeytabPlace, KeytabView};
use super::settings::{save_config_text, transcript_html};
use super::AppState;

/// KLLDAP's own ports, for an address without one.
const KLLDAP_LDAPS_PORT: u16 = 6360;
const KLLDAP_LDAP_PORT: u16 = 3890;

/// Whether the first run is over. The setup file alone decides, by the same
/// rule that starts the services.
pub struct SetupState {
    config_path: PathBuf,
    /// The supervisor starts the other services before this process then.
    finished_at_start: bool,
    /// Once finished, it stays finished for as long as this process runs.
    finished: AtomicBool,
    /// Held while one submitted page is checked and saved.
    saving: Mutex<()>,
    /// Where every program looks for the keytab.
    pub(crate) keytab_path: PathBuf,
}

impl SetupState {
    pub fn new(config_path: &Path) -> Self {
        let finished = setup_is_finished(config_path);
        Self {
            config_path: config_path.to_path_buf(),
            finished_at_start: finished,
            finished: AtomicBool::new(finished),
            saving: Mutex::new(()),
            keytab_path: resolve_keytab_path(),
        }
    }

    pub fn finished(&self) -> bool {
        if self.finished.load(Ordering::Relaxed) {
            return true;
        }
        let finished = setup_is_finished(&self.config_path);
        if finished {
            self.finished.store(true, Ordering::Relaxed);
        }
        finished
    }
}

/// The fields of POST /setup. A field that is left out counts as empty.
#[derive(Deserialize, Default)]
#[serde(default)]
pub(crate) struct SetupForm {
    /// "yes" or "no".
    use_klldap: String,
    address: String,
    /// The fingerprint the admin confirmed.
    certificate_sha256: String,
    /// The certificate of the authority that issued KLLDAP's, as PEM text.
    certificate_pem: String,
    /// A plain name or a full DN.
    account: String,
    account_password: String,
    /// The keytab file as base64.
    keytab: String,
    webui_password: String,
}

/// What is wrong, by the field it is about.
#[derive(Default)]
struct Problems {
    form: Option<String>,
    choice: Option<String>,
    address: Option<String>,
    account: Option<String>,
    account_password: Option<String>,
    keytab: Option<String>,
    webui_password: Option<String>,
}

impl Problems {
    fn none(&self) -> bool {
        [
            &self.form,
            &self.choice,
            &self.address,
            &self.account,
            &self.account_password,
            &self.keytab,
            &self.webui_password,
        ]
        .iter()
        .all(|p| p.is_none())
    }
}

/// What the page shows about KLLDAP's certificate, below the address.
#[derive(Default)]
struct CertificateBox {
    /// The address that answered with a certificate in order.
    in_order: Option<String>,
    /// To be confirmed by the admin.
    fingerprint: Option<String>,
    confirmed: bool,
    /// The file on the KLLDAP server to compare the fingerprint with.
    compare_with: Option<&'static str>,
    /// The admin must paste the authority's certificate.
    needs_authority: bool,
    pasted: String,
    problem: Option<String>,
}

impl CertificateBox {
    /// What the admin had confirmed or pasted, before it is checked again.
    fn as_submitted(form: &SetupForm) -> Self {
        let sha256 = form.certificate_sha256.trim();
        Self {
            fingerprint: (!sha256.is_empty()).then(|| sha256.to_string()),
            confirmed: !sha256.is_empty(),
            needs_authority: !form.certificate_pem.trim().is_empty(),
            pasted: form.certificate_pem.clone(),
            ..Default::default()
        }
    }

    /// Asks KLLDAP for its certificate. Sends no password. Blocking.
    fn look(cfg: &NfsKlldapConfig, confirmed_sha256: &str) -> Self {
        let mut shown = Self::default();
        match certificate::examine(cfg) {
            Finding::Checked | Finding::CheckIsOff | Finding::SwitchToSystemStore { .. } => {
                shown.in_order = Some(cfg.ldap_uri.clone());
            }
            Finding::Confirm {
                sha256,
                is_server_cert,
                ..
            } => {
                shown.confirmed = sha256 == confirmed_sha256.trim();
                shown.fingerprint = Some(sha256);
                shown.compare_with = Some(if is_server_cert {
                    "KLLDAP's certificate file"
                } else {
                    "the certificate file of the authority that issued it"
                });
            }
            Finding::NeedsCaFile => shown.needs_authority = true,
            Finding::NotEncrypted => {
                shown.problem = Some("This address is not encrypted. Use ldaps://.".into());
            }
            Finding::Refused(why) => shown.problem = Some(why),
            Finding::NoAnswer(why) => {
                shown.problem = Some(format!(
                    "No answer from {}. Check that KLLDAP is running and that the address is \
                     right. ({why})",
                    cfg.ldap_uri
                ));
            }
        }
        shown
    }
}

#[derive(Template)]
#[template(path = "setup.html")]
struct SetupPage {
    /// The settings would be lost with the container; nothing else is shown.
    folder_not_kept: bool,
    folder_read_only: bool,
    config_dir: String,
    use_klldap: String,
    address: String,
    account: String,
    certificate: CertificateBox,
    keytab: KeytabView,
    can_upload: bool,
    /// The name to enter in KLLDAP; empty until its address is known.
    keytab_name: String,
    needs_password: bool,
    problems: Problems,
    /// This page answers a form that was not accepted.
    refused: bool,
    current_user: Option<String>,
    keytab_alert: Option<String>,
}

impl SetupPage {
    fn new(state: &AppState) -> Self {
        let path = &state.config_path;
        let kept = check_persistent_writable(path);
        let (host, realm) = keytab::server_names(path);
        let keytab = keytab::look_at(path, &state.setup.keytab_path, &host, &realm);
        Self {
            folder_not_kept: !kept && !is_persistent_config(path),
            folder_read_only: !kept && is_persistent_config(path),
            config_dir: path.parent().unwrap_or(Path::new("/config")).display().to_string(),
            use_klldap: String::new(),
            address: String::new(),
            account: String::new(),
            certificate: CertificateBox::default(),
            can_upload: matches!(keytab.place, KeytabPlace::Missing | KeytabPlace::Uploaded),
            keytab_name: keytab_name(&keytab, &realm),
            keytab,
            needs_password: !state.auth.has_simple_password(),
            problems: Problems::default(),
            refused: false,
            current_user: None,
            keytab_alert: None,
        }
    }

    /// The page as it opens, with what is known already filled in. Blocking.
    fn open(state: &AppState) -> Self {
        let mut page = Self::new(state);
        match NfsKlldapConfig::load_lenient(&state.config_path) {
            Ok(cfg) => {
                if cfg.standalone {
                    page.use_klldap = "no".into();
                } else if !cfg.ldap_uri.trim().is_empty() {
                    page.use_klldap = "yes".into();
                }
                page.address = cfg.ldap_uri;
                page.account = cfg.sssd.ldap_default_bind_dn;
            }
            Err(e) => page.problems.form = Some(setup_file_error(&e.to_string())),
        }
        page
    }

    /// The page for a submitted form, without its passwords and its keytab.
    fn answering(state: &AppState, form: &SetupForm) -> Self {
        Self {
            use_klldap: form.use_klldap.clone(),
            address: form.address.trim().to_string(),
            account: form.account.trim().to_string(),
            certificate: CertificateBox::as_submitted(form),
            refused: true,
            ..Self::new(state)
        }
    }
}

fn keytab_name(keytab: &KeytabView, realm: &str) -> String {
    if realm.is_empty() {
        return String::new();
    }
    keytab.expected.first().cloned().unwrap_or_default()
}

fn render(page: &impl Template) -> Html<String> {
    Html(page.render().unwrap())
}

fn setup_file_error(why: &str) -> String {
    format!(
        "The setup file has an error, so this page left it as it is. Correct the file, or delete \
         it and start the container again. ({why})"
    )
}

fn stopped() -> Response {
    let text = "Something went wrong on this server. The container's log has the reason.\n";
    (StatusCode::INTERNAL_SERVER_ERROR, text).into_response()
}

/// GET /setup.
pub async fn setup_page(State(state): State<AppState>) -> Response {
    match tokio::task::spawn_blocking(move || render(&SetupPage::open(&state))).await {
        Ok(page) => page.into_response(),
        Err(_) => stopped(),
    }
}

/// GET /setup/1, /setup/2 and /setup/3, the pages of version 1.0.
pub async fn old_setup_page() -> Redirect {
    Redirect::to("/setup")
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(crate) struct CheckForm {
    address: String,
}

/// The answer to the Check button.
#[derive(Template)]
#[template(path = "setup_check.html")]
struct CheckAnswer {
    certificate: CertificateBox,
    keytab_name: String,
}

/// POST /setup/check — looks for KLLDAP at the address and shows its
/// certificate. Takes no password and saves nothing.
pub async fn check_address(
    State(state): State<AppState>,
    Form(form): Form<CheckForm>,
) -> Response {
    let checked = tokio::task::spawn_blocking(move || {
        let mut answer = CheckAnswer {
            certificate: CertificateBox::default(),
            keytab_name: String::new(),
        };
        let cfg = read_setup_file(&state.config_path).and_then(|mut doc| {
            set_address(&mut doc, &form.address)?;
            parse(&doc)
        });
        match cfg {
            Ok(cfg) => {
                let (host, _) = keytab::server_names(&state.config_path);
                let realm = realm_of(&cfg);
                let keytab =
                    keytab::look_at(&state.config_path, &state.setup.keytab_path, &host, &realm);
                answer.keytab_name = keytab_name(&keytab, &realm);
                answer.certificate = CertificateBox::look(&cfg, "");
            }
            Err(why) => answer.certificate.problem = Some(why),
        }
        render(&answer)
    });
    match checked.await {
        Ok(answer) => answer.into_response(),
        Err(_) => stopped(),
    }
}

/// The realm that is set, or the one KLLDAP's address gives.
fn realm_of(cfg: &NfsKlldapConfig) -> String {
    let set = cfg.kerberos.realm.as_deref().map(str::trim).filter(|r| !r.is_empty());
    set.map(str::to_string)
        .or_else(|| derive_realm_from_uri(&cfg.ldap_uri))
        .unwrap_or_default()
}

enum Refused {
    /// Another browser finished setup first.
    Finished,
    Page(Box<SetupPage>),
}

/// POST /setup — the whole first run in one step.
pub async fn finish_setup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<SetupForm>,
) -> Response {
    let work = state.clone();
    // One task, so that a browser that goes away cannot stop it half way.
    match tokio::task::spawn_blocking(move || submit(&work, &form)).await {
        // Only who has just chosen the password is signed in with it.
        Ok(Ok(new_password)) => {
            super::end_first_run(&state, &headers, "/setup-complete", new_password)
        }
        Ok(Err(Refused::Finished)) => super::setup_closed(),
        Ok(Err(Refused::Page(page))) => {
            (StatusCode::BAD_REQUEST, render(&*page)).into_response()
        }
        Err(_) => stopped(),
    }
}

/// Checks the whole form, then saves it. True when it set the localhost
/// password. Blocking.
fn submit(state: &AppState, form: &SetupForm) -> Result<bool, Refused> {
    let _one_at_a_time = state.setup.saving.lock().unwrap_or_else(|p| p.into_inner());
    if state.setup.finished() {
        return Err(Refused::Finished);
    }
    let mut page = SetupPage::answering(state, form);
    let ready = if page.folder_not_kept || page.folder_read_only {
        None
    } else {
        check(state, form, &mut page)
    };
    let new_password = page.needs_password;
    let saved = ready.is_some_and(|ready| match save(state, form, &ready, new_password) {
        Ok(()) => true,
        Err(why) => {
            page.problems.form = Some(why);
            false
        }
    });
    if saved {
        Ok(new_password)
    } else {
        Err(Refused::Page(Box::new(page)))
    }
}

/// Everything the form asks for, checked and ready to be written.
pub(super) struct Ready {
    pub setup_file: String,
    pub keytab: Option<CheckedKeytab>,
}

/// The setup file last: it makes the supervisor start the services, which read
/// the keytab. When it cannot be written, setup simply stays open.
pub(super) fn save(
    state: &AppState,
    form: &SetupForm,
    ready: &Ready,
    new_password: bool,
) -> Result<(), String> {
    let uploaded_path = nfs_klldap_config::uploaded_keytab_path(&state.config_path);
    let prev_keytab = ready
        .keytab
        .as_ref()
        .and_then(|_| std::fs::read(&uploaded_path).ok());
    let mut stored_keytab = false;
    if let Some(keytab) = &ready.keytab {
        keytab::store_at(&state.config_path, &state.setup.keytab_path, keytab)?;
        stored_keytab = true;
    }
    if new_password {
        if let Err(e) = state.auth.set_simple_password(&form.webui_password) {
            if stored_keytab {
                rollback_uploaded_keytab(&uploaded_path, &state.setup.keytab_path, prev_keytab.as_deref());
            }
            return Err(e);
        }
    }
    let saved = save_config_text(&state.config_path, &ready.setup_file).and_then(|_notes| {
        if state.setup.finished() {
            Ok(())
        } else {
            Err("The settings were saved, but this server cannot start with them. The \
                 container's log has the reason."
                .into())
        }
    });
    if saved.is_err() {
        if new_password {
            // The page asks for it again.
            state.auth.remove_simple_password();
        }
        if stored_keytab {
            rollback_uploaded_keytab(&uploaded_path, &state.setup.keytab_path, prev_keytab.as_deref());
        }
    }
    saved?;
    if let Err(e) = state.reload_config_after_setup() {
        eprintln!("WARN: could not load the new setup file: {e}");
    }
    Ok(())
}

fn rollback_uploaded_keytab(uploaded: &Path, system: &Path, previous: Option<&[u8]>) {
    match previous {
        Some(bytes) => {
            let _ = nfs_klldap_config::atomic_write_secret(uploaded, bytes);
        }
        None => {
            if std::fs::read_link(system).is_ok_and(|to| to == uploaded) {
                let _ = std::fs::remove_file(system);
            }
            let _ = std::fs::remove_file(uploaded);
        }
    }
}

/// Puts every problem on the page. Writes nothing.
fn check(state: &AppState, form: &SetupForm, page: &mut SetupPage) -> Option<Ready> {
    if page.needs_password {
        page.problems.webui_password =
            crate::auth::password_problem(&form.webui_password).map(str::to_string);
    } else if !form.webui_password.is_empty() {
        page.problems.webui_password =
            Some("The account localhost already has a password. Leave this field empty.".into());
    }
    let mut doc = match read_setup_file(&state.config_path) {
        Ok(doc) => doc,
        Err(why) => {
            page.problems.form = Some(why);
            return None;
        }
    };
    match form.use_klldap.as_str() {
        "yes" => check_with_klldap(state, form, page, doc),
        "no" => {
            doc["standalone"] = toml_edit::value(true);
            if let Err(why) = load_strictly(&doc) {
                page.problems.form = Some(why);
            }
            page.problems.none().then(|| Ready {
                setup_file: doc.to_string(),
                keytab: None,
            })
        }
        _ => {
            page.problems.choice = Some("Choose Yes or No.".into());
            None
        }
    }
}

fn check_with_klldap(
    state: &AppState,
    form: &SetupForm,
    page: &mut SetupPage,
    mut doc: DocumentMut,
) -> Option<Ready> {
    let account = form.account.trim();
    if account.is_empty() {
        page.problems.account = Some("Enter the account this server uses in KLLDAP.".into());
    }
    if form.account_password.trim().is_empty() {
        page.problems.account_password = Some("Enter the account's password.".into());
    }
    match set_address(&mut doc, &form.address) {
        Ok(address) => page.address = address,
        Err(why) => page.problems.address = Some(why),
    }
    if !page.problems.none() {
        return None;
    }

    // Check any uploaded keytab first so its realm is known before strict
    // validation (useful when ldap_uri is a single-label host with no explicit
    // [kerberos] realm).
    let (host, _) = keytab::server_names(&state.config_path);
    let explicit_realm = keytab::explicit_realm_with_source(&state.config_path);
    let hint_realm = explicit_realm
        .as_ref()
        .map(|(r, _)| r.clone())
        .or_else(|| derive_realm_from_uri(&page.address))
        .unwrap_or_default();
    let mut keytab = None;
    if !form.keytab.trim().is_empty() {
        match keytab::check_upload_for_realm(
            &form.keytab,
            &host,
            &hint_realm,
            explicit_realm.as_ref().map(|(r, s)| (r.as_str(), *s)),
        ) {
            Ok(checked) => keytab = Some(checked),
            Err(why) => page.problems.keytab = Some(why),
        }
    }
    if !page.problems.none() {
        return None;
    }

    // The same strict load as at every start, for what it derives.
    set_account(&mut doc, account, &form.account_password);
    let derived = match load_strictly(&doc) {
        Ok(cfg) => cfg,
        Err(why) => {
            page.problems.form = Some(why);
            return None;
        }
    };
    let base = derived.sssd.ldap_user_search_base.as_deref().unwrap_or_default();
    let dn = account_dn(account, base);
    set_account(&mut doc, &dn, &form.account_password);
    note_container_settings(&derived, page, [account, dn.as_str()], &form.account_password);

    let realm = realm_of(&derived);
    page.keytab = keytab::look_at(&state.config_path, &state.setup.keytab_path, &host, &realm);
    page.keytab_name = keytab_name(&page.keytab, &realm);
    if !page.problems.none() {
        return None;
    }

    // First the certificate, then the password.
    let accepted = parse(&doc).map(|cfg| accept_certificate(&cfg, form));
    let checked = match accepted {
        Ok((Some(decision), shown)) => {
            page.certificate = shown;
            certificate::apply_decision(&mut doc, &decision).and_then(|()| parse(&doc))
        }
        Ok((None, shown)) => {
            page.certificate = shown;
            return None;
        }
        Err(why) => Err(why),
    };
    let mut cfg = match checked {
        Ok(cfg) => cfg,
        Err(why) => {
            page.problems.form = Some(why);
            return None;
        }
    };
    if cfg.sssd.ldap_user_search_base.is_none() {
        cfg.sssd.ldap_user_search_base = derived.sssd.ldap_user_search_base.clone();
    }
    if cfg.sssd.ldap_group_search_base.is_none() {
        cfg.sssd.ldap_group_search_base = derived.sssd.ldap_group_search_base.clone();
    }
    if !checks_certificate(&cfg) {
        page.problems.address =
            Some("KLLDAP's certificate could not be checked, so the password was not sent.".into());
        return None;
    }
    if let Err(problem) = check_ldap_bind(&cfg) {
        note_bind_problem(&problem, page, account, &dn);
        return None;
    }
    Some(Ready {
        setup_file: doc.to_string(),
        keytab,
    })
}

/// The decision about KLLDAP's certificate, and what the page shows of it.
/// Without a decision, that says what the admin has to do first.
fn accept_certificate(cfg: &NfsKlldapConfig, form: &SetupForm) -> (Option<Decision>, CertificateBox) {
    let pasted = !form.certificate_pem.trim().is_empty();
    let mut shown = if pasted {
        CertificateBox::as_submitted(form)
    } else {
        CertificateBox::look(cfg, &form.certificate_sha256)
    };
    if pasted || shown.in_order.is_some() || shown.confirmed {
        let decided =
            certificate::decide(cfg, &form.certificate_sha256, &form.certificate_pem);
        return match decided {
            Ok(decision) => (Some(decision), shown),
            Err(why) => {
                shown.problem = Some(why);
                (None, shown)
            }
        };
    }
    if shown.fingerprint.is_some() {
        shown.problem = Some(if form.certificate_sha256.trim().is_empty() {
            "Look at the fingerprint below and confirm it.".into()
        } else {
            "KLLDAP now shows another certificate than before. Look at the new fingerprint.".into()
        });
    } else if shown.needs_authority {
        shown.problem = Some("Paste the certificate of the authority below.".into());
    }
    (None, shown)
}

fn checks_certificate(cfg: &NfsKlldapConfig) -> bool {
    let s = &cfg.sssd;
    let (unchecked, start_tls) = ldap_tls_policy(
        &cfg.ldap_uri,
        s.ldap_tls_reqcert.as_deref(),
        s.tls_ca_file().as_deref(),
        s.ldap_id_use_start_tls,
    );
    !unchecked && (start_tls || cfg.ldap_uri.trim().to_ascii_lowercase().starts_with("ldaps://"))
}

fn normalize_ldap_uri_for_compare(uri: &str) -> String {
    let trimmed = uri.trim().trim_end_matches('/').to_ascii_lowercase();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return trimmed;
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    let has_port = if let Some(after) = authority.strip_prefix('[') {
        after.contains("]:")
    } else {
        authority.contains(':')
    };
    if has_port {
        format!("{scheme}://{authority}")
    } else if scheme == "ldaps" {
        format!("{scheme}://{authority}:636")
    } else if scheme == "ldap" {
        format!("{scheme}://{authority}:389")
    } else {
        format!("{scheme}://{authority}")
    }
}

/// Settings in the container's environment win over the setup file, so the
/// page must not test one thing and the services then use another.
fn note_container_settings(
    derived: &NfsKlldapConfig,
    page: &mut SetupPage,
    accounts: [&str; 2],
    password: &str,
) {
    let other = |what: &str| {
        Some(format!(
            "The container settings give another {what}, and they win. Enter the same one here, \
             or remove it there and start the container again."
        ))
    };
    if normalize_ldap_uri_for_compare(&derived.ldap_uri)
        != normalize_ldap_uri_for_compare(&page.address)
    {
        page.problems.address = other("address (NFS_KLLDAP_LDAP_URI)");
    }
    if !accounts.contains(&derived.sssd.ldap_default_bind_dn.as_str()) {
        page.problems.account = other("account (NFS_KLLDAP_SSSD_LDAP_DEFAULT_BIND_DN or NFS_KLLDAP_LLDAP_USER)");
    }
    if derived.sssd.ldap_default_authtok != password {
        page.problems.account_password =
            other("password (NFS_KLLDAP_SSSD_LDAP_DEFAULT_AUTHTOK or NFS_KLLDAP_LLDAP_PW)");
    }
}

fn note_bind_problem(problem: &BindProblem, page: &mut SetupPage, account: &str, dn: &str) {
    let text = bind_problem_text(problem);
    match problem {
        BindProblem::NoPassword => page.problems.account_password = Some(text),
        BindProblem::NotAccepted if dn != account => {
            page.problems.account = Some(format!("{text} This server tried it as {dn}. If the account is in another part of KLLDAP, enter its full name, like uid=nfs_bind,ou=service,dc=example,dc=com."));
        }
        BindProblem::NotAccepted | BindProblem::CannotReadDirectory | BindProblem::Refused { .. } => {
            page.problems.account = Some(text);
        }
        BindProblem::Certificate(CertRefusal::UnknownIssuer) => {
            page.problems.address =
                Some("KLLDAP's certificate was not accepted this time. Press Check again.".into());
        }
        BindProblem::Certificate(_) | BindProblem::Unreachable(_) => {
            page.problems.address = Some(text);
        }
    }
}

fn read_setup_file(path: &Path) -> Result<DocumentMut, String> {
    std::fs::read_to_string(path)
        .map_err(|e| format!("The setup file {} cannot be read: {e}", path.display()))?
        .parse::<DocumentMut>()
        .map_err(|e| setup_file_error(&e.to_string()))
}

fn parse(doc: &DocumentMut) -> Result<NfsKlldapConfig, String> {
    NfsKlldapConfig::parse_str("nfs-klldap.conf", &doc.to_string())
        .map_err(|e| setup_file_error(&e.to_string()))
}

/// Loads the new text as every start does, with the container's settings.
fn load_strictly(doc: &DocumentMut) -> Result<NfsKlldapConfig, String> {
    let mut cfg = parse(doc)?;
    cfg.validate_and_derive()
        .map_err(|e| format!("Not saved. The setup file needs a correction first: {e}"))?;
    Ok(cfg)
}

/// Puts KLLDAP's address into the setup file and returns it in full. The
/// certificate is always checked from here on.
fn set_address(doc: &mut DocumentMut, typed: &str) -> Result<String, String> {
    let sssd = doc.get("sssd");
    let start_tls = sssd
        .and_then(|s| s.get("ldap_id_use_start_tls"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let address = full_address(typed, start_tls)?;
    doc["ldap_uri"] = toml_edit::value(address.as_str());
    doc.remove("standalone");
    if let Some(sssd) = doc.get_mut("sssd").and_then(|s| s.as_table_like_mut()) {
        sssd.remove("ldap_tls_reqcert");
    }
    Ok(address)
}

fn set_account(doc: &mut DocumentMut, dn: &str, password: &str) {
    let sssd = doc.entry("sssd").or_insert(toml_edit::table());
    if let Some(sssd) = sssd.as_table_like_mut() {
        sssd.insert("ldap_default_bind_dn", toml_edit::value(dn));
        sssd.insert("ldap_default_authtok", toml_edit::value(password));
    }
}

/// KLLDAP's address in full. A bare name gets ldaps:// and KLLDAP's port, and
/// so does the address of its web page.
fn full_address(typed: &str, start_tls: bool) -> Result<String, String> {
    const NOT_A_NAME: &str = "Enter KLLDAP's address like this: klldap.example.com";
    let typed = typed.trim().to_ascii_lowercase();
    let (scheme, rest) = typed.split_once("://").unwrap_or(("ldaps", typed.as_str()));
    let rest = rest.split('/').next().unwrap_or_default();
    let (name, port) = match rest.split_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (rest, None),
    };
    let (scheme, port) = match scheme {
        "ldaps" => ("ldaps", port),
        "ldap" if start_tls => ("ldap", port),
        "ldap" => {
            return Err("An address with ldap:// is not encrypted, so others on the network \
                        could read the password. Enter only the name."
                .into())
        }
        // The web page has a port of its own.
        "http" | "https" => ("ldaps", None),
        _ => return Err(NOT_A_NAME.into()),
    };
    if host_is_ip(rest) || host_is_ip(name) {
        return Err("Enter KLLDAP's name, not its IP address. Kerberos and the certificate need \
                    the name."
            .into());
    }
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || ".-".contains(c)) {
        return Err(NOT_A_NAME.into());
    }
    let port = match port {
        Some(port) => port.parse::<u16>().map_err(|_| NOT_A_NAME)?,
        None if scheme == "ldap" => KLLDAP_LDAP_PORT,
        None => KLLDAP_LDAPS_PORT,
    };
    Ok(format!("{scheme}://{name}:{port}"))
}

/// A plain name becomes the account of that name below ou=people, where
/// KLLDAP keeps its users.
fn account_dn(account: &str, user_base: &str) -> String {
    if account.contains('=') {
        return account.to_string();
    }
    let name = ldap3::dn_escape(account);
    if user_base.to_ascii_lowercase().starts_with("ou=") {
        format!("uid={name},{user_base}")
    } else {
        format!("uid={name},ou=people,{user_base}")
    }
}

#[derive(Template)]
#[template(path = "setup_complete.html")]
struct SetupCompletePage {
    /// KLLDAP is in use, but there is no good keytab yet.
    needs_keytab: bool,
    current_user: Option<String>,
    keytab_alert: Option<String>,
}

/// GET /setup-complete — waits for the services, then leads to the first share.
pub async fn setup_complete(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Html<String>, Redirect> {
    let user = super::require_auth(&state, &headers).await?;
    let needs_keytab = tokio::task::spawn_blocking(move || {
        let (host, realm) = keytab::server_names(&state.config_path);
        let view = keytab::look_at(&state.config_path, &state.setup.keytab_path, &host, &realm);
        state.directory_in_use()
            && (view.place == KeytabPlace::Missing || view.problem.is_some())
    })
    .await
    .unwrap_or(false);
    Ok(render(&SetupCompletePage {
        needs_keytab,
        current_user: Some(user.0),
        keytab_alert: None,
    }))
}

#[derive(Serialize)]
struct SetupStatus {
    setup: &'static str,
    services: &'static str,
}

/// GET /setup/status — for scripts and the page that waits. Open to everybody,
/// so it says nothing more.
pub async fn setup_status(State(state): State<AppState>) -> impl IntoResponse {
    // Not finished at start: the services come up now, and this process is
    // replaced once they have.
    let running = state.setup.finished_at_start && (state.host_nfs_mode || nfs_answers().await);
    let status = SetupStatus {
        setup: if state.setup.finished() { "finished" } else { "needed" },
        services: if running { "running" } else { "starting" },
    };
    ([(CACHE_CONTROL, "no-store")], Json(status))
}

async fn nfs_answers() -> bool {
    let connect = tokio::net::TcpStream::connect(("127.0.0.1", 2049));
    tokio::time::timeout(Duration::from_millis(500), connect)
        .await
        .is_ok_and(|answer| answer.is_ok())
}

// ---------- Tests on the settings page ----------

#[derive(Serialize)]
pub(crate) struct SetupTestResponse {
    pub(crate) ok: bool,
    pub(crate) message: Option<String>,
    pub(crate) error: Option<String>,
    /// Plain text with <strong> headings. The pages insert it as HTML, so it
    /// is escaped here, in every answer that has one.
    #[serde(serialize_with = "serialize_transcript")]
    pub(crate) log: Option<String>,
}

fn serialize_transcript<S: serde::Serializer>(
    log: &Option<String>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    log.as_deref().map(transcript_html).serialize(serializer)
}

#[derive(Deserialize)]
pub(crate) struct LdapUriForm {
    pub ldap_uri: String,
}

#[derive(Deserialize)]
pub(crate) struct BindForm {
    pub ldap_default_bind_dn: String,
    pub ldap_default_authtok: String,
}

pub(crate) fn read_ldap_uri_from_disk(path: &Path) -> String {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| {
            let doc: toml_edit::DocumentMut = raw.parse().ok()?;
            doc.get("ldap_uri")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_default()
}

pub(crate) fn validate_ldap_uri(uri: &str) -> Result<&str, String> {
    let uri = uri.trim();
    if uri.is_empty() || !nfs_klldap_config::has_ldap_scheme(uri) {
        return Err("ldap_uri must start with ldap:// or ldaps://".into());
    }
    if host_is_ip(&extract_host_from_uri(uri)) {
        return Err("ldap_uri must use a DNS hostname, not an IP address.".into());
    }
    Ok(uri)
}

/// Bind probe + formatted transcript for a loaded config.
fn bind_probe(cfg: &NfsKlldapConfig) -> (Result<(), String>, String) {
    let result = check_ldap_bind(cfg).map_err(|p| bind_problem_text(&p));
    let log = format_bind_probe(cfg, result.clone());
    (result, log)
}

/// Binds to the saved ldap_uri. `pw: None` uses the stored password.
pub(crate) fn run_bind_probe_blocking(
    config_path: &Path,
    dn: &str,
    pw: Option<&str>,
) -> (Result<(), String>, String) {
    // Lenient load: the account may not be in the file yet, and the strict one
    // would refuse the file for that.
    let mut cfg = match NfsKlldapConfig::load_lenient(config_path) {
        Ok(c) => c,
        Err(e) => {
            let log = format!(
                "<strong>Command</strong>\n(load config failed)\n\n<strong>Status</strong>\n{e}"
            );
            return (Err(e.to_string()), log);
        }
    };
    if cfg.ldap_uri.trim().is_empty() {
        let msg = "ldap_uri is not set. Enter it and save first.".to_string();
        let log =
            format!("<strong>Command</strong>\n(validation)\n\n<strong>Status</strong>\n{msg}");
        return (Err(msg), log);
    }
    cfg.sssd.ldap_default_bind_dn = dn.trim().to_string();
    if let Some(pw) = pw {
        cfg.sssd.ldap_default_authtok = pw.to_string();
    }
    bind_probe(&cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_name_is_enough_as_the_address() {
        for (typed, expected) in [
            ("klldap.example.com", "ldaps://klldap.example.com:6360"),
            (" KLLDAP.example.com ", "ldaps://klldap.example.com:6360"),
            ("klldap.example.com:636", "ldaps://klldap.example.com:636"),
            ("ldaps://klldap.example.com", "ldaps://klldap.example.com:6360"),
            ("ldaps://klldap.example.com:636/", "ldaps://klldap.example.com:636"),
            // Copied from the browser: the web page has another port.
            ("https://klldap.example.com:17170/users", "ldaps://klldap.example.com:6360"),
        ] {
            assert_eq!(full_address(typed, false).as_deref(), Ok(expected), "{typed}");
        }
        for typed in ["", "://", "klldap example", "klldap.example.com:ldaps", "ftp://klldap.test"] {
            let why = full_address(typed, false).unwrap_err();
            assert!(why.contains("like this: klldap.example.com"), "{typed}: {why}");
        }
        for typed in ["192.0.2.5", "ldaps://192.0.2.5:6360", "[2001:db8::5]", "2001:db8::5"] {
            let why = full_address(typed, false).unwrap_err();
            assert!(why.contains("not its IP address"), "{typed}: {why}");
        }
    }

    #[test]
    fn an_address_without_encryption_needs_starttls() {
        let why = full_address("ldap://klldap.test", false).unwrap_err();
        assert!(why.contains("not encrypted"), "{why}");
        let address = full_address("ldap://klldap.test", true);
        assert_eq!(address.as_deref(), Ok("ldap://klldap.test:3890"));
    }

    #[test]
    fn a_plain_name_becomes_the_full_account() {
        let base = "dc=example,dc=com";
        assert_eq!(account_dn("nfs-server", base), "uid=nfs-server,ou=people,dc=example,dc=com");
        assert_eq!(
            account_dn("nfs-server", "ou=people,dc=example,dc=com"),
            "uid=nfs-server,ou=people,dc=example,dc=com"
        );
        let full = "cn=reader,dc=other";
        assert_eq!(account_dn(full, base), full);
        // A comma in the name does not start a new part.
        assert_eq!(account_dn("a,b", base).matches(',').count(), 3);
    }

    #[test]
    fn a_new_address_turns_the_certificate_check_on_again() {
        let mut doc: DocumentMut = "standalone = true\n[sssd]\nldap_tls_reqcert = \"never\"\n"
            .parse()
            .unwrap();
        let address = set_address(&mut doc, "klldap.test").unwrap();
        assert_eq!(address, "ldaps://klldap.test:6360");
        let text = doc.to_string();
        assert!(!text.contains("standalone") && !text.contains("reqcert"), "{text}");
    }

    #[test]
    fn validate_ldap_uri_requires_ldap_scheme_and_dns_hostname() {
        assert_eq!(validate_ldap_uri(" ldaps://kl.example:6360 "), Ok("ldaps://kl.example:6360"));
        assert!(validate_ldap_uri("ldap://kl.example").is_ok());
        assert!(validate_ldap_uri("").is_err());
        assert!(validate_ldap_uri("http://kl.example").is_err());
        assert!(validate_ldap_uri("ldaps://10.0.0.5:636").is_err(), "IP hosts break Kerberos rDNS");
    }

    #[test]
    fn bind_probe_runs_on_a_config_without_an_account() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nfs-klldap.conf");
        std::fs::write(&path, "ldap_uri = \"ldap://127.0.0.1:9\"\n").unwrap();
        let (result, log) =
            run_bind_probe_blocking(&path, "uid=admin,ou=people,dc=x,dc=com", Some("pw"));
        assert!(log.contains("Sign in to ldap://127.0.0.1:9 as uid=admin"), "{log}");
        let err = result.unwrap_err();
        assert!(!err.contains("is required"), "the strict load must not get in the way: {err}");
    }

    #[test]
    fn bind_probe_reports_a_missing_address_clearly() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nfs-klldap.conf");
        std::fs::write(&path, "").unwrap();
        let (result, _log) = run_bind_probe_blocking(&path, "uid=admin", Some("pw"));
        assert!(result.unwrap_err().contains("ldap_uri is not set"));
    }

    #[test]
    fn ldap_uri_env_comparison_ignores_case_trailing_slash_and_default_port() {
        assert_eq!(
            normalize_ldap_uri_for_compare("LDAPS://KLLDAP.Test:6360/"),
            normalize_ldap_uri_for_compare("ldaps://klldap.test:6360")
        );
        assert_eq!(
            normalize_ldap_uri_for_compare("ldaps://klldap.test"),
            normalize_ldap_uri_for_compare("ldaps://klldap.test:636")
        );
        assert_ne!(
            normalize_ldap_uri_for_compare("ldaps://klldap.test"),
            normalize_ldap_uri_for_compare("ldaps://klldap.test:6360")
        );
    }

    #[test]
    fn a_password_is_sent_only_where_the_certificate_is_checked() {
        let cfg = |uri: &str, reqcert: Option<&str>, start_tls| NfsKlldapConfig {
            ldap_uri: uri.into(),
            sssd: nfs_klldap_config::SssdSection {
                ldap_tls_reqcert: reqcert.map(str::to_string),
                ldap_id_use_start_tls: start_tls,
                ..Default::default()
            },
            ..Default::default()
        };
        for uri in ["ldaps://klldap.test:6360", "LDAPS://klldap.test:6360", "Ldaps://klldap.test"] {
            assert!(checks_certificate(&cfg(uri, Some("demand"), None)), "{uri}");
            assert!(!checks_certificate(&cfg(uri, Some("never"), None)), "{uri}, check off");
        }
        assert!(!checks_certificate(&cfg("ldap://klldap.test:3890", None, None)));
        assert!(checks_certificate(&cfg("ldap://klldap.test:3890", None, Some(true))));
    }
}
