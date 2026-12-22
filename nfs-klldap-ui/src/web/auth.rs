//! Login handlers, session cookies, and require_auth redirects.

use askama::Template;
use axum::{
    body::Body,
    extract::{ConnectInfo, Form, Query, State},
    http::{
        header::{CACHE_CONTROL, COOKIE, REFERRER_POLICY, RETRY_AFTER, SET_COOKIE},
        HeaderMap, HeaderValue, Method, Request, StatusCode,
    },
    middleware::Next,
    response::{Html, IntoResponse, Redirect, Response},
};
use cookie::{Cookie, SameSite};
use serde::Deserialize;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use crate::ldap::MembershipError;
use crate::setup_access::SETUP_COOKIE_TTL;
use crate::sign_in::SignInError;

const SESSION_COOKIE: &str = "session";
/// Given for the setup link; opens the first-run routes and nothing else.
const SETUP_COOKIE: &str = "setup";
/// Counts wrong setup links in the throttle. No user name starts with a NUL.
const SETUP_LINK_TRIES: &str = "\0setup link";

/// Login page template (first-run or normal).
#[derive(Template)]
#[template(path = "login.html")]
pub(crate) struct LoginTemplate {
    pub error: Option<String>,
    pub current_user: Option<String>,
    /// The form that creates the localhost password, instead of the sign-in form.
    pub first_run: bool,
    /// False on a standalone server, where only localhost can sign in.
    pub directory: bool,
    /// The setup link is still needed to give localhost a password.
    pub no_local_password: bool,
    pub admin_group: String,
    pub keytab_alert: Option<String>,
}

fn render_login(state: &super::AppState, first_run: bool, error: Option<String>) -> Html<String> {
    let page = LoginTemplate {
        error,
        current_user: None,
        first_run,
        directory: state.directory_in_use(),
        no_local_password: !state.auth.has_simple_password(),
        admin_group: state.auth.admin_group().to_string(),
        keytab_alert: None,
    };
    Html(page.render().unwrap())
}

/// The page that asks for the setup link.
#[derive(Template)]
#[template(path = "setup_token.html")]
pub(crate) struct SetupTokenTemplate {
    pub error: Option<String>,
    /// Somebody can already sign in here, so the link is not the only way.
    pub can_sign_in: bool,
    pub current_user: Option<String>,
    pub keytab_alert: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct SetupTokenForm {
    token: String,
}

/// Shared form for both normal login and first-run setup.
#[derive(Deserialize)]
pub(crate) struct LoginForm {
    pub username: String,
    pub password: String,
}

/// Deserializes login-page query params including error codes from redirects.
#[derive(Deserialize, Default)]
pub(crate) struct LoginQuery {
    /// Carry the error query value from a require_auth redirect.
    error: Option<String>,
}

/// Renders the login page and surfaces error query values from redirects.
pub async fn login_page(
    State(state): State<super::AppState>,
    headers: HeaderMap,
    Query(q): Query<LoginQuery>,
) -> impl IntoResponse {
    if validate_session_in_headers(&state, &headers).is_some() {
        return Redirect::to("/").into_response();
    }
    let mut first_run = false;
    if !state.auth.has_simple_password() {
        if !state.setup.finished() {
            return Redirect::to("/setup").into_response();
        }
        // The setup link leads to the form for the localhost password. Without
        // it, KLLDAP's admins sign in as always.
        first_run = has_setup_proof(&state, &headers);
        if !first_run && !state.directory_in_use() {
            return Redirect::to("/setup-token").into_response();
        }
    }
    let error = login_error_message(first_run, q.error.as_deref());
    render_login(&state, first_run, error).into_response()
}

/// The address the browser connects from, for the throttle. A proxy on this
/// machine connects from loopback and adds the browser's address at the end of
/// X-Forwarded-For. From anywhere else that header proves nothing.
fn client_address(peer: Option<ConnectInfo<SocketAddr>>, headers: &HeaderMap) -> Option<IpAddr> {
    let peer = peer?.0.ip().to_canonical();
    if !peer.is_loopback() {
        return Some(peer);
    }
    let forwarded = headers
        .get_all("x-forwarded-for")
        .iter()
        .next_back()
        .and_then(|v| v.to_str().ok())
        .and_then(|list| list.rsplit(',').next())
        .and_then(|last| last.trim().parse::<IpAddr>().ok());
    Some(forwarded.map_or(peer, |ip| ip.to_canonical()))
}

/// Answer for a try that came too soon, with the wait in a header for scripts.
fn too_soon(mut page: Response, wait: Duration) -> Response {
    *page.status_mut() = StatusCode::TOO_MANY_REQUESTS;
    page.headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from(whole_seconds(wait)));
    page
}

fn whole_seconds(wait: Duration) -> u64 {
    wait.as_secs() + u64::from(wait.subsec_nanos() > 0)
}

/// Checks the localhost password. Hashing is slow on purpose, so it runs off
/// the async threads.
pub(crate) async fn check_localhost_password(
    state: &super::AppState,
    password: String,
) -> Result<(), String> {
    let auth = state.auth.clone();
    tokio::task::spawn_blocking(move || auth.validate_simple_password("localhost", &password))
        .await
        .unwrap_or_else(|e| Err(format!("password check failed: {e}")))
}

/// Saves the localhost password, off the async threads for the same reason.
pub(crate) async fn store_localhost_password(
    state: &super::AppState,
    password: String,
) -> Result<(), String> {
    let auth = state.auth.clone();
    tokio::task::spawn_blocking(move || auth.set_simple_password(&password))
        .await
        .unwrap_or_else(|e| Err(format!("saving the password failed: {e}")))
}

fn render_sign_in_error(state: &super::AppState, error: String) -> Response {
    // Always the sign-in form: only a visitor with the setup link gets the one
    // that creates the localhost password.
    (StatusCode::UNAUTHORIZED, render_login(state, false, Some(error))).into_response()
}

/// Handles login POST, sets a session cookie on success, or re-renders.
pub async fn login(
    State(state): State<super::AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> impl IntoResponse {
    let username = form.username.trim();
    let password = &form.password;

    let client = client_address(peer, &headers);
    if let Err(wait) = state.tries.begin(client, username) {
        let error = format!(
            "Too many failed sign-ins for this user name from your address. \
             Wait {} seconds, then try again.",
            whole_seconds(wait)
        );
        return too_soon(render_sign_in_error(&state, error), wait);
    }

    let is_localhost = username.eq_ignore_ascii_case("localhost");
    let canonical_user = if is_localhost { "localhost" } else { username };

    let result: Result<(), String> = if is_localhost {
        check_localhost_password(&state, password.clone()).await
    } else if !state.directory_in_use() {
        Err("Only the account localhost can sign in on this server.".into())
    } else {
        let checked = if password.is_empty() {
            Err(SignInError::Refused("empty password".into()))
        } else {
            let l = state.lldap.read().await.clone();
            l.verify_user_is_admin(username, password, state.auth.admin_group())
                .await
        };
        checked.map_err(|e| {
            // The log gets the real reason. Debug form, so that no typed name
            // can start a line of its own.
            eprintln!("KLLDAP sign-in failed for {username:?}: {e:?}");
            if !matches!(e, SignInError::Refused(_)) {
                // Not a wrong guess, so it must not slow down the next try.
                state.tries.clear(client, username);
            }
            e.user_message()
        })
    };

    match result {
        Ok(()) => {
            state.tries.clear(client, username);
            // Drops stale session tokens from prior cookies after re-login.
            for old in cookie_values(&headers, SESSION_COOKIE) {
                state.auth.logout(&old);
            }
            let token = state.auth.create_privileged_session(canonical_user);
            let mut response_headers = HeaderMap::new();
            insert_session_cookie(&state, &headers, &mut response_headers, &token);

            warm_search_lists(&state);

            // Attach Set-Cookie explicitly on the Redirect (robust through.
            let mut response = Redirect::to("/").into_response();
            response.headers_mut().extend(response_headers);
            response
        }
        Err(e) => render_sign_in_error(&state, e),
    }
}

/// Loads the name lists for the permission editor, so its first search is quick.
fn warm_search_lists(state: &super::AppState) {
    if !state.directory_in_use() {
        return;
    }
    let lldap = state.lldap.clone();
    tokio::spawn(async move {
        let l = lldap.read().await.clone();
        let _ = l.list_users(None).await;
        let _ = l.list_groups(None).await;
    });
}

/// POST /setup-password: the localhost password on a host whose setup file is
/// already complete. During setup, the setup page sets it.
pub async fn setup_password(
    State(state): State<super::AppState>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> impl IntoResponse {
    if !state.setup.finished() {
        return Redirect::to("/setup").into_response();
    }
    if state.auth.has_simple_password() {
        let error = "The password has already been set. Sign in with it.".to_string();
        return (StatusCode::BAD_REQUEST, render_login(&state, false, Some(error))).into_response();
    }
    let has_setup_cookie = cookie_values(&headers, SETUP_COOKIE)
        .iter()
        .any(|c| state.setup_access.is_valid(c));
    if !has_setup_cookie {
        let Some(session_user) = validate_session_in_headers(&state, &headers) else {
            return setup_token_refused(&state);
        };
        if !session_user.eq_ignore_ascii_case("localhost") && state.directory_in_use() {
            let client = state.lldap.read().await.clone();
            if let Err(e) = client
                .verify_admin_group_membership_live(&session_user, state.auth.admin_group())
                .await
            {
                let error = format!("Admin verification failed — {e}");
                return (StatusCode::FORBIDDEN, render_login(&state, false, Some(error)))
                    .into_response();
            }
        }
    }
    match store_localhost_password(&state, form.password).await {
        Ok(()) => {
            warm_search_lists(&state);
            end_first_run(&state, &headers, "/?first_run=1", true)
        }
        Err(e) => (StatusCode::BAD_REQUEST, render_login(&state, true, Some(e))).into_response(),
    }
}

/// The first run is over: the setup link and its cookie stop working. With
/// `sign_in`, this browser goes on as localhost.
pub(crate) fn end_first_run(
    state: &super::AppState,
    headers: &HeaderMap,
    target: &str,
    sign_in: bool,
) -> Response {
    let mut cookies = HeaderMap::new();
    if sign_in {
        for old in cookie_values(headers, SESSION_COOKIE) {
            state.auth.logout(&old);
        }
        // Saved to the sidecar at once, so it outlives the restart that follows.
        let token = state.auth.create_privileged_session("localhost");
        insert_session_cookie(state, headers, &mut cookies, &token);
    }
    state.setup_access.finish();
    cookies.append(
        SET_COOKIE,
        build_cookie(state, headers, SETUP_COOKIE, "", SameSite::Lax, Duration::ZERO),
    );
    let mut response = Redirect::to(target).into_response();
    response.headers_mut().extend(cookies);
    response
}

/// True while the first run still has something to do.
fn first_run_open(state: &super::AppState) -> bool {
    !state.setup.finished() || !state.auth.has_simple_password()
}

/// Proof that the visitor runs this host: the setup cookie, or an admin's
/// session (a signed-in admin may do the setup again when the setup file is no
/// longer complete).
pub(crate) fn has_setup_proof(state: &super::AppState, headers: &HeaderMap) -> bool {
    cookie_values(headers, SETUP_COOKIE)
        .iter()
        .any(|cookie| state.setup_access.is_valid(cookie))
        || validate_session_in_headers(state, headers).is_some()
}

fn render_token_page(state: &super::AppState, status: StatusCode, error: Option<&str>) -> Response {
    let html = SetupTokenTemplate {
        error: error.map(str::to_string),
        can_sign_in: state.auth.has_simple_password()
            || (state.setup.finished() && state.directory_in_use()),
        current_user: None,
        keytab_alert: None,
    }
    .render()
    .unwrap();
    (status, Html(html)).into_response()
}

/// The one answer for a token that is wrong, empty or not there at all.
pub(crate) fn setup_token_refused(state: &super::AppState) -> Response {
    render_token_page(
        state,
        StatusCode::UNAUTHORIZED,
        Some("This setup link is missing or no longer valid. Use the last one in the container's log."),
    )
}

/// GET /setup-token — asks for the setup link when the browser came without it.
pub async fn setup_token_page(
    State(state): State<super::AppState>,
    headers: HeaderMap,
) -> Response {
    if !first_run_open(&state) {
        return Redirect::to("/login").into_response();
    }
    if has_setup_proof(&state, &headers) {
        return Redirect::to("/setup").into_response();
    }
    render_token_page(&state, StatusCode::OK, None)
}

/// POST /setup-token — the same exchange as the link, for a pasted link.
pub async fn enter_setup_token(
    State(state): State<super::AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    form: Option<Form<SetupTokenForm>>,
) -> Response {
    if !first_run_open(&state) {
        return super::setup_closed();
    }
    // A form without the field is answered like a wrong token.
    let token = form.map(|Form(f)| f.token).unwrap_or_default();
    exchange_token(&state, peer, &headers, &token)
}

/// Answers GET /setup?token=..., the link from the container log. Opening it
/// is the whole step. None for any other request, and once setup is finished.
pub(crate) fn open_setup_link(state: &super::AppState, req: &Request<Body>) -> Option<Response> {
    if req.method() != Method::GET || req.uri().path() != "/setup" || !first_run_open(state) {
        return None;
    }
    let Query(link) = Query::<SetupTokenForm>::try_from_uri(req.uri()).ok()?;
    if has_setup_proof(state, req.headers()) {
        // This browser is already in: an old link, reloaded after a restart,
        // must not stop it.
        return Some(leave_link(Redirect::to("/setup").into_response()));
    }
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().copied();
    Some(exchange_token(state, peer, req.headers(), &link.token))
}

/// Swaps the token for a short-lived cookie and leads on to /setup, so that
/// the token leaves the address bar.
fn exchange_token(
    state: &super::AppState,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: &HeaderMap,
    token: &str,
) -> Response {
    let client = client_address(peer, headers);
    let response = if let Err(wait) = state.tries.begin(client, SETUP_LINK_TRIES) {
        let error = format!(
            "Too many wrong setup links. Wait {} seconds, then try again.",
            whole_seconds(wait)
        );
        let page = render_token_page(state, StatusCode::TOO_MANY_REQUESTS, Some(&error));
        too_soon(page, wait)
    } else {
        match state.setup_access.exchange(token) {
            None => setup_token_refused(state),
            Some(cookie) => {
                state.tries.clear(client, SETUP_LINK_TRIES);
                let mut response = Redirect::to("/setup").into_response();
                // Lax: a link opened from a web page that shows the container
                // log must work at once, and Strict would drop the cookie there.
                let cookie = build_cookie(
                    state,
                    headers,
                    SETUP_COOKIE,
                    &cookie,
                    SameSite::Lax,
                    SETUP_COOKIE_TTL,
                );
                response.headers_mut().append(SET_COOKIE, cookie);
                response
            }
        }
    };
    leave_link(response)
}

/// The address of the request may carry the token: do not pass it on.
fn leave_link(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// POST /logout — clears the session server-side and the cookie.
pub async fn logout(State(state): State<super::AppState>, headers: HeaderMap) -> impl IntoResponse {
    for token in cookie_values(&headers, SESSION_COOKIE) {
        state.auth.logout(&token);
    }

    let mut h = HeaderMap::new();
    insert_session_clear_cookie(&state, &headers, &mut h);

    // Explicit attachment for consistency with the login success paths.
    let mut response = Redirect::to("/login").into_response();
    response.headers_mut().extend(h);
    response
}

/// Map ?error= query values to user-visible login messages.
fn login_error_message(first_run: bool, error: Option<&str>) -> Option<String> {
    let code = error?;
    // First-run visitors are not "logged out" suppress the Session-expired.
    if first_run && matches!(code, "session" | "required" | "auth") {
        return None;
    }
    Some(match code {
        "session" | "required" | "auth" => {
            "Your session has expired or you are not logged in. Please sign in again.".to_string()
        }
        other => format!("Authentication required: {}", other),
    })
}

/// Redirect target for unauthenticated users (context-aware first-run copy).
fn auth_failure_redirect(state: &super::AppState, headers: &HeaderMap) -> Redirect {
    if !state.auth.has_simple_password() {
        return Redirect::to("/login");
    }
    if had_session_cookie(headers) {
        Redirect::to("/login?error=session")
    } else {
        Redirect::to("/login")
    }
}

fn had_session_cookie(headers: &HeaderMap) -> bool {
    !cookie_values(headers, SESSION_COOKIE).is_empty()
}

fn insert_session_cookie(
    state: &super::AppState,
    req_headers: &HeaderMap,
    headers: &mut HeaderMap,
    token: &str,
) {
    // Max-Age mirrors the server-side session TTL so both expire together.
    let set = build_cookie(
        state,
        req_headers,
        SESSION_COOKIE,
        token,
        SameSite::Lax,
        state.auth.session_ttl(),
    );
    headers.append(SET_COOKIE, set);
}

fn insert_session_clear_cookie(
    state: &super::AppState,
    req_headers: &HeaderMap,
    headers: &mut HeaderMap,
) {
    let clear = build_cookie(
        state,
        req_headers,
        SESSION_COOKIE,
        "",
        SameSite::Lax,
        Duration::ZERO,
    );
    headers.append(SET_COOKIE, clear);
}

/// Chooses the cookie Secure flag and honors NFS_KLLDAP_WEBUI_COOKIE_SECURE.
fn effective_cookie_secure(state: &super::AppState, headers: &HeaderMap) -> bool {
    if let Ok(v) = std::env::var("NFS_KLLDAP_WEBUI_COOKIE_SECURE") {
        let v = v.trim().to_ascii_lowercase();
        return !(v == "0" || v == "false" || v == "off" || v == "no");
    }
    state.is_https(headers)
}

/// HttpOnly cookie for the whole site, with Secure when the browser uses https.
fn build_cookie(
    state: &super::AppState,
    req_headers: &HeaderMap,
    name: &str,
    value: &str,
    same_site: SameSite,
    max_age: Duration,
) -> HeaderValue {
    let mut cookie = Cookie::build((name, value))
        .http_only(true)
        .same_site(same_site)
        .path("/")
        .max_age(cookie::time::Duration::seconds(max_age.as_secs() as i64));
    if effective_cookie_secure(state, req_headers) {
        cookie = cookie.secure(true);
    }
    cookie.to_string().parse().expect("valid Set-Cookie")
}

/// All non-empty values of one cookie, oldest to newest. Browsers may send
/// each cookie in a header of its own over HTTP/2, so every header is read.
pub(super) fn cookie_values(headers: &HeaderMap, name: &str) -> Vec<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|header| header.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(key, _)| *key == name)
        .map(|(_, value)| value.trim_matches('"').to_string())
        .filter(|value| !value.is_empty())
        .collect()
}

/// Validates session cookies and prefers the most recently set token.
fn validate_session_in_headers(
    state: &super::AppState,
    headers: &HeaderMap,
) -> Option<String> {
    let tokens = cookie_values(headers, SESSION_COOKIE);
    for token in tokens.into_iter().rev() {
        if let Some(user) = state.auth.validate(&token) {
            return Some(user);
        }
    }
    None
}

/// Bearer token of the session that authenticated this request (newest valid
/// cookie) — for handlers that keep the acting session while invalidating
/// the user's others.
pub(crate) fn current_session_token(
    state: &super::AppState,
    headers: &HeaderMap,
) -> Option<String> {
    cookie_values(headers, SESSION_COOKIE)
        .into_iter()
        .rev()
        .find(|t| state.auth.validate(t).is_some())
}

/// Looks up an admin's membership again during a session: at most every few
/// minutes, and only before a request that changes something. When the
/// directory does not answer the session stays, so an outage locks nobody out.
pub(crate) async fn recheck_membership(
    State(state): State<super::AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let changes_something =
        !req.method().is_safe() && !matches!(req.uri().path(), "/login" | "/logout");
    let due = if changes_something {
        current_session_token(&state, req.headers())
            .and_then(|token| Some((state.auth.membership_due(&token)?, token)))
    } else {
        None
    };
    if let Some((user, token)) = due {
        if !state.directory_in_use() {
            eprintln!("Signed out {user:?}: this server no longer uses KLLDAP");
            state.auth.invalidate_sessions_for_user_except(&user, "");
            return next.run(req).await;
        }
        let client = state.lldap.read().await.clone();
        let answer = client
            .verify_admin_group_membership_live(&user, state.auth.admin_group())
            .await;
        match answer {
            Ok(()) => state.auth.membership_checked(&token, true),
            Err(MembershipError::Unknown(e)) => {
                eprintln!("WARN: could not look up the admin membership of {user:?}: {e}");
                state.auth.membership_checked(&token, false);
            }
            // The handler then answers as for an expired session.
            Err(MembershipError::NotMember(e)) => {
                eprintln!("Signed out {user:?}: {e}");
                state.auth.invalidate_sessions_for_user_except(&user, "");
            }
        }
    }
    next.run(req).await
}

// Auth guard helpers for protected routes.

#[derive(Clone)]
pub struct AuthUser(pub String);

/// Guards protected routes and ignores keytab_alert when authorizing access.
pub async fn require_auth(
    state: &super::AppState,
    headers: &HeaderMap,
) -> Result<AuthUser, Redirect> {
    if let Some(user) = validate_session_in_headers(state, headers) {
        return Ok(AuthUser(user));
    }
    Err(auth_failure_redirect(state, headers))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_every_value_of_a_cookie_in_order_skipping_empty_and_quotes() {
        // Duplicate session cookies happen after re-login; validation prefers the newest (last).
        let mut headers = HeaderMap::new();
        assert!(cookie_values(&headers, SESSION_COOKIE).is_empty());

        headers.append(
            COOKIE,
            HeaderValue::from_static("session=old; theme=dark; session=\"new\"; session="),
        );
        assert_eq!(cookie_values(&headers, SESSION_COOKIE), ["old", "new"]);

        // HTTP/2 browsers may split cookies over several headers.
        headers.append(COOKIE, HeaderValue::from_static("setup=abc"));
        headers.append(COOKIE, HeaderValue::from_static("session=newest"));
        assert_eq!(cookie_values(&headers, SESSION_COOKIE), ["old", "new", "newest"]);
        assert_eq!(cookie_values(&headers, SETUP_COOKIE), ["abc"]);
        assert!(cookie_values(&headers, "sess").is_empty());
    }
}
