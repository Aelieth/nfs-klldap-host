//! Requests that change something must come from a page of this WebUI.
//!
//! Browsers say where a request comes from: `Sec-Fetch-Site` over https, and
//! `Origin` for every POST. Scripts send neither, and pass.
//!
//! A reverse proxy may replace `Host`, so that it no longer matches the
//! `Origin` of our own pages. For that case each page leaves a marker cookie
//! that browsers do not attach to requests from other sites.

use axum::{
    body::Body,
    http::{
        header::{CONTENT_TYPE, HOST, ORIGIN, SET_COOKIE},
        HeaderMap, HeaderValue, Request, Response, StatusCode,
    },
    middleware::Next,
    response::IntoResponse,
};

use super::auth::cookie_values;

const MARKER: &str = "own-page";
const SET_MARKER: &str = "own-page=1; HttpOnly; SameSite=Strict; Path=/";
const SET_MARKER_SECURE: &str = "own-page=1; HttpOnly; SameSite=Strict; Path=/; Secure";
const SEC_FETCH_SITE: &str = "sec-fetch-site";

/// Refuses requests from other web pages, and sets the marker on our own.
pub(crate) async fn own_pages_only(req: Request<Body>, next: Next) -> Response<Body> {
    if !req.method().is_safe() {
        let authority = req.uri().authority().map(|a| a.as_str());
        if !from_own_page(req.headers(), authority) {
            return (
                StatusCode::FORBIDDEN,
                "Nothing was changed: this request did not come from a page of this WebUI. \
                 Reload the page and try again.\n",
            )
                .into_response();
        }
        return next.run(req).await;
    }

    // Browsers that send Sec-Fetch-Site never need the marker.
    let needs_marker = !req.headers().contains_key(SEC_FETCH_SITE)
        && cookie_values(req.headers(), MARKER).is_empty();
    let is_https = req
        .headers()
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.eq_ignore_ascii_case("https"))
        || req.uri().scheme_str() == Some("https");
    let mut res = next.run(req).await;
    let is_page = res
        .headers()
        .get(CONTENT_TYPE)
        .is_some_and(|ct| ct.as_bytes().starts_with(b"text/html"));
    if needs_marker && is_page {
        let val = if is_https { SET_MARKER_SECURE } else { SET_MARKER };
        res.headers_mut()
            .append(SET_COOKIE, HeaderValue::from_static(val));
    }
    res
}

fn is_loopback_host(host: &str) -> bool {
    let (name, _) = split_port(host);
    name.eq_ignore_ascii_case("localhost") || name == "127.0.0.1" || name == "[::1]"
}

/// `authority` is the one in the request line; HTTP/2 has it instead of Host.
fn from_own_page(headers: &HeaderMap, authority: Option<&str>) -> bool {
    if let Some(site) = headers.get(SEC_FETCH_SITE) {
        return site == "same-origin" || site == "none";
    }
    let Some(origin) = headers.get(ORIGIN) else {
        return true;
    };
    // "null" and anything unreadable has no host, so it is nobody's page.
    let Some((_, origin)) = origin.to_str().ok().and_then(|o| o.split_once("://")) else {
        return false;
    };
    let text = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let host = text(HOST.as_str()).or(authority).unwrap_or_default();
    if origin.eq_ignore_ascii_case(host) {
        return true;
    }
    // Only trust X-Forwarded-Host when Host is loopback (local reverse proxy),
    // preventing arbitrary external callers from spoofing X-Forwarded-Host.
    if is_loopback_host(host) {
        let forwarded = text("x-forwarded-host")
            .and_then(|hosts| hosts.split(',').next())
            .unwrap_or_default()
            .trim();
        if !forwarded.is_empty() && origin.eq_ignore_ascii_case(forwarded) {
            return true;
        }
    }

    // Another port of the same machine is another program, and browsers would
    // send it the marker. A Host without a port is how proxies often pass it on.
    let (origin_name, _) = split_port(origin);
    let (host_name, host_port) = split_port(host);
    let other_port = origin_name.eq_ignore_ascii_case(host_name) && host_port.is_some();
    !other_port && !cookie_values(headers, MARKER).is_empty()
}

/// "name:port" or "[v6]:port" in two; the port is optional.
fn split_port(authority: &str) -> (&str, Option<&str>) {
    match authority.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            (name, Some(port))
        }
        _ => (authority, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed(pairs: &[(&'static str, &'static str)]) -> bool {
        let mut headers = HeaderMap::new();
        for &(name, value) in pairs {
            headers.append(name, HeaderValue::from_static(value));
        }
        from_own_page(&headers, None)
    }

    #[test]
    fn scripts_that_send_no_browser_headers_pass() {
        assert!(allowed(&[("host", "nas.test:9630")]));
        assert!(allowed(&[]));
    }

    #[test]
    fn sec_fetch_site_decides_when_it_is_there() {
        for (site, expected) in [
            ("same-origin", true),
            ("none", true),
            ("same-site", false),
            ("cross-site", false),
        ] {
            // Also behind a proxy that replaced Host.
            let headers = [
                ("sec-fetch-site", site),
                ("origin", "https://nas.test"),
                ("host", "127.0.0.1:9630"),
            ];
            assert_eq!(allowed(&headers), expected, "{site}");
        }
    }

    #[test]
    fn origin_must_name_this_host() {
        let host = ("host", "nas.test:9630");
        assert!(allowed(&[host, ("origin", "http://nas.test:9630")]));
        assert!(allowed(&[host, ("origin", "http://NAS.test:9630")]));
        for other in ["http://other.test", "http://nas.test:8080", "null", ""] {
            assert!(!allowed(&[host, ("origin", other)]), "{other}");
        }
        // HTTP/2 has the host in the request line.
        let mut h2 = HeaderMap::new();
        h2.insert(ORIGIN, HeaderValue::from_static("https://nas.test:9630"));
        assert!(from_own_page(&h2, Some("nas.test:9630")));
        assert!(!from_own_page(&h2, Some("other.test:9630")));
    }

    #[test]
    fn proxies_that_change_the_host_keep_working() {
        let origin = ("origin", "http://nas.test:8080");
        let marker = ("cookie", "own-page=1");
        // The proxy says which host the browser used.
        assert!(allowed(&[origin, ("host", "127.0.0.1:9630"), ("x-forwarded-host", "nas.test:8080")]));
        // nginx "Host $host" drops the port; plain nginx sends its own upstream.
        for host in ["nas.test", "127.0.0.1:9630"] {
            assert!(allowed(&[origin, ("host", host), marker]), "{host}");
            assert!(!allowed(&[origin, ("host", host)]), "{host}: no page was loaded first");
        }
    }

    #[test]
    fn the_marker_does_not_admit_another_port_of_this_machine() {
        let marker = ("cookie", "own-page=1");
        assert!(!allowed(&[("host", "nas.test:9630"), ("origin", "http://nas.test:8080"), marker]));
        assert!(!allowed(&[("host", "[::1]:9630"), ("origin", "http://[::1]:8080"), marker]));
    }
}
