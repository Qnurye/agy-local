use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use http::header::{HOST, UPGRADE, VIA};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use hyper::body::Incoming;

use super::{ProxyBody, Shared, mock, plain, proxy};
use crate::domain::ManagedHosts;
use crate::system::curl::MARKER_HEADER;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Misdirected,
    Loop,
    NotImplemented,
    Mock,
    Passthrough(String),
}

pub fn authority<B>(request: &Request<B>) -> Option<String> {
    let raw = match request.uri().authority() {
        Some(authority) => authority.as_str().to_owned(),
        None => request.headers().get(HOST)?.to_str().ok()?.to_owned(),
    };
    let host = raw.strip_suffix(":443").unwrap_or(&raw);
    Some(host.to_ascii_lowercase())
}

pub fn has_via_loop(headers: &HeaderMap, instance: &str) -> bool {
    let token = format!("agy-local-{instance}");
    headers
        .get_all(VIA)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|entry| entry.split_whitespace().any(|part| part == token))
}

pub fn classify<B>(request: &Request<B>, hosts: &ManagedHosts, instance: &str) -> Action {
    let Some(canonical) = authority(request).and_then(|h| hosts.resolve(&h)) else {
        return Action::Misdirected;
    };
    if has_via_loop(request.headers(), instance) {
        return Action::Loop;
    }
    if request.method() == Method::CONNECT || request.headers().contains_key(UPGRADE) {
        return Action::NotImplemented;
    }
    if mock::is_mock(request.method(), request.uri().path()) {
        return Action::Mock;
    }
    Action::Passthrough(canonical.as_str().to_owned())
}

pub fn loop_response(instance: &str) -> Response<ProxyBody> {
    let mut response = plain(StatusCode::LOOP_DETECTED, "agy-local: request looped back into this daemon\n");
    response.headers_mut().insert(
        MARKER_HEADER,
        HeaderValue::from_str(&format!("loop; instance={instance}")).expect("instance is ASCII"),
    );
    response
}

pub async fn handle(shared: Arc<Shared>, request: Request<Incoming>) -> Result<Response<ProxyBody>, Infallible> {
    let live = shared.live.load_full();
    let response = match classify(&request, &live.config.hosts, &shared.instance) {
        Action::Misdirected => plain(StatusCode::MISDIRECTED_REQUEST, "agy-local: host is not managed\n"),
        Action::Loop => {
            shared.counters.loops.fetch_add(1, Ordering::Relaxed);
            loop_response(&shared.instance)
        }
        Action::NotImplemented => plain(StatusCode::NOT_IMPLEMENTED, "agy-local: CONNECT and Upgrade are not supported\n"),
        Action::Mock => {
            shared.counters.mock.fetch_add(1, Ordering::Relaxed);
            mock::respond(request.into_body(), &live, &shared.instance).await
        }
        Action::Passthrough(host) => {
            shared.counters.passthrough.fetch_add(1, Ordering::Relaxed);
            proxy::forward(&shared, request, &host).await
        }
    };
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{Hostname, ManagedHosts};

    fn hosts() -> ManagedHosts {
        ManagedHosts::default()
    }

    fn request(method: Method, uri: &str, headers: &[(&str, &str)]) -> Request<()> {
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(()).unwrap()
    }

    #[test]
    fn routing_table_follows_r1_to_r5() {
        let host = [("host", "daily-cloudcode-pa.googleapis.com")];
        let cases = [
            (request(Method::POST, "/v1internal:loadCodeAssist", &[("host", "example.com")]), Action::Misdirected),
            (request(Method::POST, "/v1internal:loadCodeAssist", &[("host", "daily-cloudcode-pa.googleapis.com:8443")]), Action::Misdirected),
            (request(Method::POST, "/v1internal:loadCodeAssist", &[]), Action::Misdirected),
            (
                request(
                    Method::POST,
                    "/v1internal:loadCodeAssist",
                    &[("host", "daily-cloudcode-pa.googleapis.com"), ("via", "1.0 corp, 1.1 agy-local-abc")],
                ),
                Action::Loop,
            ),
            (
                request(
                    Method::GET,
                    "/x",
                    &[("host", "daily-cloudcode-pa.googleapis.com"), ("via", "1.1 agy-local-other")],
                ),
                Action::Passthrough("daily-cloudcode-pa.googleapis.com".into()),
            ),
            (request(Method::CONNECT, "daily-cloudcode-pa.googleapis.com:443", &[]), Action::NotImplemented),
            (
                request(Method::GET, "/ws", &[("host", "daily-cloudcode-pa.googleapis.com"), ("upgrade", "websocket")]),
                Action::NotImplemented,
            ),
            (request(Method::POST, "/v1internal:loadCodeAssist", &host), Action::Mock),
            (request(Method::GET, "/v1internal%3aloadCodeAssist?alt=json", &host), Action::Mock),
            (
                request(Method::POST, "https://DAILY-CLOUDCODE-PA.googleapis.com:443/v1internal%3AloadCodeAssist", &[]),
                Action::Mock,
            ),
            (
                request(Method::POST, "/v1internal:streamGenerateContent?alt=sse", &host),
                Action::Passthrough("daily-cloudcode-pa.googleapis.com".into()),
            ),
            (
                request(Method::GET, "/x", &[("host", "DAILY-CLOUDCODE-PA.googleapis.com.")]),
                Action::Passthrough("daily-cloudcode-pa.googleapis.com".into()),
            ),
            (
                request(Method::GET, "/x", &[("host", "daily-cloudcode-pa.googleapis.com.:443")]),
                Action::Passthrough("daily-cloudcode-pa.googleapis.com".into()),
            ),
            (
                request(Method::GET, "/x", &[("host", "daily-cloudcode-pa.googleapis.com..")]),
                Action::Misdirected,
            ),
            (
                request(Method::GET, "/x", &[("host", "daily-cloudcode-pa.googleapis.com...")]),
                Action::Misdirected,
            ),
        ];
        for (request, expected) in cases {
            assert_eq!(classify(&request, &hosts(), "abc"), expected, "{request:?}");
        }
        let multi = ManagedHosts::new(vec![Hostname::default_host(), Hostname::parse("cloudcode-pa.googleapis.com").unwrap()]).unwrap();
        assert_eq!(
            classify(&request(Method::GET, "/", &[("host", "cloudcode-pa.googleapis.com")]), &multi, "abc"),
            Action::Passthrough("cloudcode-pa.googleapis.com".into())
        );
    }
}
