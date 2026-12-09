use std::net::SocketAddr;
use std::time::{Duration, Instant};

use http::header::{HOST, USER_AGENT, VIA};
use http::{HeaderMap, Request, StatusCode};
use http_body_util::Empty;
use bytes::Bytes;
use hyper_util::rt::{TokioExecutor, TokioIo};

use super::connect::{Dialer, Reason, Route, UpstreamError};
use super::netconf::NetSnapshot;
use crate::ipc::Attempt;
use crate::system::curl::MARKER_HEADER;

pub const PROBE_BUDGET: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeSuccess {
    pub peer: SocketAddr,
    pub alpn: &'static str,
    pub status: u16,
}

pub fn via_value(instance: &str) -> String {
    format!("1.1 agy-local-{instance}")
}

pub fn user_agent() -> String {
    format!("agy-local/{} route-probe", crate::version())
}

pub fn is_loop_response(status: StatusCode, headers: &HeaderMap) -> bool {
    status == StatusCode::LOOP_DETECTED
        && headers
            .get_all(MARKER_HEADER)
            .iter()
            .any(|v| v.to_str().is_ok_and(|s| s.trim_start().starts_with("loop")))
}

fn failed(error: impl std::fmt::Display) -> UpstreamError {
    UpstreamError::new(Reason::Connect, error.to_string())
}

async fn get_root(dialer: &Dialer, route: &Route, net: &NetSnapshot, host: &str, instance: &str) -> Result<ProbeSuccess, UpstreamError> {
    let established = dialer.dial(route, net, host).await?;
    let (peer, alpn, h2) = (established.peer, established.alpn(), established.h2);
    let io = TokioIo::new(established.stream);
    let builder = Request::get(if h2 { format!("https://{host}/") } else { "/".to_owned() })
        .header(VIA, via_value(instance))
        .header(USER_AGENT, user_agent());
    let builder = if h2 { builder } else { builder.header(HOST, host) };
    let request = builder.body(Empty::<Bytes>::new()).map_err(failed)?;
    let response = if h2 {
        let (mut sender, connection) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
            .await
            .map_err(failed)?;
        tokio::spawn(connection);
        sender.send_request(request).await.map_err(failed)?
    } else {
        let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await.map_err(failed)?;
        tokio::spawn(connection);
        sender.send_request(request).await.map_err(failed)?
    };
    if is_loop_response(response.status(), response.headers()) {
        return Err(UpstreamError::new(Reason::Loop, "request returned through agy-local (via echo)"));
    }
    Ok(ProbeSuccess {
        peer,
        alpn,
        status: response.status().as_u16(),
    })
}

pub async fn probe_route(
    dialer: &Dialer,
    route: &Route,
    net: &NetSnapshot,
    host: &str,
    instance: &str,
) -> (Attempt, Result<ProbeSuccess, UpstreamError>) {
    let started = Instant::now();
    let outcome = tokio::time::timeout(PROBE_BUDGET, get_root(dialer, route, net, host, instance))
        .await
        .unwrap_or_else(|_| Err(UpstreamError::new(Reason::Timeout, "route probe exceeded 5s")));
    let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let attempt = match &outcome {
        Ok(success) => Attempt {
            route: route.kind.as_str().to_owned(),
            result: "ok".to_owned(),
            ms,
            detail: Some(format!("{} {} {}", route.describe(), success.alpn, success.status)),
        },
        Err(error) => Attempt {
            route: route.kind.as_str().to_owned(),
            result: error.reason.as_str().to_owned(),
            ms,
            detail: Some(format!("{}: {}", route.describe(), error.detail)),
        },
    };
    (attempt, outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn loop_responses_need_status_and_marker() {
        let mut headers = HeaderMap::new();
        assert!(!is_loop_response(StatusCode::LOOP_DETECTED, &headers));
        headers.insert(MARKER_HEADER, HeaderValue::from_static("loop; instance=abc"));
        assert!(is_loop_response(StatusCode::LOOP_DETECTED, &headers));
        assert!(!is_loop_response(StatusCode::NOT_FOUND, &headers));
        assert_eq!(via_value("abc"), "1.1 agy-local-abc");
        assert!(user_agent().ends_with(" route-probe"));
    }
}
