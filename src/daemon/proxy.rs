use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONNECTION, CONTENT_TYPE, HOST, TE, TRANSFER_ENCODING, UPGRADE, VIA};
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, Uri, Version};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use tokio::time::{Instant, Sleep};

use super::upstream::connect::{Reason, reason_of};
use super::upstream::probe::{is_loop_response, via_value};
use super::{BoxError, ProxyBody, Shared};
use crate::system::curl::MARKER_HEADER;

pub const IDLE_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Debug, thiserror::Error)]
#[error("stream was idle for longer than {0:?}")]
pub struct IdleExpired(pub Duration);

pub struct IdleTimeout<B> {
    inner: B,
    timeout: Duration,
    sleep: Pin<Box<Sleep>>,
}

impl<B> IdleTimeout<B> {
    pub fn new(inner: B, timeout: Duration) -> Self {
        Self {
            inner,
            timeout,
            sleep: Box::pin(tokio::time::sleep(timeout)),
        }
    }
}

impl<B> Body for IdleTimeout<B>
where
    B: Body + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = B::Data;
    type Error = BoxError;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<B::Data>, BoxError>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(frame) => {
                let deadline = Instant::now() + this.timeout;
                this.sleep.as_mut().reset(deadline);
                Poll::Ready(frame.map(|f| f.map_err(Into::into)))
            }
            Poll::Pending => match this.sleep.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(Some(Err(Box::new(IdleExpired(this.timeout))))),
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

pub fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let declared: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    let keep_trailers = headers
        .get_all(TE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case("trailers"));
    for name in declared {
        headers.remove(name);
    }
    for name in [CONNECTION, TRANSFER_ENCODING, UPGRADE, TE] {
        headers.remove(name);
    }
    headers.remove("keep-alive");
    headers.remove("proxy-connection");
    if keep_trailers {
        headers.insert(TE, HeaderValue::from_static("trailers"));
    }
}

pub fn bad_gateway(reason: Reason) -> Response<ProxyBody> {
    let body = serde_json::json!({
        "error": {
            "code": 502,
            "message": format!("agy-local: upstream unavailable ({})", reason.as_str()),
            "status": "UNAVAILABLE",
        }
    });
    let mut response = Response::new(
        Full::new(Bytes::from(body.to_string()))
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    *response.status_mut() = StatusCode::BAD_GATEWAY;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json; charset=UTF-8"));
    response.headers_mut().insert(
        MARKER_HEADER,
        HeaderValue::from_str(&format!("passthrough; error={}", reason.as_str())).expect("reason is ASCII"),
    );
    response
}

fn failure(shared: &Arc<Shared>, host: &str, reason: Reason) -> Response<ProxyBody> {
    shared.counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
    if reason == Reason::Loop {
        shared.counters.loops.fetch_add(1, Ordering::Relaxed);
    }
    shared.upstream.record_failure(host, reason);
    tracing::warn!(host, reason = reason.as_str(), "passthrough failed");
    bad_gateway(reason)
}

pub async fn forward(shared: &Arc<Shared>, request: Request<Incoming>, host: &str) -> Response<ProxyBody> {
    let selected = match shared.upstream.route(host).await {
        Ok(selected) => selected,
        Err(error) => {
            shared.counters.upstream_errors.fetch_add(1, Ordering::Relaxed);
            return bad_gateway(error.reason);
        }
    };
    let (mut parts, body) = request.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    parts.headers.remove(HOST);
    parts
        .headers
        .append(VIA, HeaderValue::from_str(&via_value(&shared.instance)).expect("via is ASCII"));
    let path = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    parts.uri = match Uri::try_from(format!("https://{host}{path}")) {
        Ok(uri) => uri,
        Err(_) => return super::plain(StatusCode::BAD_REQUEST, "agy-local: request target is invalid\n"),
    };
    parts.version = Version::HTTP_11;
    let outbound = Request::from_parts(parts, IdleTimeout::new(body, IDLE_TIMEOUT).boxed_unsync());
    match selected.client.request(outbound).await {
        Ok(response) if is_loop_response(response.status(), response.headers()) => failure(shared, host, Reason::Loop),
        Ok(response) => {
            shared.upstream.record_success(host);
            let (mut parts, body) = response.into_parts();
            strip_hop_by_hop(&mut parts.headers);
            parts.version = Version::HTTP_11;
            parts.headers.insert(
                MARKER_HEADER,
                HeaderValue::from_str(&format!("passthrough; route={}", selected.route.kind.as_str()))
                    .expect("route is ASCII"),
            );
            Response::from_parts(parts, IdleTimeout::new(body, IDLE_TIMEOUT).boxed_unsync())
        }
        Err(error) => failure(shared, host, reason_of(&error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hop_by_hop_headers_are_removed() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("connection", "keep-alive, x-secret-hop"),
            ("x-secret-hop", "1"),
            ("keep-alive", "timeout=5"),
            ("proxy-connection", "keep-alive"),
            ("transfer-encoding", "chunked"),
            ("upgrade", "h2c"),
            ("te", "gzip, trailers"),
            ("authorization", "Bearer token"),
            ("x-goog-api-client", "gl-go"),
            ("accept-encoding", "gzip"),
        ] {
            headers.append(name, HeaderValue::from_static(value));
        }
        strip_hop_by_hop(&mut headers);
        let mut names: Vec<&str> = headers.keys().map(HeaderName::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, ["accept-encoding", "authorization", "te", "x-goog-api-client"]);
        assert_eq!(headers[TE], "trailers");
        let mut no_trailers = HeaderMap::new();
        no_trailers.insert(TE, HeaderValue::from_static("gzip"));
        strip_hop_by_hop(&mut no_trailers);
        assert!(no_trailers.is_empty());
    }

    #[tokio::test]
    async fn bad_gateway_uses_google_error_shape() {
        let response = bad_gateway(Reason::NoRoute);
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            r#"{"error":{"code":502,"message":"agy-local: upstream unavailable (no_route)","status":"UNAVAILABLE"}}"#
        );
    }

    #[tokio::test]
    async fn idle_streams_expire() {
        let (_sender, body) = http_body_util::channel::Channel::<Bytes, BoxError>::new(1);
        let mut idle = IdleTimeout::new(body, Duration::from_millis(50));
        let error = idle.frame().await.unwrap().unwrap_err();
        assert!(error.downcast_ref::<IdleExpired>().is_some());
        assert_eq!(reason_of(error.as_ref()), Reason::Timeout);
    }
}
