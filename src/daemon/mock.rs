use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE};
use http::{HeaderValue, Method, Response, StatusCode};
use http_body::Body;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};

use super::tls::Live;
use super::{BoxError, ProxyBody, plain};
use crate::system::curl::{LOAD_CODE_ASSIST, MARKER_HEADER};

pub const MAX_MOCK_BODY: usize = 1 << 20;

pub fn normalize_path(path: &str) -> String {
    path.replace("%3A", ":").replace("%3a", ":")
}

pub fn is_mock(method: &Method, path: &str) -> bool {
    (method == Method::GET || method == Method::POST) && normalize_path(path) == LOAD_CODE_ASSIST
}

pub fn marker(live: &Live, instance: &str) -> String {
    format!(
        "mock; tier={}; generation={}; instance={instance}",
        live.config.payload.label(),
        live.config.generation
    )
}

pub async fn respond<B>(body: B, live: &Live, instance: &str) -> Response<ProxyBody>
where
    B: Body,
    B::Error: Into<BoxError>,
{
    if let Err(error) = Limited::new(body, MAX_MOCK_BODY).collect().await {
        return if error.downcast_ref::<LengthLimitError>().is_some() {
            plain(StatusCode::PAYLOAD_TOO_LARGE, "agy-local: request body exceeds 1 MiB\n")
        } else {
            plain(StatusCode::BAD_REQUEST, "agy-local: request body could not be read\n")
        };
    }
    let payload = live.config.payload.body().clone();
    let length = payload.len();
    let mut response = Response::new(
        Full::new(Bytes::from_owner(payload))
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json; charset=UTF-8"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    headers.insert(CONTENT_LENGTH, HeaderValue::from(length));
    headers.insert(
        MARKER_HEADER,
        HeaderValue::from_str(&marker(live, instance)).expect("marker is ASCII"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_matches_only_load_code_assist_with_get_or_post() {
        assert!(is_mock(&Method::POST, "/v1internal:loadCodeAssist"));
        assert!(is_mock(&Method::GET, "/v1internal%3AloadCodeAssist"));
        assert!(is_mock(&Method::POST, "/v1internal%3aloadCodeAssist"));
        assert!(!is_mock(&Method::PUT, "/v1internal:loadCodeAssist"));
        assert!(!is_mock(&Method::POST, "/v1internal:loadCodeAssist/extra"));
        assert!(!is_mock(&Method::POST, "/v1internal:streamGenerateContent"));
        assert!(!is_mock(&Method::POST, "/v1internal:loadcodeassist"));
    }
}
