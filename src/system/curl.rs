use std::ffi::OsString;
use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, Stdio};

use super::files::TempFile;
use super::{CurlProbe, SysError};
use crate::domain::{Generation, Hostname};

pub const CURL: &str = "/usr/bin/curl";
pub const CURL_PATH: &str = "/usr/bin:/bin";
pub const PROBE_BODY: &str = r#"{"metadata":{}}"#;
pub const LOAD_CODE_ASSIST: &str = "/v1internal:loadCodeAssist";
pub const MARKER_HEADER: &str = "x-agy-local";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeRequest {
    pub host: Hostname,
    pub port: u16,
    pub resolve: Option<IpAddr>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CurlResponse {
    pub success: bool,
    pub error: String,
    pub http_code: u16,
    pub remote_ip: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
pub struct Expectation<'a> {
    pub instance: &'a str,
    pub generation: Generation,
    pub paid_tier_id: &'a str,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum VerifyError {
    #[error("/usr/bin/curl failed: {0}")]
    Transport(String),
    #[error("expected HTTP 200 from loadCodeAssist, got {0}")]
    Status(u16),
    #[error("loadCodeAssist answered from {0:?}, not the loopback listener")]
    NotLoopback(String),
    #[error("x-agy-local header {0:?} does not carry the expected instance and generation")]
    Header(String),
    #[error("loadCodeAssist body is not the expected payload: {0}")]
    Body(String),
}

pub fn curl_args(request: &ProbeRequest, header_file: &Path) -> Vec<OsString> {
    let authority = match request.port {
        443 => request.host.to_string(),
        port => format!("{}:{port}", request.host),
    };
    let mut args: Vec<OsString> = [
        "-q",
        "--silent",
        "--show-error",
        "--noproxy",
        "*",
        "--max-time",
        "10",
        "-D",
    ]
    .iter()
    .map(OsString::from)
    .collect();
    args.push(header_file.as_os_str().to_owned());
    for arg in [
        "-X",
        "POST",
        "-H",
        "content-type: application/json",
        "--data",
        PROBE_BODY,
        "--write-out",
        "\n%{http_code}\t%{remote_ip}",
    ] {
        args.push(arg.into());
    }
    if let Some(ip) = request.resolve {
        let address = match ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        };
        args.push("--resolve".into());
        args.push(format!("{}:{}:{address}", request.host, request.port).into());
    }
    args.push(format!("https://{authority}{LOAD_CODE_ASSIST}").into());
    args
}

pub fn split_output(stdout: &[u8]) -> (Vec<u8>, u16, String) {
    let Some(at) = stdout.iter().rposition(|b| *b == b'\n') else {
        return (Vec::new(), 0, String::new());
    };
    let trailer = String::from_utf8_lossy(&stdout[at + 1..]).into_owned();
    let (code, ip) = trailer.split_once('\t').unwrap_or((trailer.as_str(), ""));
    (
        stdout[..at].to_vec(),
        code.trim().parse().unwrap_or(0),
        ip.trim().to_owned(),
    )
}

pub fn parse_headers(text: &str) -> Vec<(String, String)> {
    let mut blocks: Vec<Vec<(String, String)>> = Vec::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.starts_with("HTTP/") {
            blocks.push(Vec::new());
        } else if let (Some(block), Some((name, value))) = (blocks.last_mut(), line.split_once(':')) {
            block.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
        }
    }
    blocks.pop().unwrap_or_default()
}

pub fn marker_params(value: &str) -> Vec<(&str, &str)> {
    value
        .split(';')
        .map(str::trim)
        .map(|part| part.split_once('=').unwrap_or((part, "")))
        .collect()
}

pub fn assess(response: &CurlResponse, expected: &Expectation<'_>) -> Result<Vec<u8>, VerifyError> {
    if !response.success {
        return Err(VerifyError::Transport(response.error.clone()));
    }
    if response.http_code != 200 {
        return Err(VerifyError::Status(response.http_code));
    }
    let remote = response.remote_ip.trim_matches(['[', ']']);
    if remote != "127.0.0.1" && remote != "::1" {
        return Err(VerifyError::NotLoopback(response.remote_ip.clone()));
    }
    let marker = response
        .headers
        .iter()
        .find(|(name, _)| name == MARKER_HEADER)
        .map(|(_, value)| value.as_str())
        .unwrap_or_default();
    let params = marker_params(marker);
    let generation = expected.generation.to_string();
    let matches = params.first() == Some(&("mock", ""))
        && params.contains(&("instance", expected.instance))
        && params.contains(&("generation", generation.as_str()));
    if !matches {
        return Err(VerifyError::Header(marker.to_owned()));
    }
    let json: serde_json::Value = serde_json::from_slice(&response.body)
        .map_err(|e| VerifyError::Body(e.to_string()))?;
    let paid = json
        .as_object()
        .and_then(|o| o.get("paidTier"))
        .and_then(|p| p.get("id"))
        .and_then(|id| id.as_str());
    if paid != Some(expected.paid_tier_id) {
        return Err(VerifyError::Body(format!(
            "paidTier.id is {paid:?}, expected {:?}",
            expected.paid_tier_id
        )));
    }
    Ok(response.body.clone())
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemCurl;

impl CurlProbe for SystemCurl {
    fn probe(&self, request: &ProbeRequest) -> Result<CurlResponse, SysError> {
        let headers = TempFile::with_contents("agy-local-curl-headers", b"")?;
        let output = Command::new(CURL)
            .args(curl_args(request, headers.path()))
            .env_clear()
            .env("PATH", CURL_PATH)
            .stdin(Stdio::null())
            .output()?;
        let (body, http_code, remote_ip) = split_output(&output.stdout);
        let header_text = std::fs::read_to_string(headers.path()).unwrap_or_default();
        Ok(CurlResponse {
            success: output.status.success(),
            error: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            http_code,
            remote_ip,
            headers: parse_headers(&header_text),
            body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Tier;

    fn good() -> CurlResponse {
        CurlResponse {
            success: true,
            error: String::new(),
            http_code: 200,
            remote_ip: "::1".into(),
            headers: vec![(
                MARKER_HEADER.into(),
                "mock; tier=pro; generation=4; instance=9f2c41d07a3be611".into(),
            )],
            body: Tier::Pro.builtin_body().to_vec(),
        }
    }

    fn expectation() -> Expectation<'static> {
        Expectation {
            instance: "9f2c41d07a3be611",
            generation: Generation::new(4),
            paid_tier_id: "g1-pro-tier",
        }
    }

    #[test]
    fn five_point_assertion_accepts_only_the_live_instance() {
        assert_eq!(assess(&good(), &expectation()).unwrap(), Tier::Pro.builtin_body());
        type Case = (CurlResponse, fn(&VerifyError) -> bool);
        let cases: Vec<Case> = vec![
            (CurlResponse { success: false, error: "curl: (7)".into(), ..good() }, |e| matches!(e, VerifyError::Transport(_))),
            (CurlResponse { http_code: 502, ..good() }, |e| matches!(e, VerifyError::Status(502))),
            (CurlResponse { remote_ip: "192.168.31.22".into(), ..good() }, |e| matches!(e, VerifyError::NotLoopback(_))),
            (CurlResponse { headers: vec![], ..good() }, |e| matches!(e, VerifyError::Header(_))),
            (
                CurlResponse { headers: vec![(MARKER_HEADER.into(), "mock; tier=pro; generation=3; instance=9f2c41d07a3be611".into())], ..good() },
                |e| matches!(e, VerifyError::Header(_)),
            ),
            (
                CurlResponse { headers: vec![(MARKER_HEADER.into(), "passthrough; route=direct; generation=4; instance=9f2c41d07a3be611".into())], ..good() },
                |e| matches!(e, VerifyError::Header(_)),
            ),
            (CurlResponse { body: Tier::Ultra.builtin_body().to_vec(), ..good() }, |e| matches!(e, VerifyError::Body(_))),
            (CurlResponse { body: b"<html>".to_vec(), ..good() }, |e| matches!(e, VerifyError::Body(_))),
        ];
        for (response, check) in cases {
            let error = assess(&response, &expectation()).unwrap_err();
            assert!(check(&error), "{error:?}");
        }
        let bracketed = CurlResponse { remote_ip: "[::1]".into(), ..good() };
        assert!(assess(&bracketed, &expectation()).is_ok());
    }

    #[test]
    fn args_follow_design_template() {
        let request = ProbeRequest {
            host: Hostname::default_host(),
            port: 443,
            resolve: Some("::1".parse().unwrap()),
        };
        let args: Vec<String> = curl_args(&request, Path::new("/tmp/h"))
            .into_iter()
            .map(|a| a.into_string().unwrap())
            .collect();
        assert_eq!(args[0], "-q");
        assert!(args.windows(2).any(|w| w == ["--noproxy", "*"]));
        assert!(args.windows(2).any(|w| w == ["--resolve", "daily-cloudcode-pa.googleapis.com:443:[::1]"]));
        assert!(args.windows(2).any(|w| w == ["--data", PROBE_BODY]));
        assert_eq!(
            args.last().unwrap(),
            "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist"
        );
        let plain = ProbeRequest { resolve: None, port: 8443, ..request };
        let args: Vec<String> = curl_args(&plain, Path::new("/tmp/h"))
            .into_iter()
            .map(|a| a.into_string().unwrap())
            .collect();
        assert!(!args.contains(&"--resolve".to_owned()));
        assert!(args.last().unwrap().contains(":8443/"));
    }

    #[test]
    fn output_and_headers_parse() {
        let (body, code, ip) = split_output(b"{\"a\":1}\n200\t::1");
        assert_eq!((body.as_slice(), code, ip.as_str()), (&b"{\"a\":1}"[..], 200, "::1"));
        assert_eq!(split_output(b"").1, 0);
        let headers = parse_headers("HTTP/1.1 100 Continue\r\n\r\nHTTP/2 200\r\nX-Agy-Local: mock; tier=pro\r\ncontent-type: application/json\r\n\r\n");
        assert_eq!(headers[0], ("x-agy-local".to_owned(), "mock; tier=pro".to_owned()));
        assert_eq!(headers.len(), 2);
    }

    #[test]
    fn real_curl_reports_transport_failure_for_closed_port() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let response = SystemCurl
            .probe(&ProbeRequest {
                host: Hostname::default_host(),
                port,
                resolve: Some("127.0.0.1".parse().unwrap()),
            })
            .unwrap();
        assert!(!response.success);
        assert!(matches!(
            assess(&response, &expectation()),
            Err(VerifyError::Transport(_))
        ));
    }
}
