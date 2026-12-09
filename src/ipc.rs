use std::future::Future;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as AsyncBufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;

use crate::domain::{CaId, Digest, Generation, Tier};

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_LINE_BYTES: usize = 1 << 20;
pub const READ_TIMEOUT: Duration = Duration::from_secs(2);
pub const MAX_CONNECTIONS: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum Op {
    Status,
    Reload { generation: Generation },
    Reprobe,
}

impl Op {
    fn privileged(&self) -> bool {
        !matches!(self, Op::Status)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub v: u32,
    #[serde(flatten)]
    pub op: Op,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    #[error("forbidden")]
    Forbidden,
    #[error("bad_request")]
    BadRequest,
    #[error("unsupported_version")]
    UnsupportedVersion,
    #[error("generation_mismatch")]
    GenerationMismatch,
    #[error("invalid_state")]
    InvalidState,
    #[error("tls_load_failed")]
    TlsLoadFailed,
    #[error("too_large")]
    TooLarge,
    #[error("internal")]
    Internal,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{code}: {message}")]
pub struct CtlError {
    pub code: ErrorCode,
    pub message: String,
}

impl CtlError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsStatus {
    pub id: CaId,
    pub leaf_sha256: Digest,
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attempt {
    pub route: String,
    pub result: String,
    pub ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    pub network: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    #[serde(default)]
    pub pac_ignored: bool,
    #[serde(default, with = "time::serde::rfc3339::option", skip_serializing_if = "Option::is_none")]
    pub probed_at: Option<OffsetDateTime>,
    #[serde(default)]
    pub attempts: Vec<Attempt>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    pub mock: u64,
    pub passthrough: u64,
    pub upstream_errors: u64,
    pub loops: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub version: String,
    pub pid: u32,
    pub instance: String,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    pub state: String,
    pub generation: Generation,
    pub tier: Tier,
    pub expected_paid_tier_id: String,
    pub payload_sha256: Digest,
    pub tls: TlsStatus,
    pub hosts: Vec<String>,
    pub listeners: Vec<String>,
    pub upstream: UpstreamSummary,
    pub counters: Counters,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Box<DaemonStatus>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<Generation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<UpstreamSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<CtlError>,
}

impl Reply {
    fn failure(error: CtlError) -> Self {
        Self {
            ok: false,
            error: Some(error),
            ..Self::default()
        }
    }

    fn into_result(self) -> Result<Self, CtlError> {
        match (self.ok, self.error.clone()) {
            (true, _) => Ok(self),
            (false, Some(error)) => Err(error),
            (false, None) => Err(CtlError::new(ErrorCode::Internal, "reply without error")),
        }
    }
}

pub trait ControlHandler: Send + Sync + 'static {
    fn status(&self) -> DaemonStatus;
    fn reload(&self, generation: Generation) -> impl Future<Output = Result<Generation, CtlError>> + Send;
    fn reprobe(&self) -> impl Future<Output = Result<UpstreamSummary, CtlError>> + Send;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    pub admin_uid: u32,
}

impl Access {
    pub const ROOT: Access = Access { admin_uid: 0 };

    fn permits(self, uid: u32, op: &Op) -> bool {
        !op.privileged() || uid == self.admin_uid
    }
}

pub fn parse_request(line: &[u8]) -> Result<Request, CtlError> {
    let value: Value = serde_json::from_slice(line)
        .map_err(|e| CtlError::new(ErrorCode::BadRequest, e.to_string()))?;
    match value.get("v").and_then(Value::as_u64) {
        Some(v) if v == u64::from(PROTOCOL_VERSION) => {}
        Some(v) => {
            return Err(CtlError::new(
                ErrorCode::UnsupportedVersion,
                format!("protocol version {v} is not supported"),
            ));
        }
        None => return Err(CtlError::new(ErrorCode::BadRequest, "missing protocol version")),
    }
    serde_json::from_value(value).map_err(|e| CtlError::new(ErrorCode::BadRequest, e.to_string()))
}

pub async fn dispatch<H: ControlHandler>(handler: &H, access: Access, uid: u32, line: &[u8]) -> Reply {
    let request = match parse_request(line) {
        Ok(request) => request,
        Err(error) => return Reply::failure(error),
    };
    if !access.permits(uid, &request.op) {
        return Reply::failure(CtlError::new(
            ErrorCode::Forbidden,
            "reload and reprobe require root",
        ));
    }
    match request.op {
        Op::Status => Reply {
            ok: true,
            status: Some(Box::new(handler.status())),
            ..Reply::default()
        },
        Op::Reload { generation } => match handler.reload(generation).await {
            Ok(generation) => Reply {
                ok: true,
                generation: Some(generation),
                ..Reply::default()
            },
            Err(error) => Reply::failure(error),
        },
        Op::Reprobe => match handler.reprobe().await {
            Ok(upstream) => Reply {
                ok: true,
                upstream: Some(upstream),
                ..Reply::default()
            },
            Err(error) => Reply::failure(error),
        },
    }
}

pub async fn serve<H: ControlHandler>(listener: UnixListener, handler: Arc<H>, access: Access) {
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let handler = handler.clone();
        tokio::spawn(async move {
            let _permit = permit;
            handle_connection(stream, handler, access).await;
        });
    }
}

async fn handle_connection<H: ControlHandler>(stream: UnixStream, handler: Arc<H>, access: Access) {
    let Ok(uid) = stream.peer_cred().map(|cred| cred.uid()) else {
        return;
    };
    let (read, mut write) = stream.into_split();
    let mut reader = AsyncBufReader::new(read);
    loop {
        let mut line = Vec::new();
        let mut limited = (&mut reader).take(MAX_LINE_BYTES as u64 + 1);
        let read = tokio::time::timeout(READ_TIMEOUT, limited.read_until(b'\n', &mut line)).await;
        let reply = match read {
            Err(_) | Ok(Err(_)) | Ok(Ok(0)) => return,
            Ok(Ok(_)) if line.len() > MAX_LINE_BYTES => {
                Reply::failure(CtlError::new(ErrorCode::TooLarge, "request line exceeds 1 MiB"))
            }
            Ok(Ok(_)) => dispatch(handler.as_ref(), access, uid, &line).await,
        };
        let mut bytes = serde_json::to_vec(&reply).expect("reply serializes");
        bytes.push(b'\n');
        if write.write_all(&bytes).await.is_err() || reply.error.as_ref().is_some_and(|e| e.code == ErrorCode::TooLarge) {
            return;
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("daemon control socket unavailable: {0}")]
    Unavailable(std::io::Error),
    #[error("control channel I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("malformed control reply: {0}")]
    Protocol(String),
    #[error("daemon refused request: {0}")]
    Remote(CtlError),
}

#[derive(Clone, Debug)]
pub struct ControlClient {
    path: PathBuf,
}

impl ControlClient {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn status(&self) -> Result<DaemonStatus, ClientError> {
        self.call(Op::Status, READ_TIMEOUT)?
            .status
            .map(|status| *status)
            .ok_or_else(|| ClientError::Protocol("status reply without status".into()))
    }

    pub fn reload(&self, generation: Generation) -> Result<Generation, ClientError> {
        self.call(Op::Reload { generation }, Duration::from_secs(10))?
            .generation
            .ok_or_else(|| ClientError::Protocol("reload reply without generation".into()))
    }

    pub fn reprobe(&self) -> Result<UpstreamSummary, ClientError> {
        self.call(Op::Reprobe, Duration::from_secs(90))?
            .upstream
            .ok_or_else(|| ClientError::Protocol("reprobe reply without upstream".into()))
    }

    pub fn call(&self, op: Op, timeout: Duration) -> Result<Reply, ClientError> {
        let mut stream =
            std::os::unix::net::UnixStream::connect(&self.path).map_err(ClientError::Unavailable)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(READ_TIMEOUT))?;
        let mut line = serde_json::to_vec(&Request {
            v: PROTOCOL_VERSION,
            op,
        })
        .expect("request serializes");
        line.push(b'\n');
        stream.write_all(&line)?;
        let mut reader = BufReader::new(stream.take(MAX_LINE_BYTES as u64 + 1));
        let mut reply = Vec::new();
        reader.read_until(b'\n', &mut reply)?;
        if reply.is_empty() {
            return Err(ClientError::Protocol("connection closed without reply".into()));
        }
        serde_json::from_slice::<Reply>(&reply)
            .map_err(|e| ClientError::Protocol(e.to_string()))?
            .into_result()
            .map_err(ClientError::Remote)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use time::macros::datetime;

    struct Fake {
        generation: Mutex<Generation>,
    }

    impl ControlHandler for Fake {
        fn status(&self) -> DaemonStatus {
            sample_status(*self.generation.lock().unwrap())
        }

        async fn reload(&self, generation: Generation) -> Result<Generation, CtlError> {
            let mut current = self.generation.lock().unwrap();
            if generation <= *current {
                return Err(CtlError::new(ErrorCode::GenerationMismatch, "stale"));
            }
            *current = generation;
            Ok(generation)
        }

        async fn reprobe(&self) -> Result<UpstreamSummary, CtlError> {
            Ok(UpstreamSummary {
                network: "fake-ip".into(),
                route: Some("direct".into()),
                peer: Some("198.18.59.56:443".into()),
                alpn: Some("h2".into()),
                ..UpstreamSummary::default()
            })
        }
    }

    fn sample_status(generation: Generation) -> DaemonStatus {
        DaemonStatus {
            version: "1.0.0".into(),
            pid: 812,
            instance: "9f2c41d07a3be611".into(),
            started_at: datetime!(2026-12-09 12:00:01 UTC),
            state: "serving".into(),
            generation,
            tier: Tier::Pro,
            expected_paid_tier_id: "g1-pro-tier".into(),
            payload_sha256: Digest::of(b"p"),
            tls: TlsStatus {
                id: CaId::from_bytes([0x3f, 0x9a, 0x1c, 0x2e]),
                leaf_sha256: Digest::of(b"l"),
                not_after: datetime!(2028-01-10 03:00:00 UTC),
            },
            hosts: vec!["daily-cloudcode-pa.googleapis.com".into()],
            listeners: vec!["127.0.0.1:443".into(), "[::1]:443".into()],
            upstream: UpstreamSummary::default(),
            counters: Counters::default(),
        }
    }

    fn start(access: Access) -> (tempfile::TempDir, ControlClient) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ctl.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let handler = Arc::new(Fake {
            generation: Mutex::new(Generation::new(4)),
        });
        tokio::spawn(serve(listener, handler, access));
        (dir, ControlClient::new(path))
    }

    fn me() -> Access {
        Access {
            admin_uid: rustix::process::getuid().as_raw(),
        }
    }

    async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        tokio::task::spawn_blocking(f).await.unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn status_roundtrip_is_open_to_any_uid() {
        let (_dir, client) = start(Access::ROOT);
        let status = blocking(move || client.status().unwrap()).await;
        assert_eq!(status, sample_status(Generation::new(4)));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn privileged_ops_require_admin_uid() {
        let (_dir, client) = start(Access {
            admin_uid: rustix::process::getuid().as_raw().wrapping_add(1),
        });
        let error = blocking(move || client.reload(Generation::new(5)).unwrap_err()).await;
        assert!(matches!(error, ClientError::Remote(CtlError { code: ErrorCode::Forbidden, .. })));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn reload_and_reprobe_succeed_for_admin() {
        let (_dir, client) = start(me());
        let c = client.clone();
        assert_eq!(blocking(move || c.reload(Generation::new(5)).unwrap()).await, Generation::new(5));
        let c = client.clone();
        let stale = blocking(move || c.reload(Generation::new(5)).unwrap_err()).await;
        assert!(matches!(stale, ClientError::Remote(CtlError { code: ErrorCode::GenerationMismatch, .. })));
        let c = client.clone();
        assert_eq!(blocking(move || c.status().unwrap()).await.generation, Generation::new(5));
        let upstream = blocking(move || client.reprobe().unwrap()).await;
        assert_eq!(upstream.route.as_deref(), Some("direct"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rejects_bad_versions_and_garbage_and_oversize_lines() {
        let (dir, _) = start(me());
        let path = dir.path().join("ctl.sock");
        let exchange = move |payload: Vec<u8>| {
            let mut stream = std::os::unix::net::UnixStream::connect(&path).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            stream.write_all(&payload).unwrap();
            let mut reply = String::new();
            BufReader::new(stream).read_line(&mut reply).unwrap();
            serde_json::from_str::<Reply>(&reply).unwrap()
        };
        let e = exchange.clone();
        let reply = blocking(move || e(b"{\"v\":2,\"op\":\"status\"}\n".to_vec())).await;
        assert_eq!(reply.error.unwrap().code, ErrorCode::UnsupportedVersion);
        let e = exchange.clone();
        let reply = blocking(move || e(b"{\"v\":1,\"op\":\"explode\"}\n".to_vec())).await;
        assert_eq!(reply.error.unwrap().code, ErrorCode::BadRequest);
        let e = exchange.clone();
        let reply = blocking(move || e(b"not json\n".to_vec())).await;
        assert_eq!(reply.error.unwrap().code, ErrorCode::BadRequest);
        let reply = blocking(move || {
            let mut big = vec![b' '; MAX_LINE_BYTES + 10];
            big.push(b'\n');
            exchange(big)
        })
        .await;
        assert_eq!(reply.error.unwrap().code, ErrorCode::TooLarge);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn idle_connections_are_closed_after_read_timeout() {
        let (dir, _) = start(me());
        let path = dir.path().join("ctl.sock");
        let closed = blocking(move || {
            let mut stream = std::os::unix::net::UnixStream::connect(&path).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
            let started = std::time::Instant::now();
            let mut buf = [0u8; 1];
            let n = stream.read(&mut buf).unwrap_or(0);
            (n, started.elapsed())
        })
        .await;
        assert_eq!(closed.0, 0);
        assert!(closed.1 >= Duration::from_millis(1900) && closed.1 < Duration::from_secs(5));
    }

    #[test]
    fn wire_format_matches_design() {
        assert_eq!(
            serde_json::to_string(&Request { v: 1, op: Op::Status }).unwrap(),
            r#"{"v":1,"op":"status"}"#
        );
        assert_eq!(
            serde_json::to_string(&Request {
                v: 1,
                op: Op::Reload { generation: Generation::new(5) }
            })
            .unwrap(),
            r#"{"v":1,"op":"reload","generation":5}"#
        );
        let reply: Reply = serde_json::from_str(r#"{"ok":true,"generation":5}"#).unwrap();
        assert_eq!(reply.generation, Some(Generation::new(5)));
        let failure = serde_json::to_value(Reply::failure(CtlError::new(ErrorCode::TlsLoadFailed, "x"))).unwrap();
        assert_eq!(failure, serde_json::json!({"ok": false, "error": {"code": "tls_load_failed", "message": "x"}}));
        assert!(ControlClient::new("/nonexistent/agy.sock").status().is_err());
    }
}
