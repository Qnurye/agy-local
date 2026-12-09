pub mod mock;
pub mod proxy;
pub mod router;
pub mod tls;
pub mod upstream;

use std::ffi::{CString, c_char, c_int};
use std::io;
use std::net::SocketAddr;
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Response, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::{GracefulShutdown, Watcher};
use time::OffsetDateTime;
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use self::tls::{Live, LoadError, load_live};
use self::upstream::verify::OwnLeaf;
use self::upstream::{NET_POLL_INTERVAL, Upstream, UpstreamSetup};
use crate::domain::Generation;
use crate::ipc::{self, Access, ControlHandler, Counters, CtlError, DaemonStatus, ErrorCode, TlsStatus, UpstreamSummary};
use crate::system::Layout;
use crate::system::launchd::{SOCKET_CONTROL, SOCKET_HTTPS_V4, SOCKET_HTTPS_V6};

pub const EXIT_NOT_LAUNCHD: i32 = 64;
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type ProxyBody = UnsyncBoxBody<Bytes, BoxError>;

pub fn plain(status: StatusCode, text: &'static str) -> Response<ProxyBody> {
    let mut response = Response::new(
        Full::new(Bytes::from_static(text.as_bytes()))
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=UTF-8"));
    response
}

pub fn instance_id() -> String {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).expect("system randomness is available");
    hex::encode(bytes)
}

#[derive(Debug, Default)]
pub struct AtomicCounters {
    pub mock: AtomicU64,
    pub passthrough: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub loops: AtomicU64,
}

impl AtomicCounters {
    pub fn snapshot(&self) -> Counters {
        Counters {
            mock: self.mock.load(Ordering::Relaxed),
            passthrough: self.passthrough.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            loops: self.loops.load(Ordering::Relaxed),
        }
    }
}

pub struct Shared {
    pub layout: Layout,
    pub live: ArcSwap<Live>,
    pub instance: String,
    pub started_at: OffsetDateTime,
    pub listeners: Vec<SocketAddr>,
    pub upstream: Arc<Upstream>,
    pub counters: AtomicCounters,
    own_leaf: Arc<OwnLeaf>,
    reload_lock: tokio::sync::Mutex<()>,
}

impl Shared {
    pub fn describe(&self) -> DaemonStatus {
        let live = self.live.load();
        let config = &live.config;
        DaemonStatus {
            version: crate::version().to_owned(),
            pid: std::process::id(),
            instance: self.instance.clone(),
            started_at: self.started_at,
            state: "serving".to_owned(),
            generation: config.generation,
            tier: config.tier(),
            expected_paid_tier_id: config.payload.expected_paid_tier_id().to_owned(),
            payload_sha256: config.payload.sha256(),
            tls: TlsStatus {
                id: config.tls.id,
                leaf_sha256: live.leaf_sha256,
                not_after: config.tls.not_after,
            },
            hosts: config.hosts.to_strings(),
            listeners: self.listeners.iter().map(SocketAddr::to_string).collect(),
            upstream: self.upstream.summary(),
            counters: self.counters.snapshot(),
        }
    }

    pub fn install(&self, live: Live) {
        self.own_leaf.set(live.leaf_sha256);
        let changed = self
            .upstream
            .set_goal(&live.config.upstream, live.config.hosts.primary().as_str());
        tracing::info!(generation = live.config.generation.get(), tier = live.config.payload.label(), "configuration loaded");
        self.live.store(Arc::new(live));
        if changed {
            let upstream = self.upstream.clone();
            tokio::spawn(async move {
                upstream.reprobe().await;
            });
        }
    }
}

impl ControlHandler for Shared {
    fn status(&self) -> DaemonStatus {
        self.describe()
    }

    async fn reload(&self, generation: Generation) -> Result<Generation, CtlError> {
        let _guard = self.reload_lock.lock().await;
        let layout = self.layout.clone();
        let live = tokio::task::spawn_blocking(move || load_live(&layout, Some(generation)))
            .await
            .map_err(|e| CtlError::new(ErrorCode::Internal, e.to_string()))?
            .map_err(|e| {
                tracing::warn!(error = %e, "reload rejected");
                CtlError::new(e.code(), e.to_string())
            })?;
        self.install(live);
        Ok(generation)
    }

    async fn reprobe(&self) -> Result<UpstreamSummary, CtlError> {
        Ok(self.upstream.reprobe().await)
    }
}

pub struct DaemonOptions {
    pub layout: Layout,
    pub https: Vec<std::net::TcpListener>,
    pub control: Option<std::os::unix::net::UnixListener>,
    pub access: Access,
    pub upstream: UpstreamSetup,
    pub watch_interval: Option<Duration>,
}

#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    #[error(transparent)]
    Load(#[from] LoadError),
    #[error("listener setup failed: {0}")]
    Io(#[from] io::Error),
    #[error("upstream TLS setup failed: {0}")]
    Tls(#[from] rustls::Error),
    #[error("launchd socket {name} activation failed: {source}")]
    Activation { name: &'static str, source: io::Error },
    #[error("agy-local serve must be started by launchd")]
    NotLaunchd,
}

pub struct Daemon {
    shared: Arc<Shared>,
    stop: watch::Sender<bool>,
    accept: Vec<JoinHandle<()>>,
    background: Vec<JoinHandle<()>>,
    graceful: Arc<GracefulShutdown>,
}

async fn serve_connection(stream: TcpStream, shared: Arc<Shared>, watcher: Watcher) {
    let acceptor = TlsAcceptor::from(shared.live.load().tls.clone());
    let Ok(Ok(tls)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await else {
        return;
    };
    let service = service_fn(move |request| router::handle(shared.clone(), request));
    let builder = auto::Builder::new(TokioExecutor::new());
    let connection = builder.serve_connection(TokioIo::new(tls), service).into_owned();
    let _ = watcher.watch(connection).await;
}

async fn accept_loop(listener: TcpListener, shared: Arc<Shared>, graceful: Arc<GracefulShutdown>, mut stop: watch::Receiver<bool>) {
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            _ = stop.changed() => return,
        };
        match accepted {
            Ok((stream, _)) => {
                let _ = stream.set_nodelay(true);
                tokio::spawn(serve_connection(stream, shared.clone(), graceful.watcher()));
            }
            Err(error) => {
                tracing::warn!(%error, "accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

impl Daemon {
    pub async fn start(options: DaemonOptions) -> Result<Self, DaemonError> {
        let layout = options.layout.clone();
        let live = tokio::task::spawn_blocking(move || load_live(&layout, None))
            .await
            .map_err(|e| DaemonError::Io(io::Error::other(e)))??;
        let mut listeners = Vec::new();
        let mut tcp = Vec::new();
        for listener in options.https {
            listener.set_nonblocking(true)?;
            listeners.push(listener.local_addr()?);
            tcp.push(TcpListener::from_std(listener)?);
        }
        let instance = instance_id();
        let own_leaf = Arc::new(OwnLeaf::new(live.leaf_sha256));
        let upstream = Upstream::new(
            options.upstream,
            listeners.clone(),
            instance.clone(),
            own_leaf.clone(),
            live.config.upstream.clone(),
            live.config.hosts.primary().as_str().to_owned(),
        )?;
        let shared = Arc::new(Shared {
            layout: options.layout,
            live: ArcSwap::from_pointee(live),
            instance,
            started_at: OffsetDateTime::now_utc(),
            listeners,
            upstream: upstream.clone(),
            counters: AtomicCounters::default(),
            own_leaf,
            reload_lock: tokio::sync::Mutex::new(()),
        });
        let (stop, _) = watch::channel(false);
        let graceful = Arc::new(GracefulShutdown::new());
        let accept = tcp
            .into_iter()
            .map(|listener| tokio::spawn(accept_loop(listener, shared.clone(), graceful.clone(), stop.subscribe())))
            .collect();
        let mut background = Vec::new();
        if let Some(control) = options.control {
            control.set_nonblocking(true)?;
            let control = UnixListener::from_std(control)?;
            background.push(tokio::spawn(ipc::serve(control, shared.clone(), options.access)));
        }
        if let Some(interval) = options.watch_interval {
            background.push(tokio::spawn(upstream.watch(interval)));
        }
        tracing::info!(instance = %shared.instance, "agy-local daemon serving");
        Ok(Self {
            shared,
            stop,
            accept,
            background,
            graceful,
        })
    }

    pub fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    pub fn listeners(&self) -> &[SocketAddr] {
        &self.shared.listeners
    }

    pub async fn shutdown(self, grace: Duration) {
        self.stop.send_replace(true);
        for handle in self.accept {
            let _ = handle.await;
        }
        for handle in &self.background {
            handle.abort();
        }
        if let Ok(graceful) = Arc::try_unwrap(self.graceful) {
            let _ = tokio::time::timeout(grace, graceful.shutdown()).await;
        }
    }
}

unsafe extern "C" {
    fn launch_activate_socket(name: *const c_char, fds: *mut *mut c_int, count: *mut libc::size_t) -> c_int;
}

pub fn activate_socket(name: &str) -> io::Result<Vec<OwnedFd>> {
    let name = CString::new(name).map_err(io::Error::other)?;
    let mut fds: *mut c_int = std::ptr::null_mut();
    let mut count: libc::size_t = 0;
    let status = unsafe { launch_activate_socket(name.as_ptr(), &mut fds, &mut count) };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status));
    }
    let owned = (0..count)
        .map(|i| unsafe { OwnedFd::from_raw_fd(*fds.add(i)) })
        .collect();
    unsafe { libc::free(fds.cast()) };
    Ok(owned)
}

pub struct Activated {
    pub https: Vec<std::net::TcpListener>,
    pub control: Option<std::os::unix::net::UnixListener>,
}

fn activate_named(name: &'static str) -> Result<Vec<OwnedFd>, DaemonError> {
    activate_socket(name).map_err(|source| {
        if source.raw_os_error() == Some(libc::ESRCH) {
            DaemonError::NotLaunchd
        } else {
            DaemonError::Activation { name, source }
        }
    })
}

pub fn activate_all() -> Result<Activated, DaemonError> {
    let mut https = Vec::new();
    for name in [SOCKET_HTTPS_V4, SOCKET_HTTPS_V6] {
        https.extend(activate_named(name)?.into_iter().map(std::net::TcpListener::from));
    }
    let control = activate_named(SOCKET_CONTROL)?
        .into_iter()
        .next()
        .map(std::os::unix::net::UnixListener::from);
    Ok(Activated { https, control })
}

fn init_logging() {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    let _ = tracing_subscriber::registry()
        .with(tracing_oslog::OsLogger::new(crate::system::LABEL, "daemon"))
        .try_init();
}

async fn terminated() {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut term), Ok(mut interrupt)) = (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) else {
        std::future::pending::<()>().await;
        return;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = interrupt.recv() => {}
    }
}

pub fn serve() -> i32 {
    init_logging();
    let activated = match activate_all() {
        Ok(activated) => activated,
        Err(DaemonError::NotLaunchd) => {
            eprintln!("agy-local: serve must be started by launchd");
            return EXIT_NOT_LAUNCHD;
        }
        Err(error) => {
            eprintln!("agy-local: {error}");
            return 1;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("agy-local: cannot start runtime: {error}");
            return 1;
        }
    };
    runtime.block_on(async move {
        let options = DaemonOptions {
            layout: Layout::system(),
            https: activated.https,
            control: activated.control,
            access: Access::ROOT,
            upstream: UpstreamSetup::system(),
            watch_interval: Some(NET_POLL_INTERVAL),
        };
        let daemon = match Daemon::start(options).await {
            Ok(daemon) => daemon,
            Err(error) => {
                tracing::error!(%error, "daemon failed to start");
                eprintln!("agy-local: {error}");
                return 1;
            }
        };
        terminated().await;
        tracing::info!("draining connections");
        daemon.shutdown(DRAIN_TIMEOUT).await;
        0
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_activation_outside_launchd_reports_esrch() {
        let error = activate_socket(SOCKET_HTTPS_V4).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ESRCH));
        assert!(matches!(activate_all(), Err(DaemonError::NotLaunchd)));
    }

    #[test]
    fn instance_ids_are_64_bit_hex() {
        let id = instance_id();
        assert_eq!(id.len(), 16);
        assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(id, instance_id());
    }
}
