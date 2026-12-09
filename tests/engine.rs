use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fs;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agy_local::daemon::upstream::UpstreamSetup;
use agy_local::daemon::upstream::crypto_provider;
use agy_local::daemon::upstream::netconf::{NetSnapshot, StaticNet};
use agy_local::daemon::upstream::resolve::StaticLookup;
use agy_local::daemon::{BoxError, Daemon, DaemonOptions};
use agy_local::domain::{CaId, Generation, ManagedHosts, Payload, ProxyUrl, ServingConfig, Tier, UpstreamPolicy};
use agy_local::ipc::{Access, ClientError, ControlClient, ErrorCode};
use agy_local::pki::{self, IssuedPki};
use agy_local::system::Layout;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::channel::Channel;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use serde_json::Value;
use tempfile::TempDir;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const HOST: &str = "daily-cloudcode-pa.googleapis.com";
const TEST_BUDGET: Duration = Duration::from_secs(60);

type TestBody = UnsyncBoxBody<Bytes, BoxError>;

async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(TEST_BUDGET, future).await.expect("test finished in time")
}

fn hosts() -> ManagedHosts {
    ManagedHosts::default()
}

fn issue() -> IssuedPki {
    pki::issue(CaId::random(), &hosts(), OffsetDateTime::now_utc()).unwrap()
}

fn server_config(pki: &IssuedPki, alpn: &[&[u8]]) -> Arc<ServerConfig> {
    let chain = vec![CertificateDer::from(pki.leaf_der.clone())];
    let key = PrivateKeyDer::from_pem_slice(pki.leaf_key_pem.as_bytes()).unwrap();
    let mut config = ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(config)
}

fn roots(cas: &[&IssuedPki]) -> Arc<RootCertStore> {
    let mut store = RootCertStore::empty();
    for ca in cas {
        store.add(CertificateDer::from(ca.ca_der.clone())).unwrap();
    }
    Arc::new(store)
}

fn client_config(cas: &[&IssuedPki], alpn: &[&[u8]]) -> Arc<ClientConfig> {
    let mut config = ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots(cas))
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(config)
}

fn verifier(cas: &[&IssuedPki]) -> Arc<dyn ServerCertVerifier> {
    WebPkiServerVerifier::builder_with_provider(roots(cas), crypto_provider())
        .build()
        .unwrap()
}

fn offline_verifier() -> Arc<dyn ServerCertVerifier> {
    verifier(&[&issue()])
}

fn full(bytes: impl Into<Bytes>) -> TestBody {
    Full::new(bytes.into()).map_err(|never| match never {}).boxed_unsync()
}

fn install_tls(layout: &Layout, pki: &IssuedPki) {
    fs::create_dir_all(&layout.tls_dir).unwrap();
    fs::write(layout.leaf_cert(pki.tls.id), &pki.leaf_pem).unwrap();
    fs::write(layout.leaf_key(pki.tls.id), pki.leaf_key_pem.as_bytes()).unwrap();
}

fn write_state(layout: &Layout, generation: u64, tier: Tier, upstream: &UpstreamPolicy, pki: &IssuedPki) {
    let config = ServingConfig {
        generation: Generation::new(generation),
        payload: Payload::builtin(tier),
        hosts: hosts(),
        upstream: upstream.clone(),
        tls: pki.tls.clone(),
        committed_at: OffsetDateTime::now_utc(),
    };
    fs::write(layout.state(), config.to_json()).unwrap();
}

struct Agy {
    dir: TempDir,
    layout: Layout,
    pki: IssuedPki,
    daemon: Daemon,
}

impl Agy {
    fn addr(&self) -> SocketAddr {
        self.daemon.listeners()[0]
    }

    fn instance(&self) -> String {
        self.daemon.shared().instance.clone()
    }

    fn control(&self) -> ControlClient {
        ControlClient::new(self.dir.path().join("ctl.sock"))
    }

    fn client(&self, h2: bool) -> Client {
        Client {
            addr: self.addr(),
            config: client_config(&[&self.pki], &[if h2 { b"h2" } else { b"http/1.1" }]),
            h2,
        }
    }

    async fn reload(&self, generation: u64) -> Result<Generation, ClientError> {
        let control = self.control();
        tokio::task::spawn_blocking(move || control.reload(Generation::new(generation)))
            .await
            .unwrap()
    }
}

struct AgyBuilder {
    policy: Box<dyn FnOnce(SocketAddr) -> UpstreamPolicy>,
    inner: Arc<dyn ServerCertVerifier>,
    dns: StaticLookup,
}

impl AgyBuilder {
    fn new(inner: Arc<dyn ServerCertVerifier>) -> Self {
        Self {
            policy: Box::new(|_| UpstreamPolicy::Direct),
            inner,
            dns: StaticLookup::default(),
        }
    }

    fn policy(mut self, policy: impl FnOnce(SocketAddr) -> UpstreamPolicy + 'static) -> Self {
        self.policy = Box::new(policy);
        self
    }

    fn dns(mut self, host: &str, ips: &[&str]) -> Self {
        self.dns
            .0
            .insert(host.to_owned(), ips.iter().map(|ip| ip.parse().unwrap()).collect());
        self
    }

    async fn start(self) -> Agy {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::under(dir.path());
        fs::create_dir_all(&layout.state_dir).unwrap();
        let pki = issue();
        install_tls(&layout, &pki);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let policy = (self.policy)(listener.local_addr().unwrap());
        write_state(&layout, 1, Tier::Ultra, &policy, &pki);
        let control = std::os::unix::net::UnixListener::bind(dir.path().join("ctl.sock")).unwrap();
        let daemon = Daemon::start(DaemonOptions {
            layout: layout.clone(),
            https: vec![listener],
            control: Some(control),
            access: Access {
                admin_uid: unsafe { libc::getuid() },
            },
            upstream: UpstreamSetup {
                port: 443,
                inner_verifier: self.inner,
                net: Arc::new(StaticNet(NetSnapshot {
                    local_addresses: vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()],
                    ipv4: true,
                    ..NetSnapshot::default()
                })),
                dns: Arc::new(self.dns),
                doh_servers: Vec::new(),
            },
            watch_interval: None,
        })
        .await
        .unwrap();
        Agy {
            dir,
            layout,
            pki,
            daemon,
        }
    }
}

struct Client {
    addr: SocketAddr,
    config: Arc<ClientConfig>,
    h2: bool,
}

impl Client {
    fn request(&self, method: Method, authority: &str, path: &str, headers: &[(&str, &str)], body: impl Into<Bytes>) -> Request<Full<Bytes>> {
        let mut builder = Request::builder().method(method);
        builder = if self.h2 {
            builder.uri(format!("https://{authority}{path}"))
        } else {
            builder.uri(path).header("host", authority)
        };
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(Full::new(body.into())).unwrap()
    }

    async fn send(&self, request: Request<Full<Bytes>>) -> Response<Incoming> {
        let tcp = TcpStream::connect(self.addr).await.unwrap();
        let tls = TlsConnector::from(self.config.clone())
            .connect(ServerName::try_from(HOST).unwrap(), tcp)
            .await
            .unwrap();
        let negotiated_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
        assert_eq!(negotiated_h2, self.h2);
        if self.h2 {
            let (mut sender, connection) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .unwrap();
            tokio::spawn(connection);
            sender.send_request(request).await.unwrap()
        } else {
            let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.unwrap();
            tokio::spawn(connection);
            sender.send_request(request).await.unwrap()
        }
    }

    async fn get(&self, path: &str, headers: &[(&str, &str)]) -> Response<Incoming> {
        self.send(self.request(Method::GET, HOST, path, headers, Bytes::new())).await
    }

    async fn post(&self, path: &str, body: impl Into<Bytes>) -> Response<Incoming> {
        self.send(self.request(Method::POST, HOST, path, &[("content-type", "application/json")], body))
            .await
    }
}

fn marker(headers: &HeaderMap) -> String {
    headers
        .get("x-agy-local")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default()
}

async fn body_bytes(response: Response<Incoming>) -> Bytes {
    response.into_body().collect().await.unwrap().to_bytes()
}

async fn body_json(response: Response<Incoming>) -> Value {
    serde_json::from_slice(&body_bytes(response).await).unwrap()
}

async fn serve_tls<F, Fut>(config: Arc<ServerConfig>, handler: F) -> SocketAddr
where
    F: Fn(Request<Incoming>) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<TestBody>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { continue };
            let acceptor = TlsAcceptor::from(config.clone());
            let handler = handler.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else { return };
                let service = service_fn(move |request| {
                    let handler = handler.clone();
                    async move { Ok::<_, Infallible>(handler(request).await) }
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    addr
}

struct Google {
    addr: SocketAddr,
    pki: IssuedPki,
    release: Arc<Notify>,
}

async fn google_service(request: Request<Incoming>, release: Arc<Notify>) -> Response<TestBody> {
    let path = request.uri().path().to_owned();
    if path == "/" {
        let mut response = Response::new(full("not found"));
        *response.status_mut() = StatusCode::NOT_FOUND;
        return response;
    }
    if path == "/echo" {
        let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (name, value) in request.headers() {
            headers
                .entry(name.as_str().to_owned())
                .or_default()
                .push(value.to_str().unwrap_or("").to_owned());
        }
        let method = request.method().to_string();
        let version = format!("{:?}", request.version());
        let uri = request.uri().to_string();
        let body = request.into_body().collect().await.unwrap().to_bytes();
        let echo = serde_json::json!({
            "method": method,
            "version": version,
            "uri": uri,
            "headers": headers,
            "body_len": body.len(),
        });
        return Response::new(full(echo.to_string()));
    }
    if path == "/v1internal:streamGenerateContent" {
        let (mut sender, body) = Channel::<Bytes, BoxError>::new(4);
        tokio::spawn(async move {
            sender.send_data(Bytes::from_static(b"data: one\n\n")).await.unwrap();
            release.notified().await;
            sender.send_data(Bytes::from_static(b"data: two\n\n")).await.unwrap();
        });
        let mut response = Response::new(body.boxed_unsync());
        response
            .headers_mut()
            .insert("content-type", HeaderValue::from_static("text/event-stream"));
        return response;
    }
    if path == "/trailers" {
        let (mut sender, body) = Channel::<Bytes, BoxError>::new(4);
        tokio::spawn(async move {
            sender.send_data(Bytes::from_static(b"payload")).await.unwrap();
            let mut trailers = HeaderMap::new();
            trailers.insert("x-checksum", HeaderValue::from_static("abc"));
            sender.send_trailers(trailers).await.unwrap();
        });
        return Response::new(body.boxed_unsync());
    }
    let mut response = Response::new(full("missing"));
    *response.status_mut() = StatusCode::NOT_FOUND;
    response
}

async fn google() -> Google {
    let pki = issue();
    let release = Arc::new(Notify::new());
    let notify = release.clone();
    let addr = serve_tls(server_config(&pki, &[b"h2", b"http/1.1"]), move |request| {
        google_service(request, notify.clone())
    })
    .await;
    Google { addr, pki, release }
}

struct ConnectProxy {
    addr: SocketAddr,
    destination: Arc<Mutex<SocketAddr>>,
    targets: Arc<Mutex<Vec<String>>>,
}

async fn connect_proxy(destination: SocketAddr) -> ConnectProxy {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let destination = Arc::new(Mutex::new(destination));
    let targets = Arc::new(Mutex::new(Vec::new()));
    let (dest, seen) = (destination.clone(), targets.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else { continue };
            let (dest, seen) = (dest.clone(), seen.clone());
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if client.read(&mut byte).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(byte[0]);
                }
                let text = String::from_utf8_lossy(&head).into_owned();
                let target = text.split_whitespace().nth(1).unwrap_or_default().to_owned();
                seen.lock().unwrap().push(target);
                let destination = *dest.lock().unwrap();
                let Ok(mut server) = TcpStream::connect(destination).await else { return };
                client
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    ConnectProxy {
        addr,
        destination,
        targets,
    }
}

async fn mitm(google: &Google, agy: &Agy) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server_config(&google.pki, &[b"http/1.1"]));
    let connector = TlsConnector::from(client_config(&[&agy.pki], &[b"http/1.1"]));
    let agy_addr = agy.addr();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { continue };
            let (acceptor, connector) = (acceptor.clone(), connector.clone());
            tokio::spawn(async move {
                let Ok(mut inbound) = acceptor.accept(stream).await else { return };
                let tcp = TcpStream::connect(agy_addr).await.unwrap();
                let mut outbound = connector
                    .connect(ServerName::try_from(HOST).unwrap(), tcp)
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
            });
        }
    });
    addr
}

fn proxy_policy(addr: SocketAddr) -> UpstreamPolicy {
    UpstreamPolicy::Proxy {
        url: ProxyUrl::parse(&format!("http://{addr}")).unwrap(),
    }
}

fn attempt_results(agy: &Agy) -> Vec<(String, String)> {
    agy.daemon
        .shared()
        .describe()
        .upstream
        .attempts
        .iter()
        .map(|a| (a.route.clone(), a.result.clone()))
        .collect()
}

fn pair(route: &str, result: &str) -> (String, String) {
    (route.to_owned(), result.to_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mock_answers_post_get_and_encoded_paths_over_h1_and_h2() {
    within(async {
        let agy = AgyBuilder::new(offline_verifier()).start().await;
        let expected_marker = format!("mock; tier=ultra; generation=1; instance={}", agy.instance());
        for h2 in [false, true] {
            let client = agy.client(h2);
            for response in [
                client.post("/v1internal:loadCodeAssist", r#"{"metadata":{}}"#).await,
                client.get("/v1internal%3AloadCodeAssist?alt=json", &[]).await,
                client.post("/v1internal%3aloadCodeAssist", "").await,
            ] {
                assert_eq!(response.status(), StatusCode::OK);
                let headers = response.headers().clone();
                assert_eq!(headers["content-type"], "application/json; charset=UTF-8");
                assert_eq!(headers["cache-control"], "private, no-store");
                assert_eq!(marker(&headers), expected_marker);
                let body = body_bytes(response).await;
                assert_eq!(headers["content-length"], body.len().to_string().as_str());
                assert_eq!(&body[..], Tier::Ultra.builtin_body());
            }
        }
        let counters = agy.daemon.shared().describe().counters;
        assert_eq!(counters.mock, 6);
        assert_eq!(counters.passthrough, 0);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn router_rejects_misdirected_loops_upgrades_and_oversized_mock_bodies() {
    within(async {
        let agy = AgyBuilder::new(offline_verifier()).start().await;
        for h2 in [false, true] {
            let client = agy.client(h2);
            let misdirected = client
                .send(client.request(Method::POST, "example.com", "/v1internal:loadCodeAssist", &[], ""))
                .await;
            assert_eq!(misdirected.status(), StatusCode::MISDIRECTED_REQUEST);
            let wrong_port = client
                .send(client.request(Method::GET, "daily-cloudcode-pa.googleapis.com:8443", "/", &[], ""))
                .await;
            assert_eq!(wrong_port.status(), StatusCode::MISDIRECTED_REQUEST);
            let explicit_port = client
                .send(client.request(Method::GET, "daily-cloudcode-pa.googleapis.com:443", "/v1internal:loadCodeAssist", &[], ""))
                .await;
            assert_eq!(explicit_port.status(), StatusCode::OK);
            let via = format!("1.1 corp-proxy, 1.1 agy-local-{}", agy.instance());
            let looped = client.get("/v1internal:loadCodeAssist", &[("via", &via)]).await;
            assert_eq!(looped.status(), StatusCode::LOOP_DETECTED);
            assert_eq!(marker(looped.headers()), format!("loop; instance={}", agy.instance()));
            let oversized = client
                .post("/v1internal:loadCodeAssist", vec![b'x'; (1 << 20) + 1])
                .await;
            assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
            let at_limit = client.post("/v1internal:loadCodeAssist", vec![b' '; 1 << 20]).await;
            assert_eq!(at_limit.status(), StatusCode::OK);
        }
        let h1 = agy.client(false);
        let upgrade = h1
            .get("/socket", &[("connection", "upgrade"), ("upgrade", "websocket")])
            .await;
        assert_eq!(upgrade.status(), StatusCode::NOT_IMPLEMENTED);
        let connect = h1
            .send(h1.request(Method::CONNECT, HOST, &format!("{HOST}:443"), &[], ""))
            .await;
        assert_eq!(connect.status(), StatusCode::NOT_IMPLEMENTED);
        let counters = agy.daemon.shared().describe().counters;
        assert_eq!(counters.loops, 2);
        assert_eq!(counters.passthrough, 0);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passthrough_through_local_proxy_strips_hop_headers_and_adds_via() {
    within(async {
        let google = google().await;
        let proxy = connect_proxy(google.addr).await;
        let proxy_addr = proxy.addr;
        let agy = AgyBuilder::new(verifier(&[&google.pki]))
            .policy(move |_| proxy_policy(proxy_addr))
            .start()
            .await;
        let h1 = agy.client(false);
        let response = h1
            .get(
                "/echo?q=1",
                &[
                    ("connection", "x-drop-me"),
                    ("x-drop-me", "1"),
                    ("keep-alive", "timeout=5"),
                    ("proxy-connection", "keep-alive"),
                    ("te", "trailers"),
                    ("authorization", "Bearer secret-token"),
                    ("x-goog-api-client", "gl-go/1.24"),
                    ("user-agent", "antigravity-test"),
                ],
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(marker(response.headers()), "passthrough; route=proxy-domain");
        let echo = body_json(response).await;
        let headers = &echo["headers"];
        assert_eq!(echo["version"], "HTTP/2.0");
        assert_eq!(echo["uri"], format!("https://{HOST}/echo?q=1"));
        assert_eq!(headers["via"][0], format!("1.1 agy-local-{}", agy.instance()));
        assert_eq!(headers["authorization"][0], "Bearer secret-token");
        assert_eq!(headers["x-goog-api-client"][0], "gl-go/1.24");
        assert_eq!(headers["user-agent"][0], "antigravity-test");
        assert_eq!(headers["te"][0], "trailers");
        for dropped in ["x-drop-me", "keep-alive", "proxy-connection", "connection", "host"] {
            assert!(headers.get(dropped).is_none(), "{dropped} leaked upstream");
        }
        let h2 = agy.client(true);
        let posted = h2
            .send(h2.request(Method::POST, HOST, "/echo", &[], vec![b'z'; 300_000]))
            .await;
        assert_eq!(posted.status(), StatusCode::OK);
        assert_eq!(body_json(posted).await["body_len"], 300_000);
        let targets = proxy.targets.lock().unwrap().clone();
        assert!(!targets.is_empty());
        assert!(targets.iter().all(|t| t == &format!("{HOST}:443")), "{targets:?}");
        let status = agy.daemon.shared().describe();
        assert_eq!(status.upstream.route.as_deref(), Some("proxy-domain"));
        assert_eq!(status.upstream.network, "proxy");
        assert_eq!(status.upstream.alpn.as_deref(), Some("h2"));
        assert_eq!(status.upstream.peer, Some(proxy_addr.to_string()));
        assert_eq!(attempt_results(&agy), [pair("proxy-domain", "ok")]);
        assert_eq!(status.counters.passthrough, 2);
        assert_eq!(status.counters.upstream_errors, 0);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sse_chunks_stream_before_upstream_finishes_and_trailers_survive() {
    within(async {
        let google = google().await;
        let proxy = connect_proxy(google.addr).await;
        let proxy_addr = proxy.addr;
        let agy = AgyBuilder::new(verifier(&[&google.pki]))
            .policy(move |_| proxy_policy(proxy_addr))
            .start()
            .await;
        for h2 in [true, false] {
            let client = agy.client(h2);
            let response = client
                .post("/v1internal:streamGenerateContent?alt=sse", r#"{"contents":[]}"#)
                .await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()["content-type"], "text/event-stream");
            let mut body = response.into_body();
            let first = tokio::time::timeout(Duration::from_secs(5), body.frame())
                .await
                .expect("first SSE chunk arrives while upstream is still open")
                .unwrap()
                .unwrap();
            assert_eq!(first.into_data().unwrap(), Bytes::from_static(b"data: one\n\n"));
            assert!(
                tokio::time::timeout(Duration::from_millis(200), body.frame())
                    .await
                    .is_err(),
                "stream ended before upstream released it"
            );
            google.release.notify_one();
            let rest = body.collect().await.unwrap().to_bytes();
            assert_eq!(rest, Bytes::from_static(b"data: two\n\n"));
        }
        let h2 = agy.client(true);
        let response = h2.get("/trailers", &[("te", "trailers")]).await;
        let collected = response.into_body().collect().await.unwrap();
        let trailers = collected.trailers().cloned().expect("trailers forwarded");
        assert_eq!(trailers["x-checksum"], "abc");
        assert_eq!(collected.to_bytes(), Bytes::from_static(b"payload"));
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_is_self_blocks_proxy_at_listener_and_loopback_dns() {
    within(async {
        let agy = AgyBuilder::new(offline_verifier())
            .policy(proxy_policy)
            .start()
            .await;
        let response = agy.client(true).get("/v1internal:countTokens", &[]).await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let error = body_json(response).await;
        assert_eq!(error["error"]["message"], "agy-local: upstream unavailable (no_route)");
        assert_eq!(error["error"]["status"], "UNAVAILABLE");
        assert_eq!(attempt_results(&agy), [pair("proxy-domain", "loop"), pair("proxy-ip", "dns")]);
        let detail = agy.daemon.shared().describe().upstream.attempts[0].detail.clone().unwrap();
        assert!(detail.contains("own listener"), "{detail}");

        let direct = AgyBuilder::new(offline_verifier())
            .dns(HOST, &["127.0.0.1", "::1", "::ffff:127.0.0.1"])
            .start()
            .await;
        let summary = direct.daemon.shared().upstream.reprobe().await;
        assert_eq!(summary.network, "offline");
        assert_eq!(summary.route, None);
        assert_eq!(attempt_results(&direct), [pair("direct", "loop"), pair("direct-doh", "dns")]);
        let mock = direct.client(false).post("/v1internal:loadCodeAssist", "{}").await;
        assert_eq!(mock.status(), StatusCode::OK, "mock still answers while offline");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_proxy_port_on_loopback_is_not_a_false_positive() {
    within(async {
        let google = google().await;
        let proxy = connect_proxy(google.addr).await;
        let proxy_addr = proxy.addr;
        assert!(proxy_addr.ip().is_loopback());
        let agy = AgyBuilder::new(verifier(&[&google.pki]))
            .policy(move |_| proxy_policy(proxy_addr))
            .start()
            .await;
        let summary = agy.daemon.shared().upstream.reprobe().await;
        assert_eq!(summary.route.as_deref(), Some("proxy-domain"));
        assert_eq!(summary.peer, Some(proxy_addr.to_string()));
        assert_eq!(attempt_results(&agy), [pair("proxy-domain", "ok")]);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_leaf_is_detected_before_any_request_is_sent() {
    within(async {
        let google = google().await;
        let proxy = connect_proxy(google.addr).await;
        let proxy_addr = proxy.addr;
        let agy = AgyBuilder::new(verifier(&[&google.pki]))
            .policy(move |_| proxy_policy(proxy_addr))
            .start()
            .await;
        *proxy.destination.lock().unwrap() = agy.addr();
        let summary = agy.daemon.shared().upstream.reprobe().await;
        assert_eq!(summary.route, None);
        assert_eq!(attempt_results(&agy), [pair("proxy-domain", "loop"), pair("proxy-ip", "dns")]);
        let detail = summary.attempts[0].detail.clone().unwrap();
        assert!(detail.contains("own leaf certificate"), "{detail}");
        let counters = agy.daemon.shared().describe().counters;
        assert_eq!(counters.loops, 0, "no request reached the router");
        assert_eq!(counters.passthrough, 0);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn via_echo_catches_tls_intercepting_proxy_loops() {
    within(async {
        let google = google().await;
        let proxy = connect_proxy(google.addr).await;
        let proxy_addr = proxy.addr;
        let agy = AgyBuilder::new(verifier(&[&google.pki]))
            .policy(move |_| proxy_policy(proxy_addr))
            .start()
            .await;
        let summary = agy.daemon.shared().upstream.reprobe().await;
        assert_eq!(summary.route.as_deref(), Some("proxy-domain"));
        let interceptor = mitm(&google, &agy).await;
        *proxy.destination.lock().unwrap() = interceptor;
        let response = agy.client(true).get("/v1internal:listExperiments", &[]).await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(marker(response.headers()), "passthrough; error=loop");
        let error = body_json(response).await;
        assert_eq!(error["error"]["message"], "agy-local: upstream unavailable (loop)");
        let counters = agy.daemon.shared().describe().counters;
        assert!(counters.loops >= 2, "inner hop answered 508 and outer hop detected it");
        assert_eq!(counters.upstream_errors, 1);
        let summary = agy.daemon.shared().upstream.reprobe().await;
        assert_eq!(summary.route, None);
        let attempts = attempt_results(&agy);
        assert_eq!(attempts[0], pair("proxy-domain", "loop"));
        let detail = summary.attempts[0].detail.clone().unwrap();
        assert!(detail.contains("via echo"), "{detail}");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_swaps_live_atomically_and_bad_reloads_keep_the_old_live() {
    within(async {
        let agy = AgyBuilder::new(offline_verifier()).start().await;
        let policy = UpstreamPolicy::Direct;
        write_state(&agy.layout, 2, Tier::Pro, &policy, &agy.pki);
        assert_eq!(agy.reload(2).await.unwrap(), Generation::new(2));
        let status = agy.control().status().unwrap();
        assert_eq!(status.generation, Generation::new(2));
        assert_eq!(status.tier, Tier::Pro);
        assert_eq!(status.expected_paid_tier_id, "g1-pro-tier");
        let pro = agy.client(true).post("/v1internal:loadCodeAssist", "{}").await;
        assert!(marker(pro.headers()).starts_with("mock; tier=pro; generation=2;"));
        assert_eq!(body_json(pro).await["paidTier"]["id"], "g1-pro-tier");

        let addr = agy.addr();
        let config = client_config(&[&agy.pki], &[b"h2"]);
        let hammer = tokio::spawn(async move {
            let client = Client { addr, config, h2: true };
            let mut seen = Vec::new();
            for _ in 0..40 {
                let response = client.post("/v1internal:loadCodeAssist", "{}").await;
                let header = marker(response.headers());
                let body = body_json(response).await;
                seen.push((header, body["paidTier"]["id"].as_str().unwrap().to_owned()));
            }
            seen
        });
        for (generation, tier) in [(3, Tier::Ultra), (4, Tier::Pro), (5, Tier::Ultra)] {
            write_state(&agy.layout, generation, tier, &policy, &agy.pki);
            agy.reload(generation).await.unwrap();
        }
        for (header, paid_tier) in hammer.await.unwrap() {
            let generation: u64 = header
                .split("; ")
                .find_map(|p| p.strip_prefix("generation="))
                .unwrap()
                .parse()
                .unwrap();
            let expected = if generation.is_multiple_of(2) { "g1-pro-tier" } else { "g1-ultra-tier" };
            assert_eq!(paid_tier, expected, "{header}");
        }

        let remote = |result: Result<Generation, ClientError>| match result {
            Err(ClientError::Remote(error)) => error.code,
            other => panic!("expected remote error, got {other:?}"),
        };
        assert_eq!(remote(agy.reload(9).await), ErrorCode::GenerationMismatch);
        let missing = issue();
        write_state(&agy.layout, 6, Tier::Pro, &policy, &missing);
        assert_eq!(remote(agy.reload(6).await), ErrorCode::TlsLoadFailed);
        let mut forged = missing;
        forged.tls.id = agy.pki.tls.id;
        write_state(&agy.layout, 7, Tier::Pro, &policy, &forged);
        assert_eq!(remote(agy.reload(7).await), ErrorCode::TlsLoadFailed);
        fs::write(agy.layout.state(), b"{not json").unwrap();
        assert_eq!(remote(agy.reload(8).await), ErrorCode::InvalidState);

        let status = agy.control().status().unwrap();
        assert_eq!(status.generation, Generation::new(5));
        assert_eq!(status.tier, Tier::Ultra);
        assert_eq!(status.tls.leaf_sha256, agy.pki.tls.leaf_sha256);
        let ultra = agy.client(false).post("/v1internal:loadCodeAssist", "{}").await;
        assert_eq!(marker(ultra.headers()), format!("mock; tier=ultra; generation=5; instance={}", agy.instance()));

        let rotated = issue();
        install_tls(&agy.layout, &rotated);
        write_state(&agy.layout, 6, Tier::Pro, &policy, &rotated);
        agy.reload(6).await.unwrap();
        let status = agy.control().status().unwrap();
        assert_eq!(status.tls.leaf_sha256, rotated.tls.leaf_sha256);
        assert_eq!(status.tls.id, rotated.tls.id);
        let client = Client {
            addr,
            config: client_config(&[&rotated], &[b"h2"]),
            h2: true,
        };
        let response = client.post("/v1internal:loadCodeAssist", "{}").await;
        assert!(marker(response.headers()).starts_with("mock; tier=pro; generation=6;"));
        let stale = TlsConnector::from(client_config(&[&agy.pki], &[b"h2"]))
            .connect(ServerName::try_from(HOST).unwrap(), TcpStream::connect(addr).await.unwrap())
            .await;
        assert!(stale.is_err(), "new connections present the rotated leaf");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_reports_listeners_and_shutdown_stops_accepting() {
    within(async {
        let agy = AgyBuilder::new(offline_verifier()).start().await;
        let status = agy.control().status().unwrap();
        assert_eq!(status.listeners, [agy.addr().to_string()]);
        assert_eq!(status.state, "serving");
        assert_eq!(status.instance.len(), 16);
        assert_eq!(status.payload_sha256, Payload::builtin(Tier::Ultra).sha256());
        assert_eq!(status.tls.id, agy.pki.tls.id);
        assert_eq!(status.hosts, [HOST]);
        let addr = agy.addr();
        agy.daemon.shutdown(Duration::from_secs(1)).await;
        assert!(TcpStream::connect(addr).await.is_err());
    })
    .await;
}
