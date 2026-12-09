use std::collections::VecDeque;
use std::error::Error as StdError;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use hickory_proto::rr::RecordType;
use http::header::{ACCEPT, CONTENT_TYPE, HOST};
use http::{Request, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper::rt::{Read, ReadBufCursor, Write};
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_socks::tcp::Socks5Stream;

use super::netconf::NetSnapshot;
use super::resolve::{
    BoxFuture, Cache, DNS_TIMEOUT, DOH_PATH, DnsLookup, Record, ResolveError, build_query, filter, interleave,
    is_self_address, parse_response,
};
use super::verify::is_own_leaf;
use crate::domain::{ProxyScheme, ProxyUrl, UpstreamPolicy};

pub const HTTPS_PORT: u16 = 443;
pub const TCP_TIMEOUT: Duration = Duration::from_secs(3);
pub const PROXY_TIMEOUT: Duration = Duration::from_secs(5);
pub const TLS_TIMEOUT: Duration = Duration::from_secs(5);
pub const DOH_SERVER_TIMEOUT: Duration = Duration::from_secs(2);
pub const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);
pub const MAX_CONNECT_HEADER: usize = 16 * 1024;
pub const MAX_DOH_RESPONSE: usize = 64 * 1024;
pub const ALPN_H2: &[u8] = b"h2";
pub const ALPN_HTTP11: &[u8] = b"http/1.1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Dns,
    Connect,
    Tls,
    Loop,
    Timeout,
    NoRoute,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Dns => "dns",
            Reason::Connect => "connect",
            Reason::Tls => "tls",
            Reason::Loop => "loop",
            Reason::Timeout => "timeout",
            Reason::NoRoute => "no_route",
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{reason}: {detail}")]
pub struct UpstreamError {
    pub reason: Reason,
    pub detail: String,
}

impl UpstreamError {
    pub fn new(reason: Reason, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
        }
    }

    fn io(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::TimedOut {
            Self::new(Reason::Timeout, error.to_string())
        } else {
            Self::new(Reason::Connect, error.to_string())
        }
    }
}

impl From<ResolveError> for UpstreamError {
    fn from(error: ResolveError) -> Self {
        match error {
            ResolveError::ResolvesToSelf => UpstreamError::new(Reason::Loop, error.to_string()),
            other => UpstreamError::new(Reason::Dns, other.to_string()),
        }
    }
}

fn find_reason(error: &(dyn StdError + 'static)) -> Option<Reason> {
    let mut current = Some(error);
    while let Some(error) = current {
        if let Some(upstream) = error.downcast_ref::<UpstreamError>() {
            return Some(upstream.reason);
        }
        if error.downcast_ref::<crate::daemon::proxy::IdleExpired>().is_some() {
            return Some(Reason::Timeout);
        }
        if let Some(io) = error.downcast_ref::<io::Error>() {
            if io.kind() == io::ErrorKind::TimedOut {
                return Some(Reason::Timeout);
            }
            if let Some(reason) = io.get_ref().and_then(|inner| find_reason(inner)) {
                return Some(reason);
            }
        }
        current = error.source();
    }
    is_own_leaf(error).then_some(Reason::Loop)
}

pub fn reason_of(error: &(dyn StdError + 'static)) -> Reason {
    find_reason(error).unwrap_or(Reason::Connect)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RouteKind {
    ProxyDomain,
    ProxyIp,
    Direct,
    DirectDoh,
}

impl RouteKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RouteKind::ProxyDomain => "proxy-domain",
            RouteKind::ProxyIp => "proxy-ip",
            RouteKind::Direct => "direct",
            RouteKind::DirectDoh => "direct-doh",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub kind: RouteKind,
    pub proxy: Option<ProxyUrl>,
}

impl Route {
    pub fn describe(&self) -> String {
        match &self.proxy {
            Some(proxy) => format!("{} via {}", self.kind.as_str(), proxy.redacted()),
            None => self.kind.as_str().to_owned(),
        }
    }
}

fn system_proxy(scheme: ProxyScheme, host: &str, port: u16) -> Option<ProxyUrl> {
    let host = if host.contains(':') { format!("[{host}]") } else { host.to_owned() };
    ProxyUrl::parse(&format!("{}://{host}:{port}", scheme.as_str())).ok()
}

pub fn candidates(policy: &UpstreamPolicy, net: &NetSnapshot, host: &str) -> Vec<Route> {
    let mut proxies: Vec<ProxyUrl> = Vec::new();
    let direct = match policy {
        UpstreamPolicy::Proxy { url } => {
            proxies.push(url.clone());
            false
        }
        UpstreamPolicy::Direct => true,
        UpstreamPolicy::Auto { caller_proxy } => {
            if !net.excluded(host) {
                proxies.extend(
                    net.https_proxy
                        .as_ref()
                        .and_then(|p| system_proxy(ProxyScheme::Http, &p.host, p.port)),
                );
                proxies.extend(
                    net.socks_proxy
                        .as_ref()
                        .and_then(|p| system_proxy(ProxyScheme::Socks5, &p.host, p.port)),
                );
            }
            proxies.extend(caller_proxy.clone());
            true
        }
    };
    let mut routes: Vec<Route> = Vec::new();
    for proxy in proxies {
        for kind in [RouteKind::ProxyDomain, RouteKind::ProxyIp] {
            let route = Route {
                kind,
                proxy: Some(proxy.clone()),
            };
            if !routes.contains(&route) {
                routes.push(route);
            }
        }
    }
    if direct {
        routes.push(Route {
            kind: RouteKind::Direct,
            proxy: None,
        });
        routes.push(Route {
            kind: RouteKind::DirectDoh,
            proxy: None,
        });
    }
    routes
}

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Stream for T {}

pub type BoxStream = Box<dyn Stream>;

fn canonical_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

fn is_own_listener(addr: SocketAddr, listeners: &[SocketAddr]) -> bool {
    let addr = canonical_addr(addr);
    listeners.iter().any(|listener| {
        let listener = canonical_addr(*listener);
        listener == addr
            || (listener.port() == addr.port()
                && ((listener.ip().is_unspecified() && addr.ip().is_loopback())
                    || (addr.ip().is_unspecified() && listener.ip().is_loopback())))
    })
}

async fn race_staggered<T, E, I, F, Fut>(
    items: impl IntoIterator<Item = I>,
    delay: Duration,
    empty_error: E,
    on_join_error: impl Fn(tokio::task::JoinError) -> E,
    mut make: F,
) -> Result<T, E>
where
    T: Send + 'static,
    E: Send + 'static,
    F: FnMut(I) -> Fut,
    Fut: std::future::Future<Output = Result<T, E>> + Send + 'static,
{
    let mut queue: VecDeque<I> = items.into_iter().collect();
    let mut running = JoinSet::new();
    let mut last_error = empty_error;
    loop {
        if running.is_empty() {
            match queue.pop_front() {
                Some(item) => {
                    running.spawn(make(item));
                }
                None => return Err(last_error),
            }
        }
        let joined = tokio::select! {
            joined = running.join_next() => joined,
            _ = tokio::time::sleep(delay), if !queue.is_empty() => {
                if let Some(item) = queue.pop_front() {
                    running.spawn(make(item));
                }
                continue;
            }
        };
        match joined {
            Some(Ok(Ok(value))) => return Ok(value),
            Some(Ok(Err(error))) => {
                last_error = error;
                if let Some(item) = queue.pop_front() {
                    running.spawn(make(item));
                }
            }
            Some(Err(join)) => last_error = on_join_error(join),
            None => {}
        }
    }
}

pub async fn happy_eyeballs(addrs: &[SocketAddr], delay: Duration, attempt: Duration) -> io::Result<TcpStream> {
    race_staggered(
        addrs.iter().copied(),
        delay,
        io::Error::new(io::ErrorKind::AddrNotAvailable, "no addresses to connect to"),
        |join| io::Error::other(join.to_string()),
        move |addr| async move {
            tokio::time::timeout(attempt, TcpStream::connect(addr))
                .await
                .unwrap_or_else(|_| {
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("connect to {addr} timed out"),
                    ))
                })
        },
    )
    .await
}

pub async fn http_connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    authority: &str,
    credentials: Option<(&str, &str)>,
) -> Result<(), UpstreamError> {
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some((user, pass)) = credentials {
        request.push_str(&format!("Proxy-Authorization: Basic {}\r\n", BASE64.encode(format!("{user}:{pass}"))));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await.map_err(UpstreamError::io)?;
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_CONNECT_HEADER {
            return Err(UpstreamError::new(Reason::Connect, "proxy CONNECT response header exceeds 16 KiB"));
        }
        if stream.read(&mut byte).await.map_err(UpstreamError::io)? == 0 {
            return Err(UpstreamError::new(Reason::Connect, "proxy closed the connection during CONNECT"));
        }
        head.push(byte[0]);
    }
    let status_line = String::from_utf8_lossy(head.split(|b| *b == b'\n').next().unwrap_or_default()).into_owned();
    let mut parts = status_line.split_whitespace();
    let version_ok = parts.next().is_some_and(|v| v.starts_with("HTTP/1."));
    match parts.next() {
        Some("200") if version_ok => Ok(()),
        _ => Err(UpstreamError::new(
            Reason::Connect,
            format!("proxy CONNECT refused: {}", status_line.trim()),
        )),
    }
}

#[derive(Clone, Debug)]
pub enum Target {
    Domain(String, u16),
    Ip(SocketAddr),
}

impl Target {
    fn authority(&self) -> String {
        match self {
            Target::Domain(host, port) => format!("{host}:{port}"),
            Target::Ip(addr) => addr.to_string(),
        }
    }
}

pub struct Established {
    pub stream: TlsStream<BoxStream>,
    pub peer: SocketAddr,
    pub h2: bool,
}

impl Established {
    pub fn alpn(&self) -> &'static str {
        if self.h2 { "h2" } else { "http/1.1" }
    }
}

async fn connect_through_proxy(
    proxy_addrs: &[SocketAddr],
    listeners: &[SocketAddr],
    proxy: &ProxyUrl,
    target: &Target,
) -> Result<(BoxStream, SocketAddr), UpstreamError> {
    let tcp = happy_eyeballs(proxy_addrs, HAPPY_EYEBALLS_DELAY, TCP_TIMEOUT)
        .await
        .map_err(UpstreamError::io)?;
    let peer = tcp.peer_addr().map_err(UpstreamError::io)?;
    if is_own_listener(peer, listeners) {
        return Err(UpstreamError::new(
            Reason::Loop,
            format!("proxy peer {peer} is agy-local's own listener"),
        ));
    }
    let handshake = async {
        match proxy.scheme() {
            ProxyScheme::Http => {
                let mut tcp = tcp;
                http_connect(&mut tcp, &target.authority(), proxy.credentials()).await?;
                Ok::<BoxStream, UpstreamError>(Box::new(tcp))
            }
            ProxyScheme::Socks5 | ProxyScheme::Socks5h => {
                let socks = |e: tokio_socks::Error| UpstreamError::new(Reason::Connect, format!("SOCKS5 proxy: {e}"));
                let stream = match (target, proxy.credentials()) {
                    (Target::Domain(host, port), None) => {
                        Socks5Stream::connect_with_socket(tcp, (host.as_str(), *port)).await
                    }
                    (Target::Domain(host, port), Some((user, pass))) => {
                        Socks5Stream::connect_with_password_and_socket(tcp, (host.as_str(), *port), user, pass).await
                    }
                    (Target::Ip(addr), None) => Socks5Stream::connect_with_socket(tcp, *addr).await,
                    (Target::Ip(addr), Some((user, pass))) => {
                        Socks5Stream::connect_with_password_and_socket(tcp, *addr, user, pass).await
                    }
                }
                .map_err(socks)?;
                Ok(Box::new(stream) as BoxStream)
            }
        }
    };
    let stream = tokio::time::timeout(PROXY_TIMEOUT, handshake)
        .await
        .map_err(|_| UpstreamError::new(Reason::Timeout, "proxy handshake timed out"))??;
    Ok((stream, peer))
}

pub struct Dialer {
    pub tls: Arc<ClientConfig>,
    pub doh_tls: Arc<ClientConfig>,
    pub listeners: Vec<SocketAddr>,
    pub dns: Arc<dyn DnsLookup>,
    pub doh_servers: Vec<IpAddr>,
    pub port: u16,
    pub cache: Cache,
}

impl Dialer {
    fn self_addresses(&self, net: &NetSnapshot) -> Vec<IpAddr> {
        let mut out = net.local_addresses.clone();
        out.extend(self.listeners.iter().map(SocketAddr::ip));
        out
    }

    pub async fn dial(&self, route: &Route, net: &NetSnapshot, host: &str) -> Result<Established, UpstreamError> {
        let (stream, peer) = self.open(route, net, host).await?;
        let name = ServerName::try_from(host.to_owned()).map_err(|e| UpstreamError::new(Reason::Tls, e.to_string()))?;
        let stream = self.handshake(self.tls.clone(), stream, name).await?;
        let h2 = stream.get_ref().1.alpn_protocol() == Some(ALPN_H2);
        Ok(Established { stream, peer, h2 })
    }

    async fn open(&self, route: &Route, net: &NetSnapshot, host: &str) -> Result<(BoxStream, SocketAddr), UpstreamError> {
        match (route.kind, &route.proxy) {
            (RouteKind::Direct, _) => {
                let ips = self.resolve_direct(net, host).await?;
                self.connect_direct(&ips, net).await
            }
            (RouteKind::DirectDoh, _) => {
                let ips = self.resolve_doh(None, net, host).await?;
                self.connect_direct(&ips, net).await
            }
            (RouteKind::ProxyDomain, Some(proxy)) => {
                self.through_proxy(proxy, &Target::Domain(host.to_owned(), self.port))
                    .await
            }
            (RouteKind::ProxyIp, Some(proxy)) => {
                let ips = self.resolve_doh(Some(proxy), net, host).await?;
                self.connect_proxy_ips(proxy, &ips).await
            }
            (_, None) => Err(UpstreamError::new(Reason::NoRoute, "proxy route without proxy")),
        }
    }

    async fn resolve_direct(&self, net: &NetSnapshot, host: &str) -> Result<Vec<IpAddr>, UpstreamError> {
        let key = format!("direct/{host}");
        if let Some(ips) = self.cache.get(&key, Instant::now()) {
            return Ok(ips);
        }
        let records = tokio::time::timeout(DNS_TIMEOUT, self.dns.lookup(host, &net.dns_servers))
            .await
            .map_err(|_| UpstreamError::new(Reason::Timeout, "dns lookup timed out"))??;
        let answers = filter(&records, &self.self_addresses(net))?;
        self.cache.put(&key, &answers, Instant::now());
        Ok(interleave(&answers))
    }

    async fn resolve_doh(&self, proxy: Option<&ProxyUrl>, net: &NetSnapshot, host: &str) -> Result<Vec<IpAddr>, UpstreamError> {
        let key = format!("doh/{}/{host}", proxy.map(ProxyUrl::authority).unwrap_or_default());
        if let Some(ips) = self.cache.get(&key, Instant::now()) {
            return Ok(ips);
        }
        let mut last = UpstreamError::new(Reason::Dns, "no DNS-over-HTTPS servers configured");
        for server in &self.doh_servers {
            match tokio::time::timeout(DOH_SERVER_TIMEOUT, self.doh_resolve_server(proxy, *server, host)).await {
                Ok(Ok(records)) => match filter(&records, &self.self_addresses(net)) {
                    Ok(answers) => {
                        self.cache.put(&key, &answers, Instant::now());
                        return Ok(interleave(&answers));
                    }
                    Err(error) => last = error.into(),
                },
                Ok(Err(error)) => last = error,
                Err(_) => last = UpstreamError::new(Reason::Timeout, format!("DNS-over-HTTPS via {server} timed out")),
            }
        }
        Err(last)
    }

    async fn doh_resolve_server(
        &self,
        proxy: Option<&ProxyUrl>,
        server: IpAddr,
        host: &str,
    ) -> Result<Vec<Record>, UpstreamError> {
        let (aaaa, a) = tokio::join!(
            self.doh_query(proxy, server, host, RecordType::AAAA),
            self.doh_query(proxy, server, host, RecordType::A),
        );
        match (aaaa, a) {
            (Ok(mut first), Ok(second)) => {
                first.extend(second);
                Ok(first)
            }
            (Ok(records), Err(_)) | (Err(_), Ok(records)) if !records.is_empty() => Ok(records),
            (Err(error), _) | (_, Err(error)) => Err(error),
        }
    }

    async fn doh_query(
        &self,
        proxy: Option<&ProxyUrl>,
        server: IpAddr,
        host: &str,
        record_type: RecordType,
    ) -> Result<Vec<Record>, UpstreamError> {
        let dns = |e: &dyn fmt::Display| UpstreamError::new(Reason::Dns, format!("DNS-over-HTTPS via {server}: {e}"));
        let query = build_query(host, record_type)?;
        let (stream, _) = match proxy {
            Some(proxy) => {
                self.through_proxy(proxy, &Target::Ip(SocketAddr::new(server, HTTPS_PORT)))
                    .await?
            }
            None => self.connect_plain(&[SocketAddr::new(server, HTTPS_PORT)]).await?,
        };
        let stream = self
            .handshake(self.doh_tls.clone(), stream, ServerName::IpAddress(server.into()))
            .await?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| dns(&e))?;
        tokio::spawn(connection);
        let authority = match server {
            IpAddr::V6(v6) => format!("[{v6}]"),
            IpAddr::V4(v4) => v4.to_string(),
        };
        let request = Request::post(DOH_PATH)
            .header(HOST, &authority)
            .header(CONTENT_TYPE, "application/dns-message")
            .header(ACCEPT, "application/dns-message")
            .body(Full::new(Bytes::from(query)))
            .map_err(|e| dns(&e))?;
        sender.ready().await.map_err(|e| dns(&e))?;
        let response = sender.send_request(request).await.map_err(|e| dns(&e))?;
        if !response.status().is_success() {
            return Err(dns(&format!("status {}", response.status())));
        }
        let body = Limited::new(response.into_body(), MAX_DOH_RESPONSE)
            .collect()
            .await
            .map_err(|e| dns(&e))?
            .to_bytes();
        Ok(parse_response(&body)?)
    }

    async fn connect_plain(&self, addrs: &[SocketAddr]) -> Result<(BoxStream, SocketAddr), UpstreamError> {
        let stream = happy_eyeballs(addrs, HAPPY_EYEBALLS_DELAY, TCP_TIMEOUT)
            .await
            .map_err(UpstreamError::io)?;
        let peer = stream.peer_addr().map_err(UpstreamError::io)?;
        Ok((Box::new(stream), peer))
    }

    async fn connect_direct(&self, ips: &[IpAddr], net: &NetSnapshot) -> Result<(BoxStream, SocketAddr), UpstreamError> {
        let own = self.self_addresses(net);
        let addrs: Vec<SocketAddr> = ips
            .iter()
            .filter(|ip| !is_self_address(**ip, &own))
            .map(|ip| SocketAddr::new(*ip, self.port))
            .collect();
        if addrs.is_empty() {
            return Err(UpstreamError::new(Reason::Loop, "every candidate address belongs to this machine"));
        }
        let (stream, peer) = self.connect_plain(&addrs).await?;
        if is_self_address(peer.ip(), &own) {
            return Err(UpstreamError::new(Reason::Loop, format!("connected peer {peer} is this machine")));
        }
        Ok((stream, peer))
    }

    async fn proxy_addresses(&self, proxy: &ProxyUrl) -> Result<Vec<SocketAddr>, UpstreamError> {
        let addrs: Vec<SocketAddr> = match proxy.ip() {
            Some(ip) => vec![SocketAddr::new(ip, proxy.port())],
            None => tokio::time::timeout(TCP_TIMEOUT, tokio::net::lookup_host((proxy.host(), proxy.port())))
                .await
                .map_err(|_| UpstreamError::new(Reason::Timeout, "proxy host lookup timed out"))?
                .map_err(|e| UpstreamError::new(Reason::Dns, format!("proxy host lookup failed: {e}")))?
                .collect(),
        };
        let allowed: Vec<SocketAddr> = addrs
            .iter()
            .copied()
            .filter(|addr| !is_own_listener(*addr, &self.listeners))
            .collect();
        if allowed.is_empty() {
            return Err(UpstreamError::new(
                Reason::Loop,
                format!("proxy {} is agy-local's own listener", proxy.redacted()),
            ));
        }
        Ok(allowed)
    }

    async fn connect_proxy_ips(&self, proxy: &ProxyUrl, ips: &[IpAddr]) -> Result<(BoxStream, SocketAddr), UpstreamError> {
        let proxy_addrs = Arc::new(self.proxy_addresses(proxy).await?);
        let listeners = Arc::new(self.listeners.clone());
        let proxy = proxy.clone();
        let port = self.port;
        race_staggered(
            ips.iter().copied(),
            HAPPY_EYEBALLS_DELAY,
            UpstreamError::new(Reason::NoRoute, "no addresses"),
            |join| UpstreamError::new(Reason::Connect, join.to_string()),
            move |ip| {
                let proxy_addrs = proxy_addrs.clone();
                let listeners = listeners.clone();
                let proxy = proxy.clone();
                async move {
                    connect_through_proxy(&proxy_addrs, &listeners, &proxy, &Target::Ip(SocketAddr::new(ip, port)))
                        .await
                }
            },
        )
        .await
    }

    async fn through_proxy(&self, proxy: &ProxyUrl, target: &Target) -> Result<(BoxStream, SocketAddr), UpstreamError> {
        let addrs = self.proxy_addresses(proxy).await?;
        connect_through_proxy(&addrs, &self.listeners, proxy, target).await
    }

    async fn handshake(
        &self,
        config: Arc<ClientConfig>,
        stream: BoxStream,
        name: ServerName<'static>,
    ) -> Result<TlsStream<BoxStream>, UpstreamError> {
        match tokio::time::timeout(TLS_TIMEOUT, TlsConnector::from(config).connect(name, stream)).await {
            Err(_) => Err(UpstreamError::new(Reason::Timeout, "TLS handshake timed out")),
            Ok(Err(error)) if is_own_leaf(&error) => Err(UpstreamError::new(
                Reason::Loop,
                "upstream presented agy-local's own leaf certificate",
            )),
            Ok(Err(error)) => Err(UpstreamError::new(Reason::Tls, error.to_string())),
            Ok(Ok(stream)) => Ok(stream),
        }
    }
}

pub struct UpstreamConn {
    io: TokioIo<TlsStream<BoxStream>>,
    h2: bool,
}

impl Read for UpstreamConn {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: ReadBufCursor<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl Write for UpstreamConn {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write_vectored(cx, bufs)
    }
}

impl Connection for UpstreamConn {
    fn connected(&self) -> Connected {
        let connected = Connected::new();
        if self.h2 { connected.negotiated_h2() } else { connected }
    }
}

#[derive(Clone)]
pub struct Connector {
    dialer: Arc<Dialer>,
    route: Route,
    net: Arc<NetSnapshot>,
}

impl Connector {
    pub fn new(dialer: Arc<Dialer>, route: Route, net: Arc<NetSnapshot>) -> Self {
        Self { dialer, route, net }
    }
}

impl tower_service::Service<Uri> for Connector {
    type Response = UpstreamConn;
    type Error = UpstreamError;
    type Future = BoxFuture<'static, Result<UpstreamConn, UpstreamError>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            let host = uri
                .host()
                .ok_or_else(|| UpstreamError::new(Reason::NoRoute, "upstream URI without host"))?
                .to_owned();
            let established = this.dialer.dial(&this.route, &this.net, &host).await?;
            Ok(UpstreamConn {
                h2: established.h2,
                io: TokioIo::new(established.stream),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::upstream::netconf::ProxySetting;
    use tokio::net::TcpListener;

    fn kinds(routes: &[Route]) -> Vec<String> {
        routes.iter().map(Route::describe).collect()
    }

    #[test]
    fn auto_policy_orders_system_then_caller_then_direct() {
        let net = NetSnapshot {
            https_proxy: Some(ProxySetting {
                host: "127.0.0.1".into(),
                port: 7890,
            }),
            socks_proxy: Some(ProxySetting {
                host: "127.0.0.1".into(),
                port: 7891,
            }),
            ..NetSnapshot::default()
        };
        let policy = UpstreamPolicy::Auto {
            caller_proxy: Some(ProxyUrl::parse("http://127.0.0.1:7890").unwrap()),
        };
        assert_eq!(
            kinds(&candidates(&policy, &net, "daily-cloudcode-pa.googleapis.com")),
            [
                "proxy-domain via http://127.0.0.1:7890",
                "proxy-ip via http://127.0.0.1:7890",
                "proxy-domain via socks5://127.0.0.1:7891",
                "proxy-ip via socks5://127.0.0.1:7891",
                "direct",
                "direct-doh",
            ]
        );
    }

    #[test]
    fn exceptions_skip_system_proxies_and_explicit_proxy_never_falls_back() {
        let net = NetSnapshot {
            https_proxy: Some(ProxySetting {
                host: "::1".into(),
                port: 8080,
            }),
            exceptions: vec!["*.googleapis.com".into()],
            ..NetSnapshot::default()
        };
        let auto = UpstreamPolicy::Auto { caller_proxy: None };
        assert_eq!(kinds(&candidates(&auto, &net, "daily-cloudcode-pa.googleapis.com")), ["direct", "direct-doh"]);
        assert_eq!(
            kinds(&candidates(&auto, &net, "example.org")),
            ["proxy-domain via http://[::1]:8080", "proxy-ip via http://[::1]:8080", "direct", "direct-doh"]
        );
        let explicit = UpstreamPolicy::Proxy {
            url: ProxyUrl::parse("socks5h://u:p@proxy.example:1080").unwrap(),
        };
        assert_eq!(
            kinds(&candidates(&explicit, &net, "daily-cloudcode-pa.googleapis.com")),
            ["proxy-domain via socks5h://u:***@proxy.example:1080", "proxy-ip via socks5h://u:***@proxy.example:1080"]
        );
        assert_eq!(
            kinds(&candidates(&UpstreamPolicy::Direct, &net, "x.example")),
            ["direct", "direct-doh"]
        );
    }

    #[tokio::test]
    async fn http_connect_parses_status_and_caps_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut seen = Vec::new();
            for reply in [
                &b"HTTP/1.1 200 Connection established\r\nX: y\r\n\r\n"[..],
                &b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"[..],
            ] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 1024];
                let n = socket.read(&mut buf).await.unwrap();
                seen.push(String::from_utf8_lossy(&buf[..n]).into_owned());
                socket.write_all(reply).await.unwrap();
            }
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            let _ = socket.read(&mut buf).await.unwrap();
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\n").await;
            let _ = socket.write_all(&vec![b'a'; MAX_CONNECT_HEADER + 10]).await;
            seen
        });
        let mut ok = TcpStream::connect(addr).await.unwrap();
        http_connect(&mut ok, "daily-cloudcode-pa.googleapis.com:443", Some(("user", "pass")))
            .await
            .unwrap();
        let mut refused = TcpStream::connect(addr).await.unwrap();
        let error = http_connect(&mut refused, "1.2.3.4:443", None).await.unwrap_err();
        assert_eq!(error.reason, Reason::Connect);
        assert!(error.detail.contains("407"));
        let mut flood = TcpStream::connect(addr).await.unwrap();
        let error = http_connect(&mut flood, "1.2.3.4:443", None).await.unwrap_err();
        assert!(error.detail.contains("16 KiB"));
        let seen = server.await.unwrap();
        assert!(seen[0].starts_with("CONNECT daily-cloudcode-pa.googleapis.com:443 HTTP/1.1\r\n"));
        assert!(seen[0].contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
        assert!(!seen[1].contains("Proxy-Authorization"));
    }

    #[tokio::test]
    async fn http_connect_sends_percent_decoded_credentials() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            let n = socket.read(&mut buf).await.unwrap();
            socket.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        let url = crate::domain::ProxyUrl::parse(&format!("http://alice:p%40ss%3Aw0rd@{addr}")).unwrap();
        let mut stream = TcpStream::connect(addr).await.unwrap();
        http_connect(&mut stream, "daily-cloudcode-pa.googleapis.com:443", url.credentials())
            .await
            .unwrap();
        let head = server.await.unwrap();
        let encoded = head
            .lines()
            .find_map(|line| line.strip_prefix("Proxy-Authorization: Basic "))
            .unwrap();
        assert_eq!(BASE64.decode(encoded.trim()).unwrap(), b"alice:p@ss:w0rd");
    }

    #[tokio::test]
    async fn happy_eyeballs_skips_dead_addresses() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = listener.local_addr().unwrap();
        let dead = {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap()
        };
        let stream = happy_eyeballs(&[dead, live], HAPPY_EYEBALLS_DELAY, TCP_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), live);
        let error = happy_eyeballs(&[dead], HAPPY_EYEBALLS_DELAY, TCP_TIMEOUT)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert!(happy_eyeballs(&[], HAPPY_EYEBALLS_DELAY, TCP_TIMEOUT).await.is_err());
    }

    #[test]
    fn reasons_are_found_in_error_chains() {
        let wrapped = io::Error::other(UpstreamError::new(Reason::Tls, "bad"));
        assert_eq!(reason_of(&wrapped), Reason::Tls);
        assert_eq!(reason_of(&UpstreamError::new(Reason::Dns, "x")), Reason::Dns);
        assert_eq!(reason_of(&io::Error::new(io::ErrorKind::TimedOut, "slow")), Reason::Timeout);
        assert_eq!(reason_of(&crate::daemon::proxy::IdleExpired(Duration::from_secs(600))), Reason::Timeout);
        assert_eq!(
            reason_of(&io::Error::other(crate::daemon::proxy::IdleExpired(Duration::from_secs(600)))),
            Reason::Timeout
        );
        assert_eq!(reason_of(&io::Error::other("other")), Reason::Connect);
        assert_eq!(
            reason_of(&io::Error::new(io::ErrorKind::InvalidData, super::super::verify::loop_error())),
            Reason::Loop
        );
        assert_eq!(UpstreamError::from(ResolveError::ResolvesToSelf).reason, Reason::Loop);
        assert_eq!(UpstreamError::from(ResolveError::Empty).reason, Reason::Dns);
    }

    #[test]
    fn own_listener_canonicalizes_ipv4_mapped_ipv6() {
        let listeners: Vec<SocketAddr> = vec!["127.0.0.1:443".parse().unwrap(), "[::1]:443".parse().unwrap()];
        assert!(is_own_listener("[::ffff:127.0.0.1]:443".parse().unwrap(), &listeners));
        assert!(is_own_listener("127.0.0.1:443".parse().unwrap(), &listeners));
        assert!(is_own_listener("[::1]:443".parse().unwrap(), &listeners));
        assert!(is_own_listener("0.0.0.0:443".parse().unwrap(), &listeners));
        assert!(!is_own_listener("[::ffff:127.0.0.1]:7890".parse().unwrap(), &listeners));
        assert!(!is_own_listener("127.0.0.1:7890".parse().unwrap(), &listeners));
    }
}
