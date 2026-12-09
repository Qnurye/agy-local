pub mod connect;
pub mod netconf;
pub mod probe;
pub mod resolve;
pub mod verify;

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::{ArcSwap, ArcSwapOption};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use rustls::ClientConfig;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use time::OffsetDateTime;

use self::connect::{ALPN_H2, ALPN_HTTP11, Connector, Dialer, HTTPS_PORT, Reason, Route, UpstreamError, candidates};
use self::netconf::{NetSnapshot, NetSource, SystemNet};
use self::probe::probe_route;
use self::resolve::{Cache, DOH_SERVERS, DnsLookup, HickoryLookup, is_fake_ip};
use self::verify::{LoopGuardVerifier, OwnLeaf, platform_verifier};
use super::ProxyBody;
use crate::domain::{Digest, UpstreamPolicy};
use crate::ipc::UpstreamSummary;

pub const FAILURE_THRESHOLD: u32 = 3;
pub const FAILURE_PROBE_INTERVAL: Duration = Duration::from_secs(10);
pub const NEGATIVE_ROUTE_TTL: Duration = Duration::from_secs(10);
pub const NET_POLL_INTERVAL: Duration = Duration::from_secs(5);
pub const POOL_IDLE: Duration = Duration::from_secs(90);

#[allow(deprecated)]
pub fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub struct UpstreamSetup {
    pub port: u16,
    pub inner_verifier: Arc<dyn ServerCertVerifier>,
    pub net: Arc<dyn NetSource>,
    pub dns: Arc<dyn DnsLookup>,
    pub doh_servers: Vec<IpAddr>,
}

impl UpstreamSetup {
    pub fn system() -> Self {
        Self {
            port: HTTPS_PORT,
            inner_verifier: platform_verifier(crypto_provider()),
            net: Arc::new(SystemNet),
            dns: Arc::new(HickoryLookup),
            doh_servers: DOH_SERVERS.to_vec(),
        }
    }
}

pub struct Selected {
    pub route: Route,
    pub client: Client<Connector, ProxyBody>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Goal {
    policy: UpstreamPolicy,
    host: String,
}

fn client_config(
    verifier: Arc<dyn ServerCertVerifier>,
    alpn: &[&[u8]],
) -> Result<Arc<ClientConfig>, rustls::Error> {
    let mut config = ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(config))
}

pub fn classify_network(route: Option<&Route>, peer: Option<SocketAddr>, net: &NetSnapshot) -> &'static str {
    match route {
        None => "offline",
        Some(route) if route.proxy.is_some() => "proxy",
        Some(_) if peer.is_some_and(|p| is_fake_ip(p.ip())) => "fake-ip",
        Some(_) if net.ipv4 && net.ipv6 => "direct-dual-stack",
        Some(_) => "direct-v4",
    }
}

pub struct Upstream {
    dialer: Arc<Dialer>,
    net_source: Arc<dyn NetSource>,
    instance: String,
    goal: ArcSwap<Goal>,
    selected: ArcSwapOption<Selected>,
    summary: Mutex<UpstreamSummary>,
    failures: AtomicU32,
    last_probe: Mutex<Option<Instant>>,
    last_failure_probe: Mutex<Option<Instant>>,
    probe_lock: tokio::sync::Mutex<()>,
    fingerprint: Mutex<Option<Digest>>,
}

impl Upstream {
    pub fn new(
        setup: UpstreamSetup,
        listeners: Vec<SocketAddr>,
        instance: String,
        own_leaf: Arc<OwnLeaf>,
        policy: UpstreamPolicy,
        host: String,
    ) -> Result<Arc<Self>, rustls::Error> {
        let verifier: Arc<dyn ServerCertVerifier> = Arc::new(LoopGuardVerifier::new(own_leaf, setup.inner_verifier));
        let dialer = Dialer {
            tls: client_config(verifier.clone(), &[ALPN_H2, ALPN_HTTP11])?,
            doh_tls: client_config(verifier, &[ALPN_HTTP11])?,
            listeners,
            dns: setup.dns,
            doh_servers: setup.doh_servers,
            port: setup.port,
            cache: Cache::default(),
        };
        Ok(Arc::new(Self {
            dialer: Arc::new(dialer),
            net_source: setup.net,
            instance,
            goal: ArcSwap::from_pointee(Goal { policy, host }),
            selected: ArcSwapOption::empty(),
            summary: Mutex::new(UpstreamSummary {
                network: "unknown".to_owned(),
                ..UpstreamSummary::default()
            }),
            failures: AtomicU32::new(0),
            last_probe: Mutex::new(None),
            last_failure_probe: Mutex::new(None),
            probe_lock: tokio::sync::Mutex::new(()),
            fingerprint: Mutex::new(None),
        }))
    }

    pub fn set_goal(&self, policy: &UpstreamPolicy, host: &str) -> bool {
        let goal = Goal {
            policy: policy.clone(),
            host: host.to_owned(),
        };
        if **self.goal.load() == goal {
            return false;
        }
        self.goal.store(Arc::new(goal));
        self.invalidate();
        self.dialer.cache.clear();
        true
    }

    pub fn summary(&self) -> UpstreamSummary {
        self.summary.lock().expect("summary lock").clone()
    }

    pub fn current(&self) -> Option<Arc<Selected>> {
        self.selected.load_full()
    }

    pub fn invalidate(&self) {
        self.selected.store(None);
        *self.last_probe.lock().expect("probe time lock") = None;
    }

    pub async fn snapshot(&self) -> NetSnapshot {
        let source = self.net_source.clone();
        let host = self.goal.load().host.clone();
        tokio::task::spawn_blocking(move || source.snapshot(&host))
            .await
            .unwrap_or_default()
    }

    pub async fn reprobe(&self) -> UpstreamSummary {
        let _guard = self.probe_lock.lock().await;
        self.probe_locked().await
    }

    async fn probe_locked(&self) -> UpstreamSummary {
        let goal = self.goal.load_full();
        let net = Arc::new(self.snapshot().await);
        let mut attempts = Vec::new();
        let mut chosen = None;
        for route in candidates(&goal.policy, &net, &goal.host) {
            let (attempt, outcome) = probe_route(&self.dialer, &route, &net, &goal.host, &self.instance).await;
            tracing::info!(route = %route.describe(), result = %attempt.result, ms = attempt.ms, "route probe");
            attempts.push(attempt);
            if let Ok(success) = outcome {
                chosen = Some((route, success));
                break;
            }
        }
        let summary = UpstreamSummary {
            snapshot: Some(net.fingerprint().to_hex()),
            network: classify_network(chosen.as_ref().map(|(r, _)| r), chosen.as_ref().map(|(_, s)| s.peer), &net)
                .to_owned(),
            route: chosen.as_ref().map(|(r, _)| r.kind.as_str().to_owned()),
            peer: chosen.as_ref().map(|(_, s)| s.peer.to_string()),
            alpn: chosen.as_ref().map(|(_, s)| s.alpn.to_owned()),
            probed_at: Some(OffsetDateTime::now_utc()),
            attempts,
        };
        let selected = chosen.map(|(route, _)| {
            let connector = Connector::new(self.dialer.clone(), route.clone(), net.clone());
            let client = Client::builder(TokioExecutor::new())
                .pool_idle_timeout(POOL_IDLE)
                .pool_timer(TokioTimer::new())
                .build(connector);
            Arc::new(Selected { route, client })
        });
        self.selected.store(selected);
        *self.summary.lock().expect("summary lock") = summary.clone();
        *self.last_probe.lock().expect("probe time lock") = Some(Instant::now());
        self.failures.store(0, Ordering::Relaxed);
        summary
    }

    pub async fn route(&self) -> Result<Arc<Selected>, UpstreamError> {
        if let Some(selected) = self.current() {
            return Ok(selected);
        }
        let requested = Instant::now();
        let _guard = self.probe_lock.lock().await;
        if let Some(selected) = self.current() {
            return Ok(selected);
        }
        let recent = self
            .last_probe
            .lock()
            .expect("probe time lock")
            .is_some_and(|at| at >= requested || at.elapsed() < NEGATIVE_ROUTE_TTL);
        if !recent {
            self.probe_locked().await;
        }
        self.current()
            .ok_or_else(|| UpstreamError::new(Reason::NoRoute, "no upstream route is reachable"))
    }

    pub fn record_success(&self) {
        self.failures.store(0, Ordering::Relaxed);
    }

    pub fn record_failure(self: &Arc<Self>, reason: Reason) {
        let failures = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
        if reason != Reason::Loop && failures < FAILURE_THRESHOLD {
            return;
        }
        {
            let mut last = self.last_failure_probe.lock().expect("failure probe lock");
            if last.is_some_and(|at| at.elapsed() < FAILURE_PROBE_INTERVAL) {
                return;
            }
            *last = Some(Instant::now());
        }
        if reason == Reason::Loop {
            self.invalidate();
        }
        let this = self.clone();
        tokio::spawn(async move {
            this.reprobe().await;
        });
    }

    pub async fn watch(self: Arc<Self>, interval: Duration) {
        loop {
            let fingerprint = self.snapshot().await.fingerprint();
            let previous = self.fingerprint.lock().expect("fingerprint lock").replace(fingerprint);
            if previous != Some(fingerprint) {
                if previous.is_some() {
                    tracing::info!("network configuration changed; re-probing upstream routes");
                }
                self.invalidate();
                self.dialer.cache.clear();
                self.reprobe().await;
            }
            tokio::time::sleep(interval).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::upstream::connect::RouteKind;
    use crate::domain::ProxyUrl;

    #[test]
    fn networks_are_classified_from_route_and_peer() {
        let direct = Route {
            kind: RouteKind::Direct,
            proxy: None,
        };
        let proxy = Route {
            kind: RouteKind::ProxyDomain,
            proxy: Some(ProxyUrl::parse("http://127.0.0.1:7890").unwrap()),
        };
        let dual = NetSnapshot {
            ipv4: true,
            ipv6: true,
            ..NetSnapshot::default()
        };
        let fake: SocketAddr = "198.18.59.56:443".parse().unwrap();
        let real: SocketAddr = "142.250.4.95:443".parse().unwrap();
        assert_eq!(classify_network(None, None, &dual), "offline");
        assert_eq!(classify_network(Some(&proxy), Some(real), &dual), "proxy");
        assert_eq!(classify_network(Some(&direct), Some(fake), &dual), "fake-ip");
        assert_eq!(classify_network(Some(&direct), Some(real), &dual), "direct-dual-stack");
        assert_eq!(classify_network(Some(&direct), Some(real), &NetSnapshot::default()), "direct-v4");
    }
}
