use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use hickory_resolver::Resolver;
use hickory_resolver::config::{
    LookupIpStrategy, NameServerConfigGroup, ResolveHosts, ResolverConfig, ResolverOpts, ServerOrderingStrategy,
};
use hickory_resolver::name_server::TokioConnectionProvider;

pub const MAX_TTL: Duration = Duration::from_secs(60);
pub const FAKE_IP_TTL: Duration = Duration::from_secs(5);
pub const DNS_TIMEOUT: Duration = Duration::from_secs(3);
pub const DOH_PATH: &str = "/dns-query";
pub const DOH_SERVERS: [IpAddr; 2] = [IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))];

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResolveError {
    #[error("dns lookup failed: {0}")]
    Lookup(String),
    #[error("dns answers only point at this machine")]
    ResolvesToSelf,
    #[error("dns returned no addresses")]
    Empty,
    #[error("no dns servers configured")]
    NoServers,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub ip: IpAddr,
    pub ttl: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub ip: IpAddr,
    pub ttl: Duration,
}

pub fn is_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            a == 198 && (b == 18 || b == 19)
        }
        IpAddr::V6(_) => false,
    }
}

fn mapped(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

pub fn is_self_address(ip: IpAddr, local: &[IpAddr]) -> bool {
    let ip = mapped(ip);
    let link_local = match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    };
    ip.is_loopback() || ip.is_unspecified() || link_local || local.iter().any(|l| mapped(*l) == ip)
}

pub fn filter(records: &[Record], local: &[IpAddr]) -> Result<Vec<Answer>, ResolveError> {
    if records.is_empty() {
        return Err(ResolveError::Empty);
    }
    let answers: Vec<Answer> = records
        .iter()
        .filter(|r| !is_self_address(r.ip, local))
        .map(|r| Answer {
            ip: r.ip,
            ttl: r.ttl.min(if is_fake_ip(r.ip) { FAKE_IP_TTL } else { MAX_TTL }),
        })
        .collect();
    if answers.is_empty() { Err(ResolveError::ResolvesToSelf) } else { Ok(answers) }
}

pub fn interleave(answers: &[Answer]) -> Vec<IpAddr> {
    let v6: Vec<IpAddr> = answers.iter().map(|a| a.ip).filter(IpAddr::is_ipv6).collect();
    let v4: Vec<IpAddr> = answers.iter().map(|a| a.ip).filter(IpAddr::is_ipv4).collect();
    let mut out = Vec::with_capacity(v6.len() + v4.len());
    for i in 0..v6.len().max(v4.len()) {
        out.extend(v6.get(i));
        out.extend(v4.get(i));
    }
    out.dedup();
    out
}

pub fn build_query(host: &str, record_type: RecordType) -> Result<Vec<u8>, ResolveError> {
    let name = Name::from_ascii(format!("{host}.")).map_err(|e| ResolveError::Lookup(e.to_string()))?;
    let mut message = Message::new();
    message
        .set_id(0)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true)
        .add_query(Query::query(name, record_type));
    message.to_vec().map_err(|e| ResolveError::Lookup(e.to_string()))
}

pub fn parse_response(bytes: &[u8]) -> Result<Vec<Record>, ResolveError> {
    let message = Message::from_vec(bytes).map_err(|e| ResolveError::Lookup(e.to_string()))?;
    Ok(message
        .answers()
        .iter()
        .filter_map(|record| {
            let ip = match record.data() {
                RData::A(a) => IpAddr::V4(a.0),
                RData::AAAA(aaaa) => IpAddr::V6(aaaa.0),
                _ => return None,
            };
            Some(Record {
                ip,
                ttl: Duration::from_secs(u64::from(record.ttl())),
            })
        })
        .collect())
}

pub trait DnsLookup: Send + Sync + 'static {
    fn lookup<'a>(&'a self, host: &'a str, servers: &'a [IpAddr]) -> BoxFuture<'a, Result<Vec<Record>, ResolveError>>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct HickoryLookup;

impl DnsLookup for HickoryLookup {
    fn lookup<'a>(&'a self, host: &'a str, servers: &'a [IpAddr]) -> BoxFuture<'a, Result<Vec<Record>, ResolveError>> {
        Box::pin(async move {
            if servers.is_empty() {
                return Err(ResolveError::NoServers);
            }
            let config = ResolverConfig::from_parts(None, Vec::new(), NameServerConfigGroup::from_ips_clear(servers, 53, true));
            let mut options = ResolverOpts::default();
            options.use_hosts_file = ResolveHosts::Never;
            options.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
            options.timeout = DNS_TIMEOUT;
            options.attempts = 1;
            options.cache_size = 0;
            options.server_ordering_strategy = ServerOrderingStrategy::UserProvidedOrder;
            let resolver = Resolver::builder_with_config(config, TokioConnectionProvider::default())
                .with_options(options)
                .build();
            let lookup = resolver
                .lookup_ip(format!("{host}."))
                .await
                .map_err(|e| ResolveError::Lookup(e.to_string()))?;
            let ttl = lookup.valid_until().saturating_duration_since(Instant::now());
            Ok(lookup.iter().map(|ip| Record { ip, ttl }).collect())
        })
    }
}

#[derive(Clone, Debug, Default)]
pub struct StaticLookup(pub HashMap<String, Vec<IpAddr>>);

impl DnsLookup for StaticLookup {
    fn lookup<'a>(&'a self, host: &'a str, _servers: &'a [IpAddr]) -> BoxFuture<'a, Result<Vec<Record>, ResolveError>> {
        let records = self.0.get(host).map(|ips| {
            ips.iter()
                .map(|ip| Record {
                    ip: *ip,
                    ttl: Duration::from_secs(300),
                })
                .collect()
        });
        Box::pin(async move { records.ok_or_else(|| ResolveError::Lookup(format!("{host} not found"))) })
    }
}

#[derive(Debug, Default)]
pub struct Cache {
    entries: Mutex<HashMap<String, (Vec<IpAddr>, Instant)>>,
}

impl Cache {
    pub fn get(&self, key: &str, now: Instant) -> Option<Vec<IpAddr>> {
        let entries = self.entries.lock().expect("dns cache lock");
        entries
            .get(key)
            .filter(|(_, expires)| *expires > now)
            .map(|(ips, _)| ips.clone())
    }

    pub fn put(&self, key: &str, answers: &[Answer], now: Instant) {
        let ttl = answers.iter().map(|a| a.ttl).min().unwrap_or_default();
        if ttl.is_zero() {
            return;
        }
        self.entries
            .lock()
            .expect("dns cache lock")
            .insert(key.to_owned(), (interleave(answers), now + ttl));
    }

    pub fn clear(&self) {
        self.entries.lock().expect("dns cache lock").clear();
    }

    pub fn clear_host(&self, host: &str) {
        let suffix = format!("/{host}");
        self.entries
            .lock()
            .expect("dns cache lock")
            .retain(|key, _| !key.ends_with(&suffix));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(ip: &str, ttl: u64) -> Record {
        Record {
            ip: ip.parse().unwrap(),
            ttl: Duration::from_secs(ttl),
        }
    }

    #[test]
    fn filter_drops_self_addresses_but_keeps_fake_ips() {
        let local: Vec<IpAddr> = vec!["198.18.0.1".parse().unwrap(), "192.168.1.5".parse().unwrap()];
        let records = vec![
            record("127.0.0.1", 30),
            record("::1", 30),
            record("0.0.0.0", 30),
            record("::", 30),
            record("169.254.3.4", 30),
            record("fe80::1", 30),
            record("::ffff:127.0.0.1", 30),
            record("198.18.0.1", 30),
            record("192.168.1.5", 30),
            record("198.18.59.56", 600),
            record("142.250.4.95", 3600),
            record("2404:6800:4005::5f", 10),
        ];
        let answers = filter(&records, &local).unwrap();
        assert_eq!(
            answers,
            vec![
                Answer {
                    ip: "198.18.59.56".parse().unwrap(),
                    ttl: FAKE_IP_TTL
                },
                Answer {
                    ip: "142.250.4.95".parse().unwrap(),
                    ttl: MAX_TTL
                },
                Answer {
                    ip: "2404:6800:4005::5f".parse().unwrap(),
                    ttl: Duration::from_secs(10)
                },
            ]
        );
    }

    #[test]
    fn filter_reports_resolves_to_self() {
        assert_eq!(
            filter(&[record("127.0.0.1", 1), record("::1", 1)], &[]),
            Err(ResolveError::ResolvesToSelf)
        );
        assert_eq!(filter(&[], &[]), Err(ResolveError::Empty));
    }

    #[test]
    fn interleave_prefers_ipv6_and_alternates() {
        let answers: Vec<Answer> = ["1.1.1.1", "2.2.2.2", "2001:db8::1", "3.3.3.3", "2001:db8::2"]
            .iter()
            .map(|ip| Answer {
                ip: ip.parse().unwrap(),
                ttl: MAX_TTL,
            })
            .collect();
        let ips: Vec<String> = interleave(&answers).iter().map(ToString::to_string).collect();
        assert_eq!(ips, ["2001:db8::1", "1.1.1.1", "2001:db8::2", "2.2.2.2", "3.3.3.3"]);
    }

    #[test]
    fn doh_messages_roundtrip() {
        let query = build_query("daily-cloudcode-pa.googleapis.com", RecordType::A).unwrap();
        let mut message = Message::from_vec(&query).unwrap();
        assert_eq!(message.queries()[0].name().to_ascii(), "daily-cloudcode-pa.googleapis.com.");
        message.set_message_type(MessageType::Response);
        let name = message.queries()[0].name().clone();
        message.add_answer(hickory_proto::rr::Record::from_rdata(
            name.clone(),
            42,
            RData::A(hickory_proto::rr::rdata::A("142.250.4.95".parse().unwrap())),
        ));
        message.add_answer(hickory_proto::rr::Record::from_rdata(
            name,
            7,
            RData::AAAA(hickory_proto::rr::rdata::AAAA("2404:6800:4005::5f".parse().unwrap())),
        ));
        let records = parse_response(&message.to_vec().unwrap()).unwrap();
        assert_eq!(records, vec![record("142.250.4.95", 42), record("2404:6800:4005::5f", 7)]);
    }

    #[test]
    fn cache_respects_ttl() {
        let cache = Cache::default();
        let now = Instant::now();
        let answers = [Answer {
            ip: "198.18.59.56".parse().unwrap(),
            ttl: FAKE_IP_TTL,
        }];
        cache.put("direct/h", &answers, now);
        cache.put("direct/other", &answers, now);
        cache.put("doh/127.0.0.1:7890/h", &answers, now);
        assert!(cache.get("direct/h", now + Duration::from_secs(4)).is_some());
        assert!(cache.get("direct/h", now + Duration::from_secs(6)).is_none());
        cache.clear_host("h");
        assert!(cache.get("direct/h", now).is_none());
        assert!(cache.get("doh/127.0.0.1:7890/h", now).is_none());
        assert!(cache.get("direct/other", now).is_some());
        cache.clear();
        assert!(cache.get("direct/other", now).is_none());
    }
}
