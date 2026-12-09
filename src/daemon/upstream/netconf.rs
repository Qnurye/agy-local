use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::dictionary::CFDictionary;
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use serde::Serialize;
use system_configuration::dynamic_store::SCDynamicStoreBuilder;

use crate::domain::Digest;

pub const SCUTIL: &str = "/usr/sbin/scutil";

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProxySetting {
    pub host: String,
    pub port: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct NetSnapshot {
    pub dns_servers: Vec<IpAddr>,
    pub https_proxy: Option<ProxySetting>,
    pub socks_proxy: Option<ProxySetting>,
    pub exceptions: Vec<String>,
    pub pac: bool,
    pub ipv4: bool,
    pub ipv6: bool,
    pub local_addresses: Vec<IpAddr>,
}

impl NetSnapshot {
    pub fn fingerprint(&self) -> Digest {
        Digest::of(&serde_json::to_vec(self).expect("snapshot serializes"))
    }

    pub fn excluded(&self, host: &str) -> bool {
        let host = host.trim();
        let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        self.exceptions.iter().any(|pattern| {
            let pattern = pattern.trim().to_ascii_lowercase();
            if pattern.is_empty() {
                false
            } else if pattern == "*" {
                true
            } else if let Some(suffix) = pattern.strip_prefix("*.") {
                host.ends_with(&format!(".{suffix}"))
            } else if let Some(suffix) = pattern.strip_prefix('*') {
                host.ends_with(suffix)
            } else if let Some(suffix) = pattern.strip_prefix('.') {
                host.ends_with(&format!(".{suffix}"))
            } else {
                host == pattern
            }
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resolver {
    pub scoped: bool,
    pub domain: Option<String>,
    pub nameservers: Vec<IpAddr>,
    pub order: u32,
    pub mdns: bool,
    pub reachable: bool,
}

fn parse_nameserver(value: &str) -> Option<IpAddr> {
    if value.contains('%') {
        return None;
    }
    let ip: IpAddr = value.parse().ok()?;
    match ip {
        IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80 => None,
        _ => Some(ip),
    }
}

pub fn parse_scutil_dns(text: &str) -> Vec<Resolver> {
    let mut resolvers: Vec<Resolver> = Vec::new();
    let mut scoped = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("DNS configuration") {
            scoped = trimmed.contains("scoped");
            continue;
        }
        if trimmed.starts_with("resolver #") {
            resolvers.push(Resolver {
                scoped,
                reachable: true,
                ..Resolver::default()
            });
            continue;
        }
        let (Some(current), Some((key, value))) = (resolvers.last_mut(), trimmed.split_once(':'))
        else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        if key == "domain" {
            current.domain = Some(value.trim_end_matches('.').to_ascii_lowercase());
        } else if key.starts_with("nameserver[") {
            if let Some(ip) = parse_nameserver(value) {
                current.nameservers.push(ip);
            }
        } else if key == "order" {
            current.order = value.parse().unwrap_or(0);
        } else if key == "options" {
            current.mdns = value.split_whitespace().any(|o| o == "mdns");
        } else if key == "reach" {
            current.reachable = !value.contains("Not Reachable");
        }
    }
    resolvers
}

pub fn choose_servers(resolvers: &[Resolver], host: &str) -> Vec<IpAddr> {
    let usable = |r: &&Resolver| !r.mdns && r.reachable && !r.nameservers.is_empty();
    let host = host.to_ascii_lowercase();
    let matches_domain = |domain: &str| host == domain || host.ends_with(&format!(".{domain}"));
    if let Some(split) = resolvers
        .iter()
        .filter(usable)
        .filter(|r| r.domain.as_deref().is_some_and(matches_domain))
        .max_by_key(|r| (r.domain.as_ref().map(String::len), !r.scoped, std::cmp::Reverse(r.order)))
    {
        return split.nameservers.clone();
    }
    resolvers
        .iter()
        .filter(usable)
        .filter(|r| !r.scoped && r.domain.is_none())
        .min_by_key(|r| r.order)
        .map(|r| r.nameservers.clone())
        .unwrap_or_default()
}

pub fn local_addresses() -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return out;
    }
    let mut cursor = head;
    while !cursor.is_null() {
        let entry = unsafe { &*cursor };
        if !entry.ifa_addr.is_null() {
            let family = i32::from(unsafe { (*entry.ifa_addr).sa_family });
            if family == libc::AF_INET {
                let sin = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_in) };
                out.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr))));
            } else if family == libc::AF_INET6 {
                let sin6 = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_in6) };
                out.push(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)));
            }
        }
        cursor = entry.ifa_next;
    }
    unsafe { libc::freeifaddrs(head) };
    out.sort();
    out.dedup();
    out
}

pub trait NetSource: Send + Sync {
    fn snapshot(&self, host: &str) -> NetSnapshot;
}

#[derive(Clone, Debug)]
pub struct StaticNet(pub NetSnapshot);

impl NetSource for StaticNet {
    fn snapshot(&self, _host: &str) -> NetSnapshot {
        self.0.clone()
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemNet;

fn untyped(dict: &CFDictionary<*const c_void, *const c_void>, key: &str) -> Option<CFType> {
    let key = CFString::new(key);
    dict.find(key.as_CFTypeRef())
        .map(|value| unsafe { CFType::wrap_under_get_rule(*value) })
}

fn strings(value: Option<CFType>) -> Vec<String> {
    value
        .and_then(|v| v.downcast::<CFArray>())
        .map(|array| {
            array
                .iter()
                .filter_map(|item| unsafe { CFType::wrap_under_get_rule(*item) }.downcast::<CFString>())
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn number(value: Option<CFType>) -> Option<i64> {
    value?.downcast::<CFNumber>()?.to_i64()
}

fn text(value: Option<CFType>) -> Option<String> {
    Some(value?.downcast::<CFString>()?.to_string())
}

fn proxy(dict: &CFDictionary<*const c_void, *const c_void>, prefix: &str) -> Option<ProxySetting> {
    if number(untyped(dict, &format!("{prefix}Enable"))) != Some(1) {
        return None;
    }
    let host = text(untyped(dict, &format!("{prefix}Proxy")))?;
    let port = number(untyped(dict, &format!("{prefix}Port")))?;
    Some(ProxySetting {
        host,
        port: u16::try_from(port).ok()?,
    })
}

impl NetSource for SystemNet {
    fn snapshot(&self, host: &str) -> NetSnapshot {
        let store = SCDynamicStoreBuilder::new("agy-local").build();
        let global_dns = store
            .get("State:/Network/Global/DNS")
            .and_then(|plist| plist.downcast_into::<CFDictionary>())
            .map(|dict| strings(untyped(&dict, "ServerAddresses")))
            .unwrap_or_default();
        let proxies = store.get_proxies().map(|typed| unsafe {
            CFDictionary::<*const c_void, *const c_void>::wrap_under_get_rule(typed.as_concrete_TypeRef())
        });
        let scutil = crate::system::run(SCUTIL, ["--dns"])
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let mut dns_servers = choose_servers(&parse_scutil_dns(&scutil), host);
        if dns_servers.is_empty() {
            dns_servers = global_dns.iter().filter_map(|s| parse_nameserver(s)).collect();
        }
        NetSnapshot {
            dns_servers,
            https_proxy: proxies.as_ref().and_then(|p| proxy(p, "HTTPS")),
            socks_proxy: proxies.as_ref().and_then(|p| proxy(p, "SOCKS")),
            exceptions: proxies
                .as_ref()
                .map(|p| strings(untyped(p, "ExceptionsList")))
                .unwrap_or_default(),
            pac: proxies
                .as_ref()
                .is_some_and(|p| number(untyped(p, "ProxyAutoConfigEnable")) == Some(1)),
            ipv4: store.get("State:/Network/Global/IPv4").is_some(),
            ipv6: store.get("State:/Network/Global/IPv6").is_some(),
            local_addresses: local_addresses(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCUTIL_SAMPLE: &str = "DNS configuration\n\nresolver #1\n  nameserver[0] : 192.168.31.20\n  if_index : 15 (en0)\n  flags    : Request A records\n  reach    : 0x00020002 (Reachable,Directly Reachable Address)\n\nresolver #2\n  domain   : local\n  options  : mdns\n  timeout  : 5\n  reach    : 0x00000000 (Not Reachable)\n  order    : 300000\n\nresolver #3\n  domain   : googleapis.com\n  nameserver[0] : 10.8.0.1\n  nameserver[1] : fe80::1%utun4\n  reach    : 0x00000002 (Reachable)\n  order    : 100\n\nDNS configuration (for scoped queries)\n\nresolver #1\n  nameserver[0] : 192.168.31.20\n  flags    : Scoped, Request A records\n  reach    : 0x00020002 (Reachable,Directly Reachable Address)\n";

    #[test]
    fn scutil_parsing_prefers_vpn_split_resolver() {
        let resolvers = parse_scutil_dns(SCUTIL_SAMPLE);
        assert_eq!(resolvers.len(), 4);
        assert!(resolvers[1].mdns && !resolvers[1].reachable);
        assert!(resolvers[3].scoped);
        assert_eq!(
            choose_servers(&resolvers, "daily-cloudcode-pa.googleapis.com"),
            vec!["10.8.0.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            choose_servers(&resolvers, "example.com"),
            vec!["192.168.31.20".parse::<IpAddr>().unwrap()]
        );
        assert!(choose_servers(&[], "x").is_empty());
    }

    #[test]
    fn scutil_skips_link_local_and_zone_scoped_ipv6_nameservers() {
        let sample = "DNS configuration\n\nresolver #1\n  domain   : googleapis.com\n  nameserver[0] : fe80::1%en0\n  nameserver[1] : fe80::2\n  reach    : 0x00000002 (Reachable)\n  order    : 100\n\nresolver #2\n  nameserver[0] : 2001:4860:4860::8888\n  nameserver[1] : fe80::1%utun4\n  nameserver[2] : 1.1.1.1\n  reach    : 0x00020002 (Reachable)\n  order    : 200\n";
        let resolvers = parse_scutil_dns(sample);
        assert!(resolvers[0].nameservers.is_empty());
        assert_eq!(
            choose_servers(&resolvers, "daily-cloudcode-pa.googleapis.com"),
            vec![
                "2001:4860:4860::8888".parse::<IpAddr>().unwrap(),
                "1.1.1.1".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn exceptions_match_suffix_patterns() {
        let snapshot = NetSnapshot {
            exceptions: vec!["*.local".into(), "169.254/16".into(), "*.googleapis.com".into()],
            ..NetSnapshot::default()
        };
        assert!(snapshot.excluded("daily-cloudcode-pa.googleapis.com"));
        assert!(!snapshot.excluded("notgoogleapis.com"));
        assert!(!snapshot.excluded("googleapis.org"));
        let exact = NetSnapshot {
            exceptions: vec!["daily-cloudcode-pa.googleapis.com".into()],
            ..NetSnapshot::default()
        };
        assert!(exact.excluded("DAILY-CLOUDCODE-PA.googleapis.com"));
        let all = NetSnapshot {
            exceptions: vec!["*".into()],
            ..NetSnapshot::default()
        };
        assert!(all.excluded("daily-cloudcode-pa.googleapis.com"));
        assert!(all.excluded("example.org"));
        let glob_suffix = NetSnapshot {
            exceptions: vec!["*GOOGLEAPIS.COM".into()],
            ..NetSnapshot::default()
        };
        assert!(glob_suffix.excluded("daily-cloudcode-pa.googleapis.com"));
        assert!(glob_suffix.excluded("googleapis.com"));
        assert!(!glob_suffix.excluded("googleapis.org"));
        let empty = NetSnapshot {
            exceptions: vec!["".into(), "   ".into()],
            ..NetSnapshot::default()
        };
        assert!(!empty.excluded("daily-cloudcode-pa.googleapis.com"));
    }

    #[test]
    fn fingerprint_tracks_changes() {
        let a = NetSnapshot::default();
        let b = NetSnapshot {
            dns_servers: vec!["1.1.1.1".parse().unwrap()],
            ..NetSnapshot::default()
        };
        assert_eq!(a.fingerprint(), NetSnapshot::default().fingerprint());
        assert_ne!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn system_snapshot_reads_live_configuration() {
        let snapshot = SystemNet.snapshot("daily-cloudcode-pa.googleapis.com");
        assert!(snapshot.local_addresses.contains(&"127.0.0.1".parse().unwrap()));
    }
}
