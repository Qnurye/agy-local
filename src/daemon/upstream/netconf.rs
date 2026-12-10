use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use core_foundation::base::{CFTypeRef, TCFType};
use core_foundation::propertylist::{create_data, kCFPropertyListBinaryFormat_v1_0};
use plist::{Dictionary, Value};
use serde::Serialize;
use system_configuration::dynamic_store::SCDynamicStoreBuilder;

use crate::domain::{Digest, ProxyScheme, ProxyUrl};

pub const SCUTIL: &str = "/usr/sbin/scutil";
const SCOPED: &str = "__SCOPED__";
const PROXY_KINDS: [(&str, ProxyScheme); 3] = [
    ("HTTPS", ProxyScheme::Http),
    ("HTTP", ProxyScheme::Http),
    ("SOCKS", ProxyScheme::Socks5),
];

pub fn is_tunnel(interface: &str) -> bool {
    interface.starts_with("utun")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SystemProxy {
    pub url: ProxyUrl,
    pub scope: Option<String>,
    pub exceptions: Vec<String>,
}

impl SystemProxy {
    pub fn describe(&self) -> String {
        match &self.scope {
            Some(scope) => format!("{} ({scope})", self.url.redacted()),
            None => self.url.redacted(),
        }
    }

    pub fn bypasses(&self, host: &str) -> bool {
        self.exceptions.iter().any(|pattern| exception_matches(pattern, host))
    }
}

pub fn exception_matches(pattern: &str, host: &str) -> bool {
    let host = host.trim();
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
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
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProxyConfig {
    pub proxies: Vec<SystemProxy>,
    pub pac: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct NetSnapshot {
    pub dns_servers: Vec<IpAddr>,
    pub system_proxies: Vec<SystemProxy>,
    pub pac: bool,
    pub ipv4: bool,
    pub ipv6: bool,
    pub local_addresses: Vec<IpAddr>,
}

impl NetSnapshot {
    pub fn fingerprint(&self) -> Digest {
        Digest::of(&serde_json::to_vec(self).expect("snapshot serializes"))
    }
}

fn integer(layer: &Dictionary, key: &str) -> Option<i64> {
    match layer.get(key)? {
        Value::Integer(value) => value.as_signed(),
        Value::Boolean(value) => Some(i64::from(*value)),
        _ => None,
    }
}

fn layer_strings<'a>(layer: &'a Dictionary, key: &str) -> impl Iterator<Item = &'a str> {
    layer
        .get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_string)
}

fn layer_proxy(layer: &Dictionary, prefix: &str, scheme: ProxyScheme) -> Option<ProxyUrl> {
    if integer(layer, &format!("{prefix}Enable")) != Some(1) {
        return None;
    }
    let host = layer.get(&format!("{prefix}Proxy"))?.as_string()?.trim();
    let port = u16::try_from(integer(layer, &format!("{prefix}Port"))?).ok()?;
    let host = if host.contains(':') { format!("[{host}]") } else { host.to_owned() };
    ProxyUrl::parse(&format!("{}://{host}:{port}", scheme.as_str())).ok()
}

pub fn parse_proxies(bytes: &[u8]) -> ProxyConfig {
    let Some(top) = Value::from_reader(Cursor::new(bytes))
        .ok()
        .and_then(Value::into_dictionary)
    else {
        return ProxyConfig::default();
    };
    let mut scoped: Vec<(&str, &Dictionary)> = top
        .get(SCOPED)
        .and_then(Value::as_dictionary)
        .into_iter()
        .flatten()
        .filter_map(|(name, layer)| Some((name.as_str(), layer.as_dictionary()?)))
        .collect();
    scoped.sort_by_key(|(name, _)| (!is_tunnel(name), *name));
    let tunnels = scoped.iter().take_while(|(name, _)| is_tunnel(name));
    let physical = scoped.iter().skip_while(|(name, _)| is_tunnel(name));
    let layers = tunnels
        .map(|(name, layer)| (Some(*name), *layer))
        .chain(std::iter::once((None, &top)))
        .chain(physical.map(|(name, layer)| (Some(*name), *layer)));
    let mut config = ProxyConfig::default();
    for (scope, layer) in layers {
        let exceptions: Vec<String> = layer_strings(layer, "ExceptionsList").map(str::to_owned).collect();
        for (prefix, scheme) in PROXY_KINDS {
            if let Some(url) = layer_proxy(layer, prefix, scheme)
                && !config.proxies.iter().any(|known| known.url == url)
            {
                config.proxies.push(SystemProxy {
                    url,
                    scope: scope.map(str::to_owned),
                    exceptions: exceptions.clone(),
                });
            }
        }
        config.pac |= integer(layer, "ProxyAutoConfigEnable") == Some(1);
    }
    config
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resolver {
    pub scoped: bool,
    pub domain: Option<String>,
    pub nameservers: Vec<IpAddr>,
    pub interface: Option<String>,
    pub order: u32,
    pub mdns: bool,
    pub reachable: bool,
}

impl Resolver {
    fn tunnel(&self) -> bool {
        self.interface.as_deref().is_some_and(is_tunnel)
    }

    fn usable(&self) -> bool {
        !self.mdns && self.reachable && !self.nameservers.is_empty()
    }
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

fn parse_interface(value: &str) -> Option<String> {
    let (_, rest) = value.split_once('(')?;
    let name = rest.split_once(')')?.0.trim();
    (!name.is_empty()).then(|| name.to_owned())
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
        } else if key == "if_index" {
            current.interface = parse_interface(value);
        } else if key == "flags" {
            current.scoped |= value.split(',').any(|flag| flag.trim() == "Scoped");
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
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let matches_domain = |domain: &str| host == domain || host.ends_with(&format!(".{domain}"));
    let split_len = |r: &Resolver| r.domain.as_deref().filter(|d| matches_domain(d)).map(str::len);
    let usable: Vec<&Resolver> = resolvers.iter().filter(|r| r.usable()).collect();
    let chosen: Vec<&Resolver> = match usable.iter().filter_map(|r| split_len(r)).max() {
        Some(longest) => {
            let mut split: Vec<&Resolver> = usable.into_iter().filter(|r| split_len(r) == Some(longest)).collect();
            split.sort_by_key(|r| (r.scoped, !r.tunnel(), r.order));
            split
        }
        None => {
            let mut defaults: Vec<&Resolver> = usable.into_iter().filter(|r| r.domain.is_none()).collect();
            defaults.sort_by_key(|r| (!r.tunnel(), r.scoped, r.order));
            defaults
        }
    };
    let mut servers: Vec<IpAddr> = Vec::new();
    for ip in chosen.iter().flat_map(|r| &r.nameservers) {
        if !servers.contains(ip) {
            servers.push(*ip);
        }
    }
    servers
}

pub fn dns_servers(scutil: &str, host: &str, global: &[String]) -> Vec<IpAddr> {
    let chosen = choose_servers(&parse_scutil_dns(scutil), host);
    if !chosen.is_empty() {
        return chosen;
    }
    global.iter().filter_map(|s| parse_nameserver(s)).collect()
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

fn property_list_bytes(reference: CFTypeRef) -> Option<Vec<u8>> {
    create_data(reference, kCFPropertyListBinaryFormat_v1_0)
        .ok()
        .map(|data| data.bytes().to_vec())
}

impl NetSource for SystemNet {
    fn snapshot(&self, host: &str) -> NetSnapshot {
        let store = SCDynamicStoreBuilder::new("agy-local").build();
        let global_dns: Vec<String> = store
            .get("State:/Network/Global/DNS")
            .and_then(|value| property_list_bytes(value.as_CFTypeRef()))
            .and_then(|bytes| Value::from_reader(Cursor::new(bytes)).ok())
            .and_then(Value::into_dictionary)
            .map(|dns| layer_strings(&dns, "ServerAddresses").map(str::to_owned).collect())
            .unwrap_or_default();
        let proxies = store
            .get_proxies()
            .and_then(|dict| property_list_bytes(dict.as_CFTypeRef()))
            .map(|bytes| parse_proxies(&bytes))
            .unwrap_or_default();
        let scutil = crate::system::run(SCUTIL, ["--dns"])
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        NetSnapshot {
            dns_servers: dns_servers(&scutil, host, &global_dns),
            system_proxies: proxies.proxies,
            pac: proxies.pac,
            ipv4: store.get("State:/Network/Global/IPv4").is_some(),
            ipv6: store.get("State:/Network/Global/IPv6").is_some(),
            local_addresses: local_addresses(),
        }
    }
}

#[cfg(test)]
mod tests {
    use core_foundation::array::CFArray;
    use core_foundation::base::CFType;
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::number::CFNumber;
    use core_foundation::string::CFString;

    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn ips(texts: &[&str]) -> Vec<IpAddr> {
        texts.iter().map(|t| ip(t)).collect()
    }

    fn described(config: &ProxyConfig) -> Vec<String> {
        config.proxies.iter().map(SystemProxy::describe).collect()
    }

    fn scoped_exceptions(config: &ProxyConfig) -> Vec<(String, Vec<String>)> {
        config
            .proxies
            .iter()
            .map(|proxy| (proxy.describe(), proxy.exceptions.clone()))
            .collect()
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    fn plist(body: &str) -> Vec<u8> {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>{body}</dict></plist>\n"
        )
        .into_bytes()
    }

    fn proxy_keys(prefix: &str, host: &str, port: u16) -> String {
        format!(
            "<key>{prefix}Enable</key><integer>1</integer><key>{prefix}Port</key><integer>{port}</integer><key>{prefix}Proxy</key><string>{host}</string>"
        )
    }

    fn exceptions(entries: &[&str]) -> String {
        let items: String = entries.iter().map(|e| format!("<string>{e}</string>")).collect();
        format!("<key>ExceptionsList</key><array>{items}</array>")
    }

    const DEFAULT_EXCEPTIONS: [&str; 2] = ["*.local", "169.254/16"];

    #[test]
    fn shadowrocket_tunnel_proxies_come_first_and_deduplicate_against_top_level() {
        let tunnel = format!(
            "{}{}{}{}",
            exceptions(&["captive.apple.com", "*.local"]),
            proxy_keys("HTTPS", "127.0.0.1", 1082),
            proxy_keys("HTTP", "127.0.0.1", 1082),
            proxy_keys("SOCKS", "127.0.0.1", 1083),
        );
        let wifi = format!("{}<key>FTPPassive</key><integer>1</integer>", exceptions(&DEFAULT_EXCEPTIONS));
        let body = format!(
            "{}<key>FTPPassive</key><integer>1</integer>{}{}<key>__SCOPED__</key><dict><key>en0</key><dict>{wifi}</dict><key>utun4</key><dict>{tunnel}</dict></dict>",
            exceptions(&DEFAULT_EXCEPTIONS),
            proxy_keys("HTTPS", "127.0.0.1", 1082),
            proxy_keys("HTTP", "127.0.0.1", 1082),
        );
        let config = parse_proxies(&plist(&body));
        assert_eq!(
            described(&config),
            ["http://127.0.0.1:1082 (utun4)", "socks5://127.0.0.1:1083 (utun4)"]
        );
        assert_eq!(
            scoped_exceptions(&config),
            [
                ("http://127.0.0.1:1082 (utun4)".to_owned(), strings(&["captive.apple.com", "*.local"])),
                ("socks5://127.0.0.1:1083 (utun4)".to_owned(), strings(&["captive.apple.com", "*.local"])),
            ]
        );
        assert!(!config.pac);
    }

    #[test]
    fn wifi_exceptions_are_never_credited_to_a_scoped_tunnel_proxy() {
        let host = "daily-cloudcode-pa.googleapis.com";
        let wifi_list = ["*.local", "169.254/16", host];
        let tunnel = format!(
            "{}{}{}",
            exceptions(&["captive.apple.com"]),
            proxy_keys("HTTPS", "127.0.0.1", 1082),
            proxy_keys("HTTP", "127.0.0.1", 1082),
        );
        let wifi = format!("{}{}", exceptions(&wifi_list), proxy_keys("HTTPS", "127.0.0.1", 7890));
        let body = format!(
            "{}{}<key>__SCOPED__</key><dict><key>en0</key><dict>{wifi}</dict><key>utun10</key><dict>{tunnel}</dict></dict>",
            exceptions(&wifi_list),
            proxy_keys("HTTPS", "127.0.0.1", 7890),
        );
        let config = parse_proxies(&plist(&body));
        assert_eq!(described(&config), ["http://127.0.0.1:1082 (utun10)", "http://127.0.0.1:7890"]);
        let tunnel_proxy = &config.proxies[0];
        assert_eq!(tunnel_proxy.exceptions, ["captive.apple.com"]);
        assert!(!tunnel_proxy.bypasses(host));
        let global_proxy = &config.proxies[1];
        assert_eq!(global_proxy.exceptions, wifi_list);
        assert!(global_proxy.bypasses(host));
    }

    #[test]
    fn scoped_layer_without_an_exceptions_list_bypasses_nothing() {
        let body = format!(
            "{}<key>__SCOPED__</key><dict><key>utun7</key><dict>{}</dict></dict>",
            exceptions(&["*"]),
            proxy_keys("SOCKS", "127.0.0.1", 6153),
        );
        let config = parse_proxies(&plist(&body));
        assert_eq!(described(&config), ["socks5://127.0.0.1:6153 (utun7)"]);
        assert!(config.proxies[0].exceptions.is_empty());
        assert!(!config.proxies[0].bypasses("daily-cloudcode-pa.googleapis.com"));
    }

    #[test]
    fn clash_system_proxy_keeps_http_and_socks_on_a_mixed_port_and_drops_scoped_copies() {
        let layer = format!(
            "{}{}{}{}",
            exceptions(&["127.0.0.1", "localhost", "*.local", "timestamp.apple.com"]),
            proxy_keys("HTTPS", "127.0.0.1", 7890),
            proxy_keys("HTTP", "127.0.0.1", 7890),
            proxy_keys("SOCKS", "127.0.0.1", 7890),
        );
        let body = format!("{layer}<key>__SCOPED__</key><dict><key>en0</key><dict>{layer}</dict></dict>");
        let config = parse_proxies(&plist(&body));
        assert_eq!(described(&config), ["http://127.0.0.1:7890", "socks5://127.0.0.1:7890"]);
        assert!(config.proxies.iter().all(|p| p.scope.is_none() && p.exceptions.len() == 4));
    }

    #[test]
    fn v2rayu_http_only_proxy_is_usable_for_connect_and_surge_orders_https_http_socks() {
        let v2rayu = format!(
            "{}{}{}",
            exceptions(&DEFAULT_EXCEPTIONS),
            proxy_keys("HTTP", "127.0.0.1", 1087),
            proxy_keys("SOCKS", "127.0.0.1", 1080),
        );
        assert_eq!(
            described(&parse_proxies(&plist(&v2rayu))),
            ["http://127.0.0.1:1087", "socks5://127.0.0.1:1080"]
        );
        let surge = format!(
            "{}{}{}",
            proxy_keys("SOCKS", "127.0.0.1", 6153),
            proxy_keys("HTTP", "127.0.0.1", 6152),
            proxy_keys("HTTPS", "::1", 6151),
        );
        assert_eq!(
            described(&parse_proxies(&plist(&surge))),
            ["http://[::1]:6151", "http://127.0.0.1:6152", "socks5://127.0.0.1:6153"]
        );
    }

    #[test]
    fn scoped_layers_order_tunnels_then_top_level_then_physical_interfaces() {
        let body = format!(
            "{}<key>__SCOPED__</key><dict><key>en0</key><dict>{}<key>ProxyAutoConfigEnable</key><integer>1</integer></dict><key>utun9</key><dict>{}</dict><key>utun3</key><dict>{}</dict><key>bogus</key><string>x</string></dict>",
            proxy_keys("HTTP", "proxy.corp.example", 3128),
            proxy_keys("HTTPS", "10.0.0.1", 8080),
            proxy_keys("SOCKS", "127.0.0.1", 1090),
            proxy_keys("HTTPS", "127.0.0.1", 6152),
        );
        let config = parse_proxies(&plist(&body));
        assert_eq!(
            described(&config),
            [
                "http://127.0.0.1:6152 (utun3)",
                "socks5://127.0.0.1:1090 (utun9)",
                "http://proxy.corp.example:3128",
                "http://10.0.0.1:8080 (en0)",
            ]
        );
        assert!(config.pac);
    }

    #[test]
    fn disabled_and_malformed_proxies_are_ignored() {
        let body = format!(
            "<key>HTTPSEnable</key><integer>0</integer><key>HTTPSPort</key><integer>7890</integer><key>HTTPSProxy</key><string>127.0.0.1</string>{}{}{}<key>SOCKSEnable</key><true/><key>SOCKSPort</key><integer>1080</integer><key>SOCKSProxy</key><string> 127.0.0.1 </string>",
            "<key>HTTPEnable</key><integer>1</integer><key>HTTPPort</key><integer>0</integer><key>HTTPProxy</key><string>127.0.0.1</string>",
            "<key>__SCOPED__</key><dict><key>utun4</key><dict><key>HTTPSEnable</key><integer>1</integer><key>HTTPSPort</key><integer>70000</integer><key>HTTPSProxy</key><string>127.0.0.1</string></dict>",
            "<key>en1</key><dict><key>HTTPSEnable</key><integer>1</integer><key>HTTPSPort</key><integer>8080</integer><key>HTTPSProxy</key><string>bad host!</string></dict></dict>",
        );
        let config = parse_proxies(&plist(&body));
        assert_eq!(described(&config), ["socks5://127.0.0.1:1080"]);
        assert_eq!(parse_proxies(b"not a plist"), ProxyConfig::default());
        assert_eq!(parse_proxies(&plist("")), ProxyConfig::default());
    }

    #[test]
    fn core_foundation_dictionaries_round_trip_through_the_plist_boundary() {
        let pair = |key: &str, value: CFType| (CFString::new(key), value);
        let number = |n: i32| CFNumber::from(n).as_CFType();
        let text = |s: &str| CFString::new(s).as_CFType();
        let scoped_layer = CFDictionary::from_CFType_pairs(&[
            pair("HTTPSEnable", number(1)),
            pair("HTTPSPort", number(1082)),
            pair("HTTPSProxy", text("127.0.0.1")),
            pair(
                "ExceptionsList",
                CFArray::from_CFTypes(&[CFString::new("daily-cloudcode-pa.googleapis.com")]).as_CFType(),
            ),
        ]);
        let scoped = CFDictionary::from_CFType_pairs(&[(CFString::new("utun4"), scoped_layer.as_CFType())]);
        let top = CFDictionary::from_CFType_pairs(&[
            pair("SOCKSEnable", number(1)),
            pair("SOCKSPort", number(7891)),
            pair("SOCKSProxy", text("127.0.0.1")),
            pair("__SCOPED__", scoped.as_CFType()),
        ]);
        let bytes = property_list_bytes(top.as_CFTypeRef()).unwrap();
        let config = parse_proxies(&bytes);
        assert_eq!(described(&config), ["http://127.0.0.1:1082 (utun4)", "socks5://127.0.0.1:7891"]);
        assert_eq!(config.proxies[0].exceptions, ["daily-cloudcode-pa.googleapis.com"]);
        assert!(config.proxies[1].exceptions.is_empty());
    }

    const SHADOWROCKET_TUN: &str = "DNS configuration\n\nresolver #1\n  nameserver[0] : 198.18.0.2\n  if_index : 24 (utun4)\n  flags    : Request A records\n  reach    : 0x00000003 (Reachable,Transient Connection)\n  order    : 200000\n\nresolver #2\n  nameserver[0] : 192.168.31.1\n  nameserver[1] : 223.5.5.5\n  if_index : 15 (en0)\n  flags    : Request A records\n  reach    : 0x00020002 (Reachable,Directly Reachable Address)\n  order    : 100000\n\nresolver #3\n  domain   : local\n  options  : mdns\n  timeout  : 5\n  flags    : Request A records\n  reach    : 0x00000000 (Not Reachable)\n  order    : 300000\n\nDNS configuration (for scoped queries)\n\nresolver #1\n  nameserver[0] : 192.168.31.1\n  nameserver[1] : 223.5.5.5\n  if_index : 15 (en0)\n  flags    : Scoped, Request A records\n  reach    : 0x00020002 (Reachable,Directly Reachable Address)\n\nresolver #2\n  nameserver[0] : 198.18.0.2\n  nameserver[1] : fe80::1%utun4\n  if_index : 24 (utun4)\n  flags    : Scoped, Request A records\n  reach    : 0x00000003 (Reachable,Transient Connection)\n";

    const CLASH_SCOPED_TUN: &str = "DNS configuration\n\nresolver #1\n  nameserver[0] : 192.168.31.20\n  if_index : 15 (en0)\n  flags    : Request A records\n  reach    : 0x00020002 (Reachable,Directly Reachable Address)\n\nresolver #2\n  domain   : local\n  options  : mdns\n  timeout  : 5\n  reach    : 0x00000000 (Not Reachable)\n  order    : 300000\n\nDNS configuration (for scoped queries)\n\nresolver #1\n  nameserver[0] : 192.168.31.20\n  if_index : 15 (en0)\n  flags    : Scoped, Request A records\n  reach    : 0x00020002 (Reachable,Directly Reachable Address)\n\nresolver #2\n  nameserver[0] : 198.18.0.2\n  if_index : 27 (utun1024)\n  flags    : Scoped, Request A records\n  reach    : 0x00000003 (Reachable,Transient Connection)\n";

    const SPLIT_VPN: &str = "DNS configuration\n\nresolver #1\n  nameserver[0] : 192.168.31.20\n  if_index : 15 (en0)\n  flags    : Request A records\n  reach    : 0x00020002 (Reachable,Directly Reachable Address)\n\nresolver #2\n  domain   : local\n  options  : mdns\n  timeout  : 5\n  reach    : 0x00000000 (Not Reachable)\n  order    : 300000\n\nresolver #3\n  domain   : googleapis.com\n  nameserver[0] : 10.8.0.1\n  nameserver[1] : fe80::1%utun4\n  if_index : 24 (utun4)\n  reach    : 0x00000002 (Reachable)\n  order    : 100\n\nresolver #4\n  domain   : daily-cloudcode-pa.googleapis.com\n  nameserver[0] : 10.9.0.1\n  if_index : 15 (en0)\n  reach    : 0x00000002 (Reachable)\n  order    : 50\n\nresolver #5\n  domain   : daily-cloudcode-pa.googleapis.com\n  nameserver[0] : 10.9.0.2\n  if_index : 25 (utun5)\n  reach    : 0x00000002 (Reachable)\n  order    : 60\n\nresolver #6\n  domain   : daily-cloudcode-pa.googleapis.com\n  nameserver[0] : 10.9.0.3\n  if_index : 25 (utun5)\n  flags    : Scoped\n  reach    : 0x00000002 (Reachable)\n  order    : 10\n\nDNS configuration (for scoped queries)\n\nresolver #1\n  nameserver[0] : 192.168.31.20\n  if_index : 15 (en0)\n  flags    : Scoped, Request A records\n  reach    : 0x00020002 (Reachable,Directly Reachable Address)\n";

    #[test]
    fn scutil_parsing_records_interfaces_scope_and_reachability() {
        let resolvers = parse_scutil_dns(SHADOWROCKET_TUN);
        assert_eq!(resolvers.len(), 5);
        assert_eq!(resolvers[0].interface.as_deref(), Some("utun4"));
        assert_eq!(resolvers[1].interface.as_deref(), Some("en0"));
        assert_eq!(resolvers[2].interface, None);
        assert!(resolvers[2].mdns && !resolvers[2].reachable);
        assert!(resolvers[4].scoped && resolvers[4].tunnel());
        assert_eq!(resolvers[4].nameservers, ips(&["198.18.0.2"]));
        assert_eq!(parse_interface("15 (en0)").as_deref(), Some("en0"));
        assert_eq!(parse_interface("15"), None);
        assert_eq!(parse_interface("15 ()"), None);
    }

    #[test]
    fn tunnel_fake_ip_dns_is_tried_before_physical_dns() {
        let resolvers = parse_scutil_dns(SHADOWROCKET_TUN);
        assert_eq!(
            choose_servers(&resolvers, "daily-cloudcode-pa.googleapis.com"),
            ips(&["198.18.0.2", "192.168.31.1", "223.5.5.5"])
        );
        assert_eq!(
            choose_servers(&parse_scutil_dns(CLASH_SCOPED_TUN), "daily-cloudcode-pa.googleapis.com."),
            ips(&["198.18.0.2", "192.168.31.20"])
        );
    }

    #[test]
    fn unreachable_tunnel_resolvers_fall_back_to_physical_dns() {
        let down = SHADOWROCKET_TUN.replace("(Reachable,Transient Connection)", "(Not Reachable)");
        assert_eq!(
            choose_servers(&parse_scutil_dns(&down), "daily-cloudcode-pa.googleapis.com"),
            ips(&["192.168.31.1", "223.5.5.5"])
        );
    }

    #[test]
    fn longest_split_domain_wins_and_prefers_unscoped_tunnel_lower_order() {
        let resolvers = parse_scutil_dns(SPLIT_VPN);
        assert_eq!(
            choose_servers(&resolvers, "daily-cloudcode-pa.googleapis.com"),
            ips(&["10.9.0.2", "10.9.0.1", "10.9.0.3"])
        );
        assert_eq!(choose_servers(&resolvers, "oauth2.googleapis.com"), ips(&["10.8.0.1"]));
        assert_eq!(choose_servers(&resolvers, "example.com"), ips(&["192.168.31.20"]));
        assert_eq!(choose_servers(&resolvers, "notgoogleapis.com"), ips(&["192.168.31.20"]));
        assert!(choose_servers(&[], "x").is_empty());
    }

    #[test]
    fn scutil_skips_link_local_and_zone_scoped_ipv6_nameservers() {
        let sample = "DNS configuration\n\nresolver #1\n  domain   : googleapis.com\n  nameserver[0] : fe80::1%en0\n  nameserver[1] : fe80::2\n  reach    : 0x00000002 (Reachable)\n  order    : 100\n\nresolver #2\n  nameserver[0] : 2001:4860:4860::8888\n  nameserver[1] : fe80::1%utun4\n  nameserver[2] : 1.1.1.1\n  reach    : 0x00020002 (Reachable)\n  order    : 200\n";
        let resolvers = parse_scutil_dns(sample);
        assert!(resolvers[0].nameservers.is_empty());
        assert_eq!(
            choose_servers(&resolvers, "daily-cloudcode-pa.googleapis.com"),
            ips(&["2001:4860:4860::8888", "1.1.1.1"])
        );
    }

    #[test]
    fn global_dns_is_the_fallback_when_scutil_has_no_usable_resolver() {
        let global = vec!["8.8.8.8".to_owned(), "fe80::1%en0".to_owned(), "garbage".to_owned()];
        assert_eq!(dns_servers("", "daily-cloudcode-pa.googleapis.com", &global), ips(&["8.8.8.8"]));
        assert_eq!(
            dns_servers(SHADOWROCKET_TUN, "daily-cloudcode-pa.googleapis.com", &global),
            ips(&["198.18.0.2", "192.168.31.1", "223.5.5.5"])
        );
        let mdns_only = "DNS configuration\n\nresolver #1\n  domain   : local\n  options  : mdns\n  reach    : 0x00000000 (Not Reachable)\n";
        assert_eq!(dns_servers(mdns_only, "example.com", &global), ips(&["8.8.8.8"]));
    }

    #[test]
    fn exceptions_match_suffix_patterns() {
        let proxy = |patterns: &[&str]| SystemProxy {
            url: ProxyUrl::parse("http://127.0.0.1:1082").unwrap(),
            scope: Some("utun10".into()),
            exceptions: strings(patterns),
        };
        let wildcard = proxy(&["*.local", "169.254/16", "*.googleapis.com"]);
        assert!(wildcard.bypasses("daily-cloudcode-pa.googleapis.com"));
        assert!(!wildcard.bypasses("notgoogleapis.com"));
        assert!(!wildcard.bypasses("googleapis.org"));
        assert!(proxy(&["daily-cloudcode-pa.googleapis.com"]).bypasses("DAILY-CLOUDCODE-PA.googleapis.com."));
        assert!(proxy(&["*"]).bypasses("example.org"));
        let glob_suffix = proxy(&["*GOOGLEAPIS.COM"]);
        assert!(glob_suffix.bypasses("daily-cloudcode-pa.googleapis.com"));
        assert!(glob_suffix.bypasses("googleapis.com"));
        assert!(!glob_suffix.bypasses("googleapis.org"));
        assert!(proxy(&[".googleapis.com"]).bypasses("daily-cloudcode-pa.googleapis.com"));
        assert!(!proxy(&["", "   "]).bypasses("daily-cloudcode-pa.googleapis.com"));
        assert!(!proxy(&[]).bypasses("daily-cloudcode-pa.googleapis.com"));
    }

    #[test]
    fn fingerprint_tracks_changes() {
        let a = NetSnapshot::default();
        let b = NetSnapshot {
            dns_servers: ips(&["1.1.1.1"]),
            ..NetSnapshot::default()
        };
        let c = NetSnapshot {
            system_proxies: vec![SystemProxy {
                url: ProxyUrl::parse("http://127.0.0.1:1082").unwrap(),
                scope: Some("utun4".into()),
                exceptions: Vec::new(),
            }],
            ..NetSnapshot::default()
        };
        let mut d = c.clone();
        d.system_proxies[0].exceptions.push("daily-cloudcode-pa.googleapis.com".into());
        assert_eq!(a.fingerprint(), NetSnapshot::default().fingerprint());
        assert_ne!(a.fingerprint(), b.fingerprint());
        assert_ne!(a.fingerprint(), c.fingerprint());
        assert_ne!(c.fingerprint(), d.fingerprint());
    }

    #[test]
    fn system_snapshot_reads_live_configuration() {
        let snapshot = SystemNet.snapshot("daily-cloudcode-pa.googleapis.com");
        assert!(snapshot.local_addresses.contains(&"127.0.0.1".parse().unwrap()));
    }
}
