use std::net::IpAddr;

use super::{DnsCache, SysError, run, run_checked};
use crate::domain::Hostname;

pub const DSCACHEUTIL: &str = "/usr/bin/dscacheutil";
pub const KILLALL: &str = "/usr/bin/killall";

pub fn parse_lookup(text: &str) -> Vec<IpAddr> {
    let mut addresses = Vec::new();
    for line in text.lines() {
        let value = line
            .strip_prefix("ip_address:")
            .or_else(|| line.strip_prefix("ipv6_address:"));
        if let Some(ip) = value.and_then(|v| v.trim().parse().ok())
            && !addresses.contains(&ip)
        {
            addresses.push(ip);
        }
    }
    addresses
}

pub fn resolves_to_loopback_pair(addresses: &[IpAddr]) -> bool {
    let v4: IpAddr = "127.0.0.1".parse().expect("literal");
    let v6: IpAddr = "::1".parse().expect("literal");
    addresses.contains(&v4) && addresses.contains(&v6)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemDns;

impl DnsCache for SystemDns {
    fn flush(&self) -> Result<(), SysError> {
        run_checked(DSCACHEUTIL, ["-flushcache"])?;
        run(KILLALL, ["-HUP", "mDNSResponder"])?;
        Ok(())
    }

    fn lookup(&self, host: &Hostname) -> Result<Vec<IpAddr>, SysError> {
        let output = run_checked(DSCACHEUTIL, ["-q", "host", "-a", "name", host.as_str()])?;
        Ok(parse_lookup(&String::from_utf8_lossy(&output.stdout)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dscacheutil_records() {
        let text = "name: daily-cloudcode-pa.googleapis.com\nipv6_address: ::1\n\nname: daily-cloudcode-pa.googleapis.com\nip_address: 127.0.0.1\n\n";
        let addresses = parse_lookup(text);
        assert_eq!(addresses, vec!["::1".parse::<IpAddr>().unwrap(), "127.0.0.1".parse().unwrap()]);
        assert!(resolves_to_loopback_pair(&addresses));
        assert!(!resolves_to_loopback_pair(&parse_lookup("ip_address: 198.18.59.56\n")));
    }

    #[test]
    fn real_lookup_runs_with_cleared_environment() {
        let host = Hostname::parse("localhost.agy-local-test.invalid").unwrap();
        assert!(SystemDns.lookup(&host).is_ok());
    }
}
