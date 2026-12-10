use std::ffi::OsStr;

use super::{SysError, describe_output, run};

pub const NETWORKSETUP: &str = "/usr/sbin/networksetup";
const DISABLED_NOTICE: &str = "An asterisk (*)";
const NO_DOMAINS: &str = "There aren't any bypass domains set on";
const ERROR_MARKER: &str = "** Error";
const EMPTY: &str = "Empty";

pub trait ProxyBypass {
    fn list_services(&self) -> Result<Vec<String>, SysError>;
    fn get_bypass(&self, service: &str) -> Result<Vec<String>, SysError>;
    fn set_bypass(&self, service: &str, domains: &[String]) -> Result<(), SysError>;
}

pub fn lists_host(domains: &[String], host: &str) -> bool {
    domains.iter().any(|domain| domain.trim().eq_ignore_ascii_case(host))
}

pub fn parse_services(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim_end)
        .filter(|line| !line.trim().is_empty() && !line.starts_with(DISABLED_NOTICE) && !line.starts_with('*'))
        .map(str::to_owned)
        .collect()
}

pub fn parse_bypass(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with(NO_DOMAINS))
        .map(str::to_owned)
        .collect()
}

pub fn set_arguments(service: &str, domains: &[String]) -> Vec<String> {
    let mut arguments = vec!["-setproxybypassdomains".to_owned(), service.to_owned()];
    if domains.is_empty() {
        arguments.push(EMPTY.to_owned());
    } else {
        arguments.extend(domains.iter().cloned());
    }
    arguments
}

fn networksetup<I, S>(arguments: I) -> Result<String, SysError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let output = run(NETWORKSETUP, arguments)?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    if output.status.success() && !stdout.contains(ERROR_MARKER) {
        return Ok(stdout);
    }
    Err(SysError::Command {
        program: NETWORKSETUP.to_owned(),
        detail: describe_output(&output),
    })
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemProxyBypass;

impl ProxyBypass for SystemProxyBypass {
    fn list_services(&self) -> Result<Vec<String>, SysError> {
        Ok(parse_services(&networksetup(["-listallnetworkservices"])?))
    }

    fn get_bypass(&self, service: &str) -> Result<Vec<String>, SysError> {
        Ok(parse_bypass(&networksetup(["-getproxybypassdomains", service])?))
    }

    fn set_bypass(&self, service: &str, domains: &[String]) -> Result<(), SysError> {
        networksetup(set_arguments(service, domains)).map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_listing_skips_the_notice_and_disabled_services() {
        let text = "An asterisk (*) denotes that a network service is disabled.\nUSB 10/100/1G/2.5G LAN\nThunderbolt Bridge\nWi-Fi\n*Old VPN (L2TP)\niPhone USB\nShadowrocket\n\n";
        assert_eq!(
            parse_services(text),
            ["USB 10/100/1G/2.5G LAN", "Thunderbolt Bridge", "Wi-Fi", "iPhone USB", "Shadowrocket"]
        );
        assert!(parse_services("").is_empty());
    }

    #[test]
    fn bypass_listing_parses_domains_and_the_empty_notice() {
        assert_eq!(parse_bypass("*.local\n169.254/16\n\n"), ["*.local", "169.254/16"]);
        assert!(parse_bypass("There aren't any bypass domains set on Shadowrocket.\n").is_empty());
        assert!(parse_bypass("").is_empty());
    }

    #[test]
    fn set_arguments_pass_every_domain_or_empty() {
        let domains = vec!["*.local".to_owned(), "daily-cloudcode-pa.googleapis.com".to_owned()];
        assert_eq!(
            set_arguments("Wi-Fi", &domains),
            ["-setproxybypassdomains", "Wi-Fi", "*.local", "daily-cloudcode-pa.googleapis.com"]
        );
        assert_eq!(set_arguments("Wi-Fi", &[]), ["-setproxybypassdomains", "Wi-Fi", "Empty"]);
    }

    #[test]
    fn host_presence_is_case_insensitive_and_exact() {
        let domains = vec![" DAILY-CLOUDCODE-PA.googleapis.com ".to_owned(), "*.googleapis.com".to_owned()];
        assert!(lists_host(&domains, "daily-cloudcode-pa.googleapis.com"));
        assert!(!lists_host(&domains, "cloudcode-pa.googleapis.com"));
    }

    #[test]
    fn live_networksetup_reads_without_changing_anything() {
        let services = SystemProxyBypass.list_services().unwrap();
        for service in &services {
            let _ = SystemProxyBypass.get_bypass(service);
        }
        assert!(SystemProxyBypass.get_bypass("agy-local no such service").is_err());
    }
}
