use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};

pub const DEFAULT_HOST: &str = "daily-cloudcode-pa.googleapis.com";

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct Hostname(Box<str>);

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HostnameError {
    #[error("host name is empty")]
    Empty,
    #[error("host name {0:?} is longer than 253 characters")]
    TooLong(String),
    #[error("host name {0:?} must not end with a dot")]
    TrailingDot(String),
    #[error("host name {0:?} must be lowercase")]
    NotLowercase(String),
    #[error("host name {0:?} is an IP address")]
    IpLiteral(String),
    #[error("host name {0:?} must contain at least two labels")]
    SingleLabel(String),
    #[error("host name {0:?} has an invalid label")]
    InvalidLabel(String),
}

impl Hostname {
    pub fn parse(text: &str) -> Result<Self, HostnameError> {
        let owned = || text.to_owned();
        if text.is_empty() {
            return Err(HostnameError::Empty);
        }
        if text.len() > 253 {
            return Err(HostnameError::TooLong(owned()));
        }
        if text.ends_with('.') {
            return Err(HostnameError::TrailingDot(owned()));
        }
        if text.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(HostnameError::NotLowercase(owned()));
        }
        if text.parse::<IpAddr>().is_ok() || text.trim_matches(['[', ']']).parse::<IpAddr>().is_ok()
        {
            return Err(HostnameError::IpLiteral(owned()));
        }
        let labels: Vec<&str> = text.split('.').collect();
        if labels.len() < 2 {
            return Err(HostnameError::SingleLabel(owned()));
        }
        if !labels.iter().all(|label| valid_label(label)) {
            return Err(HostnameError::InvalidLabel(owned()));
        }
        if labels.last().is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit())) {
            return Err(HostnameError::IpLiteral(owned()));
        }
        Ok(Self(text.into()))
    }

    pub fn default_host() -> Self {
        Self(DEFAULT_HOST.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn matches(&self, candidate: &str) -> bool {
        self.0
            .eq_ignore_ascii_case(candidate.strip_suffix('.').unwrap_or(candidate))
    }
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl FromStr for Hostname {
    type Err = HostnameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for Hostname {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Hostname {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct ManagedHosts(Vec<Hostname>);

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("at least one managed host is required")]
pub struct EmptyHosts;

impl ManagedHosts {
    pub fn new(hosts: Vec<Hostname>) -> Result<Self, EmptyHosts> {
        let mut unique: Vec<Hostname> = Vec::with_capacity(hosts.len());
        for host in hosts {
            if !unique.contains(&host) {
                unique.push(host);
            }
        }
        if unique.is_empty() {
            return Err(EmptyHosts);
        }
        Ok(Self(unique))
    }

    pub fn primary(&self) -> &Hostname {
        &self.0[0]
    }

    pub fn iter(&self) -> std::slice::Iter<'_, Hostname> {
        self.0.iter()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn resolve(&self, candidate: &str) -> Option<&Hostname> {
        self.0.iter().find(|host| host.matches(candidate))
    }

    pub fn contains(&self, candidate: &str) -> bool {
        self.resolve(candidate).is_some()
    }

    pub fn same_set(&self, other: &ManagedHosts) -> bool {
        self.0.len() == other.0.len() && self.0.iter().all(|h| other.0.contains(h))
    }

    pub fn to_strings(&self) -> Vec<String> {
        self.0.iter().map(|h| h.as_str().to_owned()).collect()
    }
}

impl Default for ManagedHosts {
    fn default() -> Self {
        Self(vec![Hostname::default_host()])
    }
}

impl<'a> IntoIterator for &'a ManagedHosts {
    type Item = &'a Hostname;
    type IntoIter = std::slice::Iter<'a, Hostname>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl<'de> Deserialize<'de> for ManagedHosts {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let hosts = Vec::<Hostname>::deserialize(deserializer)?;
        Self::new(hosts).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_lowercase_fqdns() {
        for text in [DEFAULT_HOST, "cloudcode-pa.googleapis.com", "a-1.b2.example"] {
            assert_eq!(Hostname::parse(text).unwrap().as_str(), text);
        }
    }

    #[test]
    fn rejects_invalid_names() {
        let cases = [
            ("", HostnameError::Empty),
            ("Daily.googleapis.com", HostnameError::NotLowercase("Daily.googleapis.com".into())),
            ("example.com.", HostnameError::TrailingDot("example.com.".into())),
            ("127.0.0.1", HostnameError::IpLiteral("127.0.0.1".into())),
            ("::1", HostnameError::IpLiteral("::1".into())),
            ("localhost", HostnameError::SingleLabel("localhost".into())),
            ("-a.example.com", HostnameError::InvalidLabel("-a.example.com".into())),
            ("a..example.com", HostnameError::InvalidLabel("a..example.com".into())),
            ("a_b.example.com", HostnameError::InvalidLabel("a_b.example.com".into())),
            ("1.2.3.999", HostnameError::IpLiteral("1.2.3.999".into())),
        ];
        for (text, expected) in cases {
            assert_eq!(Hostname::parse(text).unwrap_err(), expected, "{text}");
        }
        assert!(matches!(
            Hostname::parse(&format!("{}.com", "a".repeat(260))),
            Err(HostnameError::TooLong(_))
        ));
        assert!(matches!(
            Hostname::parse(&format!("{}.com", "a".repeat(64))),
            Err(HostnameError::InvalidLabel(_))
        ));
    }

    #[test]
    fn managed_hosts_dedup_preserving_order_and_match_case_insensitively() {
        let a = Hostname::parse("b.example.com").unwrap();
        let b = Hostname::parse("a.example.com").unwrap();
        let hosts = ManagedHosts::new(vec![a.clone(), b.clone(), a.clone()]).unwrap();
        assert_eq!(hosts.to_strings(), vec!["b.example.com", "a.example.com"]);
        assert_eq!(hosts.primary(), &a);
        assert!(hosts.contains("A.EXAMPLE.COM"));
        assert!(hosts.contains("a.example.com."));
        assert!(!hosts.contains("a.example.com.."));
        assert!(!hosts.contains("a.example.com..."));
        assert_eq!(hosts.resolve("A.EXAMPLE.COM."), Some(&b));
        assert_eq!(hosts.resolve("a.example.com.."), None);
        assert!(!hosts.contains("c.example.com"));
        assert!(hosts.same_set(&ManagedHosts::new(vec![b, a]).unwrap()));
        assert_eq!(ManagedHosts::new(vec![]), Err(EmptyHosts));
        assert_eq!(ManagedHosts::default().to_strings(), vec![DEFAULT_HOST]);
    }

    #[test]
    fn deserialization_validates() {
        assert!(serde_json::from_str::<ManagedHosts>(r#"["Bad.Host"]"#).is_err());
        assert!(serde_json::from_str::<ManagedHosts>("[]").is_err());
        let hosts: ManagedHosts = serde_json::from_str(r#"["x.example.com"]"#).unwrap();
        assert_eq!(serde_json::to_string(&hosts).unwrap(), r#"["x.example.com"]"#);
    }
}
