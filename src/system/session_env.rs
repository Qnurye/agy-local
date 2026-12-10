use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use plist::{Dictionary, Value};

use super::launchd::LAUNCHCTL;
use super::{SAFE_PATH, SysError, describe_output, privilege};
use crate::domain::NoProxyVar;

pub const ENV_AGENT_LABEL: &str = "dev.agy-local.env";
pub const ENV_AGENT_PLIST: &str = "/Library/LaunchAgents/dev.agy-local.env.plist";
pub const APPLY_ENV: &str = "apply-env";
pub const NO_SESSION: &str = "no GUI login session to update: SUDO_UID is not set";

pub trait SessionEnv {
    fn get(&self, name: &str) -> Result<String, SysError>;
    fn set(&self, name: &str, value: &str) -> Result<(), SysError>;
    fn unset(&self, name: &str) -> Result<(), SysError>;
}

fn entries(value: &str) -> impl Iterator<Item = &str> {
    value.split(',').map(str::trim).filter(|entry| !entry.is_empty())
}

pub fn lists_no_proxy(value: &str, host: &str) -> bool {
    entries(value).any(|entry| entry.eq_ignore_ascii_case(host))
}

pub fn merge_no_proxy(existing: &str, hosts: &[&str]) -> (String, Vec<String>) {
    let mut merged: Vec<String> = entries(existing).map(str::to_owned).collect();
    let mut added = Vec::new();
    for host in hosts {
        if !merged.iter().any(|entry| entry.eq_ignore_ascii_case(host)) {
            merged.push((*host).to_owned());
            added.push((*host).to_owned());
        }
    }
    (merged.join(","), added)
}

pub fn remove_no_proxy(existing: &str, owned_hosts: &[&str]) -> Option<String> {
    let remaining: Vec<&str> = entries(existing)
        .filter(|entry| !owned_hosts.iter().any(|host| entry.eq_ignore_ascii_case(host)))
        .collect();
    (!remaining.is_empty()).then(|| remaining.join(","))
}

pub fn clear_variable(env: &dyn SessionEnv, variable: NoProxyVar, current: &str, hosts: &[&str]) -> Result<(), SysError> {
    if !hosts.iter().any(|host| lists_no_proxy(current, host)) {
        return Ok(());
    }
    match remove_no_proxy(current, hosts) {
        Some(remaining) => env.set(variable.name(), &remaining),
        None => env.unset(variable.name()),
    }
}

pub fn apply_hosts(env: &dyn SessionEnv, hosts: &[&str]) -> Result<Vec<NoProxyVar>, SysError> {
    let current = NoProxyEnv::read(env)?;
    let mut changed = Vec::new();
    for variable in current.managed() {
        let (merged, added) = merge_no_proxy(current.value(variable), hosts);
        if !added.is_empty() {
            env.set(variable.name(), &merged)?;
            changed.push(variable);
        }
    }
    Ok(changed)
}

pub fn clear_hosts(env: &dyn SessionEnv, hosts: &[&str]) -> Result<(), SysError> {
    let current = NoProxyEnv::read(env)?;
    for variable in NoProxyVar::ALL {
        clear_variable(env, variable, current.value(variable), hosts)?;
    }
    Ok(())
}

pub fn env_agent_plist(helper_path: &Path) -> Vec<u8> {
    let mut root = Dictionary::new();
    root.insert("Label".into(), ENV_AGENT_LABEL.into());
    root.insert(
        "ProgramArguments".into(),
        Value::Array(vec![helper_path.to_string_lossy().into_owned().into(), APPLY_ENV.into()]),
    );
    root.insert("RunAtLoad".into(), true.into());
    root.insert("LimitLoadToSessionType".into(), "Aqua".into());
    let mut out = Vec::new();
    plist::to_writer_xml(&mut out, &Value::Dictionary(root)).expect("plist serializes");
    out.push(b'\n');
    out
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NoProxyEnv {
    pub upper: String,
    pub lower: String,
}

impl NoProxyEnv {
    pub fn read(env: &dyn SessionEnv) -> Result<Self, SysError> {
        Ok(Self {
            upper: env.get(NoProxyVar::Upper.name())?,
            lower: env.get(NoProxyVar::Lower.name())?,
        })
    }

    pub fn value(&self, variable: NoProxyVar) -> &str {
        match variable {
            NoProxyVar::Upper => &self.upper,
            NoProxyVar::Lower => &self.lower,
        }
    }

    pub fn managed(&self) -> Vec<NoProxyVar> {
        NoProxyVar::ALL
            .into_iter()
            .filter(|variable| *variable == NoProxyVar::Upper || !self.value(*variable).trim().is_empty())
            .collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginSession {
    Own,
    User { uid: u32, gid: u32 },
    Unknown,
}

impl LoginSession {
    pub fn of_caller() -> Self {
        Self::resolve(privilege::is_root(), |name| std::env::var(name).ok())
    }

    pub fn resolve(is_root: bool, lookup: impl Fn(&str) -> Option<String>) -> Self {
        if !is_root {
            return Self::Own;
        }
        let id = |name: &str| lookup(name).and_then(|value| value.trim().parse::<u32>().ok());
        match (id("SUDO_UID"), id("SUDO_GID")) {
            (Some(uid), Some(gid)) if uid != 0 => Self::User { uid, gid },
            _ => Self::Unknown,
        }
    }

    pub fn arguments(self, command: &[&str]) -> Option<Vec<String>> {
        let command = command.iter().map(|part| (*part).to_owned());
        match self {
            Self::Own => Some(command.collect()),
            Self::User { uid, .. } => Some(
                ["asuser".to_owned(), uid.to_string(), LAUNCHCTL.to_owned()]
                    .into_iter()
                    .chain(command)
                    .collect(),
            ),
            Self::Unknown => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SystemSessionEnv {
    pub session: LoginSession,
}

impl SystemSessionEnv {
    pub fn of_caller() -> Self {
        Self {
            session: LoginSession::of_caller(),
        }
    }

    fn launchctl(&self, command: &[&str]) -> Result<Output, SysError> {
        let failed = |detail: String| SysError::Command {
            program: format!("launchctl {}", command.first().copied().unwrap_or_default()),
            detail,
        };
        let arguments = self.session.arguments(command).ok_or_else(|| failed(NO_SESSION.to_owned()))?;
        let mut child = Command::new(LAUNCHCTL);
        child
            .args(arguments)
            .env_clear()
            .env("PATH", SAFE_PATH)
            .stdin(Stdio::null());
        if let LoginSession::User { uid, gid } = self.session {
            child.uid(uid).gid(gid);
        }
        let output = child.output()?;
        if output.status.success() {
            return Ok(output);
        }
        Err(failed(describe_output(&output)))
    }
}

impl SessionEnv for SystemSessionEnv {
    fn get(&self, name: &str) -> Result<String, SysError> {
        let output = self.launchctl(&["getenv", name])?;
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    fn set(&self, name: &str, value: &str) -> Result<(), SysError> {
        self.launchctl(&["setenv", name, value]).map(drop)
    }

    fn unset(&self, name: &str) -> Result<(), SysError> {
        self.launchctl(&["unsetenv", name]).map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::{BTreeMap, HashMap};

    const HOST: &str = "daily-cloudcode-pa.googleapis.com";

    #[derive(Default)]
    struct MemorySession {
        vars: RefCell<BTreeMap<String, String>>,
        writes: RefCell<Vec<String>>,
    }

    impl MemorySession {
        fn with(pairs: &[(&str, &str)]) -> Self {
            let session = Self::default();
            for (name, value) in pairs {
                session.vars.borrow_mut().insert((*name).to_owned(), (*value).to_owned());
            }
            session
        }

        fn var(&self, name: &str) -> Option<String> {
            self.vars.borrow().get(name).cloned()
        }
    }

    impl SessionEnv for MemorySession {
        fn get(&self, name: &str) -> Result<String, SysError> {
            Ok(self.var(name).unwrap_or_default())
        }

        fn set(&self, name: &str, value: &str) -> Result<(), SysError> {
            self.writes.borrow_mut().push(format!("set {name}={value}"));
            self.vars.borrow_mut().insert(name.to_owned(), value.to_owned());
            Ok(())
        }

        fn unset(&self, name: &str) -> Result<(), SysError> {
            self.writes.borrow_mut().push(format!("unset {name}"));
            self.vars.borrow_mut().remove(name);
            Ok(())
        }
    }

    #[test]
    fn apply_env_merges_into_no_proxy_and_a_set_lowercase_variant_only_once() {
        let fresh = MemorySession::default();
        assert_eq!(apply_hosts(&fresh, &[HOST]).unwrap(), [NoProxyVar::Upper]);
        assert_eq!(fresh.var("NO_PROXY").as_deref(), Some(HOST));
        assert_eq!(fresh.var("no_proxy"), None);
        assert!(apply_hosts(&fresh, &[HOST]).unwrap().is_empty());
        assert_eq!(fresh.writes.borrow().len(), 1);

        let both = MemorySession::with(&[("NO_PROXY", "localhost"), ("no_proxy", "127.0.0.1")]);
        assert_eq!(apply_hosts(&both, &[HOST]).unwrap(), [NoProxyVar::Upper, NoProxyVar::Lower]);
        assert_eq!(both.var("NO_PROXY").unwrap(), format!("localhost,{HOST}"));
        assert_eq!(both.var("no_proxy").unwrap(), format!("127.0.0.1,{HOST}"));
    }

    #[test]
    fn apply_env_clear_removes_only_the_named_hosts_and_unsets_empty_variables() {
        let session = MemorySession::with(&[("NO_PROXY", HOST), ("no_proxy", &format!("localhost,{}", HOST.to_uppercase()))]);
        clear_hosts(&session, &[HOST]).unwrap();
        assert_eq!(session.var("NO_PROXY"), None);
        assert_eq!(session.var("no_proxy").as_deref(), Some("localhost"));
        assert_eq!(*session.writes.borrow(), ["unset NO_PROXY", "set no_proxy=localhost"]);

        let untouched = MemorySession::with(&[("NO_PROXY", " localhost , .googleapis.com ")]);
        clear_hosts(&untouched, &[HOST]).unwrap();
        assert!(untouched.writes.borrow().is_empty());
        assert_eq!(untouched.var("NO_PROXY").as_deref(), Some(" localhost , .googleapis.com "));
    }

    #[test]
    fn merge_keeps_existing_entries_in_order_and_appends_only_missing_hosts() {
        assert_eq!(merge_no_proxy("", &[HOST]), (HOST.to_owned(), vec![HOST.to_owned()]));
        assert_eq!(
            merge_no_proxy(" localhost, ,127.0.0.1,,.corp.example ", &[HOST, "cloudcode-pa.googleapis.com"]),
            (
                format!("localhost,127.0.0.1,.corp.example,{HOST},cloudcode-pa.googleapis.com"),
                vec![HOST.to_owned(), "cloudcode-pa.googleapis.com".to_owned()]
            )
        );
        let (merged, added) = merge_no_proxy("localhost,DAILY-CLOUDCODE-PA.googleapis.com", &[HOST, HOST]);
        assert_eq!(merged, "localhost,DAILY-CLOUDCODE-PA.googleapis.com");
        assert!(added.is_empty());
        let (merged, added) = merge_no_proxy(".googleapis.com", &[HOST]);
        assert_eq!(merged, format!(".googleapis.com,{HOST}"));
        assert_eq!(added, [HOST]);
    }

    #[test]
    fn remove_drops_only_owned_hosts_and_reports_an_empty_result() {
        assert_eq!(remove_no_proxy(HOST, &[HOST]), None);
        assert_eq!(remove_no_proxy(" , ", &[HOST]), None);
        assert_eq!(
            remove_no_proxy(&format!("localhost, {}, .googleapis.com", HOST.to_uppercase()), &[HOST]),
            Some("localhost,.googleapis.com".to_owned())
        );
        assert_eq!(
            remove_no_proxy("localhost,cloudcode-pa.googleapis.com", &[HOST]),
            Some("localhost,cloudcode-pa.googleapis.com".to_owned())
        );
        let (merged, added) = merge_no_proxy("localhost", &[HOST]);
        let owned: Vec<&str> = added.iter().map(String::as_str).collect();
        assert_eq!(remove_no_proxy(&merged, &owned), Some("localhost".to_owned()));
    }

    #[test]
    fn listing_is_exact_case_insensitive_and_ignores_padding() {
        assert!(lists_no_proxy(&format!("localhost , {} ", HOST.to_uppercase()), HOST));
        assert!(!lists_no_proxy(".googleapis.com,*", HOST));
        assert!(!lists_no_proxy(&format!("{HOST}:443"), HOST));
        assert!(!lists_no_proxy("", HOST));
    }

    #[test]
    fn only_a_non_empty_lowercase_variable_is_managed_alongside_no_proxy() {
        let upper_only = NoProxyEnv {
            upper: "localhost".into(),
            lower: " ".into(),
        };
        assert_eq!(upper_only.managed(), [NoProxyVar::Upper]);
        let both = NoProxyEnv {
            upper: String::new(),
            lower: "localhost".into(),
        };
        assert_eq!(both.managed(), [NoProxyVar::Upper, NoProxyVar::Lower]);
        assert_eq!(both.value(NoProxyVar::Lower), "localhost");
        assert_eq!(both.value(NoProxyVar::Upper), "");
    }

    #[test]
    fn login_session_comes_from_a_non_root_caller_or_sudo_identity() {
        let env = |pairs: &[(&str, &str)]| -> HashMap<String, String> {
            pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
        };
        let resolve = |is_root: bool, vars: HashMap<String, String>| LoginSession::resolve(is_root, |name| vars.get(name).cloned());
        assert_eq!(resolve(false, env(&[("SUDO_UID", "0")])), LoginSession::Own);
        assert_eq!(
            resolve(true, env(&[("SUDO_UID", "501"), ("SUDO_GID", "20")])),
            LoginSession::User { uid: 501, gid: 20 }
        );
        assert_eq!(resolve(true, env(&[("SUDO_UID", "0"), ("SUDO_GID", "0")])), LoginSession::Unknown);
        assert_eq!(resolve(true, env(&[("SUDO_UID", "501")])), LoginSession::Unknown);
        assert_eq!(resolve(true, env(&[("SUDO_UID", "alice"), ("SUDO_GID", "20")])), LoginSession::Unknown);
        assert_eq!(resolve(true, env(&[])), LoginSession::Unknown);
    }

    #[test]
    fn launchctl_arguments_enter_the_user_bootstrap_only_for_sudo_callers() {
        assert_eq!(LoginSession::Own.arguments(&["getenv", "NO_PROXY"]).unwrap(), ["getenv", "NO_PROXY"]);
        assert_eq!(
            LoginSession::User { uid: 501, gid: 20 }.arguments(&["setenv", "NO_PROXY", HOST]).unwrap(),
            ["asuser", "501", "/bin/launchctl", "setenv", "NO_PROXY", HOST]
        );
        assert_eq!(LoginSession::Unknown.arguments(&["unsetenv", "NO_PROXY"]), None);
    }

    #[test]
    fn env_agent_plist_runs_apply_env_in_every_gui_login() {
        let helper = Path::new("/Library/PrivilegedHelperTools/dev.agy-local.daemon");
        let value: Value = plist::from_bytes(&env_agent_plist(helper)).unwrap();
        let root = value.as_dictionary().unwrap();
        assert_eq!(root.len(), 4);
        assert_eq!(root["Label"].as_string(), Some(ENV_AGENT_LABEL));
        assert_eq!(
            root["ProgramArguments"].as_array().unwrap(),
            &vec![Value::from(helper.to_str().unwrap()), Value::from("apply-env")]
        );
        assert_eq!(root["RunAtLoad"].as_boolean(), Some(true));
        assert_eq!(root["LimitLoadToSessionType"].as_string(), Some("Aqua"));
        assert_eq!(Path::new(ENV_AGENT_PLIST).file_name().unwrap(), "dev.agy-local.env.plist");
    }

    #[test]
    fn env_agent_plist_passes_plutil_lint() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dev.agy-local.env.plist");
        std::fs::write(&path, env_agent_plist(Path::new("/Library/PrivilegedHelperTools/dev.agy-local.daemon"))).unwrap();
        let output = super::super::run("/usr/bin/plutil", ["-lint".as_ref(), path.as_os_str()]).unwrap();
        assert!(output.status.success(), "{}", describe_output(&output));
    }

    #[test]
    fn live_launchctl_getenv_reads_the_same_session_with_or_without_asuser() {
        let own = SystemSessionEnv {
            session: LoginSession::Own,
        };
        let direct = own.get("NO_PROXY").unwrap();
        let as_self = SystemSessionEnv {
            session: LoginSession::User {
                uid: rustix::process::getuid().as_raw(),
                gid: rustix::process::getgid().as_raw(),
            },
        };
        assert_eq!(as_self.get("NO_PROXY").unwrap(), direct);
        assert!(own.get("AGY_LOCAL_TEST_VARIABLE_THAT_IS_NEVER_SET").unwrap().is_empty());
        let unknown = SystemSessionEnv {
            session: LoginSession::Unknown,
        };
        assert!(unknown.get("NO_PROXY").unwrap_err().to_string().contains("SUDO_UID"));
        assert!(unknown.set("NO_PROXY", HOST).is_err());
        assert!(unknown.unset("NO_PROXY").is_err());
    }
}
