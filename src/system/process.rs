use std::io;
use std::net::{SocketAddr, TcpListener};

use serde::Serialize;

use super::{PortPreflight, ProcessInspector, SysError, run};

pub const LSOF: &str = "/usr/sbin/lsof";
pub const PS: &str = "/bin/ps";

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub command: String,
}

pub fn parse_lsof(text: &str) -> Vec<String> {
    let mut holders: Vec<String> = text
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let command = fields.first()?;
            let pid = fields.get(1)?;
            let name = fields.iter().rev().find(|f| f.contains(':')).copied().unwrap_or("?");
            Some(format!("{command} (pid {pid}) on {name}"))
        })
        .collect();
    holders.dedup();
    holders
}

pub fn parse_ps(text: &str) -> Vec<ProcessInfo> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim_start();
            let (pid, command) = line.split_once(char::is_whitespace)?;
            Some(ProcessInfo {
                pid: pid.parse().ok()?,
                command: command.trim().to_owned(),
            })
        })
        .collect()
}

#[derive(Clone, Debug)]
pub struct SystemPorts {
    addresses: Vec<SocketAddr>,
}

impl SystemPorts {
    pub fn loopback_https() -> Self {
        Self::new(vec![
            "127.0.0.1:443".parse().expect("literal"),
            "[::1]:443".parse().expect("literal"),
        ])
    }

    pub fn new(addresses: Vec<SocketAddr>) -> Self {
        Self { addresses }
    }
}

impl PortPreflight for SystemPorts {
    fn check(&self) -> Result<(), SysError> {
        for address in &self.addresses {
            match TcpListener::bind(address) {
                Ok(listener) => drop(listener),
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                    return Err(SysError::PortInUse {
                        address: address.to_string(),
                        holders: SystemProcesses.listeners(address.port()),
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::AddrNotAvailable => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemProcesses;

impl ProcessInspector for SystemProcesses {
    fn listeners(&self, port: u16) -> Vec<String> {
        run(LSOF, ["-nP", &format!("-iTCP:{port}"), "-sTCP:LISTEN"])
            .map(|o| parse_lsof(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default()
    }

    fn find(&self, needle: &str) -> Vec<ProcessInfo> {
        run(PS, ["-axww", "-o", "pid=,command="])
            .map(|o| parse_ps(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default()
            .into_iter()
            .filter(|p| p.command.contains(needle))
            .collect()
    }

    fn environment(&self, pid: u32) -> Option<String> {
        let output = run(PS, ["-wwE", "-p", &pid.to_string(), "-o", "command="]).ok()?;
        output
            .status
            .success()
            .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsof_output_names_holders() {
        let text = "COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\nnginx    4242 root    6u  IPv4 0x1      0t0  TCP 127.0.0.1:443 (LISTEN)\n";
        assert_eq!(parse_lsof(text), vec!["nginx (pid 4242) on 127.0.0.1:443"]);
        assert!(parse_lsof("").is_empty());
    }

    #[test]
    fn ps_output_parses() {
        let processes = parse_ps("  812 /Library/PrivilegedHelperTools/dev.agy-local.daemon serve\n 9 /usr/sbin/syslogd\n");
        assert_eq!(processes[0].pid, 812);
        assert!(processes[0].command.ends_with("serve"));
        assert_eq!(processes.len(), 2);
    }

    #[test]
    fn preflight_reports_occupied_port() {
        let busy = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = busy.local_addr().unwrap();
        let ports = SystemPorts::new(vec![address]);
        match ports.check() {
            Err(SysError::PortInUse { address: reported, .. }) => assert_eq!(reported, address.to_string()),
            other => panic!("expected PortInUse, got {other:?}"),
        }
        drop(busy);
        assert!(ports.check().is_ok());
    }

    #[test]
    fn real_process_listing_finds_this_test() {
        let me = std::process::id();
        let found = SystemProcesses.find("");
        assert!(found.iter().any(|p| p.pid == me));
        assert!(SystemProcesses.environment(me).is_some());
    }
}
