use std::path::Path;

use plist::{Dictionary, Value};

use super::{LABEL, Launchd, Layout, SysError, describe_output, run, run_checked};

pub const LAUNCHCTL: &str = "/bin/launchctl";
pub const SOCKET_HTTPS_V4: &str = "HttpsV4";
pub const SOCKET_HTTPS_V6: &str = "HttpsV6";
pub const SOCKET_CONTROL: &str = "Control";
pub const SOCK_PATH_MODE: i64 = 0o666;

fn target() -> String {
    format!("system/{LABEL}")
}

pub fn render_plist(layout: &Layout) -> Vec<u8> {
    let tcp = |node: &str, family: &str| {
        let mut socket = Dictionary::new();
        socket.insert("SockNodeName".into(), node.into());
        socket.insert("SockServiceName".into(), Value::Integer(443.into()));
        socket.insert("SockFamily".into(), family.into());
        Value::Dictionary(socket)
    };
    let mut control = Dictionary::new();
    control.insert(
        "SockPathName".into(),
        layout.socket.to_string_lossy().into_owned().into(),
    );
    control.insert("SockPathMode".into(), Value::Integer(SOCK_PATH_MODE.into()));
    let mut sockets = Dictionary::new();
    sockets.insert(SOCKET_HTTPS_V4.into(), tcp("127.0.0.1", "IPv4"));
    sockets.insert(SOCKET_HTTPS_V6.into(), tcp("::1", "IPv6"));
    sockets.insert(SOCKET_CONTROL.into(), Value::Dictionary(control));

    let mut root = Dictionary::new();
    root.insert("Label".into(), LABEL.into());
    root.insert(
        "ProgramArguments".into(),
        Value::Array(vec![
            layout.helper.to_string_lossy().into_owned().into(),
            "serve".into(),
        ]),
    );
    root.insert("UserName".into(), "nobody".into());
    root.insert("GroupName".into(), "nobody".into());
    root.insert("RunAtLoad".into(), true.into());
    root.insert("KeepAlive".into(), true.into());
    root.insert("ThrottleInterval".into(), Value::Integer(5.into()));
    root.insert("ExitTimeOut".into(), Value::Integer(15.into()));
    root.insert("ProcessType".into(), "Standard".into());
    root.insert(
        "StandardErrorPath".into(),
        layout
            .log_dir
            .join("daemon.log")
            .to_string_lossy()
            .into_owned()
            .into(),
    );
    root.insert("Sockets".into(), Value::Dictionary(sockets));

    let mut out = Vec::new();
    plist::to_writer_xml(&mut out, &Value::Dictionary(root)).expect("plist serializes");
    out.push(b'\n');
    out
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemLaunchd;

impl Launchd for SystemLaunchd {
    fn is_loaded(&self) -> bool {
        run(LAUNCHCTL, ["print", &target()]).is_ok_and(|o| o.status.success())
    }

    fn bootstrap(&self, plist: &Path) -> Result<(), SysError> {
        run_checked(LAUNCHCTL, ["enable", &target()])?;
        run_checked(LAUNCHCTL, ["bootstrap".as_ref(), "system".as_ref(), plist.as_os_str()])?;
        Ok(())
    }

    fn bootout(&self) -> Result<(), SysError> {
        let output = run(LAUNCHCTL, ["bootout", &target()])?;
        if output.status.success() || !self.is_loaded() {
            return Ok(());
        }
        Err(SysError::Command {
            program: "launchctl bootout".into(),
            detail: describe_output(&output),
        })
    }

    fn kickstart(&self) -> Result<(), SysError> {
        run_checked(LAUNCHCTL, ["kickstart", "-k", &target()]).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_matches_design_contract() {
        let layout = Layout::system();
        let bytes = render_plist(&layout);
        let value: Value = plist::from_bytes(&bytes).unwrap();
        let root = value.as_dictionary().unwrap();
        assert_eq!(root["Label"].as_string(), Some(LABEL));
        assert_eq!(
            root["ProgramArguments"].as_array().unwrap(),
            &vec![
                Value::from("/Library/PrivilegedHelperTools/dev.agy-local.daemon"),
                Value::from("serve")
            ]
        );
        assert_eq!(root["UserName"].as_string(), Some("nobody"));
        assert_eq!(root["GroupName"].as_string(), Some("nobody"));
        assert_eq!(root["KeepAlive"].as_boolean(), Some(true));
        assert_eq!(root["ThrottleInterval"].as_signed_integer(), Some(5));
        assert_eq!(root["ExitTimeOut"].as_signed_integer(), Some(15));
        assert_eq!(
            root["StandardErrorPath"].as_string(),
            Some("/Library/Logs/agy-local/daemon.log")
        );
        let sockets = root["Sockets"].as_dictionary().unwrap();
        let v4 = sockets[SOCKET_HTTPS_V4].as_dictionary().unwrap();
        assert_eq!(v4["SockNodeName"].as_string(), Some("127.0.0.1"));
        assert_eq!(v4["SockServiceName"].as_signed_integer(), Some(443));
        let v6 = sockets[SOCKET_HTTPS_V6].as_dictionary().unwrap();
        assert_eq!(v6["SockNodeName"].as_string(), Some("::1"));
        assert_eq!(v6["SockFamily"].as_string(), Some("IPv6"));
        let control = sockets[SOCKET_CONTROL].as_dictionary().unwrap();
        assert_eq!(control["SockPathName"].as_string(), Some("/var/run/agy-local.sock"));
        assert_eq!(control["SockPathMode"].as_signed_integer(), Some(438));
    }

    #[test]
    fn plist_passes_plutil_lint() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dev.agy-local.daemon.plist");
        std::fs::write(&path, render_plist(&Layout::system())).unwrap();
        let output = run("/usr/bin/plutil", ["-lint".as_ref(), path.as_os_str()]).unwrap();
        assert!(output.status.success(), "{}", describe_output(&output));
    }
}
