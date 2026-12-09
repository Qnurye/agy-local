pub mod cli;
pub mod daemon;
pub mod domain;
pub mod ipc;
pub mod legacy;
pub mod pki;
pub mod reconcile;
pub mod system;

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
