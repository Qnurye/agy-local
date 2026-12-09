pub mod domain;
pub mod ipc;
pub mod legacy;
pub mod pki;

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
