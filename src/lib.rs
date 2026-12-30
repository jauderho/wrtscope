//! wrtscope records an OpenWrt network and diagnoses it. Design: `docs/OPENWRT.md`.
//!
//! Data flows one way: `transport` -> `fingerprint` -> `store` -> pure analysis (`check`, `diff`, `events`).
//! Only `transport` opens a connection, and it can send only what `registry` lists, and what
//! `action` lists in a session that can write.

pub mod action;
pub mod apply;
pub mod check;
pub mod collect;
pub mod diff;
pub mod events;
pub mod fingerprint;
mod hearing;
pub mod inventory;
pub mod ledger;
pub mod metrics;
pub mod moving;
mod neighbors;
pub mod parallel;
pub mod ping;
pub mod ports;
pub mod propose;
pub mod quiet;
pub mod radio;
pub mod record;
pub mod registry;
pub mod series;
pub mod store;
pub mod terminal;
pub mod thresholds;
pub mod transport;
pub mod types;
pub mod uci;

/// Version and git revision of this binary, stored in every snapshot.
#[must_use]
pub fn collector_id() -> String {
    let rev = option_env!("WRTSCOPE_GIT_REV").unwrap_or("unknown");
    format!("{}+g{rev}", env!("CARGO_PKG_VERSION"))
}
