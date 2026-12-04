//! Charon's logic, independent of any user interface.
//!
//! [`Monitor`] loads the eBPF programs and keeps track of processes, their
//! connections, captured TLS plaintext, the HTTP requests in it and block
//! rules. [`service`] exposes a
//! monitor to front ends over the protocol defined in `charon-proto`.

mod attack;
mod blocker;
mod capture;
mod dns;
mod error;
mod events;
mod geo;
mod http;
mod keylog;
mod leaks;
mod loader;
mod monitor;
mod pcapng;
mod procinfo;
pub mod service;
mod sockdiag;

pub use error::Error;
pub use events::TlsRecord;
pub use geo::Origin;
pub use monitor::{BlockOutcome, Conn, Monitor, Options, Proc};
