use std::{io, path::PathBuf};

use aya::{maps::MapError, programs::ProgramError};

/// Why Charon could not start or serve.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("this binary was built without eBPF programs (AYA_BUILD_SKIP)")]
    NoObject,
    #[error("the eBPF object could not be loaded")]
    Load(#[from] Box<aya::EbpfError>),
    #[error("cannot read the cgroup {}", path.display())]
    Cgroup { path: PathBuf, source: io::Error },
    #[error("the eBPF program {name} is missing from the object")]
    MissingProgram { name: &'static str },
    #[error("the kernel rejected the eBPF program {name}, or it could not be attached")]
    Program {
        name: &'static str,
        source: Box<ProgramError>,
    },
    #[error("{symbol} in {} is not reachable", lib.display())]
    Uprobe {
        symbol: &'static str,
        lib: PathBuf,
        source: Box<ProgramError>,
    },
    #[error("no TLS library found")]
    NoTlsLibrary,
    #[error("the eBPF map {name} is missing from the object")]
    MissingMap { name: &'static str },
    #[error("the eBPF map {name} has an unexpected type")]
    Map {
        name: &'static str,
        source: Box<MapError>,
    },
    #[error("cannot read the rules file {}", path.display())]
    Rules { path: PathBuf, source: io::Error },
    #[error("cannot create the socket {}", path.display())]
    Socket { path: PathBuf, source: io::Error },
    #[error("the group {0} does not exist")]
    UnknownGroup(String),
}

/// An error and its causes on one line.
pub(crate) fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}
