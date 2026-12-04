//! Command line definition.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

/// Shows live which process sends what to the network, and blocks it on request.
///
/// Without a subcommand, the terminal interface starts.
#[derive(Debug, Parser)]
#[command(version, propagate_version = true)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Mode>,

    /// Do not capture TLS plaintext
    #[arg(long, global = true)]
    pub no_tls: bool,

    /// The cgroup to watch; the root covers the whole system
    #[arg(
        long,
        global = true,
        value_name = "PATH",
        default_value = "/sys/fs/cgroup"
    )]
    pub cgroup: PathBuf,

    /// File listing the blocked programs
    #[arg(
        long,
        global = true,
        value_name = "FILE",
        default_value = "/etc/charon/blocked"
    )]
    pub rules: PathBuf,

    /// Directory for packet captures (pcapng)
    #[arg(
        long,
        global = true,
        value_name = "PATH",
        default_value = "/var/lib/charon/captures"
    )]
    pub captures: PathBuf,

    /// Directory with GeoIP databases (.mmdb) for places and operators
    #[arg(
        long,
        global = true,
        value_name = "PATH",
        default_value = "/var/lib/charon/geoip"
    )]
    pub geoip: PathBuf,

    /// Group allowed to use the socket and the captures
    #[arg(long, global = true, value_name = "NAME", default_value = "wheel")]
    pub group: String,
}

#[derive(Debug, Subcommand)]
pub enum Mode {
    /// Run as a service: data and commands over a Unix socket
    Daemon {
        /// Socket that front ends connect to
        #[arg(long, value_name = "PATH", default_value = charon_proto::SOCKET_PATH)]
        socket: PathBuf,
    },
    /// Like daemon, but for exactly one front end over stdin/stdout
    Serve,
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    use super::*;

    #[test]
    fn definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn global_options_work_after_the_subcommand() {
        let cli = Cli::parse_from(["charon", "daemon", "--group", "charon", "--no-tls"]);
        assert!(cli.no_tls);
        assert!(matches!(cli.command, Some(Mode::Daemon { .. })));
        assert_eq!(cli.group, "charon");
    }
}
