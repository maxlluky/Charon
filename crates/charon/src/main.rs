//! Charon command line: the daemon and the terminal user interface.

mod cli;
mod tui;

use anyhow::{Context as _, Result, bail};
use charon_core::{
    Monitor, Options,
    service::{self, Endpoint},
};
use clap::Parser as _;
use nix::unistd::Uid;

use crate::cli::{Cli, Mode};

fn main() -> Result<()> {
    let cli = Cli::parse();
    if !Uid::effective().is_root() {
        bail!("Charon loads eBPF programs into the kernel and needs root: sudo charon");
    }

    // The terminal interface owns the screen, so only the service modes log.
    // stdout carries the protocol in `serve` mode; logs go to stderr.
    if cli.command.is_some() {
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .without_time() // journald adds its own
            .init();
    }

    let mut monitor = Monitor::start(&Options {
        cgroup: cli.cgroup,
        tls: !cli.no_tls,
        rules: cli.rules,
        captures: cli.captures,
        geoip: cli.geoip,
        group: Some(cli.group.clone()),
    })
    .context("Charon could not start")?;

    match cli.command {
        None => tui::run(&mut monitor),
        Some(Mode::Serve) => Ok(service::run(&mut monitor, Endpoint::Stdio)?),
        Some(Mode::Daemon { socket }) => Ok(service::run(
            &mut monitor,
            Endpoint::Socket {
                path: socket,
                group: cli.group,
            },
        )?),
    }
}
