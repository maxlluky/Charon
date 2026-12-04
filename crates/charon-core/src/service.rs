//! Serves a [`Monitor`] to front ends: reports the state as JSON lines and
//! takes commands, either as a daemon on a Unix socket or for a single front
//! end on stdin/stdout. The messages are defined in `charon-proto`.

use std::{
    fs,
    io::{self, BufRead as _, BufReader, Read, Write},
    os::unix::{
        fs::{PermissionsExt as _, chown},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::mpsc::{self, Sender, TryRecvError},
    thread,
    time::Duration,
};

use charon_proto::{Command, ConnRow, Event, ProcRow, Snapshot, TlsMsg};
use nix::unistd::Group;
use tracing::{debug, info};

use crate::{error::Error, events::TlsRecord, monitor::Monitor};

/// Where front ends connect.
pub enum Endpoint {
    /// One front end on stdin/stdout; the service ends when it goes away.
    Stdio,
    /// Any number of front ends on a socket that root and the members of
    /// `group` may use. Whoever can connect sees decrypted traffic of all
    /// users and can block programs.
    Socket { path: PathBuf, group: String },
}

enum Input {
    Command(Command),
    Client(UnixStream),
    /// The stdio front end closed its side.
    Eof,
}

/// A stalled front end is dropped after this long.
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const TICK: Duration = Duration::from_millis(50);

/// Runs the service. Returns when the stdio front end goes away; on a socket
/// it runs until the process is stopped.
pub fn run(monitor: &mut Monitor, endpoint: Endpoint) -> Result<(), Error> {
    let (tx, rx) = mpsc::channel();
    let mut clients: Vec<Box<dyn Write>> = Vec::new();

    let stdio = matches!(endpoint, Endpoint::Stdio);
    match endpoint {
        Endpoint::Stdio => {
            clients.push(Box::new(io::stdout()));
            let tx = tx.clone();
            thread::spawn(move || {
                read_commands(io::stdin(), &tx);
                let _ = tx.send(Input::Eof);
            });
        }
        Endpoint::Socket { path, group } => {
            let listener = bind(&path, &group)?;
            info!("Service ready on {}", path.display());
            let tx = tx.clone();
            thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    if tx.send(Input::Client(stream)).is_err() {
                        return;
                    }
                }
            });
        }
    }

    // Result of the last command, reported with the next snapshot.
    let mut status = None;
    let mut dirty = true;
    loop {
        dirty |= monitor.update();

        let mut joined = Vec::new();
        loop {
            match rx.try_recv() {
                Ok(Input::Command(Command::ToggleBlock { exe })) => {
                    let outcome = monitor.toggle_block(&exe).describe(&exe);
                    info!("{outcome}");
                    status = Some(outcome);
                }
                Ok(Input::Command(Command::ToggleCapture { pid, name, key_log })) => {
                    let key_log = key_log.as_deref().map(std::path::Path::new);
                    let outcome = monitor.toggle_capture(pid, name.as_deref(), key_log);
                    info!("{outcome}");
                    status = Some(outcome);
                }
                Ok(Input::Command(Command::ShowLocal { on })) => monitor.set_show_local(on),
                Ok(Input::Command(Command::DeleteCaptures { paths })) => {
                    let outcome = monitor.delete_captures(&paths);
                    info!("{outcome}");
                    status = Some(outcome);
                }
                Ok(Input::Command(Command::DeleteCapture { path })) => {
                    let outcome = monitor.delete_capture(&path);
                    info!("{outcome}");
                    status = Some(outcome);
                }
                Ok(Input::Client(stream)) => joined.push(stream),
                Ok(Input::Eof) | Err(TryRecvError::Disconnected) => return Ok(()),
                Err(TryRecvError::Empty) => break,
            }
            dirty = true;
        }

        for notice in monitor.take_notices() {
            info!("{notice}");
            status = Some(notice);
            dirty = true;
        }

        // What every connected front end gets: new plaintext, then the state.
        let mut batch = Vec::new();
        for record in monitor.take_new_tls() {
            write_event(&mut batch, &Event::Tls(tls_msg(&record)));
        }
        for msg in monitor.take_new_http() {
            write_event(&mut batch, &Event::Http(msg));
        }
        for alert in monitor.take_new_alerts() {
            info!(
                "ATT&CK {} {}: {} ({})",
                alert.technique, alert.name, alert.process, alert.evidence
            );
            write_event(&mut batch, &Event::Alert(alert));
        }
        if std::mem::take(&mut dirty) {
            write_event(
                &mut batch,
                &Event::Snapshot(snapshot(monitor, status.take())),
            );
        }
        if !batch.is_empty() {
            let before = clients.len();
            clients.retain_mut(|client| {
                client
                    .write_all(&batch)
                    .and_then(|()| client.flush())
                    .is_ok()
            });
            if clients.len() < before {
                debug!("{} front end(s) disconnected", before - clients.len());
            }
        }

        // A new front end first gets the plaintext collected so far.
        for stream in joined {
            let Ok(reader) = stream.try_clone() else {
                continue;
            };
            let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
            let mut backlog = Vec::new();
            for record in monitor.procs().values().flat_map(|proc| &proc.tls) {
                write_event(&mut backlog, &Event::Tls(tls_msg(record)));
            }
            for msg in monitor.http() {
                write_event(&mut backlog, &Event::Http(msg.clone()));
            }
            for alert in monitor.alerts() {
                write_event(&mut backlog, &Event::Alert(alert.clone()));
            }
            write_event(&mut backlog, &Event::Snapshot(snapshot(monitor, None)));
            let mut client: Box<dyn Write> = Box::new(stream);
            if client.write_all(&backlog).is_ok() {
                debug!("Front end connected");
                let tx = tx.clone();
                thread::spawn(move || read_commands(reader, &tx));
                clients.push(client);
            }
        }

        if stdio && clients.is_empty() {
            return Ok(());
        }
        thread::sleep(TICK);
    }
}

fn read_commands(input: impl Read, tx: &Sender<Input>) {
    for line in BufReader::new(input).lines() {
        let Ok(line) = line else { break };
        if let Ok(command) = serde_json::from_str(&line)
            && tx.send(Input::Command(command)).is_err()
        {
            break;
        }
    }
}

fn write_event(out: &mut Vec<u8>, event: &Event) {
    // Serializing these types into memory cannot fail.
    if serde_json::to_writer(&mut *out, event).is_ok() {
        out.push(b'\n');
    }
}

fn bind(path: &Path, group: &str) -> Result<UnixListener, Error> {
    let group = Group::from_name(group)
        .ok()
        .flatten()
        .ok_or_else(|| Error::UnknownGroup(group.to_owned()))?;
    let create = || -> io::Result<UnixListener> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let _ = fs::remove_file(path); // left over from a previous run
        let listener = UnixListener::bind(path)?;
        chown(path, Some(0), Some(group.gid.as_raw()))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
        Ok(listener)
    };
    create().map_err(|source| Error::Socket {
        path: path.to_owned(),
        source,
    })
}

fn tls_msg(record: &TlsRecord) -> TlsMsg {
    TlsMsg {
        pid: record.tgid,
        comm: record.comm.clone(),
        outgoing: record.outgoing,
        total: record.total,
        time: record.time,
        data: record.data.clone(),
    }
}

fn snapshot(monitor: &Monitor, status: Option<String>) -> Snapshot {
    Snapshot {
        procs: monitor
            .procs()
            .iter()
            .map(|(&pid, p)| ProcRow {
                pid,
                name: p.name.clone(),
                exe: p.exe.clone(),
                tx: p.tx,
                rx: p.rx,
                tx_rate: p.tx_rate,
                rx_rate: p.rx_rate,
                dropped: p.dropped,
                open_conns: p.open_conns,
                blocked: p.blocked,
                capturing: p.capturing,
            })
            .collect(),
        conns: monitor
            .conns()
            .map(|c| ConnRow {
                pid: c.pid,
                proto: c.proto,
                addr: c.remote.to_string(),
                port: c.port,
                host: monitor.host(&c.remote).map(str::to_owned),
                country: c.origin.country.clone(),
                place: c.origin.place.clone(),
                operator: c.origin.operator.clone(),
                tx: c.tx,
                rx: c.rx,
                tx_rate: c.tx_rate,
                rx_rate: c.rx_rate,
                dropped: c.dropped,
                closed: c.closed_at.is_some(),
            })
            .collect(),
        rules: monitor.rules(),
        warnings: monitor.warnings().to_vec(),
        tls_libs: monitor.tls_libs().len(),
        show_local: monitor.show_local(),
        captures: monitor.captures(),
        status,
    }
}
