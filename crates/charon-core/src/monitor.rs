//! The monitor: processes, their connections and captured plaintext.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    fs::File,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use aya::{
    Ebpf,
    maps::{HashMap as BpfHashMap, MapData, RingBuf},
};
use charon_common::{AF_INET, CONN_CLOSED, ConnInfo};
use charon_proto::{AlertMsg, CaptureRow, HttpMsg};
use nix::unistd::Group;

use crate::{
    attack::{self, Contact, Detector, Subject},
    blocker::Blocker,
    capture::Captures,
    error::{Error, chain},
    events::{self, Msg, TlsRecord},
    geo::{Geo, Origin},
    http::Inspector,
    leaks::Scanner,
    loader::{self, Tap},
    procinfo, sockdiag,
};

/// Plaintext records kept per process.
const TLS_RECORDS_PER_PROC: usize = 200;
/// Decoded requests kept, across all processes.
const HTTP_HISTORY: usize = 3000;
/// How long closed connections stay visible.
const CLOSED_LINGER: Duration = Duration::from_secs(15);
/// How long an exited process stays visible after its last activity.
const PROC_LINGER: Duration = Duration::from_secs(30);
/// Attempts to find the owner of a socket opened before Charon started.
const RESOLVE_TRIES: u8 = 3;
const REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const BPF_EXIST: u64 = 2;

/// How to start a [`Monitor`].
#[derive(Clone, Debug)]
pub struct Options {
    /// The cgroup to watch; the root cgroup covers the whole system.
    pub cgroup: PathBuf,
    /// Whether to capture TLS plaintext.
    pub tls: bool,
    /// Where packet captures are written.
    pub captures: PathBuf,
    /// Directory with GeoIP databases (`.mmdb`).
    pub geoip: PathBuf,
    /// Group that may read the captures, besides root.
    pub group: Option<String>,
    /// File with the blocked programs, one path per line.
    pub rules: PathBuf,
}

/// One socket and its remote end.
#[derive(Clone, Debug)]
pub struct Conn {
    /// Owning process; 0 if unknown.
    pub pid: u32,
    /// IP protocol number.
    pub proto: u8,
    pub remote: IpAddr,
    /// Where `remote` is and who operates it, if databases are installed.
    pub origin: Origin,
    pub port: u16,
    pub tx: u64,
    pub rx: u64,
    /// Bytes per second over the last refresh interval.
    pub tx_rate: f64,
    pub rx_rate: f64,
    /// Packets and connection attempts denied by a block rule.
    pub dropped: u32,
    pub closed_at: Option<Instant>,
    seen: bool,
    resolve_tries: u8,
}

/// One process and the traffic of all its sockets.
#[derive(Clone, Debug)]
pub struct Proc {
    pub name: String,
    pub exe: Option<String>,
    pub tx: u64,
    pub rx: u64,
    pub tx_rate: f64,
    pub rx_rate: f64,
    pub dropped: u64,
    pub open_conns: usize,
    pub blocked: bool,
    /// Name of the process that started it.
    pub parent: Option<String>,
    /// Its executable was deleted after it started.
    pub exe_deleted: bool,
    /// Its packets are being written to a capture file.
    pub capturing: bool,
    /// Captured plaintext, oldest first.
    pub tls: VecDeque<TlsRecord>,
    last_active: Instant,
}

impl Proc {
    fn new(pid: u32, fallback_name: &str) -> Self {
        let mut proc = Self {
            name: String::new(),
            exe: None,
            tx: 0,
            rx: 0,
            tx_rate: 0.0,
            rx_rate: 0.0,
            dropped: 0,
            open_conns: 0,
            blocked: false,
            parent: None,
            exe_deleted: false,
            capturing: false,
            tls: VecDeque::new(),
            last_active: Instant::now(),
        };
        proc.refresh(pid, fallback_name);
        proc
    }

    /// Re-reads name and executable, e.g. after `exec`.
    fn refresh(&mut self, pid: u32, fallback_name: &str) {
        if pid == 0 {
            self.name = "(unknown)".to_owned();
            return;
        }
        self.exe = procinfo::exe(pid).or(self.exe.take());
        self.exe_deleted = procinfo::exe_deleted(pid);
        self.parent = procinfo::parent(pid)
            .and_then(procinfo::comm)
            .or(self.parent.take());
        let from_exe = self
            .exe
            .as_deref()
            .and_then(|exe| exe.rsplit('/').next())
            .map(str::to_owned);
        if let Some(name) = from_exe.or_else(|| procinfo::comm(pid)) {
            self.name = name;
        } else if self.name.is_empty() {
            self.name = fallback_name.to_owned();
        }
    }
}

/// Result of [`Monitor::toggle_block`].
#[derive(Debug)]
pub enum BlockOutcome {
    Blocked,
    Unblocked,
    /// The rule is in effect but could not be written to the rules file.
    NotSaved(io::Error),
}

impl BlockOutcome {
    /// A sentence for the user about what happened to the program at `exe`.
    pub fn describe(&self, exe: &str) -> String {
        match self {
            Self::Blocked => format!("Blocked: {exe}"),
            Self::Unblocked => format!("Unblocked: {exe}"),
            Self::NotSaved(err) => {
                format!("Rule active but not saved ({err}): {exe}")
            }
        }
    }
}

fn ended(row: &CaptureRow) -> String {
    match row.keys {
        0 => format!("Capture ended: {} ({} packets)", row.path, row.packets),
        keys => format!(
            "Capture ended: {} ({} packets, {keys} TLS keys)",
            row.path, row.packets
        ),
    }
}

/// Watches the system's network traffic per process. Monitoring and blocking
/// last as long as this value lives.
pub struct Monitor {
    procs: BTreeMap<u32, Proc>,
    conns: HashMap<u64, Conn>,
    dns: HashMap<IpAddr, String>,
    geo: Geo,
    blocker: Arc<Blocker>,
    show_local: bool,
    warnings: Vec<String>,
    tls_libs: Vec<PathBuf>,
    tls_inbox: Vec<TlsRecord>,
    inspector: Inspector,
    /// Decoded requests, oldest first, ascending by id.
    http: VecDeque<HttpMsg>,
    http_inbox: Vec<HttpMsg>,
    detector: Detector,
    /// `None` if the kernel rejected the capture programs.
    captures: Option<Captures>,
    /// Present while the capture programs are attached.
    tap: Option<Tap>,
    cgroup: File,
    /// Things that happened by themselves and the user should know.
    notices: Vec<String>,
    conn_map: BpfHashMap<MapData, u64, ConnInfo>,
    events: Receiver<Msg>,
    last_refresh: Instant,
    ticks: u64,
    stop: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
    // Dropped last: detaches all eBPF programs.
    ebpf: Ebpf,
}

impl Monitor {
    /// Loads the eBPF programs into the kernel and starts watching. Needs
    /// root privileges.
    pub fn start(options: &Options) -> Result<Self, Error> {
        let loader::Loaded {
            mut ebpf,
            mut warnings,
            tls_libs,
            cgroup,
            capture,
        } = loader::load(&options.cgroup, options.tls)?;

        let conn_map = loader::take_map(&mut ebpf, "CONNS")?;
        let blocked = loader::take_map(&mut ebpf, "BLOCKED")?;
        let ring: RingBuf<MapData> = loader::take_map(&mut ebpf, "EVENTS")?;
        let packets: RingBuf<MapData> = loader::take_map(&mut ebpf, "PACKETS")?;
        let captured = loader::take_map(&mut ebpf, "CAPTURE")?;
        let group = options
            .group
            .as_deref()
            .and_then(|name| Group::from_name(name).ok().flatten())
            .map(|group| group.gid.as_raw());
        let captures = capture.then(|| Captures::new(captured, options.captures.clone(), group));

        let blocker =
            Blocker::new(blocked, options.rules.clone()).map_err(|source| Error::Rules {
                path: options.rules.clone(),
                source,
            })?;
        let blocker = Arc::new(blocker);

        let geo = Geo::open(&options.geoip);
        if !geo.available() {
            warnings.push(format!(
                "No places or operators: no GeoIP database in {} (set up with: sudo ./install.sh geoip)",
                options.geoip.display()
            ));
        }

        let (tx, events) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let reader = thread::spawn({
            let (blocker, stop) = (Arc::clone(&blocker), Arc::clone(&stop));
            move || events::run(ring, packets, blocker, tx, stop)
        });

        Ok(Self {
            procs: BTreeMap::new(),
            conns: HashMap::new(),
            dns: HashMap::new(),
            geo,
            blocker,
            show_local: false,
            warnings,
            tls_libs,
            tls_inbox: Vec::new(),
            inspector: Inspector::new(Scanner::from_system()),
            http: VecDeque::new(),
            http_inbox: Vec::new(),
            detector: Detector::default(),
            captures,
            tap: None,
            cgroup,
            notices: Vec::new(),
            conn_map,
            events,
            last_refresh: Instant::now(),
            ticks: 0,
            stop,
            reader: Some(reader),
            ebpf,
        })
    }

    /// Processes by process id. Id 0 collects sockets with unknown owner.
    pub fn procs(&self) -> &BTreeMap<u32, Proc> {
        &self.procs
    }

    pub fn conns(&self) -> impl Iterator<Item = &Conn> {
        self.conns.values()
    }

    /// The host name `addr` was resolved from, if a DNS response was seen.
    pub fn host(&self, addr: &IpAddr) -> Option<&str> {
        self.dns.get(addr).map(String::as_str)
    }

    /// Blocked program paths.
    pub fn rules(&self) -> Vec<String> {
        self.blocker.rules()
    }

    /// Optional features that could not be enabled at start.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// TLS libraries whose plaintext is captured.
    pub fn tls_libs(&self) -> &[PathBuf] {
        &self.tls_libs
    }

    pub fn show_local(&self) -> bool {
        self.show_local
    }

    /// Whether loopback traffic is tracked.
    pub fn set_show_local(&mut self, on: bool) {
        self.show_local = on;
    }

    /// Plaintext records that arrived since the last call. They also stay in
    /// their process's [`Proc::tls`].
    pub fn take_new_tls(&mut self) -> Vec<TlsRecord> {
        std::mem::take(&mut self.tls_inbox)
    }

    /// Decoded HTTP requests of all processes, oldest first.
    pub fn http(&self) -> &VecDeque<HttpMsg> {
        &self.http
    }

    /// Requests that are new or changed since the last call.
    pub fn take_new_http(&mut self) -> Vec<HttpMsg> {
        std::mem::take(&mut self.http_inbox)
    }

    /// Messages about things that happened by themselves since the last
    /// call, such as a capture ending with its process.
    pub fn take_notices(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notices)
    }

    /// Packet captures, running ones first.
    pub fn captures(&self) -> Vec<CaptureRow> {
        self.captures
            .as_ref()
            .map(Captures::rows)
            .unwrap_or_default()
    }

    /// Starts a packet capture of `pid` and its children, or ends the one
    /// that covers it. `name` names the file instead of the process name;
    /// `key_log` is the program's TLS key log. Returns what happened, for
    /// display.
    pub fn toggle_capture(
        &mut self,
        pid: u32,
        name: Option<&str>,
        key_log: Option<&Path>,
    ) -> String {
        let Some(captures) = &mut self.captures else {
            return "Capture not available, see startup warnings".to_owned();
        };
        if let Some(row) = captures.stop(pid) {
            self.sync_tap();
            self.mark_capturing();
            return ended(&row);
        }
        // Without the tap there are no packets; attach before starting.
        if self.tap.is_none() {
            match loader::attach_capture(&mut self.ebpf, &self.cgroup) {
                Ok(tap) => self.tap = Some(tap),
                Err(err) => return format!("Cannot capture: {}", chain(&err)),
            }
        }
        let name = name
            .or_else(|| self.procs.get(&pid).map(|p| p.name.as_str()))
            .unwrap_or("process");
        let outcome = match captures.start(pid, name, key_log.map(Path::to_path_buf)) {
            Ok(path) => format!("Capturing: {}", path.display()),
            Err(err) => format!("Cannot capture: {err}"),
        };
        self.sync_tap();
        self.mark_capturing();
        outcome
    }

    /// Deletes the finished capture at `path`. Returns what happened, for display.
    pub fn delete_capture(&mut self, path: &str) -> String {
        let Some(captures) = &mut self.captures else {
            return "Capture not available".to_owned();
        };
        match captures.delete(path) {
            Ok(true) => format!("Deleted: {path}"),
            Ok(false) => format!("Already gone: {path}"),
            Err(err) => format!("Not deleted ({err}): {path}"),
        }
    }

    /// Deletes the finished captures at `paths`. Returns what happened, for display.
    pub fn delete_captures(&mut self, paths: &[String]) -> String {
        let Some(captures) = &mut self.captures else {
            return "Capture not available".to_owned();
        };
        let (deleted, failed) = captures.delete_all(paths);
        let count = match deleted {
            1 => "1 capture".to_owned(),
            n => format!("{n} captures"),
        };
        if failed.is_empty() {
            format!("Deleted {count}")
        } else {
            format!("Deleted {count}; not deleted: {}", failed.join(", "))
        }
    }

    fn mark_capturing(&mut self) {
        let Some(captures) = &self.captures else {
            return;
        };
        for (&pid, proc) in &mut self.procs {
            proc.capturing = captures.covers(pid);
        }
    }

    /// Detaches the capture programs when no capture is left.
    fn sync_tap(&mut self) {
        let idle = self.captures.as_ref().is_none_or(|c| !c.any_running());
        if idle && let Some(tap) = self.tap.take() {
            loader::detach_capture(&mut self.ebpf, tap);
        }
    }

    /// Blocks the program at `exe`, or unblocks it if it is blocked.
    pub fn toggle_block(&mut self, exe: &str) -> BlockOutcome {
        let (blocked, saved) = self.blocker.toggle(exe);
        self.mark_blocked();
        match (saved, blocked) {
            (Err(err), _) => BlockOutcome::NotSaved(err),
            (Ok(()), true) => BlockOutcome::Blocked,
            (Ok(()), false) => BlockOutcome::Unblocked,
        }
    }

    /// Takes in what the kernel reported since the last call. Returns whether
    /// the counters were refreshed, which happens once per second.
    pub fn update(&mut self) -> bool {
        while let Ok(msg) = self.events.try_recv() {
            match msg {
                Msg::Packet(packet) => {
                    if let Some(captures) = &mut self.captures {
                        captures.write(&packet);
                    }
                }
                Msg::Proc(pid) => {
                    if let Some(captures) = &mut self.captures {
                        captures.adopt(pid);
                    }
                    if let Some(proc) = self.procs.get_mut(&pid) {
                        proc.refresh(pid, "");
                    }
                }
                Msg::Tls(record) => {
                    let pid = record.tgid;
                    let proc = self
                        .procs
                        .entry(pid)
                        .or_insert_with(|| Proc::new(pid, &record.comm));
                    proc.last_active = Instant::now();
                    if proc.tls.len() == TLS_RECORDS_PER_PROC {
                        proc.tls.pop_front();
                    }
                    proc.tls.push_back(record.clone());
                    for msg in self.inspector.feed(&record) {
                        self.remember(msg);
                    }
                    self.tls_inbox.push(record);
                }
                Msg::Dns(names) => self.dns.extend(names),
            }
        }
        // Without a reader the inbox must not grow without bound.
        let excess = self
            .tls_inbox
            .len()
            .saturating_sub(4 * TLS_RECORDS_PER_PROC);
        self.tls_inbox.drain(..excess);
        let excess = self.http_inbox.len().saturating_sub(HTTP_HISTORY);
        self.http_inbox.drain(..excess);

        let due = self.last_refresh.elapsed() >= REFRESH_INTERVAL;
        if due {
            self.refresh();
        }
        due
    }

    /// ATT&CK alerts raised so far, oldest first.
    pub fn alerts(&self) -> &VecDeque<AlertMsg> {
        self.detector.alerts()
    }

    /// ATT&CK alerts raised since the last call.
    pub fn take_new_alerts(&mut self) -> Vec<AlertMsg> {
        self.detector.take_new()
    }

    /// Stores a new request, or the newer state of a known one.
    fn remember(&mut self, msg: HttpMsg) {
        if let Some(proc) = self.procs.get(&msg.pid) {
            self.detector.request(&subject(msg.pid, proc), &msg);
        }
        match self.http.binary_search_by_key(&msg.id, |known| known.id) {
            Ok(index) => self.http[index] = msg.clone(),
            Err(_) => {
                if self.http.len() == HTTP_HISTORY {
                    self.http.pop_front();
                }
                self.http.push_back(msg.clone());
            }
        }
        self.http_inbox.push(msg);
    }

    /// Reads the per-socket counters from the kernel.
    fn refresh(&mut self) {
        let now = Instant::now();
        let dt = now
            .duration_since(self.last_refresh)
            .as_secs_f64()
            .max(0.001);
        self.last_refresh = now;
        self.ticks += 1;

        for proc in self.procs.values_mut() {
            proc.tx_rate = 0.0;
            proc.rx_rate = 0.0;
            proc.open_conns = 0;
        }
        for conn in self.conns.values_mut() {
            conn.seen = false;
        }

        let mut opened = Vec::new();
        let entries: Vec<(u64, ConnInfo)> = self.conn_map.iter().flatten().collect();
        for (cookie, info) in entries {
            let closed = info.flags & CONN_CLOSED != 0;
            if closed {
                let _ = self.conn_map.remove(&cookie);
            }
            let remote = remote_addr(&info);
            if !self.show_local && (remote.is_loopback() || remote.is_unspecified()) {
                continue;
            }

            let first_sight = !self.conns.contains_key(&cookie);
            if first_sight {
                opened.push(cookie);
            }
            let conn = self.conns.entry(cookie).or_insert(Conn {
                pid: info.tgid,
                proto: info.proto,
                remote,
                origin: Origin::default(),
                port: info.port,
                tx: 0,
                rx: 0,
                tx_rate: 0.0,
                rx_rate: 0.0,
                dropped: 0,
                closed_at: None,
                seen: true,
                resolve_tries: 0,
            });
            let tx = info.tx_bytes.saturating_sub(conn.tx);
            let rx = info.rx_bytes.saturating_sub(conn.rx);
            let dropped = info.dropped.saturating_sub(conn.dropped);
            conn.seen = true;
            conn.pid = info.tgid;
            conn.proto = info.proto;
            if first_sight || conn.remote != remote {
                conn.origin = self.geo.lookup(remote);
            }
            conn.remote = remote;
            conn.port = info.port;
            conn.tx = info.tx_bytes;
            conn.rx = info.rx_bytes;
            conn.dropped = info.dropped;
            // A socket seen for the first time may carry bytes from before.
            (conn.tx_rate, conn.rx_rate) = if first_sight {
                (0.0, 0.0)
            } else {
                (tx as f64 / dt, rx as f64 / dt)
            };
            if closed {
                conn.closed_at.get_or_insert(now);
            }

            let proc = self
                .procs
                .entry(info.tgid)
                .or_insert_with(|| Proc::new(info.tgid, &events::cstr(&info.comm)));
            proc.tx += tx;
            proc.rx += rx;
            proc.dropped += u64::from(dropped);
            proc.tx_rate += conn.tx_rate;
            proc.rx_rate += conn.rx_rate;
            if conn.closed_at.is_none() {
                proc.open_conns += 1;
            }
            if tx + rx > 0 || dropped > 0 || first_sight {
                proc.last_active = now;
            }
        }

        self.inspect(&opened);

        // Entries that vanished from the kernel map were evicted or removed.
        self.conns.retain(|_, conn| {
            if !conn.seen {
                conn.closed_at.get_or_insert(now);
                conn.tx_rate = 0.0;
                conn.rx_rate = 0.0;
            }
            conn.closed_at
                .is_none_or(|at| now.duration_since(at) < CLOSED_LINGER)
        });

        if let Some(captures) = &mut self.captures {
            for row in captures.sweep() {
                self.notices.push(ended(&row));
            }
        }
        self.mark_capturing();
        self.sync_tap();

        self.mark_blocked();
        self.procs.retain(|&pid, proc| {
            now.duration_since(proc.last_active) < PROC_LINGER || (pid != 0 && procinfo::alive(pid))
        });

        if self.ticks.is_multiple_of(2) {
            self.resolve_unknown();
        }
        if self.ticks.is_multiple_of(10) {
            self.blocker.sweep();
        }
    }

    /// Hands new connections, and connections that sent a lot, to the
    /// ATT&CK detector.
    fn inspect(&mut self, opened: &[u64]) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64());
        let contact = |conn: &Conn| Contact {
            remote: conn.remote,
            port: conn.port,
            host: self.dns.get(&conn.remote).map(String::as_str),
        };
        for cookie in opened {
            let Some(conn) = self.conns.get(cookie) else {
                continue;
            };
            let local = conn.remote.is_loopback() || conn.remote.is_unspecified();
            if let (false, Some(proc)) = (local, self.procs.get(&conn.pid)) {
                self.detector
                    .connection(now, &subject(conn.pid, proc), &contact(conn));
            }
        }
        for conn in self.conns.values() {
            if attack::is_large_upload(conn.tx, conn.rx)
                && let Some(proc) = self.procs.get(&conn.pid)
            {
                self.detector
                    .upload(&subject(conn.pid, proc), &contact(conn), conn.tx, conn.rx);
            }
        }
    }

    fn mark_blocked(&mut self) {
        for proc in self.procs.values_mut() {
            proc.blocked = proc
                .exe
                .as_deref()
                .is_some_and(|exe| self.blocker.has_rule(exe));
        }
    }

    /// Finds the owners of sockets that were not opened under Charon's eyes.
    fn resolve_unknown(&mut self) {
        let unknown: Vec<u64> = self
            .conns
            .iter()
            .filter(|(_, c)| c.pid == 0 && c.closed_at.is_none() && c.resolve_tries < RESOLVE_TRIES)
            .map(|(&cookie, _)| cookie)
            .collect();
        if unknown.is_empty() {
            return;
        }
        let inodes = sockdiag::cookie_inodes().unwrap_or_default();
        let owners = procinfo::socket_owners();
        for cookie in unknown {
            if let Some(conn) = self.conns.get_mut(&cookie) {
                conn.resolve_tries += 1;
            }
            let Some(&pid) = inodes.get(&cookie).and_then(|inode| owners.get(inode)) else {
                continue;
            };
            let Ok(mut info) = self.conn_map.get(&cookie, 0) else {
                continue;
            };
            info.tgid = pid;
            // Overwriting can lose the bytes of packets counted in between.
            let _ = self.conn_map.insert(&cookie, &info, BPF_EXIST);
            self.blocker.evaluate(pid);
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

fn subject(pid: u32, proc: &Proc) -> Subject<'_> {
    Subject {
        pid,
        name: &proc.name,
        exe: proc.exe.as_deref(),
        exe_deleted: proc.exe_deleted,
        parent: proc.parent.as_deref(),
    }
}

fn remote_addr(info: &ConnInfo) -> IpAddr {
    if info.family == AF_INET {
        IpAddr::V4(Ipv4Addr::from(info.addr[0].to_ne_bytes()))
    } else {
        let mut bytes = [0u8; 16];
        for (chunk, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(info.addr) {
            chunk.copy_from_slice(&word.to_ne_bytes());
        }
        // Dual-stack sockets reach IPv4 hosts as ::ffff:a.b.c.d.
        IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_addr_decodes_network_order() {
        let mut info = ConnInfo::zeroed();
        info.family = AF_INET;
        info.addr[0] = u32::from_ne_bytes([93, 184, 216, 34]);
        assert_eq!(
            remote_addr(&info),
            "93.184.216.34".parse::<IpAddr>().unwrap()
        );

        info.family = charon_common::AF_INET6;
        info.addr = [0, 0, u32::from_ne_bytes([0, 0, 0xff, 0xff]), info.addr[0]];
        assert_eq!(
            remote_addr(&info),
            "93.184.216.34".parse::<IpAddr>().unwrap()
        );

        info.addr = [
            u32::from_ne_bytes([0x20, 0x01, 0x0d, 0xb8]),
            0,
            0,
            u32::from_ne_bytes([0, 0, 0, 1]),
        ];
        assert_eq!(remote_addr(&info), "2001:db8::1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn block_outcome_names_the_program() {
        assert_eq!(
            BlockOutcome::Blocked.describe("/usr/bin/curl"),
            "Blocked: /usr/bin/curl"
        );
        let not_saved = BlockOutcome::NotSaved(io::Error::other("full"));
        assert!(not_saved.describe("/x").contains("not saved (full)"));
    }
}
