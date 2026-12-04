//! Packet captures of single processes, written as pcapng files for
//! Wireshark and similar tools.
//!
//! The kernel copies the packets of the processes in the `CAPTURE` map; this
//! module maintains that map and sorts the packets into one file per capture.
//! A capture follows the processes its process starts. Given the program's
//! TLS key log, the capture ends with its secrets placed in front of the
//! packets, so Wireshark shows the traffic decrypted.

use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, BufWriter, Read as _, Write as _},
    os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _, chown},
    path::{Path, PathBuf},
    time::Duration,
};

use aya::maps::{HashMap as BpfHashMap, MapData};
use charon_proto::CaptureRow;
use chrono::Local;
use nix::time::{ClockId, clock_gettime};
use tracing::warn;

use crate::{keylog::KeyLog, pcapng, procinfo};

/// A capture ends by itself at this size.
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Largest packet the kernel side copies.
const SNAPLEN: u32 = 65536;
/// Finished captures listed, newest first; older files stay on disk.
const FINISHED_SHOWN: usize = 50;
/// How far up the process tree a new process is traced to a captured one.
const MAX_ANCESTORS: usize = 32;

/// A packet copied by the kernel, starting at its IP header.
pub struct Packet {
    pub tgid: u32,
    /// Original length; `data` may be shorter.
    pub len: u32,
    /// Monotonic clock, in nanoseconds.
    pub time_ns: u64,
    pub data: Vec<u8>,
}

struct Capture {
    /// The process the capture was started for.
    root: u32,
    name: String,
    /// `root` and its descendants, as far as they are alive.
    pids: BTreeSet<u32>,
    path: PathBuf,
    writer: BufWriter<File>,
    keys: Option<KeyLog>,
    packets: u64,
    bytes: u64,
}

impl Capture {
    fn row(&self, active: bool) -> CaptureRow {
        CaptureRow {
            pid: self.root,
            name: self.name.clone(),
            path: self.path.to_string_lossy().into_owned(),
            packets: self.packets,
            bytes: self.bytes,
            keys: self.keys.as_ref().map_or(0, KeyLog::count),
            active,
        }
    }
}

pub struct Captures {
    kernel: BpfHashMap<MapData, u32, u8>,
    dir: PathBuf,
    /// Group that may read the files, besides root.
    group: Option<u32>,
    running: Vec<Capture>,
    finished: Vec<CaptureRow>,
    /// Wall-clock time minus monotonic time.
    clock_offset: Duration,
}

impl Captures {
    pub fn new(kernel: BpfHashMap<MapData, u32, u8>, dir: PathBuf, group: Option<u32>) -> Self {
        let clock = |id| clock_gettime(id).map(Duration::from).unwrap_or_default();
        remove_leftovers(&dir);
        let finished = earlier(&dir, &BTreeSet::new(), FINISHED_SHOWN);
        Self {
            kernel,
            dir,
            group,
            running: Vec::new(),
            finished,
            clock_offset: clock(ClockId::CLOCK_REALTIME)
                .saturating_sub(clock(ClockId::CLOCK_MONOTONIC)),
        }
    }

    pub fn any_running(&self) -> bool {
        !self.running.is_empty()
    }

    /// Whether packets of `pid` are being captured.
    pub fn covers(&self, pid: u32) -> bool {
        self.running.iter().any(|c| c.pids.contains(&pid))
    }

    /// Running captures first, then finished ones, newest first.
    pub fn rows(&self) -> Vec<CaptureRow> {
        let running = self.running.iter().map(|c| c.row(true));
        running.chain(self.finished.iter().rev().cloned()).collect()
    }

    /// Starts capturing `pid` and the processes descending from it, taking
    /// TLS secrets from `key_log` if given. Returns the file being written.
    pub fn start(&mut self, pid: u32, name: &str, key_log: Option<PathBuf>) -> io::Result<PathBuf> {
        self.prepare_dir()?;
        let safe: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || "-_.".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        // An empty name would not match the naming scheme that deleting relies on.
        let safe = if safe.is_empty() {
            "process".to_owned()
        } else {
            safe
        };
        let stamp = Local::now().format("%Y%m%d-%H%M%S");
        let path = self.dir.join(format!("{safe}-{pid}-{stamp}.pcapng"));
        // Created under a name no Charon instance takes for a capture, locked,
        // and only then linked to its real name: another instance never sees
        // it unlocked. The lock is held while the file is written and released
        // when it is closed.
        let partial = self.dir.join(format!(".{safe}-{pid}-{stamp}.pcapng.part"));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o640)
            .open(&partial)?;

        let parents = procinfo::parents();
        let mut pids: BTreeSet<u32> = parents
            .keys()
            .copied()
            .filter(|&candidate| descends(&parents, candidate, pid))
            .collect();
        pids.insert(pid);
        // Processes another capture covers stay marked whatever happens here.
        let covered: BTreeSet<u32> = self
            .running
            .iter()
            .flat_map(|c| c.pids.iter().copied())
            .collect();

        let mut linked = false;
        let mut marked = Vec::new();
        let mut prepare = || {
            lock(&file, libc::LOCK_EX)?;
            chown(&partial, None, self.group)?;
            fs::hard_link(&partial, &path)?; // refuses a name that is taken
            linked = true;
            let mut writer = BufWriter::new(file.try_clone()?);
            writer.write_all(&pcapng::header(SNAPLEN))?;
            for member in &pids {
                self.kernel
                    .insert(member, &1, 0)
                    .map_err(io::Error::other)?;
                if !covered.contains(member) {
                    marked.push(*member);
                }
            }
            Ok::<_, io::Error>(writer)
        };
        let prepared = prepare();
        let _ = fs::remove_file(&partial);
        // A failed start leaves neither a stub file nor processes marked for it.
        let writer = match prepared {
            Ok(writer) => writer,
            Err(err) => {
                for member in &marked {
                    let _ = self.kernel.remove(member);
                }
                if linked {
                    let _ = fs::remove_file(&path);
                }
                return Err(err);
            }
        };
        self.running.push(Capture {
            root: pid,
            name: name.to_owned(),
            pids,
            path: path.clone(),
            writer,
            keys: key_log.map(KeyLog::new),
            packets: 0,
            bytes: 0,
        });
        Ok(path)
    }

    /// Deletes the finished capture at `path`: a file in the captures
    /// directory, named as this module names captures, that no Charon
    /// instance is writing. The path comes from a front end, and the service
    /// runs as root.
    /// Returns false if the file was already gone.
    pub fn delete(&mut self, path: &str) -> io::Result<bool> {
        let removed = self.remove(path);
        self.refill();
        removed
    }

    /// Removes one capture; false if its file was already gone.
    fn remove(&mut self, path: &str) -> io::Result<bool> {
        let file = own_capture(&self.dir, path)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "not a capture of Charon"))?;
        let written = open_regular(&file).is_ok_and(|f| lock(&f, libc::LOCK_SH).is_err());
        if written || self.running.iter().any(|c| c.path == file) {
            return Err(io::Error::other("still running"));
        }
        let existed = match fs::remove_file(&file) {
            Ok(()) => true,
            Err(err) if err.kind() == io::ErrorKind::NotFound => false,
            Err(err) => return Err(err),
        };
        self.finished.retain(|row| Path::new(&row.path) != file);
        Ok(existed)
    }

    /// After deleting, older captures on disk move up into the list.
    fn refill(&mut self) {
        let room = FINISHED_SHOWN.saturating_sub(self.finished.len());
        if room == 0 {
            return;
        }
        let shown: BTreeSet<PathBuf> = self
            .finished
            .iter()
            .map(|row| PathBuf::from(&row.path))
            .chain(self.running.iter().map(|c| c.path.clone()))
            .collect();
        // Oldest first, like the list.
        self.finished.splice(0..0, earlier(&self.dir, &shown, room));
    }

    /// Deletes the finished captures at `paths`. Returns how many went, and
    /// the paths that could not be deleted with the reason.
    pub fn delete_all(&mut self, paths: &[String]) -> (usize, Vec<String>) {
        let mut failed = Vec::new();
        let mut deleted = 0;
        for path in paths {
            match self.remove(path) {
                Ok(true) => deleted += 1,
                Ok(false) => {} // already gone
                Err(err) => failed.push(format!("{path} ({err})")),
            }
        }
        self.refill();
        (deleted, failed)
    }

    /// Ends the capture that covers `pid`. Returns what was captured.
    pub fn stop(&mut self, pid: u32) -> Option<CaptureRow> {
        let index = self.running.iter().position(|c| c.pids.contains(&pid))?;
        Some(self.finish(index))
    }

    /// A process appeared: capture it too if it descends from a captured one.
    pub fn adopt(&mut self, pid: u32) {
        if self.running.is_empty() || self.covers(pid) {
            return;
        }
        let mut ancestor = pid;
        for _ in 0..MAX_ANCESTORS {
            let Some(parent) = procinfo::parent(ancestor) else {
                return;
            };
            if let Some(capture) = self.running.iter_mut().find(|c| c.pids.contains(&parent)) {
                capture.pids.insert(pid);
                let _ = self.kernel.insert(&pid, &1, 0);
                return;
            }
            ancestor = parent;
        }
    }

    pub fn write(&mut self, packet: &Packet) {
        let Some(capture) = self
            .running
            .iter_mut()
            .find(|c| c.pids.contains(&packet.tgid))
        else {
            return;
        };
        let time = self.clock_offset + Duration::from_nanos(packet.time_ns);
        if pcapng::write_packet(&mut capture.writer, time, packet.len, &packet.data).is_ok() {
            capture.packets += 1;
            capture.bytes += u64::from(packet.len);
        }
    }

    /// Housekeeping, once per second: writes buffered packets to disk and
    /// ends captures whose processes are gone or whose file is full. Returns
    /// the captures that ended.
    pub fn sweep(&mut self) -> Vec<CaptureRow> {
        let mut ended = Vec::new();
        let mut index = 0;
        while index < self.running.len() {
            let capture = &mut self.running[index];
            let _ = capture.writer.flush();
            if let Some(keys) = &mut capture.keys {
                keys.read_new();
            }
            let gone: Vec<u32> = capture
                .pids
                .iter()
                .copied()
                .filter(|&pid| !procinfo::alive(pid))
                .collect();
            for pid in gone {
                capture.pids.remove(&pid);
                let _ = self.kernel.remove(&pid);
            }
            if capture.pids.is_empty() || capture.bytes >= MAX_FILE_BYTES {
                ended.push(self.finish(index));
            } else {
                index += 1;
            }
        }
        ended
    }

    fn finish(&mut self, index: usize) -> CaptureRow {
        let mut capture = self.running.swap_remove(index);
        let _ = capture.writer.flush();
        // Processes another running capture covers stay marked for it.
        for pid in &capture.pids {
            if !self.running.iter().any(|other| other.pids.contains(pid)) {
                let _ = self.kernel.remove(pid);
            }
        }
        if let Some(keys) = &mut capture.keys {
            keys.read_new();
            if keys.count() > 0
                && let Err(err) = embed_secrets(&capture.path, self.group, keys.secrets())
            {
                warn!("TLS keys not written to {}: {err}", capture.path.display());
                capture.keys = None; // the file holds none, so the row must not claim any
            }
        }
        let row = capture.row(false);
        if self.finished.len() == FINISHED_SHOWN {
            self.finished.remove(0);
        }
        self.finished.push(row.clone());
        row
    }

    fn prepare_dir(&self) -> io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        chown(&self.dir, None, self.group)?;
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o750))
    }
}

/// The newest `limit` captures on disk that are not in `except`, oldest
/// first. Only these few files are opened, to count their keys.
fn earlier(dir: &Path, except: &BTreeSet<PathBuf>, limit: usize) -> Vec<CaptureRow> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    // Candidates by metadata alone; no file is opened yet.
    let mut files: Vec<(std::time::SystemTime, PathBuf, u64)> = entries
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            let meta = entry.metadata().ok()?;
            // Only Charon's own captures: other files in the directory are not
            // the service's to list or delete.
            if !meta.is_file()
                || !path.file_name()?.to_str().is_some_and(is_capture_name)
                || except.contains(&path)
            {
                return None;
            }
            Some((meta.modified().ok()?, path, meta.len()))
        })
        .collect();
    files.sort();
    // Newest first, opening files only until enough are found.
    let mut rows: Vec<CaptureRow> = files
        .into_iter()
        .rev()
        .filter_map(|(_, path, bytes)| {
            let mut file = open_regular(&path).ok()?;
            // Being written, by this or another Charon instance.
            if lock(&file, libc::LOCK_SH).is_err() {
                return None;
            }
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            // Named <name>-<pid>-<date>-<time>; the name may contain dashes itself.
            let parts: Vec<&str> = stem.rsplitn(4, '-').collect();
            Some(CaptureRow {
                pid: parts.get(2).and_then(|p| p.parse().ok()).unwrap_or(0),
                name: parts.get(3).copied().unwrap_or(stem).to_owned(),
                path: path.to_string_lossy().into_owned(),
                packets: 0,
                bytes,
                keys: pcapng::count_secrets(&mut file).unwrap_or(0),
                active: false,
            })
        })
        .take(limit)
        .collect();
    rows.reverse(); // oldest first, like the list
    rows
}

/// Removes half-written files that a stopped service left behind: the
/// `.part` files of starting captures and of key embedding, unless another
/// Charon instance is writing them right now.
fn remove_leftovers(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for path in entries.flatten().map(|entry| entry.path()) {
        let partial = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".pcapng.part"));
        if partial && open_regular(&path).is_ok_and(|file| lock(&file, libc::LOCK_SH).is_ok()) {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Takes a lock on `file` without waiting; fails if another holds it.
fn lock(file: &File, kind: libc::c_int) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;
    // SAFETY: flock on a descriptor this function borrows for the call.
    if unsafe { libc::flock(file.as_raw_fd(), kind | libc::LOCK_NB) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Opens `path` only if it is a regular file, without following a symlink
/// or waiting on a FIFO: the service reads these as root.
fn open_regular(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if file.metadata()?.is_file() {
        Ok(file)
    } else {
        Err(io::Error::other("not a regular file"))
    }
}

/// The capture `path` names, if it is one of this module's: a file named as
/// captures are named, directly in `dir`. The path comes from a front end and
/// the service is root. Rebuilt from the file name, so `a//b` and `a/./b`
/// come out as `a/b` for every later comparison.
fn own_capture(dir: &Path, path: &str) -> Option<PathBuf> {
    let requested = Path::new(path);
    let name = requested.file_name()?.to_str()?;
    (requested.parent() == Some(dir) && is_capture_name(name)).then(|| dir.join(name))
}

/// Whether `name` is how this module names captures:
/// `<name>-<pid>-<yyyymmdd>-<hhmmss>.pcapng`.
fn is_capture_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".pcapng") else {
        return false;
    };
    let parts: Vec<&str> = stem.rsplitn(4, '-').collect();
    let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    parts.len() == 4
        && digits(parts[0], 6)
        && digits(parts[1], 8)
        && !parts[2].is_empty()
        && parts[2].bytes().all(|b| b.is_ascii_digit())
        && !parts[3].is_empty()
}

/// Rewrites the capture at `path` with `secrets` right after its header:
/// Wireshark needs them before the first encrypted packet.
fn embed_secrets(path: &Path, group: Option<u32>, secrets: &[u8]) -> io::Result<()> {
    let header_len = pcapng::header(SNAPLEN).len();
    let mut source = File::open(path)?;
    let mut header = vec![0; header_len];
    source.read_exact(&mut header)?;

    let partial = path.with_extension("pcapng.part");
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .open(&partial)?;
    // Locked like a capture being written, so start-up clean-up leaves it alone.
    let written = lock(&file, libc::LOCK_EX)
        .and_then(|()| chown(&partial, None, group))
        .and_then(|()| {
            let mut out = BufWriter::new(file);
            out.write_all(&header)?;
            pcapng::write_secrets(&mut out, secrets)?;
            io::copy(&mut source, &mut out)?;
            out.flush()
        });
    match written {
        Ok(()) => fs::rename(&partial, path),
        Err(err) => {
            let _ = fs::remove_file(&partial);
            Err(err)
        }
    }
}

/// Whether `pid` has `ancestor` among its parents.
fn descends(parents: &std::collections::HashMap<u32, u32>, pid: u32, ancestor: u32) -> bool {
    let mut current = pid;
    for _ in 0..MAX_ANCESTORS {
        match parents.get(&current) {
            Some(&parent) if parent == ancestor => return true,
            Some(&parent) if parent != current => current = parent,
            _ => return false,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn finds_descendants_through_the_process_tree() {
        // 1 → 10 → 20 → 30, and 1 → 11
        let parents = HashMap::from([(10, 1), (20, 10), (30, 20), (11, 1), (1, 0)]);
        assert!(descends(&parents, 30, 10));
        assert!(descends(&parents, 20, 10));
        assert!(!descends(&parents, 11, 10));
        assert!(!descends(&parents, 10, 10));
        assert!(!descends(&parents, 99, 10));
    }

    #[test]
    fn lists_captures_of_earlier_runs() {
        let dir = std::env::temp_dir().join(format!("charon-captures-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("my-app-42-20261201-203000.pcapng"), [0u8; 10]).unwrap();
        fs::write(dir.join("notes.txt"), "x").unwrap();
        fs::write(dir.join("incident.pcapng"), "x").unwrap();
        fs::write(dir.join("old-7-20261201-203000.pcap"), "x").unwrap();
        let rows = earlier(&dir, &BTreeSet::new(), FINISHED_SHOWN);
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (rows[0].name.as_str(), rows[0].pid, rows[0].bytes),
            ("my-app", 42, 10)
        );
        assert!(!rows[0].active);
    }

    #[test]
    fn fills_in_the_newest_captures_not_shown_yet() {
        let dir = std::env::temp_dir().join(format!("charon-refill-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let base = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let paths: Vec<PathBuf> = (1..=4)
            .map(|i| {
                let path = dir.join(format!("app-{i}-20261201-10000{i}.pcapng"));
                fs::write(&path, "x").unwrap();
                File::options()
                    .write(true)
                    .open(&path)
                    .unwrap()
                    .set_modified(base + Duration::from_secs(i))
                    .unwrap();
                path
            })
            .collect();
        // The newest is running, the second newest is listed: they take no room.
        let shown = BTreeSet::from([paths[3].clone(), paths[2].clone()]);
        let rows = earlier(&dir, &shown, 1);
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].pid, 2);
    }

    #[test]
    fn leaves_out_captures_being_written() {
        let dir = std::env::temp_dir().join(format!("charon-lock-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let writing = File::create(dir.join("app-1-20261201-100001.pcapng")).unwrap();
        lock(&writing, libc::LOCK_EX).unwrap();
        fs::write(dir.join("app-2-20261201-100002.pcapng"), "x").unwrap();
        let rows = earlier(&dir, &BTreeSet::new(), 10);
        drop(writing);
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(rows.iter().map(|r| r.pid).collect::<Vec<_>>(), [2]);
    }

    #[test]
    fn accepts_only_own_captures_however_the_path_is_written() {
        let dir = Path::new("/var/lib/charon/captures");
        let file = dir.join("curl-42-20261204-101010.pcapng");
        for path in [
            "/var/lib/charon/captures/curl-42-20261204-101010.pcapng",
            "/var/lib/charon/captures//curl-42-20261204-101010.pcapng",
            "/var/lib/charon/captures/./curl-42-20261204-101010.pcapng",
        ] {
            assert_eq!(own_capture(dir, path), Some(file.clone()), "{path}");
        }
        for path in [
            "/var/lib/charon/captures/../captures/curl-42-20261204-101010.pcapng",
            "/etc/curl-42-20261204-101010.pcapng",
            "/var/lib/charon/captures/notes.pcapng",
            "/var/lib/charon/captures/-42-20261204-101010.pcapng",
            "/var/lib/charon/captures/old-7-20261201-203000.pcap",
        ] {
            assert_eq!(own_capture(dir, path), None, "{path}");
        }
    }

    #[test]
    fn removes_leftovers_but_not_files_being_written() {
        let dir = std::env::temp_dir().join(format!("charon-leftovers-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let stale = dir.join(".app-1-20261201-100001.pcapng.part");
        let busy = dir.join("app-2-20261201-100002.pcapng.part");
        let kept = dir.join("app-3-20261201-100003.pcapng");
        for path in [&stale, &busy, &kept] {
            fs::write(path, "x").unwrap();
        }
        let writing = File::open(&busy).unwrap();
        lock(&writing, libc::LOCK_EX).unwrap();
        remove_leftovers(&dir);
        let left = (stale.exists(), busy.exists(), kept.exists());
        drop(writing);
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(left, (false, true, true));
    }

    #[test]
    fn a_cycle_in_the_tree_ends() {
        let parents = HashMap::from([(1, 2), (2, 1)]);
        assert!(!descends(&parents, 1, 7));
    }
}
