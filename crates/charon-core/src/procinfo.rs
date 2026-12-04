//! Process lookups in `/proc`.

use std::collections::HashMap;

use procfs::process::{FDTarget, Process, all_processes};

fn process(pid: u32) -> Option<Process> {
    Process::new(i32::try_from(pid).ok()?).ok()
}

/// Path of the executable of `pid`, if the process exists and has one.
pub fn exe(pid: u32) -> Option<String> {
    let path = process(pid)?.exe().ok()?;
    let path = path.to_string_lossy();
    // The kernel appends this once the file was replaced, e.g. by an update.
    Some(path.strip_suffix(" (deleted)").unwrap_or(&path).to_owned())
}

/// Whether the executable of `pid` was deleted, not merely replaced by an
/// update: the kernel marks both, but only then is the path gone.
pub fn exe_deleted(pid: u32) -> bool {
    let Some(path) = process(pid).and_then(|p| p.exe().ok()) else {
        return false;
    };
    let path = path.to_string_lossy();
    path.strip_suffix(" (deleted)")
        .is_some_and(|original| !std::path::Path::new(original).exists())
}

pub fn comm(pid: u32) -> Option<String> {
    Some(process(pid)?.stat().ok()?.comm)
}

pub fn alive(pid: u32) -> bool {
    process(pid).is_some()
}

/// The process that started `pid`.
pub fn parent(pid: u32) -> Option<u32> {
    u32::try_from(process(pid)?.stat().ok()?.ppid).ok()
}

/// Every process with its parent.
pub fn parents() -> HashMap<u32, u32> {
    all_processes()
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|p| {
            let stat = p.stat().ok()?;
            Some((
                u32::try_from(stat.pid).ok()?,
                u32::try_from(stat.ppid).ok()?,
            ))
        })
        .collect()
}

/// All process ids.
pub fn pids() -> Vec<u32> {
    let Ok(processes) = all_processes() else {
        return Vec::new();
    };
    processes
        .flatten()
        .filter_map(|p| u32::try_from(p.pid).ok())
        .collect()
}

/// Maps socket inode numbers to a process holding the socket open.
pub fn socket_owners() -> HashMap<u64, u32> {
    let mut owners = HashMap::new();
    for process in all_processes().into_iter().flatten().flatten() {
        let (Ok(pid), Ok(fds)) = (u32::try_from(process.pid), process.fd()) else {
            continue;
        };
        for fd in fds.flatten() {
            if let FDTarget::Socket(inode) = fd.target {
                owners.entry(inode).or_insert(pid);
            }
        }
    }
    owners
}
