//! Block rules. A rule names an executable; the kernel side blocks by process
//! id, so this keeps the `BLOCKED` map in sync with the running processes.

use std::{
    collections::BTreeSet,
    fs, io,
    path::PathBuf,
    sync::{Mutex, RwLock},
};

use aya::maps::{HashMap, MapData};

use crate::procinfo;

pub struct Blocker {
    map: Mutex<HashMap<MapData, u32, u8>>,
    rules: RwLock<BTreeSet<String>>,
    path: PathBuf,
}

impl Blocker {
    /// Loads the rules from `path` and blocks all matching running processes.
    pub fn new(map: HashMap<MapData, u32, u8>, path: PathBuf) -> io::Result<Self> {
        let rules = match fs::read_to_string(&path) {
            Ok(text) => text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(str::to_owned)
                .collect(),
            Err(err) if err.kind() == io::ErrorKind::NotFound => BTreeSet::new(),
            Err(err) => return Err(err),
        };
        let blocker = Self {
            map: Mutex::new(map),
            rules: RwLock::new(rules),
            path,
        };
        for pid in procinfo::pids() {
            blocker.evaluate(pid);
        }
        Ok(blocker)
    }

    pub fn has_rule(&self, exe: &str) -> bool {
        self.rules.read().unwrap().contains(exe)
    }

    pub fn rules(&self) -> Vec<String> {
        self.rules.read().unwrap().iter().cloned().collect()
    }

    /// Blocks or unblocks `pid` according to the rules. Called whenever a
    /// process starts a new program or opens a socket.
    pub fn evaluate(&self, pid: u32) {
        let blocked = procinfo::exe(pid).is_some_and(|exe| self.has_rule(&exe));
        self.set(pid, blocked);
    }

    /// Adds the rule for `exe` or removes it. Returns whether the program is
    /// now blocked, and whether the rules could be saved.
    pub fn toggle(&self, exe: &str) -> (bool, io::Result<()>) {
        let blocked = {
            let mut rules = self.rules.write().unwrap();
            let blocked = !rules.remove(exe);
            if blocked {
                rules.insert(exe.to_owned());
            }
            blocked
        };
        for pid in procinfo::pids() {
            if procinfo::exe(pid).as_deref() == Some(exe) {
                self.set(pid, blocked);
            }
        }
        (blocked, self.save())
    }

    /// Forgets processes that have exited, so a reused pid is not blocked.
    pub fn sweep(&self) {
        let mut map = self.map.lock().unwrap();
        let dead: Vec<u32> = map
            .keys()
            .flatten()
            .filter(|&pid| !procinfo::alive(pid))
            .collect();
        for pid in dead {
            let _ = map.remove(&pid);
        }
    }

    fn set(&self, pid: u32, blocked: bool) {
        let mut map = self.map.lock().unwrap();
        // Errors: removing a pid that was never blocked, or a full map.
        let _ = if blocked {
            map.insert(&pid, &1, 0)
        } else {
            map.remove(&pid)
        };
    }

    fn save(&self) -> io::Result<()> {
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut text = String::from("# Programs blocked by Charon, one path per line.\n");
        for rule in self.rules.read().unwrap().iter() {
            text.push_str(rule);
            text.push('\n');
        }
        fs::write(&self.path, text)
    }
}
