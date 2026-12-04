//! TLS secrets a captured program writes to the file in its `SSLKEYLOGFILE`
//! variable. Firefox, Chromium, Electron, GnuTLS and NSS do so by themselves;
//! OpenSSL programs with Charon's preload library.
//!
//! The service reads the file as root, at a path a client named. So it keeps
//! only lines in the key log format and does not follow a symlink at the end
//! of the path: other files cannot end up in a capture.

use std::{
    fs::{File, OpenOptions},
    io::{Read as _, Seek as _, SeekFrom},
    os::unix::fs::OpenOptionsExt as _,
    path::PathBuf,
};

/// Secrets kept per capture; a browsing session needs a few hundred kilobytes.
const MAX_SECRETS: usize = 16 * 1024 * 1024;
/// Longest valid line: a label and two hex values of at most 64 bytes.
const MAX_LINE: usize = 300;

/// The labels TLS 1.2 and 1.3 key logs use.
const LABELS: [&str; 8] = [
    "CLIENT_RANDOM",
    "CLIENT_EARLY_TRAFFIC_SECRET",
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "CLIENT_TRAFFIC_SECRET_0",
    "SERVER_TRAFFIC_SECRET_0",
    "EARLY_EXPORTER_SECRET",
    "EXPORTER_SECRET",
];

pub struct KeyLog {
    path: PathBuf,
    /// How far the file has been read.
    offset: u64,
    /// The start of a line not yet complete.
    partial: Vec<u8>,
    secrets: Vec<u8>,
    count: u64,
}

impl KeyLog {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            offset: 0,
            partial: Vec::new(),
            secrets: Vec::new(),
            count: 0,
        }
    }

    /// Valid key log lines read so far, each ending in a newline.
    pub fn secrets(&self) -> &[u8] {
        &self.secrets
    }

    /// Number of secrets read so far.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// Takes in what the program wrote since the last call. A file that does
    /// not exist yet is fine: programs create it at their first handshake.
    pub fn read_new(&mut self) {
        let Some(mut file) = self.open() else {
            return;
        };
        let mut added = Vec::new();
        let room = MAX_SECRETS.saturating_sub(self.secrets.len()) as u64;
        if file.seek(SeekFrom::Start(self.offset)).is_err()
            || file.take(room).read_to_end(&mut added).is_err()
        {
            return;
        }
        self.offset += added.len() as u64;
        self.take_in(&added);
    }

    fn open(&self) -> Option<File> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.path)
            .ok()?;
        file.metadata().ok()?.is_file().then_some(file)
    }

    fn take_in(&mut self, data: &[u8]) {
        self.partial.extend_from_slice(data);
        let Some(end) = self.partial.iter().rposition(|&b| b == b'\n') else {
            if self.partial.len() > MAX_LINE {
                self.partial.clear(); // not a key log
            }
            return;
        };
        let complete: Vec<u8> = self.partial.drain(..=end).collect();
        for line in complete.split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if is_secret(line) {
                self.secrets.extend_from_slice(line);
                self.secrets.push(b'\n');
                self.count += 1;
            }
        }
    }
}

/// `LABEL <client random> <secret>`, both values in hex.
fn is_secret(line: &[u8]) -> bool {
    let Ok(line) = std::str::from_utf8(line) else {
        return false;
    };
    let mut fields = line.split(' ');
    let (Some(label), Some(random), Some(secret), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return false;
    };
    let hex = |s: &str, max: usize| {
        !s.is_empty()
            && s.len() <= max
            && s.len().is_multiple_of(2)
            && s.bytes().all(|b| b.is_ascii_hexdigit())
    };
    LABELS.contains(&label) && hex(random, 64) && hex(secret, 128)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RANDOM: &str = "6a0f3c1e9b2d4f5a6a0f3c1e9b2d4f5a6a0f3c1e9b2d4f5a6a0f3c1e9b2d4f5a";
    const SECRET: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    #[test]
    fn keeps_only_key_log_lines() {
        let mut log = KeyLog::new(PathBuf::new());
        let text = format!(
            "# comment\nroot:$6$salt$hash:19000:0:99999:7:::\nCLIENT_TRAFFIC_SECRET_0 {RANDOM} {SECRET}\n\
             CLIENT_RANDOM {RANDOM} zz\nEXPORTER_SECRET {RANDOM} {SECRET} extra\n"
        );
        log.take_in(text.as_bytes());
        assert_eq!(log.count(), 1);
        assert_eq!(
            log.secrets(),
            format!("CLIENT_TRAFFIC_SECRET_0 {RANDOM} {SECRET}\n").as_bytes()
        );
    }

    #[test]
    fn waits_for_the_rest_of_a_line() {
        let mut log = KeyLog::new(PathBuf::new());
        let line = format!("SERVER_TRAFFIC_SECRET_0 {RANDOM} {SECRET}\n");
        let (first, second) = line.split_at(30);
        log.take_in(first.as_bytes());
        assert_eq!(log.count(), 0);
        log.take_in(second.as_bytes());
        assert_eq!(log.count(), 1);
    }

    #[test]
    fn reads_a_growing_file_and_refuses_symlinks() {
        let dir = std::env::temp_dir().join(format!("charon-keylog-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("keys.log");
        let line = format!("CLIENT_HANDSHAKE_TRAFFIC_SECRET {RANDOM} {SECRET}\n");

        let mut log = KeyLog::new(path.clone());
        log.read_new(); // not there yet
        std::fs::write(&path, &line).unwrap();
        log.read_new();
        std::fs::write(&path, line.repeat(3)).unwrap();
        log.read_new();
        assert_eq!(log.count(), 3);

        let link = dir.join("link.log");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let mut linked = KeyLog::new(link);
        linked.read_new();
        assert_eq!(linked.count(), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
