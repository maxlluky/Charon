//! Messages between the privileged Charon service (`charon daemon` or `charon serve`) and its
//! front ends, one JSON document per line, plus shared display formatting.

use serde::{Deserialize, Serialize};

pub mod fmt;

/// Where the daemon listens by default.
pub const SOCKET_PATH: &str = "/run/charon/charon.sock";

/// Sent by the service on stdout.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Event {
    Snapshot(Snapshot),
    Tls(TlsMsg),
    /// A decoded HTTP request. Sent again with the same `id` when more of it
    /// is known, such as the response.
    Http(HttpMsg),
    /// Behaviour that matches a technique of MITRE ATT&CK.
    Alert(AlertMsg),
}

/// Sent to the service on stdin.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Command {
    /// Blocks the program at `exe`, or unblocks it if it is blocked.
    ToggleBlock { exe: String },
    /// Starts a packet capture of the process and its children, or ends the
    /// one that covers it. `name` names the file, rather than the process
    /// name; `key_log` is the program's `SSLKEYLOGFILE`, whose secrets go
    /// into the file.
    ToggleCapture {
        pid: u32,
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        key_log: Option<String>,
    },
    /// Whether loopback traffic is reported.
    ShowLocal { on: bool },
    /// Deletes a finished capture file.
    DeleteCapture { path: String },
    /// Deletes these finished capture files: the ones a user confirmed.
    DeleteCaptures { paths: Vec<String> },
}

/// The complete current state, sent once per second and after each command.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Snapshot {
    pub procs: Vec<ProcRow>,
    pub conns: Vec<ConnRow>,
    /// Blocked program paths.
    pub rules: Vec<String>,
    /// Optional features that could not be enabled at start.
    pub warnings: Vec<String>,
    /// Number of TLS libraries whose plaintext is captured.
    pub tls_libs: usize,
    pub show_local: bool,
    /// Packet captures, running ones first.
    pub captures: Vec<CaptureRow>,
    /// Result of the last command, if any.
    pub status: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ProcRow {
    pub pid: u32,
    pub name: String,
    pub exe: Option<String>,
    pub tx: u64,
    pub rx: u64,
    pub tx_rate: f64,
    pub rx_rate: f64,
    pub dropped: u64,
    pub open_conns: usize,
    pub blocked: bool,
    /// Its packets are being written to a capture file.
    pub capturing: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ConnRow {
    pub pid: u32,
    /// IP protocol number.
    pub proto: u8,
    pub addr: String,
    pub port: u16,
    pub host: Option<String>,
    /// ISO 3166 country code of the address.
    pub country: Option<String>,
    /// City and country of the address.
    pub place: Option<String>,
    /// Operator of the address's network.
    pub operator: Option<String>,
    pub tx: u64,
    pub rx: u64,
    pub tx_rate: f64,
    pub rx_rate: f64,
    pub dropped: u32,
    pub closed: bool,
}

/// A packet capture of one process and its children.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CaptureRow {
    /// The process the capture was started for.
    pub pid: u32,
    pub name: String,
    /// The pcapng file.
    pub path: String,
    pub packets: u64,
    pub bytes: u64,
    /// TLS secrets taken from the program's key log.
    #[serde(default)]
    pub keys: u64,
    /// Still running.
    pub active: bool,
}

/// Plaintext passed to or returned from a TLS library.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct TlsMsg {
    pub pid: u32,
    /// Thread name.
    pub comm: String,
    pub outgoing: bool,
    /// Size of the original buffer; `data` may be shorter.
    pub total: u32,
    /// Seconds since the Unix epoch.
    pub time: i64,
    #[serde(with = "hex::serde")]
    pub data: Vec<u8>,
}

/// An HTTP request a process sent through a TLS library, and what is known of
/// the response.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct HttpMsg {
    /// Ascending; identifies the request across updates.
    pub id: u64,
    pub pid: u32,
    /// Thread name.
    pub comm: String,
    /// Seconds since the Unix epoch.
    pub time: i64,
    /// `HTTP/1.1` or `HTTP/2`.
    pub version: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    /// Beginning of the request body, decompressed where possible.
    #[serde(with = "hex::serde")]
    pub body: Vec<u8>,
    /// Bytes of request body sent so far.
    pub body_size: u64,
    pub status: Option<u16>,
    pub response_headers: Vec<(String, String)>,
    /// Bytes of response body seen; a lower bound.
    pub response_size: u64,
    /// Identifying or secret data found in what was sent.
    pub findings: Vec<Finding>,
    /// Some headers could not be decoded, because the connection was already
    /// open when Charon started or data was not captured completely.
    pub incomplete: bool,
}

/// Behaviour of a process that matches a technique of MITRE ATT&CK. A lead
/// to look into, not a verdict: legitimate programs match some techniques too.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AlertMsg {
    /// Ascending.
    pub id: u64,
    /// Seconds since the Unix epoch.
    pub time: i64,
    pub pid: u32,
    pub process: String,
    pub exe: Option<String>,
    /// Technique id, for example `T1567.004`.
    pub technique: String,
    /// The technique's name in ATT&CK, in English.
    pub name: String,
    /// The tactic it serves in ATT&CK, for example `Command and Control`.
    pub tactic: String,
    pub severity: Severity,
    /// What was seen, as a sentence.
    pub summary: String,
    /// The observation behind it: destination, request, intervals.
    pub evidence: String,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
}

/// Something in a request that identifies the machine or user, or grants
/// access.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub kind: FindingKind,
    /// Where it was found, for example `Header cookie`.
    pub place: String,
    /// The matching text; secrets are shortened.
    pub excerpt: String,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    Hostname,
    MachineId,
    Hardware,
    MacAddress,
    HomePath,
    Username,
    Email,
    Credential,
    Cookie,
}

impl FindingKind {
    /// Whether this identifies the machine or its user, as opposed to the
    /// credentials any logged-in session sends.
    pub fn identifies(self) -> bool {
        !matches!(self, Self::Credential | Self::Cookie)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Hostname => "host name",
            Self::MachineId => "machine ID",
            Self::Hardware => "serial number",
            Self::MacAddress => "MAC address",
            Self::HomePath => "home path",
            Self::Username => "user name",
            Self::Email => "email address",
            Self::Credential => "credentials",
            Self::Cookie => "cookie",
        }
    }
}

impl HttpMsg {
    /// Number of findings that identify the machine or user.
    pub fn identifying(&self) -> usize {
        self.findings.iter().filter(|f| f.kind.identifies()).count()
    }
}
