//! Behaviour that matches techniques of MITRE ATT&CK
//! (<https://attack.mitre.org>), judged from what Charon sees of a process:
//! where it connects, how regularly, how much it sends, and what its
//! decrypted requests contain.
//!
//! Every rule is a heuristic and names its technique. An alert is a lead for
//! the analyst, not a verdict: browsers, updaters and telemetry match some
//! techniques too. Each program raises an alert once per finding.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::IpAddr,
    time::{SystemTime, UNIX_EPOCH},
};

use charon_proto::{AlertMsg, HttpMsg, Severity};

/// A technique as ATT&CK names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Technique {
    id: &'static str,
    name: &'static str,
    tactic: &'static str,
}

const fn technique(id: &'static str, name: &'static str, tactic: &'static str) -> Technique {
    Technique { id, name, tactic }
}

const C2: &str = "Command and Control";
const EXFILTRATION: &str = "Exfiltration";
const DEFENSE_EVASION: &str = "Defense Evasion";

const NON_STANDARD_PORT: Technique = technique("T1571", "Non-Standard Port", C2);
const MULTI_HOP_PROXY: Technique = technique("T1090.003", "Proxy: Multi-hop Proxy", C2);
const UNIX_SHELL: Technique = technique(
    "T1059.004",
    "Command and Scripting Interpreter: Unix Shell",
    "Execution",
);
const NON_APPLICATION_PROTOCOL: Technique =
    technique("T1095", "Non-Application Layer Protocol", C2);
const INGRESS_TOOL_TRANSFER: Technique = technique("T1105", "Ingress Tool Transfer", C2);
const FILE_DELETION: Technique = technique(
    "T1070.004",
    "Indicator Removal: File Deletion",
    DEFENSE_EVASION,
);
const MASQUERADING: Technique = technique("T1036", "Masquerading", DEFENSE_EVASION);
const DGA: Technique = technique(
    "T1568.002",
    "Dynamic Resolution: Domain Generation Algorithms",
    C2,
);
const WEB_PROTOCOLS: Technique =
    technique("T1071.001", "Application Layer Protocol: Web Protocols", C2);
const APPLICATION_PROTOCOL: Technique = technique("T1071", "Application Layer Protocol", C2);
const REMOTE_ACCESS: Technique = technique("T1219", "Remote Access Software", C2);
const PROTOCOL_TUNNELING: Technique = technique("T1572", "Protocol Tunneling", C2);
const WEB_SERVICE_C2: Technique =
    technique("T1102.002", "Web Service: Bidirectional Communication", C2);
const TO_CLOUD_STORAGE: Technique = technique(
    "T1567.002",
    "Exfiltration Over Web Service: Exfiltration to Cloud Storage",
    EXFILTRATION,
);
const TO_TEXT_STORAGE: Technique = technique(
    "T1567.003",
    "Exfiltration Over Web Service: Exfiltration to Text Storage Sites",
    EXFILTRATION,
);
const OVER_WEBHOOK: Technique = technique(
    "T1567.004",
    "Exfiltration Over Web Service: Exfiltration Over Webhook",
    EXFILTRATION,
);
const OVER_C2_CHANNEL: Technique = technique("T1041", "Exfiltration Over C2 Channel", EXFILTRATION);
const SYSTEM_INFORMATION: Technique =
    technique("T1082", "System Information Discovery", "Discovery");

const SHELLS: [&str; 8] = ["sh", "bash", "dash", "zsh", "ksh", "fish", "csh", "tcsh"];
const NETCAT: [&str; 6] = [
    "nc",
    "ncat",
    "netcat",
    "socat",
    "nc.openbsd",
    "nc.traditional",
];
const DOWNLOADERS: [&str; 2] = ["curl", "wget"];
const INTERPRETERS: [&str; 6] = ["python", "python3", "perl", "ruby", "php", "lua"];
const REMOTE_ACCESS_TOOLS: [&str; 5] = [
    "anydesk",
    "teamviewer",
    "rustdesk",
    "meshagent",
    "screenconnect",
];
const TUNNELS: [&str; 5] = ["ngrok", "cloudflared", "chisel", "frpc", "bore"];
const BROWSERS: [&str; 8] = [
    "firefox",
    "librewolf",
    "brave",
    "chrome",
    "chromium",
    "vivaldi-bin",
    "opera",
    "msedge",
];
/// Ports of Tor relays and clients.
const TOR_PORTS: [u16; 5] = [9001, 9030, 9050, 9051, 9150];
/// Ports that shells, bind shells and IRC botnets traditionally use.
const SHELL_PORTS: [u16; 9] = [1337, 4444, 4445, 5555, 6666, 6667, 6697, 12345, 31337];

/// Services that take data from anyone and hand it out again.
const CLOUD_STORAGE: [&str; 8] = [
    "transfer.sh",
    "file.io",
    "0x0.st",
    "temp.sh",
    "catbox.moe",
    "gofile.io",
    "bashupload.com",
    "oshi.at",
];
const TEXT_STORAGE: [&str; 7] = [
    "pastebin.com",
    "paste.ee",
    "hastebin.com",
    "rentry.co",
    "dpaste.org",
    "paste.rs",
    "ghostbin.cloud",
];
const WEBHOOKS: [&str; 3] = ["hooks.slack.com", "webhook.site", "pipedream.net"];

/// Alerts kept for front ends that connect later.
const HISTORY: usize = 1000;
/// Connection times kept per process and destination.
const BEACON_SAMPLES: usize = 6;
/// Shorter intervals are too coarse at Charon's one-second refresh.
const BEACON_MIN_INTERVAL: f64 = 10.0;
/// Standard deviation of the intervals, relative to their mean.
const BEACON_MAX_JITTER: f64 = 0.1;
/// A connection that sent this much and ten times more than it received.
const LARGE_UPLOAD: u64 = 50 * 1024 * 1024;
/// Bound on remembered findings and connection times.
const MEMORY_LIMIT: usize = 20_000;

/// The process an observation is about.
pub struct Subject<'a> {
    pub pid: u32,
    pub name: &'a str,
    pub exe: Option<&'a str>,
    /// Its executable was deleted after it started.
    pub exe_deleted: bool,
    pub parent: Option<&'a str>,
}

/// The other end of a connection.
pub struct Contact<'a> {
    pub remote: IpAddr,
    pub port: u16,
    pub host: Option<&'a str>,
}

impl Contact<'_> {
    /// Host name if known, else the address.
    fn target(&self) -> String {
        self.host
            .map_or_else(|| self.remote.to_string(), str::to_owned)
    }

    fn describe(&self) -> String {
        match self.host {
            Some(host) => format!("{host} ({}, Port {})", self.remote, self.port),
            None => format!("{}, Port {}", self.remote, self.port),
        }
    }
}

/// Whether a connection sent enough to look at; see [`Detector::upload`].
pub fn is_large_upload(tx: u64, rx: u64) -> bool {
    tx >= LARGE_UPLOAD && tx / 10 >= rx
}

#[derive(Default)]
pub struct Detector {
    next_id: u64,
    alerts: VecDeque<AlertMsg>,
    inbox: Vec<AlertMsg>,
    /// Technique, program and detail of every alert raised.
    raised: HashSet<(&'static str, String, String)>,
    /// Times, in seconds, a process connected to a destination.
    contacts: HashMap<(u32, String), VecDeque<f64>>,
}

impl Detector {
    /// Alerts raised so far, oldest first.
    pub fn alerts(&self) -> &VecDeque<AlertMsg> {
        &self.alerts
    }

    /// Alerts raised since the last call.
    pub fn take_new(&mut self) -> Vec<AlertMsg> {
        std::mem::take(&mut self.inbox)
    }

    /// A process opened a connection; `now` in seconds.
    pub fn connection(&mut self, now: f64, who: &Subject, to: &Contact) {
        let target = to.target();
        let seen = to.describe();
        let name = who.name;

        if who.exe_deleted {
            self.raise(FILE_DELETION, Severity::High, who, "",
                "The program was deleted after it started and still opens connections. Malware covers its tracks this way.",
                format!("{} (deleted) → {seen}", who.exe.unwrap_or(name)));
        }
        if looks_like_kernel_thread(name) && who.exe.is_some() {
            self.raise(MASQUERADING, Severity::High, who, "",
                "A program poses as a kernel thread. Real kernel threads have no executable and open no connections.",
                format!("{name} runs from {} → {seen}", who.exe.unwrap_or("?")));
        }
        if SHELLS.contains(&name) {
            self.raise(UNIX_SHELL, Severity::High, who, &target,
                "A shell opens a network connection itself, typical of a reverse shell, e.g. via /dev/tcp.",
                seen.clone());
        }
        if NETCAT.contains(&name) {
            self.raise(NON_APPLICATION_PROTOCOL, Severity::High, who, &target,
                "netcat or socat connects out. Raw channels for shells and data theft are built with them.",
                seen.clone());
        }
        if TOR_PORTS.contains(&to.port) || name == "tor" {
            self.raise(
                MULTI_HOP_PROXY,
                Severity::Medium,
                who,
                &target,
                "Connection on a Tor port. Malware hides where it talks to through Tor.",
                seen.clone(),
            );
        } else if SHELL_PORTS.contains(&to.port) {
            self.raise(
                NON_STANDARD_PORT,
                Severity::Medium,
                who,
                &format!("{target}:{}", to.port),
                "Connection on a port favoured by shells, exploit tools and IRC botnets.",
                seen.clone(),
            );
        }
        if REMOTE_ACCESS_TOOLS
            .iter()
            .any(|tool| name.eq_ignore_ascii_case(tool))
        {
            self.raise(
                REMOTE_ACCESS,
                Severity::Medium,
                who,
                "",
                "Remote access software is active. Attackers like it because it looks legitimate.",
                seen.clone(),
            );
        }
        if TUNNELS.contains(&name) {
            self.raise(PROTOCOL_TUNNELING, Severity::Medium, who, "",
                "A tunnel program connects out. It makes services of this machine reachable from the internet.",
                seen.clone());
        }
        if DOWNLOADERS.contains(&name)
            && to.host.is_none()
            && who.parent.is_some_and(|parent| SHELLS.contains(&parent))
        {
            self.raise(INGRESS_TOOL_TRANSFER, Severity::Medium, who, &target,
                "A script downloads with curl or wget straight from an IP address, without a host name. Attackers fetch their tools this way.",
                format!("{} → {seen}", who.parent.unwrap_or("?")));
        }
        if let Some(host) = to.host {
            if is_generated(host) {
                self.raise(DGA, Severity::Medium, who, host,
                    "The domain name looks machine-generated. Malware computes new addresses for its servers this way.",
                    seen.clone());
            }
            if !BROWSERS.contains(&name)
                && let Some((technique, what)) = drop_service(host)
            {
                self.raise(technique, Severity::Medium, who, host,
                    &format!("A program other than a browser talks to {what}. Attackers use such services to drop data or fetch commands."),
                    seen.clone());
            }
        }
        self.beacon(now, who, to, target);
    }

    /// A decrypted HTTP request, or more of it, such as the response.
    pub fn request(&mut self, who: &Subject, msg: &HttpMsg) {
        let host = msg.host.to_ascii_lowercase();
        let url = format!("{} https://{}{}", msg.method, msg.host, msg.path);
        let sends = msg.body_size > 0 && matches!(msg.method.as_str(), "POST" | "PUT" | "PATCH");

        if sends && let Some((technique, what)) = upload_target(&host, &msg.path) {
            self.raise(
                technique,
                Severity::High,
                who,
                &host,
                &format!("Data is sent to {what}."),
                format!("{url} · {} Bytes", msg.body_size),
            );
        }
        let identifying: Vec<&str> = msg
            .findings
            .iter()
            .filter(|f| f.kind.identifies())
            .map(|f| f.kind.label())
            .collect();
        if !identifying.is_empty() {
            self.raise(SYSTEM_INFORMATION, Severity::Low, who, &host,
                "The program reads details of this machine and sends them out. Common for telemetry; for malware, a profile of the victim.",
                format!("{url} contains: {}", identifying.join(", ")));
        }
        let fetcher = DOWNLOADERS.contains(&who.name) || INTERPRETERS.contains(&who.name);
        if fetcher && msg.method == "GET" && delivers_program(msg) {
            self.raise(
                INGRESS_TOOL_TRANSFER,
                Severity::Medium,
                who,
                &format!("{host}{}", msg.path),
                "A tool downloads a program or script.",
                url,
            );
        }
    }

    /// A connection that sent much more than it received; see [`is_large_upload`].
    pub fn upload(&mut self, who: &Subject, to: &Contact, tx: u64, rx: u64) {
        if !is_large_upload(tx, rx) {
            return;
        }
        self.raise(OVER_C2_CHANNEL, Severity::Low, who, &to.target(),
            "Far more leaves through a connection than comes in. That may be an upload, or data being stolen.",
            format!("{} MB sent, {} MB received → {}", tx >> 20, rx >> 20, to.describe()));
    }

    /// Connections to one destination at nearly constant intervals: a
    /// program checking in, as implants do with their server.
    fn beacon(&mut self, now: f64, who: &Subject, to: &Contact, target: String) {
        if self.contacts.len() > MEMORY_LIMIT {
            self.contacts.clear();
        }
        let times = self.contacts.entry((who.pid, target.clone())).or_default();
        times.push_back(now);
        if times.len() > BEACON_SAMPLES {
            times.pop_front();
        }
        let Some((mean, deviation)) = regularity(times) else {
            return;
        };
        if mean < BEACON_MIN_INTERVAL || deviation / mean > BEACON_MAX_JITTER {
            return;
        }
        let technique = if matches!(to.port, 80 | 443) {
            WEB_PROTOCOLS
        } else {
            APPLICATION_PROTOCOL
        };
        self.raise(technique, Severity::Low, who, &target,
            &format!("The program checks in with {target} every {mean:.0} s. Typical of malware beaconing, but also of telemetry and update checks."),
            format!("{BEACON_SAMPLES} connections, {mean:.1} s ± {deviation:.1} s apart → {}", to.describe()));
    }

    fn raise(
        &mut self,
        technique: Technique,
        severity: Severity,
        who: &Subject,
        detail: &str,
        summary: &str,
        evidence: String,
    ) {
        if self.raised.len() > MEMORY_LIMIT {
            self.raised.clear();
        }
        let program = who.exe.unwrap_or(who.name).to_owned();
        if !self
            .raised
            .insert((technique.id, program, detail.to_owned()))
        {
            return;
        }
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        let alert = AlertMsg {
            id: self.next_id,
            time,
            pid: who.pid,
            process: who.name.to_owned(),
            exe: who.exe.map(str::to_owned),
            technique: technique.id.to_owned(),
            name: technique.name.to_owned(),
            tactic: technique.tactic.to_owned(),
            severity,
            summary: summary.to_owned(),
            evidence,
        };
        self.next_id += 1;
        if self.alerts.len() == HISTORY {
            self.alerts.pop_front();
        }
        self.alerts.push_back(alert.clone());
        if self.inbox.len() < HISTORY {
            self.inbox.push(alert);
        }
    }
}

/// Mean and standard deviation of the gaps between `times`, once there are enough.
fn regularity(times: &VecDeque<f64>) -> Option<(f64, f64)> {
    if times.len() < BEACON_SAMPLES {
        return None;
    }
    let gaps: Vec<f64> = times
        .iter()
        .zip(times.iter().skip(1))
        .map(|(a, b)| b - a)
        .collect();
    let mean = gaps.iter().sum::<f64>() / gaps.len() as f64;
    let variance = gaps.iter().map(|g| (g - mean).powi(2)).sum::<f64>() / gaps.len() as f64;
    Some((mean, variance.sqrt()))
}

/// Kernel threads are named like `kworker/0:1`; ps shows them in brackets.
fn looks_like_kernel_thread(name: &str) -> bool {
    name.starts_with('[')
        || [
            "kworker",
            "ksoftirqd",
            "kthreadd",
            "migration/",
            "rcu_",
            "kswapd",
            "watchdog/",
        ]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

/// Whether the registered part of `host` looks generated rather than chosen:
/// long, varied, and hard to pronounce.
fn is_generated(host: &str) -> bool {
    let labels: Vec<&str> = host.trim_end_matches('.').split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    // The label left of the public suffix; `example.co.uk` counts as `example`.
    let mut index = labels.len() - 2;
    let country = labels[labels.len() - 1].len() == 2;
    if country
        && index > 0
        && ["co", "com", "net", "org", "ac", "gov", "edu"].contains(&labels[index])
    {
        index -= 1;
    }
    let label = labels[index].to_ascii_lowercase();
    if label.len() < 12
        || !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return false;
    }
    let vowels = label.bytes().filter(|b| b"aeiou".contains(b)).count();
    let digits = label.bytes().filter(u8::is_ascii_digit).count();
    let hard_to_say = (vowels as f64) < 0.25 * label.len() as f64;
    let mixed = digits >= 3 && digits < label.len();
    entropy(&label) >= 3.2 && (hard_to_say || mixed)
}

/// Shannon entropy in bits per character.
fn entropy(text: &str) -> f64 {
    let mut counts = [0u32; 256];
    for b in text.bytes() {
        counts[usize::from(b)] += 1;
    }
    let len = text.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / len;
            -p * p.log2()
        })
        .sum()
}

fn matches_domain(host: &str, domains: &[&str]) -> bool {
    domains
        .iter()
        .any(|d| host == *d || host.ends_with(&format!(".{d}")))
}

/// Services anyone can drop data at or fetch commands from.
fn drop_service(host: &str) -> Option<(Technique, &'static str)> {
    let host = host.to_ascii_lowercase();
    if matches_domain(&host, &CLOUD_STORAGE) {
        Some((TO_CLOUD_STORAGE, "an anonymous file drop"))
    } else if matches_domain(&host, &TEXT_STORAGE) {
        Some((TO_TEXT_STORAGE, "a paste site such as Pastebin"))
    } else if matches_domain(&host, &WEBHOOKS) {
        Some((OVER_WEBHOOK, "a webhook service"))
    } else if host == "api.telegram.org" {
        Some((WEB_SERVICE_C2, "the Telegram bot API"))
    } else {
        None
    }
}

/// Where a request with a body is an upload to a drop service.
fn upload_target(host: &str, path: &str) -> Option<(Technique, &'static str)> {
    let discord = matches_domain(host, &["discord.com", "discordapp.com"]);
    if discord && path.starts_with("/api/webhooks/") {
        return Some((OVER_WEBHOOK, "a Discord webhook"));
    }
    drop_service(host)
}

/// Whether the response is a program or script.
fn delivers_program(msg: &HttpMsg) -> bool {
    let typed = msg.response_headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("content-type")
            && [
                "application/x-executable",
                "application/x-elf",
                "application/x-sharedlib",
                "application/x-sh",
                "text/x-shellscript",
            ]
            .iter()
            .any(|kind| value.starts_with(kind))
    });
    let path = msg.path.split(['?', '#']).next().unwrap_or("");
    let named = [".sh", ".elf", ".bin", ".run", ".appimage"]
        .iter()
        .any(|suffix| path.to_ascii_lowercase().ends_with(suffix));
    typed || named
}

#[cfg(test)]
mod tests {
    use charon_proto::{Finding, FindingKind};

    use super::*;

    fn process(name: &str) -> Subject<'_> {
        Subject {
            pid: 7,
            name,
            exe: Some("/usr/bin/x"),
            exe_deleted: false,
            parent: None,
        }
    }

    fn contact(host: Option<&str>, port: u16) -> Contact<'_> {
        Contact {
            remote: "203.0.113.5".parse().unwrap(),
            port,
            host,
        }
    }

    fn techniques(detector: &mut Detector) -> Vec<String> {
        detector
            .take_new()
            .into_iter()
            .map(|a| a.technique)
            .collect()
    }

    #[test]
    fn a_shell_on_port_4444_is_a_reverse_shell() {
        let mut d = Detector::default();
        d.connection(0.0, &process("bash"), &contact(None, 4444));
        assert_eq!(techniques(&mut d), ["T1059.004", "T1571"]);
    }

    #[test]
    fn an_ordinary_connection_raises_nothing() {
        let mut d = Detector::default();
        d.connection(
            0.0,
            &process("firefox"),
            &contact(Some("archlinux.org"), 443),
        );
        assert!(d.take_new().is_empty());
    }

    #[test]
    fn raises_each_finding_once() {
        let mut d = Detector::default();
        d.connection(0.0, &process("nc"), &contact(None, 9001));
        d.connection(1.0, &process("nc"), &contact(None, 9001));
        assert_eq!(techniques(&mut d), ["T1095", "T1090.003"]);
    }

    #[test]
    fn notices_masquerading_and_deleted_programs() {
        let mut d = Detector::default();
        let who = Subject {
            exe_deleted: true,
            ..process("kworker/0:2")
        };
        d.connection(0.0, &who, &contact(None, 443));
        assert_eq!(techniques(&mut d), ["T1070.004", "T1036"]);
    }

    #[test]
    fn curl_from_a_script_to_a_bare_address_fetches_tools() {
        let mut d = Detector::default();
        let who = Subject {
            parent: Some("sh"),
            ..process("curl")
        };
        d.connection(0.0, &who, &contact(None, 80));
        assert_eq!(techniques(&mut d), ["T1105"]);
    }

    #[test]
    fn tells_generated_domains_from_chosen_ones() {
        for host in [
            "xjwqkzptrvbnm.com",
            "qx7k2m9z4wpl.net",
            "a.b.xkcdqwrtzpsmn.co.uk",
        ] {
            assert!(is_generated(host), "{host}");
        }
        for host in [
            "archlinux.org",
            "githubusercontent.com",
            "cloudflareinsights.com",
            "msftconnecttest.com",
            "d1a2b3c4e5f6.cloudfront.net",
            "akamaitechnologies.com",
            "localhost",
        ] {
            assert!(!is_generated(host), "{host}");
        }
    }

    #[test]
    fn regular_check_ins_are_beaconing() {
        let mut d = Detector::default();
        let who = process("updater");
        for i in 0..BEACON_SAMPLES {
            d.connection(
                i as f64 * 30.0 + (i % 2) as f64,
                &who,
                &contact(Some("c2.example"), 443),
            );
        }
        assert_eq!(techniques(&mut d), ["T1071.001"]);
    }

    #[test]
    fn irregular_connections_are_not_beaconing() {
        let mut d = Detector::default();
        for at in [0.0, 12.0, 50.0, 55.0, 130.0, 200.0] {
            d.connection(at, &process("app"), &contact(Some("api.example"), 443));
        }
        assert!(d.take_new().is_empty());
    }

    #[test]
    fn uploads_to_drop_services_are_exfiltration() {
        let mut d = Detector::default();
        let post = |host: &str, path: &str| HttpMsg {
            method: "POST".into(),
            host: host.into(),
            path: path.into(),
            body_size: 512,
            ..HttpMsg::default()
        };
        d.request(
            &process("python3"),
            &post("discord.com", "/api/webhooks/1/abc"),
        );
        d.request(
            &process("python3"),
            &post("pastebin.com", "/api/api_post.php"),
        );
        d.request(
            &process("python3"),
            &post("discord.com", "/api/v9/messages"),
        );
        assert_eq!(techniques(&mut d), ["T1567.004", "T1567.003"]);
    }

    #[test]
    fn sending_machine_details_is_discovery() {
        let mut d = Detector::default();
        let msg = HttpMsg {
            method: "POST".into(),
            host: "telemetry.example".into(),
            findings: vec![Finding {
                kind: FindingKind::MachineId,
                place: "Body".into(),
                excerpt: "6a9a…".into(),
            }],
            ..HttpMsg::default()
        };
        d.request(&process("dotnet"), &msg);
        assert_eq!(techniques(&mut d), ["T1082"]);
    }

    #[test]
    fn a_downloaded_script_is_tool_transfer() {
        let mut d = Detector::default();
        let msg = HttpMsg {
            method: "GET".into(),
            host: "x.example".into(),
            path: "/install.sh?v=2".into(),
            ..HttpMsg::default()
        };
        d.request(&process("curl"), &msg);
        d.request(&process("firefox"), &msg);
        assert_eq!(techniques(&mut d), ["T1105"]);
    }

    #[test]
    fn large_one_sided_uploads_are_noted() {
        assert!(is_large_upload(60 << 20, 1 << 20));
        assert!(!is_large_upload(60 << 20, 30 << 20));
        assert!(!is_large_upload(1 << 20, 0));
    }
}
