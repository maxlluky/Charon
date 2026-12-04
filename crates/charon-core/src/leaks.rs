//! Finds data in outgoing requests that identifies this machine or its user,
//! or that grants access.

use std::{fs, path::Path};

use charon_proto::{Finding, FindingKind, HttpMsg};
use percent_encoding::percent_decode_str;
use regex::Regex;

/// Findings reported per request.
const MAX_FINDINGS: usize = 32;
/// Shortest name worth searching for; shorter ones match by accident.
const MIN_NAME_LEN: usize = 5;
/// Characters shown of a secret.
const SECRET_PREFIX: usize = 6;

/// Host names that say nothing about the machine.
const GENERIC_HOSTS: [&str; 5] = ["localhost", "archlinux", "linux", "desktop", "laptop"];
/// What firmware reports when the vendor set no serial number.
const NO_SERIAL: [&str; 6] = [
    "to be filled",
    "default string",
    "not specified",
    "system serial",
    "none",
    "0000000",
];
const CREDENTIAL_HEADERS: [&str; 6] = [
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "api-key",
];

pub struct Scanner {
    identifiers: Vec<(FindingKind, Regex)>,
    email: Regex,
    token: Regex,
    secret_param: Regex,
}

impl Scanner {
    /// A scanner that knows this machine's identifiers. Needs root to read
    /// the hardware serial numbers; without it they are not searched for.
    pub fn from_system() -> Self {
        let mut ids = Vec::new();
        let read = |path: &str| {
            fs::read_to_string(path)
                .unwrap_or_default()
                .trim()
                .to_owned()
        };

        ids.push((FindingKind::Hostname, read("/proc/sys/kernel/hostname")));
        ids.push((FindingKind::MachineId, read("/etc/machine-id")));
        for file in ["product_uuid", "product_serial", "board_serial"] {
            ids.push((
                FindingKind::Hardware,
                read(&format!("/sys/class/dmi/id/{file}")),
            ));
        }
        if let Ok(interfaces) = fs::read_dir("/sys/class/net") {
            for interface in interfaces.flatten() {
                let mac = read(&interface.path().join("address").to_string_lossy());
                ids.push((FindingKind::MacAddress, mac));
            }
        }
        for line in read("/etc/passwd").lines() {
            let fields: Vec<&str> = line.split(':').collect();
            let (Some(name), Some(uid), Some(home)) =
                (fields.first(), fields.get(2), fields.get(5))
            else {
                continue;
            };
            if uid
                .parse()
                .is_ok_and(|uid: u32| (1000..60000).contains(&uid))
            {
                ids.push((FindingKind::Username, (*name).to_owned()));
                if Path::new(home).is_absolute() && home.len() > 1 {
                    ids.push((FindingKind::HomePath, (*home).to_owned()));
                }
            }
        }
        Self::new(ids)
    }

    /// A scanner for the given identifiers. Values too short or too generic
    /// to be meaningful are left out.
    pub fn new(identifiers: impl IntoIterator<Item = (FindingKind, String)>) -> Self {
        let mut patterns: Vec<(FindingKind, String)> = identifiers
            .into_iter()
            .filter_map(|(kind, value)| Some((kind, pattern(kind, value.trim())?)))
            .collect();
        patterns.sort();
        patterns.dedup();
        let regex = |pattern: &str| Regex::new(pattern).expect("pattern is valid");
        Self {
            identifiers: patterns
                .iter()
                .filter_map(|(kind, pattern)| Some((*kind, Regex::new(pattern).ok()?)))
                .collect(),
            email: regex(r"[A-Za-z0-9._+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"),
            // JSON Web Tokens and common API key formats.
            token: regex(
                r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+|\b(?:gh[pousr]_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9_-]{20,}|AKIA[A-Z0-9]{16}|xox[abpr]-[A-Za-z0-9-]{10,})",
            ),
            secret_param: regex(
                r#"(?i)\b(access_token|refresh_token|id_token|api_?key|apikey|client_secret|secret|password|passwd|pwd|token)["']?\s*[=:]\s*["']?([^&"'\s,;}]{4,})"#,
            ),
        }
    }

    /// What `msg` gives away. Looks at the path, the headers and the
    /// captured beginning of the body.
    pub fn scan(&self, msg: &HttpMsg) -> Vec<Finding> {
        let mut found = Found::default();

        self.text(&mut found, "Path", &msg.path);
        for (name, value) in &msg.headers {
            let place = format!("Header {name}");
            if name == "cookie" {
                found.add(FindingKind::Cookie, &place, &shorten(value, 48));
            } else if CREDENTIAL_HEADERS.contains(&name.as_str()) {
                // Keep the scheme (`Bearer`, `Basic`) readable.
                let excerpt = match value.split_once(' ') {
                    Some((scheme, secret)) => format!("{scheme} {}", redact(secret)),
                    None => redact(value),
                };
                found.add(FindingKind::Credential, &place, &excerpt);
            }
            self.text(&mut found, &place, value);
        }
        self.text(&mut found, "Body", &String::from_utf8_lossy(&msg.body));

        found.0
    }

    /// Searches `text` as it is and with percent-encoding removed.
    fn text(&self, found: &mut Found, place: &str, text: &str) {
        self.plain(found, place, text);
        if text.contains('%') {
            let decoded = percent_decode_str(text).decode_utf8_lossy();
            if decoded != text {
                self.plain(found, place, &decoded);
            }
        }
    }

    fn plain(&self, found: &mut Found, place: &str, text: &str) {
        for (kind, regex) in &self.identifiers {
            if let Some(hit) = regex.find(text) {
                found.add(*kind, place, hit.as_str());
            }
        }
        for hit in self.email.find_iter(text).take(4) {
            if !is_file_name(hit.as_str()) {
                found.add(FindingKind::Email, place, hit.as_str());
            }
        }
        for hit in self.token.find_iter(text).take(4) {
            found.add(FindingKind::Credential, place, &redact(hit.as_str()));
        }
        for hit in self.secret_param.captures_iter(text).take(4) {
            let excerpt = format!("{}={}", &hit[1], redact(&hit[2]));
            found.add(FindingKind::Credential, place, &excerpt);
        }
    }
}

#[derive(Default)]
struct Found(Vec<Finding>);

impl Found {
    fn add(&mut self, kind: FindingKind, place: &str, excerpt: &str) {
        let finding = Finding {
            kind,
            place: place.to_owned(),
            excerpt: excerpt.to_owned(),
        };
        if self.0.len() < MAX_FINDINGS && !self.0.contains(&finding) {
            self.0.push(finding);
        }
    }
}

/// The search pattern for an identifier, or `None` if it is not worth
/// searching for.
fn pattern(kind: FindingKind, value: &str) -> Option<String> {
    let lower = value.to_lowercase();
    match kind {
        FindingKind::Hostname | FindingKind::Username => {
            let generic = GENERIC_HOSTS.contains(&lower.as_str()) || lower == "nobody";
            (value.len() >= MIN_NAME_LEN && !generic)
                .then(|| format!(r"(?i)\b{}\b", regex::escape(value)))
        }
        FindingKind::HomePath => Some(regex::escape(value)),
        FindingKind::MachineId | FindingKind::Hardware => {
            let hex: String = lower.chars().filter(|c| *c != '-').collect();
            if hex.len() == 32 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
                if hex.chars().all(|c| c == '0') {
                    return None;
                }
                // Also as a UUID, with dashes.
                let groups = [
                    &hex[..8],
                    &hex[8..12],
                    &hex[12..16],
                    &hex[16..20],
                    &hex[20..],
                ];
                return Some(format!("(?i){}", groups.join("-?")));
            }
            let placeholder = NO_SERIAL.iter().any(|p| lower.contains(p));
            (value.len() >= 6 && !placeholder).then(|| format!("(?i){}", regex::escape(value)))
        }
        FindingKind::MacAddress => {
            let octets: Vec<&str> = lower.split(':').collect();
            let real = octets.len() == 6
                && octets.iter().all(|o| o.len() == 2)
                && octets.iter().any(|o| *o != "00");
            real.then(|| format!("(?i){}", octets.join("[:-]?")))
        }
        FindingKind::Email | FindingKind::Credential | FindingKind::Cookie => None,
    }
}

/// `logo@2x.png` looks like an e-mail address but is none.
fn is_file_name(text: &str) -> bool {
    const EXTENSIONS: [&str; 10] = [
        "png", "jpg", "jpeg", "gif", "svg", "webp", "css", "js", "ico", "woff2",
    ];
    text.rsplit_once('.')
        .is_some_and(|(_, ext)| EXTENSIONS.contains(&ext.to_lowercase().as_str()))
}

fn redact(secret: &str) -> String {
    let shown: String = secret.chars().take(SECRET_PREFIX).collect();
    format!("{shown}… ({} chars)", secret.chars().count())
}

fn shorten(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_owned()
    } else {
        let shown: String = text.chars().take(max).collect();
        format!("{shown}…")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scanner() -> Scanner {
        Scanner::new([
            (FindingKind::Hostname, "laptop-ada".to_owned()),
            (FindingKind::Username, "max".to_owned()),
            (FindingKind::HomePath, "/home/ada".to_owned()),
            (
                FindingKind::MachineId,
                "0123456789abcdef0123456789abcdef".to_owned(),
            ),
            (FindingKind::MacAddress, "02:00:5e:10:00:01".to_owned()),
            (FindingKind::MacAddress, "00:00:00:00:00:00".to_owned()),
            (FindingKind::Hardware, "To Be Filled By O.E.M.".to_owned()),
        ])
    }

    fn kinds(msg: &HttpMsg) -> Vec<FindingKind> {
        let mut kinds: Vec<_> = scanner().scan(msg).iter().map(|f| f.kind).collect();
        kinds.sort();
        kinds.dedup();
        kinds
    }

    fn msg(path: &str, headers: &[(&str, &str)], body: &str) -> HttpMsg {
        HttpMsg {
            path: path.to_owned(),
            headers: headers
                .iter()
                .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
                .collect(),
            body: body.as_bytes().to_vec(),
            ..HttpMsg::default()
        }
    }

    #[test]
    fn finds_machine_identifiers() {
        let body = r#"{"host":"Laptop-Ada","id":"01234567-89ab-cdef-0123-456789abcdef","mac":"02-00-5E-10-00-01","cwd":"/home/ada/src"}"#;
        assert_eq!(
            kinds(&msg("/telemetry", &[], body)),
            [
                FindingKind::Hostname,
                FindingKind::MachineId,
                FindingKind::MacAddress,
                FindingKind::HomePath,
            ]
        );
    }

    #[test]
    fn ordinary_requests_are_clean() {
        let headers = [
            ("cache-control", "max-age=0"),
            ("user-agent", "curl/8.0"),
            ("accept", "*/*"),
        ];
        assert!(kinds(&msg("/img/logo@2x.png?max=3", &headers, "")).is_empty());
    }

    #[test]
    fn finds_credentials_and_shortens_them() {
        let headers = [
            ("authorization", "Bearer abcdefghijklmnop"),
            ("cookie", "sid=1"),
        ];
        let msg = msg(
            "/login?user=a%40example.org&api_key=sup3rs3cret",
            &headers,
            "",
        );
        assert_eq!(
            kinds(&msg),
            [
                FindingKind::Email,
                FindingKind::Credential,
                FindingKind::Cookie
            ]
        );
        let findings = scanner().scan(&msg);
        assert!(findings.iter().all(|f| !f.excerpt.contains("sup3rs3cret")));
        assert!(findings.iter().all(|f| !f.excerpt.contains("ghijklmnop")));
        assert!(findings.iter().any(|f| f.excerpt == "a@example.org"));
    }
}
