//! Display formatting shared by the terminal and the graphical front end.

use chrono::{DateTime, Local};

pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

pub fn rate(per_sec: f64) -> String {
    if per_sec < 0.5 {
        "–".to_owned()
    } else {
        format!("{}/s", bytes(per_sec.round() as u64))
    }
}

pub fn proto(number: u8) -> String {
    match number {
        6 => "TCP".to_owned(),
        17 => "UDP".to_owned(),
        other => other.to_string(),
    }
}

/// Local wall-clock time of a Unix timestamp.
pub fn clock(time: i64) -> String {
    match DateTime::from_timestamp(time, 0) {
        Some(utc) => utc.with_timezone(&Local).format("%H:%M:%S").to_string(),
        None => "??:??:??".to_owned(),
    }
}

/// Header line of a captured TLS read or write.
pub fn tls_header(outgoing: bool, time: i64, total: u32, captured: usize, comm: &str) -> String {
    let arrow = if outgoing { "→ sent" } else { "← received" };
    let mut header = format!(
        "{} {arrow} · {} · {comm}",
        clock(time),
        bytes(u64::from(total))
    );
    if total as usize > captured {
        header.push_str(&format!(" · first {} captured", bytes(captured as u64)));
    }
    header
}

/// Payload as display lines: text if it is mostly printable, otherwise a hex
/// dump of its beginning. Text lines are wrapped at `width` characters.
pub fn payload_lines(data: &[u8], width: usize) -> Vec<String> {
    if is_text(data) {
        text_lines(data, width)
    } else {
        hex_lines(data)
    }
}

fn is_text(data: &[u8]) -> bool {
    let text = String::from_utf8_lossy(data);
    let total = text.chars().count().max(1);
    let odd = text
        .chars()
        .filter(|&c| c == char::REPLACEMENT_CHARACTER || (c.is_control() && !"\r\n\t".contains(c)))
        .count();
    odd * 100 / total < 15
}

fn text_lines(data: &[u8], width: usize) -> Vec<String> {
    let text = String::from_utf8_lossy(data);
    let mut lines = Vec::new();
    for line in text.lines() {
        let clean: Vec<char> = line
            .chars()
            .map(|c| match c {
                '\t' => ' ',
                c if c.is_control() || c == char::REPLACEMENT_CHARACTER => '·',
                c => c,
            })
            .collect();
        if clean.is_empty() {
            lines.push(String::new());
        }
        for chunk in clean.chunks(width.max(1)) {
            lines.push(chunk.iter().collect());
        }
    }
    lines
}

fn hex_lines(data: &[u8]) -> Vec<String> {
    const SHOWN: usize = 64;
    let mut lines: Vec<String> = data[..data.len().min(SHOWN)]
        .chunks(16)
        .map(|chunk| {
            let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
            let ascii: String = chunk
                .iter()
                .map(|&b| {
                    if b.is_ascii_graphic() || b == b' ' {
                        b as char
                    } else {
                        '·'
                    }
                })
                .collect();
            format!("  {:<47}  {ascii}", hex.join(" "))
        })
        .collect();
    if data.len() > SHOWN {
        lines.push(format!("  … binary, {} more bytes", data.len() - SHOWN));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_sizes() {
        assert_eq!(bytes(0), "0 B");
        assert_eq!(bytes(1023), "1023 B");
        assert_eq!(bytes(1536), "1.5 KB");
        assert_eq!(bytes(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(rate(0.0), "–");
        assert_eq!(rate(2048.0), "2.0 KB/s");
    }

    #[test]
    fn tells_text_from_binary() {
        assert!(is_text(b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"));
        assert!(is_text("{\"city\": \"São Paulo\"}".as_bytes()));
        assert!(!is_text(&[
            0x00, 0x00, 0x12, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff
        ]));
    }

    #[test]
    fn wraps_and_cleans_text() {
        let lines = text_lines(b"abcdef\r\n\r\nx\x01y", 4);
        assert_eq!(lines, ["abcd", "ef", "", "x·y"]);
    }

    #[test]
    fn hex_dump_is_bounded() {
        let lines = hex_lines(&[0xab; 100]);
        assert_eq!(lines.len(), 5);
        assert!(lines[0].trim_start().starts_with("ab ab"));
        assert!(lines[4].contains("36 more bytes"));
    }

    #[test]
    fn events_round_trip_as_json_lines() {
        let event = crate::Event::Tls(crate::TlsMsg {
            pid: 7,
            comm: "curl".to_owned(),
            outgoing: true,
            total: 3,
            time: 0,
            data: vec![0x00, 0x7f, 0xff],
        });
        let json = serde_json::to_string(&event).unwrap();
        assert!(
            json.contains(r#""t":"tls""#) && json.contains(r#""data":"007fff""#),
            "{json}"
        );
        assert!(!json.contains('\n'));
        let crate::Event::Tls(back) = serde_json::from_str(&json).unwrap() else {
            panic!("wrong variant");
        };
        assert_eq!(back.data, [0x00, 0x7f, 0xff]);

        let cmd: crate::Command =
            serde_json::from_str(r#"{"cmd":"toggle_block","exe":"/usr/bin/curl"}"#).unwrap();
        assert!(matches!(cmd, crate::Command::ToggleBlock { exe } if exe == "/usr/bin/curl"));
    }
}
