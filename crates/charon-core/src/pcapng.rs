//! The few pcapng blocks a capture of one process needs: a header, packets,
//! and TLS secrets, which Wireshark uses to decrypt the capture by itself.
//!
//! Format: <https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-02.html>.
//! Blocks are written in host byte order, as the header announces.

use std::{
    io::{self, Read, Write},
    time::Duration,
};

const SECTION_HEADER: u32 = 0x0A0D_0D0A;
const INTERFACE_DESCRIPTION: u32 = 1;
const ENHANCED_PACKET: u32 = 6;
const DECRYPTION_SECRETS: u32 = 0x0A;
const BYTE_ORDER_MAGIC: u32 = 0x1A2B_3C4D;
/// Secrets in the format of `SSLKEYLOGFILE`.
const TLS_KEY_LOG: u32 = 0x544C_534B;
/// Packets start at the IP header.
const LINKTYPE_RAW: u16 = 101;

/// Section and interface header: the start of every file.
pub fn header(snaplen: u32) -> Vec<u8> {
    let mut out = Vec::new();
    let mut section = Vec::new();
    section.extend_from_slice(&BYTE_ORDER_MAGIC.to_ne_bytes());
    section.extend_from_slice(&1u16.to_ne_bytes()); // version 1.0
    section.extend_from_slice(&0u16.to_ne_bytes());
    section.extend_from_slice(&(-1i64).to_ne_bytes()); // section length unknown
    block(&mut out, SECTION_HEADER, &[&section]).expect("writing to a Vec");

    let mut interface = Vec::new();
    interface.extend_from_slice(&LINKTYPE_RAW.to_ne_bytes());
    interface.extend_from_slice(&0u16.to_ne_bytes());
    interface.extend_from_slice(&snaplen.to_ne_bytes());
    block(&mut out, INTERFACE_DESCRIPTION, &[&interface]).expect("writing to a Vec");
    out
}

/// One packet; `time` since the Unix epoch, in microseconds as the interface
/// header leaves it at the default resolution.
pub fn write_packet(out: &mut impl Write, time: Duration, len: u32, data: &[u8]) -> io::Result<()> {
    let micros = u64::try_from(time.as_micros()).unwrap_or(u64::MAX);
    let captured = u32::try_from(data.len()).unwrap_or(u32::MAX);
    let mut fields = [0u8; 20];
    // Interface 0, then the timestamp's high and low halves.
    fields[4..8].copy_from_slice(&((micros >> 32) as u32).to_ne_bytes());
    fields[8..12].copy_from_slice(&(micros as u32).to_ne_bytes());
    fields[12..16].copy_from_slice(&captured.to_ne_bytes());
    fields[16..20].copy_from_slice(&len.to_ne_bytes());
    block(out, ENHANCED_PACKET, &[&fields, data])
}

/// TLS secrets as `SSLKEYLOGFILE` lines.
pub fn write_secrets(out: &mut impl Write, key_log: &[u8]) -> io::Result<()> {
    let mut fields = [0u8; 8];
    fields[..4].copy_from_slice(&TLS_KEY_LOG.to_ne_bytes());
    let len = u32::try_from(key_log.len()).map_err(io::Error::other)?;
    fields[4..].copy_from_slice(&len.to_ne_bytes());
    block(out, DECRYPTION_SECRETS, &[&fields, key_log])
}

/// Blocks looked at before the first packet; secrets come before packets.
const MAX_LEADING_BLOCKS: usize = 16;
/// Blocks before the packets are small, except a secrets block, which holds
/// up to the key log's 16 MiB; larger ones mean a foreign file.
const MAX_LEADING_BLOCK: u64 = 16 * 1024 * 1024 + 64;

/// Number of TLS secrets in a capture's decryption secrets blocks before its
/// first packet, wherever among the leading blocks they sit. Returns 0 for
/// files in another byte order or with implausible lengths: the service reads
/// these as root at startup and must not stall on them.
pub fn count_secrets(file: &mut impl Read) -> io::Result<u64> {
    let mut secrets = 0;
    for index in 0..MAX_LEADING_BLOCKS {
        let mut head = [0u8; 8];
        match file.read_exact(&mut head) {
            Ok(()) => {}
            // A file with secrets but no packets yet ends here.
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof && index > 0 => break,
            Err(err) => return Err(err),
        }
        let kind = u32::from_ne_bytes(head[..4].try_into().expect("4 bytes"));
        let total = u64::from(u32::from_ne_bytes(head[4..].try_into().expect("4 bytes")));
        if !(12..=MAX_LEADING_BLOCK).contains(&total) || (index == 0 && kind != SECTION_HEADER) {
            return Ok(0);
        }
        let mut body = file.take(total - 8);
        match kind {
            SECTION_HEADER => {
                let mut magic = [0u8; 4];
                body.read_exact(&mut magic)?;
                if u32::from_ne_bytes(magic) != BYTE_ORDER_MAGIC {
                    return Ok(0);
                }
            }
            DECRYPTION_SECRETS => {
                let mut fields = [0u8; 8];
                body.read_exact(&mut fields)?;
                // Only the secrets themselves: padding and the trailing length follow.
                let len = u64::from(u32::from_ne_bytes(fields[4..].try_into().expect("4 bytes")));
                if u32::from_ne_bytes(fields[..4].try_into().expect("4 bytes")) == TLS_KEY_LOG {
                    secrets += count_lines(&mut (&mut body).take(len))?;
                }
            }
            ENHANCED_PACKET => break,
            _ => {}
        }
        io::copy(&mut body, &mut io::sink())?;
    }
    Ok(secrets)
}

/// Secrets in what is left of `reader`, a key log: lines with content that
/// are not comments, the last one with or without a newline. Read in pieces,
/// not held in memory.
fn count_lines(reader: &mut impl Read) -> io::Result<u64> {
    let mut buffer = [0u8; 8192];
    let mut lines = 0;
    let mut start = true;
    let mut counts = false;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            return Ok(lines + u64::from(counts));
        }
        for &byte in &buffer[..read] {
            match byte {
                b'\n' => {
                    lines += u64::from(counts);
                    start = true;
                    counts = false;
                }
                b'#' if start => start = false, // a comment: counts stays false
                b' ' | b'\t' | b'\r' => {}
                _ => {
                    if start {
                        counts = true;
                    }
                    start = false;
                }
            }
        }
    }
}

/// Type, length, body padded to four bytes, length again.
fn block(out: &mut impl Write, kind: u32, parts: &[&[u8]]) -> io::Result<()> {
    let body: usize = parts.iter().map(|p| p.len()).sum();
    let padding = (4 - body % 4) % 4;
    let total = u32::try_from(12 + body + padding).map_err(io::Error::other)?;
    out.write_all(&kind.to_ne_bytes())?;
    out.write_all(&total.to_ne_bytes())?;
    for part in parts {
        out.write_all(part)?;
    }
    out.write_all(&[0; 3][..padding])?;
    out.write_all(&total.to_ne_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Splits a file into (type, body) pairs, checking each block's frame.
    fn blocks(mut file: &[u8]) -> Vec<(u32, Vec<u8>)> {
        let word = |b: &[u8], at: usize| u32::from_ne_bytes(b[at..at + 4].try_into().unwrap());
        let mut found = Vec::new();
        while !file.is_empty() {
            let total = word(file, 4) as usize;
            assert_eq!(total % 4, 0);
            assert_eq!(word(file, total - 4) as usize, total, "trailing length");
            found.push((word(file, 0), file[8..total - 4].to_vec()));
            file = &file[total..];
        }
        found
    }

    #[test]
    fn writes_framed_padded_blocks() {
        let mut file = header(65536);
        write_packet(
            &mut file,
            Duration::from_micros(0x1_0000_0002),
            60,
            &[0x45; 5],
        )
        .unwrap();
        write_secrets(&mut file, b"CLIENT_RANDOM aa bb\n").unwrap();

        let blocks = blocks(&file);
        let kinds: Vec<u32> = blocks.iter().map(|b| b.0).collect();
        assert_eq!(
            kinds,
            [
                SECTION_HEADER,
                INTERFACE_DESCRIPTION,
                ENHANCED_PACKET,
                DECRYPTION_SECRETS
            ]
        );

        let packet = &blocks[2].1;
        assert_eq!(&packet[4..8], &1u32.to_ne_bytes(), "timestamp, high half");
        assert_eq!(&packet[8..12], &2u32.to_ne_bytes(), "timestamp, low half");
        assert_eq!(&packet[12..16], &5u32.to_ne_bytes(), "captured length");
        assert_eq!(&packet[16..20], &60u32.to_ne_bytes(), "original length");
        assert_eq!(&packet[20..25], &[0x45; 5]);

        let mut secret_first = header(65536);
        write_secrets(&mut secret_first, b"A b c\nB d e\n").unwrap();
        write_packet(&mut secret_first, Duration::ZERO, 1, &[0]).unwrap();
        assert_eq!(count_secrets(&mut secret_first.as_slice()).unwrap(), 2);
        assert_eq!(count_secrets(&mut header(65536).as_slice()).unwrap_or(0), 0);

        // Secrets right after the section header, as editcap writes them.
        let mut injected = header(65536)[..28].to_vec();
        write_secrets(&mut injected, b"A b c\n").unwrap();
        injected.extend_from_slice(&header(65536)[28..]);
        write_packet(&mut injected, Duration::ZERO, 1, &[0]).unwrap();
        assert_eq!(count_secrets(&mut injected.as_slice()).unwrap(), 1);

        // Only the secrets count: a trailing length of 0x0a00 is no extra line.
        let mut padded = header(65536);
        write_secrets(
            &mut padded,
            &b"x"
                .repeat(2539)
                .into_iter()
                .chain(*b"\n")
                .collect::<Vec<u8>>(),
        )
        .unwrap();
        assert_eq!(
            u32::from_ne_bytes(padded[48 + 4..48 + 8].try_into().unwrap()),
            0x0A00
        );
        assert_eq!(count_secrets(&mut padded.as_slice()).unwrap(), 1);

        // Comments and blank lines are not secrets; a last line without newline is.
        let mut commented = header(65536);
        write_secrets(
            &mut commented,
            b"# SSL/TLS secrets log file\n\nA b c\nB d e",
        )
        .unwrap();
        assert_eq!(count_secrets(&mut commented.as_slice()).unwrap(), 2);

        // Another byte order is not read.
        let mut foreign = header(65536);
        foreign[8..12].copy_from_slice(&BYTE_ORDER_MAGIC.swap_bytes().to_ne_bytes());
        assert_eq!(count_secrets(&mut foreign.as_slice()).unwrap(), 0);

        let secrets = &blocks[3].1;
        assert_eq!(&secrets[..4], &TLS_KEY_LOG.to_ne_bytes());
        assert_eq!(&secrets[8..28], b"CLIENT_RANDOM aa bb\n");
    }
}
