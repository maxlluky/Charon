//! Reads the kernel's event ring buffer on its own thread, so block rules are
//! applied to new processes without waiting for the UI.

use std::{
    ffi::CStr,
    net::IpAddr,
    os::fd::AsFd as _,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::Sender,
    },
    time::{SystemTime, UNIX_EPOCH},
};

use aya::maps::{MapData, RingBuf};
use charon_common::{DNS_HEADER_LEN, EV_DNS, EV_PROC, EV_TLS, PACKET_HEADER_LEN, TLS_HEADER_LEN};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};

use crate::{blocker::Blocker, capture::Packet, dns};

pub(crate) enum Msg {
    /// A process started a new program or opened a socket.
    Proc(u32),
    Tls(TlsRecord),
    Dns(Vec<(IpAddr, String)>),
    /// A packet of a process that is being captured.
    Packet(Packet),
}

/// Plaintext passed to or returned from a TLS library.
#[derive(Clone, Debug)]
pub struct TlsRecord {
    pub tgid: u32,
    /// The TLS library's connection handle; unique per process while the
    /// connection lives.
    pub conn: u64,
    /// Thread name.
    pub comm: String,
    pub outgoing: bool,
    /// Size of the original buffer; `data` may be shorter.
    pub total: u32,
    pub data: Vec<u8>,
    /// Seconds since the Unix epoch.
    pub time: i64,
}

pub(crate) fn run(
    mut ring: RingBuf<MapData>,
    mut packets: RingBuf<MapData>,
    blocker: Arc<Blocker>,
    tx: Sender<Msg>,
    stop: Arc<AtomicBool>,
) {
    while !stop.load(Ordering::Relaxed) {
        // Wake up regularly to notice `stop`.
        let _ = poll(
            &mut [
                PollFd::new(ring.as_fd(), PollFlags::POLLIN),
                PollFd::new(packets.as_fd(), PollFlags::POLLIN),
            ],
            PollTimeout::from(200u8),
        );
        while let Some(item) = packets.next() {
            if let Some(packet) = decode_packet(&item)
                && tx.send(Msg::Packet(packet)).is_err()
            {
                return;
            }
        }
        while let Some(item) = ring.next() {
            let Some(msg) = decode(&item, &blocker) else {
                continue;
            };
            if tx.send(msg).is_err() {
                return;
            }
        }
    }
}

fn decode(data: &[u8], blocker: &Blocker) -> Option<Msg> {
    match u32_at(data, 0)? {
        EV_PROC => {
            let tgid = u32_at(data, 4)?;
            blocker.evaluate(tgid);
            Some(Msg::Proc(tgid))
        }
        EV_TLS => {
            let payload = data.get(TLS_HEADER_LEN..)?;
            let len = (u32_at(data, 8)? as usize).min(payload.len());
            Some(Msg::Tls(TlsRecord {
                tgid: u32_at(data, 4)?,
                total: u32_at(data, 12)?,
                conn: u64::from_ne_bytes(data.get(16..24)?.try_into().ok()?),
                outgoing: *data.get(24)? == charon_common::DIR_OUT,
                comm: cstr(data.get(28..44)?),
                data: payload[..len].to_vec(),
                time: unix_time(),
            }))
        }
        EV_DNS => {
            let payload = data.get(DNS_HEADER_LEN..)?;
            let len = (u32_at(data, 4)? as usize).min(payload.len());
            let names = dns::parse_response(&payload[..len]);
            (!names.is_empty()).then_some(Msg::Dns(names))
        }
        _ => None,
    }
}

fn decode_packet(data: &[u8]) -> Option<Packet> {
    let payload = data.get(PACKET_HEADER_LEN..)?;
    let cap = (u32_at(data, 8)? as usize).min(payload.len());
    Some(Packet {
        tgid: u32_at(data, 0)?,
        len: u32_at(data, 4)?,
        time_ns: u64::from_ne_bytes(data.get(16..24)?.try_into().ok()?),
        data: payload[..cap].to_vec(),
    })
}

/// Converts a NUL-padded kernel string.
pub(crate) fn cstr(bytes: &[u8]) -> String {
    match CStr::from_bytes_until_nul(bytes) {
        Ok(text) => text.to_string_lossy().into_owned(),
        Err(_) => String::from_utf8_lossy(bytes).into_owned(),
    }
}

fn unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

fn u32_at(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(data.get(off..off + 4)?.try_into().ok()?))
}

// The decoder above reads `TlsEvent` fields by offset.
const _: () = {
    use core::mem::offset_of;

    use charon_common::{PacketHeader, TlsEvent};
    assert!(offset_of!(PacketHeader, tgid) == 0);
    assert!(offset_of!(PacketHeader, len) == 4);
    assert!(offset_of!(PacketHeader, cap) == 8);
    assert!(offset_of!(PacketHeader, time_ns) == 16);
    assert!(PACKET_HEADER_LEN == 24);
    assert!(offset_of!(TlsEvent, tgid) == 4);
    assert!(offset_of!(TlsEvent, len) == 8);
    assert!(offset_of!(TlsEvent, total) == 12);
    assert!(offset_of!(TlsEvent, conn) == 16);
    assert!(offset_of!(TlsEvent, dir) == 24);
    assert!(offset_of!(TlsEvent, comm) == 28);
    assert!(TLS_HEADER_LEN == 44);
    assert!(DNS_HEADER_LEN == 8);
};
