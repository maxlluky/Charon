//! Types shared between the eBPF programs and the userspace daemon.
#![no_std]

/// Maximum number of plaintext bytes captured per TLS read/write call.
pub const TLS_MAX: usize = 4096;
/// Maximum number of DNS payload bytes forwarded to userspace.
pub const DNS_MAX: usize = 1024;

pub const EV_PROC: u32 = 1;
pub const EV_TLS: u32 = 2;
pub const EV_DNS: u32 = 3;

pub const DIR_OUT: u8 = 0;
pub const DIR_IN: u8 = 1;

pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

/// The socket has been closed; userspace removes the entry after reading it.
pub const CONN_CLOSED: u32 = 1;

/// Per-socket state, keyed by socket cookie in the `CONNS` map.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ConnInfo {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_pkts: u64,
    pub rx_pkts: u64,
    /// Remote address in network byte order. IPv4 uses only `addr[0]`.
    pub addr: [u32; 4],
    /// Owning process (thread group id); 0 if unknown.
    pub tgid: u32,
    /// Remote port in host byte order.
    pub port: u16,
    pub family: u8,
    pub proto: u8,
    /// Name of the thread that opened the connection.
    pub comm: [u8; 16],
    pub flags: u32,
    /// Packets and connection attempts denied by a block rule.
    pub dropped: u32,
}

impl ConnInfo {
    pub const fn zeroed() -> Self {
        Self {
            tx_bytes: 0,
            rx_bytes: 0,
            tx_pkts: 0,
            rx_pkts: 0,
            addr: [0; 4],
            tgid: 0,
            port: 0,
            family: 0,
            proto: 0,
            comm: [0; 16],
            flags: 0,
            dropped: 0,
        }
    }
}

/// A process called `exec` or opened a new socket.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProcEvent {
    pub kind: u32,
    pub tgid: u32,
}

/// Plaintext passed to or returned from a TLS library.
#[repr(C)]
pub struct TlsEvent {
    pub kind: u32,
    pub tgid: u32,
    /// Number of valid bytes in `data`.
    pub len: u32,
    /// Size of the original buffer, which may exceed `len`.
    pub total: u32,
    /// The library's connection handle (`SSL *`, `gnutls_session_t`,
    /// `PRFileDesc *`); with `tgid` it identifies the connection.
    pub conn: u64,
    pub dir: u8,
    pub _pad: [u8; 3],
    pub comm: [u8; 16],
    pub data: [u8; TLS_MAX],
}

pub const TLS_HEADER_LEN: usize = core::mem::offset_of!(TlsEvent, data);

/// Payload of a UDP datagram received from port 53.
#[repr(C)]
pub struct DnsEvent {
    pub kind: u32,
    pub len: u32,
    pub data: [u8; DNS_MAX],
}

/// Precedes every captured packet in the `PACKETS` ring buffer.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PacketHeader {
    /// Process the packet's socket belongs to.
    pub tgid: u32,
    /// Length of the packet, starting at its IP header.
    pub len: u32,
    /// Number of bytes that follow this header.
    pub cap: u32,
    pub _pad: u32,
    /// Monotonic clock (`CLOCK_MONOTONIC`), in nanoseconds.
    pub time_ns: u64,
}

pub const PACKET_HEADER_LEN: usize = core::mem::size_of::<PacketHeader>();

pub const DNS_HEADER_LEN: usize = core::mem::offset_of!(DnsEvent, data);

#[cfg(feature = "user")]
unsafe impl aya::Pod for ConnInfo {}
