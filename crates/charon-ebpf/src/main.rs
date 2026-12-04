//! Kernel side of Charon.
//!
//! * `cgroup/connect*`, `cgroup/sendmsg*`: attribute sockets to processes and
//!   deny new connections of blocked processes.
//! * `cgroup_skb`: count bytes per socket and drop packets of blocked processes.
//! * `cgroup/sock_release`: mark closed sockets.
//! * `sched_process_exec`: tell userspace about new program images.
//! * uprobes on TLS libraries: copy plaintext before encryption / after decryption.
#![no_std]
#![no_main]

use core::ffi::c_void;

use aya_ebpf::{
    EbpfContext as _,
    bindings::__sk_buff,
    helpers::{
        bpf_get_current_pid_tgid, bpf_probe_read_user,
        generated::{self as sys},
    },
    macros::{cgroup_skb, cgroup_sock, cgroup_sock_addr, map, tracepoint, uprobe, uretprobe},
    maps::{HashMap, LruHashMap, RingBuf},
    programs::{
        ProbeContext, RetProbeContext, SkBuffContext, SockAddrContext, SockContext,
        TracePointContext,
    },
};
use charon_common::{
    AF_INET, AF_INET6, CONN_CLOSED, ConnInfo, DIR_IN, DIR_OUT, DNS_MAX, DnsEvent, EV_DNS, EV_PROC,
    EV_TLS, IPPROTO_UDP, PacketHeader, ProcEvent, TLS_MAX, TlsEvent,
};

const ALLOW: i32 = 1;
const DENY: i32 = 0;

/// Sockets by cookie.
#[map]
static CONNS: LruHashMap<u64, ConnInfo> = LruHashMap::with_max_entries(16384, 0);

/// Thread group ids whose traffic is denied. Maintained by userspace.
#[map]
static BLOCKED: HashMap<u32, u8> = HashMap::with_max_entries(8192, 0);

/// Events for userspace: `ProcEvent`, `TlsEvent`, `DnsEvent`.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(8 * 1024 * 1024, 0);

/// Thread group ids whose packets are copied to `PACKETS`. Maintained by
/// userspace.
#[map]
static CAPTURE: HashMap<u32, u8> = HashMap::with_max_entries(4096, 0);

/// Captured packets: a `PacketHeader`, then the packet from its IP header on.
#[map]
static PACKETS: RingBuf = RingBuf::with_byte_size(32 * 1024 * 1024, 0);

/// Arguments of an in-flight TLS read, by thread.
#[map]
static READS: LruHashMap<u64, ReadArgs> = LruHashMap::with_max_entries(4096, 0);

#[repr(C)]
#[derive(Clone, Copy)]
struct ReadArgs {
    conn: u64,
    buf: u64,
    /// Where the callee stores the number of bytes read, or 0 if it returns it.
    len_ptr: u64,
}

#[inline(always)]
fn current_tgid() -> u32 {
    (bpf_get_current_pid_tgid() >> 32) as u32
}

#[inline(always)]
fn is_blocked(tgid: u32) -> bool {
    tgid != 0 && BLOCKED.get_ptr(&tgid).is_some()
}

#[inline(always)]
fn emit_proc(tgid: u32) {
    if let Some(mut e) = EVENTS.reserve::<ProcEvent>(0) {
        e.write(ProcEvent {
            kind: EV_PROC,
            tgid,
        });
        e.submit(0);
    }
}

// ---------------------------------------------------------------------------
// Socket attribution and connection blocking
// ---------------------------------------------------------------------------

#[cgroup_sock_addr(connect4)]
pub fn connect4(ctx: SockAddrContext) -> i32 {
    sock_addr(&ctx, false)
}

#[cgroup_sock_addr(connect6)]
pub fn connect6(ctx: SockAddrContext) -> i32 {
    sock_addr(&ctx, true)
}

#[cgroup_sock_addr(sendmsg4)]
pub fn sendmsg4(ctx: SockAddrContext) -> i32 {
    sock_addr(&ctx, false)
}

#[cgroup_sock_addr(sendmsg6)]
pub fn sendmsg6(ctx: SockAddrContext) -> i32 {
    sock_addr(&ctx, true)
}

#[inline(always)]
fn sock_addr(ctx: &SockAddrContext, v6: bool) -> i32 {
    let sa = ctx.sock_addr;
    let cookie = unsafe { sys::bpf_get_socket_cookie(sa.cast()) };
    let tgid = current_tgid();
    let blocked = is_blocked(tgid);

    let (addr, family) = unsafe {
        if v6 {
            let ip = &(*sa).user_ip6;
            ([ip[0], ip[1], ip[2], ip[3]], AF_INET6)
        } else {
            ([(*sa).user_ip4, 0, 0, 0], AF_INET)
        }
    };
    let port = u16::from_be(unsafe { (*sa).user_port } as u16);
    let proto = unsafe { (*sa).protocol } as u8;

    let changed = match CONNS.get_ptr_mut(&cookie) {
        Some(c) => unsafe {
            let changed = (*c).tgid != tgid;
            (*c).addr = addr;
            (*c).port = port;
            (*c).family = family;
            (*c).proto = proto;
            (*c).tgid = tgid;
            if blocked {
                (*c).dropped += 1;
            }
            changed
        },
        None => {
            let mut info = ConnInfo::zeroed();
            info.addr = addr;
            info.port = port;
            info.family = family;
            info.proto = proto;
            info.tgid = tgid;
            info.dropped = blocked as u32;
            unsafe {
                sys::bpf_get_current_comm(info.comm.as_mut_ptr().cast(), 16);
            }
            let _ = CONNS.insert(&cookie, &info, 0);
            true
        }
    };
    if changed {
        emit_proc(tgid);
    }

    if blocked { DENY } else { ALLOW }
}

#[cgroup_sock(sock_release)]
pub fn sock_release(ctx: SockContext) -> i32 {
    let cookie = unsafe { sys::bpf_get_socket_cookie(ctx.sock.cast()) };
    if let Some(c) = CONNS.get_ptr_mut(&cookie) {
        unsafe { (*c).flags |= CONN_CLOSED };
    }
    ALLOW
}

#[tracepoint]
pub fn sched_process_exec(_ctx: TracePointContext) -> u32 {
    emit_proc(current_tgid());
    0
}

// ---------------------------------------------------------------------------
// Byte accounting and packet blocking
// ---------------------------------------------------------------------------

#[cgroup_skb(egress)]
pub fn egress(ctx: SkBuffContext) -> i32 {
    account(&ctx, true)
}

#[cgroup_skb(ingress)]
pub fn ingress(ctx: SkBuffContext) -> i32 {
    account(&ctx, false)
}

#[inline(always)]
fn account(ctx: &SkBuffContext, out: bool) -> i32 {
    let skb: *mut __sk_buff = ctx.as_ptr().cast();
    let cookie = unsafe { sys::bpf_get_socket_cookie(skb.cast()) };
    if cookie == 0 {
        return ALLOW;
    }
    let len = unsafe { (*skb).len } as u64;

    if let Some(c) = CONNS.get_ptr_mut(&cookie) {
        unsafe {
            if is_blocked((*c).tgid) {
                (*c).dropped += 1;
                return DENY;
            }
            if out {
                (*c).tx_bytes += len;
                (*c).tx_pkts += 1;
            } else {
                (*c).rx_bytes += len;
                (*c).rx_pkts += 1;
            }
        }
        return ALLOW;
    }

    // A socket we have not seen in connect/sendmsg: it was opened before Charon
    // started or accepted from a listener. The owner is resolved in userspace.
    let mut info = ConnInfo::zeroed();
    let family = unsafe { (*skb).family };
    let proto: Result<u8, _> = if family == AF_INET as u32 {
        info.addr[0] = unsafe { (*skb).remote_ip4 };
        ctx.load(9)
    } else if family == AF_INET6 as u32 {
        unsafe {
            let ip = &(*skb).remote_ip6;
            info.addr = [ip[0], ip[1], ip[2], ip[3]];
        }
        ctx.load(6)
    } else {
        return ALLOW;
    };
    info.family = family as u8;
    info.proto = proto.unwrap_or(0);
    info.port = u16::from_be(unsafe { (*skb).remote_port } as u16);
    if out {
        info.tx_bytes = len;
        info.tx_pkts = 1;
    } else {
        info.rx_bytes = len;
        info.rx_pkts = 1;
    }
    let _ = CONNS.insert(&cookie, &info, 0);
    ALLOW
}

// ---------------------------------------------------------------------------
// DNS responses (to show host names instead of addresses)
// ---------------------------------------------------------------------------

#[cgroup_skb(ingress)]
pub fn dns_ingress(ctx: SkBuffContext) -> i32 {
    dns(&ctx);
    ALLOW
}

#[inline(always)]
fn dns(ctx: &SkBuffContext) {
    let skb: *mut __sk_buff = ctx.as_ptr().cast();
    let family = unsafe { (*skb).family };
    let (proto, l4): (Result<u8, _>, u32) = if family == AF_INET as u32 {
        let Ok(vihl) = ctx.load::<u8>(0) else {
            return;
        };
        (ctx.load(9), ((vihl & 0x0f) as u32) * 4)
    } else if family == AF_INET6 as u32 {
        (ctx.load(6), 40)
    } else {
        return;
    };
    if proto != Ok(IPPROTO_UDP) {
        return;
    }
    let Ok(sport) = ctx.load::<u16>(l4 as usize) else {
        return;
    };
    if u16::from_be(sport) != 53 {
        return;
    }

    let off = l4 + 8;
    let total = unsafe { (*skb).len };
    if total <= off {
        return;
    }
    // The verifier needs to see the bound on the length itself. Without the
    // barrier the compiler folds the clamp into the subtraction and the
    // verifier is left with a possibly negative value.
    let len = core::hint::black_box(total - off).min(DNS_MAX as u32 - 1) & (DNS_MAX as u32 - 1);
    if len == 0 {
        return;
    }

    let Some(mut e) = EVENTS.reserve::<DnsEvent>(0) else {
        return;
    };
    let p = e.as_mut_ptr();
    let ok = unsafe {
        (*p).kind = EV_DNS;
        (*p).len = len;
        sys::bpf_skb_load_bytes(skb.cast(), off, (*p).data.as_mut_ptr().cast(), len) == 0
    };
    if ok {
        e.submit(0);
    } else {
        e.discard(0);
    }
}

// ---------------------------------------------------------------------------
// Packet capture per process (attached only while a capture runs)
// ---------------------------------------------------------------------------

#[cgroup_skb(egress)]
pub fn capture_egress(ctx: SkBuffContext) -> i32 {
    capture(&ctx);
    ALLOW
}

#[cgroup_skb(ingress)]
pub fn capture_ingress(ctx: SkBuffContext) -> i32 {
    capture(&ctx);
    ALLOW
}

#[repr(C)]
struct Packet<const N: usize> {
    head: PacketHeader,
    data: [u8; N],
}

#[inline(always)]
fn capture(ctx: &SkBuffContext) {
    let skb: *mut __sk_buff = ctx.as_ptr().cast();
    let cookie = unsafe { sys::bpf_get_socket_cookie(skb.cast()) };
    let Some(conn) = CONNS.get_ptr(&cookie) else {
        return;
    };
    let tgid = unsafe { (*conn).tgid };
    if tgid == 0 || CAPTURE.get_ptr(&tgid).is_none() {
        return;
    }
    // The ring buffer hands out fixed sizes, so pick the smallest that fits.
    // Packets can exceed the MTU: segmentation happens after this point.
    let len = unsafe { (*skb).len };
    if len <= 128 {
        copy_packet::<128>(skb, tgid, len);
    } else if len <= 2048 {
        copy_packet::<2048>(skb, tgid, len);
    } else if len <= 16384 {
        copy_packet::<16384>(skb, tgid, len);
    } else {
        copy_packet::<65536>(skb, tgid, len);
    }
}

#[inline(always)]
fn copy_packet<const N: usize>(skb: *mut __sk_buff, tgid: u32, len: u32) {
    // The barrier keeps the bound where the verifier can see it.
    let cap = core::hint::black_box(len).min(N as u32);
    if cap == 0 {
        return;
    }
    let Some(mut e) = PACKETS.reserve::<Packet<N>>(0) else {
        return;
    };
    let p = e.as_mut_ptr();
    let ok = unsafe {
        (*p).head = PacketHeader {
            tgid,
            len,
            cap,
            _pad: 0,
            time_ns: sys::bpf_ktime_get_ns(),
        };
        sys::bpf_skb_load_bytes(skb.cast(), 0, (*p).data.as_mut_ptr().cast(), cap) == 0
    };
    if ok {
        e.submit(0);
    } else {
        e.discard(0);
    }
}

// ---------------------------------------------------------------------------
// TLS plaintext
// ---------------------------------------------------------------------------

#[inline(always)]
fn emit_tls(dir: u8, conn: u64, buf: u64, len: u32) {
    if buf == 0 || len == 0 || len > i32::MAX as u32 {
        return;
    }
    let Some(mut e) = EVENTS.reserve::<TlsEvent>(0) else {
        return;
    };
    let p = e.as_mut_ptr();
    let mut n = len;
    if n > TLS_MAX as u32 {
        n = TLS_MAX as u32;
    }
    let ok = unsafe {
        (*p).kind = EV_TLS;
        (*p).tgid = current_tgid();
        (*p).len = n;
        (*p).total = len;
        (*p).conn = conn;
        (*p).dir = dir;
        (*p)._pad = [0; 3];
        sys::bpf_get_current_comm((*p).comm.as_mut_ptr().cast(), 16);
        sys::bpf_probe_read_user((*p).data.as_mut_ptr().cast(), n, buf as *const c_void) == 0
    };
    if ok {
        e.submit(0);
    } else {
        e.discard(0);
    }
}

/// NSPR's `PR_Read`/`PR_Write` also serve files and pipes. Firefox and
/// Thunderbird do their network I/O on a thread with this name.
#[inline(always)]
fn is_nspr_socket_thread() -> bool {
    const NAME: [u8; 13] = *b"Socket Thread";
    let mut comm = [0u8; 16];
    unsafe {
        sys::bpf_get_current_comm(comm.as_mut_ptr().cast(), 16);
    }
    let mut i = 0;
    while i < NAME.len() {
        if comm[i] != NAME[i] {
            return false;
        }
        i += 1;
    }
    true
}

#[inline(always)]
fn write_enter(ctx: &ProbeContext) {
    let conn: u64 = ctx.arg(0).unwrap_or(0);
    let buf: u64 = ctx.arg(1).unwrap_or(0);
    let len: u32 = ctx.arg(2).unwrap_or(0);
    emit_tls(DIR_OUT, conn, buf, len);
}

#[inline(always)]
fn read_enter(ctx: &ProbeContext, len_ptr_arg: Option<usize>) {
    let args = ReadArgs {
        conn: ctx.arg(0).unwrap_or(0),
        buf: ctx.arg(1).unwrap_or(0),
        len_ptr: match len_ptr_arg {
            Some(n) => ctx.arg(n).unwrap_or(0),
            None => 0,
        },
    };
    let _ = READS.insert(&bpf_get_current_pid_tgid(), &args, 0);
}

#[inline(always)]
fn read_exit(ctx: &RetProbeContext) {
    let id = bpf_get_current_pid_tgid();
    let Some(args) = READS.get_ptr(&id) else {
        return;
    };
    let args = unsafe { *args };
    let _ = READS.remove(&id);

    let ret: i32 = ctx.ret();
    let len = if args.len_ptr != 0 {
        // SSL_read_ex: returns 1 on success, length via out-parameter.
        if ret != 1 {
            return;
        }
        match unsafe { bpf_probe_read_user(args.len_ptr as *const u64) } {
            Ok(n) if n <= i32::MAX as u64 => n as u32,
            _ => return,
        }
    } else {
        if ret <= 0 {
            return;
        }
        ret as u32
    };
    emit_tls(DIR_IN, args.conn, args.buf, len);
}

/// `SSL_write`, `SSL_write_ex`, `gnutls_record_send`: (handle, buf, len, ..).
#[uprobe]
pub fn tls_write(ctx: ProbeContext) -> u32 {
    write_enter(&ctx);
    0
}

/// `SSL_read`, `gnutls_record_recv`: (handle, buf, len) -> bytes read.
#[uprobe]
pub fn tls_read_enter(ctx: ProbeContext) -> u32 {
    read_enter(&ctx, None);
    0
}

/// `SSL_read_ex`: (ssl, buf, len, *bytes_read) -> 1 on success.
#[uprobe]
pub fn tls_read_ex_enter(ctx: ProbeContext) -> u32 {
    read_enter(&ctx, Some(3));
    0
}

#[uretprobe]
pub fn tls_read_exit(ctx: RetProbeContext) -> u32 {
    read_exit(&ctx);
    0
}

/// `PR_Write`, `PR_Send`: (fd, buf, len, ..).
#[uprobe]
pub fn nspr_write(ctx: ProbeContext) -> u32 {
    if is_nspr_socket_thread() {
        write_enter(&ctx);
    }
    0
}

/// `PR_Read`, `PR_Recv`: (fd, buf, len, ..) -> bytes read.
#[uprobe]
pub fn nspr_read_enter(ctx: ProbeContext) -> u32 {
    if is_nspr_socket_thread() {
        read_enter(&ctx, None);
    }
    0
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
