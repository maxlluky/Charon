//! Lists the kernel's sockets through `NETLINK_SOCK_DIAG`, to find the owner
//! of sockets that were opened before Charon started.

use std::{
    collections::HashMap,
    io,
    os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd},
};

const NETLINK_SOCK_DIAG: libc::c_int = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST_DUMP: u16 = 0x301;
const NLMSG_HDR: usize = 16;
const REQ_LEN: usize = 56; // struct inet_diag_req_v2
const MSG_LEN: usize = 72; // struct inet_diag_msg

/// Maps socket cookies to socket inode numbers for all TCP and UDP sockets.
pub fn cookie_inodes() -> io::Result<HashMap<u64, u64>> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            NETLINK_SOCK_DIAG,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let timeout = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const timeout).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let mut out = HashMap::new();
    for family in [libc::AF_INET, libc::AF_INET6] {
        for proto in [libc::IPPROTO_TCP, libc::IPPROTO_UDP] {
            dump(&fd, family as u8, proto as u8, &mut out)?;
        }
    }
    Ok(out)
}

fn dump(fd: &OwnedFd, family: u8, proto: u8, out: &mut HashMap<u64, u64>) -> io::Result<()> {
    let mut req = [0u8; NLMSG_HDR + REQ_LEN];
    req[0..4].copy_from_slice(&((NLMSG_HDR + REQ_LEN) as u32).to_ne_bytes());
    req[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    req[6..8].copy_from_slice(&NLM_F_REQUEST_DUMP.to_ne_bytes());
    req[8..12].copy_from_slice(&1u32.to_ne_bytes());
    req[16] = family;
    req[17] = proto;
    req[20..24].copy_from_slice(&u32::MAX.to_ne_bytes()); // all socket states

    if unsafe { libc::send(fd.as_raw_fd(), req.as_ptr().cast(), req.len(), 0) } < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let buf = &buf[..n as usize];
        let mut off = 0;
        while off + NLMSG_HDR <= buf.len() {
            let len = u32_at(buf, off) as usize;
            let kind = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
            if len < NLMSG_HDR || off + len > buf.len() {
                break;
            }
            match kind {
                NLMSG_DONE => return Ok(()),
                NLMSG_ERROR => return Err(io::Error::other("sock_diag request failed")),
                SOCK_DIAG_BY_FAMILY if len >= NLMSG_HDR + MSG_LEN => {
                    let msg = &buf[off + NLMSG_HDR..off + len];
                    let cookie = u64::from(u32_at(msg, 44)) | (u64::from(u32_at(msg, 48)) << 32);
                    out.insert(cookie, u64::from(u32_at(msg, 68)));
                }
                _ => {}
            }
            off += (len + 3) & !3;
        }
    }
}

fn u32_at(buf: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[cfg(test)]
mod tests {
    #[test]
    fn lists_own_socket() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let inodes = super::cookie_inodes().unwrap();
        let owners = crate::procinfo::socket_owners();
        let me = std::process::id();
        assert!(
            inodes.values().any(|inode| owners.get(inode) == Some(&me)),
            "own socket not found among {} sockets",
            inodes.len()
        );
        drop(socket);
    }
}
