//! listen — the listen socket as Go 1.27.4's `net.Listen("tcp", addr)`
//! makes it on Linux (rulings F1 / F4 as amended), file:line from
//! `$(GOTOOLCHAIN=go1.27.4 go env GOROOT)/src/net/`:
//!
//! - MPTCP first: `ListenConfig.Listen` (dial.go:913) takes `listenMPTCP`
//!   (`defaultMPTCPEnabledListen = true`, dial.go:32), which tries
//!   IPPROTO_MPTCP when the kernel has it and falls back to plain TCP on
//!   any error (mptcpsock_linux.go:76-89); the fallback's error is the one
//!   reported.
//! - Family: `favoriteAddrFamily` (ipsock_posix.go:140) for network "tcp",
//!   mode "listen", from the probed IP stack (ipsock_posix.go:28).
//! - Options: IPV6_V6ONLY=0 on every AF_INET6 socket, error ignored
//!   (sockopt_linux.go:12-18, `ipv6only` is false for "tcp"); SO_REUSEADDR=1
//!   (sockopt_linux.go:26-29, `listenStream` sock_posix.go:149).
//! - Backlog: `maxListenerBacklog` (sock_linux.go:33).
//! - Errors: `&OpError{Op: "listen", Net: "tcp", Addr: la}` (dial.go:924)
//!   around `os.NewSyscallError("socket" | "setsockopt" | "bind" |
//!   "listen", errno)` (sock_cloexec.go:22, sock_posix.go:165-168).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;

use gocompat::net::{listen_error_text, listen_op_error_text, tcp_addr_string};
use gocompat::syscall::errno_text;
use socket2::{Domain, Protocol, Socket, Type};

use crate::config::{ListenAddr, Startup};

/// IPPROTO_MPTCP (mptcpsock_linux.go:24, `_IPPROTO_MPTCP = 0x106`).
const IPPROTO_MPTCP: i32 = 0x106;

/// Linux `syscall.SOMAXCONN` = 0x80 (zerrors_linux_amd64.go:999,
/// zerrors_linux_arm64.go:1216): Go's backlog when somaxconn is unusable.
const SOMAXCONN: i32 = 0x80;

/// Binds and listens as Go, returning the listener registered with the
/// running tokio runtime, or the exit-1 text
/// `forwarder: listen <raw>: listen tcp <TCPAddr>: <syscall>: <errno>`.
pub fn bind(l: &ListenAddr, raw: &str) -> Result<tokio::net::TcpListener, Startup> {
    let addr = tcp_addr_string(l.ip, l.port);
    let fail = |err: ListenError| {
        let text = match err {
            ListenError::Sys(name, e) => match e.raw_os_error() {
                Some(errno) => listen_error_text(&addr, name, errno),
                // Never on Linux (every socket call sets errno).
                None => listen_op_error_text(Some(&addr), &format!("{name}: {e}")),
            },
            ListenError::Plain(text) => listen_op_error_text(Some(&addr), &text),
        };
        Startup::Listen(format!("forwarder: listen {raw}: {text}"))
    };
    let std = listen_std(l).map_err(fail)?;
    // Go's fd.init (sock_posix.go:170) registers with the poller; its error
    // is returned unwrapped.
    tokio::net::TcpListener::from_std(std).map_err(|e| {
        fail(ListenError::Plain(match e.raw_os_error() {
            Some(errno) => errno_text(errno),
            None => e.to_string(),
        }))
    })
}

/// Why a listen failed: a syscall's error (Go's `os.NewSyscallError`) or
/// an error's own text (an `AddrError`, the poller's errno).
enum ListenError {
    Sys(&'static str, std::io::Error),
    Plain(String),
}

/// The listen socket as Go makes it.
fn listen_std(l: &ListenAddr) -> Result<std::net::TcpListener, ListenError> {
    let family = favorite_family(l.ip, caps());
    let addr = sockaddr(family, l.ip, l.port).map_err(ListenError::Plain)?;
    // mptcpsock_linux.go:77-89: MPTCP when supported, plain TCP otherwise
    // and after any MPTCP error.
    if supports_mptcp() {
        if let Ok(ln) = listen_proto(family, addr, Some(Protocol::from(IPPROTO_MPTCP))) {
            return Ok(ln);
        }
    }
    listen_proto(family, addr, None)
}

/// sock_posix.go:18 `socket` for a stream listener (proto None = 0, the
/// kernel's TCP, as `listenTCP`'s `listenTCPProto(ctx, laddr, 0)`).
fn listen_proto(
    family: Domain,
    addr: SocketAddr,
    proto: Option<Protocol>,
) -> Result<std::net::TcpListener, ListenError> {
    let sys = |name: &'static str| move |e| ListenError::Sys(name, e);
    let s = Socket::new(family, Type::STREAM, proto).map_err(sys("socket"))?;
    if family == Domain::IPV6 {
        // setDefaultSockopts (sockopt_linux.go:13-17): error ignored.
        let _ = s.set_only_v6(false);
    }
    // setDefaultListenerSockopts (sockopt_linux.go:26-29): Go sets
    // SO_REUSEADDR on every listener.
    s.set_reuse_address(true).map_err(sys("setsockopt"))?;
    s.bind(&addr.into()).map_err(sys("bind"))?;
    s.listen(backlog()).map_err(sys("listen"))?;
    // Go's socket is SOCK_NONBLOCK from the start (sock_cloexec.go:20).
    s.set_nonblocking(true).map_err(sys("setsockopt"))?;
    Ok(s.into())
}

/// Go's `ipStackCapabilities` (ipsock_posix.go:28 `probe`).
#[derive(Debug, Clone, Copy)]
struct Caps {
    ipv4: bool,
    ipv4_mapped_ipv6: bool,
}

fn caps() -> Caps {
    static CAPS: OnceLock<Caps> = OnceLock::new();
    *CAPS.get_or_init(probe)
}

/// ipsock_posix.go:38-86: an AF_INET socket means IPv4; an AF_INET6 socket
/// with IPV6_V6ONLY=0 bound to `::ffff:127.0.0.1` means IPv4-mapped IPv6
/// (a bind refused by EPERM / EACCES counts: go.dev/issue/77430). The
/// `::1` probe only sets ipv6Enabled, which listening never reads.
fn probe() -> Caps {
    let ipv4 = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).is_ok();
    let mapped = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 0);
    let ipv4_mapped_ipv6 = match Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)) {
        Err(_) => false,
        Ok(s) => {
            let _ = s.set_only_v6(false);
            match s.bind(&mapped.into()) {
                Ok(()) => true,
                Err(e) => matches!(e.raw_os_error(), Some(1) | Some(13)), // EPERM, EACCES
            }
        }
    };
    Caps {
        ipv4,
        ipv4_mapped_ipv6,
    }
}

/// mptcpsock_linux.go:36 `initMPTCPavailable`, once (`mptcpOnce`): an
/// MPTCP socket of the IPv4 family (IPv6 without IPv4); EPROTONOSUPPORT
/// or EINVAL means none, success or any other error means available.
fn supports_mptcp() -> bool {
    static MPTCP: OnceLock<bool> = OnceLock::new();
    *MPTCP.get_or_init(|| {
        let family = if caps().ipv4 {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        match Socket::new(family, Type::STREAM, Some(Protocol::from(IPPROTO_MPTCP))) {
            Ok(_) => true,
            Err(e) => !matches!(e.raw_os_error(), Some(93) | Some(22)), // EPROTONOSUPPORT, EINVAL
        }
    })
}

/// ipsock_posix.go:140 `favoriteAddrFamily("tcp", laddr, nil, "listen")`.
/// A wildcard (no address, 0.0.0.0 — `TCPAddr.isWildcard`, tcpsock.go:55)
/// is one AF_INET6 socket when IPv4-mapped addresses work or IPv4 doesn't;
/// otherwise and for a literal, `TCPAddr.family` (tcpsock_posix.go:26).
fn favorite_family(ip: Option<IpAddr>, caps: Caps) -> Domain {
    let wildcard = ip.is_none_or(|ip| ip.is_unspecified());
    if wildcard && (caps.ipv4_mapped_ipv6 || !caps.ipv4) {
        return Domain::IPV6;
    }
    match ip {
        Some(IpAddr::V6(_)) => Domain::IPV6,
        _ => Domain::IPV4,
    }
}

/// ipsock_posix.go:176 `ipToSockaddrInet4` / :189 `ipToSockaddrInet6`
/// (no zone: config refuses them). An AF_INET6 wildcard binds `::`.
fn sockaddr(family: Domain, ip: Option<IpAddr>, port: u16) -> Result<SocketAddr, String> {
    if family == Domain::IPV6 {
        let v6 = match ip {
            None => Ipv6Addr::UNSPECIFIED,
            Some(IpAddr::V4(v4)) if v4.is_unspecified() => Ipv6Addr::UNSPECIFIED,
            Some(IpAddr::V4(v4)) => v4.to_ipv6_mapped(),
            Some(IpAddr::V6(v6)) => v6,
        };
        return Ok(SocketAddr::new(IpAddr::V6(v6), port));
    }
    match ip {
        None => Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)),
        Some(IpAddr::V4(v4)) => Ok(SocketAddr::new(IpAddr::V4(v4), port)),
        // `&AddrError{Err: "non-IPv4 address", Addr: ip.String()}`; config
        // never gives an IPv6 address an AF_INET socket.
        Some(ip) => Err(format!(
            "address {}: non-IPv4 address",
            gocompat::netip::Addr { ip, zone: None }
        )),
    }
}

/// sock_linux.go:33 `maxListenerBacklog`: the first line of
/// /proc/sys/net/core/somaxconn, its first field (parse.go:123
/// `getFields`), Go's `dtoi` (parse.go:130: leading digits, at least one,
/// below 0xFFFFFF); missing, unreadable, 0 or unparsable → SOMAXCONN.
/// Above 65535 `maxAckBacklog` caps at 2^32-1 on Linux >= 4.1
/// (sock_linux.go:20), which a value below 0xFFFFFF never reaches.
fn backlog() -> i32 {
    let Ok(text) = std::fs::read_to_string("/proc/sys/net/core/somaxconn") else {
        return SOMAXCONN;
    };
    let line = text.split('\n').next().unwrap_or("");
    let Some(field) = line.split([' ', '\r', '\t']).find(|f| !f.is_empty()) else {
        return SOMAXCONN;
    };
    let mut n: i32 = 0;
    let mut digits = 0usize;
    for b in field.bytes().take_while(u8::is_ascii_digit) {
        n = match n
            .checked_mul(10)
            .and_then(|n| n.checked_add(i32::from(b.wrapping_sub(b'0'))))
        {
            Some(n) if n < 0xFF_FFFF => n,
            _ => return SOMAXCONN,
        };
        digits = digits.saturating_add(1);
    }
    if digits == 0 || n == 0 {
        return SOMAXCONN;
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn family_as_go() {
        let both = Caps {
            ipv4: true,
            ipv4_mapped_ipv6: true,
        };
        let v4only = Caps {
            ipv4: true,
            ipv4_mapped_ipv6: false,
        };
        let v6only = Caps {
            ipv4: false,
            ipv4_mapped_ipv6: false,
        };
        let zero = Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let lo4 = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let lo6 = Some(IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(favorite_family(None, both), Domain::IPV6);
        assert_eq!(favorite_family(zero, both), Domain::IPV6);
        assert_eq!(favorite_family(None, v4only), Domain::IPV4);
        assert_eq!(favorite_family(zero, v4only), Domain::IPV4);
        assert_eq!(favorite_family(None, v6only), Domain::IPV6);
        assert_eq!(favorite_family(lo4, both), Domain::IPV4);
        assert_eq!(favorite_family(lo6, both), Domain::IPV6);
        assert_eq!(favorite_family(lo6, v4only), Domain::IPV6);
    }

    #[test]
    fn sockaddr_as_go() {
        let zero = Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(sockaddr(Domain::IPV6, zero, 1).ok(), "[::]:1".parse().ok());
        assert_eq!(sockaddr(Domain::IPV6, None, 2).ok(), "[::]:2".parse().ok());
        assert_eq!(
            sockaddr(Domain::IPV4, None, 3).ok(),
            "0.0.0.0:3".parse().ok()
        );
        assert_eq!(
            sockaddr(Domain::IPV4, Some(IpAddr::V6(Ipv6Addr::LOCALHOST)), 4),
            Err("address ::1: non-IPv4 address".to_string())
        );
    }
}
