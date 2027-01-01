//! Go's dialer as the client uses it (design M25): `tokio::net::lookup_host`
//! (musl `getaddrinfo` in the images: /etc/hosts, resolv.conf with
//! search / ndots), the addresses dialled in the resolver's order, the
//! first error kept.

use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::Instant;

use super::ClientError;

pub(super) fn os_text(e: &std::io::Error) -> String {
    e.raw_os_error()
        .map(crate::syscall::errno_text)
        .unwrap_or_else(|| e.to_string())
}

/// Go's TCPAddr.String for a socket address.
pub(super) fn addr_text(a: &std::net::SocketAddr) -> String {
    crate::net::tcp_addr_string(Some(a.ip()), a.port())
}

/// Go `net.Dialer{Timeout, KeepAlive}.DialContext("tcp", host:port)`
/// (key = the host:port text Go's errors name): the resolver's
/// addresses in order, the first error kept, TCP_NODELAY and keep-alive
/// set as Go does. An empty host is the local system (Go dials the
/// unspecified address; the error names ":<port>"). Used by the
/// transport and by enroll's LDAP client (go-ldap's 60 s dialer).
pub async fn dial_tcp(
    host: &[u8],
    port: &[u8],
    key: &[u8],
    deadline: Option<Instant>,
    timeout: Duration,
    keepalive: Duration,
) -> Result<TcpStream, ClientError> {
    let host_s = String::from_utf8_lossy(host).into_owned();
    let port_n: u16 = std::str::from_utf8(port)
        .ok()
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| {
            ClientError::Text(
                format!(
                    "dial tcp: address {}: invalid port",
                    String::from_utf8_lossy(key)
                )
                .into_bytes(),
            )
        })?;
    let addrs: Vec<std::net::SocketAddr> = match crate::net::parse_ip(&host_s) {
        Some(ip) => vec![std::net::SocketAddr::new(ip, port_n)],
        None if host_s.is_empty() => vec![std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            port_n,
        )],
        None => {
            let fut = tokio::net::lookup_host((host_s.as_str(), port_n));
            let res = match deadline {
                Some(d) => tokio::time::timeout_at(d, fut)
                    .await
                    .map_err(|_| ClientError::Deadline)?,
                None => fut.await,
            };
            match res {
                Ok(a) => a.collect(),
                Err(_) => {
                    return Err(ClientError::Text(
                        format!(
                            "dial tcp: lookup {host_s} on {}: no such host",
                            resolver_text()
                        )
                        .into_bytes(),
                    ))
                }
            }
        }
    };
    // Go's error names the address it dialed (":<port>" for an empty host).
    let shown = |a: &std::net::SocketAddr| {
        if host_s.is_empty() {
            crate::net::tcp_addr_string(None, a.port())
        } else {
            addr_text(a)
        }
    };
    let mut first: Option<ClientError> = None;
    for a in &addrs {
        let fut = TcpStream::connect(*a);
        let limit = Instant::now().checked_add(timeout);
        let d = match (deadline, limit) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (x, y) => x.or(y),
        };
        let res = match d {
            Some(d) => match tokio::time::timeout_at(d, fut).await {
                Ok(r) => r,
                Err(_) => {
                    if deadline.is_some_and(|x| Instant::now() >= x) {
                        return Err(ClientError::Deadline);
                    }
                    first.get_or_insert(ClientError::Text(
                        format!("dial tcp {}: i/o timeout", shown(a)).into_bytes(),
                    ));
                    continue;
                }
            },
            None => fut.await,
        };
        match res {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                let ka = socket2::TcpKeepalive::new()
                    .with_time(keepalive)
                    .with_interval(Duration::from_secs(15))
                    .with_retries(9);
                let _ = socket2::SockRef::from(&s).set_tcp_keepalive(&ka);
                return Ok(s);
            }
            Err(e) => {
                first.get_or_insert(ClientError::Text(
                    format!("dial tcp {}: connect: {}", shown(a), os_text(&e)).into_bytes(),
                ));
            }
        }
    }
    Err(first.unwrap_or_else(|| {
        ClientError::Text(format!("dial tcp: lookup {host_s}: no such host").into_bytes())
    }))
}

/// `<first nameserver of /etc/resolv.conf>:53` for Go's lookup error
/// text (127.0.0.1:53 when there is none, as Go's default).
fn resolver_text() -> String {
    let conf = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let ns = conf
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .map(str::trim)
        .next()
        .unwrap_or("127.0.0.1");
    match crate::net::parse_ip(ns) {
        Some(ip) => crate::net::tcp_addr_string(Some(ip), 53),
        None => format!("{ns}:53"),
    }
}
