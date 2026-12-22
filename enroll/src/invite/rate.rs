//! rate — the failure budget per client IP (invite.go:279-290) and Go's
//! `clientIP` (invite.go:459).

use std::time::SystemTime;

use gocompat::http::Header;

use super::state::State;

/// Go `inviteFailPerMin`.
pub const INVITE_FAIL_PER_MIN: usize = 20;

impl State {
    /// Go `limited` (invite.go:279): gc, then whether `ip` has
    /// [`INVITE_FAIL_PER_MIN`] failures in the last minute.
    pub fn limited(&mut self, ip: &[u8], now: SystemTime) -> bool {
        self.gc(now);
        self.fails
            .get(ip)
            .is_some_and(|ts| ts.len() >= INVITE_FAIL_PER_MIN)
    }

    /// Go `fail` (invite.go:286): one failure at `now` (no gc).
    pub fn fail(&mut self, ip: &[u8], now: SystemTime) {
        self.fails.entry(ip.to_vec()).or_default().push(now);
    }
}

/// Go `clientIP(r)` (invite.go:459): the last `X-Forwarded-For` element
/// of the header's first value, space-trimmed (Traefik appends the
/// client); without one (or an empty first value) the host of
/// `RemoteAddr`, else `RemoteAddr` itself. Bytes: a header value is any
/// bytes.
pub fn client_ip(header: &Header, remote_addr: &str) -> Vec<u8> {
    let xff = header.get(b"X-Forwarded-For");
    if !xff.is_empty() {
        let last = xff.rsplit(|&b| b == b',').next().unwrap_or_default();
        return gocompat::strings::trim_space(last).to_vec();
    }
    match gocompat::net::split_host_port(remote_addr) {
        Ok((host, _)) => host.into_bytes(),
        Err(_) => remote_addr.as_bytes().to_vec(),
    }
}
