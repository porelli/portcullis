//! internal/link connect.go: the CONNECT targets. The control target is a
//! worker's `<ip>:7443` (`netip.ParseAddrPort`, IPv4, the port, the
//! peer range); the data target is the pseudo-host
//! `<instance>.<service>.relay:<port>` (`parseRelayTarget`), which becomes
//! the preamble link writes to the agent.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::LazyLock;

use gocompat::netip::{self, Addr};
use gocompat::regexp::Pattern;

use crate::linkdoc;

use super::CONTROL_PORT;

/// Go `RelaySuffix`: ends every data pseudo-target.
pub const RELAY_SUFFIX: &str = ".relay";

/// Go `serviceRe`: the service part of a data pseudo-target (compose
/// service names).
pub const SERVICE_PATTERN: &str = r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$";

static SERVICE_RE: LazyLock<Option<Pattern>> = LazyLock::new(|| Pattern::new(SERVICE_PATTERN).ok());

/// Go `Preamble`: the first line link writes on a data stream to the agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preamble {
    pub instance: String,
    pub service: String,
    pub port: u16,
}

impl Preamble {
    /// `json.Marshal(pre)` + `\n`. The instance (`InstanceRe`) and the
    /// service (`serviceRe`) are ASCII letters, digits and `-_.`, which
    /// encoding/json writes as they are.
    pub fn line(&self) -> Vec<u8> {
        format!(
            "{{\"instance\":\"{}\",\"service\":\"{}\",\"port\":{}}}\n",
            self.instance, self.service, self.port
        )
        .into_bytes()
    }
}

/// Go `parseRelayTarget`: `<instance>.<service>.relay:<port>` (None when it
/// isn't one).
pub fn parse_relay_target(hostport: &str) -> Option<Preamble> {
    let (h, ps) = gocompat::net::split_host_port(hostport).ok()?;
    let name = h.strip_suffix(RELAY_SUFFIX)?;
    let (inst, svc) = name.split_once('.')?;
    if !linkdoc::valid_instance(inst)
        || !SERVICE_RE
            .as_ref()
            .is_some_and(|p| p.is_match(svc.as_bytes()))
    {
        return None;
    }
    let port = gocompat::strconv::atoi(ps.as_bytes()).ok()?;
    let port = u16::try_from(port).ok().filter(|&p| p >= 1)?;
    if port.to_string() != ps {
        return None;
    }
    Some(Preamble {
        instance: inst.to_string(),
        service: svc.to_string(),
        port,
    })
}

/// handleControl's target check: `netip.ParseAddrPort(r.Host)`, IPv4, port
/// 7443 and `linkdoc.PeerAddr` (None = `target`).
pub fn control_target(host: &str) -> Option<(Addr, Ipv4Addr)> {
    let ap = netip::parse_addr_port(host).ok()?;
    if !ap.is4() || ap.port != CONTROL_PORT {
        return None;
    }
    let IpAddr::V4(v4) = ap.addr else {
        return None;
    };
    let a = Addr {
        ip: ap.addr,
        zone: ap.zone,
    };
    if !linkdoc::peer_addr(&a) {
        return None;
    }
    Some((a, v4))
}
