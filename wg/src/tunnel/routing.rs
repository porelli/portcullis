//! Cryptokey routing (W5), as wireguard-go's device does it for a device
//! whose peers each have exactly one allowed IP, an IPv4 `/32`.

use std::net::Ipv4Addr;

/// IPv4 header length (`ipv4.HeaderLen`).
const IPV4_HEADER: usize = 20;

fn ipv4_at(p: &[u8], at: usize) -> Option<Ipv4Addr> {
    let end = at.checked_add(4)?;
    let b: [u8; 4] = p.get(at..end)?.try_into().ok()?;
    Some(Ipv4Addr::from(b))
}

/// A decrypted packet from the peer whose allowed IP is `peer_ip`:
/// receive.go:466-499 (`RoutineSequentialReceiver`). Only IPv4 is kept: an
/// IPv4 packet needs a whole header and a total length within the packet
/// and at least a header, is cut to that length, and its source must be
/// the peer's own address (`allowedips.Lookup(src) == peer`; the peers'
/// addresses are unique, so that is equality). IPv6 (no peer has an IPv6
/// allowed IP, so `Lookup` is never the peer) and any other version are
/// dropped. Returns the packet to deliver.
pub fn route_inbound(packet: &[u8], peer_ip: Ipv4Addr) -> Option<&[u8]> {
    let first = *packet.first()?;
    if first >> 4 != 4 || packet.len() < IPV4_HEADER {
        return None;
    }
    let field: [u8; 2] = packet.get(2..4)?.try_into().ok()?;
    let length = usize::from(u16::from_be_bytes(field));
    if length > packet.len() || length < IPV4_HEADER {
        return None;
    }
    let packet = packet.get(..length)?;
    (ipv4_at(packet, 12)? == peer_ip).then_some(packet)
}

/// The destination of a packet the netstack sends: send.go:253-274
/// (`RoutineReadFromTUN`). An IPv4 packet with a whole header gives its
/// destination, which `Lookup` then matches against the peers' `/32`s; an
/// IPv6 packet matches no peer (none has an IPv6 allowed IP); an empty
/// packet or any other version is dropped.
pub fn route_outbound(packet: &[u8]) -> Option<Ipv4Addr> {
    let first = *packet.first()?;
    // Version 6 (a whole header or not) finds no peer, like every other
    // version but 4.
    if first >> 4 == 4 && packet.len() >= IPV4_HEADER {
        ipv4_at(packet, 16)
    } else {
        None
    }
}
