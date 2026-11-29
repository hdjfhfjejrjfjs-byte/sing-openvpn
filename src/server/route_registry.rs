use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, RwLock};

use crate::ip_prefix::unmap_ip;
use crate::options::{OutboundQueue, PeerIdentity};

#[derive(Clone)]
pub struct PeerRoute {
    pub session_id: Option<u64>,
    pub queue: Arc<dyn OutboundQueue>,
    pub identity: Option<PeerIdentity>,
}

pub struct PeerRouteLookup {
    pub route: Option<PeerRoute>,
    pub destination: Option<IpAddr>,
}

pub struct PeerSourceOwnership {
    pub source_address: Option<IpAddr>,
    pub owned: bool,
}

/// Tunnel virtual IP to session/queue/`PeerIdentity` routing table (`peer_route_registry.go` + `h_peer_identity.go`).
pub struct PeerRouteRegistry {
    routes: RwLock<HashMap<IpAddr, PeerRoute>>,
}

impl PeerRouteRegistry {
    pub fn new() -> Self {
        Self {
            routes: RwLock::new(HashMap::new()),
        }
    }

    pub fn register(
        &self,
        address: IpAddr,
        session_id: Option<u64>,
        queue: Arc<dyn OutboundQueue>,
        identity: Option<PeerIdentity>,
    ) {
        let address = unmap_ip(address);
        self.routes.write().unwrap().insert(
            address,
            PeerRoute {
                session_id,
                queue,
                identity,
            },
        );
    }

    pub fn unregister(&self, address: IpAddr) {
        let address = unmap_ip(address);
        self.routes.write().unwrap().remove(&address);
    }

    pub fn lookup(&self, destination: IpAddr) -> Option<PeerRoute> {
        let destination = unmap_ip(destination);
        self.routes.read().unwrap().get(&destination).cloned()
    }

    pub fn lookup_packets<B: AsRef<[u8]>>(&self, ip_packets: &[B]) -> Vec<PeerRouteLookup> {
        let routes = self.routes.read().unwrap();
        ip_packets
            .iter()
            .map(|pkt| match destination_from_ip_packet(pkt.as_ref()) {
                Some(dest) => {
                    let dest = unmap_ip(dest);
                    PeerRouteLookup {
                        route: routes.get(&dest).cloned(),
                        destination: Some(dest),
                    }
                }
                None => PeerRouteLookup {
                    route: None,
                    destination: None,
                },
            })
            .collect()
    }

    pub fn sources_owned_by<B: AsRef<[u8]>>(
        &self,
        ip_packets: &[B],
        session_id: u64,
    ) -> Vec<PeerSourceOwnership> {
        let mut ownerships: Vec<PeerSourceOwnership> = ip_packets
            .iter()
            .map(|pkt| {
                let src = source_from_ip_packet(pkt.as_ref()).map(unmap_ip);
                let initial_valid = match src {
                    Some(IpAddr::V6(v6)) => !is_ipv6_link_local_unicast(v6),
                    Some(IpAddr::V4(_)) => true,
                    None => false,
                };
                PeerSourceOwnership {
                    source_address: src,
                    owned: initial_valid,
                }
            })
            .collect();

        let routes = self.routes.read().unwrap();
        for entry in &mut ownerships {
            if !entry.owned {
                continue;
            }
            if let Some(src) = entry.source_address {
                entry.owned = routes
                    .get(&src)
                    .is_some_and(|owner| owner.session_id == Some(session_id));
            } else {
                entry.owned = false;
            }
        }
        ownerships
    }
}

impl Default for PeerRouteRegistry {
    fn default() -> Self {
        Self::new()
    }
}

fn is_ipv6_link_local_unicast(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

pub fn source_from_ip_packet(packet: &[u8]) -> Option<IpAddr> {
    if packet.is_empty() {
        return None;
    }
    match packet[0] >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let header_len = ((packet[0] & 0x0f) as usize) * 4;
            if header_len < 20 || header_len > packet.len() {
                return None;
            }
            let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if total_len < header_len || total_len != packet.len() {
                return None;
            }
            let src: [u8; 4] = packet[12..16].try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(src)))
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            if payload_len != packet.len() - 40 {
                return None;
            }
            let src: [u8; 16] = packet[8..24].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(src)))
        }
        _ => None,
    }
}

pub fn destination_from_ip_packet(packet: &[u8]) -> Option<IpAddr> {
    if packet.is_empty() {
        return None;
    }
    match packet[0] >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let dst: [u8; 4] = packet[16..20].try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(dst)))
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let dst: [u8; 16] = packet[24..40].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(dst)))
        }
        _ => None,
    }
}
