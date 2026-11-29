use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::Instant;

use crate::error::{Error, ErrorKind, Result};
use crate::ip_prefix::IpPrefix;

pub const IPV4_TOPOLOGY_SUBNET: &str = "subnet";
pub const IPV4_TOPOLOGY_P2P: &str = "p2p";
pub const IPV4_TOPOLOGY_NET30: &str = "net30";
const IP_POOL_MAXIMUM_SIZE: usize = 65536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4PoolLease {
    pub client: Ipv4Addr,
    pub peer: Option<Ipv4Addr>,
}

struct IpPoolInner {
    ipv4_prefix: Option<IpPrefix>,
    ipv4_topology: String,
    ipv4_server: Option<Ipv4Addr>,
    ipv4_start: Option<Ipv4Addr>,
    ipv4_end: Option<Ipv4Addr>,
    ipv4_used_set: HashSet<Ipv4Addr>,
    ipv4_identity: HashMap<Ipv4Addr, String>,
    ipv4_address: HashMap<String, Ipv4Addr>,
    ipv4_released: HashMap<Ipv4Addr, Instant>,

    ipv6_prefix: Option<IpPrefix>,
    ipv6_server: Option<Ipv6Addr>,
    ipv6_used_set: HashSet<Ipv6Addr>,
    ipv6_identity: HashMap<Ipv6Addr, String>,
    ipv6_address: HashMap<String, Ipv6Addr>,
    ipv6_released: HashMap<Ipv6Addr, Instant>,
}

/// Server IPv4 (`subnet` / `p2p` / `net30`) and IPv6 address pool (`ip_pool.go`).
pub struct IpPool {
    inner: Mutex<IpPoolInner>,
}

impl IpPool {
    pub fn new(address_pools: &[IpPrefix], topology: &str) -> Result<Self> {
        let resolved_topology = resolve_ipv4_pool_topology(topology)?;
        let mut inner = IpPoolInner {
            ipv4_prefix: None,
            ipv4_topology: resolved_topology,
            ipv4_server: None,
            ipv4_start: None,
            ipv4_end: None,
            ipv4_used_set: HashSet::new(),
            ipv4_identity: HashMap::new(),
            ipv4_address: HashMap::new(),
            ipv4_released: HashMap::new(),
            ipv6_prefix: None,
            ipv6_server: None,
            ipv6_used_set: HashSet::new(),
            ipv6_identity: HashMap::new(),
            ipv6_address: HashMap::new(),
            ipv6_released: HashMap::new(),
        };

        for prefix in address_pools {
            let masked = prefix.masked();
            if masked.is_ipv4() && inner.ipv4_prefix.is_none() {
                Self::configure_ipv4(&mut inner, masked)?;
            }
        }
        for prefix in address_pools {
            let masked = prefix.masked();
            if let IpAddr::V6(v6_net) = masked.addr()
                && inner.ipv6_prefix.is_none()
            {
                let server_v6 =
                    next_ipv6(v6_net).ok_or_else(|| Error::msg("IPv6 address pool overflow"))?;
                inner.ipv6_prefix = Some(masked);
                inner.ipv6_server = Some(server_v6);
                inner.ipv6_used_set.insert(server_v6);
            }
        }

        Ok(Self {
            inner: Mutex::new(inner),
        })
    }

    fn configure_ipv4(inner: &mut IpPoolInner, prefix: IpPrefix) -> Result<()> {
        if prefix.bits() < 16 || prefix.bits() > 29 {
            return Err(Error::msg(format!(
                "IPv4 address pool must be between /16 and /29: {}",
                prefix
            )));
        }
        let IpAddr::V4(network) = prefix.masked().addr() else {
            return Err(Error::msg("expected IPv4 prefix"));
        };
        let broadcast = last_ipv4_in_prefix(prefix);
        let server = add_ipv4(network, 1)
            .ok_or_else(|| Error::msg(format!("invalid IPv4 pool: {}", prefix)))?;

        let (start, end) = match inner.ipv4_topology.as_str() {
            IPV4_TOPOLOGY_SUBNET => (add_ipv4(network, 2), add_ipv4(broadcast, -1)),
            IPV4_TOPOLOGY_P2P | IPV4_TOPOLOGY_NET30 => {
                let end_reserve = if prefix.bits() == 29 { 0 } else { 4 };
                (add_ipv4(network, 4), add_ipv4(broadcast, -end_reserve))
            }
            _ => unreachable!(),
        };

        let (Some(start), Some(end)) = (start, end) else {
            return Err(Error::msg(format!(
                "IPv4 address pool has no allocatable addresses: {}",
                prefix
            )));
        };
        if u32::from(start) > u32::from(end) {
            return Err(Error::msg(format!(
                "IPv4 address pool has no allocatable addresses: {}",
                prefix
            )));
        }

        inner.ipv4_prefix = Some(prefix);
        inner.ipv4_server = Some(server);
        inner.ipv4_start = Some(start);
        inner.ipv4_end = Some(end);
        Ok(())
    }

    pub fn has_ipv4(&self) -> bool {
        self.inner.lock().unwrap().ipv4_prefix.is_some()
    }

    pub fn has_ipv6(&self) -> bool {
        self.inner.lock().unwrap().ipv6_prefix.is_some()
    }

    pub fn server_ipv4(&self) -> Option<Ipv4Addr> {
        self.inner.lock().unwrap().ipv4_server
    }

    pub fn server_ipv6(&self) -> Option<Ipv6Addr> {
        self.inner.lock().unwrap().ipv6_server
    }

    pub fn ipv4_prefix(&self) -> Option<IpPrefix> {
        self.inner.lock().unwrap().ipv4_prefix
    }

    pub fn ipv4_topology(&self) -> String {
        self.inner.lock().unwrap().ipv4_topology.clone()
    }

    pub fn ipv6_prefix(&self) -> Option<IpPrefix> {
        self.inner.lock().unwrap().ipv6_prefix
    }

    pub fn set_server_ipv4(&self, address: Ipv4Addr) -> Result<()> {
        let mut inner = self.inner.lock().unwrap();
        let Some(prefix) = inner.ipv4_prefix else {
            return Err(Error::msg("ipv4 pool not configured"));
        };
        if !prefix.contains(IpAddr::V4(address)) {
            return Err(Error::msg(format!(
                "server IPv4 address {} is outside pool {}",
                address, prefix
            )));
        }
        let IpAddr::V4(net) = prefix.masked().addr() else {
            unreachable!();
        };
        if address == net || address == last_ipv4_in_prefix(prefix) {
            return Err(Error::msg(format!(
                "server IPv4 address {} is not a usable host in pool {}",
                address, prefix
            )));
        }
        if !inner.ipv4_used_set.is_empty() {
            return Err(Error::msg(
                "cannot change server IPv4 address after allocating client addresses",
            ));
        }
        inner.ipv4_server = Some(address);
        Ok(())
    }

    pub fn set_server_ipv6(&self, address: Ipv6Addr) -> Result<()> {
        let mut inner = self.inner.lock().unwrap();
        let Some(prefix) = inner.ipv6_prefix else {
            return Err(Error::msg("ipv6 pool not configured"));
        };
        if !prefix.contains(IpAddr::V6(address)) {
            return Err(Error::msg(format!(
                "server IPv6 address {} is outside pool {}",
                address, prefix
            )));
        }
        if let Some(old) = inner.ipv6_server {
            inner.ipv6_used_set.remove(&old);
        }
        inner.ipv6_server = Some(address);
        inner.ipv6_used_set.insert(address);
        Ok(())
    }

    pub fn allocate_ipv4(&self) -> Result<Ipv4PoolLease> {
        self.allocate_ipv4_for_identity("")
    }

    pub fn allocate_ipv4_for_identity(&self, identity: &str) -> Result<Ipv4PoolLease> {
        let mut inner = self.inner.lock().unwrap();
        if inner.ipv4_prefix.is_none() {
            return Err(Error::msg("ipv4 pool not configured"));
        }
        if !identity.is_empty()
            && let Some(prev) = Self::find_available_ipv4_lease(&inner, identity, true)
        {
            Self::commit_ipv4_lease(&mut inner, prev, identity);
            return Ok(prev);
        }
        if let Some(lease) = Self::find_available_ipv4_lease(&inner, identity, false) {
            Self::commit_ipv4_lease(&mut inner, lease, identity);
            return Ok(lease);
        }
        Err(Error::sentinel(ErrorKind::IPPoolExhausted))
    }

    pub fn allocate_ipv6(&self) -> Result<Ipv6Addr> {
        self.allocate_ipv6_for_identity("")
    }

    pub fn allocate_ipv6_for_identity(&self, identity: &str) -> Result<Ipv6Addr> {
        let mut inner = self.inner.lock().unwrap();
        if inner.ipv6_prefix.is_none() {
            return Err(Error::msg("ipv6 pool not configured"));
        }
        if !identity.is_empty()
            && let Some(prev) = Self::find_available_ipv6_address(&inner, identity, true)
        {
            Self::commit_ipv6_address(&mut inner, prev, identity);
            return Ok(prev);
        }
        if let Some(addr) = Self::find_available_ipv6_address(&inner, identity, false) {
            Self::commit_ipv6_address(&mut inner, addr, identity);
            return Ok(addr);
        }
        Err(Error::sentinel(ErrorKind::IPPoolExhausted))
    }

    pub fn release(&self, address: IpAddr) {
        let mut inner = self.inner.lock().unwrap();
        match address {
            IpAddr::V4(v4) => {
                inner.ipv4_used_set.remove(&v4);
                if inner.ipv4_identity.get(&v4).is_some_and(|s| !s.is_empty()) {
                    inner.ipv4_released.insert(v4, Instant::now());
                } else {
                    inner.ipv4_released.remove(&v4);
                }
            }
            IpAddr::V6(v6) => {
                inner.ipv6_used_set.remove(&v6);
                if inner.ipv6_identity.get(&v6).is_some_and(|s| !s.is_empty()) {
                    inner.ipv6_released.insert(v6, Instant::now());
                } else {
                    inner.ipv6_released.remove(&v6);
                }
            }
        }
    }

    fn visit_ipv4_leases<F: FnMut(Ipv4PoolLease) -> bool>(inner: &IpPoolInner, mut visitor: F) {
        let (Some(start), Some(end), Some(server)) =
            (inner.ipv4_start, inner.ipv4_end, inner.ipv4_server)
        else {
            return;
        };
        match inner.ipv4_topology.as_str() {
            IPV4_TOPOLOGY_SUBNET | IPV4_TOPOLOGY_P2P => {
                let mut cur = u32::from(start);
                let end_u32 = u32::from(end);
                while cur <= end_u32 {
                    let client = Ipv4Addr::from(cur);
                    if client != server {
                        let peer = if inner.ipv4_topology == IPV4_TOPOLOGY_P2P {
                            Some(server)
                        } else {
                            None
                        };
                        if !visitor(Ipv4PoolLease { client, peer }) {
                            return;
                        }
                    }
                    let Some(next) = cur.checked_add(1) else {
                        break;
                    };
                    cur = next;
                }
            }
            IPV4_TOPOLOGY_NET30 => {
                let mut block = u32::from(start);
                let end_u32 = u32::from(end);
                while block <= end_u32 {
                    let Some(peer_u32) = block.checked_add(1) else {
                        return;
                    };
                    let Some(client_u32) = block.checked_add(2) else {
                        return;
                    };
                    if client_u32 > end_u32 {
                        return;
                    }
                    let peer = Ipv4Addr::from(peer_u32);
                    let client = Ipv4Addr::from(client_u32);
                    if peer != server
                        && client != server
                        && !visitor(Ipv4PoolLease {
                            client,
                            peer: Some(peer),
                        })
                    {
                        return;
                    }
                    let Some(next_block) = block.checked_add(4) else {
                        break;
                    };
                    block = next_block;
                }
            }
            _ => {}
        }
    }

    fn ipv4_lease_for(inner: &IpPoolInner, client: Ipv4Addr) -> Ipv4PoolLease {
        let peer = match inner.ipv4_topology.as_str() {
            IPV4_TOPOLOGY_P2P => inner.ipv4_server,
            IPV4_TOPOLOGY_NET30 => add_ipv4(client, -1),
            _ => None,
        };
        Ipv4PoolLease { client, peer }
    }

    fn find_available_ipv4_lease(
        inner: &IpPoolInner,
        identity: &str,
        require_identity: bool,
    ) -> Option<Ipv4PoolLease> {
        if require_identity {
            let prev = *inner.ipv4_address.get(identity)?;
            if inner.ipv4_used_set.contains(&prev) {
                return None;
            }
            return Some(Self::ipv4_lease_for(inner, prev));
        }
        let mut selected: Option<Ipv4PoolLease> = None;
        let mut selected_release: Option<Instant> = None;
        Self::visit_ipv4_leases(inner, |candidate| {
            if inner.ipv4_used_set.contains(&candidate.client) {
                return true;
            }
            if identity.is_empty() {
                selected = Some(candidate);
                return false;
            }
            let released = inner.ipv4_released.get(&candidate.client).copied();
            match released {
                None => {
                    selected = Some(candidate);
                    selected_release = None;
                    false
                }
                Some(rel_time) => {
                    let take = match (selected, selected_release) {
                        (None, _) => true,
                        (Some(_), Some(cur_rel)) => rel_time < cur_rel,
                        (Some(_), None) => false,
                    };
                    if take {
                        selected = Some(candidate);
                        selected_release = Some(rel_time);
                    }
                    true
                }
            }
        });
        selected
    }

    fn commit_ipv4_lease(inner: &mut IpPoolInner, lease: Ipv4PoolLease, identity: &str) {
        inner.ipv4_used_set.insert(lease.client);
        inner.ipv4_released.remove(&lease.client);
        if let Some(prev_id) = inner.ipv4_identity.get(&lease.client).cloned()
            && !prev_id.is_empty()
            && prev_id != identity
            && inner.ipv4_address.get(&prev_id) == Some(&lease.client)
        {
            inner.ipv4_address.remove(&prev_id);
        }
        if !identity.is_empty() {
            if let Some(prev_addr) = inner.ipv4_address.get(identity).copied()
                && prev_addr != lease.client
            {
                inner.ipv4_identity.remove(&prev_addr);
                inner.ipv4_released.remove(&prev_addr);
            }
            inner
                .ipv4_identity
                .insert(lease.client, identity.to_string());
            inner
                .ipv4_address
                .insert(identity.to_string(), lease.client);
        } else {
            inner.ipv4_identity.remove(&lease.client);
        }
    }

    fn find_available_ipv6_address(
        inner: &IpPoolInner,
        identity: &str,
        require_identity: bool,
    ) -> Option<Ipv6Addr> {
        let prefix = inner.ipv6_prefix?;
        let server = inner.ipv6_server?;
        if require_identity {
            let prev = *inner.ipv6_address.get(identity)?;
            if !prefix.contains(IpAddr::V6(prev)) || prev == server {
                return None;
            }
            return (!inner.ipv6_used_set.contains(&prev)).then_some(prev);
        }
        let IpAddr::V6(base) = prefix.addr() else {
            return None;
        };
        let mut selected: Option<Ipv6Addr> = None;
        let mut selected_release: Option<Instant> = None;
        let mut visited = 0usize;
        let mut cur_opt = next_ipv6(base);
        while let Some(current) = cur_opt {
            if !prefix.contains(IpAddr::V6(current)) || visited >= IP_POOL_MAXIMUM_SIZE {
                break;
            }
            if current != server {
                visited += 1;
                if !inner.ipv6_used_set.contains(&current) {
                    if identity.is_empty() {
                        return Some(current);
                    }
                    let has_identity = inner
                        .ipv6_identity
                        .get(&current)
                        .is_some_and(|s| !s.is_empty());
                    if has_identity || inner.ipv6_address.len() < IP_POOL_MAXIMUM_SIZE {
                        match inner.ipv6_released.get(&current).copied() {
                            None => {
                                selected = Some(current);
                                break;
                            }
                            Some(rel_time) => {
                                let take = match (selected, selected_release) {
                                    (None, _) => true,
                                    (Some(_), Some(cur_rel)) => rel_time < cur_rel,
                                    (Some(_), None) => false,
                                };
                                if take {
                                    selected = Some(current);
                                    selected_release = Some(rel_time);
                                }
                            }
                        }
                    }
                }
            }
            cur_opt = next_ipv6(current);
        }
        selected
    }

    fn commit_ipv6_address(inner: &mut IpPoolInner, address: Ipv6Addr, identity: &str) {
        inner.ipv6_used_set.insert(address);
        inner.ipv6_released.remove(&address);
        if let Some(prev_id) = inner.ipv6_identity.get(&address).cloned()
            && !prev_id.is_empty()
            && prev_id != identity
            && inner.ipv6_address.get(&prev_id) == Some(&address)
        {
            inner.ipv6_address.remove(&prev_id);
        }
        if !identity.is_empty() {
            if let Some(prev_addr) = inner.ipv6_address.get(identity).copied()
                && prev_addr != address
            {
                inner.ipv6_identity.remove(&prev_addr);
                inner.ipv6_released.remove(&prev_addr);
            }
            inner.ipv6_identity.insert(address, identity.to_string());
            inner.ipv6_address.insert(identity.to_string(), address);
        } else {
            inner.ipv6_identity.remove(&address);
        }
    }
}

pub fn resolve_ipv4_pool_topology(topology: &str) -> Result<String> {
    if topology.is_empty() {
        return Ok(IPV4_TOPOLOGY_NET30.to_string());
    }
    match topology {
        IPV4_TOPOLOGY_SUBNET | IPV4_TOPOLOGY_P2P | IPV4_TOPOLOGY_NET30 => Ok(topology.to_string()),
        _ => Err(Error::msg(format!(
            "unsupported IPv4 topology: {}",
            topology
        ))),
    }
}

fn last_ipv4_in_prefix(prefix: IpPrefix) -> Ipv4Addr {
    let IpAddr::V4(masked) = prefix.masked().addr() else {
        unreachable!();
    };
    let host_bits = 32u32.saturating_sub(prefix.bits() as u32);
    if host_bits == 0 {
        return masked;
    }
    let last = u32::from(masked) | ((1u32 << host_bits) - 1);
    Ipv4Addr::from(last)
}

fn add_ipv4(addr: Ipv4Addr, offset: i64) -> Option<Ipv4Addr> {
    let value = (u32::from(addr) as i64) + offset;
    if value < 0 || value > (u32::MAX as i64) {
        return None;
    }
    Some(Ipv4Addr::from(value as u32))
}

fn next_ipv6(addr: Ipv6Addr) -> Option<Ipv6Addr> {
    u128::from(addr).checked_add(1).map(Ipv6Addr::from)
}
