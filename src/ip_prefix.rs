use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::error::{Error, Result};

/// Exact equivalent of Go's `netip.Prefix`: stores an `IpAddr` (which may retain host bits,
/// e.g. `10.8.0.2/24` for interface addresses) alongside its prefix bit length (`0..=32` or `0..=128`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpPrefix {
    addr: IpAddr,
    bits: u8,
}

impl IpPrefix {
    pub fn new(addr: IpAddr, bits: u8) -> Result<Self> {
        let addr = unmap_ip(addr);
        let max_bits = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if bits > max_bits {
            return Err(Error::msg(format!(
                "prefix length {} out of range for {}",
                bits, addr
            )));
        }
        Ok(Self { addr, bits })
    }

    pub fn must_parse(text: &str) -> Self {
        text.parse().expect("valid IpPrefix literal")
    }

    pub const fn addr(self) -> IpAddr {
        self.addr
    }

    pub const fn bits(self) -> u8 {
        self.bits
    }

    pub const fn is_ipv4(self) -> bool {
        matches!(self.addr, IpAddr::V4(_))
    }

    pub const fn is_ipv6(self) -> bool {
        matches!(self.addr, IpAddr::V6(_))
    }

    pub fn masked(self) -> Self {
        match self.addr {
            IpAddr::V4(v4) => {
                let raw = u32::from(v4);
                let mask = if self.bits == 0 {
                    0
                } else {
                    !0u32 << (32 - self.bits)
                };
                Self {
                    addr: IpAddr::V4(Ipv4Addr::from(raw & mask)),
                    bits: self.bits,
                }
            }
            IpAddr::V6(v6) => {
                let raw = u128::from(v6);
                let mask = if self.bits == 0 {
                    0
                } else {
                    !0u128 << (128 - self.bits)
                };
                Self {
                    addr: IpAddr::V6(Ipv6Addr::from(raw & mask)),
                    bits: self.bits,
                }
            }
        }
    }

    pub fn contains(self, candidate: IpAddr) -> bool {
        let candidate = unmap_ip(candidate);
        match (self.masked().addr, candidate) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                if self.bits == 0 {
                    return true;
                }
                let mask = !0u32 << (32 - self.bits);
                (u32::from(ip) & mask) == u32::from(net)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                if self.bits == 0 {
                    return true;
                }
                let mask = !0u128 << (128 - self.bits);
                (u128::from(ip) & mask) == u128::from(net)
            }
            _ => false,
        }
    }

    pub fn ipv4_netmask(self) -> Option<Ipv4Addr> {
        if !self.is_ipv4() {
            return None;
        }
        let mask = if self.bits == 0 {
            0
        } else {
            !0u32 << (32 - self.bits)
        };
        Some(Ipv4Addr::from(mask))
    }

    pub fn from_ipv4_and_netmask(addr: Ipv4Addr, mask: Ipv4Addr) -> Result<Self> {
        let mask_u32 = u32::from(mask);
        let ones = mask_u32.leading_ones();
        let expected = if ones == 0 { 0 } else { !0u32 << (32 - ones) };
        if mask_u32 != expected {
            return Err(Error::msg(format!("non-contiguous IPv4 netmask: {}", mask)));
        }
        Self::new(IpAddr::V4(addr), ones as u8)
    }
}

pub fn unmap_ip(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

impl FromStr for IpPrefix {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let (addr_str, bits_str) = s
            .split_once('/')
            .ok_or_else(|| Error::msg(format!("invalid prefix {:?}: missing '/'", s)))?;
        let addr: IpAddr = addr_str
            .parse()
            .map_err(|e| Error::msg(format!("invalid prefix address {:?}: {}", addr_str, e)))?;
        let bits: u8 = bits_str
            .parse()
            .map_err(|e| Error::msg(format!("invalid prefix length {:?}: {}", bits_str, e)))?;
        Self::new(addr, bits)
    }
}
