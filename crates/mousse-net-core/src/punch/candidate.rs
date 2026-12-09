//! Punch candidates (wire.md 14.2): a UDP address one side offers, and the
//! rules every receiver applies before it sends a single packet there.
//!
//! The receiver classifies each candidate itself with [`classify`]; the
//! sender's view of an address never counts.

use std::net::{IpAddr, SocketAddr};

use super::classify::{classify, AddrClass};

/// Most candidates in one offer or answer, and most targets one attempt
/// pings.
pub const MAX_CANDIDATES: usize = 8;

/// UDP service ports a punch never targets: SSDP, mDNS and memcached.
pub const BLOCKED_PORTS: [u16; 3] = [1900, 5353, 11211];

/// One UDP address offered by a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Candidate {
    /// The address, 4 or 16 bytes on the wire.
    pub ip: IpAddr,
    /// The UDP port.
    pub port: u16,
}

impl Candidate {
    /// A candidate for `addr`.
    pub fn new(addr: SocketAddr) -> Self {
        Self {
            ip: addr.ip(),
            port: addr.port(),
        }
    }

    /// The socket address to send to.
    pub fn socket_addr(&self) -> SocketAddr {
        SocketAddr::new(self.ip, self.port)
    }

    /// The same candidate with an IPv4-mapped IPv6 address written as IPv4.
    pub fn normalized(self) -> Self {
        let ip = match self.ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            v4 => v4,
        };
        Self {
            ip,
            port: self.port,
        }
    }
}

/// Why a peer's candidate is not pinged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CandidateDrop {
    /// Class `tailnet` or `forbidden`.
    Class(AddrClass),
    /// IPv4 link-local `169.254.0.0/16` (covers cloud metadata).
    LinkLocal,
    /// Port 0 or below 1024.
    LowPort,
    /// A UDP service port in [`BLOCKED_PORTS`].
    ServicePort,
    /// The same address and port as an earlier candidate.
    Duplicate,
    /// A `lan` candidate while this device's `lan` way is off.
    LanOff,
    /// A `lan` candidate on no subnet of this device's LAN interfaces.
    OffLink,
}

impl CandidateDrop {
    /// Stable snake_case name, used in test vectors.
    pub fn name(self) -> &'static str {
        match self {
            Self::Class(AddrClass::Tailnet) => "tailnet",
            Self::Class(_) => "forbidden",
            Self::LinkLocal => "link_local",
            Self::LowPort => "low_port",
            Self::ServicePort => "service_port",
            Self::Duplicate => "duplicate",
            Self::LanOff => "lan_off",
            Self::OffLink => "off_link",
        }
    }
}

/// Check one peer candidate on its own (no duplicate check). Returns the
/// normalized candidate and its class (`lan` or `public`).
pub fn check_candidate(candidate: Candidate) -> Result<(Candidate, AddrClass), CandidateDrop> {
    let c = candidate.normalized();
    let class = classify(c.ip);
    if cfg!(mousse_control = "punch-forbidden-candidates") {
        // The control build pings whatever the peer offers.
        return Ok((c, class));
    }
    if let IpAddr::V4(v4) = c.ip {
        if v4.octets()[0] == 169 && v4.octets()[1] == 254 {
            return Err(CandidateDrop::LinkLocal);
        }
    }
    match class {
        AddrClass::Lan | AddrClass::Public => {}
        other => return Err(CandidateDrop::Class(other)),
    }
    if c.port < 1024 {
        return Err(CandidateDrop::LowPort);
    }
    if BLOCKED_PORTS.contains(&c.port) {
        return Err(CandidateDrop::ServicePort);
    }
    Ok((c, class))
}

/// One of this device's LAN interfaces: an address and its prefix length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LanInterface {
    /// The interface address.
    pub addr: IpAddr,
    /// The subnet prefix length in bits.
    pub prefix: u8,
}

impl LanInterface {
    /// Whether `ip` is on this interface's subnet (same family, same
    /// prefix). A prefix longer than the address never matches.
    pub fn on_link(&self, ip: IpAddr) -> bool {
        fn same(a: u128, b: u128, bits: u32, prefix: u8) -> bool {
            let prefix = u32::from(prefix);
            if prefix > bits {
                return false;
            }
            let shift = bits - prefix;
            if shift >= bits {
                return true;
            }
            (a >> shift) == (b >> shift)
        }
        let ip = Candidate { ip, port: 0 }.normalized().ip;
        // An IPv4-mapped interface address carries a v6 prefix (/120 is
        // /24): convert both, so the subnet stays the same.
        let (own, prefix) = match self.addr {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) if self.prefix >= 96 => (IpAddr::V4(v4), self.prefix - 96),
                Some(_) => return false,
                None => (self.addr, self.prefix),
            },
            v4 => (v4, self.prefix),
        };
        match (own, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => same(
                u128::from(u32::from(a)),
                u128::from(u32::from(b)),
                32,
                prefix,
            ),
            (IpAddr::V6(a), IpAddr::V6(b)) => same(u128::from(a), u128::from(b), 128, prefix),
            _ => false,
        }
    }
}

/// What decides whether a peer's `lan` address may get packets: this
/// device's own `lan` way and its LAN interfaces.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LanScope {
    /// This device's `lan` way is on.
    pub lan_way: bool,
    /// This device's LAN interfaces.
    pub interfaces: Vec<LanInterface>,
    /// Loopback counts as an on-link `lan` address. Only a build whose
    /// route policy dials loopback (debug builds, for tests on one
    /// machine) sets it; release builds never do.
    pub loopback: bool,
}

impl LanScope {
    /// Whether this device has any LAN path at all.
    pub fn usable(&self) -> bool {
        self.lan_way && !self.interfaces.is_empty()
    }

    fn admits(&self, ip: IpAddr) -> Result<(), CandidateDrop> {
        if !self.lan_way {
            return Err(CandidateDrop::LanOff);
        }
        if self.interfaces.iter().any(|i| i.on_link(ip)) {
            Ok(())
        } else {
            Err(CandidateDrop::OffLink)
        }
    }
}

/// Check one address this device would send to: a peer candidate or the
/// source of a received ping. Applies [`check_candidate`] and, for a `lan`
/// address, the [`LanScope`]. Returns the normalized address.
pub fn check_target(
    candidate: Candidate,
    lan: &LanScope,
) -> Result<(Candidate, AddrClass), CandidateDrop> {
    if let Some(c) = loopback_lan(candidate, lan) {
        return Ok((c, AddrClass::Lan));
    }
    let (c, class) = check_candidate(candidate)?;
    if class == AddrClass::Lan && !cfg!(mousse_control = "punch-forbidden-candidates") {
        lan.admits(c.ip)?;
    }
    Ok((c, class))
}

/// A loopback candidate with an allowed port, normalized, when `lan`
/// lets loopback stand in for a LAN address.
pub(crate) fn loopback_lan(candidate: Candidate, lan: &LanScope) -> Option<Candidate> {
    let c = candidate.normalized();
    // Debug builds only, whatever the caller sets: a release build never
    // treats loopback as a LAN address.
    let ok = cfg!(debug_assertions)
        && lan.loopback
        && lan.lan_way
        && c.ip.is_loopback()
        && c.port >= 1024
        && !BLOCKED_PORTS.contains(&c.port);
    ok.then_some(c)
}

/// The result of filtering one candidate list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filtered {
    /// Accepted candidates in offer order, normalized, with their class.
    pub accepted: Vec<(Candidate, AddrClass)>,
    /// Dropped candidates with the reason, in offer order.
    pub dropped: Vec<(Candidate, CandidateDrop)>,
}

/// Apply the accept rules to a peer's candidate list: class `lan` or
/// `public` only, no link-local, no low or service ports, `lan` only when
/// this device's `lan` way is on and the address is on-link for one of its
/// LAN interfaces, and no duplicates (after IPv4-mapped normalization).
pub fn filter_candidates(candidates: &[Candidate], lan: &LanScope) -> Filtered {
    let mut out = Filtered::default();
    for &candidate in candidates {
        match check_target(candidate, lan) {
            Err(why) => out.dropped.push((candidate, why)),
            Ok((c, class)) => {
                if out.accepted.iter().any(|(seen, _)| *seen == c) {
                    out.dropped.push((c, CandidateDrop::Duplicate));
                } else {
                    out.accepted.push((c, class));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(text: &str) -> Candidate {
        Candidate::new(text.parse().expect("socket address"))
    }

    /// Teredo (`2001::/32`) and benchmarking (`2001:2::/48`) addresses
    /// are dropped on receipt; the rest of `2001::/16` is public.
    #[test]
    fn teredo_and_benchmarking_candidates_are_dropped() {
        for bad in [
            "[2001::1]:5000",
            "[2001:0:4136:e378::1]:5000",
            "[2001:2::9]:5000",
        ] {
            assert_eq!(
                check_candidate(c(bad)).map(|_| ()).map_err(|e| e.name()),
                Err("forbidden"),
                "{bad}"
            );
        }
        assert!(check_candidate(c("[2001:4860::8888]:5000")).is_ok());
    }

    #[test]
    fn only_lan_and_public_on_ordinary_ports_pass() {
        let list = [
            c("192.168.1.5:40000"),
            c("8.8.8.8:5000"),
            c("[2606:4700::1111]:6000"),
            c("100.64.0.1:5000"),
            c("127.0.0.1:5000"),
            c("169.254.169.254:5000"),
            c("8.8.8.8:0"),
            c("8.8.8.8:53"),
            c("8.8.8.8:1900"),
            c("8.8.8.8:5353"),
            c("8.8.8.8:11211"),
            c("[::ffff:8.8.8.8]:5000"),
            c("[fe80::1]:5000"),
        ];
        let f = filter_candidates(&list, &home());
        let accepted: Vec<_> = f.accepted.iter().map(|(c, _)| c.socket_addr()).collect();
        assert_eq!(
            accepted,
            vec![
                "192.168.1.5:40000".parse().unwrap(),
                "8.8.8.8:5000".parse().unwrap(),
                "[2606:4700::1111]:6000".parse::<SocketAddr>().unwrap(),
            ]
        );
        let reasons: Vec<_> = f.dropped.iter().map(|(_, why)| why.name()).collect();
        assert_eq!(
            reasons,
            [
                "tailnet",
                "forbidden",
                "link_local",
                "low_port",
                "low_port",
                "service_port",
                "service_port",
                "service_port",
                "duplicate",
                "forbidden"
            ]
        );
    }

    fn home() -> LanScope {
        LanScope {
            loopback: false,
            lan_way: true,
            interfaces: vec![LanInterface {
                addr: "192.168.1.2".parse().unwrap(),
                prefix: 24,
            }],
        }
    }

    #[test]
    fn lan_candidates_must_be_on_link_with_the_lan_way_on() {
        let list = [
            c("192.168.1.9:4000"),
            c("10.0.0.2:4000"),
            c("192.168.2.9:4000"),
            c("8.8.8.8:4000"),
        ];
        let f = filter_candidates(&list, &home());
        let reasons: Vec<_> = f.dropped.iter().map(|(_, why)| why.name()).collect();
        assert_eq!(f.accepted.len(), 2);
        assert_eq!(reasons, ["off_link", "off_link"]);
        let off = LanScope {
            lan_way: false,
            ..home()
        };
        let f = filter_candidates(&list, &off);
        assert_eq!(f.accepted.len(), 1);
        assert_eq!(f.dropped[0].1, CandidateDrop::LanOff);
        let none = LanScope {
            loopback: false,
            lan_way: true,
            interfaces: vec![],
        };
        assert_eq!(filter_candidates(&list, &none).accepted.len(), 1);
    }

    #[test]
    fn mapped_interface_addresses_keep_their_subnet() {
        let mapped = LanInterface {
            addr: "::ffff:192.168.1.2".parse().unwrap(),
            prefix: 120,
        };
        assert!(mapped.on_link("192.168.1.77".parse().unwrap()));
        assert!(mapped.on_link("::ffff:192.168.1.77".parse().unwrap()));
        assert!(!mapped.on_link("192.168.2.77".parse().unwrap()));
        let plain = LanInterface {
            addr: "10.1.0.5".parse().unwrap(),
            prefix: 16,
        };
        assert!(plain.on_link("::ffff:10.1.200.1".parse().unwrap()));
        assert!(!plain.on_link("10.2.0.1".parse().unwrap()));
    }

    #[test]
    fn loopback_counts_as_lan_only_when_the_scope_says_so() {
        let mut lan = LanScope {
            lan_way: true,
            interfaces: vec![],
            loopback: false,
        };
        let c = Candidate::new("127.0.0.1:5000".parse().unwrap());
        assert!(check_target(c, &lan).is_err());
        lan.loopback = true;
        // Debug builds only: a release build never takes loopback.
        if !cfg!(debug_assertions) {
            assert!(check_target(c, &lan).is_err());
            return;
        }
        assert_eq!(check_target(c, &lan).unwrap().1, AddrClass::Lan);
        assert!(check_target(Candidate::new("127.0.0.1:80".parse().unwrap()), &lan).is_err());
        lan.lan_way = false;
        assert!(check_target(c, &lan).is_err());
    }
}
