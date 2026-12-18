//! Watching for network changes a caller must react to (Phase 1a §6 and
//! §8).
//!
//! - **Interfaces.** Every [`IoLimits::iface_poll_ms`] the watcher lists
//!   the interfaces through an [`InterfaceSource`]. A list that differs
//!   from the last one is a [`NetChange::Interfaces`]. IPv6 link-local
//!   addresses are left out first: nothing is dialled, offered, advertised
//!   or punched on one, and interfaces that carry only such an address
//!   (macOS `awdl0`, `llw0`, VPN `utun`s) come and go on their own.
//!   Container and VM bridge interfaces (Docker's `docker0`, `br-*` and
//!   `veth*`, libvirt's `virbr*`, CNI, Podman, VirtualBox and VMware host
//!   networks) are left out too unless one carries a default route: each
//!   container start or stop adds or drops a `veth`, and none of them
//!   leads off this computer. VPN and tunnel interfaces (`tun`, `utun`,
//!   `wg`, `tailscale`) are never left out by name.
//! - **Wake.** The monotonic clock counts time asleep (see
//!   [`Clock::mono`]); the timer that paces the polls need not. When the
//!   clock ran more than [`IoLimits::wake_jump_ms`] past one poll
//!   interval, the computer slept: [`NetChange::Wake`].
//!
//! Neither change says which connections still work. The caller pings
//! them ([`Connection::ping`](crate::Connection::ping)) and redials.

use std::sync::Arc;

use mousse_net_core::Millis;
use tokio::sync::mpsc;

use crate::clock::Clock;
use crate::limits::{ms, IoLimits};

/// A change the watcher saw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetChange {
    /// The interfaces or their addresses changed.
    Interfaces,
    /// The computer slept for about `slept_ms` and woke.
    Wake {
        /// How much longer than one poll interval the monotonic clock ran.
        slept_ms: u64,
    },
}

/// Lists the interfaces.
pub trait InterfaceSource: Send + Sync {
    /// The interfaces now, in a form that is equal when nothing changed.
    fn snapshot(&self) -> Vec<String>;

    /// The names of the interfaces that carry a usable default route now,
    /// or `None` when that is not known (no route table read). A container
    /// or VM bridge named here counts as a real network; with `None` no
    /// bridge is left out (fail open).
    fn routed(&self) -> Option<Vec<String>> {
        None
    }
}

/// The computer's interfaces other than loopback: name, address and
/// whether each is up.
pub struct SystemInterfaces;

impl InterfaceSource for SystemInterfaces {
    fn snapshot(&self) -> Vec<String> {
        let mut list: Vec<String> = if_addrs::get_if_addrs()
            .unwrap_or_default()
            .into_iter()
            .filter(|i| !i.is_loopback())
            .map(|i| {
                let up = if i.is_oper_up() { "up" } else { "down" };
                format!("{} {} {up}", i.name, i.ip())
            })
            .collect();
        list.sort();
        list.dedup();
        list
    }

    fn routed(&self) -> Option<Vec<String>> {
        default_route_interfaces()
    }
}

/// The interfaces with a usable default route, from the kernel's route
/// tables (Linux and Android). `None` where no table is read (other
/// systems) or the IPv4 table cannot be read.
fn default_route_interfaces() -> Option<Vec<String>> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let v4 = std::fs::read_to_string("/proc/net/route").ok()?;
        let v6 = std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
        Some(default_routes_from(&v4, &v6))
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        None
    }
}

/// `RTF_UP` in both route tables.
const RTF_UP: u32 = 0x1;
/// `RTF_REJECT`: an unreachable route, not a way out.
const RTF_REJECT: u32 = 0x200;

/// The interface names with a usable default route in `/proc/net/route`
/// (`v4`: `Iface Destination Gateway Flags RefCnt Use Metric Mask ...`,
/// destination and mask `00000000`, flags with `RTF_UP`) and
/// `/proc/net/ipv6_route` (`v6`: prefix `::/0`, flags with `RTF_UP` and
/// without `RTF_REJECT`, device last).
#[cfg_attr(
    not(any(target_os = "linux", target_os = "android", test)),
    allow(dead_code)
)]
fn default_routes_from(v4: &str, v6: &str) -> Vec<String> {
    let flags = |w: &str| u32::from_str_radix(w, 16).unwrap_or(0);
    let mut names: Vec<String> = v4
        .lines()
        .skip(1)
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let default = w.len() >= 8
                && w[1] == "00000000"
                && w[7] == "00000000"
                && flags(w[3]) & RTF_UP != 0
                && flags(w[3]) & RTF_REJECT == 0;
            default.then(|| w[0].to_owned())
        })
        .chain(v6.lines().filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let default = w.len() >= 10
                && w[0].bytes().all(|b| b == b'0')
                && w[1] == "00"
                && flags(w[8]) & RTF_UP != 0
                && flags(w[8]) & RTF_REJECT == 0
                && w[9] != "lo";
            default.then(|| w[9].to_owned())
        }))
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Whether `name` is unmistakably a container or VM interface: Docker
/// (`docker*`, its per-network `br-` plus 12 hex digits, `veth*`), CNI,
/// Podman, libvirt, VirtualBox and VMware host networks. A user bridge
/// such as `br-lan` or `br0` is not, nor is any VPN or tunnel.
fn is_virtual_bridge(name: &str) -> bool {
    const PREFIXES: [&str; 7] = [
        "veth", "docker", "cni", "podman", "virbr", "vboxnet", "vmnet",
    ];
    let docker_network = name
        .strip_prefix("br-")
        .is_some_and(|id| id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit()));
    docker_network || PREFIXES.iter().any(|p| name.starts_with(p))
}

/// An entry `name address up|down` split from the right, so a name with
/// spaces (Windows' `Ethernet 2`, `Wi-Fi 2`) stays whole.
fn split_entry(entry: &str) -> (&str, Option<&str>) {
    let mut parts = entry.trim_end().rsplitn(3, ' ');
    let _state = parts.next();
    let ip = parts.next();
    match parts.next() {
        Some(name) => (name, ip),
        None => (entry, None),
    }
}

/// Tells a sleep from an ordinary poll by how far the monotonic clock ran.
#[derive(Clone, Copy, Debug)]
pub struct WakeDetector {
    last: Millis,
    poll_ms: u64,
    jump_ms: u64,
}

impl WakeDetector {
    /// A detector whose last poll was at `now`.
    pub fn new(now: Millis, limits: &IoLimits) -> Self {
        Self {
            last: now,
            poll_ms: limits.iface_poll_ms(),
            jump_ms: limits.wake_jump_ms(),
        }
    }

    /// A poll ran at `now`. Returns how long the computer slept when the
    /// clock ran more than the jump past one poll interval.
    pub fn poll(&mut self, now: Millis) -> Option<u64> {
        let ran = now.since(self.last);
        self.last = now;
        (ran > self.poll_ms.saturating_add(self.jump_ms)).then(|| ran - self.poll_ms)
    }
}

/// The entries of an interface list (`name address up|down`) that can
/// matter to a connection: all but IPv6 link-local addresses (`fe80::/10`)
/// and container or VM interfaces that carry no default route (`routed`
/// names those that do; `None`, unknown, leaves every one in). An entry
/// that does not read as one is kept.
fn relevant(list: Vec<String>, routed: Option<&[String]>) -> Vec<String> {
    list.into_iter()
        .filter(|entry| {
            let (name, ip) = split_entry(entry);
            if let Some(routed) = routed {
                if is_virtual_bridge(name) && !routed.iter().any(|r| r == name) {
                    return false;
                }
            }
            let ip = ip
                .and_then(|word| word.split('%').next())
                .and_then(|word| word.parse::<std::net::IpAddr>().ok());
            !matches!(ip, Some(std::net::IpAddr::V6(v6)) if v6.segments()[0] & 0xffc0 == 0xfe80)
        })
        .collect()
}

/// Watch the network until the receiver is dropped. Must be called inside
/// a tokio runtime.
pub fn watch(
    clock: Arc<dyn Clock>,
    source: Arc<dyn InterfaceSource>,
    limits: &IoLimits,
) -> mpsc::UnboundedReceiver<NetChange> {
    let (tx, rx) = mpsc::unbounded_channel();
    let poll = ms(limits.iface_poll_ms());
    let mut wake = WakeDetector::new(clock.mono(), limits);
    tokio::spawn(async move {
        let mut seen = relevant(source.snapshot(), source.routed().as_deref());
        loop {
            tokio::time::sleep(poll).await;
            if tx.is_closed() {
                return;
            }
            if let Some(slept_ms) = wake.poll(clock.mono()) {
                let _ = tx.send(NetChange::Wake { slept_ms });
            }
            let now = relevant(source.snapshot(), source.routed().as_deref());
            if now != seen {
                seen = now;
                let _ = tx.send(NetChange::Interfaces);
            }
        }
    });
    rx
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use super::*;
    use crate::clock::ManualClock;

    struct Listed(Mutex<Vec<String>>);

    impl InterfaceSource for Listed {
        fn snapshot(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }
    }

    /// Nothing within three polls.
    async fn quiet(changes: &mut mpsc::UnboundedReceiver<NetChange>) -> bool {
        let three = Duration::from_millis(IoLimits::DEFAULT.iface_poll_ms() * 3);
        tokio::time::timeout(three, changes.recv()).await.is_err()
    }

    #[tokio::test(start_paused = true)]
    async fn a_monotonic_jump_is_a_wake_and_a_new_interface_list_a_change() {
        let clock = Arc::new(ManualClock::new());
        clock.freeze_mono();
        let wifi = "wlan0 192.168.1.20 up".to_owned();
        let source = Arc::new(Listed(Mutex::new(vec![wifi.clone()])));
        let mut changes = watch(clock.clone(), source.clone(), &IoLimits::DEFAULT);
        assert!(quiet(&mut changes).await);

        // Up to the jump past one interval is no sleep.
        let interval = IoLimits::DEFAULT.iface_poll_ms();
        let jump = IoLimits::DEFAULT.wake_jump_ms();
        clock.advance_mono(interval + jump);
        assert!(quiet(&mut changes).await);
        clock.advance_mono(interval + jump + 1);
        assert_eq!(
            changes.recv().await,
            Some(NetChange::Wake { slept_ms: jump + 1 })
        );
        assert!(quiet(&mut changes).await);

        // Another address, then the old one back: two changes.
        *source.0.lock().unwrap() = vec!["wlan0 10.0.0.7 up".to_owned()];
        assert_eq!(changes.recv().await, Some(NetChange::Interfaces));
        assert!(quiet(&mut changes).await);
        *source.0.lock().unwrap() = vec![wifi];
        assert_eq!(changes.recv().await, Some(NetChange::Interfaces));
        assert!(quiet(&mut changes).await);
    }

    /// An interface with only an IPv6 link-local address going up and
    /// down (macOS `awdl0`), or such an address coming and going, is no
    /// change. A computer that started with no usable address and then got
    /// one is; so is a VPN address going, or an interface with an IPv4
    /// address going down.
    #[tokio::test(start_paused = true)]
    async fn link_local_ipv6_alone_is_no_change() {
        let clock = Arc::new(ManualClock::new());
        clock.freeze_mono();
        let mac = |extra: &[&str]| -> Vec<String> {
            let mut list = vec!["en0 fe80::a8 up".to_owned(), "utun4 fe80::b4 up".to_owned()];
            list.extend(extra.iter().map(|s| (*s).to_owned()));
            list
        };
        // Started before the network was up: link-local only.
        let source = Arc::new(Listed(Mutex::new(mac(&[]))));
        let mut changes = watch(clock.clone(), source.clone(), &IoLimits::DEFAULT);
        assert!(quiet(&mut changes).await);
        for list in [
            mac(&["awdl0 fe80::c1 up"]),
            mac(&["awdl0 fe80::c1 down"]),
            mac(&["llw0 fe80::d2%llw0 up"]),
            mac(&[]),
        ] {
            *source.0.lock().unwrap() = list;
            assert!(quiet(&mut changes).await);
        }
        // The address appears.
        let joined = ["en0 192.168.77.20 up", "utun4 100.101.2.3 up"];
        *source.0.lock().unwrap() = mac(&joined);
        assert_eq!(changes.recv().await, Some(NetChange::Interfaces));
        *source.0.lock().unwrap() = mac(&[joined[0], joined[1], "awdl0 fe80::c1 up"]);
        assert!(quiet(&mut changes).await);
        // The VPN address goes.
        *source.0.lock().unwrap() = mac(&[joined[0]]);
        assert_eq!(changes.recv().await, Some(NetChange::Interfaces));
        // Wi-Fi goes down.
        *source.0.lock().unwrap() = mac(&["en0 192.168.77.20 down"]);
        assert_eq!(changes.recv().await, Some(NetChange::Interfaces));
        // A global or unique local IPv6 address is a change too.
        *source.0.lock().unwrap() = mac(&["en0 192.168.77.20 down", "en0 fd12::5 up"]);
        assert_eq!(changes.recv().await, Some(NetChange::Interfaces));
    }

    /// A list whose default routes can be set.
    struct Routed(Mutex<(Vec<String>, Option<Vec<String>>)>);

    impl InterfaceSource for Routed {
        fn snapshot(&self) -> Vec<String> {
            self.0.lock().unwrap().0.clone()
        }
        fn routed(&self) -> Option<Vec<String>> {
            self.0.lock().unwrap().1.clone()
        }
    }

    /// Docker and VM churn (a `veth` per container, `docker0` and `br-*`
    /// bridges, `virbr0`) is no change while none carries the default
    /// route. A VPN tunnel coming up is; so is a bridge that does carry
    /// the default route going.
    #[tokio::test(start_paused = true)]
    async fn unrouted_container_bridges_are_no_change_and_tunnels_are() {
        let clock = Arc::new(ManualClock::new());
        clock.freeze_mono();
        let host = |extra: &[&str]| -> Vec<String> {
            let mut list = vec!["wlan0 192.168.1.20 up".to_owned()];
            list.extend(extra.iter().map(|s| (*s).to_owned()));
            list
        };
        let routed = Some(vec!["wlan0".to_owned()]);
        let source = Arc::new(Routed(Mutex::new((host(&[]), routed))));
        let mut changes = watch(clock.clone(), source.clone(), &IoLimits::DEFAULT);
        assert!(quiet(&mut changes).await);
        for list in [
            host(&["docker0 172.17.0.1 up"]),
            host(&["docker0 172.17.0.1 up", "veth1a2b3c fe80::1 up"]),
            host(&[
                "docker0 172.17.0.1 up",
                "veth1a2b3c 169.254.3.1 up",
                "br-0f1e2d3c4b5a 172.18.0.1 up",
            ]),
            host(&[
                "docker0 172.17.0.1 down",
                "virbr0 192.168.122.1 up",
                "vboxnet0 192.168.56.1 up",
            ]),
            host(&["cni0 10.88.0.1 up", "podman1 10.89.0.1 up"]),
            host(&[]),
        ] {
            source.0.lock().unwrap().0 = list;
            assert!(quiet(&mut changes).await);
        }
        // A VPN comes up: tunnels are never filtered by name.
        for tunnel in [
            "tun0 10.8.0.2 up",
            "wg0 10.0.0.2 up",
            "tailscale0 100.70.1.2 up",
        ] {
            source.0.lock().unwrap().0 = host(&[tunnel]);
            assert_eq!(
                changes.recv().await,
                Some(NetChange::Interfaces),
                "{tunnel}"
            );
            source.0.lock().unwrap().0 = host(&[]);
            assert_eq!(
                changes.recv().await,
                Some(NetChange::Interfaces),
                "{tunnel}"
            );
        }
        // A user's LAN bridge is never left out by name, routed or not.
        source.0.lock().unwrap().0 = host(&["br-lan 192.168.2.1 up"]);
        assert_eq!(changes.recv().await, Some(NetChange::Interfaces));
        // A Docker bridge that carries the default route is a real network.
        *source.0.lock().unwrap() = (
            host(&["docker0 172.17.0.1 up"]),
            Some(vec!["docker0".to_owned()]),
        );
        assert_eq!(changes.recv().await, Some(NetChange::Interfaces));
        source.0.lock().unwrap().0 = host(&[]);
        assert_eq!(changes.recv().await, Some(NetChange::Interfaces));
        // Routes unknown: fail open, every interface counts.
        source.0.lock().unwrap().1 = None;
        source.0.lock().unwrap().0 = host(&["veth9 10.1.0.1 up"]);
        assert_eq!(changes.recv().await, Some(NetChange::Interfaces));
    }

    /// A Windows name with spaces keeps its address readable: a link-local
    /// address on `Wi-Fi 2` is still left out.
    #[test]
    fn names_with_spaces_are_split_from_the_right() {
        assert_eq!(
            split_entry("Ethernet 2 192.168.1.5 up"),
            ("Ethernet 2", Some("192.168.1.5"))
        );
        let kept = relevant(
            vec![
                "Wi-Fi 2 fe80::1%12 up".to_owned(),
                "Ethernet 2 192.168.1.5 up".to_owned(),
            ],
            None,
        );
        assert_eq!(kept, ["Ethernet 2 192.168.1.5 up"]);
    }

    #[test]
    fn default_routes_are_read_from_both_route_tables() {
        let v4 = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n\
                  wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\n\
                  docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\n\
                  wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\n\
                  eth1\t00000000\t0101A8C0\t0002\t0\t0\t600\t00000000\n\
                  eth2\t00000000\t0101A8C0\t0003\t0\t0\t600\t0000FFFF\n";
        let v6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 wg0\n\
                  00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n\
                  fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 docker0\n";
        assert_eq!(default_routes_from(v4, v6), ["wg0", "wlan0"]);
        assert!(is_virtual_bridge("veth9f8e7d") && is_virtual_bridge("br-0f1e2d3c4b5a"));
        assert!(!is_virtual_bridge("br-lan") && !is_virtual_bridge("br0"));
        assert!(
            !is_virtual_bridge("utun4") && !is_virtual_bridge("wg0") && !is_virtual_bridge("tun0")
        );
    }

    #[test]
    fn the_system_list_leaves_out_loopback_and_is_stable() {
        let first = SystemInterfaces.snapshot();
        assert!(
            first
                .iter()
                .all(|i| !i.contains(" 127.0.0.1 ") && !i.contains(" ::1 ")),
            "{first:?}"
        );
        assert_eq!(SystemInterfaces.snapshot(), first);
    }

    #[test]
    fn the_jump_is_measured_from_the_last_poll() {
        let limits = IoLimits::DEFAULT;
        let mut wake = WakeDetector::new(Millis(1_000), &limits);
        let late = limits.iface_poll_ms() + limits.wake_jump_ms();
        // Slow polls that each stay within the jump add up to no sleep.
        assert_eq!(wake.poll(Millis(1_000 + late)), None);
        assert_eq!(wake.poll(Millis(1_000 + 2 * late)), None);
        assert_eq!(
            wake.poll(Millis(1_000 + 3 * late + 60_000)),
            Some(limits.wake_jump_ms() + 60_000)
        );
        // A clock that did not move is no sleep either.
        assert_eq!(wake.poll(Millis(1_000 + 3 * late + 60_000)), None);
    }
}
