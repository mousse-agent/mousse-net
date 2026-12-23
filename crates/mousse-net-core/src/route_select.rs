//! One ranked list and one loop for picking a path to a computer.
//!
//! Every way of reaching a computer has a fixed cost: LAN 1, Tailscale 1.5,
//! a public address or port forward 2, direct QUIC 2, an SSH or tunnel
//! (WSS) route 2.5, a relay 3. Each way also has a live health: whether
//! its last try worked, whether it carries the live path now, and a
//! backoff after failures. The loop uses the cheapest healthy way. While a
//! path is up it keeps trying the cheaper ways that are due, and moves the
//! moment one is proven (the new path is up before the old one closes; a
//! failed try never touches the working path). When the live path dies,
//! the others are tried in cost order. When none works the computer shows
//! offline and the loop tries again as each backoff ends.
//!
//! Which ways exist at all is fixed by how the computer is linked
//! ([`Link`]) and what the person added or removed: a Plus computer gets
//! LAN, direct QUIC and its managed relay on its own; any other link gets
//! LAN; every other way exists only once the person added it, and a way
//! the person removed never comes back on its own.
//!
//! Pure: time is passed in as milliseconds on any monotonic clock, so the
//! phone and the desktop run the very same code, and tests replay it.

/// A way of reaching a computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Way {
    /// TCP to a LAN address (same Wi-Fi).
    Lan,
    /// TCP to a tailnet address.
    Tailscale,
    /// TCP to a public address or a port forward.
    Public,
    /// A QUIC path punched through a live session.
    Quic,
    /// WSS through the owner's tunnel.
    Tunnel,
    /// SSH stdio.
    Ssh,
    /// A relay.
    Relay,
}

impl Way {
    /// Every way, cheapest first.
    pub const ALL: [Way; 7] = [
        Way::Lan,
        Way::Tailscale,
        Way::Public,
        Way::Quic,
        Way::Tunnel,
        Way::Ssh,
        Way::Relay,
    ];

    /// The cost, in tenths: lower is better.
    pub fn cost(self) -> u16 {
        match self {
            Way::Lan => 10,
            Way::Tailscale => 15,
            Way::Public | Way::Quic => 20,
            Way::Tunnel | Way::Ssh => 25,
            Way::Relay => 30,
        }
    }

    /// The name shown in routes and logs.
    pub fn name(self) -> &'static str {
        match self {
            Way::Lan => "lan",
            Way::Tailscale => "tailnet",
            Way::Public => "public",
            Way::Quic => "quic",
            Way::Tunnel => "tunnel",
            Way::Ssh => "ssh",
            Way::Relay => "relay",
        }
    }

    /// The way `name` names ([`Way::name`]), if any.
    pub fn from_name(name: &str) -> Option<Way> {
        Way::ALL.into_iter().find(|w| w.name() == name)
    }

    fn index(self) -> usize {
        self as usize
    }

    /// Whether it is dialled on its own: every way but QUIC, which is
    /// punched through a live session.
    pub fn dialled(self) -> bool {
        self != Way::Quic
    }
}

/// A set of ways: which ways a grant lets its device in on
/// ([`crate::grants::Grant::ways`]). Listed, named and stored in
/// [`Way::ALL`] order, with no duplicates.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct WaySet(u8);

/// Why a list of way names is not a [`WaySet`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WaySetError {
    /// The list is empty.
    Empty,
    /// A name is not one of [`Way::name`]'s.
    Unknown(String),
    /// A way is named twice.
    Duplicate(&'static str),
}

impl std::fmt::Display for WaySetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("ways is empty"),
            Self::Unknown(name) => write!(f, "unknown way {name:?}"),
            Self::Duplicate(name) => write!(f, "way {name:?} is listed twice"),
        }
    }
}

impl WaySet {
    /// No way at all.
    pub const EMPTY: WaySet = WaySet(0);
    /// Every way.
    pub const ALL: WaySet = WaySet((1 << Way::ALL.len()) - 1);
    /// An approved Plus phone (account choice): same Wi-Fi, direct QUIC
    /// and the computer's relay. Never the owner's tunnel by default.
    pub const ACCOUNT_PHONE: WaySet = WaySet::of(&[Way::Lan, Way::Quic, Way::Relay]);
    /// An automatic link to another computer of the account: every
    /// direct way, QUIC and the relay. Never the tunnel or SSH by default.
    pub const ACCOUNT_COMPUTER: WaySet =
        WaySet::of(&[Way::Lan, Way::Tailscale, Way::Public, Way::Quic, Way::Relay]);

    /// The set of `ways`.
    pub const fn of(ways: &[Way]) -> WaySet {
        let mut bits = 0u8;
        let mut i = 0;
        while i < ways.len() {
            bits |= 1 << (ways[i] as u8);
            i += 1;
        }
        WaySet(bits)
    }

    /// The set holding `way` alone.
    pub const fn only(way: Way) -> WaySet {
        WaySet(1 << (way as u8))
    }

    /// Whether `way` is in the set.
    pub const fn contains(self, way: Way) -> bool {
        self.0 & (1 << (way as u8)) != 0
    }

    /// Whether the set is empty.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The set with `way` added.
    pub const fn with(self, way: Way) -> WaySet {
        WaySet(self.0 | (1 << (way as u8)))
    }

    /// The set without `way`.
    pub const fn without(self, way: Way) -> WaySet {
        WaySet(self.0 & !(1 << (way as u8)))
    }

    /// The ways, in [`Way::ALL`] order.
    pub fn iter(self) -> impl Iterator<Item = Way> {
        Way::ALL.into_iter().filter(move |w| self.contains(*w))
    }

    /// The ways' names, in [`Way::ALL`] order.
    pub fn names(self) -> Vec<&'static str> {
        self.iter().map(Way::name).collect()
    }

    /// The set of these way names: not empty, each a [`Way::name`], none
    /// twice.
    pub fn from_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<WaySet, WaySetError> {
        let mut set = WaySet::EMPTY;
        for name in names {
            let way = Way::from_name(name).ok_or_else(|| WaySetError::Unknown(name.to_owned()))?;
            if set.contains(way) {
                return Err(WaySetError::Duplicate(way.name()));
            }
            set = set.with(way);
        }
        if set.is_empty() {
            return Err(WaySetError::Empty);
        }
        Ok(set)
    }
}

impl std::fmt::Debug for WaySet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.names()).finish()
    }
}

impl FromIterator<Way> for WaySet {
    fn from_iter<I: IntoIterator<Item = Way>>(iter: I) -> Self {
        iter.into_iter().fold(WaySet::EMPTY, WaySet::with)
    }
}

/// How an added direct QUIC route is written among a computer's routes: a
/// way with no address of its own (a punch finds the addresses).
pub const QUIC_ROUTE: &str = "quic://direct";

/// Of the routes offered at pairing (a ticket's hints, or those the person
/// approved at Connect), the ones that count as added by the person: only
/// the route the pairing completed over (a tunnel link's tunnel, a
/// Tailscale address). The others stay listed and off until the person
/// turns them on. Same Wi-Fi needs nothing: LAN is automatic.
pub fn added_at_pairing(offered: &[String], completed_over: &str) -> Vec<String> {
    offered
        .iter()
        .filter(|route| route.as_str() == completed_over)
        .take(1)
        .cloned()
        .collect()
}

/// How a computer is linked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    /// Through the person's Mousse ID account (Plus).
    Plus,
    /// Any other pairing: QR, tunnel, Tailscale, typed address.
    Paired,
}

impl Link {
    /// The ways this link has without the person adding any.
    pub fn automatic(self) -> &'static [Way] {
        match self {
            Link::Plus => &[Way::Lan, Way::Quic, Way::Relay],
            Link::Paired => &[Way::Lan],
        }
    }
}

/// The ways a computer may be reached on: the link's own, plus what the
/// person added, minus what the person removed. A removed way wins over
/// both.
pub fn allowed(link: Link, added: &[Way], removed: &[Way]) -> Vec<Way> {
    Way::ALL
        .into_iter()
        .filter(|way| link.automatic().contains(way) || added.contains(way))
        .filter(|way| !removed.contains(way))
        .collect()
}

/// Backoff after failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Backoff {
    /// The wait after the first failure.
    pub first_ms: u64,
    /// The longest wait.
    pub max_ms: u64,
}

impl Backoff {
    /// One second, doubling up to a minute.
    pub const DEFAULT: Backoff = Backoff {
        first_ms: 1_000,
        max_ms: 60_000,
    };

    fn after(self, fails: u32) -> u64 {
        let doublings = fails.saturating_sub(1).min(30);
        self.first_ms
            .saturating_mul(1u64 << doublings)
            .min(self.max_ms)
    }
}

/// One way's live health.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Health {
    /// How the last try ended: `Some(true)` proven, `Some(false)` failed.
    pub last: Option<bool>,
    /// Failures in a row since it last worked.
    pub fails: u32,
    /// Not tried again before this time.
    pub retry_at: u64,
}

impl Health {
    /// Whether it may be tried at `now`.
    pub fn due(&self, now: u64) -> bool {
        now >= self.retry_at
    }
}

/// What the loop should do now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// No live path: dial these ways, in this order, until one is proven.
    Dial(Vec<Way>),
    /// A path is up: try these cheaper ways; the first proven takes over.
    Upgrade(Vec<Way>),
    /// Nothing to try before `at` (on the live path, or offline).
    Wait {
        /// When the next way is due, if any is allowed at all.
        at: Option<u64>,
    },
}

/// The ranked list and its health, for one computer.
#[derive(Clone, Debug)]
pub struct Selector {
    allowed: Vec<Way>,
    health: [Health; 7],
    current: Option<Way>,
    backoff: Backoff,
}

impl Selector {
    /// A selector over `allowed` ways (see [`allowed`]).
    pub fn new(allowed: Vec<Way>, backoff: Backoff) -> Self {
        Self {
            allowed,
            health: [Health::default(); 7],
            current: None,
            backoff,
        }
    }

    /// The ways this computer may be reached on, cheapest first.
    pub fn allowed(&self) -> &[Way] {
        &self.allowed
    }

    /// Whether `way` may be used at all.
    pub fn allows(&self, way: Way) -> bool {
        self.allowed.contains(&way)
    }

    /// Replace the allowed ways (an added or removed route). Health is
    /// kept. A live path on a way no longer allowed stops being current.
    pub fn set_allowed(&mut self, allowed: Vec<Way>) {
        self.allowed = allowed;
        if self.current.is_some_and(|way| !self.allows(way)) {
            self.current = None;
        }
    }

    /// The way the live path is on.
    pub fn current(&self) -> Option<Way> {
        self.current
    }

    /// `way`'s health.
    pub fn health(&self, way: Way) -> Health {
        self.health[way.index()]
    }

    /// What to do at `now`.
    pub fn step(&self, now: u64) -> Step {
        let due = |way: &Way| self.health[way.index()].due(now);
        match self.current {
            None => {
                let dial: Vec<Way> = self
                    .allowed
                    .iter()
                    .copied()
                    .filter(|way| way.dialled())
                    .filter(due)
                    .collect();
                if dial.is_empty() {
                    Step::Wait {
                        at: self.next_due(None),
                    }
                } else {
                    Step::Dial(dial)
                }
            }
            Some(on) => {
                let cheaper: Vec<Way> = self
                    .cheaper_than(on)
                    .filter(|way| way.dialled() || on.dialled())
                    .filter(due)
                    .collect();
                if cheaper.is_empty() {
                    Step::Wait {
                        at: self.next_due(Some(on)),
                    }
                } else {
                    Step::Upgrade(cheaper)
                }
            }
        }
    }

    fn cheaper_than(&self, on: Way) -> impl Iterator<Item = Way> + '_ {
        self.allowed
            .iter()
            .copied()
            .filter(move |way| way.cost() < on.cost())
    }

    fn next_due(&self, on: Option<Way>) -> Option<u64> {
        self.allowed
            .iter()
            .filter(|way| match on {
                Some(on) => way.cost() < on.cost() && (way.dialled() || on.dialled()),
                None => way.dialled(),
            })
            .map(|way| self.health[way.index()].retry_at)
            .min()
    }

    /// Whether a path proven on `way` should take over the live one: no
    /// live path, or `way` costs less.
    pub fn takes_over(&self, way: Way) -> bool {
        self.allows(way) && self.current.is_none_or(|on| way.cost() < on.cost())
    }

    /// A path on `way` was proven. Returns whether it is now the live path
    /// ([`takes_over`](Self::takes_over)); if not, the caller closes it.
    pub fn proven(&mut self, way: Way) -> bool {
        let health = &mut self.health[way.index()];
        health.last = Some(true);
        health.fails = 0;
        health.retry_at = 0;
        let takes = self.takes_over(way);
        if takes {
            self.current = Some(way);
        }
        takes
    }

    /// The live path is on `way`, whatever was taken to be live before: a
    /// path may close while the loop is still about to record it, and that
    /// record must not hold for the next, costlier path.
    pub fn live_on(&mut self, way: Way) {
        self.current = None;
        self.proven(way);
    }

    /// A try on `way` failed, or the live path on it died: back off.
    pub fn failed(&mut self, way: Way, now: u64) {
        let backoff = self.backoff;
        let health = &mut self.health[way.index()];
        health.last = Some(false);
        health.fails = health.fails.saturating_add(1);
        health.retry_at = now.saturating_add(backoff.after(health.fails));
        if self.current == Some(way) {
            self.current = None;
        }
    }

    /// The live path closed without a fault of its way (the computer
    /// restarted, the app moved it): no backoff.
    pub fn closed(&mut self, way: Way) {
        if self.current == Some(way) {
            self.current = None;
        }
    }

    /// The person asked to look now: every way is due, its failure count
    /// kept.
    pub fn retry_now(&mut self) {
        for health in &mut self.health {
            health.retry_at = 0;
        }
    }

    /// The network changed: what failed on the last one says nothing about
    /// this one, so every way is due again.
    pub fn network_changed(&mut self) {
        for health in &mut self.health {
            health.retry_at = 0;
            health.fails = 0;
        }
        self.current = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sel(link: Link, added: &[Way]) -> Selector {
        Selector::new(allowed(link, added, &[]), Backoff::DEFAULT)
    }

    #[test]
    fn way_sets_name_their_ways_in_order_and_refuse_bad_lists() {
        assert_eq!(WaySet::ALL.iter().collect::<Vec<_>>(), Way::ALL.to_vec());
        assert_eq!(WaySet::ACCOUNT_PHONE.names(), ["lan", "quic", "relay"]);
        assert_eq!(
            WaySet::ACCOUNT_COMPUTER.names(),
            ["lan", "tailnet", "public", "quic", "relay"]
        );
        assert!(!WaySet::ACCOUNT_PHONE.contains(Way::Tunnel));
        assert!(!WaySet::ACCOUNT_COMPUTER.contains(Way::Tunnel));
        // Any order in, `Way::ALL` order out.
        let set = WaySet::from_names(["relay", "tunnel"]).unwrap();
        assert_eq!(set.names(), ["tunnel", "relay"]);
        assert_eq!(set, WaySet::of(&[Way::Tunnel, Way::Relay]));
        assert_eq!(WaySet::from_names([]), Err(WaySetError::Empty));
        assert_eq!(
            WaySet::from_names(["lan", "lan"]),
            Err(WaySetError::Duplicate("lan"))
        );
        assert_eq!(
            WaySet::from_names(["wifi"]),
            Err(WaySetError::Unknown("wifi".into()))
        );
        for way in Way::ALL {
            assert_eq!(Way::from_name(way.name()), Some(way));
            assert_eq!(WaySet::only(way).names(), [way.name()]);
        }
    }

    #[test]
    fn costs_rank_lan_tailscale_quic_tunnel_relay() {
        let mut ways = Way::ALL.to_vec();
        ways.sort_by_key(|w| w.cost());
        assert_eq!(ways, Way::ALL.to_vec());
        assert_eq!(Way::Public.cost(), Way::Quic.cost());
        assert_eq!(Way::Ssh.cost(), Way::Tunnel.cost());
    }

    #[test]
    fn a_plus_link_gets_lan_quic_and_relay_and_others_lan_only() {
        assert_eq!(
            allowed(Link::Plus, &[], &[]),
            [Way::Lan, Way::Quic, Way::Relay]
        );
        assert_eq!(allowed(Link::Paired, &[], &[]), [Way::Lan]);
        assert_eq!(
            allowed(Link::Paired, &[Way::Tunnel], &[]),
            [Way::Lan, Way::Tunnel]
        );
        // Removed wins over automatic and added.
        assert_eq!(
            allowed(Link::Plus, &[Way::Relay], &[Way::Relay, Way::Quic]),
            [Way::Lan]
        );
    }

    #[test]
    fn only_the_route_a_pairing_completed_over_is_added() {
        let offered = [
            "wss://t.example:443/x/mousse-net/1".to_owned(),
            "tcp://100.64.0.2:47100".to_owned(),
            "relay://relay.example:443".to_owned(),
        ];
        assert_eq!(
            added_at_pairing(&offered, "wss://t.example:443/x/mousse-net/1"),
            [offered[0].clone()]
        );
        assert_eq!(
            added_at_pairing(&offered, "tcp://100.64.0.2:47100"),
            [offered[1].clone()]
        );
        assert!(added_at_pairing(&offered, "tcp://192.168.1.5:47100").is_empty());
    }

    #[test]
    fn dial_in_cost_order_and_never_quic_cold() {
        let s = sel(Link::Plus, &[Way::Tunnel]);
        assert_eq!(
            s.step(0),
            Step::Dial(vec![Way::Lan, Way::Tunnel, Way::Relay])
        );
    }

    #[test]
    fn a_failed_way_backs_off_and_the_next_is_tried() {
        let mut s = sel(Link::Paired, &[Way::Tailscale]);
        s.failed(Way::Lan, 0);
        assert_eq!(s.step(10), Step::Dial(vec![Way::Tailscale]));
        s.failed(Way::Tailscale, 10);
        assert_eq!(s.step(20), Step::Wait { at: Some(1_000) });
        assert_eq!(s.step(1_000), Step::Dial(vec![Way::Lan]));
        s.failed(Way::Lan, 1_000);
        assert_eq!(s.health(Way::Lan).retry_at, 3_000);
    }

    #[test]
    fn on_the_relay_cheaper_ways_are_tried_and_the_first_proven_takes_over() {
        let mut s = sel(Link::Plus, &[]);
        assert!(s.proven(Way::Relay));
        assert_eq!(s.step(0), Step::Upgrade(vec![Way::Lan, Way::Quic]));
        s.failed(Way::Lan, 0);
        assert_eq!(s.current(), Some(Way::Relay));
        assert_eq!(s.step(5), Step::Upgrade(vec![Way::Quic]));
        assert!(s.proven(Way::Quic));
        // On QUIC, only LAN is cheaper, once due.
        assert_eq!(s.step(5), Step::Wait { at: Some(1_000) });
        assert_eq!(s.step(1_000), Step::Upgrade(vec![Way::Lan]));
        assert!(s.proven(Way::Lan));
        assert_eq!(s.current(), Some(Way::Lan));
        assert_eq!(s.step(2_000), Step::Wait { at: None });
        // A dearer path never takes over.
        assert!(!s.proven(Way::Relay));
        assert_eq!(s.current(), Some(Way::Lan));
    }

    #[test]
    fn the_live_path_dying_falls_back_in_cost_order() {
        let mut s = sel(Link::Plus, &[]);
        s.proven(Way::Lan);
        s.failed(Way::Lan, 100);
        assert_eq!(s.current(), None);
        assert_eq!(s.step(100), Step::Dial(vec![Way::Relay]));
    }

    #[test]
    fn a_path_that_closed_before_it_was_recorded_is_tried_again() {
        let mut s = sel(Link::Plus, &[]);
        s.live_on(Way::Relay);
        // The direct path closed, and is recorded as live only after that.
        s.closed(Way::Quic);
        s.live_on(Way::Quic);
        // The relay carries the computer again.
        s.live_on(Way::Relay);
        assert_eq!(s.current(), Some(Way::Relay));
        assert_eq!(s.step(0), Step::Upgrade(vec![Way::Lan, Way::Quic]));
    }

    #[test]
    fn a_removed_way_is_never_offered() {
        let mut s = sel(Link::Plus, &[]);
        s.proven(Way::Relay);
        s.set_allowed(allowed(Link::Plus, &[], &[Way::Relay]));
        assert_eq!(s.current(), None);
        assert_eq!(s.step(0), Step::Dial(vec![Way::Lan]));
        assert!(!s.proven(Way::Relay));
    }

    #[test]
    fn a_network_change_makes_every_way_due() {
        let mut s = sel(Link::Paired, &[]);
        s.failed(Way::Lan, 0);
        s.failed(Way::Lan, 1);
        s.network_changed();
        assert_eq!(s.step(2), Step::Dial(vec![Way::Lan]));
    }
}
