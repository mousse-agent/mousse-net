//! Stream admission: how many streams may be open, and how many received
//! bytes wait in the engine's receive queues.
//!
//! Every stream gets 256 KiB of initial credit when it opens (wire.md 9.3),
//! and the driver queues what arrives before anyone reads it. Bounding the
//! open streams therefore bounds that queue: at most
//! `STREAMS_PER_CONNECTION` streams on one connection and
//! `STREAMS_PER_ENDPOINT` on all connections of one endpoint, both
//! directions counted. A peer's open beyond either is refused with
//! `RESET REFUSED_STREAM`; a local open beyond either fails with
//! [`NetError::StreamLimit`](crate::NetError::StreamLimit).
//!
//! A stream holds its place until the mux is done with it **and** its
//! reader is gone, so bytes still waiting in a finished stream's queue keep
//! counting.
//!
//! Four kinds of stream have places of their own, apart from those caps,
//! so app streams filling theirs never refuse them ([`Room`]): engine
//! streams (labels starting `mousse-`, `OWN_STREAMS_PER_CONNECTION`), the
//! app's control streams ([`CONTROL_LABELS`],
//! `CONTROL_STREAMS_PER_CONNECTION`), bot streams ([`BOT_LABELS`],
//! `BOT_STREAMS_PER_CONNECTION` and `BOT_STREAMS_PER_ENDPOINT`) and view
//! streams ([`VIEW_LABELS`], `VIEW_STREAMS_PER_CONNECTION` and
//! `VIEW_STREAMS_PER_ENDPOINT`). Control, bot and view streams can't take
//! the app's places, nor each other's: one past its own caps is refused,
//! never moved over. So a connection's `mousse.hello`, which stays open as
//! long as the connection, never holds a place a call needs.
//!
//! A view stream is always sent as bulk, whatever class it was asked for
//! or opened with ([`Room::class`]).
//!
//! Shared by every connection of the endpoint, it also carries each
//! connection's version decision ([`HelloSeen`]) to whoever watches them.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::mux::PriorityClass;
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::conn::ENGINE_LABEL_PREFIX;
use crate::limits::Limits;

/// Labels of bot streams: a bot's feed and chat subscriptions
/// (`mousse.botsub`), its calls (`mousse.botrpc`) and its live browser view
/// (`mousse.botview`). They take places of their own
/// (`BOT_STREAMS_PER_CONNECTION`, `BOT_STREAMS_PER_ENDPOINT`), so thread
/// traffic filling the app's caps never refuses a bot's chat, call or view.
pub const BOT_LABELS: [&str; 3] = ["mousse.botsub", "mousse.botrpc", "mousse.botview"];

/// Labels of view streams: an application's live view of something the
/// other computer shows (`mousse.view`; first a thread's browser), a
/// latest-wins picture stream. Matched exactly. They take places of their
/// own (`VIEW_STREAMS_PER_CONNECTION`, `VIEW_STREAMS_PER_ENDPOINT`), apart
/// from the app's and the bots', and are always sent as bulk
/// ([`Room::class`]), so pictures never refuse or delay a thread's calls,
/// a terminal or a bot.
pub const VIEW_LABELS: [&str; 1] = ["mousse.view"];

/// Labels of the app's control streams: `mousse.hello`, which carries the
/// app hello, pairing back and the reverse-access exchange, and stays open
/// as long as the connection. They take places of their own
/// (`CONTROL_STREAMS_PER_CONNECTION`), so a connection's own hello never
/// holds one of the places its calls need.
pub const CONTROL_LABELS: [&str; 1] = ["mousse.hello"];

/// Which places a stream takes, from its label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Room {
    /// The app's: `STREAMS_PER_CONNECTION` and `STREAMS_PER_ENDPOINT`.
    App,
    /// Bot streams' ([`BOT_LABELS`]): `BOT_STREAMS_PER_CONNECTION` and
    /// `BOT_STREAMS_PER_ENDPOINT`.
    Bot,
    /// View streams' ([`VIEW_LABELS`]): `VIEW_STREAMS_PER_CONNECTION` and
    /// `VIEW_STREAMS_PER_ENDPOINT`.
    View,
    /// The app's control streams' ([`CONTROL_LABELS`]):
    /// `CONTROL_STREAMS_PER_CONNECTION`.
    Control,
    /// Engine streams' (labels starting `mousse-`):
    /// `OWN_STREAMS_PER_CONNECTION`.
    Engine,
}

impl Room {
    /// The room of a stream labelled `label`.
    pub fn of(label: &str) -> Self {
        if label.starts_with(ENGINE_LABEL_PREFIX) {
            Self::Engine
        } else if BOT_LABELS.contains(&label) {
            Self::Bot
        } else if VIEW_LABELS.contains(&label) {
            Self::View
        } else if CONTROL_LABELS.contains(&label) {
            Self::Control
        } else {
            Self::App
        }
    }

    /// The class a stream in this room is sent with, given the class it was
    /// asked for (an own open) or opened with (a peer's `OPEN`): a view
    /// stream is always bulk; any other keeps it.
    pub fn class(self, asked: PriorityClass) -> PriorityClass {
        match self {
            Self::View => PriorityClass::Bulk,
            Self::App | Self::Bot | Self::Control | Self::Engine => asked,
        }
    }
}

/// Places taken on all connections of one endpoint.
#[derive(Debug, Default)]
struct Places {
    app: usize,
    bot: usize,
    view: usize,
}

/// What one connection decided on its peer's first `HELLO`, whatever came
/// after it (authorization, publication).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelloSeen {
    /// The peer's identity, proven in step 1.
    pub peer: IdentityPublicKey,
    /// The newest minor version its `HELLO` named.
    pub peer_minor: u64,
    /// The minor version the connection uses; `None`: it closed with
    /// `UNSUPPORTED_VERSION`.
    pub agreed: Option<u64>,
    /// When the `HELLO` was read.
    pub at: Instant,
    /// The peer dialled this endpoint.
    pub inbound: bool,
}

/// One endpoint's stream places and receive-queue gauge. A host and a
/// caller of the same endpoint share one (see
/// [`HostConfig::streams`](crate::HostConfig::streams) and
/// [`Caller::use_stream_admission`](crate::Caller::use_stream_admission)).
#[derive(Debug)]
pub struct StreamAdmission {
    per_connection: usize,
    per_endpoint: usize,
    /// Engine streams per connection, apart from the two caps.
    engine_per_connection: usize,
    /// The app's control streams per connection, apart from the app's caps.
    control_per_connection: usize,
    /// Bot streams per connection and per endpoint, apart from the app's.
    bot_per_connection: usize,
    bot_per_endpoint: usize,
    /// View streams per connection and per endpoint, apart from the app's
    /// and the bots'.
    view_per_connection: usize,
    view_per_endpoint: usize,
    open: Mutex<Places>,
    queued: AtomicU64,
    peak_queued: AtomicU64,
    held: AtomicU64,
    peak_held: AtomicU64,
    refused: AtomicU64,
    /// Where version decisions go, once someone watches.
    hellos: Mutex<Option<mpsc::UnboundedSender<HelloSeen>>>,
}

impl StreamAdmission {
    /// Places from `limits` (`STREAMS_PER_CONNECTION`,
    /// `STREAMS_PER_ENDPOINT`, `OWN_STREAMS_PER_CONNECTION`,
    /// `CONTROL_STREAMS_PER_CONNECTION`, `BOT_STREAMS_PER_CONNECTION`,
    /// `BOT_STREAMS_PER_ENDPOINT`, `VIEW_STREAMS_PER_CONNECTION`,
    /// `VIEW_STREAMS_PER_ENDPOINT`).
    pub fn new(limits: &Limits) -> Arc<Self> {
        let io = limits.io();
        let n = |v: u64| usize::try_from(v).unwrap_or(usize::MAX);
        Arc::new(Self {
            per_connection: n(io.streams_per_connection()),
            per_endpoint: n(io.streams_per_endpoint()),
            engine_per_connection: n(io.engine_streams_per_connection()),
            control_per_connection: n(io.control_streams_per_connection()),
            bot_per_connection: n(io.bot_streams_per_connection()),
            bot_per_endpoint: n(io.bot_streams_per_endpoint()),
            view_per_connection: n(io.view_streams_per_connection()),
            view_per_endpoint: n(io.view_streams_per_endpoint()),
            open: Mutex::new(Places::default()),
            queued: AtomicU64::new(0),
            peak_queued: AtomicU64::new(0),
            held: AtomicU64::new(0),
            peak_held: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            hellos: Mutex::new(None),
        })
    }

    /// Places one connection has in every room together: the app's, the
    /// bots', the views', the app's control streams' and the engine's. A
    /// connection's mux must keep at least this many peer streams, or it
    /// would refuse an open before its room is looked at.
    pub fn places_per_connection(&self) -> usize {
        self.per_connection
            .saturating_add(self.bot_per_connection)
            .saturating_add(self.view_per_connection)
            .saturating_add(self.control_per_connection)
            .saturating_add(self.engine_per_connection)
    }

    /// Every connection's version decision from now on, in the order they
    /// were made. A second watcher replaces the first.
    pub fn watch_hellos(&self) -> mpsc::UnboundedReceiver<HelloSeen> {
        let (tx, rx) = mpsc::unbounded_channel();
        *self.hellos.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
        rx
    }

    pub(crate) fn hello_seen(&self, seen: HelloSeen) {
        if let Some(tx) = &*self.hellos.lock().unwrap_or_else(|e| e.into_inner()) {
            let _ = tx.send(seen);
        }
    }

    /// App streams open now on all connections (not bot, view, control or
    /// engine streams).
    pub fn open_streams(&self) -> usize {
        self.open.lock().unwrap_or_else(|e| e.into_inner()).app
    }

    /// Bot streams ([`BOT_LABELS`]) open now on all connections.
    pub fn bot_streams(&self) -> usize {
        self.open.lock().unwrap_or_else(|e| e.into_inner()).bot
    }

    /// View streams ([`VIEW_LABELS`]) open now on all connections.
    pub fn view_streams(&self) -> usize {
        self.open.lock().unwrap_or_else(|e| e.into_inner()).view
    }

    /// Received stream bytes waiting in the engine's receive queues: arrived
    /// and not yet read.
    pub fn queued_bytes(&self) -> u64 {
        self.queued.load(Ordering::Relaxed)
    }

    /// The most [`StreamAdmission::queued_bytes`] has been.
    pub fn peak_queued_bytes(&self) -> u64 {
        self.peak_queued.load(Ordering::Relaxed)
    }

    /// Memory the receive queues hold for those bytes: their buffers'
    /// sizes and overhead. Many tiny DATA frames share buffers, so this
    /// stays near [`StreamAdmission::queued_bytes`] however the peer
    /// splits its data.
    pub fn held_bytes(&self) -> u64 {
        self.held.load(Ordering::Relaxed)
    }

    /// The most [`StreamAdmission::held_bytes`] has been.
    pub fn peak_held_bytes(&self) -> u64 {
        self.peak_held.load(Ordering::Relaxed)
    }

    /// Peer opens refused for want of a place.
    pub fn refused_streams(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    /// A new connection's share.
    pub(crate) fn connection(self: &Arc<Self>) -> ConnStreams {
        ConnStreams {
            admission: self.clone(),
            open: Arc::new(AtomicUsize::new(0)),
            engine_open: Arc::new(AtomicUsize::new(0)),
            control_open: Arc::new(AtomicUsize::new(0)),
            bot_open: Arc::new(AtomicUsize::new(0)),
            view_open: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub(crate) fn add_queued(&self, n: u64) {
        let now = self.queued.fetch_add(n, Ordering::Relaxed) + n;
        self.peak_queued.fetch_max(now, Ordering::Relaxed);
    }

    pub(crate) fn sub_queued(&self, n: u64) {
        let _ = self
            .queued
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |q| {
                Some(q.saturating_sub(n))
            });
    }

    pub(crate) fn add_held(&self, n: u64) {
        let now = self.held.fetch_add(n, Ordering::Relaxed) + n;
        self.peak_held.fetch_max(now, Ordering::Relaxed);
    }

    pub(crate) fn sub_held(&self, n: u64) {
        let _ = self
            .held
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |q| {
                Some(q.saturating_sub(n))
            });
    }
}

/// One connection's places.
pub(crate) struct ConnStreams {
    admission: Arc<StreamAdmission>,
    /// Changed only under the admission's lock.
    open: Arc<AtomicUsize>,
    /// Engine streams open on this connection.
    engine_open: Arc<AtomicUsize>,
    /// The app's control streams open on this connection.
    control_open: Arc<AtomicUsize>,
    /// Bot streams open on this connection.
    bot_open: Arc<AtomicUsize>,
    /// View streams open on this connection.
    view_open: Arc<AtomicUsize>,
}

impl ConnStreams {
    /// A place in `room`, if its caps allow it.
    pub(crate) fn try_admit_in(&self, room: Room) -> Option<Arc<StreamPermit>> {
        match room {
            Room::App => self.try_admit(),
            Room::Bot => self.try_admit_bot(),
            Room::View => self.try_admit_view(),
            Room::Engine => self.try_admit_engine(),
            Room::Control => self.try_admit_control(),
        }
    }

    /// A place for one more app stream, if both caps allow it.
    pub(crate) fn try_admit(&self) -> Option<Arc<StreamPermit>> {
        let mut open = self
            .admission
            .open
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if open.app >= self.admission.per_endpoint
            || self.open.load(Ordering::Relaxed) >= self.admission.per_connection
        {
            return None;
        }
        open.app += 1;
        self.open.fetch_add(1, Ordering::Relaxed);
        Some(self.permit())
    }

    /// A place for a bot stream ([`BOT_LABELS`]), from the bot caps only.
    pub(crate) fn try_admit_bot(&self) -> Option<Arc<StreamPermit>> {
        let mut open = self
            .admission
            .open
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if open.bot >= self.admission.bot_per_endpoint
            || self.bot_open.load(Ordering::Relaxed) >= self.admission.bot_per_connection
        {
            return None;
        }
        open.bot += 1;
        self.bot_open.fetch_add(1, Ordering::Relaxed);
        Some(Arc::new(StreamPermit {
            admission: self.admission.clone(),
            conn: self.bot_open.clone(),
            room: Room::Bot,
        }))
    }

    /// A place for a view stream ([`VIEW_LABELS`]), from the view caps
    /// only.
    pub(crate) fn try_admit_view(&self) -> Option<Arc<StreamPermit>> {
        let mut open = self
            .admission
            .open
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if open.view >= self.admission.view_per_endpoint
            || self.view_open.load(Ordering::Relaxed) >= self.admission.view_per_connection
        {
            return None;
        }
        open.view += 1;
        self.view_open.fetch_add(1, Ordering::Relaxed);
        Some(Arc::new(StreamPermit {
            admission: self.admission.clone(),
            conn: self.view_open.clone(),
            room: Room::View,
        }))
    }

    /// A place for an engine stream (label `mousse-`), counted apart from
    /// the app's caps.
    pub(crate) fn try_admit_engine(&self) -> Option<Arc<StreamPermit>> {
        let _guard = self
            .admission
            .open
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.engine_open.load(Ordering::Relaxed) >= self.admission.engine_per_connection {
            return None;
        }
        self.engine_open.fetch_add(1, Ordering::Relaxed);
        Some(Arc::new(StreamPermit {
            admission: self.admission.clone(),
            conn: self.engine_open.clone(),
            room: Room::Engine,
        }))
    }

    /// A place for one of the app's control streams ([`CONTROL_LABELS`]),
    /// counted apart from the app's caps.
    pub(crate) fn try_admit_control(&self) -> Option<Arc<StreamPermit>> {
        let _guard = self
            .admission
            .open
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.control_open.load(Ordering::Relaxed) >= self.admission.control_per_connection {
            return None;
        }
        self.control_open.fetch_add(1, Ordering::Relaxed);
        Some(Arc::new(StreamPermit {
            admission: self.admission.clone(),
            conn: self.control_open.clone(),
            room: Room::Control,
        }))
    }

    /// The `no-stream-cap` control: a place whatever the caps say.
    #[cfg(mousse_control = "no-stream-cap")]
    pub(crate) fn admit_anyway(&self) -> Arc<StreamPermit> {
        let mut open = self
            .admission
            .open
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        open.app += 1;
        self.open.fetch_add(1, Ordering::Relaxed);
        self.permit()
    }

    fn permit(&self) -> Arc<StreamPermit> {
        Arc::new(StreamPermit {
            admission: self.admission.clone(),
            conn: self.open.clone(),
            room: Room::App,
        })
    }

    pub(crate) fn refused(&self) {
        self.admission.refused.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn admission(&self) -> &Arc<StreamAdmission> {
        &self.admission
    }
}

/// One stream's place. Shared by the driver (while the mux has the stream)
/// and the stream's reader; the place frees when both let go.
#[derive(Debug)]
pub(crate) struct StreamPermit {
    admission: Arc<StreamAdmission>,
    conn: Arc<AtomicUsize>,
    /// Which places it holds; an engine or control stream's has no endpoint
    /// total.
    room: Room,
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        let mut open = self
            .admission
            .open
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match self.room {
            Room::App => open.app = open.app.saturating_sub(1),
            Room::Bot => open.bot = open.bot.saturating_sub(1),
            Room::View => open.view = open.view.saturating_sub(1),
            Room::Engine | Room::Control => {}
        }
        let _ = self
            .conn
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_sub(1))
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(per_conn: u64, per_endpoint: u64) -> Limits {
        Limits::DEFAULT
            .with_overrides(&[
                ("STREAMS_PER_CONNECTION", per_conn),
                ("STREAMS_PER_ENDPOINT", per_endpoint),
            ])
            .unwrap()
    }

    #[test]
    fn both_caps_apply_and_places_free_when_every_holder_lets_go() {
        let admission = StreamAdmission::new(&limits(2, 3));
        let a = admission.connection();
        let b = admission.connection();
        let a1 = a.try_admit().unwrap();
        let _a2 = a.try_admit().unwrap();
        assert!(a.try_admit().is_none(), "connection cap");
        let _b1 = b.try_admit().unwrap();
        assert!(b.try_admit().is_none(), "endpoint cap");
        assert_eq!(admission.open_streams(), 3);
        let held = a1.clone();
        drop(a1);
        assert!(b.try_admit().is_none(), "still held by the reader");
        drop(held);
        assert!(b.try_admit().is_some());
    }

    #[test]
    fn engine_streams_have_their_own_places() {
        let admission = StreamAdmission::new(&limits(1, 1));
        let a = admission.connection();
        let _app = a.try_admit().unwrap();
        assert!(a.try_admit().is_none());
        let engine: Vec<_> = (0..4).map(|_| a.try_admit_engine().unwrap()).collect();
        assert!(a.try_admit_engine().is_none(), "engine cap");
        assert_eq!(
            admission.open_streams(),
            1,
            "engine streams leave the app's count"
        );
        drop(engine);
        assert!(a.try_admit_engine().is_some());
    }

    #[test]
    fn bot_labels_take_their_own_room() {
        assert_eq!(Room::of("mousse.botview"), Room::Bot);
        assert_eq!(Room::of("mousse.botsub"), Room::Bot);
        assert_eq!(Room::of("mousse.botrpc"), Room::Bot);
        assert_eq!(Room::of("mousse.sub"), Room::App);
        assert_eq!(Room::of("mousse.botviewer"), Room::App);
        assert_eq!(Room::of("mousse-grants"), Room::Engine);
        assert_eq!(Room::of("mousse.hello"), Room::Control);
        assert_eq!(Room::of("mousse.rpc"), Room::App);
    }

    /// Only the exact label `mousse.view` is a view stream; near misses are
    /// app streams (which the helper does not pass, so it refuses them).
    #[test]
    fn the_view_label_takes_its_own_room_exactly() {
        assert_eq!(Room::of("mousse.view"), Room::View);
        for near in [
            "mousse.viewer",
            "mousse.views",
            "mousse.vie",
            "Mousse.view",
            "mousse.view ",
            " mousse.view",
            "mousse.view\0",
        ] {
            assert_eq!(Room::of(near), Room::App, "{near:?}");
        }
        assert_eq!(Room::of("mousse-view"), Room::Engine);
        assert_eq!(Room::of("mousse.botview"), Room::Bot);
    }

    /// A view stream is bulk whatever it was asked for or opened with;
    /// every other room keeps the class.
    #[test]
    fn a_view_stream_is_always_bulk() {
        use PriorityClass::{Bulk, Interactive};
        for asked in [Interactive, Bulk] {
            assert_eq!(Room::View.class(asked), Bulk);
            for room in [Room::App, Room::Bot, Room::Control, Room::Engine] {
                assert_eq!(room.class(asked), asked, "{room:?}");
            }
        }
        assert_eq!(Room::of("mousse.botview").class(Interactive), Interactive);
        assert_eq!(Room::of("mousse.view").class(Interactive), Bulk);
    }

    /// App and bot streams filling their rooms never refuse a view stream,
    /// views filling theirs never take an app or bot place, and the view
    /// caps hold per connection and per endpoint.
    #[test]
    fn view_streams_have_places_of_their_own() {
        let admission = StreamAdmission::new(
            &Limits::DEFAULT
                .with_overrides(&[
                    ("STREAMS_PER_CONNECTION", 1),
                    ("STREAMS_PER_ENDPOINT", 1),
                    ("BOT_STREAMS_PER_CONNECTION", 1),
                    ("BOT_STREAMS_PER_ENDPOINT", 1),
                    ("VIEW_STREAMS_PER_CONNECTION", 2),
                    ("VIEW_STREAMS_PER_ENDPOINT", 3),
                ])
                .unwrap(),
        );
        let a = admission.connection();
        let b = admission.connection();
        let _app = a.try_admit_in(Room::of("mousse.sub")).unwrap();
        let _bot = a.try_admit_in(Room::of("mousse.botview")).unwrap();
        assert!(a.try_admit_in(Room::App).is_none());
        assert!(a.try_admit_in(Room::Bot).is_none());
        let v1 = a
            .try_admit_in(Room::of("mousse.view"))
            .expect("view room on a full connection");
        let _v2 = a.try_admit_in(Room::View).unwrap();
        assert!(a.try_admit_in(Room::View).is_none(), "view connection cap");
        let _v3 = b.try_admit_in(Room::View).unwrap();
        assert!(b.try_admit_in(Room::View).is_none(), "view endpoint cap");
        assert_eq!(admission.view_streams(), 3);
        assert_eq!(admission.open_streams(), 1, "views are not app streams");
        assert_eq!(admission.bot_streams(), 1, "views are not bot streams");
        // A full view room takes no app or bot place on the other
        // connection either: those are the endpoint's, and full.
        assert!(b.try_admit_in(Room::App).is_none());
        assert!(b.try_admit_in(Room::Bot).is_none());
        // A place freed comes back to views only.
        let held = v1.clone();
        drop(v1);
        assert!(b.try_admit_in(Room::View).is_none(), "still held");
        drop(held);
        assert_eq!(admission.view_streams(), 2);
        assert!(b.try_admit_in(Room::App).is_none());
        assert!(b.try_admit_in(Room::View).is_some(), "the place came back");
        assert_eq!(
            admission.places_per_connection(),
            1 + 1 + 2 + 4 + 4,
            "app + bot + view + control + engine"
        );
    }

    /// A connection's long-lived `mousse.hello` holds a control place, not
    /// one of the calls': with one call place, one call still opens next to
    /// it; the next call is refused at once while that one is held, and
    /// opens once it ends.
    #[test]
    fn a_hello_leaves_the_call_places_to_calls() {
        let admission = StreamAdmission::new(
            &Limits::DEFAULT
                .with_overrides(&[
                    ("STREAMS_PER_CONNECTION", 1),
                    ("CONTROL_STREAMS_PER_CONNECTION", 2),
                ])
                .unwrap(),
        );
        let a = admission.connection();
        let _hello = a.try_admit_in(Room::of("mousse.hello")).expect("hello");
        let call = a
            .try_admit_in(Room::of("mousse.rpc"))
            .expect("a call next to the hello");
        assert!(
            a.try_admit_in(Room::of("mousse.rpc")).is_none(),
            "the one call place is held"
        );
        assert_eq!(admission.open_streams(), 1, "the hello is not a call");
        drop(call);
        assert!(
            a.try_admit_in(Room::of("mousse.rpc")).is_some(),
            "the place is reused"
        );
        // Control places have their own cap and never spill into the calls'.
        let _access = a.try_admit_in(Room::Control).unwrap();
        assert!(a.try_admit_in(Room::Control).is_none(), "control cap");
    }

    #[test]
    fn app_streams_filling_their_room_never_refuse_a_bot_stream() {
        let admission = StreamAdmission::new(
            &Limits::DEFAULT
                .with_overrides(&[
                    ("STREAMS_PER_CONNECTION", 2),
                    ("STREAMS_PER_ENDPOINT", 3),
                    ("BOT_STREAMS_PER_CONNECTION", 2),
                    ("BOT_STREAMS_PER_ENDPOINT", 3),
                ])
                .unwrap(),
        );
        let a = admission.connection();
        let b = admission.connection();
        // Threads fill both app caps.
        let _app: Vec<_> = (0..2).map(|_| a.try_admit_in(Room::App).unwrap()).collect();
        let _b_app = b.try_admit_in(Room::App).unwrap();
        assert!(a.try_admit_in(Room::App).is_none(), "connection cap");
        assert!(b.try_admit_in(Room::App).is_none(), "endpoint cap");
        // Bots still open, up to their own caps.
        let a1 = a
            .try_admit_in(Room::Bot)
            .expect("bot room on a full connection");
        let _a2 = a.try_admit_in(Room::Bot).unwrap();
        assert!(a.try_admit_in(Room::Bot).is_none(), "bot connection cap");
        let _b1 = b.try_admit_in(Room::Bot).unwrap();
        assert!(b.try_admit_in(Room::Bot).is_none(), "bot endpoint cap");
        assert_eq!(admission.open_streams(), 3);
        assert_eq!(admission.bot_streams(), 3);
        // Bots filling theirs never take the app's places either.
        assert!(a.try_admit_in(Room::App).is_none());
        drop(a1);
        assert_eq!(admission.bot_streams(), 2);
        assert!(b.try_admit_in(Room::Bot).is_some(), "the place came back");
        assert!(b.try_admit_in(Room::App).is_none(), "app count unchanged");
    }

    #[test]
    fn the_queue_gauge_keeps_its_peak() {
        let admission = StreamAdmission::new(&Limits::DEFAULT);
        admission.add_queued(10);
        admission.add_queued(5);
        admission.sub_queued(12);
        assert_eq!(admission.queued_bytes(), 3);
        assert_eq!(admission.peak_queued_bytes(), 15);
        admission.sub_queued(100);
        assert_eq!(admission.queued_bytes(), 0);
    }
}
