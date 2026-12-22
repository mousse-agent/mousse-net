# Phase 7 design: Direct QUIC

Status: **draft for implementation.** Scope: PLAN "Phase 7". Base:
`main` at `50936f5` (wire minor 4, relay v1).

**Goal:** once a listed caller and its host have a live relayed session,
they find each other over UDP, open a direct QUIC path, run the existing
peer TLS session inside it, and move their streams onto it. The relay
stays the fallback. A blocked or slow UDP attempt never delays the first
working connection.

Direct QUIC ships on by default and is used optimistically: whenever a
punch works the session moves to it, and the relay stays the fallback.
It is not a user setting. Two emergency kill switches remain: the
helper's `MOUSSE_NET_QUIC=0` (no UDP socket, `mousse-punch` refused, no
attempts) and the relay's `--udp-port 0` (no observation, relay
protocol v1 only). The numbers in §9 are measured and watched after
release, not a precondition for it.

## Decisions

1. **Peer TLS inside.** QUIC is only a carrier, like the relay's outer
   TLS. One bidirectional QUIC stream carries the existing `mousse/1` TLS
   session and mux byte for byte (`QuicPipe: Pipe`). `tls.rs`, `conn.rs`,
   step 1, step 2, exporters and every grant check are unchanged. The
   alternative (peer TLS as the QUIC handshake) saves one round trip per
   upgrade, paid in the background, and would need a second
   security-critical session form. Rejected for Phase 7.
2. **Names.** "direct" already means Pair with IP. Phase 7 uses `punch`
   (candidate exchange and hole punching) and `quic` (the transport).
3. **Only relayed sessions upgrade.** No cold `quic://` route, no stored
   QUIC route, no port prediction for symmetric NAT. IPv6 global
   candidates are in.
4. **The session's caller is the QUIC client.** No tie-break. Two
   endpoints that each call the other run two independent attempts.
5. **Bulk rides the direct session** as the low-priority mux class, as on
   LAN routes. No second QUIC stream, no bulk companion on a direct path.
6. **One UDP socket per endpoint process** carries relay observation,
   punch packets and QUIC. Byte 0 demultiplexes them (§4.4).
7. **No new wire minor.** The `mousse-punch` engine stream joins minor 4,
   which has not shipped yet (the latest release, `v1.3.0`, speaks minor
   3). A build without punch support answers the stream with
   `RESET REFUSED_STREAM`, as for any unknown engine stream, so the caller
   stays on the relay. Minor 3 peers keep working.
8. **Relay subprotocol `mousse-relay.2`** adds UDP observation. Old
   clients and old relays keep speaking byte-exact v1.

## 1. Outer QUIC profile (wire.md §14)

- QUIC v1 (RFC 9000) through `quinn` 0.11, pinned with `=`, default
  features off, `runtime-tokio` and `rustls-aws-lc-rs`, sharing the
  workspace `rustls =0.23.46`. No HTTP/3, no `ring`.
- ALPN `mousse-quic/1`. Server name `mousse-quic` (constant, not
  identifying). TLS 1.3 only. No session tickets, no resumption, no PSK,
  no 0-RTT.
- Outer key exchange: X25519 only, so the ClientHello fits one 1200-byte
  Initial. The inner TLS still enforces `X25519MLKEM768`.
- Certificates: each side draws a fresh P-256 key per attempt and builds
  a minimal self-signed certificate (like `core/relay/cert.rs`). Each
  side sends `SHA-256(SubjectPublicKeyInfo DER)` of its outer key in the
  punch exchange (§3). Both sides require client and server certificates
  and check the peer's against that pin. Anything else fails the outer
  handshake. The inner step 1 is still the authority for the peer.
- Transport config: `grease_quic_bit` off (needed for byte-0 demux),
  keep-alive 20 s (beside the mux `PING` every 15 s, so a NAT mapping or a
  briefly paused peer does not drop the path), `max_idle_timeout` 60 s, `initial_rtt` 100 ms, uni streams 0, datagrams
  off, `max_concurrent_bidi_streams` 1, stream and connection receive
  windows 1 MiB, send window 1 MiB.
- The caller opens bidi stream 0 and writes its inner ClientHello at once.
  That stream, wrapped as `QuicPipe`, goes to `Caller::step1`; the host
  hands its side to the accept path (§5.2).

## 2. Relay UDP observation (relay.md v2)

### 2.1 Negotiation

- Path stays `GET /mousse-relay/1`. A client built with `quic` offers
  `Sec-WebSocket-Protocol: mousse-relay.2, mousse-relay.1`.
- A v1 relay selects `mousse-relay.1`: nothing changes.
- A v2 relay selects `mousse-relay.2` only when it is offered **and** UDP
  observation is on; otherwise `mousse-relay.1`, and from then on it
  speaks byte-exact v1 on that connection.
- The client checks that the relay selected exactly one offered value and
  decodes with that version. Under `.1` it rejects every v2 key, as today.

### 2.2 v2 message changes

| Message | v2 change |
|---|---|
| `RELAY_HELLO` | 1: version `2`; new key 5: UDP port (uint 1–65535). The UDP address is the IP the client already dialled plus this port. |
| `SPLICED` | new key 1: observe secret (32 bytes), present only on a leg of a `CALL` circuit (kind call, either class) whose connection negotiated `.2`. Never on a join circuit. |

Everything else is unchanged. A refused `CALL` takes today's
`UNREACHABLE` path at `RELAY_REFUSE_MS`, and the relay draws nothing
before the deadline, so refusal bytes and timing match v1. Only an
admitted call circuit yields a secret, so only listed callers and
registered targets ever hold one.

Each leg gets its own secret, drawn at splice time. The relay keeps
`(token id → mac key, leg, rate state)` in the circuit and drops it when
the circuit closes. The table is bounded by circuits.

Key derivation (HKDF-SHA256, salt empty, IKM = observe secret):
- token id (16) = HKDF info `mousse-relay-observe-v1 id`
- mac key (32) = HKDF info `mousse-relay-observe-v1 mac`

### 2.3 Datagrams

Both are 64 bytes. All integers big-endian. Byte 0 is `0x01`, so bits 7
and 6 are clear and no QUIC v1 packet can match.

**Probe (client → relay UDP port):**

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `01 4D 4E 4F` (`\x01MNO`) |
| 4 | 1 | version `1` |
| 5 | 1 | type `1` |
| 6 | 2 | zero |
| 8 | 16 | token id |
| 24 | 16 | nonce (random per probe) |
| 40 | 8 | zero |
| 48 | 16 | MAC |

MAC = first 16 bytes of HMAC-SHA256(mac key, `mousse-relay-observe-v1 probe` ‖ bytes 0..48).

**Response (relay → the probe's source only):**

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `01 4D 4E 52` (`\x01MNR`) |
| 4 | 1 | version `1` |
| 5 | 1 | type `2` |
| 6 | 2 | zero |
| 8 | 16 | nonce (echoed) |
| 24 | 1 | family (`4` or `6`; an IPv4-mapped IPv6 source is reported as `4`) |
| 25 | 16 | address (IPv4 in the first 4 bytes, rest zero) |
| 41 | 2 | port |
| 43 | 5 | zero |
| 48 | 16 | MAC |

MAC = first 16 bytes of HMAC-SHA256(mac key, `mousse-relay-observe-v1 response` ‖ bytes 0..48).

Rules:
- Exactly one response per valid probe, the same size, sent only to the
  datagram's source and reporting only that source.
- Silent drop for any other size, bad magic, version or type, non-zero
  reserved bytes, unknown token id, bad MAC, or over a rate limit. The
  relay never answers anything it cannot authenticate.
- Checks, in this order: layout; token lookup and MAC; replay;
  `RELAY_OBSERVE_PER_TOKEN` (burst 3, then 1 per 2 s);
  `RELAY_OBSERVE_PER_SOURCE` (10 per second per `IpKey`);
  `RELAY_OBSERVE_GLOBAL` (2000 responses per second). All limits are new,
  in `core/relay/limits.rs`, tighten-only.
- **Unauthenticated work costs no budget.** A probe that fails layout,
  lookup or MAC is dropped after one table lookup and one HMAC over 48
  bytes, and counts against no limit, so a flood of forged probes from
  spoofed sources cannot use up the budget valid probes need. The
  global limit counts only probes that will be answered.
- **Replay:** a probe whose nonce this token has already answered in the
  last 10 s is dropped. Only answered probes record their nonce. The
  per-token limit answers at most 8 probes per 10 s, so a store of the
  last 8 answered nonces per token covers the whole window.
- The relay processes due timers before it checks a probe, so a token
  whose circuit has hit its idle deadline gets no answer at that
  instant.
- The per-source table is bounded (`RELAY_OBSERVE_SOURCES`, 4096
  entries) and an entry expires 10 s after its last use. A source is
  inserted only after its probe passes the MAC, replay and per-token
  checks, so replayed or forged probes cannot fill it. When the table is
  full, the probe is dropped.
- The logic is pure: `Relay::observe(now, source, bytes) -> Option<[u8; 64]>`
  in `core/relay/machine.rs`, so vectors and the sim cover it. The relay
  never logs the source address or writes it to disk; it holds the
  per-source key in memory for at most 10 s.

### 2.4 Relay configuration

- `mousse-relay run --udp-port N` / `MOUSSE_NET_RELAY_UDP_PORT`. On by
  default, on the same port number as the TCP/WSS listener: UDP and TCP
  ports are separate, so one number is one firewall rule to remember and
  needs no new setting. `0` turns it off. The UDP socket binds the same
  IP as `--listen`.
- A bind failure turns the capability off (the relay selects `.1` only)
  and is shown in `status --json`; WSS service is unaffected.
- Self-host templates document opening the UDP port with no proxy in
  front.

### 2.5 Client side (net-io)

- `RelayLink::connect` offers `.2` when `quic` is built and the runtime
  setting is on. The negotiated version and UDP port travel with the
  link.
- `relay::dial_call` and the accept leg expose the leg's observe secret
  (zeroized on drop) as an `ObserveToken`.
- `quic::Socket::observe(token, relay_addr)` sends probes at 0, 200 and
  500 ms from the shared socket and returns the first response whose MAC
  and nonce check, or `None` by 1000 ms.

## 3. Candidate exchange: the `mousse-punch` engine stream (wire minor 4)

- Engine stream label `mousse-punch`, framed like every engine stream
  (wire.md §9.5: `u32` big-endian length, canonical CBOR), at most
  4096 bytes per message.
- Opened only by the session's caller, only on a connection whose agreed
  minor is ≥ 4, one stream per attempt. The host answers only on a
  connection bound to a live grant and never on join-only. A host with
  punch disabled resets the stream with `REFUSED_STREAM` or answers
  status `disabled`.

**Offer (caller → host):** `{1: attempt id (16), 2: attempt secret (32),
3: caller outer pin (32), 4: candidates}`

**Answer (host → caller):** `{1: attempt id (16), 2: status (uint),
3: host outer pin (32), 4: candidates, 5: retry after (uint seconds)}`.
Status: 0 go, 1 busy, 2 disabled, 3 no UDP. Keys 3 and 4 only with
status 0; key 5 only with status 1.

**Candidate:** `{1: address (4 or 16 bytes), 2: port (uint)}`, 0–8 per
message. The receiver classifies each one itself and never trusts a
kind from the sender.

Candidate rules (pure, in `core/punch/candidate.rs`; the address
classifier moves from `net-io/pipe/classify.rs` into core and is
re-exported):
- Gathered: LAN interface addresses (only when the `lan` way is on),
  global IPv6 interface addresses, and the relay-observed address.
- The `lan` way for punching is local-network punching being permitted on
  this device: the UDP socket is bound off loopback and the local network
  is not turned off for direct QUIC (helper `MOUSSE_NET_QUIC_LAN=0`, or a
  denied OS local-network permission on phones). It is independent of
  the TCP `--listen-ip` and the `routes.json` `lan` route, which only say
  what TCP listens on (Phase 1b §1.5): a caller-only laptop, a relay-only
  host and a phone with no TCP listener still punch over a home LAN whose
  router does not hairpin. LAN candidates and the on-link scope come from
  the interfaces that are up with a `lan`-class address that is not
  link-local (no tailnet, loopback or public interface).
- IPv6: a second UDP socket with `IPV6_V6ONLY` behind the same demux;
  a failed IPv6 bind only means no IPv6 candidates (the view gets
  `Ports { v4, v6: None }`), and the host runs a second accept loop on it
  that, like the IPv4 one, waits on the socket's change signal (a bind, a
  network change or a resume) rather than a timer. At most 2 global unicast IPv6
  candidates (`2000::/3`, class `public`, interface up, not deprecated or
  tentative, temporary first where the OS says so) come after the IPv4
  ones, so they never push an IPv4 candidate past the 8-candidate cap.
  They need no relay observation and no `lan` way; ULA is not offered in
  this pass. Relay observation stays IPv4 only.
- Accepted from a peer: class `lan` or `public` only. Dropped: `tailnet`,
  `forbidden`, IPv4 link-local `169.254.0.0/16` (covers cloud metadata),
  port 0, ports below 1024, and the UDP service ports 1900, 5353 and
  11211. IPv4-mapped IPv6 is normalized first. Duplicates are dropped.
  More than 8 candidates is a decode error.
- A peer's LAN candidate is pinged only when this device's own `lan` way
  is on and the candidate is on-link for one of this device's LAN
  interfaces (same subnet). A peer cannot point pings at another subnet.
- A tuple learned from a received ping (§4.2) passes the same rules
  before anything is sent to it.
- Observed tuples are never stored as routes or as the last route.

Punch keys: HKDF-SHA256(salt = attempt id, IKM = attempt secret,
info = `mousse-punch-v1 caller` / `mousse-punch-v1 host`) → 32-byte MAC
key per sending role.

## 4. Simultaneous open

### 4.1 Punch packet (48 bytes)

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `02 4D 4E 50` (`\x02MNP`) |
| 4 | 1 | version `1` |
| 5 | 1 | kind (1 ping, 2 ack) |
| 6 | 1 | sender role (1 caller, 2 host) |
| 7 | 1 | zero |
| 8 | 8 | nonce: random per ping; an ack echoes the ping's nonce |
| 16 | 16 | attempt id |
| 32 | 16 | MAC = first 16 bytes of HMAC-SHA256(role key, `mousse-punch-v1 packet` ‖ bytes 0..32) |

- A valid ping from a source that passes the §3 candidate rules gets one
  ack to that source, echoing its nonce. A ping from a source that fails
  them is dropped, and that source is never learned or dialled.
- **A tuple is working only after return routability:** this side sent a
  ping with nonce N to tuple T, and a valid ack with nonce N arrived from
  T. A ping alone never marks a tuple working, so a replayed ping or ack
  cannot steer QUIC to another address. A side that receives a valid
  ping from an unknown source (a symmetric NAT's real port) may ping that
  source back, within the budget, to prove it.
- A ping whose nonce was already received in the attempt is a replay and
  is dropped before any ack or ping-back, so replays spend no budget.
- Learned tuples have slots of their own: at most 2 beyond the 8
  candidates, 7 pings each (ping-backs included), 70 pings and 70 acks
  per side in all. A tuple learned before the answer keeps its slot and
  joins the waves when pinging starts.
- A packet with the receiver's own role, an unknown attempt, a bad MAC, an
  ack whose nonce was never sent to that source, or a stale attempt is
  dropped.

### 4.2 Sequence and timing

1. The caller observes its address (§2.5), draws the attempt id, secret
   and outer key, and sends the offer.
2. The host keeps a fresh observation from the moment its relayed
   session is live (refreshed after 20 s), so it never observes on the
   offer's path. If that first observation is still pending when the
   offer arrives, the host holds its answer until the observation ends
   (at most the 1000 ms observation timeout), so the answer carries the
   host's public tuple whenever there is one. It arms the attempt, answers, and at once pings every
   caller candidate.
3. On the answer, the caller pings every host candidate.
4. Ping waves at 0, 100, 250, 500, 900, 1400 and 2000 ms, 20 ms apart
   across candidates; at most 8 candidates × 7 pings per side.
5. A side that receives a valid ping from a new source pings it back;
   the source becomes a working tuple once its ack returns (§4.1). This
   is how a symmetric NAT's real port is learned. A learned tuple joins
   the ping waves like an advertised candidate, so a lost ping-back is
   retried until the tuple is proven or the attempt ends.
6. The caller starts a QUIC connect to the first working tuple (and to
   later ones, in parallel, at most 3). The first to pass the outer
   handshake and inner step 1 wins; the rest close.
7. Hard deadline 4 s per attempt from the offer. If the caller's
   observation fails and none of its own candidates is an eligible (§3)
   LAN or global IPv6 address (it cannot know the host's before the
   offer), the caller sends no offer and the attempt ends when
   its observation times out, 1 s after it started. Deadlines are checked
   against the event's time before any state change, so a late answer or
   a handshake that completes after the deadline does not win.

### 4.3 Host admission

- **New connections only from proven sources.** A long-header QUIC packet
  (byte 0 bit 7 set: Initial, Handshake, 0-RTT, Retry) is forwarded to
  `quinn` only from a tuple that is working for an armed attempt (§4.1).
  Other long-header packets are dropped; with no attempt armed the port
  starts nothing.
- **Established connections route by connection id.** Short-header
  packets always go to `quinn`, which routes them by connection id and
  validates a migrated client's new path itself. So a connection keeps
  working after its attempt is gone and across client migration.
- **The pre-auth slot is taken before the handshake.** For each
  `Incoming`, the host reserves a `PREAUTH_QUIC` slot (default 16, its
  own pool, `ListenerKind::Quic`) before calling `accept`; without a
  slot it calls `ignore()`. An armed attempt may hold at most 3 slots
  (the caller's parallel connects), one per working tuple, so a stalled
  first handshake cannot block a healthy parallel candidate. Quinn's
  `max_incoming` and incoming buffer are capped to the same bound.
- The outer handshake checks the attempt's caller outer pin, then the
  inner accept runs with the expected caller fingerprint from the
  attempt. Pair with IP and join proofs are refused on it.
- **One attempt per tuple.** A working source tuple belongs to exactly
  one armed attempt. A ping for a second attempt from a tuple already
  bound to another live attempt is dropped. So an Initial's source
  picks its attempt, and with it the pre-auth slot, the outer pin and
  the expected caller fingerprint.
- An armed attempt expires 5 s after the answer, or at once when the
  grant is removed, the relayed connection closes, or the attempt wins.
- **No path after removal.** A QUIC connection still in admission
  (outer handshake or inner step 1 running) when its grant is removed is
  closed. The live grant is checked again, under the same lock that
  removal takes, when the connection is registered as a path, so a
  revoked caller never gains a direct path.
- **Quinn's own sends obey the rules.** Every datagram quinn sends goes
  through the shared socket, which drops it when its destination fails
  the §3 rules. This covers path validation after a client migrates
  (bounded anyway by QUIC's 3× anti-amplification limit).
  At most 4 armed attempts per endpoint, and at most 1 per grant. After
  an attempt is armed for a grant, the next offer for that grant is
  answered `busy` until 10 s after the earlier one was armed (5 s
  lifetime plus 5 s backoff), with `retry after` the seconds left;
  cancel and re-arm does not reset it.

### 4.4 Shared socket

`net-io/src/quic/socket.rs` (feature `quic`): one UDP socket per address
family (IPv6 with `IPV6_V6ONLY`), wrapped in a type implementing quinn's
`AsyncUdpSocket` and given to `Endpoint::new_with_abstract_socket`.
Receive demux on byte 0 of each datagram (and each GRO segment):
- `0x01` → observation channel
- `0x02` → punch channel
- bit 6 set → quinn; on the host a long-header packet (bit 7 set) only
  from a working tuple of an armed attempt, a short-header packet always
  (§4.3)
- anything else → dropped

No `unsafe`. Raw sends for probes and pings go through the same socket.

### 4.5 NAT outcomes

| Caller | Host | Result |
|---|---|---|
| cone or public | cone or public | works |
| symmetric | public or address-restricted | works (host learns the real port from the ping) |
| cone | symmetric | works (caller learns the host's port from its ping) |
| symmetric | port-restricted or symmetric | fails cleanly, stays on relay |
| same LAN | same LAN | LAN candidate wins |
| UDP blocked, no LAN or IPv6 candidate | any | verdict 1 s after the caller starts observing, stays on relay |
| UDP blocked, LAN or IPv6 candidates | any | verdict at the 4 s attempt deadline, stays on relay |

## 5. net-io API and switching

### 5.1 QUIC transport (`net-io/src/quic/`, feature `quic`)

- `quic::Socket` — bind, `observe`, `network_changed()`, `suspend()`,
  `resume()` (lazy rebind).
- `QuicPipe` — a quinn `(SendStream, RecvStream)` as a `Pipe`.
- `quic::outer` — client and server rustls configs for §1 with the
  pin verifiers.
- `ListenerKind::Quic` and `PREAUTH_QUIC` in `preauth.rs`.
- `RouteKind::Quic`, reported in status; never persisted.

### 5.2 Punch driver

- `Caller::punch(&relayed: &Connection, pin) -> Result<(Connection, Reached), PunchError>`:
  runs §4 and returns an authenticated candidate connection. It is not
  current until `Caller::reopened`, as today.
- `Host::serve_punch(conn, stream)`: the host side of the engine stream,
  living in net-io so the phone shares it.
- `Puncher::set_report_sink`: every attempt ends with a `PunchReport` on
  each side (the caller's when `punch` returns, the host's when the armed
  attempt is over). Its text holds counts and reasons only, never an
  address or key; the typed report also carries the peer's identity, so
  the embedder can file it under that peer (the helper and the phone log
  only the text, under a run-local number or a short key): whether the
  relay observed this device (or why not, such as
  `relay_over_ipv6` or `no_token`), its own candidates by kind, its LAN
  way and interfaces, the peer's candidates kept and dropped by reason,
  pings sent and the sends the OS refused by error kind, and pings and
  acks received. A failed punch reads the same ("Deadline") whether UDP was
  blocked, the host's sends were refused, the candidates were off-link or
  the answer came late; the two reports tell these apart. The helper logs
  each as one `direct QUIC attempt to|from <peer>: <outcome>; ...` line,
  and what it could offer at start and after each network change.

### 5.3 Upgrade policy (shared)

A no-behaviour-change refactor first: `direct_wins`, `round_trip`, the
jittered probe schedule and flap hold-off move from helper
`app/paths.rs` and `app/lan.rs` into `net-io/src/upgrade.rs`. The helper
adopts it; existing `app_paths` and `app_relay_first` tests pin
behaviour. The phone adopts it later from the pinned dependency.

Then Phase 7 adds:
- An attempt starts only once the relayed session is live. First try at
  once, then doubling backoff with jitter (30 s → 5 min, at most 5 per
  network generation). A network change or return to foreground rearms
  it.
- LAN still wins outright. A QUIC path takes over unless the relay's
  round trip is shorter by more than `PUNCH_SWITCH_MARGIN_MS` (30).
- A QUIC path that dies within the 60 s stable window gets the same
  doubling hold-off as LAN flaps (60 s up to 30 min), tracked separately
  from LAN. A path that ends after a local network change or wake is not
  a flap: each path is stamped with the network generation when it comes
  up, and one that ends on an older generation records no hold-off.
- Dead-path detection on a QUIC path (`QUIC_DEAD_PATH_MS`, 3 s, range
  0.5 to 15 s). The connection driver reads quinn's counters: ACK frames
  received (counted only after decryption, so spoofed or replayed UDP
  never counts) and ack-eliciting frames sent (an ACK-only packet, which
  the peer never acknowledges, does not count). The watchdog arms when the driver hands
  a frame to the path and is dormant otherwise, so an idle path keeps no
  timer and sends nothing new. While armed it checks every
  `QUIC_DEAD_PATH_MS / 12`. ACKs that moved with nothing new sent mean
  everything settled, and it sleeps again. ACKs that moved while more
  went out count as progress. It tracks whether anything was sent after
  the last ACK (a frame handed to the path, more packets with no new ACK,
  or its own PING). The dead-path time counts from the first send left
  unanswered: when this side sends or queues data after a quiet spell
  (nothing unanswered), the count starts again then, never from an older
  ACK. Quinn's own retransmits and probes do not restart it. The window
  scales with the path's round trip: `clamp(3 × PTO, QUIC_DEAD_PATH_MS,
  QUIC_DEAD_PATH_MAX_MS)` (10 s, range 0.5 to 25 s), where
  `PTO = srtt + max(4 × rttvar, 1 ms) + 25 ms` (RFC 9002 §6.2.1, with
  quinn's default `max_ack_delay`), read from quinn's live stats at each
  check. Quinn does not expose `rttvar`, so it is taken as
  `max(srtt − min_rtt, srtt / 4)`: queueing or radio delay lifts `srtt`
  above `min_rtt`, which is the variance a cellular link shows. Three
  PTOs without an ACK is what RFC 9002 §7.6 calls persistent congestion,
  the point where QUIC itself treats the path as collapsed. Loopback, LAN
  and good public paths (srtt under about 250 ms) keep the 3 s floor; a
  loaded cellular link (srtt 1.5 s) gets the 10 s cap, which stays well
  under quinn's 60 s idle timeout so the watchdog still decides first.
  At the window without an ACK it closes the
  path `Unresponsive` only if something was sent after the last ACK or
  data waits; otherwise the path just went quiet (a write that only
  waited, its stream since reset, counts as nothing sent) and it sleeps
  again. While stream data waits to go out (the peer's
  credit or a full queue), it stays armed and sends one mux `PING` per
  window / 2 to draw ACKs. Anything the peer sends on the
  mux clears it only when nothing of this side's is unanswered: the
  peer's frames show it is alive, not that this side's sends get
  through (a path can fail one way only). Quinn's own idle timeout (60 s, keep-alive every 20 s) is
  unchanged.
  On a direct QUIC path the mux's own liveness check waits
  `max(LIVENESS_PONG_WAIT_MS, max(QUIC_DEAD_PATH_MS, QUIC_DEAD_PATH_MAX_MS) + 1 s)`
  (13 s by default; a floor set above the cap is the real window) for
  its `PONG`, so it never fires before the watchdog on a
  slow path: the watchdog decides transport cuts, and the mux check is
  left to catch a peer whose transport acknowledges but whose mux never
  answers. A fixed bound, not one that follows the live window, because
  the window can only grow to its cap, and a fixed value keeps the
  wedged-peer bound simple to state. TCP and relay paths wait
  1 s + `LIVENESS_PONG_WAIT_MS`.
- An `Unresponsive` path closes at once: no `GOAWAY`, no
  `CLOSE_LINGER_MS`, and the QUIC connection closes without its drain,
  with QUIC application code 5 (the mux's `IDLE_TIMEOUT`) and reason
  `unresponsive`, so a peer that still hears it logs why. A pipe error
  from a lost QUIC connection names the cause (the peer's close code or
  reason, a transport error, the idle timeout, a reset, a local close)
  instead of "connection lost".
  Measured on loopback with UDP cut mid-transfer: detected at about
  3.0 s, back on the relay at about 3.3 s.
- Switching uses the existing rule: authenticate, `path.reopen`, the app
  reopens from cursors, then the old path closes with `PATH_REPLACED`.
  Bulk moves onto the direct session at reopen and the relay bulk
  companion ends. When the direct path dies, the keeper redials
  relay-first and bulk returns to the companion.

### 5.4 Mobile lifecycle

- `network_changed()`: new socket, new outer key, observation cache
  dropped, armed attempts cancelled. The helper calls it before the
  existing wake ping (and bumps the network generation first), so QUIC
  can migrate to the new socket while the ping waits, and a path the
  change ends counts as no flap. Migration is never relied on; on failure
  the connection closes `Unresponsive` (the wake ping or the dead-path
  watchdog) and the keeper redials relay-first.
- `suspend()`: close QUIC connections, drop the endpoint and sockets,
  cancel tasks, clear tokens and candidates. `resume()` recreates lazily.
- The phone wires these to its existing `on_network_change`,
  `on_background` and `on_foreground` (mousse-client, out of this repo).

## 6. Security and privacy

| Threat | Answer |
|---|---|
| Relay amplification | token required; response = probe size; rate limits; unauthenticated datagrams get nothing |
| Spoofed observation | MAC under a key only the leg holds; response reports the datagram source only |
| Refusal oracle | tokens only on admitted call circuits; refusal path unchanged |
| Punch hijack | MAC'd pings; host forwards QUIC only from punched sources; outer pin; inner step 1 |
| LAN / SSRF scanning | candidate class and port rules, 8 × 7 cap, live grant only, no feedback to the peer about what a ping hit |
| State exhaustion | bounded armed set with expiry, `PREAUTH_QUIC`, relay token state bounded by circuits |
| Revocation | removing a grant cancels armed attempts and closes QUIC paths |

Privacy (`spec/privacy.md`, `spec/threat-model.md`): peers now learn each
other's LAN and public addresses, which a relayed session hid. A peer
punches only when the `quic` way is allowed on both sides (the host's
grant has `quic` in its `ways`, and neither side removed `quic://direct`),
enforced on both sides; the grant's role plays no part. The relay sees each
side's UDP source and which circuit probed; it never sees candidates and
stores and logs no addresses. On-path observers see a QUIC flow with ALPN
`mousse-quic/1`.

### Must-fail controls

| Area | Controls |
|---|---|
| Relay | `observe-unknown-token`, `observe-amplifies`, `observe-no-rate-limit`, `observe-token-outlives-circuit`, `observe-token-for-join`, `relay-v2-to-v1-client` |
| Client observe | `observe-skip-mac` |
| Candidates | `punch-forbidden-candidates`, `punch-unbounded-candidates`, `punch-unbounded-packets`, `punch-any-ipv6`, `punch-no-ipv6-accept`, `punch-accept-polls`, `resume-no-signal`, `resume-stops-at-first-family`, `observe-over-ipv6` |
| Authorization | `punch-on-join-only`, `punch-survives-removal` |
| QUIC | `quic-accept-unpunched`, `quic-skip-outer-pin`, `quic-trusts-outer`, `punch-skip-mac`, `quic-resumption-on`, `quic-preauth-shared` |
| Policy | `punch-switch-before-reopen`, `punch-no-flap-holdoff`, `punch-races-dial`, `punch-ignores-kill-switch`, `punch-bulk-stays-on-relay` |

Existing `skip-pin-check` and `remove-keeps-sessions` get a QUIC case.

## 7. Verification

- **Vectors:** `spec/vectors/relay-observe.json` (key derivation, probe and
  response bytes, rejections); `spec/vectors/punch.json` (offer/answer
  CBOR, candidate rules, punch packet bytes, rejections).
- **mousse-sim:** a seeded datagram world with NAT boxes (mapping ×
  filtering, timeouts, hairpin), UDP blocked, loss, reorder and delay;
  QUIC modelled as an authenticated pipe once a datagram gets through
  both ways. `Drill::Punch` covers each row of §4.5, forged or replayed
  observation, stale token, v1 relay, minor 4 peer, candidate flood,
  revoke mid-attempt, network change, flap. Invariants: no datagram to a
  disallowed address; per-attempt budget held; relay never answers
  without a live token or with more bytes; current path changes only
  after reopen.
- **NAT lab (`tools/natlab/`):** Linux netns + nftables + netem with the
  real binaries: cone pairs, cone ↔ symmetric, symmetric pair, UDP
  dropped, same NAT with and without hairpin, IPv6, MTU 1280, loss,
  10 scripted network switches, and the 1 GB owner copy.
- **`checks/phase7.toml`:** `phase7.relay-observe`, `phase7.punch-vectors`,
  `phase7.sim-punch`, `phase7.quic-session`, `phase7.upgrade-policy`,
  `phase7.natlab`, `phase7.mobile-lifecycle` (device results), owner
  check `phase7.copy-1gb` (control `punch-bulk-stays-on-relay`).

## 8. Slices

| # | Slice | Where | Depends on |
|---|---|---|---|
| 1 | Relay observe core: v2 messages, secret on `SPLICED`, `observe`, limits, vectors, spec relay.md | `core/relay/*`, `spec/relay.md` | — |
| 2 | Relay observe I/O: subprotocol choice, UDP task, config; client offer `.2`, tokens, `Socket::observe` (plain UDP until slice 4 lands) | `mousse-relay`, `net-io/relay/*` | 1 |
| 3 | Punch core: `mousse-punch` codec (minor 4), candidate rules (classifier to core), punch packet, attempt machine, vectors, spec wire.md §9.5 and §14 | `core/punch/`, `spec/wire.md` | — |
| 4 | QUIC transport: feature `quic`, socket demux, outer configs and pins, `QuicPipe`, `ListenerKind::Quic`; loopback test running step 1 over QUIC | `net-io/quic/` | — |
| 5 | Upgrade policy refactor, no behaviour change | `net-io/upgrade.rs`, helper `app/{paths,lan}.rs` | — |
| 6 | Sim datagram world and `Drill::Punch` | `mousse-sim` | 3 |
| 7 | Integration: `Caller::punch`, `Host::serve_punch`, helper wiring, kill switch, bulk transition, `checks/phase7.toml`, privacy and threat model | net-io, helper, `checks/`, `spec/` | 2–5 |
| 8 | NAT lab and owner check | `tools/natlab/`, `checks/` | 7 |
| 9 | Phone adoption, size and battery runs | mousse-client | 7 |

## 9. Gate

Fleet-weighted, including failures, UDP blocked and restrictive NAT:
relay bytes fall by at least 50%; 9 of 10 network switches recover
within 5 s; no repeated commands; battery within the Phase 2 limit plus
1% per hour; the phone `.so` grows by under 1 MB. Owner check: a 1 GB
copy with a direct path sends under 5 MB through the relay. These are
measured and watched after release; direct QUIC ships on by default and
`MOUSSE_NET_QUIC=0` is the emergency kill switch if one regresses.

## Open questions

1. Hosted relay UDP port and whether hosted turns it on.
2. Whether IPv4 and IPv6 share one dual-stack socket on Windows and
   Android, or stay separate (proposed: separate).
