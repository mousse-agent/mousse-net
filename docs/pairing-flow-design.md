# Pairing flow design: one direction, one chosen way

Status: **agreed** (2026-11-22). Base: engine `main` at `fe4163a`. The wire
protocol stays at major 1, minor 3, and the ticket stays at version 1.
Tracking issue: mousse-agent/mousse#1510.

This document says what the engine adds so the app can offer the pairing
flow below. §10 splits the work into pull requests and says which of them
change authorization or store an admission credential.

## The flow

1. **Two verbs, one direction at a time.** "Use this computer from your
   phone or another computer" shows a code and a link. "Use another
   computer from here" takes a pasted or scanned link, or connects over
   SSH. Pairing grants one direction. An unticked box at Connect, "Also let
   <name> use this computer", adds the other.
2. **The computer that shows the code picks how the other device
   connects:** same Wi-Fi, Tailscale, a port forward, a tunnel or a relay.
   The picker shows which are ready. The code carries only the chosen way.
3. **Opening a link says at once when it cannot work from there,** and
   when it can, that the host answered.
4. **Later, either side can ask for the other direction** over the
   connection that exists, with no new code. The other side answers Allow
   or Not now.
5. **The access level is chosen with Allow,** applies from the moment the
   grant exists, and narrowing it cuts work already running.

Out of scope: Mousse Plus (accounts and account trust), native phones, reaching a computer
through another paired one (#11), and setting up a tunnel (#10).

## Decisions

1. **A ticket carries one way.** `invite.create {way}` selects it from this
   computer's own inventory. The ticket format does not change (§2).
2. **Readiness and link inspection are helper operations with no network
   traffic** (`routes.available`, `join.check`; §3, §4). The classifier,
   the interface list and the address policy live in the helper, and the
   app does not repeat them.
3. **Reachability is a separate, bounded probe** (`join.probe`; §5). It
   stops once the inner TLS connection matched the ticket's host identity.
   Approve-before-dial (Phase 1b §1.3) has no exception.
4. **One-way pairing needs no wire change** (§6). A pairing creates no
   grant on the joiner, and minor 3 already refuses a host-opened stream
   that the caller's own grant table does not allow.
5. **Asking for the other direction is an app message** on a
   `mousse.hello` exchange. The helper adds one operation,
   `grant.add_connected`, that grants to the peer of a live connection
   (§7).
6. **The access level is the grant's `role`** (§8). The engine reads no
   order into role names and keeps treating only `owner` specially. The
   role is fixed when a link invitation is made and chosen with the answer
   for an in-person approval. A role edit keeps the grant and closes its
   paths.
7. **No prompt after the code for "Send link".** The showing owner is
   present when the invitation is made and picks the level there. A prompt
   after the code exchange would change the ceremony and need wire minor 4;
   it is left as a possible later change.
8. **The app checks features before it sends a new field** (§1). An older
   helper ignores fields it does not know and would answer with a wider
   ticket or an `owner` grant.

## 1. App ↔ helper protocol 1.2

1.2 is the only protocol: a `hello` asking for 1.0 or 1.1 is answered
`unsupported_proto`. Everything below is baseline in every 1.2 helper.

- The `hello` reply always carries `features: string[]`, and lists only
  what depends on how the helper runs: `front` (started with `--front`),
  and `account-access`, `account-computers` and `account-shared-allow`
  while account trust is on (`docs/account-trust-design.md` §8.2). The
  app's own `hello` may list `grant-roles` to take streams of grants whose
  role is not `owner`.
- What follows was once listed as a feature each; every 1.2 helper now
  serves all of it, and none of these names appears in `features`:

  | Former feature | Covers |
  |---|---|
  | `invite-way` | `invite.create {way, route}` |
  | `route-readiness` | `routes.available`, `join.check` |
  | `join-probe` | `join.probe`, `join.probe.cancel` |
  | `grant-revoke-local` | `grant.revoke_local` |
  | `grant-roles` | `role` on `invite.create`, `approval.answer` and `grant.add`; `grant.set_role`; grant fields on `stream.incoming` |
  | `grant-add-connected` | `grant.add_connected` |
  | `managed-tunnel` | `routes.managed_tunnel`; `managed_tunnel` in `hello`; the managed tunnel as a `tunnel` candidate (§3.1) |
  | `version-refusals` | `unsupported_version {peer_minor?}` on `dial`, `why: "unsupported_version"` and `peer_minor?` on `dial.failed`, the `peer.incompatible` event, `version_refusal` on `peers.list` and `grants.list` rows (below) |
  | `confirmed-link` | `arrival: "link"` with `confirmed` on `join`, `join.probe` and `join.check`; `host_device` and `needs_confirm` in the `join.check` reply (§4, `spec/wire.md` 10.1) |
  | `direct-status` | The `path.direct {identity, conn, kind, why, reason, direct_ms?, relay_ms?, route?}` event: a try to move the relayed path `conn` to a direct one (`kind: "direct"`, the host's own routes) or a punched one (`kind: "quic"`) ended without moving. `why` is `slower` (a path came up and answered, the relay was quicker; both round trips given), `silent` (a path came up but did not answer its pings), `no_candidates` (there was no direct route to try at all: neutral, not a failed try), a dial's `why` code (`timeout`, `unreachable`, `pin_mismatch`, ...), or for QUIC `no_answer` (pings were sent and none was answered in time), `quic_timeout` (the deadline passed without proof that UDP went unanswered: the host answered but the QUIC connection was not up and authorized in time, or no ping was sent: no host candidate was eligible, or the host's answer came at the deadline), `no_path`, `off`, `host_off`, `unsupported`, `refused`, `busy` (the host asked to try later). `route {kind, class, address}` names the exact route only when a path came up (`slower`, `silent`); a search where nothing came up names none, so it says nothing about any one route. A try that began before a network change is not reported, and none is sent after the `net.changed` that ended its generation. Raised after every such try; a `conn.up` for the direct path supersedes it. The `net.changed` event: the network changed or the computer woke; what earlier tries found no longer holds. `conn.up.route` also carries `address`, the exact route dialled, for a direct route the helper dialled itself (a stored or browsed address); a relay route names its relay in `destination` instead, and a punched QUIC path and an inbound path carry no `address`. And `conn.rtt {conn}` → `{ms}`: the connection's best round trip of three pings, `null` when it did not answer in time, `no_conn` for an unknown one, `bad_request` for an unknown field |
  | `plus-spaces` | `plus.spaces {route, body}` → `{status, body}`: Plus's hosted-Group routes (`/v1/spaces/group`, `status`, `list`, `reserve`, `resolve`, `issuers`) at API 1.2 through this helper's bearer; errors `invalid`, `too_large`, `not_linked`, `unavailable`, `plus_off` (`docs/phase34-design.md`, "plus.spaces") |
  | `plus-spaces-resolve` | `plus.spaces` also takes `route: "resolve"` (`/v1/spaces/resolve`, API 1.2). A helper that lists only `plus-spaces` answers that route `invalid` |
  | `plus-spaces-issuers` | `plus.spaces` also takes `route: "issuers"` (`/v1/spaces/issuers`, API 1.2: Plus's current issuer public keys). A helper without this feature answers that route `invalid` |
  | `pair-with-ip` | `invite.create {kind: "direct"}`, `join.direct`, `join.direct.cancel`, `join.progress`, `join.direct.ended`, kind 3 `approval` fields, `join.status {}` and `join.ack {invitation}` (`docs/pair-with-ip-design.md` §4). Every helper speaks it (wire minor 4, below the oldest minor spoken) |
  | `pair-with-ip-names` | `join.direct` with a computer name (`<name>:<port>`) and its `not_found` error; `host_name` in the `invite.create {kind: "direct"}` reply (`docs/pair-with-ip-design.md` §4, `spec/wire.md` 10.9). Listed with `pair-with-ip`, from wire minor 4 only |

- **Refusals for version** (`docs/pair-with-ip-design.md` §5,
  `spec/wire.md` 2). A connection with a device that shares no version
  with this computer is refused either at its `HELLO` (the helper then
  knows the device's newest minor version) or, for another major version,
  already at the TLS ALPN (no `HELLO` was read, so no minor is known).
  Both are the same "update required" to the app:
  - `dial` answers `{error: "unsupported_version", why:
    "unsupported_version", reason, peer_minor?}` in place of
    `unreachable`; the keeper's `dial.failed` and a renewal's
    `path.renew_failed` say `why: "unsupported_version"` and add
    `peer_minor` when it is known. An ALPN refusal at one address does not
    end a dial: the other routes are tried, and it is the answer only when
    none connects.
  - An incoming connection refused at `HELLO`, from a device that holds a
    grant here or that this computer pins, raises `peer.incompatible
    {identity, peer_minor}`, at most once per `PEER_INCOMPATIBLE_GAP_MS`
    (an hour at least) per device. Unknown identities raise nothing. One
    refused at the ALPN comes before its certificate, so its device is not
    known: it raises `peer.incompatible {identity: null, peer_minor: null,
    from}` (`from` the source IP when known), at most once per gap for all
    such connections together.
  - Each `peers.list` and `grants.list` row adds `version_refusal`: null,
    or the device's last refusal `{peer_minor, local_minor, since}`
    (`since` in unix seconds; `local_minor` is this computer's newest minor
    then, so the lower of the two names the computer that has to update).
    `peer_minor` is null for a dial refused at the ALPN: the device speaks
    another major version, and which side has to update is not known.
    It is kept in `version-refusals.json` next to `peers.json`, so it
    outlives a restart. Every connection with the device counts, dials,
    renewals and incoming ones alike: one that agrees a version on its
    `HELLO` clears it, whether or not it is then authorized, and an
    announced one has cleared it by its `conn.up`. Outcomes apply in the
    order their `HELLO`s were read. The time of the last
    `peer.incompatible` is kept in the same file, so a restart, a clear or
    a clock set back does not raise it again within the gap.
  - The keeper never parks a host refused for version: it tries it again
    at `KEEP_RETRY_MAX_MS`. `dial` tries it at once ("Check again").

- **Unknown fields.** Every new operation rejects a field it does not know
  with `bad_request`. `invite.create` needs `way` (a request without one is
  `bad_request`) and rejects unknown fields. `routes.config` keeps its
  existing errors.
- **No silent fallback.** An app that asked for a way or a role and got an
  error does not repeat the request with the field removed.

## 2. Choosing the way: `invite.create`

`invite.create {kind?, way?, route?, role?}`

- `kind`: `in_person` or `link`, default `in_person`, as today.
- `way`: one of `lan`, `tailnet`, `public`, `tunnel`, `relay`.
- `route`: optional, valid only with `way`. An exact canonical hint taken
  from `routes.available`. It selects one entry of this computer's
  inventory; it never adds an address.
- `role`: the invitation's role (§8.1), the same with `way` as without.

The reply keeps `{invitation, uri, routes, expires_at, code?,
attempts_left?}`. With `way` it adds `ways`, which is exactly `[way]`.
Without `way` the reply is the 1.1 reply, field for field, with no `ways`:
an app on the 1.1 path gets the same bytes as before.

**Inventory.** The helper lists every candidate before any cap, then
selects, then caps at `MAX_ROUTES`. Today's `advertised()` caps while it
inserts, so a later class can be cut before selection; the selected path
does not use that list. A candidate's way comes from where it came from:

| Way | Candidates |
|---|---|
| `lan` | private IPv4 literals the listener serves |
| `tailnet` | `100.64.0.0/10` literals the listener serves |
| `public` | entries of the `public` list, whatever their address class, while the forwarded-to address (or every address) is bound |
| `tunnel` | configured and CLI tunnel origins, and #10's managed tunnel, while the WebSocket listener runs |
| `relay` | hints of this computer's registered relays |

Order within a way is today's order. Candidates are deduplicated by
canonical text within each way: a LAN address also listed as a port
forward is an offer of both ways. A candidate longer than `MAX_ROUTE_LEN`
can never be in a ticket and is left out before readiness and before the
cap. With no `routes.json`, a listener on `0.0.0.0` offers every address
it serves, uncapped; the selected path does not inherit the 1.1 list's
cut to eight, so LAN addresses cannot push a tailnet address out.

**Rules.**

- Neither `way` nor `route`: the 1.1 path, with the same routes in the same
  order.
- `way: null`, an unknown way, a selector of the wrong type, or `route`
  without `way`: `bad_request`.
- A well-formed selection with nothing to offer now: `way_unavailable`,
  with `reason` as `routes.available` gives it (`paused` while networking
  is paused, then `restart_required` when the way waits for a restart,
  even while the running listener still serves its old routes).
- An exact `route` the way does not offer, while the way is ready:
  `way_unavailable` with `reason: route_not_offered`. When the way has
  nothing to offer, its own reason is given instead.
- The selection is made before the invitation, its code or a relay
  allow-set entry exists. A failed request leaves none of them behind.
- `relay`: the relay allow-set slot is checked and reserved under one lock
  with the creation. A new invitation never displaces an open invitation
  or a recovery entry; when it would, the request fails with
  `way_unavailable`. A failed store read is `store_failed`, never an empty
  list.
- `in_person` with `relay` is allowed. The kind decides the ceremony and
  the way decides the path. The relay destination is still approved by the
  joiner.

**What selection does not do.** It limits the hints this ticket discloses.
It is not a transport rule on the grant: a paired device may later reach
the host over any route it learns and its owner approves.

## 3. Readiness: `routes.available`

`routes.available {}` → `{ways: [{way, state, reason, routes}]}`

All five ways, in the order of §2. `routes` is exactly what a selection of
that way alone would put in a ticket now.

| State | Reason | Meaning |
|---|---|---|
| `ready` | `null` | at least one candidate |
| `off` | `disabled` | LAN or tailnet is switched off and the interface is present |
| `unavailable` | `no_interface` | no address of that class on this computer |
| `unavailable` | `interface_unknown` | the interfaces could not be listed |
| `unavailable` | `not_bound` | selected, but its socket is not bound |
| `unavailable` | `restart_required` | the saved setting for this way differs from the one running |
| `unavailable` | `route_too_long` | the way's only candidates are too long for a ticket |
| `unavailable` | `not_configured` | no port forward, tunnel or relay is set |
| `unavailable` | `origin_unavailable` | a tunnel is set but the WebSocket listener is not running |
| `unavailable` | `relay_not_registered` | a relay is set but not registered now |
| `unavailable` | `relay_capacity` | no free allow-set slot for a new invitation |
| `unavailable` | `paused` | networking is paused until a removal is saved |

- `ready` means this helper can issue a ticket with that way. It says
  nothing about the other device's path to it.
- `paused` comes first, then `restart_required`, then the others.
  `restart_required` counts a change of the way's own setting that waits
  for a restart: `lan` or `tailnet` switched, the `public` list or its
  `forward_to`, the `tunnels` list, and a changed `port` for `lan`,
  `tailnet` and `public` while they are on. Lists compare as canonical
  text. A change `routes.config` applies at once (a new port forward list
  that keeps one) is not pending.
- A pending restart for one way does not hide another way that works.
- `origin_unavailable` cannot arise in this helper alone: a tunnel set at
  start starts the WebSocket listener, setting the first one takes a
  restart, and `routes.managed_tunnel` refuses a route while the listener
  is not running (§3.1). It is kept for an origin that stops while a
  tunnel is set.
- `no_interface` supports "No Tailscale address on this computer". It does
  not prove Tailscale is stopped: the range is shared with carrier NAT, and
  routed setups exist.
- The app asks again when the dialog opens and on the network, config and
  relay events it already receives. There is no readiness event.
- Errors: `bad_request`, `store_failed`.

### 3.1 The managed tunnel: `routes.managed_tunnel`

`routes.managed_tunnel {route}` → `{routes}`

- `route`: the `wss` route of a tunnel the app runs to this helper's local
  WebSocket origin, or `null` to withdraw it. The app confirms it with
  `routes.test` first.
- The route lives in memory for the helper's lifetime. It is never written
  to `routes.json`, and a restart forgets it.
- While it is set it is a `tunnel` candidate (§2), after the configured
  and command-line tunnels: `routes.available` reports `tunnel` ready with
  it, and `invite.create {way: "tunnel"}` carries it, also as an exact
  `route`. Withdrawing it takes it out of both at once, with no restart.
  A pending restart of the `tunnels` list still makes the way
  `restart_required`, managed tunnel or not.
- The 1.1 invitation path carries it too, in the last of the
  `MAX_ROUTES` slots; `routes` in the reply is that list.
- In app mode the helper runs the local origin without a configured
  tunnel. `hello` says `managed_tunnel: true` when it runs (its port is
  `ws_port`). When it cannot bind, the helper still starts,
  `managed_tunnel` is `false` and a route is refused.
- Errors: `bad_request` for a field it does not know; `bad_route` for a
  missing or non-`wss` route, one longer than `MAX_ROUTE_LEN` or naming a
  forbidden address, and while the local origin is not running.

## 4. Inspecting a link: `join.check`

`join.check {ticket, arrival, confirmed?}` → `{kind, invitation, host_device, needs_confirm, hints}`

`arrival` is required: `scan` or `link`. `confirmed`, with `link` only, is
the host's short device id the person compared with the host's screen
(`spec/wire.md` §10.1). `host_device` is that id as the ticket gives it (16
lowercase hex digits), for the app to show before the person confirms.
`needs_confirm` is true for an in-person ticket that came as a link with no
`confirmed` yet: it is inspected as the scan it becomes once confirmed, and
`join` and `join.probe` refuse it until then. A `confirmed` id that is not
the host's is `pairing_failed`. `hints` has one entry per ticket hint, in
ticket order:

`{route, way, eligibility, destination, reason, local}`

- `way`: the class the receiver can infer (`lan`, `tailnet`, `public`,
  `tunnel`, `relay`) or `null`. A DNS-named `tcp` hint is `null`: the wire
  carries only the text, not where the host took it from.
- `eligibility`: `automatic` (a private `tcp` literal), `approval_required`
  or `skip`.
- `destination`: for `approval_required`, the canonical text the owner
  approves: the full `tcp` or `wss` route, or `relay://host:port`.
  Otherwise `null`.
- `reason`: for `skip`, one of `reserved`, `unknown_scheme`, `malformed`,
  `forbidden_address`, `unsupported_transport` (a valid `mdns:` hint, which
  this helper does not dial from a ticket). Otherwise `null`. A relay hint
  whose endpoint is a literal address the relay dialler refuses for
  another device's relay (anything but public or tailnet; loopback is
  allowed in debug builds) is `forbidden_address`. A relay named by DNS is
  not looked up.
- `local`: `interface_present`, `no_matching_interface` or `unknown`.
  Advice only. It never proves that routing works or fails.

**Rules.**

- No DNS lookup, mDNS browse, socket, relay contact, approval, flow record
  or event. Nothing is written.
- The decisions are the code `join` uses, not a copy: the arrival rule for
  kind 1, a ticket naming this computer, expiry, stored attempts, and the
  candidate filter.
- It reads stored flow records without taking a join hold or replaying a
  completion.
- It checks as a join without `pinned` does: an in-person ticket past its
  expiry is `expired`, although a `pinned` join of it may still go ahead
  to learn a lost outcome.
- Errors: `bad_request`, `bad_ticket`, `pairing_failed`, `expired`,
  `attempts_exhausted`, `paused`, `store_failed`.

## 5. Reachability: `join.probe`

`join.probe {ticket, arrival, confirmed?, approved?}` → one reply:

- `{reachable: true, route, ms}`: the inner TLS connection matched the
  ticket's host identity on that route.
- `{reachable: null, reason}`: an option was left untried:
  `approval_required` (every usable hint needs approval) or
  `relay_unprobed`.
- `{reachable: false, reason}`: nothing is left: `no_route`, `timeout`,
  `unreachable`, `forbidden_address`, `pin_mismatch`, `peer_certificate`
  or `tls`.

`join.probe.cancel {probe}` → `{cancelled}`. `probe` is the request id of
the `join.probe` on the same channel, so a `join.probe` id must be a string
or a number (otherwise `bad_request`), and an id held by a probe still
running is `busy`. A cancel that wins stops the probe at once and ends it
with the error `cancelled`, once; both that error and `cancelled: true`
come after the probe's task has exited, so its dial and its slot are
already released.

**Rules.**

- It dials what `join` would dial: private literals, plus hints that are
  in both the ticket and `approved`. `approved` holds at most `MAX_ROUTES`
  entries. Nothing given here is stored as an approval.
- It opens each route as the join does: routes in the join's order (`tcp`
  before `wss`, whatever the ticket's order), and for a route whose name
  resolves to several addresses, the first address whose pipe opens is
  the one tried; the others are not. On that pipe it runs the pinned inner
  TLS handshake (`Caller::probe_pipe`), then drops the pipe. No `HELLO`,
  `JOIN_PROOF`, code exchange or stream. No pin, peer, approval,
  completion or key is stored, and no connection is announced to the app.
- **Relay hints are not probed.** A relay join opens a circuit and uses the
  host's pre-accept quota, which the join that follows needs. With a relay
  hint left and no direct route passed, the answer is `reachable: null,
  reason: "relay_unprobed"`.
- One search, one route at a time, one monotonic deadline over lookup,
  every address, outer TLS and WebSocket, and inner TLS. No candidate
  starts after the deadline or a cancel.
- One probe per ticket hash. A second, or one over the cap, is `busy`. A
  probe holds its slot until its task exits, however it ends.
- It ends on cancel, on networking pause and when the channel closes. A
  pause or a close wins over a result that is ready at the same moment,
  and both are checked again before each route.
- No progress event and no cache of results.
- With both a relay hint and an unapproved hint left, the reason is
  `relay_unprobed`.
- A cancel naming no running probe (unknown, already answered or already
  cancelled) is `{cancelled: false}`.
- Errors: those of `join.check`, plus `busy` and `cancelled`. Like
  `join.check` it checks as a join without `pinned` does.

**Cost to the host.** A probe from a device with no grant holds one
pre-auth slot of its listener kind until it closes. It spends no pairing
attempt and does not rotate a code. A host that already granted the probing
device recognizes it at step 1; the promise is that no invitation or grant
changes, not that the host sees nothing. Such a probe may make the host
announce `conn.up` for that device before any wire `HELLO`; the host
helper's wait for `HELLO` in `App::inbound_on` (added in #10) closes that.
The wait is bounded by `MOUSSE_NET_INBOUND_HELLO_WAIT_MS`; a caller with no
`HELLO` by then is closed and never announced.

**What a positive answer means.** The endpoint named in the link answered.
It does not show that the invitation is still open, and it does not
replace the code.

**Limits** (`crates/mousse-helper/src/limits.rs`, `docs/limits.md`; an
override may only lower them):

| Name | Default | Range | Meaning |
|---|---|---|---|
| `MOUSSE_NET_JOIN_PROBE_MS` | 10 000 | 500 to 10 000 | the whole probe |
| `MOUSSE_NET_JOIN_PROBES_MAX` | 2 | 1 to 2 | probes running at once per helper |

## 6. One-way pairing

A shows the link and B joins. Afterwards A holds a grant for B and B holds
a peer record for A. Neither needs the other record, and the engine needs
no new operation to pair this way.

What the engine already does:

- **Keep connected** lists peer records and keeps an outbound path. A
  computer that holds only a grant does not dial.
- **`conn.up.both`** says the connection can carry host-opened streams. It
  does not say the caller granted the host anything. The caller's helper
  checks its own grant on every stream the host opens.
- **Relay keys and manifests** follow the caller's direction and work
  without a grant on the joiner. Nothing of them can be copied to start the
  other direction.
- **`join.status` and `join.ack`** recover the joiner's enrollment only.

What the app changes (not part of the engine work): it records each
direction on its own, finishes a one-way pairing without `grant.add` and
pairback, and never reads a peer's old `pairback` message as consent.

### 6.1 Ending one direction: `grant.revoke_local`

`grant.remove` also drops this computer's approvals and completion records
for that identity, which belong to the other direction.

`grant.revoke_local {grant}` → `{removed}` or `{removed: true, paused:
true}`

- It removes the named grant through the same journal as `grant.remove`,
  closes its connections with `GRANT_REVOKED`, and drops that grant's
  caller key and recovery entries.
- It leaves the outbound peer record, its approvals, its relay secrets and
  its completion record alone.
- Before it replies, the streams the peer opened are reset, on this
  computer's own connections to it and on the peer's connections here
  (which close only afterwards), and data queued for the app on them is
  dropped. No data from them reaches the app after the reply.
  `grant.remove` does the same.
- An id that is no longer this computer's grant answers `{removed:
  false}`, also when a newer pairing of the same peer replaced it; the
  newer grant stays.
- Errors: `bad_request`, `journal_failed`. Events: the existing
  `grant.closed`, `net.paused` and `net.resumed`.

As built, relay cleanup for any removal:

- A start drops the caller keys and recovery entries of grants that are
  gone, so a crash between the journal and the cleanup leaves none on
  disk. A cleanup whose save fails is logged and runs again at the next
  removal or start. A leftover entry never admits anyone: the allow-set
  lists only keys and recovery entries of live grants.
- A caller key is stored only if the connection it came on still holds
  the same grant under the relay file's lock. A key from a grant that
  ended or was replaced meanwhile is refused, so it cannot erase the
  replacement's key.

## 7. Asking for the other direction

The request is an app message; the grant is made by the helper.

**App side** (in the Mousse app, listed here so the engine part is
understood). After both apps advertised the feature in `mousse.hello`, the
caller opens one long-lived `mousse.hello` exchange per peer and both sides
may write on it:

- `access.request {id}`: "I want to use your computer". No identity, role
  or routes: the receiver takes the identity from the connection.
- `access.answer {id, decision: "allow" | "not_now"}`.
- `access.state`: what the sender now grants the receiver. Sent at setup,
  after a local change and after a reconnect. It is information; it never
  creates or widens a grant on the receiver.

The app holds one pending request per peer and direction, lets a request
expire, and does not prompt again by itself after Not now. Those limits
are app limits.

**Helper side:** `grant.add_connected {conn, name, role}` → `{grant, role,
already}`

- `conn` is a connection number of this channel. The identity is the
  authenticated peer of that connection; the request carries none.
- The connection must be published and live when the grant is committed.
  The commit is serialized with the connection's close (by either side),
  `peer.forget`, revocation and the removal pause.
- An existing live grant is returned as it is, with its own role, even when
  the request names a wider one.
- The grant is saved before the reply.
- Errors: `bad_request`, `no_conn`, `paused`, `refused`, `store_failed`.

**As built (pull request 5).**

- Every field is required, and a request with any other field (an
  `identity`, a `receipt`) is `bad_request`. `name` follows the grant name
  rule (1 to 128 bytes); a name outside it is `bad_request`, also when the
  grant exists already.
- The channel's entry for `conn` is looked up under the app channel's core
  lock, which `conn.down`, `peer.forget` and the removal pause take too.
  The entry must be there and not closing, and for an outbound connection
  `peer.forget` must not have removed its peer since it was published: each
  connection entry keeps the forget count it was published under (a field
  added in `app/mod.rs`). The core lock is released before the commit, so
  no disk write runs under it.
- The commit runs under the host's lock, which a failed removal sets the
  pause under: while paused the reply is `paused`. It holds a live permit
  of the connection while the grant is added in memory. A connection reads
  as closing from the moment its shutdown starts, whoever starts it (a
  local close, the peer's `GOAWAY`, the certificate's deadline, a failed
  pipe), not only once its driver is done, and marking it closing waits for
  a permit held. So a grant is never committed on a connection that started
  to close; the reply is then `no_conn`. Revocation and denial are decided
  in the same commit.
- On an inbound connection the peer can only be live under a grant of this
  computer that is served; that grant is the reply (`already: true`). If the
  connection is no longer live under a served grant (it was edited or
  removed), the reply is `no_conn`.
- Success is answered only with the table saved. A save that fails after
  the grant was added in memory is `store_failed`, as for `grant.add`: the
  grant stays in effect, and repeating the request saves it. An existing
  grant, on either direction, is answered only after a save that failed
  earlier (of any grant) succeeds; until then the reply is `store_failed`.

After Allow the new direction uses the existing connection on minor 3. A
computer that was granted access and has no route of its own to dial reads
"available when the other computer connects". If the computer that granted
access has a relay, the granted one gets its manifest and its relay keys on
the existing connection (wire.md 9.5), and can call it through that relay
once its owner allows the relay's destination.

## 8. Access level: the grant's role

`spec/wire.md` §7 already defines the role: 1 to 32 bytes of `[a-z0-9-]`,
given meaning by the app. The engine keeps two meanings of `owner`: the
`mousse-grants` stream and signed removals.

### 8.1 Choosing the role

- `invite.create {role?}`: the role fixed in the invitation, with or
  without `way`, checked the same way on both paths. Absent: `owner`, as
  today.
- `approval.answer {request, yes, role?}`: for an in-person approval, the
  role of the grant. Absent: the invitation's role. A role with `yes:
  false` is `bad_request`. The role is checked before the pending request
  is consumed. It is passed with the winning approval and never written
  into the invitation, so one waiting joiner's answer cannot reach another.
- `grant.add {identity, name, receipt?, role?}` → adds `role` to the
  reply. Absent: `owner` for a new grant. An existing grant is returned
  with its own role, unchanged.
- "Send link" keeps the role fixed in the invitation.
- `enrolled` adds `role`. `grants.list` adds `revision`.

**Spec.** `spec/wire.md` §10.4 and §10.8 change in words only: an
in-person approval may select the role, defaulting to the invitation's.
`PAIRED` already carries the role. The role is in no ticket, MAC,
transcript or confirmation, so no vector changes; one vector is added with
different invitation and approved roles, and both implementations replay
it. A `PAIRED` sent again for a receipt carries the grant's current role.

### 8.2 Changing the role: `grant.set_role`

`grant.set_role {grant, expected_revision, role}` → `{grant, role,
revision, changed}`

- Each grant has a revision, 1 for a new or migrated grant, one higher
  after each edit.
- The grant id, identity, name, receipt, authorizing owner, times, caller
  key and pair secret stay. The edit is made in place, not by replacing the
  grant.
- The same role with the current revision: `changed: false`. A revision
  that is not current: `revision_conflict`.
- Event after the save: `grant.role_changed {grant, role, revision}`.
- Errors: `bad_request`, `no_grant`, `revision_conflict`, `paused`,
  `store_failed`.
- **Saving.** The check, the save and admission are serialized. A save
  whose result is unknown fails closed: the helper serves neither role for
  that grant until the stored table is read again. A narrowing is never
  reported as done while the wider role can still be served.
- **Store version.** Once a grant with a role other than `owner` is
  stored, the grants file has a version an older helper refuses to load,
  including the table kept in an enrollment journal. An older helper
  treats every grant as `owner`.

### 8.3 Cutting work under the old role

A role edit closes every path that serves the peer under that grant with
`CANCELLED`: inbound connections bound to the grant, and outbound or
renewing paths on which this computer serves the peer's streams. Streams
queued under the old revision are dropped behind a fence, not delivered.
`GRANT_REVOKED` keeps meaning that the grant is gone.

The peer's keep-connected reconnects: `cancelled` does not park it, and
its first retry is `KEEP_RETRY_FIRST_MS` away at most.

Closing connections does not stop work the app already started. The app
that asks for the edit first stops serving that grant, cancels its running
calls, subscriptions, terminals and jobs, and checks the revision again
before queued work commits.

### 8.4 Enforcing the role

- Every `stream.incoming` carries `{grant, role, revision}` of the local
  grant it is served under, on both physical directions.
- A helper hands traffic of a grant whose role is not `owner` to its app
  only when that app listed `grant-roles` in its `hello`. Otherwise those
  streams are refused.
- Standalone `mousse-helper serve` opens a terminal only for a role it
  names as allowed.
- A demotion from `owner` ends that peer's `mousse-grants` stream and
  drops what was queued for it. A signed removal from a signer without a
  live `owner` grant is refused, also when it was signed earlier.
- How the caller learns its role after an edit: the serving app says it in
  its `mousse.hello` reply. `AUTHORIZED` stays as it is. The serving side
  enforces from its own grant only.

### 8.5 As built (pull request 4)

Where pull request 4 differs from the text above, or settles what it left
open:

- **Unknown save outcome.** The grant is suspended: its connections close,
  new ones are refused, its streams are not handed to the app and its
  signer cannot remove. It is served again when a later save of the table
  succeeds, or when the helper's periodic re-read finds the stored role and
  revision equal to the ones in memory. The edit's reply is
  `store_failed`, and the helper cuts the grant's paths as for an edit.
  A further edit of a suspended grant first saves the table again and is
  refused with `store_failed` if that fails.
- **Refusals.** An edit the grant table refuses for another reason (the
  revision would overflow, the identity is denied) is `bad_request`.
- **Store version.** A table is written with version 3 when any grant's
  role is not `owner` or any grant's revision is above 1 (it was edited,
  even back to `owner`); the same holds for the table an enrollment journal
  keeps. A table of `owner` grants that were never edited stays version 2
  and an older helper still loads it; revision 1 is not written. So an
  older helper never rewrites an edited grant back to revision 1, after
  which a stale edit against an old revision could apply again.
- **Answering an edit.** The host commits the edit and closes the grant's
  connections under its lock; the app channel then cuts its own paths (see
  below). The reply is sent only once every connection closed has dropped
  what was queued on it and finished the frame it was writing (a fence,
  bounded by `close_linger`): nothing queued under the old role, a
  `mousse-grants` list included, leaves after the reply.
  `grant.role_changed` is sent at the same point.
- **Paused.** An edit is refused with `paused` while a removal that failed
  to save holds networking paused. The host sets its fence under the lock
  the signed removal saved under, so no edit commits between the failed
  save and the pause.
- **Cut paths.** A connection the edit closes reads as closing at once, and
  no stream is handed to the app on a closing connection, one the peer
  opened before the edit included. A `stream.incoming` still waiting to be
  written for a stream the edit cut is dropped with that stream's data, and
  no `stream.reset` is sent for a stream the app never heard of.
- **What a stream ends with.** A stream the peer opened lasts while its
  connection still serves the grant and the role it was let in under. The
  revision only guards edits: a ways edit raises it and ends no stream but
  those on a connection whose way it took away, and those before its reply.
  An account grant that was gone and came back under its old id (its list
  ran out, and the next one lists the phone again) does not carry on a
  stream from before. A stream this app opened lasts while its connection
  does. Once this computer closed a connection, for whatever reason, the
  app gets nothing more from any stream on it, whoever opened it: not what
  waited for the app, and not to a read that was waiting.
- **Not serving.** While an enrollment save's outcome is unknown, no grant
  reads as live, on this computer's own outbound connections too; nor does
  an expired grant, before the expiry is swept.
- **Suspended grants.** A stream under a grant whose edit waits to settle
  is reset with `CANCELLED`, not `GRANT_REVOKED`: the grant still exists.
- **Grant list.** A host opens and keeps `mousse-grants` only for a caller
  whose grant is `owner`, checked when the stream opens and again before
  each list. Signer standing is checked separately, on every removal.
- **Renewals.** A stream is checked against the grant's current role and
  revision when it is handed to the app, so a stream on a path that was
  renewing during the edit is served under the new role.
- **Standalone `serve`.** The terminal is opened for `owner` only
  (`serve.rs` `TERMINAL_ROLES`).

## 9. Relay-only completion recovery

A "Send link" join over a relay saves its completion record first and the
relay route, its approval and the sealed temporary tag afterwards. A crash
between them leaves a paired device that cannot reconnect, and with a
relay-only ticket there is no direct route to fall back on.

The fix stores the approved relay route and destination and the sealed
tag with the completion record, replays them before the pairing is
reported complete, and never brings back a tag after the caller key was
enrolled for that pairing, the peer was removed, a newer pairing stored
its own, or the tag expired. No plain tag, ticket
secret or link is written. Until it lands, a relay-only pairing has this
window, and the app says "Pairing was saved, but relay setup didn't
finish" when it knows.

As built:

- The record (`joins/<ticket hash>.done`) gets an optional `relay` field:
  the ticket's approved `relay://` hints, their destinations, and, when
  the join went through a relay, the ticket's tag sealed for this
  endpoint (the same sealing as `relay-peers.json`), with the time after
  which it is not restored and the pairing's number (below). That time is
  the earlier of `VIA_RELAY_REJOIN_SECS` after PAIRED and
  `JOIN_DONE_KEEP_SECS` after the ticket's expiry. A link join with no
  relay route approved keeps the field too, with no routes and no tag,
  only for its pairing's number. A helper from before ignores the field,
  and this one reads records without it.
- A join tries a ticket's relay routes only once the ticket's tag is
  sealed, so its way back through the relay can be stored. If sealing
  fails (the relay seed is unavailable), the relay routes are dropped and
  the join tries the rest; with nothing left it answers `store`.
- The join makes these writes under the peers lock, right after the
  host's row and approvals and before it replies; `join.status` replays
  them the same way before it answers `done`. Each write is idempotent.
  A failed write stops the replay and keeps the record: `join.status`
  answers `store_failed`, and the join answers with the reason it gives
  every failed store, `store`. A later `join.status` that can write
  answers `done`. In-person joins and "already paired" link joins still
  make their relay writes after the join, as before. A join that went
  directly keeps the approved relay route and its approval, and no tag.
- Each pairing with a host takes a number that only grows (above the
  host's last one, and no lower than the PAIRED time in seconds). It is
  kept on the host's entry in `relay-peers.json` under the peers lock, so
  it outlasts `join.ack`. Every link pairing takes one, also one with no
  relay route, and an in-person pairing takes one above the host's
  records not yet replayed, also in the same second. The tag is restored
  only from the host's newest pairing, before its time, and while the
  host has not answered `mousse-keys` for that pairing, so an older
  record, acknowledged or not, never replaces a newer pairing's tag. The
  route and its approval are restored all the same.
- The entry also keeps the pairing the stored pair secret was sent in.
  A pair secret from an earlier pairing does not keep a newer pairing's
  tag out; a secret that arrives for a pairing retires that pairing's tag
  and older ones. A secret that arrives late for an older pairing never
  replaces the one a newer pairing stored.
- Through a relay the helper dials `CALL` with its caller key first and
  falls back to `JOIN` with the tag only when the relay does not admit
  the call (it refuses it, or holds the refusal past the helper's relay
  dial limit) and the tag is newer than the stored pair secret. A crash after
  the host listed the caller key, and dropped its recovery entry, but
  before this device stored the pair secret therefore still reaches the
  host.
- A removal of the host (`peer.forget`, or `grant.remove` of its grant
  here) deletes its records under the peers lock, so nothing is restored
  after one. The link join checks the host's join generation under that
  lock before it stores anything; both removals advance it there, so a
  join that paired and finishes after a removal answers `forgotten` and
  writes nothing. It is not the generation that closes paths to a
  forgotten peer: `grant.remove` keeps the peer, so its dials, path
  renewals and relay-to-direct upgrades go on. `grant.remove` also marks
  the host's pairings so far as ended on its relay entry (at least
  number 1, so a record from before pairing numbers ends too), so a
  record whose delete failed restores no relay writes. Deletions are
  followed by a sync of the `joins` folder.
- `peer.relay.disallow` drops the approval and takes the destination out
  of that host's records under the peers lock, so no replay approves it
  again until the owner allows it.
- Known limit, older helpers: there is no guard against running a helper
  from before this change on newer state. It ignores the record's `relay`
  field, so after a downgrade an unacknowledged relay link join's row and
  approvals come back but its relay route and tag do not, and that
  pairing is not reached through the relay until it pairs again. When it
  saves `relay-peers.json` it drops the pairing numbers and ended marks;
  back on this helper, a stored tag then counts as older than a stored
  pair secret (it is not used), and a record whose delete failed before
  the downgrade can restore its relay writes.
- Known limit: a link join already past PAIRED when the owner disallows
  its relay can still approve it as it finishes; disallowing again after
  the join replies holds.
- Its check is `pairing-relay-completion.relay-completion` in
  `checks/pairing-relay-completion.toml`: the kit wants each check id to
  start with its manifest's name.

## 10. Work breakdown

| # | Pull request | Changes authorization | Depends on |
|---|---|---|---|
| 1 | Choose a way; readiness; `join.check`; protocol 1.2 (§1 to §4) | no | none |
| 2 | `join.probe` (§5) | no | 1 |
| 3 | `grant.revoke_local` (§6.1) | yes | none |
| 4 | Roles: choose, edit, enforce (§8) | yes | none |
| 5 | `grant.add_connected` (§7) | yes | 4 |
| 6 | Relay-only completion recovery (§9) | stores an admission credential | none |

1 and 2 are a complete step by themselves: a ticket discloses one way, a
link can be inspected without traffic, and its host can be checked. 3 to 5
change authorization and 6 stores an admission credential.

**Files.**

- **1** owns the invitation and candidate assembly in
  `crates/mousse-helper/src/app/pairing.rs`, new
  `app/pairing/availability.rs` and `app/pairing/check.rs`, the
  ticket-policy function in `app/paths.rs`, the interface snapshot in
  `app/changes.rs`, relay inventory and reservation in `app/relay.rs`,
  candidate enumeration in `crates/mousse-net-io/src/routes.rs`, and in
  `app/mod.rs` only the protocol constant and the `features` line after
  `proto`. New operations are dispatched through `pairing::OPS`.
- **2** owns new `app/pairing/probe.rs`, its dispatch, the two limits and
  `docs/limits.md`.
- **3** owns new `app/pairing/revoke_local.rs` and its dispatch beside
  `grant.remove`. It reuses `Removal::remove`.
- **4** owns `crates/mousse-net-core/src/grants.rs` and
  `pairing/host.rs`, `crates/mousse-net-io/src/host.rs` and `store.rs`,
  the invitation, approval, add and list handlers, new
  `app/pairing/roles.rs`, both `stream.incoming` paths, standalone
  serving, `engine/removals.rs`, `spec/wire.md`, the new vector and both
  replays.
- **5** owns new `app/pairing/connected.rs` and its dispatch beside
  `dial`.
- **6** owns completion records in `crates/mousse-helper/src/peer.rs` and
  `crates/mousse-net-io/src/store.rs`, and `app/relay.rs` and
  `app/relay_store.rs`.

**#10 (managed tunnel).** It owns `routes.managed_tunnel`, the
`managed_tunnel` listener slot, the keeper's start sequence and the wait
for the caller's `HELLO`. Pull request 1 reads tunnel candidates through
one function; #10 adds the managed slot to that function, with a test, and
lists `managed-tunnel` in `features` (§3.1).

## 11. Checks

Each check is a `mousse-check` entry in `checks/pairing-flow.toml` with a
must-fail control (`cfg!(mousse_control = "...")`, listed in the workspace
`check-cfg`). Each control fails its own assertion while the normal build
passes. `mousse-check` takes a check id's prefix as the manifest's file
stem, so the ids there are `pairing-flow.<name>`: the table's
`pairing.invite-way` is `pairing-flow.invite-way`, and so on.

`mousse-check` finds a check's file by the part of its id before the dot,
which is the file's `phase`. The role checks are therefore in
`checks/pairing-roles.toml` as `pairing-roles.grant-roles` and
`pairing-roles.grant-connected`, with the controls listed below.

| Check | Control | The bug it plants |
|---|---|---|
| | `selector-adds-address` | a `route` outside the inventory is put in the ticket |
| | `relay-reservation-overbooks` | a new invitation takes a slot in use |
| | `invite-all-ways` | a selected ticket carries another way's hint |
| `pairing.join-check` | `check-dials-destination` | inspection makes network traffic |
| | `check-auto-approves-public` | a public hint is reported `automatic` |
| `pairing-flow.confirmed-link` | `confirmed-link-any-id` | a link confirmed with another device's id pairs |
| | `link-accepts-kind1` (existing) | a pasted in-person ticket is taken as scanned |
| `pairing.join-probe` | `probe-accepts-outer-tls` | success without the inner identity |
| | `probe-sends-join-proof` | the probe advances the invitation |
| | `probe-dials-unapproved` | an unapproved destination is dialled |
| | `probe-opens-relay-circuit` | a relay hint is probed |
| | `probe-restarts-deadline` | each candidate gets a new deadline |
| | `probe-cancel-keeps-slot` | a cancelled probe keeps its slot |
| `pairing.revoke-local` | `local-revoke-forgets-peer` | the outbound peer goes with the grant |
| | `local-revoke-keeps-inbound-access` | the grant survives |
| | `no-revoke-journal` (existing) | the removal is not journaled |
| `pairing.grant-roles` | `approval-uses-invitation-role` | the chosen role is ignored |
| | `role-edit-ignores-revision` | a stale edit is applied |
| | `role-edit-keeps-reverse-path` | a path under the old role stays open |
| | `restricted-grant-served-to-legacy-app` | an app without `grant-roles` gets the traffic |
| | `restricted-grant-opens-standalone-terminal` | `serve` ignores the role |
| | `demoted-owner-keeps-grants` | any granted caller gets `mousse-grants` |
| | `demoted-signer-removes` | a demoted signer still removes |
| | `restricted-store-readable-by-old-helper` | the store version is not raised |
| | `role-edit-unfenced` | queued data leaves after the reply |
| | `role-edit-while-paused` | an edit commits while paused |
| | `role-edit-keeps-queued-announcement` | a waiting `stream.incoming` is written |
| | `role-edit-delivers-on-closing-path` | a call on a cut path is delivered |
| | `grant-served-while-not-serving` | a grant is served unsaved or expired |
| | `suspended-reads-as-revoked` | a suspended grant's streams read revoked |
| | `answer-role-sticks-to-invitation` | a failed answer's role is kept |
| | `way-invite-drops-role` | a chosen way drops the role |
| `pairing.grant-connected` | `grant-from-stale-connection` | a closing connection's identity is granted |
| | `connected-grant-upgrades-existing` | an existing grant is widened |
| | `connected-grant-trusts-request-identity` | the identity is read from the request |
| | `live-permit-ignored` | a close does not wait for the commit |
| | `connected-grant-while-paused` | the host commits while paused |
| | `connected-grant-answers-unsaved` | an existing grant is answered unsaved |
| `pairing.relay-completion` | `completion-omits-relay-admission` | the crash window stays |
| | `completion-replays-retired-tag` | a retired tag comes back |
| | `completion-stores-clear-tag` | the tag is stored unsealed |
| | `relay-replay-after-forget` | a replay restores a removed peer |

## 12. Acceptance for pull requests 1 and 2

Run with two real helpers that have their own identities and profiles.

**Choosing a way and inspecting a link**

- A ticket made with `way: "lan"` decodes to private `tcp` literals only.
  `tailnet`, `public`, `tunnel` and `relay` each carry only their own
  hints. An exact `route` yields that one hint, byte for byte.
- With enough earlier candidates to fill a ticket, a later ready way still
  appears when selected. Every ticket holds at most `MAX_ROUTES` hints.
  With no selector the ticket has the 1.1 routes in the 1.1 order.
- A way that is off, has no interface, is not bound, is not configured or
  waits for a restart reports that reason, and a healthy way stays
  selectable. An invalid or unavailable selection leaves no invitation,
  code or relay allow-set entry. Two requests for the last relay slot
  cannot both succeed.
- `join.check` on a ticket mixing private, tailnet, public, `wss`, relay,
  `mdns:`, reserved, unknown, malformed and forbidden hints keeps their
  order and gives the exact approval destination for each. During it there
  is no DNS request, browse, connection, relay contact or store change.
  The `join` that follows dials only the automatic and approved hints.
- A pasted in-person ticket, this computer's own ticket, a damaged ticket
  and an expired one fail before any traffic. An unknown field on
  `join.check` or on a selected `invite.create` is `bad_request`; a
  1.1-shaped `invite.create` with an extra field behaves as before.

**Reachability**

- B probes A's LAN ticket and gets `reachable: true` with the route and
  the time. A shows no approval, enrollment or new code, and its pre-auth
  count returns to where it was. B's peers, approvals, completion and
  attempt records are unchanged. The join that follows accepts the code
  first shown, with every attempt left.
- A ticket naming A but pointing at another helper does not report
  `reachable: true`, also when a tunnel's outer TLS succeeds.
- A tailnet, public or tunnel hint causes no lookup and no connection
  until its exact destination is in `approved`. Nothing passed to the
  probe appears in `approvals.list` afterwards.
- A relay-only ticket answers `reachable: null, reason: "relay_unprobed"`
  and the relay sees no join from the probe. The join that follows uses
  the relay.
- With stalled candidates and `MOUSSE_NET_JOIN_PROBE_MS=500` the request
  ends after one deadline. Two probes run at once by default; a third, or
  a second for the same ticket, is `busy`. An override cannot raise either
  limit.
- A cancelled probe ends once with `cancelled`, its slot is free at once,
  and a second cancel reports `cancelled: false`. The same holds on pause
  and when the channel closes.
