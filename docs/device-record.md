# One record per device

What this computer knows about another device is one record in
`peers.json`: how the two are linked, which ways they may use, and every
route with its state. `peers.list` shows those records and nothing else,
and each change is one durable write of one of them. The code is
`crates/mousse-net-io/src/peer_state.rs` (the file) and
`crates/mousse-helper/src/app/devices.rs` (the operations).

This replaces what the earlier designs say about `peer.addresses.set`,
`approvals.json`, `approvals.list`, `peer.relay.allow` and `disallow`,
`path.preference`, `grant.set_ways` and approving a relay.

## No half links

A device is listed only while something links it: a pairing made here, a
grant that lets it in, or the Mousse ID account. A stop, a restart or a
lost reply never leaves anything between linked and not linked:

- A grant without a record gets a record.
- A record that nothing links any more stops being a device. What is left
  holds the generation numbers and the removed routes only, and is never
  listed or dialled.
- A pairing that got its `PAIRED` is written to its completion record
  first and replayed until the device's record has it. An older pairing
  never replays over a newer one or over an unpair.
- An unpair is written into the record before anything is taken away. A
  start finishes it, and until then the device is neither listed, let in
  nor dialled. When the account links the device as well and it is not
  blocked, only the pairing goes and the device stays one all along.
- An SSH add writes the pairing and its route in one step, after the route
  answered. A stop before that leaves no device.

This runs at the start, before the app's `hello` is answered and before
anything is served or dialled, and after every change of a grant or of the
account.

**A save that fails.** The records in the file are what the list shows, and
both directions follow them, whatever the save answered:

- A save that failed before the new content was in place changed nothing.
  The request answers `store_failed`, and connections and dials under way
  go on.
- One that failed after that (making it durable failed) is in the file. The
  request answers `store_failed` as well, and what it narrows holds at
  once: the connections of both directions close and dials under way end.
- Once an unpair is written down, nothing it ends waits for a later save.
  Its connections close and its grant goes also when no more can be saved.
  It stays written down until the grant table without the grant is on disk,
  and until then every try answers `store_failed`.
- Forgetting a device counts past every pairing with it that is saved and
  not in its record yet, so finishing one after a stop brings nothing back.
  While one of those files can't be read, forgetting answers `store_failed`
  and changes nothing: it could still be read after a restart.

A stored file names its format in `version`. A later format gets a new
number and must read the earlier ones. A file with a version this build does not know
is an error and is left as it is. The one exception is `peers.json`
version 1, from before this record: it reads as empty, so devices pair once
more.

## Ways

The ways are `lan`, `tailnet`, `public`, `quic`, `tunnel`, `ssh` and
`relay`. A device has one list, and it holds for both directions: what it
may come in on and what this computer may dial. A way that is off carries
no connection with that device, whichever side starts it. There is no
state for a way that is off in one direction only.

- A device this computer only dials starts with every way.
- When a grant is added, the list becomes the grant's ways and the ways of
  the routes in use, so nothing that works stops working.
- The account adds its ways while the device is on it. Signing out takes
  back exactly the ways the account added.
- Once the owner sets the list, the account never widens it. Pairing again
  does.
- An empty list keeps the pairing. Nothing connects in either direction,
  and the dial state is `parked` with `why: "ways_off"`. Turning a way on
  goes on without a new pairing.

Each computer keeps its own list. A way that is off here is refused here
with `ROUTE_NOT_ALLOWED` ([`spec/wire.md`](../spec/wire.md) §7), so the
other computer sees which way was refused and tries its others.

## Routes

A route is `active`, `disabled`, `offered` or `removed`. A removed route
stays removed, whatever names it again (a manifest, discovery, a restart),
until the owner adds it or a new pairing goes over it. A new pairing lifts
only the route it went over.

- **Adding** tries the route first and stores it only if it answered. The
  connection the try made is kept when there was none. A failure that may
  pass can be stored with `allow_offline`.
- **Found on the local network.** The address a device was found and reached
  at stays in its routes, with `source: "found"`, so it is tried again after
  another way worked since and also when nothing on the network says where
  the device is. The last 4 that worked are kept, over a new pairing too,
  and one can be removed like any other. Looking for a device there doesn't
  depend on whether this computer lets others in over the LAN.
- **Generations.** `peer_gen` counts pairings, `route_gen` route changes
  and `policy_gen` changes of the ways. A change that was decided against
  older numbers is `stale_route`, and a dial or a try that started before a
  change never publishes a connection the change forbids. Repeating an
  `op_id` answers the first outcome.
- **Removing** moves live traffic off the route. An address the device has
  can always be removed. Up to 128 removed ones are remembered per device,
  and after that removing one it never had is `too_many_removed`.

## Relays

- A device linked by the account only uses Mousse's relays. A relay it
  names is not used or listed.
- For a device paired by hand, the relays it names are used without a
  question, for that device only, at most 8 of them. A relay is dialled
  only when no direct way answered.
- This computer registers only at its own relays.
- Taking a relay off, or the `relay` way, is durable. A new manifest does
  not turn it on.

A relay learns the IP address of a computer that dials it. Its address
must be public or tailnet, so a named relay can't point at the owner's
network.

## Operations

Unknown fields are `bad_request`. The app-channel protocol is 1.3.

| Operation | Answer |
|---|---|
| `peers.list {}` | `{peers}` |
| `peer.add {identity, name, role?, routes?, offered?, ssh?}` | `{already, ms?}` |
| `peer.route.add {identity, target, op_id, peer_gen, route_gen, allow_offline?}` | `{destination, way, ms, already, peer_gen, route_gen, policy_gen}` |
| `peer.route.remove {identity, destination}` | `{removed}` |
| `peer.route.use_offered {identity, destination}` | as `peer.route.add` |
| `peer.route.choose {identity, destination}` | `{preferred, conn?, route?, ms?}`; `"lan"` or null as destination |
| `path.try {identity, destination}` | `{destination, route, ms}`; stores nothing |
| `peer.set_ways {identity, ways, policy_gen?}` | `{ways, policy_gen, changed}` |
| `peer.unpair {identity, block?}` | `{unpaired}` |
| `peer.forget {identity}` | `{forgotten}`; what lets the device in stays |
| `peer.replace {old, new}` | `{replaced}`; `new` is the same computer with new keys |

`peer.routes.changed {identity}` says to read the device again.

`peer.replace` is for a computer that lost its keys and paired again. In
one write under the lock, the old identity gets its unpair and the new one
is checked to be linked. So the two are never both listed and never both gone.

## Crash points

`MOUSSE_HELPER_TEST_CRASH=<point>` stops a debug helper at the point. After
each, the next start is checked for a whole device or none.

| Change | Points |
|---|---|
| Pairing by link | `link-joined`, `link-paired`, `link-done-saved`, `link-row-saved`, `link-relay-routes-saved` |
| Pairing with a typed address | `direct-done-saved` |
| Pairing back | `peer-added` |
| SSH add | `ssh-probed`, `peer-added` |
| Adding or removing a route | `route-probed`, `route-added`, `route-removed` |
| Ways | `ways-saved` |
| Unpair and replace | `unpair-intended`, `unpair-fenced`, `unpair-closed`, `unpair-revoked` |
| Forget | `forget-saved`, `peer-forgotten` |

## Checks

`checks/device-record.toml`. The journeys run two real helpers, each with
its own profile and sockets, restart both part way and read what both list.

| Control | Planted bug |
|---|---|
| `older-pairing-replays` | An older pairing's completion record is applied again. |
| `half-link-stays` | A record nothing links any more stays listed. |
| `dial-ignores-ways` | A dial takes a way that is off. |
| `account-names-relays` | A device linked by the account only brings its own relays. |
| `choice-ignores-changes` | A choice of route ignores what changed while it was tried. |
| `unpair-stops-at-checkpoint` | An unpair that cannot save a checkpoint leaves the connections and the grant. |
| `failed-save-not-followed` | A change whose save failed late is listed, and what this computer opened does not follow it. |
| `forget-keeps-number` | A pairing saved before a device was forgotten brings it back after a stop. |
| `unpair-trusts-memory` | A removal counts as done while the saved grants still let the device in. |
| `found-address-forgotten` | An address found on the local network is known only until another way worked. |
| `forget-uncounted` | A number found for a forgotten device is dropped because another file could not be read. |
| `failed-save-ends-dial` | A change that was not saved ends the dial under way. |
| `queued-route-unchecked` | An address removed while it waits its turn in a round is called once more. |
| `listed-route-stays` | A relay the device offers now cannot be removed once 128 addresses were. |
| `lan-retry-unchecked` | A dial behind a silent relay goes on calling an address after its removal was saved (check `pairing-relay-completion.relay-completion`). |
| `identity-any-case` | An identity in another spelling reads as a second device. |
| `tombstones-unlimited` | Addresses a device never had are remembered as removed without a limit. |
