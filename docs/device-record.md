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

## Ending a pairing

Ending a pairing on one side ends it on both. `peer.unpair`,
`plus.device.remove`, and a grant removed or run out with nothing else
pairing the two, all take the device off here first, in one write, and
then tell it.

**The rule: everything that ends or marks a link names that link.** An
identity is not a link: the same device can be unlinked and linked again
before a late message, a finished save or an object from before is looked at.
So each of them carries the pairing (`peer_gen` and the grant), the Mousse
ID membership (its endpoint id), or both, and changes nothing once the link
it names is not the one there is. That is checked under the same lock as the
change.

What crosses the wire names the pairing in a way both sides know: by the
invitations the two paired with. The record keeps the last eight in
`pairings`, also after the pairing ended. A pairing over SSH has the `receipt`
the app gives both sides, in `grant.add` on one and `peer.add` on the other. An
app that adds over SSH to a pairing that stands makes no new one: its receipt
is said along with the names (`receipts`), and no side looks for it, because
the other one may not have it. A word that names nothing says nothing of which
pairing it is: then only the time counts, and it is the pairing there was when
the connection came up.

- **What is kept.** The record is a tombstone with `ended`: when, the name,
  and the routes and grant that telling the device takes. It is not listed
  as a device. `peers.list` names it in `ended` until the device knows.
- **Telling.** This computer calls the device over the routes it had and
  says so on a `mousse-ended` stream ([`spec/wire.md`](../spec/wire.md)
  §9.5), at once, then after `END_RETRY_FIRST_MS`, growing to
  `END_RETRY_MAX_MS`, also after a restart. A device it cannot call hears
  it when it calls: it is refused with `NOT_PAIRED`. Its key stays listed
  at this computer's relays for that, in the room the devices with access
  leave.
- **Taken off the Mousse ID** (`plus.device.remove`). The same holds for a
  computer the account linked, paired as well or not: `ended` then has the
  `membership` that ended, and the stream names it. No refusal says that, so
  such a computer is called back when it calls. Once Mousse's servers
  confirmed the removal they tell it, and unless a pairing ended too it
  counts as told.
- **Hearing.** The device drops its own half and says `peer.ended {by:
  "device"}`. The word ends the pairing that was there when the connection
  came up or the call began, and no later one. It also lists the invitations
  of the pairings that ended. A device whose newest one is not among them
  paired again since: it keeps the pairing, and answers that it knows.
- **Added again meanwhile.** An app adds over SSH in two steps, and the second
  computer lets the first in (`grant.add`) before that one has it back
  (`peer.add`). If the first ended the pairing and could not say so yet, that
  word would end the new one. So a word that does not name the new receipt is
  put off (`RESET INTERNAL_ERROR`, it is said again later) until the device
  uses a connection for anything else, or for two minutes.
- **Both ended it.** An end that meets an end settles both, whatever else
  links the two: the one that calls is refused with `NOT_PAIRED`, so both know,
  and nothing is told again. A call that is cut off with `GRANT_REVOKED`
  before the answer is made once more at once. If the device is still to hear that it was taken off the Mousse ID,
  the pairing counts as told (`pairing_told`) and the rest waits for the
  device or the servers.
- **Let in again.** A grant counts from the moment it is made, not from its
  first stream or from when the record follows it. From then on nothing old is
  said to the device, whether or not it was told before, and `ended` goes
  once the record has the grant. Removing a device ends a grant that is not
  committed yet as well.
- **Over SSH.** The setup of an `ssh` route (its config and pin) stays while
  an `ended` that is still to be told may take that route, also when the app
  sent `ssh.forget`, which only takes the route off the devices. Its file says
  `leaving` meanwhile. It is deleted once no device has the route and no end
  needs it: the device was told, was refused as not paired, or paired again.
- **What a device is told when it calls.** Only one whose pairing ended
  here hears `NOT_PAIRED`, or `SIGNED_OUT` when the Mousse ID linked the two
  and this computer signed out. One never known here hears `NOT_AUTHORIZED`,
  and so does a blocked one, except while this computer still has the end of
  its pairing to tell: it may have ended the pairing too, and neither side
  would ever hear of the other's end. A device called back in, or one this
  computer is
  pairing with at the moment, hears neither. The record keeps this in
  `pairing_over` and `account_over`, two flags next to its floors, for as
  long as the record is there; a new pairing clears them.
- **One direction off is not an end.** While either side still pairs the
  two, the refusal is `NOT_AUTHORIZED` and both keep the other half.
- A device refused with `NOT_PAIRED` is taken as told of the end that the
  refusal was about, and of no later one. It is not called any more. The
  tombstone keeps `ended` for a day, for a device that stopped before it
  wrote that down and calls again.

**Nothing old blocks pairing.** A pairing finishes a removal that stopped
part way, calls off the telling, and replaces what is left of the last one.
An invitation the owner makes after a block pairs the device and lifts the
block; one made before it does not. The same holds on the device that joins:
a join its owner starts after blocking the host lifts that block. What an app
adds to pair back
(`peer.add` without `ssh`) is part of the pairing it answers: arriving after
the block, it is refused as `blocked`. While this computer pairs with a
device nothing else of it calls the device: a dial under way ends, and the
next one waits for the pairing. A device that hears of an end while its
owner is asked about the new pairing keeps the new one open.

## Ways

The ways are `lan`, `tailnet`, `public`, `quic`, `tunnel`, `ssh` and
`relay`. A device has one list, and it holds for both directions: what it
may come in on and what this computer may dial. A way that is off carries
no connection with that device, whichever side starts it. There is no
state for a way that is off in one direction only.

- A new device starts with every way, whichever way it was paired over and
  whether it was paired by hand or came with the account. So turning
  Tailscale on later is enough to use it. The way an invitation was made
  for decides only which routes its ticket names.
- Only the owner takes a way away (`peer.set_ways`). Signing in or out and
  a grant made again leave the list as it is. A new pairing by invitation,
  link or SSH starts from every way again.
- What this computer listens on stays the outer limit.
- Turning a way off is one step. The list is written first, so no dial that
  starts then takes the way. A dial under way ends without opening, and the
  open connections of that way close, whoever opened them, before the
  answer. The routes of the way stay in the record, unused, so turning it
  on again is enough.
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
  and one can be removed like any other.
- **Generations.** `peer_gen` counts pairings, `route_gen` route changes
  and `policy_gen` changes of the ways. A change that was decided against
  older numbers is `stale_route`, and a dial or a try that started before a
  change never publishes a connection the change forbids. Repeating an
  `op_id` answers the first outcome.
- **Removing** moves live traffic off the route. An address the device has
  can always be removed. Up to 128 removed ones are remembered per device,
  and after that removing one it never had is `too_many_removed`.
- **Said by the device.** Paired computers tell each other the addresses
  they have (Tailscale, public, tunnel). `peer.routes.device` takes the
  whole set: a new address is added with the source `device`, one the
  device no longer names goes, and an address that came with the ticket is
  the device's once it names it. What the owner typed stays, and what the
  owner removed stays removed. An address the owner adds again is the
  owner's. A live connection on an address that went is not cut.

## Finding a device on the LAN

A computer looks for the devices it dials on the LAN with mDNS, also when
its own LAN route is off: looking does not depend on being reachable. With
the route off it neither listens there nor advertises. Nothing is looked
for without a device to dial, and a helper started on loopback never looks.

## When a device can't be reached

`dial`, `dial.failed` and `dial_state` say `why` (a code) and `reason` (a
sentence). `routes_tried` names the routes that failed. Each route keeps
its own `last_error {code, reason, at}`, also after a restart.

- **`no_routes`**: there was nothing to try. `missing` lists what would
  help: `lan_off`, `no_manifest` (it named no relay), `slot_not_found` (no
  entry in the directory), `plus_unreachable` (the directory did not
  answer).
- **`pin_mismatch`**: another device answers at a route. That route is not
  dialled again, also after a restart, until the owner asks, the route is
  edited or the network changes. The other routes are tried as before. With
  nothing else to try the device is `parked`. It clears when the device
  proves its key there, or pairs again. A time-out never clears or hides it.
- **`not_authorized`, `grant_revoked`**: the device refuses this computer.
  It is `parked` and says so, with `since`, until the device takes this
  computer again or the two pair again. A call from the device does not
  clear it. A refusal that arrives after the two paired again is dropped,
  and the dial starts over.
- **`route_not_allowed`**: the other side has this way off. The route is
  tried again when the device calls in or names its relays anew, when the
  owner asks, and every `ROUTE_RECHECK_MS` while the device is connected
  another way.
- **An SSH host key** that is unknown or changed parks the device.
  `ssh.trust` frees every device that waits for that server.

## What is in use

`active` in `peers.list` has `out`, the connection this computer's calls go
over, and `in`, the newest one the device opened. Each is `{conn, way,
address, ms, relay_kind?}`; `address` is null where this computer doesn't
know it. `out` also has `selected` (the app chose it) and `reversed` (the
device opened it).

`peer.active.select` says which connection the app uses. For a new path
announced with `path.reopen` this completes the move: the old path closes
with `PATH_REPLACED`. For any other live connection it is noted and nothing
closes. Selecting the same one again changes nothing.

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

Unknown fields are `bad_request`. The app-channel protocol is 1.4.

| Operation | Answer |
|---|---|
| `peers.list {}` | `{peers, ended: [{identity, name, at}]}` |
| `peer.add {identity, name, role?, routes?, offered?, ssh?, receipt?}` | `{already, ms?}`; `receipt` is the one `grant.add` got on the other computer (16 bytes in hex); `blocked` without `ssh` for a device that is blocked, until the two pair again |
| `peer.route.add {identity, target, op_id, peer_gen, route_gen, allow_offline?}` | `{destination, way, ms, already, peer_gen, route_gen, policy_gen}` |
| `peer.route.remove {identity, destination}` | `{removed}` |
| `peer.route.use_offered {identity, destination}` | as `peer.route.add` |
| `peer.route.choose {identity, destination}` | `{preferred, conn?, route?, ms?}`; `"lan"` or null as destination |
| `path.try {identity, destination}` | `{destination, route, ms}`; stores nothing |
| `peer.set_ways {identity, ways, policy_gen?}` | `{ways, policy_gen, changed}` |
| `peer.active.select {identity, conn}` | `{active}`; `no_conn`, `not_renewed`, `route_not_allowed` |
| `peer.routes.refresh {identity, asked?}` | `{routes}`: those being measured. Without `asked`, at most once per `ROUTE_REFRESH_GAP_MS` |
| `peer.unpair {identity, block?}` | `{unpaired, state}`; `state` is `done` once the device knows, or `waiting` when that takes longer than `END_REPLY_WAIT_MS` |
| `plus.device.remove {identity}` | `{removed, state, device, account?}`; the device goes whatever links it, off the Mousse ID too. `device` and `account` are `done` or `waiting` (`device` is `done` once it knows, or once Mousse's servers will tell it), and `state` is `done` when both are. No Mousse ID is needed. `own_device` for this computer |
| `peer.routes.device {identity, routes}` | `{changed, route_gen}`; `tcp` and `wss` only, at most 32 |
| `peer.forget {identity}` | `{forgotten}`; what lets the device in stays |
| `peer.replace {old, new}` | `{replaced}`; `new` is the same computer with new keys |

`peer.routes.changed {identity}` says to read the device again: a route, the
ways, the SSH route, `dial_state`, `last_error`, a round trip or `active`
changed. `peer.ended {identity, name, by, why?}` says that a pairing ended on
both sides: `by` is `here` once the device this computer ended it with knows,
and `device` when the device ended it. Then `why` is `not_paired` (removed
there) or `signed_out` (that computer left the Mousse ID, too). The entry is
gone by then. A `dial` that finds it out fails with the same `why`, and there
is no `dial.failed` for it.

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
| Telling the device, and hearing it | `end-told`, `end-heard` |
| Taking a device off the Mousse ID | `device-taken-off` |
| Addresses the device named | `device-routes-saved` |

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
| `timeout-hides-mismatch` | A time-out hides that another device answers at a route. |
| `mismatch-redialled` | A route where another device answered is dialled again and again. |
| `inbound-clears-refusal` | A device that refuses this computer looks fine once it calls in. |
| `late-refusal-sticks` | A refusal of the pairing before counts against the new one. |
| `browse-needs-lan-on` | A computer with its own LAN route off does not look for the others there. |
| `ways-leave-dials` | A call under way opens after its way was turned off. |
| `end-not-told` | A removed device is told only that it is not let in, and keeps its side. |
| `end-not-heard` | A device told that the pairing ended keeps its side. |
| `end-not-kept` | What is still to be told is forgotten. |
| `one-way-off-ends-link` | A direction turned off reads as the end of the pairing. |
| `late-end-sticks` | A late word about an earlier pairing ends the new one. |
| `end-names-no-pairing` | A word about an ended pairing ends whatever pairs the two when it is read, a newer pairing too. |
| `old-end-told-to-new-pairing` | A device that was let in again is told of the end of the pairing before, until the records follow the grant. |
| `provisional-outlives-removal` | A device removed right after it was let in stays let in. |
| `ended-ssh-dropped` | The setup of an SSH route goes with the device, before the device could be told over it. |
| `ended-caller-unlisted` | A removed device away from home never hears of it: the relay no longer lets it through. |
| `old-block-refuses-pairing` | A block from before the invitation refuses the device it is for. |
| `old-block-outlives-pairing` | A block from before stays after the device paired again. |
| `late-add-lifts-block` | A pairing back from before a block lifts it. |
| `any-invitation-lifts-block` | An open invitation from before a block lets the blocked device in. |
| `late-removal-takes-new-grant` | A removal that finishes late takes the new pairing along. |
| `dials-over-pairing` | A call to the device takes the place of the pairing under way. |
| `end-closes-pairing` | A device that hears of the end while the two pair again closes the new pairing with the old one. |
| `removed-not-kept` | Nothing is kept to say that a pairing ended, so a removed device only hears that it may not come in. |
| `blocked-reads-removed` | A device that is only blocked is told that it was removed. |
| `crossed-ends-wait` | A blocked device whose pairing ended hears only that it may not come in, so two ends that cross are never settled. |
| `cut-off-end-not-asked` | A call that the other side's own removal cut off waits for the next try. |
| `half-told-waits` | A device that was refused as not paired, and that the servers took off the Mousse ID, is still to be told (check `account.ended`). |
| `receipt-counts-as-pairing` | The receipt of an add to a standing pairing names a new pairing, so the end of it is not heard. |
| `nameless-end-ignored` | A word that names no pairing reads as one about an older pairing. |
| `end-beats-add-under-way` | A word about the last pairing ends the one being added over SSH at that moment. |
| `unknown-reads-removed` | A device never known here is told that it was removed. |
| `removed-reads-signed-out` | On a computer with no Mousse ID, a removal reads as a sign-out. |
| `removed-despite-grant` | A device is told that it was removed while it has a grant the records do not name yet. |
| `unheard-refusal-counts` | A refusal that never reached the device counts as told. |
| `crossing-close-counts` | A refusal counts as told when the device closed for its own reason without reading it. |
| `removed-while-paused` | A paused computer tells devices that they were removed. |
| `removed-while-pairing` | A device that calls while the two pair again is told that it was removed. |
| `device-route-stays` | An address the device no longer names stays. |
| `device-undoes-removal` | An address the owner removed comes back because the device names it. |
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
| `relays-share-a-reason` | Every relay that failed is shown with the same reason (check `pairing-relay-completion.relay-completion`). |
| `identity-any-case` | An identity in another spelling reads as a second device. |
| `tombstones-unlimited` | Addresses a device never had are remembered as removed without a limit. |
