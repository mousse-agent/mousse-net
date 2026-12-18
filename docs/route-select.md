# Route selection

One ranked list and one loop, in `mousse_net_core::route_select`. The
desktop helper (`crates/mousse-helper/src/app/select.rs`) and the phone
engine (`mousse-client` `native/mousse-phone-net/src/session.rs`) run the
same code.

## The list

| Way | Cost |
| --- | --- |
| LAN (same Wi-Fi) | 1 |
| Tailscale | 1.5 |
| Public address or port forward | 2 |
| Direct QUIC | 2 |
| Tunnel (WSS) | 2.5 |
| SSH | 2.5 |
| Relay | 3 |

A public address costs the same as direct QUIC: both cross the internet
without a middle hop. SSH costs the same as a tunnel: both carry the
session inside another protocol through a server the owner runs.

Each way also has a health: how its last try ended, whether it carries the
live path, and a backoff after failures (the keeper's waits, doubling). It
replaces every separate flap memory.

## Which ways exist

- A Plus computer (reached through the Mousse ID account) gets LAN, direct
  QUIC and its managed relay.
- Every other link (QR, tunnel, Tailscale) gets LAN.
- Anything else exists only once the person adds it. On the helper that is
  `peer.addresses.set` (an approval), `peer.relay.allow`, or `"quic"` in
  `peer.addresses.set`; on the phone, Enable on a listed route.
- `peer.route.remove` (helper) and Remove (phone) leave a tombstone: no new
  manifest, pairing, learned address, browse result or restart brings that
  route back. Setting it again is the only way back.

Direct QUIC is punched through a live relayed session, which is how both
ends learn their public addresses. An added QUIC route therefore needs a
relay route too; without one it fails with "Direct QUIC needs a relay
route to find public addresses; add a relay route too".

## The loop

- No path: dial the due ways in cost order. The host's own routes go as
  one search (cheapest class first), then the relay.
- A path up: try the cheaper ways as they come due. A path found is proven
  (its authenticated `HELLO` completed; the phone also waits out a short probation),
  then announced (`path.reopen`); the old path closes only once the app
  moved. A failed try backs that way off and never touches the live path.
- The live path dies: its way backs off and the rest are tried in cost
  order. None works: the computer shows offline and the loop tries again as
  each backoff ends.
- A network change makes every way due again.

Both ends speak the newest wire minor only (`PROTOCOL_MINOR_VERSION`); nothing older is kept.
