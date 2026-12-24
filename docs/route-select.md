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
- On the helper, a computer with an approved relay route gets direct QUIC
  too, whoever runs the relay.
- Anything else exists only once the person adds it. On the helper that is
  `peer.addresses.set` (an approval), `peer.relay.allow`, or `"quic"` in
  `peer.addresses.set`; on the phone, Enable on a listed route.
- `peer.route.remove` (helper) and Remove (phone) leave a tombstone: no new
  manifest, pairing, learned address, browse result or restart brings that
  route back. Setting it again is the only way back.

Direct QUIC is punched through a live relayed session, which is how both
ends learn their public addresses. A QUIC route added by hand therefore needs a
relay route too; without one it fails with "Direct QUIC needs a relay
route to find public addresses; add a relay route too".

## The loop

- No path: dial the due ways in cost order. The host's own routes go as
  one search (cheapest class first), then the relay. When only the LAN is
  searched and nothing has come of it after half a second, the relay is
  dialled beside it, and the first to reach the computer is used.
- A path up: try the cheaper ways as they come due. A path found is proven
  (its authenticated `HELLO` completed; the phone also waits out a short probation),
  then announced (`path.reopen`); the old path closes only once the app
  moved. A failed try backs that way off and never touches the live path.
- The live path dies: its way backs off and the rest are tried in cost
  order. After a desktop QUIC transport failure, the first recovery dial
  tries the relay ahead of direct discovery. None works: the computer
  shows offline and the loop tries again as each backoff ends.
- A network change makes every way due again.

Under Automatic, an inbound LAN, Tailscale, public TCP or direct QUIC
connection can cover the keeper's outbound calls. This requires the
desktop to confirm that its reverse app session is ready. Transport
authentication and a two-way wire session alone do not prove the peer
serves app calls back. Closing the connection or withdrawing readiness
wakes the keeper immediately. The rule also applies while a keeper dial
is in progress. Explicit route preferences and explicit helper dials
still use their usual routing.

The helper advertises the `path-callback` app-channel feature.
`path.callback {conn, ready}` returns `{ready}`. Send `ready: true` after
the reverse app session's hello succeeds on the inbound direct connection.
Send `ready: false` if that session becomes unusable while the connection
is open. The helper clears readiness automatically on `conn.down`.

Both ends speak the newest wire minor only (`PROTOCOL_MINOR_VERSION`); nothing older is kept.

## Desktop route preference

The helper advertises the `path-choice` app-channel feature. The desktop
keeps the pairing that requested activation associated with the returned
connection number.

- `path.try {identity, way, address?, destination?, activate}`. Use
  `way: "lan"` for same-network discovery or an exact approved LAN address,
  `way: "direct"` with a canonical approved address, or `way: "relay"` with
  an approved relay destination. With `activate: false`, the reply contains
  `{route, ms}`. The helper measures an authorized session on a separate
  caller and closes it after measurement. With `activate: true`, the helper
  saves the preference and the reply also contains `conn` on success.
- `path.preference {identity}` returns `{preference}`. Pass a route target
  as `preference` to set it, or pass `null` to clear it. The preference
  belongs to this profile and peer identity. It survives a helper restart
  or a failed path.
- Dial and renewal try the preferred route before falling back to the
  automatic order. While a fallback carries traffic, the helper retries
  the preferred route. A replacement becomes current when the desktop
  finishes the pairing's handoff and acknowledges `path.reopened`.

Measured RTT is informational. The automatic order uses the costs above,
including Direct QUIC when discovery through a relay is available.
