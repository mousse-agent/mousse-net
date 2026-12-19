# Relay front (Cloudflare Worker)

A WebSocket front for a Mousse relay (`spec/relay.md` 16). Clients that
cannot reach the relay's TCP port well dial
`wss://<worker host>/<FRONT_PATH>` instead. The Worker pipes the bytes to
the relay's TCP port with `connect()`. The relay's own TLS, pinned to its
id, runs inside, so the Worker sees only ciphertext.

- Set `RELAY_HOST`, `RELAY_PORT` and `FRONT_PATH` in `wrangler.toml`, then
  `npm ci && npx wrangler deploy`.
- List the front as another endpoint of the same relay, for example
  `wss://mousse-relay-front.<account>.workers.dev/relay`. Clients try a
  relay's endpoints in order and keep the first that works.
- The relay sees every fronted connection from Cloudflare's addresses, so
  its per-IP limits count the front's traffic together.
- Test: `npm test` (byte pipe and refusals in local workerd); with
  `MOUSSE_RELAY_BIN=<path to mousse-relay>` it also runs a real relay's TLS
  handshake through the front.
