# Phase 4 live tests: the Plus testkit API (`/internal/test/*`)

The Phase 4 tests (`checks/phase4.toml`) drive Plus through two test
stand-ins:

- `crates/mousse-helper/tests/common/plus_standin.rs` (`PlusStandIn`): the
  endpoint side (link, tokens, fleet, admission, leases, directory, inbox);
- `crates/mousse-relay-plus/tests/support/test_issuer_standin.rs`
  (`TestIssuerStandIn`): the relay side (boot records, reports, issuer).

By default each stand-in is an in-memory mock on loopback. When
`MOUSSE_NET_TEST_PLUS_URL` is set, both instead drive a real `plus-server`
built with its `testkit` feature, through the endpoints below, and the same
tests run against it (`checks/phase4-live.toml`).

## Never in production

The `/internal/test/*` routes and the namespace listeners exist **only** in a
`plus-server` built with the `testkit` cargo feature. A build without it has
none of this code; a request to `/internal/test/*` there is a plain 404. A
`testkit` build must refuse to start unless it is explicitly configured as a
test server (no production database, no real accounts, no real payment
provider), and must never be deployed. Treat any `testkit` build reachable
from outside the test machine as a security incident.

## Environment (test side)

| Variable | Meaning |
| --- | --- |
| `MOUSSE_NET_TEST_PLUS_URL` | The testkit **control** base URL, `https://host:port[/prefix]`, or `http://host:port[/prefix]` when no token is set. Unset: in-memory mocks. |
| `MOUSSE_NET_TEST_PLUS_TOKEN` | Optional. When set, both clients send `X-Testkit-Token` only over HTTPS verified with `MOUSSE_NET_TEST_PLUS_CA`, checking the URL's host name against the server certificate. A token with an `http://` URL, or with no CA, fails before connecting (also on loopback, where the port's owner cannot be checked). |
| `MOUSSE_NET_TEST_PLUS_CA` | Path to the one test CA certificate (DER) that signs the testkit's HTTPS certificate. Needed for any `https://` URL. Only this CA is trusted, not the system roots. Use a test-only CA made for the test machine; never a production CA or key. |
| `MOUSSE_NET_TEST_PLUS_REQUIRED` | `1`: a stand-in panics at start when `MOUSSE_NET_TEST_PLUS_URL` is unset, so a live check can never silently pass against the mocks. `checks/phase4-live.toml` sets it. |

## Namespaces and isolation (the one scheme)

Tests run in parallel, in several test binaries at once, and every test
starts its own stand-in(s). Each stand-in instance is one **namespace**:

1. At start the stand-in draws 16 random bytes; their lowercase hex (32
   characters) is its namespace id.
2. It calls `POST /internal/test/reset` with `X-Test-Namespace: <id>`. The
   server creates the namespace (or, if it exists, drops all of its state),
   with the defaults below, and **opens a dedicated listener for it**: a new
   loopback port serving the full public Plus API (`/v1/*`: endpoint and
   relay routes) for this namespace only. The answer's `url` is that
   listener's origin, `http://127.0.0.1:<port>`.
3. The stand-in's `url()` returns that `url`. The helper (as
   `MOUSSE_NET_PLUS_URL` / the Plus origin) and the relay (as
   `MOUSSE_NET_RELAY_PLUS_URL`) talk to it like any Plus origin.
4. Every later `/internal/test/*` call carries the same `X-Test-Namespace`
   and acts only on that namespace's state.
5. `POST /internal/test/stop` closes the listener (new connections are
   refused, as when the mock stops) and drops the namespace.

Why a listener per namespace and not one shared origin: the helper accepts
only an origin for Plus (`https://host[:port]`, or `http://` on loopback in
debug builds; no path, see `check_plus_url`), so `/ns/<id>` path prefixes
cannot work; and many hooks are not tied to any identity the server could
key on (`fail_next("/v1/link/start")`, plan state, balances, the fleet list,
per-path request counts, link codes before any endpoint exists). Keying by
the origin's port gives every test its own Plus, exactly like the in-memory
mock, with no change to the helper or the relay. Token audiences and the
link `verify_url` are derived from the namespace `url`, as the mock derives
them from its own origin.

Consequences:

- The server must run on the test machine (the namespace listeners bind
  `127.0.0.1`), because debug helpers speak plain HTTP only to loopback.
- The control URL itself may be any plain-HTTP URL the tests can reach.
- `PlusStandIn` and `TestIssuerStandIn` in one test (the hosted fleet in
  `crates/mousse-helper/tests/common/hosted.rs`) are **two** namespaces;
  the test already wires them together explicitly (`register_boot`, pinned
  issuer key, finals bridged with `finalize_lease`).
- `TestIssuerStandIn::start(seed)`: the seed is ignored in live mode; each
  namespace gets a fresh issuer key (returned by `reset`).
- A namespace's state lives until `stop` (a stand-in drop calls it). The
  server may also expire namespaces idle for more than one hour.

### Defaults after `reset`

Endpoint side (same as the mock's `State::new`): plan `1` (active); bulk and
interactive balance `1073741824` (2^30) bytes each, nothing reserved;
block bytes `8388608`; admission token lifetime `3600` s; link poll
interval `50` ms; tag quota `8`; inbox quota `64`; fetch page `32`; slot
quota `64`; `fetch_repeats` off; empty fleet; no links, endpoints, handles,
boots, leases, slots, inboxes; no pending failures; all counters zero.

Relay side: Plus clock offset `0`; no faults (`fail_next 0`, not down, no
delay, good boot answers); empty fleet (no relay report keys); no stored
boots, generations, report parts or finals.

The issuer key is fresh per namespace and is the key that signs this
namespace's admission tokens and lease blocks.

## Transport rules (all `/internal/test/*` calls)

- HTTP/1.1, one request per connection (`Connection: close`). Responses
  carry `Content-Length` or a complete chunked body including the final trailer terminator.
  The clients allow 60 seconds per call (resolve, connect, TLS handshake
  and all I/O together) and at most 32 MiB per response.
  Cleanup starts even if the reset reply is lost. A failed stop is retried
  up to three times on drop, with a 10-second deadline per attempt.
- Request headers:
  - `X-Test-Namespace: <32 lowercase hex>`: required on every call.
  - `X-Testkit-Token: <token>`: sent when `MOUSSE_NET_TEST_PLUS_TOKEN` is
    set, only over verified HTTPS (see the environment table). A server
    configured with a token answers `401` without the right one, and
    serves its control API over TLS with a certificate for the host name
    in the URL (for example `localhost`) from the test CA.
  - `Content-Type: application/json` on calls with a body. `GET` has none.
- Request and response bodies are JSON objects. Byte strings are
  **lowercase hex** strings (`hex16` = 16 bytes = 32 characters, and so on;
  the server accepts upper case too). Integers are JSON numbers (u64 unless
  noted). `null` is written where a value is absent.
- Status codes:

| Status | Body | Stand-in reaction |
| --- | --- | --- |
| `200` | the response object | success |
| `400` | `{"error": "invalid", "detail": str}` | panic with the detail |
| `401` | `{"error": "unauthorized"}` | panic (token missing or wrong) |
| `404` | any | panic `testkit endpoint missing: <path>` (server built without `testkit`, or older than this contract) |
| `409` | `{"error": "unknown_namespace"}` | panic (call before `reset`, or after `stop`) |
| `501` | `{"error": "unsupported", "detail": str}` | panic `external-plus: unsupported <path>: <detail>` (the server knowingly does not implement this hook) |
| other | any | panic with status and body |

Unknown fields in a request object are ignored. `/v1/*` behaviour on a
namespace listener is the public contract (docs/phase34-design.md Part A),
with the hooks below applied.

## Endpoints

### Lifecycle

**`POST /internal/test/reset`** (stand-in `start()`, both stand-ins)
- Request: `{}`
- Response: `{"url": "http://127.0.0.1:<port>", "issuer_public_key": hex65}`
- Creates or clears the namespace (defaults above), opens its listener if
  not open (a repeated reset keeps the same `url`).

**`POST /internal/test/stop`** (`stop()`, and on drop)
- Request: `{}`
- Response: `{}`
- Closes the namespace listener and drops its state. Idempotent: an unknown
  namespace answers `200 {}` too.

### Endpoint side (`PlusStandIn`)

**`POST /internal/test/link/approve`** → `approve(user_code)`
- Request: `{"user_code": str}` (with or without the dash)
- Response: `{"endpoint_id": hex16 | null}`
- Approves the pending, unexpired link with that code. A Plus key already
  linked gets its existing endpoint id; otherwise a new endpoint is made.
  The link then answers `approved` for 24 h. `null` when no such link.

**`POST /internal/test/link/deny`** → `deny(user_code)`
- Request: `{"user_code": str}` · Response: `{}`
- Every pending link with that code becomes denied.

**`GET /internal/test/link/pending`** → `pending_codes()`
- Response: `{"codes": [str]}`: user codes (no dash) of pending, unexpired links.

**`POST /internal/test/settings`** → `set_plan`, `set_block_bytes`,
`set_admission_secs`, `set_link_poll_ms`, `set_tag_quota`,
`set_inbox_quota`, `set_page`, `set_slot_quota`, `set_fetch_repeats`
- Request: any subset of
  `{"plan": u64, "block_bytes": u64, "admission_secs": u64,
  "link_poll_ms": u64, "tag_quota": u64, "inbox_quota": u64, "page": u64,
  "slot_quota": u64, "fetch_repeats": bool}`
- Response: `{}`
- `plan`: 0 none, 1 active, 2 past due, 3 cancelled. `block_bytes`: the
  default block size, raised to 65536 if lower. `admission_secs`: admission
  token lifetime. `link_poll_ms`: the poll interval `link/start` hands out.
  `tag_quota`: most messages waiting under one tag. `inbox_quota`: most
  messages waiting in one inbox. `page`: most messages per fetch answer.
  `slot_quota`: most directory slots per endpoint. `fetch_repeats`
  (hostile): every inbox fetch answers from the oldest message whatever
  `after` says, and acknowledgements delete nothing.

**`POST /internal/test/balance`** → `set_balance(bulk, interactive)`
- Request: `{"bulk": u64, "interactive": u64}` · Response: `{}`
- Bytes available for new blocks per class; clears reservations.

**`POST /internal/test/boots`** → `register_boot(relay_id, boot_id)`
- Request: `{"relay_id": hex32, "boot_id": hex16}` · Response: `{}`
- Plus has heard this relay boot's boot record: blocks may name it.

**`POST /internal/test/leases/finalize`** → `finalize_lease(lease_id)`
- Request: `{"lease_id": hex16}` · Response: `{}`
- Plus has finished with this lease (`done`). Unknown lease: no-op.

**`POST /internal/test/relays/finalize`** → `finalize_relay(relay_id)`
- Request: `{"relay_id": hex32}` · Response: `{}`
- Every lease on that relay is done.

**`POST /internal/test/relays`** → `set_relays(relays)` / `set_fleet(relays)`
- Request: `{"relays": [{"key": hex65, "region": str, "endpoints": [str],
  "load": u64?, "rehome": bool?}]}`
- Response: `{}`
- Replaces the fleet `GET /v1/relays` lists, in this order. `load` (0
  normal, 1 busy, 2 full) and `rehome` are the optional load hints (entry
  keys 4 and 5); absent or 0/false, the entry has keys 1 to 3 only, as an
  older Plus answers.

**`POST /internal/test/fail_next`** → `fail_next(path, code, status, retry_after)`
- Request: `{"path": str, "code": str, "status": u16, "retry_after": u64 | null}`
- Response: `{}`
- The next `/v1` request to `path` (exact, e.g. `"/v1/lease"`) is counted,
  then answered with `status` and the error body `{1: code, 2: retry_after}`
  (key 2 only when not null) plus `Retry-After` when not null, instead of
  being processed. One pending failure per path; a new one replaces it.

**`POST /internal/test/lose_next`** → `lose_next_answer(path)`
- Request: `{"path": str}` · Response: `{}`
- The next request to `path` is processed fully (state changes kept, the
  idempotent answer stored), then the connection is closed with no answer.

**`GET /internal/test/requests`** → `request_count(path)`
- Response: `{"counts": {"<path>": u64, ...}}`
- Requests received per request path since reset, failed and lost ones and
  unknown paths included. A path never seen may be absent (count 0).

**`GET /internal/test/lease_request_ids`** → `lease_request_ids()`
- Response: `{"ids": [hex16]}`
- Field 1 (request id) of every `POST /v1/lease` body that decoded, in
  arrival order, repeats included, failed ones included.

**`GET /internal/test/leases`** → `leases()`
- Response: `{"leases": [{"lease_id": hex16, "relay_id": hex32, "handle": hex32, "class": u64, "done": bool}]}`
- Every block issued, any order.

**`GET /internal/test/admitted`** → `admitted()`
- Response: `{"admitted": [{"handle": hex32, "relay_id": hex32}]}`
- Every handle given an admission token, any order.

**`POST /internal/test/inbox/messages`** → `inbox_messages(inbox_id)`
- Request: `{"inbox_id": hex32}`
- Response: `{"messages": [{"id": hex16, "tag": hex16, "envelope": hex}]}`
- Waiting messages, by sequence. Unknown inbox: empty list.

**`POST /internal/test/inbox/deposit`** → `plus_deposits(inbox_id, envelope)`,
`plus_deposits_as(inbox_id, tag, envelope)`
- Request: `{"inbox_id": hex32, "tag": hex16 | null, "envelope": hex}`
- Response: `{"message_id": hex16 | null}`
- Hostile: Plus itself inserts a message without any deposit token. `tag`
  null: the inbox's first tag, or 16 zero bytes when it has none. Takes the
  next sequence number; ignores quotas. `null` when the inbox is unknown.

**`POST /internal/test/inbox/restart_sequences`** → `restart_sequences()`
- Request: `{}` · Response: `{}`
- Hostile (a restore): in every inbox, waiting messages are renumbered from
  1 in sequence order and new ones follow.

**`POST /internal/test/slots/swap`** → `swap_slots(a, b)`
- Request: `{"a": hex32, "b": hex32}` · Response: `{}`
- Hostile: serve slot `a`'s version and ciphertext under `b` and the other
  way (owners stay). No-op unless both exist.

**`POST /internal/test/slots/overwrite`** → `overwrite_slot(slot, version, ciphertext)`
- Request: `{"slot": hex32, "version": u64, "ciphertext": hex}` · Response: `{}`
- Hostile: store any version and ciphertext, bypassing every check; a
  missing slot is created with a zero owner.

**`POST /internal/test/slots/restore_lose_write`** → `restore_lose_slot_write(slot)`
- Request: `{"slot": hex32}` · Response: `{}`
- Hostile: roll the slot back one version (its previous version and
  ciphertext). A slot at its first version disappears, not as a deletion
  (it may be created again).

**`GET /internal/test/paths_reports`** → `live_paths_reports()` (live mode only; the in-memory stand-in records no path reports)
- Response:
  ```json
  {"reports": [{
    "req_id": hex32,
    "day": "YYYYMMDD",
    "paths": [{"path_kind": str, "sessions": u64, "bytes_up": u64,
               "bytes_down": u64,
               "causes": [{"cause": str, "count": u64}],
               "connect_p50_ms": u64, "connect_p95_ms": u64}],
    "relays": [{"relay_id": hex32, "rtt_ms_median": u64, "samples": u64}],
    "received_at_ms": u64
  }]}
  ```
- Every `POST /v1/paths/report` (API minor 1.1) the namespace accepted, in
  arrival order, one per distinct request id (a repeat of a stored request
  id is not listed again). The CBOR body maps as: `1` → `req_id`, `2` →
  `day`, `3` → `paths` (`1` path_kind, `2` sessions, `3` bytes_up, `4`
  bytes_down, `5` causes (`1` cause, `2` count), `6` connect_p50_ms, `7`
  connect_p95_ms), `4` → `relays` (`1` relay_id, `2` rtt_ms_median, `3`
  samples). `received_at_ms` is Plus time at arrival.

`issuer_public_key()` needs no call: it is the `issuer_public_key` from
`reset`, cached.

### Relay side (`TestIssuerStandIn`)

**`POST /internal/test/relay/fleet`** → `add_relay(relay_id, report_key)`
- Request: `{"relay_id": hex32, "report_key": hex65}` · Response: `{}`
- Adds (or replaces) a fleet relay with its report key; its boot and report
  requests verify against it.

**`GET /internal/test/relay/time`** → `plus_now_ms()`, `plus_now()`
- Response: `{"plus_time_ms": u64}`: Plus time now (server clock plus offset), Unix ms.

**`POST /internal/test/relay/clock`** → `set_offset_ms(ms)`
- Request: `{"offset_ms": i64}` (may be negative) · Response: `{}`
- Plus's clock runs this far from the server's own: every Plus time the
  namespace hands out (`plus_time_ms` in boot and report answers,
  `relay/time`) includes it.

**`POST /internal/test/relay/faults`** → `fail_next(n)`, `set_down(down)`,
`set_delay_ms(ms)`, `set_bad_boot_answer(bad)`
- Request: any subset of
  `{"fail_next": u64, "down": bool, "delay_ms": u64, "bad_boot_answer": bool}`
- Response: `{}`
- Applies to every `/v1` request on the namespace listener. `fail_next`:
  the next n requests get `503 {1: "internal"}`. `down`: every request does,
  until set back. In both cases a `POST /v1/relay/boot` body is still
  recorded in `boot_bodies`. `delay_ms`: wait this long before each answer.
  `bad_boot_answer`: boot announcements are recorded, then answered `200`
  with a body that is not CBOR (`not cbor`).

**`POST /internal/test/relay/generation`** → `seed_generation(relay_id, generation)`
- Request: `{"relay_id": hex32, "generation": u64}` · Response: `{}`
- Pretend a boot of this relay with this generation was already announced
  under another boot id (16 × `0xee`).

**`POST /internal/test/relay/generation/clear`** → `clear_generations(relay_id)`
- Request: `{"relay_id": hex32}` · Response: `{}`
- Forget the relay's highest generation (an operator resolving a rollback).

**`GET /internal/test/relay/boot_bodies`** → `boot_bodies()`
- Response: `{"bodies": [hex]}`: every `POST /v1/relay/boot` body received,
  in order, refused and failed ones included.

**`GET /internal/test/relay/parts`** → `parts()`
- Response: `{"parts": [hex]}`: the `record` (canonical CBOR of the
  `ReportPart`, without the signature envelope) of every report part
  stored, in arrival order.

**`GET /internal/test/relay/finals`** → `final_of(lease)`
- Response: `{"finals": [{"lease_id": hex16, "to_target": u64, "to_caller": u64}]}`
- The first final counters received per lease.

**`POST /internal/test/issuer/sign`** → `token(...)`, `block(...)`
- Request: `{"record": hex}` · Response: `{"envelope": hex}`
- Signs `record` (already canonical CBOR) with the namespace's issuer key
  and returns the signed envelope `{1: record, 2: raw r‖s}` in canonical
  CBOR. The stand-in encodes the admission token or lease block itself,
  with `issuer_key_id` from the cached issuer key, so the bytes are exactly
  what the mock would sign.

`issuer_public_key()` and `keys()` use the cached `issuer_public_key` from
`reset`. `url()` is the namespace `url`.

## Unsupported and skipped

- No stand-in method is unsupported by the stand-ins themselves: every one
  maps to an endpoint above. A server that knowingly leaves a hook out
  answers it `501`, and the test that needs it panics with
  `external-plus: unsupported <path>`.
- `PlusStandIn` in-memory-only behaviour with no live equivalent: the
  `mousse_control = "no-tag-quota"` cfg (it removes the per-tag quota
  from the **mock**; it cannot change a real server). Its control is
  skipped in `checks/phase4-live.toml`.
- `checks/phase4-live.toml` keeps every client-side and relay-side
  `--cfg mousse_control` control: those break the helper or the relay, not
  Plus, so they must still make the live run fail.
- `phase4.relay-move-clock` is not mirrored (a placeholder in
  `phase4.toml`, and its tests do not use the stand-ins).

## Phase 7 on hosted relays (`checks/phase7-live.toml`)

`phase7-live.quic-session` runs direct QUIC over a hosted relay against
the same testkit, with **no new endpoint**: it uses only `reset`, `stop`,
the link, fleet, boot, lease and admission hooks above, as
`phase4-live.helper-plus` does.

- Test: `crates/mousse-helper/tests/app_quic_hosted.rs`. The host links
  to Plus (`plus.link.start`, approved through `link/approve`), registers
  on a hosted relay with an admission token and holds a block of each
  class; the caller reaches it only through that relay. Both helpers run
  with `MOUSSE_NET_QUIC=1` (one test with `0`), and one test pairs the
  caller as `member` for the owner-only rule.
- Relays: `Fleet::start_udp` (`crates/mousse-helper/tests/common/hosted.rs`)
  starts each hosted relay in the test process exactly as
  `mousse-relay --hosted --udp-port <port>` would run it (the relay
  library's `server::start` with a `HostedConfig` and a UDP port), against
  the namespace listener, behind a loopback forwarder that counts the
  bytes the relay carries (`Fleet::bytes`), so a test can show bulk left
  the relay. `Fleet::start` is unchanged.
- `MOUSSE_NET_TEST_PLUS_REQUIRED=1` works as in Phase 4: the stand-ins the
  fleet starts panic without `MOUSSE_NET_TEST_PLUS_URL`.
- On loopback the address a relay observes is `127.0.0.1`, which is never a
  global punch candidate, so the QUIC path comes from the loopback stand-in
  for the LAN (debug builds). The hosted relay carries the relayed
  session, the punch offer and answer, and gives the host's leg its
  observe token (the test asserts the token). Punching to observed
  addresses through real NATs is covered by `phase7.sim-punch` and, on
  Plus, by `plus-prober`.
- Not mirrored: `phase7.punch-core`, `phase7.sim-punch`,
  `phase7.upgrade-policy` and `phase7.quic-dead-path` start no Plus and no
  relay process. Every `phase7.quic-session` control is kept. The
  owner-only rule has no must-fail control (none exists in `phase7.toml`).
