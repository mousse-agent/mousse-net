# Account trust: account apps reach account computers without pairing

Status: **agreed** (owner, 2026-12-14; decisions in §14), **amended**
2026-12-15: account phones need Allow on each computer (§15), and
2026-12-17: one Allow can cover chosen computers (§16). On 2026-12-19,
§17 adds automatic computer links. This design amends
`phase34-design.md` (A.1, A.2, A.3, B.12, B.16, Decision 1); the amended
text is in that doc. §4 is the wire spec Plus builds against.

Repos: **net** = mousse-net (this repo), **plus** = mousse-plus
(`plus-server/`, `plus-web/`), **desktop** = mousse, **phone** =
mousse-client (`native/mousse-phone-net`). In net, `core/`, `io/` and
`helper/` mean `crates/mousse-net-core/`, `crates/mousse-net-io/` and
`crates/mousse-helper/`. Pointers are at net `origin/main` `5b50337` and
plus `origin/main` `5235e4d`.

## 1. The rule, and what it reverses

**Owner's rule (decided, not open):** a **client app** (the phone app on
Android or iOS) signed in to a Mousse Plus account can **reach every
computer signed in to that account** with no pairing. Unlinking the app
(dashboard Devices → Unlink) or deleting the account ends that access
promptly.

**Amended 2026-12-15 (§15):** each computer **asks once** before an
account phone gets access: the phone shows on that computer's existing
device approval card, with the same access-level choice, and gets nothing
until the owner allows it there. The choice is kept on that computer, so
the phone reconnects with no prompt after that. There is no auto-allow:
every account phone needs one explicit Allow on each computer (the
automatic approval setting was removed 2026-12-18; a `grants.json` that
still has it is saved again without it at load, and a phone it had let in
waits for one Allow).

**Computers connect both ways.** Computers signed in to the same Mousse ID
can discover one another and exchange work without pairing. Each computer
enforces its own access limits and can turn automatic linking off (§17).

**What it reverses.** phase34 A.1 said Plus may never add a grant, and that
unlinking "only stops Plus services" (`phase34-design.md:62-68`, the same
words in the private plan, `mousse-plus docs/plus-plan.md:183-189`). The code
says the same (`helper/src/plus/client.rs:8-9`, `core/src/pairmail.rs:15-17`).
From this design on, **Plus is a trust anchor for exactly one thing:** the
signed account device list. The receiving computer decides access under
§§15–17. Everything else in A.1 still holds: Plus never reads
directory or mailbox contents, never names an account to a relay, never
signs a manifest or a removal, or chooses the permissions on a computer.

**Correction to the brief.** Helpers and phones pin **no** Plus key today.
Only relays pin issuer keys (`mousse-relay-plus/src/issuers.rs:1-30`,
`core/src/relay_hosted/records.rs:191-229`); the helper does not even verify
the admission token's signature (`helper/src/plus/proto.rs:282-283`). This
design therefore adds an account key that helpers and phones pin on first
use and follow through signed rotations (§4.3).

## 2. Goal as checkable predicates

- **P1** A client app linked to account A shows on every computer linked to
  A as waiting for approval within 10 s of both being online and linked
  (long-poll, §4.8), and is refused there with `AWAITING_APPROVAL` (after
  step 2's join-proof wait, so it may still pair) until
  the owner allows it. Once allowed on a computer, it connects there with the chosen
  access level and no further prompt, also after either side restarts.
- **P2** Unlinking that app, or deleting A, closes its live sessions and
  refuses new ones on every online computer within 10 s of the dashboard's
  answer; on a computer that cannot reach Plus, as soon as another computer
  of A hands it the newer list, or Plus answers it again (§5.3).
- **P3** A second computer linked to A gets no grant on the first, and the
  first never appears in its discovery.
- **P4** No validly signed list makes a computer grant anything unless that
  computer itself signed a member statement for that same account (§6).
- **P5** A list for account B, an older list, an expired list, or a list
  not signed by the pinned account key changes nothing: it lets nobody in
  and ends no access.
- **P6** Paired devices and self-hosted pairing work exactly as today,
  with or without Plus.

## 3. Roles (kinds)

Each linked endpoint declares a **kind**: `0` client app, `1` computer.

- The kind is self-declared by the device, carried in its identity-signed
  member statement (§4.1), and also sent on `link/start` so the approval
  page can say what the user is approving (§4.4). Plus refuses a statement
  whose kind differs from its link's.
- **Self-declaring is acceptable.** Anyone able to link a device to the
  account can link a phone and get client access; a computer that declared
  itself a client would gain only what any phone on the account already
  has. The builds fix the kind: `mousse-helper` always declares computer,
  `mousse-phone-net` always client. Nothing else is trusted for it.
- Computers can grant to both kinds under §§15–17. Clients discover only
  kind 1 entries. A list naming one identity key twice, or one endpoint
  twice, is invalid.
- Naming: in code this is `AccountKind::{ClientApp, Computer}`. It is not
  the grant role `client` (`core/src/grants.rs:41-45`, a restricted browser
  device). An automatic computer grant starts at `work`.

## 4. Wire spec (normative for Plus and both clients)

Everything here follows phase34 A.2 and A.12 unless it says otherwise:
canonical CBOR (wire.md §3), strict requests and open answers, the error
codes and the 16-byte `request id` rule. A **signed envelope** is `{1:
record (bytes), 2: signature (64 bytes, raw r‖s)}`, ECDSA P-256 / SHA-256
over the record bytes, deterministic (RFC 6979); a DER signature is
refused. Every record is a map whose key 1 is its domain string; a missing,
extra or out-of-range key rejects it. Times are Unix seconds (uint). A
**key id** is the first 8 bytes of SHA-256 of the SEC1 public key (as
A.12). Ids are fixed-width byte strings: account id 16, endpoint id 16,
request id 16. Keys are uncompressed SEC1 P-256 points (65 bytes) and must
be on the curve. Test vectors for every record, derivation and refusal
are in `spec/vectors/account.json` (§4.7).

### 4.1 Member statement (device → Plus → every member)

Signed by the device's **identity key**, through the typed constructor
`IdentityRecord::account_member` (the domain joins wire.md §4.1's list).
It is the device's own consent to belong to this account, and it binds the
keys peers will use.

| Key | Value |
|---|---|
| 1 | `"mousse-account-member-v1"` |
| 2 | account id (16), from `GET /v1/account` key 6 |
| 3 | endpoint id (16) |
| 4 | Plus key (65), this endpoint's |
| 5 | identity key (65); the signature verifies under it |
| 6 | agreement key (65): P-256 ECDH, §7.1 |
| 7 | kind: 0 client app, 1 computer |
| 8 | issued at |

- The **agreement key** is separate from the Plus key and the identity key
  (the identity key may live in a Secure Enclave or StrongBox that only
  signs, `rc/native/mousse-phone-net/src/identity.rs:33-39`). It is a
  software key kept with the Plus state (0600), like the Plus key.
- A device posts a statement when it links, when its agreement key
  changes, and whenever a fetched list lacks its current statement (which
  is also how it recovers after a Plus restore, §5.3).

### 4.2 Account device list (Plus → endpoints)

Signed by the account's **account signing key** (§4.3), never by a relay
issuer key.

| Key | Value |
|---|---|
| 1 | `"mousse-plus-devices-v1"` |
| 2 | signing key id (8) |
| 3 | account id (16) |
| 4 | epoch (uint ≥ 1; 0 is malformed): raised by every Plus restore |
| 5 | sequence (uint ≥ 1; 0 is malformed): per account, +1 on every member change |
| 6 | issued at |
| 7 | not after: above issued at, and at most `ACCOUNT_LIST_MAX_LIFETIME` = 86 400 s (24 h, fixed) after it. Past it the list lets nobody new in; the devices let in before stay (§5.3) |
| 8 | members: array of 0 to `ACCOUNT_MEMBERS_MAX` = 64 (fixed) maps `{1: member statement envelope (bytes), 2: platform (text, 1–64 bytes)}`, ordered by endpoint id (bytewise, ascending), no endpoint id or identity key twice |

- A member is a linked endpoint of this account that has posted a
  statement; the envelope is the stored one, byte for byte. Unlinked
  endpoints and closed accounts never appear.
- The platform is Plus's text from `link/start`, unsigned, display only.
  Labels stay in the apps.
- `(epoch, sequence)` is the list's **order**, compared lexicographically.
  Plus never signs two lists of one account with the same order and
  different key 8.
- Size: a member is about 340 bytes, so 64 fit in about 23 KB. It is an
  answer, so `REQUEST_MAX` does not apply.

### 4.3 Account key chain (trust on first use)

Plus signs lists with one online **account signing key** at a time. It is
a P-256 key separate from the relay issuer keys: its own table and its own
wrapping-key file on the Plus host (sealed as `plus-server/src/issuer.rs:283-409`
seals issuer keys). Each key is published as one **link** of a chain:

| Key | Value |
|---|---|
| 1 | `"mousse-plus-account-key-v1"` |
| 2 | signer key id (8) |
| 3 | generation (uint ≥ 1) |
| 4 | key (65) |
| 5 | issued at |
| 6 | previous until: lists signed by generation − 1's key stay valid until this time; for generation 1, equal to key 5 |

- Generation 1 is signed by its own key (key 2 is the id of key 4).
  Generation n > 1 is signed by generation n − 1's key (key 2 is that key's
  id), and `previous until ≥ issued at`.
- **First use:** a device with no pin verifies the whole chain from
  generation 1 and pins the last link: its key, generation, and the
  previous key with its `previous until`. The chain itself is trusted over
  HTTPS to the configured Plus origin, as the old backend trusted its
  server; that is the one TOFU step.
- **Later:** the device keeps the key ids of every generation it pinned.
  A chain must start with exactly those (as far as both go) and hold the
  pinned key at the pinned generation, else it is a new chain
  (`key_changed`, below), even when it is shorter; each later link must be
  signed by the one before it; the device pins the last. A genuine prefix
  that ends at or below the pin changes nothing.
- **Lists** verify under the pinned key, or under the previous key while
  `now < previous until`; grants from a list the previous key signed end at
  `previous until` at the latest.
- **On a pin advance** the helper checks its installed list again under
  the new pin: grants that no longer verify go at once and their sessions
  close.
- **Rotation** (plus-admin): make a key, sign its link with the current key,
  publish, then sign lists with it. Set `previous until` to issued at +
  the list lifetime for a planned rotation, or to issued at when the old
  key is suspected stolen. **A rotation drops every cached signed list and
  wakes every waiting `account/devices` request**, so online devices get a
  list under the new key at once (server rule).
- **A restore keeps** the chain and the keys (unlike `issuer::replace_all`).
- **Lost or broken chain (`key_changed`):** if the current key is lost or
  Plus must start a new chain, devices find their pinned key missing: they
  let nobody new in and take no list, and the devices let in before stay
  (paired devices are unaffected). **Recovery is to
  sign out of Plus and sign in again** on each device: a new link clears
  the pin, and the next fetch is a first use. The apps say "Mousse Plus
  changed its signing key; sign in again to reconnect your devices."
- Chains hold at most `ACCOUNT_KEY_CHAIN_MAX` = 32 links (fixed).

### 4.4 Routes (minor 1)

| Request | Auth | Body | Answer |
|---|---|---|---|
| `POST /v1/link/start` | none | gains `3: kind` (uint 0 or 1), only at `1.1` | unchanged |
| `GET /v1/account` | bearer | — | gains `6: account id (16)` at `1.1` |
| `POST /v1/account/member` | bearer | `{1: request id, 2: member statement envelope (bytes)}` | `{}` |
| `POST /v1/account/devices` | bearer | `{1: known epoch, 2: known sequence, 3: wait (uint s, 0–50)}`; 1 and 2 together or neither; 3 optional (0) | `{1: device list envelope (bytes)}`, `Cache-Control: no-store` |
| `GET /v1/account/keys` | none | — | `{1: [link envelope (bytes)], generation 1 first, 1–32 links}`; `issuer_not_ready` before the first key exists |

§16 adds `account/approval`, `account/approvals` and `account/label`, also at
`1.1`.

### 4.5 Server rules

- **`account/member`**, in one transaction:
  1. Envelope and record parse (`invalid`); the signature verifies under
     key 5 (`invalid`).
  2. Keys 2, 3 and 4 are the bearer's account, endpoint and Plus key
     (`forbidden`).
  3. Key 7 equals the link's kind; a link made at `1.0` (no kind) may post
     only kind 1, so no phone gets access without the approval page having
     said so (`forbidden`).
  4. `issued at` within the clock skew (600 s) of Plus's clock
     (`invalid`).
  5. If the endpoint already holds a statement: the same bytes answer `{}`
     and change nothing; otherwise key 8 must be later (`conflict`).
  6. Key 5 is not the identity key of another linked endpoint, in any
     account (`conflict`).
  7. Store the envelope, identity key, agreement key and kind on the
     endpoint; raise the account's sequence; wake its waiting requests
     after commit.
  The request id rule (A.2) applies.
- **The sequence** also rises, in the same transaction, when a member is
  unlinked by any path and when the account closes (`unlink_in`,
  `close_account_in`, `plus-server/src/unlink.rs:98-158, 404-485`).
- **The epoch** is a singleton (`plus.account_epoch`) set at migration to
  the time in µs and raised by `restore --offline` to `greatest(previous +
  1, now µs)`, like `issuer_pin_generation` (`migrations/0014`).
- **`account/devices`** answers at once when no order is sent, the current
  order differs from the known one, or the account's newest signed list is
  past half its lifetime; otherwise it waits up to `wait` seconds for the
  order to change and then answers the current list. Plus signs a list
  only on an order change, at half-life, or after a key rotation (which
  also wakes every waiting request). Its lifetime is
  `MOUSSE_PLUS_ACCOUNT_LIST_SECS`, default 86 400, allowed 3 600–86 400:
  never more than 24 h. A closed account
  or unlinked endpoint answers `unauthorized`, since its tokens are gone
  (`plus-server/src/tokens.rs:300-325`).
- **Link approval** keeps the old dashboard's pre-filled code (the apps
  already put the code in the verify URL's fragment,
  `rc/src/plus/plusLink.ts:49-58`). For kind 0 the page warns: "Approve only
  if you just started this sign-in on your phone. This phone will get full
  access to every computer on your Mousse Plus account."

### 4.6 Versioning

- Today the server accepts **exactly** `1.0` on helper routes
  (`plus-server/src/wire.rs:26-28`, `api.rs:568-571`), contrary to phase34
  A.2. Node routes use exactly `1.1` (`node_wire.rs:28`).
- **Server:** every helper route accepts `1.0` and `1.1`; the new routes,
  `link/start` key 3 and `account` key 6 need `1.1`.
- **Helper and phone:** keep `1.0` on today's routes; send `1.1` on the new
  routes and on `GET /v1/account` and `link/start` when account access is
  on. If a `1.1` call gets `version` or `not_found` (unknown routes fall to
  `not_found`, `api.rs:456-457`), account access is `unsupported`: every
  other Plus service carries on, and it is tried again every 6 h and on
  `plus.refresh`.
- **Old helpers** never post a statement and are in no list: phones do not
  see them, and the dashboard marks them "Update Mousse on this computer to
  use it from your phone". **Old phones** get no account access and keep
  pairing.

### 4.7 Vectors

`spec/vectors/account.json`, written by the core generator from fixed keys
and times (`MOUSSE_NET_WRITE_VECTORS=1`), holds: member statements
(record and envelope bytes), a device list and its envelope, a two-link key
chain and the `account/keys` answer, the raw pair secret, slot id, slot
key and caller key for one pair, request bodies, list refusals (zero
epoch, zero sequence, same order with an earlier `not after`, an unsigned
member, and more) and chain refusals (a forged rotation, a new shorter
root), each with the error it must give. Plus's contract tests
must produce the same bytes for the same inputs.

### 4.8 How endpoints use the routes

- **Computer (helper):** long-poll `account/devices` with its known order
  while a list the host actually installed is under half its lifetime on
  the monotonic clock (counted from the sample taken when it was checked),
  with a wait of at most 50 s and never past that half-life; that request's time limit is
  the usual one plus the wait, so it never times out while Plus holds it.
  Once the installed list is past half-life, expired or absent, it asks
  **without** the known order (keys 1 and 2 left out), so Plus answers at
  once with what it has, including a list refreshed at the same order with
  a later `not after`: a held request is not woken by such a refresh. After
  an answer it asks again at once; only when Plus answers the same order at
  once (no long-poll) does it wait `MOUSSE_NET_PLUS_ACCOUNT_POLL_SECS`
  (default 5) first. Back-off `MOUSSE_NET_PLUS_RETRY_*` on errors. Online
  revocation is therefore seconds, and at most that pause plus one round
  trip.
- **Client app (phone):** fetch on start, on foreground, on network change,
  every 15 min in foreground, and when a dial to an account computer fails.
  The phone enforces nothing; it only discovers.
- Both fetch `account/keys` on first use, daily, and when a list names a key
  id they do not hold.

## 5. Granting on a computer

### 5.1 Verification (core, one function)

`account::verify_list(envelope, pin, me, last, now)`, in order; any
failure fails closed:

1. Strict parse; domain; key id is the pinned key's (or the previous
   key's before its `previous until`, §4.3); raw signature.
2. `issued at ≤ now + CLOCK_SKEW_SECS`, `now < not after`, and
   `not after − issued at ≤ ACCOUNT_LIST_MAX_LIFETIME`.
3. Account id equals the stored one. The first one is stored when the
   device posts its own statement (taken from `GET /v1/account` key 6).
4. Order above the checkpoint `last`, or equal with identical key 8 and a
   `not after` no earlier (a refresh that only extends it). Epoch and
   sequence 0 are malformed (step 1).
5. Every member: strict parse, signature under its own key 5, key 2 equal
   to the list's account id, kind 0 or 1; no repeated identity key or
   endpoint id.
6. **Self-inclusion:** a member whose identity key, endpoint id, agreement
   key and kind are this device's own.

Outcome:

| Result | Effect |
|---|---|
| valid | replace the stored list, reconcile (§5.2) |
| bad signature, unknown key, old order, malformed | ignore it; the stored list stays in force; `account.status` shows it |
| valid but without self | **drop** the stored list and every account grant (Plus says this device is not a member); its order still becomes the checkpoint |
| another account | ignore it, likewise |
| same order, other members | ignore it, `account_inconsistent` |

**The checkpoint** (`last`: order, members digest, `not after`) is stored
beside the list in force and kept across drops, expiry and restarts. It
moves on every authenticated, well-formed list of this account, also one
that leaves this device out, so after order 8 drops this computer, an
unexpired order 7 never counts again.

### 5.2 Account grants inside the grant table

Account grants are ordinary grants in `GrantTable`
(`core/src/grants.rs:128-163`), so the accept path does not change: the
peer's TLS identity reaches `authz::decide` (`core/src/authz.rs:73`) as
today, through `ConnectionGate::open_with_limits` (`io/src/host.rs:1799`).

- `GrantSource` gains `Account { account, endpoint }` (today only `Local`,
  `grants.rs:113`).
- New `GrantTable::sync_account(members, not_after, now) -> Vec<GrantEvent>`,
  the only writer of account grants. For each **client app** member that
  is not denied and has no `Local` grant: add it.
  Remove every account grant whose member left. It never
  touches a `Local` grant.
- Each account grant: the role chosen at Allow; its grant id is kept with
  the choice, so restarts and new lists grant the same Allow under the same
  id until it is revoked or allowed anew (a new agreement key is a new
  grant, with a new id); name = the platform until the app labels it;
  no `expires_at` (§5.3); `authorizing_owner` = first 16
  bytes of `SHA-256("mousse-account-owner-v1" ‖ account id)`.
- **Approval (2026-12-15, §15):** a listed client app with no local grant
  and no stored choice gets no grant: it is **pending**
  (`GrantTable::account_pending`). Step 2 treats it like any device with
  no grant (a join proof goes through, so it can still pair, which ends
  the wait), but refuses anything else, or a connection whose proof wait
  runs out, with `AWAITING_APPROVAL` (wire code 18) instead of
  `NOT_AUTHORIZED`. That code is read at the moment of the refusal: a
  phone allowed while its connection waited is told `CANCELLED` (the
  connection has no grant; its next one does), and one blocked meanwhile
  `NOT_AUTHORIZED`. `GrantTable::allow_account(identity, endpoint, role)`
  stores the choice `{identity, account, endpoint, role}` and grants it at
  once. A choice is for one **membership**: the phone's endpoint on the
  account, new on every link, so a phone that left and joined again (even
  between two lists) is asked again, and an answer to the old card is
  refused. `grants.json` keeps the choices (`account_choices`, each with
  its grant id) and the account's computers let in here
  (`account_let_in`, each with its membership, this computer's own and its
  role, §17); account grants are still rebuilt from each list. A choice ends when its membership leaves a valid
  list of that account, when it is denied here, or when the binding ends
  (signed out, unlinked, the account closed): `GrantTable::forget_account`.
  A helper that starts with account access off clears the choices
  (`GrantTable::clear_account`, one save), so turning
  access on again asks for every phone. Asking again after a sign-out is the safe
  side: the next sign-in may be another account, or the same one with new
  memberships; only a list that ran out (`drop_account`) keeps them.
  `set_role` changes an account grant whose stored choice is for its
  membership (and the choice with it); a choice for another account or
  membership gives no access.
- **Expiry is free:** `GrantTable::tick` already removes expired grants and
  closes their channels (`grants.rs:701-711`), so a computer that cannot
  refresh fails closed at `not after` with no new code path.
- **Removal is free:** `GrantTable::remove` already emits
  `CloseChannels{GrantRevoked}`, which closes live sessions
  (`io/src/host.rs:741`). Account grant removals go through the same revoke
  journal as local ones (`helper/src/revoke.rs:1-25`), so the slot delete
  and allow-set push (§7) are replayed after a crash.
- **Persistence:** account grants are never written to `grants.json` (an
  older helper refuses any source but `local`, `io/src/store.rs:535`), and
  the device list is never written anywhere: it lives in memory only.
  `account.json` keeps only the replay checkpoint, the pin, the statement
  and the slot bookkeeping.
- **Local block wins:** "Block on this computer" is the existing denial
  (`grants.rs:620`; a denial already beats every grant). A block also
  drops the phone's stored choice, so after Unblock it is pending again
  and asks at the next reconcile.
- **Side by side with a pairing:** a device can hold a pairing grant
  (`Local`) and an account grant at once, each with its own id, role, ways,
  expiry and connections. Pairing never replaces the account grant, and no
  account change (a new list, one that ran out, unlink, sign-out) replaces
  or ends a pairing. The pairing's grant comes first where one is asked
  for; a connection it does not allow on its way is served under the
  account's. A stream ends with the grant it was let in under, even when
  the other one stays. Removing the pairing leaves the account grant in
  charge, with the account's role, and "Block on this computer" ends both.
- **Dialling follows the same split:** this computer dials a paired computer
  with the pairing's routes and relay credentials, and one it is not paired
  with through its account link. A connection dialled under the account link
  closes with it; a pairing's stays.
- **Part D:** `removal::decide` refuses (`refused`) a removal naming an
  account grant: those are managed by unlinking. A removal signed by an
  account client is refused for paired grants by D.4 check 5 already, since
  the authorizing owners differ.
- **`mousse-keys`:** the host refuses the stream on an account grant; both
  sides derive the material instead (§7.1).

### 5.3 Revocation and staleness

Amended 2026-12-22 by the owner: **an outage never cuts a linked device
off.** This replaces the 24-hour offline limit and "online first after every
start".

| Event | Online computer | Computer without Plus |
|---|---|---|
| App unlinked (dashboard or `/v1/endpoint/unlink`) | next long-poll answer, seconds; sessions closed | as soon as another computer of the account hands it the newer list, or Plus answers again |
| Account deleted | long-poll and token answer `unauthorized` → helper drops the list and account grants at once | when Plus answers again |
| Signed out on a computer | its own access and theirs end there at once; it tells the other computers itself, and Plus, over a restart too, until Plus confirms | the computers it reaches drop it at once; one that was off hears it when the two next meet |
| Taken off the Mousse ID on a computer (`plus.device.remove`) | gone here at once; Plus is told until it confirms, and every other computer hears of it with the newer list | gone here at once; a removed computer hears it as soon as this one reaches it; the rest once Plus answers, also after a sign-out here |
| This computer unlinked | same as account deleted, for this computer | from another computer, or when Plus answers again |
| The list's time (`not after`) is over | a newer list is there long before | nobody new gets in, nobody waits for an Allow; every device let in before stays, with the role it had |
| The helper restarts | the list kept on disk is in force at once; the next one from Plus takes its place | the same: every device let in before stays, nobody new gets in |
| A phone's app restarts | its account and its computers' last routes are there at once (§7.3) | the same: it reaches the computers that let it in |
| App's identity or agreement key changes | new statement, new order; old grant removed, new one added | with the newer list |
| Block on this computer | at once, local | at once, local |
| Plus restore | epoch rises; the restored list never names an unlinked endpoint (revocations replay, `mousse-plus docs/restore.md` step 2) | — |

- `unauthorized` on `/v1/token` is treated as "not linked any more": drop.
  Transport errors and `5xx` keep the list in force.
- **What ends a device's account access here:** a newer signed list without
  it, a sign-out of this computer, a removal or block here, the device's
  own word that it signed out, or its word that it took this computer off
  the account. Nothing else:
  not the time, not an unreachable Plus, not a refused or contradicting
  list, not a changed account key.
- **What a list past its time still does:** it says who the known devices
  are. It lets nobody new in, brings no approval card, applies no approval
  from another computer (§16) and raises nobody's access. "Let in before" is
  a phone with an Allow here (`account_choices`), and a computer with an
  entry in `account_let_in` (§17), both for that same membership.
- **Kept on disk.** `account.json` holds the last verified list as signed,
  the account key it was checked with, and the key chain. The list, its
  checkpoint and the pin are saved in one step. After a start it is checked
  again under the key saved with it, as of the time it was issued, and put
  in force before the helper serves anything. How long the computer was off
  is not known, so it never lets anybody new in, also within its time.
  Slots may be written on it while its time runs; none is ever deleted on
  it (§7.2). A sign-out deletes it.
- **The account's computers tell each other.** On every connection between
  two of them each sends the other the list it holds, with the key chain,
  and again whenever its list changes (`mousse-devices`, `spec/wire.md`
  §9.5). A computer sends to and takes from only computers on its own list,
  and trusts the signature alone. The newer list wins on both sides and an
  older one never takes a newer one's place. One past its time still says
  who left. A list signed by an account key that has been replaced and whose
  `previous until` has passed is refused, whatever its age, so a stolen old
  key stays worthless. A chain another computer sends can only continue the
  pinned key; only Plus itself can say that the key changed.
- **Everything that ends or marks a link names that link**
  ([`device-record.md`](device-record.md)): the account, and the membership
  of the device, of this computer, or of both. A word or a removal about a
  membership that is not the one there is changes nothing.
- **A sign-out is told directly.** A computer on no account that is called
  by one that still names it answers that it signed out (`SIGNED_OUT`, or
  the membership that ended on `mousse-devices`), and right after a sign-out it says so
  on the connections that are up. The other computer writes the membership
  down as left (`left` in `account.json`) and drops it at once, though the
  list in force still names it, until a list settles it. The word counts
  for the membership it names, or that the call was made under, so a
  computer that signs in again (a new membership) is not touched, however
  late the word is read.
- **Taking a device off** (`POST /v1/account/unlink`, API 1.1, any signed-in
  computer). What Plus has not confirmed is kept in `account.json`
  (`removing`) and retried. A sign-out of this computer keeps what waits,
  each with the account it is about: it may not speak for the Mousse ID
  then, and goes on with it after the next sign-in to the same one. Until
  that is done the device stays gone here, whatever list names it.
- **The removed computer is told directly too.** The one that took it off
  calls it once more, with the material of the membership that ended, and
  names that membership on `mousse-ended`; a removed computer that calls is
  called back. It drops the one that says so at once, without waiting for
  Plus, unless it is a member under another id by now. Nothing is said any
  more once Plus confirmed the removal: then Plus tells it. Where a pairing
  ended too, the computer also has to have heard that. A phone hears
  it from Plus only.
- **Accepted:** a device removed on the website can still reach a computer
  directly until that computer hears of it. What Mousse's servers carry (the
  hosted relay, the directory) stops by itself when they do, and comes back
  with them.
- **A clock moved back cannot make a list admit longer.** The helper samples
  its wall and sleep-inclusive monotonic clocks (`io/src/clock.rs`) together
  before it checks a list, and sets an absolute monotonic deadline of
  `not after − max(now, issued at)` from that sample, however long the save
  that follows takes; the host reads its own clock only after taking its
  lock. For the same signed `not after` it only ever moves earlier, and it
  is kept after it passes, so the same signed list answered again admits
  nobody; only a later `not after` can. The grants and their deadline are
  installed together under the host's lock, a deadline already passed lets
  nobody new in, and the host enforces it at its gate and its ticker.
- `account.status` says `active` while Plus confirms the list and `kept`
  while the last one is in force without it, with `why` and `issuedAt`, so
  an app can say so after 30 days without a fresh one.
- **Revocations first.** A phone that left, a changed statement, a new pin
  or a sign-out ends the affected grants in memory at once, before anything
  is saved. New and extended grants are given only after the state backing
  them is saved; while a revocation could not be saved, no account grant is
  given at all.

## 6. Threat model

### 6.1 Stated plainly

- **Account takeover = full access to every computer on the account.** By
  design: whoever can approve a link in the dashboard can link a phone.
  Mitigations sit outside the protocol: dashboard sign-in strength, a
  fresh sign-in for link approval (the unlink route already needs one in
  the last 15 min, `plus-server/src/http/device_unlink.rs:4`), and the
  "new phone" notice on every computer (§8.3).
- **Plus itself (or its operator) can grant access** to any computer that
  is linked to an account, by inserting a member it controls. It can also
  point an account phone at a computer it controls. This is the reversal.
  Since §15 a member it inserts still needs Allow on each computer; since
  §16 a fake *computer* member it inserts can give that Allow on the
  computers that accept approvals from other computers (on by default),
  the exposure accepted here before §15. Each computer can opt out
  (§16.3).
- **Theft of the account signing key** gives the same power, and the thief
  can also sign a rotation to a key of their own. Recovery is a new chain
  and every device signing in again (§4.3). It is a separate key from the
  relay issuer keys, under a separate wrapping key, so an issuer
  compromise does not give it; the old "stolen issuer key only costs us
  relay traffic" line (B.16) still holds for issuer keys.
- **First use trusts HTTPS** to the configured Plus origin, as the old
  backend did. Someone who can serve that origin to a device on its first
  fetch (a mis-issued certificate, or a changed `MOUSSE_NET_PLUS_URL`) can
  pin their own key on that device. After first use, only a chained
  rotation moves the pin.

- **An outage delays a removal, never an entry** (owner, 2026-12-22). A
  computer that can reach neither Plus nor another computer of the account
  keeps letting in the devices it already knew, also after a restart, until
  it hears of the removal. Blocking the device on that computer, or signing
  the computer out, ends it at once.

### 6.2 What must still hold, and why

| Must hold | Because |
|---|---|
| Plus cannot reach a computer that is not signed in to the account | With no link there is no stored account id and no self statement; step 6 fails for every list. A computer signed in to account B checks step 3. |
| Plus cannot put a real device into another account | Every member statement is signed by that device's identity key and names its account (step 5). Plus can add only keys it holds. |
| Account computer grants require local automatic access or an explicit choice | §17 and control `account-grants-computer`. Shared phone approvals cannot change this policy. |
| A relay operator cannot | Relays see caller-key fingerprints and ciphertext only; lists never pass a relay; the peer TLS pin is checked inside. |
| A replayed or stale list cannot | Order check (step 4) against the stored order; `not after` (step 2); expiry in the grant table. |
| A restore cannot bring access back | Restored rows never include an unlinked endpoint; the epoch rises so new lists outrank old ones. |
| One account cannot reach another's devices | Steps 3 and 5; pair secrets and slots are derived per account id (§7.1). |
| Plus still cannot read directory contents | Slot keys come from ECDH between two devices' agreement keys; Plus holds only public keys. |

### 6.3 Privacy changes (`spec/privacy.md`)

Plus newly learns each linked device's identity key, agreement key and
kind. Members of an account learn each other's identity keys and
platforms. Relays still see per-pair caller keys only (§7.1), so they cannot
tell that one phone calls two computers by key. Since §16 Plus also keeps
each computer's label (the name the desktop sends, shown to the account's
devices) and the approvals (which computer allowed which phone, for which
other computers, at which level).

## 7. Discovery and connection, with no pairing secret

### 7.1 What replaces the pair secret

For a client app C and a computer H on account A, both compute the same
**account pair secret**, which Plus cannot:

```
shared = x-coordinate (32 bytes, big-endian) of own agreement secret × other's agreement key
pair   = HKDF-SHA256(salt = account id (16), IKM = shared,
                     info = "mousse-account-pair-v1" ‖ C identity ‖ H identity
                            ‖ C agreement ‖ H agreement   (4 × 65 bytes)
                            ‖ C endpoint id ‖ H endpoint id (2 × 16 bytes), L = 32)
```

The endpoint ids make a new link a new pair: Plus never serves a deleted
slot id again, so a re-linked phone must get a new slot.

`pair` is a `PairSecret` and feeds **B.12's derivations unchanged**
(`core/src/pairmail.rs:1-17`: HKDF-SHA256, empty salt, IKM `pair`), of
which accounts use the directory slot id and slot key. One new derivation,
C's **caller key** for H: for `c` = 0, 1, 2, …, `x = HKDF-Expand(PRK of
pair, "mousse-account-caller-v1" ‖ c (1 byte), 32)`; the first `x` with
1 ≤ x < n (the P-256 order) is the secret scalar. (A miss has probability
about 2^-32; `c` stops at 255.)

Both sides know the caller key, so H can list its fingerprint in its
relay allow-set before C ever connects (B.5 needs it enrolled over a live
session today, impossible on first contact). H knowing C's caller key
only lets H call itself. The keys stay per pair, as B.5 and B.16 require.

No deposit token or mail key is registered for account clients: they get
no inbox use (no Part D for them).

### 7.2 Computer side (per client member, on reconcile)

The computer keeps its **confirmed** client apps: those of the last
accepted list that named this computer (their member statements, in
`account.json`), apart from the grants.

1. Derive `pair` and the caller key. The caller key's fingerprint joins
   the allow-set for the phone's account grant, and, while the phone waits
   for Allow (§15), as a waiting phone: so away from home it reaches this
   computer's gate through the relay and hears `AWAITING_APPROVAL` there,
   not a relay refusal. Waiting phones are listed after every granted
   caller, only in the room the cap leaves, so a granted caller never
   loses its place to a waiting one. Allowed, the phone stays listed by its
   grant; blocked, or gone from the list, it is listed no more.
2. Push the new allow-set to every relay in the manifest (B.5; the
   256-caller limit applies to paired and account callers together,
   waiting phones included). It is pushed again at once whenever a phone
   starts or stops waiting (its approval card is raised or ended). The
   relay status counts them apart: `callers` (granted) and
   `callers_waiting`, both under `callers_max`.
   A waiting phone uses a little of the owner's hosted-relay lease: its
   calls are spliced to this computer until the gate refuses it after the
   join-proof wait, at most `RELAY_CIRCUITS_PER_CALLER` (8) open at once
   per phone, and only while it is on the signed list. That is the price
   of telling it "Waiting for Allow" away from home; a blocked phone, or
   one that left the list, is listed no more.
3. Write the directory slot `{nonce, AEAD(manifest envelope ‖ inbox id)}`
   with a **zero inbox id**: account phones get a directory slot only, no
   mailbox and no deposit token. The account module keeps these slots
   itself, **by slot id**, apart from the pairing mailbox; it writes a slot
   again when the manifest changes. Each write is recorded (slot id, owner,
   version, pending) **before** it is sent, so a lost answer never leaves a
   slot nobody knows about.
   Slots are kept by **a worker of their own**, driven by the committed
   client list and retrying on its own schedule: directory I/O never holds
   up the next device list, so it never delays a revocation. Deletions run
   even when no manifest is at hand; only writes need one.
4. **Only a confirmed removal deletes a slot:** a newer accepted list
   without the phone (or with it under a new endpoint id). Provisioning does
   nothing at all until a verified list has confirmed the **current**
   link's client apps in this run, not after a new key chain or a list
   without this computer. It deletes only on a list Plus itself served in
   this run: never on the one kept on disk or another computer's. It writes
   on those too, while their time runs.
   Every request and every commit carries the link generation, so work
   started under an old link sends and commits nothing after a new link or
   a sign-out. Each slot is handled on its own: one that fails is retried
   later and never holds up or stops the others. The deletion is
   recorded first and kept until Plus has answered it. A definitive
   sign-out drops the records (unlinking deleted the endpoint's slots at
   Plus).
5. `mousse-keys` is refused on an account grant: its caller key and slot
   come from the account pair secret only.

**Never burning a slot that must be reused.** Plus never serves a deleted
slot id again (phase34 A.5):
- The pair secret binds both endpoint ids (§7.1): the membership
  incarnation. A phone or computer that is unlinked and links again gets
  a new endpoint id, so a new pair and a new slot, even with the same keys;
  the old slot is tracked by its own id until its deletion is answered.
- Expiry, a Plus outage, a restart, a new key chain, a list that leaves
  this computer out, a local block or turning account access off removes
  grants but **never** a slot.

### 7.3 Client side (per computer member)

The phone checks each list with the same `verify_list` (§5.1, with kind
client app for itself); a list that fails keeps the previous one. Off the
LAN, a computer is reachable only through a relay route in its manifest:
the hosted relay (active plan) or a self-hosted one.

1. Derive `pair` and the caller key; create a peer record with the
   identity pin from the statement, source `account`.
2. First contact reads the slot (`/v1/dir/get`, anonymous), opens it, and
   accepts the manifest only under the pinned identity
   (`Manifest::open`, `core/src/manifest.rs:225`). Today the slot is a
   fallback after every route fails (`helper/src/app/paths.rs:498-512`);
   for an account peer with no known route it is the first step.
3. **Dial approval** (B.11) for the manifest's relay destinations is given
   with new source `account` (no prompt), only for destinations that
   classify `public` or `tailnet`. It is withdrawn when the computer leaves
   the list.
4. `CALL` with the derived caller key; peer TLS with the pinned identity;
   the host's `authz::decide` finds the account grant. LAN, direct and QUIC
   paths then follow as for any peer.
5. A computer that leaves the list: forget the account peer record, its
   approvals and derived keys. Paired records are untouched.

**Kept on the phone.** The shared client (`mousse_plus_client::account_client`)
keeps the last verified list and each computer's last manifest, as signed,
in `account-client-kept.json` beside `account-client.json`. An app that
starts while Mousse's servers are away gets the account (`view`) and what
dialing a computer takes (`kept_computer`) from it at once, with no request;
`computer` gives the same when Plus cannot answer. How old they are does not
matter, as on a computer (§5.3). The app stores nothing more: it opens the
client on the same folder with the same identity and agreement key.
- It is checked again in full when it is read, and it counts only for the
  link it was written under and only while its list is the newest one the
  phone has taken (the checkpoint in `account-client.json`), so a computer
  taken off never comes back with an old file.
- It ends with the link: at once when the app signs out, on Plus's word
  that the phone was taken off or the account closed, on a list without the
  phone, and with a new link. Every `ComputerAccess` stops with it, for
  good: it names this phone's membership as well as the computer's (§5.3),
  so signing in to the same account again does not bring it back. What an
  ended link left is cleared by its link, so a newer one's list stays.
- A manifest older than the newest one taken from that computer is not
  offered: the phone stopped before it kept the newer one.
- A new list that is saved but could not be made durable is in force all the
  same, and `sync` still returns the error. A list without the phone ends
  access here whether or not that could be saved.
- One that is missing or damaged costs only the start without the servers;
  the link and its state are another file.

**Race on first contact:** if C dials before H has reconciled, the relay
answers `UNREACHABLE` or TLS is refused; C retries with back-off. With the
long-poll this lasts seconds.

## 8. Coexistence with pairing, and UI

### 8.1 Model

Pairing, self-hosted relays, Pair with IP and "remove on all my hosts"
are unchanged (P6); Plus stays optional for them. A device both paired
and on the account holds a grant of each source, side by side (§5.2), and
`grants.list` shows a row for each.

### 8.2 Helper control API (app channel)

- Feature `account-access` in the hello reply's `features` (proto stays
  1.2, `helper/src/app/mod.rs:91`); the desktop checks it with `has()`.
- New ops: `account.status` → `{state:
  off|signed_out|unsupported|active|kept|key_changed|error, account, epoch,
  sequence, issuedAt, notAfter, why?, removing: [{identity, name, account,
  at}]}` (§5.3; `why` with `kept` and
  `error`); `account.devices` → `{members:
  [{identity, kind, platform, endpoint, blocked}], removing}`: `removing`,
  the same in both, are the devices taken off here that Plus has not
  confirmed yet, also while signed out (`account` is the Mousse ID each was
  taken off, so an app can say before a sign-out what is left); the event `account.removed {identity}` follows when it
  has. `members` are the account's other
  members as the last list named them; `blocked` is true when that
  identity is denied on this computer (by Block on its card or any other
  deny).
- `grants.list` / `peers.list` rows gain `source: 'paired'|'account'`.
- Events: `account` (status or members changed), `account.joined` (a new
  client app appeared; drives the notice).
- `grant.remove` on an account grant answers `managed_by_account`;
  blocking uses the existing deny op. `account.unblock {identity}` lifts
  it: a phone on the current list is asked again at once (pending, with a
  new `approval` card and a new `since`); a phone no longer on the list is
  asked when it returns. It answers `{unblocked}`, `false` when the
  identity was not blocked (nothing changed); `bad_request` without a hex
  identity, `store_failed` when lifted but not saved, `account_off` while
  account access is off.
- **Approval (2026-12-15):** a pending phone raises the existing
  `approval` event with `kind: "account"`: `{ev: "approval", kind:
  "account", request, identity, device, name, platform, endpoint, since}`.
  `request` is `account-<identity hex>-<endpoint hex>` (one membership);
  `device` is the phone's short device id, which the phone shows too;
  `name` follows the account grant's name rule (the platform, or "Mousse
  app" when that is no valid device name), and `platform` is the list's
  text cut to 128 bytes.
  `approval.answer {request, yes: true, role}` allows it with that role;
  **`role` is required** (no default: `bad_request` without it). `{yes:
  false}` is "Not now" (it stays pending, and the card comes back on the
  next start or from `account.pending`); `{yes: false, deny: true}`
  blocks it with the existing denial. An answer to a card of an earlier
  membership is `stale`; to a phone not waiting, `no_request`.
  `approval.ended {request, kind: "account", reason:
  allowed|denied|not_now|left}` takes the card away; a block or a pairing
  made through any other op ends it at once (`denied` / `left`).
  `account.pending` lists the phones waiting (`{pending: [...]}`, each as
  its `approval` event), so the card can come back after "Not now".
  A waiting device that dials again raises `approval.asked_again {kind:
  "account", request, asked_at}` (at most once every 30 s per device), so
  the app can re-open its card. A computer of the account is asked about
  the same way, with the same Allow, once it dials here from "Your
  devices" (never before).
- **One Allow for chosen computers (2026-12-17, §16):** feature
  `account-shared-allow` (with `account-access`, until Plus is known not
  to serve the routes). `approval.answer {request, yes: true, role,
  computers?: [endpoint hex]}` also signs an approval for those computers
  (each must be another computer of the installed list, else
  `bad_request`; `unsupported` once Plus is known not to serve sharing)
  and answers `{shared: <count>}`; event `account.shared {request, state:
  sent|failed, error?}` once Plus took it or it was given up.
  `approval.ended` with reason `allowed` carries `role`, and `by` (the
  approving computer's endpoint, hex) when another computer's approval
  allowed it here. `account.label {label}` → `{label}` sets this
  computer's name for the account's other devices; `account.devices`
  computer rows carry `label` (or `null`). `account.accept_shared {on}` →
  `{acceptShared}` sets the per-computer setting; `account.status` reports
  `acceptShared`, `sharedIgnored` and `sharedAllow` (`supported`,
  `unsupported` or `unknown` until Plus answered a sharing route), and an
  `account` event follows when `sharedAllow` changes, so an app that read
  the hello features before can hide the computers to tick. If the
  approval cannot be kept (a full disk), the Allow still happens and
  answers `{shared: 0}` with `account.shared {state: failed, error:
  local}`.

### 8.3 What users see

- **Desktop, Settings → Devices** (`EngineDevicesSection.tsx`): after the
  Plus group, a **"Phones on your Plus account"** group: platform or label,
  status, "Full access from your Plus account", menu **Block on this
  computer** / **Manage in dashboard**. The paired list stays as is; a
  device that is also on the account shows "Also on your account".
  A phone new to this computer shows on the **device approval card**
  ("A phone (Android) on your Plus account wants to use this computer",
  with its short device id, the access level choice, Allow, Not now,
  Block) (2026-12-15, §15). The card also shows **"Also allow on"**, one ticked
  checkbox per other computer of the account; a computer allowed that way
  shows "Phone allowed" naming the computer that allowed it, and Settings
  has **"Accept phone approvals from your other computers"** (on by
  default) (2026-12-17, §16).
- **Phone:** while a computer has not allowed it, its connection there
  ends with `awaiting_approval`; the phone shows "Waiting for Allow on
  <computer>" with its own short device id to compare.
- **Phone, Settings → Devices:** **"Your computers"** (from the account)
  above **"Paired computers"**; "Pair a computer" stays under self-hosted.
  After sign-in, the list fills itself (today nothing happens after
  `onSignedIn`, `rc/src/ui/App.tsx` Gate).
- **Dashboard:** devices show Phone or Computer; phones say "Has full
  access to your computers"; Unlink confirms "This phone loses access to
  your computers within seconds". Computers without a statement say
  "Update Mousse on this computer to use it from your phone".
- **Link approval page:** for kind 0, "This phone will get full access to
  every computer on your Mousse Plus account."

## 9. Failure modes per seam

| Seam | Failure | Behaviour | User sees |
|---|---|---|---|
| helper ↔ Plus | unreachable, 5xx, timeout | the last list stays in force; back-off (§5.3) | nothing; after 30 days without a fresh list, one quiet line |
| | `unauthorized` | drop list and account grants | "Signed out of Mousse Plus" |
| | `version` / `not_found` on 1.1 | `unsupported`; other Plus services stay | "Your Plus server doesn't support account access yet" |
| | `conflict` on `account/member` (identity key on another linked endpoint) | stop; no account access | "This device is linked to another Plus account" |
| | `quota` (over 64 members) | not listed | dashboard says the limit |
| verify | any §5.1 failure | §5.1 table | `account.status.error` |
| reconcile | crash midway | revoke journal replays slot/allow-set work; grants file written atomically | nothing |
| | directory `quota` | no slot for that client; LAN and known routes only; retried on the next reconcile | row: "Not reachable away from home (slot limit)" |
| | over 256 relay callers | no relay entry for the newest | row: "Not reachable through the relay (limit 256)" (as B.5) |
| phone ↔ Plus | list fetch fails | the last list stays in force | nothing |
| phone ↔ computer | race before reconcile | retry with back-off | "Connecting…" |
| keys | agreement key lost (keystore reset) | new key, new statement, new pair secret; old slot deleted by host on reconcile | brief reconnect |
| Plus restore | epoch up, recent statements lost | devices re-post when absent | brief reconnect |
| key chain | unknown signing key id | fetch `account/keys`, follow the chain, verify again once | nothing |
| | pinned key missing from the chain (`key_changed`) | nobody new gets in; the devices let in before stay | "Mousse Plus changed its signing key; sign in again" |

## 10. Changes per repo

**net (mousse-net)**

- core `account.rs`: records 4.1–4.3, `KeyPin` (first use and chained
  rotation), `verify_list`, order, `pair_secret`, `caller_key`;
  `IdentityRecord::account_member`; vectors `account.json`.
- core `grants.rs`: `GrantSource::Account`, `sync_account`,
  `managed_by_account`; `removal.rs` refuses account grants.
- shared Plus client crate (the in-flight extraction of
  `helper/src/plus/{proto,http,client}.rs`): the 1.1 requests, the version
  rule of §4.6, `account/keys`.
- helper `plus/account.rs`: state `account.json` (key pin, account id,
  agreement key, last verified list), statement post, long-poll,
  reconcile, relay entries and slots per client, app ops and feature;
  comments at `client.rs:8-9` and `pairmail.rs:15-17` updated.
- core `account.rs` (§16): the approval record, `IdentityRecord::account_approval`,
  `verify_approval`; `grants.rs`: `account_accept_shared` and `via` on a
  stored choice; helper `plus/shared_allow.rs` (`account-shared.json`: the
  label and the approvals not yet posted).
- `checks/account.toml` and controls (§11).
- Docs: this file; phase34 amendments (done on this branch);
  `docs/limits.md` (`MOUSSE_NET_PLUS_URL` note, `MOUSSE_NET_PLUS_ACCOUNT_*`);
  `spec/privacy.md`, `spec/threat-model.md`.

**plus (mousse-plus):** §4.4–4.6, built by its own engineer. Schema:
`endpoints` gains `kind`, `identity_key` (unique among linked rows),
`agreement_key`, `member_statement`; `links` gains `kind`; `accounts`
gains `device_seq`; `plus.account_epoch`; `plus.account_keys` (sealed keys
and chain links); `plus-admin account-keys {init,rotate}`; plus-web copy by
kind; `docs/plus-plan.md` "Plus may never" amended to match phase34 A.1.

**desktop (mousse):** bump the helper; `account-access` feature; the
"Phones on your Plus account" group, block, notice; `source` on rows;
"Also allow on" and the accept setting (§16).

**phone (mousse-client):** bump `mousse-phone-net` from `c9d71d6` (desktop
and phone move together, as its `Cargo.toml` asks) onto the shared Plus
crate; `plusLinkStart/Status/Cancel` (PR #176's contract,
`src/net/engine/contract.ts:192-194`) with kind 0; statement post; list
fetch and verify; account peers, slot read, derived caller keys,
`account` dial approval; `listComputers` rows gain `source`; UI sections.
The web build (no engine) is out of scope.

## 11. Tests and must-fail controls

Every control follows `checks/README.md:55-64` (`mousse_control` cfg,
declared in the root `Cargo.toml:26`); the check passes only if the
control build fails its tests.

| Control | Check | Breaks |
|---|---|---|
| `account-any-signer` | `account.records` | list signature not checked |
| `account-unchained-key` | `account.records` | a later key link counts without its predecessor's signature |
| `account-member-unsigned` | `account.records` | a member statement counts without its identity signature |
| `account-foreign-account` | `account.records` | a list for another account is accepted (step 3) |
| `account-old-order` | `account.records` | an older or contradicting list is accepted (step 4) |
| `account-skip-self` | `account.records` | a list without this device grants (step 6) |
| `account-shared-caller-key` | `account.records` | one caller key for every computer |
| `account-grants-computer` | `account.grants` | kind 1 members get automatic grants while disabled |
| `account-keep-removed` | `account.grants` | a phone that left the list keeps its grant |
| `account-peer-list-old-key` | `account.records` | a list another computer hands over counts under an account key that has ended |
| `account-late-admission` | `account.grants` | a list past its time lets new devices in |
| `account-outage-cuts-off` | `account.grants` | a list past its time ends the access of devices let in before |
| `account-let-in-role-forgotten` | `account.grants` | a computer let in before comes back with the default role |
| `account-let-in-not-kept` | `account.outage` | the computers let in are not remembered over a restart |
| `account-list-not-kept` | `account.outage` | the last signed list is not put in force after a restart |
| `account-kept-list-admits` | `account.helper` | the list kept on disk lets new devices in after a restart |
| `account-kept-list-deletes` | `account.outage` | slots are deleted on the kept list |
| `sign-out-not-told` | `account.ended` | a computer that signed out answers the others as a stranger |
| `left-still-listed` | `account.ended` | a device that said it signed out stays, because the last list names it |
| `sign-out-not-kept` | `account.ended` | a sign-out Plus did not hear of is forgotten with the process |
| `taken-off-untold` | `account.ended` | a computer taken off while it was off is never told by the one that did it |
| `old-removal-ends-new-link` | `account.ended` | word of an earlier removal ends the link of a computer that signed in again |
| `old-sign-out-ends-new-link` | `account.ended` | word of an earlier sign-out ends the link of a computer that signed in again |
| `sign-out-drops-removals` | `account.ended` | a removal Plus has not confirmed goes with a sign-out |
| `removal-any-account` | `account.ended` | a removal is put to another Mousse ID, which knows no such device |
| `any-removal-waits` | `account.ended` | a removal that waits for one Mousse ID makes a confirmed one on another say that it waits |
| `stale-refusal-counts` | `account.ended` | a refusal from before a removal counts as word of it |
| `half-told-waits` | `account.ended` | a computer that heard that its pairing ended, and that Plus took off the Mousse ID, is still to be told |
| `account-client-outage-cuts-off` | `account.client` | the phone drops a computer once its list's time is over |
| `account-client-not-kept` | `account.client` | a phone app started while Mousse's servers are away knows no account and no route |
| `account-client-kept-outlives-link` | `account.client` | what the phone verified goes on after it signed out |
| `account-client-kept-any-list` | `account.client` | a kept list the phone has since seen replaced counts again |
| `account-client-access-any-link` | `account.client` | what dialing a computer took works again after a sign-out and a sign-in to the same account |
| `account-client-late-save-ignored` | `account.client` | a new list whose save failed late is saved but not in force |
| `account-client-kept-older-manifest` | `account.client` | after a stop the phone offers routes from before the newest ones it took |
| `account-client-drops-new-link` | `account.client` | clearing what an ended link left takes the next link's list too |
| `account-replaces-paired` | `account.grants` | the account replaces a pairing |
| `stream-outlives-grant` | `account.provision` | a stream let in under the account grant goes on under the pairing's once the account ends |
| `account-dial-kept` | `account.provision` | a path dialled for the account's link counts as the pairing's when a pairing lands before it is up, so it outlives a sign-out |
| `account-grants-stored` | `account.grants` | account grants are written to `grants.json` |
| `account-keep-on-signout` | `account.helper` | account grants outlive a closed account or unlinked computer |
| `account-no-relay-entry` | `account.provision` | account phones get no relay caller key |
| `account-no-approval` | `account.approval` | an account phone gets owner access with no Allow (§15) |
| `account-approval-unsigned` | `account.records`, `account.shared` | an approval for other computers counts without the approving computer's signature (§16) |
| `account-shared-setting-ignored` | `account.shared` | a computer with approvals from other computers turned off still applies them (§16) |
| `account-shared-list-unchecked` | `account.shared` | an approval verified against a list since replaced (its approver gone) still applies (§16) |
| `account-shared-unallowed-posted` | `account.shared` | an approval a crash left before its Allow landed is posted anyway (§16) |
| `account-shared-intent-unchecked` | `account.shared` | an approval a crash left behind is posted on a later, different Allow of the same phone (§16) |
| `account-shared-resign-unverified` | `account.shared` | an approval altered on disk is taken as this computer's own, signed anew and posted (§16) |
| `account-shared-outbox-after-allow` | `account.shared` | the approval is kept after the Allow, so a crash in between loses it (§16) |

Check cells (`checks/account.toml`, Plus double and a local relay, loopback
only, no real accounts, phase34 Decision 9): P1 to P6 each, plus account
deletion, Plus restore (epoch jump, statements re-posted), key rotation and
key-set revocation, `unsupported` server, block/unblock, pair-then-unlink.

## 12. Rejected alternatives

- **Device-rooted roster** (legacy Mousse ID: one computer is the
  authority and approves phones, `rc/src/connection/types.ts:44-55`).
  One computer would decide for all; the 2026-12-15 amendment asks on
  each computer instead (§15).
- **Sign lists with the relay issuer key.** One theft would give both
  relay forwarding and full access; and restores replace issuer keys
  (`issuer::replace_all`), which a pin could not follow.
- **An offline root key built into the apps** (this design's first draft).
  It would let an online-key theft be undone without new sign-ins, but the
  owner chose to follow the old backend, which trusted its server over
  TLS; the chain keeps the key separate and the pin sticky.
- **Identity keys kept from Plus**, with a binding exchanged after TLS.
  The host decides at the TLS gate by identity, and the phone needs the
  pin before dialling; it adds a round trip and a new stream for no gain,
  since Plus is trusted for membership anyway.
- **Publish one caller key per device** in the statement. Simpler, but a
  relay could see one phone call several computers by key (against B.16).

## 13. Slices (ordered; each ships alone)

| # | Repo | Slice | Size | Proves |
|---|---|---|---|---|
| 1 | net | Docs (this branch) | XS | owner sign-off |
| 2 | net | core `account.rs`: records, verify, order, derivations, vectors, first 6 controls | M | vectors + controls |
| 3 | plus | version rule 1.0/1.1 on helper routes | XS | contract test: 1.1 on `/v1/token` served |
| 4 | plus | migration, account keys + epoch + `plus-admin`, restore keeps keys | M | restore test: epoch rises, keys kept |
| 5 | plus | routes §4.4 incl. long-poll; seq bump in unlink/close | M | contract tests: order, wake on unlink, `conflict` |
| 6 | net | shared Plus crate gains 1.1 requests; Plus double gains them | S | double contract tests (after the extraction lands) |
| 7 | net | helper `account.rs` + `GrantSource::Account` + app ops; behind `MOUSSE_NET_ACCOUNT_ACCESS` (off by default then; on since N5) | L | cells P2, P4, P5; controls 7–10 |
| 8 | net | helper provisioning: caller keys, allow-set, slots | M | cell P1 with a simulated client; controls 11–12 |
| 9 | phone | engine bump, Plus link bridge, statement, list, account peers, dial | L | P1 on device against the double |
| 10 | plus-web | approval copy, devices kind, unlink copy | S | screenshots |
| 11 | desktop | Devices group, block, notice | M | screenshots |
| 12 | phone | UI sections after sign-in | S/M | screenshots |
| 13 | all | turn the flag on; privacy and threat-model docs | XS | `checks/account.toml` green |

Order: 2 ∥ 3 → 4 → 5 ∥ 6 → 7 → 8 → 9 ∥ 10 ∥ 11 → 12 → 13. Slice 6
waits for the Plus-client extraction already in progress; slices 2–5 do not.

## 14. Decisions (owner, 2026-12-14, final)

1. ~~**Offline limit:** 24 h list lifetime, then fail closed.~~ Replaced
   2026-12-22 (§5.3): an outage never cuts a linked device off.
2. **Phone both paired and on the account:** unlinking it ends only the
   account access; the pairing stays (§5.2).
3. ~~**Computers show a non-blocking "a phone joined your account" notice**
   (§8.3).~~ Replaced 2026-12-15 (§15): each computer asks, with the
   device approval card.
4. **No offline root key:** trust on first use over HTTPS, then chained
   rotation; separate from the issuer keys; restore keeps them; a lost
   chain is recovered by signing in again (§4.3).
5. **Link approval stays pre-filled**, as the old dashboard did, with the
   kind 0 warning (§4.5).

## 15. Amendment: account phones need approval (owner, 2026-12-15)

**Decision:** a phone that joins through the Plus account must be approved
on each computer, through the existing device approval card, with the same
access-level choice. **On by default.** This reverses "no prompt" in §1,
§2 P1, §8.3, §12 and §14.3.

- **Why:** an account sign-in alone should not open every computer; the
  owner confirms each phone on each computer, as with pairing, and picks
  its access level there.
- **What stays:** no pairing secret (§7), the list and its checks (§4,
  §5.1), removal by unlink and expiry (§5.3), local block (§5.2), and
  everything behind the `account-access` feature, which is **on by
  default** since slice N5 (`MOUSSE_NET_ACCOUNT_ACCESS=0` opts out, for
  tests and support; turning it off forgets the stored approvals).
- **How:** pending phones, stored choices, step 2's `AWAITING_APPROVAL`
  (§5.2); the `approval` event of kind `account`, `approval.answer` with a
  role (§8.2); the approval card and the phone's
  "Waiting for Allow" (§8.3).
- **Automatic approval** was removed on 2026-12-18 (explicit-only
  grants): nothing lets an account device in but one explicit Allow. A
  `grants.json` that still has the field is saved again without it at
  load; phones it had let in are pending until allowed.
- **Release note:** a helper from before this amendment ignores
  `account_choices` and gives every listed phone `owner` when account access
  is on. It drops those choices the next time it saves `grants.json`, so
  phones are asked again after upgrading back.

## 16. Amendment: one Allow for chosen computers (owner, 2026-12-17)

**Decision:** the approval card still appears on every computer of the
account, but the owner answers it **once**, on any computer. The card keeps
its access-level choice and gains **"Also allow on"**: one checkbox per
other computer of the account (its label, else its platform name, and a
short device id), **all ticked by default**. That computer allows the phone
itself and signs an **approval** naming the ticked computers and the level.
Plus stores it and hands it to those computers; each verifies it and allows
the phone with that same level, and its card goes (`approval.ended`,
reason `allowed`). A computer that is off applies it when it next gets a
verified device list.

- One level for all ticked computers; each computer can change its own
  later. Unticked computers keep their card.
- Block stays per computer: an approval never overrides a local block, a
  pairing (`Local` grant) or a choice already stored on that computer.
- Per computer, **"Accept phone approvals from your other computers"**,
  **on by default** (`account_accept_shared` in `grants.json`, `true` when
  absent). Off: approvals from other computers are ignored here and this
  computer keeps asking.

### 16.1 Threat model change

Plus cannot forge an approval: it is signed by the approving computer's
identity key and verified against that computer's signed member statement
in the verified list. But Plus (or a stolen account signing key) could
insert a fake *computer* member and approve phones from it. This is the
exposure §6.1 accepted before §15; the per-computer setting lets a
computer opt out. A shared approval can only allow a pending client app of that list.
Computer access is decided separately under §17.

### 16.2 Wire (canonical CBOR, as §4)

**Approval record** (domain `mousse-account-approval-v1`, signed envelope
`{1: record, 2: signature}` by the approving computer's identity key,
through `IdentityRecord::account_approval`):

| Key | Value |
|---|---|
| 1 | `"mousse-account-approval-v1"` |
| 2 | account id (16) |
| 3 | approver endpoint id (16): the signing computer's |
| 4 | client endpoint id (16): the phone's membership |
| 5 | client identity key (65) |
| 6 | role (text, a valid role name, 1–32 bytes) |
| 7 | targets: 1 to 63 endpoint ids (16), strictly ascending bytewise, not containing key 3 |
| 8 | issued at (Unix s) |

Strict: a missing, extra or out-of-range key refuses it.

**Routes** (minor 1, `1.1`, bearer):

| Request | Body | Answer |
|---|---|---|
| `POST /v1/account/approval` | `{1: request id (16), 2: approval envelope (bytes)}` | `{}` |
| `POST /v1/account/approvals` | `{}` | `{1: [approval envelope (bytes)], 2: [{1: endpoint id (16), 2: label (text)}]}`, `Cache-Control: no-store` |
| `POST /v1/account/label` | `{1: request id (16), 2: label (text, 1–64 bytes UTF-8, no control chars)}` | `{}` |

Server rules:

- `account/approval`, one transaction: parse (`invalid`); the bearer is a
  computer (kind 1) with a stored member statement (`forbidden`); the
  signature verifies under that statement's identity key (`invalid`); key
  2 is the bearer's account and key 3 the bearer's endpoint (`forbidden`);
  key 4 is a linked client (kind 0) endpoint of the same account whose
  stored statement's identity key equals key 5 (`forbidden`); every target
  is a linked computer endpoint of the account with a statement
  (`forbidden`); issued at within the 600 s clock skew (`invalid`). One row
  per (approver, client), replaced only by a later issued at (the same
  bytes answer `{}`; an earlier one is `conflict`); at most 64 rows per
  approver (`quota`). After commit, the account's held `account/devices`
  requests answer at once. The request id rule (A.2) applies. Rows go when
  the approver or the client is unlinked, or the account closes.
- `account/approvals`: the stored envelopes whose key 7 holds the bearer's
  endpoint and whose approver and client are still linked, and the labels
  of the account's linked computers that set one. Any kind may ask (a phone
  gets labels and no approvals).
- `account/label`: computers only (`forbidden`); replaced on each call.
  Display only: never signed, never trusted for anything but a name.
- An older server answers `not_found` / `version`: sharing is unsupported
  and the card shows no checkboxes.

Vectors: `spec/vectors/account.json` (`approval`: record, envelope, the
three routes' bodies, refusals) and `spec/vectors/plus.json` (requests).

### 16.3 Helper

- **Answer.** `approval.answer {request, yes: true, role, computers}`
  checks `computers` first (each another computer of the installed list),
  then signs the approval and keeps it in `account-shared.json` *before*
  allowing here as before; a worker posts it with the usual back-off
  until Plus answers, so a crash or an offline Plus still delivers it, and
  raises `account.shared` (`sent`, or `failed` with the error once given
  up: an older Plus, a refusal, a new link, `not_member`, or `local`).
  Kept first, because a crash between the two must not lose the sharing;
  the worker posts an entry only once this computer's own Allow of the
  phone is on record: each shared Allow gets a random intent id, kept in
  its outbox entry (through new request ids and new signatures) and saved
  in the account choice (`intent` in `grants.json`) in the same step as
  the grant, and an entry is posted or signed anew only while the choice
  for that phone carries exactly that intent. An entry a crash left
  before its Allow landed is dropped (`local`), never posted, even when
  the owner later allows the same phone here differently; a refused
  Allow takes its entry back. An
  approval that cannot be kept still allows here and shares nothing.
  Before posting or signing anew, the worker also checks the kept
  envelope is its own: it parses strictly, names this computer's
  endpoint on the entry's link as approver and the account it is on
  now, and its signature verifies under this computer's identity key.
  One damaged or altered on disk is dropped (`local`), never posted and
  never signed anew.
- **Fresh.** Plus takes an approval only within 600 s of its `issued
  at`. Before posting one kept longer than 300 s (or issued that far
  ahead of a clock set back), and once after Plus refuses one as
  `invalid`, the worker checks it again against the installed list (this
  computer still its approver on that account, the phone still the same
  client member, the ticked computers still other computers of the list)
  and signs it anew with the time now and a new request id; it is dropped
  (`not_member`) only when the phone or every ticked computer has left. A
  second `invalid` gives up.
- **Apply.** After each installed list (and every few polls while a phone
  waits here, since Plus holds the list request of a computer that was not
  waiting when the approval came), the helper fetches `account/approvals`.
  An approval applies only when all hold: `account_accept_shared` is on;
  `verify_approval` passes (strict parse; our account; the approver is a
  computer member of the installed list, not this computer, and the
  signature verifies under its identity key; this computer is a target;
  key 4/5 name a client member of the list; issued at ≤ now + skew); and
  the phone is pending here (no grant, no block, no stored choice). The
  host checks the setting and the pending state again under its lock
  (`Host::allow_account_shared`), together with the list: the approval
  applies only while the list it was verified against (order and members
  digest) is still the one installed, in the same account binding, and
  before that list's monotonic deadline (so a newer list that dropped the
  approver, or a wall clock set back past expiry, always wins); the list
  in force is forgotten as soon as a newer list's revocations begin. Then
  it allows the phone with the approval's role, and
  stores the choice with `via` = the approver; the card ends with
  `approval.ended {…, reason: "allowed", role, by}`. Anything else is
  ignored; `account.status.sharedIgnored` counts the approvals of the last
  fetch refused here (setting off, not verified, the phone blocked here).
  Never applied to a computer member.
- **State.** The label and the approvals not yet posted live in
  `account-shared.json`, apart from `account.json`: neither is trust state,
  and an unreadable file starts empty (the other computers keep asking),
  while damage to `account.json` marks the link's trust state lost (§5).
  Each queued approval is bound to the link it was signed under. The
  label counts as posted on a link only if it is still the label that was
  sent (one changed meanwhile is posted again).
- **Ops and events:** §8.2.
- **Release note:** an older helper ignores `account_accept_shared`,
  `via` and `intent` in `grants.json` and drops them on its next save.


## 17. Automatic links between computers (2026-12-19)

A manual invitation requires both computers to be reachable at the same
time. Signing in already supplies a verified account list and proof of
each device key. Reuse that list for two independent grants.
A permanent pairing would survive sign-out. Trusting an account label or
a relay address would let either one confer access without the device key.

### Membership and lifetime

A supporting desktop starts its helper with `MOUSSE_NET_ACCOUNT_COMPUTERS=1`
when **Connect automatically to my other computers** is on (the desktop
default). The helper defaults to off for older callers. Changing the setting
restarts the helper and closes its paths. The existing account-access switch
and the first-hello grant-role requirement still apply.

Only another computer on the verified list qualifies. Each connection
authenticates its pinned identity. Sign-in therefore authorizes work by a
newly linked computer. The kind is a claim checked against the approved
link, not hardware attestation. A signed-in phone still needs Allow.
A local block takes precedence over both grants. A manual pairing keeps
its own access, role and lifetime beside the account's (§5.2).

A computer grant lives in memory until the binding ends or the peer leaves
the list. That it was let in, and its role, are kept in `grants.json`
(`account_let_in`), so a list past its time and a restart change neither
(§5.3). A change of endpoint or agreement key replaces the
grant. Sign-out cuts off local account access immediately. Other hosts
revoke on receipt of the newer signed list, from Plus or from another
computer of the account. A disconnected host cannot observe a remote removal
until then (§5.3). Outbound connections and pending
dials follow the same grant generation.

### Discovery and routes

Each direction uses §7.1 with the calling computer in the client position.
The ordered identities, agreement keys and endpoint ids give each direction
its own directory slot and relay caller key. Both machines publish their
signed manifests. A peer needs no stored pairing or invitation. The existing
path selector tries discovered direct routes and the Plus relay. Automatic
destination approval requires the local Plus fleet and respects removed
routes. A disabled computer stops publishing updates and keeps its slot
record because Plus retires deleted slot ids permanently. Removal from the
list retires the slot. Neither the slot nor its contents grant access.

### Desktop contract

The helper advertises `account-computers`. An automatic entry in
`grants.list` has source `account` and a `computer_binding` digest of the
account, local and remote endpoints, peer identity and agreement key. A
fresh binding starts at role `work`. The receiving desktop must install
the local policy before accepting work, require the computer proof on first
hello, and preserve unrelated manual pairings. Default maximum permission
is Accept edits. Bypass requests cannot run at that level. Bot access,
including tools and runners, starts off. Only local controls for that
computer may raise those limits. Devices shows **Your computer (Mousse ID)**
and the current limits. New bindings cannot inherit earlier elevations.

### Verification

Run `cargo test -p mousse-net-core account` and
`cargo test -p mousse-helper --test account_relay automatic_computers`.
The second test uses two helpers, a Plus stand-in and a hosted relay
with direct QUIC disabled. It exchanges data both ways and checks sign-out.
Desktop receiver and two-machine nightly checks are tracked in
[mousse #3397](https://github.com/mousse-agent/mousse/issues/3397).
