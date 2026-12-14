# Account trust: account apps reach account computers without pairing

Status: **draft for owner sign-off** (2026-12-14). It amends
`phase34-design.md` (A.1, A.2, A.3, B.12, B.16, Decision 1); the amended
text is in that doc. Nothing is built yet.

Repos: **net** = mousse-net (this repo), **plus** = mousse-plus
(`plus-server/`, `plus-web/`), **desktop** = mousse, **phone** =
mousse-client (`native/mousse-phone-net`). In net, `core/`, `io/` and
`helper/` mean `crates/mousse-net-core/`, `crates/mousse-net-io/` and
`crates/mousse-helper/`. Pointers are at net `origin/main` `5b50337` and
plus `origin/main` `5235e4d`.

## 1. The rule, and what it reverses

**Owner's rule (decided, not open):** a **client app** (the phone app on
Android or iOS) signed in to a Mousse Plus account gets **full access to
every computer signed in to that account**, at once, with no pairing and no
Allow. Unlinking the app (dashboard Devices → Unlink) or deleting the
account ends that access promptly.

**One direction only.** A second **computer** signed in to the same account
gets nothing from the account: computer to computer stays on pairing.
Computers never discover each other through the account.

**What it reverses.** phase34 A.1 said Plus may never add a grant, and that
unlinking "only stops Plus services" (`phase34-design.md:62-68`, the same
words in the private plan, `mousse-plus docs/plus-plan.md:183-189`). The code
says the same (`helper/src/plus/client.rs:8-9`, `core/src/pairmail.rs:15-17`).
From this design on, **Plus is a trust anchor for exactly one thing:** the
signed account device list, from which a computer grants full access to the
account's client apps. Everything else in A.1 still holds: Plus never reads
directory or mailbox contents, never names an account to a relay, never
signs a manifest or a removal, and never grants anything between computers.

**Correction to the brief.** Helpers and phones pin **no** Plus key today.
Only relays pin issuer keys (`mousse-relay-plus/src/issuers.rs:1-30`,
`core/src/relay_hosted/records.rs:191-229`); the helper does not even verify
the admission token's signature (`helper/src/plus/proto.rs:282-283`). This
design therefore adds a pinned key chain to helpers and phones (§4.3).

## 2. Goal as checkable predicates

- **P1** A client app linked to account A connects to every computer linked
  to A, with no prompt on either side, within 10 s of both being online and
  linked (long-poll, §5.2).
- **P2** Unlinking that app, or deleting A, closes its live sessions and
  refuses new ones on every online computer within 10 s of the dashboard's
  answer; on a computer that cannot reach Plus, by the list's `not after`
  (24 h default, §6.3) at the latest.
- **P3** A second computer linked to A gets no grant on the first, and the
  first never appears in its discovery.
- **P4** No validly signed list makes a computer grant anything unless that
  computer itself signed a member statement for that same account (§7).
- **P5** A list for account B, an older list, an expired list, or a list
  signed by an unpinned key changes nothing (fails closed).
- **P6** Paired devices and self-hosted pairing work exactly as today,
  with or without Plus.

## 3. Roles (kinds)

Each linked endpoint declares a **kind**: `0` client app, `1` computer.

- The kind is self-declared by the device, carried in its identity-signed
  member statement (§4.1), and also sent on `link/start` so the approval
  page can say what the user is approving (§5.1). Plus refuses a statement
  whose kind differs from its link's.
- **Self-declaring is acceptable.** Anyone able to link a device to the
  account can link a phone and get client access; a computer that declared
  itself a client would gain only what any phone on the account already
  has. The builds fix the kind: `mousse-helper` always declares computer,
  `mousse-phone-net` always client. Nothing else is trusted for it.
- Computers grant **only** to kind 0 entries; clients discover **only**
  kind 1 entries. A list naming one identity key twice, or one endpoint
  twice, is invalid.
- Naming: in code this is `AccountKind::{ClientApp, Computer}`. It is not
  the grant role `client` (`core/src/grants.rs:41-45`, a restricted browser
  device). An account grant has role `owner` (full access).

## 4. Records

All are signed envelopes exactly as phase34 A.12: canonical CBOR, domain
string at key 1, ECDSA P-256 / SHA-256, raw r‖s, strict keys. Times are
Unix seconds. New typed constructors only; `IdentitySigner` still signs
nothing else.

### 4.1 Member statement (device → Plus → every member)

Signed by the device's **identity key** (`IdentityRecord::account_member`).
It is the device's own consent to belong to this account, and it binds the
keys peers will use.

| Key | Value |
|---|---|
| 1 | `"mousse-account-member-v1"` |
| 2 | account id (16), from `GET /v1/account` key 6 |
| 3 | endpoint id (16) |
| 4 | Plus key (65), this endpoint's |
| 5 | identity key (65) |
| 6 | agreement key (65): a P-256 ECDH key for §8.1, new per endpoint |
| 7 | kind (0 client app, 1 computer) |
| 8 | issued at |

- The **agreement key** is separate from the Plus key and the identity key
  (key separation: the identity key may live in a Secure Enclave or
  StrongBox that only signs, `rc/native/mousse-phone-net/src/identity.rs:33-39`).
  The platform keystore where it does ECDH, else a 0600 software key in the
  state directory (as the headless keystore, phase34 B.13).
- A device posts a new statement when it links, when its agreement key
  changes, and whenever a fetched list lacks its current statement (this is
  also how it recovers after a Plus restore, §7.4).

### 4.2 Account device list (Plus → endpoints)

Signed by an **account signing key** (§4.3), never by a relay issuer key.

| Key | Value |
|---|---|
| 1 | `"mousse-plus-devices-v1"` |
| 2 | signing key id (8) |
| 3 | account id (16) |
| 4 | epoch (uint): raised by every Plus restore (§7.4) |
| 5 | sequence (uint): per account, +1 on every member change |
| 6 | issued at |
| 7 | not after: at most `ACCOUNT_LIST_MAX_LIFETIME` = 604 800 s (fixed) after issued at; Plus default 24 h |
| 8 | members: array of at most `ACCOUNT_MEMBERS_MAX` = 64 (fixed) `{1: member statement envelope (bytes), 2: platform (text 1–64)}`, in endpoint-id order |

- Only endpoints that are linked **and** have posted a statement appear.
  Unlinked endpoints and closed accounts never do.
- The platform text is Plus's, unsigned, display only. Labels stay in the
  apps.
- `(epoch, sequence)` is the **order**, compared lexicographically. Two
  lists with the same order must carry the same members (the same bytes at
  key 8); a client that sees otherwise refuses the second and reports
  `account_inconsistent`.
- Size: a member is about 340 bytes, so 64 members fit in about 23 KB (an
  answer, not a request, so `REQUEST_MAX` does not apply).

### 4.3 Account key set and the pinned root

Two levels, so an online-key theft can be recovered without an app release:

- **Account root key** (P-256): kept **offline**, never on the Plus host.
  Its public key is embedded in every helper and phone build
  (`ACCOUNT_ROOT_KEYS`, a list so a root can be replaced by a release).
  It signs only key sets.
- **Account signing keys** (P-256): online on the Plus host, sealed like
  issuer keys (`plus-server/src/issuer.rs:283-409`) but in their own table,
  under their **own** wrapping-key file. They sign only device lists.

Key set record, signed by a root key:

| Key | Value |
|---|---|
| 1 | `"mousse-plus-account-keys-v1"` |
| 2 | root key id (8) |
| 3 | generation (uint, grows) |
| 4 | signing keys: array of 1–4 SEC1 keys (65) |
| 5 | issued at |

- Each build embeds the newest key set at release time. A verifier keeps
  the highest-generation key set it has accepted (embedded or fetched) and
  replaces it only with a higher generation signed by a pinned root. A
  lower or equal generation with other keys is refused.
- **Rotation:** sign a set holding old + new; publish; switch signing to the
  new key; after `ACCOUNT_LIST_MAX_LIFETIME` sign a set without the old key.
- **Online-key theft:** sign a set without the stolen key; every verifier
  that fetches it (§5.1, on start, daily, and on any unknown key id) stops
  trusting lists from the thief at once.
- **Root theft or loss:** a release with a new `ACCOUNT_ROOT_KEYS`.
- Test and staging builds take `MOUSSE_NET_PLUS_ACCOUNT_ROOTS` (hex keys).
  A release build takes it only together with a non-default
  `MOUSSE_NET_PLUS_URL`, and the app shows that origin. Anyone who can set
  a helper's environment already controls that helper.

## 5. Plus API (minor 1)

### 5.1 Requests

| Request | Auth | Body → answer |
|---|---|---|
| `POST /v1/link/start` | none | gains `3: kind` (1.1 only). The approval page shows it (§9.3). |
| `GET /v1/account` | bearer | answer gains `6: account id (16)` |
| `POST /v1/account/member` | bearer | `{1: request id, 2: member statement envelope}` → `{}` |
| `POST /v1/account/devices` | bearer | `{1: known epoch, 2: known sequence, 3: wait (uint s, ≤ 50)}`, all optional → `{1: device list envelope}`; `Cache-Control: no-store` |
| `GET /v1/account/keys` | none | `{1: key set envelope}`; cacheable |

**`account/member` checks**, in one transaction: the signature under key 5;
key 3 and key 4 are the bearer's endpoint and Plus key; key 2 is the
bearer's account; key 7 equals the link's kind; `issued at` within skew and
later than the endpoint's stored statement; key 5 is not the identity key of
another linked endpoint, in any account (`conflict`). It stores the
statement, identity key, agreement key and kind on the endpoint row and
raises the account's sequence. A link made without a kind (at `1.0`)
may post only kind 1, so no phone gets access without the approval page
having said so. A repeat with the same request id returns
`{}` (phase34 A.2 idempotency).

**`account/devices`** answers at once when the account's order is above the
known one, or when the cached list is past half its lifetime; otherwise it
holds the request up to `wait` seconds and answers when the order changes
(an account deletion answers `unauthorized`, because tokens are deleted,
`plus-server/src/tokens.rs:300-325`). Plus signs a new list only on a
change or at half-life, and caches it per account.

### 5.2 How endpoints use it

- **Computer (helper):** long-poll loop `account/devices` with its known
  order and `wait = 50`, back-off `MOUSSE_NET_PLUS_RETRY_*` on errors.
  `MOUSSE_NET_PLUS_ACCOUNT_POLL_SECS` (default 60) applies only when the
  server answers every request at once. Online revocation is therefore
  seconds.
- **Client app (phone):** fetch on start, on foreground, on network change,
  every 15 min in foreground, and when a dial to an account computer fails.
  The phone enforces nothing; it only discovers.
- Both fetch `account/keys` on start, daily, and on an unknown signing key
  id.

### 5.3 Versioning

- Today the server accepts **exactly** `1.0` on helper routes
  (`plus-server/src/wire.rs:26-28`, `api.rs:568-571`), contrary to the plan
  (phase34 A.2: serve every minor up to the current one). Node routes
  already use exactly `1.1` (`node_wire.rs:28`).
- **Server:** every helper route accepts `1.0` and `1.1`; the new routes and
  the new link key need `1.1`. A `1.0` request never sees the new keys.
- **Helper/phone:** keep sending `1.0` on today's routes; send `1.1` on the
  new ones and on a `link/start` that carries a kind. If a `1.1` call gets
  `version` or `not_found` (unknown routes fall to `not_found`,
  `api.rs:456-457`), account access is `unsupported`: link again at `1.0`
  without a kind, keep every other Plus service, check again every 6 h and
  on `plus.refresh`.
- **Old helpers** never post a statement, so they are not in lists: phones
  do not see those computers, and the dashboard marks them "Update Mousse
  on this computer to use it from your phone". **Old phones** get no
  account access and keep pairing.

## 6. Granting on a computer

### 6.1 Verification (core, one function)

`account::verify_list(envelope, key_set, me, last, now)`, in order; any
failure fails closed:

1. Strict parse; domain; key id in the key set; raw signature.
2. `issued at ≤ now + CLOCK_SKEW_SECS`, `now < not after`, and
   `not after − issued at ≤ ACCOUNT_LIST_MAX_LIFETIME`.
3. Account id equals the stored one. The first one is stored when the
   device posts its own statement (taken from `GET /v1/account` key 6).
4. Order above `last`, or equal with identical key 8 (a refresh that only
   extends `not after`).
5. Every member: strict parse, signature under its own key 5, key 2 equal
   to the list's account id, kind 0 or 1; no repeated identity key or
   endpoint id.
6. **Self-inclusion:** a member whose identity key, endpoint id, agreement
   key and kind are this device's own.

Outcome:

| Result | Effect |
|---|---|
| valid | replace the stored list, reconcile (§6.2) |
| bad signature, unknown key, old order, malformed | ignore it; keep the stored list until its own `not after`; log a count; `account.status` shows it |
| valid but without self, or another account | **drop** the stored list and every account grant (Plus says this device is not a member) |
| same order, other members | drop, `account_inconsistent` |

### 6.2 Account grants inside the grant table

Account grants are ordinary grants in `GrantTable`
(`core/src/grants.rs:128-163`), so the accept path does not change: the
peer's TLS identity reaches `authz::decide` (`core/src/authz.rs:73`) as
today, through `ConnectionGate::open_with_limits` (`io/src/host.rs:1799`).

- `GrantSource` gains `Account { account, endpoint }` (today only `Local`,
  `grants.rs:113`).
- New `GrantTable::sync_account(members, not_after, now) -> Vec<GrantEvent>`,
  the only writer of account grants. For each **client app** member that
  is not denied and has no `Local` grant: add it, or extend its
  `expires_at`. Remove every account grant whose member left. It never
  touches a `Local` grant.
- Each account grant: role `owner`; name = the platform until the app
  labels it; `expires_at` = the list's `not after`; `authorizing_owner` =
  first 16 bytes of `SHA-256("mousse-account-owner-v1" ‖ account id)`.
- **Expiry is free:** `GrantTable::tick` already removes expired grants and
  closes their channels (`grants.rs:701-711`), so a computer that cannot
  refresh fails closed at `not after` with no new code path.
- **Removal is free:** `GrantTable::remove` already emits
  `CloseChannels{GrantRevoked}`, which closes live sessions
  (`io/src/host.rs:741`). Account grant removals go through the same revoke
  journal as local ones (`helper/src/revoke.rs:1-25`), so the slot delete
  and allow-set push (§8) are replayed after a crash.
- **Persistence:** in a new `account-grants.json` beside `grants.json`, not
  inside it, so an older helper after a downgrade ignores the file and
  simply has no account access. Rewritten only when members or `not after`
  change (about twice a day).
- **Local block wins:** "Block on this computer" is the existing denial
  (`grants.rs:620`; a denial already beats every grant). Unblock restores
  the account grant at the next reconcile.
- **Pairing wins:** pairing a device that holds an account grant replaces it
  with a `Local` one (`GrantTable::add` already replaces by identity,
  `grants.rs:352-354`). Removing that pairing lets the next reconcile add
  the account grant back.
- **Part D:** `removal::decide` refuses (`refused`) a removal naming an
  account grant: those are managed by unlinking. A removal signed by an
  account client is refused for paired grants by D.4 check 5 already, since
  the authorizing owners differ.
- **`mousse-keys`:** the host refuses the stream on an account grant; both
  sides derive the material instead (§8.1).

### 6.3 Revocation and staleness

| Event | Online computer | Computer without Plus |
|---|---|---|
| App unlinked (dashboard or `/v1/endpoint/unlink`) | next long-poll answer, seconds; sessions closed | grants expire at `not after` |
| Account deleted | long-poll and token answer `unauthorized` → helper drops the list and account grants at once | at `not after` |
| This computer unlinked | same as account deleted, for this computer | at `not after` |
| App's identity or agreement key changes | new statement, new order; old grant removed, new one added | at `not after` |
| Block on this computer | at once, local | at once, local |
| Plus restore | epoch rises; the restored list never names an unlinked endpoint (revocations replay, `mousse-plus docs/restore.md` step 2) | — |

- `unauthorized` on `/v1/token` is treated as "not linked any more": drop.
  A bad clock gives the same answer and fails closed; that computer has no
  Plus service either. Transport errors and `5xx` keep the stored list.
- **Max staleness** = the list lifetime: default 24 h, Plus setting
  `MOUSSE_PLUS_ACCOUNT_LIST_SECS`, at most 7 days (fixed). After it,
  **fail closed**: account clients lose that computer even on the LAN,
  until it reaches Plus. Paired devices are unaffected.

## 7. Threat model

### 7.1 Stated plainly

- **Account takeover = full access to every computer on the account.** By
  design: whoever can approve a link in the dashboard can link a phone.
  Mitigations sit outside the protocol: dashboard sign-in strength, a
  fresh sign-in for link approval (the unlink route already needs one in
  the last 15 min, `plus-server/src/http/device_unlink.rs:4`), and the
  "new phone" notice on every computer (§9.1).
- **Plus itself (or its operator) can grant access** to any computer that
  is linked to an account, by inserting a member it controls. It can also
  point an account phone at a computer it controls. This is the reversal.
- **Theft of an online account signing key** gives the same power until a
  new key set is fetched (§4.3). It is a separate key from the relay
  issuer keys, under a separate wrapping key, so a relay-side or issuer
  compromise does not give it; the old "stolen issuer key only costs us
  relay traffic" line (B.16) still holds for issuer keys.

### 7.2 What must still hold, and why

| Must hold | Because |
|---|---|
| Plus cannot reach a computer that is not signed in to the account | With no link there is no stored account id and no self statement; step 6 fails for every list. A computer signed in to account B checks step 3. |
| Plus cannot put a real device into another account | Every member statement is signed by that device's identity key and names its account (step 5). Plus can add only keys it holds. |
| Plus cannot make one computer trust another | Computers grant only kind 0 (§3); P3, control `account-grants-computer`. |
| A relay operator cannot | Relays see caller-key fingerprints and ciphertext only; lists never pass a relay; the peer TLS pin is checked inside. |
| A replayed or stale list cannot | Order check (step 4) against the stored order; `not after` (step 2); expiry in the grant table. |
| A restore cannot bring access back | Restored rows never include an unlinked endpoint; the epoch rises so new lists outrank old ones. |
| One account cannot reach another's devices | Steps 3 and 5; pair secrets and slots are derived per account id (§8.1). |
| Plus still cannot read directory contents | Slot keys come from ECDH between two devices' agreement keys; Plus holds only public keys. |

### 7.3 Privacy changes (`spec/privacy.md`)

Plus newly learns each linked device's identity key, agreement key and
kind. Members of an account learn each other's identity keys and
platforms. Relays still see per-pair caller keys only (§8.1), so they cannot
tell that one phone calls two computers by key.

### 7.4 Rate of revocation

Seconds while the computer is online (P2), bounded by the list lifetime when
it is not. A restore: unlinks after the backup are replayed from the
revocation log before the server opens (`restore.md` step 2), and members
added after the backup re-post their statements on their next fetch.

## 8. Discovery and connection, with no pairing secret

### 8.1 What replaces the pair secret

For a client app C and a computer H on account A, both compute the same
**account pair secret**, which Plus cannot:

```
shared = ECDH(own agreement key, other's agreement key)      // 32-byte x
pair   = HKDF-SHA256(salt = account id,
                     IKM  = shared,
                     info = "mousse-account-pair-v1" ‖ C identity ‖ H identity
                            ‖ C agreement ‖ H agreement, L = 32)
```

`pair` then feeds **B.12's existing derivations unchanged**
(`core/src/pairmail.rs:1-17`): directory slot id and slot key. One new
derivation:

| Info | Use |
|---|---|
| `mousse-account-caller-v1` | C's **caller key** for H: a P-256 scalar from 48 HKDF bytes, reduced mod n−1, plus 1 |

Both sides know the caller key, so H can list its fingerprint in its
relay allow-set before C ever connects (B.5 needs it enrolled over a live
session today, impossible on first contact). H knowing C's caller key
only lets H call itself. The keys stay per pair, as B.5 and B.16 require.

No deposit token or mail key is registered for account clients: they get
no inbox use (no Part D for them).

### 8.2 Computer side (per client member, on reconcile)

1. Derive `pair` and the caller key; store them as the grant's relay entry
   (the same store as pairing's, `helper/src/app/relay_store.rs:13-16`).
2. Push the new allow-set to every relay in the manifest (B.5; the
   256-caller limit applies to paired and account callers together).
3. Write the directory slot `{nonce, AEAD(manifest envelope ‖ inbox id)}`,
   the same writer as pairing's (`helper/src/engine/mailbox.rs:244-300`).
4. When the member leaves: the revoke journal deletes the slot and pushes
   the allow-set without it (`mailbox.rs:315`).

### 8.3 Client side (per computer member)

The phone checks each list with the same `verify_list` (§6.1, with kind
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

**Race on first contact:** if C dials before H has reconciled, the relay
answers `UNREACHABLE` or TLS is refused; C retries with back-off. With the
long-poll this lasts seconds.

## 9. Coexistence with pairing, and UI

### 9.1 Model

- Pairing, self-hosted relays, Pair with IP and "remove on all my hosts"
  are unchanged (P6). Plus stays optional for them.
- One grant per identity: a device both paired and on the account holds
  its `Local` grant; unlinking it leaves the pairing (owner question 2).
- Account grants are never created for kind 1, so computer-to-computer
  access exists only through pairing.

### 9.2 Helper control API (app channel)

- Feature `account-access` in the hello reply's `features` (proto stays
  1.2, `helper/src/app/mod.rs:91`); the desktop checks it with `has()`.
- New ops: `account.status` → `{state: off|unsupported|active|stale|dropped,
  account, order, notAfter, error?}`; `account.devices` → members with
  kind, platform, identity, connected, blocked, paired.
- `grants.list` / `peers.list` rows gain `source: 'paired'|'account'`.
- Events: `account` (status or members changed), `account.joined` (a new
  client app appeared; drives the notice).
- `grant.remove` on an account grant answers `managed_by_account`;
  blocking uses the existing deny op.

### 9.3 What users see

- **Desktop, Settings → Devices** (`EngineDevicesSection.tsx`): after the
  Plus group, a **"Phones on your Plus account"** group: platform or label,
  status, "Full access from your Plus account", menu **Block on this
  computer** / **Manage in dashboard**. The paired list stays as is; a
  device that is also on the account shows "Also on your account".
  A non-blocking notice when a client joins: "A phone (Android) joined your
  Plus account and can use this computer." Never a prompt.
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

## 10. Failure modes per seam

| Seam | Failure | Behaviour | User sees |
|---|---|---|---|
| helper ↔ Plus | unreachable, 5xx, timeout | keep list until `not after`; back-off | nothing until stale; then "Can't reach Mousse Plus; phones on your account can't connect" |
| | `unauthorized` | drop list and account grants | "Signed out of Mousse Plus" |
| | `version` / `not_found` on 1.1 | `unsupported`; other Plus services stay | "Your Plus server doesn't support account access yet" |
| | `conflict` on `account/member` (identity key on another linked endpoint) | stop; no account access | "This device is linked to another Plus account" |
| | `quota` (over 64 members) | not listed | dashboard says the limit |
| verify | any §6.1 failure | §6.1 table | `account.status.error` |
| reconcile | crash midway | revoke journal replays slot/allow-set work; grants file written atomically | nothing |
| | directory `quota` | no slot for that client; LAN and known routes only; retried on the next reconcile | row: "Not reachable away from home (slot limit)" |
| | over 256 relay callers | no relay entry for the newest | row: "Not reachable through the relay (limit 256)" (as B.5) |
| phone ↔ Plus | list fetch fails | keep last list for discovery only | computers marked offline |
| phone ↔ computer | race before reconcile | retry with back-off | "Connecting…" |
| keys | agreement key lost (keystore reset) | new key, new statement, new pair secret; old slot deleted by host on reconcile | brief reconnect |
| Plus restore | epoch up, recent statements lost | devices re-post when absent | brief reconnect |
| key set | unknown signing key id | fetch `account/keys`, then verify again once | nothing |

## 11. Changes per repo

**net (mousse-net)**

- core `account.rs`: records 4.1–4.3, `verify_list`, `verify_key_set`,
  order, `pair_secret`, `caller_key`; `IdentityRecord::account_member`;
  vectors `account.json`.
- core `grants.rs`: `GrantSource::Account`, `sync_account`,
  `managed_by_account`; `removal.rs` refuses account grants.
- shared Plus client crate (the in-flight extraction of
  `helper/src/plus/{proto,http,client}.rs`): the 1.1 requests, the version
  rule of §5.3, `account/keys`.
- helper `plus/account.rs`: state `account.json` (key set, account id,
  order, list), agreement key, statement post, long-poll, reconcile,
  `account-grants.json`, relay entries and slots per client, app ops and
  feature; comments at `client.rs:8-9` and `pairmail.rs:15-17` updated.
- `checks/account.toml` and controls (§12).
- Docs: this file; phase34 amendments (done on this branch);
  `docs/limits.md` (`MOUSSE_NET_PLUS_URL` note, `MOUSSE_NET_PLUS_ACCOUNT_*`);
  `spec/privacy.md`, `spec/threat-model.md`.

**plus (mousse-plus)**

- Version rule: helper routes accept 1.0 and 1.1.
- Migration: `endpoints` gains `kind`, `identity_key` (unique among linked
  rows), `agreement_key`, `member_statement`; `links` gains `kind`;
  `accounts` gains `device_seq`; new singleton `plus.account_epoch`
  (raised like `issuer_pin_generation`, `0014`, and by restore);
  `plus.account_keys` + `plus.account_key_sets`.
- `unlink_in` and `close_account_in` (`unlink.rs:98-158`, `404-485`) raise
  `device_seq` in their transaction and wake long-polls after commit.
- Routes of §5.1; contract tests; `plus-admin account-keys
  {init,pending,activate,publish-set}`. Restore **keeps** account keys
  (unlike `issuer::replace_all`) and raises the epoch.
- `plus-web`: approval-page copy by kind, devices kind and statement
  state, unlink copy. `docs/plus-plan.md` "Plus may never" amended to match
  phase34 A.1.

**desktop (mousse):** bump the helper; `account-access` feature; the
"Phones on your Plus account" group, block, notice; `source` on rows.

**phone (mousse-client):** bump `mousse-phone-net` from `c9d71d6` (desktop
and phone move together, as its `Cargo.toml` asks) onto the shared Plus
crate; `plusLinkStart/Status/Cancel` (PR #176's contract,
`src/net/engine/contract.ts:192-194`) with kind 0; statement post; list
fetch and verify; account peers, slot read, derived caller keys,
`account` dial approval; `listComputers` rows gain `source`; UI sections.
The web build (no engine) is out of scope.

## 12. Tests and must-fail controls

Every control follows `checks/README.md:55-64` (`mousse_control` cfg,
declared in the root `Cargo.toml:26`); the check passes only if the
control build fails its tests.

| Control | Breaks | Caught by |
|---|---|---|
| `account-any-signer` | list signature not checked | vectors; check cell "forged list" |
| `account-unrooted-keys` | key set accepted without a root signature | vectors |
| `account-foreign-account` | step 3 skipped | cell "account B list on A computer" |
| `account-skip-self` | step 6 skipped | cell "unlinked computer still grants" |
| `account-member-unsigned` | step 5 signature skipped | vectors |
| `account-old-order` | step 4 skipped | cell "replayed list after unlink" |
| `account-ignore-expiry` | `expires_at` not set on account grants | cell "Plus unreachable past not after" |
| `account-grants-computer` | kind 1 members get grants | cell "second computer" (P3) |
| `account-keep-removed` | reconcile does not remove leavers | cell "unlink closes session" (P2) |
| `account-replaces-paired` | `sync_account` overwrites a `Local` grant | unit test |
| `account-shared-caller-key` | one caller key for every computer | unit test (two computers, two fingerprints) |
| `account-slot-kept` | slot not deleted on leave | cell "unlink deletes slot" |

Check cells (`checks/account.toml`, Plus double and a local relay, loopback
only, no real accounts, phase34 Decision 9): P1 to P6 each, plus account
deletion, Plus restore (epoch jump, statements re-posted), key rotation and
key-set revocation, `unsupported` server, block/unblock, pair-then-unlink.

## 13. Rejected alternatives

- **Device-rooted roster** (legacy Mousse ID: one computer is the
  authority and approves phones, `rc/src/connection/types.ts:44-55`).
  Needs an Allow step, which the owner ruled out.
- **Sign lists with the relay issuer key.** One theft would give both
  relay forwarding and full access; and restores replace issuer keys
  (`issuer::replace_all`), which helpers could not follow without a root.
- **Identity keys kept from Plus**, with a binding exchanged after TLS.
  The host decides at the TLS gate by identity, and the phone needs the
  pin before dialling; it adds a round trip and a new stream for no gain,
  since Plus is trusted for membership anyway.
- **Publish one caller key per device** in the statement. Simpler, but a
  relay could see one phone call several computers by key (against B.16).
- **Polling only (60 s).** Misses "immediately" and "promptly" by up to a
  minute; kept only as the fallback.
- **Store account grants in `grants.json`.** A downgraded helper would fail
  to read it.

## 14. Slices (ordered; each ships alone)

| # | Repo | Slice | Size | Proves |
|---|---|---|---|---|
| 1 | net | Docs (this branch) | XS | owner sign-off |
| 2 | net | core `account.rs`: records, verify, order, derivations, vectors, first 6 controls | M | vectors + controls |
| 3 | plus | version rule 1.0/1.1 on helper routes | XS | contract test: 1.1 on `/v1/token` served |
| 4 | plus | migration, account keys + epoch + `plus-admin`, restore keeps keys | M | restore test: epoch rises, keys kept |
| 5 | plus | routes §5.1 incl. long-poll; seq bump in unlink/close | M | contract tests: order, wake on unlink, `conflict` |
| 6 | net | shared Plus crate gains 1.1 requests; Plus double gains them | S | double contract tests (after the extraction lands) |
| 7 | net | helper `account.rs` + `GrantSource::Account` + `account-grants.json` + app ops; behind `MOUSSE_NET_PLUS_ACCOUNT=0` default off | L | cells P2, P4, P5; controls 7–10 |
| 8 | net | helper provisioning: caller keys, allow-set, slots | M | cell P1 with a simulated client; controls 11–12 |
| 9 | phone | engine bump, Plus link bridge, statement, list, account peers, dial | L | P1 on device against the double |
| 10 | plus-web | approval copy, devices kind, unlink copy | S | screenshots |
| 11 | desktop | Devices group, block, notice | M | screenshots |
| 12 | phone | UI sections after sign-in | S/M | screenshots |
| 13 | all | turn the flag on; privacy and threat-model docs | XS | `checks/account.toml` green |

Order: 2 ∥ 3 → 4 → 5 ∥ 6 → 7 → 8 → 9 ∥ 10 ∥ 11 → 12 → 13. Slice 6
waits for the Plus-client extraction already in progress; slices 2–5 do not.

## 15. Owner questions

1. **Offline bound.** A computer that cannot reach Plus honours account
   phones until the list's `not after`, then fails closed even on the LAN.
   Recommended: **24 h**. (1 h: faster offline revocation, more outages;
   7 days: the fixed maximum.)
2. **A phone both paired and on the account.** Recommended: **unlink ends
   only the account access; the pairing stays** and shows "Also on your
   account". (Alternative: unlink also removes the pairing.)
3. **New-phone notice on computers.** Recommended: **yes**, non-blocking,
   so a takeover is visible.
4. **Account root key custody.** Recommended: an offline hardware key held
   by the owner, with a sealed backup; it signs only key sets (a few times
   a year).
