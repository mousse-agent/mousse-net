# Turning account access on

Account trust (`docs/account-trust-design.md`) lets the client apps on a
computer's Mousse Plus account in with full access, with no pairing. It is
**off by default** on both sides, and stays off until an app turns it on
as below. Nothing turns it on by itself.

## Computer (the helper)

Set this in the helper's environment, as the desktop app launches
`mousse-helper serve`:

```
MOUSSE_NET_ACCOUNT_ACCESS=1
```

- `0` (the default) or unset: off. No account task runs, no account
  grant is given, and the helper links to Plus as before.
- `1`: on. The helper links to Plus as a computer (link kind 1), posts its
  member statement, follows the account's signed device list, gives each
  listed client app a full-access grant with no pairing, and lists each
  one's per-pair caller key at its hosted relays with a directory slot.
  Grants end on unlink, account close, a replaced key chain, and when the
  list runs out (24 h at most, then fail closed).
- **Check that it took effect:** the `hello` reply's `features` contains
  `account-access`, and the `account.status` op answers a state other than
  `off`. A Plus that does not serve account trust answers `unsupported`.
- Its state is `account.json` in the endpoint folder.
- Tuning (rarely needed): `MOUSSE_NET_PLUS_ACCOUNT_POLL_SECS` and
  `MOUSSE_NET_PLUS_ACCOUNT_UNSUPPORTED_SECS` (`docs/limits.md`).

## Client app (the phone engine)

In the engine's `Cargo.toml`, enable the feature on the shared Plus
client, at a mousse-net revision that has it:

```toml
mousse-plus-client = { git = "https://github.com/mousse-agent/mousse-net", rev = "<rev>", features = ["account-access"] }
```

Then, in the engine:

1. Before `Plus::link_start`, link as a client app:
   `plus.set_link_kind(AccountKind::ClientApp.code())` (link kind 0).
2. Open the account client for that link:
   `AccountClient::open(plus, dir, identity, agreement, clock, limits)`.
   `identity` is the device's identity key (the one it dials with) and
   `agreement` its account agreement key; the app keeps both. The client's
   state is `account-client.json` in `dir`.
3. `AccountClient::sync()` posts the device's statement and returns the
   verified account (`AccountView`), with its computers.
4. `AccountClient::computer(&view, &identity)` returns a `ComputerAccess`
   for one computer: `dial(&caller, within)` reaches it through its hosted
   relay, or the engine uses `pin()`, `routes()` and `caller_key()` with
   its own route handling.
5. Call `sync()` again before the view's `not_after`, and stop using a
   `ComputerAccess` after its `not_after`.

Without the feature the module is not built; without
`MOUSSE_NET_ACCOUNT_ACCESS=1` on the computer the phone gets no grant and
no relay entry, whatever it posts.

## Default

The defaults do not change: account access is opt-in on the computer
(`MOUSSE_NET_ACCOUNT_ACCESS`) and in the client engine (the
`account-access` feature). Flipping a default is a separate decision.
