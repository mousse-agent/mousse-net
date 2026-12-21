# Current production Plus contract samples

This directory holds the contract of **what production Plus serves right now**, not a historical archive.

| File | Endpoint | Deployed Plus commit |
|---|---|---|
| `relays-v1.cbor` | `GET /v1/relays` | `fe4306d` |

## Where `relays-v1.cbor` came from

Exact 312-byte canonical CBOR response body from `mousse-net@1c1c7b2~1:spec/vectors/plus.json` (`fleet.body`), matching what `mousse-plus` `fe4306d` emits in `plus-server/src/api/fleet.rs`:

- Normal relay entry: keys `1` (65-byte identity key), `2` (region), `3` (endpoint array); key `4` is omitted.
- Busy relay entry: adds key `4 = 1`.
- Full relay entry: adds key `4 = 2` and key `5 = 1`.

## Updating

Whenever production Plus deploys a new version that changes a response shape:

1. Replace the sample file with the new deployed response shape and delete the old one.
2. Update `VERSION` to the deployed `mousse-plus` commit SHA or release version it matches.
3. Update the table above.

CI runs `tools/check-contract-samples.sh` on pull requests and fails if any sample file under `spec/contract/<service>/` changes without also changing that directory's `VERSION`.
