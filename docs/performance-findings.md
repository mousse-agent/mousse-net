# Performance and build cost: findings, 23 December 2026

What was measured, what was changed, and what to do next. Numbers come from one busy Linux PC, mostly from single runs: trust large gaps, not small ones. "Read" means found by reading the code and not proven.

## Open draft pull requests

| PR | Change | Result | Before merging |
|---|---|---|---|
| #196 | CI without the `target` cache or duplicate runs | Restoring the cache took 257 s (median); a build from nothing takes 117–145 s | A green full run |
| #197 | An idle hosted relay tells the app once a minute | 180 events become 3 in 3 minutes | Full helper tests |
| #198 | The helper log counts repeated lines | 465 KB becomes 190 KB over 44 hours (calculated) | Decide if it is worth about 230 lines of code |
| #199 | DATA frames are built straight from the send queue | 16 KiB send step: 12.4 µs becomes 0.7 µs | Tests of the other crates |
| #200 | Must-fail controls no longer rebuild outside libraries | Per control: 251 crates become 6, about 770 MB less in the build folder | Run the other controls: 1 of 285 has run |
| #201 | A dev profile with less debug info | Full test build: 15.1 GB written becomes 4.7 GB | Clippy, macOS and Windows builds |

## Branches without a pull request

- `perf/relay-runtime`: a relay load generator, plus forwarding changes that were never compiled. Forwarded ciphertext is no longer wiped from memory there; decide whether that is acceptable.
- `perf/mux-receive-and-ready-list` (on top of #199): reads frames in place and keeps a list of ready streams. Never compiled.
- `ci/parallel-test-files`: a runner for several test files at once. Its `ci.yml` only measures and must not be merged.

## Next, in order

1. **Streams refused on a live helper.** About one refusal every 3 s with 9 of 32 streams open, because the 8 MiB receive budget was full. Read: grown stream windows take the room that new streams need (`mux/mod.rs`, `release_at`). See #189. Waits for the open stack.
2. **The helper rebuilds when nothing changed.** One repeat test build wrote 1.86 GB and used 110 s of CPU. Likely cause, not isolated: `mousse-helper/build.rs` watches the Git `refs` folder that all worktrees share. Watch only this worktree's `HEAD`, the ref it points to and `packed-refs`; run `git --no-optional-locks status`. The build id must stay truthful.
3. **The relay slows down with idle connections.** One busy pair: 1,304 MB/s alone, 141 MB/s beside 2,000 idle circuits, with 8 times the CPU per GB. Read: `Relay::fire` and `next_wake` in net-core `relay/machine.rs` scan every connection for each message, under one lock.
4. **Possible relay connection leak.** Read: if one side dies with messages queued, the other side's reader can wait for ever and stay outside the connection limit. Write a failing test first.
5. **Unstable tests.** 33 of the last 100 CI runs failed, often while the same commit passed in a second run. `a_removal_is_not_done_while_the_saved_grants_still_let_the_device_in` caused 9 (it is in the open stack). #169, read: the test times a wait with a finer clock than the relay uses.
6. **Smaller test builds.** No debug info in `[profile.test]`: about 1.5 GB less per full build (estimate). Merging the 42 helper test files: about 1.2 GB (estimate), after the stack. `app_ws` and `punch_minor6` set process-wide variables and need their own process.
7. **Split CI tests into a helper job and a job for the rest.** Safer than running files side by side: `app_check` slowed from 43 s to 178 s when it shared a machine.

## Measured and not worth doing now

- Larger QUIC windows, fewer ACKs, a higher MTU limit: no clear gain.
- Running the frame writer inside the connection task: TLS bulk rose from about 400 to 610 MiB/s, but a small message during bulk took 246 µs instead of 96 on TLS, and 1,571 µs instead of 279 on QUIC. It needs a fairness fix first.
- Two worker threads instead of 24: about 30% less CPU for QUIC bulk, but small messages during bulk took about twice as long.
- A dependencies-only CI cache: saves 40–50 s before its own restore time.

## Not measured

Two real helper processes connected to each other, and the gain of #199 on a real connection.
