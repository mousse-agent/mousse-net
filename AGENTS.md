# Contributing notes

- Design and phases: `docs/PLAN.md`. Wire spec and test vectors: `spec/`. The spec is normative; code follows it.
- `crates/mousse-net-core` does no I/O. Randomness and time are passed in, so `mousse-sim` can replay any run from a seed. It must build for `wasm32-unknown-unknown`.
- Crypto dependencies are pinned with `=`. Parsing of untrusted input returns typed errors; no `unwrap()` on it. Secrets are zeroized and never logged.
- Every security check in `mousse-check` ships with a must-fail control. A test must be able to fail.
- Before a PR: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace`, and `cargo check -p mousse-net-core --target wasm32-unknown-unknown`.
- Tracking issue: mousse-agent/mousse#1510.
- Keep Rust builds small and bounded across worktrees: pass `CARGO_INCREMENTAL=0` for one-shot test or review builds, and use `CARGO_PROFILE_RELEASE_LTO=thin` and `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16` for local release builds (leaving full LTO for packaging). Never share a build folder between worktrees (`build.build-dir`, `CARGO_BUILD_BUILD_DIR` or `CARGO_TARGET_DIR`): Cargo treats two worktrees of one repository as the same build, so one can silently run the other's code. Cap `build.jobs` in `~/.cargo/config.toml`; use a separate `CARGO_TARGET_DIR` only for incompatible `RUSTFLAGS`.
- Build with a must-fail control as `MOUSSE_CONTROL=<name> cargo test ...` (debug builds only), not with `RUSTFLAGS`, which compiles every outside library again. The names are in the workspace `Cargo.toml`. Runs with and without controls can share a build folder one after another; two at the same time need a folder each.
