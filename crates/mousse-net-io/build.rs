//! Refuses a release build with a must-fail control (spec/vectors/README.md,
//! "Must-fail controls"). The `compile_error!` in the crate only sees
//! `debug_assertions`, which a release profile can turn on; this sees the
//! profile itself. Profiles that inherit from `release` report `release`.
//!
//! It stops a build early when the control is in the global `RUSTFLAGS`, and
//! always passes the profile to the crate as `MOUSSE_BUILD_PROFILE`. The
//! crate refuses `release` at compile time itself, which also catches flags
//! given to that crate alone (`cargo rustc -- --cfg ...`).

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=RUSTFLAGS");
    println!("cargo:rerun-if-env-changed=CARGO_ENCODED_RUSTFLAGS");
    let from_cfg = std::env::var("CARGO_CFG_MOUSSE_CONTROL").ok();
    let from_flags = std::env::var("CARGO_ENCODED_RUSTFLAGS")
        .unwrap_or_default()
        .contains("mousse_control");
    let profile = std::env::var("PROFILE").unwrap_or_else(|_| "debug".into());
    println!("cargo:rustc-env=MOUSSE_BUILD_PROFILE={profile}");
    // Test hooks (environment variables only tests set) are compiled in
    // only outside the release profile, even when it turns on debug
    // assertions.
    println!("cargo:rustc-check-cfg=cfg(mousse_test_hooks)");
    if profile != "release" && std::env::var_os("CARGO_CFG_DEBUG_ASSERTIONS").is_some() {
        println!("cargo:rustc-cfg=mousse_test_hooks");
    }
    // `native_keystore`: the `os-keystore` feature on a system whose OS
    // keystore keyring (or the Keychain) actually reaches. On Android and
    // iOS keyring has no backend and keeps secrets in memory only, so those
    // builds report no OS keystore and keystore-or-file uses its file.
    println!("cargo:rustc-check-cfg=cfg(native_keystore)");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if std::env::var_os("CARGO_FEATURE_OS_KEYSTORE").is_some()
        && !matches!(target_os.as_str(), "android" | "ios")
    {
        println!("cargo:rustc-cfg=native_keystore");
    }
    if profile == "release" && (from_cfg.is_some() || from_flags) {
        eprintln!(
            "error: mousse_control ({}) plants a bug for tests; it is not allowed in release builds",
            from_cfg.as_deref().unwrap_or("set in RUSTFLAGS")
        );
        std::process::exit(1);
    }
}
