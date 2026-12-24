//! Applies the must-fail control asked for, if any, and refuses it in a
//! release build: `../control_build.rs`.

#[path = "../control_build.rs"]
mod control_build;

fn main() {
    control_build::apply();
    let profile = std::env::var("PROFILE").unwrap_or_else(|_| "debug".into());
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
}
