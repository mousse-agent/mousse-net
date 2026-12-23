//! Must-fail controls (spec/vectors/README.md), for the build scripts of the
//! crates that have some. `MOUSSE_CONTROL=<name>` sets `mousse_control` for
//! our own crates only, so outside libraries are not compiled again, as they
//! are with `RUSTFLAGS='--cfg mousse_control="<name>"'` (which still works).
//!
//! Every control builds to the same file names, so builds that run at the
//! same time need a build folder each.

/// Sets the control asked for and returns its name. Stops the build if the
/// name is not in the workspace `Cargo.toml` (a control that does nothing
/// proves nothing) or the profile is, or inherits from, `release`.
pub fn apply() -> Option<String> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../control_build.rs");
    println!("cargo:rerun-if-changed=../../Cargo.toml");
    println!("cargo:rerun-if-env-changed=MOUSSE_CONTROL");
    println!("cargo:rerun-if-env-changed=RUSTFLAGS");
    println!("cargo:rerun-if-env-changed=CARGO_ENCODED_RUSTFLAGS");
    let profile = std::env::var("PROFILE").unwrap_or_else(|_| "debug".into());
    println!("cargo:rustc-env=MOUSSE_BUILD_PROFILE={profile}");

    let asked = std::env::var_os("MOUSSE_CONTROL").map(|v| v.to_string_lossy().into_owned());
    let from_flags = std::env::var("CARGO_CFG_MOUSSE_CONTROL").ok();
    if asked.is_some() && from_flags.is_some() && asked != from_flags {
        stop("MOUSSE_CONTROL and RUSTFLAGS name different must-fail controls");
    }
    let control = asked.or(from_flags);
    let manifest = std::fs::read_to_string("../../Cargo.toml").unwrap_or_default();
    let names: Vec<&str> = manifest
        .split_once("cfg(mousse_control, values(")
        .and_then(|(_, rest)| rest.split_once(')'))
        .map(|(values, _)| values.split('"').skip(1).step_by(2).collect())
        .unwrap_or_else(|| stop("no list of must-fail controls in the workspace Cargo.toml"));
    if let Some(name) = &control {
        if !names.contains(&name.as_str()) {
            stop(&format!(
                "the must-fail control {name:?} does not exist; the names are in the workspace Cargo.toml"
            ));
        }
        if profile == "release" {
            stop(&format!(
                "mousse_control ({name}) plants a bug for tests; it is not allowed in release builds"
            ));
        }
        println!("cargo:rustc-cfg=mousse_control=\"{name}\"");
    }

    // `cargo rustc -- --cfg` reaches one crate without this script seeing
    // it. The crate root includes this file, which refuses such a build.
    let mut guard = String::new();
    for name in names {
        let cfg = format!("mousse_control = \"{name}\"");
        let refused = if control.as_deref() == Some(name) {
            format!("all(not(debug_assertions), {cfg})")
        } else {
            cfg
        };
        guard += &format!(
            "#[cfg({refused})]\ncompile_error!(\"mousse_control plants a bug for tests; set it with MOUSSE_CONTROL, in a debug build\");\n"
        );
    }
    let out = std::env::var("OUT_DIR").expect("cargo sets OUT_DIR");
    std::fs::write(format!("{out}/control_guard.rs"), guard).expect("write control_guard.rs");
    control
}

fn stop(why: &str) -> ! {
    eprintln!("error: {why}");
    std::process::exit(1);
}
