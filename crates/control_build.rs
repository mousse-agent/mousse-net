//! Must-fail controls at build time, shared by the build scripts of every
//! crate that has one (spec/vectors/README.md, "Must-fail controls").
//!
//! `MOUSSE_CONTROL=<name>` builds with the control `<name>`: each build
//! script turns it into `--cfg mousse_control="<name>"` for its own crate.
//! Only this repository's crates are built again; libraries from outside are
//! not, which `RUSTFLAGS` cannot do. `RUSTFLAGS='--cfg mousse_control="..."'`
//! still works and is held to the same rules:
//!
//! - A name that is not in the list in the workspace `Cargo.toml`
//!   (`unexpected_cfgs`) stops the build. A control that does nothing would
//!   make its check prove nothing.
//! - A release profile refuses every control, even with debug assertions on.
//!   Profiles that inherit from `release` report `release`.
//! - `cargo rustc -- --cfg mousse_control="..."` reaches one crate without
//!   its build script knowing. `control_guard.rs`, written here and included
//!   by each crate root, stops that build: `--version` would otherwise say
//!   `control none`. (A misspelled name given this way changes nothing and
//!   cannot be seen; use `MOUSSE_CONTROL`.)
//!
//! Cargo runs the build scripts again when `MOUSSE_CONTROL` changes, so one
//! build folder can go from control to control and back. Every control uses
//! the same file names there, so a second build must wait until the first
//! one's tests have ended, or use its own folder.

use std::path::Path;

/// Where the names are listed, from a crate's own folder.
const LIST: &str = "../../Cargo.toml";

/// Apply the control asked for, if any, to the crate being built, and stop
/// the build if it is not allowed. Returns the control's name.
///
/// Passes the profile on as `MOUSSE_BUILD_PROFILE`, for the crate's own
/// check against release builds.
pub fn apply() -> Option<String> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../control_build.rs");
    println!("cargo:rerun-if-changed={LIST}");
    println!("cargo:rerun-if-env-changed=MOUSSE_CONTROL");
    println!("cargo:rerun-if-env-changed=RUSTFLAGS");
    println!("cargo:rerun-if-env-changed=CARGO_ENCODED_RUSTFLAGS");
    let profile = std::env::var("PROFILE").unwrap_or_else(|_| "debug".into());
    println!("cargo:rustc-env=MOUSSE_BUILD_PROFILE={profile}");

    let asked = std::env::var_os("MOUSSE_CONTROL").map(|v| v.to_string_lossy().into_owned());
    let from_cfg = std::env::var("CARGO_CFG_MOUSSE_CONTROL").ok();
    let in_flags = std::env::var("CARGO_ENCODED_RUSTFLAGS")
        .unwrap_or_default()
        .contains("mousse_control");
    if profile == "release" && (asked.is_some() || from_cfg.is_some() || in_flags) {
        stop(&format!(
            "mousse_control ({}) plants a bug for tests; it is not allowed in release builds",
            asked
                .or(from_cfg)
                .unwrap_or_else(|| "set in RUSTFLAGS".into())
        ));
    }

    let list = std::fs::read_to_string(LIST)
        .map_err(|e| e.to_string())
        .and_then(|text| names(&text))
        .unwrap_or_else(|e| stop(&format!("the list of must-fail controls in {LIST}: {e}")));
    let control = select(asked.as_deref(), from_cfg.as_deref(), &list).unwrap_or_else(|e| stop(&e));
    if let Some(name) = &asked {
        println!("cargo:rustc-cfg=mousse_control=\"{name}\"");
    }
    let out = std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR");
    std::fs::write(
        Path::new(&out).join("control_guard.rs"),
        guard(control.as_deref(), &list),
    )
    .expect("write control_guard.rs");
    control
}

fn stop(why: &str) -> ! {
    eprintln!("error: {why}");
    std::process::exit(1);
}

/// The control names in the workspace manifest's `check-cfg` list.
pub fn names(manifest: &str) -> Result<Vec<String>, String> {
    let values = manifest
        .split_once("cfg(mousse_control, values(")
        .and_then(|(_, rest)| rest.split_once(')'))
        .map(|(values, _)| values)
        .ok_or("no `cfg(mousse_control, values(...))`")?;
    values
        .split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|v| {
            v.strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .filter(|n| {
                    !n.is_empty()
                        && n.bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                })
                .map(str::to_owned)
                .ok_or_else(|| format!("{v} is not a quoted control name"))
        })
        .collect()
}

/// The control to build with: `asked` is `MOUSSE_CONTROL`, `from_cfg` what
/// rustc's own flags set (cargo joins several values with commas).
pub fn select(
    asked: Option<&str>,
    from_cfg: Option<&str>,
    list: &[String],
) -> Result<Option<String>, String> {
    let known = |name: &str, source: &str| {
        if list.iter().any(|n| n == name) {
            Ok(())
        } else {
            Err(format!(
                "{source} names the must-fail control {name:?}, which does not exist; the names are in the workspace Cargo.toml (unset it to build without a control)"
            ))
        }
    };
    if let Some(name) = asked {
        known(name, "MOUSSE_CONTROL")?;
    }
    if let Some(flags) = from_cfg {
        for name in flags.split(',') {
            known(name, "RUSTFLAGS")?;
        }
    }
    match (asked, from_cfg) {
        (Some(a), Some(f)) if a != f => Err(format!(
            "MOUSSE_CONTROL is {a:?} but RUSTFLAGS sets mousse_control to {f:?}; use one of them"
        )),
        (a, f) => Ok(a.or(f).map(str::to_owned)),
    }
}

/// Code for the crate root that refuses a control the build script did not
/// select, and the selected one without debug assertions.
pub fn guard(control: Option<&str>, list: &[String]) -> String {
    let selected: Vec<&str> = control.map(|c| c.split(',').collect()).unwrap_or_default();
    let mut code = String::new();
    for name in list {
        let (when, why) = if selected.contains(&name.as_str()) {
            (
                format!("all(not(debug_assertions), mousse_control = \"{name}\")"),
                "mousse_control plants a bug for tests; it needs a debug build",
            )
        } else {
            (
                format!("mousse_control = \"{name}\""),
                "this crate got a mousse_control its build script did not set; use MOUSSE_CONTROL=<name> in a debug build (a release build refuses every control)",
            )
        };
        code += &format!("#[cfg({when})]\ncompile_error!(\"{why}\");\n");
    }
    code
}
