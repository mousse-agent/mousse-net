//! Must-fail controls at build time: a throwaway crate with the real
//! `crates/control_build.rs` prints the control it was built with.

use std::path::{Path, PathBuf};
use std::process::Command;

struct Crate(PathBuf);

impl Drop for Crate {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Crate {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("mousse-controls-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("crates/x/src")).unwrap();
        let ours = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        for (from, to) in [
            ("control_build.rs", "crates/control_build.rs"),
            ("mousse-net-core/build.rs", "crates/x/build.rs"),
        ] {
            std::fs::copy(ours.join(from), dir.join(to)).unwrap();
        }
        for (path, text) in [
            (
                "Cargo.toml",
                r#"[workspace]
resolver = "2"
members = ["crates/x"]
[workspace.lints.rust]
unexpected_cfgs = { level = "warn", check-cfg = ['cfg(mousse_control, values("one", "two"))'] }
[profile.shipped]
inherits = "release"
debug-assertions = true
"#,
            ),
            (
                "crates/x/Cargo.toml",
                "[package]\nname = \"x\"\nedition = \"2021\"\n[lints]\nworkspace = true\n",
            ),
            (
                "crates/x/src/main.rs",
                r#"include!(concat!(env!("OUT_DIR"), "/control_guard.rs"));
fn main() {
    print!("{}{}", cfg!(mousse_control = "one") as u8, cfg!(mousse_control = "two") as u8);
}
"#,
            ),
        ] {
            std::fs::write(dir.join(path), text).unwrap();
        }
        Crate(dir)
    }

    /// Stdout, or stderr if cargo failed.
    fn cargo(&self, args: &[&str], env: &[(&str, &str)]) -> Result<String, String> {
        let out = Command::new(env!("CARGO"))
            .current_dir(&self.0)
            .env_remove("RUSTFLAGS")
            .env_remove("MOUSSE_CONTROL")
            .env("CARGO_TARGET_DIR", self.0.join("target"))
            .args(args)
            .envs(env.iter().copied())
            .output()
            .unwrap();
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).into_owned())
        }
    }
}

#[test]
fn a_control_is_built_in_or_the_build_stops() {
    let x = Crate::new();
    let one = "--cfg mousse_control=\"one\"";
    // One build folder goes from control to control and back.
    for (env, printed) in [
        (vec![], "00"),
        (vec![("MOUSSE_CONTROL", "one")], "10"),
        (vec![("MOUSSE_CONTROL", "two")], "01"),
        (vec![], "00"),
        (vec![("RUSTFLAGS", one)], "10"),
        (vec![], "00"),
    ] {
        assert_eq!(x.cargo(&["run"], &env).as_deref(), Ok(printed), "{env:?}");
    }
    let refused = |args: &[&str], env: &[(&str, &str)], why: &str| {
        let error = x.cargo(args, env).expect_err("it built");
        assert!(error.contains(why), "{args:?} {env:?}: {error}");
    };
    let typo = "--cfg mousse_control=\"oen\"";
    for env in [
        ("MOUSSE_CONTROL", "oen"),
        ("MOUSSE_CONTROL", ""),
        ("RUSTFLAGS", typo),
    ] {
        refused(&["build"], &[env], "does not exist");
    }
    let both = [("MOUSSE_CONTROL", "two"), ("RUSTFLAGS", one)];
    refused(&["build"], &both, "name different");
    for profile in ["release", "shipped"] {
        for env in [("MOUSSE_CONTROL", "one"), ("RUSTFLAGS", one)] {
            refused(&["build", "--profile", profile], &[env], "not allowed");
        }
    }
    // Which no build script sees, so `--version` would say `control none`.
    for profile in ["release", "shipped", "dev"] {
        let args = ["rustc", "-p", "x", "--profile", profile, "--", "--cfg"];
        let args = [&args[..], &["mousse_control=\"one\""]].concat();
        refused(&args, &[], "plants a bug");
    }
}
