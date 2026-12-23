//! Must-fail controls at build time (`crates/control_build.rs`): the names
//! in the manifests exist, and in a small workspace with the real build
//! script a control reaches our crates, a misspelled one stops the build and
//! a release build refuses every one.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use mousse_check::manifest::Manifest;
use mousse_check::runner::{control_env, CONTROL_ENV};

#[allow(dead_code)]
#[path = "../../control_build.rs"]
mod control_build;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn every_control_a_manifest_builds_with_exists() {
    let list =
        control_build::names(&std::fs::read_to_string(root().join("Cargo.toml")).unwrap()).unwrap();
    let mut seen = 0;
    for file in std::fs::read_dir(root().join("checks")).unwrap() {
        let path = file.unwrap().path();
        let text = match path.extension() {
            Some(e) if e == "toml" => std::fs::read_to_string(&path).unwrap(),
            _ => continue,
        };
        // devices.toml is not a manifest.
        let Ok(manifest) = Manifest::parse(&text) else {
            assert!(!text.contains("mousse_control") && !text.contains(CONTROL_ENV));
            continue;
        };
        for check in &manifest.checks {
            for control in &check.control {
                let env = control_env(control);
                assert!(
                    !env.values().any(|v| v.contains("mousse_control")),
                    "{} {}: set {CONTROL_ENV}",
                    check.id,
                    control.name
                );
                if let Some(name) = env.get(CONTROL_ENV) {
                    assert!(
                        list.contains(name),
                        "{} {}: no control {name}",
                        check.id,
                        control.name
                    );
                    seen += 1;
                }
            }
        }
    }
    assert!(seen > 200, "only {seen} controls read");
}

/// Two crates of ours, `outer` (a program) and `inner` (its library), with
/// the build script `mousse-net-core` has. `outer` prints the control each
/// was built with.
struct Workspace(PathBuf);

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const REPORT: &str = r#"
include!(concat!(env!("OUT_DIR"), "/control_guard.rs"));
pub fn control() -> &'static str {
    if cfg!(mousse_control = "one") { "one" }
    else if cfg!(mousse_control = "two") { "two" }
    else { "none" }
}
"#;

impl Workspace {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("mousse-controls-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let w = Workspace(dir);
        let write = |path: &str, text: &str| {
            let path = w.0.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        let copy = |from: &str| std::fs::read_to_string(root().join(from)).unwrap();
        write(
            "Cargo.toml",
            r#"[workspace]
resolver = "2"
members = ["crates/inner", "crates/outer"]
[workspace.lints.rust]
unexpected_cfgs = { level = "warn", check-cfg = ['cfg(mousse_control, values("one", "two"))'] }
[profile.shipped]
inherits = "release"
debug-assertions = true
[profile.no-asserts]
inherits = "dev"
debug-assertions = false
"#,
        );
        write("crates/control_build.rs", &copy("crates/control_build.rs"));
        for (name, deps) in [("inner", ""), ("outer", "inner = { path = \"../inner\" }")] {
            write(
                &format!("crates/{name}/Cargo.toml"),
                &format!("[package]\nname = \"{name}\"\nversion = \"0.0.0\"\nedition = \"2021\"\n[lints]\nworkspace = true\n[dependencies]\n{deps}\n"),
            );
            write(
                &format!("crates/{name}/build.rs"),
                &copy("crates/mousse-net-core/build.rs"),
            );
        }
        write("crates/inner/src/lib.rs", REPORT);
        write(
            "crates/outer/src/main.rs",
            &format!(
                "{REPORT}\nfn main() {{ println!(\"{{}} {{}}\", control(), inner::control()); }}"
            ),
        );
        w
    }

    fn cargo(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(env!("CARGO"));
        cmd.current_dir(&self.0)
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env_remove("CARGO_BUILD_TARGET")
            .env_remove(CONTROL_ENV)
            .env("CARGO_TARGET_DIR", self.0.join("target"))
            .arg("--offline")
            .args(args);
        for (k, v) in env {
            cmd.env(k, v);
        }
        cmd.output().unwrap()
    }

    /// What `outer` prints, built with `env`.
    fn run(&self, env: &[(&str, &str)]) -> String {
        let out = self.cargo(&["run", "-q"], env);
        assert!(out.status.success(), "{env:?}: {out:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    /// The build must stop, saying `why`.
    fn refused(&self, args: &[&str], env: &[(&str, &str)], why: &str) {
        let out = self.cargo(args, env);
        let text = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{args:?} {env:?} built: {text}");
        assert!(text.contains(why), "{args:?} {env:?}: {text}");
    }
}

fn flags(name: &str) -> String {
    format!("--cfg mousse_control=\"{name}\"")
}

#[test]
fn one_build_folder_goes_from_control_to_control() {
    let w = Workspace::new("switch");
    let old = flags("two");
    for (env, want) in [
        (vec![], "none none"),
        (vec![(CONTROL_ENV, "one")], "one one"),
        (vec![(CONTROL_ENV, "two")], "two two"),
        (vec![], "none none"),
        (vec![("RUSTFLAGS", old.as_str())], "two two"),
        (vec![(CONTROL_ENV, "one")], "one one"),
        (
            vec![(CONTROL_ENV, "two"), ("RUSTFLAGS", old.as_str())],
            "two two",
        ),
        (vec![], "none none"),
    ] {
        assert_eq!(w.run(&env), want, "{env:?}");
    }
}

#[test]
fn a_control_that_does_not_exist_stops_the_build() {
    let w = Workspace::new("unknown");
    let (typo, bare, one) = (flags("oen"), "--cfg mousse_control", flags("one"));
    let build = ["build"];
    for env in [
        [(CONTROL_ENV, "oen")],
        [(CONTROL_ENV, "")],
        [(CONTROL_ENV, "one,two")],
        [("RUSTFLAGS", typo.as_str())],
        [("RUSTFLAGS", bare)],
    ] {
        w.refused(&build, &env, "does not exist");
    }
    w.refused(
        &build,
        &[(CONTROL_ENV, "two"), ("RUSTFLAGS", one.as_str())],
        "use one of them",
    );
}

#[test]
fn a_release_build_refuses_every_control() {
    let w = Workspace::new("release");
    let one = flags("one");
    let not_allowed = "not allowed in release builds";
    for profile in ["release", "shipped"] {
        let build = ["build", "--profile", profile];
        w.refused(&build, &[(CONTROL_ENV, "one")], not_allowed);
        w.refused(&build, &[("RUSTFLAGS", &one)], not_allowed);
    }
    let no_asserts = ["build", "--profile", "no-asserts"];
    w.refused(&no_asserts, &[(CONTROL_ENV, "one")], "needs a debug build");
    // Flags for one crate alone, which no build script sees. In a debug
    // build too: `--version` would say `control none`.
    for profile in ["release", "shipped", "dev"] {
        for package in ["inner", "outer"] {
            let args = ["rustc", "-p", package, "--profile", profile, "--"];
            let args = [&args[..], &["--cfg", "mousse_control=\"one\""]].concat();
            w.refused(&args, &[], "its build script did not set");
        }
    }
}
