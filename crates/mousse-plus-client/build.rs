//! Applies the must-fail control asked for, if any, and refuses it in a
//! release build: `../control_build.rs`.

#[path = "../control_build.rs"]
mod control_build;

fn main() {
    control_build::apply();
}
