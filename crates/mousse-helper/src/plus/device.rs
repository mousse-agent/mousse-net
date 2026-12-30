//! What this computer's device mark is made from (`link/start` key 7,
//! [`mousse_plus_client::proto::device_mark`]), so Plus knows the computer
//! again when it signs in after losing its Plus key (mousse
//! `docs/plans/plus-device-replace.md` §2.1).
//!
//! - `source`: `lp(machine id) ‖ lp(OS user id)`, both UTF-8 text. They
//!   outlive the Mousse folder, a lost keychain item and a reinstall of
//!   Mousse, and change with an OS reinstall. Linux: `/etc/machine-id`,
//!   else `/var/lib/dbus/machine-id`, and the numeric uid. macOS:
//!   `IOPlatformUUID` and the uid. Windows: `MachineGuid` and the user's
//!   SID.
//! - `scope`: what the app gives with `serve --device-scope`, which keeps
//!   two Mousse installs or profiles on one computer apart:
//!   `default:<Mousse home>` for an install's default profile, else the
//!   profile id.
//!
//! Neither leaves the computer: Plus sees only the mark.

use mousse_plus_client::proto::length_prefixed;

/// Where Linux keeps the machine id: systemd's file, then D-Bus's.
#[cfg(target_os = "linux")]
const LINUX_MACHINE_ID: [&str; 2] = ["/etc/machine-id", "/var/lib/dbus/machine-id"];

/// The device mark's source and scope, for
/// [`mousse_plus_client::Plus::set_device_source`], or why there is none.
/// The reason names no id, so it can be logged.
pub fn mark_input(scope: Option<&str>) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    // An empty scope would let every install and profile on this computer
    // share one mark.
    let scope = scope
        .filter(|s| !s.is_empty())
        .ok_or("no --device-scope given")?;
    let machine = machine_id().ok_or("the machine id could not be read")?;
    let user = user_id().ok_or("the OS user could not be read")?;
    let source = source(&machine, &user).ok_or("the machine id is too long")?;
    Ok((source, scope.as_bytes().to_vec()))
}

/// `lp(machine id) ‖ lp(OS user id)`.
fn source(machine: &str, user: &str) -> Option<Vec<u8>> {
    length_prefixed(&[machine.as_bytes(), user.as_bytes()])
}

/// The machine id in the first of `paths` that holds one, trimmed. An
/// empty file, or systemd's `uninitialized` (early in a first boot), is
/// passed over.
#[cfg(any(test, target_os = "linux"))]
fn linux_machine_id(paths: &[&std::path::Path]) -> Option<String> {
    paths.iter().find_map(|path| {
        let text = std::fs::read_to_string(path).ok()?;
        let id = text.trim();
        (!id.is_empty() && id != "uninitialized").then(|| id.to_owned())
    })
}

#[cfg(target_os = "linux")]
fn machine_id() -> Option<String> {
    linux_machine_id(&LINUX_MACHINE_ID.map(std::path::Path::new))
}

/// `IOPlatformUUID`, as `ioreg` prints it (no IOKit binding is linked).
#[cfg(target_os = "macos")]
fn machine_id() -> Option<String> {
    let out = std::process::Command::new("/usr/sbin/ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    ioreg_platform_uuid(&String::from_utf8_lossy(&out.stdout))
}

/// The value of the `"IOPlatformUUID" = "<uuid>"` line in `ioreg` output.
#[cfg(any(test, target_os = "macos"))]
fn ioreg_platform_uuid(text: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        if key.trim() != "\"IOPlatformUUID\"" {
            return None;
        }
        let value = value.trim().strip_prefix('"')?.strip_suffix('"')?;
        (!value.is_empty()).then(|| value.to_owned())
    })
}

/// `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`, from the 64-bit
/// view of the registry.
#[cfg(windows)]
fn machine_id() -> Option<String> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
    let key = winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Cryptography",
            KEY_READ | KEY_WOW64_64KEY,
        )
        .ok()?;
    let id: String = key.get_value("MachineGuid").ok()?;
    let id = id.trim();
    (!id.is_empty()).then(|| id.to_owned())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn machine_id() -> Option<String> {
    None
}

/// The numeric uid, in decimal.
#[cfg(unix)]
fn user_id() -> Option<String> {
    Some(mousse_net_io::private::current_uid().to_string())
}

/// The user's SID, as text.
#[cfg(windows)]
fn user_id() -> Option<String> {
    mousse_net_io::private::current_user_sid()
        .ok()
        .filter(|sid| !sid.is_empty())
}

#[cfg(not(any(unix, windows)))]
fn user_id() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_source_is_the_length_prefixed_machine_and_user() {
        let mut want = vec![0, 0, 0, 3];
        want.extend_from_slice(b"abc");
        want.extend_from_slice(&[0, 0, 0, 4]);
        want.extend_from_slice(b"1000");
        assert_eq!(source("abc", "1000"), Some(want));
        // Where the machine id ends and the user begins is part of it.
        assert_ne!(source("abc1", "000"), source("abc", "1000"));
    }

    #[test]
    fn no_scope_means_no_mark() {
        assert_eq!(mark_input(None), Err("no --device-scope given"));
        assert_eq!(mark_input(Some("")), Err("no --device-scope given"));
    }

    #[test]
    fn linux_reads_the_first_machine_id_file_that_has_one() {
        let dir = std::env::temp_dir().join(format!(
            "mousse-helper-machine-id-{}-{}",
            std::process::id(),
            mousse_net_io::store::hex(&mousse_net_io::rng::random_bytes::<4>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let etc = dir.join("etc-machine-id");
        let dbus = dir.join("dbus-machine-id");
        let paths = [etc.as_path(), dbus.as_path()];
        // Neither file.
        assert_eq!(linux_machine_id(&paths), None);
        // Only D-Bus's.
        std::fs::write(&dbus, "dbus0123456789abcdef0123456789ab\n").unwrap();
        assert_eq!(
            linux_machine_id(&paths).as_deref(),
            Some("dbus0123456789abcdef0123456789ab")
        );
        // An empty or not yet set systemd file is passed over.
        std::fs::write(&etc, "\n").unwrap();
        assert_eq!(
            linux_machine_id(&paths).as_deref(),
            Some("dbus0123456789abcdef0123456789ab")
        );
        std::fs::write(&etc, "uninitialized\n").unwrap();
        assert_eq!(
            linux_machine_id(&paths).as_deref(),
            Some("dbus0123456789abcdef0123456789ab")
        );
        // systemd's wins, trimmed.
        std::fs::write(&etc, " 0123456789abcdef0123456789abcdef\n").unwrap();
        assert_eq!(
            linux_machine_id(&paths).as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn macos_reads_the_platform_uuid_from_ioreg() {
        let out = r#"+-o Mac14,2  <class IOPlatformExpertDevice, id 0x100000110, registered, matched, active, busy 0 (0 ms), retain 30>
    {
      "IOPlatformSerialNumber" = "C02XXXXXXXXX"
      "IOPlatformUUID-like" = "not this one"
      "IOPlatformUUID" = "1A2B3C4D-5E6F-7081-92A3-B4C5D6E7F809"
      "model" = <"Mac14,2">
    }
"#;
        assert_eq!(
            ioreg_platform_uuid(out).as_deref(),
            Some("1A2B3C4D-5E6F-7081-92A3-B4C5D6E7F809")
        );
        assert_eq!(ioreg_platform_uuid("{\n}\n"), None);
        assert_eq!(ioreg_platform_uuid("  \"IOPlatformUUID\" = \"\"\n"), None);
    }

    /// On Linux the source is the machine id file's and the uid, as the
    /// helper reads them.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_marks_with_this_computers_machine_id_and_uid() {
        let Some(machine) = machine_id() else {
            assert_eq!(
                mark_input(Some("p1")),
                Err("the machine id could not be read")
            );
            return;
        };
        let uid = mousse_net_io::private::current_uid().to_string();
        let (got, scope) = mark_input(Some("default:/home/ana/.mousse")).unwrap();
        assert_eq!(got, source(&machine, &uid).unwrap());
        assert_eq!(scope, b"default:/home/ana/.mousse");
    }
}
