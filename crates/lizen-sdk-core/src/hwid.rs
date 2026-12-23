#![forbid(unsafe_code)]

//! Cross-platform multi-factor hardware fingerprint collection.
//!
//! Raw identifiers never leave this module: each collected value is hashed
//! locally with the protocol's per-application HMAC-SHA256 construction and
//! then scrubbed from memory with `zeroize`.

use std::collections::BTreeMap;

use lizen_proto::{
    build_hwid_factors, HwidFactors, FACTOR_BOARD_UUID, FACTOR_CPU_SIG, FACTOR_DISK_SERIAL,
    FACTOR_OS_MACHINE_ID,
};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Fallback factor name used when every platform probe fails.
pub const FACTOR_FALLBACK_HOST: &str = "fallback_host";
/// Prefix applied to author-supplied custom business factors.
pub const CUSTOM_FACTOR_PREFIX: &str = "custom:";

fn push_raw(
    raw: &mut Vec<(String, Zeroizing<String>)>,
    name: &str,
    value: Option<Zeroizing<String>>,
) {
    if let Some(value) = value {
        let cleaned = Zeroizing::new(value.trim().to_owned());
        if !cleaned.is_empty() {
            raw.push((name.to_owned(), cleaned));
        }
    }
}

/// Collects and locally hashes all available hardware/environment factors.
///
/// At least one factor is always returned: when no platform probe succeeds,
/// a deterministic host+architecture+OS `fallback_host` factor is used.
pub fn collect_hwid_factors(
    app_id: Uuid,
    custom_factors: &BTreeMap<String, String>,
) -> HwidFactors {
    let mut raw: Vec<(String, Zeroizing<String>)> = Vec::new();
    push_raw(&mut raw, FACTOR_BOARD_UUID, probe_board_uuid());
    push_raw(&mut raw, FACTOR_OS_MACHINE_ID, probe_os_machine_id());
    push_raw(&mut raw, FACTOR_CPU_SIG, probe_cpu_sig());
    push_raw(&mut raw, FACTOR_DISK_SERIAL, probe_disk_serial());

    for (name, value) in custom_factors {
        let trimmed = name.trim();
        if trimmed.is_empty() || value.trim().is_empty() {
            continue;
        }
        let factor_name = if trimmed.starts_with(CUSTOM_FACTOR_PREFIX) {
            trimmed.to_owned()
        } else {
            format!("{CUSTOM_FACTOR_PREFIX}{trimmed}")
        };
        if matches!(
            factor_name.as_str(),
            FACTOR_BOARD_UUID | FACTOR_OS_MACHINE_ID | FACTOR_CPU_SIG | FACTOR_DISK_SERIAL
        ) {
            continue;
        }
        push_raw(&mut raw, &factor_name, Some(Zeroizing::new(value.clone())));
    }

    let mut factors = build_hwid_factors(
        app_id,
        raw.iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
    );
    raw.clear();

    if factors.is_empty() {
        let fallback = fallback_host_signature();
        let hashed = build_hwid_factors(app_id, [(FACTOR_FALLBACK_HOST, fallback.as_str())]);
        factors.extend(hashed);
    }
    factors
}

fn fallback_host_signature() -> Zeroizing<String> {
    let hostname = std::env::var("HOSTNAME")
        .map(Zeroizing::new)
        .or_else(|_| std::env::var("COMPUTERNAME").map(Zeroizing::new))
        .or_else(|_| std::fs::read_to_string("/etc/hostname").map(Zeroizing::new))
        .unwrap_or_else(|_| Zeroizing::new("unknown-host".to_owned()));
    let trimmed = hostname.trim();
    Zeroizing::new(format!(
        "{trimmed}|{}|{}|lizen-fallback-host-v1",
        std::env::consts::OS,
        std::env::consts::ARCH
    ))
}

#[cfg(target_os = "macos")]
fn command_output(program: &str, args: &[&str]) -> Option<Zeroizing<String>> {
    let mut output = std::process::Command::new(program)
        .args(args)
        .output()
        .ok()?;
    let success = output.status.success();
    let stdout = Zeroizing::new(std::mem::take(&mut output.stdout));
    let _stderr = Zeroizing::new(std::mem::take(&mut output.stderr));
    if !success {
        return None;
    }
    let text = std::str::from_utf8(&stdout).ok()?;
    Some(Zeroizing::new(text.to_owned()))
}

#[cfg(target_os = "macos")]
fn extract_quoted_ioreg_value(output: &str, key: &str) -> Option<Zeroizing<String>> {
    for line in output.lines() {
        if !line.contains(key) {
            continue;
        }
        let (_, after_key) = line.split_once(key)?;
        let (_, after_eq) = after_key.split_once('=')?;
        let start = after_eq.find('"')? + 1;
        let rest = after_eq.get(start..)?;
        let end = rest.find('"')?;
        let value = rest.get(..end)?.trim();
        if !value.is_empty() {
            return Some(Zeroizing::new(value.to_owned()));
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn extract_colon_value(output: &str, key: &str) -> Option<Zeroizing<String>> {
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(key) {
            if let Some(value) = rest.strip_prefix(':') {
                let value = value.trim();
                if !value.is_empty() {
                    return Some(Zeroizing::new(value.to_owned()));
                }
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn probe_board_uuid() -> Option<Zeroizing<String>> {
    let output = command_output("ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"])?;
    extract_quoted_ioreg_value(&output, "IOPlatformUUID")
}

#[cfg(target_os = "macos")]
fn probe_os_machine_id() -> Option<Zeroizing<String>> {
    let output = command_output("ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"])?;
    extract_quoted_ioreg_value(&output, "IOPlatformSerialNumber")
}

#[cfg(target_os = "macos")]
fn probe_cpu_sig() -> Option<Zeroizing<String>> {
    let brand = command_output("sysctl", &["-n", "machdep.cpu.brand_string"])?;
    let brand = brand.trim();
    if brand.is_empty() {
        None
    } else {
        Some(Zeroizing::new(brand.to_owned()))
    }
}

#[cfg(target_os = "macos")]
fn probe_disk_serial() -> Option<Zeroizing<String>> {
    let output = command_output("diskutil", &["info", "/"])?;
    let lower = Zeroizing::new(output.to_ascii_lowercase());
    if lower.contains("removable media: yes") || lower.contains("internal: no") {
        return None;
    }
    extract_colon_value(&output, "Volume UUID")
        .or_else(|| extract_colon_value(&output, "Disk / Partition UUID"))
}

#[cfg(target_os = "linux")]
fn read_trimmed(path: &str) -> Option<Zeroizing<String>> {
    let value = Zeroizing::new(std::fs::read_to_string(path).ok()?);
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(Zeroizing::new(trimmed.to_owned()))
    }
}

#[cfg(target_os = "linux")]
fn probe_board_uuid() -> Option<Zeroizing<String>> {
    read_trimmed("/sys/class/dmi/id/product_uuid")
}

#[cfg(target_os = "linux")]
fn probe_os_machine_id() -> Option<Zeroizing<String>> {
    read_trimmed("/etc/machine-id").or_else(|| read_trimmed("/var/lib/dbus/machine-id"))
}

#[cfg(target_os = "linux")]
fn probe_cpu_sig() -> Option<Zeroizing<String>> {
    let content = Zeroizing::new(std::fs::read_to_string("/proc/cpuinfo").ok()?);
    let mut model = None;
    let mut flags = None;
    for line in content.lines() {
        if model.is_none() {
            if let Some((key, value)) = line.split_once(':') {
                if key.trim() == "model name" {
                    model = Some(value.trim());
                }
            }
        }
        if flags.is_none() {
            if let Some((key, value)) = line.split_once(':') {
                if key.trim() == "flags" {
                    flags = Some(value.trim());
                }
            }
        }
        if model.is_some() && flags.is_some() {
            break;
        }
    }
    match (model, flags) {
        (Some(model), Some(flags)) if !model.is_empty() => {
            Some(Zeroizing::new(format!("{model}|{flags}")))
        }
        (Some(model), None) if !model.is_empty() => Some(Zeroizing::new(model.to_owned())),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn probe_disk_serial() -> Option<Zeroizing<String>> {
    let mounts = Zeroizing::new(std::fs::read_to_string("/proc/mounts").ok()?);
    let root_device = mounts.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let device = fields.next()?;
        let mount = fields.next()?;
        (mount == "/").then_some(device)
    })?;
    let name = root_device.rsplit('/').next()?;
    if name.is_empty() {
        return None;
    }
    let block_link = format!("/sys/class/block/{name}");
    let canonical = std::fs::canonicalize(&block_link).ok()?;
    let canonical_text = canonical.to_string_lossy();
    if canonical_text.to_ascii_lowercase().contains("/usb") {
        return None;
    }
    if let Ok(slaves) = std::fs::read_dir(canonical.join("slaves")) {
        for slave in slaves.flatten() {
            if let Ok(slave_path) = std::fs::canonicalize(slave.path()) {
                if slave_path
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .contains("/usb")
                {
                    return None;
                }
            }
        }
    }
    let mut candidates = vec![
        canonical.join("device/serial"),
        canonical.join("device/wwid"),
        canonical.join("dm/uuid"),
    ];
    if let Some(parent) = canonical.parent() {
        candidates.push(parent.join("device/serial"));
        candidates.push(parent.join("device/wwid"));
    }
    for candidate in candidates {
        if let Ok(text) = std::fs::read_to_string(&candidate) {
            let text = Zeroizing::new(text);
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Some(Zeroizing::new(trimmed.to_owned()));
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn command_stdout(program: &str, args: &[&str]) -> Option<Zeroizing<String>> {
    let mut output = std::process::Command::new(program)
        .args(args)
        .output()
        .ok()?;
    let success = output.status.success();
    let stdout = Zeroizing::new(std::mem::take(&mut output.stdout));
    let _stderr = Zeroizing::new(std::mem::take(&mut output.stderr));
    if !success {
        return None;
    }
    let text = std::str::from_utf8(&stdout).ok()?;
    Some(Zeroizing::new(text.to_owned()))
}

#[cfg(target_os = "windows")]
fn probe_os_machine_id() -> Option<Zeroizing<String>> {
    let output = command_stdout(
        "reg",
        &[
            "query",
            r"HKLM\SOFTWARE\Microsoft\Cryptography",
            "/v",
            "MachineGuid",
        ],
    )?;
    for line in output.lines() {
        if let Some(index) = line.find("REG_SZ") {
            let value = line.get(index + "REG_SZ".len()..)?.trim();
            if !value.is_empty() {
                return Some(Zeroizing::new(value.to_owned()));
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn probe_board_uuid() -> Option<Zeroizing<String>> {
    let output = command_stdout(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-CimInstance Win32_ComputerSystemProduct).UUID",
        ],
    )?;
    let value = output.trim();
    if value.is_empty() {
        None
    } else {
        Some(Zeroizing::new(value.to_owned()))
    }
}

#[cfg(target_os = "windows")]
fn probe_cpu_sig() -> Option<Zeroizing<String>> {
    let identifier = std::env::var("PROCESSOR_IDENTIFIER")
        .ok()
        .map(Zeroizing::new);
    let count = std::env::var("NUMBER_OF_PROCESSORS")
        .ok()
        .map(Zeroizing::new);
    match (identifier, count) {
        (Some(identifier), Some(count)) if !identifier.trim().is_empty() => Some(Zeroizing::new(
            format!("{}|{}", identifier.trim(), count.trim()),
        )),
        (Some(identifier), None) if !identifier.trim().is_empty() => {
            Some(Zeroizing::new(identifier.trim().to_owned()))
        }
        _ => None,
    }
}

#[cfg(target_os = "windows")]
fn probe_disk_serial() -> Option<Zeroizing<String>> {
    let output = command_stdout(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$ld = Get-CimInstance Win32_LogicalDisk -Filter \"DeviceID='C:'\"; $part = Get-CimAssociatedInstance -InputObject $ld -Association Win32_LogicalDiskToPartition; $disk = Get-CimAssociatedInstance -InputObject $part -Association Win32_DiskDriveToDiskPartition; if ($disk -and $disk.InterfaceType -notmatch 'USB') { $disk.SerialNumber.Trim() }",
        ],
    )?;
    let value = output.trim();
    if value.is_empty() {
        None
    } else {
        Some(Zeroizing::new(value.to_owned()))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn probe_board_uuid() -> Option<Zeroizing<String>> {
    None
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn probe_os_machine_id() -> Option<Zeroizing<String>> {
    None
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn probe_cpu_sig() -> Option<Zeroizing<String>> {
    None
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn probe_disk_serial() -> Option<Zeroizing<String>> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use lizen_proto::{compute_factor_digest, decode_base64url};

    #[test]
    fn host_collection_is_nonempty_and_digests_are_32_byte_hmacs() {
        let app_id = Uuid::now_v7();
        let factors = collect_hwid_factors(app_id, &BTreeMap::new());
        assert!(!factors.is_empty());
        for (name, digest) in &factors {
            assert!(!name.is_empty());
            assert_eq!(decode_base64url(digest).expect("base64url").len(), 32);
            assert_ne!(digest, name);
        }
    }

    #[test]
    fn custom_factors_are_prefixed_hashed_and_never_exposed_in_plaintext() {
        let app_id = Uuid::now_v7();
        let secret = "licensee-acme-tenant-94827";
        let mut custom = BTreeMap::new();
        custom.insert("tenant".to_owned(), secret.to_owned());
        custom.insert("board_uuid".to_owned(), "must-not-override".to_owned());
        let factors = collect_hwid_factors(app_id, &custom);
        let custom_digest = factors.get("custom:tenant").expect("custom tenant factor");
        assert_eq!(
            custom_digest,
            &compute_factor_digest(app_id, "custom:tenant", secret)
        );
        let serialized = serde_json::to_string(&factors).expect("serialize factors");
        assert!(!serialized.contains(secret));
        assert!(!serialized.contains("must-not-override"));
        assert!(
            !factors.contains_key("board_uuid") || factors["board_uuid"] != "must-not-override"
        );
    }
}
