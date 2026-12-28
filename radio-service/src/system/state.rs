// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! What the broker keeps about this computer, in `%ProgramData%\Frankini\Share\Radio\machine.json` (the folder is
//! SYSTEM's and the administrators' only): awdl0's fixed GUID, the name Windows gave our INF in the driver store, and
//! the thumbprint of the certificate that signed it. Written atomically; a file that cannot be read counts as empty.

use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Machine {
    /// awdl0's adapter GUID, 32 hexadecimal digits.
    #[serde(default)]
    pub adapter_guid: Option<String>,
    /// fsq0's adapter GUID (the stick's Wi-Fi joined to a phone's hotspot), the same form.
    #[serde(default)]
    pub wlan_guid: Option<String>,
    /// `oemNN.inf`.
    #[serde(default)]
    pub staged_inf: Option<String>,
    /// SHA-1 thumbprint of the per-machine signing certificate, 40 hexadecimal digits: written before the certificate
    /// is trusted, so that one trusted is always named here.
    #[serde(default)]
    pub certificate: Option<String>,
    /// Packages staged earlier that are no longer in use, still to be taken out of the driver store.
    #[serde(default)]
    pub retired_infs: Vec<String>,
    /// Certificates trusted earlier that sign nothing in use, still to be removed from the stores.
    #[serde(default)]
    pub retired_certificates: Vec<String>,
}

/// The largest machine.json read: far above what it holds (each install retires at most one package and one
/// certificate, and every install and uninstall removes them again).
pub const MAX_FILE: usize = 64 * 1024;

fn hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `oemNN.inf`, as Windows names a staged INF.
pub fn is_oem_inf(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower
        .strip_prefix("oem")
        .and_then(|r| r.strip_suffix(".inf"))
        .is_some_and(|n| !n.is_empty() && n.len() <= 5 && n.bytes().all(|b| b.is_ascii_digit()))
}

impl Machine {
    pub fn load(path: &Path) -> Machine {
        let Ok(bytes) = std::fs::read(path) else { return Machine::default() };
        if bytes.len() > MAX_FILE {
            return Machine::default();
        }
        let machine: Machine = serde_json::from_slice(&bytes).unwrap_or_default();
        // Values are used in paths and API calls: anything not of its form is dropped.
        Machine {
            adapter_guid: machine.adapter_guid.filter(|g| hex(g, 32)),
            wlan_guid: machine.wlan_guid.filter(|g| hex(g, 32)),
            staged_inf: machine.staged_inf.filter(|i| is_oem_inf(i)),
            certificate: machine.certificate.filter(|c| hex(c, 40)),
            retired_infs: machine.retired_infs.into_iter().filter(|i| is_oem_inf(i)).collect(),
            retired_certificates: machine.retired_certificates.into_iter().filter(|c| hex(c, 40)).collect(),
        }
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let temporary = path.with_extension("json.new");
        std::fs::write(&temporary, serde_json::to_vec(self).map_err(io::Error::other)?)?;
        std::fs::rename(&temporary, path)
    }

    pub fn guid(&self) -> Option<u128> {
        self.adapter_guid.as_deref().and_then(|g| u128::from_str_radix(g, 16).ok())
    }

    /// `item` among `list`'s, once. Nothing is ever dropped from the list but by its removal: a certificate still
    /// trusted, or a package still staged, stays named until it is gone.
    pub fn retire(list: &mut Vec<String>, item: &str) {
        if !list.iter().any(|known| known.eq_ignore_ascii_case(item)) {
            list.push(item.to_string());
        }
    }

    pub fn wlan_guid(&self) -> Option<u128> {
        self.wlan_guid.as_deref().and_then(|g| u128::from_str_radix(g, 16).ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_machine_file_keeps_only_well_formed_values() {
        let dir = std::env::temp_dir().join(format!("radio-machine-{}", std::process::id()));
        let path = dir.join("machine.json");
        let machine = Machine {
            adapter_guid: Some("0123456789abcdef0123456789abcdef".into()),
            wlan_guid: Some("fedcba9876543210fedcba9876543210".into()),
            staged_inf: Some("oem42.inf".into()),
            certificate: Some("a".repeat(40)),
            retired_infs: vec!["oem3.inf".into()],
            retired_certificates: vec!["b".repeat(40)],
        };
        machine.save(&path).unwrap();
        assert_eq!(Machine::load(&path), machine);
        assert_eq!(machine.guid(), Some(0x0123456789abcdef0123456789abcdef));
        assert_eq!(machine.wlan_guid(), Some(0xfedcba9876543210fedcba9876543210));
        std::fs::write(&path, r#"{"adapterGuid":"zz","stagedInf":"..\\..\\x.inf","certificate":"12","retiredInfs":["x.inf"],"retiredCertificates":["1"]}"#).unwrap();
        assert_eq!(Machine::load(&path), Machine::default());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_retired_entry_is_kept_once_and_never_dropped() {
        let mut list = Vec::new();
        Machine::retire(&mut list, "oem1.inf");
        Machine::retire(&mut list, "OEM1.INF");
        assert_eq!(list, ["oem1.inf"]);
        for n in 2..40 {
            Machine::retire(&mut list, &format!("oem{n}.inf"));
        }
        assert_eq!(list.len(), 39, "every one still to be removed stays named");
        // So many still fit the file and come back whole.
        let dir = std::env::temp_dir().join(format!("radio-machine-retired-{}", std::process::id()));
        let path = dir.join("machine.json");
        let machine = Machine {
            retired_infs: list.clone(),
            retired_certificates: (0..39).map(|n| format!("{n:040x}")).collect(),
            ..Machine::default()
        };
        machine.save(&path).unwrap();
        assert_eq!(Machine::load(&path), machine);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn staged_inf_names_are_recognised() {
        assert!(is_oem_inf("oem7.inf") && is_oem_inf("OEM123.INF"));
        assert!(
            !is_oem_inf("oem.inf")
                && !is_oem_inf("winusb.inf")
                && !is_oem_inf("oem1.inf\\..")
                && !is_oem_inf("oem123456.inf")
        );
    }
}
