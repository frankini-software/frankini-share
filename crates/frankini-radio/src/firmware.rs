// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The firmware files the chip is given, read from a folder the caller names (the install folder's
//! `radio\firmware` in the product, the repository's `third_party/realtek-firmware` for the test bench) and checked
//! against the SHA-256 recorded when they were taken from linux-firmware (`third_party/README.md`). The bytes that are
//! checked are the bytes that are used: a file is read once, hashed, and only then handed on.
//! The AIC8800D80's files are neither in the repository nor in the product: whoever starts one has them in a folder.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// The Wi-Fi firmware with its elements (BB/RF tables, TX power): what the stick runs.
pub const WIFI: &str = "rtw89/rtw8851b_fw-1.bin";
/// The older Wi-Fi image without elements, for the bench's firmware-download test.
pub const WIFI_PLAIN: &str = "rtw89/rtw8851b_fw.bin";
/// The Bluetooth patch.
pub const BLUETOOTH: &str = "rtl_bt/rtl8851bu_fw.bin";
/// The Wi-Fi firmware of the RTL8822B family (RTL8812BU sticks), as rtw88 loads it.
pub const WIFI_RTW8822B: &str = "rtw88/rtw8822b_fw.bin";

/// The AIC8800D80's files, by the names its maker gives them: the patch table, the patches it places (a further one
/// is named by its number in the table) and the Wi-Fi firmware, one file or the other by the chip's revision.
pub const PATCH_TABLE_AIC8800D80: &str = "fw_patch_table_8800d80_u02.bin";
pub const ADDRESSES_AIC8800D80: &str = "fw_adid_8800d80_u02.bin";
pub const PATCH_AIC8800D80: &str = "fw_patch_8800d80_u02.bin";
pub const WIFI_AIC8800D80: &str = "fmacfw_8800d80_u02.bin";
pub const WIFI_AIC8800D80_H: &str = "fmacfw_8800d80_h_u02.bin";

/// Every file of the repository's folder, with its SHA-256 (third_party/README.md). The install folder keeps
/// linux-firmware's relative paths (`radio\firmware\rtw89\...`, `radio\firmware\rtw88\...`,
/// `radio\firmware\rtl_bt\...`).
const KNOWN: &[(&str, &str)] = &[
    (WIFI, "1c4ccb5fa06bf5649146025e95993db66876a1fbc0bd766ec05686587f69c1b7"),
    (WIFI_PLAIN, "945c854d7cf69dd97bf1da0181b011787d9b3c5d59c47e8b9dbea4eb4eee170b"),
    (BLUETOOTH, "7fcf88c00b2548a5ff157102a35722db5e4be655dab1ce8d9bddb6df85f88f24"),
    (WIFI_RTW8822B, "a72da690597bfa99d8eb6fc2ab090d18d8ad92ac2befd35db1c9e3662d8d8418"),
];

/// The AIC8800D80's files, with theirs: of the vendor's driver that was tried on a stick.
const NOT_SHIPPED: &[(&str, &str)] = &[
    (PATCH_TABLE_AIC8800D80, "9decb77435b7e9713e33e32da483d683b7329ed93b672b2d1b134031d7da5f67"),
    (ADDRESSES_AIC8800D80, "a526cbd02fcdc495f049f3ad6b5933cb08cd984b16790c716a060d582fee1a56"),
    (PATCH_AIC8800D80, "f0e2f5bbc17bc327ca7f1574ff55370dfd863d931514347bb4abc18a74f6218f"),
    ("fw_patch_8800d80_u02_ext0.bin", "ca738f5ea5aca6021c4f48b60ff35e835dfdaf072a8490e3ba8ba0a42440e3e5"),
    (WIFI_AIC8800D80, "23f2bed2ac0e8f7bda8f36df7defd30d9b928c97867f6f0f01f28d89dd78d670"),
    (WIFI_AIC8800D80_H, "c5c8c774dfae93aed71f8da7489e35159192135e4929591ea8a945b76deba6bd"),
];

/// The repository's firmware folder, for the test bench and the tests. A release never uses it: its folder is given.
pub fn repository() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../third_party/realtek-firmware")
}

/// The SHA-256 a known file must have.
pub fn expected(name: &str) -> Option<&'static str> {
    KNOWN.iter().chain(NOT_SHIPPED).find(|(known, _)| *known == name).map(|(_, hash)| *hash)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Reads the firmware file `name` (one of the known ones) from `folder`, and gives its bytes only if they have the
/// recorded hash.
pub fn read(folder: &Path, name: &str) -> Result<Vec<u8>, String> {
    let wanted = expected(name).ok_or_else(|| format!("{name} is not a firmware file this driver knows"))?;
    let bytes = std::fs::read(folder.join(name)).map_err(|e| format!("firmware {name}: {e}"))?;
    let actual = hex(&Sha256::digest(&bytes));
    if actual != wanted {
        return Err(format!("firmware {name} is not the file this driver was built for"));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_repository_s_files_have_the_recorded_hashes() {
        for (name, _) in KNOWN {
            assert!(read(&repository(), name).is_ok(), "{name}");
        }
    }

    #[test]
    fn a_changed_or_unknown_file_is_refused() {
        let dir = std::env::temp_dir().join(format!("frankini-radio-firmware-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("rtw89")).unwrap();
        let mut bytes = std::fs::read(repository().join(WIFI)).unwrap();
        bytes[1000] ^= 1;
        std::fs::write(dir.join(WIFI), &bytes).unwrap();
        assert!(read(&dir, WIFI).unwrap_err().contains("not the file"));
        assert!(read(&dir, "rtw89/other.bin").unwrap_err().contains("not a firmware file"));
        assert!(read(&dir, BLUETOOTH).is_err(), "a missing file");
        std::fs::write(dir.join(PATCH_AIC8800D80), b"another").unwrap();
        assert!(read(&dir, PATCH_AIC8800D80).unwrap_err().contains("not the file"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
