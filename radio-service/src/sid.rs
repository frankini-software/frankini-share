// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Service SIDs. Windows gives each service the SID `S-1-5-80-` followed by the SHA-1 of its name in upper case
//! (UTF-16, little endian), read as five 32-bit little-endian numbers. Knowing it without asking Windows lets the
//! driver package and the pipes name the AWDL worker in their access lists before the service exists.

use sha1::{Digest, Sha1};

/// The service the AWDL worker runs as; its virtual account is `NT SERVICE\FrankiniShareAwdl`.
pub const WORKER_SERVICE: &str = crate::flavor::WORKER_SERVICE;

/// The SID of the service `name`, as SDDL text.
pub fn service_sid(name: &str) -> String {
    let bytes: Vec<u8> = name.to_uppercase().encode_utf16().flat_map(u16::to_le_bytes).collect();
    let digest = Sha1::digest(&bytes);
    let parts: Vec<String> = digest.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c).to_string()).collect();
    format!("S-1-5-80-{}", parts.join("-"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_service_sids_come_out_right() {
        // Windows' own, as `sc showsid TrustedInstaller` prints it.
        assert_eq!(service_sid("TrustedInstaller"), "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
        // The name's case does not matter.
        assert_eq!(service_sid("trustedinstaller"), service_sid("TRUSTEDINSTALLER"));
        assert!(service_sid(WORKER_SERVICE).starts_with("S-1-5-80-"));
        // As `sc showsid FrankiniShareAwdl` gives it.
        assert_eq!(service_sid("FrankiniShareAwdl"), "S-1-5-80-2653509313-2312729037-4270826946-3343770406-3348131118");
    }
}
