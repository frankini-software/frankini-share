// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The firmware of a Realtek Bluetooth controller: which patch of the file the chip needs, and how it is sent.
//!
//! The chip starts from its ROM (LMP subversion 0x8851 for the RTL8851B). The patch is chosen in the file by the
//! chip's ROM version and sent with the vendor command 0xFC20 in pieces of 252 bytes; the controller keeps it in RAM
//! until it loses power, so it is sent again at every start.
//!
//! File format "RTBTCore" (little-endian): an 8-byte signature, 8 bytes of version, a section count, then sections
//! (`opcode u32, length u32, body`) whose body is `count u16, reserved u16` and subsections (`eco u8` = ROM
//! version + 1, `priority u8`, `key id u8`, `reserved u8`, `length u32`, data). The file ends with a list of
//! instructions read backwards (data, length, opcode), the project id among them, and the signature `51 04 FD 77`.

use std::time::Duration;

use crate::bt::Hci;

const SIGNATURE: &[u8; 8] = b"RTBTCore";
const TAIL: [u8; 4] = [0x51, 0x04, 0xfd, 0x77];
const HEADER_BYTES: usize = 20;

const SECTION_PATCH: u32 = 0x01;
const SECTION_DUMMY: u32 = 0x02;
const SECTION_SECURITY: u32 = 0x03;

/// The project id the file names for the RTL8851B, and the LMP subversion its ROM reports.
pub const PROJECT_8851B: u8 = 36;
pub const ROM_SUBVERSION_8851B: u16 = 0x8851;

/// The payload of one download command.
const FRAGMENT_BYTES: usize = 252;

const READ_ROM_VERSION: u16 = 0xfc6d;
const READ_REGISTER16: u16 = 0xfc61;
const DOWNLOAD: u16 = 0xfc20;

/// What a firmware file holds for the chip.
#[derive(Debug)]
pub struct Patch {
    pub version: [u32; 2],
    pub project: u8,
    /// The bytes to send, config not included.
    pub data: Vec<u8>,
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// The project id, from the instructions read backwards before the closing signature.
fn project_id(file: &[u8]) -> Result<u8, String> {
    let mut at = file.len() - TAIL.len();
    loop {
        if at < HEADER_BYTES + 2 {
            return Err("no project id in the file".into());
        }
        let opcode = file[at - 1];
        let length = usize::from(file[at - 2]);
        if opcode == 0xff {
            return Err("no project id in the file".into());
        }
        if length == 0 || at < 2 + length {
            return Err("a broken instruction at the end of the file".into());
        }
        if opcode == 0x00 && length == 1 {
            return Ok(file[at - 3]);
        }
        at -= 2 + length;
    }
}

/// The patch in `file` for a chip with ROM version `rom_version` and key id `key_id`.
pub fn select(file: &[u8], rom_version: u8, key_id: u8) -> Result<Patch, String> {
    if file.len() < HEADER_BYTES + TAIL.len() + 3 || &file[..8] != SIGNATURE {
        return Err("not a RTBTCore firmware file".into());
    }
    if file[file.len() - TAIL.len()..] != TAIL {
        return Err("the firmware file does not end with its signature".into());
    }
    let project = project_id(file)?;
    let version = [u32_at(file, 8).unwrap_or(0), u32_at(file, 12).unwrap_or(0)];
    let sections = u32_at(file, 16).unwrap_or(0);
    // The sections stop before the project id instruction and the signature.
    let window = file.len() - TAIL.len() - 3;
    let eco = rom_version.wrapping_add(1);
    // (priority, data); a later one of the same priority goes before the earlier ones.
    let mut chosen: Vec<(u8, &[u8])> = Vec::new();
    let mut at = HEADER_BYTES;
    for _ in 0..sections {
        let (Some(opcode), Some(length)) = (u32_at(file, at), u32_at(file, at + 4)) else { break };
        let body_start = at + 8;
        let body_end = body_start + length as usize;
        if body_end > window {
            break;
        }
        let wanted = match opcode {
            SECTION_PATCH | SECTION_DUMMY => true,
            SECTION_SECURITY => key_id != 0,
            _ => false,
        };
        if wanted && length >= 4 {
            let count = u16_at(file, body_start).unwrap_or(0);
            let mut sub = body_start + 4;
            for _ in 0..count {
                if sub + 8 > body_end {
                    break;
                }
                let (sub_eco, priority, sub_key) = (file[sub], file[sub + 1], file[sub + 2]);
                let sub_length = u32_at(file, sub + 4).unwrap_or(0) as usize;
                let data_start = sub + 8;
                if data_start + sub_length > body_end {
                    break;
                }
                let key_matches = opcode != SECTION_SECURITY || sub_key == key_id;
                if sub_eco == eco && key_matches {
                    let place = chosen.iter().position(|(p, _)| *p >= priority).unwrap_or(chosen.len());
                    chosen.insert(place, (priority, &file[data_start..data_start + sub_length]));
                }
                sub = data_start + sub_length;
            }
        }
        at = body_end;
    }
    if chosen.is_empty() {
        return Err(format!("the firmware file has no patch for ROM version {rom_version}"));
    }
    Ok(Patch { version, project, data: chosen.into_iter().flat_map(|(_, data)| data.iter().copied()).collect() })
}

/// The index byte of each download command for `fragments` pieces: 0x00 to 0x7f, then again from 0x01; the
/// last has bit 0x80 set.
pub fn fragment_indexes(fragments: usize) -> Vec<u8> {
    let mut next = 0u8;
    (0..fragments)
        .map(|i| {
            let index = next;
            next = if index == 0x7f { 1 } else { index + 1 };
            if i + 1 == fragments {
                index | 0x80
            } else {
                index
            }
        })
        .collect()
}

/// The ROM version the chip reports.
pub fn read_rom_version(hci: &mut Hci) -> Result<u8, String> {
    let r = hci.command(READ_ROM_VERSION, &[], Duration::from_secs(1))?;
    match r.as_slice() {
        [0, version] => Ok(*version),
        other => Err(format!("Read ROM Version: {other:02x?}")),
    }
}

/// A 16-bit value of the controller, at the place the five bytes `at` name.
pub fn read_register16(hci: &mut Hci, at: [u8; 5]) -> Result<u16, String> {
    let r = hci.command(READ_REGISTER16, &at, Duration::from_secs(1))?;
    match r.as_slice() {
        [0, low, high] => Ok(u16::from_le_bytes([*low, *high])),
        other => Err(format!("vendor register read {at:02x?}: {other:02x?}")),
    }
}

/// The chip's subversion as its silicon says, and its key id.
pub const CHIP_SUBVERSION: [u8; 5] = [0x10, 0x38, 0x04, 0x28, 0x80];
pub const KEY_ID: [u8; 5] = [0x10, 0xa4, 0xad, 0x00, 0xb0];

/// Sends `payload` with the download command; `progress` hears how many pieces are done.
pub fn download(hci: &mut Hci, payload: &[u8], mut progress: impl FnMut(usize, usize)) -> Result<(), String> {
    // As Realtek's drivers count: one more piece than whole pieces, the last holding what is left.
    let fragments = payload.len() / FRAGMENT_BYTES + 1;
    for (i, index) in fragment_indexes(fragments).into_iter().enumerate() {
        let start = i * FRAGMENT_BYTES;
        let end = if i + 1 == fragments { payload.len() } else { start + FRAGMENT_BYTES };
        let mut parameters = Vec::with_capacity(1 + end - start);
        parameters.push(index);
        parameters.extend_from_slice(&payload[start..end]);
        let r = hci.command(DOWNLOAD, &parameters, Duration::from_secs(2))?;
        match r.first() {
            Some(0) => {}
            other => return Err(format!("piece {i} (index {index:02x}) refused: {other:02x?}")),
        }
        progress(i + 1, fragments);
    }
    Ok(())
}

/// The controller running its firmware: sent when the chip answers from its ROM; a firmware from an earlier start
/// that still runs is dropped first (the chip goes back to its ROM) unless `keep_running`. The patch comes from the
/// folder `firmware` ([`crate::firmware`]). Returns whether the firmware was sent now; `log` hears each step.
pub fn bring_up(
    hci: &mut Hci,
    keep_running: bool,
    firmware: &std::path::Path,
    mut log: impl FnMut(String),
) -> Result<bool, String> {
    crate::bt::reset(hci)?;
    let mut dropped = false;
    loop {
        let version = crate::bt::read_version(hci)?;
        if version.lmp_subversion == ROM_SUBVERSION_8851B {
            break;
        }
        if dropped || keep_running {
            log(format!(
                "firmware running (subversion {:04x}, revision {:04x})",
                version.lmp_subversion, version.hci_revision
            ));
            return Ok(false);
        }
        log("a firmware is already running: dropping it".into());
        hci.send(0xfc66, &[])?;
        std::thread::sleep(Duration::from_millis(200));
        dropped = true;
    }
    let rom = read_rom_version(hci)?;
    let key = read_register16(hci, KEY_ID)? as u8;
    let file = crate::firmware::read(firmware, crate::firmware::BLUETOOTH)?;
    let patch = select(&file, rom, key)?;
    if patch.project != PROJECT_8851B {
        return Err(format!("the firmware file is for project {}, not the RTL8851B", patch.project));
    }
    let started = std::time::Instant::now();
    download(hci, &patch.data, |_, _| {})?;
    crate::bt::reset(hci)?;
    let version = crate::bt::read_version(hci)?;
    if version.lmp_subversion == ROM_SUBVERSION_8851B {
        return Err("the chip still reports its ROM: the firmware did not start".into());
    }
    log(format!(
        "firmware {:08x}-{:08x} sent in {} ms (ROM version {rom}, key {key}); subversion {:04x}",
        patch.version[0],
        patch.version[1],
        started.elapsed().as_millis(),
        version.lmp_subversion
    ));
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRMWARE: &str = "../../third_party/realtek-firmware/rtl_bt/rtl8851bu_fw.bin";

    #[test]
    fn the_8851bu_file_holds_one_patch_for_rom_version_0() {
        let file = std::fs::read(FIRMWARE).unwrap();
        let patch = select(&file, 0, 0).unwrap();
        assert_eq!(patch.project, PROJECT_8851B);
        assert_eq!(patch.data.len(), 49701);
        assert_eq!(patch.version, [0x0134_b244, 0x0002_4be8]);
        assert!(select(&file, 1, 0).is_err(), "no patch for another ROM version");
    }

    #[test]
    fn indexes_count_to_0x7f_then_start_again_from_1_and_the_last_is_marked() {
        let indexes = fragment_indexes(198);
        assert_eq!(&indexes[..3], &[0x00, 0x01, 0x02]);
        assert_eq!(&indexes[126..130], &[0x7e, 0x7f, 0x01, 0x02]);
        assert_eq!(indexes[196], 0x45);
        assert_eq!(indexes[197], 0xc6);
        assert_eq!(fragment_indexes(1), [0x80]);
    }

    #[test]
    fn a_file_without_its_signature_is_refused() {
        assert!(select(b"Realtech....................", 0, 0).is_err());
        let mut file = std::fs::read(FIRMWARE).unwrap();
        let last = file.len() - 1;
        file[last] = 0;
        assert!(select(&file, 0, 0).is_err());
    }
}
