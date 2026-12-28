// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The "firmware elements" of `rtw8851b_fw-1.bin`: the register tables of the baseband (BB), of its gain
//! settings, of the radio (RF path A) and of the calibration engine (NCTL), appended to the firmware container.
//!
//! The layout and the table selection follow Realtek's rtw89 driver for Linux (fw.c, phy.c; Copyright (c)
//! Realtek Corporation, under GPL-2.0 OR BSD-3-Clause; used here under BSD-3-Clause).
//!
//! The elements start at the end of the container's last image, aligned to 16 bytes. Each has a 32-byte header
//! (id, size without the header, version, "aid", reserved words, 8 element-specific bytes) and is aligned to 16
//! bytes again. A register table is a list of (address, data) pairs. A table may begin with "headlines" (top
//! nibble 0xf) naming the board types (RFE) and chip cuts it has variants for; conditional blocks (top nibble 8 if,
//! 9 else-if, 0xa else, 0xb end, 4 check) then pick the lines of one variant.

const ELEMENT_ALIGN: usize = 16;
const HEADER_BYTES: usize = 32;

const ID_BB_REG: u32 = 2;
const ID_BB_GAIN: u32 = 3;
const ID_RADIO_A: u32 = 4;
const ID_RF_NCTL: u32 = 8;
const ID_TXPWR_TRK: u32 = 18;

/// The length of a row of the TX power tracking table: offsets per thermal step.
pub const SWING_STEPS: usize = 30;

/// The register tables the radio needs.
#[derive(Debug, Default)]
pub struct Elements {
    pub bb: Vec<(u32, u32)>,
    pub bb_gain: Vec<(u32, u32)>,
    pub radio_a: Vec<(u32, u32)>,
    pub nctl: Vec<(u32, u32)>,
    /// The version bytes of each table, as the file gives them (BB, gain, radio, NCTL).
    pub versions: [[u8; 4]; 4],
    /// TX power tracking of path A: the offsets for a falling and for a rising temperature.
    pub thermal: Option<ThermalRows>,
}

/// One row of TX power tracking offsets.
pub type SwingRow = [i8; SWING_STEPS];

/// The TX power tracking rows of path A: index 0 for 2.4 GHz, 1-3 for the 5 GHz sub-bands 1, 3 and 4.
#[derive(Debug, Clone, Copy)]
pub struct ThermalRows {
    pub down: [SwingRow; 4],
    pub up: [SwingRow; 4],
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    bytes.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// The path-A rows of a TX power tracking element: its body is a bitmap of the row types present
/// (`rtw89_fw_txpwr_trk_type`: 6 GHz types 0-3 with four rows each, 5 GHz 4-7 with three, 2.4 GHz 8-15 with one),
/// a reserved word and the rows of 30 signed bytes in type order. Path A is type 6/7 (5 GHz, falling/rising) and
/// 10/11 (2.4 GHz).
fn thermal_rows(body: &[u8]) -> Option<ThermalRows> {
    let bitmap = u32_at(body, 0)?;
    let row = |index: usize| -> Option<SwingRow> {
        let at = 8 + index * SWING_STEPS;
        body.get(at..at + SWING_STEPS)?.iter().map(|b| *b as i8).collect::<Vec<_>>().try_into().ok()
    };
    let mut offset = 0;
    let mut out = ThermalRows { down: [[0; SWING_STEPS]; 4], up: [[0; SWING_STEPS]; 4] };
    let mut found = 0;
    for kind in 0..16u32 {
        if bitmap & (1 << kind) == 0 {
            continue;
        }
        let row_count = match kind {
            0..=3 => 4,
            4..=7 => 3,
            _ => 1,
        };
        match kind {
            6 | 7 => {
                for sub in 0..3 {
                    let r = row(offset + sub)?;
                    if kind == 6 {
                        out.down[1 + sub] = r
                    } else {
                        out.up[1 + sub] = r
                    }
                }
                found += 1;
            }
            10 => {
                out.down[0] = row(offset)?;
                found += 1;
            }
            11 => {
                out.up[0] = row(offset)?;
                found += 1;
            }
            _ => {}
        }
        offset += row_count;
    }
    (found == 4).then_some(out)
}

/// One firmware element.
#[derive(Debug, Clone, Copy)]
pub struct Element<'a> {
    pub id: u32,
    pub version: [u8; 4],
    /// The chip variant the element is for; 0 for all.
    pub aid: u16,
    /// The 8 element-specific bytes of the header followed by the body.
    pub private_and_body: &'a [u8],
    /// The body after the header.
    pub body: &'a [u8],
}

/// The elements of `file`, in file order.
pub fn elements(file: &[u8]) -> Result<Vec<Element<'_>>, String> {
    if file.first() != Some(&0xff) {
        return Err("not a multi-firmware file".into());
    }
    let count = usize::from(*file.get(1).ok_or("empty file")?);
    if count == 0 {
        return Err("no firmware in the file".into());
    }
    let last = 16 + (count - 1) * 16;
    let offset = u32_at(file, last + 4).ok_or("the entry table runs past the file")? as usize;
    let size = u32_at(file, last + 8).ok_or("the entry table runs past the file")? as usize;
    let mut at = (offset + size).next_multiple_of(ELEMENT_ALIGN);
    let mut out = Vec::new();
    while at + HEADER_BYTES < file.len() {
        let id = u32_at(file, at).unwrap_or(u32::MAX);
        let length = u32_at(file, at + 4).unwrap_or(0) as usize;
        let end = at + HEADER_BYTES + length;
        if end > file.len() {
            return Err(format!("the element at {at:#x} runs past the file"));
        }
        out.push(Element {
            id,
            version: file[at + 8..at + 12].try_into().map_err(|_| "short header")?,
            aid: u16::from_le_bytes([file[at + 12], file[at + 13]]),
            private_and_body: &file[at + 24..end],
            body: &file[at + HEADER_BYTES..end],
        });
        at = end.next_multiple_of(ELEMENT_ALIGN);
    }
    Ok(out)
}

/// The register tables in `file`. The first element of each kind wins, as in Linux; elements for another
/// "aid" (a variant of the chip) are skipped.
pub fn parse(file: &[u8], aid: u16) -> Result<Elements, String> {
    let mut out = Elements::default();
    let mut found = [false; 4];
    for element in elements(file)? {
        let ours = element.aid == 0 || element.aid == aid;
        if element.id == ID_TXPWR_TRK && out.thermal.is_none() && ours {
            out.thermal = thermal_rows(element.private_and_body);
        }
        let slot = match element.id {
            ID_BB_REG => Some(0),
            ID_BB_GAIN => Some(1),
            ID_RADIO_A => Some(2),
            ID_RF_NCTL => Some(3),
            _ => None,
        };
        if let Some(slot) = slot {
            // The radio element names its path in its first private byte; only path A exists on this chip.
            let path_a = element.id != ID_RADIO_A || element.private_and_body[0] == 0;
            if !found[slot] && path_a && ours {
                let regs: Vec<(u32, u32)> = element
                    .body
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .map(|p| {
                        (u32::from_le_bytes([p[0], p[1], p[2], p[3]]), u32::from_le_bytes([p[4], p[5], p[6], p[7]]))
                    })
                    .collect();
                out.versions[slot] = element.version;
                match slot {
                    0 => out.bb = regs,
                    1 => out.bb_gain = regs,
                    2 => out.radio_a = regs,
                    _ => out.nctl = regs,
                }
                found[slot] = true;
            }
        }
    }
    for (slot, name) in ["BB", "BB gain", "radio A", "NCTL"].iter().enumerate() {
        if !found[slot] {
            return Err(format!("the firmware file has no {name} table"));
        }
    }
    Ok(out)
}

const COND_IF: u32 = 0x8;
const COND_ELIF: u32 = 0x9;
const COND_ELSE: u32 = 0xa;
const COND_END: u32 = 0xb;
const COND_CHECK: u32 = 0x4;
const DONT_CARE: u32 = 0xff;

fn target(address: u32) -> u32 {
    address & 0x0fff_ffff
}

fn compare(rfe: u32, cv: u32) -> u32 {
    (rfe & 0xff) << 16 | (cv & 0xff)
}

/// The lines of `table` for a board of type `rfe` and a chip of cut `cv`, in order, without headlines and
/// condition lines.
pub fn select(table: &[(u32, u32)], rfe: u8, cv: u8) -> Result<Vec<(u32, u32)>, String> {
    let headlines = table.iter().take_while(|(a, _)| a >> 28 == 0xf).count();
    let (rfe, cv) = (u32::from(rfe), u32::from(cv));
    let chosen = if headlines == 0 {
        0
    } else {
        let lines = &table[..headlines];
        let exact = lines.iter().position(|(a, _)| target(*a) == compare(rfe, cv));
        let any_cut = || lines.iter().position(|(a, _)| target(*a) == compare(rfe, DONT_CARE));
        // Else the highest cut listed for this board, else the highest cut listed for any board.
        let highest = |want_rfe: u32| {
            let mut best: Option<(u32, usize)> = None;
            for (i, (a, _)) in lines.iter().enumerate() {
                if (a >> 16) & 0xff == want_rfe && best.is_none_or(|(c, _)| a & 0xff >= c) {
                    best = Some((a & 0xff, i));
                }
            }
            best.map(|(_, i)| i)
        };
        exact
            .or_else(any_cut)
            .or_else(|| highest(rfe))
            .or_else(|| highest(DONT_CARE))
            .ok_or_else(|| format!("no variant of the table for board type {rfe}, cut {cv}"))?
    };
    let wanted = target(table.get(chosen).map(|(a, _)| *a).unwrap_or(0));
    let mut out = Vec::with_capacity(table.len());
    let mut matched = true;
    let mut found = false;
    let mut current = 0;
    for &(address, data) in &table[headlines..] {
        match address >> 28 {
            COND_IF | COND_ELIF => current = target(address),
            COND_ELSE => {
                matched = false;
                if !found {
                    return Err(format!("no branch of the table matches (line {address:08x}/{data:08x})"));
                }
            }
            COND_END => {
                matched = true;
                found = false;
            }
            COND_CHECK => {
                if found {
                    matched = false;
                } else if current == wanted {
                    matched = true;
                    found = true;
                } else {
                    matched = false;
                    found = false;
                }
            }
            _ => {
                if matched {
                    out.push((address, data));
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRMWARE: &str = "../../third_party/realtek-firmware/rtw89/rtw8851b_fw-1.bin";

    #[test]
    fn the_file_carries_the_four_tables() {
        let file = std::fs::read(FIRMWARE).unwrap();
        let elements = parse(&file, 0).unwrap();
        assert_eq!(elements.bb.len(), 7816 / 8);
        assert_eq!(elements.bb_gain.len(), 2624 / 8);
        assert_eq!(elements.radio_a.len(), 7824 / 8);
        assert_eq!(elements.nctl.len(), 7928 / 8);
        assert_eq!(elements.bb[0], (0x704, 0x601e_0500));
        assert_eq!(elements.nctl[0], (0x8000, 0x8));
        assert_eq!(elements.radio_a[0], (0xf001_0000, 0));
        let rows = elements.thermal.unwrap();
        for band in 0..4 {
            assert_eq!((rows.down[band][0], rows.up[band][0]), (0, 0));
            assert!(rows.down[band].iter().chain(&rows.up[band]).any(|v| *v != 0));
        }
    }

    #[test]
    fn the_file_without_elements_is_refused() {
        let file = std::fs::read("../../third_party/realtek-firmware/rtw89/rtw8851b_fw.bin").unwrap();
        assert!(parse(&file, 0).is_err());
    }

    #[test]
    fn a_board_of_type_4_cut_b_gets_its_own_radio_lines() {
        let file = std::fs::read(FIRMWARE).unwrap();
        let elements = parse(&file, 0).unwrap();
        let radio = select(&elements.radio_a, 4, 1).unwrap();
        assert!(!radio.is_empty() && radio.len() < elements.radio_a.len());
        assert!(radio.iter().all(|(a, _)| a >> 28 == 0));
        let gain = select(&elements.bb_gain, 4, 1).unwrap();
        assert!(!gain.is_empty() && gain.len() < elements.bb_gain.len());
        // A table without headlines keeps every plain line.
        let bb = select(&elements.bb, 4, 1).unwrap();
        assert!(bb.len() > 900);
        assert_eq!(bb[0], (0x704, 0x601e_0500));
    }

    #[test]
    fn conditions_keep_only_the_matching_branch() {
        let table = [
            (0xf004_0001, 0),
            (0xf001_0001, 0),
            (0x8004_0001, 0),
            (0x4000_0000, 0),
            (0x0000_0010, 1),
            (0x9001_0001, 0),
            (0x4000_0000, 0),
            (0x0000_0010, 2),
            (0xb000_0000, 0),
            (0x0000_0020, 3),
        ];
        assert_eq!(select(&table, 4, 1).unwrap(), [(0x10, 1), (0x20, 3)]);
        assert_eq!(select(&table, 1, 1).unwrap(), [(0x10, 2), (0x20, 3)]);
        // Board 4 with another cut falls back to the highest cut listed for board 4.
        assert_eq!(select(&table, 4, 0).unwrap(), [(0x10, 1), (0x20, 3)]);
    }
}
