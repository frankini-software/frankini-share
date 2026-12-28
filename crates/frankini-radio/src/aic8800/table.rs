// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The patch table that comes with the AIC8800D80's firmware: named sections of address and value pairs to write
//! into the chip before its Wi-Fi firmware starts. The first section says where the other files go.

use super::wire::le32;

const TAG: &[u8] = b"AICBT_PT_TAG";
const LAYOUT: u32 = 0;
/// The Bluetooth part's settings: the host fills them in.
pub const SETTINGS: u32 = 3;
/// Switches the Bluetooth part on: it needs a moment after.
pub const POWER_ON: u32 = 4;
/// Text, not pairs to write.
pub const VERSION: u32 = 6;
/// Pairs of the layout section that are written like the others'; the rest only inform the host.
const LAYOUT_WRITTEN: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub kind: u32,
    pub pairs: Vec<(u32, u32)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    /// Where the address file and the patch file go.
    pub addresses: u32,
    pub patch: u32,
    /// The further patch files: their number (in the file's name) and where they go.
    pub further: Vec<(u32, u32)>,
    /// What to write, in order.
    pub sections: Vec<Section>,
}

pub fn parse(file: &[u8]) -> Result<Table, String> {
    if !file.starts_with(TAG) {
        return Err("the patch table does not start with its tag".into());
    }
    let mut sections = Vec::new();
    let mut at = 16;
    while at < file.len() {
        // A name of 16 bytes, the kind, the number of pairs.
        let (Some(kind), Some(count)) = (le32(file, at + 16), le32(file, at + 20)) else {
            return Err(format!("the patch table ends inside a section's header at {at}"));
        };
        at += 24;
        if kind >= 1000 || count == 0 {
            continue;
        }
        let size = usize::try_from(count).ok().and_then(|n| n.checked_mul(8));
        let Some(bytes) = size.and_then(|n| at.checked_add(n)).and_then(|end| file.get(at..end)) else {
            return Err(format!("the patch table's section of kind {kind} says {count} pairs, more than are left"));
        };
        at += bytes.len();
        let pairs = bytes.as_chunks::<8>().0.iter().filter_map(|p| Some((le32(p, 0)?, le32(p, 4)?))).collect();
        sections.push(Section { kind, pairs });
    }
    let layout = match sections.first_mut() {
        Some(s) if s.kind == LAYOUT && s.pairs.len() > LAYOUT_WRITTEN => s,
        _ => return Err("the patch table does not start with its layout section".into()),
    };
    let informing = layout.pairs.split_off(LAYOUT_WRITTEN);
    let count = informing[0].1 as usize;
    let further = informing.get(1..).and_then(|f| f.get(..count)).ok_or("the patch table misses further patches")?;
    let (addresses, patch) = (layout.pairs[0].1, layout.pairs[1].1);
    Ok(Table { addresses, patch, further: further.to_vec(), sections })
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn section(kind: u32, pairs: &[(u32, u32)]) -> Vec<u8> {
        let mut out = b"SECTION\0\0\0\0\0\0\0\0\0".to_vec();
        out.extend(kind.to_le_bytes());
        out.extend((pairs.len() as u32).to_le_bytes());
        for (address, value) in pairs {
            out.extend(address.to_le_bytes());
            out.extend(value.to_le_bytes());
        }
        out
    }

    pub fn file() -> Vec<u8> {
        let mut out = b"AICBT_PT_TAG\0\0\0\0".to_vec();
        out.extend(section(0, &[(0xa0, 0x2000), (0xa4, 0x3000), (0xb0, 1), (0xb0, 1), (1, 1), (0, 0x4000)]));
        out.extend(section(1000, &[]));
        out.extend(section(3, &[0x10, 0x14, 0x18, 0x1c, 0x24, 0x28, 0x2c, 0x30, 0x34].map(|address| (address, 0))));
        out.extend(section(4, &[(0x20, 0x80)]));
        out
    }

    #[test]
    fn a_table_says_where_the_files_go_and_what_to_write() {
        let table = parse(&file()).unwrap();
        assert_eq!((table.addresses, table.patch), (0x2000, 0x3000));
        assert_eq!(table.further, [(0, 0x4000)]);
        assert_eq!(
            table.sections.iter().map(|s| (s.kind, s.pairs.len())).collect::<Vec<_>>(),
            [(0, 4), (3, 9), (4, 1)]
        );
    }

    #[test]
    fn a_broken_table_is_refused() {
        let good = file();
        assert!(parse(&[]).is_err());
        assert!(parse(&good[..good.len() - 1]).is_err());
        assert!(parse(&good[..30]).is_err());
        // A count past the file, and one whose size overflows.
        for count in [100u32, u32::MAX] {
            let mut bad = good.clone();
            bad[36..40].copy_from_slice(&count.to_le_bytes());
            assert!(parse(&bad).is_err());
        }
        // More further patches than pairs.
        let mut bad = good;
        bad[16 + 24 + 4 * 8 + 4] = 9;
        assert!(parse(&bad).is_err());
    }
}
