// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Writing received frames to a pcap file with a radiotap header (link type 127): the chip's counter as TSFT,
//! the channel's frequency and the signal in dBm, the frame without its FCS.

use std::io::Write;

const LINKTYPE_RADIOTAP: u32 = 127;

/// One frame for the file.
pub struct Record<'a> {
    /// Host time in microseconds since the Unix epoch.
    pub micros: u64,
    pub tsft: u64,
    pub freq_mhz: u16,
    pub rssi: Option<i8>,
    pub frame: &'a [u8],
}

/// The radiotap header of a record: TSFT, flags (no FCS), channel (frequency, 2 GHz or 5 GHz OFDM/CCK flags),
/// antenna signal when known.
pub fn radiotap(r: &Record) -> Vec<u8> {
    let mut present: u32 = 1 << 0 | 1 << 1 | 1 << 3;
    if r.rssi.is_some() {
        present |= 1 << 5;
    }
    let mut h = vec![0u8, 0, 0, 0];
    h.extend_from_slice(&present.to_le_bytes());
    h.extend_from_slice(&r.tsft.to_le_bytes());
    h.push(0);
    h.push(0);
    let flags: u16 = if r.freq_mhz > 3000 { 0x0100 | 0x0040 } else { 0x0080 | 0x0020 };
    h.extend_from_slice(&r.freq_mhz.to_le_bytes());
    h.extend_from_slice(&flags.to_le_bytes());
    if let Some(rssi) = r.rssi {
        h.push(rssi as u8);
    }
    let length = h.len() as u16;
    h[2..4].copy_from_slice(&length.to_le_bytes());
    h
}

/// Writes `records` to `path`.
pub fn write(path: &std::path::Path, records: &[Record]) -> Result<(), String> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&65535u32.to_le_bytes());
    out.extend_from_slice(&LINKTYPE_RADIOTAP.to_le_bytes());
    for r in records {
        let mut packet = radiotap(r);
        packet.extend_from_slice(r.frame);
        out.extend_from_slice(&((r.micros / 1_000_000) as u32).to_le_bytes());
        out.extend_from_slice(&((r.micros % 1_000_000) as u32).to_le_bytes());
        out.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        out.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        out.extend_from_slice(&packet);
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::File::create(path).and_then(|mut f| f.write_all(&out)).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_radiotap_header_has_tsft_flags_channel_and_signal() {
        let r = Record { micros: 0, tsft: 7, freq_mhz: 5220, rssi: Some(-50), frame: &[] };
        let h = radiotap(&r);
        assert_eq!(h.len(), 23);
        assert_eq!(u32::from_le_bytes(h[4..8].try_into().unwrap()), 0x2b);
        assert_eq!(u64::from_le_bytes(h[8..16].try_into().unwrap()), 7);
        assert_eq!(u16::from_le_bytes(h[18..20].try_into().unwrap()), 5220);
        assert_eq!(h[22] as i8, -50);
    }
}
