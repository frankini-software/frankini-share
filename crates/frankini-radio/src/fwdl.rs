// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The Wi-Fi firmware of the RTL8851B: which image of the file the chip needs, and the packets that carry it.
//!
//! The file layout and the packet formats follow Realtek's rtw89 driver for Linux (Copyright (c) Realtek
//! Corporation, under GPL-2.0 OR BSD-3-Clause; used here under BSD-3-Clause).
//!
//! The file is a container: a 16-byte header (`0xff`, entry count, version) and 16-byte entries (cut, type,
//! test flag, offset, size). An image starts with a header of 32 bytes, one 16-byte descriptor per section, and an
//! optional "dynamic" part that is not sent; the sections follow it.

/// Image types in the container.
const TYPE_NORMAL: u8 = 1;
const TYPE_NORMAL_CE: u8 = 5;

/// The longest piece of a section in one packet.
pub const CHUNK_BYTES: usize = 2020;

/// The DMA channel of firmware commands and downloads, and the descriptor bit that marks download data.
const CHANNEL_H2C: u32 = 12;
const FW_DL: u32 = 1 << 20;
const DESCRIPTOR_BYTES: usize = 24;

/// One image of the container, ready to send.
#[derive(Debug)]
pub struct Image<'a> {
    pub cut: u8,
    pub version: [u8; 4],
    /// The header as sent: base and section descriptors, without the dynamic part.
    pub header: Vec<u8>,
    pub sections: Vec<&'a [u8]>,
}

fn u32_at(bytes: &[u8], at: usize) -> Result<u32, String> {
    bytes
        .get(at..at + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| format!("the firmware file ends before offset {at:#x}"))
}

/// The normal firmware image for a chip of cut `cut`: the "CE" build of the highest cut not above it, else the
/// plain normal build.
pub fn select(file: &[u8], cut: u8) -> Result<Image<'_>, String> {
    if file.first() != Some(&0xff) {
        return Err("not a multi-firmware file".into());
    }
    let count = usize::from(file[1]);
    let mut entries = Vec::new();
    for i in 0..count {
        let at = 16 + i * 16;
        let entry = file.get(at..at + 16).ok_or("the entry table runs past the file")?;
        entries.push((entry[0], entry[1], entry[2], u32_at(file, at + 4)? as usize, u32_at(file, at + 8)? as usize));
    }
    let pick = |kind: u8| {
        entries
            .iter()
            .filter(|(cv, t, mp, _, _)| *t == kind && *mp == 0 && *cv <= cut)
            .max_by_key(|(cv, ..)| *cv)
            .copied()
    };
    let (cv, _, _, offset, size) =
        pick(TYPE_NORMAL_CE).or_else(|| pick(TYPE_NORMAL)).ok_or("no normal firmware for this cut")?;
    let image = file.get(offset..offset + size).ok_or("the image runs past the file")?;
    parse_image(image, cv)
}

fn parse_image(image: &[u8], cut: u8) -> Result<Image<'_>, String> {
    let w3 = u32_at(image, 12)?;
    if w3 >> 24 != 0 {
        return Err(format!("firmware header version {} is not handled", w3 >> 24));
    }
    let w1 = u32_at(image, 4)?;
    let sections = ((u32_at(image, 24)? >> 8) & 0xff) as usize;
    if sections == 0 || sections > 10 {
        return Err(format!("{sections} sections"));
    }
    let w7 = u32_at(image, 28)?;
    let base = 32 + 16 * sections;
    let full = if w7 & (1 << 16) != 0 { ((w3 >> 16) & 0xff) as usize } else { base };
    if full < base {
        return Err("the header is shorter than its sections".into());
    }
    let mut header = image.get(..base).ok_or("the image is shorter than its header")?.to_vec();
    // The size of the pieces the sections are sent in.
    let w7 = (w7 & !0xffff) | CHUNK_BYTES as u32;
    header[28..32].copy_from_slice(&w7.to_le_bytes());
    let mut at = full;
    let mut data = Vec::new();
    for i in 0..sections {
        let s1 = u32_at(image, 32 + 16 * i + 4)?;
        let s2 = u32_at(image, 32 + 16 * i + 8)?;
        let mut length = (s1 & 0x00ff_ffff) as usize;
        if s1 & (1 << 28) != 0 {
            length += 8;
        }
        let kind = (s1 >> 24) & 0xf;
        data.push(image.get(at..at + length).ok_or("a section runs past the image")?);
        at += length;
        // A security section is followed by signatures, which are only for chips with secure boot.
        if kind == 9 {
            at += s2 as usize * 512;
        }
    }
    if at != image.len() {
        return Err(format!("the sections end at {at:#x}, the image at {:#x}", image.len()));
    }
    Ok(Image { cut, version: w1.to_le_bytes(), header, sections: data })
}

/// A bulk packet for the firmware channel: the 24-byte descriptor and `payload`, with 4 bytes more when the whole
/// would be a multiple of 512 bytes (the chip would wait for a zero-length packet).
pub fn packet(payload: &[u8], download_data: bool) -> Vec<u8> {
    let mut length = payload.len();
    let pad = (DESCRIPTOR_BYTES + length).is_multiple_of(512);
    if pad {
        length += 4;
    }
    let mut out = Vec::with_capacity(DESCRIPTOR_BYTES + length);
    let dword0 = CHANNEL_H2C << 16 | if download_data { FW_DL } else { 0 };
    out.extend_from_slice(&dword0.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(length as u32).to_le_bytes());
    out.extend_from_slice(&[0u8; 12]);
    out.extend_from_slice(payload);
    if pad {
        out.extend_from_slice(&[0u8; 4]);
    }
    out
}

/// The header packet's payload: an 8-byte firmware-command header (category MAC, class firmware download,
/// function 0, sequence 0) and the image header.
pub fn header_payload(image: &Image) -> Vec<u8> {
    let category_mac = 1u32;
    let class_download = 3u32;
    let h0 = category_mac | class_download << 2;
    let h1 = (8 + image.header.len()) as u32 & 0x3fff;
    let mut out = Vec::with_capacity(8 + image.header.len());
    out.extend_from_slice(&h0.to_le_bytes());
    out.extend_from_slice(&h1.to_le_bytes());
    out.extend_from_slice(&image.header);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRMWARE: &str = "../../third_party/realtek-firmware/rtw89/rtw8851b_fw.bin";

    #[test]
    fn a_b_cut_chip_gets_the_second_image_with_three_sections() {
        let file = std::fs::read(FIRMWARE).unwrap();
        let image = select(&file, 1).unwrap();
        assert_eq!(image.cut, 1);
        assert_eq!(image.header.len(), 80);
        assert_eq!(image.sections.iter().map(|s| s.len()).collect::<Vec<_>>(), [0x42a00, 0x2ee0, 0x3c0]);
        assert_eq!(u32::from_le_bytes(image.header[28..32].try_into().unwrap()) & 0xffff, 2020);
        let a = select(&file, 0).unwrap();
        assert_eq!(a.cut, 0);
        assert_eq!(a.sections[0].len(), 0x429d0);
        // A later cut than any image still gets the B one.
        assert_eq!(select(&file, 3).unwrap().cut, 1);
    }

    #[test]
    fn the_header_packet_is_112_bytes_with_its_command_header() {
        let file = std::fs::read(FIRMWARE).unwrap();
        let image = select(&file, 1).unwrap();
        let payload = header_payload(&image);
        assert_eq!(&payload[..8], &[0x0d, 0, 0, 0, 0x58, 0, 0, 0]);
        let packet = packet(&payload, false);
        assert_eq!(packet.len(), 112);
        assert_eq!(&packet[..4], &[0, 0, 0x0c, 0]);
        assert_eq!(&packet[8..12], &[0x58, 0, 0, 0]);
    }

    #[test]
    fn a_packet_that_would_fill_whole_usb_packets_gets_four_bytes_more() {
        let packet = packet(&[1u8; 488], true);
        assert_eq!(packet.len(), 516);
        assert_eq!(&packet[..4], &[0, 0, 0x1c, 0]);
        assert_eq!(&packet[8..12], &[0xec, 0x01, 0, 0]);
        assert_eq!(super::packet(&[1u8; 2020], true).len(), 2044);
    }
}
