// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! 802.11 information elements (IEEE 802.11-2020, 9.4.2): `[element id][length][body]`, one after the other. The
//! ones a station of WPA2-Personal needs: SSID, rates, DS parameter set (the channel), HT operation (the primary
//! channel), HT capabilities, the RSN element (9.4.2.24) and the WMM element (Wi-Fi Alliance's, in a vendor
//! element).

/// Element ids.
pub const SSID: u8 = 0;
pub const RATES: u8 = 1;
pub const DS_PARAMS: u8 = 3;
pub const TIM: u8 = 5;
pub const POWER_CAPABILITY: u8 = 33;
pub const SUPPORTED_CHANNELS: u8 = 36;
pub const EXT_CAPABILITIES: u8 = 127;
/// The RSN Extension element (9.4.2.241): its first octet's bit 5 says "SAE hash-to-element".
pub const RSNX: u8 = 244;
/// The BSS membership selector "SAE H2E only" (9.4.2.3, 123), with the basic-rate bit set as networks send it.
pub const SELECTOR_SAE_H2E_ONLY: u8 = 123;
pub const HT_CAPABILITIES: u8 = 45;
pub const RSN: u8 = 48;
pub const EXT_RATES: u8 = 50;
pub const HT_OPERATION: u8 = 61;
pub const VENDOR: u8 = 221;

/// The elements of `data`, in order. Iteration stops at the first element whose length runs past the end; see
/// [`well_formed`].
pub fn elements(data: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let mut rest = data;
    std::iter::from_fn(move || {
        let (&id, after) = rest.split_first()?;
        let (&len, after) = after.split_first()?;
        let body = after.get(..usize::from(len))?;
        rest = &after[usize::from(len)..];
        Some((id, body))
    })
}

/// Whether `data` is whole elements and nothing else.
pub fn well_formed(data: &[u8]) -> bool {
    let mut rest = data;
    while !rest.is_empty() {
        match rest.get(1) {
            Some(&len) if rest.len() >= 2 + usize::from(len) => rest = &rest[2 + usize::from(len)..],
            _ => return false,
        }
    }
    true
}

/// The body of the first element with `id`.
pub fn find(data: &[u8], id: u8) -> Option<&[u8]> {
    elements(data).find(|(element, _)| *element == id).map(|(_, body)| body)
}

/// The first element with `id`, whole (id and length included).
pub fn find_whole(data: &[u8], id: u8) -> Option<Vec<u8>> {
    find(data, id).map(|body| element(id, body))
}

/// An element.
pub fn element(id: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + body.len());
    push(&mut out, id, body);
    out
}

/// Appends an element to `out`. A body is at most 255 bytes.
pub fn push(out: &mut Vec<u8>, id: u8, body: &[u8]) {
    debug_assert!(body.len() <= 255);
    out.push(id);
    out.push(body.len().min(255) as u8);
    out.extend_from_slice(&body[..body.len().min(255)]);
}

/// A cipher or AKM suite: an OUI and a type, as one number (the four bytes, big-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Suite(pub u32);

impl Suite {
    const fn ieee(kind: u8) -> Suite {
        Suite(0x000f_ac00 | kind as u32)
    }

    /// The suite's OUI.
    pub fn oui(self) -> [u8; 3] {
        [(self.0 >> 24) as u8, (self.0 >> 16) as u8, (self.0 >> 8) as u8]
    }
    pub const WEP40: Suite = Suite::ieee(1);
    pub const TKIP: Suite = Suite::ieee(2);
    pub const CCMP: Suite = Suite::ieee(4);
    pub const WEP104: Suite = Suite::ieee(5);
    pub const BIP_CMAC: Suite = Suite::ieee(6);
    pub const GCMP: Suite = Suite::ieee(8);
    pub const AKM_8021X: Suite = Suite::ieee(1);
    pub const AKM_PSK: Suite = Suite::ieee(2);
    pub const AKM_PSK_SHA256: Suite = Suite::ieee(6);
    pub const AKM_SAE: Suite = Suite::ieee(8);

    /// A suite from its four bytes (OUI, type).
    fn read(bytes: &[u8]) -> Suite {
        Suite(u32::from(bytes[0]) << 24 | u32::from(bytes[1]) << 16 | u32::from(bytes[2]) << 8 | u32::from(bytes[3]))
    }

    fn write(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&[(self.0 >> 24) as u8, (self.0 >> 16) as u8, (self.0 >> 8) as u8, self.0 as u8]);
    }
}

/// The RSN capabilities' bits we look at.
pub mod caps {
    /// Management frame protection required.
    pub const MFPR: u16 = 1 << 6;
    /// Management frame protection capable.
    pub const MFPC: u16 = 1 << 7;
    /// The PTKSA and GTKSA replay counter fields (bits 2-3 and 4-5: 1, 2, 4 or 16 counters).
    pub const REPLAY_COUNTERS: u16 = 0x003c;
}

/// An RSN element's content (9.4.2.24). Fields left out at the end of the element take their defaults: group and
/// pairwise CCMP, AKM 802.1X, no capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rsn {
    pub group: Suite,
    pub pairwise: Vec<Suite>,
    pub akms: Vec<Suite>,
    pub capabilities: u16,
    /// The PMKID Count field: `None` when the element stops before it. PMKIDs themselves are skipped on reading
    /// and never written (a written element says 0).
    pub pmkid_count: Option<u16>,
    pub group_management: Option<Suite>,
}

/// Why an RSN element is not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsnError {
    /// A version other than 1.
    Version,
    /// A list or field cut short.
    Truncated,
    /// A count of zero (a list must hold a suite).
    EmptyList,
    /// Longer than an element's body can be (255 bytes).
    TooLong,
}

/// A list of suites: a count, then the suites.
fn read_list(body: &mut &[u8]) -> Result<Option<Vec<Suite>>, RsnError> {
    if body.is_empty() {
        return Ok(None);
    }
    let count = usize::from(u16::from_le_bytes([body[0], *body.get(1).ok_or(RsnError::Truncated)?]));
    if count == 0 {
        return Err(RsnError::EmptyList);
    }
    let bytes = body.get(2..2 + 4 * count).ok_or(RsnError::Truncated)?;
    let list = bytes.chunks(4).map(Suite::read).collect();
    *body = &body[2 + 4 * count..];
    Ok(Some(list))
}

impl Rsn {
    /// Reads an RSN element's body (without its id and length). What is read always writes back as an element
    /// ([`Rsn::to_element`]): the body is at most 255 bytes.
    pub fn parse(body: &[u8]) -> Result<Rsn, RsnError> {
        if body.len() > 255 {
            return Err(RsnError::TooLong);
        }
        let version = body.get(..2).ok_or(RsnError::Truncated)?;
        if version != [1, 0] {
            return Err(RsnError::Version);
        }
        let mut rest = &body[2..];
        let mut rsn = Rsn {
            group: Suite::CCMP,
            pairwise: vec![Suite::CCMP],
            akms: vec![Suite::AKM_8021X],
            capabilities: 0,
            pmkid_count: None,
            group_management: None,
        };
        if rest.is_empty() {
            return Ok(rsn);
        }
        rsn.group = Suite::read(rest.get(..4).ok_or(RsnError::Truncated)?);
        rest = &rest[4..];
        if let Some(list) = read_list(&mut rest)? {
            rsn.pairwise = list;
        }
        if let Some(list) = read_list(&mut rest)? {
            rsn.akms = list;
        }
        if rest.is_empty() {
            return Ok(rsn);
        }
        let caps = rest.get(..2).ok_or(RsnError::Truncated)?;
        rsn.capabilities = u16::from_le_bytes([caps[0], caps[1]]);
        rest = &rest[2..];
        if rest.is_empty() {
            return Ok(rsn);
        }
        let count = rest.get(..2).ok_or(RsnError::Truncated)?;
        let pmkids = u16::from_le_bytes([count[0], count[1]]);
        rsn.pmkid_count = Some(pmkids);
        rest = rest.get(2 + 16 * usize::from(pmkids)..).ok_or(RsnError::Truncated)?;
        if !rest.is_empty() {
            rsn.group_management = Some(Suite::read(rest.get(..4).ok_or(RsnError::Truncated)?));
        }
        Ok(rsn)
    }

    /// The whole element (id, length, body), without PMKIDs: the PMKID Count field (as 0) when `pmkid_count` is
    /// set or a group management cipher follows it.
    pub fn to_element(&self) -> Vec<u8> {
        let mut body = vec![1, 0];
        self.group.write(&mut body);
        for list in [&self.pairwise, &self.akms] {
            body.extend_from_slice(&(list.len() as u16).to_le_bytes());
            for suite in list {
                suite.write(&mut body);
            }
        }
        body.extend_from_slice(&self.capabilities.to_le_bytes());
        if self.pmkid_count.is_some() || self.group_management.is_some() {
            body.extend_from_slice(&[0, 0]);
        }
        if let Some(suite) = self.group_management {
            suite.write(&mut body);
        }
        element(RSN, &body)
    }

    /// WPA2-Personal with CCMP as we announce it (as an access point) and ask for it (as a station): group and
    /// pairwise CCMP, AKM PSK, no PMF.
    pub fn wpa2_personal() -> Rsn {
        Rsn {
            group: Suite::CCMP,
            pairwise: vec![Suite::CCMP],
            akms: vec![Suite::AKM_PSK],
            capabilities: 0,
            pmkid_count: None,
            group_management: None,
        }
    }

    /// What a station of ours asks of a network announcing `self`: [`Rsn::wpa2_personal`] in the layout of the
    /// network's own element (a PMKID Count of 0 when the network's element carries the field: Windows' hotspot on an
    /// Intel card does, `30 16 … 3c 00 00 00`, and refused ours without it with status 45), with the network's own
    /// PTKSA and GTKSA replay counter counts (we keep one counter per TID, 16 and one more, so any count the AP uses
    /// is true of us; an AP may refuse a station whose RSN capabilities disagree with its own: status 45, "invalid
    /// RSNE capabilities", seen from Windows' hotspot on the first hardware run), or why it cannot join. A network
    /// that requires PMF, or offers neither PSK nor CCMP, or uses TKIP for group traffic, is not joined.
    pub fn choose_for_station(&self) -> Result<Rsn, &'static str> {
        if !self.akms.contains(&Suite::AKM_PSK) {
            return Err("the network offers no WPA2-Personal (PSK) key management");
        }
        if !self.pairwise.contains(&Suite::CCMP) {
            return Err("the network offers no CCMP for unicast traffic");
        }
        if self.group != Suite::CCMP {
            return Err("the network's group traffic is not CCMP");
        }
        if self.capabilities & caps::MFPR != 0 {
            return Err("the network requires management frame protection");
        }
        Ok(Rsn {
            capabilities: self.capabilities & caps::REPLAY_COUNTERS,
            pmkid_count: self.pmkid_count.map(|_| 0),
            ..Rsn::wpa2_personal()
        })
    }
}

/// What our station can bring to a network's choice: a password usable for SAE (any length), and a PMK for PSK (a
/// passphrase of 8 to 63 printable characters).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Credentials {
    pub sae: bool,
    pub psk: bool,
}

/// What a station of ours uses on a network: its RSN element (whole, in the network's layout), the AKM, whether
/// management frame protection is on, and for SAE which password element derivation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    pub rsn: Rsn,
    pub akm: crate::wlan::keys::Akm,
    pub pmf: bool,
    pub sae: Option<crate::wlan::sae::Variant>,
}

impl Rsn {
    /// The station's choice on a network announcing `self` (and, with `h2e`, an RSN Extension element saying SAE
    /// hash-to-element, or the "SAE H2E only" selector): SAE first (WPA3-Personal, management frame protection
    /// required by us and agreed by the network's MFPC), else PSK (with management frame protection only when the
    /// network requires it), else PSK-SHA256. Pairwise and group CCMP-128 are required; a network whose group
    /// management cipher is not BIP-CMAC-128 is not joined with protection. Our element mirrors the network's
    /// layout (the PMKID Count when it has one) and its replay counter counts.
    pub fn choose(&self, credentials: Credentials, h2e: bool) -> Result<Choice, &'static str> {
        use crate::wlan::keys::Akm;
        use crate::wlan::sae::Variant;
        if !self.pairwise.contains(&Suite::CCMP) {
            return Err("the network offers no CCMP for unicast traffic");
        }
        if self.group != Suite::CCMP {
            return Err("the network's group traffic is not CCMP");
        }
        let bip_ok = self.group_management.is_none_or(|suite| suite == Suite::BIP_CMAC);
        let protected = |akm: Suite| Rsn {
            group: Suite::CCMP,
            pairwise: vec![Suite::CCMP],
            akms: vec![akm],
            capabilities: caps::MFPC | caps::MFPR | (self.capabilities & caps::REPLAY_COUNTERS),
            pmkid_count: self.pmkid_count.map(|_| 0),
            group_management: self.group_management.map(|_| Suite::BIP_CMAC),
        };
        let sae_possible = self.akms.contains(&Suite::AKM_SAE) && credentials.sae;
        if sae_possible && self.capabilities & caps::MFPC != 0 && bip_ok {
            let variant = if h2e { Variant::HashToElement } else { Variant::HuntingAndPecking };
            return Ok(Choice { rsn: protected(Suite::AKM_SAE), akm: Akm::Sae, pmf: true, sae: Some(variant) });
        }
        let pmf_required = self.capabilities & caps::MFPR != 0;
        for (suite, akm) in [(Suite::AKM_PSK, Akm::Psk), (Suite::AKM_PSK_SHA256, Akm::PskSha256)] {
            if !self.akms.contains(&suite) || !credentials.psk {
                continue;
            }
            if pmf_required {
                if !bip_ok {
                    return Err("the network's management frame protection uses another cipher than BIP-CMAC-128");
                }
                return Ok(Choice { rsn: protected(suite), akm, pmf: true, sae: None });
            }
            let rsn = Rsn {
                akms: vec![suite],
                capabilities: self.capabilities & caps::REPLAY_COUNTERS,
                pmkid_count: self.pmkid_count.map(|_| 0),
                ..Rsn::wpa2_personal()
            };
            return Ok(Choice { rsn, akm, pmf: false, sae: None });
        }
        Err(if self.akms.contains(&Suite::AKM_SAE) && !credentials.psk && !credentials.sae {
            "no password for the network"
        } else if sae_possible {
            "the network offers SAE without management frame protection, or with another cipher than BIP-CMAC-128"
        } else if self.akms.contains(&Suite::AKM_SAE) {
            "the network is WPA3-Personal (SAE) only"
        } else {
            "the network offers no WPA2- or WPA3-Personal key management"
        })
    }
}

/// Whether `ies` say SAE hash-to-element: the RSN Extension element's bit 5, or the "SAE H2E only" selector among
/// the rates.
pub fn sae_h2e(ies: &[u8]) -> bool {
    let rsnx = find(ies, RSNX).and_then(|body| body.first()).is_some_and(|octet| octet & 0x20 != 0);
    let selector = [RATES, EXT_RATES]
        .iter()
        .filter_map(|&id| find(ies, id))
        .flatten()
        .any(|rate| rate & 0x7f == SELECTOR_SAE_H2E_ONLY);
    rsnx || selector
}

/// Our RSN Extension element saying SAE hash-to-element (field length 0: one octet).
pub fn rsnx_h2e() -> Vec<u8> {
    element(RSNX, &[0x20])
}

/// Whether `ies` hold a WMM element (Wi-Fi Alliance OUI 00:50:f2, type 2, subtype 0 or 1).
pub fn has_wmm(ies: &[u8]) -> bool {
    elements(ies)
        .any(|(id, body)| id == VENDOR && body.len() >= 5 && body[..4] == [0x00, 0x50, 0xf2, 0x02] && body[4] <= 1)
}

/// Our WMM information element (subtype 0, version 1, no U-APSD).
pub fn wmm_information() -> Vec<u8> {
    element(VENDOR, &[0x00, 0x50, 0xf2, 0x02, 0x00, 0x01, 0x00])
}

/// Whether `channel` is a 20 MHz channel of the 2.4 or 5 GHz band.
pub fn is_channel(channel: u8) -> bool {
    matches!(channel, 1..=14)
        || matches!(channel, 36..=64 | 100..=144 if channel.is_multiple_of(4))
        || matches!(channel, 149..=177 if channel % 4 == 1)
}

/// The channel a beacon or probe response is about: its DS parameter set, else its HT operation's primary channel. As it
/// is written there, possible or not.
pub fn channel(ies: &[u8]) -> Option<u8> {
    find(ies, DS_PARAMS)
        .and_then(|body| body.first().copied())
        .or_else(|| find(ies, HT_OPERATION).and_then(|body| body.first().copied()))
}

/// Our supported rates for a channel, in units of 500 kb/s with the basic-rate bit where the band's mandatory
/// rates are: the Supported Rates element and, on 2.4 GHz, the Extended Supported Rates element.
pub fn rates(channel: u8) -> Vec<u8> {
    let mut out = Vec::new();
    if channel <= 14 {
        push(&mut out, RATES, &[0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]);
        push(&mut out, EXT_RATES, &[0x30, 0x48, 0x60, 0x6c]);
    } else {
        push(&mut out, RATES, &[0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c]);
    }
    out
}

/// Our HT Capabilities element: 20 MHz, short GI at 20 MHz, SM power save off, one spatial stream (MCS 0-7),
/// A-MPDUs up to 64 KiB with 4 µs spacing. **Hardware phase**: what the RTL8851B receives at the width the
/// station runs (`Stick::open_with`); 40 MHz and VHT may be announced once the radio follows the AP's width.
pub fn ht_capabilities() -> Vec<u8> {
    let mut body = [0u8; 26];
    // HT Capability Information: SM power save disabled (bits 2-3 = 3), short GI for 20 MHz (bit 5).
    body[..2].copy_from_slice(&(0x000c_u16 | 1 << 5).to_le_bytes());
    // A-MPDU parameters: maximum length exponent 3 (64 KiB), minimum spacing 5 (4 µs).
    body[2] = 0x03 | 5 << 2;
    // Supported MCS set: MCS 0-7 received.
    body[3] = 0xff;
    element(HT_CAPABILITIES, &body)
}

/// Membership selectors that a Supported Rates element may carry (HT PHY, VHT PHY, SAE hash-to-element, and the
/// later ones): not rates.
pub fn is_selector(rate: u8) -> bool {
    matches!(rate & 0x7f, 121..=127)
}

/// The Supported Rates element and, past eight rates, the Extended Supported Rates element.
pub fn rate_elements(rates: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let (first, rest) = rates.split_at(rates.len().min(8));
    push(&mut out, RATES, first);
    if !rest.is_empty() {
        push(&mut out, EXT_RATES, &rest[..rest.len().min(255)]);
    }
    out
}

/// Our Power Capability element (minimum and maximum transmit power in dBm), for a network that uses spectrum
/// management.
pub fn power_capability() -> Vec<u8> {
    element(POWER_CAPABILITY, &[0, 20])
}

/// Our Supported Channels element for the band of `channel`: first channel and number of channels per run.
pub fn supported_channels(channel: u8) -> Vec<u8> {
    if channel <= 14 {
        element(SUPPORTED_CHANNELS, &[1, 13])
    } else {
        element(SUPPORTED_CHANNELS, &[36, 8, 100, 12, 149, 5])
    }
}

/// Our Extended Capabilities element: none of its capabilities claimed, for a network that announces the element.
pub fn extended_capabilities() -> Vec<u8> {
    element(EXT_CAPABILITIES, &[0; 8])
}

/// The 2.4 or 5 GHz channel of a frequency in MHz.
pub fn channel_of_frequency(mhz: u32) -> Option<u8> {
    match mhz {
        2484 => Some(14),
        2412..=2472 if (mhz - 2407).is_multiple_of(5) => Some(((mhz - 2407) / 5) as u8),
        5160..=5885 if (mhz - 5000).is_multiple_of(5) => Some(((mhz - 5000) / 5) as u8),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_channels_are_those_of_the_two_bands() {
        let all: Vec<u8> = (0..=255).filter(|c| is_channel(*c)).collect();
        let five = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144];
        let high = [149, 153, 157, 161, 165, 169, 173, 177];
        assert_eq!(all, (1..=14).chain(five).chain(high).collect::<Vec<u8>>());
    }

    #[test]
    fn elements_stop_at_a_truncated_one() {
        let data = [0, 3, b'a', b'b', b'c', 3, 1, 6, 48, 9, 1];
        let found: Vec<_> = elements(&data).collect();
        assert_eq!(found, vec![(0, &b"abc"[..]), (3, &[6][..])]);
        assert!(!well_formed(&data));
        assert!(well_formed(&data[..8]));
        assert_eq!(find(&data, 3), Some(&[6][..]));
        assert_eq!(channel(&data), Some(6));
        assert_eq!(find_whole(&data, 0), Some(vec![0, 3, b'a', b'b', b'c']));
    }

    #[test]
    fn a_wpa2_personal_element_reads_and_writes_back() {
        let element = [48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0x0c, 0];
        let rsn = Rsn::parse(&element[2..]).unwrap();
        assert_eq!(rsn.group, Suite::CCMP);
        assert_eq!(rsn.pairwise, vec![Suite::CCMP]);
        assert_eq!(rsn.akms, vec![Suite::AKM_PSK]);
        assert_eq!(rsn.capabilities, 0x000c);
        assert_eq!(rsn.to_element(), element.to_vec());
        assert_eq!(Rsn::wpa2_personal().to_element()[..20], element[..20]);
    }

    #[test]
    fn a_wpa3_transition_element_with_pmf_capable_is_joined_with_psk() {
        // Group CCMP, pairwise CCMP, AKMs PSK and SAE, MFPC set, no PMKIDs, group management BIP-CMAC.
        let body = [
            1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 2, 0, 0, 0x0f, 0xac, 2, 0, 0x0f, 0xac, 8, 0x80, 0, 0, 0, 0,
            0x0f, 0xac, 6,
        ];
        let rsn = Rsn::parse(&body).unwrap();
        assert_eq!(rsn.akms, vec![Suite::AKM_PSK, Suite::AKM_SAE]);
        assert_eq!(rsn.capabilities, caps::MFPC);
        assert_eq!(rsn.group_management, Some(Suite::BIP_CMAC));
        assert_eq!(rsn.choose_for_station(), Ok(Rsn { pmkid_count: Some(0), ..Rsn::wpa2_personal() }));
    }

    /// Our element byte by byte (9.4.2.24): version 1 little-endian, group 00-0F-AC:4, one pairwise 00-0F-AC:4, one
    /// AKM 00-0F-AC:2, the capabilities little-endian (0x003c is `3c 00`), no PMKID count.
    #[test]
    fn our_rsn_element_byte_by_byte() {
        let mut rsn = Rsn::wpa2_personal();
        rsn.capabilities = 0x003c;
        assert_eq!(
            rsn.to_element(),
            vec![
                48, 20, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f,
                0xac, 0x02, 0x3c, 0x00
            ]
        );
    }

    /// The beacon of Windows' Mobile Hotspot on an Intel card (first hardware runs, status 45): its RSN element ends
    /// with a PMKID Count of 0; ours takes the same layout, byte for byte.
    #[test]
    fn our_element_mirrors_a_pmkid_count_field() {
        let beacon = [
            0x30, 0x16, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f,
            0xac, 0x02, 0x3c, 0x00, 0x00, 0x00,
        ];
        let rsn = Rsn::parse(&beacon[2..]).unwrap();
        assert_eq!((rsn.capabilities, rsn.pmkid_count, rsn.group_management), (0x003c, Some(0), None));
        assert_eq!(rsn.choose_for_station().unwrap().to_element(), beacon.to_vec());
        // Without the field in the network's element, ours stops at the capabilities.
        let short = Rsn::parse(&beacon[2..22]).unwrap();
        assert_eq!(short.pmkid_count, None);
        assert_eq!(short.choose_for_station().unwrap().to_element(), [&[0x30, 0x14][..], &beacon[2..22]].concat());
        // A network with PMKIDs listed: ours says 0 of them.
        let mut with_pmkid = beacon[2..].to_vec();
        with_pmkid[20] = 1;
        with_pmkid.extend_from_slice(&[0xaa; 16]);
        let read = Rsn::parse(&with_pmkid).unwrap();
        assert_eq!(read.pmkid_count, Some(1));
        assert_eq!(read.choose_for_station().unwrap().to_element(), beacon.to_vec());
    }

    #[test]
    fn the_station_takes_the_networks_replay_counter_counts_and_nothing_else() {
        let mut rsn = Rsn::wpa2_personal();
        rsn.capabilities = 0x000c | caps::MFPC | 1;
        let chosen = rsn.choose_for_station().unwrap();
        assert_eq!(chosen.capabilities, 0x000c);
        assert_eq!(chosen.to_element()[20..22], [0x0c, 0]);
    }

    #[test]
    fn rates_split_over_two_elements_and_selectors_are_known() {
        let rates = [0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24, 0x30, 0x48];
        assert_eq!(
            rate_elements(&rates),
            [vec![RATES, 8], rates[..8].to_vec(), vec![EXT_RATES, 2, 0x30, 0x48]].concat()
        );
        assert_eq!(rate_elements(&rates[..4]).len(), 6);
        assert!(is_selector(0xff) && is_selector(0xfe) && is_selector(0xfb));
        assert!(!is_selector(0x8c) && !is_selector(0x6c));
    }

    #[test]
    fn the_station_prefers_sae_and_takes_protection_when_the_network_requires_it() {
        use crate::wlan::keys::Akm;
        use crate::wlan::sae::Variant;
        let both = Credentials { sae: true, psk: true };
        // A WPA3 transition network (PSK + SAE, MFPC): SAE with PMF; with PSK only, PSK without PMF.
        let mut transition = Rsn::wpa2_personal();
        transition.akms = vec![Suite::AKM_PSK, Suite::AKM_SAE];
        transition.capabilities = caps::MFPC | 0x000c;
        transition.pmkid_count = Some(0);
        transition.group_management = Some(Suite::BIP_CMAC);
        let choice = transition.choose(both, false).unwrap();
        assert_eq!((choice.akm, choice.pmf, choice.sae), (Akm::Sae, true, Some(Variant::HuntingAndPecking)));
        assert_eq!(choice.rsn.akms, vec![Suite::AKM_SAE]);
        assert_eq!(choice.rsn.capabilities, caps::MFPC | caps::MFPR | 0x000c);
        assert_eq!(choice.rsn.group_management, Some(Suite::BIP_CMAC));
        assert_eq!(transition.choose(both, true).unwrap().sae, Some(Variant::HashToElement));
        let psk = transition.choose(Credentials { sae: false, psk: true }, false).unwrap();
        assert_eq!(
            (psk.akm, psk.pmf, psk.rsn.akms.clone(), psk.rsn.capabilities),
            (Akm::Psk, false, vec![Suite::AKM_PSK], 0x000c)
        );
        // SAE only (a phone's WPA3 hotspot): SAE; without an SAE password, why not.
        let mut sae_only = transition.clone();
        sae_only.akms = vec![Suite::AKM_SAE];
        sae_only.capabilities |= caps::MFPR;
        assert_eq!(sae_only.choose(both, false).unwrap().akm, Akm::Sae);
        assert!(sae_only.choose(Credentials { sae: false, psk: true }, false).unwrap_err().contains("SAE"));
        // SAE announced without MFPC: not joined with SAE.
        let mut no_mfp = sae_only.clone();
        no_mfp.capabilities = 0;
        assert!(no_mfp.choose(both, false).is_err());
        // WPA2 with PMF required: PSK with PMF.
        let mut wpa2_pmf = Rsn::wpa2_personal();
        wpa2_pmf.capabilities = caps::MFPC | caps::MFPR;
        let choice = wpa2_pmf.choose(both, false).unwrap();
        assert_eq!((choice.akm, choice.pmf), (Akm::Psk, true));
        // Another group management cipher (BIP-GMAC-256, 00-0F-AC:12): no protected join.
        wpa2_pmf.group_management = Some(Suite(0x000f_ac0c));
        assert!(wpa2_pmf.choose(both, false).unwrap_err().contains("BIP-CMAC-128"));
    }

    #[test]
    fn h2e_is_read_from_the_rsnx_element_or_the_selector() {
        assert!(sae_h2e(&rsnx_h2e()));
        assert!(!sae_h2e(&element(RSNX, &[0x00])));
        assert!(sae_h2e(&element(RATES, &[0x8c, 0x12, 0xfb])));
        assert!(!sae_h2e(&rates(44)));
    }

    #[test]
    fn networks_we_cannot_join_say_why() {
        let mut rsn = Rsn::wpa2_personal();
        rsn.capabilities = caps::MFPC | caps::MFPR;
        assert!(rsn.choose_for_station().unwrap_err().contains("management frame protection"));
        let mut rsn = Rsn::wpa2_personal();
        rsn.akms = vec![Suite::AKM_SAE];
        assert!(rsn.choose_for_station().unwrap_err().contains("PSK"));
        let mut rsn = Rsn::wpa2_personal();
        rsn.pairwise = vec![Suite::TKIP];
        assert!(rsn.choose_for_station().unwrap_err().contains("CCMP"));
        let mut rsn = Rsn::wpa2_personal();
        rsn.group = Suite::TKIP;
        assert!(rsn.choose_for_station().unwrap_err().contains("group"));
    }

    #[test]
    fn short_elements_take_the_defaults_and_broken_ones_are_refused() {
        let rsn = Rsn::parse(&[1, 0]).unwrap();
        assert_eq!((rsn.group, rsn.akms.clone()), (Suite::CCMP, vec![Suite::AKM_8021X]));
        assert_eq!(Rsn::parse(&[2, 0]).unwrap_err(), RsnError::Version);
        assert_eq!(Rsn::parse(&[1]).unwrap_err(), RsnError::Truncated);
        assert_eq!(Rsn::parse(&[1, 0, 0, 0x0f, 0xac]).unwrap_err(), RsnError::Truncated);
        assert_eq!(Rsn::parse(&[1, 0, 0, 0x0f, 0xac, 4, 2, 0, 0, 0x0f, 0xac, 4]).unwrap_err(), RsnError::Truncated);
        assert_eq!(Rsn::parse(&[1, 0, 0, 0x0f, 0xac, 4, 0, 0]).unwrap_err(), RsnError::EmptyList);
        // A PMKID count larger than what follows.
        let mut body = Rsn::wpa2_personal().to_element()[2..].to_vec();
        body.extend_from_slice(&[1, 0, 1, 2, 3]);
        assert_eq!(Rsn::parse(&body).unwrap_err(), RsnError::Truncated);
        // More than an element can hold (found by the wlan_frames fuzz target: 70 pairwise suites read, then written
        // as an element of more than 255 bytes).
        let mut long = vec![1, 0, 0, 0x0f, 0xac, 4, 70, 0];
        for _ in 0..70 {
            long.extend_from_slice(&[0, 0x0f, 0xac, 4]);
        }
        assert_eq!(Rsn::parse(&long).unwrap_err(), RsnError::TooLong);
    }

    #[test]
    fn wmm_and_our_own_elements() {
        assert!(has_wmm(&wmm_information()));
        assert!(!has_wmm(&element(VENDOR, &[0x00, 0x50, 0xf2, 0x01, 0x01])));
        assert_eq!(ht_capabilities().len(), 28);
        assert_eq!(rates(6).len(), 10 + 6);
        assert_eq!(rates(44), vec![RATES, 8, 0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c]);
    }

    #[test]
    fn frequencies_become_channels() {
        assert_eq!(channel_of_frequency(2412), Some(1));
        assert_eq!(channel_of_frequency(2437), Some(6));
        assert_eq!(channel_of_frequency(2484), Some(14));
        assert_eq!(channel_of_frequency(5220), Some(44));
        assert_eq!(channel_of_frequency(5745), Some(149));
        assert_eq!(channel_of_frequency(5000), None);
        assert_eq!(channel_of_frequency(2413), None);
    }
}
