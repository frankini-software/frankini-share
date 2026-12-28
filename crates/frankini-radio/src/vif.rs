// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! A monitor interface on port 0 with MAC ID 0, as Linux's rtw89 creates one when it is added
//! (`rtw89_mac_vif_init`): the port registers for "no link", the MAC ID's DMAC and CMAC tables cleared, and the
//! firmware told about the role, its address CAM entry and its default CMAC table. Frames sent later with this
//! MAC ID get its settings (one TX path, TX reports for the management queue).
//!
//! A peer (a station we exchange data with) gets a MAC ID of its own as Linux gives one to a station
//! (`rtw89_core_sta_add`): its tables, its default CMAC table and an address CAM entry with our address (SMA)
//! and the peer's (TMA), so that the chip knows the peer's frames by their MAC ID. A block-ack session the peer
//! starts towards us takes one of the chip's two static BA CAM entries (`rtw89_fw_h2c_ba_cam`): with it, the
//! hardware answers the peer's A-MPDUs with block acks.
//!
//! The monitor role can be replaced by a station's (`station_vif`, `station_associated`, `station_left`,
//! `monitor_again`) as rtw89 changes an interface's type and follows a station's association: the role removed and
//! created again, the join information, the port's net type, the address CAM entry naming the BSSID.
//!
//! The sequences and command layouts follow Realtek's rtw89 driver for Linux (mac.c, fw.c, fw.h, cam.c, cam.h,
//! core.c; Copyright (c) Realtek Corporation, under GPL-2.0 OR BSD-3-Clause; used here under BSD-3-Clause).

use std::time::Duration;

use crate::mac::{H2c, CAT_MAC, CLASS_FW_OFLD};
use crate::wifi::Chip;

pub const MAC_ID: u8 = 0;

const PORT_CFG_P0: u32 = 0xc400;
const TBTT_PROHIB_P0: u32 = 0xc404;
const BCN_AREA_P0: u32 = 0xc408;
const BCNERLYINT_CFG_P0: u32 = 0xc40c;
const TBTTERLYINT_CFG_P0: u32 = 0xc40e;
const TBTT_AGG_P0: u32 = 0xc412;
const BCN_SPACE_CFG_P0: u32 = 0xc414;
const DTIM_CTRL_P0: u32 = 0xc426;
const MBSSID_CTRL: u32 = 0xc568;
const P0MB_HGQ_WINDOW_CFG_0: u32 = 0xc590;
const MBSSID_DROP_0: u32 = 0xc63c;
const PTCL_BSS_COLOR_0: u32 = 0xc6a0;
const MD_TSFT_STMP_CTL: u32 = 0xca08;
const BCN_PSR_RPT_P0: u32 = 0xce84;
const FILTER_MODEL_ADDR: u32 = 0x0c04;
const INDIR_ACCESS_ENTRY: u32 = 0x40000;
const DMAC_TBL_BASE: u32 = 0x1880_0000;
const CMAC_TBL_BASE: u32 = 0x1884_0000;

const PORT_FUNC_EN: u32 = 1 << 2;
const TXBCN_RPT_EN: u32 = 1 << 1;
const RXBCN_RPT_EN: u32 = 1 << 0;
const NET_TYPE_MASK: u32 = 0xc00;
const TBTT_PROHIB_EN: u32 = 1 << 13;
const BRK_SETUP: u32 = 1 << 16;
const RX_BSSID_FIT_EN: u32 = 1 << 4;
const TSF_UDT_EN: u32 = 1 << 3;
const BCNTX_EN: u32 = 1 << 12;

const CLASS_MEDIA_RPT: u8 = 0x8;
const FUNC_JOININFO: u8 = 0x0;
const FUNC_FWROLE_MAINTAIN: u8 = 0x4;
const CLASS_ADDR_CAM_UPDATE: u8 = 0x6;
const FUNC_ADDR_CAM_UPD: u8 = 0x0;
const CLASS_FR_EXCHG: u8 = 0x5;
const FUNC_CCTLINFO_UD: u8 = 0x2;
const FUNC_MACID_PAUSE: u8 = 0x8;
const FUNC_USR_EDCA: u8 = 0xf;
const CLASS_BA_CAM: u8 = 0xc;
const FUNC_BA_CAM: u8 = 0x0;

/// The chip's static BA CAM entries (`bacam_num`).
pub const BA_CAM_ENTRIES: u8 = 2;

/// The firmware's roles (`enum rtw89_wifi_role`), self roles (`rtw89_self_role`), net types (`rtw89_net_type`,
/// also the port register's) and role update modes (`rtw89_upd_mode`), as Linux v6.12's
/// `drivers/net/wireless/realtek/rtw89/core.h` (lines 197-234,
/// https://raw.githubusercontent.com/torvalds/linux/v6.12/drivers/net/wireless/realtek/rtw89/core.h):
/// `RTW89_NET_TYPE_NO_LINK = 0`, `RTW89_NET_TYPE_INFRA = 2`, `RTW89_NET_TYPE_AP_MODE = 3` (explicit values);
/// `rtw89_wifi_role` from `RTW89_WIFI_ROLE_NONE` (0): `_STATION` 1, `_MONITOR` 7; `rtw89_upd_mode` from
/// `RTW89_ROLE_CREATE` (0): `_REMOVE` 1; `rtw89_self_role` from `RTW89_SELF_ROLE_CLIENT` (0). The commands' bit
/// positions are those of the same version's fw.h (`SET_FWROLE_MAINTAIN_*` at lines 1558-1577, which master names
/// `RTW89_H2C_ROLE_MAINTAIN_W0_*`; `RTW89_H2C_JOININFO_W0_*` at lines 1594-1606).
pub const WIFI_ROLE_STATION: u32 = 1;
pub const WIFI_ROLE_MONITOR: u32 = 7;
pub const SELF_ROLE_CLIENT: u32 = 0;
pub const NET_TYPE_NO_LINK: u32 = 0;
pub const NET_TYPE_INFRA: u32 = 2;
pub const NET_TYPE_AP: u32 = 3;
pub const UPD_ROLE_CREATE: u32 = 0;
pub const UPD_ROLE_REMOVE: u32 = 1;
/// The beacon interval the port is given without a network (`BCN_INTERVAL`), in TU.
const DEFAULT_BEACON_INTERVAL: u16 = 100;
const ADDR_CAM_SEC_NORMAL: u32 = 2;
const BSSID_MATCH_ALL: u32 = 0x3f;

fn words_to_bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// The firmware's role maintenance command (`rtw89_fw_h2c_role_maintain`, `RTW89_H2C_ROLE_MAINTAIN_W0_*`) for MAC
/// ID `mac_id` on band 0, port 0: its self role (bits 8-9), the update (10-12) and the role (13-16).
pub fn role_maintain_body(mac_id: u8, self_role: u32, update: u32, wifi_role: u32) -> [u8; 4] {
    (u32::from(mac_id) | (self_role & 0x3) << 8 | (update & 0x7) << 10 | (wifi_role & 0xf) << 13).to_le_bytes()
}

/// The firmware's join information (`rtw89_fw_h2c_join_info`, version 0: `RTW89_H2C_JOININFO_W0_*`) for MAC ID
/// `mac_id` on band 0, port 0, not an HE station: connected or not (OP, bit 8: 1 disconnects), the WMM set (bits
/// 10-11), the net type (24-25), the role (26-29) and the self role (30-31).
pub fn join_info_body(
    mac_id: u8,
    disconnect: bool,
    wmm: u32,
    net_type: u32,
    wifi_role: u32,
    self_role: u32,
) -> [u8; 4] {
    (u32::from(mac_id)
        | u32::from(disconnect) << 8
        | (wmm & 0x3) << 10
        | (net_type & 0x3) << 24
        | (wifi_role & 0xf) << 26
        | (self_role & 0x3) << 30)
        .to_le_bytes()
}

/// What `rtw89_mac_port_update` switches on port 0 for a net type: the TBTT prohibit and break setup
/// (`_bcn_prct`: any link), BSSID filtering of received frames (`_rx_sw`: infrastructure or ad hoc), TSF updates
/// from beacons (`_rx_sync_by_nettype`: infrastructure or ad hoc), beacon sending (`_tx_sw_by_nettype`: AP or ad
/// hoc).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortSwitches {
    pub tbtt_prohibit: bool,
    pub bssid_fit: bool,
    pub tsf_update: bool,
    pub beacon_tx: bool,
}

pub fn port_switches(net_type: u32) -> PortSwitches {
    const AD_HOC: u32 = 1;
    PortSwitches {
        tbtt_prohibit: net_type != NET_TYPE_NO_LINK,
        bssid_fit: net_type == NET_TYPE_INFRA || net_type == AD_HOC,
        tsf_update: net_type == NET_TYPE_INFRA || net_type == AD_HOC,
        beacon_tx: net_type == NET_TYPE_AP || net_type == AD_HOC,
    }
}

/// The firmware's address CAM entry (version 0) of the role: our address as SMA, and the BSSID.
pub fn addr_cam_body(mac: [u8; 6], bssid: [u8; 6]) -> Vec<u8> {
    cam_entry_body(0, true, mac, bssid, bssid, MAC_ID)
}

/// The address CAM entry `index` of a peer with MAC ID `mac_id`: our address `mac` as SMA, the peer's as TMA; the
/// BSSID CAM entry 0 it points at is written again with `bssid` (the role's). `valid` false removes it.
pub fn peer_addr_cam_body(index: u8, valid: bool, mac: [u8; 6], peer: [u8; 6], bssid: [u8; 6], mac_id: u8) -> Vec<u8> {
    cam_entry_body(index, valid, mac, peer, bssid, mac_id)
}

fn cam_entry_body(index: u8, valid: bool, mac: [u8; 6], tma: [u8; 6], bssid: [u8; 6], mac_id: u8) -> Vec<u8> {
    let hash = |a: &[u8; 6]| a.iter().fold(0u8, |h, b| h ^ b);
    let mut w = [0u32; 15];
    w[1] = u32::from(index) | 0x40 << 16;
    w[2] = u32::from(valid) | u32::from(hash(&mac)) << 16 | u32::from(hash(&tma)) << 24;
    w[4] = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
    w[5] = u32::from(mac[4]) | u32::from(mac[5]) << 8 | u32::from(tma[0]) << 16 | u32::from(tma[1]) << 24;
    w[6] = u32::from_le_bytes([tma[2], tma[3], tma[4], tma[5]]);
    w[8] = u32::from(mac_id);
    w[9] = ADDR_CAM_SEC_NORMAL << 16;
    w[12] = 0x08 << 16;
    w[13] = 1 | BSSID_MATCH_ALL << 2 | u32::from(bssid[0]) << 16 | u32::from(bssid[1]) << 24;
    w[14] = u32::from_le_bytes([bssid[2], bssid[3], bssid[4], bssid[5]]);
    words_to_bytes(&w)
}

/// The default CMAC table of the MAC ID (`rtw89_fw_h2c_default_cmac_tbl`): TX power mode 0, one TX path (A),
/// no antenna selection, TX reports for the management queue on, no Doppler mode, TX power tolerance 0; and,
/// beyond Linux (which asks reports only of management frames on USB), TX reports for the data queues. The
/// second half of the 68 bytes masks which fields are written.
pub fn default_cmac_body(mac_id: u8) -> Vec<u8> {
    let mut w = [0u32; 17];
    w[0] = u32::from(mac_id) | 1 << 7;
    w[13] |= 0x7 << 9;
    w[6] |= 1 << 16;
    w[14] |= 0xf << 16 | 0x3 << 20 | 0x3 << 22 | 0x3 << 24 | 0x3 << 26 | 0xf << 28;
    w[1] |= 1 << 21 | 1 << 20;
    w[9] |= 1 << 21 | 1 << 20;
    w[15] |= 0x3 << 18 | 0xf << 24;
    words_to_bytes(&w)
}

/// The EDCA parameters of the four access categories when there is no network to take them from, as mac80211
/// sets them on a 5 GHz interface (`ieee80211_set_wmm_default`) and rtw89 hands them to the firmware
/// (`____rtw89_conf_tx_edca`): firmware AC index (BE 0, BK 1, VI 2, VO 3), AIFSN, CWmin, CWmax, TXOP in 32 us.
const EDCA_DEFAULT: [(u8, u32, u32, u32, u32); 4] =
    [(0, 3, 15, 1023, 0), (1, 7, 15, 1023, 0), (2, 2, 7, 15, 94), (3, 2, 3, 7, 47)];

/// The firmware's EDCA command (`rtw89_fw_h2c_set_edca`) for band 0: `ac` (firmware index), AIFS from `aifsn`
/// with a 9 us slot and a 16 us SIFS (`rtw89_aifsn_to_aifs` at 5 GHz; 10 us at 2.4 GHz), the contention
/// windows as exponents, the TXOP limit.
pub fn edca_body(ac: u8, aifsn: u32, cw_min: u32, cw_max: u32, txop: u32, is_5g: bool) -> Vec<u8> {
    let aifs = aifsn * 9 + if is_5g { 16 } else { 10 };
    let ecw = |cw: u32| (cw + 1).ilog2();
    let param = (txop & 0x7ff) << 16 | (ecw(cw_max) & 0xf) << 12 | (ecw(cw_min) & 0xf) << 8 | (aifs & 0xff);
    words_to_bytes(&[u32::from(ac & 0x3) << 5, param])
}

/// The MAC ID pause command (`rtw89_fw_h2c_macid_pause`) leaving `mac_id` (0-127) running: its bit in the mask
/// of its group of 32, the pause bit clear.
pub fn macid_resume_body(mac_id: u8) -> Vec<u8> {
    let mut w = [0u32; 8];
    w[4 + usize::from(mac_id / 32 % 4)] = 1 << (mac_id % 32);
    words_to_bytes(&w)
}

/// A BA CAM entry (version 0, `rtw89_fw_h2c_ba_cam`): `entry` (0 or 1) for the peer's `mac_id` and `tid`, its
/// window from `ssn` (the hardware takes the start from the first frame: init request), a 64-frame bitmap; or,
/// with `valid` false, the entry released.
pub fn ba_cam_body(entry: u8, valid: bool, mac_id: u8, tid: u8, ssn: u16) -> Vec<u8> {
    let mut w0 = u32::from(entry & 0x3) << 2 | u32::from(mac_id) << 8;
    if valid {
        w0 |= 1 | 1 << 1 | u32::from(tid & 0xf) << 4 | u32::from(ssn & 0xfff) << 20;
    }
    words_to_bytes(&[w0, 0])
}

impl Chip {
    fn write16_mask(&self, address: u32, mask: u16, value: u16) -> Result<(), String> {
        let old = self.read16(address)?;
        self.write16(address, (old & !mask) | ((value << mask.trailing_zeros()) & mask))
    }

    fn switch32(&self, address: u32, bits: u32, on: bool) -> Result<(), String> {
        if on {
            self.set32(address, bits)
        } else {
            self.clear32(address, bits)
        }
    }

    /// Port 0 configured for a role of `net_type` (`rtw89_mac_port_update`), with the network's beacon interval
    /// (TU) and DTIM period when there is one.
    fn port0_update(&self, net_type: u32, beacon_interval: u16, dtim_period: u8) -> Result<(), String> {
        let switches = port_switches(net_type);
        self.clear32(PORT_CFG_P0, TXBCN_RPT_EN | RXBCN_RPT_EN)?;
        self.write32_mask(PORT_CFG_P0, NET_TYPE_MASK, net_type)?;
        self.switch32(PORT_CFG_P0, TBTT_PROHIB_EN | BRK_SETUP, switches.tbtt_prohibit)?;
        self.switch32(PORT_CFG_P0, RX_BSSID_FIT_EN, switches.bssid_fit)?;
        self.switch32(PORT_CFG_P0, TSF_UDT_EN, switches.tsf_update)?;
        self.switch32(PORT_CFG_P0, BCNTX_EN, switches.beacon_tx)?;
        self.write32_mask(BCN_SPACE_CFG_P0, 0xffff, u32::from(beacon_interval))?;
        self.write8(P0MB_HGQ_WINDOW_CFG_0, 0)?;
        self.set8(MD_TSFT_STMP_CTL, 0x3)?;
        self.write16_mask(DTIM_CTRL_P0, 0xff00, u16::from(dtim_period))?;
        let drop = self.read32_mac(MBSSID_DROP_0)?;
        self.write32(MBSSID_DROP_0, drop & !(1 << 16) & !1)?;
        self.write32_mask(TBTT_PROHIB_P0, 0xff, 2)?;
        self.write32_mask(TBTT_PROHIB_P0, 0x0fff_0000, 200)?;
        self.write32_mask(BCN_AREA_P0, 0x0fff_0000, 0)?;
        self.write16_mask(TBTTERLYINT_CFG_P0, 0xfff, 5)?;
        self.write16_mask(TBTT_AGG_P0, 0xff00, 1)?;
        self.write32_mask(PTCL_BSS_COLOR_0, 0x3f, 0)?;
        self.clear32(MBSSID_CTRL, 0x00ff_fffe)?;
        self.set32(PORT_CFG_P0, PORT_FUNC_EN)?;
        std::thread::sleep(Duration::from_micros(20));
        self.write32_mask(BCNERLYINT_CFG_P0, 0xfff, 160)?;
        self.write32_mask(BCN_PSR_RPT_P0, 0x7ff, 0)
    }

    /// The MAC ID's DMAC and CMAC tables set to their initial values through the indirect access window.
    fn macid_tables_init(&self, mac_id: u8) -> Result<(), String> {
        let id = u32::from(mac_id);
        for i in 0..4 {
            self.write32(FILTER_MODEL_ADDR, DMAC_TBL_BASE + (id << 4) + (i << 2))?;
            self.write32(INDIR_ACCESS_ENTRY, 0)?;
        }
        self.write32(FILTER_MODEL_ADDR, CMAC_TBL_BASE + id * 0x20)?;
        for (i, value) in [0x4u32, 0x400a_0004, 0, 0, 0, 0x0e43_000b, 0, 0x000b_8109].into_iter().enumerate() {
            self.write32(INDIR_ACCESS_ENTRY + 4 * i as u32, value)?;
        }
        Ok(())
    }

    /// The monitor role created in the MAC and the firmware, with `mac` as its address.
    pub fn monitor_vif(&self, h2c: &mut H2c, mac: [u8; 6]) -> Result<(), String> {
        self.vif_init(h2c, mac, WIFI_ROLE_MONITOR)
    }

    /// A role created as `rtw89_mac_vif_init` does it: port 0 without a link, the MAC ID's tables, the role and
    /// its join information (not connected), its address CAM entry and default CMAC table.
    fn vif_init(&self, h2c: &mut H2c, mac: [u8; 6], wifi_role: u32) -> Result<(), String> {
        self.port0_update(NET_TYPE_NO_LINK, DEFAULT_BEACON_INTERVAL, 0)?;
        self.macid_tables_init(MAC_ID)?;
        h2c.send_acks(CAT_MAC, CLASS_FW_OFLD, FUNC_MACID_PAUSE, true, false, &macid_resume_body(MAC_ID))?;
        let role = role_maintain_body(MAC_ID, SELF_ROLE_CLIENT, UPD_ROLE_CREATE, wifi_role);
        h2c.send(CAT_MAC, CLASS_MEDIA_RPT, FUNC_FWROLE_MAINTAIN, true, &role)?;
        let join = join_info_body(MAC_ID, true, 0, NET_TYPE_NO_LINK, wifi_role, SELF_ROLE_CLIENT);
        h2c.send(CAT_MAC, CLASS_MEDIA_RPT, FUNC_JOININFO, true, &join)?;
        self.set_addr_cam(h2c, mac, [0; 6])?;
        h2c.send(CAT_MAC, CLASS_FR_EXCHG, FUNC_CCTLINFO_UD, true, &default_cmac_body(MAC_ID))
    }

    /// The role `wifi_role` removed from the firmware (`rtw89_mac_vif_deinit`'s role maintenance), before another
    /// is created in its place (`rtw89_ops_change_interface` removes and adds).
    fn vif_remove(&self, h2c: &mut H2c, wifi_role: u32) -> Result<(), String> {
        let role = role_maintain_body(MAC_ID, SELF_ROLE_CLIENT, UPD_ROLE_REMOVE, wifi_role);
        h2c.send(CAT_MAC, CLASS_MEDIA_RPT, FUNC_FWROLE_MAINTAIN, true, &role)
    }

    /// The monitor role replaced by a station role, not yet connected. The receive filter stays open (the station
    /// logic keeps to its network in software).
    pub fn station_vif(&self, h2c: &mut H2c, mac: [u8; 6]) -> Result<(), String> {
        self.vif_remove(h2c, WIFI_ROLE_MONITOR)?;
        self.vif_init(h2c, mac, WIFI_ROLE_STATION)
    }

    /// The station associated with `bssid` (`rtw89_core_sta_assoc` for a station: the address CAM entry naming the
    /// BSSID, the join information connected in an infrastructure network, then the port updated for it with the
    /// network's beacon interval and DTIM period). The AP keeps the role's MAC ID 0, as rtw89 gives a station's AP.
    pub fn station_associated(
        &self,
        h2c: &mut H2c,
        mac: [u8; 6],
        bssid: [u8; 6],
        beacon_interval: u16,
        dtim_period: u8,
    ) -> Result<(), String> {
        self.set_addr_cam(h2c, mac, bssid)?;
        let join = join_info_body(MAC_ID, false, 0, NET_TYPE_INFRA, WIFI_ROLE_STATION, SELF_ROLE_CLIENT);
        h2c.send(CAT_MAC, CLASS_MEDIA_RPT, FUNC_JOININFO, true, &join)?;
        self.port0_update(NET_TYPE_INFRA, beacon_interval.max(1), dtim_period)
    }

    /// The station no longer associated (`rtw89_core_sta_disassoc`): join information disconnected, the port
    /// without a link, the address CAM entry without the BSSID.
    pub fn station_left(&self, h2c: &mut H2c, mac: [u8; 6]) -> Result<(), String> {
        let join = join_info_body(MAC_ID, true, 0, NET_TYPE_NO_LINK, WIFI_ROLE_STATION, SELF_ROLE_CLIENT);
        h2c.send(CAT_MAC, CLASS_MEDIA_RPT, FUNC_JOININFO, true, &join)?;
        self.port0_update(NET_TYPE_NO_LINK, DEFAULT_BEACON_INTERVAL, 0)?;
        self.set_addr_cam(h2c, mac, [0; 6])
    }

    /// The station role replaced by the monitor role again.
    pub fn monitor_again(&self, h2c: &mut H2c, mac: [u8; 6]) -> Result<(), String> {
        self.vif_remove(h2c, WIFI_ROLE_STATION)?;
        self.vif_init(h2c, mac, WIFI_ROLE_MONITOR)
    }

    /// The data queues' EDCA parameters set to the defaults without a network (mac80211's); the chip's
    /// own reset values hold the data queues back for milliseconds per frame.
    pub fn default_edca(&self, h2c: &mut H2c, is_5g: bool) -> Result<(), String> {
        for (ac, aifsn, cw_min, cw_max, txop) in EDCA_DEFAULT {
            h2c.send(CAT_MAC, CLASS_FW_OFLD, FUNC_USR_EDCA, true, &edca_body(ac, aifsn, cw_min, cw_max, txop, is_5g))?;
        }
        Ok(())
    }

    /// A peer's MAC ID set up: its tables, running, its default CMAC table, and its address CAM entry (entry
    /// `mac_id`) naming `mac` (ours), `peer` and the role's `bssid`.
    pub fn add_peer(
        &self,
        h2c: &mut H2c,
        mac_id: u8,
        mac: [u8; 6],
        peer: [u8; 6],
        bssid: [u8; 6],
    ) -> Result<(), String> {
        self.macid_tables_init(mac_id)?;
        h2c.send_acks(CAT_MAC, CLASS_FW_OFLD, FUNC_MACID_PAUSE, true, false, &macid_resume_body(mac_id))?;
        h2c.send(CAT_MAC, CLASS_FR_EXCHG, FUNC_CCTLINFO_UD, true, &default_cmac_body(mac_id))?;
        h2c.send(
            CAT_MAC,
            CLASS_ADDR_CAM_UPDATE,
            FUNC_ADDR_CAM_UPD,
            true,
            &peer_addr_cam_body(mac_id, true, mac, peer, bssid, mac_id),
        )
    }

    /// A peer's address CAM entry removed.
    pub fn remove_peer(
        &self,
        h2c: &mut H2c,
        mac_id: u8,
        mac: [u8; 6],
        peer: [u8; 6],
        bssid: [u8; 6],
    ) -> Result<(), String> {
        h2c.send(
            CAT_MAC,
            CLASS_ADDR_CAM_UPDATE,
            FUNC_ADDR_CAM_UPD,
            true,
            &peer_addr_cam_body(mac_id, false, mac, peer, bssid, mac_id),
        )
    }

    /// BA CAM `entry` set for a peer's receive block-ack session (or released, `valid` false).
    pub fn set_ba_cam(
        &self,
        h2c: &mut H2c,
        entry: u8,
        valid: bool,
        mac_id: u8,
        tid: u8,
        ssn: u16,
    ) -> Result<(), String> {
        h2c.send(CAT_MAC, CLASS_BA_CAM, FUNC_BA_CAM, true, &ba_cam_body(entry, valid, mac_id, tid, ssn))
    }

    /// Rewrites the role's address CAM entry: `mac` is the address the chip acknowledges unicast frames for,
    /// `bssid` the network the role belongs to.
    pub fn set_addr_cam(&self, h2c: &mut H2c, mac: [u8; 6], bssid: [u8; 6]) -> Result<(), String> {
        h2c.send(CAT_MAC, CLASS_ADDR_CAM_UPDATE, FUNC_ADDR_CAM_UPD, true, &addr_cam_body(mac, bssid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_address_cam_entry_carries_our_address() {
        let address = [0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x78];
        let body = addr_cam_body(address, [0; 6]);
        assert_eq!(body.len(), 60);
        assert_eq!(&body[16..22], &address);
        let w2 = u32::from_le_bytes(body[8..12].try_into().unwrap());
        assert_eq!(w2 & 1, 1);
        assert_eq!((w2 >> 16) & 0xff, u32::from(address.iter().fold(0u8, |hash, b| hash ^ b)));
        assert_eq!(u32::from_le_bytes(body[52..56].try_into().unwrap()), 1 | 0x3f << 2);
    }

    #[test]
    fn the_default_cmac_table_is_68_bytes_with_its_masks() {
        let body = default_cmac_body(MAC_ID);
        assert_eq!(body.len(), 68);
        assert_eq!(body[0], 0x80);
        assert_eq!(u32::from_le_bytes(body[56..60].try_into().unwrap()), 0xffff_0000);
        assert_eq!(default_cmac_body(3)[0], 0x83);
    }

    #[test]
    fn a_peer_entry_carries_both_addresses_and_its_mac_id() {
        let us = [0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x78];
        let peer = [0x42, 0x3a, 0x4b, 0x4a, 0xac, 0x3c];
        let bssid = crate::rx::AWDL_BSSID;
        let body = peer_addr_cam_body(2, true, us, peer, bssid, 2);
        let w = |i: usize| u32::from_le_bytes(body[4 * i..4 * i + 4].try_into().unwrap());
        // Entry 2, offset 0, length 0x40.
        assert_eq!(w(1), 0x0040_0002);
        assert_eq!(w(2) & 1, 1);
        assert_eq!((w(2) >> 24) & 0xff, u32::from(peer.iter().fold(0u8, |h, b| h ^ b)));
        assert_eq!(&body[16..22], &us);
        assert_eq!(&body[22..28], &peer);
        assert_eq!(w(8) & 0xff, 2);
        // The BSSID CAM part keeps the role's BSSID.
        assert_eq!(&body[54..60], &bssid);
        assert_eq!(peer_addr_cam_body(2, false, us, peer, bssid, 2)[8] & 1, 0);
        // The role's own entry is unchanged: entry 0, TMA the BSSID.
        let role = addr_cam_body(us, bssid);
        assert_eq!(&role[4..8], &[0, 0, 0x40, 0]);
        assert_eq!(&role[22..28], &bssid);
    }

    #[test]
    fn edca_defaults_as_linux_encodes_them() {
        // Best effort at 5 GHz: AIFS 3 x 9 + 16 = 43 us, CWmin 15 (2^4 - 1), CWmax 1023 (2^10 - 1).
        assert_eq!(edca_body(0, 3, 15, 1023, 0, true), [0, 0, 0, 0, 43, 0xa4, 0, 0]);
        // Voice: AC index 3 in bits 6:5, TXOP 47.
        let vo = edca_body(3, 2, 3, 7, 47, true);
        assert_eq!(vo[0], 3 << 5);
        assert_eq!(u32::from_le_bytes(vo[4..8].try_into().unwrap()), 47 << 16 | 3 << 12 | 2 << 8 | 34);
    }

    #[test]
    fn ba_cam_and_macid_commands_have_linux_layout() {
        // Entry 1, valid, init request, TID 0, MAC ID 2, 64-frame bitmap, SSN 0x123.
        assert_eq!(ba_cam_body(1, true, 2, 0, 0x123), [0x07, 0x02, 0x30, 0x12, 0, 0, 0, 0]);
        assert_eq!(ba_cam_body(1, false, 2, 0, 0x123), [0x04, 0x02, 0, 0, 0, 0, 0, 0]);
        let resume = macid_resume_body(33);
        assert_eq!(u32::from_le_bytes(resume[20..24].try_into().unwrap()), 1 << 1);
        assert!(resume[..16].iter().all(|b| *b == 0));
    }

    /// The monitor role's two commands, as they were written before these builders (and as the stick has run them
    /// since the first bring-up): the builders give the same bytes.
    #[test]
    fn the_monitor_role_commands_are_unchanged() {
        let role = u32::from(MAC_ID) | WIFI_ROLE_MONITOR << 13;
        assert_eq!(
            role_maintain_body(MAC_ID, SELF_ROLE_CLIENT, UPD_ROLE_CREATE, WIFI_ROLE_MONITOR),
            role.to_le_bytes()
        );
        let join = u32::from(MAC_ID) | 1 << 8 | WIFI_ROLE_MONITOR << 26;
        assert_eq!(
            join_info_body(MAC_ID, true, 0, NET_TYPE_NO_LINK, WIFI_ROLE_MONITOR, SELF_ROLE_CLIENT),
            join.to_le_bytes()
        );
    }

    /// The fields at rtw89's positions (fw.h: ROLE_MAINTAIN_W0 MACID 7:0, SELF_ROLE 9:8, UPD_MODE 12:10, WIFI_ROLE
    /// 16:13; JOININFO_W0 MACID 7:0, OP 8, BAND 9, WMM 11:10, NET_TYPE 25:24, WIFI_ROLE 29:26, SELF_ROLE 31:30).
    #[test]
    fn the_station_role_commands_put_each_field_in_its_place() {
        let create = u32::from_le_bytes(role_maintain_body(0, SELF_ROLE_CLIENT, UPD_ROLE_CREATE, WIFI_ROLE_STATION));
        assert_eq!(create, 1 << 13);
        let remove = u32::from_le_bytes(role_maintain_body(5, 2, UPD_ROLE_REMOVE, WIFI_ROLE_MONITOR));
        assert_eq!(remove, 5 | 2 << 8 | 1 << 10 | 7 << 13);
        let connected =
            u32::from_le_bytes(join_info_body(0, false, 0, NET_TYPE_INFRA, WIFI_ROLE_STATION, SELF_ROLE_CLIENT));
        assert_eq!(connected, 2 << 24 | 1 << 26);
        let left =
            u32::from_le_bytes(join_info_body(0, true, 0, NET_TYPE_NO_LINK, WIFI_ROLE_STATION, SELF_ROLE_CLIENT));
        assert_eq!(left, 1 << 8 | 1 << 26);
        let all = u32::from_le_bytes(join_info_body(0xff, true, 3, 3, 0xf, 3));
        assert_eq!(all, 0xff | 1 << 8 | 3 << 10 | 3 << 24 | 0xf << 26 | 3 << 30);
        // Band (9) and the HE fields (12-23) stay clear.
        assert_eq!(all & (1 << 9 | 0x00ff_f000), 0);
    }

    /// The values of rtw89's enums (core.h of Linux v6.12, see the constants' note), pinned.
    #[test]
    fn the_role_values_are_rtw89s() {
        assert_eq!((WIFI_ROLE_STATION, WIFI_ROLE_MONITOR), (1, 7));
        assert_eq!(SELF_ROLE_CLIENT, 0);
        assert_eq!((NET_TYPE_NO_LINK, NET_TYPE_INFRA, NET_TYPE_AP), (0, 2, 3));
        assert_eq!((UPD_ROLE_CREATE, UPD_ROLE_REMOVE), (0, 1));
    }

    #[test]
    fn the_port_switches_follow_the_net_type() {
        let none = port_switches(NET_TYPE_NO_LINK);
        assert_eq!(none, PortSwitches { tbtt_prohibit: false, bssid_fit: false, tsf_update: false, beacon_tx: false });
        let station = port_switches(NET_TYPE_INFRA);
        assert_eq!(station, PortSwitches { tbtt_prohibit: true, bssid_fit: true, tsf_update: true, beacon_tx: false });
        let ap = port_switches(NET_TYPE_AP);
        assert_eq!(ap, PortSwitches { tbtt_prohibit: true, bssid_fit: false, tsf_update: false, beacon_tx: true });
    }
}
