// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The Wi-Fi chip as a receiver: brought up in the order Linux's rtw89 uses when an interface starts
//! (`rtw89_core_start`, then the channel of a monitor interface), its receive filter opened, and what arrives on
//! the bulk IN endpoint summed up.
//!
//! The order follows Realtek's rtw89 driver for Linux (core.c, mac.c, phy.c, rtw8851b.c; Copyright (c) Realtek
//! Corporation, under GPL-2.0 OR BSD-3-Clause; used here under BSD-3-Clause).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use nusb::transfer::{Buffer, Bulk, In};

use crate::mac::{self, H2c};
use crate::phy::{self, Board, Chan, Phy};
use crate::rfk::TssiData;
use crate::txpwr::TxPower;
use crate::wifi::{self, Chip, Cut};
use crate::{fwdl, fwelem, rx};

/// The bulk IN endpoint of everything the chip sends.
const RX_ENDPOINT: u8 = 0x84;
const RX_BUFFER: usize = 20480;
const RX_BUFFERS: usize = 8;
/// Where the efuse's PHY-cap area starts.
pub const PHYCAP_START: u16 = 0x580;

/// The names of the Wi-Fi bring-up's steps as [`step_done`] logs them, in their order; `done` and `failed` are the
/// whole bring-up's.
pub const BRING_UP_STEPS: [&str; 12] = [
    "power-on",
    "efuse",
    "firmware",
    "MAC",
    "tables",
    "setup",
    "calibrations",
    "role",
    "channel",
    "channel-calibrations",
    "done",
    "failed",
];

/// Logs that the bring-up's `step` (one of [`BRING_UP_STEPS`]) took the time since `started`: an INFO event of the
/// target `frankini_radio::bring_up`, `bring-up: <step> <ms> ms`.
pub fn step_done(step: &str, started: Instant) {
    tracing::info!(target: "frankini_radio::bring_up", "bring-up: {step} {} ms", started.elapsed().as_millis());
}

/// The board's values in the log, which tell one stick's board from another's (sticks of one chip can share their
/// USB id): exactly `bring-up: board type N crystal 0xNN adc 0xNN gains A B C D E compensation A B C D E maker
/// XXXXXX tables BB GAIN RADIO NCTL`, gains and compensation `none` when the efuse has none, the maker the first half
/// of the Wi-Fi address (its maker's prefix, never the whole address). The broker takes only this shape.
pub fn board_line(board: &Board, maker: [u8; 3], tables: [usize; 4]) -> String {
    let five = |values: Option<[i8; 5]>| match values {
        Some(v) => v.iter().map(i8::to_string).collect::<Vec<_>>().join(" "),
        None => "none".to_string(),
    };
    format!(
        "bring-up: board type {} crystal {:#04x} adc {:#04x} gains {} compensation {} maker {:02X}{:02X}{:02X} tables {} {} {} {}",
        board.rfe_type,
        board.xtal_cap,
        board.adc_td,
        five(board.gain_offset),
        five(board.gain_comp),
        maker[0],
        maker[1],
        maker[2],
        tables[0],
        tables[1],
        tables[2],
        tables[3]
    )
}

/// The calibrations' results in the log: exactly `bring-up: calibrations aack ok|no-lock rck 0xN adc-dc 0xN 0xN rx-dc
/// 0xN 0xN`. The broker takes only this shape.
pub fn calibrations_line(aack: bool, rck: u32, adc: (u32, u32), rx: (u32, u32)) -> String {
    format!(
        "bring-up: calibrations aack {} rck {rck:#x} adc-dc {:#x} {:#x} rx-dc {:#x} {:#x}",
        if aack { "ok" } else { "no-lock" },
        adc.0,
        adc.1,
        rx.0,
        rx.1
    )
}
/// The country whose regulatory power limits apply (the regulatory element maps it to ETSI on 2.4 and 5 GHz).
pub const COUNTRY: [u8; 2] = *b"IT";
/// The most RF lines one firmware command carries.
const RF_PAGE: usize = 500;

/// What a brought-up chip keeps for tuning: the PHY state, the TSSI data, our address and the command channel.
pub struct Prepared {
    pub phy: Phy,
    pub tssi: TssiData,
    pub power: TxPower,
    pub mac: [u8; 6],
    pub h2c: H2c,
    /// Whether [`tune`] prints what it set and measured (TX power, synthesizer, calibrations, AFE). The bring-up's
    /// first tuning always does; later ones only when this is on.
    pub verbose: bool,
}

/// Everything from power-on to a receiver tuned to `channel`. The chip must be powered on (`cut` from
/// `power_on`).
pub fn bring_up(chip: &Chip, file: &[u8], cut: Cut, chan: Chan) -> Result<Prepared, String> {
    let mut prepared = prepare(chip, file, cut)?;
    tune(chip, &mut prepared, chan)?;
    Ok(prepared)
}

/// Everything from power-on to the monitor role, before any channel: firmware, MAC, BB and RF tables, the
/// calibrations that do not depend on the channel, the receive filter.
pub fn prepare(chip: &Chip, file: &[u8], cut: Cut) -> Result<Prepared, String> {
    let elements = fwelem::parse(file, 0)?;
    let v = |i: usize| elements.versions[i].iter().map(|b| b.to_string()).collect::<Vec<_>>().join(".");
    println!("tables: BB {} ({} lines), gain {}, radio A {}, NCTL {}", v(0), elements.bb.len(), v(1), v(2), v(3));

    let started = Instant::now();
    let physical = chip.efuse_physical()?;
    let map = wifi::logical_map(&physical)?;
    // The PHY-cap area is a separate region of the efuse from 0x580.
    let phycap = chip.efuse_bytes(PHYCAP_START, 0x80)?;
    let board = Board::from_efuse(&map, &phycap);
    let tssi = TssiData::from_efuse(&map, &phycap, elements.thermal);
    let power = TxPower::from_firmware(file, board.rfe_type, COUNTRY)?;
    println!(
        "efuse read in {} ms: board type {}, crystal {:#04x}, ADC timing {:#04x}, gain offsets {:?}, compensation {:?}",
        started.elapsed().as_millis(),
        board.rfe_type,
        board.xtal_cap,
        board.adc_td,
        board.gain_offset,
        board.gain_comp
    );
    step_done("efuse", started);
    let bb = fwelem::select(&elements.bb, board.rfe_type, cut.0)?;
    let gain_lines = fwelem::select(&elements.bb_gain, board.rfe_type, cut.0)?;
    let radio = fwelem::select(&elements.radio_a, board.rfe_type, cut.0)?;
    let nctl = fwelem::select(&elements.nctl, board.rfe_type, cut.0)?;
    println!(
        "lines for this board: BB {}, gain {}, radio {}, NCTL {}",
        bb.len(),
        gain_lines.len(),
        radio.len(),
        nctl.len()
    );
    let maker = [map[0x488], map[0x489], map[0x48a]];
    let tables = [bb.len(), gain_lines.len(), radio.len(), nctl.len()];
    tracing::info!(target: "frankini_radio::bring_up", "{}", board_line(&board, maker, tables));

    let step = Instant::now();
    let image = fwdl::select(file, cut.0)?;
    chip.prepare_download()?;
    let started = Instant::now();
    chip.download(&image)?;
    println!("firmware running after {} ms", started.elapsed().as_millis());
    step_done("firmware", step);

    let started = Instant::now();
    chip.mac_init()?;
    println!("MAC set up in {} ms", started.elapsed().as_millis());
    step_done("MAC", started);
    let mut h2c = H2c::open(chip)?;
    h2c.send(
        mac::CAT_MAC,
        mac::CLASS_FW_OFLD,
        mac::FUNC_OFLD_CFG,
        true,
        &[0x09, 0x00, 0x00, 0x00, 0x5e, 0x00, 0x00, 0x00],
    )?;

    // BB and RF reset, then their tables.
    chip.disable_bb_rf()?;
    chip.enable_bb_rf()?;
    let started = Instant::now();
    chip.bb_load(&bb)?;
    let gain = phy::parse_gain(&gain_lines);
    chip.bb_reset()?;
    let keep = chip.rf_load(&radio)?;
    for (page, lines) in keep.chunks(RF_PAGE).enumerate() {
        let body: Vec<u8> = lines.iter().flat_map(|l| l.to_le_bytes()).collect();
        h2c.send(mac::CAT_OUTSRC, mac::CLASS_RF_REG_A, page as u8, false, &body)?;
    }
    println!(
        "BB and RF tables loaded in {} ms; RF 0x00 = {:05x}, 0x18 = {:05x}",
        started.elapsed().as_millis(),
        chip.rf_read(0x00, 0xfffff)?,
        chip.rf_read(0x18, 0xfffff)?
    );
    step_done("tables", started);
    let step = Instant::now();
    chip.coex_wifi_only()?;
    println!("coexistence: grant state 0x54 = {:08x}", chip.read32(0x54)?);

    // Dynamic-mechanism init: BB hardware settings, crystal, calibration engine, calibrations, RX path.
    let mut phy = Phy::new(board, gain);
    phy.bb_sethw(chip)?;
    chip.cfo_init(&board)?;
    let edcca = chip.edcca_unlinked()?;
    println!("EDCCA levels {edcca:08x} raised to the maximum (no association)");
    // The gain control's initial state (`rtw89_phy_dig_reset`): every packet detected.
    chip.set_dig(crate::dig::Dig::default().reset())?;
    chip.nctl_init(&nctl)?;
    chip.write32_mask(0xd230, 0x3ffff, 0x21861)?;
    step_done("setup", step);
    let started = Instant::now();
    let aack = chip.aack()?;
    let rck = chip.rck()?;
    let (adc_i, adc_q) = chip.dack()?;
    let (dc_i, dc_q) = chip.rx_dck(false)?;
    chip.power_trim(&board)?;
    println!(
        "calibrations in {} ms: AACK {}, RCK {rck:#x}, ADC DC {adc_i:#x}/{adc_q:#x}, RX DC {dc_i:#x}/{dc_q:#x}",
        started.elapsed().as_millis(),
        if aack { "ok" } else { "no lock" }
    );
    let line = calibrations_line(aack, rck, (adc_i, adc_q), (dc_i, dc_q));
    tracing::info!(target: "frankini_radio::bring_up", "{line}");
    step_done("calibrations", started);
    let step = Instant::now();
    chip.set_txpwr_ref()?;
    phy.cfg_rx_path(chip, 0)?;
    chip.ppdu_status(true)?;
    let filter = chip.rx_filter_monitor()?;
    println!("receive filter {filter:08x}");

    // The monitor role on port 0 (MAC ID 0) with our address.
    let mac: [u8; 6] = map[0x488..0x48e].try_into().map_err(|_| "efuse map too short")?;
    chip.monitor_vif(&mut h2c, mac)?;
    step_done("role", step);
    Ok(Prepared { phy, tssi, power, mac, h2c, verbose: true })
}

/// Switches to `chan` without calibrating, as rtw89 switches channels (`rtw89_set_channel`: the channel, the TX
/// power, nothing else; its per-channel calibrations run only when a role settles on a channel,
/// `rtw89_chip_rfk_channel`): the data queues' EDCA parameters for the band, the channel, the TX power, the shared
/// antenna path given to Wi-Fi alone. What a scan does on each channel it visits.
pub fn tune_light(chip: &Chip, prepared: &mut Prepared, chan: Chan) -> Result<crate::txpwr::Applied, String> {
    chip.default_edca(&mut prepared.h2c, chan.is_5g)?;
    prepared.phy.set_channel(chip, chan)?;
    let applied = chip.set_txpwr(&prepared.power, chan)?;
    chip.ctrl_btg_rx(false, chan.is_5g)?;
    Ok(applied)
}

/// Tunes to `chan` (primary channel and width) for a role that stays there: [`tune_light`], then the calibrations
/// Linux runs on the channel of a monitor interface or of a station's network: RX DC, IQ, TSSI, DPK.
pub fn tune(chip: &Chip, prepared: &mut Prepared, chan: Chan) -> Result<(), String> {
    let step = Instant::now();
    let p = tune_light(chip, prepared, chan)?;
    let verbose = prepared.verbose;
    if verbose {
        step_done("channel", step);
    }
    let (tssi, power) = (&prepared.tssi, &prepared.power);
    if verbose && chan.bw != crate::phy::Bandwidth::Mhz20 {
        println!(
            "width {} MHz: centre channel {}, primary {} (index {})",
            chan.bw.mhz(),
            chan.center(),
            chan.channel,
            chan.primary_index()
        );
    }
    let cck = match (p.cck_1m, p.limit_cck) {
        (Some(power), Some(limit)) => format!(", CCK 1M {power} (limit {limit})"),
        _ => String::new(),
    };
    if verbose {
        println!(
            "TX power for {} (regulation {}): OFDM 6M {} dBm, 54M {}, HT MCS0 {} (limits OFDM {}, HT {}){cck}; OFDM shape {}",
            String::from_utf8_lossy(&power.country),
            power.regulation[usize::from(chan.is_5g)],
            p.ofdm_6m,
            p.ofdm_54m,
            p.mcs0,
            p.limit_ofdm,
            p.limit_mcs,
            p.shape_ofdm
        );
        println!(
            "channel {}: RF 0x18 = {:05x}, synthesizer {}",
            chan.channel,
            chip.rf_read(0x18, 0xfffff)?,
            if chip.rf_read(0xc5, 0x8000)? != 0 { "locked" } else { "NOT locked" }
        );
    }
    let started = Instant::now();
    let (dc_i, dc_q) = chip.rx_dck(false)?;
    let bw = match chan.bw {
        crate::phy::Bandwidth::Mhz20 => 0,
        crate::phy::Bandwidth::Mhz40 => 1,
        crate::phy::Bandwidth::Mhz80 => 2,
    };
    let iqk = chip.iqk(chan.is_5g, bw)?;
    let (de_cck, de_ofdm) = chip.tssi(tssi, chan)?;
    if verbose {
        println!("TSSI offsets: CCK {de_cck}, OFDM {de_ofdm} (efuse OFDM groups {:?}, trim {:?})", tssi.mcs, tssi.trim);
    }
    let dpk = chip.dpk(true, chan.is_5g, bw)?;
    if !verbose {
        return Ok(());
    }
    step_done("channel-calibrations", started);
    println!(
        "channel calibrations in {} ms: RX DC {dc_i:#x}/{dc_q:#x}; IQK LO {}, TX {}, RX {} (IQC {:08x}/{:08x}); DPK {} (TX AGC set {}, paths {:#x})",
        started.elapsed().as_millis(),
        ok(!iqk.lok_failed),
        ok(!iqk.tx_failed),
        ok(!iqk.rx_failed),
        iqk.tx_iqc,
        iqk.rx_iqc,
        ok(!dpk.failed),
        dpk.k_set,
        dpk.path_ok
    );
    let afe: Vec<String> = [0x0300u32, 0x0304, 0x0308, 0x030c, 0x0314, 0x0318, 0x0324, 0x032c, 0x12a0, 0x12b8, 0x20fc]
        .iter()
        .map(|&a| chip.phy_read32(a).map(|v| format!("{a:04x}={v:08x}")))
        .collect::<Result<_, _>>()?;
    println!("AFE: {}", afe.join(" "));
    Ok(())
}

fn ok(good: bool) -> &'static str {
    if good {
        "ok"
    } else {
        "failed"
    }
}

/// Reads the bulk IN endpoint for `time` and sums up what arrives.
pub fn listen(chip: &Chip, time: Duration) -> Result<rx::Summary, String> {
    listen_with(chip, time, rx::Summary::default(), |_| Ok(()))
}

/// Reads the bulk IN endpoint for `time` and sums up what arrives, calling `tick` with the time spent so far
/// between reads; `summary` starts out as given (with the addresses whose frames are listed).
pub fn listen_with(
    chip: &Chip,
    time: Duration,
    mut summary: rx::Summary,
    mut tick: impl FnMut(Duration) -> Result<(), String>,
) -> Result<rx::Summary, String> {
    let mut endpoint = chip
        .interface
        .endpoint::<Bulk, In>(RX_ENDPOINT)
        .map_err(|e| format!("cannot open endpoint {RX_ENDPOINT:02x}: {e}"))?;
    for _ in 0..RX_BUFFERS {
        endpoint.submit(Buffer::new(RX_BUFFER));
    }
    let started = Instant::now();
    let deadline = started + time;
    let mut errors = 0;
    while Instant::now() < deadline {
        tick(started.elapsed())?;
        let left = deadline.saturating_duration_since(Instant::now());
        let Some(done) = endpoint.wait_next_complete(left.min(Duration::from_millis(100))) else {
            continue;
        };
        match done.status {
            Ok(()) => summary.add_transfer_at(&done.buffer[..done.actual_len], started.elapsed().as_micros() as u64),
            Err(e) => {
                errors += 1;
                if errors > 20 {
                    return Err(format!("bulk IN keeps failing: {e}"));
                }
                eprintln!("  bulk IN error: {e}");
            }
        }
        let mut buffer = done.buffer;
        buffer.clear();
        buffer.set_requested_len(RX_BUFFER);
        endpoint.submit(buffer);
    }
    endpoint.cancel_all();
    while endpoint.pending() > 0 {
        if endpoint.wait_next_complete(Duration::from_millis(500)).is_none() {
            break;
        }
    }
    Ok(summary)
}

pub fn print_counters(chip: &Chip) -> Result<(), String> {
    let c: phy::Counters = chip.counters()?;
    println!(
        "  PHY counters: CCK CCA {} (CRC ok {}, bad {}), OFDM CCA {} (legacy ok {}, bad {}; HT ok {}, bad {}; HE ok {})",
        c.cck_cca, c.cck_ok, c.cck_error, c.ofdm_cca, c.legacy_ok, c.legacy_error, c.ht_ok, c.ht_error, c.he_ok
    );
    println!(
        "  OFDM drops: break {}, search failed {}, L-SIG parity {}, rate {}, spoofing {}",
        c.brk, c.search_fail, c.parity_error, c.rate_error, c.spoofing
    );
    let pct = |a: u32, b: u32| if a + b == 0 { 0.0 } else { 100.0 * f64::from(a) / f64::from(a + b) };
    println!(
        "  quality: legacy CRC ok {:.0}%, HT CRC ok {:.0}%, CCK CRC ok {:.0}%, L-SIG errors per OFDM CCA {:.0}%",
        pct(c.legacy_ok, c.legacy_error),
        pct(c.ht_ok, c.ht_error),
        pct(c.cck_ok, c.cck_error),
        if c.ofdm_cca == 0 { 0.0 } else { 100.0 * f64::from(c.parity_error + c.rate_error) / f64::from(c.ofdm_cca) }
    );
    Ok(())
}

pub fn print_summary(summary: &rx::Summary) {
    println!("{} transfers, {} bytes", summary.transfers, summary.bytes);
    let types: Vec<String> = summary
        .packets_by_type
        .iter()
        .map(|(kind, count)| {
            let name = match *kind {
                rx::TYPE_WIFI => "802.11 frames".to_string(),
                rx::TYPE_PPDU_STATUS => "PPDU status".to_string(),
                rx::TYPE_C2H => "firmware messages".to_string(),
                other => format!("type {other}"),
            };
            format!("{count} {name}")
        })
        .collect();
    println!("packets: {}", if types.is_empty() { "none".to_string() } else { types.join(", ") });
    if summary.crc_errors > 0 {
        println!("frames with a bad FCS: {}", summary.crc_errors);
    }
    for (kind, count) in &summary.frames_by_kind {
        println!("  {:>6}  {}", count, rx::frame_name(kind.0, kind.1));
    }
    if !summary.rates.is_empty() {
        let rates: Vec<String> = summary.rates.iter().map(|(r, n)| format!("{} x{n}", rx::rate_name(*r))).collect();
        println!("rates: {}", rates.join(", "));
    }
    if !summary.rssi.is_empty() {
        let min = summary.rssi.iter().min().unwrap();
        let max = summary.rssi.iter().max().unwrap();
        let avg = summary.rssi.iter().sum::<i32>() / summary.rssi.len() as i32;
        println!("RSSI of {} PPDUs: {min} to {max} dBm, average {avg} dBm", summary.rssi.len());
    }
    if !summary.ie_maps.is_empty() {
        let maps: Vec<String> = summary.ie_maps.iter().map(|(m, n)| format!("{m}: {n}")).collect();
        println!(
            "PHY status kinds (0 search failed, 3 OFDM break, 4 CCK break, 11 CCK, 12 OFDM, 13 HT, 15 HE): {}",
            maps.join(", ")
        );
    }
    if !summary.cfo.is_empty() {
        let n = summary.cfo.len() as f32;
        let pre = summary.cfo.iter().map(|c| c.0).sum::<f32>() / n;
        let data = summary.cfo.iter().map(|c| c.1).sum::<f32>() / n;
        let sample: Vec<String> = summary.cfo.iter().take(12).map(|c| format!("{:.0}/{:.0}", c.0, c.1)).collect();
        println!(
            "frequency offset of {} OFDM PPDUs: preamble {pre:.1} kHz, data {data:.1} kHz on average; first: {}",
            summary.cfo.len(),
            sample.join(" ")
        );
    }
    if !summary.bss.is_empty() {
        println!("networks (beacons and probe responses):");
        for (bssid, bss) in &summary.bss {
            let rssi = if bss.rssi.is_empty() {
                "RSSI ?".to_string()
            } else {
                format!("{} dBm", bss.rssi.iter().sum::<i32>() / bss.rssi.len() as i32)
            };
            let channel = bss.channel.map(|c| format!("ch {c}")).unwrap_or_else(|| "ch ?".into());
            println!("  {bssid}  {channel:>5}  {:>4} frames  {rssi:>8}  {:?}", bss.frames, bss.ssid);
        }
    }
    if !summary.awdl.is_empty() {
        println!("AWDL frames: {}", summary.awdl.len());
        /// The frames of one kind from one sender: how many, their signal strengths, and how many at each rate.
        #[derive(Default)]
        struct Heard {
            count: u32,
            rssi: Vec<i32>,
            rates: BTreeMap<u16, u32>,
        }
        let mut by_sender: BTreeMap<(String, String), Heard> = Default::default();
        for f in &summary.awdl {
            let entry = by_sender.entry((f.sender(), f.kind())).or_default();
            entry.count += 1;
            entry.rssi.extend(f.rssi);
            *entry.rates.entry(f.rate).or_default() += 1;
        }
        for ((sender, kind), Heard { count, rssi, rates }) in &by_sender {
            let rssi = if rssi.is_empty() {
                "RSSI ?".to_string()
            } else {
                format!(
                    "{} dBm average ({} to {})",
                    rssi.iter().sum::<i32>() / rssi.len() as i32,
                    rssi.iter().min().unwrap(),
                    rssi.iter().max().unwrap()
                )
            };
            let rates: Vec<String> = rates.iter().map(|(r, n)| format!("{} x{n}", rx::rate_name(*r))).collect();
            println!("  {sender} {kind}: {count}, {rssi}; {}", rates.join(", "));
        }
    }
    for report in &summary.tx_reports {
        let result = ["sent", "retry limit reached", "lifetime over", "MAC ID dropped"][usize::from(report.1 & 3)];
        println!("TX report {}: {result} after {} attempt(s)", report.0, report.2);
    }
    if summary.own_address.is_some() {
        println!("frames to our address: {}", summary.to_us.len());
        for what in &summary.to_us {
            println!("  {what}");
        }
    }
    if let Some(control) = summary.control_address {
        println!("frames to the control address {}: {}", rx::mac(&control), summary.to_control.len());
        for what in &summary.to_control {
            println!("  {what}");
        }
    }
    for message in &summary.c2h {
        println!("  {message}");
    }
    for error in &summary.walk_errors {
        println!("  walk stopped: {error}");
    }
}
