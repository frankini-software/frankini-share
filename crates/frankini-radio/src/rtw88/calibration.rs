// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! When the RTL8822B's IQ calibration runs, as rtw88 runs it. rtw88 keeps no calibration of its own. A channel set
//! outside a scan only marks a calibration pending (main.c `rtw_set_channel` sets `need_rfk`); it runs once, when a
//! role starts sending: a station's `rtw_ops_mgd_prepare_tx` calls `rtw_chip_prepare_tx`, which runs
//! rtw8822b.c `rtw8822b_phy_calibration` (`rtw8822b_do_iqk`) if `need_rfk` is set and clears it, and
//! mac80211.c `rtw_ops_start_ap` runs it directly. The firmware reloads a result it still holds for the channel
//! (REG_IQKFAILMSK bit 16, which `rtw8822b_do_iqk` reads as `reload`). A scan's channel sets ask for nothing. Outside
//! a scan the watchdog reads the thermal meter every two seconds and averages it, and the calibration runs again
//! once the average has drifted by `iqk_threshold` (8) from the reading of the last such calibration, which starts
//! as the efuse's thermal meter (main.c `rtw_watch_dog_work`; rtw8822b.c `rtw8822b_pwr_track`,
//! `rtw8822b_phy_pwrtrack`, `rtw8822b_pwrtrack_init`, `rtw8822b_read_efuse`; phy.c `rtw_phy_pwrtrack_avg`,
//! `rtw_phy_pwrtrack_need_iqk`). Copyright (c) 2018-2019 Realtek Corporation, under GPL-2.0 OR BSD-3-Clause; used
//! here under BSD-3-Clause.

use super::Chip;

/// rtw88's `iqk_threshold` of the 8822B: the thermal drift that asks for a new calibration.
pub const IQK_THRESHOLD: u8 = 8;
const RF_T_METER: u32 = 0x42;
/// The efuse's thermal meter when the chip was not calibrated at the factory: no power tracking then
/// (`rtw8822b_phy_pwrtrack` returns at once).
pub const NO_THERMAL: u8 = 0xff;

/// The thermal meter of path A, read as rtw88's power tracking reads it every two seconds: one period starts a
/// reading, the next takes it, and the readings are averaged (`ewma_thermal`, weight 1/4).
#[derive(Debug, Clone, Default)]
pub struct Thermal {
    triggered: bool,
    /// The average in 1/1024 units.
    average: Option<u32>,
}

impl Thermal {
    /// One period: starts a reading, or takes it (true then).
    pub fn step(&mut self, chip: &Chip) -> Result<bool, String> {
        if !self.triggered {
            chip.write_rf(0, RF_T_METER, (1 << 17) | (1 << 16), 0x03)?;
            self.triggered = true;
            return Ok(false);
        }
        let value = chip.read_rf(0, RF_T_METER, 0xfc00)?;
        self.add(value as u8);
        self.triggered = false;
        Ok(true)
    }

    fn add(&mut self, value: u8) {
        let scaled = u32::from(value) << 10;
        self.average = Some(match self.average {
            None => scaled,
            Some(avg) => (avg * 3 + scaled) / 4,
        });
    }

    /// The average reading, once there is one, truncated as Linux's `ewma_thermal_read` does.
    pub fn average(&self) -> Option<u8> {
        self.average.map(|a| (a >> 10) as u8)
    }
}

/// `rtw_phy_pwrtrack_need_iqk`: whether the average `now` has drifted from `k`, the reading of the last calibration
/// the drift asked for, by [`IQK_THRESHOLD`]; when it has, `k` takes the average.
pub fn need_iqk(k: &mut u8, now: u8) -> bool {
    if k.abs_diff(now) >= IQK_THRESHOLD {
        *k = now;
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drift_by_rtw88_s_threshold_moves_the_reference() {
        let mut k = 26;
        assert!(!need_iqk(&mut k, 33));
        assert_eq!(k, 26);
        assert!(need_iqk(&mut k, 34));
        assert_eq!(k, 34);
        assert!(!need_iqk(&mut k, 27));
        assert!(need_iqk(&mut k, 26));
    }

    #[test]
    fn the_thermal_average() {
        let mut t = Thermal::default();
        assert_eq!(t.average(), None);
        t.add(26);
        assert_eq!(t.average(), Some(26));
        // Linux's integer EWMA settles up to 3/1024 below a rising value, and its read truncates.
        for _ in 0..40 {
            t.add(34);
        }
        assert_eq!(t.average(), Some(33));
        for _ in 0..40 {
            t.add(26);
        }
        assert_eq!(t.average(), Some(26));
    }
}
