// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The loader given its firmware: the patches and the patch table's settings written into the chip's memory, then the
//! Wi-Fi firmware, read back in part, its own settings overridden, and started. The files come from a folder and must
//! be the ones this driver was built for ([`crate::firmware`]).

use std::path::Path;
use std::time::{Duration, Instant};

use super::link::{id, Link, Pipes};
use super::table::{self, Table};
use super::wire::{le32, words};
use super::{only, plugged, State};
use nusb::DeviceInfo;

use crate::firmware;

/// Where the Wi-Fi firmware goes, and the words at its start that say where its own settings are.
const FIRMWARE: u32 = 0x0012_0000;
const FIRMWARE_VERSION: u32 = FIRMWARE + 0x1c;
const SETTINGS_BASE: u32 = FIRMWARE + 0x198;
const OVERRIDES: u32 = FIRMWARE + 0x1a0;
const OVERRIDE_PAIRS: u32 = FIRMWARE + 0x1a4;
/// From this version the firmware says where the override pairs go; before, they go to a fixed place.
const SAYS_WHERE: u32 = 0x0609_0100;
const OVERRIDE_PAIRS_FIXED: u32 = 0x001d_7000;
/// The chip's revision register, and the one that opens the memory of the parts that need it.
pub(super) const REVISION: u32 = 0x4050_0000;
const MEMORY: u32 = 0x4010_0020;
/// How long the started firmware may take to come back as the radio.
const COMES_BACK: Duration = Duration::from_secs(10);

/// The chip's revision, read from its register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revision {
    pub code: u8,
    /// The memory of these parts is opened by a register first.
    pub closed_memory: bool,
}

impl Revision {
    pub fn of(register: u32) -> Revision {
        Revision { code: (register >> 16) as u8, closed_memory: register & 1 << 25 == 0 }
    }

    /// The Wi-Fi firmware's file. The first revision (1) had other files, which no stick on sale needs.
    fn firmware(self) -> Result<&'static str, String> {
        match self.code {
            0 | 1 => Err(format!("chip revision {:#04x} is not one these firmware files are for", self.code)),
            code if code & 0xc0 == 0xc0 => Ok(firmware::WIFI_AIC8800D80_H),
            _ => Ok(firmware::WIFI_AIC8800D80),
        }
    }
}

/// What a start wrote, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Started {
    pub revision: Revision,
    /// The files, by address and size, the Wi-Fi firmware last.
    pub files: Vec<(u32, usize)>,
    /// The Wi-Fi firmware's version word.
    pub version: u32,
    /// Where the firmware has its settings, the list of overrides and the overrides' pairs.
    pub settings: u32,
    pub overrides: u32,
    pub pairs: u32,
    pub took: Duration,
}

fn link(info: &DeviceInfo) -> Result<Link, String> {
    let pipes = Pipes::open(info)?;
    Link::new(pipes.messages, pipes.into, Box::new(|_, _| {}))
}

/// A stick plugged in as its loader, opened.
pub struct Loader(Link);

impl Loader {
    /// Opens the loader `info` (one of [`plugged`]), which must be on WinUSB.
    pub fn open(info: &DeviceInfo) -> Result<Loader, String> {
        link(info).map(Loader)
    }

    /// The chip's revision register.
    pub fn revision(&self) -> Result<u32, String> {
        self.0.read(REVISION)
    }

    /// Gives it the firmware files of `folder` and starts them: the stick leaves the bus and comes back as the radio.
    pub fn start(self, folder: &Path) -> Result<Started, String> {
        load(&self.0, &|name| firmware::read(folder, name))
    }
}

/// The chip's revision register, read from the one loader plugged in.
pub fn revision() -> Result<u32, String> {
    Loader::open(&only(State::Loader)?)?.revision()
}

/// Gives the one loader plugged in the firmware files of `folder`, starts them and waits for the radio to appear.
pub fn start(folder: &Path) -> Result<Started, String> {
    let started = Loader::open(&only(State::Loader)?)?.start(folder)?;
    let until = Instant::now() + COMES_BACK;
    while Instant::now() < until {
        if plugged()?.iter().any(|(_, state)| *state == State::Radio) {
            return Ok(started);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err(format!("the firmware was started, but the radio did not appear in {} s", COMES_BACK.as_secs()))
}

/// Sends the radio back to the loader (or to the disk), without its firmware, after 2 s.
pub fn restart() -> Result<(), String> {
    link(&only(State::Radio)?)?.tell(id::RUN, &words(&[2000, 3]))
}

/// The files a chip of this revision needs.
struct Files {
    table: Table,
    /// The patches, with where they go.
    patches: Vec<(u32, Vec<u8>)>,
    firmware: Vec<u8>,
}

impl Files {
    fn read(revision: Revision, file: &dyn Fn(&str) -> Result<Vec<u8>, String>) -> Result<Files, String> {
        let table = table::parse(&file(firmware::PATCH_TABLE_AIC8800D80)?)?;
        let firmware = file(revision.firmware()?)?;
        let mut patches = vec![
            (table.addresses, file(firmware::ADDRESSES_AIC8800D80)?),
            (table.patch, file(firmware::PATCH_AIC8800D80)?),
        ];
        for (number, address) in &table.further {
            patches.push((*address, file(&format!("fw_patch_8800d80_u02_ext{number}.bin"))?));
        }
        Ok(Files { table, patches, firmware })
    }
}

fn load(link: &Link, file: &dyn Fn(&str) -> Result<Vec<u8>, String>) -> Result<Started, String> {
    let revision = Revision::of(link.read(REVISION)?);
    // Every file is read and checked before the chip is touched.
    let Files { mut table, patches, firmware } = Files::read(revision, file)?;
    let begin = Instant::now();
    if revision.closed_memory {
        let value = link.read(MEMORY)?;
        link.write(MEMORY, value | 1)?;
    }
    for (address, bytes) in &patches {
        link.upload(*address, bytes)?;
    }
    for section in &mut table.sections {
        match section.kind {
            table::VERSION => continue,
            table::SETTINGS => bluetooth_settings(&mut section.pairs)?,
            _ => {}
        }
        for (address, value) in &section.pairs {
            link.write(*address, *value)?;
        }
        if section.kind == table::POWER_ON {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    link.upload(FIRMWARE, &firmware)?;
    // The firmware in memory must be the file's: its version word read back.
    let version = link.read(FIRMWARE_VERSION)?;
    if le32(&firmware, 0x1c) != Some(version) {
        return Err(format!("the firmware's version word reads back as {version:#010x}: not the file's"));
    }
    let settings = link.read(SETTINGS_BASE)?;
    let overrides = link.read(OVERRIDES)?;
    let pairs = if version > SAYS_WHERE { link.read(OVERRIDE_PAIRS)? } else { OVERRIDE_PAIRS_FIXED };
    for (address, value) in override_writes(settings, overrides, pairs) {
        link.write(address, value)?;
    }
    // Starts it at its address (kind 1). The chip leaves the bus: no answer is waited for.
    link.tell(id::RUN, &words(&[FIRMWARE, 1]))?;
    let files = patches.iter().map(|(address, bytes)| (*address, bytes.len())).chain([(FIRMWARE, firmware.len())]);
    Ok(Started { revision, files: files.collect(), version, settings, overrides, pairs, took: begin.elapsed() })
}

/// The host's values for the Bluetooth part: no hardware variant known, no antenna switch, commands over the chip's
/// own mailbox (the serial port's values are there but unused), no low power, the default transmit power.
fn bluetooth_settings(pairs: &mut [(u32, u32)]) -> Result<(), String> {
    let values = [1, u32::MAX, 0, 5, 1, 1_500_000, 1, 0, 0x6f2f];
    if pairs.len() < values.len() {
        return Err(format!("the patch table has {} Bluetooth settings, not {}", pairs.len(), values.len()));
    }
    for (pair, value) in pairs.iter_mut().zip(values) {
        pair.1 = value;
    }
    Ok(())
}

/// The writes that override the firmware's own settings before it starts (5 GHz on, received frames gathered up to 10
/// per transfer, the power offsets over the factory calibration): the list's two marks, where its pairs are and how
/// many, the pairs, and no blocks to copy.
fn override_writes(base: u32, list: u32, pairs: u32) -> Vec<(u32, u32)> {
    const VALUES: [(u32, u32); 3] = [(0xb4, 0xf301_0001), (0x170, 0x0001_000a), (0x188, 1)];
    let at = |address: u32, offset: u32| address.wrapping_add(offset);
    let mut out = vec![
        (list, 0x4843_5450),
        (at(list, 8), 0x5054_4348),
        (at(list, 4), pairs),
        (at(list, 12), VALUES.len() as u32),
    ];
    for (i, (offset, value)) in (0u32..).step_by(8).zip(VALUES) {
        out.extend([(at(pairs, i), at(base, offset)), (at(pairs, i + 4), value)]);
    }
    out.extend((48..64).step_by(4).map(|offset| (at(list, offset), 0)));
    out
}

#[cfg(test)]
mod tests {
    use super::super::link::pretend;
    use super::super::wire::tests::answer;
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    #[test]
    fn the_overrides_are_listed_where_the_firmware_looks() {
        let writes = override_writes(0x1000, 0x2000, 0x3000);
        assert_eq!(&writes[..4], [(0x2000, 0x4843_5450), (0x2008, 0x5054_4348), (0x2004, 0x3000), (0x200c, 3)]);
        assert_eq!(&writes[4..6], [(0x3000, 0x10b4), (0x3004, 0xf301_0001)]);
        assert_eq!(&writes[10..], [(0x2030, 0), (0x2034, 0), (0x2038, 0), (0x203c, 0)]);
    }

    #[test]
    fn the_revision_picks_the_firmware() {
        let u02 = Revision::of(0x0203_0000);
        assert_eq!(u02, Revision { code: 3, closed_memory: false });
        assert_eq!(u02.firmware(), Ok("fmacfw_8800d80_u02.bin"));
        assert_eq!(Revision::of(0x00c7_0000).firmware(), Ok("fmacfw_8800d80_h_u02.bin"));
        assert!(Revision::of(0x00c7_0000).closed_memory);
        assert!(Revision::of(0x0001_0000).firmware().is_err());
    }

    #[test]
    fn the_bluetooth_settings_need_their_places() {
        let mut pairs = vec![(1, 0); 18];
        bluetooth_settings(&mut pairs).unwrap();
        assert_eq!((pairs[0].1, pairs[1].1, pairs[8].1, pairs[9].1), (1, u32::MAX, 0x6f2f, 0));
        assert!(bluetooth_settings(&mut [(0, 0); 3]).is_err());
    }

    /// The Wi-Fi firmware of the tests: its version, and where its settings are.
    fn image() -> Vec<u8> {
        let mut image = vec![0x5a; 0x400 + 0x1b0];
        for (at, value) in [(0x1c, 0x0609_0101u32), (0x198, 0x5000), (0x1a0, 0x6000), (0x1a4, 0x7000)] {
            image[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        image
    }

    fn file(name: &str) -> Result<Vec<u8>, String> {
        match name {
            "fw_patch_table_8800d80_u02.bin" => Ok(table::tests::file()),
            "fmacfw_8800d80_u02.bin" => Ok(image()),
            "fw_adid_8800d80_u02.bin" => Ok(vec![1; 8]),
            "fw_patch_8800d80_u02.bin" => Ok(vec![2; 8]),
            "fw_patch_8800d80_u02_ext0.bin" => Ok(vec![3; 8]),
            _ => Err(format!("{name} asked for")),
        }
    }

    type Memory = Arc<Mutex<BTreeMap<u32, u32>>>;

    /// A loader whose memory is `memory`, by words, and what it was told to run.
    fn loader(memory: &Memory) -> (Link, Arc<Mutex<Vec<Vec<u8>>>>) {
        let (memory, run) = (memory.clone(), Arc::new(Mutex::new(Vec::new())));
        let ran = run.clone();
        let (pipes, _air, _sent) = pretend::chip(move |id, params| {
            let word = |at| le32(params, at).unwrap();
            let mut memory = memory.lock().unwrap();
            let reply = match id {
                id::READ => words(&[word(0), memory.get(&word(0)).copied().unwrap_or(0)]),
                id::WRITE => {
                    memory.insert(word(0), word(4));
                    Vec::new()
                }
                id::WRITE_BLOCK => {
                    let block = &params[8..8 + word(4) as usize];
                    memory.extend(
                        (word(0)..).step_by(4).zip(block.as_chunks::<4>().0.iter().map(|w| u32::from_le_bytes(*w))),
                    );
                    words(&[0])
                }
                id::RUN => {
                    ran.lock().unwrap().push(params.to_vec());
                    return Vec::new();
                }
                _ => panic!("message {id:#06x}"),
            };
            vec![answer(id + 1, &reply)]
        });
        (Link::new(pipes.messages, pipes.into, Box::new(|_, _| {})).unwrap(), run)
    }

    #[test]
    fn a_loader_is_given_its_files_and_started() {
        let memory = Memory::default();
        memory.lock().unwrap().extend([(REVISION, 0x0007_0000), (MEMORY, 0x10)]);
        let (link, run) = loader(&memory);
        let started = load(&link, &file).unwrap();
        assert_eq!(started.revision, Revision { code: 7, closed_memory: true });
        assert_eq!(started.files, [(0x2000, 8), (0x3000, 8), (0x4000, 8), (FIRMWARE, image().len())]);
        assert_eq!((started.version, started.settings, started.pairs), (0x0609_0101, 0x5000, 0x7000));
        let memory = memory.lock().unwrap();
        assert_eq!(memory[&MEMORY], 0x11);
        assert_eq!((memory[&0x2004], memory[&0x3000], memory[&0x4000]), (0x0101_0101, 0x0202_0202, 0x0303_0303));
        // The table's pairs, the Bluetooth settings filled in; the image's last word; an override.
        assert_eq!((memory[&0x10], memory[&0x14], memory[&0x20]), (1, u32::MAX, 0x80));
        assert_eq!(memory[&(FIRMWARE + image().len() as u32 - 4)], 0x5a5a_5a5a);
        assert_eq!((memory[&0x6000], memory[&0x7000], memory[&0x7004]), (0x4843_5450, 0x50b4, 0xf301_0001));
        assert_eq!(*run.lock().unwrap(), [words(&[FIRMWARE, 1])]);
    }

    #[test]
    fn a_missing_file_leaves_the_chip_alone() {
        let memory = Memory::default();
        memory.lock().unwrap().insert(REVISION, 0x0007_0000);
        let (link, run) = loader(&memory);
        let without = |name: &str| if name.contains("ext0") { Err("missing".into()) } else { file(name) };
        assert_eq!(load(&link, &without).unwrap_err(), "missing");
        assert_eq!(memory.lock().unwrap().len(), 1);
        assert!(run.lock().unwrap().is_empty());
    }
}
