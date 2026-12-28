// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Sticks that arrive as something else and are turned into themselves: one in its driver-CD mode has its disc ejected,
//! and an AIC8800D80's loader is given its firmware. The stick then arrives as its Wi-Fi device, and that arrival lists
//! it.
//!
//! Each is tried once for each time it is plugged in, one after the other on a thread of its own, and each outcome is
//! one line of the log. The broker starts the loader itself, as a stick is started before anybody takes it, and all it
//! reads from the loader are its answers to register and memory writes, nothing from the air.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use frankini_radio::aic8800::{self, loader};
use frankini_radio::cdmode::{self, Outcome};

use super::pnp::{self, Scan};
use super::{lock, package, setup};
use crate::hardware::Notices;
use crate::protocol::Level;

const CD_MODE_WAIT: Duration = Duration::from_secs(15);
/// How long a loader has to be on WinUSB; and how much of it Windows has to put our package on it by itself, as it does
/// with a staged package that no better driver comes before, until it is put there.
const DRIVER_WAIT: Duration = Duration::from_secs(15);
const DRIVER_BY_ITSELF: Duration = Duration::from_secs(4);
/// How long a loader just bound may take to open.
const OPEN_WAIT: Duration = Duration::from_secs(5);
const LOOK: Duration = Duration::from_millis(250);
/// The service of a device on WinUSB, whichever package put it there.
const WINUSB: &str = "WINUSB";

enum Arrival {
    CdMode,
    Loader { instance: String, staged: Option<String> },
}

pub struct Arrivals {
    /// The instances already tried, until they are unplugged.
    tried: Mutex<HashSet<String>>,
    queue: Mutex<Option<mpsc::Sender<Arrival>>>,
    /// Where the AIC8800D80's firmware is.
    firmware: PathBuf,
    notices: Arc<Mutex<Option<Notices>>>,
}

impl Arrivals {
    /// `firmware` is the install's folder of the AIC8800D80's files.
    pub fn new(firmware: PathBuf, notices: Arc<Mutex<Option<Notices>>>) -> Arrivals {
        Arrivals { tried: Mutex::default(), queue: Mutex::new(None), firmware, notices }
    }

    /// Queues what `scan` found for the first time since it was plugged in. `staged` is our INF's name in the driver
    /// store.
    pub fn take_in(&self, scan: &Scan, staged: Option<&str>) {
        for arrival in fresh(&mut lock(&self.tried), scan, staged) {
            self.enqueue(arrival);
        }
    }

    fn enqueue(&self, arrival: Arrival) {
        let mut queue = lock(&self.queue);
        let Err(mpsc::SendError(arrival)) = (match &*queue {
            Some(sender) => sender.send(arrival),
            None => Err(mpsc::SendError(arrival)),
        }) else {
            return;
        };
        let (sender, arrivals) = mpsc::channel();
        let (firmware, notices) = (self.firmware.clone(), self.notices.clone());
        let tell = move |level: Level, message: String| {
            let notices = lock(&notices).clone();
            if let Some(notices) = notices {
                notices(level, message);
            }
        };
        let spawned = std::thread::Builder::new().name("arrivals".into()).spawn(move || {
            for arrival in arrivals {
                let told = match arrival {
                    Arrival::CdMode => leave_cd_mode(),
                    Arrival::Loader { instance, staged } => Some(start(&instance, staged.as_deref(), &firmware)),
                };
                if let Some((level, message)) = told {
                    tell(level, message);
                }
            }
        });
        if spawned.is_ok() {
            let _ = sender.send(arrival);
            *queue = Some(sender);
        }
    }
}

/// What `scan` holds that is not among the `tried`, which then are the instances it holds.
fn fresh(tried: &mut HashSet<String>, scan: &Scan, staged: Option<&str>) -> Vec<Arrival> {
    let before = std::mem::take(tried);
    let mut arrivals = Vec::new();
    for instance in &scan.cd_mode {
        if !before.contains(instance) {
            arrivals.push(Arrival::CdMode);
        }
        tried.insert(instance.clone());
    }
    for loader in &scan.loaders {
        if !before.contains(&loader.instance) {
            arrivals.push(Arrival::Loader { instance: loader.instance.clone(), staged: staged.map(Into::into) });
        }
        tried.insert(loader.instance.clone());
    }
    arrivals
}

/// Switches every stick that is in its driver-CD mode by now; nothing to tell when an earlier call switched this one.
fn leave_cd_mode() -> Option<(Level, String)> {
    match cdmode::leave_cd_mode(CD_MODE_WAIT) {
        Ok(Outcome::NotInCdMode) => None,
        Ok(Outcome::Switched { waited, left: 0, .. }) => {
            Some((Level::Info, format!("a stick left its driver-CD mode in {} ms", waited.as_millis())))
        }
        Ok(Outcome::Switched { left, .. }) => {
            Some((Level::Warn, format!("a stick left its driver-CD mode, {left} more did not")))
        }
        Err(why) => Some((Level::Warn, format!("a stick in its driver-CD mode could not be switched: {why}"))),
    }
}

/// Gives the loader `instance` its firmware, once it is on WinUSB.
fn start(instance: &str, staged: Option<&str>, firmware: &std::path::Path) -> (Level, String) {
    let started = on_winusb(instance, staged).and_then(|()| open(instance)).and_then(|loader| loader.start(firmware));
    match started {
        Ok(started) => (
            Level::Info,
            format!(
                "an AIC8800D80 stick was given its firmware ({:#010x}) in {} ms",
                started.version,
                started.took.as_millis()
            ),
        ),
        Err(why) => (Level::Warn, format!("an AIC8800D80 stick could not be started: {why}")),
    }
}

/// What to do with a loader that has the driver `service`, `waited` after it was first seen.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    Ready,
    Wait,
    /// Put our package on it.
    Bind,
    /// Another driver has it: it is that driver's.
    Leave,
}

fn step(service: Option<&str>, waited: Duration, may_bind: bool) -> Step {
    match service {
        Some(service) if service.eq_ignore_ascii_case(WINUSB) => Step::Ready,
        Some(_) => Step::Leave,
        None if may_bind && waited >= DRIVER_BY_ITSELF => Step::Bind,
        None => Step::Wait,
    }
}

fn on_winusb(instance: &str, staged: Option<&str>) -> Result<(), String> {
    let began = Instant::now();
    let mut package = staged.map(package::staged_path);
    while began.elapsed() < DRIVER_WAIT {
        let service = pnp::service(instance).map_err(|e| e.message)?;
        match step(service.as_deref(), began.elapsed(), package.is_some()) {
            Step::Ready => return Ok(()),
            Step::Leave => return Err(format!("it is on another driver ({})", service.unwrap_or_default())),
            Step::Bind => {
                if let Some(inf) = package.take() {
                    setup::take(instance, &inf).map_err(|e| e.message)?;
                }
            }
            Step::Wait => std::thread::sleep(LOOK),
        }
    }
    Err("Windows has put no driver on it".into())
}

fn open(instance: &str) -> Result<loader::Loader, String> {
    let began = Instant::now();
    loop {
        match aic8800::loader_by_instance(instance).and_then(|info| loader::Loader::open(&info)) {
            Err(_) if began.elapsed() < OPEN_WAIT => std::thread::sleep(LOOK),
            opened => return opened,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hardware::Binding;

    fn scan(cd_mode: &[&str], loaders: &[&str]) -> Scan {
        Scan {
            sticks: Vec::new(),
            cd_mode: cd_mode.iter().map(|i| i.to_string()).collect(),
            loaders: loaders.iter().map(|i| pnp::Loader { instance: i.to_string(), binding: Binding::None }).collect(),
        }
    }

    #[test]
    fn each_is_tried_once_for_each_time_it_is_plugged_in() {
        let mut tried = HashSet::new();
        assert_eq!(fresh(&mut tried, &scan(&["disk"], &[]), None).len(), 1);
        assert!(fresh(&mut tried, &scan(&["disk"], &[]), None).is_empty());
        // It left the disc for the loader, which failed and stays.
        let next = fresh(&mut tried, &scan(&[], &["loader"]), Some("oem7.inf"));
        assert!(matches!(&next[..], [Arrival::Loader { instance, staged }]
            if instance == "loader" && staged.as_deref() == Some("oem7.inf")));
        assert!(fresh(&mut tried, &scan(&[], &["loader"]), None).is_empty());
        // Unplugged, and plugged in again.
        assert!(fresh(&mut tried, &scan(&[], &[]), None).is_empty());
        assert_eq!(fresh(&mut tried, &scan(&["disk"], &["loader"]), None).len(), 2);
    }

    #[test]
    fn a_loader_waits_for_windows_and_is_left_to_another_driver() {
        let (soon, late) = (Duration::from_millis(100), DRIVER_BY_ITSELF);
        assert_eq!(step(Some("WinUSB"), soon, true), Step::Ready);
        assert_eq!(step(Some("aicusb"), late, true), Step::Leave);
        assert_eq!(step(None, soon, true), Step::Wait);
        assert_eq!(step(None, late, true), Step::Bind);
        // Once bound, or with no package to bind it to.
        assert_eq!(step(None, late, false), Step::Wait);
    }
}
