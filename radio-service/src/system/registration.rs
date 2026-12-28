// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The installer's commands (`frankini-share-radio setup ...`), run elevated:
//!
//! - `register [options]`: makes the two services (or sets them again), sets them up, stores who they are and whom
//!   they serve, prepares the data folders and the driver package, and starts the broker: a build from source
//!   installed without an installer of its own;
//! - `configure [options]`: for services an installer made with its own service table: their settings and the stored
//!   values;
//! - `unregister [--broker <name>]`: everything `register` did, undone;
//! - `data-folders [fresh|remove]`, `driver-package install|remove`, `release-all`, `forget-prompted-rules`, `stop`:
//!   the single steps, which an installer runs at its own points.
//!
//! `register` and `driver-package install` take `--signed` for a driver package whose catalog came signed with its
//! builder's certificate: it is staged as it is, instead of being signed on this computer.
//!
//! Each command takes `--broker <name>` (this build's broker by default) and `--dry-run`, which says what would be
//! done and changes nothing. The options of a registration are in `registration::Options`; every program it names,
//! and this program, must be out of reach of every user but SYSTEM and the administrators
//! (`secure_dir::check_program`), or the command stops before it changes anything.
//!
//! The stored values (`registration::parameters_key`) are written here and read by each service when it starts
//! ([`load`], [`load_for_worker`]).

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, NO_ERROR, WIN32_ERROR};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegGetValueW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_QUERY_VALUE, KEY_SET_VALUE, REG_MULTI_SZ, REG_OPTION_NON_VOLATILE, REG_SZ, RRF_RT_REG_MULTI_SZ, RRF_RT_REG_SZ,
};

use super::secure_dir::{self, Chain};
use super::{firewall, scm};
use crate::hardware::{FileStore, MemoryStore};
use crate::radio::STOP_TIME;
use crate::registration::{
    configure_plan, parameters_key, register_plan, unregister_plan, Found, Names, Options, Registration, Step, Value,
    BROKER, CLIENTS,
};

/// How long a service has to stop: the broker takes up to [`STOP_TIME`], and a moment to end.
const STOP_WAIT: Duration = Duration::from_secs(20);
const _: () = assert!(STOP_TIME.as_secs() + 5 <= STOP_WAIT.as_secs());

/// The longest stored value read, in UTF-16 units: far above a registration's sixteen paths.
const MAX_VALUE: usize = 64 * 1024;

/// An open registry key, closed when dropped.
struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: a key opened or created here, closed once.
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn os_error(status: WIN32_ERROR) -> io::Error {
    io::Error::from_raw_os_error(status.0 as i32)
}

/// The key of `service`'s stored values, opened to read; nothing when it is not there.
fn open(service: &str) -> io::Result<Option<Key>> {
    let path = wide(&parameters_key(service));
    let mut key = HKEY::default();
    // SAFETY: a NUL-terminated path; `key` receives a handle closed by `Key`.
    match unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(path.as_ptr()), None, KEY_QUERY_VALUE, &mut key) } {
        NO_ERROR => Ok(Some(Key(key))),
        ERROR_FILE_NOT_FOUND => Ok(None),
        status => Err(os_error(status)),
    }
}

/// One value of an open key: a string or a list of them; nothing when it is not there or of another kind.
fn read(key: &Key, name: &str, list: bool) -> Option<Value> {
    let name = wide(name);
    let kind = if list { RRF_RT_REG_MULTI_SZ } else { RRF_RT_REG_SZ };
    let mut size = 0u32;
    // SAFETY: a size query: no buffer; `size` receives the bytes needed.
    let status =
        unsafe { RegGetValueW(key.0, PCWSTR::null(), PCWSTR(name.as_ptr()), kind, None, None, Some(&mut size)) };
    if status != NO_ERROR || size as usize > MAX_VALUE * 2 {
        return None;
    }
    let mut buffer = vec![0u16; (size as usize).div_ceil(2).max(1)];
    // SAFETY: the buffer holds `size` bytes; the call writes at most that many and sets `size` to what it wrote.
    let status = unsafe {
        RegGetValueW(
            key.0,
            PCWSTR::null(),
            PCWSTR(name.as_ptr()),
            kind,
            None,
            Some(buffer.as_mut_ptr().cast()),
            Some(&mut size),
        )
    };
    if status != NO_ERROR {
        return None;
    }
    buffer.truncate((size as usize / 2).min(buffer.len()));
    let strings: Vec<String> =
        buffer.split(|&c| c == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect();
    Some(if list { Value::List(strings) } else { Value::Text(strings.into_iter().next().unwrap_or_default()) })
}

/// Writes `values` into `service`'s key, made when it is not there; the key takes the service key's access list
/// (the administrators and SYSTEM write, the users read).
fn write(service: &str, values: &[(&str, Value)]) -> io::Result<()> {
    let path = wide(&parameters_key(service));
    let mut key = HKEY::default();
    // SAFETY: a NUL-terminated path; no class, the inherited descriptor; `key` is closed by `Key`.
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(path.as_ptr()),
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            None,
            &mut key,
            None,
        )
    };
    if status != NO_ERROR {
        return Err(os_error(status));
    }
    let key = Key(key);
    for (name, value) in values {
        let (kind, units): (_, Vec<u16>) = match value {
            Value::Text(text) => (REG_SZ, wide(text)),
            // Each string ended by a NUL, the list by one more.
            Value::List(list) => {
                (REG_MULTI_SZ, list.iter().flat_map(|s| s.encode_utf16().chain(Some(0))).chain(Some(0)).collect())
            }
        };
        let bytes: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();
        let name = wide(name);
        // SAFETY: an open key with KEY_SET_VALUE; a NUL-terminated name; the data with its length.
        let status = unsafe { RegSetValueExW(key.0, PCWSTR(name.as_ptr()), None, kind, Some(&bytes)) };
        if status != NO_ERROR {
            return Err(os_error(status));
        }
    }
    Ok(())
}

/// The registration of the broker `broker`, as stored. A broker of this build's name with nothing stored is this
/// build's own, serving the programs beside it in `program_folder`.
pub fn load(broker: &str, program_folder: &Path) -> io::Result<Registration> {
    let Some(key) = open(broker)? else {
        if broker.eq_ignore_ascii_case(crate::flavor::BROKER_SERVICE) {
            return Ok(Registration::of_this_build(program_folder));
        }
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("{broker} is not registered")));
    };
    Registration::from_values(broker, |name| read(&key, name, name == CLIENTS)).map_err(io::Error::other)
}

/// The names of the worker `worker`'s broker: its stored broker, whose registration must name this worker. A worker
/// of this build's name with nothing stored is this build's own.
pub fn load_for_worker(worker: &str, program_folder: &Path) -> io::Result<Names> {
    let broker = match open(worker)? {
        Some(key) => match read(&key, BROKER, false) {
            Some(Value::Text(broker)) => broker,
            _ => return Err(io::Error::other(format!("the registration of {worker} names no broker"))),
        },
        None if worker.eq_ignore_ascii_case(crate::flavor::WORKER_SERVICE) => crate::flavor::BROKER_SERVICE.into(),
        None => return Err(io::Error::new(io::ErrorKind::NotFound, format!("{worker} is not registered"))),
    };
    let names = load(&broker, program_folder)?.names;
    if !names.worker.eq_ignore_ascii_case(worker) {
        return Err(io::Error::other(format!("{broker} is registered with another worker than {worker}")));
    }
    Ok(names)
}

/// The list of the taken sticks, in the service's checked folder.
pub fn taken_store(chain: &Chain) -> io::Result<FileStore> {
    Ok(FileStore::new(chain.ensure()?.join("taken.json")))
}

/// This program and the folder of its files (`radio`, beside it).
fn this_program() -> Result<(PathBuf, PathBuf), String> {
    let program = std::env::current_exe().map_err(|e| e.to_string())?;
    let folder = program.parent().ok_or("the program has no folder")?.to_path_buf();
    Ok((program, folder))
}

/// `setup <words>`.
pub fn setup(words: &[&str]) -> Result<(), String> {
    let (program, folder) = this_program()?;
    let (verb, rest) = match words {
        ["data-folders", "fresh", rest @ ..] => ("data-folders fresh", rest),
        ["data-folders", "remove", rest @ ..] => ("data-folders remove", rest),
        ["driver-package", "install", rest @ ..] => ("driver-package install", rest),
        ["driver-package", "remove", rest @ ..] => ("driver-package remove", rest),
        [verb, rest @ ..] => (*verb, rest),
        [] => ("", &[][..]),
    };
    let options = Options::parse(rest)?;
    let describing = matches!(verb, "register" | "configure");
    if options.describes() && !describing {
        return Err(format!("setup {verb} takes only --broker and --dry-run"));
    }
    if options.signed && !matches!(verb, "register" | "driver-package install") {
        return Err(format!("setup {verb} does not take --signed"));
    }
    // What a registration would let in is checked before anything is changed; a dry run says it and goes on to say
    // the steps.
    let mut refused = None;
    let mut refuse = |why: String| -> Result<(), String> {
        if !options.dry_run {
            return Err(why);
        }
        println!("refused: {why}");
        refused.get_or_insert(why);
        Ok(())
    };
    let registration = if describing {
        // The programs in their long form (`PROGRA~1` as `Program Files`), as clients are compared when they connect.
        // The listener is one of the clients, and takes that client's form.
        let mut registration = options.registration(&folder)?;
        let listener =
            registration.clients.iter().position(|c| crate::registration::same_path(c, &registration.listener));
        for path in registration.clients.iter_mut() {
            match crate::pipe::long_path(path) {
                Ok(long) => *path = long,
                Err(e) => refuse(format!("{}: {e}", path.display()))?,
            }
        }
        if let Some(listener) = listener {
            registration.listener = registration.clients[listener].clone();
        }
        registration.check()?;
        for path in std::iter::once(&program).chain(&registration.clients) {
            if let Err(e) = secure_dir::check_program(path) {
                refuse(e.to_string())?;
            }
        }
        registration
    } else {
        load(&options.broker(), &folder).map_err(|e| e.to_string())?
    };
    let resources = folder.join("radio");
    // The driver package staged must let this registration's worker open the sticks it binds.
    if matches!(verb, "register" | "configure" | "driver-package install") {
        if let Err(why) = check_driver_package(&resources, &registration.names.worker) {
            refuse(why)?;
        }
    }
    let steps = match verb {
        "register" => {
            let names = &registration.names;
            let broker = found(&names.broker, &program, &folder, false)?;
            let worker = found(&names.worker, &program, &folder, true)?;
            match register_plan(&registration, &broker, &worker, options.signed) {
                Ok(steps) => steps,
                Err(why) => {
                    refuse(why)?;
                    Vec::new()
                }
            }
        }
        "configure" => configure_plan(&registration),
        "unregister" => unregister_plan(&registration.names),
        "data-folders" => vec![Step::DataFolders { fresh: false }],
        "data-folders fresh" => vec![Step::DataFolders { fresh: true }],
        "data-folders remove" => vec![Step::RemoveDataFolders],
        "driver-package install" => vec![Step::DriverPackage { signed: options.signed }],
        "driver-package remove" => vec![Step::RemoveDriverPackage],
        "release-all" => vec![Step::ReleaseSticks],
        "forget-prompted-rules" => vec![Step::ForgetPromptedRules],
        "stop" => {
            vec![Step::Stop(registration.names.worker.clone()), Step::Stop(registration.names.broker.clone())]
        }
        _ => return Err(USAGE.into()),
    };
    let run = Run { registration: &registration, program: &program, resources };
    for step in &steps {
        if options.dry_run {
            println!("{}", run.describe(step));
        } else {
            run.carry_out(step)?;
        }
    }
    refused.map_or(Ok(()), Err)
}

/// Why the driver package in `resources` (its `driver` folder, staged by `driver-package install` whether signed here
/// or by its builder) does not let the worker `worker` open the sticks, or nothing.
fn check_driver_package(resources: &Path, worker: &str) -> Result<(), String> {
    let inf = resources.join("driver").join(super::package::INF);
    let bytes = std::fs::read(&inf).map_err(|e| format!("the driver package {}: {e}", inf.display()))?;
    let sid = crate::sid::service_sid(worker);
    crate::registration::driver_package_admits(&crate::registration::inf_text(&bytes), &sid).map_err(|why| {
        format!(
            "{why}; the worker {worker} runs as {sid}, which the driver package {} must admit (frankini-share-radio sid \
             --worker {worker})",
            inf.display()
        )
    })
}

/// What is under the name `service` for `setup register`: nothing; a service of ours, which runs `program` (both in
/// their long form) or whose stored values are one of our registrations (a broker's whole registration, or a
/// worker's broker that names it); or another program's.
fn found(service: &str, program: &Path, folder: &Path, worker: bool) -> Result<Found, String> {
    let Some(line) = scm::command_line(service).map_err(|e| e.message)? else { return Ok(Found::Nothing) };
    let runs = crate::registration::program_of_command_line(&line);
    let ours = crate::pipe::long_path(program).ok();
    let same = match (runs.as_deref().map(crate::pipe::long_path), ours) {
        (Some(Ok(runs)), Some(ours)) => crate::registration::same_path(&runs, &ours),
        _ => false,
    };
    let stored = open(service).map_err(|e| e.to_string())?.is_some()
        && if worker { load_for_worker(service, folder).is_ok() } else { load(service, folder).is_ok() };
    Ok(if same || stored { Found::Ours } else { Found::Other(line) })
}

pub const USAGE: &str = "setup register|configure [--broker <name>] [--worker <name>] [--pipe <\\\\.\\pipe\\name>] \
     [--folder <name>] [--product <name>] [--client <program>]... [--listener <program>] \
     [--signed] [--dry-run] | setup \
     unregister|stop|release-all|forget-prompted-rules|data-folders [fresh|remove]|driver-package install [--signed]|driver-package remove \
     [--broker <name>] [--dry-run]";

/// What a command works with.
struct Run<'a> {
    registration: &'a Registration,
    program: &'a Path,
    resources: PathBuf,
}

impl Run<'_> {
    fn chain(&self) -> Chain {
        Chain::of(&self.registration.names.folder)
    }

    fn describe(&self, step: &Step) -> String {
        let names = &self.registration.names;
        match step {
            Step::Stop(name) => format!("stop the {name} service"),
            Step::Create(spec) => format!(
                "make the {} service (or set it again): {}, as {}, {}",
                spec.name,
                spec.command_line(self.program),
                spec.account,
                match spec.start {
                    crate::registration::Start::Automatic => "started with Windows",
                    crate::registration::Start::OnDemand => "started by its broker",
                }
            ),
            Step::Configure(spec) => format!(
                "set up the {} service: {}, {:?} SID, privileges {}, restarts {:?} ms",
                spec.name,
                if spec.delayed { "delayed start" } else { "no delayed start" },
                spec.sid,
                spec.privileges.join(", "),
                spec.restarts
            ),
            Step::StoreValues => format!(
                "store in HKLM\\{}: worker {}, pipe {}, data folder {}, product {}, clients {}, listener {}; and in \
                 HKLM\\{}: broker {}",
                parameters_key(&names.broker),
                names.worker,
                names.pipe,
                self.chain().radio().display(),
                names.product,
                self.registration.clients.iter().map(|c| c.display().to_string()).collect::<Vec<_>>().join(", "),
                self.registration.listener.display(),
                parameters_key(&names.worker),
                names.broker
            ),
            Step::DataFolders { fresh: true } => {
                format!("make the data folders, {} empty", self.chain().radio().display())
            }
            Step::DataFolders { fresh: false } => {
                format!("prepare the data folders, {}", self.chain().radio().display())
            }
            Step::DriverPackage { signed: true } => {
                format!("stage the driver package of {} as signed", self.resources.join("driver").display())
            }
            Step::DriverPackage { signed: false } => format!(
                "sign the driver package of {} on this computer and stage it",
                self.resources.join("driver").display()
            ),
            Step::Start(name) => format!("start the {name} service"),
            Step::ReleaseSticks => "give every stick bound to the driver package back to Windows".into(),
            Step::RemoveDriverPackage => "remove the driver package and its certificate".into(),
            Step::RemoveFirewallRules => format!("remove the firewall rules {}", names.firewall_rules().join(", ")),
            Step::ForgetPromptedRules => format!(
                "remove the firewall rules Windows made at its own prompt for {}",
                self.registration.listener.display()
            ),
            Step::RemoveDataFolders => format!("remove the data folders, {}", self.chain().radio().display()),
            Step::Delete(name) => format!("remove the {name} service"),
        }
    }

    fn carry_out(&self, step: &Step) -> Result<(), String> {
        let names = &self.registration.names;
        let io = |e: io::Error| e.to_string();
        match step {
            Step::Stop(name) => scm::stop_if_present(name, STOP_WAIT).map_err(|e| e.message),
            Step::Create(spec) => scm::create_or_update(spec, self.program).map(|_| ()).map_err(|e| e.message),
            Step::Configure(spec) => scm::configure(spec).map_err(|e| e.message),
            Step::StoreValues => write(&names.broker, &self.registration.values())
                .and_then(|()| write(&names.worker, &[(BROKER, Value::Text(names.broker.clone()))]))
                .map_err(|e| format!("storing the registration: {e}")),
            Step::DataFolders { fresh } => self.chain().prepare(*fresh).map(|_| ()).map_err(io),
            Step::DriverPackage { signed } => {
                let chain = self.chain();
                let store = taken_store(&chain).map_err(io)?;
                super::install_driver_package(&self.resources, &store, &chain, *signed).map_err(|e| e.message)
            }
            Step::Start(name) => scm::start(name).map_err(|e| e.message),
            Step::ReleaseSticks => match taken_store(&self.chain()) {
                Ok(store) => super::release_all(&store).map_err(|e| e.message),
                // An unsafe folder: the sticks go back all the same; its list is not touched.
                Err(_) => super::release_all(&MemoryStore::default()).map_err(|e| e.message),
            },
            Step::RemoveDriverPackage => super::remove_driver_package(&self.chain()).map_err(|e| e.message),
            Step::RemoveFirewallRules => names.firewall_rules().iter().try_for_each(|rule| firewall::remove(rule)),
            Step::ForgetPromptedRules => firewall::forget_prompted(&self.registration.listener),
            Step::RemoveDataFolders => self.chain().remove_all().map_err(io),
            Step::Delete(name) => scm::delete(name).map_err(|e| e.message),
        }
    }
}
