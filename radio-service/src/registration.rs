// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Who an installed radio service is, and whom it serves: the names of its two services, its pipe, its data folder
//! and its product, and the programs allowed to connect. They are given when the service is registered
//! (`frankini-share-radio setup register`, or `setup configure` after an installer made the services) and stored in
//! the broker's service key (`HKLM\SYSTEM\CurrentControlSet\Services\<broker>\Parameters`), which only the
//! administrators and SYSTEM can write; the worker's key names its broker. Each service reads them when it starts,
//! by the name the Service Control Manager started it under.
//!
//! This module is the plain part: the names and their rules, the stored values, the command's options and the steps
//! of each command ([`Plan`]). `system::registration` reads and writes the keys and carries the steps out.
//!
//! A broker without stored values is this build's own ([`Names::of_this_build`]), serving the two programs beside
//! it ([`Registration::of_this_build`]).

use std::path::{Component, Path, PathBuf};

/// The app and the core, beside the service's program in this build's own registration.
pub const APP: &str = "frankini-share.exe";
pub const CORE: &str = "frankini-share-core.exe";

/// The most programs one registration allows.
pub const MAX_CLIENTS: usize = 16;

/// The names of one registered service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Names {
    /// The broker's service (LocalSystem, the pipe server).
    pub broker: String,
    /// The AWDL worker's service; its virtual account is `NT SERVICE\<worker>`.
    pub worker: String,
    /// The pipe the clients speak to the broker on (`\\.\pipe\...`).
    pub pipe: String,
    /// The data folder: `%ProgramData%\Frankini\<folder>\Radio`.
    pub folder: String,
    /// The product's name: the services' display names and the firewall rules carry it.
    pub product: String,
}

impl Names {
    /// This build's names (`flavor`).
    pub fn of_this_build() -> Names {
        Names {
            broker: crate::flavor::BROKER_SERVICE.into(),
            worker: crate::flavor::WORKER_SERVICE.into(),
            pipe: crate::flavor::PIPE_NAME.into(),
            folder: crate::flavor::FOLDER.into(),
            product: crate::flavor::PRODUCT_NAME.into(),
        }
    }

    /// What the services' display names start with: this build's group ([`crate::flavor::SERVICE_GROUP`]) for this
    /// build's product, the product's name for any other.
    pub fn service_group(&self) -> &str {
        if self.product == crate::flavor::PRODUCT_NAME {
            crate::flavor::SERVICE_GROUP
        } else {
            &self.product
        }
    }

    /// The broker's private pipe to its worker.
    pub fn worker_pipe(&self) -> String {
        format!("{}-worker", self.pipe)
    }

    /// AirDrop's firewall rules on awdl0, and Quick Share's on the hotspot this computer hosts, made by the broker.
    pub fn firewall_airdrop_tcp(&self) -> String {
        format!("{} - AirDrop (TCP 8770)", self.product)
    }

    pub fn firewall_airdrop_mdns(&self) -> String {
        format!("{} - AirDrop (mDNS)", self.product)
    }

    pub fn firewall_hotspot(&self) -> String {
        format!("{} - Quick Share hotspot (TCP)", self.product)
    }

    /// The three rules the broker makes.
    pub fn firewall_rules(&self) -> [String; 3] {
        [self.firewall_airdrop_tcp(), self.firewall_airdrop_mdns(), self.firewall_hotspot()]
    }

    /// Why these names cannot be registered, or nothing.
    pub fn check(&self) -> Result<(), String> {
        service_name(&self.broker).map_err(|why| format!("the broker's name {why}"))?;
        service_name(&self.worker).map_err(|why| format!("the worker's name {why}"))?;
        if self.broker.eq_ignore_ascii_case(&self.worker) {
            return Err("the broker and the worker need two names".into());
        }
        let pipe =
            self.pipe.strip_prefix(PIPE_PREFIX).ok_or_else(|| format!("a pipe's name starts with {PIPE_PREFIX}"))?;
        if pipe.is_empty() || pipe.len() > 200 || !pipe.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
        {
            return Err("a pipe's name has 1 to 200 letters, digits, '-', '_' or '.' after the prefix".into());
        }
        let edges = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
        if self.folder.len() > 64
            || !self.folder.chars().all(|c| c.is_ascii_alphanumeric() || " -_".contains(c))
            || !edges(self.folder.chars().next())
            || !edges(self.folder.chars().last())
        {
            return Err(
                "the data folder's name has up to 64 letters, digits, spaces, '-' or '_', and starts and ends \
                        with a letter or a digit"
                    .into(),
            );
        }
        if self.product.is_empty()
            || self.product.chars().count() > 64
            || self.product.chars().any(|c| c.is_control() || "\"\\".contains(c))
        {
            return Err("the product's name has 1 to 64 characters, without control characters, '\"' or '\\'".into());
        }
        Ok(())
    }
}

const PIPE_PREFIX: &str = r"\\.\pipe\";

/// A service name the Service Control Manager and a virtual account take: 1 to 64 letters, digits, '-' or '_'.
fn service_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 || !name.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c)) {
        return Err(format!("'{name}' is not 1 to 64 letters, digits, '-' or '_'"));
    }
    Ok(())
}

/// One registered service: its names, the programs allowed to connect, and the one among them that receives
/// (AirDrop on awdl0, Quick Share on the hotspot this computer hosts), which the broker's firewall rules name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    pub names: Names,
    /// Full paths: a client's program must be exactly one of them (its folder and its name).
    pub clients: Vec<PathBuf>,
    pub listener: PathBuf,
}

impl Registration {
    /// This build's own: its names, the app and the core beside the service's program (`folder`).
    pub fn of_this_build(folder: &Path) -> Registration {
        Registration {
            names: Names::of_this_build(),
            clients: vec![folder.join(APP), folder.join(CORE)],
            listener: folder.join(CORE),
        }
    }

    /// Why this cannot be registered, or nothing. The programs' folders are checked on the machine
    /// (`system::registration`): this checks their form.
    pub fn check(&self) -> Result<(), String> {
        self.names.check()?;
        if self.clients.is_empty() || self.clients.len() > MAX_CLIENTS {
            return Err(format!("1 to {MAX_CLIENTS} client programs are needed"));
        }
        for (i, client) in self.clients.iter().enumerate() {
            program_path(client)?;
            if self.clients[..i].iter().any(|other| same_path(other, client)) {
                return Err(format!("{} is given twice", client.display()));
            }
        }
        if !self.clients.iter().any(|client| same_path(client, &self.listener)) {
            return Err(format!("the listener {} is not one of the clients", self.listener.display()));
        }
        Ok(())
    }

    /// The values stored in the broker's `Parameters` key.
    pub fn values(&self) -> Vec<(&'static str, Value)> {
        let text = |s: &str| Value::Text(s.to_string());
        vec![
            (WORKER, text(&self.names.worker)),
            (PIPE, text(&self.names.pipe)),
            (FOLDER, text(&self.names.folder)),
            (PRODUCT, text(&self.names.product)),
            (CLIENTS, Value::List(self.clients.iter().map(|c| c.to_string_lossy().into_owned()).collect())),
            (LISTENER, Value::Text(self.listener.to_string_lossy().into_owned())),
        ]
    }

    /// The registration of the broker `broker`, from the values of its `Parameters` key; refused unless every value
    /// is there and passes [`Registration::check`].
    pub fn from_values(broker: &str, get: impl Fn(&str) -> Option<Value>) -> Result<Registration, String> {
        let text = |name: &str| match get(name) {
            Some(Value::Text(text)) => Ok(text),
            _ => Err(format!("the registration of {broker} has no {name}")),
        };
        let clients = match get(CLIENTS) {
            Some(Value::List(list)) => list.into_iter().map(PathBuf::from).collect(),
            _ => return Err(format!("the registration of {broker} has no {CLIENTS}")),
        };
        let registration = Registration {
            names: Names {
                broker: broker.to_string(),
                worker: text(WORKER)?,
                pipe: text(PIPE)?,
                folder: text(FOLDER)?,
                product: text(PRODUCT)?,
            },
            clients,
            listener: PathBuf::from(text(LISTENER)?),
        };
        registration.check().map_err(|why| format!("the registration of {broker} is not valid: {why}"))?;
        Ok(registration)
    }
}

/// A stored value: a string, or a list of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Text(String),
    List(Vec<String>),
}

/// The broker's values.
pub const WORKER: &str = "Worker";
pub const PIPE: &str = "Pipe";
pub const FOLDER: &str = "Folder";
pub const PRODUCT: &str = "Product";
pub const CLIENTS: &str = "Clients";
pub const LISTENER: &str = "Listener";
/// The worker's one value: its broker's name.
pub const BROKER: &str = "Broker";

/// The key of a service's stored values, under `HKEY_LOCAL_MACHINE`.
pub fn parameters_key(service: &str) -> String {
    format!(r"SYSTEM\CurrentControlSet\Services\{service}\Parameters")
}

/// A program's path as a registration takes it: a full path on a local drive (`C:\...\name.exe`), with no `.` or
/// `..` and nothing that leads elsewhere (`\\?\`, a share).
pub fn program_path(path: &Path) -> Result<(), String> {
    let shown = path.display();
    let mut components = path.components();
    let drive = matches!(
        components.next(),
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), std::path::Prefix::Disk(_))
    );
    if !drive || components.next() != Some(Component::RootDir) {
        return Err(format!("{shown} is not a full path on a local drive"));
    }
    let text = path.to_string_lossy();
    if text.contains('/') {
        return Err(format!("{shown} must use '\\'"));
    }
    // By its text: `components` drops a `.` silently.
    let names: Vec<&str> = text.get(3..).unwrap_or_default().split('\\').collect();
    if components.next().is_none() || names.iter().any(|n| n.is_empty() || *n == "." || *n == "..") {
        return Err(format!("{shown} has a '.', a '..' or an empty name in it, or no file name"));
    }
    if !path.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")) {
        return Err(format!("{shown} is not a program (.exe)"));
    }
    Ok(())
}

/// Two paths name the same file or folder, compared as Windows does (case-insensitive, `\` and `/` alike).
pub fn same_path(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| p.to_string_lossy().replace('/', "\\").trim_end_matches('\\').to_lowercase();
    norm(a) == norm(b)
}

/// How a service is made and set up: what `setup register` gives `CreateServiceW`, and what `setup configure` sets
/// that an installer's own service table does not (the start delay, the SID type, the privileges, the recovery).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    pub name: String,
    pub display: String,
    pub description: String,
    /// `LocalSystem`, or `NT SERVICE\<name>` for a virtual account.
    pub account: String,
    /// What follows the program on its command line.
    pub arguments: &'static str,
    pub start: Start,
    /// Started after the boot has settled (delayed automatic start).
    pub delayed: bool,
    pub sid: SidType,
    /// The only privileges its token keeps.
    pub privileges: &'static [&'static str],
    /// Started again after a failure, after each of these pauses (milliseconds), the count reset after a day without
    /// one; also when it stops with an error of its own.
    pub restarts: &'static [u32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    Automatic,
    OnDemand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidType {
    /// The service's SID is in its token.
    Unrestricted,
    /// And the token is write-restricted to it.
    Restricted,
}

/// How long without a failure resets the count of restarts.
pub const RESET_AFTER_SECONDS: u32 = 86_400;

impl ServiceSpec {
    /// The broker: LocalSystem (it binds devices and loads Wintun), started after the boot, its own SID in its token,
    /// and only the privileges it needs.
    pub fn broker(names: &Names) -> ServiceSpec {
        ServiceSpec {
            name: names.broker.clone(),
            display: format!("{} - Adapter Service", names.service_group()),
            description: format!(
                "Drives the USB sticks taken by {}: Wi-Fi for AirDrop, Bluetooth for Quick Share.",
                names.product
            ),
            account: "LocalSystem".into(),
            arguments: "service",
            start: Start::Automatic,
            delayed: true,
            sid: SidType::Unrestricted,
            privileges: &["SeLoadDriverPrivilege", "SeCreateGlobalPrivilege", "SeChangeNotifyPrivilege"],
            restarts: &[5_000, 30_000, 300_000],
        }
    }

    /// The AWDL worker: its own virtual account, started and stopped by the broker only, write-restricted to its
    /// SID (the stick's device access list and the broker's private pipe name it), with one privilege.
    pub fn worker(names: &Names) -> ServiceSpec {
        ServiceSpec {
            name: names.worker.clone(),
            display: format!("{} - Adapter Worker", names.service_group()),
            description: format!(
                "Runs the USB stick taken by {} (AWDL and Bluetooth); started by the {} radio service.",
                names.product, names.product
            ),
            account: format!(r"NT SERVICE\{}", names.worker),
            arguments: "worker",
            start: Start::OnDemand,
            delayed: false,
            sid: SidType::Restricted,
            privileges: &["SeChangeNotifyPrivilege"],
            restarts: &[],
        }
    }

    /// The command line the Service Control Manager runs.
    pub fn command_line(&self, program: &Path) -> String {
        format!("\"{}\" {}", program.display(), self.arguments)
    }
}

/// One step of a command, in the order it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Stops a service and waits for it; one that is not there is stopped already.
    Stop(String),
    /// Makes the service, or sets an existing one to the spec.
    Create(ServiceSpec),
    /// What an installer's service table does not set.
    Configure(ServiceSpec),
    /// The broker's values, and the worker's broker.
    StoreValues,
    /// The data folders, made again empty when `fresh`.
    DataFolders {
        fresh: bool,
    },
    /// The driver package signed on this computer and staged; staged as it is when its catalog came `signed`.
    DriverPackage {
        signed: bool,
    },
    Start(String),
    /// Every stick bound to the driver package goes back to Windows.
    ReleaseSticks,
    RemoveDriverPackage,
    /// The broker's firewall rules.
    RemoveFirewallRules,
    /// The rules Windows made for the listener at its own prompt.
    ForgetPromptedRules,
    RemoveDataFolders,
    /// Removes a service with its key and stored values.
    Delete(String),
}

/// What is found under a service's name when `setup register` is to make that service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// No service of that name.
    Nothing,
    /// A service that runs this program, or whose stored values are one of this program's registrations.
    Ours,
    /// A service of another program, which `setup register` does not take over; what it runs.
    Other(String),
}

/// The steps of `setup register`: the services made (or set again when they are there already, after they are
/// stopped), set up, told who they are, the data folders (made empty on a first registration), the driver package
/// (its catalog `signed` already, or signed here), and the broker started. Refused when a service of either name is
/// another program's: it is never stopped or rewritten.
pub fn register_plan(
    registration: &Registration,
    broker: &Found,
    worker: &Found,
    signed: bool,
) -> Result<Vec<Step>, String> {
    let names = &registration.names;
    for (name, found) in [(&names.broker, broker), (&names.worker, worker)] {
        if let Found::Other(runs) = found {
            return Err(format!(
                "a service named {name} is there already and is not this program's (it runs {runs}): it is left as it \
                 is; register under other names (--broker, --worker)"
            ));
        }
    }
    let mut steps = Vec::new();
    if *broker == Found::Ours || *worker == Found::Ours {
        steps.push(Step::Stop(names.worker.clone()));
        steps.push(Step::Stop(names.broker.clone()));
    }
    steps.push(Step::Create(ServiceSpec::broker(names)));
    steps.push(Step::Create(ServiceSpec::worker(names)));
    steps.extend(configure_plan(registration));
    steps.push(Step::DataFolders { fresh: *broker == Found::Nothing });
    steps.push(Step::DriverPackage { signed });
    steps.push(Step::Start(names.broker.clone()));
    Ok(steps)
}

/// The program a service's command line runs (its `ImagePath`): the first word, in quotes or up to the first space.
pub fn program_of_command_line(line: &str) -> Option<PathBuf> {
    let line = line.trim_start();
    let program = match line.strip_prefix('"') {
        Some(rest) => rest.split_once('"')?.0,
        None => line.split(' ').next()?,
    };
    (!program.is_empty()).then(|| PathBuf::from(program))
}

/// A driver package's INF as text: UTF-16 (little or big endian) with its byte order mark, or UTF-8 with or without
/// one.
pub fn inf_text(bytes: &[u8]) -> String {
    let units = |big: bool| -> Vec<u16> {
        bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(
                |pair| {
                    if big {
                        u16::from_be_bytes([pair[0], pair[1]])
                    } else {
                        u16::from_le_bytes([pair[0], pair[1]])
                    }
                },
            )
            .collect()
    };
    match bytes {
        [0xFF, 0xFE, ..] => String::from_utf16_lossy(&units(false)),
        [0xFE, 0xFF, ..] => String::from_utf16_lossy(&units(true)),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// `GENERIC_ALL`, `GENERIC_READ`, `GENERIC_WRITE` and `FILE_ALL_ACCESS`: the rights that let the worker open a stick
/// to read and write it.
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_ALL_ACCESS: u32 = 0x001F_01FF;

/// The rights of an access entry's SDDL text (`GA`, `GRGW`, `FA`, `0x10000000`), as a mask; nothing for a code not
/// known here.
fn sddl_rights(text: &str) -> Option<u32> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).ok();
    }
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let mut mask = 0;
    for code in text.as_bytes().chunks(2) {
        mask |= match code.to_ascii_uppercase().as_slice() {
            b"GA" => GENERIC_ALL,
            b"GR" => GENERIC_READ,
            b"GW" => GENERIC_WRITE,
            b"FA" => FILE_ALL_ACCESS,
            b"GX" => 0x2000_0000,
            b"RC" => 0x0002_0000,
            b"SD" => 0x0001_0000,
            b"WD" => 0x0004_0000,
            b"WO" => 0x0008_0000,
            b"FR" => 0x0012_0089,
            b"FW" => 0x0012_0116,
            b"FX" => 0x0012_00A0,
            _ => return None,
        };
    }
    Some(mask)
}

/// Why the access list `sddl` (`D:P(A;;GA;;;SY)...`) does not let the account `sid` open a device to read and write
/// it, or nothing: an entry must allow it all access, or read and write, on the object itself, and no entry may deny
/// anyone but SYSTEM or the administrators anything.
pub fn sddl_admits(sddl: &str, sid: &str) -> Result<(), String> {
    let dacl = sddl.split_once("D:").map(|(_, dacl)| dacl).ok_or_else(|| format!("{sddl} has no access list"))?;
    let mut granted = false;
    for entry in dacl.split('(').skip(1) {
        let entry = entry.split_once(')').map(|(entry, _)| entry).ok_or_else(|| format!("{sddl} is not complete"))?;
        let fields: Vec<&str> = entry.split(';').collect();
        let [kind, flags, rights, _, _, who] = fields.as_slice() else {
            return Err(format!("{sddl} has an entry of another form: ({entry})"));
        };
        let system = ["SY", "BA", "S-1-5-18", "S-1-5-32-544"].iter().any(|s| who.eq_ignore_ascii_case(s));
        match kind.to_ascii_uppercase().as_str() {
            // A denial of anyone else may take in the worker (a group it is in), which cannot be told from here.
            "D" if !system => {
                return Err(format!(
                    "{sddl} denies {who} access: the access list may deny only SYSTEM (SY) or the administrators (BA)"
                ))
            }
            "A" if who.eq_ignore_ascii_case(sid) && !flags.to_ascii_uppercase().contains("IO") => {
                let mask = sddl_rights(rights).ok_or_else(|| format!("{sddl} gives {sid} rights not known here"))?;
                let read_write = GENERIC_READ | GENERIC_WRITE;
                granted |= mask & GENERIC_ALL != 0
                    || mask & read_write == read_write
                    || mask & FILE_ALL_ACCESS == FILE_ALL_ACCESS;
            }
            _ => {}
        }
    }
    if granted {
        Ok(())
    } else {
        Err(format!("{sddl} does not let {sid} open the device"))
    }
}

/// Why the driver package's INF (its text) does not let the worker whose service SID is `worker_sid` open a stick it
/// binds, or nothing: it must have an access list (`HKR,,Security,,"..."`) for each part it installs, and each must
/// admit the worker ([`sddl_admits`]). A value given as `%name%` is read from its `[Strings]`.
pub fn driver_package_admits(inf: &str, worker_sid: &str) -> Result<(), String> {
    let strings: Vec<(String, String)> = inf
        .lines()
        .map(str::trim)
        .skip_while(|line| !line.eq_ignore_ascii_case("[Strings]"))
        .skip(1)
        .take_while(|line| !line.starts_with('['))
        .filter_map(|line| line.split_once('='))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().trim_matches('"').to_string()))
        .collect();
    let mut lists = 0;
    for line in inf.lines().map(str::trim) {
        let fields: Vec<&str> = line.splitn(5, ',').map(str::trim).collect();
        let [root, subkey, value, _flags, data] = fields.as_slice() else { continue };
        if !root.eq_ignore_ascii_case("HKR") || !subkey.is_empty() || !value.eq_ignore_ascii_case("Security") {
            continue;
        }
        // A quoted value up to its closing quote (an SDDL has ';' in it); otherwise up to a comment.
        let data = match data.strip_prefix('"') {
            Some(quoted) => quoted.split_once('"').map_or(quoted, |(value, _)| value),
            None => data.split(';').next().unwrap_or_default().trim(),
        };
        let sddl = match data.strip_prefix('%').and_then(|name| name.strip_suffix('%')) {
            Some(name) => strings
                .iter()
                .find(|(key, _)| *key == name.to_ascii_lowercase())
                .map(|(_, value)| value.as_str())
                .ok_or_else(|| format!("the driver package names %{name}%, which its [Strings] do not give"))?,
            None => data,
        };
        sddl_admits(sddl, worker_sid)
            .map_err(|why| format!("the driver package's access list for the sticks: {why}"))?;
        lists += 1;
    }
    if lists == 0 {
        return Err(
            "the driver package gives the sticks no access list (HKR,,Security): the worker could not open them".into(),
        );
    }
    Ok(())
}

/// The steps of `setup configure`, for services an installer made: their settings and the stored values.
pub fn configure_plan(registration: &Registration) -> Vec<Step> {
    let names = &registration.names;
    vec![Step::Configure(ServiceSpec::broker(names)), Step::Configure(ServiceSpec::worker(names)), Step::StoreValues]
}

/// The steps of `setup unregister`: both services stopped, the sticks given back, the driver package, the firewall
/// rules and the data folders removed, then the services.
pub fn unregister_plan(names: &Names) -> Vec<Step> {
    vec![
        Step::Stop(names.worker.clone()),
        Step::Stop(names.broker.clone()),
        Step::ReleaseSticks,
        Step::RemoveDriverPackage,
        Step::RemoveFirewallRules,
        Step::RemoveDataFolders,
        Step::Delete(names.worker.clone()),
        Step::Delete(names.broker.clone()),
    ]
}

/// A command's options: `--broker`, `--worker`, `--pipe`, `--folder`, `--product`, each once; `--client` once per program; `--listener`; `--signed`; `--dry-run`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    pub broker: Option<String>,
    pub worker: Option<String>,
    pub pipe: Option<String>,
    pub folder: Option<String>,
    pub product: Option<String>,
    pub clients: Vec<PathBuf>,
    pub listener: Option<PathBuf>,
    /// The driver package's catalog came signed with its builder's certificate: it is staged as it is.
    pub signed: bool,
    /// Says what would be done, and does nothing.
    pub dry_run: bool,
}

impl Options {
    pub fn parse(words: &[&str]) -> Result<Options, String> {
        let mut options = Options::default();
        let mut words = words.iter();
        while let Some(&word) = words.next() {
            match word {
                "--dry-run" => {
                    options.dry_run = true;
                    continue;
                }
                "--signed" => {
                    options.signed = true;
                    continue;
                }
                _ => {}
            }
            let value = words.next().ok_or_else(|| format!("{word} needs a value"))?.to_string();
            let once = |slot: &mut Option<String>| {
                if slot.replace(value.clone()).is_some() {
                    Err(format!("{word} is given twice"))
                } else {
                    Ok(())
                }
            };
            match word {
                "--broker" => once(&mut options.broker)?,
                "--worker" => once(&mut options.worker)?,
                "--pipe" => once(&mut options.pipe)?,
                "--folder" => once(&mut options.folder)?,
                "--product" => once(&mut options.product)?,
                "--client" => options.clients.push(PathBuf::from(value)),
                "--listener" => {
                    if options.listener.replace(PathBuf::from(value)).is_some() {
                        return Err("--listener is given twice".into());
                    }
                }
                _ => return Err(format!("{word} is not an option")),
            }
        }
        Ok(options)
    }

    /// The broker these options name: this build's own when none is given.
    pub fn broker(&self) -> String {
        self.broker.clone().unwrap_or_else(|| crate::flavor::BROKER_SERVICE.into())
    }

    /// The registration these options describe, checked. A name not given is this build's; with no client, the app
    /// and the core beside `program_folder` (the service's own) are the clients and the core the listener; with one
    /// client, it is the listener.
    pub fn registration(&self, program_folder: &Path) -> Result<Registration, String> {
        let ours = Registration::of_this_build(program_folder);
        let names = Names {
            broker: self.broker(),
            worker: self.worker.clone().unwrap_or(ours.names.worker),
            pipe: self.pipe.clone().unwrap_or(ours.names.pipe),
            folder: self.folder.clone().unwrap_or(ours.names.folder),
            product: self.product.clone().unwrap_or(ours.names.product),
        };
        let (clients, listener) = if self.clients.is_empty() {
            if self.listener.is_some() {
                return Err("--listener needs the --client programs".into());
            }
            (ours.clients, ours.listener)
        } else {
            let listener = match (&self.listener, self.clients.as_slice()) {
                (Some(listener), _) => listener.clone(),
                (None, [only]) => only.clone(),
                (None, _) => return Err("with more than one --client, --listener names the one that receives".into()),
            };
            (self.clients.clone(), listener)
        };
        let registration = Registration { names, clients, listener };
        registration.check()?;
        Ok(registration)
    }

    /// Whether any option that describes a registration was given (not `--broker`, `--signed` or `--dry-run`): a
    /// command that only names an existing registration refuses them.
    pub fn describes(&self) -> bool {
        self.worker.is_some()
            || self.pipe.is_some()
            || self.folder.is_some()
            || self.product.is_some()
            || !self.clients.is_empty()
            || self.listener.is_some()
    }
}

#[cfg(test)]
mod tests;
