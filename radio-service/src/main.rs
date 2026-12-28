// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! `frankini-share-radio`: the radio service.
//!
//! - `service`: the broker, run by the Service Control Manager as `FrankiniShareRadio` (LocalSystem), or under the
//!   name it was registered with (`registration`). It drives the real machine, always: `--fake` is refused here, in
//!   every build.
//! - `worker`: the AWDL worker, run by the Service Control Manager as `FrankiniShareAwdl` (its own virtual account),
//!   or its registered name; started and stopped by the broker.
//! - `setup register|configure|unregister`, `setup data-folders [fresh|remove]`, `setup driver-package
//!   install|remove`, `setup release-all`, `setup forget-prompted-rules`, `setup stop`: run elevated, by an installer
//!   or by hand (`system::registration`).
//! - `sid [--worker <name>]`: prints the worker's service SID, which the driver package's access list names.
//! - `console --fake`: the broker in a console with the machine without a stick, as the current user, for developing
//!   the app; only in a development build with the `fake` feature. Its pipe is owned by the user, which only
//!   development builds of the app accept.

#[cfg(windows)]
mod service;

use std::process::ExitCode;

/// The machine the broker drives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// No stick: plugged and unplugged on request (`debug.*`). Only with the `fake` feature.
    #[cfg(feature = "fake")]
    Fake,
    /// The sticks, SetupAPI, Wintun and the AWDL worker.
    System,
}

fn main() -> ExitCode {
    #[cfg(windows)]
    frankini_share_radio::hardening::harden();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let fake = words.contains(&"--fake");
    match words.first().copied() {
        // The service always drives the real machine, whatever the build.
        Some("service") if fake => {
            eprintln!("service does not take --fake: the fake machine runs in the console only");
            ExitCode::from(2)
        }
        Some("service") => run_service(Backend::System),
        Some("worker") => run_worker_service(),
        Some("console") => run_console(fake),
        Some("setup") => setup(&words[1..]),
        Some("sid") => match words[1..] {
            [] => sid(frankini_share_radio::sid::WORKER_SERVICE),
            ["--worker", name] => sid(name),
            _ => usage(),
        },
        _ => usage(),
    }
}

fn usage() -> ExitCode {
    eprintln!("usage: frankini-share-radio service | worker | setup ... | sid [--worker <name>] | console --fake");
    ExitCode::from(2)
}

/// Prints the SID of the worker's service `name`, once its name is one a service can have.
fn sid(name: &str) -> ExitCode {
    let names = frankini_share_radio::registration::Names {
        worker: name.to_string(),
        ..frankini_share_radio::registration::Names::of_this_build()
    };
    match names.check() {
        Ok(()) => {
            println!("{}", frankini_share_radio::sid::service_sid(name));
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("{why}");
            ExitCode::from(2)
        }
    }
}

#[cfg(windows)]
fn run_service(backend: Backend) -> ExitCode {
    match service::run(service::Role::Broker(backend)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("not started by the Service Control Manager: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
fn run_worker_service() -> ExitCode {
    // Confined before anything else runs: memory bounded, no child process.
    if let Err(e) = frankini_share_radio::system::worker::confine() {
        eprintln!("the worker could not confine itself: {e}");
        return ExitCode::FAILURE;
    }
    if let Err(e) = frankini_share_radio::system::worker::go_first() {
        eprintln!("the worker runs with the priority of the other programs: {e}");
    }
    // The AWDL layer's own log (owly-awdl, frankini-airdrop) goes to the broker's log.
    if let Err(e) = frankini_share_radio::system::worker_log::install() {
        eprintln!("the worker's log could not be forwarded: {e}");
    }
    // The broker may put the ESP32 board's serial port into this process (system::handoff); a failure here costs
    // only the board's start, which then says the worker's process does not take the port.
    if let Err(e) = frankini_share_radio::system::handoff::admit_broker() {
        eprintln!("the worker could not admit the broker's handles: {e}");
    }
    match service::run(service::Role::Worker) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("not started by the Service Control Manager: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The worker's session: its broker's pipe (owned by SYSTEM, or refused), until it ends or the service stops.
#[cfg(windows)]
pub(crate) async fn run_worker(
    names: &frankini_share_radio::registration::Names,
    stop: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<()> {
    use frankini_share_radio::pipe::{connect, ServerCheck};
    let pipe = connect(&names.worker_pipe(), ServerCheck::LocalSystem)?;
    frankini_share_radio::system::worker::run(pipe, stop).await
}

/// Without the `fake` feature there is no fake machine, so no console.
#[cfg(not(feature = "fake"))]
fn run_console(_fake: bool) -> ExitCode {
    eprintln!("console needs a development build with the fake feature (cargo run -p frankini-share-radio --features fake -- console --fake)");
    ExitCode::from(2)
}

#[cfg(all(windows, feature = "fake"))]
fn run_console(fake: bool) -> ExitCode {
    if !cfg!(debug_assertions) {
        eprintln!("console is for development builds only");
        return ExitCode::from(2);
    }
    if !fake {
        eprintln!("console runs the fake machine only: give --fake");
        return ExitCode::from(2);
    }
    let backend = Backend::Fake;
    let registration = match program_folder() {
        Ok(folder) => frankini_share_radio::registration::Registration::of_this_build(&folder),
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("cannot start the runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async {
        let radio = make_radio(backend, &registration)?;
        let (stop, stopped) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = stop.send(true);
        });
        let mut lines = radio.subscribe();
        tokio::spawn(async move {
            while let Ok(event) = lines.recv().await {
                if event.name == "log" {
                    eprintln!(
                        "{} {}",
                        event.data["level"].as_str().unwrap_or(""),
                        event.data["message"].as_str().unwrap_or("")
                    );
                }
            }
        });
        eprintln!("serving {} with the fake machine; Ctrl+C stops", frankini_share_radio::protocol::PIPE_NAME);
        let served = serve(radio.clone(), false, stopped, &registration).await;
        radio.shut_down(frankini_share_radio::radio::STOP_TIME).await;
        served
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("the service failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The folder of this program, where the service's files are (`radio`) and, in this build's own registration, its
/// clients.
#[cfg(windows)]
pub(crate) fn program_folder() -> std::io::Result<std::path::PathBuf> {
    let exe = std::env::current_exe()?;
    Ok(exe.parent().ok_or_else(|| std::io::Error::other("the program has no folder"))?.to_path_buf())
}

/// The installer's commands (`system::registration`). The data folders are prepared before anything else is put
/// there, kept on an update, made again empty on a first install and removed on a real uninstall; an installer stops
/// both services before it replaces the files (a service that does not exist is stopped already).
#[cfg(windows)]
fn setup(words: &[&str]) -> ExitCode {
    let result = frankini_share_radio::system::registration::setup(words);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(windows))]
fn run_service(_backend: Backend) -> ExitCode {
    eprintln!("the radio service runs on Windows only");
    ExitCode::from(2)
}

#[cfg(not(windows))]
fn run_worker_service() -> ExitCode {
    run_service(Backend::System)
}

#[cfg(all(not(windows), feature = "fake"))]
fn run_console(_fake: bool) -> ExitCode {
    run_service(Backend::System)
}

#[cfg(not(windows))]
fn setup(_words: &[&str]) -> ExitCode {
    run_service(Backend::System)
}

/// The radio over the chosen machine, for the service `registration` describes, with its peer watch running and, for
/// the real one, a refresh at every USB arrival or removal.
#[cfg(windows)]
pub(crate) fn make_radio(
    backend: Backend,
    registration: &frankini_share_radio::registration::Registration,
) -> std::io::Result<std::sync::Arc<frankini_share_radio::radio::Radio>> {
    use frankini_share_radio::{radio::Radio, system};
    use std::sync::Arc;
    let radio = match backend {
        #[cfg(feature = "fake")]
        Backend::Fake => Radio::new(
            Arc::new(frankini_share_radio::fake::FakeHardware::with_one_stick()),
            Box::new(frankini_share_radio::hardware::MemoryStore::default()),
        ),
        Backend::System => {
            // A hotspot rule a broker that ended abruptly left behind: the core opens it again when it hosts one.
            if let Err(why) = system::firewall::remove(&registration.names.firewall_hotspot()) {
                eprintln!("{why}");
            }
            let chain = system::secure_dir::Chain::of(&registration.names.folder);
            let hardware = system::SystemHardware::new(program_folder()?.join("radio"), registration);
            // taken.json in the service's folder, which is checked first (system::secure_dir): the service does not
            // start from a folder a user could have prepared.
            let radio = Radio::new(Arc::new(hardware), Box::new(system::registration::taken_store(&chain)?));
            let changed = Arc::new(tokio::sync::Notify::new());
            let signal = changed.clone();
            let watch =
                system::notify::watch(move || signal.notify_one()).map_err(|e| std::io::Error::other(e.message))?;
            let weak = Arc::downgrade(&radio);
            tokio::spawn(async move {
                // The registration lives as long as this task.
                let _watch = watch;
                loop {
                    changed.notified().await;
                    // A stick arrives as several devices (its parts); one read after they settle.
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    let Some(radio) = weak.upgrade() else { return };
                    let _ = tokio::task::spawn_blocking(move || radio.refresh()).await;
                }
            });
            radio
        }
    };
    radio.spawn_peer_watch();
    Ok(radio)
}

/// The pipe server of the service `registration` describes, for its clients: owned by SYSTEM with the service's
/// descriptor, or by the user in a console.
#[cfg(windows)]
pub(crate) async fn serve(
    radio: std::sync::Arc<frankini_share_radio::radio::Radio>,
    as_service: bool,
    stop: tokio::sync::watch::Receiver<bool>,
    registration: &frankini_share_radio::registration::Registration,
) -> std::io::Result<()> {
    use frankini_share_radio::pipe;
    let sddl = if as_service { pipe::service_sddl() } else { pipe::console_sddl(&pipe::current_user_sid()?) };
    let policy = pipe::ClientPolicy::of(registration);
    frankini_share_radio::server::run(radio, &registration.names.pipe, &sddl, policy, stop).await
}
