// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::sync::watch;

use super::*;
use crate::client::Client;
use crate::fake::FakeHardware;
use crate::hardware::MemoryStore;
use crate::protocol::MAX_SESSION_CLIENTS;
use crate::radio::Radio;

const WAIT: Duration = Duration::from_secs(5);

fn unique_name() -> String {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    format!(r"\\.\pipe\frankini-share-radio-test-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed))
}

/// This test program, as the only allowed client.
fn this_program() -> ClientPolicy {
    ClientPolicy { programs: vec![std::env::current_exe().unwrap()] }
}

/// A service on a fresh pipe name, run as the current user (the console form).
fn serve(policy: ClientPolicy) -> (String, watch::Sender<bool>, tokio::task::JoinHandle<io::Result<()>>) {
    let name = unique_name();
    let radio = Radio::new(Arc::new(FakeHardware::with_one_stick()), Box::new(MemoryStore::default()));
    let sddl = console_sddl(&current_user_sid().unwrap());
    let (stop, stopped) = watch::channel(false);
    let served = name.clone();
    let task = tokio::spawn(async move { crate::server::run(radio, &served, &sddl, policy, stopped).await });
    (name, stop, task)
}

/// Connects once the server's first instance exists.
async fn connect_soon(name: &str, check: ServerCheck) -> io::Result<NamedPipeClient> {
    for _ in 0..50 {
        match connect(name, check) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => tokio::time::sleep(Duration::from_millis(20)).await,
            other => return other,
        }
    }
    connect(name, check)
}

#[test]
fn both_descriptors_are_valid_sddl() {
    assert!(Descriptor::from_sddl(&service_sddl()).is_ok());
    assert!(Descriptor::from_sddl(&console_sddl(&current_user_sid().unwrap())).is_ok());
    assert!(current_user_sid().unwrap().starts_with("S-1-5-"));
    // Interactive users never get the right to create instances (FILE_APPEND_DATA, 0x4) or generic rights.
    assert_eq!(CLIENT_ACCESS & 0x4, 0);
    assert!(
        !service_sddl().contains(";GA;;;IU") && !service_sddl().contains("WD") && !service_sddl().contains(";;;AN")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_allowed_program_is_served_over_the_pipe() {
    let (name, stop, task) = serve(this_program());
    let pipe = connect_soon(&name, ServerCheck::LocalSystemOrCurrentUser).await.unwrap();
    let (client, hello, _events) = Client::start(pipe).await.unwrap();
    assert_eq!(hello.backend, "fake");
    let list = client.request("adapters.list", Value::Null, WAIT).await.unwrap();
    assert_eq!(list["adapters"].as_array().unwrap().len(), 1);
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pipe_not_owned_by_the_system_is_refused_by_a_release_client() {
    let (name, stop, task) = serve(this_program());
    let refused = connect_soon(&name, ServerCheck::LocalSystem).await.unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_program_not_allowed_gets_no_hello() {
    let exe = std::env::current_exe().unwrap();
    let policy = ClientPolicy { programs: vec![exe.with_file_name("frankini-share.exe")] };
    let (name, stop, task) = serve(policy);
    let pipe = connect_soon(&name, ServerCheck::LocalSystemOrCurrentUser).await.unwrap();
    assert!(Client::start(pipe).await.is_err());
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_server_cannot_take_the_name() {
    let (name, stop, task) = serve(this_program());
    // Wait until the service holds the name.
    drop(connect_soon(&name, ServerCheck::LocalSystemOrCurrentUser).await.unwrap());
    let mut impostor = PipeFactory::new(&name, &console_sddl(&current_user_sid().unwrap())).unwrap();
    assert!(impostor.create().is_err());
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn no_service_means_not_found() {
    let error = connect(&unique_name(), ServerCheck::LocalSystem).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
}

/// The short (8.3) form of a path, when the volume makes one.
fn short_path(path: &Path) -> PathBuf {
    use windows::Win32::Storage::FileSystem::GetShortPathNameW;
    let long: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut buffer = vec![0u16; 1024];
    // SAFETY: a NUL-terminated path; the buffer's length is passed with it.
    let length = unsafe { GetShortPathNameW(windows::core::PCWSTR(long.as_ptr()), Some(&mut buffer)) } as usize;
    assert!(length > 0 && length < buffer.len());
    PathBuf::from(std::ffi::OsString::from_wide(&buffer[..length]))
}

#[test]
fn the_policy_compares_programs_in_their_long_form_as_windows_does_and_fails_closed() {
    let base = std::env::temp_dir().join(format!("frankini-policy-{}", std::process::id()));
    let folder = base.join("A Folder With A Long Name");
    std::fs::create_dir_all(folder.join("sub")).unwrap();
    for file in ["frankini-share.exe", "other.exe", r"sub\frankini-share.exe"] {
        std::fs::write(folder.join(file), b"").unwrap();
    }
    let program = long_path(&folder.join("frankini-share.exe")).unwrap();
    let policy = ClientPolicy { programs: vec![program.clone()] };
    assert!(policy.allows(&program));
    assert!(policy.allows(Path::new(&program.to_string_lossy().to_uppercase())));
    // Its 8.3 form, where the volume makes them, is the same program.
    assert!(policy.allows(&short_path(&program)));
    assert!(!policy.allows(&folder.join(r"sub\frankini-share.exe")));
    assert!(!policy.allows(&folder.join("other.exe")));
    // Not there: refused, whatever its text.
    assert!(!policy.allows(&folder.join("missing.exe")));
    let gone = ClientPolicy { programs: vec![folder.join("missing.exe")] };
    assert!(!gone.allows(&folder.join("missing.exe")));
    std::fs::remove_dir_all(&base).unwrap();
}

/// Connects once an instance is waiting: the server makes the next one after it has dealt with the last connection.
async fn connect_ready(name: &str) -> NamedPipeClient {
    const PIPE_BUSY: i32 = 231;
    for _ in 0..250 {
        match connect(name, ServerCheck::LocalSystemOrCurrentUser) {
            Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(PIPE_BUSY) => {
                tokio::time::sleep(Duration::from_millis(20)).await
            }
            other => return other.unwrap(),
        }
    }
    panic!("no instance of the pipe was waiting");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clients_past_the_limit_are_refused_and_the_service_goes_on_serving() {
    let (name, stop, task) = serve(this_program());
    // One session's clients served, then two more connections: each refused, none ends the service.
    let mut served = Vec::new();
    for _ in 0..MAX_SESSION_CLIENTS {
        served.push(Client::start(connect_ready(&name).await).await.expect("served"));
    }
    for _ in 0..2 {
        assert!(Client::start(connect_ready(&name).await).await.is_err(), "refused past the limit");
    }
    assert!(!task.is_finished(), "the service still runs");
    // One client goes: a new one is served again, as soon as the service has seen the first one go.
    drop(served.pop());
    let mut again = None;
    for _ in 0..100 {
        if let Ok(client) = Client::start(connect_ready(&name).await).await {
            again = Some(client);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (client, _, _events) = again.expect("served again after a client went");
    assert!(client.request("adapters.list", Value::Null, WAIT).await.is_ok());
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
}
