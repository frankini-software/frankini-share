// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Finding out whether another Quick Share service runs on this computer.
//!
//! Two programs can both offer the Bluetooth classic service `NearbySharing` here, but a phone that connects
//! to it cannot say which program it meant: its connection request names the sender, not the receiver. With
//! Google's app running, a phone that picked Google's entry can reach ours. The network
//! has no such problem, because each program announces its own address and port. So when another service is
//! there, the receiver leaves Bluetooth to it and keeps to the network.
//!
//! The other service is found by the name of its program, the only thing that is certain about it: Google's
//! app is `nearby_share.exe`, in `C:\Program Files\Google\NearbyShare`, signed by Google LLC. Its launcher,
//! `nearby_share_launcher.exe`, is not the service: a scheduled task of Google's ("Quick Share Relaunch") runs it
//! every 15 minutes to start the app again if it crashed, and with the app closed it only looks and ends, holding no
//! Bluetooth; when it does start the app, `nearby_share.exe` is what is found. Samsung's Quick Share for Windows (a
//! Store package of Samsung Electronics) runs `QuickShareCore.exe` in the user's session beside its service
//! `QuickShareService.exe`; it works only on Samsung's own computers, and on any other it stops at a "not supported"
//! window that holds no Bluetooth. Whether it holds Bluetooth where it works has not been seen: `QuickShareCore.exe`
//! counts, as the program a user opens, so that at worst the receiver keeps to the network while it is open.

/// Program names of other Quick Share services, in lower case.
const KNOWN_PROGRAMS: [&str; 2] = ["nearby_share.exe", "quicksharecore.exe"];

/// Whether `program` (a file name, in any case) is a known Quick Share service.
fn is_known(program: &str) -> bool {
    let program = program.to_ascii_lowercase();
    KNOWN_PROGRAMS.contains(&program.as_str())
}

/// The name of a running program that is another Quick Share service, if there is one.
#[cfg(windows)]
pub fn other_service() -> Option<String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };

    // SAFETY: the snapshot handle is closed on every path, and the entry is a plain struct whose size field
    // is set as the API requires.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;
        let mut entry = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut found = None;
        let mut more = Process32FirstW(snapshot, &mut entry).is_ok();
        while more {
            let length = entry.szExeFile.iter().position(|&unit| unit == 0).unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..length]);
            if is_known(&name) {
                found = Some(name);
                break;
            }
            more = Process32NextW(snapshot, &mut entry).is_ok();
        }
        let _ = CloseHandle(snapshot);
        found
    }
}

/// Other platforms have no way to look yet.
#[cfg(not(windows))]
pub fn other_service() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn google_s_programs_are_known_whatever_the_case() {
        assert!(is_known("nearby_share.exe"));
        assert!(is_known("Nearby_Share.EXE"));
    }

    #[test]
    fn samsung_s_program_is_known_whatever_the_case() {
        assert!(is_known("QuickShareCore.exe"));
        assert!(is_known("quicksharecore.exe"));
        assert!(!is_known("QuickShareService.exe"));
    }

    #[test]
    fn google_s_launcher_alone_is_not_another_service() {
        // Run every 15 minutes by a scheduled task even with Google's app closed: it holds no Bluetooth.
        assert!(!is_known("nearby_share_launcher.exe"));
        assert!(!is_known("NEARBY_SHARE_LAUNCHER.EXE"));
    }

    #[test]
    fn other_programs_and_look_alikes_are_not() {
        for name in [
            "frankini-share-core.exe",
            "share-helper.exe",
            "nearby_share",
            "nearby_share.exe.bak",
            "xnearby_share.exe",
            "",
        ] {
            assert!(!is_known(name), "{name}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn looking_does_not_fail_on_a_computer_without_the_other_service() {
        // The test machine may or may not run it; the call must work either way.
        let found = other_service();
        assert!(found.is_none_or(|name| is_known(&name)));
    }
}
