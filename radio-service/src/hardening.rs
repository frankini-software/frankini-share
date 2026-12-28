// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The process-wide mitigations a service's program takes before anything else runs.

/// Process-wide hardening, first thing: DLLs only from System32 unless loaded by full path (no search-path
/// hijacking), no images from remote shares or low-integrity files, no dynamic code, no legacy extension points
/// (AppInit DLLs and the like), and an exception on any use of an invalid handle. A policy Windows refuses is
/// skipped: each is an extra layer, not a condition of running.
pub fn harden() {
    use std::ffi::c_void;
    use windows::Win32::System::LibraryLoader::{SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32};
    use windows::Win32::System::Threading::{
        ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy,
        ProcessStrictHandleCheckPolicy, SetProcessMitigationPolicy,
    };
    // SAFETY: plain calls with constant flags; each policy is a 32-bit flags word, passed by pointer with its size.
    unsafe {
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
        // NoRemoteImages, NoLowMandatoryLabelImages, PreferSystem32Images.
        let image: u32 = 0b111;
        let _ = SetProcessMitigationPolicy(ProcessImageLoadPolicy, &image as *const u32 as *const c_void, 4);
        // DisableExtensionPoints.
        let extensions: u32 = 1;
        let _ = SetProcessMitigationPolicy(
            ProcessExtensionPointDisablePolicy,
            &extensions as *const u32 as *const c_void,
            4,
        );
        // ProhibitDynamicCode.
        let dynamic: u32 = 1;
        let _ = SetProcessMitigationPolicy(ProcessDynamicCodePolicy, &dynamic as *const u32 as *const c_void, 4);
        // RaiseExceptionOnInvalidHandleReference, HandleExceptionsPermanentlyEnabled.
        let handles: u32 = 0b11;
        let _ = SetProcessMitigationPolicy(ProcessStrictHandleCheckPolicy, &handles as *const u32 as *const c_void, 4);
    }
}
