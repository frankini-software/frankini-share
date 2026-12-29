// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Compiles the Protocol Buffers definitions in `third_party/` into Rust types.
//!
//! The compiler is `protox`, written in Rust, so building the helper needs no `protoc` program
//! installed on the machine. The `.proto` files are unmodified copies of Google's (see
//! `third_party/README.md`); only the generated Rust, which lands in the build folder, is ours.

use std::env;
use std::path::PathBuf;

#[path = "protos.rs"]
mod protos;

/// Where the imports in the `.proto` files are resolved from. They import each other by the paths
/// relative to these folders.
const INCLUDE_ROOTS: [&str; 2] = ["../third_party/google-nearby", "../third_party/google-ukey2/src/main/proto"];

/// The byte fields that file chunks pass through: the secure envelope, the device-to-device message inside it, and
/// the payload chunk.
const ZERO_COPY: [&str; 4] = [
    ".securemessage.SecureMessage",
    ".securemessage.HeaderAndBody",
    ".securegcm.DeviceToDeviceMessage",
    ".location.nearby.connections.PayloadTransferFrame.PayloadChunk",
];

/// Windows' Wi-Fi library is loaded at its first use, not with the program: an edition without it (Windows Server
/// without its wireless feature) would not start the program at all. `quickshare/hotspot.rs` looks for it first.
fn load_wifi_when_used() {
    let target = |name: &str| env::var(name).unwrap_or_default();
    if target("CARGO_CFG_TARGET_OS") == "windows" && target("CARGO_CFG_TARGET_ENV") == "msvc" {
        println!("cargo:rustc-link-arg=/DELAYLOAD:wlanapi.dll");
        println!("cargo:rustc-link-arg=delayimp.lib");
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    for root in INCLUDE_ROOTS {
        println!("cargo:rerun-if-changed={root}");
    }

    println!("cargo:rerun-if-changed=protos.rs");
    let descriptors = protos::compile(&INCLUDE_ROOTS)?;
    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    // `include_file` writes one file that nests the generated modules the way the protobuf packages
    // nest, which the generated code relies on to refer to types of other packages.
    prost_build::Config::new()
        .out_dir(out_dir)
        .include_file("quickshare_protos.rs")
        // The messages that carry file data on the way in decode into `Bytes` that point into the frame they were
        // read from, instead of each layer copying the chunk into a vector of its own.
        .bytes(ZERO_COPY)
        .compile_fds(descriptors)?;
    load_wifi_when_used();
    Ok(())
}
