// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Chooses the product's names ([`flavor`]), and links the service's program so that Windows' loader takes the DLLs it
//! imports from System32 only (`/DEPENDENTLOADFLAG:0x800`, `LOAD_LIBRARY_SEARCH_SYSTEM32`, honoured from Windows 10
//! 1607): a DLL of the same name put beside the program is never loaded, also before `hardening::harden` runs.

use std::path::Path;

fn main() {
    flavor();
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
}

/// The product's names: `src/flavor.rs`, or with `FRANKINI_SHARE_FLAVOR=<name>` those of `src/flavor/<name>.rs`, which
/// lib.rs then takes as its `flavor` module (`cfg(frankini_share_flavor)`, declared in `OUT_DIR/flavor.rs`). A name with
/// no such file stops the build.
fn flavor() {
    println!("cargo::rustc-check-cfg=cfg(frankini_share_flavor)");
    println!("cargo:rerun-if-env-changed=FRANKINI_SHARE_FLAVOR");
    let name = std::env::var("FRANKINI_SHARE_FLAVOR").unwrap_or_default();
    if name.is_empty() {
        return;
    }
    if !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
        panic!("FRANKINI_SHARE_FLAVOR: `{name}` is not a flavour's name (lower-case letters, digits, `_`)");
    }
    let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let source = Path::new(&manifest).join("src").join("flavor").join(format!("{name}.rs"));
    println!("cargo:rerun-if-changed={}", source.display());
    if !source.is_file() {
        panic!("FRANKINI_SHARE_FLAVOR: no flavour `{name}` (src/flavor/{name}.rs)");
    }
    let declaration = format!("#[path = {:?}]\npub mod flavor;\n", source.display().to_string());
    std::fs::write(Path::new(&std::env::var("OUT_DIR").unwrap()).join("flavor.rs"), declaration).unwrap();
    println!("cargo:rustc-cfg=frankini_share_flavor");
}
