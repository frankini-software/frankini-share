// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The product's names: its services, pipes, folder, firewall rules and installer. Every program that speaks to the
//! service takes them from this library, so it always reaches this product's service; an installer must give the
//! services, the folder and the rules the same names.
//!
//! A build made with `FRANKINI_SHARE_FLAVOR=<name>` takes `src/flavor/<name>.rs` in place of this file (build.rs):
//! that file defines every item here.

/// The broker's service (LocalSystem, the pipe server).
pub const BROKER_SERVICE: &str = "FrankiniShareRadio";
/// The AWDL worker's service; its virtual account is `NT SERVICE\<name>`.
pub const WORKER_SERVICE: &str = "FrankiniShareAwdl";
/// The pipe the app and the core speak to the broker on.
pub const PIPE_NAME: &str = r"\\.\pipe\frankini-share-radio";
/// The broker's private pipe to the worker.
pub const WORKER_PIPE: &str = r"\\.\pipe\frankini-share-radio-worker";
/// The product's folder under `%ProgramData%\Frankini` (and the app's under `%LOCALAPPDATA%\Frankini`).
pub const FOLDER: &str = "Share";
/// The product's name, as the installer registers it and the tray shows it.
pub const PRODUCT_NAME: &str = "Fraŋkini Share";
/// The app's id for Windows (AppUserModelID): its process and its Start menu shortcut carry it, and its
/// notifications are shown under it.
pub const APP_USER_MODEL_ID: &str = "com.frankini.share";
/// The Start menu shortcut the installer makes, under the product's name.
pub const SHORTCUT: &str = "Fraŋkini Share.lnk";
/// The MSI's upgrade code, the same for every version of the product: Windows
/// Installer finds the installed product, and its version, by it.
pub const UPGRADE_CODE: &str = "{F94EF987-77CD-4146-A63F-7C94E09EB3BF}";
/// What the services' display names start with: "<group> - Adapter Service", "<group> - Adapter Worker".
pub const SERVICE_GROUP: &str = "Frankini - Share";
/// AirDrop's firewall rules, made by the broker on awdl0.
pub const FW_AIRDROP_TCP: &str = "Fraŋkini Share - AirDrop (TCP 8770)";
pub const FW_AIRDROP_MDNS: &str = "Fraŋkini Share - AirDrop (mDNS)";
/// Quick Share's rule on the hotspot this computer hosts, made by the broker while the core says it is up.
pub const FW_QS_HOTSPOT: &str = "Fraŋkini Share - Quick Share hotspot (TCP)";
