// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Fraŋkini Share's core library (MPL-2.0): finding nearby devices, and receiving and sending files and texts with
//! Android's Quick Share and with Apple's AirDrop (over the radio service's USB stick), with the rules every transfer
//! follows. It is complete without any of Fraŋkini Share's proprietary parts: the app drives it from another program
//! (over stdin and stdout), and any other program can drive it the same way, through the API
//! below.
//!
//! # The public API
//!
//! Everything runs on a Tokio runtime (multi-threaded, with I/O and time enabled).
//!
//! - **Receiving with Quick Share**: [`quickshare::receiver::Receiver::start`] with a
//!   [`quickshare::receiver::Config`] (the name shown, the download folder, [`transfer::Limits`],
//!   [`transfer::Timeouts`], Bluetooth and advertisement choices) makes the computer visible and returns the receiver
//!   with a channel of [`quickshare::receiver::Update`]s: offers ([`transfer::Offer`]), progress, texts, the medium,
//!   and one `Done` per transfer. Answer each offer with [`quickshare::receiver::Receiver::respond`] and a
//!   [`transfer::Decision`]; nothing is stored before an accept. Dropping the receiver stops it.
//! - **Finding phones**: [`quickshare::discovery::Discovery::start`] browses the local network and reports
//!   [`quickshare::discovery::Event`]s with [`quickshare::discovery::Device`]s; [`quickshare::scan::start`] listens to
//!   Bluetooth LE advertisements; [`quickshare::medium::adapter_beacon`] wakes phones on their receiving screen.
//! - **Sending with Quick Share**: open the files with [`quickshare::sender::LocalFile::open`], connect
//!   ([`quickshare::sender::connect`] on the network, [`quickshare::rfcomm::connect`] over Bluetooth classic,
//!   [`quickshare::gatt_client::connect`] over Bluetooth LE) and run [`quickshare::sender::send`] with a
//!   [`quickshare::sender::Config`]; it reports [`quickshare::sender::Event`]s (the PIN to compare, progress, the
//!   result), sends the content only once its confirm signal says that the PIN is right, and stops when its cancel
//!   signal is set.
//! - **AirDrop**: [`airdrop::AirDrop::start`] receives and sends over AWDL when the radio service has a stick
//!   (`frankini_share_radio`, MPL-2.0), with the same offers and answers ([`airdrop::AirDrop::respond`]); the
//!   receivers it lists and the steps of its sends come as [`airdrop::Event`]s.
//! - **What the computer can do**: [`caps::probe`] reports each [`caps::Transport`] and whether it is available.
//! - **Errors**: the calls that can fail for many reasons at once return a [`BoxError`]; the others a typed error
//!   ([`quickshare::sharing::SharingError`], [`transfer::TransferError`], [`airdrop::SendError`]).
//! - **The rules of a transfer**, whatever the protocol: [`transfer`] (one transfer at a time, nothing stored before
//!   the user says yes, sizes and checksums enforced, everything removed on failure) and [`inbox`] (safe file names
//!   from peers, staging, the download folder, the downloaded-file mark). [`peer_text`] cleans what a peer says about
//!   itself before it is shown.
//!
//! The feature `test-support` exposes a simulated phone (`quickshare::receiver::testing`) for the tests of programs
//! that drive this library; it is never part of a shipped build.

pub mod airdrop;
pub mod caps;
pub mod entries;
pub mod hex;
pub mod inbox;
pub mod netlink;
pub mod peer_text;
pub mod quickshare;
pub mod transfer;
#[cfg(windows)]
pub mod winrt;

/// The error of the calls that can fail for many reasons at once (sockets, Bluetooth, the system's APIs): what
/// `Receiver::start`, `Discovery::start`, `scan::start` and the Bluetooth connects return.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
