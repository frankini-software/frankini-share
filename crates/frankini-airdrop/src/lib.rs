// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Fraŋkini Share's Apple compatibility layer: AWDL on our own USB radio, and AirDrop over it.
//!
//! - [`radio`]: the contract a radio fulfils, raw 802.11 frames in and out;
//! - [`air`]: Owly's `Air` (owly-awdl, MIT) on any `Radio`;
//! - [`follow`]: the node moved to the channel where the devices are; [`channels`], what decides it;
//! - [`stick`]: the RTL8851BU stick (`frankini-radio`) as a radio; [`rate`], its VHT rate choice; [`blockack`], the
//!   block-ack sessions with AWDL peers (A-MPDUs both ways); [`frames`], what these read in AWDL and Block Ack
//!   action frames;
//! - [`netif`]: a network interface that logs (for the test bench);
//! - [`timer`]: the 1 ms timer resolution AWDL's timers need on Windows;
//! - [`receive`]: an AirDrop receiver on an interface (owly-airdrop, MIT), deciding and storing through a [`receive::Host`]
//!   the application provides;
//! - [`send`]: finding AirDrop receivers among the AWDL peers and sending to them;
//! - [`ble`]: the AirDrop wake advertisement through the computer's own Bluetooth.
//!
//! [`start`] and [`start_with`] run Owly's AWDL node on a radio, on one channel; [`follow::start_following`] runs it where
//! the devices are. Everything about the radio is the `awdl` feature
//! (on by default); without it only [`receive`], [`send`] and [`ble`] are built.

#[cfg(feature = "awdl")]
pub mod air;
pub mod ble;
#[cfg(feature = "awdl")]
pub mod blockack;
#[cfg(feature = "awdl")]
pub mod channels;
#[cfg(feature = "awdl")]
pub mod follow;
#[cfg(feature = "awdl")]
pub mod frames;
#[cfg(feature = "awdl")]
pub mod netif;
#[cfg(feature = "awdl")]
pub mod radio;
#[cfg(feature = "awdl")]
pub mod rate;
pub mod receive;
pub mod send;
#[cfg(feature = "awdl")]
pub mod stick;
#[cfg(feature = "awdl")]
pub mod timer;

#[cfg(feature = "awdl")]
use awdl::start_publishing;
#[cfg(feature = "awdl")]
pub use awdl::{start, start_with, Session};

#[cfg(feature = "awdl")]
mod awdl {
    use std::io;
    use std::sync::Arc;

    use owly_awdl::driver::{self, Running};
    use owly_awdl::{Config, PeerInfo};
    use tokio::sync::watch;

    use crate::air::RadioAir;
    use crate::netif::LogNetif;
    use crate::radio::Radio;

    /// A node running on a radio.
    pub struct Session {
        pub running: Running,
        /// The valid peers, as the node publishes them.
        pub peers: watch::Receiver<Vec<PeerInfo>>,
    }

    /// Tunes `radio` to the node's channel and starts Owly's driver on it, with a [`LogNetif`] as the host's
    /// interface.
    pub fn start<R: Radio>(radio: Arc<R>, cfg: Config) -> io::Result<Session> {
        start_with(radio, cfg, || Ok(LogNetif::new().0))
    }

    /// As [`start`], with the network interface `netif` makes (on the node's thread).
    pub fn start_with<R, N, F>(radio: Arc<R>, cfg: Config, netif: F) -> io::Result<Session>
    where
        R: Radio,
        N: driver::Netif + 'static,
        F: FnOnce() -> io::Result<N> + Send + 'static,
    {
        start_publishing(radio, cfg, netif, watch::channel(Vec::new()).0)
    }

    /// As [`start_with`], the valid peers published on `peers`.
    pub(crate) fn start_publishing<R, N, F>(
        radio: Arc<R>,
        cfg: Config,
        netif: F,
        peers_tx: watch::Sender<Vec<PeerInfo>>,
    ) -> io::Result<Session>
    where
        R: Radio,
        N: driver::Netif + 'static,
        F: FnOnce() -> io::Result<N> + Send + 'static,
    {
        radio.set_channel(cfg.radio.channel).map_err(io::Error::other)?;
        let peers = peers_tx.subscribe();
        let heard = peers.clone();
        let running = driver::spawn(
            cfg,
            move || {
                let air = RadioAir::start(radio, heard)?;
                Ok((air, netif()?))
            },
            peers_tx,
        )?;
        Ok(Session { running, peers })
    }
}
