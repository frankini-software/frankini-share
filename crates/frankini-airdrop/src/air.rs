// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Owly's [`Air`] on a [`Radio`]: where owly-awdl's driver sends its frames and hears the peers'.
//!
//! A thread of its own waits on [`Radio::recv_raw`] and passes what it hears to the driver through a queue, so
//! the driver's single-threaded runtime never blocks on the radio. Sending goes straight to
//! [`Radio::send_raw`], which does not wait either. The same thread tells the radio the node's valid peers
//! ([`Radio::peers`]) whenever the node publishes a change, and logs the radio's summary ([`Radio::summary`]) every
//! [`SUMMARY_EVERY`].
//!
//! A frame the radio refuses (not for a full queue) is dropped, as owly-awdl's [`Air`] asks, and counted: each new
//! reason is logged, the count goes in the summary, and a radio that refuses [`REFUSED_IN_A_ROW`] frames in a row
//! has failed: the driver hears it as a failure of the radio, and the node stops, as for a radio that stops
//! receiving.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use owly_awdl::driver::{Air, Received};
use owly_awdl::frame::Frame;
use owly_awdl::PeerInfo;
use tokio::sync::{mpsc, watch};

use crate::radio::{Radio, RadioError, SendError};

/// Frames heard and not yet taken by the driver, at most.
const RX_QUEUE: usize = 1024;
/// How long the receive thread waits on the radio before it checks whether it should stop.
const RX_POLL: Duration = Duration::from_millis(100);
/// How often the radio's summary goes to the log.
pub const SUMMARY_EVERY: Duration = Duration::from_secs(30);
/// Frames refused in a row that make the radio a failed one.
pub const REFUSED_IN_A_ROW: u32 = 64;
/// Reasons of refusal logged, at most (each once).
const REASONS_TOLD: usize = 8;

/// The longest line the radio service's log takes, in bytes, and what goes before the summary's text in it (the
/// level, the source and `radio: `), at most.
pub const LOG_LINE_LIMIT: usize = 400;
pub const LINE_PREFIX: usize = 30;
/// The longest line of the radio's summary, in bytes: with its prefix, within the log's limit.
pub const MAX_LINE: usize = LOG_LINE_LIMIT - LINE_PREFIX;

/// `line`, cut to [`MAX_LINE`] bytes at a character's edge.
fn bounded(line: &str) -> &str {
    let mut end = line.len().min(MAX_LINE);
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    &line[..end]
}

/// The frames the radio refused.
#[derive(Debug, Default)]
struct Refused {
    total: u64,
    in_a_row: u32,
    told: Vec<String>,
    /// The driver was told the radio failed.
    failure_told: bool,
}

/// The driver's end of a radio.
pub struct RadioAir<R: Radio> {
    radio: Arc<R>,
    rx: mpsc::Receiver<Result<Received, RadioError>>,
    /// The receive queue's own end, for a failure of the radio found while sending.
    failed: mpsc::Sender<Result<Received, RadioError>>,
    refused: Arc<Mutex<Refused>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl<R: Radio> RadioAir<R> {
    /// Starts receiving from `radio`, which hears the node's valid peers from `peers`.
    pub fn start(radio: Arc<R>, peers: watch::Receiver<Vec<PeerInfo>>) -> io::Result<RadioAir<R>> {
        let (tx, rx) = mpsc::channel(RX_QUEUE);
        let stop = Arc::new(AtomicBool::new(false));
        let refused: Arc<Mutex<Refused>> = Arc::default();
        let thread = {
            let (radio, stop, refused, tx) = (radio.clone(), stop.clone(), refused.clone(), tx.clone());
            std::thread::Builder::new()
                .name("awdl-rx".into())
                .spawn(move || receive(&*radio, &tx, peers, &refused, &stop))?
        };
        Ok(RadioAir { radio, rx, failed: tx, refused, stop, thread: Some(thread) })
    }
}

/// Takes frames off the radio until told to stop, the driver is gone or the radio fails; between two, tells the
/// radio the node's valid peers when they changed (at the latest every [`RX_POLL`]), and logs its summary with the
/// frames it refused every [`SUMMARY_EVERY`].
fn receive<R: Radio>(
    radio: &R,
    tx: &mpsc::Sender<Result<Received, RadioError>>,
    mut peers: watch::Receiver<Vec<PeerInfo>>,
    refused: &Mutex<Refused>,
    stop: &AtomicBool,
) {
    peers.mark_changed();
    let mut summary_at = Instant::now() + SUMMARY_EVERY;
    while !stop.load(Ordering::Relaxed) {
        if peers.has_changed().unwrap_or(false) {
            let valid: Vec<_> = peers.borrow_and_update().iter().map(|p| p.mac).collect();
            radio.peers(&valid);
        }
        if Instant::now() >= summary_at {
            summary_at += SUMMARY_EVERY;
            let refused = refused.lock().map_or(0, |r| r.total);
            tracing::info!("radio: frames refused by the radio {refused}");
            for line in radio.summary() {
                tracing::info!("radio: {}", bounded(&line));
            }
        }
        match radio.recv_raw(RX_POLL) {
            Ok(None) => {}
            Ok(Some(frame)) => {
                let received = Received { bytes: frame.bytes, rssi: frame.rssi };
                if tx.blocking_send(Ok(received)).is_err() {
                    return;
                }
            }
            Err(e) => {
                let _ = tx.blocking_send(Err(e));
                return;
            }
        }
    }
}

impl<R: Radio> Air for RadioAir<R> {
    async fn recv(&mut self) -> io::Result<Received> {
        match self.rx.recv().await {
            Some(Ok(frame)) => Ok(frame),
            Some(Err(e)) => Err(io::Error::other(format!("the radio failed: {e}"))),
            None => Err(io::Error::other("the radio's receive thread ended")),
        }
    }

    fn send(&mut self, frame: Frame) -> Result<(), Frame> {
        let to = frame.to;
        let result = self.radio.send_raw(frame.into());
        let mut refused = self.refused.lock().unwrap_or_else(PoisonError::into_inner);
        match result {
            Ok(()) => {
                refused.in_a_row = 0;
                Ok(())
            }
            Err(SendError::Full(frame)) => Err(frame.into_owly(to)),
            // Dropped, as the driver asks of a frame the radio refuses; counted, and a new reason told.
            Err(SendError::Failed(e)) => {
                refused.total += 1;
                refused.in_a_row += 1;
                let why = e.to_string();
                if refused.told.len() < REASONS_TOLD && !refused.told.contains(&why) {
                    tracing::warn!("the radio refused a frame: {why}");
                    refused.told.push(why.clone());
                }
                if refused.in_a_row >= REFUSED_IN_A_ROW && !refused.failure_told {
                    let failure = RadioError(format!("it refused {REFUSED_IN_A_ROW} frames in a row, the last: {why}"));
                    // Told once the queue has room for it, behind the frames already heard.
                    refused.failure_told = self.failed.try_send(Err(failure)).is_ok();
                }
                Ok(())
            }
        }
    }
}

impl<R: Radio> Drop for RadioAir<R> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.rx.close();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::radio::{Channel, MacAddr, RxFrame, TxFrame, TxRate};

    /// A radio that hears nothing and refuses every frame while `refusing`.
    struct Refusing {
        refusing: AtomicBool,
    }

    impl Radio for Refusing {
        fn address(&self) -> MacAddr {
            MacAddr([2, 0, 0, 0, 0, 1])
        }
        fn set_channel(&self, _: Channel) -> Result<(), RadioError> {
            Ok(())
        }
        fn channel(&self) -> Channel {
            Channel(6)
        }
        fn send_raw(&self, _: TxFrame) -> Result<(), SendError> {
            match self.refusing.load(Ordering::Relaxed) {
                true => Err(SendError::Failed(RadioError("the board does not answer".into()))),
                false => Ok(()),
            }
        }
        fn recv_raw(&self, timeout: Duration) -> Result<Option<RxFrame>, RadioError> {
            std::thread::sleep(timeout.min(Duration::from_millis(5)));
            Ok(None)
        }
        fn tsf(&self) -> Result<u64, RadioError> {
            Ok(0)
        }
    }

    #[test]
    fn a_summary_line_is_bounded_at_a_characters_edge() {
        let long = "é".repeat(400);
        let cut = bounded(&long);
        assert!(cut.len() <= MAX_LINE && cut.chars().all(|c| c == 'é'));
        assert_eq!(bounded("short"), "short");
    }

    fn frame() -> Frame {
        TxFrame { bytes: vec![0xd0; 30], rate: TxRate::Legacy(12), no_ack: true }.into_owly(MacAddr::BROADCAST)
    }

    #[tokio::test]
    async fn a_radio_that_refuses_every_frame_has_failed_for_the_driver() {
        let radio = Arc::new(Refusing { refusing: AtomicBool::new(true) });
        let (_peers, heard) = watch::channel(Vec::new());
        let mut air = RadioAir::start(radio.clone(), heard).unwrap();
        // A few refusals, then a frame that goes: the run starts over.
        for _ in 0..REFUSED_IN_A_ROW - 1 {
            assert!(air.send(frame()).is_ok(), "a refused frame is dropped, not given back");
        }
        radio.refusing.store(false, Ordering::Relaxed);
        assert!(air.send(frame()).is_ok());
        radio.refusing.store(true, Ordering::Relaxed);
        for _ in 0..REFUSED_IN_A_ROW - 1 {
            air.send(frame()).unwrap();
        }
        assert_eq!(air.refused.lock().unwrap().total, u64::from(2 * (REFUSED_IN_A_ROW - 1)));
        let nothing = tokio::time::timeout(Duration::from_millis(100), air.recv()).await;
        assert!(nothing.is_err(), "not failed yet");
        // The run reaches the limit: the driver's next receive is the failure, with its reason.
        air.send(frame()).unwrap();
        let failed = tokio::time::timeout(Duration::from_secs(5), air.recv()).await.unwrap().unwrap_err();
        assert!(
            failed.to_string().contains("refused 64 frames in a row, the last: the board does not answer"),
            "{failed}"
        );
    }
}
