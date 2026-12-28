// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The conversation with the chip, as the loader or as the radio: each endpoint in is read by a thread of its own,
//! which hands an answer to the request that waits for it and everything else to the link's owner.
//!
//! An answer carries only its message's number, so one request is out at a time, and a request without an answer ends
//! the link: its answer, coming later, would be taken for the next one's.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nusb::transfer::{Buffer, Bulk, In, Out};
use nusb::{DeviceInfo, Endpoint, MaybeFuture};

use super::wire::{self, le32, words, Confirmation, Item};
use super::Interface;

/// A received transfer's room, and how many wait at once on each endpoint.
const TRANSFER: usize = 32 * 1024;
const TRANSFERS: usize = 16;
/// How often a reader with nothing to read looks whether the link has ended.
const POLL: Duration = Duration::from_millis(50);
const ANSWER: Duration = Duration::from_secs(4);
/// The most bytes of memory one message writes.
const BLOCK: usize = 1024;

/// Message numbers: a task's number times 0x400, then its message. Each request's answer is the next number.
pub mod id {
    pub const RESET: u16 = 0x0000;
    pub const START: u16 = 0x0002;
    pub const VERSION: u16 = 0x0004;
    pub const ADD_INTERFACE: u16 = 0x0006;
    pub const REMOVE_INTERFACE: u16 = 0x0008;
    pub const SET_FILTER: u16 = 0x000e;
    pub const SET_COEXISTENCE: u16 = 0x0065;
    pub const CALIBRATE: u16 = 0x0069;
    pub const GET_ADDRESS: u16 = 0x0073;
    pub const SET_POWER_LEVELS: u16 = 0x0077;
    pub const START_STACK: u16 = 0x007b;
    pub const GET_FIRMWARE_VERSION: u16 = 0x0080;
    pub const PANIC: u16 = 0x0095;
    pub const ASSERT: u16 = 0x0096;
    pub const READ: u16 = 0x0400;
    pub const WRITE: u16 = 0x0402;
    pub const ERROR: u16 = 0x0408;
    pub const WRITE_BLOCK: u16 = 0x040b;
    pub const RUN: u16 = 0x040d;
    pub const CONFIGURE: u16 = 0x1400;
    pub const SET_CHANNELS: u16 = 0x1402;
    pub const MONITOR: u16 = 0x1411;
}

/// An endpoint out.
pub trait Outlet: Send {
    /// Hands `packet` over and waits until it is taken.
    fn put(&mut self, packet: Vec<u8>) -> Result<(), String>;
}

/// An endpoint in.
pub trait Inlet: Send {
    /// Hands the next transfer to `read`, if one comes within `wait`.
    fn next(&mut self, wait: Duration, read: &mut dyn FnMut(&[u8])) -> Result<(), String>;
}

impl Outlet for Endpoint<Bulk, Out> {
    fn put(&mut self, packet: Vec<u8>) -> Result<(), String> {
        let whole = packet.len().is_multiple_of(self.max_packet_size());
        // A transfer of whole USB packets ends with a zero-length packet.
        for part in [Some(packet), whole.then(Vec::new)].into_iter().flatten() {
            self.submit(part.into());
            let done = self.wait_next_complete(Duration::from_secs(2)).ok_or("was not taken in 2 s")?;
            done.status.map_err(|e| format!("failed: {e}"))?;
        }
        Ok(())
    }
}

impl Inlet for Endpoint<Bulk, In> {
    fn next(&mut self, wait: Duration, read: &mut dyn FnMut(&[u8])) -> Result<(), String> {
        let Some(done) = self.wait_next_complete(wait) else { return Ok(()) };
        done.status.map_err(|e| format!("receiving failed: {e}"))?;
        read(&done.buffer[..done.actual_len]);
        self.submit(done.buffer);
        Ok(())
    }
}

/// The endpoints of the stick's Wi-Fi interface.
pub struct Pipes {
    pub messages: Box<dyn Outlet>,
    /// Where frames to send go: the radio has an endpoint for them, the loader has not.
    pub frames: Option<Box<dyn Outlet>>,
    pub into: Vec<Box<dyn Inlet>>,
}

impl Pipes {
    pub fn open(info: &DeviceInfo) -> Result<Pipes, String> {
        let opened = |e| format!("cannot open the stick (is it on WinUSB?): {e}");
        let device = info.open().wait().map_err(opened)?;
        let Interface { number, into, out } = Interface::of(&device)?;
        let interface = device.claim_interface(number).wait().map_err(opened)?;
        // Messages have the second endpoint out where there is one, frames the first; answers may come on any in.
        let sending = |a: u8| -> Result<Box<dyn Outlet>, String> {
            Ok(Box::new(interface.endpoint::<Bulk, Out>(a).map_err(|e| format!("endpoint {a:02x}: {e}"))?))
        };
        let (frames, messages) = match out[..] {
            [frames, messages, ..] => (Some(sending(frames)?), sending(messages)?),
            _ => (None, sending(out[0])?),
        };
        let receiving = |a: &u8| -> Result<Box<dyn Inlet>, String> {
            let mut endpoint = interface.endpoint::<Bulk, In>(*a).map_err(|e| format!("endpoint {a:02x}: {e}"))?;
            for _ in 0..TRANSFERS {
                endpoint.submit(Buffer::new(TRANSFER));
            }
            Ok(Box::new(endpoint))
        };
        let into = into.iter().map(receiving).collect::<Result<_, _>>()?;
        Ok(Pipes { messages, frames, into })
    }
}

/// What the chip says besides its answers.
pub enum Said<'a> {
    /// A received frame, with its header.
    Frame {
        header: &'a [u8],
        frame: &'a [u8],
    },
    Confirmation(Confirmation),
    /// A line of the firmware's log.
    Log(String),
    /// A transfer that could not be read to its end, and why.
    Broken(String),
}

/// Who takes what the chip says, with when its transfer completed: called by the readers, so it must not ask the chip.
pub type Listener = Box<dyn Fn(Said, Instant) + Send + Sync>;

struct Waiting {
    id: u16,
    answer: SyncSender<Vec<u8>>,
}

/// The link's state, for those who use it from other threads.
pub struct Shared {
    waiting: Mutex<Option<Waiting>>,
    failed: Mutex<Option<String>>,
    stop: AtomicBool,
    transfers: AtomicU64,
    listener: Listener,
}

impl Shared {
    /// Ends the link; the first reason is the one kept.
    pub fn fail(&self, why: String) {
        if let Ok(mut failed) = self.failed.lock() {
            failed.get_or_insert(why);
        }
        self.stop.store(true, Ordering::Relaxed);
        // The request that waits is woken by its sender's end.
        self.wait_for(None);
    }

    pub fn failed(&self) -> Option<String> {
        self.failed.lock().ok().and_then(|f| f.clone())
    }

    /// The transfers read so far.
    pub fn transfers(&self) -> u64 {
        self.transfers.load(Ordering::Relaxed)
    }

    fn wait_for(&self, waiting: Option<Waiting>) {
        if let Ok(mut w) = self.waiting.lock() {
            *w = waiting;
        }
    }

    fn answered(&self, id: u16, params: &[u8]) {
        let Ok(mut waiting) = self.waiting.lock() else { return };
        if let Some(w) = waiting.take_if(|w| w.id == id) {
            let _ = w.answer.try_send(params.to_vec());
        }
    }

    fn transfer(&self, transfer: &[u8]) {
        let at = Instant::now();
        self.transfers.fetch_add(1, Ordering::Relaxed);
        let (items, error) = wire::items(transfer);
        for item in items {
            match item {
                Item::Message { id: id @ (id::PANIC | id::ASSERT | id::ERROR), params } => {
                    let text = String::from_utf8_lossy(params);
                    return self.fail(format!("the firmware stopped (message {id:#06x}): {}", text.trim_matches('\0')));
                }
                Item::Message { id, params } => self.answered(id, params),
                Item::Frame { header, frame } => (self.listener)(Said::Frame { header, frame }, at),
                Item::Other { kind: wire::KIND_LOG, bytes } => {
                    let text = String::from_utf8_lossy(bytes);
                    (self.listener)(Said::Log(text.trim_end_matches(['\0', '\r', '\n']).to_string()), at)
                }
                Item::Other { kind: wire::KIND_CONFIRMATION, bytes } => {
                    if let Some(confirmation) = wire::confirmation(bytes) {
                        (self.listener)(Said::Confirmation(confirmation), at)
                    }
                }
                Item::Other { .. } => {}
            }
        }
        if let Some(error) = error {
            (self.listener)(Said::Broken(error), at);
        }
    }

    fn read(&self, mut inlet: Box<dyn Inlet>) {
        while !self.stop.load(Ordering::Relaxed) {
            if let Err(e) = inlet.next(POLL, &mut |transfer| self.transfer(transfer)) {
                return self.fail(e);
            }
        }
    }
}

/// The open link; dropped, it lets the stick go.
pub struct Link {
    shared: Arc<Shared>,
    messages: Mutex<Box<dyn Outlet>>,
    readers: Vec<JoinHandle<()>>,
}

impl Link {
    pub fn new(messages: Box<dyn Outlet>, into: Vec<Box<dyn Inlet>>, listener: Listener) -> Result<Link, String> {
        let shared = Arc::new(Shared {
            waiting: Mutex::new(None),
            failed: Mutex::new(None),
            stop: AtomicBool::new(false),
            transfers: AtomicU64::new(0),
            listener,
        });
        let mut link = Link { shared, messages: Mutex::new(messages), readers: Vec::new() };
        for inlet in into {
            let shared = link.shared.clone();
            let reader = std::thread::Builder::new().name("aic8800 reader".into()).spawn(move || shared.read(inlet));
            link.readers.push(reader.map_err(|e| format!("cannot start the stick's reader: {e}"))?);
        }
        Ok(link)
    }

    pub fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    fn put(&self, messages: &mut Box<dyn Outlet>, id: u16, params: &[u8]) -> Result<(), String> {
        messages.put(wire::message(id, params)?).map_err(|e| {
            let why = format!("message {id:#06x} {e}");
            self.shared.fail(why.clone());
            why
        })
    }

    /// Sends message `id`, which has no answer.
    pub fn tell(&self, id: u16, params: &[u8]) -> Result<(), String> {
        let mut messages = self.messages.lock().map_err(|_| "the message lock is poisoned")?;
        self.shared.failed().map_or(Ok(()), Err)?;
        self.put(&mut messages, id, params)
    }

    /// Sends request `id` and waits for its answer, which must have at least `least` bytes of parameters.
    pub fn ask(&self, id: u16, params: &[u8], least: usize) -> Result<Vec<u8>, String> {
        let mut messages = self.messages.lock().map_err(|_| "the message lock is poisoned")?;
        let (answer, answered) = mpsc::sync_channel(1);
        // Waited for before it is sent, and before the look at the link's end: an end after it wakes the wait.
        self.shared.wait_for(Some(Waiting { id: id + 1, answer }));
        self.shared.failed().map_or(Ok(()), Err)?;
        self.put(&mut messages, id, params)?;
        match answered.recv_timeout(ANSWER) {
            Ok(answer) if answer.len() < least => {
                Err(format!("message {id:#06x} was answered with {} bytes, not {least}", answer.len()))
            }
            Ok(answer) => Ok(answer),
            Err(_) => {
                self.shared.fail(format!("message {id:#06x} had no answer in {} s", ANSWER.as_secs()));
                Err(self.shared.failed().unwrap_or_default())
            }
        }
    }

    pub fn read(&self, address: u32) -> Result<u32, String> {
        let answer = self.ask(id::READ, &address.to_le_bytes(), 8)?;
        match (le32(&answer, 0), le32(&answer, 4)) {
            (Some(of), Some(value)) if of == address => Ok(value),
            _ => Err(format!("the read of {address:#010x} was answered for another address")),
        }
    }

    pub fn write(&self, address: u32, value: u32) -> Result<(), String> {
        self.ask(id::WRITE, &words(&[address, value]), 0).map(|_| ())
    }

    /// Writes `bytes` from `address` on, a block at a time.
    pub fn upload(&self, address: u32, bytes: &[u8]) -> Result<(), String> {
        for (to, block) in (address..).step_by(BLOCK).zip(bytes.chunks(BLOCK)) {
            let mut params = words(&[to, block.len() as u32]);
            params.extend_from_slice(block);
            params.resize(8 + BLOCK, 0);
            let answer = self.ask(id::WRITE_BLOCK, &params, 0)?;
            if le32(&answer, 0).is_some_and(|status| status != 0) {
                return Err(format!("the block at {to:#010x} was refused ({answer:02x?})"));
            }
        }
        Ok(())
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        for reader in self.readers.drain(..) {
            let _ = reader.join();
        }
    }
}

/// A stick made of channels, for the tests.
#[cfg(test)]
pub mod pretend {
    use super::super::wire::le16;
    use super::*;
    use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};

    /// What comes in: a transfer, or the endpoint's error.
    pub type Transfer = Result<Vec<u8>, String>;

    struct Taker<F>(F);

    impl<F: FnMut(Vec<u8>) + Send> Outlet for Taker<F> {
        fn put(&mut self, packet: Vec<u8>) -> Result<(), String> {
            (self.0)(packet);
            Ok(())
        }
    }

    struct Source(Receiver<Transfer>);

    impl Inlet for Source {
        fn next(&mut self, wait: Duration, read: &mut dyn FnMut(&[u8])) -> Result<(), String> {
            match self.0.recv_timeout(wait) {
                Ok(transfer) => transfer.map(|t| read(&t)),
                Err(RecvTimeoutError::Timeout) => Ok(()),
                Err(RecvTimeoutError::Disconnected) => Err("unplugged".into()),
            }
        }
    }

    /// A chip that says to each message (number, parameters) the transfers `answer` gives. With it, what puts
    /// transfers on its endpoint in, and the frames it was given to send.
    pub fn chip(
        mut answer: impl FnMut(u16, &[u8]) -> Vec<Vec<u8>> + Send + 'static,
    ) -> (Pipes, Sender<Transfer>, Receiver<Vec<u8>>) {
        let (air, into) = mpsc::channel();
        let (frames, sent) = mpsc::channel();
        let says = air.clone();
        let messages = Taker(move |packet: Vec<u8>| {
            let (id, length) = (le16(&packet, 8).unwrap(), le16(&packet, 14).unwrap());
            assert_eq!(packet.len(), 16 + usize::from(length));
            for transfer in answer(id, &packet[16..]) {
                says.send(Ok(transfer)).unwrap();
            }
        });
        let frames = Taker(move |frame| frames.send(frame).unwrap_or(()));
        let pipes =
            Pipes { messages: Box::new(messages), frames: Some(Box::new(frames)), into: vec![Box::new(Source(into))] };
        (pipes, air, sent)
    }
}

#[cfg(test)]
mod tests {
    use super::super::wire::tests::{answer, heard};
    use super::*;

    fn link(pipes: Pipes, listener: Listener) -> Link {
        Link::new(pipes.messages, pipes.into, listener).unwrap()
    }

    #[test]
    fn an_answer_goes_to_its_request_and_the_rest_to_the_listener() {
        let (pipes, _air, _sent) = pretend::chip(|id, _| {
            // Another message's answer and a frame come first, in one transfer with the log.
            let mut first = answer(0x0999, &[9]);
            first.extend(heard(&[0xd0; 30]));
            first.extend([3, 0, 0x13, 0, b'h', b'i', b'\n', 0]);
            vec![first, answer(id + 1, &[1, 2, 3])]
        });
        let (tell, told) = mpsc::channel();
        let link = link(
            pipes,
            Box::new(move |said, _| {
                let _ = tell.send(match said {
                    Said::Frame { frame, .. } => format!("frame of {}", frame.len()),
                    Said::Log(line) => line,
                    Said::Confirmation(c) => format!("{c:?}"),
                    Said::Broken(why) => why,
                });
            }),
        );
        assert_eq!(link.ask(0x0400, &[], 3), Ok(vec![1, 2, 3]));
        assert!(link.ask(0x0400, &[], 4).unwrap_err().contains("answered with 3 bytes"));
        assert_eq!(told.try_iter().take(2).collect::<Vec<_>>(), ["frame of 30", "hi"]);
        assert_eq!(link.shared().transfers(), 4);
    }

    #[test]
    fn a_firmware_that_stops_ends_the_request_and_the_link() {
        let (pipes, _air, _sent) = pretend::chip(|_, _| vec![answer(id::ASSERT, b"line 5\0")]);
        let link = link(pipes, Box::new(|_, _| {}));
        let began = Instant::now();
        assert_eq!(link.ask(id::RESET, &[], 0).unwrap_err(), "the firmware stopped (message 0x0096): line 5");
        assert!(began.elapsed() < ANSWER, "woken, not timed out");
        assert!(link.tell(id::RUN, &[]).unwrap_err().contains("line 5"));
    }

    #[test]
    fn a_stick_pulled_out_ends_the_link() {
        let (pipes, air, _sent) = pretend::chip(|_, _| Vec::new());
        let link = link(pipes, Box::new(|_, _| {}));
        air.send(Err("receiving failed: gone".into())).unwrap();
        assert_eq!(link.ask(id::RESET, &[], 0).unwrap_err(), "receiving failed: gone");
    }

    #[test]
    fn the_memory_is_read_for_its_address_and_written_in_blocks() {
        let (tell, told) = mpsc::channel();
        let (pipes, _air, _sent) = pretend::chip(move |id, params| {
            tell.send((id, params.to_vec())).unwrap();
            match id {
                // The value is the address, except for one that is answered for another address.
                id::READ if params == 0x10u32.to_le_bytes() => vec![answer(id + 1, &words(&[0x14, 1]))],
                id::READ => vec![answer(id + 1, &[params, params].concat())],
                _ => vec![answer(id + 1, &words(&[u32::from(le32(params, 0) == Some(0x9000))]))],
            }
        });
        let link = link(pipes, Box::new(|_, _| {}));
        assert_eq!(link.read(0x4050_0000), Ok(0x4050_0000));
        assert!(link.read(0x10).unwrap_err().contains("another address"));
        told.try_iter().count();
        link.upload(0x2000, &[7; BLOCK + 5]).unwrap();
        let blocks: Vec<_> = told.try_iter().collect();
        assert_eq!(blocks.len(), 2);
        assert!(blocks.iter().all(|(id, params)| *id == id::WRITE_BLOCK && params.len() == 8 + BLOCK));
        assert_eq!(blocks[1].1[..8], words(&[0x2000 + BLOCK as u32, 5]));
        assert_eq!(blocks[1].1[8..14], [7, 7, 7, 7, 7, 0]);
        assert!(link.upload(0x9000, &[1]).unwrap_err().contains("refused"));
    }
}
