// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! What AirDrop tells about the receivers it lists and the sends it makes, as typed values: [`Event`], handed to the
//! [`Events`] sink given to [`super::AirDrop::start`]. Offers to receive and the log go on the updates channel, as
//! Quick Share's receiver's do.
//!
//! Every send tells its steps in order and ends with exactly one [`Event::Done`]. What a receiver says about itself
//! (its name, its model) and why a send failed are cleaned and capped before they are told.

use std::sync::Arc;

use frankini_airdrop::send::{self, Ended, Listed};

use crate::transfer::Medium;

/// Where AirDrop's events go.
pub type Events = Arc<dyn Fn(Event) + Send + Sync>;

/// One thing AirDrop tells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A receiver answered `/Discover` and is listed: it can be sent to.
    PeerFound(Peer),
    /// A listed receiver now says something else about itself.
    PeerUpdated(Peer),
    /// A listed receiver left AWDL, or the list closed.
    PeerLost { id: String },
    /// A send moved on to `state`.
    State { transfer_id: String, state: SendState },
    /// A send's data travels over `medium` (AWDL) from now on.
    Medium { transfer_id: String, medium: Medium },
    /// Bytes of a send gone so far, at most every tenth of a second, and once with all of them.
    Progress { transfer_id: String, bytes_done: u64, bytes_total: u64 },
    /// How a send ended: the last event of every send, exactly once.
    Done { transfer_id: String, ended: Ended },
}

/// A receiver as AirDrop lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// The id sends are made to (`ad-` and the receiver's address).
    pub id: String,
    /// The name it gave, cleaned.
    pub name: String,
    /// The model it gave (`iPhone15,2`), cleaned; none when it gave none.
    pub model: Option<String>,
}

impl Peer {
    /// The kind of device, from its model: `phone`, `tablet`, `computer` or `unknown`.
    pub fn kind(&self) -> &'static str {
        send::kind_of(self.model.as_deref())
    }

    /// The Apple product family, from its model: `iphone`, `ipad`, `macbook`, `imac`, `mac-mini` or `mac-desktop`;
    /// none for a model outside these.
    pub fn family(&self) -> Option<&'static str> {
        send::family_of(self.model.as_deref())
    }
}

impl From<&Listed> for Peer {
    fn from(listed: &Listed) -> Peer {
        Peer { id: listed.id.clone(), name: listed.name.clone(), model: listed.model.clone() }
    }
}

/// Where a send is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendState {
    /// Reaching the receiver.
    Connecting,
    /// Asked: the receiver's user decides.
    Waiting,
    /// Accepted: the data goes.
    Sending,
}

impl SendState {
    /// The state's name: `connecting`, `waiting`, `sending`.
    pub fn name(self) -> &'static str {
        match self {
            SendState::Connecting => "connecting",
            SendState::Waiting => "waiting",
            SendState::Sending => "sending",
        }
    }
}

/// Why a send was not started. Once started, a send ends with [`Event::Done`] instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendError {
    /// No listed receiver has that id (any more).
    PeerGone,
    /// [`super::MAX_SENDS`] sends run already.
    Busy,
    /// No secure randomness for the transfer's id.
    Internal(String),
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SendError::PeerGone => f.write_str("the device is no longer listed"),
            SendError::Busy => write!(f, "{} AirDrop sends are already running", super::MAX_SENDS),
            SendError::Internal(why) => write!(f, "the send could not start: {why}"),
        }
    }
}

impl std::error::Error for SendError {}
