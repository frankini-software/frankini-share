// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! What a transfer tells: the offer the user answers, and the events up to the one `Done`.

use super::*;

/// An offer together with the way to answer it. Dropping `respond` unanswered rejects the offer.
#[derive(Debug)]
pub struct OfferRequest {
    pub offer: Offer,
    pub respond: oneshot::Sender<Decision>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferEvent {
    Progress {
        transfer_id: String,
        bytes_done: u64,
        bytes_total: u64,
        current_file: String,
    },
    /// A text arrived whole. It comes before the `Done` of its transfer.
    Text {
        transfer_id: String,
        text: ReceivedText,
    },
    /// Everything has arrived, and the files wait in the private folder until the user says where they go.
    AwaitingDestination {
        transfer_id: String,
    },
    /// Something worth a line in the log that does not change how the transfer ends: a received file that
    /// could not be marked as coming from another device, for instance.
    Notice {
        transfer_id: String,
        message: String,
    },
    /// The data of the accepted transfer travels over `medium`: said when it starts and again when it moves. On the
    /// local network `link` is the kind of this computer's adapter the connection runs over, when it is known.
    Medium {
        transfer_id: String,
        medium: Medium,
        link: Option<Link>,
    },
    /// The last event of every transfer, exactly once.
    Done {
        transfer_id: String,
        outcome: Outcome,
    },
}

/// Sends the last event of a transfer. Unlike progress it is never dropped: when the channel is full it is
/// sent by a task of its own. If nobody reads events any more the owner is gone and there is nobody to tell.
pub(super) fn send_final(events: &mpsc::Sender<TransferEvent>, event: TransferEvent) {
    if let Err(TrySendError::Full(event)) = events.try_send(event) {
        // Without a runtime (the process is ending) there is nobody left to tell either.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let events = events.clone();
            runtime.spawn(async move {
                let _ = events.send(event).await;
            });
        }
    }
}
