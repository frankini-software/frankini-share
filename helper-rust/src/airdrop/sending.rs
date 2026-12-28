// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Sending with AirDrop: a receiver that answered `/Discover` is listed ([`Event::PeerFound`]), and a send to it tells
//! its steps ([`Event::State`], [`Event::Medium`], [`Event::Progress`]; no PIN: AirDrop has none), ending with exactly
//! one [`Event::Done`].
//!
//! What a receiver says about itself (its name, its model) is cleaned and capped before it is kept or shown, as for any
//! peer.

use std::time::Duration;

use frankini_airdrop::send::{self, Content, Ended, Listed, Step};
use owly_airdrop::driver::sender::Sender;
use tokio::sync::watch;
use tokio::time::Instant;

use super::event::{Event, Events, SendState};
use crate::peer_text;
use crate::transfer::Medium;

const MAX_NAME_CHARS: usize = 64;
/// The longest reason of a failed send told, in characters.
const MAX_REASON_CHARS: usize = 300;
/// Progress is told at most this often.
const PROGRESS_EVERY: Duration = Duration::from_millis(100);

/// A receiver as the core keeps it: its name and model cleaned; `None` when no name is left.
pub fn cleaned(listed: Listed) -> Option<Listed> {
    let name = peer_text::clean(&listed.name, MAX_NAME_CHARS);
    if name.is_empty() {
        return None;
    }
    let model = listed.model.map(|m| peer_text::clean(&m, MAX_NAME_CHARS)).filter(|m| !m.is_empty());
    Some(Listed { name, model, ..listed })
}

/// One send, told as it goes.
pub async fn run(
    sender: &Sender,
    to: Listed,
    content: Content,
    transfer_id: String,
    events: Events,
    cancelled: watch::Receiver<bool>,
) {
    let state = |state: SendState| events(Event::State { transfer_id: transfer_id.clone(), state });
    let mut last_progress: Option<Instant> = None;
    let ended = send::run(sender, &to, content, cancelled, |step| match step {
        Step::Connecting => state(SendState::Connecting),
        // The /Ask is out: from here the receiver's user decides.
        Step::Waiting => state(SendState::Waiting),
        Step::Sending => {
            state(SendState::Sending);
            events(Event::Medium { transfer_id: transfer_id.clone(), medium: Medium::Awdl });
        }
        Step::Progress { sent, total } => {
            let now = Instant::now();
            if last_progress.is_none_or(|last| now - last >= PROGRESS_EVERY) || sent == total {
                last_progress = Some(now);
                events(Event::Progress { transfer_id: transfer_id.clone(), bytes_done: sent, bytes_total: total });
            }
        }
    })
    .await;
    events(done(transfer_id, ended));
}

/// The [`Event::Done`] of a send, a failure's reason cleaned (it may come from the receiver).
pub fn done(transfer_id: String, ended: Ended) -> Event {
    let ended = match ended {
        Ended::Failed(why) => Ended::Failed(peer_text::clean(&why, MAX_REASON_CHARS)),
        other => other,
    };
    Event::Done { transfer_id, ended }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv6Addr, SocketAddrV6};

    use super::*;
    use crate::airdrop::Peer;

    #[test]
    fn a_failed_send_s_reason_is_cleaned() {
        let done = |ended| done("t".into(), ended);
        assert_eq!(done(Ended::Delivered), Event::Done { transfer_id: "t".into(), ended: Ended::Delivered });
        assert_eq!(done(Ended::Cancelled), Event::Done { transfer_id: "t".into(), ended: Ended::Cancelled });
        let failed = done(Ended::Failed(format!("no route\u{202e}{}", "x".repeat(400))));
        let Event::Done { ended: Ended::Failed(why), .. } = failed else { panic!("{failed:?}") };
        assert!(why.starts_with("no route") && !why.contains('\u{202e}'));
        assert!(why.chars().count() <= MAX_REASON_CHARS);
    }

    #[test]
    fn what_a_receiver_says_about_itself_is_cleaned() {
        let listed = |name: &str, model: Option<&str>| Listed {
            id: "ad-1".into(),
            name: name.into(),
            model: model.map(String::from),
            addr: SocketAddrV6::new(Ipv6Addr::LOCALHOST, 8770, 0, 0),
            flags: 0,
        };
        let kept = cleaned(listed(&format!("iPhone\u{202e}gpj{}", "x".repeat(100)), Some("iPhone12,8\u{0}"))).unwrap();
        assert!(!kept.name.contains('\u{202e}') && kept.name.chars().count() <= MAX_NAME_CHARS);
        assert_eq!(kept.model.as_deref(), Some("iPhone12,8"));
        let peer = Peer::from(&kept);
        assert_eq!((peer.id.as_str(), peer.kind()), ("ad-1", "phone"));
        assert!(cleaned(listed("\u{202e}\u{200b}", None)).is_none());
        assert_eq!(cleaned(listed("Mac", Some("\u{200b}"))).unwrap().model, None);
    }
}
