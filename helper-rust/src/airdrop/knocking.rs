// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Which AWDL peers are asked for their name (`/Discover`) and when, while the device list is open. Each peer has at
//! most one `/Discover` running, which runs to its end (a connection attempt to a peer that has not woken up yet is
//! kept, never started over by the next round); [`AT_ONCE`] run at a time. A peer that did not list itself is asked
//! again [`AGAIN_UNLISTED`] after its answer, a listed one [`AGAIN_LISTED`] after, so that a name change shows and a
//! receiver that stopped listing us goes. A peer that leaves AWDL is forgotten.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use tokio::time::Instant;

/// `/Discover`s running at once.
pub const AT_ONCE: usize = 4;
/// How long after its answer a peer is asked again: one that did not list itself (asleep, out of reach, contacts
/// only), and one listed.
pub const AGAIN_UNLISTED: Duration = Duration::from_secs(2);
pub const AGAIN_LISTED: Duration = Duration::from_secs(30);

/// The peers being asked, and when each of the others is due.
#[derive(Debug, Default)]
pub struct Knocking {
    asking: HashSet<[u8; 6]>,
    next: HashMap<[u8; 6], Instant>,
}

impl Knocking {
    /// The peers to ask now, among those `around`: not being asked, due (a peer never asked is due at once), within
    /// [`AT_ONCE`], the longest due first. They count as being asked from now on. Peers no longer around are forgotten.
    pub fn due(&mut self, around: &[[u8; 6]], now: Instant) -> Vec<[u8; 6]> {
        self.next.retain(|peer, _| around.contains(peer));
        let mut due: Vec<([u8; 6], Option<Instant>)> = around
            .iter()
            .filter(|peer| !self.asking.contains(*peer))
            .map(|peer| (*peer, self.next.get(peer).copied()))
            .filter(|(_, at)| at.is_none_or(|at| at <= now))
            .collect();
        due.sort_by_key(|(_, at)| *at);
        let room = AT_ONCE.saturating_sub(self.asking.len());
        let chosen: Vec<[u8; 6]> = due.into_iter().take(room).map(|(peer, _)| peer).collect();
        self.asking.extend(chosen.iter().copied());
        chosen
    }

    /// `peer`'s `/Discover` ended: listed or not.
    pub fn answered(&mut self, peer: [u8; 6], listed: bool, now: Instant) {
        self.asking.remove(&peer);
        self.next.insert(peer, now + if listed { AGAIN_LISTED } else { AGAIN_UNLISTED });
    }

    /// `peer` left while it was being asked: its `/Discover` was stopped.
    pub fn left(&mut self, peer: [u8; 6]) {
        self.asking.remove(&peer);
        self.next.remove(&peer);
    }

    /// The device list closed, or awdl0 went: everything is forgotten.
    pub fn clear(&mut self) {
        self.asking.clear();
        self.next.clear();
    }
}

/// The `/Discover`s running, by peer, each with its number: an answer carries the number of its `/Discover`, so the
/// answer of one stopped before (its peer left, and came back with a new one running) is told apart and ignored.
/// `T` is what stops a running one (its task).
#[derive(Debug)]
pub struct Running<T> {
    by_peer: HashMap<[u8; 6], (u64, T)>,
    numbered: u64,
}

impl<T> Default for Running<T> {
    fn default() -> Self {
        Running { by_peer: HashMap::new(), numbered: 0 }
    }
}

impl<T> Running<T> {
    /// The number the next `/Discover` gets.
    pub fn next_number(&mut self) -> u64 {
        self.numbered += 1;
        self.numbered
    }

    /// `peer`'s `/Discover` number `number` runs.
    pub fn started(&mut self, peer: [u8; 6], number: u64, task: T) {
        self.by_peer.insert(peer, (number, task));
    }

    /// The answer of `peer`'s `/Discover` number `number` came: whether it is the running one's (it then ends).
    pub fn answered(&mut self, peer: [u8; 6], number: u64) -> bool {
        let current = self.by_peer.get(&peer).is_some_and(|(running, _)| *running == number);
        if current {
            self.by_peer.remove(&peer);
        }
        current
    }

    /// Stops the `/Discover`s of the peers `keep` says no to, and gives them back to be ended.
    pub fn stop_unless(&mut self, keep: impl Fn(&[u8; 6]) -> bool) -> Vec<([u8; 6], T)> {
        let gone: Vec<[u8; 6]> = self.by_peer.keys().filter(|peer| !keep(peer)).copied().collect();
        gone.into_iter().filter_map(|peer| self.by_peer.remove(&peer).map(|(_, task)| (peer, task))).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const B: [u8; 6] = [2, 0, 0, 0, 0, 2];

    #[test]
    fn a_peer_is_asked_once_at_a_time_and_again_after_its_answer() {
        let now = Instant::now();
        let mut k = Knocking::default();
        assert_eq!(k.due(&[A, B], now), vec![A, B]);
        // Rounds while the /Discover runs ask nothing more: the connection attempt is kept.
        assert!(k.due(&[A, B], now + Duration::from_secs(15)).is_empty());
        k.answered(A, false, now + Duration::from_secs(20));
        k.answered(B, true, now + Duration::from_secs(20));
        assert!(k.due(&[A, B], now + Duration::from_secs(21)).is_empty());
        assert_eq!(k.due(&[A, B], now + Duration::from_secs(22)), vec![A], "not listed: again soon");
        assert_eq!(k.due(&[B], now + Duration::from_secs(50)), vec![B], "listed: again later");
    }

    #[test]
    fn the_answer_of_a_stopped_discover_is_not_the_running_ones() {
        let now = Instant::now();
        let (mut k, mut running) = (Knocking::default(), Running::<()>::default());
        // A asked; it leaves, its /Discover is stopped; it comes back and is asked again.
        assert_eq!(k.due(&[A], now), vec![A]);
        let first = running.next_number();
        running.started(A, first, ());
        for (peer, ()) in running.stop_unless(|_| false) {
            k.left(peer);
        }
        assert_eq!(k.due(&[A], now), vec![A]);
        let second = running.next_number();
        running.started(A, second, ());
        // The stopped one's late answer frees nothing: the running one keeps its place.
        assert!(!running.answered(A, first));
        let peers: Vec<[u8; 6]> = (0..10).map(|i| [2, 0, 0, 0, 0, i]).collect();
        assert_eq!(k.due(&peers, now).len(), AT_ONCE - 1, "A still runs");
        assert!(running.answered(A, second));
        k.answered(A, true, now);
    }

    #[test]
    fn at_most_some_run_at_once_and_a_peer_that_leaves_is_forgotten() {
        let now = Instant::now();
        let mut k = Knocking::default();
        let peers: Vec<[u8; 6]> = (0..10).map(|i| [2, 0, 0, 0, 0, i]).collect();
        assert_eq!(k.due(&peers, now).len(), AT_ONCE);
        k.left(peers[0]);
        assert_eq!(k.due(&peers, now), vec![peers[0]], "a place freed, the next takes it");
        k.answered(peers[1], false, now);
        // peers[1] left AWDL: it is forgotten with its time.
        let fewer: Vec<[u8; 6]> = peers[2..].to_vec();
        k.due(&fewer, now);
        assert!(!k.next.contains_key(&peers[1]));
        k.clear();
        assert_eq!(k.due(&peers, now).len(), AT_ONCE);
    }
}
