// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The service's accept loop: one instance of the pipe waiting, each connected client checked
//! ([`crate::pipe::check_client`]) and served by [`crate::session::serve`], at most [`MAX_CLIENTS`] at once and
//! [`MAX_SESSION_CLIENTS`] of one Windows session ([`Shares`]). The next instance is made once the last connection was accepted or refused, so the instances stay within
//! [`crate::pipe::MAX_INSTANCES`]. Only the first instance's failure ends the service (the name is someone else's); a
//! later one is logged with its reason, and the next instance is made when a session ends, or at the next minute's
//! tick: the service never stops serving because of it.
//!
//! A local program that connects over and over must not cost the service its CPU or fill its log: connections go
//! through their session's token bucket ([`CONNECT_BURST`], [`CONNECT_PER_SECOND`]) before any check of the client, and
//! one past it is closed unexamined, without taking anything from the other users' sessions; refusals are logged once, then counted, with one line a minute saying how many more
//! there were ([`Refusals`]).

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::sync::{watch, Notify};

use crate::pipe::{check_client, client_session, ClientPolicy, PipeFactory};
use crate::protocol::{Level, MAX_CLIENTS, MAX_SESSION_CLIENTS};
use crate::radio::Radio;
use crate::session::{self, Bucket};

/// Connections accepted at once from one Windows session, and per second after: far above what the app and the core open (one each, again
/// after the service restarts).
pub const CONNECT_BURST: f64 = 20.0;
pub const CONNECT_PER_SECOND: f64 = 5.0;
/// How often the refusals counted since the last line are told.
pub const REFUSALS_EVERY: Duration = Duration::from_secs(60);

/// Why a connection was closed without being served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Not one of our programs in a user session.
    NotAllowed,
    /// [`MAX_CLIENTS`] are connected, or [`MAX_SESSION_CLIENTS`] of its session.
    TooMany,
    /// Past the connection rate, closed before any check.
    TooFast,
}

impl Refusal {
    const ALL: [Refusal; 3] = [Refusal::NotAllowed, Refusal::TooMany, Refusal::TooFast];

    fn reason(self) -> &'static str {
        match self {
            Refusal::NotAllowed => "not an allowed program of a user session",
            Refusal::TooMany => "too many clients",
            Refusal::TooFast => "too many connections at once",
        }
    }
}

/// The refusals' log lines: the first of each kind at once, then the ones that followed, counted, in one line per
/// kind every [`REFUSALS_EVERY`].
#[derive(Debug, Default)]
pub struct Refusals {
    /// Per kind: refused since the last line, and when the last line was.
    counted: [(u64, Option<Instant>); 3],
}

impl Refusals {
    /// A refusal now; the line to log, if one is due.
    pub fn refused(&mut self, kind: Refusal, now: Instant) -> Option<String> {
        let (count, told) = &mut self.counted[kind as usize];
        match told {
            Some(at) if now.saturating_duration_since(*at) < REFUSALS_EVERY => {
                *count += 1;
                None
            }
            _ => {
                let earlier = std::mem::take(count);
                *told = Some(now);
                Some(if earlier == 0 {
                    format!("a client was refused: {}", kind.reason())
                } else {
                    format!("a client was refused: {} ({earlier} more before it since the last line)", kind.reason())
                })
            }
        }
    }

    /// The counts due to be told now, one line per kind.
    pub fn due(&mut self, now: Instant) -> Vec<String> {
        let mut lines = Vec::new();
        for kind in Refusal::ALL {
            let (count, told) = &mut self.counted[kind as usize];
            if *count > 0 && told.is_none_or(|at| now.saturating_duration_since(at) >= REFUSALS_EVERY) {
                lines.push(format!("{count} more clients were refused: {}", kind.reason()));
                *count = 0;
                *told = Some(now);
            }
        }
        lines
    }
}

/// What each Windows session has of the service: one signed-in user cannot take it from the others.
#[derive(Default)]
struct Shares {
    sessions: HashMap<u32, Share>,
}

struct Share {
    clients: usize,
    connections: Bucket,
    /// When its last connection came.
    last: Instant,
}

impl Shares {
    /// Whether another connection from `session` may be looked at now. A session with no client whose bucket is full
    /// again is forgotten.
    fn connects(&mut self, session: u32, now: Instant) -> bool {
        let refilled = Duration::from_secs_f64(CONNECT_BURST / CONNECT_PER_SECOND);
        self.sessions.retain(|_, share| share.clients > 0 || now.saturating_duration_since(share.last) < refilled);
        let share = self.sessions.entry(session).or_insert_with(|| Share {
            clients: 0,
            connections: Bucket::with(CONNECT_BURST, CONNECT_PER_SECOND),
            last: now,
        });
        share.last = now;
        share.connections.allow_at(now)
    }

    /// Whether there is room for a client of `session`; it is counted until it [`Shares::left`].
    fn admits(&mut self, session: u32) -> bool {
        let all: usize = self.sessions.values().map(|share| share.clients).sum();
        let Some(share) = self.sessions.get_mut(&session) else { return false };
        let room = all < MAX_CLIENTS && share.clients < MAX_SESSION_CLIENTS;
        share.clients += usize::from(room);
        room
    }

    fn left(&mut self, session: u32) {
        if let Some(share) = self.sessions.get_mut(&session) {
            share.clients = share.clients.saturating_sub(1);
        }
    }
}

fn lock(shares: &Mutex<Shares>) -> MutexGuard<'_, Shares> {
    shares.lock().unwrap_or_else(|p| p.into_inner())
}

/// The session of the user at the physical console, if one is signed in there.
fn console_session() -> Option<u32> {
    // SAFETY: no arguments; 0xFFFFFFFF means no session is attached to the console.
    let id = unsafe { windows::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId() };
    (id != u32::MAX).then_some(id)
}

/// Serves the pipe `name` until `stop` turns true. Fails at once if the first instance cannot be created (the name
/// is held by another process, or the descriptor is refused): the service must not run beside an impostor. After that
/// nothing ends it but `stop`.
pub async fn run(
    radio: Arc<Radio>,
    name: &str,
    sddl: &str,
    policy: ClientPolicy,
    mut stop: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut factory = PipeFactory::new(name, sddl)?;
    let mut waiting = Some(factory.create()?);
    let mut failure = CreateFailure::default();
    let mut accepting = Accepting {
        radio: radio.clone(),
        policy,
        shares: Arc::default(),
        ended: Arc::new(Notify::new()),
        // Each session gets its own view of the stop signal.
        for_sessions: stop.clone(),
        refusals: Refusals::default(),
    };
    let ended = accepting.ended.clone();
    let mut tell = tokio::time::interval(REFUSALS_EVERY);
    loop {
        tokio::select! {
            connected = async { waiting.as_ref().expect("the branch runs only with an instance").connect().await },
                if waiting.is_some() => {
                let connection = waiting.take().expect("the branch runs only with an instance");
                accepting.take(connected, connection);
                // The next instance, once this connection was accepted or refused.
                waiting = failure.next(&mut factory, &radio);
            }
            // A session ended: an instance is free for the next one that could not be made.
            _ = ended.notified(), if waiting.is_none() => waiting = failure.next(&mut factory, &radio),
            _ = tell.tick() => {
                for line in accepting.refusals.due(Instant::now()) {
                    radio.log(Level::Warn, line);
                }
                if waiting.is_none() {
                    waiting = failure.next(&mut factory, &radio);
                }
            }
            _ = stop.wait_for(|s| *s) => return Ok(()),
        }
    }
}

/// The last reason a next instance could not be made: logged once while it stays the same, and the recovery once.
#[derive(Default)]
struct CreateFailure {
    last: Option<String>,
}

impl CreateFailure {
    fn next(&mut self, factory: &mut PipeFactory, radio: &Radio) -> Option<NamedPipeServer> {
        match factory.create() {
            Ok(server) => {
                if self.last.take().is_some() {
                    radio.log(Level::Info, "the pipe takes connections again");
                }
                Some(server)
            }
            Err(e) => {
                let why = e.to_string();
                if self.last.as_deref() != Some(why.as_str()) {
                    radio.log(Level::Error, format!("the pipe's next instance could not be made: {why}"));
                    self.last = Some(why);
                }
                None
            }
        }
    }
}

/// What the accept loop keeps between connections.
struct Accepting {
    radio: Arc<Radio>,
    policy: ClientPolicy,
    shares: Arc<Mutex<Shares>>,
    ended: Arc<Notify>,
    for_sessions: watch::Receiver<bool>,
    refusals: Refusals,
}

impl Accepting {
    fn refuse(&mut self, kind: Refusal) {
        if let Some(line) = self.refusals.refused(kind, Instant::now()) {
            self.radio.log(Level::Warn, line);
        }
    }

    /// One connection: closed (it failed, came too fast, or was refused), or served by a session of its own.
    fn take(&mut self, connected: io::Result<()>, connection: NamedPipeServer) {
        if let Err(e) = connected {
            self.radio.log(Level::Warn, format!("a connection failed: {e}"));
            return;
        }
        // Before anything is asked of Windows about the client's process: a flood is closed here, at no cost. Clients
        // already gone count together, as session 0, whose own are never served.
        if !lock(&self.shares).connects(client_session(&connection).unwrap_or(0), Instant::now()) {
            self.refuse(Refusal::TooFast);
            return;
        }
        let client = match check_client(&connection, &self.policy) {
            // The reason may name a path in a user's profile: the log keeps only that a client was refused.
            Err(_) => return self.refuse(Refusal::NotAllowed),
            Ok(client) if !lock(&self.shares).admits(client.session) => return self.refuse(Refusal::TooMany),
            Ok(client) => client,
        };
        self.radio.log(Level::Debug, format!("{} connected (session {})", client.program, client.session));
        let (radio, shares, ended, mut stop) =
            (self.radio.clone(), self.shares.clone(), self.ended.clone(), self.for_sessions.clone());
        tokio::spawn(async move {
            // Changes only from the session of the user at the console.
            let session_id = client.session;
            let may_change: session::MayChange = Box::new(move || console_session() == Some(session_id));
            let core = client.program.eq_ignore_ascii_case(session::CORE_PROGRAM);
            session::serve_client(connection, radio.clone(), may_change, core, async move {
                let _ = stop.wait_for(|s| *s).await;
            })
            .await;
            lock(&shares).left(session_id);
            ended.notify_one();
            radio.log(Level::Debug, format!("{} disconnected", client.program));
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flood_of_refusals_is_one_line_then_a_count_a_minute() {
        let mut refusals = Refusals::default();
        let start = Instant::now();
        assert_eq!(
            refusals.refused(Refusal::NotAllowed, start).unwrap(),
            "a client was refused: not an allowed program of a user session"
        );
        // Thousands within the minute: no line each.
        for i in 0..3660u64 {
            assert!(refusals.refused(Refusal::NotAllowed, start + Duration::from_millis(i)).is_none());
        }
        // Another kind has its own first line.
        assert!(refusals.refused(Refusal::TooFast, start + Duration::from_secs(1)).is_some());
        assert!(refusals.due(start + Duration::from_secs(30)).is_empty(), "not yet a minute");
        assert_eq!(
            refusals.due(start + REFUSALS_EVERY),
            vec!["3660 more clients were refused: not an allowed program of a user session"]
        );
        assert!(refusals.due(start + REFUSALS_EVERY * 3).is_empty(), "nothing more to tell");
        // A refusal long after: its own line at once.
        assert!(refusals.refused(Refusal::NotAllowed, start + REFUSALS_EVERY * 3).is_some());
        // One refused, then another past the minute before the timer: the line carries the count.
        assert!(refusals.refused(Refusal::NotAllowed, start + REFUSALS_EVERY * 3 + Duration::from_secs(1)).is_none());
        let line = refusals.refused(Refusal::NotAllowed, start + REFUSALS_EVERY * 5).unwrap();
        assert!(line.contains("(1 more before it"), "{line}");
    }

    #[test]
    fn connections_past_the_rate_are_closed_unexamined_for_their_session_only() {
        let mut shares = Shares::default();
        let now = Instant::now();
        let accepted = (0..1000).filter(|_| shares.connects(1, now)).count();
        assert_eq!(accepted, CONNECT_BURST as usize);
        assert!(shares.connects(2, now), "another user's session has its own");
        assert!(shares.connects(1, now + Duration::from_secs(1)));
        // A session that went is not kept.
        shares.connects(3, now + Duration::from_secs(60));
        assert_eq!(shares.sessions.len(), 1);
    }

    #[test]
    fn one_session_leaves_room_for_another_user_s_app_and_core() {
        let mut shares = Shares::default();
        let now = Instant::now();
        assert!(shares.connects(1, now) && shares.connects(2, now));
        assert_eq!((0..20).filter(|_| shares.admits(1)).count(), MAX_SESSION_CLIENTS);
        assert_eq!((0..20).filter(|_| shares.admits(2)).count(), MAX_SESSION_CLIENTS);
        assert!(shares.connects(3, now) && !shares.admits(3), "the service is full");
        shares.left(1);
        assert!(shares.admits(3));
        // A session with clients is kept however long it is quiet.
        shares.connects(4, now + Duration::from_secs(60));
        assert_eq!(shares.sessions[&2].clients, MAX_SESSION_CLIENTS);
    }
}
