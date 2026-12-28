// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The AWDL layer's own log, from the worker to the broker's log.
//!
//! In the worker: owly-awdl's, frankini-airdrop's and frankini-radio's `tracing` events of INFO and above, each as
//! [`FromWorker::Log`]
//! lines `target: message fields`, one line each, characters that are not text (controls, bidi and format marks)
//! replaced; a message longer than [`MAX_LOG_LINE`] wraps into several lines at its `; ` separators, each after the
//! first marked `(continued)`. At most [`BURST`] lines at once and [`PER_SECOND`] after; what goes past that, or finds
//! the queue to the broker full, is counted, and a line saying how many went precedes the next one.
//!
//! In the broker ([`BrokerLog`]), which trusts the worker less than itself: the same pace again, then only the line
//! kinds known to carry counts ([`allowed`]: owly-awdl's `STATS` line, frankini-airdrop's `radio:` summary,
//! frankini-radio's Wi-Fi bring-up steps with their durations, the worker's dropped count). Every MAC address in them becomes `peer N`, numbered in the order seen during this run
//! of the worker. Anything else, a peer's name above all (owly-awdl's "add peer" line names it), never reaches the
//! log, which every client may read.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::Instant;

use tokio::sync::mpsc;
use tracing::field::{Field, Visit};
use tracing::span;
use tracing::{Event, Level, Metadata, Subscriber};

use crate::link::{is_text_char, Frame, FromWorker, MAX_LOG_LINE};
use crate::session::Bucket;

/// The targets forwarded (and their modules).
pub const TARGETS: [&str; 3] = ["owly_awdl", "frankini_airdrop", "frankini_radio"];
/// Lines at once, and per second after, on either side.
pub const BURST: f64 = 10.0;
pub const PER_SECOND: f64 = 1.0;
/// The mark of a wrapped line's next parts.
pub const CONTINUED: &str = "(continued)";

/// Whether an event of `target` at `level` is forwarded: INFO and above, of the AWDL layer and the stick's driver.
pub fn wanted(target: &str, level: Level) -> bool {
    level <= Level::INFO
        && TARGETS
            .iter()
            .any(|wanted| target == *wanted || target.strip_prefix(wanted).is_some_and(|rest| rest.starts_with("::")))
}

/// `text` with every character that is not text (controls, bidi and format marks) replaced by a space.
fn plain(text: &str) -> String {
    text.chars().map(|c| if is_text_char(c) { c } else { ' ' }).collect()
}

/// `text` cut to `max` bytes on a character boundary.
fn cut(text: &str, max: usize) -> &str {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// The lines for an event: `target: text`, wrapped at the `; ` separators of `text` (a part longer than a line is
/// cut), each later line `target: <first word> (continued) part`, all within [`MAX_LOG_LINE`].
pub fn lines_of(target: &str, text: &str) -> Vec<String> {
    let text = plain(text);
    let head = format!("{}: ", plain(target));
    if head.len() + text.len() <= MAX_LOG_LINE {
        return vec![format!("{head}{text}")];
    }
    let first_word = text.split(' ').next().unwrap_or_default();
    let next_head = cut(&format!("{head}{first_word} {CONTINUED} "), MAX_LOG_LINE / 2).to_string();
    let mut lines: Vec<String> = Vec::new();
    let mut line = head.clone();
    for part in text.split("; ") {
        let fresh = line == head || line == next_head;
        let wanted = if fresh { part.len() } else { 2 + part.len() };
        if !fresh && line.len() + wanted > MAX_LOG_LINE {
            lines.push(std::mem::replace(&mut line, next_head.clone()));
        }
        if line != head && line != next_head {
            line.push_str("; ");
        }
        let room = MAX_LOG_LINE - line.len();
        line.push_str(cut(part, room));
    }
    lines.push(line);
    lines
}

/// The pace of the lines: past it they are counted, and the count goes before the next line.
pub struct Pace {
    bucket: Bucket,
    dropped: u64,
}

impl Default for Pace {
    fn default() -> Self {
        Pace { bucket: Bucket::with(BURST, PER_SECOND), dropped: 0 }
    }
}

/// The worker's line that says how many lines did not go.
pub fn dropped_line(count: u64) -> String {
    format!("worker: {count} line(s) of the AWDL layer dropped")
}

impl Pace {
    /// Whether a line goes now; `Some(count)` of those that did not since the last one that went, when there were.
    pub fn admit(&mut self, now: Instant) -> Option<u64> {
        if !self.bucket.allow_at(now) {
            self.dropped += 1;
            return None;
        }
        Some(std::mem::take(&mut self.dropped))
    }

    /// A line that went past the pace but could not be passed on counts as dropped.
    pub fn lost(&mut self) {
        self.dropped += 1;
    }
}

/// Where the lines go: the worker's queue to the broker, while a session runs. Held weakly: the session ends once
/// nothing it runs can write there any more, and the log would keep it open for good.
struct Sink {
    out: mpsc::WeakSender<Frame<FromWorker>>,
    pace: Pace,
}

static SINK: Mutex<Option<Sink>> = Mutex::new(None);

/// The worker's session sends the lines to the broker through `out` from now on.
pub fn connect(out: &mpsc::Sender<Frame<FromWorker>>) {
    *SINK.lock().unwrap_or_else(|p| p.into_inner()) = Some(Sink { out: out.downgrade(), pace: Pace::default() });
}

/// Installs the forwarding subscriber for the whole process (the worker's), once.
pub fn install() -> Result<(), String> {
    tracing::subscriber::set_global_default(Forward).map_err(|e| e.to_string())
}

fn send(lines: Vec<String>) {
    let mut guard = SINK.lock().unwrap_or_else(|p| p.into_inner());
    let Some(sink) = guard.as_mut() else { return };
    let Some(out) = sink.out.upgrade() else { return };
    for line in lines {
        let Some(dropped) = sink.pace.admit(Instant::now()) else { continue };
        let lines = (dropped > 0).then(|| dropped_line(dropped)).into_iter().chain(Some(line));
        for line in lines {
            if out.try_send(Frame::Control(FromWorker::Log { line })).is_err() {
                sink.pace.lost();
            }
        }
    }
}

/// The message and the fields of an event, as text.
#[derive(Default)]
struct Text {
    message: String,
    fields: String,
}

impl Visit for Text {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        } else {
            let _ = write!(self.fields, " {}={value:?}", field.name());
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message.push_str(value);
        } else {
            let _ = write!(self.fields, " {}={value}", field.name());
        }
    }
}

/// The subscriber: events of the AWDL layer forwarded, spans ignored.
struct Forward;

impl Subscriber for Forward {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        wanted(metadata.target(), *metadata.level())
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::INFO)
    }

    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }

    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}

    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}

    fn event(&self, event: &Event<'_>) {
        let metadata = event.metadata();
        if !wanted(metadata.target(), *metadata.level()) {
            return;
        }
        let mut text = Text::default();
        event.record(&mut text);
        send(lines_of(metadata.target(), &format!("{}{}", text.message, text.fields)));
    }

    fn enter(&self, _: &span::Id) {}

    fn exit(&self, _: &span::Id) {}
}

/* ---------- The broker's side ---------- */

/// The words of the lines the log takes: owly-awdl's `STATS` line, frankini-airdrop's `radio:` summary (its TX, block
/// ack and per-peer channel lines, the devices on each channel), and the wrapping mark. Nothing a peer could choose.
const WORDS: &[&str] = &[
    // owly-awdl's STATS.
    "STATS",
    "tx_action",
    "tx_unicast",
    "tx_multicast",
    "tx_amsdu",
    "radio",
    "full",
    "gave",
    "up",
    "rx_action",
    "rx_data",
    "rx_malformed",
    "delivered",
    "dropped",
    "no_peer",
    "queue",
    "expired",
    "syn",
    "held",
    "released",
    "no_overlap",
    "timer",
    "late",
    "avg",
    "max",
    "µs",
    // frankini-airdrop's summary.
    "frames",
    "refused",
    "by",
    "the",
    "TX",
    "data",
    "as",
    "VHT",
    "reports",
    "sent",
    "retry",
    "limit",
    "lifetime",
    "MAC",
    "ID",
    "falls",
    "back",
    "to",
    "legacy",
    "rate",
    "not",
    "passive",
    "block",
    "ack",
    "peers'",
    "sessions",
    "accepted",
    "declined",
    "ended",
    "ours",
    "requested",
    "granted",
    "for",
    "A-MPDUs",
    "block-ack",
    "requests",
    "peer",
    "a",
    "channels",
    "flags",
    "class",
    "devices",
    "on",
    "looks",
    "last",
    "with",
    "ms",
    "of",
    "tuning",
    "continued",
];

/// Whether a token of a line is one the known kinds carry: a word of [`WORDS`], a count (at most 10 digits), a count
/// of slots (`x3`) or a byte in hex (`0x1f`). Anything longer, or of other letters, is not.
fn known_token(token: &str) -> bool {
    let digits = |t: &str, max: usize| !t.is_empty() && t.len() <= max && t.bytes().all(|b| b.is_ascii_digit());
    WORDS.contains(&token)
        || digits(token, 10)
        || token.strip_prefix('x').is_some_and(|n| digits(n, 4))
        || token
            .strip_prefix("0x")
            .is_some_and(|n| (1..=2).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Whether the text after a line's target has the shape of the known kinds: tokens of [`known_token`] between spaces
/// and `| ; , / ( )`; a `:` only before a space or at the end; no `.`; a `-` only inside a word of [`WORDS`]. An address
/// in any form (bare hex, dotted, after another hex digit) or a name fails.
pub fn known_shape(message: &str) -> bool {
    let bytes = message.as_bytes();
    let colons_ok = bytes.iter().enumerate().all(|(i, &b)| b != b':' || bytes.get(i + 1).is_none_or(|&n| n == b' '));
    colons_ok
        && !message.contains('.')
        && message
            .split(|c: char| c.is_whitespace() || matches!(c, '|' | ';' | ':' | ',' | '/' | '(' | ')'))
            .filter(|token| !token.is_empty())
            .all(known_token)
}

/// Whether `message` is one step of the stick's Wi-Fi bring-up, exactly `bring-up: <step> <ms> ms` with a step of
/// [`frankini_radio::monitor::BRING_UP_STEPS`].
fn bring_up_step(message: &str) -> bool {
    let Some(rest) = message.strip_prefix("bring-up: ") else { return false };
    let parts: Vec<&str> = rest.split(' ').collect();
    match parts[..] {
        [step, ms, "ms"] => {
            frankini_radio::monitor::BRING_UP_STEPS.contains(&step)
                && (1..=10).contains(&ms.len())
                && ms.bytes().all(|b| b.is_ascii_digit())
        }
        _ => false,
    }
}

/// Whether `message` is the bring-up's board line or its calibrations line, word for word in the shape
/// `frankini_radio::monitor::board_line` and `calibrations_line` write: fixed words in their places, numbers where
/// numbers go, nothing else.
fn board_or_calibrations(message: &str) -> bool {
    let words: Vec<&str> = message.split(' ').collect();
    let number = |w: &str| {
        let digits = w.strip_prefix('-').unwrap_or(w);
        (1..=4).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
    };
    let hex = |w: &str| {
        w.strip_prefix("0x").is_some_and(|h| (1..=8).contains(&h.len()) && h.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    let five = |at: usize| match words.get(at) {
        Some(&"none") => Some(at + 1),
        _ => words.get(at..at + 5).filter(|w| w.iter().all(|w| number(w))).map(|_| at + 5),
    };
    match words.get(..2) {
        Some(["bring-up:", "board"]) => {
            let fixed = words.get(2) == Some(&"type")
                && words.get(3).is_some_and(|w| number(w))
                && words.get(4) == Some(&"crystal")
                && words.get(5).is_some_and(|w| hex(w))
                && words.get(6) == Some(&"adc")
                && words.get(7).is_some_and(|w| hex(w))
                && words.get(8) == Some(&"gains");
            let Some(after_gains) = five(9).filter(|_| fixed) else { return false };
            if words.get(after_gains) != Some(&"compensation") {
                return false;
            }
            let Some(at) = five(after_gains + 1) else { return false };
            words.get(at) == Some(&"maker")
                && words.get(at + 1).is_some_and(|w| w.len() == 6 && w.bytes().all(|b| b.is_ascii_hexdigit()))
                && words.get(at + 2) == Some(&"tables")
                && words.len() == at + 7
                && words[at + 3..].iter().all(|w| number(w))
        }
        Some(["bring-up:", "calibrations"]) => {
            words.len() == 12
                && words[2] == "aack"
                && matches!(words[3], "ok" | "no-lock")
                && words[4] == "rck"
                && hex(words[5])
                && words[6] == "adc-dc"
                && hex(words[7])
                && hex(words[8])
                && words[9] == "rx-dc"
                && hex(words[10])
                && hex(words[11])
        }
        _ => false,
    }
}

/// Whether a line from the worker is of a kind the log takes: owly-awdl's `STATS` counts, frankini-airdrop's `radio:`
/// summary (both possibly wrapped), frankini-radio's bring-up steps, or the worker's count of dropped lines, each in
/// its own shape ([`known_shape`], checked once the addresses are numbered). Nothing else, whatever it says.
pub fn allowed(line: &str) -> bool {
    let Some((target, message)) = line.split_once(": ") else { return false };
    let of = |crate_name: &str| target == crate_name || target.starts_with(&format!("{crate_name}::"));
    if of("frankini_radio") {
        return bring_up_step(message) || board_or_calibrations(message);
    }
    if target == "worker" {
        return message
            .strip_suffix(" line(s) of the AWDL layer dropped")
            .is_some_and(|count| !count.is_empty() && count.bytes().all(|b| b.is_ascii_digit()));
    }
    let kind = (of("owly_awdl") && message.starts_with("STATS "))
        || (of("frankini_airdrop") && (message.starts_with("radio: ") || message == "radio:"));
    kind && known_shape(message)
}

/// Whether `bytes[at..]` starts with a MAC address: six pairs of hex digits joined by `:` or `-`, not part of a longer
/// run of them.
fn mac_at(bytes: &[u8], at: usize) -> bool {
    let hex_or_sep = |b: u8| b.is_ascii_hexdigit() || b == b':' || b == b'-';
    if at > 0 && hex_or_sep(bytes[at - 1]) {
        return false;
    }
    let Some(candidate) = bytes.get(at..at + 17) else { return false };
    let shaped = candidate.iter().enumerate().all(|(i, &b)| match i % 3 {
        2 => b == b':' || b == b'-',
        _ => b.is_ascii_hexdigit(),
    });
    shaped && bytes.get(at + 17).is_none_or(|&b| !hex_or_sep(b))
}

/// The peers of one run of the worker, numbered in the order their addresses were first seen.
#[derive(Default)]
pub struct Peers {
    known: HashMap<String, usize>,
}

impl Peers {
    /// `line` with each MAC address replaced by `peer N`.
    pub fn anonymize(&mut self, line: &str) -> String {
        let bytes = line.as_bytes();
        let mut out = String::with_capacity(line.len());
        let mut at = 0;
        let mut copied = 0;
        while at < bytes.len() {
            if mac_at(bytes, at) {
                out.push_str(&line[copied..at]);
                let mac = line[at..at + 17].to_ascii_lowercase().replace('-', ":");
                let next = self.known.len() + 1;
                let index = *self.known.entry(mac).or_insert(next);
                let _ = write!(out, "peer {index}");
                at += 17;
                copied = at;
            } else {
                at += 1;
            }
        }
        out.push_str(&line[copied..]);
        out
    }
}

/// The broker's handling of the worker's log lines: paced, allowed by kind, MAC addresses numbered.
#[derive(Default)]
pub struct BrokerLog {
    pace: Pace,
    peers: Peers,
    /// Each periodic kind's last line logged: what it said (`quiet_part`) and when.
    last: HashMap<String, (String, Instant)>,
}

/// A periodic line that says nothing new is logged at most this often: the log then keeps days instead of hours.
pub const QUIET_EVERY: std::time::Duration = std::time::Duration::from_secs(600);

/// For a periodic line from the worker, its kind and the part that tells news: owly-awdl's `STATS` without its
/// first section (what we send, our announcements going out all the time) and its last (the timers' lateness);
/// frankini-airdrop's `radio:` lines whole, by their first words. `None` for the rest, always logged.
fn quiet_part(line: &str) -> Option<(String, String)> {
    if line.contains(CONTINUED) {
        return None;
    }
    let (target, message) = line.split_once(": ")?;
    if message.starts_with("STATS ") {
        let sections: Vec<&str> = message.split(" | ").collect();
        let news = sections.get(1..sections.len().saturating_sub(1))?.join(" | ");
        return Some((format!("{target}: STATS"), news));
    }
    let rest = message.strip_prefix("radio: ")?;
    let kind: String = rest.chars().take_while(|c| !c.is_ascii_digit()).collect();
    Some((format!("{target}: radio: {kind}"), message.to_string()))
}

impl BrokerLog {
    /// The lines to write to the broker's log for `line` from the worker, now.
    pub fn take(&mut self, line: &str, now: Instant) -> Vec<String> {
        let Some(dropped) = self.pace.admit(now) else { return Vec::new() };
        let mut lines = Vec::new();
        if dropped > 0 {
            lines.push(format!("AWDL worker: {dropped} line(s) dropped by the broker (too many at once)"));
        }
        let numbered = self.peers.anonymize(line);
        if allowed(&numbered) {
            let repeated = quiet_part(&numbered).is_some_and(|(kind, news)| match self.last.get(&kind) {
                Some((said, at)) if *said == news && now.saturating_duration_since(*at) < QUIET_EVERY => true,
                _ => {
                    self.last.insert(kind, (news, now));
                    false
                }
            });
            if !repeated {
                lines.push(format!("AWDL worker: {numbered}"));
            }
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn the_awdl_layer_s_info_and_above_is_forwarded_and_nothing_else() {
        assert!(wanted("owly_awdl", Level::INFO));
        assert!(wanted("owly_awdl::sync", Level::WARN));
        assert!(wanted("frankini_airdrop::radio", Level::ERROR));
        assert!(!wanted("owly_awdl", Level::DEBUG));
        assert!(!wanted("frankini_airdrop::air", Level::TRACE));
        assert!(wanted("frankini_radio::bring_up", Level::INFO));
        assert!(!wanted("frankini_radio::bring_up", Level::DEBUG));
        assert!(!wanted("owly_awdlx", Level::INFO));
        assert!(!wanted("hyper::client", Level::INFO));
    }

    #[test]
    fn a_line_is_plain_text_within_its_bound() {
        assert_eq!(lines_of("owly_awdl", "STATS tx=3"), ["owly_awdl: STATS tx=3"]);
        assert_eq!(lines_of("t", "a\nb\tc"), ["t: a b c"]);
        // Bidi and format marks are not text: a name could reorder what the log shows.
        assert_eq!(lines_of("t", "x\u{202E}y\u{2066}z\u{200B}w"), ["t: x y z w"]);
        let long = lines_of("t", &"é".repeat(MAX_LOG_LINE));
        assert!(long.iter().all(|line| line.len() <= MAX_LOG_LINE && crate::link::is_log_line(line)), "{long:?}");
    }

    #[test]
    fn a_long_summary_wraps_at_its_separators_and_loses_nothing() {
        let parts: Vec<String> = (0..30).map(|i| format!("02:00:00:00:00:{i:02x} channels 6 44 149")).collect();
        let text = format!("radio: TX data as VHT 12; {}", parts.join("; "));
        let lines = lines_of("frankini_airdrop::air", &text);
        assert!(lines.len() > 1, "{lines:?}");
        assert!(lines[0].starts_with("frankini_airdrop::air: radio: TX data as VHT 12; "));
        for line in &lines[1..] {
            assert!(line.starts_with("frankini_airdrop::air: radio: (continued) "), "{line}");
        }
        for line in &lines {
            assert!(
                line.len() <= MAX_LOG_LINE
                    && crate::link::is_log_line(line)
                    && allowed(&Peers::default().anonymize(line)),
                "{line}"
            );
        }
        let all = lines.join(" ");
        assert!(parts.iter().all(|part| all.contains(part.as_str())));
    }

    #[test]
    fn a_flood_is_paced_and_counted() {
        let mut pace = Pace::default();
        let start = Instant::now();
        let went = (0..100).filter(|_| pace.admit(start).is_some()).count();
        assert_eq!(went, BURST as usize);
        assert_eq!(pace.admit(start + Duration::from_secs(2)), Some(90));
        assert_eq!(pace.admit(start + Duration::from_secs(4)), Some(0));
        assert_eq!(dropped_line(90), "worker: 90 line(s) of the AWDL layer dropped");
        assert!(allowed(&dropped_line(90)));
    }

    #[test]
    fn the_broker_takes_only_the_known_kinds_and_numbers_the_peers() {
        let mut log = BrokerLog::default();
        let now = Instant::now();
        // A peer's name, in owly-awdl's line about a new peer: never logged.
        assert!(log.take("owly_awdl::node: add peer 02:1a:2b:3c:4d:5e (Example iPhone)", now).is_empty());
        assert!(log.take("frankini_airdrop::air: radio refused a frame from 02:1a:2b:3c:4d:5e", now).is_empty());
        assert!(log.take("elsewhere: STATS 1", now).is_empty());
        assert!(log.take("worker: 12 line(s) of the AWDL layer dropped by iPhone", now).is_empty());
        assert_eq!(
            log.take("owly_awdl::driver: STATS tx_action 3 rx_data 9", now),
            ["AWDL worker: owly_awdl::driver: STATS tx_action 3 rx_data 9"]
        );
        // Every address becomes its peer's number, the same each time in this run, in either case or separator.
        assert_eq!(
            log.take(
                "frankini_airdrop::air: radio: TX 1; 02:1a:2b:3c:4d:5e channels 44; 02:00:00:00:00:01 channels 6",
                now
            ),
            ["AWDL worker: frankini_airdrop::air: radio: TX 1; peer 1 channels 44; peer 2 channels 6"]
        );
        assert_eq!(
            log.take("frankini_airdrop::air: radio: (continued) 02-1A-2B-3C-4D-5E channels 149", now),
            ["AWDL worker: frankini_airdrop::air: radio: (continued) peer 1 channels 149"]
        );
        // Not an address: part of a longer run of hex digits.
        assert_eq!(Peers::default().anonymize("x 02:1a:2b:3c:4d:5e:00 y"), "x 02:1a:2b:3c:4d:5e:00 y");
    }

    #[test]
    fn periodic_lines_that_say_nothing_new_are_logged_rarely() {
        let mut log = BrokerLog::default();
        let start = Instant::now();
        let stats = |tx: u32, rx: u32| {
            format!(
                "owly_awdl::driver: STATS tx_action {tx} tx_unicast 0 tx_multicast {tx} tx_amsdu 0 | radio full 0 gave \
                 up 0 | rx_action {rx} rx_data 0 rx_malformed 0 delivered 0 | dropped no_peer 0 queue 0 expired 0 | \
                 syn held 0 released 0 | no_overlap 0 | timer late avg {tx} µs max 9 µs"
            )
        };
        let at = |s: u64| start + Duration::from_secs(s);
        assert_eq!(log.take(&stats(1, 5), at(0)).len(), 1);
        // Only what we send moved: not logged.
        assert!(log.take(&stats(2, 5), at(10)).is_empty());
        // Something came from the air: logged.
        assert_eq!(log.take(&stats(3, 6), at(20)).len(), 1);
        assert!(log.take(&stats(4, 6), at(30)).is_empty());
        // Nothing new for ten minutes: logged once all the same.
        assert_eq!(log.take(&stats(5, 6), at(20 + 600)).len(), 1);
        let refused = "frankini_airdrop::air: radio: frames refused by the radio 0";
        assert_eq!(log.take(refused, at(700)).len(), 1);
        assert!(log.take(refused, at(730)).is_empty());
        assert_eq!(log.take("frankini_airdrop::air: radio: frames refused by the radio 2", at(760)).len(), 1);
    }

    #[test]
    fn the_board_and_calibrations_lines_pass_only_in_their_shape() {
        let board = frankini_radio::phy::Board {
            rfe_type: 1,
            xtal_cap: 0x3c,
            adc_td: 0x0e,
            gain_offset: Some([-1, 0, 2, 1, 0]),
            gain_comp: None,
            thermal_trim: None,
            pa_bias: None,
        };
        let line = frankini_radio::monitor::board_line(&board, [0x40, 0xa5, 0xef], [1200, 64, 9000, 300]);
        assert_eq!(
            line,
            "bring-up: board type 1 crystal 0x3c adc 0x0e gains -1 0 2 1 0 compensation none maker 40A5EF tables \
             1200 64 9000 300"
        );
        assert!(allowed(&format!("frankini_radio::bring_up: {line}")));
        let calibrations = frankini_radio::monitor::calibrations_line(false, 0x1a, (0x2, 0x3), (0x40, 0x41));
        assert!(allowed(&format!("frankini_radio::bring_up: {calibrations}")), "{calibrations}");
        for bad in [
            "bring-up: board type 1 crystal 0x3c adc 0x0e gains none compensation none maker 40:A5:EF tables 1 2 3 4",
            "bring-up: board type 1 crystal 0x3c adc 0x0e gains none compensation none maker 40A5EF tables 1 2 3 4 x",
            "bring-up: board type Example crystal 0x3c adc 0x0e gains none compensation none maker 40A5EF tables 1 2 3 4",
            "bring-up: calibrations aack ok rck 0x1 adc-dc 0x1 0x2 rx-dc 0x3 iPhone",
        ] {
            assert!(!allowed(&format!("frankini_radio::bring_up: {bad}")), "{bad}");
        }
    }

    #[test]
    fn only_the_known_kinds_in_their_own_shape_pass() {
        let real = [
            "owly_awdl::driver: STATS tx_action 3 tx_unicast 0 tx_multicast 1 tx_amsdu 0 | radio full 0 gave up 0 | \
             rx_action 12 rx_data 40 rx_malformed 0 delivered 38 | dropped no_peer 1 queue 0 expired 0 | syn held 2 \
             released 2 | no_overlap 0 | timer late avg 120 µs max 900 µs",
            "frankini_airdrop::air: radio: TX data as VHT 12: reports sent 10, retry limit 1, lifetime 0, MAC ID \
             dropped 0; falls back to the legacy rate 2; not sent (passive) 0",
            "frankini_airdrop::air: radio: block ack: peers' sessions accepted 1, declined 0, ended 0; ours requested \
             1, granted 1; frames sent for A-MPDUs 9, block-ack requests 3",
            "frankini_airdrop::air: radio: peer 1 channels 6/80 x8, 44/80 x6, 149/class 128 x2, 6/flags 0x1f x1",
            "frankini_airdrop::air: radio: (continued) peer 2 channels 44/80 x16",
            "frankini_airdrop::air: radio: frames refused by the radio 0",
            "frankini_airdrop::air: radio: devices on 44 x1, 149 x0, 6 x0; looks 3 (the last with 295 ms of tuning)",
        ];
        for line in real {
            assert!(allowed(line), "{line}");
        }
        // A name after a known start, and addresses in the forms the numbering does not catch.
        for refused in [
            "owly_awdl: STATS Example iPhone",
            "owly_awdl: STATS tx_action 3 Mario",
            "frankini_airdrop::air: radio: peer 1 channels 44/80 x2 (Example iPhone)",
            "owly_awdl: STATS 021a2b3c4d5e",
            "owly_awdl: STATS 06aabbccddee",
            "owly_awdl: STATS 021234567890",
            "owly_awdl: STATS 021a.2b3c.4d5e",
            "owly_awdl: STATS 02.12.34.56.78.90",
            "owly_awdl: STATS x02:1a:2b:3c:4d:5e",
            "owly_awdl: STATS 102:12:34:56:78:90",
            "owly_awdl: STATS 02-12-34-56-78-90x",
            "owly_awdl: STATS tx\u{202E}",
        ] {
            assert!(!allowed(refused), "{refused}");
        }
        // The stick's bring-up steps, each in its one shape.
        for step in frankini_radio::monitor::BRING_UP_STEPS {
            assert!(allowed(&format!("frankini_radio::bring_up: bring-up: {step} 1234 ms")), "{step}");
        }
        for refused in [
            "frankini_radio::bring_up: bring-up: efuse 12 ms extra",
            "frankini_radio::bring_up: bring-up: efuse ms",
            "frankini_radio::bring_up: bring-up: efuse 12345678901 ms",
            "frankini_radio::bring_up: bring-up: Example 12 ms",
            "frankini_radio::bring_up: bring-up: efuse 12 s",
            "frankini_radio::bring_up: STATS 1",
            "frankini_radio::ble: bring-up: efuse -1 ms",
            "owly_awdl: bring-up: efuse 12 ms",
        ] {
            assert!(!allowed(refused), "{refused}");
        }
        // Through the broker: an address after a hex digit is not numbered, and the line goes.
        let mut log = BrokerLog::default();
        assert!(log.take("owly_awdl: STATS a02:1a:2b:3c:4d:5e", Instant::now()).is_empty());
    }

    #[test]
    fn the_broker_paces_the_worker_too() {
        let mut log = BrokerLog::default();
        let start = Instant::now();
        let line = "owly_awdl: STATS 1";
        let taken: usize = (0..50).map(|_| log.take(line, start).len()).sum();
        assert_eq!(taken, BURST as usize);
        let next = log.take(line, start + Duration::from_secs(2));
        assert_eq!(next[0], "AWDL worker: 40 line(s) dropped by the broker (too many at once)");
        assert_eq!(next[1], "AWDL worker: owly_awdl: STATS 1");
    }

    #[tokio::test]
    async fn events_reach_the_broker_s_queue_as_log_lines() {
        let (out, mut queued) = mpsc::channel(8);
        connect(&out);
        tracing::subscriber::with_default(Forward, || {
            tracing::info!(target: "owly_awdl", tx = 12, "STATS");
            tracing::debug!(target: "owly_awdl", "not forwarded");
            tracing::info!(target: "elsewhere", "not forwarded either");
            frankini_radio::monitor::step_done("efuse", Instant::now());
        });
        match queued.try_recv() {
            Ok(Frame::Control(FromWorker::Log { line })) => assert_eq!(line, "owly_awdl: STATS tx=12"),
            other => panic!("{other:?}"),
        }
        match queued.try_recv() {
            Ok(Frame::Control(FromWorker::Log { line })) => {
                assert!(line.starts_with("frankini_radio::bring_up: bring-up: efuse "), "{line}");
                assert_eq!(BrokerLog::default().take(&line, Instant::now()), [format!("AWDL worker: {line}")]);
            }
            other => panic!("{other:?}"),
        }
        assert!(queued.try_recv().is_err());
        drop(out);
        assert!(queued.recv().await.is_none(), "the log does not keep the session's queue open");
    }
}
