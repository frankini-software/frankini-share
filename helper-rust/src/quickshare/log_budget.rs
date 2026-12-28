// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! What a peer can make this computer write in its log: so many lines, each so long, on either side of a transfer.

use std::sync::{Mutex, PoisonError};
use std::time::Instant;

/// How many log lines one conversation may write in a burst, and how many a second after that. A conversation
/// that goes on normally writes a few dozen; the limit is for a peer that makes this computer log on purpose.
const LOG_BURST: u32 = 40;
const LOG_LINES_PER_SECOND: u32 = 1;
/// The longest line. Those written here are a sentence or two; a longer one holds what a peer sent.
const MAX_LINE_CHARS: usize = 1024;

/// Limits a stream of log lines that a peer can cause (those of one conversation, or the refused connections): a
/// burst, then a steady rate. What is dropped is counted and said with the next line that goes through.
pub(super) struct LogBudget {
    tokens: u32,
    refilled: Instant,
    dropped: u64,
}

impl LogBudget {
    pub(super) fn new() -> Self {
        Self { tokens: LOG_BURST, refilled: Instant::now(), dropped: 0 }
    }

    /// The line to write now, cut to [`MAX_LINE_CHARS`], with a note of the lines dropped before it; none if this one
    /// is dropped too.
    pub(super) fn admit(&mut self, mut line: String) -> Option<String> {
        let seconds = self.refilled.elapsed().as_secs();
        if seconds > 0 {
            let refill = u32::try_from(seconds).unwrap_or(u32::MAX).saturating_mul(LOG_LINES_PER_SECOND);
            self.tokens = self.tokens.saturating_add(refill).min(LOG_BURST);
            self.refilled = Instant::now();
        }
        if self.tokens == 0 {
            self.dropped += 1;
            return None;
        }
        self.tokens -= 1;
        if let Some((end, _)) = line.char_indices().nth(MAX_LINE_CHARS) {
            line.truncate(end);
            line.push('…');
        }
        Some(match std::mem::take(&mut self.dropped) {
            0 => line,
            dropped => format!("({dropped} log lines were dropped) {line}"),
        })
    }
}

/// `log` within a budget of its own, for the lines that what a peer sends causes.
pub(super) fn within_budget(log: impl Fn(String) + Send + Sync + 'static) -> impl Fn(String) + Send + Sync + 'static {
    let budget = Mutex::new(LogBudget::new());
    move |line: String| {
        let admitted = budget.lock().unwrap_or_else(PoisonError::into_inner).admit(line);
        if let Some(line) = admitted {
            log(line);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_conversation_that_logs_too_much_is_cut_down_and_says_how_much() {
        let mut budget = LogBudget::new();
        let admitted = (0..LOG_BURST + 10).filter_map(|n| budget.admit(format!("line {n}"))).count();
        assert_eq!(admitted, LOG_BURST as usize);
        // A second later one more goes through, with a note of what was dropped.
        budget.refilled -= Duration::from_secs(1);
        let next = budget.admit("next".to_string()).unwrap();
        assert!(next.starts_with("(10 log lines"), "{next}");
        assert!(next.ends_with("next"), "{next}");
    }

    #[test]
    fn a_log_within_a_budget_gets_the_burst_and_no_more() {
        let (lines, written) = std::sync::mpsc::channel();
        let log = within_budget(move |line| lines.send(line).unwrap());
        for n in 0..LOG_BURST * 100 {
            log(format!("line {n}"));
        }
        // A slow run may earn a line or two more, one a second.
        assert!((LOG_BURST as usize..LOG_BURST as usize + 10).contains(&written.try_iter().count()));
    }

    #[test]
    fn a_line_that_is_too_long_is_cut() {
        let line = LogBudget::new().admit("è".repeat(MAX_LINE_CHARS * 3)).unwrap();
        assert_eq!(line.chars().count(), MAX_LINE_CHARS + 1);
        assert!(line.ends_with('…'));
        assert_eq!(LogBudget::new().admit("x".repeat(MAX_LINE_CHARS)).unwrap().len(), MAX_LINE_CHARS);
    }
}
