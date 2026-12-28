// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The entries this computer shows in the lists of nearby devices, and their names: the computer's own entry and, one
//! day, one for each application registered with Share. One entry may be announced on several protocols (Quick
//! Share's advertisements, AirDrop's announcement) under its one name; two entries never show the same name, on any
//! of them.
//!
//! An entry asks for a name and is given it, unless another entry shows that name already (letter case and the way
//! the characters are composed aside, as a person reading the list would not tell them apart): the later one is then
//! given the name with the first free number after it, `Name (2)`, `Name (3)`, ... The name given stays the entry's
//! while it asks for the same one, even when the entry that held the plain name goes away, so a name never changes under
//! a transfer. A name is cut to [`MAX_NAME_CHARS`] between whole characters as a reader sees them (grapheme clusters),
//! never inside one.

use unicode_segmentation::UnicodeSegmentation;

/// An entry this computer shows.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Entry {
    /// The computer itself: its device name.
    Computer,
    /// An application registered with Share, by its id.
    App(String),
}

/// The longest name an entry shows, in characters: a numbered name is cut before its number to fit.
pub const MAX_NAME_CHARS: usize = 64;

/// The entries and the names they show.
#[derive(Debug, Default)]
pub struct Entries {
    /// Each entry, the name it asked for and the name it shows, in the order they were first named.
    named: Vec<(Entry, String, String)>,
}

impl Entries {
    /// The name `entry` shows when it asks for `requested`: `requested` itself, or a numbered form of it when another
    /// entry shows that name. Asked again with the same name, it gives the same answer.
    pub fn name(&mut self, entry: Entry, requested: &str) -> String {
        if let Some((_, asked, shown)) = self.named.iter().find(|(named, _, _)| *named == entry) {
            if asked == requested {
                return shown.clone();
            }
        }
        self.named.retain(|(named, _, _)| *named != entry);
        let taken = |candidate: &str| {
            let candidate = same_name(candidate);
            self.named.iter().any(|(_, _, shown)| same_name(shown) == candidate)
        };
        let mut shown = cut(requested, MAX_NAME_CHARS).to_string();
        let mut number = 2u32;
        while taken(&shown) {
            shown = numbered(requested, number);
            number += 1;
        }
        self.named.push((entry, requested.to_string(), shown.clone()));
        shown
    }

    /// The name `entry` shows, if it has one.
    pub fn shown(&self, entry: &Entry) -> Option<&str> {
        self.named.iter().find(|(named, _, _)| named == entry).map(|(_, _, shown)| shown.as_str())
    }

    /// `entry` is no longer shown: its name is free again.
    pub fn remove(&mut self, entry: &Entry) {
        self.named.retain(|(named, _, _)| named != entry);
    }
}

/// `name (number)`, with `name` cut so that the whole fits [`MAX_NAME_CHARS`].
fn numbered(name: &str, number: u32) -> String {
    let suffix = format!(" ({number})");
    let room = MAX_NAME_CHARS.saturating_sub(suffix.chars().count());
    format!("{}{suffix}", cut(name, room).trim_end())
}

/// The longest start of `name` of at most `room` characters that ends between two grapheme clusters.
fn cut(name: &str, room: usize) -> &str {
    let mut used = 0;
    let mut end = 0;
    for (at, grapheme) in name.grapheme_indices(true) {
        used += grapheme.chars().count();
        if used > room {
            break;
        }
        end = at + grapheme.len();
    }
    &name[..end]
}

/// What two names are compared by: composed the same way (NFC) and in lower case.
fn same_name(name: &str) -> String {
    composed(name).to_lowercase()
}

/// `name` in Unicode's composed form (NFC), so that `é` written as one character or as `e` and an accent is one name.
#[cfg(windows)]
fn composed(name: &str) -> String {
    use windows::Win32::Globalization::{NormalizationC, NormalizeString};

    let wide: Vec<u16> = name.encode_utf16().collect();
    if wide.is_empty() {
        return String::new();
    }
    // SAFETY: the source is a valid UTF-16 slice; with no destination the call only says how much room it needs.
    let needed = unsafe { NormalizeString(NormalizationC, &wide, None) };
    let Ok(room) = usize::try_from(needed) else { return name.to_string() };
    let mut out = vec![0u16; room.max(1)];
    // SAFETY: `out` has the room the call asked for.
    let written = unsafe { NormalizeString(NormalizationC, &wide, Some(&mut out)) };
    match usize::try_from(written) {
        Ok(length) if length > 0 => String::from_utf16_lossy(&out[..length]),
        _ => name.to_string(),
    }
}

/// Elsewhere the core does not announce: names are compared as they are.
#[cfg(not(windows))]
fn composed(name: &str) -> String {
    name.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(id: &str) -> Entry {
        Entry::App(id.to_string())
    }

    #[test]
    fn two_entries_never_show_the_same_name() {
        let mut entries = Entries::default();
        assert_eq!(entries.name(Entry::Computer, "PC-blah"), "PC-blah");
        assert_eq!(entries.name(app("archive"), "Archivio"), "Archivio");
        // Another app asks for a name already shown, in other letters too: it is numbered.
        assert_eq!(entries.name(app("other"), "archivio"), "archivio (2)");
        assert_eq!(entries.name(app("third"), "Archivio"), "Archivio (3)");
        // The computer renamed to an app's name is the later one: it is numbered, the app keeps its name.
        assert_eq!(entries.name(Entry::Computer, "Archivio"), "Archivio (4)");
        assert_eq!(entries.shown(&app("archive")), Some("Archivio"));
        let shown: Vec<String> = entries.named.iter().map(|(_, _, shown)| shown.to_lowercase()).collect();
        let mut unique = shown.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), shown.len(), "{shown:?}");
    }

    #[test]
    fn a_given_name_is_stable_while_it_is_asked_for() {
        let mut entries = Entries::default();
        entries.name(Entry::Computer, "Archivio");
        assert_eq!(entries.name(app("archive"), "Archivio"), "Archivio (2)");
        // The plain name is freed, but the app's shown name does not change under it while it asks for the same.
        entries.remove(&Entry::Computer);
        assert_eq!(entries.name(app("archive"), "Archivio"), "Archivio (2)");
        // A new request is named afresh, and the freed name can be had again.
        assert_eq!(entries.name(app("archive"), "Archive"), "Archive");
        assert_eq!(entries.name(Entry::Computer, "Archivio"), "Archivio");
        // Renaming an entry to its own current name is not a clash with itself.
        assert_eq!(entries.name(Entry::Computer, "Archivio"), "Archivio");
    }

    #[test]
    fn names_are_compared_composed_and_cut_between_whole_characters() {
        let mut entries = Entries::default();
        entries.name(Entry::Computer, "Caf\u{e9}");
        // The same name with its accent written apart is the same name to a reader.
        let decomposed = entries.name(app("a"), "Cafe\u{301}");
        assert!(cfg!(not(windows)) || decomposed == "Cafe\u{301} (2)", "{decomposed:?}");
        // A plain name longer than allowed is cut, and never inside a character made of several.
        let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}";
        let long = format!("{}{family}", "x".repeat(MAX_NAME_CHARS - 2));
        let shown = entries.name(app("b"), &long);
        assert_eq!(shown, "x".repeat(MAX_NAME_CHARS - 2), "the family would not fit whole");
        let numbered = entries.name(app("c"), &long);
        assert!(numbered.chars().count() <= MAX_NAME_CHARS && numbered.ends_with(" (2)"), "{numbered}");
    }

    #[test]
    fn a_numbered_name_fits_the_longest_name_allowed() {
        let mut entries = Entries::default();
        let long = "x".repeat(MAX_NAME_CHARS);
        entries.name(Entry::Computer, &long);
        let shown = entries.name(app("a"), &long);
        assert_eq!(shown.chars().count(), MAX_NAME_CHARS);
        assert!(shown.ends_with(" (2)"), "{shown}");
        assert_ne!(entries.name(app("b"), &long), shown);
    }
}
