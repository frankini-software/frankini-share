// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Text that a peer chose and the user will see: device names, file names, the titles of texts.
//!
//! A peer is hostile, and the user interface shows what it sends as plain text. Plain text can still lie:
//! a right-to-left override makes `invoice<RLO>fdp.exe` read as `invoiceexe.pdf`, zero-width characters
//! make two names look alike, and line breaks or terminal escapes break a log or a dialog. So every peer
//! string the helper reports goes through [`clean`] first, and is capped in length.

/// Control characters plus the invisible ones that change how text is displayed or hide part of it.
pub fn is_control_or_invisible(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            // Soft hyphen, combining grapheme joiner, Arabic letter mark.
            '\u{00AD}' | '\u{034F}' | '\u{061C}'
                // Hangul and Khmer fillers and vowels that render as nothing, Mongolian vowel separator.
                | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}' | '\u{180E}'
                // Zero-width space, joiners and the left-to-right and right-to-left marks.
                | '\u{200B}'..='\u{200F}'
                // Line and paragraph separators, and the embedding and override controls.
                | '\u{2028}'..='\u{202E}'
                // Word joiner, invisible operators, the isolates and the deprecated format controls.
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}' | '\u{FEFF}' | '\u{FFA0}'
                // Interlinear annotation controls.
                | '\u{FFF9}'..='\u{FFFB}'
                // Tag characters, which can spell hidden text.
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// `raw` without control or invisible characters, without surrounding white space, and cut to `max_chars`
/// characters. The result can be empty: the caller decides what to show instead.
pub fn clean(raw: &str, max_chars: usize) -> String {
    let kept: String = raw.chars().filter(|&c| !is_control_or_invisible(c)).collect();
    let trimmed = kept.trim();
    match trimmed.char_indices().nth(max_chars) {
        Some((end, _)) => trimmed[..end].trim_end().to_string(),
        None => trimmed.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_text_is_left_alone() {
        for text in ["Anna's Phone", "photo (1).jpg", "naïve café", "日本語のファイル.pdf", "👍"] {
            assert_eq!(clean(text, 100), text);
        }
    }

    #[test]
    fn direction_overrides_and_invisible_characters_are_removed() {
        assert_eq!(clean("invoice\u{202E}fdp.exe", 100), "invoicefdp.exe");
        assert_eq!(clean("a\u{2066}b\u{2069}c", 100), "abc");
        assert_eq!(clean("zero\u{200B}width\u{FEFF}", 100), "zerowidth");
        assert_eq!(clean("tag\u{E0041}\u{E007F}", 100), "tag");
        assert_eq!(clean("soft\u{00AD}hyphen", 100), "softhyphen");
    }

    #[test]
    fn control_characters_and_line_breaks_are_removed() {
        assert_eq!(clean("a\nb\rc\td\u{0}e\u{1B}[31m", 100), "abcde[31m");
        assert_eq!(clean("line\u{2028}break", 100), "linebreak");
    }

    #[test]
    fn the_length_is_capped_in_characters_and_white_space_is_trimmed() {
        assert_eq!(clean("  padded  ", 100), "padded");
        assert_eq!(clean(&"é".repeat(300), 64).chars().count(), 64);
        assert_eq!(clean("abc def", 4), "abc");
        assert_eq!(clean("\u{202E}\u{200B}", 10), "");
    }

    #[test]
    fn cleaning_is_idempotent() {
        for text in ["invoice\u{202E}fdp.exe", "  a  b  ", "x\u{200B} y", &"é".repeat(70)] {
            let once = clean(text, 64);
            assert_eq!(clean(&once, 64), once, "{text:?}");
        }
    }
}
