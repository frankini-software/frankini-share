// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Hexadecimal text for byte strings: fingerprints, checksums, tokens.

/// Lower-case hexadecimal form of `bytes`, two characters per byte.
pub fn encode_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Whether `text` is exactly `length` hexadecimal digits, in either case.
pub fn is_hex_of_length(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_become_two_lower_case_digits_each() {
        assert_eq!(encode_lower(&[]), "");
        assert_eq!(encode_lower(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
    }

    #[test]
    fn hex_strings_are_recognised_by_length_and_digits() {
        assert!(is_hex_of_length("00ffAB", 6));
        assert!(!is_hex_of_length("00ffAB", 8));
        assert!(!is_hex_of_length("00ffAG", 6));
        assert!(!is_hex_of_length("", 6));
        assert!(is_hex_of_length("", 0));
    }
}
