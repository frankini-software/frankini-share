// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! URL-safe Base64 without padding (RFC 4648, section 5): how the Quick Share service name and the `n` record of
//! its mDNS announcement carry bytes.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The text for `bytes`.
pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let group = chunk.iter().fold(0u32, |acc, byte| acc << 8 | u32::from(*byte)) << (8 * (3 - chunk.len()));
        // A chunk of n bytes yields n + 1 characters.
        for index in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(group >> (18 - 6 * index) & 0x3f) as usize]));
        }
    }
    out
}

/// The bytes of `text`, or none if it is not valid: a character outside the alphabet, padding (which this form
/// does not have), or a length that no byte count produces. What a stranger sends is never trusted to be well
/// formed.
pub fn decode(text: &str) -> Option<Vec<u8>> {
    // A last group of one character cannot hold a byte.
    if text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut group = 0u32;
    let mut bits = 0;
    for character in text.bytes() {
        let value = ALPHABET.iter().position(|&known| known == character)? as u32;
        group = group << 6 | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((group >> bits) as u8);
            group &= (1 << bits) - 1;
        }
    }
    // The bits left over are padding and must be zero, as an encoder writes them.
    (group == 0).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: [(&[u8], &str); 7] = [
        (b"", ""),
        (b"f", "Zg"),
        (b"fo", "Zm8"),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg"),
        (b"fooba", "Zm9vYmE"),
        (b"foobar", "Zm9vYmFy"),
    ];

    #[test]
    fn encoding_matches_the_rfc_4648_vectors() {
        for (input, expected) in VECTORS {
            assert_eq!(encode(input), expected);
        }
    }

    #[test]
    fn encoding_uses_the_url_safe_alphabet() {
        // 0xfb 0xff would be "+/8" in the standard alphabet.
        assert_eq!(encode(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn decoding_inverts_encoding() {
        for (input, text) in VECTORS {
            assert_eq!(decode(text).as_deref(), Some(input));
        }
        for length in 0..40u8 {
            let bytes: Vec<u8> = (0..length).map(|n| n.wrapping_mul(37).wrapping_add(11)).collect();
            assert_eq!(decode(&encode(&bytes)), Some(bytes));
        }
    }

    #[test]
    fn what_is_not_this_form_is_refused() {
        // A character outside the alphabet, the standard alphabet's, padding, a length no bytes make, and a last
        // character with bits that an encoder never writes.
        for bad in ["Zm9v!", "+/8", "Zg==", "Z", "Zm9vY", "Zh"] {
            assert_eq!(decode(bad), None, "{bad}");
        }
    }
}
