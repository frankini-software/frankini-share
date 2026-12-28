// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! "Bytes" payloads put back together from their chunks, for both directions of a conversation.
//!
//! Sharing frames (and, on the receiving side, the texts of an offer) travel as bytes payloads: a payload id,
//! its total size, and chunks at increasing offsets, the last one flagged. They are held in memory until they
//! are whole, and the key exchange needs no secret, so anyone who can connect can send chunks. What one
//! conversation may hold is therefore bounded three ways: the size of one payload, the number of payloads in
//! the making at once, and the bytes they hold together.

use std::collections::HashMap;

use prost::bytes::{Bytes, BytesMut};

use super::sharing::{protocol, SharingError};

/// The largest bytes payload anyone may announce. Sharing frames are small; a text is at most a megabyte.
pub(super) const MAX_PAYLOAD_BYTES: i64 = 1 << 20;

/// How many payloads may be in the making at once. The phones finish one before they start the next.
const MAX_IN_FLIGHT: usize = 4;

/// How many bytes the payloads in the making may hold together.
const MAX_BUFFERED_BYTES: usize = 2 << 20;

/// The chunks of the bytes payloads that have not ended yet.
#[derive(Debug, Default)]
pub(super) struct Assembler {
    partial: HashMap<i64, BytesMut>,
    /// The bytes held in `partial`.
    buffered: usize,
}

impl Assembler {
    /// Takes one chunk of payload `id`, which says it is `total` bytes long, of which the caller allows at most
    /// `limit`. Returns the whole payload when `last` ended it. A payload that breaks a limit, or a chunk that
    /// is out of order, ends the conversation.
    pub(super) fn push(
        &mut self,
        id: i64,
        total: i64,
        limit: i64,
        offset: i64,
        last: bool,
        body: Bytes,
    ) -> Result<Option<Bytes>, SharingError> {
        if !(0..=limit.min(MAX_PAYLOAD_BYTES)).contains(&total) {
            return Err(protocol("a bytes payload of an unreasonable size"));
        }
        // `total` fits in memory and in `usize`: it is at most a megabyte.
        let total = total as usize;
        let held = self.partial.get(&id).map_or(0, BytesMut::len);
        if offset != held as i64 || held + body.len() > total {
            return Err(protocol("a bytes payload chunk out of order or past its size"));
        }
        if last && held == 0 {
            // The common case, one chunk for the whole payload: nothing to copy.
            self.partial.remove(&id);
            return if body.len() == total {
                Ok(Some(body))
            } else {
                Err(protocol("a bytes payload that ends before its announced size"))
            };
        }
        if held == 0 && self.partial.len() >= MAX_IN_FLIGHT {
            return Err(protocol("too many bytes payloads at once"));
        }
        if self.buffered + body.len() > MAX_BUFFERED_BYTES {
            return Err(protocol("the bytes payloads in progress hold too much"));
        }
        self.buffered += body.len();
        let buffer = self.partial.entry(id).or_default();
        buffer.extend_from_slice(&body);
        if !last {
            return Ok(None);
        }
        let complete = self.partial.remove(&id).unwrap_or_default();
        self.buffered -= complete.len();
        if complete.len() != total {
            return Err(protocol("a bytes payload that ends before its announced size"));
        }
        Ok(Some(complete.freeze()))
    }

    /// Forgets every payload in the making.
    pub(super) fn clear(&mut self) {
        self.partial.clear();
        self.buffered = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push(
        assembler: &mut Assembler,
        id: i64,
        total: i64,
        offset: i64,
        last: bool,
        body: &[u8],
    ) -> Result<Option<Bytes>, SharingError> {
        assembler.push(id, total, MAX_PAYLOAD_BYTES, offset, last, Bytes::copy_from_slice(body))
    }

    #[test]
    fn a_payload_in_one_chunk_or_in_several_comes_back_whole() {
        let mut assembler = Assembler::default();
        assert_eq!(push(&mut assembler, 1, 3, 0, true, b"abc").unwrap().as_deref(), Some(&b"abc"[..]));
        assert_eq!(push(&mut assembler, 2, 5, 0, false, b"ab").unwrap(), None);
        assert_eq!(push(&mut assembler, 2, 5, 2, false, b"cde").unwrap(), None);
        assert_eq!(push(&mut assembler, 2, 5, 5, true, b"").unwrap().as_deref(), Some(&b"abcde"[..]));
        assert_eq!(assembler.buffered, 0);
        assert!(assembler.partial.is_empty());
    }

    #[test]
    fn chunks_out_of_order_or_past_the_size_are_refused() {
        let mut assembler = Assembler::default();
        assert!(push(&mut assembler, 1, 4, 2, false, b"ab").is_err());
        let mut assembler = Assembler::default();
        assert!(push(&mut assembler, 1, 2, 0, false, b"abc").is_err());
        let mut assembler = Assembler::default();
        assert!(push(&mut assembler, 1, 4, 0, true, b"ab").is_err(), "it ends short");
    }

    #[test]
    fn a_size_beyond_the_limits_is_refused_before_anything_is_held() {
        let mut assembler = Assembler::default();
        assert!(push(&mut assembler, 1, MAX_PAYLOAD_BYTES + 1, 0, false, b"x").is_err());
        assert!(push(&mut assembler, 1, -1, 0, false, b"").is_err());
        // The caller's limit applies too: a text announced at four bytes cannot claim more.
        assert!(assembler.push(1, 5, 4, 0, false, Bytes::from_static(b"x")).is_err());
        assert_eq!(assembler.buffered, 0);
    }

    #[test]
    fn new_ids_without_an_end_cannot_pile_up() {
        let mut assembler = Assembler::default();
        for id in 0..MAX_IN_FLIGHT as i64 {
            assert_eq!(push(&mut assembler, id, 10, 0, false, b"x").unwrap(), None);
        }
        let error = push(&mut assembler, 99, 10, 0, false, b"x").unwrap_err();
        assert!(error.to_string().contains("too many"), "{error}");
        // A payload that is already in the making may go on, and one that ends frees its place.
        assert_eq!(push(&mut assembler, 0, 10, 1, false, b"y").unwrap(), None);
        assert!(push(&mut assembler, 1, 10, 1, true, b"123456789").unwrap().is_some());
        assert_eq!(push(&mut assembler, 99, 10, 0, false, b"x").unwrap(), None);
    }

    #[test]
    fn the_bytes_held_together_are_capped() {
        let mut assembler = Assembler::default();
        let chunk = vec![0u8; 512 * 1024];
        // Two payloads of a megabyte each, half sent: that is the whole allowance.
        for id in 0..2 {
            push(&mut assembler, id, MAX_PAYLOAD_BYTES, 0, false, &chunk).unwrap();
            push(&mut assembler, id, MAX_PAYLOAD_BYTES, chunk.len() as i64, false, &chunk[..chunk.len() - 1]).unwrap();
        }
        assert_eq!(assembler.buffered, MAX_BUFFERED_BYTES - 2);
        let error = push(&mut assembler, 2, MAX_PAYLOAD_BYTES, 0, false, b"abc").unwrap_err();
        assert!(error.to_string().contains("hold too much"), "{error}");
        // Finishing one gives its bytes back.
        assert!(push(&mut assembler, 0, MAX_PAYLOAD_BYTES, MAX_PAYLOAD_BYTES - 1, true, b"z").unwrap().is_some());
        assert_eq!(push(&mut assembler, 2, MAX_PAYLOAD_BYTES, 0, false, b"abc").unwrap(), None);
    }

    #[test]
    fn clearing_forgets_everything() {
        let mut assembler = Assembler::default();
        push(&mut assembler, 1, 10, 0, false, b"abc").unwrap();
        assembler.clear();
        assert_eq!(assembler.buffered, 0);
        assert!(push(&mut assembler, 1, 10, 0, false, b"abc").unwrap().is_none(), "it starts over at offset 0");
    }
}
