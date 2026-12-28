// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Framing of the Quick Share TCP stream: every message is a 4-byte big-endian length followed by
//! that many bytes (a serialized protobuf).
//!
//! The peer is untrusted, so the length is checked **before** anything is allocated: a sender
//! that claims a huge frame costs us nothing but the connection. Waiting for the data to arrive is
//! left to the caller, which applies its own timeouts.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest frame accepted. Messages are small and file data travels in chunks of a few tens of
/// kilobytes, so this is generous; it only has to stop an absurd claim.
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Largest frame accepted before the key exchange is done: the connection request, the key exchange's messages and
/// the connection response, a few hundred bytes each. A peer nobody has authenticated cannot make this computer hold
/// megabytes for it.
pub const MAX_HANDSHAKE_FRAME_BYTES: usize = 16 * 1024;

/// Reads one frame. A frame longer than `max_len` is an `InvalidData` error and nothing is read
/// past its length prefix. End of stream in the middle of a frame is `UnexpectedEof`.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R, max_len: usize) -> io::Result<Vec<u8>> {
    read_frame_within(reader, || max_len).await
}

/// [`read_frame`] with a limit that can change while a frame is waited for: it is asked for once the frame says how
/// long it is.
pub async fn read_frame_within<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_len: impl Fn() -> usize,
) -> io::Result<Vec<u8>> {
    let mut prefix = [0u8; 4];
    fill(reader, &mut prefix, "length").await?;
    let length = u32::from_be_bytes(prefix) as usize;
    let max_len = max_len();
    if length > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame of {length} bytes is larger than the {max_len} allowed"),
        ));
    }
    let mut payload = vec![0u8; length];
    fill(reader, &mut payload, "content").await?;
    Ok(payload)
}

/// Fills `buffer` from `reader`. An end of stream before it is full is `UnexpectedEof` that says how many of the bytes
/// of `part` (of a frame) came, so a peer that connects and goes away without a word reads apart from one cut short.
async fn fill<R: AsyncRead + Unpin>(reader: &mut R, buffer: &mut [u8], part: &str) -> io::Result<()> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]).await? {
            0 => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("the stream ended after {filled} of the {} bytes of a frame's {part}", buffer.len()),
                ))
            }
            read => filled += read,
        }
    }
    Ok(())
}

/// Writes one frame. The prefix and the payload go out in a single write, so frames from
/// concurrent writers cannot interleave if the caller serialises its calls.
pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    let length = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame does not fit a 32-bit length"))?;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(payload);
    writer.write_all(&frame).await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn frames_round_trip_in_order() {
        let (mut a, mut b) = duplex(1024);
        for payload in [&b"one"[..], &b""[..], &[0u8; 300][..]] {
            write_frame(&mut a, payload).await.unwrap();
        }
        assert_eq!(read_frame(&mut b, 1024).await.unwrap(), b"one");
        assert_eq!(read_frame(&mut b, 1024).await.unwrap(), b"");
        assert_eq!(read_frame(&mut b, 1024).await.unwrap(), vec![0u8; 300]);
    }

    #[tokio::test]
    async fn the_prefix_is_four_bytes_big_endian() {
        let (mut a, mut b) = duplex(1024);
        write_frame(&mut a, b"abc").await.unwrap();
        drop(a);
        let mut raw = Vec::new();
        b.read_to_end(&mut raw).await.unwrap();
        assert_eq!(raw, [0, 0, 0, 3, b'a', b'b', b'c']);
    }

    #[tokio::test]
    async fn a_frame_at_the_limit_is_accepted_and_one_over_is_refused() {
        let (mut a, mut b) = duplex(1024);
        write_frame(&mut a, &[7u8; 10]).await.unwrap();
        assert_eq!(read_frame(&mut b, 10).await.unwrap().len(), 10);

        write_frame(&mut a, &[7u8; 11]).await.unwrap();
        let error = read_frame(&mut b, 10).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn an_absurd_length_is_refused_without_waiting_for_the_data() {
        let (mut a, mut b) = duplex(64);
        // Claims 4 GiB minus one, and sends nothing else: the refusal must not wait for the body.
        a.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
        let error = read_frame(&mut b, MAX_FRAME_BYTES).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn a_stream_that_ends_inside_a_frame_is_an_unexpected_eof() {
        let (mut a, mut b) = duplex(64);
        a.write_all(&[0, 0, 0, 5, 1, 2]).await.unwrap();
        drop(a);
        assert_eq!(read_frame(&mut b, 1024).await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);

        let (mut a, mut b) = duplex(64);
        a.write_all(&[0, 0]).await.unwrap();
        drop(a);
        assert_eq!(read_frame(&mut b, 1024).await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn a_closed_stream_with_no_data_is_an_unexpected_eof() {
        let (a, mut b) = duplex(64);
        drop(a);
        let error = read_frame(&mut b, 1024).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(error.to_string(), "the stream ended after 0 of the 4 bytes of a frame's length");
    }

    #[tokio::test]
    async fn an_early_end_says_how_many_bytes_came() {
        let (mut a, mut b) = duplex(64);
        a.write_all(&[0, 0, 0, 5, 1, 2]).await.unwrap();
        drop(a);
        let error = read_frame(&mut b, 1024).await.unwrap_err();
        assert_eq!(error.to_string(), "the stream ended after 2 of the 5 bytes of a frame's content");
    }
}
