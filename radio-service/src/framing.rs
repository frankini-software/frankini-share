// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Line framing on the pipe: one UTF-8 JSON object per line, bounded before anything is copied past the limit.

use std::io;

use tokio::io::{AsyncBufRead, AsyncBufReadExt};

/// Reads one line without its terminator (`\n` or `\r\n`); `Ok(None)` at the end of the stream. A line longer than
/// `max_len` bytes or not valid UTF-8 is an `InvalidData` error, and the connection that sent it is closed: it is a
/// protocol violation, not a request that can be answered.
pub async fn read_line<R: AsyncBufRead + Unpin>(reader: &mut R, max_len: usize) -> io::Result<Option<String>> {
    let mut line = Vec::new();
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            return if line.is_empty() { Ok(None) } else { decode(line).map(Some) };
        }
        let newline = chunk.iter().position(|&b| b == b'\n');
        let take = newline.unwrap_or(chunk.len());
        if line.len() + take > max_len {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("line longer than {max_len} bytes")));
        }
        line.extend_from_slice(&chunk[..take]);
        reader.consume(take + usize::from(newline.is_some()));
        if newline.is_some() {
            return decode(line).map(Some);
        }
    }
}

fn decode(mut line: Vec<u8>) -> io::Result<String> {
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "line is not valid UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    async fn all(input: &[u8], max: usize) -> io::Result<Vec<String>> {
        let mut reader = BufReader::with_capacity(7, input);
        let mut lines = Vec::new();
        while let Some(line) = read_line(&mut reader, max).await? {
            lines.push(line);
        }
        Ok(lines)
    }

    #[tokio::test]
    async fn lines_split_across_reads_come_out_whole() {
        assert_eq!(all(b"first line\r\nsecond\nthird", 64).await.unwrap(), ["first line", "second", "third"]);
        assert!(all(b"", 64).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_limit_is_exact_and_holds_without_a_terminator() {
        assert_eq!(all(b"12345\n", 5).await.unwrap(), ["12345"]);
        assert_eq!(all(b"123456\n", 5).await.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(all(&[b'x'; 1000], 10).await.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn invalid_utf8_ends_the_stream() {
        assert_eq!(all(b"\xff\xfe\n", 64).await.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }
}
