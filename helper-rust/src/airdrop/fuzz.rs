// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Fuzz-style tests of the AirDrop parsers that face the air: owly-airdrop's
//! binary plists, HTTP heads, compressed archives with their extraction rules, and the receiver's whole state machine,
//! each fed thousands of mutated and random inputs made from real messages. They run on the stable toolchain in every
//! `cargo test`; a seeded generator makes every failure replayable. Owly's own `cargo fuzz` targets (its `fuzz/`
//! folder) cover the same parsers for longer runs on nightly.
//!
//! What must hold whatever comes in: no panic, no unbounded loop, and from the archive only paths that stay inside the
//! destination and data within the limits.

use std::io::{Read, Seek, SeekFrom};
use std::sync::Arc;

use owly_airdrop::driver::sender::prepare;
use owly_airdrop::proto::archive::compress::Compressor;
use owly_airdrop::proto::archive::extract::{Allowed, Limits as ExtractLimits, RelPath, Rules};
use owly_airdrop::proto::archive::{Unpacked, Unpacker};
use owly_airdrop::proto::messages::Offer;
use owly_airdrop::proto::receiver::{Config, Connection, Event};
use owly_airdrop::proto::sender::{self, Config as SenderConfig};
use owly_airdrop::proto::{http, plist};

/// A small deterministic generator.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

/// Bytes that make parsers take other paths: boundaries, separators, plist markers, CPIO magic.
const INTERESTING: &[&[u8]] = &[
    b"\x00",
    b"\xff",
    b"\x7f",
    b"\x80",
    b"/",
    b"\\",
    b"..",
    b"./",
    b":",
    b"\r\n",
    b"\r\n\r\n",
    b"bplist00",
    b"070707",
    b"070701",
    b"TRAILER!!!",
    b"\xff\xff\xff\xff",
    b"\x00\x00\x00\x00",
    b"\x1f\x8b\x08",
    b"Content-Length: 99999999999",
    b"Transfer-Encoding: chunked",
    b"CON",
    b"\xe2\x80\xae",
];

/// Flips, inserts, deletes, duplicates and splices bytes of `seed`, a few times.
fn mutate(rng: &mut XorShift, seed: &[u8]) -> Vec<u8> {
    let mut bytes = seed.to_vec();
    for _ in 0..=rng.below(8) {
        let at = rng.below(bytes.len() + 1);
        match rng.below(6) {
            0 if at < bytes.len() => bytes[at] ^= 1 << rng.below(8),
            1 => bytes.insert(at, rng.next() as u8),
            2 if at < bytes.len() => {
                let end = (at + rng.below(32)).min(bytes.len());
                bytes.drain(at..end);
            }
            3 => {
                let piece = INTERESTING[rng.below(INTERESTING.len())];
                bytes.splice(at..at, piece.iter().copied());
            }
            4 => {
                let end = (at + rng.below(64)).min(bytes.len());
                let copy = bytes[at..end].to_vec();
                bytes.splice(at..at, copy);
            }
            _ => bytes.truncate(at.max(1).min(bytes.len())),
        }
    }
    bytes
}

fn random(rng: &mut XorShift, max: usize) -> Vec<u8> {
    (0..rng.below(max)).map(|_| rng.next() as u8).collect()
}

/// The bodies and heads a sender really sends.
struct Seeds {
    discover: Vec<u8>,
    ask: Vec<u8>,
    archives: Vec<(Compressor, Vec<u8>, Vec<Allowed>)>,
}

fn body_of(request: &[u8]) -> Vec<u8> {
    let at = request.windows(4).position(|w| w == b"\r\n\r\n").map_or(request.len(), |p| p + 4);
    request[at..].to_vec()
}

fn seeds() -> Seeds {
    let dir = tempfile::tempdir().unwrap();
    let album = dir.path().join("Album");
    std::fs::create_dir_all(album.join("Day 2")).unwrap();
    std::fs::write(album.join("a.jpg"), vec![1u8; 3000]).unwrap();
    std::fs::write(album.join("Day 2").join("b.txt"), b"hello").unwrap();
    let photo = dir.path().join("IMG_0001.JPG");
    std::fs::write(&photo, vec![9u8; 5000]).unwrap();
    let config = SenderConfig::new("Fuzz", "0123456789ab");
    let mut archives = Vec::new();
    let mut ask = Vec::new();
    for compressor in [Compressor::Gzip, Compressor::DvZip] {
        let (offer, mut file, _) = prepare(&[album.clone(), photo.clone()], compressor).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut archive = Vec::new();
        file.read_to_end(&mut archive).unwrap();
        let Offer::Files(items) = &offer else { panic!("files") };
        let allowed = items
            .iter()
            .map(|f| Allowed { path: RelPath::parse(&f.bom_path).unwrap(), is_directory: f.is_directory })
            .collect();
        ask = sender::ask_request(&config, "C0FFEE00-0000-4000-8000-000000000000", &offer);
        archives.push((compressor, archive, allowed));
    }
    Seeds { discover: sender::discover_request(), ask, archives }
}

#[test]
fn the_plist_parser_survives_mutated_and_random_input() {
    let seeds = seeds();
    let bodies = [body_of(&seeds.discover), body_of(&seeds.ask)];
    let limits = plist::Limits::default();
    let mut rng = XorShift(0x5eed_0001);
    let mut parsed = 0;
    for round in 0..20_000 {
        let input = if round % 5 == 0 {
            [b"bplist00".to_vec(), random(&mut rng, 400)].concat()
        } else {
            let pick = rng.below(bodies.len());
            mutate(&mut rng, &bodies[pick])
        };
        if plist::from_bytes(&input, &limits).is_ok() {
            parsed += 1;
        }
    }
    assert!(plist::from_bytes(&bodies[1], &limits).is_ok(), "the seed itself parses");
    assert!(parsed > 0, "some mutations stay valid");
}

#[test]
fn the_http_head_parser_survives_mutated_and_random_input() {
    let seeds = seeds();
    let heads = [seeds.discover.clone(), seeds.ask.clone()];
    let limits = http::Limits::default();
    let mut rng = XorShift(0x5eed_0002);
    for round in 0..20_000 {
        let pick = rng.below(heads.len());
        let input = if round % 5 == 0 { random(&mut rng, 600) } else { mutate(&mut rng, &heads[pick]) };
        if let Ok(Some((_, used))) = http::parse_request(&input, &limits) {
            assert!(used <= input.len());
        }
    }
}

/// A path the archive may give: plain components only.
fn safe(path: &RelPath) -> bool {
    !path.components().is_empty()
        && path.components().iter().all(|c| {
            !c.is_empty() && c != "." && c != ".." && !c.contains(['/', '\\', ':']) && !c.chars().any(char::is_control)
        })
}

#[test]
fn the_archive_unpacker_yields_only_safe_paths_and_bounded_data() {
    let seeds = seeds();
    let limits = ExtractLimits { max_entries: 64, max_total: 1 << 20 };
    let mut rng = XorShift(0x5eed_0003);
    let (mut completed, mut mutated_files) = (0, 0);
    for round in 0..3_000 {
        let (compressor, archive, allowed) = &seeds.archives[round % seeds.archives.len()];
        let body = if round % 10 == 0 { archive.clone() } else { mutate(&mut rng, archive) };
        let mut unpacker = Unpacker::new(*compressor, Rules::new(allowed.clone(), limits), &limits, 4 << 20);
        let mut at = 0;
        let mut data = 0u64;
        // Every step either consumes input or yields something; a bound catches a parser that does neither.
        for _ in 0..1_000_000 {
            let piece = &body[at..(at + 1 + rng.below(4096)).min(body.len())];
            match unpacker.next(piece) {
                Ok((used, step)) => {
                    at += used;
                    match step {
                        Some(Unpacked::File(path, _)) => {
                            assert!(safe(&path), "{path}");
                            if round % 10 != 0 {
                                mutated_files += 1;
                            }
                        }
                        Some(Unpacked::Dir(path)) => assert!(safe(&path), "{path}"),
                        Some(Unpacked::Data(bytes)) => {
                            data += bytes.len() as u64;
                            assert!(data <= limits.max_total);
                        }
                        Some(Unpacked::Complete) => {
                            completed += 1;
                            break;
                        }
                        Some(Unpacked::EndFile) => {}
                        None if used == 0 && at >= body.len() => break,
                        None => {}
                    }
                }
                Err(_) => break,
            }
        }
    }
    assert!(completed > 0, "the unmutated archives complete");
    assert!(mutated_files > 100, "mutated archives reach their files: {mutated_files}");
}

#[test]
fn the_receiver_survives_mutated_conversations() {
    let seeds = seeds();
    let (compressor, archive, _) = &seeds.archives[0];
    let upload = [
        sender::upload_head("C0FFEE00-0000-4000-8000-000000000000", *compressor, archive.len() as u64),
        archive.clone(),
    ]
    .concat();
    let conversations = [seeds.discover.clone(), seeds.ask.clone(), [seeds.ask.clone(), upload].concat()];
    let config = Arc::new(Config::new("Fuzz PC"));
    let mut rng = XorShift(0x5eed_0004);
    let (mut asks, mut files) = (0, 0);
    for round in 0..5_000 {
        let pick = rng.below(conversations.len());
        let stream = if round % 8 == 0 { random(&mut rng, 2000) } else { mutate(&mut rng, &conversations[pick]) };
        let mut conn = Connection::new(config.clone());
        let mut at = 0;
        let mut steps = 0;
        while at < stream.len() && !conn.is_closed() {
            let end = (at + 1 + rng.below(1500)).min(stream.len());
            conn.receive(&stream[at..end]);
            at = end;
            while let Some(event) = conn.poll() {
                steps += 1;
                assert!(steps < 1_000_000, "the receiver loops");
                match event {
                    Event::Ask(_) => {
                        asks += 1;
                        conn.accept();
                    }
                    Event::CreateFile(path, _) => {
                        files += 1;
                        assert!(safe(&path), "{path}");
                    }
                    Event::CreateDir(path) => assert!(safe(&path), "{path}"),
                    Event::UploadComplete => conn.finish_upload(Ok(())),
                    _ => {}
                }
            }
            if rng.below(50) == 0 {
                conn.timeout();
            }
        }
        conn.receive_eof();
        while conn.poll().is_some() {
            steps += 1;
            assert!(steps < 1_000_000, "the receiver loops");
        }
    }
    // Mutated conversations reach the user's prompt and the files of an upload, not only the first checks.
    assert!(asks > 100 && files > 40, "asks {asks}, files {files}");
}
