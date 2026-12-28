// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};

use super::*;
use crate::fake::FakeHardware;
use crate::hardware::MemoryStore;
use crate::protocol::Refused;

struct Client {
    read: BufReader<ReadHalf<DuplexStream>>,
    write: WriteHalf<DuplexStream>,
}

impl Client {
    async fn send(&mut self, line: &str) {
        self.write.write_all(line.as_bytes()).await.unwrap();
        self.write.write_all(b"\n").await.unwrap();
    }

    /// The next message, or `None` when the service closed the connection.
    async fn next(&mut self) -> Option<Value> {
        let line = tokio::time::timeout(Duration::from_secs(5), read_line(&mut self.read, 1 << 20))
            .await
            .expect("an answer in time");
        line.ok().flatten().map(|l| serde_json::from_str(&l).unwrap())
    }

    /// The response to `id`, skipping events.
    async fn response(&mut self, id: u64) -> Value {
        loop {
            let message = self.next().await.expect("the connection is open");
            if message["kind"] == "response" && message["id"] == id {
                return message;
            }
        }
    }
}

fn start() -> (Client, Arc<Radio>, tokio::sync::oneshot::Sender<()>) {
    start_as(true)
}

/// A client of the console's session (`may_change`), or of another one.
fn start_as(may_change: bool) -> (Client, Arc<Radio>, tokio::sync::oneshot::Sender<()>) {
    let radio = Radio::new(Arc::new(FakeHardware::with_one_stick()), Box::new(MemoryStore::default()));
    let (ours, theirs) = tokio::io::duplex(256 * 1024);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(serve(theirs, radio.clone(), Box::new(move || may_change), async move {
        let _ = stopped.await;
    }));
    let (read, write) = tokio::io::split(ours);
    (Client { read: BufReader::new(read), write }, radio, stop)
}

#[tokio::test]
async fn hello_comes_first_then_answers() {
    let (mut client, _radio, _stop) = start();
    let hello = client.next().await.unwrap();
    assert_eq!(hello["event"], "hello");
    assert_eq!(hello["data"]["protocol"], 1);
    assert_eq!(hello["data"]["backend"], "fake");

    client.send(r#"{"kind":"request","id":1,"method":"adapters.list"}"#).await;
    let answer = client.response(1).await;
    assert_eq!(answer["ok"], true);
    let id = answer["result"]["adapters"][0]["id"].as_str().unwrap().to_string();

    client.send(&format!(r#"{{"kind":"request","id":2,"method":"adapters.take","params":{{"id":"{id}"}}}}"#)).await;
    // The change comes as an event too, before or after the response (they travel on separate paths).
    let (mut changed, mut answered) = (false, false);
    while !(changed && answered) {
        let message = client.next().await.unwrap();
        if message["event"] == "adapters.changed" {
            assert_eq!(message["data"]["adapters"][0]["state"], "ours");
            changed = true;
        }
        if message["kind"] == "response" {
            assert_eq!(message["id"], 2);
            assert_eq!(message["result"]["adapters"][0]["state"], "ours");
            answered = true;
        }
    }

    client.send(r#"{"kind":"request","id":3,"method":"adapters.wipe"}"#).await;
    assert_eq!(client.response(3).await["error"]["code"], "unknownMethod");
    client.send(r#"{"kind":"request","id":4,"method":"awdl.start","params":{"channel":13}}"#).await;
    assert_eq!(client.response(4).await["error"]["code"], "invalidRequest");
}

#[tokio::test]
async fn a_client_away_from_the_console_may_look_but_not_change() {
    let (mut client, radio, _stop) = start_as(false);
    client.next().await.unwrap();
    client.send(r#"{"kind":"request","id":1,"method":"adapters.list"}"#).await;
    let answer = client.response(1).await;
    assert_eq!(answer["ok"], true);
    let id = answer["result"]["adapters"][0]["id"].as_str().unwrap().to_string();
    client.send(&format!(r#"{{"kind":"request","id":2,"method":"adapters.take","params":{{"id":"{id}"}}}}"#)).await;
    assert_eq!(client.response(2).await["error"]["code"], "forbidden");
    client.send(r#"{"kind":"request","id":3,"method":"awdl.start"}"#).await;
    assert_eq!(client.response(3).await["error"]["code"], "forbidden");
    assert_eq!(radio.adapters()[0].state, crate::protocol::AdapterState::Free);
}

#[tokio::test]
async fn the_peers_and_the_log_are_for_the_console_s_clients_only() {
    for at_console in [true, false] {
        let (mut client, radio, _stop) = start_as(at_console);
        client.next().await.unwrap();
        for (id, method) in [(1, "awdl.peers"), (2, "log.recent")] {
            client.send(&format!(r#"{{"kind":"request","id":{id},"method":"{method}"}}"#)).await;
            let answer = client.response(id).await;
            assert_eq!(answer["ok"], at_console, "{method}: {answer}");
            if !at_console {
                assert_eq!(answer["error"]["code"], "forbidden");
            }
        }
        // A log line, then a change every client hears: events come in order, so the log line, if it is for this
        // client, comes first.
        radio.log(crate::protocol::Level::Info, "a line");
        let id = crate::protocol::AdapterId::parse(&radio.adapters()[0].id).unwrap();
        radio.take(&id).await.unwrap();
        let mut heard_log = false;
        loop {
            let message = client.next().await.unwrap();
            if message["kind"] == "event" && message["event"] == "log" {
                heard_log = true;
            }
            if message["kind"] == "event" && message["event"] == "adapters.changed" {
                break;
            }
        }
        assert_eq!(heard_log, at_console);
    }
}

#[tokio::test]
async fn a_line_past_the_limit_ends_the_connection() {
    let (mut client, _radio, _stop) = start();
    client.next().await.unwrap();
    let long =
        format!(r#"{{"kind":"request","id":1,"method":"adapters.list","params":{{"x":"{}"}}}}"#, "a".repeat(MAX_LINE));
    let _ = client.write.write_all(long.as_bytes()).await;
    let _ = client.write.write_all(b"\n").await;
    loop {
        if client.next().await.is_none() {
            break;
        }
    }
}

#[tokio::test]
async fn invalid_utf8_ends_the_connection() {
    let (mut client, _radio, _stop) = start();
    client.next().await.unwrap();
    client.write.write_all(b"{\"kind\":\xff}\n").await.unwrap();
    while client.next().await.is_some() {}
}

#[tokio::test]
async fn a_flood_is_rate_limited() {
    let (mut client, _radio, _stop) = start();
    client.next().await.unwrap();
    for id in 1..=60u64 {
        client.send(&format!(r#"{{"kind":"request","id":{id},"method":"awdl.status"}}"#)).await;
    }
    let mut limited = 0;
    for id in 1..=60u64 {
        if client.response(id).await["error"]["code"] == "rateLimited" {
            limited += 1;
        }
    }
    assert!(limited >= 30, "{limited} refused");
}

#[tokio::test]
async fn stopping_the_service_ends_the_conversation() {
    let (mut client, _radio, stop) = start();
    client.next().await.unwrap();
    stop.send(()).unwrap();
    while client.next().await.is_some() {}
}

#[test]
fn the_bucket_refills_over_time() {
    let start = Instant::now();
    let mut bucket = Bucket::new();
    let allowed = (0..100).filter(|_| bucket.allow_at(start)).count();
    assert_eq!(allowed, BURST as usize);
    assert!(!bucket.allow_at(start));
    assert!(bucket.allow_at(start + Duration::from_millis(150)));
}

/// A small deterministic generator, so that a failing case can be replayed.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

const SEEDS: &[&str] = &[
    r#"{"kind":"request","id":1,"method":"adapters.list"}"#,
    r#"{"kind":"request","id":2,"method":"adapters.take","params":{"id":"a-0123456789abcdef"}}"#,
    r#"{"kind":"request","id":3,"method":"awdl.start","params":{"channel":44}}"#,
    r#"{"kind":"request","id":4,"method":"debug.peers","params":{"count":3}}"#,
    r#"{"kind":"request","id":5,"method":"debug.plug","params":{"model":"tx10ub"}}"#,
];

/// Mutates a valid request: flips, inserts, deletes and duplicates bytes, and splices in JSON tokens.
fn mutate(rng: &mut XorShift, seed: &str) -> Vec<u8> {
    const TOKENS: &[&str] = &[
        "{",
        "}",
        "[",
        "]",
        "\"",
        ":",
        ",",
        "null",
        "true",
        "-1",
        "1e999",
        "\\u0000",
        "\u{feff}",
        "\"id\"",
        "\"params\"",
    ];
    let mut bytes = seed.as_bytes().to_vec();
    for _ in 0..=rng.below(6) {
        let at = rng.below(bytes.len() + 1);
        match rng.below(5) {
            0 if at < bytes.len() => bytes[at] ^= 1 << rng.below(8),
            1 => bytes.insert(at, rng.next() as u8),
            2 if at < bytes.len() => {
                bytes.remove(at);
            }
            3 => {
                let token = TOKENS[rng.below(TOKENS.len())];
                bytes.splice(at..at, token.bytes());
            }
            _ => {
                let end = (at + rng.below(16)).min(bytes.len());
                let copy = bytes[at..end].to_vec();
                bytes.splice(at..at, copy);
            }
        }
    }
    bytes
}

#[test]
fn the_parser_survives_mutated_and_random_input() {
    let mut rng = XorShift(0x9e37_79b9_7f4a_7c15);
    let mut accepted = 0;
    for round in 0..20_000 {
        let bytes = if round % 4 == 0 {
            (0..rng.below(300)).map(|_| rng.next() as u8).collect()
        } else {
            let seed = SEEDS[rng.below(SEEDS.len())];
            mutate(&mut rng, seed)
        };
        let Ok(text) = String::from_utf8(bytes) else { continue };
        match parse_request(&text) {
            Ok(request) => {
                accepted += 1;
                // Whatever parses is within the schema.
                assert!(request.id <= protocol::MAX_ID);
                if let Call::AwdlStart { channel } = request.call {
                    assert!(channel.is_none_or(|channel| protocol::AWDL_CHANNELS.contains(&channel)));
                }
            }
            Err(Refused { id, .. }) => assert!(id.is_none_or(|id| id <= protocol::MAX_ID)),
        }
    }
    assert!(accepted > 0, "some mutations stay valid");
}

#[tokio::test]
async fn the_session_survives_mutated_input() {
    let (mut client, radio, _stop) = start();
    client.next().await.unwrap();
    let mut rng = XorShift(0x2545_f491_4f6c_dd1d);
    let mut sent = 0;
    while sent < 15 {
        let seed = SEEDS[rng.below(SEEDS.len())];
        let bytes = mutate(&mut rng, seed);
        // Invalid UTF-8 or a newline inside would end the line or the conversation on purpose; those cases are the
        // framing tests'.
        if std::str::from_utf8(&bytes).is_err() || bytes.contains(&b'\n') {
            continue;
        }
        client.write.write_all(&bytes).await.unwrap();
        client.write.write_all(b"\n").await.unwrap();
        sent += 1;
    }
    // Still serving: a known request still gets its answer, and the state is consistent.
    client.send(r#"{"kind":"request","id":424242,"method":"adapters.list"}"#).await;
    assert_eq!(client.response(424242).await["ok"], true);
    assert!(!radio.adapters().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_waiting_its_turn_holds_up_none_of_the_client_s_other_requests() {
    let fake = Arc::new(FakeHardware::with_one_stick());
    fake.slow_binds(Duration::from_millis(800));
    let radio = Radio::new(fake.clone(), Box::new(MemoryStore::default()));
    let (ours, theirs) = tokio::io::duplex(256 * 1024);
    let (_stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(serve(theirs, radio.clone(), Box::new(|| true), async move {
        let _ = stopped.await;
    }));
    let (read, write) = tokio::io::split(ours);
    let mut client = Client { read: BufReader::new(read), write };
    let _hello = client.next().await;
    let id = radio.adapters()[0].id.clone();
    // A take that takes long, then a read: the read is answered first, while the take still runs.
    client.send(&format!(r#"{{"kind":"request","id":1,"method":"adapters.take","params":{{"id":"{id}"}}}}"#)).await;
    client.send(r#"{"kind":"request","id":2,"method":"adapters.list"}"#).await;
    let mut order = Vec::new();
    while order.len() < 2 {
        let message = client.next().await.unwrap();
        if message["kind"] == "response" {
            assert_eq!(message["ok"], true, "{message}");
            order.push(message["id"].as_u64().unwrap());
        }
    }
    assert_eq!(order, [2, 1]);
}

#[test]
fn the_requests_that_wait_their_turn_are_the_changes() {
    use crate::protocol::AdapterId;
    let id = AdapterId::parse("a-0123456789abcdef").unwrap();
    for call in [
        Call::AdaptersTake(id.clone()),
        Call::AdaptersRelease(id),
        Call::AwdlStart { channel: None },
        Call::AwdlStop,
        Call::BleClose,
        Call::WlanStop,
        Call::HotspotClose,
    ] {
        assert!(waits_its_turn(&call), "{call:?}");
    }
    for call in [Call::AdaptersList, Call::AwdlStatus, Call::BleStatus, Call::LogRecent, Call::BleScan { on: true }] {
        assert!(!waits_its_turn(&call), "{call:?}");
    }
}

/// A connection to `radio`, the core's (`core`) or another program's, both of the console's session.
fn connect_to(radio: &Arc<Radio>, core: bool) -> (Client, tokio::sync::oneshot::Sender<()>) {
    let (ours, theirs) = tokio::io::duplex(256 * 1024);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(serve_client(theirs, radio.clone(), Box::new(|| true), core, async move {
        let _ = stopped.await;
    }));
    let (read, write) = tokio::io::split(ours);
    (Client { read: BufReader::new(read), write }, stop)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_of_a_client_that_left_records_nothing_for_it() {
    let fake = Arc::new(FakeHardware::with_one_stick());
    fake.slow_binds(Duration::from_millis(800));
    let radio = Radio::new(fake.clone(), Box::new(MemoryStore::default()));
    let id = radio.adapters()[0].id.clone();
    let (mut app, _app_stop) = connect_to(&radio, false);
    let (mut core, core_stop) = connect_to(&radio, true);
    let _ = app.next().await;
    let _ = core.next().await;
    // The app's slow take holds the change lock; the core asks for AWDL and the hotspot behind it, then goes.
    app.send(&format!(r#"{{"kind":"request","id":1,"method":"adapters.take","params":{{"id":"{id}"}}}}"#)).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    core.send(r#"{"kind":"request","id":1,"method":"awdl.start","params":{"channel":44}}"#).await;
    core.send(r#"{"kind":"request","id":2,"method":"hotspot.open","params":{"address":"192.168.137.1"}}"#).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(core_stop);
    assert_eq!(app.response(1).await["ok"], true);
    // A change of the app's own after the core's: by its answer, the core's change has run its turn.
    app.send(r#"{"kind":"request","id":2,"method":"hotspot.close"}"#).await;
    assert_eq!(app.response(2).await["ok"], true);
    // Nothing is left owned by the core that went: AWDL off, no hotspot rule.
    assert_eq!(radio.awdl_status().state, crate::protocol::AwdlState::Off);
    assert_eq!(fake.hotspot(), None);
    assert!(fake.awdl_instance().is_none());
}
