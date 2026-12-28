// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The core as the host of frankini-airdrop's receiver: an `/Ask` becomes a
//! streamed offer of the [`Coordinator`], so the user is asked as for Quick Share and nothing is stored before the yes;
//! each file of the upload goes through a [`FileSink`], so `inbox` decides the name on disk, keeps it in the private
//! staging folder until everything is in, never overwrites, and marks it as downloaded. Links come as texts.

use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use frankini_airdrop::receive::{self, Accepted, Asked, Host, IncomingFile, ReceiveStep};
use prost::bytes::Bytes;
use sha2::{Digest, Sha256};

use crate::transfer::{
    Coordinator, FileSink, FileSpec, Limits, Medium, Sender, TextKind, TextSpec, Transfer, MAX_TEXT_BYTES,
};

/// The longest file type (a UTI) shown.
const MAX_TYPE_CHARS: usize = 255;

/// Receives into the coordinator; `say`, when given, hears each step of the receiver for the run's log (the steps
/// name no sender).
pub struct CoreHost {
    pub coordinator: Arc<Coordinator>,
    pub say: Option<Arc<dyn Fn(String) + Send + Sync>>,
}

/// An offer the user accepted.
pub struct Received(Arc<Transfer>);

/// The receiver's archive limits from the coordinator's: a sender is stopped by whichever comes first.
pub fn limits(limits: &Limits) -> receive::Limits {
    receive::Limits {
        max_files: u32::try_from(limits.max_files).unwrap_or(u32::MAX),
        max_total_bytes: limits.max_total_bytes,
    }
}

/// What the user is asked about: the sender, the items it lists (sizes where it gave them; a folder is one item, of
/// size 0) and the links. `None` for a link the coordinator would not take as a text.
pub fn offer_of(asked: Asked) -> Option<(Sender, Vec<FileSpec>, Vec<TextSpec>)> {
    let kind = match frankini_airdrop::send::kind_of(asked.sender_model.as_deref()) {
        "unknown" => None,
        kind => Some(kind),
    };
    let sender = Sender {
        name: asked.sender_name,
        model: asked.sender_model,
        kind,
        id: asked.sender_id,
        address: Some(IpAddr::V6(asked.peer)),
        bluetooth: None,
        key: asked.sender_certificate.map(|der| crate::hex::encode_lower(&Sha256::digest(der))),
    };
    let files = asked
        .items
        .into_iter()
        .enumerate()
        .map(|(i, item)| FileSpec {
            id: format!("item-{i}"),
            name: item.name,
            size: item.size.unwrap_or(0),
            mime: item.kind.chars().take(MAX_TYPE_CHARS).collect(),
            sha256: None,
            folder: None,
        })
        .collect();
    let texts = asked
        .links
        .into_iter()
        .enumerate()
        .map(|(i, url)| {
            (!url.is_empty() && url.len() as u64 <= MAX_TEXT_BYTES).then(|| TextSpec {
                id: format!("url-{i}"),
                kind: TextKind::Url,
                size: url.len() as u64,
                title: url,
                sensitive: false,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some((sender, files, texts))
}

impl Host for CoreHost {
    type Accepted = Received;

    fn ask(&self, asked: Asked) -> impl Future<Output = Option<Arc<Received>>> + Send {
        let coordinator = self.coordinator.clone();
        async move {
            let (sender, files, texts) = offer_of(asked)?;
            // Dropping this future (the sender withdrew its /Ask) ends the offer as failed, once.
            coordinator.offer_stream(sender, files, texts, None).await.ok().map(|transfer| Arc::new(Received(transfer)))
        }
    }

    fn step(&self, step: ReceiveStep) {
        if let Some(say) = &self.say {
            say(format!("AirDrop receive: {step}"));
        }
    }
}

impl Accepted for Received {
    type File = FileSink;

    async fn upload_started(&self) {
        self.0.report_medium(Medium::Awdl, None).await;
    }

    async fn link(&self, index: usize, url: String) -> Result<(), ()> {
        self.0.text_received(&format!("url-{index}"), url.into_bytes()).await.map_err(drop)
    }

    async fn file(&self, name: &str, folder: Option<&str>, modified: Option<SystemTime>) -> Result<FileSink, ()> {
        let mut sink = self.0.stream_file(name, folder).await.map_err(drop)?;
        // The sender's date, as a Mac keeps it: the saved file is given it when it is moved into place.
        if let Some(time) = modified {
            sink.set_modified(time);
        }
        Ok(sink)
    }

    async fn end(&self) -> Result<(), String> {
        self.0.end_stream().await.map_err(|e| e.to_string())
    }

    async fn fail(&self, reason: String) {
        self.0.fail(reason).await;
    }

    fn is_open(&self) -> bool {
        self.0.is_open()
    }

    fn data_timeout(&self) -> Duration {
        self.0.chunk_timeout()
    }
}

impl IncomingFile for FileSink {
    // Any error has already failed the transfer.
    async fn write(&mut self, data: Vec<u8>) -> Result<(), ()> {
        self.write_owned(Bytes::from(data)).await.map_err(drop)
    }

    async fn finish(self) -> Result<(), ()> {
        FileSink::finish(self).await.map_err(drop)
    }
}

#[cfg(test)]
mod tests;
