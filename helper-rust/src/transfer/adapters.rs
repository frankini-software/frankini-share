// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! What a protocol adapter drives once an offer is accepted: one [`FileSink`] per file.

use super::*;

/// Receives the bytes of one file. Enforces the announced size, computes and verifies the checksum,
/// and fails the whole transfer on any error.
///
/// The writes, and the hashing when a checksum was announced, run on a blocking thread: the runtime that serves
/// the network has few threads, and a slow disk must not stall it.
///
/// If a sink is dropped before [`FileSink::finish`] (the connection went away), the transfer is
/// failed as well.
pub struct FileSink {
    transfer: Arc<Transfer>,
    spec: FileSpec,
    staged: Option<StagedFile>,
    /// Away on the blocking thread while a write runs; none after an error.
    writer: Option<BufWriter<File>>,
    /// Only when the sender announced a checksum.
    hasher: Option<Sha256>,
    received: u64,
    /// The file must have exactly the announced size; otherwise the size is only a bound (a streamed file).
    exact: bool,
    /// True until the sink is finished or aborted.
    armed: bool,
}

impl FileSink {
    /// The sink of `spec`, writing to the staged file through `writer` (a duplicate handle of it).
    pub(super) fn new(transfer: Arc<Transfer>, spec: FileSpec, staged: StagedFile, writer: File, exact: bool) -> Self {
        FileSink {
            transfer,
            hasher: spec.sha256.is_some().then(Sha256::new),
            spec,
            staged: Some(staged),
            writer: Some(BufWriter::with_capacity(WRITE_BUFFER_BYTES, writer)),
            received: 0,
            exact,
            armed: true,
        }
    }

    /// Stores the file, when the transfer completes, in the folder `raw` (the sender's words) under the destination
    /// instead of the one the announcement gave. See [`inbox::StagedFile::place_in`].
    pub fn set_folder(&mut self, raw: &str) {
        if let Some(staged) = self.staged.as_mut() {
            staged.place_in(raw);
        }
    }

    /// The modification time the stored file is to carry, as the sender gave it.
    pub fn set_modified(&mut self, time: SystemTime) {
        if let Some(staged) = self.staged.as_mut() {
            staged.set_modified(time);
        }
    }

    /// Appends a piece of the file. Any error has already failed the transfer when it returns.
    #[cfg(test)]
    pub async fn write(&mut self, data: &[u8]) -> Result<(), TransferError> {
        self.write_owned(Bytes::copy_from_slice(data)).await
    }

    /// Like [`FileSink::write`], with the piece handed over, so that it is written without a copy.
    pub async fn write_owned(&mut self, data: Bytes) -> Result<(), TransferError> {
        if !self.transfer.is_open() {
            return Err(self.give_up(TransferError::Conflict).await);
        }
        let length = data.len() as u64;
        self.received = match self.received.checked_add(length) {
            Some(total) if total <= self.spec.size => total,
            _ => return Err(self.give_up(TransferError::Invalid("more data than announced".into())).await),
        };
        let Some(mut writer) = self.writer.take() else { return Err(self.give_up(TransferError::Conflict).await) };
        let mut hasher = self.hasher.take();
        let written = tokio::task::spawn_blocking(move || {
            if let Some(hasher) = hasher.as_mut() {
                hasher.update(&data);
            }
            writer.write_all(&data).map(|()| (writer, hasher))
        })
        .await;
        match written {
            Ok(Ok((writer, hasher))) => {
                self.writer = Some(writer);
                self.hasher = hasher;
            }
            Ok(Err(error)) => return Err(self.give_up(io_error(error)).await),
            Err(error) => return Err(self.give_up(io_error(error)).await),
        }
        self.transfer.note_progress(length, &self.spec.name);
        Ok(())
    }

    /// The whole file has been written: checks its size and checksum, and, if it was the last file,
    /// completes the transfer.
    pub async fn finish(mut self) -> Result<(), TransferError> {
        let Some(mut writer) = self.writer.take() else { return Err(self.give_up(TransferError::Conflict).await) };
        // The duplicate handle closes with the writer; the staged file stays open for the move.
        match tokio::task::spawn_blocking(move || writer.flush().map(|()| writer)).await {
            Ok(Ok(writer)) => {
                // The file goes to the disk now, while the next one arrives, instead of all of them at the end
                // (`Staging::commit_to` syncs again, which then finds little or nothing left to write).
                tokio::task::spawn_blocking(move || {
                    if let Ok(file) = writer.into_inner() {
                        let _ = file.sync_data();
                    }
                });
            }
            Ok(Err(error)) => return Err(self.give_up(io_error(error)).await),
            Err(error) => return Err(self.give_up(io_error(error)).await),
        }
        if self.exact && self.received != self.spec.size {
            return Err(self.give_up(TransferError::Invalid("fewer bytes than announced".into())).await);
        }
        if let (Some(expected), Some(hasher)) = (&self.spec.sha256, self.hasher.take()) {
            let actual = hex::encode_lower(&hasher.finalize());
            if !actual.eq_ignore_ascii_case(expected) {
                return Err(self.give_up(TransferError::ChecksumMismatch).await);
            }
        }
        if !self.transfer.is_open() {
            return Err(self.give_up(TransferError::Conflict).await);
        }

        self.armed = false;
        let Some(staged) = self.staged.take() else { return Err(TransferError::Conflict) };
        if self.transfer.file_received(&self.spec.id, staged, self.received) {
            self.transfer.complete().await;
        }
        Ok(())
    }

    /// Gives up on this file for a reason the adapter found (for example silence on the network).
    /// Fails the transfer and returns the error, for convenience.
    #[cfg(test)]
    pub async fn abort(mut self, error: TransferError) -> TransferError {
        self.give_up(error).await
    }

    async fn give_up(&mut self, error: TransferError) -> TransferError {
        self.armed = false;
        self.transfer.fail(error.to_string()).await;
        error
    }
}

impl Drop for FileSink {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let transfer = Arc::clone(&self.transfer);
        // Ending a transfer is asynchronous; without a runtime (shutdown) there is nothing to do.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                transfer.fail("the sender disconnected during the upload").await;
            });
        }
    }
}
