// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The transfer's data: limits, what a sender announces, how a transfer ends, the errors, and the checks an
//! announcement goes through before the user sees it.

use super::*;

/// Upper bounds applied to an offer. The defaults are wide enough for a phone's
/// long videos; the disk is guarded by the free-space check on each file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_files: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        const GIB: u64 = 1 << 30;
        Self { max_files: 10_000, max_file_bytes: 64 * GIB, max_total_bytes: 128 * GIB }
    }
}

/// Time limits. The defaults suit real use; tests shorten them.
#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    /// How long the user has to answer an offer.
    pub offer: Duration,
    /// Longest wait for the next piece of data of an accepted transfer. The adapters apply it, since they are
    /// the ones waiting on the network: a sender that only keeps the connection alive, and sends nothing,
    /// fails the transfer. See [`Transfer::chunk_timeout`].
    pub chunk: Duration,
    /// Longest time an accepted transfer may show no activity at all.
    pub session_idle: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self { offer: Duration::from_secs(60), chunk: Duration::from_secs(30), session_idle: Duration::from_secs(120) }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Receive, and put the files in the download folder.
    Accept,
    /// Receive now, and let the user say later where the files go: they stay in the private folder until the
    /// destination is chosen (see [`Transfer::set_destination`]), for a limited time.
    AcceptThenChoose,
    Reject,
}

/// Who is sending. Everything here is claimed by the sender and unauthenticated: show it as plain
/// text, never act on it; `key` alone was proved, and only as the same key as before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sender {
    pub name: String,
    pub model: Option<String>,
    /// What kind of device it says it is: "phone", "tablet" or "computer"; none when it does not say. The user is
    /// told where to compare the code with it.
    pub kind: Option<&'static str>,
    /// A stable identifier chosen by the protocol (a fingerprint, an endpoint id). Informational.
    pub id: String,
    pub address: Option<IpAddr>,
    /// The address of its Bluetooth adapter, when it connected over Bluetooth classic; the system says it.
    pub bluetooth: Option<u64>,
    /// The SHA-256 of the certificate the sender proved it holds the key of, in lowercase hex (AirDrop's TLS);
    /// none when the protocol gives none (Quick Share) or the sender showed none. The same key means the same
    /// device as before, not a device known to be who its name says.
    pub key: Option<String>,
}

/// A file the sender wants to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSpec {
    /// Unique within the offer. Never used as a path.
    pub id: String,
    /// The sender's name for the file, for display only; what is written to disk is decided by
    /// `inbox`.
    pub name: String,
    pub size: u64,
    pub mime: String,
    /// Hex SHA-256 of the content. When present it is verified.
    pub sha256: Option<String>,
    /// The folder the sender keeps the file in, relative to what it shares (`Photos/2024`), for display; the
    /// folder created on disk is decided by `inbox`. None for a file on its own.
    pub folder: Option<String>,
}

/// What carries a transfer's data. A transfer that starts over Bluetooth may move to the local network on the way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Medium {
    /// Bluetooth classic (RFCOMM).
    Bluetooth,
    /// A Bluetooth LE connection.
    Ble,
    /// TCP on the local network, over Wi-Fi or a cable alike.
    WifiLan,
    /// Apple's peer-to-peer Wi-Fi (AWDL), through a USB stick the radio service drives: AirDrop.
    Awdl,
}

impl Medium {
    /// The name used on the IPC wire.
    pub fn name(self) -> &'static str {
        match self {
            Self::Bluetooth => "bluetooth",
            Self::Ble => "ble",
            Self::WifiLan => "wifiLan",
            Self::Awdl => "awdl",
        }
    }
}

/// What a piece of text is, as the sender says. The sender's word only: a "link" is shown and may be offered
/// to be opened, never opened by us.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextKind {
    Text,
    Url,
    Address,
    Phone,
}

impl TextKind {
    /// The name used on the IPC wire.
    pub fn name(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Url => "url",
            Self::Address => "address",
            Self::Phone => "phone",
        }
    }
}

/// A text the sender wants to send: a note, a link, an address, a phone number. Its content arrives only
/// after the user accepted, is held in memory and is never written to disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextSpec {
    /// Unique within the offer.
    pub id: String,
    pub kind: TextKind,
    /// What the sender calls it, for display only.
    pub title: String,
    /// The announced size in bytes; the content must match it exactly.
    pub size: u64,
    /// The sender says it is a secret (a password, say): the user interface should keep it out of lists and
    /// histories.
    pub sensitive: bool,
}

/// A text that arrived. The content is left out of `Debug` so that a log line cannot leak a password.
#[derive(Clone, PartialEq, Eq)]
pub struct ReceivedText {
    pub spec: TextSpec,
    pub text: String,
}

impl fmt::Debug for ReceivedText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceivedText")
            .field("spec", &self.spec)
            .field("text", &format_args!("<{} bytes>", self.text.len()))
            .finish()
    }
}

/// What the user is asked about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// Identifies the transfer from now on, also in the events.
    pub transfer_id: String,
    pub sender: Sender,
    /// Sorted by name, then id.
    pub files: Vec<FileSpec>,
    /// In the order the sender gave them.
    pub texts: Vec<TextSpec>,
    pub total_bytes: u64,
    /// A short code the user compares with the sender's screen, when the protocol has one.
    pub verification_code: Option<String>,
}

/// A received file where it was stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedFile {
    pub path: PathBuf,
    /// The modification time the sender gave the file and that it now carries; none if the sender gave none or it
    /// could not be set.
    pub modified: Option<SystemTime>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Every file arrived intact; these are the files as stored.
    Completed {
        saved: Vec<SavedFile>,
    },
    Rejected,
    /// The user accepted, but the download folder's volume has no room for the offer: it was refused instead,
    /// before anything was stored.
    NotEnoughSpace,
    Cancelled,
    Failed(String),
}

/// Why something was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferError {
    /// The sender announced no files.
    NothingToTransfer,
    Invalid(String),
    TooLarge(String),
    /// The user said no, did not answer in time, or nobody is listening for offers.
    Rejected,
    /// The sender withdrew the offer before the user answered.
    Withdrawn,
    /// Another transfer is in progress.
    Busy,
    /// The download folder's volume has no room for the offer.
    NotEnoughSpace,
    /// No such file in this transfer.
    UnknownFile,
    /// The transfer is closed, or this file was already started.
    Conflict,
    ChecksumMismatch,
    /// Raised by adapters that wait on the network.
    Timeout,
    Io(String),
}

impl fmt::Display for TransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NothingToTransfer => f.write_str("there is nothing to transfer"),
            Self::Invalid(reason) | Self::TooLarge(reason) | Self::Io(reason) => f.write_str(reason),
            Self::Rejected => f.write_str("the transfer was rejected"),
            Self::Withdrawn => f.write_str("the sender withdrew the offer"),
            Self::Busy => f.write_str("another transfer is in progress"),
            Self::NotEnoughSpace => f.write_str("there is not enough free space for the transfer"),
            Self::UnknownFile => f.write_str("no such file in this transfer"),
            Self::Conflict => f.write_str("the transfer is closed or the file was already started"),
            Self::ChecksumMismatch => f.write_str("the file does not match its announced checksum"),
            Self::Timeout => f.write_str("timed out waiting for data"),
        }
    }
}

impl std::error::Error for TransferError {}

pub fn io_error(error: impl fmt::Display) -> TransferError {
    TransferError::Io(error.to_string())
}

/// `bytes` random bytes as lower-case hex, for ids and secrets.
pub fn random_hex(bytes: usize) -> Result<String, TransferError> {
    let mut buffer = vec![0u8; bytes];
    getrandom::fill(&mut buffer).map_err(|e| io_error(format!("no secure randomness available: {e}")))?;
    Ok(hex::encode_lower(&buffer))
}

/// Validates the announced files and indexes them by id.
///
/// Adapters validate their own wire messages too (their text fields, their formats); this is the
/// check every adapter shares, and it does not trust them to have made it.
pub(super) fn validate_files(
    files: Vec<FileSpec>,
    limits: &Limits,
) -> Result<HashMap<String, FileSpec>, TransferError> {
    if files.is_empty() {
        return Err(TransferError::NothingToTransfer);
    }
    if files.len() > limits.max_files {
        return Err(TransferError::TooLarge(format!("more than {} files", limits.max_files)));
    }

    let mut indexed = HashMap::with_capacity(files.len());
    let mut total: u64 = 0;
    for mut file in files {
        let id_chars = file.id.chars().count();
        if id_chars == 0 || id_chars > MAX_FILE_ID_CHARS {
            return Err(TransferError::Invalid("a file id must be 1 to 128 characters".into()));
        }
        let name_chars = file.name.chars().count();
        if name_chars == 0 || name_chars > MAX_FILE_NAME_CHARS {
            return Err(TransferError::Invalid("a file name must be 1 to 1024 characters".into()));
        }
        if file.mime.chars().count() > MAX_MIME_CHARS {
            return Err(TransferError::Invalid("a file type is too long".into()));
        }
        if file.size > limits.max_file_bytes {
            return Err(TransferError::TooLarge("a file is larger than the allowed maximum".into()));
        }
        if let Some(digest) = &file.sha256 {
            if !hex::is_hex_of_length(digest, SHA256_HEX_CHARS) {
                return Err(TransferError::Invalid("sha256 must be 64 hexadecimal characters".into()));
            }
        }
        // `checked_add` because the sizes are sender-controlled and may be chosen to overflow.
        total = match total.checked_add(file.size) {
            Some(sum) if sum <= limits.max_total_bytes => sum,
            _ => return Err(TransferError::TooLarge("the transfer is larger than the allowed total".into())),
        };
        // The name is shown to the user and becomes, sanitised further, the name on disk: both start from the
        // cleaned one, so that what is saved is what was shown.
        file.name = peer_text::clean(&file.name, MAX_FILE_NAME_CHARS);
        if file.name.is_empty() {
            file.name = UNNAMED_FILE.to_string();
        }
        file.folder =
            file.folder.map(|folder| peer_text::clean(&folder, MAX_FOLDER_CHARS)).filter(|folder| !folder.is_empty());
        if indexed.insert(file.id.clone(), file).is_some() {
            return Err(TransferError::Invalid("two files share the same id".into()));
        }
    }
    Ok(indexed)
}

/// Validates the announced texts and cleans their titles. Their ids must differ, since the content is matched to
/// the announcement by id.
pub(super) fn validate_texts(mut texts: Vec<TextSpec>) -> Result<Vec<TextSpec>, TransferError> {
    if texts.len() > MAX_TEXTS {
        return Err(TransferError::TooLarge(format!("more than {MAX_TEXTS} texts")));
    }
    let mut seen = std::collections::HashSet::with_capacity(texts.len());
    for text in &texts {
        let id_chars = text.id.chars().count();
        if id_chars == 0 || id_chars > MAX_FILE_ID_CHARS {
            return Err(TransferError::Invalid("a text id must be 1 to 128 characters".into()));
        }
        if text.title.chars().count() > MAX_TEXT_TITLE_CHARS {
            return Err(TransferError::Invalid("a text title is too long".into()));
        }
        if text.size == 0 {
            return Err(TransferError::Invalid("an empty text".into()));
        }
        if text.size > MAX_TEXT_BYTES {
            return Err(TransferError::TooLarge("a text is larger than the allowed maximum".into()));
        }
        if !seen.insert(text.id.as_str()) {
            return Err(TransferError::Invalid("two texts share the same id".into()));
        }
    }
    for text in &mut texts {
        text.title = peer_text::clean(&text.title, MAX_TEXT_TITLE_CHARS);
    }
    Ok(texts)
}

/// What the sender says about itself, cleaned for display.
pub(super) fn clean_sender(sender: Sender) -> Sender {
    Sender {
        name: peer_text::clean(&sender.name, MAX_SENDER_NAME_CHARS),
        model: sender.model.map(|model| peer_text::clean(&model, MAX_SENDER_NAME_CHARS)),
        kind: sender.kind,
        id: peer_text::clean(&sender.id, MAX_SENDER_ID_CHARS),
        address: sender.address,
        bluetooth: sender.bluetooth,
        key: sender.key,
    }
}

pub(super) fn build_offer(
    transfer_id: &str,
    sender: Sender,
    specs: &HashMap<String, FileSpec>,
    texts: &[TextSpec],
    verification_code: Option<String>,
) -> Offer {
    let sender = clean_sender(sender);
    let mut files: Vec<FileSpec> = specs.values().cloned().collect();
    files.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
    // Cannot overflow: `validate_files` already checked the total against the limit.
    let total_bytes = files.iter().map(|file| file.size).sum();
    Offer { transfer_id: transfer_id.to_string(), sender, files, texts: texts.to_vec(), total_bytes, verification_code }
}
