// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! Where received files land, and how their names are made safe.
//!
//! Every transport treats peers as hostile, so none of them decides a file name or a path on
//! its own: they all go through this module. Rules:
//!
//! - a peer-supplied name is reduced to one harmless file name ([`sanitize_file_name`]);
//! - data is written into a private staging folder and only moved into the download folder
//!   once the whole transfer succeeded;
//! - a received file never overwrites an existing one;
//! - the folder a sender names for a file becomes sub-folders of the destination, each level made
//!   safe like a file name ([`sanitize_folder`]), so that nothing lands outside the destination; its top
//!   level is always a folder the transfer makes, never one that was there before;
//! - a file Windows would act on just because it is shown or opened (a shortcut, a link, a library, a
//!   theme, ...) is kept with `.txt` added ([`sanitize_file_name`]);
//! - on Windows, every file that leaves the staging folder is marked as downloaded from another
//!   computer (the "Mark of the Web"), so that SmartScreen and Office's Protected View treat it as
//!   they treat a download.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use crate::peer_text::is_control_or_invisible;

/// Windows limits a path component to 255 UTF-16 units and the whole path to about 260, so
/// names are kept well below that to leave room for the download folder.
const MAX_NAME_CHARS: usize = 120;
/// A folder level is capped shorter than a file name, since several of them and a file name make one path.
const MAX_FOLDER_CHARS: usize = 64;
/// The deepest folder a sender can make: the levels below are dropped, and their files land at this depth.
pub const MAX_FOLDER_DEPTH: usize = 8;
/// The longest folder a sender can make, its levels and their separators together: the levels past it are dropped, as
/// those past [`MAX_FOLDER_DEPTH`] are. With a file name it keeps the whole path inside the download folder near 220
/// characters, so that it stays within what Windows programs open.
pub const MAX_FOLDER_PATH_CHARS: usize = 96;
/// Longer "extensions" are treated as part of the name, so truncation cannot cut a real one.
const MAX_EXTENSION_CHARS: usize = 16;
const FALLBACK_NAME: &str = "file";
const STAGING_ROOT: &str = ".frankini-share-incoming";
const MAX_TRANSFER_ID_CHARS: usize = 64;
const MAX_UNIQUE_ATTEMPTS: u32 = 10_000;

/// Device names Windows reserves in every directory, with or without an extension.
const RESERVED_DEVICE_NAMES: [&str; 6] = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];

/// Turns whatever a peer calls a file into one safe file name. It never fails: a name with
/// nothing usable left becomes `file`. The peer's original name is for display only.
///
/// - directories and drive prefixes are dropped (both `/` and `\` separate components);
/// - control characters, characters Windows forbids (including `:`, which also blocks NTFS
///   alternate data streams), and invisible direction-override characters are removed;
/// - trailing dots and spaces are trimmed, since Windows silently drops them;
/// - reserved Windows device names (`CON`, `NUL`, `COM1`, ...) get a `_` prefix;
/// - a kind of file Windows acts on by itself ([`ACTIVE_KINDS`], `desktop.ini`, a `.{CLSID}` ending) gets
///   `.txt` added;
/// - the length is capped, keeping a short extension.
///
/// The result is idempotent: sanitising a sanitised name changes nothing.
pub fn sanitize_file_name(raw: &str) -> String {
    let last_component = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = last_component.chars().filter(|&c| !is_unsafe_char(c)).collect();
    let trimmed = without_trailing_blanks(cleaned.trim_start());
    if trimmed.is_empty() {
        return FALLBACK_NAME.to_string();
    }

    let mut name = trimmed.to_string();
    let stem = name.split('.').next().unwrap_or("");
    if is_reserved_device_name(stem) {
        name.insert(0, '_');
    }
    // Checked on the capped name, since capping a long name can bring an extension to its end.
    let mut name = cap_length(name);
    if is_active_kind(&name) {
        name.push_str(".txt");
        name = cap_length(name);
    }
    name
}

/// Kinds of file that Windows acts on as soon as it shows them in a folder or the user opens them, and that can
/// name another computer to reach: a shortcut's target and icon, a link's icon, a library's or a search's
/// location, a theme's pictures, a settings shortcut's command. Explorer reaches such a computer just to draw
/// the icon, which hands the user's Windows sign-in (NTLM) to whoever runs it. A received one is kept with `.txt`
/// added: still there and readable, and inert.
const ACTIVE_KINDS: &[&str] = &[
    "url",
    "website",
    "lnk",
    "scf",
    "library-ms",
    "searchconnector-ms",
    "theme",
    "themepack",
    "desktopthemepack",
    "settingcontent-ms",
];

/// Whether `name` is a file Windows would act on by itself: one of [`ACTIVE_KINDS`]; a `desktop.ini`, which
/// gives the folder around it an icon from anywhere; or a name ending in `.{CLSID}`, which Explorer opens with
/// that class instead of what the rest of the name says.
fn is_active_kind(name: &str) -> bool {
    let lower = folded(name);
    if lower == "desktop.ini" || ends_in_class(&lower) {
        return true;
    }
    // What follows the last dot is the kind also when nothing is before it: Windows opens `.lnk` as it does `a.lnk`.
    lower.rsplit_once('.').is_some_and(|(_, extension)| ACTIVE_KINDS.contains(&extension))
}

/// Whether `name` ends in `.{...}`, the form Explorer reads as a COM class.
fn ends_in_class(name: &str) -> bool {
    name.ends_with('}') && name.contains(".{")
}

/// `name` with every letter that some reading of upper and lower case takes for another written as that one (`ſ` as
/// `s`, the kelvin sign as `k`): Windows compares names without regard to case, by a table of its own.
fn folded(name: &str) -> String {
    name.to_uppercase().to_lowercase()
}

/// `name` without the dots and the white space it ends in: Windows drops dots and spaces there.
fn without_trailing_blanks(name: &str) -> &str {
    name.trim_end_matches(|c: char| c == '.' || c.is_whitespace())
}

/// Turns the folder a peer names for a file (`Photos/2024`, with `/` or `\` between levels) into the levels of
/// a relative folder that stays inside the destination. Each level follows the rules of [`sanitize_file_name`],
/// except that a level with nothing usable left (`..`, `.`, an empty one between two separators, a drive's
/// `C:`) is dropped instead of named `file`; so is everything below [`MAX_FOLDER_DEPTH`]. An empty result means
/// the destination itself.
pub fn sanitize_folder(raw: &str) -> Vec<String> {
    let mut levels: Vec<String> =
        raw.split(['/', '\\']).filter_map(sanitize_folder_level).take(MAX_FOLDER_DEPTH).collect();
    // A folder named like the staging area, at the top of the download folder, would put files in there.
    if let Some(top) = levels.first_mut().filter(|top| top.eq_ignore_ascii_case(STAGING_ROOT)) {
        top.insert(0, '_');
    }
    let kept = levels_within(levels.iter().map(String::as_str));
    levels.truncate(kept);
    levels
}

/// How many of the first `levels` fit [`MAX_FOLDER_PATH_CHARS`] with their separators.
fn levels_within<'a>(levels: impl Iterator<Item = &'a str>) -> usize {
    let mut length = 0;
    let mut kept = 0;
    for level in levels {
        length += level.chars().count() + usize::from(kept > 0);
        if length > MAX_FOLDER_PATH_CHARS {
            break;
        }
        kept += 1;
    }
    kept
}

/// The folder a send announces, if `raw` already is one that [`sanitize_folder`] leaves as it is: relative,
/// with no level that is empty, `.`, `..` or not a safe name, and no deeper than [`MAX_FOLDER_DEPTH`]. The
/// levels are joined with `/`, the separator the protocol uses.
pub fn plain_folder(raw: &str) -> Option<String> {
    let levels: Vec<&str> = raw.split(['/', '\\']).collect();
    if levels.len() > MAX_FOLDER_DEPTH || levels_within(levels.iter().copied()) < levels.len() {
        return None;
    }
    let plain = levels.iter().all(|level| sanitize_folder_level(level).as_deref() == Some(*level));
    plain.then(|| levels.join("/"))
}

/// One level of a folder made safe, or none if nothing usable is left.
fn sanitize_folder_level(raw: &str) -> Option<String> {
    let cleaned: String = raw.chars().filter(|&c| !is_unsafe_char(c)).collect();
    let mut name = without_trailing_blanks(cleaned.trim_start()).to_string();
    if name.is_empty() {
        return None;
    }
    if is_reserved_device_name(name.split('.').next().unwrap_or("")) {
        name.insert(0, '_');
    }
    let capped: String = name.chars().take(MAX_FOLDER_CHARS).collect();
    let mut capped = without_trailing_blanks(&capped).to_string();
    // A folder named `name.{CLSID}` is shown and opened by Explorer as that class, not as a folder.
    if ends_in_class(&capped.to_ascii_lowercase()) {
        capped.pop();
        capped.push_str("}_");
    }
    (!capped.is_empty()).then_some(capped)
}

fn is_unsafe_char(c: char) -> bool {
    is_control_or_invisible(c) || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*')
}

fn is_reserved_device_name(stem: &str) -> bool {
    let stem = stem.trim_end_matches(' ').to_uppercase();
    if RESERVED_DEVICE_NAMES.contains(&stem.as_str()) {
        return true;
    }
    // COM1-COM9 and LPT1-LPT9, including the superscript digits Windows also reserves.
    let mut chars = stem.chars();
    let prefix: String = chars.by_ref().take(3).collect();
    matches!(prefix.as_str(), "COM" | "LPT")
        && matches!(chars.next(), Some('1'..='9' | '¹' | '²' | '³'))
        && chars.next().is_none()
}

fn cap_length(name: String) -> String {
    if name.chars().count() <= MAX_NAME_CHARS {
        return name;
    }
    let (stem, extension) = split_extension(&name);
    let keep = MAX_NAME_CHARS.saturating_sub(extension.chars().count());
    let stem: String = stem.chars().take(keep).collect();
    // Cutting can leave a trailing dot or space, which Windows would drop.
    let stem = without_trailing_blanks(&stem);
    format!("{stem}{extension}")
}

/// Splits `name` into stem and extension (the extension keeps its dot). A leading dot, as in
/// `.gitignore`, is part of the stem, and an over-long "extension" is not one.
fn split_extension(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(dot) if dot > 0 && name[dot..].chars().count() <= MAX_EXTENSION_CHARS + 1 => name.split_at(dot),
        _ => (name, ""),
    }
}

/// Creates a new empty file in `dir` named after `name`, adding ` (1)`, ` (2)`, ... before the
/// extension while the name is taken. Creation is atomic (`create_new`), so two transfers racing
/// for the same name cannot overwrite each other.
///
/// `name` must already be a plain file name, for instance from [`sanitize_file_name`].
fn create_unique(dir: &Path, name: &str) -> io::Result<(File, PathBuf)> {
    if name.is_empty() || name.contains(['/', '\\']) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a plain file name"));
    }
    let (stem, extension) = split_extension(name);
    for attempt in 0..MAX_UNIQUE_ATTEMPTS {
        let candidate = if attempt == 0 { name.to_string() } else { format!("{stem} ({attempt}){extension}") };
        let path = dir.join(candidate);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((file, path)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "too many files with the same name"))
}

/// Makes a new folder `name` in `dir`, or `name (1)`, `name (2)`, ... while the name is taken by anything at all:
/// a folder that is there already is never used.
fn create_unique_dir(dir: &Path, name: &str) -> io::Result<PathBuf> {
    for attempt in 0..MAX_UNIQUE_ATTEMPTS {
        let candidate = if attempt == 0 { name.to_string() } else { format!("{name} ({attempt})") };
        let path = dir.join(candidate);
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "too many folders with the same name"))
}

/// The folder `levels` (from [`sanitize_folder`]) inside `base`, made where it is missing; returns it and the
/// folders this call made, outermost first. Used inside a folder the transfer made, whose content is all its own.
/// A level whose name is taken by something that is not a folder (a file, or a link, which is never followed)
/// becomes `name (1)`, `name (2)`, ... as files do, so the next file of the same folder finds the same place.
fn ensure_folder(base: &Path, levels: &[String]) -> io::Result<(PathBuf, Vec<PathBuf>)> {
    let mut folder = base.to_path_buf();
    let mut created = Vec::new();
    'levels: for level in levels {
        for attempt in 0..MAX_UNIQUE_ATTEMPTS {
            let candidate = if attempt == 0 { level.clone() } else { format!("{level} ({attempt})") };
            let path = folder.join(candidate);
            match fs::create_dir(&path) {
                Ok(()) => {
                    created.push(path.clone());
                    folder = path;
                    continue 'levels;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    if fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir()) {
                        folder = path;
                        continue 'levels;
                    }
                }
                Err(e) => return Err(e),
            }
        }
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, "too many files with the name of a folder"));
    }
    Ok((folder, created))
}

/// Which of the sender's dates a received file is given. The modification time is always set when the sender
/// gave one; the creation time only on request, and only where the system lets a program set it (Windows).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FileDates {
    #[default]
    Modified,
    ModifiedAndCreated,
}

/// Gives the file at `path` the modification time `modified`, and the same creation time if `dates` asks for it.
fn set_dates(path: &Path, modified: SystemTime, dates: FileDates) -> io::Result<()> {
    let times = fs::FileTimes::new().set_modified(modified);
    #[cfg(windows)]
    let times = if dates == FileDates::ModifiedAndCreated {
        use std::os::windows::fs::FileTimesExt;
        times.set_created(modified)
    } else {
        times
    };
    // Elsewhere there is no creation time a program may set.
    #[cfg(not(windows))]
    let _ = dates;
    OpenOptions::new().write(true).open(path)?.set_times(times)
}

/// The user's download folder together with its private staging area.
#[derive(Debug, Clone)]
pub struct Inbox {
    download_dir: PathBuf,
    dates: FileDates,
}

impl Inbox {
    pub fn new(download_dir: PathBuf) -> Self {
        Self { download_dir, dates: FileDates::default() }
    }

    /// The same inbox, giving received files the sender's dates as `dates` says.
    pub fn with_file_dates(self, dates: FileDates) -> Self {
        Self { dates, ..self }
    }

    pub fn download_dir(&self) -> &Path {
        &self.download_dir
    }

    /// Opens a staging folder for one transfer. `transfer_id` is chosen by the helper, but it
    /// becomes a folder name, so anything beyond `A-Z a-z 0-9 _ -` is refused.
    pub fn begin(&self, transfer_id: &str) -> io::Result<Staging> {
        if !is_valid_transfer_id(transfer_id) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid transfer id"));
        }

        let root = self.download_dir.join(STAGING_ROOT);
        create_private_dir(&root, true)?;
        hide(&root);
        // `create_dir` without `all`: an existing folder for this id means the id was reused.
        let dir = root.join(transfer_id);
        create_private_dir(&dir, false)?;
        Ok(Staging { dir, download_dir: self.download_dir.clone(), dates: self.dates, made: Mutex::default() })
    }

    /// Removes the staging folders that a crash or a kill left behind: those of transfers that showed no
    /// activity for `older_than`. Meant for the start-up, before any transfer of this process exists. The
    /// age is what keeps it from touching a transfer that another process is receiving into the same folder.
    pub fn sweep(&self, older_than: Duration) -> Swept {
        self.sweep_at(SystemTime::now(), older_than)
    }

    /// [`Inbox::sweep`] with the current time given, so that tests need not age files.
    fn sweep_at(&self, now: SystemTime, older_than: Duration) -> Swept {
        let mut swept = Swept::default();
        let Ok(entries) = fs::read_dir(self.download_dir.join(STAGING_ROOT)) else { return swept };
        for entry in entries.flatten() {
            // Only what this module makes is touched: a folder named like a transfer id. A file, a link or
            // anything else that someone put there is left alone.
            if !entry.file_name().to_str().is_some_and(is_valid_transfer_id) {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else { continue };
            if !meta.is_dir() || meta.file_type().is_symlink() {
                continue;
            }
            let Some((last_activity, bytes)) = inspect(&path, &meta) else { continue };
            // A time in the future (the clock moved) counts as recent: better to keep than to lose.
            if !now.duration_since(last_activity).is_ok_and(|age| age >= older_than) {
                continue;
            }
            match fs::remove_dir_all(&path) {
                Ok(()) => {
                    swept.folders += 1;
                    swept.bytes += bytes;
                }
                Err(_) => swept.failed += 1,
            }
        }
        swept
    }
}

/// What [`Inbox::sweep`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Swept {
    pub folders: usize,
    pub bytes: u64,
    /// Folders that were old enough but could not be removed (in use, or no permission).
    pub failed: usize,
}

/// The latest change in a staging folder (it or any file directly in it, since writing into a file does not
/// touch the folder) and the bytes the folder holds. None if anything cannot be read: then it is left alone.
fn inspect(dir: &Path, meta: &fs::Metadata) -> Option<(SystemTime, u64)> {
    let mut latest = meta.modified().ok()?;
    let mut bytes = 0;
    for entry in fs::read_dir(dir).ok()? {
        let meta = fs::symlink_metadata(entry.ok()?.path()).ok()?;
        latest = latest.max(meta.modified().ok()?);
        if meta.is_file() {
            bytes += meta.len();
        }
    }
    Some((latest, bytes))
}

/// Whether `id` can be a folder name made by this module: `A-Z a-z 0-9 _ -`, 1 to 64 characters.
fn is_valid_transfer_id(id: &str) -> bool {
    !id.is_empty()
        && id.chars().count() <= MAX_TRANSFER_ID_CHARS
        && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

#[cfg(unix)]
fn create_private_dir(path: &Path, tolerate_existing: bool) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Err(e) if tolerate_existing && e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        other => other,
    }
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path, tolerate_existing: bool) -> io::Result<()> {
    match fs::create_dir(path) {
        Err(e) if tolerate_existing && e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        other => other,
    }
}

/// Marks the staging area hidden, so it does not show up in the user's download folder. A leading dot
/// does that on Unix; on Windows only the hidden attribute does. It is cosmetic, so a failure is ignored.
#[cfg(windows)]
fn hide(path: &Path) {
    use std::os::windows::ffi::OsStrExt;

    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN, FILE_FLAGS_AND_ATTRIBUTES,
        INVALID_FILE_ATTRIBUTES,
    };

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let name = PCWSTR(wide.as_ptr());
    // SAFETY: `name` points at a NUL-terminated UTF-16 string that outlives both calls.
    unsafe {
        let current = GetFileAttributesW(name);
        if current != INVALID_FILE_ATTRIBUTES {
            let _ = SetFileAttributesW(name, FILE_FLAGS_AND_ATTRIBUTES(current) | FILE_ATTRIBUTE_HIDDEN);
        }
    }
}

#[cfg(not(windows))]
fn hide(_path: &Path) {}

/// A transfer's private folder. Files are written here and only moved into the download folder
/// by [`Staging::commit`], after the whole transfer succeeded.
#[derive(Debug)]
pub struct Staging {
    dir: PathBuf,
    download_dir: PathBuf,
    dates: FileDates,
    /// The top folders this transfer made, by destination and by the name the sender gave, so that the files of
    /// one folder go to the same place.
    made: Mutex<HashMap<(PathBuf, String), PathBuf>>,
}

/// A file being received. Write to `file`, then hand the whole value to [`Staging::commit`].
#[derive(Debug)]
pub struct StagedFile {
    pub file: File,
    path: PathBuf,
    safe_name: String,
    /// The sub-folder of the destination it goes to, made safe; empty for the destination itself.
    folder: Vec<String>,
    /// The modification time the sender gave it.
    modified: Option<SystemTime>,
}

impl StagedFile {
    /// Stores the file in the folder the peer names (`raw`, see [`sanitize_folder`]) under the destination. The
    /// file is staged flat all the same: the folder is made only when the file is moved into place.
    pub fn place_in(&mut self, raw: &str) {
        self.folder = sanitize_folder(raw);
    }

    /// The modification time the file is given when it is moved into place.
    pub fn set_modified(&mut self, time: SystemTime) {
        self.modified = Some(time);
    }
}

/// What a commit made, as [`Staging::commit_recorded`] reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Made {
    /// A folder for the file, outermost first.
    Folder(PathBuf),
    /// The file's place, reserved and about to receive it.
    File(PathBuf),
    /// A folder or a file's place told before, which the failed commit took away again (or let go, when something
    /// else took it): it is no longer the caller's to remove, whatever may be there later.
    Removed(PathBuf),
}

/// Where [`Staging::commit`] put a file.
#[derive(Debug)]
pub struct Placed {
    pub path: PathBuf,
    /// Why the file could not be marked as downloaded from another computer, if it could not (a volume
    /// without alternate data streams, such as FAT). The file is in place all the same.
    pub unmarked: Option<io::Error>,
    /// The sender's modification time, if the file was given it.
    pub modified: Option<SystemTime>,
    /// Why the sender's dates could not be set, if they could not. The file is in place all the same.
    pub undated: Option<io::Error>,
    /// The folders made for the file, outermost first.
    pub created: Vec<PathBuf>,
}

/// Creates an empty file for a received file in the staging folder `folder` (see [`Staging::folder`]).
/// Its name inside the folder is made safe and unique, and remembered for the final move.
pub fn stage_file(folder: &Path, peer_file_name: &str) -> io::Result<StagedFile> {
    let safe_name = sanitize_file_name(peer_file_name);
    let (file, path) = create_unique(folder, &safe_name)?;
    Ok(StagedFile { file, path, safe_name, folder: Vec::new(), modified: None })
}

/// The content of the `Zone.Identifier` stream that Windows writes on a file downloaded from the Internet. Zone 3
/// is the Internet zone: the file is from somewhere this computer has no reason to trust.
#[cfg(windows)]
const ZONE_IDENTIFIER: &[u8] = b"[ZoneTransfer]\r\nZoneId=3\r\n";

/// Marks `path` as downloaded from another computer, the way browsers do: SmartScreen then checks a program before
/// it runs, and Office opens a document in Protected View. Nothing to do on other systems.
#[cfg(windows)]
pub fn mark_as_downloaded(path: &Path) -> io::Result<()> {
    let mut stream = path.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    fs::write(PathBuf::from(stream), ZONE_IDENTIFIER)
}

#[cfg(not(windows))]
pub fn mark_as_downloaded(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Whether `path` carries the mark [`mark_as_downloaded`] writes.
#[cfg(windows)]
fn is_marked(path: &Path) -> bool {
    let mut stream = path.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    fs::read(PathBuf::from(stream)).is_ok_and(|content| content == ZONE_IDENTIFIER)
}

#[cfg(not(windows))]
fn is_marked(_path: &Path) -> bool {
    true
}

/// The bytes that can still be written on the volume of `folder`, as the current user may use them (quotas
/// included); none if the system cannot say.
#[cfg(windows)]
pub fn available_space(folder: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;

    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let wide: Vec<u16> = folder.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut available = 0u64;
    // SAFETY: `wide` is a NUL-terminated UTF-16 string that outlives the call, and `available` is a valid place
    // for the one result asked for.
    unsafe { GetDiskFreeSpaceExW(PCWSTR(wide.as_ptr()), Some(&mut available), None, None) }.ok()?;
    Some(available)
}

#[cfg(not(windows))]
pub fn available_space(_folder: &Path) -> Option<u64> {
    None
}

impl Staging {
    /// The folder the files of this transfer are written into; see [`stage_file`].
    pub fn folder(&self) -> &Path {
        &self.dir
    }

    /// The download folder files go to when the user chose no other.
    pub fn download_dir(&self) -> &Path {
        &self.download_dir
    }

    /// Moves a finished file into the download folder and says where it went. The final
    /// name is reserved atomically first, so an existing file is never replaced.
    pub fn commit(&self, staged: StagedFile) -> io::Result<Placed> {
        self.commit_to(staged, &self.download_dir)
    }

    /// Like [`Staging::commit`], into another folder, which the user chose. On another volume a rename is not
    /// possible: the file is copied and the staged one removed afterwards, so a failed copy loses nothing.
    ///
    /// A file the sender keeps in a folder goes to that sub-folder of `folder` (see [`Staging::folder_for`]). If
    /// the move fails, the folders this call made are taken away again while empty.
    pub fn commit_to(&self, staged: StagedFile, folder: &Path) -> io::Result<Placed> {
        self.commit_recorded(staged, folder, &mut |_| {})
    }

    /// Like [`Staging::commit_to`], telling `record` of each folder made and of the file's place the moment they
    /// exist, before the file moves there: a caller that must take a half-done commit back (one that panics, say)
    /// knows everything it may have to remove.
    pub fn commit_recorded(
        &self,
        staged: StagedFile,
        folder: &Path,
        record: &mut dyn FnMut(Made),
    ) -> io::Result<Placed> {
        let StagedFile { file, path, safe_name, folder: levels, modified } = staged;
        file.sync_all()?;
        drop(file);
        let (folder, created) = self.folder_for(folder, &levels)?;
        for made in &created {
            record(Made::Folder(made.clone()));
        }
        let placed = self.move_into(&path, &safe_name, &folder, modified, record);
        if placed.is_err() {
            for made in created.iter().rev() {
                if fs::remove_dir(made).is_ok() {
                    record(Made::Removed(made.clone()));
                }
            }
        }
        placed.map(|placed| Placed { created, ..placed })
    }

    /// The folder `levels` inside `base` for a file of this transfer, made where it is missing; returns it and
    /// the folders this call made, outermost first.
    ///
    /// The top level is always a folder this transfer made: when `base` already holds anything by that name (a
    /// folder of the user's, a file, a link) a new `name (1)`, `name (2)`, ... is made beside it, and the other
    /// files of the same folder follow there. A sender can add folders, but never put a file into one that was
    /// there before (a home folder's `AppData`, say), whether or not the user saw the folder's name in the offer.
    fn folder_for(&self, base: &Path, levels: &[String]) -> io::Result<(PathBuf, Vec<PathBuf>)> {
        let Some((top, inner)) = levels.split_first() else { return Ok((base.to_path_buf(), Vec::new())) };
        let mut made = self.made.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (base.to_path_buf(), top.clone());
        let mut created = Vec::new();
        let root = match made.get(&key) {
            // A failed move takes away an empty folder it made; then a new one is made.
            Some(root) if fs::symlink_metadata(root).is_ok_and(|meta| meta.is_dir()) => root.clone(),
            _ => {
                let root = create_unique_dir(base, top)?;
                made.insert(key, root.clone());
                created.push(root.clone());
                root
            }
        };
        match ensure_folder(&root, inner) {
            Ok((folder, more)) => {
                created.extend(more);
                Ok((folder, created))
            }
            Err(error) => {
                for folder in created.iter().rev() {
                    let _ = fs::remove_dir(folder);
                }
                Err(error)
            }
        }
    }

    fn move_into(
        &self,
        path: &Path,
        safe_name: &str,
        folder: &Path,
        modified: Option<SystemTime>,
        record: &mut dyn FnMut(Made),
    ) -> io::Result<Placed> {
        // Marked while it is still staged, so that it is never visible where it lands without the mark. The rename
        // keeps the mark; so does a copy, which takes a file's streams along, where the volume has streams.
        // A stream written on a missing file would make an empty one: the staged file must be there first.
        if !fs::symlink_metadata(path)?.is_file() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "the received file is not where it was staged"));
        }
        let staged_unmarked = mark_as_downloaded(path).err();
        let (reserved, target) = create_unique(folder, safe_name)?;
        drop(reserved);
        record(Made::File(target.clone()));
        // The rename replaces only the empty placeholder this call just created.
        match fs::rename(path, &target) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::CrossesDevices => {
                if let Err(copy_error) = fs::copy(path, &target) {
                    let _ = fs::remove_file(&target);
                    record(Made::Removed(target.clone()));
                    return Err(copy_error);
                }
                // The copy is whole; a failure to remove the staged file only leaves a leftover for the sweep.
                let _ = fs::remove_file(path);
            }
            Err(error) => {
                let _ = fs::remove_file(&target);
                record(Made::Removed(target.clone()));
                return Err(error);
            }
        }
        // Checked where it lands: a mark the move lost (the staged one could not be written, or the copy dropped it)
        // is written again; a volume without streams cannot keep one at all.
        let unmarked =
            if staged_unmarked.is_none() && is_marked(&target) { None } else { mark_as_downloaded(&target).err() };
        // Dated last, so that no later write (the mark's stream) can move the time on.
        let undated = modified.and_then(|time| set_dates(&target, time, self.dates).err());
        let modified = modified.filter(|_| undated.is_none());
        Ok(Placed { path: target, unmarked, modified, undated, created: Vec::new() })
    }

    /// Deletes the staging folder and everything left in it, after a failed, cancelled or
    /// rejected transfer.
    pub fn discard(self) -> io::Result<()> {
        fs::remove_dir_all(&self.dir)
    }

    /// Removes the staging folder once all files were committed. It must be empty by then.
    pub fn finish(self) -> io::Result<()> {
        fs::remove_dir(&self.dir)
    }
}

#[cfg(test)]
mod tests;
