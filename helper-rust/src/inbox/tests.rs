// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

use super::*;
use std::io::Write;

#[test]
fn ordinary_names_are_left_alone() {
    for name in ["report.pdf", "photo (1).jpg", "archive.tar.gz", ".gitignore", "naïve café.txt"] {
        assert_eq!(sanitize_file_name(name), name);
    }
}

#[test]
fn directories_and_drives_are_dropped() {
    assert_eq!(sanitize_file_name("../../etc/passwd"), "passwd");
    assert_eq!(sanitize_file_name("C:\\Windows\\system32\\cmd.exe"), "cmd.exe");
    assert_eq!(sanitize_file_name("a/b\\c.txt"), "c.txt");
    assert_eq!(sanitize_file_name("\\\\server\\share\\x.doc"), "x.doc");
    assert_eq!(sanitize_file_name("folder/"), FALLBACK_NAME);
}

#[test]
fn names_with_nothing_usable_become_the_fallback() {
    for name in ["", " ", "..", ".", "...", "<>:", "\u{0}\n", ". . ."] {
        assert_eq!(sanitize_file_name(name), FALLBACK_NAME, "input {name:?}");
    }
}

#[test]
fn trailing_dots_and_spaces_are_trimmed() {
    assert_eq!(sanitize_file_name("name. . "), "name");
    assert_eq!(sanitize_file_name("  padded.txt  "), "padded.txt");
}

#[test]
fn characters_windows_forbids_are_removed() {
    assert_eq!(sanitize_file_name("a<b>c:d\"e|f?g*h.txt"), "abcdefgh.txt");
    // Removing ':' also removes the NTFS alternate data stream separator.
    assert_eq!(sanitize_file_name("file.txt:hidden"), "file.txthidden");
}

#[test]
fn control_and_direction_override_characters_are_removed() {
    assert_eq!(sanitize_file_name("a\u{0}b\nc\td.txt"), "abcd.txt");
    let spoofed = sanitize_file_name("invoice\u{202E}fdp.exe");
    assert_eq!(spoofed, "invoicefdp.exe");
    assert_eq!(sanitize_file_name("zero\u{200B}width\u{FEFF}.txt"), "zerowidth.txt");
}

#[test]
fn reserved_device_names_are_prefixed() {
    for (input, expected) in [
        ("CON", "_CON"),
        ("con.txt", "_con.txt"),
        ("NUL.", "_NUL"),
        ("Aux.tar.gz", "_Aux.tar.gz"),
        ("COM1.log", "_COM1.log"),
        ("lpt9", "_lpt9"),
        ("com\u{00B9}.txt", "_com\u{00B9}.txt"),
        ("CONIN$", "_CONIN$"),
    ] {
        assert_eq!(sanitize_file_name(input), expected);
    }
}

#[test]
fn names_that_only_resemble_reserved_ones_are_kept() {
    for name in ["COM10", "COM0", "CONSOLE", "console.txt", "LPT", "nulled.txt", "my.con"] {
        assert_eq!(sanitize_file_name(name), name);
    }
}

#[test]
fn long_names_are_capped_and_keep_their_extension() {
    let long = format!("{}.jpg", "a".repeat(300));
    let name = sanitize_file_name(&long);
    assert_eq!(name.chars().count(), MAX_NAME_CHARS);
    assert!(name.ends_with(".jpg"));

    let multibyte = "é".repeat(300);
    assert_eq!(sanitize_file_name(&multibyte).chars().count(), MAX_NAME_CHARS);
}

#[test]
fn a_very_long_extension_is_not_preserved() {
    let name = sanitize_file_name(&format!("a.{}", "b".repeat(300)));
    assert_eq!(name.chars().count(), MAX_NAME_CHARS);
}

#[test]
fn truncation_does_not_leave_trailing_dots_or_spaces() {
    let input = format!("{}. .txt", "a".repeat(MAX_NAME_CHARS - 5));
    let name = sanitize_file_name(&input);
    let (stem, _) = split_extension(&name);
    assert!(!stem.ends_with(['.', ' ']), "{name:?}");
}

#[test]
fn sanitising_is_idempotent() {
    let mut samples: Vec<String> =
        ["", "..", "CON", "con.txt", "a<b>.txt", "x/../y", "invoice\u{202E}fdp.exe", "name. . ", "NUL.", "folder/"]
            .iter()
            .map(|s| s.to_string())
            .collect();
    samples.push("é".repeat(300));
    samples.push(format!("{}.jpg", "a".repeat(300)));
    samples.push(format!("{}. .txt", "a".repeat(MAX_NAME_CHARS - 5)));
    for sample in &samples {
        let once = sanitize_file_name(sample);
        assert_eq!(sanitize_file_name(&once), once, "input {sample:?}");
    }
}

/// Every spelling of a name that Windows reads as one of the active kinds, or as a class, is made inert, also when the
/// kind is the whole name.
#[test]
fn an_active_kind_is_made_inert_however_it_is_written() {
    for kind in ACTIVE_KINDS {
        let upper = kind.to_uppercase();
        for name in [
            format!("a.{kind}"),
            format!("a.{upper}"),
            format!(".{kind}"),
            format!(".{upper}"),
            format!("..{kind}"),
            format!("a..{kind}. . "),
            format!(" .{kind}."),
            format!(".{kind}\u{a0}."),
            format!(".{kind}:"),
            format!(".{kind}\u{200b}"),
            format!("a.txt.{}", kind.replace('k', "\u{212a}").replace('s', "\u{17f}")),
            format!("folder/.{kind}"),
        ] {
            let safe = sanitize_file_name(&name);
            assert!(safe.ends_with(".txt") && !is_active_kind(&safe), "{name:?} became {safe:?}");
            assert_eq!(sanitize_file_name(&safe), safe);
        }
    }
    let class = "{00021401-0000-0000-C000-000000000046}";
    for name in [format!("a.{class}"), format!(".{class}"), format!(".{class}. ")] {
        assert!(sanitize_file_name(&name).ends_with("}.txt"), "{name:?}");
        assert!(sanitize_folder(&name)[0].ends_with("}_"), "{name:?}");
    }
    for name in ["desktop.ini", "DESKTOP.INI", "Desktop.ini. "] {
        assert!(sanitize_file_name(name).ends_with(".txt"), "{name:?}");
    }
    // A name that is not one of them stays as it is.
    for name in [".gitignore", "url", "lnk", ".txt", "a.url.pdf", "{x}"] {
        assert_eq!(sanitize_file_name(name), name);
    }
}

#[test]
fn a_folder_keeps_its_safe_levels_and_never_climbs_out() {
    assert_eq!(sanitize_folder("Photos/2024"), ["Photos", "2024"]);
    assert_eq!(sanitize_folder("Photos\\2024\\"), ["Photos", "2024"]);
    assert_eq!(sanitize_folder("../../etc/./passwd"), ["etc", "passwd"]);
    assert_eq!(sanitize_folder("/sdcard//DCIM"), ["sdcard", "DCIM"]);
    assert_eq!(sanitize_folder("C:\\Users\\x"), ["C", "Users", "x"]);
    assert_eq!(sanitize_folder("con/aux.d/a<b>:c"), ["_con", "_aux.d", "abc"]);
    assert_eq!(sanitize_folder("note. . /x\u{202E}y"), ["note", "xy"]);
    assert!(sanitize_folder("").is_empty());
    assert!(sanitize_folder("../..//./").is_empty());
}

#[test]
fn a_folder_is_capped_in_depth_and_in_the_length_of_each_level() {
    let deep: Vec<String> = (0..20).map(|level| level.to_string()).collect();
    assert_eq!(sanitize_folder(&deep.join("/")), deep[..MAX_FOLDER_DEPTH]);
    let long = sanitize_folder(&"é".repeat(300));
    assert_eq!(long[0].chars().count(), MAX_FOLDER_CHARS);
    // A cut that ends in dots and spaces is trimmed.
    let dotted = sanitize_folder(&format!("{}. .x", "a".repeat(MAX_FOLDER_CHARS - 2)));
    assert_eq!(dotted, ["a".repeat(MAX_FOLDER_CHARS - 2)]);
}

#[test]
fn a_folder_is_capped_in_its_whole_length_too() {
    // Eight levels of the longest kind would make a path of over 500 characters.
    let long: Vec<String> = (0..MAX_FOLDER_DEPTH).map(|level| format!("{level}{}", "x".repeat(60))).collect();
    let kept = sanitize_folder(&long.join("/"));
    assert_eq!(kept, long[..1], "the levels past the length are dropped, as those past the depth are");
    let total = |levels: &[String]| levels.iter().map(|level| level.chars().count()).sum::<usize>() + levels.len() - 1;
    let short: Vec<String> = (0..MAX_FOLDER_DEPTH).map(|level| format!("{level}{}", "y".repeat(12))).collect();
    let kept = sanitize_folder(&short.join("/"));
    assert!(total(&kept) <= MAX_FOLDER_PATH_CHARS, "{kept:?}");
    assert_eq!(kept, short[..kept.len()]);
    assert!(kept.len() < MAX_FOLDER_DEPTH);
    // What is kept is plain, and a longer folder is not.
    assert_eq!(plain_folder(&kept.join("/")), Some(kept.join("/")));
    assert_eq!(plain_folder(&short.join("/")), None);
}

#[test]
fn a_folder_cannot_be_the_staging_area() {
    assert_eq!(sanitize_folder(".frankini-share-incoming/t-1"), ["_.frankini-share-incoming", "t-1"]);
    assert_eq!(sanitize_folder(".FRANKINI-SHARE-INCOMING."), ["_.FRANKINI-SHARE-INCOMING"]);
    // Further down it is just a name.
    assert_eq!(sanitize_folder("a/.frankini-share-incoming"), ["a", ".frankini-share-incoming"]);
}

#[test]
fn a_folder_to_announce_must_already_be_plain() {
    assert_eq!(plain_folder("Photos/2024").as_deref(), Some("Photos/2024"));
    assert_eq!(plain_folder("Photos\\2024").as_deref(), Some("Photos/2024"));
    assert_eq!(plain_folder(".config").as_deref(), Some(".config"));
    let deepest = ["a"; MAX_FOLDER_DEPTH].join("/");
    assert_eq!(plain_folder(&deepest), Some(deepest.clone()));
    let deeper = format!("{deepest}/a");
    for bad in ["", "/a", "a/", "a//b", "..", "a/../b", "./a", "nul", "a:b", "x ", deeper.as_str()] {
        assert_eq!(plain_folder(bad), None, "{bad:?}");
    }
}

#[test]
fn a_commit_tells_where_it_puts_things_before_the_file_is_there() {
    let dir = tempfile::tempdir().unwrap();
    let staging = Inbox::new(dir.path().to_path_buf()).begin("t-1").unwrap();
    let mut staged = stage_file(staging.folder(), "a.jpg").unwrap();
    staged.file.write_all(b"jpeg").unwrap();
    staged.place_in("Photos");
    let staged_at = fs::read_dir(staging.folder()).unwrap().next().unwrap().unwrap().path();
    let mut told = Vec::new();
    let placed = staging
        .commit_recorded(staged, dir.path(), &mut |made| {
            // Told before the move: the file is still staged.
            assert!(staged_at.exists(), "{made:?} was told after the file moved");
            told.push(made);
        })
        .unwrap();
    assert_eq!(told, [Made::Folder(dir.path().join("Photos")), Made::File(placed.path.clone())]);
}

#[test]
fn a_failed_commit_tells_what_it_took_away_again() {
    let dir = tempfile::tempdir().unwrap();
    let staging = Inbox::new(dir.path().to_path_buf()).begin("t-1").unwrap();
    let mut staged = stage_file(staging.folder(), "a.jpg").unwrap();
    staged.file.write_all(b"jpeg").unwrap();
    staged.place_in("Photos");
    // The move into the reserved place fails: a folder sits where the file should land once the placeholder is made.
    let staged_at = fs::read_dir(staging.folder()).unwrap().next().unwrap().unwrap().path();
    let mut told = Vec::new();
    let failed = staging.commit_recorded(staged, dir.path(), &mut |made| {
        if let Made::File(place) = &made {
            fs::remove_file(place).unwrap();
            fs::create_dir(place).unwrap();
            fs::write(place.join("x"), b"x").unwrap();
        }
        told.push(made);
    });
    assert!(failed.is_err());
    assert!(staged_at.exists(), "the received file stays staged");
    let photos = dir.path().join("Photos");
    let place = photos.join("a.jpg");
    assert_eq!(told[..2], [Made::Folder(photos.clone()), Made::File(place.clone())]);
    assert!(told.contains(&Made::Removed(place)), "{told:?}");
}

#[test]
fn a_file_in_a_folder_is_committed_into_that_folder_made_on_the_way() {
    let dir = tempfile::tempdir().unwrap();
    let staging = Inbox::new(dir.path().to_path_buf()).begin("t-1").unwrap();
    let mut staged = stage_file(staging.folder(), "a.jpg").unwrap();
    staged.file.write_all(b"jpeg").unwrap();
    staged.place_in("../Photos/2024");

    let placed = staging.commit(staged).unwrap();
    let folder = dir.path().join("Photos").join("2024");
    assert_eq!(placed.path, folder.join("a.jpg"));
    assert_eq!(placed.created, [dir.path().join("Photos"), folder.clone()]);
    // A second file of the folder goes beside the first; nothing new is made.
    let mut second = stage_file(staging.folder(), "a.jpg").unwrap();
    second.place_in("Photos/2024");
    let placed = staging.commit(second).unwrap();
    assert_eq!(placed.path, folder.join("a (1).jpg"));
    assert!(placed.created.is_empty());
}

#[test]
fn a_folder_that_was_there_before_is_never_used_and_the_files_of_one_folder_stay_together() {
    let dir = tempfile::tempdir().unwrap();
    let theirs = dir.path().join("AppData").join("Roaming");
    fs::create_dir_all(&theirs).unwrap();
    let staging = Inbox::new(dir.path().to_path_buf()).begin("t-1").unwrap();
    for (name, folder) in [("a.txt", "AppData/Roaming"), ("b.txt", "AppData/Roaming"), ("c.txt", "AppData")] {
        let mut staged = stage_file(staging.folder(), name).unwrap();
        staged.place_in(folder);
        staging.commit(staged).unwrap();
    }
    let made = dir.path().join("AppData (1)");
    assert!(made.join("Roaming").join("a.txt").is_file());
    assert!(made.join("Roaming").join("b.txt").is_file());
    assert!(made.join("c.txt").is_file());
    assert_eq!(fs::read_dir(&theirs).unwrap().count(), 0, "nothing went into the folder that was there");

    // Another transfer with the same folder gets one of its own.
    let staging = Inbox::new(dir.path().to_path_buf()).begin("t-2").unwrap();
    let mut staged = stage_file(staging.folder(), "a.txt").unwrap();
    staged.place_in("AppData/Roaming");
    let placed = staging.commit(staged).unwrap();
    let second = dir.path().join("AppData (2)");
    assert_eq!(placed.path, second.join("Roaming").join("a.txt"));
    assert_eq!(placed.created, [second.clone(), second.join("Roaming")]);
}

#[test]
fn files_windows_acts_on_by_itself_are_kept_inert() {
    for (raw, kept) in [
        ("site.url", "site.url.txt"),
        ("Report.LNK", "Report.LNK.txt"),
        ("x.library-ms", "x.library-ms.txt"),
        ("x.searchConnector-ms", "x.searchConnector-ms.txt"),
        ("dark.theme", "dark.theme.txt"),
        ("a.scf", "a.scf.txt"),
        ("Desktop.ini", "Desktop.ini.txt"),
        ("readme.txt.{3050f4d8-98b5-11cf-bb82-00aa00bdce0b}", "readme.txt.{3050f4d8-98b5-11cf-bb82-00aa00bdce0b}.txt"),
        ("photo.jpg", "photo.jpg"),
        ("notes.url.txt", "notes.url.txt"),
        (".url", ".url.txt"),
    ] {
        assert_eq!(sanitize_file_name(raw), kept, "{raw:?}");
        assert_eq!(sanitize_file_name(kept), kept, "idempotent for {raw:?}");
    }
    // Capping a long name can bring an extension to the end; it is checked after.
    let long = format!("{}.url{}", "a".repeat(MAX_NAME_CHARS - 4), "z".repeat(MAX_EXTENSION_CHARS + 4));
    let kept = sanitize_file_name(&long);
    assert!(kept.ends_with(".txt") && kept.chars().count() <= MAX_NAME_CHARS, "{kept}");
    assert_eq!(sanitize_file_name(&kept), kept);
}

#[test]
fn a_folder_named_after_a_class_stays_a_folder() {
    let levels = sanitize_folder("Docs/Bin.{645FF040-5081-101B-9F08-00AA002F954E}/a");
    assert_eq!(levels, ["Docs", "Bin.{645FF040-5081-101B-9F08-00AA002F954E}_", "a"]);
    assert_eq!(sanitize_folder(&levels.join("/")), levels);
}

#[test]
fn a_file_with_the_name_of_the_folder_is_left_alone_and_the_folder_gets_another_name() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("Photos"), b"mine").unwrap();
    let staging = Inbox::new(dir.path().to_path_buf()).begin("t-1").unwrap();
    for expected in ["a.jpg", "b.jpg"] {
        let mut staged = stage_file(staging.folder(), expected).unwrap();
        staged.place_in("Photos");
        assert_eq!(staging.commit(staged).unwrap().path, dir.path().join("Photos (1)").join(expected));
    }
    assert_eq!(fs::read(dir.path().join("Photos")).unwrap(), b"mine");
}

#[test]
fn a_committed_file_is_given_the_senders_modification_time() {
    let dir = tempfile::tempdir().unwrap();
    let staging = Inbox::new(dir.path().to_path_buf()).begin("t-1").unwrap();
    let mut staged = stage_file(staging.folder(), "old.txt").unwrap();
    staged.file.write_all(b"from 2020").unwrap();
    let date = SystemTime::UNIX_EPOCH + Duration::from_millis(1_600_000_000_000);
    staged.set_modified(date);

    let placed = staging.commit(staged).unwrap();
    assert!(placed.undated.is_none(), "{:?}", placed.undated);
    assert_eq!(placed.modified, Some(date));
    assert_eq!(fs::metadata(&placed.path).unwrap().modified().unwrap(), date);
    // Without a date the file keeps the time it was received.
    let undated = stage_file(staging.folder(), "new.txt").unwrap();
    let placed = staging.commit(undated).unwrap();
    assert_eq!(placed.modified, None);
    assert!(fs::metadata(&placed.path).unwrap().modified().unwrap() > date);
}

#[cfg(windows)]
#[test]
fn the_creation_time_is_set_only_when_asked_for() {
    let date = SystemTime::UNIX_EPOCH + Duration::from_millis(1_500_000_000_000);
    for (dates, created_too) in [(FileDates::Modified, false), (FileDates::ModifiedAndCreated, true)] {
        let dir = tempfile::tempdir().unwrap();
        let staging = Inbox::new(dir.path().to_path_buf()).with_file_dates(dates).begin("t-1").unwrap();
        let mut staged = stage_file(staging.folder(), "a.txt").unwrap();
        staged.set_modified(date);
        let meta = fs::metadata(staging.commit(staged).unwrap().path).unwrap();
        assert_eq!(meta.modified().unwrap(), date);
        assert_eq!(meta.created().unwrap() == date, created_too, "{dates:?}");
    }
}

#[test]
fn create_unique_never_overwrites() {
    let dir = tempfile::tempdir().unwrap();
    let mut paths = Vec::new();
    for i in 0..3 {
        let (mut file, path) = create_unique(dir.path(), "a.txt").unwrap();
        write!(file, "content {i}").unwrap();
        paths.push(path);
    }
    let names: Vec<_> = paths.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
    assert_eq!(names, ["a.txt", "a (1).txt", "a (2).txt"]);
    for (i, path) in paths.iter().enumerate() {
        assert_eq!(fs::read_to_string(path).unwrap(), format!("content {i}"));
    }
}

#[test]
fn create_unique_refuses_names_that_are_not_plain() {
    let dir = tempfile::tempdir().unwrap();
    for bad in ["", "a/b", "..\\x"] {
        let err = create_unique(dir.path(), bad).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}

#[test]
fn staging_rejects_unsafe_transfer_ids() {
    let dir = tempfile::tempdir().unwrap();
    let inbox = Inbox::new(dir.path().to_path_buf());
    for bad in ["", "../x", "a/b", "a\\b", "t 1", "t.1", &"x".repeat(65)] {
        let err = inbox.begin(bad).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "id {bad:?}");
    }
}

#[test]
fn a_transfer_id_cannot_be_used_twice() {
    let dir = tempfile::tempdir().unwrap();
    let inbox = Inbox::new(dir.path().to_path_buf());
    let _first = inbox.begin("t-1").unwrap();
    let err = inbox.begin("t-1").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
}

#[test]
fn files_are_staged_inside_the_private_folder_and_committed_on_success() {
    let dir = tempfile::tempdir().unwrap();
    let inbox = Inbox::new(dir.path().to_path_buf());
    let staging = inbox.begin("t-1").unwrap();

    let mut staged = stage_file(staging.folder(), "../../evil/photo.jpg").unwrap();
    staged.file.write_all(b"data").unwrap();
    assert!(staged.path.starts_with(dir.path().join(STAGING_ROOT).join("t-1")));
    assert!(!dir.path().join("photo.jpg").exists(), "nothing lands before commit");

    let final_path = staging.commit(staged).unwrap().path;
    assert_eq!(final_path, dir.path().join("photo.jpg"));
    assert_eq!(fs::read(&final_path).unwrap(), b"data");
    staging.finish().unwrap();
    assert!(!dir.path().join(STAGING_ROOT).join("t-1").exists());
}

#[cfg(windows)]
#[test]
fn the_staging_area_is_hidden_even_when_it_already_existed_visible() {
    use std::os::windows::fs::MetadataExt;
    const HIDDEN: u32 = 0x2;
    let dir = tempfile::tempdir().unwrap();
    // A folder left by an earlier version, which did not hide it.
    fs::create_dir(dir.path().join(STAGING_ROOT)).unwrap();
    assert_eq!(fs::metadata(dir.path().join(STAGING_ROOT)).unwrap().file_attributes() & HIDDEN, 0);

    let _staging = Inbox::new(dir.path().to_path_buf()).begin("t-1").unwrap();

    let attributes = fs::metadata(dir.path().join(STAGING_ROOT)).unwrap().file_attributes();
    assert_ne!(attributes & HIDDEN, 0, "attributes {attributes:#x}");
    // The folder is still a folder.
    assert!(dir.path().join(STAGING_ROOT).is_dir());
}

#[test]
fn commit_never_replaces_an_existing_file() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("photo.jpg"), b"original").unwrap();
    let inbox = Inbox::new(dir.path().to_path_buf());
    let staging = inbox.begin("t-1").unwrap();

    let mut staged = stage_file(staging.folder(), "photo.jpg").unwrap();
    staged.file.write_all(b"received").unwrap();
    let final_path = staging.commit(staged).unwrap().path;

    assert_eq!(final_path, dir.path().join("photo (1).jpg"));
    assert_eq!(fs::read(dir.path().join("photo.jpg")).unwrap(), b"original");
    assert_eq!(fs::read(&final_path).unwrap(), b"received");
}

#[cfg(windows)]
#[test]
fn a_committed_file_carries_the_mark_of_the_web_and_its_content_is_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let staging = Inbox::new(dir.path().to_path_buf()).begin("t-1").unwrap();
    for folder in [dir.path(), elsewhere.path()] {
        let mut staged = stage_file(staging.folder(), "setup.exe").unwrap();
        staged.file.write_all(b"MZ").unwrap();
        let placed = staging.commit_to(staged, folder).unwrap();
        assert!(placed.unmarked.is_none(), "{:?}", placed.unmarked);

        let mut stream = placed.path.as_os_str().to_owned();
        stream.push(":Zone.Identifier");
        assert_eq!(fs::read(PathBuf::from(stream)).unwrap(), b"[ZoneTransfer]\r\nZoneId=3\r\n");
        assert_eq!(fs::read(&placed.path).unwrap(), b"MZ", "the stream is beside the content, not in it");
    }
}

#[test]
fn the_free_space_of_an_existing_folder_can_be_told_where_the_system_says_it() {
    let dir = tempfile::tempdir().unwrap();
    if cfg!(windows) {
        assert!(available_space(dir.path()).is_some_and(|bytes| bytes > 0));
        assert_eq!(available_space(&dir.path().join("missing")), None);
    } else {
        assert_eq!(available_space(dir.path()), None);
    }
}

#[test]
fn discard_removes_everything_that_was_staged() {
    let dir = tempfile::tempdir().unwrap();
    let inbox = Inbox::new(dir.path().to_path_buf());
    let staging = inbox.begin("t-1").unwrap();
    let mut staged = stage_file(staging.folder(), "half.bin").unwrap();
    staged.file.write_all(b"partial").unwrap();
    drop(staged);

    staging.discard().unwrap();
    assert!(!dir.path().join(STAGING_ROOT).join("t-1").exists());
    assert!(!dir.path().join("half.bin").exists());
}

// ---- sweeping leftovers ----

const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// A staging folder with one file in it, as a crashed transfer leaves it.
fn leftover(dir: &Path, id: &str, content: &[u8]) -> PathBuf {
    let folder = dir.join(STAGING_ROOT).join(id);
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("photo.jpg"), content).unwrap();
    folder
}

#[test]
fn leftovers_older_than_the_limit_are_removed_and_counted() {
    let dir = tempfile::tempdir().unwrap();
    let first = leftover(dir.path(), "t-1", b"12345");
    let second = leftover(dir.path(), "t-2", b"123");
    let inbox = Inbox::new(dir.path().to_path_buf());

    // Two days from now, everything made today is old.
    let swept = inbox.sweep_at(SystemTime::now() + 2 * DAY, DAY);

    assert_eq!(swept, Swept { folders: 2, bytes: 8, failed: 0 });
    assert!(!first.exists() && !second.exists());
    assert!(dir.path().join(STAGING_ROOT).is_dir(), "the staging root stays");
}

#[test]
fn a_recent_leftover_is_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let folder = leftover(dir.path(), "t-1", b"data");
    let inbox = Inbox::new(dir.path().to_path_buf());

    assert_eq!(inbox.sweep(DAY), Swept::default());
    assert!(folder.join("photo.jpg").is_file(), "a transfer that may still be running is not touched");
    // And one that is only just under the limit.
    assert_eq!(inbox.sweep_at(SystemTime::now() + DAY - Duration::from_secs(120), DAY).folders, 0);
}

#[test]
fn a_clock_that_moved_back_keeps_everything() {
    let dir = tempfile::tempdir().unwrap();
    let folder = leftover(dir.path(), "t-1", b"data");
    let inbox = Inbox::new(dir.path().to_path_buf());

    let swept = inbox.sweep_at(SystemTime::now() - 2 * DAY, DAY);

    assert_eq!(swept, Swept::default());
    assert!(folder.exists());
}

#[test]
fn only_folders_named_like_transfers_are_swept() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join(STAGING_ROOT);
    let transfer = leftover(dir.path(), "t-1", b"data");
    // Things this module never makes: a file, a folder with a foreign name, a folder with a name that could
    // climb out.
    fs::write(root.join("notes.txt"), "keep").unwrap();
    fs::create_dir(root.join("my photos")).unwrap();
    fs::create_dir(root.join("..data")).unwrap();
    let inbox = Inbox::new(dir.path().to_path_buf());

    let swept = inbox.sweep_at(SystemTime::now() + 2 * DAY, DAY);

    assert_eq!(swept.folders, 1);
    assert!(!transfer.exists());
    assert!(root.join("notes.txt").is_file());
    assert!(root.join("my photos").is_dir());
    assert!(root.join("..data").is_dir());
}

#[test]
fn nothing_outside_the_staging_root_is_ever_touched() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("downloaded.zip"), "mine").unwrap();
    fs::create_dir(dir.path().join("t-1")).unwrap();
    leftover(dir.path(), "t-1", b"data");
    let inbox = Inbox::new(dir.path().to_path_buf());

    inbox.sweep_at(SystemTime::now() + 2 * DAY, DAY);

    assert!(dir.path().join("downloaded.zip").is_file());
    assert!(dir.path().join("t-1").is_dir(), "a folder of the same name outside the staging root");
}

#[test]
fn a_missing_staging_root_is_not_an_error() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(Inbox::new(dir.path().to_path_buf()).sweep(DAY), Swept::default());
    // Nor is a download folder that is gone.
    assert_eq!(Inbox::new(dir.path().join("gone")).sweep(DAY), Swept::default());
}

#[cfg(unix)]
#[test]
fn a_link_with_a_transfer_name_is_not_followed() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    fs::write(elsewhere.path().join("precious.txt"), "keep").unwrap();
    fs::create_dir_all(dir.path().join(STAGING_ROOT)).unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), dir.path().join(STAGING_ROOT).join("t-1")).unwrap();

    let swept = Inbox::new(dir.path().to_path_buf()).sweep_at(SystemTime::now() + 2 * DAY, DAY);

    assert_eq!(swept, Swept::default());
    assert!(elsewhere.path().join("precious.txt").is_file());
}
