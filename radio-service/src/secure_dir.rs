// -----------------------------------------------
// Copyright (c) 2026 Frankini
// SPDX-License-Identifier: MPL-2.0
// -----------------------------------------------

//! The broker's folders under `%ProgramData%`: `Frankini`, `Frankini\Share`
//! and `Frankini\Share\Radio`, and the subfolders where the driver package is signed. Another service of the product
//! (its updater) keeps its own folder beside `Radio` by the same rules ([`Chain::of_service`]).
//!
//! What the broker reads or runs from there (`taken.json`, `machine.json`, the catalog it signs) must be out of reach
//! of every user. A folder is accepted only if it is a real folder (no junction or link: the path must not lead
//! elsewhere), its owner is SYSTEM or the Administrators, and its access list is protected (nothing
//! inherited) and allows SYSTEM and the Administrators only, with no entry of a kind not understood here. A standard
//! user who created such a folder first (they may create folders in `%ProgramData%`) stays its owner and could change
//! its access list at will, then swap a file between the broker's check and its use; such a folder is refused.
//!
//! Every folder is looked at through one handle opened on the folder itself (`FILE_FLAG_OPEN_REPARSE_POINT`): a
//! junction is seen as the junction, never followed, and what is judged is the object that is then acted on.
//!
//! `Frankini` is shared with every Fraŋkini product, so its access list stays as Windows makes it, inherited from
//! `%ProgramData%` ([`root_verdict`]): it must be a real folder of SYSTEM or the Administrators whose list lets nobody
//! else delete, rename or replace what is in it (no `DELETE`, `FILE_DELETE_CHILD`, `WRITE_DAC`, `WRITE_OWNER` or
//! generic write for anyone else on the folder itself). Users may then add folders of their own beside `Share`, but
//! never remove or swap `Share`, which is SYSTEM's and protected: the chain below cannot be replaced. While it is empty,
//! though, whoever may add to it may also turn it into a junction, so it is judged again once `Share` is there
//! ([`holds`]): a folder with something in it can no longer become one.
//!
//! The installer prepares the chain ([`prepare`], `setup data-folders`, run as SYSTEM before the broker starts): the
//! levels top-down, each by handle; a junction, a link or a file in a folder's place is removed itself (what it leads
//! to is not touched); a folder owned by someone else above `Radio` is refused (a handle its owner opened earlier keeps
//! the rights it was granted, so taking it over would not shut that owner out), and so is a `Frankini` whose list lets
//! others remove what is in it; `Share` gets SYSTEM as owner and the protected list; `Radio` is kept when it is safe
//! already, otherwise removed with what is inside (anything in it may have been put there by someone else) and made
//! again, and made again empty on a first install. The broker, whose privileges are trimmed, cannot take ownership of
//! a folder: it checks the parents only, refuses to work from an unsafe one, and removes and makes again its own
//! folders (`Radio` and the work subfolders) when they are unsafe.

use std::io;
use std::path::{Path, PathBuf};

/// Owner and access list of the broker's folders: SYSTEM and the Administrators, full control, inherited by what is
/// inside; nothing inherited from above. No owner is given: the creating token's default (SYSTEM for the service,
/// the Administrators for the elevated installer).
pub const SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// The same with SYSTEM as the owner, set by the installer on every level it prepares.
pub const OWNED_SDDL: &str = "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// SYSTEM and the Administrators.
const TRUSTED: [&str; 2] = ["S-1-5-18", "S-1-5-32-544"];

/// A folder the users may read and run from but not change: SYSTEM and the Administrators full control, the users
/// read and execute (0x1200a9), inherited by what is inside; nothing inherited from above.
pub const SHARED_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

/// One entry of an access list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// Allows `sid` (SDDL text) the rights `mask`; `inherit_only` when it applies only to what is made inside. An entry
    /// with a condition (a callback one, `XA` in SDDL) is judged as if the condition always held: it never gives more.
    /// Windows adds such an entry, to read and run, to the folder a package registered with an external location names.
    Allow { sid: String, mask: u32, inherit_only: bool },
    /// Denies someone: never a reason to distrust a folder.
    Deny,
    /// Any other kind (object, compound, an unknown one), by its type number: what it grants is not judged here, so it is
    /// not trusted.
    Other(u8),
}

/// What a folder is, as far as trusting it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inspection {
    pub directory: bool,
    pub reparse: bool,
    pub owner: String,
    /// The access list is protected: nothing inherited.
    pub protected: bool,
    pub entries: Vec<Entry>,
}

/// Why a folder is not trusted, or nothing.
pub fn verdict(inspection: &Inspection) -> Result<(), String> {
    if inspection.reparse {
        return Err("it is a junction or a link".into());
    }
    if !inspection.directory {
        return Err("it is not a folder".into());
    }
    if !owner_trusted(inspection) {
        return Err(format!("its owner is {}", inspection.owner));
    }
    if !inspection.protected {
        return Err("its access list inherits from above".into());
    }
    for entry in &inspection.entries {
        match entry {
            Entry::Allow { sid, .. } if !TRUSTED.contains(&sid.as_str()) => {
                return Err(format!("its access list allows {sid}"))
            }
            Entry::Other(kind) => return Err(format!("its access list has an entry of type {kind}")),
            _ => {}
        }
    }
    Ok(())
}

/// The rights that let someone remove, rename or replace a folder or what is in it, or change who may: `DELETE`,
/// `FILE_DELETE_CHILD`, `WRITE_DAC`, `WRITE_OWNER`, and the generic all and write rights.
pub const TAKEOVER_RIGHTS: u32 = 0x0001_0000 | 0x0000_0040 | 0x0004_0000 | 0x0008_0000 | 0x1000_0000 | 0x4000_0000;

/// Why `Frankini`, shared with the other products and inheriting its list, is not trusted to hold `Share`, or nothing.
pub fn root_verdict(inspection: &Inspection) -> Result<(), String> {
    if inspection.reparse {
        return Err("it is a junction or a link".into());
    }
    if !inspection.directory {
        return Err("it is not a folder".into());
    }
    if !owner_trusted(inspection) {
        return Err(format!("its owner is {}", inspection.owner));
    }
    for entry in &inspection.entries {
        match entry {
            Entry::Allow { sid, mask, inherit_only: false }
                if !TRUSTED.contains(&sid.as_str()) && mask & TAKEOVER_RIGHTS != 0 =>
            {
                return Err(format!("its access list lets {sid} remove or replace what is in it"))
            }
            Entry::Other(kind) => return Err(format!("its access list has an entry of type {kind}")),
            _ => {}
        }
    }
    Ok(())
}

fn owner_trusted(inspection: &Inspection) -> bool {
    TRUSTED.contains(&inspection.owner.as_str())
}

/// Who may change a program the service lets connect, and the folders it is in: SYSTEM, the Administrators and
/// TrustedInstaller (the owner of `Program Files`).
const PROGRAM_TRUSTED: [&str; 3] =
    ["S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"];

/// The rights that change a file or what a folder holds: write or add a file, append or add a folder, write extended
/// attributes, delete what is inside, write attributes; and [`TAKEOVER_RIGHTS`].
pub const CHANGE_RIGHTS: u32 = 0x0002 | 0x0004 | 0x0010 | 0x0040 | 0x0100 | TAKEOVER_RIGHTS;

/// Where on a client program's path an object is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgramPart {
    /// The program's file.
    Program,
    /// The folder it is in.
    Folder,
    /// A folder above; `root` for the drive's own (which cannot be removed or renamed).
    Above { root: bool },
}

/// Why `part` of a client program's path lets someone other than SYSTEM, the Administrators or TrustedInstaller put
/// another program under that path, or nothing. The program and its folder: nobody else may change them (no
/// [`CHANGE_RIGHTS`]); a folder above: nobody else may remove, rename or replace what is in it, or change who may
/// ([`TAKEOVER_RIGHTS`]). No part may be a junction or a link, and each one's owner is one of the three, since an
/// owner may always change the access list. An entry that applies only to what is made inside is not judged: it
/// gives nothing on the object itself.
pub fn program_verdict(part: ProgramPart, inspection: &Inspection) -> Result<(), String> {
    if inspection.reparse {
        return Err("it is a junction or a link".into());
    }
    if inspection.directory != (part != ProgramPart::Program) {
        return Err(if inspection.directory { "it is a folder" } else { "it is not a folder" }.into());
    }
    if !PROGRAM_TRUSTED.contains(&inspection.owner.as_str()) {
        return Err(format!("its owner is {}", inspection.owner));
    }
    let rights = match part {
        ProgramPart::Program | ProgramPart::Folder => CHANGE_RIGHTS,
        ProgramPart::Above { root: false } => TAKEOVER_RIGHTS,
        // DELETE on a drive's root folder does nothing.
        ProgramPart::Above { root: true } => TAKEOVER_RIGHTS & !0x0001_0000,
    };
    for entry in &inspection.entries {
        match entry {
            Entry::Allow { sid, mask, inherit_only: false }
                if !PROGRAM_TRUSTED.contains(&sid.as_str()) && mask & rights != 0 =>
            {
                return Err(format!(
                    "its access list gives {} {} (0x{:08x})",
                    account_name(sid),
                    rights_named(mask & rights),
                    mask & rights
                ))
            }
            Entry::Other(kind) => return Err(format!("its access list has an entry of type {kind}")),
            _ => {}
        }
    }
    Ok(())
}

/// A SID with the name of the account it is, for the well-known ones a user may meet in an access list.
pub fn account_name(sid: &str) -> String {
    let name = match sid {
        "S-1-1-0" => "Everyone",
        "S-1-3-0" => "CREATOR OWNER",
        "S-1-5-4" => "INTERACTIVE",
        "S-1-5-11" => "Authenticated Users",
        "S-1-5-32-545" => "Users",
        "S-1-5-32-546" => "Guests",
        "S-1-5-32-547" => "Power Users",
        _ => return sid.to_string(),
    };
    format!("{name} ({sid})")
}

/// The rights of `mask` that [`CHANGE_RIGHTS`] counts, by their names in a folder's or a file's security settings.
pub fn rights_named(mask: u32) -> String {
    const NAMES: [(u32, &str); 10] = [
        (0x1000_0000, "full control"),
        (0x4000_0000, "write"),
        (0x0001_0000, "delete"),
        (0x0000_0040, "delete subfolders and files"),
        (0x0004_0000, "change permissions"),
        (0x0008_0000, "take ownership"),
        (0x0000_0002, "create files / write data"),
        (0x0000_0004, "create folders / append data"),
        (0x0000_0010, "write extended attributes"),
        (0x0000_0100, "write attributes"),
    ];
    let named: Vec<&str> = NAMES.iter().filter(|(bit, _)| mask & bit != 0).map(|(_, name)| *name).collect();
    format!("the right{} to {}", if named.len() == 1 { "" } else { "s" }, named.join(", "))
}

/// Checks a client program on this computer (`registration::program_path` checked its form): it, its folder and
/// every folder above, by [`program_verdict`], each looked at through a handle on itself. An error names the part
/// and why.
pub fn check_program(program: &Path) -> io::Result<()> {
    let refused = |path: &Path, why: &str| {
        io::Error::new(io::ErrorKind::PermissionDenied, format!("{} cannot be trusted: {why}", path.display()))
    };
    let mut part = ProgramPart::Program;
    let mut current = Some(program);
    while let Some(path) = current {
        let parent = path.parent();
        if part != ProgramPart::Program && parent.is_none() {
            part = ProgramPart::Above { root: true };
        }
        let found = imp::inspect(path)?.ok_or_else(|| refused(path, "it is not there"))?;
        program_verdict(part, &found).map_err(|why| match part {
            ProgramPart::Above { .. } => refused(
                path,
                &format!(
                    "{why}, so another program could be put in place of {}. A program the radio service runs or lets \
                     connect must be in folders that only SYSTEM, the administrators and TrustedInstaller can change, \
                     up to the drive, as in Program Files",
                    program.display()
                ),
            ),
            _ => refused(path, &why),
        })?;
        part = match part {
            ProgramPart::Program => ProgramPart::Folder,
            _ => ProgramPart::Above { root: false },
        };
        current = parent;
    }
    Ok(())
}

/// Checks what is above a folder programs are about to be installed in, before any file is copied, by the rule
/// [`check_program`] applies once they are there: what the install leaves above the programs must let nobody but
/// SYSTEM, the administrators and TrustedInstaller remove, rename or replace what is in it.
///
/// Of the folder itself only its kind counts here: a junction, a link or a file in its place is refused. Whose it is
/// and what is in it, [`judge_install_folder`] judges. Each folder above that exists is judged as it is ([`program_verdict`],
/// [`ProgramPart::Above`]). The folders that do not exist yet are judged by what they would inherit when the installer
/// makes them, each inside the last, from the nearest one that exists ([`imp::inherited`]), as Windows makes a folder
/// with no list of its own: a folder made right under `C:\` inherits the drive's "Authenticated Users: Modify" and is
/// refused. An error names the folder and why.
pub fn check_install_folder(folder: &Path) -> io::Result<()> {
    let refused = |path: &Path, why: &str| {
        io::Error::new(io::ErrorKind::PermissionDenied, format!("{} cannot be trusted: {why}", path.display()))
    };
    // A full path on a local drive, with no `.` or `..`: the form a registration takes its programs in.
    let app = folder.join(crate::registration::APP);
    crate::registration::program_path(&app).map_err(|why| io::Error::new(io::ErrorKind::InvalidInput, why))?;
    let folder = app.parent().unwrap_or(folder);
    if let Some(found) = imp::inspect(folder)? {
        if found.reparse {
            return Err(refused(folder, "it is a junction or a link"));
        }
        if !found.directory {
            return Err(refused(folder, "it is not a folder"));
        }
    }
    // The folders above, the nearest first, until one that exists; those before it are made by the install.
    let mut missing = Vec::new();
    let mut current = folder.parent();
    let base = loop {
        let Some(path) = current else {
            return Err(refused(folder, "its drive is not there"));
        };
        match imp::inspect(path)? {
            Some(found) => break (path, found),
            None => missing.push(path),
        }
        current = path.parent();
    };
    let above = |why: String| {
        format!(
            "{why}, so another program could be put in place of the programs installed in {}. Programs must be in \
             folders that only SYSTEM, the administrators and TrustedInstaller can change, up to the drive, as in \
             Program Files",
            folder.display()
        )
    };
    // The folders the install makes, from the one inside the base down.
    let made = imp::inherited(base.0, missing.len())?;
    for (path, inspection) in missing.iter().rev().zip(&made) {
        program_verdict(ProgramPart::Above { root: false }, inspection)
            .map_err(|why| refused(path, &above(format!("{why} (as it would inherit from {})", base.0.display()))))?;
    }
    // The base and every folder above it, as they are.
    let mut current = Some(base.0);
    while let Some(path) = current {
        let parent = path.parent();
        let found = imp::inspect(path)?.ok_or_else(|| refused(path, "it is not there"))?;
        program_verdict(ProgramPart::Above { root: parent.is_none() }, &found)
            .map_err(|why| refused(path, &above(why)))?;
        current = parent;
    }
    Ok(())
}

/// Why a folder is not installed in, and what to do.
fn install_refused(folder: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{} cannot be installed in: {why}; an administrator removes it or chooses another folder",
            folder.display()
        ),
    )
}

/// Judges the folder programs are about to be installed in, changing nothing (an installer's folder page): the folders
/// above by [`check_install_folder`], then the folder itself. One that is there must be a real folder that only SYSTEM,
/// the administrators and TrustedInstaller own or can change ([`program_verdict`], [`ProgramPart::Folder`]): a folder
/// someone else owns keeps, for a handle its owner opened earlier, the rights it was granted, and a file someone put
/// in it stays, with any right given on it, after the installer takes the folder over. On a first install (`fresh`) it
/// must also be empty: what is in it was not installed by this product. Answers whether the folder is there; an error
/// names it and why.
pub fn judge_install_folder(folder: &Path, fresh: bool) -> io::Result<bool> {
    check_install_folder(folder)?;
    // The form check_install_folder took: no `\` at the end.
    let app = folder.join(crate::registration::APP);
    let folder = app.parent().unwrap_or(folder);
    let Some(found) = imp::inspect(folder)? else { return Ok(false) };
    program_verdict(ProgramPart::Folder, &found).map_err(|why| install_refused(folder, &why))?;
    if fresh && std::fs::read_dir(folder)?.next().is_some() {
        return Err(install_refused(folder, "it is not empty"));
    }
    Ok(true)
}

/// The installer's step for the folder programs are installed in, as SYSTEM, before any file is copied: a folder that
/// is there passes [`judge_install_folder`]; one that is not is made now with the list SYSTEM and the administrators
/// change and the users read and run from ([`SHARED_SDDL`]), so that nobody can make it first between this step and
/// the copy. An error names the folder and why.
pub fn prepare_install_folder(folder: &Path, fresh: bool) -> io::Result<()> {
    if judge_install_folder(folder, fresh)? {
        return Ok(());
    }
    let app = folder.join(crate::registration::APP);
    let folder = app.parent().unwrap_or(folder);
    if let Some(parent) = folder.parent() {
        // The folders above that are missing, with what they inherit, as check_install_folder judged them.
        std::fs::create_dir_all(parent)?;
    }
    imp::create_with(folder, SHARED_SDDL).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            install_refused(folder, "someone made it meanwhile")
        } else {
            e
        }
    })?;
    let found = imp::inspect(folder)?.ok_or_else(|| install_refused(folder, "it vanished"))?;
    program_verdict(ProgramPart::Folder, &found).map_err(|why| install_refused(folder, &why))
}

/// Which level of the chain the installer prepares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// `Frankini`: every Fraŋkini product's, its list left as Windows makes it ([`root_verdict`]), never removed.
    Root,
    /// `Frankini\Share`: shared with what else is there, never removed.
    Parent,
    /// `Radio`, kept (an update: it holds what the broker keeps about this computer).
    Own,
    /// `Radio`, made again empty (a first install).
    Fresh,
}

/// What the installer does with a level, as found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Nothing there: made, with [`OWNED_SDDL`] (`Frankini`: with the list it inherits).
    Create,
    /// Safe as it is: nothing changes.
    Keep,
    /// A junction, a link or a file in the folder's place: removed itself, unfollowed, then the folder is made.
    RemoveEntry,
    /// A real folder that goes with what is inside (no junction inside is followed), then made again.
    RemoveTree,
    /// A folder of ours: SYSTEM as its owner and the protected list, set on its handle.
    Secure,
    /// Not touched: the install stops with this reason.
    Refuse(String),
}

/// The installer's step for `level`, found as `found` (`None`: nothing there).
pub fn plan(level: Level, found: Option<&Inspection>) -> Step {
    let Some(found) = found else { return Step::Create };
    if found.reparse || !found.directory {
        return Step::RemoveEntry;
    }
    let refuse = |why: String| Step::Refuse(format!("{why}: an administrator removes it, then installs again"));
    match level {
        Level::Root => match root_verdict(found) {
            Ok(()) => Step::Keep,
            Err(why) => refuse(why),
        },
        Level::Parent if owner_trusted(found) => Step::Secure,
        Level::Parent => refuse(format!("its owner is {}", found.owner)),
        Level::Own if verdict(found).is_ok() => Step::Keep,
        // Someone else's, or a list that let others in: what is inside cannot be trusted either.
        Level::Own | Level::Fresh => Step::RemoveTree,
    }
}

/// The folders of one registered service: `%ProgramData%\Frankini`, `…\<folder>` (`Share` for this build's own),
/// `…\<folder>\Radio`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain([PathBuf; 3]);

impl Chain {
    /// The chain of the data folder `folder` (`registration::Names::folder`).
    pub fn of(folder: &str) -> Chain {
        Chain::of_service(folder, "Radio")
    }

    /// The chain of another service of the product whose data folder is `folder`: its own folder `service` in place
    /// of `Radio`, under the same rules.
    pub fn of_service(folder: &str, service: &str) -> Chain {
        let base =
            std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        let frankini = base.join("Frankini");
        let product = frankini.join(folder);
        let own = product.join(service);
        Chain([frankini, product, own])
    }

    /// This build's own product's chain.
    pub fn of_this_build() -> Chain {
        Chain::of(crate::flavor::FOLDER)
    }

    /// The broker's folder, `Radio`, as a path: not checked.
    pub fn radio(&self) -> &Path {
        &self.0[2]
    }

    /// The broker's folder, checked: the parents must be safe already (the installer makes them so); `Radio` is made,
    /// or made again when unsafe. An error says which folder is not safe and why: nothing is read from there then.
    pub fn ensure(&self) -> io::Result<PathBuf> {
        ensure(&self.0)
    }

    /// The installer's preparation of the chain (`setup data-folders`, as SYSTEM): each level top-down, by [`plan`];
    /// `fresh` on a first install. Every level is checked afterwards through its handle.
    pub fn prepare(&self, fresh: bool) -> io::Result<PathBuf> {
        prepare(&self.0, fresh)
    }

    /// The uninstaller's removal (`setup data-folders remove`): `Radio` with what is inside, unfollowed; its parents
    /// only when nothing else is left in them.
    pub fn remove_all(&self) -> io::Result<()> {
        remove_all(&self.0)
    }

    /// A work folder of the service's inside its own folder (`driver`), safe, made again when it is not.
    pub fn subfolder(&self, name: &str) -> io::Result<PathBuf> {
        let folder = self.ensure()?.join(name);
        own(&folder)?;
        Ok(folder)
    }

    /// A work folder made anew, empty, safe: what is signed or run from it was put there by the broker after this.
    pub fn fresh(&self, name: &str) -> io::Result<PathBuf> {
        let folder = self.ensure()?.join(name);
        if imp::inspect(&folder)?.is_some() {
            remove(&folder)?;
        }
        imp::create(&folder)?;
        check(&folder)?;
        Ok(folder)
    }

    /// A work folder made anew inside the service's own folder, empty, that the users may read and run from but not
    /// change ([`SHARED_SDDL`]): the program the service starts for a user from there. Only the service writes there,
    /// after this.
    pub fn shared_fresh(&self, name: &str) -> io::Result<PathBuf> {
        let folder = self.ensure()?.join(name);
        if imp::inspect(&folder)?.is_some() {
            remove(&folder)?;
        }
        imp::create_with(&folder, SHARED_SDDL)?;
        Ok(folder)
    }
}

fn ensure(chain: &[PathBuf; 3]) -> io::Result<PathBuf> {
    let [frankini, share, radio] = chain;
    match imp::inspect(frankini)? {
        Some(found) => root_verdict(&found).map_err(|why| unsafe_folder(frankini, &why))?,
        None => imp::create_inherited(frankini)?,
    }
    match imp::inspect(share)? {
        Some(found) => verdict(&found).map_err(|why| unsafe_folder(share, &why))?,
        None => imp::create(share)?,
    }
    holds(frankini, share)?;
    own(radio)?;
    Ok(radio.clone())
}

/// Checks that `share` is safe and is in `frankini` itself, not where a junction in its place led when it was made or
/// leads now, and that `frankini` is safe. True once, it stays so: nobody else can take `share` out of it.
fn holds(frankini: &Path, share: &Path) -> io::Result<()> {
    let open =
        |path: &Path| imp::Opened::look(path)?.ok_or_else(|| io::Error::other(format!("{} vanished", path.display())));
    let (parent, child) = (open(frankini)?, open(share)?);
    if child.location()?.parent() != Some(&parent.location()?) {
        return Err(unsafe_folder(frankini, "what is made in it goes elsewhere"));
    }
    verdict(&child.inspect()?).map_err(|why| unsafe_folder(share, &why))?;
    root_verdict(&parent.inspect()?).map_err(|why| unsafe_folder(frankini, &why))
}

fn prepare(chain: &[PathBuf; 3], fresh: bool) -> io::Result<PathBuf> {
    imp::enable_privileges()?;
    let [frankini, share, radio] = chain;
    prepare_level(frankini, Level::Root)?;
    prepare_level(share, Level::Parent)?;
    holds(frankini, share)?;
    prepare_level(radio, if fresh { Level::Fresh } else { Level::Own })?;
    Ok(radio.clone())
}

fn prepare_level(path: &Path, level: Level) -> io::Result<()> {
    let opened = imp::Opened::open(path)?;
    let found = match &opened {
        Some(opened) => Some(opened.inspect()?),
        None => None,
    };
    match plan(level, found.as_ref()) {
        Step::Refuse(why) => Err(unsafe_folder(path, &why)),
        Step::Keep => Ok(()),
        Step::Secure => {
            let opened = opened.ok_or_else(|| io::Error::other(format!("{} vanished", path.display())))?;
            opened.secure(OWNED_SDDL)?;
            verdict(&opened.inspect()?).map_err(|why| unsafe_folder(path, &why))
        }
        Step::RemoveEntry => {
            if let Some(opened) = opened {
                opened.delete()?;
            }
            create_checked(path, level)
        }
        Step::RemoveTree => {
            drop(opened);
            // The parents are safe by now: nobody else can put anything in this path's place meanwhile.
            std::fs::remove_dir_all(path)?;
            create_checked(path, level)
        }
        Step::Create => create_checked(path, level),
    }
}

/// Makes the folder (with [`OWNED_SDDL`], or `Frankini` with the list it inherits) and checks it through its handle. A
/// folder that appears meanwhile was made by someone else: an error, not a second try.
fn create_checked(path: &Path, level: Level) -> io::Result<()> {
    match level {
        Level::Root => imp::create_inherited(path)?,
        _ => imp::create_with(path, OWNED_SDDL)?,
    }
    let opened = imp::Opened::open(path)?.ok_or_else(|| io::Error::other(format!("{} vanished", path.display())))?;
    let found = opened.inspect()?;
    match level {
        Level::Root => root_verdict(&found),
        _ => verdict(&found),
    }
    .map_err(|why| unsafe_folder(path, &why))
}

fn remove_all(chain: &[PathBuf; 3]) -> io::Result<()> {
    imp::enable_privileges()?;
    let [frankini, share, radio] = chain;
    if let Some(opened) = imp::Opened::open(radio)? {
        let found = opened.inspect()?;
        if found.reparse || !found.directory {
            opened.delete()?;
        } else {
            drop(opened);
            std::fs::remove_dir_all(radio)?;
        }
    }
    for parent in [share, frankini] {
        // Kept when another product's folder is in it (or it is not there).
        let _ = std::fs::remove_dir(parent);
    }
    Ok(())
}

/// A folder of the broker's own: kept when safe, otherwise removed and made again.
fn own(folder: &Path) -> io::Result<()> {
    match imp::inspect(folder)? {
        Some(found) if verdict(&found).is_ok() => Ok(()),
        Some(_) => {
            remove(folder)?;
            imp::create(folder)?;
            check(folder)
        }
        None => {
            imp::create(folder)?;
            check(folder)
        }
    }
}

fn check(folder: &Path) -> io::Result<()> {
    let found = imp::inspect(folder)?.ok_or_else(|| io::Error::other(format!("{} vanished", folder.display())))?;
    verdict(&found).map_err(|why| unsafe_folder(folder, &why))
}

/// Removes a folder: a junction, a link or a file itself, never what it leads to; a real folder with what is inside
/// (`remove_dir_all` does not follow the junctions inside).
fn remove(folder: &Path) -> io::Result<()> {
    let Some(opened) = imp::Opened::open(folder)? else { return Ok(()) };
    let found = opened.inspect()?;
    if found.reparse || !found.directory {
        opened.delete()
    } else {
        drop(opened);
        std::fs::remove_dir_all(folder)
    }
}

fn unsafe_folder(folder: &Path, why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, format!("{} is not safe: {why}", folder.display()))
}

#[cfg(windows)]
mod imp {
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::{Path, PathBuf};

    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{LocalFree, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, HANDLE, HLOCAL, LUID};
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
        SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        AclSizeInformation, AdjustTokenPrivileges, GetAce, GetAclInformation, GetSecurityDescriptorControl,
        LookupPrivilegeValueW, SetKernelObjectSecurity, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION,
        DACL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_ATTRIBUTES, SE_BACKUP_NAME, SE_DACL_PROTECTED, SE_PRIVILEGE_ENABLED, SE_RESTORE_NAME,
        SE_TAKE_OWNERSHIP_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateDirectoryW, CreateFileW, FileAttributeTagInfo, FileDispositionInfo, GetFileInformationByHandleEx,
        GetFinalPathNameByHandleW, SetFileInformationByHandle, DELETE, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, GETFINALPATHNAMEBYHANDLE_FLAGS, OPEN_EXISTING, READ_CONTROL, VOLUME_NAME_NT, WRITE_DAC,
        WRITE_OWNER,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use super::{Entry, Inspection, SDDL};

    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    /// An access-allowed entry with a condition after its SID; the mask and the SID are where the plain one has them.
    const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;
    const INHERIT_ONLY_ACE: u8 = 0x08;

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    fn sid_text(sid: PSID) -> io::Result<String> {
        let mut text = PWSTR::null();
        // SAFETY: `sid` points into a descriptor alive for the call; `text` is LocalAlloc'd and freed below.
        unsafe {
            ConvertSidToStringSidW(sid, &mut text).map_err(io::Error::other)?;
            let out = text.to_string().map_err(io::Error::other);
            LocalFree(Some(HLOCAL(text.0.cast())));
            out
        }
    }

    /// A security descriptor made from SDDL, freed when dropped.
    struct Descriptor(PSECURITY_DESCRIPTOR);

    impl Descriptor {
        fn from_sddl(sddl: &str) -> io::Result<Descriptor> {
            let sddl: Vec<u16> = std::ffi::OsStr::new(sddl).encode_wide().chain(Some(0)).collect();
            let mut descriptor = PSECURITY_DESCRIPTOR::default();
            // SAFETY: NUL-terminated SDDL; the descriptor is LocalAlloc'd and freed by Drop.
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    PCWSTR(sddl.as_ptr()),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    None,
                )
            }
            .map_err(io::Error::other)?;
            Ok(Descriptor(descriptor))
        }
    }

    impl Drop for Descriptor {
        fn drop(&mut self) {
            // SAFETY: allocated by the conversion, freed once.
            unsafe {
                LocalFree(Some(HLOCAL(self.0 .0)));
            }
        }
    }

    /// One folder (or whatever is in its place), opened on itself: a junction or link is not followed.
    pub struct Opened(OwnedHandle);

    impl Opened {
        /// Opens `path` to read and change its security and to delete it; nothing when it does not exist. With the
        /// installer's backup and restore privileges enabled, the folder's own list does not stand in the way.
        pub fn open(path: &Path) -> io::Result<Option<Opened>> {
            Self::open_for(path, (READ_CONTROL | WRITE_DAC | WRITE_OWNER | DELETE | FILE_READ_ATTRIBUTES).0).or_else(
                |e| match e.raw_os_error() {
                    // Without those privileges (the broker): enough to look and to delete.
                    Some(5) => Self::open_for(path, (READ_CONTROL | DELETE | FILE_READ_ATTRIBUTES).0),
                    _ => Err(e),
                },
            )
        }

        /// Opens `path` to look at it; nothing when it does not exist.
        pub fn look(path: &Path) -> io::Result<Option<Opened>> {
            Self::open_for(path, (READ_CONTROL | FILE_READ_ATTRIBUTES).0)
        }

        fn open_for(path: &Path, access: u32) -> io::Result<Option<Opened>> {
            let name = wide(path);
            // SAFETY: a NUL-terminated path; the handle returned is owned from here on.
            let opened = unsafe {
                CreateFileW(
                    PCWSTR(name.as_ptr()),
                    access,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    None,
                )
            };
            match opened {
                // SAFETY: a valid handle not owned elsewhere.
                Ok(handle) => Ok(Some(Opened(unsafe { OwnedHandle::from_raw_handle(handle.0) }))),
                Err(e)
                    if e.code() == ERROR_FILE_NOT_FOUND.to_hresult()
                        || e.code() == ERROR_PATH_NOT_FOUND.to_hresult() =>
                {
                    Ok(None)
                }
                Err(e) => Err(io::Error::from_raw_os_error(e.code().0 & 0xffff)),
            }
        }

        fn handle(&self) -> HANDLE {
            HANDLE(self.0.as_raw_handle())
        }

        /// Where the opened folder itself is, whatever path led to it (a device path, for a volume without a letter
        /// too).
        pub fn location(&self) -> io::Result<PathBuf> {
            let mut name = [0u16; 1024];
            // SAFETY: an open handle and a buffer of the size given with it.
            let length = unsafe {
                GetFinalPathNameByHandleW(
                    self.handle(),
                    &mut name,
                    GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | VOLUME_NAME_NT.0),
                )
            };
            match name.get(..length as usize) {
                Some([]) => Err(io::Error::last_os_error()),
                Some(name) => Ok(PathBuf::from(std::ffi::OsString::from_wide(name))),
                None => Err(io::Error::other("the folder's own path is too long")),
            }
        }

        /// Its kind, owner and access list, read through the handle.
        pub fn inspect(&self) -> io::Result<Inspection> {
            let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
            // SAFETY: the buffer is the structure of this class, with its size.
            unsafe {
                GetFileInformationByHandleEx(
                    self.handle(),
                    FileAttributeTagInfo,
                    (&mut tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
                    std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
                )
            }
            .map_err(io::Error::other)?;
            let directory = tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0;
            let reparse = tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0;
            if reparse {
                return Ok(Inspection {
                    directory,
                    reparse,
                    owner: String::new(),
                    protected: false,
                    entries: Vec::new(),
                });
            }
            let mut owner = PSID::default();
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut descriptor = PSECURITY_DESCRIPTOR::default();
            // SAFETY: an open handle with READ_CONTROL; the out pointers point into `descriptor`, freed below.
            let status = unsafe {
                GetSecurityInfo(
                    self.handle(),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    Some(&mut owner),
                    None,
                    Some(&mut dacl),
                    None,
                    Some(&mut descriptor),
                )
            };
            if status.0 != 0 {
                return Err(io::Error::from_raw_os_error(status.0 as i32));
            }
            let read = read_descriptor(descriptor, owner, dacl, directory);
            // SAFETY: allocated by GetSecurityInfo, freed once.
            unsafe {
                LocalFree(Some(HLOCAL(descriptor.0)));
            }
            read
        }

        /// Sets the owner and the access list of `sddl` on this object alone. The low-level call: nothing is
        /// propagated to what is inside, so no name below is opened or followed.
        pub fn secure(&self, sddl: &str) -> io::Result<()> {
            let descriptor = Descriptor::from_sddl(sddl)?;
            // SAFETY: an open handle with WRITE_DAC and WRITE_OWNER; the descriptor is alive for the call.
            unsafe {
                SetKernelObjectSecurity(
                    self.handle(),
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    descriptor.0,
                )
            }
            .map_err(io::Error::other)
        }

        /// Deletes what was opened: a junction or a link itself (it was opened unfollowed), a file, or an empty
        /// folder. The entry goes when the handle closes, here.
        pub fn delete(self) -> io::Result<()> {
            let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
            // SAFETY: an open handle with DELETE; the buffer is the structure of this class.
            unsafe {
                SetFileInformationByHandle(
                    self.handle(),
                    FileDispositionInfo,
                    (&disposition as *const FILE_DISPOSITION_INFO).cast(),
                    std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
                )
            }
            .map_err(io::Error::other)
        }
    }

    fn read_descriptor(
        descriptor: PSECURITY_DESCRIPTOR,
        owner: PSID,
        dacl: *mut ACL,
        directory: bool,
    ) -> io::Result<Inspection> {
        let mut control = 0u16;
        let mut revision = 0u32;
        // SAFETY: a descriptor returned by GetSecurityInfo.
        unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) }.map_err(io::Error::other)?;
        let mut entries = Vec::new();
        // No access list at all lets everyone do everything.
        if dacl.is_null() {
            entries.push(Entry::Allow { sid: "S-1-1-0".into(), mask: 0x1000_0000, inherit_only: false });
        } else {
            let mut size = ACL_SIZE_INFORMATION::default();
            // SAFETY: `dacl` points into the descriptor; `size` is the right structure for this class.
            unsafe {
                GetAclInformation(
                    dacl,
                    (&mut size as *mut ACL_SIZE_INFORMATION).cast(),
                    std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                    AclSizeInformation,
                )
            }
            .map_err(io::Error::other)?;
            for index in 0..size.AceCount {
                let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
                // SAFETY: index below the count; the ACE stays inside the descriptor.
                unsafe { GetAce(dacl, index, &mut ace) }.map_err(io::Error::other)?;
                // SAFETY: every ACE starts with its header.
                let header = unsafe { *(ace as *const ACE_HEADER) };
                entries.push(match header.AceType {
                    ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE => {
                        // SAFETY: an access-allowed ACE, with a condition or without; its mask and its SID, which starts
                        // at SidStart.
                        let (mask, sid) = unsafe {
                            let allowed = ace as *mut ACCESS_ALLOWED_ACE;
                            ((*allowed).Mask, PSID(std::ptr::addr_of_mut!((*allowed).SidStart).cast()))
                        };
                        Entry::Allow {
                            sid: sid_text(sid)?,
                            mask,
                            inherit_only: header.AceFlags & INHERIT_ONLY_ACE != 0,
                        }
                    }
                    ACCESS_DENIED_ACE_TYPE => Entry::Deny,
                    other => Entry::Other(other),
                });
            }
        }
        Ok(Inspection {
            directory,
            reparse: false,
            owner: sid_text(owner)?,
            protected: control & SE_DACL_PROTECTED.0 != 0,
            entries,
        })
    }

    /// The folder's (or file's) kind, owner and access list, through one handle on it; nothing when it does not
    /// exist. A junction or link is reported as such and not followed.
    pub fn inspect(path: &Path) -> io::Result<Option<Inspection>> {
        match Opened::look(path)? {
            Some(opened) => opened.inspect().map(Some),
            None => Ok(None),
        }
    }

    /// What `levels` new folders, each made inside the last and the first inside `parent`, would be given when made
    /// with no descriptor of their own (as Windows Installer makes the folders of an install), computed by Windows
    /// from `parent`'s descriptor (`CreatePrivateObjectSecurityEx`, with automatic inheritance and the file system's
    /// generic rights): the first in the list is the one right inside `parent`. The owner is taken from the parent:
    /// the folders an elevated install makes are the administrators' or SYSTEM's, and the parent is judged by the same
    /// rule anyway. `parent` is looked at through a handle on itself.
    pub fn inherited(parent: &Path, levels: usize) -> io::Result<Vec<Inspection>> {
        use windows::Win32::Security::{
            CreatePrivateObjectSecurityEx, DestroyPrivateObjectSecurity, GetSecurityDescriptorDacl,
            GetSecurityDescriptorOwner, GENERIC_MAPPING, GROUP_SECURITY_INFORMATION, SEF_AVOID_OWNER_CHECK,
            SEF_AVOID_PRIVILEGE_CHECK, SEF_DACL_AUTO_INHERIT, SEF_DEFAULT_GROUP_FROM_PARENT,
            SEF_DEFAULT_OWNER_FROM_PARENT,
        };
        // The file system's generic rights: FILE_GENERIC_READ, _WRITE, _EXECUTE and FILE_ALL_ACCESS.
        const FILES: GENERIC_MAPPING = GENERIC_MAPPING {
            GenericRead: 0x0012_0089,
            GenericWrite: 0x0012_0116,
            GenericExecute: 0x0012_00a0,
            GenericAll: 0x001f_01ff,
        };
        /// A descriptor made by CreatePrivateObjectSecurityEx, freed when dropped.
        struct Private(PSECURITY_DESCRIPTOR);
        impl Drop for Private {
            fn drop(&mut self) {
                // SAFETY: made by CreatePrivateObjectSecurityEx, destroyed once.
                let _ = unsafe { DestroyPrivateObjectSecurity(&self.0) };
            }
        }
        let opened = Opened::open_for(parent, (READ_CONTROL | FILE_READ_ATTRIBUTES).0)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{} is not there", parent.display())))?;
        let mut parent_descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: an open handle with READ_CONTROL; the descriptor is LocalAlloc'd and freed below.
        let status = unsafe {
            GetSecurityInfo(
                opened.handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                None,
                Some(&mut parent_descriptor),
            )
        };
        if status.0 != 0 {
            return Err(io::Error::from_raw_os_error(status.0 as i32));
        }
        let flags = SEF_DACL_AUTO_INHERIT
            | SEF_DEFAULT_OWNER_FROM_PARENT
            | SEF_DEFAULT_GROUP_FROM_PARENT
            | SEF_AVOID_PRIVILEGE_CHECK
            | SEF_AVOID_OWNER_CHECK;
        let mut made: Vec<Private> = Vec::with_capacity(levels);
        let mut found = Vec::with_capacity(levels);
        let result = (|| {
            for _ in 0..levels {
                let above = made.last().map(|p| p.0).unwrap_or(parent_descriptor);
                let mut new = PSECURITY_DESCRIPTOR::default();
                // SAFETY: a valid parent descriptor; no creator descriptor, object type or token (the owner and the
                // group come from the parent); the new descriptor is destroyed by `Private`.
                unsafe { CreatePrivateObjectSecurityEx(Some(above), None, &mut new, None, true, flags, None, &FILES) }
                    .map_err(io::Error::other)?;
                made.push(Private(new));
                let mut owner = PSID::default();
                let mut dacl: *mut ACL = std::ptr::null_mut();
                let mut present = windows::core::BOOL(0);
                let mut defaulted = windows::core::BOOL(0);
                // SAFETY: the descriptor just made; the out pointers point into it.
                unsafe {
                    GetSecurityDescriptorOwner(new, &mut owner, &mut defaulted).map_err(io::Error::other)?;
                    GetSecurityDescriptorDacl(new, &mut present, &mut dacl, &mut defaulted)
                        .map_err(io::Error::other)?;
                }
                if !present.as_bool() {
                    dacl = std::ptr::null_mut();
                }
                found.push(read_descriptor(new, owner, dacl, true)?);
            }
            Ok(())
        })();
        drop(made);
        // SAFETY: allocated by GetSecurityInfo, freed once, after the descriptors made from it.
        unsafe {
            LocalFree(Some(HLOCAL(parent_descriptor.0)));
        }
        result.map(|()| found)
    }

    /// Makes the folder with the protected descriptor. One that exists already is an error: the caller removed it.
    pub fn create(path: &Path) -> io::Result<()> {
        create_with(path, SDDL)
    }

    /// Makes the folder with the list it inherits from its parent, as Windows makes any folder.
    pub fn create_inherited(path: &Path) -> io::Result<()> {
        let name = wide(path);
        // SAFETY: a NUL-terminated path; no descriptor: the parent's inheritable entries apply.
        unsafe { CreateDirectoryW(PCWSTR(name.as_ptr()), None) }
            .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xffff))
    }

    /// Makes the folder with the descriptor `sddl`.
    pub fn create_with(path: &Path, sddl: &str) -> io::Result<()> {
        let descriptor = Descriptor::from_sddl(sddl)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0 .0,
            bInheritHandle: false.into(),
        };
        let name = wide(path);
        // SAFETY: a NUL-terminated path and a descriptor alive for the call.
        unsafe { CreateDirectoryW(PCWSTR(name.as_ptr()), Some(&attributes)) }
            .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xffff))
    }

    /// The installer's process (SYSTEM) enables the privileges it holds to open, own and remove a folder whatever its
    /// list says: backup, restore and taking ownership.
    pub fn enable_privileges() -> io::Result<()> {
        let mut token = HANDLE::default();
        // SAFETY: the current process's pseudo-handle; `token` is owned right after.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) }
            .map_err(io::Error::other)?;
        // SAFETY: a valid handle, owned from here on.
        let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
        for name in [SE_BACKUP_NAME, SE_RESTORE_NAME, SE_TAKE_OWNERSHIP_NAME] {
            let mut luid = LUID::default();
            // SAFETY: a constant privilege name; `luid` receives its value.
            unsafe { LookupPrivilegeValueW(PCWSTR::null(), name, &mut luid) }.map_err(io::Error::other)?;
            let privileges = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
            };
            // SAFETY: one privilege in a structure of its size; nothing previous is asked for.
            unsafe { AdjustTokenPrivileges(HANDLE(token.as_raw_handle()), false, Some(&privileges), 0, None, None) }
                .map_err(io::Error::other)?;
            // AdjustTokenPrivileges succeeds without enabling a privilege the token does not hold.
            let held = std::io::Error::last_os_error().raw_os_error() != Some(1300);
            if !held {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "the data folders are prepared by the installer, as SYSTEM",
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow(sid: &str, mask: u32) -> Entry {
        Entry::Allow { sid: sid.into(), mask, inherit_only: false }
    }

    fn good() -> Inspection {
        Inspection {
            directory: true,
            reparse: false,
            owner: "S-1-5-18".into(),
            protected: true,
            entries: vec![allow("S-1-5-18", 0x1f01ff), allow("S-1-5-32-544", 0x1f01ff)],
        }
    }

    #[test]
    fn only_a_protected_folder_of_the_system_or_the_administrators_is_trusted() {
        assert_eq!(verdict(&good()), Ok(()));
        assert!(verdict(&Inspection { owner: "S-1-5-32-544".into(), ..good() }).is_ok());
        // A deny entry for someone else is fine; an allow is not.
        let mut deny = good();
        deny.entries.push(Entry::Deny);
        assert!(verdict(&deny).is_ok());
        let user = "S-1-5-21-1-2-3-1001";
        assert_eq!(verdict(&Inspection { owner: user.into(), ..good() }), Err(format!("its owner is {user}")));
        let mut users = good();
        users.entries.push(allow("S-1-5-32-545", 0x1200a9));
        assert_eq!(verdict(&users), Err("its access list allows S-1-5-32-545".into()));
        assert!(verdict(&Inspection { protected: false, ..good() }).is_err());
        assert_eq!(verdict(&Inspection { reparse: true, ..good() }), Err("it is a junction or a link".into()));
        assert!(verdict(&Inspection { directory: false, ..good() }).is_err());
    }

    #[test]
    fn frankini_inherits_its_list_but_nobody_else_may_remove_or_replace_what_is_in_it() {
        // As %ProgramData% gives it: SYSTEM and the Administrators full, the users read and run, and add files and
        // folders; the creator's own rights for what is made inside only.
        let inherited = Inspection {
            protected: false,
            entries: vec![
                allow("S-1-5-18", 0x1f01ff),
                allow("S-1-5-32-544", 0x1f01ff),
                allow("S-1-5-32-545", 0x1200a9),
                allow("S-1-5-32-545", 0x000116),
                Entry::Allow { sid: "S-1-3-0".into(), mask: 0x1000_0000, inherit_only: true },
            ],
            ..good()
        };
        assert_eq!(root_verdict(&inherited), Ok(()));
        for (mask, what) in [
            (0x40, "delete child"),
            (0x1_0000, "delete"),
            (0x4_0000, "write DAC"),
            (0x8_0000, "owner"),
            (0x4000_0000, "generic write"),
        ] {
            let mut open = inherited.clone();
            open.entries.push(allow("S-1-5-32-545", mask));
            assert!(root_verdict(&open).is_err(), "{what}");
        }
        assert!(root_verdict(&Inspection { owner: "S-1-5-21-1-2-3-1001".into(), ..inherited.clone() }).is_err());
        assert!(root_verdict(&Inspection { reparse: true, ..inherited.clone() }).is_err());
        let mut other = inherited;
        other.entries.push(Entry::Other(5));
        assert!(root_verdict(&other).is_err());
    }

    #[test]
    fn an_entry_of_a_kind_not_understood_is_not_trusted() {
        // An object ACE, plain (5) or with a condition (11), may grant anyone anything: not judged here, so refused.
        for kind in [5u8, 11, 0x20] {
            let mut other = good();
            other.entries.push(Entry::Other(kind));
            assert_eq!(verdict(&other), Err(format!("its access list has an entry of type {kind}")));
        }
    }

    #[test]
    fn the_installer_removes_what_stands_in_a_folder_s_place_and_refuses_a_parent_of_someone_else() {
        let user = Inspection { owner: "S-1-5-21-1-2-3-1001".into(), protected: false, ..good() };
        let link = Inspection { reparse: true, directory: true, ..good() };
        let file = Inspection { directory: false, ..good() };
        let loose = Inspection { protected: false, entries: vec![allow("S-1-5-32-545", 0x1200a9)], ..good() };
        for level in [Level::Root, Level::Parent, Level::Own, Level::Fresh] {
            assert_eq!(plan(level, None), Step::Create, "{level:?}");
            // A junction or a file in the folder's place goes itself, whoever made it, unfollowed.
            assert_eq!(plan(level, Some(&link)), Step::RemoveEntry, "{level:?}");
            assert_eq!(plan(level, Some(&file)), Step::RemoveEntry, "{level:?}");
        }
        // A parent is shared with what else is in it: never removed, refused when it is someone else's.
        assert!(matches!(plan(Level::Parent, Some(&user)), Step::Refuse(why) if why.contains("S-1-5-21-1-2-3-1001")));
        assert_eq!(plan(Level::Parent, Some(&loose)), Step::Secure);
        assert_eq!(plan(Level::Parent, Some(&good())), Step::Secure);
        // Radio someone else made goes with what is in it, and so does one whose list let others in (what is inside
        // cannot be trusted); a safe one is kept as it is on an update.
        assert_eq!(plan(Level::Own, Some(&user)), Step::RemoveTree);
        assert_eq!(plan(Level::Own, Some(&loose)), Step::RemoveTree);
        assert_eq!(plan(Level::Own, Some(&Inspection { protected: false, ..good() })), Step::RemoveTree);
        assert_eq!(plan(Level::Own, Some(&good())), Step::Keep);
        // Frankini keeps the list it inherits; refused when someone else owns it.
        assert_eq!(plan(Level::Root, Some(&loose)), Step::Keep);
        assert!(matches!(plan(Level::Root, Some(&user)), Step::Refuse(_)));
        // A first install starts from an empty Radio whatever was there.
        assert_eq!(plan(Level::Fresh, Some(&good())), Step::RemoveTree);
        assert_eq!(plan(Level::Fresh, Some(&user)), Step::RemoveTree);
    }

    #[cfg(windows)]
    fn junction(link: &Path, target: &Path) {
        let made =
            std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(link).arg(target).output().unwrap();
        assert!(made.status.success(), "{made:?}");
    }

    #[cfg(windows)]
    #[test]
    fn a_folder_a_user_made_and_a_junction_are_refused() {
        let base = std::env::temp_dir().join(format!("frankini-secure-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        // Made by this (non-SYSTEM) test: owned by its user, inheriting its parent's list.
        let made = imp::inspect(&base).unwrap().expect("there");
        assert!(made.directory && !made.reparse);
        assert!(verdict(&made).is_err());
        // A junction is reported as one and not followed.
        let link = base.join("link");
        let target = base.join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("kept.txt"), b"x").unwrap();
        junction(&link, &target);
        let found = imp::inspect(&link).unwrap().expect("there");
        assert!(found.reparse);
        assert_eq!(verdict(&found), Err("it is a junction or a link".into()));
        // Removing it removes the junction alone, through its own handle.
        remove(&link).unwrap();
        assert!(target.join("kept.txt").exists() && !link.exists());
        assert_eq!(imp::inspect(&base.join("missing")).unwrap(), None);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn a_folder_made_through_a_junction_is_not_taken_for_one_in_its_place() {
        let base = std::env::temp_dir().join(format!("frankini-secure-dir-place-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (frankini, elsewhere) = (base.join("Frankini"), base.join("elsewhere"));
        std::fs::create_dir_all(frankini.join("Share")).unwrap();
        std::fs::create_dir_all(elsewhere.join("Share")).unwrap();
        let why = |share: &Path| holds(&frankini, share).unwrap_err().to_string();
        // In its place: judged as any folder, and this test's user is its owner.
        assert!(why(&frankini.join("Share")).contains("its owner is"), "{}", why(&frankini.join("Share")));
        // Made while a junction stood in the folder's place, gone since or still there.
        assert!(why(&elsewhere.join("Share")).contains("goes elsewhere"));
        std::fs::remove_dir_all(&frankini).unwrap();
        junction(&frankini, &elsewhere);
        assert!(why(&frankini.join("Share")).contains("goes elsewhere"));
        std::fs::remove_dir(&frankini).unwrap();
        std::fs::remove_dir_all(&base).unwrap();
    }

    fn program(directory: bool, owner: &str, entries: Vec<Entry>) -> Inspection {
        Inspection { directory, reparse: false, owner: owner.into(), protected: false, entries }
    }

    #[test]
    fn a_client_program_and_its_folders_are_changed_by_the_system_and_the_administrators_alone() {
        const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
        let users_read = allow("S-1-5-32-545", 0x1200a9);
        let fine = |directory: bool| {
            program(directory, TRUSTED_INSTALLER, vec![allow(TRUSTED_INSTALLER, 0x1f01ff), users_read.clone()])
        };
        assert_eq!(program_verdict(ProgramPart::Program, &fine(false)), Ok(()));
        assert_eq!(program_verdict(ProgramPart::Folder, &fine(true)), Ok(()));
        assert_eq!(program_verdict(ProgramPart::Above { root: false }, &fine(true)), Ok(()));
        // A file where the program should be a folder, and the other way round.
        assert!(program_verdict(ProgramPart::Program, &fine(true)).is_err());
        assert!(program_verdict(ProgramPart::Folder, &fine(false)).is_err());
        // An owner of the user's.
        let mine = program(true, "S-1-5-21-1-2-3-1001", vec![users_read.clone()]);
        assert!(program_verdict(ProgramPart::Folder, &mine).is_err());
        // The users may add a file to the program's folder (C:'s Authenticated Users entry inherited by a folder
        // made there): refused for the folder, fine for a folder above, which cannot be swapped with it.
        let add = program(true, "S-1-5-32-544", vec![allow("S-1-5-11", 0x0004), users_read.clone()]);
        assert!(program_verdict(ProgramPart::Folder, &add).is_err());
        assert_eq!(program_verdict(ProgramPart::Above { root: true }, &add), Ok(()));
        // Modify for the users (a folder made under a drive's root): the program's folder and any folder above refused,
        // the drive's root itself not (it cannot be removed or renamed).
        let modify = program(true, "S-1-5-18", vec![allow("S-1-5-11", 0x1301bf)]);
        assert!(program_verdict(ProgramPart::Folder, &modify).is_err());
        // The refusal says who and which rights, by the names the security settings show.
        assert_eq!(
            program_verdict(ProgramPart::Above { root: false }, &modify),
            Err("its access list gives Authenticated Users (S-1-5-11) the right to delete (0x00010000)".into())
        );
        assert!(program_verdict(ProgramPart::Above { root: false }, &modify).is_err());
        assert_eq!(program_verdict(ProgramPart::Above { root: true }, &modify), Ok(()));
        let delete_child = program(true, "S-1-5-18", vec![allow("S-1-5-11", 0x0040)]);
        assert!(program_verdict(ProgramPart::Above { root: true }, &delete_child).is_err());
        // What applies only to what is made inside gives nothing here; an entry not understood is not trusted.
        let creator = Entry::Allow { sid: "S-1-3-0".into(), mask: 0x1f01ff, inherit_only: true };
        assert_eq!(program_verdict(ProgramPart::Folder, &program(true, "S-1-5-18", vec![creator])), Ok(()));
        assert!(program_verdict(ProgramPart::Folder, &program(true, "S-1-5-18", vec![Entry::Other(5)])).is_err());
        let link = Inspection { reparse: true, ..fine(true) };
        assert!(program_verdict(ProgramPart::Above { root: false }, &link).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_own_programs_pass_and_a_user_s_do_not() {
        let system = std::env::var_os("SystemRoot").map(std::path::PathBuf::from).unwrap();
        check_program(&system.join("System32").join("cmd.exe")).unwrap();
        let missing = system.join("System32").join("no-such-program-here.exe");
        assert!(check_program(&missing).is_err());
        // A program this test's account made, in a folder only that account, SYSTEM and the Administrators may
        // change: made here rather than taken from where the tests were built, whose access list depends on the
        // machine. An account that may change programs anyway (SYSTEM) makes no user's program: nothing to refuse.
        let me = crate::pipe::current_user_sid().unwrap();
        if PROGRAM_TRUSTED.contains(&me.as_str()) {
            eprintln!("skipped the user's program: this test runs as {me}, an account trusted with programs");
            return;
        }
        let base = std::env::temp_dir().join(format!("frankini-secure-program-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let opened = imp::Opened::open(&base).unwrap().unwrap();
        opened.secure(&format!("O:{me}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me})")).unwrap();
        drop(opened);
        let mine = base.join("program.exe");
        std::fs::write(&mine, b"MZ").unwrap();
        assert_eq!(check_program(&mine).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn the_folders_an_install_would_make_get_what_their_parent_passes_on() {
        let base = std::env::temp_dir().join(format!("frankini-secure-inherit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let me = crate::pipe::current_user_sid().unwrap();
        // Modify for the Authenticated Users on what is made inside (as C:\ gives it), and the right to add a folder
        // for the Users on the first level below only; the users' read and run on files only.
        let sddl = format!(
            "O:{me}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me})(A;OICIIO;0x1301bf;;;AU)(A;CINP;0x4;;;BU)\
             (A;OI;0x1200a9;;;BU)"
        );
        let opened = imp::Opened::open(&base).unwrap().unwrap();
        opened.secure(&sddl).unwrap();
        drop(opened);
        let made = imp::inherited(&base, 2).unwrap();
        assert_eq!(made.len(), 2);
        let effective = |inspection: &Inspection, sid: &str| -> u32 {
            inspection
                .entries
                .iter()
                .filter_map(|e| match e {
                    Entry::Allow { sid: s, mask, inherit_only: false } if s == sid => Some(*mask),
                    _ => None,
                })
                .fold(0, |all, mask| all | mask)
        };
        for level in &made {
            assert!(level.directory && !level.reparse && !level.protected);
            assert_eq!(level.owner, me);
            assert_eq!(effective(level, "S-1-5-11"), 0x1301bf);
            assert_eq!(effective(level, "S-1-5-18"), 0x1f01ff);
        }
        // Passed on to the first level only; and what is for files only is no right on a folder.
        assert_eq!(effective(&made[0], "S-1-5-32-545"), 0x4);
        assert_eq!(effective(&made[1], "S-1-5-32-545"), 0);
        assert!(program_verdict(ProgramPart::Above { root: false }, &made[0]).is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn an_install_folder_is_checked_before_it_is_there() {
        let program_files = std::env::var_os("ProgramFiles").map(std::path::PathBuf::from).unwrap();
        // Under Program Files, made by the install: fine, the folder itself and one more level.
        let name = format!("frankini-no-such-folder-{}", std::process::id());
        assert!(!program_files.join(&name).exists());
        check_install_folder(&program_files.join(&name)).unwrap();
        check_install_folder(&program_files.join(&name).join("Share")).unwrap();
        check_install_folder(Path::new(&format!("{}\\{name}\\", program_files.display()))).unwrap();
        // A folder made right under the drive's root inherits the Authenticated Users' Modify: refused, naming the
        // folder the install would make there.
        let drive = program_files.ancestors().last().unwrap().to_path_buf();
        let under_root = drive.join(&name);
        assert!(!under_root.exists());
        let error = check_install_folder(&under_root.join("Share")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error.to_string().starts_with(&format!("{} cannot be trusted", under_root.display())), "{error}");
        // A folder of the user's own.
        let base = std::env::temp_dir().join(format!("frankini-secure-install-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        if !PROGRAM_TRUSTED.contains(&crate::pipe::current_user_sid().unwrap().as_str()) {
            assert!(check_install_folder(&base.join("Share")).is_err());
        }
        // A junction in the folder's place, and paths that are not full paths on a drive.
        let target = base.join("target");
        std::fs::create_dir(&target).unwrap();
        junction(&base.join("link"), &target);
        assert!(check_install_folder(&base.join("link")).unwrap_err().to_string().contains("junction"));
        for wrong in ["Share", r"\\server\share\Share", r"C:\Program Files\..\Share"] {
            assert_eq!(check_install_folder(Path::new(wrong)).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
        remove(&base.join("link")).unwrap();
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn an_install_folder_someone_else_could_change_or_not_empty_is_refused() {
        let base = std::env::temp_dir().join(format!("frankini-prepare-install-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        // The test's own folder: its owner is the user running the test, and it inherits the user's full control.
        if !PROGRAM_TRUSTED.contains(&crate::pipe::current_user_sid().unwrap().as_str()) {
            let error = prepare_install_folder(&base, false).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        }
        // A folder that only SYSTEM, the administrators and TrustedInstaller can change, already there: kept on an
        // update, refused on a first install when something is in it. Windows' own folder is one.
        let windows = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        prepare_install_folder(&windows.join("System32"), false).unwrap();
        let error = prepare_install_folder(&windows.join("System32"), true).unwrap_err();
        assert!(error.to_string().contains("not empty"), "{error}");
        // A junction in the folder's place.
        let target = base.join("target");
        std::fs::create_dir(&target).unwrap();
        junction(&base.join("link"), &target);
        assert!(prepare_install_folder(&base.join("link"), false).is_err());
        remove(&base.join("link")).unwrap();
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// The list Windows leaves on a program's folder once a package registered with it as its external location names
    /// it: an entry with a condition and one for the package, both to read and run. The folder stays trusted; the same
    /// entry with a right to change it does not, whatever its condition.
    #[cfg(windows)]
    #[test]
    fn the_entries_windows_adds_for_a_registered_package_are_judged_by_their_rights() {
        let base = std::env::temp_dir().join(format!("frankini-secure-package-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let me = crate::pipe::current_user_sid().unwrap();
        let package = "S-1-15-3-1024-1-2-3-4-5-6-7-8";
        let judged = |rights: &str| {
            let sddl = format!(
                "O:{me}D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me})(A;OICI;0x1200a9;;;{package})\
                 (XA;OICI;{rights};;;BU;(WIN://SYSAPPID Contains \"Frankini.Share_ye5bmehqp1cmc\"))"
            );
            let opened = imp::Opened::open(&base).unwrap().unwrap();
            opened.secure(&sddl).unwrap();
            let mut found = opened.inspect().unwrap();
            // This test is not SYSTEM: its own ownership and entry are taken for SYSTEM's.
            found.owner = "S-1-5-18".into();
            found.entries.retain(|entry| !matches!(entry, Entry::Allow { sid, .. } if *sid == me));
            found
        };
        let read = judged("0x1200a9");
        assert!(read.entries.contains(&allow("S-1-5-32-545", 0x1200a9)), "{:?}", read.entries);
        assert!(!read.entries.iter().any(|entry| matches!(entry, Entry::Other(_))));
        assert_eq!(program_verdict(ProgramPart::Folder, &read), Ok(()));
        assert!(
            verdict(&Inspection { protected: true, ..read }).is_err(),
            "the service's own folder: nobody else at all"
        );
        assert!(program_verdict(ProgramPart::Folder, &judged("0x1301bf")).is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn a_protected_list_set_on_a_handle_is_read_back_and_touches_nothing_inside() {
        let base = std::env::temp_dir().join(format!("frankini-secure-handle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let inside = base.join("inside");
        std::fs::create_dir(&inside).unwrap();
        let before = imp::inspect(&inside).unwrap().unwrap();
        // This test is not SYSTEM: it keeps itself as the owner, with full control, beside SYSTEM and the
        // Administrators.
        let me = crate::pipe::current_user_sid().unwrap();
        let sddl = format!("O:{me}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me})");
        let opened = imp::Opened::open(&base).unwrap().unwrap();
        opened.secure(&sddl).unwrap();
        let after = opened.inspect().unwrap();
        assert!(after.protected && after.directory && !after.reparse);
        assert_eq!(after.owner, me);
        assert_eq!(
            after.entries,
            vec![allow("S-1-5-18", 0x1f01ff), allow("S-1-5-32-544", 0x1f01ff), allow(&me, 0x1f01ff)]
        );
        // Nothing was propagated to what was inside already.
        assert_eq!(imp::inspect(&inside).unwrap().unwrap(), before);
        drop(opened);
        std::fs::remove_dir_all(&base).unwrap();
    }
}
