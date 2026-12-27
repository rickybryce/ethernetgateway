//! The process-wide table of which image is mounted on which drive, and which
//! drives CP/M sessions are currently sitting on.
//!
//! # Why the table is global
//!
//! Every CP/M session shares one set of drive folders, and now one set of
//! mounted images.  Two sessions writing the same image through *separate*
//! handles would each keep their own idea of the directory and each write it
//! back, and the loser's files would vanish — a corruption the per-file
//! `CPM_WRITERS` claim in `cpm/fs.rs` cannot prevent, because it guards files
//! within a filesystem and this is damage to the filesystem itself.  So an
//! image is opened once and shared: one [`ImageFs`], behind one mutex, however
//! many sessions reach it.
//!
//! # Why mounting is live
//!
//! A mount or unmount takes effect immediately, in every session, including
//! ones already inside the emulator.  That is safe for a reason worth stating,
//! because it is not obvious: a session that is *using* a drive is holding an
//! `Arc` to its `ImageFs`, and replacing the table entry does not disturb that.
//! The old filesystem stays alive and consistent until the last user of it lets
//! go.  There is no moment at which a half-finished operation finds its disk
//! swapped underneath it.
//!
//! So the in-use check below is **not** what makes this correct — the `Arc` and
//! the mutex are.  What the check prevents is *confusion*: someone sitting at
//! `B>` who suddenly finds a different disk there, or who unmounts what they
//! are working on and cannot understand why their next `DIR` disagrees.  That
//! is a real thing to protect people from, but it is a usability guard, and it
//! is worth being clear about which kind of guard it is.

use super::fs::ImageFs;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use crate::cpm::fs::NUM_DRIVES;

/// One mounted image.
#[derive(Clone)]
pub struct Mount {
    /// Absolute path of the image file.
    pub path: PathBuf,
    /// Bare filename, as the UIs show it.
    pub filename: String,
    /// Format token it was mounted as.
    pub format: &'static str,
    /// True when this mount refuses writes — either the image was identified by
    /// sniffing rather than by name, the file itself is read-only, or the
    /// directory arrived damaged.
    ///
    /// **This is our BDOS's answer, and it has no authority over a booted
    /// disk.** Two of its three causes are statements about *our* writer: that
    /// we are not sure enough of the format to place a record, or that the
    /// directory we read does not add up. A booted guest asks neither of us —
    /// it owns the format and writes whole sectors — so the boot path reads
    /// [`Mount::host_read_only`] instead. See `plan_boot_disks`.
    pub read_only: bool,
    /// Why it is read-only, for the UIs to explain.  Empty when it is not.
    pub read_only_reason: String,
    /// The host would not let anyone write this file.
    ///
    /// Kept apart from [`Mount::read_only`] because it is the one cause that
    /// survives leaving our filesystem behind: it is the write-protect tab, a
    /// fact about the file rather than an opinion about its contents. A booted
    /// guest is refused writes to this image for this reason and no other.
    pub host_read_only: bool,
    /// The shared filesystem.  Cloning a `Mount` clones this handle, which is
    /// the point: everyone gets the same one.
    pub fs: Arc<Mutex<ImageFs>>,
}

impl std::fmt::Debug for Mount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mount")
            .field("filename", &self.filename)
            .field("format", &self.format)
            .field("read_only", &self.read_only)
            .field("host_read_only", &self.host_read_only)
            .finish()
    }
}

/// Drive A:–P:, each either empty or holding a mounted image.
type Table = Vec<Option<Mount>>;

fn table() -> &'static RwLock<Table> {
    static TABLE: OnceLock<RwLock<Table>> = OnceLock::new();
    TABLE.get_or_init(|| RwLock::new(vec![None; NUM_DRIVES as usize]))
}

/// What one live CP/M session is doing with the drives.
#[derive(Debug, Clone, Default)]
struct SessionUse {
    /// The drive its prompt is sitting on.
    current: u8,
    /// Drives it has an unfinished write on.
    writing: BTreeSet<u8>,
}

fn sessions() -> &'static Mutex<HashMap<u64, SessionUse>> {
    static SESSIONS: OnceLock<Mutex<HashMap<u64, SessionUse>>> = OnceLock::new();
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Poisoning is not a reason to stop serving CP/M sessions: a panic in one
/// session's BDOS call must not take the mount table out for everybody.
macro_rules! lock {
    ($m:expr) => {
        $m.lock().unwrap_or_else(|e| e.into_inner())
    };
}

// ---- mount table --------------------------------------------------------
//
// `all` and `any_mounted`, and the `path` field, are read by the mount
// screens and by code that reports on a mount.

/// The image mounted on a drive, if any.
pub fn get(drive0: u8) -> Option<Mount> {
    let t = table().read().unwrap_or_else(|e| e.into_inner());
    t.get(drive0 as usize).and_then(|m| m.clone())
}

/// Every mount, for the UIs.  Index 0 is A:.
pub fn all() -> Vec<Option<Mount>> {
    table().read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Put a mount on a drive, replacing whatever was there.
///
/// The caller has already opened and identified the image; this only publishes
/// it.  Refuses a drive letter past P:.
///
/// A drive that failed to come back from a boot stops being recorded as such
/// the moment anything is mounted on it -- see [`note_unrestored`].
///
/// Tests only: the product publishes through [`mount_exclusive`], which also
/// refuses an image that became busy while it was being opened.
#[cfg(test)]
pub fn mount(drive0: u8, mount: Mount) -> Result<(), String> {
    if drive0 >= NUM_DRIVES {
        return Err(format!("no such drive ({drive0})"));
    }
    let mut t = table().write().unwrap_or_else(|e| e.into_inner());
    t[drive0 as usize] = Some(mount);
    drop(t);
    lock!(unrestored_table()).remove(&drive0);
    Ok(())
}

/// Publish a mount only if its image is still free, deciding that and
/// publishing under the same locks.
///
/// [`super::mount_image`] asks [`drive_holding`] and [`is_image_booted`] first,
/// and then spends milliseconds identifying and opening the file before it
/// publishes -- a check-then-act with the whole gap between. Two screens
/// mounting one disk on two drives both passed the check and both published:
/// two `ImageFs` over one file, the exact hazard the check exists for. A boot
/// claiming the image inside that gap was the same race with a worse ending,
/// the guest rewriting the file under a live mount. The early checks stay,
/// because they answer before any work is done; this is the one that decides.
///
/// The locks are taken in [`lend_for_boot`]'s order (loans, then the table),
/// and the boot claims last, so neither side can see the other half-done: a
/// claim made before this publishes is refused here, and one made after finds
/// the mount in the table when the boot plans its drives. `restoring` skips
/// the boot test, because a booted session giving back its own drive still
/// holds its claim -- and the loan test below, because that drive is the one
/// it lent.
///
/// **A drive lent to a boot is refused here too, not only up front.**
/// [`check_can_change`] refuses it before any work is done, and a boot could
/// borrow the drive in the gap after: the new mount was then published over the
/// loan, and the boot's restore -- which comes back with `restoring` set --
/// replaced it with the old image when the session ended, silently.
pub fn mount_exclusive(drive0: u8, mount: Mount, restoring: bool) -> Result<(), String> {
    if drive0 >= NUM_DRIVES {
        return Err(format!("no such drive ({drive0})"));
    }
    let key = mount.path.canonicalize().unwrap_or_else(|_| mount.path.clone());
    let lent = lock!(borrowed());
    let mut t = table().write().unwrap_or_else(|e| e.into_inner());
    let mut unrestored = lock!(unrestored_table());
    let booted = lock!(booted_images());
    // By which file it is, not by how its name is spelled: see
    // [`holds_same_file`].
    let elsewhere = holds_same_file(&t, &lent, &unrestored, &mount.path)
        .into_iter()
        .find(|d| *d != drive0);
    if let Some(other) = elsewhere {
        return Err(format!(
            "{} is already mounted on drive {}: - unmount it there first",
            mount.filename,
            (b'A' + other) as char
        ));
    }
    if !restoring && lent.contains_key(&drive0) {
        return Err(format!(
            "drive {}: is held by a booted disk - it comes back when that session ends",
            (b'A' + drive0) as char
        ));
    }
    if !restoring && booted.contains(&key) {
        return Err(format!(
            "{} is being run by a booted session - it cannot be mounted at the same time",
            mount.filename
        ));
    }
    t[drive0 as usize] = Some(mount);
    unrestored.remove(&drive0);
    Ok(())
}

/// Take the mount off a drive, returning what was there.
///
/// The drive's host folder becomes visible again — its files were never
/// touched while the image was mounted.  Any session still using the image
/// keeps a working handle to it until it lets go; see the module comment.
pub fn unmount(drive0: u8) -> Option<Mount> {
    let mut t = table().write().unwrap_or_else(|e| e.into_inner());
    t.get_mut(drive0 as usize).and_then(|slot| slot.take())
}

/// Drop every mount.  Used when the emulator is disabled.
///
/// The record of drives that did not come back from a boot goes too: with
/// every mount gone it would leave those drives the only ones the screens
/// still show, and re-enabling remounts from `cpm_mounts`, which retries them
/// anyway.
pub fn clear_all() {
    let mut t = table().write().unwrap_or_else(|e| e.into_inner());
    for slot in t.iter_mut() {
        *slot = None;
    }
    drop(t);
    lock!(unrestored_table()).clear();
}

// ---- who is using what --------------------------------------------------

/// How a drive is being used right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Usage {
    /// Sessions whose prompt is on this drive.
    pub sitting: usize,
    /// Sessions part-way through a write to this drive.  A mount change here
    /// is the one that would actually confuse a running program.
    pub writing: usize,
}

impl Usage {
    /// A short phrase for the UIs, or `None` when the drive is idle.
    pub fn describe(&self) -> Option<String> {
        if self.writing > 0 {
            Some(format!(
                "{} session{} writing",
                self.writing,
                if self.writing == 1 { "" } else { "s" }
            ))
        } else if self.sitting > 0 {
            Some(format!(
                "in use by {} session{}",
                self.sitting,
                if self.sitting == 1 { "" } else { "s" }
            ))
        } else {
            None
        }
    }
}

/// Current usage of every drive.  Index 0 is A:.
pub fn usage() -> Vec<Usage> {
    let mut out = vec![Usage::default(); NUM_DRIVES as usize];
    for use_ in lock!(sessions()).values() {
        if let Some(u) = out.get_mut(use_.current as usize) {
            u.sitting += 1;
        }
        for d in &use_.writing {
            if let Some(u) = out.get_mut(*d as usize) {
                u.writing += 1;
            }
        }
    }
    out
}

/// Usage of one drive.
pub fn usage_of(drive0: u8) -> Usage {
    usage().get(drive0 as usize).copied().unwrap_or_default()
}

/// Reason the mount screens cannot be operated at all, if there is one.
///
/// Separate from the per-drive checks below because it is not about a drive:
/// with the emulator off there is no live mount table to change.
///
/// One string, in one place, because three screens phrasing this three ways is
/// how they drift — and because a fourth surface must inherit the rule rather
/// than restate it.
pub fn mounts_unavailable() -> Option<String> {
    if crate::config::get_config().cpm_emu_enabled {
        return None;
    }
    Some("the CP/M emulator is off - turn it on to change drives".to_string())
}

/// Refuse a mount change while somebody is on the drive.
///
/// Not a correctness guard — see the module comment — but the difference
/// between an operator changing a disk and a user watching their disk change
/// under them.
///
/// **Also refuses while the emulator is off**, and that one *is* a correctness
/// guard, in the only place all three screens pass through. Turning the
/// emulator off calls [`clear_all`], so the live table is empty and
/// `image::current_mounts_value` deliberately reports `cpm_mounts` instead of
/// it — otherwise one Save would rewrite the operator's drives as none. But the
/// mount screens were not gated the same way: a mount made with the emulator
/// off really happened in the live registry, the screen re-seeded from it and
/// said "B: foo.dsk (Altair 88-DCDD ...)", and then the config was written back
/// with its *old* value. The change survived until the next restart and then
/// vanished, with nothing having reported a problem. Refusing here makes the
/// screen say why instead of confirming what it did not save.
///
/// Deliberately not in `mount_image_unchecked`, so [`super::restore_mount`] can
/// still hand a booted session's drive back: that is not an operator's change,
/// and refusing it would leave a drive neither mounted nor lent.
pub fn check_can_change(drive0: u8) -> Result<(), String> {
    if let Some(why) = mounts_unavailable() {
        return Err(why);
    }
    if lock!(borrowed()).contains_key(&drive0) {
        return Err(format!(
            "drive {}: is held by a booted disk - it comes back when that session ends",
            (b'A' + drive0) as char
        ));
    }
    let u = usage_of(drive0);
    match u.describe() {
        Some(what) => Err(format!(
            "drive {}: is {} - try again once that session leaves CP/M",
            (b'A' + drive0) as char,
            what
        )),
        None => Ok(()),
    }
}

/// Drop every mount *and* every session record.
///
/// Tests need both: `CpmFs::new` registers a session sitting on drive A:, and a
/// session left registered by another test makes A: look busy, which makes
/// `check_can_change` refuse a mount there.  Clearing only the mounts left that
/// half in place and produced a failure that appeared only in a full run.
#[cfg(test)]
pub fn tests_reset() {
    clear_all();
    lock!(sessions()).clear();
    // Not part of `clear_all`: a loan belongs to a live booted session, which
    // will end it itself.  Disabling the emulator mid-boot must not make a lent
    // drive look folder-backed again to a session still inside it.
    lock!(borrowed()).clear();
    lock!(unrestored_table()).clear();
    lock!(booted_images()).clear();
}

/// A read-only in-memory mount named `filename`, for screens' tests to fill
/// the table with.
#[cfg(test)]
pub fn test_mount(filename: &str) -> Mount {
    use super::format::by_token;
    use super::media::MemMedia;
    let fmt = by_token("ibm3740").unwrap();
    let img = vec![0xE5u8; fmt.min_bytes() as usize];
    let fs = ImageFs::mount(Box::new(MemMedia::new(img)), fmt, true).unwrap();
    Mount {
        path: PathBuf::from(format!("/nonexistent/{filename}")),
        filename: filename.into(),
        format: fmt.token,
        read_only: true,
        read_only_reason: String::new(),
        host_read_only: false,
        fs: Arc::new(Mutex::new(fs)),
    }
}

/// The registry is process-global, so tests that touch it must not run beside
/// each other.  Same pattern as the config tests.
#[cfg(test)]
pub fn tests_lock() -> std::sync::MutexGuard<'static, ()> {
    static L: OnceLock<Mutex<()>> = OnceLock::new();
    L.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

// ---- session bookkeeping ------------------------------------------------

/// Images a booted session is running, by canonical path.
///
/// This lives here rather than in the boot module because [`super::mount_image`] has
/// to be able to ask.  A booted image that is *not* mounted anywhere has no
/// loan and no busy mark, so nothing stopped a second session mounting the same
/// file on a drive and writing to it — and the boot's write-back then replaced
/// the whole file, discarding that work and leaving the new mount's cached
/// directory describing bytes that no longer exist.  The rule was "one session
/// per image", enforced boot-against-boot only.
fn booted_images() -> &'static Mutex<std::collections::HashSet<PathBuf>> {
    static B: OnceLock<Mutex<std::collections::HashSet<PathBuf>>> = OnceLock::new();
    B.get_or_init(|| Mutex::new(std::collections::HashSet::new()))
}

/// Claim an image for a booted session, returning the key it was filed under,
/// or `None` if somebody already has it.
///
/// The key is canonicalised: boot targets and mount paths are built from one
/// config value by two routes and only one of them canonicalises, so comparing
/// them raw would let the same file be claimed twice under two names.
///
/// **The caller must keep the key and release *that*.** Canonicalising again
/// later is not the same operation: it needs the file to still be there, and
/// falls back to the raw path when it is not. With the shipped relative
/// `transfer_dir`, an image deleted while it was booted would therefore be
/// released under a different key than it was claimed under — leaking the
/// claim, so that image could never be booted or mounted again without a
/// restart.
pub fn claim_booted_image(path: &Path) -> Option<PathBuf> {
    let key = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    lock!(booted_images()).insert(key.clone()).then_some(key)
}

/// Release a booted image, by the key [`claim_booted_image`] handed back.
pub fn release_booted_image(key: &Path) {
    lock!(booted_images()).remove(key);
}

/// Is an image that lives in the folder `real` (canonical, as the claims are)
/// or below it being run by a booted session?
pub fn is_any_booted_under(real: &Path) -> bool {
    lock!(booted_images()).iter().any(|k| k.starts_with(real))
}

/// Is this image being run by a booted session right now?
pub fn is_image_booted(path: &Path) -> bool {
    let key = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    lock!(booted_images()).contains(&key)
}

/// Is this host file an image the emulator is using right now -- mounted on a
/// drive, or in a booted machine?
///
/// For the code that changes files from *outside* the emulator (the Gateway
/// Shell's ERA/REN/MOVE, and the FTP server): deleting, renaming or rewriting
/// an image in use is the silent loss "one session per image" exists to stop.
/// A mounted image's directory is cached in its `ImageFs`; a booted one is
/// rewritten from memory when the guest leaves.
///
/// **By identity, not by name.** `Mount::path` is absolute and the booted keys
/// are canonical, so both are compared canonically: a bare-filename match
/// ([`drive_holding`]) would also refuse a same-named file in another folder.
/// A lent drive needs no case of its own -- every disk a boot uses, lent mounts
/// included, is claimed booted.  An *unrestored* drive is not in use: the
/// session that held it has ended.
pub fn image_in_use(path: &Path) -> bool {
    // Both copied out before the filesystem work, so neither lock is held for
    // more than a copy of a few paths.  Compared by identity
    // (`same_host_file`): on a case-insensitive disk `game.dsk` *is* a
    // mounted `GAME.DSK`, and a hard link is the same image too.
    let mut paths: Vec<PathBuf> = lock!(booted_images()).iter().cloned().collect();
    {
        let t = table().read().unwrap_or_else(|e| e.into_inner());
        paths.extend(t.iter().flatten().map(|m| m.path.clone()));
    }
    paths.iter().any(|p| crate::cpm::fs::same_host_file(p, path))
}

/// Drives lent to a booted session, as `drive -> filename`.
///
/// A booted guest is given the *bytes* of a mounted image and rewrites the file
/// wholesale when it leaves, so the live [`Mount`] — which caches a directory
/// and an allocation bitmap — has to go out of service while that happens.
/// Simply removing it is not enough, though: a drive that reads as empty is a
/// drive the configuration screens will happily persist as empty, and an
/// operator would find `cpm_mounts` quietly shortened after somebody booted a
/// disk.  So a lent drive is *recorded* rather than forgotten.
fn borrowed() -> &'static Mutex<std::collections::HashMap<u8, String>> {
    static B: OnceLock<Mutex<std::collections::HashMap<u8, String>>> = OnceLock::new();
    B.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

/// Take a mount out of service for a booted session, remembering it.
///
/// Atomic with respect to [`check_can_change`]: the drive is recorded as lent
/// before the lock on the mount table is released, so there is no instant in
/// which it looks like a free drive somebody else may mount over.  That window
/// is not theoretical — another session entering the emulator re-applies
/// `cpm_mounts`, and would open a second, live `ImageFs` on the very file the
/// booted guest is about to rewrite.
pub fn lend_for_boot(drive0: u8) -> Option<Mount> {
    // The loan is recorded while the mount table is still locked, so no reader
    // can see the drive as free-and-unlent.
    let mut lent = lock!(borrowed());
    let mut t = table().write().unwrap_or_else(|e| e.into_inner());
    let mount = t.get_mut(drive0 as usize).and_then(|slot| slot.take())?;
    lent.insert(drive0, mount.filename.clone());
    Some(mount)
}

/// The drive an image is already mounted on, if any.
///
/// Mounting one file twice gives two independent `ImageFs` objects over it,
/// each with its own cached directory and allocation bitmap, and a write
/// through either leaves the other stale.  A lent drive counts: it is still the
/// operator's mount, just out of service.  So does a drive that did not come
/// back from a boot ([`unrestored`]): it stays in `cpm_mounts`, so mounting its
/// image on a second drive wrote one image on two drives into the config, made
/// the first drive's "Save to retry" fail for ever, and at the next start the
/// first drive won and the operator's working mount moved to its letter.
///
/// `path` is the image's full path; it is matched by identity
/// ([`holds_same_file`]), so on a case-insensitive disk `GAME.DSK` finds a
/// drive holding `game.dsk`.
pub fn drive_holding(path: &Path) -> Option<u8> {
    let lent = lock!(borrowed());
    let t = table().read().unwrap_or_else(|e| e.into_inner());
    let unrestored = lock!(unrestored_table());
    holds_same_file(&t, &lent, &unrestored, path).into_iter().next()
}

/// The drives -- mounted, lent or unrestored -- whose image is the file at
/// `path`, in that order.
///
/// **By identity, not by the name as typed.**  `cpm_mounts` and the web text
/// box carry any case, so on a case-insensitive host (macOS, Windows, a FAT
/// stick) `B:=game.dsk` and `C:=GAME.DSK` compared as two names and both
/// mounted: two `ImageFs` over one file, the hazard this rule exists for.  A
/// mounted drive has its path; a lent or unrestored one only its name, which
/// lives in the same images folder as `path`.
fn holds_same_file(
    t: &[Option<Mount>],
    lent: &std::collections::HashMap<u8, String>,
    unrestored: &std::collections::HashMap<u8, String>,
    path: &Path,
) -> Vec<u8> {
    use crate::cpm::fs::same_host_file;
    let dir = path.parent().unwrap_or(Path::new(""));
    let mut found: Vec<u8> = t
        .iter()
        .enumerate()
        .filter(|(_, m)| m.as_ref().is_some_and(|m| same_host_file(&m.path, path)))
        .map(|(d, _)| d as u8)
        .collect();
    for names in [lent, unrestored] {
        let mut more: Vec<u8> =
            names.iter().filter(|(_, n)| same_host_file(&dir.join(n), path)).map(|(d, _)| *d).collect();
        more.sort_unstable();
        found.extend(more);
    }
    found
}

/// The booted images that are **not** already on a mount list.
///
/// Two registry tables answer two different questions, and an image can be in
/// both. [`boot_loans`] records a *drive* a boot borrowed -- which happens when
/// the image was mounted first, because the boot rewrites the file and the mount
/// has to go out of service. [`booted_image_names`] records an *image* a session
/// is running, mounted or not.
///
/// So a disk that was mounted and then booted is in both, and a screen listing
/// both said so twice: once as `B: name (booted)` with its slot, and again under
/// `Booted:`. A disk booted *without* having been mounted first is in none of
/// the mount tables at all, and a screen that showed nothing for it was offering
/// that image, refusing it with "being run by a booted session", and accounting
/// for the refusal nowhere.
///
/// Its own function so the clause is testable -- inline it was four lines that
/// read like a formality. **Here rather than in the telnet module**, which is
/// where it used to live while the desktop and web mount screens showed no
/// booted images at all: the one surface that answered "what is running?" was
/// the one an operator on a C64 was least likely to be using.
pub fn booted_not_already_lent(booted: Vec<String>, lent: &[(u8, String)]) -> Vec<String> {
    booted
        .into_iter()
        .filter(|n| !lent.iter().any(|(_, name)| name == n))
        .collect()
}

/// The booted images a mount screen still has to account for, ready to show.
///
/// The two calls the surfaces would otherwise make in the wrong order, in one
/// place: what is booted, minus what a lent drive already lists.
pub fn booted_to_report() -> Vec<String> {
    booted_not_already_lent(booted_image_names(), &boot_loans())
}

/// Is this drive lent to a booted session?
pub fn is_lent(drive0: u8) -> bool {
    lock!(borrowed()).contains_key(&drive0)
}

/// Record a loan without a mount behind it, for tests that need a drive to
/// read as lent.
#[cfg(test)]
pub fn note_loan_for_tests(drive0: u8, filename: &str) {
    lock!(borrowed()).insert(drive0, filename.to_string());
}

/// Stop recording a drive as lent.  The caller mounts it again itself.
pub fn end_boot_loan(drive0: u8) -> Option<String> {
    lock!(borrowed()).remove(&drive0)
}

/// Drives a booted session lent and could not have back, as `drive -> filename`.
///
/// A loan ends when the session does, and the mount is restored first.  The
/// restore can fail -- realistically, because the guest rewrote the image's
/// directory into something identification now refuses -- and ending the loan
/// anyway left the drive in **neither** table, so the next save from any screen
/// wrote `cpm_mounts` without it: the operator's configuration lost a drive
/// because a guest scribbled on a disk.  [`restore_mount`] says the opposite
/// must hold, so the failure is recorded here and
/// [`current_mounts_value`] keeps listing the drive.
///
/// **Deliberately not a loan.**  A loan makes the drive unavailable
/// (`check_can_change` refuses it, `CpmFs` reports it pulled out) until the
/// session that holds it ends -- and that session already has, so a kept loan
/// would block the drive until a restart.  This table blocks nothing: the drive
/// reads as empty, mounting anything on it clears the entry
/// ([`mount`]), and unmounting it removes the entry from the configuration
/// ([`super::unmount_drive`]).  Next start, `cpm_mounts` still names it, and the
/// mount is retried and its failure reported like any other.
///
/// [`restore_mount`]: super::restore_mount
/// [`current_mounts_value`]: super::current_mounts_value
fn unrestored_table() -> &'static Mutex<std::collections::HashMap<u8, String>> {
    static U: OnceLock<Mutex<std::collections::HashMap<u8, String>>> = OnceLock::new();
    U.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

/// Record that a lent drive could not be given back.  See [`unrestored_table`].
pub fn note_unrestored(drive0: u8, filename: &str) {
    lock!(unrestored_table()).insert(drive0, filename.to_string());
}

/// Stop recording a drive as unrestored, returning the image it named.
pub fn forget_unrestored(drive0: u8) -> Option<String> {
    lock!(unrestored_table()).remove(&drive0)
}

/// Drives that did not come back from a boot, as `(drive, filename)`.
pub fn unrestored() -> Vec<(u8, String)> {
    let mut v: Vec<(u8, String)> =
        lock!(unrestored_table()).iter().map(|(d, n)| (*d, n.clone())).collect();
    v.sort_by_key(|(d, _)| *d);
    v
}

/// Drives currently lent to booted sessions, as `(drive, filename)`.
pub fn boot_loans() -> Vec<(u8, String)> {
    let mut v: Vec<(u8, String)> = lock!(borrowed()).iter().map(|(d, n)| (*d, n.clone())).collect();
    v.sort_by_key(|(d, _)| *d);
    v
}

/// The filenames of every image a booted session is running right now.
///
/// For the disks screen, which otherwise cannot say why [`mount_image`] refuses
/// a disk: an image that was booted *without* being mounted first appears in
/// none of the tables above — [`boot_loans`] records only a mount that was taken
/// away — so the screen offered a disk, refused it, and gave a reason nothing on
/// it had shown.
///
/// [`mount_image`]: super::mount_image
pub fn booted_image_names() -> Vec<String> {
    let mut v: Vec<String> = lock!(booted_images())
        .iter()
        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
        .collect();
    v.sort();
    v
}

/// Hand out a session id.
///
/// One allocator, shared by the emulator's `CpmFs` and the boot path, because
/// the table below is keyed by this number: two counters would eventually issue
/// the same id and have a booted disk and an emulator session clear each
/// other's drive bookkeeping.
pub fn next_session_id() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
}

/// Register a CP/M session as present, sitting on drive A:.
pub fn session_start(id: u64) {
    lock!(sessions()).insert(id, SessionUse::default());
}

/// Forget a session.  Called when its `CpmFs` drops, which is what guarantees
/// a drive cannot stay marked busy after the user has gone.
pub fn session_end(id: u64) {
    lock!(sessions()).remove(&id);
}

/// Note that a session's prompt has moved to another drive.
pub fn session_select(id: u64, drive0: u8) {
    lock!(sessions()).entry(id).or_default().current = drive0;
}

/// Note that a session has started writing on a drive.
pub fn session_writing(id: u64, drive0: u8) {
    lock!(sessions()).entry(id).or_default().writing.insert(drive0);
}

/// Note that a session has finished writing on a drive.
pub fn session_done_writing(id: u64, drive0: u8) {
    if let Some(u) = lock!(sessions()).get_mut(&id) {
        u.writing.remove(&drive0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry_lock() -> std::sync::MutexGuard<'static, ()> {
        super::tests_lock()
    }

    fn reset() {
        clear_all();
        lock!(sessions()).clear();
        // The two tables `clear_all` deliberately leaves alone, because they
        // belong to live boot sessions.  A test starting with a loan or a claim
        // left over from another would see `check_can_change` refuse a free
        // drive.
        lock!(borrowed()).clear();
        lock!(booted_images()).clear();
    }

    /// Hammer every entry point that touches the mount table and the loan
    /// table from several threads at once, and require the lot to finish.
    ///
    /// `lend_for_boot` holds one of those locks while taking the other, and
    /// `mount_exclusive` takes all four in the same order, so a lock-order
    /// inversion added later is the defect
    /// this shape of code invites — and a deadlock is not something reading the
    /// diff reliably catches.  The deadline is the assertion: if the ordering
    /// is ever inverted this stops finishing rather than failing an assert, so
    /// the test reports it instead of hanging the suite.
    #[test]
    fn test_the_mount_and_loan_locks_do_not_deadlock() {
        let _g = registry_lock();
        reset();

        let (tx, rx) = std::sync::mpsc::channel();
        let mut handles = Vec::new();
        for t in 0..6u8 {
            let tx = tx.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..3_000u32 {
                    let d = ((t as u32 + i) % NUM_DRIVES as u32) as u8;
                    match i % 7 {
                        // The one entry point that takes all four locks: left
                        // out, the inversion this test exists for could hide
                        // in exactly the function most likely to have it.
                        6 => {
                            let _ = mount_exclusive(d, dummy_mount(), false);
                        }
                        0 => {
                            let _ = lend_for_boot(d);
                        }
                        1 => {
                            let _ = end_boot_loan(d);
                        }
                        2 => {
                            let _ = boot_loans();
                        }
                        3 => {
                            let _ = check_can_change(d);
                        }
                        4 => {
                            let _ = all();
                        }
                        _ => {
                            let _ = unmount(d);
                        }
                    }
                }
                let _ = tx.send(());
            }));
        }
        drop(tx);
        for n in 0..6 {
            rx.recv_timeout(std::time::Duration::from_secs(30)).unwrap_or_else(|_| {
                panic!("thread {n} never finished — the mount and loan locks deadlocked")
            });
        }
        for h in handles {
            h.join().unwrap();
        }
        reset();
    }

    /// The loan table has to behave at its edges: a drive that is not mounted
    /// cannot be lent, a drive already lent cannot be lent twice, and a drive
    /// number past the end is refused rather than panicking.
    /// **A mount cannot be published onto a drive lent in the meantime.**
    /// The up-front check passed, a boot borrowed the drive while the image was
    /// being opened, and the publish went ahead over the loan -- to be replaced
    /// by the boot's own restore when its session ended.  The session's restore
    /// itself still goes through.
    #[test]
    fn test_a_mount_is_not_published_onto_a_lent_drive() {
        let _g = registry_lock();
        reset();
        note_loan_for_tests(2, "booted_one.dsk");
        let err = mount_exclusive(2, test_mount("operators_new.dsk"), false)
            .expect_err("published over a loan");
        assert!(err.contains("held by a booted disk"), "{err}");
        assert!(get(2).is_none(), "the drive was written all the same");
        mount_exclusive(2, test_mount("booted_one.dsk"), true).expect("the session's restore is refused");
        let _ = end_boot_loan(2);
        reset();
    }

    /// **One image on two drives is caught by which file it is, not by how its
    /// name is spelled.**  On a case-insensitive host `game.dsk` and `GAME.DSK`
    /// are one file; a hard link is the same thing on any Unix disk -- two
    /// names, one file.  Mounted, lent and refused alike.
    #[cfg(unix)]
    #[test]
    fn test_a_second_name_for_a_mounted_image_is_the_same_image() {
        let _cfg = crate::config::CONFIG_TEST_LOCK.blocking_lock();
        let _g = registry_lock();
        reset();
        let dir = std::env::temp_dir().join(format!("egw_twonames_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let first = dir.join("game.dsk");
        let second = dir.join("GAME2.DSK");
        std::fs::write(&first, b"disk").unwrap();
        std::fs::hard_link(&first, &second).unwrap();
        let at = |path: &Path, name: &str| {
            let mut m = test_mount(name);
            m.path = path.to_path_buf();
            m
        };

        mount_exclusive(1, at(&first, "game.dsk"), false).expect("the first mount");
        assert_eq!(drive_holding(&second), Some(1), "the other name is the mounted file");
        let err = mount_exclusive(2, at(&second, "GAME2.DSK"), false).expect_err("one file on two drives");
        assert!(err.contains("already mounted on drive B:"), "{err}");
        assert!(get(2).is_none());

        // Lent to a boot, the drive still holds it: only its name is kept.
        let lent = lend_for_boot(1).expect("lent");
        assert_eq!(drive_holding(&second), Some(1), "a lent drive, matched by identity");
        assert!(mount_exclusive(2, at(&second, "GAME2.DSK"), false).is_err(), "nor while lent");
        drop(lent);
        let _ = end_boot_loan(1);

        // A different file under a similar name is free.
        let other = dir.join("GAME.DSK.BAK");
        std::fs::write(&other, b"disk").unwrap();
        assert_eq!(drive_holding(&other), None);
        reset();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_loan_edges() {
        let _g = registry_lock();
        reset();
        assert!(lend_for_boot(0).is_none(), "nothing mounted, nothing to lend");
        assert!(lend_for_boot(200).is_none(), "a wild drive number must not panic");
        assert!(end_boot_loan(200).is_none());
        assert!(boot_loans().is_empty());
        assert!(check_can_change(0).is_ok());
        reset();
    }

    #[test]
    fn test_usage_is_empty_with_no_sessions() {
        let _g = registry_lock();
        reset();
        assert!(usage().iter().all(|u| u.describe().is_none()));
        assert!(check_can_change(0).is_ok());
    }

    /// **With the emulator off, a mount screen must refuse rather than confirm.**
    ///
    /// The three screens all persist through `image::current_mounts_value`,
    /// which reports `cpm_mounts` rather than the live table while the emulator
    /// is off — correctly, because turning it off calls `clear_all` and saving
    /// the empty table would wipe the operator's drives. But nothing stopped
    /// the screens *acting*: the mount landed in the live registry, the screen
    /// re-seeded from it and reported success, and the config was then written
    /// back with its old value. The change survived until the next restart and
    /// then disappeared, with nothing having reported a problem.
    ///
    /// Asserted on `check_can_change` because that is the one function all
    /// three screens reach through — `mount_image` and `unmount_drive` both
    /// call it — so a fourth surface inherits the refusal instead of
    /// reimplementing it.
    #[tokio::test]
    async fn test_mounts_are_refused_while_the_emulator_is_off() {
        // Process-wide config, so the crate-wide lock, held across the whole
        // test and released before anything else reads the singleton.
        //
        // **Config lock first, then the registry lock.**  This is the only test
        // that holds both, so no other order exists to deadlock against today —
        // a second one must take them in this order.  Nothing is awaited while
        // the registry's `std` guard is held, which is the other half of the
        // rule (`tests_lock` is not a tokio mutex and cannot cross an await).
        let _cfg_lock = crate::config::CONFIG_TEST_LOCK.lock().await;
        let _g = registry_lock();
        reset();

        assert!(check_can_change(0).is_ok(), "the default config has the emulator on");
        assert!(mounts_unavailable().is_none());

        let off = crate::config::Config {
            cpm_emu_enabled: false,
            ..crate::config::Config::default()
        };
        let previous = crate::config::swap_config_for_test(Some(off));

        let why = mounts_unavailable().expect("the emulator being off is a reason");
        let err = check_can_change(0).unwrap_err();
        assert_eq!(err, why, "the screens must be told the one reason, not two");
        assert!(err.contains("emulator is off"), "{err}");
        // The same rule the sibling refusals follow: it is read on a 40-column
        // PETSCII screen.
        assert!(err.is_ascii(), "a refusal an operator reads is not ASCII: {err:?}");
        // Every drive, not just the one: this is not about a drive at all.
        for d in 0..NUM_DRIVES {
            assert!(check_can_change(d).is_err(), "drive {d} must refuse too");
        }

        crate::config::swap_config_for_test(previous);
        assert!(check_can_change(0).is_ok(), "and the refusal lifts when it comes back");
        reset();
    }

    #[test]
    fn test_a_session_marks_its_current_drive_busy() {
        let _g = registry_lock();
        reset();
        session_start(1);
        session_select(1, 2); // C:
        assert!(usage_of(2).describe().is_some());
        assert!(usage_of(0).describe().is_none(), "other drives stay free");
        let err = check_can_change(2).unwrap_err();
        assert!(err.contains("drive C:"), "{err}");
        reset();
    }

    #[test]
    fn test_leaving_releases_the_drive() {
        let _g = registry_lock();
        reset();
        session_start(1);
        session_select(1, 1);
        assert!(check_can_change(1).is_err());
        session_end(1);
        assert!(
            check_can_change(1).is_ok(),
            "a drive must not stay busy after the session goes"
        );
        reset();
    }

    #[test]
    fn test_writing_is_reported_ahead_of_sitting() {
        let _g = registry_lock();
        reset();
        session_start(1);
        session_select(1, 0);
        session_writing(1, 0);
        let u = usage_of(0);
        assert_eq!(u.writing, 1);
        assert_eq!(u.describe().unwrap(), "1 session writing");
        session_done_writing(1, 0);
        assert_eq!(usage_of(0).writing, 0);
        assert_eq!(usage_of(0).describe().unwrap(), "in use by 1 session");
        reset();
    }

    #[test]
    fn test_several_sessions_are_counted() {
        let _g = registry_lock();
        reset();
        for id in 1..=3 {
            session_start(id);
            session_select(id, 4);
        }
        assert_eq!(usage_of(4).sitting, 3);
        assert_eq!(usage_of(4).describe().unwrap(), "in use by 3 sessions");
        reset();
    }

    /// A session that ends without tidying up must not leave a drive pinned.
    #[test]
    fn test_session_end_clears_write_marks_too() {
        let _g = registry_lock();
        reset();
        session_start(1);
        session_writing(1, 3);
        assert!(usage_of(3).describe().is_some());
        session_end(1);
        assert!(usage_of(3).describe().is_none());
        reset();
    }

    /// **An image is in use by identity, not by name.**  A mounted image counts
    /// under any spelling of its path, a booted one too, and a file with the
    /// same bare name in another folder does not -- the bare-name lookup
    /// (`drive_holding`) would have refused that one as well.  Each half goes
    /// red on its own: drop the table scan and the mounted case fails; compare
    /// raw paths and the second-spelling cases fail; match by filename and the
    /// stranger is refused.
    #[test]
    fn test_image_in_use_matches_the_file_not_the_name() {
        // The config lock too, taken first as every other test that holds both
        // takes it: a config test turning the emulator off calls `clear_all`,
        // which emptied the table between this test's mount and its check.
        let _cfg = crate::config::CONFIG_TEST_LOCK.blocking_lock();
        let _g = registry_lock();
        reset();
        let dir = std::env::temp_dir().join(format!("egw_inuse_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("images")).unwrap();
        std::fs::create_dir_all(dir.join("other")).unwrap();
        let image = dir.join("images").join("GAME.DSK");
        let stranger = dir.join("other").join("GAME.DSK");
        let booted = dir.join("images").join("BOOT.DSK");
        for p in [&image, &stranger, &booted] {
            std::fs::write(p, b"disk").unwrap();
        }
        // Another spelling of the same file: through `other/..`.
        let respelt = dir.join("other").join("..").join("images").join("GAME.DSK");

        assert!(!image_in_use(&image), "nothing mounted yet");
        let mut m = dummy_mount();
        m.path = image.clone();
        m.filename = "GAME.DSK".into();
        mount(2, m).unwrap();
        assert!(image_in_use(&image), "a mounted image is in use");
        assert!(image_in_use(&respelt), "under any spelling of its path");
        assert!(!image_in_use(&stranger), "a same-named file elsewhere is not");

        assert!(!image_in_use(&booted));
        let key = claim_booted_image(&dir.join("other").join("..").join("images").join("BOOT.DSK"))
            .expect("claim");
        assert!(image_in_use(&booted), "a booted image is in use");
        release_booted_image(&key);
        assert!(!image_in_use(&booted), "and free again once released");

        unmount(2);
        assert!(!image_in_use(&image), "an unmounted image is free");
        reset();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_mount_and_unmount_a_drive() {
        let _g = registry_lock();
        reset();
        assert!(all().iter().all(|m| m.is_none()));
        assert!(get(1).is_none());
        assert!(
            mount(NUM_DRIVES, dummy_mount()).is_err(),
            "P: is the last drive"
        );
        mount(1, dummy_mount()).unwrap();
        assert!(all().iter().any(|m| m.is_some()));
        assert_eq!(get(1).unwrap().filename, "test.dsk");
        let gone = unmount(1).expect("clear returns what was there");
        assert_eq!(gone.filename, "test.dsk");
        assert!(get(1).is_none());
        assert!(all().iter().all(|m| m.is_none()));
        reset();
    }

    #[test]
    fn test_clear_all_empties_every_drive() {
        let _g = registry_lock();
        reset();
        mount(0, dummy_mount()).unwrap();
        mount(5, dummy_mount()).unwrap();
        clear_all();
        assert!(all().iter().all(|m| m.is_none()));
        reset();
    }

    /// Mounting on top of a drive replaces the old mount rather than stacking.
    #[test]
    fn test_mounting_replaces_rather_than_stacking() {
        let _g = registry_lock();
        reset();
        mount(0, dummy_mount()).unwrap();
        let mut second = dummy_mount();
        second.filename = "other.dsk".into();
        mount(0, second).unwrap();
        assert_eq!(get(0).unwrap().filename, "other.dsk");
        assert_eq!(all().iter().filter(|m| m.is_some()).count(), 1);
        reset();
    }

    fn dummy_mount() -> Mount {
        use super::super::format::by_token;
        use super::super::media::MemMedia;
        let fmt = by_token("ibm3740").unwrap();
        let img = vec![0xE5u8; fmt.min_bytes() as usize];
        let fs = ImageFs::mount(Box::new(MemMedia::new(img)), fmt, true).unwrap();
        Mount {
            path: PathBuf::from("/tmp/test.dsk"),
            filename: "test.dsk".into(),
            format: fmt.token,
            read_only: true,
            read_only_reason: String::new(),
            host_read_only: false,
            fs: Arc::new(Mutex::new(fs)),
        }
    }
}
