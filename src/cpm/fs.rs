//! Directory-backed CP/M filesystem state: the current drive, the DMA
//! transfer address, and resolution of an FCB to a **jailed** host path
//! under `CPM/<drive>/`.
//!
//! Each emulated drive A:–P: is a folder inside the `CPM/` container under
//! `transfer_dir` (created on launch — see `telnet/cpm_emu.rs`).  Because a
//! resolved filename is always a validated 8.3 name (no separators, no
//! `..`) joined onto a fixed single-letter drive directory beneath the
//! container base, a guest can never escape to the host filesystem — the
//! same jail guarantee the transfer subsystem relies on.

use super::fcb::{format_8_3, is_host_device_name, is_valid_8_3_char, split_8_3, Fcb, FCB_SIZE};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// Number of emulated drives.  CP/M 2.2's FCB drive field is 4 bits, so the
/// architectural maximum is 16 (A: through P:); we expose all of them, each a
/// folder auto-created under `CPM/`.
pub const NUM_DRIVES: u8 = 16;

/// Default DMA (disk transfer) address in the guest — the CP/M default
/// buffer at 0x0080 (the second half of the zero page).
pub const DEFAULT_DMA: u16 = 0x0080;

/// Maximum size of a single emulated file (8 MB, matching the gateway's
/// file-transfer cap).  Bounds a guest that writes a huge/high random
/// record number (up to the 24-bit ~2 GB range) so a `.COM` can't spray a
/// multi-gigabyte sparse file to exhaust the host disk.  This is also the
/// real CP/M 2.2 per-file ceiling, so it doesn't constrain legitimate use.
pub const MAX_CPM_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Files a CP/M session is currently writing, and which session owns each.
///
/// Every session gets its own `CpmFs`, but they all share one set of drive
/// folders under `transfer_dir/CPM` — so without this, two people in the
/// emulator at the same time could write the same file at the same time.
/// Nothing in CP/M prevents that: our BDOS opens and closes the host file per
/// record, so the two sets of records simply interleave and the loser's data is
/// gone with no error on either side.
///
/// A session claims a file on its first write (or when it creates, deletes or
/// renames it) and holds the claim until it closes the file or leaves the
/// emulator.  A second session's write is then refused rather than silently
/// interleaved: it surfaces as a CP/M write error, which is a thing every
/// program already knows how to report.
///
/// Reads are deliberately NOT covered.  A read racing a write can see a torn
/// record, but locking reads would stop two people using the same drive at all
/// — which is the ordinary case (a shared library of `.COM` files) and the one
/// worth keeping cheap.
static CPM_WRITERS: OnceLock<Mutex<HashMap<PathBuf, WriteClaim>>> = OnceLock::new();

/// One entry of [`CPM_WRITERS`].
struct WriteClaim {
    /// The session that owns it.
    owner: u64,
    /// `Some(user)` when the file is the owner's running batch (`A:$$$.SUB`),
    /// written under that user number.  A batch spans many programs, so this
    /// claim outlasts a close and goes when the batch does: see
    /// [`CpmFs::hold_batch`].
    batch: Option<u8>,
}

fn cpm_writers() -> &'static Mutex<HashMap<PathBuf, WriteClaim>> {
    CPM_WRITERS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Is a CP/M session writing this host file right now (see [`CPM_WRITERS`])?
///
/// Compared canonically on both sides: a claim is keyed by the path `CpmFs`
/// built, which need not be spelled the way an outside caller spells the same
/// file.  The keys for files *inside* a mounted image are synthetic and never
/// canonicalise to a real file, so they can't match one -- that case is
/// [`super::image::registry::image_in_use`]'s.
pub(crate) fn host_file_being_written(path: &Path) -> bool {
    // Copied out first: the emulator takes this lock on every record it
    // writes, and comparing is filesystem work that must not hold it.
    let held: Vec<PathBuf> = cpm_writers().lock().unwrap_or_else(|e| e.into_inner()).keys().cloned().collect();
    held.iter().any(|k| same_host_file(k, path))
}

/// Whether two host paths name the same file.  On Unix by device and inode
/// when both exist, so neither the case of a name (a FAT or exFAT stick, a
/// CIFS share, a casefold folder, where `game.dsk` opens `GAME.DSK`) nor a
/// hard link makes one file look like two; otherwise -- and on Windows, whose
/// canonical form already carries the on-disk case -- canonically.
pub(crate) fn same_host_file(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(x), Ok(y)) = (std::fs::metadata(a), std::fs::metadata(b)) {
            return x.dev() == y.dev() && x.ino() == y.ino();
        }
    }
    let canon = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    canon(a) == canon(b)
}

/// Why a host file must not be deleted, renamed or rewritten from outside the
/// emulator right now, or `None` when it may be.
///
/// One rule for every outside writer -- the Gateway Shell today, the FTP server
/// next -- so they refuse the same files with the same words.  Both reasons fit
/// a 40-column screen after a two-space indent.  Reading a file is never
/// refused here.
pub(crate) fn outside_change_refusal(path: &Path) -> Option<&'static str> {
    if super::image::registry::image_in_use(path) {
        return Some("In use by the CP/M emulator.");
    }
    if host_file_being_written(path) {
        return Some("Being written by a CP/M session.");
    }
    None
}

/// A synthetic 32-byte CP/M directory entry (one extent of one file).
pub type DirEntry = [u8; 32];

/// Directory-backed CP/M filesystem: which drive is current, where the
/// DMA buffer is, and the `CPM/` container base on the host.
pub struct CpmFs {
    /// Absolute path to the `CPM/` container (holds `A`..`P`).
    base: PathBuf,
    /// Current drive, 0-based (0 = A:, 15 = P:).
    drive: u8,
    /// Current DMA transfer address in guest memory.
    dma: u16,
    /// Directory entries produced by the last `search_first`, walked one at
    /// a time by `search_next` (a point-in-time snapshot of the drive).
    search: Vec<DirEntry>,
    /// Cursor into `search` (index of the last entry returned).
    search_pos: usize,
    /// Current CP/M user number (0–15).  Tracked so BDOS 32 get/set and the
    /// `USER` command are self-consistent.  A folder-backed drive is *not*
    /// segregated by user (all files share one flat namespace), a documented
    /// simplification; a mounted image is -- its entries carry their user.
    user: u8,
    /// Software write-protect bitmap, one bit per drive (bit 0 = A:).  Set by
    /// BDOS 28 (Write Protect Disk) for the current drive, reported by BDOS 29
    /// (Get R/O Vector), cleared by BDOS 13 (Reset Disk System) and BDOS 37
    /// (Reset Drive).
    ///
    /// Deliberately in-memory and volatile: on real CP/M this is a BDOS flag
    /// that lives until the next disk reset, *not* a property of the media, so
    /// persisting it to the host would be wrong (and would need the sidecar
    /// metadata we specifically avoid — see `set_file_ro`).
    ro_drives: u16,
    /// This session's id, used to own entries in [`CPM_WRITERS`].
    session: u64,
}

impl Drop for CpmFs {
    /// Release every file this session was writing.
    ///
    /// The important half of the design: a program that never closes its file
    /// (or a session that ends mid-transfer) must not leave a file claimed for
    /// the life of the gateway.  Leaving the emulator drops the `CpmFs`, and
    /// that is what guarantees the claim is temporary.
    fn drop(&mut self) {
        // Leaving abandons a running batch, and this is the one place every
        // way out passes: `EXIT`, a hang-up, an idle timeout, a write error.
        // Left behind, the next session to open the emulator would run the
        // rest of it.  This session's own write-protect must not stop that.
        self.ro_drives = 0;
        self.abandon_batch();
        let mut held = cpm_writers().lock().unwrap_or_else(|e| e.into_inner());
        held.retain(|_, claim| claim.owner != self.session);
        // Stop counting this session against any drive, so an operator is not
        // told a drive is in use by somebody who has gone.
        super::image::registry::session_end(self.session);
    }
}

impl CpmFs {
    /// A filesystem rooted at `base` (the `CPM/` container), current drive
    /// A:, DMA at the default 0x0080.
    pub fn new(base: PathBuf) -> CpmFs {
        let session = super::image::registry::next_session_id();
        super::image::registry::session_start(session);
        CpmFs {
            base,
            drive: 0,
            dma: DEFAULT_DMA,
            search: Vec::new(),
            search_pos: 0,
            user: 0,
            ro_drives: 0,
            session,
        }
    }

    /// The image mounted on a 0-based drive, if any.
    ///
    /// Looked up fresh every time rather than cached at session start, because
    /// mounting is live: an operator can change a disk while people are in the
    /// emulator and they see it immediately.  That is safe because the lookup
    /// hands back an `Arc` — a session part-way through an operation keeps the
    /// filesystem it started with alive until it is done, so nothing is ever
    /// swapped mid-write.  See `image::registry`.
    fn mounted(&self, drive0: u8) -> Option<super::image::registry::Mount> {
        super::image::registry::get(drive0)
    }

    /// Is this drive lent to a booted session right now?
    ///
    /// A lent drive is not the same as an unmounted one, and the difference
    /// matters most in the middle of a file.  A session writing `B:BIG.TXT`
    /// record by record is invisible to the in-use check a boot consults
    /// (`session_writing` brackets a single record), so a boot can take drive
    /// B: away between two of them.  Without this the remaining records would
    /// fall through to the *folder* behind that drive — half the file in the
    /// image, half in `CPM/B/`, and not one error anywhere.  Reporting the
    /// drive as unavailable turns silent corruption into an ordinary CP/M
    /// failure, which is what a disk that has been pulled out should look like.
    fn lent_away(&self, drive0: u8) -> bool {
        super::image::registry::is_lent(drive0)
    }

    /// The image mounted on the drive an FCB names, if any.
    fn mounted_for(&self, fcb: &Fcb) -> Option<super::image::registry::Mount> {
        self.mounted(self.drive_index_for(fcb.drive)?)
    }

    /// A [`CPM_WRITERS`] key for a file inside a mounted image.
    ///
    /// Not a real host path — nothing opens it — but a unique name for "this
    /// file, in this image", which is what the claim map needs.  Built from the
    /// image's own path so two drives holding different images never collide,
    /// and two drives holding the *same* image correctly do.
    fn image_file_key(&self, fcb: &Fcb, drive0: u8) -> Option<PathBuf> {
        let mount = self.mounted(drive0)?;
        Some(mount.path.join(format_8_3(&fcb.name, &fcb.ext)))
    }

    /// Run `f` against the image mounted for `fcb`, or return `None` when that
    /// drive is folder-backed and the caller should take its own path.
    ///
    /// Every image-backed operation funnels through here so the lock is taken
    /// and released in exactly one place — a mounted image is shared by every
    /// session, so holding its mutex a moment longer than needed is felt by
    /// everybody else on that drive.
    fn with_image<T>(
        &self,
        fcb: &Fcb,
        f: impl FnOnce(&mut super::image::fs::ImageFs, u8) -> T,
    ) -> Option<T> {
        let mount = self.mounted_for(fcb)?;
        let mut guard = mount.fs.lock().unwrap_or_else(|e| e.into_inner());
        Some(f(&mut guard, self.user))
    }

    /// Claim `path` for this session, or report who has it.
    ///
    /// Idempotent for the owner: a session writing record after record to the
    /// same file claims it once and keeps it.  `Ok(true)` when this call took
    /// the claim, `Ok(false)` when the session already held it -- so a failed
    /// write gives back only a claim it took itself, not one earlier writes
    /// are still relying on.
    fn claim_write(&self, path: &Path) -> Result<bool, std::io::Error> {
        let mut held = cpm_writers().lock().unwrap_or_else(|e| e.into_inner());
        match held.get(path) {
            Some(claim) if claim.owner != self.session => Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "another CP/M session is writing this file",
            )),
            Some(_) => Ok(false),
            None => {
                held.insert(path.to_path_buf(), WriteClaim { owner: self.session, batch: None });
                Ok(true)
            }
        }
    }

    /// Give up a claim, if this session holds it.  A running batch's is kept
    /// until the batch ends ([`Self::end_batch`]).
    fn release_write(&self, path: &Path) {
        let mut held = cpm_writers().lock().unwrap_or_else(|e| e.into_inner());
        if held.get(path).is_some_and(|c| c.owner == self.session && c.batch.is_none()) {
            held.remove(path);
        }
    }

    /// The FCB naming `A:$$$.SUB`, the batch file.
    pub fn batch_fcb() -> Fcb {
        let mut raw = [0u8; FCB_SIZE];
        raw[0] = 1; // 1 = A: (0 would mean "current drive")
        raw[1..9].copy_from_slice(b"$$$     ");
        raw[9..12].copy_from_slice(b"SUB");
        Fcb::from_bytes(&raw)
    }

    /// Does `fcb` name the batch file, however it spells drive A:?
    fn is_batch_file(&self, fcb: &Fcb) -> bool {
        let sub = Self::batch_fcb();
        self.drive_index_for(fcb.drive) == Some(0) && fcb.name == sub.name && fcb.ext == sub.ext
    }

    /// Make the batch file `fcb` names this session's, until
    /// [`Self::end_batch`]: the drives are shared, so without this another
    /// session's prompt took the next line, or its `EXIT` erased the rest.
    ///
    /// `Some(true)` when this call took it, `Some(false)` when it was already
    /// ours, `None` when another session has the file.
    pub fn hold_batch(&self, fcb: &Fcb) -> Option<bool> {
        let key = match self.mounted_for(fcb).and(self.drive_index_for(fcb.drive)) {
            Some(drive0) => self.image_file_key(fcb, drive0)?,
            None => self.resolve(fcb)?,
        };
        self.claim_write(&key).ok()?;
        let mut held = cpm_writers().lock().unwrap_or_else(|e| e.into_inner());
        let claim = held.get_mut(&key).filter(|c| c.owner == self.session)?;
        let fresh = claim.batch.is_none();
        claim.batch = Some(self.user);
        Some(fresh)
    }

    /// The user number this session's batch was started under, if it has one.
    fn batch_user(&self) -> Option<u8> {
        let held = cpm_writers().lock().unwrap_or_else(|e| e.into_inner());
        held.values().filter(|c| c.owner == self.session).find_map(|c| c.batch)
    }

    /// Run `f` under the user number the batch was started in: on a mounted
    /// image the file belongs to that user, whatever `USER` says now.
    pub fn as_batch_user<T>(&mut self, f: impl FnOnce(&mut CpmFs) -> T) -> T {
        let now = self.user;
        self.user = self.batch_user().unwrap_or(now);
        let r = f(self);
        self.user = now;
        r
    }

    /// The batch is over: let another session have the file name.
    pub fn end_batch(&self) {
        let mut held = cpm_writers().lock().unwrap_or_else(|e| e.into_inner());
        held.retain(|_, c| c.owner != self.session || c.batch.is_none());
    }

    /// Erase what is left of this session's batch.  Nothing happens when it
    /// has none.  One that cannot be erased now (a write-protected drive)
    /// stays this session's, and `Drop` tries again.
    pub fn abandon_batch(&mut self) {
        if self.batch_user().is_none() {
            return;
        }
        let fcb = Self::batch_fcb();
        let gone = self.as_batch_user(|fs| {
            fs.delete(&fcb);
            fs.file_size_records(&fcb).is_none()
        });
        if gone {
            self.end_batch();
        }
    }

    /// BDOS 16 (close): the file is finished with, so let another session have
    /// it without waiting for this one to leave the emulator.
    pub fn release_file(&self, fcb: &Fcb) {
        if let Some(drive0) = self.mounted_for(fcb).and(self.drive_index_for(fcb.drive)) {
            if let Some(k) = self.image_file_key(fcb, drive0) {
                self.release_write(&k);
            }
            return;
        }
        if let Some(path) = self.resolve(fcb) {
            self.release_write(&path);
        }
    }


    /// BDOS 28: software write-protect the current drive until the next disk
    /// reset.
    pub fn set_drive_ro(&mut self) {
        self.ro_drives |= 1u16 << self.drive;
    }

    /// BDOS 29: the R/O bitmap (bit 0 = A:) for all sixteen drives.
    pub fn ro_vector(&self) -> u16 {
        self.ro_drives
    }

    /// BDOS 13: clear every software write-protect (Reset Disk System).
    pub fn clear_all_drive_ro(&mut self) {
        self.ro_drives = 0;
    }

    /// BDOS 37: clear the write-protect on just the drives set in `mask`
    /// (bit 0 = A:).
    pub fn clear_drive_ro(&mut self, mask: u16) {
        self.ro_drives &= !mask;
    }

    /// Whether the drive an FCB addresses is software write-protected.  The
    /// FCB drive byte is 0 for "current drive", so this resolves it the same
    /// way every other path does.
    pub fn fcb_drive_is_ro(&self, fcb: &Fcb) -> bool {
        match self.drive_index_for(fcb.drive) {
            Some(d) => self.ro_drives & (1u16 << d) != 0,
            None => false,
        }
    }

    /// Whether a host file is read-only, which is how this filesystem stores
    /// CP/M's per-file R/O (t1') attribute — no sidecar metadata, so the
    /// attribute means the same thing to the host user as to the guest.
    ///
    /// `Permissions::readonly` is the portable spelling: on Unix it is "no
    /// write bit set for anyone", on Windows the read-only attribute itself.
    pub fn host_is_ro(path: &Path) -> bool {
        std::fs::metadata(path)
            .map(|m| m.permissions().readonly())
            .unwrap_or(false)
    }

    /// BDOS 30 (Set File Attributes), R/O half: mark the file the FCB names
    /// read-only (or writable) on the host.  `None` if the file doesn't
    /// resolve or the permission change failed.
    ///
    /// Only t1' (R/O) is honoured.  t2' (System) and t3' (Archive) have
    /// nowhere to live in a plain host directory and are accepted-and-ignored
    /// rather than faked — storing them would mean dropping sidecar files into
    /// the very folders users drop their own files into.
    pub fn set_file_ro(&self, fcb: &Fcb, ro: bool) -> Option<()> {
        if let Some(done) = self.with_image(fcb, |img, user| {
            img.set_read_only(user, &fcb.name, &fcb.ext, ro).unwrap_or(false)
        }) {
            return done.then_some(());
        }
        let path = self.resolve(fcb)?;
        if !path.is_file() {
            return None;
        }
        Self::set_host_ro(&path, ro).ok()
    }

    /// Set or clear a host file's read-only state.
    ///
    /// Deliberately **not** `Permissions::set_readonly(false)`: on Unix that
    /// sets *every* write bit, so clearing CP/M's R/O attribute would leave the
    /// file world-writable (0o666) — a guest turning an attribute off must not
    /// widen host permissions.  Clearing grants owner-write only and leaves the
    /// group/other bits as they were; setting clears all three, which is what
    /// "read-only" has to mean for [`CpmFs::host_is_ro`] to agree.
    pub fn set_host_ro(path: &Path, ro: bool) -> std::io::Result<()> {
        let mut perms = std::fs::metadata(path)?.permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = perms.mode();
            perms.set_mode(if ro { mode & !0o222 } else { mode | 0o200 });
        }
        #[cfg(not(unix))]
        {
            perms.set_readonly(ro);
        }
        std::fs::set_permissions(path, perms)
    }

    /// Current CP/M user number (0–15).
    pub fn current_user(&self) -> u8 {
        self.user
    }

    /// Set the current CP/M user number, clamped to 0–15.
    pub fn set_user(&mut self, user: u8) {
        self.user = user & 0x0F;
    }

    /// Current drive, 0-based (0 = A:).
    pub fn current_drive(&self) -> u8 {
        self.drive
    }

    /// Current drive as an uppercase letter (`A`..`P`).
    ///
    /// Sixteen, not eight: `NUM_DRIVES` is 16 and this is used across the whole
    /// range. The doc said `A`..`H` from a time when it was not.
    pub fn current_drive_letter(&self) -> char {
        (b'A' + self.drive) as char
    }

    /// Select a drive by 0-based index (BDOS 14 convention: E = 0 → A:).
    /// Returns false (and changes nothing) for an out-of-range drive.
    pub fn select(&mut self, drive0: u8) -> bool {
        if drive0 < NUM_DRIVES {
            // Only a drive that exists is recorded: registered before the
            // range check, `E = 40h` left the guest on its old drive while
            // the registry said it sat on drive 64, and the old drive lost
            // its "in use" mark on the mount screens.
            super::image::registry::session_select(self.session, drive0);
            self.drive = drive0;
            true
        } else {
            false
        }
    }

    /// Current DMA transfer address.
    pub fn dma(&self) -> u16 {
        self.dma
    }

    /// Set the DMA transfer address (BDOS 26).
    pub fn set_dma(&mut self, addr: u16) {
        self.dma = addr;
    }

    /// Map an FCB's drive byte (0 = current, 1 = A:, …) to a 0-based drive
    /// index, or `None` if it names a drive beyond P:.
    pub fn drive_index_for(&self, fcb_drive: u8) -> Option<u8> {
        match fcb_drive {
            0 => Some(self.drive),
            d if d <= NUM_DRIVES => Some(d - 1),
            _ => None,
        }
    }

    /// The host directory for a 0-based drive index.
    pub fn drive_dir(&self, drive0: u8) -> PathBuf {
        self.base.join(((b'A' + drive0) as char).to_string())
    }

    /// The folder behind a drive, or `None` when there is not one to fall back
    /// to right now.
    ///
    /// Every "if a disk is mounted use it, otherwise use the folder" decision
    /// in this file goes through here, and it is one function on purpose: the
    /// rule has an exception — a drive lent to a booted session is neither
    /// image-backed nor folder-backed, it is a drive whose disk has been taken
    /// out — and an exception written in five places is an exception that holds
    /// in four.  It already did: guarding only the path that resolves a
    /// filename left `DIR`, free space, and the file matching that `ERA` runs
    /// on still listing, measuring and *deleting* the folder behind a lent
    /// drive, which is not the disk the operator was looking at.
    fn folder_for(&self, drive0: u8) -> Option<PathBuf> {
        if self.lent_away(drive0) {
            return None;
        }
        Some(self.drive_dir(drive0))
    }

    /// Resolve an FCB to a concrete, jailed host path.  Returns `None` if
    /// the drive is out of range or the FCB does not name a legal, concrete
    /// (non-wildcard) 8.3 file — which, together with the fixed drive
    /// directory, guarantees the path stays inside the `CPM/` container.
    pub fn resolve(&self, fcb: &Fcb) -> Option<PathBuf> {
        let drive0 = self.drive_index_for(fcb.drive)?;
        self.resolve_name(drive0, &fcb.name, &fcb.ext)
    }

    /// A host file's name as CP/M sees it -- or `None` for a file no FCB can
    /// open.  Every listing goes through this rather than `split_8_3`, so
    /// `DIR` and `OPEN` agree: `split_8_3` accepts `FOO.` (CCP syntax for a
    /// blank type) and a device name (a CP/M name like any other), but a host
    /// file named either way is one `resolve_name` will never return, and
    /// listing it showed a file that could not be opened -- or, for `foo.`, a
    /// second FOO beside the one a guest then created.
    fn split_host_name(fname: &str) -> Option<([u8; 8], [u8; 3])> {
        if fname.ends_with('.') || is_host_device_name(fname.split('.').next().unwrap_or("")) {
            return None;
        }
        split_8_3(fname)
    }

    /// One FCB name or extension field as CP/M stores it: legal characters,
    /// then nothing but padding.
    fn fcb_field_is_concrete(field: &[u8]) -> bool {
        let used = field.iter().take_while(|&&c| c != b' ').count();
        field[..used].iter().all(|&c| is_valid_8_3_char(c))
            && field[used..].iter().all(|&c| c == b' ')
    }

    /// Resolve a concrete 8.3 name on a 0-based drive to a jailed host
    /// path.  Re-validates as a concrete name (rejecting wildcards and
    /// separators) so the join cannot traverse out of the drive directory.
    fn resolve_name(&self, drive0: u8, name: &[u8; 8], ext: &[u8; 3]) -> Option<PathBuf> {
        // The FCB's own bytes, before formatting: `format_8_3` stops each
        // field at its first space, so a `.` inside the name field (`FOO.`)
        // or a space in the middle of it (`FO O`) formats as a name that
        // `split_8_3` reads as a *different* file -- FOO, or FO.  On Linux
        // `FOO.` is then a host file listed as FOO that cannot be opened as
        // FOO; on Windows it is FOO itself under a second write claim.
        if !Self::fcb_field_is_concrete(name) || !Self::fcb_field_is_concrete(ext) {
            return None;
        }
        let filename = format_8_3(name, ext);
        if is_host_device_name(filename.split('.').next().unwrap_or("")) {
            return None;
        }
        // Primary defense: a concrete 8.3 name carries no separators or
        // "..", so joining it onto a fixed single-letter drive directory
        // cannot traverse out of the container.
        split_8_3(&filename)?;
        let dir = self.folder_for(drive0)?;
        // CP/M names are uppercase 8.3; host files may be any case.  Prefer an
        // existing file that matches case-insensitively (so a lowercase
        // `foo.txt` placed by the operator is openable, not just listed) and
        // fall back to the canonical uppercased name for a to-be-created file.
        // Matches the Gateway Shell's case-insensitive resolution [[project_session_bookmark_2026-07-15]].
        let path = Self::existing_ci(&dir, &filename).unwrap_or_else(|| dir.join(&filename));
        if !Self::is_within(&self.base, &path) {
            return None;
        }
        // Belt-and-suspenders symlink defense (mirrors transfer.rs
        // `verify_transfer_path`): the resolved real path must live under the
        // real base, so a symlink can't point a file operation out of the
        // jail.  A file being created doesn't exist yet, so when the target
        // itself can't be canonicalized we fall back to canonicalizing its
        // parent (the drive directory) — that closes the gap where a *drive
        // directory* symlink could redirect a `make`/create outside the jail.
        //
        // Residual TOCTOU (accepted under the trusted-LAN threat model): the
        // caller opens the returned path in a separate step, so a symlink
        // swapped into `CPM/<drive>` between this check and the open could
        // redirect the op.  The guest can't create symlinks through this FS
        // (`make` = `File::create`), so this needs a *separate* local writer
        // to the container — out of scope for the trusted operator model.
        if let Ok(canon_base) = std::fs::canonicalize(&self.base) {
            match std::fs::canonicalize(&path) {
                Ok(canon_target) => {
                    if !canon_target.starts_with(&canon_base) {
                        return None;
                    }
                }
                Err(_) => {
                    // Target not created yet: verify the drive directory it
                    // would be created in isn't itself a symlink escaping.
                    if let Some(parent) = path.parent() {
                        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                            if !canon_parent.starts_with(&canon_base) {
                                return None;
                            }
                        }
                        // If the parent can't canonicalize either, the lexical
                        // `is_within` guarantee above still holds.
                    }
                }
            }
        }
        Some(path)
    }

    /// Is the file an FCB names marked read-only?
    ///
    /// Replaces the old `resolve()` + `host_is_ro()` pairing at the call sites,
    /// which could only ever work for a folder-backed drive: a file inside a
    /// mounted image has no host path to ask about, and its R/O bit lives in
    /// the image's own directory entry.
    pub fn file_is_ro(&self, fcb: &Fcb) -> bool {
        if let Some(ro) = self.with_image(fcb, |img, user| {
            img.matching_read_only(user, fcb) > 0
        }) {
            return ro;
        }
        self.resolve(fcb).map(|p| Self::host_is_ro(&p)).unwrap_or(false)
    }

    /// True if `path` is lexically within `base` (neither may contain a
    /// `..` that climbs out — our names never do, but check anyway).
    fn is_within(base: &Path, path: &Path) -> bool {
        path.starts_with(base) && !path.components().any(|c| c.as_os_str() == "..")
    }

    /// Find an existing regular file in `dir` whose name equals `filename`
    /// case-insensitively (the exact-case name first, then a scan).
    ///
    /// **Only the scan skips symlinks** (via `DirEntry::file_type`, which does
    /// not follow them).  The exact-case probe is `Path::is_file`, which
    /// *does* follow a link, so a planted link under the exact name is
    /// returned here.  Containment does not rest on this function: `resolve_name`
    /// canonicalizes whatever comes back and refuses a target outside the
    /// container, so such a link resolves only if it points inside the jail.
    /// Returns `None` for a to-be-created file so the caller uses the
    /// canonical uppercased name.
    fn existing_ci(dir: &Path, filename: &str) -> Option<PathBuf> {
        let exact = dir.join(filename);
        if exact.is_file() {
            return Some(exact);
        }
        for entry in std::fs::read_dir(dir).ok()?.flatten() {
            if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                if let Some(nm) = entry.file_name().to_str() {
                    if nm.eq_ignore_ascii_case(filename) {
                        return Some(entry.path());
                    }
                }
            }
        }
        None
    }

    /// BDOS "open file" (15): does the FCB name an existing file on its drive?
    ///
    /// Answers for both kinds of drive, which is why it reports a bool rather
    /// than the host path it used to: a file inside a mounted image has no host
    /// path, and every caller only ever asked whether the file was there.
    pub fn open_existing(&self, fcb: &Fcb) -> bool {
        if let Some(found) = self.with_image(fcb, |img, user| img.exists(user, &fcb.name, &fcb.ext))
        {
            return found;
        }
        self.resolve(fcb).map(|p| p.is_file()).unwrap_or(false)
    }

    /// The host path of an existing file on a folder-backed drive.
    ///
    /// `None` for a mounted image, which has no host path — callers that need
    /// one are folder-only by nature (loading a `.COM` through the host, say).
    fn existing_path(&self, fcb: &Fcb) -> Option<PathBuf> {
        if self.mounted_for(fcb).is_some() {
            return None;
        }
        let path = self.resolve(fcb)?;
        path.is_file().then_some(path)
    }

    /// Read an entire file's bytes for loading a transient program (a
    /// `.COM`) into the TPA.  Jailed via `open_existing` (canonical-prefix +
    /// symlink checks); returns `Ok(None)` when the file doesn't exist, and
    /// refuses a file larger than the CP/M per-file cap so a giant host file
    /// can't be slurped whole into memory.  (`load_com` further truncates to
    /// the usable TPA, but bounding the read keeps the `Vec` small.)
    pub fn read_whole_file(&self, fcb: &Fcb) -> std::io::Result<Option<Vec<u8>>> {
        if let Some(r) = self.with_image(fcb, |img, user| {
            img.read_whole(user, &fcb.name, &fcb.ext, MAX_CPM_FILE_BYTES)
        }) {
            return r;
        }
        let path = match self.existing_path(fcb) {
            Some(p) => p,
            None => return Ok(None),
        };
        if std::fs::metadata(&path)?.len() > MAX_CPM_FILE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "file exceeds max CP/M file size",
            ));
        }
        Ok(Some(std::fs::read(&path)?))
    }

    /// BDOS "make file" (22): create (truncating any existing file) the
    /// file the FCB names, so subsequent writes land in it.  Returns the
    /// path on success.
    pub fn make(&self, fcb: &Fcb) -> bool {
        if self.fcb_drive_is_ro(fcb) {
            return false;
        }
        if let Some(drive0) = self.mounted_for(fcb).and(self.drive_index_for(fcb.drive)) {
            // Creating truncates, so it is a write: refuse if another session
            // is already writing this file, exactly as on a folder-backed drive.
            let key = self.image_file_key(fcb, drive0);
            let fresh = match &key {
                Some(k) => match self.claim_write(k) {
                    Ok(fresh) => fresh,
                    Err(_) => return false,
                },
                None => false,
            };
            let made = self
                .with_image(fcb, |img, user| {
                    // CP/M's "make" truncates an existing file, so an existing
                    // one is erased first rather than refused.
                    let _ = img.delete(user, &fcb.name, &fcb.ext);
                    img.create(user, &fcb.name, &fcb.ext).is_ok()
                })
                .unwrap_or(false);
            // Only a claim this call took (see `claim_write`).
            if !made {
                if let (Some(k), true) = (&key, fresh) {
                    self.release_write(k);
                }
            } else if self.is_batch_file(fcb) {
                self.hold_batch(fcb);
            }
            return made;
        }
        let Some(path) = self.resolve(fcb) else {
            return false;
        };
        // `File::create` truncates, so an existing R/O file must be refused
        // here.  (The host would refuse it too — unlike unlink, opening for
        // write does check the file's own permission — but failing on our own
        // check keeps the reason explicit and the behaviour identical on
        // Windows.)
        if path.is_file() && Self::host_is_ro(&path) {
            return false;
        }
        // Creating truncates, so it is a write: refuse if another session is
        // already writing this file.
        let Ok(fresh) = self.claim_write(&path) else {
            return false;
        };
        match std::fs::File::create(&path) {
            Ok(_) => {
                // A batch is its writer's from the start, so no other prompt
                // can take its first line.
                if self.is_batch_file(fcb) {
                    self.hold_batch(fcb);
                }
                true
            }
            Err(_) => {
                // Nothing was created, so hold nothing this call took — see
                // write_record.
                if fresh {
                    self.release_write(&path);
                }
                false
            }
        }
    }

    /// BDOS "rename file" (23): rename the file `old` names to the new 8.3
    /// name on the same drive.  Refuses if the source is missing or the
    /// destination already exists (no silent clobber).  Returns success.
    /// Refuses on a write-protected drive, and refuses to rename a read-only
    /// file — like `unlink`, a Unix `rename` is governed by the directory's
    /// write bit, so the host permission does not enforce this for us.
    pub fn rename(&self, old: &Fcb, new_name: &[u8; 8], new_ext: &[u8; 3]) -> bool {
        if self.fcb_drive_is_ro(old) {
            return false;
        }
        if let Some(drive0) = self.mounted_for(old).and(self.drive_index_for(old.drive)) {
            // Both names claimed for the duration, exactly as on a folder
            // below: renaming moves a file out from under a session writing it.
            let old_key = self.image_file_key(old, drive0);
            let new_key = self.mounted(drive0).map(|m| m.path.join(format_8_3(new_name, new_ext)));
            let claimed = [&old_key, &new_key]
                .iter()
                .all(|k| k.as_ref().is_none_or(|k| self.claim_write(k).is_ok()));
            let ok = claimed
                && self
                    .with_image(old, |img, user| {
                        img.rename(user, &old.name, &old.ext, new_name, new_ext)
                            .unwrap_or(false)
                    })
                    .unwrap_or(false);
            for k in [&old_key, &new_key].into_iter().flatten() {
                self.release_write(k);
            }
            return ok;
        }
        let drive0 = match self.drive_index_for(old.drive) {
            Some(d) => d,
            None => return false,
        };
        let old_path = match self.resolve_name(drive0, &old.name, &old.ext) {
            Some(p) => p,
            None => return false,
        };
        let new_path = match self.resolve_name(drive0, new_name, new_ext) {
            Some(p) => p,
            None => return false,
        };
        if !old_path.is_file() || new_path.exists() || Self::host_is_ro(&old_path) {
            return false;
        }
        // Renaming moves a file out from under anyone writing it, so both names
        // are claimed for the duration and released afterwards — the file keeps
        // no claim under either name once the rename is done.
        if self.claim_write(&old_path).is_err() || self.claim_write(&new_path).is_err() {
            self.release_write(&old_path);
            return false;
        }
        let ok = std::fs::rename(&old_path, &new_path).is_ok();
        self.release_write(&old_path);
        self.release_write(&new_path);
        ok
    }

    /// BDOS "compute file size" (35): the number of 128-byte records in the
    /// file the FCB names (its virtual CP/M size), or `None` if unresolved.
    pub fn file_size_records(&self, fcb: &Fcb) -> Option<u32> {
        if let Some(r) = self.with_image(fcb, |img, user| {
            img.file_records(user, &fcb.name, &fcb.ext)
        }) {
            return r;
        }
        let path = self.resolve(fcb)?;
        let size = std::fs::metadata(&path).ok()?.len();
        Some(size.div_ceil(128) as u32)
    }

    /// Read one 128-byte record at `record` from the file the FCB names.
    /// Returns `Ok(None)` at end-of-file (nothing there to read); a short
    /// final record is padded with the CP/M EOF filler (0x1A).
    pub fn read_record(&self, fcb: &Fcb, record: u32) -> std::io::Result<Option<[u8; 128]>> {
        use std::io::{Read, Seek, SeekFrom};
        if let Some(r) = self.with_image(fcb, |img, user| {
            img.read_record(user, &fcb.name, &fcb.ext, record)
        }) {
            return r;
        }
        let path = match self.resolve(fcb) {
            Some(p) => p,
            None => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "unresolved FCB",
                ))
            }
        };
        let mut f = std::fs::File::open(&path)?;
        let offset = record as u64 * 128;
        if offset >= f.metadata()?.len() {
            return Ok(None); // reading at/after EOF
        }
        f.seek(SeekFrom::Start(offset))?;
        let mut buf = [0x1Au8; 128]; // pad a short final record with ^Z
        let mut filled = 0;
        while filled < 128 {
            let n = f.read(&mut buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            Ok(None)
        } else {
            Ok(Some(buf))
        }
    }

    /// BDOS "search first" (17): find every host file on the FCB's drive
    /// whose 8.3 name matches the (possibly `?`-wildcarded) FCB, build a
    /// directory entry per extent, and return the first.  `search_next`
    /// walks the rest.  Returns `None` when nothing matches.
    pub fn search_first(&mut self, fcb: &Fcb) -> Option<DirEntry> {
        self.search = self.build_dir_entries(fcb);
        self.search_pos = 0;
        self.search.first().copied()
    }

    /// BDOS "search next" (18): the next entry from the last `search_first`,
    /// or `None` when the directory listing is exhausted.
    pub fn search_next(&mut self) -> Option<DirEntry> {
        if self.search_pos + 1 < self.search.len() {
            self.search_pos += 1;
            Some(self.search[self.search_pos])
        } else {
            None
        }
    }

    /// Does the current drive hold a temporary `$`-prefixed file?
    ///
    /// This is what BDOS 13 (Reset Disk System) reports in `A`, and the CCP is
    /// its consumer: `CCP22.ASM` does `CALL RESET` (function 13) then
    /// `STA SUBFL`, so this flag is how a fresh CCP discovers that a `SUBMIT`
    /// batch is already in progress.
    ///
    /// The test is deliberately **any name beginning with `$`**, not `$$$.SUB`
    /// specifically. CP/M 2.2's `BDOS22.ASM` drive-login scan compares only the
    /// first filename byte — `SUI '$'` — and its own comment calls it "some
    /// sort of TEMPORARY FILE OF THE $$$.EXT VARIETY", so `$FOO.BAR` sets the
    /// flag too. Narrowing it to `$$$.SUB` would be a plausible-looking
    /// deviation from the real thing.
    ///
    /// Real CP/M also requires the directory entry's user byte to match the
    /// current user. A mounted image does, through the same matcher; a
    /// folder-backed drive keeps one flat namespace (see `user`), so there
    /// every visible file counts.
    pub fn has_temp_dollar_file(&self) -> bool {
        // `$` then all-wildcard: the same matcher every other directory
        // operation uses, rather than a second ad-hoc scan.
        let mut raw = [0u8; FCB_SIZE];
        raw[1] = b'$';
        raw[2..12].fill(b'?');
        !self.list_matching(&Fcb::from_bytes(&raw)).is_empty()
    }

    /// Shrink the file the FCB names to `records` 128-byte records, returning
    /// the new record count, or `None` if it does not resolve/exist.
    ///
    /// This is how the CCP consumes a `$$$.SUB`: real CP/M decrements the
    /// FCB's record count and closes the file, which the BDOS turns into a
    /// shorter file.  We have no directory to rewrite, so the host file is
    /// truncated directly — the same observable result.
    ///
    /// Refuses on a software-write-protected drive (BDOS 28), like every other
    /// mutating path here.
    ///
    /// Like every other mutating path it takes the write claim (a file another
    /// session is writing is refused) and refuses an R/O file itself -- root
    /// would not be stopped by the host.
    pub fn truncate_to_records(&self, fcb: &Fcb, records: u32) -> Option<u32> {
        if self.fcb_drive_is_ro(fcb) {
            return None;
        }
        if let Some(drive0) = self.mounted_for(fcb).and(self.drive_index_for(fcb.drive)) {
            let key = self.image_file_key(fcb, drive0);
            let fresh = match &key {
                Some(k) => self.claim_write(k).ok()?,
                None => false,
            };
            let r = self.with_image(fcb, |img, user| {
                img.truncate_to_records(user, &fcb.name, &fcb.ext, records)
                    .unwrap_or(None)
            });
            if let (Some(k), true) = (&key, fresh) {
                self.release_write(k);
            }
            return r.flatten();
        }
        let path = self.existing_path(fcb)?;
        if Self::host_is_ro(&path) {
            return None;
        }
        let fresh = self.claim_write(&path).ok()?;
        let len = (records as u64) * 128;
        let done = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .and_then(|f| f.set_len(len));
        if fresh {
            self.release_write(&path);
        }
        done.ok()?;
        Some(records)
    }

    /// The 8.3 names on the FCB's drive whose name/ext match its (possibly
    /// wildcarded) pattern, sorted and deduplicated — the listing behind the
    /// CCP's `DIR [d:][afn]`.
    ///
    /// Matching goes through `Fcb::matches`, the same predicate BDOS Search
    /// First and the built-in `ERA` use, so `DIR *.COM` cannot disagree with
    /// `ERA *.COM` about which files a wildcard covers.
    ///
    /// Deduplicated because CP/M gives a file over 16 KB one directory entry
    /// per extent, and a listing must still show it once. Host files that are
    /// not legal 8.3 names are omitted, matching what CP/M programs can see.
    pub fn list_matching(&self, fcb: &Fcb) -> Vec<String> {
        if let Some(names) = self.with_image(fcb, |img, user| {
            img.matching(user, fcb)
                .iter()
                .map(|(n, x)| super::fcb::format_8_3(n, x))
                .collect::<Vec<String>>()
        }) {
            return names;
        }
        let drive0 = match self.drive_index_for(fcb.drive) {
            Some(d) => d,
            None => return Vec::new(),
        };
        let Some(dir) = self.folder_for(drive0) else {
            return Vec::new();
        };
        let mut names = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                if e.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    let fname = e.file_name().to_string_lossy().to_string();
                    if let Some((n, x)) = Self::split_host_name(&fname)
                        && fcb.matches(&n, &x)
                    {
                        names.push(super::fcb::format_8_3(&n, &x));
                    }
                }
            }
        }
        names.sort();
        names.dedup();
        names
    }

    /// The DPB and allocation vector of the image mounted on the current
    /// drive, when it has one that fits -- see [`ImageFs::dpb`]. `None` for a
    /// folder, whose geometry is the fixed virtual one.
    ///
    /// [`ImageFs::dpb`]: super::image::fs::ImageFs::dpb
    pub fn current_image_disk_info(&self) -> Option<([u8; 15], Vec<u8>)> {
        let mount = self.mounted(self.drive)?;
        let img = mount.fs.lock().unwrap_or_else(|e| e.into_inner());
        Some((img.dpb()?, img.alloc_vector()))
    }

    /// Number of `block_size`-byte allocation blocks the CP/M-visible files on
    /// the current drive occupy — each file's byte length rounded up to a whole
    /// block (as CP/M allocates), summed.  Used to synthesize the allocation
    /// vector for BDOS "get free space" queries (STAT's "bytes remaining").
    /// Only valid 8.3 files count, matching what the directory shows.
    pub fn current_drive_used_blocks(
        &self,
        block_size: u64,
        total_blocks: u64,
        reserved_blocks: u64,
    ) -> u64 {
        // A mounted image has a real capacity, and it is nothing like the
        // virtual disk the DPB describes — typically 300 KB against 8 MB.  The
        // free *count* is the number anyone actually reads (it is what STAT
        // prints), so report used blocks such that the free figure comes out
        // right for the real disk, rather than a used figure that would leave
        // STAT offering megabytes of room on a floppy.
        //
        // The contract is the same one the folder branch below obeys: this
        // returns the blocks the **files** occupy, *not* counting the
        // directory reserve, because the caller adds that itself.  Returning
        // an absolute figure here instead cost 32 KB of a floppy's free space
        // and read as a completely full disk once the caller's addition pushed
        // it into the clamp.
        if let Some(mount) = self.mounted(self.drive) {
            let free = mount
                .fs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .free_bytes();
            let free_units = free / block_size.max(1);
            return total_blocks
                .saturating_sub(reserved_blocks)
                .saturating_sub(free_units);
        }
        // A lent drive reports nothing in use rather than the folder's contents,
        // which belong to a different disk than the one the operator sees.
        let Some(dir) = self.folder_for(self.drive) else {
            return 0;
        };
        let mut blocks: u64 = 0;
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                if !e.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    continue;
                }
                let fname = e.file_name().to_string_lossy().to_string();
                if Self::split_host_name(&fname).is_none() {
                    continue; // not a CP/M-visible name
                }
                let len = e.metadata().map(|m| m.len()).unwrap_or(0);
                blocks += len.div_ceil(block_size); // 0-byte file → 0 data blocks
            }
        }
        blocks
    }

    /// Every host file on the FCB's drive whose 8.3 name matches it.
    ///
    /// Shared by [`CpmFs::delete`] and [`CpmFs::count_ro_matches`] on purpose:
    /// they must agree on exactly this set, or the `File R/O` message would
    /// describe different files than the erase actually skipped.
    fn matching_files(&self, fcb: &Fcb) -> Vec<PathBuf> {
        let Some(drive0) = self.drive_index_for(fcb.drive) else {
            return Vec::new();
        };
        let Some(dir) = self.folder_for(drive0) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                if !e.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    continue;
                }
                let fname = e.file_name().to_string_lossy().to_string();
                if let Some((n, x)) = Self::split_host_name(&fname) {
                    if fcb.matches(&n, &x) {
                        out.push(e.path());
                    }
                }
            }
        }
        out
    }

    /// BDOS "delete file" (19): remove every host file on the FCB's drive
    /// matching the (possibly wildcarded) FCB.  Returns the count deleted.
    /// A read-only file is skipped, not deleted — CP/M refuses to erase an
    /// R/O file, and the host permission alone does **not** stop this: on Unix
    /// `unlink` is governed by the *directory's* write bit, not the file's, so
    /// without this check a `chmod -w` file was erasable from the guest.
    /// A software write-protected drive (BDOS 28) refuses outright.
    pub fn delete(&self, fcb: &Fcb) -> usize {
        // Before the image branch, not after it: the guest's BDOS 19 reaches
        // here with no check of its own, and a write-protect that only covered
        // folder drives let a mounted image be erased from under BDOS 28.
        if self.fcb_drive_is_ro(fcb) {
            return 0;
        }
        let image = self.mounted_for(fcb).map(|m| m.path);
        if let Some(n) = self.with_image(fcb, |img, user| {
            let mut gone = 0;
            for (n, x) in img.matching(user, fcb) {
                // The same claim the folder path takes below, keyed the way
                // `image_file_key` keys it, so a file another session is
                // writing inside the image is skipped rather than erased.
                let key = image.as_ref().map(|p| p.join(format_8_3(&n, &x)));
                if let Some(k) = &key {
                    if self.claim_write(k).is_err() {
                        continue;
                    }
                }
                if img.delete(user, &n, &x).unwrap_or(0) > 0 {
                    gone += 1;
                }
                if let Some(k) = &key {
                    self.release_write(k);
                }
            }
            gone
        }) {
            return n;
        }
        let mut count = 0;
        for path in self.matching_files(fcb) {
            // Erasing a file another session is writing is the same clobber as
            // writing it, so it takes the same claim.  Released either way: the
            // file is gone, or it was not ours to touch.
            if self.claim_write(&path).is_err() {
                continue;
            }
            if !Self::host_is_ro(&path) && std::fs::remove_file(&path).is_ok() {
                count += 1;
            }
            self.release_write(&path);
        }
        count
    }

    /// How many files matching `fcb` were left in place by [`CpmFs::delete`]
    /// because they are read-only.  Lets a caller tell "nothing matched" from
    /// "matched but protected" so it can report the difference.
    pub fn count_ro_matches(&self, fcb: &Fcb) -> usize {
        if let Some(n) = self.with_image(fcb, |img, user| img.matching_read_only(user, fcb)) {
            return n;
        }
        self.matching_files(fcb)
            .iter()
            .filter(|p| Self::host_is_ro(p))
            .count()
    }

    /// Build the directory-entry list BDOS Search First answers from: every
    /// entry that matches `fcb` under CP/M 2.2's rules (see
    /// [`Fcb::search_matches_entry`]), files sorted by name.
    ///
    /// A `?` in the drive byte is the other kind of search: "the auto disk
    /// select function is disabled and the default disk is searched, with the
    /// search function returning any matched entry, allocated or free,
    /// belonging to any user number" -- in `func17`, a search of length zero,
    /// which every directory slot matches. So it returns the **whole
    /// directory**, empty slots included, as many entries as the DPB says the
    /// directory holds. This used to resolve `?` as a drive number, find none,
    /// and answer "no file" to every program that walks a directory that way.
    fn build_dir_entries(&self, fcb: &Fcb) -> Vec<DirEntry> {
        let every_slot = fcb.drive == b'?';
        // `?` searches the current drive; everything below looks a drive up
        // through the FCB, so it is given one that names the current drive.
        let mut lookup = fcb.clone();
        if every_slot {
            lookup.drive = 0;
        }
        // A mounted image has a real CP/M directory, so its own entries are
        // returned rather than entries synthesized from file sizes — a program
        // that reads the allocation map or the extent numbering sees the truth.
        if let Some(entries) = self.with_image(&lookup, |img, user| {
            if every_slot {
                img.raw_directory().unwrap_or_default()
            } else {
                img.dir_entries_matching(user, fcb)
            }
        }) {
            return entries;
        }
        let mut out = Vec::new();
        let drive0 = match self.drive_index_for(lookup.drive) {
            Some(d) => d,
            None => return out,
        };
        let Some(dir) = self.folder_for(drive0) else {
            return out;
        };
        /// One matching host file, ready to be turned into directory entries.
        /// `host_name` is kept only to sort the listing by the on-disk name.
        struct Match {
            name: [u8; 8],
            ext: [u8; 3],
            size: u64,
            ro: bool,
            host_name: String,
        }
        let mut files: Vec<Match> = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                if !e.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    continue;
                }
                let fname = e.file_name().to_string_lossy().to_string();
                if let Some((n, x)) = Self::split_host_name(&fname) {
                    if every_slot || fcb.matches(&n, &x) {
                        let md = e.metadata();
                        let size = md.as_ref().map(|m| m.len()).unwrap_or(0);
                        let ro = md
                            .as_ref()
                            .map(|m| m.permissions().readonly())
                            .unwrap_or(false);
                        files.push(Match { name: n, ext: x, size, ro, host_name: fname });
                    }
                }
            }
        }
        files.sort_by(|a, b| a.host_name.cmp(&b.host_name));
        // Numbered across the whole listing, not per file, so no two entries
        // claim one block -- a directory checker sees a sound disk.
        let mut next_block = super::VD_DIR_BLOCKS as u16;
        for f in files {
            for e in dir_entries_for_file(self.user, &f.name, &f.ext, f.size, f.ro, &mut next_block) {
                if every_slot || fcb.search_matches_entry(&e, super::VD_EXM) {
                    out.push(e);
                }
            }
        }
        if every_slot {
            let slots = super::VD_DRM as usize + 1;
            if out.len() < slots {
                out.resize(slots, [EMPTY_ENTRY; 32]);
            }
        }
        out
    }

    /// Write one 128-byte record at `record` into the file the FCB names
    /// (which must already exist via open/make).  Seeking past the current
    /// end zero-fills the gap, matching CP/M's record model.
    pub fn write_record(&self, fcb: &Fcb, record: u32, data: &[u8; 128]) -> std::io::Result<()> {
        use std::io::{Seek, SeekFrom, Write};
        // A software write-protected drive (BDOS 28) refuses every write.
        if self.fcb_drive_is_ro(fcb) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "drive is write-protected (BDOS 28)",
            ));
        }
        let offset = record as u64 * 128;
        // Bound the file size so a guest can't seek to a huge random record
        // (up to ~2 GB) and exhaust the host disk.
        if offset + 128 > MAX_CPM_FILE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "record beyond max CP/M file size",
            ));
        }
        if let Some(drive0) = self.mounted_for(fcb).and(self.drive_index_for(fcb.drive)) {
            // Two sessions must not interleave records into one file, on an
            // image exactly as on a folder.  The image's mutex makes each
            // *record* atomic but says nothing about a whole file, so the same
            // claim the folder path takes is taken here, keyed by the image and
            // the name inside it.
            let key = self.image_file_key(fcb, drive0);
            let fresh = match &key {
                Some(k) => self.claim_write(k)?,
                None => false,
            };
            // Mark the drive busy *while* the write is in flight, so a mount
            // change cannot be offered in the window where it would disrupt a
            // running program.
            super::image::registry::session_writing(self.session, drive0);
            let r = self
                .with_image(fcb, |img, user| {
                    img.write_record(user, &fcb.name, &fcb.ext, record, data)
                })
                // Gone between the lookup above and this one: unmounted, or
                // lent to a boot.  Nothing was written, so it is an error --
                // `Ok` here reported a record as saved that went nowhere.
                .unwrap_or_else(|| {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "the drive's image was unmounted during the write",
                    ))
                });
            super::image::registry::session_done_writing(self.session, drive0);
            if r.is_err() {
                // A claim not followed by a write is given back, matching the
                // folder path — otherwise a guest writing to names that do not
                // exist accumulates claims for the life of its session.  Only
                // a claim this write took: one failed record (disk full) must
                // not drop the claim the file's earlier records hold.
                if let (Some(k), true) = (&key, fresh) {
                    self.release_write(k);
                }
            }
            return r;
        }
        let path = match self.resolve(fcb) {
            Some(p) => p,
            None => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "unresolved FCB",
                ))
            }
        };
        // A read-only *file* is refused here rather than left to the host.
        // Opening for write does fail for an ordinary user, but **root bypasses
        // file permissions** (`CAP_DAC_OVERRIDE`) — and this gateway commonly
        // runs from systemd — so relying on the OS would let a guest write to a
        // file it is not allowed to erase or rename.  Checking here also keeps
        // all four mutating paths enforcing the attribute the same way.
        // (A file that isn't there reads as not-read-only and falls through to
        // the open below, which reports the missing file.)
        if Self::host_is_ro(&path) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "file is read-only (CP/M t1')",
            ));
        }
        // Claim the file for this session (see CPM_WRITERS).  Held until the
        // guest closes it or the session leaves, so the records of two
        // simultaneous writers cannot interleave into one file.
        let fresh = self.claim_write(&path)?;
        // A claim that is not followed by a write is released again -- if
        // this write took it (see `claim_write`).  The claim
        // has to be taken BEFORE the write (that is the whole point — two
        // sessions must not both get past this line), but keeping one for a
        // write that never happened would let a guest writing to names that do
        // not exist accumulate entries in a process-global map for the life of
        // its session.
        let result = (|| -> std::io::Result<()> {
            let mut f = std::fs::OpenOptions::new().read(true).write(true).open(&path)?;
            f.seek(SeekFrom::Start(offset))?;
            f.write_all(data)?;
            Ok(())
        })();
        if result.is_err() && fresh {
            self.release_write(&path);
        }
        result
    }
}

/// The byte that marks a free directory slot, in its user-number position.
const EMPTY_ENTRY: u8 = 0xE5;

/// Build the CP/M directory entries for a single file, laid out the way the
/// DPB this drive reports (`build_dpb` in the parent module) says an entry is.
///
/// That DPB describes 4 KB blocks and 2048 of them, so block numbers are
/// **16 bits** (DSM > 255) and an entry's map holds eight; eight 4 KB blocks
/// are 32 KB, so one entry covers **two** logical extents (EXM = 1). EX is
/// then the last logical extent the entry holds and RC the records in that
/// one, which is what CP/M 2.2 writes and what a size calculation reads:
/// `(EX & EXM) * 128 + RC` records in the entry. These used to be built for a
/// different disk -- one entry per 16 KB, sixteen 8-bit 1 KB block numbers --
/// so a program walking the map through the DPB it was given read pairs of
/// those bytes as eight 4 KB blocks and saw 32 KB in every entry, and a
/// search for extent 0 found the second half of a 20 KB file as a file of
/// its own. An empty file still gets one entry (RC = 0, no blocks).
///
/// `next_block` numbers the blocks, distinct and in the data area; it wraps
/// back to the first data block rather than run past DSM, which only a
/// directory of more than 8 MB could make it do.
///
/// `ro` sets the t1' attribute — the high bit of the first extension byte —
/// which is how CP/M marks a file read-only, so a host-side `chmod -w` shows
/// up as `R/O` in `STAT` and is refused by erase/rename in the guest.
///
/// `user` is the caller's user number, written into the user byte as real
/// CP/M returns a search hit: a folder drive is one flat namespace every user
/// sees, so each file is the caller's own.  (It was 0, which agreed with CP/M
/// in user 0 only.)
fn dir_entries_for_file(
    user: u8,
    name: &[u8; 8],
    ext: &[u8; 3],
    size: u64,
    ro: bool,
    next_block: &mut u16,
) -> Vec<DirEntry> {
    const EXTENTS_PER_ENTRY: u64 = super::VD_EXM as u64 + 1;
    const RECORDS_PER_ENTRY: u64 = 128 * EXTENTS_PER_ENTRY;
    let records_per_block = super::VD_BLS / 128;
    let records = size.div_ceil(128);
    let entries = records.div_ceil(RECORDS_PER_ENTRY).max(1);
    let mut out = Vec::new();
    for j in 0..entries {
        let mut e: DirEntry = [0u8; 32];
        e[0] = user;
        e[1..9].copy_from_slice(name);
        e[9..12].copy_from_slice(ext);
        if ro {
            e[9] |= 0x80; // t1' = R/O
        }
        let recs = records.saturating_sub(j * RECORDS_PER_ENTRY).min(RECORDS_PER_ENTRY);
        // The last logical extent this entry holds, and its records: an entry
        // holding exactly 128 records ends *in* its first extent, RC 128.
        let within = recs.saturating_sub(1) / 128;
        let extent = j * EXTENTS_PER_ENTRY + within;
        e[12] = (extent & 0x1F) as u8; // EX
        e[14] = ((extent >> 5) & 0x3F) as u8; // S2
        e[15] = (recs - within * 128) as u8; // RC (128 fits as 0x80)
        let blocks = recs.div_ceil(records_per_block) as usize;
        for slot in e[16..].chunks_mut(2).take(blocks) {
            slot.copy_from_slice(&next_block.to_le_bytes());
            *next_block = if *next_block >= super::VD_DSM {
                super::VD_DIR_BLOCKS as u16
            } else {
                *next_block + 1
            };
        }
        out.push(e);
    }
    out
}

#[cfg(test)]
mod tests {
    /// **An outside writer sees a CP/M session's claim, by identity.**  The
    /// claim is taken by a real `write_record`, so the key is whatever `CpmFs`
    /// really builds, and the question is asked under another spelling of the
    /// same file -- the comparison is canonical on both sides.  A file the
    /// session is not writing is free, and closing the file frees it.
    #[test]
    fn test_outside_writers_see_a_cpm_write_claim() {
        let _g = crate::cpm::image::registry::tests_lock();
        let base = std::env::temp_dir().join(format!("cpm_outside_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("A")).unwrap();
        std::fs::create_dir_all(base.join("B")).unwrap();
        std::fs::write(base.join("A").join("BUSY.TXT"), vec![0u8; 128]).unwrap();
        std::fs::write(base.join("A").join("IDLE.TXT"), vec![0u8; 128]).unwrap();
        let busy = base.join("B").join("..").join("A").join("BUSY.TXT");
        let idle = base.join("A").join("IDLE.TXT");

        let session = CpmFs::new(base.clone());
        let fcb = Fcb::from_bytes(&{
            let mut raw = [0u8; FCB_SIZE];
            raw[1..9].copy_from_slice(b"BUSY    ");
            raw[9..12].copy_from_slice(b"TXT");
            raw
        });
        assert_eq!(outside_change_refusal(&busy), None, "nothing claimed yet");
        session.write_record(&fcb, 0, &[b'x'; 128]).unwrap();
        assert_eq!(
            outside_change_refusal(&busy),
            Some("Being written by a CP/M session."),
            "the claimed file, asked for under another spelling"
        );
        assert_eq!(outside_change_refusal(&idle), None, "an unclaimed file is free");
        drop(session);
        assert_eq!(outside_change_refusal(&busy), None, "leaving the emulator frees it");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Two sessions must not write the same file at once.
    ///
    /// Every session has its own `CpmFs` but they share one set of drive
    /// folders, and our BDOS opens the host file per record — so without a
    /// claim, two writers' records interleave into one file and the loser's
    /// data is gone with no error reported to either. The second writer is
    /// refused instead, which reaches the guest as an ordinary CP/M write
    /// error.
    #[test]
    fn test_two_sessions_cannot_write_the_same_file() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = std::env::temp_dir().join(format!("cpm_lock_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("A")).unwrap();
        std::fs::write(base.join("A").join("SHARED.TXT"), vec![0u8; 128]).unwrap();

        let one = CpmFs::new(base.clone());
        let two = CpmFs::new(base.clone());
        let fcb = Fcb::from_bytes(&{
            let mut raw = [0u8; FCB_SIZE];
            raw[1..9].copy_from_slice(b"SHARED  ");
            raw[9..12].copy_from_slice(b"TXT");
            raw
        });
        let data = [b'x'; 128];

        assert!(one.write_record(&fcb, 0, &data).is_ok(), "first writer proceeds");
        assert!(
            two.write_record(&fcb, 1, &data).is_err(),
            "a second session must be refused, not interleaved"
        );
        // The owner keeps writing: the claim is per session, not per call.
        assert!(one.write_record(&fcb, 2, &data).is_ok(), "owner still writes");

        // Closing hands it over.
        one.release_file(&fcb);
        assert!(
            two.write_record(&fcb, 1, &data).is_ok(),
            "after close, the other session may write"
        );

        // A DIFFERENT file is unaffected — sharing a drive has to stay usable.
        std::fs::write(base.join("A").join("OTHER.TXT"), vec![0u8; 128]).unwrap();
        let other = Fcb::from_bytes(&{
            let mut raw = [0u8; FCB_SIZE];
            raw[1..9].copy_from_slice(b"OTHER   ");
            raw[9..12].copy_from_slice(b"TXT");
            raw
        });
        assert!(one.write_record(&other, 0, &data).is_ok(), "other files still writable");

        let _ = std::fs::remove_dir_all(&base);
    }

    /// A write that fails must not leave its claim behind.
    ///
    /// The claim has to be taken before the write — that is what stops two
    /// sessions both getting through — but a claim held for a write that never
    /// happened is a leak: a guest writing to names that do not exist would
    /// accumulate entries in a process-global map for the life of its session,
    /// and lock those names against everyone else for no reason.
    #[test]
    fn test_a_failed_write_releases_its_claim() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = std::env::temp_dir().join(format!("cpm_lockfail_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("A")).unwrap();

        let mut raw = [0u8; FCB_SIZE];
        raw[1..9].copy_from_slice(b"GHOST   ");
        raw[9..12].copy_from_slice(b"TXT");
        let fcb = Fcb::from_bytes(&raw);

        let one = CpmFs::new(base.clone());
        // The file does not exist, so the write fails after the claim is taken.
        assert!(one.write_record(&fcb, 0, &[b'x'; 128]).is_err());

        // ...and the name must not be locked against anyone else.  Create it
        // and let the other session write: that only works if the failed claim
        // was released.
        let two = CpmFs::new(base.clone());
        assert!(two.make(&fcb), "a failed write must not hold the name");
        assert!(
            two.write_record(&fcb, 0, &[b'y'; 128]).is_ok(),
            "the other session must be able to write it"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// **A failed write keeps a claim earlier writes took.**  Only a claim the
    /// failing call took itself is given back: one bad record (a disk full, a
    /// file pulled from under it) must not hand a file other records are
    /// already in to a second session to interleave with.  `make` the same.
    #[test]
    fn test_a_failed_write_keeps_an_earlier_claim() {
        let _g = crate::cpm::image::registry::tests_lock();
        let base = std::env::temp_dir().join(format!("cpm_keepclaim_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("A")).unwrap();
        let file = base.join("A").join("KEEP.TXT");
        std::fs::write(&file, vec![0u8; 128]).unwrap();
        let fcb = Fcb::from_bytes(&{
            let mut raw = [0u8; FCB_SIZE];
            raw[1..9].copy_from_slice(b"KEEP    ");
            raw[9..12].copy_from_slice(b"TXT");
            raw
        });

        let one = CpmFs::new(base.clone());
        let two = CpmFs::new(base.clone());
        one.write_record(&fcb, 0, &[b'a'; 128]).unwrap();
        // The file goes from under it: the next record fails.
        std::fs::remove_file(&file).unwrap();
        assert!(one.write_record(&fcb, 1, &[b'b'; 128]).is_err());
        std::fs::write(&file, vec![0u8; 128]).unwrap();
        assert!(two.write_record(&fcb, 0, &[b'z'; 128]).is_err(), "the failed record gave the claim away");

        // `make` failing (a folder where the file was) keeps it too.
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        assert!(!one.make(&fcb), "made over a folder");
        std::fs::remove_dir(&file).unwrap();
        std::fs::write(&file, vec![0u8; 128]).unwrap();
        assert!(two.write_record(&fcb, 0, &[b'z'; 128]).is_err(), "the failed make gave the claim away");

        // Closed, it is free.
        one.release_file(&fcb);
        assert!(two.write_record(&fcb, 0, &[b'z'; 128]).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// **Truncation is a write**: it takes the claim, so it cannot cut a file
    /// another session is writing, and it gives back a claim it took itself.
    #[test]
    fn test_truncate_takes_the_write_claim() {
        let _g = crate::cpm::image::registry::tests_lock();
        let base = std::env::temp_dir().join(format!("cpm_truncclaim_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("A")).unwrap();
        let file = base.join("A").join("SUB.TXT");
        std::fs::write(&file, vec![b'x'; 128 * 4]).unwrap();
        let fcb = Fcb::from_bytes(&{
            let mut raw = [0u8; FCB_SIZE];
            raw[1..9].copy_from_slice(b"SUB     ");
            raw[9..12].copy_from_slice(b"TXT");
            raw
        });

        let one = CpmFs::new(base.clone());
        let two = CpmFs::new(base.clone());
        one.write_record(&fcb, 0, &[b'a'; 128]).unwrap();
        assert_eq!(two.truncate_to_records(&fcb, 1), None, "cut a file another session is writing");
        assert_eq!(std::fs::metadata(&file).unwrap().len(), 128 * 4);
        // The owner may.
        assert_eq!(one.truncate_to_records(&fcb, 3), Some(3));
        assert_eq!(std::fs::metadata(&file).unwrap().len(), 128 * 3);
        one.release_file(&fcb);

        // A truncation's own claim is given back: the other session writes next.
        assert_eq!(two.truncate_to_records(&fcb, 2), Some(2));
        assert!(one.write_record(&fcb, 0, &[b'b'; 128]).is_ok(), "the truncation kept its claim");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Leaving the emulator releases everything, even if the guest never closed
    /// its file — otherwise a program that crashes mid-write would lock that
    /// file for the life of the gateway.
    #[test]
    fn test_dropping_a_session_releases_its_claims() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = std::env::temp_dir().join(format!("cpm_lockdrop_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("A")).unwrap();
        std::fs::write(base.join("A").join("ABANDON.TXT"), vec![0u8; 128]).unwrap();

        let fcb = Fcb::from_bytes(&{
            let mut raw = [0u8; FCB_SIZE];
            raw[1..9].copy_from_slice(b"ABANDON ");
            raw[9..12].copy_from_slice(b"TXT");
            raw
        });
        let data = [b'y'; 128];

        let survivor = CpmFs::new(base.clone());
        {
            let gone = CpmFs::new(base.clone());
            assert!(gone.write_record(&fcb, 0, &data).is_ok());
            assert!(
                survivor.write_record(&fcb, 0, &data).is_err(),
                "held while the other session is alive"
            );
        } // `gone` drops here without ever closing the file
        assert!(
            survivor.write_record(&fcb, 0, &data).is_ok(),
            "the claim must not outlive the session that made it"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    /// Erasing a file another session is writing is the same clobber as writing
    /// it, and is refused the same way.
    #[test]
    fn test_a_second_session_cannot_erase_a_file_being_written() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = std::env::temp_dir().join(format!("cpm_lockera_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("A")).unwrap();
        std::fs::write(base.join("A").join("BUSY.TXT"), vec![0u8; 128]).unwrap();

        let mut raw = [0u8; FCB_SIZE];
        raw[1..9].copy_from_slice(b"BUSY    ");
        raw[9..12].copy_from_slice(b"TXT");
        let fcb = Fcb::from_bytes(&raw);

        let writer = CpmFs::new(base.clone());
        let eraser = CpmFs::new(base.clone());
        assert!(writer.write_record(&fcb, 0, &[b'z'; 128]).is_ok());
        assert_eq!(eraser.delete(&fcb), 0, "must not erase a file in use");
        assert!(base.join("A").join("BUSY.TXT").is_file(), "and the file survives");

        let _ = std::fs::remove_dir_all(&base);
    }

    use super::super::fcb::Fcb;
    use super::*;

    fn fcb_named(drive: u8, name: &str, ext: &str) -> Fcb {
        let mut b = [b' '; super::super::fcb::FCB_SIZE];
        b[0] = drive;
        for (i, c) in name.bytes().enumerate() {
            b[1 + i] = c;
        }
        for (i, c) in ext.bytes().enumerate() {
            b[9 + i] = c;
        }
        // Position fields must be zero, not space.
        b[12..].fill(0);
        Fcb::from_bytes(&b)
    }

    #[test]
    fn test_select_and_letter() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let mut fs = CpmFs::new(PathBuf::from("/tmp/cpm"));
        assert_eq!(fs.current_drive_letter(), 'A');
        assert!(fs.select(1));
        assert_eq!(fs.current_drive_letter(), 'B');
        assert!(fs.select(15)); // P: is the last drive
        assert_eq!(fs.current_drive_letter(), 'P');
        assert!(!fs.select(16)); // Q: is beyond P:
        assert_eq!(fs.current_drive_letter(), 'P'); // unchanged
        // And the registry agrees: a refused select must not move the
        // session off the drive it is really on.
        crate::cpm::image::registry::tests_reset();
        let mut fs = CpmFs::new(PathBuf::from("/tmp/cpm"));
        assert!(fs.select(2));
        assert!(!fs.select(0x40));
        assert_eq!(
            crate::cpm::image::registry::usage_of(2).sitting,
            1,
            "C: lost its session to a drive that does not exist"
        );
        drop(fs);
        crate::cpm::image::registry::tests_reset();
    }

    #[test]
    fn test_drive_index_for() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let fs = CpmFs::new(PathBuf::from("/tmp/cpm"));
        assert_eq!(fs.drive_index_for(0), Some(0)); // default = current (A)
        assert_eq!(fs.drive_index_for(1), Some(0)); // A:
        assert_eq!(fs.drive_index_for(8), Some(7)); // H:
        assert_eq!(fs.drive_index_for(16), Some(15)); // P:
        assert_eq!(fs.drive_index_for(17), None); // beyond P: unsupported
    }

    #[test]
    fn test_resolve_jailed_path() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = PathBuf::from("/tmp/xmodem_cpm_base");
        let fs = CpmFs::new(base.clone());
        let fcb = fcb_named(1, "PIP", "COM"); // A:PIP.COM
        let p = fs.resolve(&fcb).unwrap();
        assert_eq!(p, base.join("A").join("PIP.COM"));
    }

    #[test]
    fn test_resolve_default_drive_follows_current() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = PathBuf::from("/tmp/xmodem_cpm_base");
        let mut fs = CpmFs::new(base.clone());
        fs.select(2); // C:
        let fcb = fcb_named(0, "X", "TXT"); // drive 0 = current = C:
        let p = fs.resolve(&fcb).unwrap();
        assert_eq!(p, base.join("C").join("X.TXT"));
    }

    #[test]
    fn test_resolve_rejects_bad_drive_and_wildcards() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let fs = CpmFs::new(PathBuf::from("/tmp/cpm"));
        // Drive beyond P:.
        assert!(fs.resolve(&fcb_named(17, "A", "TXT")).is_none());
        // Wildcard name is not a concrete file.
        assert!(fs.resolve(&fcb_named(1, "??", "COM")).is_none());
    }

    /// Create an isolated `CPM/` base with an `A` drive directory.
    fn temp_base(tag: &str) -> PathBuf {
        // PID-scoped like `cpm_emu`'s sibling `scratch_fs`: each of these
        // tests starts by `remove_dir_all`ing its base, so a path shared
        // between two overlapping `cargo test` processes means one run wipes
        // the other's fixture mid-test. Unique tags make it safe *within* a
        // run; the PID makes it safe between them.
        let base = std::env::temp_dir()
            .join(format!("xmodem_cpmfs_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("A")).unwrap();
        base
    }

    /// BDOS 13's return flag: set when the logged-in drive holds a temporary
    /// `$`-prefixed file.  This is how a fresh CCP discovers a `SUBMIT` batch
    /// is already running (`CCP22.ASM`: `CALL RESET` then `STA SUBFL`).
    ///
    /// Pins the rule the real BDOS actually implements — **any** name starting
    /// with `$`, from the single `SUI '$'` comparison on the first filename
    /// byte in `BDOS22.ASM` — rather than the narrower `$$$.SUB` it would be
    /// tempting to check for.
    #[test]
    fn test_has_temp_dollar_file() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("dollar");
        let mut fs = CpmFs::new(base.clone());
        assert!(!fs.has_temp_dollar_file(), "a clean drive sets no flag");

        std::fs::write(base.join("A").join("PIP.COM"), b"x").unwrap();
        assert!(
            !fs.has_temp_dollar_file(),
            "an ordinary file must not set the flag"
        );

        // The submit file itself.
        std::fs::write(base.join("A").join("$$$.SUB"), b"x").unwrap();
        assert!(fs.has_temp_dollar_file(), "$$$.SUB must set the flag");

        // Any `$`-prefixed name counts, which is what the BDOS scan tests.
        std::fs::remove_file(base.join("A").join("$$$.SUB")).unwrap();
        std::fs::write(base.join("A").join("$WORK.TMP"), b"x").unwrap();
        assert!(
            fs.has_temp_dollar_file(),
            "the real BDOS compares only the first byte, so $WORK.TMP counts"
        );

        // Per-drive: a flag on A: must not follow you to B:.
        std::fs::create_dir_all(base.join("B")).unwrap();
        fs.select(1);
        assert!(
            !fs.has_temp_dollar_file(),
            "the flag describes the logged-in drive, not the whole disk set"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_make_write_read_roundtrip() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("rw");
        let fs = CpmFs::new(base.clone());
        let fcb = fcb_named(1, "DATA", "TXT");

        // No file yet: open fails.
        assert!(!fs.open_existing(&fcb));

        // Make, then write two records.
        assert!(fs.make(&fcb));
        let mut rec0 = [0u8; 128];
        rec0[..5].copy_from_slice(b"HELLO");
        let mut rec1 = [0u8; 128];
        rec1[..5].copy_from_slice(b"WORLD");
        fs.write_record(&fcb, 0, &rec0).unwrap();
        fs.write_record(&fcb, 1, &rec1).unwrap();

        // Now it opens, and reads back what we wrote.
        assert!(fs.open_existing(&fcb));
        let got0 = fs.read_record(&fcb, 0).unwrap().unwrap();
        assert_eq!(&got0[..5], b"HELLO");
        let got1 = fs.read_record(&fcb, 1).unwrap().unwrap();
        assert_eq!(&got1[..5], b"WORLD");
        // Reading past EOF yields None.
        assert!(fs.read_record(&fcb, 2).unwrap().is_none());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_resolve_is_case_insensitive_for_existing_files() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("ci");
        // A lowercase host file (operator-placed / externally copied).
        std::fs::write(base.join("A").join("readme.txt"), b"hello there").unwrap();
        let fs = CpmFs::new(base.clone());
        let fcb = fcb_named(1, "README", "TXT"); // CP/M sees uppercase 8.3

        // It resolves to the real lowercase path and opens/reads.
        assert!(fs.open_existing(&fcb), "lowercase host file must be openable");
        let rec = fs.read_record(&fcb, 0).unwrap().unwrap();
        assert_eq!(&rec[..11], b"hello there");

        // A genuinely-absent file still resolves to the canonical uppercase
        // path (for creation) and does not open.
        let missing = fcb_named(1, "NOPE", "TXT");
        assert!(!fs.open_existing(&missing));
        assert!(fs.resolve(&missing).unwrap().ends_with("A/NOPE.TXT"));

        let _ = std::fs::remove_dir_all(&base);
    }

    /// Decode the 8.3 name out of a 32-byte directory entry.
    fn entry_name(e: &DirEntry) -> String {
        let mut n = [b' '; 8];
        let mut x = [b' '; 3];
        n.copy_from_slice(&e[1..9]);
        x.copy_from_slice(&e[9..12]);
        super::super::fcb::format_8_3(&n, &x)
    }

    #[test]
    fn test_search_enumerates_matching() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("search");
        std::fs::write(base.join("A").join("ALPHA.TXT"), b"a").unwrap();
        std::fs::write(base.join("A").join("BETA.TXT"), b"b").unwrap();
        std::fs::write(base.join("A").join("GAMMA.COM"), b"c").unwrap();
        // A host file that is not a valid 8.3 name is invisible.
        std::fs::write(base.join("A").join("not a cpm name!.zzzz"), b"x").unwrap();
        let mut fs = CpmFs::new(base.clone());

        // "????????.???" matches every valid 8.3 file.
        let all = fcb_named(1, "????????", "???");
        let mut names = Vec::new();
        let mut cur = fs.search_first(&all);
        while let Some(e) = cur {
            names.push(entry_name(&e));
            cur = fs.search_next();
        }
        assert_eq!(names, vec!["ALPHA.TXT", "BETA.TXT", "GAMMA.COM"]);

        // "????????.TXT" matches only the .TXT files.
        let txt = fcb_named(1, "????????", "TXT");
        let mut txts = Vec::new();
        let mut cur = fs.search_first(&txt);
        while let Some(e) = cur {
            txts.push(entry_name(&e));
            cur = fs.search_next();
        }
        assert_eq!(txts, vec!["ALPHA.TXT", "BETA.TXT"]);

        // No match -> None.
        let none = fcb_named(1, "NOPE", "XYZ");
        assert!(fs.search_first(&none).is_none());

        let _ = std::fs::remove_dir_all(&base);
    }

    /// Every entry from a search, first and next, for a test to look at.
    fn search_all(fs: &mut CpmFs, fcb: &Fcb) -> Vec<DirEntry> {
        let mut out = Vec::new();
        let mut cur = fs.search_first(fcb);
        while let Some(e) = cur {
            out.push(e);
            cur = fs.search_next();
        }
        out
    }

    /// A folder file's directory entries are laid out for the DPB the drive
    /// reports -- EXM 1 and 16-bit block numbers -- so a program sizing the
    /// file *from the DPB* gets the size the host has. 20000 bytes is 157
    /// records: inside one 32 KB entry, so one entry, EX 1 (the second logical
    /// extent, the one it ends in), RC 29, and five 4 KB blocks.
    #[test]
    fn test_search_multi_extent_file() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("multiext");
        std::fs::write(base.join("A").join("BIG.DAT"), vec![0u8; 20000]).unwrap();
        let mut fs = CpmFs::new(base.clone());
        let mut pat = fcb_named(1, "BIG", "DAT");
        pat.ex = b'?';
        let all = search_all(&mut fs, &pat);
        assert_eq!(all.len(), 1, "157 records fit one entry under EXM 1");
        let e = all[0];
        assert_eq!((e[12], e[14], e[15]), (1, 0, 29), "EX 1, S2 0, RC 29");

        // Read back through the DPB, the way a sizing program does.
        let dpb = super::super::build_dpb();
        let (bsh, exm, dsm) = (dpb[2], dpb[4], u16::from_le_bytes([dpb[5], dpb[6]]));
        assert!(dsm > 255, "this DPB has 16-bit block numbers");
        let records = (e[12] & exm) as u32 * 128 + e[15] as u32;
        assert_eq!(records, 157, "the size the host has");
        let blocks: Vec<u16> = e[16..]
            .chunks(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .filter(|&b| b != 0)
            .collect();
        assert_eq!(blocks.len() as u32, 157u32.div_ceil(1 << bsh), "one pointer per 4 KB block");
        assert!(
            blocks.iter().all(|&b| b >= super::super::VD_DIR_BLOCKS as u16 && b <= dsm),
            "blocks in the data area: {blocks:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// BDOS Search matches the extent byte, under the extent mask, the way
    /// CP/M 2.2's `compext` does. A 40000-byte file is 313 records: two
    /// entries, the first ending in logical extent 1 (RC 128) and the second in
    /// extent 2 (RC 57). A search for extent 0 -- what a wildcard copy issues
    /// -- must find the file **once**; a search for 2 or 3 finds the second
    /// entry; `?` finds both. A search that ignored the byte returned both
    /// entries to every caller, so a program collecting names saw the file
    /// twice.
    #[test]
    fn test_search_matches_the_extent_under_the_mask() {
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("search_ext");
        std::fs::write(base.join("A").join("BIG.DAT"), vec![0u8; 40000]).unwrap();
        std::fs::write(base.join("A").join("SMALL.DAT"), b"x").unwrap();
        let mut fs = CpmFs::new(base.clone());

        let mut pat = fcb_named(1, "????????", "DAT");
        let ex = |e: &DirEntry| (entry_name(e), e[12], e[15]);
        let first: Vec<_> = search_all(&mut fs, &pat).iter().map(ex).collect();
        assert_eq!(
            first,
            vec![("BIG.DAT".to_string(), 1, 128), ("SMALL.DAT".to_string(), 0, 1)],
            "extent 0 finds each file once"
        );
        for want in [2u8, 3] {
            pat.ex = want;
            let hits: Vec<_> = search_all(&mut fs, &pat).iter().map(ex).collect();
            assert_eq!(hits, vec![("BIG.DAT".to_string(), 2, 57)], "extent {want}");
        }
        pat.ex = b'?';
        assert_eq!(search_all(&mut fs, &pat).len(), 3, "? finds every entry");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// `?` in the drive byte returns every directory slot on the current
    /// drive, free ones included, matching on nothing: "any matched entry,
    /// allocated or free, belonging to any user number". It used to be taken
    /// for a drive number, and every such search answered "no file".
    #[test]
    fn test_a_question_mark_drive_returns_every_directory_slot() {
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("search_qdrive");
        std::fs::write(base.join("A").join("ONE.TXT"), b"1").unwrap();
        std::fs::write(base.join("A").join("TWO.COM"), b"2").unwrap();
        let mut fs = CpmFs::new(base.clone());
        // The name is deliberately one that matches neither file.
        let mut pat = fcb_named(1, "NOPE", "XYZ");
        pat.drive = b'?';
        let all = search_all(&mut fs, &pat);
        assert_eq!(all.len(), super::super::VD_DRM as usize + 1, "as many slots as the DPB says");
        let live: Vec<String> = all.iter().filter(|e| e[0] != 0xE5).map(entry_name).collect();
        assert_eq!(live, vec!["ONE.TXT", "TWO.COM"]);
        assert!(all[2..].iter().all(|e| e.iter().all(|&b| b == 0xE5)), "the rest are free");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// `list_matching` backs the CCP's `DIR [d:][afn]`.  Covers what the old
    /// `list_current` did (current drive, sorted, illegal 8.3 names invisible,
    /// per-drive) plus the filtering and explicit-drive forms it could not
    /// express — the gap that let `DIR *.COM` list every file.
    #[test]
    fn test_list_matching() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("list");
        std::fs::write(base.join("A").join("B.TXT"), b"b").unwrap();
        std::fs::write(base.join("A").join("A.COM"), b"a").unwrap();
        std::fs::write(base.join("A").join("bad name.zzzz"), b"x").unwrap(); // invisible
        std::fs::create_dir_all(base.join("B")).unwrap();
        std::fs::write(base.join("B").join("ONLY.B"), b"1").unwrap();
        let mut fs = CpmFs::new(base.clone());

        let pat = |spec: &str| {
            let (drive, name, ext) = super::super::fcb::parse_dir_operand(spec).unwrap();
            let mut raw = [0u8; FCB_SIZE];
            raw[0] = drive;
            raw[1..9].copy_from_slice(&name);
            raw[9..12].copy_from_slice(&ext);
            Fcb::from_bytes(&raw)
        };

        // Bare `DIR`: everything on the current drive, sorted, bad names hidden.
        assert_eq!(fs.list_matching(&pat("")), vec!["A.COM", "B.TXT"]);
        // Filtered — the whole point.
        assert_eq!(fs.list_matching(&pat("*.COM")), vec!["A.COM"]);
        assert_eq!(fs.list_matching(&pat("*.TXT")), vec!["B.TXT"]);
        // A concrete name, and one that matches nothing.
        assert_eq!(fs.list_matching(&pat("A.COM")), vec!["A.COM"]);
        assert!(fs.list_matching(&pat("NOSUCH.*")).is_empty());
        // An explicit drive reaches the other drive without selecting it.
        assert_eq!(fs.list_matching(&pat("B:")), vec!["ONLY.B"]);
        assert_eq!(fs.current_drive(), 0, "DIR B: must not change the current drive");
        // And the current drive still follows `select`.
        fs.select(1);
        assert_eq!(fs.list_matching(&pat("")), vec!["ONLY.B"]);
        assert_eq!(fs.list_matching(&pat("A:")), vec!["A.COM", "B.TXT"]);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_delete_matching() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("delete");
        std::fs::write(base.join("A").join("ONE.TXT"), b"1").unwrap();
        std::fs::write(base.join("A").join("TWO.TXT"), b"2").unwrap();
        std::fs::write(base.join("A").join("KEEP.COM"), b"k").unwrap();
        let fs = CpmFs::new(base.clone());
        let del = fcb_named(1, "????????", "TXT");
        assert_eq!(fs.delete(&del), 2);
        assert!(!base.join("A").join("ONE.TXT").exists());
        assert!(!base.join("A").join("TWO.TXT").exists());
        assert!(base.join("A").join("KEEP.COM").exists()); // untouched
        // Deleting again matches nothing.
        assert_eq!(fs.delete(&del), 0);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn test_resolve_rejects_symlink_escape() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("symlink");
        // A file outside the jail.
        let outside = base
            .parent()
            .unwrap()
            .join("xmodem_cpm_secret_outside.txt");
        std::fs::write(&outside, b"secret").unwrap();
        // Plant a symlink with a valid 8.3 name inside drive A: pointing out.
        let link = base.join("A").join("ESCAPE.TXT");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let fs = CpmFs::new(base.clone());
        let fcb = fcb_named(1, "ESCAPE", "TXT");
        // The canonicalized target is outside base -> refused.
        assert!(fs.resolve(&fcb).is_none());
        assert!(!fs.open_existing(&fcb));
        assert!(fs.read_record(&fcb, 0).is_err());
        let _ = std::fs::remove_file(&outside);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn test_resolve_rejects_symlinked_drive_dir_on_create() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        // A drive *directory* that is a symlink pointing outside the jail
        // must not let a create (make) escape, even though the target file
        // doesn't exist yet (so the target itself can't be canonicalized).
        let base = temp_base("symdir");
        let outside = base
            .parent()
            .unwrap()
            .join("xmodem_cpm_outside_dir");
        std::fs::create_dir_all(&outside).unwrap();
        // Drive B: is a symlink to the outside directory.
        let drive_b = base.join("B");
        std::os::unix::fs::symlink(&outside, &drive_b).unwrap();
        let fs = CpmFs::new(base.clone());
        let fcb = fcb_named(2, "PWNED", "TXT"); // drive B:
        // resolve/make must refuse: the drive dir canonicalizes outside base.
        assert!(fs.resolve(&fcb).is_none());
        assert!(!fs.make(&fcb));
        assert!(!outside.join("PWNED.TXT").exists()); // nothing created outside
        let _ = std::fs::remove_file(&drive_b);
        let _ = std::fs::remove_dir_all(&outside);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_rename() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("rename");
        std::fs::write(base.join("A").join("OLD.TXT"), b"data").unwrap();
        let fs = CpmFs::new(base.clone());
        let old = fcb_named(1, "OLD", "TXT");
        let (nn, ne) = super::super::fcb::split_8_3("NEW.TXT").unwrap();
        assert!(fs.rename(&old, &nn, &ne));
        assert!(!base.join("A").join("OLD.TXT").exists());
        assert!(base.join("A").join("NEW.TXT").exists());
        // Renaming a missing source fails.
        assert!(!fs.rename(&old, &nn, &ne));
        // No clobber: renaming onto an existing file fails.
        std::fs::write(base.join("A").join("SRC.TXT"), b"s").unwrap();
        let src = fcb_named(1, "SRC", "TXT");
        assert!(!fs.rename(&src, &nn, &ne)); // NEW.TXT already exists
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_file_size_records() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("size");
        std::fs::write(base.join("A").join("A.DAT"), vec![0u8; 200]).unwrap(); // 2 records
        std::fs::write(base.join("A").join("B.DAT"), vec![0u8; 128]).unwrap(); // 1 record
        std::fs::write(base.join("A").join("C.DAT"), b"").unwrap(); // 0 records
        let fs = CpmFs::new(base.clone());
        assert_eq!(fs.file_size_records(&fcb_named(1, "A", "DAT")), Some(2));
        assert_eq!(fs.file_size_records(&fcb_named(1, "B", "DAT")), Some(1));
        assert_eq!(fs.file_size_records(&fcb_named(1, "C", "DAT")), Some(0));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_read_whole_file() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("wholefile");
        let fs = CpmFs::new(base.clone());
        let fcb = fcb_named(1, "PROG", "COM");
        // Missing file -> Ok(None).
        assert!(fs.read_whole_file(&fcb).unwrap().is_none());
        // Write some bytes, read them all back.
        std::fs::write(base.join("A").join("PROG.COM"), b"\xC3\x00\x01hi").unwrap();
        let got = fs.read_whole_file(&fcb).unwrap().unwrap();
        assert_eq!(got, b"\xC3\x00\x01hi");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_write_record_rejects_beyond_size_cap() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("sizecap");
        let fs = CpmFs::new(base.clone());
        let fcb = fcb_named(1, "BIG", "DAT");
        assert!(fs.make(&fcb));
        let data = [0u8; 128];
        // A record just under the cap is fine.
        let last_ok = (MAX_CPM_FILE_BYTES / 128 - 1) as u32;
        assert!(fs.write_record(&fcb, last_ok, &data).is_ok());
        // A record past the cap (near the 24-bit random-record range) is
        // rejected before any 2 GB sparse file can be created.
        assert!(fs.write_record(&fcb, 0x00FF_FFFF, &data).is_err());
        // The file never grew past the cap.
        let len = std::fs::metadata(base.join("A").join("BIG.DAT")).unwrap().len();
        assert!(len <= MAX_CPM_FILE_BYTES, "file grew to {len}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_read_short_final_record_padded_with_ctrl_z() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("pad");
        let fs = CpmFs::new(base.clone());
        let fcb = fcb_named(1, "SHORT", "TXT");
        assert!(fs.make(&fcb));
        // Write a 3-byte file directly (not a full record).
        std::fs::write(base.join("A").join("SHORT.TXT"), b"abc").unwrap();
        let rec = fs.read_record(&fcb, 0).unwrap().unwrap();
        assert_eq!(&rec[..3], b"abc");
        assert_eq!(rec[3], 0x1A); // padded with ^Z
        assert_eq!(rec[127], 0x1A);
        let _ = std::fs::remove_dir_all(&base);
    }

    // ─── R/O attribute + write protect (BDOS 28/29/30/37) ────────────

    /// Mark a host file read-only, the way a host user or BDOS 30 would —
    /// through the same routine production uses, so the tests can't drift from
    /// it (and so clearing doesn't go world-writable).
    fn set_ro(path: &Path, ro: bool) {
        CpmFs::set_host_ro(path, ro).unwrap();
    }

    /// The bug this whole feature exists for: a Unix `unlink` is governed by
    /// the *directory's* write bit, not the file's, so a `chmod -w` file was
    /// happily erasable from the guest.  `delete` must skip it.
    #[test]
    fn test_readonly_file_survives_delete() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("ro_del");
        let fs = CpmFs::new(base.clone());
        let path = base.join("A").join("KEEP.TXT");
        std::fs::write(&path, b"precious").unwrap();
        set_ro(&path, true);

        let fcb = fcb_named(1, "KEEP", "TXT");
        assert_eq!(fs.delete(&fcb), 0, "a read-only file must not be deleted");
        assert!(path.is_file(), "file was erased despite being R/O");
        assert_eq!(fs.count_ro_matches(&fcb), 1, "should report it as protected");

        // Clearing the attribute makes it deletable again.
        set_ro(&path, false);
        assert_eq!(fs.delete(&fcb), 1);
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Same blind spot for rename — also directory-governed on Unix.
    #[test]
    fn test_readonly_file_cannot_be_renamed() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("ro_ren");
        let fs = CpmFs::new(base.clone());
        let path = base.join("A").join("LOCKED.TXT");
        std::fs::write(&path, b"x").unwrap();
        set_ro(&path, true);

        let old = fcb_named(1, "LOCKED", "TXT");
        let mut nn = [b' '; 8];
        nn[..3].copy_from_slice(b"NEW");
        assert!(!fs.rename(&old, &nn, b"TXT"), "R/O file must not be renamed");
        assert!(path.is_file());
        assert!(!base.join("A").join("NEW.TXT").exists());

        set_ro(&path, false);
        assert!(fs.rename(&old, &nn, b"TXT"));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A wildcard erase deletes what it may and leaves the protected file.
    #[test]
    fn test_wildcard_delete_spares_only_readonly() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("ro_wild");
        let fs = CpmFs::new(base.clone());
        for n in ["ONE.TXT", "TWO.TXT", "THREE.TXT"] {
            std::fs::write(base.join("A").join(n), b"d").unwrap();
        }
        set_ro(&base.join("A").join("TWO.TXT"), true);

        let fcb = fcb_named(1, "????????", "TXT");
        assert_eq!(fs.delete(&fcb), 2, "the two writable files go");
        assert!(base.join("A").join("TWO.TXT").is_file(), "R/O one stays");
        assert_eq!(fs.count_ro_matches(&fcb), 1);
        set_ro(&base.join("A").join("TWO.TXT"), false);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// **A search hit carries the caller's user number**, as real CP/M's does
    /// (a folder drive is one namespace every user sees, so each file is the
    /// caller's own).  It was always 0.
    #[test]
    fn test_folder_search_reports_the_callers_user_number() {
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("user_byte");
        let mut fs = CpmFs::new(base.clone());
        std::fs::write(base.join("A").join("MINE.TXT"), b"z").unwrap();
        let fcb = fcb_named(1, "MINE", "TXT");
        assert_eq!(fs.search_first(&fcb).expect("entry")[0], 0, "user 0");
        fs.set_user(3);
        assert_eq!(fs.search_first(&fcb).expect("entry")[0], 3, "user 3 was told 0");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A host read-only file must surface as CP/M's t1' attribute so `STAT`
    /// and `DIR` show `R/O` rather than claiming it is writable.
    #[test]
    fn test_readonly_shows_as_t1_prime_in_dir_entry() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("ro_attr");
        let mut fs = CpmFs::new(base.clone());
        let path = base.join("A").join("PROT.TXT");
        std::fs::write(&path, b"z").unwrap();

        let fcb = fcb_named(1, "PROT", "TXT");
        let e = fs.search_first(&fcb).expect("entry");
        assert_eq!(e[9] & 0x80, 0, "writable file must not carry t1'");

        set_ro(&path, true);
        let e = fs.search_first(&fcb).expect("entry");
        assert_eq!(e[9] & 0x80, 0x80, "R/O file must carry t1'");
        // The name itself must be unharmed — the flag rides the high bit only.
        assert_eq!(e[9] & 0x7F, b'T');
        set_ro(&path, false);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// BDOS 30's R/O half, through the filesystem seam.
    #[test]
    fn test_set_file_ro_round_trip() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("ro_set");
        let fs = CpmFs::new(base.clone());
        let path = base.join("A").join("ATTR.TXT");
        std::fs::write(&path, b"q").unwrap();
        let fcb = fcb_named(1, "ATTR", "TXT");

        assert!(fs.set_file_ro(&fcb, true).is_some());
        assert!(CpmFs::host_is_ro(&path));
        assert!(fs.set_file_ro(&fcb, false).is_some());
        assert!(!CpmFs::host_is_ro(&path));

        // A file that isn't there is a failure (BDOS 30 returns 0xFF).
        assert!(fs.set_file_ro(&fcb_named(1, "GONE", "TXT"), true).is_none());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A read-only file must refuse writes from the emulator itself, not merely
    /// from the host: **root bypasses file permissions**, so a gateway running
    /// from systemd as root would otherwise let a guest overwrite a file it is
    /// not allowed to erase or rename.
    #[test]
    fn test_readonly_file_refuses_write_record() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("ro_write");
        let fs = CpmFs::new(base.clone());
        let path = base.join("A").join("LOCK.DAT");
        std::fs::write(&path, vec![b'o'; 128]).unwrap();
        set_ro(&path, true);

        let fcb = fcb_named(1, "LOCK", "DAT");
        let err = fs.write_record(&fcb, 0, &[b'x'; 128]).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            vec![b'o'; 128],
            "the file's contents must be untouched"
        );
        // Reads are unaffected — R/O is a write attribute.
        assert!(fs.read_record(&fcb, 0).unwrap().is_some());

        set_ro(&path, false);
        assert!(fs.write_record(&fcb, 0, &[b'x'; 128]).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Clearing the R/O attribute must not widen host permissions.
    /// `Permissions::set_readonly(false)` sets *every* write bit on Unix, so
    /// the obvious spelling would turn a private 0o600 file into a
    /// world-writable 0o666 one just because a guest cleared t1'.
    #[cfg(unix)]
    #[test]
    fn test_clearing_ro_does_not_go_world_writable() {
        use std::os::unix::fs::PermissionsExt;
        let base = temp_base("ro_perms");
        let path = base.join("A").join("PRIV.TXT");
        std::fs::write(&path, b"secret").unwrap();
        // A deliberately private file.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

        CpmFs::set_host_ro(&path, true).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o400, "setting R/O clears every write bit");
        assert!(CpmFs::host_is_ro(&path));

        CpmFs::set_host_ro(&path, false).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "clearing R/O must restore owner-write only, not 0o666"
        );
        assert_eq!(mode & 0o022, 0, "group/other must never gain write");
        assert!(!CpmFs::host_is_ro(&path));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The FCB's own bytes decide the host file, not their formatted name: a
    /// `.` or a space inside the name field formats as a different file
    /// (`FOO.` read as FOO), and Windows maps a device name to the device.
    /// Each is refused where the host path is built -- and only there, so the
    /// same names stay usable as CCP syntax and inside mounted images.
    #[test]
    fn test_resolve_refuses_names_that_are_not_the_file_they_name() {
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("resolve_bytes");
        let fs = CpmFs::new(base.clone());
        assert!(fs.resolve(&fcb_named(1, "FOO", "")).is_some(), "positive control");
        assert!(fs.resolve(&fcb_named(1, "FOO", "TXT")).is_some(), "positive control");
        assert!(fs.resolve(&fcb_named(1, "FOO.", "")).is_none(), "a dot in the name field");
        assert!(fs.resolve(&fcb_named(1, "FO O", "TXT")).is_none(), "a space inside the name");
        assert!(fs.resolve(&fcb_named(1, "FOO", "T X")).is_none(), "a space inside the type");
        for dev in ["CON", "NUL", "AUX", "PRN", "COM1", "LPT9"] {
            assert!(fs.resolve(&fcb_named(1, dev, "TXT")).is_none(), "{dev}.TXT");
            assert!(fs.resolve(&fcb_named(1, dev, "")).is_none(), "{dev}");
        }
        assert!(fs.resolve(&fcb_named(1, "com1", "TXT")).is_none(), "in any case");
        assert!(!fs.make(&fcb_named(1, "COM1", "TXT")), "and nothing is created for one");
        // DIR agrees with OPEN: host files no FCB can open are not listed.
        // Unix only, because on Windows these host files cannot exist: `foo.`
        // is stored as `foo` (which then *is* openable, and listed), and `con`
        // or `COM1.TXT` open the device.  Windows CI listed FOO here.
        #[cfg(not(windows))]
        {
            for host in ["COM1.TXT", "con", "foo."] {
                std::fs::write(base.join("A").join(host), b"x").unwrap();
            }
            std::fs::write(base.join("A").join("REAL.TXT"), b"x").unwrap();
            let listed = fs.list_matching(&fcb_named(1, "????????", "???"));
            assert_eq!(listed, vec!["REAL.TXT".to_string()], "only the openable file is listed");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// BDOS 28 write-protects the whole drive: all four mutating paths refuse,
    /// reads still work, and BDOS 13/37 release it.
    #[test]
    fn test_drive_write_protect_blocks_mutations() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("ro_drive");
        let mut fs = CpmFs::new(base.clone());
        std::fs::write(base.join("A").join("DATA.TXT"), b"hello").unwrap();
        let fcb = fcb_named(1, "DATA", "TXT");

        assert!(!fs.fcb_drive_is_ro(&fcb));
        assert_eq!(fs.ro_vector(), 0);
        fs.set_drive_ro();
        assert!(fs.fcb_drive_is_ro(&fcb));
        assert_eq!(fs.ro_vector(), 0b1, "A: is bit 0");

        // Every mutating path refuses.
        assert!(fs.write_record(&fcb, 0, &[b'x'; 128]).is_err());
        assert!(!fs.make(&fcb_named(1, "NEW", "TXT")));
        assert_eq!(fs.delete(&fcb), 0);
        let mut nn = [b' '; 8];
        nn[..2].copy_from_slice(b"NX");
        assert!(!fs.rename(&fcb, &nn, b"TXT"));
        // …and nothing on disk changed.
        assert_eq!(
            std::fs::read(base.join("A").join("DATA.TXT")).unwrap(),
            b"hello"
        );
        assert!(!base.join("A").join("NEW.TXT").exists());
        // Reading is unaffected — it's a *write* protect.
        assert!(fs.read_record(&fcb, 0).unwrap().is_some());

        // BDOS 37 with A:'s bit clears just that drive.
        fs.clear_drive_ro(0b1);
        assert!(!fs.fcb_drive_is_ro(&fcb));
        assert_eq!(fs.delete(&fcb), 1);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The write-protect is per drive, and BDOS 13 clears all of them.
    #[test]
    fn test_write_protect_is_per_drive() {
        // `CpmFs::new` registers a session in the process-global image
        // registry and `select` moves it between drives, so a test that
        // builds one makes drives look busy to every other test.  That is
        // what made a mount test fail about once in twenty runs.
        let _g = crate::cpm::image::registry::tests_lock();
        let base = temp_base("ro_perdrive");
        std::fs::create_dir_all(base.join("C")).unwrap();
        let mut fs = CpmFs::new(base.clone());
        assert!(fs.select(2)); // C:
        fs.set_drive_ro();
        assert_eq!(fs.ro_vector(), 0b100, "C: is bit 2");

        // An FCB naming A: explicitly (drive byte 1) is unaffected.
        assert!(!fs.fcb_drive_is_ro(&fcb_named(1, "X", "TXT")));
        // An FCB naming C: explicitly (drive byte 3) is protected.
        assert!(fs.fcb_drive_is_ro(&fcb_named(3, "X", "TXT")));
        // Bit 37 for a *different* drive leaves C: protected.
        fs.clear_drive_ro(0b10);
        assert_eq!(fs.ro_vector(), 0b100);
        // Reset Disk System clears everything.
        fs.clear_all_drive_ro();
        assert_eq!(fs.ro_vector(), 0);
        let _ = std::fs::remove_dir_all(&base);
    }
    /// A drive lent to a booted session must not quietly become folder-backed.
    ///
    /// The window is real: a session writing `B:BIG.TXT` record by record is
    /// invisible to the in-use check a boot consults, so a boot can take drive
    /// B: away between two records.  Falling through to `CPM/B/` would put half
    /// the file in the image and half in the folder, with no error anywhere.
    #[test]
    fn test_a_lent_drive_is_unavailable_not_folder_backed() {
        use crate::cpm::image::registry;
        let _g = registry::tests_lock();
        registry::tests_reset();
        let base = std::env::temp_dir().join("egw_lent_not_folder");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("B")).unwrap();
        std::fs::write(base.join("B").join("BIG.TXT"), b"folder file").unwrap();
        let fs = CpmFs::new(base.clone());

        let fcb = fcb_named(2, "BIG", "TXT");
        assert!(fs.resolve(&fcb).is_some(), "B: is an ordinary folder drive to begin with");

        // Now a booted session takes B:.  There is no mount to lend in this
        // test, so record the loan directly — what matters is how the
        // filesystem behaves while a drive reads as lent.
        registry::note_loan_for_tests(1, "altair8_work.dsk");
        assert!(
            fs.resolve(&fcb).is_none(),
            "a lent drive must report a failure, not write into its folder"
        );
        // ...and every other route to that folder must be shut too.  The
        // listing is what misleads, and `matching_files` is what `ERA` deletes
        // through: an operator looking at a lent B: must not be shown, or be
        // able to erase, the files in `CPM/B/`.
        let star = fcb_named(2, "????????", "???");
        assert!(fs.list_matching(&star).is_empty(), "DIR listed the folder behind a lent drive");
        assert!(
            fs.build_dir_entries(&star).is_empty(),
            "the BDOS search returned the folder behind a lent drive"
        );
        assert!(
            fs.matching_files(&star).is_empty(),
            "ERA would have deleted the folder behind a lent drive"
        );

        registry::end_boot_loan(1);
        assert!(fs.resolve(&fcb).is_some(), "and it comes back when the boot ends");
        assert_eq!(fs.list_matching(&star), vec!["BIG.TXT".to_string()], "the folder is back");
        registry::tests_reset();
        let _ = std::fs::remove_dir_all(&base);
    }

}
