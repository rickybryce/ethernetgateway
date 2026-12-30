//! Fetching the sample disks, so an operator does not have to go and find them.
//!
//! The disks are **not ours** and are never shipped: they are David Hansel's
//! Altair 8800 simulator collection and Jim McNeely's Altair-Duino disks, and
//! the vintage software on them belongs to MITS, Microsoft, Digital Research and
//! Infocom. What this does is fetch them *on the operator's behalf* from the
//! original repositories, which is a different act from redistributing them and
//! is why nothing here is mirrored or bundled.
//!
//! Three rules make the offer honest rather than a lucky dip.
//!
//! **Only disks that are known to run.** Thirty-four of them, and the list is
//! not typed out: the generator cold-starts every candidate *from the bytes its
//! pinned URL really serves* and drops the ones that do not start. Four are
//! dropped — `DISK0B`, `DISK0D`, `DISK0F` and `TDISK06`, each a companion disk
//! of programs for a system disk that does boot, carrying no boot program of its
//! own. `TDISK04` is kept although it prints nothing: it boots and paints a
//! VDM-1 screen rather than writing to a console port, which is a disk that
//! works and needs the VDM / Dazzler page to be seen.
//!
//! That the list is *derived* matters more than the four names. It was an
//! exclusion list transcribed from a survey run elsewhere until 2026-08-15, and
//! it had drifted: it recorded `TDISK06` as "a blank" when the disk is McNeely's
//! `VDM-1 programs` and its directory is full. The names happened to still be
//! right; the reason had rotted.
//!
//! **Pinned, so what arrives is what was tested.** The URL names a commit, not
//! a branch. Neither upstream folder has changed since 2021, so this
//! is stable — but a pin is what makes "known to run" keep meaning something
//! rather than quietly rotting the way a stale readme does.
//!
//! **Verified, so a changed file is caught rather than accepted.** Every disk
//! carries the SHA-256 of the bytes the pinned URL really served when the
//! manifest was generated, checked again on arrival. A mismatch is refused and
//! reported; it is not written to disk.
//!
//! And nothing already in the images folder is ever overwritten. An operator
//! who has edited a disk, or put their own there under the same name, keeps it.

use std::path::Path;

/// One place disks are fetched from: a repository, a commit, and a folder in it.
///
/// **Two repositories, because neither contains the other.** This began as one,
/// and the second was added on 2026-08-15 after measuring what each holds.
/// `dhansel/Altair8800` documents `DISK13`–`DISK16` as CP/M 3.0 disk 1 and 2,
/// the Felix animation system and CP/M 2.2 MITS+Tarbell. `jpmcneely/
/// AltairDuino-Disks` has four hard disks the other does not — the Infocom
/// adventures, BASIC, COBOL and dBase II — but *also* carries four files called
/// `DISK13`–`DISK16` which are different disks entirely, are undocumented in its
/// own catalogue (that stops at `DISK12`), and one of which does not boot.
///
/// A fifth name looked unique and was not: its `DISK17` is Hansel's `DISK12`
/// byte for byte, the IMP modem executive filed under a second number, so
/// offering it would have downloaded one disk twice.
///
/// So the contested four come from Hansel and the unique four from McNeely, and
/// a disk names its source rather than the fetcher assuming one. **A filename is
/// not an identity** — the same lesson the disk survey learned when three
/// basenames collided across the z80pack libraries.
pub struct Source {
    /// How a manifest line names this source.
    pub key: &'static str,
    /// `owner/repo` on GitHub.
    pub repo: &'static str,
    /// A commit, never a branch: the manifest records bytes that were booted,
    /// and a branch name would let upstream change what "verified" refers to.
    pub commit: &'static str,
    /// The folder inside the repository holding the images.
    pub folder: &'static str,
}

/// Every repository the catalogue draws on.
pub const SOURCES: &[Source] = &[
    Source {
        key: "hansel",
        repo: "dhansel/Altair8800",
        commit: "3a42f6646c193567f1c9859c3fa1d06126088490",
        folder: "disks",
    },
    Source {
        key: "duino",
        repo: "jpmcneely/AltairDuino-Disks",
        commit: "95a2324461f39562be9f46762b7b22cf1afec445",
        folder: "original",
    },
    Source {
        key: "duino-extra",
        repo: "jpmcneely/AltairDuino-Disks",
        commit: "95a2324461f39562be9f46762b7b22cf1afec445",
        folder: "extra",
    },
];

/// The source a manifest line names, if it names one this build knows.
pub fn source_for(key: &str) -> Option<&'static Source> {
    SOURCES.iter().find(|s| s.key == key)
}

/// The repositories, once each, for the operator to see before agreeing.
///
/// Deduplicated by repository rather than by source, because two folders of one
/// repository are one place to an operator deciding whether to trust it — and
/// listing `AltairDuino-Disks` twice would read like two different projects.
pub fn source_repos() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in SOURCES {
        let shown = format!("github.com/{}", s.repo);
        if !out.contains(&shown) {
            out.push(shown);
        }
    }
    out
}

/// One disk in the catalogue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disk {
    /// The filename, which is also the name it takes in the images folder.
    pub name: String,
    /// Size in bytes, as served.
    pub bytes: u64,
    /// SHA-256 of the bytes the pinned URL served when this was generated.
    pub sha256: String,
    /// Which [`Source`] serves it, by [`Source::key`].
    pub source: String,
    /// What it is, in a few words, for the operator choosing whether to bother.
    pub note: String,
}

impl Disk {
    /// Where this disk is fetched from.
    ///
    /// Infallible because [`catalogue`] drops any line naming a source this
    /// build does not have, so a `Disk` that exists has a source that resolves.
    /// `test_every_disk_names_a_source_that_exists` is what keeps that true.
    pub fn url(&self) -> String {
        let s = source_for(&self.source).expect("catalogue() rejects unknown sources");
        format!(
            "https://raw.githubusercontent.com/{}/{}/{}/{}",
            s.repo, s.commit, s.folder, self.name
        )
    }
}

/// The manifest, generated by `record_altairduino_manifest` from the disks this
/// project has actually booted.
fn manifest_text() -> &'static str {
    include_str!("altairduino.txt")
}

/// Every disk on offer.
///
/// Parsed rather than compiled in as a literal so the generated file stays
/// readable and reviewable in a diff — the same choice as `repodisks.txt`. A
/// malformed line is skipped rather than fatal: a catalogue that refuses to
/// load at all would cost the operator the whole feature over one bad row, and
/// `test_the_manifest_parses_completely` is what stops that happening
/// silently.
pub fn catalogue() -> Vec<Disk> {
    manifest_text()
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .filter_map(|line| {
            let mut f = line.split('\t');
            let name = f.next()?.trim().to_string();
            let bytes = f.next()?.trim().parse().ok()?;
            let sha256 = f.next()?.trim().to_string();
            let source = f.next()?.trim().to_string();
            let note = f.next().unwrap_or("").trim().to_string();
            // An unknown source is dropped rather than defaulted: guessing a
            // repository for a disk would fetch *something* under the right
            // name, which is the one failure this file's hash pinning exists to
            // make impossible.
            (!name.is_empty() && sha256.len() == 64 && source_for(&source).is_some())
                .then_some(Disk { name, bytes, sha256, source, note })
        })
        .collect()
}

/// The disks not already in the images folder.
///
/// **Never overwrites.** A file already there is the operator's — they may have
/// edited it, or put their own disk under that name — so it is left exactly as
/// it is and reported as already present rather than replaced.
pub fn missing(images: &Path, all: &[Disk]) -> Vec<Disk> {
    all.iter().filter(|d| !images.join(&d.name).exists()).cloned().collect()
}

/// What a download run would actually do: the disks and the monitor ROMs that
/// are not here yet.
///
/// **One function because four screens ask it**, and the first version of the
/// ROM feature is why it exists: each surface asked "are any *disks* missing?"
/// and hid the offer when the answer was no — so an operator who already had the
/// whole collection (which is everyone who downloaded before the ROMs were part
/// of it) was told "all of them are already here" and never got the ROM by that
/// route.  A rule written in three places held in none of them.
pub fn outstanding(cpm_base: &Path) -> (Vec<Disk>, Vec<&'static super::rom::RomFile>) {
    let images = super::image::images_dir(cpm_base);
    let disks = missing(&images, &catalogue());
    let roms = super::rom::ROM_CHOICES
        .iter()
        .filter(|c| c.rom.is_some() && super::rom::missing(cpm_base, c.key))
        .filter_map(|c| c.rom.as_ref())
        .collect();
    (disks, roms)
}

/// Put a verified download in place as `dir/name`, **never** replacing
/// anything already there.
///
/// Checking for the file once, before a run that takes a minute, was not
/// enough: an operator copying their own `DISKxx.DSK` in meanwhile lost it to
/// `rename`, which replaces on every platform we ship.  So the final name is
/// claimed with a hard link, which fails if anything holds it; a filesystem
/// without hard links falls back to look-then-rename, the old behaviour.  The
/// temporary name is unique to this process and call, so two surfaces
/// downloading at once no longer share one `.part` file and fail each other.
/// `AlreadyExists` means the name was taken and the download was discarded.
pub(in crate::cpm) fn place_new(dir: &std::path::Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    sweep_stale_parts(dir);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!("{name}.{}.{n}.part", std::process::id()));
    let done = dir.join(name);
    let placed = write_synced(&tmp, bytes).and_then(|()| match std::fs::hard_link(&tmp, &done) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e),
        // No hard links here (FAT, some network shares): the old way, with the
        // window it always had.
        Err(_) if done.exists() => Err(std::io::ErrorKind::AlreadyExists.into()),
        Err(_) => std::fs::rename(&tmp, &done),
    });
    let _ = std::fs::remove_file(&tmp);
    placed
}

/// Write `bytes` to a new file and make them durable before it is named.
///
/// **Synced, because the name is the only check anything makes later.**
/// `missing()` and the ROM screen ask whether the file *exists*; a power cut
/// after the link but before the data reached the card (ext4 delays it, and
/// its rename safeguard does not cover a new link) left a zero-length or
/// partial `DISKxx.DSK` that counted as "already here" for good -- under a
/// never-overwrite rule, until an operator found and deleted it.  The SD-card
/// Pis are where power cuts happen.
///
/// Truncated, not `create_new`: the name carries this process's id and a
/// counter that never repeats inside it, so a file already there is a dead
/// process's -- the same PID after a reboot, its download cut off by the power
/// going.  `create_new` failed on it with `AlreadyExists`, which `place_new`'s
/// callers read as "the disk is already here" about a disk that was not.
fn write_synced(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Remove `.part` files an interrupted download left in `dir` -- unique names
/// are never overwritten by the next run, so nothing else would.  Only ones
/// more than an hour old: a download still running elsewhere writes its file
/// and claims it within seconds, so an hour cannot take one from under it.
/// And only names [`place_new`] makes (`<name>.<pid>.<n>.part`, `<name>` a
/// file this module fetches): these folders sit in the transfer tree, and an
/// operator's own `backup.2024.10.part` is theirs, however much it looks like
/// ours.
fn sweep_stale_parts(dir: &std::path::Path) {
    let ours = fetched_names();
    sweep_stale_temp(dir, |name| is_our_part_name(name, ours));
}

/// Remove the files in `dir` that `ours` claims and that are more than an
/// hour old.  One rule for every temporary file this program writes beside a
/// finished one -- the downloads here and the printer's staging files: a
/// writer stages and claims its file within seconds, so an hour cannot take
/// one from under it, and `ours` keeps an operator's own files out of it.
pub(in crate::cpm) fn sweep_stale_temp(dir: &std::path::Path, ours: impl Fn(&str) -> bool) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let hour = std::time::Duration::from_secs(3600);
    for e in entries.flatten() {
        let stale = ours(&e.file_name().to_string_lossy())
            && e.metadata().ok().and_then(|m| m.modified().ok())
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > hour);
        if stale {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// The `<stem>` of a temporary name `<stem>.<pid>.<n>.part` -- two runs of
/// digits before the suffix -- or `None` for any other name.
pub(in crate::cpm) fn temp_stem(name: &str) -> Option<&str> {
    let stem = name.strip_suffix(".part")?;
    let mut parts = stem.rsplitn(3, '.');
    let digits = |s: Option<&str>| s.is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()));
    if !(digits(parts.next()) && digits(parts.next())) {
        return None;
    }
    parts.next().filter(|s| !s.is_empty())
}

/// Is `name` a temporary name [`place_new`] makes -- `<name>.<pid>.<n>.part`
/// with `<name>` one of `ours`?
fn is_our_part_name(name: &str, ours: &[String]) -> bool {
    temp_stem(name).is_some_and(|s| ours.iter().any(|o| o == s))
}

/// Every name [`place_new`] is ever given: the catalogue's disks and the
/// monitor ROMs' files.  Built once: the catalogue is compiled in, and a run
/// places dozens of files.
fn fetched_names() -> &'static [String] {
    static NAMES: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    NAMES.get_or_init(|| {
        let roms = super::rom::ROM_CHOICES.iter().filter_map(|c| c.rom.as_ref()).map(|r| r.file.to_string());
        catalogue().into_iter().map(|d| d.name).chain(roms).collect()
    })
}

/// How a download ended.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Report {
    /// Disks written to the images folder.
    pub fetched: Vec<String>,
    /// Disks already present, left untouched.
    pub skipped: Vec<String>,
    /// Disks that could not be had, and why.
    pub failed: Vec<(String, String)>,
}

impl Report {
    /// One line an operator can read on any of the three interfaces.
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if !self.fetched.is_empty() {
            parts.push(format!("{} downloaded", self.fetched.len()));
        }
        if !self.skipped.is_empty() {
            parts.push(format!("{} already there", self.skipped.len()));
        }
        if !self.failed.is_empty() {
            parts.push(format!("{} failed", self.failed.len()));
        }
        if parts.is_empty() {
            return "Nothing to do.".to_string();
        }
        parts.join(", ")
    }

    /// The failures, with identical reasons collapsed into one line.
    ///
    /// **Because the common failure is the same failure thirty-four times.**
    /// With no internet every disk fails with the same name-resolution error,
    /// and the callers used to print the first three verbatim — the same
    /// sentence three times over, ~200 characters saying one thing, on a
    /// screen that may be 40 columns wide.  Grouping says it once and counts
    /// the rest, which is both shorter and more informative: `34 disks: <err>`
    /// tells you the network is down, where three named disks suggested three
    /// unlucky files.
    ///
    /// Order is first-seen, so a single odd failure among many identical ones
    /// keeps its own line rather than being buried.  `max` bounds the number of
    /// *groups*, not the number of disks.
    pub fn failure_lines(&self, max: usize) -> Vec<String> {
        let mut groups: Vec<(String, Vec<&str>)> = Vec::new();
        for (name, why) in &self.failed {
            match groups.iter_mut().find(|(reason, _)| reason == why) {
                Some((_, names)) => names.push(name),
                None => groups.push((why.clone(), vec![name])),
            }
        }
        groups
            .into_iter()
            .take(max)
            .map(|(reason, names)| match names.as_slice() {
                [one] => format!("{one}: {reason}"),
                // "files", not "disks": a run fetches the monitor ROMs too, and
                // with no network every one of them fails for the same reason
                // and lands in the same group -- which used to report a ROM as
                // a disk.
                many => format!("{} files: {reason}", many.len()),
            })
            .collect()
    }
}

/// Lower-case hex of a byte slice, for tests that compare a digest by string.
///
/// It exists because `format!("{:x}", Sha256::digest(..))` is not portable
/// across `sha2` versions: 0.10 returns a `GenericArray`, which implements
/// `LowerHex`, and 0.11 a `hybrid_array::Array`, which does not -- so the
/// obvious spelling compiles against exactly one of them and a routine
/// dependency bump breaks the build in four places at once.  Both deref to
/// `[u8]`, so going through the bytes works under either and cannot be broken
/// by the next such change.
///
/// Deliberately **not** used by [`sha256`] below, and the difference is the
/// point.  That function formats its eight `u32` state words directly
/// (`{w:08x}`); this one walks bytes.  So the two paths disagree about
/// byte order if either is wrong about it, which is exactly the mistake
/// `test_sha256_agrees_with_an_independent_implementation` is there to catch
/// -- routing both through one formatter would make them agree about hex
/// whether or not either was right about SHA-256.
#[cfg(test)]
pub(crate) fn hex_of(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// SHA-256, for verifying what arrived is what was tested.
///
/// Written out, and kept that way: the algorithm is fixed for ever by its own
/// specification, and a byte-for-byte check against an independent
/// implementation (`test_sha256_agrees_with_an_independent_implementation`)
/// holds it.  `sha2` does reach this crate now, through `pbkdf2` for the
/// password hash, so this is no longer the only SHA-256 in the build -- only
/// the one the downloads depend on.
pub(crate) fn sha256(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bits = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_be_bytes());

    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().enumerate().take(16) {
            let b = &chunk[i * 4..i * 4 + 4];
            *word = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(v);
        }
    }
    h.iter().map(|w| format!("{w:08x}")).collect()
}

/// How long [`get`] waits for a connection, as against the whole transfer.
const CONNECT_TIMEOUT_SECS: u64 = 20;

/// How long a file of `bytes` may take, start to finish.
///
/// **Scaled to the file.**  One 120 s budget for everything needed ~42 KB/s
/// for a 5 MB 88-HDSK platter; on a slower uplink the seven platters, which
/// sit together in the manifest, each timed out the same way -- and three
/// identical failures stop the run ([`GiveUp`]), so the 256 KB disks after
/// them, which would have arrived, were skipped.  The floor keeps the old
/// budget for small files; the rate is a slow link's, 16 KiB/s.
pub(in crate::cpm) fn transfer_timeout(bytes: u64) -> std::time::Duration {
    std::time::Duration::from_secs(120 + bytes / (16 << 10))
}

/// GET a pinned URL and return its body.
///
/// One copy, because the sample disks, the monitor ROMs ([`super::rom`])
/// and the add-ons (`crate::addons::fetch`) fetch on the same terms, and a
/// second agent would be a second set of timeouts to keep in step. The
/// caller owns verification: this says only what arrived.
pub(crate) fn get(url: &str, user_agent: &str, limit: u64, expected: u64) -> Result<Vec<u8>, String> {
    let agent = ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .timeout_global(Some(transfer_timeout(expected)))
            // A connect of its own, far shorter: a firewall that drops
            // outbound 443 silently makes every file wait out the whole global
            // timeout just to connect, where a reachable server answers a
            // connect in well under a second.
            .timeout_connect(Some(std::time::Duration::from_secs(CONNECT_TIMEOUT_SECS)))
            // The status is ours to check, below.  ureq 3 otherwise turns a
            // 4xx/5xx into its own error first, and the operator read "http
            // status: 404" where this module says "HTTP 404".
            .http_status_as_error(false)
            .build(),
    );
    let mut resp =
        agent.get(url).header("User-Agent", user_agent).call().map_err(|e| format!("{e}"))?;
    if resp.status().as_u16() != 200 {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    resp.body_mut().with_config().limit(limit).read_to_vec().map_err(|e| format!("{e}"))
}

/// Fetch one disk and verify it, returning its bytes.
///
/// Verification is not a formality: the whole claim of this feature is that
/// these exact bytes were booted, so a file that arrives different is refused
/// rather than written. A truncated download and a changed upstream both land
/// here, and both should stop.
fn fetch_one(disk: &Disk) -> Result<Vec<u8>, String> {
    let body = get(&disk.url(), "EthernetGateway (CP/M sample disks)", 64 << 20, disk.bytes)?;
    if body.len() as u64 != disk.bytes {
        return Err(format!("expected {} bytes, got {}", disk.bytes, body.len()));
    }
    let got = sha256(&body);
    if got != disk.sha256 {
        return Err(format!("checksum mismatch (got {}...)", &got[..12]));
    }
    Ok(body)
}

#[cfg(test)]
mod report_tests {
    use super::*;

    /// The offline case: every disk fails with the same message.
    ///
    /// Measured, not imagined — running the gateway in a network namespace
    /// with no route produced exactly this, 34 times over: "io: failed to
    /// lookup address information: Temporary failure in name resolution".
    #[test]
    fn test_identical_failures_are_reported_once_with_a_count() {
        let why = "io: failed to lookup address information";
        let report = Report {
            failed: (0..34).map(|i| (format!("DISK{i:02}.DSK"), why.to_string())).collect(),
            ..Default::default()
        };
        let lines = report.failure_lines(3);
        assert_eq!(lines.len(), 1, "one reason should be one line, got {lines:?}");
        assert_eq!(lines[0], format!("34 files: {why}"));
    }

    /// A lone odd failure keeps its own name rather than being buried in the
    /// crowd — first-seen order, so it survives the `max` cut.
    #[test]
    fn test_a_single_distinct_failure_keeps_its_name() {
        let report = Report {
            failed: vec![
                ("ODD.DSK".into(), "checksum mismatch".into()),
                ("A.DSK".into(), "HTTP 404".into()),
                ("B.DSK".into(), "HTTP 404".into()),
            ],
            ..Default::default()
        };
        let lines = report.failure_lines(4);
        assert_eq!(lines, vec!["ODD.DSK: checksum mismatch", "2 files: HTTP 404"]);
    }

    /// `max` bounds groups, and an empty report says nothing at all.
    #[test]
    fn test_failure_lines_bounds_groups_and_handles_empty() {
        assert!(Report::default().failure_lines(3).is_empty());
        let report = Report {
            failed: (0..5).map(|i| (format!("D{i}.DSK"), format!("reason {i}"))).collect(),
            ..Default::default()
        };
        assert_eq!(report.failure_lines(2).len(), 2, "max bounds the group count");
    }
}

/// How many downloads in a row may fail for the *same* reason before a run
/// stops trying the rest.
const GIVE_UP_AFTER: usize = 3;

/// The reason a run's remaining files are not tried.  Short enough that
/// `"32 files: " + this` fits the 34 columns a C64 gives a failure line.
const NOT_TRIED: &str = "skipped after 3 failures";

/// Consecutive failures with one reason, so a run that cannot reach the server
/// stops asking.
///
/// **Because nothing else stops it.**  Each file has its own timeout and a
/// failure does not end the run -- one missing disk should not cost the
/// others -- so with outbound HTTPS silently dropped, every one of thirty-five
/// files waited out its connect, one after another, behind a telnet screen
/// that says "Fetching" and cannot be cancelled.  The same reason three times
/// running is the network, not the files.  A different reason breaks the run of
/// them: a checksum mismatch names its hash, so it never matches another.
#[derive(Default)]
struct GiveUp {
    reason: Option<String>,
    count: usize,
}

impl GiveUp {
    /// Note how one file went; `None` for a file that arrived.
    fn note(&mut self, failed: Option<&str>) {
        match failed {
            Some(why) if self.reason.as_deref() == Some(why) => self.count += 1,
            Some(why) => {
                self.reason = Some(why.to_string());
                self.count = 1;
            }
            None => *self = GiveUp::default(),
        }
    }

    /// Whether the rest of the run should be skipped.
    fn given_up(&self) -> bool {
        self.count >= GIVE_UP_AFTER
    }
}

/// The `progress` a surface with no screen of its own passes: one log line per
/// file, so a run of many minutes on a slow link is visible on `/logs` as
/// progress rather than as silence.
pub fn log_progress(name: &str, at: usize, total: usize) {
    crate::glog!("CP/M downloads: fetching {at}/{total} {name}");
}

/// Fetch every disk that is not already there.
///
/// `progress` is called before each download with the name and the position in
/// the run, so a caller can say something on a screen that is about to be quiet
/// for a minute. Failures do not stop the run: one unavailable disk should not
/// cost the operator all the others -- unless the same failure repeats, see
/// [`GiveUp`].
pub fn download_missing(
    cpm_base: &Path,
    mut progress: impl FnMut(&str, usize, usize),
) -> Result<Report, String> {
    let images = super::image::images_dir(cpm_base);
    let images = images.as_path();
    std::fs::create_dir_all(images).map_err(|e| format!("{}: {e}", images.display()))?;
    let all = catalogue();
    let mut report = Report::default();
    let (wanted, wanted_roms) = outstanding(cpm_base);
    for d in &all {
        if !wanted.iter().any(|w| w.name == d.name) {
            report.skipped.push(d.name.clone());
        }
    }
    // The ROMs are part of this run, so they are part of its count: a progress
    // line reading `34/34` twice tells the operator the run has finished and
    // then keeps going.
    let total = wanted.len() + wanted_roms.len();
    let mut give_up = GiveUp::default();
    for (i, disk) in wanted.iter().enumerate() {
        if give_up.given_up() {
            report.failed.push((disk.name.clone(), NOT_TRIED.to_string()));
            continue;
        }
        progress(&disk.name, i + 1, total);
        let fetched = fetch_one(disk);
        give_up.note(fetched.as_ref().err().map(String::as_str));
        match fetched {
            Ok(bytes) => {
                // Written to a temporary name and then claimed, so an
                // interrupted download cannot leave half a disk image under a
                // name the gateway will try to mount, and a file that appeared
                // during the run is left alone -- see `place_new`.
                match place_new(images, &disk.name, &bytes) {
                    Ok(()) => report.fetched.push(disk.name.clone()),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        report.skipped.push(disk.name.clone())
                    }
                    Err(e) => report.failed.push((disk.name.clone(), format!("{e}"))),
                }
            }
            Err(e) => report.failed.push((disk.name.clone(), e)),
        }
    }

    // **And the monitor ROMs, in the same trip.**  A sample disk that cannot run
    // without a 6 KB file is not much of a sample, and fetching the disks while
    // leaving out the one thing that makes one of them work is the sort of gap
    // an operator has no way to know about -- `DISK11.DSK` arrives, boots, and
    // prints that it wants CUTER.
    //
    // Safe to do unasked for one reason worth stating: it does **not** turn
    // anything on.  `cpm_boot_rom` stays `off`, so the file being present
    // changes nothing about how any machine behaves -- it puts it in place so
    // the setting *can* be chosen, exactly as fetching a disk puts an image in
    // place so it can be booted.  Anything already there is left alone, on the
    // same terms as a disk.
    //
    // Here rather than in the three callers, because a rule written in three
    // places holds in one -- see the `cpm_mounts` lesson.
    for c in super::rom::ROM_CHOICES {
        let Some(f) = c.rom.as_ref() else { continue };
        if !wanted_roms.iter().any(|w| w.file == f.file) {
            report.skipped.push(f.file.to_string());
            continue;
        }
        if give_up.given_up() {
            report.failed.push((f.file.to_string(), NOT_TRIED.to_string()));
            continue;
        }
        let at = wanted.len() + wanted_roms.iter().position(|w| w.file == f.file).unwrap_or(0) + 1;
        progress(f.file, at, total);
        let outcome = super::rom::download_outcome(cpm_base, c.key);
        give_up.note(outcome.as_ref().err().map(String::as_str));
        match outcome {
            Ok((_, true)) => report.fetched.push(f.file.to_string()),
            Ok((_, false)) => report.skipped.push(f.file.to_string()),
            Err(e) => report.failed.push((f.file.to_string(), e)),
        }
    }
    Ok(report)
}

#[cfg(test)]
mod generate {
    //! Building `altairduino.txt` from the disks this project has booted.
    //!
    //! Generated, never typed: the whole claim is that these exact bytes were
    //! surveyed, and a hand-kept list drifts from the survey the first time a
    //! disk changes category.

    use super::*;

    /// Regenerate the manifest.
    ///
    /// Ignored: it needs the local collections *and* the network. It downloads
    /// every candidate from the pinned URL and requires the bytes to match the
    /// local copy this project actually booted — so the manifest records what
    /// the URL really serves, verified against what was tested, rather than a
    /// hash of a local file nobody checked was the same.
    ///
    /// **Nothing is taken on trust from a folder listing.** A candidate is
    /// cold-started before it is written to the manifest, and one that does not
    /// boot is left out and reported. The manifest is what a user downloads by
    /// pressing one button, so every line in it has to be a disk that runs; the
    /// previous exclusion list was four names typed in from a survey run
    /// somewhere else, which is exactly the kind of claim that rots.
    ///
    /// Set `ALTAIRDUINO_RECORD=1`, or it does nothing: it rewrites a checked-in
    /// file, and a run of every ignored test must not.
    ///
    /// Set `ALTAIR_DISKS` to Hansel's collection (default
    /// `$HOME/AltairRepos/Altair8800/disks`) and `DUINO_DISKS` to a checkout of
    /// `jpmcneely/AltairDuino-Disks` (default `$HOME/AltairRepos/AltairDuino-Disks`).
    #[test]
    #[ignore]
    fn record_altairduino_manifest() {
        if std::env::var("ALTAIRDUINO_RECORD").ok().as_deref() != Some("1") {
            eprintln!("ALTAIRDUINO_RECORD=1 not set; skipping (this test REWRITES src/cpm/altairduino.txt)");
            return;
        }
        let home = std::env::var("HOME").unwrap();
        let hansel = std::env::var("ALTAIR_DISKS")
            .unwrap_or_else(|_| format!("{home}/AltairRepos/Altair8800/disks"));
        let duino = std::env::var("DUINO_DISKS")
            .unwrap_or_else(|_| format!("{home}/AltairRepos/AltairDuino-Disks"));

        // **Both collections or nothing.**  `tools/cpm-live-gates` runs every
        // `#[ignore]` test, so this one runs on any machine that has Hansel's
        // disks — and writing a manifest from whichever collections happened to
        // be present would quietly drop four disks from the shipped catalogue
        // and look like a successful regeneration.  Skipping says so instead.
        for (what, dir) in [("ALTAIR_DISKS", &hansel), ("DUINO_DISKS", &duino)] {
            if !std::path::Path::new(dir).is_dir() {
                eprintln!("skipping: {what} is not a directory ({dir}) — both collections are \
                           needed to regenerate the manifest, so nothing was written");
                return;
            }
        }

        // Which source serves which disk.  Hansel's collection is taken whole;
        // McNeely's contributes only what Hansel does not have, because the four
        // names they share are *different disks* and Hansel's are the documented
        // ones.  Listing the four explicitly rather than diffing the folders:
        // a diff would silently pick up whatever a future checkout added, and
        // this file's whole promise is that a human decided each line.
        // NOT `DISK17.DSK`, and the reason is the whole point of this list being
        // hand-decided.  It is a name Hansel's collection does not have, so a
        // by-name comparison called it unique and it was very nearly shipped —
        // but its bytes are `DISK12.DSK`'s exactly, the IMP modem executive
        // under a second number.  Offering it would have downloaded one disk
        // twice.  A filename is not an identity, and a *missing* filename is not
        // missing content: the check that matters is the hash, which is why
        // `test_no_disk_is_offered_twice` now holds it.
        let from_duino: &[(&str, &str)] = &[
            ("HDSK04.DSK", "duino"),
            ("HDSK05.DSK", "duino-extra"),
            ("HDSK06.DSK", "duino-extra"),
            ("HDSK07.DSK", "duino-extra"),
        ];

        let mut candidates: Vec<(String, &str, std::path::PathBuf)> = Vec::new();
        let mut names: Vec<String> = std::fs::read_dir(&hansel)
            .expect("Hansel's collection")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.to_ascii_uppercase().ends_with(".DSK"))
            .collect();
        names.sort();
        for n in &names {
            candidates.push((n.clone(), "hansel", std::path::Path::new(&hansel).join(n)));
        }
        for (n, key) in from_duino {
            let folder = source_for(key).expect("a known source").folder;
            candidates.push((
                n.to_string(),
                key,
                std::path::Path::new(&duino).join(folder).join(n),
            ));
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0));

        let mut rows = String::new();
        let mut written = 0usize;
        let mut withheld: Vec<String> = Vec::new();
        let cfg = crate::config::get_config();
        let (mach, cpu) = (cfg.cpm_boot_machine.clone(), cfg.cpm_cpu.clone());
        drop(cfg);

        for (name, key, path) in &candidates {
            let local = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            let disk = Disk {
                name: name.clone(),
                bytes: local.len() as u64,
                sha256: sha256(&local),
                source: key.to_string(),
                note: String::new(),
            };
            let served = fetch_one(&disk).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(
                sha256(&served),
                disk.sha256,
                "{name}: the pinned URL serves different bytes from the copy that was booted"
            );
            // The bytes the URL serves are the ones cold-started, not the local
            // copy: what a user downloads is what has to boot.
            // Only a disk with no boot program is dropped.  A board mismatch
            // would mean the machine this ran on is configured for other
            // hardware, which says nothing about the disk — and silently
            // shrinking the shipped catalogue because of a local setting is
            // exactly the failure this must not have.
            match crate::cpm::boot_machine::BootMachine::bootability(served, &mach, &cpu) {
                crate::cpm::boot::Bootability::Boots => {}
                crate::cpm::boot::Bootability::NoBootProgram(e) => {
                    withheld.push(format!("{name} ({e})"));
                    eprintln!("  WITHHELD {name}: {e}");
                    continue;
                }
                crate::cpm::boot::Bootability::NoBoardForIt(e) => panic!(
                    "{name}: this machine has no board for it ({e}).  The manifest must be \
                     generated with cpm_boot_machine = auto, or it would drop good disks."
                ),
            }
            rows.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\n",
                disk.name,
                disk.bytes,
                disk.sha256,
                disk.source,
                describe(&disk.name)
            ));
            written += 1;
            eprintln!("  verified {} ({} bytes, {})", disk.name, disk.bytes, key);
        }

        let mut out = String::new();
        // Built line by line: a `\`-continued literal keeps the source's own
        // indentation in the output, which put six spaces in front of every
        // comment line the first time.
        let mut header = vec![
            "# Altair sample disks that this gateway is known to run.".to_string(),
            "#".to_string(),
            "# Generated by `record_altairduino_manifest` -- do not edit by hand.  Each line".to_string(),
            "# is NAME<TAB>BYTES<TAB>SHA256<TAB>SOURCE<TAB>NOTE.  The hash is of the bytes the".to_string(),
            "# pinned URL really served, checked against the local copy this project booted,".to_string(),
            "# and those same served bytes were then cold-started -- so every disk here is".to_string(),
            "# one that boots, not one that was believed to.".to_string(),
            "#".to_string(),
            "# SOURCE names a repository and folder in `SOURCES` (src/cpm/fetch.rs):".to_string(),
        ];
        for s in SOURCES {
            header.push(format!("#   {:<12} github.com/{}  ({}/)", s.key, s.repo, s.folder));
            header.push(format!("#   {:<12} pinned at {}", "", s.commit));
        }
        header.extend([
            "#".to_string(),
            "# Two repositories because neither contains the other.  Hansel's DISK13-DISK16".to_string(),
            "# are CP/M 3.0 disk 1 and 2, Felix and CP/M 2.2 MITS+Tarbell, and are documented".to_string(),
            "# as such; McNeely's four files of those names are DIFFERENT disks, undocumented".to_string(),
            "# in its own catalogue, one of which does not boot.  So the contested names come".to_string(),
            "# from Hansel and only the four McNeely uniquely has come from McNeely.".to_string(),
            "#".to_string(),
            "# The disks are not ours and are not shipped -- this fetches them from the".to_string(),
            "# original repositories on the operator's behalf.  The vintage software on them".to_string(),
            "# belongs to MITS, Microsoft, Digital Research and Infocom.".to_string(),
            "#".to_string(),
        ]);
        if !withheld.is_empty() {
            header.push("# Offered by neither screen because they did not cold-start when this".to_string());
            header.push("# was generated -- data companions that carry no boot program:".to_string());
            for w in &withheld {
                header.push(format!("#   {w}"));
            }
            header.push("#".to_string());
        }
        for line in header {
            out.push_str(&line);
            out.push('\n');
        }
        out.push_str(&rows);
        std::fs::write("src/cpm/altairduino.txt", &out).expect("write");
        eprintln!("wrote src/cpm/altairduino.txt: {written} disks, {} withheld", withheld.len());
    }

    /// A few words per disk, so the operator choosing whether to download knows
    /// what they are getting. Families rather than one line each: the survey
    /// knows what boots, not what it is, and inventing a description per disk
    /// would be exactly the hand-written drift this generator avoids.
    fn describe(name: &str) -> &'static str {
        match name {
            "TDISK04.DSK" => "CP/M 1.4 for the VDM-1 - paints the VDM screen, not the terminal",
            // The McNeely disks are named one by one, because unlike the
            // families below we know exactly what each is: its own catalogue
            // says so, and they are the reason that repository was added.
            "HDSK04.DSK" => "Altair 88-HDSK hard disk - Infocom adventures under CP/M",
            "HDSK05.DSK" => "Altair 88-HDSK hard disk - BASIC (Microsoft BASCOM)",
            "HDSK06.DSK" => "Altair 88-HDSK hard disk - COBOL",
            "HDSK07.DSK" => "Altair 88-HDSK hard disk - dBase II",
            "DISK17.DSK" => "MITS Altair 88-DCDD floppy - IMP modem executive",
            n if n.starts_with("HDSK") => "Altair 88-HDSK hard disk, 4.9 MB",
            n if n.starts_with("CDISK") => "Cromemco 4FDC/16FDC floppy - CDOS or CP/M 2.2",
            n if n.starts_with("TDISK") => "Tarbell 1011 floppy - CP/M",
            _ => "MITS Altair 88-DCDD floppy - CP/M, DOS or BASIC",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **A run that cannot reach the server stops asking.**  Thirty-five files
    /// each waiting out a connect behind an uncancellable telnet screen came to
    /// over an hour on a firewalled network.  Three identical failures in a row
    /// end it; a success or a different reason starts the count again.
    #[test]
    fn test_a_run_gives_up_after_the_same_failure_three_times() {
        let mut g = GiveUp::default();
        g.note(Some("timed out"));
        g.note(Some("timed out"));
        assert!(!g.given_up(), "two is not yet a pattern");
        g.note(None);
        g.note(Some("timed out"));
        g.note(Some("timed out"));
        assert!(!g.given_up(), "a success in between starts the count again");
        g.note(Some("checksum mismatch (got 0123456789ab...)"));
        g.note(Some("timed out"));
        g.note(Some("timed out"));
        assert!(!g.given_up(), "a different reason breaks the run");
        g.note(Some("timed out"));
        assert!(g.given_up(), "three of one reason in a row is the network");
        assert_eq!(GIVE_UP_AFTER, 3, "NOT_TRIED names the count");
        assert!(NOT_TRIED.contains(&GIVE_UP_AFTER.to_string()));
        // The skipped files' line has to fit the C64's failure-line width.
        assert!(format!("35 files: {NOT_TRIED}").chars().count() <= 34);

        // And both loops in `download_missing` -- the disks and the ROMs --
        // ask before each file and report each outcome.
        let src = include_str!("fetch.rs").replace("\r\n", "\n");
        let start = src.find("pub fn download_missing(").expect("download_missing");
        let body = &src[start..start + src[start..].find("\n}\n").expect("its end")];
        assert_eq!(body.matches("if give_up.given_up() {").count(), 2);
        assert_eq!(body.matches("give_up.note(").count(), 2);
    }

    /// A download never replaces a file that is already there -- including one
    /// that appeared after the run's own up-front check -- and leaves no
    /// temporary file behind either way.
    #[test]
    fn test_place_new_never_replaces_and_leaves_no_part_file() {
        let dir = std::env::temp_dir().join(format!("egw_place_new_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        place_new(&dir, "NEW.DSK", b"downloaded").unwrap();
        assert_eq!(std::fs::read(dir.join("NEW.DSK")).unwrap(), b"downloaded");

        std::fs::write(dir.join("MINE.DSK"), b"the operator's own").unwrap();
        let e = place_new(&dir, "MINE.DSK", b"downloaded").unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(dir.join("MINE.DSK")).unwrap(), b"the operator's own", "replaced");

        let left: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".part"))
            .collect();
        assert!(left.is_empty(), "temporary files left behind: {left:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A dead process's temporary file with this process's id -- the same
    /// PID after a reboot -- does not stop the download.  `create_new` failed
    /// on it, and the failure read as "the disk is already here".  Asked of
    /// the write itself: which counter value `place_new` reaches next depends
    /// on what other tests ran first.
    #[test]
    fn test_a_dead_processs_part_file_does_not_block_a_download() {
        let dir = std::env::temp_dir().join(format!("egw_place_stale_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let tmp = dir.join(format!("STALE.DSK.{}.0.part", std::process::id()));
        std::fs::write(&tmp, b"cut off by a power cut, and longer than the download").unwrap();
        write_synced(&tmp, b"downloaded").expect("a stale temp file blocked the write");
        assert_eq!(std::fs::read(&tmp).unwrap(), b"downloaded", "the old bytes were kept");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every file in the catalogue gets time to arrive over a slow link.  One
    /// 120 s budget for all of them needed ~42 KB/s for an 88-HDSK platter,
    /// and three platters timing out alike stopped the run before the small
    /// disks behind them.
    #[test]
    fn test_every_file_has_time_to_arrive_on_a_slow_link() {
        let slow = 16 * 1024; // bytes a second
        for d in catalogue() {
            let secs = transfer_timeout(d.bytes).as_secs();
            assert!(d.bytes / secs <= slow, "{} needs {} B/s", d.name, d.bytes / secs);
        }
        assert!(transfer_timeout(0).as_secs() >= 120, "a small file keeps the old budget");
        // And the download path uses it, not a constant of its own.
        let src = include_str!("fetch.rs").replace("\r\n", "\n");
        let get = &src[src.find("pub(crate) fn get(").expect("get")..];
        let get = &get[..get.find("\n}\n").expect("its end")];
        assert!(get.contains(".timeout_global(Some(transfer_timeout(expected)))"), "get has its own budget again");
    }

    /// The stale-file sweep only ever takes names `place_new` made; an
    /// operator's own `.part` file in the transfer tree is left alone.
    #[test]
    fn test_only_our_own_part_files_are_swept() {
        let ours = fetched_names();
        assert!(is_our_part_name("DISK01.DSK.4242.0.part", ours));
        assert!(is_our_part_name("vdmcuter.hex.1.17.part", ours));
        for theirs in [
            "notes.part",
            "x.part",
            "DISK01.DSK.part",
            "a.b.part",
            ".1.2.part",
            "DISK01.DSK.12.x.part",
            // Our shape exactly, but not a name we fetch: an operator's file.
            "backup.2024.10.part",
            "MYDISK.DSK.1.2.part",
        ] {
            assert!(!is_our_part_name(theirs, ours), "{theirs} would be deleted");
        }
    }

    /// The catalogue is generated, so what matters is that every row survives
    /// the parse — a row silently dropped is a disk quietly missing from the
    /// offer, and nothing else would notice.
    #[test]
    fn test_the_manifest_parses_completely() {
        let rows = manifest_text()
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .count();
        let disks = catalogue();
        assert_eq!(disks.len(), rows, "a manifest row failed to parse");
        assert!(disks.len() >= 30, "the whole verified collection: got {}", disks.len());
    }

    /// Every entry has to be usable: a name, a real size, and a full hash.
    #[test]
    fn test_every_disk_is_completely_described() {
        for d in catalogue() {
            assert!(d.name.to_ascii_uppercase().ends_with(".DSK"), "{d:?}");
            assert!(d.bytes > 0, "{d:?}");
            assert_eq!(d.sha256.len(), 64, "{d:?}");
            assert!(d.sha256.chars().all(|c| c.is_ascii_hexdigit()), "{d:?}");
            assert!(!d.note.is_empty(), "{} has nothing to tell the operator", d.name);
        }
    }

    /// **The disks that do not work are not on offer.** Four data companions
    /// with no boot program (`TDISK06` among them -- not a blank, see the module
    /// doc): downloading those and finding they do nothing is the disappointment
    /// this feature exists to avoid.
    #[test]
    fn test_the_disks_that_do_not_run_are_not_offered() {
        let names: Vec<String> = catalogue().into_iter().map(|d| d.name).collect();
        for refused in ["DISK0B.DSK", "DISK0D.DSK", "DISK0F.DSK", "TDISK06.DSK"] {
            assert!(!names.contains(&refused.to_string()), "{refused} does not boot");
        }
        // And the one that boots to a screen rather than a port *is* offered —
        // it works, it just needs the VDM / Dazzler page to be seen.
        assert!(names.contains(&"TDISK04.DSK".to_string()));
    }

    /// Pinned to a commit, never a branch: "known to run" refers to particular
    /// bytes, and a branch would let upstream change what that means.
    ///
    /// Every disk, not the first one: with more than one source, checking
    /// `catalogue()[0]` would prove it of whichever repository sorts first and
    /// say nothing at all about the other.
    #[test]
    fn test_downloads_are_pinned_to_a_commit() {
        for d in catalogue() {
            let url = d.url();
            let s = source_for(&d.source).expect("a known source");
            assert!(url.contains(s.commit), "{url} is not pinned to {}", s.commit);
            assert_eq!(s.commit.len(), 40, "{} is not a full commit id", s.key);
            assert!(s.commit.chars().all(|c| c.is_ascii_hexdigit()), "{}", s.key);
            for branch in ["/master/", "/main/", "/HEAD/"] {
                assert!(!url.contains(branch), "a branch is not a pin: {url}");
            }
            assert!(url.starts_with("https://"), "{url}");
        }
    }

    /// **Every line resolves to a repository this build knows.**
    ///
    /// [`Disk::url`] unwraps its source, which is sound only because
    /// [`catalogue`] drops a line naming an unknown one — and that silent drop
    /// is exactly how a typo in the manifest would become a disk that quietly
    /// stopped being offered. This is what makes the drop loud.
    #[test]
    fn test_every_disk_names_a_source_that_exists() {
        let all = catalogue();
        let lines = manifest_text()
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .count();
        assert_eq!(all.len(), lines, "a manifest line was dropped by the parser");
        for d in &all {
            assert!(source_for(&d.source).is_some(), "{}: unknown source {}", d.name, d.source);
            let _ = d.url();
        }
    }

    /// **No disk is offered twice, under any name.**
    ///
    /// With two collections a disk can be unique by *filename* and identical by
    /// content, and that is not hypothetical: `DISK17.DSK` exists only in
    /// McNeely's collection, and is `DISK12.DSK` byte for byte. It passed a
    /// by-name uniqueness check and would have had operators download the IMP
    /// modem executive twice under two numbers. The hash is what identifies a
    /// disk; the name is what it happens to be filed under.
    #[test]
    fn test_no_disk_is_offered_twice() {
        let all = catalogue();
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(
                    a.sha256, b.sha256,
                    "{} and {} are the same disk under two names",
                    a.name, b.name
                );
                assert_ne!(a.name, b.name, "{} is listed twice", a.name);
            }
        }
    }

    /// Two folders of one repository are one place to trust, and are shown once.
    #[test]
    fn test_the_repositories_are_listed_once_each() {
        let repos = source_repos();
        let mut sorted = repos.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), repos.len(), "a repository is listed twice: {repos:?}");
        assert!(repos.iter().all(|r| r.starts_with("github.com/")), "{repos:?}");
        // The telnet screen prints one per line at two-space indent on a
        // 40-column PETSCII terminal.
        for r in &repos {
            assert!(r.len() + 2 <= 40, "{r} does not fit a C64 screen");
        }
    }

    /// **A file already in the images folder is never a candidate.** The
    /// operator may have edited it or put their own there under that name.
    #[test]
    fn test_an_existing_disk_is_never_overwritten() {
        let dir = std::env::temp_dir().join(format!("egfetch{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let all = catalogue();
        assert_eq!(missing(&dir, &all).len(), all.len(), "an empty folder wants them all");

        let mine = dir.join(&all[0].name);
        std::fs::write(&mine, b"my own disk").unwrap();
        let after = missing(&dir, &all);
        assert_eq!(after.len(), all.len() - 1);
        assert!(!after.iter().any(|d| d.name == all[0].name), "it is already there");
        assert_eq!(std::fs::read(&mine).unwrap(), b"my own disk", "and untouched");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The hash is the whole verification, so it is pinned against the
    /// specification's own vectors rather than trusted.
    #[test]
    fn test_sha256_against_the_published_vectors() {
        assert_eq!(
            sha256(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // A block-boundary case, where the padding rule is easiest to get wrong.
        assert_eq!(
            sha256(&[b'a'; 64]),
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
        );
    }

    /// The same hash, against an **independent implementation**, at every
    /// length that matters.
    ///
    /// The four published vectors above are 0, 3, 56 and 64 bytes; the files
    /// this function actually verifies are 90 KB to 5 MB.  Nothing was checked
    /// between those two scales, and the arithmetic that differs there is the
    /// multi-block loop and the 64-bit length field -- not the padding rule the
    /// short vectors cover.  A hash that is right on four inputs and wrong on
    /// the fifth accepts a corrupted download silently, which is the one thing
    /// this function exists to prevent.
    ///
    /// `sha2` is a dev-dependency and a separate implementation, so this is a
    /// real oracle rather than the code agreeing with itself.  The lengths are
    /// chosen around the seams: every offset either side of a 64-byte block,
    /// either side of the 56-byte padding threshold, and a size in the range a
    /// real disk occupies.
    #[test]
    fn test_sha256_agrees_with_an_independent_implementation() {
        use sha2::{Digest, Sha256};


        // Deterministic, not random: a property test that fails on case 3,141
        // is a bug report nobody can reproduce, and the seams are known.
        let mut lengths: Vec<usize> = vec![0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129];
        lengths.extend([1000, 4095, 4096, 4097, 90_000, 337_568]);

        for len in lengths {
            // A varying, non-repeating fill: an all-zero or all-'a' buffer
            // hides a byte-order or index mistake, because most wrong answers
            // read the right value anyway.
            let data: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
            assert_eq!(
                sha256(&data),
                super::hex_of(&Sha256::digest(&data)),
                "our sha256 disagrees with the sha2 crate at {} bytes",
                len
            );
        }
    }

    /// **The real thing, end to end**: fetch every disk from the pinned URLs
    /// into an empty folder, verify each against its recorded hash, then run it
    /// again and watch it touch nothing.
    ///
    /// Ignored: it needs the network and moves about 42 MB.
    #[test]
    #[ignore]
    fn test_fetch_the_collection_for_real() {
        let base = std::env::temp_dir().join(format!("egfetchlive{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        // The argument is the CP/M base, not the images folder: the run brings
        // the monitor ROMs into `roms/` in the same trip, so it has to be given
        // the folder both live under.
        let dir = crate::cpm::image::images_dir(&base);
        let roms: Vec<&'static super::super::rom::RomFile> =
            super::super::rom::ROM_CHOICES.iter().filter_map(|c| c.rom.as_ref()).collect();

        let first = download_missing(&base, |name, i, n| eprintln!("  {i}/{n} {name}"))
            .expect("the download runs");
        assert!(first.failed.is_empty(), "{:?}", first.failed);
        assert_eq!(
            first.fetched.len(),
            catalogue().len() + roms.len(),
            "every disk and every monitor ROM"
        );
        assert!(first.skipped.is_empty(), "the folder was empty");

        // Every file is the size the manifest promised, on disk.
        for d in catalogue() {
            let got = std::fs::metadata(dir.join(&d.name)).expect(&d.name).len();
            assert_eq!(got, d.bytes, "{}", d.name);
        }
        // And each ROM, in its own folder and parseable by the shipped parser --
        // a file that arrives and cannot be placed is not a successful fetch.
        for f in &roms {
            let path = super::super::rom::roms_dir(&base).join(f.file);
            let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", f.file));
            assert_eq!(bytes.len() as u64, f.bytes, "{}", f.file);
            super::super::rom::image_from_bytes(f, &bytes)
                .unwrap_or_else(|e| panic!("{} arrived but will not load: {e}", f.file));
        }

        // Run again: nothing is re-fetched and nothing is rewritten.
        let first_disk = dir.join(&catalogue()[0].name);
        let first_rom = super::super::rom::roms_dir(&base).join(roms[0].file);
        let before = (
            std::fs::metadata(&first_disk).unwrap().modified().unwrap(),
            std::fs::metadata(&first_rom).unwrap().modified().unwrap(),
        );
        let second = download_missing(&base, |_, _, _| {}).expect("the second run");
        assert!(second.fetched.is_empty(), "nothing left to fetch");
        assert_eq!(second.skipped.len(), catalogue().len() + roms.len());
        let after = (
            std::fs::metadata(&first_disk).unwrap().modified().unwrap(),
            std::fs::metadata(&first_rom).unwrap().modified().unwrap(),
        );
        assert_eq!(before, after, "an existing disk or ROM was rewritten");

        let _ = std::fs::remove_dir_all(&base);
    }

    /// **Every disk we offer must actually boot, from the bytes the source
    /// serves.**
    ///
    /// The whole promise of this feature is "known to run", and until now that
    /// rested on a survey of a *local* checkout plus the belief that the URL
    /// serves the same thing. This downloads them and boots each one, so the
    /// claim is tested end to end against the source an operator will use.
    ///
    /// **There is no exception any more, and there used to be one.** `TDISK04`
    /// boots and paints a VDM-1 screen instead of writing to a console port, so
    /// a console-only oracle calls a working disk silent -- and this gate did,
    /// naming it in an `assert_eq!` as an expected failure while its own
    /// message said "a disk we recommend did not boot". It asks
    /// [`crate::cpm::boot_machine::tests::signon_of`] now, which reads the card
    /// through the shipped publish path, so the list of silent disks is simply
    /// empty. That also means a *second* card disk added to the manifest is
    /// caught rather than quietly appended to a carve-out, and that this gate
    /// and `nonbooting.txt` can no longer disagree about what booting is.
    ///
    /// Ignored: needs the network, and boots thirty-four machines.
    #[test]
    #[ignore]
    fn test_every_offered_disk_boots_when_downloaded() {
        use crate::cpm::boot_machine::BootMachine;
        let base = std::env::temp_dir().join(format!("egboots{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let report = download_missing(&base, |_, _, _| {}).expect("the download runs");
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        let dir = crate::cpm::image::images_dir(&base);

        let live = crate::cpm::screen::register("fetch boot gate");
        let mut silent = Vec::new();
        for disk in catalogue() {
            let bytes = std::fs::read(dir.join(&disk.name)).expect(&disk.name);
            let (machine, _) =
                crate::cpm::detect::machine_for(crate::cpm::console::AUTO_MACHINE, &bytes);
            let on_a_card = crate::cpm::detect::image_drives_vdm(&bytes);
            let mut m = BootMachine::new();
            m.set_machine(&machine);
            m.insert(0, bytes, true).unwrap_or_else(|e| panic!("{}: {e}", disk.name));
            let mut cpu = BootMachine::new_cpu();
            match crate::cpm::boot_machine::tests::signon_of(&mut m, &mut cpu, on_a_card, &live) {
                Ok((_, on_card)) => {
                    eprintln!("  {:<14} spoke{}", disk.name, if on_card { " (on the card)" } else { "" })
                }
                Err(why) => {
                    eprintln!("  {:<14} SILENT — {why}", disk.name);
                    silent.push(disk.name.clone());
                }
            }
        }
        assert!(
            silent.is_empty(),
            "a disk we recommend did not boot — the manifest is promising something \
             untrue: {silent:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_the_report_says_what_happened() {
        let mut r = Report::default();
        assert_eq!(r.summary(), "Nothing to do.");
        r.fetched.push("A".into());
        r.skipped.push("B".into());
        r.failed.push(("C".into(), "boom".into()));
        assert_eq!(r.summary(), "1 downloaded, 1 already there, 1 failed");
    }
}
