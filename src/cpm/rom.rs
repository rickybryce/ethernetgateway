//! Monitor ROMs an operator supplies, loaded into a **booted** machine's memory.
//!
//! Some disks are not self-contained.  They carry an operating system and a
//! BIOS, and then print through a routine that was never on the disk at all,
//! because on the machine they were built for it was already in memory — a
//! monitor in ROM, or loaded from tape before the disk was ever inserted.  Such
//! a disk boots into silence on any emulator that does not have it, and there is
//! nothing wrong with either the disk or the emulator.
//!
//! [`super::console::MonitorRom`] answers a *narrow* version of this: where one
//! entry point is all a disk needs, the entry is **synthesised** — six real
//! instructions at the real address, which the guest cannot tell from the
//! original.  That works for TDISK05 and it does not scale, which was measured
//! rather than assumed.  See [`ROM_CHOICES`] for the case that broke it.
//!
//! # What this is not
//!
//! It is not a general "load a file into memory" facility, and the difference is
//! the [`ROM_CHOICES`] catalogue.  A monitor is only useful at the address it
//! was assembled for, its span has to miss whatever the guest puts there, and
//! an operator has no way to know either from the file.  So the *gateway* owns
//! the address and the operator owns the choice, exactly as with
//! [`super::uart::UART_CHOICES`] and [`super::console::MACHINE_CHOICES`].
//!
//! # Nothing here is shipped
//!
//! These are other people's ROMs.  The gateway carries none of them, mirrors
//! none of them, and offers to fetch one from its author's own repository on the
//! operator's behalf — pinned to a commit and verified by SHA-256, the same
//! posture and for the same reasons as [`super::fetch`].  A file already in the
//! folder is **never** overwritten: it may be the operator's own, and a monitor
//! is exactly the sort of thing a hobbyist patches.

use super::console::RomImage;
use std::path::{Path, PathBuf};

/// Name of the folder ROM files live in, inside `CPM/`.
///
/// Its own folder rather than the images folder, because a ROM is not a disk and
/// the images folder is enumerated: `image::available_images` filters by name,
/// so a `.hex` there would be skipped today and the question would be reopened
/// by the next format we accept.  A reader looking for where a ROM goes should
/// also not have to be told it lives among the disks.
pub const ROMS_DIR: &str = "roms";

/// What `cpm_boot_rom` holds to mean "no monitor ROM".
pub const ROM_OFF: &str = "off";

/// A ROM file: what to fetch, where its bytes belong, and how to know they are
/// the right ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RomFile {
    /// The name it takes in the ROMs folder, and the name it has upstream.
    pub file: &'static str,
    /// The address window its contents must fall inside, inclusive.
    ///
    /// A guard, not a load address — an Intel HEX file says where its own bytes
    /// go, and this is what stops a file that says somewhere else.  A monitor
    /// dropped in under the right name but assembled for a different address
    /// would otherwise be written over the guest's own memory, which presents as
    /// a disk that boots and then behaves impossibly.
    pub span: (u16, u16),
    /// Size in bytes, as the pinned URL serves it.
    pub bytes: u64,
    /// SHA-256 of those bytes.  Checked on download only — see the module note
    /// about a file the operator already has.
    pub sha256: &'static str,
    /// Where it is fetched from, pinned to a commit.
    pub url: &'static str,
}

/// One selectable setting of `cpm_boot_rom`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RomChoice {
    /// Canonical config value (stored in `egateway.conf`).
    pub key: &'static str,
    /// One line shown next to the selection in every UI.
    pub description: &'static str,
    /// A few columns for a status row, where the description will not fit.
    ///
    /// A second, narrower label rather than a truncation of the first, for the
    /// same reason [`super::cpu::cpu_short`] exists: a 40-column screen loses
    /// the *end* of a value silently, and the end is where "CUTER" is.
    pub short: &'static str,
    /// `None` for [`ROM_OFF`], the way [`super::uart::ModemAccess::Off`] is a
    /// profile rather than an absence of one.
    pub rom: Option<RomFile>,
}

/// Every selectable monitor ROM, in UI display order.  Single source of truth
/// for config validation and all three configuration screens.
///
/// # CUTER for VDM-1, and why a stub could not do it
///
/// `DISK11.DSK` in Hansel's Altair collection is a CP/M built for a machine
/// with a Processor Technology VDM-1 and the CUTER monitor loaded at `C000`.
/// Everything below was **measured** out of the disk and out of the ROM, not
/// read off a manual:
///
/// * It **tests for the ROM and says so.**  Its loader is
///   `LDA C000 / CPI 7Fh / RZ`, and when the byte is wrong it prints "This
///   version of CP/M requires CUTER for VDM-1 to be present at C000h." through
///   the 88-2SIO and then `JMP`s to itself for ever.  A disk that names its own
///   missing dependency is a kinder failure than most, and the gateway used to
///   answer it with nothing.
/// * **The signature byte alone is worthless.**  Poking `7F` into `C000` gets
///   past the gate and the guest then goes quiet with no output and a blank
///   screen — it wants the routines, not the sentinel.
/// * It calls **three** entries, not one: `C019` (character out, character in
///   `B`, `A` selecting the pseudo-port — the same contract the synthesised stub
///   honours), `C0F9`, and `C1D7`.  `C0F9` in the real ROM is
///   `LXI H,CC00 / MVI M,A0h` — the VDM-1 screen clear, painting straight into
///   the window [`super::vdm`] renders and `/vdm` serves.
/// * It **patches six bytes inside the ROM's own image** before using it —
///   `C03F`, `C040`, `C042`, `C045`, `C1EE` (an opcode) and `C215` (a `C9`,
///   shorting a routine out) — every one of which falls inside the real file.
///   So this is loaded into RAM and left writable, and no synthesised stub can
///   serve it: the disk depends on the original's instruction layout.
///
/// The upstream note agrees on the last point in its own words — "the memory at
/// C000h must be writable because CP/M needs to slightly patch CUTER" — which
/// is a cross-check, not the source.
pub const ROM_CHOICES: &[RomChoice] = &[
    RomChoice { key: ROM_OFF, description: "Off - no monitor ROM", short: "off", rom: None },
    RomChoice {
        key: "cuter_vdm",
        // 46 columns.  Fits the 80-column screens with room to spare and is
        // checked against the narrow ones by `test_every_rom_label_fits`.
        description: "CUTER for VDM-1 at 0xC000 (needs vdmcuter.hex)",
        short: "CUTER",
        rom: Some(RomFile {
            file: "vdmcuter.hex",
            // The 2 KB socket at `C000`, not the file's own last byte: the
            // pinned HEX fills `C000`-`C7FC`, but a raw dump of the same EPROM
            // is 2048 bytes and ends at `C7FF`, and it was refused as "wrong
            // ROM" when this said `C7FC`.  The window exists to catch a monitor
            // assembled for another *address*, which this still does.
            span: (0xC000, 0xC7FF),
            bytes: 5784,
            sha256: "864152aaf90a9605b43ecff3218326bc773f4cf09fd536e0638bbc33ce7b7413",
            url: "https://raw.githubusercontent.com/dhansel/VDM1/\
                  1adf9fd9be5c8645669735a61de79552aaa543d3/programs/HEX/vdmcuter.hex",
        }),
    },
];

/// The choice a config value names, if any.
pub fn choice_for(key: &str) -> Option<&'static RomChoice> {
    ROM_CHOICES.iter().find(|c| c.key == key)
}

/// Is this a value `cpm_boot_rom` may hold?
pub fn is_valid_rom_key(key: &str) -> bool {
    choice_for(key).is_some()
}

/// The ROM file a setting names, if it names one.
pub fn file_for(key: &str) -> Option<&'static RomFile> {
    choice_for(key).and_then(|c| c.rom.as_ref())
}

impl RomFile {
    /// Where this comes from, in a few columns, for a screen to show before the
    /// operator agrees to fetch it.
    ///
    /// Derived from the pinned URL rather than stored beside it: two fields that
    /// must name the same repository are two fields that can disagree, and the
    /// disk screens' own rule is that an operator is told **where it comes
    /// from** before agreeing.  The commit is deliberately not shown -- it is
    /// forty characters of no use to a reader deciding whether to trust the
    /// source.
    pub fn source(&self) -> String {
        self.url
            .strip_prefix("https://raw.githubusercontent.com/")
            .and_then(|rest| {
                let mut parts = rest.splitn(3, '/');
                let owner = parts.next()?;
                let repo = parts.next()?;
                Some(format!("github.com/{owner}/{repo}"))
            })
            .unwrap_or_else(|| self.url.to_string())
    }
}

/// The narrow label for a setting, for a status row.
pub fn short_label(key: &str) -> &'static str {
    choice_for(key).map(|c| c.short).unwrap_or("off")
}

/// The folder ROM files live in.
pub fn roms_dir(cpm_base: &Path) -> PathBuf {
    cpm_base.join(ROMS_DIR)
}

/// Where a setting's file would be.
pub fn path_for(cpm_base: &Path, key: &str) -> Option<PathBuf> {
    file_for(key).map(|f| roms_dir(cpm_base).join(f.file))
}

/// Is the file this setting needs absent?
///
/// `false` for [`ROM_OFF`], which needs no file: "nothing is missing" is the
/// right answer for a setting that asks for nothing, and the alternative made
/// every screen ask whether the setting was on before it could ask this.
pub fn missing(cpm_base: &Path, key: &str) -> bool {
    path_for(cpm_base, key).map(|p| !p.exists()).unwrap_or(false)
}

/// Parse Intel HEX into placements.
///
/// Only what a monitor image uses: data records (type 0) and end-of-file (type
/// 1).  Extended-address records would move the window a `u16` cannot reach and
/// are refused rather than ignored, because ignoring one silently relocates
/// every record after it.
///
/// **Leading whitespace is skipped, and that is measured**: every line of the
/// upstream `vdmcuter.hex` begins with a space.  A parser that required `:` in
/// column one would reject the one file this catalogue names.
///
/// The per-record checksum is verified.  It is a weak check next to the SHA-256
/// on the download, but it is the only one a file the operator brought has, and
/// a hand-patched monitor with a mistyped byte is exactly the case it catches.
pub fn parse_intel_hex(text: &str) -> Result<Vec<(u16, Vec<u8>)>, String> {
    let mut out: Vec<(u16, Vec<u8>)> = Vec::new();
    let mut saw_eof = false;
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let at = || format!("line {}", n + 1);
        let body = line.strip_prefix(':').ok_or_else(|| format!("{}: no ':'", at()))?;
        // ASCII first: the pairs below are sliced by byte offset, and a
        // multi-byte character puts a slice boundary inside it -- a panic, not
        // an error, from one stray `é` in a hand-edited file.
        if !body.is_ascii() {
            return Err(format!("{}: not hexadecimal", at()));
        }
        if body.len() < 10 || body.len() % 2 != 0 {
            return Err(format!("{}: truncated record", at()));
        }
        let bytes: Vec<u8> = (0..body.len() / 2)
            .map(|i| u8::from_str_radix(&body[i * 2..i * 2 + 2], 16))
            .collect::<Result<_, _>>()
            .map_err(|_| format!("{}: not hexadecimal", at()))?;
        let count = bytes[0] as usize;
        if bytes.len() != count + 5 {
            return Err(format!("{}: says {count} bytes, carries {}", at(), bytes.len() - 5));
        }
        // Two's complement of the sum of everything before it.
        let sum = bytes[..bytes.len() - 1].iter().fold(0u8, |a, b| a.wrapping_add(*b));
        let want = bytes[bytes.len() - 1];
        if want != (!sum).wrapping_add(1) {
            return Err(format!("{}: checksum {want:02X} does not match the record", at()));
        }
        let addr = u16::from_be_bytes([bytes[1], bytes[2]]);
        match bytes[3] {
            0 => out.push((addr, bytes[4..4 + count].to_vec())),
            1 => {
                saw_eof = true;
                break;
            }
            other => return Err(format!("{}: record type {other:02X} is not supported", at())),
        }
    }
    if !saw_eof {
        return Err("no end-of-file record -- the file is incomplete".to_string());
    }
    if out.is_empty() {
        return Err("no data records".to_string());
    }
    Ok(out)
}

/// Turn a file's bytes into placements, refusing anything outside the window.
///
/// Intel HEX when it starts with a `:` (after whitespace), raw binary otherwise
/// — loaded at the window's start, since a `.bin` says nothing about where it
/// belongs.  Both are accepted because the one file this catalogue names is HEX
/// and every other copy in circulation is not.
pub fn image_from_bytes(f: &RomFile, raw: &[u8]) -> Result<RomImage, String> {
    // A UTF-8 BOM (Notepad's "UTF-8 with BOM") is not whitespace, so without
    // stripping it a hand-saved HEX file was taken for a raw binary and refused
    // as the wrong ROM.
    let text = std::str::from_utf8(raw).map(|t| t.trim_start_matches('\u{FEFF}'));
    let chunks = match text.map(|t| (t.trim_start().starts_with(':'), t)) {
        Ok((true, text)) => parse_intel_hex(text)?,
        _ => {
            if raw.is_empty() {
                return Err("the file is empty".to_string());
            }
            vec![(f.span.0, raw.to_vec())]
        }
    };
    let (lo, hi) = f.span;
    for (at, bytes) in &chunks {
        // Widened before adding: `len - 1` cast to `u16` wrapped, so a raw file
        // of 65 537 bytes measured as one byte long and passed the window.
        let last = *at as usize + bytes.len().saturating_sub(1);
        if last > u16::MAX as usize {
            return Err(format!("a record at {at:04X} runs past the top of memory"));
        }
        if *at < lo || last > hi as usize {
            // The verdict first: a C64 banner keeps 38 columns of
            // "{file}: ...", and the addresses alone said nothing to act on.
            return Err(format!(
                "wrong ROM: bytes at {at:04X}-{last:04X}, need {lo:04X}-{hi:04X}"
            ));
        }
    }
    Ok(RomImage { chunks })
}

/// Read the ROM a setting names, ready to place in a machine.
///
/// `Ok(None)` means the setting asks for nothing.  An `Err` names what is wrong
/// in terms an operator can act on, because the caller's job is to say it on a
/// boot banner: a disk that needs a ROM and does not get one goes quiet, and
/// "quiet" is the one outcome that must never be left to look like a bad disk.
pub fn load(cpm_base: &Path, key: &str) -> Result<Option<RomImage>, String> {
    let Some(f) = file_for(key) else {
        // Unknown keys land here too, and that is right: `apply_config_key`
        // refuses them, so a value this does not recognise reached the file by
        // hand and behaving as `off` is the same answer the machine would give.
        return Ok(None);
    };
    let path = roms_dir(cpm_base).join(f.file);
    let raw = std::fs::read(&path).map_err(|e| {
        // **"Not there" gets its own sentence.**  The raw `io::Error` plus an
        // absolute path is 90-odd characters of which the useful part is the
        // last word, and a booted-disk banner truncates to 38 columns on a C64 --
        // so an operator on a fresh install read a cut-off path and no reason.
        // Every other IO error keeps the path, because for those it is the clue.
        if e.kind() == std::io::ErrorKind::NotFound {
            format!("{} has not been downloaded yet", f.file)
        } else {
            format!("{}: {e}", path.display())
        }
    })?;
    image_from_bytes(f, &raw).map(Some).map_err(|why| format!("{}: {why}", f.file))
}

/// Fetch the file a setting names, if it is not already there.
///
/// Returns what happened, for a screen to print.  **Never overwrites**, and
/// verifies size and SHA-256 before anything is written — see [`super::fetch`],
/// whose rules these are.
pub fn download(cpm_base: &Path, key: &str) -> Result<String, String> {
    download_outcome(cpm_base, key).map(|(msg, _)| msg)
}

/// [`download`], plus whether a file was actually written -- `false` when it
/// was already there, before the run or by the time it finished.  The sample
/// download counts with this, so a ROM it did not fetch is never reported as
/// downloaded.
pub(crate) fn download_outcome(cpm_base: &Path, key: &str) -> Result<(String, bool), String> {
    let Some(f) = file_for(key) else {
        return Err("that setting needs no ROM file".to_string());
    };
    let dir = roms_dir(cpm_base);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let done = dir.join(f.file);
    if done.exists() {
        return Ok((format!("{} is already here -- left untouched", f.file), false));
    }
    let body = super::fetch::get(f.url, "EthernetGateway (CP/M monitor ROM)", 1 << 20, f.bytes)?;
    if body.len() as u64 != f.bytes {
        return Err(format!("expected {} bytes, got {}", f.bytes, body.len()));
    }
    let got = super::fetch::sha256(&body);
    if got != f.sha256 {
        return Err(format!("checksum mismatch (got {}...)", &got[..12]));
    }
    // Parsed before it is kept, so a file that cannot be placed is never
    // written: the checksum says the bytes are the ones we tested, and this says
    // this build can still use them.
    image_from_bytes(f, &body)?;
    // Never over a file that appeared while this ran -- see `place_new`.
    match super::fetch::place_new(&dir, f.file, &body) {
        Ok(()) => Ok((format!("fetched {} ({} bytes)", f.file, f.bytes), true)),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            Ok((format!("{} is already here -- left untouched", f.file), false))
        }
        Err(e) => Err(format!("{e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ROM that is already in place is reported as *not* placed, so the
    /// sample download counts it as already there rather than downloaded.
    /// Exercised on the up-front check, which needs no network; the same
    /// `false` comes back when `place_new` finds the name taken at the end.
    #[test]
    fn test_a_rom_already_here_is_not_counted_as_downloaded() {
        let base = std::env::temp_dir().join(format!("egw_rom_outcome_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let choice = ROM_CHOICES.iter().find(|c| c.rom.is_some()).expect("a catalogued ROM");
        let f = choice.rom.as_ref().unwrap();
        std::fs::create_dir_all(roms_dir(&base)).unwrap();
        std::fs::write(roms_dir(&base).join(f.file), b"the operator's own").unwrap();
        let (msg, placed) = download_outcome(&base, choice.key).unwrap();
        assert!(!placed, "an existing ROM was counted as downloaded: {msg}");
        assert_eq!(std::fs::read(roms_dir(&base).join(f.file)).unwrap(), b"the operator's own");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A record, built the way the format says, so the fixtures below are
    /// checksummed rather than transcribed.
    fn record(addr: u16, typ: u8, data: &[u8]) -> String {
        let mut bytes = vec![data.len() as u8, (addr >> 8) as u8, addr as u8, typ];
        bytes.extend_from_slice(data);
        let sum = bytes.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        bytes.push((!sum).wrapping_add(1));
        format!(":{}", bytes.iter().map(|b| format!("{b:02X}")).collect::<String>())
    }

    fn eof() -> String {
        record(0, 1, &[])
    }

    /// The catalogue is what three UIs enumerate, so its shape is pinned.
    #[test]
    fn test_the_catalogue_is_well_formed() {
        assert_eq!(ROM_CHOICES[0].key, ROM_OFF, "off is first, as in every other choice list");
        assert!(ROM_CHOICES[0].rom.is_none());
        let mut keys: Vec<&str> = ROM_CHOICES.iter().map(|c| c.key).collect();
        let before = keys.len();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), before, "two choices share a key");
        // The loop below is over a *filter*, so it checks nothing at all if no
        // choice carries a ROM -- and the catalogue is one `off` entry plus a
        // handful of real ones, so that is one deletion away.  Pinned rather
        // than assumed.
        let roms: Vec<_> = ROM_CHOICES.iter().filter_map(|c| c.rom.as_ref()).collect();
        assert!(
            !roms.is_empty(),
            "no choice carries a ROM, so every assertion below is skipped",
        );
        for c in roms {
            assert_eq!(c.sha256.len(), 64, "{}: not a SHA-256", c.file);
            assert!(c.url.starts_with("https://"), "{}: {}", c.file, c.url);
            assert!(c.span.0 < c.span.1, "{}: empty window", c.file);
            for branch in ["/master/", "/main/", "/HEAD/"] {
                assert!(!c.url.contains(branch), "{}: pin a commit, not a branch", c.file);
            }
            // As the disk catalogue requires: a full commit id in the path.
            assert!(
                c.url.split('/').any(|p| p.len() == 40 && p.chars().all(|ch| ch.is_ascii_hexdigit())),
                "{}: {} names no full commit id",
                c.file,
                c.url
            );
        }
    }

    /// Every label has to fit the narrowest screen that shows it — the same rule
    /// as the machine and printer labels, and for the same measured reason: a
    /// PETSCII screen does not wrap a chosen value, it loses the end of it.
    #[test]
    fn test_every_rom_label_fits() {
        for c in ROM_CHOICES {
            assert!(
                c.description.len() <= 46,
                "{}: {} columns is too wide for the narrow screens",
                c.key,
                c.description.len()
            );
            // The telnet boot screen draws `O  ROM: <short>` beside another key
            // on one 40-column row, which leaves this much.
            assert!(
                c.short.len() <= 8,
                "{}: the short label {:?} does not fit the shared status row",
                c.key,
                c.short
            );
        }
        // Two settings that read the same on a C64 are worse than a lost tail —
        // the `cpm_printer` lesson.
        let mut shorts: Vec<&str> = ROM_CHOICES.iter().map(|c| c.short).collect();
        shorts.sort_unstable();
        let before = shorts.len();
        shorts.dedup();
        assert_eq!(shorts.len(), before, "two ROM choices read identically on a narrow screen");
        assert_eq!(short_label("nonsense"), "off", "an unknown value reads as what it does");
    }

    /// `off` is a setting, not a failure: it loads nothing and reports nothing
    /// missing.
    #[test]
    fn test_off_asks_for_nothing() {
        let dir = std::env::temp_dir().join("xmodem_rom_off");
        assert!(is_valid_rom_key(ROM_OFF));
        assert_eq!(load(&dir, ROM_OFF).unwrap(), None);
        assert!(!missing(&dir, ROM_OFF), "off cannot be missing a file");
        assert_eq!(path_for(&dir, ROM_OFF), None);
        assert!(download(&dir, ROM_OFF).is_err(), "there is nothing to fetch");
    }

    /// An unrecognised value behaves as `off` rather than failing a boot.
    #[test]
    fn test_an_unknown_key_is_not_a_rom() {
        assert!(!is_valid_rom_key("cuter"));
        assert_eq!(load(Path::new("/nonexistent"), "cuter").unwrap(), None);
    }

    /// The parser, against a file built to the specification.
    #[test]
    fn test_intel_hex_round_trips_placements() {
        let text = format!(
            "{}\n{}\n{}\n",
            record(0xC000, 0, &[0x7F, 0xC3, 0xD7, 0xC1]),
            record(0xC010, 0, &[0x3A, 0x07, 0xC8]),
            eof()
        );
        let got = parse_intel_hex(&text).expect("parses");
        assert_eq!(
            got,
            vec![(0xC000, vec![0x7F, 0xC3, 0xD7, 0xC1]), (0xC010, vec![0x3A, 0x07, 0xC8])]
        );
    }

    /// **Every line of the real file starts with a space.**  Measured on
    /// `vdmcuter.hex`, and the reason the parser trims rather than requiring
    /// `:` in column one.
    #[test]
    fn test_leading_whitespace_is_not_a_malformed_file() {
        let text = format!(" {}\n \t{}\n", record(0xC000, 0, &[0x7F]), eof());
        assert_eq!(parse_intel_hex(&text).unwrap(), vec![(0xC000, vec![0x7F])]);
    }

    /// Each way a file can be wrong is refused with a reason, and the reasons
    /// are distinct — an operator reading one on a boot banner has to be able to
    /// tell "I have the wrong file" from "the file is damaged".
    #[test]
    fn test_a_malformed_file_is_refused_and_says_why() {
        let good = record(0xC000, 0, &[0x7F, 0xC3]);
        // A flipped byte in the data, checksum left alone.
        let mut bad = good.clone().into_bytes();
        bad[10] = if bad[10] == b'0' { b'1' } else { b'0' };
        let bad = String::from_utf8(bad).unwrap();
        for (text, expect) in [
            (format!("{good}\n"), "no end-of-file record"),
            (format!("{bad}\n{}\n", eof()), "checksum"),
            (format!("{}\n", eof()), "no data records"),
            ("nonsense\n".to_string(), "no ':'"),
            (":10C0\n".to_string(), "truncated record"),
            (format!("{}\n{}\n", record(0xC000, 4, &[0, 0]), eof()), "record type 04"),
        ] {
            let err = parse_intel_hex(&text).expect_err(&format!("{text:?} must be refused"));
            assert!(err.contains(expect), "{text:?} gave {err:?}, wanted {expect:?}");
        }
    }

    /// **The window is a guard, and it is the one that matters.**  A monitor
    /// assembled for somewhere else, dropped in under the expected name, would
    /// otherwise be written over the guest's own memory — which presents as a
    /// disk that boots and then behaves impossibly.
    #[test]
    fn test_bytes_outside_the_window_are_refused() {
        let f = file_for("cuter_vdm").expect("catalogue has it");
        let inside = format!("{}\n{}\n", record(0xC000, 0, &[0x7F]), eof());
        assert!(image_from_bytes(f, inside.as_bytes()).is_ok());
        for (addr, what) in [(0x0000u16, "page zero"), (0xBFFF, "just below"), (0xC7FF, "the end")]
        {
            let text = format!("{}\n{}\n", record(addr, 0, &[0x11, 0x22]), eof());
            // At 0xC7FF: two bytes at the socket's last address run one past it.
            let got = image_from_bytes(f, text.as_bytes());
            let why = got.expect_err(what);
            assert!(why.starts_with("wrong ROM:"), "{what}: refused for another reason: {why}");
        }
        // And the honest edge: the last byte exactly at the top is fine.
        let text = format!("{}\n{}\n", record(0xC7FF, 0, &[0x11]), eof());
        assert!(image_from_bytes(f, text.as_bytes()).is_ok(), "the top byte is inside");
    }

    /// A HEX file saved with a UTF-8 BOM is still HEX, and the window error
    /// leads with its verdict so a 38-column banner keeps it.
    #[test]
    fn test_a_bom_hex_file_loads_and_a_wrong_one_says_so_first() {
        let f = file_for("cuter_vdm").expect("catalogue has it");
        let text = format!("\u{FEFF}{}\n{}\n", record(0xC000, 0, &[0x7F]), eof());
        // Decoded as HEX: one byte at C000.  (Taken for a raw binary it would
        // also load -- the whole text at C000 -- so `is_ok` proves nothing.)
        let image = image_from_bytes(f, text.as_bytes()).expect("a BOM file loads");
        assert_eq!(image.chunks, vec![(0xC000, vec![0x7F])], "a BOM made it a raw binary");
        let wrong = format!("{}\n{}\n", record(0x0100, 0, &[0x7F]), eof());
        let why = format!("{}: {}", f.file, image_from_bytes(f, wrong.as_bytes()).unwrap_err());
        let shown: String = why.chars().take(38).collect();
        assert!(shown.contains("wrong ROM"), "a C64 sees {shown:?}");
    }

    /// A raw binary is taken at the window's start, and one too long for the
    /// window is refused rather than truncated.
    #[test]
    fn test_a_raw_binary_loads_at_the_window_start() {
        let f = file_for("cuter_vdm").unwrap();
        let img = image_from_bytes(f, &[0x7F, 0xC3, 0xD7]).expect("raw bytes load");
        assert_eq!(img.chunks, vec![(0xC000, vec![0x7F, 0xC3, 0xD7])]);
        let too_long = vec![0u8; 0x900];
        assert!(image_from_bytes(f, &too_long).is_err(), "past the window");
        assert!(image_from_bytes(f, &[]).is_err(), "an empty file says nothing");
        // The length used to be cast to `u16` before adding, so 65 537 bytes
        // measured as one and passed the window.
        let wraps = vec![0u8; 0x1_0001];
        assert!(image_from_bytes(f, &wraps).is_err(), "a 64K+1 file wrapped past the check");
    }

    /// **A non-ASCII character is an error, not a panic.**  Records are sliced
    /// by byte offset in pairs, and a multi-byte character puts a boundary
    /// inside it.
    #[test]
    fn test_a_non_ascii_hex_file_is_refused_not_a_panic() {
        // The first splits `é` across a pair boundary, which is the panic.
        for text in [":1é00000000000\n", ":10C0é0000000000\n", ":é\n"] {
            let err = parse_intel_hex(text).expect_err("non-ASCII must be refused");
            assert!(err.contains("not hexadecimal"), "{text:?} gave {err:?}");
        }
    }

    /// A file that is not there is an error naming the path, not a silent `off`
    /// — the whole point being that a boot screen can say what to do about it.
    #[test]
    fn test_a_missing_file_names_itself() {
        let dir = std::env::temp_dir().join("xmodem_rom_absent");
        assert!(missing(&dir, "cuter_vdm"));
        let err = load(&dir, "cuter_vdm").expect_err("cannot load what is not there");
        assert!(err.contains("vdmcuter.hex"), "{err}");
        // A sentence, not an `io::Error` and an absolute path: this is read on a
        // 38-column boot banner, where the raw version arrived truncated.
        assert!(err.contains("has not been downloaded"), "say what is wrong: {err}");
        assert!(!err.contains("os error"), "no raw errno on a C64 screen: {err}");
        assert!(err.len() <= 60, "{} chars is too long for the banner: {err}", err.len());
        assert_eq!(
            path_for(&dir, "cuter_vdm").unwrap(),
            dir.join(ROMS_DIR).join("vdmcuter.hex")
        );
    }

    /// Every ROM names a source a reader can judge, derived from the URL so the
    /// two cannot disagree.
    #[test]
    fn test_every_rom_names_where_it_comes_from() {
        // Over a filter, so it is vacuous with no ROMs -- see
        // `test_the_catalogue_is_well_formed`.
        let roms: Vec<_> = ROM_CHOICES.iter().filter_map(|c| c.rom.as_ref()).collect();
        assert!(!roms.is_empty(), "no ROMs to name a source for");
        for f in roms {
            let src = f.source();
            assert_eq!(src, "github.com/dhansel/VDM1", "{}: {src}", f.file);
            assert!(!src.contains(' '), "a line-continued URL kept its indentation: {src}");
            assert!(src.len() <= 34, "{src} must fit a 40-column screen with an indent");
            // The commit is not in it: forty characters of hash help nobody
            // decide whether to trust a repository.
            assert!(!src.contains("1adf9fd9"), "{src}");
        }
    }

    /// The signature byte the disks check is the first byte of the file, so a
    /// catalogue entry whose window starts elsewhere would place it wrong; and
    /// the window is the whole 2 KB socket.
    #[test]
    fn test_the_cuter_window_starts_where_the_disks_look() {
        let f = file_for("cuter_vdm").unwrap();
        assert_eq!(f.span.0, 0xC000, "DISK11 reads C000 for the 7F signature");
        assert_eq!(f.span.1 - f.span.0 + 1, 0x800, "the 2 KB EPROM socket, C000-C7FF");
    }

    /// **A raw 2 KB dump of CUTER loads.**  The window used to end at the
    /// pinned HEX file's last byte, `C7FC`, so the full 2048-byte EPROM image
    /// -- the form every other copy circulates in -- was refused as the wrong
    /// ROM.  The pinned file's own extent still fits, and a dump one byte past
    /// the socket is still refused.
    #[test]
    fn test_a_raw_2k_cuter_dump_loads() {
        let f = file_for("cuter_vdm").unwrap();
        let img = image_from_bytes(f, &[0xA5; 0x800]).expect("a 2048-byte raw dump");
        assert_eq!(img.chunks.iter().map(|(_, b)| b.len()).sum::<usize>(), 0x800);
        assert!(image_from_bytes(f, &[0xA5; 0x7FD]).is_ok(), "the pinned file's 2045 bytes");
        let err = image_from_bytes(f, &[0xA5; 0x801]).unwrap_err();
        assert!(err.contains("wrong ROM"), "{err}");
    }
}
