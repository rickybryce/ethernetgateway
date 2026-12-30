//! Running a booted disk image for a telnet or SSH session.
//!
//! The other emulator path — `cpm_emu` — traps BDOS calls and services them
//! against a filesystem we control. This one traps nothing. It boots the disk
//! and gets out of the way, and the disk's own operating system does the rest.
//! That is what makes it able to run Altair DOS, Disk BASIC and Time Sharing
//! BASIC, none of which are CP/M and none of which the filesystem path can
//! reach.
//!
//! The bounds are different in kind, so they are stated rather than inherited:
//!
//! * **One session per image.** A booted guest owns whole drives and writes
//!   raw sectors, so the per-file claim that keeps two CP/M sessions from
//!   interleaving records has nothing to grip. A second session is refused.
//! * **Writable unless turned off, and one answer for every disk.** The guest
//!   can write anywhere inside an image, and nothing above it interprets the
//!   format well enough to notice a mistake; but an operating system that
//!   cannot save loses the user's work silently, which is worse. So
//!   `cpm_boot_writable` is on by default, and covers every disk in the
//!   machine, because that is what a machine with the write-protect tabs off
//!   is. The mounted disks were once excluded from it on the strength of
//!   `Mount::read_only`, which is our BDOS's opinion of a format a booted guest
//!   never asks us about; see `plan_boot_disks`. What still refuses a write is
//!   the host refusing the file.
//! * **No instruction ceiling.** `cpm_emu_max_minstr` bounds one transient
//!   program in the emulator and hands the user back their `A>`. A booted
//!   operating system *is* the session, and running indefinitely at its own
//!   prompt is what it is supposed to do — at the default ceiling every booted
//!   disk would have stopped after about forty seconds. What needs bounding is
//!   a user who has walked away, so the session idle timeout does that instead.
//! * **The modem comes along, if it can.** A profile that is a pair of ports
//!   is wired up — `altair_2sio2` is where a real Altair put one. `AUX:` and
//!   HBIOS cannot: they are our BDOS and RomWBW's firmware, and this guest has
//!   its own of both.

use super::*;
use crate::cpm::boot_machine::{BootMachine, ModemAttach};
use crate::telnet::cpm_emu::{cpm_peer_register, idle_nap, poll_once, EscPair};
use crate::telnet::cpm_modem::CpmModem;
use crate::telnet::gateway::EscStep;
use iz80::Cpu;

/// How a booted session names itself in the web UI's screen list.
///
/// Pure, so the naming can be tested without a session, a disk or a listener.
/// The image comes first because it is what the operator picked and — since one
/// image can only be booted once — it is the name that is actually unique;
/// where the typist is sitting follows, because the person choosing a screen in
/// the browser is not necessarily the person at the keyboard.
fn screen_label(
    image: &str,
    peer: Option<std::net::IpAddr>,
    is_serial: bool,
    is_ssh: bool,
    port: Option<crate::config::SerialPortId>,
    is_relay: bool,
) -> String {
    let from = if is_serial {
        match port {
            Some(crate::config::SerialPortId::A) => "serial port A".to_string(),
            Some(crate::config::SerialPortId::B) => "serial port B".to_string(),
            // A relay session is serial in behaviour and arrives over IP, so
            // it has a peer and no local port.  Naming the slave's address is
            // the most useful thing available.
            //
            // **Asks `is_relay`, not "has an address".**  A menu session
            // dialled with `ATDT ethernetgateway` inherits its dialler's
            // address, so "serial, no port, has a peer" now matches one of
            // those too -- and `new_cpm_menu` clears `is_relay` precisely so
            // the caller is not labelled a relay.  Testing for the address
            // called it `relay <ip>` on this screen while Troubleshooting
            // called it something else: the same mislabel the flag exists to
            // prevent, one surface over.
            None => match (is_relay, peer) {
                (true, Some(ip)) => format!("relay {ip}"),
                (false, Some(ip)) => format!("dialled from {ip}"),
                (_, None) => "serial".to_string(),
            },
        }
    } else {
        match (peer, is_ssh) {
            (Some(ip), true) => format!("SSH {ip}"),
            (Some(ip), false) => format!("telnet {ip}"),
            (None, true) => "SSH".to_string(),
            (None, false) => "telnet".to_string(),
        }
    };
    format!("{image} — {from}")
}

/// What to tell a session whose disk drives a VDM-1, before it goes quiet.
///
/// The advance warning half of the design: a guest painting a memory-mapped
/// screen writes to no console port at all, so without this line a VDM-1 disk
/// boots, takes keystrokes perfectly and looks broken. Only printed for a disk
/// that *declared* the card (`detect::image_drives_vdm`) — every booted session
/// offers its screen, but saying so on a disk that has nothing to show would
/// make the line noise and teach the operator to skip it.
///
/// Pure and returning lines rather than printing, so the widths can be checked:
/// the PETSCII terminals this gateway serves are 40 columns, and these are the
/// only lines here carrying a URL.
fn vdm_notice(web_enabled: bool, ip: &str, port: u16) -> Vec<String> {
    let mut lines = vec!["Screen: this disk paints a VDM-1".to_string()];
    if web_enabled {
        lines.push("(no port to print to). Watch it at".to_string());
        // On its own line because an address plus a sentence does not fit 40
        // columns, and a wrapped URL is one a person cannot type back in.
        lines.push(format!("http://{ip}:{port}/vdm"));
    } else {
        lines.push("(no port to print to). The web UI".to_string());
        lines.push("would show it, but it is off.".to_string());
    }
    lines
}

/// Why a disk that wants a monitor ROM is not getting one.
///
/// **Three states, not two, and that was a real defect.** The first version had
/// a `loaded_but_bad` flag, which put "the setting names a ROM whose file was
/// never downloaded" in the same branch as "the file is there and will not
/// load" -- so an operator who had selected CUTER on a fresh install was told to
/// *fix or replace* a file that did not exist. Reported from the Pi on
/// 2026-08-23, and it is the same lesson as `cpm_runs_row`'s `(missing)` marker:
/// a setting is not an outcome, and "chosen", "chosen but absent" and "present
/// but unusable" need three different sentences because they need three
/// different actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RomGap {
    /// No ROM is selected at all.
    NotChosen,
    /// One is selected and its file is not in the ROMs folder.
    FileMissing,
    /// The file is there and could not be used.
    Unusable,
}

/// What to say when a disk asks for a monitor ROM and is not getting one.
///
/// A function rather than lines typed into the banner, for the reason the help
/// screens are: a literal in the middle of an `async` draw cannot be measured
/// against the 40 columns a C64 has, and this is drawn for the operator whose
/// disk is about to stop -- the worst possible place for a wrapped line.
fn monitor_rom_notice(gap: RomGap) -> Vec<String> {
    let mut lines = vec![
        "This disk tests for a monitor ROM".to_string(),
        "and is not getting one. It will".to_string(),
        "print one line and stop.".to_string(),
    ];
    // The action, and only the one that applies.  Each names where to go, because
    // "select a ROM" is no use to somebody who selected one an hour ago.
    lines.push(
        match gap {
            RomGap::NotChosen => "Set one: CP/M settings, O.",
            // A download, not a repair: the ROMs are not shipped, so a fresh
            // install with the setting on has nothing in the folder yet.
            RomGap::FileMissing => "Fetch it: CP/M settings, O then F.",
            RomGap::Unusable => "Fix or replace the ROM file above.",
        }
        .to_string(),
    );
    lines
}

/// Claims an image for one session and releases it however the session ends.
///
/// RAII rather than a matched pair of calls: a boot can leave through an error,
/// a dropped connection or the shutdown broadcast, and an image left claimed
/// after any of those could never be booted again without a restart.
struct BootClaim(std::path::PathBuf);

impl Drop for BootClaim {
    fn drop(&mut self) {
        crate::cpm::image::registry::release_booted_image(&self.0);
    }
}

impl BootClaim {
    /// Claim an image, by identity rather than by spelling.
    ///
    /// The key is canonicalised for the same reason [`same_file`] exists: boot
    /// targets and mount paths are built from the same config value by
    /// different code, and only one of those routes canonicalises — so the same
    /// file arrives under a relative and an absolute name. Comparing the two
    /// raw would let one disk be claimed twice, put it in two machines at once,
    /// and have both write it back at teardown with the last one out silently
    /// discarding the other's work. That is precisely the "one session per
    /// image" rule this type exists to keep.
    fn take(path: &std::path::Path) -> Option<BootClaim> {
        // The key comes back from the claim and is kept verbatim.  Deriving it
        // again at release time would need the file to still exist, and an
        // image deleted mid-session would be released under a different name
        // than it was claimed under — leaking the claim for the life of the
        // process.
        crate::cpm::image::registry::claim_booted_image(path).map(BootClaim)
    }
}

/// One disk in the booted machine: where its bytes came from and whether the
/// guest may change them.
///
/// The path is carried per unit rather than assumed, because saving is the
/// dangerous end of this: the guest hands back "unit 3 is dirty" and nothing
/// else, so a machine that did not remember which file unit 3 came from would
/// have to guess — and the only cheap guess, "write it to the image we booted",
/// silently overwrites one disk with another.
struct BootDisk {
    path: std::path::PathBuf,
    writable: bool,
    /// Held for the life of the session; dropping it releases the image.
    _claim: BootClaim,
    /// The drive this came off, when it was a mount we took out of the
    /// registry — so it can be put back when the session ends.
    remount: Option<u8>,
}

/// How often to look for a keystroke, in instructions.
///
/// The guest polls its console far more often than a person types, so checking
/// every instruction would spend the whole budget on the input path. This is
/// frequent enough that typing feels immediate and rare enough to be free.
const KEY_POLL_INTERVAL: u64 = 20_000;

/// How long the guest's console queue may sit full before the pump reads its
/// client again regardless.
///
/// **Full is backpressure, until it is a wedge.**  The pump stops reading the
/// client while the guest's queue is full, so a pasted file waits in the socket
/// (and the sender's flow control) instead of everything past 4 KB being
/// dropped.  But `ESC ESC` is read off that same socket, and a guest that has
/// stopped reading its console altogether would then hold the user in it with
/// no way out.  A guest that is reading drains a byte at least every few
/// milliseconds; one that leaves the queue full for this long is not reading,
/// and the pump goes back to reading -- and dropping, as a real UART would --
/// so the way out works.
const KEY_STALL: std::time::Duration = std::time::Duration::from_secs(2);

/// Whether the pump may read client bytes at this seam: whenever the guest's
/// queue has room, and once it has sat full for [`KEY_STALL`].
fn may_read_keys(
    room: usize,
    full_since: &mut Option<tokio::time::Instant>,
    now: tokio::time::Instant,
) -> bool {
    if room > 0 {
        *full_since = None;
        return true;
    }
    let since = *full_since.get_or_insert(now);
    now.duration_since(since) >= KEY_STALL
}

/// How many client bytes the pump may read at this seam.
///
/// **Backpressure is for a socket only.**  A telnet session reads its own TCP
/// socket, so bytes left unread wait in the kernel and the sender's window and
/// cost nothing else.  Every other session -- serial, relay, SSH -- reads a pipe
/// whose far end is one task that also carries this session's *output*: the
/// modem's online loop writes the wire into the pipe under a five-second
/// timeout and only then drains the guest's echo.  Leave that pipe full and the
/// loop blocks writing it, stops draining, the echo fills the output pipe, this
/// pump blocks in `send_raw` before it can read again, and the call drops with
/// NO CARRIER.  So a pipe-backed session reads at the full rate and the guest's
/// queue drops what it cannot hold, as a real UART would: a clipped paste, not
/// a lost call.
fn key_budget(
    room: usize,
    socket_backed: bool,
    full_since: &mut Option<tokio::time::Instant>,
    now: tokio::time::Instant,
) -> usize {
    if !socket_backed {
        *full_since = None;
        return 256;
    }
    if !may_read_keys(room, full_since, now) {
        0
    } else if room == 0 {
        // Wedged: read -- and drop -- at the full rate, so ESC ESC behind a
        // pasted backlog gets out in seconds.  One byte a seam would take an
        // hour.
        256
    } else {
        room.min(256)
    }
}

/// Instructions between yields to the runtime.
///
/// Without this the emulator loop starves every other task on the thread —
/// the same lesson the CP/M emulator learned when an idle guest spun the host
/// at 161% CPU.
const YIELD_INTERVAL: u64 = 200_000;

/// How often the speed governor is consulted, in instructions.
///
/// Much finer than [`KEY_POLL_INTERVAL`], and it has to be: at 2 MHz and the
/// measured 6.73 cycles an instruction, twenty thousand instructions is 67 ms of
/// virtual time, so checking there would let the guest run in seventh-of-a-second
/// bursts and the pacing would be visible as stutter. Two thousand is about
/// 6.7 ms at 2 MHz, which is the same order as `speed::SLACK`. It divides both
/// the key and yield intervals, so the seams still line up.
const SPEED_CHECK_INTERVAL: u64 = 2_000;

/// A speed check coarser than the key poll would pace in visible bursts.
///
/// At compile time rather than in a test, because both sides are constants: a
/// build that got this wrong should not produce a binary at all.
const _: () = assert!(SPEED_CHECK_INTERVAL < KEY_POLL_INTERVAL);

/// Are these two paths the same file?
///
/// Textual equality is not enough on its own.  The boot image's path and a
/// mount's path are built by different code from the same config value, and the
/// guard that stops the booted disk being inserted a second time depends on
/// them matching — if they ever did not, one file would sit in two units as two
/// independent copies with separate write-backs, and whichever saved last would
/// silently win.  Canonicalising also folds away symlinks and `.` components.
/// Falls back to the plain comparison when a path cannot be resolved, which is
/// the honest answer for a file that is not there.
fn same_file(a: &std::path::Path, b: &std::path::Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

/// One disk the boot path intends to insert.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BootPlanStep {
    unit: u8,
    path: std::path::PathBuf,
    writable: bool,
    /// Take the mount out of service but do **not** put the disk in a unit.
    /// Only the booted disk itself: it is already unit 0, and its mount exists
    /// solely to be got out of the way of the write-back.
    lend_only: bool,
}

/// Decide which mounted images a booted machine should carry, and where.
///
/// Pure, so the rules can be tested without a session, a registry or a disk:
///
/// * slot 0 is the disk being booted and is not in the plan — the bootstrap can
///   load a system from any slot (measured), but the system it loads comes up
///   as its own A: and reads slot 0 from then on, so a boot disk parked
///   anywhere else runs against whatever is in slot 0 and looks like a hang;
/// * every other mount rides the slot its drive letter names, because that is
///   the only mapping under which the letters an operator chose mean anything
///   to the guest. What a *slot* is belongs to the board — a drive on the
///   floppy controllers, a platter on the 88-HDSK, which carries four to a
///   drive — and this function does not need to know which: it hands the
///   machine a number, and the machine's controllers decide what it addresses;
/// * a mount is writable when the boot session is writable and the *host* will
///   let the file be written. Deliberately **not** gated on `Mount::read_only`:
///   that is our BDOS's answer, and two of its three causes — "identified by
///   inspection" and "the directory does not add up" — are statements about
///   *our* writer, which a booted guest never calls. It owns the format and
///   writes whole sectors, so a disk our record-placer would not touch is one
///   its own operating system reads and writes perfectly. Gating on that made
///   a booted machine less capable than the hardware it emulates: the disks
///   were in the drives and every one of them was write-protected by an
///   opinion the guest had not asked for. What survives is the write-protect
///   tab — `Mount::host_read_only`, a fact about the file — plus the
///   operator's own answer for the session;
/// * a drive another session is working in is left out, and so is the boot
///   image appearing twice, which would be two views of one file with separate
///   write-backs and the last one saved winning.
///
/// Returns the plan and the lines to show for whatever was left out, or `Err`
/// with a reason the boot must not go ahead at all.
fn plan_boot_disks(
    mounts: &[Option<crate::cpm::image::registry::Mount>],
    usage: &[crate::cpm::image::registry::Usage],
    boot_image: &std::path::Path,
    writable: bool,
    units: usize,
) -> Result<(Vec<BootPlanStep>, Vec<String>), String> {
    let mut plan = Vec::new();
    let mut notes = Vec::new();
    for (drive0, slot) in mounts.iter().enumerate() {
        let Some(mount) = slot else { continue };
        if drive0 >= units {
            continue;
        }
        let letter = (b'A' + drive0 as u8) as char;
        // The disk being booted, if it also happens to be mounted somewhere.
        // It must not go into a second unit — one file in two units is two
        // views with separate write-backs — but the mount still has to be taken
        // out of service, and *that* is the case the first version of this
        // missed.  The boot session rewrites this file wholesale, so a live
        // `ImageFs` left over it ends up holding an open descriptor on an
        // unlinked inode: every later read shows pre-boot content and every
        // write disappears into a deleted file, silently.
        if same_file(&mount.path, boot_image) {
            // The boot disk's mount *must* go out of service — the session
            // rewrites that file — so a drive somebody is working in cannot be
            // taken quietly the way another disk's can simply be left out.
            // There is no version of this that is safe, so the boot is refused
            // instead.  Every other drive is skipped by the check below; doing
            // that here would take the drive anyway, which is the asymmetry
            // that made this a defect.
            if usage.get(drive0).and_then(|u| u.describe()).is_some() {
                return Err(format!(
                    "{} is in use on drive {letter}: by another session, and booting it \
                     would take that drive away mid-file",
                    mount.filename
                ));
            }
            plan.push(BootPlanStep {
                unit: drive0 as u8,
                path: mount.path.clone(),
                writable: false,
                lend_only: true,
            });
            notes.push(if drive0 == 0 {
                format!("A: {} is the boot disk.", mount.filename)
            } else {
                format!("{letter}: is the boot disk; held, not repeated.")
            });
            continue;
        }
        if drive0 == 0 {
            // Unit 0 belongs to the disk we booted, so anything else mounted on
            // A: is behind it.  Saying so beats letting someone wonder where it
            // went — but it is not touched, and stays usable elsewhere.
            notes.push(format!("A: {} is behind the boot disk.", mount.filename));
            continue;
        }
        if usage.get(drive0).and_then(|u| u.describe()).is_some() {
            notes.push(format!("{letter}: {} is in use elsewhere.", mount.filename));
            continue;
        }
        plan.push(BootPlanStep {
            unit: drive0 as u8,
            path: mount.path.clone(),
            writable: writable && !mount.host_read_only,
            lend_only: false,
        });
    }
    Ok((plan, notes))
}

/// Warn about empty units between the occupied ones.
///
/// An empty unit on a real 88-DCDD answers nothing at all, and a guest that
/// selects one waits for a head that never loads — so `STAT D:` on a machine
/// with A:, B:, C: and F: mounted appears to lock up.  That is the hardware's
/// behaviour and is left alone; what we can do is warn, and point at the way
/// out, which does still work.
fn gap_warning<T>(disks: &[Option<T>]) -> Option<String> {
    let highest = disks.iter().rposition(|d| d.is_some())?;
    let gaps: Vec<String> = (1..highest)
        .filter(|u| disks[*u].is_none())
        .map(|u| format!("{}:", (b'A' + u as u8) as char))
        .collect();
    if gaps.is_empty() {
        return None;
    }
    // Two short lines rather than one long one: this is read on a 40-column
    // PETSCII screen as often as an 80-column one, and the neighbouring static
    // text was hand-split to fit.  Generated text has to be built to the same
    // width or it is the only thing on the screen that wraps.
    Some(format!("{} empty - a guest that picks", gaps.join(" ")))
}

/// One key on its way into a booted guest's console.
///
/// The guest brings its own terminal handling and we do not second-guess it —
/// with one exception, and `erase` is the operator's say over whether that
/// exception applies to the disk in front of them.
///
/// A modern telnet client's Backspace key sends **DEL (0x7F)** and a Commodore's
/// sends **PETSCII DEL (0x14)**.  Most of these operating systems read 0x7F as a
/// Teletype *rubout* — they delete the character and then **echo the character
/// they deleted**, so backspacing over `TESTING` leaves `TESTINGGNIT` on screen —
/// and 0x14 they do not recognise at all.  What those want is plain **BS
/// (0x08)**, which they answer with the universal `BS SPACE BS`.
///
/// But not all of them, which is why this is a setting and not a rule.  Measured
/// across two whole disk folders (see
/// `boot_machine.rs`'s `test_survey_backspace_across_every_bootable_image`), of
/// the 38 images that reach a prompt:
///
/// | guest                                      | 0x08       | 0x7F       |
/// |--------------------------------------------|------------|------------|
/// | MITS CP/M 2.2, Altair Disk / Hard Disk BASIC | `08 20 08` | `G`, `\G`  |
/// | DRI CP/M 2.2 / 3, MP/M, Tarbell 2.2, CDOS  | `08 20 08` | `08 20 08` |
/// | **CP/M 1.3 / 1.4 / 1975, Tarbell 1.3**     | **`^H`**   | `G`        |
///
/// 30 erase on BS, 8 of them on DEL too.  The 8 that do not erase on BS are
/// the four in the third row, which print `^H`, and four that fit no row:
/// DISK02 and DISK0E echo `\G` for both keys, DISK09 sends a bare `08`, and
/// DISK11's console is its VDM-1, so the wire shows nothing.  The third row is
/// the one that matters here: for CP/M 1.x the rubout *is* the editing key
/// and BS prints a literal `^H`, so translating breaks something that already
/// worked.  Hence `cpm_boot_backspace`.
///
/// A Commodore's back-arrow (`0x5F`) is handed over as ESC.  It is that
/// keyboard's ESC everywhere else in the gateway, the emulator included, and
/// the pump already counts it as one towards leaving.
fn boot_key_for_guest(byte: u8, is_petscii: bool, erase: bool) -> u8 {
    // Whichever byte this session's guest edits with.
    let del = if erase { 0x08 } else { 0x7F };
    match byte {
        // Both spellings of the key, folded to the one the guest acts on.  A
        // Commodore's is folded under `rubout` too, not just under `backspace`:
        // 0x14 means nothing to any of these guests, so leaving it alone would
        // give a C64 no editing key at all rather than the disk's own one.
        0x7F => del,
        0x14 if is_petscii => del,
        b if is_esc_key(b, is_petscii) => 0x1B,
        // The guest is an ASCII machine, so a Commodore's letters are folded on
        // the way in as its output is folded on the way out.
        b if is_petscii => petscii_to_ascii_byte(b),
        b => b,
    }
}

/// Marks the drives a booted session is holding as in use, and releases them
/// however the session ends.
///
/// A booted guest owns whole platters for as long as it runs, so the drives it
/// took must read as busy everywhere else: the mount screens then refuse to
/// change a disk out from under it, and a second boot skips those drives
/// instead of taking a second copy of the same file.
///
/// RAII for the same reason [`BootClaim`] is — a boot can end through an error,
/// a dropped connection or the shutdown broadcast, and drives left marked busy
/// after any of those would need a restart to clear.
struct BootDrivesBusy(Option<u64>);

impl BootDrivesBusy {
    fn hold(units: &[u8]) -> BootDrivesBusy {
        use crate::cpm::image::registry;
        // No drives taken, no session.  Registering one anyway would not be
        // free: a session in the table sits on a drive, and the default is A:.
        if units.is_empty() {
            return BootDrivesBusy(None);
        }
        let id = registry::next_session_id();
        registry::session_start(id);
        // Move off A: before marking anything.  A new session is recorded as
        // sitting on drive A: — sensible for the emulator, wrong here, and it
        // would refuse a mount change on A: while naming a drive this session
        // is not touching.  Park it on a drive it really holds.
        registry::session_select(id, units[0]);
        for unit in units {
            registry::session_writing(id, *unit);
        }
        BootDrivesBusy(Some(id))
    }
}

impl Drop for BootDrivesBusy {
    fn drop(&mut self) {
        if let Some(id) = self.0 {
            crate::cpm::image::registry::session_end(id);
        }
    }
}

/// Return a drive lent to a boot that never got its disk (the image could not
/// be read, or no board takes it), as it was: nothing has written the file,
/// so the same mount is still true.  If the table will not take it back, it
/// stays in `taken` and comes back fresh at the end like any other.
fn give_back(drive0: u8, lent: Option<crate::cpm::image::registry::Mount>, taken: &mut Vec<(u8, String)>) {
    use crate::cpm::image::registry;
    let Some(m) = lent else { return };
    // Published first (`restoring` passes the loan on this drive), and the
    // loan ended after, so the drive is never seen free in between.
    if registry::mount_exclusive(drive0, m, true).is_ok() {
        registry::end_boot_loan(drive0);
        taken.retain(|(d, _)| *d != drive0);
    }
}

/// Puts back the mounts a booted session borrowed, however the session ends.
///
/// A mount is taken out of the registry while the guest holds it, and that has
/// to be undone on *every* path out — not just the tidy one. Between the take
/// and the run loop there is a boot that can fail and a dozen writes to a
/// socket that can drop, and an early return through any of them used to leave
/// an operator's configured drives silently empty until they restarted.
///
/// So it is RAII, for the same reason [`BootClaim`] is. The remount is
/// synchronous because `Drop` cannot await: it opens a file and reads a
/// directory per borrowed drive, so up to sixteen of each, once, at session
/// teardown. That is a real cost on a runtime worker and it is accepted
/// deliberately — the alternative is a guarantee that stops holding exactly
/// when it is needed, which is after the connection has already gone.
struct RemountOnDrop {
    base: std::path::PathBuf,
    /// `(drive, bare filename)` for each mount taken.
    taken: Vec<(u8, String)>,
}

impl Drop for RemountOnDrop {
    fn drop(&mut self) {
        for (drive, name) in std::mem::take(&mut self.taken) {
            // Restore *first*, end the loan second.
            //
            // Restoring is not a mount *change*, so it is not something another
            // session may veto — `restore_mount` skips the in-use check, and
            // therefore does not need the loan gone to succeed.  Ending the
            // loan first left the drive in *neither* table for the length of a
            // file open, a format identify and a directory read, and in that
            // window a save from any screen writes `cpm_mounts` without the
            // drive while `drive_holding` reports the image as free for a
            // second session to mount elsewhere.  Being briefly in *both*
            // tables is harmless by comparison: reads consult the image before
            // the folder, and `current_mounts_value` de-duplicates by drive.
            //
            // **A failed restore is recorded, not forgotten.**  Ending the loan
            // regardless took the drive out of both tables, and the next save
            // from any screen dropped it from `cpm_mounts` -- realistic, since
            // the guest may have rewritten the directory into something
            // identification refuses.  It goes in the registry's unrestored
            // table instead, which keeps it in the configuration and does not
            // hold the drive (a kept *loan* would until a restart) -- only its
            // image, which may not go on a second drive meanwhile.
            let restored = crate::cpm::image::restore_mount(&self.base, drive, &name);
            if let Err(e) = &restored {
                crate::cpm::image::registry::note_unrestored(drive, &name);
                glog!("CP/M boot: could not restore {} on drive {}: {}", name, drive, e);
            }
            crate::cpm::image::registry::end_boot_loan(drive);
        }
    }
}

/// Write an image out so a failure cannot leave a damaged one behind.
///
/// Into a temporary beside the target, then renamed over it.  `rename` within a
/// directory is atomic on every platform this runs on, so a reader either sees
/// the old image or the new one — never a truncated file with no directory.
/// The plain write this replaced was tolerable when one disk was at stake; it
/// is not when a booted session can be holding sixteen of an operator's.
/// Where an image is staged while it is being written.
///
/// The suffix is *appended*, never substituted.  `with_extension` replaces the
/// extension, and `games.img` and `games.dsk` are both mountable — so that
/// spelling gave the two of them one temporary between them, and two concurrent
/// saves could land one disk's bytes in the other.  A separate function so the
/// rule can be asserted on its own; the collision it prevents needs two boot
/// sessions racing and cannot be shown by saving one file after another.
fn saving_path(path: &std::path::Path) -> std::path::PathBuf {
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".saving");
    std::path::PathBuf::from(tmp)
}

/// Booted sessions whose disks may still have to be written: counted by
/// [`UnsavedBoot`], waited for by [`wait_for_boot_saves`].
static UNSAVED_BOOTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// One booted session, from before its guest first runs until its disks are
/// written back.  Dropped however the session ends, so the count cannot leak.
struct UnsavedBoot(());

impl UnsavedBoot {
    fn new() -> Self {
        UNSAVED_BOOTS.fetch_add(1, Ordering::SeqCst);
        UnsavedBoot(())
    }
}

impl Drop for UnsavedBoot {
    fn drop(&mut self) {
        UNSAVED_BOOTS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// How long a stop or restart waits for booted disks to be written.  Only a
/// stop with a disk booted waits at all, and only as long as the writing takes;
/// this bounds a folder that hangs.  Room for several disks on a slow SD card.
pub(crate) const BOOT_SAVE_WAIT: std::time::Duration = std::time::Duration::from_secs(20);

/// Wait until every booted session has written its disks back, at most
/// `limit`.  `false` if one had not finished by then.
///
/// The gateway's stop calls this before it drops the runtime, which drops
/// every session where it stands: nothing else waited for these writes, so a
/// disk that took longer than the half second given to the goodbye lost the
/// whole visit's changes without a word.
pub(crate) async fn wait_for_boot_saves(limit: std::time::Duration) -> bool {
    let deadline = tokio::time::Instant::now() + limit;
    let mut said = false;
    loop {
        let left = UNSAVED_BOOTS.load(Ordering::SeqCst);
        if left == 0 {
            return true;
        }
        if !said {
            glog!("Waiting for {} booted CP/M session(s) to save their disks...", left);
            said = true;
        }
        if tokio::time::Instant::now() >= deadline {
            glog!("CP/M boot: {} session(s) had not saved in time; their changes may be lost.", left);
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// `write`, given up on when the gateway stops.  `None` is a stop.
///
/// A caller that has stopped reading holds a write for up to the idle timeout,
/// and the loop that does the writing is the one that would notice the stop --
/// so the disks it was holding were never saved.
async fn write_unless_stopping(
    shutdown: &AtomicBool,
    write: impl std::future::Future<Output = std::io::Result<()>>,
) -> Option<std::io::Result<()>> {
    let stopping = async {
        while !shutdown.load(Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    };
    tokio::select! {
        biased;
        r = write => Some(r),
        _ = stopping => None,
    }
}

async fn save_image_atomically(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    // The file itself, not a link to it.  `rename` replaces a symlink rather
    // than following it, so an image linked in from another disk kept its old
    // contents there and became a separate copy in the images folder.
    let real = tokio::fs::canonicalize(path).await;
    let path = real.as_deref().unwrap_or(path);
    // `rename` needs write permission on the *directory*, not on the file — so
    // unlike the plain write this replaced, it would happily replace an image
    // the operator had chmod'd read-only, and leave the new file writable into
    // the bargain.  Check first, and carry the old file's mode across.
    let perms = match tokio::fs::metadata(path).await {
        Ok(m) if m.permissions().readonly() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "the image file is read-only on the host",
            ));
        }
        Ok(m) => {
            // **Nor one this account may not write.**  `readonly()` is "no write
            // bit for anybody" on Unix, so root's 0644 image under a service
            // account passed the check above, and the rename replaced it with a
            // file the service account owns.  Asking for write access is the
            // real answer; nothing is truncated or written by asking.
            if let Err(e) = tokio::fs::OpenOptions::new().write(true).open(path).await
                && crate::cpm::image::host_refuses_writes(&e)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "the image file is read-only on the host",
                ));
            }
            Some(m.permissions())
        }
        Err(_) => None,
    };
    let tmp = saving_path(path);
    // Written *and synced* before the rename: `rename` is atomic for readers,
    // but a power cut after it and before the page cache reached the card
    // could leave the image's real name on a file whose bytes never arrived
    // -- every disk the session had, replaced by nothing. The sync is what
    // makes "the old image or the new one" hold across a crash and not only
    // across a failed write.
    let written = async {
        use tokio::io::AsyncWriteExt;
        let mut f = tokio::fs::File::create(&tmp).await?;
        f.write_all(bytes).await?;
        f.sync_all().await
    }
    .await;
    if let Err(e) = written {
        // Otherwise a teardown that runs out of space leaves up to sixteen
        // part-written `.saving` files, invisible to every picker and with no
        // reclaim — the same debris the `.creating` path is careful about.
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e);
    }
    if let Some(p) = perms {
        let _ = tokio::fs::set_permissions(&tmp, p).await;
    }
    match tokio::fs::rename(&tmp, path).await {
        Ok(()) => {
            // And the rename itself, which lives in the folder. Not an error
            // if it fails: the image is saved, only its durability is unknown.
            let p = path.to_path_buf();
            let synced =
                tokio::task::spawn_blocking(move || crate::cpm::image::sync_dir_of(&p)).await;
            if let Ok(Err(e)) = synced {
                glog!("CP/M boot: saved {}, but could not sync its folder: {}", path.display(), e);
            }
            Ok(())
        }
        Err(e) => {
            // Leaving the temporary behind would look like a second disk in
            // the images folder, so clear it up before reporting.
            let _ = tokio::fs::remove_file(&tmp).await;
            Err(e)
        }
    }
}

/// Units the 88-DCDD can address.  Sixteen, because the drive-select register
/// carries four bits — not because any guest here uses that many.
const MAX_BOOT_UNITS: usize = crate::cpm::dcdd::MAX_DRIVES;

impl TelnetSession {
    /// Put every mounted image into the booted machine, following the plan
    /// [`plan_boot_disks`] made, and report what happened for each.
    ///
    /// The decision is separated from the doing because the decision is the
    /// part with rules in it — which unit, whose read-only flag wins, what to
    /// skip — and none of that should need a live session to test.
    async fn cpm_boot_attach_mounts(
        machine: &mut BootMachine,
        disks: &mut [Option<BootDisk>],
        writable: bool,
        remounts: &mut RemountOnDrop,
        boot_image: &std::path::Path,
        machine_key: &str,
    ) -> Result<Vec<String>, String> {
        use crate::cpm::image::registry;
        let (plan, mut notes) = plan_boot_disks(
            &registry::all(),
            &registry::usage(),
            boot_image,
            writable,
            disks.len(),
        )?;
        // The board the *booted* disk is on, so a mount that lands on a
        // different one can be called out.  From the file's size, the same way
        // `insert` decides it — asking the machine would be circular, since
        // nothing has gone into it yet.
        // **On this machine**, not on every board the gateway has.  Sizes are
        // not unique across boards — 256,256 bytes is an IBM 3740 to the
        // Tarbell and an 8" SSSD to z80pack, which is the whole reason
        // `MachineChoice::boards` exists — so `board_for(None, ..)` answers
        // with whichever board `MACHINE_CHOICES` lists first, and that is not
        // a fact about the machine being booted.  Asking with `None` on both
        // sides of the comparison below made it report "is on the Tarbell
        // 1011, not the booted disk's board" for a Cromemco single-density
        // disk the guest reads perfectly.
        let boot_board = std::fs::metadata(boot_image).ok().and_then(|md| {
            crate::cpm::boot_machine::BootMachine::board_for(Some(machine_key), md.len())
        });
        for step in plan {
            let letter = (b'A' + step.unit) as char;
            // The booted disk's own mount: take it out of service and stop.
            // It is already in unit 0, and claiming or inserting it again would
            // be the double-view this exists to prevent.
            if step.lend_only {
                if let Some(m) = registry::lend_for_boot(step.unit) {
                    remounts.taken.push((step.unit, m.filename.clone()));
                }
                continue;
            }
            let name = step
                .path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            // Claimed here rather than in the plan: a claim is a side effect on
            // a process-wide table, and a planning function that took one would
            // be untestable and would leak claims on every dry run.
            let Some(claim) = BootClaim::take(&step.path) else {
                // Somebody else is running this file — most often *this*
                // session, when one image is mounted on two drives.  Either
                // way it is about to be rewritten under this mount, so the
                // mount goes out of service even though no disk goes in.
                if let Some(m) = registry::lend_for_boot(step.unit) {
                    remounts.taken.push((step.unit, m.filename.clone()));
                }
                notes.push(format!("{letter}: {name} is booted elsewhere; held."));
                continue;
            };
            // Take the mount out of the registry while the guest has it.
            //
            // This is the difference between handing over a disk and copying
            // one.  A mounted image is a *live* object: `mount_image` keeps an
            // open `ImageFs` with the directory and allocation bitmap cached in
            // memory, and that object outlives the session that caused it.  If
            // it stayed while a booted guest rewrote the same file, the cache
            // would describe a disk that no longer exists — the next emulator
            // write would allocate blocks the guest had already used and lay a
            // directory entry over live data.  There is no reload that fixes
            // this after the fact, so the mount goes away for the duration and
            // is opened again, fresh, at the end.
            //
            // **Lent before the bytes are read**, and any operation already
            // inside the filesystem waited out: read first, and a `PIP` record
            // written through the still-published mount between the read and
            // the loan was lost when the guest's write-back put the old bytes
            // over it.  A read or insert that fails below gives the drive
            // straight back ([`give_back`]): no guest has it.
            let lent = registry::lend_for_boot(step.unit);
            if let Some(m) = &lent {
                remounts.taken.push((step.unit, m.filename.clone()));
                drop(m.fs.lock());
            }
            let remount = lent.as_ref().map(|_| step.unit);
            let bytes = match tokio::fs::read(&step.path).await {
                Ok(b) => b,
                Err(e) => {
                    give_back(step.unit, lent, &mut remounts.taken);
                    notes.push(format!("{letter}: cannot read {name} ({e})."));
                    continue;
                }
            };
            let len = bytes.len();
            // Only a disk this controller can actually turn.  A hard-disk or
            // Tarbell image mounts perfectly well for the emulator and has no
            // business on an 88-DCDD; refusing it by name beats presenting a
            // drive the guest cannot read.
            if let Err(e) = machine.insert(step.unit, bytes, !step.writable) {
                give_back(step.unit, lent, &mut remounts.taken);
                notes.push(format!("{letter}: {name} - {e}"));
                continue;
            }
            disks[step.unit as usize] = Some(BootDisk {
                path: step.path.clone(),
                writable: step.writable,
                _claim: claim,
                remount,
            });
            // Named by the board that took it, not by the drive letter it was
            // mounted under, and warned about when that board is not the one the
            // booted disk is driving.
            //
            // This is the case that reads as a broken mount and is not one: the
            // board is chosen by the image's *size*, so mounting a floppy while
            // booting a hard disk lands it on the 88-DCDD perfectly well, while
            // the guest is talking to the 88-HDSK and never looks there.
            // Everything worked; nothing is reachable; and until this line
            // nothing said so.
            //
            // Through `slot_name` rather than assembled here: the 88-HDSK's
            // slots are a drive and a platter, not a flat row, so a second copy
            // of "word plus number" would quietly disagree with every other
            // screen the moment a board's slots stopped being flat — which is
            // exactly what happened to the board itself.
            let board =
                crate::cpm::boot_machine::BootMachine::board_for(Some(machine_key), len as u64);
            // The same machine for both, so the name and the board are one
            // board's answer -- see `slot_name`.
            let slot = crate::cpm::boot::slot_name(
                &crate::cpm::boot::SlotNaming::Boards,
                Some(machine_key),
                step.unit,
                Some(len as u64),
            );
            notes.push(format!(
                "{slot}: {name}{}",
                if step.writable { "" } else { " (R/O)" }
            ));
            // Only when both boards are known.  An unknown one is not evidence
            // of a mismatch, and warning on it would fire this on every mount
            // the moment the boot image became unreadable — the loudest possible
            // response to the least informative state.
            if let (Some(got), Some(want)) = (board, boot_board) {
                if got != want {
                    notes.push(format!("{name} is on the {got},"));
                    notes.push("not the booted disk's board -".to_string());
                    notes.push("the guest may not reach it.".to_string());
                }
            }
        }
        notes.extend(gap_warning(disks));
        Ok(notes)
    }

    /// Boot an image and run it until the guest stops or the user leaves.
    ///
    /// `image` is the host path; `writable` decides whether changes are kept;
    /// `erase` is what the Backspace key is handed to the guest as, which no
    /// single answer suits every disk — see [`boot_key_for_guest`].
    pub(in crate::telnet) async fn cpm_boot_session(
        &mut self,
        image: &std::path::Path,
        writable: bool,
        erase: bool,
    ) -> Result<(), std::io::Error> {
        let Some(claim) = BootClaim::take(image) else {
            self.send_line(&format!(
                "  {}",
                self.red("That image is already running in")
            ))
            .await?;
            self.send_line(&format!("  {}", self.red("another session."))).await?;
            self.send_line(&format!(
                "  {}",
                self.dim("A booted disk owns its drives, so")
            ))
            .await?;
            self.send_line(&format!("  {}", self.dim("only one session can have it at"))).await?;
            self.send_line(&format!("  {}", self.dim("a time."))).await?;
            return self.cpm_boot_pause().await;
        };

        let bytes = match tokio::fs::read(image).await {
            Ok(b) => b,
            Err(e) => {
                drop(claim);
                self.send_line(&format!("  {}", self.red(&format!("Cannot read image: {e}"))))
                    .await?;
                return self.cpm_boot_pause().await;
            }
        };

        // A disk the lists withhold boots because it was named, and is likely
        // to go quiet, so the way out is said before it starts.
        // Off the runtime, because the test reads the disk and starts it.
        let tried = image.to_path_buf();
        let known = tokio::task::spawn_blocking(move || crate::cpm::boot::image_can_boot(&tried)).await;
        if matches!(known, Ok(false)) {
            self.send_line("").await?;
            self.send_line(&format!("  {}", self.amber("WARNING: this disk is not known to")))
                .await?;
            self.send_line(&format!("  {}", self.amber("boot here, and may show nothing."))).await?;
        }

        let mut machine = BootMachine::new();
        // Be the machine the operator chose, before anything else touches this
        // one.  `attach_modem` below vets a modem profile against *this*
        // machine's console ports, and `boot` lays down its monitor ROM, so both
        // would be working from an Altair's layout if this came later.
        //
        // `auto` asks the disk.  A boot loader has to drive its own controller's
        // registers and a BIOS has to read its own console's, so the image says
        // which machine it is for; when it does not say plainly we stay the
        // default rather than guess.  See `cpm::detect`.
        let configured = config::get_config().cpm_boot_machine.clone();
        let (machine_key, detected_note) =
            crate::cpm::detect::machine_for(&configured, &bytes);
        // Asked here because `bytes` is about to be handed to the machine, and
        // answered on the banner below — a disk that never boots needs no
        // advice about where to watch it.
        let drives_vdm = crate::cpm::detect::image_drives_vdm(&bytes);
        // Asked here for the same reason and on the same terms: the disk's own
        // declaration, read before the bytes are handed over, and used to warn
        // rather than to gate.  A disk that tests for a monitor it does not find
        // prints one line and stops for ever, and "it stopped" is indistinguishable
        // from a disk we cannot read unless somebody says so first.
        let needs_rom = crate::cpm::detect::image_needs_monitor_rom(&bytes);
        machine.set_machine(&machine_key);
        // Unit 0 is the disk being booted, and it has to be: the bootstrap can
        // load a system from any unit — that was measured — but the operating
        // system it loads comes up as its own A: and reads unit 0 from then on.
        // Booting a disk parked anywhere else therefore loads fine and then
        // runs against whatever happens to be in unit 0, which looks like a
        // hang rather than a mistake.
        //
        // Declaration order is load-bearing, because drop order is its reverse.
        // `disks` first so it drops *last*: it owns every `BootClaim`, and a
        // claim released before the mounts go back would let another session
        // start booting the image while `restore_mount` — which skips every
        // guard by design — publishes a live `ImageFs` over it.  The order out
        // is `busy`, then `remounts` (restore, then end the loan), then the
        // claims: the image is claimed or mounted at every instant, and the
        // drive is in a table at every instant.
        let mut disks: Vec<Option<BootDisk>> = (0..MAX_BOOT_UNITS).map(|_| None).collect();
        let mut remounts = RemountOnDrop { base: self.cpmmount_base(), taken: Vec::new() };
        if let Err(e) = machine.insert(0, bytes, !writable) {
            drop(claim);
            self.send_line(&format!("  {}", self.red(&e))).await?;
            return self.cpm_boot_pause().await;
        }
        disks[0] = Some(BootDisk {
            path: image.to_path_buf(),
            writable,
            _claim: claim,
            remount: None,
        });

        // Everything else mounted comes along, at the slot its drive letter
        // names: B: is slot 1, C: is slot 2, and so on.  What that slot *is* is
        // the board's business — a drive on a floppy controller, a platter on
        // the 88-HDSK — and what the guest calls it is the guest's: its BIOS
        // names what it knows about and refuses the rest, which for stock
        // Altair CP/M means A: to D:.  We present the hardware and let the disk
        // decide, exactly as with everything else on this path.
        let attached = Self::cpm_boot_attach_mounts(
            &mut machine,
            &mut disks,
            writable,
            &mut remounts,
            image,
            &machine_key,
        )
        .await;
        let notes = match attached {
            Ok(n) => n,
            Err(why) => {
                drop(remounts);
                drop(disks);
                self.send_line(&format!("  {}", self.red(&why))).await?;
                return self.cpm_boot_pause().await;
            }
        };
        // Hold every drive we took for as long as the guest runs.  Without
        // this a mount screen elsewhere would happily swap a disk out from
        // under a running Altair, and the change would be invisible to it —
        // the bytes are already in the machine — until the write-back at the
        // end put the old contents over the new file.
        // Only the drives that were really taken from the mount table.  Unit 0
        // is the booted disk and is not a drive anybody else is using, so
        // marking it would refuse a mount change on A: and name a drive nothing
        // is touching.
        let busy = BootDrivesBusy::hold(
            &disks
                .iter()
                .filter_map(|d| d.as_ref().and_then(|d| d.remount))
                .collect::<Vec<_>>(),
        );

        // The virtual modem comes along, when the operator's profile is one a
        // booted machine can have.  A real Altair put its modem on the second
        // port of the 88-2SIO, which is exactly the `altair_2sio2` profile — so
        // comms software running under a booted Altair CP/M finds a UART where
        // it expects one and dials out through us.  `AUX:` and HBIOS cannot
        // come: they are our own BDOS device and RomWBW's firmware, and this
        // guest brings its own of both.
        let access = crate::cpm::resolve_access(&config::get_config().cpm_emu_uart);
        let attach = machine.attach_modem(access);
        // The printer, after the modem for the same reason the modem comes
        // after `set_machine`: the port it claims must not be one this
        // machine's console or modem already answers, and both of those are
        // settled by now.  Off unless `cpm_printer` is on *and* a board is
        // named — two keys, because a port claimed by nobody's printer would
        // still be a port taken away from the guest.
        let printer_cfg = config::get_config();
        let printer_port = crate::cpm::printer::format_for(&printer_cfg.cpm_printer)
            .and(crate::cpm::printer::port_for(&printer_cfg.cpm_printer_port))
            .map(|p| p.data);
        machine.attach_printer(printer_port);
        // The joystick board, last of the three, and gated on its own key for
        // the same reason the printer is: ports `18h`-`1Ch` read `0xFF`
        // unclaimed, and `0xFF` on an analogue axis is a stick jammed
        // off-centre rather than an absence of one -- so a machine whose
        // operator did not ask for a joystick must be left exactly as it was.
        machine.set_joystick(printer_cfg.cpm_joystick);
        let mut modem = CpmModem::new(matches!(attach, ModemAttach::Ports(_, _)));
        // Pass our own credential state down: a dialled menu session must not
        // be more trusted than the session dialling it.
        modem.set_menu_context(
            self.shutdown.clone(),
            self.restart.clone(),
            self.lockouts.clone(),
            // One object, so a dial-out site cannot carry the credential and
            // forget the address, or the address and forget the counters --
            // which is how this hole was reopened twice.
            self.inheritable(),
        );
        // Joins the inbound `CPM@<ip>` pool for as long as the boot lasts, so a
        // booted guest is dialable exactly as an emulator session is.
        // The modem holds it, and keeps the pool told whether it is free.
        if let Some(reg) = cpm_peer_register(modem.enabled()).await {
            modem.join_pool(reg);
        }

        // Read once and used twice — to build the CPU and to say which one the
        // guest got.  Two reads could straddle another session's save and put a
        // notice on the screen that the machine disagrees with.
        // The monitor ROM, if the operator asked for one.  Read here rather than
        // inside the machine so a file that cannot be used is reported on this
        // banner: a disk that needs a monitor and does not get one goes quiet,
        // and quiet is the one outcome that must never be left looking like a
        // bad disk.  A failure does not refuse the boot — the ROM is 2 KB of
        // high memory and most disks neither want nor notice it, so refusing
        // every boot over a missing file would be a worse trade than a warning
        // and a guest that behaves exactly as it did before.
        let rom_setting = config::get_config().cpm_boot_rom.clone();
        let rom_note = match crate::cpm::rom::load(&self.cpmmount_base(), &rom_setting) {
            Ok(Some(image)) => {
                let at = image.chunks.iter().map(|(a, _)| *a).min().unwrap_or(0);
                // The short name: the description repeats the address and
                // says "(needs vdmcuter.hex)" of a file that just loaded, and a
                // C64's 38 columns cut it before the ROM's name.
                let note = crate::cpm::rom::choice_for(&rom_setting)
                    .map(|c| c.short.to_string())
                    .unwrap_or_else(|| rom_setting.clone());
                machine.set_rom(Some(image));
                Some(Ok(format!("Monitor ROM at {at:#06x}: {note}")))
            }
            Ok(None) => None,
            Err(why) => Some(Err(why)),
        };

        let cpu_setting = config::get_config().cpm_cpu.clone();
        let mut cpu = BootMachine::new_cpu_for(&cpu_setting);
        if let Err(e) = machine.boot(&mut cpu, 0) {
            // Everything goes back before the wait, in the order it would drop.
            drop(busy);
            drop(remounts);
            drop(disks);
            self.send_line(&format!("  {}", self.red(&e.to_string()))).await?;
            return self.cpm_boot_pause().await;
        }

        let name = image.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();

        // Offer this guest's screen to the web UI, for as long as it runs.
        //
        // Registered unconditionally, and *after* the boot succeeded so a disk
        // that never started never appears in the list.  Unconditionally
        // because a VDM-1 has no data port and no way to announce itself: the
        // guest paints by storing bytes into its memory, so the only thing we
        // could gate on before the fact is a guess about the disk.  Sampling
        // costs the guest nothing — it is a read of its own RAM through its own
        // MMU — so the honest arrangement is to offer every booted session and
        // tell the viewer which ones have actually driven the card.
        let screen = crate::cpm::screen::register(screen_label(
            &name,
            self.peer_addr,
            self.is_serial,
            self.is_ssh,
            self.serial_port_id,
            self.is_relay,
        ));
        // Logged rather than printed at the session: which screen is which is
        // an operator's question, asked from the browser, and the logs page is
        // where the rest of that kind of answer already lives.  Printing it
        // into the guest's session would put a line about our web UI on the
        // console of a machine that is about to start painting its own.
        glog!("CP/M boot: screen {} is {}", screen.id(), name);
        // Once now, so a page that sees the screen before the first seam is
        // not told "no board" and untick its switch.
        machine.sync_joystick(&screen);

        self.send_line("").await?;
        self.send_line(&format!("  {} {}", self.green("Booted"), self.amber(&name)))
            .await?;
        self.send_line(&format!(
            "  {}",
            self.dim(if writable { "Changes are saved." } else { "Read-only." })
        ))
        .await?;
        // Where this guest's screen went, for the disks that have one.  Said
        // before the guest starts painting, because after that the session is
        // the guest's and anything we print lands in the middle of its display.
        // `drives_vdm` **or** a disk that asks for a monitor: the scan looks for
        // an `OUT C8h` on the disk, and the whole point of a monitor ROM is that
        // the driver is not on the disk -- so DISK11, the one disk that most
        // needs to be told where its screen went, is exactly the one the scan
        // cannot see.  Reported by Ricky 2026-08-23.
        if drives_vdm || needs_rom {
            let webcfg = config::get_config();
            for line in vdm_notice(
                webcfg.web_enabled,
                &crate::serial::primary_local_ip(),
                webcfg.web_port,
            ) {
                self.send_line(&format!("  {}", self.dim(&line))).await?;
            }
        }
        // The monitor ROM, on the same rule as the console below: a guest that
        // was given one, or asked for one and could not have it, is exactly the
        // guest whose silence needs explaining.
        match &rom_note {
            Some(Ok(note)) => {
                let width = if self.terminal_type == TerminalType::Petscii { 38 } else { 76 };
                self.send_line(&format!("  {}", self.dim(&truncate_to_width(note, width))))
                    .await?;
            }
            Some(Err(why)) => {
                self.send_line(&format!("  {}", self.red("No monitor ROM:"))).await?;
                let width = if self.terminal_type == TerminalType::Petscii { 38 } else { 76 };
                self.send_line(&format!("  {}", self.red(&truncate_to_width(why, width))))
                    .await?;
            }
            None => {}
        }
        // The advance warning: this disk asks for a monitor and is not getting
        // one.  Said whether the setting is off or its file could not be loaded,
        // because in both cases what happens next is the disk stopping.
        if needs_rom && !matches!(rom_note, Some(Ok(_))) {
            // Which gap it is, asked of the folder rather than read out of the
            // error text: a message is not an API, and a branch that matched on
            // one would break the next time the wording changed.
            let gap = match &rom_note {
                None => RomGap::NotChosen,
                Some(_) if crate::cpm::rom::missing(&self.cpmmount_base(), &rom_setting) => {
                    RomGap::FileMissing
                }
                Some(_) => RomGap::Unusable,
            };
            for line in monitor_rom_notice(gap) {
                self.send_line(&format!("  {}", self.amber(&line))).await?;
            }
        }
        // Which console the guest has been given.  Said rather than left
        // implicit, because a disk that goes quiet at this point is almost
        // always looking at a console that is not there, and the operator's
        // first question will be "which one did it get?".  Only when it is not
        // the default, so an ordinary Altair boot gains no extra line.
        // What detection concluded, when it was asked. Said even if it landed on
        // the default, because "this disk did not say which machine it wants" is
        // the single most useful thing to know about a disk that then goes quiet.
        if let Some(note) = &detected_note {
            let width = if self.terminal_type == TerminalType::Petscii { 38 } else { 76 };
            self.send_line(&format!("  {}", self.dim(&truncate_to_width(note, width)))).await?;
        }
        // The processor, on the same rule as the console below: only when it is
        // not the default.  A booted guest that decodes an instruction the way
        // the other CPU would looks like a corrupt disk, and this is the line
        // that says otherwise.
        if crate::cpm::cpu::is_8080(&cpu_setting) {
            self.send_line(&format!("  {}", self.dim("CPU: 8080."))).await?;
        }
        if machine_key != crate::cpm::console::DEFAULT_MACHINE {
            let c = machine.console();
            self.send_line(&format!(
                "  {}",
                // 32 columns at its widest ("Console 0x04/0x05 + CUTER ROM."),
                // so it fits 40 -- checked by hand because a runtime `format!`
                // cannot be measured by the source scan.
                self.dim(&format!(
                    "Console {:#04x}/{:#04x}{}.",
                    c.status_port,
                    c.data_port,
                    match c.rom {
                        crate::cpm::console::MonitorRom::Cuter => " + CUTER ROM",
                        crate::cpm::console::MonitorRom::None => "",
                    }
                ))
            ))
            .await?;
        }
        // The other drives, and why any of them is missing.  How many the guest
        // can actually reach is its BIOS's decision — stock Altair CP/M knows
        // four — so this says what the hardware offers, not what will appear.
        if !notes.is_empty() {
            self.send_line(&format!("  {}", self.dim("Also in the drives:"))).await?;
            let width = if self.terminal_type == TerminalType::Petscii { 36 } else { 74 };
            for note in &notes {
                self.send_line(&format!("   {}", self.dim(&truncate_to_width(note, width))))
                    .await?;
            }
            if notes.iter().any(|n| n.contains("empty")) {
                self.send_line(&format!("   {}", self.dim("one looks like a hang: ESC ESC out.")))
                    .await?;
            }
            self.send_line(&format!("  {}", self.dim("The disk's own OS decides how"))).await?;
            self.send_line(&format!("  {}", self.dim("many of them it can use."))).await?;
        }
        match &attach {
            ModemAttach::Ports(status, data) => {
                self.send_line(&format!(
                    "  {}",
                    // 27 columns at its widest ("Modem on ports 0x12/0x13."), so
                    // it fits 40 -- checked by hand because a runtime `format!`
                    // cannot be measured by the source scan.
                    self.dim(&format!("Modem on ports {status:#04x}/{data:#04x}."))
                ))
                .await?;
            }
            // Said rather than logged: an operator who set a modem up and finds
            // it missing needs the reason at the moment they notice.
            ModemAttach::Unavailable(why) => {
                self.send_line(&format!("  {}", self.amber("No modem here:"))).await?;
                self.send_line(&format!("  {}", self.amber(why))).await?;
            }
            ModemAttach::Off => {}
        }
        self.send_line(&format!("  {}", self.dim("Press ESC twice to stop."))).await?;
        self.send_line("").await?;
        self.flush().await?;

        // Free to answer only while the machine runs: the pump takes calls.
        modem.set_answering(true);
        // From here until the disks are written, a stop waits for this session.
        let unsaved = UnsavedBoot::new();
        let result = self.cpm_boot_run(&mut cpu, &mut machine, &mut modem, erase, &screen).await;
        modem.set_answering(false);

        // Save whatever the guest changed, whatever ended the session — a user
        // who pressed ESC still wants their work.
        //
        // Every unit goes back to *its own* file.  The previous version of this
        // loop handled one disk and said, in as many words, that writing every
        // dirty unit to `image` would become a corrupting bug the moment a
        // second drive was added.  This is that moment: `disks[unit]` is the
        // only thing that knows where unit 3 came from, and a unit with no
        // entry is refused rather than guessed at.
        for (unit, bytes) in machine.take_dirty() {
            let Some(disk) = disks.get(unit as usize).and_then(|d| d.as_ref()) else {
                glog!("CP/M boot: unit {} was written but has no file — not saved", unit);
                continue;
            };
            if !disk.writable {
                // Belt and braces: the machine should never mark a read-only
                // disk dirty, so if this fires something above is wrong and
                // the write is the wrong thing to trust.
                glog!(
                    "CP/M boot: unit {} is read-only but reported changes — not saved ({})",
                    unit,
                    disk.path.display()
                );
                continue;
            }
            // Written beside the image and renamed over it, so a failure
            // partway — a full disk, a network transfer_dir, the gateway being
            // killed — leaves the old image intact instead of a half-new file
            // that parses as neither.  The blast radius here is now every
            // mounted disk, not just the one the operator chose to boot.
            if let Err(e) = save_image_atomically(&disk.path, &bytes).await {
                glog!("CP/M boot: could not save {}: {}", disk.path.display(), e);
                // Said on the session too -- it was promised "Changes are
                // saved." -- and held with the printouts, so it is still there
                // to read when the menu would have cleared it.
                let name = disk.path.file_name().unwrap_or_default().to_string_lossy();
                let name = crate::webbrowser::truncate_to_width(&name, 36);
                let lines = [self.red("Changes NOT saved:"), self.amber(&name), self.red("The old disk is unchanged.")];
                self.held_print_notices.extend(lines);
            }
        }

        // Everything goes back now, before the wait for a key below: the guest
        // has gone and its disks are saved, so an operator who walks away from
        // that prompt must not keep other sessions off them.  The order is the
        // one the declarations above explain -- busy marks, then the mounts,
        // then the image claims -- and the drops still cover the paths that
        // never reach here.
        drop(busy);
        drop(remounts);
        drop(disks);
        drop(unsaved);
        // The call and the screen with them: no machine is left to answer the
        // one or paint the other, and a caller would hold a silent line until
        // the key was pressed.
        drop(modem);
        drop(screen);

        self.send_line("").await?;
        self.send_line(&format!("  {}", self.dim("Returned to the gateway."))).await?;
        // The printouts this visit made, named now that the guest no longer
        // owns the screen -- and held there, because the main menu clears it
        // the moment this returns and a line shown for one frame is a line
        // nobody read.
        // The input is drained first: the operator left with ESC ESC, and a
        // third from key repeat -- or anything typed at the guest that it
        // never read -- would answer the keypress at once.  The wait is
        // bounded like every other one after a session, so an abandoned
        // connection still reaches the idle timeout.
        if !self.held_print_notices.is_empty() {
            self.show_held_print_notices().await?;
            self.cpm_boot_pause().await?;
        }
        self.send_line("").await?;
        result
    }

    /// Hold what was just said until a key is pressed, because the main menu
    /// clears the screen the moment a boot session returns.  Bounded by the
    /// idle timeout, so an abandoned connection still ends.
    async fn cpm_boot_pause(&mut self) -> Result<(), std::io::Error> {
        self.send_line("").await?;
        self.send("  Press any key to continue.").await?;
        self.flush().await?;
        self.drain_input().await;
        if self.idle_timeout.is_zero() {
            self.wait_for_key().await?;
        } else if let Ok(r) = tokio::time::timeout(self.idle_timeout, self.wait_for_key()).await {
            r?;
        }
        self.send_line("").await
    }

    /// Drive the booted guest, and close its print job however the visit ends.
    ///
    /// The wrapper is here for the same reason the emulator has one: the loop
    /// leaves by `ESC ESC` or by the user hanging up, and a document that only
    /// survived one of those would be worse than no document. There is no
    /// third, tidy exit on this path — a booted operating system never
    /// "finishes" — so both of them have to work.
    async fn cpm_boot_run(
        &mut self,
        cpu: &mut Cpu,
        machine: &mut BootMachine,
        modem: &mut CpmModem,
        erase: bool,
        screen: &crate::cpm::screen::Screen,
    ) -> Result<(), std::io::Error> {
        let cfg = config::get_config();
        let transfer_dir = cfg.transfer_dir.clone();
        let print_format = crate::cpm::printer::format_for(&cfg.cpm_printer);
        // The board as well as the format: a job on a booted disk has to be
        // built for the *interface* it is coming from, because whether a bare
        // CR ends the line is the board's auto-line-feed switch and not
        // anything the bytes can say.  Resolved the same way the port was
        // claimed above, so the two cannot disagree about which board this is.
        let printer_board = print_format.and(crate::cpm::printer::port_for(&cfg.cpm_printer_port));
        // The auto-line-feed switch: the operator's setting, falling back to
        // whatever was measured for this board.  Resolved here with the rest,
        // so one boot cannot change its mind halfway through a document.
        let print_auto_lf = crate::cpm::printer::auto_lf_for(
            &cfg.cpm_printer_autolf,
            printer_board.map(|b| b.auto_lf).unwrap_or(false),
        );
        let mut spool: Option<crate::cpm::printer::SpoolJob> = None;
        // What the guest actually achieved, reported once when the session ends.
        //
        // Here rather than inside the run loop because that loop has half a
        // dozen exits and this has to cover all of them -- and because the
        // achieved figure is the only way an operator can *check* that a speed
        // setting did what it says. A governor that is quietly not working looks
        // exactly like one that is, right up to the moment somebody plays a
        // game.
        let pace_cycles = cpu.cycle_count();
        let pace_started = std::time::Instant::now();
        let result = self
            .cpm_boot_run_inner(
                cpu,
                machine,
                modem,
                erase,
                &mut spool,
                print_format,
                print_auto_lf,
                &transfer_dir,
                screen,
            )
            .await;
        // Whatever the guest left on the platen is still a print, including
        // what it sent since the last seam: every way out of the loop comes
        // before that seam collects the printer's bytes.
        let last = machine.take_print();
        if !last.is_empty() {
            let job = spool.get_or_insert_with(|| {
                crate::cpm::printer::SpoolJob::with_auto_lf(print_auto_lf)
            });
            for b in last {
                job.push(b);
            }
        }
        // The file is written before anything here can fail, so a hung-up
        // session loses the notice and keeps the document.
        let _ = self.cpm_boot_spool_close(&mut spool, print_format, &transfer_dir).await;
        let secs = pace_started.elapsed().as_secs_f64();
        let cycles = cpu.cycle_count().saturating_sub(pace_cycles);
        if secs > 0.5 && cycles > 0 {
            glog!(
                "CP/M boot: session ran {:.1}s at an effective {:.2} MHz ({} cycles)",
                secs,
                cycles as f64 / secs / 1e6,
                cycles
            );
        }
        result
    }

    /// Write a finished booted-disk print job out; its notice is shown when
    /// the operator leaves the disk.
    ///
    /// The emulator's [`Self::cpmemu_spool_close`] does the work: the two used
    /// to differ only in when they wrote the notice, and now neither writes it
    /// while a guest owns the screen -- a booted disk owns it for the whole
    /// session, so a line injected mid-session landed in whatever it was
    /// drawing.  `None` is the printer switched off, and drops the job.
    async fn cpm_boot_spool_close(
        &mut self,
        spool: &mut Option<crate::cpm::printer::SpoolJob>,
        format: Option<crate::cpm::printer::Format>,
        transfer_dir: &str,
    ) -> Result<(), std::io::Error> {
        let Some(format) = format else {
            spool.take();
            return Ok(());
        };
        self.cpmemu_spool_close(spool, format, transfer_dir).await
    }

    /// The run loop: step the CPU, move console bytes both ways — and printer
    /// bytes out to the spool.
    #[allow(clippy::too_many_arguments)]
    async fn cpm_boot_run_inner(
        &mut self,
        cpu: &mut Cpu,
        machine: &mut BootMachine,
        modem: &mut CpmModem,
        erase: bool,
        spool: &mut Option<crate::cpm::printer::SpoolJob>,
        print_format: Option<crate::cpm::printer::Format>,
        print_auto_lf: bool,
        transfer_dir: &str,
        screen: &crate::cpm::screen::Screen,
    ) -> Result<(), std::io::Error> {
        // The speed governor, if the operator asked for one.  Built here rather
        // than inside the machine on purpose: this limits a *session*, and every
        // live gate in this project drives `BootMachine::step` in a loop
        // hundreds of millions of times -- a governor down there would slow the
        // test suite by the same factor it slows a guest.
        // Read once, here, rather than threaded through eight arguments: both
        // keys are read when a boot starts, and this is where the run begins.
        let (speed_setting, cpu_setting) = {
            let cfg = config::get_config();
            (cfg.cpm_boot_speed.clone(), cfg.cpm_cpu.clone())
        };
        let clock = crate::cpm::speed::mhz_for(&speed_setting, &cpu_setting);
        // The Dazzler's frames are counted in this clock's cycles.
        machine.set_clock_mhz(clock.unwrap_or_else(|| crate::cpm::speed::period_mhz(&cpu_setting)));
        let mut governor = clock
            .map(|mhz| crate::cpm::speed::Governor::new(mhz, cpu.cycle_count(), crate::cpm::speed::now_ms()));
        if let Some(g) = governor.as_ref() {
            glog!("CP/M boot: holding the guest to {:.2} MHz", g.mhz());
        }
        let mut executed: u64 = 0;
        let mut esc = EscPair::default();
        let is_petscii = self.terminal_type == TerminalType::Petscii;
        // Consecutive key-poll seams at which the guest did nothing we could
        // see, and the activity marks used to decide that.
        let mut idle_seams: u32 = 0;
        let mut disk_before = machine.disk_accesses();
        // Set when the guest wrote to its console or its printer since the last
        // key-poll seam.  Checked there rather than where it is set, because
        // output arrives one byte at a time and pacing is decided once per seam.
        let mut printed = false;
        // When the user was last heard from.  A booted operating system has no
        // natural end — it sits at its prompt for ever, which is correct — so
        // the bound on an abandoned session is the operator's idle timeout,
        // exactly as it is for a program parked on a blocking modem read.
        let mut last_key = tokio::time::Instant::now();
        // When the guest's console queue was first seen full -- see `KEY_STALL`.
        let mut keys_full_since: Option<tokio::time::Instant> = None;
        // Only a session on its own socket may hold the client back -- see
        // `key_budget`.
        let socket_backed = self.speaks_telnet();

        loop {
            // `step`, not `execute_instruction`: a blocking console needs the
            // guest to re-run its read rather than be handed a byte that is not
            // there.  See `BootMachine::step`.
            machine.step(cpu);
            executed += 1;

            // Pace the guest to its processor's clock.  Cycles rather than
            // instructions, from `iz80`'s own per-CPU tables, so the rate is as
            // accurate as the instruction mix rather than an average we assumed.
            if let Some(g) = governor.as_mut() {
                if executed.is_multiple_of(SPEED_CHECK_INTERVAL) {
                    if let Some(nap) = g.behind(cpu.cycle_count(), crate::cpm::speed::now_ms()) {
                        tokio::time::sleep(nap).await;
                    }
                }
            }

            if executed.is_multiple_of(KEY_POLL_INTERVAL) {
                // The gateway is stopping: leave now, so the caller saves the
                // disks.  Waiting for the client to hang up instead lost the
                // changes when it did not before the runtime was torn down.
                if self.shutdown.load(Ordering::SeqCst) {
                    return Ok(());
                }
                // Everything the guest printed since the last seam, in one
                // write.  Draining per instruction instead would be a syscall
                // per character — a guest printing a directory listing would
                // make two thousand of them.  A seam is `KEY_POLL_INTERVAL`
                // instructions: about 1 ms unpaced, about 34 ms at 4 MHz and
                // 67 ms at 2 MHz (see `SPEED_CHECK_INTERVAL`), so output comes
                // in batches about that far apart, a terminal's own pace.
                //
                // **The keys below are read first, deliberately.** This write
                // blocks whenever the caller's link is slower than the guest
                // prints, which for a talkative guest on a serial line is
                // always — and a keystroke waiting behind it is one the guest
                // could have acted on a whole buffer earlier.  Reading the
                // keyboard first costs nothing and means `CTRL-C` reaches a
                // runaway `PRINT` loop at the top of the seam that noticed it,
                // rather than after the seam's output has been handed over.
                let mut keys = 0usize;
                // Drain everything waiting rather than one byte per seam, so a
                // pasted command or a file being sent into the guest's console
                // moves at the wire's pace instead of one byte per 20,000
                // instructions.  Bounded so a flood cannot hold the loop here,
                // and, on a socket, by the guest's queue, so a paste longer
                // than it waits rather than being dropped (`key_budget`).
                let budget = key_budget(
                    machine.key_room(),
                    socket_backed,
                    &mut keys_full_since,
                    tokio::time::Instant::now(),
                );
                let mut wire_empty = false;
                while keys < budget {
                    let Some(read) = poll_once(self.session_read_byte()) else {
                        wire_empty = true; // nothing waiting right now
                        break;
                    };
                    let Some(b) = read? else {
                        return Ok(()); // disconnected
                    };
                    keys += 1;
                    // Two ESCs in a row leave, the same gesture the other
                    // emulator uses. A single ESC is passed through, because
                    // plenty of guest software wants it.  `is_esc_key` rather
                    // than a bare 0x1B, so a Commodore's own escape gets a user
                    // out too.  An arrow key starts with ESC and is not a
                    // second press of it -- see `EscPair`.
                    match esc.key(b, is_petscii, tokio::time::Instant::now()) {
                        EscStep::Leave => return Ok(()),
                        EscStep::Hold => continue,
                        EscStep::Release => machine.send_key(0x1B),
                        EscStep::Pass => {}
                    }
                    machine.send_key(boot_key_for_guest(b, is_petscii, erase));
                }
                // Only once everything typed has been read, or the rest of a
                // key still waiting behind a slow write would come too late.
                if wire_empty
                    && esc.time_left(tokio::time::Instant::now()).is_some_and(|left| left.is_zero())
                {
                    return Ok(());
                }
                if keys > 0 {
                    last_key = tokio::time::Instant::now();
                }

                let out = machine.take_output();
                if !out.is_empty() {
                    // The guest is driving a bare serial console, so its
                    // control codes go out as they are — a booted OS brings
                    // whatever terminal handling it has of its own, and
                    // second-guessing it would break the software that gets it
                    // right.
                    //
                    // A Commodore is the exception, and not a cosmetic one:
                    // PETSCII swaps the two cases, so an untranslated banner
                    // arrives as graphics characters. Folding the letters is
                    // the least we can do and leaves everything else untouched.
                    let out: Vec<u8> = if is_petscii {
                        out.iter().map(|&b| ascii_to_petscii_byte(b)).collect()
                    } else {
                        out
                    };
                    let shutdown = self.shutdown.clone();
                    let write = async {
                        self.send_raw(&out).await?;
                        self.flush().await
                    };
                    match write_unless_stopping(&shutdown, write).await {
                        Some(r) => r?,
                        None => return Ok(()),
                    }
                    printed = true;
                }

                // Keystrokes from a browser watching this guest's screen.
                //
                // Through `boot_key_for_guest` exactly like the session's own
                // bytes, so the backspace the operator chose reaches the guest
                // whichever keyboard it came from — two keyboards on one port
                // must not disagree about what DEL means.  PETSCII folding is
                // deliberately *not* applied: a browser sends ASCII whoever the
                // terminal belongs to, and treating it as a Commodore's
                // keyboard because a C64 happens to be watching would mangle it.
                //
                // No `ESC ESC` here, and that is the one thing this path does
                // differently: ending a session somebody else is sitting at is
                // not a keystroke.  A double escape from the browser reaches the
                // guest as two escapes, which is what a guest expects anyway.
                for b in screen.take_keys() {
                    machine.send_key(boot_key_for_guest(b, false, erase));
                }

                // And what the browser is *holding*, which is a different act
                // from typing and so a different call.  Read rather than
                // drained: a direction stays pushed until the hand moves, so
                // handing the board the whole set once per seam is both the
                // cheapest and the only correct shape -- the port read itself
                // must not reach for a lock tens of thousands of times a
                // second.
                //
                // Unconditional because it is one atomic load when nothing is
                // held -- and that is true of both halves, which is worth
                // saying because it was not at first: `Screen::joystick`
                // returns on the mask before reading a clock, and
                // `set_joystick_held` reads one only if the machine has a
                // board. The same bargain as `publish_screen`.  It also tells
                // the screen whether there is a board at all (one relaxed
                // store), which is what lets the page refuse the joystick
                // on a machine without one.
                machine.sync_joystick(screen);

                // The screens, at the same seam and to whoever has them
                // open in the browser.  A no-op — one atomic swap — unless a
                // viewer polled since the last one, so a guest nobody is
                // watching runs exactly as it did before this existed.
                //
                // It has to be here rather than anywhere the guest "prints",
                // because a memory-mapped card has no such moment: the picture
                // is a property of the guest's RAM at an instant, and the seam
                // is the only instant we own.
                machine.publish_screen(screen);

                // The printer, at the same seam and by the same reasoning — but
                // to a spool rather than to the wire, and with no PETSCII
                // folding: this is going into a document for a person on a
                // modern machine, not onto a Commodore's screen.
                let printed_bytes = machine.take_print();
                if !printed_bytes.is_empty() {
                    printed = true; // a long report is not an abandoned session
                    let job = spool.get_or_insert_with(|| {
                        crate::cpm::printer::SpoolJob::with_auto_lf(print_auto_lf)
                    });
                    for b in printed_bytes {
                        job.push(b);
                    }
                    if job.is_full() {
                        self.cpm_boot_spool_close(spool, print_format, transfer_dir)
                            .await?;
                    }
                }
                // A booted disk has no "returned to the prompt" for us to see —
                // its operating system *is* the session — so silence is the only
                // end-of-job signal there is on this path.
                if spool.as_ref().is_some_and(|j| j.idle_expired()) {
                    self.cpm_boot_spool_close(spool, print_format, transfer_dir)
                        .await?;
                }


                // Service the modem at the same seam: this is where the guest's
                // synchronous UART rings cross into async I/O.
                let mut modem_moved = false;
                if modem.enabled() {
                    // Pick up an inbound `CPM@<ip>` call when idle, so the guest
                    // can answer one exactly as an emulator session can.
                    if modem.can_answer() {
                        if let Some(call) = crate::serial::take_cpm_call_request() {
                            modem.accept_incoming(call);
                        }
                    }
                    let tx = machine.modem().drain_tx();
                    let guest_has_rx = machine.modem().rx_len() > 0;
                    let free = machine.modem().rx_free();
                    modem_moved = !tx.is_empty();
                    let rx = modem.service(tx, free, guest_has_rx).await;
                    if !rx.is_empty() {
                        machine.modem().queue_rx(&rx);
                        modem_moved = true;
                    }
                    // Reflect carrier (DCD) into the status the guest polls.
                    machine.modem().set_carrier(modem.carrier_asserted());
                }

                // Pacing an *unpaced* guest.  A guest sitting at its prompt polls
                // the console status register as fast as we will let it, and
                // with no speed limit an idle booted session costs a large
                // fraction of a core — the same trap the emulator fell into at
                // 161% CPU.  Only demonstrably idle seams are napped: a
                // keystroke, a printed byte, a modem byte or a disk command or
                // data byte resets the count -- not a status or position poll,
                // or a guest spinning on an empty drive never looked idle (see
                // `Controller::is_status_poll`).
                //
                // **Never under a speed limit.**  "Idle" here means no console,
                // printer, modem or disk traffic -- which is also every Dazzler
                // game and demo, busy the whole time.  Each nap was written off
                // as arrears, so after the first few hundred seams such a guest
                // lost 8 ms of every ~34 and settled near 3.2 MHz at a 4 MHz
                // setting: GDEMO measured 3.25 over six minutes, SPACEWAR 1.83 at
                // 2.  With the governor holding the clock the nap saves nothing
                // -- the guest already sleeps most of the time; measured on a
                // release build at the `A>` prompt, 6.2% of a core without the
                // nap against 7.3% with it -- so it only ever cost the guest its
                // speed.  Skipped, both read exactly 4.00 MHz.
                let disk_now = machine.disk_accesses();
                if keys > 0 || printed || modem_moved || disk_now != disk_before {
                    idle_seams = 0;
                    // A guest that is printing, loading or moving modem bytes
                    // is not an abandoned session, so the idle clock is held
                    // off.  This matches the emulator, where the timeout is
                    // enforced at a *console read* — a program in the middle of
                    // its work is never cut off, only one waiting for a person
                    // who is not there.
                    last_key = tokio::time::Instant::now();
                } else if governor.is_none() || machine.stopped_for_good(cpu) {
                    // A guest that has stopped for good is napped under a
                    // governor too: its clock no longer moves, so the governor
                    // never sleeps and the loop held a core until the user left.
                    // No clock to fall behind, so nothing to forget after the
                    // nap -- the governor's own `MAX_ARREARS` drops any other
                    // stall when there is one.
                    idle_seams = idle_seams.saturating_add(1);
                    if let Some(nap) = idle_nap(idle_seams) {
                        tokio::time::sleep(nap).await;
                    }
                }
                disk_before = disk_now;
                printed = false;

                // An abandoned session.  There is no instruction ceiling here
                // on purpose: in the emulator it bounds one transient program
                // and hands the user back their `A>`, but a booted operating
                // system *is* the session and running indefinitely is what it
                // is supposed to do.  At 2000 M-instructions the ceiling would
                // have stopped every booted disk after about forty seconds of
                // sitting at its own prompt.  What actually needs bounding is a
                // user who has gone away, and that is what the idle timeout is.
                if !self.idle_timeout.is_zero() && last_key.elapsed() >= self.idle_timeout {
                    glog!("CP/M boot: session idle timeout with a disk booted");
                    return Ok(());
                }
            }

            if executed.is_multiple_of(YIELD_INTERVAL) {
                tokio::task::yield_now().await;
                // A guest waiting on a disk that is not turning is a bug in
                // our controller, not in the disk — say so rather than let it
                // look like a runaway program, which is a mistake this project
                // has already made once.
                if machine.stuck_polls() > 1_000_000 {
                    // Held with the other notices: this visit is over, and the
                    // main menu clears a line said here before it can be read.
                    let lines =
                        [self.red("Stopped: the guest is waiting for a"), self.red("sector that never arrives.")];
                    self.held_print_notices.extend(lines);
                    glog!("CP/M boot: controller stalled — the disk is not advancing");
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **A drive is lent before its image is read, and given straight back
    /// if no guest gets it.**  Read first, a record written through the
    /// still-published mount between the read and the loan was lost when the
    /// guest's write-back put the old bytes over it.  Nothing here drives a
    /// whole boot, so the order is read from the source, bounded to the
    /// function that does it.
    #[test]
    fn test_a_drive_is_lent_before_its_image_is_read() {
        let src = include_str!("cpm_boot_ui.rs").replace("\r\n", "\n");
        let src = &src[..src.find("#[cfg(test)]\nmod tests").expect("the test module")];
        let at = src.find("fn cpm_boot_attach_mounts(").expect("the function");
        let end = at + src[at..].find("\n    }\n").expect("its end");
        let body = &src[at..end];
        let claim = body.find("BootClaim::take(&step.path)").expect("the claim");
        let rest = &body[claim..];
        let lend = rest.find("let lent = registry::lend_for_boot(step.unit);").expect("the loan");
        let wait = rest.find("drop(m.fs.lock());").expect("an in-flight write waited out");
        let read = rest.find("tokio::fs::read(&step.path)").expect("the read, off the runtime");
        let insert = rest.find("machine.insert(step.unit").expect("the insert");
        assert!(lend < wait && wait < read && read < insert, "lent, waited, read, inserted -- in that order");
        // Both failures give the drive back.
        let after_read = &rest[read..insert];
        assert!(after_read.contains("give_back(step.unit, lent, &mut remounts.taken);"), "a failed read keeps the loan");
        let after_insert = &rest[insert..];
        let insert_err = &after_insert[..after_insert.find("continue;").expect("the insert's error arm")];
        assert!(insert_err.contains("give_back(step.unit, lent, &mut remounts.taken);"), "a failed insert keeps the loan");
    }

    /// `give_back` puts the very mount back, ends the loan, and drops the
    /// drive from the end-of-session remount list; with nothing lent it does
    /// nothing.
    #[test]
    fn test_give_back_returns_a_lent_drive_whole() {
        use crate::cpm::image::registry;
        let _cfg = crate::config::CONFIG_TEST_LOCK.blocking_lock();
        let _g = registry::tests_lock();
        registry::clear_all();
        let _ = registry::end_boot_loan(3);
        registry::mount_exclusive(3, registry::test_mount("work.dsk"), false).expect("mounted");
        let lent = registry::lend_for_boot(3);
        assert!(lent.is_some());
        let mut taken = vec![(3u8, "work.dsk".to_string()), (4u8, "other.dsk".to_string())];
        give_back(3, lent, &mut taken);
        assert_eq!(registry::get(3).map(|m| m.filename), Some("work.dsk".to_string()), "back on its drive");
        assert!(registry::boot_loans().iter().all(|(d, _)| *d != 3), "the loan is over");
        assert_eq!(taken, vec![(4u8, "other.dsk".to_string())], "and not remounted again at the end");
        give_back(5, None, &mut taken);
        assert_eq!(taken.len(), 1);
        registry::clear_all();
    }

    /// One whole visit to a booted disk, driven as a caller drives it.
    ///
    /// `image` is written as `boot.dsk` and booted with the printer on; `typist`
    /// plays the user, and is dropped when the visit ends.  Returns what the
    /// caller saw, the printed documents, and how long the visit took.
    fn visit<F>(
        name: &str,
        image: &[u8],
        idle: std::time::Duration,
        prepare: impl FnOnce(&std::path::Path),
        typist: F,
    ) -> (String, String, std::time::Duration)
    where
        F: AsyncFnOnce(&mut tokio::io::WriteHalf<tokio::io::DuplexStream>),
    {
        use tokio::io::AsyncReadExt;
        let _cfg = crate::config::CONFIG_TEST_LOCK.blocking_lock();
        let _g = crate::cpm::image::registry::tests_lock();
        crate::cpm::image::registry::tests_reset();
        let dir = std::env::temp_dir().join(format!("egw_boot_visit_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("CPM").join(crate::cpm::image::IMAGES_DIR)).unwrap();
        let transfer_dir = dir.to_string_lossy().to_string();
        let saved = crate::config::swap_config_for_test(Some(crate::config::Config {
            transfer_dir: transfer_dir.clone(),
            cpm_emu_uart: "off".to_string(),
            ..Default::default()
        }));
        let base = crate::cpm::layout::cpm_dir(&transfer_dir);
        let path = crate::cpm::image::images_dir(&base).join("boot.dsk");
        std::fs::write(&path, image).unwrap();
        prepare(&base);

        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let (seen, took) = rt.block_on(async {
            let (mut session, peer) =
                crate::telnet::tests::make_test_session_with_peer(TerminalType::Ansi);
            session.idle_timeout = idle;
            let (mut rd, mut wr) = tokio::io::split(peer);
            let collector = tokio::spawn(async move {
                let mut out = Vec::new();
                let _ = rd.read_to_end(&mut out).await;
                String::from_utf8_lossy(&out).into_owned()
            });
            let started = std::time::Instant::now();
            let took = {
                let user = async {
                    typist(&mut wr).await;
                    std::future::pending::<()>().await
                };
                let visit = tokio::time::timeout(
                    std::time::Duration::from_secs(60),
                    session.cpm_boot_session(&path, true, true),
                );
                tokio::select! {
                    r = visit => r.expect("the visit never ended").expect("the visit failed"),
                    _ = user => unreachable!(),
                }
                started.elapsed()
            };
            drop(session);
            drop(wr);
            (collector.await.unwrap(), took)
        });
        let mut printed = String::new();
        if let Ok(rd) = std::fs::read_dir(dir.join(crate::cpm::printer::SPOOL_DIR)) {
            for e in rd.flatten() {
                printed.push_str(&std::fs::read_to_string(e.path()).unwrap_or_default());
            }
        }
        crate::config::swap_config_for_test(saved);
        crate::cpm::image::registry::tests_reset();
        let _ = std::fs::remove_dir_all(&dir);
        (seen, printed, took)
    }

    /// Type `bytes`.  An error is the visit having ended, which its own test
    /// judges.
    async fn send(w: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>, bytes: &[u8]) {
        use tokio::io::AsyncWriteExt;
        let _ = w.write_all(bytes).await;
    }

    /// Press the space bar until the visit ends.
    async fn any_key(w: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>) {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            send(w, b" ").await;
        }
    }

    /// `LXI SP` and a jump to itself: a guest that runs and does nothing.
    const SPIN: &[u8] = &[0x31, 0x00, 0xDF, 0xC3, 0x03, 0x00];

    /// Prints `HELLO` on the Altair line printer (port 03h), then spins.
    const HELLO: &[u8] = &[
        0x31, 0x00, 0xDF, 0x3E, b'H', 0xD3, 0x03, 0x3E, b'E', 0xD3, 0x03, 0x3E, b'L', 0xD3, 0x03,
        0x3E, b'L', 0xD3, 0x03, 0x3E, b'O', 0xD3, 0x03, 0xC3, 0x17, 0x00,
    ];

    /// What the guest printed since the last seam is in the document.  The two
    /// ESCs are waiting before it starts, so the visit ends at the very first
    /// seam, ahead of the point where the pump collects the printer's bytes.
    #[test]
    fn test_the_last_bytes_printed_are_not_lost_on_leaving() {
        let image = crate::cpm::boot::tests::image_running(HELLO);
        let (seen, printed, _) =
            visit("tail", &image, std::time::Duration::ZERO, |_| {}, async |w| {
                // The third byte settles the pair at once.
                send(w, b"\x1b\x1b ").await;
                any_key(w).await;
            });
        assert!(printed.contains("HELLO"), "the document lost its end: {printed:?}\n{seen}");
    }

    /// A guest that prints and does nothing else is not an idle session.  It
    /// prints a character about every 16,000 instructions; the idle timeout is
    /// one second and the user leaves after four.
    #[test]
    fn test_printing_holds_off_the_idle_timeout() {
        let program = [
            0x31, 0x00, 0xDF, // LXI SP,DF00
            0x3E, b'A', 0xD3, 0x03, // MVI A,'A' / OUT 3
            0x01, 0x00, 0x10, // LXI B,1000h
            0x0B, 0x78, 0xB1, 0xC2, 0x0A, 0x00, // DCX B / MOV A,B / ORA C / JNZ 000A
            0xC3, 0x03, 0x00, // JMP 0003
        ];
        let image = crate::cpm::boot::tests::image_running(&program);
        let (seen, printed, took) =
            visit("idle", &image, std::time::Duration::from_secs(1), |_| {}, async |w| {
                tokio::time::sleep(std::time::Duration::from_secs(4)).await;
                send(w, b"\x1b\x1b").await;
                any_key(w).await;
            });
        assert!(printed.contains("AAA"), "the guest never printed: {seen}");
        assert!(took >= std::time::Duration::from_millis(3900), "cut off after {took:?} while printing");
    }

    /// ESC and then an arrow key stays in the guest; ESC twice still leaves.
    #[test]
    fn test_an_arrow_key_after_esc_does_not_end_the_boot() {
        let image = crate::cpm::boot::tests::image_running(SPIN);
        let (_, _, took) = visit("arrow", &image, std::time::Duration::ZERO, |_| {}, async |w| {
            send(w, b"\x1b").await;
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            send(w, b"\x1b[A").await;
            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
            send(w, b"\x1b\x1b").await;
        });
        assert!(took >= std::time::Duration::from_millis(1900), "the arrow key ended the visit after {took:?}");
    }

    /// A disk with no boot program, booted because it was named: the warning
    /// and the reason are held on the screen, and a key goes back to the menu.
    #[test]
    fn test_a_named_disk_that_cannot_start_says_so_and_waits() {
        let blank = vec![0u8; crate::cpm::boot::tests::bootable_image().len()];
        let (seen, _, _) = visit("dud", &blank, std::time::Duration::ZERO, |_| {}, any_key);
        assert!(seen.contains("not known to"), "no warning: {seen}");
        assert!(seen.contains("no boot sector"), "no reason: {seen}");
        assert!(seen.contains("Press any key"), "the menu would clear it unread: {seen}");
    }

    /// The drives come back when the guest has gone, not when somebody presses
    /// a key at the printout notice.
    #[test]
    fn test_lent_drives_come_back_before_the_wait_for_a_key() {
        use crate::cpm::image::registry;
        let image = crate::cpm::boot::tests::image_running(HELLO);
        let back = std::cell::Cell::new(false);
        let mount = |base: &std::path::Path| {
            let blank =
                crate::cpm::image::format::by_token("altair8").unwrap().blank_image().unwrap();
            std::fs::write(crate::cpm::image::images_dir(base).join("altair8_b.dsk"), blank).unwrap();
            crate::cpm::image::mount_image(base, 1, "altair8_b.dsk").expect("mounted on B:");
        };
        visit("lent", &image, std::time::Duration::ZERO, mount, async |w| {
            for _ in 0..200 {
                if registry::is_lent(1) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            assert!(registry::is_lent(1), "the boot never borrowed the drive");
            send(w, b"\x1b\x1b").await;
            for _ in 0..500 {
                if !registry::is_lent(1) && registry::get(1).is_some() {
                    back.set(true);
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            any_key(w).await;
        });
        assert!(back.get(), "the drive was still lent while the notice waited for a key");
    }

    /// A linked image is saved into the file it links to.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_saving_a_linked_image_writes_the_real_file() {
        let dir = std::env::temp_dir().join(format!("egw_boot_link_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("elsewhere")).unwrap();
        let real = dir.join("elsewhere").join("work.dsk");
        let link = dir.join("work.dsk");
        std::fs::write(&real, b"old").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        save_image_atomically(&link, b"new").await.unwrap();
        assert_eq!(std::fs::read(&real).unwrap(), b"new", "the real file kept its old contents");
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink(), "the link was replaced");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// **A full console queue holds the client back, until the guest is
    /// plainly not reading.**  Past 4 KB a paste used to be dropped; now the
    /// pump stops reading while the queue is full -- but not for ever, or a
    /// wedged guest would leave `ESC ESC` unread in the socket.
    #[test]
    fn test_a_full_console_queue_pauses_reading_until_it_is_a_wedge() {
        let t0 = tokio::time::Instant::now();
        let mut full_since = None;
        assert!(may_read_keys(10, &mut full_since, t0), "room means read");
        assert!(!may_read_keys(0, &mut full_since, t0), "full means wait, not drop");
        assert!(!may_read_keys(0, &mut full_since, t0 + KEY_STALL / 2), "still waiting");
        assert!(may_read_keys(0, &mut full_since, t0 + KEY_STALL), "a wedge reads again");
        // A guest that drains a byte resets the clock, so a slow reader is
        // backpressure and never a wedge.
        assert!(may_read_keys(1, &mut full_since, t0 + KEY_STALL));
        assert!(!may_read_keys(0, &mut full_since, t0 + KEY_STALL * 2));

    }

    /// **Only a socket may be held back.**  On a socket the budget is the
    /// queue's room, nothing while waiting, and the full rate once wedged.  A
    /// pipe-backed session (serial, relay, SSH) always reads at the full rate:
    /// holding its pipe full deadlocks the modem's one-thread online loop and
    /// drops the call.
    #[test]
    fn test_only_a_socket_session_applies_paste_backpressure() {
        let t0 = tokio::time::Instant::now();
        let mut since = None;
        assert_eq!(key_budget(10, true, &mut since, t0), 10, "room bounds a socket");
        assert_eq!(key_budget(4096, true, &mut since, t0), 256, "and so does the cap");
        assert_eq!(key_budget(0, true, &mut since, t0), 0, "full means wait");
        assert_eq!(key_budget(0, true, &mut since, t0 + KEY_STALL), 256, "a wedge drains");

        let mut since = None;
        for room in [0, 10, 4096] {
            assert_eq!(key_budget(room, false, &mut since, t0), 256, "a pipe never waits (room {room})");
        }
        assert_eq!(since, None, "and starts no stall clock");

        // The pump feeds it the session's real transport, not a constant.
        let src = include_str!("cpm_boot_ui.rs").replace("\r\n", "\n");
        let src = &src[..src.find("#[cfg(test)]\nmod tests").expect("the test module")];
        assert!(src.contains("let socket_backed = self.speaks_telnet();"), "the transport is not what decides");
        assert!(src.contains("key_budget(\n                    machine.key_room(),\n                    socket_backed,"), "the pump does not use key_budget");
    }

    /// **A booted visit's printouts are named where they can be read.**  The
    /// guest owns the screen until the operator leaves, so the `[printed ...]`
    /// lines are held until then -- and the main menu clears the screen the
    /// moment `cpm_boot_session` returns, so they must come after "Returned
    /// to the gateway." and before a key is waited for.  Shown inside the run
    /// wrapper instead, they lasted one frame.  Nothing here drives a whole
    /// boot session, so the order is read from the source.
    #[test]
    fn test_a_booted_printout_is_named_behind_a_keypress() {
        let src = include_str!("cpm_boot_ui.rs").replace("\r\n", "\n");
        let src = &src[..src.find("#[cfg(test)]\nmod tests").expect("the test module")];
        let body = |name: &str| -> &str {
            let at = src.find(&format!("async fn {name}(")).unwrap_or_else(|| panic!("{name}"));
            let end = at + 1 + src[at + 1..].find("\n    }\n").expect("fn end");
            &src[at..end]
        };
        let session = body("cpm_boot_session");
        let back = session.find("Returned to the gateway.").expect("the parting line");
        let show = session.find("self.show_held_print_notices()").expect("the notices are never shown");
        assert!(session[show..].contains("self.cpm_boot_pause()"), "no key is waited for");
        let pause = body("cpm_boot_pause");
        let drain = pause.find("self.drain_input()").expect("stale input is not drained");
        let key = pause.find("self.wait_for_key()").expect("no key is waited for");
        assert!(back < show && drain < key, "parting line, notices, drain, then a key");
        assert!(
            pause[drain..].contains("tokio::time::timeout(self.idle_timeout, self.wait_for_key())"),
            "the keypress is not bounded by the idle timeout"
        );
        assert!(
            !body("cpm_boot_run").contains("show_held_print_notices"),
            "shown inside the run, the main menu wipes them"
        );
    }

    /// **A guest under a speed limit is never idle-napped.**  The pump calls a
    /// seam idle when no console, printer, modem or disk byte moved -- which is
    /// also every Dazzler game and demo -- and wrote each nap off as arrears,
    /// so a 4 MHz guest settled near 3.2 (GDEMO measured 3.25 over six minutes,
    /// SPACEWAR 1.83 at a 2 MHz setting).  The nap is for an unpaced guest, or
    /// one that has stopped for good (`stopped_for_good`, tested on its own),
    /// and nothing in the pump rebases the governor any more: dropping a stall
    /// is `Governor::behind`'s job.  The loop (`cpm_boot_run_inner`) needs a
    /// live session to drive, so the rule is read from its source.
    #[test]
    fn test_a_paced_guest_is_never_idle_napped() {
        let src = include_str!("cpm_boot_ui.rs").replace("\r\n", "\n");
        let src = &src[..src.find("#[cfg(test)]\nmod tests").expect("the test module")];
        let at = src.find("async fn cpm_boot_run_inner(").expect("the pump loop");
        let end = at + 1 + src[at + 1..].find("\n    }\n").expect("fn end");
        let run = &src[at..end];
        let nap = run.find("idle_nap(idle_seams)").expect("the idle nap");
        let gate_text = "} else if governor.is_none() || machine.stopped_for_good(cpu) {";
        let gate = run[..nap].rfind(gate_text).expect("the nap is not gated on the governor");
        assert!(!run[gate + gate_text.len()..nap].contains('}'), "the governor gate does not enclose the nap");
        assert!(!run.contains(".rebase("), "the pump rebases the governor again");
        assert_eq!(run.matches("idle_nap(").count(), 1, "a second, ungated nap");
    }

    /// **A stop waits for a booted disk to be written, and not for ever.**
    /// Nothing waited before: the runtime was dropped half a second after the
    /// goodbye, and a save still going was dropped with it.
    #[tokio::test]
    async fn test_a_stop_waits_for_booted_disks() {
        // Other tests may boot disks at the same time, so this measures its own.
        let boot = UnsavedBoot::new();
        assert!(!wait_for_boot_saves(std::time::Duration::from_millis(60)).await, "it did not wait for this one");
        let saving = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            drop(boot);
        });
        let started = std::time::Instant::now();
        assert!(wait_for_boot_saves(std::time::Duration::from_secs(10)).await, "the save finished and it still waited");
        assert!(started.elapsed() >= std::time::Duration::from_millis(250), "it did not wait for the save");
        saving.await.unwrap();
    }

    /// **A caller that has stopped reading does not hold the disks past a
    /// stop.**  The write is parked in a full pipe, as it is behind a suspended
    /// telnet window; the stop must end it.
    #[tokio::test]
    async fn test_a_stop_ends_a_write_nobody_reads() {
        use tokio::io::AsyncWriteExt;
        let (mut near, _far) = tokio::io::duplex(16);
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            flag.store(true, Ordering::SeqCst);
        });
        let ended = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            write_unless_stopping(&shutdown, near.write_all(&[b'x'; 64])),
        )
        .await
        .expect("the write outlived the stop");
        assert!(ended.is_none(), "a stop is not a finished write");
        // And a write that is read finishes, stop or no stop.
        let (mut near, _far) = tokio::io::duplex(128);
        let done = write_unless_stopping(&shutdown, near.write_all(b"ok")).await;
        assert!(matches!(done, Some(Ok(()))), "a write that could finish was dropped");
    }

    /// **The session counts as unsaved from before its guest runs until every
    /// disk is written**, and the pump's own write is the one a stop can end.
    /// Read from the source, since nothing here drives a whole boot.
    #[test]
    fn test_the_boot_session_is_counted_until_its_disks_are_saved() {
        let src = include_str!("cpm_boot_ui.rs").replace("\r\n", "\n");
        let src = &src[..src.find("#[cfg(test)]\nmod tests").expect("the test module")];
        let body = |sig: &str| {
            let at = src.find(sig).expect("the function");
            let end = at + 1 + src[at + 1..].find("\n    }\n").expect("fn end");
            &src[at..end]
        };
        let session = body("async fn cpm_boot_session(");
        let at = |what: &str| session.find(what).unwrap_or_else(|| panic!("{what} is gone"));
        let counted = at("let unsaved = UnsavedBoot::new();");
        assert!(counted < at("self.cpm_boot_run("), "counted too late");
        assert!(at("save_image_atomically(") < at("drop(unsaved);"), "let go before the disks were written");
        let run = body("async fn cpm_boot_run_inner(");
        assert_eq!(run.matches("send_raw(").count(), 1, "a second write a stop cannot end");
        assert!(run.contains("write_unless_stopping(&shutdown, write)"), "the pump's write ignores a stop");
        let main = include_str!("../main.rs").replace("\r\n", "\n");
        let wait = main.find("telnet::wait_for_boot_saves(telnet::BOOT_SAVE_WAIT).await;").expect("the stop does not wait");
        assert!(wait < main.find("            drop(runtime);\n").expect("the runtime's end"), "it waits after dropping the sessions");
    }

    /// **A screen knows whether its joystick board is fitted from the moment
    /// it is offered.**  The web page can read the screen as soon as it is
    /// registered; the pump seam syncs it only once the guest is running, and
    /// a page that asked first was told "no board" and unticked its switch.
    /// So the sync comes after `register` and before the session next yields.
    #[test]
    fn test_a_registered_screen_is_told_its_board_before_any_await() {
        let src = include_str!("cpm_boot_ui.rs").replace("\r\n", "\n");
        let src = &src[..src.find("#[cfg(test)]\nmod tests").expect("the test module")];
        let at = src.find("async fn cpm_boot_session(").expect("cpm_boot_session");
        let end = at + 1 + src[at + 1..].find("\n    }\n").expect("fn end");
        let session = &src[at..end];
        let reg = session.find("crate::cpm::screen::register(").expect("the screen is never registered");
        let after = &session[reg..];
        let sync = after.find("machine.sync_joystick(&screen);").expect("the screen is not synced at registration");
        let yields = after.find(".await").expect("the session never yields");
        assert!(sync < yields, "a page can see the screen before it is told about the board");
    }

    /// **The monitor-ROM warning fits a C64 and says what to do about it.**
    ///
    /// Drawn for the operator whose disk is about to print one line and stop,
    /// which is the worst place for a wrapped line — and the two branches must
    /// not give the same advice, because "go and choose a setting" is wrong for
    /// somebody who already chose one and has a file that will not load.
    #[test]
    fn test_the_monitor_rom_warning_fits_and_advises() {
        use super::RomGap::*;
        for bad in [NotChosen, FileMissing, Unusable] {
            let lines = monitor_rom_notice(bad);
            for line in &lines {
                assert!(line.chars().count() <= 38, "{line:?} does not fit a PETSCII screen");
            }
            let all = lines.join(" ");
            assert!(all.contains("monitor ROM"), "it must name what is missing: {all}");
            assert!(all.contains("stop"), "and what happens next: {all}");
        }
        // **Three states, three different actions.**  Collapsing "never
        // downloaded" into "will not load" told an operator on a fresh install
        // to fix a file that did not exist -- reported from the Pi.
        let advice = |g| monitor_rom_notice(g).last().cloned().unwrap();
        let (none, absent, bad) = (advice(NotChosen), advice(FileMissing), advice(Unusable));
        assert_ne!(none, absent);
        assert_ne!(absent, bad);
        assert_ne!(none, bad);
        assert!(none.contains("Set"), "with none chosen, say to choose: {none}");
        assert!(
            absent.contains("Fetch"),
            "a file that was never downloaded needs fetching, not fixing: {absent}"
        );
        assert!(!absent.contains("Fix"), "nothing to fix -- it is not there: {absent}");
        assert!(bad.contains("Fix") || bad.contains("replace"), "a bad file: {bad}");
    }

    /// A VDM-1 disk is told where its screen went, and told the truth when
    /// there is nowhere for it to go — the same say-why rule the rest of this
    /// boot path follows, and the case that actually matters, because the web
    /// UI is **off by default**.
    #[test]
    fn test_a_vdm_disk_is_told_where_its_screen_is() {
        let on = vdm_notice(true, "192.168.1.178", 8080);
        assert!(on.iter().any(|l| l.contains("http://192.168.1.178:8080/vdm")));

        let off = vdm_notice(false, "192.168.1.178", 8080);
        assert!(!off.iter().any(|l| l.contains("http://")), "no address that shows nothing");
        assert!(off.iter().any(|l| l.contains("off")), "say why: {off:?}");

        // 40 columns with the two-space indent these are printed under, which
        // the URL line is the only real candidate to overrun.
        for line in on.iter().chain(off.iter()) {
            assert!(line.chars().count() <= 38, "{line:?} does not fit a PETSCII screen");
        }
    }

    /// The screen list names the image and where the typist is, because the
    /// person picking a screen in the browser is not necessarily the person at
    /// the keyboard.
    #[test]
    fn test_a_screen_is_named_for_its_image_and_its_caller() {
        use crate::config::SerialPortId;
        let ip: std::net::IpAddr = "10.0.0.9".parse().unwrap();

        assert_eq!(
            screen_label("TDISK04.DSK", Some(ip), false, false, None, false),
            "TDISK04.DSK — telnet 10.0.0.9"
        );
        assert_eq!(
            screen_label("TDISK04.DSK", Some(ip), false, true, None, false),
            "TDISK04.DSK — SSH 10.0.0.9"
        );
        assert_eq!(
            screen_label("TDISK04.DSK", None, true, false, Some(SerialPortId::B), false),
            "TDISK04.DSK — serial port B"
        );
        // A relay session behaves like a serial caller and arrives over IP, so
        // it has a peer and no local port.  Naming the slave's address is the
        // most useful thing there is.
        assert_eq!(
            screen_label("TDISK04.DSK", Some(ip), true, false, None, true),
            "TDISK04.DSK — relay 10.0.0.9"
        );
        // **And the same shape that is NOT a relay.**  A menu session dialled
        // with `ATDT ethernetgateway` inherits its dialler's address, so it is
        // serial, has no port and has a peer -- exactly the relay test -- but
        // `new_cpm_menu` clears `is_relay` so the caller is not labelled a
        // slave.  Reading the address instead of the flag called it a relay
        // here while Troubleshooting called it something else.
        assert_eq!(
            screen_label("TDISK04.DSK", Some(ip), true, false, None, false),
            "TDISK04.DSK — dialled from 10.0.0.9"
        );
        // Nothing known about the caller still produces a usable name rather
        // than a dangling separator.
        assert_eq!(screen_label("A.DSK", None, false, false, None, false), "A.DSK — telnet");
    }

    /// One session per image, and the claim comes back however the session
    /// ends — a claim leaked by an error path could never be booted again
    /// without restarting the gateway.
    #[test]
    fn test_an_image_can_only_be_booted_once_at_a_time() {
        // The claim set lives in the process-global registry, and every test
        // that resets the registry wipes it — so these must serialise with
        // them.  Without this they pass alone and fail about one run in ten
        // beside `test_a_booted_image_cannot_be_mounted`, which is the profile
        // of a flake that reaches CI and gets re-run away.
        let _g = crate::cpm::image::registry::tests_lock();
        let p = std::path::Path::new("/tmp/egw_boot_claim_test.dsk");
        let first = BootClaim::take(p).expect("first claim");
        assert!(BootClaim::take(p).is_none(), "a second session must be refused");
        drop(first);
        assert!(BootClaim::take(p).is_some(), "the claim returns when the session ends");
    }

    /// Different images do not block each other.
    #[test]
    fn test_two_different_images_can_run_together() {
        // The claim set lives in the process-global registry, and every test
        // that resets the registry wipes it — so these must serialise with
        // them.  Without this they pass alone and fail about one run in ten
        // beside `test_a_booted_image_cannot_be_mounted`, which is the profile
        // of a flake that reaches CI and gets re-run away.
        let _g = crate::cpm::image::registry::tests_lock();
        let a = BootClaim::take(std::path::Path::new("/tmp/egw_boot_a.dsk")).unwrap();
        let b = BootClaim::take(std::path::Path::new("/tmp/egw_boot_b.dsk"));
        assert!(b.is_some(), "separate images are independent");
        drop(a);
    }

    /// The poll interval must divide the yield interval, or the key check and
    /// the yield drift apart and one of them effectively stops happening.
    #[test]
    fn test_the_loop_intervals_line_up() {
        // The speed check is finer than both, and must divide them or the seams
        // drift apart: a pace check landing between a key poll and a yield
        // would make the pacing depend on where in the loop it happened to fall.
        assert!(
            KEY_POLL_INTERVAL.is_multiple_of(SPEED_CHECK_INTERVAL),
            "the key poll must land on a speed check: {KEY_POLL_INTERVAL} / {SPEED_CHECK_INTERVAL}",
        );
        assert!(
            YIELD_INTERVAL.is_multiple_of(SPEED_CHECK_INTERVAL),
            "and so must the yield",
        );
        assert!(
            YIELD_INTERVAL.is_multiple_of(KEY_POLL_INTERVAL),
            "the yield must fall on a key-poll boundary, or the two drift apart \
             and one of them effectively stops happening"
        );
    }
    /// Under `backspace`, both spellings of the key reach the guest as the one
    /// byte most of these operating systems erase on.
    ///
    /// A client sends 0x7F, a Commodore sends 0x14, and a guest reading 0x7F
    /// literally echoes the character it just deleted instead of rubbing it out
    /// — the `TESTINGGNIT` on screen that this setting exists to stop.
    #[test]
    fn test_backspace_mode_sends_bs_for_either_delete_key() {
        assert_eq!(boot_key_for_guest(0x7F, false, true), 0x08, "a client's DEL key");
        assert_eq!(boot_key_for_guest(0x7F, true, true), 0x08, "DEL over a PETSCII session");
        assert_eq!(boot_key_for_guest(0x14, true, true), 0x08, "a Commodore's DEL key");
        assert_eq!(boot_key_for_guest(0x08, false, true), 0x08, "a client already sending BS");
    }

    /// Under `rubout` the guest gets the key its own operating system edits
    /// with, which for CP/M 1.x is the only one that works — BS prints a
    /// literal `^H` there.
    ///
    /// A Commodore's 0x14 is folded here too, and that is the part worth
    /// pinning: leaving it alone would be faithful to the wire and useless to
    /// the person, because no guest in either survey recognises 0x14 at all.
    #[test]
    fn test_rubout_mode_sends_del_for_either_delete_key() {
        assert_eq!(boot_key_for_guest(0x7F, false, false), 0x7F, "passed through");
        assert_eq!(boot_key_for_guest(0x14, true, false), 0x7F, "a Commodore's DEL key");
        assert_eq!(
            boot_key_for_guest(0x08, false, false),
            0x08,
            "a terminal sending BS is left alone — the setting is about the DEL key"
        );
    }

    /// And nothing else changed: 0x14 is only a delete on a Commodore keyboard,
    /// and the case fold a booted guest depends on still happens, both ways.
    #[test]
    fn test_the_rest_of_the_key_path_is_untouched() {
        for erase in [true, false] {
            assert_eq!(boot_key_for_guest(0x14, false, erase), 0x14, "^T from ASCII");
            assert_eq!(boot_key_for_guest(0x5F, true, erase), 0x1B, "a Commodore's back-arrow is its ESC");
            assert_eq!(boot_key_for_guest(0x5F, false, erase), 0x5F, "an underscore from ASCII");
            assert_eq!(boot_key_for_guest(b'A', true, erase), b'a', "PETSCII upper bank");
            assert_eq!(boot_key_for_guest(0xC1, true, erase), b'A', "PETSCII shifted-upper");
            for b in [b'A', b'z', b'7', 0x1B, 0x0D, 0x03] {
                assert_eq!(boot_key_for_guest(b, false, erase), b, "{b:#04X} on ASCII");
            }
        }
    }

    /// The label a screen shows is the behaviour the machine gives, even when
    /// the config file says something neither setting means.
    #[test]
    fn test_an_unrecognised_backspace_setting_reads_as_the_default() {
        use crate::cpm::boot::{backspace_erases, backspace_label, BACKSPACE_CHOICES};
        assert!(backspace_erases("backspace"));
        assert!(!backspace_erases("rubout"));
        assert!(!backspace_erases("  RUBOUT  "), "trimmed and case-insensitive");
        assert!(backspace_erases("nonsense"), "unknown falls back to the default");
        assert_eq!(backspace_label("nonsense"), BACKSPACE_CHOICES[0].1);
        assert_eq!(backspace_label("rubout"), BACKSPACE_CHOICES[1].1);
    }

    /// The other half of the same repair: what the guest sends *back* to erase.
    ///
    /// Every guest measured answers a backspace with the universal
    /// `BS SPACE BS`, which on a Commodore has to render as left, space, left.
    /// The C64 is the only terminal that needs anything done to it, so this is
    /// checked here rather than left to the ASCII path.
    #[test]
    fn test_a_guests_erase_reaches_a_commodore_as_an_overwrite() {
        let out: Vec<u8> = b"\x08 \x08".iter().map(|&b| ascii_to_petscii_byte(b)).collect();
        assert_eq!(out, b"\x9D \x9D", "left, space, left — not a destructive DEL");
    }

    use crate::cpm::image::registry::{Mount, Usage};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    fn mount_at(name: &str, read_only: bool) -> Mount {
        Mount {
            path: PathBuf::from(format!("/images/{name}")),
            filename: name.to_string(),
            read_only,
            read_only_reason: String::new(),
            // Our BDOS's answer and the host's are separate questions, and the
            // boot path asks only the second — so a helper that conflated them
            // could not have shown the difference.  `mount_at` is the ordinary
            // case: whatever we think of the directory, the file is writable.
            host_read_only: false,
            format: "altair8",
            fs: std::sync::Arc::new(std::sync::Mutex::new(
                crate::cpm::image::fs::ImageFs::mount(
                    Box::new(crate::cpm::image::media::MemMedia::new(
                        crate::cpm::image::format::by_token("altair8")
                            .unwrap()
                            .blank_image()
                            .unwrap(),
                    )),
                    crate::cpm::image::format::by_token("altair8").unwrap(),
                    read_only,
                )
                .unwrap(),
            )),
        }
    }

    /// Sixteen slots with the named drives filled.
    fn mounts(spec: &[(usize, &str, bool)]) -> Vec<Option<Mount>> {
        let mut v: Vec<Option<Mount>> = (0..16).map(|_| None).collect();
        for (d, n, ro) in spec {
            v[*d] = Some(mount_at(n, *ro));
        }
        v
    }

    fn idle() -> Vec<Usage> {
        vec![Usage::default(); 16]
    }

    /// The mapping the whole feature rests on: a mounted image rides the board
    /// slot its drive letter names.  Anything else and the letters an operator
    /// chose stop meaning what they say.
    #[test]
    fn test_mounts_ride_the_slot_their_letter_names() {
        let m = mounts(&[(0, "boot.dsk", false), (1, "b.dsk", false), (5, "f.dsk", false)]);
        let (plan, _) = plan_boot_disks(&m, &idle(), Path::new("/images/boot.dsk"), true, 16).unwrap();
        assert_eq!(
            plan.iter()
                .filter(|s| !s.lend_only)
                .map(|s| (s.unit, s.path.clone()))
                .collect::<Vec<_>>(),
            vec![
                (1u8, PathBuf::from("/images/b.dsk")),
                (5u8, PathBuf::from("/images/f.dsk")),
            ],
            "B: must be unit 1 and F: unit 5, gaps and all"
        );
    }

    /// Unit 0 belongs to the disk being booted.  The bootstrap can load from
    /// any unit, but what it loads comes up as A: and reads unit 0 — so a
    /// second disk there would be running the wrong machine.
    #[test]
    fn test_unit_zero_never_receives_a_disk() {
        // A: holds the boot disk itself.  Nothing is inserted — it is already
        // unit 0 — but the mount must still be taken out of service, because
        // the session is going to rewrite that very file.
        let m = mounts(&[(0, "boot.dsk", false)]);
        let (plan, _) = plan_boot_disks(&m, &idle(), Path::new("/images/boot.dsk"), true, 16).unwrap();
        assert_eq!(plan.len(), 1);
        assert!(plan[0].lend_only, "the boot disk's own mount is lent, not inserted");

        // A: holds something else — it is shadowed, and the operator is told.
        // It is not touched: it stays mounted and usable elsewhere.
        let m = mounts(&[(0, "other.dsk", false)]);
        let (plan, notes) = plan_boot_disks(&m, &idle(), Path::new("/images/boot.dsk"), true, 16).unwrap();
        assert!(plan.is_empty(), "unit 0 is the boot disk's, always");
        assert!(notes.iter().any(|n| n.contains("behind the boot disk")), "{notes:?}");
    }

    /// The same file in two units would be two views of one disk with separate
    /// write-backs, and whichever saved last would win.  It is still lent,
    /// though: the session rewrites that file, and a live `ImageFs` left over
    /// it would afterwards be holding an unlinked inode.
    #[test]
    fn test_the_boot_image_is_lent_but_never_inserted_twice() {
        let m = mounts(&[(3, "boot.dsk", false)]);
        let (plan, notes) = plan_boot_disks(&m, &idle(), Path::new("/images/boot.dsk"), true, 16).unwrap();
        assert_eq!(plan.len(), 1);
        assert!(plan[0].lend_only, "taken out of service, not given a unit");
        assert_eq!(plan[0].unit, 3, "lent from the drive it is actually on");
        assert!(notes.iter().any(|n| n.contains("boot disk")), "{notes:?}");
    }

    /// **Which read-only answer a booted disk is subject to, and which it is
    /// not.**
    ///
    /// The session's own is absolute: a machine the operator did not open for
    /// writing writes nowhere, because this path lays down raw sectors and
    /// nothing above it could notice a mistake.
    ///
    /// The *mount's* is not, and that is the whole point of this test. Two of
    /// its three causes — the format was identified by inspection, or the
    /// directory did not add up — are our record-placer declining a job it is
    /// not sure of. A booted guest never calls it: the disk's own operating
    /// system owns the format. Honouring that answer here write-protected
    /// every companion disk in the machine on the strength of an opinion the
    /// guest had not asked for, which is not what the hardware does.
    ///
    /// What does survive is the host refusing the file — the write-protect
    /// tab, a fact about the file rather than about its contents.
    #[test]
    fn test_the_boot_path_honours_the_host_not_our_own_writer() {
        let mut m = mounts(&[(1, "plain.dsk", false), (2, "we-would-not.dsk", true)]);
        // A third: the host itself refuses the file, whatever we make of it.
        let mut tab = mount_at("write-protected.dsk", false);
        tab.host_read_only = true;
        m[3] = Some(tab);

        let w = |mounts: &[Option<Mount>], writable| {
            plan_boot_disks(mounts, &idle(), Path::new("/images/boot.dsk"), writable, 16)
                .unwrap()
                .0
                .iter()
                .map(|s| (s.unit, s.writable))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            w(&m, true),
            vec![(1, true), (2, true), (3, false)],
            "our own read-only verdict must not reach a booted guest; the host's must"
        );
        assert_eq!(
            w(&m, false),
            vec![(1, false), (2, false), (3, false)],
            "a read-only boot session must not write anywhere"
        );
    }

    /// The boot disk's own mount has to go out of service — the session
    /// rewrites that file — so unlike every other drive it cannot simply be
    /// left out when somebody is working in it.  The boot is refused instead.
    #[test]
    fn test_booting_a_disk_somebody_is_working_in_is_refused() {
        let m = mounts(&[(1, "boot.dsk", false)]);
        let mut u = idle();
        u[1] = Usage { sitting: 1, writing: 0 };
        let err = plan_boot_disks(&m, &u, Path::new("/images/boot.dsk"), true, 16)
            .expect_err("must refuse rather than take the drive anyway");
        assert!(err.contains("boot.dsk") && err.contains("B:"), "{err}");
        // Idle, it is taken as normal.
        assert!(plan_boot_disks(&m, &idle(), Path::new("/images/boot.dsk"), true, 16)
            .unwrap()
            .0[0]
            .lend_only);
    }

    /// A drive another session is working in must not be handed to a guest that
    /// owns whole platters.
    #[test]
    fn test_a_busy_drive_is_left_out() {
        let m = mounts(&[(1, "busy.dsk", false), (2, "free.dsk", false)]);
        let mut u = idle();
        u[1] = Usage { sitting: 1, writing: 0 };
        let (plan, notes) = plan_boot_disks(&m, &u, Path::new("/images/boot.dsk"), true, 16).unwrap();
        assert_eq!(plan.iter().map(|s| s.unit).collect::<Vec<_>>(), vec![2]);
        assert!(notes.iter().any(|n| n.contains("in use elsewhere")), "{notes:?}");
    }

    /// A machine with fewer units than sixteen must not be handed a plan that
    /// runs off the end of it.
    #[test]
    fn test_the_plan_respects_the_unit_count() {
        let m = mounts(&[(1, "b.dsk", false), (9, "j.dsk", false)]);
        let (plan, _) = plan_boot_disks(&m, &idle(), Path::new("/images/boot.dsk"), true, 4).unwrap();
        assert_eq!(plan.iter().map(|s| s.unit).collect::<Vec<_>>(), vec![1]);
    }

    /// The boot disk must be recognised as the boot disk however its path was
    /// spelled.  Two different pieces of code build that path from the same
    /// config value, and if they ever disagreed the same file would sit in two
    /// units as two independent copies — with separate write-backs, and
    /// whichever saved last silently winning.
    #[test]
    fn test_the_boot_disk_is_recognised_through_a_differently_spelled_path() {
        let dir = std::env::temp_dir().join("egw_boot_path_identity");
        let _ = std::fs::create_dir_all(&dir);
        let real = dir.join("boot.dsk");
        std::fs::write(&real, b"disk").unwrap();

        // The same file reached by another route.  A `.` component would not
        // do: Rust's `Path` equality compares components and already folds
        // those away, so it would prove nothing.  `..` is not folded, and is
        // what a differently-built base path actually looks like.
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let spelled = dir.join("sub").join("..").join("boot.dsk");
        assert_ne!(spelled, real, "the test is pointless if these are equal");
        assert!(same_file(&spelled, &real), "canonicalising must fold this away");

        let mut m: Vec<Option<Mount>> = (0..16).map(|_| None).collect();
        m[2] = Some(Mount {
            path: spelled,
            filename: "boot.dsk".into(),
            read_only: false,
            read_only_reason: String::new(),
            host_read_only: false,
            format: "altair8",
            fs: mount_at("boot.dsk", false).fs,
        });
        let (plan, notes) = plan_boot_disks(&m, &idle(), &real, true, 16).unwrap();
        assert_eq!(plan.len(), 1);
        assert!(plan[0].lend_only, "the boot disk must not be inserted twice");
        assert!(notes.iter().any(|n| n.contains("boot disk")), "{notes:?}");

        // Two genuinely different files are still two different files.
        let other = dir.join("other.dsk");
        std::fs::write(&other, b"other").unwrap();
        let mut m2: Vec<Option<Mount>> = (0..16).map(|_| None).collect();
        m2[2] = Some(Mount {
            path: other,
            filename: "other.dsk".into(),
            read_only: false,
            read_only_reason: String::new(),
            host_read_only: false,
            format: "altair8",
            fs: mount_at("other.dsk", false).fs,
        });
        let other_plan = plan_boot_disks(&m2, &idle(), &real, true, 16).unwrap().0;
        assert_eq!(other_plan.len(), 1);
        assert!(!other_plan[0].lend_only, "a different file really is inserted");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A blank Altair image, written where a test can mount it.
    fn blank_image_at(path: &Path) {
        std::fs::write(
            path,
            crate::cpm::image::format::by_token("altair8").unwrap().blank_image().unwrap(),
        )
        .unwrap();
    }

    /// The hazard the remount exists for: a mounted image is a *live* object
    /// with its directory cached in memory, and a booted guest rewrites the
    /// whole file underneath it.  Leaving the old mount in place would leave
    /// that cache describing a disk that no longer exists — and the next write
    /// through it allocating blocks the guest had already used.
    ///
    /// So the drive must be empty while the guest holds it, and mounted again
    /// afterwards from the bytes on disk.  This drives the two registry calls
    /// directly, which is the part that has to be right; the boot loop around
    /// them is exercised live.
    #[test]
    fn test_a_taken_mount_is_removed_and_comes_back_fresh() {
        use crate::cpm::image::{mount_image, registry};
        let _g = registry::tests_lock();
        registry::tests_reset();

        let base = std::env::temp_dir().join("egw_boot_remount");
        let _ = std::fs::remove_dir_all(&base);
        let images = crate::cpm::image::images_dir(&base);
        std::fs::create_dir_all(&images).unwrap();
        let file = images.join("altair8_taken.dsk");
        blank_image_at(&file);

        mount_image(&base, 1, "altair8_taken.dsk").expect("mounts on B:");
        let before = registry::get(1).expect("mounted");
        assert!(!before.read_only);

        // Booting takes it out of the registry, so nothing is holding a stale
        // view of a file the guest is about to rewrite.
        assert!(registry::unmount(1).is_some(), "the mount is taken away");
        assert!(registry::get(1).is_none(), "drive B: must be empty while booted");

        // The guest rewrites the file wholesale, exactly as the write-back does.
        let mut changed = std::fs::read(&file).unwrap();
        changed[0] ^= 0xFF;
        std::fs::write(&file, &changed).unwrap();

        // And it comes back, reading the bytes that are there now.
        mount_image(&base, 1, "altair8_taken.dsk").expect("remounts on B:");
        let after = registry::get(1).expect("mounted again");
        assert_eq!(after.filename, "altair8_taken.dsk");
        assert!(!Arc::ptr_eq(&before.fs, &after.fs), "a fresh ImageFs, not the stale one");

        registry::tests_reset();
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The drives must come back even when the session never reaches its tidy
    /// exit.  Between taking a mount and starting the guest there is a boot
    /// that can fail and a dozen writes to a socket that can drop; an early
    /// return through any of them used to leave an operator's configured drives
    /// silently empty until they restarted the gateway.
    #[test]
    fn test_taken_mounts_come_back_even_on_an_early_exit() {
        use crate::cpm::image::{mount_image, registry};
        let _g = registry::tests_lock();
        registry::tests_reset();

        let base = std::env::temp_dir().join("egw_boot_remount_raii");
        let _ = std::fs::remove_dir_all(&base);
        let images = crate::cpm::image::images_dir(&base);
        std::fs::create_dir_all(&images).unwrap();
        blank_image_at(&images.join("altair8_a.dsk"));
        blank_image_at(&images.join("altair8_b.dsk"));
        mount_image(&base, 1, "altair8_a.dsk").unwrap();
        mount_image(&base, 2, "altair8_b.dsk").unwrap();

        {
            let mut remounts =
                RemountOnDrop { base: base.clone(), taken: Vec::new() };
            for drive in [1u8, 2] {
                // The real path: lent, not merely unmounted, so the remount has
                // to end the loan before `mount_image` will accept the drive.
                let m = registry::lend_for_boot(drive).expect("taken for the guest");
                remounts.taken.push((drive, m.filename.clone()));
            }
            assert!(registry::get(1).is_none() && registry::get(2).is_none());
            assert_eq!(registry::boot_loans().len(), 2, "both drives read as lent");
            // ...and now the session dies here, without reaching any cleanup.
        }

        assert_eq!(
            registry::get(1).map(|m| m.filename),
            Some("altair8_a.dsk".to_string()),
            "B: must come back"
        );
        assert_eq!(
            registry::get(2).map(|m| m.filename),
            Some("altair8_b.dsk".to_string()),
            "C: must come back"
        );
        assert!(registry::boot_loans().is_empty(), "no loan may outlive the session");
        registry::tests_reset();
        let _ = std::fs::remove_dir_all(&base);
    }

    /// **A drive whose restore fails stays in `cpm_mounts`.**  The guest can
    /// leave an image that no longer identifies; ending the loan regardless
    /// dropped the drive from both tables, and the next save from any screen
    /// wrote the configuration without it.  It must also not stay *blocked*:
    /// the session that held it is gone, so the drive can be unmounted (which
    /// is what takes it out of the configuration) and mounted over.
    #[test]
    fn test_a_drive_that_cannot_be_restored_keeps_its_place_in_cpm_mounts() {
        use crate::cpm::image::{current_mounts_value, mount_image, registry, unmount_drive};
        let _g = registry::tests_lock();
        registry::tests_reset();
        // `current_mounts_value` reports the config verbatim when the emulator
        // is off, which would make this pass for the wrong reason.
        assert!(crate::config::get_config().cpm_emu_enabled, "needs the emulator enabled");

        let base = std::env::temp_dir().join("egw_boot_remount_fails");
        let _ = std::fs::remove_dir_all(&base);
        let images = crate::cpm::image::images_dir(&base);
        std::fs::create_dir_all(&images).unwrap();
        blank_image_at(&images.join("altair8_gone.dsk"));
        blank_image_at(&images.join("altair8_other.dsk"));
        mount_image(&base, 1, "altair8_gone.dsk").unwrap();
        {
            let mut remounts = RemountOnDrop { base: base.clone(), taken: Vec::new() };
            let m = registry::lend_for_boot(1).expect("taken for the guest");
            remounts.taken.push((1, m.filename.clone()));
            // What the guest left behind no longer mounts.
            std::fs::write(images.join("altair8_gone.dsk"), b"not a disk").unwrap();
        }
        assert!(registry::get(1).is_none(), "the restore failed");
        assert!(registry::boot_loans().is_empty(), "the loan still ends");
        assert_eq!(current_mounts_value(), "B=altair8_gone.dsk", "the drive left cpm_mounts");

        // Not blocked: mounting over it works and replaces the entry...
        mount_image(&base, 1, "altair8_other.dsk").expect("the drive must not stay held");
        assert_eq!(current_mounts_value(), "B=altair8_other.dsk");
        assert!(registry::unrestored().is_empty());

        // ...and unmounting an unrestored drive takes it out of the config.
        unmount_drive(1).unwrap();
        registry::note_unrestored(1, "altair8_gone.dsk");
        unmount_drive(1).expect("an unrestored drive can be unmounted");
        assert_eq!(current_mounts_value(), "");

        // The web and desktop screens save through `apply_mount_selection`,
        // and must see the drive too: a Save that leaves the row alone keeps
        // it, and choosing "(drive folder)" removes it.  Both screens showed it
        // empty, so the second was silently a no-op.
        use crate::cpm::image::{apply_mount_selection, drive_image_names, is_unrestored};
        registry::note_unrestored(1, "altair8_gone.dsk");
        assert_eq!(drive_image_names()[1].as_deref(), Some("altair8_gone.dsk"), "the screens cannot see it");
        assert!(is_unrestored(1), "the screens cannot mark it");
        // Saving the row as shown is a retry: still unmountable, it stays.
        let (_, errors) = apply_mount_selection(&base, &[(1, "altair8_gone.dsk".to_string())]);
        assert!(!errors.is_empty(), "a Save of the image shown did not try to mount it");
        assert_eq!(current_mounts_value(), "B=altair8_gone.dsk", "a failed retry dropped it");
        // ...and once the image mounts again, the same one Save brings it back.
        blank_image_at(&images.join("altair8_gone.dsk"));
        let (_, errors) = apply_mount_selection(&base, &[(1, "altair8_gone.dsk".to_string())]);
        assert!(errors.is_empty(), "{errors:?}");
        assert!(registry::get(1).is_some(), "the retry did not mount it");
        assert!(!is_unrestored(1));
        unmount_drive(1).unwrap();
        // Choosing the drive folder removes an unrestored drive.
        registry::note_unrestored(1, "altair8_gone.dsk");
        let (_, errors) = apply_mount_selection(&base, &[]);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(current_mounts_value(), "", "choosing the drive folder did not remove it");

        // An unrestored drive still holds its image: mounting it on another
        // drive would put one image on two drives in `cpm_mounts`.
        registry::note_unrestored(1, "altair8_gone.dsk");
        let err = mount_image(&base, 2, "altair8_gone.dsk").expect_err("one image, two drives");
        assert!(err.contains("drive B:"), "got: {err}");
        assert_eq!(current_mounts_value(), "B=altair8_gone.dsk");
        // ...and disabling the emulator forgets it with every other mount.
        registry::clear_all();
        assert!(registry::unrestored().is_empty(), "clear_all left the unrestored drive");
        registry::tests_reset();
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Saving must never replace an image the host says is read-only.
    ///
    /// The plain write this replaced failed with EACCES on a `chmod 444` file.
    /// `rename` does not: it needs permission on the *directory*, so the atomic
    /// save would have quietly overwritten a disk somebody had deliberately
    /// protected — and left the replacement writable, so the next mount would
    /// come up read-write too.
    #[tokio::test]
    async fn test_a_read_only_image_is_never_replaced() {
        let dir = std::env::temp_dir().join("egw_save_readonly");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("altair8_precious.dsk");
        std::fs::write(&path, b"original").unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&path, perms).unwrap();

        let err = save_image_atomically(&path, b"replacement").await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), b"original", "the disk survived");
        assert!(
            std::fs::metadata(&path).unwrap().permissions().readonly(),
            "and is still protected"
        );

        // A writable one is replaced, atomically, keeping its mode.
        let ok = dir.join("altair8_scratch.dsk");
        std::fs::write(&ok, b"old").unwrap();
        save_image_atomically(&ok, b"new").await.unwrap();
        assert_eq!(std::fs::read(&ok).unwrap(), b"new");
        // No temporary left behind for the mount pickers to find.
        assert!(!dir.join("altair8_scratch.dsk.saving").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// **Nor one this account may not write, whatever its write bits say.**
    /// `readonly()` is "no write bit for anybody" on Unix, so root's 0644 image
    /// under a service account (here our own 0464) passed, and the rename --
    /// which needs only the folder -- replaced it with a file we own.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_an_image_we_may_not_write_is_never_replaced() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("egw_save_noperm_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("altair8_theirs.dsk");
        std::fs::write(&path, b"original").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o464)).unwrap();
        assert!(!std::fs::metadata(&path).unwrap().permissions().readonly(), "a write bit is set");
        // Root writes through any mode, so there the file cannot refuse.
        if std::fs::OpenOptions::new().write(true).open(&path).is_ok() {
            eprintln!("running as root: this test is skipped");
        } else {
            let err = save_image_atomically(&path, b"replacement").await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
            assert_eq!(std::fs::read(&path).unwrap(), b"original", "the disk was replaced");
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o464,
                "the file was swapped for another",
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two images differing only in extension must not share a temp name.
    /// Asserted on the derivation itself, because the collision needs two boot
    /// sessions racing and a sequential save cannot show it.
    #[test]
    fn test_saving_paths_are_distinct_per_image() {
        let p = |s: &str| saving_path(Path::new(s));
        assert_ne!(p("/i/games.dsk"), p("/i/games.img"), "one temp for two disks");
        assert_eq!(p("/i/games.dsk"), Path::new("/i/games.dsk.saving"));
        // Every mountable extension must stay distinct from every other.
        let names: Vec<_> = ["dsk", "img", "ima", "image", "cpm"]
            .iter()
            .map(|e| p(&format!("/i/x.{e}")))
            .collect();
        let mut uniq = names.clone();
        uniq.sort();
        uniq.dedup();
        assert_eq!(uniq.len(), names.len(), "temp names collide: {names:?}");
        // And the temporary must not itself look like a mountable image, or the
        // pickers would offer a half-written disk.
        let tmp = p("/i/x.dsk");
        let tmp_name = tmp.file_name().unwrap().to_string_lossy().to_string();
        assert!(
            !crate::cpm::image::looks_like_an_image_name(&tmp_name),
            "a half-written disk must not be offered by the mount pickers: {tmp_name}"
        );
    }

    /// Two images differing only in extension must not share a temp name.
    ///
    /// `with_extension("dsk.saving")` *replaces* the extension, so `games.img`
    /// and `games.dsk` — both mountable — collided on one temporary, and two
    /// concurrent saves could land one disk's bytes in the other.
    #[tokio::test]
    async fn test_the_save_temp_name_is_appended_not_substituted() {
        let dir = std::env::temp_dir().join("egw_save_tempname");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dsk = dir.join("games.dsk");
        let img = dir.join("games.img");
        std::fs::write(&dsk, b"aaaa").unwrap();
        std::fs::write(&img, b"bbbb").unwrap();
        save_image_atomically(&dsk, b"DSK!").await.unwrap();
        save_image_atomically(&img, b"IMG!").await.unwrap();
        assert_eq!(std::fs::read(&dsk).unwrap(), b"DSK!");
        assert_eq!(std::fs::read(&img).unwrap(), b"IMG!", "one disk landed in the other");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One image must never be claimed twice because two code paths spell its
    /// path differently.  Boot targets and mount paths come from the same
    /// config value by different routes and only one canonicalises, so raw
    /// equality would put one disk in two machines, both writing it back.
    #[test]
    fn test_a_claim_is_by_identity_not_by_spelling() {
        // The claim set lives in the process-global registry, and every test
        // that resets the registry wipes it — so these must serialise with
        // them.  Without this they pass alone and fail about one run in ten
        // beside `test_a_booted_image_cannot_be_mounted`, which is the profile
        // of a flake that reaches CI and gets re-run away.
        let _g = crate::cpm::image::registry::tests_lock();
        let dir = std::env::temp_dir().join("egw_claim_identity");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let real = dir.join("one.dsk");
        std::fs::write(&real, b"disk").unwrap();
        let other_spelling = dir.join("sub").join("..").join("one.dsk");
        assert_ne!(other_spelling, real, "the test needs two spellings");

        let first = BootClaim::take(&real).expect("first claim");
        assert!(
            BootClaim::take(&other_spelling).is_none(),
            "the same file claimed twice under another name"
        );
        drop(first);
        // Released, so it can be booted again afterwards.
        assert!(BootClaim::take(&other_spelling).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// **A disk booted without being mounted first is still visible somewhere.**
    ///
    /// This was the gap: `boot_loans` records a mount that a boot *took away*,
    /// so it covers the disk that was already mounted — and covers nothing at
    /// all for the ordinary case, picking a disk out of the boot picker's list.
    /// That image was in none of the registry's tables, so the disks screen
    /// showed no sign of it while `mount_image` refused it by name.
    ///
    /// A screen that refuses an action for a reason it never displayed is the
    /// same class of defect as a lent drive reading as empty, and it is checked
    /// the same way: against the registry, not against the drawing code.
    #[test]
    fn test_a_booted_image_is_listed_even_when_it_was_never_mounted() {
        use crate::cpm::image::registry;
        let _g = registry::tests_lock();
        registry::tests_reset();

        let dir = std::env::temp_dir().join("egw_booted_listing");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("altair8_solo.dsk");
        std::fs::write(&path, b"disk").unwrap();

        assert!(registry::booted_image_names().is_empty(), "nothing booted yet");
        assert!(
            registry::boot_loans().is_empty(),
            "and nothing lent — this disk was never mounted, which is the case that was missed"
        );

        let claim = BootClaim::take(&path).expect("claimed");
        assert_eq!(
            registry::booted_image_names(),
            vec!["altair8_solo.dsk".to_string()],
            "the screen has to be able to name what is running"
        );
        // Still nothing lent: the two lists answer different questions, and
        // conflating them is what would put a drive letter on a booted disk.
        assert!(registry::boot_loans().is_empty());

        drop(claim);
        assert!(
            registry::booted_image_names().is_empty(),
            "the listing outlived the session — the screen would refuse it for ever"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A claim must be released even if the image is deleted while it is
    /// booted.
    ///
    /// The key is canonicalised, and canonicalising needs the file to exist —
    /// so re-deriving it at release time would file the removal under a
    /// different name than the claim, and that image could never be booted or
    /// mounted again without restarting the gateway.  With the shipped
    /// relative `transfer_dir` this is not a corner case.
    #[test]
    fn test_a_claim_is_released_even_if_the_image_is_deleted() {
        // The claim set lives in the process-global registry, and every test
        // that resets the registry wipes it — so these must serialise with
        // them.  Without this they pass alone and fail about one run in ten
        // beside `test_a_booted_image_cannot_be_mounted`, which is the profile
        // of a flake that reaches CI and gets re-run away.
        let _g = crate::cpm::image::registry::tests_lock();
        let dir = std::env::temp_dir().join("egw_claim_deleted");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vanishing.dsk");
        std::fs::write(&path, b"disk").unwrap();

        let claim = BootClaim::take(&path).expect("claimed");
        assert!(crate::cpm::image::registry::is_image_booted(&path));
        // The operator deletes it from the images folder mid-session.
        std::fs::remove_file(&path).unwrap();
        drop(claim);

        // Put it back and it must be bootable again.
        std::fs::write(&path, b"disk").unwrap();
        assert!(
            !crate::cpm::image::registry::is_image_booted(&path),
            "the claim leaked: this image can never be booted again"
        );
        assert!(BootClaim::take(&path).is_some(), "and can be claimed afresh");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only drives really taken from the mount table are marked busy.  Marking
    /// unit 0 would refuse a mount change on A: while naming a drive nothing is
    /// using, for as long as the booted session sits at its prompt.
    #[test]
    fn test_only_taken_mounts_are_held_busy() {
        let _g = crate::cpm::image::registry::tests_lock();
        crate::cpm::image::registry::tests_reset();
        {
            let _busy = BootDrivesBusy::hold(&[2, 3]);
            let usage = crate::cpm::image::registry::usage();
            assert!(usage[2].describe().is_some(), "C: is held");
            assert!(usage[3].describe().is_some(), "D: is held");
            assert!(usage[0].describe().is_none(), "A: is nobody's business");
            assert!(usage[1].describe().is_none());
        }
        // And holding nothing must register nothing at all — including not
        // parking a phantom session on A:, which is what registering an empty
        // hold used to do.
        {
            let _none = BootDrivesBusy::hold(&[]);
            assert!(
                crate::cpm::image::registry::usage_of(0).describe().is_none(),
                "a boot that took no mounts must not mark drive A: busy"
            );
        }
        // RAII: a boot that ends any way at all must release them.
        assert!(
            crate::cpm::image::registry::usage().iter().all(|u| u.describe().is_none()),
            "drives stay busy after the session ended"
        );
        crate::cpm::image::registry::tests_reset();
    }

    /// A gap between drives is warned about, because selecting one looks
    /// exactly like a crash — an empty 88-DCDD unit answers nothing and the
    /// guest waits for a head that never loads.
    #[test]
    fn test_gaps_between_drives_are_warned_about() {
        let filled = |units: &[usize]| -> Vec<Option<()>> {
            let mut v: Vec<Option<()>> = (0..16).map(|_| None).collect();
            for u in units {
                v[*u] = Some(());
            }
            v
        };
        let w = gap_warning(&filled(&[0, 1, 2, 5])).expect("D: and E: are gaps");
        assert!(w.contains("D:") && w.contains("E:"), "{w}");
        // Generated text goes on a 40-column PETSCII screen too, and the three
        // spaces it is indented by count against it.
        assert!(w.len() + 3 <= 40, "{} chars will wrap on PETSCII: {w:?}", w.len() + 3);
        // Contiguous drives have no gap, and neither does a lone boot disk.
        assert_eq!(gap_warning(&filled(&[0, 1, 2])), None);
        assert_eq!(gap_warning(&filled(&[0])), None);
        assert_eq!(gap_warning::<()>(&[]), None);
        // A gap *above* the last disk is not a gap — nothing is beyond it.
        assert_eq!(gap_warning(&filled(&[0, 1])), None);
    }
}
