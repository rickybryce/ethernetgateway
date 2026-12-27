//! Virtual-modem "brain" for the CP/M emulator.
//!
//! The emulator's [`crate::cpm::CpmMachine`] exposes a byte channel (a TX ring
//! the guest writes and an RX ring it reads, via UART ports or the BDOS `AUX:`
//! device).  This layer is the async Hayes-modem state machine that sits on the
//! *other* side of that channel: it interprets the AT command stream the guest
//! sends, dials out (to a local serial Port A/B via the existing peer-dial
//! plumbing, or to a TCP host), and once connected pumps bytes both ways.  It
//! runs in the emulator's async driver loop ([`super::cpm_emu`]).  A dial that
//! has to wait is **not** awaited there: it is polled once per pump cycle while
//! the guest keeps running, so the guest can abandon it with a keypress as on
//! a Hayes modem (see [`CpmModem::poll_call`]).
//!
//! Both directions work: **outbound** (`ATD A`/`B` for the gateway's own
//! ports, `ATD A@<remote-ip>` for a port on another gateway via the crossbar
//! master, `ATD CPM@<remote-ip>` for another gateway's CP/M endpoint,
//! `ATDT host[:port]` for TCP — port 23 by default, IPv6 as the serial modem
//! reads it — and
//! `ATDT ethernetgateway` for this gateway's own menu, the same dial targets
//! the physical serial modem answers) and **inbound** — the emulator is dialable
//! as `CPM@<ip>`, ringing the guest (`RING`) which answers with `ATA` or
//! `ATS0=`*n* auto-answer.

use crate::config::SerialPortId;
use crate::logger::glog;
use crate::serial::{request_peer_call, CpmIncomingCall};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

/// How long to wait for a dialed peer to answer.
const ANSWER_WAIT: Duration = Duration::from_secs(30);
/// Per-service poll window for inbound bytes when online.
const READ_POLL: Duration = Duration::from_millis(3);
/// RING cadence for an inbound call while the guest hasn't answered.
const RING_EVERY: Duration = Duration::from_secs(3);
/// How long one write to the far end may make no progress before the call is
/// dropped.  A write only waits when the peer has stopped reading and its
/// window is shut, and the whole emulator loop waits with it -- the double ESC
/// that leaves, and the telnet hang-up, are both read after this returns -- so
/// a remote that hung mid-upload used to freeze the session for good.
const WRITE_STALL: Duration = Duration::from_secs(15);
/// How soon after a command's CR a LF or NUL still belongs to that line ending
/// (the serial modem's `take_paired_eol`).  Longer than the serial modem's
/// 100 ms because the two halves can reach us a pump cycle apart, which on a
/// booted disk held to 2 MHz is some 67 ms.
const PAIRED_EOL_WAIT: Duration = Duration::from_millis(250);

/// Any async byte stream can back a live call (a peer `DuplexStream`, a
/// `TcpStream`, …).
trait ModemStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ModemStream for T {}

#[derive(PartialEq)]
enum Mode {
    Command,
    /// A dial is in progress (`placing`): neither a command line nor data, and
    /// any byte from the guest abandons the call.
    Dialing,
    Online,
}

/// How a dial that had to wait came out.
enum Placed {
    Connected {
        conn: Box<dyn ModemStream>,
        /// A relay call's SSH session, kept alive alongside its channel.
        keepalive: Option<Box<dyn std::any::Any + Send>>,
    },
    /// The result code to report instead of `CONNECT`.
    Failed(&'static str),
}

impl Placed {
    fn connected(conn: impl ModemStream + 'static) -> Self {
        Placed::Connected { conn: Box::new(conn), keepalive: None }
    }
}

/// A dial in progress, polled by [`CpmModem::poll_call`].
type Placing = std::pin::Pin<Box<dyn std::future::Future<Output = Placed> + Send>>;

/// The CP/M virtual modem.  Owned by the CP/M session and pumped each CPU
/// batch with the bytes the guest has written; returns bytes for the guest.
pub(in crate::telnet) struct CpmModem {
    /// Whether a modem access mode is configured at all (`off` ⇒ inert).
    enabled: bool,
    mode: Mode,
    /// Command-line accumulator (command mode).
    line: Vec<u8>,
    /// The line outgrew the buffer: its tail was dropped, so it is refused
    /// rather than run.  `ATDT` and a long name cut short would dial whatever
    /// the first 128 bytes spelled -- through a search domain, perhaps another
    /// machine entirely.
    line_overflow: bool,
    /// The live connection while online.
    conn: Option<Box<dyn ModemStream>>,
    /// What a call held by `+++` has sent since, for `ATO` to show first.
    held_rx: std::collections::VecDeque<u8>,
    /// The held call ended while a command was being typed: NO CARRIER waits
    /// for the line to be finished.
    owes_no_carrier: bool,
    /// The dial in progress while in [`Mode::Dialing`].
    placing: Option<Placing>,
    /// The next byte may be the second half of the line ending that sent the
    /// dial (LF after CR, or a telnet NUL), which is not a keypress.
    placing_grace: bool,
    /// When the last command line's CR came, until the next byte: a LF or NUL
    /// close behind it is the rest of the line ending, whatever mode the
    /// command left us in.
    cr_at: Option<Instant>,
    echo: bool,
    /// Consecutive `+` count for the `+++` escape: the characters held back.
    plus_run: u8,
    /// When the most recent held `+` arrived, so a run that stops short of
    /// three can be released once guard time passes (`release_stale_plus`).
    plus_at: Option<Instant>,
    /// Time of the last byte the guest sent while online, for the `+++`
    /// escape guard time (S12): the first `+` only starts an escape run if it
    /// was preceded by an idle gap, so a `+++` embedded in a data stream
    /// (e.g. binary file bytes) is not mistaken for the escape.
    last_online_at: Option<Instant>,
    /// An inbound call being rung (dialed as `CPM@<ip>`), pending answer.
    incoming: Option<CpmIncomingCall>,
    /// When to emit the next RING for `incoming`.
    ring_at: Option<Instant>,
    /// RINGs emitted for the current inbound call.
    rings: u8,
    /// Auto-answer after this many rings (S0; 0 = manual `ATA` only).
    autoanswer: u8,
    /// `ATV1` verbose result codes (default) vs `ATV0` numeric.
    verbose: bool,
    /// `ATQ1` suppresses result codes.
    quiet: bool,
    /// `ATX` result-code level (0..4); low levels collapse BUSY / NO ANSWER
    /// to NO CARRIER, as a real modem without call-progress detection does.
    x_level: u8,
    /// `AT&C` DCD handling (0 = DCD forced on; 1 = DCD tracks carrier).
    dcd_mode: u8,
    /// S-registers S0..S27 (S0 auto-answer is mirrored to `autoanswer`).
    s_regs: [u8; 28],
    /// Keeps a relay (SSH) session alive while a slave-originated remote call
    /// is online, alongside `conn` (its channel stream).  Type-erased so this
    /// module needn't name the russh types.  Cleared on hangup.
    relay_keepalive: Option<Box<dyn std::any::Any + Send>>,
    /// What `ATDT ethernetgateway` needs to spawn a session on this gateway's
    /// own menu, handed over by the CP/M session that owns this modem.  `None`
    /// in unit tests, where that dial reports NO CARRIER.
    menu: Option<MenuContext>,
    /// This modem's view of its own NVRAM: the profile it powered up with, or
    /// the one `AT&W` last wrote.  `ATZ` restores *this*, not the file, which
    /// is both what a real modem does and what keeps the reset independent of
    /// whatever else may have edited the config since.
    saved: crate::config::CpmModemProfile,
    /// This session's membership of the inbound `CPM@<ip>` pool, if it joined
    /// one: kept here so the pool hears whether this modem is free to answer
    /// every time that changes (see [`Self::sync_pool`]).
    pool: Option<crate::telnet::cpm_emu::CpmPeerReg>,
    /// A pump is running this modem now, so a call it is offered is taken.
    /// At the `A>` prompt, or while a boot starts or saves, nothing would take
    /// one, and the line is not free (see [`Self::set_answering`]).
    answering: bool,
}

/// The session-owned handles a locally-dialed gateway menu session needs.
pub(in crate::telnet) struct MenuContext {
    shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
    restart: std::sync::Arc<std::sync::atomic::AtomicBool>,
    lockouts: super::LockoutMap,
    /// What a dialled menu session inherits from the session that owns this
    /// modem -- credential, address and the two shared power counters.
    ///
    /// One field rather than four, because carrying them individually went
    /// wrong once per value: a dialled session that decides any of them for
    /// itself is a way to gain something the dialler never had.
    inherited: super::Inherited,
}

impl CpmModem {
    /// Power up the modem with its **saved** profile, exactly as a real one
    /// comes up with whatever was last written to its NVRAM — here the
    /// `cpm_emu_*` keys that `AT&W` writes.  A comms program's init string
    /// therefore survives leaving the emulator, and the gateway restarting.
    pub(in crate::telnet) fn new(enabled: bool) -> Self {
        let mut m = CpmModem {
            enabled,
            mode: Mode::Command,
            line: Vec::new(),
            line_overflow: false,
            conn: None,
            held_rx: Default::default(),
            owes_no_carrier: false,
            placing: None,
            placing_grace: false,
            cr_at: None,
            echo: true,
            plus_run: 0,
            plus_at: None,
            last_online_at: None,
            incoming: None,
            ring_at: None,
            rings: 0,
            autoanswer: 0,
            verbose: true,
            quiet: false,
            x_level: 4,
            dcd_mode: 1,
            s_regs: default_s_regs(),
            relay_keepalive: None,
            menu: None,
            saved: crate::config::CpmModemProfile::default(),
            pool: None,
            answering: false,
        };
        m.saved = crate::config::get_config().cpm_emu_modem;
        let p = m.saved.clone();
        m.apply_profile(&p);
        m
    }

    /// Adopt a stored AT profile (power-up, and `ATZ`).  Out-of-range values
    /// are clamped and an unparsable S-register list falls back to the
    /// power-on registers, so a hand-edited config cannot leave the modem in a
    /// state the AT layer itself would never produce.
    fn apply_profile(&mut self, p: &crate::config::CpmModemProfile) {
        self.echo = p.echo;
        self.verbose = p.verbose;
        self.quiet = p.quiet;
        self.x_level = p.x_code.min(4);
        self.dcd_mode = p.dcd_mode.min(1);
        self.s_regs = parse_s_regs(&p.s_regs);
        self.autoanswer = self.s_regs[0]; // S0 mirrors auto-answer
    }

    /// The current settings as a storable profile — what `AT&W` writes.
    fn profile(&self) -> crate::config::CpmModemProfile {
        crate::config::CpmModemProfile {
            echo: self.echo,
            verbose: self.verbose,
            quiet: self.quiet,
            x_code: self.x_level,
            dcd_mode: self.dcd_mode,
            s_regs: format_s_regs(&self.s_regs),
        }
    }

    /// `AT&W` — write the current settings to the config file, the same thing
    /// the physical modem's `AT&W` does to its `serial_*` keys.
    ///
    /// Like that one it reports success unconditionally: `update_config_values`
    /// has no error channel and logs a failed write itself.  Matching the
    /// physical modem matters more here than inventing a second contract for
    /// the same command.
    fn save_profile(&mut self) {
        self.saved = self.profile();
        let p = &self.saved;
        crate::config::update_config_values(&[
            ("cpm_emu_echo", if p.echo { "true" } else { "false" }),
            ("cpm_emu_verbose", if p.verbose { "true" } else { "false" }),
            ("cpm_emu_quiet", if p.quiet { "true" } else { "false" }),
            ("cpm_emu_x_code", &p.x_code.to_string()),
            ("cpm_emu_dcd_mode", &p.dcd_mode.to_string()),
            ("cpm_emu_s_regs", &p.s_regs),
        ]);
    }

    /// Give the modem what it needs to answer `ATDT ethernetgateway` with a
    /// session on this gateway's own menu.  Called by the CP/M session, which
    /// owns the shutdown/restart flags and the lockout map.
    pub(in crate::telnet) fn set_menu_context(
        &mut self,
        shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
        restart: std::sync::Arc<std::sync::atomic::AtomicBool>,
        lockouts: super::LockoutMap,
        inherited: super::Inherited,
    ) {
        self.menu = Some(MenuContext { shutdown, restart, lockouts, inherited });
    }

    /// Reset AT state to power-on defaults (ATZ / AT&F).
    fn reset_defaults(&mut self) {
        self.echo = true;
        self.verbose = true;
        self.quiet = false;
        self.x_level = 4;
        self.dcd_mode = 1;
        self.autoanswer = 0;
        self.s_regs = default_s_regs();
    }

    pub(in crate::telnet) fn enabled(&self) -> bool {
        self.enabled
    }

    /// Whether carrier (DCD) is asserted for the guest.  A live connection
    /// asserts it; `AT&C0` forces it always on (DCD ignored), matching the
    /// physical modem's `&C` handling.
    pub(in crate::telnet) fn carrier_asserted(&self) -> bool {
        self.dcd_mode == 0 || self.conn.is_some()
    }

    /// True when the modem is idle enough to accept a new inbound call
    /// (command mode, not already ringing or connected).
    pub(in crate::telnet) fn can_answer(&self) -> bool {
        self.enabled && self.mode == Mode::Command && self.incoming.is_none() && self.conn.is_none()
    }

    /// Join the inbound `CPM@<ip>` pool for as long as this modem lives.  Not
    /// a free line until a pump runs it ([`Self::set_answering`]).
    pub(in crate::telnet) fn join_pool(&mut self, reg: crate::telnet::cpm_emu::CpmPeerReg) {
        self.pool = Some(reg);
    }

    /// Tell the pool whether this modem is free to answer: a pump is running
    /// it and it is idle.  Called wherever that can change: the end of every
    /// [`Self::service`], a call being taken, and the pump starting or
    /// stopping.  A dial clears it as it starts (see [`Self::dial`]), so a
    /// caller is never counted as the free line for its own call.
    fn sync_pool(&mut self) {
        let idle = self.answering && self.can_answer();
        if let Some(reg) = self.pool.as_mut() {
            reg.set_idle(idle);
        }
    }

    /// A pump starts (`true`) or stops (`false`) running this modem.
    ///
    /// **No dial outlives its pump.**  A dial is a future polled once per pump
    /// cycle; left in place when the program ends (a double ESC breaks out to
    /// `A>` with the modem still dialling), nothing polls it, and the session
    /// that took the call would ring for a caller that never hears it.  It is abandoned instead, as the dial awaited in
    /// place used to end with its program.
    ///
    /// **No ring outlives it either.**  A call ringing in when the program
    /// ends would ring no more -- nothing calls `service_ring` at `A>` -- and
    /// the caller would wait out its whole `S7` for an answer that cannot
    /// come, then ring again when the next program started.  It is let go,
    /// and the caller hears `NO CARRIER` at once (its progress channel closes).
    pub(in crate::telnet) fn set_answering(&mut self, on: bool) {
        self.answering = on;
        if !on && self.mode == Mode::Dialing {
            glog!("CP/M modem: dial abandoned -- the program ended");
            self.placing = None;
            self.placing_grace = false;
            self.mode = Mode::Command;
        }
        if !on && self.drop_incoming() {
            glog!("CP/M modem: inbound call let go -- the program ended");
        }
        self.sync_pool();
    }

    /// Let go of a call that is ringing in; true if there was one.  The caller
    /// hears at once: its progress channel closes.
    fn drop_incoming(&mut self) -> bool {
        self.ring_at = None;
        self.rings = 0;
        self.incoming.take().is_some()
    }

    /// Take an inbound `CPM@<ip>` call and start ringing the guest.
    pub(in crate::telnet) fn accept_incoming(&mut self, call: CpmIncomingCall) {
        if !self.can_answer() {
            return; // busy — let the call drop (caller sees BUSY/error)
        }
        self.incoming = Some(call);
        self.rings = 0;
        self.ring_at = Some(Instant::now()); // ring on the next service tick
        self.sync_pool();
    }

    /// Service one pump cycle: consume the bytes the guest wrote (`guest_tx`),
    /// act on them (AT commands in command mode, forward to the peer in online
    /// mode), poll the connection for incoming bytes, and return everything the
    /// guest should now read (result codes + received data).
    /// `rx_budget` is how many bytes the guest's RX ring can still accept;
    /// the peer poll reads no more than that, so a slow guest applies
    /// backpressure to the peer instead of overflowing the ring.
    ///
    /// `guest_has_rx` says the guest still has unread received bytes, which
    /// turns the peer poll non-blocking — see [`Self::poll_connection`].
    pub(in crate::telnet) async fn service(
        &mut self,
        guest_tx: Vec<u8>,
        rx_budget: usize,
        guest_has_rx: bool,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.enabled {
            return out;
        }
        self.watch_held_call(&mut out);
        // Ring a pending inbound call (RING to the guest + keep the caller
        // waiting); auto-answer if S0 is set.
        if self.incoming.is_some() && self.mode == Mode::Command {
            self.service_ring(&mut out).await;
        }
        // Dispatch per byte so a mode change mid-batch (an `ATD…` that dials
        // and flips to online) routes the remaining bytes correctly.
        for b in guest_tx {
            // The LF of a CR LF, or the NUL of a CR NUL, that ended the command
            // which took us out of command mode.  Sent on, it was the call's
            // first byte: the gateway's menu took it as the answer to "press
            // BACKSPACE".  Later, or after any other byte, it is data.
            let paired = self.cr_at.take().is_some_and(|at| at.elapsed() < PAIRED_EOL_WAIT)
                && matches!(b, 0x0A | 0x00);
            if paired && self.mode != Mode::Command {
                self.placing_grace = false;
                continue;
            }
            match self.mode {
                Mode::Command => self.feed_command_byte(b, &mut out).await,
                Mode::Dialing => {
                    if std::mem::take(&mut self.placing_grace) && matches!(b, 0x0A | 0x00) {
                        continue;
                    }
                    // **Any key abandons a dial**, as on a Hayes modem: back on
                    // hook, `NO CARRIER`, command mode.  The key is spent on the
                    // hang-up, and so is the rest of this batch -- it was typed
                    // at a modem that was not listening for commands.
                    glog!("CP/M modem: dial abandoned -- the guest sent a byte");
                    self.placing = None;
                    self.mode = Mode::Command;
                    self.result(&mut out, "NO CARRIER");
                    break;
                }
                Mode::Online => {
                    self.feed_online_byte(b, &mut out).await;
                    // **The call died under this batch**: the rest of it was
                    // data for a peer that is gone, not commands.  Fed on, a
                    // dropped upload's next kilobyte was echoed back into the
                    // guest after its NO CARRIER and filled the command line.
                    // (An escape leaves the call held, so `+++` is not this.)
                    if self.conn.is_none() {
                        break;
                    }
                }
            }
        }
        if self.mode == Mode::Dialing {
            self.poll_call(&mut out).await;
        }
        // A `+` or two left held with no third: once guard time has passed
        // they were data.  Checked every cycle, because a guest that types one
        // `+` and then waits sends no byte that would flush it.
        if self.mode == Mode::Online {
            self.release_stale_plus(Instant::now(), &mut out).await;
        }
        // Drain anything the peer has sent us while online, up to what the
        // guest's RX ring can still hold (backpressure) -- less what this call
        // has already put in `out` (an echo, `CONNECT`), or the caller's
        // `queue_rx` truncates the tail and peer bytes that should have stayed
        // in the socket are lost.
        if self.mode == Mode::Online {
            let budget = rx_budget.saturating_sub(out.len());
            self.poll_connection(&mut out, budget, guest_has_rx).await;
        }
        self.sync_pool();
        out
    }

    /// Accumulate a command-mode byte; on CR, dispatch the line.
    async fn feed_command_byte(&mut self, b: u8, out: &mut Vec<u8>) {
        // Backspace / DEL edit the line, and the echo must *erase*: a bare BS
        // only walks the cursor left (the character stays on the screen), and a
        // bare DEL prints as litter on a printing terminal — EGT8080 drops it
        // outright.  Echoing the raw byte therefore made the command line look
        // uneditable even though the buffer really had been trimmed, so a typo
        // could only be fixed by starting the line again.  Nothing is echoed
        // when the line is already empty, as a real modem does.
        if matches!(b, 0x08 | 0x7F) {
            if self.line.pop().is_some() && self.echo {
                out.extend_from_slice(b"\x08 \x08");
            }
            return;
        }
        // Commands are printable ASCII, so nothing else is stored or echoed, as
        // on the serial modem.  What a dropped upload was still sending lands
        // here, and one byte over 7Fh made the next command an ERROR.
        if !matches!(b, b'\r' | b'\n' | 0x00 | 0x20..=0x7E) {
            return;
        }
        if self.echo {
            out.push(b);
        }
        match b {
            b'\r' => {
                self.cr_at = Some(Instant::now());
                let line = std::mem::take(&mut self.line);
                if std::mem::take(&mut self.line_overflow) {
                    self.result(out, "ERROR");
                } else {
                    self.dispatch(&line, out).await;
                }
            }
            // Ignore LF and NUL; CR alone terminates a command.  NUL matters
            // as much as LF: an NVT telnet client writes a bare Return as
            // `CR NUL` (RFC 854), and that NUL used to land in this buffer and
            // prefix the *next* command, so every command after the first was
            // refused with ERROR because the line no longer began with "AT".
            // The first command in a session worked, which made it look like a
            // dialling problem rather than a parsing one.  A real modem ignores
            // NUL padding; so do we.
            b'\n' | 0x00 => {}
            _ => {
                if self.line.len() < 128 {
                    self.line.push(b);
                } else {
                    self.line_overflow = true;
                }
            }
        }
    }

    /// Handle one complete AT command line, walking a (possibly chained) body
    /// such as `ATE0Q0V1X4S0=1` left to right and applying each command.  `D`
    /// (dial), `A` (answer) and `O` (online) are terminal — they consume the
    /// rest and produce their own result; everything else sets state and the
    /// line ends with `OK`.
    async fn dispatch(&mut self, line: &[u8], out: &mut Vec<u8>) {
        let s: String = String::from_utf8_lossy(line).trim().to_ascii_uppercase();
        if s.is_empty() {
            return;
        }
        // Tolerate debris in front of the command, using the same rule as the
        // physical modem (`serial::skip_to_at`).  A guest that was mid-transfer
        // when the call ended leaves protocol bytes in flight, and the
        // printable ones land at the front of the next command line - an XMODEM
        // receiver asking for CRC mode sends 'C', so a stopped download turns
        // the next line into "CCATDT ethernetgateway".  Refusing that is
        // correct by the Hayes grammar and useless to the user, whose spelling
        // was right; nothing legitimate precedes AT.
        let s = crate::serial::skip_to_at(&s).unwrap_or(&s).to_string();
        let Some(body) = s.strip_prefix("AT") else {
            self.result(out, "ERROR");
            return;
        };
        let b = body.as_bytes();
        let mut i = 0;
        while i < b.len() {
            let c = b[i];
            i += 1;
            match c {
                b' ' => {}
                b'D' => {
                    // A call held by `+++` is still up: dialling over it left
                    // the old connection (a relay call keeps an SSH session
                    // to the master) alive and unreachable until the next
                    // hang-up.  Refused, as a held line refuses a new number;
                    // ATH first, or ATO to go back to it.
                    if self.conn.is_some() {
                        self.result(out, "ERROR");
                        return;
                    }
                    let target = &body[i..];
                    // `ATDL` and `ATDS<n>` redial and dial a stored number on
                    // the serial modem.  There is neither here, and they went
                    // out as calls to hosts named `L` and `S`.
                    if is_unsupported_dial(target) {
                        self.result(out, "ERROR");
                        return;
                    }
                    self.owes_no_carrier = false;
                    // A trailing `;` means "stay in command mode": OK and no
                    // call, as on the serial modem.
                    if target.trim_end().ends_with(';') {
                        self.result(out, "OK");
                        return;
                    }
                    // Dial consumes the rest of the line.
                    self.dial(target, out).await;
                    return;
                }
                b'A' => {
                    let _ = read_digit(b, &mut i);
                    self.answer_incoming(out).await;
                    return;
                }
                b'O' => {
                    let _ = read_digit(b, &mut i);
                    if self.conn.is_some() {
                        self.mode = Mode::Online;
                        self.result(out, "CONNECT");
                    } else {
                        self.owes_no_carrier = false;
                        self.result(out, "NO CARRIER");
                    }
                    return;
                }
                b'E' => self.echo = read_digit(b, &mut i) != 0,
                b'Q' => self.quiet = read_digit(b, &mut i) != 0,
                b'V' => self.verbose = read_digit(b, &mut i) != 0,
                // Range-checked here as `apply_profile` does on reload: a value
                // accepted with OK and saved by AT&W came back clamped, so the
                // guest's setting did not survive the round trip it was told it
                // had made.
                b'X' => match read_digit(b, &mut i) {
                    n @ 0..=4 => self.x_level = n,
                    _ => {
                        self.result(out, "ERROR");
                        return;
                    }
                },
                b'H' => {
                    let _ = read_digit(b, &mut i);
                    self.hangup(out, false);
                }
                b'Z' => {
                    // ATZ restores the *saved* profile, as on a real modem
                    // (and as the physical port's ATZ does); AT&F below is
                    // the one that ignores it and goes back to factory.  Both
                    // hang up first, as that port does: a held call left up
                    // had the next dial refused.
                    let _ = read_digit(b, &mut i);
                    self.hangup(out, false);
                    let p = self.saved.clone();
                    self.apply_profile(&p);
                }
                b'I' => {
                    let _ = read_digit(b, &mut i);
                    if !self.quiet {
                        out.extend_from_slice(b"\r\nCP/M virtual modem (Ethernet Gateway)\r\n");
                    }
                }
                b'S' => {
                    if !self.parse_s_register(b, &mut i, out) {
                        self.result(out, "ERROR");
                        return;
                    }
                }
                b'&' if i < b.len() => {
                    let sub = b[i];
                    i += 1;
                    let n = read_digit(b, &mut i);
                    match sub {
                        b'C' if n <= 1 => self.dcd_mode = n, // &C DCD handling
                        b'C' => {
                            self.result(out, "ERROR");
                            return;
                        }
                        b'D' => {}                 // &D DTR: accepted, not modeled
                        b'F' => {
                            // &F factory reset
                            self.hangup(out, false);
                            self.reset_defaults();
                        }
                        // &W used to fall into the catch-all below: it
                        // answered OK having stored nothing, which is the
                        // worst of both — the guest believed its init string
                        // was kept, and every return to the emulator quietly
                        // started over at factory defaults.
                        b'W' => self.save_profile(), // &W save the profile
                        _ => {}
                    }
                }
                // Another maker's command (`\Q1`, `%E0`) or an extended one
                // (`+FCLASS=0`, `#CID=1`), as the serial modem reads them: its
                // letter is not a command of ours.
                b'+' | b'#' => break,
                p if crate::serial::is_foreign_prefix(p)
                    && b.get(i).is_some_and(u8::is_ascii_alphabetic) =>
                {
                    i += 1;
                    let _ = read_digit(b, &mut i);
                }
                _ => {} // unknown: ignore leniently so a chain still succeeds
            }
        }
        self.result(out, "OK");
    }

    /// Carrier-wait timeout for a local serial-port peer-dial, from S7
    /// (seconds; power-on default 50).  `S7=0` selects the built-in
    /// `ANSWER_WAIT` fallback.  Bounds a TCP `ATDT host:port` too: its name
    /// lookup, and each address tried.
    fn carrier_wait(&self) -> Duration {
        match self.s_regs[7] {
            0 => ANSWER_WAIT,
            s => Duration::from_secs(s as u64),
        }
    }

    /// Dial an outbound call: the gateway's menu (keyword or number), a
    /// local serial Port A/B (peer-dial), `A@`/`B@`/`CPM@host` on another
    /// gateway, a phonebook number, or a TCP `host:port`.
    async fn dial(&mut self, target: &str, out: &mut Vec<u8>) {
        // Off the free lines for as long as this takes: a dial to the
        // gateway's menu goes online without `start_call`, and a caller must
        // not be the free line for its own call.  `service` resyncs.
        if let Some(reg) = self.pool.as_mut() {
            reg.set_idle(false);
        }
        // Dialling takes the line from a call still ringing in.  Left ringing,
        // it could be answered later over the call this dial makes.
        if self.drop_incoming() {
            glog!("CP/M modem: inbound call let go -- the guest dialled out");
        }
        let t = strip_dial_modifier(target);

        // This gateway's own menu, by keyword or by the built-in number — the
        // same two dial targets the *physical* serial modem answers.  Without
        // this the CP/M guest had no way to reach the gateway it is running
        // inside: `ATDT ethernetgateway` fell through to the TCP path, failed to
        // parse as `host:port`, and came back NO CARRIER.
        let lower = t.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "ethernetgateway" | "ethernet-gateway" | "ethernet gateway"
        ) || (crate::serial::is_phone_number(t)
            && crate::config::normalize_phone_number(t) == crate::serial::GATEWAY_PHONE_NUMBER)
        {
            self.dial_gateway_menu(out).await;
            return;
        }

        // A peer: a serial port ("A"/"B", optionally "A@<host>") or, with a
        // host, a CP/M endpoint ("CPM@<host>").  A bare label or a local host
        // rings the gateway's own port; a remote host targets an endpoint a
        // slave registered with this gateway's crossbar (master).
        let (label, host) = match t.split_once('@') {
            Some((l, h)) => (l.trim(), Some(h.trim()).filter(|h| !h.is_empty())),
            None => (t.trim(), None),
        };
        let peer = match (peer_label(label), host) {
            (Some(Peer::Cpm), None) => None, // `CPM` alone is a host name
            (p, _) => p,
        };
        if let Some(peer) = peer {
            // Peer-dialing is gated like the physical modem's ATD <Port>@<host>:
            // when the operator hasn't enabled it, behave like a failed dial
            // (no hint).  (ATDT to a TCP host below is not peer-dial and stays
            // ungated, matching the physical modem.)
            if !crate::config::get_config().allow_peer_dial {
                self.result(out, "NO CARRIER");
                return;
            }
            match (peer, host) {
                // A remote endpoint, named by the label the far side registered
                // -- `A`, `B` or `CPM` -- never by the spelling dialled:
                // `PORTA@<ip>` used to go out as `PORTA`, which no gateway
                // registers, so it failed where `A@<ip>` connected.
                (_, Some(h)) if !crate::serial::host_is_local_addr(h) => {
                    self.start_call(Box::pin(call_remote_peer(peer.wire_label(), h.to_string())));
                }
                // This gateway's CP/M endpoint.  It is a hunt group, not this
                // session: any *other* idle CP/M session may answer, as it may
                // a serial modem's `ATD CPM@<here>`.  This one cannot answer
                // itself: dialling, it is not a free line (cleared at the top
                // of `dial`), so with no other free member the line is busy at
                // once.
                (Peer::Cpm, _) => {
                    let wait = self.carrier_wait();
                    self.start_call(Box::pin(async move {
                        match crate::serial::request_cpm_call(wait).await {
                            Ok(duplex) => Placed::connected(duplex),
                            Err(why) => {
                                glog!("CP/M modem: dial to this gateway's CP/M endpoint: {why:?}");
                                Placed::Failed(crate::serial::peer_outcome_code(why))
                            }
                        }
                    }));
                }
                (Peer::Port(id), _) => {
                    let wait = self.carrier_wait();
                    self.start_call(Box::pin(async move {
                        match request_peer_call(id, wait).await {
                            Ok(duplex) => Placed::connected(duplex),
                            Err(why) => Placed::Failed(crate::serial::peer_outcome_code(why)),
                        }
                    }));
                }
            }
            return;
        }

        // A phone number is looked up in the dialup phonebook, as on the
        // physical modem; anything else is taken as a host.
        if let Some((host, port)) = resolve_host_port(t) {
            // Bounded by S7, like every other dial here and the physical
            // modem's: an unbounded connect to a host that drops SYNs waits
            // out the OS's own retry schedule (over two minutes on Linux),
            // and the guest -- spinning on its UART status for a result code
            // -- looks hung for all of it.
            let wait = self.carrier_wait();
            self.start_call(Box::pin(async move {
                match connect_host(&host, port, wait).await {
                    Ok(stream) => Placed::connected(stream),
                    Err(e) => {
                        glog!("CP/M modem: dial to {host} port {port} failed: {e}");
                        Placed::Failed("NO CARRIER")
                    }
                }
            }));
            return;
        }

        self.result(out, "NO CARRIER");
    }

    /// Begin a dial that has to wait.  Nothing is reported yet: the call is
    /// polled by [`Self::poll_call`] on each pump cycle, and a byte from the
    /// guest before it completes abandons it (see [`Self::service`]).
    fn start_call(&mut self, call: Placing) {
        self.placing = Some(call);
        self.placing_grace = true;
        self.mode = Mode::Dialing;
    }

    /// Poll the dial in progress once, without waiting for it.
    ///
    /// The dial used to be awaited in place, and the pump that runs the guest
    /// waited with it: for up to `S7` the CPU stood still, the guest could not
    /// type, and even the session's double ESC went unread.  Polled here, the
    /// guest runs on and a Hayes modem's rule holds: any key hangs up.
    async fn poll_call(&mut self, out: &mut Vec<u8>) {
        let Some(call) = self.placing.as_mut() else { return };
        let polled =
            std::future::poll_fn(|cx| std::task::Poll::Ready(call.as_mut().poll(cx))).await;
        let std::task::Poll::Ready(placed) = polled else { return };
        self.placing = None;
        self.placing_grace = false;
        match placed {
            Placed::Connected { conn, keepalive } => {
                self.conn = Some(conn);
                self.relay_keepalive = keepalive;
                self.mode = Mode::Online;
                self.result(out, "CONNECT");
            }
            Placed::Failed(code) => {
                self.mode = Mode::Command;
                self.result(out, code);
            }
        }
    }

    /// Dial this gateway's own menu over an in-memory duplex, the way the
    /// physical modem's `dial_ethernet_gateway` does.  The spawned session is
    /// built with `new_cpm_menu`, which carries **raw serial semantics** — no
    /// telnet IAC negotiation, whose bytes would reach the CP/M guest as
    /// garbage — so the guest sees the same clean menu a serial caller does.
    async fn dial_gateway_menu(&mut self, out: &mut Vec<u8>) {
        let Some(ctx) = self.menu.as_ref() else {
            self.result(out, "NO CARRIER"); // no session behind us (tests)
            return;
        };
        let shutdown = ctx.shutdown.clone();
        let restart = ctx.restart.clone();
        let lockouts = ctx.lockouts.clone();
        let inherited = ctx.inherited.clone();

        // Generous buffer: the guest drains its RX ring a batch at a time.
        let (session_side, modem_side) = tokio::io::duplex(65536);
        let (session_read, session_write) = tokio::io::split(session_side);
        let writer: super::SharedWriter =
            std::sync::Arc::new(tokio::sync::Mutex::new(super::StallLimit::boxed(session_write)));

        tokio::spawn(menu_session(
            Box::new(session_read),
            writer,
            shutdown,
            restart,
            lockouts,
            inherited,
        ));

        self.conn = Some(Box::new(modem_side));
        self.mode = Mode::Online;
        self.result(out, "CONNECT");
    }

    /// Online mode: forward one byte to the peer, tracking the (simplified)
    /// `+++` escape — three consecutive `+` returns to command mode with the
    /// call held.  A `+` that may begin the escape is **held back**, and
    /// released in order if the run turns out not to be one: when a different
    /// byte arrives, or when guard time passes with no third `+`
    /// ([`Self::release_stale_plus`]) -- so data containing a stray `+` is
    /// delayed, never dropped.  The first `+` only starts an escape run if it
    /// was preceded by at least the S12 guard time of idle (default 1 s), so a
    /// `+++` inside a continuous data stream (e.g. a binary file transfer) is
    /// treated as data, not the escape.  (The trailing guard is not modelled:
    /// the third `+` escapes at once.)
    async fn feed_online_byte(&mut self, b: u8, out: &mut Vec<u8>) {
        let now = Instant::now();
        // A `+` held for longer than guard time is data, whatever comes next:
        // without this, a slow second `+` would continue the run and the
        // three need not be anywhere near each other.
        self.release_stale_plus(now, out).await;
        if self.mode != Mode::Online {
            return; // the release found the peer gone
        }
        // The escape character is S2's, as on the physical modem, and above
        // 127 there is none (Hayes; `PlusEscape::feed` in serial.rs).
        if self.s_regs[2] <= 127 && b == self.s_regs[2] {
            // A candidate first '+' needs a preceding idle gap (the S12
            // guard); once a run has started, the rest continue it.
            let starts = self.plus_run > 0
                || self
                    .last_online_at
                    .map(|t| now.duration_since(t) >= self.escape_guard())
                    .unwrap_or(true);
            if starts {
                // Held back, not forwarded - which is what a real modem does,
                // and what this gateway's *physical* modem already did (see
                // the escape handling in `serial.rs`, which holds and only
                // flushes on a broken sequence).  Sending them on meant every
                // peer saw "+++" whenever a guest hung up, and a guest that
                // hangs up on exit - EGT8080 now does - makes that every
                // session.  If the run turns out not to be an escape, the held
                // characters are flushed below in order, so nothing is lost;
                // only delayed by the byte that breaks the run.
                self.plus_run += 1;
                self.plus_at = Some(now);
                if self.plus_run >= 3 {
                    self.plus_run = 0;
                    self.mode = Mode::Command;
                    self.result(out, "OK"); // escaped to command mode, call held
                }
                return;
            }
            // A '+' inside a data stream: ordinary data, so fall through.
        }
        // Not an escape, or the run broke: flush anything held, then this byte.
        let held = std::mem::replace(&mut self.plus_run, 0) as usize;
        let mut bytes = vec![self.s_regs[2]; held];
        bytes.push(b);
        if !self.write_to_peer(&bytes).await {
            self.hangup(out, true);
            return;
        }
        self.last_online_at = Some(now);
    }

    /// Release a `+` or two held for an escape that never completed, once
    /// guard time has passed since the last of them.  Without it a lone `+`
    /// typed at a remote's prompt sat here until the next keystroke, and if
    /// none came it never reached the remote at all.
    ///
    /// Not with `S12=0`: there "no guard" means any `+++` escapes however it
    /// is paced, and a zero timeout would release a held `+` between two
    /// pump cycles, before the guest's next `+` could arrive.  A held `+` is
    /// then flushed only by the byte after it, as before.
    async fn release_stale_plus(&mut self, now: Instant, out: &mut Vec<u8>) {
        let guard = self.escape_guard();
        if self.plus_run == 0 || guard.is_zero() {
            return;
        }
        let Some(at) = self.plus_at else { return };
        if now.saturating_duration_since(at) < guard {
            return;
        }
        let held = std::mem::replace(&mut self.plus_run, 0) as usize;
        // They were data, and the last of them is the last data byte.
        self.last_online_at = Some(at);
        if !self.write_to_peer(&vec![self.s_regs[2]; held]).await {
            self.hangup(out, true);
        }
    }

    /// Write to the far end, if there is one.  False means the call is dead:
    /// the write failed, or made no progress for [`WRITE_STALL`].
    async fn write_to_peer(&mut self, bytes: &[u8]) -> bool {
        let Some(conn) = self.conn.as_mut() else { return true };
        matches!(tokio::time::timeout(WRITE_STALL, conn.write_all(bytes)).await, Ok(Ok(())))
    }

    /// The `+++` escape guard time from S12 (in 1/50-second units; default
    /// 50 = 1 s).  `S12=0` disables the guard (any `+++` escapes).
    fn escape_guard(&self) -> Duration {
        Duration::from_millis(self.s_regs[12] as u64 * 20)
    }

    /// Non-blocking-ish poll of the connection for received bytes, reading at
    /// most `rx_budget` bytes so a full guest RX ring leaves bytes in the
    /// socket/duplex (TCP / duplex backpressure) rather than losing them.
    /// Collect whatever the peer has sent, up to `rx_budget` bytes.
    ///
    /// This runs once per emulator CPU batch, and a batch ends at every
    /// BDOS/BIOS/HBIOS trap — so it is on the per-character path of any program
    /// doing console or serial I/O.  `READ_POLL` is therefore only affordable
    /// when the guest is genuinely idle.  When it still holds unread bytes
    /// (`guest_has_rx`) the probe must not wait at all: the guest is working
    /// through a burst that already arrived and will trap again within
    /// microseconds, so waiting `READ_POLL` per trap would cap the *display* of
    /// a received burst at ~330 char/s however fast the peer delivered it.
    ///
    /// The wait is kept for the empty-ring case, and that is deliberate: it is
    /// what stops a guest that polls in a tight trap loop from spinning this
    /// function on the socket and burning a core while nothing is happening.
    async fn poll_connection(&mut self, out: &mut Vec<u8>, rx_budget: usize, guest_has_rx: bool) {
        if rx_budget == 0 {
            return; // guest ring full — don't read, let the peer stall
        }
        if !self.held_rx.is_empty() {
            let n = rx_budget.min(self.held_rx.len());
            out.extend(self.held_rx.drain(..n));
            return;
        }
        let Some(conn) = self.conn.as_mut() else { return };
        let mut buf = [0u8; 1024];
        let cap = rx_budget.min(buf.len());
        let read = if guest_has_rx {
            // Guest has work in hand: probe, never wait.
            match super::cpm_emu::poll_once(conn.read(&mut buf[..cap])) {
                Some(r) => r,
                None => return, // nothing ready this instant
            }
        } else {
            match tokio::time::timeout(READ_POLL, conn.read(&mut buf[..cap])).await {
                Ok(r) => r,
                Err(_) => return, // timeout: nothing waiting
            }
        };
        match read {
            Ok(0) => self.hangup(out, true), // peer closed
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(_) => self.hangup(out, true),
        }
    }

    /// Hang up a call held by `+++` whose far end has gone, and say so, as the
    /// serial modem does (`serial::watch_parked_call`).
    fn watch_held_call(&mut self, out: &mut Vec<u8>) {
        const HELD_RX_MAX: usize = 64 * 1024;
        if self.mode == Mode::Command
            && let Some(conn) = self.conn.as_mut()
        {
            let mut buf = [0u8; 1024];
            let room = HELD_RX_MAX.saturating_sub(self.held_rx.len()).min(buf.len());
            if room > 0 {
                match super::cpm_emu::poll_once(conn.read(&mut buf[..room])) {
                    None => {}
                    Some(Ok(n)) if n > 0 => self.held_rx.extend(&buf[..n]),
                    Some(_) => {
                        self.hangup(out, false);
                        self.owes_no_carrier = true;
                    }
                }
            }
        }
        // Before a RING whatever is typed: after the answer it would read as
        // the end of the new call.
        if self.owes_no_carrier
            && self.mode == Mode::Command
            && (self.line.is_empty() || self.incoming.is_some())
        {
            self.owes_no_carrier = false;
            self.result(out, "NO CARRIER");
        }
    }

    /// Drop the connection and return to command mode.  `carrier_lost` emits
    /// NO CARRIER (peer hangup); a clean local `ATH` emits nothing extra.
    fn hangup(&mut self, out: &mut Vec<u8>, carrier_lost: bool) {
        self.conn = None;
        self.held_rx.clear();
        self.owes_no_carrier = false;
        self.relay_keepalive = None; // drop the relay SSH session, if any
        self.mode = Mode::Command;
        self.plus_run = 0;
        if carrier_lost {
            self.result(out, "NO CARRIER");
        }
    }

    /// Emit RINGs for a pending inbound call on the RING cadence, keeping the
    /// caller waiting (progress `0`); auto-answer once S0 rings are reached.
    /// Drops the call if the caller has gone away.
    async fn service_ring(&mut self, out: &mut Vec<u8>) {
        let now = Instant::now();
        if self.ring_at.map(|t| now < t).unwrap_or(true) && self.rings > 0 {
            return; // not time for the next ring yet
        }
        let Some(call) = self.incoming.as_ref() else { return };
        if !crate::serial::tell_caller_ringing(&call.progress) {
            // Caller gave up, cancelled or not listening — stop ringing.
            self.incoming = None;
            self.ring_at = None;
            self.rings = 0;
            return;
        }
        self.result(out, "RING");
        self.rings = self.rings.saturating_add(1);
        self.ring_at = Some(now + RING_EVERY);
        if self.autoanswer > 0 && self.rings >= self.autoanswer {
            self.answer_incoming(out).await;
        }
    }

    /// Answer a pending inbound call: acknowledge the caller (progress `1`),
    /// go online against its duplex, and emit CONNECT.  A no-op (NO CARRIER)
    /// if nothing is ringing.
    async fn answer_incoming(&mut self, out: &mut Vec<u8>) {
        let Some(call) = self.incoming.take() else {
            self.result(out, "NO CARRIER");
            return;
        };
        self.ring_at = None;
        self.rings = 0;
        // **A caller who has gone gets no CONNECT.**  Its wait (the relay's, or
        // its S7) can run out between two RINGs, and the guest's ATA lands in
        // that gap.  The send failing is how that shows; ignoring it gave the
        // guest CONNECT and then, on the next poll, NO CARRIER -- the shape the
        // physical modem refuses at the same point (`serial.rs`, "abort before
        // emitting a spurious CONNECT toward a dead bridge").  Never awaited,
        // and never full: see `tell_caller_ringing`.
        if call.progress.try_send(1).is_err() {
            self.result(out, "NO CARRIER");
            return;
        }
        self.conn = Some(Box::new(call.bridge));
        self.mode = Mode::Online;
        self.result(out, "CONNECT");
    }

    /// Parse an `S<n>` clause at `b[*i-1]=='S'`: `S<n>=<v>` sets a register,
    /// `S<n>?` queries it (emitting the value), bare `S<n>` selects it (no-op).
    ///
    /// False is an ERROR: no such register, or a value that is missing or over
    /// 255.  Each used to answer OK having stored something else or nothing.
    /// Spaces before the value are allowed, as on the serial modem.
    fn parse_s_register(&mut self, b: &[u8], i: &mut usize, out: &mut Vec<u8>) -> bool {
        let reg = read_number(b, i) as usize;
        if *i < b.len() && b[*i] == b'=' {
            *i += 1;
            while b.get(*i) == Some(&b' ') {
                *i += 1;
            }
            if !b.get(*i).is_some_and(u8::is_ascii_digit) {
                return false;
            }
            let Ok(val) = u8::try_from(read_number(b, i)) else { return false };
            let Some(slot) = self.s_regs.get_mut(reg) else { return false };
            *slot = val;
            if reg == 0 {
                self.autoanswer = val; // S0 mirrors auto-answer
            }
        } else if *i < b.len() && b[*i] == b'?' {
            *i += 1;
            let Some(v) = self.s_regs.get(reg).copied() else { return false };
            if !self.quiet {
                out.extend_from_slice(format!("\r\n{v:03}\r\n").as_bytes());
            }
        }
        true
    }

    /// Emit a Hayes result code, honouring `ATQ` (quiet), `ATV` (verbose vs
    /// numeric) and `ATX` (below X3, BUSY / NO ANSWER collapse to NO CARRIER,
    /// as a modem without call-progress detection does).  Framed with S3/S4,
    /// as the physical modem frames them.
    fn result(&self, out: &mut Vec<u8>, code: &str) {
        if self.quiet {
            return;
        }
        // Below X3, as the physical modem and a real Hayes do: BUSY and NO
        // ANSWER need call-progress detection, which X3 and up report.
        let code = if self.x_level < 3 && matches!(code, "BUSY" | "NO ANSWER") {
            "NO CARRIER"
        } else {
            code
        };
        let (cr, lf) = (self.s_regs[3], self.s_regs[4]);
        if self.verbose {
            out.extend_from_slice(&[cr, lf]);
            out.extend_from_slice(code.as_bytes());
            out.extend_from_slice(&[cr, lf]);
        } else {
            let n: u8 = match code {
                "OK" => b'0',
                "CONNECT" => b'1',
                "RING" => b'2',
                "NO CARRIER" => b'3',
                "BUSY" => b'7',
                "NO ANSWER" => b'8',
                _ => b'4', // ERROR and anything unmapped
            };
            out.push(n);
            out.push(cr);
        }
    }
}

/// Dial an endpoint on another gateway: `label` (`A`, `B` or `CPM`) at
/// `host`.  On a slave the address goes to the master, which resolves or
/// crossbars it; on a master or a standalone gateway it is claimed from the
/// crossbar registry directly.
///
/// **Every failure is logged**, as the serial modem logs its own: the
/// guest hears only a result code, and a slave whose master refused the
/// relay -- wrong password, relays switched off -- used to say NO CARRIER
/// and leave nothing anywhere to say why.
async fn call_remote_peer(label: &'static str, host: String) -> Placed {
    let cfg = crate::config::get_config();
    let addr = format!("{label}@{host}");
    if cfg.gateway_role == "slave" {
        let target = crate::relay::RelayTarget::Peer { addr: addr.clone() };
        return match crate::relay::connect_master_relay(
            &cfg.slave_master_host,
            cfg.slave_master_port,
            &cfg.slave_master_username,
            &cfg.slave_master_password,
            &target,
            "CPM",
        )
        .await
        {
            Ok(crate::relay::MasterRelay { _session, stream }) => Placed::Connected {
                conn: Box::new(stream),
                keepalive: Some(Box::new(_session)),
            },
            Err(e) => {
                glog!(
                    "CP/M modem: dial to {addr} through master {}:{} failed: {e}",
                    cfg.slave_master_host,
                    cfg.slave_master_port
                );
                Placed::Failed("NO CARRIER")
            }
        };
    }
    let Ok(ip) = host.parse::<std::net::IpAddr>() else {
        glog!("CP/M modem: dial to {addr}: a remote endpoint is named by its IP address");
        return Placed::Failed("NO CARRIER");
    };
    // `CONNECT` is only written for `Answered`: the guest's software treats
    // it as carrier, so it must not stand for a channel that was merely
    // claimed.  Busy and no-answer are told apart exactly as the local
    // peer-dial tells them, and `result` folds both to NO CARRIER below X3.
    match crate::relay::claim_remote_peer(ip, label).await {
        crate::relay::PeerClaim::Answered(dup) => Placed::connected(dup),
        crate::relay::PeerClaim::Failed(why) => {
            glog!("CP/M modem: dial to {addr}: {why:?}");
            Placed::Failed(crate::serial::peer_outcome_code(why))
        }
        crate::relay::PeerClaim::NotRegistered => {
            glog!("CP/M modem: dial to {addr}: no such endpoint is registered here");
            Placed::Failed("NO CARRIER")
        }
    }
}

/// The menu session a `ATDT ethernetgateway` dial runs, as an already-boxed
/// `Send` future.
///
/// The boxing is load-bearing, not style: that session may itself start the
/// CP/M emulator, whose modem can dial the menu again, so the future's type is
/// **recursive**.  Spawning an inline `async` block asks the compiler to decide
/// `Send` for a type defined in terms of itself, and it gives up ("cannot
/// satisfy `impl Future: Send`").  Declaring `Send` in this signature cuts the
/// cycle: every nesting level is proved against the trait object, not the
/// concrete future.  (The nesting itself is bounded by the user — each level is
/// a real session someone chose to open, exactly as on the physical modem.)
fn menu_session(
    reader: Box<dyn AsyncRead + Unpin + Send>,
    writer: super::SharedWriter,
    shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
    restart: std::sync::Arc<std::sync::atomic::AtomicBool>,
    lockouts: super::LockoutMap,
    inherited: super::Inherited,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    Box::pin(async move {
        let mut session = super::TelnetSession::new_cpm_menu(
            reader,
            writer.clone(),
            shutdown,
            restart,
            lockouts,
            inherited,
        );
        if let Err(e) = session.run().await {
            // A hangup closes our end of the duplex, so the session's next
            // write fails - that is how this session *normally* ends, and
            // logging it as an error trains the reader to skip the very lines
            // a real fault would appear in.  Only genuine failures are logged.
            if !super::is_normal_disconnect(&e) {
                crate::glog!("CP/M modem: gateway menu session error: {}", e);
            }
        }
        let mut w = writer.lock().await;
        let _ = w.shutdown().await;
    })
}

/// Parse the saved `S0,S1,...` list, leaving any register the string does not
/// cover (or cannot be read as a byte) at its power-on value.
fn parse_s_regs(s: &str) -> [u8; 28] {
    let mut regs = default_s_regs();
    if s.trim().is_empty() {
        return regs;
    }
    for (i, part) in s.split(',').enumerate() {
        if i >= regs.len() {
            break;
        }
        if let Ok(v) = part.trim().parse::<u8>() {
            regs[i] = v;
        }
    }
    regs
}

/// Format the S-registers for the config file: the same comma-separated shape
/// `serial_a_s_regs` uses.
fn format_s_regs(regs: &[u8; 28]) -> String {
    regs.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(",")
}

/// Power-on S-register defaults (S0..S27); mirrors a typical Hayes modem.
fn default_s_regs() -> [u8; 28] {
    let mut s = [0u8; 28];
    s[2] = 43; // escape char '+'
    s[3] = 13; // CR
    s[4] = 10; // LF
    s[5] = 8; // backspace
    s[7] = 50; // wait for carrier (seconds)
    s[12] = 50; // escape guard time (1/50 s)
    s
}

/// Read a single decimal digit at `b[*i]` (advancing `i`); 0 if none.
fn read_digit(b: &[u8], i: &mut usize) -> u8 {
    if *i < b.len() && b[*i].is_ascii_digit() {
        let v = b[*i] - b'0';
        *i += 1;
        v
    } else {
        0
    }
}

/// Read a (multi-digit) decimal number at `b[*i]` (advancing `i`); 0 if none.
fn read_number(b: &[u8], i: &mut usize) -> u16 {
    let mut n: u16 = 0;
    while *i < b.len() && b[*i].is_ascii_digit() {
        n = n.saturating_mul(10).saturating_add((b[*i] - b'0') as u16);
        *i += 1;
    }
    n
}

/// A peer endpoint a dial string can name.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Peer {
    Port(SerialPortId),
    Cpm,
}

impl Peer {
    /// The label the endpoint is registered under, which is what goes on the
    /// wire -- whatever spelling was dialled.
    fn wire_label(self) -> &'static str {
        match self {
            Peer::Port(SerialPortId::A) => "A",
            Peer::Port(SerialPortId::B) => "B",
            Peer::Cpm => "CPM",
        }
    }
}

/// Map a dial-string label to a peer endpoint, if it names one.  The line is
/// already upper-cased by `dispatch`.
fn peer_label(label: &str) -> Option<Peer> {
    match label {
        "A" | "PORTA" => Some(Peer::Port(SerialPortId::A)),
        "B" | "PORTB" => Some(Peer::Port(SerialPortId::B)),
        "CPM" => Some(Peer::Cpm),
        _ => None,
    }
}

/// Strip a leading tone/pulse modifier from a dial target, as it arrived after
/// the `D` and before any trimming.
///
/// The position matters: a `T` or `P` is only a modifier where it sits against
/// the `D` (`ATDT host`).  Stripping after trimming ate the first letter of
/// every host beginning with those letters — `ATD telnetbible.com` dialled
/// `elnetbible.com`, silently — because the spaced form leaves no modifier to
/// strip.  (The physical modem sidesteps this by honouring modifiers only
/// inside a phone-like string.)  `ATDThost` with no space is ambiguous by
/// nature and is still read as a modifier, which is what a user typing it
/// means.
fn strip_dial_modifier(target: &str) -> &str {
    match target.strip_prefix(['T', 'P']) {
        Some(rest) => rest.trim(),
        None => target.trim(),
    }
}

/// `ATDL` (redial) or `ATDS<n>` (dial a stored number): what follows the `D`,
/// upper-cased.  Only the whole form, by the serial modem's rule, so a host
/// that merely starts with those letters still dials.
fn is_unsupported_dial(target: &str) -> bool {
    let t = target.trim_end();
    t == "L" || t.strip_prefix('S').is_some_and(|n| n.trim().bytes().all(|b| b.is_ascii_digit()))
}

/// Connect to `host`, trying each address its name has.  `wait` (S7) bounds
/// the lookup and each attempt, as on the serial modem: one bound for them all
/// was spent on a dead first address, and a good second was never tried.
async fn connect_host(host: &str, port: u16, wait: Duration) -> std::io::Result<tokio::net::TcpStream> {
    let addrs: Vec<std::net::SocketAddr> =
        tokio::time::timeout(wait, tokio::net::lookup_host((host, port))).await??.collect();
    let stream = first_to_connect(&addrs, wait, tokio::net::TcpStream::connect).await?;
    // The guest's bytes are written one at a time; without this most of each
    // block waits for the far end to acknowledge its first byte.
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// The first of `addrs` that `connect` reaches, each given `wait`; else the
/// last one's error.
async fn first_to_connect<T, F, Fut>(
    addrs: &[std::net::SocketAddr],
    wait: Duration,
    connect: F,
) -> std::io::Result<T>
where
    F: Fn(std::net::SocketAddr) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<T>>,
{
    let mut failed = std::io::Error::new(std::io::ErrorKind::NotFound, "the name has no address");
    for &addr in addrs {
        match tokio::time::timeout(wait, connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => failed = e,
            Err(_) => failed = std::io::ErrorKind::TimedOut.into(),
        }
    }
    Err(failed)
}

/// Resolve an ordinary (non-keyword, non-serial-port) dial target to the host
/// and port to connect to, or `None` for a target that can't be dialed.
///
/// A phone number goes through the dialup phonebook, as on the physical modem;
/// anything else is a host, and a host with no `:port` gets telnet's port 23.
/// That default is the fix for the reported failure: requiring an explicit port
/// meant a plain `ATDT somehost` could only ever answer NO CARRIER.
fn resolve_host_port(t: &str) -> Option<(String, u16)> {
    let resolved = if crate::serial::is_phone_number(t) {
        crate::config::lookup_dialup_number(t)?
    } else {
        t.to_string()
    };
    if resolved.trim().is_empty() {
        return None;
    }
    // **The serial modem's own rule**, not a third copy: this used to split at
    // the last `:`, so `ATDT fe80::1` called host `fe80:` on port 1 -- the bug
    // `dial_host_port` was written to end for the serial modem and its relay.
    // A bare host or IPv6 address takes port 23; `[v6]:port` and `host:port`
    // name one.
    let (host, port) = crate::serial::dial_host_port(&resolved)?;
    if host.trim().is_empty() {
        return None;
    }
    Some((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **The outbound TCP dial is bounded by S7, for each address.**  A connect
    /// to a host that drops SYNs waited out the OS retry schedule -- minutes --
    /// with the guest polling for a result code; and one bound for the whole
    /// name was spent on a dead first address.  No loopback peer can make a
    /// connect hang, so the connect is a stand-in; that the dial comes through
    /// here with S7 is pinned on the source.
    #[tokio::test(start_paused = true)]
    async fn test_the_tcp_dial_gives_each_address_its_s7() {
        let addr = |last: u8| std::net::SocketAddr::from(([192, 0, 2, last], 23));
        let connect = |a: std::net::SocketAddr| async move {
            if a == addr(1) {
                std::future::pending::<()>().await;
            }
            Ok::<_, std::io::Error>(a)
        };
        let wait = Duration::from_secs(50);
        let started = Instant::now();
        let got = first_to_connect(&[addr(1), addr(2)], wait, connect).await;
        assert_eq!(got.unwrap(), addr(2), "the second address was never tried");
        assert!(started.elapsed() >= wait && started.elapsed() < wait * 2);
        let dead = first_to_connect(&[addr(1)], wait, connect).await;
        assert_eq!(dead.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        assert!(first_to_connect(&[], wait, connect).await.is_err());

        let src = include_str!("cpm_modem.rs").replace("\r\n", "\n");
        let src = &src[..src.find("#[cfg(test)]\nmod tests").unwrap()];
        assert_eq!(src.matches("TcpStream::connect").count(), 1, "a second TCP connect appeared");
        let before = &src[..src.find("connect_host(&host, port, wait)").expect("the dial moved")];
        let bound = before.rfind("let wait = ").expect("the bound is named");
        assert!(before[bound..].starts_with("let wait = self.carrier_wait();"), "the bound is no longer S7");
    }

    /// The guest's bytes go out one write each, so the socket must not hold
    /// them back (`TCP_NODELAY`), as on the serial modem's dial.
    #[tokio::test]
    async fn test_a_dialled_socket_does_not_hold_bytes_back() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let stream = connect_host("127.0.0.1", port, Duration::from_secs(10)).await.unwrap();
        assert!(stream.nodelay().unwrap());
    }

    #[tokio::test]
    async fn test_disabled_is_inert() {
        let mut m = CpmModem::new(false);
        assert!(m.service(b"ATZ\r".to_vec(), 65536, false).await.is_empty());
    }

    #[tokio::test]
    async fn test_bare_at_ok_and_echo() {
        let mut m = CpmModem::new(true);
        let out = m.service(b"AT\r".to_vec(), 65536, false).await;
        let s = String::from_utf8_lossy(&out);
        assert!(s.contains("AT")); // echoed
        assert!(s.contains("OK"));
    }

    /// The same debris tolerance the physical modem has: an XMODEM `C` left in
    /// flight by a stopped transfer must not cost the user a refused command.
    #[tokio::test]
    async fn test_debris_before_at_is_skipped() {
        let mut m = CpmModem::new(true);
        let out = m.service(b"CCATZ\r".to_vec(), 65536, false).await;
        let s = String::from_utf8_lossy(&out);
        assert!(s.contains("OK") && !s.contains("ERROR"), "{s:?}");
        // A line with no AT in it at all is still an error.
        let out = m.service(b"CCCC\r".to_vec(), 65536, false).await;
        assert!(String::from_utf8_lossy(&out).contains("ERROR"));
    }

    #[tokio::test]
    async fn test_non_at_line_errors() {
        let mut m = CpmModem::new(true);
        let out = m.service(b"HELLO\r".to_vec(), 65536, false).await;
        assert!(String::from_utf8_lossy(&out).contains("ERROR"));
    }

    #[tokio::test]
    async fn test_echo_toggle_and_init_string_ok() {
        let mut m = CpmModem::new(true);
        let _ = m.service(b"ATE0\r".to_vec(), 65536, false).await;
        // Echo now off: an init string returns OK without echoing the command.
        let out = m.service(b"ATQ0V1S0=0\r".to_vec(), 65536, false).await;
        let s = String::from_utf8_lossy(&out);
        assert!(!s.contains("ATQ0")); // not echoed
        assert!(s.contains("OK"));
    }

    /// Another maker's prefixed command changes nothing of ours, and the
    /// chain goes on after it.
    #[tokio::test]
    async fn test_a_foreign_prefix_takes_its_letter_with_it() {
        for line in ["AT\\Q1", "AT%E0", "AT-V0", "AT*Q1", "AT#E0=1", "AT+FCLASS=0", "AT\\A3"] {
            let mut m = CpmModem::new(true);
            let out = m.service(format!("{line}\r").into_bytes(), 65536, false).await;
            assert!(String::from_utf8_lossy(&out).contains("OK"), "{line}");
            assert!(m.echo && m.verbose && !m.quiet, "{line} changed a setting of ours");
        }
        let mut m = CpmModem::new(true);
        m.service(b"AT\\Q1E0\r".to_vec(), 65536, false).await;
        assert!(!m.echo && !m.quiet);
    }

    /// Pump the modem with no guest bytes until a dial in progress finishes,
    /// as the emulator's loop does between CPU batches.
    async fn settle(m: &mut CpmModem) -> Vec<u8> {
        let mut out = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        while m.mode == Mode::Dialing {
            assert!(Instant::now() < deadline, "the dial never finished");
            out.extend(m.service(Vec::new(), 65536, false).await);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        out
    }

    /// **A dial runs with the guest, and any key hangs it up**, as on a Hayes
    /// modem.  The call here never completes, as a far end that never answers
    /// does not; the guest's line ending is not a key, and the next byte is.
    #[tokio::test]
    async fn test_a_key_abandons_a_dial_in_progress() {
        let mut m = CpmModem::new(true);
        m.start_call(Box::pin(std::future::pending()));
        // The second half of a CR LF that sent the ATD.
        let out = m.service(b"\n".to_vec(), 65536, false).await;
        assert!(out.is_empty(), "the line ending was answered: {out:?}");
        assert!(m.mode == Mode::Dialing, "the line ending hung up the dial");
        // Pumped with nothing typed, it keeps dialling.
        assert!(m.service(Vec::new(), 65536, false).await.is_empty());
        assert!(m.mode == Mode::Dialing);
        // A key.  The rest of the batch is spent with it, not run as a command.
        let out = m.service(b"xAT\r".to_vec(), 65536, false).await;
        let s = String::from_utf8_lossy(&out).to_string();
        assert!(s.contains("NO CARRIER"), "{s:?}");
        assert!(!s.contains("OK"), "the batch after the key ran as a command: {s:?}");
        assert!(m.mode == Mode::Command && m.placing.is_none() && m.conn.is_none());
        // Only the first byte after the dial is excused: a LF typed later hangs up.
        m.start_call(Box::pin(std::future::pending()));
        let _ = m.service(b"y".to_vec(), 65536, false).await;
        assert!(m.mode == Mode::Command, "the first byte after ATD must count when it is a key");
        m.start_call(Box::pin(std::future::pending()));
        let _ = m.service(b"\n".to_vec(), 65536, false).await;
        let out = m.service(b"\n".to_vec(), 65536, false).await;
        assert!(String::from_utf8_lossy(&out).contains("NO CARRIER"), "a second LF is a key");
    }

    /// The far end's answer is reported when it comes, through the same poll:
    /// a failed call's own code, and a connected one's `CONNECT`, online.
    #[tokio::test]
    async fn test_a_dial_reports_its_outcome_when_it_completes() {
        let mut m = CpmModem::new(true);
        m.start_call(Box::pin(async { Placed::Failed("BUSY") }));
        let out = settle(&mut m).await;
        assert!(String::from_utf8_lossy(&out).contains("BUSY"), "{out:?}");
        assert!(m.mode == Mode::Command);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut out = m.service(format!("ATDT 127.0.0.1:{port}\r").into_bytes(), 65536, false).await;
        out.extend(settle(&mut m).await);
        let s = String::from_utf8_lossy(&out).to_string();
        assert!(s.contains("CONNECT"), "{s:?}");
        assert!(m.mode == Mode::Online && m.conn.is_some());
    }

    #[tokio::test]
    async fn test_nvt_cr_nul_line_endings_do_not_break_the_next_command() {
        // An NVT telnet client sends Return as CR NUL.  Every command after the
        // first used to fail: the NUL sat in the line buffer and prefixed the
        // next line, so it no longer started with "AT" and came back ERROR —
        // reported from a real session, where a correct `ATDT host:port` was
        // refused while the identical first command had been accepted.
        let mut m = CpmModem::new(true);
        // First command: a dial that fails, leaving us in command mode.  The
        // target is a **closed loopback port**, not an unresolvable name.  A
        // `.invalid` host (RFC 2606) looks hermetic and is not: a resolver with
        // a `search` domain whose zone has a wildcard record appends it, so
        // `nowhere.invalid` resolved to a real parking address and this test
        // dialled a stranger's server and waited out the OS connect timeout --
        // measured at 134 s, 83% of the whole suite's runtime, and it passed on
        // the timeout rather than on the resolution failure the comment claimed.
        // Loopback port 1 is refused immediately and needs no resolver at all.
        // The NUL after the CR is also the dial's grace byte: were it read as a
        // keypress, the dial would be abandoned before it began -- `NO CARRIER`
        // either way, so the mode is checked first.
        let mut out = m.service(b"ATDT 127.0.0.1:1\r\0".to_vec(), 65536, false).await;
        assert!(m.mode == Mode::Dialing, "the NUL of a CR NUL hung up the dial");
        out.extend(settle(&mut m).await);
        let first = String::from_utf8_lossy(&out).to_string();
        assert!(first.contains("NO CARRIER"), "first command: {first}");
        // Second command must be parsed, not refused because of the NUL.
        let out = m.service(b"ATI4\r\0".to_vec(), 65536, false).await;
        let second = String::from_utf8_lossy(&out).to_string();
        assert!(
            !second.contains("ERROR"),
            "a CR NUL line ending must not poison the next command: {second}"
        );
        assert!(second.contains("OK"), "second command should succeed: {second}");
        // And a third, to prove nothing accumulates.
        let out = m.service(b"AT\r\0".to_vec(), 65536, false).await;
        let third = String::from_utf8_lossy(&out).to_string();
        assert!(third.contains("OK") && !third.contains("ERROR"), "third: {third}");
        // A *bare* Return from the same client must stay silent, the way a real
        // modem answers an empty line.  This is the case the NUL arm above
        // uniquely carries: `skip_to_at` rescues a NUL that *prefixes* a real
        // command, so with only the asserts above this test passes even with
        // the NUL arm deleted.  A line holding nothing but the NUL has no "AT"
        // for the debris-skipper to find, so it reaches `strip_prefix` and
        // comes back ERROR -- an empty Return answering with an error.
        let out = m.service(b"\r\0\r\0".to_vec(), 65536, false).await;
        let blank = String::from_utf8_lossy(&out).to_string();
        assert!(
            !blank.contains("ERROR"),
            "a bare CR NUL Return must stay silent, not answer ERROR: {blank:?}"
        );
    }

    /// Reported from a real EGT8080 session: backspacing a typo at the AT prompt
    /// did nothing visible.  The byte *was* removed from the line buffer, but
    /// the echo was the raw BS/DEL — a bare BS leaves the character on screen
    /// and EGT8080's filter drops DEL entirely.  The echo must erase.
    #[tokio::test]
    async fn test_backspace_erases_and_edits_the_command_line() {
        for erase in [0x08u8, 0x7F] {
            let mut m = CpmModem::new(true);
            // Type "ATZX", rub out the X, then Return: the line must be "ATZ".
            let mut input = b"ATZX".to_vec();
            input.push(erase);
            input.push(b'\r');
            let out = m.service(input, 65536, false).await;
            let s = String::from_utf8_lossy(&out).to_string();
            assert!(s.contains("\x08 \x08"), "destructive echo missing: {s:?}");
            // ATZ applied (not ERROR from a stray X reaching the parser).
            assert!(s.contains("OK") && !s.contains("ERROR"), "{s:?}");
        }
    }

    /// A backspace on an empty line echoes nothing (a real modem's behavior) —
    /// otherwise the erase walks back over the prompt.
    #[tokio::test]
    async fn test_backspace_on_empty_line_echoes_nothing() {
        let mut m = CpmModem::new(true);
        assert!(m.service(vec![0x08], 65536, false).await.is_empty());
    }

    /// `ATDT ethernetgateway` from a CP/M terminal must reach this gateway's
    /// own menu — the keyword the physical serial modem has always answered.
    /// Before this, it fell through to the TCP path, failed to parse as
    /// `host:port`, and reported NO CARRIER.
    #[tokio::test]
    async fn test_gateway_keyword_dials_the_local_menu() {
        for kw in ["ethernetgateway", "ethernet-gateway", "ETHERNET GATEWAY", "1001000"] {
            let mut m = CpmModem::new(true);
            m.set_menu_context(
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
                crate::telnet::Inherited::fresh(false, None),
            );
            let out = m.service(format!("ATDT {kw}\r").into_bytes(), 65536, false).await;
            let s = String::from_utf8_lossy(&out).to_string();
            assert!(s.contains("CONNECT"), "{kw}: {s:?}");
            assert!(m.conn.is_some() && m.mode == Mode::Online, "{kw}: not online");
        }
    }

    /// The session behind the modem is what serves the menu; with no session
    /// context (as in a bare unit test) the keyword fails cleanly instead of
    /// panicking.
    #[tokio::test]
    async fn test_gateway_keyword_without_session_context_is_no_carrier() {
        let mut m = CpmModem::new(true);
        let out = m.service(b"ATDT ethernetgateway\r".to_vec(), 65536, false).await;
        assert!(String::from_utf8_lossy(&out).contains("NO CARRIER"));
        assert!(m.conn.is_none());
    }

    /// A host with no `:port` gets telnet's 23, as on the physical modem; an
    /// explicit port still wins, and a malformed one is not dialed.
    #[test]
    fn test_bare_host_defaults_to_telnet_port() {
        assert_eq!(
            resolve_host_port("bbs.example.com"),
            Some(("bbs.example.com".to_string(), 23))
        );
        assert_eq!(
            resolve_host_port("192.168.1.50:2323"),
            Some(("192.168.1.50".to_string(), 2323))
        );
        assert_eq!(resolve_host_port("host:notaport"), None);
        assert_eq!(resolve_host_port(""), None);
    }

    /// `ATD <host>` must not lose its first letter.  The tone/pulse modifier
    /// is only a modifier when it sits against the `D`; after a space it is
    /// the start of the hostname, and stripping it regardless turned
    /// `telnetbible.com` into `elnetbible.com`.
    #[test]
    fn test_dial_modifier_does_not_eat_a_hostname() {
        // What `dial` receives for each typed form, and what it must resolve.
        for (after_the_d, host, port) in [
            ("T TELNETBIBLE.COM:6400", "TELNETBIBLE.COM", 6400), // ATDT <host>
            ("TTELNETBIBLE.COM:6400", "TELNETBIBLE.COM", 6400),  // ATDT<host>
            (" TELNETBIBLE.COM:6400", "TELNETBIBLE.COM", 6400),  // ATD <host>
            (" PORTAL.EXAMPLE.COM", "PORTAL.EXAMPLE.COM", 23),   // ...and P
            ("P 192.168.1.50:2323", "192.168.1.50", 2323),       // pulse dial
        ] {
            let t = strip_dial_modifier(after_the_d);
            assert_eq!(
                resolve_host_port(t),
                Some((host.to_string(), port)),
                "target {after_the_d:?} resolved from {t:?}"
            );
        }
    }

/// **An IPv6 host dials as one.**  This modem had a third `host:port` parser
    /// that split at the last `:`, so `ATDT fe80::1` called host `fe80:` on
    /// port 1.  It now uses the serial modem's rule: a bare IPv6 address takes
    /// port 23, brackets name a port, and the unbracketed `addr:port` reading
    /// the serial modem keeps is kept here too.
    #[test]
    fn test_an_ipv6_host_dials_as_the_serial_modem_dials_it() {
        let r = |t: &str| resolve_host_port(t);
        assert_eq!(r("FE80::1"), Some(("FE80::1".into(), 23)));
        assert_eq!(r("2001:DB8::5"), Some(("2001:DB8::5".into(), 23)));
        assert_eq!(r("[::1]:6400"), Some(("::1".into(), 6400)));
        assert_eq!(r("[FE80::1]"), Some(("FE80::1".into(), 23)));
        assert_eq!(r("::1:6400"), Some(("::1".into(), 6400)));
        for t in ["FE80::1", "[::1]:6400", "::1:6400", "BBS.EXAMPLE.COM", "10.0.0.1:2323"] {
            assert_eq!(r(t), crate::serial::dial_host_port(t), "{t} differs from the serial modem");
        }
    }

    /// Point the config at a master/standalone gateway with peer-dial on, for a
    /// test, and put both back afterwards.
    struct PeerDialConfig(bool, String);
    impl PeerDialConfig {
        fn on() -> Self {
            let c = crate::config::get_config();
            let was = PeerDialConfig(c.allow_peer_dial, c.gateway_role.clone());
            crate::config::update_config_value("allow_peer_dial", "true");
            crate::config::update_config_value("gateway_role", "standalone");
            was
        }
    }
    impl Drop for PeerDialConfig {
        fn drop(&mut self) {
            crate::config::update_config_value("allow_peer_dial", &self.0.to_string());
            crate::config::update_config_value("gateway_role", &self.1);
        }
    }

    /// Register `label` at `ip` as a slave would, answering the call when it
    /// comes; returns the task standing in for the slave.
    fn fake_remote_endpoint(ip: &str, label: &str) -> tokio::task::JoinHandle<()> {
        use tokio::io::AsyncReadExt;
        let (mut device_end, master_end) = tokio::io::duplex(64);
        let facts = crate::relay::RemotePortFacts { mode: Some("modem".into()), erase: None };
        let _gen = crate::relay::register_remote_port(ip.parse().unwrap(), label.into(), facts, master_end);
        tokio::spawn(async move {
            let mut b = [0u8; 1];
            if device_end.read_exact(&mut b).await.is_ok() {
                crate::relay::send_peer_answer(&mut device_end, Ok(())).await;
                // Hold the call open until the test is done with it.
                let _ = tokio::time::timeout(Duration::from_secs(5), device_end.read(&mut b)).await;
            }
        })
    }

    /// **`PORTA@<ip>` reaches the port registered as `A`.**  The label went on
    /// the wire as dialled, and no gateway registers `PORTA`, so the long
    /// spelling the local dial accepts failed for a remote one while `A@<ip>`
    /// connected.  And **`CPM@<ip>` reaches a remote CP/M endpoint**, which this
    /// modem did not recognise at all: it looked up `CPM@<ip>` as a host name.
    #[tokio::test]
    async fn test_a_remote_peer_is_dialled_by_its_registered_label() {
        let _cfg = crate::config::CONFIG_TEST_LOCK.lock().await;
        let _peer = PeerDialConfig::on();
        // TEST-NET-2 addresses no other test registers.
        for (dial, ip, label) in [
            ("ATD PORTA@198.51.100.61\r", "198.51.100.61", "A"),
            ("ATD CPM@198.51.100.62\r", "198.51.100.62", "CPM"),
        ] {
            let slave = fake_remote_endpoint(ip, label);
            let mut m = CpmModem::new(true);
            let mut out = m.service(dial.as_bytes().to_vec(), 65536, false).await;
            out.extend(settle(&mut m).await);
            let out = String::from_utf8_lossy(&out).to_string();
            assert!(out.contains("CONNECT"), "{dial:?} answered {out:?}");
            drop(m);
            let _ = slave.await;
        }
    }

    /// **A failed remote dial says why in the log**, and the emulator does not
    /// call itself.  The guest only ever hears a result code; a slave whose
    /// master refused the relay said NO CARRIER and logged nothing.
    #[tokio::test]
    async fn test_a_failed_remote_dial_is_logged() {
        crate::logger::init();
        let _cfg = crate::config::CONFIG_TEST_LOCK.lock().await;
        let _peer = PeerDialConfig::on();
        let ask = |dial: &'static str| async move {
            let mut m = CpmModem::new(true);
            let mut out = m.service(dial.as_bytes().to_vec(), 65536, false).await;
            out.extend(settle(&mut m).await);
            String::from_utf8_lossy(&out).to_string()
        };
        let logged = |what: &str| crate::logger::snapshot(2000).iter().any(|l| l.contains(what));

        assert!(ask("ATD B@198.51.100.63\r").await.contains("NO CARRIER"));
        assert!(logged("dial to B@198.51.100.63: no such endpoint is registered here"));


        // A slave whose master is not there: the relay fails, and says so.
        crate::config::update_config_value("gateway_role", "slave");
        let c = crate::config::get_config();
        let (host, port) = (c.slave_master_host.clone(), c.slave_master_port);
        crate::config::update_config_value("slave_master_host", "127.0.0.1");
        crate::config::update_config_value("slave_master_port", "1");
        let out = ask("ATD A@198.51.100.64\r").await;
        crate::config::update_config_value("slave_master_host", &host);
        crate::config::update_config_value("slave_master_port", &port.to_string());
        assert!(out.contains("NO CARRIER"), "{out:?}");
        assert!(logged("dial to A@198.51.100.64 through master 127.0.0.1:1 failed"));
    }

    /// **No ring outlives its pump**: a call ringing in when the program ends
    /// is let go, so the caller hears at once rather than waiting out its S7
    /// for a session at `A>` -- and it does not ring again in the next program.
    #[tokio::test]
    async fn test_a_ringing_call_is_let_go_when_the_program_ends() {
        let mut m = CpmModem::new(true);
        m.set_answering(true);
        let (_caller_end, bridge) = tokio::io::duplex(64);
        let (progress, mut heard) = tokio::sync::mpsc::channel::<u8>(8);
        m.accept_incoming(CpmIncomingCall { bridge, progress });
        assert!(String::from_utf8_lossy(&m.service(Vec::new(), 65536, false).await).contains("RING"));
        assert_eq!(heard.recv().await, Some(0), "the caller heard no RING");
        m.set_answering(false);
        assert!(m.incoming.is_none() && m.ring_at.is_none(), "the call outlived its program");
        let gone = tokio::time::timeout(Duration::from_secs(1), heard.recv()).await;
        assert_eq!(gone, Ok(None), "the caller was left waiting");
        m.set_answering(true);
        let next = String::from_utf8_lossy(&m.service(Vec::new(), 65536, false).await).to_string();
        assert!(!next.contains("RING") && m.can_answer(), "the old call rang again: {next:?}");
    }

    /// **A session is a free line only while its pump runs**, in both places a
    /// CP/M guest runs: the emulator's program and a booted machine.  Each
    /// marks its modem answering just before the pump and stops it just after
    /// -- the stop is also what abandons a dial the program left behind.  Those
    /// need a live session to drive, so the rule is read from the source.
    #[test]
    fn test_a_session_answers_only_while_its_pump_runs() {
        for (file, src, outer, pump) in [
            ("cpm_emu.rs", include_str!("cpm_emu.rs"), "async fn cpmemu_run_program(", ".cpmemu_run_program_inner("),
            ("cpm_boot_ui.rs", include_str!("cpm_boot_ui.rs"), "async fn cpm_boot_session(", "self.cpm_boot_run("),
        ] {
            let src = src.replace("\r\n", "\n");
            let src = &src[..src.find("#[cfg(test)]\nmod ").expect("the test module")];
            let at = src.find(outer).unwrap_or_else(|| panic!("{file}: {outer}"));
            let end = at + 1 + src[at + 1..].find("\n    }\n").expect("fn end");
            let body = &src[at..end];
            let call = body.find(pump).unwrap_or_else(|| panic!("{file}: the pump call"));
            let on = body[..call].rfind("modem.set_answering(true);").unwrap_or_else(|| panic!("{file}: never answering"));
            let done = call + body[call..].find(".await;").expect("the pump's await");
            let off = done + body[done..].find("modem.set_answering(false);").unwrap_or_else(|| panic!("{file}: never stops"));
            // Nothing between the mark and the pump, or between the pump and
            // the stop, that could return early and leave a line marked free.
            assert!(!body[on..call].contains('?') && !body[on..call].contains("return"), "{file}: an exit before the pump");
            assert!(!body[done..off].contains('?') && !body[done..off].contains("return"), "{file}: an exit before the stop");
            assert_eq!(body.matches("set_answering(").count(), 2, "{file}: another answering switch");
        }
    }

    /// **`CPM@<this gateway>` rings another CP/M session**, as a serial
    /// modem's does: the endpoint is a hunt group, and it used to be refused
    /// outright as "a call to itself".  The caller cannot take its own call --
    /// a dialling modem is not free to answer -- so the other session does.
    /// And the pool counts only free lines: a member on a call does not make a
    /// third caller ring out S7.
    #[test]
    fn test_a_cpm_session_calls_another_on_this_gateway() {
        // The pool is global: the serial tests that count it hold this lock,
        // and the gate keeps every other test's CP/M session out of it.
        // Config first, then the gate: the order a session under a test that
        // holds the config lock takes them in.
        let _cfg = crate::config::CONFIG_TEST_LOCK.blocking_lock();
        let _pool = crate::relay::key_auth_test_lock();
        let _alone = crate::serial::CPM_POOL_TEST_GATE.blocking_write();
        use crate::telnet::cpm_emu::CpmPeerReg;
        use crate::serial::cpm_free_lines;
        // A session's modem, in the pool, with its program running.
        let member = || {
            let mut m = CpmModem::new(true);
            m.join_pool(CpmPeerReg::ungated());
            m.set_answering(true);
            m
        };
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let _peer = PeerDialConfig::on();
            // A member whose program is not running (at `A>`) is not a free
            // line: nothing would take the call.
            {
                let mut at_prompt = CpmModem::new(true);
                at_prompt.join_pool(CpmPeerReg::ungated());
                assert_eq!(cpm_free_lines(), 0, "a session at A> counted as free");
                at_prompt.set_answering(true);
                assert_eq!(cpm_free_lines(), 1);
                at_prompt.set_answering(false);
                assert_eq!(cpm_free_lines(), 0);
            }
            // Alone in the pool: busy at once, and not counted as the free line
            // for its own call -- that would ring for the pickup window first.
            {
                let mut alone = member();
                assert_eq!(cpm_free_lines(), 1, "a running member is not free");
                let out = alone.service(b"ATD CPM@127.0.0.1\r".to_vec(), 65536, false).await;
                assert!(String::from_utf8_lossy(&out).contains("BUSY"), "{:?}", String::from_utf8_lossy(&out));
                assert!(alone.mode == Mode::Command, "a call nobody can answer is still dialling");
            }

            let (mut a, mut b) = (member(), member());
            let mut heard_a = a.service(b"ATD CPM@127.0.0.1\r".to_vec(), 65536, false).await;
            assert!(a.mode == Mode::Dialing, "refused: {:?}", String::from_utf8_lossy(&heard_a));
            assert!(!a.can_answer(), "the caller could answer its own call");
            // B's pump, as a session runs it: an idle modem takes the call.
            let mut call = None;
            for _ in 0..400 {
                if b.can_answer() && let Some(c) = crate::serial::take_cpm_call_request() {
                    call = Some(c);
                    break;
                }
                heard_a.extend(a.service(Vec::new(), 65536, false).await);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            b.accept_incoming(call.expect("the call never reached the CP/M pool"));
            assert!(String::from_utf8_lossy(&b.service(Vec::new(), 65536, false).await).contains("RING"));
            let answered = b.service(b"ATA\r".to_vec(), 65536, false).await;
            assert!(String::from_utf8_lossy(&answered).contains("CONNECT"));
            heard_a.extend(settle(&mut a).await);
            let heard_a = String::from_utf8_lossy(&heard_a).to_string();
            assert!(heard_a.contains("CONNECT") && a.mode == Mode::Online, "{heard_a:?}");

            // And it is a call: the caller's bytes reach the answerer.
            let _ = a.service(b"hi".to_vec(), 65536, false).await;
            let mut got = Vec::new();
            for _ in 0..200 {
                got.extend(b.service(Vec::new(), 65536, false).await);
                if got.windows(2).any(|w| w == b"hi") {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(got.windows(2).any(|w| w == b"hi"), "{got:?}");

            // **Every line in use is busy**: with A and B on their call, a third
            // member is in the pool but nobody is free, so its dial is refused
            // at once.  It used to be placed anyway, and BUSY came only when
            // nobody had picked it up in the pickup window (`PEER_PICKUP_SECS`).
            let mut c = member();
            let asked = std::time::Instant::now();
            let mut heard_c = c.service(b"ATD CPM@127.0.0.1\r".to_vec(), 65536, false).await;
            heard_c.extend(settle(&mut c).await);
            let heard_c = String::from_utf8_lossy(&heard_c).to_string();
            assert!(heard_c.contains("BUSY"), "{heard_c:?}");
            assert!(asked.elapsed() < Duration::from_secs(2), "rang out first: {:?}", asked.elapsed());

            // A's session ends: B's line is free again, and the pool says so.
            drop(a);
            let _ = b.service(Vec::new(), 65536, false).await;
            for _ in 0..400 {
                if b.can_answer() {
                    break;
                }
                let _ = b.service(Vec::new(), 65536, false).await;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(b.can_answer(), "B never noticed its caller go");
            assert_eq!(cpm_free_lines(), 2, "B and C are both free again");
            let heard_c = String::from_utf8_lossy(&c.service(b"ATD CPM@127.0.0.1\r".to_vec(), 65536, false).await).to_string();
            assert!(c.mode == Mode::Dialing, "a free line was refused: {heard_c:?}");
            assert_eq!(cpm_free_lines(), 1, "only B is free while C dials");
            // And the free line is the one that takes it.
            let mut taken = None;
            for _ in 0..400 {
                if b.can_answer() && let Some(t) = crate::serial::take_cpm_call_request() {
                    taken = Some(t);
                    break;
                }
                let _ = c.service(Vec::new(), 65536, false).await;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(taken.is_some(), "B never got C's call");
            drop(taken);
            let _ = settle(&mut c).await;

            // **No dial outlives its pump**: a program that ends while its
            // modem dials (a double ESC to `A>`) leaves no call behind for
            // another session to ring forever.
            let _ = c.service(b"ATD CPM@127.0.0.1\r".to_vec(), 65536, false).await;
            assert!(c.mode == Mode::Dialing);
            c.set_answering(false);
            assert!(c.mode == Mode::Command && c.placing.is_none(), "the dial outlived its program");
            assert_eq!(cpm_free_lines(), 1, "a session at A> counted as free");
        });
    }

    #[tokio::test]
    async fn test_tcp_dial_to_dead_port_reports_no_carrier() {
        crate::logger::init();
        let mut m = CpmModem::new(true);
        // Port 1 on loopback is (almost certainly) closed → NO CARRIER.
        let mut out = m.service(b"ATDT 127.0.0.1:1\r".to_vec(), 65536, false).await;
        out.extend(settle(&mut m).await);
        assert!(String::from_utf8_lossy(&out).contains("NO CARRIER"));
        // And the log says why, as it does for the serial modem's dial.
        let why = "CP/M modem: dial to 127.0.0.1 port 1 failed";
        assert!(crate::logger::snapshot(2000).iter().any(|l| l.contains(why)), "the failure was not logged");
    }

    /// **The LF or NUL of the command's own line ending is not the call's
    /// first byte**, in the same batch as the CR or just after it.  A LF that
    /// is typed later, or a second one, is data and is sent.
    #[tokio::test(start_paused = true)]
    async fn test_the_line_ending_of_a_command_does_not_reach_the_call() {
        for eol in [b'\n', 0x00] {
            for together in [true, false] {
                let (mut near, far) = tokio::io::duplex(1024);
                let (tx, _rx) = tokio::sync::mpsc::channel::<u8>(8);
                let mut m = CpmModem::new(true);
                m.accept_incoming(CpmIncomingCall { bridge: far, progress: tx });
                let _ = m.service(vec![], 65536, false).await; // ring
                if together {
                    let _ = m.service([b"ATA\r".as_slice(), &[eol]].concat(), 65536, false).await;
                } else {
                    let _ = m.service(b"ATA\r".to_vec(), 65536, false).await;
                    let _ = m.service(vec![eol], 65536, false).await;
                }
                assert!(m.mode == Mode::Online);
                assert_eq!(peer_got(&mut near).await, b"", "the line ending was sent to the call");
                let _ = m.service(vec![eol], 65536, false).await;
                assert_eq!(peer_got(&mut near).await, [eol], "a second one is data");
            }
        }
        // Later than a line ending can be, it is data.
        let (mut m, mut near) = online_modem().await;
        tokio::time::advance(PAIRED_EOL_WAIT * 2).await;
        let _ = m.service(b"\n".to_vec(), 65536, false).await;
        assert_eq!(peer_got(&mut near).await, b"\n");
        // The same for ATO.
        tokio::time::advance(Duration::from_secs(2)).await;
        let _ = m.service(b"+++".to_vec(), 65536, false).await;
        assert!(m.mode == Mode::Command);
        let _ = m.service(b"ATO\r\n".to_vec(), 65536, false).await;
        assert!(m.mode == Mode::Online);
        assert_eq!(peer_got(&mut near).await, b"", "ATO's line ending was sent to the call");
    }

    /// **`ATZ` and `AT&F` hang up**, as on the serial modem, so a program that
    /// resets before it dials is not refused by a call it still holds.
    #[tokio::test]
    async fn test_a_reset_hangs_up_a_held_call() {
        for reset in ["ATZ\r", "AT&F\r"] {
            let (mut m, _near) = online_modem().await;
            let _ = m.service(b"+++".to_vec(), 65536, false).await;
            assert!(m.mode == Mode::Command && m.conn.is_some(), "the call is not held");
            let out = m.service(reset.as_bytes().to_vec(), 65536, false).await;
            assert!(String::from_utf8_lossy(&out).contains("OK"), "{reset:?}");
            assert!(m.conn.is_none() && m.can_answer(), "{reset:?} left the call up");
        }
    }

    /// **Dialling lets go of a call still ringing in.**  Kept, it rang again
    /// once the new call was held by `+++`, and answering it replaced that call.
    #[tokio::test]
    async fn test_a_dial_lets_go_of_a_ringing_call() {
        let (_near, far) = tokio::io::duplex(64);
        let (progress, mut heard) = tokio::sync::mpsc::channel::<u8>(8);
        let mut m = CpmModem::new(true);
        m.accept_incoming(CpmIncomingCall { bridge: far, progress });
        let _ = m.service(vec![], 65536, false).await;
        assert_eq!(heard.recv().await, Some(0), "the caller heard no RING");
        let _ = m.service(b"ATDT 127.0.0.1:1\r".to_vec(), 65536, false).await;
        assert!(m.incoming.is_none() && m.rings == 0, "the ring outlived the dial");
        let gone = tokio::time::timeout(Duration::from_secs(5), heard.recv()).await;
        assert_eq!(gone, Ok(None), "the caller was left waiting");
    }

    /// What a dropped upload still sends does not spoil the next command:
    /// bytes that cannot be in a command are neither stored nor echoed.
    #[tokio::test]
    async fn test_binary_debris_does_not_spoil_the_next_command() {
        let mut m = CpmModem::new(true);
        let mut line = vec![0x80, 0xFF, 0x15, 0x01];
        line.extend(std::iter::repeat_n(0xE5, 300));
        let out = m.service(line, 65536, false).await;
        assert!(out.is_empty(), "debris was echoed: {out:?}");
        let out = m.service(b"AT\r".to_vec(), 65536, false).await;
        let s = String::from_utf8_lossy(&out);
        assert!(s.contains("OK") && !s.contains("ERROR"), "{s:?}");
    }

    /// `ATDL` and `ATDS<n>` are not here and say so; a trailing `;` answers OK
    /// without a call, as on the serial modem; and a host that only starts
    /// with those letters is still a host.
    #[tokio::test]
    async fn test_redial_and_stored_numbers_are_refused_not_dialled() {
        let mut m = CpmModem::new(true);
        for (cmd, want) in [
            ("ATDL", "ERROR"),
            ("ATDS", "ERROR"),
            ("ATDS1", "ERROR"),
            ("ATDS 1", "ERROR"),
            ("ATDT 127.0.0.1:1;", "OK"),
        ] {
            let out = m.service(format!("{cmd}\r").into_bytes(), 65536, false).await;
            assert!(String::from_utf8_lossy(&out).contains(want), "{cmd}: {:?}", String::from_utf8_lossy(&out));
            assert!(m.mode == Mode::Command && m.placing.is_none(), "{cmd} dialled");
        }
        for host in ["LOCALHOST", "L.EXAMPLE", "SERVER", "S1.EXAMPLE", "S1:23", " L", "TL", "T S1"] {
            assert!(!is_unsupported_dial(host), "{host:?} was refused");
        }
    }

    /// **A caller that is not listening does not freeze this session.**  It may
    /// be another CP/M session here, sitting in a console read.  The ninth RING
    /// used to wait for room in its channel, and everything this session does
    /// waited with it.  And when the call is answered, the caller still hears.
    #[tokio::test]
    async fn test_rings_nobody_reads_do_not_block_and_leave_room_for_the_answer() {
        let (_near, far) = tokio::io::duplex(1024);
        let (tx, mut rx) = tokio::sync::mpsc::channel::<u8>(8);
        let mut m = CpmModem::new(true);
        m.accept_incoming(CpmIncomingCall { bridge: far, progress: tx });
        let wait = std::time::Duration::from_secs(5);
        for ring in 1..=7 {
            m.ring_at = Some(Instant::now());
            let out = tokio::time::timeout(wait, m.service(vec![], 65536, false))
                .await
                .unwrap_or_else(|_| panic!("ring {ring} blocked the session"));
            assert!(String::from_utf8_lossy(&out).contains("RING"), "ring {ring}");
        }
        let out = tokio::time::timeout(wait, m.service(b"ATA\r".to_vec(), 65536, false))
            .await
            .expect("the answer blocked");
        assert!(String::from_utf8_lossy(&out).contains("CONNECT"));
        let mut heard = Vec::new();
        while let Ok(b) = rx.try_recv() {
            heard.push(b);
        }
        assert_eq!(heard.last(), Some(&1), "the caller was never told: {heard:?}");
        assert!(heard[..heard.len() - 1].iter().all(|b| *b == 0));

        // Not answered, it does not ring for ever either: the line is free.
        let (_near, far) = tokio::io::duplex(1024);
        let (tx, _rx) = tokio::sync::mpsc::channel::<u8>(8);
        let mut m = CpmModem::new(true);
        m.accept_incoming(CpmIncomingCall { bridge: far, progress: tx });
        for _ in 0..12 {
            m.ring_at = Some(Instant::now());
            tokio::time::timeout(wait, m.service(vec![], 65536, false)).await.expect("blocked");
        }
        assert!(m.can_answer(), "still ringing for a caller that does not listen");
    }

    #[tokio::test]
    async fn test_inbound_ring_answer_and_data() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Build an inbound call: `far` is the modem's bridge; `near` is the
        // caller's end; `rx` receives the progress signals.
        let (mut near, far) = tokio::io::duplex(1024);
        let (tx, mut rx) = tokio::sync::mpsc::channel::<u8>(8);
        let mut m = CpmModem::new(true);

        assert!(m.can_answer());
        m.accept_incoming(CpmIncomingCall { bridge: far, progress: tx });
        assert!(!m.can_answer()); // busy ringing now

        // A service tick rings the guest and signals the caller (progress 0).
        let out = m.service(vec![], 65536, false).await;
        assert!(String::from_utf8_lossy(&out).contains("RING"));
        assert_eq!(rx.recv().await, Some(0));

        // Guest answers with ATA → CONNECT, caller gets progress 1, online.
        let out = m.service(b"ATA\r".to_vec(), 65536, false).await;
        assert!(String::from_utf8_lossy(&out).contains("CONNECT"));
        assert_eq!(rx.recv().await, Some(1));

        // Online: a guest write reaches the caller end.
        let _ = m.service(b"hi".to_vec(), 65536, false).await;
        let mut buf = [0u8; 2];
        near.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hi");

        // A byte from the caller is delivered to the guest on the next tick.
        near.write_all(b"yo").await.unwrap();
        let out = m.service(vec![], 65536, false).await;
        assert!(out.windows(2).any(|w| w == b"yo"));
    }

    /// **A caller that gave up is not answered.**  Its wait can end between
    /// two RINGs; an ATA in that gap gave the guest CONNECT and then NO
    /// CARRIER on the next poll.  It is answered NO CARRIER, and the modem is
    /// free for the next call.
    #[tokio::test]
    async fn test_answering_a_caller_who_gave_up_is_no_carrier() {
        let (_near, far) = tokio::io::duplex(1024);
        let (tx, mut rx) = tokio::sync::mpsc::channel::<u8>(8);
        let mut m = CpmModem::new(true);
        m.accept_incoming(CpmIncomingCall { bridge: far, progress: tx });
        let out = m.service(vec![], 65536, false).await;
        assert!(String::from_utf8_lossy(&out).contains("RING"));
        assert_eq!(rx.recv().await, Some(0));
        drop(rx); // the caller's wait ran out

        let out = m.service(b"ATA\r".to_vec(), 65536, false).await;
        let text = String::from_utf8_lossy(&out);
        assert!(!text.contains("CONNECT"), "answered a caller who had gone: {text:?}");
        assert!(text.contains("NO CARRIER"), "{text:?}");
        assert!(m.conn.is_none() && m.mode != Mode::Online);
        assert!(m.can_answer(), "the modem is free for the next call");
    }

    /// A far end that stops reading drops the call instead of freezing the
    /// session.  The write waited for ever: the emulator loop waits with it,
    /// so neither the double ESC nor a telnet hang-up was ever read again.
    #[tokio::test(start_paused = true)]
    async fn test_a_peer_that_stops_reading_drops_the_call() {
        let (_near, far) = tokio::io::duplex(8); // `_near` is never read
        let (tx, _rx) = tokio::sync::mpsc::channel::<u8>(8);
        let mut m = CpmModem::new(true);
        m.accept_incoming(CpmIncomingCall { bridge: far, progress: tx });
        let _ = m.service(vec![], 65536, false).await; // ring
        let _ = m.service(b"ATA\r".to_vec(), 65536, false).await; // answer -> online
        let started = Instant::now();
        let out = m.service(vec![b'x'; 64], 65536, false).await;
        assert!(String::from_utf8_lossy(&out).contains("NO CARRIER"), "{:?}", String::from_utf8_lossy(&out));
        assert!(started.elapsed() >= WRITE_STALL && started.elapsed() < WRITE_STALL * 2);
        assert!(m.conn.is_none(), "the dead call is still held");
        // And the rest of that batch was not taken as commands: one NO CARRIER,
        // no echo of the upload's remaining bytes, no command line left over.
        let text = String::from_utf8_lossy(&out);
        assert_eq!(text.matches("NO CARRIER").count(), 1, "{text:?}");
        assert!(!text.contains('x'), "the rest of the upload was echoed: {text:?}");
        assert!(m.line.is_empty(), "the rest of the upload became a command line");
    }

    #[tokio::test]
    async fn test_rx_budget_zero_applies_backpressure() {
        use tokio::io::AsyncWriteExt;
        let (mut near, far) = tokio::io::duplex(1024);
        let (tx, _rx) = tokio::sync::mpsc::channel::<u8>(8);
        let mut m = CpmModem::new(true);
        m.accept_incoming(CpmIncomingCall { bridge: far, progress: tx });
        let _ = m.service(vec![], 65536, false).await; // ring
        let _ = m.service(b"ATA\r".to_vec(), 65536, false).await; // answer → online
        near.write_all(b"data").await.unwrap();
        // With a full guest ring (budget 0) the peer byte is NOT read.
        let out = m.service(vec![], 0, false).await;
        assert!(!out.windows(4).any(|w| w == b"data"));
        // Once room frees up, the same byte is delivered (still in the duplex).
        let out = m.service(vec![], 65536, false).await;
        assert!(out.windows(4).any(|w| w == b"data"));
    }

    /// `guest_has_rx` must make the peer poll non-blocking without changing
    /// what it delivers: a byte already waiting is still picked up, and an idle
    /// socket returns at once instead of waiting out `READ_POLL`.
    ///
    /// The point is throughput on the emulator's per-trap path.  Paying
    /// `READ_POLL` on every trap while the guest works through a burst that had
    /// already arrived capped the *display* of received text at ~330 char/s, no
    /// matter how fast the peer sent it.  The timing bound below is loose — the
    /// blocking form would cost ~3 ms per call and this asserts far above the
    /// non-blocking cost — so it flags a reintroduced wait, not jitter.
    #[tokio::test]
    async fn test_guest_has_rx_makes_the_peer_poll_non_blocking() {
        use tokio::io::AsyncWriteExt;
        let (mut near, far) = tokio::io::duplex(1024);
        let (tx, _rx) = tokio::sync::mpsc::channel::<u8>(8);
        let mut m = CpmModem::new(true);
        m.accept_incoming(CpmIncomingCall { bridge: far, progress: tx });
        let _ = m.service(vec![], 65536, false).await; // ring
        let _ = m.service(b"ATA\r".to_vec(), 65536, false).await; // answer → online

        // A byte already on the wire is still delivered in the non-blocking mode.
        near.write_all(b"hi").await.unwrap();
        let mut out = Vec::new();
        for _ in 0..50 {
            out = m.service(vec![], 65536, true).await;
            if !out.is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            out.windows(2).any(|w| w == b"hi"),
            "a waiting byte must still be picked up when the poll can't block"
        );

        // Nothing more is coming, so each of these finds an idle socket.  With
        // the blocking form they would cost READ_POLL apiece.
        let calls = 20;
        let started = std::time::Instant::now();
        for _ in 0..calls {
            assert!(m.service(vec![], 65536, true).await.is_empty());
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(20),
            "{calls} non-blocking peer polls took {elapsed:?} — READ_POLL is \
             back on the guest's per-trap path (it would cost ~{:?} here)",
            READ_POLL * calls
        );
    }

    #[tokio::test]
    async fn test_plus_escape_guarded_against_data_stream() {
        use tokio::io::AsyncReadExt;
        let (mut near, far) = tokio::io::duplex(1024);
        let (tx, _rx) = tokio::sync::mpsc::channel::<u8>(8);
        let mut m = CpmModem::new(true);
        m.accept_incoming(CpmIncomingCall { bridge: far, progress: tx });
        let _ = m.service(vec![], 65536, false).await; // ring
        let _ = m.service(b"ATA\r".to_vec(), 65536, false).await; // answer → online
        // A `+++` right after data must NOT escape (no preceding guard idle).
        let out = m.service(b"hi+++".to_vec(), 65536, false).await;
        assert!(!String::from_utf8_lossy(&out).contains("OK")); // still online
        // …and the `+++` reached the peer as ordinary data.
        let mut buf = [0u8; 5];
        near.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hi+++");
    }

    /// The escape characters must not reach the peer.  A real modem swallows
    /// `+++` and only sends the characters on if the sequence turns out not to
    /// be an escape; this gateway's physical modem already did that, and the
    /// virtual one did not — so every peer saw "+++" whenever a guest hung up,
    /// which a guest that hangs up on exit makes every session.
    #[tokio::test]
    async fn test_escape_characters_are_not_forwarded_to_the_peer() {
        use tokio::io::AsyncReadExt;
        let (mut near, far) = tokio::io::duplex(1024);
        let (tx, _rx) = tokio::sync::mpsc::channel::<u8>(8);
        let mut m = CpmModem::new(true);
        m.accept_incoming(CpmIncomingCall { bridge: far, progress: tx });
        let _ = m.service(vec![], 65536, false).await;
        let _ = m.service(b"ATA\r".to_vec(), 65536, false).await; // online, no data yet
        let out = m.service(b"+++".to_vec(), 65536, false).await;
        assert!(String::from_utf8_lossy(&out).contains("OK"), "should escape");
        // Nothing may have reached the peer.
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_millis(50), near.read(&mut buf))
            .await
            .map(|r| r.unwrap_or(0))
            .unwrap_or(0);
        assert_eq!(n, 0, "peer received {:?}", &buf[..n]);
    }

    /// A held call the far end drops is hung up and reported, once, and what
    /// it sent before that is shown by `ATO`.
    #[tokio::test]
    async fn test_a_held_call_ended_by_the_far_end_frees_the_line() {
        use tokio::io::AsyncWriteExt;
        let (mut m, mut near) = online_modem().await;
        m.service(b"+++".to_vec(), 65536, false).await;
        assert!(m.service(vec![], 65536, false).await.is_empty() && m.conn.is_some());
        near.write_all(b"hello").await.unwrap();
        assert!(m.service(vec![], 65536, false).await.is_empty(), "data shown in command mode");
        let out = m.service(b"ATO\r".to_vec(), 65536, false).await;
        assert!(String::from_utf8_lossy(&out).ends_with("hello"), "{:?}", String::from_utf8_lossy(&out));

        tokio::time::sleep(m.escape_guard()).await;
        m.service(b"+++".to_vec(), 65536, false).await;
        assert!(m.mode == Mode::Command && m.conn.is_some());
        m.service(b"AT".to_vec(), 65536, false).await;
        drop(near);
        let out = m.service(vec![], 65536, false).await;
        assert!(m.conn.is_none() && out.is_empty(), "the line is not free, or the typing was broken into");
        let mut said = m.service(b"\r".to_vec(), 65536, false).await;
        said.extend(m.service(vec![], 65536, false).await);
        said.extend(m.service(vec![], 65536, false).await);
        assert_eq!(String::from_utf8_lossy(&said).matches("NO CARRIER").count(), 1);
        assert!(m.can_answer());

        // Still owed when the next call rings: said before the RING.
        m.service(b"AT".to_vec(), 65536, false).await;
        m.owes_no_carrier = true;
        let (_near, far) = tokio::io::duplex(64);
        let (tx, _rx) = tokio::sync::mpsc::channel::<u8>(8);
        m.accept_incoming(CpmIncomingCall { bridge: far, progress: tx });
        let out = m.service(vec![], 65536, false).await;
        let out = String::from_utf8_lossy(&out);
        assert!(out.find("NO CARRIER").unwrap() < out.find("RING").unwrap(), "{out:?}");
    }

    /// A broken run is not lost: the held characters are flushed in order,
    /// followed by the byte that broke it.
    #[tokio::test]
    async fn test_broken_escape_run_flushes_the_held_characters() {
        use tokio::io::AsyncReadExt;
        let (mut near, far) = tokio::io::duplex(1024);
        let (tx, _rx) = tokio::sync::mpsc::channel::<u8>(8);
        let mut m = CpmModem::new(true);
        m.accept_incoming(CpmIncomingCall { bridge: far, progress: tx });
        let _ = m.service(vec![], 65536, false).await;
        let _ = m.service(b"ATA\r".to_vec(), 65536, false).await;
        // Two plus signs then a letter: not an escape, so all three go out.
        let _ = m.service(b"++x".to_vec(), 65536, false).await;
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_millis(200), near.read(&mut buf))
            .await
            .expect("peer should receive the flushed run")
            .unwrap();
        assert_eq!(&buf[..n], b"++x", "held characters must flush in order");
    }

    /// A modem answered online, with its peer's end to read from.
    async fn online_modem() -> (CpmModem, tokio::io::DuplexStream) {
        let (near, far) = tokio::io::duplex(1024);
        let (tx, _rx) = tokio::sync::mpsc::channel::<u8>(8);
        let mut m = CpmModem::new(true);
        m.accept_incoming(CpmIncomingCall { bridge: far, progress: tx });
        let _ = m.service(vec![], 65536, false).await; // ring
        let _ = m.service(b"ATA\r".to_vec(), 65536, false).await; // online
        (m, near)
    }

    /// Whatever the peer has been sent, waiting briefly for it.
    async fn peer_got(near: &mut tokio::io::DuplexStream) -> Vec<u8> {
        use tokio::io::AsyncReadExt;
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_millis(50), near.read(&mut buf))
            .await
            .map(|r| r.unwrap_or(0))
            .unwrap_or(0);
        buf[..n].to_vec()
    }

    /// **A `+` or two with no third reaches the peer once guard time passes.**
    /// It used to be held until the guest's next byte, so a lone `+` typed at
    /// a remote's prompt never arrived.  The clock is moved by back-dating the
    /// held character rather than by sleeping through a guard time.
    #[tokio::test]
    async fn test_a_held_plus_is_released_after_guard_time() {
        for held in [1usize, 2] {
            let (mut m, mut near) = online_modem().await;
            let pluses = vec![b'+'; held];
            let _ = m.service(pluses.clone(), 65536, false).await;
            // Control: inside guard time it is still held.
            let _ = m.service(vec![], 65536, false).await;
            assert_eq!(peer_got(&mut near).await, b"", "released before guard time");
            m.plus_at = Some(Instant::now() - m.escape_guard());
            let out = m.service(vec![], 65536, false).await;
            assert_eq!(peer_got(&mut near).await, pluses, "the held characters, once");
            assert!(!String::from_utf8_lossy(&out).contains("OK"), "still online");
            let _ = m.service(vec![], 65536, false).await;
            assert_eq!(peer_got(&mut near).await, b"", "released twice");
        }
    }

    /// **The three must come within guard time of each other.**  A `+` held
    /// past guard time is data, so the next two start a new run rather than
    /// completing an escape the guest never typed.
    #[tokio::test]
    async fn test_a_slow_plus_does_not_continue_the_run() {
        let (mut m, mut near) = online_modem().await;
        let _ = m.service(b"+".to_vec(), 65536, false).await;
        m.plus_at = Some(Instant::now() - m.escape_guard());
        // In the same batch, so only the per-byte check can catch it.
        let out = m.service(b"++".to_vec(), 65536, false).await;
        assert!(!String::from_utf8_lossy(&out).contains("OK"), "a slow +, + + escaped");
        assert_eq!(peer_got(&mut near).await, b"+", "the stale + went out as data");
        assert_eq!(m.plus_run, 2, "the two quick ones are a fresh run");
    }

    /// With `S12=0` nothing is released by time: a zero timeout would let a
    /// held `+` go between two pump cycles and `+++` could never escape.
    #[tokio::test]
    async fn test_no_timed_release_without_a_guard_time() {
        let (mut m, mut near) = online_modem().await;
        m.s_regs[12] = 0;
        let _ = m.service(b"+".to_vec(), 65536, false).await;
        m.plus_at = Some(Instant::now() - Duration::from_secs(5));
        let _ = m.service(vec![], 65536, false).await;
        assert_eq!(peer_got(&mut near).await, b"");
        let out = m.service(b"++".to_vec(), 65536, false).await;
        assert!(String::from_utf8_lossy(&out).contains("OK"), "+++ under S12=0 escapes");
    }

    /// **BUSY and NO ANSWER need X3 or higher**, as on the physical modem and a
    /// real Hayes; below it they are NO CARRIER.  Only X0 folded them, so a
    /// guest at X1 got numeric 7 where it parses only 0-4.
    #[tokio::test]
    async fn test_busy_and_no_answer_fold_to_no_carrier_below_x3() {
        let mut m = CpmModem::new(true);
        for (x, busy, no_answer) in [
            (0, "NO CARRIER", "NO CARRIER"),
            (1, "NO CARRIER", "NO CARRIER"),
            (2, "NO CARRIER", "NO CARRIER"),
            (3, "BUSY", "NO ANSWER"),
            (4, "BUSY", "NO ANSWER"),
        ] {
            m.x_level = x;
            let mut out = Vec::new();
            m.result(&mut out, "BUSY");
            assert_eq!(out, format!("\r\n{busy}\r\n").into_bytes(), "BUSY at X{x}");
            let mut out = Vec::new();
            m.result(&mut out, "NO ANSWER");
            assert_eq!(out, format!("\r\n{no_answer}\r\n").into_bytes(), "NO ANSWER at X{x}");
        }
    }

    /// **Result codes are framed with S3 and S4**, which `ATS3=`/`ATS4=`
    /// set, `AT&W` saves and `ATS3?` reports -- as the physical modem frames
    /// them.  They were always CR LF.
    #[tokio::test]
    async fn test_result_codes_follow_s3_and_s4() {
        let mut m = CpmModem::new(true);
        m.s_regs[3] = b'!';
        m.s_regs[4] = b'^';
        let mut out = Vec::new();
        m.result(&mut out, "OK");
        assert_eq!(out, b"!^OK!^");
        m.verbose = false;
        let mut out = Vec::new();
        m.result(&mut out, "OK");
        assert_eq!(out, b"0!");
    }

    /// **The escape character is S2's.**  `ATS2=33` makes `!!!` the escape
    /// and `+++` plain data, as on the physical modem; it was always `+`.
    #[tokio::test]
    async fn test_the_escape_character_follows_s2() {
        let (mut m, mut near) = online_modem().await;
        m.s_regs[2] = b'!';
        m.last_online_at = None;
        let out = m.service(b"+++".to_vec(), 65536, false).await;
        assert!(!String::from_utf8_lossy(&out).contains("OK"), "+++ escaped under S2=33");
        assert_eq!(peer_got(&mut near).await, b"+++", "+++ is data now");
        m.last_online_at = Some(Instant::now() - m.escape_guard());
        let out = m.service(b"!!!".to_vec(), 65536, false).await;
        assert!(String::from_utf8_lossy(&out).contains("OK"), "!!! did not escape under S2=33");
        assert_eq!(peer_got(&mut near).await, b"", "the escape went to the peer");

        // Above 127, no escape at all: the byte is data, however it arrives.
        let (mut m, mut near) = online_modem().await;
        m.s_regs[2] = 200;
        m.last_online_at = None;
        let out = m.service(vec![200, 200, 200], 65536, false).await;
        assert!(!String::from_utf8_lossy(&out).contains("OK"), "S2=200 escaped");
        assert_eq!(peer_got(&mut near).await, vec![200, 200, 200]);
    }

    #[tokio::test]
    async fn test_plus_escape_after_idle_returns_to_command() {
        let (_near, far) = tokio::io::duplex(1024);
        let (tx, _rx) = tokio::sync::mpsc::channel::<u8>(8);
        let mut m = CpmModem::new(true);
        m.accept_incoming(CpmIncomingCall { bridge: far, progress: tx });
        let _ = m.service(vec![], 65536, false).await;
        let _ = m.service(b"ATA\r".to_vec(), 65536, false).await; // online, no prior data
        // `+++` with the guard satisfied (no preceding online data) escapes.
        let out = m.service(b"+++".to_vec(), 65536, false).await;
        assert!(String::from_utf8_lossy(&out).contains("OK"));
    }

    /// A call held by `+++` is not dialled over: the old connection would
    /// live on, unreachable, until the next hang-up.
    #[tokio::test]
    async fn test_a_held_call_refuses_a_new_dial() {
        let (_near, far) = tokio::io::duplex(1024);
        let (tx, _rx) = tokio::sync::mpsc::channel::<u8>(8);
        let mut m = CpmModem::new(true);
        m.accept_incoming(CpmIncomingCall { bridge: far, progress: tx });
        let _ = m.service(vec![], 65536, false).await;
        let _ = m.service(b"ATA\r".to_vec(), 65536, false).await;
        let _ = m.service(b"+++".to_vec(), 65536, false).await; // held, command mode
        let out = m.service(b"ATDT 192.0.2.1:23\r".to_vec(), 65536, false).await;
        assert!(String::from_utf8_lossy(&out).contains("ERROR"), "{:?}", String::from_utf8_lossy(&out));
        assert!(m.conn.is_some(), "the held call was dropped or replaced");
    }

    /// An overlong line is refused, not cut short and run; out-of-range `X`
    /// and `&C` are refused rather than accepted and then clamped on reload.
    #[tokio::test]
    async fn test_bad_command_lines_answer_error() {
        let mut m = CpmModem::new(true);
        let _ = m.service(b"ATE0\r".to_vec(), 65536, false).await;
        let mut long = b"ATDT ".to_vec();
        long.extend(std::iter::repeat_n(b'x', 200));
        long.push(b'\r');
        let out = m.service(long, 65536, false).await;
        assert!(String::from_utf8_lossy(&out).contains("ERROR"), "an overlong dial was run");
        let out = m.service(b"AT\r".to_vec(), 65536, false).await;
        assert!(String::from_utf8_lossy(&out).contains("OK"), "the overflow outlived its line");
        for (cmd, want) in [("ATX9", "ERROR"), ("ATX3", "OK"), ("AT&C5", "ERROR"), ("AT&C1", "OK")] {
            let out = m.service(format!("{cmd}\r").into_bytes(), 65536, false).await;
            assert!(String::from_utf8_lossy(&out).contains(want), "{cmd}: {:?}", String::from_utf8_lossy(&out));
        }
        assert_eq!((m.x_level, m.dcd_mode), (3, 1));
    }

    #[tokio::test]
    async fn test_numeric_result_codes_and_quiet() {
        let mut m = CpmModem::new(true);
        // Echo off so only result codes appear in the output.
        let _ = m.service(b"ATE0\r".to_vec(), 65536, false).await;
        // ATV0: numeric result codes ("0\r" for OK).
        let out = m.service(b"ATV0\r".to_vec(), 65536, false).await;
        assert_eq!(out, b"0\r");
        // ATQ1: result codes suppressed entirely (echo off ⇒ nothing at all).
        let out = m.service(b"ATQ1\r".to_vec(), 65536, false).await;
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn test_chained_at_init_string_applies_each_command() {
        let mut m = CpmModem::new(true);
        // A single chained init string: echo off, quiet off, verbose, X4, S0=2.
        let out = m.service(b"ATE0Q0V1X4S0=2\r".to_vec(), 65536, false).await;
        assert!(String::from_utf8_lossy(&out).contains("OK"));
        assert!(!m.echo); // E0 applied
        assert!(!m.quiet); // Q0 applied
        assert!(m.verbose); // V1 applied
        assert_eq!(m.x_level, 4); // X4 applied
        assert_eq!(m.autoanswer, 2); // S0=2 applied
        assert_eq!(m.s_regs[0], 2);
    }

    #[tokio::test]
    async fn test_s_register_set_and_query() {
        let mut m = CpmModem::new(true);
        let _ = m.service(b"ATS7=45\r".to_vec(), 65536, false).await;
        assert_eq!(m.s_regs[7], 45);
        let out = m.service(b"ATS7?\r".to_vec(), 65536, false).await;
        assert!(String::from_utf8_lossy(&out).contains("045"));
    }

    /// A register clause that cannot be carried out is an ERROR and changes
    /// nothing; a space before the value is allowed.  Each answered OK, and
    /// `ATS0= 5` switched auto-answer off.
    #[tokio::test]
    async fn test_bad_s_register_clauses_answer_error() {
        let mut m = CpmModem::new(true);
        let _ = m.service(b"ATE0S7=45\r".to_vec(), 65536, false).await;
        for cmd in ["ATS7=300", "ATS7=", "ATS7= ", "ATS7=X1", "ATS99=1", "ATS28?"] {
            let out = m.service(format!("{cmd}\r").into_bytes(), 65536, false).await;
            assert_eq!(out, b"\r\nERROR\r\n", "{cmd}");
        }
        assert_eq!(m.s_regs[7], 45);
        let out = m.service(b"ATS0= 5\r".to_vec(), 65536, false).await;
        assert_eq!(out, b"\r\nOK\r\n");
        assert_eq!((m.s_regs[0], m.autoanswer), (5, 5));
    }

    /// `ATQ1` silences information text as well as result codes, as on the
    /// serial modem.
    #[tokio::test]
    async fn test_quiet_silences_information_text() {
        let mut m = CpmModem::new(true);
        let _ = m.service(b"ATE0Q1\r".to_vec(), 65536, false).await;
        for cmd in [b"ATI\r".as_slice(), b"ATS7?\r"] {
            assert!(m.service(cmd.to_vec(), 65536, false).await.is_empty());
        }
    }

    /// What `AT&W` stores must restore the modem exactly — otherwise a saved
    /// init string comes back subtly different, which is worse than not
    /// saving at all.  Drives real AT commands, then round-trips the profile
    /// through a second modem.
    #[tokio::test]
    async fn test_at_and_w_profile_round_trips() {
        let mut m = CpmModem::new(true);
        let _ = m.service(b"ATE0V0Q1X2&C0S0=3S7=20\r".to_vec(), 65536, false).await;
        let stored = m.profile();

        let mut fresh = CpmModem::new(true);
        fresh.apply_profile(&stored);
        assert!(!fresh.echo);
        assert!(!fresh.verbose);
        assert!(fresh.quiet);
        assert_eq!(fresh.x_level, 2);
        assert_eq!(fresh.dcd_mode, 0);
        assert_eq!(fresh.s_regs[0], 3);
        assert_eq!(fresh.s_regs[7], 20);
        assert_eq!(fresh.autoanswer, 3, "S0 must still drive auto-answer");
        assert_eq!(fresh.profile(), stored, "a round trip must be lossless");
    }

    /// A hand-edited or truncated profile must not produce a modem state the
    /// AT layer could never reach: values are clamped and missing registers
    /// keep their power-on defaults.
    #[test]
    fn test_saved_profile_is_sanitised_on_load() {
        let mut m = CpmModem::new(true);
        m.apply_profile(&crate::config::CpmModemProfile {
            echo: true,
            verbose: true,
            quiet: false,
            x_code: 9,    // out of range
            dcd_mode: 7,  // out of range
            s_regs: "1,,x,4".to_string(), // short, blank and non-numeric fields
        });
        assert_eq!(m.x_level, 4, "X level clamps to 4");
        assert_eq!(m.dcd_mode, 1, "DCD mode clamps to 1");
        assert_eq!(m.s_regs[0], 1);
        assert_eq!(m.s_regs[1], default_s_regs()[1], "blank field keeps default");
        assert_eq!(m.s_regs[2], default_s_regs()[2], "junk field keeps default");
        assert_eq!(m.s_regs[3], 4);
        assert_eq!(m.s_regs[7], default_s_regs()[7], "unlisted keeps default");
        // An empty list is the documented "use the power-on values" case.
        m.apply_profile(&crate::config::CpmModemProfile::default());
        assert_eq!(m.s_regs, default_s_regs());
    }

    /// `ATZ` restores the saved profile, not the factory one — the behaviour
    /// of a real modem and of this gateway's physical ports.  `AT&F` is the
    /// command that ignores the profile.
    #[tokio::test]
    async fn test_atz_restores_the_saved_profile_and_atf_does_not() {
        let mut m = CpmModem::new(true);
        // Stand in for a profile written by an earlier `AT&W`.
        m.saved = crate::config::CpmModemProfile {
            echo: false,
            verbose: true,
            quiet: false,
            x_code: 1,
            dcd_mode: 0,
            s_regs: "2".to_string(), // S0=2: auto-answer after two rings
        };
        let _ = m.service(b"ATE1X4&C1S0=0\r".to_vec(), 65536, false).await;
        let _ = m.service(b"ATZ\r".to_vec(), 65536, false).await;
        assert!(!m.echo, "ATZ must bring back the saved echo setting");
        assert_eq!(m.x_level, 1);
        assert_eq!(m.dcd_mode, 0);
        assert_eq!(m.autoanswer, 2);
        // AT&F ignores the saved profile and goes back to the factory state.
        let _ = m.service(b"AT&F\r".to_vec(), 65536, false).await;
        assert!(m.echo);
        assert_eq!(m.x_level, 4);
        assert_eq!(m.autoanswer, 0);
    }

    #[test]
    fn test_s_reg_list_round_trips() {
        let mut regs = default_s_regs();
        regs[0] = 2;
        regs[7] = 45;
        assert_eq!(parse_s_regs(&format_s_regs(&regs)), regs);
        assert_eq!(parse_s_regs(""), default_s_regs());
    }

    #[tokio::test]
    async fn test_atz_and_atf_reset_defaults() {
        let mut m = CpmModem::new(true);
        let _ = m.service(b"ATE0S0=5\r".to_vec(), 65536, false).await;
        assert!(!m.echo);
        let _ = m.service(b"ATZ\r".to_vec(), 65536, false).await;
        assert!(m.echo); // reset to power-on
        assert_eq!(m.autoanswer, 0);
        let _ = m.service(b"ATE0\r".to_vec(), 65536, false).await;
        let _ = m.service(b"AT&F\r".to_vec(), 65536, false).await;
        assert!(m.echo); // factory reset too
    }

    #[tokio::test]
    async fn test_and_c_sets_dcd_mode() {
        let mut m = CpmModem::new(true);
        let _ = m.service(b"AT&C0\r".to_vec(), 65536, false).await;
        assert_eq!(m.dcd_mode, 0);
        let _ = m.service(b"AT&C1\r".to_vec(), 65536, false).await;
        assert_eq!(m.dcd_mode, 1);
    }

    #[test]
    fn test_dial_target_parsing() {
        assert_eq!(peer_label("A"), Some(Peer::Port(SerialPortId::A)));
        assert_eq!(peer_label("PORTB"), Some(Peer::Port(SerialPortId::B)));
        assert_eq!(peer_label("CPM"), Some(Peer::Cpm));
        assert_eq!(peer_label("Z"), None);
        // The registered label, whatever was dialled.
        assert_eq!(peer_label("PORTA").map(Peer::wire_label), Some("A"));
        assert_eq!(resolve_host_port("bbs.example.com:23"), Some(("bbs.example.com".into(), 23)));
        assert_eq!(resolve_host_port("noport"), Some(("noport".into(), 23)));
    }
}
