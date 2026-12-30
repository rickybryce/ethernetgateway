//! Hayes AT modem emulator over a physical serial port.
//!
//! Runs on a dedicated `std::thread` (not a tokio task) so it can own the
//! synchronous `serialport::SerialPort` object.  Bridges to the async runtime
//! via `tokio::runtime::Handle` for `ATDT ethernet-gateway` connections.
//!
//! Supported AT commands: AT, AT?, ATZ, AT&F, AT&W, AT&V, ATE0/ATE1,
//! ATV0/ATV1, ATQ0/ATQ1, ATI (I0-I7), ATH, ATA, ATO, ATDT, ATDP, ATD,
//! ATDL, ATDS (and ATDSn), AT&Zn=s (four stored-number slots), ATS?,
//! ATSn?, ATSn=v, ATX0-ATX4, AT&C0/AT&C1, AT&D0-AT&D3, AT&K0-AT&K4, and
//! the `A/` repeat-last-command shortcut.  S-registers S0–S26 are
//! supported (S13–S24 reserved, S25 DTR detect, S26 RTS/CTS delay).  The
//! `+++` escape (configurable via S2/S12) returns to command mode.
//! Unknown AT commands (ATB, ATC, ATL, ATM, AT&B, AT&G, AT&J, AT&S,
//! AT&T, AT&Y, etc.) return OK so legacy init strings don't halt.
//!
//! Gateway-friendly defaults: AT&D0 (ignore DTR), AT&K0 (no modem-layer
//! flow control), S7=15 (carrier wait).  These differ from Hayes defaults
//! (AT&D2, AT&K3, S7=50) to avoid breaking retro clients that don't drive
//! DTR/RTS correctly.  All settings persist via AT&W into `egateway.conf`.

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::sync::broadcast;

use crate::config;
use crate::config::{SerialPortConfig, SerialPortId, SERIAL_PORT_IDS};
use crate::logger::glog;

// ─── Constants ─────────────────────────────────────────────

const SERIAL_READ_TIMEOUT: Duration = Duration::from_millis(100);
/// Wire read-poll interval for an active bridge — the two-thread
/// `run_console_bridge` (Serial Gateway console) and the inline
/// `run_kermit_bridge_inline` (Kermit Server Mode).  Shorter than
/// `SERIAL_READ_TIMEOUT` because both pumps interleave the wire read with
/// their outbound path: an idle read blocks for this whole interval
/// before the pump can write a packet the session produced (notably a
/// Kermit ACK on a stop-and-wait link), so at the 100 ms default every
/// round-trip paid up to ~100 ms.  10 ms matches the outbound-poll
/// cadence `online_mode_duplex` uses on the modem path.  The idle cost is
/// ~100 harmless timed-out reads/sec while a bridge is up.
///
/// (For Kermit Server Mode, this interval bounds the poll but is no
/// longer the round-trip floor: `run_kermit_bridge_inline` produces the
/// reply in the same iteration it consumes the request, so the reply
/// isn't gated by the *next* idle read the way the two-thread bridge's
/// was — that structural change is what closed the remaining gap to the
/// menu-launched / `ATDT KERMIT` server.)
const BRIDGE_READ_TIMEOUT: Duration = Duration::from_millis(10);

/// `write_all` for a port whose timeout is [`BRIDGE_READ_TIMEOUT`].
///
/// serialport has one timeout for reads and writes, and its POSIX `write`
/// first waits that long for the port to report itself writable, returning
/// `TimedOut` if it does not.  Linux reports a tty writable only when fewer
/// than 256 bytes are queued, so with more than that waiting at a slow baud
/// rate (a paste, a 1 KB block, a Kermit long packet), or while the device
/// holds CTS or sends XOFF, a 10 ms wait times out and the port is not dead
/// at all.  `write_all` took that for an error and the bridge closed.
///
/// So a time-out here is "not yet": keep offering the rest, as the kernel
/// takes it, until it is all written, a real error comes, or `stop()` says
/// the bridge is ending.  `stop` is asked at each time-out, with how long the
/// port has gone without taking a byte.  No pacing and no chunking of our
/// own: what is written, and in what pieces, is what the kernel accepts, as
/// with a plain `write_all`.  (`stop` is asked between writes: a driver with
/// little write room can block inside one, as it always could.)
///
/// **Progress is the port draining, not only `write` taking bytes.**  Linux
/// lets a write in only once the queue is under 256 bytes, so at 110 baud a
/// healthy port can go minutes between writes while it sends what it holds.
/// `queued` reports the output queue (serialport's `bytes_to_write`); a
/// queue that shrank since the last time-out is progress too.  `None` where
/// it cannot be read: then only bytes taken count.
///
/// `Ok(0)` counts as a time-out (Windows reports a timed-out write that
/// way), after one poll interval's wait, so a driver answering 0 at once
/// cannot make this spin.
fn write_all_patient<W: Write + ?Sized>(
    port: &mut W,
    mut buf: &[u8],
    queued: impl Fn(&W) -> Option<u32>,
    mut stop: impl FnMut(Duration) -> bool,
) -> std::io::Result<()> {
    use std::io::ErrorKind;
    let mut progress = Instant::now();
    let mut last_queued: Option<u32> = None;
    while !buf.is_empty() {
        let e = match port.write(buf) {
            Ok(0) => {
                std::thread::sleep(BRIDGE_READ_TIMEOUT);
                std::io::Error::from(ErrorKind::TimedOut)
            }
            Ok(n) => {
                buf = &buf[n..];
                progress = Instant::now();
                last_queued = None;
                continue;
            }
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted) => e,
            Err(e) => return Err(e),
        };
        let now_queued = queued(port);
        if let (Some(before), Some(now)) = (last_queued, now_queued)
            && now < before
        {
            progress = Instant::now();
        }
        last_queued = now_queued;
        if stop(progress.elapsed()) {
            return Err(e);
        }
    }
    Ok(())
}

/// How long the console bridge waits on a port that takes nothing while the
/// session's keys are backed up behind it (see `run_console_bridge`).
const CONSOLE_WRITE_STALL: Duration = Duration::from_secs(60);
/// Hard cap on the TCP-connect timeout to protect the dedicated serial
/// thread from blocking arbitrarily long if the user raises S7.
const MAX_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
/// Maximum total comma-pause we will honor, to avoid a dial string full of
/// commas from tying up the thread indefinitely.
const MAX_COMMA_PAUSE: Duration = Duration::from_secs(60);
/// Maximum AT command buffer length.  Real Hayes modems cap at ~40 chars;
/// we allow 256 to be generous.  Bytes beyond this limit are silently dropped.
const MAX_CMD_LEN: usize = 256;

/// Fold a Commodore's SHIFTED letters into ASCII for AT command entry.
///
/// PETSCII puts unshifted letters at `0x41..=0x5A`, where they are already
/// ASCII, and shifted ones at `0xC1..=0xDA` -- and a C64's own uppercase is
/// the shifted set.  The command reader accepts printable ASCII only, so every
/// letter of a shifted command was dropped and only the digits and punctuation
/// reached the parser.  Measured: NovaTerm 9.6c's stored init string
/// `ATE1M1V1X4&C1&D2&K3S0=0S11=50` arrived as `1114&1&2&30=011=50` and was
/// refused, so echo, verbose and extended result codes, DCD/DTR handling and
/// S0/S11 were silently never applied.  It went unnoticed because the dial
/// string NovaTerm *generates* is plain ASCII -- only what a user types is
/// shifted, so dialling worked while configuring did not.
///
/// Only the letters fold, so nothing an ASCII terminal sends is altered, and
/// the result is ASCII by construction -- which is exactly what the caller's
/// filter and the byte-offset tokenizer in `parse_at_command` require.  A raw
/// high byte pushed through `as char` would become a multi-byte UTF-8
/// sequence that tokenizer cannot slice, which is why the bytes were dropped
/// rather than kept; folding removes the reason instead of the letters.
///
/// This is the rule `is_command_backspace` already follows: what a key means
/// belongs to the keyboard, not to a mode flag the user has to find first.
fn fold_petscii_command_byte(byte: u8) -> u8 {
    match byte {
        0xC1..=0xDA => byte - 0x80,
        _ => byte,
    }
}

/// Number of S-registers (S0 through S26).  S0-S12 are the Hayes Smartmodem
/// 2400 set; S13-S26 cover the V.series extensions most often referenced by
/// retro terminal software.  Registers beyond S12 that have no emulator
/// effect are stored verbatim so `AT&W`/`ATZ` round-trip works.
const NUM_S_REGS: usize = 27;

/// Default S-register values.  Matches Hayes except S7 (carrier wait) which
/// is 15s rather than the Hayes 50s to keep the gateway responsive.
const S_REG_DEFAULTS: [u8; NUM_S_REGS] = [
    5,   // S0:  Auto-answer ring count (5 = answer after 5 rings)
    0,   // S1:  Ring counter (read-only in real modems)
    43,  // S2:  Escape character (43 = '+')
    13,  // S3:  Carriage return character
    10,  // S4:  Line feed character
    8,   // S5:  Backspace character
    2,   // S6:  Wait for dial tone (seconds)
    15,  // S7:  Wait for carrier (seconds) — gateway default (Hayes: 50)
    2,   // S8:  Comma pause time (seconds)
    6,   // S9:  Carrier detect response time (1/10s)
    14,  // S10: Carrier loss disconnect time (1/10s)
    95,  // S11: DTMF tone duration (milliseconds)
    50,  // S12: Escape guard time (1/50s; 50 = 1 second)
    0,   // S13: Reserved (bit flags on real modems)
    0,   // S14: Reserved (bit flags)
    0,   // S15: Reserved
    0,   // S16: Reserved (self-test mode)
    0,   // S17: Reserved
    0,   // S18: Test timer (seconds)
    0,   // S19: Reserved
    0,   // S20: Reserved
    0,   // S21: Reserved (bit flags)
    0,   // S22: Reserved (bit flags)
    0,   // S23: Reserved (bit flags)
    0,   // S24: Reserved
    5,   // S25: DTR detect time (1/100s; Hayes default 5 = 50 ms)
    1,   // S26: RTS-to-CTS delay (1/100s; Hayes default 1)
];

/// Gateway-friendly default for ATX (result-code verbosity).
/// X4 = emit all extended codes (CONNECT with baud, BUSY, NO DIALTONE).
const DEFAULT_X_CODE: u8 = 4;
/// Gateway-friendly default for AT&D (DTR handling).
/// &D0 = ignore DTR.  Hayes default is &D2 (hang up on DTR drop), which
/// breaks retro clients that don't drive DTR.
const DEFAULT_DTR_MODE: u8 = 0;
/// Gateway-friendly default for AT&K (modem-layer flow control).
/// &K0 = none.  Hayes default is &K3 (RTS/CTS), which stalls clients that
/// don't do hardware flow control.  Physical-port flow control is set by
/// `serial_flowcontrol` in egateway.conf.
const DEFAULT_FLOW_MODE: u8 = 0;
/// Gateway-friendly default for AT&C (DCD handling).
/// &C1 = DCD tracks carrier state.  Matches Hayes default.
const DEFAULT_DCD_MODE: u8 = 1;
/// Default for AT+PETSCII (vendor-extension: PETSCII translation on direct
/// TCP dial-out).  Off — only C64/PET callers want this.
const DEFAULT_PETSCII_TRANSLATE: bool = false;

/// Per-port restart flags.  Indexed by `SerialPortId::index()`.  The
/// outer manager thread for each port watches its own slot — set by
/// `restart_serial(id)` when settings for that port change.  The two
/// flags are independent so reconfiguring Port A never disturbs an
/// active Port B session.
static SERIAL_RESTART: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)];

/// Per-port ring-request slots.  Each port runs its own modem state,
/// so a telnet user picking "Ring Emulator" must specify which port to
/// ring.  Cleared by the serial thread when it picks up the request,
/// or by `cancel_ring_request(id)` from the originating session.
static RING_REQUEST: [std::sync::Mutex<Option<tokio::sync::mpsc::Sender<u8>>>; 2] = [
    std::sync::Mutex::new(None),
    std::sync::Mutex::new(None),
];

/// Ring interval: 2 seconds on, 4 seconds off = 6 seconds per cycle (US standard).
const RING_INTERVAL: Duration = Duration::from_secs(6);

/// An incoming peer-dial call for a modem-mode port (`ATD <Port>@<IP>` from
/// another port).  The target's thread picks this up in its command loop,
/// rings per its own AT rules, and on answer pumps its UART through
/// `bridge`.  `progress` reports back to the caller: `0` per RING, `1` on
/// answer, `2` on a port error.  See `GatewayPeerDialPlan.md`.
struct PeerCall {
    bridge: tokio::io::DuplexStream,
    progress: tokio::sync::mpsc::Sender<u8>,
}

/// Per-port incoming peer-call slots.  A caller places one here; the
/// target modem thread claims it in its command loop.  Independent per
/// port, like `RING_REQUEST`.
static PEER_CALL_REQUEST: [std::sync::Mutex<Option<PeerCall>>; 2] = [
    std::sync::Mutex::new(None),
    std::sync::Mutex::new(None),
];

/// How long the caller waits for the target to START ringing before
/// treating it as busy (occupied by another call, or not idle at the
/// prompt).  Once ringing begins, the caller waits out its own `S7`
/// (wait-for-answer) instead.
const PEER_PICKUP_SECS: u64 = 3;

fn take_peer_call_request(id: SerialPortId) -> Option<PeerCall> {
    PEER_CALL_REQUEST[id.index()]
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
}

/// Place an incoming peer call for `id`.  Returns the call back as `Err`
/// if one is already pending (target busy), so the caller can report BUSY
/// without losing the duplex/channel.
fn try_place_peer_call(id: SerialPortId, call: PeerCall) -> Result<(), PeerCall> {
    let mut slot = PEER_CALL_REQUEST[id.index()]
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if slot.is_some() {
        return Err(call);
    }
    *slot = Some(call);
    Ok(())
}

/// Outcome of placing a peer-dial call to a modem-mode target.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PeerCallOutcome {
    /// Answered — the returned duplex is the far end to pump against.
    Answered,
    /// Target never started ringing within the pickup window — occupied by
    /// another call, or not idle at its prompt.
    Busy,
    /// Rang but nobody answered within the wait timeout.
    NoAnswer,
    /// Target port error or its thread went away.
    Error,
}

/// Answer the caller with the modem result code a peer-dial outcome deserves.
///
/// **One mapping, because there are four callers and they must not disagree.**
/// Two are local peer-dials (a modem-mode port, and the CP/M endpoint) and two
/// reach a port on a slave; the whole point of carrying [`PeerCallOutcome`] over
/// the relay is that `ATD B@<ip>` answers the same thing whether the port is on
/// this gateway or another one, and two copies of this match is exactly how
/// that would quietly stop being true.
///
/// **All four callers are the dialling device's own gateway**, which is the
/// limit of what this can promise.  A call that crosses two gateways -- a
/// device on one slave reaching a port on another, through the master -- does
/// not reach here: that leg carries a relayed session and says "no call" only
/// by withholding the hello, so `run_master_relay_peer` logs the outcome and
/// the calling device hears `NO CARRIER`.  Carrying it the last hop needs
/// another byte on the wire, which is another protocol version.
///
/// `NO ANSWER` and `BUSY` are X3+ extended codes; `send_result` maps them to
/// the right numeric/verbose form and folds them to `NO CARRIER` at low `X`, so
/// this says what happened and lets that decide what the caller can hear.
fn send_peer_outcome_result(state: &mut ModemState, outcome: PeerCallOutcome) {
    send_result(state, peer_outcome_code(outcome));
}

/// The result code a modem reports for a peer call that was not bridged.  One
/// copy for the serial modem and the CP/M emulator's, which had three of their
/// own.
pub fn peer_outcome_code(outcome: PeerCallOutcome) -> &'static str {
    match outcome {
        PeerCallOutcome::Busy => "BUSY",
        PeerCallOutcome::NoAnswer => "NO ANSWER",
        // `Answered` cannot reach here -- an answered call is bridged, not
        // reported -- and an errored port is a failed call with nothing more
        // specific to say about it.
        PeerCallOutcome::Error | PeerCallOutcome::Answered => "NO CARRIER",
    }
}

/// Wait for a placed peer call's outcome from the target's progress bytes
/// (`0` RING, `1` answered, anything else an error).  Shared by
/// [`request_peer_call`] and [`request_cpm_call`] so the two cannot disagree
/// about when a line is busy.
///
/// **Until the first RING the wait is [`PEER_PICKUP_SECS`], not `S7`.**  A
/// target that is idle takes the call at its next poll and rings at once; one
/// that has not rung by then is on another call, parked, or not at its prompt,
/// and the caller should hear BUSY now.  The pickup deadline used to be checked
/// only after a progress byte arrived -- and a target that never picks up sends
/// none, so it was never checked, and every busy line cost the caller its whole
/// answer wait (15 s at the default `S7`) before BUSY.
async fn await_peer_outcome(
    rx: &mut tokio::sync::mpsc::Receiver<u8>,
    answer_wait: Duration,
) -> PeerCallOutcome {
    let start = tokio::time::Instant::now();
    let answer_deadline = start + answer_wait;
    let pickup_deadline = start + Duration::from_secs(PEER_PICKUP_SECS);
    let mut saw_ring = false;
    loop {
        let deadline = if saw_ring { answer_deadline } else { answer_deadline.min(pickup_deadline) };
        let now = tokio::time::Instant::now();
        let silent = if saw_ring { PeerCallOutcome::NoAnswer } else { PeerCallOutcome::Busy };
        if now >= deadline {
            return silent;
        }
        match tokio::time::timeout(deadline - now, rx.recv()).await {
            Ok(Some(0)) => saw_ring = true,                 // RING
            Ok(Some(1)) => return PeerCallOutcome::Answered,
            Ok(Some(_)) => return PeerCallOutcome::Error,   // 2 = port error
            Ok(None) => return PeerCallOutcome::Error,      // target dropped it
            Err(_) => return silent,
        }
    }
}

/// Place a peer-dial call to a local **modem-mode** target and wait for it
/// to ring and answer per its own AT rules.  On success returns the caller
/// end of a duplex whose far end the target is pumping its UART against;
/// otherwise returns why (BUSY / NO ANSWER / error).  Shared by the
/// serial-thread caller (`ATD <Port>@<IP>`) and the telnet Serial Gateway
/// picker, so both entry points ring identically.  `answer_wait` bounds how
/// long to wait for an answer (the caller's `S7` for a modem dialer).
pub async fn request_peer_call(
    target: SerialPortId,
    answer_wait: Duration,
) -> Result<tokio::io::DuplexStream, PeerCallOutcome> {
    let (caller_end, target_end) = tokio::io::duplex(65536);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<u8>(8);
    let mine = tx.downgrade();
    if try_place_peer_call(target, PeerCall { bridge: target_end, progress: tx }).is_err() {
        return Err(PeerCallOutcome::Busy);
    }
    // Drop guard: if this await is cancelled (e.g. the task is aborted at
    // shutdown) rather than running to an outcome, reclaim the slot so a
    // stale PeerCall doesn't linger and spuriously Busy the next caller.
    // Disarmed on Answered (the target has claimed the slot); on any other
    // outcome the guard's drop does the reclaim (replacing an explicit take).
    let mut slot_guard = PeerSlotGuard { id: target, armed: true, mine };

    let outcome = await_peer_outcome(&mut rx, answer_wait).await;

    if outcome == PeerCallOutcome::Answered {
        // Target claimed the slot and is bridging; leave it be.
        slot_guard.armed = false;
        Ok(caller_end)
    } else {
        // The guard's drop reclaims the request if the target never took it;
        // if it already did, dropping `rx`/`caller_end` here signals its ring
        // to abort: it sees the channel closed.
        Err(outcome)
    }
}

/// Drop guard mirroring [`ConsoleSlotGuard`] for `PEER_CALL_REQUEST`: clears a
/// placed-but-unclaimed peer call if [`request_peer_call`] is cancelled or
/// exits without the target having taken the slot.
///
/// **Only its own call.**  Once the target has taken a call the slot is free,
/// and a second caller may place one there while the first is still waiting
/// on its ring.  Clearing the slot blind, the first caller's guard threw the
/// second caller's call away when it gave up -- that caller heard `NO CARRIER`
/// at once instead of being rung.  `mine` recognises this guard's own call.
struct PeerSlotGuard {
    id: SerialPortId,
    armed: bool,
    mine: tokio::sync::mpsc::WeakSender<u8>,
}

impl Drop for PeerSlotGuard {
    fn drop(&mut self) {
        if self.armed {
            let mut slot = PEER_CALL_REQUEST[self.id.index()].lock().unwrap_or_else(|e| e.into_inner());
            take_if_mine(&mut slot, &self.mine);
        }
    }
}

/// Tell a caller its call is ringing.  False when it has gone, or has not
/// listened for so many rings that it is given up on.
///
/// **Never waits, and leaves room for the answer.**  The caller may be another
/// session of this gateway whose guest is sitting at a console read, where it
/// hears nothing until a key is pressed.  Waiting for room to say "ringing"
/// froze the *answering* session at the ninth ring -- no way out, no hang-up
/// noticed, a booted disk unsaved (measured).  The last place
/// is for the `1` that says the call was answered, so with only that one left
/// the ringing ends: such a caller cannot run out its own wait, and would keep
/// the line busy for as long as it sat there.
pub(crate) fn tell_caller_ringing(progress: &tokio::sync::mpsc::Sender<u8>) -> bool {
    progress.capacity() > 1 && progress.try_send(0).is_ok()
}

/// Empty `slot` if the call in it is the one whose progress channel `mine`
/// belongs to -- see [`PeerSlotGuard`].  Shared by both slot guards.
fn take_if_mine(slot: &mut Option<PeerCall>, mine: &tokio::sync::mpsc::WeakSender<u8>) {
    let ours = match (slot.as_ref(), mine.upgrade()) {
        (Some(call), Some(tx)) => call.progress.same_channel(&tx),
        _ => false,
    };
    if ours {
        slot.take();
    }
}

// ─── CP/M-emulator peer endpoint ("CPM@<ip>") ─────────────
//
// The CP/M emulator is dialable as a *third* peer port named
// `CPM`, in parallel with the two physical ports A/B.  It uses the same
// `PeerCall` handshake (`progress`: 0 RING, 1 answer, 2 error), but a single
// global slot rather than the per-port `PEER_CALL_REQUEST` array — a CP/M
// modem session is per-telnet-session, not one of the two fixed ports.  This
// is entirely additive: the A/B slots and routing are untouched.

/// How many CP/M sessions with a virtual modem are in the inbound-call pool,
/// busy or not.  `CPM@<ip>` is a single dialable address (like one physical
/// port), but any idle CP/M session in the pool can answer the next call — a
/// hunt group.  Whether a call can ring is [`CPM_IDLE_LISTENERS`]'s question;
/// this count is what notices the last member leaving.
static CPM_PEER_LISTENERS: AtomicUsize = AtomicUsize::new(0);

/// How many pool members are **free to answer right now**: in the pool, and
/// their modem idle -- not dialling, ringing or on a call.  This, not the
/// membership count, is what decides whether a call can ring: a pool whose
/// every member is busy used to ring out the caller's S7 and report NO ANSWER,
/// where a hunt group with every line in use is busy.  Each member's say is
/// its [`CpmPoolMember`].
static CPM_IDLE_LISTENERS: AtomicUsize = AtomicUsize::new(0);

/// One session's membership of the inbound-call pool, and its say in
/// [`CPM_IDLE_LISTENERS`].  The only way into the pool, so a free line cannot
/// be counted with no member behind it.  Leaving clears the line first, then
/// the membership: a caller that reads a free line afterwards finds none.  (A
/// caller already past its check may still place into a pool that has just
/// emptied; it hears BUSY when the pickup window ends, as it did before free
/// lines were counted.)
pub struct CpmPoolMember {
    idle: bool,
}

impl CpmPoolMember {
    /// Join the pool, not yet free to answer.
    pub fn join() -> Self {
        CPM_PEER_LISTENERS.fetch_add(1, Ordering::SeqCst);
        CpmPoolMember { idle: false }
    }

    /// Say whether this member is free to answer.  Only a change moves the
    /// count, so it may be called on every pump cycle.
    pub fn set_idle(&mut self, idle: bool) {
        if idle == self.idle {
            return;
        }
        self.idle = idle;
        if idle {
            CPM_IDLE_LISTENERS.fetch_add(1, Ordering::SeqCst);
        } else {
            CPM_IDLE_LISTENERS.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl Drop for CpmPoolMember {
    fn drop(&mut self) {
        self.set_idle(false);
        // When the last member leaves, drop any unclaimed call so a stale
        // duplex doesn't linger for a pool that no longer exists.
        if CPM_PEER_LISTENERS.fetch_sub(1, Ordering::SeqCst) <= 1 {
            CPM_CALL_REQUEST.lock().unwrap_or_else(|e| e.into_inner()).take();
        }
    }
}

/// How many pool members are free to answer right now (tests).
#[cfg(test)]
pub(crate) fn cpm_free_lines() -> usize {
    CPM_IDLE_LISTENERS.load(Ordering::SeqCst)
}

/// The single gateway-level owner of the slave→master crossbar announcer for
/// `CPM` (only one announcement per gateway, regardless of pool size).
static CPM_ANNOUNCE_OWNER: AtomicBool = AtomicBool::new(false);

/// The CP/M endpoint's single incoming-call slot.  An inbound call sits here
/// until one pool member atomically claims it via [`take_cpm_call_request`].
static CPM_CALL_REQUEST: std::sync::Mutex<Option<PeerCall>> = std::sync::Mutex::new(None);

/// An inbound call handed to the CP/M emulator's modem: the duplex to pump
/// the guest's UART against, and the `progress` channel back to the caller
/// (send `0` per RING to keep the caller waiting, `1` on answer).
pub struct CpmIncomingCall {
    pub bridge: tokio::io::DuplexStream,
    pub progress: tokio::sync::mpsc::Sender<u8>,
}

/// **Tests share one process, and so one pool.**  Every emulator test session
/// with a modem joins it (the default UART gives one), and an idle one takes
/// any call waiting in the slot -- so a test that dials the pool, or counts it,
/// could find another test's session there.  A session holds this shared for
/// as long as it is in the pool (see `CpmPeerReg`); a test that needs the pool
/// to itself holds it exclusively, and takes `CONFIG_TEST_LOCK` first: a
/// session under a test that holds that lock waits here.  The lock is
/// write-preferring, so a test that ran two CP/M sessions at once could stall
/// its second behind a queued exclusive holder -- none does; one that must
/// should take the gate itself, before either session starts.
#[cfg(test)]
pub(crate) static CPM_POOL_TEST_GATE: std::sync::LazyLock<std::sync::Arc<tokio::sync::RwLock<()>>> =
    std::sync::LazyLock::new(Default::default);

/// Claim the single per-gateway crossbar-announcer role (slave→master `CPM`
/// registration).  Only one pool member announces, so the master's crossbar
/// sees exactly one `CPM` entry for this gateway.  Returns `true` to the
/// claimer, which must later [`cpm_announce_release`].
///
/// **Private, and that is the guarantee.**  Outside this file the role is
/// taken only through [`AnnouncerExit::claim`], which hands back the guard
/// that releases it -- so no caller can hold the claim without holding what
/// gives it back.  Two did, and between them they leaked it on a restart and
/// on a session that ended before its announcer first ran.
fn cpm_announce_claim() -> bool {
    CPM_ANNOUNCE_OWNER
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
}

/// Release the crossbar-announcer role.
fn cpm_announce_release() {
    CPM_ANNOUNCE_OWNER.store(false, Ordering::SeqCst);
}

/// Ends an announcer's tenure however its task ends: clears the "announced"
/// flag, then gives up the claim.
///
/// The task had three ways out and released on one.  A stop or restart
/// returned from the top of the loop or the `Aborted` arm, and a session's
/// `abort()` cancels it at whatever await it is parked in -- so after a Save
/// and Restart the next cycle could not claim the role, the slave stopped
/// offering its CP/M endpoint until the process restarted, and the flag
/// stayed `true`.  Once `slave_relay_status` counted that flag, the web and
/// desktop said "Connected" for a dead master and took the credential boxes
/// away.  A drop guard runs on every one of those exits, including
/// cancellation.
///
/// **The task releases its own claim; nobody releases it for the task.**
/// `CpmPeerReg::drop` used to, right after `abort()` -- but cancellation lands
/// at the task's next poll, so a new session could claim in between and then
/// have the old task's exit clear the flag and the claim out from under it.
/// Flag first, then claim: once the claim is free a new announcer may set the
/// flag, and that must not be undone.
pub struct AnnouncerExit(());

impl AnnouncerExit {
    /// Take the announcer role, or `None` if someone holds it.  The only way
    /// to make one, so the claim and what releases it cannot be separated.
    pub fn claim() -> Option<Self> {
        cpm_announce_claim().then_some(AnnouncerExit(()))
    }
}

impl Drop for AnnouncerExit {
    fn drop(&mut self) {
        crate::relay::set_cpm_announced(false);
        cpm_announce_release();
    }
}

/// Claim a pending incoming CP/M call, if one is waiting (called by the
/// emulator's modem pump).
pub fn take_cpm_call_request() -> Option<CpmIncomingCall> {
    CPM_CALL_REQUEST
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .map(|pc| CpmIncomingCall { bridge: pc.bridge, progress: pc.progress })
}

fn try_place_cpm_call(call: PeerCall) -> Result<(), PeerCall> {
    let mut slot = CPM_CALL_REQUEST.lock().unwrap_or_else(|e| e.into_inner());
    if slot.is_some() {
        return Err(call);
    }
    *slot = Some(call);
    Ok(())
}

/// Caller side: place a peer-dial call to the CP/M endpoint and wait for it
/// to ring/answer.  Mirrors [`request_peer_call`] but on the global CP/M slot.
///
/// A CP/M session calling the endpoint is a member of the pool itself, but
/// not a free one: its modem clears its mark as the dial starts (see
/// `CpmModem::dial`), and it cannot be the one that answers.
pub async fn request_cpm_call(answer_wait: Duration) -> Result<tokio::io::DuplexStream, PeerCallOutcome> {
    if CPM_IDLE_LISTENERS.load(Ordering::SeqCst) == 0 {
        // Busy at once, as a hunt group with every line in use is, rather
        // than ringing out the caller's S7 with nobody free to pick up.  Said
        // in the log, or it reads like a slot another caller took.
        glog!("CP/M endpoint: no CP/M session is free to answer the call");
        return Err(PeerCallOutcome::Busy);
    }
    let (caller_end, target_end) = tokio::io::duplex(65536);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<u8>(8);
    let mine = tx.downgrade();
    if try_place_cpm_call(PeerCall { bridge: target_end, progress: tx }).is_err() {
        return Err(PeerCallOutcome::Busy);
    }
    // Drop guard: if this await is cancelled (the announcer task is aborted on
    // shell exit, or the dial races a shutdown) rather than running to an
    // outcome, reclaim the slot so a stale PeerCall doesn't linger — a pool
    // member would otherwise "answer" a dead call and real callers would see
    // spurious BUSY.  Mirrors `PeerSlotGuard` for the single CP/M slot.
    let mut slot_guard = CpmSlotGuard { armed: true, mine };
    let outcome = await_peer_outcome(&mut rx, answer_wait).await;
    if outcome == PeerCallOutcome::Answered {
        // The emulator claimed the slot and is bridging; leave it be.
        slot_guard.armed = false;
        Ok(caller_end)
    } else {
        // The guard's drop reclaims the placed-but-unclaimed request.
        Err(outcome)
    }
}

/// Drop guard mirroring [`PeerSlotGuard`] for the single `CPM_CALL_REQUEST`
/// slot: reclaims a placed-but-unclaimed CP/M call if [`request_cpm_call`] is
/// cancelled or exits without the emulator having taken it -- and, like that
/// guard, only its own: the CP/M endpoint is a hunt group, so a second caller
/// may well be waiting in the slot by then.
struct CpmSlotGuard {
    armed: bool,
    mine: tokio::sync::mpsc::WeakSender<u8>,
}

impl Drop for CpmSlotGuard {
    fn drop(&mut self) {
        if self.armed {
            take_if_mine(&mut CPM_CALL_REQUEST.lock().unwrap_or_else(|e| e.into_inner()), &self.mine);
        }
    }
}

/// Route an `ATD CPM@<host>` from a serial modem to the local CP/M endpoint.
/// Local host only for now (remote/relay reachability is a follow-up); gated
/// by `allow_peer_dial`.
fn handle_cpm_peer_dial(state: &mut ModemState, host: &str) {
    let cfg = config::get_config();
    if !cfg.allow_peer_dial {
        send_result(state, "NO CARRIER");
        return;
    }
    if !host_is_local(host, &local_host_ips()) {
        // A remote CP/M endpoint.  On a slave, relay the address to the master
        // (which resolves `CPM@<masterip>` to its own local endpoint, or
        // crossbars it to another slave).  On a master/standalone, a remote
        // `CPM@<slave-ip>` is a CP/M endpoint a slave registered with us —
        // claim it via the crossbar and bridge (mirrors `handle_peer_dial`).
        if cfg.gateway_role == "slave" {
            dial_master_relay(
                state,
                crate::relay::RelayTarget::Peer { addr: format!("CPM@{host}") },
                &cfg,
            );
        } else if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            // Raced against a restart for the same reason as the peer crossbar
            // below -- see the note there.
            let claim = race_dial(state, crate::relay::claim_remote_peer(ip, "CPM"));
            let Some(claim) = claim else {
                send_result(state, "NO CARRIER");
                return;
            };
            match claim {
                crate::relay::PeerClaim::Answered(stream) => bridge_duplex_online(state, stream),
                // Told apart from "not registered", and no longer only in the
                // log: one is a slave that never announced, the other a CP/M
                // endpoint that is there and did not take the call, and the
                // caller now hears which.  The slave's own outcome, answered
                // exactly as a local call in the same state would be --
                // `BUSY` for an endpoint already in a call, `NO ANSWER` for
                // one that rang and was ignored.
                crate::relay::PeerClaim::Failed(why) => {
                    glog!(
                        "Serial modem (Port {}): remote CP/M endpoint CPM@{}: {:?}",
                        state.port_id.label(),
                        host,
                        why
                    );
                    send_peer_outcome_result(state, why);
                }
                crate::relay::PeerClaim::NotRegistered => {
                    glog!(
                        "Serial modem (Port {}): remote CP/M endpoint CPM@{} not registered here",
                        state.port_id.label(),
                        host
                    );
                    send_result(state, "NO CARRIER");
                }
            }
        } else {
            send_result(state, "NO CARRIER");
        }
        return;
    }
    let answer_wait =
        Duration::from_secs((state.s_regs[7].max(1)) as u64).min(MAX_CONNECT_TIMEOUT);
    let ring = race_dial(state, request_cpm_call(answer_wait));
    match ring {
        None => {
            send_result(state, "NO CARRIER");
        }
        Some(Ok(caller_end)) => bridge_duplex_online(state, caller_end),
        Some(Err(o)) => send_peer_outcome_result(state, o),
    }
}

/// True if `addr` is `CPM@<host>` naming *this* gateway's CP/M endpoint.  The
/// relay peer-dial handler uses it to resolve a relayed `CPM@<masterip>` to the
/// master's own local endpoint (the CP/M analog of `resolve_local_peer_target`
/// for A/B ports).
pub fn is_local_cpm_peer(addr: &str) -> bool {
    parse_cpm_peer_address(addr)
        .map(|host| host_is_local(&host, &local_host_ips()))
        .unwrap_or(false)
}

/// Whether `host` names *this* gateway — for the CP/M modem to decide whether
/// an `ATD A@<host>` targets a local serial port or a remote (crossbar) one.
pub fn host_is_local_addr(host: &str) -> bool {
    host_is_local(host, &local_host_ips())
}

/// Parse an `ATD` target as the CP/M peer address `CPM@<host>`, returning the
/// host.  Kept separate from `parse_peer_address` (A/B) so that path is
/// unchanged.
fn parse_cpm_peer_address(target: &str) -> Option<String> {
    let (label, host) = target.split_once('@')?;
    let host = host.trim();
    if host.is_empty() || host.contains('@') {
        return None;
    }
    if label.trim().eq_ignore_ascii_case("CPM") {
        Some(host.to_string())
    } else {
        None
    }
}

/// A queued console-bridge request from the telnet menu.  `reply` is a
/// oneshot the serial thread uses to hand back its half of a tokio
/// duplex pair once the port is open; `Err(_)` if the port couldn't be
/// opened.  Set by `request_console_bridge`, picked up by the
/// console-mode loop in the serial manager thread.
type ConsoleReply = tokio::sync::oneshot::Sender<Result<tokio::io::DuplexStream, String>>;

/// Per-port console-bridge request slots.  Each console-mode manager
/// owns one slot; a Serial Gateway request from the telnet menu lands
/// here and the manager picks it up on its next poll.
static CONSOLE_REQUEST: [std::sync::Mutex<Option<ConsoleReply>>; 2] = [
    std::sync::Mutex::new(None),
    std::sync::Mutex::new(None),
];

/// Buffer size for the duplex pair connecting a telnet session to the
/// serial port in console mode.  16 KiB is enough headroom that the
/// reader threads block on the actual port, not on duplex backpressure,
/// and small enough that an idle bridge doesn't hold a meaningful
/// amount of memory.
const CONSOLE_DUPLEX_BUFSIZE: usize = 16 * 1024;

/// Per-port active-bridge flag.  `request_console_bridge(id)` rejects
/// immediately if the slot for `id` is already in flight, rather than
/// queuing in `CONSOLE_REQUEST[id]` (which would block until the
/// current bridge ends, with no way for the user to know they're
/// stuck).  Independent per port — Port A and Port B can each host
/// their own concurrent bridge.
static BRIDGE_ACTIVE: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)];

/// A modem-mode port is online -- in a call, the gateway menu or a peer
/// bridge.  Published by [`set_mode`], the one place the mode changes.
static MODEM_ONLINE: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)];
/// A modem-mode port holds a call parked by `+++`, which `ATO` resumes.
/// Published once per pass of the command loop, and cleared when the port's
/// thread ends.
static MODEM_PARKED: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)];
/// When a Kermit-server port last read a byte from its wire, in milliseconds
/// past [`traffic_epoch`] plus one -- zero is "never".
static KERMIT_LAST_RX: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
/// A slave's Kermit-mode port is running its relay to the master's server --
/// set by [`kermit_slave_relay_tick`] for as long as it runs.  What the port is
/// *running*, not what the config now says: a screen that has just saved a new
/// mode asks [`port_session_live`] before the restart that applies it.
static KERMIT_RELAY_RUNNING: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)];

/// Clears [`KERMIT_RELAY_RUNNING`] when the relay thread leaves, however.
struct KermitRelayRunning {
    idx: usize,
}

impl Drop for KermitRelayRunning {
    fn drop(&mut self) {
        KERMIT_RELAY_RUNNING[self.idx].store(false, Ordering::SeqCst);
    }
}

/// How recent Kermit traffic must be for the port to count as mid-transfer.
/// A Kermit peer that is transferring sends a packet at least every few
/// seconds -- its own retry timer is shorter than this -- so a quieter wire is
/// a client between commands, or none.
const KERMIT_LIVE_WINDOW: Duration = Duration::from_secs(15);

/// The log label of a Kermit-mode port's pump -- also how the shared console
/// bridge knows it is carrying Kermit, whose traffic is what says a transfer
/// is in progress (see [`port_session_live`]).
const KERMIT_SERVER_LABEL: &str = "Serial Kermit server";

fn traffic_epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

fn note_kermit_traffic(idx: usize) {
    let ms = u64::try_from(traffic_epoch().elapsed().as_millis()).unwrap_or(u64::MAX - 1);
    KERMIT_LAST_RX[idx].store(ms + 1, Ordering::SeqCst);
}

/// Whether someone is connected through port `id` right now, so that
/// restarting the port would cut them off:
///
/// - a local Serial Gateway bridge on a console port,
/// - (on a slave) a master user bridged to a console or modem port -- not a
///   port running the Kermit relay, whose link to the master stands open
///   whether or not anyone is transferring, so its traffic decides instead,
/// - a modem-mode call, online or parked by `+++`,
/// - a Kermit-server port that has had traffic in the last
///   [`KERMIT_LIVE_WINDOW`] -- a transfer in progress.
///
/// Every screen that restarts a port asks this first and, when it is true,
/// warns that the connection will be lost and asks before going on.  The
/// operator's rule (2026-10-15): restart when needed, but never drop a live
/// connection without saying so.
pub fn port_session_live(id: SerialPortId) -> bool {
    let idx = id.index();
    let now = u64::try_from(traffic_epoch().elapsed().as_millis()).unwrap_or(u64::MAX - 1) + 1;
    let kermit_recent = kermit_traffic_recent(KERMIT_LAST_RX[idx].load(Ordering::SeqCst), now);
    let relay_bridging = relay_link_is_a_session(
        crate::relay::slave_link_state(idx),
        KERMIT_RELAY_RUNNING[idx].load(Ordering::SeqCst),
    );
    BRIDGE_ACTIVE[idx].load(Ordering::SeqCst)
        || relay_bridging
        || MODEM_ONLINE[idx].load(Ordering::SeqCst)
        || MODEM_PARKED[idx].load(Ordering::SeqCst)
        || kermit_recent
}

/// Does a slave port's link state mean a master user is on it?  `Bridging`
/// does -- except while the port runs the Kermit relay, whose link to the
/// master's server stands open whether or not anyone is transferring, so there
/// the traffic decides (see [`port_session_live`]).
///
/// `kermit_relay` is whether that relay is *running*, never the configured
/// mode: read from the config, a T that had just saved "modem" over a Kermit
/// port made the standing link read as a user, and the screen warned that
/// someone was connected when nobody was (measured on the Pi rig, 2026-10-15).
fn relay_link_is_a_session(state: crate::relay::SlaveLinkState, kermit_relay: bool) -> bool {
    state == crate::relay::SlaveLinkState::Bridging && !kermit_relay
}

/// Was Kermit traffic last seen at `last` recent enough, at `now`, to count as
/// a transfer in progress?  Both in [`KERMIT_LAST_RX`]'s units; `last == 0`
/// is "never".
fn kermit_traffic_recent(last: u64, now: u64) -> bool {
    last != 0 && now.saturating_sub(last) < KERMIT_LIVE_WINDOW.as_millis() as u64
}

/// The ports whose own settings differ between `before` and `after` -- the
/// ones a save has to restart.  Everything a port reads when it opens is in
/// its [`SerialPortConfig`]; the shared settings (dial-up mappings, peer
/// dial, the master's address) are read when they are used, or watched by
/// the slave registration, so they restart nothing.  Restarting a port whose
/// settings did not change only cuts off whoever is on it.
pub fn ports_changed(before: &config::Config, after: &config::Config) -> Vec<SerialPortId> {
    SERIAL_PORT_IDS
        .into_iter()
        .filter(|&id| before.port(id) != after.port(id))
        .collect()
}

/// What each port is running with -- its settings, and which master's Kermit
/// server it is on, if any -- recorded by its manager when it starts and by the
/// AT commands that save what the modem already has.
static APPLIED_PORT: [std::sync::Mutex<Option<AppliedPort>>; 2] =
    [std::sync::Mutex::new(None), std::sync::Mutex::new(None)];

type AppliedPort = (config::SerialPortConfig, Option<String>);

/// Change what `id` is recorded as running with, if it has been started.
fn update_applied(id: SerialPortId, f: impl FnOnce(&mut config::SerialPortConfig)) {
    if let Some((port, _)) =
        APPLIED_PORT[id.index()].lock().unwrap_or_else(|e| e.into_inner()).as_mut()
    {
        f(port);
    }
}

/// `AT&W` and `ATZ` leave the modem and its stored settings the same.
fn applied_modem_settings(applied: &mut config::SerialPortConfig, stored: &config::SerialPortConfig) {
    *applied = config::SerialPortConfig {
        echo: stored.echo,
        verbose: stored.verbose,
        quiet: stored.quiet,
        s_regs: stored.s_regs.clone(),
        x_code: stored.x_code,
        dtr_mode: stored.dtr_mode,
        flow_mode: stored.flow_mode,
        dcd_mode: stored.dcd_mode,
        stored_numbers: stored.stored_numbers.clone(),
        petscii_translate: stored.petscii_translate,
        ..applied.clone()
    };
}

/// Whether a port running with `applied` is out of step with `stored`.  The
/// gateway PETSCII choice is left out: it is read when a gateway is opened.
fn port_needs_restart(applied: &config::SerialPortConfig, stored: &config::SerialPortConfig) -> bool {
    let running = config::SerialPortConfig {
        gateway_petscii: stored.gateway_petscii.clone(),
        ..applied.clone()
    };
    running != *stored
}

/// The ports a save has to restart: those it changed, those an earlier plain
/// Save changed without restarting (so `before` already holds the new values),
/// and a Kermit port that has to move between this gateway's own server and
/// the master's.
pub fn ports_to_restart(before: &config::Config, after: &config::Config) -> Vec<SerialPortId> {
    let applied = [0, 1].map(|i| APPLIED_PORT[i].lock().unwrap_or_else(|e| e.into_inner()).clone());
    ports_to_restart_given(&applied, before, after)
}

fn ports_to_restart_given(
    applied: &[Option<AppliedPort>; 2],
    before: &config::Config,
    after: &config::Config,
) -> Vec<SerialPortId> {
    let changed = ports_changed(before, after);
    SERIAL_PORT_IDS
        .into_iter()
        .filter(|&id| {
            let master = kermit_master(after, id);
            changed.contains(&id)
                || kermit_master(before, id) != master
                || applied[id.index()].as_ref().is_some_and(|(port, running)| {
                    *running != master || port_needs_restart(port, after.port(id))
                })
        })
        .collect()
}

/// Clears a port's call and traffic flags when its thread ends, however it
/// ends, so a port that has gone away never reads as busy.
struct PortLiveGuard {
    idx: usize,
}

impl Drop for PortLiveGuard {
    fn drop(&mut self) {
        MODEM_ONLINE[self.idx].store(false, Ordering::SeqCst);
        MODEM_PARKED[self.idx].store(false, Ordering::SeqCst);
        KERMIT_LAST_RX[self.idx].store(0, Ordering::SeqCst);
    }
}

/// Change a modem port's mode, and publish whether it is online -- see
/// [`port_session_live`].  The only way the mode is set after the port opens.
fn set_mode(state: &mut ModemState, mode: ModemMode) {
    state.mode = mode;
    MODEM_ONLINE[state.port_id.index()].store(mode == ModemMode::Online, Ordering::SeqCst);
}

// ─── Serial broadcast channel ──────────────────────────────

/// Capacity of the serial broadcast ring.  Each subscriber (one per open
/// serial port) keeps its own cursor into this buffer; a port that falls
/// behind by more than this many messages `Lagged`s and skips the ones it
/// missed.  16 is ample for the low-rate admin-notice traffic this carries.
const SERIAL_BROADCAST_CAP: usize = 16;

/// Process-global fan-out channel for administrative broadcasts to serial
/// sessions.  See [`broadcast_to_serial`].
static SERIAL_BROADCAST: OnceLock<broadcast::Sender<Arc<[u8]>>> = OnceLock::new();

fn serial_broadcast() -> &'static broadcast::Sender<Arc<[u8]>> {
    SERIAL_BROADCAST.get_or_init(|| broadcast::channel(SERIAL_BROADCAST_CAP).0)
}

/// Queue a message for delivery to every serial session.
///
/// This is the serial-side counterpart to `telnet::broadcast_to_sessions`:
/// telnet/SSH/relay sessions live in the async `session_writers` list, but
/// serial ports run on blocking `std::thread`s with synchronous ports, so
/// they subscribe to this channel instead.  A single admin broadcast fans
/// out to both by calling `broadcast_to_sessions` (async) and this (serial).
///
/// **Delivery is command-mode only.**  A serial port that is currently
/// *online* (a live `ATDT` call, possibly carrying a binary file transfer)
/// does not drain the channel — injecting bytes mid-transfer would corrupt
/// it.  Queued messages stay in the subscriber's ring and are written when
/// the session next returns to the command prompt (`+++`, hangup, or call
/// end).  A busy port that misses more than `SERIAL_BROADCAST_CAP` messages
/// while online simply skips the intermediate ones (`Lagged`).
///
/// The message bytes are sent verbatim, so the caller must include any
/// framing (leading/trailing CRLF).  They also **bypass PETSCII case-swapping**
/// (like `send_response`, unlike telnet's `send()`), so a caller targeting a
/// C64/PET port running `AT+PETSCII=1` must pre-encode.  No-op if no ports are
/// subscribed.  **Not** the shutdown-goodbye path — that has its own
/// shutdown-flag write in `serial_thread` that fires even mid-online.
///
/// This is a wired extension point: the channel, subscription, and drain are
/// live, but no production broadcast is routed to it yet (the only broadcast
/// today is shutdown, which deliberately keeps its own path).  The first
/// admin-notice caller drops in here.  `#[allow(dead_code)]` until then.
#[allow(dead_code)]
pub fn broadcast_to_serial(msg: Arc<[u8]>) {
    let _ = serial_broadcast().send(msg); // Err == no subscribers; fine.
}

/// Drain all currently-pending broadcast messages from `rx` without
/// blocking, in arrival order.  `Lagged` cursors are skipped (a port that
/// fell behind on a burst just misses the intermediate notices); `Empty`
/// and `Closed` stop the drain.  Split from the port write in
/// [`drain_serial_broadcasts`] so the channel logic is unit-testable
/// without a live serial port.
fn collect_pending_broadcasts(rx: &mut broadcast::Receiver<Arc<[u8]>>) -> Vec<Arc<[u8]>> {
    let mut out = Vec::new();
    loop {
        match rx.try_recv() {
            Ok(msg) => out.push(msg),
            Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
            Err(broadcast::error::TryRecvError::Empty)
            | Err(broadcast::error::TryRecvError::Closed) => break,
        }
    }
    out
}

// ─── Modem state ───────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq)]
enum ModemMode {
    Command,
    Online,
}

/// An active connection preserved across a +++ escape so that ATO can resume.
enum ActiveConnection {
    Tcp(std::net::TcpStream),
    /// A preserved in-memory bridge call, kept across a `+++` so `ATO` can
    /// resume it.
    ///
    /// **Boxed rather than `DuplexStream` halves, so the two directions can be
    /// sized independently.** `tokio::io::duplex(n)` caps *both* directions at
    /// `n`, and the two have opposite requirements: session-to-caller wants to
    /// be small, because whatever sits in it is backlog the caller has not seen
    /// yet, while caller-to-session wants headroom, because the serial thread's
    /// write into it is on a five-second timeout that drops the call.  One
    /// number cannot serve both.
    Duplex {
        read: Box<dyn tokio::io::AsyncRead + Unpin + Send>,
        write: Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
    },
    /// A preserved master/slave relay call (SSH).  `_session` keeps the
    /// SSH connection open across a `+++` escape so ATO can resume; the
    /// halves are the relay channel stream the UART bridges through.
    Relay {
        _session: crate::relay::RelaySession,
        read: crate::relay::RelayReadHalf,
        write: crate::relay::RelayWriteHalf,
        /// A relayed `ATDT <host>`, so `ATO` resumes it with `AT+PETSCII`
        /// applied -- see `online_mode_duplex`.
        dials_a_host: bool,
    },
}

/// Why the online-mode loop exited.
#[derive(Debug, Clone, Copy, PartialEq)]
enum OnlineExit {
    /// Remote end disconnected or I/O error.
    Disconnected,
    /// User sent +++ escape sequence.
    Escaped,
}

struct ModemState {
    /// Which physical port this state machine drives.  Used by the
    /// AT&W persistence path to write `serial_a_*` vs `serial_b_*`
    /// keys, by ATZ to read the right slice on reset, and by every
    /// `SERIAL_RESTART` / `BRIDGE_ACTIVE` lookup so a restart on one
    /// port can't preempt the other.
    port_id: SerialPortId,
    port: Box<dyn serialport::SerialPort>,
    mode: ModemMode,
    echo: bool,
    verbose: bool,
    quiet: bool,
    /// The `+++` escape detector for the current call.
    escape: PlusEscape,
    /// Bytes read from the port that belong to the *next* mode, served by
    /// [`read_port`] before the UART.  Filled when an escape is found to have
    /// completed before a read returned: what that read carried was typed
    /// after the escape, so it is command-mode input (`ATH`, say), not data
    /// for the remote.
    pending_input: std::collections::VecDeque<u8>,
    cmd_buffer: String,
    /// What a menu session dialled from this port inherits, **held across
    /// dials**.
    ///
    /// `ATDT ethernetgateway` builds a fresh `TelnetSession` every time, and
    /// while this was built there too, `+++ ATH` and a re-dial handed out
    /// another three guesses at the operator's host password and another real
    /// `sudo` probe -- indefinitely, from a caller no rate limit counts.  It
    /// is the same hole that was closed for the CP/M emulator's virtual modem
    /// one commit earlier, by this sibling path.
    ///
    /// The whole object rather than the two counters, so an input added to
    /// `Inherited` travels here without this file being edited.
    dialled: crate::telnet::Inherited,
    /// Previous byte seen in command mode, used to collapse a CR+LF / LF+CR
    /// line-ending pair into a single terminator (see `command_mode_tick`).
    /// Reset to 0 after a swallowed pair-partner so consecutive line endings
    /// don't chain.
    prev_cmd_byte: u8,
    handle: tokio::runtime::Handle,
    shutdown: Arc<AtomicBool>,
    restart: Arc<AtomicBool>,
    baud: u32,
    /// Connection preserved after +++ escape for ATO to resume.
    active_connection: Option<ActiveConnection>,
    /// What a parked call has sent since the `+++`, for `ATO` to show first.
    parked_rx: std::collections::VecDeque<u8>,
    /// The parked call ended while a command was being typed: its NO CARRIER
    /// waits for the line to be finished, as V.250 has a modem do.
    owes_no_carrier: bool,
    /// S-register values (S0–S26).
    s_regs: [u8; NUM_S_REGS],
    /// ATX result-code level (0-4).  Controls whether CONNECT includes a
    /// baud rate and whether BUSY/NO DIALTONE/NO ANSWER can be emitted.
    x_code: u8,
    /// AT&D DTR-handling mode (0-3).  Stored and persisted.  &D0 (default)
    /// ignores DTR transitions.  Higher modes are recognized and saved but
    /// not enforced because DTR semantics on USB-serial adapters are
    /// platform-specific.
    dtr_mode: u8,
    /// AT&K modem-layer flow control (0-4).  Stored and persisted.  The
    /// physical serial port's flow control is controlled by
    /// `serial_flowcontrol` in egateway.conf, not by this value.
    flow_mode: u8,
    /// AT&C DCD mode (0-1).  Stored and persisted.  &C1 (default) reports
    /// carrier; &C0 forces DCD always asserted.  Physical DCD signalling
    /// depends on the serial adapter.
    dcd_mode: u8,
    /// Last dialed target for ATDL (redial).
    last_dial: String,
    /// Last fully-processed AT command line, for Hayes `A/` repeat.  Not
    /// persisted — real modems keep A/ state in RAM only.
    last_command: String,
    /// Hayes stored-number slots (AT&Zn=s / ATDSn).  Mirrored from config on
    /// startup and ATZ, persisted to config on AT&W.
    stored_numbers: [String; 4],
    /// AT+PETSCII PETSCII-translation toggle.  When true, `online_mode_tcp`
    /// translates the byte stream both ways so a C64 dialing
    /// `ATDT host:port` sees readable PETSCII instead of raw ASCII.
    /// Vendor extension; off by default.  Only affects direct-TCP
    /// dials — the `ATDT ethernet-gateway` duplex path already does its
    /// own terminal-aware rendering through the telnet menu.
    ///
    /// **Text only.** The translator strips ANSI sequences, rewrites
    /// punctuation, drops bytes the C64 can't render, and case-swaps
    /// ASCII letters — fine for chatting with a BBS, but it WILL
    /// corrupt an XMODEM/YMODEM/ZMODEM/Kermit/Punter binary payload
    /// carried over the same `ATDT` TCP session.  Toggle it off with
    /// `AT+PETSCII=0` (or the X key in the serial port menu) before
    /// starting a file transfer; re-enable it after.
    petscii_translate: bool,
    /// Drive DTR as a hardware carrier proxy (config `serial_X_drive_carrier`,
    /// default false).  When false, `apply_carrier` makes **zero**
    /// serialport modem-line calls, so a port without DCD wiring behaves
    /// exactly as before.  When true, DTR is asserted/dropped with the
    /// connection per AT&C (`dcd_mode`) so a terminal wired DTR→DCD sees
    /// carrier detect.  Reflects physical cabling, so it is NOT reset by
    /// ATZ/AT&F (unlike the modem-profile fields).
    drive_carrier: bool,
    /// Subscription to the process-global serial broadcast channel.  Drained
    /// in `command_mode_tick` (command mode only — never mid-online, which
    /// would corrupt a transfer).  See [`broadcast_to_serial`].
    bc_rx: broadcast::Receiver<Arc<[u8]>>,
}

// ─── Public API ────────────────────────────────────────────

/// Register this slave's CP/M endpoint with the master for the lifetime of the
/// server, the way Ports A and B are registered.
///
/// It used to be announced only *while* a CP/M session with its virtual modem
/// was open — logical, since only a running guest program can answer a ring, but
/// it meant `CPM@<slave-ip>` blinked in and out of the master's Serial Gateway
/// list depending on whether someone happened to have the emulator open, and the
/// master had no way to see that the endpoint exists at all.  Ports A and B are
/// listed whether or not the attached device is powered on; the emulator is now
/// listed on the same terms.
///
/// A call that arrives with no session running rings the answer pool, finds it
/// empty, and is reported unanswered — exactly what happens when you dial a
/// modem port whose device is switched off.  Start the emulator (with a comms
/// program, `ATS0=` or `ATA`) for the call to be picked up.
///
/// Spawned once per server cycle; stops on the shutdown flag.  A per-session
/// announcer still exists for the case this one declines to run, and
/// `cpm_announce_claim` arbitrates so only one ever holds the registration.
///
/// **Waits for the settings rather than looking once.**  A master named, or
/// the emulator or its modem switched on, after start-up registered ports A
/// and B within a second and this endpoint not until a restart.  The role
/// itself still takes a restart, as it does for the ports.
pub fn spawn_cpm_slave_announcer(shutdown: Arc<AtomicBool>) {
    if config::get_config().gateway_role != "slave" {
        return;
    }
    tokio::spawn(async move {
        while !shutdown.load(Ordering::SeqCst) {
            if cpm_endpoint_offered(&config::get_config())
                && let Some(exit) = AnnouncerExit::claim()
            {
                // Returns when the settings stop asking for it.
                cpm_slave_announce(shutdown.clone(), exit).await;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
}

/// Whether this slave has a CP/M endpoint to register with its master.
fn cpm_endpoint_offered(cfg: &config::Config) -> bool {
    cfg.gateway_role == "slave"
        && !cfg.slave_master_host.is_empty()
        && cfg.cpm_emu_enabled
        // No virtual modem means nothing in the guest can ever answer, so an
        // endpoint would be a listing that always fails.
        && !matches!(
            crate::cpm::uart::resolve_access(&cfg.cpm_emu_uart),
            crate::cpm::uart::ModemAccess::Off
        )
}

/// Start the serial modem managers — one dedicated thread per port.
///
/// Returns immediately.  Each thread loops: if its port is enabled and
/// configured it opens the wire and runs the modem (or console-bridge);
/// when `restart_serial(id)` is called it re-reads config and re-opens
/// the port (or stops if the port has been disabled).  The two threads
/// are independent — restarts and bridge sessions on one port never
/// disturb the other.
///
/// Returns the spawned manager threads' `JoinHandle`s so the caller can join
/// them (bounded) BEFORE dropping the tokio runtime on shutdown/restart — the
/// threads `block_on` this runtime's handle, so a thread still running when the
/// runtime is dropped would panic on its next `block_on`.  Their blocking work
/// is abort-aware (reads time out in 100 ms; the dial connect is raced against
/// `wait_for_serial_abort`), so they exit within ~100 ms of the shutdown flag.
pub fn start_serial(
    shutdown: Arc<AtomicBool>,
    restart: Arc<AtomicBool>,
) -> Vec<std::thread::JoinHandle<()>> {
    let handle = tokio::runtime::Handle::current();

    let mut handles = Vec::new();
    for id in SERIAL_PORT_IDS {
        let h = handle.clone();
        let sd = shutdown.clone();
        let rs = restart.clone();
        match std::thread::Builder::new()
            .name(format!("serial-modem-{}", id.label().to_ascii_lowercase()))
            .spawn(move || {
                serial_manager(id, h, sd, rs);
            })
        {
            Ok(jh) => handles.push(jh),
            Err(e) => {
                // N5: a boot-time thread-spawn failure must not panic the whole
                // process — that would take down telnet/SSH/web too.  Log it and
                // carry on: the rest of the gateway (and the other serial port)
                // still comes up; only this port is unavailable.
                glog!(
                    "serial: failed to spawn manager thread for Port {} ({}); this port is disabled",
                    id.label(),
                    e
                );
            }
        }
    }
    handles
}

/// Signal one port's manager thread to restart with the current config.
/// Does not affect the other port — this is what makes "save Port A
/// settings" leave an in-flight Port B bridge alone.
pub fn restart_serial(id: SerialPortId) {
    SERIAL_RESTART[id.index()].store(true, Ordering::SeqCst);
}

/// Test hook: whether a restart was requested for `id`, clearing the request.
/// Hold [`lock_global_state`] around it: other tests set and clear the flag.
#[cfg(test)]
pub(crate) fn take_restart_request(id: SerialPortId) -> bool {
    SERIAL_RESTART[id.index()].swap(false, Ordering::SeqCst)
}

/// Test hook: mark `id` as carrying a session, as a live bridge does, so a
/// screen asks before restarting it.  Hold [`lock_global_state`], and clear it.
#[cfg(test)]
pub(crate) fn set_bridge_active_for_test(id: SerialPortId, on: bool) {
    BRIDGE_ACTIVE[id.index()].store(on, Ordering::SeqCst);
}

/// Serialize tests that touch the global `CONSOLE_REQUEST`, `BRIDGE_ACTIVE`,
/// or `SERIAL_RESTART` state.  cargo test runs tests in parallel by default;
/// without this mutex two tests could interleave their reads/writes of the
/// shared statics and observe each other's setup/teardown.  Acquire it at the
/// top of every such test, in this module or outside it, as a `let _g = ...;`
/// binding -- and before `CONFIG_TEST_LOCK`, in a test that needs both: two
/// tests taking them in opposite orders stop the whole run.
#[cfg(test)]
pub(crate) fn lock_global_state() -> std::sync::MutexGuard<'static, ()> {
    static GLOBAL_STATE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    GLOBAL_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// One detected serial port: the device path plus whatever the OS could tell
/// us about the hardware behind it.
///
/// A bare `/dev/ttyUSB0` or `COM3` says nothing about *which* adapter it is,
/// which is a real problem the moment a machine has two: picking the wrong one
/// produces a port that is simply silent, and nothing on screen distinguishes
/// them.  Both strings here are for humans only — the device path stays the
/// value that gets saved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedPort {
    /// The device path — what goes in `serial_a_port` / `serial_b_port`.
    pub name: String,
    /// Short label for a one-line list: `FTDI`.  Empty when the OS told us
    /// nothing, so a caller appends nothing rather than a stray separator.
    pub summary: String,
    /// Everything known, for a tooltip: product, maker, serial number, VID:PID.
    /// Falls back to the path itself so a tooltip is never blank.
    pub detail: String,
}

/// Build the short and long descriptions for a port type.
///
/// Pure, so it is testable without any serial hardware attached — which
/// matters, because CI has none and the interesting cases (a USB adapter that
/// reports only a manufacturer, or only a product, or nothing at all) are
/// exactly the ones a developer's desk won't reproduce on demand.
///
/// The manufacturer leads the summary because it is the part an operator
/// recognises ("FTDI", "Prolific") when telling two adapters apart; the product
/// string is often the same across a whole family.
pub fn describe_port_type(kind: &serialport::SerialPortType) -> (String, String) {
    use serialport::SerialPortType;
    match kind {
        SerialPortType::UsbPort(info) => {
            let maker = info.manufacturer.as_deref().unwrap_or("").trim().to_string();
            let product = info.product.as_deref().unwrap_or("").trim().to_string();
            let ids = format!("{:04x}:{:04x}", info.vid, info.pid);

            let summary = if !maker.is_empty() {
                maker.clone()
            } else if !product.is_empty() {
                product.clone()
            } else {
                format!("USB {ids}")
            };

            // Detail reads product-first ("FT232R USB UART — FTDI"), because
            // that is the order the two read naturally as a description.
            let mut detail = String::new();
            if !product.is_empty() {
                detail.push_str(&product);
            }
            if !maker.is_empty() && maker != product {
                if !detail.is_empty() {
                    detail.push_str(" \u{2014} ");
                }
                detail.push_str(&maker);
            }
            if let Some(sn) = info.serial_number.as_deref().map(str::trim) {
                if !sn.is_empty() {
                    if !detail.is_empty() {
                        detail.push(' ');
                    }
                    detail.push_str(&format!("(SN {sn})"));
                }
            }
            if !detail.is_empty() {
                detail.push(' ');
            }
            detail.push_str(&format!("[USB {ids}]"));
            (summary, detail)
        }
        SerialPortType::PciPort => ("PCI".to_string(), "PCI serial port".to_string()),
        SerialPortType::BluetoothPort => {
            ("Bluetooth".to_string(), "Bluetooth serial port".to_string())
        }
        // A built-in UART (a Pi's `/dev/ttyAMA0`, an ISA 16550) reports
        // Unknown.  An empty summary is deliberate: callers then show the bare
        // path rather than labelling a perfectly ordinary port "Unknown".
        SerialPortType::Unknown => (String::new(), String::new()),
    }
}

/// List available serial ports with their hardware descriptions, sorted by
/// device path so the order is stable between scans (the OS does not promise
/// one, and a list that reshuffles under the cursor is its own bug).
///
/// Returns an empty vec on error.  Safe to call from `spawn_blocking`.
pub fn list_serial_ports_detailed() -> Vec<DetectedPort> {
    let mut ports: Vec<DetectedPort> = match serialport::available_ports() {
        Ok(ports) => ports
            .into_iter()
            .map(|p| {
                let (summary, detail) = describe_port_type(&p.port_type);
                let detail = if detail.is_empty() {
                    p.port_name.clone()
                } else {
                    format!("{} \u{2014} {}", p.port_name, detail)
                };
                DetectedPort { name: p.port_name, summary, detail }
            })
            .collect(),
        Err(_) => Vec::new(),
    };
    ports.sort_by(|a, b| a.name.cmp(&b.name));
    ports
}

/// Compose one list row for a width-limited terminal: `/dev/ttyUSB0 -- FTDI`,
/// fitted into `max_w` columns.
///
/// The path is what identifies the port, so it is never sacrificed to keep the
/// description: the summary is trimmed first, and dropped entirely rather than
/// shown as a useless stub. Only if the path alone overflows is *it* truncated
/// — which is the pre-existing behaviour for a long path.
pub fn port_row(path: &str, summary: &str, max_w: usize) -> String {
    const SEP: &str = " -- ";
    // Below this many characters a description conveys nothing, so the row is
    // better off without it.
    const MIN_SUMMARY: usize = 3;

    if summary.is_empty() || path.chars().count() + SEP.len() + MIN_SUMMARY > max_w {
        return crate::webbrowser::truncate_to_width(path, max_w);
    }
    let room = max_w - path.chars().count() - SEP.len();
    let summary: String = summary.chars().take(room).collect();
    format!("{path}{SEP}{summary}")
}

/// Request a ring emulator session on `id`.  The sender receives
/// progress events: `0` for each RING, `1` when the modem answers.
/// Returns `false` if a ring request is already pending on that port.
/// (Each port has its own ring slot — Port A and Port B can ring
/// simultaneously, just not twice on the same port.)
pub fn request_ring(id: SerialPortId, sender: tokio::sync::mpsc::Sender<u8>) -> bool {
    let mut slot = RING_REQUEST[id.index()]
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if slot.is_some() {
        return false;
    }
    *slot = Some(sender);
    true
}

/// Cancel a pending ring request on `id`.  Clears the slot so a new
/// request can be made.  Safe to call even if the serial thread has
/// already taken the request (the slot will already be None).
///
/// Only the caller's own request, known by `mine`: once the port has taken
/// one the slot is free for another user's, and clearing it blind threw that
/// one away (as `PeerSlotGuard` once did).
pub fn cancel_ring_request(id: SerialPortId, mine: &tokio::sync::mpsc::WeakSender<u8>) {
    let mut slot = RING_REQUEST[id.index()].lock().unwrap_or_else(|e| e.into_inner());
    if slot.as_ref().zip(mine.upgrade()).is_some_and(|(held, ours)| held.same_channel(&ours)) {
        slot.take();
    }
}

/// Validate that the named port's current config supports a console
/// bridge request.  Pure function — extracted so it can be unit-tested
/// without touching the global CONFIG singleton.
pub fn check_console_bridge_eligible(
    cfg: &config::Config,
    id: SerialPortId,
) -> Result<(), String> {
    let port = cfg.port(id);
    if !port.enabled {
        return Err(format!("Port {} is not enabled", id.label()));
    }
    if port.mode != "console" {
        return Err(format!(
            "Port {} is in {} mode, not console mode",
            id.label(),
            port.mode
        ));
    }
    if port.port.is_empty() {
        return Err(format!("Port {} has no serial device configured", id.label()));
    }
    Ok(())
}

/// Whether `id` is eligible as a **peer-dial target** — a port that can
/// be rung and bridged (`ATD <Port>@<IP>` or the Serial Gateway picker):
/// peer-dial must be enabled and the port must be an enabled *modem*-mode
/// port with a device.  A **console** port is a bridge target, not a
/// dial target, and a **Kermit-server** port only ever serves (it never
/// answers a ring), so neither is a peer-dial target.  Pure config
/// predicate (like [`check_console_bridge_eligible`]); the caller adds
/// session/topology context (own-arrival-port, slave-relayed-to-master).
pub fn peer_dial_target_eligible(cfg: &config::Config, id: SerialPortId) -> bool {
    let port = cfg.port(id);
    cfg.allow_peer_dial && port.enabled && port.mode == "modem" && !port.port.is_empty()
}

/// Whether `id` is a **console** port that, on a *slave*, is dedicated to the
/// master — it runs the master-registration loop
/// (`console_slave_register_tick`), not the local console bridge, so nothing
/// services a `request_console_bridge` for it.  Dialing such a port locally
/// (`ATD <Port>@<ip>` or the Serial Gateway picker) would wedge the caller on
/// a bridge oneshot that never resolves (§9 #13), so both call sites must
/// exclude it.  Pure config predicate; mirrors the picker's `relayed_to_master`.
pub fn console_relayed_to_master(cfg: &config::Config, id: SerialPortId) -> bool {
    let port = cfg.port(id);
    cfg.gateway_role == "slave" && port.enabled && port.mode == "console" && !port.port.is_empty()
}

/// Whether `id` is a **Kermit-server-mode** port on a *slave* that is served by
/// the master rather than locally.
///
/// Such a port is a pipe: the master runs the Kermit server on the relay
/// channel, so the device's `remote dir` / upload / download all resolve
/// against the master's transfer directory.  It follows that the port is
/// dedicated to the master — it is not offered in the slave's own pickers, and
/// while the link is down it serves *nothing* rather than quietly falling back
/// to a local server that would put files on the wrong machine.
///
/// Pure config predicate, like [`console_relayed_to_master`].
pub fn kermit_relayed_to_master(cfg: &config::Config, id: SerialPortId) -> bool {
    let port = cfg.port(id);
    cfg.gateway_role == "slave"
        && !cfg.slave_master_host.is_empty()
        && port.enabled
        && port.mode == "kermit"
        && !port.port.is_empty()
}

/// Which master a Kermit port is relayed to, or `None` for one served here.
///
/// A relayed Kermit port is one long bridge with no idle wait that watches the
/// master settings, as the other modes have, so whoever changes them restarts
/// it: it went on filling the old master.
pub fn kermit_master(cfg: &config::Config, id: SerialPortId) -> Option<String> {
    kermit_relayed_to_master(cfg, id).then(|| slave_master_fingerprint(cfg))
}

/// Move the Kermit ports to the master `after` names, where it is another than
/// `before`'s.  For a screen that changes the master and nothing else.
pub fn move_kermit_ports(before: &config::Config, after: &config::Config) {
    for id in SERIAL_PORT_IDS {
        if kermit_master(before, id) != kermit_master(after, id) {
            restart_serial(id);
        }
    }
}

/// Combined gate for `request_console_bridge`: eligibility first
/// (so a misconfigured port produces a specific error), then the
/// "another session" check.  Pure function — exercised by tests
/// without needing to manipulate the global config singleton.
fn check_bridge_request_admissible(
    cfg: &config::Config,
    id: SerialPortId,
    bridge_active: bool,
) -> Result<(), String> {
    check_console_bridge_eligible(cfg, id)?;
    if bridge_active {
        return Err(format!(
            "Another session is already using Port {}",
            id.label()
        ));
    }
    Ok(())
}

/// Request a console bridge to the named port.  That port's manager
/// thread (running in `console` mode) will open the device and reply
/// on the oneshot with one half of a duplex pair: bytes the caller
/// writes go to the wire, bytes from the wire come back through the
/// duplex.  Each port has its own independent slot, so a bridge in
/// flight on Port A does not block a request on Port B.
///
/// Returns `Err(_)` immediately if a bridge is already in flight on
/// `id` — the caller should retry later.  Returns `Err(_)` from the
/// oneshot if the port can't be opened (the message describes the
/// failure).
///
/// The bridge ends — and the port is released — as soon as the duplex
/// stream returned to the caller is dropped.
pub async fn request_console_bridge(
    id: SerialPortId,
) -> Result<tokio::io::DuplexStream, String> {
    let idx = id.index();
    // Fast-path gate — eligibility errors win first so a misconfigured
    // port produces a specific message; the bridge-active check would
    // otherwise mask it.  Without BRIDGE_ACTIVE the request would
    // otherwise just sit in CONSOLE_REQUEST until the manager loop
    // returns from run_console_bridge (potentially minutes) — the
    // user would have no way to know whether they're queued or stuck.
    check_bridge_request_admissible(
        &config::get_config(),
        id,
        BRIDGE_ACTIVE[idx].load(Ordering::SeqCst),
    )?;

    let (tx, rx) = tokio::sync::oneshot::channel();
    {
        let mut slot = CONSOLE_REQUEST[idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Re-check eligibility under the slot lock to close the
        // TOCTOU window between the fast-path check and the slot
        // insert.  Without this, an operator who flipped mode (or
        // disabled the port, or cleared the device path) and called
        // restart_serial(id) between those two points could land a
        // request in the slot AFTER console_manager_tick had already
        // drained on SERIAL_RESTART.  The next outer loop iteration
        // would see modem mode and run serial_thread(), which never
        // polls CONSOLE_REQUEST — the request would sit stuck until
        // shutdown, blocking every subsequent bridge attempt.
        check_console_bridge_eligible(&config::get_config(), id)?;
        // Re-check BRIDGE_ACTIVE under the slot lock.
        // `claim_console_request` sets it under the same lock, so a
        // manager that has just claimed the previous request without
        // having returned to the BRIDGE_ACTIVE.load above is caught
        // here — closes the race window between claim and the
        // manager's run_console_bridge call.
        if BRIDGE_ACTIVE[idx].load(Ordering::SeqCst) {
            return Err(format!(
                "Another session is already using Port {}",
                id.label()
            ));
        }
        if slot.is_some() {
            return Err(format!(
                "Another session is already using Port {}",
                id.label()
            ));
        }
        *slot = Some(tx);
    }

    // Drop guard: if our await is cancelled (caller's session
    // terminated mid-request) clear the slot now so the next request
    // doesn't have to wait the manager poll interval (~150 ms) to
    // retry.  Setting `armed = false` cancels the cleanup once the
    // manager has taken our sender — at that point the slot is
    // already empty and the take in the drop would be a no-op anyway,
    // but disarming makes the intent explicit.
    let mut slot_guard = ConsoleSlotGuard { id, armed: true };

    // The serial-manager loop polls CONSOLE_REQUEST on its idle tick;
    // it picks up the slot, opens the port, and replies on the oneshot.
    let Ok(reply) = tokio::time::timeout(CONSOLE_ACQUIRE_WAIT, rx).await else {
        // Nobody is polling the slot: the port was switched to console mode by
        // a save that did not restart it, and still runs as a modem.  The
        // guard empties the slot.
        return Err(format!(
            "Port {} did not answer. Restart it so its new settings take effect.",
            id.label()
        ));
    };
    match reply {
        Ok(result) => {
            // Manager replied — slot is already empty.  Disarm the
            // guard so its drop doesn't run a no-op .take().
            slot_guard.armed = false;
            result
        }
        Err(_) => {
            // The sender was dropped without sending.  Should be
            // unreachable in normal flow.  Leave `armed = true` so the
            // guard's Drop clears the slot on our way out.
            Err("Serial bridge request was dropped".to_string())
        }
    }
}

/// How long [`request_console_bridge`] waits for the port's manager, which
/// looks every 150 ms; the rest is for a device that is slow to open.
const CONSOLE_ACQUIRE_WAIT: Duration = Duration::from_secs(10);

/// Drop guard for `request_console_bridge` — clears the request slot
/// if the caller's await is cancelled before the manager picks it up.
/// Without this, a cancelled request would leave its sender in the
/// slot for up to one manager poll interval (~150 ms), causing
/// legitimate retry attempts in that window to falsely report
/// "Another session is already using…".
struct ConsoleSlotGuard {
    id: SerialPortId,
    armed: bool,
}

impl Drop for ConsoleSlotGuard {
    fn drop(&mut self) {
        if self.armed {
            CONSOLE_REQUEST[self.id.index()]
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
        }
    }
}

/// Take a pending console-bridge request, if any.  Used by the
/// shutdown drainer (which intentionally does NOT activate the
/// bridge) and by tests that inspect slot state.  The serial-manager
/// loop's normal path goes through `claim_console_request` instead.
fn take_console_request(id: SerialPortId) -> Option<ConsoleReply> {
    CONSOLE_REQUEST[id.index()]
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
}

/// Take a pending console-bridge request AND set `BRIDGE_ACTIVE`
/// while holding the slot lock.  Doing both inside one critical
/// section closes the race where a second session could pass its
/// `BRIDGE_ACTIVE` check between the manager's take and a separate
/// store.  The caller is responsible for clearing `BRIDGE_ACTIVE`
/// once the bridge is over (see `BridgeActiveGuard`).
fn claim_console_request(id: SerialPortId) -> Option<ConsoleReply> {
    let idx = id.index();
    let mut slot = CONSOLE_REQUEST[idx]
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let result = slot.take();
    if result.is_some() {
        BRIDGE_ACTIVE[idx].store(true, Ordering::SeqCst);
    }
    result
}

/// Drop guard for the manager's bridge run — clears `BRIDGE_ACTIVE`
/// on every exit path (port-open failure, reply send failure, normal
/// bridge end, and any future panic-unwind through here).  Pairs with
/// `claim_console_request` which sets the flag.
struct BridgeActiveGuard {
    id: SerialPortId,
}

impl Drop for BridgeActiveGuard {
    fn drop(&mut self) {
        BRIDGE_ACTIVE[self.id.index()].store(false, Ordering::SeqCst);
    }
}

// ─── Serial manager ────────────────────────────────────────

/// Manager loop for one port: starts/stops its modem or console
/// bridge as the port's config changes.  Two of these run, one per
/// port; their state is fully independent.
fn serial_manager(
    id: SerialPortId,
    handle: tokio::runtime::Handle,
    shutdown: Arc<AtomicBool>,
    restart: Arc<AtomicBool>,
) {
    let idx = id.index();
    loop {
        SERIAL_RESTART[idx].store(false, Ordering::SeqCst);
        let cfg = config::get_config();
        let port = cfg.port(id).clone();
        *APPLIED_PORT[idx].lock().unwrap_or_else(|e| e.into_inner()) =
            Some((port.clone(), kermit_master(&cfg, id)));
        // Set where a slave's loop can return on its own because the role or
        // the master changed; the port is then dispatched again at once.
        let mut redispatch = false;
        if port.enabled && !port.port.is_empty() {
            if port.mode == "console" {
                if cfg.gateway_role == "slave" {
                    // Slave: a console-mode port registers itself with the
                    // master and is bridged on demand (master-initiated),
                    // rather than waiting for a local Serial Gateway pick.
                    console_slave_register_tick(id, port, handle.clone(), shutdown.clone());
                    redispatch = true;
                } else {
                    console_manager_tick(id, port, handle.clone(), shutdown.clone());
                }
            } else if port.mode == "kermit" && kermit_relayed_to_master(&cfg, id) {
                // Kermit-server mode on a SLAVE: pipe the wire to the master
                // and let the *master's* Kermit server serve it, so `remote
                // dir`, uploads and downloads all resolve against the master's
                // transfer directory.  This slave serves nothing itself — that
                // is what keeps "files always land on the master" true without
                // synchronising two directories.
                kermit_slave_relay_tick(id, port, handle.clone(), shutdown.clone());
                redispatch = true;
            } else if port.mode == "kermit" {
                // Kermit-server mode: keep the port open and run a
                // persistent Kermit server directly on the wire, reopening
                // it if the underlying device disappears — same reopen
                // policy as modem mode, minus the AT layer and peer-dial
                // announcer (a Kermit-mode port neither dials nor is
                // dialed; it only ever serves).  Loops until a config-
                // change restart or a server shutdown.
                let mut reported_down = false;
                while !shutdown.load(Ordering::SeqCst)
                    && !SERIAL_RESTART[idx].load(Ordering::SeqCst)
                {
                    match open_serial_port(&port) {
                        Ok(p) => {
                            reported_down = false;
                            glog!(
                                "Serial Kermit server (Port {}): opened {} at {} baud",
                                id.label(),
                                port.port,
                                port.baud
                            );
                            let lost = run_kermit_server_port(
                                id,
                                p,
                                handle.clone(),
                                shutdown.clone(),
                            );
                            if !lost {
                                break; // clean end: shutdown or config restart
                            }
                            glog!(
                                "Serial Kermit server (Port {}): {} closed; reopening when it returns",
                                id.label(),
                                port.port
                            );
                        }
                        Err(e) => {
                            if !reported_down {
                                glog!(
                                    "Serial Kermit server (Port {}): {} unavailable: {} — retrying until it returns",
                                    id.label(),
                                    port.port,
                                    e
                                );
                                reported_down = true;
                            }
                        }
                    }
                    // Back off before the next (re)open attempt, staying
                    // responsive to shutdown / restart.
                    let backoff = Duration::from_millis(1000);
                    let step = Duration::from_millis(100);
                    let mut waited = Duration::ZERO;
                    while waited < backoff
                        && !shutdown.load(Ordering::SeqCst)
                        && !SERIAL_RESTART[idx].load(Ordering::SeqCst)
                    {
                        std::thread::sleep(step);
                        waited += step;
                    }
                }
            } else {
                // Modem mode: keep the port open, reopening it if the
                // underlying device disappears (e.g. a socat or USB-serial
                // bridge that exits when the attached DOS terminal closes).
                // Loop until a config-change restart or a server shutdown.
                //
                // On a slave, spawn the master-registration announcer: a
                // sibling thread that registers this port with the master so
                // the master can *ring* it (its Serial Gateway picker, or a
                // peer-dial), and on a call rings the local port.  It runs for
                // this modem-branch lifetime and stops on the same
                // restart/shutdown flags; we join it after the reopen loop so
                // it can't pile up.
                //
                // NOT gated on `allow_peer_dial`.  That setting is about this
                // gateway *dialing* arbitrary peers (`ATD <Port>@<IP>`), and
                // gating registration behind it left a slave that could never
                // be reached from its own master — which is the entire point of
                // slave mode, already an explicit, mutual, authenticated
                // pairing (the slave holds the master's credentials; the master
                // sets master_accept_relays).  The third-party crossbar case a
                // caller could reach through the master is still gated, on the
                // master, in relay::run_master_relay_peer.
                let announcer = if cfg.gateway_role == "slave" {
                    let h = handle.clone();
                    let sd = shutdown.clone();
                    std::thread::Builder::new()
                        .name(format!("peer-announce-{}", id.label().to_ascii_lowercase()))
                        .spawn(move || modem_slave_announce_tick(id, h, sd))
                        .ok()
                } else {
                    None
                };
                let mut reported_down = false;
                // **Above the reopen loop, not inside it.**  This loop exists to
                // reopen a device that disappears -- its own comment names a socat
                // or USB-serial bridge that exits when the attached terminal closes
                // -- so a `ModemState` built inside it is rebuilt whenever the
                // device drops.  With the power allowance in there, a caller who
                // had spent their guesses at the operator's host password could
                // close the terminal, wait for the reopen, and have three more:
                // the hole `+++ ATH` used to open, reached by unplugging instead.
                //
                // It is the caller at this port being bounded, and they outlive an
                // open.
                let dialled = crate::telnet::Inherited::fresh(true, None);
                while !shutdown.load(Ordering::SeqCst)
                    && !SERIAL_RESTART[idx].load(Ordering::SeqCst)
                {
                    match open_serial_port(&port) {
                        Ok(p) => {
                            reported_down = false;
                            glog!(
                                "Serial modem (Port {}): opened {} at {} baud",
                                id.label(),
                                port.port,
                                port.baud
                            );
                            // The saved profile as it is *now*: an `AT&W` made
                            // before the device dropped must hold when it
                            // returns, as a modem's stored profile holds
                            // across a power cycle.  `port` was read once,
                            // above this loop, and kept every setting at its
                            // value from the last configuration save.
                            // Shadowed, so the stale copy is not in scope here.
                            let port = with_saved_profile(&port, config::get_config().port(id));
                            update_applied(id, |applied| applied_modem_settings(applied, &port));
                            let lost = serial_thread(
                                id,
                                &port,
                                p,
                                handle.clone(),
                                shutdown.clone(),
                                restart.clone(),
                                dialled.clone(),
                            );
                            if !lost {
                                break; // clean end: shutdown or config restart
                            }
                            glog!(
                                "Serial modem (Port {}): {} closed; reopening when it returns",
                                id.label(),
                                port.port
                            );
                        }
                        Err(e) => {
                            // Log the outage once, then stay quiet until the
                            // device returns so a missing bridge can't spam.
                            if !reported_down {
                                glog!(
                                    "Serial modem (Port {}): {} unavailable: {} — retrying until it returns",
                                    id.label(),
                                    port.port,
                                    e
                                );
                                reported_down = true;
                            }
                        }
                    }
                    // Back off before the next (re)open attempt, staying
                    // responsive to shutdown / restart.
                    let backoff = Duration::from_millis(1000);
                    let step = Duration::from_millis(100);
                    let mut waited = Duration::ZERO;
                    while waited < backoff
                        && !shutdown.load(Ordering::SeqCst)
                        && !SERIAL_RESTART[idx].load(Ordering::SeqCst)
                    {
                        std::thread::sleep(step);
                        waited += step;
                    }
                }
                // The peer-dial announcer watches the same shutdown /
                // per-port restart flags this loop broke on, so it is already
                // exiting; join it before re-evaluating config so a restart
                // can't leave a second announcer running.
                if let Some(j) = announcer {
                    let _ = j.join();
                }
            }
        }
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        // Wait for a restart signal or shutdown
        while !redispatch
            && !SERIAL_RESTART[idx].load(Ordering::SeqCst)
            && !shutdown.load(Ordering::SeqCst)
        {
            std::thread::sleep(Duration::from_millis(250));
        }
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        // Brief pause before restarting to let the old port close cleanly
        std::thread::sleep(Duration::from_millis(500));
    }
    // On shutdown, fail any in-flight console-bridge request so the
    // requesting telnet session unblocks instead of hanging forever.
    if let Some(reply) = take_console_request(id) {
        let _ = reply.send(Err("Server shutting down".to_string()));
    }
}

/// Console-mode loop.  Idles waiting for a bridge request; on receipt,
/// opens the serial port and pumps bytes between the port and the
/// duplex pair handed to the caller.  Exits when the duplex stream is
/// dropped, on a port error, or on a restart/shutdown signal.  The
/// outer manager loop reopens this function (or switches to modem
/// mode) on every config change.
fn console_manager_tick(
    id: SerialPortId,
    port_cfg: SerialPortConfig,
    handle: tokio::runtime::Handle,
    shutdown: Arc<AtomicBool>,
) {
    let idx = id.index();
    glog!(
        "Serial console (Port {}): idle on {} (waiting for Serial Gateway request)",
        id.label(),
        port_cfg.port
    );
    loop {
        if shutdown.load(Ordering::SeqCst) || SERIAL_RESTART[idx].load(Ordering::SeqCst) {
            // A request that arrived but wasn't yet claimed is otherwise
            // orphaned: the requester awaits forever because nothing
            // polls the slot after we leave console mode.  Fail it now
            // so the requesting session unblocks.
            if let Some(reply) = take_console_request(id) {
                let _ = reply.send(Err("Serial mode changed".to_string()));
            }
            return;
        }
        let Some(reply) = claim_console_request(id) else {
            std::thread::sleep(Duration::from_millis(150));
            continue;
        };
        // From here on, BRIDGE_ACTIVE[id] is true; the guard clears it
        // on every exit path (port-open fail, send fail, normal end).
        let _active_guard = BridgeActiveGuard { id };

        let port = match open_serial_port(&port_cfg) {
            Ok(p) => p,
            Err(e) => {
                let msg = format!("Failed to open {}: {}", port_cfg.port, e);
                glog!("Serial console (Port {}): {}", id.label(), msg);
                let _ = reply.send(Err(msg));
                continue;
            }
        };
        glog!(
            "Serial console (Port {}): opened {} at {} baud (bridge active)",
            id.label(),
            port_cfg.port,
            port_cfg.baud
        );

        let (local, remote) = tokio::io::duplex(CONSOLE_DUPLEX_BUFSIZE);
        if reply.send(Ok(remote)).is_err() {
            glog!(
                "Serial console (Port {}): bridge requester dropped before connect",
                id.label()
            );
            continue;
        }

        run_console_bridge(id, port, local, handle.clone(), shutdown.clone(), "Serial console");
        glog!("Serial console (Port {}): bridge closed; port released", id.label());
    }
}

// ─── Slave reconnect backoff policy (§9 #14) ──────────────────────
//
// A misconfigured slave must not hammer the master: tight-looping bad
// credentials trips the master's shared per-IP lockout (3 failures →
// 5-minute ban, telnet.rs), which would lock the slave's *own* IP out of
// telnet/SSH/web too.  So the reconnect loop classifies the failure
// (`relay::RelayConnectError`) and waits accordingly.

/// First/brisk retry delay for a transient (network) failure.
const RECONNECT_BACKOFF_MIN: Duration = Duration::from_secs(1);
/// Cap for the exponential network-retry backoff.
const RECONNECT_BACKOFF_MAX: Duration = Duration::from_secs(30);
/// Auth-rejection backoff.  Longer than the master's 5-minute lockout
/// window so repeated wrong-credential attempts never accumulate to the
/// 3-strike ban (each attempt is the only one in its window → never banned).
const RECONNECT_BACKOFF_AUTH: Duration = Duration::from_secs(6 * 60);
/// Relay-refused backoff.  The master is reachable and our login works; it
/// is just declining relays (config) — re-check periodically for a fix.
const RECONNECT_BACKOFF_REFUSED: Duration = Duration::from_secs(60);

/// Next network-retry delay: exponential, capped at `RECONNECT_BACKOFF_MAX`.
fn next_network_backoff(current: Duration) -> Duration {
    (current.saturating_mul(2)).min(RECONNECT_BACKOFF_MAX)
}

/// Choose the delay before the next reconnect attempt given the failure
/// class, and advance/reset the running network backoff accordingly.
/// `Network` consumes the current (then-advanced) capped-exponential delay;
/// `Auth` / `Refused` use their fixed hard delay and reset the network
/// backoff so a later transient outage starts brisk again.
fn relay_reconnect_delay(
    err: &crate::relay::RelayConnectError,
    net_backoff: &mut Duration,
) -> Duration {
    use crate::relay::RelayConnectError as E;
    match err {
        E::Network(_) => {
            let d = *net_backoff;
            *net_backoff = next_network_backoff(*net_backoff);
            d
        }
        E::Auth(_) => {
            *net_backoff = RECONNECT_BACKOFF_MIN;
            RECONNECT_BACKOFF_AUTH
        }
        E::Refused(_) | E::Taken(_) => {
            *net_backoff = RECONNECT_BACKOFF_MIN;
            RECONNECT_BACKOFF_REFUSED
        }
    }
}

/// A backoff rendered as an operator reads it: `45s` under a minute, `6m`
/// above, and never rounded up into a lie.
///
/// The first version printed the auth wait as `{}m` with a `.max(1)`, which
/// turns a *wrong* sub-minute delay into a plausible "backing off 1m".  That
/// was measured, not imagined: a build with the classification bug put back
/// retried every second while the log said 1m, so the one line that could have
/// exposed the defect concealed it instead.  The log is a witness or it is
/// decoration.
fn render_backoff(d: Duration) -> String {
    let secs = d.as_secs();
    if secs < 60 {
        format!("{secs}s")
    } else if secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        format!("{}m{}s", secs / 60, secs % 60)
    }
}

/// The outage line for a failed slave->master connect: what went wrong, how
/// long we are waiting, and — for the two classes an operator can act on —
/// which setting to look at.
///
/// One statement of it because there were four connect loops and only the
/// console one said any of this; the CP/M announcer had drifted furthest,
/// reporting an auth rejection as "unreachable" while backing off on the
/// network ladder (see `cpm_slave_announce`).  A caller adds its own subsystem
/// prefix; this owns everything after it.
///
/// **`delay` is passed in rather than re-derived from `err`.**  Two of the
/// three classes have a fixed wait this function could have looked up, but the
/// network one is a running exponential the caller owns -- so a version that
/// read the constants would have been silent about the only class whose wait
/// changes, which is the one an operator watching a flapping link is trying to
/// read.  Taking the caller's number also means the line cannot disagree with
/// the sleep that follows it.
fn relay_outage_message(
    err: &crate::relay::RelayConnectError,
    host: &str,
    mport: u16,
    delay: Duration,
) -> String {
    use crate::relay::RelayConnectError as E;
    match err {
        E::Network(m) => format!(
            "master {}:{} unreachable: {} — retrying in {}",
            host,
            mport,
            m,
            render_backoff(delay)
        ),
        // The remedy names BOTH credentials a slave can present, because a
        // slave that has moved to key auth has no password to check and being
        // sent to look at one teaches the wrong habit.  The inner message says
        // which of the two actually failed.
        E::Auth(m) => format!(
            "master {}:{} auth rejected ({}) — backing off {}; \
             check slave_master_username/password, or enrol this slave's key",
            host,
            mport,
            m,
            render_backoff(delay)
        ),
        E::Refused(m) => format!(
            "master {}:{} not accepting relays ({}) — backing off {}; \
             is it gateway_role=master with master_accept_relays=true?",
            host,
            mport,
            m,
            render_backoff(delay)
        ),
        E::Taken(m) => format!(
            "master {}:{}: {} — retrying every {} until it is free",
            host,
            mport,
            m,
            render_backoff(delay)
        ),
    }
}

/// "Log the outage once" (§9 #14): true only when `msg` differs from the
/// last-logged outage, so a persistent failure produces one line, not a
/// flood every retry.  The caller updates `last` when this returns true.
///
/// **Give it the reason, not the rendered line.**  It compares whole strings,
/// so a line carrying the running network backoff ("retrying in 4s") is a
/// different string every retry and defeats the dedupe entirely -- one outage
/// became six lines per loop per port, which is the flood this exists to stop.
/// [`relay_outage_key`] is the stable half.
fn should_log_outage(last: &Option<String>, msg: &str) -> bool {
    last.as_deref() != Some(msg)
}

/// The dedupe key for a connect failure: what went wrong, with nothing that
/// changes between retries.  Pairs with [`relay_outage_message`], which is the
/// half an operator reads and may carry the current backoff.
fn relay_outage_key(err: &crate::relay::RelayConnectError) -> String {
    use crate::relay::RelayConnectError as E;
    match err {
        E::Network(m) => format!("network:{m}"),
        E::Auth(m) => format!("auth:{m}"),
        E::Refused(m) => format!("refused:{m}"),
        E::Taken(m) => format!("taken:{m}"),
    }
}

/// Slave-role console-mode loop (§9 #12).  Registers the port with the
/// master over SSH and keeps the registration idle; when a master user
/// picks the port, the master sends one activate byte and we bridge the
/// local UART to the relay channel.  Reconnects/re-registers after each
/// bridge ends or if the link drops, with a failure-class-aware backoff
/// (§9 #14).  The port is dedicated to the master (not offered in the
/// slave's own local Serial Gateway picker).
fn console_slave_register_tick(
    id: SerialPortId,
    port_cfg: SerialPortConfig,
    handle: tokio::runtime::Handle,
    shutdown: Arc<AtomicBool>,
) {
    let idx = id.index();
    let cfg = config::get_config();
    let aborted = |idx: usize| {
        shutdown.load(Ordering::SeqCst) || SERIAL_RESTART[idx].load(Ordering::SeqCst)
    };

    if cfg.slave_master_host.is_empty() {
        glog!(
            "Serial console (Port {}): slave mode but no master host set; idle",
            id.label()
        );
        crate::relay::set_slave_link(idx, crate::relay::SlaveLinkState::Down);
        // Until a host is set (or the port stops being relayed): the manager
        // then dispatches it again, with no restart needed.
        while !aborted(idx) {
            let now = config::get_config();
            if !now.slave_master_host.is_empty() || !console_relayed_to_master(&now, id) {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        return;
    }

    let label = id.label();
    glog!(
        "Serial console (Port {}): slave mode — registering with master {}:{}",
        label,
        cfg.slave_master_host,
        cfg.slave_master_port
    );

    // Reconnect state (§9 #14): a capped exponential network backoff and a
    // "log the outage once" dedupe so a persistent failure neither hammers
    // the master nor floods the log.
    let mut net_backoff = RECONNECT_BACKOFF_MIN;
    let mut attempt: u32 = 0; // reconnect attempts since the last success
    let mut last_outage: Option<String> = None;

    loop {
        if aborted(idx) {
            crate::relay::set_slave_link(idx, crate::relay::SlaveLinkState::Down);
            return;
        }
        // Re-read every pass, as the Kermit tick does.  A change to the master
        // (host, credentials, role) is not a port setting, so it reaches this
        // loop as `Reconfigured` rather than as a restart -- and a copy taken
        // before the loop re-registered with the *old* master, under a
        // fingerprint formed from the new one, so nothing ever noticed again.
        let cfg = config::get_config();
        if !console_relayed_to_master(&cfg, id) || cfg.slave_master_host.is_empty() {
            crate::relay::set_slave_link(idx, crate::relay::SlaveLinkState::Down);
            return; // the manager re-reads the config and re-dispatches
        }
        let host = cfg.slave_master_host.clone();
        let mport = cfg.slave_master_port;
        let user = cfg.slave_master_username.clone();
        let pass = cfg.slave_master_password.clone();
        // Entering a connect attempt (covers the retry/backoff paths, which
        // all loop back here) — reflected as "connecting" until we register.
        crate::relay::set_slave_link(idx, crate::relay::SlaveLinkState::Connecting);

        let port = match open_serial_port(&port_cfg) {
            Ok(p) => p,
            Err(e) => {
                // Local UART unavailable (busy / unplugged) is transient —
                // capped network-class backoff, logged once.
                let msg = format!("cannot open {}: {}", port_cfg.port, e);
                if should_log_outage(&last_outage, &msg) {
                    glog!("Serial console (Port {}): {} — retrying", label, msg);
                    last_outage = Some(msg);
                }
                let delay = net_backoff;
                net_backoff = next_network_backoff(net_backoff);
                slave_backoff(idx, &shutdown, delay);
                continue;
            }
        };

        // Every attempt is logged, not just the failures.  A slave that cannot
        // reach its master used to look identical to one sitting idle: the
        // outage reason is deduped (rightly — it would repeat forever), so
        // nothing showed the retries still happening.  The attempt number and
        // the growing backoff make the progression visible.
        attempt = attempt.saturating_add(1);
        glog!(
            "Serial console (Port {}): connecting to master {}:{} as '{}' (attempt {})",
            label,
            host,
            mport,
            user,
            attempt
        );
        let connected = handle.block_on(async {
            // Raced against a restart: this is `block_on` on the blocking
            // serial thread, so an unraced connect holds it for the whole
            // budget and a Save-and-Restart waits that out.  Smaller here than
            // on the dial path (a register target keeps the short hello wait,
            // so ~15s rather than ~50) but the same defect, and the loop is
            // about to re-check the flags anyway.
            tokio::select! {
                biased;
                _ = wait_for_serial_abort(&shutdown, idx) => None,
                // **The port's own mode, not a literal.** These ticks are
                // per-mode functions and I labelled one of them wrong by hand
                // -- `modem_slave_announce_tick` went out as "kermit". Reading
                // it from the config it was handed cannot be mislabelled, and
                // follows the port if its mode changes.
                r = crate::relay::connect_master_register(
                    &host,
                    mport,
                    &user,
                    &pass,
                    label,
                    &port_cfg.mode,
                    &port_cfg.backspace,
                ) => Some(r),
            }
        });
        let Some(connected) = connected else {
            drop(port);
            continue; // restart/shutdown: the loop top acts on the flag
        };
        let relay = match connected {
            Ok(r) => r,
            Err(e) => {
                let delay = relay_reconnect_delay(&e, &mut net_backoff);
                let key = relay_outage_key(&e);
                if should_log_outage(&last_outage, &key) {
                    glog!(
                        "Serial console (Port {}): {}",
                        label,
                        relay_outage_message(&e, &host, mport, delay)
                    );
                    last_outage = Some(key);
                }
                drop(port);
                slave_backoff(idx, &shutdown, delay);
                continue;
            }
        };

        // Connected — announce recovery if we were in an outage, then reset
        // the backoff/dedupe state so a later outage starts fresh.
        if last_outage.is_some() {
            glog!(
                "Serial console (Port {}): reconnected to master {}:{}",
                label,
                host,
                mport
            );
        }
        last_outage = None;
        net_backoff = RECONNECT_BACKOFF_MIN;
        attempt = 0; // connected: the next outage starts its own count
        crate::relay::set_slave_link(idx, crate::relay::SlaveLinkState::Registered);
        glog!(
            "Serial console (Port {}): CONNECTED to master {}:{} and registered",
            label,
            host,
            mport
        );
        crate::relay::log_slave_link_summary(&host, mport);

        // What this registration was made under; the idle wait below re-forms
        // it if any of it changes (see slave_link_fingerprint).
        // Formed from the config this registration was *made* with: a read
        // here would miss a change that landed during the connect.
        let registered_as = slave_link_fingerprint(&cfg, id);

        let crate::relay::MasterRelay {
            _session,
            mut stream,
        } = relay;

        // Idle until the master sends the one-byte activate signal (a user
        // picked us) or the channel drops — staying responsive to
        // shutdown/restart.
        //
        // In every outcome the russh session (`_session`) and, unless the
        // bridge consumed it, the channel `stream` must be dropped INSIDE
        // the tokio runtime: their `Drop` impls talk to the reactor and
        // panic ("no reactor running") if they drop on this bare serial
        // thread (see `relay_teardown`).  `run_console_bridge` moves the
        // stream into a spawned task, so its halves already drop in-runtime.
        match slave_wait_for_activate(&handle, &mut stream, &shutdown, idx, id, &registered_as) {
            ActivateOutcome::Activated => {
                glog!("Serial console (Port {}): master attached; bridging", label);
                crate::relay::set_slave_link(idx, crate::relay::SlaveLinkState::Bridging);
                // Answer the master's activate byte before any UART data.  A
                // console port has nothing left that can fail to answer -- its
                // wire was opened before it registered -- so this is always
                // `true`, but it is still sent: the master reads one answer
                // byte on every activated channel, and it cannot tell a
                // console registration from a modem one at this point.
                let mut stream = stream;
                handle.block_on(crate::relay::send_peer_answer(&mut stream, Ok(())));
                run_console_bridge(id, port, stream, handle.clone(), shutdown.clone(), "Serial console");
                glog!(
                    "Serial console (Port {}): bridge closed; re-registering",
                    label
                );
                handle.block_on(async move { drop(_session) });
            }
            ActivateOutcome::Closed => {
                glog!(
                    "Serial console (Port {}): registration channel closed; reconnecting",
                    label
                );
                drop(port);
                handle.block_on(async move {
                    drop(stream);
                    drop(_session);
                });
            }
            ActivateOutcome::Reconfigured => {
                // Settings changed under an idle registration: drop it and
                // register again from the top of the loop, which re-reads the
                // config (and returns if this port is no longer relayed at all).
                glog!(
                    "Serial console (Port {}): settings changed; re-registering with master",
                    label
                );
                crate::relay::set_slave_link(idx, crate::relay::SlaveLinkState::Connecting);
                drop(port);
                handle.block_on(async move {
                    drop(stream);
                    drop(_session);
                });
            }
            ActivateOutcome::Aborted => {
                crate::relay::set_slave_link(idx, crate::relay::SlaveLinkState::Down);
                handle.block_on(async move {
                    drop(stream);
                    drop(_session);
                });
                return;
            }
        }
        // Normal churn (bridge ended or channel closed cleanly) — brisk
        // re-register, not an outage backoff.
        slave_backoff(idx, &shutdown, RECONNECT_BACKOFF_MIN);
    }
}

/// Slave-side loop for a **Kermit-server-mode** port: hold the wire open to the
/// master and let the master serve Kermit on it.
///
/// Unlike a console port there is no registration and no waiting to be picked:
/// a Kermit server is only useful if it is *already* there when the device
/// starts a transfer, so the channel is opened as soon as the link allows and
/// the bridge runs for as long as it lasts.  The master answers with its own
/// Kermit server (`relay::run_master_relay_kermit`), so a `remote dir` lists the
/// master's transfer directory and files move to and from it.
///
/// While the master is unreachable this port serves **nothing**.  Falling back
/// to a local Kermit server would be worse than useless: the device's transfer
/// would appear to succeed and the file would land on the wrong machine, which
/// is exactly the surprise this mode exists to remove.  The outage is logged
/// once and retried with the usual backoff.
fn kermit_slave_relay_tick(
    id: SerialPortId,
    port_cfg: SerialPortConfig,
    handle: tokio::runtime::Handle,
    shutdown: Arc<AtomicBool>,
) {
    let idx = id.index();
    KERMIT_RELAY_RUNNING[idx].store(true, Ordering::SeqCst);
    let _running = KermitRelayRunning { idx };
    let label = id.label();
    let aborted =
        |idx: usize| shutdown.load(Ordering::SeqCst) || SERIAL_RESTART[idx].load(Ordering::SeqCst);

    let mut net_backoff = RECONNECT_BACKOFF_MIN;
    let mut attempt: u32 = 0;
    let mut last_outage: Option<String> = None;

    loop {
        if aborted(idx) {
            crate::relay::set_slave_link(idx, crate::relay::SlaveLinkState::Down);
            return;
        }
        let cfg = config::get_config();
        if !kermit_relayed_to_master(&cfg, id) {
            crate::relay::set_slave_link(idx, crate::relay::SlaveLinkState::Down);
            return; // config changed under us; the manager re-reads and re-dispatches
        }
        let host = cfg.slave_master_host.clone();
        let mport = cfg.slave_master_port;
        let user = cfg.slave_master_username.clone();
        let pass = cfg.slave_master_password.clone();
        crate::relay::set_slave_link(idx, crate::relay::SlaveLinkState::Connecting);

        // Open the UART first: a channel to the master with no wire behind it
        // would let the master's server answer a device that isn't there.
        let port = match open_serial_port(&port_cfg) {
            Ok(p) => p,
            Err(e) => {
                let msg = format!("cannot open {}: {}", port_cfg.port, e);
                if should_log_outage(&last_outage, &msg) {
                    glog!("Serial Kermit server (Port {}): {} — retrying", label, msg);
                    last_outage = Some(msg);
                }
                let delay = net_backoff;
                net_backoff = next_network_backoff(net_backoff);
                slave_backoff(idx, &shutdown, delay);
                continue;
            }
        };

        attempt = attempt.saturating_add(1);
        glog!(
            "Serial Kermit server (Port {}): slave mode — asking master {}:{} to serve Kermit (attempt {})",
            label, host, mport, attempt
        );
        let connected = handle.block_on(async {
            // Raced against a restart, as the console tick above: `block_on`
            // on the serial thread holds it for the whole connect budget
            // otherwise.
            tokio::select! {
                biased;
                _ = wait_for_serial_abort(&shutdown, idx) => None,
                r = crate::relay::connect_master_relay(
                    &host,
                    mport,
                    &user,
                    &pass,
                    &crate::relay::RelayTarget::Kermit,
                    label,
                ) => Some(r),
            }
        });
        let Some(connected) = connected else {
            drop(port);
            continue; // restart/shutdown: the loop top acts on the flag
        };
        let relay = match connected {
            Ok(r) => r,
            Err(e) => {
                let delay = relay_reconnect_delay(&e, &mut net_backoff);
                let key = relay_outage_key(&e);
                if should_log_outage(&last_outage, &key) {
                    // The class comes from the shared message, not from a
                    // hand-rolled "unreachable" that was printed for an auth
                    // rejection too; only the consequence is this loop's own.
                    glog!(
                        "Serial Kermit server (Port {}): {} — this port serves nothing until the link is up",
                        label,
                        relay_outage_message(&e, &host, mport, delay)
                    );
                    last_outage = Some(key);
                }
                drop(port);
                slave_backoff(idx, &shutdown, delay);
                continue;
            }
        };
        if last_outage.is_some() {
            glog!("Serial Kermit server (Port {}): reconnected to master", label);
        }
        last_outage = None;
        net_backoff = RECONNECT_BACKOFF_MIN;
        attempt = 0;
        crate::relay::set_slave_link(idx, crate::relay::SlaveLinkState::Bridging);
        glog!(
            "Serial Kermit server (Port {}): CONNECTED — the master's Kermit server is on this wire; files live on the master",
            label
        );
        crate::relay::log_slave_link_summary(&host, mport);

        // Bridge until the wire or the channel goes away.  `_session` must drop
        // inside the runtime (its Drop talks to the reactor), and
        // `run_console_bridge` moves the stream into a spawned task, so its
        // halves already drop in-runtime.
        let crate::relay::MasterRelay { _session, stream } = relay;
        run_console_bridge(
            id,
            port,
            stream,
            handle.clone(),
            shutdown.clone(),
            KERMIT_SERVER_LABEL,
        );
        handle.block_on(async move { drop(_session) });
        glog!(
            "Serial Kermit server (Port {}): master link closed; reconnecting",
            label
        );
        crate::relay::set_slave_link(idx, crate::relay::SlaveLinkState::Connecting);
        slave_backoff(idx, &shutdown, RECONNECT_BACKOFF_MIN);
    }
}

/// Announcer for a **modem-mode** slave port (Phase 2b-ii).  Registers the
/// port with the master (`serial-register <label>`, like a console port) so
/// it is reachable as a peer-dial target — but on activation it *rings the
/// local modem port* (`request_peer_call`, serviced by this port's own
/// `serial_thread`) and bridges the master's channel to the answered duplex.
/// The modem port keeps serving local dial-out on `serial_thread` the whole
/// time; a peer call that arrives while the device is mid-outbound-call is
/// simply not answered (BUSY/timeout) and the announcer re-registers.
///
/// Runs on its own thread alongside `serial_thread`; exits on shutdown or a
/// per-port restart.  russh objects (`_session`, the channel `stream`) are
/// always dropped inside `handle.block_on` — dropping them on this bare
/// thread panics ("no reactor running"), the same rule as
/// `console_slave_register_tick`.
fn modem_slave_announce_tick(
    id: SerialPortId,
    handle: tokio::runtime::Handle,
    shutdown: Arc<AtomicBool>,
) {
    let idx = id.index();
    let aborted =
        |idx: usize| shutdown.load(Ordering::SeqCst) || SERIAL_RESTART[idx].load(Ordering::SeqCst);
    let mut net_backoff = RECONNECT_BACKOFF_MIN;
    let mut attempt: u32 = 0; // reconnect attempts since the last success
    let mut last_outage: Option<String> = None;

    loop {
        if aborted(idx) {
            crate::relay::set_slave_link(idx, crate::relay::SlaveLinkState::Down);
            return;
        }
        // Only announce while this is still a slave modem port with peer-dial
        // on and a master configured — otherwise stop (config changed).
        let cfg = config::get_config();
        if cfg.gateway_role == "slave" && cfg.slave_master_host.is_empty() {
            // No master yet.  Wait for one rather than end: nothing starts
            // this thread again until the port restarts.
            crate::relay::set_slave_link(idx, crate::relay::SlaveLinkState::Down);
            slave_backoff(idx, &shutdown, Duration::from_secs(1));
            continue;
        }
        let p = cfg.port(id);
        if cfg.gateway_role != "slave"
            || cfg.slave_master_host.is_empty()
            || !p.enabled
            || p.port.is_empty()
            || p.mode != "modem"
        {
            // **A port that stops relaying must stop claiming a link.** The
            // status surfaces read this, and a stale "registered" is a worse
            // answer than none.
            crate::relay::set_slave_link(idx, crate::relay::SlaveLinkState::Down);
            return;
        }
        let host = cfg.slave_master_host.clone();
        let mport = cfg.slave_master_port;
        let user = cfg.slave_master_username.clone();
        let pass = cfg.slave_master_password.clone();
        let label = id.label();
        // The mode and erase key are what the master will *display*, so they
        // come from the same reading as the master's address -- the one this
        // registration is made with.
        let (mode, erase) = (p.mode.clone(), p.backspace.clone());
        // **Formed before the connect, from that same reading**, as the console
        // tick does.  Read after it, a change that landed during the connect
        // was already in the fingerprint the idle wait compares against, so a
        // registration made under the old master or password was never
        // re-formed.
        let registered_as = slave_link_fingerprint(&cfg, id);

        attempt = attempt.saturating_add(1);
        // Entering a connect attempt — "connecting" covers the retry and
        // backoff paths too, exactly as it does in the console loop, because
        // they all loop back through here.
        crate::relay::set_slave_link(idx, crate::relay::SlaveLinkState::Connecting);
        glog!(
            "Serial modem (Port {}): registering with master {}:{} as '{}' (attempt {})",
            label,
            host,
            mport,
            user,
            attempt
        );
        let connected = handle.block_on(async {
            // Raced against a restart, as the console tick above.
            tokio::select! {
                biased;
                _ = wait_for_serial_abort(&shutdown, idx) => None,
                r = crate::relay::connect_master_register(
                    &host, mport, &user, &pass, label, &mode, &erase,
                ) => Some(r),
            }
        });
        let Some(connected) = connected else {
            continue; // restart/shutdown: the loop top acts on the flag
        };
        let relay = match connected {
            Ok(r) => r,
            Err(e) => {
                let delay = relay_reconnect_delay(&e, &mut net_backoff);
                let key = relay_outage_key(&e);
                if should_log_outage(&last_outage, &key) {
                    glog!(
                        "Serial modem (Port {}): registration failed — {}",
                        label,
                        relay_outage_message(&e, &host, mport, delay)
                    );
                    last_outage = Some(key);
                }
                slave_backoff(idx, &shutdown, delay);
                continue;
            }
        };
        if last_outage.is_some() {
            glog!("Serial modem (Port {}): registration with master reconnected", label);
        }
        last_outage = None;
        net_backoff = RECONNECT_BACKOFF_MIN;
        attempt = 0; // registered: the next outage starts its own count
        crate::relay::set_slave_link(idx, crate::relay::SlaveLinkState::Registered);
        glog!(
            "Serial modem (Port {}): REGISTERED with master; awaiting a call",
            label
        );
        // The console and CP/M registrations each print the whole picture; this
        // one did not, so a slave whose modem port registered last left a
        // summary in the log still calling it "connecting to the master".
        crate::relay::log_slave_link_summary(&host, mport);

        let crate::relay::MasterRelay { _session, mut stream } = relay;
        match slave_wait_for_activate(&handle, &mut stream, &shutdown, idx, id, &registered_as) {
            ActivateOutcome::Activated => {
                crate::relay::set_slave_link(idx, crate::relay::SlaveLinkState::Bridging);
                glog!(
                    "Serial modem (Port {}): call in from master — ringing local port",
                    label
                );
                // Ring the LOCAL modem port (serviced by our serial_thread)
                // and bridge the master channel to the answered duplex.
                // Everything runs — and every russh object drops — inside the
                // runtime.  The whole ring+bridge is raced against a
                // shutdown/restart poll so a config restart can't leave the
                // ring-wait (or the bridge) pinning the manager's `join`
                // (`request_peer_call` isn't itself abort-aware).
                let sd = shutdown.clone();
                handle.block_on(async move {
                    tokio::select! {
                        biased;
                        _ = wait_for_serial_abort(&sd, idx) => {}
                        _ = async {
                            match request_peer_call(id, crate::relay::RELAY_PEER_ANSWER_WAIT).await {
                                Ok(mut caller) => {
                                    // Tell the master the device picked up
                                    // BEFORE bridging: the master is holding
                                    // its caller's `CONNECT` until this byte,
                                    // and anything written after it is the
                                    // device's own data.
                                    crate::relay::send_peer_answer(&mut stream, Ok(())).await;
                                    // A call, not two pipes: either side hanging up ends it
                                    // (`relay::bridge_until_either_closes`).
                                    crate::relay::bridge_until_either_closes(
                                        &mut stream,
                                        &mut caller,
                                        crate::relay::RELAY_HALF_CLOSE_DRAIN,
                                    )
                                    .await;
                                }
                                Err(o) => {
                                    // **The reason the answer byte exists.**
                                    // This used to drop the channel silently,
                                    // and the master -- which cannot see this
                                    // ring -- had already answered `CONNECT`,
                                    // so the caller got carrier and then lost
                                    // it for a device that never picked up.
                                    //
                                    // **`Err(o)`, never a fixed value.** The
                                    // outcome itself travels, so a crossbar
                                    // caller hears the same `BUSY` / `NO
                                    // ANSWER` a caller on this gateway would
                                    // for the same port in the same state.
                                    glog!(
                                        "Serial modem (Port {}): ring not answered: {:?}",
                                        id.label(),
                                        o
                                    );
                                    crate::relay::send_peer_answer(&mut stream, Err(o)).await;
                                }
                            }
                        } => {}
                    }
                    drop(stream);
                    drop(_session);
                });
            }
            ActivateOutcome::Closed => {
                handle.block_on(async move {
                    drop(stream);
                    drop(_session);
                });
            }
            ActivateOutcome::Reconfigured => {
                glog!(
                    "Serial modem (Port {}): settings changed; re-announcing to master",
                    label
                );
                handle.block_on(async move {
                    drop(stream);
                    drop(_session);
                });
            }
            ActivateOutcome::Aborted => {
                // As the console's: a port that is off says so, or its screen
                // goes on reading "Connected".
                crate::relay::set_slave_link(idx, crate::relay::SlaveLinkState::Down);
                handle.block_on(async move {
                    drop(stream);
                    drop(_session);
                });
                return;
            }
        }
        slave_backoff(idx, &shutdown, RECONNECT_BACKOFF_MIN);
    }
}

/// The settings a slave's registration with its master depends on: who the
/// master is, how we authenticate to it, and what this port actually is.
///
/// A registration is a *standing* claim — the master holds the idle channel and
/// rings it later — so one made under stale settings is worse than none: the
/// master would offer a port whose device or credentials have since changed.
/// The idle wait therefore watches this fingerprint and re-registers when it
/// moves, which is what makes "a config change re-registers" true no matter
/// which UI made the change, without every UI having to remember to ask.
///
/// Pure over `cfg` so the "what counts as a change" rule is testable.
fn slave_link_fingerprint(cfg: &config::Config, id: SerialPortId) -> String {
    let p = cfg.port(id);
    format!(
        "{}|{}|{}|{}",
        slave_master_fingerprint(cfg),
        p.enabled,
        p.mode,
        p.port
    )
}

/// The half of a registration that is about the *master*: who it is and how we
/// authenticate to it.  Shared by the per-port fingerprint above and the CP/M
/// endpoint's (which has no serial port of its own), so the two can't drift.
fn slave_master_fingerprint(cfg: &config::Config) -> String {
    format!(
        "{}|{}|{}|{}|{}",
        cfg.gateway_role,
        cfg.slave_master_host,
        cfg.slave_master_port,
        cfg.slave_master_username,
        cfg.slave_master_password
    )
}

/// Outcome of waiting for the master's activate signal on a registration
/// channel.
enum ActivateOutcome {
    /// Master sent the activate byte — a user picked this port.
    Activated,
    /// Channel closed before activation (master gone) — reconnect.
    Closed,
    /// Server shutdown / config restart — stop.
    Aborted,
    /// A setting this registration depends on changed while we were idle
    /// (see [`slave_link_fingerprint`]) — drop the channel and register again
    /// with the new settings.
    Reconfigured,
}

/// Block (responsively) until the master sends the one-byte activate
/// signal on a registration channel.  The byte itself is discarded
/// (positional handshake — see `relay::RELAY_ACTIVATE_BYTE`).
fn slave_wait_for_activate<S>(
    handle: &tokio::runtime::Handle,
    stream: &mut S,
    shutdown: &Arc<AtomicBool>,
    idx: usize,
    id: SerialPortId,
    registered_as: &str,
) -> ActivateOutcome
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut byte = [0u8; 1];
    // The fingerprint is compared once a second rather than on every 250 ms
    // wake: `get_config()` clones the whole config, and a registration that
    // re-forms a second late is indistinguishable from one that doesn't.
    let mut ticks: u32 = 0;
    loop {
        if shutdown.load(Ordering::SeqCst) || SERIAL_RESTART[idx].load(Ordering::SeqCst) {
            return ActivateOutcome::Aborted;
        }
        ticks = ticks.wrapping_add(1);
        if ticks.is_multiple_of(4)
            && slave_link_fingerprint(&config::get_config(), id) != registered_as
        {
            return ActivateOutcome::Reconfigured;
        }
        let result = handle.block_on(async {
            tokio::time::timeout(Duration::from_millis(250), stream.read(&mut byte)).await
        });
        match result {
            Ok(Ok(0)) => return ActivateOutcome::Closed,
            Ok(Ok(_)) => return ActivateOutcome::Activated,
            Ok(Err(_)) => return ActivateOutcome::Closed,
            Err(_) => {} // idle timeout — re-check flags and keep waiting
        }
    }
}

/// Async poll that resolves as soon as shutdown or this port's restart flag
/// is set.  Used to race an in-flight peer-dial ring/bridge in the announcer
/// so a config restart isn't blocked waiting out the answer timeout.
async fn wait_for_serial_abort(shutdown: &Arc<AtomicBool>, idx: usize) {
    while !shutdown.load(Ordering::SeqCst) && !SERIAL_RESTART[idx].load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Run one stage of a dial -- a connect, a ring, a claim -- **as a Hayes modem
/// runs it: any key the caller presses abandons the call.**  Hayes modems
/// abandon a call if they get any character from the terminal while they are
/// dialling or waiting for carrier: they go back on hook, say `NO CARRIER`,
/// and stay in command mode.  Every dial here has to wait on the network or on
/// a far port, and it used to ignore the keyboard for the whole of `S7`.
///
/// `None` means the stage did not finish, either because the caller pressed a
/// key or because a shutdown or restart cut it short.  Each caller answers
/// both with `NO CARRIER`, which is what a modem says when it hangs up before
/// carrier.  `fut` is dropped when the call is abandoned, so it must be safe
/// to cancel; every stage passed here already was, because a restart cancels
/// it in the same way.
///
/// The key is consumed, as a modem consumes it: it was a request to hang up,
/// not the start of the next command.  The exception is the second half of the
/// line ending that sent the `ATD`: a terminal that ends lines with CR LF
/// still has the LF in the port when the dial starts.  That byte is swallowed
/// by the rule `command_mode_tick` uses, or every such terminal would hang up
/// on itself.
fn race_dial<F: std::future::Future>(state: &mut ModemState, fut: F) -> Option<F::Output> {
    let handle = state.handle.clone();
    let sd = state.shutdown.clone();
    let idx = state.port_id.index();
    let (cr, lf) = (state.s_regs[3], state.s_regs[4]);
    let label = state.port_id.label();
    let keypress = wait_for_dial_keypress(
        &mut state.port,
        &mut state.pending_input,
        &mut state.prev_cmd_byte,
        cr,
        lf,
    );
    handle.block_on(async {
        tokio::select! {
            biased;
            _ = wait_for_serial_abort(&sd, idx) => None,
            _ = keypress => {
                glog!("Serial modem (Port {}): dial abandoned -- a key was pressed", label);
                None
            }
            r = fut => Some(r),
        }
    })
}

/// Resolve when the terminal sends a byte that is not the second half of the
/// line ending that sent the dial command.  See [`race_dial`].
///
/// A port that cannot say how much is waiting never resolves this: the dial
/// then runs to its own end, as it did before keys could abandon it, and the
/// next read in command mode finds the dead port.
async fn wait_for_dial_keypress(
    port: &mut Box<dyn serialport::SerialPort>,
    pending: &mut std::collections::VecDeque<u8>,
    prev: &mut u8,
    cr: u8,
    lf: u8,
) {
    // A byte is a keypress unless it pairs with the terminator before it.
    let mut is_key = |b: u8| {
        if is_paired_eol(b, *prev, cr, lf) {
            *prev = 0;
            return false;
        }
        *prev = b;
        true
    };
    loop {
        while let Some(b) = pending.pop_front() {
            if is_key(b) {
                pending.clear();
                return;
            }
        }
        let waiting = match port.bytes_to_read() {
            Ok(n) => n as usize,
            Err(_) => return std::future::pending().await,
        };
        if waiting > 0 {
            let mut buf = [0u8; 64];
            let want = waiting.min(buf.len());
            if let Ok(n) = port.read(&mut buf[..want]) {
                if buf[..n].iter().any(|&b| is_key(b)) {
                    return;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Outcome of waiting for the master's activate signal on the CP/M
/// registration channel (async analog of [`ActivateOutcome`]).
enum CpmActivate {
    Activated,
    Closed,
    Aborted,
    /// A master setting changed while the endpoint sat registered — drop the
    /// channel and announce again with the new settings.
    Reconfigured,
}

async fn cpm_wait_activate<S>(
    stream: &mut S,
    stop: &Arc<AtomicBool>,
    registered_as: &str,
) -> CpmActivate
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut b = [0u8; 1];
    // Checked once a second, not every 250 ms wake: `get_config()` clones the
    // whole config, and re-registering a second late is indistinguishable from
    // re-registering at once.
    let mut ticks: u32 = 0;
    loop {
        if stop.load(Ordering::SeqCst) {
            return CpmActivate::Aborted;
        }
        ticks = ticks.wrapping_add(1);
        if ticks.is_multiple_of(4) {
            let cfg = config::get_config();
            // The emulator or its modem switched off withdraws it too.
            if slave_master_fingerprint(&cfg) != registered_as || !cpm_endpoint_offered(&cfg) {
                return CpmActivate::Reconfigured;
            }
        }
        match tokio::time::timeout(Duration::from_millis(250), stream.read(&mut b)).await {
            Ok(Ok(0)) => return CpmActivate::Closed,
            Ok(Ok(_)) => return CpmActivate::Activated,
            Ok(Err(_)) => return CpmActivate::Closed,
            Err(_) => {} // idle timeout — re-check stop and keep waiting
        }
    }
}

async fn cpm_wait_stop(stop: &Arc<AtomicBool>) {
    while !stop.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}

async fn cpm_announce_backoff(stop: &Arc<AtomicBool>, dur: Duration) {
    let mut waited = Duration::ZERO;
    let step = Duration::from_millis(200);
    // Same nudge as `slave_backoff`: a newly typed password is tried at once.
    let since = crate::relay::retry_generation();
    while waited < dur
        && !stop.load(Ordering::SeqCst)
        && crate::relay::retry_generation() == since
    {
        tokio::time::sleep(step).await;
        waited += step;
    }
}

/// Slave-side announcer for the CP/M-emulator endpoint.  While a
/// modem-enabled CP/M shell runs on a **slave** gateway, this registers the
/// label `CPM` with the master (`serial-register CPM`, like a physical port)
/// so a remote `CPM@<this-slave-ip>` dial reaches it through the master
/// crossbar.  On activation it rings the *local* CP/M endpoint
/// (`request_cpm_call`) and bridges the master's channel to the answered
/// duplex.  The async analog of [`modem_slave_announce_tick`], but for a
/// per-session endpoint rather than a fixed port — spawned by the CP/M driver
/// (already on the tokio runtime) and stopped via `stop` when the shell exits.
///
/// `_exit` is the claim this task holds, taken by its caller with
/// [`AnnouncerExit::claim`].  An argument rather than a local made inside, so
/// it belongs to the future from the moment of the call: a task aborted
/// before it was ever polled never runs a line of its body, and a local
/// guard there was never made -- the claim stayed held for good, which a
/// review caught.
pub async fn cpm_slave_announce(stop: Arc<AtomicBool>, _exit: AnnouncerExit) {
    let mut attempt: u32 = 0; // announce attempts since the last success
    let mut backoff = RECONNECT_BACKOFF_MIN; // grows while the master is away
    let mut last_err: Option<String> = None; // so one reason logs once
    loop {
        // Whether this pass held a registration that has now ended.
        let mut held = false;
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let cfg = config::get_config();
        // Not gated on `allow_peer_dial`, for the same reason the serial ports
        // aren't: that setting is about dialing arbitrary peers, and a slave
        // whose own master can't reach its CP/M endpoint is the case slave mode
        // exists to serve.  (The master still gates a *third party* reaching it
        // through the crossbar.)
        if !cpm_endpoint_offered(&cfg) {
            return; // config no longer makes this applicable (`_exit` releases)
        }
        let registered_as = slave_master_fingerprint(&cfg);
        let host = cfg.slave_master_host.clone();
        let mport = cfg.slave_master_port;
        let user = cfg.slave_master_username.clone();
        let pass = cfg.slave_master_password.clone();

        attempt = attempt.saturating_add(1);
        glog!(
            "CP/M emulator: announcing to master {}:{} as '{}' (attempt {})",
            host,
            mport,
            user,
            attempt
        );
        // Not a serial port at all: the CP/M emulator's virtual modem endpoint,
        // which registers by the same mechanism so a master user can dial it.
        // No erase key: this is not a serial port, so it folds nothing and the
        // honest answer is pass-through rather than an omitted token (which
        // would read as "a slave too old to tell us").
        match crate::relay::connect_master_register(
            &host,
            mport,
            &user,
            &pass,
            "CPM",
            "emulator",
            crate::serial::BACKSPACE_PASSTHROUGH,
        )
        .await
        {
            Ok(crate::relay::MasterRelay { _session, mut stream }) => {
                held = true;
                attempt = 0; // connected: a later outage counts from one again
                backoff = RECONNECT_BACKOFF_MIN;
                last_err = None;
                crate::relay::set_cpm_announced(true);
                glog!(
                    "CP/M emulator: CONNECTED to master {}:{} — dialable as CPM@this-host",
                    host,
                    mport
                );
                crate::relay::log_slave_link_summary(&host, mport);
                match cpm_wait_activate(&mut stream, &stop, &registered_as).await {
                    CpmActivate::Activated => {
                        glog!("CP/M emulator: remote peer-dial in — ringing local endpoint");
                        tokio::select! {
                            biased;
                            _ = cpm_wait_stop(&stop) => {}
                            _ = async {
                                match request_cpm_call(crate::relay::RELAY_PEER_ANSWER_WAIT).await {
                                    Ok(mut caller) => {
                                        crate::relay::send_peer_answer(&mut stream, Ok(())).await;
                                        // A call, not two pipes: either side hanging up ends it
                                        // (`relay::bridge_until_either_closes`).
                                        crate::relay::bridge_until_either_closes(
                                            &mut stream,
                                            &mut caller,
                                            crate::relay::RELAY_HALF_CLOSE_DRAIN,
                                        )
                                        .await;
                                    }
                                    Err(o) => {
                                        glog!(
                                            "CP/M emulator: remote peer-dial ring not answered: {:?}",
                                            o
                                        );
                                        crate::relay::send_peer_answer(&mut stream, Err(o)).await;
                                    }
                                }
                            } => {}
                        }
                        drop(stream);
                        drop(_session);
                    }
                    CpmActivate::Closed => {
                        drop(stream);
                        drop(_session);
                    }
                    CpmActivate::Reconfigured => {
                        glog!("CP/M emulator: master settings changed; re-announcing");
                        crate::relay::set_cpm_announced(false);
                        drop(stream);
                        drop(_session);
                    }
                    CpmActivate::Aborted => {
                        drop(stream);
                        drop(_session);
                        return;
                    }
                }
            }
            Err(e) => {
                // Classify before waiting.  This arm used to take the network
                // ladder for *every* failure class, which made a wrong password
                // retry every 30s -- three rejections inside the master's
                // 5-minute window, so the slave banned its own IP out of the
                // shared lockout map (telnet, SSH *and* the web UI it would be
                // fixed from) and re-banned itself every window thereafter.
                // One loop was enough; the other three already classified.
                let delay = relay_reconnect_delay(&e, &mut backoff);
                // Say WHY, once per distinct reason: repeating it every retry
                // buries the log, but discarding it (as this used to) leaves an
                // operator watching identical lines with nothing to act on.
                let key = relay_outage_key(&e);
                if should_log_outage(&last_err, &key) {
                    glog!(
                        "CP/M emulator: {}",
                        relay_outage_message(&e, &host, mport, delay)
                    );
                    last_err = Some(key);
                }
                cpm_announce_backoff(&stop, delay).await;
            }
        }
        // The announcement is over however that arm ended — the call finished,
        // the channel closed, or the connect failed.  Clearing the flag here
        // rather than in each arm is what keeps the slave-link summary honest:
        // a stale "announced" would have it reporting an endpoint the master
        // can no longer reach.
        crate::relay::set_cpm_announced(false);
        // A registration that ended -- the call finished, the master closed
        // the channel, its settings changed -- re-announces after the same
        // brisk floor the serial ports keep (`RECONNECT_BACKOFF_MIN`), not at
        // once.  Without it, two gateways behind one address (each
        // registration evicts the other's, `relay::register_remote_port`)
        // traded the CPM slot many times a second, which tripped the master's
        // per-address connection limit and locked out every port from there.
        if held {
            cpm_announce_backoff(&stop, RECONNECT_BACKOFF_MIN).await;
        }
    }
}

/// Wait `backoff` before the next slave reconnect attempt, staying
/// responsive to shutdown/restart (polls in 100 ms steps and returns early
/// when either flag is set, so a long auth backoff never delays shutdown) and
/// to an operator's new credentials (`relay::retry_generation`).
fn slave_backoff(idx: usize, shutdown: &Arc<AtomicBool>, backoff: Duration) {
    let mut waited = Duration::ZERO;
    let step = Duration::from_millis(100);
    // Cut the wait short when an operator has just given us something new to
    // try -- typing the master's password and then watching six minutes of
    // nothing is indistinguishable from having typed it wrong.
    let since = crate::relay::retry_generation();
    while waited < backoff
        && !shutdown.load(Ordering::SeqCst)
        && !SERIAL_RESTART[idx].load(Ordering::SeqCst)
        && crate::relay::retry_generation() == since
    {
        std::thread::sleep(step);
        waited += step;
    }
}

/// Desired DTR level for the carrier proxy, or `None` when the per-port
/// opt-in is off (⇒ make no serialport modem-line call at all, so a port
/// without DCD wiring is byte-for-byte unaffected).
///
/// A PC / USB-serial adapter is a DTE: `serialport` can drive DTR/RTS but
/// DCD is a read-only input, so we drive **DTR** as the carrier proxy and
/// the user's null-modem cable crosses DTR→DCD into the vintage machine
/// (the same trick tcpser uses).  The level follows AT&C (`dcd_mode`):
/// - `&C0` (`dcd_mode == 0`): DCD forced **always on** → DTR stays asserted
///   for the port's lifetime, regardless of connection state.
/// - `&C1` (default): DCD **follows carrier** → DTR tracks `carrier_up`.
fn carrier_dtr_level(drive_carrier: bool, dcd_mode: u8, carrier_up: bool) -> Option<bool> {
    if !drive_carrier {
        return None;
    }
    match dcd_mode {
        0 => Some(true),       // &C0 — forced on
        _ => Some(carrier_up), // &C1 — follows carrier
    }
}

/// Apply the carrier (DTR) line state for the given connection state,
/// honoring the per-port opt-in and AT&C mode.  A no-op — issuing **zero**
/// serialport calls — when the opt-in is off.  A driver error is logged and
/// swallowed: failing to twiddle a control line must never abort a call.
///
/// Safe to over-call for `carrier_up = false`: under `&C1` it is idempotent
/// (DTR already low), and under `&C0` it re-asserts the forced-on level, so
/// callers can drop carrier defensively at any teardown site.
fn apply_carrier(state: &mut ModemState, carrier_up: bool) {
    if let Some(level) = carrier_dtr_level(state.drive_carrier, state.dcd_mode, carrier_up) {
        if let Err(e) = state.port.write_data_terminal_ready(level) {
            glog!(
                "Serial modem (Port {}): drive-carrier DTR={} failed: {}",
                state.port_id.label(),
                level,
                e
            );
        }
    }
}

/// Open one port with the user's current framing and flow-control
/// settings.  Shared by modem mode and console mode.  Takes a port-
/// scoped slice so the call site doesn't need to know which port id
/// is being opened.
fn open_serial_port(
    port: &SerialPortConfig,
) -> Result<Box<dyn serialport::SerialPort>, serialport::Error> {
    serialport::new(&port.port, port.baud)
        .data_bits(match port.databits {
            5 => serialport::DataBits::Five,
            6 => serialport::DataBits::Six,
            7 => serialport::DataBits::Seven,
            _ => serialport::DataBits::Eight,
        })
        .parity(match port.parity.as_str() {
            "odd" => serialport::Parity::Odd,
            "even" => serialport::Parity::Even,
            _ => serialport::Parity::None,
        })
        .stop_bits(match port.stopbits {
            2 => serialport::StopBits::Two,
            _ => serialport::StopBits::One,
        })
        .flow_control(match port.flowcontrol.as_str() {
            "hardware" => serialport::FlowControl::Hardware,
            "software" => serialport::FlowControl::Software,
            _ => serialport::FlowControl::None,
        })
        .timeout(SERIAL_READ_TIMEOUT)
        .open()
}

/// Read-buffer size for both directions of the console bridge.  Sized
/// to 1 KiB so the async pump's future state stays small even with the
/// read buffer captured across an `await` point — a 4096-byte array
/// would balloon the future to over a page in size for no measurable
/// throughput gain at typical console baud rates.
const CONSOLE_BRIDGE_BUFSIZE: usize = 1024;

/// `serial_*_backspace`: send the wire whatever the operator's terminal sent.
pub const BACKSPACE_PASSTHROUGH: &str = "passthrough";
/// `serial_*_backspace`: the device edits with BS (0x08).
pub const BACKSPACE_BS: &str = "backspace";
/// `serial_*_backspace`: the device edits with DEL / rubout (0x7F).
pub const BACKSPACE_DEL: &str = "rubout";

/// `serial_*_gateway_petscii`: use the server-wide `gateway_petscii_translate`.
pub const GW_PETSCII_DEFAULT: &str = "default";
/// `serial_*_gateway_petscii`: the gateway translates for this Commodore.
pub const GW_PETSCII_TRANSLATE: &str = "translate";
/// `serial_*_gateway_petscii`: the far end understands Commodores; pass through.
pub const GW_PETSCII_PASSTHROUGH: &str = "passthrough";

/// What a port's sessions do about PETSCII on a **gateway's onward hop** --
/// the second link, to the board a Telnet or SSH Gateway dials, not this wire.
///
/// Per port because that is where an operator is already thinking about the
/// machine plugged in, next to `AT+PETSCII`, which answers the same question
/// about *this* wire.  `default` defers to the server-wide
/// `gateway_petscii_translate`, which is what a client with no serial port at
/// all -- a C64 on a WiFi modem, reaching the gateway over telnet -- uses,
/// since there is no port whose setting could speak for it.
///
/// One list, so config validation and all three screens enumerate the same
/// choices, exactly as [`BACKSPACE_CHOICES`] does.
pub const GW_PETSCII_CHOICES: &[(&str, &str)] = &[
    (GW_PETSCII_DEFAULT, "Default - use the server-wide setting"),
    (GW_PETSCII_TRANSLATE, "Translate - gateway converts ANSI to PETSCII"),
    (GW_PETSCII_PASSTHROUGH, "Pass through - the board speaks PETSCII"),
];

/// What a port's erase key may be translated to.  Single source of truth for
/// config validation and all three configuration screens, the way
/// [`crate::cpm::boot::BACKSPACE_CHOICES`] serves the booted-disk setting -- and
/// deliberately the same two words for the same two meanings, so an operator
/// reading the CP/M screen and the serial screen learns one vocabulary.
pub const BACKSPACE_CHOICES: &[(&str, &str)] = &[
    (BACKSPACE_PASSTHROUGH, "Pass through - send what you typed"),
    (BACKSPACE_BS, "Backspace 0x08 - most CP/M, RomWBW"),
    (BACKSPACE_DEL, "Rubout 0x7F - Unix, CP/M 1.x"),
];

/// Resolve a port's `serial_*_gateway_petscii` against the server-wide
/// `gateway_petscii_translate`.
///
/// A free function so the rule has one statement and a test can exercise the
/// real one: a test that re-implements a resolution in its own body is
/// comparing the source with a copy of itself.
///
/// An unreadable value resolves as `default` rather than as either real
/// answer, so a hand-edited config cannot silently pick a side.
pub fn resolve_gw_petscii(port_value: &str, server_wide: bool) -> bool {
    match port_value.trim().to_ascii_lowercase().as_str() {
        GW_PETSCII_TRANSLATE => true,
        GW_PETSCII_PASSTHROUGH => false,
        _ => server_wide,
    }
}

/// The menu text for a `serial_*_gateway_petscii` value, so all three screens
/// render one wording.  An unknown value reads as the default, which is what
/// the resolver does with it.
pub fn gw_petscii_label(value: &str) -> &'static str {
    let want = value.trim().to_ascii_lowercase();
    GW_PETSCII_CHOICES
        .iter()
        .find(|(v, _)| *v == want)
        .map(|(_, l)| *l)
        .unwrap_or(GW_PETSCII_CHOICES[0].1)
}

/// What to show for the current setting.
///
/// Resolved through [`backspace_target`] rather than by matching the string, so a
/// hand-edited typo is *displayed* as the behaviour the wire is really getting --
/// the same rule as `cpm::boot::backspace_label`, and for the same reason: a
/// screen that agrees with the config file and disagrees with the hardware is
/// worse than no screen.
pub fn backspace_label(value: &str) -> &'static str {
    let want = match backspace_target(value) {
        None => BACKSPACE_PASSTHROUGH,
        Some(0x08) => BACKSPACE_BS,
        Some(_) => BACKSPACE_DEL,
    };
    BACKSPACE_CHOICES.iter().find(|(v, _)| *v == want).map(|(_, l)| *l).unwrap_or(want)
}

/// What a console bridge should say before it connects, when this port folds.
///
/// `None` when the port sends what arrived -- there is nothing to warn about,
/// and a notice that appears whatever the setting says is one an operator
/// learns to skip. The lines are the *whole* text for this warning on every
/// surface that shows it, for the reason `MountContext::boot_slot_note` is:
/// three screens phrasing one rule three ways is how they drift apart.
///
/// **A console bridge is a pipe for a file transfer, which is why this is
/// worth a screen.** `PCGET` / `PCPUT` run XMODEM over the CP/M box's console
/// line, so a transfer crosses the same pump this setting folds -- and it
/// cannot be detected from here, because the two ends run the protocol between
/// them and nothing declares it to us. The setting is the answer, so the
/// operator has to be told it is on before they need it, not after a transfer
/// has already failed in a way that names nothing.
///
/// Sized for the narrowest surface that shows it: 40-column PETSCII with a
/// two-space indent, so every line is at most 38 characters. Pinned by
/// `test_the_erase_fold_warning_fits_the_narrowest_screen`.
pub fn erase_fold_transfer_warning(value: &str) -> Option<&'static [&'static str]> {
    backspace_target(value)?;
    Some(&[
        "WARNING: Erase key is not Pass",
        "through -- some bytes are changed",
        "on the way to the device.  Set it",
        "to Pass through before any file",
        "transfer, or the transfer stalls.",
    ])
}

/// The byte this setting sends, or `None` to send what arrived.
///
/// Anything unrecognised is `None` -- the setting is hand-editable, and a typo
/// that silently picked a *translation* would change what a working device
/// receives. The safe reading of a value we do not understand is "do nothing".
pub fn backspace_target(value: &str) -> Option<u8> {
    match value.trim().to_ascii_lowercase().as_str() {
        BACKSPACE_BS => Some(0x08),
        BACKSPACE_DEL => Some(0x7F),
        _ => None,
    }
}

/// Fold a session's erase key to the byte this port's device edits with.
///
/// **Both spellings fold, not just one.** The operator's terminal decides which
/// of `0x08` and `0x7F` it sends and they cannot be asked to change it -- that
/// is the whole reason this setting exists -- so a port set to `backspace` sends
/// `0x08` whichever the client typed. A Commodore's `0x14` folds too, for the
/// reason `cpm_boot_ui::boot_key_for_guest` gives: `0x14` means nothing to these
/// devices, so passing it through would leave a C64 with no editing key at all
/// rather than the wrong one.
///
/// Everything else is untouched. This is not a place to normalise a wire.
pub fn fold_backspace(bytes: &[u8], setting: &str) -> Option<Vec<u8>> {
    let target = backspace_target(setting)?;
    if !bytes.iter().any(|b| matches!(b, 0x08 | 0x7F | 0x14)) {
        return None;
    }
    Some(
        bytes
            .iter()
            .map(|b| if matches!(b, 0x08 | 0x7F | 0x14) { target } else { *b })
            .collect(),
    )
}

#[cfg(test)]
mod backspace_tests {
    use super::*;

    /// The warning is offered for exactly the settings that rewrite a byte.
    ///
    /// The negative half is the load-bearing one: a notice that appears
    /// whatever the setting says is one an operator learns to skip, so it has
    /// to be silent on `passthrough` -- and on a hand-edited typo too, which
    /// `backspace_target` reads as pass-through, so the screen and the wire
    /// cannot disagree about whether anything is being changed.
    #[test]
    fn test_the_erase_fold_warning_appears_only_when_a_byte_is_rewritten() {
        for folding in [BACKSPACE_BS, BACKSPACE_DEL, " RUBOUT ", "Backspace"] {
            assert!(
                erase_fold_transfer_warning(folding).is_some(),
                "{folding} rewrites a byte and must warn"
            );
        }
        for quiet in [BACKSPACE_PASSTHROUGH, "", "nonsense", "0x08", "bs", "del"] {
            assert!(
                erase_fold_transfer_warning(quiet).is_none(),
                "{quiet:?} sends what arrived, so there is nothing to warn about"
            );
            // The pair that must never disagree: no warning and no fold.
            assert!(
                backspace_target(quiet).is_none(),
                "{quiet:?} must not fold if it does not warn"
            );
        }
    }

    /// Sized for the narrowest surface that shows it.
    ///
    /// A telnet screen renders these at 40 columns on PETSCII with a two-space
    /// indent, and a long line there does **not** wrap -- it silently loses its
    /// end, which for a warning means losing the half that says what to do.
    /// The indent is included rather than assumed, because the caller adds it
    /// and a test that measures the bare string passes while the screen cuts.
    #[test]
    fn test_the_erase_fold_warning_fits_the_narrowest_screen() {
        let lines = erase_fold_transfer_warning(BACKSPACE_BS).expect("backspace folds");
        assert!(!lines.is_empty(), "a warning with no lines warns nobody");
        for line in lines {
            let rendered = format!("  {}", line);
            assert!(
                rendered.len() <= 40,
                "'{}' is {} columns, over the 40 a PETSCII screen has",
                rendered,
                rendered.len()
            );
            // A high byte renders as a different glyph on a 7-bit terminal, and
            // the count above would be wrong for it as well.
            assert!(line.is_ascii(), "'{}' is not printable on a C64", line);
        }
        // It must say what to do, not only that something is wrong: the whole
        // point is that the operator can fix this before the transfer, and
        // "Pass through" is the words all three config surfaces use for it.
        let joined = lines.join(" ");
        assert!(
            joined.contains("Pass through"),
            "the warning must name the setting to change: {joined}"
        );
        assert!(
            joined.contains("transfer"),
            "the warning must say when it matters: {joined}"
        );
    }

    /// **Both spellings fold, because the operator's terminal picks one and
    /// cannot be asked to change it.** That is the whole reason the setting
    /// exists: a modern client sends DEL, a lot of period hardware edits with
    /// BS, and neither end is wrong.
    #[test]
    fn test_either_erase_key_becomes_the_one_the_device_wants() {
        for (setting, want) in [(BACKSPACE_BS, 0x08u8), (BACKSPACE_DEL, 0x7F)] {
            for sent in [0x08u8, 0x7F, 0x14] {
                let got = fold_backspace(&[b'D', sent, b'R'], setting)
                    .unwrap_or_else(|| panic!("{setting} should fold {sent:#04x}"));
                assert_eq!(got, vec![b'D', want, b'R'], "{setting} / {sent:#04x}");
            }
        }
    }

    /// A Commodore's `0x14` folds under *both* settings, for the reason the CP/M
    /// path gives: it means nothing to these devices, so passing it through
    /// leaves a C64 with no editing key at all rather than the wrong one.
    #[test]
    fn test_a_commodore_gets_an_editing_key_either_way() {
        assert_eq!(fold_backspace(&[0x14], BACKSPACE_BS), Some(vec![0x08]));
        assert_eq!(fold_backspace(&[0x14], BACKSPACE_DEL), Some(vec![0x7F]));
    }

    /// `passthrough` -- the default -- must not copy or change anything, and an
    /// unrecognised value reads as `passthrough` rather than guessing.
    #[test]
    fn test_passthrough_and_nonsense_leave_the_wire_alone() {
        for setting in [BACKSPACE_PASSTHROUGH, "", "nonsense", "0x08", "bs", "del"] {
            assert_eq!(
                fold_backspace(&[0x08, 0x7F, 0x14, b'x'], setting),
                None,
                "{setting:?} must not translate"
            );
        }
        // Case and surrounding space do not stop a real value working, though --
        // the same tolerance every other config value gets, and the first
        // version of this test asserted both that and the opposite.
        assert_eq!(fold_backspace(&[0x7F], " Backspace "), Some(vec![0x08]));
        assert_eq!(fold_backspace(&[0x08], "RUBOUT"), Some(vec![0x7F]));
    }

    /// **Nothing but the erase keys is touched.** This is a keystroke fold, not
    /// a place to normalise a wire -- CR, LF, ESC and every other byte pass
    /// exactly as they arrived, and a chunk with no erase key in it is not even
    /// copied.
    #[test]
    fn test_no_other_byte_is_disturbed() {
        let all: Vec<u8> = (0u8..=255).filter(|b| !matches!(b, 0x08 | 0x7F | 0x14)).collect();
        assert_eq!(fold_backspace(&all, BACKSPACE_BS), None, "no erase key, no copy");
        // And with one in the middle, everything else survives byte for byte.
        let mut mixed = all.clone();
        mixed.insert(100, 0x7F);
        let got = fold_backspace(&mixed, BACKSPACE_BS).expect("folds");
        assert_eq!(got.len(), mixed.len());
        for (i, (a, b)) in mixed.iter().zip(got.iter()).enumerate() {
            if i == 100 {
                assert_eq!(*b, 0x08);
            } else {
                assert_eq!(a, b, "byte {i} changed");
            }
        }
    }

    /// The label is resolved through the behaviour, so a typo is displayed as
    /// what the wire is really getting rather than as what the file says.
    #[test]
    fn test_the_label_describes_the_behaviour_not_the_string() {
        assert!(backspace_label("nonsense").contains("Pass through"));
        assert!(backspace_label(BACKSPACE_BS).contains("0x08"));
        assert!(backspace_label(BACKSPACE_DEL).contains("0x7F"));
        // Every choice fits the 26 columns a PETSCII value row has.
        for (value, label) in BACKSPACE_CHOICES {
            assert!(label.len() <= 34, "{value}: {label:?} is {} columns", label.len());
        }
        // And the vocabulary matches the CP/M setting's, which is the point of
        // reusing the words.
        assert!(BACKSPACE_CHOICES.iter().any(|(v, _)| *v == crate::cpm::boot::BACKSPACE_ERASE));
        assert!(BACKSPACE_CHOICES.iter().any(|(v, _)| *v == crate::cpm::boot::BACKSPACE_RUBOUT));
    }
}

/// Pump bytes between an open serial port and a tokio duplex stream.
/// Returns when either side closes, the port errors, or shutdown /
/// restart is signalled.
///
/// **Architecture:** the dedicated serial thread owns blocking I/O on
/// the port; an async task runs on the tokio runtime and owns the
/// duplex stream.  Two bounded tokio channels couple them:
/// - `port_to_session`: port reads → duplex writes
/// - `session_to_port`: duplex reads → port writes
///
/// Bounded both ways: the duplex side awaits when its outbound channel
/// is full, which ultimately backpressures the telnet peer instead of
/// growing memory unboundedly when the wire is choked by hardware
/// flow control.
///
/// Each side terminates the other by dropping its sender.  The serial
/// thread additionally watches `SHUTDOWN` and `SERIAL_RESTART` so a
/// server shutdown can preempt a wedged peer.
fn run_console_bridge<S>(
    id: SerialPortId,
    mut port: Box<dyn serialport::SerialPort>,
    stream: S,
    handle: tokio::runtime::Handle,
    shutdown: Arc<AtomicBool>,
    // Subsystem label for this bridge's pump-loop log lines ("Serial
    // console" for a Serial Gateway bridge, "Serial Kermit server" when
    // driven by an always-on Kermit-mode port) so a disconnect/error
    // isn't mislabeled.
    subsystem: &str,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Poll the wire on a short timeout so an outbound packet the session
    // produces (e.g. a Kermit ACK) is flushed within ~one poll interval
    // rather than after a full idle read.  Without this the pump's
    // read-then-drain loop adds up to SERIAL_READ_TIMEOUT (100 ms) of
    // latency to every stop-and-wait round-trip — the reason a
    // Kermit-server-mode transfer ran far slower than a menu-launched
    // one (which online_mode_duplex pumps with a 10 ms outbound poll).
    let _ = port.set_timeout(BRIDGE_READ_TIMEOUT);

    // Read once, for the life of this bridge: a config lock per keystroke would
    // be a lock on the hot path, and a setting that changed mid-session would
    // change the wire under a user who is mid-command.  A restart re-reads it,
    // which is how every other per-port setting behaves.
    // **Console mode only, and that is not a scope decision but a correctness
    // one.** This same pump carries the always-on Kermit server's wire, where
    // 0x08, 0x7F and 0x14 are ordinary bytes inside a packet -- rewriting them
    // would corrupt every transfer that happened to contain one.
    //
    // **A console bridge is mostly keystrokes, but not only keystrokes**, and
    // the comment here used to claim otherwise. The CP/M-side `PCGET` / `PCPUT`
    // utilities run XMODEM over the *console* line, so a real transfer crosses
    // this pump -- and the fold is on `session_to_port`, which is the direction
    // PCGET's data blocks travel. The damage is quiet: only blocks containing
    // one of the three bytes are altered, they fail CRC, the sender resends and
    // the fold reproduces the identical corruption, so the retry loop cannot
    // converge. It presents as "XMODEM works for some files and stalls on
    // others" with nothing pointing at an erase-key setting.
    //
    // There is deliberately no attempt to detect that here. The gateway is a
    // pipe for such a transfer -- the CP/M box and the operator's terminal run
    // the protocol between them and nothing declares it to us -- and inferring
    // it from the byte stream was tried and withdrawn (see the CHANGELOG entry
    // for the modem-path fold). The setting is the answer: `passthrough` while
    // transferring, which is what the manual and all three config surfaces say.
    let erase_setting = {
        let cfg = crate::config::get_config();
        let port_cfg = cfg.port(id);
        if port_cfg.mode == "console" {
            port_cfg.backspace.clone()
        } else {
            BACKSPACE_PASSTHROUGH.to_string()
        }
    };

    let (mut duplex_read, mut duplex_write) = tokio::io::split(stream);
    let (port_to_session_tx, mut port_to_session_rx) =
        tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let (session_to_port_tx, mut session_to_port_rx) =
        tokio::sync::mpsc::channel::<Vec<u8>>(64);

    let async_pump = handle.spawn(async move {
        let mut read_buf = [0u8; CONSOLE_BRIDGE_BUFSIZE];
        loop {
            tokio::select! {
                msg = port_to_session_rx.recv() => {
                    match msg {
                        Some(bytes) => {
                            if duplex_write.write_all(&bytes).await.is_err() {
                                break;
                            }
                        }
                        // Sync side dropped its sender — no more port
                        // reads will arrive.  Terminate.
                        None => break,
                    }
                }
                read = duplex_read.read(&mut read_buf) => {
                    match read {
                        Ok(0) => break, // peer closed write half
                        Ok(n) => {
                            // Bounded send — awaits if the sync side is
                            // behind, which lets duplex_read backpressure
                            // the telnet peer in turn.
                            if session_to_port_tx
                                .send(read_buf[..n].to_vec())
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        // Dropping duplex_write here closes the session-side read half,
        // which is how the telnet bridge loop notices the bridge ended.
    });

    // Main loop runs on the dedicated serial thread: blocking reads
    // off the wire and blocking writes onto it.  Polling at the
    // SERIAL_READ_TIMEOUT interval keeps the loop responsive to
    // shutdown / restart without burning CPU.
    let mut buf = [0u8; CONSOLE_BRIDGE_BUFSIZE];
    let restart_flag = &SERIAL_RESTART[id.index()];
    'outer: while !shutdown.load(Ordering::SeqCst)
        && !restart_flag.load(Ordering::SeqCst)
    {
        match port.read(&mut buf) {
            // EOF: the port was opened with `.timeout(SERIAL_READ_TIMEOUT)`, so
            // an idle read returns `Err(TimedOut)` (below), never `Ok(0)` — a
            // zero-length read therefore means the device closed (e.g. a PTY
            // master after its slave exits, where loss surfaces as EOF rather
            // than the `Err(EIO)` a real ttyUSB gives).  Treat it as a
            // disconnect like the online-path readers do, instead of
            // re-polling forever at 100% CPU (M-6).
            Ok(0) => {
                glog!("{} (Port {}): port closed (EOF)", subsystem, id.label());
                break;
            }
            Ok(n) => {
                // A slave's Kermit-mode port bridges to the master's server
                // through here: its traffic is the transfer in progress.
                if subsystem == KERMIT_SERVER_LABEL {
                    note_kermit_traffic(id.index());
                }
                // Hand the bytes to the async pump, but stay responsive to
                // shutdown / restart while doing so.  A stalled telnet peer
                // can fill the bounded channel; an unbounded blocking_send
                // would park here past the loop's shutdown checks above and
                // wedge a server shutdown or Port-B restart until the peer
                // independently tore down.  Poll with try_send + a short
                // sleep, bailing on shutdown/restart or when the async pump
                // drops its receiver.
                let mut chunk = buf[..n].to_vec();
                loop {
                    match port_to_session_tx.try_send(chunk) {
                        Ok(()) => break,
                        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                            // Async pump dropped its receiver — bridge is over.
                            break 'outer;
                        }
                        Err(tokio::sync::mpsc::error::TrySendError::Full(returned)) => {
                            if shutdown.load(Ordering::SeqCst)
                                || restart_flag.load(Ordering::SeqCst)
                            {
                                break 'outer;
                            }
                            chunk = returned;
                            std::thread::sleep(SERIAL_READ_TIMEOUT);
                        }
                    }
                }
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => {
                glog!("{} (Port {}): read error: {}", subsystem, id.label(), e);
                break;
            }
        }

        // Drain pending writes from the session, until the channel is empty.
        loop {
            match session_to_port_rx.try_recv() {
                Ok(bytes) => {
                    // The operator's erase key, folded to the byte this device
                    // edits with.  Here rather than in the session, because the
                    // setting belongs to the *port*: on a slave this same pump
                    // carries a master user's keystrokes, and the wire is the
                    // only place that knows what it expects.  `None` means the
                    // setting is `passthrough` or the chunk has no erase key in
                    // it, which is almost every chunk -- so the common path does
                    // not copy.
                    let folded = fold_backspace(&bytes, &erase_setting);
                    let out = folded.as_deref().unwrap_or(&bytes);
                    // The session gone is seen as the channel closing -- unless
                    // the channel is full: then the async pump is parked in
                    // its `send` and never reads the session's EOF.  A device
                    // holding CTS (or XOFF) for good would keep the port, and
                    // in time the session, for ever; so with keys backed up,
                    // a port that takes nothing for `CONSOLE_WRITE_STALL` is
                    // given up.  A paused device with no keys waiting is not.
                    let ending = |stuck: Duration| {
                        shutdown.load(Ordering::SeqCst)
                            || restart_flag.load(Ordering::SeqCst)
                            || session_to_port_rx.is_closed()
                            || (stuck >= CONSOLE_WRITE_STALL && session_to_port_rx.capacity() == 0)
                    };
                    if let Err(e) = write_all_patient(&mut *port, out, |p| p.bytes_to_write().ok(), ending) {
                        glog!("{} (Port {}): write error: {}", subsystem, id.label(), e);
                        break 'outer;
                    }
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                    // Async pump terminated; nothing more will arrive.
                    break 'outer;
                }
            }
        }
    }

    // Dropping our senders signals the async pump to terminate; give
    // it a brief window to flush in-flight duplex writes, then abort
    // unconditionally.  Awaiting unbounded would wedge the manager if
    // the telnet peer's socket buffer is full (write_all would park
    // forever waiting for a reader that may never come back).
    drop(port_to_session_tx);
    let abort = async_pump.abort_handle();
    let _ = handle.block_on(async {
        tokio::time::timeout(Duration::from_millis(200), async_pump).await
    });
    abort.abort();
}

/// Commit one Kermit-server-received (uploaded) file to disk under
/// `target_dir`, applying the same filename / subdir path-safety
/// validation the telnet and TCP-listener Kermit server paths use
/// (`validate_filename` + `is_safe_relative_subdir`).  This is the
/// `on_file` disk-commit hook the serial Kermit-server paths pass to
/// `kermit_server_with_outcome`: the receiver state machine only
/// collects bytes in memory, so without a real hook here every upload
/// would be silently discarded.  The serial paths have no terminal
/// summary UI, so each file's outcome is logged instead.  The subdir is
/// re-checked here and a name clash is saved collision-safe, never clobbered.
///
/// `label` only names the source in the log — a local port ("A"), or a slave's
/// port as the master sees it ("A@192.168.1.141") when the master is serving
/// Kermit on a slave's behalf (`relay::run_master_relay_kermit`).
///
/// `Err` is the reason the file was not saved, which the server sends to the
/// peer instead of acknowledging the file.
pub(crate) fn commit_kermit_upload(
    label: &str,
    target_dir: &std::path::Path,
    rx: &crate::kermit::KermitReceive,
) -> Result<(), &'static str> {
    use crate::telnet::TelnetSession;
    if TelnetSession::validate_filename(&rx.filename).is_err() {
        glog!(
            "Serial Kermit server (Port {}): rejected upload — unsafe filename {:?}",
            label,
            crate::aichat::sanitize_for_terminal(&rx.filename)
        );
        return Err("Invalid filename");
    }
    // Defense-in-depth re-check: these serial paths bypass auth by
    // design, so re-validate the subdir before joining even though
    // kermit's own `is_safe_relative_subdir` already gated it.
    if !crate::kermit::is_safe_relative_subdir(&rx.subdir) {
        glog!(
            "Serial Kermit server (Port {}): rejected upload {} — unsafe subdir",
            label, rx.filename
        );
        return Err("Invalid directory");
    }
    let dir = if rx.subdir.is_empty() {
        target_dir.to_path_buf()
    } else {
        target_dir.join(&rx.subdir)
    };
    if let Err(e) = std::fs::create_dir_all(&dir) {
        glog!(
            "Serial Kermit server (Port {}): cannot create subdir {:?}: {}",
            label, dir, e
        );
        return Err("Folder could not be created");
    }
    let meta = crate::xmodem::YmodemReceiveMeta {
        size: rx.declared_size,
        modtime: rx.modtime,
        mode: rx.mode,
    };
    // Collision-safe: a name clash is renamed DOS/Kermit-style
    // (abcdefgh.txt -> abcdefg0.txt), never silently dropped.
    match TelnetSession::save_received_file_collision_safe(
        &dir, &rx.filename, &rx.data, Some(&meta), rx.resumed,
    ) {
        Ok(saved_name) if saved_name == rx.filename => glog!(
            "Serial Kermit server (Port {}): saved {} ({} bytes)",
            label, saved_name, rx.data.len()
        ),
        Ok(saved_name) => glog!(
            "Serial Kermit server (Port {}): saved {} as {} ({} bytes, {})",
            label,
            rx.filename,
            saved_name,
            rx.data.len(),
            // Converted (Windows device name or trailing dot), or numbered.
            if TelnetSession::safe_upload_name(&rx.filename).as_deref() == Some(saved_name.as_str()) {
                "name converted"
            } else {
                "name collision"
            }
        ),
        Err(e) => {
            glog!("Serial Kermit server (Port {}): could not save {}: {:?}", label, rx.filename, e);
            return Err(e.for_peer());
        }
    }
    Ok(())
}

/// Run a persistent Kermit server directly on an already-open serial
/// port.  Bridges the blocking wire to an async duplex (via
/// [`run_kermit_bridge_inline`]) and runs [`crate::kermit::kermit_server_with_outcome_from`]
/// on the async half — the same server entry point the `ATDT KERMIT`
/// modem dial uses, but always-on and with no AT command layer.
///
/// The server re-arms after every completed exchange (Finish / BYE /
/// idle timeout) so the wire stays a live Kermit server for as long as
/// the port is open.  Files land in `transfer_dir`; auth and the telnet
/// menu are bypassed by design (same posture as the dedicated Kermit
/// TCP listener and `ATDT KERMIT`).
///
/// Returns `true` if the port hit an I/O error / closed (caller should
/// reopen and retry), or `false` for a clean end — server shutdown or a
/// config-change restart — matching [`serial_thread`]'s contract.
fn run_kermit_server_port(
    id: SerialPortId,
    port: Box<dyn serialport::SerialPort>,
    handle: tokio::runtime::Handle,
    shutdown: Arc<AtomicBool>,
) -> bool {
    use tokio::io::AsyncWriteExt;
    let idx = id.index();
    let cfg = config::get_config();
    let verbose = cfg.verbose;
    let target_dir = std::path::PathBuf::from(&cfg.transfer_dir);
    // Ensure the transfer directory exists up front; the per-file hook
    // also creates any requested subdir under it.  Read again at each
    // command: the setting takes effect without restarting the port.
    if let Err(e) = std::fs::create_dir_all(&target_dir) {
        glog!(
            "Serial Kermit server (Port {}): cannot create transfer dir {:?}: {}",
            id.label(), target_dir, e
        );
    }

    let (async_stream, serial_stream) = tokio::io::duplex(65536);
    let sd = shutdown.clone();
    let gone = Arc::new(AtomicBool::new(false));
    let wire_gone = gone.clone();
    let mut kermit_task = handle.spawn(async move {
        let (mut r, mut w) = tokio::io::split(async_stream);
        let stop = || {
            sd.load(Ordering::SeqCst) || SERIAL_RESTART[idx].load(Ordering::SeqCst) || wire_gone.load(Ordering::SeqCst)
        };
        let folder = || std::path::PathBuf::from(config::get_config().transfer_dir);
        serve_kermit_on_wire(&mut r, &mut w, id.label(), folder, verbose, stop).await;
        let _ = w.shutdown().await;
    });

    // Pump bytes between the blocking wire and the server's async half.
    // Returns when the device closes / errors, or on restart / shutdown.
    // Uses an inline single-thread pump (not the two-thread
    // `run_console_bridge`) so a stop-and-wait Kermit reply is written to
    // the wire in the same iteration it's produced, instead of waiting for
    // the next idle `port.read` to time out — see `run_kermit_bridge_inline`.
    run_kermit_bridge_inline(id, port, serial_stream, handle.clone(), shutdown.clone());

    // The bridge is done; dropping serial_stream inside the pump EOFs the
    // server task's reader so its loop exits.  Waited for, because an upload
    // that broke off with the wire is kept for a RESEND on the way out; the
    // abort is a backstop.
    gone.store(true, Ordering::SeqCst);
    let ended = handle.block_on(async { tokio::time::timeout(Duration::from_secs(2), &mut kermit_task).await });
    if ended.is_err() {
        kermit_task.abort();
    }

    // If neither shutdown nor a per-port restart was requested, the bridge
    // ended because the wire closed — signal the manager to reopen.
    !shutdown.load(Ordering::SeqCst) && !SERIAL_RESTART[idx].load(Ordering::SeqCst)
}

/// The always-on Kermit server's loop: serve one exchange after another until
/// `stop` says the port is going away.
///
/// **A failed exchange is not a lost port.**  Any transfer that fails --
/// the user cancelled (their Kermit sends an Error packet), it ran out of
/// retries, a file could not be saved -- comes back from the server as `Err`,
/// and this loop used to `break` on it.  The bridge then saw the server's half
/// close, the manager took that for the device going away, logged "closed;
/// reopening when it returns" and reopened the port a second later: a wrong
/// log line, a second with nothing listening, and on a real UART a close that
/// can drop DTR.  Measured with a Send-Init and an Error packet down a pty.
/// The error is the transfer's, so it is logged and the next request served;
/// whether the *wire* is gone is the bridge's question, and it answers it.
///
/// A clean end (Finish / BYE / idle timeout) and a peer EOF both return `Ok`
/// and loop the same way.  When the device really goes, the bridge returns,
/// drops its half -- so every read here ends at once -- and the caller aborts
/// this task; the pause after an error keeps that short window from spinning.
///
/// **The `remote cd` folder is kept across a failed exchange**, because the
/// peer still believes it is there: its next `remote delete` or `send` would
/// otherwise act on the top folder.  It is forgotten when the peer ends the
/// session or the idle timeout does, so the next caller starts at the top.
async fn serve_kermit_on_wire<R, W>(
    r: &mut R,
    w: &mut W,
    label: &str,
    folder: impl Fn() -> std::path::PathBuf + Sync,
    verbose: bool,
    stop: impl Fn() -> bool,
) where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut subdir = String::new();
    // The folder the server took for the command at hand: uploads go there.
    let root = std::sync::Mutex::new(std::path::PathBuf::new());
    let take_folder = || {
        let now = folder();
        *root.lock().unwrap_or_else(|e| e.into_inner()) = now.clone();
        now
    };
    while !stop() {
        // is_tcp = false: raw serial wire, no telnet IAC escaping.
        // is_petscii = false: Kermit packets are protocol bytes, terminal
        // type is irrelevant on a serial line.  The on_file hook commits
        // each uploaded file to disk (the receiver only buffers in memory,
        // so without it uploads are silently dropped).
        let served = crate::kermit::kermit_server_with_outcome_from(
            r, w, false, false, verbose,
            |rx| {
                let root = root.lock().unwrap_or_else(|e| e.into_inner()).clone();
                commit_kermit_upload(label, &root, rx)
            },
            take_folder,
            &mut subdir,
        )
        .await;
        match served {
            Ok(outcome) => {
                if outcome.finished || outcome.idle_timeout {
                    subdir.clear();
                }
            }
            Err(e) => {
                glog!("Serial Kermit server (Port {}): transfer ended: {}; serving again", label, e);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Inline (single-thread) pump for the always-on Kermit server path,
/// used in place of [`run_console_bridge`] by [`run_kermit_server_port`].
///
/// Unlike `run_console_bridge`'s decoupled two-thread + bounded-channel
/// design, this drives the wire and the server's async duplex from one
/// loop on the serial thread: read the wire → write the inbound request
/// to the duplex → poll the duplex for the server's reply → write+flush
/// it to the wire, all in a single iteration.  It mirrors
/// [`online_mode_duplex`] (the `ATDT KERMIT` modem path), and that
/// structure is the whole point:
///
/// Kermit is stop-and-wait, so whenever the gateway is composing a reply
/// the wire is idle.  With the two-thread bridge the serial thread only
/// drains its outbound channel *after* a blocking `port.read` returns —
/// and an idle read blocks the full `BRIDGE_READ_TIMEOUT` — so every
/// gateway-originated packet (each ACK when receiving, each DATA when
/// sending) waited ~10 ms on top of the round trip.  That was the
/// residual reason Kermit *server mode* stayed slower than the AT-mode
/// server even after `BRIDGE_READ_TIMEOUT` dropped to 10 ms.  Producing
/// the reply in the same iteration that consumed the request removes
/// that wait, which is why the AT-mode path was already fast.
///
/// `block_on` is safe here because the caller runs on a dedicated
/// `std::thread` (see [`online_mode_duplex`]); the server task spawned by
/// `run_kermit_server_port` keeps running on the runtime's worker threads
/// while we block.
fn run_kermit_bridge_inline<S>(
    id: SerialPortId,
    mut port: Box<dyn serialport::SerialPort>,
    stream: S,
    handle: tokio::runtime::Handle,
    shutdown: Arc<AtomicBool>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Match the modem path's outbound-poll cadence.
    let _ = port.set_timeout(BRIDGE_READ_TIMEOUT);
    let (mut duplex_read, mut duplex_write) = tokio::io::split(stream);
    // 4096 matches online_mode_duplex and comfortably holds a full Kermit
    // packet (short or long) in one read, so a reply is written+flushed in
    // one shot rather than dribbling out across idle wire-read waits.
    let mut wire_buf = [0u8; 4096];
    let mut duplex_buf = [0u8; 4096];
    let restart_flag = &SERIAL_RESTART[id.index()];
    let subsystem = KERMIT_SERVER_LABEL;
    let _live = PortLiveGuard { idx: id.index() };

    while !shutdown.load(Ordering::SeqCst) && !restart_flag.load(Ordering::SeqCst) {
        // Wire → server: forward a client packet to the server's reader.
        match port.read(&mut wire_buf) {
            // Idle reads time out (Err below); Ok(0) means the device closed.
            Ok(0) => {
                glog!("{} (Port {}): port closed (EOF)", subsystem, id.label());
                break;
            }
            Ok(n) => {
                // A client talking to the server: see `port_session_live`.
                note_kermit_traffic(id.index());
                let result = handle.block_on(async {
                    tokio::time::timeout(
                        Duration::from_secs(5),
                        duplex_write.write_all(&wire_buf[..n]),
                    )
                    .await
                });
                if !matches!(result, Ok(Ok(()))) {
                    break; // server reader gone or a stalled write timed out
                }
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => {
                glog!("{} (Port {}): read error: {}", subsystem, id.label(), e);
                break;
            }
        }

        // Server → wire: poll for the reply with the same short timeout the
        // modem path uses.  When the server has produced a packet the read
        // returns immediately (well under the timeout); the timeout only
        // bounds how long we park when idle, keeping the loop responsive to
        // shutdown/restart.
        let result = handle.block_on(async {
            tokio::time::timeout(BRIDGE_READ_TIMEOUT, duplex_read.read(&mut duplex_buf)).await
        });
        match result {
            Ok(Ok(0)) => break, // server closed its write half — session over
            Ok(Ok(n)) => {
                // Each write here is followed by a flush (tcdrain), so the
                // next starts on an empty queue; this is for the long packet
                // larger than the tty takes at once.
                let ending =
                    |_| shutdown.load(Ordering::SeqCst) || restart_flag.load(Ordering::SeqCst);
                if let Err(e) = write_all_patient(&mut *port, &duplex_buf[..n], |_| None, ending) {
                    glog!("{} (Port {}): write error: {}", subsystem, id.label(), e);
                    break;
                }
                let _ = port.flush();
            }
            Ok(Err(_)) => break,
            Err(_) => {} // timeout: nothing from the server this tick
        }
    }
    // Dropping duplex_write EOFs the server task's reader so its loop ends;
    // run_kermit_server_port aborts the task as a backstop.
}

// ─── Serial thread ─────────────────────────────────────────

/// Run a single modem-emulator session on an already-open port.  Returns
/// `true` if the session ended because the port hit a fatal I/O error
/// (the caller should reopen and retry), or `false` for a clean end —
/// server shutdown or a config-change restart.
fn serial_thread(
    id: SerialPortId,
    port_cfg: &SerialPortConfig,
    port: Box<dyn serialport::SerialPort>,
    handle: tokio::runtime::Handle,
    shutdown: Arc<AtomicBool>,
    restart: Arc<AtomicBool>,
    dialled: crate::telnet::Inherited,
) -> bool {
    let now = Instant::now();
    let mut state = ModemState {
        // Handed in from above the reopen loop, so one allowance covers the
        // caller at this port across both `+++ ATH` and the device dropping.
        dialled,
        port_id: id,
        port,
        mode: ModemMode::Command,
        echo: port_cfg.echo,
        verbose: port_cfg.verbose,
        quiet: port_cfg.quiet,
        escape: PlusEscape::new(now),
        pending_input: std::collections::VecDeque::new(),
        cmd_buffer: String::new(),
        prev_cmd_byte: 0,
        handle,
        shutdown,
        restart,
        baud: port_cfg.baud,
        active_connection: None,
        parked_rx: Default::default(),
        owes_no_carrier: false,
        s_regs: parse_s_regs(&port_cfg.s_regs),
        x_code: port_cfg.x_code,
        dtr_mode: port_cfg.dtr_mode,
        flow_mode: port_cfg.flow_mode,
        dcd_mode: port_cfg.dcd_mode,
        last_dial: String::new(),
        last_command: String::new(),
        stored_numbers: port_cfg.stored_numbers.clone(),
        petscii_translate: port_cfg.petscii_translate,
        drive_carrier: port_cfg.drive_carrier,
        // Subscribe before the command loop so no broadcast issued once this
        // port is up is missed.  A fresh subscription per port-open means
        // notices queued while the port was closed/reopening are skipped —
        // acceptable for transient admin messages.
        bc_rx: serial_broadcast().subscribe(),
    };

    // Establish the initial carrier line state: no call is in progress at
    // startup, so DTR follows AT&C for `carrier_up = false` (dropped under
    // &C1, forced-asserted under &C0).  No-op when the opt-in is off.
    apply_carrier(&mut state, false);

    port_open_banner(&mut state);

    let restart_flag = &SERIAL_RESTART[id.index()];
    let mut port_lost = false;
    let _live = PortLiveGuard { idx: id.index() };
    while !state.shutdown.load(Ordering::SeqCst) && !restart_flag.load(Ordering::SeqCst) {
        watch_parked_call(&mut state);
        // A call parked by `+++` is a live connection too -- `ATO` resumes it --
        // so a restart would drop it; see `port_session_live`.
        MODEM_PARKED[id.index()].store(state.active_connection.is_some(), Ordering::SeqCst);
        // Check for a pending ring request.  Not while a call is parked: see
        // `line_free_for_incoming`.
        let line_free = line_free_for_incoming(state.mode, state.active_connection.is_some());
        if line_free
            && let Some(sender) = take_ring_request(id)
        {
            process_ring(&mut state, sender);
            continue;
        }
        // Check for a pending peer-dial call (another port dialed us).
        if line_free
            && let Some(call) = take_peer_call_request(id)
        {
            process_peer_ring(&mut state, call);
            continue;
        }
        match state.mode {
            ModemMode::Command => {
                if !command_mode_tick(&mut state) {
                    // Port died under us — bail so the manager reopens it.
                    port_lost = true;
                    break;
                }
            }
            ModemMode::Online => {
                // Online mode is entered and exits within the dial functions.
                // If we somehow end up here, reset to command mode.
                set_mode(&mut state, ModemMode::Command);
            }
        }
    }
    // Drop any relay call preserved across a +++ escape inside the runtime
    // before `state` (and its russh objects) drop on this bare thread at
    // return — otherwise a restart/shutdown with a parked relay panics.
    clear_active_connection(&mut state);
    if port_lost {
        // Don't write a goodbye to a dead port; just report so the caller
        // reopens.  The error was already logged in command_mode_tick.
        return true;
    }
    if restart_flag.load(Ordering::SeqCst) {
        glog!("Serial modem (Port {}): restarting with new config", id.label());
    } else {
        // Serial runs on a blocking thread with a synchronous port, so it
        // can't be in the async `session_writers` broadcast list — it emits
        // the same shutdown notice itself here, from the shutdown flag.
        let notice = format!("\r\n{}\r\n", crate::telnet::SHUTDOWN_GOODBYE);
        let _ = write_to_device(&mut state, notice.as_bytes(), Some(MODEM_WRITE_STALL));
        let _ = state.port.flush();
        glog!("Serial modem (Port {}): shutting down", id.label());
    }
    false
}

/// `port` with its saved modem profile -- exactly the settings `AT&W`
/// writes -- taken from `saved`, the live configuration.
///
/// Used when the modem loop reopens a device that dropped.  Only the profile
/// is refreshed: the port's identity (path, framing, mode, whether it is
/// enabled) changes through a configuration save, which restarts the loop
/// and re-reads everything, and taking it here would race that restart.
/// `test_a_reopen_reloads_every_setting_at_w_saves` holds this list to the
/// keys `AT&W` writes, so one cannot gain a setting the other drops.
fn with_saved_profile(port: &SerialPortConfig, saved: &SerialPortConfig) -> SerialPortConfig {
    SerialPortConfig {
        echo: saved.echo,
        verbose: saved.verbose,
        quiet: saved.quiet,
        s_regs: saved.s_regs.clone(),
        x_code: saved.x_code,
        dtr_mode: saved.dtr_mode,
        flow_mode: saved.flow_mode,
        dcd_mode: saved.dcd_mode,
        stored_numbers: saved.stored_numbers.clone(),
        petscii_translate: saved.petscii_translate,
        ..port.clone()
    }
}

/// The `OK` a port says when it opens, as a modem says one on power-up.
///
/// A result code like any other, so it goes through [`send_result`]: an
/// operator who saved `ATQ1` asked for silence and gets it here too, and
/// `ATV0` hears `0`.  It was `send_response`, which checks neither, so a
/// program driving the port in quiet mode met a stray `OK` on every reopen.
fn port_open_banner(state: &mut ModemState) {
    send_result(state, "OK");
}

// ─── Command mode ──────────────────────────────────────────

/// Whether `byte` should erase a character during command-mode line
/// editing.  The configured backspace char (`S5`, default ASCII BS 0x08),
/// ASCII DEL (0x7F), and the C64's PETSCII DEL (0x14, the INST/DEL key).
///
/// **0x14 used to be accepted only under `AT+PETSCII=1`, and that was wrong.**
/// What the far end speaks has nothing to do with editing `ATDT somewhere`
/// at the `OK` prompt, and the two settings were in direct conflict: measured
/// on Ricky's C64 on 2026-09-05, `AT+PETSCII=0` is the setting that makes a
/// PETSCII-aware board work -- and it was also the setting that left his
/// INST/DEL key dead in command mode.  The old gate was justified as
/// protecting an ASCII terminal that sends 0x14 as Ctrl-T, but an AT command
/// line is printable ASCII: a bare 0x14 there is not data under any reading,
/// so the caution protected nothing real.
fn is_command_backspace(byte: u8, bs: u8) -> bool {
    byte == bs || byte == 0x7F || byte == 0x14
}

/// Whether `byte` is a command-line terminator: the configured CR (S3) or
/// LF (S4), or the historical ASCII pair 0x0D / 0x0A.  Accepting both the
/// configured and hardcoded values keeps line-ending auto-detection working
/// even when S3/S4 are customized.
fn is_eol_byte(byte: u8, cr: u8, lf: u8) -> bool {
    byte == cr || byte == lf || byte == 0x0D || byte == 0x0A
}

/// Whether `byte` is the second half of a CR+LF (or LF+CR) line ending given
/// the previous command byte `prev`.  Such a byte is swallowed rather than
/// treated as a fresh terminator, so a terminal that ends lines with *both*
/// characters doesn't fire a spurious empty command and an extra blank-line
/// echo.  The caller resets `prev` after a swallow so a `CRLFCRLF` run still
/// counts as two separate lines instead of the whole run collapsing into one.
fn is_paired_eol(byte: u8, prev: u8, cr: u8, lf: u8) -> bool {
    let byte_is_cr = byte == cr || byte == 0x0D;
    let byte_is_lf = byte == lf || byte == 0x0A;
    let prev_is_cr = prev == cr || prev == 0x0D;
    let prev_is_lf = prev == lf || prev == 0x0A;
    (byte_is_lf && prev_is_cr) || (byte_is_cr && prev_is_lf)
}

/// Write every pending broadcast message to the port.  Called only from
/// command mode (see the note in `command_mode_tick`).  A write error is
/// ignored here — the next `state.port.read` in the tick surfaces a dead
/// port and returns `false` so the manager reopens it.
fn drain_serial_broadcasts(state: &mut ModemState) {
    for msg in collect_pending_broadcasts(&mut state.bc_rx) {
        let _ = write_to_device(state, &msg, Some(MODEM_WRITE_STALL));
        let _ = state.port.flush();
    }
}

/// Run one command-mode read.  Returns `false` if the port hit a fatal
/// I/O error (e.g. the underlying device/bridge disappeared) so the
/// caller can drop the session and reopen; `true` to keep polling.
fn command_mode_tick(state: &mut ModemState) -> bool {
    // Deliver any pending administrative broadcasts before servicing input.
    // This is the only place broadcasts reach a serial session — never in
    // online mode, where injected bytes would corrupt a live file transfer.
    // Runs at least every `SERIAL_READ_TIMEOUT` while idle at the prompt.
    drain_serial_broadcasts(state);

    let mut buf = [0u8; 1];
    match read_port(state, &mut buf) {
        Ok(1) => {
            let byte = buf[0];
            // Folded once here so the accumulation branch below is a plain
            // condition: a Commodore's shifted letters become ASCII, and
            // everything else is untouched.  See `fold_petscii_command_byte`.
            let folded = fold_petscii_command_byte(byte);
            state.escape.reset(Instant::now());

            let cr = state.s_regs[3];
            let lf = state.s_regs[4];
            let bs = state.s_regs[5];

            // Remember the byte for CR+LF pair detection; reset to 0 below if
            // we swallow this byte as the second half of a pair.
            let prev = state.prev_cmd_byte;
            state.prev_cmd_byte = byte;

            // Line terminator: configured CR (S3), configured LF (S4), or
            // the historical ASCII pair 0x0D / 0x0A.  This keeps line-ending
            // auto-detection working even when S3/S4 are customized.
            if is_eol_byte(byte, cr, lf) {
                // Collapse a CR+LF / LF+CR pair into a single terminator:
                // swallow the second byte so a terminal that ends lines with
                // both characters doesn't echo a spurious blank line and run
                // an empty command.  Resetting prev keeps CRLFCRLF as two
                // separate lines rather than collapsing the whole run.
                if is_paired_eol(byte, prev, cr, lf) {
                    state.prev_cmd_byte = 0;
                    return true;
                }
                if state.echo {
                    let _ = write_to_device(state, &[cr, lf], Some(MODEM_WRITE_STALL));
                }
                let cmd = std::mem::take(&mut state.cmd_buffer);
                let cmd = cmd.trim().to_string();
                if !cmd.is_empty() {
                    process_at_command(state, &cmd);
                }
            } else if is_command_backspace(byte, bs) {
                if !state.cmd_buffer.is_empty() {
                    state.cmd_buffer.pop();
                    if state.echo {
                        // **Echo in the alphabet the key arrived in**, not in
                        // the one a mode flag names.  On a C64, PETSCII DEL is
                        // a self-contained destructive backspace: a single
                        // 0x14 erases the character to the left and pulls the
                        // line back, and the ASCII BS-SPACE-BS dance would
                        // print garbage there (0x08 on a C64 is not a
                        // backspace at all -- it locks the character set).
                        // Deciding from the byte rather than from
                        // `petscii_translate` means a Commodore and an ASCII
                        // terminal both edit correctly on the same port with
                        // no configuration, which is the whole point: the
                        // erase key is a property of the keyboard in front of
                        // the user, not of what the far end speaks.
                        if byte == 0x14 {
                            let _ = write_to_device(state, &[0x14], Some(MODEM_WRITE_STALL));
                        } else {
                            let _ = write_to_device(state, &[bs, b' ', bs], Some(MODEM_WRITE_STALL));
                        }
                    }
                }
            } else if byte == b'/' && matches!(state.cmd_buffer.as_str(), "A" | "a") {
                // Hayes `A/` — repeat last command.  Triggers immediately on
                // the `/` keystroke, no CR required.  The preceding `A` is
                // already echoed; finish the visual line with `/` + CR/LF.
                state.cmd_buffer.clear();
                if state.echo {
                    let _ = write_to_device(state, &[b'/', cr, lf], Some(MODEM_WRITE_STALL));
                }
                if !state.last_command.is_empty() {
                    let cmd = state.last_command.clone();
                    process_at_command(state, &cmd);
                }
            } else if folded.is_ascii()
                && folded >= 0x20
                && state.cmd_buffer.len() < MAX_CMD_LEN
            {
                // Echo the byte the user actually typed, not the folded one:
                // the fold is for our parser, and a terminal should see back
                // exactly what it sent.
                if state.echo {
                    let _ = write_to_device(state, &[byte], Some(MODEM_WRITE_STALL));
                }
                state.cmd_buffer.push(folded as char);
            }
            // Control characters (< 0x20) and the remaining non-ASCII bytes
            // are ignored: AT commands are ASCII, and `byte as char` on a high
            // byte would push a multi-byte UTF-8 sequence the byte-offset
            // tokenizer in parse_at_command can't slice safely.  A Commodore's
            // shifted letters are folded to ASCII first rather than dropped --
            // see `fold_petscii_command_byte`.
        }
        // EOF: with the read timeout set (see `open_serial_port`) an idle read is
        // `Err(TimedOut)` below, so `Ok(0)` means the device closed rather
        // than "no data yet".  Signal a disconnect so the caller drops and
        // reopens the port — otherwise a PTY master whose slave exited (EOF,
        // not the `Err(EIO)` a real UART gives) would re-poll forever at 100%
        // CPU and never reconnect (M-6).
        Ok(0) => {
            glog!("Serial modem (Port {}): port closed (EOF) — closing port", state.port_id.label());
            return false;
        }
        Ok(_) => {}
        Err(ref e)
            if e.kind() == std::io::ErrorKind::TimedOut
                || e.kind() == std::io::ErrorKind::WouldBlock
                || e.kind() == std::io::ErrorKind::Interrupted => {}
        Err(e) => {
            // A hard error (Broken pipe / Input-output error) means the
            // device is gone — e.g. the socat/USB bridge exited when the
            // DOS terminal closed.  Signal the caller to drop this session
            // and reopen rather than busy-logging the same error forever.
            glog!("Serial modem (Port {}): read error: {} — closing port", state.port_id.label(), e);
            return false;
        }
    }
    true
}

// ─── AT command processing ─────────────────────────────────

/// Result of parsing an AT command.
#[derive(Debug, PartialEq)]
enum AtResult {
    Ok,
    Error,
    NoCarrier,
    Info(String),
    Dial(String),
    /// ATO — return to online mode (resume after +++ escape).
    Online,
    /// ATH — hang up (close any active connection).
    Hangup,
    /// AT&F — reset to factory defaults (also closes active connection).
    Reset,
    /// ATZ — reset to stored (config) settings (also closes active connection).
    ResetStored,
    /// AT&W — save current modem settings to config file.
    SaveConfig,
    /// ATSn? — query S-register value.
    SRegQuery(usize),
    /// ATSn=v — set S-register value.
    SRegSet(usize, u8),
    /// AT&V — display current modem configuration.
    ShowConfig,
    /// ATDL — redial last number.
    Redial,
    /// AT? — show AT command help.
    Help,
    /// ATS? — show S-register help.
    SRegHelp,
    /// ATX n — set result-code verbosity (0-4).
    XSet(u8),
    /// AT&C n — set DCD mode (0-1).
    DcdSet(u8),
    /// AT&D n — set DTR-handling mode (0-3).
    DtrSet(u8),
    /// AT&K n — set modem-layer flow control (0-4).
    FlowSet(u8),
    /// AT&Zn=s — store phone number `s` in slot `n` (0-3).
    StoreNumber(usize, String),
    /// ATDSn — dial stored number from slot `n` (0-3).
    DialStored(usize),
    /// AT+PETSCII=n — vendor extension: PETSCII translation on direct TCP
    /// dials. 0 = off (ASCII passthrough), 1 = on.
    PetsciiSet(u8),
}

/// Parse an AT command line into a list of responses.  Pure function for
/// testability — does not touch the serial port or active connection.
///
/// Real Hayes modems accept several commands chained on one `AT` line
/// (`ATE0Q1V1`, `ATM0L0H` and so on).  We tokenize the rest after the
/// `AT` prefix into one subcommand per iteration, dispatch each through
/// `parse_one_at_subcommand`, and concatenate the results.  The
/// chaining stops at the first `Error` or chain-terminator (`D...`,
/// `A`, `O`, `&Z<n>=...`) — nothing on a real modem runs after a
/// dial / answer / store-number / out-of-range S-reg, so we match that.
///
/// `E`, `V` and `Q` are applied here, as the line is read; `stored` is what an
/// `ATZ` on the line puts back (echo, verbose, quiet), so that in `ATZE0` the
/// `E0` comes after it.
fn parse_at_command(
    cmd: &str,
    echo: &mut bool,
    verbose: &mut bool,
    quiet: &mut bool,
    mut stored: (bool, bool, bool),
) -> Vec<AtResult> {
    // The tokenizer below slices `rest_upper`/`rest_orig` at byte offsets
    // produced by `split_at_subcommand`, which counts ASCII bytes.  Any
    // non-ASCII byte would make those offsets land mid-UTF-8 and panic the
    // slice.  The Hayes AT grammar is ASCII-only (hostnames included), so a
    // line carrying a byte >= 0x80 (PETSCII line noise, a C64 in lower/upper
    // mode sending shifted letters as 0xC1-0xDA, etc.) is malformed —
    // respond ERROR rather than panic.  command_mode_tick already filters
    // these at input; this guard also covers the pure-function callers
    // (tests, fuzzers) and any leftover bytes routed in from process_ring.
    if !cmd.is_ascii() {
        return vec![AtResult::Error];
    }

    let upper = cmd.to_ascii_uppercase();

    if upper == "AT" {
        return vec![AtResult::Ok];
    }

    if !upper.starts_with("AT") {
        return vec![AtResult::Error];
    }

    let rest_upper = &upper[2..];
    // `cmd[2..]` shares byte boundaries with `rest_upper` because
    // `to_ascii_uppercase` only flips ASCII letters in place — same
    // length and same offsets.  We hand the original-case slice to the
    // dispatcher so dial strings and stored-number values keep their
    // case (hostnames are case-sensitive on lookup).
    let rest_orig = &cmd[2..];

    let mut results: Vec<AtResult> = Vec::new();
    let bytes = rest_upper.as_bytes();
    let mut off = 0;
    while off < bytes.len() {
        // Hayes modems tolerate spaces between commands on a chained
        // line (`ATE0 Q1 V1` reads the same as `ATE0Q1V1`).  Skip
        // ASCII spaces between subcommands; spaces *inside* a token
        // (e.g. dial strings) are handled by the per-token parser.
        while off < bytes.len() && bytes[off] == b' ' {
            off += 1;
        }
        if off >= bytes.len() {
            break;
        }

        let (consumed, is_terminator) = split_at_subcommand(&rest_upper[off..]);
        if consumed == 0 {
            break;
        }
        let token_upper = &rest_upper[off..off + consumed];
        let token_orig = &rest_orig[off..off + consumed];

        let mut sub = parse_one_at_subcommand(
            token_upper, token_orig, echo, verbose, quiet,
        );
        // `&W` is carried out after the whole line is read, so a `Z` behind it
        // goes back to what it will have stored.
        if sub.contains(&AtResult::SaveConfig) {
            stored = (*echo, *verbose, *quiet);
        }
        if sub.contains(&AtResult::ResetStored) {
            (*echo, *verbose, *quiet) = stored;
        }
        let has_error = sub.iter().any(|r| matches!(r, AtResult::Error));
        results.append(&mut sub);

        if has_error || is_terminator {
            break;
        }
        off += consumed;
    }

    if results.is_empty() {
        // Empty token stream (only whitespace after `AT`) — match the
        // bare-`AT` behavior of returning OK.
        results.push(AtResult::Ok);
    }
    results
}

/// A prefix other makers' commands carry: the letter behind it is theirs.
/// Asked by the CP/M virtual modem too.
pub(crate) fn is_foreign_prefix(b: u8) -> bool {
    matches!(b, b'\\' | b'%' | b'*' | b'-' | b'$' | b':' | b')' | b'@')
}

/// Decide how many bytes the next subcommand on a chained AT line
/// covers, and whether it terminates the chain.  Operates on the
/// uppercased rest-after-`AT`; case-preserving slicing is the
/// caller's responsibility.
///
/// Terminators mirror real Hayes behavior:
/// - `D...` — any dial command (including `DL`, `DS<n>`, `DT host`,
///   `D host`) consumes the rest of the line and goes online; nothing
///   chained after it would execute.
/// - `A` / `O[0]` — answer / return-online; both leave command mode.
/// - `&Z<n>=...` — store-number value can contain any character to
///   end-of-line, so it eats the rest of the input.
fn split_at_subcommand(rest: &str) -> (usize, bool) {
    let bytes = rest.as_bytes();
    if bytes.is_empty() {
        return (0, false);
    }
    match bytes[0] {
        b'D' => (rest.len(), true),
        b'A' => (1, true),
        b'O' => {
            let n = if bytes.len() >= 2 && bytes[1].is_ascii_digit() {
                2
            } else {
                1
            };
            (n, true)
        }
        b'&' if bytes.len() >= 2 && bytes[1] == b'Z' => (rest.len(), true),
        b'&' => {
            // &-letter with optional single-digit suffix (&F, &V, &W,
            // &W0, &C0, &C1, &D0..&D3, &K0..&K4).
            let n = if bytes.len() >= 3 && bytes[2].is_ascii_digit() {
                3
            } else if bytes.len() >= 2 {
                2
            } else {
                1
            };
            (n, false)
        }
        b'+' => {
            // Extended (ITU-T V.250 `+NAME[=value]`) command — vendor
            // extensions such as `+PETSCII=1`.  The value can contain
            // `=` and digits, so consume to end-of-line; these are issued
            // alone, never chained ahead of another subcommand.  Stays in
            // command mode (does not go online).
            (rest.len(), false)
        }
        b'#' => (rest.len(), false), // `#NAME=value`, the older form of `+`
        p if is_foreign_prefix(p) && bytes.len() >= 2 && bytes[1].is_ascii_alphabetic() =>
        {
            // Another maker's prefixed command (`\Q1`, `%E0`, `-K1`): one
            // token, as `&` is.  Read as a lone prefix, its letter ran as a
            // command of ours -- `\Q1` silenced the result codes.
            (if bytes.len() >= 3 && bytes[2].is_ascii_digit() { 3 } else { 2 }, false)
        }
        b'S' => {
            // S?, S<digits>?, or S<digits>=<digits>.  Stop at the
            // boundary so the remainder of the chain can resume.
            if bytes.len() < 2 {
                return (1, false);
            }
            if bytes[1] == b'?' {
                return (2, false);
            }
            let mut i = 1;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i >= bytes.len() {
                return (i, false);
            }
            if bytes[i] == b'?' {
                return (i + 1, false);
            }
            if bytes[i] == b'=' {
                let mut j = i + 1;
                // Tolerate one or more leading spaces inside the value
                // (e.g. `ATS0= 5`).
                while j < bytes.len() && bytes[j] == b' ' {
                    j += 1;
                }
                let val_start = j;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                if j == val_start {
                    return (j, false);
                }
                return (j, false);
            }
            (i, false)
        }
        b'?' => (1, false),
        b'Z' | b'H' | b'E' | b'V' | b'Q' | b'X' | b'I' => {
            let n = if bytes.len() >= 2 && bytes[1].is_ascii_digit() {
                2
            } else {
                1
            };
            (n, false)
        }
        _ => {
            // Unknown letter — accept silently (legacy: ATL, ATM, ATB
            // etc. for speaker / bell tones we don't model).  Eat the
            // optional digit suffix so the chain continues past it.
            let n = if bytes.len() >= 2 && bytes[1].is_ascii_digit() {
                2
            } else {
                1
            };
            (n, false)
        }
    }
}

/// Dispatch a single AT subcommand token to its result(s).  `token_upper`
/// is the uppercased token slice (e.g. `"E0"`, `"DT host:port"`,
/// `"&Z0=bbs.example.com:23"`); `token_orig` is the same byte range
/// from the original `cmd`, preserving case for dial strings and
/// stored-number values.
fn parse_one_at_subcommand(
    token_upper: &str,
    token_orig: &str,
    echo: &mut bool,
    verbose: &mut bool,
    quiet: &mut bool,
) -> Vec<AtResult> {
    match token_upper {
        // A missing digit is 0, as `X`, `&C`, `&D`, `&K`, `H` and `O` already
        // read it: `ATZ0` -- common in init strings -- answered OK and reset
        // nothing, and bare `ATE` / `ATV` / `ATQ` changed nothing.  `Z1` names
        // a second stored profile on a two-profile modem; this one has one,
        // so it restores that.
        "Z" | "Z0" | "Z1" => vec![AtResult::ResetStored],
        "H" | "H0" => vec![AtResult::Hangup],
        "E" | "E0" => {
            *echo = false;
            vec![AtResult::Ok]
        }
        "E1" => {
            *echo = true;
            vec![AtResult::Ok]
        }
        "V" | "V0" => {
            *verbose = false;
            vec![AtResult::Ok]
        }
        "V1" => {
            *verbose = true;
            vec![AtResult::Ok]
        }
        "Q" | "Q0" => {
            *quiet = false;
            vec![AtResult::Ok]
        }
        "Q1" => {
            *quiet = true;
            vec![AtResult::Ok]
        }
        "I" | "I0" => vec![
            AtResult::Info(format!(
                "Hayes-compatible Ethernet Gateway Modem Emulator v{}",
                env!("CARGO_PKG_VERSION")
            )),
            AtResult::Ok,
        ],
        "I1" => vec![AtResult::Info("000".into()), AtResult::Ok],
        "I2" => vec![AtResult::Ok],
        "I3" => vec![
            AtResult::Info(format!(
                "Ethernet Gateway v{} (Hayes-compatible)",
                env!("CARGO_PKG_VERSION")
            )),
            AtResult::Ok,
        ],
        "I4" => vec![
            AtResult::Info("Hayes-compatible virtual modem over TCP".into()),
            AtResult::Ok,
        ],
        "I5" => vec![AtResult::Info("B00".into()), AtResult::Ok],
        "I6" => vec![
            AtResult::Info("No link diagnostics available".into()),
            AtResult::Ok,
        ],
        "I7" => vec![
            AtResult::Info("Product: ethernetgateway (software emulator)".into()),
            AtResult::Ok,
        ],
        "?" => vec![AtResult::Help],
        "O" | "O0" => vec![AtResult::Online],
        "A" => vec![AtResult::NoCarrier],
        "&F" | "&F0" | "&F1" => {
            *echo = true;
            *verbose = true;
            *quiet = false;
            vec![AtResult::Reset]
        }
        "&W" | "&W0" => vec![AtResult::SaveConfig],
        "&V" | "&V0" => vec![AtResult::ShowConfig],
        "X" | "X0" => vec![AtResult::XSet(0)],
        "X1" => vec![AtResult::XSet(1)],
        "X2" => vec![AtResult::XSet(2)],
        "X3" => vec![AtResult::XSet(3)],
        "X4" => vec![AtResult::XSet(4)],
        "&C" | "&C0" => vec![AtResult::DcdSet(0)],
        "&C1" => vec![AtResult::DcdSet(1)],
        "&D" | "&D0" => vec![AtResult::DtrSet(0)],
        "&D1" => vec![AtResult::DtrSet(1)],
        "&D2" => vec![AtResult::DtrSet(2)],
        "&D3" => vec![AtResult::DtrSet(3)],
        "&K" | "&K0" => vec![AtResult::FlowSet(0)],
        "&K1" => vec![AtResult::FlowSet(1)],
        // &K2 is reserved (not defined in Hayes spec)
        "&K3" => vec![AtResult::FlowSet(3)],
        "&K4" => vec![AtResult::FlowSet(4)],
        // Vendor extension (V.250 `+` namespace).  PETSCII-translation
        // toggle for direct-TCP dials, set-only.  `&P` is intentionally
        // NOT used: on real Hayes modems `AT&Pn` is the pulse-dial
        // make/break ratio, so the `+` namespace is the spec-correct home.
        "+PETSCII=0" => vec![AtResult::PetsciiSet(0)],
        "+PETSCII=1" => vec![AtResult::PetsciiSet(1)],
        _ if token_upper.starts_with("&Z") => {
            // &Zn=s — store a phone number.  n is a single digit slot 0-3.
            let after = &token_upper[2..];
            let (slot, eq_idx) = match after.find('=') {
                Some(i) if i >= 1 => {
                    let slot_str = &after[..i];
                    match slot_str.parse::<usize>() {
                        std::result::Result::Ok(n) if n < 4 => (n, i),
                        _ => return vec![AtResult::Error],
                    }
                }
                _ => return vec![AtResult::Error],
            };
            // Offset into `token_orig`: "&Z" (2) + slot digits + "=".
            let prefix_len = 2 + eq_idx + 1;
            let value = token_orig.get(prefix_len..).unwrap_or("").trim().to_string();
            vec![AtResult::StoreNumber(slot, value)]
        }
        _ if token_upper.starts_with("S") && token_upper.len() > 1 => {
            // S-register: S? (help), Sn? (query), or Sn=v (set)
            let s_rest = &token_upper[1..];
            if s_rest == "?" {
                return vec![AtResult::SRegHelp];
            }
            if let Some(qpos) = s_rest.find('?') {
                match s_rest[..qpos].parse::<usize>() {
                    std::result::Result::Ok(reg) if reg < NUM_S_REGS => {
                        vec![AtResult::SRegQuery(reg)]
                    }
                    _ => vec![AtResult::Error],
                }
            } else if let Some(epos) = s_rest.find('=') {
                let reg_str = &s_rest[..epos];
                let val_str = s_rest[epos + 1..].trim();
                match (reg_str.parse::<usize>(), val_str.parse::<u16>()) {
                    (std::result::Result::Ok(reg), std::result::Result::Ok(val))
                        if reg < NUM_S_REGS && val <= 255 =>
                    {
                        vec![AtResult::SRegSet(reg, val as u8)]
                    }
                    _ => vec![AtResult::Error],
                }
            } else {
                vec![AtResult::Error]
            }
        }
        "DL" => vec![AtResult::Redial],
        _ if token_upper.starts_with("DS") && {
            // Only treat as ATDS if what follows `DS` is empty or a slot
            // digit.  This prevents swallowing legitimate `ATDsomething`
            // hostname dials that happen to start with 's'.
            let tail = token_upper[2..].trim();
            tail.is_empty() || tail.chars().all(|c| c.is_ascii_digit())
        } =>
        {
            let n_str = token_upper[2..].trim();
            if n_str.is_empty() {
                vec![AtResult::DialStored(0)]
            } else {
                match n_str.parse::<usize>() {
                    std::result::Result::Ok(n) if n < 4 => vec![AtResult::DialStored(n)],
                    _ => vec![AtResult::Error],
                }
            }
        }
        _ if token_upper.starts_with("DT")
            || token_upper.starts_with("DP")
            || token_upper.starts_with("D") =>
        {
            // Preserve original case for the dial string (hostnames).
            let dial_str = if token_upper.starts_with("DT") || token_upper.starts_with("DP") {
                token_orig[2..].trim()
            } else {
                token_orig[1..].trim()
            };
            if dial_str.is_empty() {
                vec![AtResult::Error]
            } else {
                vec![AtResult::Dial(dial_str.to_string())]
            }
        }
        _ => {
            // Accept unknown AT subcommands silently (ATL, ATM, ATB, etc.)
            vec![AtResult::Ok]
        }
    }
}

/// Human-readable description of a single AT subcommand token, for the
/// gateway-debug command log.  Mirrors the dispatch in
/// `parse_one_at_subcommand` (keep the two in sync), but is read-only and
/// only ever runs when gateway-debug tracing is on, so it never affects
/// behavior.  `token_upper` is the uppercased token; `token_orig` is the
/// same byte range from the original line (preserves dial-string case).
fn describe_at_token(token_upper: &str, token_orig: &str) -> String {
    match token_upper {
        "Z" | "Z0" | "Z1" => "reset to saved settings".to_string(),
        "H" | "H0" => "hang up".to_string(),
        "E" | "E0" => "command echo OFF".to_string(),
        "E1" => "command echo ON".to_string(),
        "V" | "V0" => "result codes as numbers".to_string(),
        "V1" => "result codes as words".to_string(),
        "Q" | "Q0" => "result codes shown".to_string(),
        "Q1" => "result codes suppressed (quiet)".to_string(),
        "?" => "show AT command help".to_string(),
        "O" | "O0" => "return to online/data mode".to_string(),
        "A" => "answer (manual-answer test)".to_string(),
        "&F" | "&F0" | "&F1" => "restore factory defaults".to_string(),
        "&W" | "&W0" => "save settings to config".to_string(),
        "&V" | "&V0" => "view active settings & registers".to_string(),
        "+PETSCII=0" => "PETSCII translation OFF".to_string(),
        "+PETSCII=1" => "PETSCII translation ON".to_string(),
        "DL" => "redial last number".to_string(),
        "S?" => "show S-register help".to_string(),
        "I" | "I0" | "I1" | "I2" | "I3" | "I4" | "I5" | "I6" | "I7" => {
            "modem identification query".to_string()
        }
        _ if token_upper.starts_with('X') => {
            let n = token_upper.get(1..).filter(|s| !s.is_empty()).unwrap_or("0");
            format!("result-code verbosity level {}", n)
        }
        _ if token_upper.starts_with("&C") => {
            let n = token_upper.get(2..).filter(|s| !s.is_empty()).unwrap_or("0");
            format!("carrier-detect (DCD) mode {}", n)
        }
        _ if token_upper.starts_with("&D") => {
            let n = token_upper.get(2..).filter(|s| !s.is_empty()).unwrap_or("0");
            format!("DTR-drop handling mode {}", n)
        }
        _ if token_upper.starts_with("&K") => {
            let n = token_upper.get(2..).filter(|s| !s.is_empty()).unwrap_or("0");
            format!("flow-control mode {}", n)
        }
        _ if token_upper.starts_with("&Z") => match token_upper[2..].find('=') {
            Some(i) => {
                let slot = &token_upper[2..2 + i];
                let value = token_orig.get(2 + i + 1..).unwrap_or("").trim();
                format!("store dial number in slot {}: {}", slot, value)
            }
            None => "store dial number (malformed) -> ERROR".to_string(),
        },
        _ if token_upper.starts_with('S') && token_upper.len() > 1 => {
            let s_rest = &token_upper[1..];
            if let Some(q) = s_rest.find('?') {
                format!("query S-register {}", &s_rest[..q])
            } else if let Some(e) = s_rest.find('=') {
                format!("set S-register {} = {}", &s_rest[..e], s_rest[e + 1..].trim())
            } else {
                "S-register (malformed) -> ERROR".to_string()
            }
        }
        _ if token_upper.starts_with("DS") && {
            let tail = token_upper[2..].trim();
            tail.is_empty() || tail.chars().all(|c| c.is_ascii_digit())
        } =>
        {
            let n = token_upper[2..].trim();
            format!("dial stored number in slot {}", if n.is_empty() { "0" } else { n })
        }
        _ if token_upper.starts_with("DT")
            || token_upper.starts_with("DP")
            || token_upper.starts_with('D') =>
        {
            let target = if token_upper.starts_with("DT") || token_upper.starts_with("DP") {
                token_orig[2..].trim()
            } else {
                token_orig[1..].trim()
            };
            if target.is_empty() {
                "dial (no number) -> ERROR".to_string()
            } else {
                format!("dial {}", target)
            }
        }
        _ => format!("{} (accepted, no effect)", token_upper),
    }
}

/// Build a one-line, human-readable description of a full AT command line
/// — including chained subcommands (`ATE0Q1V1` -> "command echo OFF;
/// result codes suppressed (quiet); result codes as words") — for the
/// gateway-debug `[cmd]` log.  Tokenizes via the same
/// `split_at_subcommand` the dispatcher uses, so the split always matches.
fn describe_at_command(cmd: &str) -> String {
    if !cmd.is_ascii() {
        return "malformed (non-ASCII) -> ERROR".to_string();
    }
    let upper = cmd.to_ascii_uppercase();
    if upper == "AT" {
        return "attention / no-op".to_string();
    }
    if !upper.starts_with("AT") {
        return "not an AT command -> ERROR".to_string();
    }
    let rest_upper = &upper[2..];
    let rest_orig = &cmd[2..];
    let bytes = rest_upper.as_bytes();
    let mut parts: Vec<String> = Vec::new();
    let mut off = 0;
    while off < bytes.len() {
        while off < bytes.len() && bytes[off] == b' ' {
            off += 1;
        }
        if off >= bytes.len() {
            break;
        }
        let (consumed, is_terminator) = split_at_subcommand(&rest_upper[off..]);
        if consumed == 0 {
            break;
        }
        parts.push(describe_at_token(
            &rest_upper[off..off + consumed],
            &rest_orig[off..off + consumed],
        ));
        if is_terminator {
            break;
        }
        off += consumed;
    }
    if parts.is_empty() {
        return "no-op".to_string();
    }
    parts.join("; ")
}

fn process_at_command(state: &mut ModemState, cmd: &str) {
    // Tolerate debris in front of the command.  A vintage program that was
    // mid-transfer when the call ended leaves protocol bytes in flight, and
    // the printable ones arrive as the first characters of the next command
    // line: an XMODEM receiver asking for CRC mode sends 'C' (0x43) every few
    // seconds, so a download that stopped early turns the user's next line
    // into "CCatdt ethernetgateway".  The line is then refused, the user sees
    // their own correct spelling echoed back, and typing it again works
    // because the debris died with the refused line - an intermittent fault
    // with no visible cause, which is exactly how this was reported.
    //
    // Nothing legitimate precedes AT on a command line, so skip to it rather
    // than refuse.  A real modem would answer ERROR; being stricter than the
    // hardware here buys nothing and costs the user a mystery.
    let cmd = match skip_to_at(cmd) {
        Some(skipped) if skipped.len() != cmd.len() => {
            if state.verbose {
                glog!(
                    "Serial modem (Port {}): ignored {} byte(s) of debris before \
                     the command in {:?}",
                    state.port_id.label(),
                    cmd.len() - skipped.len(),
                    cmd,
                );
            }
            skipped
        }
        _ => cmd,
    };
    // Stash the line for Hayes `A/` repeat.  Real modems skip the A/
    // pseudo-command itself (we never route "A/" through here anyway).
    state.last_command = cmd.to_string();
    // Gateway-debug: log every AT command the caller issues and a plain
    // description of what it does, alongside the existing [esc] traces.
    if modem_trace_enabled() {
        glog!(
            "[cmd] Port {}: \"{}\" -> {}",
            state.port_id.label(),
            cmd,
            describe_at_command(cmd),
        );
    }
    let stored = {
        let cfg = config::get_config();
        let port = cfg.port(state.port_id);
        (port.echo, port.verbose, port.quiet)
    };
    let results = parse_at_command(
        cmd,
        &mut state.echo,
        &mut state.verbose,
        &mut state.quiet,
        stored,
    );
    // Hayes-style chained command lines (`ATE0Q1V1`) emit exactly one
    // OK at the end of the line — not one per subcommand.  We track
    // whether at least one subcommand asked for an OK and emit it
    // once at the end, unless a terminal response (ERROR / NO CARRIER /
    // dial outcome) already ran.
    let mut pending_ok = false;
    let mut terminal_emitted = false;
    for result in results {
        if terminal_emitted { break; }
        match result {
            AtResult::Ok => { pending_ok = true; }
            AtResult::Error => {
                // Log the line verbatim, with a byte view, whenever the modem
                // refuses one.  An intermittent ERROR — "it failed once, then
                // the same command worked" — is otherwise unattributable: the
                // user sees their line echoed correctly and a refusal anyway,
                // and every candidate cause (a byte lost on the wire, a byte
                // inserted, a mis-parsed chain) looks identical from outside.
                // The bytes settle it, so record them where the next
                // occurrence can be read off the log instead of reasoned about.
                if state.verbose {
                    let bytes: Vec<String> =
                        cmd.bytes().map(|b| format!("{b:02X}")).collect();
                    glog!(
                        "Serial modem (Port {}): refused command {:?} [{}]",
                        state.port_id.label(),
                        cmd,
                        bytes.join(" "),
                    );
                }
                send_result(state, "ERROR");
                terminal_emitted = true;
            }
            AtResult::NoCarrier => {
                send_result(state, "NO CARRIER");
                terminal_emitted = true;
            }
            AtResult::Info(msg) => {
                if !state.quiet {
                    send_response(state, &msg);
                }
            }
            AtResult::Dial(target) => {
                let parsed = parse_dial_string(&target, &state.s_regs);
                // Hang up any existing connection before dialing.
                clear_active_connection(state);
                apply_carrier(state, false); // carrier follows the connection
                state.last_dial = target.clone();
                handle_dial_with_modifiers(state, &parsed);
                return; // dial takes over the session
            }
            AtResult::Redial => {
                if state.last_dial.is_empty() {
                    send_result(state, "ERROR");
                    return;
                }
                clear_active_connection(state);
                apply_carrier(state, false); // carrier follows the connection
                let target = state.last_dial.clone();
                let parsed = parse_dial_string(&target, &state.s_regs);
                handle_dial_with_modifiers(state, &parsed);
                return;
            }
            AtResult::Online => {
                handle_return_online(state);
                return; // online mode takes over
            }
            AtResult::Hangup => {
                clear_active_connection(state);
                apply_carrier(state, false); // carrier follows the connection
                pending_ok = true;
            }
            AtResult::Reset => {
                // AT&F — reset to gateway-friendly factory defaults.  Echo,
                // verbose and quiet were reset by the parser, in line order.
                clear_active_connection(state);
                state.s_regs = S_REG_DEFAULTS;
                state.x_code = DEFAULT_X_CODE;
                state.dtr_mode = DEFAULT_DTR_MODE;
                state.flow_mode = DEFAULT_FLOW_MODE;
                state.dcd_mode = DEFAULT_DCD_MODE;
                state.petscii_translate = DEFAULT_PETSCII_TRANSLATE;
                // Last, so the line follows the &C mode just restored.
                apply_carrier(state, false);
                pending_ok = true;
            }
            AtResult::ResetStored => {
                // ATZ — restore from this port's slice of the config
                // (saved by AT&W).  Reading `cfg.port(state.port_id)`
                // ensures Port A's ATZ never picks up Port B's saved
                // settings even if both are configured.
                let cfg = config::get_config();
                let port = cfg.port(state.port_id);
                // Echo, verbose and quiet: the parser's, as for AT&F.
                state.s_regs = parse_s_regs(&port.s_regs);
                state.x_code = port.x_code;
                state.dtr_mode = port.dtr_mode;
                state.flow_mode = port.flow_mode;
                state.dcd_mode = port.dcd_mode;
                state.stored_numbers = port.stored_numbers.clone();
                state.petscii_translate = port.petscii_translate;
                update_applied(state.port_id, |applied| applied_modem_settings(applied, port));
                clear_active_connection(state);
                apply_carrier(state, false); // carrier follows the connection
                pending_ok = true;
            }
            AtResult::SaveConfig => {
                // AT&W — save current settings to this port's slice of
                // the config.  The keys are computed via
                // `config::serial_key(port_id, suffix)` so the
                // persistence target tracks `state.port_id` and a
                // future rename of the persistence shape only touches
                // one place.
                let id = state.port_id;
                let s_regs_str = format_s_regs(&state.s_regs);
                let x_code_str = state.x_code.to_string();
                let dtr_str = state.dtr_mode.to_string();
                let flow_str = state.flow_mode.to_string();
                let dcd_str = state.dcd_mode.to_string();
                let echo_key = config::serial_key(id, "echo");
                let verbose_key = config::serial_key(id, "verbose");
                let quiet_key = config::serial_key(id, "quiet");
                let s_regs_key = config::serial_key(id, "s_regs");
                let x_code_key = config::serial_key(id, "x_code");
                let dtr_key = config::serial_key(id, "dtr_mode");
                let flow_key = config::serial_key(id, "flow_mode");
                let dcd_key = config::serial_key(id, "dcd_mode");
                let stored_keys = [
                    config::serial_key(id, "stored_0"),
                    config::serial_key(id, "stored_1"),
                    config::serial_key(id, "stored_2"),
                    config::serial_key(id, "stored_3"),
                ];
                let petscii_key = config::serial_key(id, "petscii_translate");
                config::update_config_values(&[
                    (echo_key.as_str(), if state.echo { "true" } else { "false" }),
                    (verbose_key.as_str(), if state.verbose { "true" } else { "false" }),
                    (quiet_key.as_str(), if state.quiet { "true" } else { "false" }),
                    (s_regs_key.as_str(), s_regs_str.as_str()),
                    (x_code_key.as_str(), x_code_str.as_str()),
                    (dtr_key.as_str(), dtr_str.as_str()),
                    (flow_key.as_str(), flow_str.as_str()),
                    (dcd_key.as_str(), dcd_str.as_str()),
                    (stored_keys[0].as_str(), state.stored_numbers[0].as_str()),
                    (stored_keys[1].as_str(), state.stored_numbers[1].as_str()),
                    (stored_keys[2].as_str(), state.stored_numbers[2].as_str()),
                    (stored_keys[3].as_str(), state.stored_numbers[3].as_str()),
                    (petscii_key.as_str(), if state.petscii_translate { "true" } else { "false" }),
                ]);
                let stored = config::get_config();
                update_applied(id, |applied| applied_modem_settings(applied, stored.port(id)));
                pending_ok = true;
            }
            AtResult::XSet(n) => {
                state.x_code = n;
                pending_ok = true;
            }
            AtResult::DcdSet(n) => {
                state.dcd_mode = n;
                // Reflect the &C change on the DCD line immediately, not just at
                // the next connect/hangup: &C0 forces DTR asserted while the port
                // is open (regardless of call state), and &C1 restores follow-the-
                // carrier.  Mirrors ATZ/AT&F, which already re-apply after resetting
                // dcd_mode.  carrier_up follows any still-active (e.g. +++-escaped)
                // connection.
                apply_carrier(state, state.active_connection.is_some());
                pending_ok = true;
            }
            AtResult::DtrSet(n) => {
                state.dtr_mode = n;
                pending_ok = true;
            }
            AtResult::FlowSet(n) => {
                state.flow_mode = n;
                pending_ok = true;
            }
            AtResult::PetsciiSet(n) => {
                state.petscii_translate = n != 0;
                // Persist immediately — unlike the Hayes register state
                // (which waits for AT&W), the PETSCII toggle is a sticky
                // per-port preference shared with the telnet/web/GUI
                // config surfaces, so it writes through on every change.
                let key = config::serial_key(state.port_id, "petscii_translate");
                let val = if state.petscii_translate { "true" } else { "false" };
                config::update_config_value(&key, val);
                let on = state.petscii_translate;
                update_applied(state.port_id, |applied| applied.petscii_translate = on);
                pending_ok = true;
            }
            AtResult::StoreNumber(slot, value) => {
                state.stored_numbers[slot] = value;
                pending_ok = true;
            }
            AtResult::DialStored(slot) => {
                let stored = state.stored_numbers[slot].clone();
                if stored.is_empty() {
                    send_result(state, "NO CARRIER");
                    return;
                }
                let parsed = parse_dial_string(&stored, &state.s_regs);
                clear_active_connection(state);
                apply_carrier(state, false); // carrier follows the connection
                state.last_dial = stored;
                handle_dial_with_modifiers(state, &parsed);
                return;
            }
            AtResult::SRegQuery(reg) => {
                // Hayes prints the value with no trailing OK on a non-
                // chained line.  Don't set `pending_ok` here, but a
                // chained `ATE0S0?` will still emit OK at the end via
                // the ATE0's pending_ok.
                if !state.quiet {
                    let val = state.s_regs[reg];
                    let formatted = format!("{:03}", val);
                    send_response(state, &formatted);
                }
            }
            AtResult::SRegSet(reg, val) => {
                state.s_regs[reg] = val;
                pending_ok = true;
            }
            AtResult::Help => {
                if !state.quiet {
                    let text = [
                        "AT Commands:",
                        "AT     OK             ATZ   Reset (stored)",
                        "AT&F   Factory reset   AT&W  Save settings",
                        "AT&V   Show config     ATI0-7 Identification",
                        "ATE0/1 Echo off/on     ATV0/1 Verbose/numeric",
                        "ATQ0/1 Quiet off/on    ATH   Hang up",
                        "ATO    Return online   ATA   Answer",
                        "ATDT   Dial host:port  ATDL  Redial",
                        "ATDSn  Dial stored n   AT&Zn=s Store in slot n",
                        "ATSn?  Query register  ATSn=v Set register",
                        "ATS?   Register help   +++   Escape to cmd",
                        "ATX0-4 Result verbosity AT&C  DCD mode",
                        "AT&D   DTR mode        AT&K  Flow control",
                        "AT+PETSCII=0/1 xlate   A/    Repeat last cmd",
                        "AT?    This help",
                    ].join("\r\n");
                    send_response(state, &text);
                }
            }
            AtResult::SRegHelp => {
                if !state.quiet {
                    let text = [
                        "S-Registers (ATSn? to query, ATSn=v to set):",
                        "S00  Auto-answer ring count (0=off)",
                        "S01  Ring counter (current)",
                        "S02  Escape character (43=+)",
                        "S03  Carriage return char (13)",
                        "S04  Line feed char (10)",
                        "S05  Backspace char (8)",
                        "S06  Wait for dial tone (sec)",
                        "S07  Wait for carrier (sec, gateway default 15)",
                        "S08  Comma pause time (sec)",
                        "S09  Carrier detect time (1/10s)",
                        "S10  Carrier loss time (1/10s)",
                        "S11  DTMF tone duration (ms)",
                        "S12  Escape guard time (1/50s)",
                        "S13-S24  Reserved (stored for AT&W/ATZ)",
                        "S25  DTR detect time (1/100s)",
                        "S26  RTS/CTS delay (1/100s)",
                        "Note: keep S3/S4/S5 distinct -- if they share a",
                        "      value, command-line editing collides (CR",
                        "      branch wins over BS, etc.).",
                    ].join("\n");
                    send_response(state, &text);
                }
            }
            AtResult::ShowConfig => {
                // AT&V — display current configuration
                if !state.quiet {
                    let echo_str = if state.echo { "E1" } else { "E0" };
                    let verbose_str = if state.verbose { "V1" } else { "V0" };
                    let quiet_str = if state.quiet { "Q1" } else { "Q0" };
                    let header = format!(
                        "{} {} {} X{} &C{} &D{} &K{} +PETSCII:{} B{}",
                        echo_str, verbose_str, quiet_str,
                        state.x_code, state.dcd_mode, state.dtr_mode,
                        state.flow_mode,
                        if state.petscii_translate { 1 } else { 0 },
                        state.baud,
                    );
                    let s_line = state.s_regs.iter().enumerate()
                        .map(|(i, v)| format!("S{:02}={:03}", i, v))
                        .collect::<Vec<_>>()
                        .join(" ");
                    let stored_lines = state.stored_numbers.iter().enumerate()
                        .map(|(i, n)| {
                            if n.is_empty() {
                                format!("&Z{}=(unset)", i)
                            } else {
                                format!("&Z{}={}", i, n)
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(" ");
                    let body = format!("{}\n{}\n{}", header, s_line, stored_lines);
                    send_response(state, &body);
                }
                // Don't set pending_ok here — bare AT&V historically
                // emitted "<config>\r\nOK", and the OK followed because
                // the ShowConfig arm called send_result.  Restore that
                // by deferring to the loop epilogue: we make &V act
                // like a settings command (pending_ok = true) so the
                // single trailing OK is emitted whether or not the
                // line was chained.
                pending_ok = true;
            }
        }
    }
    if !terminal_emitted && pending_ok {
        send_result(state, "OK");
    }
}

/// ATO — resume a connection that was suspended with +++.
fn handle_return_online(state: &mut ModemState) {
    if parked_call_ended(state) {
        clear_active_connection(state);
        apply_carrier(state, false);
    }
    state.owes_no_carrier = false; // said here instead
    let Some(conn) = state.active_connection.take() else {
        send_result(state, "NO CARRIER");
        return;
    };
    take_paired_eol(state);
    send_result(state, "CONNECT");
    set_mode(state, ModemMode::Online);
    apply_carrier(state, true); // assert carrier for the duration of the call
    match conn {
        ActiveConnection::Tcp(mut tcp) => {
            let exit = online_mode_tcp(state, &mut tcp);
            set_mode(state, ModemMode::Command);
            match exit {
                OnlineExit::Escaped => {
                    state.active_connection = Some(ActiveConnection::Tcp(tcp));
                    send_result(state, "OK");
                }
                OnlineExit::Disconnected => {
                    apply_carrier(state, false);
                    send_result(state, "NO CARRIER");
                }
            }
        }
        ActiveConnection::Duplex { mut read, mut write } => {
            let exit = online_mode_duplex(state, &mut read, &mut write, false);
            set_mode(state, ModemMode::Command);
            match exit {
                OnlineExit::Escaped => {
                    state.active_connection =
                        Some(ActiveConnection::Duplex {
                            read: Box::new(read),
                            write: Box::new(write),
                        });
                    send_result(state, "OK");
                }
                OnlineExit::Disconnected => {
                    apply_carrier(state, false);
                    send_result(state, "NO CARRIER");
                }
            }
        }
        ActiveConnection::Relay {
            _session,
            mut read,
            mut write,
            dials_a_host,
        } => {
            let exit = online_mode_duplex(state, &mut read, &mut write, dials_a_host);
            set_mode(state, ModemMode::Command);
            match exit {
                OnlineExit::Escaped => {
                    state.active_connection = Some(ActiveConnection::Relay {
                        _session,
                        read,
                        write,
                        dials_a_host,
                    });
                    send_result(state, "OK");
                }
                OnlineExit::Disconnected => {
                    apply_carrier(state, false);
                    send_result(state, "NO CARRIER");
                    // Shut down + drop the russh objects in the runtime.
                    relay_teardown(&state.handle, _session, read, write);
                }
            }
        }
    }
    if state.active_connection.is_none() {
        state.parked_rx.clear(); // the rest of a call that ended while it was shown
    }
}

/// Tear down a relay call: cleanly EOF the write half (bounded, so the
/// master sees end-of-call rather than a hard reset) and then drop the
/// relay's russh objects **inside the tokio runtime**.
///
/// This must run in a runtime context: russh's `ChannelStream` (the read/
/// write halves) and client `Handle` (`session`) `Drop` impls talk to the
/// tokio reactor, and dropping them on the bare blocking serial thread
/// panics with "there is no reactor running".  `block_on` provides the
/// context for both the shutdown and the drops.  Consumes all three so the
/// caller can't accidentally drop a leftover on the bare thread afterwards.
fn relay_teardown(
    handle: &tokio::runtime::Handle,
    session: crate::relay::RelaySession,
    read: crate::relay::RelayReadHalf,
    mut write: crate::relay::RelayWriteHalf,
) {
    handle.block_on(async move {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::io::AsyncWriteExt::shutdown(&mut write),
        )
        .await;
        drop(read);
        drop(write);
        drop(session);
    });
}

/// How much a parked call may send before it is left to wait, as any reader
/// that stops makes it.
const PARKED_RX_MAX: usize = 64 * 1024;

/// Whether the call parked by `+++` has been ended by the far end.  Reading is
/// the only way to see it, so what arrives is kept for `ATO`.
fn parked_call_ended(state: &mut ModemState) -> bool {
    use tokio::io::AsyncReadExt;
    async fn now<R: tokio::io::AsyncRead + Unpin>(r: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
        tokio::select! {
            biased;
            got = r.read(buf) => got,
            () = std::future::ready(()) => Err(std::io::ErrorKind::WouldBlock.into()),
        }
    }
    let mut buf = [0u8; 1024];
    // A session of this gateway, or another port, is held to what may be in
    // flight to it online: `ATO` is then not followed by a minute of old output
    // in which a ^C seems dead.
    let limit = match state.active_connection {
        Some(ActiveConnection::Duplex { .. }) => session_output_bufsize(state.baud),
        _ => PARKED_RX_MAX,
    };
    let room = limit.saturating_sub(state.parked_rx.len()).min(buf.len());
    if room == 0 {
        return false;
    }
    let buf = &mut buf[..room];
    let got = match state.active_connection.as_mut() {
        None => return false,
        Some(ActiveConnection::Tcp(tcp)) => {
            use std::io::Read;
            let got = tcp.set_nonblocking(true).and_then(|()| tcp.read(buf));
            if tcp.set_nonblocking(false).is_err() {
                return true;
            }
            got
        }
        Some(ActiveConnection::Duplex { read, .. }) => state.handle.block_on(now(read, buf)),
        Some(ActiveConnection::Relay { read, .. }) => state.handle.block_on(now(read, buf)),
    };
    match got {
        Ok(0) => true,
        Ok(n) => {
            state.parked_rx.extend(&buf[..n]);
            false
        }
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::Interrupted
        ),
    }
}

/// Hang up a parked call whose far end has gone, as a Hayes modem does when it
/// loses carrier in command state: the line is free, DCD follows `&C`, and
/// NO CARRIER is sent unasked.  It used to hold the port busy until an `ATH`.
fn watch_parked_call(state: &mut ModemState) {
    if parked_call_ended(state) {
        glog!("Serial modem (Port {}): the parked call was ended by the far end", state.port_id.label());
        clear_active_connection(state);
        apply_carrier(state, false);
        state.owes_no_carrier = true;
    }
    if state.owes_no_carrier && state.cmd_buffer.is_empty() {
        state.owes_no_carrier = false;
        send_result(state, "NO CARRIER");
    }
}

/// The next of what a parked call sent, into `buf`; `None` once it is spent.
/// A second's worth at a time, so that keys are looked at in between.
fn take_parked(state: &mut ModemState, buf: &mut [u8]) -> Option<usize> {
    let n = buf.len().min(state.parked_rx.len()).min(session_output_bufsize(state.baud));
    for (slot, byte) in buf.iter_mut().zip(state.parked_rx.drain(..n)) {
        *slot = byte;
    }
    (n > 0).then_some(n)
}

/// Take and drop `state.active_connection` inside the tokio runtime.  Used
/// everywhere a preserved connection is discarded off the online path
/// (hangup, ATZ/AT&F, and the pre-dial clears).
///
/// A preserved `Relay` (parked across a `+++` escape) is torn down through
/// [`relay_teardown`] — the same graceful, bounded write-shutdown the direct
/// Disconnected path uses — so the master sees a clean end-of-call EOF
/// rather than a hard channel reset, regardless of whether the call ended
/// by carrier loss or by an `ATH`/`ATZ`/`AT&F` after a `+++`.  `Tcp`/`Duplex`
/// are reactor-free but dropping them inside `block_on` is harmless and
/// keeps the "never drop a russh object on the bare thread" invariant simple.
fn clear_active_connection(state: &mut ModemState) {
    state.parked_rx.clear();
    state.owes_no_carrier = false;
    match state.active_connection.take() {
        Some(ActiveConnection::Relay {
            _session,
            read,
            write,
            ..
        }) => relay_teardown(&state.handle, _session, read, write),
        Some(conn) => {
            state.handle.block_on(async move { drop(conn) });
        }
        None => {}
    }
}

// ─── Dialing ───────────────────────────────────────────────

/// Built-in phone number that dials the local Ethernet Gateway menu.
pub(crate) const GATEWAY_PHONE_NUMBER: &str = "1001000";

/// Parsed representation of an ATDT/ATDP dial string with Hayes modifiers
/// applied.
#[derive(Debug, PartialEq)]
struct ParsedDial {
    /// The clean dial target (`host[:port]` or phone number) with all
    /// modifiers stripped.
    target: String,
    /// Total time to sleep before the TCP connect: sum of S8×(commas) plus
    /// S6 seconds if `W` (wait for dial tone) appeared.  Capped at
    /// `MAX_COMMA_PAUSE`.
    pre_delay: Duration,
    /// If true, `;` was present — after the "connect" report the modem
    /// stays in command mode rather than entering online data mode.
    stay_in_command: bool,
}

/// Parse Hayes dial-string modifiers out of `raw` into a `ParsedDial`.
///
/// Hayes modifiers are only meaningful on phone-number dial strings (digits,
/// spaces, `-`, `()`, `+`, `*`, `#`) plus the modifier characters `,W;@!`.
/// If the string contains any other character it is treated as a hostname
/// and only the trailing `;` modifier is applied — this avoids stripping P,
/// T, or W from names like `pine.example.com` or `www.example.com`.
///
/// Recognized modifiers (phone-number context only):
/// - `,` — pause for S8 seconds (each comma adds S8 seconds)
/// - `W` — wait for dial tone (adds S6 seconds; virtual modem has no tone)
/// - `;` — stay in command mode after connect (applies to hostnames too)
/// - `P` / `T` — pulse / tone selector; both ignored (virtual)
/// - `@` / `!` — quiet-answer / hookflash; ignored (virtual)
/// - `*` / `#` — DTMF digits, preserved in the target for lookup
fn parse_dial_string(raw: &str, s_regs: &[u8; NUM_S_REGS]) -> ParsedDial {
    let trimmed = raw.trim();
    // Trailing `;` always applies, even to hostnames.
    let (body, stay_in_command) = match trimmed.strip_suffix(';') {
        Some(b) => (b, true),
        None => (trimmed, false),
    };

    if looks_like_phone_dial_string(body) {
        let s6 = s_regs[6] as u64;
        let s8 = s_regs[8] as u64;
        let mut pre_delay_secs: u64 = 0;
        let mut target = String::with_capacity(body.len());
        for ch in body.chars() {
            match ch {
                ',' => {
                    pre_delay_secs = pre_delay_secs.saturating_add(s8);
                }
                'W' | 'w' => {
                    pre_delay_secs = pre_delay_secs.saturating_add(s6);
                }
                'P' | 'p' | 'T' | 't' | '@' | '!' => {}
                _ => target.push(ch),
            }
        }
        let mut pre_delay = Duration::from_secs(pre_delay_secs);
        if pre_delay > MAX_COMMA_PAUSE {
            pre_delay = MAX_COMMA_PAUSE;
        }
        return ParsedDial {
            target: target.trim().to_string(),
            pre_delay,
            stay_in_command,
        };
    }

    // Hostname branch: apply only `;`.
    ParsedDial {
        target: body.trim().to_string(),
        pre_delay: Duration::ZERO,
        stay_in_command,
    }
}

/// Find the command inside a line that has debris in front of it, returning
/// the slice from the first `AT` onwards.
///
/// `None` when the line holds no `AT` at all (a genuine ERROR) or is not
/// ASCII, which the parser refuses on its own.  Case-insensitive, and the
/// index from the upper-cased copy is valid in the original because
/// `to_ascii_uppercase` only flips ASCII letters in place.
pub(crate) fn skip_to_at(cmd: &str) -> Option<&str> {
    if !cmd.is_ascii() {
        return None;
    }
    cmd.to_ascii_uppercase().find("AT").map(|i| &cmd[i..])
}

/// Return true if `s` contains only characters that can appear in a Hayes
/// phone-number dial string (including modifiers).  Used to decide whether
/// to apply dial modifiers or treat the string as a hostname.
fn looks_like_phone_dial_string(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let has_digit = s.chars().any(|c| c.is_ascii_digit());
    let all_phone_chars = s.chars().all(|c| {
        c.is_ascii_digit()
            || matches!(
                c,
                '-' | ' ' | '(' | ')' | '+' | '*' | '#'
                    | ',' | 'W' | 'w' | 'P' | 'p' | 'T' | 't' | '@' | '!'
            )
    });
    has_digit && all_phone_chars
}

/// Dial using a pre-parsed ParsedDial: wait out its commas (a key, a restart
/// or a shutdown cuts that short, as it does the dial itself), then dial.
fn handle_dial_with_modifiers(state: &mut ModemState, parsed: &ParsedDial) {
    take_paired_eol(state);
    let pause = parsed.pre_delay;
    if pause > Duration::ZERO && race_dial(state, async move { tokio::time::sleep(pause).await }).is_none() {
        send_result(state, "NO CARRIER");
        return;
    }
    if parsed.target.is_empty() || parsed.stay_in_command {
        // Nothing left after the modifiers, or a trailing `;`: answer OK
        // without dialing.  Over TCP there is no line to hold open.
        send_result(state, "OK");
        return;
    }
    handle_dial(state, &parsed.target);
}

fn handle_dial(state: &mut ModemState, target: &str) {
    let lower = target.to_ascii_lowercase();

    // Peer-dial to the CP/M emulator endpoint (`ATD CPM@<host>`).  Checked
    // first, before any A/B or hostname path, and handled uniformly for
    // standalone / master / slave (local endpoint only for now).  Additive:
    // the A/B peer-dial and all other dial paths are unchanged.
    if let Some(host) = parse_cpm_peer_address(target) {
        handle_cpm_peer_dial(state, &host);
        return;
    }

    // Slave mode (§3 Model B): every connected call bridges to the
    // master.  The slave's modem ran the whole command dialog locally;
    // here, at connect, it resolves the number against its *local*
    // phonebook and hands the master either "your menu" or a resolved
    // host:port to dial onward.  Standalone/master fall through to the
    // local dial paths below.
    {
        let cfg = config::get_config();
        if cfg.gateway_role == "slave" {
            // Peer-dial on a slave: a LOCAL address (`<Port>@<this-slave-ip>`)
            // is handled locally like any standalone gateway; a REMOTE address
            // is relayed to the master, which resolves it to one of its own
            // ports or, via the crossbar, to another slave's registered port.
            if let Some(addr) = parse_peer_address(target) {
                if host_is_local(&addr.host, &local_host_ips()) {
                    handle_peer_dial(state, addr);
                } else if cfg.allow_peer_dial {
                    dial_master_relay(
                        state,
                        crate::relay::RelayTarget::Peer { addr: target.to_string() },
                        &cfg,
                    );
                } else {
                    send_result(state, "NO CARRIER");
                }
                return;
            }
            match slave_resolve_relay_target(target, &lower) {
                Some(rt) => dial_master_relay(state, rt, &cfg),
                None => {
                    send_result(state, "NO CARRIER");
                }
            }
            return;
        }
    }

    // Peer-dial: `ATD <Port>@<host>` connects to another port directly
    // (Phase 1: a local port on this gateway) instead of the gateway menu.
    // Checked before the phone-number / hostname paths because the `@`
    // form is unambiguous and must not be treated as an onward-dial host.
    if let Some(addr) = parse_peer_address(target) {
        handle_peer_dial(state, addr);
        return;
    }

    // Check for the built-in gateway number (digits only, ignoring formatting).
    if is_phone_number(target)
        && config::normalize_phone_number(target) == GATEWAY_PHONE_NUMBER
    {
        dial_ethernet_gateway(state);
        return;
    }

    if lower == "ethernet-gateway" || lower == "ethernetgateway" || lower == "ethernet gateway" {
        dial_ethernet_gateway(state);
    } else if matches!(lower.as_str(), "kermit" | "kermit-server" | "kermit server") {
        // Direct-to-Kermit-server entry.  Only honored when the operator
        // has explicitly opted in via `allow_atdt_kermit = true` in
        // egateway.conf because this dial target bypasses the telnet
        // menu's auth gate.  When disabled, behave like a missing
        // hostname — emit NO CARRIER without any hint that the keyword
        // exists, so an attacker probing a security_enabled gateway
        // can't tell us apart from a server that simply doesn't know
        // the name.
        if config::get_config().allow_atdt_kermit {
            dial_kermit_server(state);
        } else {
            send_result(state, "NO CARRIER");
        }
    } else {
        // If the target looks like a phone number (digits, dashes, spaces,
        // parens, etc.), look it up in the dialup mapping file.
        let resolved = if is_phone_number(target) {
            match config::lookup_dialup_number(target) {
                Some(mapped) => mapped,
                None => {
                    // No mapping found for this number.
                    send_result(state, "NO CARRIER");
                    return;
                }
            }
        } else {
            target.to_string()
        };

        let Some((host, port)) = dial_host_port(&resolved) else {
            send_result(state, "ERROR");
            return;
        };
        dial_tcp(state, &host, port);
    }
}

/// Slave-mode (§3 Model B) resolution of a dial string into a relay
/// target.  Mirrors the standalone `handle_dial` resolution but produces
/// a [`crate::relay::RelayTarget`] for the master instead of dialing
/// locally: the gateway keywords/number map to the master's menu; a
/// phone number is looked up in the *local* phonebook; a `host[:port]`
/// becomes an onward dial.  Returns `None` (→ NO CARRIER) for an
/// unresolvable number or an unsupported keyword (e.g. the local-only
/// Kermit-server entry, which has no relay meaning).
fn slave_resolve_relay_target(
    target: &str,
    lower: &str,
) -> Option<crate::relay::RelayTarget> {
    use crate::relay::RelayTarget;

    if (is_phone_number(target)
        && config::normalize_phone_number(target) == GATEWAY_PHONE_NUMBER)
        || lower == "ethernet-gateway"
        || lower == "ethernetgateway"
        || lower == "ethernet gateway"
    {
        return Some(RelayTarget::Menu);
    }
    // The local Kermit-server shortcut isn't a relay destination.
    if matches!(lower, "kermit" | "kermit-server" | "kermit server") {
        return None;
    }

    let resolved = if is_phone_number(target) {
        config::lookup_dialup_number(target)?
    } else {
        target.to_string()
    };
    let (host, port) = dial_host_port(&resolved)?;
    Some(RelayTarget::Dial { host, port })
}

/// Split a resolved dial target into the host and port to call -- **one rule
/// for the local dial and the slave's relayed one**, which used to differ: the
/// local path split at the last `:`, so `ATDT fe80::1` called host `fe80:` on
/// port 1, while a slave refused it.
///
/// A bare host -- a name, an IPv4 address, or an IPv6 address on its own --
/// takes the telnet port.  Anything else with a `:` must be `host:port` or
/// `[ipv6]:port`, through the relay's splitter so the slave and the master
/// parse it alike.  `None` is a malformed target.  The host comes back without
/// brackets; [`dial_tcp`] resolves it as an address.
///
/// **An unbracketed IPv6 string can be read two ways**, and the string cannot
/// say which: `::1:6400` is an address in its own right, the last group read
/// as hex.  The local dial always took the last group as the port when what
/// remains is an address -- `ATDT ::1:6400` called `[::1]:6400` -- and that
/// reading is kept, so nothing that dialled before dials elsewhere now.  A
/// string that cannot split that way (`fe80::1`, `2001:db8::5`) is an address
/// on port 23.  Brackets always mean the whole address: `[fe80::1:23]`.
pub(crate) fn dial_host_port(resolved: &str) -> Option<(String, u16)> {
    use std::net::Ipv6Addr;
    let r = resolved.trim();
    if let Some(inner) = r.strip_prefix('[').and_then(|x| x.strip_suffix(']'))
        && inner.parse::<Ipv6Addr>().is_ok()
    {
        return Some((inner.to_string(), 23));
    }
    if !r.contains(':') {
        return Some((r.to_string(), 23));
    }
    // Two colons or more is IPv6, with or without a port -- and whether the
    // whole string parses says nothing: `::1:32989` does not (a group has at
    // most four hex digits) and is still address and port.
    if r.matches(':').count() > 1 {
        if let Some((host, port)) = r.rsplit_once(':')
            && host.parse::<Ipv6Addr>().is_ok()
            && let Ok(port) = port.parse::<u16>()
            && port > 0
        {
            return Some((host.to_string(), port));
        }
        if r.parse::<Ipv6Addr>().is_ok() {
            return Some((r.to_string(), 23));
        }
    }
    crate::relay::split_dial_host_port(r)
}

// ─── Peer-dial (call another port directly) ───────────────

/// A parsed peer-dial address of the form `<Port>@<host>` — e.g.
/// `B@192.168.1.50`.  See `GatewayPeerDialPlan.md`.
#[derive(Debug, PartialEq)]
struct PeerAddress {
    port: SerialPortId,
    host: String,
}

/// Parse an `ATD` target as a peer-dial address `<Port>@<host>`.
///
/// The label before the single `@` must be exactly `A` or `B`
/// (case-insensitive); the host is whatever follows.  Returns `None` for
/// anything else, so an ordinary hostname (which never has a bare `A`/`B`
/// before an `@`) or a `user@host` form is left to the normal dial paths.
fn parse_peer_address(target: &str) -> Option<PeerAddress> {
    let (label, host) = target.split_once('@')?;
    let host = host.trim();
    if host.is_empty() || host.contains('@') {
        return None;
    }
    let port = match label.trim().to_ascii_uppercase().as_str() {
        "A" => SerialPortId::A,
        "B" => SerialPortId::B,
        _ => return None,
    };
    Some(PeerAddress {
        port,
        host: host.to_string(),
    })
}

/// Whether `host` names *this* gateway (loopback, `localhost`, or one of
/// our own interface addresses in `local_ips`).  Pure so it can be tested
/// without touching the network; `local_host_ips()` supplies the live set.
fn host_is_local(host: &str, local_ips: &[String]) -> bool {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    if h.eq_ignore_ascii_case("localhost")
        || h == "127.0.0.1"
        || h == "::1"
        || h == "0.0.0.0"
    {
        return true;
    }
    local_ips.iter().any(|ip| ip.eq_ignore_ascii_case(h))
}

/// Resolve a peer-dial address `<Port>@<host>` to a **local** port on this
/// gateway, or `None` if it doesn't parse or the host isn't us.  Used by the
/// master's relay peer-dial handler to map a relayed address to one of its
/// own ports.
///
/// `None` is not a refusal — it means "not one of mine", and the caller tries
/// the next thing.  `relay::handle_peer_dial` goes on to the cross-gateway
/// crossbar (`parse_remote_peer_addr` + `claim_remote_peer`, which bridge to a
/// port a *slave* registered with this master) and only refuses when neither
/// answers.  This comment used to call that crossbar deferred future work,
/// which it stopped being when Phase 2b landed — the sentence outlived the
/// state it described and made a working path read as a hole.
pub fn resolve_local_peer_target(addr: &str) -> Option<SerialPortId> {
    let parsed = parse_peer_address(addr)?;
    if host_is_local(&parsed.host, &local_host_ips()) {
        Some(parsed.port)
    } else {
        None
    }
}

/// This gateway's primary IPv4 address (for showing the peer-dial phone-book
/// address `<Port>@<ip>`); falls back to loopback if none is detected.
pub fn primary_local_ip() -> String {
    local_host_ips()
        .into_iter()
        .find(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())
        .unwrap_or_else(|| "127.0.0.1".into())
}

/// This gateway's own non-loopback interface addresses (IPv4 + IPv6), used
/// to recognize a peer-dial address that points back at us as a *local*
/// port.  Mirrors the detection in `webserver`/`gui` `local_ip()`.
fn local_host_ips() -> Vec<String> {
    let mut ips = Vec::new();
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in &ifaces {
            if iface.is_loopback() {
                continue;
            }
            ips.push(iface.ip().to_string());
        }
    }
    ips
}

/// Handle a peer-dial (`ATD <Port>@<host>`) on a standalone/master gateway.
/// A *local* target (a port on this gateway) is rung/connected; a *remote* IP
/// is treated as a port a slave registered with this master and bridged via
/// the crossbar (`claim_remote_peer`) — `NO CARRIER` only when nothing matches
/// (e.g. a standalone gateway with no registrations).  (A *slave* routes a
/// remote peer address to its own master in `handle_dial` instead.)  Gated by
/// `allow_peer_dial`; a disabled feature or an unresolvable target looks like
/// any other failed dial (no hint), matching the `allow_atdt_kermit` posture.
fn handle_peer_dial(state: &mut ModemState, addr: PeerAddress) {
    if !config::get_config().allow_peer_dial {
        send_result(state, "NO CARRIER");
        return;
    }
    if host_is_local(&addr.host, &local_host_ips()) {
        // Self-dial guard: a port can't call itself.
        if addr.port == state.port_id {
            glog!(
                "Serial modem (Port {}): peer-dial to self refused",
                state.port_id.label()
            );
            send_result(state, "NO CARRIER");
            return;
        }
        connect_local_peer(state, addr.port);
    } else if let Ok(ip) = addr.host.parse::<std::net::IpAddr>() {
        // Remote target.  On a MASTER this may be a port a slave registered
        // with us — claim + activate its channel and bridge (the crossbar: a
        // master-local device dialing a slave's port).  On a standalone
        // gateway nothing is registered, so this is NO CARRIER.
        let label = addr.port.label().to_string();
        // **Raced against a shutdown/restart, exactly as the local dial is.**
        // Claiming used to return the instant the activate byte was written;
        // since the master waits for the slave's answer it can now sit here for
        // `RELAY_ANSWER_WAIT`, and this runs on the blocking serial thread. An
        // unraced wait would pin that thread for the whole 35 s and delay a
        // config restart by it -- the same trap `connect_local_peer` documents
        // for `request_peer_call`, which is where this shape is copied from.
        let claim = race_dial(state, crate::relay::claim_remote_peer(ip, &label));
        let Some(claim) = claim else {
            // The dial was cut short by the restart, not refused by the far end.
            send_result(state, "NO CARRIER");
            return;
        };
        match claim {
            crate::relay::PeerClaim::Answered(stream) => bridge_duplex_online(state, stream),
            crate::relay::PeerClaim::Failed(why) => {
                glog!(
                    "Serial modem (Port {}): remote peer {}@{}: {:?}",
                    state.port_id.label(),
                    label,
                    addr.host,
                    why
                );
                send_peer_outcome_result(state, why);
            }
            crate::relay::PeerClaim::NotRegistered => {
                glog!(
                    "Serial modem (Port {}): remote peer {}@{} not registered here",
                    state.port_id.label(),
                    label,
                    addr.host
                );
                send_result(state, "NO CARRIER");
            }
        }
    } else {
        // Host isn't an IP literal (and isn't local) — nothing to route to.
        send_result(state, "NO CARRIER");
    }
}

/// Bridge the calling port to another *local* port on this gateway.
///
/// A **console-mode** target connects directly (leased-line): we request a
/// bridge duplex from the target's console manager and pump the caller's
/// UART through it, so the two attached devices talk transparently.  A
/// **modem-mode** target rings and answers per its own AT rules
/// (`bridge_local_modem_peer` → `request_peer_call`), then bridges the same
/// way.
fn connect_local_peer(state: &mut ModemState, target: SerialPortId) {
    let cfg = config::get_config();
    let tp = cfg.port(target);
    if !tp.enabled || tp.port.is_empty() {
        send_result(state, "NO CARRIER");
        return;
    }
    if tp.mode == "kermit" {
        // A Kermit-server port only ever serves on its own wire — it
        // doesn't answer a peer-dial ring, so a call to it can't be
        // bridged.  Fail fast instead of waiting out the ring timeout.
        glog!(
            "Serial modem (Port {}): peer-dial target Port {} is a Kermit server (not dialable)",
            state.port_id.label(),
            target.label()
        );
        send_result(state, "NO CARRIER");
        return;
    }
    if tp.mode == "console" {
        // On a slave, a console port is dedicated to the master — it runs the
        // registration loop (`console_slave_register_tick`), not the local
        // console bridge — so nothing services a `request_console_bridge`, and
        // dialing it would wedge this serial thread forever on the oneshot
        // (§9 #13).  Fail fast via the same predicate the Serial Gateway
        // picker uses to exclude it.
        if console_relayed_to_master(&cfg, target) {
            glog!(
                "Serial modem (Port {}): peer-dial target Port {} is a console relayed to the master (not locally dialable)",
                state.port_id.label(),
                target.label()
            );
            send_result(state, "NO CARRIER");
            return;
        }
        bridge_local_console_peer(state, target);
    } else {
        bridge_local_modem_peer(state, target);
    }
}

/// Place a peer-dial call to a local **modem-mode** target and, on answer,
/// bridge this UART to the target's through the duplex.  `BUSY` / `NO
/// ANSWER` / `NO CARRIER` follow the caller's ATX result-code level.
fn bridge_local_modem_peer(state: &mut ModemState, target: SerialPortId) {
    // Wait bounded by the caller's S7 (wait-for-answer); S7=0 → 1 s, and
    // clamped to MAX_CONNECT_TIMEOUT like dial_tcp so a large S7 can't pin
    // the caller's serial thread (and its config-restart responsiveness) for
    // up to 255 s while the peer rings.
    let answer_wait =
        Duration::from_secs((state.s_regs[7].max(1)) as u64).min(MAX_CONNECT_TIMEOUT);
    // Race the ring against a shutdown/restart poll (M-5).  `request_peer_call`
    // isn't itself abort-aware, so without this the caller's serial thread
    // parks in `block_on` for up to `answer_wait` (≤ MAX_CONNECT_TIMEOUT)
    // while the peer rings, delaying a config-restart or shutdown `join` by
    // that long.  On abort the select drops the ring future, whose
    // PeerSlotGuard reclaims the placed call; we report NO CARRIER to the
    // caller (the dial was cut short).  Mirrors `modem_slave_announce_tick`.
    let ring = race_dial(state, request_peer_call(target, answer_wait));
    match ring {
        None => {
            send_result(state, "NO CARRIER");
        }
        Some(Ok(caller_end)) => bridge_duplex_online(state, caller_end),
        Some(Err(o)) => send_peer_outcome_result(state, o),
    }
}

/// Take this modem session online, bridged to `bridge` — a duplex whose far
/// end is pumped by the answering local port, a local console manager, or a
/// remote (relayed) port.  Emits `CONNECT`, asserts carrier, pumps the UART,
/// and on a `+++` escape preserves the duplex in `active_connection` so `ATO`
/// resumes (matching `dial_ethernet_gateway`); a disconnect drops carrier and
/// emits `NO CARRIER`.  Shared by every local/remote peer bridge.
fn bridge_duplex_online(state: &mut ModemState, bridge: tokio::io::DuplexStream) {
    send_result(state, "CONNECT");
    set_mode(state, ModemMode::Online);
    apply_carrier(state, true);
    let (mut read, mut write) = tokio::io::split(bridge);
    let exit = online_mode_duplex(state, &mut read, &mut write, false);
    set_mode(state, ModemMode::Command);
    match exit {
        OnlineExit::Escaped => {
            state.active_connection = Some(ActiveConnection::Duplex {
                read: Box::new(read),
                write: Box::new(write),
            });
            send_result(state, "OK");
        }
        OnlineExit::Disconnected => {
            apply_carrier(state, false);
            send_result(state, "NO CARRIER");
        }
    }
}

/// Bridge the caller to a local **console-mode** port by borrowing the same
/// duplex the Serial Gateway menu uses (`request_console_bridge`).  The
/// target's console manager pumps its UART against the far end; we pump the
/// caller's UART against this end, so the devices are transparently joined.
fn bridge_local_console_peer(state: &mut ModemState, target: SerialPortId) {
    // Race the bridge request against a shutdown/restart poll (M-5), like
    // `bridge_local_modem_peer`.  `request_console_bridge` awaits a oneshot
    // with no timeout, so without this a target whose manager never services
    // the request (e.g. it changed mode, or a future misconfiguration) would
    // pin this serial thread in `block_on` and defeat config-restart/shutdown.
    // Cancelling the request is safe — its `ConsoleSlotGuard` reclaims the
    // slot on drop.  The slave-console wedge is already prevented up-front in
    // `connect_local_peer`; this bounds every other path.
    let outcome = race_dial(state, request_console_bridge(target));
    let bridge = match outcome {
        Some(Ok(d)) => d,
        Some(Err(e)) => {
            // Target busy, wrong mode, or no device — looks like a failed
            // call to the caller; detail is in the log.
            glog!(
                "Serial modem (Port {}): peer-dial to Port {} refused: {}",
                state.port_id.label(),
                target.label(),
                e
            );
            send_result(state, "NO CARRIER");
            return;
        }
        None => {
            // Shutdown/restart cut the dial short.
            send_result(state, "NO CARRIER");
            return;
        }
    };
    bridge_duplex_online(state, bridge);
}

/// Slave-mode bridge: connect to the master over SSH, request the relay
/// channel for `target`, and pump the local UART's data phase through it
/// (§4.1).  Connect-per-call — the connection is opened when the device
/// connects and torn down when the call ends.
///
/// `+++`/ATO resume **is** preserved across a relay call: on a `+++`
/// escape the SSH session handle is kept alive in
/// `ActiveConnection::Relay`, so ATO resumes the same call rather than
/// redialing.  Caveat for a `RelayTarget::Menu` call: the master's relay
/// session is parked in a read and is still subject to the master's
/// `idle_timeout_secs`, so an ATO issued after the master session has
/// idled out returns NO CARRIER (the device can simply redial).  An
/// onward `RelayTarget::Dial` has no such timeout (it rides
/// `relay::bridge_until_either_closes`).  A clean hangup or master-side
/// disconnect yields NO CARRIER.
fn dial_master_relay(
    state: &mut ModemState,
    target: crate::relay::RelayTarget,
    cfg: &config::Config,
) {
    if cfg.slave_master_host.is_empty() {
        glog!("Relay (slave): no master host configured; refusing dial");
        explain_master_failure(state, master_failure_reason(None, false));
        send_result(state, "NO CARRIER");
        return;
    }
    let to_menu = matches!(target, crate::relay::RelayTarget::Menu);

    // Only a dial to an outside host is a BBS; the master's menu and a
    // serial peer are pipes -- see `online_mode_duplex`.
    let dials_a_host = matches!(target, crate::relay::RelayTarget::Dial { .. });
    let host = cfg.slave_master_host.clone();
    let port = cfg.slave_master_port;
    let user = cfg.slave_master_username.clone();
    let pass = cfg.slave_master_password.clone();
    let port_label = state.port_id.label();

    // Raced against a restart, for the reason `handle_peer_dial` gives for
    // `claim_remote_peer`: this runs `block_on` on the blocking serial thread,
    // and `connect_relay_exec`'s budget for a Dial/Peer target is the connect
    // timeout plus whatever the hello wait exceeds the default by -- 50 s once
    // the crossbar's answer byte pushed `RELAY_HELLO_TIMEOUT_DIALING` out.  A
    // far device that never picks up would otherwise hold the thread for all
    // of it, and a Save-and-Restart in that window waits it out.
    let connected = race_dial(
        state,
        crate::relay::connect_master_relay(&host, port, &user, &pass, &target, port_label),
    );
    let Some(connected) = connected else {
        // Cut short by the restart, not refused by the far end.
        send_result(state, "NO CARRIER");
        return;
    };
    let relay = match connected {
        Ok(r) => r,
        Err(e) => {
            glog!("Relay (slave) Port {}: {}", port_label, e);
            explain_master_failure(state, master_failure_reason(Some(&e), to_menu));
            send_result(state, "NO CARRIER");
            return;
        }
    };

    send_result(state, "CONNECT");
    set_mode(state, ModemMode::Online);
    apply_carrier(state, true); // assert carrier for the duration of the call

    let crate::relay::MasterRelay { _session, stream } = relay;
    let (mut relay_read, mut relay_write) = tokio::io::split(stream);
    let exit = online_mode_duplex(state, &mut relay_read, &mut relay_write, dials_a_host);

    set_mode(state, ModemMode::Command);
    match exit {
        OnlineExit::Escaped => {
            // Preserve the SSH connection across the +++ escape so ATO can
            // resume the call (the master session is just parked reading
            // the idle channel).  Do NOT shut the write half here.
            state.active_connection = Some(ActiveConnection::Relay {
                _session,
                read: relay_read,
                write: relay_write,
                dials_a_host,
            });
            send_result(state, "OK");
        }
        OnlineExit::Disconnected => {
            apply_carrier(state, false);
            send_result(state, "NO CARRIER");
            // Shut down the write half (so the master sees end-of-call) and
            // drop the russh objects in the runtime — dropping them on the
            // bare serial thread panics ("no reactor running").
            relay_teardown(&state.handle, _session, relay_read, relay_write);
        }
    }
}

/// Returns true if the dial string looks like a phone number rather than a
/// hostname.  Phone numbers contain only digits, dashes, spaces, parentheses,
/// and the leading `+` for international format.  Dots are excluded so that
/// IP addresses (e.g. `192.168.1.1`) and hostnames are not mistaken for
/// phone numbers.
pub(crate) fn is_phone_number(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    // Must contain at least one digit
    let has_digit = s.chars().any(|c| c.is_ascii_digit());
    // Must contain only phone-number characters (no dots or colons).
    // `*` and `#` are valid DTMF tones for PBX extensions.
    let all_phone = s.chars().all(|c| {
        c.is_ascii_digit()
            || c == '-'
            || c == ' '
            || c == '('
            || c == ')'
            || c == '+'
            || c == '*'
            || c == '#'
    });
    has_digit && all_phone
}

/// Headroom for what a dialled-in caller types, in the other direction.
///
/// **This one is deliberately generous, and must not be sized like the output
/// buffer.** The serial thread writes inbound bytes with a *five-second
/// timeout* and treats expiry as a dead call — `OnlineExit::Disconnected`,
/// carrier dropped, `NO CARRIER` (see `online_mode_duplex`). The session does
/// not read while it is painting, so type-ahead, a pasted command or an upload
/// arriving during a screen paint has to fit here or the call is torn down
/// mid-use.
///
/// Sizing both directions from wire time — which `tokio::io::duplex` forces,
/// since its argument caps each — would have made that *easier* the slower the
/// line, the same trap as the backlog it was fixing.
const SESSION_INPUT_BUFSIZE: usize = 65536;

/// How much session output may be in flight to a dialled-in caller.
///
/// **A backlog is measured in seconds, not bytes.** Whatever sits in this
/// buffer is output the caller has not seen yet, so its size is how far behind
/// the guest's *present* their screen is allowed to fall -- and anything they
/// type is answered from that present, not from what they are reading. One
/// second is short enough that a break, a prompt or a `^C` looks immediate, and
/// long enough that the writer is not woken for every character.
///
/// The floor keeps a very slow line from thrashing the writer a byte at a time;
/// the ceiling stops a fast one from re-creating the original stall. Both are
/// bounds on the same quantity, which is why this is not a byte count.
///
/// **Output only.** See `SESSION_INPUT_BUFSIZE` for why the inbound direction
/// cannot share this number.
fn session_output_bufsize(baud: u32) -> usize {
    // 8N1 is ten bits on the wire per byte, start and stop included.
    let bytes_per_sec = (baud.max(50) / 10) as usize;
    bytes_per_sec.clamp(64, 4096)
}

/// The two in-memory pipes between a dialled-in caller and its menu session.
///
/// **Two pipes, not one:** `duplex(n)` caps both directions at `n`, and these
/// want opposite things -- caller to session (keys, a paste, an upload) wants
/// headroom (`SESSION_INPUT_BUFSIZE`), session to caller is backlog the caller
/// has not seen and is kept small (`session_output_bufsize`).  Each is a
/// `duplex` used in one direction only.
///
/// **And `duplex`, not `simplex`.**  The halves of a `simplex` pipe share one
/// buffer and dropping either closes nothing -- so when the modem hung up, the
/// session never saw end-of-file or a broken pipe: it waited out the idle
/// timeout (15 minutes by default), with any add-on it was running still
/// alive and counted as in use.  A dropped `DuplexStream` closes its peer, so
/// a hang-up now ends the session at once.  Measured on a C64 in VICE: after
/// NO CARRIER, the flood add-on was still running minutes later.
struct SessionPipes {
    session_read: tokio::io::DuplexStream,
    session_write: tokio::io::DuplexStream,
    wire_read: tokio::io::DuplexStream,
    wire_write: tokio::io::DuplexStream,
}

impl SessionPipes {
    fn new(input: usize, output: usize) -> Self {
        let (wire_write, session_read) = tokio::io::duplex(input);
        let (session_write, wire_read) = tokio::io::duplex(output);
        SessionPipes { session_read, session_write, wire_read, wire_write }
    }
}

/// Dial into the local Ethernet Gateway menu via an in-memory duplex bridge.
fn dial_ethernet_gateway(state: &mut ModemState) {
    send_result(state, "CONNECT");
    set_mode(state, ModemMode::Online);
    apply_carrier(state, true); // assert carrier for the duration of the call

    // Create a duplex pair: one end for TelnetSession, the other for this thread.
    //
    // **Sized in wire time, not in bytes.** This buffer used to be a flat
    // 64 KB, "to handle slow baud rates without data loss" -- but a buffer
    // cannot lose data on this side, and a large one at a slow baud rate buys
    // *latency* instead: 65536 bytes is 68 seconds of 9600-baud wire, and
    // thirty-six minutes at 300.
    //
    // That is not a throughput question, it is a control question. A booted
    // guest runs at emulated-CPU speed, so a `PRINT` loop fills the whole
    // buffer at once and the caller is then watching output the guest produced
    // a minute ago. Press CTRL-C and the guest breaks *immediately* -- and the
    // screen keeps pouring for another minute, so it reads as a dead key.
    // Reported from an SC126, and the reason a whole investigation went hunting
    // for a lost keystroke that had never been lost: the break was in the
    // backlog, queued behind everything already committed to the wire.
    // Lowering the baud makes it worse, which is the opposite of the advice
    // that shape of bug attracts.
    // Two pipes, one per direction, each sized for its own job: see
    // `SessionPipes`.
    let SessionPipes { session_read: async_read, session_write: async_write, wire_read, wire_write } =
        SessionPipes::new(SESSION_INPUT_BUFSIZE, session_output_bufsize(state.baud));

    let writer_box = crate::telnet::StallLimit::boxed(async_write);
    let writer_arc: crate::telnet::SharedWriter =
        Arc::new(tokio::sync::Mutex::new(writer_box));

    let shutdown = state.shutdown.clone();
    let restart = state.restart.clone();
    let port_id = state.port_id;

    // Spawn TelnetSession on the tokio runtime.
    let writer_for_task = writer_arc.clone();
    let dialled = state.dialled.clone();
    state.handle.spawn(async move {
        // Serial sessions don't auth, so this lockout map is
        // intentionally empty and unshared — nothing to count.
        let lockouts: crate::telnet::LockoutMap = std::sync::Arc::new(
            std::sync::Mutex::new(std::collections::HashMap::new()),
        );
        let mut session = crate::telnet::TelnetSession::new_serial(
            port_id,
            Box::new(async_read),
            writer_for_task.clone(),
            shutdown,
            restart,
            lockouts,
            // Held by the modem, not made here: a re-dial must not buy a
            // fresh allowance of guesses at the host password.
            dialled,
        );
        if let Err(e) = session.run().await {
            // A hangup closes our end, so the next write fails -- that is how
            // this session normally ends.  See `is_normal_disconnect`.
            if !crate::telnet::is_normal_disconnect(&e) {
                glog!("Serial modem: session error: {}", e);
            }
        }
        let mut w = writer_for_task.lock().await;
        let _ = w.shutdown().await;
    });

    // Bridge serial port <-> session on this thread.  The halves come from two
    // separately sized pipes, so this reads the paced output side and writes the
    // roomy input side.
    let mut wire_read = wire_read;
    let mut wire_write = wire_write;
    let exit = online_mode_duplex(state, &mut wire_read, &mut wire_write, false);

    set_mode(state, ModemMode::Command);
    match exit {
        OnlineExit::Escaped => {
            state.active_connection = Some(ActiveConnection::Duplex {
                read: Box::new(wire_read),
                write: Box::new(wire_write),
            });
            send_result(state, "OK");
        }
        OnlineExit::Disconnected => {
            apply_carrier(state, false);
            send_result(state, "NO CARRIER");
        }
    }
}

/// Dial directly into Kermit server mode via an in-memory duplex bridge.
///
/// Behaves on the wire exactly like dialing a real Kermit server (e.g. a
/// remote `kermit -j host` left in `server` mode): no banner, no menu,
/// no prompt — the bridge sits silently waiting for the caller's first
/// Kermit packet.  The local CONNECT/NO CARRIER messages are emitted by
/// the modem emulator and never reach the wire, so a remote Kermit
/// client can't distinguish us from a real server.
///
/// Bypasses the telnet menu's auth gate by design.  Caller has already
/// verified `config.allow_atdt_kermit == true` before reaching here.
fn dial_kermit_server(state: &mut ModemState) {
    send_result(state, "CONNECT");
    set_mode(state, ModemMode::Online);
    apply_carrier(state, true); // assert carrier for the duration of the call

    let (async_stream, serial_stream) = tokio::io::duplex(65536);
    let (mut async_read, mut async_write) = tokio::io::split(async_stream);

    let shutdown = state.shutdown.clone();
    let port_id = state.port_id;
    let cfg = config::get_config();
    let verbose = cfg.verbose;
    let target_dir = std::path::PathBuf::from(&cfg.transfer_dir);
    if let Err(e) = std::fs::create_dir_all(&target_dir) {
        glog!("ATDT KERMIT: cannot create transfer dir {:?}: {}", target_dir, e);
    }

    // Spawn kermit_server on the tokio runtime.  When it returns
    // (Finish/BYE/idle-timeout/E-packet) the duplex stream EOFs, which
    // propagates as `OnlineExit::Disconnected` in the bridge below and
    // we emit NO CARRIER.  Idle-timeout enforcement comes from the
    // standard `kermit_idle_timeout` config — same as the telnet
    // F→K entry path.
    state.handle.spawn(async move {
        // is_tcp = false: no telnet IAC escaping on a serial bridge.
        // is_petscii = false: serial sessions don't terminal-detect;
        // Kermit packets are protocol bytes, terminal type is irrelevant.
        // The on_file hook commits each uploaded file to disk — the
        // receiver only buffers in memory, so without it a `put` from the
        // dialing client would be silently discarded.
        let result = crate::kermit::kermit_server_with_outcome(
            &mut async_read,
            &mut async_write,
            false,
            false,
            verbose,
            |rx| commit_kermit_upload(port_id.label(), &target_dir, rx),
        )
        .await;
        if let Err(e) = result {
            glog!("ATDT KERMIT: server error: {}", e);
        }
        // Closing the writer half EOFs the bridge so the serial side
        // sees Disconnected and reports NO CARRIER.
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut async_write).await;
        // shutdown reference kept alive for the task lifetime; future
        // versions could check it inside the server loop, but
        // `kermit_server_with_outcome` already honors the gateway's
        // global shutdown via reads timing out and returning errors.
        let _ = shutdown;
    });

    let (mut duplex_read, mut duplex_write) =
        tokio::io::split(serial_stream);
    let exit = online_mode_duplex(state, &mut duplex_read, &mut duplex_write, false);

    set_mode(state, ModemMode::Command);
    match exit {
        OnlineExit::Escaped => {
            // User hit +++ to escape back to command mode mid-session.
            // Preserve the duplex so ATO can resume — same as
            // dial_ethernet_gateway.  Note that the spawned Kermit
            // server keeps reading on its half; ATO reattaches and
            // packets flow again.
            state.active_connection = Some(ActiveConnection::Duplex {
                read: Box::new(duplex_read),
                write: Box::new(duplex_write),
            });
            send_result(state, "OK");
        }
        OnlineExit::Disconnected => {
            apply_carrier(state, false);
            send_result(state, "NO CARRIER");
        }
    }
}

/// Dial a remote telnet host via blocking TCP.
fn dial_tcp(state: &mut ModemState, host: &str, port: u16) {
    // For the log, in the form a person would type it.  Resolution takes the
    // pair, not this string: an IPv6 host arrives unbracketed (see
    // `dial_host_port`), and `::1:23` is not an address.
    let addr_str = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let label = state.port_id.label();

    // Resolve ALL candidate addresses, not just the first.  A name can
    // resolve to several A/AAAA records (or both an IPv4 and an IPv6
    // address); connecting to only the first strands the dial whenever
    // that one address is dead or unreachable from this host — e.g. an
    // IPv6 record on a network with no working IPv6 route — even though
    // a perfectly good address sits later in the list.  The shell
    // `telnet`/`nc` clients try every address, which is why they
    // "just work" where this dial used to fail.
    // Raced like the connect below: a slow resolver must not hold the thread
    // past a key, a restart or a shutdown.
    let name = host.to_string();
    let lookup = async move {
        tokio::net::lookup_host((name.as_str(), port)).await.map(|it| it.collect::<Vec<_>>())
    };
    let Some(looked_up) = race_dial(state, lookup) else {
        send_result(state, "NO CARRIER");
        return;
    };
    let addrs: Vec<std::net::SocketAddr> = match looked_up {
        Ok(found) => found,
        Err(e) => {
            glog!(
                "Serial modem (Port {}): dial {} — DNS resolution failed: {}",
                label, addr_str, e
            );
            send_result(state, "NO CARRIER");
            return;
        }
    };
    if addrs.is_empty() {
        glog!(
            "Serial modem (Port {}): dial {} — name resolved to no addresses",
            label, addr_str
        );
        send_result(state, "NO CARRIER");
        return;
    }

    // S7 controls the carrier-wait timeout, applied per address attempt.
    // Capped at MAX_CONNECT_TIMEOUT so a mistyped S7 can't tie up the
    // serial thread for minutes.
    let mut s7_timeout = Duration::from_secs(state.s_regs[7] as u64);
    if s7_timeout.is_zero() {
        s7_timeout = Duration::from_secs(1);
    }
    if s7_timeout > MAX_CONNECT_TIMEOUT {
        s7_timeout = MAX_CONNECT_TIMEOUT;
    }

    // Try each resolved address in turn; the first to connect wins.
    let mut connected: Option<std::net::TcpStream> = None;
    let mut last_err: Option<std::io::Error> = None;
    for addr in &addrs {
        // Connect asynchronously, RACED against a keypress (see `race_dial`)
        // and a shutdown/restart poll, on
        // the serial thread's runtime handle.  The blocking
        // `connect_timeout` this replaces was blind to shutdown for the whole
        // S7 window (up to 60 s per address): if a config-restart dropped the
        // runtime during that window, this (detached) thread's next
        // `block_on` would panic on the dropped runtime.  `wait_for_serial_
        // abort` resolves within 100 ms of either flag, so the dial aborts
        // promptly and the thread exits cleanly — which lets `main` join it
        // BEFORE dropping the runtime (the airtight half of the fix).  The
        // socket is handed to the synchronous online phase as a blocking std
        // stream, so nothing downstream changes.
        let addr = *addr;
        // The conversion stays inside the race, on the runtime, where the
        // socket was registered.
        let connect = async move {
            match tokio::time::timeout(s7_timeout, tokio::net::TcpStream::connect(addr)).await {
                // Deregister from the reactor and restore blocking mode
                // (tokio sockets are non-blocking) for online_mode_tcp.
                Ok(Ok(tcp)) => match tcp.into_std() {
                    Ok(s) => s.set_nonblocking(false).map(|_| s),
                    Err(e) => Err(e),
                },
                Ok(Err(e)) => Err(e),
                Err(_elapsed) => {
                    Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out"))
                }
            }
        };
        let outcome: Option<std::io::Result<std::net::TcpStream>> = race_dial(state, connect);
        match outcome {
            None => {
                // A key, or a shutdown/restart, abandoned the dial mid-connect.
                send_result(state, "NO CARRIER");
                return;
            }
            Some(Ok(s)) => {
                if modem_trace_enabled() {
                    glog!(
                        "Serial modem (Port {}): dial {} connected via {}",
                        label, addr_str, addr
                    );
                }
                connected = Some(s);
                break;
            }
            Some(Err(e)) => {
                if modem_trace_enabled() {
                    glog!(
                        "Serial modem (Port {}): dial {} — connect to {} failed: {}",
                        label, addr_str, addr, e
                    );
                }
                last_err = Some(e);
            }
        }
    }
    let mut stream = match connected {
        Some(s) => s,
        None => {
            let detail = last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no addresses reachable".to_string());
            glog!(
                "Serial modem (Port {}): dial {} failed: {}",
                label, addr_str, detail
            );
            send_result(state, "NO CARRIER");
            return;
        }
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(SERIAL_READ_TIMEOUT));
    // Bound writes too: without this, a remote host that stops reading
    // (its receive window fills) parks online_mode_tcp's write_all forever,
    // making the loop's shutdown/restart checks unreachable.  5 s matches
    // the duplex path's write timeout; an expiry is treated as a dropped
    // carrier (NO CARRIER), same as the duplex bridge.
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    send_result(state, "CONNECT");
    set_mode(state, ModemMode::Online);
    apply_carrier(state, true); // assert carrier for the duration of the call

    let exit = online_mode_tcp(state, &mut stream);

    set_mode(state, ModemMode::Command);
    match exit {
        OnlineExit::Escaped => {
            state.active_connection = Some(ActiveConnection::Tcp(stream));
            send_result(state, "OK");
        }
        OnlineExit::Disconnected => {
            apply_carrier(state, false);
            send_result(state, "NO CARRIER");
        }
    }
}

// ─── Online mode (data passthrough) ────────────────────────

/// Bridge the blocking UART's data phase to an async byte stream until
/// the call ends: `Escaped` on `+++`, `Disconnected` on carrier loss, an I/O
/// error, EOF or shutdown.  `Handle::block_on` drives the async side, which
/// is safe because the serial thread is a `std::thread`, not a tokio task.
///
/// Generic over the async halves, so every call that is not a direct TCP
/// dial runs through this one loop: the in-process dials
/// (`dial_ethernet_gateway`, `dial_kermit_server`), a slave's outward relay to
/// its master (`dial_master_relay`, see `crate::relay`), a peer bridge
/// (`bridge_duplex_online`, `process_peer_ring`), and `ATO` resuming any of
/// them (`handle_return_online`).
///
/// Only `AsyncRead`/`AsyncWrite` are required, so a `DuplexStream` half, a
/// TCP socket half, or an SSH channel half all satisfy the bounds.
///
/// `dials_a_host` is true only for a slave's relayed `ATDT <host>`: the one
/// call through here whose far end is a BBS, and so the one that applies
/// `AT+PETSCII` exactly as `online_mode_tcp` does.  Every other caller -- the
/// gateway's own menu (it handles PETSCII itself), the Kermit server, a
/// serial-to-serial peer relay -- is a pipe and must stay raw.  Read with the
/// live `state.petscii_translate`, so a change made between `+++` and `ATO`
/// takes effect, as it does on the direct path.
fn online_mode_duplex<R, W>(
    state: &mut ModemState,
    duplex_read: &mut R,
    duplex_write: &mut W,
    dials_a_host: bool,
) -> OnlineExit
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;

    let mut serial_buf = [0u8; 256];
    let mut duplex_buf = [0u8; 4096];
    let mut link = PetsciiLink::new();

    state.prev_cmd_byte = 0;
    state.escape.reset(Instant::now());

    let restart_flag = &SERIAL_RESTART[state.port_id.index()];
    loop {
        if state.shutdown.load(Ordering::SeqCst)
            || restart_flag.load(Ordering::SeqCst)
        {
            return OnlineExit::Disconnected;
        }

        // Serial → duplex
        let from_wire = state.pending_input.is_empty();
        match read_port(state, &mut serial_buf) {
            Ok(0) => return OnlineExit::Disconnected,
            Ok(n) => {
                // The wire-side trace.  `cpmkey WIRE` is logged where the
                // *session* reads, two buffers further on -- the pump's read,
                // then the duplex, then the session -- so a keystroke that
                // produces no WIRE line could be held in any of the three,
                // and an investigation was sent to the wrong layer by exactly
                // that ambiguity.  This line says whether the byte reached
                // the gateway at all.
                //
                // `modem_trace_enabled` rather than the config key directly:
                // it is this module's one gate and it also honours
                // EGATEWAY_GATEWAY_DEBUG, which is how the flag gets armed on
                // a running machine without editing its config.  Reading it
                // per call instead would leave a session that started before
                // the toggle silently untraceable -- which reads as "the byte
                // never arrived", the very wrong answer this exists to stop.
                if from_wire && modem_trace_enabled() {
                    if wire_trace_worth_logging(n) {
                        glog!("cpmkey PORT {} bytes: {}", n, wire_preview(&serial_buf[..n]));
                    } else {
                        glog!("cpmkey PORT {} bytes (bulk)", n);
                    }
                }
                let Some(mut forward) = escape_before_read(state, &serial_buf[..n]) else {
                    return OnlineExit::Escaped;
                };
                process_online_bytes(state, &serial_buf[..n], &mut forward);
                if dials_a_host && state.petscii_translate {
                    forward = link.for_host(&forward);
                }
                if !forward.is_empty() {
                    let result = state.handle.block_on(async {
                        tokio::time::timeout(
                            Duration::from_secs(5),
                            duplex_write.write_all(&forward),
                        )
                        .await
                    });
                    match result {
                        Ok(Ok(())) => {}
                        _ => return OnlineExit::Disconnected,
                    }
                }
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => return OnlineExit::Disconnected,
        }

        // Duplex → serial.
        //
        // **This does NOT write in chunks, and that is deliberate -- do not
        // "fix" it.**  The comment here used to promise chunking, which the
        // code has never done; the responsiveness it was promising comes from
        // the pipe being sized in wire time instead, so there is little in
        // flight to write (`session_output_bufsize`: 240 bytes at 2400 baud).
        //
        // A chunked version was written and reverted the same evening
        // (`fb08dd0`, reverted by `6560925`, whose message records no reason).
        // Ricky's, 2026-09-19: it did not fix the unresponsiveness it was
        // written for, **and** it was worse for the operator -- with the write
        // cut into timed slices, text no longer ran smoothly across the
        // screen.  A paced write is visible.  So this is a road already taken:
        // it lost on both counts, and the lying comment is what invited it to
        // be taken again.
        let burst = match take_parked(state, &mut duplex_buf) {
            Some(len) => DuplexBurst { len, closed: false },
            None => state.handle.block_on(read_duplex_burst(
                duplex_read,
                &mut duplex_buf,
                Duration::from_millis(10),
            )),
        };
        if burst.len > 0 {
            let n = burst.len;
            let translated;
            let out: &[u8] = if dials_a_host && state.petscii_translate {
                translated = link.for_device(&duplex_buf[..n]);
                &translated
            } else {
                &duplex_buf[..n]
            };
            if !out.is_empty() && write_to_device(state, out, None).is_err() {
                return OnlineExit::Disconnected;
            }
            let _ = state.port.flush();
        }
        if burst.closed {
            return OnlineExit::Disconnected;
        }

        // Check trailing +++ guard time, and release a `+` or two that it
        // turned out were data.
        match poll_plus_escape(state) {
            PlusPoll::Idle => {}
            PlusPoll::Escape => return OnlineExit::Escaped,
            PlusPoll::Release(mut held) => {
                if dials_a_host && state.petscii_translate {
                    held = link.for_host(&held);
                }
                if !held.is_empty() {
                    let result = state.handle.block_on(async {
                        tokio::time::timeout(Duration::from_secs(5), duplex_write.write_all(&held))
                            .await
                    });
                    if !matches!(result, Ok(Ok(()))) {
                        return OnlineExit::Disconnected;
                    }
                }
            }
        }
    }
}

/// What one pass of [`online_mode_duplex`] took from the duplex side.
#[derive(Debug, Clone, Copy, PartialEq)]
struct DuplexBurst {
    /// Bytes now at the front of the buffer (0 = nothing arrived).
    len: usize,
    /// The far end closed or failed; write `len` bytes, then hang up.
    closed: bool,
}

/// Take everything the duplex side already holds, up to `buf.len()`, waiting
/// at most `first_wait` for the first of it.
///
/// **Why it drains instead of reading once.**  A slave's relay is a russh
/// `ChannelStream`, and one read of that returns ONE SSH data message, not
/// the backlog.  The master forwards each read from the far host as its own
/// message, and a SIMH DZ11 line hands over its output a few bytes at a time
/// (measured 2026-11-27 on the PiDP-11: 695 bytes of `HELP` in 101 segments,
/// 7 bytes on average).  The online loop's other half blocks up to
/// `SERIAL_READ_TIMEOUT` (100 ms) on the serial port while the device is only
/// listening, so one message per pass capped a relayed call at about ten
/// messages a second -- a 9600-baud Altair received the PDP-11 at roughly 300
/// baud while the same host over plain telnet ran at full speed.  The direct
/// TCP loop never had this: a socket read returns everything waiting.
///
/// The extra reads never wait (zero timeout): only bytes already delivered
/// are taken, so this adds no delay and no pacing -- it is the same single
/// write per pass the loop always made, just no longer one message long.
/// The buffer bounds it, as it bounds the direct TCP loop's write.
async fn read_duplex_burst<R>(reader: &mut R, buf: &mut [u8], first_wait: Duration) -> DuplexBurst
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut len = match tokio::time::timeout(first_wait, reader.read(buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) => return DuplexBurst { len: 0, closed: true },
        Ok(Ok(n)) => n,
        Err(_) => return DuplexBurst { len: 0, closed: false },
    };
    while len < buf.len() {
        match tokio::time::timeout(Duration::ZERO, reader.read(&mut buf[len..])).await {
            Ok(Ok(0)) | Ok(Err(_)) => return DuplexBurst { len, closed: true },
            Ok(Ok(n)) => len += n,
            Err(_) => break, // nothing more delivered yet
        }
    }
    DuplexBurst { len, closed: false }
}

/// The `AT+PETSCII=1` translation for one dialled call, both directions.
///
/// **One object for both online loops**, so a C64 dialling a BBS gets the
/// same translation whether the gateway dials it directly (`online_mode_tcp`)
/// or a slave relays the dial through its master (`online_mode_duplex`).  The
/// relayed path had none at all: a C64 behind a slave lost colour, cursor
/// control and its cursor keys where the same C64 on a standalone gateway
/// had them.  The translation happens at the C64's own gateway, from that
/// port's setting; the master is a raw pipe either way.
///
/// The state lives across reads: a CSI sequence or a UTF-8 smart quote split
/// across packets still decodes.
struct PetsciiLink {
    ansi: crate::petscii::AnsiToPetscii,
    text: crate::petscii::PetsciiText,
}

impl PetsciiLink {
    fn new() -> Self {
        PetsciiLink { ansi: crate::petscii::AnsiToPetscii::new(), text: crate::petscii::PetsciiText::default() }
    }

    /// C64 keystrokes on their way to an ASCII host.  A cursor key is one
    /// PETSCII byte and becomes a three-byte ANSI sequence, so this cannot be
    /// done in place.  CRSR DOWN is 0x11 -- XON -- and forwarding it raw told
    /// a host with software flow control to resume sending.  The back-arrow
    /// becomes ESC: a C64 user's ESC key should mean ESC at the host as much
    /// as it does through the Telnet Gateway.  Online mode leaves with `+++`,
    /// not with a key pair, so nothing else claims the byte -- the cost is
    /// only that an underscore can no longer be typed.
    fn for_host(&self, forward: &[u8]) -> Vec<u8> {
        let mut mapped = Vec::with_capacity(forward.len());
        for &b in forward {
            match crate::petscii::key_to_ansi_host(b) {
                Some(seq) => mapped.extend_from_slice(seq),
                None => mapped.push(translate_petscii_to_ascii_byte(b)),
            }
        }
        mapped
    }

    /// A host's ASCII/ANSI on its way to the C64.  Text goes through
    /// `PetsciiText` (the punctuation folder and the case swap); the escape
    /// translator's own PETSCII control bytes must not, because the folder
    /// drops 0x80..=0x9F -- which is where nine of the sixteen colour codes
    /// live.  Keeping the two apart is why `feed` takes the caller's text
    /// handler rather than doing the mapping itself.
    fn for_device(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut translated = Vec::with_capacity(bytes.len());
        crate::petscii::feed_petscii(&mut self.ansi, &mut self.text, bytes, &mut translated);
        translated
    }
}

/// Map a PETSCII byte from a C64 keyboard into ASCII for transmission
/// to a host that expects ASCII.  Letter banks fold to their ASCII
/// counterparts (PETSCII upper-bank 0x41–0x5A renders as lowercase on
/// a C64 in text mode, so it represents the lowercase the user typed;
/// PETSCII shifted-upper 0xC1–0xDA represents typed uppercase).  The
/// C64 DEL key (0x14) maps to ASCII BS (0x08).  Other bytes pass
/// through, including punctuation and digits which share codepoints.
fn translate_petscii_to_ascii_byte(byte: u8) -> u8 {
    match byte {
        0x41..=0x5A => byte + 32,
        0xC1..=0xDA => byte - 0x80,
        0x14 => 0x08,
        _ => byte,
    }
}

// The ANSI stripper that used to live here is gone: `crate::petscii` now
// *translates* what it can into PETSCII (colour, clear screen, cursor moves)
// and drops only the rest.  Stripping meant a C64 dialling an ASCII BBS got
// no colour and no cleared screen at all, which is what a user reported on
// 2026-09-05.  The two paths that used to hold a copy of that state machine
// each -- here and `telnet/gateway.rs` -- now share one, because the last two
// defects in this area (the BS -> 0x9D mapping, twice) were one rule written
// in two places.



/// A run of bytes off the wire for the pump's trace -- **control bytes named,
/// everything else reduced to a dot.**
///
/// This deliberately renders *less* than `cpm_emu::render_bytes` does for the
/// `cpmkey TX` / `cpmkey WIRE` lines, and the difference is the point rather
/// than drift.
///
/// **It cannot be allowed to record content.** `telnet/io.rs` mutes the
/// session's own trace for the length of a password prompt, because that
/// trace would otherwise write the telnet login, the SSH gateway's remote
/// password and the Groq API key into a log that ships enabled and is served
/// at `/logs`. This line is read *one buffer earlier*, on the raw port, where
/// no mute can reach it -- and on an `ATDT bbs.example:23` call it would be
/// the user's password on someone else's system. A printable byte is
/// therefore never shown, only counted.
///
/// Nothing is lost for the question it exists to answer. "Did the CTRL-C
/// arrive, and when" needs the control bytes and the timing, not the letters
/// around them; the session's `WIRE` line already carries content, muted where
/// it must be.
fn wire_preview(bytes: &[u8]) -> String {
    const MAX: usize = 32;
    let mut out = String::new();
    for &b in bytes.iter().take(MAX) {
        match b {
            0x0D => out.push_str("<CR>"),
            0x0A => out.push_str("<LF>"),
            0x1B => out.push_str("<ESC>"),
            0x7F => out.push_str("<DEL>"),
            // Named, because these are what the trace is for.
            0x00..=0x1F => out.push_str(&format!("<^{}>", (b + 0x40) as char)),
            // Printable and high bytes: present, but never quoted.
            _ => out.push('.'),
        }
    }
    if bytes.len() > MAX {
        out.push_str(&format!(" … (+{} more)", bytes.len() - MAX));
    }
    out
}

/// Whether a pump read is worth a trace line.
///
/// A person types in ones and twos; a file transfer arrives in full buffers.
/// `ATDT KERMIT` and an XMODEM upload both cross this same read, and one line
/// per 256-byte read would flush the whole 2000-line console ring — evicting
/// the keystrokes the trace was added to catch, and doing an unbuffered log
/// write per read on the very thread whose responsiveness is under
/// investigation. So bulk reads are counted, not described.
fn wire_trace_worth_logging(n: usize) -> bool {
    n <= 16
}

/// Online mode for direct TCP connections (ATDT host:port).
/// Returns `Escaped` if the user sent +++, `Disconnected` on I/O error or EOF.
fn online_mode_tcp(state: &mut ModemState, tcp: &mut std::net::TcpStream) -> OnlineExit {
    let mut serial_buf = [0u8; 256];
    let mut tcp_buf = [0u8; 4096];

    state.prev_cmd_byte = 0;
    state.escape.reset(Instant::now());

    // Only consulted when AT+PETSCII=1 is active, but its state has to live
    // across reads regardless -- see `PetsciiLink`.
    let mut link = PetsciiLink::new();

    let restart_flag = &SERIAL_RESTART[state.port_id.index()];
    loop {
        if state.shutdown.load(Ordering::SeqCst)
            || restart_flag.load(Ordering::SeqCst)
        {
            return OnlineExit::Disconnected;
        }

        // Serial → TCP
        let from_wire = state.pending_input.is_empty();
        match read_port(state, &mut serial_buf) {
            Ok(0) => return OnlineExit::Disconnected,
            Ok(n) => {
                // The wire-side trace.  `cpmkey WIRE` is logged where the
                // *session* reads, two buffers further on -- the pump's read,
                // then the duplex, then the session -- so a keystroke that
                // produces no WIRE line could be held in any of the three,
                // and an investigation was sent to the wrong layer by exactly
                // that ambiguity.  This line says whether the byte reached
                // the gateway at all.
                //
                // `modem_trace_enabled` rather than the config key directly:
                // it is this module's one gate and it also honours
                // EGATEWAY_GATEWAY_DEBUG, which is how the flag gets armed on
                // a running machine without editing its config.  Reading it
                // per call instead would leave a session that started before
                // the toggle silently untraceable -- which reads as "the byte
                // never arrived", the very wrong answer this exists to stop.
                if from_wire && modem_trace_enabled() {
                    if wire_trace_worth_logging(n) {
                        glog!("cpmkey PORT {} bytes: {}", n, wire_preview(&serial_buf[..n]));
                    } else {
                        glog!("cpmkey PORT {} bytes (bulk)", n);
                    }
                }
                let Some(mut forward) = escape_before_read(state, &serial_buf[..n]) else {
                    return OnlineExit::Escaped;
                };
                process_online_bytes(state, &serial_buf[..n], &mut forward);
                if state.petscii_translate {
                    forward = link.for_host(&forward);
                }
                if !forward.is_empty() && tcp.write_all(&forward).is_err() {
                    return OnlineExit::Disconnected;
                }
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => return OnlineExit::Disconnected,
        }

        // TCP → serial
        let got = match take_parked(state, &mut tcp_buf) {
            Some(n) => Ok(n),
            None => tcp.read(&mut tcp_buf),
        };
        match got {
            Ok(0) => return OnlineExit::Disconnected,
            Ok(n) => {
                if state.petscii_translate {
                    let translated = link.for_device(&tcp_buf[..n]);
                    if !translated.is_empty() {
                        if write_to_device(state, &translated, None).is_err() {
                            return OnlineExit::Disconnected;
                        }
                        let _ = state.port.flush();
                    }
                } else {
                    if write_to_device(state, &tcp_buf[..n], None).is_err() {
                        return OnlineExit::Disconnected;
                    }
                    let _ = state.port.flush();
                }
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => return OnlineExit::Disconnected,
        }

        // Check trailing +++ guard time, and release a `+` or two that it
        // turned out were data.
        match poll_plus_escape(state) {
            PlusPoll::Idle => {}
            PlusPoll::Escape => return OnlineExit::Escaped,
            PlusPoll::Release(mut held) => {
                if state.petscii_translate {
                    held = link.for_host(&held);
                }
                if !held.is_empty() && tcp.write_all(&held).is_err() {
                    return OnlineExit::Disconnected;
                }
            }
        }
    }
}

// ─── +++ escape detection ──────────────────────────────────

/// Return the escape character from S2.
fn escape_char(state: &ModemState) -> u8 {
    state.s_regs[2]
}

/// Return the escape guard time from S12 (stored as 1/50ths of a second).
fn guard_time(state: &ModemState) -> Duration {
    Duration::from_millis(state.s_regs[12] as u64 * 20)
}

/// Is the modem trace armed?
///
/// One gate for everything this module reports at byte level: the `[esc]`
/// Hayes escape state machine, the result codes, the AT command log and the
/// wire-side `cpmkey PORT` lines.  Named for the modem rather than the escape
/// because its scope grew -- a gate whose name understates what it covers is
/// how the next reader fails to find it.  It honours the same two switches as
/// the SSH/Telnet gateway trace: the `gateway_debug` setting (the "Gateway
/// Debug Trace" toggle in all three UIs) and the `EGATEWAY_GATEWAY_DEBUG`
/// environment variable.
fn modem_trace_enabled() -> bool {
    config::get_gateway_debug()
        || std::env::var_os("EGATEWAY_GATEWAY_DEBUG").is_some_and(|v| !v.is_empty())
}

/// The Hayes `+++` escape detector for one online call.
///
/// Pure and clock-injected -- every method is handed `now` -- so the tests
/// drive the real state machine against supplied times, where they used to
/// drive a copy of the algorithm that this could drift from unseen.  The CP/M
/// emulator's virtual modem keeps its own, simpler detector in `cpm_modem.rs`.
///
/// The sequence is guard time of silence, three escape characters each within
/// guard time of the one before, then guard time of silence.  **Anything
/// short of that is data**, and the held characters are released: when a
/// different byte arrives, when a fourth escape character does, and -- the
/// case that used to be missing -- when guard time passes after one or two of
/// them with no third.  Without that last release a lone `+` typed at a
/// remote's prompt after a pause sat in the gateway until the next keystroke,
/// and if none came it never reached the remote at all.
struct PlusEscape {
    /// When the last byte forwarded as data arrived (the leading guard).
    last_data_time: Instant,
    /// Escape characters held so far (0..=3).
    plus_count: u8,
    /// When the most recent held escape character arrived.
    plus_start: Instant,
}

/// What [`PlusEscape::poll`] decided while the line was idle.
#[derive(Debug, PartialEq)]
enum PlusPoll {
    /// Nothing to do.
    Idle,
    /// Three escape characters and the trailing guard: back to command mode.
    Escape,
    /// One or two escape characters and then guard time with no third: they
    /// were data, and these are the bytes to forward now.
    Release(Vec<u8>),
}

impl PlusEscape {
    fn new(now: Instant) -> Self {
        PlusEscape { last_data_time: now, plus_count: 0, plus_start: now }
    }

    /// Forget any partial sequence and count the line as busy from `now` --
    /// on going online, and on every command-mode byte.
    fn reset(&mut self, now: Instant) {
        self.plus_count = 0;
        self.last_data_time = now;
    }

    /// Process bytes from the serial port.  Bytes to forward to the remote
    /// are appended to `forward`; escape characters that may begin the
    /// sequence are held back.  Per Hayes, `esc > 127` or a zero `guard`
    /// (S2 / S12) disables detection.  `trace` names the port when the modem
    /// trace is armed.
    fn feed(
        &mut self,
        data: &[u8],
        esc: u8,
        guard: Duration,
        now: Instant,
        forward: &mut Vec<u8>,
        trace: Option<&str>,
    ) {
        let escape_enabled = esc <= 127 && !guard.is_zero();
        for &byte in data {
            // One or two held for longer than guard time were data, whatever
            // comes next.  `poll` normally releases them first, but the online
            // loops read before they poll, so a byte arriving just after guard
            // time reaches here first -- and a slow `+` would otherwise
            // continue the run, letting `+`, a pause and `++` escape.
            if (1..3).contains(&self.plus_count) && now.duration_since(self.plus_start) >= guard {
                if let Some(port) = trace {
                    glog!(
                        "[esc] Port {}: {} escape char(s) held past guard time; forwarded to host as data",
                        port,
                        self.plus_count
                    );
                }
                forward.extend(std::iter::repeat_n(esc, self.plus_count as usize));
                self.plus_count = 0;
                self.last_data_time = self.plus_start;
            }
            if escape_enabled && byte == esc {
                if self.plus_count == 0 {
                    // First escape char: only start sequence if guard time (silence) has elapsed
                    let silence = now.duration_since(self.last_data_time);
                    if silence >= guard {
                        self.plus_count = 1;
                        self.plus_start = now;
                        if let Some(port) = trace {
                            glog!(
                                "[esc] Port {}: escape char #1 accepted ({}ms silence before)",
                                port,
                                silence.as_millis()
                            );
                        }
                        continue; // hold this byte
                    }
                    // Guard time not met — forward normally
                    if let Some(port) = trace {
                        glog!(
                            "[esc] Port {}: escape char ignored — only {}ms silence before it (need {}ms); forwarded as data",
                            port,
                            silence.as_millis(),
                            guard.as_millis()
                        );
                    }
                } else if self.plus_count < 3 {
                    self.plus_count += 1;
                    // The time of the most recent one: `poll` measures both
                    // the trailing guard and the give-up from it.
                    self.plus_start = now;
                    if let Some(port) = trace {
                        glog!("[esc] Port {}: escape char #{} accepted", port, self.plus_count);
                    }
                    continue; // hold this byte
                }
                // plus_count == 3 and another escape char arrived — that's 4, not an escape.
                // Fall through to flush and forward.
            }

            // Non-escape byte (or 4th escape char):  flush any pending escape chars
            if self.plus_count > 0 {
                if let Some(port) = trace {
                    glog!(
                        "[esc] Port {}: sequence broken after {} escape char(s) by byte 0x{:02X}; pending chars flushed to host",
                        port,
                        self.plus_count,
                        byte
                    );
                }
                forward.extend(std::iter::repeat_n(esc, self.plus_count as usize));
                self.plus_count = 0;
            }

            forward.push(byte);
            self.last_data_time = now;
        }
    }

    /// Called while the line is idle: has guard time passed since the last
    /// held escape character?  With three held that completes the escape;
    /// with one or two it means they were data, and they are released.
    fn poll(&mut self, esc: u8, guard: Duration, now: Instant, trace: Option<&str>) -> PlusPoll {
        if self.plus_count == 0 || now.duration_since(self.plus_start) < guard {
            return PlusPoll::Idle;
        }
        let held = std::mem::take(&mut self.plus_count);
        if held == 3 {
            if let Some(port) = trace {
                glog!(
                    "[esc] Port {}: escape complete (guard time after 3rd char elapsed) — returning to command mode",
                    port
                );
            }
            return PlusPoll::Escape;
        }
        if let Some(port) = trace {
            glog!(
                "[esc] Port {}: only {} escape char(s) before guard time elapsed; forwarded to host as data",
                port,
                held
            );
        }
        // They were data, and the last of them is the last data byte.
        self.last_data_time = self.plus_start;
        PlusPoll::Release(vec![esc; held as usize])
    }
}

/// Run a read from the serial port through the port's `+++` detector.
fn process_online_bytes(
    state: &mut ModemState,
    data: &[u8],
    forward: &mut Vec<u8>,
) {
    let esc = escape_char(state);
    let guard = guard_time(state);
    let trace = modem_trace_enabled().then_some(state.port_id.label());
    state.escape.feed(data, esc, guard, Instant::now(), forward, trace);
}

/// Check the `+++` detector while the line is idle: [`PlusPoll::Escape`]
/// returns the modem to command mode, [`PlusPoll::Release`] hands back held
/// escape characters that turned out to be data, for the caller to forward.
fn poll_plus_escape(state: &mut ModemState) -> PlusPoll {
    let esc = escape_char(state);
    let guard = guard_time(state);
    let trace = modem_trace_enabled().then_some(state.port_id.label());
    state.escape.poll(esc, guard, Instant::now(), trace)
}

/// Settle the detector **before** a read's bytes are fed to it.
///
/// The online loops read before they poll, and a read returns as soon as a
/// byte arrives -- so after `+++` the next keystroke can come back just after
/// the trailing guard ran out but before that iteration's poll.  Fed as data,
/// it broke the run, all four bytes went to the remote and the escape the
/// user had completed was lost (a script sending `+++`, a one-second sleep
/// and `ATH` met exactly that).  Asked first, the detector says the escape
/// already happened: `None`, and `data` is queued for command mode.
/// Otherwise the forward buffer to fill, holding any `+` that turned out to
/// be data, so it goes out ahead of `data` and in order.
fn escape_before_read(state: &mut ModemState, data: &[u8]) -> Option<Vec<u8>> {
    let mut forward = Vec::with_capacity(data.len() + 2);
    match poll_plus_escape(state) {
        PlusPoll::Idle => {}
        PlusPoll::Escape => {
            state.pending_input.extend(data);
            return None;
        }
        PlusPoll::Release(held) => forward.extend(held),
    }
    Some(forward)
}

/// How long the LF of a CR LF may take to follow its CR: four characters at
/// the port's speed, and not less than this.
const PAIRED_EOL_WAIT: Duration = Duration::from_millis(100);

/// Take the second half of the CR LF that ended an `ATD`, `ATA` or `ATO`,
/// before the line is carried out.  Left in the port it became the call's first
/// byte: the menu took it as the answer to "press BACKSPACE".
///
/// **Here, against the CR, and never online**, where a CR or LF is data
/// however soon after CONNECT it comes.  Anything else read is put back.
fn take_paired_eol(state: &mut ModemState) {
    let (prev, cr, lf) = (state.prev_cmd_byte, state.s_regs[3], state.s_regs[4]);
    if !is_eol_byte(prev, cr, lf) {
        return;
    }
    let four_chars = Duration::from_millis(40_000 / u64::from(state.baud.max(1)));
    let until = Instant::now() + PAIRED_EOL_WAIT.max(four_chars);
    let mut byte = [0u8; 1];
    while Instant::now() < until {
        match read_port(state, &mut byte) {
            Ok(1) => {
                if is_paired_eol(byte[0], prev, cr, lf) {
                    state.prev_cmd_byte = 0;
                } else {
                    state.pending_input.push_front(byte[0]);
                }
                return;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                std::thread::sleep(Duration::from_millis(1));
            }
            // Gone: whatever reads the port next says so.
            _ => return,
        }
    }
}

/// Read from the serial port, serving [`ModemState::pending_input`] first.
///
/// Every read of the port goes through here -- command mode, both online
/// loops and the ring loop -- so bytes held over from one mode reach the
/// next in order, and none can be read around.
fn read_port(state: &mut ModemState, buf: &mut [u8]) -> std::io::Result<usize> {
    if state.pending_input.is_empty() {
        return state.port.read(buf);
    }
    let n = buf.len().min(state.pending_input.len());
    for (slot, byte) in buf.iter_mut().zip(state.pending_input.drain(..n)) {
        *slot = byte;
    }
    Ok(n)
}

// ─── Ring emulator ────────────────────────────────────────

/// Take a pending ring request from `id`'s slot, if any.
fn take_ring_request(id: SerialPortId) -> Option<tokio::sync::mpsc::Sender<u8>> {
    RING_REQUEST[id.index()]
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
}

/// Why the ring loop stopped.
#[derive(Debug, Clone, Copy, PartialEq)]
enum RingOutcome {
    /// The device answered — auto-answer after S0 rings, or a manual `ATA`.
    Answered,
    /// Shutdown, a per-port restart, a port write error, or the caller
    /// hung up (its progress channel closed) — do not answer.
    Aborted,
}

/// Ring the serial device at standard phone cadence, honoring the port's
/// own AT answer rules: reset S1, emit `RING` (respecting `ATQ`/`ATV` via
/// `send_result`), count rings in S1, auto-answer after `S0` rings (S0=0 ⇒
/// never), and answer immediately on a manual `ATA`.  Reports progress
/// through `progress`: `0` per RING, `2` on a port write error.  Returns
/// [`RingOutcome`]; the *caller* decides what "answered" bridges to (the
/// gateway menu for the Ring Emulator, or a peer duplex for peer-dial),
/// and is responsible for sending the `1` (answered) progress.
fn ring_loop(state: &mut ModemState, progress: &tokio::sync::mpsc::Sender<u8>) -> RingOutcome {
    state.s_regs[1] = 0; // reset ring counter
    // The last call is over before this one rings: said after it was answered,
    // its NO CARRIER read as the end of the new one.
    state.parked_rx.clear();
    if std::mem::take(&mut state.owes_no_carrier) {
        send_result(state, "NO CARRIER");
    }
    let auto_answer = state.s_regs[0];
    let restart_flag = &SERIAL_RESTART[state.port_id.index()];

    loop {
        if state.shutdown.load(Ordering::SeqCst) || restart_flag.load(Ordering::SeqCst) {
            return RingOutcome::Aborted;
        }

        // Send RING to serial device.
        state.s_regs[1] = state.s_regs[1].saturating_add(1);
        if !send_result(state, "RING") {
            let _ = progress.try_send(2); // serial port write failed
            return RingOutcome::Aborted;
        }

        // Notify the caller of a ring; if it hung up (channel closed), abort.
        if !tell_caller_ringing(progress) {
            return RingOutcome::Aborted;
        }

        // Auto-answer after S0 rings (S0 = 0 disables auto-answer).
        if auto_answer > 0 && state.s_regs[1] >= auto_answer {
            return RingOutcome::Answered;
        }

        // Wait one ring interval, checking for ATA, shutdown, or a per-port
        // restart every 100ms.  Watching restart_flag here (not just at the
        // top of the outer loop) keeps a config-save responsive: without it a
        // restart signalled mid-ring waits out the full RING_INTERVAL.
        let deadline = Instant::now() + RING_INTERVAL;
        while Instant::now() < deadline {
            if state.shutdown.load(Ordering::SeqCst) || restart_flag.load(Ordering::SeqCst) {
                return RingOutcome::Aborted;
            }
            // The caller gave up: stop ringing now, not at the next RING.
            if progress.is_closed() {
                return RingOutcome::Aborted;
            }
            // Check serial port for ATA (manual answer)
            let mut buf = [0u8; 1];
            let got = match read_port(state, &mut buf) {
                Ok(0) => return RingOutcome::Aborted, // the device is gone
                Ok(_) => true,
                Err(e) => match e.kind() {
                    std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::Interrupted => false,
                    _ => return RingOutcome::Aborted,
                },
            };
            if got {
                let byte = buf[0];
                let prev = std::mem::replace(&mut state.prev_cmd_byte, byte);
                let (cr, lf, bs) = (state.s_regs[3], state.s_regs[4], state.s_regs[5]);
                // Folded once here so the accumulation branch below is a plain
                // condition: a Commodore's shifted letters become ASCII, and
                // everything else is untouched.  See `fold_petscii_command_byte`.
                let folded = fold_petscii_command_byte(byte);
                if is_eol_byte(byte, cr, lf) {
                    if is_paired_eol(byte, prev, cr, lf) {
                        state.prev_cmd_byte = 0;
                        continue;
                    }
                    let cmd = std::mem::take(&mut state.cmd_buffer);
                    let cmd = skip_to_at(&cmd).unwrap_or("").trim().to_ascii_uppercase();
                    if cmd == "ATA" {
                        take_paired_eol(state);
                        return RingOutcome::Answered;
                    }
                } else if is_command_backspace(byte, bs) {
                    state.cmd_buffer.pop();
                } else if folded.is_ascii()
                    && folded >= 0x20
                    && state.cmd_buffer.len() < MAX_CMD_LEN
                {
                    // ASCII printable only — see command_mode_tick: a high
                    // byte pushed via `byte as char` would leave a multi-byte
                    // sequence in cmd_buffer that a later parse can't slice.
                    // A Commodore's shifted letters fold to ASCII rather than
                    // being dropped, so `ATA` typed on a C64 answers the ring.
                    state.cmd_buffer.push(folded as char);
                }
            }
        }
    }
}

/// Whether this port may take an incoming call (a Ring Emulator ring or a
/// peer dial) right now.
///
/// **A call parked by `+++` holds the line.**  Both answer paths assign
/// `active_connection` outright, so taking a call while one was parked
/// silently dropped the parked call -- and a parked `Relay` dropped that way
/// runs russh's `Drop` on this bare serial thread, which spawns onto a tokio
/// runtime that is not there and panics.  A real modem with a call up gives
/// the next caller a busy line, so the request is simply left in its slot:
/// a peer caller hears `BUSY` after `PEER_PICKUP_SECS` without a ring (see
/// `await_peer_outcome`) and its guard reclaims the slot; the Ring Emulator
/// times out and cancels.  `ATH`, `ATZ` or a dial frees the line, and a caller
/// still inside its pickup wait then rings.
fn line_free_for_incoming(mode: ModemMode, call_parked: bool) -> bool {
    mode == ModemMode::Command && !call_parked
}

/// Simulate an incoming call from the telnet "Ring Emulator": ring per the
/// port's AT rules and, on answer, drop the device into the gateway menu.
fn process_ring(state: &mut ModemState, sender: tokio::sync::mpsc::Sender<u8>) {
    if ring_loop(state, &sender) == RingOutcome::Answered {
        let _ = sender.try_send(1); // notify telnet/SSH: answered
        dial_ethernet_gateway(state);
    }
}

/// Handle an incoming peer-dial call on a modem-mode port: ring per this
/// port's AT rules and, on answer, bridge this port's UART to the caller
/// through the supplied duplex (transparent — the two devices talk
/// directly, just like calling a modem in the old days).
fn process_peer_ring(state: &mut ModemState, call: PeerCall) {
    let PeerCall { bridge, progress } = call;
    if ring_loop(state, &progress) != RingOutcome::Answered {
        // Aborted (shutdown/restart/port error/caller hung up); dropping
        // `bridge` here EOFs the caller's end so it stops waiting.
        return;
    }
    // Tell the caller we answered.  If this fails the caller already gave up
    // (its S7 elapsed and it dropped the channel) — abort before emitting a
    // spurious CONNECT toward a dead bridge; dropping `bridge`/`progress`
    // returns the port cleanly to the prompt.
    if progress.try_send(1).is_err() {
        return;
    }

    send_result(state, "CONNECT");
    set_mode(state, ModemMode::Online);
    apply_carrier(state, true);

    let (mut read, mut write) = tokio::io::split(bridge);
    let exit = online_mode_duplex(state, &mut read, &mut write, false);

    set_mode(state, ModemMode::Command);
    match exit {
        OnlineExit::Escaped => {
            state.active_connection = Some(ActiveConnection::Duplex {
                read: Box::new(read),
                write: Box::new(write),
            });
            send_result(state, "OK");
        }
        OnlineExit::Disconnected => {
            apply_carrier(state, false);
            send_result(state, "NO CARRIER");
        }
    }
}

// ─── Config persistence helpers ────────────────────────────

/// Parse a comma-separated S-register string from config into an array.
/// Falls back to defaults for any missing or invalid values.
fn parse_s_regs(s: &str) -> [u8; NUM_S_REGS] {
    let mut regs = S_REG_DEFAULTS;
    for (i, part) in s.split(',').enumerate() {
        if i >= NUM_S_REGS {
            break;
        }
        if let Ok(v) = part.trim().parse::<u8>() {
            regs[i] = v;
        }
    }
    regs
}

/// Format S-register array as a comma-separated string for config storage.
fn format_s_regs(regs: &[u8; NUM_S_REGS]) -> String {
    regs.iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

// ─── Helpers ───────────────────────────────────────────────

/// What a slave tells its caller when a call to the master fails, or `None`
/// when the plain `NO CARRIER` is the honest answer.
///
/// A slave's serial port never shows the slave's own menu: `ATDT
/// ethernetgateway` there is relayed to the master's.  So with the master
/// down, the one person stuck -- the user at the retro terminal -- got
/// `NO CARRIER` and nothing else, and the reason went to a log on a box they
/// may not even know exists.
///
/// **Only what is certainly about the master.**  `err` is `None` when no
/// master is configured at all.  `Network` and `Auth` happen before any
/// call is placed.  `Refused` is the master's own answer only when the call
/// was for its menu (`to_menu`): for an onward dial or a peer it also covers
/// the far end not answering, which the master relays as a refusal, and
/// blaming the master for a BBS that is down would send the user after the
/// wrong machine.  Those stay a plain `NO CARRIER`, as before.
///
/// Upper case and short, as a modem speaks: it fits a 40-column screen.
fn master_failure_reason(
    err: Option<&crate::relay::RelayConnectError>,
    to_menu: bool,
) -> Option<&'static str> {
    use crate::relay::RelayConnectError as E;
    match err {
        None => Some("MASTER NOT CONFIGURED"),
        Some(E::Network(_)) => Some("NOT CONNECTED TO MASTER"),
        Some(E::Auth(_)) => Some("MASTER REFUSED LOGIN"),
        Some(E::Refused(_) | E::Taken(_)) if to_menu => Some("MASTER REFUSED CALL"),
        Some(E::Refused(_) | E::Taken(_)) => None,
    }
}

/// Whether a modem in this mode may say a [`master_failure_reason`] line.
///
/// Verbose mode only.  `ATQ1` asks for silence and `ATV0` for result codes a
/// program can parse, so neither gets text it did not ask for; `ATV1` is a
/// person reading the screen, and they are who this is for.
fn says_failure_reasons(quiet: bool, verbose: bool) -> bool {
    !quiet && verbose
}

/// Say [`master_failure_reason`]'s line before the `NO CARRIER`, framed like
/// `ATI`'s output by the S3/S4 registers.
fn explain_master_failure(state: &mut ModemState, reason: Option<&str>) {
    if let Some(line) = reason
        && says_failure_reasons(state.quiet, state.verbose)
    {
        send_response(state, line);
    }
}

/// Write an informational message framed by the configured CR (S3) and LF
/// (S4).  Internal `\r\n` or `\n` line breaks within `msg` are rewritten to
/// use S3/S4 too, so every newline the modem produces honors the registers.
fn send_response(state: &mut ModemState, msg: &str) {
    let out = framed_response(msg, state.s_regs[3], state.s_regs[4]);
    let _ = write_to_device(state, &out, Some(MODEM_WRITE_STALL));
    let _ = state.port.flush();
}

/// [`send_response`]'s bytes.
fn framed_response(msg: &str, cr: u8, lf: u8) -> Vec<u8> {
    let mut out = vec![cr, lf];
    for line in msg.split('\n') {
        // Trim a trailing '\r' from "\r\n" splits so we don't double-emit CR.
        out.extend_from_slice(line.strip_suffix('\r').unwrap_or(line).as_bytes());
        out.extend_from_slice(&[cr, lf]);
    }
    out
}

/// How long the modem's own words wait for a device that takes nothing.
const MODEM_WRITE_STALL: Duration = Duration::from_secs(10);

/// Write to the device behind a modem port, waiting for a slow line.
///
/// **Never a bare `port.write_all`**: with more than a line or two queued at a
/// low baud rate the port is not writable within its 100 ms timeout, and the
/// error was ignored -- `AT?` at 2400 baud lost its last two lines (measured
/// on a Pi).  See [`write_all_patient`].  Given up on a shutdown, a restart of
/// this port, or after `stall` with nothing taken; `None` waits as long as the
/// device holds the line, which is what a call in progress does.
fn write_to_device(state: &mut ModemState, bytes: &[u8], stall: Option<Duration>) -> std::io::Result<()> {
    let shutdown = state.shutdown.clone();
    let restart = &SERIAL_RESTART[state.port_id.index()];
    write_all_patient(
        &mut *state.port,
        bytes,
        |p| p.bytes_to_write().ok(),
        |stuck| {
            shutdown.load(Ordering::SeqCst)
                || restart.load(Ordering::SeqCst)
                || stall.is_some_and(|limit| stuck >= limit)
        },
    )
}

/// Numeric result code for a verbose message, honoring the current ATX level.
/// CONNECT mapping depends on baud (ATX>=1 picks a baud-specific code; ATX0
/// always returns 1).  BUSY (7), NO DIALTONE (6), and NO ANSWER (8) are
/// suppressed (remapped to NO CARRIER = 3) when ATX < 3.
fn numeric_code(msg: &str, x_code: u8, baud: u32) -> &'static str {
    if msg.starts_with("CONNECT") {
        if x_code == 0 {
            return "1";
        }
        return match baud {
            300 => "1",
            1200 => "5",
            600 => "9",
            2400 => "10",
            4800 => "11",
            9600 => "12",
            7200 => "13",
            12000 => "14",
            14400 => "15",
            19200 => "16",
            38400 => "28",
            57600 => "18",
            115200 => "87",
            _ => "1",
        };
    }
    match msg {
        "OK" => "0",
        "RING" => "2",
        "NO CARRIER" => "3",
        "ERROR" => "4",
        "NO DIALTONE" => if x_code >= 2 { "6" } else { "3" },
        "BUSY" => if x_code >= 3 { "7" } else { "3" },
        "NO ANSWER" => if x_code >= 3 { "8" } else { "3" },
        _ => "4",
    }
}

/// Remap a verbose message according to ATX level.  Callers pass the bare
/// result keyword (e.g. `"CONNECT"`, `"BUSY"`); this function decides the
/// final text:
///
/// - `CONNECT` is rendered as `"CONNECT"` at X0 and `"CONNECT <baud>"` at
///   X>=1, regardless of whether the caller appended a baud.
/// - `BUSY`, `NO DIALTONE`, `NO ANSWER` collapse to `NO CARRIER` when the
///   ATX level is too low to emit them.
fn verbose_message(msg: &str, x_code: u8, baud: u32) -> String {
    if msg.starts_with("CONNECT") {
        return if x_code == 0 {
            "CONNECT".into()
        } else {
            format!("CONNECT {}", baud)
        };
    }
    if x_code < 2 && msg == "NO DIALTONE" {
        return "NO CARRIER".into();
    }
    if x_code < 3 && (msg == "BUSY" || msg == "NO ANSWER") {
        return "NO CARRIER".into();
    }
    msg.into()
}

/// Send a result code, respecting verbose/quiet/ATX settings and honoring
/// S3/S4 for line framing.
fn send_result(state: &mut ModemState, msg: &str) -> bool {
    if state.quiet {
        return true;
    }
    // The modem's own speech, traced separately from the session's.
    //
    // These bytes go straight to the UART, not through `TelnetSession`, and
    // that is correct rather than a shortcut: on real hardware `OK` and
    // `NO CARRIER` come from the modem on the desk, not from the host you
    // dialled.  The trace has to mirror that split or it misreads the wire --
    // during the EGT80 hangup work the session trace showed nothing here, and
    // "the gateway sent nothing more" was a wrong conclusion drawn
    // confidently from a real measurement.
    //
    // RESULT CODES ONLY.  Command-mode echo and forwarded data are not here,
    // and the tag says `RESULT` so this cannot be read as every byte the
    // modem writes.  A trace that overclaims its coverage is worse than none.
    if modem_trace_enabled() {
        glog!(
            "[modem] Port {}: RESULT {}{}",
            state.port_id.label(),
            msg,
            if state.verbose { "" } else { " (numeric)" }
        );
    }
    let cr = state.s_regs[3];
    let lf = state.s_regs[4];
    let x = state.x_code;
    let baud = state.baud;
    let mut out = Vec::new();
    if state.verbose {
        out.extend_from_slice(&[cr, lf]);
        out.extend_from_slice(verbose_message(msg, x, baud).as_bytes());
        out.extend_from_slice(&[cr, lf]);
    } else {
        out.extend_from_slice(numeric_code(msg, x, baud).as_bytes());
        out.push(cr);
    }
    let ok = write_to_device(state, &out, Some(MODEM_WRITE_STALL)).is_ok();
    let flushed = state.port.flush().is_ok();
    ok && flushed
}

// ─── Tests ─────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::petscii::{translate_ascii_to_petscii_byte, PetsciiPunctState};

    /// A tty as serialport's `write` presents it: each call takes the next
    /// scripted step -- `Ok(n)` accepts up to n bytes, `Err(kind)` is that
    /// error (`TimedOut` being the 10 ms POLLOUT wait running out, here 5 ms)
    /// -- and the script then repeats its last step.  Panics past 100 000
    /// calls, so a writer that never stops fails rather than hangs.
    struct ScriptedTty {
        steps: Vec<Result<usize, std::io::ErrorKind>>,
        at: usize,
        got: Vec<u8>,
    }

    impl ScriptedTty {
        fn new(steps: Vec<Result<usize, std::io::ErrorKind>>) -> Self {
            ScriptedTty { steps, at: 0, got: Vec::new() }
        }
    }

    impl Write for ScriptedTty {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            assert!(self.at < 100_000, "still writing after 100 000 calls: stop() ignored?");
            let step = self.steps[self.at.min(self.steps.len() - 1)];
            self.at += 1;
            match step {
                Ok(n) => {
                    let n = n.min(buf.len());
                    self.got.extend_from_slice(&buf[..n]);
                    Ok(n)
                }
                Err(kind) => {
                    if kind == std::io::ErrorKind::TimedOut {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(kind.into())
                }
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// **A busy transmitter is not a dead port.**  With more than 256 bytes
    /// queued the tty is not writable within the bridge's 10 ms, and
    /// `write_all` gave up on the first `TimedOut`, closing the Serial
    /// Gateway (or a slave's Kermit port) mid-paste or mid-packet.  The
    /// patient write takes whatever the kernel accepts, between time-outs,
    /// until the whole chunk is out -- and still ends on a real error or
    /// when the bridge is ending.
    #[test]
    fn test_a_busy_port_is_written_in_full_not_dropped() {
        use std::io::ErrorKind::{Interrupted, TimedOut, WouldBlock};
        let data: Vec<u8> = (0..1024u32).map(|i| (i * 13 + 5) as u8).collect();

        // 300 bytes fit, then the queue is over 256: time-outs between
        // short writes, as at 9600 baud; a signal and a would-block, and a
        // write that takes nothing (Windows' time-out), among them.
        let mut steps = vec![Ok(300), Err(Interrupted), Err(WouldBlock), Ok(0)];
        for _ in 0..12 {
            steps.extend([Err(TimedOut), Err(TimedOut), Ok(64)]);
        }
        let mut tty = ScriptedTty::new(steps);
        write_all_patient(&mut tty, &data, |_| None, |_| false).expect("a busy port is not an error");
        assert_eq!(tty.got, data, "every byte, in order, once");

        // Control: the plain write_all this replaced fails on the same port.
        let mut tty = ScriptedTty::new(vec![Ok(300), Err(TimedOut), Ok(64)]);
        assert!(tty.write_all(&data).is_err(), "control: write_all gives up on TimedOut");

        // Held off for good (CTS down, XOFF): only `stop` ends the wait.
        let mut tty = ScriptedTty::new(vec![Ok(10), Err(TimedOut)]);
        let mut asked = 0;
        let r = write_all_patient(&mut tty, &data, |_| None, |_| {
            asked += 1;
            asked == 50
        });
        assert_eq!(r.unwrap_err().kind(), TimedOut, "ended by stop");
        assert_eq!(asked, 50, "stop is asked at each time-out, and obeyed");

        // `stop` is told how long nothing has been taken, and progress
        // restarts that clock: a slow port taking a byte every 4 time-outs
        // (~20 ms) is never 1 s stuck, though the whole write takes ~2 s;
        // one that takes nothing soon is 300 ms stuck.  The "not stuck"
        // limit is 1 s, ~50x the gap, because a CI runner can pause for
        // hundreds of ms (macOS did, against 300 ms); the runs last longer
        // than it, so a clock that progress does not restart still fails.
        let stuck_300ms = |stuck: Duration| stuck >= Duration::from_millis(300);
        let stuck_1s = |stuck: Duration| stuck >= Duration::from_secs(1);
        let mut slow = vec![Ok(0)];
        for _ in 0..100 {
            slow.extend([Err(TimedOut), Err(TimedOut), Err(TimedOut), Err(TimedOut), Ok(1)]);
        }
        let mut tty = ScriptedTty::new(slow);
        write_all_patient(&mut tty, &data[..100], |_| None, stuck_1s).expect("a slow port is not stuck");
        assert_eq!(tty.got, &data[..100]);
        let mut tty = ScriptedTty::new(vec![Ok(10), Err(TimedOut)]);
        let start = std::time::Instant::now();
        assert!(write_all_patient(&mut tty, &data, |_| None, stuck_300ms).is_err(), "a stuck port waited for ever");
        assert!(start.elapsed() >= Duration::from_millis(300), "gave up before it was stuck");

        // A port that takes no write for longer than the limit, but whose
        // output queue is draining (110 baud: Linux lets a write in only
        // under 256 queued bytes), is slow, not stuck.
        let mut steps = vec![Ok(10)];
        steps.extend(std::iter::repeat_n(Err(TimedOut), 300)); // ~1.5 s
        steps.push(Ok(usize::MAX));
        let mut tty = ScriptedTty::new(steps);
        let draining = std::cell::Cell::new(10_000u32);
        let queue = |_: &ScriptedTty| {
            draining.set(draining.get() - 1);
            Some(draining.get())
        };
        write_all_patient(&mut tty, &data, queue, stuck_1s).expect("a draining port is not stuck");
        assert_eq!(tty.got, data);

        // A real error ends it at once, without asking.
        struct Gone;
        impl Write for Gone {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from_raw_os_error(5)) // EIO: unplugged
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let r = write_all_patient(&mut Gone, &data, |_| None, |_| panic!("stop asked on a real error"));
        assert_eq!(r.unwrap_err().raw_os_error(), Some(5));
    }

    /// The console bridge gives up a stuck port only with the session's keys
    /// backed up behind it: the one case where the session going away cannot
    /// be seen (the pump is parked in its `send`).  Pinned in the source,
    /// bounded to `run_console_bridge`.
    #[test]
    fn test_the_console_bridge_gives_up_a_stuck_port_only_when_keys_are_backed_up() {
        let src = include_str!("serial.rs");
        let start = src.find("fn run_console_bridge<").unwrap();
        let body = &src[start..start + src[start + 1..].find("\nfn ").unwrap() + 1];
        assert!(
            body.contains("|| (stuck >= CONSOLE_WRITE_STALL && session_to_port_rx.capacity() == 0)"),
            "the stall limit is gone or no longer needs the keys backed up"
        );
        assert!(body.contains("|| session_to_port_rx.is_closed()"), "the session going away is not seen");
    }

    /// Nothing the modem writes goes out by a bare `write_all`, whose time-out
    /// at a low baud rate was ignored: `AT?` lost its last lines at 2400.
    #[test]
    fn test_the_modem_never_writes_impatiently() {
        let src = include_str!("serial.rs").replace("\r\n", "\n");
        let code = &src[..src.find("\nmod tests {").expect("the test module")];
        let bare = concat!("state.port", ".write_all(");
        assert_eq!(code.matches(bare).count(), 0, "a bare write to the device is back");
        assert!(code.matches("write_to_device(state,").count() >= 10);
    }

    #[test]
    fn test_a_response_is_framed_with_the_registers() {
        assert_eq!(framed_response("one\r\ntwo\nthree", b'\r', b'\n'), b"\r\none\r\ntwo\r\nthree\r\n");
        assert_eq!(framed_response("x\ny", b'!', b'?'), b"!?x!?y!?");
    }

    /// A Kermit port relayed to a master moves when the master does.
    #[test]
    fn test_a_relayed_kermit_port_restarts_for_a_new_master() {
        let mut before = config::Config {
            gateway_role: "slave".into(),
            slave_master_host: "10.0.0.1".into(),
            ..Default::default()
        };
        before.serial_a.enabled = true;
        before.serial_a.mode = "kermit".into();
        before.serial_a.port = "/dev/ttyX".into();
        assert!(kermit_relayed_to_master(&before, SerialPortId::A), "the premise");
        let mut after = before.clone();
        assert!(ports_to_restart_given(&[None, None], &before, &after).is_empty());
        after.slave_master_host = "10.0.0.2".into();
        assert_eq!(ports_to_restart_given(&[None, None], &before, &after), vec![SerialPortId::A]);
    }

    /// Both bridge pumps that poll at [`BRIDGE_READ_TIMEOUT`] write to the
    /// port through [`write_all_patient`], never a bare `write_all`.
    #[test]
    fn test_bridge_pumps_write_patiently() {
        let src = include_str!("serial.rs");
        for name in ["fn run_console_bridge<", "fn run_kermit_bridge_inline<"] {
            let start = src.find(name).unwrap_or_else(|| panic!("{name} not found"));
            let body = &src[start..];
            let body = &body[..body[1..].find("\nfn ").map_or(body.len(), |e| e + 1)];
            assert!(body.contains("write_all_patient(&mut *port"), "{name}: no patient write");
            assert!(!body.contains("port.write_all("), "{name}: a bare port.write_all is back");
        }
    }

    /// Reads like russh's `ChannelStream`: one queued message per read,
    /// `Pending` when none is queued, end-of-stream once closed and drained.
    struct OneMessagePerRead {
        queue: std::collections::VecDeque<Vec<u8>>,
        closed: bool,
    }

    impl tokio::io::AsyncRead for OneMessagePerRead {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match self.queue.pop_front() {
                Some(mut msg) => {
                    let take = msg.len().min(buf.remaining());
                    buf.put_slice(&msg[..take]);
                    if take < msg.len() {
                        self.queue.push_front(msg.split_off(take));
                    }
                    std::task::Poll::Ready(Ok(()))
                }
                None if self.closed => std::task::Poll::Ready(Ok(())),
                None => std::task::Poll::Pending,
            }
        }
    }

    fn one_message_reader(msgs: &[&[u8]], closed: bool) -> OneMessagePerRead {
        OneMessagePerRead { queue: msgs.iter().map(|m| m.to_vec()).collect(), closed }
    }

    /// **A relayed call takes the whole backlog in one pass, not one message.**
    /// One message per pass of `online_mode_duplex` (whose serial read waits
    /// 100 ms) made a 9600-baud Altair behind a slave receive a PDP-11's
    /// few-byte DZ11 segments at about 300 baud (2026-11-27).
    #[tokio::test]
    async fn duplex_burst_takes_every_delivered_message() {
        let mut r = one_message_reader(&[b"RSX", b"-11", b"M-PLUS\r\n"], false);
        let mut buf = [0u8; 64];
        let got = read_duplex_burst(&mut r, &mut buf, Duration::from_millis(10)).await;
        assert_eq!(got, DuplexBurst { len: 14, closed: false });
        assert_eq!(&buf[..14], b"RSX-11M-PLUS\r\n");
    }

    #[tokio::test]
    async fn duplex_burst_idle_is_not_a_hangup() {
        let mut r = one_message_reader(&[], false);
        let mut buf = [0u8; 64];
        let got = read_duplex_burst(&mut r, &mut buf, Duration::from_millis(10)).await;
        assert_eq!(got, DuplexBurst { len: 0, closed: false });
    }

    /// Bytes that arrived before the far end hung up still reach the device.
    #[tokio::test]
    async fn duplex_burst_delivers_the_tail_before_the_hangup() {
        let mut r = one_message_reader(&[b"BYE", b"\r\n"], true);
        let mut buf = [0u8; 64];
        let got = read_duplex_burst(&mut r, &mut buf, Duration::from_millis(10)).await;
        assert_eq!(got, DuplexBurst { len: 5, closed: true });
        assert_eq!(&buf[..5], b"BYE\r\n");
        let mut r = one_message_reader(&[], true);
        let got = read_duplex_burst(&mut r, &mut buf, Duration::from_millis(10)).await;
        assert_eq!(got, DuplexBurst { len: 0, closed: true });
    }

    /// The buffer bounds a burst; what does not fit waits for the next pass.
    #[tokio::test]
    async fn duplex_burst_stops_at_the_buffer() {
        let mut r = one_message_reader(&[b"abcd", b"efgh", b"ijkl"], false);
        let mut buf = [0u8; 6];
        let got = read_duplex_burst(&mut r, &mut buf, Duration::from_millis(10)).await;
        assert_eq!(got, DuplexBurst { len: 6, closed: false });
        assert_eq!(&buf, b"abcdef");
        let got = read_duplex_burst(&mut r, &mut buf, Duration::from_millis(10)).await;
        assert_eq!(got, DuplexBurst { len: 6, closed: false });
        assert_eq!(&buf, b"ghijkl");
    }

    /// **A session backlog is measured in seconds, not bytes.**
    ///
    /// This buffer was a flat 64 KB "to handle slow baud rates without data
    /// loss". It cannot lose data on this side; what it bought was latency --
    /// 68 seconds of 9600-baud wire, 36 minutes at 300. A booted guest fills it
    /// at emulated-CPU speed, so the caller reads a minute-old screen and a
    /// CTRL-C that worked perfectly looks dead, because the break is queued
    /// behind everything already committed.
    ///
    /// The property is therefore a bound on *time*, at every baud -- which is
    /// what a byte count cannot express, and why anything that slows the drain
    /// (a lower baud, smaller writes) makes it worse rather than better.
    #[test]
    fn test_the_session_backlog_is_bounded_in_seconds_not_bytes() {
        for baud in [110u32, 300, 1200, 2400, 4800, 9600, 19200, 38400, 115200] {
            let bytes = session_output_bufsize(baud);
            let secs = bytes as f64 * 10.0 / baud as f64;
            assert!(
                secs <= 6.0,
                "{baud} baud: {bytes} bytes is {secs:.1} s of backlog — a caller \
                 cannot see the effect of a keystroke for that long",
            );
            assert!(bytes >= 64, "{baud}: too small to write into sanely");
        }

        // The old flat size, for contrast -- and the reason a lower baud made
        // the report worse rather than better.
        let old = 65536.0 * 10.0;
        assert!(old / 9600.0 > 60.0, "64 KB was over a minute at 9600");
        assert!(
            old / 300.0 > 30.0 * 60.0,
            "and over half an hour at 300 baud",
        );

        // A faster line may hold more, but never without bound.
        assert!(session_output_bufsize(921_600) <= 4096);
        // And a nonsense baud still yields a usable buffer.
        assert!(session_output_bufsize(0) >= 64);
    }

    /// **The two directions must not share a size, and the reason is a
    /// timeout.**
    ///
    /// `tokio::io::duplex(n)` caps *both* directions, which is why this bridge
    /// is two pipes instead (`SessionPipes`). Output wants to be small — it is backlog
    /// the caller has not read. Input wants headroom, because the serial thread
    /// writes into it under a **five-second timeout** and treats expiry as a
    /// dead call: carrier dropped, `NO CARRIER`, session gone. The session does
    /// not read while it paints, so type-ahead or a pasted command arriving
    /// during a screen paint must fit.
    ///
    /// Sizing input from wire time would have made that *easier the slower the
    /// line* — at 300 baud the floor is 64 bytes — which is the same shape of
    /// trap as the backlog being fixed in the other direction.
    #[test]
    fn test_the_input_side_keeps_its_headroom_at_every_baud() {
        for baud in [110u32, 300, 1200, 9600, 115200] {
            let out = session_output_bufsize(baud);
            assert!(
                SESSION_INPUT_BUFSIZE >= out * 16,
                "{baud} baud: input {SESSION_INPUT_BUFSIZE} is not clearly roomier \
                 than output {out} — a paste during a paint would fill it and the \
                 5 s inbound write timeout would drop the call",
            );
        }

        // Concretely: more than a screen's worth of type-ahead at any baud.
        // Expressed against the largest output buffer rather than as a bare
        // constant, both because that is the comparison that matters and
        // because an assertion on a constant expression proves nothing.
        let widest_output = session_output_bufsize(921_600);
        assert!(
            SESSION_INPUT_BUFSIZE > widest_output * 8,
            "input {SESSION_INPUT_BUFSIZE} must dwarf the widest output buffer \
             {widest_output}: an upload or a pasted command must not be able to \
             fill the input pipe and trip the 5 s inbound write timeout",
        );
    }

    /// **A hang-up reaches the session.**  When the modem drops its ends of
    /// the pipes, the session's read sees end-of-file and its write -- even
    /// one already waiting on a full pipe -- fails, so the session ends now
    /// instead of at the idle timeout.  And each pipe holds its own size.
    #[test]
    fn test_the_session_pipes_close_on_hang_up_and_keep_their_sizes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let short = Duration::from_millis(200);
            let SessionPipes { mut session_read, mut session_write, wire_read, mut wire_write } =
                SessionPipes::new(1000, 100);
            // Each direction holds exactly its own size.
            let fits = |r: Result<std::io::Result<()>, _>, what| assert!(matches!(r, Ok(Ok(()))), "{what} held less than its size");
            fits(tokio::time::timeout(short, wire_write.write_all(&[b'k'; 1000])).await, "input");
            assert!(tokio::time::timeout(short, wire_write.write_all(b"k")).await.is_err(), "input held more than its size");
            fits(tokio::time::timeout(short, session_write.write_all(&[b'o'; 100])).await, "output");
            // A write left waiting on the full output pipe, as a session's is.
            let waiting = tokio::spawn(async move {
                let r = session_write.write_all(b"more").await;
                (session_write, r)
            });
            tokio::time::sleep(short).await;
            assert!(!waiting.is_finished(), "output held more than its size");

            // Hang up.
            drop(wire_read);
            drop(wire_write);
            let (mut session_write, r) = tokio::time::timeout(Duration::from_secs(2), waiting)
                .await
                .expect("a waiting write never learned of the hang-up")
                .unwrap();
            assert_eq!(r.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
            assert!(session_write.write_all(b"x").await.is_err(), "a write after the hang-up succeeded");
            // What was typed before the hang-up is still read, then end-of-file.
            let mut got = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), session_read.read_to_end(&mut got))
                .await
                .expect("the session's read never saw end-of-file")
                .unwrap();
            assert_eq!(got.len(), 1000);
        });
    }

    /// **The wire trace must never be able to quote a password.**
    ///
    /// `telnet/io.rs` mutes the session's own byte trace for the length of a
    /// password prompt. This line is read one buffer earlier, on the raw port,
    /// where that mute cannot reach -- and on an `ATDT bbs.example:23` call it
    /// would be the user's password on somebody else's system. So the property
    /// is structural: no printable byte survives into the rendering, whatever
    /// it is.
    #[test]
    fn test_the_wire_trace_cannot_quote_what_was_typed() {
        // Every printable byte.  Taken in short runs rather than one long
        // one, because a run past the truncation cap appends a "… (+N more)"
        // suffix whose own spaces would satisfy a naive `contains` check --
        // the assertion has to look at the rendered bytes, not the whole line.
        let printable: Vec<u8> = (0x20u8..=0x7Eu8).collect();
        for run in printable.chunks(16) {
            assert_eq!(
                wire_preview(run),
                ".".repeat(run.len()),
                "a printable run reached the log: {:?}",
                String::from_utf8_lossy(run),
            );
        }

        // A realistic secret, one byte per read as a person types.
        for &b in b"hunter2!".iter() {
            let line = wire_preview(&[b]);
            assert_eq!(line, ".", "0x{b:02X} must render as a bare dot, got {line:?}");
        }

        // High bytes carry content too (a PETSCII keyboard, an 8-bit paste).
        assert_eq!(wire_preview(&[0x80, 0xC1, 0xFF]), "...");

        // What it *must* keep: the control bytes the trace exists for.
        assert_eq!(wire_preview(&[0x03]), "<^C>", "CTRL-C is the whole question");
        assert_eq!(wire_preview(&[0x0D]), "<CR>");
        assert_eq!(wire_preview(&[0x1B]), "<ESC>");
        assert_eq!(wire_preview(&[0x7F]), "<DEL>");
        // A mixed read still shows the control byte in its place.
        assert_eq!(wire_preview(b"ab\x03cd"), "..<^C>..");
    }

    /// Bulk reads are counted, not described: one line per 256-byte read would
    /// flush the 2000-line console ring during a file transfer over this same
    /// pump, evicting the keystrokes the trace was added to catch.
    #[test]
    fn test_only_keystroke_sized_reads_are_described() {
        assert!(wire_trace_worth_logging(1), "a keypress");
        assert!(wire_trace_worth_logging(3), "an arrow key's ESC [ A");
        assert!(wire_trace_worth_logging(16), "the boundary itself");
        assert!(!wire_trace_worth_logging(17), "past the boundary");
        assert!(!wire_trace_worth_logging(256), "a full XMODEM-ish read");
    }

    // ─── AT command parsing ──────────────────────────────

    /// Helper: call parse_at_command with default verbose/quiet settings.
    fn parse(cmd: &str, echo: &mut bool) -> Vec<AtResult> {
        let mut verbose = true;
        let mut quiet = false;
        parse_at_command(cmd, echo, &mut verbose, &mut quiet, (true, true, false))
    }

    /// A command line carrying a non-ASCII byte (PETSCII line noise, or a
    /// C64 in lower/upper mode sending a shifted letter as 0xC1-0xDA) must
    /// NOT panic the byte-offset tokenizer — it returns ERROR.  Regression
    /// for a `char boundary` slice panic in parse_at_command that, before
    /// the guard, killed the whole serial-modem thread on a single high byte.
    #[test]
    fn test_non_ascii_command_does_not_panic() {
        let mut echo = true;
        // 0xC1 'as char' is U+00C1 (2 UTF-8 bytes) — exactly what
        // `command_mode_tick` used to buffer for a raw high byte.
        let mut cmd = String::from("AT");
        cmd.push(0xC1u8 as char);
        assert_eq!(parse(&cmd, &mut echo), vec![AtResult::Error]);

        // High byte mid-line (after a valid subcommand) and a bare high byte
        // both resolve to ERROR rather than slicing mid-char.
        let mut mid = String::from("ATE0");
        mid.push(0xD4u8 as char);
        assert_eq!(parse(&mid, &mut echo), vec![AtResult::Error]);

        let mut dial = String::from("ATDT");
        dial.push(0xE9u8 as char); // 'é'
        assert_eq!(parse(&dial, &mut echo), vec![AtResult::Error]);

        // A real multi-byte char (emoji) is likewise rejected cleanly.
        assert_eq!(parse("AT🦀", &mut echo), vec![AtResult::Error]);
    }

    #[test]
    fn test_is_eol_byte() {
        // Default S3=CR(13), S4=LF(10).
        assert!(is_eol_byte(0x0D, 13, 10));
        assert!(is_eol_byte(0x0A, 13, 10));
        // Hardcoded ASCII pair always recognized even with custom S3/S4.
        assert!(is_eol_byte(0x0D, 200, 201));
        assert!(is_eol_byte(0x0A, 200, 201));
        // Custom S3/S4 also recognized.
        assert!(is_eol_byte(200, 200, 201));
        assert!(is_eol_byte(201, 200, 201));
        // Ordinary bytes are not terminators.
        assert!(!is_eol_byte(b'A', 13, 10));
        assert!(!is_eol_byte(0x20, 13, 10));
    }

    /// `is_paired_eol` recognizes the *second* byte of a CR+LF / LF+CR pair so
    /// `command_mode_tick` can swallow it.  Drives the regression for the
    /// double blank-line / empty-command a CRLF terminal used to trigger.
    #[test]
    fn test_is_paired_eol() {
        let (cr, lf) = (13u8, 10u8);
        // LF after CR and CR after LF are pair-partners → swallow.
        assert!(is_paired_eol(lf, cr, cr, lf));
        assert!(is_paired_eol(cr, lf, cr, lf));
        // First byte of a line ending (prev is data, or the reset sentinel 0)
        // is NOT a pair → it terminates the line.
        assert!(!is_paired_eol(cr, b'Z', cr, lf));
        assert!(!is_paired_eol(lf, b'Z', cr, lf));
        assert!(!is_paired_eol(cr, 0, cr, lf));
        assert!(!is_paired_eol(lf, 0, cr, lf));
        // Same-class repeats (CR CR, LF LF) are two separate Enters, not pairs.
        assert!(!is_paired_eol(cr, cr, cr, lf));
        assert!(!is_paired_eol(lf, lf, cr, lf));
    }

    /// Helper: call parse_at_command with full settings access.
    fn parse_full(
        cmd: &str,
        echo: &mut bool,
        verbose: &mut bool,
        quiet: &mut bool,
    ) -> Vec<AtResult> {
        parse_at_command(cmd, echo, verbose, quiet, (true, true, false))
    }

    #[test]
    fn test_at_bare() {
        let mut echo = true;
        assert_eq!(parse("AT", &mut echo), vec![AtResult::Ok]);
        assert!(echo);
    }

    #[test]
    fn test_at_case_insensitive() {
        let mut echo = true;
        assert_eq!(parse("at", &mut echo), vec![AtResult::Ok]);
        assert_eq!(parse("At", &mut echo), vec![AtResult::Ok]);
        assert_eq!(parse("aT", &mut echo), vec![AtResult::Ok]);
    }

    /// **A missing digit is 0.**  `ATZ0` and `ATZ1` answered OK and reset
    /// nothing -- `ATZ0` is a common init string -- and bare `ATE`, `ATV` and
    /// `ATQ` changed nothing, while `ATX`, `AT&C`, `ATH` and friends already
    /// read the missing digit as 0.  Measured with a probe before the fix.
    #[test]
    fn test_a_missing_digit_is_zero() {
        for cmd in ["ATZ0", "ATZ1", "atz0"] {
            let (mut e, mut v, mut q) = (true, true, false);
            assert_eq!(parse_full(cmd, &mut e, &mut v, &mut q), vec![AtResult::ResetStored], "{cmd}");
        }
        let (mut e, mut v, mut q) = (true, true, true);
        assert_eq!(parse_full("ATE", &mut e, &mut v, &mut q), vec![AtResult::Ok]);
        assert!(!e, "ATE is ATE0: echo off");
        assert_eq!(parse_full("ATV", &mut e, &mut v, &mut q), vec![AtResult::Ok]);
        assert!(!v, "ATV is ATV0: numeric result codes");
        assert_eq!(parse_full("ATQ", &mut e, &mut v, &mut q), vec![AtResult::Ok]);
        assert!(!q, "ATQ is ATQ0: result codes shown");
        // Chained, the bare letter still takes no digit from its neighbour.
        let (mut e, mut v, mut q) = (true, true, false);
        assert_eq!(parse_full("ATEV1", &mut e, &mut v, &mut q), vec![AtResult::Ok, AtResult::Ok]);
        assert!(!e && v);
        assert_eq!(describe_at_command("ATZ0"), "reset to saved settings");
    }

    #[test]
    fn test_atz_returns_reset_stored() {
        let mut echo = false;
        let mut verbose = false;
        let mut quiet = true;
        assert_eq!(
            parse_full("ATZ", &mut echo, &mut verbose, &mut quiet),
            vec![AtResult::ResetStored]
        );
        // Echo, verbose and quiet go back to the stored ones as the line is
        // read, so what follows the Z on it still counts; the rest is
        // `process_at_command`'s.
        assert!(echo && verbose && !quiet);
    }

    #[test]
    fn test_ate0_ate1() {
        let mut echo = true;
        assert_eq!(parse("ATE0", &mut echo), vec![AtResult::Ok]);
        assert!(!echo);
        assert_eq!(parse("ATE1", &mut echo), vec![AtResult::Ok]);
        assert!(echo);
    }

    #[test]
    fn test_ath() {
        let mut echo = true;
        assert_eq!(parse("ATH", &mut echo), vec![AtResult::Hangup]);
        assert_eq!(parse("ATH0", &mut echo), vec![AtResult::Hangup]);
    }

    #[test]
    fn test_ati() {
        let mut echo = true;
        let results = parse("ATI", &mut echo);
        assert_eq!(results.len(), 2);
        match &results[0] {
            AtResult::Info(msg) => assert!(msg.contains("Ethernet Gateway")),
            other => panic!("Expected Info, got {:?}", other),
        }
        assert_eq!(results[1], AtResult::Ok);
    }

    #[test]
    fn test_atdt_gateway() {
        let mut echo = true;
        let results = parse("ATDT ethernet-gateway", &mut echo);
        assert_eq!(results.len(), 1);
        match &results[0] {
            AtResult::Dial(target) => assert_eq!(target, "ethernet-gateway"),
            other => panic!("Expected Dial, got {:?}", other),
        }
    }

    #[test]
    fn test_atdt_host_port() {
        let mut echo = true;
        let results = parse("ATDT telnetbible.com:6400", &mut echo);
        assert_eq!(results.len(), 1);
        match &results[0] {
            AtResult::Dial(target) => assert_eq!(target, "telnetbible.com:6400"),
            other => panic!("Expected Dial, got {:?}", other),
        }
    }

    #[test]
    fn test_atdt_host_no_port() {
        let mut echo = true;
        let results = parse("ATDT somehost.com", &mut echo);
        assert_eq!(results.len(), 1);
        match &results[0] {
            AtResult::Dial(target) => assert_eq!(target, "somehost.com"),
            other => panic!("Expected Dial, got {:?}", other),
        }
    }

    #[test]
    fn test_atdt_empty_target() {
        let mut echo = true;
        assert_eq!(parse("ATDT", &mut echo), vec![AtResult::Error]);
        assert_eq!(parse("ATDT ", &mut echo), vec![AtResult::Error]);
    }

    #[test]
    fn test_atdp_pulse_dial() {
        let mut echo = true;
        let results = parse("ATDP somehost.com", &mut echo);
        assert_eq!(results.len(), 1);
        match &results[0] {
            AtResult::Dial(target) => assert_eq!(target, "somehost.com"),
            other => panic!("Expected Dial, got {:?}", other),
        }
    }

    #[test]
    fn test_non_at_command() {
        let mut echo = true;
        assert_eq!(parse("HELLO", &mut echo), vec![AtResult::Error]);
    }

    #[test]
    fn test_unknown_at_command_accepted() {
        let mut echo = true;
        // ATL (speaker loudness) and ATM (speaker mode) have no meaning for
        // a virtual modem but are accepted so legacy clients don't error.
        assert_eq!(parse("ATL2", &mut echo), vec![AtResult::Ok]);
        assert_eq!(parse("ATM1", &mut echo), vec![AtResult::Ok]);
        // ATB (bell mode) and ATC (carrier on/off) likewise.
        assert_eq!(parse("ATB0", &mut echo), vec![AtResult::Ok]);
        assert_eq!(parse("ATC1", &mut echo), vec![AtResult::Ok]);
    }

    #[test]
    fn test_describe_at_command() {
        // Single verbs.
        assert_eq!(describe_at_command("ATZ"), "reset to saved settings");
        assert_eq!(describe_at_command("ATE0"), "command echo OFF");
        assert_eq!(describe_at_command("AT+PETSCII=1"), "PETSCII translation ON");
        // Chained line — one description per subcommand, joined.
        assert_eq!(
            describe_at_command("ATE0Q1V1"),
            "command echo OFF; result codes suppressed (quiet); result codes as words"
        );
        // Dial preserves the original-case target.
        assert_eq!(
            describe_at_command("ATDT BBS.Example.Com:23"),
            "dial BBS.Example.Com:23"
        );
        // Numeric families and S-registers.
        assert_eq!(describe_at_command("AT&K0"), "flow-control mode 0");
        assert_eq!(describe_at_command("ATS0=2"), "set S-register 0 = 2");
        // Non-AT and bare AT.
        assert_eq!(describe_at_command("HELLO"), "not an AT command -> ERROR");
        assert_eq!(describe_at_command("AT"), "attention / no-op");
    }

    #[test]
    fn test_atdt_preserves_case() {
        let mut echo = true;
        let results = parse("ATDT TelnetBible.Com:6400", &mut echo);
        match &results[0] {
            AtResult::Dial(target) => assert_eq!(target, "TelnetBible.Com:6400"),
            other => panic!("Expected Dial, got {:?}", other),
        }
    }

    // ─── New AT commands ────────────────────────────────

    #[test]
    fn test_atv0_atv1() {
        let mut echo = true;
        let mut verbose = true;
        let mut quiet = false;
        assert_eq!(
            parse_full("ATV0", &mut echo, &mut verbose, &mut quiet),
            vec![AtResult::Ok]
        );
        assert!(!verbose);
        assert_eq!(
            parse_full("ATV1", &mut echo, &mut verbose, &mut quiet),
            vec![AtResult::Ok]
        );
        assert!(verbose);
    }

    #[test]
    fn test_atq0_atq1() {
        let mut echo = true;
        let mut verbose = true;
        let mut quiet = false;
        assert_eq!(
            parse_full("ATQ1", &mut echo, &mut verbose, &mut quiet),
            vec![AtResult::Ok]
        );
        assert!(quiet);
        assert_eq!(
            parse_full("ATQ0", &mut echo, &mut verbose, &mut quiet),
            vec![AtResult::Ok]
        );
        assert!(!quiet);
    }

    #[test]
    fn test_ato() {
        let mut echo = true;
        assert_eq!(parse("ATO", &mut echo), vec![AtResult::Online]);
        assert_eq!(parse("ATO0", &mut echo), vec![AtResult::Online]);
    }

    #[test]
    fn test_ata_no_carrier() {
        let mut echo = true;
        assert_eq!(parse("ATA", &mut echo), vec![AtResult::NoCarrier]);
    }

    #[test]
    fn test_at_ampersand_f_resets_all() {
        let mut echo = false;
        let mut verbose = false;
        let mut quiet = true;
        assert_eq!(
            parse_full("AT&F", &mut echo, &mut verbose, &mut quiet),
            vec![AtResult::Reset]
        );
        assert!(echo, "AT&F should reset echo to true");
        assert!(verbose, "AT&F should reset verbose to true");
        assert!(!quiet, "AT&F should reset quiet to false");
    }

    #[test]
    fn test_numeric_result_codes() {
        // Verify the mapping used by send_result in non-verbose mode
        let codes = [
            ("OK", "0"),
            ("CONNECT 9600", "1"),
            ("RING", "2"),
            ("NO CARRIER", "3"),
            ("ERROR", "4"),
            ("NO DIALTONE", "6"),
            ("BUSY", "7"),
            ("NO ANSWER", "8"),
        ];
        for (verbose_msg, expected_code) in &codes {
            let code = match *verbose_msg {
                "OK" => "0",
                m if m.starts_with("CONNECT") => "1",
                "RING" => "2",
                "NO CARRIER" => "3",
                "ERROR" => "4",
                "NO DIALTONE" => "6",
                "BUSY" => "7",
                "NO ANSWER" => "8",
                _ => verbose_msg,
            };
            assert_eq!(
                code, *expected_code,
                "numeric code for '{}' should be '{}'",
                verbose_msg, expected_code
            );
        }
    }

    // ─── S-register tests ────────────────────────────────

    #[test]
    fn test_s_reg_defaults_count() {
        assert_eq!(S_REG_DEFAULTS.len(), NUM_S_REGS);
        assert_eq!(NUM_S_REGS, 27);
    }

    #[test]
    fn test_s_reg_default_values() {
        assert_eq!(S_REG_DEFAULTS[0], 5);    // auto-answer after 5 rings
        assert_eq!(S_REG_DEFAULTS[1], 0);    // ring counter
        assert_eq!(S_REG_DEFAULTS[2], 43);   // escape char '+'
        assert_eq!(S_REG_DEFAULTS[3], 13);   // CR
        assert_eq!(S_REG_DEFAULTS[4], 10);   // LF
        assert_eq!(S_REG_DEFAULTS[5], 8);    // BS
        assert_eq!(S_REG_DEFAULTS[12], 50);  // guard time 1 sec
    }

    #[test]
    fn test_s_reg_query() {
        let mut echo = true;
        let results = parse("ATS0?", &mut echo);
        assert_eq!(results, vec![AtResult::SRegQuery(0)]);
    }

    #[test]
    fn test_s_reg_query_s12() {
        let mut echo = true;
        let results = parse("ATS12?", &mut echo);
        assert_eq!(results, vec![AtResult::SRegQuery(12)]);
    }

    #[test]
    fn test_s_reg_query_out_of_range() {
        let mut echo = true;
        // S27 and above are out of range.
        assert_eq!(parse("ATS27?", &mut echo), vec![AtResult::Error]);
        assert_eq!(parse("ATS99?", &mut echo), vec![AtResult::Error]);
        assert_eq!(parse("ATS255?", &mut echo), vec![AtResult::Error]);
    }

    #[test]
    fn test_s_reg_query_extended_range_accepted() {
        // S13 through S26 must parse even though several are reserved.
        let mut echo = true;
        for reg in 13..=26 {
            let q = format!("ATS{}?", reg);
            assert_eq!(parse(&q, &mut echo), vec![AtResult::SRegQuery(reg)]);
        }
    }

    #[test]
    fn test_s_reg_set() {
        let mut echo = true;
        let results = parse("ATS0=1", &mut echo);
        assert_eq!(results, vec![AtResult::SRegSet(0, 1)]);
    }

    #[test]
    fn test_s_reg_set_max_value() {
        let mut echo = true;
        let results = parse("ATS2=255", &mut echo);
        assert_eq!(results, vec![AtResult::SRegSet(2, 255)]);
    }

    #[test]
    fn test_s_reg_set_value_overflow() {
        let mut echo = true;
        // Values above 255 should be rejected
        assert_eq!(parse("ATS0=256", &mut echo), vec![AtResult::Error]);
        assert_eq!(parse("ATS0=999", &mut echo), vec![AtResult::Error]);
    }

    #[test]
    fn test_s_reg_set_out_of_range() {
        let mut echo = true;
        // S27 and up are out of range; S13-S26 must accept assignment so
        // legacy init strings that poke reserved registers don't ERROR.
        assert_eq!(parse("ATS27=0", &mut echo), vec![AtResult::Error]);
        assert_eq!(parse("ATS25=5", &mut echo), vec![AtResult::SRegSet(25, 5)]);
        assert_eq!(parse("ATS26=1", &mut echo), vec![AtResult::SRegSet(26, 1)]);
    }

    #[test]
    fn test_s_reg_set_invalid_value() {
        let mut echo = true;
        assert_eq!(parse("ATS0=abc", &mut echo), vec![AtResult::Error]);
        assert_eq!(parse("ATS0=", &mut echo), vec![AtResult::Error]);
    }

    #[test]
    fn test_s_reg_bare_number_is_error() {
        // ATSn without ? or = should be an error
        let mut echo = true;
        assert_eq!(parse("ATS0", &mut echo), vec![AtResult::Error]);
        assert_eq!(parse("ATS12", &mut echo), vec![AtResult::Error]);
    }

    #[test]
    fn test_s_reg_query_format() {
        // S-register query responses are 3-digit zero-padded
        let val: u8 = 0;
        assert_eq!(format!("{:03}", val), "000");
        let val: u8 = 43;
        assert_eq!(format!("{:03}", val), "043");
        let val: u8 = 255;
        assert_eq!(format!("{:03}", val), "255");
    }

    /// ATZ puts back what AT&W saved for this port, S-registers included.
    #[test]
    fn test_atz_resets_s_regs() {
        let _g = lock_global_state();
        let _cfg = config::CONFIG_TEST_LOCK.blocking_lock();
        struct Restore(Option<config::Config>);
        impl Drop for Restore {
            fn drop(&mut self) {
                config::swap_config_for_test(self.0.take());
            }
        }
        let id = SerialPortId::A;
        let mut cfg = config::Config::default();
        cfg.port_mut(id).s_regs = "1,0,43,13,10,8,2,33,2,6,14,95,50".into();
        cfg.port_mut(id).x_code = 2;
        let saved = parse_s_regs(&cfg.port(id).s_regs);
        let _restore = Restore(config::swap_config_for_test(Some(cfg)));
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (mut state, written) = mock_modem_state(id, rt.handle().clone());
        process_at_command(&mut state, "ATS7=99S0=5X0");
        assert_eq!((state.s_regs[7], state.s_regs[0], state.x_code), (99, 5, 0), "positive control");
        written.lock().unwrap().clear();
        process_at_command(&mut state, "ATZ");
        assert_eq!(state.s_regs, saved);
        assert_eq!(state.x_code, 2);
        assert_eq!(&*written.lock().unwrap(), b"\r\nOK\r\n");
    }

    #[test]
    fn test_s_reg_case_insensitive() {
        let mut echo = true;
        // Lowercase 'ats0?' should work (uppercased internally)
        assert_eq!(parse("ats0?", &mut echo), vec![AtResult::SRegQuery(0)]);
        assert_eq!(parse("ats0=5", &mut echo), vec![AtResult::SRegSet(0, 5)]);
    }

    // ─── +++ escape detection ────────────────────────────

    /// Default S2/S12: `+` and one second.
    fn plus_defaults() -> (u8, Duration) {
        (S_REG_DEFAULTS[2], Duration::from_millis(S_REG_DEFAULTS[12] as u64 * 20))
    }

    /// A detector whose line has been silent for five seconds before `t0`.
    fn quiet_detector(t0: Instant) -> PlusEscape {
        PlusEscape::new(t0 - Duration::from_secs(5))
    }

    /// Feed `data` at `now` through the real detector; return what it forwards.
    fn plus_feed(det: &mut PlusEscape, data: &[u8], now: Instant) -> Vec<u8> {
        let (esc, guard) = plus_defaults();
        let mut forward = Vec::new();
        det.feed(data, esc, guard, now, &mut forward, None);
        forward
    }

    fn plus_poll(det: &mut PlusEscape, now: Instant) -> PlusPoll {
        let (esc, guard) = plus_defaults();
        det.poll(esc, guard, now, None)
    }

    #[test]
    fn test_plus_escape_with_guard_time() {
        let t0 = Instant::now();
        let mut det = quiet_detector(t0);
        // Long silence already present (5 seconds ago).  Send +++.
        assert!(plus_feed(&mut det, b"+++", t0).is_empty(), "should hold +++ bytes");
        assert_eq!(det.plus_count, 3);
        let (_, guard) = plus_defaults();
        assert_eq!(plus_poll(&mut det, t0 + guard / 2), PlusPoll::Idle, "trailing guard not yet met");
        assert_eq!(plus_poll(&mut det, t0 + guard), PlusPoll::Escape);
        assert_eq!(det.plus_count, 0);
    }

    #[test]
    fn test_plus_no_guard_before() {
        let t0 = Instant::now();
        let mut det = PlusEscape::new(t0); // just now — no silence
        // Without guard time before, the '+' chars should be forwarded
        assert_eq!(plus_feed(&mut det, b"+++", t0), b"+++");
        assert_eq!(det.plus_count, 0);
    }

    #[test]
    fn test_plus_interrupted_by_data() {
        let t0 = Instant::now();
        let mut det = quiet_detector(t0);
        // Send ++ then 'a' — should flush the two pluses and the 'a'
        assert_eq!(plus_feed(&mut det, b"++a", t0), b"++a");
        assert_eq!(det.plus_count, 0);
    }

    #[test]
    fn test_plus_partial_two() {
        let t0 = Instant::now();
        let mut det = quiet_detector(t0);
        assert!(plus_feed(&mut det, b"++", t0).is_empty(), "should hold ++ bytes");
        assert_eq!(det.plus_count, 2);
        // Then a non-plus byte arrives
        assert_eq!(plus_feed(&mut det, b"x", t0), b"++x");
        assert_eq!(det.plus_count, 0);
    }

    #[test]
    fn test_plus_four_pluses() {
        let t0 = Instant::now();
        let mut det = quiet_detector(t0);
        // Send ++++: first three are held, fourth flushes all
        assert_eq!(plus_feed(&mut det, b"++++", t0), b"++++");
        assert_eq!(det.plus_count, 0);
        let (_, guard) = plus_defaults();
        assert_eq!(plus_poll(&mut det, t0 + guard * 2), PlusPoll::Idle, "four is not an escape");
    }

    #[test]
    fn test_normal_data_passes_through() {
        let t0 = Instant::now();
        let mut det = quiet_detector(t0);
        assert_eq!(plus_feed(&mut det, b"hello world", t0), b"hello world");
    }

    /// **One or two escape characters followed by silence are data.**  They
    /// used to be held until the next keystroke, so a lone `+` typed at a
    /// remote's prompt after a pause never arrived.  Once guard time passes
    /// without a third they are released, and released once.
    #[test]
    fn test_plus_short_of_three_is_released_after_guard_time() {
        let (_, guard) = plus_defaults();
        for held in [1usize, 2] {
            let t0 = Instant::now();
            let mut det = quiet_detector(t0);
            let pluses = vec![b'+'; held];
            assert!(plus_feed(&mut det, &pluses, t0).is_empty());
            assert_eq!(plus_poll(&mut det, t0 + guard / 2), PlusPoll::Idle, "released early");
            assert_eq!(plus_poll(&mut det, t0 + guard), PlusPoll::Release(pluses.clone()));
            assert_eq!(det.plus_count, 0);
            assert_eq!(plus_poll(&mut det, t0 + guard * 3), PlusPoll::Idle, "released twice");
            // A release only happens once guard time has passed since the
            // last of them, so the line is quiet again and the next `+` can
            // begin a fresh sequence -- held, and released in its turn.
            let t1 = t0 + guard + guard / 4;
            assert!(plus_feed(&mut det, b"+", t1).is_empty(), "a + after the release starts afresh");
            assert_eq!(plus_poll(&mut det, t1 + guard), PlusPoll::Release(b"+".to_vec()));
        }
    }

    /// The give-up is measured from the *latest* escape character, so a
    /// sequence typed at an even pace inside guard time still escapes.
    #[test]
    fn test_plus_give_up_runs_from_the_latest_escape_char() {
        let (_, guard) = plus_defaults();
        let t0 = Instant::now();
        let step = guard * 3 / 4;
        let mut det = quiet_detector(t0);
        assert!(plus_feed(&mut det, b"+", t0).is_empty());
        assert_eq!(plus_poll(&mut det, t0 + step), PlusPoll::Idle);
        assert!(plus_feed(&mut det, b"+", t0 + step).is_empty());
        assert_eq!(plus_poll(&mut det, t0 + step * 2), PlusPoll::Idle);
        assert!(plus_feed(&mut det, b"+", t0 + step * 2).is_empty());
        assert_eq!(plus_poll(&mut det, t0 + step * 2 + guard), PlusPoll::Escape);
    }

    /// **A stale `+` is data even when the next byte beats the poll.**  The
    /// online loops read before they poll, so after `+` and a pause the next
    /// characters can reach `feed` while the first is still held.  They must
    /// not continue its run: `+`, a pause, then `++` is not an escape.
    #[test]
    fn test_a_stale_plus_is_released_by_the_next_byte_not_continued() {
        let (_, guard) = plus_defaults();
        let t0 = Instant::now();
        let mut det = quiet_detector(t0);
        assert!(plus_feed(&mut det, b"+", t0).is_empty());
        let t1 = t0 + guard + guard / 20; // no poll in between
        assert_eq!(plus_feed(&mut det, b"++", t1), b"+", "the stale + goes out first");
        assert_eq!(det.plus_count, 2, "the two quick ones are a fresh run");
        assert_eq!(plus_poll(&mut det, t1 + guard), PlusPoll::Release(b"++".to_vec()), "not an escape");
        // Three held past guard time is the escape itself and is left to `poll`.
        let mut det = quiet_detector(t0);
        assert!(plus_feed(&mut det, b"+++", t0).is_empty());
        assert_eq!(plus_poll(&mut det, t0 + guard), PlusPoll::Escape);
    }

    /// S12 = 0 (and S2 > 127) disable detection: nothing is ever held.
    #[test]
    fn test_plus_disabled_holds_nothing() {
        let t0 = Instant::now();
        let mut det = quiet_detector(t0);
        let mut forward = Vec::new();
        det.feed(b"+", b'+', Duration::ZERO, t0, &mut forward, None);
        assert_eq!(forward, b"+");
        assert_eq!(det.poll(b'+', Duration::ZERO, t0 + Duration::from_secs(9), None), PlusPoll::Idle);
    }

    // ─── Serial-port descriptions ────────────────────────

    /// Build a `SerialPortType::UsbPort` with the fields a test cares about.
    fn usb(
        manufacturer: Option<&str>,
        product: Option<&str>,
        serial_number: Option<&str>,
    ) -> serialport::SerialPortType {
        serialport::SerialPortType::UsbPort(serialport::UsbPortInfo {
            vid: 0x0403,
            pid: 0x6001,
            serial_number: serial_number.map(str::to_string),
            manufacturer: manufacturer.map(str::to_string),
            product: product.map(str::to_string),
            // `UsbPortInfo::interface` exists only under serialport's
            // `usbportinfo-interface` feature, which we do not enable — so the
            // field is absent here and must not be named.
        })
    }

    /// The manufacturer leads the short label, because that is the word an
    /// operator recognises when telling two adapters apart.  This is the case
    /// that produced the `/dev/ttyUSB0 -- FTDI` row.
    #[test]
    fn test_describe_usb_port_prefers_manufacturer_for_summary() {
        let (summary, detail) = describe_port_type(&usb(
            Some("FTDI"),
            Some("FT232R USB UART"),
            Some("A5XK3RJT"),
        ));
        assert_eq!(summary, "FTDI");
        assert_eq!(detail, "FT232R USB UART \u{2014} FTDI (SN A5XK3RJT) [USB 0403:6001]");
    }

    /// A descriptor with only a product still yields a useful label rather than
    /// falling through to the hex ids.
    #[test]
    fn test_describe_usb_port_falls_back_to_product() {
        let (summary, detail) = describe_port_type(&usb(None, Some("CP2102 UART"), None));
        assert_eq!(summary, "CP2102 UART");
        assert_eq!(detail, "CP2102 UART [USB 0403:6001]");
    }

    /// A descriptor with neither string is still distinguishable by VID:PID,
    /// which beats showing the operator nothing at all.
    #[test]
    fn test_describe_usb_port_with_no_strings_uses_ids() {
        let (summary, detail) = describe_port_type(&usb(None, None, None));
        assert_eq!(summary, "USB 0403:6001");
        assert_eq!(detail, "[USB 0403:6001]");
    }

    /// A maker that merely repeats the product must not be printed twice.
    #[test]
    fn test_describe_usb_port_does_not_repeat_identical_maker_and_product() {
        let (_, detail) = describe_port_type(&usb(Some("FTDI"), Some("FTDI"), None));
        assert_eq!(detail, "FTDI [USB 0403:6001]");
    }

    /// A built-in UART (a Pi's ttyAMA0, an ISA 16550) reports Unknown.  An
    /// empty summary is deliberate — the row shows the bare path instead of
    /// labelling an ordinary port "Unknown".
    #[test]
    fn test_describe_unknown_port_has_no_summary() {
        let (summary, detail) = describe_port_type(&serialport::SerialPortType::Unknown);
        assert!(summary.is_empty(), "got {summary:?}");
        assert!(detail.is_empty(), "got {detail:?}");
    }

    #[test]
    fn test_describe_pci_and_bluetooth_ports() {
        let (s, _) = describe_port_type(&serialport::SerialPortType::PciPort);
        assert_eq!(s, "PCI");
        let (s, _) = describe_port_type(&serialport::SerialPortType::BluetoothPort);
        assert_eq!(s, "Bluetooth");
    }

    /// The path identifies the port, so it survives; the description is what
    /// gets trimmed to fit a narrow terminal.
    #[test]
    fn test_port_row_fits_width_without_sacrificing_the_path() {
        // Comfortable width: both parts intact.
        assert_eq!(port_row("/dev/ttyUSB0", "FTDI", 50), "/dev/ttyUSB0 -- FTDI");

        // A PETSCII-width row (30) still fits this pair exactly.
        let row = port_row("/dev/ttyUSB0", "FTDI", 30);
        assert_eq!(row, "/dev/ttyUSB0 -- FTDI");
        assert!(row.chars().count() <= 30);

        // Tight: the summary is clipped, the path is not.  12-char path + the
        // 4-char separator leaves exactly 6 columns of description.
        let row = port_row("/dev/ttyUSB0", "Silicon Labs", 22);
        assert_eq!(row, "/dev/ttyUSB0 -- Silico");
        assert_eq!(row.chars().count(), 22, "should fill the width exactly");
        assert!(row.starts_with("/dev/ttyUSB0"));

        // Too tight for any useful description: drop it, keep the path whole.
        assert_eq!(port_row("/dev/ttyUSB0", "FTDI", 15), "/dev/ttyUSB0");

        // No description at all: just the path, no dangling separator.
        assert_eq!(port_row("/dev/ttyAMA0", "", 40), "/dev/ttyAMA0");

        // Only when the path itself overflows is it truncated (prior behaviour).
        let row = port_row("/dev/serial/by-id/usb-FTDI-if00-port0", "FTDI", 20);
        assert!(row.chars().count() <= 20, "{row:?}");
        assert!(row.ends_with("..."), "{row:?}");
    }

    // ─── Misc ────────────────────────────────────────────

    #[test]
    fn test_list_serial_ports_no_panic() {
        // Just verify it doesn't crash — result depends on hardware.  Whatever
        // it returns must be sorted by path and carry a non-empty detail (the
        // tooltip falls back to the path), since both are contracts the three
        // config UIs rely on.
        let ports = list_serial_ports_detailed();
        assert!(
            ports.windows(2).all(|w| w[0].name <= w[1].name),
            "detected ports must come back sorted: {ports:?}"
        );
        assert!(
            ports.iter().all(|p| !p.detail.is_empty()),
            "every port needs a tooltip string: {ports:?}"
        );
    }

    #[test]
    fn test_send_response_format() {
        // Verify the response format by checking the expected string
        let expected = "\r\nOK\r\n";
        let actual = format!("\r\n{}\r\n", "OK");
        assert_eq!(actual, expected);

        let expected_connect = "\r\nCONNECT 9600\r\n";
        let actual_connect = format!("\r\n{}\r\n", "CONNECT 9600");
        assert_eq!(actual_connect, expected_connect);
    }

    #[test]
    fn test_default_guard_time() {
        // S12 default of 50 (1/50ths of a second) = 1 second
        let guard = Duration::from_millis(S_REG_DEFAULTS[12] as u64 * 20);
        assert_eq!(guard, Duration::from_secs(1));
    }

    #[test]
    fn test_default_escape_char() {
        // S2 default is 43 = '+'
        assert_eq!(S_REG_DEFAULTS[2], b'+');
    }

    #[test]
    fn test_modem_mode_default() {
        assert_eq!(ModemMode::Command, ModemMode::Command);
        assert_ne!(ModemMode::Command, ModemMode::Online);
    }

    #[test]
    fn test_dial_target_parsing() {
        // Test the host:port parsing logic used in handle_dial
        let target = "telnetbible.com:6400";
        let (h, p) = target.rsplit_once(':').unwrap();
        assert_eq!(h, "telnetbible.com");
        assert_eq!(p.parse::<u16>().unwrap(), 6400);

        // No port defaults to 23
        let target2 = "somehost.com";
        assert!(target2.rsplit_once(':').is_none() || {
            let (_, p) = target2.rsplit_once(':').unwrap();
            p.parse::<u16>().is_err()
        });
    }

    #[test]
    fn test_restart_serial_flag() {
        let _g = lock_global_state();
        for id in SERIAL_PORT_IDS {
            SERIAL_RESTART[id.index()].store(false, Ordering::SeqCst);
            assert!(!SERIAL_RESTART[id.index()].load(Ordering::SeqCst));

            restart_serial(id);
            assert!(SERIAL_RESTART[id.index()].load(Ordering::SeqCst));

            // Reset for other tests
            SERIAL_RESTART[id.index()].store(false, Ordering::SeqCst);
        }
    }

    /// `restart_serial(A)` does NOT touch Port B's restart flag, and
    /// vice versa.  This is the dual-port isolation invariant: saving
    /// one port's settings must not preempt the other.
    #[test]
    fn test_restart_serial_isolated_per_port() {
        let _g = lock_global_state();
        for id in SERIAL_PORT_IDS {
            SERIAL_RESTART[id.index()].store(false, Ordering::SeqCst);
        }
        restart_serial(SerialPortId::A);
        assert!(SERIAL_RESTART[SerialPortId::A.index()].load(Ordering::SeqCst));
        assert!(
            !SERIAL_RESTART[SerialPortId::B.index()].load(Ordering::SeqCst),
            "restarting Port A must not flip Port B's flag"
        );
        for id in SERIAL_PORT_IDS {
            SERIAL_RESTART[id.index()].store(false, Ordering::SeqCst);
        }
    }

    /// **A save restarts only the ports whose own settings changed.**  Every
    /// serial Save used to restart both ports, cutting off whoever was on the
    /// one nobody touched.  A shared setting -- read when it is used -- restarts
    /// neither.
    #[test]
    fn test_ports_changed_names_only_the_changed_port() {
        let before = config::Config::default();
        assert!(ports_changed(&before, &before).is_empty(), "no change, no restart");
        let mut after = before.clone();
        after.serial_b.baud = 1200;
        assert_eq!(ports_changed(&before, &after), vec![SerialPortId::B]);
        after.serial_a.backspace = "rubout".into();
        assert_eq!(ports_changed(&before, &after), vec![SerialPortId::A, SerialPortId::B]);
        let mut shared = before.clone();
        shared.allow_peer_dial = !shared.allow_peer_dial;
        assert!(ports_changed(&before, &shared).is_empty(), "a shared setting restarts nothing");
    }

    /// **Every kind of connection a restart would drop reads as live**, and a
    /// port whose thread has ended reads as free.  The restart warnings on the
    /// telnet port screen, the web page and the desktop editor all ask this.
    #[test]
    fn test_port_session_live_sees_every_kind_of_connection() {
        let _g = lock_global_state();
        let id = SerialPortId::B;
        let idx = id.index();
        let clear = || {
            BRIDGE_ACTIVE[idx].store(false, Ordering::SeqCst);
            MODEM_ONLINE[idx].store(false, Ordering::SeqCst);
            MODEM_PARKED[idx].store(false, Ordering::SeqCst);
            KERMIT_LAST_RX[idx].store(0, Ordering::SeqCst);
        };
        clear();
        if crate::relay::slave_link_state(idx) == crate::relay::SlaveLinkState::Bridging {
            return; // another test holds the relay state; nothing to measure
        }
        assert!(!port_session_live(id), "an idle port is not live");
        for (what, flag) in [
            ("console bridge", &BRIDGE_ACTIVE[idx]),
            ("modem call online", &MODEM_ONLINE[idx]),
            ("modem call parked by +++", &MODEM_PARKED[idx]),
        ] {
            flag.store(true, Ordering::SeqCst);
            assert!(port_session_live(id), "a {what} must read as live");
            clear();
        }
        note_kermit_traffic(idx);
        assert!(port_session_live(id), "Kermit traffic just now is a transfer in progress");
        // A slave's link: a master user on a console or modem port is a
        // session; a Kermit-mode port's standing link is not, by itself.
        use crate::relay::SlaveLinkState as L;
        assert!(relay_link_is_a_session(L::Bridging, false));
        assert!(!relay_link_is_a_session(L::Bridging, true), "a linked Kermit port is not busy");
        assert!(!relay_link_is_a_session(L::Registered, false), "registered is idle");
        // Keyed on what runs, not on the config: the relay thread raises the
        // flag and its guard drops it.
        KERMIT_RELAY_RUNNING[idx].store(true, Ordering::SeqCst);
        drop(KermitRelayRunning { idx });
        assert!(!KERMIT_RELAY_RUNNING[idx].load(Ordering::SeqCst), "the relay's flag outlives it");
        let src = include_str!("serial.rs").replace("\r\n", "\n");
        let tick = &src[src.find("fn kermit_slave_relay_tick(").expect("the relay tick")..];
        let tick = &tick[..tick.find("\n}\n").expect("its end")];
        assert!(
            tick.contains("KERMIT_RELAY_RUNNING[idx].store(true, Ordering::SeqCst);\n    let _running = KermitRelayRunning { idx };"),
            "the Kermit relay no longer says it is running"
        );
        let live = &src[src.find("pub fn port_session_live(").expect("port_session_live")..];
        let live = &live[..live.find("\n}\n").expect("its end")];
        assert!(!live.contains("get_config"), "port_session_live reads the saved config again");
        // The window itself, without waiting fifteen seconds for it.
        let w = KERMIT_LIVE_WINDOW.as_millis() as u64;
        assert!(!kermit_traffic_recent(0, w * 10), "never seen is not recent");
        assert!(kermit_traffic_recent(1000, 1000 + w - 1));
        assert!(!kermit_traffic_recent(1000, 1000 + w));
        // And a port whose thread ends is free again, however it ended.
        MODEM_ONLINE[idx].store(true, Ordering::SeqCst);
        MODEM_PARKED[idx].store(true, Ordering::SeqCst);
        drop(PortLiveGuard { idx });
        assert!(!port_session_live(id), "a closed port still reads as busy");
        clear();
    }

    /// `SerialPortId::label` and `SerialPortId::index` agree with the
    /// concrete dispatch in the rest of the module.  These look
    /// trivial but they're load-bearing for every per-port array
    /// access; pin them so a future rename can't silently swap A↔B.
    /// Field-reported: `ATDT ethernetgateway` intermittently answered ERROR
    /// from an SC126, and the same line worked when retyped.  The gateway's own
    /// log settled it — `"CCatdt ethernetgateway"`, two XMODEM `C` handshake
    /// bytes left in flight by a download that stopped early, arriving as the
    /// first characters of the next command line.  Nothing legitimate precedes
    /// `AT`, so the command is found rather than refused.
    #[test]
    fn test_debris_before_at_is_skipped() {
        // The exact line from the log.
        assert_eq!(
            skip_to_at("CCatdt ethernetgateway"),
            Some("atdt ethernetgateway")
        );
        // Other protocol debris that is printable: NAK and CAN are control
        // bytes and never reach here, but 'C' and stray text do.
        assert_eq!(skip_to_at("CCCATDT host:23"), Some("ATDT host:23"));
        assert_eq!(skip_to_at("junkATZ"), Some("ATZ"));
        // A clean line is returned unchanged, so the normal path is untouched.
        assert_eq!(skip_to_at("ATDT ethernetgateway"), Some("ATDT ethernetgateway"));
        assert_eq!(skip_to_at("AT"), Some("AT"));
        // No AT at all stays an error, and so does a non-ASCII line.
        assert_eq!(skip_to_at("CCCC"), None);
        assert_eq!(skip_to_at(""), None);
        assert_eq!(skip_to_at("\u{c1}TDT host"), None);
        // Only the *first* AT matters: the rest is the command's own text.
        assert_eq!(skip_to_at("xxATDT at.example.com"), Some("ATDT at.example.com"));
    }

    /// The whole line still parses after the debris is skipped — the point is a
    /// working dial, not a tidier string.
    #[test]
    fn test_command_with_debris_parses_as_the_dial_it_is() {
        let mut echo = true;
        let cleaned = skip_to_at("CCatdt ethernetgateway").unwrap();
        let results = parse_at_command(cleaned, &mut echo, &mut true, &mut false, (true, true, false));
        assert!(
            matches!(results.first(), Some(AtResult::Dial(t)) if t.eq_ignore_ascii_case("t ethernetgateway")
                || t.eq_ignore_ascii_case("ethernetgateway")),
            "expected a dial, got {results:?}"
        );
    }

    #[test]
    fn test_serial_port_id_label_and_index() {
        assert_eq!(SerialPortId::A.label(), "A");
        assert_eq!(SerialPortId::B.label(), "B");
        assert_eq!(SerialPortId::A.index(), 0);
        assert_eq!(SerialPortId::B.index(), 1);
        assert_eq!(SERIAL_PORT_IDS, [SerialPortId::A, SerialPortId::B]);
    }

    /// Build a Config with a single port configured the way the caller
    /// wants and the other port left at defaults (which is `enabled =
    /// false`, so it never satisfies `check_console_bridge_eligible`).
    fn cfg_with_serial(
        id: SerialPortId,
        enabled: bool,
        mode: &str,
        port: &str,
    ) -> config::Config {
        let mut cfg = config::Config::default();
        let p = cfg.port_mut(id);
        p.enabled = enabled;
        p.mode = mode.into();
        p.port = port.into();
        cfg
    }

    /// Every setting a standing registration depends on must move the
    /// fingerprint, or a config change would leave the master holding a
    /// registration made under settings that no longer exist.
    #[test]
    fn test_slave_link_fingerprint_tracks_every_relevant_setting() {
        let base = cfg_with_serial(SerialPortId::A, true, "modem", "/dev/ttyUSB0");
        let id = SerialPortId::A;
        let start = slave_link_fingerprint(&base, id);

        // Same config, same fingerprint — no spurious re-registration.
        assert_eq!(slave_link_fingerprint(&base, id), start);

        let mut c = base.clone();
        c.gateway_role = "master".into();
        assert_ne!(slave_link_fingerprint(&c, id), start, "role");

        let mut c = base.clone();
        c.slave_master_host = "192.168.1.9".into();
        assert_ne!(slave_link_fingerprint(&c, id), start, "master host");

        let mut c = base.clone();
        c.slave_master_port = 2223;
        assert_ne!(slave_link_fingerprint(&c, id), start, "master port");

        let mut c = base.clone();
        c.slave_master_username = "someone".into();
        assert_ne!(slave_link_fingerprint(&c, id), start, "master username");

        let mut c = base.clone();
        c.slave_master_password = "different".into();
        assert_ne!(slave_link_fingerprint(&c, id), start, "master password");

        let mut c = base.clone();
        c.port_mut(id).enabled = false;
        assert_ne!(slave_link_fingerprint(&c, id), start, "port enabled");

        let mut c = base.clone();
        c.port_mut(id).mode = "console".into();
        assert_ne!(slave_link_fingerprint(&c, id), start, "port mode");

        let mut c = base.clone();
        c.port_mut(id).port = "/dev/ttyUSB1".into();
        assert_ne!(slave_link_fingerprint(&c, id), start, "device path");
    }

    /// The CP/M endpoint has no serial port of its own, so its registration
    /// depends on the master half only — and must react to all of it.
    #[test]
    fn test_slave_master_fingerprint_covers_the_master_half() {
        let base = cfg_with_serial(SerialPortId::A, true, "modem", "/dev/ttyUSB0");
        let start = slave_master_fingerprint(&base);
        assert_eq!(slave_master_fingerprint(&base), start);

        for mutate in [
            (|c: &mut config::Config| c.gateway_role = "master".into()) as fn(&mut config::Config),
            |c: &mut config::Config| c.slave_master_host = "10.0.0.9".into(),
            |c: &mut config::Config| c.slave_master_port = 2299,
            |c: &mut config::Config| c.slave_master_username = "other".into(),
            |c: &mut config::Config| c.slave_master_password = "other".into(),
        ] {
            let mut c = base.clone();
            mutate(&mut c);
            assert_ne!(slave_master_fingerprint(&c), start);
        }

        // A serial port's own settings are not part of the CP/M endpoint's
        // registration, so they must not force it to re-announce.
        let mut c = base.clone();
        c.port_mut(SerialPortId::A).mode = "console".into();
        c.port_mut(SerialPortId::B).enabled = true;
        assert_eq!(slave_master_fingerprint(&c), start);

        // ...but the per-port fingerprint still builds on this one, so a change
        // to the master half moves both.
        let mut c = base.clone();
        c.slave_master_host = "10.0.0.9".into();
        assert_ne!(
            slave_link_fingerprint(&c, SerialPortId::A),
            slave_link_fingerprint(&base, SerialPortId::A)
        );
    }

    /// ...and nothing else may, or every unrelated edit (a weather location, a
    /// timeout) would drop and re-form both slaves' registrations.
    #[test]
    fn test_slave_link_fingerprint_ignores_unrelated_settings() {
        let base = cfg_with_serial(SerialPortId::A, true, "modem", "/dev/ttyUSB0");
        let id = SerialPortId::A;
        let start = slave_link_fingerprint(&base, id);

        let mut c = base.clone();
        c.weather_location = "London, GB".into();
        c.verbose = true;
        c.telnet_port = 9999;
        c.allow_peer_dial = !c.allow_peer_dial;
        c.groq_api_key = "sk-whatever".into();
        assert_eq!(
            slave_link_fingerprint(&c, id),
            start,
            "unrelated settings must not force a re-registration"
        );

        // The *other* port's settings are also unrelated to this one's.
        let mut c = base.clone();
        c.port_mut(SerialPortId::B).mode = "console".into();
        c.port_mut(SerialPortId::B).port = "/dev/ttyUSB7".into();
        assert_eq!(slave_link_fingerprint(&c, id), start, "other port");
    }

    /// The two ports fingerprint independently, so Port B re-registering never
    /// looks like a change to Port A.
    #[test]
    fn test_slave_link_fingerprint_is_per_port() {
        let mut cfg = cfg_with_serial(SerialPortId::A, true, "modem", "/dev/ttyUSB0");
        {
            let b = cfg.port_mut(SerialPortId::B);
            b.enabled = true;
            b.mode = "modem".into();
            b.port = "/dev/ttyUSB1".into();
        }
        assert_ne!(
            slave_link_fingerprint(&cfg, SerialPortId::A),
            slave_link_fingerprint(&cfg, SerialPortId::B)
        );
    }

    /// `check_console_bridge_eligible` rejects a disabled port.
    #[test]
    fn test_console_bridge_eligible_rejects_disabled() {
        let cfg = cfg_with_serial(SerialPortId::A, false, "console", "/dev/ttyUSB0");
        let err = check_console_bridge_eligible(&cfg, SerialPortId::A).unwrap_err();
        assert!(err.contains("not enabled"), "got {:?}", err);
    }

    /// `check_console_bridge_eligible` rejects modem mode.
    #[test]
    fn test_console_bridge_eligible_rejects_modem_mode() {
        let cfg = cfg_with_serial(SerialPortId::A, true, "modem", "/dev/ttyUSB0");
        let err = check_console_bridge_eligible(&cfg, SerialPortId::A).unwrap_err();
        assert!(err.contains("modem mode"), "got {:?}", err);
    }

    /// `check_console_bridge_eligible` rejects a Kermit-server-mode port
    /// (Serial Gateway only bridges console-mode ports) and names the
    /// actual mode in the error rather than always saying "modem".
    #[test]
    fn test_console_bridge_eligible_rejects_kermit_mode() {
        let cfg = cfg_with_serial(SerialPortId::A, true, "kermit", "/dev/ttyUSB0");
        let err = check_console_bridge_eligible(&cfg, SerialPortId::A).unwrap_err();
        assert!(err.contains("kermit mode"), "got {:?}", err);
        assert!(err.contains("not console mode"), "got {:?}", err);
    }

    /// `commit_kermit_upload` (the on_file disk-commit hook for the
    /// serial Kermit-server paths) actually writes a received file to
    /// disk under `transfer_dir`.  Regression guard: the receiver only
    /// buffers uploads in memory, so a no-op hook silently loses them.
    #[test]
    fn test_commit_kermit_upload_writes_file() {
        let dir = std::env::temp_dir().join("xmodem_test_kermit_upload");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let rx = crate::kermit::KermitReceive {
            filename: "hello.txt".to_string(),
            data: b"kermit upload payload".to_vec(),
            declared_size: Some(21),
            text_declared: false,
            modtime: None,
            mode: None,
            flavor: crate::kermit::KermitFlavor::Unknown(String::new()),
            resumed: false,
            subdir: String::new(),
        };
        commit_kermit_upload(SerialPortId::A.label(), &dir, &rx).expect("saved");

        let saved = std::fs::read(dir.join("hello.txt")).expect("file should be saved");
        assert_eq!(saved, b"kermit upload payload");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `commit_kermit_upload` rejects a path-traversal filename rather
    /// than writing outside `transfer_dir`.
    #[test]
    fn test_commit_kermit_upload_rejects_unsafe_filename() {
        let dir = std::env::temp_dir().join("xmodem_test_kermit_upload_unsafe");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let rx = crate::kermit::KermitReceive {
            filename: "../escape.txt".to_string(),
            data: b"should not be written".to_vec(),
            declared_size: None,
            text_declared: false,
            modtime: None,
            mode: None,
            flavor: crate::kermit::KermitFlavor::Unknown(String::new()),
            resumed: false,
            subdir: String::new(),
        };
        assert!(commit_kermit_upload(SerialPortId::A.label(), &dir, &rx).is_err());

        // Nothing escaped the transfer dir.
        assert!(!dir.parent().unwrap().join("escape.txt").exists());
        assert!(!dir.join("escape.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A re-upload of an existing name is renamed DOS/Kermit-style, not
    /// dropped and not overwritten: the original survives and the second
    /// upload lands under a numbered name.
    #[test]
    fn test_commit_kermit_upload_renames_on_collision() {
        let dir = std::env::temp_dir().join("xmodem_test_kermit_upload_collision");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mk = |data: &[u8]| crate::kermit::KermitReceive {
            filename: "dup.txt".to_string(),
            data: data.to_vec(),
            declared_size: None,
            text_declared: false,
            modtime: None,
            mode: None,
            flavor: crate::kermit::KermitFlavor::Unknown(String::new()),
            resumed: false,
            subdir: String::new(),
        };
        commit_kermit_upload(SerialPortId::A.label(), &dir, &mk(b"first")).unwrap();
        commit_kermit_upload(SerialPortId::A.label(), &dir, &mk(b"second")).unwrap();
        commit_kermit_upload(SerialPortId::A.label(), &dir, &mk(b"third")).unwrap();

        // Original untouched; the collisions land under dup0/dup1 (stem
        // is under 8 chars, so the number is appended).
        assert_eq!(std::fs::read(dir.join("dup.txt")).unwrap(), b"first");
        assert_eq!(std::fs::read(dir.join("dup0.txt")).unwrap(), b"second");
        assert_eq!(std::fs::read(dir.join("dup1.txt")).unwrap(), b"third");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// End-to-end wiring guard: a real Kermit client upload driven
    /// through the same `kermit_server_with_outcome` + `commit_kermit_upload`
    /// path the serial Kermit-server modes use must land the file on
    /// disk.  This is the regression the earlier `|_| {}` no-op hook
    /// silently failed — the direct-helper tests above pass even against
    /// that bug, so this one exercises the server → on_file wiring.
    #[tokio::test]
    async fn test_kermit_server_upload_persists_via_on_file() {
        let dir = std::env::temp_dir()
            .join(format!("xmodem_kermit_serial_upload_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir_for_server = dir.clone();

        let payload: Vec<u8> = b"kermit serial server upload payload".to_vec();
        let payload_for_client = payload.clone();

        let (server_side, client_side) = tokio::io::duplex(65536);
        let (mut s_read, mut s_write) = tokio::io::split(server_side);
        let (mut c_read, mut c_write) = tokio::io::split(client_side);

        // Server: the exact hook the serial Kermit-server paths install.
        let server = tokio::spawn(async move {
            crate::kermit::kermit_server_with_outcome(
                &mut s_read,
                &mut s_write,
                false,
                false,
                false,
                |rx| commit_kermit_upload(SerialPortId::A.label(), &dir_for_server, rx),
            )
            .await
        });

        // Client: push one file, then drop the writer so the server's
        // dispatch read EOFs and it returns (after committing via on_file).
        let client = async move {
            let kfile = crate::kermit::KermitSendFile {
                name: "uploaded.txt",
                data: &payload_for_client,
                modtime: None,
                mode: None,
            };
            crate::kermit::kermit_send(&mut c_read, &mut c_write, &[kfile], false, false, false)
                .await
                .expect("client send should succeed");
            drop(c_write);
        };

        // Bound the exchange so a wiring/protocol regression fails fast
        // instead of hanging.
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            client.await;
            server.await.unwrap().expect("server should end cleanly");
        })
        .await
        .expect("kermit upload round-trip timed out");

        let saved = std::fs::read(dir.join("uploaded.txt"))
            .expect("uploaded file must be committed to disk");
        assert_eq!(saved, payload);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A Kermit-server (and a console) port is never a peer-dial target,
    /// and peer-dial requires the opt-in + an enabled modem port with a
    /// device.  Pins the picker/`ATD`-target eligibility so a future edit
    /// can't regress kermit back into the "ring a port that never
    /// answers" class of bug.
    #[test]
    fn test_peer_dial_target_eligible_matrix() {
        let with = |enabled, mode, port, allow| {
            let mut cfg = cfg_with_serial(SerialPortId::A, enabled, mode, port);
            cfg.allow_peer_dial = allow;
            cfg
        };
        // Only an enabled modem port with a device, peer-dial on, qualifies.
        assert!(peer_dial_target_eligible(&with(true, "modem", "/dev/ttyUSB0", true), SerialPortId::A));
        // Kermit and console ports are never peer-dial targets.
        assert!(!peer_dial_target_eligible(&with(true, "kermit", "/dev/ttyUSB0", true), SerialPortId::A));
        assert!(!peer_dial_target_eligible(&with(true, "console", "/dev/ttyUSB0", true), SerialPortId::A));
        // Modem port still excluded when disabled, deviceless, or peer-dial off.
        assert!(!peer_dial_target_eligible(&with(false, "modem", "/dev/ttyUSB0", true), SerialPortId::A));
        assert!(!peer_dial_target_eligible(&with(true, "modem", "", true), SerialPortId::A));
        assert!(!peer_dial_target_eligible(&with(true, "modem", "/dev/ttyUSB0", false), SerialPortId::A));
    }

    /// The console registration loop re-reads the master settings on every
    /// pass.  It once copied host, port, user and password before its `loop`,
    /// so a change to any of them (not a port setting, so no restart) reached
    /// it as `Reconfigured` and re-registered with the *old* master -- while
    /// the fingerprint it then waited on was formed from the new config, so
    /// the change was never seen again.  The Kermit tick always re-read.
    #[test]
    fn test_the_console_register_loop_rereads_the_master_each_pass() {
        let src = include_str!("serial.rs").replace("\r\n", "\n");
        let tick = &src[src.find("fn console_slave_register_tick(").expect("the console tick")..];
        let tick = &tick[..tick.find("\n}\n").expect("its end")];
        // Spelled in pieces: `relay/tests.rs` counts the reconnect loops and
        // relay calls in this file by these very strings, and a test that
        // wrote them whole would be counted as one more of each.
        let loop_at = concat!("\n    lo", "op {\n");
        let body = &tick[tick.find(loop_at).expect("its loop")..];
        let read = body.find("let cfg = config::get_config();").expect("no config read inside the loop");
        let host = body.find("let host = cfg.slave_master_host.clone();").expect("host taken in the loop");
        let connect = body.find(concat!("connect_master", "_register(")).expect("the connect");
        assert!(read < host && host < connect, "the master is not re-read before each connect");
        assert!(
            body.contains("let registered_as = slave_link_fingerprint(&cfg, id);"),
            "the fingerprint is not the config the registration was made with"
        );
        let before = &tick[..tick.find(loop_at).unwrap()];
        assert!(!before.contains("let host ="), "a copy of the master is taken before the loop again");
    }

    /// The modem port's registration on a slave keeps the same rule as the
    /// console one above: what it is registered under is fixed *before* the
    /// connect, from the reading the connect uses.  It used to read the config
    /// again after connecting, so a master or password change that landed
    /// during the connect was already in the fingerprint the idle wait compared
    /// against -- and a registration made under the old settings stood.  The
    /// attempt counter now restarts on success, as its comment always said.
    #[test]
    fn test_the_modem_register_loop_fingerprints_what_it_connected_with() {
        let src = include_str!("serial.rs").replace("\r\n", "\n");
        let tick = &src[src.find("fn modem_slave_announce_tick(").expect("the modem tick")..];
        let tick = &tick[..tick.find("\n}\n").expect("its end")];
        let read = tick.find("let cfg = config::get_config();").expect("the config read");
        let host = tick.find("let host = cfg.slave_master_host.clone();").expect("host taken");
        let print = tick.find("let registered_as = slave_link_fingerprint(&cfg, id);").expect("fingerprint from that read");
        let connect = tick.find(concat!("connect_master", "_register(")).expect("the connect");
        assert!(read < host && host < print && print < connect, "the fingerprint is not formed before the connect");
        assert_eq!(tick.matches("get_config()").count(), 1, "a second config reading crept back in");
        let registered = tick.find("SlaveLinkState::Registered").expect("the success path");
        assert!(tick[connect..registered].contains("attempt = 0;"), "the attempt count is not reset on success");
    }

    /// The CP/M announcer waits the serial ports' brisk floor before it
    /// re-announces after a registration ends.  It used to go straight back to
    /// connecting, so two gateways behind one address -- each registration
    /// evicting the other's -- traded the CPM slot many times a second and
    /// tripped the master's per-address connection limit (measured live: two
    /// slaves on one Pi, ~100 master log lines a minute, every port from that
    /// address refused).  The wait is gated on a registration having been held
    /// in *this* pass -- the flag is made fresh each pass and set only on the
    /// success path -- so a failed connect keeps its own ladder and is never
    /// waited for twice.
    #[test]
    fn test_the_cpm_announcer_waits_before_it_re_announces() {
        let src = include_str!("serial.rs").replace("\r\n", "\n");
        let body = &src[src.find("pub async fn cpm_slave_announce(").expect("the announcer")..];
        let body = &body[..body.find("\n}\n").expect("its end")];
        let top = body.find("    loop {").expect("the loop");
        let fresh = body.find("let mut held = false;").expect("the flag");
        let stop = body.find("if stop.load(Ordering::SeqCst)").expect("the stop check");
        assert!(top < fresh && fresh < stop, "the flag is not made fresh each pass");
        assert_eq!(body.matches("held = true;").count(), 1, "the flag is set on more than one path");
        let held = body.find("held = true;").expect("a held registration is recorded");
        let connected = body.find("CONNECTED to master").expect("the success path");
        assert!(held < connected, "held is not set on the success path");
        let cleared = body.rfind("crate::relay::set_cpm_announced(false);").expect("the flag cleared");
        let wait = body.rfind("cpm_announce_backoff(&stop, RECONNECT_BACKOFF_MIN).await;").expect("the floor");
        assert!(cleared < wait, "the floor runs before the announced flag is cleared");
        let gate = body[..wait].rfind("if held {").expect("the wait is gated");
        assert!(cleared < gate, "the gate is not the one round the floor");
        assert!(!body[wait..].contains("Err(e)"), "the floor sits inside an arm, not after the match");
    }

    /// A console port on a slave is dedicated to the master and must be
    /// excluded from local dialing (round-5 HIGH: dialing it wedged the
    /// caller's serial thread on a bridge nothing services).
    #[test]
    fn test_console_relayed_to_master_matrix() {
        let with = |role: &str, enabled, mode, port| {
            let mut cfg = cfg_with_serial(SerialPortId::A, enabled, mode, port);
            cfg.gateway_role = role.into();
            cfg
        };
        // Slave + enabled console + device → relayed to master (not dialable).
        assert!(console_relayed_to_master(&with("slave", true, "console", "/dev/ttyUSB0"), SerialPortId::A));
        // Master / standalone role → a locally dialable console bridge.
        assert!(!console_relayed_to_master(&with("master", true, "console", "/dev/ttyUSB0"), SerialPortId::A));
        assert!(!console_relayed_to_master(&with("", true, "console", "/dev/ttyUSB0"), SerialPortId::A));
        // Non-console modes are never a relayed console, even on a slave.
        assert!(!console_relayed_to_master(&with("slave", true, "modem", "/dev/ttyUSB0"), SerialPortId::A));
        assert!(!console_relayed_to_master(&with("slave", true, "kermit", "/dev/ttyUSB0"), SerialPortId::A));
        // Disabled or deviceless console → not relayed.
        assert!(!console_relayed_to_master(&with("slave", false, "console", "/dev/ttyUSB0"), SerialPortId::A));
        assert!(!console_relayed_to_master(&with("slave", true, "console", ""), SerialPortId::A));
    }

    /// `check_console_bridge_eligible` rejects an unconfigured port.
    #[test]
    fn test_console_bridge_eligible_rejects_empty_port() {
        let cfg = cfg_with_serial(SerialPortId::A, true, "console", "");
        let err = check_console_bridge_eligible(&cfg, SerialPortId::A).unwrap_err();
        assert!(err.contains("no serial device"), "got {:?}", err);
    }

    /// `check_console_bridge_eligible` accepts a fully-configured
    /// console-mode setup.  This is the one and only positive case;
    /// every other config should be rejected.
    #[test]
    fn test_console_bridge_eligible_accepts_console() {
        let cfg = cfg_with_serial(SerialPortId::A, true, "console", "/dev/ttyUSB0");
        assert!(check_console_bridge_eligible(&cfg, SerialPortId::A).is_ok());
    }

    /// Eligibility is decided per-port.  Port A console-mode in cfg
    /// shouldn't satisfy a Port B query.
    #[test]
    fn test_console_bridge_eligible_per_port() {
        let cfg = cfg_with_serial(SerialPortId::A, true, "console", "/dev/ttyUSB0");
        assert!(check_console_bridge_eligible(&cfg, SerialPortId::A).is_ok());
        assert!(check_console_bridge_eligible(&cfg, SerialPortId::B).is_err());
    }

    /// The console-request slot starts empty, accepts a sender, and
    /// `take_console_request` drains it back to empty.  Critical for
    /// release semantics — a stuck slot would block all subsequent
    /// bridge requests until shutdown.
    #[test]
    fn test_console_request_slot_take_and_clear() {
        let _g = lock_global_state();
        let id = SerialPortId::A;
        // Drain anything left over from a previous test (the slot is
        // module-level state).
        let _ = take_console_request(id);
        assert!(
            take_console_request(id).is_none(),
            "slot should start empty"
        );

        let (tx, _rx) = tokio::sync::oneshot::channel();
        {
            let mut slot = CONSOLE_REQUEST[id.index()].lock().unwrap();
            *slot = Some(tx);
        }
        let taken = take_console_request(id);
        assert!(taken.is_some(), "take should return the queued sender");
        assert!(
            take_console_request(id).is_none(),
            "slot should be empty again after take"
        );
    }

    /// Port-A and Port-B console-request slots are independent —
    /// queuing one doesn't block the other.
    #[test]
    fn test_console_request_slots_per_port_independent() {
        let _g = lock_global_state();
        let _ = take_console_request(SerialPortId::A);
        let _ = take_console_request(SerialPortId::B);

        let (tx_a, _rx_a) = tokio::sync::oneshot::channel();
        {
            let mut slot = CONSOLE_REQUEST[SerialPortId::A.index()].lock().unwrap();
            *slot = Some(tx_a);
        }
        // Port B's slot must still be empty.
        let b_empty = {
            let slot = CONSOLE_REQUEST[SerialPortId::B.index()].lock().unwrap();
            slot.is_none()
        };
        assert!(b_empty, "queuing on A must not affect B");
        let _ = take_console_request(SerialPortId::A);
    }

    /// CONSOLE_BRIDGE_BUFSIZE is a sanity-bounded constant so a future
    /// edit can't accidentally make the future state pathologically
    /// large or set the buffer too small to amortize syscalls.
    #[test]
    fn test_console_bridge_bufsize_sane() {
        const _: () = assert!(
            CONSOLE_BRIDGE_BUFSIZE >= 256,
            "buffer too small to amortize per-byte read overhead"
        );
        const _: () = assert!(
            CONSOLE_BRIDGE_BUFSIZE <= 4096,
            "buffer is captured across an await — keep future state small"
        );
    }

    /// CONSOLE_DUPLEX_BUFSIZE governs how many bytes the duplex pair
    /// can hold before backpressure kicks in.  Too small and the
    /// console bridge stalls under burst traffic from a fast peer;
    /// too large and an idle bridge hoards memory.  16 KiB is the
    /// sweet spot used in production — assert it doesn't drift.
    #[test]
    fn test_console_duplex_bufsize_sane() {
        const _: () = assert!(
            CONSOLE_DUPLEX_BUFSIZE >= 4096,
            "duplex buffer too small to absorb a 4 KiB serial burst"
        );
        const _: () = assert!(
            CONSOLE_DUPLEX_BUFSIZE <= 64 * 1024,
            "duplex buffer too large for an idle bridge"
        );
    }

    /// `request_console_bridge` refuses while another request is waiting on
    /// the port, and leaves that request where it is.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // a test serializer, held for the whole test
    async fn test_request_console_bridge_rejects_when_slot_occupied() {
        let _g = lock_global_state();
        let _cfg = config::CONFIG_TEST_LOCK.lock().await;
        let id = SerialPortId::A;
        let _ = take_console_request(id);
        BRIDGE_ACTIVE[id.index()].store(false, Ordering::SeqCst);
        struct Restore(Option<config::Config>);
        impl Drop for Restore {
            fn drop(&mut self) {
                config::swap_config_for_test(self.0.take());
                let _ = take_console_request(SerialPortId::A);
            }
        }
        let cfg = cfg_with_serial(id, true, "console", "/dev/ttyUSB0");
        let _restore = Restore(config::swap_config_for_test(Some(cfg)));

        let (tx, mut rx) = tokio::sync::oneshot::channel();
        *CONSOLE_REQUEST[id.index()].lock().unwrap() = Some(tx);
        let got = tokio::time::timeout(Duration::from_secs(2), request_console_bridge(id))
            .await
            .expect("it queued instead of refusing");
        let e = got.expect_err("a second caller was let in");
        assert!(e.contains("Another session is already using Port A"), "{e}");
        assert!(CONSOLE_REQUEST[id.index()].lock().unwrap().is_some(), "the first request was dropped");
        assert!(
            matches!(rx.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Empty)),
            "the first caller's request was replaced"
        );
    }

    /// `check_bridge_request_admissible` rejects with the single-user
    /// error when a bridge is already running.  This is the safety
    /// net that prevents a second session from queuing inside the
    /// slot while the manager loop is blocked inside
    /// `run_console_bridge` — without it, the second session would
    /// silently wait until the first disconnects (which can be
    /// minutes).
    #[test]
    fn test_admissible_rejects_when_bridge_active() {
        let id = SerialPortId::A;
        let cfg = cfg_with_serial(id, true, "console", "/dev/ttyUSB0");
        let err = check_bridge_request_admissible(&cfg, id, true).unwrap_err();
        assert!(
            err.contains("Another session"),
            "expected single-user error, got {:?}",
            err
        );
    }

    /// Eligibility errors win over the bridge-active error so a
    /// misconfigured port produces a specific message.
    #[test]
    fn test_admissible_eligibility_wins_over_active() {
        let id = SerialPortId::A;
        let cfg = cfg_with_serial(id, false, "modem", "");
        let err = check_bridge_request_admissible(&cfg, id, true).unwrap_err();
        assert!(
            err.contains("not enabled"),
            "eligibility should precede active check, got {:?}",
            err
        );
    }

    /// Happy path — eligible config and no bridge in flight: admit.
    #[test]
    fn test_admissible_allows_when_clean() {
        let id = SerialPortId::A;
        let cfg = cfg_with_serial(id, true, "console", "/dev/ttyUSB0");
        assert!(check_bridge_request_admissible(&cfg, id, false).is_ok());
    }

    /// The `ConsoleSlotGuard` clears the request slot when its drop
    /// runs (i.e. when the caller's await is cancelled).  Disarming
    /// the guard cancels that cleanup, which is what the success and
    /// explicit-Err paths in `request_console_bridge` do once they've
    /// observed the manager picked up the slot.
    #[test]
    fn test_console_slot_guard_clears_on_drop_when_armed() {
        let _g = lock_global_state();
        let id = SerialPortId::A;
        let _ = take_console_request(id);
        let (tx, _rx) = tokio::sync::oneshot::channel();
        {
            let mut slot = CONSOLE_REQUEST[id.index()].lock().unwrap();
            *slot = Some(tx);
        }
        {
            let _guard = ConsoleSlotGuard { id, armed: true };
        }
        let cleared = {
            let slot = CONSOLE_REQUEST[id.index()].lock().unwrap();
            slot.is_none()
        };
        assert!(cleared, "armed guard should have cleared the slot");
    }

    #[test]
    fn test_console_slot_guard_no_op_when_disarmed() {
        let _g = lock_global_state();
        let id = SerialPortId::A;
        let _ = take_console_request(id);
        let (tx, _rx) = tokio::sync::oneshot::channel();
        {
            let mut slot = CONSOLE_REQUEST[id.index()].lock().unwrap();
            *slot = Some(tx);
        }
        {
            let _guard = ConsoleSlotGuard { id, armed: false };
        }
        let still_set = {
            let slot = CONSOLE_REQUEST[id.index()].lock().unwrap();
            slot.is_some()
        };
        assert!(still_set, "disarmed guard must NOT clear the slot");
        // Restore clean state for siblings.
        let _ = take_console_request(id);
    }

    /// `claim_console_request` performs slot.take() AND sets
    /// BRIDGE_ACTIVE atomically under the slot lock.  This is the
    /// race-closing fix: a session 2 racing in between the manager's
    /// claim and the start of run_console_bridge will still see
    /// BRIDGE_ACTIVE=true under the slot lock and reject.
    #[test]
    fn test_claim_sets_bridge_active_under_lock() {
        let _g = lock_global_state();
        let id = SerialPortId::A;
        // Reset state from any prior test.
        let _ = take_console_request(id);
        BRIDGE_ACTIVE[id.index()].store(false, Ordering::SeqCst);

        // Empty slot: claim returns None, BRIDGE_ACTIVE unchanged.
        assert!(claim_console_request(id).is_none());
        assert!(
            !BRIDGE_ACTIVE[id.index()].load(Ordering::SeqCst),
            "empty-slot claim must not set BRIDGE_ACTIVE"
        );

        // Plant a sender.
        let (tx, _rx) = tokio::sync::oneshot::channel();
        {
            let mut slot = CONSOLE_REQUEST[id.index()].lock().unwrap();
            *slot = Some(tx);
        }
        // Claim takes it AND flips BRIDGE_ACTIVE.
        let taken = claim_console_request(id);
        assert!(taken.is_some(), "claim should return the queued sender");
        assert!(
            BRIDGE_ACTIVE[id.index()].load(Ordering::SeqCst),
            "claim must set BRIDGE_ACTIVE under the slot lock"
        );

        // Restore for siblings.
        BRIDGE_ACTIVE[id.index()].store(false, Ordering::SeqCst);
    }

    /// `BridgeActiveGuard` resets BRIDGE_ACTIVE on drop, even on
    /// early-return / panic-unwind paths.  This is what makes every
    /// failure path in console_manager_tick (port-open fail, reply
    /// send fail, normal bridge end) leave BRIDGE_ACTIVE clean.
    #[test]
    fn test_bridge_active_guard_clears_on_drop() {
        let _l = lock_global_state();
        let id = SerialPortId::A;
        BRIDGE_ACTIVE[id.index()].store(true, Ordering::SeqCst);
        {
            let _g = BridgeActiveGuard { id };
        }
        assert!(
            !BRIDGE_ACTIVE[id.index()].load(Ordering::SeqCst),
            "guard drop should clear BRIDGE_ACTIVE"
        );
    }

    /// `take_console_request` does NOT set BRIDGE_ACTIVE — that's
    /// `claim_console_request`'s job.  The shutdown drainer relies on
    /// this distinction: it drains a stale slot without falsely
    /// claiming a bridge is in flight.
    #[test]
    fn test_take_does_not_set_bridge_active() {
        let _g = lock_global_state();
        let id = SerialPortId::A;
        BRIDGE_ACTIVE[id.index()].store(false, Ordering::SeqCst);
        let _ = take_console_request(id);

        let (tx, _rx) = tokio::sync::oneshot::channel();
        {
            let mut slot = CONSOLE_REQUEST[id.index()].lock().unwrap();
            *slot = Some(tx);
        }
        let _ = take_console_request(id);
        assert!(
            !BRIDGE_ACTIVE[id.index()].load(Ordering::SeqCst),
            "take_console_request must not flip BRIDGE_ACTIVE"
        );
    }

    /// Peer-call slot: first place succeeds, a second while pending is
    /// refused (BUSY path), and `take` drains it so a later place succeeds.
    #[test]
    fn test_peer_call_slot_place_take_busy() {
        let _g = lock_global_state();
        let id = SerialPortId::A;
        // Clear any residue from another test.
        let _ = take_peer_call_request(id);

        let mk = || {
            let (bridge, _far) = tokio::io::duplex(64);
            let (progress, _rx) = tokio::sync::mpsc::channel::<u8>(4);
            PeerCall { bridge, progress }
        };

        assert!(try_place_peer_call(id, mk()).is_ok(), "first place succeeds");
        assert!(
            try_place_peer_call(id, mk()).is_err(),
            "second place while pending is refused (target busy)"
        );
        assert!(take_peer_call_request(id).is_some(), "take drains the slot");
        assert!(take_peer_call_request(id).is_none(), "slot empty after take");
        assert!(
            try_place_peer_call(id, mk()).is_ok(),
            "place succeeds again once drained"
        );
        let _ = take_peer_call_request(id); // cleanup
    }

    /// **A caller that gives up takes only its own call out of the slot.**
    /// Once the target has taken X's call and is ringing it, the slot is free
    /// and Y may place a call there.  X's guard, on X giving up, used to empty
    /// the slot blind -- Y's call was dropped and Y heard `NO CARRIER` at once
    /// instead of being rung when the target came back.
    #[test]
    fn test_a_caller_giving_up_leaves_the_next_callers_call() {
        // The lock is held outside the runtime, never across an await.
        let _g = lock_global_state();
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
            let id = SerialPortId::B;
            let _ = take_peer_call_request(id);
            let x = tokio::spawn(request_peer_call(id, Duration::from_millis(300)));
            // The target picks X's call up and rings, holding it.
            let mut taken = None;
            for _ in 0..100 {
                taken = take_peer_call_request(id);
                if taken.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let x_call = taken.expect("the target never saw X's call");
            x_call.progress.send(0).await.unwrap(); // RING
            // Y dials the same port while X is still waiting on its ring.
            let (y_bridge, _y_far) = tokio::io::duplex(64);
            let (y_tx, _y_rx) = tokio::sync::mpsc::channel::<u8>(4);
            let y_probe = y_tx.clone();
            assert!(try_place_peer_call(id, PeerCall { bridge: y_bridge, progress: y_tx }).is_ok());
            assert!(matches!(x.await.unwrap(), Err(PeerCallOutcome::NoAnswer)));
            let left = take_peer_call_request(id).expect("X's guard threw away Y's call");
            assert!(left.progress.same_channel(&y_probe), "the slot holds some other call");
            drop(x_call);
        });
    }

    /// The CP/M endpoint's guard follows the same rule, on its single slot.
    #[test]
    fn test_the_cpm_slot_guard_takes_only_its_own_call() {
        let _g = lock_global_state();
        let call = || {
            let (bridge, _far) = tokio::io::duplex(64);
            let (progress, rx) = tokio::sync::mpsc::channel::<u8>(4);
            (PeerCall { bridge, progress }, rx)
        };
        let (theirs, _rx1) = call();
        let (ours, _rx2) = call();
        let mine = ours.progress.downgrade();
        CPM_CALL_REQUEST.lock().unwrap().replace(theirs);
        drop(CpmSlotGuard { armed: true, mine: mine.clone() });
        assert!(CPM_CALL_REQUEST.lock().unwrap().is_some(), "another caller's call was taken");
        CPM_CALL_REQUEST.lock().unwrap().replace(ours);
        drop(CpmSlotGuard { armed: true, mine });
        assert!(CPM_CALL_REQUEST.lock().unwrap().is_none(), "its own call was left behind");
    }

    #[test]
    fn test_serial_read_timeout_constant() {
        assert_eq!(SERIAL_READ_TIMEOUT, Duration::from_millis(100));
    }

    #[test]
    fn test_max_connect_timeout_constant() {
        // The S7-controlled connect timeout is bounded by this hard cap.
        assert_eq!(MAX_CONNECT_TIMEOUT, Duration::from_secs(60));
    }

    #[test]
    fn test_default_carrier_wait_is_gateway_friendly() {
        // S7 default is 15 seconds (not the Hayes 50) to keep failed dials
        // responsive for gateway users.
        assert_eq!(S_REG_DEFAULTS[7], 15);
    }

    #[test]
    fn test_max_cmd_len_constant() {
        const _: () = assert!(MAX_CMD_LEN >= 40, "buffer must hold standard AT commands");
        const _: () = assert!(MAX_CMD_LEN <= 1024, "buffer should not be excessively large");
    }

    // ─── AT command edge cases ──────────────────────────

    #[test]
    fn test_atd_bare_dial() {
        // ATD without T or P prefix should still work
        let mut echo = true;
        let results = parse("ATD somehost.com", &mut echo);
        assert_eq!(results.len(), 1);
        match &results[0] {
            AtResult::Dial(target) => assert_eq!(target, "somehost.com"),
            other => panic!("Expected Dial, got {:?}", other),
        }
    }

    #[test]
    fn test_atd_bare_empty() {
        let mut echo = true;
        assert_eq!(parse("ATD", &mut echo), vec![AtResult::Error]);
        assert_eq!(parse("ATD  ", &mut echo), vec![AtResult::Error]);
    }

    /// `ATQ1` silences the result codes, its own `OK` and an `ERROR`
    /// included, and `ATQ0` brings them back.
    #[test]
    fn test_quiet_mode_suppresses_results() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (mut state, written) = mock_modem_state(SerialPortId::A, rt.handle().clone());
        process_at_command(&mut state, "AT");
        assert_eq!(&*written.lock().unwrap(), b"\r\nOK\r\n", "positive control");
        written.lock().unwrap().clear();
        for cmd in ["ATQ1", "AT", "ATNONSENSE"] {
            process_at_command(&mut state, cmd);
            assert!(state.quiet);
            assert!(written.lock().unwrap().is_empty(), "{cmd} answered in quiet mode");
        }
        process_at_command(&mut state, "ATQ0");
        assert_eq!(&*written.lock().unwrap(), b"\r\nOK\r\n");
    }

    #[test]
    fn test_verbose_result_format() {
        // Verbose mode wraps with \r\n on both sides
        let verbose_response = format!("\r\n{}\r\n", "OK");
        assert_eq!(verbose_response, "\r\nOK\r\n");
    }

    #[test]
    fn test_numeric_result_format() {
        // Numeric mode ends with \r only (no \n), per Hayes standard
        let numeric_response = format!("{}\r", "0");
        assert_eq!(numeric_response, "0\r");
        assert!(!numeric_response.contains('\n'));
    }

    #[test]
    fn test_ath_returns_hangup() {
        // ATH produces Hangup, which process_at_command uses to clear
        // active_connection and send OK.
        let mut echo = true;
        assert_eq!(parse("ATH", &mut echo), vec![AtResult::Hangup]);
    }

    #[test]
    fn test_at_ampersand_w_returns_save() {
        let mut echo = true;
        assert_eq!(parse("AT&W", &mut echo), vec![AtResult::SaveConfig]);
        assert_eq!(parse("AT&W0", &mut echo), vec![AtResult::SaveConfig]);
    }

    #[test]
    fn test_at_ampersand_v_returns_show_config() {
        let mut echo = true;
        assert_eq!(parse("AT&V", &mut echo), vec![AtResult::ShowConfig]);
    }

    #[test]
    fn test_atdl_returns_redial() {
        let mut echo = true;
        assert_eq!(parse("ATDL", &mut echo), vec![AtResult::Redial]);
    }

    #[test]
    fn test_atdl_case_insensitive() {
        let mut echo = true;
        assert_eq!(parse("atdl", &mut echo), vec![AtResult::Redial]);
    }

    /// `ATDL` with nothing dialled yet answers `ERROR`, and dials nothing.
    #[test]
    fn test_atdl_empty_last_dial_returns_error() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (mut state, written) = mock_modem_state(SerialPortId::A, rt.handle().clone());
        process_at_command(&mut state, "ATDL");
        assert_eq!(&*written.lock().unwrap(), b"\r\nERROR\r\n");
        assert!(state.active_connection.is_none());
    }

    #[test]
    fn test_dial_comma_stripping() {
        // Commas are pause characters; they should be stripped.
        // The parse function returns the raw dial string; commas are
        // stripped in process_at_command.  Test the stripping logic:
        let raw = "host,,23";
        let stripped = raw.replace(',', "");
        assert_eq!(stripped, "host23");
    }

    #[test]
    fn test_s0_default_is_5() {
        assert_eq!(S_REG_DEFAULTS[0], 5);
    }

    #[test]
    fn test_request_ring_slot() {
        let _g = lock_global_state();
        let id = SerialPortId::A;
        // Clear any pending request
        RING_REQUEST[id.index()]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();

        // First request should succeed
        let (tx1, _rx1) = tokio::sync::mpsc::channel::<u8>(1);
        assert!(request_ring(id, tx1));

        // Second request on the same port should fail (slot occupied)
        let (tx2, _rx2) = tokio::sync::mpsc::channel::<u8>(1);
        assert!(!request_ring(id, tx2));

        // Port B is independent — its slot is still empty.
        let (tx_b, _rx_b) = tokio::sync::mpsc::channel::<u8>(1);
        assert!(request_ring(SerialPortId::B, tx_b));
        assert!(take_ring_request(SerialPortId::B).is_some());

        // Take Port A's request to clean up
        assert!(take_ring_request(id).is_some());
        assert!(take_ring_request(id).is_none());
    }

    /// A ring request is cancelled by the caller that made it and no other.
    #[test]
    fn test_cancelling_a_ring_leaves_another_callers_alone() {
        let _g = lock_global_state();
        let id = SerialPortId::A;
        let _ = take_ring_request(id);
        let (first, _rx1) = tokio::sync::mpsc::channel::<u8>(8);
        let (second, _rx2) = tokio::sync::mpsc::channel::<u8>(8);
        let (mine, theirs) = (first.downgrade(), second.downgrade());
        let _taken_by_the_port = first;
        assert!(request_ring(id, second));
        cancel_ring_request(id, &mine);
        cancel_ring_request(id, &theirs);
        assert!(take_ring_request(id).is_none(), "a caller could not cancel its own");
        let (third, _rx3) = tokio::sync::mpsc::channel::<u8>(8);
        assert!(request_ring(id, third));
        cancel_ring_request(id, &mine);
        assert!(take_ring_request(id).is_some(), "another caller's ring was thrown away");
    }

    /// **A call parked by `+++` holds the line against incoming calls.**
    ///
    /// Both answer paths assign `active_connection` outright, so answering
    /// over a parked call dropped it -- and a parked `Relay` dropped on the
    /// bare serial thread panics in russh's `Drop`.  The rule is pinned, and so
    /// is the main loop's use of it, because a predicate nobody calls is a
    /// guard that cannot go red.
    #[test]
    fn test_a_parked_call_holds_the_line_against_incoming_calls() {
        assert!(line_free_for_incoming(ModemMode::Command, false));
        assert!(!line_free_for_incoming(ModemMode::Command, true), "answered over a parked call");
        assert!(!line_free_for_incoming(ModemMode::Online, false));
        assert!(!line_free_for_incoming(ModemMode::Online, true));

        let src = include_str!("serial.rs").replace("\r\n", "\n");
        let call = "line_free_for_incoming(state.mode, state.active_connection.is_some())";
        let at = src.find(&format!("let line_free = {call};")).expect("the modem loop computes line_free");
        // Cut on a char boundary: a multibyte character at the cut would
        // panic here instead of failing with the message below.
        let mut end = (at + 800).min(src.len());
        while !src.is_char_boundary(end) {
            end -= 1;
        }
        let lp = &src[at..end];
        for take in ["Some(sender) = take_ring_request(id)", "Some(call) = take_peer_call_request(id)"] {
            assert!(
                lp.contains(&format!("if line_free\n            && let {take}")),
                "the modem loop takes {take} without asking whether the line is free"
            );
        }
        assert_eq!(lp.matches("if line_free\n").count(), 2, "one of the two takes lost its gate");
    }

    /// **A line that never picks up is BUSY in [`PEER_PICKUP_SECS`], not in
    /// `S7`.**  The pickup deadline used to be checked only after a progress
    /// byte, and a busy target sends none, so a caller waited its whole answer
    /// wait.  Once the target rings, the answer wait is what bounds it.
    #[tokio::test(start_paused = true)]
    async fn test_a_line_that_never_picks_up_is_busy_at_the_pickup_deadline() {
        let wait = Duration::from_secs(50);
        let (_tx, mut rx) = tokio::sync::mpsc::channel::<u8>(8);
        let t0 = tokio::time::Instant::now();
        assert_eq!(await_peer_outcome(&mut rx, wait).await, PeerCallOutcome::Busy);
        assert_eq!(t0.elapsed(), Duration::from_secs(PEER_PICKUP_SECS), "BUSY waited past the pickup deadline");

        // Rung once: now it is NO ANSWER, and only after the full answer wait.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<u8>(8);
        tx.send(0).await.unwrap();
        let t0 = tokio::time::Instant::now();
        assert_eq!(await_peer_outcome(&mut rx, wait).await, PeerCallOutcome::NoAnswer);
        assert_eq!(t0.elapsed(), wait, "a ringing line was cut short");

        // An answer wait shorter than the pickup still bounds the call.
        let (_tx, mut rx) = tokio::sync::mpsc::channel::<u8>(8);
        let t0 = tokio::time::Instant::now();
        assert_eq!(await_peer_outcome(&mut rx, Duration::from_secs(1)).await, PeerCallOutcome::Busy);
        assert_eq!(t0.elapsed(), Duration::from_secs(1));

        // And an answer is an answer.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<u8>(8);
        tx.send(0).await.unwrap();
        tx.send(1).await.unwrap();
        assert_eq!(await_peer_outcome(&mut rx, wait).await, PeerCallOutcome::Answered);
    }

    #[test]
    fn test_at_help() {
        let mut echo = true;
        assert_eq!(parse("AT?", &mut echo), vec![AtResult::Help]);
    }

    #[test]
    fn test_ats_help() {
        let mut echo = true;
        assert_eq!(parse("ATS?", &mut echo), vec![AtResult::SRegHelp]);
    }

    #[test]
    fn test_ats_help_case_insensitive() {
        let mut echo = true;
        assert_eq!(parse("ats?", &mut echo), vec![AtResult::SRegHelp]);
    }

    #[test]
    fn test_dial_target_host_with_port_zero() {
        // Port 0 should be rejected
        let target = "host:0";
        let (_, p) = target.rsplit_once(':').unwrap();
        let port = p.parse::<u16>().unwrap();
        assert_eq!(port, 0, "port 0 should parse but be rejected by guard");
    }

    #[test]
    fn test_dial_target_invalid_port() {
        // Non-numeric port part
        let target = "host:abc";
        let (_, p) = target.rsplit_once(':').unwrap();
        assert!(p.parse::<u16>().is_err());
    }

    #[test]
    fn test_dial_target_port_overflow() {
        // Port number too large for u16
        let target = "host:99999";
        let (_, p) = target.rsplit_once(':').unwrap();
        assert!(p.parse::<u16>().is_err());
    }

    #[test]
    fn test_atdt_kermit_parses_as_dial() {
        // The serial AT parser should recognize ATDT kermit (and the
        // common variants) as a dial command — handle_dial then
        // dispatches to dial_kermit_server when allow_atdt_kermit=true.
        // The parser layer is target-agnostic; whether the operator
        // has actually opted in is a runtime check on the dial side.
        let variants = [
            "ATDT kermit",
            "ATDT KERMIT",
            "ATDT Kermit",
            "ATDT kermit-server",
            "ATDT KERMIT-SERVER",
            "ATDT kermit server",
        ];
        for cmd in &variants {
            let mut echo = true;
            let results = parse(cmd, &mut echo);
            assert_eq!(results.len(), 1, "failed for: {}", cmd);
            assert!(
                matches!(&results[0], AtResult::Dial(_)),
                "expected Dial for: {}",
                cmd
            );
        }
    }

    #[test]
    fn test_atdt_ethernet_gateway_case_variants() {
        // The dial handler lowercases before comparing to "ethernet-gateway"
        let variants = [
            "ATDT ethernet-gateway",
            "ATDT ETHERNET-GATEWAY",
            "ATDT Ethernet-Gateway",
            "ATDT ethernet gateway",
            "ATDT ETHERNET GATEWAY",
            "ATDT ethernetgateway",
            "ATDT ETHERNETGATEWAY",
            "ATDT EthernetGateway",
        ];
        for cmd in &variants {
            let mut echo = true;
            let results = parse(cmd, &mut echo);
            assert_eq!(results.len(), 1, "failed for: {}", cmd);
            assert!(matches!(&results[0], AtResult::Dial(_)), "failed for: {}", cmd);
        }
    }

    // ─── Config persistence helpers ─────────────────────

    #[test]
    fn test_parse_s_regs_default() {
        // Full 27-value string round-trips to defaults.
        let regs = parse_s_regs(
            "5,0,43,13,10,8,2,15,2,6,14,95,50,0,0,0,0,0,0,0,0,0,0,0,0,5,1",
        );
        assert_eq!(regs, S_REG_DEFAULTS);
    }

    #[test]
    fn test_parse_s_regs_legacy_13_value_config() {
        // Older config files written before S13+ support have only 13
        // values; missing indices must fall back to the defaults.
        let regs = parse_s_regs("5,0,43,13,10,8,2,15,2,6,14,95,50");
        assert_eq!(regs, S_REG_DEFAULTS);
    }

    #[test]
    fn test_format_s_regs_default() {
        let s = format_s_regs(&S_REG_DEFAULTS);
        assert_eq!(
            s,
            "5,0,43,13,10,8,2,15,2,6,14,95,50,0,0,0,0,0,0,0,0,0,0,0,0,5,1"
        );
    }

    #[test]
    fn test_parse_format_roundtrip() {
        let mut regs = S_REG_DEFAULTS;
        regs[0] = 1;   // auto-answer
        regs[2] = 35;  // escape char = '#'
        regs[12] = 100; // guard time = 2 seconds
        let s = format_s_regs(&regs);
        let parsed = parse_s_regs(&s);
        assert_eq!(parsed, regs);
    }

    #[test]
    fn test_parse_s_regs_partial() {
        // Fewer values than NUM_S_REGS — rest should be defaults
        let regs = parse_s_regs("5,10");
        assert_eq!(regs[0], 5);
        assert_eq!(regs[1], 10);
        assert_eq!(regs[2], S_REG_DEFAULTS[2]); // default
    }

    #[test]
    fn test_parse_s_regs_empty() {
        let regs = parse_s_regs("");
        assert_eq!(regs, S_REG_DEFAULTS);
    }

    #[test]
    fn test_parse_s_regs_invalid_values() {
        // Non-numeric values fall back to defaults
        let regs = parse_s_regs("abc,0,43,13,10,8,2,50,2,6,14,95,50");
        assert_eq!(regs[0], S_REG_DEFAULTS[0]); // invalid → default
        assert_eq!(regs[1], 0); // valid
    }

    #[test]
    fn test_parse_s_regs_overflow() {
        // Values > 255 fail u8 parse, fall back to default
        let regs = parse_s_regs("999,0,43,13,10,8,2,50,2,6,14,95,50");
        assert_eq!(regs[0], S_REG_DEFAULTS[0]); // overflow → default
    }

    // ─── Phone number detection ───────────────────────────

    #[test]
    fn test_is_phone_number_digits_only() {
        assert!(is_phone_number("1234567"));
        assert!(is_phone_number("5551234"));
        assert!(is_phone_number("18005551234"));
    }

    #[test]
    fn test_is_phone_number_with_formatting() {
        assert!(is_phone_number("555-1234"));
        assert!(is_phone_number("(800) 555-1234"));
        assert!(is_phone_number("+1-800-555-1234"));
    }

    #[test]
    fn test_is_phone_number_not_hostname() {
        assert!(!is_phone_number("bbs.example.com"));
        assert!(!is_phone_number("bbs.example.com:23"));
        assert!(!is_phone_number("ethernet-gateway"));
        assert!(!is_phone_number("localhost"));
    }

    #[test]
    fn test_is_phone_number_not_ip_or_host() {
        assert!(!is_phone_number("192.168.1.1"));
        assert!(!is_phone_number("192.168.1.1:23"));
        assert!(!is_phone_number("retro.host:2323"));
        assert!(!is_phone_number("1.800.555.1234"));
    }

    #[test]
    fn test_is_phone_number_empty() {
        assert!(!is_phone_number(""));
    }

    #[test]
    fn test_is_phone_number_only_formatting() {
        // No digits — not a phone number
        assert!(!is_phone_number("---"));
        assert!(!is_phone_number("()"));
    }

    // ─── Gateway phone number ─────────────────────────────

    #[test]
    fn test_gateway_phone_number_is_valid() {
        assert!(is_phone_number(GATEWAY_PHONE_NUMBER));
    }

    // ─── Slave relay-target resolution (Model B) ──────────
    // These cases avoid the phonebook branch (which reads global config)
    // by using the gateway keywords and literal host:port targets.

    // ─── Slave reconnect backoff policy (§9 #14) ──────────

    #[test]
    fn test_next_network_backoff_is_capped_exponential() {
        // Doubles each step, then clamps at the cap and stays there.
        let mut d = RECONNECT_BACKOFF_MIN;
        assert_eq!(d, Duration::from_secs(1));
        d = next_network_backoff(d);
        assert_eq!(d, Duration::from_secs(2));
        d = next_network_backoff(d);
        assert_eq!(d, Duration::from_secs(4));
        // Walk it up to and past the cap; it must never exceed MAX.
        for _ in 0..10 {
            d = next_network_backoff(d);
            assert!(d <= RECONNECT_BACKOFF_MAX);
        }
        assert_eq!(d, RECONNECT_BACKOFF_MAX);
        // At the cap it is idempotent (no overflow on saturating_mul).
        assert_eq!(next_network_backoff(d), RECONNECT_BACKOFF_MAX);
    }

    /// **The dedupe key must not move when the backoff does.**
    ///
    /// This is the whole of "stop the dedupe defeating itself", and it had no
    /// test: `should_log_outage`'s own cover feeds it string literals, so
    /// re-inlining `relay_outage_message` as the key would restore the flood
    /// (one outage became six lines per loop per port) with every test green.
    #[test]
    fn test_the_outage_key_is_stable_across_a_growing_backoff() {
        use crate::relay::RelayConnectError as E;
        let err = E::Network("connection refused".into());
        let k1 = relay_outage_key(&err);
        let k2 = relay_outage_key(&err);
        assert_eq!(k1, k2, "the key must not depend on anything that retries");

        // The rendered line *does* move with the delay -- that is the point of
        // separating them -- so the two must not be interchangeable.
        let m1 = relay_outage_message(&err, "10.0.0.1", 2222, Duration::from_secs(1));
        let m2 = relay_outage_message(&err, "10.0.0.1", 2222, Duration::from_secs(30));
        assert_ne!(m1, m2, "the operator's line should report the real wait");
        assert_ne!(k1, m1, "the key must not be the rendered line");

        // Different classes and different reasons stay distinguishable, or a
        // second, unrelated failure would be swallowed as a duplicate.
        assert_ne!(relay_outage_key(&E::Auth("x".into())), relay_outage_key(&E::Refused("x".into())));
        assert_ne!(
            relay_outage_key(&E::Network("refused".into())),
            relay_outage_key(&E::Network("timed out".into()))
        );
    }

    /// A backoff is printed as it is, not rounded into something plausible.
    ///
    /// The auth line used to render `(secs / 60).max(1)` as minutes, so the
    /// build with the classification defect put back said "backing off 1m"
    /// while retrying every second -- measured against a live master, which is
    /// also how the defect was proved in the first place.  A log line that
    /// smooths a wrong number into a believable one is worse than no line.
    #[test]
    fn test_a_backoff_is_rendered_as_it_is() {
        assert_eq!(render_backoff(Duration::from_secs(1)), "1s");
        assert_eq!(render_backoff(Duration::from_secs(30)), "30s");
        assert_eq!(render_backoff(Duration::from_secs(59)), "59s");
        assert_eq!(render_backoff(Duration::from_secs(60)), "1m");
        assert_eq!(render_backoff(RECONNECT_BACKOFF_AUTH), "6m");
        assert_eq!(render_backoff(RECONNECT_BACKOFF_REFUSED), "1m");
        // The case that mattered: a sub-minute wait must never read as "1m".
        assert_ne!(render_backoff(Duration::from_secs(1)), "1m");
        // And a ragged one keeps both halves rather than truncating.
        assert_eq!(render_backoff(Duration::from_secs(90)), "1m30s");
    }

    /// The auth line names the setting and the real wait, for every loop.
    #[test]
    fn test_the_auth_outage_line_names_the_setting_and_the_wait() {
        use crate::relay::RelayConnectError as E;
        let msg = relay_outage_message(
            &E::Auth("rejected".into()),
            "10.0.0.1",
            2222,
            RECONNECT_BACKOFF_AUTH,
        );
        assert!(msg.contains("auth rejected"), "{msg}");
        assert!(msg.contains("slave_master_username/password"), "{msg}");
        assert!(msg.contains("6m"), "{msg}");
        // It must not call a master that answered "unreachable" -- that was
        // the wording three of the four loops shipped.
        assert!(!msg.contains("unreachable"), "{msg}");
    }

    #[test]
    fn test_relay_reconnect_delay_network_advances_backoff() {
        use crate::relay::RelayConnectError as E;
        let mut net = RECONNECT_BACKOFF_MIN;
        // A network failure consumes the current delay and advances it.
        let d1 = relay_reconnect_delay(&E::Network("x".into()), &mut net);
        assert_eq!(d1, RECONNECT_BACKOFF_MIN);
        assert_eq!(net, Duration::from_secs(2));
        let d2 = relay_reconnect_delay(&E::Network("x".into()), &mut net);
        assert_eq!(d2, Duration::from_secs(2));
        assert_eq!(net, Duration::from_secs(4));
    }

    #[test]
    fn test_relay_reconnect_delay_hard_failures_back_off_long_and_reset() {
        use crate::relay::RelayConnectError as E;
        // Auth: hard backoff, and the network track resets to MIN so a later
        // transient outage starts brisk again.
        let mut net = Duration::from_secs(16);
        let d = relay_reconnect_delay(&E::Auth("bad".into()), &mut net);
        assert_eq!(d, RECONNECT_BACKOFF_AUTH);
        assert_eq!(net, RECONNECT_BACKOFF_MIN);
        // The auth backoff must exceed the master's lockout window so repeated
        // wrong-credential attempts never accumulate to the 3-strike ban.
        assert!(d > crate::telnet::LOCKOUT_DURATION);

        // Refused: its own hard backoff, also resets the network track.
        let mut net = Duration::from_secs(8);
        let d = relay_reconnect_delay(&E::Refused("standalone".into()), &mut net);
        assert_eq!(d, RECONNECT_BACKOFF_REFUSED);
        assert_eq!(net, RECONNECT_BACKOFF_MIN);

        // Taken (another gateway at this address has the port): the same
        // minute, never the brisk network ladder that traded the port before.
        let mut net = Duration::from_secs(8);
        let taken = E::Taken("another gateway at this address".into());
        assert_eq!(relay_reconnect_delay(&taken, &mut net), RECONNECT_BACKOFF_REFUSED);
        assert_eq!(net, RECONNECT_BACKOFF_MIN);
        // ...and said as what it is, not as a master that is not taking relays.
        let said = relay_outage_message(&taken, "m", 2222, RECONNECT_BACKOFF_REFUSED);
        assert!(said.contains("another gateway") && !said.contains("gateway_role"), "{said}");
        assert_ne!(relay_outage_key(&taken), relay_outage_key(&E::Refused("another gateway at this address".into())));
    }

    #[test]
    fn test_should_log_outage_dedupes_identical_messages() {
        // First occurrence logs; an identical repeat does not; a changed
        // message logs again (recovery then a new failure).
        let mut last: Option<String> = None;
        assert!(should_log_outage(&last, "master down"));
        last = Some("master down".to_string());
        assert!(!should_log_outage(&last, "master down"));
        assert!(should_log_outage(&last, "auth rejected"));
        last = None;
        assert!(should_log_outage(&last, "master down"));
    }

    #[test]
    fn test_slave_resolve_relay_target_menu_keyword() {
        use crate::relay::RelayTarget;
        // The "ethernet-gateway" keyword maps to the master's own menu,
        // regardless of casing (caller lowercases into `lower`).
        assert_eq!(
            slave_resolve_relay_target("ETHERNET-GATEWAY", "ethernet-gateway"),
            Some(RelayTarget::Menu)
        );
        assert_eq!(
            slave_resolve_relay_target("ethernet gateway", "ethernet gateway"),
            Some(RelayTarget::Menu)
        );
        // The collapsed "ethernetgateway" alias (matches the project name)
        // resolves to the menu too, case-insensitively.
        assert_eq!(
            slave_resolve_relay_target("ETHERNETGATEWAY", "ethernetgateway"),
            Some(RelayTarget::Menu)
        );
    }

    // ─── Peer-dial address parsing / resolution ───────────

    #[test]
    fn test_parse_peer_address_valid() {
        assert_eq!(
            parse_peer_address("B@192.168.1.50"),
            Some(PeerAddress { port: SerialPortId::B, host: "192.168.1.50".into() })
        );
        // Case-insensitive label; whitespace tolerated around each half.
        assert_eq!(
            parse_peer_address("a @ localhost"),
            Some(PeerAddress { port: SerialPortId::A, host: "localhost".into() })
        );
    }

    #[test]
    fn test_parse_peer_address_rejects_non_peer_forms() {
        // Ordinary hostname / user@host: label isn't a bare A/B.
        assert_eq!(parse_peer_address("bbs@example.com"), None);
        assert_eq!(parse_peer_address("user@host"), None);
        // No '@' at all.
        assert_eq!(parse_peer_address("192.168.1.50"), None);
        assert_eq!(parse_peer_address("ethernet-gateway"), None);
        // Empty host, bad label, or a second '@'.
        assert_eq!(parse_peer_address("B@"), None);
        assert_eq!(parse_peer_address("C@1.2.3.4"), None);
        assert_eq!(parse_peer_address("B@a@b"), None);
        // The CP/M endpoint is NOT an A/B port — the A/B parser ignores it
        // (it's handled by parse_cpm_peer_address instead), so the existing
        // A/B routing is untouched.
        assert_eq!(parse_peer_address("CPM@1.2.3.4"), None);
    }

    #[test]
    fn test_parse_cpm_peer_address() {
        assert_eq!(parse_cpm_peer_address("CPM@192.168.1.50"), Some("192.168.1.50".into()));
        assert_eq!(parse_cpm_peer_address("cpm @ localhost"), Some("localhost".into()));
        // Not the CP/M endpoint (A/B ports, ordinary hosts, malformed).
        assert_eq!(parse_cpm_peer_address("A@1.2.3.4"), None);
        assert_eq!(parse_cpm_peer_address("bbs@example.com"), None);
        assert_eq!(parse_cpm_peer_address("CPM@"), None);
        assert_eq!(parse_cpm_peer_address("192.168.1.50"), None);
    }

    #[test]
    fn test_cpm_pool_listener_count_and_announce_owner() {
        // The claim is also exercised by the announcer-exit test.
        // Config, then the gate, as `CPM_POOL_TEST_GATE` asks.
        let _cfg = crate::config::CONFIG_TEST_LOCK.blocking_lock();
        let _lock = crate::relay::key_auth_test_lock();
        // The pool to itself: an emulator test's session would be counted.
        let _pool = CPM_POOL_TEST_GATE.blocking_write();
        // Members are counted while they live; a free line while its mark is
        // set, once however often it is set, and given back when it is
        // cleared or its member leaves.
        assert_eq!(CPM_PEER_LISTENERS.load(Ordering::SeqCst), 0);
        assert_eq!(CPM_IDLE_LISTENERS.load(Ordering::SeqCst), 0);
        let (mut a, mut b) = (CpmPoolMember::join(), CpmPoolMember::join());
        assert_eq!(CPM_PEER_LISTENERS.load(Ordering::SeqCst), 2);
        assert_eq!(CPM_IDLE_LISTENERS.load(Ordering::SeqCst), 0, "a new member is not yet free");
        a.set_idle(true);
        a.set_idle(true);
        b.set_idle(true);
        assert_eq!(CPM_IDLE_LISTENERS.load(Ordering::SeqCst), 2);
        a.set_idle(false);
        a.set_idle(false);
        assert_eq!(CPM_IDLE_LISTENERS.load(Ordering::SeqCst), 1);
        drop(b);
        assert_eq!(CPM_IDLE_LISTENERS.load(Ordering::SeqCst), 0);
        assert_eq!(CPM_PEER_LISTENERS.load(Ordering::SeqCst), 1);
        drop(a);
        assert_eq!(CPM_PEER_LISTENERS.load(Ordering::SeqCst), 0);
        // Announce ownership is a single-claimer CAS.
        assert!(cpm_announce_claim());
        assert!(!cpm_announce_claim()); // already held
        cpm_announce_release();
        assert!(cpm_announce_claim()); // reclaimable after release
        cpm_announce_release();
    }

    #[test]
    fn test_is_local_cpm_peer() {
        // Loopback / localhost name this gateway's CP/M endpoint.
        assert!(is_local_cpm_peer("CPM@127.0.0.1"));
        assert!(is_local_cpm_peer("cpm@localhost"));
        // An A/B port address, an ordinary host, or a non-local IP are not it.
        assert!(!is_local_cpm_peer("A@127.0.0.1"));
        assert!(!is_local_cpm_peer("CPM@8.8.8.8"));
        assert!(!is_local_cpm_peer("bbs@example.com"));
    }

    #[test]
    fn test_host_is_local() {
        let ips = vec!["192.168.1.50".to_string(), "fe80::1".to_string()];
        // Loopback / localhost forms are always local.
        assert!(host_is_local("localhost", &ips));
        assert!(host_is_local("LocalHost", &ips));
        assert!(host_is_local("127.0.0.1", &ips));
        assert!(host_is_local("::1", &ips));
        // Our own interface addresses are local; a bracketed IPv6 is unwrapped.
        assert!(host_is_local("192.168.1.50", &ips));
        assert!(host_is_local("[fe80::1]", &ips));
        // An address that isn't ours is remote (Phase 2).
        assert!(!host_is_local("10.0.0.9", &ips));
        assert!(!host_is_local("192.168.1.51", &ips));
    }

    #[test]
    fn test_resolve_local_peer_target() {
        // Loopback / localhost always resolve to the named local port.
        assert_eq!(resolve_local_peer_target("B@127.0.0.1"), Some(SerialPortId::B));
        assert_eq!(resolve_local_peer_target("a@localhost"), Some(SerialPortId::A));
        // A clearly non-local address (TEST-NET-3) is not us -> None, so the
        // master defers it (Phase 2b crossbar) rather than bridging locally.
        assert_eq!(resolve_local_peer_target("B@203.0.113.7"), None);
        // Malformed peer addresses -> None.
        assert_eq!(resolve_local_peer_target("bbs@example.com"), None);
        assert_eq!(resolve_local_peer_target("no-at-sign"), None);
    }

    #[test]
    fn test_slave_resolve_relay_target_gateway_number() {
        use crate::relay::RelayTarget;
        // The built-in gateway phone number resolves to the master's menu.
        assert_eq!(
            slave_resolve_relay_target(GATEWAY_PHONE_NUMBER, GATEWAY_PHONE_NUMBER),
            Some(RelayTarget::Menu)
        );
    }

    #[test]
    fn test_slave_resolve_relay_target_kermit_is_local_only() {
        // The local Kermit-server shortcut has no relay meaning -> NO CARRIER.
        assert_eq!(slave_resolve_relay_target("kermit", "kermit"), None);
        assert_eq!(
            slave_resolve_relay_target("kermit-server", "kermit-server"),
            None
        );
    }

    #[test]
    fn test_slave_resolve_relay_target_onward_dial() {
        use crate::relay::RelayTarget;
        // A literal host:port becomes an onward dial for the master.
        assert_eq!(
            slave_resolve_relay_target("bbs.example.com:6400", "bbs.example.com:6400"),
            Some(RelayTarget::Dial {
                host: "bbs.example.com".into(),
                port: 6400,
            })
        );
        // A bare host defaults to the telnet port (23).
        assert_eq!(
            slave_resolve_relay_target("bbs.example.com", "bbs.example.com"),
            Some(RelayTarget::Dial {
                host: "bbs.example.com".into(),
                port: 23,
            })
        );
        // An invalid port -> unresolvable -> NO CARRIER.
        assert_eq!(slave_resolve_relay_target("host:0", "host:0"), None);
        assert_eq!(
            slave_resolve_relay_target("host:notaport", "host:notaport"),
            None
        );
    }

    /// **One host/port rule for both dial paths.**  The local dial split at
    /// the last `:`, so `ATDT fe80::1` called host `fe80:` on port 1, while a
    /// slave refused the same string.  Both now go through `dial_host_port`,
    /// and `dial_tcp` resolves the pair, since an unbracketed IPv6 host
    /// glued to its port (`::1:23`) is not an address.
    #[test]
    fn test_both_dial_paths_split_a_host_alike() {
        let hp = |h: &str, p: u16| Some((h.to_string(), p));
        assert_eq!(dial_host_port("bbs.example.com"), hp("bbs.example.com", 23));
        assert_eq!(dial_host_port("bbs.example.com:6400"), hp("bbs.example.com", 6400));
        assert_eq!(dial_host_port("192.168.1.5:23"), hp("192.168.1.5", 23));
        assert_eq!(dial_host_port("fe80::1"), hp("fe80::1", 23), "a bare IPv6 address");
        assert_eq!(dial_host_port("2001:db8::5"), hp("2001:db8::5", 23));
        assert_eq!(dial_host_port("[fe80::1]"), hp("fe80::1", 23));
        assert_eq!(dial_host_port("[fe80::1]:6400"), hp("fe80::1", 6400));
        // Unbracketed and splittable: the last group is the port, as the local
        // dial always read it (`::1:6400` is also an address in its own right).
        assert_eq!(dial_host_port("::1:6400"), hp("::1", 6400), "a regression the review caught");
        assert_eq!(dial_host_port("fe80::1:23"), hp("fe80::1", 23));
        // A five-digit port is no hex group, so the whole is no address --
        // found dialling the real binary after the first version of this fix.
        assert_eq!(dial_host_port("::1:32989"), hp("::1", 32989));
        // Brackets mean the whole address, whatever its last group.
        assert_eq!(dial_host_port("[fe80::1:23]"), hp("fe80::1:23", 23));
        // A full eight-group address cannot lose a group to a port.
        assert_eq!(dial_host_port("2001:db8:0:0:0:0:0:5"), hp("2001:db8:0:0:0:0:0:5", 23));
        assert_eq!(dial_host_port("host:0"), None);
        assert_eq!(dial_host_port("host:notaport"), None);
        assert_eq!(
            slave_resolve_relay_target("fe80::1", "fe80::1"),
            Some(crate::relay::RelayTarget::Dial { host: "fe80::1".into(), port: 23 })
        );
        // The local path takes the same rule, and resolves the pair.
        let src = include_str!("serial.rs").replace("\r\n", "\n");
        let body = |name: &str| {
            let f = &src[src.find(&format!("fn {name}(")).expect(name)..];
            f[..f.find("\n}\n").expect("fn end")].to_string()
        };
        let dial = body("handle_dial");
        assert!(dial.contains("dial_host_port(&resolved)"), "the local dial has its own split again");
        assert!(!dial.contains("rsplit_once"), "the local dial splits at the last colon again");
        assert!(body("dial_tcp").contains("lookup_host((name.as_str(), port))"), "dial_tcp resolves a glued string");
    }

    #[test]
    fn test_gateway_phone_number_detected() {
        assert_eq!(
            config::normalize_phone_number(GATEWAY_PHONE_NUMBER),
            "1001000"
        );
    }

    #[test]
    fn test_gateway_phone_number_formatted() {
        // "100-1000" should match the gateway number
        let input = "100-1000";
        assert!(is_phone_number(input));
        assert_eq!(
            config::normalize_phone_number(input),
            GATEWAY_PHONE_NUMBER
        );
    }

    // ─── ATX / AT&C / AT&D / AT&K ─────────────────────────

    #[test]
    fn test_atx_parsing() {
        let mut echo = true;
        assert_eq!(parse("ATX0", &mut echo), vec![AtResult::XSet(0)]);
        assert_eq!(parse("ATX1", &mut echo), vec![AtResult::XSet(1)]);
        assert_eq!(parse("ATX2", &mut echo), vec![AtResult::XSet(2)]);
        assert_eq!(parse("ATX3", &mut echo), vec![AtResult::XSet(3)]);
        assert_eq!(parse("ATX4", &mut echo), vec![AtResult::XSet(4)]);
        assert_eq!(parse("ATX", &mut echo), vec![AtResult::XSet(0)]);
    }

    #[test]
    fn test_at_ampersand_c_parsing() {
        let mut echo = true;
        assert_eq!(parse("AT&C", &mut echo), vec![AtResult::DcdSet(0)]);
        assert_eq!(parse("AT&C0", &mut echo), vec![AtResult::DcdSet(0)]);
        assert_eq!(parse("AT&C1", &mut echo), vec![AtResult::DcdSet(1)]);
    }

    // ─── Drive-carrier (DCD proxy) decision logic ─────────────

    /// With the opt-in OFF the decision function returns `None` for every
    /// AT&C mode and connection state — the guarantee that a port without
    /// DCD wiring makes zero serialport modem-line calls.
    #[test]
    fn test_carrier_off_makes_no_call() {
        for dcd_mode in 0u8..=1 {
            for carrier_up in [false, true] {
                assert_eq!(
                    carrier_dtr_level(false, dcd_mode, carrier_up),
                    None,
                    "opt-in off must never drive a line (dcd_mode={}, up={})",
                    dcd_mode,
                    carrier_up
                );
            }
        }
    }

    /// &C0 (dcd_mode 0) forces DCD always on: DTR asserted regardless of
    /// whether a call is up.  &C1 (dcd_mode 1, the default) follows carrier.
    #[test]
    fn test_carrier_on_follows_atc_mode() {
        // &C0 — forced on in both connection states.
        assert_eq!(carrier_dtr_level(true, 0, false), Some(true));
        assert_eq!(carrier_dtr_level(true, 0, true), Some(true));
        // &C1 — tracks the connection.
        assert_eq!(carrier_dtr_level(true, 1, false), Some(false));
        assert_eq!(carrier_dtr_level(true, 1, true), Some(true));
    }

    #[test]
    fn test_at_ampersand_d_parsing() {
        let mut echo = true;
        assert_eq!(parse("AT&D", &mut echo), vec![AtResult::DtrSet(0)]);
        assert_eq!(parse("AT&D0", &mut echo), vec![AtResult::DtrSet(0)]);
        assert_eq!(parse("AT&D1", &mut echo), vec![AtResult::DtrSet(1)]);
        assert_eq!(parse("AT&D2", &mut echo), vec![AtResult::DtrSet(2)]);
        assert_eq!(parse("AT&D3", &mut echo), vec![AtResult::DtrSet(3)]);
    }

    #[test]
    fn test_at_ampersand_k_parsing() {
        let mut echo = true;
        assert_eq!(parse("AT&K", &mut echo), vec![AtResult::FlowSet(0)]);
        assert_eq!(parse("AT&K0", &mut echo), vec![AtResult::FlowSet(0)]);
        assert_eq!(parse("AT&K1", &mut echo), vec![AtResult::FlowSet(1)]);
        assert_eq!(parse("AT&K3", &mut echo), vec![AtResult::FlowSet(3)]);
        assert_eq!(parse("AT&K4", &mut echo), vec![AtResult::FlowSet(4)]);
    }

    #[test]
    fn test_hayes_extended_commands_case_insensitive() {
        let mut echo = true;
        assert_eq!(parse("atx4", &mut echo), vec![AtResult::XSet(4)]);
        assert_eq!(parse("at&c1", &mut echo), vec![AtResult::DcdSet(1)]);
        assert_eq!(parse("at&d2", &mut echo), vec![AtResult::DtrSet(2)]);
        assert_eq!(parse("at&k3", &mut echo), vec![AtResult::FlowSet(3)]);
        assert_eq!(parse("at+petscii=1", &mut echo), vec![AtResult::PetsciiSet(1)]);
    }

    #[test]
    fn test_at_plus_petscii_parsing() {
        let mut echo = true;
        assert_eq!(parse("AT+PETSCII=0", &mut echo), vec![AtResult::PetsciiSet(0)]);
        assert_eq!(parse("AT+PETSCII=1", &mut echo), vec![AtResult::PetsciiSet(1)]);
    }

    #[test]
    fn test_at_plus_petscii_set_only() {
        // Set-only: bare `+PETSCII`, a query, and out-of-range values are
        // not recognized as the toggle.  They fall through to the lenient
        // unknown-command handler (silent OK), never flipping the flag.
        let mut echo = true;
        assert_eq!(parse("AT+PETSCII", &mut echo), vec![AtResult::Ok]);
        assert_eq!(parse("AT+PETSCII?", &mut echo), vec![AtResult::Ok]);
        assert_eq!(parse("AT+PETSCII=2", &mut echo), vec![AtResult::Ok]);
    }

    #[test]
    fn test_at_plus_petscii_chains() {
        // `+` extended commands consume to end-of-line, so they are issued
        // alone or last.  A subcommand chained *ahead* still parses; the
        // trailing E0 here flips echo off before +PETSCII runs.
        let mut echo = true;
        assert_eq!(
            parse("ATE0+PETSCII=1", &mut echo),
            vec![AtResult::Ok, AtResult::PetsciiSet(1)]
        );
        assert!(!echo);
    }

    /// A Commodore types AT commands in SHIFTED PETSCII, and every letter of
    /// them used to be dropped.
    ///
    /// Measured against NovaTerm 9.6c: its stored init string arrived as
    /// `1114&1&2&30=011=50` -- the digits and punctuation of
    /// `ATE1M1V1X4&C1&D2&K3S0=0S11=50` with all eleven letters gone -- and was
    /// refused, so none of what it configures was ever applied.  It went
    /// unnoticed because the dial string NovaTerm generates is plain ASCII, so
    /// dialling worked while configuring silently did not.
    #[test]
    fn test_a_commodores_shifted_at_command_survives() {
        // The exact bytes NovaTerm sent, read off the wire.
        let wire: [u8; 29] = [
            0xC1, 0xD4, 0xC5, 0x31, 0xCD, 0x31, 0xD6, 0x31, 0xD8, 0x34, 0x26,
            0xC3, 0x31, 0x26, 0xC4, 0x32, 0x26, 0xCB, 0x33, 0xD3, 0x30, 0x3D,
            0x30, 0xD3, 0x31, 0x31, 0x3D, 0x35, 0x30,
        ];
        let folded: String = wire
            .iter()
            .map(|&b| fold_petscii_command_byte(b))
            .filter(|&b| b.is_ascii() && b >= 0x20)
            .map(|b| b as char)
            .collect();
        assert_eq!(
            folded, "ATE1M1V1X4&C1&D2&K3S0=0S11=50",
            "a Commodore's shifted AT command must reach the parser intact"
        );

        // The old filter is what this replaces: keeping only ASCII dropped
        // every letter.  Pinned so the regression is recognisable.
        let unfolded: String = wire
            .iter()
            .copied()
            .filter(|&b| b.is_ascii() && b >= 0x20)
            .map(|b| b as char)
            .collect();
        assert_eq!(unfolded, "1114&1&2&30=011=50", "this was the defect");

        // Nothing an ASCII terminal sends is altered -- only 0xC1..=0xDA move.
        for b in 0x00u8..=0x7F {
            assert_eq!(fold_petscii_command_byte(b), b, "ASCII must pass through");
        }
        // And the fold always yields ASCII, which is what the byte-offset
        // tokenizer in parse_at_command requires.
        for b in 0xC1u8..=0xDA {
            let f = fold_petscii_command_byte(b);
            assert!(f.is_ascii_uppercase(), "0x{:02X} folded to a non-letter", b);
        }
        // A graphics byte is still not a command character.
        assert!(!fold_petscii_command_byte(0xA0).is_ascii());
    }

    /// The translation a C64 gets dialling a BBS, as one object both online
    /// loops use -- so standalone (`online_mode_tcp`) and through a slave
    /// (`online_mode_duplex`) cannot translate differently.
    #[test]
    fn test_the_petscii_link_translates_both_ways() {
        let mut link = PetsciiLink::new();
        // Keys out: a typed lowercase letter, CRSR DOWN (0x11, XON raw).
        assert_eq!(link.for_host(&[0x41, 0x11]), b"a\x1b[B".to_vec());
        // Text in: case-swapped for the C64.
        assert_eq!(link.for_device(b"Hi"), vec![b'h', b'I']);
        // A colour sequence split across two reads still becomes one code.
        let mut out = link.for_device(b"\x1b[3");
        out.extend(link.for_device(b"4mX"));
        assert_eq!(out, vec![0x1F, b'x'], "blue, then the letter");
    }

    /// **Standalone and slave must translate the same.**  A slave's relayed
    /// `ATDT <host>` is the one `online_mode_duplex` call that applies
    /// `AT+PETSCII`; every other caller is a pipe and passes `false`.  One
    /// guard per link of the chain: the flag is derived from the target, it is
    /// carried across `+++`/`ATO`, and the loop translates on it.
    #[test]
    fn test_only_a_relayed_host_dial_translates_petscii() {
        let src = include_str!("serial.rs").replace('\r', "");
        let code: String = src
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        // Split with `concat!` so this test's own text is not what it finds.
        let call = concat!("online_mode_", "duplex(state,");
        let calls: Vec<&str> = code.match_indices(call).map(|(i, _)| {
            let rest = &code[i..];
            &rest[..rest.find(';').unwrap()]
        }).collect();
        assert_eq!(calls.len(), 7, "every caller is accounted for: {calls:#?}");
        let flagged = calls.iter().filter(|c| c.contains("dials_a_host")).count();
        let raw = calls.iter().filter(|c| c.contains("false")).count();
        assert_eq!((flagged, raw), (2, 5), "the relay dial and its ATO; five pipes");
        assert!(code.contains(concat!("let dials_a_host = matches!(target, ", "crate::relay::RelayTarget::Dial { .. });")));
        assert_eq!(
            code.matches(concat!("if dials_a_host && ", "state.petscii_translate {")).count(),
            3,
            "both directions translate on the flag: keys out, a held `+` released \
             as a key, and text in (below)"
        );
        assert!(
            code.contains(concat!("let out: &[u8] = if dials_a_host && ", "state.petscii_translate {")),
            "text in is translated"
        );
    }

    #[test]
    fn test_translate_petscii_to_ascii_byte() {
        // Lowercase typed on a C64 (PETSCII upper-bank) → ASCII a-z.
        assert_eq!(translate_petscii_to_ascii_byte(0x41), b'a');
        assert_eq!(translate_petscii_to_ascii_byte(0x5A), b'z');
        // Shifted uppercase on a C64 (PETSCII shifted-upper) → ASCII A-Z.
        assert_eq!(translate_petscii_to_ascii_byte(0xC1), b'A');
        assert_eq!(translate_petscii_to_ascii_byte(0xDA), b'Z');
        // PETSCII DEL → ASCII BS.
        assert_eq!(translate_petscii_to_ascii_byte(0x14), 0x08);
        // Digits, punctuation, CR/LF, space pass through.
        for b in [b'0', b'9', b' ', b'!', b':', b'-', 0x0D, 0x0A] {
            assert_eq!(translate_petscii_to_ascii_byte(b), b);
        }
    }

    #[test]
    fn test_is_command_backspace() {
        // Default S5 backspace char is ASCII BS (0x08).
        let bs = S_REG_DEFAULTS[5];
        assert_eq!(bs, 0x08);
        assert!(is_command_backspace(0x08, bs));
        assert!(is_command_backspace(0x7F, bs));
        // A custom S5 char is honored too.
        assert!(is_command_backspace(0x7F, 0x7F));
        // Ordinary input is never a backspace.
        for b in [b'A', b'+', b'0', b' ', 0x0D, 0x0A, 0x1B] {
            assert!(!is_command_backspace(b, bs));
        }
        // The C64's INST/DEL erases whatever the far end speaks: editing the
        // command line is not a property of the connection, and tying the two
        // together left a real C64 unable to correct `atdt` on the setting
        // that makes PETSCII-aware boards work.
        assert!(is_command_backspace(0x14, bs));
    }

    #[test]
    fn test_translate_ascii_to_petscii_byte() {
        // ASCII A-Z → bytes that render as uppercase on a C64 in text mode.
        assert_eq!(translate_ascii_to_petscii_byte(b'A'), b'a');
        assert_eq!(translate_ascii_to_petscii_byte(b'Z'), b'z');
        // ASCII a-z → bytes that render as lowercase on a C64.
        assert_eq!(translate_ascii_to_petscii_byte(b'a'), b'A');
        assert_eq!(translate_ascii_to_petscii_byte(b'z'), b'Z');
        // ASCII BS → PETSCII CRSR LEFT (0x9D), the non-destructive move.
        // NOT PETSCII DEL (0x14): a host's BS erases nothing, while 0x14
        // deletes the character to its left and pulls the line back, so the
        // old mapping silently ate characters the host believed were still on
        // screen — worst on long lines, which readline repositions the most.
        assert_eq!(translate_ascii_to_petscii_byte(0x08), 0x9D);
        // ASCII DEL is treated as BS, matching the gateway's filter and this
        // file's own is_backspace_key, which both accept the pair.
        assert_eq!(translate_ascii_to_petscii_byte(0x7F), 0x9D);
        // Pass-through for digits/punctuation/CR/LF.
        for b in [b'0', b'9', b' ', b'!', b':', b'-', 0x0D, 0x0A] {
            assert_eq!(translate_ascii_to_petscii_byte(b), b);
        }
    }

    /// The `BS SPACE BS` erase idiom — the case the old assertion never covered,
    /// and the one that matters most in practice, since it is how every
    /// terminal-driving program erases a character.
    #[test]
    fn test_translate_bs_space_bs_becomes_an_overwrite() {
        let translated: Vec<u8> = [0x08u8, b' ', 0x08]
            .iter()
            .map(|&b| translate_ascii_to_petscii_byte(b))
            .collect();
        assert_eq!(
            translated,
            vec![0x9D, b' ', 0x9D],
            "BS SPACE BS must become left, space, left — an overwrite, not \
             DEL SPACE DEL, which deletes a character and inserts a space"
        );
    }

    #[test]
    fn test_petscii_outbound_user_typed_letters_arrive_as_ascii() {
        // What the C64 actually sends when the user types lowercase
        // 'h' is the PETSCII upper-bank byte 0x48; the host should
        // see 'h'.  Same for shifted uppercase 'H' arriving as 0xC8.
        // Verifies the outbound direction is faithful to what the
        // user typed regardless of case.
        for (typed_byte, expected_ascii) in [
            (0x48u8, b'h'),  // unshifted h
            (0x41u8, b'a'),  // unshifted a
            (0x5Au8, b'z'),  // unshifted z
            (0xC8u8, b'H'),  // shifted H
            (0xC1u8, b'A'),  // shifted A
            (0xDAu8, b'Z'),  // shifted Z
        ] {
            assert_eq!(translate_petscii_to_ascii_byte(typed_byte), expected_ascii);
        }
    }

    // ─── PETSCII inbound punctuation normalizer ────────────

    /// Run a byte slice through a fresh normalizer in one shot.
    fn punct_all(input: &[u8]) -> Vec<u8> {
        let mut punct = PetsciiPunctState::default();
        let mut out = Vec::new();
        for &b in input {
            punct.feed(b, &mut out);
        }
        out
    }

    #[test]
    fn test_petscii_punct_legacy_ascii() {
        // Back-tick (old "left single quote") → apostrophe; tilde → dash.
        // Plain ASCII letters pass through untouched (case-swap happens
        // in a later stage, not here).
        assert_eq!(punct_all(b"it`s"), b"it's");
        assert_eq!(punct_all(b"a~b"), b"a-b");
        assert_eq!(punct_all(b"Hello, World!"), b"Hello, World!");
    }

    #[test]
    fn test_petscii_punct_utf8_smart_glyphs() {
        // UTF-8 smart quotes, dashes, and ellipsis fold to ASCII.
        assert_eq!(punct_all("don\u{2019}t".as_bytes()), b"don't");
        assert_eq!(punct_all("\u{2018}q\u{2019}".as_bytes()), b"'q'");
        assert_eq!(punct_all("\u{201c}q\u{201d}".as_bytes()), b"\"q\"");
        assert_eq!(punct_all("a\u{2013}b".as_bytes()), b"a-b"); // en dash
        assert_eq!(punct_all("a\u{2014}b".as_bytes()), b"a-b"); // em dash
        assert_eq!(punct_all("wait\u{2026}".as_bytes()), b"wait..."); // ellipsis → 3 bytes
    }

    #[test]
    fn test_petscii_punct_utf8_split_across_reads() {
        // A 3-byte ellipsis split mid-sequence still decodes — the
        // parser state survives across feed() calls.
        let mut punct = PetsciiPunctState::default();
        let mut out = Vec::new();
        let bytes = "x\u{2026}y".as_bytes(); // x E2 80 A6 y
        punct.feed(bytes[0], &mut out); // 'x'
        punct.feed(bytes[1], &mut out); // 0xE2
        // Boundary: nothing emitted yet for the partial sequence.
        assert_eq!(out, b"x");
        punct.feed(bytes[2], &mut out); // 0x80
        punct.feed(bytes[3], &mut out); // 0xA6 → "..."
        punct.feed(bytes[4], &mut out); // 'y'
        assert_eq!(out, b"x...y");
    }

    #[test]
    fn test_petscii_punct_orphan_e2_recovery() {
        // A lone 0xE2 not followed by 0x80 yields '?' for the orphan,
        // then the following byte is processed normally.
        assert_eq!(punct_all(&[b'A', 0xE2, b'B']), b"A?B");
        // Two 0xE2 in a row: first is orphaned, second starts a fresh
        // (also orphaned here) sequence.
        assert_eq!(punct_all(&[0xE2, 0xE2, b'C']), b"??C");
        // 0xE2 0x80 followed by an unrecognized final byte → '?'.
        assert_eq!(punct_all(&[0xE2, 0x80, 0x88, b'Z']), b"?Z");
    }

    #[test]
    fn test_petscii_punct_high_byte_sanitization() {
        // PETSCII color/control bytes (0x80–0x9F) are dropped; other
        // high bytes (0xA0–0xFF) collapse to '?'.
        assert_eq!(punct_all(&[b'A', 0x90, b'B']), b"AB"); // dropped
        assert_eq!(punct_all(&[b'A', 0xFF, b'B']), b"A?B"); // replaced
        assert_eq!(punct_all(&[0xA0]), b"?");
    }

    // ─── Numeric result code mapping ──────────────────────

    #[test]
    fn test_numeric_code_x0_basic_set() {
        // ATX0: CONNECT always 1; extended codes collapse to NO CARRIER (3).
        assert_eq!(numeric_code("CONNECT", 0, 9600), "1");
        assert_eq!(numeric_code("CONNECT", 0, 1200), "1");
        assert_eq!(numeric_code("BUSY", 0, 9600), "3");
        assert_eq!(numeric_code("NO DIALTONE", 0, 9600), "3");
        assert_eq!(numeric_code("NO ANSWER", 0, 9600), "3");
        assert_eq!(numeric_code("OK", 0, 9600), "0");
        assert_eq!(numeric_code("ERROR", 0, 9600), "4");
    }

    #[test]
    fn test_numeric_code_x4_extended_set() {
        // ATX4: full extended set, CONNECT varies with baud.
        assert_eq!(numeric_code("CONNECT", 4, 300), "1");
        assert_eq!(numeric_code("CONNECT", 4, 1200), "5");
        assert_eq!(numeric_code("CONNECT", 4, 2400), "10");
        assert_eq!(numeric_code("CONNECT", 4, 9600), "12");
        assert_eq!(numeric_code("CONNECT", 4, 19200), "16");
        assert_eq!(numeric_code("CONNECT", 4, 115200), "87");
        assert_eq!(numeric_code("BUSY", 4, 9600), "7");
        assert_eq!(numeric_code("NO DIALTONE", 4, 9600), "6");
        assert_eq!(numeric_code("NO ANSWER", 4, 9600), "8");
    }

    #[test]
    fn test_numeric_code_unknown_baud_falls_back_to_1() {
        assert_eq!(numeric_code("CONNECT", 4, 1234), "1");
    }

    #[test]
    fn test_verbose_message_x0_collapses_extended() {
        assert_eq!(verbose_message("CONNECT", 0, 9600), "CONNECT");
        assert_eq!(verbose_message("CONNECT 9600", 0, 9600), "CONNECT");
        assert_eq!(verbose_message("BUSY", 0, 9600), "NO CARRIER");
        assert_eq!(verbose_message("NO DIALTONE", 0, 9600), "NO CARRIER");
        assert_eq!(verbose_message("NO ANSWER", 0, 9600), "NO CARRIER");
    }

    #[test]
    fn test_verbose_message_x4_passes_through() {
        assert_eq!(verbose_message("CONNECT", 4, 9600), "CONNECT 9600");
        assert_eq!(verbose_message("CONNECT 9600", 4, 9600), "CONNECT 9600");
        assert_eq!(verbose_message("BUSY", 4, 9600), "BUSY");
        assert_eq!(verbose_message("NO DIALTONE", 4, 9600), "NO DIALTONE");
        assert_eq!(verbose_message("NO ANSWER", 4, 9600), "NO ANSWER");
    }

    #[test]
    fn test_verbose_message_bare_connect_gets_baud_at_x1_plus() {
        // Callers pass bare "CONNECT"; verbose_message owns baud rendering.
        assert_eq!(verbose_message("CONNECT", 1, 2400), "CONNECT 2400");
        assert_eq!(verbose_message("CONNECT", 2, 9600), "CONNECT 9600");
        assert_eq!(verbose_message("CONNECT", 4, 115200), "CONNECT 115200");
    }

    #[test]
    fn test_verbose_message_connect_baud_reflects_current_baud() {
        // If a caller does pass "CONNECT <old>", we still use the current baud.
        assert_eq!(verbose_message("CONNECT 300", 4, 9600), "CONNECT 9600");
    }

    // ─── Dial string modifier parsing ─────────────────────

    #[test]
    fn test_parse_dial_plain_hostname() {
        let p = parse_dial_string("ethernet-gateway", &S_REG_DEFAULTS);
        assert_eq!(p.target, "ethernet-gateway");
        assert_eq!(p.pre_delay, Duration::ZERO);
        assert!(!p.stay_in_command);
    }

    #[test]
    fn test_parse_dial_hostname_with_semicolon() {
        let p = parse_dial_string("example.com:23;", &S_REG_DEFAULTS);
        assert_eq!(p.target, "example.com:23");
        assert!(p.stay_in_command);
    }

    #[test]
    fn test_parse_dial_hostname_preserves_letters() {
        // Hostnames contain 'p', 't', 'w' — these must NOT be stripped.
        let p = parse_dial_string("pine.telnetbible.www", &S_REG_DEFAULTS);
        assert_eq!(p.target, "pine.telnetbible.www");
    }

    #[test]
    fn test_parse_dial_phone_with_commas_pauses() {
        // Each comma = S8 seconds. S8 default is 2.
        let p = parse_dial_string("9,,5551234", &S_REG_DEFAULTS);
        assert_eq!(p.target, "95551234");
        assert_eq!(p.pre_delay, Duration::from_secs(4));
    }

    #[test]
    fn test_parse_dial_phone_with_wait_modifier() {
        // W = S6 seconds. S6 default is 2.
        let p = parse_dial_string("9W5551234", &S_REG_DEFAULTS);
        assert_eq!(p.target, "95551234");
        assert_eq!(p.pre_delay, Duration::from_secs(2));
    }

    #[test]
    fn test_parse_dial_phone_strips_pulse_tone_selectors() {
        let p = parse_dial_string("T5551234", &S_REG_DEFAULTS);
        assert_eq!(p.target, "5551234");
        let p = parse_dial_string("P5551234", &S_REG_DEFAULTS);
        assert_eq!(p.target, "5551234");
    }

    #[test]
    fn test_parse_dial_phone_with_dtmf_stars_and_pounds() {
        let p = parse_dial_string("5551234*99#", &S_REG_DEFAULTS);
        assert_eq!(p.target, "5551234*99#");
    }

    #[test]
    fn test_parse_dial_phone_with_semicolon() {
        let p = parse_dial_string("5551234;", &S_REG_DEFAULTS);
        assert_eq!(p.target, "5551234");
        assert!(p.stay_in_command);
    }

    #[test]
    fn test_parse_dial_pause_honors_custom_s8() {
        let mut s_regs = S_REG_DEFAULTS;
        s_regs[8] = 5;
        let p = parse_dial_string("9,5551234", &s_regs);
        assert_eq!(p.pre_delay, Duration::from_secs(5));
    }

    #[test]
    fn test_parse_dial_pause_capped_at_max() {
        let mut s_regs = S_REG_DEFAULTS;
        s_regs[8] = 255;
        // 60 commas × 255s = 15300s, clamped to MAX_COMMA_PAUSE (60s).
        let raw = ",".repeat(60);
        let p = parse_dial_string(&format!("{}5551234", raw), &s_regs);
        assert_eq!(p.pre_delay, MAX_COMMA_PAUSE);
    }

    // ─── S-register timing registers ──────────────────────

    #[test]
    fn test_s_reg_default_s7_is_15() {
        // Gateway-friendly default, not the Hayes 50.
        assert_eq!(S_REG_DEFAULTS[7], 15);
    }

    #[test]
    fn test_s_reg_s6_s8_defaults() {
        assert_eq!(S_REG_DEFAULTS[6], 2); // dial tone wait
        assert_eq!(S_REG_DEFAULTS[8], 2); // comma pause
    }

    // ─── Hayes-extended defaults ──────────────────────────

    #[test]
    fn test_gateway_friendly_defaults() {
        assert_eq!(DEFAULT_X_CODE, 4); // full extended codes
        assert_eq!(DEFAULT_DTR_MODE, 0); // ignore DTR (not Hayes &D2)
        assert_eq!(DEFAULT_FLOW_MODE, 0); // no flow ctrl (not Hayes &K3)
        assert_eq!(DEFAULT_DCD_MODE, 1); // DCD tracks carrier (Hayes default)
    }

    // ─── ATI variants ─────────────────────────────────────

    #[test]
    fn test_ati_variants_all_return_info_plus_ok() {
        // ATI / ATI0-ATI7 must all terminate with OK (never ERROR) so legacy
        // init strings that probe identity don't abort mid-setup.
        let mut echo = true;
        for cmd in &[
            "ATI", "ATI0", "ATI1", "ATI2", "ATI3", "ATI4", "ATI5", "ATI6", "ATI7",
        ] {
            let results = parse(cmd, &mut echo);
            assert!(
                !results.is_empty(),
                "{} produced no results",
                cmd
            );
            assert_eq!(
                results.last(),
                Some(&AtResult::Ok),
                "{} should end with OK (got {:?})",
                cmd,
                results
            );
            // ATI2 is the ROM-test variant and returns just OK in Hayes.
            if *cmd != "ATI2" {
                assert!(
                    matches!(results[0], AtResult::Info(_)),
                    "{} first result should be Info",
                    cmd
                );
            }
        }
    }

    #[test]
    fn test_ati2_is_just_ok() {
        // ATI2 "ROM test" — Hayes returns OK for the pass case.
        let mut echo = true;
        assert_eq!(parse("ATI2", &mut echo), vec![AtResult::Ok]);
    }

    // ─── Stored-number slots ──────────────────────────────

    #[test]
    fn test_at_ampersand_z_stores_number() {
        let mut echo = true;
        assert_eq!(
            parse("AT&Z0=5551234", &mut echo),
            vec![AtResult::StoreNumber(0, "5551234".into())]
        );
        assert_eq!(
            parse("AT&Z3=example.com:23", &mut echo),
            vec![AtResult::StoreNumber(3, "example.com:23".into())]
        );
    }

    #[test]
    fn test_at_ampersand_z_preserves_hostname_case() {
        // The slot value must come from the original `cmd`, not the
        // uppercased copy — otherwise hostnames get mangled.
        let mut echo = true;
        assert_eq!(
            parse("AT&Z1=Pine.Example.com", &mut echo),
            vec![AtResult::StoreNumber(1, "Pine.Example.com".into())]
        );
    }

    #[test]
    fn test_at_ampersand_z_invalid_slot_errors() {
        let mut echo = true;
        assert_eq!(parse("AT&Z4=x", &mut echo), vec![AtResult::Error]);
        assert_eq!(parse("AT&Z9=x", &mut echo), vec![AtResult::Error]);
        assert_eq!(parse("AT&Z=x", &mut echo), vec![AtResult::Error]);
    }

    #[test]
    fn test_atds_parses_slot_number() {
        let mut echo = true;
        assert_eq!(parse("ATDS", &mut echo), vec![AtResult::DialStored(0)]);
        assert_eq!(parse("ATDS0", &mut echo), vec![AtResult::DialStored(0)]);
        assert_eq!(parse("ATDS3", &mut echo), vec![AtResult::DialStored(3)]);
    }

    #[test]
    fn test_atds_invalid_slot_errors() {
        let mut echo = true;
        assert_eq!(parse("ATDS4", &mut echo), vec![AtResult::Error]);
        assert_eq!(parse("ATDS9", &mut echo), vec![AtResult::Error]);
    }

    #[test]
    fn test_atd_hostname_starting_with_s_is_not_eaten_by_ds() {
        // Regression guard: `ATDsomething` with no space after D must route
        // to the generic D-dial branch, not the new DS stored-slot branch.
        let mut echo = true;
        assert_eq!(
            parse("ATDserver.example.com", &mut echo),
            vec![AtResult::Dial("server.example.com".into())]
        );
        assert_eq!(
            parse("ATDsomething", &mut echo),
            vec![AtResult::Dial("something".into())]
        );
    }

    // ─── Chained-command tests ───────────────────────────────
    //
    // Real Hayes modems accept multiple commands on one AT line
    // (`ATE0Q1V1`, `ATE0DT host`).  These tests cover the chained
    // path that `split_at_subcommand` opens up.

    #[test]
    fn test_chain_three_settings_apply_left_to_right() {
        // `ATE0Q1V0` should set echo, quiet, verbose in order and emit
        // one Ok per subcommand (process_at_command dedupes to a
        // single wire OK).
        let mut echo = true;
        let mut verbose = true;
        let mut quiet = false;
        let results = parse_full("ATE0Q1V0", &mut echo, &mut verbose, &mut quiet);
        assert_eq!(results, vec![AtResult::Ok, AtResult::Ok, AtResult::Ok]);
        assert!(!echo);
        assert!(quiet);
        assert!(!verbose);
    }

    #[test]
    fn test_chain_with_spaces_between_subcommands() {
        // Real modems tolerate `ATE0 Q1 V0` as the same chain.
        let mut echo = true;
        let mut verbose = true;
        let mut quiet = false;
        let results = parse_full("ATE0 Q1 V0", &mut echo, &mut verbose, &mut quiet);
        assert_eq!(results, vec![AtResult::Ok, AtResult::Ok, AtResult::Ok]);
        assert!(!echo);
        assert!(quiet);
        assert!(!verbose);
    }

    #[test]
    fn test_chain_setting_then_dial_terminator() {
        // `ATE0DT host` should apply echo-off and then dial; no
        // commands chain after a dial.
        let mut echo = true;
        let results = parse("ATE0DT bbs.example.com:23", &mut echo);
        assert_eq!(
            results,
            vec![AtResult::Ok, AtResult::Dial("bbs.example.com:23".into())]
        );
        assert!(!echo);
    }

    #[test]
    fn test_chain_setting_then_d_dial_preserves_case() {
        // Bare `D` (no T/P prefix) is also a terminator; the dial
        // string preserves case from the original input — hostnames
        // are case-sensitive on lookup at some sites.
        let mut echo = true;
        let results = parse("ATE0D Server.Example.com", &mut echo);
        assert_eq!(
            results,
            vec![AtResult::Ok, AtResult::Dial("Server.Example.com".into())]
        );
    }

    #[test]
    fn test_chain_info_then_setting() {
        // ATIE0 should print the version string and apply echo-off,
        // returning one Info plus per-token Oks.  process_at_command
        // emits a single trailing OK on the wire.
        let mut echo = true;
        let results = parse("ATIE0", &mut echo);
        assert_eq!(results.len(), 3);
        assert!(matches!(&results[0], AtResult::Info(s) if s.contains("Ethernet Gateway")));
        assert_eq!(results[1], AtResult::Ok);
        assert_eq!(results[2], AtResult::Ok);
        assert!(!echo);
    }

    #[test]
    fn test_chain_stops_on_first_error() {
        // `ATE0S0=999` — E0 succeeds (echo set) but S0=999 is out of
        // range; chain stops, no further tokens parsed.
        let mut echo = true;
        let results = parse("ATE0S0=999", &mut echo);
        assert_eq!(results, vec![AtResult::Ok, AtResult::Error]);
        assert!(!echo);
    }

    #[test]
    fn test_chain_after_error_token_is_dropped() {
        // After an Error token, subsequent commands must NOT be parsed
        // — `ATS0=999E0` should not flip echo from true (the trailing
        // E0 never runs).
        let mut echo = true;
        let results = parse("ATS0=999E0", &mut echo);
        assert_eq!(results, vec![AtResult::Error]);
        assert!(echo, "echo must not be touched after an Error halts the chain");
    }

    #[test]
    fn test_chain_ata_terminator_drops_remainder() {
        // `ATE0AE1` — E0 applies, A is a terminator (NoCarrier), and
        // the trailing E1 must NOT parse (echo stays at false).
        let mut echo = true;
        let results = parse("ATE0AE1", &mut echo);
        assert_eq!(results, vec![AtResult::Ok, AtResult::NoCarrier]);
        assert!(!echo);
    }

    #[test]
    fn test_chain_s_register_set_then_setting() {
        // `ATS0=2E0` — splitter must stop the S-register value at the
        // non-digit, then continue with E0.
        let mut echo = true;
        let results = parse("ATS0=2E0", &mut echo);
        assert_eq!(results, vec![AtResult::SRegSet(0, 2), AtResult::Ok]);
        assert!(!echo);
    }

    #[test]
    fn test_chain_s_register_query_then_setting() {
        // `ATS0?E0` — splitter ends S-token at '?', then continues.
        let mut echo = true;
        let results = parse("ATS0?E0", &mut echo);
        assert_eq!(results, vec![AtResult::SRegQuery(0), AtResult::Ok]);
        assert!(!echo);
    }

    #[test]
    fn test_chain_ampersand_command_with_digit_then_setting() {
        // `AT&C1E0` — &C1 sets DCD mode 1, then E0 turns echo off.
        let mut echo = true;
        let results = parse("AT&C1E0", &mut echo);
        assert_eq!(results, vec![AtResult::DcdSet(1), AtResult::Ok]);
        assert!(!echo);
    }

    #[test]
    fn test_chain_ampersand_z_terminates() {
        // `AT&Z0=bbs.example.com:23E0` — &Z0= consumes to end of line
        // (the value can contain any character); E0 must NOT chain.
        let mut echo = true;
        let results = parse("AT&Z0=bbs.example.com:23E0", &mut echo);
        assert_eq!(
            results,
            vec![AtResult::StoreNumber(0, "bbs.example.com:23E0".into())]
        );
        assert!(echo, "&Z is a terminator; trailing E0 must not run");
    }

    #[test]
    fn test_chain_handles_unknown_commands_silently() {
        // `ATL2E0` — L2 (speaker volume) is unknown but accepted; chain
        // continues with E0.
        let mut echo = true;
        let results = parse("ATL2E0", &mut echo);
        assert_eq!(results, vec![AtResult::Ok, AtResult::Ok]);
        assert!(!echo);
    }

    #[test]
    fn test_chain_factory_reset_then_setting() {
        // `AT&FE0` — &F resets all toggles to factory defaults
        // (echo=true), then E0 turns echo off.  Order matters: the
        // override takes effect.
        let mut echo = false;
        let mut verbose = false;
        let mut quiet = true;
        let results = parse_full("AT&FE0", &mut echo, &mut verbose, &mut quiet);
        assert_eq!(results, vec![AtResult::Reset, AtResult::Ok]);
        assert!(!echo, "E0 after &F must leave echo off");
        assert!(verbose, "&F must restore verbose");
        assert!(!quiet, "&F must restore quiet");
    }

    // ─── Serial broadcast channel ──────────────────────────

    #[test]
    fn test_serial_broadcast_delivers_to_subscriber() {
        // A message sent after a subscriber exists is drained in order.
        let tx = broadcast::channel::<Arc<[u8]>>(SERIAL_BROADCAST_CAP).0;
        let mut rx = tx.subscribe();
        tx.send(Arc::from(&b"hello"[..])).unwrap();
        tx.send(Arc::from(&b"world"[..])).unwrap();
        let drained = collect_pending_broadcasts(&mut rx);
        assert_eq!(drained.len(), 2);
        assert_eq!(&*drained[0], b"hello");
        assert_eq!(&*drained[1], b"world");
    }

    #[test]
    fn test_serial_broadcast_empty_when_idle() {
        // No pending messages → empty drain, and it does not block.
        let tx = broadcast::channel::<Arc<[u8]>>(SERIAL_BROADCAST_CAP).0;
        let mut rx = tx.subscribe();
        assert!(collect_pending_broadcasts(&mut rx).is_empty());
    }

    #[test]
    fn test_serial_broadcast_skips_lagged() {
        // A subscriber that fell behind by more than the ring capacity
        // `Lagged`s; the drain skips the dropped messages and returns only
        // those still in the ring, rather than erroring or looping forever.
        let tx = broadcast::channel::<Arc<[u8]>>(4).0;
        let mut rx = tx.subscribe();
        for i in 0..10u8 {
            tx.send(Arc::from(&[i][..])).unwrap();
        }
        // Overflowed the ring of 4; drain recovers the surviving tail.
        let drained = collect_pending_broadcasts(&mut rx);
        assert_eq!(drained.len(), 4, "only the last {} messages survive", 4);
        assert_eq!(&*drained[0], &[6]); // messages 6,7,8,9 remain
        assert_eq!(&*drained[3], &[9]);
        // Idle again afterwards.
        assert!(collect_pending_broadcasts(&mut rx).is_empty());
    }

    #[test]
    fn test_serial_broadcast_closed_sender_stops_drain() {
        // Once the sender is dropped, a drained-empty receiver reports
        // Closed → the drain returns cleanly (no infinite loop).
        let tx = broadcast::channel::<Arc<[u8]>>(SERIAL_BROADCAST_CAP).0;
        let mut rx = tx.subscribe();
        tx.send(Arc::from(&b"last"[..])).unwrap();
        drop(tx);
        let drained = collect_pending_broadcasts(&mut rx);
        assert_eq!(drained.len(), 1, "buffered message still delivered");
        assert_eq!(&*drained[0], b"last");
        // Sender gone and ring empty: drain terminates on Closed.
        assert!(collect_pending_broadcasts(&mut rx).is_empty());
    }

    #[test]
    fn test_broadcast_to_serial_no_subscribers_is_noop() {
        // Sending with no live ports must not panic (Err is swallowed).
        broadcast_to_serial(Arc::from(&b"nobody home"[..]));
    }

    #[test]
    fn test_serial_broadcast_global_reaches_live_subscriber() {
        // The process-global channel: a subscriber taken before a
        // `broadcast_to_serial` call receives that message.
        let mut rx = serial_broadcast().subscribe();
        broadcast_to_serial(Arc::from(&b"admin notice"[..]));
        let drained = collect_pending_broadcasts(&mut rx);
        assert!(
            drained.iter().any(|m| &**m == b"admin notice"),
            "subscriber should see the globally-broadcast message"
        );
    }

    /// A slave's caller is told when the master is why the call failed, and
    /// only then: a far end that does not answer is not the master's fault.
    #[test]
    fn test_a_failed_call_to_the_master_says_why() {
        use crate::relay::RelayConnectError as E;
        let net = E::Network("connect failed: refused".into());
        let auth = E::Auth("bad key".into());
        let refused = E::Refused("no relay hello".into());
        for to_menu in [true, false] {
            assert_eq!(master_failure_reason(None, to_menu), Some("MASTER NOT CONFIGURED"));
            assert_eq!(master_failure_reason(Some(&net), to_menu), Some("NOT CONNECTED TO MASTER"));
            assert_eq!(master_failure_reason(Some(&auth), to_menu), Some("MASTER REFUSED LOGIN"));
        }
        // Refused is the master's own answer only for its menu; for an onward
        // dial or a peer it also means the far end did not pick up.
        assert_eq!(master_failure_reason(Some(&refused), true), Some("MASTER REFUSED CALL"));
        assert_eq!(master_failure_reason(Some(&refused), false), None);
        // Words a C64 can show on one line.
        for e in [None, Some(&net), Some(&auth), Some(&refused)] {
            if let Some(line) = master_failure_reason(e, true) {
                assert!(line.len() < 40 && line == line.to_uppercase(), "{line:?}");
            }
        }
        // Text only for a person reading: never in quiet or numeric mode.
        assert!(says_failure_reasons(false, true));
        assert!(!says_failure_reasons(true, true));
        assert!(!says_failure_reasons(false, false));
        assert!(!says_failure_reasons(true, false));
    }

    /// However the CP/M announcer ends, it gives up the claim and the
    /// "announced" flag: stopped by a restart, and cancelled by `abort()`.
    #[test]
    fn test_the_cpm_announcer_releases_however_it_ends() {
        // Synchronous, on its own runtime: the lock is a std mutex and must
        // not be held across an await.
        let _lock = crate::relay::key_auth_test_lock();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let held = || !cpm_announce_claim(); // true while someone holds it
        let reset = || {
            cpm_announce_release();
            crate::relay::set_cpm_announced(false);
            crate::relay::set_slave_link(0, crate::relay::SlaveLinkState::Down);
            crate::relay::set_slave_link(1, crate::relay::SlaveLinkState::Down);
            crate::relay::clear_master_credential_needed();
        };

        // Stopped (the restart path): the task returns at once.
        reset();
        let exit = AnnouncerExit::claim().expect("free to claim");
        assert!(held());
        crate::relay::set_cpm_announced(true);
        rt.block_on(cpm_slave_announce(Arc::new(AtomicBool::new(true)), exit));
        assert!(!held(), "a restart left the announcer claimed");
        cpm_announce_release();
        assert_eq!(crate::relay::slave_relay_status(), crate::relay::SlaveRelayStatus::Idle,
            "a restart left the CP/M endpoint reading as connected");

        // Cancelled where it is parked (a session's `abort()`).
        reset();
        let exit = AnnouncerExit::claim().expect("free to claim");
        crate::relay::set_cpm_announced(true);
        rt.block_on(async {
            let jh = tokio::spawn(async move {
                let _exit = exit;
                std::future::pending::<()>().await;
            });
            tokio::task::yield_now().await;
            jh.abort();
            let _ = jh.await;
        });
        assert!(!held(), "a cancelled announcer left its claim held");
        cpm_announce_release();
        assert_eq!(crate::relay::slave_relay_status(), crate::relay::SlaveRelayStatus::Idle);

        // Aborted before it was ever polled (a session that ended at once):
        // the real announcer, spawned and aborted with no chance to run.
        reset();
        let exit = AnnouncerExit::claim().expect("free to claim");
        rt.block_on(async {
            let jh = tokio::spawn(cpm_slave_announce(Arc::new(AtomicBool::new(false)), exit));
            jh.abort();
            let _ = jh.await;
        });
        assert!(!held(), "an announcer aborted before its first poll kept the claim");
        cpm_announce_release();
        // And a future that is never spawned at all.
        let exit = AnnouncerExit::claim().expect("free to claim");
        drop(cpm_slave_announce(Arc::new(AtomicBool::new(false)), exit));
        assert!(!held(), "a dropped announcer future kept the claim");
        cpm_announce_release();
        reset();
    }

    // ─── A ModemState on a mock port ─────────────────────

    /// A serial port that records what is written to it, so the real
    /// `ModemState` functions can be driven without hardware.  Every
    /// modem-line call succeeds and does nothing.  Reads follow `script`: each
    /// entry is a wait and then the bytes that arrive, an empty entry is the
    /// device closing, and an empty script is a line that stays silent.
    struct MockPort {
        written: Arc<std::sync::Mutex<Vec<u8>>>,
        script: ReadScript,
    }

    /// What a [`MockPort`] will read: a wait, then the bytes that arrive.
    type ReadScript = Arc<std::sync::Mutex<std::collections::VecDeque<(Duration, Vec<u8>)>>>;

    impl MockPort {
        fn new(written: Arc<std::sync::Mutex<Vec<u8>>>) -> Self {
            MockPort { written, script: Default::default() }
        }
    }

    impl std::io::Read for MockPort {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let next = self.script.lock().unwrap().pop_front();
            let Some((wait, bytes)) = next else {
                return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "mock"));
            };
            std::thread::sleep(wait);
            // A test's chunks are small; one that did not fit would be a bug in it.
            assert!(bytes.len() <= buf.len(), "scripted read larger than the buffer");
            buf[..bytes.len()].copy_from_slice(&bytes);
            Ok(bytes.len())
        }
    }

    impl std::io::Write for MockPort {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The settings and modem lines of a port that has none: every call
    /// succeeds and does nothing.
    macro_rules! no_modem_lines {
        () => {
            fn name(&self) -> Option<String> { Some("mock".into()) }
            fn baud_rate(&self) -> serialport::Result<u32> { Ok(9600) }
            fn data_bits(&self) -> serialport::Result<serialport::DataBits> { Ok(serialport::DataBits::Eight) }
            fn flow_control(&self) -> serialport::Result<serialport::FlowControl> { Ok(serialport::FlowControl::None) }
            fn parity(&self) -> serialport::Result<serialport::Parity> { Ok(serialport::Parity::None) }
            fn stop_bits(&self) -> serialport::Result<serialport::StopBits> { Ok(serialport::StopBits::One) }
            fn set_baud_rate(&mut self, _: u32) -> serialport::Result<()> { Ok(()) }
            fn set_data_bits(&mut self, _: serialport::DataBits) -> serialport::Result<()> { Ok(()) }
            fn set_flow_control(&mut self, _: serialport::FlowControl) -> serialport::Result<()> { Ok(()) }
            fn set_parity(&mut self, _: serialport::Parity) -> serialport::Result<()> { Ok(()) }
            fn set_stop_bits(&mut self, _: serialport::StopBits) -> serialport::Result<()> { Ok(()) }
            fn write_request_to_send(&mut self, _: bool) -> serialport::Result<()> { Ok(()) }
            fn write_data_terminal_ready(&mut self, _: bool) -> serialport::Result<()> { Ok(()) }
            fn read_clear_to_send(&mut self) -> serialport::Result<bool> { Ok(true) }
            fn read_data_set_ready(&mut self) -> serialport::Result<bool> { Ok(true) }
            fn read_ring_indicator(&mut self) -> serialport::Result<bool> { Ok(false) }
            fn read_carrier_detect(&mut self) -> serialport::Result<bool> { Ok(false) }
            fn bytes_to_write(&self) -> serialport::Result<u32> { Ok(0) }
            fn clear(&self, _: serialport::ClearBuffer) -> serialport::Result<()> { Ok(()) }
            fn set_break(&self) -> serialport::Result<()> { Ok(()) }
            fn clear_break(&self) -> serialport::Result<()> { Ok(()) }
        };
    }

    impl serialport::SerialPort for MockPort {
        no_modem_lines!();
        fn timeout(&self) -> Duration { SERIAL_READ_TIMEOUT }
        fn set_timeout(&mut self, _: Duration) -> serialport::Result<()> { Ok(()) }
        // What the next scripted read will return, as a UART's count would say.
        fn bytes_to_read(&self) -> serialport::Result<u32> {
            Ok(self.script.lock().unwrap().front().map_or(0, |(_, b)| b.len() as u32))
        }
        fn try_clone(&self) -> serialport::Result<Box<dyn serialport::SerialPort>> {
            Ok(Box::new(MockPort { written: self.written.clone(), script: self.script.clone() }))
        }
    }

    /// A real `ModemState` for `id` on a [`MockPort`], with the port's
    /// default AT profile, plus the buffer its writes land in.
    fn mock_modem_state(
        id: SerialPortId,
        handle: tokio::runtime::Handle,
    ) -> (ModemState, Arc<std::sync::Mutex<Vec<u8>>>) {
        let written = Arc::new(std::sync::Mutex::new(Vec::new()));
        let now = Instant::now();
        let state = ModemState {
            dialled: crate::telnet::Inherited::fresh(true, None),
            port_id: id,
            port: Box::new(MockPort::new(written.clone())),
            mode: ModemMode::Command,
            echo: true,
            verbose: true,
            quiet: false,
            escape: PlusEscape::new(now),
            pending_input: std::collections::VecDeque::new(),
            cmd_buffer: String::new(),
            prev_cmd_byte: 0,
            handle,
            shutdown: Arc::new(AtomicBool::new(false)),
            restart: Arc::new(AtomicBool::new(false)),
            baud: 9600,
            active_connection: None,
        parked_rx: Default::default(),
        owes_no_carrier: false,
            s_regs: S_REG_DEFAULTS,
            x_code: 4,
            dtr_mode: 0,
            flow_mode: 0,
            dcd_mode: 1,
            last_dial: String::new(),
            last_command: String::new(),
            stored_numbers: Default::default(),
            petscii_translate: false,
            drive_carrier: false,
            bc_rx: serial_broadcast().subscribe(),
        };
        (state, written)
    }

    /// A modem on a port scripted to send `+++`, then `ATH` after the
    /// trailing guard (S12 = 10, 200 ms) but inside the loop's next poll.
    ///
    /// The margins are wide on purpose: the loop's other half waits 10 ms, so
    /// its poll lands ~190 ms inside the guard; the `ATH` read sleeps 250 ms,
    /// so it can never come back inside the guard.  A CI runner does stall for
    /// longer than that, and the poll then sees the escape first: see
    /// [`stalled_before_the_race`], which needs the script handed back here.
    fn modem_racing_its_escape(rt: &tokio::runtime::Runtime) -> (ModemState, ReadScript) {
        let (mut state, written) = mock_modem_state(SerialPortId::A, rt.handle().clone());
        state.s_regs[12] = 10; // 200 ms guard
        let script = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from([
            (Duration::from_millis(250), b"+++".to_vec()),
            (Duration::from_millis(250), b"ATH\r".to_vec()),
            // Only reached if the escape was missed: hang up, so the test ends.
            (Duration::ZERO, Vec::new()),
        ])));
        state.port = Box::new(MockPort { written, script: script.clone() });
        (state, script)
    }

    /// Whether the machine stalled through the guard, so that the loop escaped
    /// -- correctly -- with `ATH` still unread in the port.  Nothing raced, so
    /// the run says nothing either way and the caller tries again.  Ten of
    /// those in a row is not a slow machine.
    fn stalled_before_the_race(exit: &OnlineExit, script: &ReadScript, attempt: u32) -> bool {
        let stalled = matches!(exit, OnlineExit::Escaped) && script.lock().unwrap().len() == 2;
        assert!(!stalled || attempt < 10, "the escape never raced a read in {attempt} attempts");
        stalled
    }

    /// What follows a reset on the line wins over the reset, through the
    /// executor: it used to run after the parser and undo the `E0`.
    #[test]
    fn test_settings_after_a_reset_survive_it() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        for line in ["AT&FE0Q1V0", "AT&F0E0Q1V0", "ATZE0Q1V0", "ATZ0 E0 Q1 V0"] {
            let (mut state, _) = mock_modem_state(SerialPortId::A, rt.handle().clone());
            process_at_command(&mut state, line);
            assert!(!state.echo && state.quiet && !state.verbose, "{line}: undone by the reset");
        }
        // And before it, loses to it.
        for line in ["ATE0Q1&F", "ATE0Q1Z"] {
            let (mut state, _) = mock_modem_state(SerialPortId::A, rt.handle().clone());
            process_at_command(&mut state, line);
            assert!(state.echo && !state.quiet, "{line}: the reset did nothing");
        }
        // `&W` stores the E0 before it, so the Z behind it goes back to E0.
        let (mut echo, mut verbose, mut quiet) = (true, true, false);
        parse_full("ATE0&WZ", &mut echo, &mut verbose, &mut quiet);
        assert!(!echo, "AT&W stored what the Z behind it put back");
    }

    /// Another maker's prefixed command is one token, not a prefix and then a
    /// command of ours.
    #[test]
    fn test_a_foreign_prefix_takes_its_letter_with_it() {
        let (mut echo, mut verbose, mut quiet) = (true, true, false);
        for line in ["AT\\Q1", "AT%E0", "AT-V0", "AT\\A3", "AT*Q1", "AT#E0=1"] {
            let got = parse_full(line, &mut echo, &mut verbose, &mut quiet);
            assert_eq!(got, vec![AtResult::Ok], "{line}");
        }
        assert!(echo && verbose && !quiet, "a foreign command changed ours");
        // The chain goes on after it.
        parse_full("AT\\Q1E0", &mut echo, &mut verbose, &mut quiet);
        assert!(!echo);
    }

    /// The LF of the CR LF that dialled is not the call's first byte, and
    /// nothing else is taken for it.
    #[test]
    fn test_the_dial_lines_lf_is_not_sent_online() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (mut state, written) = mock_modem_state(SerialPortId::A, rt.handle().clone());
        let mut run = |prev: u8, chunks: &[(u64, &[u8])]| {
            state.prev_cmd_byte = prev;
            state.pending_input.clear();
            let script = Arc::new(std::sync::Mutex::new(
                chunks.iter().map(|(ms, b)| (Duration::from_millis(*ms), b.to_vec())).collect(),
            ));
            state.port = Box::new(MockPort { written: written.clone(), script });
            take_paired_eol(&mut state);
            let mut left = Vec::new();
            let mut buf = [0u8; 8];
            while let Ok(n) = read_port(&mut state, &mut buf) {
                left.extend_from_slice(&buf[..n]);
            }
            left
        };
        assert_eq!(run(b'\r', &[(0, b"\n"), (0, b"ab")]), b"ab");
        assert_eq!(run(b'\n', &[(20, b"\r")]), b"");
        assert_eq!(run(b'\r', &[(0, b"a"), (0, b"\nb")]), b"a\nb", "data was dropped or moved");
        assert_eq!(run(0, &[(0, b"\n")]), b"\n", "the LF was already spent");
        assert_eq!(run(b'/', &[(0, b"\n")]), b"\n", "A/ has no line ending");
        let src = include_str!("serial.rs").replace("\r\n", "\n");
        let body = |f: &str| {
            let b = &src[src.find(f).unwrap()..];
            b[..b.find("\n}\n").unwrap()].to_string()
        };
        for f in ["fn handle_dial_with_modifiers(", "fn handle_return_online(", "fn ring_loop("] {
            assert!(body(f).contains("take_paired_eol(state);"), "{f} sends it");
        }
        // Online, a CR or LF is the caller's however soon it comes.
        for f in ["fn online_mode_duplex<R, W>(", "fn online_mode_tcp("] {
            let b = body(f);
            assert!(!b.contains("paired_eol"), "{f} drops call data");
            assert!(b.contains("state.prev_cmd_byte = 0;"), "{f} leaves the old CR behind");
        }
    }

    /// A far end that hangs up on a call parked by `+++` frees the line and
    /// says NO CARRIER by itself, over TCP and over a bridge; what a call
    /// that is still up has sent is shown by `ATO`.
    #[test]
    fn test_a_parked_call_ended_by_the_far_end_frees_the_line() {
        use std::io::Write;
        let rt = tokio::runtime::Runtime::new().unwrap();
        // Until `done`, or two seconds.
        let watch = |state: &mut ModemState, done: &dyn Fn(&ModemState) -> bool| {
            let t = Instant::now();
            while !done(state) && t.elapsed() < Duration::from_secs(2) {
                watch_parked_call(state);
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(done(state), "nothing was noticed");
        };
        let said = |w: &Arc<std::sync::Mutex<Vec<u8>>>| String::from_utf8_lossy(&w.lock().unwrap()).into_owned();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let near = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        near.set_read_timeout(Some(Duration::from_millis(10))).unwrap();
        let (mut far, _) = listener.accept().unwrap();
        let (mut state, written) = mock_modem_state(SerialPortId::A, rt.handle().clone());
        state.active_connection = Some(ActiveConnection::Tcp(near));
        watch_parked_call(&mut state);
        assert!(state.active_connection.is_some() && said(&written).is_empty(), "a quiet call was dropped");
        far.write_all(b"later").unwrap();
        watch(&mut state, &|s| s.parked_rx.len() == 5);
        assert!(state.active_connection.is_some());
        // Half a command typed: the line is free at once, the message waits.
        state.cmd_buffer = "AT".into();
        drop(far);
        watch(&mut state, &|s| s.active_connection.is_none());
        assert_eq!(said(&written), "", "broke into the command line");
        state.cmd_buffer.clear();
        watch_parked_call(&mut state);
        watch_parked_call(&mut state);
        assert_eq!(said(&written).matches("NO CARRIER").count(), 1, "{:?}", said(&written));

        // A bridge: ATO shows what came first, then finds the far end gone.
        let (near, mut far) = tokio::io::duplex(64);
        let (read, write) = tokio::io::split(near);
        let (mut state, written) = mock_modem_state(SerialPortId::A, rt.handle().clone());
        state.active_connection =
            Some(ActiveConnection::Duplex { read: Box::new(read), write: Box::new(write) });
        rt.block_on(async { tokio::io::AsyncWriteExt::write_all(&mut far, b"hello").await.unwrap() });
        watch(&mut state, &|s| s.parked_rx.len() == 5);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            drop(far);
        });
        handle_return_online(&mut state);
        let all = said(&written);
        let (c, h) = (all.find("CONNECT").unwrap(), all.find("hello").expect("what it sent is lost"));
        assert!(c < h && all[h..].contains("NO CARRIER"), "{all:?}");
        assert_eq!(all.matches("hello").count(), 1);

        // A local call is held to about a second of output.
        let (near, mut far) = tokio::io::duplex(1024);
        let (read, write) = tokio::io::split(near);
        let (mut state, _) = mock_modem_state(SerialPortId::A, rt.handle().clone());
        state.baud = 300;
        state.active_connection =
            Some(ActiveConnection::Duplex { read: Box::new(read), write: Box::new(write) });
        rt.block_on(async { tokio::io::AsyncWriteExt::write_all(&mut far, &[b'x'; 500]).await.unwrap() });
        watch(&mut state, &|s| !s.parked_rx.is_empty());
        watch_parked_call(&mut state);
        assert_eq!(state.parked_rx.len(), session_output_bufsize(300));
        // Ended while that was being shown: none of it is left for the next call.
        state.shutdown.store(true, Ordering::SeqCst);
        handle_return_online(&mut state);
        assert!(state.active_connection.is_none());
        assert!(state.parked_rx.is_empty(), "the next call would be shown it");

        // A call that rings while NO CARRIER is owed: said first, and once.
        let (mut state, written) = mock_modem_state(SerialPortId::A, rt.handle().clone());
        state.cmd_buffer = "AT".into();
        state.owes_no_carrier = true;
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(rx);
        assert!(ring_loop(&mut state, &tx) == RingOutcome::Aborted);
        let all = said(&written);
        assert!(all.find("NO CARRIER").unwrap() < all.find("RING").unwrap(), "{all:?}");
        assert!(!state.owes_no_carrier);

        // And the modem loop does watch it.
        let src = include_str!("serial.rs").replace("\r\n", "\n");
        assert!(src.contains("        watch_parked_call(&mut state);\n        // A call parked by"));
    }

    /// A ring stops when the device or the caller goes away, and a mistyped
    /// `ATA` can be corrected.
    #[test]
    fn test_ring_loop_reads_like_command_mode() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let ring = |chunks: Vec<Vec<u8>>| {
            let (mut state, written) = mock_modem_state(SerialPortId::A, rt.handle().clone());
            state.s_regs[0] = 0;
            let script = chunks.into_iter().map(|c| (Duration::ZERO, c)).collect();
            state.port = Box::new(MockPort { written, script: Arc::new(std::sync::Mutex::new(script)) });
            let (tx, rx) = tokio::sync::mpsc::channel(8);
            (state, tx, rx)
        };
        let one = |s: &[u8]| s.iter().map(|b| vec![*b]).collect::<Vec<_>>();

        let (mut state, tx, _rx) = ring(one(b"ATX\x7fA\r"));
        assert_eq!(ring_loop(&mut state, &tx), RingOutcome::Answered, "a corrected ATA");

        let t = Instant::now();
        let (mut state, tx, _rx) = ring(vec![vec![]]);
        assert_eq!(ring_loop(&mut state, &tx), RingOutcome::Aborted, "the device is gone");
        assert!(t.elapsed() < Duration::from_secs(2), "it rang on");

        let (mut state, tx, rx) = ring(vec![]);
        let t = Instant::now();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            drop(rx);
        });
        assert_eq!(ring_loop(&mut state, &tx), RingOutcome::Aborted, "the caller is gone");
        assert!(t.elapsed() < Duration::from_secs(2), "it rang on to the next RING");
    }

    /// A port an earlier plain Save left behind is restarted by the next one,
    /// and what `AT&W` stored is not a reason to.
    #[test]
    fn test_a_port_behind_its_stored_settings_needs_a_restart() {
        use SerialPortId::{A, B};
        let mut cfg = config::Config { gateway_role: "slave".into(), ..Default::default() };
        cfg.slave_master_host.clear();
        for p in [&mut cfg.serial_a, &mut cfg.serial_b] {
            p.enabled = true;
            p.port = "/dev/null".into();
        }
        cfg.serial_b.mode = "kermit".into();
        let running = [Some((cfg.serial_a.clone(), None)), Some((cfg.serial_b.clone(), None))];
        // `before` is `after`: the change was stored by an earlier plain Save.
        let behind = |cfg: &config::Config| ports_to_restart_given(&running, cfg, cfg);
        assert_eq!(behind(&cfg), []);
        let mut c = cfg.clone();
        c.serial_a.gateway_petscii = "petscii".into();
        assert_eq!(behind(&c), [], "read when it is used; a restart drops the caller");
        let mut c = cfg.clone();
        c.serial_a.baud += 1;
        assert_eq!(behind(&c), [A]);
        assert_eq!(ports_to_restart_given(&[None, None], &c, &c), [], "nothing is running");
        let mut c = cfg.clone();
        c.serial_a.petscii_translate = !c.serial_a.petscii_translate;
        assert_eq!(behind(&c), [A], "edited outside the modem");
        let mut c = cfg.clone();
        c.slave_master_host = "192.0.2.1".into();
        assert_eq!(behind(&c), [B], "the Kermit port goes on serving here");
        // On a master already, and another one named by an earlier plain Save.
        let mut on_first = running.clone();
        on_first[1] = Some((c.serial_b.clone(), kermit_master(&c, B)));
        assert_eq!(ports_to_restart_given(&on_first, &c, &c), []);
        let mut second = c.clone();
        second.slave_master_host = "192.0.2.2".into();
        assert_eq!(ports_to_restart_given(&on_first, &second, &second), [B], "still on the old master");

        // `AT&W`: the modem has those already.
        let mut stored = cfg.serial_a.clone();
        stored.echo = !stored.echo;
        stored.s_regs = "1,2,3".into();
        stored.petscii_translate = !stored.petscii_translate;
        stored.stored_numbers[0] = "host:23".into();
        let mut applied = cfg.serial_a.clone();
        assert!(port_needs_restart(&applied, &stored));
        applied_modem_settings(&mut applied, &stored);
        assert!(!port_needs_restart(&applied, &stored), "AT&W would restart the port");
        stored.baud += 1;
        applied_modem_settings(&mut applied, &stored);
        assert!(port_needs_restart(&applied, &stored));

        // And the running code records it.
        let src = include_str!("serial.rs").replace("\r\n", "\n");
        let code = &src[..src.find("\nmod tests {").unwrap()];
        assert!(code.contains("Some((port.clone(), kermit_master(&cfg, id)));"));
        assert_eq!(code.matches("update_applied(").count(), 5, "the fn, a reopened device, AT&W, ATZ, AT+PETSCII");
    }

    /// **Any key abandons a dial**, as on a Hayes modem, and the second half of
    /// the CR LF that sent the `ATD` is not a key.  Both ways a byte arrives:
    /// already read into `pending_input`, and still waiting in the port.
    #[test]
    fn test_a_key_abandons_a_serial_dial() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (mut state, written) = mock_modem_state(SerialPortId::A, rt.handle().clone());
        let slow = || async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            7u8
        };

        // The LF after the dial's CR: the dial runs to its end.
        state.prev_cmd_byte = b'\r';
        state.pending_input.extend(b"\n");
        assert_eq!(race_dial(&mut state, slow()), Some(7), "the LF of a CR LF hung up");

        // A key already read: abandoned, and the key and what followed it spent.
        state.pending_input.extend(b"xAT\r");
        let t = Instant::now();
        assert_eq!(race_dial(&mut state, slow()), None, "a pending key did not hang up");
        assert!(t.elapsed() < Duration::from_millis(250), "the dial ran on after the key");
        assert!(state.pending_input.is_empty(), "the hang-up key ran as a command");

        // A key still in the port, after a silent spell.
        let script = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from([
            (Duration::ZERO, b"y".to_vec()),
        ])));
        state.port = Box::new(MockPort { written: written.clone(), script });
        let t = Instant::now();
        assert_eq!(race_dial(&mut state, slow()), None, "a key in the port did not hang up");
        assert!(t.elapsed() < Duration::from_millis(250), "the dial ran on after the key");

        // A LF on its own, not after a CR, is a key.
        state.prev_cmd_byte = b'y';
        state.pending_input.extend(b"\n");
        assert_eq!(race_dial(&mut state, slow()), None, "a lone LF is a key");
    }

    /// **An escape completed before a read returned is not lost to it.**  The
    /// real online loops, on a scripted port: `+++`, then `ATH` arriving after
    /// the trailing guard but before the loop's next poll.  It used to be fed
    /// as data -- the run broken, `+++ATH` sent to the remote, the modem
    /// still online.  Now the loop escapes and `ATH` is waiting for command
    /// mode.  A short guard keeps the test well under a second per loop; see
    /// [`modem_racing_its_escape`] for the timing.  Both loops, since each
    /// calls the check on its own.
    #[test]
    fn test_an_escape_is_not_lost_to_the_read_that_follows_it() {
        let rt = tokio::runtime::Runtime::new().unwrap();

        // The relayed / bridged call.
        let mut attempt = 0;
        let (mut state, mut remote, exit) = loop {
            attempt += 1;
            let (mut state, script) = modem_racing_its_escape(&rt);
            let (remote, gateway_side) = tokio::io::duplex(1024);
            let (mut read, mut write) = tokio::io::split(gateway_side);
            let exit = online_mode_duplex(&mut state, &mut read, &mut write, false);
            if !stalled_before_the_race(&exit, &script, attempt) {
                break (state, remote, exit);
            }
        };
        assert!(matches!(exit, OnlineExit::Escaped), "duplex: the escape was missed");
        assert_eq!(state.pending_input, b"ATH\r".to_vec(), "duplex: ATH is command-mode input");
        let sent = rt.block_on(async {
            use tokio::io::AsyncReadExt;
            let mut buf = [0u8; 16];
            tokio::time::timeout(Duration::from_millis(50), remote.read(&mut buf))
                .await
                .map(|r| buf[..r.unwrap_or(0)].to_vec())
                .unwrap_or_default()
        });
        assert_eq!(sent, b"", "duplex: the remote must receive none of it");

        // And command mode reads it before the UART, in order.
        let mut buf = [0u8; 2];
        assert_eq!(read_port(&mut state, &mut buf).unwrap(), 2);
        assert_eq!(&buf, b"AT");
        assert_eq!(state.pending_input, b"H\r".to_vec());

        // The direct `ATDT <host>` call, over a loopback socket.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        // 10 ms, as the duplex loop's: with the dial's 100 ms the iteration's
        // own poll lands first and finds the escape, so the read that races
        // it -- the case under test -- never happens.  The window is the same
        // whatever the timeout; only its width changes.
        let mut attempt = 0;
        let (state, mut far, exit) = loop {
            attempt += 1;
            let (mut state, script) = modem_racing_its_escape(&rt);
            let mut tcp = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            tcp.set_read_timeout(Some(Duration::from_millis(10))).unwrap();
            let (far, _) = listener.accept().unwrap();
            let exit = online_mode_tcp(&mut state, &mut tcp);
            if !stalled_before_the_race(&exit, &script, attempt) {
                break (state, far, exit);
            }
        };
        assert!(matches!(exit, OnlineExit::Escaped), "tcp: the escape was missed");
        assert_eq!(state.pending_input, b"ATH\r".to_vec(), "tcp: ATH is command-mode input");
        far.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let mut buf = [0u8; 16];
        let n = far.read(&mut buf).unwrap_or(0);
        assert_eq!(&buf[..n], b"", "tcp: the remote must receive none of it");
    }

    /// **A reopened device gets the profile `AT&W` saved, and only that.**
    /// Every profile field comes from the live config and every identity field
    /// (path, framing, mode) from the loop's own copy -- checked field by
    /// field with values that all differ, so a field taken from the wrong side
    /// cannot pass by coincidence.  Then the list is held to `AT&W` itself: each
    /// key its arm writes must be copied, or a setting added to one and not the
    /// other is saved and then lost at the next reopen, which is this defect.
    #[test]
    fn test_a_reopen_reloads_every_setting_at_w_saves() {
        let base = SerialPortConfig {
            enabled: true, mode: "modem".into(), port: "/dev/old".into(), baud: 2400,
            databits: 8, parity: "none".into(), stopbits: 1, flowcontrol: "none".into(),
            echo: true, verbose: true, quiet: false, s_regs: "1,2,3".into(), x_code: 4,
            dtr_mode: 0, flow_mode: 0, dcd_mode: 1,
            stored_numbers: ["a".into(), "b".into(), "c".into(), "d".into()],
            petscii_translate: false, backspace: "passthrough".into(),
            gateway_petscii: "default".into(), drive_carrier: false,
        };
        let saved = SerialPortConfig {
            enabled: false, mode: "console".into(), port: "/dev/new".into(), baud: 9600,
            databits: 7, parity: "even".into(), stopbits: 2, flowcontrol: "hardware".into(),
            echo: false, verbose: false, quiet: true, s_regs: "9,9,9".into(), x_code: 1,
            dtr_mode: 2, flow_mode: 3, dcd_mode: 0,
            stored_numbers: ["w".into(), "x".into(), "y".into(), "z".into()],
            petscii_translate: true, backspace: "rubout".into(),
            gateway_petscii: "passthrough".into(), drive_carrier: true,
        };
        let got = with_saved_profile(&base, &saved);
        // The saved profile.
        assert_eq!(
            (got.echo, got.verbose, got.quiet, got.s_regs.as_str(), got.x_code),
            (false, false, true, "9,9,9", 1)
        );
        assert_eq!((got.dtr_mode, got.flow_mode, got.dcd_mode), (2, 3, 0));
        assert_eq!(got.stored_numbers, saved.stored_numbers);
        assert!(got.petscii_translate);
        // The port's identity, untouched.
        assert_eq!(
            (got.enabled, got.mode.as_str(), got.port.as_str(), got.baud, got.databits),
            (true, "modem", "/dev/old", 2400, 8)
        );
        assert_eq!(
            (got.parity.as_str(), got.stopbits, got.flowcontrol.as_str()),
            ("none", 1, "none")
        );
        assert_eq!((got.backspace.as_str(), got.gateway_petscii.as_str()), ("passthrough", "default"));
        assert!(!got.drive_carrier);

        // Every key AT&W writes is a field copied above.  Production source
        // only, cut at the test module so this test's own text is not read.
        let src = include_str!("serial.rs").replace('\r', "");
        let prod = &src[..src.find(concat!("#[cfg(test)]\n", "mod tests")).unwrap()];
        let arm = &prod[prod.find("AtResult::SaveConfig => {").unwrap()..];
        let arm = &arm[..arm.find("pending_ok = true;").unwrap()];
        let f = &prod[prod.find("fn with_saved_profile(").unwrap()..];
        let f = &f[..f.find("\n}\n").unwrap()];
        let mut keys = 0;
        for (i, _) in arm.match_indices("serial_key(id, \"") {
            let rest = &arm[i + "serial_key(id, \"".len()..];
            let key = &rest[..rest.find('"').unwrap()];
            let field = if key.starts_with("stored_") { "stored_numbers" } else { key };
            assert!(f.contains(&format!("saved.{field}")), "AT&W saves {key} but a reopen drops it");
            keys += 1;
        }
        assert_eq!(keys, 13, "the AT&W arm was read: eight settings, four numbers, PETSCII");

        // And the reopen loop applies it: in the branch that opened the
        // device, before the `serial_thread` it hands the settings to.
        let call = prod.find("let lost = serial_thread(").expect("the reopen loop's call");
        let open = prod[..call].rfind("Ok(p) => {").expect("the branch that opened the port");
        let end = call + prod[call..].find(");").unwrap();
        let branch = &prod[open..end];
        assert!(
            branch.contains("let port = with_saved_profile(&port, config::get_config().port(id));"),
            "the reopen loop no longer reloads the saved profile"
        );
        assert!(branch[branch.find("let lost").unwrap()..].contains("&port,"), "{branch}");
    }

    /// The port-open `OK` is a result code: `ATQ1` silences it and `ATV0`
    /// makes it `0`.
    #[test]
    fn test_the_port_open_banner_honours_quiet_and_numeric() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (mut state, written) = mock_modem_state(SerialPortId::A, rt.handle().clone());
        state.quiet = true;
        port_open_banner(&mut state);
        assert!(written.lock().unwrap().is_empty(), "ATQ1 must silence the banner");

        state.quiet = false;
        state.verbose = false;
        port_open_banner(&mut state);
        assert_eq!(&*written.lock().unwrap(), b"0\r");
    }

    /// **A cancelled upload leaves the serial Kermit server serving.**  The
    /// peer's Error packet mid-transfer is how a user's cancel arrives, and the
    /// server returns it as `Err`.  The always-on port's loop stopped on that,
    /// so the manager closed and reopened a port nothing had happened to
    /// (measured down a pty: "closed; reopening when it returns").  Here the
    /// real loop is driven over a pipe: Send-Init, the peer's Error packet,
    /// then a second Send-Init -- which must still be answered.
    #[tokio::test]
    async fn test_a_cancelled_upload_leaves_the_serial_kermit_server_serving() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = std::env::temp_dir().join(format!("egw-kserve-{}", std::process::id()));
        let (server_end, mut peer) = tokio::io::duplex(4096);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_server = stop.clone();
        let target = dir.clone();
        let server = tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(server_end);
            serve_kermit_on_wire(&mut r, &mut w, "T", || target.clone(), false, || stop_server.load(Ordering::SeqCst)).await;
        });
        let pkt = |kind: u8, seq: u8, data: &[u8]| crate::kermit::build_packet(kind, seq, data, b'1', 0, 0, b'\r');
        // Read until a whole packet of `kind` has arrived, or give up.
        async fn answered(peer: &mut tokio::io::DuplexStream, kind: u8) -> bool {
            let mut got = Vec::new();
            let mut buf = [0u8; 256];
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::Instant::now() < deadline {
                match tokio::time::timeout(Duration::from_millis(200), peer.read(&mut buf)).await {
                    Ok(Ok(0)) => return false,
                    Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
                    _ => {}
                }
                if got.windows(4).any(|w| w[0] == 0x01 && w[3] == kind) {
                    return true;
                }
            }
            false
        }
        peer.write_all(&pkt(b'S', 0, b"~* @-#N1")).await.unwrap();
        assert!(answered(&mut peer, b'Y').await, "the first Send-Init is acknowledged");
        peer.write_all(&pkt(b'E', 1, b"user cancelled")).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!server.is_finished(), "the server stopped on a cancelled transfer");
        peer.write_all(&pkt(b'S', 0, b"~* @-#N1")).await.unwrap();
        assert!(answered(&mut peer, b'Y').await, "a new Send-Init after the cancel is not served");
        stop.store(true, Ordering::SeqCst);
        drop(peer);
        let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A failed transfer does not move the peer out of its `remote cd` folder;
    /// FINISH does, so the next caller starts at the top.
    #[tokio::test]
    async fn test_a_failed_transfer_keeps_the_remote_cd_folder() {
        use crate::kermit::{kermit_client_cwd, kermit_client_finish, kermit_client_mkdir};
        use tokio::io::AsyncWriteExt;
        let guard = crate::kermit::server_drill::DrillGuard::acquire("keepcd").await;
        std::fs::create_dir_all(guard.dir.join("work")).unwrap();
        let (server_end, peer) = tokio::io::duplex(4096);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_server = stop.clone();
        let target = guard.dir.clone();
        let server = tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(server_end);
            serve_kermit_on_wire(&mut r, &mut w, "T", || target.clone(), false, || stop_server.load(Ordering::SeqCst)).await;
        });
        let (mut r, mut w) = tokio::io::split(peer);
        let pkt = |kind: u8, seq: u8, data: &[u8]| crate::kermit::build_packet(kind, seq, data, b'1', 0, 0, b'\r');
        let drill = async {
            kermit_client_cwd(&mut r, &mut w, "work", false, false, false).await.unwrap();
            // An upload the peer cancels.  Its Send-Init's ACK is left unread;
            // the reply to MKDIR is packet 0 as well, so read it away here.
            w.write_all(&pkt(b'S', 0, b"~* @-#N1")).await.unwrap();
            let mut state = crate::tnio::ReadState::default();
            let ack = crate::kermit::read_packet(&mut r, false, false, b'1', b'\r', false, &mut state, None).await.unwrap();
            assert_eq!(ack.kind, b'Y');
            w.write_all(&pkt(b'E', 1, b"user cancelled")).await.unwrap();
            kermit_client_mkdir(&mut r, &mut w, "here", false, false, false).await.unwrap();
            kermit_client_finish(&mut r, &mut w, false, false, false).await.unwrap();
            kermit_client_mkdir(&mut r, &mut w, "top", false, false, false).await.unwrap();
        };
        tokio::time::timeout(Duration::from_secs(60), drill).await.expect("the server stopped answering");
        stop.store(true, Ordering::SeqCst);
        drop((r, w));
        let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
        assert!(guard.dir.join("work").join("here").is_dir(), "the failed transfer moved the peer to the top folder");
        assert!(guard.dir.join("top").is_dir(), "FINISH did not return to the top folder");
    }

    /// The reason a file was not saved is handed back, so the peer can be told.
    #[test]
    fn test_commit_kermit_upload_reports_a_failed_save() {
        let not_a_dir = std::env::temp_dir().join(format!("egw-knosave-{}", std::process::id()));
        std::fs::write(&not_a_dir, b"in the way").unwrap();
        let rx = crate::kermit::KermitReceive {
            filename: "lost.txt".to_string(),
            data: b"payload".to_vec(),
            declared_size: None,
            text_declared: false,
            modtime: None,
            mode: None,
            flavor: crate::kermit::KermitFlavor::Unknown(String::new()),
            resumed: false,
            subdir: String::new(),
        };
        let saved = commit_kermit_upload("T", &not_a_dir, &rx);
        let _ = std::fs::remove_file(&not_a_dir);
        assert!(saved.is_err());
    }

    /// **Every Kermit server command, through an always-on serial port** --
    /// `run_kermit_server_port` on one end of a pty, its inline bridge and
    /// all, with the client on the other end.  The drill is the TCP
    /// listener's (`kermit::server_drill::every_command`).  FINISH then ends
    /// the exchange but not the port: it answers the next command, and BYE.
    ///
    /// Not on macOS: it failed on CI twice, the GET hearing nothing for 60 s
    /// although the server answers even a stray packet, so bytes had stopped
    /// on the way.  The system's pty is the suspect, not the proven cause: it
    /// never happened on Linux, on a Pi at four times its load.  The socket
    /// version below drives the same code on macOS, so a stall there is ours.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn test_every_kermit_server_command_over_a_serial_port() {
        let (master, slave) = serialport::TTYPort::pair().expect("a pty pair");
        kermit_drill_over_a_port("serial", Box::new(master), Box::new(slave));
    }

    /// The same drill with a socket for the wire, and no kernel tty in it.
    #[cfg(unix)]
    #[test]
    fn test_every_kermit_server_command_over_a_socket_wire() {
        let (client, server) = std::os::unix::net::UnixStream::pair().expect("a socket pair");
        kermit_drill_over_a_port("wire", Box::new(SocketPort(client)), Box::new(SocketPort(server)));
    }

    /// A serial port whose wire is a socket.
    #[cfg(unix)]
    struct SocketPort(std::os::unix::net::UnixStream);

    #[cfg(unix)]
    impl std::io::Read for SocketPort {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(buf)
        }
    }

    #[cfg(unix)]
    impl std::io::Write for SocketPort {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.0.flush()
        }
    }

    #[cfg(unix)]
    impl serialport::SerialPort for SocketPort {
        no_modem_lines!();
        fn timeout(&self) -> Duration { self.0.read_timeout().ok().flatten().unwrap_or_default() }
        fn set_timeout(&mut self, t: Duration) -> serialport::Result<()> { Ok(self.0.set_read_timeout(Some(t))?) }
        fn bytes_to_read(&self) -> serialport::Result<u32> { Ok(0) }
        fn try_clone(&self) -> serialport::Result<Box<dyn serialport::SerialPort>> {
            Ok(Box::new(SocketPort(self.0.try_clone()?)))
        }
    }

    /// The drill of the two tests above: the server on `server`, the
    /// client on `client`.
    #[cfg(unix)]
    fn kermit_drill_over_a_port(
        tag: &str,
        client: Box<dyn serialport::SerialPort>,
        server: Box<dyn serialport::SerialPort>,
    ) {
        let _g = lock_global_state();
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async {
            use crate::kermit::{kermit_client_bye, kermit_client_finish, kermit_client_version, server_drill};
            let guard = server_drill::DrillGuard::acquire(tag).await;
            let stop = Arc::new(AtomicBool::new(false));
            let handle = tokio::runtime::Handle::current();
            let (h, sd) = (handle.clone(), stop.clone());
            let port = std::thread::spawn(move || run_kermit_server_port(SerialPortId::A, server, h, sd));
            let (client_end, pump_end) = tokio::io::duplex(65536);
            let (h, sd) = (handle.clone(), stop.clone());
            let pump = std::thread::spawn(move || pump_wire(client, pump_end, h, sd));
            let (mut r, mut w) = tokio::io::split(client_end);

            tokio::time::timeout(
                Duration::from_secs(120),
                server_drill::every_command(&mut r, &mut w, &guard.dir),
            )
            .await
            .expect("the drill did not finish over the serial port");
            kermit_client_finish(&mut r, &mut w, false, false, false).await.expect("FINISH");
            let version = kermit_client_version(&mut r, &mut w, false, false, false)
                .await
                .expect("the port stopped serving after FINISH");
            assert!(version.contains(env!("CARGO_PKG_VERSION")));
            kermit_client_bye(&mut r, &mut w, false, false, false).await.expect("BYE");

            stop.store(true, Ordering::SeqCst);
            drop((r, w));
            let lost = tokio::task::spawn_blocking(move || {
                let _ = pump.join();
                port.join().unwrap()
            })
            .await
            .unwrap();
            assert!(!lost, "a shutdown read as a lost port");
            drop(guard);
        });
    }

    /// An upload broken off because the port went away is kept for a RESEND.
    /// The server task was aborted the moment the wire closed, before or after
    /// it had saved the part, as it happened.
    #[cfg(unix)]
    #[test]
    fn test_an_upload_cut_off_by_a_lost_port_is_kept() {
        use std::io::{Read, Write};
        let _g = lock_global_state();
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let guard = rt.block_on(crate::kermit::server_drill::DrillGuard::acquire("lostport"));
        config::update_config_value("kermit_resume_partial", "true");
        for round in 0..20 {
            let (mut client, server) = std::os::unix::net::UnixStream::pair().expect("a socket pair");
            let (h, stop) = (rt.handle().clone(), Arc::new(AtomicBool::new(false)));
            let port = std::thread::spawn(move || {
                run_kermit_server_port(SerialPortId::A, Box::new(SocketPort(server)), h, stop)
            });
            let mut wire = crate::kermit::server_drill::upload_begun(b"LOST.BIN", b"B8", 300);
            wire.extend(crate::kermit::build_packet(b'D', 3, b"first part", b'1', 0, 0, b'\r'));
            client.write_all(&wire).unwrap();
            // Until the data packet is acknowledged: sequence 3.
            client.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut said = Vec::new();
            while !said.windows(4).any(|w| w[0] == 1 && w[2] == b'#' && w[3] == b'Y') {
                let mut b = [0u8; 256];
                let n = client.read(&mut b).expect("no answer");
                said.extend_from_slice(&b[..n]);
            }
            drop(client);
            assert!(port.join().unwrap(), "a lost port");
            let kept = guard.dir.join("LOST.BIN");
            assert_eq!(std::fs::read(&kept).ok().as_deref(), Some(&b"first part"[..]), "round {round}");
            std::fs::remove_file(kept).unwrap();
        }
        config::update_config_value("kermit_resume_partial", "false");
    }

    /// Naming another master moves a relayed Kermit port to it, from the telnet
    /// screens too: they save one setting at a time and restart nothing else.
    #[test]
    fn test_naming_another_master_moves_a_kermit_port() {
        let _g = lock_global_state();
        let mut before = config::Config { gateway_role: "slave".into(), slave_master_host: "192.0.2.1".into(), ..Default::default() };
        before.serial_b.enabled = true;
        before.serial_b.mode = "kermit".into();
        before.serial_b.port = "/dev/none".into();
        let moved = |after: &config::Config| {
            move_kermit_ports(&before, after);
            [0, 1].map(|i| SERIAL_RESTART[i].swap(false, Ordering::SeqCst))
        };
        assert_eq!(moved(&before.clone()), [false, false]);
        let host = config::Config { slave_master_host: "192.0.2.2".into(), ..before.clone() };
        assert_eq!(moved(&host), [false, true]);
        let port = config::Config { slave_master_port: before.slave_master_port + 1, ..before.clone() };
        assert_eq!(moved(&port), [false, true]);
        let user = config::Config { slave_master_username: "other".into(), ..before.clone() };
        assert_eq!(moved(&user), [false, true]);
        let ui = include_str!("telnet/config_ui.rs");
        assert_eq!(ui.matches("move_kermit_ports(&cfg, &config::get_config());").count(), 3, "host, port, user");
    }

    /// Switching the emulator off withdraws the slave's `CPM` from the master.
    #[tokio::test]
    async fn test_the_cpm_endpoint_is_withdrawn_when_the_emulator_goes_off() {
        let guard = crate::kermit::server_drill::DrillGuard::acquire("withdraw").await;
        let was = config::get_config();
        config::update_config_values(&[
            ("gateway_role", "slave"), ("slave_master_host", "192.0.2.1"), ("cpm_emu_enabled", "true"),
            ("cpm_emu_uart", crate::cpm::uart::DEFAULT_UART),
        ]);
        assert!(cpm_endpoint_offered(&config::get_config()), "the premise");
        let registered_as = slave_master_fingerprint(&config::get_config());
        let (mut line, _master) = tokio::io::duplex(16);
        let stop = Arc::new(AtomicBool::new(false));
        let mut wait = Box::pin(cpm_wait_activate(&mut line, &stop, &registered_as));
        assert!(tokio::time::timeout(Duration::from_millis(1500), &mut wait).await.is_err(), "withdrawn while on");
        config::update_config_value("cpm_emu_enabled", "false");
        let ended = tokio::time::timeout(Duration::from_secs(5), &mut wait).await;
        config::update_config_values(&[
            ("gateway_role", &was.gateway_role), ("slave_master_host", &was.slave_master_host),
            ("cpm_emu_enabled", if was.cpm_emu_enabled { "true" } else { "false" }), ("cpm_emu_uart", &was.cpm_emu_uart),
        ]);
        drop(guard);
        assert!(matches!(ended, Ok(CpmActivate::Reconfigured)), "still registered with the emulator off");
    }

    /// **A changed transfer folder counts from the next command.**  Read once
    /// for each session, it stayed the old one for as long as the peer kept
    /// the port busy, and with no idle timeout until the port was restarted.
    #[tokio::test]
    async fn test_a_changed_folder_reaches_a_server_that_is_running() {
        use crate::kermit::{kermit_client_cwd, kermit_client_mkdir, kermit_send, KermitSendFile};
        let guard = crate::kermit::server_drill::DrillGuard::acquire("folder").await;
        let (one, two) = (guard.dir.join("one"), guard.dir.join("two"));
        std::fs::create_dir_all(one.join("work")).unwrap();
        std::fs::create_dir_all(&two).unwrap();
        let (server_end, peer) = tokio::io::duplex(4096);
        let now = Arc::new(std::sync::Mutex::new(one.clone()));
        let folder = now.clone();
        let server = tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(server_end);
            serve_kermit_on_wire(&mut r, &mut w, "T", || folder.lock().unwrap().clone(), false, || false).await;
        });
        let (mut r, mut w) = tokio::io::split(peer);
        let drill = async {
            kermit_client_cwd(&mut r, &mut w, "work", false, false, false).await.unwrap();
            kermit_client_mkdir(&mut r, &mut w, "old", false, false, false).await.unwrap();
            *now.lock().unwrap() = two.clone();
            kermit_client_mkdir(&mut r, &mut w, "new", false, false, false).await.unwrap();
            let up = [KermitSendFile { name: "up.bin", data: b"uploaded", modtime: None, mode: None }];
            kermit_send(&mut r, &mut w, &up, false, false, false).await.unwrap();
        };
        tokio::time::timeout(Duration::from_secs(60), drill).await.expect("the server stopped answering");
        server.abort();
        assert!(one.join("work").join("old").is_dir());
        assert!(two.join("new").is_dir(), "the old folder, or the old folder's subfolder");
        assert_eq!(std::fs::read(two.join("up.bin")).unwrap(), b"uploaded");
    }

    /// The client's end of the wire, pumped to and from a pipe the async
    /// client reads and writes, until `stop` or either side closes.
    #[cfg(unix)]
    fn pump_wire(
        mut port: Box<dyn serialport::SerialPort>,
        stream: tokio::io::DuplexStream,
        handle: tokio::runtime::Handle,
        stop: Arc<AtomicBool>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _ = port.set_timeout(Duration::from_millis(10));
        let (mut from_client, mut to_client) = tokio::io::split(stream);
        let (mut wire, mut client) = ([0u8; 4096], [0u8; 4096]);
        while !stop.load(Ordering::SeqCst) {
            match port.read(&mut wire) {
                Ok(0) => break,
                Ok(n) => {
                    if handle.block_on(to_client.write_all(&wire[..n])).is_err() {
                        break;
                    }
                }
                Err(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => {}
                Err(_) => break,
            }
            match handle.block_on(async {
                tokio::time::timeout(Duration::from_millis(10), from_client.read(&mut client)).await
            }) {
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(n)) => {
                    if port.write_all(&client[..n]).and_then(|_| port.flush()).is_err() {
                        break;
                    }
                }
                Err(_) => {}
            }
        }
    }
}
