//! Outbound gateways: SSH proxy, telnet proxy, and serial gateway,
//! plus the shared gateway protocol plumbing (IAC-aware event reader,
//! Q-method telnet option state machine, terminal-title output filter,
//! russh client handler).
//!
//! Split out of `telnet/mod.rs`; behaviour unchanged.

use super::*;

/// Events surfaced by the local-side reader of the gateways, the add-on run
/// and the serial RING wait.
///
/// Beside data, it surfaces `SB NAWS <w><h> IAC SE` as a resize event (so a
/// gateway can forward it while a session is live) and `IAC WILL/WONT/DO/DONT
/// <option>` as an `Option` event, which the reader's owner answers with
/// [`bridge_option_reply`].  Other IAC framing -- 2-byte commands and
/// non-NAWS subnegotiations -- is consumed.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::telnet) enum GatewayInboundEvent {
    /// A plain data byte from the local user.  `IAC IAC` is unescaped.
    Data(u8),
    /// The local client sent `IAC SB NAWS <cols16><rows16> IAC SE`.
    NawsResize(u16, u16),
    /// The local client sent `IAC <cmd> <opt>`: answer it with
    /// [`bridge_option_reply`] (RFC 1143 wants an answer, not silence).
    Option(u8, u8),
    /// Connection closed.
    Eof,
}

/// Read one event from the local user's side of a Telnet Gateway session.
///
/// `telnet` is the session's [`TelnetSession::speaks_telnet`]: an SSH or serial
/// user's link is 8-bit clean, so there every byte is data -- `0xFF` included.
pub(in crate::telnet) async fn read_gateway_event(
    reader: &mut (dyn tokio::io::AsyncRead + Unpin + Send),
    telnet: bool,
    inbound: &mut InboundTelnet,
) -> std::io::Result<GatewayInboundEvent> {
    if !telnet {
        let mut buf = [0u8; 1];
        return match reader.read(&mut buf).await? {
            0 => Ok(GatewayInboundEvent::Eof),
            _ => Ok(GatewayInboundEvent::Data(buf[0])),
        };
    }
    // One byte per read with the command state in `inbound`, so this is safe
    // to drop inside the bridges' `select!` (see `InboundTelnet`).
    loop {
        match inbound.next(reader).await? {
            None => return Ok(GatewayInboundEvent::Eof),
            Some(Inbound::Data(b)) => return Ok(GatewayInboundEvent::Data(b)),
            Some(Inbound::Naws(w, h)) => return Ok(GatewayInboundEvent::NawsResize(w, h)),
            Some(Inbound::Option(cmd, opt)) => return Ok(GatewayInboundEvent::Option(cmd, opt)),
            Some(Inbound::Nothing) => {}
        }
    }
}

// ─── SSH Gateway helpers ────────────────────────────────────

/// True when gateway byte-tracing is enabled — either by the
/// `gateway_debug` config flag (toggleable from the GUI, web console, and
/// the in-session Serial Configuration menu) or forced on by the
/// `EGATEWAY_GATEWAY_DEBUG` environment variable (any non-empty value).
/// Gates the chatty per-byte diagnostics in the SSH and Telnet gateway
/// proxy loops so they cost nothing when off.  `cfg_flag` is the caller's
/// already-read `cfg.gateway_debug`, avoiding a second config lock.
pub(in crate::telnet) fn gw_debug_enabled(cfg_flag: bool) -> bool {
    cfg_flag || std::env::var_os("EGATEWAY_GATEWAY_DEBUG").is_some_and(|v| !v.is_empty())
}

/// Maximum bytes the gateway-debug `dbg_in` line buffer will accumulate
/// before being force-flushed.  Prevents a no-newline stream (a TUI editor,
/// a binary paste, a remote program doing its own line editing) from growing
/// the trace buffer without bound while gateway_debug is enabled.
const GW_DBG_IN_CAP: usize = 4096;

/// Format a byte slice as a compact hex + printable-ASCII dump for the
/// gateway diagnostics log, e.g. `73 75 64 6f | "sudo"`.  Non-printable
/// bytes render as `.` in the ASCII column.
fn gw_hexdump(bytes: &[u8]) -> String {
    let hex: Vec<String> = bytes.iter().map(|b| format!("{:02x}", b)).collect();
    let ascii: String = bytes
        .iter()
        .map(|&b| if (0x20..=0x7E).contains(&b) { b as char } else { '.' })
        .collect();
    format!("{} | \"{}\"", hex.join(" "), ascii)
}

/// The longest window title held while deciding whether one is what we have.
/// A real one is a user, a host and a path; past this it is not a title, and
/// holding more would delay a stream that merely happens to start like one.
pub(in crate::telnet) const OSC_TITLE_MAX: usize = 256;

/// How close together two ESC presses must be to mean "leave the gateway".
///
/// A human double-tapping a key is well inside this; two presses further
/// apart than this are two separate ESCs meant for the remote.  Generous
/// rather than tight, because the cost of being too long is only that a
/// deliberate pair is also delivered to the remote -- which is harmless, the
/// session is ending -- while the cost of being too short is that the user
/// cannot get out at all.
pub(in crate::telnet) const GW_ESC_PAIR: std::time::Duration =
    std::time::Duration::from_millis(500);

/// The double-ESC rule for a gateway bridge.
///
/// **Every ESC is passed to the remote; the pair is what this watches for.**
/// It used to be the other way round: an ESC was *held* and forwarded only
/// when a following byte arrived, so that an arrow key (`ESC [ A`) reached the
/// remote whole.  That worked for arrow keys and silently broke a lone ESC --
/// the byte was held for a second byte that never came, so pressing ESC once
/// at a remote's prompt did nothing at all, and pressing it again left the
/// gateway instead.  Reported from an SC126: dialling `telnetbible.com`
/// straight from the modem passed ESC through fine (a raw TCP passthrough
/// intercepts nothing), while the same host through the telnet gateway never
/// saw the first ESC.
///
/// So nothing is held.  An ESC goes out with every other byte, and leaving is
/// two of them **in a row and inside `GW_ESC_PAIR`**.
///
/// *In a row* is not redundant with the timer: an arrow key is `ESC [ A`, so
/// two cursor presses put two ESCs a few milliseconds apart, and a rule that
/// only measured time would throw the user out for pressing Up twice.  The
/// intervening `[` is what tells them apart, which is why `other()` exists and
/// why every non-ESC byte must call it.
///
/// **The one ESC that is held is the second of a pair.**  `ESC [ A` is also
/// how an arrow key starts, so ESC to leave `vi`'s insert mode followed a
/// moment later by Up is two ESCs in a row inside the window -- and used to
/// end the session mid-edit, with the arrow's `[A` left over for the next
/// menu.  So the byte that would complete a pair waits up to `GW_ESC_KEY` for
/// what follows it: `[` or `O` makes it a key's introducer, forwarded with
/// that byte; anything else, or nothing, is the leave.  A *lone* ESC is still
/// forwarded the moment it arrives -- the SC126 bug stays fixed -- and only a
/// real ESC is held: a Commodore's `<-` key never starts a sequence.
pub(in crate::telnet) struct EscHold {
    /// When the immediately preceding byte was an ESC, and when it arrived.
    last: Option<tokio::time::Instant>,
    /// The second ESC of a pair, held until this deadline -- see the type
    /// comment.
    held: Option<tokio::time::Instant>,
    /// Whether this hold has had its `grace` -- one, or a bridge kept busy
    /// by a remote that never stops printing would never let it go.
    graced: bool,
}

/// What a bridge does with one byte from the user -- see `EscHold::key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::telnet) enum EscStep {
    /// Forward the byte as usual.
    Pass,
    /// Forward nothing yet: the byte is held.
    Hold,
    /// The held ESC began a key: forward an ESC, then this byte.
    Release,
    /// Leave the bridge.  The pair is the gateway's; nothing is forwarded.
    Leave,
}

/// How long the second ESC of a pair waits for the rest of a key.  A terminal
/// sends `ESC [ A` in one burst; this covers the bytes arriving a few
/// milliseconds apart down a slow serial line or a relay (a byte at 300 baud
/// is 33 ms), and is short enough that nobody notices the wait on leaving.
pub(in crate::telnet) const GW_ESC_KEY: std::time::Duration =
    std::time::Duration::from_millis(150);

/// See `EscHold::grace`.
pub(in crate::telnet) const GW_ESC_GRACE: std::time::Duration =
    std::time::Duration::from_millis(20);

impl EscHold {
    pub(in crate::telnet) fn new() -> Self {
        Self { last: None, held: None, graced: false }
    }

    /// One byte from the user, as it arrives.  Every bridge calls this for
    /// every byte and does what it says; when `held_until` passes with the
    /// byte still held, that is a leave.
    pub(in crate::telnet) fn key(&mut self, b: u8, petscii: bool, now: tokio::time::Instant) -> EscStep {
        if self.held.take().is_some() {
            self.last = None;
            // No lateness test here: bytes arrive in order, so the one after
            // a held ESC is the one the user typed next -- and a bridge busy
            // writing to a slow terminal can read it well after the deadline
            // although it arrived inside it.  The timer is what decides "no
            // key followed", and `grace` keeps it from deciding that while
            // the bridge was not looking.
            return if b == b'[' || b == b'O' {
                EscStep::Release
            } else {
                EscStep::Leave
            };
        }
        if !is_gateway_leave_key(b, petscii) {
            self.other();
            return EscStep::Pass;
        }
        if !self.press(now) {
            return EscStep::Pass;
        }
        if b == 0x1B {
            self.held = Some(now + GW_ESC_KEY);
            self.graced = false;
            EscStep::Hold
        } else {
            EscStep::Leave
        }
    }

    /// At the top of each pass of a bridge loop.  A held ESC whose deadline
    /// went by while the bridge was busy elsewhere -- a write to a C64 at
    /// 1200 baud can take longer than the whole hold -- gets `GW_ESC_GRACE`
    /// more, so a `[` already waiting in the reader is read before the timer
    /// can call it a leave.  When nothing is waiting the timer still fires,
    /// a moment later.
    ///
    /// **Once per hold.**  Every pass of a bridge writing a long listing to a
    /// C64 at 1200 baud starts past any deadline, so a grace on every pass
    /// moved the deadline for ever and a deliberate ESC ESC did nothing until
    /// the remote fell silent -- exactly when a user wants out.  One grace
    /// covers the reader that was not looked at; after it the timer stands.
    pub(in crate::telnet) fn grace(&mut self, now: tokio::time::Instant) {
        if self.graced {
            return;
        }
        if let Some(until) = self.held.as_mut()
            && *until <= now
        {
            *until = now + GW_ESC_GRACE;
            self.graced = true;
        }
    }

    /// While a pair's second ESC is held, when it becomes a leave.
    pub(in crate::telnet) fn held_until(&self) -> Option<tokio::time::Instant> {
        self.held
    }

    /// An ESC arrived.  `true` means leave the bridge; the caller forwards the
    /// byte either way *except* on a leave, where the keystroke is the
    /// gateway's own and the session is being torn down regardless.
    pub(in crate::telnet) fn press(&mut self, now: tokio::time::Instant) -> bool {
        let leave = matches!(self.last, Some(at) if now.duration_since(at) <= GW_ESC_PAIR);
        // A leave clears the state; so does a press too late to pair, which
        // then becomes the first half of a possible new pair.
        self.last = if leave { None } else { Some(now) };
        leave
    }

    /// Any byte that is not an ESC.  Breaks the pair -- see the type comment
    /// for why an arrow key depends on this being called.
    pub(in crate::telnet) fn other(&mut self) {
        self.last = None;
    }
}

/// Parser state carried across reads, since a sequence can straddle any two of
/// them.  `held` is the candidate title accumulated so far -- empty except
/// while one is being weighed.
///
/// The client's terminal type lives here rather than being passed to each
/// call: it cannot change inside a session, and three functions that each
/// took it separately could be called with three different answers.
pub(in crate::telnet) struct GatewayOutState {
    mode: GatewayFilter,
    /// 0=normal, 1=ESC seen, 2=CSI sequence, 3=string sequence,
    /// 4=ESC in string, 5=weighing a title, 6=ESC while weighing one
    state: u8,
    /// Bytes consumed inside the current string sequence, bounded by
    /// `crate::petscii::STRING_SEQ_CAP`.  Reset whenever one ends.
    swallowed: usize,
    held: Vec<u8>,
    /// The PETSCII path's own parser.  It does not share the state machine
    /// below because it does the opposite job: that one decides what to
    /// *discard*, this one decides what an escape sequence becomes on a
    /// Commodore.  Unused in the other two modes.
    petscii: crate::petscii::AnsiToPetscii,
    /// The text half for a Commodore -- the same `PetsciiText` the modem's
    /// `AT+PETSCII=1` path uses.  Stateful: a UTF-8 dash split across reads.
    petscii_text: crate::petscii::PetsciiText,
}

/// How long a candidate may be withheld once the remote stops sending.
///
/// **Holding across a read is necessary; holding for ever is a broken file
/// transfer.** A burst larger than the 4 KB read buffer is split at an
/// arbitrary byte, so a title straddling two reads is ordinary, not exotic --
/// which is why the candidate is carried between them. But a stop-and-wait
/// sender goes quiet after each block and waits for an ACK, so if the block's
/// last byte is one we are holding, the block never completes, the receiver
/// times out, the sender resends the same block, and the identical hold
/// repeats: a deadlock, not a retryable error. The next read of a burst
/// follows in microseconds, so this window is enormous by comparison and
/// nowhere near a protocol's multi-second block timeout.
pub(in crate::telnet) const GW_FILTER_FLUSH: std::time::Duration =
    std::time::Duration::from_millis(100);

impl GatewayOutState {
    /// A fresh parser for one client terminal.
    pub(in crate::telnet) fn new(mode: GatewayFilter) -> Self {
        Self {
            mode,
            state: 0,
            swallowed: 0,
            held: Vec::new(),
            petscii: crate::petscii::AnsiToPetscii::new(),
            petscii_text: crate::petscii::PetsciiText::default(),
        }
    }

    /// The parser phase, for tests that check a sequence is still open across
    /// a read boundary.  The field stays private so the state machine keeps
    /// one owner.
    #[cfg(test)]
    pub(in crate::telnet) fn phase(&self) -> u8 {
        self.state
    }

    /// Whether any byte is being withheld from the client.
    ///
    /// Only the pass-through mode can withhold: the stripping modes are
    /// discarding a sequence, so their parser states owe the client nothing
    /// and an ESC held in `state` 1 there is one the client must never see.
    pub(in crate::telnet) fn has_pending(&self) -> bool {
        self.mode == GatewayFilter::Ansi && (!self.held.is_empty() || self.state == 1)
    }

    /// Give up on the candidate and release what it holds, in arrival order.
    ///
    /// Called when the remote has gone quiet: whatever was being weighed is
    /// not going to be completed by a byte that never comes, and data the
    /// client is owed outranks a title we might have dropped.  A no-op in the
    /// stripping modes, which hold nothing.
    pub(in crate::telnet) fn flush_pending(&mut self, out: &mut Vec<u8>) {
        if !self.has_pending() {
            return;
        }
        if self.state == 6 {
            // Weighing, and an ESC arrived that no terminator followed.
            out.extend_from_slice(&self.held);
            out.push(0x1B);
        } else if !self.held.is_empty() {
            out.extend_from_slice(&self.held);
        } else if self.state == 1 {
            // A lone ESC, held only to see whether `]` followed it.
            out.push(0x1B);
        }
        self.held.clear();
        self.state = 0;
    }
}

/// Filter gateway output for the client's terminal -- see `GatewayFilter` for
/// what each type keeps.
///
/// **This stream also carries file transfers.** A gateway session is a plain
/// terminal proxy: if the user runs `sz` on the far host, its XMODEM/ZMODEM
/// bytes come through here, and nothing in this function can tell them from a
/// prompt.  That is why the `Ansi` path does not simply swallow `ESC ]` to the
/// next BEL the way the stripping modes do -- `1B 5D` turns up about once per
/// 64 KB of binary, so a download would be eaten, and eaten *identically* on
/// every retry, so the protocol's own CRC could never recover it.
///
/// Instead a candidate is **held** and only dropped once it proves to be a
/// title: `ESC ]`, then `0;`/`1;`/`2;`, then printable ASCII, then BEL or
/// `ESC \`, all within `OSC_TITLE_MAX`.  Anything failing any of those -- a
/// control byte, a high byte, an overlong run, a different OSC code, an
/// unterminated one -- is released byte for byte in the order it arrived.  So
/// the escape hatch for binary data is the default, not the exception.
///
/// A candidate still open when the remote goes quiet is released by
/// `flush_pending` -- see `GW_FILTER_FLUSH` for why holding one indefinitely
/// deadlocks a stop-and-wait transfer.
pub(in crate::telnet) fn filter_gateway_output(
    input: &[u8],
    st: &mut GatewayOutState,
    out: &mut Vec<u8>,
) {
    // The far end understands Commodores, so it is already sending PETSCII:
    // there is nothing to translate and case-swapping it would undo the swap
    // the far end already did.  A pipe, in both directions.
    if st.mode == GatewayFilter::Raw {
        out.extend_from_slice(input);
        return;
    }
    // A Commodore is served by `crate::petscii`, which *translates* the
    // sequences it can and drops the rest, rather than dropping them all.
    // Handled here and returned, so the machine below -- and in particular the
    // held-title candidate the `Ansi` mode depends on -- is left exactly as it
    // was.  The character mapping stays the caller's: a translator that also
    // case-swapped would have to be told which caller it was serving.
    if st.mode == GatewayFilter::Petscii {
        // Text goes through `crate::petscii::PetsciiText`, the one the modem's
        // `AT+PETSCII=1` path uses: BS/DEL become CRSR LEFT (never PETSCII
        // DEL -- see `translate_ascii_to_petscii_byte`), letters are
        // case-swapped, UTF-8 quotes and dashes fold to ASCII, a tilde shows
        // as a dash, and a high byte is dropped or shown as `?`.  This path
        // used to pass 0x80-0xFF raw, so UTF-8 from a modern host reached the
        // C64 as control codes -- an en dash cleared its screen.
        crate::petscii::feed_petscii(&mut st.petscii, &mut st.petscii_text, input, out);
        return;
    }
    let strip_all = st.mode != GatewayFilter::Ansi;
    // A held candidate that turned out to be ordinary data, in arrival order.
    fn release(st: &mut GatewayOutState, out: &mut Vec<u8>) {
        out.extend_from_slice(&st.held);
        st.held.clear();
    }
    // `ESC ] <0|1|2> ;` — the window-title codes, and the only ones dropped.
    fn is_title(held: &[u8]) -> bool {
        held.len() >= 4 && matches!(held[2], b'0'..=b'2') && held[3] == b';'
    }
    for &b in input {
        match st.state {
            0 => {
                if b == 0x1B {
                    st.state = 1;
                } else {
                    out.push(b);
                }
            }
            1 => match b {
                // A string sequence.  The stripping modes swallow it whole;
                // ANSI starts weighing an OSC and lets the rest through, since
                // only the title form is ever dropped there.
                b']' if !strip_all => {
                    st.held.clear();
                    st.held.extend_from_slice(&[0x1B, b']']);
                    st.state = 5;
                }
                b']' | b'P' | b'^' | b'_' | b'X' if strip_all => st.state = 3,
                // Another ESC: the held one stood alone, so an ANSI client
                // gets it and we go on holding this one.
                0x1B => {
                    if !strip_all {
                        out.push(0x1B);
                    }
                    st.state = 1;
                }
                // CSI and every other two-character sequence.  Stripping modes
                // swallow them; ANSI releases the ESC with the byte that
                // followed and reads the rest as the ordinary text it is.
                //
                // Stripping follows `crate::petscii`: an intermediate byte
                // (`ESC ( B`, xterm's `sgr0`) means the final one is still to
                // come -- it used to land on screen as a stray `B` -- and a
                // control byte cuts the sequence short and is still acted on
                // (but for a NUL, which is only padding).
                _ => {
                    if strip_all {
                        st.state = match b {
                            b'[' => 2,
                            0x20..=0x2F => {
                                st.swallowed = 1;
                                7
                            }
                            _ => 0,
                        };
                        if (0x01..0x20).contains(&b) {
                            out.push(b);
                        }
                    } else {
                        out.push(0x1B);
                        out.push(b);
                        st.state = 0;
                    }
                }
            },
            2 => {
                // CSI: parameter/intermediate bytes stay in state 2.
                // Final byte (0x40-0x7E) ends the sequence.
                if (0x40..=0x7E).contains(&b) {
                    st.state = 0;
                } else if b == 0x1B {
                    st.state = 1;
                } else if b < 0x20 || b == 0x7F {
                    st.state = 0;
                    if (0x01..0x20).contains(&b) {
                        out.push(b);
                    }
                }
            }
            // Stripping: past an intermediate byte, up to the final one.
            7 => {
                if (0x20..=0x2F).contains(&b) && st.swallowed < crate::petscii::CSI_PARAM_CAP {
                    st.swallowed += 1;
                } else {
                    st.swallowed = 0;
                    st.state = if b == 0x1B { 1 } else { 0 };
                    if (0x01..0x20).contains(&b) && b != 0x1B {
                        out.push(b);
                    }
                }
            }
            3 => {
                // String sequence: consume until BEL or ESC -- but not for
                // ever.  This mode is only reached by an `Ascii` client now,
                // and it had no bound at all: an unterminated `ESC ]`, or the
                // stray `1B 5D` this function's own header notes turns up
                // about once per 64 KB of binary, silenced the rest of that
                // session.  `crate::petscii` grew the same guard first and
                // this copy was missed, which is the whole argument for one
                // parser rather than two -- kept apart here only because the
                // `Ansi` mode's held-title state has no counterpart there.
                st.swallowed = st.swallowed.saturating_add(1);
                if b == 0x07 {
                    st.state = 0;
                    st.swallowed = 0;
                } else if b == 0x1B {
                    st.state = 4;
                } else if st.swallowed >= crate::petscii::STRING_SEQ_CAP {
                    st.state = 0;
                    st.swallowed = 0;
                }
            }
            4 => {
                // ESC inside string: '\' = ST (end), else resume string
                if b == b'\\' {
                    st.state = 0;
                    st.swallowed = 0;
                } else {
                    st.state = 3;
                }
            }
            5 => {
                // Weighing a candidate title.  Everything here is held, and
                // every exit that is not a completed title releases it.
                if b == 0x07 {
                    if is_title(&st.held) {
                        st.held.clear(); // a title: the one thing we drop
                    } else {
                        release(st, out);
                        out.push(b);
                    }
                    st.state = 0;
                } else if b == 0x1B {
                    st.state = 6;
                } else if !(0x20..=0x7E).contains(&b) || st.held.len() >= OSC_TITLE_MAX {
                    // A control byte, a high byte, or too long to be a title:
                    // this is data that merely began like one.  ESC cannot
                    // reach here -- it is the terminator check just above.
                    release(st, out);
                    out.push(b);
                    st.state = 0;
                } else {
                    st.held.push(b);
                }
            }
            _ => {
                // ESC while weighing: `ESC \` is ST, the other terminator.
                if b == b'\\' {
                    if is_title(&st.held) {
                        st.held.clear();
                    } else {
                        release(st, out);
                        out.extend_from_slice(&[0x1B, b'\\']);
                    }
                    st.state = 0;
                } else if b == b']' {
                    // The candidate is over, and the ESC we were weighing
                    // belongs to the *next* one: this is `ESC ]` starting
                    // again.  Releasing it as text instead would print the
                    // very title this filter exists to drop, whenever an
                    // unterminated OSC is followed straight by a real one.
                    release(st, out);
                    st.held.extend_from_slice(&[0x1B, b']']);
                    st.state = 5;
                } else {
                    // Not a terminator, so the candidate is over.  Release it
                    // with its ESC, then read this byte from the top.
                    release(st, out);
                    out.push(0x1B);
                    if b == 0x1B {
                        st.state = 1;
                    } else {
                        out.push(b);
                        st.state = 0;
                    }
                }
            }
        }
    }
}

/// Per-option Q-method state — full RFC 1143 six-state variant.
///
/// Each option tracks two independent state machines: one for our side
/// (what we've declared via WILL/WONT) and one for the peer's side (what
/// they've declared via WILL/WONT).
///
/// The "Opposite" variants handle the race where we change our mind
/// about an option while a prior request is still in flight.  Example:
/// we send `WILL TTYPE` (entering WantYes), then before the peer's reply
/// arrives we decide we no longer want TTYPE, so we send `WONT TTYPE`
/// — we cannot simply go to WantNo because our WILL is still on the wire
/// and the peer will eventually respond to it.  Instead we enter
/// `WantYesOpposite`, meaning "we're still waiting for the WILL reply,
/// but our current intent is Off."  When the peer finally replies, the
/// state machine resolves cleanly.
///
/// See RFC 1143 §7 for the full transition table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::telnet) enum OptState {
    /// Option is off and no negotiation is in flight.
    No,
    /// Option is on.
    Yes,
    /// We have asked to enable the option; awaiting peer's reply.
    WantYes,
    /// Same as WantYes, but since sending the request we've changed our
    /// mind and now want the option off.  On the peer's reply we will
    /// send the opposite verb.
    WantYesOpposite,
    /// We have asked to disable the option; awaiting peer's reply.
    WantNo,
    /// Same as WantNo, but since sending the request we've changed our
    /// mind and now want the option on.  On the peer's reply we will
    /// send the opposite verb.
    WantNoOpposite,
}

/// Telnet-client IAC parser + Q-method state machine for the outgoing
/// gateway.  Handles the remote→local direction: parses IAC, unescapes
/// `IAC IAC` to a single data byte, consumes 2-byte commands, and
/// performs option negotiation.
///
/// Negotiation policy:
///
/// - **ECHO** (RFC 857) — always cooperative: peer's `WILL ECHO` is
///   accepted with `DO ECHO`.  Raw-TCP services never send WILL ECHO so
///   this is always safe.
/// - **TTYPE** (RFC 1091) and **NAWS** (RFC 1073) — cooperative only
///   when `cooperate == true`.  Gated because cooperation implies
///   proactive `WILL TTYPE` / `WILL NAWS` at connect, which raw-TCP
///   services would see as garbage.
/// - **BINARY** (RFC 856) — asked for (`ask_binary`) once the peer is known
///   to speak telnet: at connect when `cooperate` is on, else as soon as
///   the peer sends a negotiation of its own, which a raw-TCP service never
///   does.  The peer's side (`DO BINARY`, its downloads to us) always; our
///   side (`WILL BINARY`) only for a caller whose bytes are raw -- SSH or
///   serial (`binary_ours`).  A raw caller's bare CR and an upload's `0D 00`
///   are then what the protocol says they are, where on an NVT link a CR
///   must be followed by LF or NUL.  A telnet caller's side stays NVT, as
///   it always was: its own client keeps that rule, and most never ask our
///   server for BINARY.  **No byte is ever rewritten** -- a peer that
///   refuses gets the bytes as before.  Adding or stripping NULs was tried
///   and reviewed out: a telnet caller's XMODEM upload lost every byte after
///   a CR, and a server that refuses BINARY yet sends raw data lost its
///   `0D 00`s, both identically on every retry.
/// - **Everything else** — refused: `WILL → DONT`, `DO → WONT`.
///
/// The parser never initiates a TTYPE/NAWS request from the peer side;
/// we don't care about the server's own terminal type or window size.
pub(in crate::telnet) struct GatewayTelnetIac {
    pub(in crate::telnet) state: GatewayIacState,
    /// Cooperate on TTYPE / NAWS (from the config toggle).
    pub(in crate::telnet) cooperate: bool,
    /// Terminal name reported in `SB TTYPE IS`.  Chosen to match the
    /// local user's detected terminal type.
    pub(in crate::telnet) terminal_name: String,
    /// Width to report in `SB NAWS`.
    pub(in crate::telnet) window_cols: u16,
    /// Height to report in `SB NAWS`.
    pub(in crate::telnet) window_rows: u16,
    /// Per-option state: what we've said about our own side.
    pub(in crate::telnet) us_state: Box<[OptState; 256]>,
    /// Per-option state: what the peer has said about their side.
    pub(in crate::telnet) him_state: Box<[OptState; 256]>,
    /// Whether we've already sent a `DONT <opt>` refusal for this option.
    /// Cleared when the peer finally sends `WONT <opt>` to ack the refusal.
    /// Prevents a chattery peer from getting repeated DONTs for the same
    /// unwanted WILL.
    pub(in crate::telnet) sent_dont: Box<[bool; 256]>,
    /// Whether we've already sent a `WONT <opt>` refusal.  Cleared when the
    /// peer sends `DONT <opt>` to ack.
    pub(in crate::telnet) sent_wont: Box<[bool; 256]>,
    /// Subnegotiation buffer.  `sb_option` is set when we enter the SB
    /// body (just after `IAC SB <opt>`); `sb_body` accumulates bytes
    /// with `IAC IAC` already unescaped to single 0xFF.
    pub(in crate::telnet) sb_option: u8,
    pub(in crate::telnet) sb_body: Vec<u8>,
    /// The peer speaks telnet: we offered options (`cooperate`), or it has
    /// sent a negotiation.  Until then nothing is asked and no NVT rule is
    /// applied -- the far end may be a raw-TCP service.
    pub(in crate::telnet) telnet_peer: bool,
    /// `ask_binary` has run.
    binary_asked: bool,
    /// Our side may be binary: the caller's bytes are raw (SSH, serial).
    binary_ours: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(in crate::telnet) enum GatewayIacState {
    /// Either a plain data byte or the start of a new IAC sequence.
    Normal,
    /// Previous byte was IAC; waiting for the command byte.
    SawIac,
    /// Previous bytes were IAC + WILL/WONT/DO/DONT; waiting for the option.
    SawVerb(u8),
    /// Just saw `IAC SB`; the next byte is the option code.
    SawSbOption,
    /// Inside an SB subnegotiation body; scanning for IAC SE.
    InSb,
    /// Inside an SB body, just saw an IAC; next byte decides whether it was
    /// IAC SE (end of SB) or IAC IAC (escaped data byte, stay in SB).
    InSbIac,
}

impl GatewayTelnetIac {
    /// Build a fresh parser.  Returns `(parser, initial_offers)` — any
    /// bytes that must be written to the remote before we start reading,
    /// to advertise our cooperative options.  Empty when `cooperate` is
    /// off (reactive-only mode).
    pub(in crate::telnet) fn new(
        cooperate: bool,
        terminal_name: String,
        window_cols: u16,
        window_rows: u16,
        binary_ours: bool,
    ) -> (Self, Vec<u8>) {
        let mut parser = Self {
            state: GatewayIacState::Normal,
            cooperate,
            terminal_name,
            window_cols,
            window_rows,
            us_state: Box::new([OptState::No; 256]),
            him_state: Box::new([OptState::No; 256]),
            sent_dont: Box::new([false; 256]),
            sent_wont: Box::new([false; 256]),
            sb_option: 0,
            sb_body: Vec::new(),
            telnet_peer: cooperate,
            binary_asked: false,
            binary_ours,
        };
        let mut initial = Vec::new();
        if cooperate {
            // Proactively offer WILL TTYPE and WILL NAWS; proactively
            // request DO ECHO so we don't need to wait for the peer to
            // offer echo (some BBSes wait for the client to ask first).
            // Set the matching WantYes states so peer acks are recognised.
            parser.us_state[OPT_TTYPE as usize] = OptState::WantYes;
            parser.us_state[OPT_NAWS as usize] = OptState::WantYes;
            parser.him_state[OPT_ECHO as usize] = OptState::WantYes;
            initial.extend_from_slice(&[IAC, WILL, OPT_TTYPE]);
            initial.extend_from_slice(&[IAC, WILL, OPT_NAWS]);
            initial.extend_from_slice(&[IAC, DO, OPT_ECHO]);
            parser.ask_binary(&mut initial);
        }
        (parser, initial)
    }

    /// Ask for BINARY, once, if the peer speaks telnet -- its side always,
    /// ours when `binary_ours` (see the type comment).  Called at connect and
    /// after every read from the peer.
    pub(in crate::telnet) fn ask_binary(&mut self, replies: &mut Vec<u8>) {
        if !self.telnet_peer || self.binary_asked {
            return;
        }
        self.binary_asked = true;
        if self.binary_ours {
            self.request_local_enable(OPT_BINARY, replies);
        }
        let idx = OPT_BINARY as usize;
        if self.him_state[idx] == OptState::No {
            self.him_state[idx] = OptState::WantYes;
            self.sent_dont[idx] = false;
            replies.extend_from_slice(&[IAC, DO, OPT_BINARY]);
        }
    }

    /// The caller turned BINARY on (or off) mid-bridge, so its bytes are raw
    /// (or NVT text) from now on: our side follows.  Asked of the peer at once
    /// if the connect-time ask has already gone; else `ask_binary` includes
    /// our side, or not, when it goes.
    pub(in crate::telnet) fn caller_binary(&mut self, on: bool, replies: &mut Vec<u8>) {
        self.binary_ours = on;
        if self.telnet_peer && self.binary_asked {
            if on {
                self.request_local_enable(OPT_BINARY, replies);
            } else {
                self.request_local_disable(OPT_BINARY, replies);
            }
        }
    }

    /// Whether what we send the peer is binary (RFC 856 agreed our way).
    pub(in crate::telnet) fn sends_binary(&self) -> bool {
        self.us_state[OPT_BINARY as usize] == OptState::Yes
    }

    /// True if we should answer the peer's `WILL <opt>` with `DO <opt>`.
    pub(in crate::telnet) fn cooperate_with_his_will(&self, opt: u8) -> bool {
        // ECHO from the server is always welcome — it means "I'll echo
        // your input," which for a retro user is what makes typing
        // visible.  BINARY too (see the type comment).  Everything else
        // (WILL TTYPE / WILL NAWS from the server is unusual) we decline.
        opt == OPT_ECHO || opt == OPT_BINARY
    }

    /// True if we should answer the peer's `DO <opt>` with `WILL <opt>`.
    pub(in crate::telnet) fn cooperate_with_his_do(&self, opt: u8) -> bool {
        (opt == OPT_BINARY && self.binary_ours) || (self.cooperate && (opt == OPT_TTYPE || opt == OPT_NAWS))
    }

    pub(in crate::telnet) fn feed(&mut self, byte: u8, data: &mut Vec<u8>, replies: &mut Vec<u8>) {
        match self.state {
            GatewayIacState::Normal => {
                if byte == IAC {
                    self.state = GatewayIacState::SawIac;
                } else {
                    data.push(byte);
                }
            }
            GatewayIacState::SawIac => {
                match byte {
                    IAC => {
                        data.push(IAC);
                        self.state = GatewayIacState::Normal;
                    }
                    SB => {
                        self.telnet_peer = true;
                        self.state = GatewayIacState::SawSbOption;
                    }
                    WILL | WONT | DO | DONT => {
                        self.telnet_peer = true;
                        self.state = GatewayIacState::SawVerb(byte);
                    }
                    _ => {
                        // 2-byte command (NOP, DM, BRK, IP, AO, AYT, EC,
                        // EL, GA, SE-out-of-context) — consumed.
                        self.state = GatewayIacState::Normal;
                    }
                }
            }
            GatewayIacState::SawVerb(verb) => {
                let opt = byte;
                match verb {
                    WILL => self.handle_recv_will(opt, replies),
                    WONT => self.handle_recv_wont(opt, replies),
                    DO => self.handle_recv_do(opt, replies),
                    DONT => self.handle_recv_dont(opt, replies),
                    _ => {}
                }
                self.state = GatewayIacState::Normal;
            }
            GatewayIacState::SawSbOption => {
                self.sb_option = byte;
                self.sb_body.clear();
                self.state = GatewayIacState::InSb;
            }
            GatewayIacState::InSb => {
                if byte == IAC {
                    self.state = GatewayIacState::InSbIac;
                } else if self.sb_body.len() < MAX_SB_BODY_BYTES {
                    self.sb_body.push(byte);
                }
                // Bytes beyond MAX_SB_BODY_BYTES are dropped; we stay in
                // InSb so an eventual IAC SE still terminates the SB.
            }
            GatewayIacState::InSbIac => {
                match byte {
                    SE => {
                        self.process_subneg(replies);
                        self.state = GatewayIacState::Normal;
                    }
                    IAC => {
                        // Escaped IAC inside SB — keep as single 0xFF
                        // (subject to the body-size cap).
                        if self.sb_body.len() < MAX_SB_BODY_BYTES {
                            self.sb_body.push(IAC);
                        }
                        self.state = GatewayIacState::InSb;
                    }
                    _ => {
                        // Malformed; resume scanning for IAC SE.
                        self.state = GatewayIacState::InSb;
                    }
                }
            }
        }
    }

    // ─── Q-method handlers (his side) ─────────────────────

    pub(in crate::telnet) fn handle_recv_will(&mut self, opt: u8, replies: &mut Vec<u8>) {
        let idx = opt as usize;
        match self.him_state[idx] {
            OptState::No => {
                if self.cooperate_with_his_will(opt) {
                    self.him_state[idx] = OptState::Yes;
                    self.sent_dont[idx] = false; // contradicts any prior refusal
                    replies.extend_from_slice(&[IAC, DO, opt]);
                } else if !self.sent_dont[idx] {
                    // Refuse, but only once per cycle.  Q-method keeps
                    // him at No because we do not want it on.
                    self.sent_dont[idx] = true;
                    replies.extend_from_slice(&[IAC, DONT, opt]);
                }
            }
            OptState::Yes => {
                // Already on — spec says ignore.
            }
            OptState::WantYes => {
                // Peer acks our DO.
                self.him_state[idx] = OptState::Yes;
            }
            OptState::WantYesOpposite => {
                // Peer acked our original DO, but we've since changed to
                // wanting No; send DONT and enter WantNo.  Mark the
                // refusal so a misbehaving peer that re-sends WILL from
                // the subsequent WantNo state doesn't get a duplicate.
                self.him_state[idx] = OptState::WantNo;
                self.sent_dont[idx] = true;
                replies.extend_from_slice(&[IAC, DONT, opt]);
            }
            OptState::WantNo => {
                // Error: peer sent WILL in response to our DONT.  Log
                // by dropping back to No and, if we haven't already,
                // refuse again.
                self.him_state[idx] = OptState::No;
                if !self.sent_dont[idx] {
                    self.sent_dont[idx] = true;
                    replies.extend_from_slice(&[IAC, DONT, opt]);
                }
            }
            OptState::WantNoOpposite => {
                // Error but harmless: we wanted Yes again anyway.  The
                // stale DONT we sent on the way in is now contradicted
                // by our accepting Yes — clear the refusal flag.
                self.him_state[idx] = OptState::Yes;
                self.sent_dont[idx] = false;
            }
        }
    }

    pub(in crate::telnet) fn handle_recv_wont(&mut self, opt: u8, replies: &mut Vec<u8>) {
        let idx = opt as usize;
        // Peer is acking our refusal or withdrawing — reset refusal-sent
        // so a future fresh cycle can issue a DONT again.
        self.sent_dont[idx] = false;
        match self.him_state[idx] {
            OptState::No => {
                // Already off — ignore.
            }
            OptState::Yes => {
                self.him_state[idx] = OptState::No;
                replies.extend_from_slice(&[IAC, DONT, opt]);
            }
            OptState::WantNo => {
                self.him_state[idx] = OptState::No;
            }
            OptState::WantNoOpposite => {
                // Peer confirmed our DONT, but we changed to WantYes;
                // send a fresh DO.
                self.him_state[idx] = OptState::WantYes;
                self.sent_dont[idx] = false;
                replies.extend_from_slice(&[IAC, DO, opt]);
            }
            OptState::WantYes => {
                // Peer refused our DO.
                self.him_state[idx] = OptState::No;
            }
            OptState::WantYesOpposite => {
                // Peer refused our DO, but we already swung back to No,
                // so we're exactly where we wanted.
                self.him_state[idx] = OptState::No;
            }
        }
    }

    pub(in crate::telnet) fn handle_recv_do(&mut self, opt: u8, replies: &mut Vec<u8>) {
        let idx = opt as usize;
        match self.us_state[idx] {
            OptState::No => {
                if self.cooperate_with_his_do(opt) {
                    self.us_state[idx] = OptState::Yes;
                    self.sent_wont[idx] = false; // contradicts any prior refusal
                    replies.extend_from_slice(&[IAC, WILL, opt]);
                    if opt == OPT_NAWS {
                        self.emit_naws_sb(replies);
                    }
                } else if !self.sent_wont[idx] {
                    self.sent_wont[idx] = true;
                    replies.extend_from_slice(&[IAC, WONT, opt]);
                }
            }
            OptState::Yes => {
                // Already on — ignore.
            }
            OptState::WantYes => {
                self.us_state[idx] = OptState::Yes;
                if opt == OPT_NAWS {
                    self.emit_naws_sb(replies);
                }
            }
            OptState::WantYesOpposite => {
                // Peer acked our WILL but we want No; send WONT.  Mark
                // the refusal so a misbehaving peer that re-sends DO
                // from the subsequent WantNo state doesn't get a dup.
                self.us_state[idx] = OptState::WantNo;
                self.sent_wont[idx] = true;
                replies.extend_from_slice(&[IAC, WONT, opt]);
            }
            OptState::WantNo => {
                // Error: peer DO after our WONT.  Bounce to No.
                self.us_state[idx] = OptState::No;
                if !self.sent_wont[idx] {
                    self.sent_wont[idx] = true;
                    replies.extend_from_slice(&[IAC, WONT, opt]);
                }
            }
            OptState::WantNoOpposite => {
                // Error but harmless — we wanted Yes.  The stale WONT
                // we sent on the way in is contradicted by accepting
                // Yes; clear the refusal flag.
                self.us_state[idx] = OptState::Yes;
                self.sent_wont[idx] = false;
                if opt == OPT_NAWS {
                    self.emit_naws_sb(replies);
                }
            }
        }
    }

    pub(in crate::telnet) fn handle_recv_dont(&mut self, opt: u8, replies: &mut Vec<u8>) {
        let idx = opt as usize;
        self.sent_wont[idx] = false;
        match self.us_state[idx] {
            OptState::No => {
                // Already off.
            }
            OptState::Yes => {
                self.us_state[idx] = OptState::No;
                replies.extend_from_slice(&[IAC, WONT, opt]);
            }
            OptState::WantNo => {
                self.us_state[idx] = OptState::No;
            }
            OptState::WantNoOpposite => {
                // Peer confirmed DONT, but we changed to WantYes — send WILL.
                self.us_state[idx] = OptState::WantYes;
                self.sent_wont[idx] = false;
                replies.extend_from_slice(&[IAC, WILL, opt]);
            }
            OptState::WantYes => {
                // Peer refused our WILL.
                self.us_state[idx] = OptState::No;
            }
            OptState::WantYesOpposite => {
                // Peer refused our WILL, and we already swung back to No —
                // exactly where we wanted.
                self.us_state[idx] = OptState::No;
            }
        }
    }

    // ─── Active-change helpers (for mind-changes mid-flight) ──

    /// Ask for our side of `opt` to be enabled (send `WILL`).  Advances
    /// the Q-method state for `us_state[opt]` per RFC 1143 §7.
    ///
    /// Used by `ask_binary`.
    pub(in crate::telnet) fn request_local_enable(&mut self, opt: u8, replies: &mut Vec<u8>) {
        let idx = opt as usize;
        match self.us_state[idx] {
            OptState::No => {
                self.us_state[idx] = OptState::WantYes;
                self.sent_wont[idx] = false; // contradicts any prior refusal
                replies.extend_from_slice(&[IAC, WILL, opt]);
            }
            OptState::Yes => {} // already on
            OptState::WantNo => {
                // Changed mind mid-flight.
                self.us_state[idx] = OptState::WantNoOpposite;
            }
            OptState::WantNoOpposite => {} // already queued to enable
            OptState::WantYes => {}
            OptState::WantYesOpposite => {
                // Reverting to original intent.
                self.us_state[idx] = OptState::WantYes;
            }
        }
    }

    /// Ask for our side of `opt` to be disabled (send `WONT`).
    #[allow(dead_code)]
    pub(in crate::telnet) fn request_local_disable(&mut self, opt: u8, replies: &mut Vec<u8>) {
        let idx = opt as usize;
        match self.us_state[idx] {
            OptState::Yes => {
                self.us_state[idx] = OptState::WantNo;
                replies.extend_from_slice(&[IAC, WONT, opt]);
            }
            OptState::No => {} // already off
            OptState::WantYes => {
                self.us_state[idx] = OptState::WantYesOpposite;
            }
            OptState::WantYesOpposite => {}
            OptState::WantNo => {}
            OptState::WantNoOpposite => {
                self.us_state[idx] = OptState::WantNo;
            }
        }
    }

    // ─── Subnegotiation ───────────────────────────────────

    pub(in crate::telnet) fn process_subneg(&mut self, replies: &mut Vec<u8>) {
        if self.sb_option == OPT_TTYPE
            && self.us_state[OPT_TTYPE as usize] == OptState::Yes
            && self.sb_body.first().copied() == Some(TTYPE_SEND)
        {
            // Respond with our terminal name.  Any 0xFF in the name
            // (shouldn't happen for our controlled values) would need
            // IAC-doubling; we check explicitly.
            let mut body = vec![IAC, SB, OPT_TTYPE, TTYPE_IS];
            for &b in self.terminal_name.as_bytes() {
                if b == IAC {
                    body.push(IAC);
                }
                body.push(b);
            }
            body.extend_from_slice(&[IAC, SE]);
            replies.extend_from_slice(&body);
        }
        // All other SB bodies are informational only — we silently drop.
    }

    /// Record an updated window size from the local user and, if NAWS is
    /// currently enabled on our side, emit an `IAC SB NAWS <w><h> IAC SE`
    /// update to the remote.  Called from the gateway loop when the user
    /// resizes their terminal mid-session.
    pub(in crate::telnet) fn send_naws_update(&mut self, cols: u16, rows: u16, replies: &mut Vec<u8>) {
        self.window_cols = cols;
        self.window_rows = rows;
        if self.us_state[OPT_NAWS as usize] == OptState::Yes {
            self.emit_naws_sb(replies);
        }
    }

    pub(in crate::telnet) fn emit_naws_sb(&self, replies: &mut Vec<u8>) {
        // `IAC SB NAWS <w16_BE> <h16_BE> IAC SE`, with any byte equal to
        // IAC doubled per RFC 854.
        let w = self.window_cols.to_be_bytes();
        let h = self.window_rows.to_be_bytes();
        let size_bytes = [w[0], w[1], h[0], h[1]];
        let mut body = vec![IAC, SB, OPT_NAWS];
        for &b in &size_bytes {
            if b == IAC {
                body.push(IAC);
            }
            body.push(b);
        }
        body.extend_from_slice(&[IAC, SE]);
        replies.extend_from_slice(&body);
    }
}

/// Default terminal name reported via `SB TTYPE IS`.  Chosen to be
/// informative to modern BBSes and still truthful.
pub(in crate::telnet) fn gateway_terminal_name(tt: TerminalType) -> &'static str {
    match tt {
        TerminalType::Petscii => "PETSCII",
        TerminalType::Ansi => "ANSI",
        TerminalType::Ascii => "DUMB",
    }
}

/// Default window dimensions to report via `SB NAWS` when the local
/// client hasn't supplied any via its own NAWS.
pub(in crate::telnet) fn gateway_default_window(tt: TerminalType) -> (u16, u16) {
    match tt {
        TerminalType::Petscii => (PETSCII_WIDTH as u16, 25),
        TerminalType::Ansi | TerminalType::Ascii => (80, 24),
    }
}

/// The terminal geometry a gateway session reports to the remote host —
/// the SSH gateway's PTY request and the Telnet Gateway's NAWS both ask
/// this, so the two can't drift apart.
///
/// Precedence, applied to each dimension independently:
///   1. the operator's `gateway_term_width` / `gateway_term_height`, when
///      non-zero;
///   2. what the local client negotiated via its own NAWS;
///   3. the per-terminal-type default (`gateway_default_window`).
///
/// Each dimension resolves on its own so pinning just the width — the
/// common case, a 40-column C64 — leaves the row count automatic.
///
/// The override exists because terminal *type* does not determine terminal
/// *width*: a C64 in CCGMS ASCII mode reports backspace as `0x08` and is
/// detected as ANSI, which would otherwise claim 80 columns for a
/// 40-column screen, and CCGMS's soft 80-column mode is the same mistake
/// in reverse under PETSCII.  Retro clients arrive through WiFi modems and
/// tcpser, which never send NAWS on the C64's behalf, so the operator is
/// the only source of truth.  `0` means auto and must stay reachable —
/// neither value is floored to 1 anywhere.
pub(in crate::telnet) fn gateway_window(
    tt: TerminalType,
    client: (Option<u16>, Option<u16>),
    override_cols: u16,
    override_rows: u16,
) -> (u16, u16) {
    let (default_cols, default_rows) = gateway_default_window(tt);
    let pick = |ovr: u16, negotiated: Option<u16>, fallback: u16| {
        if ovr > 0 { ovr } else { negotiated.unwrap_or(fallback) }
    };
    (
        pick(override_cols, client.0, default_cols),
        pick(override_rows, client.1, default_rows),
    )
}

/// Which of `gateway_window`'s three inputs decided ONE dimension — the label
/// the `[gw-diag]` block prints, since "the remote was told the wrong width" is
/// invisible without it.
///
/// Deliberately adjacent to the `pick` above rather than re-derived at the log
/// site: it is the same precedence expressed a second way, and a precedence
/// change has to be able to see both.  The test named
/// `gateway_window_source_agrees_with_the_resolver` pins that they never
/// disagree.
pub(in crate::telnet) fn gateway_window_source(ovr: u16, negotiated: Option<u16>) -> &'static str {
    if ovr > 0 {
        "config override"
    } else if negotiated.is_some() {
        "client NAWS"
    } else {
        "terminal-type default"
    }
}

/// Whether this keystroke counts toward the double press that leaves a
/// gateway session.
///
/// Deliberately **not** `is_esc_key`, and the difference is the fix.
/// `is_esc_key` accepts both 0x1B and, on a Commodore, the back-arrow 0x5F --
/// right for a prompt, where either key should cancel.  Inside a live bridge
/// it is wrong, because it made both count toward the leave pair, and a C64
/// *can* send a real ESC: measured on Ricky's machine 2026-09-05, CTRL+: emits
/// 0x1B and reaches the remote untouched.  So pressing ESC twice at a remote's
/// prompt -- idiomatic in vi, and in half the BBS menus in existence -- dropped
/// the connection instead of reaching the host.
///
/// The screens only ever promise the back-arrow to a PETSCII caller ("press
/// <- twice quickly to disconnect"), so honouring that key alone is both
/// safer and what was advertised.
pub(in crate::telnet) fn is_gateway_leave_key(byte: u8, petscii: bool) -> bool {
    if petscii { byte == 0x5F } else { byte == 0x1B }
}

/// One client keystroke, as the bytes the remote end should receive.
///
/// Three rules, which used to be two lines copied at three call sites:
///
/// * A Commodore's **cursor keys** become ANSI sequences (they are single
///   PETSCII control bytes no ASCII host understands, and CRSR DOWN, 0x11, is
///   XON to one with software flow control), and its
///   **back-arrow becomes ESC** -- the key a C64 user calls ESC used to reach
///   the remote as an underscore.  Both rules, and why, live in
///   `crate::petscii::key_to_ansi_host`, which the modem's `AT+PETSCII=1`
///   path calls too.  The leave pair is unaffected: the call site weighs the
///   key *before* this runs, so two quick back-arrows still disconnect and a
///   single one is forwarded.
/// * PETSCII letters are case-swapped into ASCII.
/// * An unusual erase byte (a C64's 0x14) becomes ASCII DEL, so editors that
///   expect 0x7F see what they expect.
///
/// The mode is the whole terminal-and-policy question in one value, and is
/// deliberately not a `petscii` bool beside a `translate` one -- see
/// `GatewayFilter`, whose own comment records why two bools next to each other
/// is how a call site silently says the opposite of what it means.  Under
/// `Raw` the far end understands Commodores, so **nothing** here applies: it
/// wants the erase byte that identifies the C64, the back-arrow as its own
/// ESC, and the cursor keys as PETSCII.
pub(in crate::telnet) fn gateway_input_for_remote(
    byte: u8,
    mode: GatewayFilter,
    erase_char: u8,
    out: &mut Vec<u8>,
) {
    if mode == GatewayFilter::Raw {
        out.push(byte);
        return;
    }
    let petscii = mode == GatewayFilter::Petscii;
    if petscii {
        if let Some(seq) = crate::petscii::key_to_ansi_host(byte) {
            out.extend_from_slice(seq);
            return;
        }
    }
    let b = if petscii { petscii_to_ascii_byte(byte) } else { byte };
    out.push(if b == erase_char && erase_char != 0x7F { 0x7F } else { b });
}

/// The NVT CR rule (RFC 854) for a raw caller's bytes (SSH, serial, or telnet
/// with BINARY agreed), when the
/// operator turns on `telnet_gateway_cr_nul`: a CR must be followed by LF or
/// NUL, so a CR followed by anything else -- or by nothing -- gets a NUL.
/// A CR already followed by LF or NUL is left alone: stuffing it would turn a
/// CR LF Enter into CR NUL LF, two keys to the server (found in review).
///
/// CR and the byte after it arrive as separate events, so the decision waits
/// for that byte, at most `GW_CR_NUL_WAIT`; the bridge's timer branch then
/// sends the NUL (`due`).  Off by default because it adds a byte: a server
/// that negotiates but does not take the NUL off would find it in uploads.
pub(in crate::telnet) struct CrNul {
    /// A CR has gone out and its NUL is undecided; when to send it anyway.
    pending: Option<tokio::time::Instant>,
}

/// See `CrNul`.  Longer than a byte at 300 baud (33 ms), so a CR LF coming
/// down a slow serial line is still seen as one; short enough not to delay
/// an Enter noticeably.
pub(in crate::telnet) const GW_CR_NUL_WAIT: std::time::Duration =
    std::time::Duration::from_millis(50);

impl CrNul {
    pub(in crate::telnet) fn new() -> Self {
        Self { pending: None }
    }

    /// `keys` as they go to the remote, the NUL rule applied.
    pub(in crate::telnet) fn encode(&mut self, keys: &[u8], now: tokio::time::Instant, out: &mut Vec<u8>) {
        for &k in keys {
            if self.pending.take().is_some() && k != b'\n' && k != 0 {
                out.push(0);
            }
            out.push(k);
            if k == b'\r' {
                self.pending = Some(now + GW_CR_NUL_WAIT);
            }
        }
    }

    /// When an undecided CR gets its NUL anyway.
    pub(in crate::telnet) fn deadline(&self) -> Option<tokio::time::Instant> {
        self.pending
    }

    /// The timer ran out: the NUL, now.
    pub(in crate::telnet) fn due(&mut self, out: &mut Vec<u8>) {
        if self.pending.take().is_some() {
            out.push(0);
        }
    }

    /// The rule stopped applying (BINARY agreed): nothing is owed.
    pub(in crate::telnet) fn cancel(&mut self) {
        self.pending = None;
    }
}

/// Normalize a client input byte for SSH gateway forwarding.
///
/// NVT telnet clients send CR+LF or CR+NUL for Enter; SSH expects bare CR.
/// Only for such a caller: one whose bytes are raw (SSH, serial, BINARY)
/// sends a bare CR already, and its `0D 0A` is data (see `fold_cr`).
/// Returns `Some(byte)` if the byte should be forwarded, `None` to suppress.
pub(in crate::telnet) fn normalize_gateway_input(b: u8, last_cr: &mut bool) -> Option<u8> {
    if (b == b'\n' || b == 0x00) && *last_cr {
        *last_cr = false;
        return None;
    }
    *last_cr = b == b'\r';
    Some(b)
}

/// SSH client handler for the gateway feature. Captures the server's host key
/// so it can be verified against the known-hosts file after connection.
struct GatewayHandler {
    server_key: Arc<std::sync::Mutex<Option<russh::keys::PublicKey>>>,
}

impl russh::client::Handler for GatewayHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // `None` for a certificate, which the "Could not verify server host
        // key" arm below then refuses -- see `telnet::pinnable_host_key`.
        if let Ok(mut key) = self.server_key.lock() {
            *key = crate::telnet::pinnable_host_key(server_public_key);
        }
        Ok(true)
    }
}

/// A Serial Gateway pick: either a local port (A/B) or a registered
/// remote console port on a slave (§9 #12), keyed by the slave's IP and
/// port label.
pub(in crate::telnet) enum GatewayPick {
    Local(crate::config::SerialPortId),
    Remote { ip: IpAddr, label: String },
}

/// Max remote (slave) ports shown in the Serial Gateway picker.  §9 #12
/// allows "paging OR a cap"; a cap (like `SERVER_ADDR_DISPLAY_CAP`) keeps
/// the picker inside the 22-row PETSCII budget without paging state.
/// Five, not six: with both local ports, peer dial and the local-echo tip
/// line, six made the worst case 23 rows.
pub(in crate::telnet) const REMOTE_PORT_DISPLAY_CAP: usize = 5;

impl TelnetSession {
    // ─── SSH GATEWAY ────────────────────────────────────────

    /// Gateway timeout for SSH connection attempts.
    pub(in crate::telnet) const GATEWAY_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

    /// How long a remote may take over the login.  Nothing else ends one that
    /// hangs there: the keepalive starts after the login, and the caller is not
    /// read meanwhile.  As long as OpenSSH's own `LoginGraceTime`.
    const GATEWAY_LOGIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

    /// Which filter this session's terminal and the operator's setting choose.
    ///
    /// One function so the two network gateways cannot disagree, and so a
    /// third would have to opt out rather than forget.  The Serial Gateway
    /// deliberately does **not** call this: its far end is a local serial
    /// device, never a board that could recognise a Commodore, and it once
    /// did call it -- see `run_serial_console_loop` for what that cost.
    fn gateway_filter(&self) -> GatewayFilter {
        match self.terminal_type {
            TerminalType::Petscii => {
                if self.gateway_translates_petscii() {
                    GatewayFilter::Petscii
                } else {
                    GatewayFilter::Raw
                }
            }
            TerminalType::Ascii => GatewayFilter::Ascii,
            _ => GatewayFilter::Ansi,
        }
    }

    /// Whether a gateway hop should translate for this Commodore.
    ///
    /// **The port answers first.**  The setting describes the machine plugged
    /// into a wire, so it belongs beside `AT+PETSCII` on that port's own
    /// screen -- which is also what makes it reachable from the machine
    /// itself rather than only from a web page the operator may be nowhere
    /// near.  `default`, and any session with **no port at all**, fall back to
    /// the server-wide key: a C64 on a WiFi modem reaches us over telnet, so
    /// there is no port whose setting could speak for it, and without the
    /// fallback that client would have no way to express this.
    fn gateway_translates_petscii(&self) -> bool {
        let cfg = config::get_config();
        match self.serial_port_id {
            Some(id) => crate::serial::resolve_gw_petscii(
                &cfg.port(id).gateway_petscii,
                cfg.gateway_petscii_translate,
            ),
            None => cfg.gateway_petscii_translate,
        }
    }

    /// The line telling a Commodore how to send a real ESC to the remote.
    ///
    /// Shown on PETSCII only, because it is the one terminal whose ESC key is
    /// not marked ESC.  Measured on Ricky's C64 on 2026-09-05: CCGMS emits
    /// 0x1B for CTRL+: and the gateway forwards it untouched, while the
    /// back-arrow -- which the line above this one names as the way *out* --
    /// then reached the remote as an underscore.  Neither was stated on any
    /// surface, which is most of why "my ESC key does not work" was reported
    /// as a fault rather than as a missing instruction.  A single back-arrow
    /// now reaches the remote as ESC too (`key_to_ansi_host`).
    ///
    /// Kept to 33 columns so it fits a 40-column screen with its colour codes,
    /// which cost bytes but no columns.
    async fn send_gateway_esc_hint(&mut self) -> Result<(), std::io::Error> {
        // Gated on the resolved mode, not merely on the terminal: under
        // `Raw` a single back-arrow is forwarded as 0x5F, so the line would be
        // claiming a translation that is not happening.  A Commodore-aware far
        // end reads 0x5F as ESC itself, but that is its doing and not ours,
        // and a banner must not take credit for it.
        if self.gateway_filter() == GatewayFilter::Petscii {
            self.send_line(&format!(
                "  One {}, or {}, sends ESC.",
                self.cyan("<-"),
                self.cyan("CTRL+:")
            ))
            .await?;
        }
        Ok(())
    }

    /// Prompt for the remote SSH host, port, and username.  Password is
    /// collected separately (`gateway_password_prompt`) so we can skip
    /// it entirely when public-key authentication succeeds.
    pub(in crate::telnet) async fn gateway_host_prompts(
        &mut self,
    ) -> Result<Option<(String, u16, String)>, std::io::Error> {
        self.send(&format!("  {} ", self.cyan("Host:")))
            .await?;
        self.flush().await?;
        let host = match self.get_line_input().await? {
            Some(s) if !s.is_empty() => s,
            _ => return Ok(None),
        };

        self.send(&format!("  {} ", self.cyan("Port (22):")))
            .await?;
        self.flush().await?;
        let port: u16 = match self.get_line_input().await? {
            Some(s) if s.is_empty() => 22,
            Some(s) => match s.parse::<u16>() {
                Ok(p) if p > 0 => p,
                _ => {
                    self.show_error("Invalid port number.").await?;
                    return Ok(None);
                }
            },
            None => return Ok(None),
        };

        self.send(&format!("  {} ", self.cyan("Username:")))
            .await?;
        self.flush().await?;
        // The letters typed (`typed_text`): the remote takes text.
        let username = match self.get_line_input().await? {
            Some(s) if !s.is_empty() => self.typed_text(&s),
            _ => return Ok(None),
        };

        Ok(Some((host, port, username)))
    }

    /// Prompt for the remote SSH password.  Called only after public-key
    /// authentication is rejected by the remote so users who have set up
    /// the gateway's key in the remote's `authorized_keys` never see
    /// this prompt at all.
    pub(in crate::telnet) async fn gateway_password_prompt(
        &mut self,
    ) -> Result<Option<String>, std::io::Error> {
        self.send(&format!("  {} ", self.cyan("Password:")))
            .await?;
        self.flush().await?;
        // The letters typed (`typed_text`), as the username.
        match self.get_password_input().await? {
            Some(s) => Ok(Some(self.typed_text(&s))),
            None => Ok(None),
        }
    }

    /// SSH gateway: connect to a remote server and proxy the session.
    pub(in crate::telnet) async fn gateway_ssh(&mut self) -> Result<(), std::io::Error> {
        let cfg = config::get_config();
        let idle_timeout = std::time::Duration::from_secs(cfg.idle_timeout_secs);

        self.clear_screen().await?;
        let sep = self.separator();
        self.send_line(&sep).await?;
        self.send_line(&format!("  {}", self.yellow("SSH GATEWAY")))
            .await?;
        self.send_line(&sep).await?;
        self.send_line("").await?;
        self.send_line("  Connect to a remote SSH server.")
            .await?;
        let esc_label = match self.terminal_type {
            TerminalType::Petscii => "<-",
            _ => "ESC",
        };
        self.send_line(&format!(
            "  Press {} at any prompt to cancel.",
            self.cyan(esc_label)
        ))
        .await?;
        let auth_label = if cfg.ssh_gateway_auth == "password" {
            self.yellow("password")
        } else {
            self.green("gateway key")
        };
        self.send_line(&format!("  Auth: {}", auth_label)).await?;
        self.send_line("").await?;

        let (host, port, username) = if idle_timeout.is_zero() {
            match self.gateway_host_prompts().await {
                Ok(Some(v)) => v,
                Ok(None) => return Ok(()),
                Err(e) => return Err(e),
            }
        } else {
            match tokio::time::timeout(
                idle_timeout,
                self.gateway_host_prompts(),
            )
            .await
            {
                Ok(Ok(Some(v))) => v,
                Ok(Ok(None)) => return Ok(()),
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    let _ = self
                        .send_line("\r\nDisconnected: idle timeout.")
                        .await;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "idle timeout in gateway prompts",
                    ));
                }
            }
        };

        self.send_line("").await?;
        self.send_line(&format!(
            "  Connecting to {}:{}...",
            self.amber(&host),
            port
        ))
        .await?;
        self.flush().await?;

        // Connect to remote SSH server
        let mut ssh_config = russh::client::Config::default();
        // No `inactivity_timeout`: how long a quiet session may last is
        // `idle_timeout_secs`, which the bridge applies.  Ten minutes here
        // cut a login left at its prompt whatever that was set to.  The
        // keepalive finds a remote that has gone, as on our other links.
        ssh_config.inactivity_timeout = None;
        ssh_config.keepalive_interval = Some(std::time::Duration::from_secs(30));
        ssh_config.keepalive_max = 3;
        let ssh_config = std::sync::Arc::new(ssh_config);
        let server_key_slot: Arc<std::sync::Mutex<Option<russh::keys::PublicKey>>> =
            Arc::new(std::sync::Mutex::new(None));
        let handler = GatewayHandler {
            server_key: server_key_slot.clone(),
        };

        let mut session = match tokio::time::timeout(
            Self::GATEWAY_CONNECT_TIMEOUT,
            russh::client::connect(ssh_config, (host.as_str(), port), handler),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                self.show_error(&format!("Connection failed: {}", e))
                    .await?;
                return Ok(());
            }
            Err(_) => {
                self.show_error("Connection timed out.").await?;
                return Ok(());
            }
        };

        // Verify server host key against known-hosts file
        let server_key = server_key_slot
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        let Some(ref key) = server_key else {
            self.show_error("Could not verify server host key.").await?;
            let _ = session
                .disconnect(russh::Disconnect::ByApplication, "no host key", "")
                .await;
            return Ok(());
        };
        {
            match check_known_host(&host, port, key) {
                HostKeyStatus::Known => {}
                HostKeyStatus::Unknown => {
                    let fingerprint = key.fingerprint(russh::keys::HashAlg::Sha256);
                    let algo = key.algorithm();
                    self.send_line("").await?;
                    self.send_line(&format!(
                        "  {}",
                        self.yellow("Host key not recognized.")
                    ))
                    .await?;
                    let algo_str = algo.to_string();
                    let fp_str = fingerprint.to_string();
                    self.send_line(&format!("  Type: {}", self.cyan(&algo_str)))
                        .await?;
                    self.send_line(&format!(
                        "  Fingerprint: {}",
                        self.cyan(&fp_str)
                    ))
                    .await?;
                    self.send_line("").await?;
                    self.send(&format!(
                        "  {} ",
                        self.cyan("Trust this host? (Y/N):")
                    ))
                    .await?;
                    self.flush().await?;
                    self.drain_input().await;
                    let answer = match self.read_byte_filtered().await? {
                        Some(b) => {
                            if self.terminal_type == TerminalType::Petscii {
                                petscii_to_ascii_byte(b)
                            } else {
                                b
                            }
                        }
                        None => return Ok(()),
                    };
                    self.send_line("").await?;
                    if answer != b'y' && answer != b'Y' {
                        let _ = session
                            .disconnect(russh::Disconnect::ByApplication, "host key rejected", "")
                            .await;
                        self.show_error("Connection aborted.").await?;
                        return Ok(());
                    }
                    save_known_host(&host, port, key);
                    glog!(
                        "SSH gateway: TOFU-accepted host key for {}:{} ({} {})",
                        host,
                        port,
                        key.algorithm(),
                        key.fingerprint(russh::keys::HashAlg::Sha256),
                    );
                    self.send_line(&format!(
                        "  {}",
                        self.green("Host key saved.")
                    ))
                    .await?;
                }
                HostKeyStatus::Unreadable(e) => {
                    // Unlike the relay, this path always prompts the operator
                    // — but the prompt would say "not recognized", which is a
                    // false statement when the file may hold a pin we simply
                    // can't read.  Refuse and name the real problem instead.
                    let _ = session
                        .disconnect(
                            russh::Disconnect::ByApplication,
                            "known-hosts unreadable",
                            "",
                        )
                        .await;
                    glog!(
                        "SSH gateway: refusing {}:{} — known-hosts unreadable: {}",
                        host, port, e,
                    );
                    // show_error_lines, not show_error: the latter emits one
                    // unwrapped line, and this doesn't fit 40-column PETSCII.
                    self.show_error_lines(&[
                        "Cannot verify this host's key:",
                        "the known-hosts file exists but",
                        "could not be read.",
                        "",
                        "Check the permissions on",
                        "gateway_hosts.",
                    ])
                    .await?;
                    return Ok(());
                }
                HostKeyStatus::Changed => {
                    let fingerprint = key.fingerprint(russh::keys::HashAlg::Sha256);
                    let algo_str = key.algorithm().to_string();
                    let fp_str = fingerprint.to_string();
                    self.send_line("").await?;
                    self.send_line(&format!(
                        "  {}",
                        self.red("WARNING: HOST KEY HAS CHANGED!")
                    ))
                    .await?;
                    self.send_line(&format!(
                        "  {}",
                        self.red("This could indicate a security threat.")
                    ))
                    .await?;
                    self.send_line(&format!("  New type: {}", self.cyan(&algo_str)))
                        .await?;
                    self.send_line(&format!(
                        "  New fingerprint: {}",
                        self.cyan(&fp_str)
                    ))
                    .await?;
                    self.send_line("").await?;
                    self.send(&format!(
                        "  {} ",
                        self.cyan("Update key? (Y/N):")
                    ))
                    .await?;
                    self.flush().await?;
                    self.drain_input().await;
                    let answer = match self.read_byte_filtered().await? {
                        Some(b) => {
                            if self.terminal_type == TerminalType::Petscii {
                                petscii_to_ascii_byte(b)
                            } else {
                                b
                            }
                        }
                        None => return Ok(()),
                    };
                    self.send_line("").await?;
                    if answer == b'y' || answer == b'Y' {
                        save_known_host(&host, port, key);
                        glog!(
                            "SSH gateway: operator UPDATED changed host key for {}:{} (new {} {})",
                            host,
                            port,
                            key.algorithm(),
                            key.fingerprint(russh::keys::HashAlg::Sha256),
                        );
                        self.send_line(&format!(
                            "  {}",
                            self.green("Host key updated.")
                        ))
                        .await?;
                    } else {
                        glog!(
                            "SSH gateway: operator REJECTED changed host key for {}:{} (presented {} {})",
                            host,
                            port,
                            key.algorithm(),
                            key.fingerprint(russh::keys::HashAlg::Sha256),
                        );
                        let _ = session
                            .disconnect(russh::Disconnect::ByApplication, "host key rejected", "")
                            .await;
                        self.show_error("Connection aborted.").await?;
                        return Ok(());
                    }
                }
            }
        }

        // Authenticate using the configured mode.  The server-config
        // `ssh_gateway_auth` key dictates the method: "key" uses the
        // gateway's own auto-generated Ed25519 client key (copy the
        // public half, shown in the desktop's Server > More... or by
        // `ssh-keygen -y -f` on the key file, into the remote's `~/.ssh/authorized_keys` first); "password" prompts
        // the operator each time.  No silent fallback — the remote sees
        // exactly one auth method, so failures are unambiguous.
        let mut authed = false;
        if cfg.ssh_gateway_auth == "password" {
            let password = if idle_timeout.is_zero() {
                match self.gateway_password_prompt().await {
                    Ok(Some(p)) => p,
                    Ok(None) => {
                        let _ = session
                            .disconnect(russh::Disconnect::ByApplication, "cancelled", "")
                            .await;
                        return Ok(());
                    }
                    Err(e) => {
                        let _ = session
                            .disconnect(russh::Disconnect::ByApplication, "cancelled", "")
                            .await;
                        return Err(e);
                    }
                }
            } else {
                match tokio::time::timeout(
                    idle_timeout,
                    self.gateway_password_prompt(),
                )
                .await
                {
                    Ok(Ok(Some(p))) => p,
                    Ok(Ok(None)) => {
                        let _ = session
                            .disconnect(russh::Disconnect::ByApplication, "cancelled", "")
                            .await;
                        return Ok(());
                    }
                    Ok(Err(e)) => {
                        let _ = session
                            .disconnect(russh::Disconnect::ByApplication, "cancelled", "")
                            .await;
                        return Err(e);
                    }
                    Err(_) => {
                        let _ = session
                            .disconnect(russh::Disconnect::ByApplication, "idle timeout", "")
                            .await;
                        let _ = self
                            .send_line("\r\nDisconnected: idle timeout.")
                            .await;
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "idle timeout at password prompt",
                        ));
                    }
                }
            };
            match tokio::time::timeout(Self::GATEWAY_LOGIN_TIMEOUT, session.authenticate_password(&username, &password))
                .await
                .unwrap_or(Err(russh::Error::ConnectionTimeout))
            {
                Ok(russh::client::AuthResult::Success) => {
                    authed = true;
                    glog!(
                        "SSH gateway: authenticated to {}:{} as {} via password",
                        host, port, username,
                    );
                }
                Ok(russh::client::AuthResult::Failure { .. }) => {}
                Err(e) => {
                    let _ = session
                        .disconnect(russh::Disconnect::ByApplication, "auth error", "")
                        .await;
                    self.show_error(&format!("Auth error: {}", e)).await?;
                    return Ok(());
                }
            }
        } else {
            // "key" mode — gateway's Ed25519 client key, no password fallback.
            match crate::ssh::load_or_generate_client_key() {
                Ok(key) => {
                    // best_supported_rsa_hash returns Result<Option<Option<HashAlg>>>:
                    //   outer Option = "server doesn't specify a preference",
                    //   inner Option = "preference is 'no hash' (i.e., not RSA)".
                    // Two flattens collapse both to Option<HashAlg>.
                    let login = async {
                        let hash_alg = session
                            .best_supported_rsa_hash()
                            .await
                            .ok()
                            .flatten()
                            .flatten();
                        session
                            .authenticate_publickey(
                                &username,
                                russh::keys::PrivateKeyWithHashAlg::new(
                                    std::sync::Arc::new(key),
                                    hash_alg,
                                ),
                            )
                            .await
                    };
                    match tokio::time::timeout(Self::GATEWAY_LOGIN_TIMEOUT, login)
                        .await
                        .unwrap_or(Err(russh::Error::ConnectionTimeout))
                    {
                        Ok(russh::client::AuthResult::Success) => {
                            authed = true;
                            glog!(
                                "SSH gateway: authenticated to {}:{} as {} via pubkey",
                                host, port, username,
                            );
                            self.send_line(&format!(
                                "  {}",
                                self.green("Authenticated (gateway key).")
                            ))
                            .await?;
                        }
                        Ok(russh::client::AuthResult::Failure { .. }) => {}
                        Err(e) => {
                            glog!("SSH gateway: pubkey auth error: {}", e);
                            let _ = session
                                .disconnect(russh::Disconnect::ByApplication, "auth error", "")
                                .await;
                            self.show_error(&format!("Auth error: {}", e)).await?;
                            return Ok(());
                        }
                    }
                }
                Err(e) => {
                    glog!("SSH gateway: client key unavailable: {}", e);
                }
            }
        }
        if !authed {
            let _ = session
                .disconnect(russh::Disconnect::ByApplication, "auth failed", "")
                .await;
            if cfg.ssh_gateway_auth == "password" {
                self.show_error("Authentication failed.").await?;
            } else {
                // `show_error` emits ONE unwrapped line, so the backslash-
                // continued single string this used to be arrived on the wire
                // as 207 unbroken characters — hard-wrapped on a 40-col
                // PETSCII screen and wrapped even at 80.  Same content, now
                // pre-wrapped to fit the narrowest terminal.
                self.show_error_lines(&[
                    "Key authentication failed.",
                    "",
                    "Copy the gateway public key into the",
                    "remote's ~/.ssh/authorized_keys.",
                    "The key is shown in the GUI under",
                    "Server > More...",
                    "",
                    "Or switch to Password mode under",
                    "Configuration > Gateway",
                    "Configuration.",
                ])
                .await?;
            }
            return Ok(());
        }

        // Open channel and request PTY + shell.  The error paths below call
        // `session.disconnect` so the remote is told why; the `?` returns that
        // skip it still end the session, because dropping the handle and the
        // channel ends russh's client loop (measured against russh 0.63.3).
        let channel = match session.channel_open_session().await {
            Ok(ch) => ch,
            Err(e) => {
                let _ = session
                    .disconnect(russh::Disconnect::ByApplication, "channel open failed", "")
                    .await;
                self.show_error(&format!("Channel error: {}", e))
                    .await?;
                return Ok(());
            }
        };

        // Geometry comes from the shared resolver (operator override →
        // client NAWS → terminal-type default), not from the terminal type
        // alone: this used to hardcode 80 columns for anything detected as
        // ANSI, which is wrong for a C64 running CCGMS in ASCII mode.  TERM
        // stays keyed to the type — that part type really does decide.
        let (cols, rows) = gateway_window(
            self.terminal_type,
            (self.window_width, self.window_height),
            cfg.gateway_term_width,
            cfg.gateway_term_height,
        );
        let term = match self.terminal_type {
            TerminalType::Petscii | TerminalType::Ascii => "dumb",
            TerminalType::Ansi => "xterm",
        };

        if let Err(e) = channel
            .request_pty(false, term, cols.into(), rows.into(), 0, 0, &[])
            .await
        {
            let _ = session
                .disconnect(russh::Disconnect::ByApplication, "pty request failed", "")
                .await;
            self.show_error(&format!("PTY error: {}", e)).await?;
            return Ok(());
        }
        if let Err(e) = channel.request_shell(false).await {
            let _ = session
                .disconnect(russh::Disconnect::ByApplication, "shell request failed", "")
                .await;
            self.show_error(&format!("Shell error: {}", e)).await?;
            return Ok(());
        }

        let esc_label = match self.terminal_type {
            TerminalType::Petscii => "<-",
            _ => "ESC",
        };
        self.send_line(&format!(
            "  {}",
            self.green("Connected.")
        ))
        .await?;
        self.send_line(&format!(
            "  Press {} twice quickly to disconnect.",
            self.cyan(esc_label)
        ))
        .await?;
        self.send_gateway_esc_hint().await?;
        self.send_line("").await?;
        self.flush().await?;

        // Proxy I/O between telnet client and SSH channel
        let stream = channel.into_stream();
        let (mut ssh_reader, mut ssh_writer) = tokio::io::split(stream);

        let gw_filter = self.gateway_filter();
        // Whether the *local* user's link is telnet -- see `speaks_telnet`.
        let local_telnet = self.speaks_telnet();
        // Telnet command state across the select! below (see `InboundTelnet`).
        let mut inbound = InboundTelnet::default();
        let reader = &mut self.reader;
        let writer = &self.writer;
        let erase_char = self.erase_char;
        let is_petscii = self.terminal_type == TerminalType::Petscii;
        // One value per terminal type -- see `GatewayFilter`.  ANSI keeps its
        // CSI sequences and loses only a completed window title.

        // Idle bound for the live bridge: if neither side sends a byte
        // within this window, tear the session down so a half-open client
        // (laptop asleep, NAT drop) can't pin it — and its max_sessions
        // slot — forever.  Copied out before the reader borrow below; zero
        // disables it, matching the rest of the session's idle policy.
        let idle_timeout = self.idle_timeout;

        let mut ssh_buf = [0u8; 4096];
        let mut filter_buf: Vec<u8> = Vec::new();
        let mut ansi_state = GatewayOutState::new(gw_filter);
        // When a held candidate must be released if nothing more arrives.
        // Set from the *remote's* reads, so it measures the remote going
        // quiet -- a bare `sleep` in the `select!` would be restarted by any
        // branch, including the user's own keystrokes, which is not what
        // `GW_FILTER_FLUSH` promises.
        let mut hold_deadline: Option<tokio::time::Instant> = None;
        let mut last_cr = false;
        // Only an NVT caller's Enter is CR LF or CR NUL; SSH wants a bare CR.
        // A caller whose bytes are raw -- SSH, serial, or a telnet client that
        // agreed BINARY with us -- already sends a bare CR, and its `0D 0A` /
        // `0D 00` are data: folding them cost an upload (`rz` on the remote)
        // the byte after every CR, identically on every retry.  The Telnet
        // Gateway made the same call on 2026-11-30.
        let mut fold_cr = local_telnet && !self.neg_sent_do[OPT_BINARY as usize];
        // The double-ESC rule: see `EscHold`.
        let mut esc = EscHold::new();

        // Gateway byte-tracing (EGATEWAY_GATEWAY_DEBUG).  `dbg_in` accumulates
        // every byte we forward to the remote shell and is flushed to the log
        // on each CR/LF — so the log shows exactly the line bash receives on
        // RETURN, which is the crux of the c64sshwrap long-line truncation
        // investigation.  A no-newline stream (binary paste, TUI input editor)
        // is capped at GW_DBG_IN_CAP bytes so a long-running debug session
        // doesn't grow the buffer without bound.
        let gw_debug = gw_debug_enabled(cfg.gateway_debug);
        let mut dbg_in: Vec<u8> = Vec::new();
        // Per-byte timing: `+Δms` is the gap since the previous input byte and
        // `t=…` is elapsed since trace start.  Large gaps = bytes typed live
        // (character-mode terminal); a near-zero burst = a line dumped at once
        // (screen-memory walk).  This is what tells the two mechanisms apart.
        let gw_start = std::time::Instant::now();
        let mut gw_last = gw_start;
        if gw_debug {
            glog!(
                "[gw] SSH gateway trace ON — term={:?} pty=({}x{},{})",
                self.terminal_type, cols, rows, term
            );
        }

        loop {
            // A disabled branch never fires, so this value is only a
            // placeholder when no candidate is held.
            let flush_at = hold_deadline
                .unwrap_or_else(|| tokio::time::Instant::now() + GW_FILTER_FLUSH);
            esc.grace(tokio::time::Instant::now());
            let esc_at = esc.held_until()
                .unwrap_or_else(|| tokio::time::Instant::now() + GW_ESC_KEY);
            tokio::select! {
                _ = tokio::time::sleep(idle_timeout), if !idle_timeout.is_zero() => {
                    // Idle in both directions past the timeout window —
                    // disconnect so a half-open client can't pin the
                    // session and leak its max_sessions slot.
                    break;
                }
                _ = tokio::time::sleep_until(flush_at), if hold_deadline.is_some() => {
                    // The remote stopped mid-candidate.  Release it: a title
                    // we might have dropped is worth less than bytes the
                    // client is owed, and a stop-and-wait sender waiting for
                    // an ACK will never send the byte that would decide it.
                    hold_deadline = None;
                    filter_buf.clear();
                    ansi_state.flush_pending(&mut filter_buf);
                    if !filter_buf.is_empty() {
                        if gw_debug {
                            glog!("[gw-out] released {} held bytes -> {}",
                                filter_buf.len(), gw_hexdump(&filter_buf));
                        }
                        let mut w = writer.lock().await;
                        if write_local_data(&mut **w, &filter_buf, local_telnet).await.is_err() { break; }
                        if w.flush().await.is_err() { break; }
                    }
                }
                _ = tokio::time::sleep_until(esc_at), if esc.held_until().is_some() => {
                    // The second ESC of a pair, and nothing followed it to
                    // make it a key: the user is leaving.
                    break;
                }
                event = read_gateway_event(reader, local_telnet, &mut inbound) => {
                    match event {
                        Ok(GatewayInboundEvent::Option(cmd, opt)) => {
                            if let Some(reply) = bridge_option_reply(cmd, opt, &mut self.neg_sent_will, &mut self.neg_sent_do)
                                && send_option_reply(writer, &reply).await.is_err()
                            {
                                break;
                            }
                            // A caller that agrees (or ends) BINARY mid-bridge
                            // -- C-Kermit does at the start of a transfer --
                            // changes what its CR LF means from that byte on.
                            fold_cr = local_telnet && !self.neg_sent_do[OPT_BINARY as usize];
                        }
                        // The PTY size is set at connect; a resize is not
                        // forwarded (as before).
                        Ok(GatewayInboundEvent::NawsResize(..)) => {}
                        Ok(GatewayInboundEvent::Data(b)) => {
                            // ESC is forwarded like any other byte -- see
                            // `EscHold`.  Only a *consecutive* pair inside
                            // `GW_ESC_PAIR` leaves, and that pair's second
                            // byte is ours rather than the remote's.
                            let mut keys = Vec::new();
                            match esc.key(b, is_petscii, tokio::time::Instant::now()) {
                                EscStep::Leave => break,
                                EscStep::Hold => continue,
                                EscStep::Release => gateway_input_for_remote(0x1B, gw_filter, erase_char, &mut keys),
                                EscStep::Pass => {}
                            }
                            let raw = b;
                            gateway_input_for_remote(b, gw_filter, erase_char, &mut keys);
                            // CR/LF pairing is per byte, and a translated
                            // cursor key carries neither, so it passes through
                            // this untouched.
                            let mut send = Vec::with_capacity(keys.len());
                            for k in keys {
                                if !fold_cr {
                                    send.push(k);
                                } else if let Some(k) = normalize_gateway_input(k, &mut last_cr) {
                                    send.push(k);
                                }
                            }
                            if !send.is_empty() {
                                let b = send[0];
                                if gw_debug {
                                    let now = std::time::Instant::now();
                                    let dt = now.duration_since(gw_last).as_millis();
                                    let t = now.duration_since(gw_start).as_millis();
                                    gw_last = now;
                                    let swap = if send.len() > 1 {
                                        format!(" (0x{:02x} sent as {})", raw, gw_hexdump(&send))
                                    } else if raw != b {
                                        format!(" (petscii 0x{:02x})", raw)
                                    } else { String::new() };
                                    glog!("[gw-in] +{:>5}ms t={:>6}ms  byte=0x{:02x} '{}'{}",
                                        dt, t, b,
                                        if (0x20..=0x7E).contains(&b) { b as char } else { '.' },
                                        swap);
                                    if b == b'\r' || b == b'\n' {
                                        glog!("[gw-in] line ({} bytes) -> {}", dbg_in.len(), gw_hexdump(&dbg_in));
                                        dbg_in.clear();
                                    } else {
                                        dbg_in.push(b);
                                        if dbg_in.len() >= GW_DBG_IN_CAP {
                                            glog!("[gw-in] line (no CR/LF, {} bytes cap) -> {}",
                                                dbg_in.len(), gw_hexdump(&dbg_in));
                                            dbg_in.clear();
                                        }
                                    }
                                }
                                if ssh_writer.write_all(&send).await.is_err() { break; }
                                if ssh_writer.flush().await.is_err() { break; }
                            }
                        }
                        _ => break,
                    }
                }
                n = ssh_reader.read(&mut ssh_buf) => {
                    match n {
                        Ok(0) => break,
                        Ok(n) => {
                            // Every terminal type goes through the filter.
                            // ANSI used to bypass it entirely and so kept the
                            // window-title sequence, which a console without
                            // OSC prints in front of every prompt.
                            let data = {
                                filter_buf.clear();
                                filter_gateway_output(
                                    &ssh_buf[..n],
                                    &mut ansi_state,
                                    &mut filter_buf,
                                );
                                &filter_buf[..]
                            };
                            if gw_debug {
                                glog!("[gw-out] raw {} bytes -> {}", n, gw_hexdump(&ssh_buf[..n]));
                                glog!("[gw-out] filtered {} bytes -> {}", data.len(), gw_hexdump(data));
                            }
                            if !data.is_empty() {
                                let mut w = writer.lock().await;
                                if write_local_data(&mut **w, data, local_telnet).await.is_err() { break; }
                                if w.flush().await.is_err() { break; }
                            }
                            // Restart the release window from this read: a
                            // candidate the remote is still extending is not
                            // a remote that has gone quiet.
                            hold_deadline = ansi_state
                                .has_pending()
                                .then(|| tokio::time::Instant::now() + GW_FILTER_FLUSH);
                        }
                        Err(_) => break,
                    }
                }
            }
        }

        // The loop can break with a candidate still held -- remote EOF is the
        // ordinary way.  Those are the remote's last bytes of output; without
        // this they are dropped and "Connection closed." prints over the gap.
        filter_buf.clear();
        ansi_state.flush_pending(&mut filter_buf);
        if !filter_buf.is_empty() {
            let mut w = writer.lock().await;
            let _ = write_local_data(&mut **w, &filter_buf, local_telnet).await;
            let _ = w.flush().await;
        }
        // A command the user's client was half-way through stays ours, not
        // the "Press any key" prompt's (see `InboundTelnet::finish`).
        inbound.finish(&mut *self.reader).await;

        // Clean up SSH channel and session
        let _ = ssh_writer.shutdown().await;
        drop(ssh_writer);
        drop(ssh_reader);
        let _ = session
            .disconnect(russh::Disconnect::ByApplication, "bye", "")
            .await;

        self.send_line("").await?;
        self.send_line(&format!(
            "  {}",
            self.yellow("Connection closed.")
        ))
        .await?;
        self.send_line("").await?;
        self.send("  Press any key to continue.").await?;
        self.flush().await?;
        // `wait_for_key` applies the idle timeout itself; its TimedOut ends
        // the session with the goodbye (`run`).  A second timer around it
        // fired first, printed "Disconnected" and then carried on to the menu.
        self.wait_for_key().await?;
        Ok(())
    }

    // ─── TELNET GATEWAY ──────────────────────────────────────

    /// Telnet gateway: connect to a remote telnet server and proxy the session.
    pub(in crate::telnet) async fn gateway_telnet(&mut self) -> Result<(), std::io::Error> {
        let cfg = config::get_config();
        let idle_timeout = std::time::Duration::from_secs(cfg.idle_timeout_secs);
        let esc_label = match self.terminal_type {
            TerminalType::Petscii => "<-",
            _ => "ESC",
        };

        self.clear_screen().await?;
        let sep = self.separator();
        self.send_line(&sep).await?;
        self.send_line(&format!("  {}", self.yellow("TELNET GATEWAY")))
            .await?;
        self.send_line(&sep).await?;
        self.send_line("").await?;
        self.send_line("  Connect to a remote telnet server.")
            .await?;
        self.send_line(&format!(
            "  Press {} at any prompt to cancel.",
            self.cyan(esc_label)
        ))
        .await?;
        let mode_label = if cfg.telnet_gateway_raw {
            self.red("Raw TCP (no IAC parsing)")
        } else {
            self.green("Telnet protocol")
        };
        self.send_line(&format!("  Mode: {}", mode_label)).await?;
        self.send_line("").await?;

        // Gather host and port
        let get_host_port = async {
            self.send(&format!("  {} ", self.cyan("Host:")))
                .await?;
            self.flush().await?;
            let host = match self.get_line_input().await? {
                Some(s) if !s.is_empty() => s,
                _ => return Ok(None),
            };

            self.send(&format!("  {} ", self.cyan("Port (23):")))
                .await?;
            self.flush().await?;
            let port: u16 = match self.get_line_input().await? {
                Some(s) if s.is_empty() => 23,
                Some(s) => match s.parse::<u16>() {
                    Ok(p) if p > 0 => p,
                    _ => {
                        self.show_error("Invalid port number.").await?;
                        return Ok(None);
                    }
                },
                None => return Ok(None),
            };

            Ok::<Option<(String, u16)>, std::io::Error>(Some((host, port)))
        };

        let (host, port) = if idle_timeout.is_zero() {
            match get_host_port.await {
                Ok(Some(hp)) => hp,
                Ok(None) => return Ok(()),
                Err(e) => return Err(e),
            }
        } else {
            match tokio::time::timeout(idle_timeout, get_host_port).await {
                Ok(Ok(Some(hp))) => hp,
                Ok(Ok(None)) => return Ok(()),
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    let _ = self
                        .send_line("\r\nDisconnected: idle timeout.")
                        .await;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "idle timeout in telnet gateway prompts",
                    ));
                }
            }
        };

        self.gateway_telnet_dial(&host, port, None).await
    }

    /// Connect the user to `host:port` and bridge the session until either
    /// side leaves -- the telnet gateway after its prompts, and the browser's
    /// hand-off to a gopher menu's telnet item (RFC 1436 type `8`).  `pinned`
    /// is the address to dial, already checked, when the host came from a
    /// menu rather than the user: dialled exactly, not resolved again.
    pub(in crate::telnet) async fn gateway_telnet_dial(
        &mut self,
        host: &str,
        port: u16,
        pinned: Option<std::net::SocketAddr>,
    ) -> Result<(), std::io::Error> {
        self.send_line("").await?;
        self.gateway_connecting_line(host, port).await?;

        // Connect to remote telnet server
        let addr = format!("{}:{}", host, port);
        let dial = async {
            match pinned {
                Some(a) => tokio::net::TcpStream::connect(a).await,
                None => tokio::net::TcpStream::connect(&addr).await,
            }
        };
        let remote = match tokio::time::timeout(
            Self::GATEWAY_CONNECT_TIMEOUT,
            dial,
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                self.show_error(&format!("Connection failed: {}", e))
                    .await?;
                return Ok(());
            }
            Err(_) => {
                self.show_error("Connection timed out.").await?;
                return Ok(());
            }
        };
        self.gateway_telnet_bridge(remote).await
    }

    /// "Connecting to host:port...", for the telnet gateway and for each
    /// server a gopher telnet item tries.  A gopher menu can name the host:
    /// shown as internet text is, and cut to a C64's 40 columns.
    pub(in crate::telnet) async fn gateway_connecting_line(&mut self, host: &str, port: u16) -> Result<(), std::io::Error> {
        let mut shown = crate::aichat::display_for_terminal(host);
        if self.terminal_type == TerminalType::Petscii {
            shown = crate::webbrowser::truncate_to_width(&shown, 39 - 20 - port.to_string().len());
        }
        self.send_line(&format!("  Connecting to {}:{}...", self.amber(&shown), port))
        .await?;
        self.flush().await
    }

    /// The telnet gateway's bridge, from a connection already made: the
    /// user's terminal and the remote, until either ends or the user
    /// leaves.  `gateway_telnet_dial` makes the connection; a gopher telnet
    /// item may make it to one of its `+` copies instead.
    pub(in crate::telnet) async fn gateway_telnet_bridge(
        &mut self,
        remote: tokio::net::TcpStream,
    ) -> Result<(), std::io::Error> {
        let cfg = config::get_config();
        let esc_label = match self.terminal_type {
            TerminalType::Petscii => "<-",
            _ => "ESC",
        };
        let _ = remote.set_nodelay(true);

        self.send_line(&format!(
            "  {}",
            self.green("Connected.")
        ))
        .await?;
        self.send_line(&format!(
            "  Press {} twice quickly to disconnect.",
            self.cyan(esc_label)
        ))
        .await?;
        self.send_gateway_esc_hint().await?;
        self.send_line("").await?;
        self.flush().await?;

        // Proxy I/O between local telnet client and remote telnet server
        let (mut remote_reader, mut remote_writer) = remote.into_split();

        let gw_filter = self.gateway_filter();
        // Whether the *local* user's link is telnet -- see `speaks_telnet`.
        let local_telnet = self.speaks_telnet();
        // Telnet command state across the select! below (see `InboundTelnet`).
        let mut inbound = InboundTelnet::default();
        let reader = &mut self.reader;
        let writer = &self.writer;
        let is_petscii = self.terminal_type == TerminalType::Petscii;
        // One value per terminal type -- see `GatewayFilter`.  ANSI keeps its
        // CSI sequences and loses only a completed window title.


        let erase_char = self.erase_char;
        let mut remote_buf = [0u8; 4096];
        // Idle bound for the live bridge (see gateway_ssh): disconnect a
        // half-open client so it can't pin the session's max_sessions slot.
        // Zero disables it, matching the session's idle policy.
        let idle_timeout = self.idle_timeout;
        let mut filter_buf: Vec<u8> = Vec::new();
        let mut ansi_state = GatewayOutState::new(gw_filter);
        // When a held candidate must be released if nothing more arrives.
        // Set from the *remote's* reads, so it measures the remote going
        // quiet -- a bare `sleep` in the `select!` would be restarted by any
        // branch, including the user's own keystrokes, which is not what
        // `GW_FILTER_FLUSH` promises.
        let mut hold_deadline: Option<tokio::time::Instant> = None;
        // The double-ESC rule: see `EscHold`.
        let mut esc = EscHold::new();

        // Telnet-client IAC state machine + option negotiator.  Whether
        // we offer TTYPE / NAWS proactively at connect is gated by the
        // `telnet_gateway_negotiate` config flag.  ECHO cooperation is
        // always on.  In raw mode (`telnet_gateway_raw = true`) the
        // parser is still constructed but its initial offers and
        // negotiation paths are bypassed — see the `raw` checks below.
        let raw = cfg.telnet_gateway_raw;
        let terminal_name = gateway_terminal_name(self.terminal_type).to_string();
        // One closure answers "what geometry do we report?" for BOTH the
        // initial NAWS and every mid-session resize below.  Two call sites
        // asking separately is how an operator's pinned width would silently
        // lapse the moment the client sent a resize — the initial report would
        // honour the override and the resize would forward the client's own
        // number straight past it.  Captures plain values (not `self`) so the
        // loop can still borrow `self` mutably.
        let term_type = self.terminal_type;
        let (ovr_cols, ovr_rows) = (cfg.gateway_term_width, cfg.gateway_term_height);
        let resolve_window = move |client: (Option<u16>, Option<u16>)| {
            gateway_window(term_type, client, ovr_cols, ovr_rows)
        };
        let (cols, rows) = resolve_window((self.window_width, self.window_height));
        // Whether the caller's bytes are raw.  Can turn true mid-bridge, when
        // a telnet client agrees BINARY with us (see the `Option` arm below).
        let mut caller_raw = !local_telnet || self.neg_sent_do[OPT_BINARY as usize];
        let (mut iac, initial_offers) = GatewayTelnetIac::new(
            !raw && cfg.telnet_gateway_negotiate,
            terminal_name,
            cols,
            rows,
            // Our side binary only for a caller whose bytes are raw -- SSH,
            // serial, or a telnet client that agreed BINARY with us; any other
            // telnet caller's stay on the NVT link they always had.
            caller_raw,
        );
        if !raw && !initial_offers.is_empty() {
            if remote_writer.write_all(&initial_offers).await.is_err() {
                // The user has already seen "Connected.", so say it ended,
                // as the normal teardown does, rather than dropping back to
                // the menu without a word.
                let _ = remote_writer.shutdown().await;
                self.send_line("").await?;
                self.send_line(&format!("  {}", self.yellow("Connection closed."))).await?;
                self.send("  Press any key to continue.").await?;
                self.flush().await?;
                self.wait_for_key().await?;
                return Ok(());
            }
            let _ = remote_writer.flush().await;
        }
        let mut data_from_remote: Vec<u8> = Vec::with_capacity(4096);
        let mut replies_to_remote: Vec<u8> = Vec::new();
        // The operator's CR NUL setting, for a caller whose bytes are raw
        // (a telnet caller's own client keeps the NVT rule).  Applied while
        // the remote speaks telnet and our side is not binary -- see `CrNul`.
        let cr_nul = cfg.telnet_gateway_cr_nul;
        let mut crnul = CrNul::new();
        let mut stuffed: Vec<u8> = Vec::new();

        // Gateway byte-tracing (EGATEWAY_GATEWAY_DEBUG) — mirrors the SSH
        // gateway path so the Telnet Gateway can be checked for the same
        // c64sshwrap long-line truncation.
        let gw_debug = gw_debug_enabled(cfg.gateway_debug);
        let mut dbg_in: Vec<u8> = Vec::new();
        let gw_start = std::time::Instant::now();
        let mut gw_last = gw_start;
        if gw_debug {
            glog!(
                "[gw] Telnet gateway trace ON — term={:?} raw={} window=({}x{})",
                self.terminal_type, raw, cols, rows
            );
        }

        loop {
            // A disabled branch never fires, so this value is only a
            // placeholder when no candidate is held.
            let flush_at = hold_deadline
                .unwrap_or_else(|| tokio::time::Instant::now() + GW_FILTER_FLUSH);
            esc.grace(tokio::time::Instant::now());
            let esc_at = esc.held_until()
                .unwrap_or_else(|| tokio::time::Instant::now() + GW_ESC_KEY);
            // A placeholder while no CR waits for its NUL; that branch is
            // disabled then.
            let cr_at = crnul.deadline()
                .unwrap_or_else(|| tokio::time::Instant::now() + GW_CR_NUL_WAIT);
            tokio::select! {
                _ = tokio::time::sleep_until(cr_at), if crnul.deadline().is_some() => {
                    // Nothing followed the CR: its NUL goes now.
                    stuffed.clear();
                    crnul.due(&mut stuffed);
                    if remote_writer.write_all(&stuffed).await.is_err() { break; }
                    if remote_writer.flush().await.is_err() { break; }
                }
                _ = tokio::time::sleep(idle_timeout), if !idle_timeout.is_zero() => {
                    // Idle in both directions past the timeout window —
                    // disconnect so a half-open client can't pin the
                    // session and leak its max_sessions slot.
                    break;
                }
                _ = tokio::time::sleep_until(flush_at), if hold_deadline.is_some() => {
                    // The remote stopped mid-candidate.  Release it: a title
                    // we might have dropped is worth less than bytes the
                    // client is owed, and a stop-and-wait sender waiting for
                    // an ACK will never send the byte that would decide it.
                    hold_deadline = None;
                    filter_buf.clear();
                    ansi_state.flush_pending(&mut filter_buf);
                    if !filter_buf.is_empty() {
                        if gw_debug {
                            glog!("[gw-out] released {} held bytes -> {}",
                                filter_buf.len(), gw_hexdump(&filter_buf));
                        }
                        let mut w = writer.lock().await;
                        // The same IAC escaping the read branch uses: one
                        // loop must not have two ways out to the client.
                        if write_local_data(&mut **w, &filter_buf, local_telnet).await.is_err() { break; }
                        if w.flush().await.is_err() { break; }
                    }
                }
                _ = tokio::time::sleep_until(esc_at), if esc.held_until().is_some() => {
                    // The second ESC of a pair, and nothing followed it to
                    // make it a key: the user is leaving.
                    break;
                }
                event = read_gateway_event(reader, local_telnet, &mut inbound) => {
                    match event {
                        Ok(GatewayInboundEvent::Data(b)) => {
                            // ESC is forwarded like any other byte -- see
                            // `EscHold`.  Only a *consecutive* pair inside
                            // `GW_ESC_PAIR` leaves, and that pair's second
                            // byte is ours rather than the remote's.
                            let mut keys = Vec::new();
                            match esc.key(b, is_petscii, tokio::time::Instant::now()) {
                                EscStep::Leave => break,
                                EscStep::Hold => continue,
                                EscStep::Release => gateway_input_for_remote(0x1B, gw_filter, erase_char, &mut keys),
                                EscStep::Pass => {}
                            }
                            let raw_in = b;
                            gateway_input_for_remote(b, gw_filter, erase_char, &mut keys);
                            let b = keys.first().copied().unwrap_or(raw_in);
                            if gw_debug {
                                let now = std::time::Instant::now();
                                let dt = now.duration_since(gw_last).as_millis();
                                let t = now.duration_since(gw_start).as_millis();
                                gw_last = now;
                                let swap = if keys.len() > 1 {
                                    format!(" (0x{:02x} sent as {})", raw_in, gw_hexdump(&keys))
                                } else if raw_in != b {
                                    format!(" (petscii 0x{:02x})", raw_in)
                                } else { String::new() };
                                glog!("[gw-in] +{:>5}ms t={:>6}ms  byte=0x{:02x} '{}'{}",
                                    dt, t, b,
                                    if (0x20..=0x7E).contains(&b) { b as char } else { '.' },
                                    swap);
                                if b == b'\r' || b == b'\n' {
                                    glog!("[gw-in] line ({} bytes) -> {}", dbg_in.len(), gw_hexdump(&dbg_in));
                                    dbg_in.clear();
                                } else {
                                    dbg_in.push(b);
                                    if dbg_in.len() >= GW_DBG_IN_CAP {
                                        glog!("[gw-in] line (no CR/LF, {} bytes cap) -> {}",
                                            dbg_in.len(), gw_hexdump(&dbg_in));
                                        dbg_in.clear();
                                    }
                                }
                            }
                            let write_ok = if raw {
                                remote_writer.write_all(&keys).await.is_ok()
                            } else if cr_nul && caller_raw && iac.telnet_peer && !iac.sends_binary() {
                                stuffed.clear();
                                crnul.encode(&keys, tokio::time::Instant::now(), &mut stuffed);
                                write_telnet_data(&mut remote_writer, &stuffed).await.is_ok()
                            } else {
                                crnul.cancel();
                                write_telnet_data(&mut remote_writer, &keys).await.is_ok()
                            };
                            if !write_ok { break; }
                            if remote_writer.flush().await.is_err() { break; }
                        }
                        Ok(GatewayInboundEvent::NawsResize(new_cols, new_rows)) => {
                            if !raw {
                                // Through the same resolver as the initial
                                // report: an operator override outranks a
                                // client resize too, or pinning a width would
                                // only hold until the client next resized.
                                // With an override set this resolves to the
                                // same numbers every time, so the remote gets
                                // a NAWS repeating the pinned size rather than
                                // the client's real one (`send_naws_update`
                                // does not suppress an unchanged size — a
                                // redundant SB is harmless, a wrong width is
                                // the bug being fixed).
                                let (cols, rows) =
                                    resolve_window((Some(new_cols), Some(new_rows)));
                                let mut naws_update = Vec::new();
                                iac.send_naws_update(cols, rows, &mut naws_update);
                                if !naws_update.is_empty() {
                                    if remote_writer.write_all(&naws_update).await.is_err() { break; }
                                    if remote_writer.flush().await.is_err() { break; }
                                }
                            }
                            // In raw mode we swallow the resize — the
                            // destination isn't speaking telnet so there's
                            // nowhere to forward it to.
                        }
                        Ok(GatewayInboundEvent::Option(cmd, opt)) => {
                            if let Some(reply) = bridge_option_reply(cmd, opt, &mut self.neg_sent_will, &mut self.neg_sent_do)
                                && send_option_reply(writer, &reply).await.is_err()
                            {
                                break;
                            }
                            // A caller that has just agreed BINARY sends raw
                            // bytes from now on: our side to the remote goes
                            // binary too, as for an SSH or serial caller, and
                            // the CR NUL rule (`cr_nul`) applies to it.  One
                            // that ends it is back on NVT text, and so are we.
                            let now_raw = !local_telnet || self.neg_sent_do[OPT_BINARY as usize];
                            if now_raw != caller_raw {
                                caller_raw = now_raw;
                                let mut ask = Vec::new();
                                iac.caller_binary(now_raw, &mut ask);
                                if !raw && !ask.is_empty() {
                                    if remote_writer.write_all(&ask).await.is_err() { break; }
                                    if remote_writer.flush().await.is_err() { break; }
                                }
                            }
                        }
                        Ok(GatewayInboundEvent::Eof) => break,
                        Err(_) => break,
                    }
                }
                n = remote_reader.read(&mut remote_buf) => {
                    match n {
                        Ok(0) => break,
                        Ok(n) => {
                            let raw_slice: &[u8] = if raw {
                                // No IAC parsing — bytes are user data straight through.
                                &remote_buf[..n]
                            } else {
                                data_from_remote.clear();
                                replies_to_remote.clear();
                                for &b in &remote_buf[..n] {
                                    iac.feed(b, &mut data_from_remote, &mut replies_to_remote);
                                }
                                // A peer that has just shown it speaks telnet
                                // is asked for BINARY, once.
                                iac.ask_binary(&mut replies_to_remote);
                                // BINARY agreed while a CR waited for its
                                // NUL: the rule no longer applies, so the
                                // timer must not send one into binary data.
                                if iac.sends_binary() {
                                    crnul.cancel();
                                }
                                if !replies_to_remote.is_empty() {
                                    if remote_writer.write_all(&replies_to_remote).await.is_err() { break; }
                                    if remote_writer.flush().await.is_err() { break; }
                                }
                                &data_from_remote[..]
                            };
                            // As above: ANSI is filtered too, for a completed
                            // window title and nothing else.
                            let data: &[u8] = {
                                filter_buf.clear();
                                filter_gateway_output(
                                    raw_slice,
                                    &mut ansi_state,
                                    &mut filter_buf,
                                );
                                &filter_buf[..]
                            };
                            if gw_debug {
                                glog!("[gw-out] raw {} bytes -> {}", raw_slice.len(), gw_hexdump(raw_slice));
                                glog!("[gw-out] filtered {} bytes -> {}", data.len(), gw_hexdump(data));
                            }
                            if !data.is_empty() {
                                let mut w = writer.lock().await;
                                // IAC-escaped only when the local user is on
                                // telnet: an SSH or serial link is 8-bit
                                // clean and would receive 0xFF twice.
                                if write_local_data(&mut **w, data, local_telnet).await.is_err() { break; }
                                if w.flush().await.is_err() { break; }
                            }
                            // As above: the window runs from the remote's
                            // last byte, not from any activity at all -- and
                            // a read that was entirely IAC negotiation
                            // carries no user byte, so it must not push the
                            // release out.  A peer sending `IAC NOP` faster
                            // than 10 Hz would otherwise postpone it for ever,
                            // which is the stall this branch exists to break.
                            if !raw_slice.is_empty() {
                                hold_deadline = ansi_state
                                    .has_pending()
                                    .then(|| tokio::time::Instant::now() + GW_FILTER_FLUSH);
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }

        // As above: the remote's final output must not die with the loop.
        filter_buf.clear();
        ansi_state.flush_pending(&mut filter_buf);
        if !filter_buf.is_empty() {
            let mut w = writer.lock().await;
            let _ = write_local_data(&mut **w, &filter_buf, local_telnet).await;
            let _ = w.flush().await;
        }

        // A command the user's client was half-way through stays ours, not
        // the "Press any key" prompt's (see `InboundTelnet::finish`).
        inbound.finish(&mut *self.reader).await;

        // Clean up
        let _ = remote_writer.shutdown().await;

        self.send_line("").await?;
        self.send_line(&format!(
            "  {}",
            self.yellow("Connection closed.")
        ))
        .await?;
        self.send_line("").await?;
        self.send("  Press any key to continue.").await?;
        self.flush().await?;
        // `wait_for_key` applies the idle timeout itself; its TimedOut ends
        // the session with the goodbye (`run`).  A second timer around it
        // fired first, printed "Disconnected" and then carried on to the menu.
        self.wait_for_key().await?;
        Ok(())
    }

    // ─── SERIAL GATEWAY ─────────────────────────────────────

    /// True when `id` is the very port this session arrived on.
    /// Bridging that port back into itself would loop the user's
    /// terminal, so the picker marks it ineligible and `gateway_serial`
    /// rejects a stale pick of it.  A non-serial session (telnet/SSH)
    /// never owns a serial port, so this is always false for them — they
    /// may bridge to any eligible port.
    pub(in crate::telnet) fn is_own_arrival_port(&self, id: crate::config::SerialPortId) -> bool {
        self.is_serial && self.serial_port_id == Some(id)
    }

    /// Render the Serial Gateway port picker.  Returns the user's pick
    /// (a local port or a registered remote console port, §9 #12), or
    /// `Ok(None)` if they backed out.  Always shows both local ports'
    /// status — even when only one is eligible — so the menu structure
    /// stays consistent and the user can see *why* a port is unavailable.
    pub(in crate::telnet) async fn gateway_serial_picker(
        &mut self,
    ) -> Result<Option<GatewayPick>, std::io::Error> {
        use crate::config::{SerialPortId, SERIAL_PORT_IDS};

        loop {
            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow("SERIAL GATEWAY")))
                .await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;

            let cfg = config::get_config();
            // When peer-dial is on, show this gateway's address so a caller
            // knows the phone-book form to dial from a modem port:
            // `ATD <Port>@<ip>`.  One line, and only when the feature is on,
            // so the default layout is unchanged.
            if cfg.allow_peer_dial {
                let ip = crate::serial::primary_local_ip();
                // Keep <=40 cols: "Dial: <Port>@" (13) + IPv4 (<=15) = 28.
                self.send_line(&format!(
                    "  {}",
                    self.dim(&format!("Dial: <Port>@{}", ip))
                ))
                .await?;
                self.send_line("").await?;
            }
            let mut any_eligible = false;
            for id in SERIAL_PORT_IDS {
                let port = cfg.port(id);
                // A serial-arrived session must not bridge its own
                // arrival port back into itself, so exclude only that
                // port — every other port stays selectable.
                let own_port = self.is_own_arrival_port(id);
                // On a slave, a console port is dedicated to the master
                // (it runs the registration loop, not the local console
                // bridge), so it isn't selectable here — picking it would
                // hang waiting for a local bridge nothing services (§9 #13).
                let relayed_to_master = cfg.gateway_role == "slave"
                    && port.enabled
                    && port.mode == "console"
                    && !port.port.is_empty();
                let console_ok = !own_port
                    && !relayed_to_master
                    && crate::serial::check_console_bridge_eligible(&cfg, id).is_ok();
                // A modem-mode port is selectable when peer-dial is enabled:
                // picking it rings the port (the device answers per its own
                // AT rules), just like `ATD <Port>@<IP>`.  A Kermit-server
                // port only ever serves — it neither dials nor answers a
                // ring — so it is never a peer-dial target (enforced by
                // the pure `peer_dial_target_eligible` predicate).
                let peer_ok = !own_port
                    && !relayed_to_master
                    && crate::serial::peer_dial_target_eligible(&cfg, id);
                let ok = console_ok || peer_ok;
                any_eligible |= ok;
                // Two-line per-port entry so the device path + baud
                // never overflow the 40-col PETSCII budget.  Line 1 is
                // the role label; line 2 (when there is a device set)
                // shows the path/baud indented to align under the
                // role label.  ASCII-only — no em-dash so .len() and
                // display width agree.
                let label = format!("[{}] Port {}", id.label(), id.label());
                let role = if own_port {
                    "Your port"
                } else if relayed_to_master {
                    "-> master"
                } else if !port.enabled {
                    "Disabled"
                } else if port.mode == "kermit" {
                    // Kermit server: serves on its own wire; not a target here.
                    "Kermit server"
                } else if port.mode != "console" {
                    // Modem port: selectable (rings) only when peer-dial is on.
                    if peer_ok { "Modem (rings)" } else { "Modem mode" }
                } else if port.port.is_empty() {
                    "No device"
                } else {
                    "Console mode"
                };
                let role_colored = if own_port {
                    self.amber(role)
                } else if relayed_to_master {
                    self.dim(role)
                } else if !port.enabled {
                    self.red(role)
                } else if port.mode == "kermit" {
                    self.dim(role)
                } else if port.mode != "console" {
                    if peer_ok { self.green(role) } else { self.amber(role) }
                } else if port.port.is_empty() {
                    self.red(role)
                } else {
                    self.green(role)
                };
                self.send_line(&format!(
                    "  {} - {}",
                    if ok { self.cyan(&label) } else { self.dim(&label) },
                    role_colored
                ))
                .await?;
                if !port.port.is_empty() {
                    // Indent under "[A] " on line 1 (6 spaces).  Path
                    // truncated so the worst-case line stays under
                    // 40 cols: 6 indent + path(<=23) + " " + baud(<=6) = 36.
                    self.send_line(&format!(
                        "      {} {}",
                        // The tail names the device (`/dev/serial/by-id/...`
                        // paths share their front), so the front is elided.
                        self.amber(&crate::webbrowser::truncate_path_to_width(&port.port, 23)),
                        port.baud
                    ))
                    .await?;
                }
            }
            self.send_line("").await?;

            // Registered remote (slave) ports (§9 #12), capped.  Each is a
            // single line keyed by a digit; the captured Vec maps the digit back
            // to its port on selection.
            //
            // Not "console ports", which these comments said until 2026-08-23:
            // modem ports and the CP/M endpoint register here too, and the words
            // outlived the code by two years' worth of features.  A Kermit-mode
            // port is the one that does not -- it takes the relay path instead.
            let remotes = crate::relay::list_remote_ports();
            let shown: Vec<crate::relay::RemotePort> =
                remotes.iter().take(REMOTE_PORT_DISPLAY_CAP).cloned().collect();
            any_eligible |= !shown.is_empty();
            if !remotes.is_empty() {
                self.send_line(&format!("  {}", self.dim("Remote (slave) ports:")))
                    .await?;
                for (i, port) in shown.iter().enumerate() {
                    // No spaces around '@' — the entry is exactly the string the
                    // user types to dial it (`ATDT <Port>@<ip>`).
                    //
                    // **And what it is, in the same words the local rows above
                    // use.** A console port, a modem port and a Kermit-server
                    // port read identically as a bare address, so an operator
                    // could not see what they were picking while the two rows
                    // above them said "Console mode" plainly. The mode is
                    // omitted when the slave did not say -- one older than the
                    // protocol addition sends none, and a guessed default would
                    // put the wrong word beside a real port.
                    //
                    // The address gets what the row has left after "  [n] " and
                    // the mode: a fixed 30 made an IPv6 slave's row 52 columns.
                    let room = if self.terminal_type == TerminalType::Petscii { 33 } else { 73 };
                    let suffix = port.mode_label().map(|m| format!(" - {m}")).unwrap_or_default();
                    let mut entry =
                        truncate_to_width(&port.address(), room - suffix.chars().count());
                    entry.push_str(&suffix);
                    self.send_line(&format!(
                        "  {} {}",
                        self.cyan(&format!("[{}]", i + 1)),
                        self.green(&entry)
                    ))
                    .await?;
                }
                if remotes.len() > shown.len() {
                    self.send_line(&format!(
                        "  {}",
                        self.dim(&format!("+{} more not shown", remotes.len() - shown.len()))
                    ))
                    .await?;
                }
                self.send_line("").await?;
            }

            if !any_eligible {
                self.send_line(&format!(
                    "  {}",
                    self.red("No port is available to bridge.")
                ))
                .await?;
                self.send_line(&format!(
                    "  {}",
                    self.dim("Enable console mode via Config > M.")
                ))
                .await?;
                self.send_line("").await?;
            }
            if any_eligible {
                // A picked port is a transparent, direct link (no host echoing
                // keystrokes back), so the caller needs their terminal's local
                // echo to see what they type. 38 cols — fits the PETSCII width.
                self.send_line(&format!(
                    "  {}",
                    self.dim("Tip: enable local echo to see typing")
                ))
                .await?;
            }
            self.send_line(&format!("  {}", self.action_prompt("Q", "Back")))
                .await?;
            let prompt = format!("{}> ", self.cyan("gateway/gateway"));
            self.send(&prompt).await?;
            self.flush().await?;

            let input = match self.get_menu_input(false).await? {
                Some(s) if !s.is_empty() => s,
                _ => return Ok(None),
            };
            match input.as_str() {
                "a" => return Ok(Some(GatewayPick::Local(SerialPortId::A))),
                "b" => return Ok(Some(GatewayPick::Local(SerialPortId::B))),
                "q" => return Ok(None),
                s => {
                    // A digit selects a remote port from the shown list.
                    if let Ok(n) = s.parse::<usize>()
                        && n >= 1
                        && n <= shown.len()
                    {
                        let picked = shown[n - 1].clone();
                        return Ok(Some(GatewayPick::Remote {
                            ip: picked.ip,
                            label: picked.label,
                        }));
                    }
                    self.show_error("Press A, B, a number, or Q.").await?;
                    continue;
                }
            }
            // Final eligibility for a LOCAL pick is re-checked by the
            // caller, so a dim port still returns (the user gets a
            // specific reason rather than a generic rejection).
        }
    }

    /// Bridge the telnet session directly to one of the configured
    /// serial ports.  Always presents an A/B picker first; the chosen
    /// port must be `enabled = true` with `mode = "console"`.
    ///
    /// The escape sequence is two consecutive ESC presses within 500 ms
    /// (PETSCII `<-` on Commodore terminals).  A single ESC is forwarded to
    /// the wire at once, so editors that need ESC (vi, ed) keep working.
    pub(in crate::telnet) async fn gateway_serial(&mut self) -> Result<(), std::io::Error> {
        // Always render a picker — even if only one port is eligible
        // — so the user can see both ports' status side-by-side and
        // the menu structure stays consistent regardless of config.
        match self.gateway_serial_picker().await? {
            None => Ok(()),
            Some(GatewayPick::Local(id)) => self.gateway_serial_local(id).await,
            Some(GatewayPick::Remote { ip, label }) => {
                self.gateway_serial_remote(ip, label).await
            }
        }
    }

    /// Bridge to a local serial port (the original Serial Gateway path).
    pub(in crate::telnet) async fn gateway_serial_local(
        &mut self,
        id: crate::config::SerialPortId,
    ) -> Result<(), std::io::Error> {
        // Bridging the modem-emulator's own port back into the session
        // that arrived over that very port would loop the user's
        // terminal to itself — a footgun.  Reject *only* that case: a
        // serial-arrived user may still bridge to a different port.
        // (The picker already marks the arrival port ineligible, so this
        // is the belt-and-braces guard against a stale pick.)
        if self.is_own_arrival_port(id) {
            self.show_error_lines(&[
                "Cannot bridge a serial port to",
                "itself.  Pick a different port.",
            ])
            .await?;
            return Ok(());
        }

        let cfg = config::get_config();
        let port_cfg = cfg.port(id).clone();
        // A console-mode target connects directly; a modem-mode target is
        // rung (peer-dial) and answers per its own AT rules.  Re-validate
        // under the picked id — mode/eligibility might have changed since
        // the picker rendered (operator could have toggled it elsewhere).
        // A Kermit-server port only ever serves on its own wire — it is
        // neither a console bridge target nor dialable — so it can't be
        // reached from here.  The picker already marks it ineligible, but
        // it still returns dim picks for the caller to re-validate, so
        // guard explicitly instead of falling into the modem-dial branch
        // (which would ring a port that never answers → misleading "busy").
        if port_cfg.mode == "kermit" {
            self.show_error_lines(&[
                "That port is a Kermit server.",
                "",
                "It serves on its own wire and",
                "can't be bridged or dialed here.",
            ])
            .await?;
            return Ok(());
        }
        // On a slave, a console port is dedicated to the master: it runs the
        // master-registration loop, so nothing would ever answer the bridge
        // request below and the session would wait on it for good (§9 #13).
        // The picker greys such a port but still returns it, like every dim
        // pick, so the guard has to be here (the ATD path has its own).
        if crate::serial::console_relayed_to_master(&cfg, id) {
            self.show_error_lines(&[
                "That port is relayed to the",
                "master gateway.",
                "",
                "Reach it from the master.",
            ])
            .await?;
            return Ok(());
        }
        let is_console = port_cfg.mode == "console";
        if is_console {
            if let Err(e) = crate::serial::check_console_bridge_eligible(&cfg, id) {
                self.show_error_lines(&["Could not acquire serial port:", "", e.as_str()])
                    .await?;
                return Ok(());
            }
        } else if !cfg.allow_peer_dial || !port_cfg.enabled || port_cfg.port.is_empty() {
            // Modem-mode target requires the peer-dial opt-in and a live port.
            self.show_error_lines(&[
                "That port can't be dialed.",
                "",
                "Enable peer-dial (Serial Config > P)",
                "and give the modem port a device.",
            ])
            .await?;
            return Ok(());
        }

        let esc_label = match self.terminal_type {
            TerminalType::Petscii => "<-",
            _ => "ESC",
        };

        self.clear_screen().await?;
        let sep = self.separator();
        self.send_line(&sep).await?;
        self.send_line(&format!(
            "  {}",
            self.yellow(&format!("SERIAL GATEWAY (PORT {})", id.label()))
        ))
        .await?;
        self.send_line(&sep).await?;
        self.send_line("").await?;
        // Stacked one value a row, and the path cut to fit: a by-id path
        // (`/dev/serial/by-id/usb-FTDI_...-if00-port0`) is ordinary and runs
        // past 40 columns.  The tail names the device, so the front goes.
        let path_room = if self.terminal_type == TerminalType::Petscii { 31 } else { 71 };
        self.send_line(&format!(
            "  Port: {}",
            self.amber(&crate::webbrowser::truncate_path_to_width(&port_cfg.port, path_room))
        ))
        .await?;
        self.send_line(&format!(
            "  Baud: {}",
            self.amber(&port_cfg.baud.to_string())
        ))
        .await?;
        self.send_line(&format!(
            "  Data: {}{}{} flow={}",
            port_cfg.databits,
            port_cfg.parity.chars().next().unwrap_or('N').to_uppercase(),
            port_cfg.stopbits,
            port_cfg.flowcontrol,
        ))
        .await?;
        // Said before the Y/N, not after connecting: the point of it is to be
        // read while there is still something to do about it.  Console mode
        // only, because that is the only mode that folds -- a modem-mode target
        // is reached by the peer-dial branch below and passes bytes through.
        // Shown only when the port actually folds: a warning that appears
        // whatever the setting says is one an operator learns to skip.
        if is_console {
            if let Some(warning) = crate::serial::erase_fold_transfer_warning(&port_cfg.backspace) {
                self.send_line("").await?;
                for line in warning {
                    self.send_line(&format!("  {}", self.yellow(line))).await?;
                }
            }
        }
        self.send_line("").await?;
        self.send_line(&format!(
            "  Press {} twice quickly to disconnect.",
            self.cyan(esc_label)
        ))
        .await?;
        self.send_gateway_esc_hint().await?;
        self.send_line("  A single ESC is forwarded so").await?;
        self.send_line("  editors like vi keep working.").await?;
        self.send_line("").await?;
        self.send(&format!(
            "  {} ",
            self.cyan("Connect now? (Y/N):")
        ))
        .await?;
        self.flush().await?;

        let confirm = match self.read_byte_filtered().await? {
            Some(b) => b,
            None => return Ok(()),
        };
        // Terminate the prompt line.  The user's terminal supplies
        // its own echo of `Y` (or its absence) — the gateway only
        // emits a CRLF here so subsequent output starts cleanly.
        self.send_line("").await?;
        if confirm != b'Y' && confirm != b'y' {
            return Ok(());
        }

        // Acquire the bridge BEFORE printing "Connected." so the
        // user doesn't see a confusing "Connected." followed
        // immediately by an acquisition error.  The request returns
        // quickly when the serial-manager loop is healthy (it polls
        // the slot every 150 ms).
        self.send_line(&format!(
            "  {}",
            self.dim(if is_console { "Acquiring serial port..." } else { "Ringing port..." })
        ))
        .await?;
        self.flush().await?;
        let bridge = if is_console {
            match crate::serial::request_console_bridge(id).await {
                Ok(b) => b,
                Err(e) => {
                    self.show_error_lines(&["Could not acquire serial port:", "", e.as_str()])
                        .await?;
                    return Ok(());
                }
            }
        } else {
            // Ring the modem-mode target; it answers per its own AT rules
            // (S0 auto-answer / manual ATA).  ~30 s covers the default
            // S0=5 at the 6 s ring cadence, plus a manual answer.
            use crate::serial::PeerCallOutcome;
            match crate::serial::request_peer_call(id, std::time::Duration::from_secs(30)).await {
                Ok(b) => b,
                Err(outcome) => {
                    let why = match outcome {
                        PeerCallOutcome::Busy => "That port is busy (in a call).",
                        PeerCallOutcome::NoAnswer => "No answer.",
                        _ => "The call could not be completed.",
                    };
                    self.show_error_lines(&["Could not connect:", "", why]).await?;
                    return Ok(());
                }
            }
        };

        self.send_line(&format!(
            "  {}",
            self.green("Connected.")
        ))
        .await?;
        self.send_line("").await?;
        self.flush().await?;

        let result = self.run_serial_console_loop(bridge).await;

        self.send_line("").await?;
        self.send_line(&format!(
            "  {}",
            self.yellow("Serial bridge closed.")
        ))
        .await?;
        self.send_line("").await?;
        self.send("  Press any key to continue.").await?;
        self.flush().await?;
        // Idle-timed by `wait_for_key` itself; a timeout ends the session.
        self.wait_for_key().await?;
        result
    }

    /// Bridge to a registered **remote** console port on a slave (§9 #12).
    /// The master reaches inward: claim the slave's idle registration
    /// channel, send the one-byte activate signal so the slave starts
    /// bridging its UART, then run the same console pump against the
    /// channel.  Dropping the stream at the end closes the channel, which
    /// the slave sees as end-of-bridge (it re-registers).
    pub(in crate::telnet) async fn gateway_serial_remote(
        &mut self,
        ip: IpAddr,
        label: String,
    ) -> Result<(), std::io::Error> {
        let esc_label = match self.terminal_type {
            TerminalType::Petscii => "<-",
            _ => "ESC",
        };
        self.clear_screen().await?;
        let sep = self.separator();
        self.send_line(&sep).await?;
        let title = truncate_to_width(&format!("REMOTE: {}@{}", label, ip), 36);
        self.send_line(&format!("  {}", self.yellow(&title))).await?;
        self.send_line(&sep).await?;
        self.send_line("").await?;
        self.send_line(&format!(
            "  Press {} twice quickly to disconnect.",
            self.cyan(esc_label)
        ))
        .await?;
        self.send_gateway_esc_hint().await?;
        // The same warning the local console screen gives, from the fact the
        // slave sent with its registration -- **this is the case the erase key
        // was first reported for**, a relayed port picked from a master, and it
        // is the one a master could not see: the slave folds in its own process,
        // so nothing here can read its config.
        //
        // Looked up rather than passed in, because this function is reached with
        // an address and the registry is what knows the rest.
        //
        // Silent when the slave did not say (`None` -- a slave older than the
        // third token), because inventing a warning is the same fault as
        // inventing a mode: it would train an operator to ignore the screen.
        // Silent too when the slave says the port is not console mode, since
        // nothing folds there -- but *not* silent when the mode is unknown and
        // the erase key folds, because that is a real risk we can name.
        let remote_erase = crate::relay::list_remote_ports()
            .into_iter()
            .find(|p| p.ip == ip && p.label == label)
            .and_then(|p| match p.mode.as_deref() {
                Some("console") | None => p.erase,
                Some(_) => None,
            });
        if let Some(setting) = remote_erase
            && let Some(warning) = crate::serial::erase_fold_transfer_warning(&setting)
        {
            self.send_line("").await?;
            for line in warning {
                self.send_line(&format!("  {}", self.yellow(line))).await?;
            }
        }
        self.send_line("").await?;
        self.send(&format!("  {} ", self.cyan("Connect now? (Y/N):")))
            .await?;
        self.flush().await?;
        let confirm = match self.read_byte_filtered().await? {
            Some(b) => b,
            None => return Ok(()),
        };
        self.send_line("").await?;
        if confirm != b'Y' && confirm != b'y' {
            return Ok(());
        }

        // Claim the registration channel (removing it from the registry so no
        // other master user can grab the same port), tell the slave a user
        // attached, and wait for it to say its port is bridging.
        //
        // **Through `claim_remote_peer` rather than open-coded here**, which it
        // used to be: since v2 the slave answers the activate byte with one of
        // its own, and a claimer that did not read it would hand the operator
        // that byte as the first character of the session.  The two copies of
        // claim+activate were the same rule written twice, and this is the
        // change that would have had to be made in both.
        let stream = match crate::relay::claim_remote_peer(ip, &label).await {
            crate::relay::PeerClaim::Answered(s) => s,
            crate::relay::PeerClaim::NotRegistered => {
                self.show_error_lines(&[
                    "That remote port is no longer",
                    "available (slave disconnected).",
                ])
                .await?;
                return Ok(());
            }
            // **The picker is not console-only**, which the first version of
            // this arm assumed -- the same wrong premise the comment at the
            // list-building site above was corrected for on 2026-08-23, and
            // reintroduced here within one release.  Modem ports and the CP/M
            // endpoint register through this path too, and those *can* be busy:
            // a remote modem already in a call answers `Busy`, which the old
            // wording reported as the slave having gone away.  So the outcome
            // is worded from itself.  Not as a modem result code -- `BUSY` and
            // `NO ANSWER` are for a device's AT layer and mean nothing on a
            // menu screen -- but in the words the operator's next move depends
            // on, since "it is in use" and "it is gone" call for different ones.
            crate::relay::PeerClaim::Failed(why) => {
                use crate::serial::PeerCallOutcome as O;
                // The literals are written at each call rather than matched
                // into one, because `test_show_error_literals_fit_petscii`
                // reads them out of the *call's* argument: bound to a variable
                // first, as they were, all six became invisible to it and the
                // scanner's own >50 floor is far too coarse to notice six
                // leaving.  They fit today; the guard is for whoever edits
                // them next.
                match why {
                    O::Busy => {
                        self.show_error_lines(&[
                            "That remote port is already",
                            "in a call. Try again later.",
                        ])
                        .await?
                    }
                    O::NoAnswer | O::Answered => {
                        self.show_error_lines(&[
                            "The device on that remote port",
                            "did not answer.",
                        ])
                        .await?
                    }
                    O::Error => {
                        self.show_error_lines(&[
                            "That remote port reported an",
                            "error and did not connect.",
                        ])
                        .await?
                    }
                }
                return Ok(());
            }
        };

        self.send_line(&format!("  {}", self.green("Connected."))).await?;
        self.send_line("").await?;
        self.flush().await?;

        let result = self.run_serial_console_loop(stream).await;

        self.send_line("").await?;
        self.send_line(&format!(
            "  {}",
            self.yellow("Remote serial bridge closed.")
        ))
        .await?;
        self.send_line("").await?;
        self.send("  Press any key to continue.").await?;
        self.flush().await?;
        // Idle-timed by `wait_for_key` itself; a timeout ends the session.
        self.wait_for_key().await?;
        result
    }

    /// Inner pump loop for the Serial Gateway.  Reads bytes from the
    /// telnet session and writes them to the serial bridge; reads
    /// bytes from the bridge and writes them back to the session.
    /// Exits cleanly on double-ESC or when either side closes.
    pub(in crate::telnet) async fn run_serial_console_loop(
        &mut self,
        bridge: tokio::io::DuplexStream,
    ) -> Result<(), std::io::Error> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut bridge_read, mut bridge_write) = tokio::io::split(bridge);

        // Whether the *local* user's link is telnet -- see `speaks_telnet`.
        let local_telnet = self.speaks_telnet();
        // Telnet command state across the select! below (see `InboundTelnet`).
        let mut inbound = InboundTelnet::default();
        let reader = &mut self.reader;
        let writer = &self.writer;
        let is_petscii = self.terminal_type == TerminalType::Petscii;
        // **Terminal type only, and never `gateway_filter()`.**  This bridge
        // briefly used the shared resolver, to give an operator some way to
        // switch off the back-arrow and cursor-key rewriting here as well.
        // That was wrong twice over, and both ways cost a C64 its session:
        //
        //   * `gateway_petscii_translate = false` means *the far end
        //     understands Commodores*.  A local serial device never does, so
        //     the answer here is always "translate".  Resolving to `Raw` took
        //     the case swap and the erase fold away with it, and a caller who
        //     had set the key for a PETSCII-aware BBS on the SSH Gateway then
        //     found every shifted letter arriving at their RC2014 as
        //     0xC1..0xDA with INST/DEL no longer erasing.
        //   * the per-port half is read from `serial_port_id`, the port the
        //     caller **dialled in on** -- which is not the port this bridge is
        //     connected to.  There is no sense in which that setting speaks
        //     for the device on the other end.
        //
        // So the key rewriting is unconditional here, deliberately and in
        // step with every other bridge: a C64's back-arrow is its ESC key
        // wherever it is typed, WordStar and vi on the far machine both want
        // one, and the banner says so.  The cost is the underscore, and it is
        // the same cost the SSH and Telnet Gateways already pay.
        let gw_filter = if is_petscii { GatewayFilter::Petscii } else { GatewayFilter::Ansi };
        let erase_char = self.erase_char;
        // Idle bound for the bridge (see gateway_ssh): disconnect a
        // half-open client so it can't pin the session's max_sessions
        // slot.  Zero disables it.
        let idle_timeout = self.idle_timeout;
        // The double-ESC rule: see `EscHold`.  It matters
        // as much here as on the network gateways -- this bridge is how a
        // real CP/M machine on the wire is reached, and WordStar and vi are
        // driven with the ESC key.
        let mut esc = EscHold::new();

        let mut bridge_buf = [0u8; 4096];

        loop {
            // A placeholder while nothing is held; that branch is disabled.
            esc.grace(tokio::time::Instant::now());
            let esc_at = esc.held_until()
                .unwrap_or_else(|| tokio::time::Instant::now() + GW_ESC_KEY);
            tokio::select! {
                _ = tokio::time::sleep(idle_timeout), if !idle_timeout.is_zero() => {
                    // Idle in both directions past the timeout window —
                    // disconnect so a half-open client can't pin the
                    // session and leak its max_sessions slot.
                    break;
                }
                _ = tokio::time::sleep_until(esc_at), if esc.held_until().is_some() => {
                    // The second ESC of a pair, and nothing followed it to
                    // make it a key: the user is leaving.
                    break;
                }
                event = read_gateway_event(reader, local_telnet, &mut inbound) => {
                    match event {
                        Ok(GatewayInboundEvent::Data(b)) => {
                            // ESC is forwarded like any other byte -- see
                            // `EscHold`.  Only a *consecutive* pair inside
                            // `GW_ESC_PAIR` leaves, and that pair's second
                            // byte is ours rather than the far machine's.
                            let mut keys = Vec::new();
                            match esc.key(b, is_petscii, tokio::time::Instant::now()) {
                                EscStep::Leave => break,
                                EscStep::Hold => continue,
                                EscStep::Release => gateway_input_for_remote(0x1B, gw_filter, erase_char, &mut keys),
                                EscStep::Pass => {}
                            }
                            gateway_input_for_remote(b, gw_filter, erase_char, &mut keys);
                            if bridge_write.write_all(&keys).await.is_err() {
                                break;
                            }
                            if bridge_write.flush().await.is_err() {
                                break;
                            }
                        }
                        Ok(GatewayInboundEvent::NawsResize(_, _)) => {
                            // No way to tell the wire about a window
                            // resize; ignore.
                        }
                        Ok(GatewayInboundEvent::Option(cmd, opt)) => {
                            if let Some(reply) = bridge_option_reply(cmd, opt, &mut self.neg_sent_will, &mut self.neg_sent_do)
                                && send_option_reply(writer, &reply).await.is_err()
                            {
                                break;
                            }
                        }
                        Ok(GatewayInboundEvent::Eof) => break,
                        Err(_) => break,
                    }
                }
                n = bridge_read.read(&mut bridge_buf) => {
                    match n {
                        Ok(0) => break,
                        Ok(n) => {
                            let data = &bridge_buf[..n];
                            let mut w = writer.lock().await;
                            // IAC-escaped only when the local user is on
                            // telnet -- see `speaks_telnet`.
                            if write_local_data(&mut **w, data, local_telnet).await.is_err() {
                                break;
                            }
                            if w.flush().await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }

        let _ = bridge_write.shutdown().await;
        // A command the user's client was half-way through stays ours, not
        // the caller's "Press any key" (see `InboundTelnet::finish`).
        inbound.finish(&mut *self.reader).await;
        Ok(())
    }
}
