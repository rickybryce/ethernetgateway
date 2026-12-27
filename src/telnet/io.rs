//! Session I/O primitives: telnet IAC-aware read/write, output helpers
//! (send/send_line/flush/clear), option negotiation + subnegotiation,
//! line/menu/password input loops, drain helpers, ZMODEM autostart
//! detection, and shared help/error paging.
//!
//! Split out of `telnet/mod.rs`; behaviour unchanged.

use super::*;

/// Where the local user's inbound telnet stream is inside a command, kept
/// **outside** the read future.
///
/// The gateway bridges read the user inside a `tokio::select!`, which drops
/// the losing branch's future.  The readers used to take a whole command in
/// one future, several reads deep, so a command split across TCP segments
/// while remote output streamed lost its first half: `IAC SB` read and then
/// dropped left `NAWS w w h h IAC SE` to be read as data and typed into the
/// remote shell, and a typed 0xFF (`IAC IAC`) split in two lost a byte and
/// swallowed the next keystroke.  Each read is now one byte, which a dropped
/// future never consumes, and the state lives here between calls.
#[derive(Default)]
pub(crate) struct InboundTelnet {
    state: InboundState,
    /// The WILL/WONT/DO/DONT whose option byte is next.
    cmd: u8,
    opt: u8,
    body: Vec<u8>,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum InboundState {
    #[default]
    Data,
    Iac,
    /// After WILL/WONT/DO/DONT: the option byte is next.
    Option,
    /// After IAC SB: the option code is next.
    SbOption,
    Sb,
    SbIac,
}

/// Where [`TelnetSession::session_read_byte`] is inside a telnet command,
/// kept on the session between calls so that any read of it may be dropped.
/// The session's counterpart of [`InboundTelnet`]: it answers AYT, IP, EC, EL
/// and the option negotiations itself, which the bridges' parser does not.
#[derive(Default)]
pub(in crate::telnet) enum SessionIac {
    #[default]
    Data,
    /// `IAC` read; the command byte is next.
    Cmd,
    /// `IAC WILL/WONT/DO/DONT` read; the option byte is next.
    Opt(u8),
    /// Inside `IAC SB`: the payload so far, and whether its last byte was IAC.
    Sb { payload: Vec<u8>, iac: bool },
}

/// One inbound byte's meaning once [`InboundTelnet`] has seen it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Inbound {
    Data(u8),
    Naws(u16, u16),
    /// `IAC WILL/WONT/DO/DONT <option>`: the command and the option.  A
    /// bridge answers it with [`bridge_option_reply`]; it used to be consumed
    /// unanswered, which RFC 1143 does not allow.
    Option(u8, u8),
    /// Part of a telnet command, consumed.
    Nothing,
}

impl InboundTelnet {
    /// Inside a subnegotiation, where every read is bounded (slowloris guard).
    fn in_sb(&self) -> bool {
        matches!(self.state, InboundState::SbOption | InboundState::Sb | InboundState::SbIac)
    }

    pub(crate) fn feed(&mut self, b: u8) -> Inbound {
        use InboundState as S;
        match self.state {
            S::Data if b == IAC => {
                self.state = S::Iac;
                Inbound::Nothing
            }
            S::Data => Inbound::Data(b),
            S::Iac => {
                self.state = match b {
                    IAC => {
                        self.state = S::Data;
                        return Inbound::Data(IAC);
                    }
                    SB => S::SbOption,
                    WILL..=DONT => {
                        self.cmd = b;
                        S::Option
                    }
                    // 2-byte command (NOP, DM, BRK, IP, AO, AYT, EC, EL, GA).
                    _ => S::Data,
                };
                Inbound::Nothing
            }
            S::Option => {
                self.state = S::Data;
                Inbound::Option(self.cmd, b)
            }
            S::SbOption => {
                self.opt = b;
                self.body.clear();
                self.state = S::Sb;
                Inbound::Nothing
            }
            S::Sb => {
                if b == IAC {
                    self.state = S::SbIac;
                } else if self.body.len() < MAX_SB_BODY_BYTES {
                    // Capped so a giant SB cannot grow memory; bytes past the
                    // cap are dropped while the scan for IAC SE goes on.
                    self.body.push(b);
                }
                Inbound::Nothing
            }
            S::SbIac => {
                self.state = S::Sb;
                if b == SE {
                    self.state = S::Data;
                    if self.opt == OPT_NAWS && self.body.len() == 4 {
                        let w = u16::from_be_bytes([self.body[0], self.body[1]]);
                        let h = u16::from_be_bytes([self.body[2], self.body[3]]);
                        return Inbound::Naws(w, h);
                    }
                } else if b == IAC && self.body.len() < MAX_SB_BODY_BYTES {
                    self.body.push(IAC);
                }
                Inbound::Nothing
            }
        }
    }

    /// Read the rest of a command a bridge left half-read when it ended, so
    /// the next prompt's reader -- which starts in data -- does not take its
    /// tail (a NAWS body, an option byte) as a keypress.  Bounded as a whole,
    /// like the session's `finish_iac`: one second for the rest of the
    /// command, however it arrives, and no more bytes than a capped
    /// subnegotiation can hold.  (A bound per byte let a peer that trickled
    /// a subnegotiation hold the prompt for most of an hour.)  What it gives
    /// up on is dropped, and the state starts afresh.  `next` is cancel-safe,
    /// so the timeout cannot tear a byte.
    pub(crate) async fn finish(&mut self, reader: &mut (dyn tokio::io::AsyncRead + Unpin + Send)) {
        const FINISH_WAIT: std::time::Duration = std::time::Duration::from_secs(1);
        let _ = tokio::time::timeout(FINISH_WAIT, async {
            for _ in 0..MAX_SB_BODY_BYTES + 8 {
                if self.state == InboundState::Data {
                    return;
                }
                match self.next(reader).await {
                    Ok(Some(_)) => {}
                    _ => return,
                }
            }
        })
        .await;
        self.state = InboundState::Data;
    }

    /// The next byte's meaning, reading one byte at a time (cancel-safe: see
    /// the type).  `None` is a closed connection -- or a subnegotiation
    /// stalled past `SB_DRAIN_TIMEOUT`, treated as one.
    pub(crate) async fn next(
        &mut self,
        reader: &mut (dyn tokio::io::AsyncRead + Unpin + Send),
    ) -> Result<Option<Inbound>, std::io::Error> {
        let mut buf = [0u8; 1];
        let n = if self.in_sb() {
            match tokio::time::timeout(SB_DRAIN_TIMEOUT, reader.read(&mut buf)).await {
                Err(_) => return Ok(None),
                Ok(r) => r?,
            }
        } else {
            reader.read(&mut buf).await?
        };
        if n == 0 {
            return Ok(None);
        }
        Ok(Some(self.feed(buf[0])))
    }
}

/// What a bridge answers to the caller's `IAC <cmd> <opt>` mid-bridge, per
/// RFC 1143, updating the session's record of what is agreed (`will`: we
/// send it; `do_`: the caller sends it -- the session's `neg_sent_will` /
/// `neg_sent_do`).  `None` is no reply: the request only confirms what is
/// already agreed, or asks to end what was never on.  Replying to those would
/// loop with a peer that answers every reply.
///
/// The bridge's policy, narrower than the session's own: **BINARY** is agreed
/// both ways (the gateways pass 8-bit data; the SSH Gateway also stops folding
/// CR LF for a caller sending BINARY), **NAWS** is accepted (the bridges read
/// its window size), a **TIMING-MARK** is answered as the mark it is, and
/// anything else not already agreed is refused.  Ending an option is always
/// agreed to (RFC 854: a party may always disable).  TTYPE and STATUS, which
/// the session agrees to at its prompts, are refused here: each needs a
/// subnegotiation a bridge does not hold.
pub(crate) fn bridge_option_reply(cmd: u8, opt: u8, will: &mut [bool; 256], do_: &mut [bool; 256]) -> Option<[u8; 3]> {
    let i = opt as usize;
    match cmd {
        WILL if do_[i] => None,
        WILL if opt == OPT_BINARY || opt == OPT_NAWS => {
            do_[i] = true;
            Some([IAC, DO, opt])
        }
        WILL => Some([IAC, DONT, opt]),
        DO if opt == OPT_TIMING_MARK => Some([IAC, WILL, opt]),
        DO if will[i] => None,
        DO if opt == OPT_BINARY => {
            will[i] = true;
            Some([IAC, WILL, opt])
        }
        DO => Some([IAC, WONT, opt]),
        WONT if do_[i] => {
            do_[i] = false;
            Some([IAC, DONT, opt])
        }
        DONT if will[i] => {
            will[i] = false;
            Some([IAC, WONT, opt])
        }
        _ => None,
    }
}

/// Send a [`bridge_option_reply`] to the caller: protocol bytes, so written
/// as they are (no IAC doubling), whole under the writer's lock.
pub(crate) async fn send_option_reply(writer: &SharedWriter, reply: &[u8]) -> std::io::Result<()> {
    let mut w = writer.lock().await;
    w.write_all(reply).await?;
    w.flush().await
}

/// Read a single byte, filtering out telnet IAC protocol sequences (all of
/// them, NAWS included).  `IAC IAC` is a data 0xFF.  Without `filter_iac`
/// every byte is data.  Cancel-safe given the same `inbound` each call.
#[cfg(test)]
pub(crate) async fn read_byte_iac_filtered(
    reader: &mut (dyn tokio::io::AsyncRead + Unpin + Send),
    filter_iac: bool,
    inbound: &mut InboundTelnet,
) -> Result<Option<u8>, std::io::Error> {
    if !filter_iac {
        let mut buf = [0u8; 1];
        return match reader.read(&mut buf).await? {
            0 => Ok(None),
            _ => Ok(Some(buf[0])),
        };
    }
    loop {
        match inbound.next(reader).await? {
            None => return Ok(None),
            Some(Inbound::Data(b)) => return Ok(Some(b)),
            Some(_) => {}
        }
    }
}

/// Write `bytes` to `w`, doubling any 0xFF as IAC IAC per RFC 854.  Used
/// by the outgoing telnet gateway in both directions so that literal 0xFF
/// data bytes survive the wire without being mistaken for IAC.
pub(crate) async fn write_telnet_data<W>(w: &mut W, bytes: &[u8]) -> std::io::Result<()>
where
    W: AsyncWriteExt + Unpin + ?Sized,
{
    let mut last = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if b == IAC {
            if last < i {
                w.write_all(&bytes[last..i]).await?;
            }
            w.write_all(&[IAC, IAC]).await?;
            last = i + 1;
        }
    }
    if last < bytes.len() {
        w.write_all(&bytes[last..]).await?;
    }
    Ok(())
}

/// Write `bytes` to the local user, IAC-escaped only if their link is telnet.
///
/// The gateways' half of [`TelnetSession::speaks_telnet`]: an SSH or serial
/// user's link is 8-bit clean, so doubling `0xFF` there delivers two bytes
/// where the remote sent one -- invisible in text, fatal to any file transfer
/// run through the gateway.
pub(crate) async fn write_local_data<W>(w: &mut W, bytes: &[u8], telnet: bool) -> std::io::Result<()>
where
    W: AsyncWriteExt + Unpin + ?Sized,
{
    if telnet {
        write_telnet_data(w, bytes).await
    } else {
        w.write_all(bytes).await
    }
}

impl TelnetSession {
    // ─── I/O helpers ───────────────────────────────────────

    pub(in crate::telnet) async fn send(&mut self, text: &str) -> Result<(), std::io::Error> {
        let bytes = self.screen_bytes(text);
        self.send_raw(&bytes).await
    }

    /// The bytes [`send`](Self::send) puts on the wire for `text`: case-swapped
    /// and Latin-1 on PETSCII, as-is otherwise.  For the rare screen that has
    /// to write while `self` is split into a reader and a writer.
    pub(in crate::telnet) fn screen_bytes<'a>(&self, text: &'a str) -> std::borrow::Cow<'a, [u8]> {
        match self.terminal_type {
            TerminalType::Petscii => to_latin1_bytes(&swap_case_for_petscii(text)).into(),
            _ => text.as_bytes().into(),
        }
    }

    pub(in crate::telnet) async fn send_line(&mut self, text: &str) -> Result<(), std::io::Error> {
        let line = format!("{}\r\n", text);
        self.send(&line).await
    }

    /// Write user-data bytes to the session. In telnet mode, any 0xFF
    /// data byte is escaped as IAC IAC (0xFF 0xFF) per RFC 854 so the
    /// peer doesn't misinterpret it as the start of a protocol command.
    /// Serial and SSH sessions don't speak the IAC protocol, so bytes
    /// pass through unchanged there.
    pub(in crate::telnet) async fn send_raw(&mut self, bytes: &[u8]) -> Result<(), std::io::Error> {
        // Outbound half of the key trace.  One bounded line per *write*, not
        // per byte: a screen paint is one write of a few hundred bytes, and a
        // byte-per-line trace of that is unreadable and would evict everything
        // around it.  Answers "what did the gateway say, and when did it stop
        // saying it" -- which is the question a hangup raises.
        if self.trace_bytes {
            glog!("cpmkey TX {} bytes: {}", bytes.len(), super::cpm_emu::render_bytes(bytes, 48));
        }
        let needs_escape = self.speaks_telnet();
        if !needs_escape || !bytes.contains(&IAC) {
            return self.writer.lock().await.write_all(bytes).await;
        }
        let mut escaped = Vec::with_capacity(bytes.len() + 1);
        for &b in bytes {
            escaped.push(b);
            if b == IAC {
                escaped.push(IAC);
            }
        }
        self.writer.lock().await.write_all(&escaped).await
    }

    /// Write raw telnet-protocol bytes (IAC sequences) without any data
    /// escaping. Use only for sending IAC commands and option
    /// negotiation where 0xFF bytes are intentional.
    pub(in crate::telnet) async fn send_telnet_protocol(&mut self, bytes: &[u8]) -> Result<(), std::io::Error> {
        self.writer.lock().await.write_all(bytes).await
    }

    pub(in crate::telnet) async fn flush(&mut self) -> Result<(), std::io::Error> {
        self.writer.lock().await.flush().await
    }

    pub(in crate::telnet) async fn clear_screen(&mut self) -> Result<(), std::io::Error> {
        self.tell_of_a_failed_save().await?;
        match self.terminal_type {
            TerminalType::Petscii => self.send_raw(&[PETSCII_CLEAR]).await,
            TerminalType::Ansi => self.send_raw(ANSI_CLEAR.as_bytes()).await,
            TerminalType::Ascii => self.send_raw(b"\r\n\r\n\r\n").await,
        }
    }

    pub(in crate::telnet) async fn read_byte_filtered(&mut self) -> Result<Option<u8>, std::io::Error> {
        self.read_byte_filtered_muted(false).await
    }

    /// `read_byte_filtered`, with the byte trace suppressed.
    ///
    /// Exists for exactly one caller -- the password branch of
    /// `read_input_loop_end` -- and takes the flag as an argument rather than
    /// reading a field on the session so that the mute cannot outlive the
    /// prompt it belongs to.  A `?` anywhere in that loop would leak a field.
    async fn read_byte_filtered_muted(&mut self, mute: bool) -> Result<Option<u8>, std::io::Error> {
        if self.idle_timeout.is_zero() {
            self.session_read_byte_muted(mute).await
        } else {
            match tokio::time::timeout(self.idle_timeout, self.session_read_byte_muted(mute)).await {
                Ok(result) => result,
                Err(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "idle timeout",
                )),
            }
        }
    }

    /// Read a single data byte from the session -- see
    /// `session_read_byte_inner` -- through the byte trace.
    ///
    /// Byte trace wrapper.  Every session byte -- telnet, SSH or serial --
    /// passes through here, whichever reader eventually consumes it, so this
    /// is the one place that can answer "what did the gateway actually receive
    /// when that key was pressed".
    ///
    /// It had to be here rather than in the CP/M console reader: the emulator's
    /// `A>` prompt reads its command line with `get_line_input`, so a trace in
    /// `cpmemu_conin` sees nothing at all until a guest program is running --
    /// which is exactly the mistake this wrapper exists to undo.
    ///
    /// Costs one `bool` load per byte when disarmed.
    ///
    /// **What it must never record is a password.** This wrapper sits under
    /// *every* prompt in the gateway, `get_password_input` among them, so with
    /// the trace armed the telnet login, the SSH gateway's remote password and
    /// the Groq API key would each be written to the log one byte per line --
    /// and `log_to_file` ships enabled, with the same buffer served at
    /// `/logs`.  An operator turning on a keystroke diagnostic is not
    /// consenting to that.  So the password branch of `read_input_loop_end`
    /// reads through `session_read_byte_muted` instead; see there for why the
    /// mute is an argument rather than a field.
    pub(in crate::telnet) async fn session_read_byte(&mut self) -> Result<Option<u8>, std::io::Error> {
        self.session_read_byte_muted(false).await
    }

    /// `session_read_byte`, optionally without the trace.  See the note above.
    async fn session_read_byte_muted(&mut self, mute: bool) -> Result<Option<u8>, std::io::Error> {
        let r = self.session_read_byte_inner().await;
        if self.trace_bytes && !mute {
            match &r {
                Ok(Some(b)) => {
                    glog!("cpmkey WIRE {} (0x{:02X})", super::cpm_emu::keyname(*b), b)
                }
                // `Ok(None)` is deliberately NOT logged.  An enabled serial
                // port with no call in progress polls a closed read constantly
                // -- measured at ~35 lines a minute on the live Pi, which is
                // pure noise in an operator's log and would eventually evict
                // the keystrokes this exists to capture.  A real disconnect is
                // already reported by the session layer.
                Ok(None) => {}
                Err(e) => glog!("cpmkey WIRE <error: {}>", e.kind()),
            }
        }
        r
    }

    /// Read a single data byte from the session. In telnet mode, IAC
    /// sequences are consumed transparently, and option requests are
    /// answered by [`Self::handle_telnet_option`]. AYT (Are You There) gets a
    /// visible reply. IP (Interrupt Process) and BRK (Break) surface as the
    /// terminal's ESC byte so callers treat them like a Ctrl+C / ESC.
    async fn session_read_byte_inner(&mut self) -> Result<Option<u8>, std::io::Error> {
        if let Some(b) = self.pushback.take() {
            // A pushed-back byte is a real one, so it decides what "straight
            // after a CR" means for the next call as much as a freshly read
            // byte does.  Without this the flag could survive across it and
            // drop a NUL that followed something else entirely -- narrow, but
            // `drain_trailing_eol` pushes back precisely in the middle of the
            // CR-NUL sequences this is about.
            self.last_was_cr = b == b'\r';
            return Ok(Some(b));
        }
        let filter_iac = self.speaks_telnet();
        loop {
            if let Some(out) = self.iac_step(filter_iac).await? {
                return Ok(out);
            }
        }
    }

    /// One byte of [`TelnetSession::session_read_byte`]: `Some(answer)` when
    /// the read is decided, `None` when it goes on (a byte of a telnet command,
    /// a dropped NUL).  Its own function so [`TelnetSession::finish_iac`] can
    /// step to the end of a command and no further.
    async fn iac_step(&mut self, filter_iac: bool) -> Result<Option<Option<u8>>, std::io::Error> {
        let mut buf = [0u8; 1];
        // **Every await below reads one byte, and where it is in a telnet
        // command lives on the session (`iac_resume`) between calls**, so a
        // read dropped anywhere -- the 20 ms drain after Enter, the 50 ms
        // drains, the idle and detection timeouts, the CP/M `poll_once`
        // -- resumes exactly where it stopped.  Only the IAC-to-command
        // split used to be resumable; a NAWS whose tail arrived after a
        // drain gave up was read as `0 80 0 24 IAC SE` keystrokes, the
        // defect the bridges' `InboundTelnet` was built to end.
        let stage = match &self.iac_resume {
            SessionIac::Data => 0,
            SessionIac::Cmd => 1,
            SessionIac::Opt(_) => 2,
            SessionIac::Sb { .. } => 3,
        };
        match stage {
            0 => {
                if self.reader.read(&mut buf).await? == 0 {
                    self.peer_eof = true;
                    return Ok(Some(None));
                }
                let byte = buf[0];
                if !filter_iac {
                    // Serial and SSH carry no NVT encoding: a bare CR is a
                    // bare CR there, so a NUL after one is the peer's own
                    // byte -- and this path also carries a file being fed
                    // into a booted guest's console, where dropping a 0x00
                    // would corrupt it.
                    self.last_was_cr = false;
                    return Ok(Some(Some(byte)));
                }
                if byte != IAC {
                    // Drop the NUL of an RFC 854 `CR NUL` pair.  It is how
                    // a telnet client spells a bare CR, not a byte the user
                    // typed, and passing it on printed `^@` at a booted
                    // CP/M prompt.  Only ever one, and only straight after
                    // a CR: a NUL anywhere else is the peer's own and is
                    // passed through.
                    //
                    // The LF of a `CR LF` pair is deliberately NOT dropped.
                    // That one is a real newline to plenty of guest
                    // software, and no client sends it as padding.
                    let was_cr = std::mem::replace(&mut self.last_was_cr, byte == b'\r');
                    if was_cr && byte == 0 {
                        return Ok(None);
                    }
                    return Ok(Some(Some(byte)));
                }
                self.iac_resume = SessionIac::Cmd;
            }
            1 => {
                if self.reader.read(&mut buf).await? == 0 {
                    self.iac_resume = SessionIac::Data;
                    self.peer_eof = true;
                    return Ok(Some(None));
                }
                let cmd = buf[0];
                self.iac_resume = SessionIac::Data;
                match cmd {
                    IAC => {
                        // A byte delivered to the caller, so it decides
                        // what comes "straight after a CR" -- without this
                        // the flag survived across it and a genuine NUL
                        // after an escaped 0xFF was dropped as padding.
                        // Same for the branches below that return a byte.
                        self.last_was_cr = false;
                        return Ok(Some(Some(IAC))); // escaped data 0xFF
                    }
                    SB => {
                        self.telnet_negotiated = true;
                        self.iac_resume = SessionIac::Sb { payload: Vec::with_capacity(32), iac: false };
                    }
                    WILL | WONT | DO | DONT => {
                        self.telnet_negotiated = true;
                        self.iac_resume = SessionIac::Opt(cmd);
                    }
                    AYT => {
                        // Through send_line so PETSCII case-swap applies if
                        // the terminal type is known.
                        self.send_line("[Yes]").await?;
                        self.flush().await?;
                    }
                    IP | BRK => {
                        let esc = if self.terminal_type == TerminalType::Petscii {
                            0x5F
                        } else {
                            0x1B
                        };
                        self.last_was_cr = false;
                        return Ok(Some(Some(esc)));
                    }
                    EC => {
                        // RFC 854: delete the last received character.  Our
                        // architecture has no low-level input buffer, so
                        // translate to DEL (0x7F); the line-input layer
                        // already handles this as backspace.
                        self.last_was_cr = false;
                        return Ok(Some(Some(0x7F)));
                    }
                    EL => {
                        // RFC 854: delete everything on the current line.
                        // Translate to NAK (0x15); the line-input loop
                        // treats this as "erase-line."
                        self.last_was_cr = false;
                        return Ok(Some(Some(LINE_ERASE_BYTE)));
                    }
                    _ => {
                        // NOP (241), DM (242), AO (245), GA (249) —
                        // consumed.
                        //
                        // DM is the SYNCH marker (RFC 854 §3).  Proper
                        // SYNCH requires reading TCP urgent-mode data; we
                        // do not implement that, so DM is informational
                        // only.
                    }
                }
            }
            2 => {
                let SessionIac::Opt(cmd) = self.iac_resume else { unreachable!("stage 2") };
                if self.reader.read(&mut buf).await? == 0 {
                    self.iac_resume = SessionIac::Data;
                    self.peer_eof = true;
                    return Ok(Some(None));
                }
                self.iac_resume = SessionIac::Data;
                self.handle_telnet_option(cmd, buf[0]).await?;
            }
            _ => {
                // Inside `IAC SB`: each read bounded by `SB_DRAIN_TIMEOUT`
                // (slowloris guard).  A peer that sends `IAC SB <opt>` and
                // stalls without `IAC SE` must not pin the session task
                // and its `max_sessions` slot; independent of
                // `idle_timeout_secs`, which can be 0.  A stall is treated
                // as a closed connection -- but not marked `peer_eof`: a
                // slow peer is not a gone one, and a real EOF is seen by
                // the next read, which does mark it.
                match tokio::time::timeout(SB_DRAIN_TIMEOUT, self.reader.read(&mut buf)).await {
                    Err(_) | Ok(Ok(0)) => {
                        self.iac_resume = SessionIac::Data;
                        return Ok(Some(None));
                    }
                    Ok(Err(e)) => {
                        self.iac_resume = SessionIac::Data;
                        return Err(e);
                    }
                    Ok(Ok(_)) => {}
                }
                let b = buf[0];
                let SessionIac::Sb { payload, iac } = &mut self.iac_resume else {
                    unreachable!("stage 3")
                };
                if std::mem::take(iac) {
                    match b {
                        SE => {
                            let payload = std::mem::take(payload);
                            self.iac_resume = SessionIac::Data;
                            if let Some((opt, body)) = payload.split_first() {
                                self.handle_subnegotiation(*opt, body).await?;
                            }
                        }
                        IAC if payload.len() < 512 => payload.push(IAC),
                        // Malformed, or past the cap -- keep scanning for
                        // IAC SE.
                        _ => {}
                    }
                } else if b == IAC {
                    *iac = true;
                } else if payload.len() < 512 {
                    payload.push(b);
                }
            }
        }
        Ok(None)
    }

    /// Reply to peer WILL/WONT/DO/DONT per RFC 855. Options we want
    /// enabled (ECHO, SGA on our side; SGA, TTYPE, NAWS on peer's side)
    /// treat the matching ack as a no-op. BINARY is agreed both ways, DO
    /// STATUS gets WILL, and DO TIMING-MARK gets a WILL every time (it marks
    /// a point in the stream, not a mode). Everything else is refused
    /// once. DONT/WONT get a matching ack only if we had actually
    /// advertised the corresponding WILL/DO.
    pub(in crate::telnet) async fn handle_telnet_option(
        &mut self,
        cmd: u8,
        opt: u8,
    ) -> Result<(), std::io::Error> {
        match cmd {
            // **RFC 856 BINARY: agree, both ways.**  A transfer's bytes are
            // 8-bit data and this server already treats them that way -- it
            // applies no NVT CR-NUL stuffing (see `tnio`) -- so refusing the
            // option told a peer the opposite of what we do.  An NVT-conformant
            // peer then applies text rules to Punter/XMODEM/ZMODEM blocks and
            // the transfer fails in a way that looks like a protocol bug:
            // measured with a real NovaTerm, byte-perfect over serial and
            // stuck on block 0 through a telnet peer that had just been told
            // `DONT BINARY`.
            DO if opt == OPT_BINARY => {
                if !self.neg_sent_will[OPT_BINARY as usize] {
                    self.neg_sent_will[OPT_BINARY as usize] = true;
                    self.send_telnet_protocol(&[IAC, WILL, OPT_BINARY]).await?;
                    self.flush().await?;
                }
            }
            DONT if opt == OPT_BINARY => {
                // The peer withdrew it; stop claiming we send binary.  Our own
                // bytes do not change -- there is no text mode to fall back to
                // for a file -- but the negotiation state must stay honest.
                if self.neg_sent_will[OPT_BINARY as usize] {
                    self.neg_sent_will[OPT_BINARY as usize] = false;
                    self.send_telnet_protocol(&[IAC, WONT, OPT_BINARY]).await?;
                    self.flush().await?;
                }
            }
            WILL if opt == OPT_BINARY => {
                if !self.neg_sent_do[OPT_BINARY as usize] {
                    self.neg_sent_do[OPT_BINARY as usize] = true;
                    self.send_telnet_protocol(&[IAC, DO, OPT_BINARY]).await?;
                    self.flush().await?;
                }
            }
            WONT if opt == OPT_BINARY => {
                if self.neg_sent_do[OPT_BINARY as usize] {
                    self.neg_sent_do[OPT_BINARY as usize] = false;
                    self.send_telnet_protocol(&[IAC, DONT, OPT_BINARY]).await?;
                    self.flush().await?;
                }
            }
            DO if opt == OPT_TIMING_MARK => {
                // RFC 860: DO TIMING-MARK is a one-shot synchronization
                // request — reply with WILL TIMING-MARK *after* we have
                // flushed whatever output was queued when the DO arrived.
                // The WILL response is itself the mark; no persistent
                // state (so we don't set neg_sent_will).
                self.flush().await?;
                self.send_telnet_protocol(&[IAC, WILL, OPT_TIMING_MARK]).await?;
                self.flush().await?;
            }
            DONT if opt == OPT_TIMING_MARK => {
                // RFC 860: DONT TIMING-MARK has no action to ack since
                // we never maintain the option as enabled.
            }
            DO if opt == OPT_STATUS => {
                // RFC 859: agree to act as the status sender.  Mark
                // neg_sent_will so the peer's future DOs are treated as
                // acks and we don't loop.  A later SB STATUS SEND will
                // trigger the actual state dump.
                if !self.neg_sent_will[OPT_STATUS as usize] {
                    self.neg_sent_will[OPT_STATUS as usize] = true;
                    self.send_telnet_protocol(&[IAC, WILL, OPT_STATUS]).await?;
                    self.flush().await?;
                }
            }
            DONT if opt == OPT_STATUS => {
                // Peer withdraws the status-sender role.  Ack with WONT
                // only if we had asserted WILL.
                if self.neg_sent_will[OPT_STATUS as usize] {
                    self.neg_sent_will[OPT_STATUS as usize] = false;
                    self.send_telnet_protocol(&[IAC, WONT, OPT_STATUS]).await?;
                    self.flush().await?;
                }
            }
            WILL if opt == OPT_STATUS => {
                // We don't request status from clients — refuse.
                if !self.neg_sent_dont[OPT_STATUS as usize] {
                    self.neg_sent_dont[OPT_STATUS as usize] = true;
                    self.send_telnet_protocol(&[IAC, DONT, OPT_STATUS]).await?;
                    self.flush().await?;
                }
            }
            DO => {
                // If we already advertised WILL for opt, peer's DO is an
                // acknowledgement — no reply needed.
                if self.neg_sent_will[opt as usize] {
                    return Ok(());
                }
                // The two we offer at connect: a client that turned one off may
                // turn it on again.
                if opt == OPT_ECHO || opt == OPT_SGA {
                    self.neg_sent_will[opt as usize] = true;
                    self.send_telnet_protocol(&[IAC, WILL, opt]).await?;
                    self.flush().await?;
                    return Ok(());
                }
                if self.neg_sent_wont[opt as usize] {
                    return Ok(());
                }
                self.neg_sent_wont[opt as usize] = true;
                self.send_telnet_protocol(&[IAC, WONT, opt]).await?;
                self.flush().await?;
            }
            WILL => {
                // If we already advertised DO for opt, peer's WILL is an
                // acknowledgement — no reply needed.
                if self.neg_sent_do[opt as usize] && opt != OPT_TTYPE {
                    // TTYPE still needs SB SEND on first WILL so we can
                    // request the name; handled below.
                    return Ok(());
                }
                if opt == OPT_TTYPE {
                    if !self.neg_sent_do[opt as usize] {
                        self.neg_sent_do[opt as usize] = true;
                        self.send_telnet_protocol(&[IAC, DO, OPT_TTYPE]).await?;
                    }
                    if !self.ttype_matched {
                        self.send_telnet_protocol(&[
                            IAC, SB, OPT_TTYPE, TTYPE_SEND, IAC, SE,
                        ])
                        .await?;
                    }
                    self.flush().await?;
                    return Ok(());
                }
                if opt == OPT_NAWS || opt == OPT_SGA {
                    // Not on yet, or on again after the client turned it off.
                    self.neg_sent_do[opt as usize] = true;
                    self.send_telnet_protocol(&[IAC, DO, opt]).await?;
                    self.flush().await?;
                    return Ok(());
                }
                if self.neg_sent_dont[opt as usize] {
                    return Ok(());
                }
                self.neg_sent_dont[opt as usize] = true;
                self.send_telnet_protocol(&[IAC, DONT, opt]).await?;
                self.flush().await?;
            }
            DONT => {
                // Acknowledge with WONT only if we had previously
                // advertised WILL for opt.  The record goes back to "off",
                // as the bridges keep it: left on, a later DO was taken for
                // an acknowledgement and never answered.
                if self.neg_sent_will[opt as usize] {
                    self.neg_sent_will[opt as usize] = false;
                    self.send_telnet_protocol(&[IAC, WONT, opt]).await?;
                    self.flush().await?;
                }
            }
            WONT => {
                // Acknowledge with DONT only if we had previously
                // advertised DO for opt; then it is off, as above.
                if self.neg_sent_do[opt as usize] {
                    self.neg_sent_do[opt as usize] = false;
                    self.send_telnet_protocol(&[IAC, DONT, opt]).await?;
                    self.flush().await?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Process a completed subnegotiation. `body` is the payload after
    /// the option code. TTYPE IS sets terminal_type if the reported
    /// name is recognized; NAWS stores the reported window dimensions.
    pub(in crate::telnet) async fn handle_subnegotiation(
        &mut self,
        opt: u8,
        body: &[u8],
    ) -> Result<(), std::io::Error> {
        match opt {
            OPT_TTYPE => {
                if body.first().copied() == Some(TTYPE_IS) {
                    let name: String = body[1..].iter().map(|&b| b as char).collect();
                    // Shared with the SSH pty request, which carries the same
                    // fact as `TERM`.  One function, because two places
                    // deciding what an announced terminal name means is how
                    // the two transports come to disagree — and it already
                    // records an unrecognised name for the gateway-debug
                    // diagnostic and leaves `ttype_matched` false so the
                    // client is still asked.
                    self.note_announced_terminal(&name);
                }
            }
            OPT_STATUS => {
                // RFC 859: only the SEND request needs a response.  The
                // IS variant (a peer dumping its state to us) is ignored
                // — we don't maintain a model of peer options.
                if body.first().copied() == Some(STATUS_SEND)
                    && self.neg_sent_will[OPT_STATUS as usize]
                {
                    self.send_status_is().await?;
                }
            }
            OPT_NAWS => {
                if body.len() >= 4 {
                    let w = u16::from_be_bytes([body[0], body[1]]);
                    let h = u16::from_be_bytes([body[2], body[3]]);
                    if w > 0 {
                        self.window_width = Some(w);
                    }
                    if h > 0 {
                        self.window_height = Some(h);
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Emit `IAC SB STATUS IS <state> IAC SE` in response to a peer's
    /// `IAC SB STATUS SEND IAC SE` (RFC 859).
    ///
    /// The state body is a concatenation of `WILL opt` and `DO opt`
    /// triplets for every option we have advertised and not had denied.
    /// Any 0xFF byte inside the body (none of our opts are 0xFF, but the
    /// RFC requires it) is doubled per IAC escaping rules.
    pub(in crate::telnet) async fn send_status_is(&mut self) -> Result<(), std::io::Error> {
        let mut body = vec![IAC, SB, OPT_STATUS, STATUS_IS];
        for opt in 0u8..=255u8 {
            let idx = opt as usize;
            if self.neg_sent_will[idx] && !self.neg_sent_wont[idx] {
                body.push(WILL);
                if opt == IAC {
                    body.push(IAC);
                }
                body.push(opt);
            }
            if self.neg_sent_do[idx] && !self.neg_sent_dont[idx] {
                body.push(DO);
                if opt == IAC {
                    body.push(IAC);
                }
                body.push(opt);
            }
            if opt == 255 {
                break;
            }
        }
        body.push(IAC);
        body.push(SE);
        self.send_telnet_protocol(&body).await?;
        self.flush().await
    }

    /// Consume up to `max` immediately-queued CR/LF/NUL bytes left behind by a
    /// linemode telnet client (e.g. the `\n` of a CRLF pair, or the `\0` of the
    /// NVT `CR NUL` that a telnet client sends for a bare Enter, after a menu
    /// selection or line submit). Uses a short read timeout so nothing is eaten
    /// in char-at-a-time mode. Any other byte seen is pushed back for the next
    /// real input call, so no keystrokes are lost.
    ///
    /// The NUL matters for the CP/M emulator: without draining it, the `\0` of
    /// a `CR NUL` Enter lingered as `pushback` past the command-line read and
    /// was then consumed by the launched program's first console read (e.g. a
    /// `Y/N` prompt read via BDOS 1/6), skipping the prompt.
    pub(in crate::telnet) async fn drain_trailing_eol(&mut self, max: usize) {
        self.drain_trailing_eol_muted(max, false).await
    }

    /// After an Enter answered a key prompt: drop the LF (or NUL) of its CR LF
    /// and nothing else.  Unlike `drain_trailing_eol` a second CR is kept --
    /// it is a second Enter, pasted or typed fast, and answers the next page.
    pub(in crate::telnet) async fn drain_lf_after_cr(&mut self) {
        if self.pushback.is_some() {
            return;
        }
        match tokio::time::timeout(std::time::Duration::from_millis(20), self.session_read_byte()).await {
            Ok(Ok(Some(b'\n' | 0))) => {}
            Ok(Ok(Some(b))) => self.pushback = Some(b),
            // A read dropped on the timeout can leave a telnet command half
            // read (a NAWS from a resize at the same moment): settled, as
            // `drain_trailing_eol` settles it, so the next reader starts in data.
            _ => self.finish_iac().await,
        }
    }

    /// `drain_trailing_eol`, with the byte trace suppressed.
    ///
    /// The password prompt needs this: the drain runs *after* the terminating
    /// CR and reads the first byte of whatever follows before pushing it back,
    /// so on a pasted `secret1\rsecret2\r` the leading character of the second
    /// secret would be traced.  Muting only the loop above and not its drain
    /// leaves the claim "suppressed for the duration of the prompt" untrue at
    /// exactly one byte.
    pub(in crate::telnet) async fn drain_trailing_eol_muted(&mut self, max: usize, mute: bool) {
        if self.pushback.is_some() {
            return;
        }
        for _ in 0..max {
            let res = tokio::time::timeout(
                std::time::Duration::from_millis(20),
                self.session_read_byte_muted(mute),
            )
            .await;
            match res {
                Ok(Ok(Some(b))) if b == b'\r' || b == b'\n' || b == 0 => continue,
                Ok(Ok(Some(b))) => {
                    self.pushback = Some(b);
                    return;
                }
                _ => {
                    self.finish_iac().await;
                    return;
                }
            }
        }
    }

    /// Settle a telnet command a dropped read left half-read.
    ///
    /// The drains end by dropping a read on a timeout, and their callers often
    /// hand the raw reader straight on -- to a gateway bridge's
    /// `InboundTelnet` or a transfer's `tnio`, which start from data.  Left
    /// mid-command, the rest of it reached that parser as data (a NAWS body
    /// into a remote shell or a protocol stream), and back at a prompt the
    /// session resumed inside a subnegotiation that had already gone by, taking
    /// keystrokes as its payload.  Bounded as a whole -- one second for the
    /// rest of the command, however it arrives -- and then given up, reading
    /// starting afresh.  (A bound per byte let a peer that trickled a
    /// subnegotiation hold a drain for minutes.)
    ///
    /// **It reads to the end of the command and not one byte further.**  The
    /// byte after it belongs to whoever reads next -- a transfer's first block,
    /// a bridge's first keystroke -- and read here it would have been held in
    /// the session's pushback, which neither of those reads.
    pub(in crate::telnet) async fn finish_iac(&mut self) {
        let filter_iac = self.speaks_telnet();
        let settled = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while !matches!(self.iac_resume, SessionIac::Data) {
                match self.iac_step(filter_iac).await {
                    // A step inside a command decides nothing.
                    Ok(None) => {}
                    // AYT/IP/EC/EL end the command with a byte of their own;
                    // it is the command's meaning, so it is kept.
                    Ok(Some(Some(b))) => {
                        self.pushback = Some(b);
                        return true;
                    }
                    // Closed, stalled or failed: nothing left to finish.
                    _ => return false,
                }
            }
            true
        })
        .await;
        if settled != Ok(true) {
            self.iac_resume = SessionIac::Data;
        }
    }

    pub(in crate::telnet) async fn echo_backspace(&mut self) -> Result<(), std::io::Error> {
        match self.terminal_type {
            TerminalType::Petscii => self.send_raw(&[0x9D, 0x20, 0x9D]).await,
            _ => self.send_raw(&[0x08, 0x20, 0x08]).await,
        }
    }

    /// A typed line as text.  The line holds one char per byte typed
    /// (`get_line_input`), so a UTF-8 terminal's `é` arrives as two; read
    /// back as UTF-8 if it is, else Latin-1 (`decode_text`), it is the
    /// letter typed, whichever the terminal sends.  A C64's line is
    /// already ASCII.
    ///
    /// Login names and passwords too, set and checked alike; one stored
    /// before, a char per byte, is still accepted (`credential_forms`).
    pub(in crate::telnet) fn typed_text(&self, line: &str) -> String {
        if self.terminal_type == TerminalType::Petscii {
            return line.to_string();
        }
        crate::webbrowser::decode_text(&crate::telnet::colors::to_latin1_bytes(line)).into_owned()
    }

    pub(in crate::telnet) async fn get_line_input(&mut self) -> Result<Option<String>, std::io::Error> {
        self.arm_if_a_transfer_asked().await;
        self.read_input_loop(&mut Vec::new(), InputMode::Normal).await
    }

    pub(in crate::telnet) async fn get_password_input(&mut self) -> Result<Option<String>, std::io::Error> {
        self.read_input_loop(&mut Vec::new(), InputMode::Password).await
    }

    /// Line input for a caller that must tell ESC from a dropped session --
    /// see `LineEnd`.  `get_line_input` is this with the two `None` cases
    /// merged, which is what nearly every prompt wants.
    pub(in crate::telnet) async fn get_line_input_end(&mut self) -> Result<LineEnd, std::io::Error> {
        self.read_input_loop_end(&mut Vec::new(), InputMode::Normal).await
    }

    /// Core input loop shared by `get_line_input` and `get_password_input`.
    /// In `Normal` mode, typed characters are echoed
    /// and the result is trimmed. In `Password` mode, `*` is echoed instead and
    /// the result is returned untrimmed.
    pub(in crate::telnet) async fn read_input_loop(
        &mut self,
        buf: &mut Vec<u8>,
        mode: InputMode,
    ) -> Result<Option<String>, std::io::Error> {
        Ok(match self.read_input_loop_end(buf, mode).await? {
            LineEnd::Line(s) => Some(s),
            LineEnd::Escaped(_) | LineEnd::Disconnected | LineEnd::TooLong => None,
        })
    }

    /// `read_input_loop`, keeping ESC and disconnect apart.
    pub(in crate::telnet) async fn read_input_loop_end(
        &mut self,
        buf: &mut Vec<u8>,
        mode: InputMode,
    ) -> Result<LineEnd, std::io::Error> {
        let is_password = matches!(mode, InputMode::Password);
        loop {
            // Muted for a password: the byte trace must not become a
            // credential log.  See `session_read_byte`.
            let byte = match self.read_byte_filtered_muted(is_password).await? {
                Some(b) => b,
                None => return Ok(LineEnd::Disconnected),
            };

            if byte == b'\r' || byte == b'\n' {
                self.send_raw(b"\r\n").await?;
                self.flush().await?;
                // Drain the paired byte of a CRLF (or LFCR) so the next
                // prompt isn't silently satisfied by a leftover newline.
                // Muted with the loop above -- the drain reads the first
                // byte of what follows before pushing it back.
                self.drain_trailing_eol_muted(1, is_password).await;
                let result: String = if self.terminal_type == TerminalType::Petscii {
                    buf.iter()
                        .map(|&b| petscii_to_ascii_byte(b) as char)
                        .collect()
                } else {
                    buf.iter().map(|&b| b as char).collect()
                };
                return Ok(LineEnd::Line(if is_password {
                    result
                } else if self.terminal_type == TerminalType::Petscii {
                    result.trim().to_string()
                } else {
                    // ASCII whitespace only: a char here is a byte typed, and
                    // the last byte of a UTF-8 `à` (A0) or `Å` (85) is
                    // Unicode whitespace as a char -- `trim` would cut the
                    // letter in half.
                    result.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\x0B').to_string()
                }));
            }

            if is_esc_key(byte, self.terminal_type == TerminalType::Petscii) {
                return Ok(LineEnd::Escaped(self.drain_after_esc_muted(is_password).await));
            }

            if is_backspace_key(byte, self.erase_char) {
                if !buf.is_empty() {
                    let gone = pop_typed_char(buf, self.terminal_type != TerminalType::Petscii);
                    // A column per character -- but a password shows a `*`
                    // per byte.
                    for _ in 0..if is_password { gone } else { 1 } {
                        self.echo_backspace().await?;
                    }
                    self.flush().await?;
                }
                continue;
            }

            if byte == LINE_ERASE_BYTE {
                // RFC 854 EL (delivered by session_read_byte as 0x15).
                // Erase the current line both in the buffer and on the
                // user's terminal.
                while !buf.is_empty() {
                    // A column per character, not per byte (a password's
                    // `*` per byte).
                    let gone = pop_typed_char(buf, self.terminal_type != TerminalType::Petscii);
                    for _ in 0..if is_password { gone } else { 1 } {
                        self.echo_backspace().await?;
                    }
                }
                self.flush().await?;
                continue;
            }

            if byte < 0x20 {
                continue;
            }
            // **PETSCII's second control range, 0x80-0x9F, is not text
            // either.**  It is the C64's cursor keys, CLR/HOME, INST, shifted
            // RETURN, the colour keys and F1-F8.  Taken into the line and
            // echoed, CRSR-LEFT moved the C64's cursor so editing looked as if
            // it worked, while the saved value carried the 0x9D.  Measured
            // 2026-11-09 under VICE: `ab`, CRSR-LEFT, `c`, CRSR-UP, `d` at the
            // Telnet Gateway's Host prompt showed "Connecting to abcd" and
            // failed the lookup.  Dropped like the C0 controls above.
            if self.is_petscii_control(byte) {
                continue;
            }

            if buf.len() >= MAX_INPUT_LENGTH {
                self.send_raw(b"\r\n").await?;
                self.flush().await?;
                // The rest of a paste goes with the refused line: left queued,
                // its next character dismissed the message and the others were
                // menu keys to whatever screen came next.  300 ms outlasts the
                // gaps of a slow serial line; capped so a peer that never stops
                // cannot hold the prompt.
                self.drain_input_until_quiet_muted(300, Some(30_000), is_password).await;
                self.show_error("Input too long.").await?;
                return Ok(LineEnd::TooLong);
            }

            if is_password {
                self.send_raw(b"*").await?;
            } else {
                self.send_raw(&[byte]).await?;
            }
            self.flush().await?;
            buf.push(byte);
        }
    }

    pub(in crate::telnet) async fn get_menu_input(
        &mut self,
        instant_digits: bool,
    ) -> Result<Option<String>, std::io::Error> {
        self.arm_if_a_transfer_asked().await;
        // ZMODEM autostart detection state.  A compliant ZMODEM sender
        // opens a transfer with `** ZDLE <header-type>` where
        // `<header-type>` is one of `A` (binary/CRC-16), `B` (hex),
        // or `C` (binary/CRC-32).  Reading the full four-byte prefix
        // off the menu input loop is an unambiguous "the user's
        // terminal just tried to auto-start a ZMODEM transfer" signal
        // — bridge directly into the ZMODEM receive flow so the upload
        // succeeds without the user having to navigate the menu first.
        let mut zmodem_state: u8 = 0;
        'menu: loop {
            let byte = match self.read_byte_filtered().await? {
                Some(b) => b,
                None => return Ok(None),
            };

            // ZMODEM autostart: **\x18[ABC].
            match (zmodem_state, byte) {
                (0, b'*') => {
                    zmodem_state = 1;
                    continue;
                }
                (1, b'*') => {
                    zmodem_state = 2;
                    continue;
                }
                (2, 0x18) => {
                    zmodem_state = 3;
                    continue;
                }
                (3, b'A') | (3, b'B') | (3, b'C') => {
                    self.handle_zmodem_autostart().await?;
                    // Bounce back to the caller so the menu redraws.
                    return Ok(None);
                }
                _ => {
                    zmodem_state = 0;
                    // Fall through and process `byte` normally.
                }
            }

            if is_esc_key(byte, self.terminal_type == TerminalType::Petscii) {
                self.drain_input().await;
                return Ok(None);
            }

            if byte == b'\r' || byte == b'\n' {
                continue;
            }
            if is_backspace_key(byte, self.erase_char) {
                continue;
            }
            // A C64's cursor and colour keys are not menu choices either: taken
            // as one, CRSR-RIGHT was echoed and answered as an unknown key.
            if byte < 0x20 || self.is_petscii_control(byte) {
                continue;
            }

            let ch = if self.terminal_type == TerminalType::Petscii {
                (petscii_to_ascii_byte(byte) as char).to_ascii_lowercase()
            } else {
                (byte as char).to_ascii_lowercase()
            };

            if ch.is_ascii_alphabetic() {
                self.send_raw(&[byte]).await?;
                self.send_raw(b"\r\n").await?;
                self.flush().await?;
                // Linemode clients send `letter\r\n`; drop the trailing
                // CRLF so a follow-up prompt isn't auto-submitted.
                self.drain_trailing_eol(2).await;
                return Ok(Some(ch.to_string()));
            }

            if ch.is_ascii_digit() {
                if instant_digits {
                    self.send_raw(&[byte]).await?;
                    self.send_raw(b"\r\n").await?;
                    self.flush().await?;
                    self.drain_trailing_eol(2).await;
                    return Ok(Some(ch.to_string()));
                }

                self.send_raw(&[byte]).await?;
                self.flush().await?;
                let mut input = String::new();
                input.push(ch);

                loop {
                    let b2 = match self.read_byte_filtered().await? {
                        Some(b) => b,
                        None => return Ok(None),
                    };

                    if b2 == b'\r' || b2 == b'\n' {
                        self.send_raw(b"\r\n").await?;
                        self.flush().await?;
                        self.drain_trailing_eol(1).await;
                        return Ok(Some(input));
                    }

                    if is_esc_key(b2, self.terminal_type == TerminalType::Petscii) {
                        self.drain_input().await;
                        return Ok(None);
                    }

                    if is_backspace_key(b2, self.erase_char) {
                        if !input.is_empty() {
                            input.pop();
                            self.echo_backspace().await?;
                            self.flush().await?;
                        }
                        if input.is_empty() {
                            // **Erasing the last digit is leaving the number,
                            // not typing a shorter one.**  A digit opens this
                            // collector because a list can run past 9, and
                            // while a number is being typed a letter is not a
                            // menu key -- but once the prompt is empty again
                            // the screen is back to the state it was in before
                            // the digit, and the next key has to be dispatched
                            // fresh.  Staying here silently ate every letter:
                            // on the CP/M boot picker, `9` then backspace left
                            // `N` and `P` dead and no way to change page
                            // (reported 2026-09-19).  The user's own words for
                            // the rule: on a backspace, check again whether
                            // they are entering a menu item or choosing a list
                            // item.
                            continue 'menu;
                        }
                        continue;
                    }

                    if b2 == LINE_ERASE_BYTE {
                        // RFC 854 EL, the same key `get_line_input` honours.
                        // It reaches the same place a full backspace does --
                        // an empty prompt -- so it has to leave by the same
                        // door, or "clear what I typed" is the one erase key
                        // that strands the user.
                        while !input.is_empty() {
                            input.pop();
                            self.echo_backspace().await?;
                        }
                        self.flush().await?;
                        continue 'menu;
                    }

                    if b2 < 0x20 {
                        continue;
                    }

                    let ch2 = if self.terminal_type == TerminalType::Petscii {
                        petscii_to_ascii_byte(b2) as char
                    } else {
                        b2 as char
                    };

                    if ch2.is_ascii_digit() && input.len() < MAX_INPUT_LENGTH {
                        self.send_raw(&[b2]).await?;
                        self.flush().await?;
                        input.push(ch2);
                    }
                }
            }

            self.send_raw(&[byte]).await?;
            self.send_raw(b"\r\n").await?;
            self.flush().await?;
            self.drain_trailing_eol(2).await;
            return Ok(Some(ch.to_string()));
        }
    }

    /// **PETSCII's second control range, 0x80-0x9F**: the C64's cursor keys,
    /// CLR/HOME, INST, shifted RETURN, the colour keys and F1-F8.  Never text
    /// and never a menu choice.  Always false off a PETSCII terminal, where
    /// those bytes can be Latin-1 or UTF-8 continuation bytes.
    pub(in crate::telnet) fn is_petscii_control(&self, byte: u8) -> bool {
        self.terminal_type == TerminalType::Petscii && (0x80..=0x9F).contains(&byte)
    }

    pub(in crate::telnet) async fn wait_for_key(&mut self) -> Result<(), std::io::Error> {
        // One rule for what a single key is, whether or not the caller looks at it.
        self.wait_for_key_returning().await.map(|_| ())
    }

    pub(in crate::telnet) async fn drain_input(&mut self) {
        self.drain_input_until_quiet(50, None).await;
    }

    /// `drain_input`, reporting what went past -- see `EscBurst`.  Used after
    /// an ESC by callers that pair ESCs, because the discarded bytes are the
    /// only evidence of whether the ESC was a keypress or the head of an
    /// escape sequence, and of whether a second ESC came with it.
    /// `mute` suppresses the byte trace, for the password prompt -- whose
    /// ESC-cancel path drains here.  See `drain_trailing_eol_muted`.  The
    /// "press any key" waits drain here too, unmuted.
    pub(in crate::telnet) async fn drain_after_esc_muted(&mut self, mute: bool) -> EscBurst {
        let is_petscii = self.terminal_type == TerminalType::Petscii;
        let mut burst = EscBurst::default();
        while let Ok(Ok(Some(b))) = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            self.session_read_byte_muted(mute),
        )
        .await
        {
            if is_esc_key(b, is_petscii) {
                burst.another_esc = true;
            } else {
                burst.sequence = true;
            }
        }
        self.finish_iac().await;
        burst
    }

    /// Read and discard pending input until the line is quiet for `quiet_ms`,
    /// optionally capped at `max_ms` total wall-clock so a peer that is still
    /// actively streaming can't stall us forever.
    ///
    /// The default `drain_input` uses a short 50ms gap, fine for clearing the
    /// dribble left by a menu keystroke.  Before a *file transfer* we drain
    /// with a longer gap (see the transfer-start call sites): at 1200 baud a
    /// 50ms gap is only ~6 char-times, so a peer flushing its serial buffer in
    /// a late burst — e.g. CCGMS after a silent Punter cancel, which sends no
    /// wire byte to signal the abort — can dribble stale bytes past a 50ms
    /// drain and have them mistaken for the next transfer's opening handshake.
    /// This drain runs after we print "start within N seconds" but before the
    /// human has started their sender, so a longer gap never eats a legitimate
    /// opening code.
    pub(in crate::telnet) async fn drain_input_until_quiet(&mut self, quiet_ms: u64, max_ms: Option<u64>) {
        self.drain_input_until_quiet_muted(quiet_ms, max_ms, false).await;
    }

    /// `drain_input_until_quiet`, with the byte trace suppressed when `mute`:
    /// the password prompt drains the rest of an over-long paste through here.
    async fn drain_input_until_quiet_muted(&mut self, quiet_ms: u64, max_ms: Option<u64>, mute: bool) {
        let deadline = max_ms
            .map(|m| std::time::Instant::now() + std::time::Duration::from_millis(m));
        while let Ok(Ok(Some(_))) = tokio::time::timeout(
            std::time::Duration::from_millis(quiet_ms),
            self.session_read_byte_muted(mute),
        )
        .await
        {
            if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
                break;
            }
        }
        self.finish_iac().await;
    }

    /// Handle a detected ZMODEM autostart prefix (`**\x18[ABC]`) on the
    /// menu input stream.  The four leading bytes have already been
    /// consumed by the menu state machine; the rest of the partial
    /// ZRQINIT header (and any retransmits) sit on the wire.  We drain
    /// them, set up the transfer directory, and hand off to the regular
    /// `zmodem_receive` flow — once we emit our `rz\r` + ZRINIT the
    /// sender's protocol retry will resync regardless of what we just
    /// drained.  Files are saved using the sender's filename (after
    /// path validation), with `apply_ymodem_meta` applied for mtime /
    /// mode so the upload behaves identically to a menu-initiated
    /// `Z` upload.
    pub(in crate::telnet) async fn handle_zmodem_autostart(&mut self) -> Result<(), std::io::Error> {
        glog!("File transfer: ZMODEM autostart detected; switching to receive");
        // Drain residual ZRQINIT bytes the sender already pushed before
        // we got a chance to start the receiver — the sender will
        // retransmit once it sees our ZRINIT below.
        self.drain_input().await;

        self.ensure_transfer_dir().await?;
        if Self::is_disk_full() {
            self.show_error("Disk space is low. Uploads disabled.")
                .await?;
            return Ok(());
        }

        self.send_line("").await?;
        self.send_line(&format!(
            "  {}",
            self.green("ZMODEM upload detected - receiving...")
        ))
        .await?;
        self.flush().await?;

        let verbose = config::get_config().verbose;
        let target_dir = self.transfer_path();
        let target_dir_for_decide = target_dir.clone();
        // The same rule, and the same record of what was declined, as the
        // Upload menu's ZMODEM -- `zmodem_accepts`.
        let mut declined: Vec<(String, &'static str)> = Vec::new();
        let mut taken = std::collections::HashSet::new();
        let decide = |_idx: usize, sender_name: &str, size: Option<u64>| -> bool {
            match Self::zmodem_accepts(&target_dir_for_decide, sender_name, size, &mut taken) {
                Ok(()) => true,
                Err(why) => {
                    declined.push(why);
                    false
                }
            }
        };

        let start = std::time::Instant::now();
        let result = {
            let mut writer_guard = self.writer.lock().await;
            crate::zmodem::zmodem_receive_keeping(
                &mut self.reader,
                &mut *writer_guard,
                self.xmodem_iac,
                verbose,
                // Started by the terminal: nothing promised ESC here.
                None,
                decide,
            )
            .await
            .into_parts()
        };
        let elapsed = start.elapsed();

        // Files the sender was told were received are saved even when a later
        // one fails -- the same rule as the Upload menu's batch, since this is
        // the same exchange started by the terminal instead.
        let (received, batch_error) = match result {
            Ok(parts) => parts,
            Err(e) => {
                self.post_transfer_settle().await;
                // `show_transfer_error`, as the Upload menu's failure uses:
                // it records the note the menu draws, and asks for a key the
                // way a transfer must.
                self.show_transfer_error(&format!("ZMODEM receive failed: {}", e))
                    .await?;
                return Ok(());
            }
        };

        // Save each accepted file with the sender's name + metadata.
        // Files the decide closure rejected aren't in `received` at all
        // — the sender saw a ZSKIP and moved on — so any skips here
        // are post-receive failures (write error, race on existence).
        let mut saved: Vec<(String, usize)> = Vec::new();
        let mut skipped: Vec<(String, &'static str)> = declined;
        for rx in &received {
            // The converted name `zmodem_accepts` already checked.
            let Some(name) = Self::safe_upload_name(&rx.filename) else {
                skipped.push((crate::aichat::sanitize_for_terminal(&rx.filename), "no usable filename"));
                continue;
            };
            let filepath = target_dir.join(&name);
            // Atomic create-only open — closes the TOCTOU window
            // between an `exists()` check and the write that
            // `std::fs::write` would leave open, and async lets the
            // 8 MB cap not block the tokio executor.
            let meta = (rx.modtime.is_some() || rx.mode.is_some())
                .then_some(crate::xmodem::YmodemReceiveMeta {
                    size: None,
                    modtime: rx.modtime,
                    mode: rx.mode,
                });
            match Self::save_received_file(&filepath, &rx.data, meta.as_ref()).await {
                Ok(()) => saved.push((name, rx.data.len())),
                Err(SaveError::AlreadyExists) => skipped.push((name, "already exists")),
                Err(SaveError::WriteFailed) => skipped.push((name, "write failed")),
            }
        }

        // Recorded before anything is printed, so a write that fails on the
        // way out cannot lose it: the menu this returns to is where the
        // operator of a vintage terminal will actually read the outcome.
        self.last_transfer_note = Some(Self::upload_note(&saved, &skipped, &batch_error, elapsed));
        self.post_transfer_settle().await;
        self.send_line("").await?;
        self.send_line(&format!(
            "  ZMODEM upload {} in {:.1}s.",
            if batch_error.is_some() { "stopped" } else { "completed" },
            elapsed.as_secs_f64()
        ))
        .await?;
        self.send_line(&format!(
            // Not "Received: N": files declined before they were sent are in
            // `skipped` and were never received, so the three did not add up.
            "  Saved: {}, skipped: {}.",
            saved.len(),
            skipped.len()
        ))
        .await?;
        // The same rows as the menu's upload and the Kermit server: ✓/✗ were
        // `?` on a C64 and raw UTF-8 on an ASCII terminal, and a long batch
        // scrolled its own summary away.
        self.draw_file_outcomes(&saved, &skipped).await?;
        if let Some(e) = &batch_error {
            let e = truncate_to_width(&format!("Transfer failed: {e}"), self.screen_room(2));
            self.send_line(&format!("  {}", self.red(&e))).await?;
        }
        // The same exchange as every other transfer: settle, ask, re-offer,
        // arm.  This is a third upload path and the one a terminal starts by
        // itself, so it drifting from the other two is exactly what
        // `press_any_key_after_transfer` exists to prevent.
        let _ = self.press_any_key_after_transfer().await;
        Ok(())
    }

    /// Report a failed transfer: carry the reason to the next screen, then ask
    /// to continue the way a *transfer* must.
    ///
    /// `show_error` is the wrong tool here even though the words are the same.
    /// It prints the prompt once and waits with a bare `wait_for_key`, so on a
    /// vintage terminal the failure text lands in exactly the screen-restore
    /// blackout that the whole post-transfer design exists to defeat -- and
    /// this is where the "both ends were waiting to receive" diagnosis fires,
    /// the one message a stuck operator most needs.  It is also where a
    /// protocol's teardown can answer the prompt on their behalf.
    ///
    /// `show_error` itself is left alone: it serves every configuration screen
    /// in the program, none of which follow a transfer, and settling a quiet
    /// line for a second before each of those would be a cost for nothing.
    pub(in crate::telnet) async fn show_transfer_error(
        &mut self,
        msg: &str,
    ) -> Result<(), std::io::Error> {
        self.last_transfer_note = Some(TransferNote {
            ok: false,
            // The reason leads and the label goes: at 34 columns a prefix
            // eats exactly the part worth reading.
            text: truncate_to_width(msg, 34),
        });
        self.send_line(&format!("  {}", self.red(msg))).await?;
        self.press_any_key_after_transfer().await?;
        Ok(())
    }

    pub(in crate::telnet) async fn show_error(&mut self, msg: &str) -> Result<(), std::io::Error> {
        self.send_line(&format!("  {}", self.red(msg))).await?;
        self.send_line("").await?;
        self.send("  Press any key to continue.").await?;
        self.flush().await?;
        self.wait_for_key().await?;
        Ok(())
    }

    /// Option 4 (`punter_hangup_on_failure`): C1 has no in-band abort, so when
    /// a Punter transfer gives up the C64 is left spinning in its own retry
    /// loop until its (long) internal timeout.  Dropping the connection makes
    /// the modem bridge signal loss-of-carrier so the C64 exits its transfer
    /// at once.  Sends a short notice — no `wait_for_key`, since the peer is
    /// mid-protocol and won't press a key — and returns `ConnectionAborted`.
    /// `handle_file_transfer_command` propagates that kind up through `run()`,
    /// whose caller unconditionally shuts down the writer (telnet TCP socket /
    /// SSH channel), which is the carrier drop.
    pub(in crate::telnet) async fn punter_hangup(&mut self) -> Result<(), std::io::Error> {
        self.send_line("").await?;
        self.send_line(&format!(
            "  {}",
            self.amber("Dropping carrier to release the C64.")
        ))
        .await?;
        self.flush().await?;
        Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            "Punter transfer failed; hanging up to release the peer",
        ))
    }

        /// How long a freshly-drawn prompt ignores input before it will accept a
    /// keypress.
    ///
    /// **A byte that arrives before a person could have read the prompt is not
    /// a keypress.**  That is a statement about people, not a guess about the
    /// peer, which is what makes it a guard rather than another race: settling
    /// the line first only covers bytes already in flight, and a protocol can
    /// speak again after the line has gone quiet -- NovaTerm writes the last
    /// block to a 1541 and then sends its final handshake, which is far later
    /// than any drain would wait for.  Measured: the summary flashed up and
    /// the session returned to the file list on its own, with nobody touching
    /// the keyboard.
    ///
    /// Nobody reads a new line of text and presses a key inside this window,
    /// so discarding it costs a real operator nothing.
    const PROMPT_ARM_MS: u64 = 400;

    /// How long each offer of the post-transfer prompt waits before being
    /// re-printed, and how many times.
    ///
    /// A vintage terminal owns the screen during a transfer and RESTORES it
    /// afterwards, so the first offers are painted into a blackout and then
    /// erased -- the operator sees no prompt and has to guess that a keypress
    /// works.  Re-offering costs nothing for what is lost and puts a visible
    /// prompt on the screen as soon as the terminal is back.
    ///
    /// Kept few and slow: each offer is a line on a 40-column screen, so an
    /// operator who waits sees a short stack rather than a wall, and after
    /// these the code falls through to a plain wait so nothing can hang.
    const PROMPT_OFFER_MS: u64 = 4_000;
    const PROMPT_OFFERS: usize = 4;

    /// Arm the next prompt if a transfer asked for it, and clear the request.
    ///
    /// Called from the input readers rather than from one menu loop, because
    /// **the prompt that gets hit is whichever one is drawn next** and that is
    /// not always the menu: a download returns into its own file picker and
    /// reads `Select #:` there.  Arming only the menu loop left that picker
    /// unprotected -- which is exactly the prompt the measured teardown bytes
    /// were echoed into -- and then held the flag through the whole picker
    /// session, finally spending it on a menu prompt the operator did mean to
    /// use and silently eating 400 ms of their keystrokes there.
    async fn arm_if_a_transfer_asked(&mut self) {
        if std::mem::take(&mut self.arm_next_prompt) {
            self.arm_keypress_prompt().await;
        }
    }

    /// Discard anything that arrives in the first `PROMPT_ARM_MS` after a
    /// prompt is drawn -- see that constant.
    pub(in crate::telnet) async fn arm_keypress_prompt(&mut self) {
        let until = tokio::time::Instant::now()
            + std::time::Duration::from_millis(Self::PROMPT_ARM_MS);
        loop {
            let remaining = until.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return;
            }
            match tokio::time::timeout(remaining, self.session_read_byte()).await {
                // A byte inside the window: discarded, and we keep waiting out
                // the rest of it rather than arming early -- a burst is a burst.
                Ok(Ok(Some(_))) => continue,
                // Window elapsed, or the peer is gone.  Either way, stop.
                _ => return,
            }
        }
    }

    /// The whole "that transfer is over, press something" exchange, in one
    /// place so the upload and download paths cannot drift apart: settle the
    /// line, ask, ignore what the protocol is still saying, wait for a real
    /// key, then swallow whatever followed it.
    pub(in crate::telnet) async fn press_any_key_after_transfer(
        &mut self,
    ) -> Result<(), std::io::Error> {
        self.post_transfer_settle().await;
        // **Re-offer the prompt until somebody answers it.**  Printing it once
        // sends it into the blackout while a vintage terminal is restoring its
        // screen, and the restore then erases it: measured on a C64 after an
        // upload, the operator saw no prompt at all and had to discover that
        // pressing a key worked anyway.  No pause before printing can fix
        // that, because there is no way to know when the terminal is back --
        // the same shape as Kermit's Send-Init, which was one shot at a peer
        // that was not listening yet, and was cured by retransmitting rather
        // than by timing the shot better.
        //
        // Whatever is lost in the blackout costs nothing, and the first offer
        // after the restore is the one the operator reads.  Bounded, then it
        // falls through to a plain wait: the session must never hang on this,
        // and an operator who has already pressed something has answered.
        let mut answered = false;
        for _ in 0..Self::PROMPT_OFFERS {
            self.send_line("").await?;
            self.send("  Press any key to continue.").await?;
            self.flush().await?;
            self.arm_keypress_prompt().await;
            match tokio::time::timeout(
                std::time::Duration::from_millis(Self::PROMPT_OFFER_MS),
                self.wait_for_key(),
            )
            .await
            {
                Ok(r) => {
                    r?;
                    answered = true;
                    break;
                }
                // Nobody there yet -- the terminal is very likely still
                // repainting.  Offer it again.
                Err(_) => continue,
            }
        }
        if !answered {
            self.wait_for_key().await?;
        }
        // If a late byte is what answered the prompt after all, the rest of
        // its burst is still queued and the next screen drawn is a menu.  Same
        // reasoning as the settle above: the gap must outlast the peer's
        // pauses, not merely its bursts.
        self.drain_input_until_quiet(600, Some(3000)).await;
        // And the menu itself is armed, because a teardown can still be
        // trickling when it is drawn -- see `arm_next_prompt`.
        self.arm_next_prompt = true;
        Ok(())
    }

    /// Wait for the line to fall silent after a transfer, before asking the
    /// operator anything.
    ///
    /// A protocol keeps talking after its last data byte -- acknowledgements,
    /// end-off handshakes, a receiver's replies to our closing frames -- and
    /// those bytes are menu keys to the screen that comes next.  This used to
    /// be a fixed one-second pause with a drain either side, which is a guess
    /// about how long a peer keeps going; it now waits for real quiet.
    pub(in crate::telnet) async fn post_transfer_settle(&mut self) {
        // **Wait for the line to go quiet; don't guess how long.**  A protocol
        // keeps talking after its last data byte, and a fixed pause either
        // wastes time or -- worse -- ends in the middle of the burst and lets
        // the tail through.  Punter's C1 teardown is the case that showed it:
        // its handshake codes are literal ASCII words, so a trailing `GOO`
        // put a `G` on the File Transfer menu, which is the Gateway Shell key,
        // and the run walked into a screen nobody asked for (measured).
        //
        // A quiet gap costs nothing when the line is already silent and
        // absorbs the whole burst when it is not.  Capped so a peer that never
        // stops cannot hold the session here.
        //
        // **The gap has to outlast the peer's own pauses, not just its bursts.**
        // 250 ms was not enough: a Punter receiver answers each of our three
        // closing `S/B` with `GOO`, and NovaTerm writes the last block to a
        // 1541 between them, so `GOOGOOGOO` arrives spread over a second or
        // more.  Whatever was still in flight then reached the menu, where
        // C1's handshake codes are literal ASCII and their letters are menu
        // keys -- `G` for Gateway Shell, the `D` of `BAD` for Download a file
        // -- and the tail ended up echoed into the file picker's `Select #:`
        // line prompt, which sat waiting for a RETURN while the operator's own
        // keystrokes appended to it and nothing appeared to respond.
        //
        // Collecting those replies inside the protocol looks like the tidier
        // fix and is not one: `end_off_sender` documents, from measurement,
        // that reading after the closing `S/B` swallows a receiver's opening
        // signal for its next phase, and doing it desynced the independent
        // reference receiver outright.  So the bytes are absorbed here, where
        // a delay is harmless, rather than where they would change a protocol.
        self.drain_input_until_quiet(1000, Some(6000)).await;
    }

    /// Show a multi-line informational message and wait for a keypress.
    pub(in crate::telnet) async fn show_error_lines(&mut self, lines: &[&str]) -> Result<(), std::io::Error> {
        self.send_line("").await?;
        for line in lines {
            self.send_line(&format!("  {}", line)).await?;
        }
        self.send_line("").await?;
        self.send("  Press any key to continue.").await?;
        self.flush().await?;
        self.wait_for_key().await?;
        Ok(())
    }

    /// Show a full-screen help page with a header and wait for a keypress.
    /// Split help content into pages that each fit within `max_per_page`
    /// lines.  Prefers breaking at **blank lines** so a logical group —
    /// a section header plus its continuation lines, a letter-command
    /// plus its description — stays together on a single page.  Falls
    /// back to a hard split at `max_per_page` only if no blank exists
    /// within the range; authors avoid that path by separating groups
    /// with a blank line in the help content.
    ///
    /// The returned pages have trailing blanks stripped and leading
    /// blanks skipped so each page renders cleanly without drifting
    /// chrome.
    pub(in crate::telnet) fn paginate_help<'a>(
        lines: &'a [&'a str],
        max_per_page: usize,
    ) -> Vec<Vec<&'a str>> {
        assert!(max_per_page >= 1, "max_per_page must be ≥ 1");
        fn is_blank(s: &str) -> bool {
            s.trim().is_empty()
        }
        // **Content that already fits is one page.**  The loop's tail rule
        // now gives the same answer on its first pass, so this is a fast
        // path; it was the fix before that rule existed.  Without either, the
        // prefer-a-blank rule below fires even when nothing overflows: it
        // scans back from `take` for the last blank and splits there, so a
        // table well inside the budget still paged if it had a blank line
        // anywhere but the end.  Measured on the live gateway -- the second
        // menu's help is 15 lines against a budget of 15 and printed
        // "Page 1/2", splitting 11 + 3 at the blank before its closing
        // paragraph.  Splitting what fits is never useful, and the reader
        // pays a keypress to finish a screen that was already whole.
        let mut fits: Vec<&'a str> = lines.to_vec();
        while fits.last().is_some_and(|s| is_blank(s)) {
            fits.pop();
        }
        if fits.len() <= max_per_page {
            return if fits.is_empty() { Vec::new() } else { vec![fits] };
        }

        let mut pages: Vec<Vec<&'a str>> = Vec::new();
        let mut remaining: &[&str] = lines;
        while !remaining.is_empty() {
            let take = remaining.len().min(max_per_page);
            // Prefer splitting at the last blank line within `take`.
            // Falling back to `take` only when no blank exists in range
            // — authors should avoid this by separating groups with
            // blanks, but we don't want to loop forever on malformed
            // input.
            let mut split = take;
            // What is left fits on one page: take it whole, for the same
            // reason as the whole-table check above.  Without this the scan
            // below still breaks the tail at its last blank, and a C64 user
            // pays a keypress for a final page of one line.
            let mut rest = remaining.len();
            while rest > 0 && is_blank(remaining[rest - 1]) {
                rest -= 1;
            }
            if rest <= max_per_page {
                split = remaining.len();
            } else {
                for i in (1..=take).rev() {
                    if is_blank(remaining[i - 1]) {
                        split = i;
                        break;
                    }
                }
            }
            // Emit the page with trailing blanks trimmed.
            let mut page: Vec<&str> = remaining[..split].to_vec();
            while page.last().is_some_and(|s| is_blank(s)) {
                page.pop();
            }
            if !page.is_empty() {
                pages.push(page);
            }
            // Skip leading blanks on the next page so the header isn't
            // followed by an awkward empty line.
            remaining = &remaining[split..];
            while !remaining.is_empty() && is_blank(remaining[0]) {
                remaining = &remaining[1..];
            }
        }
        pages
    }

    pub(in crate::telnet) async fn show_help_page(
        &mut self,
        title: &str,
        lines: &[&str],
    ) -> Result<(), std::io::Error> {
        let pages = Self::paginate_help(lines, HELP_MAX_CONTENT_LINES);
        // Empty content is rare but possible; treat it as one blank page
        // so the caller still gets the usual "Press any key" affordance.
        let pages: Vec<Vec<&str>> = if pages.is_empty() {
            vec![Vec::new()]
        } else {
            pages
        };
        let total = pages.len();

        for (idx, page_lines) in pages.iter().enumerate() {
            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow(title))).await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;
            for line in page_lines {
                self.send_line(line).await?;
            }
            self.send_line("").await?;

            let is_last = idx + 1 == total;
            let prompt = if total == 1 {
                "  Press any key to continue.".to_string()
            } else if is_last {
                format!("  Page {}/{} - Press any key.", idx + 1, total)
            } else {
                format!("  Page {}/{} - next key, Q to quit", idx + 1, total)
            };
            self.send(&prompt).await?;
            self.flush().await?;

            let key = self.wait_for_key_returning().await?;
            // Early-exit on Q between pages.  ESC also bails out so the
            // existing "escape twice means leave this screen" reflex
            // works on help screens too.
            if !is_last
                && (matches!(key, b'q' | b'Q')
                    || is_esc_key(key, self.terminal_type == TerminalType::Petscii))
            {
                break;
            }
        }
        // The last "Press any key" prompt was dismissed with the cursor still
        // on that line; advance to a fresh line so whatever renders next (a
        // menu that clears the screen, or the Gateway Shell's bare `A>` prompt)
        // doesn't appear glued to the end of the prompt text.
        self.send_line("").await?;
        Ok(())
    }

    /// Variant of `wait_for_key` that returns the byte that unblocked
    /// it.  Used by paginated help screens so they can react to `Q`
    /// (quit) or ESC during multi-page navigation.
    pub(in crate::telnet) async fn wait_for_key_returning(&mut self) -> Result<u8, std::io::Error> {
        loop {
            match self.read_byte_filtered().await? {
                Some(b)
                    if b >= 0x20
                        || b == b'\r'
                        || b == b'\n'
                        || is_esc_key(b, self.terminal_type == TerminalType::Petscii) =>
                {
                    // Enter is one key.  A client that sends CR LF (PuTTY,
                    // Windows telnet) left the LF queued, and the next page's
                    // wait took it at once: one Enter turned two pages.  Only
                    // the LF goes (`drain_lf_after_cr`): a second CR is a
                    // second Enter, unlike the menus' `drain_trailing_eol`.
                    if b == b'\r' {
                        self.drain_lf_after_cr().await;
                    }
                    // So is an arrow or function key: its ESC answered here and
                    // the `[ A` or `O P` behind it became keys on the next
                    // screen.  It counts as a plain key, not as ESC -- Down on
                    // a help page is the next page, not a way out.
                    if b == 0x1B {
                        let burst = self.drain_after_esc_muted(false).await;
                        if burst.sequence && !burst.another_esc {
                            return Ok(b' ');
                        }
                    }
                    return Ok(b);
                }
                None => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        "disconnected",
                    ));
                }
                _ => continue,
            }
        }
    }
}
