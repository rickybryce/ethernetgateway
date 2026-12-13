//! ANSI escape sequences translated into PETSCII, for a Commodore terminal
//! reached through one of the gateways.
//!
//! **This replaces a stripper, and the difference is the whole point.** Both
//! PETSCII output paths -- `telnet/gateway.rs`'s `filter_gateway_output` and
//! `serial.rs`'s `AnsiStripState` (the modem's `AT+PETSCII=1` dial-out) --
//! used to *delete* every escape sequence a remote sent. A C64 therefore got
//! no colour, no cleared screen and no cursor control from any host, which is
//! exactly what a user reported on 2026-09-05: "no colors, ESC does not work,
//! clear screen is not working" through the Telnet Gateway to telnetbible.com.
//!
//! Deleting was never the right answer, because a C64 has an exact equivalent
//! for almost everything a text BBS actually sends. Measured on the wire that
//! day, telnetbible.com's whole escape vocabulary is `ESC[2J`, `ESC[H` and
//! SGR colour -- no cursor addressing at all. Every one of those maps to a
//! single PETSCII control byte.
//!
//! **The colour table is measured, not invented.** The same board was captured
//! twice, rendering the same screen: once as ANSI (announced as a 7-bit
//! terminal) and once as native PETSCII (announced as a Commodore). That is
//! one program's own opinion of which PETSCII colour each of its ANSI colours
//! means, and the table below agrees with it on every colour it covers:
//!
//! ```text
//!   ESC[34m   -> 1F  blue          ESC[92m  -> 99  light green
//!   ESC[1;96m -> 9F  cyan          ESC[32m  -> 1E  green
//!   ESC[93m   -> 9E  yellow        ESC[0m   -> 9B  light grey
//! ```
//!
//! This gateway's *own* palette is deliberately **not** used as a second
//! oracle, and the reason is worth recording. `green()` renders `ESC[1;32m`
//! for an ANSI client and `1E` for a Commodore -- but `ESC[1;32m` and
//! `ESC[92m` are the same colour in ANSI, and the board above renders `92`
//! as `99` (light green). Both are defensible; ours is a house style for our
//! own menus, the board's is one program's reading of ANSI. Since this
//! translator carries *someone else's* content, the board's reading wins, and
//! a test asserting our palette round-trips through here would be pinning a
//! preference as if it were a fact.
//!
//! **Anything not translatable is still dropped, exactly as before.** Cursor
//! addressing has no PETSCII equivalent, and neither does a per-character
//! background colour; those disappear the way every sequence used to. So this
//! module can only ever add output a C64 previously never saw -- it cannot
//! introduce a sequence that reaches the terminal raw.

/// PETSCII colour control codes.  Named rather than spelled inline because
/// four of the sixteen differ by one bit from a cursor-movement code and a
/// transposition would be invisible in a table of hex.
// PETSCII black (0x90) is deliberately absent: nothing here ever emits it.
// See `FG_NORMAL` for why.
const WHITE: u8 = 0x05;
const RED: u8 = 0x1C;
const CYAN: u8 = 0x9F;
const PURPLE: u8 = 0x9C;
const GREEN: u8 = 0x1E;
const BLUE: u8 = 0x1F;
const YELLOW: u8 = 0x9E;
const DARK_GREY: u8 = 0x97;
const MEDIUM_GREY: u8 = 0x98;
const LIGHT_RED: u8 = 0x96;
const LIGHT_GREEN: u8 = 0x99;
const LIGHT_BLUE: u8 = 0x9A;
const LIGHT_GREY: u8 = 0x9B;

/// What `ESC[0m` and `ESC[39m` restore.  The same value the gateway's own
/// `dim()` helper uses, so a reset leaves the screen in the colour our menus
/// draw themselves in rather than in whatever the last host chose.
const DEFAULT_COLOUR: u8 = LIGHT_GREY;

/// Reverse video on/off — `ESC[7m` and `ESC[27m`.
const RVS_ON: u8 = 0x12;
const RVS_OFF: u8 = 0x92;

/// Clear the screen and home the cursor: a C64's single `CLR` does both, so
/// `ESC[2J` needs no companion for `ESC[H`.
const CLR: u8 = 0x93;
/// Home the cursor without clearing — `ESC[H` on its own.
const HOME: u8 = 0x13;

/// Cursor movement, in the order `ESC[A`, `B`, `C`, `D` name it.
const CRSR_UP: u8 = 0x91;
const CRSR_DOWN: u8 = 0x11;
const CRSR_RIGHT: u8 = 0x1D;
const CRSR_LEFT: u8 = 0x9D;

/// The back-arrow, top-left of a Commodore keyboard.  This gateway has always
/// treated it as the ESC key (`is_esc_key`), and it is the key the screens
/// tell a C64 user to press.
const BACK_ARROW: u8 = 0x5F;

/// The eight ANSI foreground colours at normal intensity (`ESC[30m`..`37m`).
///
/// Black maps to **dark grey**, and PETSCII black (0x90) is never emitted at
/// all.  A C64's default screen is dark blue, and ANSI boards send `ESC[30m`
/// on the assumption of a black background, so a faithful `90` would render
/// text very nearly invisible -- and a screen the user cannot read is a worse
/// answer than a colour that is one shade off.  Nothing measured covers this
/// case, because the board captured above never sends black; it is the one
/// entry in the table chosen rather than observed, and it is the first place
/// to look if a board's dark accents come out wrong.
const FG_NORMAL: [u8; 8] = [
    DARK_GREY, // 30 black
    RED,       // 31 red
    GREEN,     // 32 green      (measured: ESC[32m -> 1E)
    YELLOW,    // 33 yellow
    BLUE,      // 34 blue       (measured: ESC[34m -> 1F)
    PURPLE,    // 35 magenta
    CYAN,      // 36 cyan
    LIGHT_GREY, // 37 white
];

/// The same eight at high intensity — `ESC[90m`..`97m`, and `ESC[1m` combined
/// with a normal colour, which is how nearly every board actually writes them.
const FG_BRIGHT: [u8; 8] = [
    MEDIUM_GREY, // 90 bright black
    LIGHT_RED,   // 91
    LIGHT_GREEN, // 92            (measured: ESC[92m -> 99)
    YELLOW,      // 93            (measured: ESC[93m -> 9E)
    LIGHT_BLUE,  // 94
    PURPLE,      // 95 — PETSCII has no lighter purple
    CYAN,        // 96            (measured: ESC[1;96m -> 9F)
    WHITE,       // 97
];

/// How many bytes of CSI parameters are kept before the sequence is abandoned.
///
/// ECMA-48 does not bound the parameter run, but no real terminal sends more
/// than a handful.  A host that drops a sequence's final byte would otherwise
/// swallow every byte that followed it for ever, so the parser gives up and
/// resumes ordinary output — the same reasoning, and the same number, as the
/// `ANSI_STRIP_CSI_LEN_CAP` this module replaces.
const CSI_PARAM_CAP: usize = 64;

/// How many bytes an unterminated string sequence (`OSC`, `DCS`, `APC`, …) may
/// swallow before the parser gives up on it.
///
/// The CSI path has had a cap from the start, for the reason its comment
/// gives; this state had none, and that was a **regression on the modem path**
/// specifically.  The stripper this module replaced had no string state at all
/// -- it consumed `ESC ]` as a two-byte sequence and resumed immediately -- so
/// under `AT+PETSCII=1` a host emitting an unterminated `ESC ]`, or any stray
/// `1B 5D` in a stream, would have silenced the C64's screen for the rest of
/// the online session with no way back.  Generous enough for a real title and
/// far short of forever.
pub(crate) const STRING_SEQ_CAP: usize = 8192;

/// Translates a remote's ANSI output into PETSCII, one byte at a time.
///
/// The state is carried across calls because a sequence can straddle any two
/// reads: a 4 KB read boundary falls at an arbitrary byte, so an `ESC` at the
/// end of one buffer and `[` at the start of the next is ordinary rather than
/// exotic.
#[derive(Default)]
pub(crate) struct AnsiToPetscii {
    /// 0 = ordinary text, 1 = ESC seen, 2 = inside CSI, 3 = inside a string
    /// sequence (OSC and friends), 4 = ESC inside a string sequence.
    state: u8,
    /// Parameter and intermediate bytes of the CSI being read.
    params: Vec<u8>,
    /// Bytes consumed inside the current string sequence, bounded by
    /// `STRING_SEQ_CAP`.  Reset whenever one ends.
    swallowed: usize,
    /// Whether `ESC[1m` is in force, which selects the bright half of the
    /// table for a colour that arrives in a later sequence.  Boards write
    /// both `ESC[1;32m` and `ESC[1m` … `ESC[32m`, so this cannot be handled
    /// inside a single sequence.
    bold: bool,
}

impl AnsiToPetscii {
    /// A fresh translator for one connection.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Feed one byte from the remote.
    ///
    /// `text` is called for every byte that is *not* part of an escape
    /// sequence, so the caller keeps ownership of its own character
    /// translation — the PETSCII case swap, the `BS` mapping, and whatever
    /// else that path does.  It is a closure rather than a `fn` because both
    /// callers' text path, [`PetsciiText`], carries state of its own (a UTF-8
    /// character split across reads), and it may emit nothing at all for a
    /// byte (a continuation byte, or a dropped control-range one).
    ///
    /// Control bytes this module produces are pushed to `out` directly and
    /// never passed to `text`: they are already PETSCII, and a caller's case
    /// swap must not be given a second opinion about them.
    pub(crate) fn feed<F>(&mut self, byte: u8, text: &mut F, out: &mut Vec<u8>)
    where
        F: FnMut(u8, &mut Vec<u8>),
    {
        match self.state {
            0 => {
                if byte == 0x1B {
                    self.state = 1;
                } else {
                    text(byte, out);
                }
            }
            1 => match byte {
                // A control byte cuts the sequence short and is still acted
                // on (ECMA-48): `ESC CR` used to lose the CR.
                0x00..=0x1A | 0x1C..=0x1F => {
                    self.state = 0;
                    text(byte, out);
                }
                b'[' => {
                    self.params.clear();
                    self.state = 2;
                }
                // OSC, DCS, SOS, PM, APC — a string sequence with a payload we
                // have no use for.  Swallowed to its terminator, as before.
                b']' | b'P' | b'X' | b'^' | b'_' => self.state = 3,
                // Another ESC: the first stood alone and means nothing here.
                0x1B => self.state = 1,
                // An intermediate byte: `ESC ( B` (charset selection, the
                // start of xterm's `sgr0`), `ESC # 8`, `ESC % G`.  The
                // sequence runs on to its final byte (ECMA-35), which used to
                // land on screen as a stray glyph.
                0x20..=0x2F => {
                    self.swallowed = 1;
                    self.state = 5;
                }
                // Every other two-character sequence (RIS, save/restore
                // cursor).  None has a PETSCII equivalent.
                _ => self.state = 0,
            },
            5 => match byte {
                // As in a CSI: a control byte cuts it short and is acted on,
                // and an ESC starts a new sequence.
                0x00..=0x1A | 0x1C..=0x1F => {
                    self.state = 0;
                    self.swallowed = 0;
                    text(byte, out);
                }
                0x1B => {
                    self.state = 1;
                    self.swallowed = 0;
                }
                // More intermediates, bounded as the CSI path is.
                0x20..=0x2F if self.swallowed < CSI_PARAM_CAP => {
                    self.swallowed += 1;
                }
                // The final byte (or anything else) ends it, dropped.
                _ => {
                    self.state = 0;
                    self.swallowed = 0;
                }
            },
            2 => {
                if (0x40..=0x7E).contains(&byte) {
                    self.emit_csi(byte, out);
                    self.params.clear();
                    self.state = 0;
                } else if byte == 0x1B {
                    // A truncated sequence followed by a new one.
                    self.params.clear();
                    self.state = 1;
                } else if byte < 0x20 {
                    // A control byte inside a CSI means the sequence was never
                    // finished; recover rather than eat the rest of the stream,
                    // and act on the control (ECMA-48 executes it): `ESC [ 3 CR
                    // LF` used to lose the CR.
                    self.params.clear();
                    self.state = 0;
                    text(byte, out);
                } else if byte == 0x7F || self.params.len() >= CSI_PARAM_CAP {
                    self.params.clear();
                    self.state = 0;
                } else {
                    self.params.push(byte);
                }
            }
            3 => {
                self.swallowed = self.swallowed.saturating_add(1);
                if byte == 0x07 {
                    self.state = 0;
                    self.swallowed = 0;
                } else if byte == 0x1B {
                    self.state = 4;
                } else if self.swallowed >= STRING_SEQ_CAP {
                    // Never terminated.  Give up and resume ordinary output
                    // rather than eat the rest of the session.
                    self.state = 0;
                    self.swallowed = 0;
                }
            }
            _ => {
                // ESC inside a string sequence: `ESC \` is ST and ends it,
                // anything else was part of the payload.
                if byte == b'\\' {
                    self.state = 0;
                    self.swallowed = 0;
                } else {
                    self.state = 3;
                }
            }
        }
    }

    /// Whether a sequence is still being read, so a caller can tell "nothing
    /// arrived" from "something arrived and is not finished yet".
    #[cfg(test)]
    pub(crate) fn mid_sequence(&self) -> bool {
        self.state != 0
    }

    /// One complete CSI, now that its final byte has arrived.
    ///
    /// Everything without a PETSCII equivalent -- cursor addressing, erase in
    /// line, scroll regions, device queries -- falls through and is dropped,
    /// which is what the whole sequence used to do.
    fn emit_csi(&mut self, final_byte: u8, out: &mut Vec<u8>) {
        // A private-use CSI (`ESC[?25l` and friends) addresses a capability no
        // Commodore has.  Dropped whole rather than parsed for parameters.
        if self.params.first().is_some_and(|&b| (0x3C..=0x3F).contains(&b)) {
            return;
        }
        match final_byte {
            b'm' => {
                let params = parse_params(&self.params);
                self.emit_sgr(&params, out);
            }
            b'J' => {
                // Erase in display.  Only `2J` (and `3J`, which additionally
                // drops scrollback a C64 has not got) clears the whole screen;
                // erase-to-end and erase-to-start have no equivalent and would
                // do more harm than nothing if approximated by a full clear.
                if matches!(first_param(&self.params, 0), 2 | 3) {
                    out.push(CLR);
                }
            }
            b'H' | b'f' => {
                // Cursor position.  A C64 cannot be addressed, but the
                // overwhelmingly common use is `ESC[H` with no parameters —
                // go home — which it can do exactly.  Anything aiming at a
                // real row and column is dropped rather than guessed at.
                let params = parse_params(&self.params);
                if params.is_empty() || params.iter().all(|&p| p <= 1) {
                    out.push(HOME);
                }
            }
            b'A' | b'B' | b'C' | b'D' => {
                // Cursor movement.  The parameter is a repeat count that
                // defaults to 1, and PETSCII expresses a repeat by repeating
                // the byte.  Capped so a host asking for 9999 rows of movement
                // cannot flood the wire on a 300-baud C64.
                let n = first_param(&self.params, 1).clamp(1, 80);
                let code = match final_byte {
                    b'A' => CRSR_UP,
                    b'B' => CRSR_DOWN,
                    b'C' => CRSR_RIGHT,
                    _ => CRSR_LEFT,
                };
                for _ in 0..n {
                    out.push(code);
                }
            }
            _ => {}
        }
    }

    /// Select Graphic Rendition — the colour half, and the only part of ANSI
    /// a text BBS leans on.
    ///
    /// Parameters are applied left to right because `ESC[1;32m` sets bold
    /// before it sets the colour, and the two together choose one byte.
    fn emit_sgr(&mut self, params: &[u16], out: &mut Vec<u8>) {
        // A bare `ESC[m` is `ESC[0m`.
        if params.is_empty() {
            self.bold = false;
            out.push(RVS_OFF);
            out.push(DEFAULT_COLOUR);
            return;
        }
        let mut i = 0;
        while i < params.len() {
            let p = params[i];
            i += 1;
            match p {
                0 => {
                    self.bold = false;
                    out.push(RVS_OFF);
                    out.push(DEFAULT_COLOUR);
                }
                1 => self.bold = true,
                // Faint and normal-intensity both leave the bright table.
                2 | 22 => self.bold = false,
                7 => out.push(RVS_ON),
                27 => out.push(RVS_OFF),
                30..=37 => {
                    let n = (p - 30) as usize;
                    out.push(if self.bold { FG_BRIGHT[n] } else { FG_NORMAL[n] });
                }
                39 => out.push(DEFAULT_COLOUR),
                90..=97 => out.push(FG_BRIGHT[(p - 90) as usize]),
                // **Extended colour, and its sub-parameters must be consumed.**
                // `38`/`48` are followed by `5;<index>` or `2;<r>;<g>;<b>`, and
                // simply ignoring the `38` left those numbers to be read as
                // ordinary colour codes on the next turn of the loop: measured,
                // `ESC[38;5;33m` (a blue) came out YELLOW, and `ESC[48;5;31m` --
                // a *background* request -- set the foreground RED, which the
                // comment below rightly says never happens.  Any modern host
                // through the SSH Gateway emits these: vim, git diff, ls with a
                // 256-colour LS_COLORS.
                //
                // The first sixteen indices of the 256-colour cube *are* the
                // basic sixteen, so those translate exactly; everything beyond
                // them, and every truecolour triple, has no PETSCII equivalent
                // and is dropped like any other sequence we cannot render.
                // Background (`48`) is always dropped -- the screen has one
                // background and it belongs to the user.
                38 | 48 => {
                    let foreground = p == 38;
                    match params.get(i).copied() {
                        Some(5) => {
                            let idx = params.get(i + 1).copied();
                            i = (i + 2).min(params.len());
                            if let (true, Some(n)) = (foreground, idx) {
                                if n < 8 {
                                    out.push(FG_NORMAL[n as usize]);
                                } else if n < 16 {
                                    out.push(FG_BRIGHT[(n - 8) as usize]);
                                }
                            }
                        }
                        Some(2) => i = (i + 4).min(params.len()),
                        // A malformed extended colour: drop what follows it
                        // rather than read the remainder as basic colours.
                        _ => i = params.len(),
                    }
                }
                // Background colours (40-49, 100-107) and every text
                // attribute a C64 cannot express are dropped.  The screen has
                // one background and it belongs to the user, not to a BBS.
                _ => {}
            }
        }
    }
}

/// CSI parameters as numbers.  Empty parameters count as zero, which is what
/// ECMA-48 says and what `ESC[;5m` relies on.
fn parse_params(raw: &[u8]) -> Vec<u16> {
    if raw.is_empty() {
        return Vec::new();
    }
    raw.split(|&b| b == b';')
        .map(|field| {
            field
                .iter()
                .filter(|b| b.is_ascii_digit())
                .fold(0u16, |acc, &b| {
                    acc.saturating_mul(10).saturating_add((b - b'0') as u16)
                })
        })
        .collect()
}

/// The first CSI parameter, or `default` when the sequence carried none.
///
/// An explicitly zero parameter also means the default for the sequences that
/// use this (a repeat count of nought is a repeat count of one), which is why
/// it does not simply return the parsed value.
fn first_param(raw: &[u8], default: u16) -> u16 {
    match parse_params(raw).first().copied() {
        Some(0) | None => default,
        Some(n) => n,
    }
}

/// A key from a Commodore keyboard, on its way out to a host that speaks
/// ASCII.  The mirror image of everything above, and the half that was
/// missing entirely.
///
/// **Cursor keys.**  A C64's are single PETSCII control bytes and were
/// forwarded raw.  Measured from Ricky's C64 through the gateway on
/// 2026-09-05: CRSR down arrived at the far end as `11`, CRSR left as `9D`.
/// No ASCII host has ever understood either, and `11` is worse than
/// meaningless -- it is XON, so a host with software flow control reads a
/// cursor key as permission to resume sending.
///
/// **The back-arrow becomes ESC.**  A C64 has no key marked ESC, and this
/// gateway has always treated the back-arrow as one: `is_esc_key` accepts it
/// at every prompt, and the bridges tell the user to press it twice to
/// disconnect.  It nevertheless reached the remote as `5F`, an underscore, so
/// the one key a Commodore user believes is ESC did nothing at the far end.
/// Reported 2026-09-05 against telnetbible.com, whose own `is_esc_key`
/// accepts `5F` only from a terminal it has decided is a Commodore -- and it
/// decides that from the erase byte, which the gateway folds to `7F` for the
/// benefit of unix hosts.  Rather than unpick that (folding is right for an
/// ASCII board and wrong for a PETSCII-aware one, so it is a per-board choice
/// and not a global one), the key is sent as what the user means by it, which
/// works on *every* host rather than only on those that can recognise a C64.
/// **The cost is the underscore**: a Commodore can no longer type one at a
/// remote -- nothing at a BBS, and it does bite at a unix shell.  `CTRL+:`
/// remains a second ESC (measured on CCGMS).
///
/// The gateway's leave pair is unaffected: its call site weighs the key
/// *before* this runs, so two quick presses still disconnect and a single one
/// is forwarded.  The modem's online mode has no such pair -- it leaves with
/// `+++` -- so there the back-arrow is only ever an ESC.
///
/// Returns the sequence to send, or `None` for every other byte, which the
/// caller forwards under its own rules.
pub(crate) fn key_to_ansi_host(byte: u8) -> Option<&'static [u8]> {
    match byte {
        CRSR_UP => Some(b"\x1b[A"),
        CRSR_DOWN => Some(b"\x1b[B"),
        CRSR_RIGHT => Some(b"\x1b[C"),
        CRSR_LEFT => Some(b"\x1b[D"),
        BACK_ARROW => Some(b"\x1b"),
        _ => None,
    }
}


// ─── Host text for a Commodore ────────────────────────────────────────────
//
// The *text* half of what a host sends a C64, beside `AnsiToPetscii`, which
// handles the escape sequences.  Both PETSCII output paths -- the modem's
// `AT+PETSCII=1` dial-out (`serial.rs`) and the Telnet/SSH Gateways
// (`telnet/gateway.rs`) -- feed their text bytes through [`PetsciiText`].  The
// gateways used to keep a copy of their own that passed 0x80-0xFF through, so
// UTF-8 from a modern host reached a C64 as control codes: an en dash
// (`E2 80 93`) delivered 0x93, CLEAR SCREEN, and `ls`'s quotes changed the
// text colour.  Moved here so the two cannot disagree again.

/// Map an ASCII byte received from a host into a byte that displays
/// correctly on a C64 in text (lower/upper) mode.  The C64's
/// character mapping is case-shifted relative to ASCII — sending
/// `'a'` (0x61) renders as uppercase `A`, sending `'A'` (0x41) renders
/// as lowercase `a` — so we case-swap letters before writing them to
/// the wire.
///
/// ASCII BS (0x08) becomes PETSCII **CRSR LEFT (0x9D)**, not PETSCII DEL
/// (0x14).  This mapping was `0x14` and that was wrong for the same reason it
/// was wrong in the gateway's `filter_gateway_output` — both sites had the same
/// defect, so fixing only one would have left a C64 dialling out through the
/// modem emulator (`AT+PETSCII=1`) still corrupted:
///
///   ASCII 0x08   = move the cursor left one column, erasing nothing
///   PETSCII 0x14 = DELETE the character to the left, pulling the line back
///   PETSCII 0x9D = move the cursor left one column — the real equivalent
///
/// A host uses BS both to reposition the cursor (readline emits runs of bare
/// BS after redrawing a line, which used to delete characters the host still
/// believed were on screen) and to erase via the universal `BS SPACE BS`
/// (which became `DEL SPACE DEL`).  With `0x9D` the erase idiom renders as
/// left, space, left — the character is overwritten and the cursor ends up
/// before it, exactly as intended.
///
/// Note the contrast with the AT-command echo in `serial.rs`'s command mode
/// (`command_mode_tick`, `is_command_backspace`), which deliberately writes a
/// bare `0x14`: there the emulator is *originating* an
/// erase for its own local echo, so the self-contained destructive delete is
/// the right primitive.  Here we are *translating someone else's* stream.
/// ASCII DEL (0x7F) is treated exactly like BS, which is how this codebase
/// treats the pair everywhere else — `is_backspace_key` accepts both, terminal
/// detection accepts both, and the gateway's `filter_gateway_output` maps both.
/// Leaving 0x7F to fall through rendered it as an arbitrary PETSCII glyph on
/// the C64, so the two PETSCII output translators disagreed about a byte they
/// agree about on input.
pub(crate) fn translate_ascii_to_petscii_byte(byte: u8) -> u8 {
    match byte {
        b'A'..=b'Z' => byte + 32,
        b'a'..=b'z' => byte - 32,
        0x08 | 0x7F => 0x9D,
        _ => byte,
    }
}

/// State machine that normalizes inbound punctuation so it renders
/// legibly on a C64 in lower/upper (text) mode.  Old ASCII text files
/// use back-tick as a "left single quote" and tilde as a dash; on the
/// C64 0x60 renders as a horizontal bar (the "thick underscore" users
/// reported) and 0x7E as a graphic.  Modern hosts emit UTF-8 "smart"
/// quotes, dashes, and ellipses (all `0xE2 0x80 0xXX`).  None of these
/// land on the intended glyph in PETSCII, so we fold them down to plain
/// ASCII before the case-swap step.  High bytes the C64 can't display
/// are dropped (PETSCII color/control range) or replaced with '?'.
/// Stateful so a UTF-8 sequence split across TCP reads is still decoded.
#[derive(Default)]
pub(crate) enum PetsciiPunctState {
    #[default]
    Normal,
    SawE2,   // got 0xE2, awaiting 0x80
    SawE280, // got 0xE2 0x80, awaiting the final byte
    /// A three- or four-byte UTF-8 character under way: `have` of its `want`
    /// bytes so far, held in `bytes`.  Shown as one `?` once complete; if a
    /// byte that cannot continue it arrives first, it was not UTF-8 (a CP437
    /// or Latin-1 host) and the held bytes are shown one `?` each, as any
    /// high byte is, before that byte is read afresh.
    ///
    /// Not two-byte characters: CP437 box drawing (`C0`-`DF`) followed by
    /// another box glyph (`B0`-`BF`) is a valid two-byte sequence -- `┌─┐` is
    /// `DA C4 BF` -- so collapsing those merged an ANSI BBS's box edges.
    Multi { bytes: [u8; 4], have: u8, want: u8 },
}

impl PetsciiPunctState {
    /// Give up on a held character: its bytes as the old per-byte rule shows
    /// them (an `E2` or `E2 80` is one `?`), and start afresh.
    fn flush(&mut self, out: &mut Vec<u8>) {
        match std::mem::take(self) {
            PetsciiPunctState::Normal => {}
            PetsciiPunctState::SawE2 | PetsciiPunctState::SawE280 => out.push(b'?'),
            PetsciiPunctState::Multi { bytes, have, .. } => {
                for &b in &bytes[..have as usize] {
                    push_high_byte(b, out);
                }
            }
        }
    }
}

/// One held byte as a lone high byte is shown: `?`, or nothing for the
/// control range (see `feed_ground`).
fn push_high_byte(byte: u8, out: &mut Vec<u8>) {
    if !(0x80..=0x9F).contains(&byte) {
        out.push(b'?');
    }
}

/// A UTF-8 continuation byte.
fn is_continuation(byte: u8) -> bool {
    (0x80..=0xBF).contains(&byte)
}

impl PetsciiPunctState {
    /// Push one input byte, appending its normalized replacement (zero
    /// or more bytes — the ellipsis expands to three) to `out`.
    pub(crate) fn feed(&mut self, byte: u8, out: &mut Vec<u8>) {
        match self {
            PetsciiPunctState::Normal => self.feed_ground(byte, out),
            PetsciiPunctState::SawE2 => {
                if byte == 0x80 {
                    *self = PetsciiPunctState::SawE280;
                } else if is_continuation(byte) {
                    // Another U+2xxx character (box drawing, arrows): held
                    // until its third byte says whether it is one.
                    *self = PetsciiPunctState::Multi { bytes: [0xE2, byte, 0, 0], have: 2, want: 3 };
                } else {
                    // The 0xE2 wasn't the lead of a U+2018-range glyph.
                    // Emit '?' for the orphaned lead byte and reprocess
                    // this one from the ground state (it may itself be a
                    // fresh 0xE2 or other meaningful byte).
                    out.push(b'?');
                    *self = PetsciiPunctState::Normal;
                    self.feed_ground(byte, out);
                }
            }
            PetsciiPunctState::SawE280 => {
                match byte {
                    0x98 | 0x99 => out.push(0x27),         // ‘ ’ → '
                    0x9C | 0x9D => out.push(0x22),         // “ ” → "
                    0x93 | 0x94 => out.push(b'-'),         // en/em dash → -
                    0xA6 => out.extend_from_slice(b"..."), // … → ...
                    _ if is_continuation(byte) => out.push(b'?'), // other U+20xx
                    _ => {
                        // Not UTF-8 after all: `?` for the lead pair, and this
                        // byte is read afresh.
                        out.push(b'?');
                        *self = PetsciiPunctState::Normal;
                        self.feed_ground(byte, out);
                        return;
                    }
                }
                *self = PetsciiPunctState::Normal;
            }
            PetsciiPunctState::Multi { bytes, have, want } => {
                if is_continuation(byte) {
                    bytes[*have as usize] = byte;
                    *have += 1;
                    if *have == *want {
                        out.push(b'?');
                        *self = PetsciiPunctState::Normal;
                    }
                } else {
                    // Not UTF-8 after all: each held byte as itself, then this
                    // one afresh, so a lone high byte never swallows the text
                    // after it.
                    for &b in &bytes[..*have as usize] {
                        push_high_byte(b, out);
                    }
                    *self = PetsciiPunctState::Normal;
                    self.feed_ground(byte, out);
                }
            }
        }
    }

    /// Handle one byte in the ground state (not mid-UTF-8 sequence).
    fn feed_ground(&mut self, byte: u8, out: &mut Vec<u8>) {
        match byte {
            0xE2 => *self = PetsciiPunctState::SawE2,
            0x60 => out.push(0x27),        // back-tick → apostrophe
            0x7E => out.push(b'-'),        // tilde → dash
            0x80..=0x9F => {}              // PETSCII color/control — drop
            // One `?` per three- or four-byte character, not per byte: `┤`
            // (E2 94 A4) was `??` and `─` (E2 94 80) `?`, so a modern host's
            // box drawing lost its column alignment on a C64.  Two-byte leads
            // stay per byte -- see `Multi`.
            0xE0..=0xEF => *self = PetsciiPunctState::Multi { bytes: [byte, 0, 0, 0], have: 1, want: 3 },
            0xF0..=0xF4 => *self = PetsciiPunctState::Multi { bytes: [byte, 0, 0, 0], have: 1, want: 4 },
            0xA0..=0xFF => out.push(b'?'), // other high bytes
            _ => out.push(byte),
        }
    }
}

/// Host text on its way to a C64: punctuation folded by [`PetsciiPunctState`]
/// (UTF-8 quotes and dashes to ASCII, a tilde to a dash, control-range high
/// bytes dropped, others to `?`), then each byte case-swapped and BS/DEL turned
/// into CRSR LEFT by [`translate_ascii_to_petscii_byte`].  Stateful, so a UTF-8
/// sequence split across reads still decodes.  Only for *text*: the PETSCII
/// control bytes `AnsiToPetscii` emits for an escape sequence must not come
/// through here, or the 0x80-0x9F colour codes are dropped.
#[derive(Default)]
pub(crate) struct PetsciiText {
    punct: PetsciiPunctState,
    /// The C64's cursor column as far as this stream has moved it, for TAB.
    /// Counted over everything sent -- text and the control bytes
    /// `AnsiToPetscii` emits -- by [`PetsciiText::settle`].  An estimate: a
    /// host's absolute cursor addressing is dropped, not followed, so after one
    /// this can be wrong until the next CR, CLR or HOME.  Wrong costs a tab
    /// stop's alignment; the 0x09 it replaces cost the spacing altogether.
    col: u8,
}

/// A C64 screen's width, and so where its cursor wraps.
const C64_COLS: u8 = 40;
/// ASCII horizontal tab.
const TAB: u8 = 0x09;

/// The column after `byte` reaches a C64 at `col`.
fn next_col(col: u8, byte: u8) -> u8 {
    match byte {
        0x0D | 0x8D | CLR | HOME => 0,
        // Left at column 0 is the end of the row above.
        CRSR_LEFT | 0x14 => col.checked_sub(1).unwrap_or(C64_COLS - 1),
        CRSR_RIGHT | 0x20..=0x7F | 0xA0..=0xFF => (col + 1) % C64_COLS,
        // Colours, RVS, up/down, LF, bell: the column stays.
        _ => col,
    }
}

impl PetsciiText {
    pub(crate) fn feed(&mut self, byte: u8, out: &mut Vec<u8>) {
        let start = out.len();
        self.punct.feed(byte, out);
        for v in out[start..].iter_mut() {
            *v = translate_ascii_to_petscii_byte(*v);
        }
    }

    /// **A host's TAB, as spaces.**  On a C64 0x09 enables the case-switch
    /// key and moves nothing, so a tab-aligned listing -- `ls -C`, a tabbed
    /// source file -- arrived with its columns run together.  Expanded to the
    /// next multiple of eight, as a VT100's default stops are, and like a
    /// VT100 never past the last column: a tab there stays put rather than
    /// wrapping into the row below.  The CP/M emulator's BDOS does the same
    /// for its guests (`cpm_term::Adm3a::bdos_conout`), to stops of eight but
    /// uncapped, as CP/M does.
    ///
    /// Everything `out` gained from `start` is walked to keep [`Self::col`]:
    /// only text bytes can be a TAB (`AnsiToPetscii` never emits one, and the
    /// text half passes 0x09 through untouched), but every byte moves the
    /// cursor.
    fn settle(&mut self, out: &mut Vec<u8>, start: usize) {
        if !out[start..].contains(&TAB) {
            for &b in &out[start..] {
                self.col = next_col(self.col, b);
            }
            return;
        }
        let sent: Vec<u8> = out.drain(start..).collect();
        for b in sent {
            if b == TAB {
                let to_stop = 8 - self.col % 8;
                for _ in 0..to_stop.min(C64_COLS - 1 - self.col) {
                    out.push(b' ');
                    self.col += 1;
                }
            } else {
                out.push(b);
                self.col = next_col(self.col, b);
            }
        }
    }

    /// Show whatever a half-received character is holding, one `?` per byte
    /// as any high byte is.  For an escape sequence about to start: held
    /// across one, the `?` would land where the sequence moved the cursor to,
    /// in the colour it set.
    fn flush_held(&mut self, out: &mut Vec<u8>) {
        let start = out.len();
        self.punct.flush(out);
        for v in out[start..].iter_mut() {
            *v = translate_ascii_to_petscii_byte(*v);
        }
    }
}

/// Host output to a C64: escape sequences through `ansi`, text through `text`.
/// The one loop both callers (the gateway's PETSCII filter and the modem's
/// `AT+PETSCII=1`) run, so the two cannot drift: in particular, text held
/// mid-character is shown before an escape sequence, not after it.
pub(crate) fn feed_petscii(
    ansi: &mut AnsiToPetscii,
    text: &mut PetsciiText,
    input: &[u8],
    out: &mut Vec<u8>,
) {
    for &b in input {
        let start = out.len();
        if b == 0x1B && ansi.state == 0 {
            text.flush_held(out);
        }
        ansi.feed(b, &mut |b, out: &mut Vec<u8>| text.feed(b, out), out);
        text.settle(out, start);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A held character split across reads still decodes as one: the state
    /// is the caller's, kept between `feed_petscii` calls.
    #[test]
    fn test_a_held_character_split_across_reads_is_one_question_mark() {
        let mut ansi = AnsiToPetscii::new();
        let mut text = PetsciiText::default();
        let mut out = Vec::new();
        feed_petscii(&mut ansi, &mut text, "a\u{4E2D}".as_bytes().split_at(3).0, &mut out);
        assert_eq!(out, vec![translate_ascii_to_petscii_byte(b'a')], "a held byte came out early");
        feed_petscii(&mut ansi, &mut text, &[0xAD, b'b'], &mut out);
        assert_eq!(
            out,
            vec![
                translate_ascii_to_petscii_byte(b'a'),
                b'?',
                translate_ascii_to_petscii_byte(b'b'),
            ]
        );
    }

    /// Run a whole stream through, with a text handler that passes bytes
    /// through unchanged — the escape translation is what is under test here,
    /// not any caller's character mapping.
    fn xlate(input: &[u8]) -> Vec<u8> {
        let mut st = AnsiToPetscii::new();
        let mut out = Vec::new();
        let mut text = |b: u8, out: &mut Vec<u8>| out.push(b);
        for &b in input {
            st.feed(b, &mut text, &mut out);
        }
        out
    }

    /// The measured table: telnetbible.com rendering one screen twice, once
    /// as ANSI and once as native PETSCII.  Its own opinion of what each of
    /// its colours means on a Commodore, captured 2026-09-05.
    #[test]
    fn test_the_measured_board_agrees_with_the_colour_table() {
        for (ansi, petscii) in [
            (&b"\x1b[34m"[..], BLUE),
            (&b"\x1b[1;96m"[..], CYAN),
            (&b"\x1b[93m"[..], YELLOW),
            (&b"\x1b[1;33m"[..], YELLOW),
            (&b"\x1b[92m"[..], LIGHT_GREEN),
            (&b"\x1b[32m"[..], GREEN),
        ] {
            assert_eq!(
                xlate(ansi),
                vec![petscii],
                "{:?} should translate to {:02X}",
                String::from_utf8_lossy(&ansi[1..]),
                petscii
            );
        }
        // A reset also leaves reverse video, which is why it is two bytes.
        assert_eq!(xlate(b"\x1b[0m"), vec![RVS_OFF, DEFAULT_COLOUR]);
    }

    #[test]
    fn test_clear_screen_and_home() {
        // The exact opener telnetbible.com sends.  A C64's CLR homes as well,
        // so the pair is a clear followed by a redundant-but-harmless home.
        assert_eq!(xlate(b"\x1b[2J\x1b[H"), vec![CLR, HOME]);
        assert_eq!(xlate(b"\x1b[J"), Vec::<u8>::new(), "erase-to-end has no equivalent");
        assert_eq!(xlate(b"\x1b[0J"), Vec::<u8>::new());
        assert_eq!(xlate(b"\x1b[1J"), Vec::<u8>::new());
        assert_eq!(xlate(b"\x1b[3J"), vec![CLR]);
        // Addressing a real row and column is dropped, not approximated.
        assert_eq!(xlate(b"\x1b[10;5H"), Vec::<u8>::new());
        assert_eq!(xlate(b"\x1b[1;1H"), vec![HOME]);
    }

    #[test]
    fn test_cursor_movement_repeats_the_petscii_byte() {
        assert_eq!(xlate(b"\x1b[A"), vec![CRSR_UP]);
        assert_eq!(xlate(b"\x1b[3B"), vec![CRSR_DOWN; 3]);
        assert_eq!(xlate(b"\x1b[0C"), vec![CRSR_RIGHT], "a zero count means one");
        assert_eq!(xlate(b"\x1b[2D"), vec![CRSR_LEFT; 2]);
        // A host asking for thousands of moves cannot flood a 300-baud wire.
        assert_eq!(xlate(b"\x1b[9999B").len(), 80);
    }

    #[test]
    fn test_bold_selects_the_bright_colour_across_sequences() {
        // Both spellings must give the same byte: boards write each.
        assert_eq!(xlate(b"\x1b[1;31m"), vec![LIGHT_RED]);
        assert_eq!(xlate(b"\x1b[1m\x1b[31m"), vec![LIGHT_RED]);
        assert_eq!(xlate(b"\x1b[31m"), vec![RED]);
        // …and it has to be cleared again by a reset or by 22.
        assert_eq!(
            xlate(b"\x1b[1m\x1b[0m\x1b[31m"),
            vec![RVS_OFF, DEFAULT_COLOUR, RED]
        );
        assert_eq!(xlate(b"\x1b[1m\x1b[22m\x1b[31m"), vec![RED]);
    }

    #[test]
    fn test_reverse_video() {
        assert_eq!(xlate(b"\x1b[7m"), vec![RVS_ON]);
        assert_eq!(xlate(b"\x1b[27m"), vec![RVS_OFF]);
        assert_eq!(xlate(b"\x1b[7;32m"), vec![RVS_ON, GREEN]);
    }

    /// Extended colour must consume its own sub-parameters.
    ///
    /// Ignoring the `38` left `5` and the index to be read as ordinary colour
    /// codes on the next turn of the loop, so a 256-colour blue arrived
    /// yellow, and a 256-colour *background* set the foreground.  Every one of
    /// these was measured against the code before the fix.
    #[test]
    fn test_extended_colour_consumes_its_own_parameters() {
        // The first sixteen indices are the basic sixteen, so they translate.
        assert_eq!(xlate(b"\x1b[38;5;1m"), vec![RED]);
        assert_eq!(xlate(b"\x1b[38;5;9m"), vec![LIGHT_RED]);
        assert_eq!(xlate(b"\x1b[38;5;4m"), vec![BLUE]);
        // Beyond them there is no PETSCII equivalent, so nothing is emitted --
        // and in particular NOT a colour read out of the index.
        assert_eq!(xlate(b"\x1b[38;5;33m"), Vec::<u8>::new(), "33 must not read as ESC[33m");
        assert_eq!(xlate(b"\x1b[38;5;196m"), Vec::<u8>::new());
        // Truecolour: three more parameters, none of them a colour code.
        assert_eq!(xlate(b"\x1b[38;2;30;40;50m"), Vec::<u8>::new());
        // A background request must never touch the foreground.
        assert_eq!(xlate(b"\x1b[48;5;31m"), Vec::<u8>::new(), "background must not set text colour");
        assert_eq!(xlate(b"\x1b[48;5;1m"), Vec::<u8>::new());
        assert_eq!(xlate(b"\x1b[48;2;1;2;3m"), Vec::<u8>::new());
        // Parameters after a complete extended colour still apply.
        assert_eq!(xlate(b"\x1b[38;5;33;32m"), vec![GREEN]);
        assert_eq!(xlate(b"\x1b[0;38;2;1;2;3;1;31m"), vec![RVS_OFF, DEFAULT_COLOUR, LIGHT_RED]);
        // A truncated one drops the remainder rather than guessing at it.
        assert_eq!(xlate(b"\x1b[38m"), Vec::<u8>::new());
        assert_eq!(xlate(b"\x1b[38;9;31m"), Vec::<u8>::new());
    }

    /// An unterminated string sequence must not silence the terminal.
    ///
    /// The CSI path has always had a cap; this state had none, and the
    /// stripper this module replaced had no string state at all -- so on the
    /// modem path a stray `1B 5D` used to cost nothing and would have cost the
    /// rest of the session.
    #[test]
    fn test_an_unterminated_string_sequence_gives_up() {
        let mut wire = vec![0x1B, b']'];
        wire.extend(std::iter::repeat_n(b'x', STRING_SEQ_CAP + 8));
        wire.extend_from_slice(b"visible");
        let out = xlate(&wire);
        assert!(
            out.ends_with(b"visible"),
            "the line never came back: {:?}",
            String::from_utf8_lossy(&out)
        );
        // A terminated one still costs nothing, however long the run before it.
        let mut ok = vec![0x1B, b']'];
        ok.extend(std::iter::repeat_n(b'y', 64));
        ok.extend_from_slice(b"\x07after");
        assert_eq!(xlate(&ok), b"after".to_vec());
    }

    #[test]
    fn test_background_and_unknown_attributes_are_dropped() {
        // A C64's background belongs to the user; a BBS does not get a vote.
        assert_eq!(xlate(b"\x1b[44m"), Vec::<u8>::new());
        assert_eq!(xlate(b"\x1b[4m"), Vec::<u8>::new(), "underline");
        assert_eq!(xlate(b"\x1b[38;5;208m"), Vec::<u8>::new(), "256-colour");
        assert_eq!(xlate(b"\x1b[?25l"), Vec::<u8>::new(), "private-use");
        assert_eq!(xlate(b"\x1b[6n"), Vec::<u8>::new(), "device query");
    }

    /// The property that makes this safe to put on a live byte stream: a
    /// stream split at any point must translate to the same thing as one that
    /// arrived whole, because a 4 KB read boundary falls wherever it likes.
    ///
    /// Through `feed_petscii`, two calls, as the gateway and the modem make
    /// them -- so everything carried between reads is under test: an escape
    /// half read, a UTF-8 character half held, and the column a TAB counts
    /// from.  It fed one `AnsiToPetscii` byte by byte in both halves, which is
    /// the same loop as feeding it whole and could not fail.
    #[test]
    fn test_a_stream_split_at_any_byte_gives_the_same_answer() {
        let wire = "a\x1b[1;32mb\x1b[2Jc\x1b[3Dd\x1b[0me\u{2019}f\tg\u{4E2D}\th".as_bytes();
        let whole = {
            let (mut ansi, mut text, mut out) = (AnsiToPetscii::new(), PetsciiText::default(), Vec::new());
            feed_petscii(&mut ansi, &mut text, wire, &mut out);
            out
        };
        assert!(whole.contains(&b' ') && !whole.contains(&TAB), "the tabs were expanded");
        for cut in 0..wire.len() {
            let (mut ansi, mut text, mut out) = (AnsiToPetscii::new(), PetsciiText::default(), Vec::new());
            feed_petscii(&mut ansi, &mut text, &wire[..cut], &mut out);
            feed_petscii(&mut ansi, &mut text, &wire[cut..], &mut out);
            assert_eq!(out, whole, "split at {} changed the output", cut);
        }
    }

    fn petscii(input: &[u8]) -> Vec<u8> {
        let (mut ansi, mut text, mut out) = (AnsiToPetscii::new(), PetsciiText::default(), Vec::new());
        feed_petscii(&mut ansi, &mut text, input, &mut out);
        out
    }

    /// **A host's TAB reaches a C64 as spaces to the next stop of eight.**
    /// 0x09 on a C64 enables the case switch and moves nothing, so `ls -C`
    /// arrived with its columns run together.
    #[test]
    fn test_a_tab_becomes_spaces_to_the_next_stop() {
        let a = translate_ascii_to_petscii_byte(b'a');
        let b = translate_ascii_to_petscii_byte(b'b');
        let spaces = |n: usize| vec![b' '; n];
        assert_eq!(petscii(b"a\tb"), [vec![a], spaces(7), vec![b]].concat());
        assert_eq!(petscii(b"\tb"), [spaces(8), vec![b]].concat(), "column 0 tabs a full stop");
        assert_eq!(petscii(b"aaaaaaaa\tb")[8..], [spaces(8), vec![b]].concat(), "on a stop, the next");
        // A CR, CLR or HOME starts the count again.
        assert_eq!(petscii(b"aaa\r\tb")[4..], [spaces(8), vec![b]].concat());
        assert_eq!(petscii(b"aaa\x1b[2J\tb")[4..], [spaces(8), vec![b]].concat());
        assert_eq!(petscii(b"aaa\x1b[H\tb")[4..], [spaces(8), vec![b]].concat());
        // Colour codes are not columns; cursor moves are.
        assert_eq!(petscii(b"\x1b[32m\tb")[1..], [spaces(8), vec![b]].concat());
        assert_eq!(petscii(b"\x1b[3C\tb")[3..], [spaces(5), vec![b]].concat());
        // A UTF-8 character is one column, as the one `?` it becomes.
        assert_eq!(petscii("\u{2019}\tb".as_bytes())[1..], [spaces(7), vec![b]].concat());
        // Never past the last column: from 35 to 39, and from 39 nowhere --
        // a C64 wraps at the 40th, and a TAB that wrapped would cost a row.
        let mut line = vec![b'a'; 35];
        line.push(TAB);
        line.push(b'b');
        assert_eq!(petscii(&line)[35..], [spaces(4), vec![b]].concat());
        let mut line = vec![b'a'; 39];
        line.extend_from_slice(b"\tb");
        assert_eq!(petscii(&line)[39..], [b], "a tab at the last column stays put");
        // Past the 40th the cursor is on the next row.
        let mut line = vec![b'a'; 41];
        line.extend_from_slice(b"\tb");
        assert_eq!(petscii(&line)[41..], [spaces(7), vec![b]].concat());
        // A TAB that cuts an escape short is still a TAB (ECMA-48 executes it).
        assert_eq!(petscii(b"\x1b[\tb"), [spaces(8), vec![b]].concat());
        // No 0x09 survives anywhere.
        assert!(!petscii(b"\t\t\x1b[1;31m\t\r\t").contains(&TAB));
    }

    #[test]
    fn test_ordinary_text_reaches_the_caller_untouched() {
        // Every byte that is not part of a sequence, including the high half
        // a PETSCII stream is full of.
        let mut st = AnsiToPetscii::new();
        let mut out = Vec::new();
        let mut text = |b: u8, out: &mut Vec<u8>| out.push(b);
        for b in 0u8..=255 {
            if b == 0x1B {
                continue;
            }
            st.feed(b, &mut text, &mut out);
        }
        assert_eq!(out.len(), 255);
        assert!(!st.mid_sequence());
    }

    #[test]
    fn test_an_unterminated_sequence_cannot_eat_the_stream() {
        // A host that drops a final byte must not silence everything after it.
        let long = [b'1'; CSI_PARAM_CAP + 10];
        let mut wire = vec![0x1B, b'['];
        wire.extend_from_slice(&long);
        wire.extend_from_slice(b"visible");
        let out = xlate(&wire);
        assert!(
            out.ends_with(b"visible"),
            "recovered output was {:?}",
            String::from_utf8_lossy(&out)
        );
    }

    #[test]
    fn test_two_character_sequences_are_dropped_whole() {
        // `ESC 7`, `ESC 8`, `ESC =`, charset selectors.  None has a PETSCII
        // equivalent, and dropping the ESC alone would leave the following
        // byte on screen as a stray glyph.  (Carried over from the stripper
        // this module replaced, which had this case and little else.)
        assert_eq!(xlate(b"A\x1b7B"), b"AB".to_vec());
        assert_eq!(xlate(b"A\x1b=B"), b"AB".to_vec());
        // With an intermediate byte the sequence runs to its final byte:
        // `ESC ( B` (xterm's sgr0 starts with it) left a stray "b".
        assert_eq!(xlate(b"A\x1b(BB"), b"AB".to_vec());
        assert_eq!(xlate(b"A\x1b#8B"), b"AB".to_vec());
        // Cut short by a control, which still acts.
        assert_eq!(xlate(b"\x1b(\rX"), b"\rX".to_vec());
    }

    #[test]
    fn test_string_sequences_are_swallowed_to_their_terminator() {
        // A window title reaches no C64, under either terminator.
        assert_eq!(xlate(b"\x1b]0;title\x07ok"), b"ok".to_vec());
        assert_eq!(xlate(b"\x1b]0;title\x1b\\ok"), b"ok".to_vec());
    }

    #[test]
    fn test_commodore_keys_out_to_an_ascii_host() {
        assert_eq!(key_to_ansi_host(CRSR_UP), Some(&b"\x1b[A"[..]));
        assert_eq!(key_to_ansi_host(CRSR_DOWN), Some(&b"\x1b[B"[..]));
        assert_eq!(key_to_ansi_host(CRSR_RIGHT), Some(&b"\x1b[C"[..]));
        assert_eq!(key_to_ansi_host(CRSR_LEFT), Some(&b"\x1b[D"[..]));
        // The key a C64 user calls ESC, which used to arrive as an underscore.
        assert_eq!(key_to_ansi_host(BACK_ARROW), Some(&b"\x1b"[..]));
        // Everything else is the caller's business, including the keys that
        // already work: RUN/STOP is 03 and must stay a literal Ctrl-C, and a
        // real ESC needs no help.
        for b in [0x03u8, 0x0D, 0x14, 0x1B, b'A', b'z', 0x92, 0x9E] {
            assert_eq!(key_to_ansi_host(b), None, "byte {:02X}", b);
        }
    }
}

