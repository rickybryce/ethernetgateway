//! Session lifecycle: terminal-type detection, authentication, the main
//! menu loop + main menu, farewell, and shared help/error display
//! helpers.
//!
//! Split out of `telnet/mod.rs`; behaviour unchanged.

use super::*;

/// Map a TTYPE name reported by the client (via `IAC SB TTYPE IS ...`)
/// to one of our TerminalType variants. Returns None for names we don't
/// recognize, leaving the BACKSPACE press as the only evidence there is.
/// Names arrive uppercase per RFC 1091, but we match case-insensitively
/// to be tolerant of non-compliant clients.
pub(crate) fn match_terminal_name(name: &str) -> Option<TerminalType> {
    let upper = name.trim().to_ascii_uppercase();
    if upper.is_empty() {
        return None;
    }
    // PETSCII clients: C64, C128, and explicit PETSCII names.
    if upper == "C64"
        || upper == "C128"
        || upper == "COMMODORE"
        || upper.starts_with("PETSCII")
        || upper.starts_with("C64")
        || upper.starts_with("C128")
    {
        return Some(TerminalType::Petscii);
    }
    // ANSI-capable: xterm family, vt100+, ansi*, linux console, screen/tmux.
    if upper.starts_with("XTERM")
        || upper.starts_with("VT")
        || upper.starts_with("ANSI")
        || upper.starts_with("LINUX")
        || upper.starts_with("SCREEN")
        || upper.starts_with("TMUX")
        || upper.starts_with("RXVT")
        || upper.starts_with("KONSOLE")
        || upper.starts_with("ALACRITTY")
        || upper.starts_with("WEZTERM")
        || upper == "CYGWIN"
        || upper == "PUTTY"
    {
        return Some(TerminalType::Ansi);
    }
    // Dumb/unknown terminals: fall back to plain ASCII (no color).
    if upper == "DUMB" || upper == "UNKNOWN" || upper == "NETWORK" {
        return Some(TerminalType::Ascii);
    }
    None
}

pub(crate) fn is_backspace_key(byte: u8, erase_char: u8) -> bool {
    byte == erase_char || byte == 0x08 || byte == 0x7F || byte == 0x14
}

/// Take the last character typed off a line's bytes, for one Backspace.
///
/// A UTF-8 terminal sends `é` as two bytes but shows one column, so its
/// whole sequence goes: popping one byte left a stray lead byte the screen
/// no longer showed, and the line was then not UTF-8.  `utf8` false (a
/// C64, whose bytes are PETSCII) pops one.  A Latin-1 terminal's bytes are
/// one each, and the one pair it could type that reads as UTF-8 (`Ã©`) is
/// read as `é` everywhere else too (`decode_text`), so it goes as one.
///
/// How many bytes went: a password, echoed a `*` per byte, rubs out that
/// many.
pub(crate) fn pop_typed_char(buf: &mut Vec<u8>, utf8: bool) -> usize {
    let Some(last) = buf.pop() else { return 0 };
    if !utf8 || !(0x80..=0xBF).contains(&last) {
        return 1;
    }
    for n in 1..=3 {
        let Some(at) = buf.len().checked_sub(n) else { return 1 };
        let seq = [&buf[at..], &[last][..]].concat();
        if std::str::from_utf8(&seq).is_ok_and(|s| s.chars().count() == 1) {
            buf.truncate(at);
            return n + 1;
        }
    }
    1
}

/// The erase character to use when the detection prompt was answered with
/// something that cannot be a backspace key.
///
/// 0x7F costs nothing: [`is_backspace_key`] accepts 0x08, 0x7F and 0x14
/// unconditionally, so the three real backspace keys keep working whatever this
/// is.  It is also the `TelnetSession` default, so an undetected session and a
/// mis-detected one behave the same.
pub(crate) const DEFAULT_ERASE_CHAR: u8 = 0x7F;

/// Can `byte` be somebody's backspace key?
///
/// **Space alone cannot.**  Terminal detection takes whatever byte answers its
/// prompt and makes it the session's erase character, which is the right design
/// — it *measures* the key instead of guessing it, and that is the only way to
/// serve a machine whose editing key is unusual.  The one answer it must not
/// take at face value is `0x20`.
///
/// Space is what bites.  `ATDT ethernetgateway` from inside the CP/M emulator
/// opens a *second* terminal-detection prompt, which is easy to tap space at,
/// and from then on every space in a weather location, a filename or a password
/// erased a character instead of adding one — and worse, the three gateway
/// paths translate `erase_char` to `0x7F` on the way out (`gateway.rs`), so
/// every space typed at a remote host arrived as a destructive DEL.  Measured
/// live 2026-08-14: `New York` echoed back `New<BS> <BS>York`.
///
/// **The rule is this narrow on purpose, and the first version was not.**  It
/// refused every printable byte, which is wrong about real hardware: an Apple I
/// clone's editing key is the back arrow, `0x5F` — `←` in ASCII-1963, before
/// that code point became underscore — and the early Unix ttys erased with
/// `#`, `0x23`.  Both are printable, both are somebody's genuine backspace, and
/// banning the range would have told those users their own key was invalid
/// while quietly refusing to erase with it.  Space earns its exception on its
/// own terms rather than by being printable: no keyboard sends `0x20` as an
/// editing key (a space is what *paints over* an erased column, not what
/// commands the erase), it is the reflex answer to any unexplained prompt, and
/// it is the one character whose loss breaks ordinary typing everywhere.
///
/// The terminal *type* is decided by the byte either way and is not touched
/// here: a space still means ASCII, which is where it already fell.
pub(crate) fn can_be_erase_char(byte: u8) -> bool {
    byte != b' '
}

/// The terminal-detection prompt.
///
/// **Must fit 40 columns.**  This is the one screen written before the terminal
/// is known, so the narrowest one it could be — a 40-column PETSCII C64 — is
/// what it has to fit.  Held by `test_the_detection_prompts_fit_a_c64_screen`
/// rather than by counting it here, and extracted as a constant for the same
/// reason the help lines are: a test that restates the string cannot catch the
/// string changing.
pub(crate) const DETECT_PROMPT: &str = "Press BACKSPACE to detect terminal: ";

/// How long the BACKSPACE prompt waits for a key.
///
/// Two values, because the two situations are not the same question.  With
/// nothing to fall back on the prompt is the only way to learn anything, so it
/// waits a full minute before giving up on the session.  With a terminal
/// already announced it only needs long enough for a person to press a key,
/// and the fallback lands on exactly the answer the announcement would have
/// given, so a short wait cannot be worse than not asking at all.
///
/// **`ANNOUNCED_WAIT` is how long a person gets, and it was too short at 10 s.**
/// The argument above quietly assumes the announcement is right about the
/// terminal, and the case this gateway exists for is the one where it is not:
/// a Commodore behind tcpser or a WiFi modem has the *bridge* announcing
/// `VT100` on its behalf, so a C64 owner who does not find INST/DEL within the
/// window gets 80-column menus whose lowercase lands in the machine's graphics
/// range -- unreadable, on first contact, with nothing saying why.  Ten seconds
/// is not long to read a 40-column prompt and find a key.  Measured on the real
/// rig: answered inside a second it detects PETSCII and draws a readable
/// 40-column screen; answered late it is ANSI and is not.
///
/// It is an upper bound only -- `timeout` returns the instant a byte arrives,
/// so pressing the key continues at once and nobody waits out the 30 s.
/// Lengthening it therefore costs only a client that never presses anything,
/// which is a script, which is not using the session it is waiting for.
///
/// Ricky's call, 2026-09-12.
///
/// Neither is the session idle allowance (`idle_timeout_secs`, 900 s by
/// default): that one is applied *inside* `read_byte_filtered` and is handled
/// below, because an idle timeout firing first must still reach the fallback
/// rather than dropping a client that told us what it was.
pub(crate) const DETECT_WAIT: std::time::Duration = std::time::Duration::from_secs(60);
pub(crate) const ANNOUNCED_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// The re-ask when the answer was a space.  Same 40-column budget, which is why
/// it is this terse — the first draft said "Space cannot be the erase key.
/// Press BACKSPACE: " and was 48 columns, wrapping on exactly the terminal this
/// prompt exists to identify.
pub(crate) const DETECT_REPROMPT: &str = "Space cannot erase. Press BACKSPACE: ";

/// The widest a body line may be: 40 columns less the two-space indent.
const BODY_WIDTH: usize = 38;

/// The screen a slave shows when it cannot log in to its master.
///
/// **Fitted to the narrowest terminal this gateway serves** — a 40-column
/// PETSCII C64, with the two-space indent the menus use — and short enough to
/// leave room for the prompt inside 22 rows.  Held by
/// `test_the_master_password_screen_fits_a_c64` rather than by counting here.
///
/// A pure function so the text can be tested without a session, and so the
/// desktop and web surfaces can show the same words rather than three
/// paraphrases that drift.
pub(crate) fn master_password_screen_lines(host: &str, port: u16) -> Vec<String> {
    let mut lines = vec![
        "This gateway is a SLAVE and cannot".to_string(),
        "log in to its master at".to_string(),
    ];
    // **Wrapped, not truncated.**  The address is the point of the line -- it
    // says WHICH master -- and an IPv6 one runs to 45 columns with its port.
    // Cutting it would hide the part an operator checks against their config;
    // a second row is affordable and a missing octet is not.
    let addr = format!("{}:{}", host, port);
    let mut rest = addr.as_str();
    while !rest.is_empty() {
        let take = rest.chars().count().min(BODY_WIDTH);
        let at = rest.char_indices().nth(take).map(|(i, _)| i).unwrap_or(rest.len());
        lines.push(rest[..at].to_string());
        rest = &rest[at..];
    }
    lines.extend([
        String::new(),
        "Its key was refused and no password".to_string(),
        "is stored, so it cannot register.".to_string(),
        String::new(),
        "Check the master is up and reachable".to_string(),
        "at that address, then enter its".to_string(),
        "password. It is used once to enrol".to_string(),
        "this slave's key and is not stored.".to_string(),
    ]);
    lines
}

/// The line that confirms the detection.  Its own function so its width is
/// tested: `PETSCII (Commodore 64)` made it 41 columns, and the one terminal it
/// was too wide for was the one it named.
pub(in crate::telnet) fn detected_line(terminal: TerminalType) -> String {
    let name = match terminal {
        TerminalType::Petscii => "PETSCII (C64)",
        TerminalType::Ansi => "ANSI",
        TerminalType::Ascii => "ASCII",
    };
    format!("\r\nTerminal detected: {name}\r\n")
}

/// Which optional items the main menu is drawing.
///
/// **A named pair rather than two `bool` parameters.**  `main_menu_rows(true,
/// true, None)` reads the same whichever way round the two are, and the
/// compiler cannot tell -- the trap this codebase already avoided once by
/// threading a `GatewayFilter` instead of a `petscii` bool beside a
/// `translate` one.
///
/// It is also what makes the gating **testable**: both flags come from process
/// state a test cannot set (`cpm_emu_enabled` from config, the second page
/// from the kernel's `no_new_privs` and the add-ons setting), so a builder that reads them itself can
/// only ever be exercised in whichever state the machine running the suite
/// happens to be in.  A first version of the guard did exactly that and passed
/// with the gating deleted.
#[derive(Clone, Copy, Debug)]
pub(in crate::telnet) struct MenuItems {
    /// The CP/M emulator item, from `cpm_emu_enabled`.
    pub cpm: bool,
    /// The second page, when it has anything on it (power items or
    /// add-ons -- `second_menu::second_page_has_items`).
    pub second_page: bool,
}

impl MenuItems {
    /// What this installation actually offers, right now.
    pub(in crate::telnet) fn live(cpm: bool) -> Self {
        MenuItems {
            cpm,
            second_page: crate::telnet::second_menu::second_page_has_items(),
        }
    }
}

/// The valid-key hint shown when the main menu gets a key it does not know.
///
/// Built from a list rather than written out, because the variants multiply:
/// `K` is gated on `cpm_emu_enabled` and `2` on the second page having
/// anything on it, which is four hand-written strings to keep in step — and the budget they have to fit is
/// tighter than it looks.
///
/// **The budget is 38, not 40.**  `show_error` prints a two-space indent in
/// front of whatever it is given, so a 40-character hint is 42 columns on a
/// C64, wraps, and costs a second row of a 22-row screen.  The literals this
/// replaced were 40 and 36 — the longer of them had been overflowing since it
/// was written, on the shipped default configuration, which is how a hand-
/// written string beside a comment reasoning about 40 columns goes wrong.
///
/// `R-T` is a range for the same budget, and so is the dropped `or` before
/// `H`.  Measured, with both optional keys present: the hint as it stands is
/// 36 characters (38 printed); spelling out `R, S, T` costs four more and puts
/// it at 40 (42 printed); restoring the `or` as well reaches 43 printed.  Each
/// change alone overflows, so both economies are load-bearing.  `A-C` was
/// already written as a range, so the notation is the screen's own.
///
/// `test_main_menu_error_hint` holds every variant against the real budget.
pub(in crate::telnet) fn main_menu_key_hint(items: MenuItems) -> String {
    let mut keys: Vec<&str> = vec!["A-C", "F", "G"];
    if items.cpm {
        keys.push("K");
    }
    keys.extend(["R-T", "W", "X"]);
    // After the letters, because that is where the row is -- and only when
    // the page it reaches has something on it.
    if items.second_page {
        keys.push("2");
    }
    keys.push("H");
    format!("Press {}.", keys.join(", "))
}

impl TelnetSession {

    /// Ask for the master's password, if this slave has no way in.
    ///
    /// Shown **before the main menu**, because a slave is headless and the
    /// operator who can fix this is whoever dialled in — on a C64 over a serial
    /// modem as often as not.  Skipping is always allowed: the gateway's other
    /// features work perfectly well while the relay is down, and a screen that
    /// could not be passed would lock somebody out of their own gateway.
    pub(in crate::telnet) async fn offer_master_password(
        &mut self,
    ) -> Result<(), std::io::Error> {
        let Some((host, port)) = crate::relay::master_credential_needed() else {
            return Ok(());
        };
        self.clear_screen().await?;
        self.send_line(&self.separator()).await?;
        self.send_line(&format!("  {}", self.red("MASTER PASSWORD NEEDED"))).await?;
        self.send_line(&self.separator()).await?;
        self.send_line("").await?;
        for line in master_password_screen_lines(&host, port) {
            if line.is_empty() {
                self.send_line("").await?;
            } else {
                self.send_line(&format!("  {}", line)).await?;
            }
        }
        self.send_line("").await?;
        self.send("  Password (ENTER to skip): ").await?;
        self.flush().await?;

        // The letters typed, as every password now is (`typed_text`): trimmed
        // as text, so a UTF-8 `à` keeps its last byte.
        let typed = self.get_password_input().await?.unwrap_or_default();
        let typed = self.typed_text(&typed);
        // No blank row before the answer: Enter has already ended the prompt
        // row (the input loop echoes CR LF), so one here was a second blank --
        // and the 23rd row of a screen whose body grows a line when the
        // address wraps.  `test_the_master_password_screen_fits_a_c64` draws it.
        if typed.trim().is_empty() {
            self.send_line("  Skipped. The relay stays down.").await?;
        } else {
            // **Held in memory, never written.** It is needed for exactly one
            // login -- the one that enrols this slave's key -- so writing it to
            // `egateway.conf` would put on disk the very thing this feature
            // exists to remove, for the sake of a few seconds.
            crate::relay::set_pending_master_password(typed.trim());
            // Cleared here as well as on a successful connect: the retry may be
            // minutes away on a backoff, and a screen that goes on demanding a
            // password somebody just typed reads as "it did not take".
            crate::relay::clear_master_credential_needed();
            self.send_line("  Held for the next attempt. It is").await?;
            self.send_line("  not written to the config.").await?;
        }
        self.send_line("").await?;
        self.send("  Press any key to continue...").await?;
        self.flush().await?;
        let _ = self.session_read_byte().await?;
        Ok(())
    }

    // ─── Terminal detection ─────────────────────────────────

    /// Record a terminal name the client announced, exactly as the telnet
    /// TTYPE subnegotiation does.
    ///
    /// SSH clients send their `TERM` in the pty request, which is the same fact
    /// telnet's TTYPE carries and was being thrown away.  It did **not** cost
    /// them a prompt — `run()` skips [`Self::detect_terminal_type`] for SSH
    /// altogether — it cost them the answer: every SSH session kept `new_ssh`'s
    /// `TerminalType::Ansi` default no matter what the client was, so a `dumb`
    /// terminal was sent colour and a Commodore-side client was sent ANSI.
    ///
    /// One function rather than a second copy of the rule in `ssh.rs`, because
    /// the two transports carry one fact and should not come to disagree about
    /// what it means.  An unrecognised name is still recorded for the
    /// gateway-debug diagnostic while `ttype_matched` stays false.
    ///
    /// **What being "matched" buys differs by transport, and that is
    /// deliberate.**  Over SSH it is the answer: `run()` skips detection
    /// entirely, and the client's `TERM` came from the terminal itself.  Over
    /// telnet it is only the *fallback* for a session that never presses a key
    /// — see [`Self::detect_terminal_type`] — because there the announcement
    /// may have been made by a modem on the machine's behalf, and a Commodore
    /// so classified gets menus it cannot render.
    pub(crate) fn note_announced_terminal(&mut self, name: &str) {
        // **Once the question is settled it stays settled.**  The flag means
        // "we have an answer", not "an announcement gave us one": a `SB TTYPE
        // IS` can arrive at any time, including the `drain_input()` a few lines
        // after "Terminal detected", and without this a C64 that had just
        // pressed 0x14 was silently turned back into an ANSI terminal by its
        // modem's VT100 claim -- the exact defect the prompt exists to prevent,
        // reached by a later road.
        if self.ttype_matched {
            return;
        }
        let clean: String = name.chars().filter(|c| !c.is_control()).collect();
        if clean.is_empty() {
            return;
        }
        self.ttype_raw = Some(clean.clone());
        if let Some(tt) = match_terminal_name(&clean) {
            self.terminal_type = tt;
            self.ttype_matched = true;
        }
    }

    pub(in crate::telnet) async fn detect_terminal_type(&mut self) -> Result<(), std::io::Error> {
        // Serial callers don't speak the telnet protocol — dialing
        // ATDT ETHERNET-GATEWAY puts a raw byte stream on the wire, so
        // IAC bytes (0xFF) would render as garbage characters on the
        // C64/CP/M terminal.  Skip option negotiation and go straight
        // to the BACKSPACE prompt for serial.
        if !self.is_serial {
            // Advertise server-side echo + char-at-a-time mode, and request
            // terminal type + window size from the client. Mark the DOs as
            // sent so a client-initiated WILL TTYPE / WILL NAWS is treated
            // as an acknowledgement instead of triggering a duplicate DO.
            self.send_telnet_protocol(&[
                IAC, WILL, OPT_ECHO,
                IAC, WILL, OPT_SGA,
                IAC, DO, OPT_SGA,
                IAC, DO, OPT_TTYPE,
                IAC, DO, OPT_NAWS,
            ])
            .await?;
            self.neg_sent_will[OPT_ECHO as usize] = true;
            self.neg_sent_will[OPT_SGA as usize] = true;
            self.neg_sent_do[OPT_SGA as usize] = true;
            self.neg_sent_do[OPT_TTYPE as usize] = true;
            self.neg_sent_do[OPT_NAWS as usize] = true;
            self.flush().await?;

            // Give the client a moment to respond, then process negotiation
            // replies (including any TTYPE IS / NAWS subnegotiations).
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            self.drain_input().await;
        }

        // **Ask, even when the client announced a terminal type.**  A TTYPE is
        // a claim made by whatever speaks telnet, and on the paths this gateway
        // exists for that is a modem rather than the machine behind it:
        // measured 2026-09-11, tcpser announces `VT100` for a Commodore 64, so
        // the C64 was classified ANSI and never asked.  It then got 80-column
        // menus whose lowercase letters land in its graphics range and an
        // `ESC[2J` it prints as `[2J` -- which reads as a broken gateway, not
        // as a modem answering on its behalf.  The keypress is the machine's
        // own evidence and it crosses the bridge intact (measured: the C64's
        // 0x14 arrived through tcpser and was ignored, the question having been
        // settled nine seconds earlier).
        //
        // The announcement is kept as the **fallback**, not as a short-circuit,
        // so a session that is not a person -- a probe, a script -- is not
        // dropped at a prompt it will never answer.  With something to fall
        // back on the wait is short (`ANNOUNCED_WAIT`), and the fallback is
        // exactly what the announcement would have decided anyway, so this can
        // only be as good as the old behaviour or better.
        //
        // **SSH never reaches here** -- `run()` skips detection for it -- and
        // must not: there the TERM comes from the client's own pty request,
        // with no bridge in a position to answer for it.
        //
        // `detect_method` records how the terminal type was decided, for
        // the gateway-debug terminal diagnostic emitted below.
        // **Read the announcement at the moment it is needed, never before.**
        // The name arrives two round trips after the opening burst -- the
        // client answers `WILL TTYPE`, we ask `SB TTYPE SEND`, it answers `SB
        // TTYPE IS` -- and `read_byte_filtered` is what processes it, so on any
        // link slower than a LAN it lands *during* the prompt below.  A
        // snapshot taken here would still say "nothing announced", and the
        // client that did announce would be dropped at the timeout: the exact
        // regression this fallback exists to prevent.
        let detect_method = 'detect: {
            self.send_raw(b"\r\n").await?;
            self.send_raw(DETECT_PROMPT.as_bytes()).await?;
            self.flush().await?;

            // Ask again when the answer was a space, because a space is the one
            // answer that cannot be anybody's key (see `can_be_erase_char`) and
            // is the reflex response to a prompt somebody did not expect — which
            // is exactly how it arrives here, `ATDT ethernetgateway` opening a
            // second detection prompt inside the CP/M emulator.
            //
            // **Bounded, and it falls through rather than insisting.** A session
            // is not always a person: a relay, a test harness or a modem that
            // sends something odd must not be trapped in a prompt it cannot
            // satisfy, so after `SPACE_RETRIES` the space is accepted as an
            // ASCII terminal exactly as before and only the erase character is
            // refused.  Looping until satisfied would turn a cosmetic mistake
            // into an unreachable gateway.
            //
            // The message names **space** specifically and does not say "that is
            // not a backspace key", which would be a lie to the machines this
            // prompt exists for: an Apple I clone's back arrow is 0x5F and the
            // early Unix erase was `#`, both printable and both genuine.
            const SPACE_RETRIES: u32 = 2;
            let mut byte;
            let mut attempt = 0;
            loop {
                // Read per attempt, not once before the loop: the name can
                // land while we are waiting, and the attempt after it should
                // wait the shorter time.  Not the attempt it lands in -- that
                // timeout is already armed, so a name announced after the
                // prompt still waits out the first one.  (Re-arming on a late
                // TTYPE would be the fix if that ever matters; it has not.)
                let detect_wait =
                    if self.ttype_matched { ANNOUNCED_WAIT } else { DETECT_WAIT };
                let waited = tokio::time::timeout(detect_wait, self.read_byte_filtered()).await;
                // An idle timeout from *inside* the read is the same event as
                // our own expiring, and must take the same road: with
                // `idle_timeout_secs` set below ANNOUNCED_WAIT it fires first,
                // and propagating it would drop a client that had told us what
                // it was without even the parting message.
                let waited = match waited {
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::TimedOut => Err(()),
                    Ok(other) => Ok(other),
                    Err(_) => Err(()),
                };
                byte = match waited {
                    Ok(result) => match result? {
                        Some(b) => b,
                        None => return Ok(()),
                    },
                    Err(()) => {
                        // Nobody pressed anything.  Believe the announcement if
                        // there is one rather than dropping the session.
                        if self.ttype_matched {
                            self.erase_char = match self.terminal_type {
                                TerminalType::Petscii => 0x14,
                                _ => DEFAULT_ERASE_CHAR,
                            };
                            break 'detect format!(
                                "telnet TTYPE \"{}\" (no key pressed)",
                                self.ttype_raw.as_deref().unwrap_or("?")
                            );
                        }
                        self.send_raw(b"\r\n\r\n  Disconnected: idle timeout.\r\n\r\n")
                            .await?;
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "idle timeout during terminal detection",
                        ));
                    }
                };
                if can_be_erase_char(byte) || attempt >= SPACE_RETRIES {
                    break;
                }
                attempt += 1;
                self.send_raw(b"\r\n").await?;
                self.send_raw(DETECT_REPROMPT.as_bytes()).await?;
                self.flush().await?;
            }

            // **A client that named itself is not identified by just any byte.**
            // Asking everybody means a client that announces a terminal and then
            // types ahead -- a script, a probe, someone who knows the menu --
            // has its first byte arrive here instead of at the menu.  Under the
            // any-byte rule that byte becomes the erase key: a script sending
            // `f` for File Transfer would delete a character with `f` for the
            // rest of the session.  So with a name in hand only the three real
            // backspace bytes answer the question.  Anything else is pushed
            // back rather than acted on -- though note the `drain_input()`
            // below consumes it, exactly as it consumed such a byte before
            // this prompt existed for an announced client.  What the pushback
            // buys is therefore not delivery but *intent*: the byte is never
            // treated as this session's erase key.
            //
            // A session with NO announcement keeps the any-byte rule, and must:
            // it is the rule the exotic machines need, an Apple I back arrow
            // being 0x5F and the early Unix erase `#`, and those never announce.
            if self.ttype_matched && !matches!(byte, 0x08 | 0x7F | 0x14) {
                if self.pushback.is_none() {
                    self.pushback = Some(byte);
                }
                self.erase_char = match self.terminal_type {
                    TerminalType::Petscii => 0x14,
                    _ => DEFAULT_ERASE_CHAR,
                };
                break 'detect format!(
                    "telnet TTYPE \"{}\" (0x{:02x} typed ahead, not an answer)",
                    self.ttype_raw.as_deref().unwrap_or("?"),
                    byte
                );
            }

            // The byte still decides the terminal type — a space still means
            // ASCII, which is where it already fell.  It does *not* get to become
            // the erase character: see `can_be_erase_char`.
            self.erase_char = if can_be_erase_char(byte) { byte } else { DEFAULT_ERASE_CHAR };
            self.terminal_type = match byte {
                0x14 => TerminalType::Petscii,
                0x08 | 0x7F => TerminalType::Ansi,
                _ => TerminalType::Ascii,
            };
            format!(
                "BACKSPACE key 0x{:02x}{}",
                byte,
                if can_be_erase_char(byte) { "" } else { " (space: not used as erase)" }
            )
        };
        // The answer is now fixed, however it was reached.  See
        // `note_announced_terminal`: a TTYPE landing after this point must not
        // overwrite what the machine itself told us.
        self.ttype_matched = true;

        self.send(&detected_line(self.terminal_type)).await?;
        self.flush().await?;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        self.drain_input().await;

        // Color preference — user must explicitly choose Y or N
        let color_label = match self.terminal_type {
            TerminalType::Petscii => "PETSCII",
            _ => "ANSI",
        };
        self.send(&format!(
            "Use {} color? (Y/N): ",
            color_label
        ))
        .await?;
        self.flush().await?;

        let accepted = loop {
            let color_byte = match tokio::time::timeout(
                std::time::Duration::from_secs(60),
                self.read_byte_filtered(),
            )
            .await
            {
                // The idle timeout from inside the read is the same event as
                // ours expiring, as in detection above: with
                // `idle_timeout_secs` under 60 it fires first, and passing it
                // up dropped the caller with no goodbye.
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::TimedOut => {
                    self.send_raw(b"\r\n\r\n  Disconnected: idle timeout.\r\n\r\n")
                        .await?;
                    return Err(e);
                }
                Ok(result) => match result? {
                    Some(b) => b,
                    None => return Ok(()),
                },
                Err(_) => {
                    self.send_raw(b"\r\n\r\n  Disconnected: idle timeout.\r\n\r\n")
                        .await?;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "idle timeout during color selection",
                    ));
                }
            };

            let choice = if self.terminal_type == TerminalType::Petscii {
                petscii_to_ascii_byte(color_byte)
            } else {
                color_byte
            };

            match choice {
                b'y' | b'Y' => {
                    self.send_raw(&[color_byte]).await?;
                    self.send_raw(b"\r\n").await?;
                    self.flush().await?;
                    break true;
                }
                b'n' | b'N' => {
                    self.send_raw(&[color_byte]).await?;
                    self.send_raw(b"\r\n").await?;
                    self.flush().await?;
                    break false;
                }
                _ => continue, // ignore other keys
            }
        };

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        self.drain_input().await;

        // Color is tracked independently of the terminal encoding, so
        // declining it never discards the layout.  Previously "no color"
        // was implemented by forcing TerminalType::Ascii, which dropped a
        // C64 caller out of PETSCII (40 columns, case-swap, gateway ANSI-
        // strip) into 80-column ASCII — visibly wrong on real hardware.
        self.color_enabled = accepted;
        if accepted {
            // A dumb/unknown (ASCII) terminal that opts into color has no
            // color encoding of its own, so treat it as ANSI.  PETSCII and
            // ANSI keep their detected type.
            if self.terminal_type == TerminalType::Ascii {
                self.terminal_type = TerminalType::Ansi;
            }
            self.send_raw(b"Color enabled.\r\n").await?;
        } else {
            self.send_raw(b"Color disabled.\r\n").await?;
        }

        self.send_raw(b"\r\n").await?;
        self.flush().await?;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        self.drain_input().await;

        self.log_terminal_diagnostic(&detect_method, accepted);

        Ok(())
    }

    /// Emit a one-shot, human-readable terminal diagnostic to the gateway
    /// log — but only when gateway-debug tracing is on (the `gateway_debug`
    /// config flag, toggleable from the GUI / web console / Serial Config
    /// menu, or the `EGATEWAY_GATEWAY_DEBUG` env var).  This is the single
    /// place that explains *why a caller did or didn't get color*: the
    /// detected terminal type and how it was decided, the raw TTYPE the
    /// client announced (matched or not), the color choice, the NAWS window
    /// size, the telnet options we advertised, what we'll advertise onward
    /// to a remote host, and — for serial callers — the dialed port's baud
    /// and PETSCII-translate state.  PETSCII translate strips ANSI color
    /// sequences before they reach the caller, which is the most common
    /// reason ANSI color goes missing on a serial line, so it's called out
    /// explicitly.  Costs nothing when the flag and env var are both unset.
    pub(in crate::telnet) fn log_terminal_diagnostic(&self, detect_method: &str, color_answer: bool) {
        if !gw_debug_enabled(config::get_gateway_debug()) {
            return;
        }

        // Only telnet/serial callers reach here — `detect_terminal_type`
        // (the sole caller) is gated behind `!self.is_ssh`.
        let session = if self.is_serial {
            match self.serial_port_id {
                Some(id) => format!("serial port {}", id.label()),
                None => "serial".to_string(),
            }
        } else {
            "telnet (TCP)".to_string()
        };

        let tt = match self.terminal_type {
            TerminalType::Petscii => "PETSCII",
            TerminalType::Ansi => "ANSI",
            TerminalType::Ascii => "ASCII",
        };

        let color = match (self.terminal_type, color_answer) {
            (TerminalType::Ascii, _) => "DISABLED — plain text",
            (_, true) => "ENABLED — caller answered Y",
            (_, false) => "DISABLED — caller answered N",
        };

        let ttype_line = match &self.ttype_raw {
            Some(name) => {
                let matched = match match_terminal_name(name) {
                    Some(TerminalType::Petscii) => "recognized as PETSCII",
                    Some(TerminalType::Ansi) => "recognized as ANSI",
                    Some(TerminalType::Ascii) => "recognized as ASCII",
                    None => "UNRECOGNIZED -> fell back to BACKSPACE probe",
                };
                format!("\"{}\" ({})", name, matched)
            }
            None if self.is_serial => {
                "<none — serial connections skip telnet negotiation>".to_string()
            }
            None => "<none — client sent no TERMINAL-TYPE>".to_string(),
        };

        // What we advertised for each key option, as a will/do summary.
        // For serial these are all "-" (no telnet negotiation happens).
        let opt_state = |opt: u8| -> &'static str {
            let i = opt as usize;
            let willed = self.neg_sent_will[i] && !self.neg_sent_wont[i];
            let doed = self.neg_sent_do[i] && !self.neg_sent_dont[i];
            match (willed, doed) {
                (true, true) => "will+do",
                (true, false) => "will",
                (false, true) => "do",
                (false, false) => "-",
            }
        };

        let window = match (self.window_width, self.window_height) {
            (Some(w), Some(h)) => format!("{}x{}", w, h),
            (Some(w), None) => format!("{}x?", w),
            (None, Some(h)) => format!("?x{}", h),
            (None, None) => "<not negotiated>".to_string(),
        };

        let cfg = config::get_config();

        // Ask the same resolver the gateways use rather than restating the
        // geometry here — this line used to hardcode "80x24" for ANSI and
        // would have gone on reporting it after the override landed.
        let (gw_cols, gw_rows) = gateway_window(
            self.terminal_type,
            (self.window_width, self.window_height),
            cfg.gateway_term_width,
            cfg.gateway_term_height,
        );
        // Naming which input won is the point of the line: this bug class is
        // "the remote was told the wrong width", and the answer is invisible
        // otherwise.  Reported per dimension, because the mixed case is real —
        // pin a C64's 40 columns and the rows still come from NAWS or the
        // default, and a single label for both would misreport one of them.
        let w_src = gateway_window_source(cfg.gateway_term_width, self.window_width);
        let h_src = gateway_window_source(cfg.gateway_term_height, self.window_height);
        let geom_source = if w_src == h_src {
            w_src.to_string()
        } else {
            format!("cols: {}, rows: {}", w_src, h_src)
        };
        let ssh_term = match self.terminal_type {
            TerminalType::Petscii | TerminalType::Ascii => "dumb",
            TerminalType::Ansi => "xterm",
        };

        glog!("[gw-diag] ----- terminal diagnostic ----------------------------");
        glog!("[gw-diag] session:         {}", session);
        glog!("[gw-diag] terminal type:   {}  (via {})", tt, detect_method);
        glog!("[gw-diag] color:           {}", color);
        glog!("[gw-diag] erase char:      0x{:02x}", self.erase_char);
        glog!("[gw-diag] TTYPE reported:  {}", ttype_line);
        glog!(
            "[gw-diag] telnet opts:     ECHO={} SGA={} TTYPE={} NAWS={}  (peer spoke telnet: {})",
            opt_state(OPT_ECHO),
            opt_state(OPT_SGA),
            opt_state(OPT_TTYPE),
            opt_state(OPT_NAWS),
            if self.telnet_negotiated { "yes" } else { "no" },
        );
        glog!("[gw-diag] window (NAWS):   {}", window);
        glog!(
            "[gw-diag] onward advertise: telnet TTYPE=\"{}\"  |  ssh TERM={}",
            gateway_terminal_name(self.terminal_type),
            ssh_term,
        );
        glog!(
            "[gw-diag] onward geometry:  {}x{}  (from {})",
            gw_cols, gw_rows, geom_source,
        );
        glog!(
            "[gw-diag] config:          telnet_gateway_negotiate={} gateway_term_width={} gateway_term_height={}",
            cfg.telnet_gateway_negotiate,
            cfg.gateway_term_width,
            cfg.gateway_term_height,
        );

        if self.is_serial
            && let Some(id) = self.serial_port_id
        {
            let p = cfg.port(id);
            glog!(
                "[gw-diag] serial port {}:   baud={} petscii_translate={}",
                id.label(),
                p.baud,
                if p.petscii_translate { "ON" } else { "off" },
            );
            if p.petscii_translate && self.terminal_type == TerminalType::Ansi {
                glog!(
                    "[gw-diag] *** PETSCII translate is ON: ANSI color sequences are STRIPPED"
                );
                glog!(
                    "[gw-diag] *** before reaching the caller — that produces black & white output."
                );
                glog!(
                    "[gw-diag] *** For ANSI color on this port, turn PETSCII translate OFF",
                );
                glog!(
                    "[gw-diag] *** (AT+PETSCII=0, or the Serial Configuration menu)."
                );
            }
        }

        glog!("[gw-diag] ------------------------------------------------------");
    }

    // ─── Authentication ─────────────────────────────────────

    pub(in crate::telnet) async fn authenticate(&mut self) -> Result<bool, std::io::Error> {
        if let Some(ip) = self.peer_addr
            && is_locked_out(&self.lockouts, ip)
        {
            glog!("Telnet: auth rejected for {} (locked out)", ip);
            self.send_line("").await?;
            self.send_line(&format!(
                "  {}",
                self.red("Too many attempts. Try later.")
            ))
            .await?;
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            return Ok(false);
        }

        let cfg = config::get_config();
        let idle_timeout = std::time::Duration::from_secs(cfg.idle_timeout_secs);
        let sep = self.separator();
        self.clear_screen().await?;
        self.send_line(&sep).await?;
        self.send_line(&format!("  {}", self.yellow("ETHERNET GATEWAY")))
            .await?;
        self.send_line(&sep).await?;
        self.send_line("").await?;

        for attempt in 1..=MAX_AUTH_ATTEMPTS {
            self.send(&format!("  {} ", self.cyan("Username:")))
                .await?;
            self.flush().await?;
            let username = if idle_timeout.is_zero() {
                match self.get_line_input().await {
                    Ok(Some(s)) => s,
                    Ok(None) => return Ok(false),
                    Err(e) => return Err(e),
                }
            } else {
                match tokio::time::timeout(idle_timeout, self.get_line_input()).await {
                    Ok(Ok(Some(s))) => s,
                    Ok(Ok(None)) => return Ok(false),
                    Ok(Err(e)) => return Err(e),
                    Err(_) => {
                        let _ = self
                            .send_line("\r\nDisconnected: idle timeout.")
                            .await;
                        return Ok(false);
                    }
                }
            };

            self.send(&format!("  {} ", self.cyan("Password:")))
                .await?;
            self.flush().await?;
            let password = if idle_timeout.is_zero() {
                match self.get_password_input().await {
                    Ok(Some(s)) => s,
                    Ok(None) => return Ok(false),
                    Err(e) => return Err(e),
                }
            } else {
                match tokio::time::timeout(idle_timeout, self.get_password_input()).await {
                    Ok(Ok(Some(s))) => s,
                    Ok(Ok(None)) => return Ok(false),
                    Ok(Err(e)) => return Err(e),
                    Err(_) => {
                        let _ = self
                            .send_line("\r\nDisconnected: idle timeout.")
                            .await;
                        return Ok(false);
                    }
                }
            };

            // **Locked out is checked per guess, not per session.**  Checked
            // only on arrival, every connection already sitting at a prompt
            // when the lockout tripped still had its guess verified -- one
            // extra guess per open session (and `conn_rate_max` allows twenty
            // a minute), and a correct one would log in from a locked-out
            // address.  Refused before the KDF runs, so it costs nothing.
            //
            // **Inside this address's turn** -- see `auth_turn` -- held until
            // the failure is counted below, so guesses that overlap the KDF
            // cannot all pass this check before any of them is counted.
            //
            // Given back the moment the outcome is known, never held through
            // a message or the pause after one: SSH and the web listener's
            // checks from this address wait on it, and a client that has
            // stopped reading would keep it for as long as the send blocked.
            let turn = match self.peer_addr {
                Some(ip) => Some(auth_turn(ip).await),
                None => None,
            };
            if let Some(ip) = self.peer_addr
                && is_locked_out(&self.lockouts, ip)
            {
                drop(turn);
                glog!("Telnet: auth rejected for {} (locked out mid-login)", ip);
                self.send_line(&format!("  {}", self.red("Too many attempts. Try later.")))
                    .await?;
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                return Ok(false);
            }

            // Evaluate BOTH comparisons before combining (no `&&`
            // short-circuit): short-circuiting skips the password compare when
            // the username is wrong, so the response time would leak whether
            // the username was valid.  Mirrors `ssh::auth_password`.
            // Checked in every form one may have been stored in
            // (`credential_forms`).  The line is a char per byte typed, and
            // those forms include it read as the UTF-8 it may be -- the
            // letters typed, as the web page, the GUI and SSH give theirs --
            // so it needs no reading first.
            let user_ok = crate::credential::username_matches(&username, &cfg.username);
            // Accepts a PBKDF2 hash or legacy cleartext -- see src/credential.rs.
            // Off the runtime worker: the KDF is seconds on a Pi.
            let pass_ok = crate::credential::verify_any_off_runtime(&cfg.password, &password).await;
            if user_ok && pass_ok {
                if let Some(ip) = self.peer_addr {
                    clear_lockout(&self.lockouts, ip);
                }
                return Ok(true);
            }

            // What this address has left, counted the way the lockout counts:
            // per IP, across telnet, SSH and the web page.  This session's own
            // guesses alone said "2 remaining" after a failed SSH login, and
            // the next wrong guess locked the address out.
            let mut left_for_ip = u32::MAX;
            if let Some(ip) = self.peer_addr {
                let count = record_auth_failure(&self.lockouts, ip);
                drop(turn);
                left_for_ip = MAX_AUTH_ATTEMPTS.saturating_sub(count);
                if count >= MAX_AUTH_ATTEMPTS {
                    glog!("Telnet: {} locked out after {} failures", ip, count);
                    self.send_line(&format!(
                        "  {}",
                        self.red("Too many failed attempts.")
                    ))
                    .await?;
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    return Ok(false);
                }
            }

            let remaining = (MAX_AUTH_ATTEMPTS - attempt).min(left_for_ip);
            if remaining > 0 {
                self.send_line(&format!(
                    "  {} ({} {} remaining)",
                    self.red("Login incorrect."),
                    remaining,
                    if remaining == 1 {
                        "attempt"
                    } else {
                        "attempts"
                    },
                ))
                .await?;
                self.send_line("").await?;
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            } else {
                self.send_line(&format!(
                    "  {}",
                    self.red("Too many failed attempts.")
                ))
                .await?;
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
        Ok(false)
    }

    /// Terminal detection, then the login if security asks for one.
    ///
    /// Returns whether the session goes on to the menu: `false` for a failed
    /// login, and for a connection that did not get through inside `deadline`
    /// -- which is told so before it is dropped.  `deadline` is `None` for a
    /// serial caller, which holds no network slot and whose detection already
    /// has its own fallback.
    pub(in crate::telnet) async fn through_the_door(
        &mut self,
        security_enabled: bool,
        deadline: Option<std::time::Duration>,
    ) -> Result<bool, std::io::Error> {
        let Some(limit) = deadline else {
            return self.door(security_enabled).await;
        };
        match tokio::time::timeout(limit, self.door(security_enabled)).await {
            Ok(r) => r,
            Err(_) => {
                // Not a failed guess, and deliberately not recorded as one:
                // counting an abandoned login against the address would let
                // anyone lock a neighbour out by connecting and waiting.
                glog!(
                    "Telnet: {} did not log in within {}s; disconnected",
                    self.peer_addr.map_or_else(|| "a client".to_string(), |a| a.to_string()),
                    limit.as_secs()
                );
                // Bounded, because the peer this exists for may have stopped
                // reading: with its window full the notice would block for
                // ever and keep the slot the deadline was meant to free.
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    self.send_line("\r\n\r\nDisconnected: login timed out."),
                )
                .await;
                Ok(false)
            }
        }
    }

    async fn door(&mut self, security_enabled: bool) -> Result<bool, std::io::Error> {
        self.detect_terminal_type().await?;
        // A peer that closed during detection (a port scan, a health check,
        // `nc -z`) has not come through: detection returns `Ok` on EOF, and
        // with security off this went on into the menu -- and the welcome
        // page's one-week window opened for a page nobody saw.
        if self.peer_eof {
            return Ok(false);
        }

        // Auto-set the IAC-escaping default based on
        // whether the client actually speaks the telnet protocol
        // (RFC 854/856).  detect_terminal_type() has already sent
        // our opening WILL/DO batch and drained the reply window,
        // so session_read_byte has flipped telnet_negotiated on
        // iff the peer answered with any option-negotiation or
        // subnegotiation bytes.  Real telnet clients (PuTTY, Tera
        // Term, C-Kermit, SecureCRT) always negotiate and need
        // 0xFF escaped; raw TCP clients (netcat, IMP8, CCGMS,
        // StrikeTerm, AltairDuino firmware) stay silent and get a
        // transparent byte stream.  Serial sessions skip the
        // negotiation entirely (no IAC), so telnet_negotiated
        // stays false and xmodem_iac is left off — matching the
        // raw byte stream a serial modem caller expects.  The I
        // key on the File Transfer menu still lets the user
        // override per-session.
        self.xmodem_iac = self.telnet_negotiated;

        // Serial sessions don't authenticate — they arrived via
        // ATDT on a physical port, which is its own trust boundary.
        // Short-circuits, so the login prompt runs only for a network
        // session with security on.
        Ok(self.is_serial || !security_enabled || self.authenticate().await?)
    }

    // ─── Main session loop ──────────────────────────────────

    pub(crate) async fn run(&mut self) -> Result<(), std::io::Error> {
        let cfg = config::get_config();

        if !self.is_ssh {
            // Network telnet only: a serial caller holds no network slot, and
            // `new_relay` sessions (also `is_serial`) were authenticated by
            // the SSH door they came through.
            let deadline = (!self.is_serial).then_some(crate::telnet::PRE_LOGIN_DEADLINE);
            match self.through_the_door(cfg.security_enabled, deadline).await {
                Ok(true) => {}
                Ok(false) => return Ok(()),
                // Detection and the colour prompt time out on purpose, and say
                // goodbye before they do: a probe that connects and sends
                // nothing is an abandoned session, as on every later screen --
                // not the "session error" the `?` here used to log it as.
                // Logged with its reason, all the same: a socket's own
                // ETIMEDOUT is this kind too, and a real network fault at the
                // door must not vanish from the log.
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                    glog!(
                        "Telnet: {} disconnected before logging in ({e})",
                        self.peer_addr.map_or_else(|| "a client".to_string(), |a| a.to_string())
                    );
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
            // **What happened at the door, written down at the door.**  The
            // power page needs to know whether this session proved anything,
            // and cannot re-derive it later: `security_enabled` is read fresh
            // and the operator may change it while this session is open.
            //
            // **Telnet only.**  Every other entry point sets this in its own
            // constructor, because only a telnet client reaches
            // `authenticate` -- and because `is_serial` is not a statement
            // about trust: it is also set by `new_relay`, which the CP/M
            // menu session delegates to.  Deriving from it handed a guest
            // dialling `ATDT ethernetgateway` a login it never made.
            if !self.is_serial {
                self.authenticated =
                    crate::telnet::telnet_session_is_credentialed(cfg.security_enabled);
            }
        }

        // **One arm for every step that sits waiting on a person.**  An idle
        // timeout is not a fault, it is how an abandoned session ends -- but
        // only `run_menu_loop` used to be inside the arm that says so.  A
        // session left on the welcome page or at the master-password prompt
        // closed with no goodbye on the screen *and* logged "session error:
        // idle timeout", because `is_normal_disconnect` deliberately does not
        // count `TimedOut`.  The welcome page made that the common case rather
        // than a corner: it is the first screen, and it asks to be read.
        match self.session_body().await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                let _ = self
                    .send_line("\r\n\r\nDisconnected: idle timeout.")
                    .await;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Everything after the door: the orientation page, the master-password
    /// offer, then the menu.
    ///
    /// Split out so `run`'s single timeout arm covers all three -- see its
    /// comment.  Each step keeps its `?`: a real I/O failure still propagates.
    async fn session_body(&mut self) -> Result<(), std::io::Error> {
        // **Where you are, before anything asks you to decide.**  Someone
        // typing `ATDT ethernetgateway` on a C64 has just dialled a modem and
        // landed at a menu, and nothing on that menu says the machine
        // answering is their own -- it reads like a board.  This page says so,
        // and then gets out of the way for good after a week.
        self.show_welcome_if_due().await?;

        // The main menu render does its own clear + banner; emitting a
        // separate welcome banner here would just flash on screen before
        // being wiped, which is especially painful at 1200 baud on a C64.
        // **Before the menu, not inside it.**  A slave that cannot reach its
        // master is broken in the one way the person arriving can fix, and on
        // a headless slave that person is whoever just dialled in.  Putting it
        // behind a menu item would mean they had to already know.
        self.offer_master_password().await?;

        self.run_menu_loop().await
    }

    /// Draw the orientation page, if it is still within its window.
    ///
    /// **The stamp is written before the page is drawn, not after.**  The
    /// window opens when the page is first *shown*, so a caller who reads it
    /// and hangs up has still started the clock.  Recording it after the
    /// keypress instead would mean anyone who never pressed a key saw it for
    /// ever, which is the one outcome a notice that is meant to expire must
    /// not have.
    ///
    /// Any key continues, though the prompt names SPACE: this is the standard
    /// press-a-key pattern here (`wait_for_key`), and a retro terminal whose
    /// user presses RETURN must not appear to have hung.
    pub(in crate::telnet) async fn show_welcome_if_due(
        &mut self,
    ) -> Result<(), std::io::Error> {
        let first_shown = config::get_config().welcome_first_shown;
        let now = unix_now();
        if !welcome_is_due(first_shown, now) {
            return Ok(());
        }
        if first_shown == 0 {
            tokio::task::spawn_blocking(move || {
                config::update_config_value("welcome_first_shown", &now.to_string());
            })
            .await
            .ok();
        }

        self.clear_screen().await?;
        let sep = self.separator();
        self.send_line(&sep).await?;
        self.send_line(&format!(
            "  {}",
            self.yellow("WELCOME TO YOUR ETHERNET GATEWAY")
        ))
        .await?;
        self.send_line(&sep).await?;
        for line in Self::welcome_lines() {
            self.send_line(line).await?;
        }
        self.send_line("").await?;
        self.send_line(&format!(
            "  {}",
            self.cyan("Press SPACE for the main menu")
        ))
        .await?;
        self.flush().await?;
        self.wait_for_key().await
    }

    /// Inner menu loop, separated so that idle timeout errors from any
    /// sub-menu propagate up and are handled uniformly in `run()`.
    pub(in crate::telnet) async fn run_menu_loop(&mut self) -> Result<(), std::io::Error> {
        loop {
            if self.shutdown.load(Ordering::SeqCst) {
                self.send_line("\r\nServer shutting down. Goodbye.")
                    .await?;
                break;
            }

            match self.current_menu {
                Menu::Main => self.render_main_menu().await?,
                Menu::FileTransfer => self.render_file_transfer().await?,
                Menu::Browser => self.render_web_browser().await?,
            }

            let prompt = self.prompt_str();
            self.send(&prompt).await?;
            self.flush().await?;

            // The arming for a transfer's trickling teardown is done by the
            // input readers themselves (`arm_if_a_transfer_asked`), not here:
            // the prompt that gets hit is whichever is drawn next, and a
            // download returns into its own file picker rather than to this
            // menu.  See `arm_next_prompt`.

            // The browser menu reads a whole LINE; every other menu acts the
            // instant you press a letter.
            //
            // One-key menus are right for a short fixed list, and wrong here,
            // because this prompt has to accept a URL or a search phrase as
            // well as a command — and a one-key menu cannot tell `n` (next
            // page) from the first letter of `news.bbc.co.uk`.  It fired on the
            // `n` and threw the rest away.  Waiting for Enter dissolves that:
            // one character is a command, more than one is somewhere to go.
            //
            // `get_line_input` already handles ESC (returns None, so ESC still
            // leaves the browser exactly as before), backspace, the RFC 854
            // line erase, the PETSCII translation and the length cap.  What it
            // does not carry is `get_menu_input`'s ZMODEM auto-start sniffer —
            // no loss here, since an upload is started from the file-transfer
            // menu, not from the browser.
            let input = if self.current_menu == Menu::Browser {
                self.get_line_input().await?
            } else {
                self.get_menu_input(true).await?
            };

            let input = match input {
                Some(s) if !s.is_empty() => s,
                // A bare ENTER, which only the browser can produce -- every
                // other menu uses `get_menu_input`, which loops on an empty
                // line itself.  It means "redraw", not "leave": the loop
                // re-renders at the top, so the page, its scroll position,
                // URL and history all survive.  Sharing the ESC arm below
                // threw all of that away, so a reader who pressed Enter
                // part-way down a long page landed on the main menu with the
                // page gone -- and Enter after reading is a habit, not an
                // error.  On the browser's home screen it opens the homepage
                // offered there (`web_bare_enter`).
                Some(_) => {
                    if self.current_menu == Menu::Browser {
                        self.web_bare_enter().await?;
                    }
                    continue;
                }
                None => {
                    // A dropped session ends here.  It used to be "go to the
                    // main menu" like ESC, which on the main menu itself is a
                    // redraw -- so a half-closed peer (writes still succeed)
                    // spun this loop for ever.  See `peer_eof`.
                    if self.peer_eof {
                        break;
                    }
                    // ESC pressed — go to main menu.
                    if self.current_menu == Menu::Browser {
                        self.web_reset();
                    }
                    self.current_menu = Menu::Main;
                    continue;
                }
            };

            match self.current_menu.clone() {
                Menu::Main => {
                    if !self.handle_main_command(&input).await? {
                        break;
                    }
                }
                Menu::FileTransfer => {
                    self.handle_file_transfer_command(&input).await?;
                }
                Menu::Browser => {
                    self.handle_web_browser_command(&input).await?;
                }
            }
        }

        Ok(())
    }

    // ─── Main menu ──────────────────────────────────────────

    /// Every row the main menu draws, in order.
    ///
    /// Split out of the renderer so `test_main_menu_row_count` can count the
    /// **real** page.  The guard it replaced was arithmetic over literals --
    /// `16 + cfg!(unix) + 1 + 1 + 3 == 22` -- which reads nothing from this
    /// function: proved by mutation, adding a twenty-third `send_line` here
    /// left all 576 telnet tests green while the claim in three documents
    /// ("exactly 22 of 22") quietly became false.  `more_menu_rows` was
    /// written this way from the start; this is the same treatment for the
    /// screen whose budget is actually full.
    ///
    /// The two facts that vary are passed in rather than read from the global
    /// config, so the worst case -- a slave with the CP/M emulator on -- can
    /// be drawn without a config file.
    pub(in crate::telnet) fn main_menu_rows(
        &self,
        items: MenuItems,
        slave_master: Option<&str>,
    ) -> Vec<String> {
        let sep = self.separator();
        let mut rows = vec![
            sep.clone(),
            format!("  {}", self.yellow("ETHERNET GATEWAY")),
            sep,
            String::new(),
        ];

        // Slave-mode notice (§9 #13).  Shown only on a slave's own inbound
        // menu (never on the master or on a relay session, whose config is
        // the master's).  The slave still serves its own menu, but its
        // serial ports relay to the master, so point the operator there.
        // Costs 3 rows in slave mode only.  See `test_main_menu_row_count`
        // for the arithmetic -- with the CP/M item and the `2` (second page)
        // row, a slave lands at exactly 22 of 22 once the prompt row is
        // counted, which is why the next entry has to go on the second page.
        if let Some(host) = slave_master {
            rows.push(format!(
                "  {}",
                self.amber("SLAVE mode: ports relay to master.")
            ));
            let max_host = if self.terminal_type == TerminalType::Petscii {
                28 // 40 - "  Master: " - margin
            } else {
                66
            };
            let host = if host.is_empty() {
                "(not configured)".to_string()
            } else {
                truncate_to_width(host, max_host)
            };
            rows.push(format!("  Master: {}", self.amber(&host)));
            rows.push(String::new());
        }

        rows.push(format!("  {}  AI Chat", self.cyan("A")));
        rows.push(format!("  {}  Simple Browser", self.cyan("B")));
        rows.push(format!("  {}  Configuration", self.cyan("C")));
        rows.push(format!("  {}  File Transfer", self.cyan("F")));
        // Always shown.  Eligibility -- and the own-port loopback reject
        // for a serial-arrived session -- is enforced by the picker, the
        // single source of truth, which explains *why* a port is
        // unavailable rather than silently hiding the entry.  A
        // serial-arrived user can still legitimately bridge to a
        // *different* port (e.g. Port A's device to Port B's), so the
        // item must not be hidden for them.  Keeping it always-present
        // also avoids a menu that flickers as console targets come and
        // go (relevant once remote ports register at runtime).
        rows.push(format!("  {}  Serial Gateway", self.cyan("G")));
        // CP/M emulator -- gated behind `cpm_emu_enabled`
        // (on by default, bounded three ways -- see the key's doc comment in
        // config.rs -- but it does run arbitrary Z80 code).  Hidden when
        // disabled; the `k` handler and the error hint are gated the same way.
        if items.cpm {
            rows.push(format!("  {}  CP/M System", self.cyan("K")));
        }
        rows.push(format!("  {}  Troubleshooting", self.cyan("R")));
        rows.push(format!("  {}  SSH Gateway", self.cyan("S")));
        rows.push(format!("  {}  Telnet Gateway", self.cyan("T")));
        rows.push(format!("  {}  Weather", self.cyan("W")));
        rows.push(format!("  {}  Exit", self.cyan("X")));
        // The second page (Add-Ons; restart / shut down the computer -- see
        // `telnet/second_menu.rs`).
        //
        // **Page navigation, not a feature, so it sits below the features.**
        // As `M` it sat between `K` and `R` in the alphabetical list and read
        // as one more thing the gateway does; a digit cannot be mistaken for a
        // feature letter, and it says which page it goes to, so a third page
        // would be `3` and need no new vocabulary.
        //
        // Every platform since Add-Ons: shown only while the page has
        // something on it (power items on Unix, add-ons anywhere), never
        // shown and then refused.
        if items.second_page {
            rows.push(format!("  {}  Second Menu", self.cyan("2")));
        }
        rows.push(String::new());
        rows.push(format!("  {}", self.action_prompt("H", "Help")));
        rows
    }

    pub(in crate::telnet) async fn render_main_menu(&mut self) -> Result<(), std::io::Error> {
        self.clear_screen().await?;
        let cfg = config::get_config();
        let slave_master = if cfg.gateway_role == "slave" {
            Some(cfg.slave_master_host.as_str())
        } else {
            None
        };
        for row in self.main_menu_rows(MenuItems::live(cfg.cpm_emu_enabled), slave_master) {
            self.send_line(&row).await?;
        }
        Ok(())
    }

    pub(in crate::telnet) async fn handle_main_command(&mut self, input: &str) -> Result<bool, std::io::Error> {
        match input {
            "h" => {
                // The live items, so the page explains the menu the operator
                // just looked at -- a `K` that is switched off or a `2` this
                // installation cannot offer is absent from both.
                let items = MenuItems::live(config::get_config().cpm_emu_enabled);
                self.show_help_page("HELP", Self::main_help_lines(items)).await?;
            }
            "r" => {
                self.troubleshooting().await?;
            }
            "w" => {
                self.weather().await?;
            }
            "a" => {
                let cfg = config::get_config();
                if cfg.groq_api_key.is_empty() {
                    self.show_error_lines(&[
                        "No API key configured.",
                        "",
                        "To enable AI Chat:",
                        "1. Visit https://console.groq.com",
                        "2. Create a free account",
                        "3. Generate an API key",
                        "4. Configuration > Other Settings",
                        "   and set the Groq API key",
                    ]).await?;
                } else {
                    self.ai_chat(&cfg.groq_api_key).await?;
                }
            }
            "b" => {
                self.current_menu = Menu::Browser;
            }
            "c" => {
                self.configuration().await?;
            }
            "f" => {
                self.current_menu = Menu::FileTransfer;
            }
            "g" => {
                self.gateway_serial().await?;
            }
            // Gated: when `cpm_emu_enabled` is off, `k` falls through to the
            // generic error arm (item hidden, key rejected).
            "k" if config::get_config().cpm_emu_enabled => {
                self.cpmemu_shell().await?;
            }
            // Gated with the menu entry and the hint: only while the second
            // page has something to show.
            "2" if crate::telnet::second_menu::second_page_has_items() => {
                if !self.more_menu().await? {
                    return Ok(false);
                }
            }
            "s" => {
                self.gateway_ssh().await?;
            }
            "t" => {
                self.gateway_telnet().await?;
            }
            "x" => {
                self.send_farewell().await?;
                return Ok(false);
            }
            _ => {
                self.show_error(&main_menu_key_hint(MenuItems::live(
                    config::get_config().cpm_emu_enabled,
                )))
                .await?;
            }
        }
        Ok(true)
    }

    /// Print John 3:16 (KJV) on a fresh page when the user quits from
    /// the main menu, then block long enough for every byte to clock
    /// out on even a 1200 baud link before the caller drops the
    /// connection.  A 1200 baud 8N1 link carries 120 bytes/sec; we
    /// tally the bytes we emit and sleep `bytes / 120 s + 1 s` so the
    /// closing `TCP FIN` / SSH EOF doesn't truncate the final line on
    /// slow retro terminals.
    pub(in crate::telnet) async fn send_farewell(&mut self) -> Result<(), std::io::Error> {
        self.send_farewell_with_notice("").await
    }

    /// `send_farewell`, with one line of its own above the verse.
    ///
    /// **The notice has to be drawn here, not before the call.**  This page
    /// opens with `clear_screen`, which on PETSCII is `0x93` and on ANSI
    /// `ESC[2J ESC[H` -- so anything printed just before it is wiped a few
    /// milliseconds after it appears, and only an ASCII terminal, whose clear
    /// is three blank lines, shows it at all.  The second page's "Restarting
    /// now." was printed that way first, with a comment above it saying the
    /// operator would be told.  They were not.
    ///
    /// The notice's bytes are counted into the transmit delay like everything
    /// else here, or the line the whole change exists to show would be the one
    /// truncated by the closing FIN on a 1200 baud link.
    pub(in crate::telnet) async fn send_farewell_with_notice(
        &mut self,
        notice: &str,
    ) -> Result<(), std::io::Error> {
        self.clear_screen().await?;

        // Wrap width leaves a two-char indent on both layouts.  36/76
        // rather than 38/78 keeps room for color-code padding without
        // risking an overflow wrap on narrow PETSCII screens.
        let wrap_width = if self.terminal_type == TerminalType::Petscii {
            36
        } else {
            76
        };
        let verse = "For God so loved the world, that he gave his only \
                     begotten Son, that whosoever believeth in him \
                     should not perish, but have everlasting life.";

        // `byte_count` is a running tally of everything we send after
        // the clear-screen, so the transmit-delay calculation reflects
        // what actually went down the wire.  The clear-screen prefix
        // itself is a handful of bytes (ANSI ESC[2J ESC[H, PETSCII 0x93,
        // or blank for ASCII); 16 is a safe ceiling.
        let mut byte_count: usize = 16;

        self.send_line("").await?;
        byte_count += 2;

        if !notice.is_empty() {
            let line = format!("  {}", self.amber(notice));
            byte_count += line.len() + 2;
            self.send_line(&line).await?;
            self.send_line("").await?;
            byte_count += 2;
        }

        let header = format!("  {}", self.yellow("John 3:16 (KJV)"));
        byte_count += header.len() + 2;
        self.send_line(&header).await?;

        self.send_line("").await?;
        byte_count += 2;

        for line in crate::aichat::wrap_line(verse, wrap_width) {
            let out = format!("  {}", line);
            byte_count += out.len() + 2;
            self.send_line(&out).await?;
        }

        self.send_line("").await?;
        byte_count += 2;
        self.flush().await?;

        // transmit_ms = bytes / 120 s, rounded up.  Adding 1 s of
        // quiet before disconnect lets the final stop-bit settle
        // before we close the socket.
        let transmit_ms = (byte_count as u64).saturating_mul(1000).div_ceil(120);
        tokio::time::sleep(std::time::Duration::from_millis(
            transmit_ms.saturating_add(1000),
        ))
        .await;
        Ok(())
    }
}
