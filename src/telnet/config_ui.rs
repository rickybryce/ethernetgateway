//! Configuration menus: the top-level CONFIGURATION menu, server-address
//! banner, Other/Security/Server/Master-Slave/Gateway config, the
//! per-protocol transfer settings (XMODEM/YMODEM/ZMODEM/Punter/Kermit),
//! and Troubleshooting.
//!
//! Split out of `telnet/mod.rs`; behaviour unchanged.

use super::*;

/// Compose the `"<label> set to <value> <unit>."` confirmation a numeric setting
/// prints after it is changed, split across two lines when one would not fit.
///
/// `content_width` is the room available *after* the caller's two-space indent.
/// Returns the line contents, without that indent.
///
/// This exists because the confirmation is emitted with `send_line`, which does
/// **not** wrap: an over-long line wraps wherever the terminal happens to run
/// out, mid-word, on a C64. Five call sites were silently over the 40-column
/// PETSCII budget — Kermit's idle timeout at 51 characters, and four
/// "Negotiation timeout set to 300 seconds." at 41 — because every caller was
/// composing the string itself with no width check anywhere.
///
/// Splitting rather than shortening is deliberate: nothing is lost, no caller
/// has to pick a terser label or unit, and a future caller with a long label
/// cannot reintroduce the overflow. The split point is chosen so the label
/// stands alone and the value clause follows, which reads naturally on two
/// lines. `test_numeric_confirmations_fit_every_screen` checks every real call
/// site against this.
pub(in crate::telnet) fn numeric_confirmation_lines(
    label: &str,
    value: u64,
    unit: &str,
    content_width: usize,
) -> Vec<String> {
    let one_line = format!("{} set to {} {}.", label, value, unit);
    if one_line.chars().count() <= content_width {
        return vec![one_line];
    }
    // Doesn't fit: label on its own line, the value clause under it.
    vec![label.to_string(), format!("set to {} {}.", value, unit)]
}

/// The `Runs:` row on both CP/M configuration screens, fitted to `width`.
///
/// Two screens show this and they must not disagree, which is the only reason
/// three lines are a function.
///
/// **The marker is reserved out of the width, not truncated with the rest.**
/// Appending it and then trimming the whole string would cut off exactly the
/// words that are the point: `Boot vanished.dsk (missing)` is 27 characters
/// against the 26 a PETSCII row allows, so the naive version ends
/// `...dsk (mi` — longer than the plain label and no more informative. The
/// filename gives way to the marker instead, because a truncated name is still
/// recognisable and a truncated marker is noise.
///
/// `width` is assumed to leave room for the marker itself — both callers pass a
/// screen constant (26 or 60) and the longest marker is 15. Below that the
/// marker alone would overrun, which is not worth branching on for a width no
/// screen has.
///
/// Resolves once per screen draw — see [`crate::cpm::boot::boot_target`], which
/// is two syscalls and a cache hit once warmed; the async screens that call
/// this warm it first with `boot_target_off_runtime`, because the first call
/// for an image reads the whole of it.
///
/// The argument order is [`crate::cpm::boot::boot_target`]'s, deliberately:
/// this takes the same two strings and hands them straight on, and two
/// same-typed parameters in opposite orders across one call would compile
/// perfectly while stat'ing nonsense.
pub(in crate::telnet) fn cpm_runs_row(transfer_dir: &str, boot_image: &str, width: usize) -> String {
    let target = crate::cpm::boot::boot_target(transfer_dir, boot_image);
    let mark = crate::cpm::boot::boot_setting_mark(&target);
    let label = crate::cpm::boot::boot_choice_label(boot_image);
    format!(
        "{}{}",
        truncate_to_width(&label, width.saturating_sub(mark.chars().count())),
        mark
    )
}

impl TelnetSession {
    // ─── CONFIGURATION ──────────────────────────────────────

    /// Render the "Server addresses:" banner — the gateway's reachable
    /// IPs (capped at `SERVER_ADDR_DISPLAY_CAP`) plus a sample
    /// `ATD <ip>:<port>` dial string.  Shown at the top of the
    /// CONFIGURATION menu as a "how to reach this gateway" banner.
    /// (Relocated here off the Server Configuration screen in the
    /// master/slave work to free a row for the `M Master/Slave` entry —
    /// §4.7 of the design note.)  No-op when no addresses are detected.
    pub(in crate::telnet) async fn render_server_address_block(&mut self) -> Result<(), std::io::Error> {
        let cfg = config::get_config();
        let addrs = get_server_addresses();
        if addrs.is_empty() {
            return Ok(());
        }
        self.send_line(&format!("  {}", self.dim("Server addresses:")))
            .await?;
        let max_w = if self.terminal_type == TerminalType::Petscii {
            36 // 40 - 4 chars indent
        } else {
            52 // 56 - 4 chars indent
        };
        for addr in addrs.iter().take(SERVER_ADDR_DISPLAY_CAP) {
            let display = truncate_to_width(addr, max_w);
            self.send_line(&format!("    {}", display)).await?;
        }
        if cfg.telnet_enabled {
            let example = format!("ATD {}:{}", addrs[0], cfg.telnet_port);
            let max_example = if self.terminal_type == TerminalType::Petscii {
                38 // 40 - 2 chars indent
            } else {
                54 // 56 - 2 chars indent
            };
            let example = truncate_to_width(&example, max_example);
            self.send_line(&format!("  {}", self.amber(&example))).await?;
        }
        Ok(())
    }

    pub(in crate::telnet) async fn configuration(&mut self) -> Result<(), std::io::Error> {
        self.save_failures_seen = Some(config::failed_writes());
        let left = self.configuration_menu().await;
        // The last change made may be the one not saved.
        if left.is_ok() {
            self.tell_of_a_failed_save().await?;
        }
        self.save_failures_seen = None;
        left
    }

    /// What a change that did not reach the file is answered with.
    pub(in crate::telnet) const NOT_SAVED: &'static [&'static str] = &[
        "A setting was NOT saved: the settings",
        "file could not be written (see the",
        "log). The change works until the",
        "gateway stops.",
    ];

    /// Say so when a save failed since the last look.  Called by
    /// `clear_screen`, which every settings screen comes to right after a
    /// change: there are some seventy places that save one, and each said
    /// "Saved." or nothing at all.
    pub(in crate::telnet) async fn tell_of_a_failed_save(&mut self) -> Result<(), std::io::Error> {
        let now = config::failed_writes();
        if self.save_failures_seen.is_none_or(|seen| seen == now) {
            return Ok(());
        }
        self.save_failures_seen = Some(now);
        self.send_line("").await?;
        for line in Self::NOT_SAVED {
            self.send_line(&format!("  {}", self.red(line))).await?;
        }
        self.send("  Press any key to continue.").await?;
        self.flush().await?;
        self.wait_for_key().await?;
        Ok(())
    }

    async fn configuration_menu(&mut self) -> Result<(), std::io::Error> {
        loop {
            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow("CONFIGURATION")))
                .await?;
            self.send_line(&sep).await?;

            // "How to reach this gateway" banner — relocated here from the
            // Server Configuration screen (§4.7) so that screen has room
            // for the M Master/Slave entry.
            self.render_server_address_block().await?;
            self.send_line("").await?;

            // Per-port mode/status is shown under Serial Configuration (M),
            // so the top-level menu no longer duplicates it here.
            // **Only while there is something to resolve.** A row that is
            // always there teaches an operator to ignore it; a row that appears
            // is a row that means something. Drawn first because it is the one
            // item on this screen that is about something being *wrong*.
            if crate::resolve::any() {
                let n = crate::resolve::list().len();
                self.send_line(&format!(
                    "  {}  {}",
                    self.cyan("X"),
                    self.red(&format!(
                        "Resolve Errors ({} waiting)",
                        n
                    ))
                ))
                .await?;
            }
            self.send_line(&format!(
                "  {}  Security",
                self.cyan("E")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Gateway Configuration",
                self.cyan("G")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Serial Configuration",
                self.cyan("M")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Server Configuration",
                self.cyan("S")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  File Transfer",
                self.cyan("F")
            ))
            .await?;
            // CP/M sits here rather than under Other Settings, where it lived
            // until it had grown into an emulator, a disk-image wizard, a boot
            // picker and a printer.  Two reasons, and the second is the real
            // one: it is a feature area like Serial or File Transfer, not a
            // "general setting"; and Other Settings was at *exactly* its 22-row
            // PETSCII budget, so the screen that had no room to spare was the
            // one carrying the entry that keeps growing.
            self.send_line(&format!(
                "  {}  CP/M Settings",
                self.cyan("C")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Add-Ons",
                self.cyan("A")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Other Settings",
                self.cyan("O")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Reset Defaults",
                self.cyan("R")
            ))
            .await?;
            self.send_line("").await?;
            self.send_line(&format!(
                "  {}  {}",
                self.action_prompt("Q", "Back"),
                self.action_prompt("H", "Help")
            ))
            .await?;

            let prompt = format!("{}> ", self.cyan("gateway/config"));
            self.send(&prompt).await?;
            self.flush().await?;

            let input = match self.get_menu_input(false).await? {
                Some(s) if !s.is_empty() => s,
                _ => return Ok(()),
            };

            match input.as_str() {
                // Gated on there being something to resolve, so the key does
                // nothing when the row is not drawn -- an operator who
                // remembers `X` from last time must not land on an empty screen.
                "x" if crate::resolve::any() => {
                    self.resolve_errors().await?;
                }
                "e" => {
                    self.security_settings().await?;
                }
                "g" => {
                    self.gateway_configuration().await?;
                }
                "m" => {
                    self.serial_configuration_menu().await?;
                }
                "o" => {
                    self.other_settings().await?;
                }
                "s" => {
                    self.server_configuration().await?;
                }
                "f" => {
                    self.file_transfer_settings().await?;
                }
                "r" => {
                    self.config_reset_defaults().await?;
                }
                "h" => {
                    let lines = Self::config_submenu_help_lines(
                        self.terminal_type == TerminalType::Petscii,
                    );
                    self.show_help_page("CONFIGURATION HELP", lines).await?;
                }
                "c" => {
                    self.cpm_settings().await?;
                }
                "a" => {
                    self.addons_settings().await?;
                }
                "q" => return Ok(()),
                _ => {
                    // No serial comma before "or", and E-G as a range:
                    // `show_error` indents by two, and spelled out with `A`
                    // this would pass the 40 columns a PETSCII screen wraps at.
                    self.show_error("Press A, C, E-G, M, O, R, S, H or Q.").await?;
                }
            }
        }
    }

    // ─── OTHER SETTINGS ──────────────────────────────────────

    pub(in crate::telnet) async fn other_settings(&mut self) -> Result<(), std::io::Error> {
        loop {
            let cfg = config::get_config();

            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow("OTHER SETTINGS")))
                .await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;

            let key_display = if cfg.groq_api_key.is_empty() {
                self.red("(not set)")
            } else {
                self.green("(set)")
            };
            self.send_line(&format!("  Groq API key: {}", key_display))
                .await?;
            // The model beside the key, because they are the two halves of "why
            // is AI Chat not answering": Groq retires models, and the one this
            // program shipped with before 0.9.5 now returns `model_not_found`.
            // 23 on a Commodore: with the 16-column label that is 39, and a row
            // of 40 wraps there and takes a second line (`separator`).
            let w = if self.terminal_type == TerminalType::Petscii { 23 } else { 60 };
            self.send_line(&format!(
                "  AI model:     {}",
                self.amber(&truncate_to_width(&cfg.ai_model, w))
            ))
            .await?;
            self.send_line(&format!(
                "  Homepage:     {}",
                self.amber(&truncate_to_width(&cfg.browser_homepage, w))
            ))
            .await?;
            // Truncate the location to what fits on one line — a saved value
            // can be up to 60 chars, which on a 40-col PETSCII screen would
            // wrap and push this full 22-row menu past the budget (the
            // prompt would scroll off a C64).  Width leaves room for the
            // "  Weather:      " prefix and the " [units]" suffix.
            let loc_display = if cfg.weather_location.is_empty() {
                self.dim("(not set)")
            } else {
                // 14 on a Commodore: 39 columns with the longest units word.
                // Drawn by `test_the_settings_screens_fit_a_c64_drawn`.
                let max_loc = if self.terminal_type == TerminalType::Petscii { 14 } else { 48 };
                self.amber(&truncate_to_width(&cfg.weather_location, max_loc))
            };
            // Show the units alongside the location so this menu mirrors the
            // web/GUI (which place the units control next to the location).
            self.send_line(&format!(
                "  Weather:      {} [{}]",
                loc_display,
                self.dim(&cfg.weather_units)
            ))
            .await?;

            // Three switches on one status row: this menu is exactly at the
            // 22-row PETSCII budget.
            let verbose_status = if cfg.verbose {
                self.green("ON")
            } else {
                self.dim("off")
            };
            let gui_status = if cfg.enable_console {
                self.green("ON")
            } else {
                self.dim("off")
            };
            let gw_dbg_status = if cfg.gateway_debug {
                self.green("ON")
            } else {
                self.dim("off")
            };
            // CP/M's status went with its menu entry, up to CONFIGURATION.  A
            // status this screen cannot act on is worse than no status: it
            // reads as a control that has stopped working, and it points
            // nowhere — the operator who sees `CP/M: ON` here and wants it off
            // has been told where to look by nothing at all.  Its own screen
            // shows it, one level up.
            self.send_line(&format!(
                "  Verbose: {}  GUI: {}  Gw dbg: {}",
                verbose_status, gui_status, gw_dbg_status
            ))
            .await?;
            self.send_line("").await?;

            self.send_line(&format!(
                "  {}  Set Groq API key (optional)",
                self.cyan("A")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Set AI model",
                self.cyan("M")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Set browser homepage",
                self.cyan("B")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Set weather location",
                self.cyan("W")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Cycle weather units",
                self.cyan("U")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Toggle verbose transfer logging",
                self.cyan("V")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Toggle GUI on startup",
                self.cyan("G")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Toggle gateway debug trace",
                self.cyan("D")
            ))
            .await?;
            // CP/M moved up to the CONFIGURATION menu as `C`.  It is a feature
            // area, not a general setting, and this screen was at exactly its
            // 22-row budget while the CP/M entry was the one still growing.
            //
            // L shares this row with R: the menu is at exactly 22 rows (drawn
            // by `test_the_settings_screens_fit_a_c64_drawn`), so a new entry
            // has to pair with an existing one rather than add a line.
            self.send_line(&format!(
                "  {}  Log file         {}  Restart server",
                self.cyan("L"),
                self.cyan("R")
            ))
            .await?;
            self.send_line("").await?;
            self.send_line(&format!(
                "  {}  {}",
                self.action_prompt("Q", "Back"),
                self.action_prompt("H", "Help")
            ))
            .await?;

            let prompt = format!("{}> ", self.cyan("gateway/config/other"));
            self.send(&prompt).await?;
            self.flush().await?;

            let input = match self.get_menu_input(false).await? {
                Some(s) if !s.is_empty() => s,
                _ => return Ok(()),
            };

            match input.as_str() {
                "a" => {
                    self.other_set_field(
                        "Groq API key",
                        "groq_api_key",
                        if cfg.groq_api_key.is_empty() { "(not set)" } else { "(hidden)" },
                        true,
                    )
                    .await?;
                }
                "m" => {
                    // Free text, not a cycle: the list of models lives at Groq
                    // and changes without us, so there is nothing to cycle
                    // through that would not be out of date.
                    self.other_set_field("AI model", "ai_model", &cfg.ai_model, false).await?;
                }
                "b" => {
                    self.other_set_field(
                        "Browser homepage",
                        "browser_homepage",
                        &cfg.browser_homepage,
                        false,
                    )
                    .await?;
                }
                "w" => {
                    self.other_set_field(
                        "Weather location",
                        "weather_location",
                        &cfg.weather_location,
                        false,
                    )
                    .await?;
                }
                "u" => {
                    // Cycle auto -> us -> metric -> auto (mirrors the weather
                    // screen's own toggle and the web/GUI picker).
                    let next = match cfg.weather_units.as_str() {
                        "auto" => "us",
                        "us" => "metric",
                        _ => "auto",
                    }
                    .to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("weather_units", &next);
                    })
                    .await
                    .ok();
                }
                "v" => {
                    let new_val = if cfg.verbose { "false" } else { "true" };
                    let v = new_val.to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("verbose", &v);
                    })
                    .await
                    .ok();
                }
                "g" => {
                    let new_val = if cfg.enable_console { "false" } else { "true" };
                    let v = new_val.to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("enable_console", &v);
                    })
                    .await
                    .ok();
                    self.config_restart_notice().await?;
                }
                "d" => {
                    let v = (!cfg.gateway_debug).to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("gateway_debug", &v);
                    })
                    .await
                    .ok();
                }
                "l" => {
                    self.log_settings().await?;
                }
                "r" => {
                    self.config_restart_server().await?;
                }
                "h" => {
                    self.other_show_help().await?;
                }
                "q" => return Ok(()),
                _ => {
                    // Generic hint: this menu now has too many keys (incl. the
                    // CP/M-emulator toggle E) to list within the 40-col budget.
                    self.show_error("Press a letter from the menu.").await?;
                }
            }
        }
    }

    /// Prompt for a free-form (or secret) config string and persist it.
    /// Returns `true` if the value was changed/saved, `false` if the user
    /// cancelled with empty input — so a caller whose setting needs a
    /// server restart can show the restart notice only on an actual change.
    /// Draw the "set one field" screen and read the answer.
    ///
    /// Split out of [`Self::other_set_field`] because not every field this screen
    /// asks about is written to `egateway.conf`: the master's password is
    /// needed for exactly one login and is held in memory only, so it shares
    /// the screen and not the write.  One screen, two destinations -- rather
    /// than a second copy of a layout already fitted to 22 PETSCII rows.
    ///
    /// `Ok(None)` means the operator entered nothing, which is a cancel.
    pub(in crate::telnet) async fn other_prompt_value(
        &mut self,
        label: &str,
        current_display: &str,
        is_secret: bool,
        clearable: bool,
    ) -> Result<Option<String>, std::io::Error> {
        // Its own screen, with a heading.  This used to print underneath
        // whichever menu called it — and every one of those menus is at or near
        // the 22-row PETSCII budget, so seven more rows scrolled the heading,
        // the prompt, or both off a Commodore.  A screen that asks a question
        // has to be a screen.
        self.clear_screen().await?;
        let sep = self.separator();
        self.send_line(&sep).await?;
        self.send_line(&format!("  {}", self.yellow(&label.to_uppercase()))).await?;
        self.send_line(&sep).await?;
        self.send_line("").await?;
        self.send_line(&format!(
            "  Current: {}",
            if is_secret {
                self.dim(current_display)
            } else {
                self.amber(current_display)
            }
        ))
        .await?;
        self.send_line("").await?;
        // "New value" rather than "New <label>": the heading has already said
        // which field this is, and the label reads badly folded to lower case
        // when it contains an acronym ("new groq api key").
        if clearable {
            self.send_line(&format!("  {}", self.dim("RETURN keeps it, - makes it blank.")))
                .await?;
        }
        self.send(&format!("  {}", self.cyan("New value: "))).await?;
        self.flush().await?;

        let input = if is_secret {
            self.get_password_input().await?
        } else {
            self.get_line_input().await?
        };

        match input {
            Some(s) if !s.is_empty() => Ok(Some(s)),
            _ => Ok(None),
        }
    }

    /// Confirm an edit and wait, so the operator sees it landed before the
    /// menu repaints over the answer.
    pub(in crate::telnet) async fn other_saved_notice(
        &mut self,
        message: &str,
    ) -> Result<(), std::io::Error> {
        self.send_line("").await?;
        self.send_line(&format!("  {}", self.green(message))).await?;
        self.send_line("").await?;
        self.send("  Press any key to continue.").await?;
        self.flush().await?;
        self.wait_for_key().await?;
        Ok(())
    }

    /// Settings `-` makes blank at [`Self::other_set_field`].
    const CLEARED_BY_DASH: [&str; 7] = [
        "groq_api_key",
        "ai_model",
        "browser_homepage",
        "weather_location",
        "log_file",
        "cpm_emu_s_regs",
        "slave_master_host",
    ];

    pub(in crate::telnet) async fn other_set_field(
        &mut self,
        label: &str,
        key: &str,
        current_display: &str,
        is_secret: bool,
    ) -> Result<bool, std::io::Error> {
        let Some(v) = self.other_prompt_value(label, current_display, is_secret, Self::CLEARED_BY_DASH.contains(&key)).await? else {
            return Ok(false);
        };
        // RETURN keeps the value, so blank needs a key of its own: `-`, as at
        // the FTP passive-ports prompt.  These are the settings where blank
        // means something (off, the default, this computer alone).
        let v = if v.trim() == "-" && Self::CLEARED_BY_DASH.contains(&key) { String::new() } else { v };
        if key == "cpm_emu_max_minstr" && !v.trim().parse::<u64>().is_ok_and(|n| n >= 1) {
            self.show_error("Enter a whole number, 1 or more.").await?;
            return Ok(false);
        }
        // An address is taken as the browser's URL prompt takes it: the bytes
        // typed (`typed_url`), so a homepage set here goes to its server as
        // the same address typed at G does.
        // Anything else, the letters typed (`typed_text`) -- the master's
        // login name too: the master tries the form an older one was
        // stored in as well (`credential_forms`).
        let v = if key == "browser_homepage" {
            crate::webbrowser::typed_url(&crate::telnet::colors::to_latin1_bytes(&v))
        } else {
            self.typed_text(&v)
        };
        let k = key.to_string();
        tokio::task::spawn_blocking(move || {
            config::update_config_value(&k, &v);
        })
        .await
        .ok();
        self.other_saved_notice(&format!("{} updated.", label)).await?;
        Ok(true)
    }

    pub(in crate::telnet) async fn other_show_help(&mut self) -> Result<(), std::io::Error> {
        let lines = Self::other_help_lines(self.terminal_type == TerminalType::Petscii);
        self.show_help_page("OTHER SETTINGS HELP", lines).await
    }

    /// Other-settings help, split by terminal width.  Associated fn so a unit
    /// test asserts the REAL lines fit 40 cols (see `punter_help_lines`).
    pub(in crate::telnet) fn other_help_lines(petscii: bool) -> &'static [&'static str] {
        if petscii {
            &[
                "  A  Groq API key for AI Chat",
                "  M  AI model (- for the default)",
                "  B  Default homepage URL for",
                "     the built-in web browser",
                "  W  Weather location (city or",
                "     postal code, worldwide)",
                // Folded onto one line to free a row for L below: this list is
                // at show_help_page's 15-line page limit, and a 16th line would
                // spill a single entry onto a second page.
                "  U  Cycle units: auto/us/metric",
                "  V  Toggle verbose transfer log",
                "  G  Toggle GUI on startup",
                "     (requires restart)",
                "  D  Toggle gateway debug trace",
                "  L  Log file (size, how many kept)",
                "  R  Restart the server",
            ]
        } else {
            &[
                "  A  Groq API key for AI Chat (get one",
                "     free at console.groq.com)",
                "  M  Groq model AI Chat asks (- for the",
                "     default; they retire old ones)",
                "  B  Default homepage URL for the",
                "     built-in web browser",
                "  W  Weather location (city or postal code)",
                "  U  Cycle weather units (auto / us / metric)",
                "  V  Toggle verbose transfer logging",
                "  G  Toggle GUI on startup (requires",
                "     a server restart)",
                "  D  Toggle gateway debug trace",
                "  L  Log file (name, size limit, how",
                "     many old logs are kept)",
                "  R  Restart the server",
            ]
        }
    }

    // ─── CP/M EMULATOR SETTINGS ──────────────────────────────

    /// CP/M-emulator submenu, reached from Configuration → `C`.
    /// Holds the enable toggle (on by default) and the runaway instruction
    /// ceiling (millions of Z80 instructions per program run).  Its own
    /// screen so both fit comfortably inside the 22-row PETSCII budget.
    pub(in crate::telnet) async fn cpm_settings(&mut self) -> Result<(), std::io::Error> {
        loop {
            let cfg = config::get_config();
            // Warms `cpm_runs_row`'s lookup off the runtime -- see
            // `boot_target_off_runtime`.
            Self::boot_target_off_runtime().await;

            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow("CP/M EMULATOR")))
                .await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;

            // Two lines: the sentence plus the screen's indent is 43 columns and
            // a PETSCII screen is 40.
            self.send_line(&format!(
                "  {}",
                self.amber(crate::telnet::cpm_emu::TRUST_SETTINGS[0])
            ))
            .await?;
            self.send_line(&format!("  {}", self.amber(crate::telnet::cpm_emu::TRUST_SETTINGS[1])))
                .await?;
            self.send_line("").await?;

            let status = if cfg.cpm_emu_enabled {
                self.green("ON")
            } else {
                self.dim("off")
            };
            // Emulator and ceiling on one row.  They were two until the printer
            // needed a key and this screen was already exactly on the 22-row
            // PETSCII budget — and of every row here these are the two that read
            // as one fact ("the emulator, and how long a program gets"), so
            // joining them costs the least.
            //
            // `M` rather than ` M-instr`, which is what the row said when it was
            // first merged: `cpm_emu_max_minstr` is a `u32` with no upper bound,
            // so the longest this row can be is not the 37 columns the default
            // produces but 43 — and 43 wraps a Commodore, which would also push
            // this screen past the 22 rows it is pinned to. Held at the worst
            // case by `test_cpm_settings_ceiling_row_fits_petscii`, which reads
            // the format string out of this file rather than restating it.
            self.send_line(&format!(
                "  Emulator:  {}, ceiling {}M",
                status,
                self.amber(&cfg.cpm_emu_max_minstr.to_string())
            ))
            .await?;
            // Virtual-modem port, description truncated to the screen width.
            let modem_w = if self.terminal_type == TerminalType::Petscii { 26 } else { 62 };
            self.send_line(&format!(
                "  Modem:     {}",
                self.amber(&truncate_to_width(
                    crate::cpm::uart::uart_description(&cfg.cpm_emu_uart),
                    modem_w
                ))
            ))
            .await?;
            // Loans included: a drive lent to a booted session is still one of
            // the operator's images, and reporting "none" while four are
            // configured is the same "lent drives are invisible" mistake in a
            // status line.
            let mounted = crate::cpm::image::registry::all()
                .iter()
                .filter(|m| m.is_some())
                .count()
                + crate::cpm::image::registry::boot_loans().len();
            // With no images at all, this row's "none mounted" says nothing the
            // operator can act on — so it becomes the offer to fetch some.  A
            // swap rather than an extra line, because the screen is at exactly
            // 22 rows and has none to give; and it belongs *here* rather than
            // only on the mount screen, since an operator can pick a boot disk
            // from `B` without ever visiting that one.
            let no_images =
                crate::cpm::image::available_images(&self.cpmmount_base()).is_empty();
            // With no images the row is dropped entirely and the offer joins the
            // *action* list below, where the other keys are — an action sitting
            // in the middle of the status block read as a mistake.  Same row
            // count either way, which is what this screen's budget requires.
            if no_images {
            } else {
                self.send_line(&format!(
                    "  Images:    {}",
                    if mounted == 0 {
                        self.dim("none mounted")
                    } else {
                        self.amber(&format!(
                            "{} drive{} mounted",
                            mounted,
                            if mounted == 1 { "" } else { "s" }
                        ))
                    }
                ))
                .await?;
            }
            // What the CP/M menu item actually runs.  Shown next to the other
            // CP/M settings because that is the question an operator is really
            // asking here — our emulator, or somebody's disk.
            self.send_line(&format!(
                "  Runs:      {}",
                self.amber(&cpm_runs_row(&cfg.transfer_dir, &cfg.cpm_boot_image, modem_w))
            ))
            .await?;
            self.send_line("").await?;

            self.send_line(&format!(
                "  {}  Toggle emulator on/off",
                self.cyan("E")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Set runaway ceiling (M-instr)",
                self.cyan("C")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Cycle virtual-modem port",
                self.cyan("U")
            ))
            .await?;
            // **The AT profile needed a home and this screen has no spare row.**
            // The saved Hayes state (E/V/Q/X/&C/S) was editable in the web UI
            // and on the desktop (the "AI, Browser, Weather & CP/M - More..."
            // popup) but nowhere in telnet, which only *persisted* it when the
            // guest ran `AT&W` -- so the one surface a C64 or an SC126 actually
            // reaches was the one that could not repair a profile. This screen
            // sits exactly on the 22-row PETSCII budget, so the rule its
            // row-count test states applies: a new question brings its own
            // screen.
            //
            // `D` is what moved, and it is the right one to move: it is a rare
            // one-shot ("put the port back to the default"), where `U` is the
            // cycling key an operator actually reaches for. Swapping one for
            // one keeps the row count identical. `D` still works if pressed
            // here -- the same courtesy `G` gets, since a key that works while
            // unlisted costs nothing and one that is listed and dead is the
            // drift the key test exists to catch.
            self.send_line(&format!(
                "  {}  Modem profile and default port",
                self.cyan("M")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Mount/unmount disk images",
                self.cyan("I")
            ))
            .await?;
            if no_images {
                self.send_line(&format!(
                    "  {}  Download sample disks (none yet)",
                    self.cyan("G")
                ))
                .await?;
            }
            self.send_line(&format!(
                "  {}  Boot settings (runs, machine, CPU)",
                self.cyan("B")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Printer (LST: to a document)",
                self.cyan("P")
            ))
            .await?;
            // The wizard took the row Back had: Back is on the prompt's row
            // now, as on the mount screens, and the screen is still 22.
            self.send_line(&format!(
                "  {}  Setup wizard, step by step",
                self.cyan("W")
            ))
            .await?;
            self.send_line("").await?;

            let prompt = format!(
                "  {}  {}> ",
                self.action_prompt("Q", "Back"),
                self.cyan("gateway/config/cpm")
            );
            self.send(&prompt).await?;
            self.flush().await?;

            let input = match self.get_menu_input(false).await? {
                Some(s) if !s.is_empty() => s,
                _ => return Ok(()),
            };

            match input.as_str() {
                "e" => {
                    // Takes effect for new menu renders — no restart needed.
                    let v = (!cfg.cpm_emu_enabled).to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("cpm_emu_enabled", &v);
                    })
                    .await
                    .ok();
                }
                "c" => {
                    self.other_set_field(
                        "CP/M ceiling (M-instr)",
                        "cpm_emu_max_minstr",
                        &cfg.cpm_emu_max_minstr.to_string(),
                        false,
                    )
                    .await?;
                }
                "d" => {
                    // Back to the shipped default, which is also the port EGT8080
                    // defaults to — the one-key answer to "I changed something
                    // and now nothing connects".
                    let def = crate::cpm::uart::DEFAULT_UART.to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("cpm_emu_uart", &def);
                    })
                    .await
                    .ok();
                }
                "m" => self.cpm_modem_settings().await?,
                "u" => {
                    // Cycle to the next virtual-modem port profile.
                    let keys: Vec<&str> =
                        crate::cpm::uart::UART_CHOICES.iter().map(|c| c.key).collect();
                    let idx = keys
                        .iter()
                        .position(|k| *k == cfg.cpm_emu_uart)
                        .unwrap_or(0);
                    let next = keys[(idx + 1) % keys.len()].to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("cpm_emu_uart", &next);
                    })
                    .await
                    .ok();
                }
                "b" => self.cpm_boot_settings().await?,
                "p" => self.cpm_printer_settings().await?,
                "w" => self.cpm_wizard().await?,
                "i" => {
                    // Displayed on this screen since the mount feature shipped,
                    // but only ever handled on the parent menu — so pressing it
                    // here answered "Press E, C, D, U, or Q."
                    self.cpm_mount_wizard().await?;
                }
                // Only offered while the images folder is empty, but always
                // handled: a key that works when it is not shown costs nothing,
                // and one that is shown and does not work is the drift this
                // screen has suffered before.
                "g" => self.cpmmount_download().await?,
                "q" => return Ok(()),
                _ => {
                    // Every displayed key belongs in this hint; I and B were
                    // each missing from it once.
                    // No commas since `W`: with them the hint is 41 columns
                    // on a C64, and `show_error` indents it two more.
                    self.show_error("Press E C D M U I B P W G or Q.").await?;
                }
            }
        }
    }

    /// Log-file submenu, reached from Other Settings → `L`.  Holds the four
    /// on-disk log keys.  Its own screen because Other Settings is already at
    /// exactly 22 rows, the same reason `E` opens the CP/M submenu.
    ///
    /// Every change here needs a server restart: the log is armed by
    /// `configure_file_logging` from the startup path when the config is
    /// re-read, so the running sink keeps its old policy until then.
    pub(in crate::telnet) async fn log_settings(&mut self) -> Result<(), std::io::Error> {
        loop {
            let cfg = config::get_config();

            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow("LOG FILE")))
                .await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;

            // A blank path disables file logging just as the toggle does (see
            // logger::file_policy_from), so it must not read as ON here.
            let armed = crate::logger::file_logging_enabled(&cfg);
            let status = if armed {
                self.green("ON")
            } else {
                self.dim("off")
            };
            self.send_line(&format!("  Log file:  {}", status)).await?;
            // Truncated to the screen: a path can be far longer than a C64 line,
            // and this menu is rendered inside a fixed row budget.
            let path_w = if self.terminal_type == TerminalType::Petscii { 26 } else { 62 };
            let path_shown = if cfg.log_file.trim().is_empty() {
                self.dim("(not set)")
            } else {
                self.amber(&truncate_path_to_width(&cfg.log_file, path_w))
            };
            self.send_line(&format!("  File:      {}", path_shown)).await?;
            let size_shown = if cfg.log_max_size_kb == 0 {
                "0 (no rotation)".to_string()
            } else {
                format!("{} KB", cfg.log_max_size_kb)
            };
            self.send_line(&format!("  Rotate at: {}", self.amber(&size_shown)))
                .await?;
            self.send_line(&format!(
                "  Keep old:  {}",
                self.amber(&cfg.log_max_files.to_string())
            ))
            .await?;
            // The bound comes from logger::max_disk_kb, never multiplied out
            // here — one place owns that arithmetic (the web/GUI and the startup
            // banner read the same fn).
            let disk_shown = if !armed {
                self.dim("n/a")
            } else if cfg.log_max_size_kb == 0 {
                self.red("unbounded")
            } else {
                self.amber(&format!(
                    "{} KB",
                    crate::logger::max_disk_kb(cfg.log_max_size_kb, cfg.log_max_files)
                ))
            };
            self.send_line(&format!("  Max disk:  {}", disk_shown)).await?;
            self.send_line("").await?;

            self.send_line(&format!(
                "  {}  Toggle logging to file",
                self.cyan("E")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Set log file name",
                self.cyan("F")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Set rotate size (KB, 0 = never)",
                self.cyan("S")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Set old logs to keep (0 = none)",
                self.cyan("K")
            ))
            .await?;
            self.send_line("").await?;
            self.send_line(&format!(
                "  {}",
                self.action_prompt("Q", "Back")
            ))
            .await?;

            let prompt = format!("{}> ", self.cyan("gateway/config/log"));
            self.send(&prompt).await?;
            self.flush().await?;

            let input = match self.get_menu_input(false).await? {
                Some(s) if !s.is_empty() => s,
                _ => return Ok(()),
            };

            match input.as_str() {
                "e" => {
                    let v = (!cfg.log_to_file).to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("log_to_file", &v);
                    })
                    .await
                    .ok();
                    self.config_restart_notice().await?;
                }
                "f" => {
                    if self
                        .other_set_field("Log file", "log_file", &cfg.log_file, false)
                        .await?
                    {
                        self.config_restart_notice().await?;
                    }
                }
                "s" => {
                    self.config_set_count(
                        "rotate size (KB)",
                        "log_max_size_kb",
                        cfg.log_max_size_kb,
                        0,
                        "Rotate at how many KB (0 = never)",
                    )
                    .await?;
                }
                "k" => {
                    self.config_set_count(
                        "old logs kept",
                        "log_max_files",
                        cfg.log_max_files as u64,
                        0,
                        "How many old logs to keep (0 = none)",
                    )
                    .await?;
                }
                "q" => return Ok(()),
                _ => {
                    self.show_error("Press E, F, S, K, or Q.").await?;
                }
            }
        }
    }

    /// The CP/M printer submenu: where `LST:` output goes, and which board a
    /// booted disk finds.
    ///
    /// Its own screen because both parents were exactly on the 22-row PETSCII
    /// budget — the same reason the boot screen exists. Two keys here rather
    /// than one on each parent, because the pair only makes sense read together:
    /// the port does nothing unless the format is on, and saying so needs a row
    /// neither parent had.
    /// The CP/M virtual modem's saved Hayes profile — the `AT&W` state.
    ///
    /// **Parity, not a new feature.** These six values (`ATE`, `ATV`, `ATQ`,
    /// `ATX`, `AT&C` and the S-registers) have always been persisted and have
    /// always been editable in the web UI; telnet only wrote them when the
    /// guest saved, and the desktop showed nothing. A profile is exactly the
    /// thing an operator needs to *repair* from outside — a guest that stored
    /// `ATQ1` answers nothing on its next boot, and the only way back was to
    /// know that and undo it from inside the emulator, or hand-edit the config
    /// file. Same reasoning as the serial ports' own AT profile screen
    /// (`modem_at_profile`, key `A` on a modem port's screen).
    ///
    /// The state lives in the action rows rather than a status block above
    /// them: this is a screen of toggles, and printing each value twice would
    /// have cost six rows for nothing. Sixteen rows, so there is room here for
    /// the flow/DTR pair if the virtual modem ever grows them.
    pub(in crate::telnet) async fn cpm_modem_settings(&mut self) -> Result<(), std::io::Error> {
        loop {
            let cfg = config::get_config();
            let m = &cfg.cpm_emu_modem;

            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow("CP/M MODEM PROFILE")))
                .await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;

            // The port this profile belongs to, for context — it is cycled with
            // `U` on the screen above, not here, so it is shown and not offered.
            let w = if self.terminal_type == TerminalType::Petscii { 26 } else { 60 };
            self.send_line(&format!(
                "  Port:  {}",
                self.amber(&truncate_to_width(
                    crate::cpm::uart::uart_description(&cfg.cpm_emu_uart),
                    w
                ))
            ))
            .await?;
            self.send_line("").await?;

            // A 14-column label field puts every value in one column on a
            // 40-column screen: two indent + key + two = 5, plus 14, leaves 21
            // for the value, which only the S-registers can fill.
            let on = |b: bool| if b { "ON" } else { "off" };
            self.send_line(&format!(
                "  {}  {:<14}{}",
                self.cyan("E"),
                "Echo (E1)",
                self.amber(on(m.echo))
            ))
            .await?;
            self.send_line(&format!(
                "  {}  {:<14}{}",
                self.cyan("V"),
                "Verbose (V1)",
                self.amber(on(m.verbose))
            ))
            .await?;
            // `T` for quiet, because `Q` is Back on every screen here.
            self.send_line(&format!(
                "  {}  {:<14}{}",
                self.cyan("T"),
                "Quiet (Q1)",
                self.amber(on(m.quiet))
            ))
            .await?;
            self.send_line(&format!(
                "  {}  {:<14}{}",
                self.cyan("X"),
                "Result (X)",
                self.amber(&m.x_code.to_string())
            ))
            .await?;
            self.send_line(&format!(
                "  {}  {:<14}{}",
                self.cyan("C"),
                "DCD (&C)",
                self.amber(&m.dcd_mode.to_string())
            ))
            .await?;
            // Blank means the power-on values, which is a real answer and not
            // an empty field — say so rather than printing nothing.
            let sregs = if m.s_regs.trim().is_empty() {
                self.dim("(power-on)")
            } else {
                // 20, not the 21 the arithmetic allows: the five-column prefix
                // plus a 14-column label plus 21 is exactly 40, and every other
                // truncated row on these screens stops one short of the C64's
                // last column rather than filling it.  Measured at 40 before
                // this was trimmed.
                let sw = if self.terminal_type == TerminalType::Petscii { 20 } else { 55 };
                self.amber(&truncate_to_width(&m.s_regs, sw))
            };
            self.send_line(&format!("  {}  {:<14}{}", self.cyan("S"), "S-registers", sregs))
                .await?;
            self.send_line(&format!(
                "  {}  {}",
                self.cyan("D"),
                "Default modem port"
            ))
            .await?;
            self.send_line("").await?;
            self.send_line(&format!("  {}", self.action_prompt("Q", "Back")))
                .await?;

            let prompt = format!("{}> ", self.cyan("gateway/config/cpm/modem"));
            self.send(&prompt).await?;
            self.flush().await?;

            let input = match self.get_menu_input(false).await? {
                Some(s) if !s.is_empty() => s,
                _ => return Ok(()),
            };

            // One helper for the three booleans and the two cycles: every one of
            // them is "write the next value and redraw", and writing that out
            // five times is how two of them come to disagree about clamping.
            let set = |key: &'static str, value: String| async move {
                tokio::task::spawn_blocking(move || {
                    config::update_config_value(key, &value);
                })
                .await
                .ok();
            };

            match input.as_str() {
                "e" => set("cpm_emu_echo", (!m.echo).to_string()).await,
                "v" => set("cpm_emu_verbose", (!m.verbose).to_string()).await,
                "t" => set("cpm_emu_quiet", (!m.quiet).to_string()).await,
                // The same ranges the emulator's own AT parser accepts, so a
                // value set here can never be one the guest would reject.
                "x" => set("cpm_emu_x_code", ((m.x_code + 1) % 5).to_string()).await,
                "c" => set("cpm_emu_dcd_mode", ((m.dcd_mode + 1) % 2).to_string()).await,
                "s" => {
                    self.other_set_field(
                        "S-registers S0..S27",
                        "cpm_emu_s_regs",
                        &m.s_regs,
                        false,
                    )
                    .await?;
                }
                "d" => set("cpm_emu_uart", crate::cpm::uart::DEFAULT_UART.to_string()).await,
                "q" => return Ok(()),
                _ => {
                    self.show_error("Press E, V, T, X, C, S, D, or Q.").await?;
                }
            }
        }
    }

    pub(in crate::telnet) async fn cpm_printer_settings(&mut self) -> Result<(), std::io::Error> {
        loop {
            let cfg = config::get_config();

            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow("CP/M PRINTER"))).await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;

            let w = if self.terminal_type == TerminalType::Petscii { 26 } else { 60 };
            let printer_label = crate::cpm::printer::printer_label(&cfg.cpm_printer);
            self.send_line(&format!(
                "  Output:    {}",
                self.amber(&truncate_to_width(printer_label, w))
            ))
            .await?;
            let port_label = crate::cpm::printer::port_label(&cfg.cpm_printer_port);
            let autolf_label = crate::cpm::printer::AUTOLF_CHOICES
                .iter()
                .find(|(v, _)| *v == cfg.cpm_printer_autolf.trim())
                .map(|(_, l)| *l)
                .unwrap_or(crate::cpm::printer::AUTOLF_CHOICES[0].1);
            self.send_line(&format!(
                "  Board:     {}",
                self.amber(&truncate_to_width(port_label, w))
            ))
            .await?;
            self.send_line(&format!(
                "  Bare CR:   {}",
                self.amber(&truncate_to_width(autolf_label, w))
            ))
            .await?;
            self.send_line("").await?;

            // What the rows above actually mean, in the configuration the
            // operator is looking at.  A setting that does nothing right now is
            // worse than no setting — the same rule the boot screen follows for
            // the machine.
            if crate::cpm::printer::format_for(&cfg.cpm_printer).is_none() {
                self.send_line(&format!("  {}", self.dim("Printer output goes to your"))).await?;
                self.send_line(&format!("  {}", self.dim("screen, as it always has."))).await?;
            } else {
                // Names the folder, because the operator has to go somewhere to
                // fetch this and "the transfer folder" would send them to the
                // root, where it is not.  **Not spelled `transfer/printer/`**:
                // that read as a path from the launch directory, and since the
                // tree moved under `ethernetgateway-data` it was one -- a wrong
                // one.  The folder's name is the part that is always true; which
                // transfer directory it sits in is the operator's own setting,
                // shown on the file-transfer screen.  The widths of every fixed
                // row here are held by
                // `test_cpm_printer_screen_literals_fit_petscii`.
                self.send_line(&format!("  {}", self.dim("A document lands in the"))).await?;
                self.send_line(&format!("  {}", self.dim("printer/ folder of your"))).await?;
                self.send_line(&format!("  {}", self.dim("transfer dir, 5s after the"))).await?;
                self.send_line(&format!("  {}", self.dim("last character."))).await?;
            }
            self.send_line("").await?;
            self.send_line(&format!("  {}  Cycle where printing goes", self.cyan("P"))).await?;
            self.send_line(&format!("  {}  Cycle the booted-disk board", self.cyan("B"))).await?;
            self.send_line(&format!("  {}  Cycle bare-CR handling", self.cyan("A"))).await?;
            self.send_line("").await?;
            self.send_line(&format!("  {}", self.action_prompt("Q", "Back"))).await?;

            let prompt = format!("{}> ", self.cyan("gateway/config/cpm/printer"));
            self.send(&prompt).await?;
            self.flush().await?;

            let input = match self.get_menu_input(false).await? {
                Some(s) if !s.is_empty() => s,
                _ => return Ok(()),
            };
            match input.as_str() {
                "p" => {
                    let keys: Vec<&str> =
                        crate::cpm::printer::PRINTER_CHOICES.iter().map(|(v, _)| *v).collect();
                    // An unrecognised value lands on the next one after `off`,
                    // which is both the safe answer and the one that clears it —
                    // the same rule the machine and backspace keys follow.
                    let idx = keys
                        .iter()
                        .position(|k| *k == cfg.cpm_printer.trim())
                        .unwrap_or(keys.len() - 1);
                    let next = keys[(idx + 1) % keys.len()].to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("cpm_printer", &next);
                    })
                    .await
                    .ok();
                }
                "b" => {
                    // `off` first, then each board — so cycling from an
                    // unrecognised value reaches `off` next.
                    let mut keys = vec![crate::cpm::printer::PORT_OFF];
                    keys.extend(crate::cpm::printer::PORT_CHOICES.iter().map(|p| p.key));
                    let idx = keys
                        .iter()
                        .position(|k| *k == cfg.cpm_printer_port.trim())
                        .unwrap_or(keys.len() - 1);
                    let next = keys[(idx + 1) % keys.len()].to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("cpm_printer_port", &next);
                    })
                    .await
                    .ok();
                }
                "a" => {
                    let keys: Vec<&str> =
                        crate::cpm::printer::AUTOLF_CHOICES.iter().map(|(v, _)| *v).collect();
                    let idx = keys
                        .iter()
                        .position(|k| *k == cfg.cpm_printer_autolf.trim())
                        .unwrap_or(keys.len() - 1);
                    let next = keys[(idx + 1) % keys.len()].to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("cpm_printer_autolf", &next);
                    })
                    .await
                    .ok();
                }
                "q" => return Ok(()),
                _ => {
                    self.show_error("Press P, B, A, or Q.").await?;
                }
            }
        }
    }

    /// Choose what the CP/M menu item runs: our emulator, or a disk to boot.
    ///
    /// **A picker rather than the cycling key this used to be.** Every other
    /// choice on the boot screen cycles, and that is right for them — a machine,
    /// a backspace byte, a CPU are two to six values each. What CP/M *runs* is
    /// not that: an operator who accepted the sample-disk download has
    /// thirty-odd images, so cycling meant up to thirty-four keypresses, each
    /// redrawing the screen to show a one-line status, with no way back if they
    /// went one past. The list is the thing to look at.
    ///
    /// It is modelled on the mount wizard's boot picker deliberately — same
    /// paging, same `P`/`N`/`Q` footer, same page-relative numbering — because
    /// the two screens now answer nearly the same question and an operator who
    /// has learned one has learned the other. The difference is that this one
    /// *persists* a setting and so offers the emulator as entry 1, which the
    /// other cannot: booting for one visit has no "run the emulator" option.
    ///
    /// `Q` leaves it alone rather than selecting anything. A picker that had to
    /// be answered would make this the one row on the screen an operator could
    /// not look at without changing.
    async fn cpm_pick_what_runs(&mut self) -> Result<(), std::io::Error> {
        let base = self.cpmmount_base();
        // Off the async runtime: `boot_choices` cold-starts every image in the
        // folder on a cold cache, which is tens of megabytes with the sample
        // disks taken.
        let mut choices =
            tokio::task::spawn_blocking(move || crate::cpm::boot::boot_choices(&base))
                .await
                .map_err(std::io::Error::other)?;
        // A setting naming a disk the filter withheld would otherwise have no
        // row, so this screen -- whose whole job is to show what is set -- would
        // mark nothing at all and read as though the emulator were selected.
        // The web select and the desktop combo both re-add it for the same
        // reason; this one did not, which made three surfaces disagree about a
        // config file none of them could change by accident.
        let cfg = config::get_config();
        if !cfg.cpm_boot_image.is_empty()
            && !choices.iter().any(|(v, _)| *v == cfg.cpm_boot_image)
        {
            let target =
                crate::cpm::boot::boot_target(&cfg.transfer_dir, &cfg.cpm_boot_image);
            choices.push((
                cfg.cpm_boot_image.clone(),
                crate::cpm::boot::boot_setting_label(&target, &cfg.cpm_boot_image),
            ));
        }
        drop(cfg);

        // Nine, the same as the mount wizard's boot picker, and for the same
        // reason: this screen carries a header, two lines of note, the page
        // indicator and the nav footer, and ten entries overrun a 22-row
        // PETSCII screen.  Held by `test_cpm_runs_picker_page_fits_petscii`
        // rather than counted by hand.
        const RUNS_PAGE: usize = 9;
        let mut page: usize = 0;
        loop {
            let total_pages = choices.len().div_ceil(RUNS_PAGE).max(1);
            if page >= total_pages {
                page = total_pages - 1;
            }
            let offset = page * RUNS_PAGE;
            let end = (offset + RUNS_PAGE).min(choices.len());
            let shown = &choices[offset..end];
            let current = config::get_config().cpm_boot_image.clone();

            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow("CHOOSE WHAT CP/M RUNS"))).await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;
            self.send_line(&format!("  {}", self.dim("A disk boots its OWN operating"))).await?;
            self.send_line(&format!("  {}", self.dim("system. Only disks that boot are"))).await?;
            self.send_line(&format!("  {}", self.dim("listed. T names one that is not."))).await?;
            self.send_line("").await?;
            let width = if self.terminal_type == TerminalType::Petscii { 28 } else { 58 };
            for (i, (value, label)) in shown.iter().enumerate() {
                // The one that is set is marked, because this screen replaced a
                // status line the operator could read at a glance and would
                // otherwise have to leave and come back to see.
                let mark = if *value == current { "*" } else { " " };
                self.send_line(&format!(
                    "  {} {} {}",
                    self.cyan(&(i + 1).to_string()),
                    self.green(mark),
                    self.amber(&truncate_to_width(label, width))
                ))
                .await?;
            }
            self.send_line("").await?;
            self.send_line(&format!("  Page {} of {}", page + 1, total_pages)).await?;
            self.send_line("").await?;
            let mut nav = Vec::new();
            if page > 0 {
                nav.push(self.action_prompt("P", "Prev"));
            }
            if page + 1 < total_pages {
                nav.push(self.action_prompt("N", "Next"));
            }
            nav.push(self.action_prompt("T", "Type"));
            nav.push(self.action_prompt("Q", "Back"));
            self.send_line(&format!("  {}", nav.join("  "))).await?;
            self.send(&format!("{}> ", self.cyan("runs"))).await?;
            self.flush().await?;

            let Some(input) = self.get_menu_input(false).await? else {
                return Ok(());
            };
            match input.as_str() {
                "p" => page = page.saturating_sub(1),
                "n" => {
                    if page + 1 < total_pages {
                        page += 1;
                    }
                }
                "t" => {
                    self.cpm_name_a_boot_disk().await?;
                    return Ok(());
                }
                "q" | "" => return Ok(()),
                other => {
                    // Indexed into the page, not the whole list — the numbers
                    // restart at 1 on every page, so resolving against the full
                    // list would set a different disk from the one on screen.
                    if let Ok(n) = other.trim().parse::<usize>()
                        && let Some((value, _)) = shown.get(n.wrapping_sub(1))
                    {
                        let chosen = value.clone();
                        tokio::task::spawn_blocking(move || {
                            config::update_config_value("cpm_boot_image", &chosen);
                        })
                        .await
                        .ok();
                        return Ok(());
                    }
                }
            }
        }
    }

    /// **Name a boot disk the picker does not list.**
    ///
    /// The list offers only disks measured to boot, which is right for almost
    /// everyone and wrong for exactly one operator: the one who has built a
    /// boot disk of their own, or who wants a disk we withhold anyway.  A
    /// filter with no way past it turns a helpful list into a wall, and the
    /// only way past it used to be hand-editing `egateway.conf` on a machine
    /// that is often headless and reached from a C64.
    ///
    /// **It does not re-apply the bootability test**, because doing so would
    /// refuse precisely the disk this exists to reach.  It does check the file
    /// is *there*: a typo stored silently is indistinguishable from a disk that
    /// will not start, and the operator would be debugging the wrong thing.
    /// A disk the list withholds is booted all the same; this screen and the
    /// boot session say it may not start, and the settings row marks it
    /// `(may not boot)`.
    async fn cpm_name_a_boot_disk(&mut self) -> Result<(), std::io::Error> {
        let width = if self.terminal_type == TerminalType::Petscii { 36 } else { 70 };
        self.clear_screen().await?;
        let sep = self.separator();
        self.send_line(&sep).await?;
        self.send_line(&format!("  {}", self.yellow("NAME A BOOT DISK"))).await?;
        self.send_line(&sep).await?;
        self.send_line("").await?;
        for line in [
            "The filename of a disk in the",
            "images folder, exactly as it is",
            "spelled. It is booted even if it is",
            "not known to start here.",
        ] {
            self.send_line(&format!("  {}", self.dim(&truncate_to_width(line, width)))).await?;
        }
        self.send_line("").await?;
        self.send(&format!("  {}", self.cyan("Filename (blank to cancel): "))).await?;
        self.flush().await?;

        let Some(typed) = self.get_line_input().await? else {
            return Ok(());
        };
        let name = typed.trim().to_string();
        if name.is_empty() {
            return Ok(());
        }
        if !crate::cpm::image::is_safe_image_name(&name) {
            self.show_error("That is not a valid image name.").await?;
            return Ok(());
        }
        // The folder is read off the runtime: this is a directory scan, and the
        // picker next door already takes that care.
        let base = self.cpmmount_base();
        let probe = name.clone();
        let there = tokio::task::spawn_blocking(move || {
            crate::cpm::image::images_dir(&base).join(&probe).is_file()
        })
        .await
        .unwrap_or(false);
        // **Warned, not refused**, and the difference is a whole workflow.
        // Naming a disk before copying it into the folder is a legitimate
        // order to do things in, and `(missing)` already says so on every
        // surface afterwards -- a setting is not an outcome.  Refusing was also
        // the odd one out: the web box and the desktop's Browse both take what
        // they are given, and one control behaving three ways across three
        // screens is the defect this project keeps finding.
        if !there {
            self.send_line("").await?;
            self.send_line(&format!("  {}", self.red("No such file in the images folder."))).await?;
            self.send_line(&format!("  {}", self.dim("It will show as (missing) until"))).await?;
            self.send_line(&format!("  {}", self.dim("the disk is put there."))).await?;
            self.send_line("").await?;
            self.send(&format!("  Set it anyway? {}: ", self.cyan("y/N"))).await?;
            self.flush().await?;
            let answer = self.get_line_input().await?.unwrap_or_default();
            if !answer.trim().eq_ignore_ascii_case("y") {
                return Ok(());
            }
        }
        let chosen = name.clone();
        tokio::task::spawn_blocking(move || {
            config::update_config_value("cpm_boot_image", &chosen);
        })
        .await
        .ok();
        if matches!(Self::boot_target_off_runtime().await, crate::cpm::boot::BootTarget::Withheld(_)) {
            self.send_line("").await?;
            self.send_line(&format!("  {}", self.amber("This disk is not known to boot here."))).await?;
            self.send_line(&format!("  {}", self.amber("It will be tried. ESC twice leaves."))).await?;
        }
        self.other_saved_notice(&format!("CP/M now runs {name}")).await?;
        Ok(())
    }

    /// Boot settings, reached from the CP/M screen → `B`.  The questions that
    /// only matter together: what the CP/M menu item runs, which machine a
    /// booted disk thinks it is running on, which byte its Backspace sends,
    /// which processor it runs on, and whether it may write to its disks.
    ///
    /// Its own screen because the CP/M settings screen is at exactly 22 rows,
    /// the same reason `E` opens that submenu and `L` opens the log one.  It had
    /// room to grow and has now used it: `W  Disk writes` arrived when the boot
    /// picker — the only place that used to ask — left the disks screen, and
    /// this screen is at its 22 again.  A new row needs one of these to go
    /// first, which `test_cpm_boot_screen_row_count` will say.
    pub(in crate::telnet) async fn cpm_boot_settings(&mut self) -> Result<(), std::io::Error> {
        loop {
            let cfg = config::get_config();
            // Warms `cpm_runs_row`'s lookup off the runtime -- see
            // `boot_target_off_runtime`.
            Self::boot_target_off_runtime().await;

            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow("CP/M BOOT SETTINGS"))).await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;

            let w = if self.terminal_type == TerminalType::Petscii { 26 } else { 60 };
            self.send_line(&format!(
                "  Runs:      {}",
                self.amber(&cpm_runs_row(&cfg.transfer_dir, &cfg.cpm_boot_image, w))
            ))
            .await?;
            self.send_line(&format!(
                "  Machine:   {}",
                self.amber(&truncate_to_width(
                    crate::cpm::console::machine_label(&cfg.cpm_boot_machine),
                    w
                ))
            ))
            .await?;
            self.send_line(&format!(
                "  Backspace: {}",
                self.amber(&truncate_to_width(
                    crate::cpm::boot::backspace_label(&cfg.cpm_boot_backspace),
                    w
                ))
            ))
            .await?;
            // The one line on this screen that is *not* only about a booted
            // disk: the CPU is underneath the emulator too.  Said in the note
            // below rather than left for the operator to discover.
            // **CPU and clock share a row, because this screen is pinned at 22
            // and a clock belongs to a processor.** The short CPU name rather
            // than `cpu_label`: that label's guidance ("runs most 8080 code") is
            // for choosing, and the choice menu still shows it -- a status row
            // wants the name and the number. `S` changes the speed; the CPU
            // keeps the key it had.
            self.send_line(&format!(
                "  CPU:       {}",
                self.amber(&truncate_to_width(
                    &format!(
                        "{}, {}",
                        crate::cpm::cpu::cpu_short(&cfg.cpm_cpu),
                        crate::cpm::speed::short_label(&cfg.cpm_boot_speed, &cfg.cpm_cpu)
                    ),
                    w
                ))
            ))
            .await?;
            self.send_line("").await?;
            // Said plainly, because a setting that does nothing in the current
            // configuration is worse than no setting: the machine is hardware
            // around a *booted* disk, and our emulator has no console to place.
            if cfg.cpm_boot_image.is_empty() {
                self.send_line(&format!("  {}", self.dim("The machine applies to a booted"))).await?;
                self.send_line(&format!("  {}", self.dim("disk, not to the emulator."))).await?;
            } else {
                self.send_line(&format!("  {}", self.dim("A disk that loads then goes quiet"))).await?;
                self.send_line(&format!("  {}", self.dim("wants a console that is not there."))).await?;
            }
            // Always said, both branches: the CPU is the exception on this
            // screen, and an operator who reads "applies to a booted disk"
            // two lines above would otherwise carry that over to it.
            //
            // One row now.  The second said "Run EGT8080 on the 8080", which
            // was a choice back when two terminals sat on drive A: and one of
            // them crashed that setting.  Since 0.9.2 there is one, built to
            // the 8080's instruction set, so there is nothing left to choose
            // and the row was telling an operator to do what they would do
            // anyway.  The screen was full at 22 and is now 21.
            self.send_line(&format!("  {}", self.dim("The CPU applies to both."))).await?;
            self.send_line("").await?;
            self.send_line(&format!("  {}  Choose what CP/M runs", self.cyan("R"))).await?;
            self.send_line(&format!("  {}  Cycle the machine", self.cyan("M"))).await?;
            // Two keys on one row, and this screen's row budget is why: it is
            // pinned at exactly 22 (`test_cpm_boot_screen_row_count`), so a new
            // setting shares a row or takes somebody's.  The ROM's *state* is
            // here rather than only on its own screen, because it changes what
            // a boot does; whether its file is actually present is said there
            // and on the boot banner, which is where it can be acted on.
            self.send_line(&format!(
                "  {}  Backspace key    {}  ROM: {}",
                self.cyan("B"),
                self.cyan("O"),
                self.amber(crate::cpm::rom::short_label(&cfg.cpm_boot_rom))
            ))
            .await?;
            // Two keys on one row, the same 22-row squeeze as the browser row
            // below: the CPU and its clock belong together, and the current
            // value of both is on the `CPU:` line above.
            self.send_line(&format!(
                "  {}  CPU (Z80/8080)   {}  Speed",
                self.cyan("C"),
                self.cyan("Z")
            ))
            .await?;
            // The row that took the boot picker's place.  Writes used to be a
            // question asked once per visit on a screen that no longer exists;
            // as a standing setting it is a stronger thing, so it shows its
            // state here rather than only in the file.
            self.send_line(&format!(
                "  {}  Disk writes: {}",
                self.cyan("W"),
                if cfg.cpm_boot_writable { self.amber("ALLOWED") } else { self.green("off") }
            ))
            .await?;
            // State and action on one row: this screen is at exactly 22 and a
            // separate status line for a boolean would cost a second.
            // **Two toggles on one row, because this screen is pinned at 22.**
            // Both are the browser acting as an input device, so they belong
            // together anyway -- and `test_cpm_boot_screen_row_count` asserts
            // the screen is exactly full, which means a new setting shares a
            // row or opens its own screen. At 39 columns with both off, it fits
            // the 40 a PETSCII C64 has.
            self.send_line(&format!(
                "  Browser:  {} typing: {}  {} stick: {}",
                self.cyan("S"),
                if cfg.cpm_screen_input { self.green("ON") } else { self.dim("off") },
                self.cyan("J"),
                if cfg.cpm_joystick { self.green("ON") } else { self.dim("off") }
            ))
            .await?;
            self.send_line("").await?;
            self.send_line(&format!("  {}", self.action_prompt("Q", "Back"))).await?;

            let prompt = format!("{}> ", self.cyan("gateway/config/cpm/boot"));
            self.send(&prompt).await?;
            self.flush().await?;

            let input = match self.get_menu_input(false).await? {
                Some(s) if !s.is_empty() => s,
                _ => return Ok(()),
            };
            match input.as_str() {
                "r" => {
                    // Cycle to the next thing CP/M can run: our emulator, then
                    // each image in turn.  A cycling key rather than a picker
                    // because that is how every other choice in config works,
                    // and because the list is usually two or three long.
                    //
                    // It is not.  An operator who has taken the sample disks
                    // has thirty-odd, and cycling meant pressing R up to
                    // thirty-four times, reading a one-line status after each,
                    // to reach the disk they wanted -- and one press too many
                    // meant going all the way round again.  A picker shows them
                    // at once, so this now opens a screen and comes back with
                    // the answer on the `Runs:` row at the top.
                    self.cpm_pick_what_runs().await?;
                }
                "m" => {
                    // `auto` first, then each machine -- the same order every UI
                    // shows, and the same order the web select is built in.
                    let mut keys = vec![crate::cpm::console::AUTO_MACHINE];
                    keys.extend(crate::cpm::console::MACHINE_CHOICES.iter().map(|c| c.key));
                    let idx = keys
                        .iter()
                        .position(|k| *k == cfg.cpm_boot_machine)
                        // An unrecognised value lands on `auto` next, which is
                        // both the safe answer and the one that clears it.
                        .unwrap_or(keys.len() - 1);
                    let next = keys[(idx + 1) % keys.len()].to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("cpm_boot_machine", &next);
                    })
                    .await
                    .ok();
                }
                "b" => {
                    // Two values, so cycling is the whole interaction.  Same key
                    // style as the two above rather than a y/n, because this
                    // screen is a list of cycled settings.
                    let choices = crate::cpm::boot::BACKSPACE_CHOICES;
                    let idx = choices
                        .iter()
                        .position(|(v, _)| *v == cfg.cpm_boot_backspace)
                        // An unrecognised value lands on the default next, which
                        // is also what `backspace_erases` is already honouring.
                        .unwrap_or(choices.len() - 1);
                    let next = choices[(idx + 1) % choices.len()].0.to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("cpm_boot_backspace", &next);
                    })
                    .await
                    .ok();
                }
                "o" => {
                    // A screen of its own rather than a cycling key, because
                    // choosing is only half of it: the file has to be *there*,
                    // and the operator needs to be told where and offered the
                    // download.  A one-key cycle could say none of that.
                    self.cpm_monitor_rom_settings().await?;
                }
                "z" => {
                    // The clock the guest is held to.  Cycled through the same
                    // list the web UI and the desktop offer, so the three
                    // surfaces cannot drift, and the current row found by what
                    // the setting means (`off` is the `unlimited` row).  A
                    // hand-edited number that is not in the list lands on the
                    // first choice next, which is `auto` -- the safe end, not
                    // `unlimited`.
                    let choices = crate::cpm::speed::SPEED_CHOICES;
                    let idx = crate::cpm::speed::choice_index(&cfg.cpm_boot_speed)
                        .map(|i| (i + 1) % choices.len())
                        .unwrap_or(0);
                    let next = choices[idx].0.to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("cpm_boot_speed", &next);
                    })
                    .await
                    .ok();
                }
                "c" => {
                    // Two processors, cycled like everything else here.  An
                    // unrecognised value lands on the Z80 next, which is what
                    // `is_8080` is already honouring and the setting that runs
                    // every disk here.
                    let choices = crate::cpm::cpu::CPU_CHOICES;
                    let idx = choices
                        .iter()
                        .position(|(v, _)| *v == cfg.cpm_cpu)
                        .unwrap_or(choices.len() - 1);
                    let next = choices[(idx + 1) % choices.len()].0.to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("cpm_cpu", &next);
                    })
                    .await
                    .ok();
                }
                "s" => {
                    // The web UI's screen page is always readable; this is
                    // whether it is also a keyboard.  Live, like the emulator
                    // toggle — the route reads the flag per keystroke, so this
                    // takes effect without a restart.
                    let v = (!cfg.cpm_screen_input).to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("cpm_screen_input", &v);
                    })
                    .await
                    .ok();
                }
                "j" => {
                    // The joystick board. Read when a boot *starts* rather than
                    // per keystroke, unlike `S` -- a board is attached to a
                    // machine at construction, so a session already running
                    // keeps the hardware it booted with.
                    let v = (!cfg.cpm_joystick).to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("cpm_joystick", &v);
                    })
                    .await
                    .ok();
                }
                "w" => {
                    // Read at the moment a boot starts, so this needs no
                    // restart -- but it applies to the *next* boot, not to a
                    // session already running its disk.
                    let v = (!cfg.cpm_boot_writable).to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("cpm_boot_writable", &v);
                    })
                    .await
                    .ok();
                }
                "q" => return Ok(()),
                _ => {
                    // Every key this screen handles, and it has been wrong
                    // before: `J` was added with the joystick and never listed,
                    // which is the whole reason a wrong-key message exists.
                    self.send_line(&format!(
                        "  {}",
                        self.red("Press R, M, B, O, C, Z, W, S, J, or Q.")
                    ))
                    .await?;
                    self.flush().await?;
                    tokio::time::sleep(std::time::Duration::from_millis(900)).await;
                }
            }
        }
    }

    /// The monitor ROM a booted disk's machine is given.
    ///
    /// Its own screen because the setting alone is not the whole answer: the
    /// file has to be in the ROMs folder, it is not shipped, and the operator
    /// needs to be told where it goes and offered the download.  That is three
    /// things a cycling key on the boot screen cannot say.
    pub(in crate::telnet) async fn cpm_monitor_rom_settings(
        &mut self,
    ) -> Result<(), std::io::Error> {
        loop {
            let cfg = config::get_config();
            let base = self.cpmmount_base();
            let key = cfg.cpm_boot_rom.clone();
            let file = crate::cpm::rom::file_for(&key);
            let absent = crate::cpm::rom::missing(&base, &key);

            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow("MONITOR ROM"))).await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;

            let w = if self.terminal_type == TerminalType::Petscii { 32 } else { 70 };
            let label = crate::cpm::rom::choice_for(&key)
                .map(|c| c.description)
                .unwrap_or("Off - no monitor ROM");
            self.send_line(&format!("  {}", self.amber(&truncate_to_width(label, w)))).await?;
            self.send_line("").await?;
            match file {
                Some(f) => {
                    // The folder, tail-first: a path row's answer is its end,
                    // and the head is the same constant three levels down.
                    self.send_line(&format!(
                        "  File: {}",
                        self.dim(&truncate_path_to_width(
                            &crate::cpm::rom::roms_dir(&base).join(f.file).display().to_string(),
                            w
                        ))
                    ))
                    .await?;
                    if absent {
                        self.send_line(&format!("  {}", self.red("It is not there yet."))).await?;
                        // Where it would come from, before the operator agrees to
                        // fetch it -- the same rule the sample-disk screen follows,
                        // and for the same reason: it is not ours.
                        self.send_line(&format!(
                            "  From: {}",
                            self.dim(&truncate_to_width(&f.source(), w))
                        ))
                        .await?;
                    } else {
                        self.send_line(&format!("  {}", self.green("It is there."))).await?;
                    }
                }
                None => {
                    self.send_line(&format!("  {}", self.dim("A booted disk gets the machine"))).await?;
                    self.send_line(&format!("  {}", self.dim("as it always was."))).await?;
                }
            }
            self.send_line("").await?;
            self.send_line(&format!("  {}", self.dim("Some disks print through a routine"))).await?;
            self.send_line(&format!("  {}", self.dim("that was never on the disk. They"))).await?;
            self.send_line(&format!("  {}", self.dim("boot into silence without it."))).await?;
            self.send_line(&format!("  {}", self.dim("Ignored by the CP/M emulator."))).await?;
            self.send_line("").await?;
            self.send_line(&format!("  {}  Cycle the ROM", self.cyan("C"))).await?;
            if file.is_some() {
                self.send_line(&format!(
                    "  {}  {}",
                    self.cyan("F"),
                    if absent { "Fetch the file" } else { "Fetch it (already here)" }
                ))
                .await?;
            }
            self.send_line("").await?;
            self.send_line(&format!("  {}", self.action_prompt("Q", "Back"))).await?;

            let prompt = format!("{}> ", self.cyan("gateway/config/cpm/rom"));
            self.send(&prompt).await?;
            self.flush().await?;

            let input = match self.get_menu_input(false).await? {
                Some(s) if !s.is_empty() => s,
                _ => return Ok(()),
            };
            match input.as_str() {
                "q" => return Ok(()),
                "c" => {
                    // Cycled in the catalogue's own order, the same order the
                    // web select and the desktop combo are built in.  A
                    // hand-edited value lands on the first choice next, which is
                    // `off` — the end that changes nothing.
                    let choices = crate::cpm::rom::ROM_CHOICES;
                    let idx = choices
                        .iter()
                        .position(|c| c.key == key)
                        .map(|i| (i + 1) % choices.len())
                        .unwrap_or(0);
                    let next = choices[idx].key.to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("cpm_boot_rom", &next);
                    })
                    .await
                    .ok();
                }
                "f" if file.is_some() => {
                    self.send_line("").await?;
                    self.send_line(&format!("  {}", self.dim("Fetching."))).await?;
                    self.flush().await?;
                    // Off the async runtime, exactly as the disk download is:
                    // blocking network and file I/O on the session's own task
                    // would stall every other session's timers with it.
                    let (dir, want) = (base.clone(), key.clone());
                    let result =
                        tokio::task::spawn_blocking(move || crate::cpm::rom::download(&dir, &want))
                            .await
                            .map_err(std::io::Error::other)?;
                    let w = if self.terminal_type == TerminalType::Petscii { 34 } else { 70 };
                    match result {
                        Ok(note) => {
                            self.send_line(&format!(
                                "  {}",
                                self.green(&truncate_to_width(&note, w))
                            ))
                            .await?
                        }
                        Err(why) => {
                            self.send_line(&format!("  {}", self.red(&truncate_to_width(&why, w))))
                                .await?
                        }
                    }
                    self.send_line("").await?;
                    self.send("  Press any key to continue.").await?;
                    self.flush().await?;
                    self.wait_for_key().await?;
                }
                _ => {
                    self.send_line(&format!("  {}", self.red("Press C, F, or Q."))).await?;
                    self.flush().await?;
                    tokio::time::sleep(std::time::Duration::from_millis(900)).await;
                }
            }
        }
    }

    /// The problems an operator can fix, and the offer to fix them.
    ///
    /// Reached from the Configuration menu's `X`, which is drawn only while
    /// [`crate::resolve::any`] is true. Each problem is shown with what it means
    /// before the remedy is offered -- for a changed host key that includes
    /// saying it is what a man-in-the-middle looks like, because the operator is
    /// about to discard the evidence.
    pub(in crate::telnet) async fn resolve_errors(&mut self) -> Result<(), std::io::Error> {
        loop {
            let problems = crate::resolve::list();
            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow("RESOLVE ERRORS"))).await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;

            if problems.is_empty() {
                // Reachable: another surface may have fixed it, or the slave
                // reconnected while this screen was open.
                self.send_line(&format!("  {}", self.green("Nothing to resolve."))).await?;
                self.send_line("").await?;
                self.send("  Press any key to continue.").await?;
                self.flush().await?;
                self.wait_for_key().await?;
                return Ok(());
            }

            for (i, p) in problems.iter().enumerate() {
                self.send_line(&format!(
                    "  {} {}",
                    self.cyan(&format!("[{}]", i + 1)),
                    self.red(&p.title())
                ))
                .await?;
            }
            self.send_line("").await?;
            self.send_line(&format!("  {}", self.dim("Pick a number to see what it means"))).await?;
            self.send_line(&format!("  {}", self.dim("and how to fix it."))).await?;
            self.send_line("").await?;
            self.send_line(&format!("  {}", self.action_prompt("Q", "Back"))).await?;

            let prompt = format!("{}> ", self.cyan("gateway/config/resolve"));
            self.send(&prompt).await?;
            self.flush().await?;

            let input = match self.get_menu_input(false).await? {
                Some(s) if !s.is_empty() => s,
                _ => return Ok(()),
            };
            if input == "q" {
                return Ok(());
            }
            let Some(pick) = input.parse::<usize>().ok().filter(|n| *n >= 1 && *n <= problems.len())
            else {
                continue;
            };
            let problem = problems[pick - 1].clone();

            // What it means, then the offer -- in that order, and the offer
            // defaults to No.
            self.clear_screen().await?;
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow(&problem.title()))).await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;
            for line in problem.explain() {
                if line.is_empty() {
                    self.send_line("").await?;
                } else {
                    self.send_line(&format!("  {}", self.dim(&line))).await?;
                }
            }
            self.send_line("").await?;
            let w = if self.terminal_type == TerminalType::Petscii { 36 } else { 74 };
            self.send_line(&format!(
                "  {}",
                self.amber(&truncate_to_width(&problem.action(), w))
            ))
            .await?;
            self.send_line("").await?;
            self.send(&format!("  Do it? {}: ", self.cyan("y/N"))).await?;
            self.flush().await?;
            let answer = self.get_line_input().await?.unwrap_or_default();
            if !answer.trim().eq_ignore_ascii_case("y") {
                continue;
            }

            let id = problem.id();
            let outcome = tokio::task::spawn_blocking(move || crate::resolve::resolve(&id))
                .await
                .map_err(std::io::Error::other)?;
            self.send_line("").await?;
            match outcome {
                Ok(note) => {
                    for line in crate::aichat::wrap_line(&note, w) {
                        self.send_line(&format!("  {}", self.green(&line))).await?;
                    }
                }
                Err(why) => {
                    for line in crate::aichat::wrap_line(&why, w) {
                        self.send_line(&format!("  {}", self.red(&line))).await?;
                    }
                }
            }
            self.send_line("").await?;
            self.send("  Press any key to continue.").await?;
            self.flush().await?;
            self.wait_for_key().await?;
        }
    }

    // ─── SECURITY SETTINGS ───────────────────────────────────

    pub(in crate::telnet) async fn security_settings(&mut self) -> Result<(), std::io::Error> {
        loop {
            let cfg = config::get_config();

            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow("SECURITY")))
                .await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;

            let login_status = if cfg.security_enabled {
                self.green("ENABLED")
            } else {
                self.red("Disabled")
            };
            self.send_line(&format!("  Require login: {}", login_status))
                .await?;
            // The gateway-address rule sits with Require login because both
            // decide who may connect at all, and an operator reading this
            // screen after being refused needs to see it here rather than
            // hunting through the network panel.
            let gw_status = if cfg.disable_gateway_connections {
                self.red("BLOCKED")
            } else {
                self.green("Allowed")
            };
            let router = crate::router::describe();
            let router = if router.chars().count() > 21 {
                // Keep the line inside the 40-column PETSCII budget: an IPv6
                // router (or a multi-homed host's two) is longer than the row.
                format!("{}...", router.chars().take(18).collect::<String>())
            } else {
                router
            };
            self.send_line(&format!(
                "  Router ({}): {}",
                self.amber(&router),
                gw_status
            ))
            .await?;
            self.send_line("").await?;

            // What is left of the row after "  Username: ".
            let value_room = if self.terminal_type == TerminalType::Petscii { 27 } else { 66 };
            // One credential pair now covers telnet, SSH, and the web
            // UI; the earlier per-protocol user/pass lines collapsed
            // into a single Username / Password display.
            self.send_line(&format!(
                "  Username: {}",
                self.amber(&crate::webbrowser::truncate_to_width(&cfg.username, value_room))
            ))
            .await?;
            self.send_line(&format!(
                "  Password: {}",
                self.dim("(hidden)")
            ))
            .await?;
            self.send_line("").await?;

            self.send_line(&format!(
                "  {}  Toggle require login",
                self.cyan("L")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Toggle blocking the router",
                self.cyan("G")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Set username",
                self.cyan("U")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Set password",
                self.cyan("P")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Restart server",
                self.cyan("R")
            ))
            .await?;
            self.send_line("").await?;
            self.send_line(&format!(
                "  {}  {}",
                self.action_prompt("Q", "Back"),
                self.action_prompt("H", "Help")
            ))
            .await?;

            let prompt = format!("{}> ", self.cyan("gateway/config/security"));
            self.send(&prompt).await?;
            self.flush().await?;

            let input = match self.get_menu_input(false).await? {
                Some(s) if !s.is_empty() => s,
                _ => return Ok(()),
            };

            match input.as_str() {
                "g" => {
                    // Applies to the next inbound connection with no restart:
                    // the listeners read this flag per accept, exactly as they
                    // do `security_enabled` and `disable_ip_safety`.
                    let new_val = if cfg.disable_gateway_connections { "false" } else { "true" };
                    let v = new_val.to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("disable_gateway_connections", &v);
                    })
                    .await
                    .ok();
                }
                "l" => {
                    let new_val = if cfg.security_enabled { "false" } else { "true" };
                    let v = new_val.to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("security_enabled", &v);
                    })
                    .await
                    .ok();
                    self.config_next_connection_notice().await?;
                }
                "u" => {
                    self.security_set_field("Username", "username", &cfg.username, false).await?;
                }
                "p" => {
                    self.security_set_field("Password", "password", &cfg.password, true).await?;
                }
                "r" => {
                    self.config_restart_server().await?;
                }
                "h" => {
                    self.security_show_help().await?;
                }
                "q" => return Ok(()),
                _ => {
                    self.show_error("Press L, G, U, P, R, H, or Q.").await?;
                }
            }
        }
    }

    /// Prompt for one security field.
    ///
    /// `masked` hides the current value and reads the new one with echo
    /// suppressed.  Named to match `webserver::textfield` and
    /// `gui::singleline_with_menu`, so the three config surfaces use one word
    /// for one idea -- a vocabulary that splits across surfaces has been the
    /// defect here before.
    pub(in crate::telnet) async fn security_set_field(
        &mut self,
        label: &str,
        key: &str,
        current: &str,
        masked: bool,
    ) -> Result<(), std::io::Error> {
        self.send_line("").await?;
        if masked {
            self.send_line(&format!(
                "  Current {}: {}",
                label.to_lowercase(),
                self.dim("(hidden)")
            ))
            .await?;
        } else {
            self.send_line(&format!(
                "  Current {}: {}",
                label.to_lowercase(),
                self.amber(current)
            ))
            .await?;
        }
        self.send(&format!("  New {}: ", label.to_lowercase())).await?;
        self.flush().await?;

        let input = if masked {
            self.get_password_input().await?
        } else {
            self.get_line_input().await?
        };

        // The letters typed (`typed_text`), as the web page and the GUI set
        // them; login tries the form an older one was stored in too
        // (`credential_forms`).
        let input = match input {
            Some(s) if !s.is_empty() => self.typed_text(&s),
            _ => return Ok(()),
        };
        if key == "username"
            && let Some(why) = crate::credential::username_problem(&input)
        {
            self.show_error(why).await?;
            return Ok(());
        }

        let k = key.to_string();
        let v = input;
        tokio::task::spawn_blocking(move || {
            let v = crate::credential::typed_config_value(&k, v);
            config::update_config_value(&k, &v);
        })
        .await
        .ok();
        self.credential_saved_notice().await?;
        Ok(())
    }

    /// What the screen says after the username or password is changed.
    ///
    /// **Not [`Self::config_restart_notice`], which is what this printed and which
    /// was untrue.** All three surfaces read the credential fresh on the way
    /// in -- the web per request (`is_authorized`), telnet per session, and
    /// SSH per connection (`new_client` calls `get_config`) -- so a new
    /// password is live for the next login with nothing restarted. Measured
    /// on the master at 192.168.1.178: changed it, restarted nothing, and the
    /// SSH server accepted the new password and refused the old one on the
    /// very next connection.
    ///
    /// The second half is the part worth saying: an already-authenticated
    /// session keeps the credential it came in with, deliberately, so that a
    /// config save cannot throw out the operator who is making it.
    pub(in crate::telnet) fn credential_saved_lines() -> &'static [&'static str] {
        &[
            "Saved. New logins use it at once.",
            "Sessions already open keep the",
            "one they signed in with.",
        ]
    }

    pub(in crate::telnet) async fn credential_saved_notice(
        &mut self,
    ) -> Result<(), std::io::Error> {
        self.send_line("").await?;
        for line in Self::credential_saved_lines() {
            self.send_line(&format!("  {}", self.green(line))).await?;
        }
        self.send_line("").await?;
        self.send("  Press any key to continue.").await?;
        self.flush().await?;
        self.wait_for_key().await?;
        Ok(())
    }

    pub(in crate::telnet) async fn security_show_help(&mut self) -> Result<(), std::io::Error> {
        let lines = Self::security_help_lines(self.terminal_type == TerminalType::Petscii);
        self.show_help_page("SECURITY HELP", lines).await
    }

    /// Login-security settings help, split by terminal width.  Associated fn so a
    /// unit test asserts the REAL lines fit 40 cols (see `punter_help_lines`).
    pub(in crate::telnet) fn security_help_lines(petscii: bool) -> &'static [&'static str] {
        if petscii {
            &[
                "  Configure login security.",
                "",
                "  Menu items:",
                "  G  Allow or block the router",
                "  L  Toggle login requirement",
                "  U  Set the login username",
                "  P  Set the login password",
                "  R  Restart the server",
                "",
                "  Credentials:",
                "  One username/password covers",
                "  telnet, SSH, FTP and the web UI.",
                "  The password is stored as a",
                "  PBKDF2 hash - it cannot be read",
                "  back out of egateway.conf.",
                "",
                "  When security is OFF:",
                "  Only private-range IPs can",
                "  connect (RFC 1918, loopback,",
                "  link-local, IPv6 unique-local).",
                "  Public IPs are refused, and so",
                "  is this network's router when G",
                "  blocks it.",
                "",
                "  When security is ON:",
                "  Any IP may connect, but must",
                "  authenticate. 3 failed logins",
                "  from the same IP triggers a",
                "  5-minute lockout for that IP.",
                "",
                "  Telnet transmits credentials",
                "  in cleartext. Use SSH for any",
                "  non-local access.",
                "",
                "  Changes apply from the next",
                "  connection; no restart needed.",
            ]
        } else {
            &[
                "  Configure login security.",
                "",
                "  Menu items:",
                "  G  Allow or block this network's router",
                "  L  Toggle whether a login is required",
                "  U  Set the login username",
                "  P  Set the login password",
                "  R  Restart the server",
                "",
                "  Credentials:",
                "  One username/password pair covers telnet,",
                "  SSH, FTP and the web configuration UI.  The",
                "  password is stored as a PBKDF2 hash, so it",
                "  cannot be read back out of egateway.conf.",
                "",
                "  When security is OFF (default):",
                "  Only private-range IPs are allowed to",
                "  connect (RFC 1918 10/172.16/192.168,",
                "  loopback 127.0.0.0/8, link-local",
                "  169.254.0.0/16, IPv6 ::1, fe80::/10,",
                "  and fd00::/8). Public IPs get a refusal",
                "  message, and so does this network's router",
                "  when G blocks it, to guard against",
                "  accidental router exposure.",
                "",
                "  When security is ON:",
                "  Any IP may connect but must authenticate.",
                "  After 3 failed login attempts from the",
                "  same IP, that address is locked out for",
                "  5 minutes. Credentials are compared in",
                "  constant time to resist timing attacks.",
                "",
                "  Telnet transmits every byte (including",
                "  the password) in cleartext. For any",
                "  non-local access, use the SSH interface",
                "  instead (Configuration > Server > S).",
                "",
                "  Changes apply from the next connection;",
                "  no restart is needed.",
            ]
        }
    }

    // ─── SERVER CONFIGURATION ───────────────────────────────

    /// The port-check marker for one listener: `*`, or nothing.
    ///
    /// **A star on every terminal, not the word where it happens to fit.** The
    /// status rows run to about 29 columns before the marker, so
    /// `(firewalled)` fits an 80-column terminal and overruns a C64 by two —
    /// and a screen that says `(firewalled)` on one row and `*` on another,
    /// depending on who is connected, is two screens. One character fits
    /// everywhere and the legend below explains it once.
    ///
    /// Only a blocked port is marked. A pass is not evidence — see
    /// [`crate::portcheck`] — so there is no counterpart marker for a port that
    /// answered.
    fn port_check_mark(&self, listener: &str) -> &'static str {
        match crate::portcheck::result_of(listener) {
            Some((_, reach)) if reach.is_blocked() => " *",
            _ => "",
        }
    }

    pub(in crate::telnet) async fn server_configuration(&mut self) -> Result<(), std::io::Error> {
        loop {
            let cfg = config::get_config();

            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow("SERVER CONFIGURATION")))
                .await?;
            self.send_line(&sep).await?;

            let telnet_status = if cfg.telnet_enabled {
                self.green("ENABLED")
            } else {
                self.red("Disabled")
            };
            self.send_line(&format!(
                "  Telnet: {} (port {}){}",
                telnet_status, cfg.telnet_port, self.port_check_mark("telnet")
            ))
            .await?;
            let ssh_status = if cfg.ssh_enabled {
                self.green("ENABLED")
            } else {
                self.red("Disabled")
            };
            self.send_line(&format!(
                "  SSH:    {} (port {}){}",
                ssh_status, cfg.ssh_port, self.port_check_mark("SSH")
            ))
            .await?;
            let kermit_status = if cfg.kermit_server_enabled {
                self.green("ENABLED")
            } else {
                self.red("Disabled")
            };
            self.send_line(&format!(
                "  Kermit: {} (port {}){}",
                kermit_status, cfg.kermit_server_port, self.port_check_mark("Kermit")
            ))
            .await?;
            let web_status = if cfg.web_enabled {
                self.green("ENABLED")
            } else {
                self.red("Disabled")
            };
            self.send_line(&format!(
                "  Web:    {} (port {}){}",
                web_status, cfg.web_port, self.port_check_mark("web")
            ))
            .await?;
            let ftp_status = if cfg.ftp_enabled {
                self.green("ENABLED")
            } else {
                self.red("Disabled")
            };
            self.send_line(&format!(
                "  FTP:    {} (port {}){}",
                ftp_status, cfg.ftp_port, self.port_check_mark("FTP")
            ))
            .await?;
            let ip_safety_status = if cfg.disable_ip_safety {
                self.red("DISABLED")
            } else {
                self.green("Enabled")
            };
            self.send_line(&format!(
                "  IP safety: {}",
                ip_safety_status
            ))
            .await?;
            self.send_line("").await?;

            // (The "Server addresses:" banner now lives at the top of the
            // CONFIGURATION menu — see render_server_address_block / §4.7.)

            self.send_line(&format!(
                "  {}  Toggle telnet   {}  Set telnet port",
                self.cyan("T"),
                self.cyan("P")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Toggle SSH      {}  Set SSH port",
                self.cyan("S"),
                self.cyan("O")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Toggle Kermit   {}  Set Kermit port",
                self.cyan("K"),
                self.cyan("J")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Toggle Web      {}  Set Web port",
                self.cyan("W"),
                self.cyan("B")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Toggle FTP      {}  Set FTP port",
                self.cyan("X"),
                self.cyan("Y")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  IP safety       {}  Restart server",
                self.cyan("I"),
                self.cyan("R")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Session cap     {}  Idle timeout",
                self.cyan("C"),
                self.cyan("D")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Master/Slave    {}  Test ports",
                self.cyan("M"),
                self.cyan("F")
            ))
            .await?;
            // Per-IP connection rate.  One key for two values because this
            // screen is at its 22-row PETSCII budget and the pair is one
            // decision -- "how many, how often" -- not two.
            self.send_line(&format!(
                "  {}  Conn rate: {}",
                self.cyan("L"),
                if cfg.conn_rate_max == 0 {
                    self.green("off")
                } else {
                    self.amber(&format!(
                        "{}/{}s",
                        cfg.conn_rate_max, cfg.conn_rate_window_secs
                    ))
                }
            ))
            .await?;
            // **Always shown, not only when a star was drawn.**  The star means
            // "we tested this port and nothing answered"; the line means "ports
            // may need opening on a firewall", which is true whether or not the
            // check caught anything -- and the check cannot catch everything.
            // It sees nothing past this machine, and on Windows and macOS a
            // connection to our own address skips the firewall altogether, so
            // silence from the check is not an all-clear.  An operator whose
            // friend cannot reach them needs this line most in exactly the case
            // where no star appears.
            self.send_line(&format!(
                "  {}",
                self.dim("* open ports on firewall")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  {}",
                self.action_prompt("Q", "Back"),
                self.action_prompt("H", "Help")
            ))
            .await?;

            let prompt = format!("{}> ", self.cyan("gateway/config/server"));
            self.send(&prompt).await?;
            self.flush().await?;

            let input = match self.get_menu_input(false).await? {
                Some(s) if !s.is_empty() => s,
                _ => return Ok(()),
            };

            match input.as_str() {
                "f" => {
                    // Off the async runtime: each probe is a real connection
                    // with a timeout, and four of them would stall every other
                    // session's timers.
                    self.send_line("").await?;
                    self.send_line(&format!("  {}", self.dim("Testing. This takes a moment."))).await?;
                    self.flush().await?;
                    // The cycle is taken before the hand-off: a restart that
                    // lands mid-probe must not have this check's answers.
                    let cycle = crate::portcheck::cycle();
                    // A join error is "nothing tested", never an all-clear.
                    let found = tokio::task::spawn_blocking(move || {
                        crate::portcheck::run_check_for_cycle(cycle)
                    })
                    .await
                    .unwrap_or_default();
                    let blocked = found.blocked;
                    self.send_line("").await?;
                    if found.all_answered() {
                        // Not "all ports are open": a self-connection skips the
                        // firewall on Windows and macOS, so a pass proves
                        // nothing there.
                        self.send_line(&format!(
                            "  {}",
                            self.green("Every bound port answered here.")
                        ))
                        .await?;
                        self.send_line(&format!(
                            "  {}",
                            self.dim("A router that is not forwarding")
                        ))
                        .await?;
                        self.send_line(&format!(
                            "  {}",
                            self.dim("a port still looks fine from here.")
                        ))
                        .await?;
                    } else if blocked > 0 {
                        self.send_line(&format!(
                            "  {}",
                            self.red(&format!("{blocked} bound port(s) did not answer."))
                        ))
                        .await?;
                        self.send_line(&format!(
                            "  {}",
                            self.dim("They are marked on the screen.")
                        ))
                        .await?;
                    } else {
                        // "N bound ports could not be tested" is 34 columns at
                        // most, inside a C64's 39 with the indent.
                        self.send_line(&format!(
                            "  {}",
                            self.amber(&{
                                // A sentence on its own line: capitalised.
                                let mut line = format!("{}.", found.untested_phrase());
                                line[..1].make_ascii_uppercase();
                                line
                            })
                        ))
                        .await?;
                        if found.untested > 0 {
                            self.send_line(&format!("  {}", self.dim("The log says why.")))
                                .await?;
                        }
                    }
                    self.send_line("").await?;
                    self.send("  Press any key to continue.").await?;
                    self.flush().await?;
                    let _ = self.wait_for_key().await;
                }
                "t" => {
                    let new_val = if cfg.telnet_enabled { "false" } else { "true" };
                    let v = new_val.to_string();
                    if let Some(clash) = self.config_save_listener("telnet_enabled", &v).await? {
                        self.config_show_port_clash("telnet_enabled", clash).await?;
                        continue;
                    }
                    self.config_restart_notice().await?;
                }
                "p" => {
                    self.config_set_port("Telnet", "telnet_port", cfg.telnet_port).await?;
                }
                "s" => {
                    let new_val = if cfg.ssh_enabled { "false" } else { "true" };
                    let v = new_val.to_string();
                    if let Some(clash) = self.config_save_listener("ssh_enabled", &v).await? {
                        self.config_show_port_clash("ssh_enabled", clash).await?;
                        continue;
                    }
                    self.config_restart_notice().await?;
                }
                "o" => {
                    self.config_set_port("SSH", "ssh_port", cfg.ssh_port).await?;
                }
                "k" => {
                    self.kermit_server_toggle(cfg.kermit_server_enabled).await?;
                }
                "j" => {
                    self.config_set_port(
                        "Kermit server",
                        "kermit_server_port",
                        cfg.kermit_server_port,
                    )
                    .await?;
                }
                "w" => {
                    let new_val = if cfg.web_enabled { "false" } else { "true" };
                    let v = new_val.to_string();
                    if let Some(clash) = self.config_save_listener("web_enabled", &v).await? {
                        self.config_show_port_clash("web_enabled", clash).await?;
                        continue;
                    }
                    self.config_restart_notice().await?;
                }
                "b" => {
                    self.config_set_port("Web", "web_port", cfg.web_port).await?;
                }
                "x" => {
                    let v = if cfg.ftp_enabled { "false" } else { "true" }.to_string();
                    if let Some(clash) = self.config_save_listener("ftp_enabled", &v).await? {
                        self.config_show_port_clash("ftp_enabled", clash).await?;
                        continue;
                    }
                    self.config_restart_notice().await?;
                }
                "y" => {
                    // Both halves of "where FTP listens", as L asks both halves
                    // of the rate: the control port, then the passive range.
                    // One key because the screen is at its 22-row budget.
                    self.config_set_port("FTP", "ftp_port", cfg.ftp_port).await?;
                    let live = config::get_config();
                    self.ftp_passive_ports_prompt(&live.ftp_passive_ports).await?;
                }
                "i" => {
                    self.disable_ip_safety_toggle(cfg.disable_ip_safety).await?;
                }
                "c" => {
                    self.config_set_count(
                        "session cap",
                        "max_sessions",
                        cfg.max_sessions as u64,
                        1,
                        "New session cap (1 or more)",
                    )
                    .await?;
                }
                "l" => {
                    // Both halves in sequence: the limit is meaningless
                    // without its window, and an operator who sets one and
                    // not the other has not finished the thought.
                    self.config_set_count(
                        "connection rate limit",
                        "conn_rate_max",
                        cfg.conn_rate_max as u64,
                        0,
                        "Max connections per IP (0 = no limit)",
                    )
                    .await?;
                    // Re-read: the call above saved, so `cfg` is now stale.
                    let live = config::get_config();
                    if live.conn_rate_max > 0 {
                        self.config_set_count(
                            "rate window",
                            "conn_rate_window_secs",
                            live.conn_rate_window_secs,
                            1,
                            "Window in seconds (1 or more)",
                        )
                        .await?;
                    }
                }
                "d" => {
                    self.config_set_count(
                        "idle timeout",
                        "idle_timeout_secs",
                        cfg.idle_timeout_secs,
                        0,
                        "New idle timeout in seconds (0 = off)",
                    )
                    .await?;
                }
                "m" => {
                    self.master_slave_config().await?;
                }
                "r" => {
                    self.config_restart_server().await?;
                }
                "h" => {
                    self.config_show_help().await?;
                }
                "q" => return Ok(()),
                _ => {
                    // Keep this short — show_error indents by 2 chars
                    // and PETSCII tops out at 40 cols.  The expanded
                    // "Press T, P, S, O, ..." form blew the limit once
                    // W and B were added, so we now point to the menu.
                    self.show_error("Press a letter from the menu.").await?;
                }
            }
        }
    }

    // ─── MASTER / SLAVE (relay) sub-screen ───────────────────

    /// Master/Slave serial-extender settings (§4.7).  Its own fresh
    /// 22-row budget.  Shows the role and the relevant master/slave
    /// fields, and lets the operator change them.  Only a **role** change
    /// waits for a restart (the slave client is started at boot from
    /// `gateway_role`; measured on a live pair 2026-12-03), so only `R`
    /// shows the restart notice.  Accept relays and Kermit-to-slaves are read
    /// per relay channel, and a relaying slave re-registers when its master's
    /// host, port or user changes -- those say so instead.
    pub(in crate::telnet) async fn master_slave_config(&mut self) -> Result<(), std::io::Error> {
        loop {
            let cfg = config::get_config();

            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow("MASTER / SLAVE")))
                .await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;

            let role_disp = match cfg.gateway_role.as_str() {
                "master" => self.green("MASTER"),
                "slave" => self.cyan("SLAVE"),
                _ => self.dim("STANDALONE"),
            };
            self.send_line(&format!("  Role: {}", role_disp)).await?;

            let is_master = cfg.gateway_role == "master";
            let is_slave = cfg.gateway_role == "slave";

            // Accept-relays applies to a MASTER only; grey it out in the other
            // roles so the operator isn't led to toggle a field that is inert.
            if is_master {
                // The relay listens on the SSH port, so accept-relays is inert
                // while the SSH server is off — no slave can reach it.  The
                // qualifier rides on this same row rather than taking one of its
                // own: this screen sits at 21 of its 22 PETSCII rows (see
                // `test_the_settings_screens_fit_a_c64_drawn`), and attaching the caveat to
                // the field it applies to reads better than a separate line.
                let accept_disp = if !cfg.master_accept_relays {
                    self.red("Disabled")
                } else if cfg.relays_blocked_by_ssh_off() {
                    format!("{} {}", self.green("ENABLED"), self.red("(SSH off!)"))
                } else {
                    self.green("ENABLED")
                };
                self.send_line(&format!("  Accept relays: {}", accept_disp))
                    .await?;
                // Serving Kermit to a slave's wire is a second, narrower
                // master gate: it hands that wire unauthenticated access to
                // this machine's transfer directory.
                let kermit_disp = if cfg.allow_relay_kermit {
                    self.green("ENABLED")
                } else {
                    self.red("Disabled")
                };
                self.send_line(&format!("  Kermit to slaves: {}", kermit_disp))
                    .await?;
            } else {
                self.send_line(&format!(
                    "  {}",
                    self.dim("Accept relays: (master only)")
                ))
                .await?;
                // The `K` item is offered in every role (it answers with
                // "Master role only."), so say so here too rather than leaving
                // one of the two master-only toggles unexplained.
                self.send_line(&format!(
                    "  {}",
                    self.dim("Kermit to slaves: (master only)")
                ))
                .await?;
            }

            // Master host/user/pass point this gateway at its master, so they
            // apply to a SLAVE only; grey them out in the other roles.
            if is_slave {
                // What is left of the row after "  Master: ".
                let value_room = if self.terminal_type == TerminalType::Petscii { 29 } else { 68 };
                let host_disp = if cfg.slave_master_host.is_empty() {
                    self.dim("(not set)")
                } else {
                    let port = format!(":{}", cfg.slave_master_port);
                    let host = crate::webbrowser::truncate_to_width(&cfg.slave_master_host, value_room - port.len());
                    self.amber(&format!("{host}{port}"))
                };
                self.send_line(&format!("  Master: {}", host_disp)).await?;
                let user_disp = if cfg.slave_master_username.is_empty() {
                    self.dim("(not set)")
                } else {
                    self.amber(&crate::webbrowser::truncate_to_width(&cfg.slave_master_username, value_room))
                };
                self.send_line(&format!("  User:   {}", user_disp)).await?;
                // **An empty password is the goal, not a fault.**  A slave
                // that has enrolled its key has nothing stored here, and
                // rendering that as a dim `(not set)` showed the state the
                // feature exists to reach in the same colours as a slave with
                // no way in at all.  `relay::master_password_state` is the one
                // answer all three surfaces render.
                let pass_state = crate::relay::master_password_state(
                    &cfg.slave_master_password,
                );
                let pass_disp = match pass_state {
                    crate::relay::MasterPasswordState::UsingKey
                    | crate::relay::MasterPasswordState::Stored => {
                        self.green(pass_state.label())
                    }
                    crate::relay::MasterPasswordState::Entered => {
                        self.amber(pass_state.label())
                    }
                    crate::relay::MasterPasswordState::Missing => {
                        self.dim(pass_state.label())
                    }
                };
                self.send_line(&format!("  Pass:   {}", pass_disp)).await?;
            } else {
                self.send_line(&format!(
                    "  {}",
                    self.dim("Master/User/Pass: (slave only)")
                ))
                .await?;
            }
            self.send_line("").await?;

            // Live relay status (§9 #10), read-only.  A master lists the
            // remote console ports slaves have registered right now; a slave
            // shows each console port's link state to the master — so an
            // operator can confirm connectivity without grepping logs.  The
            // Serial Gateway picker remains where a master user actually
            // bridges to a remote port; this is a compact summary (capped to
            // keep the screen inside the 22-row PETSCII budget).
            match cfg.gateway_role.as_str() {
                "master" => {
                    let ports = crate::relay::list_remote_ports();
                    self.send_line(&format!(
                        "  {} ({})",
                        self.dim("Registered remote ports:"),
                        ports.len()
                    ))
                    .await?;
                    const RELAY_STATUS_CAP: usize = 3;
                    for port in ports.iter().take(RELAY_STATUS_CAP) {
                        // The mode here too: this block answers "what can the
                        // master reach?", and a list of addresses does not.
                        let mode = port.mode_label().map(|m| format!(" - {m}")).unwrap_or_default();
                        self.send_line(&format!(
                            "    {}@{}{}",
                            self.amber(&port.label),
                            port.ip,
                            self.dim(&mode)
                        ))
                        .await?;
                    }
                    if ports.len() > RELAY_STATUS_CAP {
                        self.send_line(&format!(
                            "    {}",
                            self.dim(&format!("+{} more", ports.len() - RELAY_STATUS_CAP))
                        ))
                        .await?;
                    }
                    self.send_line("").await?;
                }
                "slave" => {
                    for id in [
                        crate::config::SerialPortId::A,
                        crate::config::SerialPortId::B,
                    ] {
                        let p = cfg.port(id);
                        // **Not console mode only.**  A modem-mode port
                        // registers with the master exactly as a console one
                        // does -- it is how a dialled-in device reaches the
                        // master -- and this screen used to skip it, so the one
                        // screen built to answer "is the slave connected?" was
                        // silent about the only port an operator had enabled.
                        // Reported from a live pair whose Port B was registered
                        // and bridging the whole time.
                        if p.enabled && (p.mode == "console" || p.mode == "modem") {
                            let st = crate::relay::slave_link_state(id.index());
                            self.send_line(&format!(
                                "  Link {}: {}",
                                id.label(),
                                self.amber(st.label())
                            ))
                            .await?;
                        }
                    }
                    self.send_line("").await?;
                }
                _ => {}
            }

            self.send_line(&format!(
                "  {}  Cycle role       {}  Accept relays",
                self.cyan("R"),
                self.cyan("A")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Kermit to slaves",
                self.cyan("K")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Master host      {}  Master port",
                self.cyan("M"),
                self.cyan("P")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Master user      {}  Master pass",
                self.cyan("U"),
                self.cyan("W")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  {}",
                self.action_prompt("Q", "Back"),
                self.action_prompt("H", "Help")
            ))
            .await?;

            let prompt = format!("{}> ", self.cyan("gateway/config/relay"));
            self.send(&prompt).await?;
            self.flush().await?;

            let input = match self.get_menu_input(false).await? {
                Some(s) if !s.is_empty() => s,
                _ => return Ok(()),
            };

            match input.as_str() {
                "r" => {
                    let next = match cfg.gateway_role.as_str() {
                        "standalone" => "master",
                        "master" => "slave",
                        _ => "standalone",
                    };
                    let became_master = next == "master";
                    let v = next.to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("gateway_role", &v);
                        // A master with relays off can't accept slaves, so
                        // default the accept-relays gate ON when entering
                        // master (the operator can still turn it off with A).
                        if became_master {
                            config::update_config_value("master_accept_relays", "true");
                        }
                    })
                    .await
                    .ok();
                    // The relay listens on the SSH port, so a master needs the
                    // SSH server enabled. Warn if it's off — never toggle it.
                    if became_master && !config::get_config().ssh_enabled {
                        self.relay_ssh_needed_notice().await?;
                    }
                    self.config_restart_notice().await?;
                }
                "k" => {
                    if cfg.gateway_role != "master" {
                        self.relay_field_not_applicable(
                            "Kermit to slaves: Master role only.",
                        )
                        .await?;
                    } else {
                        let v = (!cfg.allow_relay_kermit).to_string();
                        tokio::task::spawn_blocking(move || {
                            config::update_config_value("allow_relay_kermit", &v);
                        })
                        .await
                        .ok();
                        // Live: the master reads it for every new relay
                        // channel (ssh.rs), so no restart.
                        self.other_saved_notice(Self::RELAY_MASTER_LIVE).await?;
                    }
                }
                "a" => {
                    if cfg.gateway_role != "master" {
                        self.relay_field_not_applicable(
                            "Accept relays: Master role only.",
                        )
                        .await?;
                    } else {
                        let v = (!cfg.master_accept_relays).to_string();
                        tokio::task::spawn_blocking(move || {
                            config::update_config_value("master_accept_relays", &v);
                        })
                        .await
                        .ok();
                        // Live: the master reads it for every new relay
                        // channel (ssh.rs), so no restart.
                        self.other_saved_notice(Self::RELAY_MASTER_LIVE).await?;
                    }
                }
                "m" => {
                    if cfg.gateway_role != "slave" {
                        self.relay_field_not_applicable(
                            "Master settings: Slave role only.",
                        )
                        .await?;
                    } else {
                        self.other_set_field(
                            "Master host",
                            "slave_master_host",
                            &cfg.slave_master_host,
                            false,
                        )
                        .await?;
                        // `other_set_field` confirms the save itself. A relaying
                        // port re-registers within a second by itself; a
                        // Kermit port has to be moved, here and below.
                        crate::serial::move_kermit_ports(&cfg, &config::get_config());
                    }
                }
                "p" => {
                    if cfg.gateway_role != "slave" {
                        self.relay_field_not_applicable(
                            "Master settings: Slave role only.",
                        )
                        .await?;
                    } else {
                        // Not `config_set_port`: that one is for this
                        // gateway's own listeners, which do need a restart.
                        self.relay_master_port_prompt(cfg.slave_master_port).await?;
                        crate::serial::move_kermit_ports(&cfg, &config::get_config());
                    }
                }
                "u" => {
                    if cfg.gateway_role != "slave" {
                        self.relay_field_not_applicable(
                            "Master settings: Slave role only.",
                        )
                        .await?;
                    } else {
                        self.other_set_field(
                            "Master user",
                            "slave_master_username",
                            &cfg.slave_master_username,
                            false,
                        )
                        .await?;
                        // `other_set_field` confirms the save itself. Nothing
                        // more to say: a relaying port's registration
                        // fingerprint includes the master's address and user,
                        // so it re-registers within a second.
                        crate::serial::move_kermit_ports(&cfg, &config::get_config());
                    }
                }
                "w" => {
                    if cfg.gateway_role != "slave" {
                        self.relay_field_not_applicable(
                            "Master settings: Slave role only.",
                        )
                        .await?;
                    } else {
                        // **Never written to `egateway.conf`.**  The master's
                        // password is needed for exactly one login -- the one
                        // that enrols this slave's key -- so the screen holds
                        // it in memory and the file never gains it.  Once the
                        // key works the row reads `Auth OK` and this prompt
                        // has nothing left to ask for.
                        let state = crate::relay::master_password_state(
                            &cfg.slave_master_password,
                        );
                        if let Some(v) = self
                            .other_prompt_value("Master pass", state.label(), true, false)
                            .await?
                        {
                            // The letters typed, as every password now is
                            // (`typed_text`).
                            crate::relay::set_pending_master_password(&self.typed_text(&v));
                            // No restart notice: nothing was written, and
                            // `set_pending_master_password` cuts the retry
                            // backoff short, so the next connection is seconds
                            // away rather than a reboot away.
                            self.other_saved_notice("Held in memory, not on disk.")
                                .await?;
                        }
                    }
                }
                "h" => {
                    self.show_help_page(
                        "MASTER / SLAVE HELP",
                        Self::master_slave_help_lines(
                            self.terminal_type == TerminalType::Petscii,
                        ),
                    )
                    .await?;
                }
                "q" => return Ok(()),
                _ => {
                    self.show_error("Press a letter from the menu.").await?;
                }
            }
        }
    }

    /// Help lines for the Master/Slave sub-screen.  Kept in a function so
    /// the help-fit tests can iterate them (see CLAUDE.md testing notes).
    /// One table that fits the 40-col PETSCII budget (so it also fits the
    /// 80-col ANSI budget); `petscii` is accepted for signature parity
    /// with the other `*_help_lines` and the `all_help_line_groups` table.
    pub(in crate::telnet) fn master_slave_help_lines(_petscii: bool) -> &'static [&'static str] {
        &[
            "  Role / relay settings.",
            "",
            "  Standalone: normal gateway.",
            "  Master: accepts slave relays",
            // Both requirements on the one line: this list is already at
            // show_help_page's 15-line page limit, and the relay listening on
            // the SSH port is exactly the thing operators miss.
            "    (needs Accept relays + SSH).",
            "  Slave: bridges its serial ports",
            "    to the master over SSH.",
            "",
            "  R Cycle role   A Accept relays",
            "  K Serve Kermit to slave ports",
            "  M Host  P Port  U User  W Pass",
            "",
            "  Slave logs in as the master's user.",
            "  A role change needs a restart;",
            "  the rest apply at once.",
        ]
    }

    /// Toggle `disable_ip_safety`.  Off→on shows a full-screen security
    /// warning (the listener will accept connections from any source IP,
    /// including public addresses, while `security_enabled` is false)
    /// and prompts Y/N — same posture as `kermit_server_toggle`.  On→off
    /// is one-click safe (re-tightens the allowlist).  Either outcome
    /// falls through and returns to the Server Configuration screen via
    /// the surrounding `loop` in `server_configuration`.  The change is
    /// effective immediately because the accept loop reads the live
    /// config on each connection.
    pub(in crate::telnet) async fn disable_ip_safety_toggle(
        &mut self,
        currently_disabled: bool,
    ) -> Result<(), std::io::Error> {
        if currently_disabled {
            tokio::task::spawn_blocking(move || {
                config::update_config_value("disable_ip_safety", "false");
            })
            .await
            .ok();
            self.send_line("").await?;
            self.send_line(&format!(
                "  {}",
                self.green("IP-safety allowlist re-enabled.")
            ))
            .await?;
            self.send_line("").await?;
            self.send("  Press any key to continue.").await?;
            self.flush().await?;
            self.wait_for_key().await?;
            return Ok(());
        }

        let confirmed = self.confirm_security_warning("disable_ip_safety", "Disable IP safety?").await?;
        if confirmed {
            tokio::task::spawn_blocking(move || {
                config::update_config_value("disable_ip_safety", "true");
            })
            .await
            .ok();
            self.send_line(&format!(
                "  {}",
                self.green("IP-safety allowlist disabled.")
            ))
            .await?;
        } else {
            self.send_line(&format!(
                "  {}",
                self.dim("IP safety left enabled.")
            ))
            .await?;
        }
        self.send_line("").await?;
        self.send("  Press any key to continue.").await?;
        self.flush().await?;
        self.wait_for_key().await?;
        Ok(())
    }

    /// Toggle `kermit_server_enabled`.  Off→on shows a full-screen
    /// security warning (the listener bypasses authentication AND the
    /// private-IP allowlist) and prompts Y/N — same posture as
    /// `kermit_toggle_atdt_kermit`.  On→off is one-click safe.  Either
    /// outcome falls through and returns to the Server Configuration
    /// screen via the surrounding `loop` in `server_configuration`.
    pub(in crate::telnet) async fn kermit_server_toggle(
        &mut self,
        currently_enabled: bool,
    ) -> Result<(), std::io::Error> {
        if currently_enabled {
            tokio::task::spawn_blocking(move || {
                config::update_config_value("kermit_server_enabled", "false");
            })
            .await
            .ok();
            self.send_line("").await?;
            self.send_line(&format!(
                "  {}",
                self.green("Kermit server disabled.")
            ))
            .await?;
            self.config_restart_notice().await?;
            return Ok(());
        }

        let confirmed = self.confirm_security_warning("kermit_server_enabled", "Enable Kermit server?").await?;
        if confirmed {
            if let Some(clash) = self.config_save_listener("kermit_server_enabled", "true").await? {
                // On a screen of its own: under the warning above it would run
                // to 23 rows and push the title off.
                self.clear_screen().await?;
                self.config_show_port_clash("kermit_server_enabled", clash).await?;
                return Ok(());
            }
            self.send_line(&format!(
                "  {}",
                self.green("Kermit server enabled.")
            ))
            .await?;
            self.config_restart_notice().await?;
        } else {
            self.send_line(&format!(
                "  {}",
                self.dim("Kermit server left disabled.")
            ))
            .await?;
            self.send_line("").await?;
            self.send("  Press any key to continue.").await?;
            self.flush().await?;
            self.wait_for_key().await?;
        }
        Ok(())
    }

    // ─── GATEWAY CONFIGURATION ──────────────────────────────
    //
    // Submenu of Server Configuration.  Edits the two persistent
    // outbound-gateway modes so the user doesn't have to touch the GUI
    // or `egateway.conf` for these settings.  Changes take effect on the
    // next gateway connection — no server restart needed.
    pub(in crate::telnet) async fn gateway_configuration(&mut self) -> Result<(), std::io::Error> {
        loop {
            let cfg = config::get_config();

            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow("GATEWAY CONFIGURATION")))
                .await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;

            let telnet_mode = if cfg.telnet_gateway_raw {
                self.red("Raw TCP")
            } else {
                self.green("Telnet")
            };
            self.send_line(&format!("  Telnet mode: {}", telnet_mode))
                .await?;
            let coop = if cfg.telnet_gateway_negotiate {
                self.green("On")
            } else {
                self.red("Off")
            };
            self.send_line(&format!("  Cooperative: {}", coop))
                .await?;
            let cr_nul = if cfg.telnet_gateway_cr_nul {
                self.green("On")
            } else {
                self.dim("Off")
            };
            self.send_line(&format!("  CR NUL:      {}", cr_nul))
                .await?;
            let ssh_auth = if cfg.ssh_gateway_auth == "password" {
                self.yellow("Password")
            } else {
                self.green("Key")
            };
            self.send_line(&format!("  SSH auth:    {}", ssh_auth))
                .await?;
            // Shown as what it does rather than On/Off: "PETSCII: On" reads
            // as "PETSCII mode is on", which is not what this decides.
            let petscii_xlat = if cfg.gateway_petscii_translate {
                self.green("Translate")
            } else {
                self.amber("Pass through")
            };
            self.send_line(&format!("  PETSCII:     {}", petscii_xlat))
                .await?;

            // What the remote will actually be told, resolved by the same
            // fn the gateways use.  "in use" is this session's answer, so an
            // operator can see immediately whether their override took or
            // whether client NAWS / the type default is winning.
            let (in_use_cols, in_use_rows) = gateway_window(
                self.terminal_type,
                (self.window_width, self.window_height),
                cfg.gateway_term_width,
                cfg.gateway_term_height,
            );
            let width_set = if cfg.gateway_term_width == 0 {
                self.dim("auto")
            } else {
                self.amber(&cfg.gateway_term_width.to_string())
            };
            let rows_set = if cfg.gateway_term_height == 0 {
                self.dim("auto")
            } else {
                self.amber(&cfg.gateway_term_height.to_string())
            };
            self.send_line(&format!(
                "  Term width:  {}  ({} in use)",
                width_set, in_use_cols
            ))
            .await?;
            self.send_line(&format!(
                "  Term rows:   {}  ({} in use)",
                rows_set, in_use_rows
            ))
            .await?;
            self.send_line("").await?;

            self.send_line(&format!(
                "  {}  Toggle telnet mode (Telnet/Raw)",
                self.cyan("T")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Toggle cooperative (TTYPE/NAWS)",
                self.cyan("C")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Toggle CR NUL (strict servers)",
                self.cyan("N")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Toggle SSH auth (Key/Password)",
                self.cyan("S")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Toggle PETSCII translation",
                self.cyan("P")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Set terminal width (0 = auto)",
                self.cyan("W")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Set terminal rows (0 = auto)",
                self.cyan("R")
            ))
            .await?;
            self.send_line("").await?;
            self.send_line(&format!(
                "  {}  {}",
                self.action_prompt("Q", "Back"),
                self.action_prompt("H", "Help")
            ))
            .await?;

            let prompt = format!("{}> ", self.cyan("gateway/config/server/gateway"));
            self.send(&prompt).await?;
            self.flush().await?;

            let input = match self.get_menu_input(false).await? {
                Some(s) if !s.is_empty() => s,
                _ => return Ok(()),
            };

            match input.as_str() {
                "t" => {
                    let new_val = if cfg.telnet_gateway_raw { "false" } else { "true" };
                    let v = new_val.to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("telnet_gateway_raw", &v);
                    })
                    .await
                    .ok();
                }
                "n" => {
                    let v = (!cfg.telnet_gateway_cr_nul).to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("telnet_gateway_cr_nul", &v);
                    })
                    .await
                    .ok();
                }
                "c" => {
                    let new_val = if cfg.telnet_gateway_negotiate {
                        "false"
                    } else {
                        "true"
                    };
                    let v = new_val.to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("telnet_gateway_negotiate", &v);
                    })
                    .await
                    .ok();
                }
                "p" => {
                    let new_val = if cfg.gateway_petscii_translate {
                        "false"
                    } else {
                        "true"
                    };
                    let v = new_val.to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("gateway_petscii_translate", &v);
                    })
                    .await
                    .ok();
                }
                "s" => {
                    let new_val = if cfg.ssh_gateway_auth == "password" {
                        "key"
                    } else {
                        "password"
                    };
                    let v = new_val.to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("ssh_gateway_auth", &v);
                    })
                    .await
                    .ok();
                }
                // 0 is "auto" and must stay reachable, so min is 0, not 1.
                // The range is the full u16 the config parser accepts — no
                // surface invents a tighter cap of its own.
                "w" => {
                    self.xmodem_set_numeric(
                        "Terminal width",
                        "gateway_term_width",
                        cfg.gateway_term_width as u64,
                        0,
                        u16::MAX as u64,
                        // Unit kept short: this confirmation is emitted as ONE
                        // unwrapped line, and "columns (0 = auto)" pushed it to
                        // 46 chars on a 40-column PETSCII screen. The menu item
                        // and the prompt both already say 0 = auto.
                        "columns",
                    )
                    .await?;
                }
                "r" => {
                    self.xmodem_set_numeric(
                        "Terminal rows",
                        "gateway_term_height",
                        cfg.gateway_term_height as u64,
                        0,
                        u16::MAX as u64,
                        "rows",
                    )
                    .await?;
                }
                "h" => {
                    self.gateway_config_show_help().await?;
                }
                "q" => return Ok(()),
                _ => {
                    self.show_error("Press T, C, N, S, P, W, R, H, or Q.").await?;
                }
            }
        }
    }

    pub(in crate::telnet) async fn gateway_config_show_help(&mut self) -> Result<(), std::io::Error> {
        let lines = Self::gateway_config_help_lines(self.terminal_type == TerminalType::Petscii);
        self.show_help_page("GATEWAY CONFIG HELP", lines).await
    }

    /// Telnet/SSH-gateway configuration help, split by terminal width.
    /// Associated fn so a unit test asserts the REAL lines fit 40 cols.
    pub(in crate::telnet) fn gateway_config_help_lines(petscii: bool) -> &'static [&'static str] {
        if petscii {
            &[
                "  Configure the outbound Telnet",
                "  and SSH Gateway menus (the S",
                "  and T main-menu items that",
                "  proxy to remote servers).",
                "",
                "  Telnet mode:",
                "    Telnet - parse IAC option",
                "             negotiation; works",
                "             with real telnet",
                "             servers. Default.",
                "    Raw    - raw TCP byte stream,",
                "             no IAC. Use for MUDs",
                "             and hand-rolled BBS",
                "             software that don't",
                "             speak telnet.",
                "",
                "  Telnet mode options:",
                "    Cooperative - proactively offers",
                "      TTYPE, NAWS, DO ECHO, BINARY so",
                "      BBSes that wait for the client",
                "      to ask first still get full-",
                "      screen behavior. Enable for",
                "      cooperative telnet servers;",
                "      disable for raw-TCP services.",
                "    CR NUL - an SSH, serial or",
                "      BINARY telnet CR goes as CR NUL",
                "      to a remote that refuses",
                "      BINARY (RFC 854). Only for",
                "      strict servers; off by",
                "      default.",
                "",
                "  SSH auth:",
                "    Key      - offer the gateway's",
                "               Ed25519 client key.",
                "               Paste the public half",
                "               into the remote's",
                "               ~/.ssh/authorized_keys",
                "               first. Passwordless.",
                "    Password - prompt for the remote",
                "               account's password on",
                "               each connect.",
                "",
                "  Terminal width / rows:",
                "    The size reported to the remote",
                "    (SSH PTY / telnet NAWS). Leave",
                "    both 0 for auto: your client's",
                "    NAWS if it sent one, else the",
                "    terminal-type default (40x25",
                "    PETSCII, 80x24 ANSI/ASCII).",
                "",
                "    Set them when auto is wrong.",
                "    Terminal TYPE does not imply",
                "    WIDTH: CCGMS in ASCII mode",
                "    sends 0x08 for backspace, so",
                "    it looks like ANSI and would",
                "    be told 80 columns for a",
                "    40-column screen. WiFi modems",
                "    and tcpser never send NAWS",
                "    for the C64, so only you can",
                "    say. A wrong width misplaces",
                "    line wrap, backspace, history",
                "    and tab completion past the",
                "    real right margin.",
                "",
                "  PETSCII (Commodore clients only):",
                "    Translate    - the gateway does",
                "      the work: a remote's ANSI",
                "      colour and clear-screen become",
                "      PETSCII, cursor keys and the",
                "      back-arrow become ANSI going",
                "      out, letters are case-swapped,",
                "      and your erase key becomes",
                "      ASCII DEL so a unix line",
                "      editor works. Default, and",
                "      right for an ASCII board.",
                "",
                "    Pass through - the far end does",
                "      its own terminal detection, so",
                "      it is sent your real 0x14,",
                "      spots the Commodore and serves",
                "      native PETSCII in 40 columns.",
                "      Better where it works, and",
                "      wrong for a board that cannot,",
                "      which then sees no backspace.",
                "      Same choice as AT+PETSCII on a",
                "      dialled call - and the only",
                "      place to make it for a board",
                "      reachable only over SSH.",
                "",
                "  All settings are saved to",
                "  egateway.conf and take effect on",
                "  the next gateway connection.",
                "  No server restart is required.",
            ]
        } else {
            &[
                "  Configure the outbound Telnet and SSH",
                "  Gateway menus (the S and T items on the",
                "  main menu that proxy to remote servers).",
                "",
                "  Telnet mode:",
                "    Telnet  - parse IAC option negotiation",
                "              (default; works with every real",
                "              telnet server). IAC bytes in",
                "              data are escaped as IAC IAC.",
                "    Raw     - raw TCP byte stream, no IAC.",
                "              Use for MUDs and hand-rolled",
                "              BBS software that aren't telnet.",
                "              Bytes pass through unmodified.",
                "",
                "  Cooperative mode (Telnet only):",
                "    When on, the gateway sends WILL TTYPE,",
                "    WILL NAWS, DO ECHO and BINARY",
                "    proactively so BBSes that wait for the",
                "    client to ask first still get echo",
                "    cooperation,",
                "    terminal-type adaptation, and full-screen",
                "    window sizing. Off by default so raw-TCP",
                "    services aren't spammed with IAC bytes",
                "    they can't parse.",
                "",
                "  CR NUL (Telnet only):",
                "    When on, a raw caller's CR (SSH,",
                "    serial, BINARY telnet) goes as CR NUL",
                "    to a remote that refused BINARY, as",
                "    RFC 854 asks. Strict servers only: a",
                "    server that keeps the NUL gets it in",
                "    uploads. NVT callers are left alone.",
                "",
                "  SSH auth:",
                "    Key      - offer the gateway's Ed25519",
                "               client key. Copy the public",
                "               half (shown under Server >",
                "               More in the GUI) into the",
                "               remote's authorized_keys file.",
                "               Passwordless once installed.",
                "    Password - prompt for the remote account's",
                "               password on each connect. No",
                "               key is offered.",
                "",
                "  Host keys:",
                "    On first dial, the gateway displays the",
                "    remote's SHA-256 fingerprint and asks",
                "    whether to trust it (TOFU). Accepted",
                "    fingerprints are saved to gateway_hosts;",
                "    a changed key triggers a prominent",
                "    HOST KEY CHANGED warning.",
                "",
                "  Terminal width / rows:",
                "    The geometry reported to the remote",
                "    host (SSH PTY request / telnet NAWS).",
                "    Leave both 0 for automatic: the size",
                "    your client negotiated via NAWS, or",
                "    the terminal-type default (40x25 for",
                "    PETSCII, 80x24 for ANSI/ASCII) when it",
                "    negotiated none. Each is independent,",
                "    so you can pin the width and leave the",
                "    row count automatic.",
                "",
                "    Set them when the automatic answer is",
                "    wrong, which it is for most retro",
                "    clients: terminal TYPE does not imply",
                "    terminal WIDTH. A C64 running CCGMS in",
                "    ASCII mode sends 0x08 for backspace, so",
                "    it is detected as ANSI and would be told",
                "    it has 80 columns for a physically",
                "    40-column screen; CCGMS's soft 80-column",
                "    mode is the same mistake in reverse.",
                "    WiFi modems and tcpser don't send NAWS",
                "    on the C64's behalf, so only you can say.",
                "    When the remote has the wrong width,",
                "    everything past the real margin -- line",
                "    wrap, backspace, history recall, tab",
                "    completion -- is drawn in the wrong place.",
                "",
                "  PETSCII (Commodore clients only -- this",
                "  setting does nothing for an ANSI or ASCII",
                "  terminal):",
                "    Translate    - the gateway does the work.",
                "      A remote's ANSI colour and clear-screen",
                "      become PETSCII, the cursor keys and the",
                "      back-arrow become ANSI on the way out,",
                "      letters are case-swapped, and the C64's",
                "      erase byte becomes ASCII DEL so a unix",
                "      line editor works. The default, and the",
                "      right answer for an ordinary ASCII board.",
                "",
                "    Pass through - the far end does its own",
                "      terminal detection, so it is sent the",
                "      C64's real 0x14, recognises the Commodore",
                "      and serves native PETSCII in its own",
                "      40-column layout. Better than any",
                "      translation of ours, because a board that",
                "      knows its own content renders it best --",
                "      and translating on top of it would",
                "      case-swap its text twice. Wrong for a",
                "      board that cannot detect a Commodore:",
                "      it sees a 0x14 it has no meaning for, so",
                "      the backspace key stops working there.",
                "",
                "    This is the same judgement as AT+PETSCII on",
                "    a dialled connection, one link further out.",
                "    It matters because ATDT can only reach a",
                "    board directly -- a board reachable solely",
                "    over SSH has nowhere else to express it.",
                "",
                "  Changes are saved immediately and take",
                "  effect on the next gateway connection.",
                "  No server restart is required.",
            ]
        }
    }

    /// Save a listener setting -- `Some` when it was refused because it would
    /// put two of this process's listeners on one port.  One would bind and
    /// the other fail with "address in use", and nothing on this screen would
    /// say why.  The writer decides, under the config lock, so a save from
    /// another surface cannot slip between a check and the write; the web
    /// page and the desktop editor take the same answer from it.
    pub(in crate::telnet) async fn config_save_listener(
        &mut self,
        key: &str,
        value: &str,
    ) -> Result<Option<config::PortClash>, std::io::Error> {
        let (k, v) = (key.to_string(), value.to_string());
        Ok(tokio::task::spawn_blocking(move || config::update_config_value(&k, &v))
            .await
            .ok()
            .flatten())
    }

    /// Say why [`Self::config_save_listener`] refused `key`.
    pub(in crate::telnet) async fn config_show_port_clash(
        &mut self,
        key: &str,
        clash: config::PortClash,
    ) -> Result<(), std::io::Error> {
        let mine = config::listener_of_key(key).unwrap_or(clash.a);
        // 39 columns at most on a C64: "Port 65535 is the telnet port." is 30
        // with the indent, the second line 35.  The passive range gets its own
        // wording -- "the FTP passive range port" would run to 43.
        // A passive-range clash names the listener whose port is inside the
        // range -- whichever key was being changed, FTP's own toggle included.
        if clash.a == config::FTP_PASSIVE_RANGE {
            let first = self.red(&format!("Port {} is the {} port,", clash.port, clash.b));
            let second = self.dim("inside FTP's passive range.");
            return self.show_error_lines(&[&first, &second]).await;
        }
        let first = self.red(&format!("Port {} is the {} port.", clash.port, clash.other_than(mine)));
        let second = self.dim("Two listeners can't share a port.");
        self.show_error_lines(&[&first, &second]).await
    }

    /// Prompt for `ftp_passive_ports`: `low-high`, one port, or `-` to let
    /// the operating system choose.  Read on every PASV, so no restart.
    pub(in crate::telnet) async fn ftp_passive_ports_prompt(
        &mut self,
        current: &str,
    ) -> Result<(), std::io::Error> {
        self.send_line("").await?;
        let shown = if current.is_empty() { "any (OS chooses)" } else { current };
        self.send_line(&format!("  FTP passive ports: {}", self.amber(shown))).await?;
        self.send_line(&format!("  {}", self.dim("low-high, low 1024+; - for any"))).await?;
        self.send("  New range: ").await?;
        self.flush().await?;
        let input = match self.get_line_input().await? {
            Some(s) if !s.trim().is_empty() => s.trim().to_string(),
            _ => return Ok(()),
        };
        let value = if input == "-" { String::new() } else { input };
        if config::parse_passive_ports(&value).is_none() {
            return self.show_error("Use low-high, both 1024-65535.").await;
        }
        if let Some(clash) = self.config_save_listener("ftp_passive_ports", &value).await? {
            return self.config_show_port_clash("ftp_passive_ports", clash).await;
        }
        self.send_line(&format!("  {}", self.green("Saved; applies to the next transfer."))).await?;
        self.send("  Press any key to continue.").await?;
        self.flush().await?;
        let _ = self.wait_for_key().await;
        Ok(())
    }

    /// What `A`/`K` say on the Master/Slave screen: both are read for every
    /// new relay channel, so they are live.  Fits 40 columns with the indent.
    pub(in crate::telnet) const RELAY_MASTER_LIVE: &'static str = "Saved. Live for new relays.";

    /// What `P` says (`M`/`U` confirm through `other_set_field`): a relaying
    /// slave's ports re-register within a second of the master's address or
    /// user changing.
    pub(in crate::telnet) const RELAY_SLAVE_LIVE: &'static str = "Saved. Relaying ports re-register.";

    /// `P` on the Master/Slave screen: the master's SSH port, as the slave
    /// dials it.  Not a listener of ours, so no clash check and no restart.
    pub(in crate::telnet) async fn relay_master_port_prompt(
        &mut self,
        current: u16,
    ) -> Result<(), std::io::Error> {
        self.send_line("").await?;
        self.send_line(&format!(
            "  Current Master port: {}",
            self.amber(&current.to_string())
        ))
        .await?;
        self.send("  New port (1-65535): ").await?;
        self.flush().await?;
        let input = match self.get_line_input().await? {
            Some(s) if !s.is_empty() => s,
            _ => return Ok(()),
        };
        match input.parse::<u16>() {
            Ok(port) if port >= 1 => {
                let v = port.to_string();
                tokio::task::spawn_blocking(move || {
                    config::update_config_value("slave_master_port", &v);
                })
                .await
                .ok();
                self.other_saved_notice(Self::RELAY_SLAVE_LIVE).await?;
            }
            _ => self.show_error("Invalid port number.").await?,
        }
        Ok(())
    }

    pub(in crate::telnet) async fn config_set_port(
        &mut self,
        label: &str,
        key: &str,
        current: u16,
    ) -> Result<(), std::io::Error> {
        self.send_line("").await?;
        self.send_line(&format!(
            "  Current {} port: {}",
            label,
            self.amber(&current.to_string())
        ))
        .await?;
        self.send("  New port (1-65535): ").await?;
        self.flush().await?;

        let input = match self.get_line_input().await? {
            Some(s) if !s.is_empty() => s,
            _ => return Ok(()),
        };

        if let Ok(port) = input.parse::<u16>() {
            if port >= 1 {
                let k = key.to_string();
                let v = port.to_string();
                if let Some(clash) = self.config_save_listener(&k, &v).await? {
                    self.config_show_port_clash(&k, clash).await?;
                    return Ok(());
                }
                self.config_restart_notice().await?;
            } else {
                self.show_error("Invalid port number.").await?;
            }
        } else {
            self.show_error("Invalid port number.").await?;
        }
        Ok(())
    }

    /// Prompt for an integer server setting (session cap / idle timeout)
    /// and persist it.  Shows the current value, reads a line, and accepts
    /// values `>= min` — `min = 1` floors the session cap, `min = 0` lets
    /// the idle timeout be disabled (and renders the current `0` as
    /// "0 (disabled)").  Non-numeric or out-of-range input is rejected.
    /// Like `config_set_port`, the change needs a server restart, so it
    /// ends on the shared restart notice.
    pub(in crate::telnet) async fn config_set_count(
        &mut self,
        label: &str,
        key: &str,
        current: u64,
        min: u64,
        prompt: &str,
    ) -> Result<(), std::io::Error> {
        self.send_line("").await?;
        let shown = if current == 0 && min == 0 {
            "0 (disabled)".to_string()
        } else {
            current.to_string()
        };
        self.send_line(&format!("  Current {}: {}", label, self.amber(&shown)))
            .await?;
        self.send(&format!("  {}: ", prompt)).await?;
        self.flush().await?;

        let input = match self.get_line_input().await? {
            Some(s) if !s.is_empty() => s,
            _ => return Ok(()),
        };

        if let Ok(v) = input.parse::<u64>() {
            // `conn_rate_max` is a u32, and a larger one was not stored.
            // More old logs than the loader keeps would be lowered unsaid.
            let max = match key {
                "conn_rate_max" => u64::from(u32::MAX),
                "log_max_files" => u64::from(config::MAX_LOG_MAX_FILES),
                _ => u64::MAX,
            };
            if (min..=max).contains(&v) {
                let k = key.to_string();
                let val = v.to_string();
                tokio::task::spawn_blocking(move || {
                    config::update_config_value(&k, &val);
                })
                .await
                .ok();
                // The rate limit is read at each connection; the others are
                // taken once, at start-up.
                if key.starts_with("conn_rate_") {
                    self.config_next_connection_notice().await?;
                } else {
                    self.config_restart_notice().await?;
                }
            } else {
                self.show_error("Value out of range.").await?;
            }
        } else {
            self.show_error("Enter a whole number.").await?;
        }
        Ok(())
    }

    /// For a setting the listeners read at each connection.  Saying it waited
    /// for a restart left an operator who had turned the login off believing
    /// the door was still shut.
    async fn config_next_connection_notice(&mut self) -> Result<(), std::io::Error> {
        self.send_line("").await?;
        self.send_line(&format!("  {}", self.yellow("In effect from the next connection."))).await?;
        self.send_line("").await?;
        self.send("  Press any key to continue.").await?;
        self.flush().await?;
        self.wait_for_key().await?;
        Ok(())
    }

    /// The three "this opens a door" questions, as `(title, warning)`.  One
    /// text for every terminal, so it fits 40 columns and, with the frame
    /// [`Self::confirm_security_warning`] puts round it, 22 rows: the old
    /// ones ran to 53 columns, and on a C64 the title and the first warnings
    /// had scrolled off before the question.
    pub(in crate::telnet) fn security_warning_lines(key: &str) -> (&'static str, &'static [&'static str]) {
        match key {
            "disable_ip_safety" => (
                "WARNING: DISABLE IP SAFETY",
                &[
                    "With Require Login off, only private",
                    "addresses may connect. That is all",
                    "that stands between a public IP and",
                    "a session with no password.",
                    "",
                    "Disabled, anyone who can reach your",
                    "telnet, FTP or web port can connect.",
                    "The web page shows the API key.",
                    "",
                    "Do this only behind a firewall or",
                    "VPN, or with Require Login on. It",
                    "applies from the next connection.",
                ],
            ),
            "kermit_server_enabled" => (
                "WARNING: ENABLE KERMIT SERVER",
                &[
                    "This bypasses ALL gateway security.",
                    "",
                    "It opens a TCP port of its own that",
                    "goes straight to Kermit: no menu, no",
                    "login, no private-address check.",
                    "",
                    "Anyone who can reach it can read and",
                    "write your transfer directory.",
                    "",
                    "Enable it only on a network you",
                    "trust.",
                ],
            ),
            _ => (
                "WARNING: ENABLE ATDT KERMIT",
                &[
                    "This bypasses the login.",
                    "",
                    "Anyone at a serial port can dial",
                    "ATDT KERMIT and reach the Kermit",
                    "server: no login and no menu.",
                    "",
                    "If every caller must log in, leave",
                    "this OFF and have them use K on the",
                    "File Transfer menu.",
                    "",
                    "Enable it only on a serial line you",
                    "trust.",
                ],
            ),
        }
    }

    /// Show a [`Self::security_warning_lines`] screen and ask.
    async fn confirm_security_warning(&mut self, key: &str, question: &str) -> Result<bool, std::io::Error> {
        let (title, lines) = Self::security_warning_lines(key);
        self.clear_screen().await?;
        let sep = self.separator();
        self.send_line(&sep).await?;
        self.send_line(&format!("  {}", self.yellow(title))).await?;
        self.send_line(&sep).await?;
        self.send_line("").await?;
        for line in lines {
            self.send_line(&format!("  {line}")).await?;
        }
        self.send_line("").await?;
        self.send(&format!("  {question} ({}/{}): ", self.cyan("Y"), self.cyan("N"))).await?;
        self.flush().await?;
        let answer = self.get_menu_input(false).await?;
        self.send_line("").await?;
        Ok(answer.is_some_and(|a| a.trim().eq_ignore_ascii_case("y")))
    }

    pub(in crate::telnet) async fn config_restart_notice(&mut self) -> Result<(), std::io::Error> {
        self.send_line("").await?;
        self.send_line(&format!(
            "  {}",
            self.yellow("Restart the server for changes")
        ))
        .await?;
        self.send_line(&format!(
            "  {}",
            self.yellow("to take effect.")
        ))
        .await?;
        self.send_line("").await?;
        self.send("  Press any key to continue.").await?;
        self.flush().await?;
        self.wait_for_key().await?;
        Ok(())
    }

    /// Brief "this field doesn't apply in the current role" notice for the
    /// Master/Slave menu, so a greyed option explains itself instead of
    /// silently doing nothing when its key is pressed.
    pub(in crate::telnet) async fn relay_field_not_applicable(
        &mut self,
        msg: &str,
    ) -> Result<(), std::io::Error> {
        self.send_line("").await?;
        self.send_line(&format!("  {}", self.yellow(msg))).await?;
        self.send_line(&format!("  {}", self.dim("Change Role (R) first.")))
            .await?;
        self.send_line("").await?;
        self.send("  Press any key to continue.").await?;
        self.flush().await?;
        self.wait_for_key().await?;
        Ok(())
    }

    /// Warn (only) that switching to Master needs the SSH server, which is
    /// currently off — the relay listens on the SSH port.  Per the operator's
    /// choice this never toggles SSH; it just points the way.
    pub(in crate::telnet) async fn relay_ssh_needed_notice(&mut self) -> Result<(), std::io::Error> {
        self.clear_screen().await?;
        let sep = self.separator();
        self.send_line(&sep).await?;
        self.send_line(&format!("  {}", self.yellow("MASTER NEEDS SSH")))
            .await?;
        self.send_line(&sep).await?;
        self.send_line("").await?;
        self.send_line("  Slaves connect to a master over").await?;
        self.send_line("  the SSH server, which is now OFF.").await?;
        self.send_line("").await?;
        self.send_line(&format!(
            "  {}",
            self.dim("Enable SSH in Server settings and")
        ))
        .await?;
        self.send_line(&format!(
            "  {}",
            self.dim("restart, or slaves can't connect.")
        ))
        .await?;
        self.send_line("").await?;
        self.send("  Press any key to continue.").await?;
        self.flush().await?;
        self.wait_for_key().await?;
        Ok(())
    }

    pub(in crate::telnet) async fn config_restart_server(&mut self) -> Result<(), std::io::Error> {
        self.send_line("").await?;
        self.send_line(&format!(
            "  {}",
            self.red("WARNING: All active sessions")
        ))
        .await?;
        self.send_line(&format!(
            "  {}",
            self.red("will be disconnected.")
        ))
        .await?;
        self.send_line("").await?;
        self.send("  Restart the server? (Y/N) ").await?;
        self.flush().await?;

        let input = match self.get_menu_input(false).await? {
            Some(s) if !s.is_empty() => s,
            _ => return Ok(()),
        };

        if input == "y" {
            self.send_line("").await?;
            self.send_line(&format!(
                "  {}",
                self.yellow("Restarting server...")
            ))
            .await?;
            self.flush().await?;
            self.restart.store(true, Ordering::SeqCst);
            self.shutdown.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    /// What a reset takes away, beyond the settings themselves.
    pub(in crate::telnet) const RESET_CLEARS: &'static [&'static str] =
        &["The API key will be cleared, and the", "login turned OFF."];
    /// What a reset changes without a restart.
    pub(in crate::telnet) const RESET_AT_ONCE: &'static [&'static str] = &[
        "Login is now off: anyone who can",
        "reach this gateway gets in. The",
        "login is admin / changeme.",
    ];

    pub(in crate::telnet) async fn config_reset_defaults(&mut self) -> Result<(), std::io::Error> {
        self.send_line("").await?;
        self.send_line(&format!(
            "  {}",
            self.red("WARNING: This will reset ALL")
        ))
        .await?;
        self.send_line(&format!(
            "  {}",
            self.red("settings to factory defaults.")
        ))
        .await?;
        for line in Self::RESET_CLEARS {
            self.send_line(&format!("  {}", self.red(line))).await?;
        }
        self.send_line("").await?;
        self.send("  Reset all settings? (Y/N) ").await?;
        self.flush().await?;

        let input = match self.get_menu_input(false).await? {
            Some(s) if !s.is_empty() => s,
            _ => return Ok(()),
        };

        if input == "y" {
            let defaults = config::Config::default();
            let saved = tokio::task::spawn_blocking(move || config::save_config(&defaults))
                .await
                .unwrap_or_else(|e| Err(config::SaveError::Write(format!("save task panicked: {e}"))));
            self.send_line("").await?;
            match saved {
                Ok(()) => {
                    self.send_line(&format!(
                        "  {}",
                        self.green("All settings reset to defaults.")
                    ))
                    .await?;
                }
                Err(e) => {
                    self.send_line(&format!(
                        "  {}",
                        self.amber(&format!("Reset applied in memory but NOT saved: {}", e))
                    ))
                    .await?;
                    // Said here, so not again by the next screen.
                    self.save_failures_seen = Some(config::failed_writes());
                }
            }
            // Read at each login, so these do not wait for the restart the
            // next lines ask for -- nor for a file that was written.
            for line in Self::RESET_AT_ONCE {
                self.send_line(&format!("  {}", self.amber(line))).await?;
            }
            self.config_restart_notice().await?;
        }
        Ok(())
    }

    pub(in crate::telnet) async fn config_show_help(&mut self) -> Result<(), std::io::Error> {
        let lines = Self::config_help_lines(self.terminal_type == TerminalType::Petscii);
        self.show_help_page("SERVER CONFIGURATION HELP", lines).await
    }

    /// Server-configuration settings help, split by terminal width.  Associated
    /// fn so a unit test asserts the REAL lines fit 40 cols (see `punter_help_lines`).
    pub(in crate::telnet) fn config_help_lines(petscii: bool) -> &'static [&'static str] {
        if petscii {
            &[
                // No blank after this line: with one, it is the only break in
                // the first fifteen lines and becomes a page of its own.
                "  Change settings for THIS server.",
                "  T  Enable or disable the telnet",
                "     server listener",
                "  P  Change the telnet port",
                "  S  Enable or disable the SSH",
                "     server listener",
                "  O  Change the SSH port",
                "  K  Toggle the standalone Kermit",
                "     server listener (bypasses",
                "     auth and private-IP filter)",
                "  J  Change the Kermit server port",
                "  W  Toggle the configuration web",
                "     server (HTTP/Basic auth on",
                "     the same login as telnet)",
                "  B  Change the web server port",
                "",
                "  X  Enable or disable the FTP",
                "     server (same login and IP",
                "     rules as telnet)",
                "  Y  Change the FTP port, then",
                "     the passive data ports",
                "     (low-high, for a firewall)",
                "",
                "  I  Toggle IP safety. When OFF,",
                "     telnet accepts every source",
                "     IP (no private-IP filter).",
                "     Effective immediately.",
                "  R  Restart the server",
                "  C  Set the max concurrent",
                "     sessions (1 or more)",
                "  D  Set the idle-disconnect",
                "     timeout in seconds; 0 keeps",
                "     sessions open indefinitely",
                "  M  Master/Slave settings (relay",
                "     serial ports to/from another",
                "     gateway over SSH)",
                "",
                "  F  Test the ports: connect to",
                "     each one at this machine's",
                "     own address. A port that",
                "     does not answer is marked *",
                "     -- something local blocks it.",
                "     Answering proves less: on",
                "     Windows and macOS a self-",
                "     connection skips the",
                "     firewall, and nothing here",
                "     sees a router that is not",
                "     forwarding. Open the ports",
                "     on your firewall either way.",
                "",
                "  L  Cap how many connections one",
                "     address may open, and over",
                "     how many seconds. Refused",
                "     connections never reach the",
                "     login, so this bounds a",
                "     scanner the lockout cannot",
                "     see. 0 turns the cap off.",
                "",
                "  Most changes are saved at once",
                "  but require a server restart;",
                "  IP safety, FTP passive ports",
                "  and the connection limit",
                "  apply immediately.",
            ]
        } else {
            &[
                "  Change settings for THIS server.",
                "",
                "  T  Enable or disable the telnet server",
                "  P  Change the telnet listening port",
                "  S  Enable or disable the SSH server",
                "  O  Change the SSH listening port",
                "  K  Toggle the standalone Kermit server",
                "     (bypasses auth and the private-IP filter)",
                "  J  Change the Kermit server listening port",
                "  W  Toggle the configuration web server.  Renders",
                "     the same settings page the GUI does in a",
                "     browser; uses the unified login credentials",
                "     under Security when login is required.",
                "  B  Change the web server listening port",
                "",
                "  X  Enable or disable the FTP server.  Serves the",
                "     transfer folder (on a slave, the master's)",
                "     with the same login and IP rules as telnet.",
                "  Y  Change the FTP listening port, then the",
                "     passive data ports (low-high, so a firewall",
                "     can be opened for them; - for any)",
                "",
                "  I  Toggle IP safety. When ON (default), and",
                "     login is not required, the telnet listener",
                "     only accepts private/loopback addresses",
                "     (and not a blocked router). When OFF, every",
                "     source IP is accepted. Takes effect on the",
                "     next inbound connection (no restart needed).",
                "  R  Restart the server now",
                "  C  Set the maximum number of concurrent sessions",
                "     (1 or more)",
                "  D  Set the idle-disconnect timeout in seconds; 0",
                "     keeps idle sessions connected indefinitely",
                "  M  Master/Slave settings (relay serial ports",
                "     to/from another gateway over SSH)",
                "",
                "  F  Test the ports.  Connects to each bound",
                "     listener at this machine's own network",
                "     address; one that does not answer is marked",
                "     with a * and is being blocked by something",
                "     on this machine.  Answering proves less than",
                "     it looks: on Windows and macOS a connection",
                "     to your own address skips the firewall",
                "     entirely, and nothing running here can see a",
                "     router that is not forwarding a port.  Open",
                "     the ports on your firewall either way.  Runs",
                "     once at start-up as well.",
                "",
                "  L  Cap how many connections a single address may",
                "     open, and the window in seconds to count them",
                "     over.  A refused connection never reaches the",
                "     login prompt, so this bounds the scanner the",
                "     auth lockout cannot see -- one that opens a",
                "     connection per guess and never submits one.",
                "     0 turns the cap off.",
                "",
                "  Most changes are saved to the config file",
                "  immediately but require a server restart to",
                "  take effect; IP safety, the FTP passive ports",
                "  and the connection limit are the exceptions",
                "  and apply on the next connection or transfer.",
            ]
        }
    }

    // ─── FILE TRANSFER SETTINGS ─────────────────────────────
    //
    // Top-level submenu under Configuration > File Transfer.  Holds
    // the shared transfer-directory setting plus a per-protocol
    // selector that drills into XMODEM / YMODEM / ZMODEM settings
    // pages.  Each protocol page edits only the keys that apply to
    // that protocol; XMODEM and YMODEM share the `xmodem_*` keys
    // because they share a single protocol code path in `xmodem.rs`.

    pub(in crate::telnet) async fn file_transfer_settings(&mut self) -> Result<(), std::io::Error> {
        loop {
            let cfg = config::get_config();

            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow("FILE TRANSFER")))
                .await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;

            let room = self.confirmation_content_width().saturating_sub("Transfer dir:  ".len() + 1);
            self.send_line(&format!(
                "  Transfer dir:  {}",
                self.amber(&crate::webbrowser::truncate_path_to_width(&cfg.transfer_dir, room))
            ))
            .await?;
            self.send_line("").await?;

            self.send_line(&format!(
                "  {}  Change transfer directory",
                self.cyan("D")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  XMODEM settings",
                self.cyan("X")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  YMODEM settings",
                self.cyan("Y")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  ZMODEM settings",
                self.cyan("Z")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  KERMIT settings",
                self.cyan("K")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  PUNTER settings",
                self.cyan("P")
            ))
            .await?;
            // State and action on one row, the way the CP/M boot screen shows
            // its write toggle: this screen has room, but a separate status
            // line for a boolean would spend two of the 22 to say one thing.
            self.send_line(&format!(
                "  {}  Bundled CP/M terminals: {}",
                self.cyan("T"),
                if cfg.place_bundled_terminals { self.green("ON") } else { self.dim("off") }
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Restart server",
                self.cyan("R")
            ))
            .await?;
            self.send_line("").await?;
            self.send_line(&format!(
                "  {}  {}",
                self.action_prompt("Q", "Back"),
                self.action_prompt("H", "Help")
            ))
            .await?;

            let prompt = format!("{}> ", self.cyan("gateway/config/xfer"));
            self.send(&prompt).await?;
            self.flush().await?;

            let input = match self.get_menu_input(false).await? {
                Some(s) if !s.is_empty() => s,
                _ => return Ok(()),
            };

            match input.as_str() {
                "d" => {
                    self.xmodem_set_dir(&cfg.transfer_dir).await?;
                }
                "x" => {
                    self.xmodem_settings().await?;
                }
                "y" => {
                    self.ymodem_settings().await?;
                }
                "z" => {
                    self.zmodem_settings().await?;
                }
                "k" => {
                    self.kermit_settings().await?;
                }
                "p" => {
                    self.punter_settings().await?;
                }
                "t" => {
                    // Persisted immediately, like the other one-key toggles on
                    // the config screens: there is no Save on this menu.
                    let v = (!cfg.place_bundled_terminals).to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value("place_bundled_terminals", &v);
                    })
                    .await
                    .ok();
                }
                "r" => {
                    self.config_restart_server().await?;
                }
                "h" => {
                    self.file_transfer_show_help().await?;
                }
                "q" => return Ok(()),
                _ => {
                    self.show_error("Press D, X, Y, Z, K, P, T, R, H, or Q.").await?;
                }
            }
        }
    }

    pub(in crate::telnet) async fn file_transfer_show_help(&mut self) -> Result<(), std::io::Error> {
        let lines = Self::file_transfer_help_lines(self.terminal_type == TerminalType::Petscii);
        self.show_help_page("FILE TRANSFER HELP", lines).await
    }

    /// File-transfer settings help, split by terminal width.  Associated fn so a
    /// unit test asserts the REAL lines fit 40 cols (see `punter_help_lines`).
    pub(in crate::telnet) fn file_transfer_help_lines(petscii: bool) -> &'static [&'static str] {
        if petscii {
            &[
                "  Configure file-transfer options.",
                "",
                "  D  Transfer directory: where",
                "     uploads land and downloads",
                "     are served from",
                "  X  XMODEM settings",
                "  Y  YMODEM settings",
                "  Z  ZMODEM settings",
                "  K  KERMIT settings",
                "  P  PUNTER settings",
                "",
                "  T  Write EGT8080.COM and",
                "     EGT80.COM here (and on",
                "     CP/M drive A:) when they",
                "     are missing.  Our own CP/M",
                "     terminal, so you can send",
                "     one to real hardware.",
                "     A file already there is",
                "     never overwritten - it",
                "     holds your settings.",
                "  R  Restart the server",
                "",
                "  XMODEM, XMODEM-1K, and YMODEM",
                "  share the same timeouts.",
                "  ZMODEM, Kermit, and Punter",
                "  each have their own.",
            ]
        } else {
            &[
                "  Configure file-transfer options.",
                "",
                "  D  Transfer directory: where uploads",
                "     land and downloads are served from",
                "  X  XMODEM settings (XMODEM + XMODEM-1K)",
                "  Y  YMODEM settings (shared with XMODEM)",
                "  Z  ZMODEM settings",
                "  K  KERMIT settings",
                "  P  PUNTER settings",
                "",
                "  T  Write EGT8080.COM and EGT80.COM into",
                "     the transfer directory (and onto CP/M",
                "     drive A:) when they are missing. They",
                "     are our own CP/M terminal, so you can",
                "     send one to real hardware without",
                "     starting the emulator. A file already",
                "     there is NEVER overwritten: it holds",
                "     the settings you saved into it.",
                "  R  Restart the server",
                "",
                "  XMODEM, XMODEM-1K, and YMODEM share",
                "  the same timeouts because they share",
                "  the same protocol code path. ZMODEM,",
                "  Kermit, and Punter each have their own",
                "  independent tunables.",
            ]
        }
    }

    // ─── XMODEM SETTINGS ────────────────────────────────────
    //
    // These settings also govern XMODEM-1K and YMODEM because all
    // three protocols share the same `xmodem_*` config keys and the
    // same send/receive code path in `xmodem.rs`.

    pub(in crate::telnet) async fn xmodem_settings(&mut self) -> Result<(), std::io::Error> {
        self.xmodem_family_settings(
            "XMODEM SETTINGS",
            "gateway/config/xfer/xmodem",
            "XMODEM family",
        )
        .await
    }

    pub(in crate::telnet) async fn ymodem_settings(&mut self) -> Result<(), std::io::Error> {
        self.xmodem_family_settings(
            "YMODEM SETTINGS",
            "gateway/config/xfer/ymodem",
            "XMODEM family, shared",
        )
        .await
    }

    /// Shared renderer for the XMODEM / YMODEM settings pages.  Both
    /// protocols edit the same `xmodem_*` config keys, so the page
    /// differs only in its heading and breadcrumb.  A note under the
    /// status block calls out the shared-family behavior so operators
    /// aren't surprised when editing either page changes the other.
    pub(in crate::telnet) async fn xmodem_family_settings(
        &mut self,
        header: &str,
        breadcrumb: &str,
        applies_to: &str,
    ) -> Result<(), std::io::Error> {
        loop {
            let cfg = config::get_config();

            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow(header))).await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;

            self.send_line(&format!(
                "  Negotiate:      {} s",
                self.amber(&cfg.xmodem_negotiation_timeout.to_string())
            ))
            .await?;
            self.send_line(&format!(
                "  Retry interval: {} s",
                self.amber(&cfg.xmodem_negotiation_retry_interval.to_string())
            ))
            .await?;
            self.send_line(&format!(
                "  Block timeout:  {} s",
                self.amber(&cfg.xmodem_block_timeout.to_string())
            ))
            .await?;
            self.send_line(&format!(
                "  Max retries:    {}",
                self.amber(&cfg.xmodem_max_retries.to_string())
            ))
            .await?;
            self.send_line(&format!("  Applies to:     {}", self.dim(applies_to)))
                .await?;
            self.send_line("").await?;

            self.send_line(&format!(
                "  {}  Set negotiation timeout",
                self.cyan("N")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Set retry interval",
                self.cyan("I")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Set block timeout",
                self.cyan("B")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Set max retries",
                self.cyan("M")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Restart server",
                self.cyan("R")
            ))
            .await?;
            self.send_line("").await?;
            self.send_line(&format!(
                "  {}  {}",
                self.action_prompt("Q", "Back"),
                self.action_prompt("H", "Help")
            ))
            .await?;

            let prompt = format!("{}> ", self.cyan(breadcrumb));
            self.send(&prompt).await?;
            self.flush().await?;

            let input = match self.get_menu_input(false).await? {
                Some(s) if !s.is_empty() => s,
                _ => return Ok(()),
            };

            match input.as_str() {
                "n" => {
                    self.xmodem_set_numeric(
                        "Negotiation timeout",
                        "xmodem_negotiation_timeout",
                        cfg.xmodem_negotiation_timeout,
                        1,
                        300,
                        "seconds",
                    )
                    .await?;
                }
                "i" => {
                    self.xmodem_set_numeric(
                        "Retry interval",
                        "xmodem_negotiation_retry_interval",
                        cfg.xmodem_negotiation_retry_interval,
                        1,
                        60,
                        "seconds",
                    )
                    .await?;
                }
                "b" => {
                    self.xmodem_set_numeric(
                        "Block timeout",
                        "xmodem_block_timeout",
                        cfg.xmodem_block_timeout,
                        1,
                        120,
                        "seconds",
                    )
                    .await?;
                }
                "m" => {
                    self.xmodem_set_numeric(
                        "Max retries",
                        "xmodem_max_retries",
                        cfg.xmodem_max_retries as u64,
                        1,
                        100,
                        "retries",
                    )
                    .await?;
                }
                "r" => {
                    self.config_restart_server().await?;
                }
                "h" => {
                    self.xmodem_show_help().await?;
                }
                "q" => return Ok(()),
                _ => {
                    self.show_error("Press N, I, B, M, R, H, or Q.").await?;
                }
            }
        }
    }

    // ─── ZMODEM SETTINGS ────────────────────────────────────

    pub(in crate::telnet) async fn zmodem_settings(&mut self) -> Result<(), std::io::Error> {
        loop {
            let cfg = config::get_config();

            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow("ZMODEM SETTINGS")))
                .await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;

            self.send_line(&format!(
                "  Negotiate:      {} s",
                self.amber(&cfg.zmodem_negotiation_timeout.to_string())
            ))
            .await?;
            self.send_line(&format!(
                "  Retry interval: {} s",
                self.amber(&cfg.zmodem_negotiation_retry_interval.to_string())
            ))
            .await?;
            self.send_line(&format!(
                "  Frame timeout:  {} s",
                self.amber(&cfg.zmodem_frame_timeout.to_string())
            ))
            .await?;
            self.send_line(&format!(
                "  Max retries:    {}",
                self.amber(&cfg.zmodem_max_retries.to_string())
            ))
            .await?;
            self.send_line("").await?;

            self.send_line(&format!(
                "  {}  Set negotiation timeout",
                self.cyan("N")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Set retry interval",
                self.cyan("I")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Set frame timeout",
                self.cyan("F")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Set max retries",
                self.cyan("M")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Restart server",
                self.cyan("R")
            ))
            .await?;
            self.send_line("").await?;
            self.send_line(&format!(
                "  {}  {}",
                self.action_prompt("Q", "Back"),
                self.action_prompt("H", "Help")
            ))
            .await?;

            let prompt = format!("{}> ", self.cyan("gateway/config/xfer/zmodem"));
            self.send(&prompt).await?;
            self.flush().await?;

            let input = match self.get_menu_input(false).await? {
                Some(s) if !s.is_empty() => s,
                _ => return Ok(()),
            };

            match input.as_str() {
                "n" => {
                    self.xmodem_set_numeric(
                        "Negotiation timeout",
                        "zmodem_negotiation_timeout",
                        cfg.zmodem_negotiation_timeout,
                        1,
                        300,
                        "seconds",
                    )
                    .await?;
                }
                "i" => {
                    self.xmodem_set_numeric(
                        "Retry interval",
                        "zmodem_negotiation_retry_interval",
                        cfg.zmodem_negotiation_retry_interval,
                        1,
                        60,
                        "seconds",
                    )
                    .await?;
                }
                "f" => {
                    self.xmodem_set_numeric(
                        "Frame timeout",
                        "zmodem_frame_timeout",
                        cfg.zmodem_frame_timeout,
                        1,
                        120,
                        "seconds",
                    )
                    .await?;
                }
                "m" => {
                    self.xmodem_set_numeric(
                        "Max retries",
                        "zmodem_max_retries",
                        cfg.zmodem_max_retries as u64,
                        1,
                        100,
                        "retries",
                    )
                    .await?;
                }
                "r" => {
                    self.config_restart_server().await?;
                }
                "h" => {
                    self.zmodem_show_help().await?;
                }
                "q" => return Ok(()),
                _ => {
                    self.show_error("Press N, I, F, M, R, H, or Q.").await?;
                }
            }
        }
    }

    pub(in crate::telnet) async fn zmodem_show_help(&mut self) -> Result<(), std::io::Error> {
        let lines = Self::zmodem_help_lines(self.terminal_type == TerminalType::Petscii);
        self.show_help_page("ZMODEM SETTINGS HELP", lines).await
    }

    /// ZMODEM settings help, split by terminal width.  Associated fn so a unit
    /// test asserts the REAL lines fit 40 columns (see `punter_help_lines`).
    pub(in crate::telnet) fn zmodem_help_lines(petscii: bool) -> &'static [&'static str] {
        if petscii {
            &[
                "  Configure ZMODEM file transfer",
                "  settings.",
                "",
                "  N  Negotiation timeout: how",
                "     long to wait for ZRQINIT /",
                "     ZRINIT handshake",
                "  I  Retry interval: ZRINIT/",
                "     ZRQINIT re-send gap (def 5)",
                "  F  Frame timeout: per-frame",
                "     read timeout in transfer",
                "  M  Max retries for ZRQINIT /",
                "     ZRPOS / ZDATA frames",
                "  R  Restart the server",
                "",
                "  Takes effect on next transfer.",
            ]
        } else {
            &[
                "  Configure ZMODEM file transfer",
                "  settings.",
                "",
                "  N  Negotiation timeout: how long to",
                "     wait for the ZRQINIT / ZRINIT",
                "     handshake",
                "  I  Retry interval: seconds between",
                "     ZRINIT / ZRQINIT re-sends (def 5)",
                "  F  Frame timeout: per-frame read",
                "     timeout once a transfer is live",
                "  M  Max retries: retry cap for ZRQINIT,",
                "     ZRPOS, and ZDATA frames",
                "  R  Restart the server",
                "",
                "  Takes effect on next transfer.",
            ]
        }
    }

    // ─── PUNTER SETTINGS ────────────────────────────────────

    pub(in crate::telnet) async fn punter_settings(&mut self) -> Result<(), std::io::Error> {
        loop {
            let cfg = config::get_config();

            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow("PUNTER SETTINGS")))
                .await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;

            self.send_line(&format!(
                "  Block size:     {} bytes",
                self.amber(&cfg.punter_block_size.to_string())
            ))
            .await?;
            self.send_line(&format!(
                "  Negotiate:      {} s",
                self.amber(&cfg.punter_negotiation_timeout.to_string())
            ))
            .await?;
            self.send_line(&format!(
                "  Retry interval: {} s",
                self.amber(&cfg.punter_negotiation_retry_interval.to_string())
            ))
            .await?;
            self.send_line(&format!(
                "  Block timeout:  {} s",
                self.amber(&cfg.punter_block_timeout.to_string())
            ))
            .await?;
            self.send_line(&format!(
                "  Max retries:    {}",
                self.amber(&cfg.punter_max_retries.to_string())
            ))
            .await?;
            self.send_line(&format!(
                "  Bad-blk limit:  {} rounds",
                self.amber(&cfg.punter_max_bad_rounds.to_string())
            ))
            .await?;
            self.send_line("").await?;

            self.send_line(&format!(
                "  {}  Set block size",
                self.cyan("B")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Set negotiation timeout",
                self.cyan("N")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Set retry interval",
                self.cyan("I")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Set block timeout",
                self.cyan("F")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Set max retries",
                self.cyan("M")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Set bad-block limit",
                self.cyan("G")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Hangup on fail: {}",
                self.cyan("D"),
                self.amber(if cfg.punter_hangup_on_failure { "on" } else { "off" })
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Restart server",
                self.cyan("R")
            ))
            .await?;
            self.send_line("").await?;
            self.send_line(&format!(
                "  {}  {}",
                self.action_prompt("Q", "Back"),
                self.action_prompt("H", "Help")
            ))
            .await?;

            let prompt = format!("{}> ", self.cyan("gateway/config/xfer/punter"));
            self.send(&prompt).await?;
            self.flush().await?;

            let input = match self.get_menu_input(false).await? {
                Some(s) if !s.is_empty() => s,
                _ => return Ok(()),
            };

            match input.as_str() {
                "b" => {
                    self.xmodem_set_numeric(
                        "Block size",
                        "punter_block_size",
                        cfg.punter_block_size as u64,
                        8,
                        255,
                        "bytes",
                    )
                    .await?;
                }
                "n" => {
                    self.xmodem_set_numeric(
                        "Negotiation timeout",
                        "punter_negotiation_timeout",
                        cfg.punter_negotiation_timeout,
                        1,
                        300,
                        "seconds",
                    )
                    .await?;
                }
                "i" => {
                    self.xmodem_set_numeric(
                        "Retry interval",
                        "punter_negotiation_retry_interval",
                        cfg.punter_negotiation_retry_interval,
                        1,
                        60,
                        "seconds",
                    )
                    .await?;
                }
                "f" => {
                    self.xmodem_set_numeric(
                        "Block timeout",
                        "punter_block_timeout",
                        cfg.punter_block_timeout,
                        1,
                        120,
                        "seconds",
                    )
                    .await?;
                }
                "m" => {
                    self.xmodem_set_numeric(
                        "Max retries",
                        "punter_max_retries",
                        cfg.punter_max_retries as u64,
                        1,
                        100,
                        "retries",
                    )
                    .await?;
                }
                "g" => {
                    self.xmodem_set_numeric(
                        "Bad-block limit",
                        "punter_max_bad_rounds",
                        cfg.punter_max_bad_rounds as u64,
                        1,
                        u64::from(config::PUNTER_MAX_BAD_ROUNDS_MAX),
                        "rounds",
                    )
                    .await?;
                }
                "d" => {
                    // Shared generic bool-toggle helper (despite the name).
                    self.kermit_toggle_bool(
                        "Hangup on failure",
                        "punter_hangup_on_failure",
                        cfg.punter_hangup_on_failure,
                    )
                    .await?;
                }
                "r" => {
                    self.config_restart_server().await?;
                }
                "h" => {
                    self.punter_show_help().await?;
                }
                "q" => return Ok(()),
                _ => {
                    self.show_error("Press B, N, I, F, M, G, D, R, H, or Q.").await?;
                }
            }
        }
    }

    pub(in crate::telnet) async fn punter_show_help(&mut self) -> Result<(), std::io::Error> {
        let lines = Self::punter_help_lines(self.terminal_type == TerminalType::Petscii);
        self.show_help_page("PUNTER SETTINGS HELP", lines).await
    }

    /// Punter settings help text, split by terminal width.  An associated fn
    /// (no `self`) so a unit test can assert the PETSCII variant fits 40
    /// columns against the real lines — no duplicated copy to drift from.
    pub(in crate::telnet) fn punter_help_lines(petscii: bool) -> &'static [&'static str] {
        if petscii {
            &[
                "  Configure PUNTER (C1) file",
                "  transfer settings.  C1 is the",
                "  protocol CCGMS and Novaterm",
                "  speak on Commodore BBSes.",
                "",
                "  B  Block size in bytes (8-255).",
                "     255 = native max; lower for",
                "     noisy lines (40 floor)",
                "  N  Negotiation timeout: wait for",
                "     the peer's first code",
                "  I  Retry interval: code re-send",
                "     gap during negotiation",
                "  F  Block timeout: per-block read",
                "     timeout in transfer",
                "  M  Max retries per code / block",
                "",
                "  G  Bad-block limit: how many",
                "     corrupt-block resends before",
                "     giving up (vs M, per-code)",
                "  D  Hang up on failure: drop",
                "     carrier so a stranded C64",
                "     exits (C1 has no abort)",
                "  R  Restart the server",
                "",
                "  Takes effect on next transfer.",
            ]
        } else {
            &[
                "  Configure PUNTER (C1) file transfer",
                "  settings.  C1 is the protocol CCGMS /",
                "  Novaterm speak on Commodore BBSes.",
                "",
                "  B  Block size in bytes (8-255). 255 is",
                "     the native max; lower it toward 40",
                "     for noisy lines",
                "  N  Negotiation timeout: how long to",
                "     wait for the peer's first code",
                "  I  Retry interval: seconds between",
                "     handshake-code re-sends",
                "  F  Block timeout: per-block read",
                "     timeout once a transfer is live",
                "  M  Max retries: retry cap per code / block",
                "",
                "  G  Bad-block limit: consecutive corrupt-block",
                "     resends tolerated before giving up (kept higher",
                "     than M; a real C64 peer never caps these, so a",
                "     low value makes the gateway quit and strand it)",
                "  D  Hang up on failure: drop carrier when a transfer",
                "     gives up so a stranded C64 exits (C1 has no",
                "     in-band abort). Ends the whole session.",
                "  R  Restart the server",
                "",
                "  Takes effect on next transfer.",
            ]
        }
    }

    // ─── KERMIT SETTINGS ────────────────────────────────────
    //
    // Kermit has the largest configuration surface of any of the
    // file-transfer protocols.  We split it across three pages of
    // status (timeouts/retries, packet/window/check, capability bits)
    // since not all of it fits in PETSCII's 22 rows.

    /// Top-level Kermit settings entry point.  The screen is split into
    /// two pages so each fits within the PETSCII 22-row × 40-col budget:
    /// a read-only Status page and an editable Settings menu.  `M` on
    /// the Status page jumps to Settings; `V` on the Settings menu jumps
    /// back to Status; `Q` on either exits to File Transfer.
    pub(in crate::telnet) async fn kermit_settings(&mut self) -> Result<(), std::io::Error> {
        let mut on_status = true;
        loop {
            let nav = if on_status {
                self.kermit_status_page().await?
            } else {
                self.kermit_settings_menu_page().await?
            };
            match nav {
                KermitPageNav::Switch => on_status = !on_status,
                KermitPageNav::Back => return Ok(()),
            }
        }
    }

    /// Render the read-only Kermit status page.  Returns `Switch` when
    /// the operator presses `M` (jump to the editable Settings menu),
    /// `Back` on `Q`.  `H` shows help and re-renders.  Designed to fit
    /// PETSCII 22×40 with all values at their realistic max widths
    /// (5-digit timeouts, 4-digit max-packet, 2-digit window, etc.).
    pub(in crate::telnet) async fn kermit_status_page(&mut self) -> Result<KermitPageNav, std::io::Error> {
        loop {
            let cfg = config::get_config();
            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow("KERMIT STATUS")))
                .await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;

            let idle_display = if cfg.kermit_idle_timeout == 0 {
                "off".to_string()
            } else {
                format!("{} s", cfg.kermit_idle_timeout)
            };
            self.send_line(&format!(
                "  Negotiate: {} s",
                self.amber(&cfg.kermit_negotiation_timeout.to_string())
            ))
            .await?;
            self.send_line(&format!(
                "  Packet: {} s    Retries: {}",
                self.amber(&cfg.kermit_packet_timeout.to_string()),
                self.amber(&cfg.kermit_max_retries.to_string()),
            ))
            .await?;
            self.send_line(&format!(
                "  Idle: {}",
                self.amber(&idle_display)
            ))
            .await?;
            self.send_line(&format!(
                "  Max packet: {}   Window: {}",
                self.amber(&cfg.kermit_max_packet_length.to_string()),
                self.amber(&cfg.kermit_window_size.to_string()),
            ))
            .await?;
            self.send_line(&format!(
                "  Block check: {}    Long: {}",
                self.amber(&cfg.kermit_block_check_type.to_string()),
                self.amber(if cfg.kermit_long_packets { "on" } else { "off" }),
            ))
            .await?;
            self.send_line(&format!(
                "  Sliding: {}    Streaming: {}",
                self.amber(if cfg.kermit_sliding_windows { "on" } else { "off" }),
                self.amber(if cfg.kermit_streaming { "on" } else { "off" }),
            ))
            .await?;
            self.send_line(&format!(
                "  Attributes: {}    Repeat: {}",
                self.amber(if cfg.kermit_attribute_packets { "on" } else { "off" }),
                self.amber(if cfg.kermit_repeat_compression { "on" } else { "off" }),
            ))
            .await?;
            self.send_line(&format!(
                "  8-bit quote: {}",
                self.amber(&cfg.kermit_8bit_quote)
            ))
            .await?;
            self.send_line(&format!(
                "  Locking: {}    Resume: {}",
                self.amber(if cfg.kermit_locking_shifts { "on" } else { "off" }),
                self.amber(if cfg.kermit_resume_partial { "on" } else { "off" }),
            ))
            .await?;
            self.send_line(&format!(
                "  Resume age: {} h",
                self.amber(&cfg.kermit_resume_max_age_hours.to_string())
            ))
            .await?;
            self.send_line(&format!(
                "  Wait for rx: {}",
                self.amber(if cfg.kermit_wait_for_receiver { "on" } else { "off" }),
            ))
            .await?;
            self.send_line(&format!(
                "  ATDT KERMIT: {}",
                self.amber(if cfg.allow_atdt_kermit { "enabled" } else { "disabled" })
            ))
            .await?;
            self.send_line("").await?;
            self.send_line(&format!(
                "  {}  Settings   {}  {}",
                self.cyan("M"),
                self.action_prompt("Q", "Back"),
                self.action_prompt("H", "Help")
            ))
            .await?;

            let prompt = format!("{}> ", self.cyan("gateway/config/xfer/kermit"));
            self.send(&prompt).await?;
            self.flush().await?;

            let input = match self.get_menu_input(false).await? {
                Some(s) if !s.is_empty() => s,
                _ => return Ok(KermitPageNav::Back),
            };

            match input.as_str() {
                "m" => return Ok(KermitPageNav::Switch),
                "q" => return Ok(KermitPageNav::Back),
                "h" => self.kermit_show_help().await?,
                _ => self.show_error("Press M, Q, or H.").await?,
            }
        }
    }

    /// Render the editable Kermit settings menu.  Returns `Switch` when
    /// the operator presses `V` (jump back to the Status page), `Back`
    /// on `Q`.  Action keys (N/P/X/M/W/C/L/S/T/A/E/I/8/R/K) dispatch to
    /// the same setters the original combined screen used.  Labels are
    /// abbreviated to fit PETSCII 40-col with the standard column-22
    /// two-keys-per-row alignment.
    pub(in crate::telnet) async fn kermit_settings_menu_page(
        &mut self,
    ) -> Result<KermitPageNav, std::io::Error> {
        loop {
            let cfg = config::get_config();
            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow("KERMIT SETTINGS")))
                .await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;

            self.send_line(&format!(
                "  {}  Negotiate        {}  Packet timeout",
                self.cyan("N"),
                self.cyan("P")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Max retries      {}  Max length",
                self.cyan("X"),
                self.cyan("M")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Window size      {}  Block check",
                self.cyan("W"),
                self.cyan("C")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Long packets     {}  Sliding wins",
                self.cyan("L"),
                self.cyan("S")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Streaming        {}  Attributes",
                self.cyan("T"),
                self.cyan("A")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Repeat compr     {}  Idle timeout",
                self.cyan("E"),
                self.cyan("I"),
            ))
            .await?;
            self.send_line(&format!(
                "  {}  8-bit quote      {}  Restart server",
                self.cyan("8"),
                self.cyan("R")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Locking shifts   {}  Resume uploads",
                self.cyan("F"),
                self.cyan("U")
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Resume max age   {}  ATDT KERMIT",
                self.cyan("D"),
                self.cyan("K"),
            ))
            .await?;
            self.send_line(&format!(
                "  {}  Wait for rx",
                self.cyan("G"),
            ))
            .await?;
            self.send_line("").await?;
            self.send_line(&format!(
                "  {}  Status   {}  {}",
                self.cyan("V"),
                self.action_prompt("Q", "Back"),
                self.action_prompt("H", "Help")
            ))
            .await?;

            let prompt = format!("{}> ", self.cyan("gateway/config/xfer/kermit"));
            self.send(&prompt).await?;
            self.flush().await?;

            let input = match self.get_menu_input(false).await? {
                Some(s) if !s.is_empty() => s,
                _ => return Ok(KermitPageNav::Back),
            };

            match input.as_str() {
                "v" => return Ok(KermitPageNav::Switch),
                "q" => return Ok(KermitPageNav::Back),
                "n" => {
                    self.xmodem_set_numeric(
                        "Negotiation timeout",
                        "kermit_negotiation_timeout",
                        cfg.kermit_negotiation_timeout,
                        1,
                        300,
                        "seconds",
                    )
                    .await?;
                }
                "p" => {
                    self.xmodem_set_numeric(
                        "Packet timeout",
                        "kermit_packet_timeout",
                        cfg.kermit_packet_timeout,
                        1,
                        120,
                        "seconds",
                    )
                    .await?;
                }
                "x" => {
                    self.xmodem_set_numeric(
                        "Max retries",
                        "kermit_max_retries",
                        cfg.kermit_max_retries as u64,
                        1,
                        20,
                        "retries",
                    )
                    .await?;
                }
                "m" => {
                    self.xmodem_set_numeric(
                        "Max packet length",
                        "kermit_max_packet_length",
                        cfg.kermit_max_packet_length as u64,
                        10,
                        9024,
                        "bytes",
                    )
                    .await?;
                }
                "w" => {
                    self.xmodem_set_numeric(
                        "Window size",
                        "kermit_window_size",
                        cfg.kermit_window_size as u64,
                        1,
                        31,
                        "packets",
                    )
                    .await?;
                }
                "c" => {
                    self.xmodem_set_numeric(
                        "Block check type",
                        "kermit_block_check_type",
                        cfg.kermit_block_check_type as u64,
                        1,
                        3,
                        "(1/2/3)",
                    )
                    .await?;
                }
                "l" => {
                    self.kermit_toggle_bool(
                        "Long packets",
                        "kermit_long_packets",
                        cfg.kermit_long_packets,
                    )
                    .await?;
                }
                "s" => {
                    self.kermit_toggle_bool(
                        "Sliding windows",
                        "kermit_sliding_windows",
                        cfg.kermit_sliding_windows,
                    )
                    .await?;
                }
                "t" => {
                    self.kermit_toggle_bool(
                        "Streaming",
                        "kermit_streaming",
                        cfg.kermit_streaming,
                    )
                    .await?;
                }
                "a" => {
                    self.kermit_toggle_bool(
                        "Attribute packets",
                        "kermit_attribute_packets",
                        cfg.kermit_attribute_packets,
                    )
                    .await?;
                }
                "e" => {
                    self.kermit_toggle_bool(
                        "Repeat compression",
                        "kermit_repeat_compression",
                        cfg.kermit_repeat_compression,
                    )
                    .await?;
                }
                "i" => {
                    // 0 disables; 86400 (1 day) is a generous upper
                    // bound that still bounds memory growth from any
                    // peer-supplied state we might accumulate per
                    // session.
                    self.xmodem_set_numeric(
                        "Idle timeout",
                        "kermit_idle_timeout",
                        cfg.kermit_idle_timeout,
                        0,
                        86400,
                        "seconds (0 = disabled)",
                    )
                    .await?;
                }
                "8" => {
                    let next = match cfg.kermit_8bit_quote.as_str() {
                        "auto" => "on",
                        "on" => "off",
                        _ => "auto",
                    };
                    let key = "kermit_8bit_quote".to_string();
                    let v = next.to_string();
                    tokio::task::spawn_blocking(move || {
                        config::update_config_value(&key, &v);
                    })
                    .await
                    .ok();
                    self.send_line("").await?;
                    self.send_line(&format!(
                        "  {}",
                        self.green(&format!("8-bit quote set to {}.", next))
                    ))
                    .await?;
                    self.send_line("").await?;
                    self.send("  Press any key to continue.").await?;
                    self.flush().await?;
                    self.wait_for_key().await?;
                }
                "r" => {
                    self.config_restart_server().await?;
                }
                "k" => {
                    self.kermit_toggle_atdt_kermit(cfg.allow_atdt_kermit).await?;
                }
                "f" => {
                    self.kermit_toggle_bool(
                        "Locking shifts",
                        "kermit_locking_shifts",
                        cfg.kermit_locking_shifts,
                    )
                    .await?;
                }
                "u" => {
                    self.kermit_toggle_bool(
                        "Resume partial files",
                        "kermit_resume_partial",
                        cfg.kermit_resume_partial,
                    )
                    .await?;
                }
                "g" => {
                    self.kermit_toggle_bool(
                        "Wait for receiver NAK on download",
                        "kermit_wait_for_receiver",
                        cfg.kermit_wait_for_receiver,
                    )
                    .await?;
                }
                "d" => {
                    self.xmodem_set_numeric(
                        "Resume max age",
                        "kermit_resume_max_age_hours",
                        cfg.kermit_resume_max_age_hours as u64,
                        1,
                        u64::from(config::KERMIT_RESUME_MAX_AGE_HOURS_MAX),
                        "hours",
                    )
                    .await?;
                }
                "h" => {
                    self.kermit_show_help().await?;
                }
                _ => {
                    self.show_error("Press a listed key, V, R, K, H, or Q.")
                        .await?;
                }
            }
        }
    }

    /// Toggle `allow_atdt_kermit`.  When enabling, show a full-screen
    /// security warning and prompt for explicit Y/N confirmation —
    /// flipping this on lets serial callers reach Kermit server mode
    /// without going through the telnet auth gate, so we want the
    /// operator's intent on the record.  Disabling is one-click safe
    /// (no popup): tightening security never needs a confirmation.
    /// On confirmation (or unconditional disable), persist immediately
    /// via `update_config_value` so the change takes effect for the
    /// next ATDT without a server restart.
    pub(in crate::telnet) async fn kermit_toggle_atdt_kermit(
        &mut self,
        currently_enabled: bool,
    ) -> Result<(), std::io::Error> {
        if currently_enabled {
            // Disable path — no confirmation needed.
            tokio::task::spawn_blocking(move || {
                config::update_config_value("allow_atdt_kermit", "false");
            })
            .await
            .ok();
            self.send_line("").await?;
            self.send_line(&format!(
                "  {}",
                self.green("ATDT KERMIT disabled.")
            ))
            .await?;
            self.send_line("").await?;
            self.send("  Press any key to continue.").await?;
            self.flush().await?;
            self.wait_for_key().await?;
            return Ok(());
        }

        // Enable path — full-screen warning, Y/N prompt.
        let confirmed = self.confirm_security_warning("allow_atdt_kermit", "Enable ATDT KERMIT?").await?;
        if confirmed {
            tokio::task::spawn_blocking(move || {
                config::update_config_value("allow_atdt_kermit", "true");
            })
            .await
            .ok();
            self.send_line(&format!(
                "  {}",
                self.green("ATDT KERMIT enabled.")
            ))
            .await?;
        } else {
            self.send_line(&format!(
                "  {}",
                self.dim("ATDT KERMIT left disabled.")
            ))
            .await?;
        }
        self.send_line("").await?;
        self.send("  Press any key to continue.").await?;
        self.flush().await?;
        self.wait_for_key().await?;
        Ok(())
    }

    /// Helper: flip a Kermit boolean config key, persist, and confirm.
    pub(in crate::telnet) async fn kermit_toggle_bool(
        &mut self,
        label: &str,
        key: &str,
        current: bool,
    ) -> Result<(), std::io::Error> {
        let next = !current;
        let k = key.to_string();
        let v = next.to_string();
        tokio::task::spawn_blocking(move || {
            config::update_config_value(&k, &v);
        })
        .await
        .ok();
        self.send_line("").await?;
        self.send_line(&format!(
            "  {}",
            self.green(&format!(
                "{} {}.",
                label,
                if next { "enabled" } else { "disabled" }
            ))
        ))
        .await?;
        self.send_line("").await?;
        self.send("  Press any key to continue.").await?;
        self.flush().await?;
        self.wait_for_key().await?;
        Ok(())
    }

    pub(in crate::telnet) async fn kermit_show_help(&mut self) -> Result<(), std::io::Error> {
        let lines = Self::kermit_help_lines(self.terminal_type == TerminalType::Petscii);
        self.show_help_page("KERMIT SETTINGS HELP", lines).await
    }

    /// Kermit settings help, split by terminal width.  Associated fn so a unit
    /// test asserts the REAL lines fit 40 columns (see `punter_help_lines`).
    pub(in crate::telnet) fn kermit_help_lines(petscii: bool) -> &'static [&'static str] {
        if petscii {
            &[
                "  Configure Kermit transfer",
                "  parameters.  Negotiated with",
                "  the peer at session start.",
                "",
                "  N  Negotiate timeout (Send-Init)",
                "  P  Per-packet timeout",
                "  X  Max retries per packet",
                "  M  Max packet length",
                "  W  Sliding window size",
                "  C  Block check type 1/2/3",
                "  L/S/T/A/E/G  toggles",
                "  I  Idle timeout (0 = none)",
                "  8  cycle 8-bit quote mode",
                "  F  locking-shift toggle",
                "  U  resume partial files",
                "  D  resume max age (hours)",
                "  K  ATDT KERMIT toggle",
                "     (bypasses security)",
                "",
                "  Streaming works only between",
                "  two gateways; other Kermits",
                "  use sliding windows.",
            ]
        } else {
            &[
                "  Configure Kermit transfer parameters.",
                "  These are advertised in our Send-Init;",
                "  the peer's response narrows the session",
                "  to the intersection of capabilities.",
                "",
                "  N  Negotiate timeout (Send-Init handshake)",
                "  P  Per-packet read timeout",
                "  X  Max retries per packet (NAK / timeout)",
                "  M  Max packet length we'll advertise",
                "  W  Sliding-window size (1=stop-and-wait)",
                "  C  Block check type: 1=6-bit, 2=12-bit, 3=CRC-16",
                "",
                "  L  Long-packet capability",
                "  S  Sliding-window capability",
                "  T  Streaming capability",
                "  A  Attribute-packet capability",
                "  E  Repeat-count compression",
                "  I  Idle timeout in seconds (0 = none)",
                "  G  Wait for the receiver's NAK on download",
                "  8  8-bit quote: auto / on / off",
                "  F  Locking-shift (SO/SI) capability for",
                "     8-bit data over 7-bit links",
                "",
                "  U  Resume partial files, when the sender",
                "     asks; a cut-off binary upload is kept",
                "  D  Resume max age in hours: ignore on-disk",
                "     partials older than this when resuming",
                "  K  Allow ATDT KERMIT from either serial",
                "     port's modem (bypasses security_enabled",
                "     auth gate; prompts for explicit Y/N",
                "     before enabling)",
                "",
                "  Streaming works only between two gateways.",
                "  Disable when bridging to flaky serial.",
            ]
        }
    }

    pub(in crate::telnet) async fn xmodem_set_dir(&mut self, current: &str) -> Result<(), std::io::Error> {
        // Both path lines are truncated to the screen, the way the log-file
        // submenu already truncates `log_file`: a transfer dir is unbounded
        // (`/var/lib/ethernetgateway/transfer` is 33 chars before the label)
        // and `send_line` does not wrap, so a real path broke mid-name on a
        // C64.  Same class as the numeric confirmations, found by measuring
        // the rest of this file after fixing those.
        let content = self.confirmation_content_width();
        let path_w = content.saturating_sub("Current directory: ".len());
        self.send_line("").await?;
        self.send_line(&format!(
            "  Current directory: {}",
            self.amber(&crate::webbrowser::truncate_path_to_width(current, path_w))
        ))
        .await?;
        self.send("  New directory: ").await?;
        self.flush().await?;

        // The letters typed (`typed_text`): a folder named with an `é`.
        let input = match self.get_line_input().await? {
            Some(s) if !s.is_empty() => self.typed_text(&s),
            _ => return Ok(()),
        };

        let v = input.clone();
        tokio::task::spawn_blocking(move || {
            config::update_config_value("transfer_dir", &v);
        })
        .await
        .ok();
        self.send_line("").await?;
        let shown_w = content.saturating_sub("Transfer dir set to: ".len());
        self.send_line(&format!(
            "  {}",
            self.green(&format!(
                "Transfer dir set to: {}",
                crate::webbrowser::truncate_path_to_width(&input, shown_w)
            ))
        ))
        .await?;
        self.send_line("").await?;
        self.send("  Press any key to continue.").await?;
        self.flush().await?;
        self.wait_for_key().await?;
        Ok(())
    }

    /// Usable width for a confirmation line, i.e. the screen minus the
    /// two-space indent every one of them carries.
    pub(in crate::telnet) fn confirmation_content_width(&self) -> usize {
        let screen = if self.terminal_type == TerminalType::Petscii {
            PETSCII_WIDTH
        } else {
            80
        };
        screen - 2
    }

    pub(in crate::telnet) async fn xmodem_set_numeric(
        &mut self,
        label: &str,
        key: &str,
        current: u64,
        min: u64,
        max: u64,
        unit: &str,
    ) -> Result<(), std::io::Error> {
        self.send_line("").await?;
        self.send_line(&format!(
            "  Current {}: {}",
            label.to_lowercase(),
            self.amber(&current.to_string())
        ))
        .await?;
        self.send(&format!("  New value ({}-{}): ", min, max)).await?;
        self.flush().await?;

        let input = match self.get_line_input().await? {
            Some(s) if !s.is_empty() => s,
            _ => return Ok(()),
        };

        if let Ok(val) = input.parse::<u64>() {
            if val >= min && val <= max {
                let k = key.to_string();
                let v = val.to_string();
                tokio::task::spawn_blocking(move || {
                    config::update_config_value(&k, &v);
                })
                .await
                .ok();
                self.send_line("").await?;
                // Composed by a width-aware helper rather than inline: this
                // confirmation is ONE unwrapped line, and five call sites were
                // quietly overflowing a 40-column PETSCII screen (the worst,
                // Kermit's idle timeout, at 51 chars). Fixing it here rather
                // than in each caller means a future caller cannot reintroduce
                // it — see `numeric_confirmation_lines`.
                let content_width = self.confirmation_content_width();
                for line in numeric_confirmation_lines(label, val, unit, content_width) {
                    self.send_line(&format!("  {}", self.green(&line))).await?;
                }
                self.send_line("").await?;
                self.send("  Press any key to continue.").await?;
                self.flush().await?;
                self.wait_for_key().await?;
            } else {
                self.show_error(&format!("Value must be {}-{}.", min, max)).await?;
            }
        } else {
            self.show_error("Invalid number.").await?;
        }
        Ok(())
    }

    pub(in crate::telnet) async fn xmodem_show_help(&mut self) -> Result<(), std::io::Error> {
        let lines = Self::xmodem_help_lines(self.terminal_type == TerminalType::Petscii);
        self.show_help_page("XMODEM SETTINGS HELP", lines).await
    }

    /// XMODEM-family settings help, split by terminal width.  An associated fn
    /// (no `self`) so a unit test asserts the REAL lines fit 40 columns —
    /// matching `punter_help_lines`, with no duplicated copy to drift.
    pub(in crate::telnet) fn xmodem_help_lines(petscii: bool) -> &'static [&'static str] {
        if petscii {
            &[
                "  Configure XMODEM family transfer",
                "  settings. Shared with XMODEM-1K",
                "  and YMODEM.",
                "",
                "  N  Negotiation timeout: how",
                "     long to wait for transfer",
                "     to begin",
                "  I  Retry interval: C/NAK poke",
                "     gap (spec ~10 s, def 7 s)",
                "  B  Block timeout: how long to",
                "     wait for each block",
                "  M  Max retries per block",
                "  R  Restart the server",
                "",
                "  Takes effect on next transfer.",
            ]
        } else {
            &[
                "  Configure XMODEM family transfer",
                "  settings. Shared with XMODEM-1K and",
                "  YMODEM (same protocol code path).",
                "",
                "  N  Negotiation timeout: how long to",
                "     wait for a transfer to begin",
                "  I  Retry interval: seconds between",
                "     C/NAK pokes during the handshake",
                "     (spec suggests ~10, default 7)",
                "  B  Block timeout: how long to wait",
                "     for each data block",
                "  M  Max retries: retry limit per block",
                "  R  Restart the server",
                "",
                "  Takes effect on next transfer.",
            ]
        }
    }

    // ─── TROUBLESHOOTING ────────────────────────────────────

    pub(in crate::telnet) fn client_type_label(&self) -> &'static str {
        if self.is_relay {
            "Relay (slave)"
        } else if self.is_ssh {
            "SSH"
        } else if self.is_serial {
            "Serial modem"
        } else if self.telnet_negotiated {
            "Telnet"
        } else {
            "Raw TCP"
        }
    }

    pub(in crate::telnet) fn terminal_type_label(&self) -> &'static str {
        match self.terminal_type {
            TerminalType::Petscii => "PETSCII",
            TerminalType::Ansi => "ANSI",
            TerminalType::Ascii => "ASCII",
        }
    }

    pub(in crate::telnet) async fn troubleshooting(&mut self) -> Result<(), std::io::Error> {
        self.clear_screen().await?;
        let sep = self.separator();
        self.send_line(&sep).await?;
        self.send_line(&format!(
            "  {}",
            self.yellow("CHARACTER TROUBLESHOOTING")
        ))
        .await?;
        self.send_line(&sep).await?;
        self.send_line("").await?;
        self.send_line(&format!(
            "  Client:   {}",
            self.cyan(self.client_type_label())
        ))
        .await?;
        self.send_line(&format!(
            "  Terminal: {}",
            self.cyan(self.terminal_type_label())
        ))
        .await?;
        self.send_line(&format!(
            "  IAC esc:  {}",
            self.cyan(if self.xmodem_iac { "On" } else { "Off" })
        ))
        .await?;
        self.send_line("").await?;
        self.send_line("  Press any key to see its hex value.")
            .await?;
        let esc_label = match self.terminal_type {
            TerminalType::Petscii => "<-",
            _ => "ESC",
        };
        self.send_line(&format!(
            "  Press {} twice to return to menu.",
            self.cyan(esc_label)
        ))
        .await?;
        self.send_line("").await?;
        // PETSCII width minus 1 — same auto-wrap reason as `separator()`.
        self.send_line(&self.yellow(&"-".repeat(
            if self.terminal_type == TerminalType::Petscii { PETSCII_WIDTH - 1 } else { 56 }
        )))
        .await?;
        self.send_line("").await?;
        self.flush().await?;

        let mut last_was_esc = false;
        // Said once per visit to this screen, not once per keypress.
        let mut warned_shift = false;

        loop {
            let byte = match self.read_byte_filtered().await? {
                Some(b) => b,
                None => return Ok(()),
            };

            let name = match byte {
                0x00 => "NUL",
                0x01 => "SOH",
                0x02 => "STX",
                0x03 => "ETX",
                0x04 => "EOT",
                0x05 => "ENQ",
                0x06 => "ACK",
                0x07 => "BEL",
                0x08 => "BS",
                0x09 => "TAB",
                0x0A => "LF",
                0x0B => "VT",
                0x0C => "FF",
                0x0D => "CR",
                0x0E => "SO",
                0x0F => "SI",
                0x10 => "DLE",
                0x11 => "DC1",
                0x12 => "DC2",
                0x13 => "DC3",
                0x14 => "DC4/C64-DEL",
                0x15 => "NAK",
                0x16 => "SYN",
                0x17 => "ETB",
                0x18 => "CAN",
                0x19 => "EM",
                0x1A => "SUB",
                0x1B => "ESC",
                0x1C => "FS",
                0x1D => "GS/C64-RIGHT",
                0x1E => "RS",
                0x1F => "US",
                0x7F => "DEL",
                0x91 => "C64-UP",
                0x93 => "C64-CLR",
                0x9D => "C64-LEFT",
                _ => "",
            };

            // **A shifted Commodore key must say so.**  The named list above
            // covers the control codes and the cursor keys; everything in the
            // C64's shifted/graphics set fell through to a bare hex number,
            // and that cost a real diagnosis: reported 2026-09-05 as "+ and -
            // do not work", the key test answered `0xDB` and `0xDD` and left
            // the operator to work out that both were shifted.
            //
            // The trap is that SHIFT LOCK is a *latching* key and its effect
            // is **asymmetric**: shifted letters (0xC1-0xDA) are translated
            // back to ASCII by every path in this program, so menus keep
            // working, while shifted punctuation has no such mapping and
            // silently matches nothing.  A caller therefore sees most of the
            // product work and two keys die, which reads as a bug in those
            // two keys.  Naming the byte turns that into a one-second answer.
            //
            // The letter is derived (byte - 0x80), not tabulated: a table of
            // the shifted punctuation would have to be measured key by key
            // off a real machine, and only two entries of it are -- SHIFT+`+`
            // is 0xDB and SHIFT+`-` is 0xDD, measured on Ricky's C64.  So the
            // rest is reported as "shifted" without naming a key it might get
            // wrong.
            let shifted_letter = (0xC1..=0xDA).contains(&byte);
            let shifted_other = matches!(byte, 0xA1..=0xBF | 0xDB..=0xDF);
            let display = if shifted_letter {
                format!("  Key: {} ({:3}) = C64 SHIFT-{}",
                    self.cyan(&format!("0x{:02X}", byte)), byte,
                    (byte - 0x80) as char)
            } else if shifted_other {
                format!("  Key: {} ({:3}) = C64 shifted key",
                    self.cyan(&format!("0x{:02X}", byte)), byte)
            } else if !name.is_empty() {
                format!("  Key: {} ({:3}) = {}",
                    self.cyan(&format!("0x{:02X}", byte)), byte, name)
            } else if (0x20..=0x7E).contains(&byte) {
                format!("  Key: {} ({:3}) = '{}'",
                    self.cyan(&format!("0x{:02X}", byte)), byte, byte as char)
            } else {
                format!("  Key: {} ({:3})",
                    self.cyan(&format!("0x{:02X}", byte)), byte)
            };
            self.send_line(&display).await?;
            // Said once, and only once a shifted key has actually arrived --
            // an operator pressing ordinary keys should not be nagged about a
            // latch that is not down.
            if (shifted_letter || shifted_other) && !warned_shift {
                warned_shift = true;
                self.send_line(&format!(
                    "  {}",
                    self.amber("Shifted. Is SHIFT LOCK down?")
                ))
                .await?;
            }
            self.flush().await?;

            if is_esc_key(byte, self.terminal_type == TerminalType::Petscii) {
                if last_was_esc {
                    self.send_line("").await?;
                    self.send_line("  Returning to main menu...").await?;
                    self.flush().await?;
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    return Ok(());
                }
                last_was_esc = true;
            } else {
                last_was_esc = false;
            }
        }
    }
}
