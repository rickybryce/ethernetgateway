//! AI chat client UI: Groq prompt/response loop and paginated answer
//! display.
//!
//! Split out of `telnet/mod.rs`; behaviour unchanged.

use super::*;

impl TelnetSession {
    // ─── AI CHAT ────────────────────────────────────────────

    /// Lines of answer content per page (screen minus header/footer).
    pub(in crate::telnet) const PAGE_CONTENT_LINES: usize = 14;

    /// How wide an answer line may be before its two-space indent.  **The last
    /// column stays empty**: a C64 (and an ADM-3A-style terminal at 80) wraps
    /// the moment a character lands in it, so a full-width line plus its CRLF
    /// is two rows, and a page of them pushed the header off the screen.  The
    /// same `- 1` the browser's `web_content_width` and `separator` take.
    pub(in crate::telnet) fn ai_content_width(petscii: bool) -> usize {
        let screen = if petscii { PETSCII_WIDTH } else { 80 };
        screen - 1 - 2
    }

    pub(in crate::telnet) async fn ai_chat(&mut self, api_key: &str) -> Result<(), std::io::Error> {
        let content_width = Self::ai_content_width(self.terminal_type == TerminalType::Petscii);

        self.clear_screen().await?;
        let sep = self.separator();
        self.send_line(&sep).await?;
        self.send_line(&format!("  {}", self.yellow("AI CHAT")))
            .await?;
        self.send_line(&sep).await?;
        self.send_line("").await?;
        self.send_line(&format!(
            "  {}",
            self.dim("Type a question, or Q to exit.")
        ))
        .await?;
        self.send_line("").await?;
        self.send(&format!("  {}: ", self.cyan("Q")))
            .await?;
        self.flush().await?;

        // The letters typed (`typed_text`): a UTF-8 terminal's `é` is
        // asked as `é`, not as two Latin-1 letters.
        let mut question = match self.get_line_input().await? {
            Some(s) if !s.is_empty() && !s.eq_ignore_ascii_case("q") => self.typed_text(&s),
            _ => return Ok(()),
        };

        loop {
            // Inline "Thinking..." on the current screen rather than
            // doing a full clear + banner redraw — at 1200 baud the
            // extra wipe is a visible flicker before the answer page
            // (which does its own clear) replaces it anyway.
            self.send_line(&format!("  {}...", self.dim("Thinking")))
                .await?;
            self.flush().await?;

            let key = api_key.to_string();
            let q = question.clone();
            // Read here rather than baked in: an operator who moves to a new
            // model must not have to restart the session to use it.
            let model = config::get_config().ai_model.clone();
            let result = tokio::task::spawn_blocking(move || {
                crate::aichat::ask_model(&key, &q, &model)
            })
            .await
            .map_err(|e| {
                std::io::Error::other(e.to_string())
            })?;

            match result {
                Ok(answer) => {
                    // Normalize CR / CRLF to LF first — `.lines()` splits on
                    // \n and \r\n but leaves a bare \r mid-string, where a
                    // prompt-injected reply could use it to overwrite the
                    // prompt on ANSI terminals.  Then strip control bytes,
                    // ESC, and IAC per line so the LLM can't smuggle cursor
                    // moves, screen wipes, or telnet commands through the
                    // chat surface.
                    // Tabs too, here and not in the shared sanitiser: the
                    // wrap counts a tab as one column while a terminal draws
                    // up to eight (and a C64 none -- CHR$(9) is a control
                    // code), so a code block's tabs overran the page.
                    let normalized =
                        answer.replace("\r\n", "\n").replace('\r', "\n").replace('\t', "    ");
                    let lines: Vec<String> = normalized
                        .lines()
                        // Folded before wrapping, so the width is counted in
                        // the characters the terminal will actually draw.
                        .map(|line| self.remote_text(line))
                        .flat_map(|line| crate::aichat::wrap_line(&line, content_width))
                        .collect();

                    match self.ai_show_answer(&question, &lines).await? {
                        Some(next_q) => question = next_q,
                        None => return Ok(()),
                    }
                }
                Err(e) => {
                    let max_w = if self.terminal_type == TerminalType::Petscii {
                        30
                    } else {
                        50
                    };
                    // **Wrapped, not truncated, and it names the remedy.**  Groq's
                    // model error is 80 characters and the useful part is at the
                    // end -- `The model `x` does not exist or you do not have
                    // access to it` -- so a C64 truncating at 30 showed the
                    // operator the word "model" and nothing they could act on.
                    // That is exactly the failure this feature hit in the field:
                    // Groq retired the shipped default and the error said so, off
                    // the right-hand edge of the screen.
                    // `remote_text`, as the answer gets: the message is Groq's,
                    // and a C64 draws an accented byte as a graphics character.
                    let lines = Self::ai_error_lines(&self.remote_text(&e), max_w, crate::aichat::is_model_error(&e));
                    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
                    self.show_error_lines(&refs).await?;
                    return Ok(());
                }
            }
        }
    }

    /// The most rows an error may take.  The first question's screen has
    /// eight rows above it (banner, help, the `Q:` line and "Thinking...")
    /// and `show_error_lines` adds three around it: 22 in all.
    pub(in crate::telnet) const AI_ERROR_ROWS: usize = 11;

    /// An error from the model, wrapped to `max_w` and cut to
    /// `AI_ERROR_ROWS`, with the remedy for a model error kept whole at the
    /// end.  A long one -- Groq's rate-limit notice runs to several hundred
    /// characters -- wrapped to thirty columns pushed the screen past its
    /// 22 rows on a C64.
    pub(in crate::telnet) fn ai_error_lines(message: &str, max_w: usize, model_error: bool) -> Vec<String> {
        let remedy: &[&str] = if model_error {
            &["", "Change it: Configuration >", "Other Settings, key M."]
        } else {
            &[]
        };
        let mut lines = Self::capped_rows(message, max_w, Self::AI_ERROR_ROWS - remedy.len());
        lines.extend(remedy.iter().map(|s| (*s).to_string()));
        lines
    }

    /// `message` wrapped to `max_w`, at most `rows` rows, the last ending in
    /// `...` when some was cut.  For text a remote wrote (an API's error, a
    /// Gopher+ server's), which can run to any length.
    pub(in crate::telnet) fn capped_rows(message: &str, max_w: usize, rows: usize) -> Vec<String> {
        let mut lines = crate::aichat::wrap_line(message, max_w);
        if lines.len() > rows {
            lines.truncate(rows);
            if let Some(last) = lines.last_mut() {
                let keep = max_w.saturating_sub(3);
                *last = format!("{}...", last.chars().take(keep).collect::<String>().trim_end());
            }
        }
        lines
    }

    /// Display a paginated AI answer. Returns `Some(question)` if the user
    /// typed a new question, or `None` to exit.
    pub(in crate::telnet) async fn ai_show_answer(
        &mut self,
        question: &str,
        lines: &[String],
    ) -> Result<Option<String>, std::io::Error> {
        let page_h = Self::PAGE_CONTENT_LINES;
        let content_max = Self::ai_content_width(self.terminal_type == TerminalType::Petscii);
        let mut scroll = 0usize;

        loop {
            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;

            let max_q = if self.terminal_type == TerminalType::Petscii {
                34
            } else {
                52
            };
            let q_display = truncate_to_width(question, max_q);
            self.send_line(&format!(
                "  {}",
                self.yellow(&format!("Q: {}", q_display))
            ))
            .await?;
            self.send_line(&sep).await?;

            let total = lines.len();
            let end = (scroll + page_h).min(total);
            let page_lines = &lines[scroll..end];
            for line in page_lines {
                let safe = truncate_to_width(line, content_max);
                self.send_line(&format!("  {}", safe)).await?;
            }
            for _ in (end - scroll)..page_h {
                self.send_line("").await?;
            }

            let has_prev = scroll > 0;
            let has_next = end < total;
            self.send_line(&format!(
                "  {}",
                self.dim(&format!("({}-{} of {})", scroll + 1, end, total))
            ))
            .await?;
            let mut parts = Vec::new();
            if has_prev {
                parts.push(self.action_prompt("P", "Pv"));
            }
            if has_next {
                parts.push(self.action_prompt("N", "Nx"));
            }
            parts.push(self.action_prompt("Q", "Done"));
            parts.push(self.action_prompt("H", "Help"));
            self.send_line(&format!("  {}", parts.join(" ")))
                .await?;
            self.send(&format!("  {}: ", self.cyan(">")))
                .await?;
            self.flush().await?;

            // Read a full line before acting.  A lone command letter
            // (Q/N/P/H by itself, then Enter) navigates; anything longer
            // is sent to the AI as a new question — so a follow-up that
            // merely starts with a command letter (e.g. "Quantum...") is
            // no longer swallowed by the menu.  ESC / disconnect → None.
            let input = match self.get_line_input().await? {
                Some(s) => self.typed_text(&s),
                None => return Ok(None),
            };
            if input.is_empty() {
                continue;
            }
            // Only a one-character line CAN be a command, and only when
            // it would actually do something — `n` on the last page or
            // `p` on the first page falls through to the question path
            // instead of silently no-op'ing.  Q and H always act.
            let cmd = if input.chars().count() == 1 {
                let c = input.chars().next().unwrap().to_ascii_lowercase();
                match c {
                    'q' | 'h' => c,
                    'n' if has_next => c,
                    'p' if has_prev => c,
                    _ => '\0',
                }
            } else {
                '\0'
            };

            match cmd {
                'n' => { if has_next { scroll += page_h; } }
                'p' => { if has_prev { scroll = scroll.saturating_sub(page_h); } }
                'q' => { return Ok(None); }
                'h' => {
                    self.show_help_page("AI CHAT HELP", Self::ai_chat_help_lines())
                        .await?;
                }
                _ => {
                    // Not a navigation command — send the whole line to
                    // the AI as a new question.
                    return Ok(Some(input));
                }
            }
        }
    }
}
