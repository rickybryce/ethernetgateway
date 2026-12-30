//! File-transfer UI: the transfer menu, upload/download flows,
//! protocol prompts, received-file save (+ YMODEM metadata), Kermit
//! server mode, and directory operations (list/delete/chdir/mkdir).
//!
//! Split out of `telnet/mod.rs`; behaviour unchanged.

use super::*;

impl TelnetSession {
    // ─── File Transfer menu ──────────────────────────────────

    /// Draw the last transfer's outcome, once, and forget it.
    ///
    /// Written as one function with two callers rather than two copies: the
    /// download flow returns to its own file picker and the menu is drawn on
    /// other paths, so both have to carry it, and two renderings of the same
    /// fact would be free to disagree about width or colour.  `take` is what
    /// makes "once" true no matter which screen appears first.
    async fn draw_transfer_note(&mut self) -> Result<(), std::io::Error> {
        let Some(note) = self.last_transfer_note.take() else {
            return Ok(());
        };
        // A PETSCII screen is 40 columns and `truncate_to_width` does not
        // wrap -- it drops the end, which on these lines is the byte count.
        let max_note = if self.terminal_type == TerminalType::Petscii {
            34
        } else {
            74
        };
        let line = truncate_to_width(&note.text, max_note);
        let painted = if note.ok { self.green(&line) } else { self.red(&line) };
        self.send_line(&format!("  {}", painted)).await?;
        Ok(())
    }

    pub(in crate::telnet) async fn render_file_transfer(&mut self) -> Result<(), std::io::Error> {
        self.clear_screen().await?;
        let sep = self.separator();
        self.send_line(&sep).await?;
        self.send_line(&format!("  {}", self.yellow("FILE TRANSFER")))
            .await?;
        self.send_line(&sep).await?;
        self.send_line("").await?;
        let max_dir = if self.terminal_type == TerminalType::Petscii {
            30
        } else {
            60
        };
        let dir_str = truncate_path_to_width(&self.transfer_dir_display(), max_dir);
        self.send_line(&format!("  Dir: {}", self.amber(&dir_str)))
            .await?;
        self.draw_transfer_note().await?;
        self.send_line("").await?;
        self.send_line(&format!(
            "  {}  Upload a file",
            self.cyan("U")
        ))
        .await?;
        self.send_line(&format!(
            "  {}  Download a file",
            self.cyan("D")
        ))
        .await?;
        self.send_line(&format!(
            "  {}  Delete a file",
            self.cyan("X")
        ))
        .await?;
        self.send_line(&format!(
            "  {}  Change directory",
            self.cyan("C")
        ))
        .await?;
        self.send_line(&format!(
            "  {}  Make directory",
            self.cyan("M")
        ))
        .await?;
        self.send_line(&format!(
            "  {}  Kermit server mode",
            self.cyan("K")
        ))
        .await?;
        self.send_line(&format!(
            "  {}  Gateway Shell",
            self.cyan("S")
        ))
        .await?;
        let iac_status = if self.xmodem_iac {
            self.green("ON")
        } else {
            self.red("OFF")
        };
        self.send_line(&format!(
            "  {}  IAC escaping [{}]",
            self.cyan("I"),
            iac_status
        ))
        .await?;
        self.send_line("").await?;
        let footer = self.nav_footer();
        self.send_line(&footer).await?;
        Ok(())
    }

    pub(in crate::telnet) async fn handle_file_transfer_command(
        &mut self,
        input: &str,
    ) -> Result<bool, std::io::Error> {
        match input {
            "u" => {
                if let Err(e) = self.file_transfer_upload().await {
                    // ConnectionAborted means the session should end: either a
                    // deliberate Punter hangup-on-failure (`punter_hangup`) or
                    // the client already dropped (`wait_for_key`/reads surface
                    // EOF as ConnectionAborted).  Propagate so `run()` tears
                    // down and the writer is shut (carrier drop) instead of
                    // writing a doomed "Press any key" to a dead socket.
                    if e.kind() == std::io::ErrorKind::ConnectionAborted {
                        return Err(e);
                    }
                    // Reached only after a transfer, so it needs the
                    // transfer reporter -- see `show_transfer_error`.
                    self.show_transfer_error(&format!("Transfer error: {}", e))
                        .await?;
                }
            }
            "d" => {
                if let Err(e) = self.file_transfer_download().await {
                    if e.kind() == std::io::ErrorKind::ConnectionAborted {
                        return Err(e);
                    }
                    // Reached only after a transfer, so it needs the
                    // transfer reporter -- see `show_transfer_error`.
                    self.show_transfer_error(&format!("Transfer error: {}", e))
                        .await?;
                }
            }
            "x" => {
                if let Err(e) = self.file_transfer_delete().await {
                    self.show_error(&format!("Error: {}", e)).await?;
                }
            }
            "c" => {
                self.file_transfer_chdir().await?;
            }
            "m" => {
                self.file_transfer_mkdir().await?;
            }
            "k" => {
                match self.file_transfer_kermit_server().await {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                        // Kermit idle-timeout: propagate up so the
                        // session ends and the peer's TCP socket gets
                        // an immediate EOF on top of the E-packet we
                        // just sent.  Without this the peer's next
                        // `remote ...` lands on the file-transfer
                        // menu and surfaces as "too many retries".
                        return Err(e);
                    }
                    Err(e) => {
                        self.show_error(&format!("Server error: {}", e)).await?;
                    }
                }
            }
            "s" => {
                self.cpm_shell().await?;
            }
            "i" => {
                self.xmodem_iac = !self.xmodem_iac;
            }
            "q" => {
                self.current_menu = Menu::Main;
            }
            "h" => {
                self.show_help_page("FILE TRANSFER HELP", Self::file_transfer_menu_help_lines())
                    .await?;
            }
            "r" => {} // Refresh — just re-render
            _ => {
                // Split across two lines rather than shortened to the generic
                // "Press a letter from the menu." hint: this menu grew to
                // eleven keys, and at 43 cols with its indent the single-line
                // form wrapped on a 40-col PETSCII screen.  Splitting keeps
                // every key visible on a C64 *and* on an 80-col terminal.
                self.show_error_lines(&[
                    "Press U, D, X, C, M, K, S, I, R, Q,",
                    "or H for help.",
                ])
                .await?;
            }
        }
        Ok(true)
    }

    pub(in crate::telnet) fn transfer_dir_display(&self) -> String {
        let cfg = config::get_config();
        if self.transfer_subdir.is_empty() {
            format!("{}/", cfg.transfer_dir)
        } else {
            format!("{}/{}/", cfg.transfer_dir, self.transfer_subdir)
        }
    }

    pub(in crate::telnet) fn transfer_path(&self) -> std::path::PathBuf {
        let cfg = config::get_config();
        let mut p = std::path::PathBuf::from(&cfg.transfer_dir);
        if !self.transfer_subdir.is_empty() {
            p.push(&self.transfer_subdir);
        }
        p
    }

    /// Verify that the current transfer_subdir resolves to a path inside the
    /// transfer base directory. Resets to root if it escapes (e.g. via symlink).
    pub(in crate::telnet) fn verify_transfer_path(&mut self) -> bool {
        let cfg = config::get_config();
        let base = match std::fs::canonicalize(&cfg.transfer_dir) {
            Ok(p) => p,
            Err(_) => return false,
        };
        let full = match std::fs::canonicalize(self.transfer_path()) {
            Ok(p) => p,
            Err(_) => {
                self.transfer_subdir.clear();
                return false;
            }
        };
        if full.starts_with(&base) {
            true
        } else {
            self.transfer_subdir.clear();
            false
        }
    }

    /// Is `path` itself a symlink (not followed)?  Missing answers `false`.
    pub(in crate::telnet) async fn is_symlink(path: &std::path::Path) -> bool {
        tokio::fs::symlink_metadata(path)
            .await
            .is_ok_and(|m| m.file_type().is_symlink())
    }

    pub(in crate::telnet) async fn ensure_transfer_dir(&mut self) -> Result<(), std::io::Error> {
        tokio::fs::create_dir_all(self.transfer_path()).await
    }

    /// Atomic write of a freshly received file to the transfer dir,
    /// shared by every batch-receive save site (ZMODEM autostart,
    /// ZMODEM/Kermit menu-initiated upload's per-batch-file path,
    /// Kermit server-mode dispatch).  `create_new` closes the TOCTOU
    /// window between an `exists()` check and the actual write that a
    /// plain `std::fs::write` would leave open; `tokio::fs` keeps the
    /// 8 MB cap from blocking the executor.
    ///
    /// Returns `SaveError::AlreadyExists` if a file with the same name
    /// is already present (caller decides whether that's "skip" or a
    /// fatal upload error), or `SaveError::WriteFailed` for any other
    /// I/O failure.
    pub(crate) async fn save_received_file(
        path: &std::path::Path,
        data: &[u8],
        meta: Option<&crate::xmodem::YmodemReceiveMeta>,
    ) -> Result<(), SaveError> {
        // Taken, though nothing is there yet: an FTP upload to this name
        // renames itself over whatever holds it when it finishes, so a file
        // saved here meanwhile was reported saved and then replaced.
        if crate::ftp::store::is_being_written(path) {
            return Err(SaveError::AlreadyExists);
        }
        match tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .await
        {
            Ok(mut file) => {
                use tokio::io::AsyncWriteExt;
                // Synced: MOVE erases the original next, and "saved" should
                // still be true after a power cut.
                if file.write_all(data).await.is_err()
                    || file.flush().await.is_err()
                    || file.sync_all().await.is_err()
                {
                    // We created it, so the damaged copy is ours to remove: left
                    // behind, it holds the name and every later upload, COPY
                    // and MOVE refuses it as "already exists".
                    drop(file);
                    let _ = tokio::fs::remove_file(path).await;
                    return Err(SaveError::WriteFailed);
                }
                drop(file);
                Self::apply_ymodem_meta(path, meta);
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                Err(SaveError::AlreadyExists)
            }
            Err(_) => Err(SaveError::WriteFailed),
        }
    }

    /// Sync sibling of `save_received_file` for callers that can't
    /// `.await` (e.g. the Kermit server's on-file callback, which runs
    /// inside a non-async closure).  Same `SaveError` discrimination
    /// as the async sibling — only the I/O backend differs.  At the
    /// file sizes we deal with (≤8 MB) the blocking write is sub-
    /// millisecond on SSD and a few ms on spinning disk; briefly
    /// stalling the runtime is preferable to plumbing async closures
    /// through `kermit_server`'s generic boundary.
    ///
    /// `replace_existing=true` is the resume case: the caller has
    /// already merged the on-disk partial bytes into `data`, so we
    /// must atomically replace whatever's at `path` with the merged
    /// full file.  Done via tmp-file + rename so a process death
    /// mid-write leaves the original partial intact rather than
    /// corrupting both versions.  `false` keeps the create-new
    /// "refuse to clobber" semantics that every other save site
    /// uses.
    pub(crate) fn save_received_file_sync(
        path: &std::path::Path,
        data: &[u8],
        meta: Option<&crate::xmodem::YmodemReceiveMeta>,
        replace_existing: bool,
    ) -> Result<(), SaveError> {
        use std::io::Write;
        if replace_existing {
            // Resume: write to <name>.kermit-resume.tmp, sync, rename over
            // the partial.  Until the rename the partial is untouched, and
            // on a failure it stays and the .tmp goes.
            let mut tmp_path = path.to_path_buf();
            let mut tmp_name = tmp_path
                .file_name()
                .map(|n| n.to_os_string())
                .unwrap_or_default();
            tmp_name.push(".kermit-resume.tmp");
            tmp_path.set_file_name(tmp_name);
            // `replace` clears a leftover and claims the name with
            // `create_new`, so a symlink sitting there is not followed.
            crate::durable::replace(&tmp_path, path, data, false).map_err(|_| SaveError::WriteFailed)?;
            Self::apply_ymodem_meta(path, meta);
            return Ok(());
        }
        // See `save_received_file`.
        if crate::ftp::store::is_being_written(path) {
            return Err(SaveError::AlreadyExists);
        }
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
        {
            Ok(mut file) => {
                // Synced as there: Kermit's sender may erase its copy once the
                // file is acknowledged.
                if file.write_all(data).is_err() || file.sync_all().is_err() {
                    // Ours to remove -- see `save_received_file`.
                    drop(file);
                    let _ = std::fs::remove_file(path);
                    return Err(SaveError::WriteFailed);
                }
                drop(file);
                Self::apply_ymodem_meta(path, meta);
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                Err(SaveError::AlreadyExists)
            }
            Err(_) => Err(SaveError::WriteFailed),
        }
    }

    /// Build the `n`-th DOS/CP-M-Kermit-style collision variant of
    /// `filename`, keeping the base name (the part before the last dot)
    /// within 8 characters the way CP/M Kermit clients (e.g. kercpm3) do
    /// when a download would collide: append the number when it still
    /// fits in 8, otherwise drop trailing base characters to make room.
    ///
    /// - `abcdefgh.txt` → `abcdefg0.txt` … `abcdefg9.txt` → `abcdef10.txt`
    /// - `hi.txt`       → `hi0.txt` … `hi9.txt` → `hi10.txt`
    /// - `README`       → `README0` (no extension is left untouched)
    ///
    /// Returns `None` once the number itself no longer fits the 8-char
    /// cap (`n >= 10^8`) — the caller then stops probing.  Byte-slicing
    /// the base is safe because `validate_filename` restricts names to
    /// ASCII alphanumerics plus `.`, `-`, `_`, so every char is one byte.
    pub(crate) fn numbered_received_name(filename: &str, n: u32) -> Option<String> {
        const STEM_CAP: usize = 8;
        let digits = n.to_string();
        if digits.len() > STEM_CAP {
            return None;
        }
        // Split on the LAST dot; a leading-dot or dotless name has no
        // extension (leading-dot names are already rejected upstream).
        let (stem, ext) = match filename.rsplit_once('.') {
            Some((s, e)) if !s.is_empty() => (s, Some(e)),
            _ => (filename, None),
        };
        let new_stem = if stem.len() + digits.len() <= STEM_CAP {
            format!("{}{}", stem, digits)
        } else {
            let keep = STEM_CAP - digits.len();
            format!("{}{}", &stem[..keep], digits)
        };
        Some(match ext {
            Some(e) => format!("{}.{}", new_stem, e),
            None => new_stem,
        })
    }

    /// Save a received file into `dir`, resolving a name collision the
    /// DOS/Kermit way instead of dropping the upload: if `filename`
    /// already exists, try numbered variants (`numbered_received_name`)
    /// until one is free.  A resumed transfer replaces its own partial
    /// by exact name and is never numbered (on Windows the name may first
    /// be converted -- see below -- and then it is not treated as a resume).  Returns the filename that was
    /// actually written (which may differ from `filename` on collision).
    ///
    /// `MAX_TRIES` bounds the probe so a pathological peer re-uploading
    /// the same name can't spin us forever; it is far above any real
    /// directory's same-name count, and exhausting it yields
    /// `AlreadyExists` (the pre-existing skip behavior) as a last resort.
    pub(crate) fn save_received_file_collision_safe(
        dir: &std::path::Path,
        filename: &str,
        data: &[u8],
        meta: Option<&crate::xmodem::YmodemReceiveMeta>,
        resumed: bool,
    ) -> Result<String, SaveError> {
        const MAX_TRIES: u32 = 100_000;
        // Four Kermit server paths (serial port, ATDT KERMIT, relay, TCP
        // server) save through here with the sender's name as sent whenever
        // `validate_filename` takes it, so on **Windows** `NUL` or `COM1.TXT`
        // opened the device and `FOO.` was another name for `FOO`.  Converted
        // there, and only there: on other hosts those are ordinary names --
        // Kermit-80's `CON.ASM` renamed `_CON.ASM` broke the peer's own later
        // `get CON.ASM`, and a resume looking for its partial under the name
        // as sent.  A name `validate_filename` refuses was already converted
        // by the Kermit receiver at the F packet.  (The Upload menu converts
        // before it gets here, on every host, by `validate_new_name`'s rule
        // for a name being created; nothing fetches a menu upload back by
        // name.)
        let converted = if cfg!(windows) {
            match Self::safe_upload_name(filename) {
                Some(c) => c,
                None => return Err(SaveError::WriteFailed),
            }
        } else {
            filename.to_string()
        };
        // A resume's partial was found under the name as sent; if converting
        // it changed the name, that partial is not the file being replaced.
        let resumed = resumed && converted == filename;
        let filename = converted.as_str();
        if resumed {
            // Resume replaces the partial it pre-loaded — exact name only --
            // unless that "partial" is a disk the CP/M emulator is using, or a
            // file an FTP client is writing.
            if Self::file_change_refusal(&dir.join(filename)).is_some() {
                return Err(SaveError::WriteFailed);
            }
            return Self::save_received_file_sync(&dir.join(filename), data, meta, true)
                .map(|()| filename.to_string());
        }
        // Original name first (the common, no-collision case).
        match Self::save_received_file_sync(&dir.join(filename), data, meta, false) {
            Ok(()) => return Ok(filename.to_string()),
            Err(SaveError::AlreadyExists) => {}
            Err(e) => return Err(e),
        }
        // Then numbered variants until one lands.  Each attempt uses
        // `create_new` (inside save_received_file_sync), so the write
        // that succeeds also atomically claims the name.
        for n in 0..MAX_TRIES {
            let Some(candidate) = Self::numbered_received_name(filename, n) else {
                break;
            };
            // Numbering can make a device name out of one that was not:
            // `COM.TXT` taken becomes `COM1.TXT`, the serial port on Windows.
            if cfg!(windows)
                && crate::cpm::is_host_device_name(candidate.split('.').next().unwrap_or(""))
            {
                continue;
            }
            match Self::save_received_file_sync(&dir.join(&candidate), data, meta, false) {
                Ok(()) => return Ok(candidate),
                Err(SaveError::AlreadyExists) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(SaveError::AlreadyExists)
    }

    /// A sender's declared modification time as a `SystemTime`, or `None`.
    ///
    /// **Checked, because the number is the peer's.**  YMODEM's block 0 and
    /// ZMODEM's ZFILE carry it as free-form octal, so any value up to
    /// `u64::MAX` parses, and `UNIX_EPOCH + Duration` *panics* on overflow --
    /// one hostile header took the session's task down after the file was
    /// already written.  An unrepresentable time is simply not applied, which
    /// is what this function already did for every other failure.
    pub(in crate::telnet) fn peer_modtime(secs: u64) -> Option<std::time::SystemTime> {
        std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(secs))
    }

    /// Apply YMODEM block-0 metadata to a freshly saved file.  Both
    /// modtime and mode are best-effort — failures are ignored because
    /// they don't affect data integrity.  Mode is masked to `0o777` so
    /// a misbehaving sender can't set setuid/setgid/sticky bits on our
    /// saved files, and the owner's read and write are always kept: a
    /// sender's `100000` passed the "0 means no info" filter and left a file
    /// the gateway could neither download nor overwrite.  Mode application
    /// is a no-op on non-Unix platforms.
    /// Sync std::fs calls are deliberate — these are microsecond-level
    /// operations that run once per saved file, so the cost of routing
    /// through `spawn_blocking` would exceed the operations themselves.
    pub(in crate::telnet) fn apply_ymodem_meta(
        path: &std::path::Path,
        meta: Option<&crate::xmodem::YmodemReceiveMeta>,
    ) {
        let Some(m) = meta else { return };
        if let Some(when) = m.modtime.and_then(Self::peer_modtime)
            && let Ok(file) = std::fs::OpenOptions::new().write(true).open(path)
        {
            let _ = file.set_modified(when);
        }
        #[cfg(unix)]
        if let Some(mode) = m.mode {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode((mode & 0o777) | 0o600);
            let _ = std::fs::set_permissions(path, perms);
        }
    }

    /// The name a file offered under `sender`'s name is saved as -- or `None`
    /// when nothing usable is left of it.
    ///
    /// **Converted, not refused.**  A ZMODEM upload asks no filename, so a
    /// sender name this gateway cannot hold (`My Report.pdf`, `foo(1).txt`,
    /// `résumé.txt`, one past 64 characters) would otherwise be a file nobody
    /// can upload at all -- the typed name used to be the way round it.  Every
    /// character outside `validate_filename`'s set becomes `_`, runs of dots
    /// collapse, leading and trailing dots go, a long name keeps its extension,
    /// and a Windows device name gets a leading `_`.  Deterministic, so the
    /// existence check before the transfer and the save after it agree.
    pub(crate) fn safe_upload_name(sender: &str) -> Option<String> {
        let mut out: String = sender
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' { c } else { '_' })
            .collect();
        while out.contains("..") {
            out = out.replace("..", ".");
        }
        let mut out = out.trim_matches('.').to_string();
        // The device prefix before shortening, so shortening is the last
        // word on length and cannot be undone by a character added after it.
        if crate::cpm::is_host_device_name(out.split('.').next().unwrap_or("")) {
            out.insert(0, '_');
        }
        if out.len() > Self::MAX_FILENAME_LEN {
            // All ASCII by now, so byte offsets are character offsets.  The
            // cut is trimmed of dots: one there would meet the extension's
            // own and make `..`, which `validate_filename` refuses.
            out = match out.rfind('.') {
                Some(i) if i > 0 && out.len() - i <= 10 => {
                    let ext = out[i..].to_string();
                    let stem = out[..Self::MAX_FILENAME_LEN - ext.len()].trim_end_matches('.');
                    format!("{stem}{ext}")
                }
                _ => out[..Self::MAX_FILENAME_LEN].trim_end_matches('.').to_string(),
            };
        }
        Self::validate_new_name(&out).ok().map(|_| out)
    }

    /// Whether to accept a file a ZMODEM sender offers, and if not, the name to
    /// show and the reason.  **One rule for the menu upload and autostart**, so
    /// the two cannot accept different files or report them differently.
    ///
    /// `taken` holds the names already accepted in this batch.  Nothing is
    /// written until the whole batch has arrived, so the existence check
    /// alone let two senders' names that convert to one (`a b.txt` and
    /// `a_b.txt`) both be transferred, the second only to fail on save.
    pub(in crate::telnet) fn zmodem_accepts(
        dir: &std::path::Path,
        sender: &str,
        size: Option<u64>,
        taken: &mut std::collections::HashSet<String>,
    ) -> Result<(), (String, &'static str)> {
        let shown = || crate::aichat::sanitize_for_terminal(sender);
        if size.is_some_and(|sz| sz > Self::MAX_FILE_SIZE as u64) {
            return Err((shown(), "over the 8 MB limit"));
        }
        let Some(name) = Self::safe_upload_name(sender) else {
            return Err((shown(), "no usable filename"));
        };
        let path = dir.join(&name);
        if path.exists() || crate::ftp::store::is_being_written(&path) {
            return Err((name, "already exists"));
        }
        // Keyed as the filesystem compares: on Windows and macOS `Readme.txt`
        // and `README.TXT` are one file, so the second would only fail on save.
        let key = if cfg!(any(windows, target_os = "macos")) { name.to_ascii_lowercase() } else { name.clone() };
        if !taken.insert(key) {
            return Err((name, "same name as another file sent"));
        }
        Ok(())
    }

    /// [`Self::validate_filename`] plus the rules for a name being **created**
    /// by a person: no Windows device name (an upload named `COM1`, or `MKDIR
    /// NUL`, opens a device there, whatever follows the first dot) and no
    /// trailing dot (which Windows silently strips, making `A.TXT.` another
    /// name for `A.TXT`).  Refused on every host so the rule is tested
    /// everywhere.
    ///
    /// **Only where a name is created, never where one is found.**  The first
    /// version put these in `validate_filename` itself, which also gates
    /// names that already exist -- so `TYPE con.txt` or `CD aux` on a Linux
    /// host stopped working, and a CP/M Kermit sending `README.` had its
    /// whole transfer ended by an E-packet.  Protocol paths keep the old rule.
    pub(crate) fn validate_new_name(name: &str) -> Result<(), &'static str> {
        Self::validate_filename(name)?;
        if crate::cpm::is_host_device_name(name.split('.').next().unwrap_or("")) {
            return Err("Name is reserved by Windows");
        }
        if name.ends_with('.') {
            return Err("Filename cannot end with a dot");
        }
        Ok(())
    }

    pub(crate) fn validate_filename(name: &str) -> Result<(), &'static str> {
        if name.is_empty() {
            return Err("Filename cannot be empty");
        }
        if name.len() > Self::MAX_FILENAME_LEN {
            return Err("Filename too long (max 64 chars)");
        }
        if name.starts_with('.') {
            return Err("Filename cannot start with a dot");
        }
        if !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
        {
            return Err("Only letters, numbers, dots, hyphens, underscores");
        }
        if !name.chars().any(|c| c.is_ascii_alphanumeric()) {
            return Err("Filename must contain a letter or number");
        }
        if name.contains("..") {
            return Err("Invalid filename");
        }
        Ok(())
    }

    pub(crate) async fn list_transfer_entries_in(
        path: &std::path::Path,
    ) -> Result<Vec<(String, u64, bool)>, std::io::Error> {
        let mut dir = match tokio::fs::read_dir(&path).await {
            Ok(d) => d,
            Err(_) => return Ok(Vec::new()),
        };
        let mut entries: Vec<(String, u64, bool)> = Vec::new();
        while let Ok(Some(entry)) = dir.next_entry().await {
            let metadata = match entry.metadata().await {
                Ok(m) => m,
                Err(_) => continue,
            };
            if let Some(name) = entry.file_name().to_str() {
                // An FTP upload on its way, not a file yet: `ERA *.*` here
                // deleted it under the client.  FTP's own listing hides them.
                if name.starts_with(crate::ftp::store::TEMP_PREFIX) {
                    continue;
                }
                if metadata.is_dir() {
                    entries.push((name.to_string(), 0, true));
                } else if metadata.is_file() {
                    entries.push((name.to_string(), metadata.len(), false));
                }
            }
        }
        entries.sort_by(|a, b| {
            b.2.cmp(&a.2)
                .then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase()))
        });
        Ok(entries)
    }

    pub(in crate::telnet) fn format_file_size(size: u64) -> String {
        if size < 1024 {
            format!("{} B", size)
        } else if size < 1024 * 1024 {
            format!("{:.1} KB", size as f64 / 1024.0)
        } else {
            format!("{:.1} MB", size as f64 / (1024.0 * 1024.0))
        }
    }

    /// Returns true if disk usage exceeds 90%.
    pub(crate) fn is_disk_full() -> bool {
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::mem::MaybeUninit;
            let cfg = config::get_config();
            let dir = if std::path::Path::new(&cfg.transfer_dir).exists() {
                cfg.transfer_dir.clone()
            } else {
                ".".to_string()
            };
            // "." never contains a nul byte, so the fallback CString is
            // always constructable.
            let path = CString::new(dir.as_str())
                .unwrap_or_else(|_| c".".to_owned());
            let mut stat = MaybeUninit::<libc::statvfs>::uninit();
            let rc = unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) };
            if rc != 0 {
                return true;
            }
            let stat = unsafe { stat.assume_init() };
            // `f_frsize` / `f_blocks` / `f_bavail` are u64 on Linux but
            // u32 on macOS/BSD — cast all three to u64 explicitly so
            // the multiplication is portable across the Unix targets
            // our release workflow builds (Linux x86_64 + macOS aarch64).
            // The casts are no-ops on Linux; clippy flags them because
            // it only sees the host target.
            #[allow(clippy::unnecessary_cast)]
            let frsize = stat.f_frsize as u64;
            #[allow(clippy::unnecessary_cast)]
            let total = stat.f_blocks as u64 * frsize;
            #[allow(clippy::unnecessary_cast)]
            let avail = stat.f_bavail as u64 * frsize;
            if total == 0 || avail >= total {
                return total == 0;
            }
            let used_pct = 100 - (avail * 100 / total);
            used_pct > 90
        }
        #[cfg(windows)]
        {
            use std::ffi::OsStr;
            use std::os::windows::ffi::OsStrExt;

            #[repr(C)]
            #[allow(non_snake_case)]
            struct ULARGE_INTEGER {
                QuadPart: u64,
            }

            unsafe extern "system" {
                fn GetDiskFreeSpaceExW(
                    lpDirectoryName: *const u16,
                    lpFreeBytesAvailableToCaller: *mut ULARGE_INTEGER,
                    lpTotalNumberOfBytes: *mut ULARGE_INTEGER,
                    lpTotalNumberOfFreeBytes: *mut ULARGE_INTEGER,
                ) -> i32;
            }

            let cfg = config::get_config();
            let dir = if std::path::Path::new(&cfg.transfer_dir).exists() {
                cfg.transfer_dir.clone()
            } else {
                ".".to_string()
            };
            let wide: Vec<u16> = OsStr::new(&dir).encode_wide().chain(std::iter::once(0)).collect();
            let mut avail = ULARGE_INTEGER { QuadPart: 0 };
            let mut total = ULARGE_INTEGER { QuadPart: 0 };
            let mut _free = ULARGE_INTEGER { QuadPart: 0 };
            let rc = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut _free) };
            if rc == 0 || total.QuadPart == 0 {
                return total.QuadPart == 0;
            }
            let used_pct = 100 - (avail.QuadPart * 100 / total.QuadPart);
            used_pct > 90
        }
        #[cfg(not(any(unix, windows)))]
        {
            false
        }
    }

    // ─── UPLOAD ─────────────────────────────────────────────

    /// Prompt the user to pick the upload protocol on its own screen.
    /// Returns `None` if the user pressed ESC / PETSCII `<-` to cancel
    /// back to the file-transfer menu.  Parallel to
    /// [`Self::prompt_download_protocol`] — same screen layout,
    /// navigation keys, and petscii/ANSI handling.
    pub(in crate::telnet) async fn prompt_upload_protocol(
        &mut self,
    ) -> Result<Option<UploadProtocol>, std::io::Error> {
        let is_petscii = self.terminal_type == TerminalType::Petscii;
        let esc_label = if is_petscii { "<-" } else { "ESC" };

        self.clear_screen().await?;
        let sep = self.separator();
        self.send_line(&sep).await?;
        self.send_line(&format!(
            "  {}",
            self.yellow("SELECT UPLOAD PROTOCOL")
        ))
        .await?;
        self.send_line(&sep).await?;
        self.send_line("").await?;
        // Keep each line <= 39 columns so it doesn't wrap on a 40-column
        // PETSCII (C64) screen.
        // `X` asks for a name; `Y`, `Z` and `K` send their own, so they ask
        // none.  `Y` was a synonym for `X` until YMODEM got the ZMODEM
        // treatment, and the two had to become different choices for it.
        self.send_line(&format!(
            "  {}  XMODEM         you name the file",
            self.cyan("X")
        ))
        .await?;
        self.send_line(&format!(
            "  {}  YMODEM         sender's names",
            self.cyan("Y")
        ))
        .await?;
        self.send_line(&format!(
            "  {}  ZMODEM         sender's names",
            self.cyan("Z")
        ))
        .await?;
        self.send_line(&format!(
            "  {}  KERMIT         sender's names",
            self.cyan("K")
        ))
        .await?;
        self.send_line(&format!(
            "  {}  PUNTER         C1 CCGMS/Novaterm",
            self.cyan("P")
        ))
        .await?;
        self.send_line("").await?;
        self.send(&format!(
            "  Pick one, or {} to cancel: ",
            self.cyan(esc_label)
        ))
        .await?;
        self.flush().await?;

        loop {
            let b = match self.read_byte_filtered().await? {
                Some(b) => b,
                None => return Ok(None),
            };
            if is_esc_key(b, is_petscii) {
                self.send_line("").await?;
                return Ok(None);
            }
            let ch = if is_petscii {
                (petscii_to_ascii_byte(b) as char).to_ascii_lowercase()
            } else {
                (b as char).to_ascii_lowercase()
            };
            let chosen = match ch {
                'x' => Some(UploadProtocol::XmodemYmodem),
                'y' => Some(UploadProtocol::Ymodem),
                'z' => Some(UploadProtocol::Zmodem),
                'k' => Some(UploadProtocol::Kermit),
                'p' => Some(UploadProtocol::Punter),
                _ => None,
            };
            if let Some(p) = chosen {
                self.send_raw(&[b]).await?;
                self.send_line("").await?;
                self.flush().await?;
                return Ok(Some(p));
            }
            // Invalid key — stay at the prompt.
        }
    }

    /// One file's outcome.  Phrased to fit 34 columns with margin -- see
    /// `draw_transfer_note` and the width test.  " in " cost two characters
    /// the byte count needed.
    pub(in crate::telnet) fn bytes_note(verb: &str, bytes: usize, elapsed: std::time::Duration) -> String {
        format!("{verb} {bytes} bytes, {:.1}s", elapsed.as_secs_f64())
    }

    /// The menu's one-line record of an upload that ran to the save step.
    ///
    /// **One function for both upload paths** -- the Upload menu and the
    /// ZMODEM autostart a terminal starts by itself.  The autostart set no
    /// note at all, so the outcome it printed went into the screen restore
    /// that a vintage terminal performs after a transfer and the menu it came
    /// back to said nothing (the measurement behind `TransferNote`).  Shared
    /// rather than copied so the two cannot phrase or colour one outcome two
    /// ways.
    pub(in crate::telnet) fn upload_note(
        saved: &[(String, usize)],
        skipped: &[(String, &'static str)],
        batch_error: &Option<String>,
        elapsed: std::time::Duration,
    ) -> TransferNote {
        if saved.len() == 1 && skipped.is_empty() && batch_error.is_none() {
            let bytes = saved.first().map(|(_, n)| *n).unwrap_or(0);
            return TransferNote {
                ok: true,
                text: Self::bytes_note("Rcvd", bytes, elapsed),
            };
        }
        TransferNote {
            // Not "ok" when nothing was saved: every file declined or failed
            // is an upload that did not happen.  Nor when a batch failed
            // partway: what it saved first is kept, but files are missing.
            ok: !saved.is_empty() && batch_error.is_none(),
            // A stopped batch carries its reason, as a failed one does
            // (`show_transfer_error`): "Rcvd 2 file(s)" in red says
            // something went wrong and not what.
            text: match batch_error {
                Some(e) => truncate_to_width(e, 34),
                None => format!("Rcvd {} file(s), {} skipped", saved.len(), skipped.len()),
            },
        }
    }

    /// Save every file an upload received, each on its own: one that cannot
    /// be saved is listed in `skipped` with its reason and the rest are still
    /// written.
    ///
    /// **The first file is not special in that respect.**  Under `X` a typed
    /// name goes to file 1 and a YMODEM batch can still arrive behind it, and
    /// a failure saving file 1 used to `return` out of the save loop -- the
    /// sender had been told all N were delivered and files 2..N were simply
    /// never written.  `typed` is `(name, path, overwrite)` when the operator
    /// named the first file; `lone_failure` carries that file's error message
    /// only when it was the *only* file, so the single-file upload keeps its
    /// error screen and a batch reports the failure in its list instead.
    pub(in crate::telnet) async fn save_uploads(
        dir: &std::path::Path,
        uploads: &[(Option<String>, Vec<u8>, Option<crate::xmodem::YmodemReceiveMeta>)],
        typed: Option<(&str, &std::path::Path, bool)>,
        kermit: bool,
        kermit_resumed: &std::collections::HashSet<String>,
        declined: Vec<(String, &'static str)>,
    ) -> UploadSaves {
        let mut saved: Vec<(String, usize)> = Vec::new();
        let mut skipped: Vec<(String, &'static str)> = declined;
        let mut lone_failure = None;

        for (idx, (sender_name, data, ymeta)) in uploads.iter().enumerate() {
            // A ZMODEM upload has no typed name, so every file -- the first
            // included -- takes the batch path below: its own name, never
            // overwriting.
            if idx == 0 && let Some((filename, filepath, overwrite)) = typed {
                // First file: user-entered filename, honor overwrite.
                // A codec may refine the name — Punter appends the
                // .prg/.seq extension matching the declared CBM type when
                // the user's filename had none (the same suffix
                // `PunterFileType::autodetect` reads on the way back out).
                //
                // **The overwrite answer belongs to the name it was asked
                // about.**  It used to carry to the refined name: `GAME` and
                // `GAME.prg` both present, Y to "overwrite GAME?", and the
                // upload replaced `GAME.prg`, which nobody was asked about.
                // With only `GAME.prg` present there was no question at all,
                // and the finished upload was then thrown away as "already
                // exists".  So a refined name is only ever created new, and
                // if it is taken the file goes under the typed name, on the
                // answer the operator actually gave for that name.
                let mut candidates: Vec<(String, std::path::PathBuf, bool)> = Vec::new();
                if let Some(n) = sender_name
                    && n != filename
                    && Self::validate_filename(n).is_ok()
                {
                    candidates.push((n.clone(), dir.join(n), false));
                }
                candidates.push((filename.to_string(), filepath.to_path_buf(), overwrite));
                let mut save_name = String::new();
                // (message for a lone file, reason for a batch's list)
                let mut failure: Option<(String, &'static str)> = None;
                let last = candidates.len() - 1;
                for (ci, (name, save_path, overwrite)) in candidates.into_iter().enumerate() {
                    save_name = name;
                    // Asked again at the save, not only at the prompt: a disk
                    // can be mounted or booted while the transfer runs.
                    let arriving = crate::ftp::store::is_being_written(&save_path);
                    if arriving && ci < last {
                        continue;
                    }
                    let in_use = if overwrite || arriving { Self::file_change_refusal(&save_path) } else { None };
                    failure = if overwrite && Self::is_symlink(&save_path).await {
                        Some(("That name is a link; not replaced.".into(), "a link; not replaced"))
                    } else if let Some(why) = in_use {
                        Some((why.to_string(), "in use; not saved"))
                    } else {
                        // **An overwrite is written beside the file and renamed
                        // over it**, never truncated in place: a write that
                        // failed part-way -- a full disk -- used to leave the
                        // operator's file emptied and then deleted, with
                        // neither the old copy nor the upload.  Until the
                        // rename the old file is untouched.  The temporary name
                        // starts with a dot, which no upload may.
                        let temp = overwrite.then(|| {
                            let base = save_path.file_name().map(|n| n.to_string_lossy().into_owned());
                            save_path.with_file_name(format!(
                                ".{}.upload-{}",
                                base.unwrap_or_default(),
                                std::process::id()
                            ))
                        });
                        if let Some(t) = &temp {
                            let _ = tokio::fs::remove_file(t).await;
                        }
                        let target = temp.as_deref().unwrap_or(&save_path);
                        let mut opts = tokio::fs::OpenOptions::new();
                        opts.write(true).create_new(true);
                        match opts.open(target).await {
                            Ok(mut file) => {
                                // Synced, so an overwrite never leaves an
                                // empty file where the old one was.
                                let written = async {
                                    file.write_all(data).await?;
                                    file.flush().await?;
                                    file.sync_all().await
                                }
                                .await;
                                drop(file);
                                let placed = match (written, &temp) {
                                    (Ok(()), Some(t)) => tokio::fs::rename(t, &save_path).await,
                                    (r, _) => r,
                                };
                                if let Err(e) = placed {
                                    // A partial file under the real name is
                                    // worse than none: it looks like the
                                    // upload, and it holds the name against
                                    // the retry.  An overwrite's lives under
                                    // the temporary name, and goes; the
                                    // operator's file was never opened.
                                    let _ = tokio::fs::remove_file(target).await;
                                    // **No fallback to the typed name here**, unlike
                                    // a failed open: the disk that refused this
                                    // write holds that name too.
                                    Some((format!("Failed to save: {}", e), "write failed"))
                                } else {
                                    Self::apply_ymodem_meta(&save_path, ymeta.as_ref());
                                    None
                                }
                            }
                            // **Any failure on a name the operator did not type
                            // falls back to the one they did**, not only "already
                            // exists": a folder called `GAME.prg` is "already
                            // exists" on Linux and "access denied" on Windows, and
                            // the second threw the finished upload away.
                            Err(e) if ci < last => {
                                glog!("Upload: {} not usable ({e}); saving under the typed name", save_path.display());
                                continue;
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                                Some(("File already exists.".into(), "already exists"))
                            }
                            Err(e) => Some((format!("Failed to save: {}", e), "write failed")),
                        }
                    };
                    break;
                }
                match failure {
                    None => saved.push((save_name, data.len())),
                    Some((msg, _)) if uploads.len() == 1 => lone_failure = Some(msg),
                    Some((_, reason)) => skipped.push((save_name, reason)),
                }
            } else {
                // Batch file 2..N: save under sender's name.  ZMODEM, Kermit,
                // and a YMODEM batch (`sb file1 file2 …`) all produce these, so
                // `sender_name` is Some here.  Routes through the same atomic
                // save_received_file helper as the autostart and Kermit-server
                // batch paths so the create_new + tokio::fs guarantees stay
                // symmetric.
                let name = match sender_name {
                    Some(n) => n.clone(),
                    // A nameless file -- a non-UTF-8 YMODEM block 0, or plain
                    // XMODEM sent under `Y` -- gets the first free generated
                    // name.  A fixed `ymodem_file_1` could be saved once, and
                    // every later upload was refused as "already exists".
                    None => (idx + 1..)
                        .map(|n| format!("ymodem_file_{n}"))
                        .find(|n| !dir.join(n).exists())
                        .expect("an unbounded range always yields a free name"),
                };
                if Self::validate_filename(&name).is_err() {
                    // Sanitize the sender-supplied name before it reaches the
                    // terminal (a rejected name can carry ANSI escapes).
                    let safe = crate::aichat::sanitize_for_terminal(&name);
                    skipped.push((safe, "invalid filename"));
                    continue;
                }
                // Two sender names that convert to one: say so, rather than
                // "already exists" about a file this same batch just wrote.
                // Kermit numbers the second one instead, below.
                if !kermit && saved.iter().any(|(n, _)| *n == name) {
                    skipped.push((name, "same name as another file sent"));
                    continue;
                }
                // Kermit saves as Kermit server mode does: a resumed file
                // replaces its own partial, and a name that is taken is
                // numbered (DOS/CP-M-Kermit style) rather than dropped.
                if kermit {
                    // By name, so only the first file of that name is the
                    // resumed one: a second would replace it.
                    let resumed = kermit_resumed.contains(&name)
                        && !saved.iter().any(|(n, _)| *n == name);
                    match Self::save_received_file_collision_safe(
                        dir,
                        &name,
                        data,
                        ymeta.as_ref(),
                        resumed,
                    ) {
                        Ok(actual) => saved.push((actual, data.len())),
                        Err(SaveError::AlreadyExists) => skipped.push((name, "already exists")),
                        Err(SaveError::WriteFailed) => skipped.push((name, "write failed")),
                    }
                    continue;
                }
                let batch_path = dir.join(&name);
                match Self::save_received_file(&batch_path, data, ymeta.as_ref()).await {
                    Ok(()) => saved.push((name, data.len())),
                    Err(SaveError::AlreadyExists) => {
                        skipped.push((name, "already exists"));
                    }
                    Err(SaveError::WriteFailed) => {
                        skipped.push((name, "write failed"));
                    }
                }
            }
        }
        UploadSaves { saved, skipped, lone_failure }
    }

    pub(in crate::telnet) async fn file_transfer_upload(&mut self) -> Result<(), std::io::Error> {
        self.ensure_transfer_dir().await?;

        if Self::is_disk_full() {
            self.show_error("Disk space is low. Uploads disabled.")
                .await?;
            return Ok(());
        }

        // **The protocol first**, because it decides whether there is a name
        // to ask for.  ZMODEM names every file it sends, so it is not asked
        // one: a typed name was a second, competing answer -- the first file
        // was saved under the *sender's* name all along, and the overwrite
        // answer given for the typed name landed on whatever file that was.
        // It now behaves as the ZMODEM autostart path always has: each file
        // under its own name, and one that already exists is declined, never
        // overwritten.  ESC / PETSCII `<-` at the protocol prompt cancels.
        let protocol = match self.prompt_upload_protocol().await? {
            Some(p) => p,
            None => return Ok(()),
        };
        // Every protocol that carries names: ZMODEM, YMODEM (`Y`) and Kermit.
        // XMODEM (`X`) and Punter carry none, so they ask.
        let named_by_sender = matches!(
            protocol,
            UploadProtocol::Zmodem | UploadProtocol::Ymodem | UploadProtocol::Kermit
        );

        let (filename, filepath, overwrite) = if named_by_sender {
            (String::new(), self.transfer_path(), false)
        } else {
            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow("UPLOAD FILE")))
                .await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;

            let p = format!("  {} ", self.cyan("Filename:"));
            self.send(&p).await?;
            self.flush().await?;

            let filename = match self.get_line_input().await? {
                Some(s) if !s.is_empty() => s,
                _ => return Ok(()),
            };

            if let Err(msg) = Self::validate_new_name(&filename) {
                self.show_error(msg).await?;
                return Ok(());
            }

            let filepath = self.transfer_path().join(&filename);

            // A link is never replaced: overwriting opens without
            // `create_new`, which would write *through* it to wherever it
            // points.  Refused before the transfer, not after it.
            if Self::is_symlink(&filepath).await {
                self.show_error("That name is a link; not replaced.").await?;
                return Ok(());
            }
            // Before the transfer, not after it: overwriting a disk the CP/M
            // emulator is using loses the work saved to it (see
            // `file_change_refusal`), and nobody should sit through an
            // upload only to be told so.  The save asks again.
            if let Some(why) = Self::file_change_refusal(&filepath) {
                self.show_error(why).await?;
                return Ok(());
            }

            // Detect duplicates up-front so the user doesn't sit through a
            // whole transfer only to have the save-step fail.  Prompt to
            // overwrite; if declined, cancel cleanly.
            let overwrite = if tokio::fs::try_exists(&filepath).await.unwrap_or(false) {
                self.send_line("").await?;
                self.send_line(&format!(
                    "  {}",
                    self.yellow(&format!("File '{}' already exists.", filename))
                ))
                .await?;
                self.send(&format!(
                    "  {} ",
                    self.cyan("Overwrite? (Y/N):")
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
                    return Ok(());
                }
                true
            } else {
                false
            };
            (filename, filepath, overwrite)
        };

        if named_by_sender {
            // A screen of its own: under the protocol list it ran a PETSCII
            // screen to its last row.
            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!("  {}", self.yellow("UPLOAD FILE"))).await?;
            self.send_line(&sep).await?;
        }
        self.send_line("").await?;
        if named_by_sender {
            self.send_line("  Ready to receive. Files keep the").await?;
            self.send_line("  names your terminal sends.").await?;
        } else {
            self.send_line(&format!(
                "  Ready to receive: {}",
                self.amber(&filename)
            ))
            .await?;
        }
        self.send_line(&format!(
            "  Max file size: {} MB",
            Self::MAX_FILE_SIZE / (1024 * 1024)
        ))
        .await?;
        self.send_line("").await?;
        self.send_line(&format!(
            "  {}",
            self.green(match protocol {
                // Each under 38 columns: the longer "... from your terminal
                // now." wrapped on a C64.
                UploadProtocol::XmodemYmodem => "Start the XMODEM send now.",
                UploadProtocol::Ymodem => "Start the YMODEM send now.",
                UploadProtocol::Zmodem => "Start the ZMODEM send now.",
                UploadProtocol::Kermit => "Start the KERMIT send now.",
                UploadProtocol::Punter => "Start the PUNTER send now.",
            })
        ))
        .await?;
        // Make it explicit that the action happens on the user's side.
        // For ExtraPutty it's File Transfer → Zmodem → Send; other
        // terminals have similar menu items.  Users who know the drill
        // can ignore this — it's here for the first-timer path.
        // Not on a C64: at ~68 columns it is two rows there, and no C64
        // terminal is ExtraPutty.
        if matches!(protocol, UploadProtocol::Zmodem) && self.terminal_type != TerminalType::Petscii {
            self.send_line(
                "  (ExtraPutty: File Transfer > Zmodem > Send. Other clients vary.)",
            )
            .await?;
        }
        let neg_timeout = {
            let cfg = config::get_config();
            match protocol {
                UploadProtocol::Zmodem => cfg.zmodem_negotiation_timeout,
                UploadProtocol::Kermit => cfg.kermit_negotiation_timeout,
                UploadProtocol::Punter => cfg.punter_negotiation_timeout,
                UploadProtocol::XmodemYmodem | UploadProtocol::Ymodem => {
                    cfg.xmodem_negotiation_timeout
                }
            }
        };
        self.send_line(&format!("  Start transfer within {} seconds.", neg_timeout))
            .await?;
        let esc_label = match self.terminal_type {
            TerminalType::Petscii => "<-",
            _ => "ESC",
        };
        self.send_line(&format!("  {} to cancel", self.cyan(esc_label)))
            .await?;
        self.send_line("").await?;
        self.flush().await?;

        if config::get_config().verbose {
            glog!("Upload: IAC escaping={} protocol={:?}", self.xmodem_iac, protocol);
        }
        // See the download path: Punter's silent cancel can leave stale bytes
        // in the pipe, so drain with a longer quiet gap before receiving.
        if matches!(protocol, UploadProtocol::Punter) {
            self.drain_input_until_quiet(250, Some(2000)).await;
        } else {
            self.drain_input().await;
        }

        let verbose = config::get_config().verbose;
        let start = std::time::Instant::now();
        let mut writer_guard = self.writer.lock().await;
        // Normalize every receive path to a Vec of (sender-proposed
        // filename, data, metadata).  Plain XMODEM carries no filename, so
        // it is None and the user-entered name wins; YMODEM's block 0 and
        // ZMODEM's ZFILE each carry one per file, kept so a batch saves
        // files under their sender names.  The third slot is the modtime /
        // mode from block 0 or ZFILE, which the save side applies after
        // writing.
        type Received = Vec<(Option<String>, Vec<u8>, Option<crate::xmodem::YmodemReceiveMeta>)>;
        // Decide callback for the ZMODEM receiver: every file, the first
        // included, is judged by `zmodem_accepts` -- the same rule the
        // autostart path uses -- and declined with ZSKIP before it is sent if
        // it is too large, has no usable name, or would collide.  The
        // path-existence check is a sync std::fs call — fast, no
        // runtime-blocking concern.
        let transfer_path = self.transfer_path();
        // Files declined before they are sent never come back from the
        // receiver, so the reason is recorded here for the summary --
        // otherwise a single declined file read as "0 saved, 0 skipped".
        let mut declined: Vec<(String, &'static str)> = Vec::new();
        let mut taken = std::collections::HashSet::new();
        let decide = |_idx: usize, sender_name: &str, size: Option<u64>| -> bool {
            match Self::zmodem_accepts(&transfer_path, sender_name, size, &mut taken) {
                Ok(()) => true,
                Err(why) => {
                    declined.push(why);
                    false
                }
            }
        };
        let is_petscii = self.terminal_type == TerminalType::Petscii;
        // Captured by the Kermit branch's mapping closure when the
        // peer's flavor is detected.  Surfaced in the post-transfer
        // summary so the user sees who they talked to.
        let mut kermit_flavor: Option<String> = None;
        // Kermit files that resumed a partial: their data is the whole file,
        // partial included, and they must replace that partial -- which the
        // never-overwrite save would refuse as "already exists".
        let mut kermit_resumed: std::collections::HashSet<String> = std::collections::HashSet::new();
        // A YMODEM, ZMODEM or Kermit batch that failed after confirming some files:
        // those files are saved below, and this is said after them.  The
        // sender counted them delivered, so dropping them on a later file's
        // failure lost work both ends had agreed was done.
        let mut batch_error: Option<String> = None;
        let result: Result<Received, String> = match protocol {
            UploadProtocol::Zmodem => crate::zmodem::zmodem_receive_keeping(
                &mut self.reader,
                &mut *writer_guard,
                self.xmodem_iac,
                verbose,
                // The screen above said "ESC to cancel".
                Some(self.terminal_type == TerminalType::Petscii),
                decide,
            )
            .await
            .into_parts()
            .map(|(rxs, error)| {
                batch_error = error;
                rxs.into_iter()
                    .map(|rx| {
                        // ZFILE info per Forsberg §11 carries length / mtime
                        // / mode — feed them into apply_ymodem_meta so the
                        // saved file gets the sender's mtime + permissions
                        // (matching YMODEM and Kermit behavior).
                        let meta = (rx.modtime.is_some() || rx.mode.is_some())
                            .then_some(crate::xmodem::YmodemReceiveMeta {
                                size: None,
                                modtime: rx.modtime,
                                mode: rx.mode,
                            });
                        // The converted name `zmodem_accepts` checked.
                        let name = Self::safe_upload_name(&rx.filename).unwrap_or(rx.filename);
                        (Some(name), rx.data, meta)
                    })
                    .collect()
            }),
            UploadProtocol::XmodemYmodem | UploadProtocol::Ymodem => crate::xmodem::xmodem_receive_batch_keeping(
                &mut self.reader,
                &mut *writer_guard,
                self.xmodem_iac,
                self.terminal_type == TerminalType::Petscii,
                verbose,
            )
            .await
            .into_parts()
            // A YMODEM batch yields multiple files.  Under `Y` every file
            // keeps its block-0 name, converted as ZMODEM's are; under `X`
            // the first takes the name the user typed and 2..N the sender's,
            // converted the same way.  A file with no name -- plain
            // XMODEM sent under `Y`, or a non-UTF-8 block 0 -- is given a
            // generated one by the save path.
            .map(|(files, error)| {
                batch_error = error;
                files
                    .into_iter()
                    .enumerate()
                    .map(|(i, f)| {
                        // Every name a sender supplies gets the same
                        // conversion, whichever key was pressed: under `X`
                        // a YMODEM batch's files 2..N were held to the raw
                        // rule, so `My File.txt` was skipped there and saved
                        // as `My_File.txt` under `Y`.
                        let name = if !named_by_sender && i == 0 {
                            None
                        } else {
                            f.filename.map(|n| Self::safe_upload_name(&n).unwrap_or(n))
                        };
                        (name, f.data, f.meta)
                    })
                    .collect()
            }),
            UploadProtocol::Kermit => crate::kermit::kermit_receive_in(
                &mut self.reader,
                &mut *writer_guard,
                self.xmodem_iac,
                is_petscii,
                verbose,
                &transfer_path,
            )
            .await
            .into_parts()
            .map(|(rxs, error)| {
                batch_error = error;
                // Capture flavor (per-session, identical across files
                // in a batch).
                kermit_flavor = rxs.first().map(|r| r.flavor.display());
                // Map KermitReceive list to (Option<filename>, data, meta).
                // Kermit asks no name: every file keeps the one its F packet
                // carried (already held to Kermit's own name rules), through
                // the same conversion ZMODEM's names get.
                rxs.into_iter()
                    .map(|rx| {
                        let as_sent = rx.filename;
                        let converted = Self::safe_upload_name(&as_sent).unwrap_or(as_sent.clone());
                        // The partial a resume read was found under the
                        // name as sent; if conversion changed it, that
                        // partial is not the file this would replace.
                        if rx.resumed && converted == as_sent {
                            kermit_resumed.insert(converted.clone());
                        }
                        let name = Some(converted);
                        let meta = crate::xmodem::YmodemReceiveMeta {
                            size: rx.declared_size,
                            modtime: rx.modtime,
                            mode: rx.mode,
                        };
                        (name, rx.data, Some(meta))
                    })
                    .collect()
            }),
            UploadProtocol::Punter => crate::punter::punter_receive(
                &mut self.reader,
                &mut *writer_guard,
                self.xmodem_iac,
                is_petscii,
                verbose,
            )
            .await
            // C1 carries no filename, so the user-entered name normally
            // wins (matching XMODEM/YMODEM).  Novaterm preserves the
            // declared PRG/SEQ/USR type via the CBM directory entry; on
            // Linux we don't have that, so we append the matching
            // extension when the user's filename has none — the same
            // suffix `PunterFileType::autodetect` will read on the way
            // back out.  Anything the user typed with an explicit
            // extension is honored verbatim, and `Unknown` skips the
            // suffix entirely.
            .map(|(data, file_type)| {
                let has_extension = filename
                    .find('.')
                    .map(|i| i > 0)
                    .unwrap_or(false);
                let chosen_name = match file_type.extension() {
                    Some(ext) if !has_extension => {
                        Some(format!("{}.{}", filename, ext))
                    }
                    _ => None,
                };
                vec![(chosen_name, data, None)]
            }),
        };
        drop(writer_guard);
        let elapsed = start.elapsed();

        let uploads = match result {
            Ok(v) => v,
            Err(e) => {
                self.post_transfer_settle().await;
                // Option 4: with no in-band abort, a Punter give-up otherwise
                // strands the C64.  Drop carrier instead of waiting on a
                // keypress the hung peer will never send — but only on a
                // genuine give-up, NOT a user-initiated cancel (ESC →
                // "Transfer cancelled"), which must return to the menu.
                if matches!(protocol, UploadProtocol::Punter)
                    && config::get_config().punter_hangup_on_failure
                    && !e.contains("cancelled")
                {
                    self.send_line(&format!(
                        "  {}",
                        self.red(&format!("Transfer failed: {}", e))
                    ))
                    .await?;
                    return self.punter_hangup().await;
                }
                self.show_transfer_error(&format!("Transfer failed: {}", e))
                    .await?;
                return Ok(());
            }
        };

        // Save each file.  Where a name was typed, the first file goes to
        // that path with the user-chosen overwrite behavior.  Every other
        // file -- all of a ZMODEM upload's, and files 2..N of a YMODEM or
        // Kermit batch -- goes to the sender's own name (converted for
        // ZMODEM by `safe_upload_name`), and a collision is skipped rather
        // than clobbered.  Batch files share the transfer-complete window
        // with the first file; we don't prompt per-file.
        let typed = (!named_by_sender).then_some((filename.as_str(), filepath.as_path(), overwrite));
        let UploadSaves { saved, skipped, lone_failure } = Self::save_uploads(
            &self.transfer_path(),
            &uploads,
            typed,
            matches!(protocol, UploadProtocol::Kermit),
            &kermit_resumed,
            declined,
        )
        .await;
        // The only file failed: the error screen it always had, rather than
        // a one-line "0 saved, 1 skipped" summary.
        if let Some(msg) = lone_failure {
            self.show_transfer_error(&msg).await?;
            return Ok(());
        }

        // **No settle here.**  `press_any_key_after_transfer` at the end of
        // this function settles before it asks, and the settle now waits for a
        // full second of quiet rather than pausing a fixed 1 s -- so doing it
        // twice spent that quiet gap twice over, up to twelve seconds of dead
        // line before a keypress would be accepted.  The summary below is
        // printed into the terminal's own blackout either way; what matters is
        // that the line is quiet before we ASK, and that is where it happens.

        // Transfer-complete summary.  Preserve the classic single-file
        // "N bytes, M blocks, T seconds" format when exactly one file
        // was transferred (by far the common case); expand to a
        // per-file list only when we actually saw a batch.
        self.send_line("").await?;
        // The one-file summary only when one file was *saved*: a ZMODEM
        // upload's only file can now be declined or fail, and "Upload
        // complete!  0 bytes" said neither -- the list below says why.
        if saved.len() == 1 && skipped.is_empty() && batch_error.is_none() {
            let bytes = saved.first().map(|(_, n)| *n).unwrap_or(0);
            self.send_line(&format!(
                "  {}",
                self.green("Upload complete!")
            ))
            .await?;
            // No block count: the sender chose the block size, 128 or 1K, and
            // for ZMODEM, Kermit and Punter there are no XMODEM blocks at all.
            self.send_line(&transfer_size_line(bytes, None, Some(elapsed))).await?;
            // Say what the file was saved as whenever that is not what was
            // typed: nobody typed it, or Punter added its type's extension.
            if let Some((name, _)) = saved.first()
                && (named_by_sender || *name != filename)
            {
                let room = if self.terminal_type == TerminalType::Petscii { 27 } else { 66 };
                self.send_line(&format!("  Saved as {}", self.amber(&truncate_to_width(name, room))))
                    .await?;
            }
            self.last_transfer_note = Some(Self::upload_note(&saved, &skipped, &batch_error, elapsed));
        } else {
            // Not green, and not "ok", when nothing was saved: every file
            // declined or failed is an upload that did not happen, whatever
            // the reasons listed under it.  Nor when a batch failed partway:
            // what it saved first is kept, but files are missing.
            // Two lines: as one, even "1 saved, 0 skipped" with its time was
            // 43 columns and wrapped on every C64.
            let line = format!(
                "Upload {} in {:.1}s:",
                if batch_error.is_some() { "stopped" } else { "complete" },
                elapsed.as_secs_f64()
            );
            let line = if saved.is_empty() || batch_error.is_some() {
                self.yellow(&line)
            } else {
                self.green(&line)
            };
            self.send_line(&format!("  {}", line)).await?;
            self.send_line(&format!("  {} saved, {} skipped", saved.len(), skipped.len()))
                .await?;
            self.last_transfer_note = Some(Self::upload_note(&saved, &skipped, &batch_error, elapsed));
            self.draw_file_outcomes(&saved, &skipped).await?;
            if let Some(e) = &batch_error {
                let e = truncate_to_width(&format!("Transfer failed: {e}"), self.screen_room(2));
                self.send_line(&format!("  {}", self.red(&e))).await?;
            }
        }
        // Surface detected Kermit flavor (auto-classified from the
        // peer's Send-Init / peer_id) so users see whom they talked to.
        if let Some(flavor) = &kermit_flavor {
            self.send_line(&format!("  {} {}", self.dim("Peer:"), flavor))
                .await?;
        }
        // The receive side has the same exposure as the download path: a
        // protocol's teardown keeps talking after its last data byte, and
        // Punter's handshake codes are literal ASCII words whose letters are
        // menu keys.  Settle before asking, and again after, so nothing the
        // peer said is mistaken for something the operator pressed.
        self.press_any_key_after_transfer().await?;
        Ok(())
    }

    // ─── DOWNLOAD ───────────────────────────────────────────

    pub(in crate::telnet) async fn file_transfer_download(&mut self) -> Result<(), std::io::Error> {
        self.ensure_transfer_dir().await?;
        let mut page: usize = 0;

        loop {
            let files = Self::list_transfer_entries_in(&self.transfer_path())
                .await?
                .into_iter()
                .filter(|(_, _, is_dir)| !is_dir)
                .map(|(name, size, _)| (name, size))
                .collect::<Vec<_>>();

            if files.is_empty() {
                self.show_error("No files available.").await?;
                return Ok(());
            }

            let total_pages = files.len().div_ceil(Self::TRANSFER_PAGE_SIZE);
            if page >= total_pages {
                page = total_pages - 1;
            }
            let offset = page * Self::TRANSFER_PAGE_SIZE;
            let end = (offset + Self::TRANSFER_PAGE_SIZE).min(files.len());
            let page_files = &files[offset..end];

            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!(
                "  {}",
                self.yellow("DOWNLOAD FILE")
            ))
            .await?;
            self.send_line(&sep).await?;
            // The outcome of the transfer just finished, if this is the screen
            // the terminal draws next -- which for a download it is: the flow
            // returns to this picker rather than to the File Transfer menu, so
            // a note drawn only there would never be seen on this path and
            // would surface later, stale, on a screen that had nothing to do
            // with it.  `take` means whichever screen comes first shows it,
            // once.  See `TransferNote`.
            self.draw_transfer_note().await?;
            self.send_line("").await?;
            self.send_line(&format!(
                "   {} {:<22} {}",
                self.cyan("#."),
                "Filename",
                "Size"
            ))
            .await?;
            self.send_line(&format!(
                "  {}",
                self.yellow(&"-".repeat(36))
            ))
            .await?;

            for (i, (name, size)) in page_files.iter().enumerate() {
                let num = i + 1;
                let display_name = if name.chars().count() > 22 {
                    let truncated: String = name.chars().take(19).collect();
                    format!("{}...", truncated)
                } else {
                    name.clone()
                };
                let size_display = Self::format_file_size(*size);
                self.send_line(&format!(
                    "  {:>2}. {:<22} {}",
                    num, display_name, size_display
                ))
                .await?;
            }

            self.send_line("").await?;
            // No blank between the page count and the keys: with the outcome
            // note a download draws on its way back here, that row made the
            // screen 23.  And no `ESC=Main`: ESC goes back, as Q does, and on
            // a middle page the extra item made the PETSCII line 45 columns.
            self.send_line(&format!(
                "  Page {} of {}",
                page + 1,
                total_pages
            ))
            .await?;

            let mut nav = Vec::new();
            if page > 0 {
                nav.push(self.action_prompt("P", "Prev"));
            }
            if page + 1 < total_pages {
                nav.push(self.action_prompt("N", "Next"));
            }
            nav.push(self.action_prompt("Q", "Back"));
            nav.push(self.action_prompt("H", "Help"));
            self.send_line(&format!("  {}", nav.join(" | ")))
                .await?;
            self.send_line("").await?;
            self.send(&format!("  {} ", self.cyan("Select #:")))
                .await?;
            self.flush().await?;

            // Folded: the line reader does not, and the prompt shows capitals.
            let input = match self.get_line_input().await? {
                Some(s) if !s.is_empty() => s.trim().to_ascii_lowercase(),
                _ => return Ok(()),
            };

            match input.as_str() {
                "p" => {
                    page = page.saturating_sub(1);
                }
                "n" => {
                    if page + 1 < total_pages {
                        page += 1;
                    }
                }
                "q" => return Ok(()),
                "h" => {
                    self.show_help_page("DOWNLOAD HELP", Self::download_help_lines())
                        .await?;
                }
                other => {
                    if let Ok(num) = other.parse::<usize>() {
                        if num >= 1 && num <= page_files.len() {
                            let (ref filename, file_size) = page_files[num - 1];
                            self.initiate_download(filename, file_size).await?;
                        } else {
                            self.show_error("Invalid selection.").await?;
                        }
                    } else {
                        self.show_error("Enter a number, P, N, Q, or H.")
                            .await?;
                    }
                }
            }
        }
    }

    /// Prompt the user for which XMODEM-family protocol to use for this
    /// download.  Shows the file being downloaded (name + size) so the user
    /// can confirm they picked the right one before starting.  Returns `None`
    /// if the user presses ESC to cancel.
    pub(in crate::telnet) async fn prompt_download_protocol(
        &mut self,
        filename: &str,
        file_size: u64,
    ) -> Result<Option<DownloadProtocol>, std::io::Error> {
        let is_petscii = self.terminal_type == TerminalType::Petscii;
        let esc_label = if is_petscii { "<-" } else { "ESC" };

        self.clear_screen().await?;
        let sep = self.separator();
        self.send_line(&sep).await?;
        self.send_line(&format!("  {}", self.yellow("SELECT PROTOCOL")))
            .await?;
        self.send_line(&sep).await?;
        self.send_line("").await?;
        // Show what's being downloaded so the user can verify they picked the
        // right file before choosing a protocol.
        let max_name = if is_petscii { 31 } else { 60 };
        self.send_line(&format!(
            "  File: {}",
            self.amber(&truncate_to_width(filename, max_name))
        ))
        .await?;
        self.send_line(&format!("  Size: {} bytes", file_size))
            .await?;
        self.send_line("").await?;
        // Keep each line <= 39 columns so it doesn't wrap on a 40-column
        // PETSCII (C64) screen.
        self.send_line(&format!(
            "  {}  XMODEM     128-byte blocks",
            self.cyan("X")
        ))
        .await?;
        self.send_line(&format!(
            "  {}  XMODEM-1K  1024-byte blocks",
            self.cyan("1")
        ))
        .await?;
        self.send_line(&format!(
            "  {}  YMODEM     name+size hdr, 1K",
            self.cyan("Y")
        ))
        .await?;
        self.send_line(&format!(
            "  {}  ZMODEM     autostart, 1K",
            self.cyan("Z")
        ))
        .await?;
        self.send_line(&format!(
            "  {}  KERMIT     any flavor, auto",
            self.cyan("K")
        ))
        .await?;
        self.send_line(&format!(
            "  {}  PUNTER     C1 CCGMS/Novaterm",
            self.cyan("P")
        ))
        .await?;
        self.send_line("").await?;
        self.send(&format!(
            "  Pick one, or {} to cancel: ",
            self.cyan(esc_label)
        ))
        .await?;
        self.flush().await?;

        loop {
            let b = match self.read_byte_filtered().await? {
                Some(b) => b,
                None => return Ok(None),
            };
            if is_esc_key(b, is_petscii) {
                self.send_line("").await?;
                return Ok(None);
            }
            let ch = if is_petscii {
                (petscii_to_ascii_byte(b) as char).to_ascii_lowercase()
            } else {
                (b as char).to_ascii_lowercase()
            };
            let chosen = match ch {
                'x' => Some(DownloadProtocol::Xmodem),
                '1' => Some(DownloadProtocol::Xmodem1k),
                'y' => Some(DownloadProtocol::Ymodem),
                'z' => Some(DownloadProtocol::Zmodem),
                'k' => Some(DownloadProtocol::Kermit),
                'p' => Some(DownloadProtocol::Punter),
                _ => None,
            };
            if let Some(p) = chosen {
                self.send_raw(&[b]).await?;
                self.send_line("").await?;
                self.flush().await?;
                return Ok(Some(p));
            }
            // Invalid key — stay at the prompt.
        }
    }

    pub(in crate::telnet) async fn initiate_download(
        &mut self,
        filename: &str,
        file_size: u64,
    ) -> Result<(), std::io::Error> {
        self.send_line("").await?;
        self.send_line(&format!(
            "  Sending: {}",
            self.amber(filename)
        ))
        .await?;
        // No block count: the protocol, and so the block size, is chosen next.
        self.send_line(&transfer_size_line(file_size as usize, None, None)).await?;

        // Compared as `u64`: `as usize` on the 32-bit Pi build wrapped a file
        // of 4 GiB + n bytes to n, which passed, and the read below then tried
        // to hold the whole of it.
        if file_size > Self::MAX_FILE_SIZE as u64 {
            self.show_error("File too large.").await?;
            return Ok(());
        }

        let filepath = self.transfer_path().join(filename);
        // Capped as it is read, not checked after: the listing's size may be
        // minutes old, and a file grown since would otherwise be read whole
        // before anything noticed.
        let data = match crate::kermit::read_capped(&filepath).await {
            Ok(Some(d)) => d,
            Ok(None) => {
                self.show_error("File too large.").await?;
                return Ok(());
            }
            Err(e) => {
                self.show_error(&format!("Failed to read: {}", e))
                    .await?;
                return Ok(());
            }
        };
        // Best-effort fs metadata for the YMODEM block-0 modtime/mode
        // fields (Forsberg §6.1).  Both are informational — if metadata
        // lookup fails or the platform doesn't expose UNIX mode bits we
        // pass `None` and the sender emits octal `0` in that slot.
        let (file_modtime, file_mode) = match tokio::fs::metadata(&filepath).await {
            Ok(m) => {
                let modtime = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs());
                #[cfg(unix)]
                let mode = {
                    use std::os::unix::fs::MetadataExt;
                    Some(m.mode())
                };
                #[cfg(not(unix))]
                let mode: Option<u32> = None;
                (modtime, mode)
            }
            Err(_) => (None, None),
        };

        // Prompt the user to pick the transfer protocol for this download.
        // ESC at the prompt cancels the transfer.
        let protocol = match self.prompt_download_protocol(filename, file_size).await? {
            Some(p) => p,
            None => return Ok(()),
        };

        self.send_line("").await?;
        self.send_line(&format!(
            "  {}",
            self.green(match protocol {
                DownloadProtocol::Xmodem => "Start XMODEM receive now.",
                DownloadProtocol::Xmodem1k => "Start XMODEM-1K receive now.",
                DownloadProtocol::Ymodem => "Start YMODEM receive now.",
                DownloadProtocol::Zmodem => "Start ZMODEM receive now.",
                DownloadProtocol::Kermit => "Start KERMIT receive now.",
                DownloadProtocol::Punter => "Start PUNTER receive now.",
            })
        ))
        .await?;
        let neg_timeout = {
            let cfg = config::get_config();
            match protocol {
                DownloadProtocol::Zmodem => cfg.zmodem_negotiation_timeout,
                DownloadProtocol::Kermit => cfg.kermit_negotiation_timeout,
                DownloadProtocol::Punter => cfg.punter_negotiation_timeout,
                DownloadProtocol::Xmodem
                | DownloadProtocol::Xmodem1k
                | DownloadProtocol::Ymodem => cfg.xmodem_negotiation_timeout,
            }
        };
        self.send_line(&format!("  Start transfer within {} seconds.", neg_timeout))
            .await?;
        let esc_label = match self.terminal_type {
            TerminalType::Petscii => "<-",
            _ => "ESC",
        };
        self.send_line(&format!("  {} to cancel", self.cyan(esc_label)))
            .await?;
        self.send_line("").await?;
        self.flush().await?;

        if config::get_config().verbose {
            glog!("Download: IAC escaping={} protocol={:?}", self.xmodem_iac, protocol);
        }
        // Punter has no in-band cancel, so a restart after a C64-side abort can
        // strand stale bytes in the pipe; drain with a longer quiet gap to
        // clear them before this transfer's handshake (capped so a peer still
        // streaming can't stall the start).  Other protocols keep the short gap.
        if matches!(protocol, DownloadProtocol::Punter) {
            self.drain_input_until_quiet(250, Some(2000)).await;
        } else {
            self.drain_input().await;
        }

        let start = std::time::Instant::now();
        let cfg = config::get_config();
        let verbose = cfg.verbose;
        let mut writer_guard = self.writer.lock().await;
        let result = if matches!(protocol, DownloadProtocol::Zmodem) {
            // zmodem_send is batch-capable; download always sends
            // exactly one file, so we pass a single-element slice.
            let batch = [crate::zmodem::ZmodemSendFile {
                name: filename,
                data: &data,
                modtime: file_modtime,
                mode: file_mode,
            }];
            crate::zmodem::zmodem_send_with(
                &mut self.reader,
                &mut *writer_guard,
                &batch,
                self.xmodem_iac,
                verbose,
                // The screen above said "ESC to cancel".
                Some(self.terminal_type == TerminalType::Petscii),
            )
            .await
        } else if matches!(protocol, DownloadProtocol::Kermit) {
            let is_petscii = self.terminal_type == TerminalType::Petscii;
            let files = vec![crate::kermit::KermitSendFile {
                name: filename,
                data: &data,
                modtime: file_modtime,
                mode: file_mode,
            }];
            // Interactive download: hold the Send-Init until the receiver's
            // initiating NAK arrives (gated by `kermit_wait_for_receiver`) so
            // the S packet doesn't paint as garbage on a vintage client (e.g.
            // QTerm) that isn't yet in receive mode when the menu selection
            // is made.  Server mode never takes this path.
            crate::kermit::kermit_send_with_starting_seq(
                &mut self.reader,
                &mut *writer_guard,
                &files,
                self.xmodem_iac,
                is_petscii,
                verbose,
                0,
                false,
                cfg.kermit_wait_for_receiver,
            )
            .await
        } else if matches!(protocol, DownloadProtocol::Punter) {
            // C1 declares a PRG/SEQ type in its Phase-A block; auto-detect it
            // from the filename (text extensions → SEQ, else PRG).
            let file_type = crate::punter::PunterFileType::autodetect(filename);
            crate::punter::punter_send(
                &mut self.reader,
                &mut *writer_guard,
                &data,
                file_type,
                self.xmodem_iac,
                self.terminal_type == TerminalType::Petscii,
                verbose,
            )
            .await
        } else {
            // YMODEM always uses 1K data blocks; XMODEM-1K uses 1K
            // blocks without the filename header; classic XMODEM uses
            // 128-byte blocks only.
            let use_1k = matches!(
                protocol,
                DownloadProtocol::Xmodem1k | DownloadProtocol::Ymodem,
            );
            let ymodem = if matches!(protocol, DownloadProtocol::Ymodem) {
                Some(crate::xmodem::YmodemHeader {
                    filename: filename.to_string(),
                    // What is actually being sent, not the listing's size:
                    // a receiver trims the file to this.
                    size: data.len() as u64,
                    modtime: file_modtime,
                    mode: file_mode,
                })
            } else {
                None
            };
            crate::xmodem::xmodem_send(
                &mut self.reader,
                &mut *writer_guard,
                &data,
                self.xmodem_iac,
                self.terminal_type == TerminalType::Petscii,
                verbose,
                use_1k,
                ymodem,
            )
            .await
        };
        drop(writer_guard);
        let elapsed = start.elapsed();

        match result {
            Ok(()) => {
                // Brief pause so the remote terminal can switch back from
                // XMODEM mode to text display.
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                self.send_line("").await?;
                self.send_line(&format!(
                    "  {}",
                    self.green("Download complete!")
                ))
                .await?;
                self.send_line(&transfer_size_line(
                    data.len(),
                    download_block_size(protocol),
                    Some(elapsed),
                ))
                .await?;
                self.last_transfer_note = Some(TransferNote {
                    ok: true,
                    text: Self::bytes_note("Sent", data.len(), elapsed),
                });
            }
            Err(e) => {
                self.last_transfer_note = Some(TransferNote {
                    ok: false,
                    // **The reason must not be the part that gets cut.**
                    // "Download failed: " is seventeen characters of prefix
                    // against a 34-column budget, so a C64 saw
                    // "Download failed: Transfer canc..." -- the label fitting
                    // and the payload eliding, which is the failure mode this
                    // repo's own label rule warns about.  The reason leads;
                    // that it was a download is already obvious from where the
                    // operator is standing.
                    text: truncate_to_width(&e, 34),
                });
                self.send_line("").await?;
                self.send_line(&format!(
                    "  {}",
                    self.red(&format!("Transfer failed: {}", e))
                ))
                .await?;
                // Option 4: with no in-band abort, a Punter give-up otherwise
                // strands the C64.  Drop carrier so it sees loss-of-carrier —
                // but only on a genuine give-up, NOT a user-initiated cancel
                // (ESC → "Transfer cancelled"), which must return to the menu
                // like every other protocol rather than drop the whole session.
                if matches!(protocol, DownloadProtocol::Punter)
                    && config::get_config().punter_hangup_on_failure
                    && !e.contains("cancelled")
                {
                    return self.punter_hangup().await;
                }
            }
        }

        // **Drain before asking for a keypress.**  `wait_for_key` reads the
        // next byte off the same stream the protocol was just using, so a
        // trailing teardown byte counted as the user pressing a key: measured
        // with Punter, whose C1 teardown leaves one, the summary was dismissed
        // and the menu redrawn within a second or two -- while the terminal
        // was still showing its own transfer display, so nobody ever saw the
        // result.  A protocol byte is not a keystroke.
        self.press_any_key_after_transfer().await?;
        Ok(())
    }

    /// Columns left on this terminal's screen after an `indent`.
    ///
    /// 39 on a C64, not 40: a row that fills the last column auto-wraps there,
    /// and the CR LF after it then draws a blank row (see `separator`).
    pub(in crate::telnet) fn screen_room(&self, indent: usize) -> usize {
        let width = if self.terminal_type == TerminalType::Petscii { PETSCII_WIDTH - 1 } else { 80 };
        width - indent
    }

    /// Most per-file rows a transfer summary draws.  A batch can be a thousand
    /// files; the rest are counted, not listed, so the summary and its
    /// "press a key" stay on one screen.
    pub(in crate::telnet) const OUTCOME_ROWS: usize = 12;

    /// The per-file rows of a batch summary -- `*` saved, `-` skipped -- the
    /// same marks for every protocol, names shortened to the screen.  The
    /// Kermit server drew `✓`/`✗`, which a C64 shows as `?` and an ASCII
    /// terminal as raw UTF-8, and neither summary shortened a name: a long one
    /// wrapped on a C64.
    pub(in crate::telnet) async fn draw_file_outcomes(
        &mut self,
        saved: &[(String, usize)],
        skipped: &[(String, &'static str)],
    ) -> Result<(), std::io::Error> {
        // Skipped first: when a batch is longer than the cap, the files that
        // did not make it are the ones worth a row, not the hundredth success.
        let rows: Vec<(bool, &str, String)> = skipped
            .iter()
            .map(|(n, r)| (false, n.as_str(), format!(" ({r})")))
            .chain(saved.iter().map(|(n, b)| (true, n.as_str(), format!(" ({b} bytes)"))))
            .collect();
        for (ok, name, tail) in rows.iter().take(Self::OUTCOME_ROWS) {
            let mark = if *ok { self.green("*") } else { self.yellow("-") };
            let room = self.screen_room(4).saturating_sub(tail.chars().count()).max(8);
            let name = self.amber(&truncate_to_width(name, room));
            self.send_line(&format!("  {mark} {name}{tail}")).await?;
        }
        if rows.len() > Self::OUTCOME_ROWS {
            self.send_line(&format!("  ...and {} more", rows.len() - Self::OUTCOME_ROWS))
                .await?;
        }
        Ok(())
    }

    // ─── KERMIT SERVER MODE ─────────────────────────────────

    /// The screen the Kermit server shows while it listens.
    ///
    /// 22 rows and 40 columns, ASCII only.  It was 26 rows, lines up to 57
    /// columns, and em-dashes a C64 drew as `?` and an ASCII terminal
    /// received as raw UTF-8.
    pub(in crate::telnet) async fn draw_kermit_server_screen(&mut self) -> Result<(), std::io::Error> {
        self.clear_screen().await?;
        let sep = self.separator();
        self.send_line(&sep).await?;
        self.send_line(&format!("  {}", self.yellow("KERMIT SERVER MODE"))).await?;
        self.send_line(&sep).await?;
        self.send_line("").await?;
        self.send_line(&format!("  {}", self.green("Listening for Kermit packets."))).await?;
        self.send_line(&format!("  {}", self.dim("A quiet screen here is normal."))).await?;
        self.send_line("").await?;
        self.send_line(&format!("  {}", self.amber("Needs a Kermit client at your end:"))).await?;
        self.send_line(&format!("    {}: its Kermit menu", self.cyan("Tera Term/K95"))).await?;
        self.send_line(&format!("    {}, from a shell:", self.cyan("C-Kermit/G-Kermit"))).await?;
        self.send_line(&format!("      {}", self.amber("kermit -j host:port -g file"))).await?;
        self.send_line("").await?;
        self.send_line("  From your client:").await?;
        self.send_line(&format!("    {}   upload to us", self.cyan("send <file>"))).await?;
        self.send_line(&format!("    {}    download from us", self.cyan("get <file>"))).await?;
        self.send_line(&format!("    {}", self.cyan("remote dir / cwd / help"))).await?;
        self.send_line(&format!("    {}  end the session", self.cyan("finish | bye"))).await?;
        self.send_line("").await?;
        let esc_label = match self.terminal_type {
            TerminalType::Petscii => "<-",
            _ => "ESC",
        };
        let idle_secs = config::get_config().kermit_idle_timeout;
        self.send_line(&format!("  {} goes back to File Transfer.", self.cyan(esc_label)))
            .await?;
        if idle_secs == 0 {
            self.send_line("  No idle timeout: finish/bye ends it.").await?;
        } else {
            let idle_display = if idle_secs >= 60 && idle_secs.is_multiple_of(60) {
                format!("{} min", idle_secs / 60)
            } else {
                format!("{}s", idle_secs)
            };
            // Shortened only for a setting no one means (eight digits of
            // seconds); every real one fits.
            let room = self.screen_room(2).saturating_sub("After  idle, we disconnect.".len());
            let idle_display = truncate_to_width(&idle_display, room);
            self.send_line(&format!("  After {} idle, we disconnect.", self.amber(&idle_display)))
                .await?;
        }
        self.send_line("  Full client setup: kermit.html").await?;
        self.flush().await?;
        Ok(())
    }

    /// Idle as a Kermit server: peer drives the session by sending
    /// Kermit commands (`send`, `get`, `dir`, `finish`, `bye`, etc.).
    /// Each file received is saved as it completes, into the folder the
    /// peer's `remote cd` has reached, under the same `validate_filename`
    /// rules as the interactive upload path.  A name that collides with an
    /// existing file is renamed DOS/Kermit-style, never clobbered; one that
    /// fails validation is skipped.
    pub(in crate::telnet) async fn file_transfer_kermit_server(&mut self) -> Result<(), std::io::Error> {
        self.ensure_transfer_dir().await?;

        if Self::is_disk_full() {
            // Two lines: `show_error` emits one *unwrapped* line, and the
            // single-line form was 42 cols with its indent — it wrapped on a
            // 40-col PETSCII screen.
            self.show_error_lines(&[
                "Disk space is low.",
                "Server mode disabled.",
            ])
            .await?;
            return Ok(());
        }

        self.draw_kermit_server_screen().await?;

        let verbose = config::get_config().verbose;
        let is_petscii = self.terminal_type == TerminalType::Petscii;

        // Saved/skipped lists are populated by the on-file callback as
        // each S-dispatch completes — see the `kermit_server` doc
        // comment.  Hoisting them out here keeps the summary render
        // below independent of what kermit_server returns.
        let mut saved: Vec<(String, usize)> = Vec::new();
        let mut skipped: Vec<(String, &'static str)> = Vec::new();
        // The menu's folder is the server's whole world: it starts there,
        // `remote cd /` returns there and `remote cd ..` stops there, so
        // saving, GET, DIR and a resume's partial all resolve against one
        // folder -- whatever it is called.  `rx.subdir` is relative to it.
        let target_dir = self.transfer_path();

        let start = std::time::Instant::now();
        let result = {
            let mut writer_guard = self.writer.lock().await;
            crate::kermit::kermit_server_with_outcome_in(
                &mut self.reader,
                &mut *writer_guard,
                self.xmodem_iac,
                is_petscii,
                verbose,
                |rx| {
                    // Filename strictness now enforced at F-packet
                    // receipt (see kermit.rs F-packet handler), so any
                    // KermitReceive that reaches this callback already
                    // has a saver-acceptable name.  The defensive check
                    // stays because validate_filename is cheap and
                    // closes the door on any future kermit-side bypass.
                    if Self::validate_filename(&rx.filename).is_err() {
                        // Sanitize before the name can reach the terminal summary.
                        skipped.push((crate::aichat::sanitize_for_terminal(&rx.filename), "invalid filename"));
                        return Err("Invalid filename");
                    }
                    // Defense-in-depth: re-validate the subdir before joining
                    // it.  rx.subdir is only ever set after kermit's own
                    // is_safe_relative_subdir today, but re-checking here
                    // closes the door on any future kermit-side bypass — the
                    // same belt-and-suspenders rationale as the filename
                    // re-check above.
                    if !crate::kermit::is_safe_relative_subdir(&rx.subdir) {
                        skipped.push((rx.filename.clone(), "unsafe subdir"));
                        return Err("Invalid directory");
                    }
                    // Honor any `remote cwd <subdir>` the peer set —
                    // server-mode stamps `rx.subdir` with its current
                    // working subdir at the moment of receipt.  Without
                    // this, `remote cd assembly` followed by `put hello.txt`
                    // silently landed hello.txt in the base transfer_dir
                    // instead of transfer_dir/assembly, and a follow-up
                    // `remote dir` would show an empty assembly directory.
                    let dir = if rx.subdir.is_empty() {
                        target_dir.clone()
                    } else {
                        target_dir.join(&rx.subdir)
                    };
                    let meta = crate::xmodem::YmodemReceiveMeta {
                        size: rx.declared_size,
                        modtime: rx.modtime,
                        mode: rx.mode,
                    };
                    // Collision-safe: a name clash is renamed DOS/Kermit-
                    // style (abcdefgh.txt -> abcdefg0.txt), not dropped.
                    match Self::save_received_file_collision_safe(
                        &dir,
                        &rx.filename,
                        &rx.data,
                        Some(&meta),
                        rx.resumed,
                    ) {
                        Ok(saved_name) => {
                            saved.push((saved_name, rx.data.len()));
                            Ok(())
                        }
                        Err(e) => {
                            let why = match e {
                                SaveError::AlreadyExists => "already exists",
                                SaveError::WriteFailed => "write failed",
                            };
                            skipped.push((rx.filename.clone(), why));
                            Err(e.for_peer())
                        }
                    }
                },
                &target_dir,
            )
            .await
        };
        let elapsed = start.elapsed();

        // On Err the closure may have already committed files to
        // disk before the failure — fall through to the summary so
        // the user sees which ones landed, with the error shown
        // alongside.  Early-returning here would silently drop
        // saved/skipped, which is the bug the audit caught.
        let (error_msg, idle_timeout) = match &result {
            Ok(outcome) => (None, outcome.idle_timeout),
            Err(e) => (Some(format!("Server session failed: {}", e)), false),
        };
        let total = saved.len() + skipped.len();

        // On idle-timeout the gateway has just written an E-packet
        // ("Server idle timeout") to the socket and we MUST return
        // before sending any more bytes.  The peer's protocol parser
        // is queued to read that E-packet on its next request — if we
        // mix in summary text first, the peer reads the text as
        // garbage, doesn't surface the E-packet message, and the
        // operator sees "too many retries" instead of a clean
        // "connection closed" with the timeout reason.
        // Returning ErrorKind::TimedOut here propagates up through
        // `?` in the menu loop and ends the telnet session, which
        // is what gives the peer a clean EOF on its socket.
        if idle_timeout {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "Kermit server idle timeout — disconnecting",
            ));
        }

        // Summary screen.
        self.post_transfer_settle().await;
        self.send_line("").await?;
        self.send_line(&format!(
            "  Server session ended in {:.1}s.",
            elapsed.as_secs_f64()
        ))
        .await?;
        if let Some(msg) = &error_msg {
            let msg = truncate_to_width(msg, self.screen_room(2));
            self.send_line(&format!("  {}", self.red(&msg))).await?;
        }
        self.send_line(&format!(
            "  Received {}: {} saved, {} skipped",
            total,
            saved.len(),
            skipped.len()
        ))
        .await?;
        self.draw_file_outcomes(&saved, &skipped).await?;
        self.send_line("").await?;
        self.wait_for_key().await?;
        Ok(())
    }

    // ─── DELETE ─────────────────────────────────────────────

    pub(in crate::telnet) async fn file_transfer_delete(&mut self) -> Result<(), std::io::Error> {
        self.ensure_transfer_dir().await?;
        let mut page: usize = 0;

        loop {
            let files = Self::list_transfer_entries_in(&self.transfer_path())
                .await?
                .into_iter()
                .filter(|(_, _, is_dir)| !is_dir)
                .map(|(name, size, _)| (name, size))
                .collect::<Vec<_>>();

            if files.is_empty() {
                self.show_error("No files to delete.").await?;
                return Ok(());
            }

            let total_pages = files.len().div_ceil(Self::TRANSFER_PAGE_SIZE);
            if page >= total_pages {
                page = total_pages - 1;
            }
            let offset = page * Self::TRANSFER_PAGE_SIZE;
            let end = (offset + Self::TRANSFER_PAGE_SIZE).min(files.len());
            let page_files = &files[offset..end];

            self.clear_screen().await?;
            let sep = self.separator();
            self.send_line(&sep).await?;
            self.send_line(&format!(
                "  {}",
                self.yellow("DELETE FILE")
            ))
            .await?;
            self.send_line(&sep).await?;
            self.send_line("").await?;
            self.send_line(&format!(
                "   {} {:<22} {}",
                self.cyan("#."),
                "Filename",
                "Size"
            ))
            .await?;
            self.send_line(&format!(
                "  {}",
                self.yellow(&"-".repeat(36))
            ))
            .await?;

            for (i, (name, size)) in page_files.iter().enumerate() {
                let num = i + 1;
                let display_name = if name.chars().count() > 22 {
                    let truncated: String = name.chars().take(19).collect();
                    format!("{}...", truncated)
                } else {
                    name.clone()
                };
                let size_display = Self::format_file_size(*size);
                self.send_line(&format!(
                    "  {:>2}. {:<22} {}",
                    num, display_name, size_display
                ))
                .await?;
            }

            self.send_line("").await?;
            // The same footer as the Download picker, which needs the row
            // its outcome note takes; and no `ESC=Main`: ESC goes back, as Q
            // does, and on a middle page the extra item made the PETSCII line
            // 45 columns.
            self.send_line(&format!(
                "  Page {} of {}",
                page + 1,
                total_pages
            ))
            .await?;

            let mut nav = Vec::new();
            if page > 0 {
                nav.push(self.action_prompt("P", "Prev"));
            }
            if page + 1 < total_pages {
                nav.push(self.action_prompt("N", "Next"));
            }
            nav.push(self.action_prompt("Q", "Back"));
            nav.push(self.action_prompt("H", "Help"));
            self.send_line(&format!("  {}", nav.join(" | ")))
                .await?;
            self.send_line("").await?;
            self.send(&format!("  {} ", self.cyan("Select #:")))
                .await?;
            self.flush().await?;

            // Folded: the line reader does not, and the prompt shows capitals.
            let input = match self.get_line_input().await? {
                Some(s) if !s.is_empty() => s.trim().to_ascii_lowercase(),
                _ => return Ok(()),
            };

            match input.as_str() {
                "p" => {
                    page = page.saturating_sub(1);
                }
                "n" => {
                    if page + 1 < total_pages {
                        page += 1;
                    }
                }
                "q" => return Ok(()),
                "h" => {
                    self.show_help_page("DELETE HELP", Self::delete_help_lines())
                        .await?;
                }
                other => {
                    if let Ok(num) = other.parse::<usize>() {
                        if num >= 1 && num <= page_files.len() {
                            let (ref filename, _) = page_files[num - 1];
                            // The menu can browse into the CP/M emulator's
                            // folders: a disk it is using, or a file a CP/M
                            // program or an FTP upload is writing, is not
                            // offered for deletion.
                            if let Some(why) =
                                Self::file_change_refusal(&self.transfer_path().join(filename))
                            {
                                self.show_error(why).await?;
                                continue;
                            }
                            self.send_line("").await?;
                            let p = format!(
                                "  Delete {}? ({}/{}) ",
                                self.amber(filename),
                                self.green("Y"),
                                self.red("N"),
                            );
                            self.send(&p).await?;
                            self.flush().await?;

                            match self.read_byte_filtered().await? {
                                Some(b)
                                    if {
                                        let ch =
                                            if self.terminal_type == TerminalType::Petscii {
                                                petscii_to_ascii_byte(b)
                                            } else {
                                                b
                                            };
                                        ch == b'y' || ch == b'Y'
                                    } =>
                                {
                                    self.send_line("").await?;
                                    let path = self.transfer_path().join(filename);
                                    // Asked again after the answer: the
                                    // prompt can wait as long as the user
                                    // does, and another session may have
                                    // mounted or booted the disk meanwhile.
                                    if let Some(why) = Self::file_change_refusal(&path) {
                                        self.show_error(why).await?;
                                        continue;
                                    }
                                    match tokio::fs::remove_file(&path).await {
                                        Ok(()) => {
                                            self.send_line(&format!(
                                                "  {}",
                                                self.green("File deleted.")
                                            ))
                                            .await?;
                                            self.send_line("").await?;
                                            self.send(
                                                "  Press any key to continue.",
                                            )
                                            .await?;
                                            self.flush().await?;
                                            self.wait_for_key().await?;
                                        }
                                        Err(e) => {
                                            self.show_error(&format!(
                                                "Delete failed: {}",
                                                e
                                            ))
                                            .await?;
                                        }
                                    }
                                }
                                _ => {
                                    self.send_line("").await?;
                                    self.send_line("  Cancelled.").await?;
                                    self.send_line("").await?;
                                    self.send("  Press any key to continue.")
                                        .await?;
                                    self.flush().await?;
                                    self.wait_for_key().await?;
                                }
                            }
                        } else {
                            self.show_error("Invalid selection.").await?;
                        }
                    } else {
                        self.show_error("Enter a number, P, N, Q, or H.")
                            .await?;
                    }
                }
            }
        }
    }

    // ─── CHANGE DIRECTORY ───────────────────────────────────

    pub(in crate::telnet) async fn file_transfer_chdir(&mut self) -> Result<(), std::io::Error> {
        self.ensure_transfer_dir().await?;

        let entries =
            Self::list_transfer_entries_in(&self.transfer_path()).await?;
        let dirs: Vec<&str> = entries
            .iter()
            .filter(|(_, _, is_dir)| *is_dir)
            .map(|(name, _, _)| name.as_str())
            .collect();

        self.clear_screen().await?;
        let sep = self.separator();
        self.send_line(&sep).await?;
        self.send_line(&format!(
            "  {}",
            self.yellow("CHANGE DIRECTORY")
        ))
        .await?;
        self.send_line(&sep).await?;
        self.send_line("").await?;

        let max_dir = if self.terminal_type == TerminalType::Petscii {
            26
        } else {
            56
        };
        let dir_str =
            truncate_path_to_width(&self.transfer_dir_display(), max_dir);
        self.send_line(&format!(
            "  Current: {}",
            self.amber(&dir_str)
        ))
        .await?;
        self.send_line("").await?;

        // Every choice, `..` first when there is a parent, numbered across
        // pages so the selection below needs no page arithmetic.  Paged like
        // the download list: unpaged, fourteen subdirectories ran a PETSCII
        // screen past its 22 rows and scrolled the header away.
        let mut items: Vec<String> = Vec::new();
        if !self.transfer_subdir.is_empty() {
            items.push(self.cyan(".."));
        }
        for name in &dirs {
            let display = if name.chars().count() > 30 {
                let t: String = name.chars().take(27).collect();
                format!("{}...", t)
            } else {
                name.to_string()
            };
            items.push(format!("{}/", self.cyan(&display)));
        }
        if items.is_empty() {
            self.show_error("No subdirectories.").await?;
            return Ok(());
        }
        let total_pages = items.len().div_ceil(Self::TRANSFER_PAGE_SIZE);
        let mut page = 0usize;
        let mut first = true;
        let input = loop {
            // The header above is the first page's; later pages redraw it.
            if !std::mem::replace(&mut first, false) {
                self.clear_screen().await?;
                self.send_line(&sep).await?;
                self.send_line(&format!("  {}", self.yellow("CHANGE DIRECTORY"))).await?;
                self.send_line(&sep).await?;
                self.send_line("").await?;
                self.send_line(&format!("  Current: {}", self.amber(&dir_str))).await?;
                self.send_line("").await?;
            }
            let offset = page * Self::TRANSFER_PAGE_SIZE;
            let end = (offset + Self::TRANSFER_PAGE_SIZE).min(items.len());
            for (i, item) in items[offset..end].iter().enumerate() {
                self.send_line(&format!("  {:>2}. {}", offset + i + 1, item)).await?;
            }
            self.send_line("").await?;
            if total_pages > 1 {
                let mut nav = vec![format!("Page {}/{}", page + 1, total_pages)];
                if page > 0 {
                    nav.push(self.action_prompt("P", "Prev"));
                }
                if page + 1 < total_pages {
                    nav.push(self.action_prompt("N", "Next"));
                }
                self.send_line(&format!("  {}", nav.join(" | "))).await?;
            }
            self.send(&format!("  {} ", self.cyan("Select #:"))).await?;
            self.flush().await?;
            let input = match self.get_line_input().await? {
                Some(s) if !s.is_empty() => s.trim().to_ascii_lowercase(),
                _ => return Ok(()),
            };
            match input.as_str() {
                // At either end the key redraws the same page rather than
                // falling through to "Enter a number or Q." and leaving.
                "n" => page = (page + 1).min(total_pages - 1),
                "p" => page = page.saturating_sub(1),
                "q" => return Ok(()),
                _ => break input,
            }
        };

        if let Ok(n) = input.parse::<usize>() {
            if n == 0 {
                self.show_error("Invalid selection.").await?;
                return Ok(());
            }
            let has_parent = !self.transfer_subdir.is_empty();
            if has_parent && n == 1 {
                if let Some(pos) = self.transfer_subdir.rfind('/') {
                    self.transfer_subdir.truncate(pos);
                } else {
                    self.transfer_subdir.clear();
                }
            } else {
                let dir_idx = if has_parent { n - 2 } else { n - 1 };
                if dir_idx < dirs.len() {
                    let name = dirs[dir_idx];
                    let prev = self.transfer_subdir.clone();
                    if self.transfer_subdir.is_empty() {
                        self.transfer_subdir = name.to_string();
                    } else {
                        self.transfer_subdir =
                            format!("{}/{}", self.transfer_subdir, name);
                    }
                    if !self.verify_transfer_path() {
                        self.transfer_subdir = prev;
                        self.show_error("Access denied.").await?;
                    }
                } else {
                    self.show_error("Invalid selection.").await?;
                }
            }
        } else {
            self.show_error("Enter a number or Q.").await?;
        }
        Ok(())
    }

    /// Create a new subdirectory inside the current transfer working directory,
    /// then offer to make it the working directory.  The name goes through
    /// `validate_filename` (a single component — no `..`, `/`, or leading dot),
    /// so the new path can't escape the transfer base; the optional switch is
    /// still re-checked with `verify_transfer_path` for defense in depth.
    pub(in crate::telnet) async fn file_transfer_mkdir(&mut self) -> Result<(), std::io::Error> {
        self.ensure_transfer_dir().await?;

        self.clear_screen().await?;
        let sep = self.separator();
        self.send_line(&sep).await?;
        self.send_line(&format!("  {}", self.yellow("MAKE DIRECTORY")))
            .await?;
        self.send_line(&sep).await?;
        self.send_line("").await?;

        let max_dir = if self.terminal_type == TerminalType::Petscii {
            26
        } else {
            56
        };
        let dir_str = truncate_path_to_width(&self.transfer_dir_display(), max_dir);
        self.send_line(&format!("  In: {}", self.amber(&dir_str)))
            .await?;
        self.send_line("").await?;
        self.send(&format!("  {} ", self.cyan("New directory name:")))
            .await?;
        self.flush().await?;

        let name = match self.get_line_input().await? {
            Some(s) if !s.trim().is_empty() => s.trim().to_string(),
            _ => return Ok(()), // empty / cancel
        };

        if let Err(msg) = Self::validate_new_name(&name) {
            self.show_error(msg).await?;
            return Ok(());
        }

        let target = self.transfer_path().join(&name);
        match tokio::fs::create_dir(&target).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                self.show_error("That name already exists.").await?;
                return Ok(());
            }
            Err(e) => {
                self.show_error(&format!("Could not create: {}", e)).await?;
                return Ok(());
            }
        }

        let created = truncate_to_width(&format!("Created {}/", name), max_dir);
        self.send_line(&format!("  {}", self.green(&created))).await?;
        self.send_line("").await?;

        // Offer to switch into the new directory.
        self.send(&format!(
            "  {} ",
            self.cyan("Make this the working dir? (Y/N):")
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
            let prev = self.transfer_subdir.clone();
            if self.transfer_subdir.is_empty() {
                self.transfer_subdir = name.clone();
            } else {
                self.transfer_subdir = format!("{}/{}", self.transfer_subdir, name);
            }
            if self.verify_transfer_path() {
                let disp = truncate_path_to_width(&self.transfer_dir_display(), max_dir);
                self.send_line(&format!("  {} {}", self.dim("Now in:"), self.amber(&disp)))
                    .await?;
            } else {
                // Should not happen (validate_filename bars escape), but revert
                // and report rather than leave a bad subdir set.
                self.transfer_subdir = prev;
                self.show_error("Access denied.").await?;
                return Ok(());
            }
        }

        self.send_line("").await?;
        self.send("  Press any key to continue.").await?;
        self.flush().await?;
        self.wait_for_key().await?;
        Ok(())
    }
}

/// The block size a download's count can honestly be given in: classic
/// XMODEM's 128 and nothing else.  XMODEM-1K and YMODEM send their tail in 128s
/// and can fall back to 128 mid-file; ZMODEM, Kermit and Punter have no XMODEM
/// blocks.  Every summary used to count 128-byte blocks whatever had run.
fn download_block_size(protocol: DownloadProtocol) -> Option<usize> {
    matches!(protocol, DownloadProtocol::Xmodem).then_some(crate::xmodem::XMODEM_BLOCK_SIZE)
}

/// `  N bytes[, M blocks][, T.Ts]`, the size line every transfer summary prints.
fn transfer_size_line(
    bytes: usize,
    block: Option<usize>,
    elapsed: Option<std::time::Duration>,
) -> String {
    let mut line = format!("  {bytes} bytes");
    if let Some(b) = block {
        line += &format!(", {} blocks", bytes.div_ceil(b));
    }
    if let Some(t) = elapsed {
        line += &format!(", {:.1}s", t.as_secs_f64());
    }
    line
}

#[cfg(test)]
mod size_line_tests {
    use super::*;

    /// **A block count only where it is true**: after a classic XMODEM
    /// download.  Every summary counted 128-byte blocks whatever had run --
    /// eight times too many for a 1K transfer, and invented for ZMODEM,
    /// Kermit and Punter -- and before a download the protocol is not yet
    /// chosen.
    #[test]
    fn test_blocks_are_counted_only_for_classic_xmodem() {
        assert_eq!(download_block_size(DownloadProtocol::Xmodem), Some(128));
        for p in [
            DownloadProtocol::Xmodem1k,
            DownloadProtocol::Ymodem,
            DownloadProtocol::Zmodem,
            DownloadProtocol::Kermit,
            DownloadProtocol::Punter,
        ] {
            assert_eq!(download_block_size(p), None, "{p:?}");
        }
        let t = Some(std::time::Duration::from_millis(1500));
        assert_eq!(transfer_size_line(300, Some(128), t), "  300 bytes, 3 blocks, 1.5s");
        assert_eq!(transfer_size_line(300, None, t), "  300 bytes, 1.5s");
        assert_eq!(transfer_size_line(300, None, None), "  300 bytes");
        // And no summary computes its own count any more.
        let src = include_str!("transfer.rs").replace("\r\n", "\n");
        let code = &src[..src.find("fn download_block_size(").unwrap()];
        assert!(!code.contains("XMODEM_BLOCK_SIZE)"), "a summary counts its own blocks again");
        assert!(!code.contains("blocks, {:.1}s"), "a summary formats its own block count again");
    }
}

