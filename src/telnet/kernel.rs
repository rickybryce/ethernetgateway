//! Gateway Shell — a CP/M-inspired file-management shell, with no CPU
//! emulation.  ("CP/M-inspired" describes the command style + `A>` prompt;
//! it is deliberately *not* a CP/M-compatible shell, hence the neutral
//! user-facing name.  Internal identifiers keep the `cpm_` codename.)
//!
//! Presents the configured `transfer_dir` as drive **A:** and gives a
//! logged-in telnet/SSH user a CP/M CCP-style `A>` prompt with resident
//! file-management commands (DIR, TYPE, ERA, REN, COPY, MOVE, MKDIR,
//! RMDIR, CD, PWD, STAT, DUMP, FIND/WHERE, CLS, VER, HELP).  Everything is implemented purely
//! in Rust over the host filesystem; there is **no** Z80 / BDOS / BIOS
//! emulation and **no** `.COM` execution — that is the separate CP/M
//! emulator (`cpm_emu.rs`), which runs real `.COM` software on an emulated
//! Z80.
//!
//! ## Jailing
//! Every command resolves names under `transfer_dir` and can never touch
//! anything above it.  We reuse the transfer subsystem's tested jail
//! primitives rather than inventing new path logic: [`TelnetSession::validate_filename`]
//! gates every path component, the current directory is the shared
//! `self.transfer_subdir`, and directory operands are canonicalized and
//! checked with `starts_with(transfer_dir)` for symlink defense — the same
//! belt-and-suspenders `verify_transfer_path` uses.
//!
//! ## Deliberate deviations from stock CP/M (documented for users)
//! - **Paths.** CP/M filenames carry no directory; ours do.  Operands may
//!   be path-qualified with `/` (Unix-style, matching how `transfer_subdir`
//!   is stored): `FILE.TXT` = cwd, `/FILE.TXT` = drive root, `SUB/FILE.TXT`
//!   = into subdir `SUB`, `../FILE.TXT` = parent.  This is what lets COPY /
//!   MOVE / CD move files *between* directories — something the base CP/M
//!   command set cannot express.
//! - **`MOVE` / `MV`** is an invented verb (stock CP/M has no move); `REN`
//!   stays directory-local.
//! - **8.3 is not enforced.**  Files arrive from XMODEM/YMODEM/ZMODEM/Kermit
//!   uploads with names up to 64 chars; forcing 8.3 would hide or mangle
//!   them.  Host names are kept verbatim on disk and shown uppercased in DIR
//!   for CP/M feel; wildcards match case-insensitively against the real name.
//! - **Case-insensitive name resolution.**  CP/M is case-insensitive, DIR
//!   shows names uppercased (so the user can't tell the host case), and
//!   PETSCII terminals swap case on the wire — so `CD`/`TYPE`/`ERA`/… match
//!   an existing name case-insensitively (exact case wins, else the first
//!   case-insensitive hit), resolving to the real on-disk name.  Newly
//!   *created* names (MKDIR, COPY/MOVE destinations) keep the case as typed.
//! - **Prompt** shows the cwd (`A:SUB>`) when in a subdirectory, where stock
//!   CP/M only ever shows `A>`.

use super::*;
use std::path::PathBuf;

/// Upper bound on what the interactive `TYPE` / `DUMP` viewers will read into
/// memory before paging.  Files can be up to the 8 MB transfer cap, but
/// pre-formatting a whole 8 MB file into wrapped lines (TYPE) or hex rows
/// (DUMP) would materialize tens of MB of `String`s per session; a 1 MiB
/// viewer cap keeps that bounded (a hex dump or terminal listing of anything
/// larger is not a useful thing to page over a retro link anyway).  Larger
/// files are still transferable — just download them instead of viewing.
const CPM_VIEW_MAX: usize = 1024 * 1024;

/// A parsed Gateway Shell command.  Operands are owned so the parser is a
/// pure `&str -> CpmCmd` function with no borrow of the input line.
#[derive(Debug, Clone, PartialEq)]
pub(in crate::telnet) enum CpmCmd {
    /// `DIR [pattern]` / `LS` — list the cwd (or a wildcard/path match).
    Dir(Option<String>),
    /// `FIND pattern` / `WHERE` — recursively search drive A: for files
    /// whose name matches the wildcard, printing each match's A: path.
    Find(String),
    /// `TYPE file` — display a text file, paginated.
    Type(String),
    /// `DUMP file` — hex + ASCII dump, paginated.
    Dump(String),
    /// `ERA file` / `DEL` / `RM` — erase file(s) (wildcard allowed).
    Era(String),
    /// `REN new=old` / `REN old new` — rename within one directory.
    Ren { new: String, old: String },
    /// `COPY dst src` / `PIP dst=src` / `CP` — copy a file (no clobber).
    Copy { dst: String, src: String },
    /// `MOVE dst src` / `MV` — relocate a file across directories.
    Move { dst: String, src: String },
    /// `MKDIR name` / `MD` — create a subdirectory.
    Mkdir(String),
    /// `RMDIR name` / `RD` — remove an empty subdirectory.
    Rmdir(String),
    /// `CD [path]` / `CHDIR` — change the working directory.
    Cd(Option<String>),
    /// `PWD` — print the current drive-A path.
    Pwd,
    /// `STAT [file]` — free space / per-file size.
    Stat(Option<String>),
    /// `CLS` / `CLEAR` — clear the screen.
    Cls,
    /// `VER` / `VERSION` — show the gateway/shell version.
    Ver,
    /// `HELP` / `?` — the command reference.  Any trailing operand is
    /// accepted but ignored (there is no per-command help yet), so
    /// `HELP DIR` shows the full page rather than erroring.
    Help(Option<String>),
    /// `EXIT` / `BYE` / `QUIT` — leave the shell.
    Exit,
    /// `USER` — reported as unsupported (we have no USER areas).
    User,
    /// Blank line — just reprint the prompt.
    Empty,
    /// Unknown verb — CP/M echoes it back with a `?`.
    Unknown(String),
    /// A recognized verb missing its required operand.
    NeedsArg(&'static str),
}

impl TelnetSession {
    // ─── Entry point / REPL ──────────────────────────────────

    /// The CP/M-style COPY/MOVE reminder + examples shown in the entry banner
    /// so users meet the (unusual today) destination-first operand order
    /// before their first COPY/MOVE.  Mirrors the "DEST first" lines in
    /// [`TelnetSession::cpm_help_lines`]; keep the two in sync.  Lines embed their own
    /// indentation and are fit-tested for 40-col PETSCII via
    /// `all_help_line_groups`.
    pub(in crate::telnet) const CPM_ENTRY_TIPS: &'static [&'static str] = &[
        "  COPY/MOVE take DEST first:",
        "    COPY SUB/ FILE.TXT",
        "    MOVE /DONE/ OLD.DAT",
    ];

    /// Run the Gateway Shell as a blocking sub-loop, exactly like
    /// `weather()` / `ai_chat()`.  Returns to the File Transfer menu on
    /// `EXIT`/ESC; a disconnect surfaces as `Ok(())` here and is detected
    /// by the caller's next write (same model as the other sub-loops).
    pub(in crate::telnet) async fn cpm_shell(&mut self) -> Result<(), std::io::Error> {
        // A subdir left over from the File Transfer menu might have been
        // removed out from under us, or replaced by a file; snap back to root.
        // Asked before `ensure_transfer_dir`, which would make the removed
        // folder again.
        if !self.verify_transfer_path() || !self.transfer_path().is_dir() {
            self.transfer_subdir.clear();
        }
        self.ensure_transfer_dir().await?;

        self.clear_screen().await?;
        let sep = self.separator();
        self.send_line(&sep).await?;
        self.send_line(&format!("  {}", self.yellow("GATEWAY SHELL  (drive A:)")))
            .await?;
        self.send_line(&sep).await?;
        self.send_line("").await?;
        self.send_line(&format!(
            "  {}",
            self.dim("Type HELP for commands, EXIT to")
        ))
        .await?;
        self.send_line(&format!("  {}", self.dim("return to the transfer menu.")))
            .await?;
        self.send_line("").await?;
        // Surface the CP/M destination-first operand order up front so a
        // user's first COPY/MOVE isn't a surprise (mirrors HELP).  Lines embed
        // their own indentation, so print them as-is (dimmed).
        for tip in Self::CPM_ENTRY_TIPS {
            self.send_line(&self.dim(tip)).await?;
        }
        self.send_line("").await?;

        loop {
            let prompt = self.cpm_prompt();
            self.send(&prompt).await?;
            self.flush().await?;

            let line = match self.get_line_input().await? {
                Some(s) => s,
                None => break, // ESC or disconnect
            };

            match Self::cpm_parse(&line) {
                CpmCmd::Empty => continue,
                CpmCmd::Exit => break,
                CpmCmd::Pwd => self.cpm_pwd().await?,
                CpmCmd::Cls => self.clear_screen().await?,
                CpmCmd::Ver => self.cpm_ver().await?,
                CpmCmd::Find(pat) => self.cpm_find(&pat).await?,
                CpmCmd::Dir(pat) => self.cpm_dir(pat.as_deref()).await?,
                CpmCmd::Cd(path) => self.cpm_cd(path.as_deref()).await?,
                CpmCmd::Stat(f) => self.cpm_stat(f.as_deref()).await?,
                CpmCmd::Type(f) => self.cpm_type(&f).await?,
                CpmCmd::Dump(f) => self.cpm_dump(&f).await?,
                CpmCmd::Mkdir(n) => self.cpm_mkdir(&n).await?,
                CpmCmd::Rmdir(n) => self.cpm_rmdir(&n).await?,
                CpmCmd::Era(p) => self.cpm_era(&p).await?,
                CpmCmd::Ren { new, old } => self.cpm_ren(&new, &old).await?,
                CpmCmd::Copy { dst, src } => self.cpm_copy(&dst, &src).await?,
                CpmCmd::Move { dst, src } => self.cpm_move(&dst, &src).await?,
                CpmCmd::Help(topic) => self.cpm_help(topic.as_deref()).await?,
                CpmCmd::User => {
                    self.cpm_err("USER areas are not supported.").await?;
                }
                CpmCmd::NeedsArg(usage) => {
                    self.cpm_err(&format!("Usage: {}", usage)).await?;
                }
                CpmCmd::Unknown(verb) => {
                    // CP/M's classic "echo the bad verb + ?" error.
                    self.send_line(&format!("  {}?", verb.to_uppercase()))
                        .await?;
                }
            }
        }
        Ok(())
    }

    /// The prompt string: `A>` at the root, `A:SUB>` (uppercased) in a
    /// subdirectory so the user always sees where they are.
    ///
    /// The path keeps its tail when it is long (`A:...DEEP/HERE>`): a prompt
    /// that wraps on a 40-column screen leaves no room to type, and the tail
    /// is the part that says where you are.
    fn cpm_prompt(&self) -> String {
        if self.transfer_subdir.is_empty() {
            "A>".to_string()
        } else {
            let room = if self.terminal_type == TerminalType::Petscii { 16 } else { 40 };
            format!(
                "A:{}>",
                crate::webbrowser::truncate_path_to_width(&self.transfer_subdir.to_uppercase(), room)
            )
        }
    }

    /// Columns a line may use after the two-space indent every line carries.
    fn cpm_line_room(&self) -> usize {
        // 37 on a C64, not 38: two of indent plus a 38-column path is a full
        // 40-column row, which a C64 wraps on its own -- and the CR LF after
        // it then moves down a second row.
        // The same holds for an 80-column terminal that wraps at its last
        // column, hence 77 there and not 78.
        if self.terminal_type == TerminalType::Petscii { PETSCII_WIDTH - 3 } else { 77 }
    }

    /// Print an inline (red) error line and return.  Unlike `show_error`,
    /// this does not clear the screen or wait for a keypress — a shell shows
    /// the error and the REPL loop immediately re-prints the prompt.
    async fn cpm_err(&mut self, msg: &str) -> Result<(), std::io::Error> {
        let colored = self.red(msg);
        self.send_line(&format!("  {}", colored)).await
    }

    /// Like [`Self::cpm_err`], but follows the red error with a dim usage-example
    /// line.  Used by COPY / MOVE, whose CP/M-style **destination-first**
    /// operand order (`COPY dst src`) is the reverse of the src-first order
    /// most users expect today, so a failing command (typically "File not
    /// found." after the operands were swapped) reminds them of the form.
    async fn cpm_err_eg(&mut self, msg: &str, example: &str) -> Result<(), std::io::Error> {
        self.cpm_err(msg).await?;
        let eg = self.dim(&format!("e.g. {}", example));
        self.send_line(&format!("  {}", eg)).await
    }

    // ─── Parsing (pure) ──────────────────────────────────────

    /// Parse a raw input line into a [`CpmCmd`].  Case-insensitive verb,
    /// whitespace-tokenized operands.  Pure — unit-tested directly.
    pub(in crate::telnet) fn cpm_parse(line: &str) -> CpmCmd {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return CpmCmd::Empty;
        }
        // Split verb from the rest (operands keep their internal spacing
        // trimmed at the ends).
        let (verb, rest) = match trimmed.split_once(char::is_whitespace) {
            Some((v, r)) => (v, r.trim()),
            None => (trimmed, ""),
        };
        let verb_lc = verb.to_ascii_lowercase();
        let arg = if rest.is_empty() {
            None
        } else {
            Some(rest.to_string())
        };

        match verb_lc.as_str() {
            "dir" | "ls" => CpmCmd::Dir(arg),
            "type" => match arg {
                Some(a) => CpmCmd::Type(a),
                None => CpmCmd::NeedsArg("TYPE file"),
            },
            "dump" => match arg {
                Some(a) => CpmCmd::Dump(a),
                None => CpmCmd::NeedsArg("DUMP file"),
            },
            "era" | "del" | "rm" => match arg {
                Some(a) => CpmCmd::Era(a),
                None => CpmCmd::NeedsArg("ERA file"),
            },
            "ren" | "rename" => Self::parse_ren(rest),
            "copy" | "pip" | "cp" => Self::parse_two_operand(rest, /*is_move=*/ false),
            "move" | "mv" => Self::parse_two_operand(rest, /*is_move=*/ true),
            "mkdir" | "md" => match arg {
                Some(a) => CpmCmd::Mkdir(a),
                None => CpmCmd::NeedsArg("MKDIR name"),
            },
            "rmdir" | "rd" => match arg {
                Some(a) => CpmCmd::Rmdir(a),
                None => CpmCmd::NeedsArg("RMDIR name"),
            },
            "cd" | "chdir" => CpmCmd::Cd(arg),
            "pwd" => CpmCmd::Pwd,
            "stat" => CpmCmd::Stat(arg),
            "cls" | "clear" => CpmCmd::Cls,
            "ver" | "version" => CpmCmd::Ver,
            "find" | "where" => match arg {
                Some(a) => CpmCmd::Find(a),
                None => CpmCmd::NeedsArg("FIND pattern"),
            },
            "help" | "?" => CpmCmd::Help(arg),
            "exit" | "bye" | "quit" => CpmCmd::Exit,
            "user" => CpmCmd::User,
            _ => CpmCmd::Unknown(verb.to_string()),
        }
    }

    /// `REN` accepts both the CP/M `REN new=old` form and the DOS-style
    /// `REN old new` space form.  The `=` form is unambiguous; the space
    /// form follows DOS order (source first, destination second).
    fn parse_ren(rest: &str) -> CpmCmd {
        if rest.is_empty() {
            return CpmCmd::NeedsArg("REN new=old");
        }
        if let Some((new, old)) = rest.split_once('=') {
            let new = new.trim();
            let old = old.trim();
            if new.is_empty() || old.is_empty() {
                return CpmCmd::NeedsArg("REN new=old");
            }
            return CpmCmd::Ren {
                new: new.to_string(),
                old: old.to_string(),
            };
        }
        let mut toks = rest.split_whitespace();
        match (toks.next(), toks.next()) {
            // Space form is DOS order: OLD then NEW.
            (Some(old), Some(new)) => CpmCmd::Ren {
                new: new.to_string(),
                old: old.to_string(),
            },
            _ => CpmCmd::NeedsArg("REN new=old  (or REN old new)"),
        }
    }

    /// COPY / MOVE share `dst src` / `dst=src` operand parsing.  The
    /// destination is first (CP/M `PIP dest=source` order).
    fn parse_two_operand(rest: &str, is_move: bool) -> CpmCmd {
        let usage: &'static str = if is_move { "MOVE dst src" } else { "COPY dst src" };
        if rest.is_empty() {
            return CpmCmd::NeedsArg(usage);
        }
        let (dst, src) = if let Some((d, s)) = rest.split_once('=') {
            (d.trim().to_string(), s.trim().to_string())
        } else {
            let mut toks = rest.split_whitespace();
            match (toks.next(), toks.next()) {
                (Some(d), Some(s)) => (d.to_string(), s.to_string()),
                _ => return CpmCmd::NeedsArg(usage),
            }
        };
        if dst.is_empty() || src.is_empty() {
            return CpmCmd::NeedsArg(usage);
        }
        if is_move {
            CpmCmd::Move { dst, src }
        } else {
            CpmCmd::Copy { dst, src }
        }
    }

    // ─── Path resolution / jail (pure component logic) ───────

    /// Normalize a path operand into a component vector relative to the
    /// drive-A root, purely from string logic.
    ///
    /// - A leading `/` resolves from the root; otherwise from `cwd`.
    /// - `.` is skipped, `..` pops one component (popping past the root is
    ///   an `Access denied.` error — the jail can never be escaped).
    /// - Every real component is gated by [`TelnetSession::validate_filename`], so illegal
    ///   characters, over-length names, leading dots, and `..`-embedding are
    ///   all rejected here, before any disk access.
    ///
    /// `cwd` is `self.transfer_subdir` (a `/`-separated relative path, `""`
    /// at root).  Pure — unit-tested directly.
    pub(in crate::telnet) fn cpm_normalize(
        cwd: &str,
        operand: &str,
    ) -> Result<Vec<String>, &'static str> {
        let mut comps: Vec<String> = if operand.starts_with('/') {
            Vec::new()
        } else {
            cwd.split('/')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect()
        };
        for part in operand.split('/') {
            if part.is_empty() || part == "." {
                continue;
            }
            if part == ".." {
                if comps.pop().is_none() {
                    return Err("Access denied.");
                }
                continue;
            }
            Self::validate_filename(part)?;
            comps.push(part.to_string());
        }
        Ok(comps)
    }

    /// Split an operand into its directory portion and its leaf (the part
    /// after the last `/`).  The leaf may be empty (a trailing `/` means a
    /// directory operand) or a wildcard pattern.
    fn cpm_split_leaf(operand: &str) -> (&str, &str) {
        match operand.rfind('/') {
            Some(i) => (&operand[..=i], &operand[i + 1..]),
            None => ("", operand),
        }
    }

    /// Walk a normalized component list under `base`, matching each
    /// component against the real directory entries — an exact-case match
    /// wins, otherwise the first case-insensitive match is used — and return
    /// the list of **real on-disk names**.  Returns `None` if any component
    /// has no match.
    ///
    /// This is what makes the shell case-insensitive like real CP/M: `DIR`
    /// shows names uppercased (so the user can't tell the host case), and
    /// PETSCII terminals swap case on the wire, so `CD Z80ASM`, `CD z80asm`,
    /// and a real `z80asm` on disk must all resolve to the same directory.
    /// It only ever descends into genuine children of `base` (never `..`),
    /// so it cannot escape the jail — the caller still canonicalizes the
    /// result and re-checks the `transfer_dir` prefix.
    pub(in crate::telnet) fn cpm_real_components(
        base: &std::path::Path,
        comps: &[String],
    ) -> Option<Vec<String>> {
        let mut cur = base.to_path_buf();
        let mut real = Vec::with_capacity(comps.len());
        for comp in comps {
            let name = if cur.join(comp).exists() {
                comp.clone()
            } else {
                let mut hit = None;
                if let Ok(rd) = std::fs::read_dir(&cur) {
                    for entry in rd.flatten() {
                        if let Some(n) = entry.file_name().to_str()
                            && n.eq_ignore_ascii_case(comp)
                        {
                            hit = Some(n.to_string());
                            break;
                        }
                    }
                }
                hit?
            };
            cur = cur.join(&name);
            real.push(name);
        }
        Some(real)
    }

    /// Whether any of `comps`, walked down from `base`, is a symbolic link.
    ///
    /// **The shell does not follow links, anywhere.**  DIR never listed one
    /// (a link is neither a file nor a folder to `DirEntry::metadata`) and
    /// FIND skips them, but the commands that take a name followed them to
    /// the target: `ERA LINK` deleted the file it pointed at, and `REN`,
    /// which the help calls in-place, moved that file out of its own folder.
    /// A name DIR cannot show is now one no command can reach.  Links out of
    /// the transfer folder were already refused by the canonical prefix check;
    /// this is about the ones that stay inside it.
    fn cpm_crosses_symlink(base: &std::path::Path, comps: &[String]) -> bool {
        let mut cur = base.to_path_buf();
        comps.iter().any(|c| {
            cur.push(c);
            std::fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink())
        })
    }

    /// Resolve a directory operand to a canonicalized absolute path that is
    /// verified to exist inside the jail.  Component matching is
    /// case-insensitive (see `cpm_real_components`).  Used by CD and as the
    /// parent resolver for file operands.
    fn cpm_dir_abs(&self, dir_operand: &str) -> Result<PathBuf, &'static str> {
        let comps = Self::cpm_normalize(&self.transfer_subdir, dir_operand)?;
        let cfg = config::get_config();
        let base = std::fs::canonicalize(&cfg.transfer_dir).map_err(|_| "Access denied.")?;
        let real = Self::cpm_real_components(&base, &comps).ok_or("No such directory.")?;
        if Self::cpm_crosses_symlink(&base, &real) {
            return Err("No such directory.");
        }
        let mut abs = base.clone();
        for c in &real {
            abs.push(c);
        }
        let canon = std::fs::canonicalize(&abs).map_err(|_| "No such directory.")?;
        if !canon.starts_with(&base) {
            return Err("Access denied.");
        }
        if !canon.is_dir() {
            return Err("Not a directory.");
        }
        Ok(canon)
    }

    /// Resolve a file operand that must already exist, to a canonicalized
    /// absolute path verified inside the jail and confirmed to be a regular
    /// file.  The directory portion and the filename are both matched
    /// case-insensitively (CP/M semantics).  A symbolic link is not a file
    /// here (`cpm_crosses_symlink`), and the full path is canonicalized and
    /// checked against the jail as well.
    fn cpm_existing_file(&self, operand: &str) -> Result<PathBuf, &'static str> {
        let (dir_part, leaf) = Self::cpm_split_leaf(operand);
        if leaf.is_empty() {
            return Err("Not a file.");
        }
        Self::validate_filename(leaf)?;
        let dir = self.cpm_dir_abs(dir_part)?;
        // Match the filename case-insensitively within the resolved dir.
        let leaf_owned = leaf.to_string();
        let real = Self::cpm_real_components(&dir, std::slice::from_ref(&leaf_owned))
            .ok_or("File not found.")?;
        let path = dir.join(&real[0]);
        if Self::cpm_crosses_symlink(&dir, &real) {
            return Err("File not found.");
        }
        let cfg = config::get_config();
        let base = std::fs::canonicalize(&cfg.transfer_dir).map_err(|_| "Access denied.")?;
        let canon = std::fs::canonicalize(&path).map_err(|_| "File not found.")?;
        if !canon.starts_with(&base) {
            return Err("Access denied.");
        }
        if !canon.is_file() {
            return Err("Not a file.");
        }
        Ok(canon)
    }

    /// Resolve a *destination* file operand into `(parent_dir, filename)`.
    /// The parent directory must exist inside the jail; the filename itself
    /// need not exist (it is being created).  When `src_name` is given and
    /// the operand names an existing directory (or ends with `/`), the
    /// destination becomes that directory plus the source's own filename —
    /// the "COPY into a dir" convenience.
    fn cpm_dest_file(
        &self,
        operand: &str,
        src_name: &str,
    ) -> Result<(PathBuf, String), &'static str> {
        // A trailing slash forces a directory target; otherwise, if the
        // operand resolves to an existing directory, treat it as one too.
        // Both mean "into that directory, keeping the source name".  Resolve
        // once per branch (no double canonicalize).
        if operand.ends_with('/') {
            return Ok((self.cpm_dir_abs(operand)?, src_name.to_string()));
        }
        if let Ok(dir) = self.cpm_dir_abs(operand) {
            return Ok((dir, src_name.to_string()));
        }
        let (dir_part, leaf) = Self::cpm_split_leaf(operand);
        if leaf.is_empty() {
            return Err("Bad destination.");
        }
        Self::validate_new_name(leaf)?;
        let dir = self.cpm_dir_abs(dir_part)?;
        Ok((dir, leaf.to_string()))
    }

    /// Whether `name` is already taken in `dir` **ignoring case**, by
    /// anything other than `except` (a canonical path, the file being moved
    /// or renamed).
    ///
    /// Every lookup here is case-insensitive and DIR shows names in capitals,
    /// but the four commands that create a name checked for a clash in the
    /// exact case typed.  On a case-sensitive filesystem -- Linux, the Pi --
    /// `COPY BACKUP.TXT README.TXT` beside an existing `backup.txt` made a
    /// second file DIR showed identically, and later commands picked one of
    /// the two by exact case.  macOS and Windows refuse that on their own.
    ///
    /// `except` lets MOVE and REN change a name's case, which is the one
    /// reason to target a name that matches the source; COPY passes `None`,
    /// since a case-variant copy beside its own source is the duplicate.
    fn cpm_name_taken(
        dir: &std::path::Path,
        name: &str,
        except: Option<&std::path::Path>,
    ) -> bool {
        let Some(real) = Self::cpm_real_components(dir, &[name.to_string()]) else {
            return false;
        };
        // The source itself: same folder, same name but for case, same file.
        // All three, because on macOS and Windows the new spelling already
        // opens the source, and a hard link is one file under two names.
        !except.is_some_and(|src| {
            src.parent() == Some(dir)
                && src.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.eq_ignore_ascii_case(name))
                && crate::cpm::same_host_file(&dir.join(&real[0]), src)
        })
    }

    /// Why this file must be left alone right now: the CP/M emulator is using
    /// it, or an FTP upload is on its way to that name.  An upload renames
    /// itself over whatever holds the name when it finishes, so a destination
    /// is asked about too, whether or not it exists yet.
    pub(in crate::telnet) fn file_change_refusal(path: &std::path::Path) -> Option<&'static str> {
        crate::cpm::outside_change_refusal(path)
            .or_else(|| crate::ftp::store::is_being_written(path).then_some("Being uploaded by FTP."))
    }

    // ─── Wildcard glob (pure) ────────────────────────────────

    /// CP/M / DOS wildcard match: `*` matches any run of characters
    /// (including none), `?` matches exactly one character.  Matching is
    /// case-insensitive and applies to the whole filename (we do not split
    /// on the `8.3` dot, because our names are not 8.3).  Pure —
    /// unit-tested directly.
    pub(in crate::telnet) fn cpm_glob_match(pattern: &str, name: &str) -> bool {
        // Classic two-pointer glob with backtracking on `*`.
        let p: Vec<char> = pattern.chars().flat_map(char::to_lowercase).collect();
        let n: Vec<char> = name.chars().flat_map(char::to_lowercase).collect();
        let (mut pi, mut ni) = (0usize, 0usize);
        let (mut star, mut mark) = (None::<usize>, 0usize);
        while ni < n.len() {
            if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
                pi += 1;
                ni += 1;
            } else if pi < p.len() && p[pi] == '*' {
                star = Some(pi);
                mark = ni;
                pi += 1;
            } else if let Some(s) = star {
                pi = s + 1;
                mark += 1;
                ni = mark;
            } else {
                return false;
            }
        }
        while pi < p.len() && p[pi] == '*' {
            pi += 1;
        }
        pi == p.len()
    }

    /// True if an operand contains a wildcard metacharacter.
    fn cpm_has_wildcard(s: &str) -> bool {
        s.contains('*') || s.contains('?')
    }

    // ─── Commands: read-only ─────────────────────────────────

    /// `PWD` — print the current drive-A path.
    async fn cpm_pwd(&mut self) -> Result<(), std::io::Error> {
        let path = if self.transfer_subdir.is_empty() {
            "A:/".to_string()
        } else {
            format!("A:/{}", self.transfer_subdir.to_uppercase())
        };
        let path = crate::webbrowser::truncate_path_to_width(&path, self.cpm_line_room());
        self.send_line(&format!("  {}", self.amber(&path))).await
    }

    /// `DIR [pattern]` — list the cwd (or a path-qualified / wildcard set).
    /// Module-visible so `tests.rs` can drive the operand handling directly.
    pub(in crate::telnet) async fn cpm_dir(
        &mut self,
        pattern: Option<&str>,
    ) -> Result<(), std::io::Error> {
        // Resolve the directory to list + the name pattern to match.
        //
        // A wildcard-free operand that names an existing directory lists that
        // directory's contents, so `DIR SUB` behaves like `DIR SUB/` (the
        // DOS/Unix expectation).  Otherwise the last path component is treated
        // as a name/glob pattern to match within its parent.
        //
        // Resolution is not free — `cpm_dir_abs` makes two `canonicalize` calls
        // and walks the components case-insensitively — and this was written as
        // a match guard, which cannot bind what it resolves, so `DIR SUB` ran
        // the whole resolution twice.  Try it as a directory and *keep* the
        // result instead.
        let as_dir = match pattern {
            Some(p) if !Self::cpm_has_wildcard(p) => self.cpm_dir_abs(p).ok(),
            _ => None,
        };
        let (dir, name_pat) = match (as_dir, pattern) {
            (Some(d), _) => (d, "*".to_string()),
            (None, operand) => {
                // Either no operand (list the cwd) or one whose last component
                // is a name/glob; in both cases the *parent* is what we resolve,
                // and its error is the one worth reporting.
                let (dir_part, leaf) = match operand {
                    Some(p) => Self::cpm_split_leaf(p),
                    None => ("", "*"),
                };
                let leaf = if leaf.is_empty() { "*" } else { leaf };
                match self.cpm_dir_abs(dir_part) {
                    Ok(d) => (d, leaf.to_string()),
                    Err(e) => return self.cpm_err(e).await,
                }
            }
        };

        let entries = Self::list_transfer_entries_in(&dir).await?;
        let mut lines: Vec<String> = Vec::new();
        let mut files = 0u64;
        let mut dirs = 0u64;
        let mut total_bytes = 0u64;
        for (name, size, is_dir) in &entries {
            if !Self::cpm_glob_match(&name_pat, name) {
                continue;
            }
            let disp = truncate_to_width(&name.to_uppercase(), 24);
            if *is_dir {
                dirs += 1;
                lines.push(format!("  {:<24} {}", disp, self.cyan("<DIR>")));
            } else {
                files += 1;
                total_bytes += *size;
                lines.push(format!("  {:<24} {:>9}", disp, Self::format_file_size(*size)));
            }
        }

        if lines.is_empty() {
            return self.cpm_err("No file").await;
        }
        lines.push(String::new());
        lines.push(format!(
            "  {} file(s), {} dir(s), {}",
            files,
            dirs,
            Self::format_file_size(total_bytes)
        ));
        self.cpm_page_lines(&lines).await
    }

    /// `VER` / `VERSION` — print the shell identity + gateway version.
    async fn cpm_ver(&mut self) -> Result<(), std::io::Error> {
        let line = format!("Ethernet Gateway Shell {}", env!("CARGO_PKG_VERSION"));
        self.send_line(&format!("  {}", line)).await
    }

    /// `FIND pattern` / `WHERE` — recursively search the whole of drive A:
    /// (not just the cwd) for files whose leaf name matches the wildcard,
    /// printing each hit's A: path.  The walk is bounded and offloaded to a
    /// blocking thread; symlinks are never followed (jail safety).
    async fn cpm_find(&mut self, pattern: &str) -> Result<(), std::io::Error> {
        // A whole-drive search matches on the leaf name only; a path-qualified
        // pattern isn't meaningful here.
        if pattern.contains('/') {
            return self.cpm_err("FIND takes a name, not a path.").await;
        }
        let cfg = config::get_config();
        let base = match std::fs::canonicalize(&cfg.transfer_dir) {
            Ok(b) => b,
            Err(_) => return self.cpm_err("No such directory.").await,
        };
        let pat = pattern.to_string();
        let (mut matches, truncated) =
            tokio::task::spawn_blocking(move || Self::cpm_find_walk(&base, &pat))
                .await
                .unwrap_or_else(|_| (Vec::new(), false));
        if matches.is_empty() {
            return self.cpm_err("No file").await;
        }
        matches.sort();
        // One screen row each, or `cpm_page_lines` -- which counts lines, not
        // rows -- lets a wrapped page scroll its own top away.
        let room = self.cpm_line_room();
        for m in &mut matches {
            let path = m.trim_start();
            *m = format!("  {}", crate::webbrowser::truncate_path_to_width(path, room));
        }
        let count = matches.len();
        matches.push(String::new());
        matches.push(format!(
            "  {} found.{}",
            count,
            if truncated { "  (more not shown)" } else { "" }
        ));
        self.cpm_page_lines(&matches).await
    }

    /// Bounded, symlink-safe recursive walk under `base` collecting files whose
    /// leaf name matches `pattern` (case-insensitive).  Returns the display
    /// lines (`  /SUB/FILE.TXT`, uppercased like DIR) and whether a scan or
    /// result cap was hit.  Pure/blocking — call via `spawn_blocking`.
    fn cpm_find_walk(base: &std::path::Path, pattern: &str) -> (Vec<String>, bool) {
        const SCAN_CAP: usize = 20_000;
        const RESULT_CAP: usize = 500;
        let mut out: Vec<String> = Vec::new();
        let mut scanned = 0usize;
        // Iterative DFS: (dir path, A:-relative prefix).
        let mut stack: Vec<(std::path::PathBuf, String)> =
            vec![(base.to_path_buf(), String::new())];
        while let Some((dir, rel)) = stack.pop() {
            let rd = match std::fs::read_dir(&dir) {
                Ok(d) => d,
                Err(_) => continue,
            };
            for entry in rd.flatten() {
                scanned += 1;
                if scanned > SCAN_CAP {
                    return (out, true);
                }
                // Never follow symlinks — keeps the walk inside the jail and
                // rules out cycles.
                let ft = match entry.file_type() {
                    Ok(t) => t,
                    Err(_) => continue,
                };
                if ft.is_symlink() {
                    continue;
                }
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                let child_rel = if rel.is_empty() {
                    name.clone()
                } else {
                    format!("{}/{}", rel, name)
                };
                if ft.is_dir() {
                    stack.push((entry.path(), child_rel));
                } else if ft.is_file() && Self::cpm_glob_match(pattern, &name) {
                    // Stop as soon as the result cap is reached — no point
                    // walking the rest of the tree once the output is full.
                    if out.len() >= RESULT_CAP {
                        return (out, true);
                    }
                    out.push(format!("  /{}", child_rel.to_uppercase()));
                }
            }
        }
        (out, false)
    }

    /// `CD [path]` — change the working directory (jailed).
    pub(in crate::telnet) async fn cpm_cd(&mut self, path: Option<&str>) -> Result<(), std::io::Error> {
        // Bare CD, or CD / — go to the drive root.
        let operand = match path {
            None | Some("/") => {
                self.transfer_subdir.clear();
                return Ok(());
            }
            Some(p) => p,
        };

        let comps = match Self::cpm_normalize(&self.transfer_subdir, operand) {
            Ok(c) => c,
            Err(e) => return self.cpm_err(e).await,
        };
        // Resolve case-insensitively to the real on-disk names (CP/M is
        // case-insensitive and DIR shows names uppercased, so the user can't
        // rely on the host case), and store the real relative path so
        // transfer_path() and the prompt stay consistent with disk.
        let cfg = config::get_config();
        let base = match std::fs::canonicalize(&cfg.transfer_dir) {
            Ok(b) => b,
            Err(_) => return self.cpm_err("No such directory.").await,
        };
        let Some(real) = Self::cpm_real_components(&base, &comps) else {
            return self.cpm_err("No such directory.").await;
        };
        // A link is not a folder here, as for every other command: entered,
        // each of them would then answer "No such directory.".
        if Self::cpm_crosses_symlink(&base, &real) {
            return self.cpm_err("No such directory.").await;
        }
        let new_subdir = real.join("/");
        // Apply, then verify on disk (existence + symlink jail).  Revert on
        // failure so a bad CD never leaves us in a phantom directory.
        let prev = std::mem::replace(&mut self.transfer_subdir, new_subdir);
        if self.verify_transfer_path() && self.transfer_path().is_dir() {
            Ok(())
        } else {
            self.transfer_subdir = prev;
            self.cpm_err("No such directory.").await
        }
    }

    /// `STAT [file]` — per-file size (with CP/M 128-byte record count) or a
    /// directory summary plus a disk-space indicator.
    async fn cpm_stat(&mut self, file: Option<&str>) -> Result<(), std::io::Error> {
        if let Some(f) = file {
            let path = match self.cpm_existing_file(f) {
                Ok(p) => p,
                Err(e) => return self.cpm_err(e).await,
            };
            let size = match tokio::fs::metadata(&path).await {
                Ok(m) => m.len(),
                Err(_) => return self.cpm_err("File not found.").await,
            };
            let records = size.div_ceil(128);
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_uppercase();
            // Keep the line within the 40-column PETSCII budget: a narrower
            // name column and no record-count suffix there (a big file's
            // "8.0 MB (65536 recs)" tail would otherwise wrap the C64 row).
            let line = if self.terminal_type == TerminalType::Petscii {
                format!(
                    "  {:<20} {}",
                    truncate_to_width(&name, 20),
                    Self::format_file_size(size)
                )
            } else {
                format!(
                    "  {:<24} {} ({} recs)",
                    truncate_to_width(&name, 24),
                    Self::format_file_size(size),
                    records
                )
            };
            self.send_line(&line).await?;
            return Ok(());
        }

        // Summary of the current directory.
        let entries = Self::list_transfer_entries_in(&self.transfer_path()).await?;
        let mut files = 0u64;
        let mut total = 0u64;
        for (_, size, is_dir) in &entries {
            if !is_dir {
                files += 1;
                total += *size;
            }
        }
        self.send_line(&format!(
            "  A: {} file(s), {} used",
            files,
            Self::format_file_size(total)
        ))
        .await?;
        let disk = if Self::is_disk_full() {
            self.red("DISK NEARLY FULL")
        } else {
            self.green("disk space OK")
        };
        self.send_line(&format!("  {}", disk)).await
    }

    // ─── Commands: TYPE / DUMP (paginated viewers) ───────────

    /// `TYPE file` — display a text file, paginated.  Refuses binary files
    /// (NUL bytes or a high proportion of control bytes) so a C64 isn't fed
    /// terminal-hostile garbage, and is bounded by the `CPM_VIEW_MAX`
    /// (1 MiB) viewer cap.
    async fn cpm_type(&mut self, file: &str) -> Result<(), std::io::Error> {
        if Self::cpm_has_wildcard(file) {
            return self.cpm_err("TYPE takes one file (no wildcards).").await;
        }
        let path = match self.cpm_existing_file(file) {
            Ok(p) => p,
            Err(e) => return self.cpm_err(e).await,
        };
        let data = match Self::cpm_read_capped(&path, CPM_VIEW_MAX).await {
            Ok(d) => d,
            Err(msg) => return self.cpm_err(msg).await,
        };
        // CP/M fills a text file's last 128-byte record with ^Z.  Counted as
        // control bytes, they made a short note look like a binary.
        let end = data.iter().rposition(|&b| b != 0x1A).map_or(0, |i| i + 1);
        let data = &data[..end];
        if Self::looks_binary(data) {
            return self
                .cpm_err("Not a text file - download it instead.")
                .await;
        }

        let width = if self.terminal_type == TerminalType::Petscii {
            PETSCII_WIDTH - 2
        } else {
            78
        };
        // CR LF, LF, or CR alone, which is how a Commodore ends a line.
        let text = String::from_utf8_lossy(data).replace("\r\n", "\n").replace('\r', "\n");
        let mut lines: Vec<String> = Vec::new();
        for raw in text.split('\n') {
            // Control characters stripped, as every other surface showing
            // text it did not write does: `looks_binary` lets a file with a
            // few `ESC [ 2 J` through, and with security off by default any
            // uploader could plant sequences that then ran on the terminal of
            // whoever TYPEd the file.
            let expanded = crate::aichat::sanitize_for_terminal(&raw.replace('\t', "    "));
            if expanded.is_empty() {
                lines.push(String::new());
                continue;
            }
            // Wrap long lines to the terminal width.  `chunks` avoids the
            // O(n^2) cost a `drain`-in-loop would incur on a very long line.
            let chars: Vec<char> = expanded.chars().collect();
            for chunk in chars.chunks(width) {
                lines.push(chunk.iter().collect());
            }
        }
        self.cpm_page_lines(&lines).await
    }

    /// `DUMP file` — hex + ASCII dump, paginated (8 bytes/row on PETSCII,
    /// 16 on wider terminals).
    async fn cpm_dump(&mut self, file: &str) -> Result<(), std::io::Error> {
        if Self::cpm_has_wildcard(file) {
            return self.cpm_err("DUMP takes one file (no wildcards).").await;
        }
        let path = match self.cpm_existing_file(file) {
            Ok(p) => p,
            Err(e) => return self.cpm_err(e).await,
        };
        let data = match Self::cpm_read_capped(&path, CPM_VIEW_MAX).await {
            Ok(d) => d,
            Err(msg) => return self.cpm_err(msg).await,
        };
        use std::fmt::Write as _;
        // Fit the row to the terminal: on a 40-column PETSCII screen use a
        // tight 8-byte row (5-digit offset, single gaps → 38 cols) so it
        // doesn't wrap; on wider ANSI/ASCII use a roomy 16-byte row.
        let petscii = self.terminal_type == TerminalType::Petscii;
        let per_row = if petscii { 8 } else { 16 };
        let hex_width = per_row * 3; // "XX " per byte, incl. trailing space
        let mut lines: Vec<String> = Vec::new();
        for (row, chunk) in data.chunks(per_row).enumerate() {
            let mut hex = String::new();
            let mut ascii = String::new();
            for b in chunk {
                let _ = write!(hex, "{:02X} ", b);
                ascii.push(if (0x20..0x7F).contains(b) {
                    *b as char
                } else {
                    '.'
                });
            }
            let off = row * per_row;
            // Pad the hex column so the ASCII gutter lines up on short rows.
            if petscii {
                lines.push(format!("{:05X} {:<hex_width$}{}", off, hex, ascii));
            } else {
                lines.push(format!("  {:06X}  {:<hex_width$}{}", off, hex, ascii));
            }
        }
        if lines.is_empty() {
            lines.push("  (empty file)".to_string());
        }
        self.cpm_page_lines(&lines).await
    }

    /// Read a file, refusing anything over `max` bytes.  Callers pass
    /// `MAX_FILE_SIZE` for copy/move (the 8 MB transfer cap) or
    /// `CPM_VIEW_MAX` for the TYPE/DUMP viewers.  Takes no `&self` so the
    /// returned future stays `Send` (a shared `&TelnetSession` held across an
    /// await would not be, since the session isn't `Sync`).
    async fn cpm_read_capped(
        path: &std::path::Path,
        max: usize,
    ) -> Result<Vec<u8>, &'static str> {
        let meta = tokio::fs::metadata(path).await.map_err(|_| "File not found.")?;
        // As `u64`: `as usize` wrapped on the 32-bit Pi build, so a file of
        // 4 GiB + n bytes compared as n, passed, and was read whole.
        if meta.len() > max as u64 {
            return Err(if max >= Self::MAX_FILE_SIZE {
                "File too big (over 8 MB)."
            } else {
                "Too big to view - download it."
            });
        }
        tokio::fs::read(path).await.map_err(|_| "Read failed.")
    }

    /// Heuristic binary sniff: any NUL byte, or more than 30% control bytes
    /// (outside tab/newline/carriage-return), means "not text".
    pub(in crate::telnet) fn looks_binary(data: &[u8]) -> bool {
        if data.is_empty() {
            return false;
        }
        let mut ctrl = 0usize;
        for &b in data {
            if b == 0 {
                return true;
            }
            let printable = b == b'\t' || b == b'\n' || b == b'\r' || (0x20..=0x7E).contains(&b);
            // High-bit bytes are common in PETSCII / Latin-1 text, so they
            // are not counted as "control" here — only C0 control bytes are.
            if !printable && b < 0x80 {
                ctrl += 1;
            }
        }
        ctrl * 100 / data.len() > 30
    }

    /// Paginate a list of pre-formatted lines with a `--More--` pause.
    /// SPACE (or any non-special key) shows the next screenful, RETURN
    /// advances a single line, Q or ESC stops.
    pub(in crate::telnet) async fn cpm_page_lines(&mut self, lines: &[String]) -> Result<(), std::io::Error> {
        let full = if self.terminal_type == TerminalType::Petscii {
            20
        } else {
            22
        };
        let mut idx = 0usize;
        let mut step = full;
        while idx < lines.len() {
            let end = (idx + step).min(lines.len());
            for line in &lines[idx..end] {
                self.send_line(line).await?;
            }
            idx = end;
            if idx >= lines.len() {
                break;
            }
            const MORE: &str = "--More-- (SPACE, RET, Q)";
            self.send(&format!("  {}", self.dim(MORE))).await?;
            self.flush().await?;
            let key = self.wait_for_key_returning().await?;
            // Erase the --More-- prompt line before continuing.
            //
            // **Overwritten, not just returned over.**  A bare CR only puts
            // the cursor back at column 0, so the next line covered the
            // prompt only if it was at least as wide -- a blank line, the
            // commonest line in a text file, left the whole prompt on screen,
            // and so did Q.  Spaces rather than `ESC [ K`, which a plain
            // ASCII terminal does not understand.  Not on a Commodore, where
            // CR is itself a new line and the 20-line page leaves the prompt
            // its own row.
            if self.terminal_type == TerminalType::Petscii {
                self.send_raw(b"\r").await?;
            } else {
                let blank = format!("\r{}\r", " ".repeat(2 + MORE.len()));
                self.send_raw(blank.as_bytes()).await?;
            }
            let translated = if self.terminal_type == TerminalType::Petscii {
                petscii_to_ascii_byte(key)
            } else {
                key
            };
            if translated == b'q'
                || translated == b'Q'
                || is_esc_key(key, self.terminal_type == TerminalType::Petscii)
            {
                self.send_line("").await?;
                break;
            }
            step = if translated == b'\r' || translated == b'\n' {
                1
            } else {
                full
            };
        }
        Ok(())
    }

    // ─── Commands: directory management ──────────────────────

    /// `MKDIR name` — create a subdirectory relative to the cwd.
    async fn cpm_mkdir(&mut self, name: &str) -> Result<(), std::io::Error> {
        let comps = match Self::cpm_normalize(&self.transfer_subdir, name) {
            Ok(c) => c,
            Err(e) => return self.cpm_err(e).await,
        };
        if comps.is_empty() {
            return self.cpm_err("Bad directory name.").await;
        }
        // `comps` is normalized relative to the drive root, so the parent
        // chain is always addressable from the root ("/" = the root itself).
        let (last, parents) = comps.split_last().unwrap();
        // Existing parents may carry any legal name; the one being made may not
        // be a Windows device name -- see `validate_new_name`.
        if let Err(e) = Self::validate_new_name(last) {
            return self.cpm_err(e).await;
        }
        let parent_operand = format!("/{}", parents.join("/"));
        let parent = match self.cpm_dir_abs(&parent_operand) {
            Ok(p) => p,
            Err(e) => return self.cpm_err(e).await,
        };
        if Self::cpm_name_taken(&parent, last, None) {
            return self.cpm_err("That name already exists.").await;
        }
        let target = parent.join(last);
        match tokio::fs::create_dir(&target).await {
            Ok(()) => {
                self.send_line(&format!("  {}", self.green(&format!("Created {}/", last.to_uppercase()))))
                    .await
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                self.cpm_err("That name already exists.").await
            }
            Err(_) => self.cpm_err("Could not create directory.").await,
        }
    }

    /// `RMDIR name` — remove an **empty** subdirectory.  Refuses a
    /// non-empty directory, the cwd itself, any ancestor of the cwd, and the
    /// CP/M emulator's own folders (the FTP server's rule).
    async fn cpm_rmdir(&mut self, name: &str) -> Result<(), std::io::Error> {
        let dir = match self.cpm_dir_abs(name) {
            Ok(d) => d,
            Err(e) => return self.cpm_err(e).await,
        };
        // Never remove the current directory or an ancestor of it.
        let cwd = match std::fs::canonicalize(self.transfer_path()) {
            Ok(p) => p,
            Err(_) => return self.cpm_err("Access denied.").await,
        };
        if cwd.starts_with(&dir) {
            return self.cpm_err("Cannot remove the current directory.").await;
        }
        // Refuse the drive root.
        let cfg = config::get_config();
        if let Ok(base) = std::fs::canonicalize(&cfg.transfer_dir) {
            if dir == base {
                return self.cpm_err("Cannot remove the drive root.").await;
            }
            if crate::ftp::store::LocalStore::is_structural_dir(&base, &dir) {
                return self.cpm_err("Used by the CP/M emulator.").await;
            }
        }
        match tokio::fs::remove_dir(&dir).await {
            Ok(()) => {
                self.send_line(&format!("  {}", self.green("Directory removed.")))
                    .await
            }
            Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
                self.cpm_err("Directory is not empty.").await
            }
            Err(_) => self.cpm_err("Could not remove directory.").await,
        }
    }

    // ─── Commands: erase / rename ────────────────────────────

    /// `ERA file` — erase file(s).  A wildcard pattern erases every match
    /// after a `(Y/N)` confirmation; a directory is refused.
    pub(in crate::telnet) async fn cpm_era(&mut self, operand: &str) -> Result<(), std::io::Error> {
        let (dir_part, leaf) = Self::cpm_split_leaf(operand);
        if leaf.is_empty() {
            return self.cpm_err("ERA takes a filename.").await;
        }
        let dir = match self.cpm_dir_abs(dir_part) {
            Ok(d) => d,
            Err(e) => return self.cpm_err(e).await,
        };

        if Self::cpm_has_wildcard(leaf) {
            let entries = Self::list_transfer_entries_in(&dir).await?;
            let matches: Vec<String> = entries
                .into_iter()
                .filter(|(name, _, is_dir)| !is_dir && Self::cpm_glob_match(leaf, name))
                .map(|(name, _, _)| name)
                .collect();
            if matches.is_empty() {
                return self.cpm_err("No file").await;
            }
            self.send(&format!(
                "  Erase {} file(s) (Y/N)? ",
                matches.len()
            ))
            .await?;
            self.flush().await?;
            if !self.cpm_confirm().await? {
                return self.send_line(&format!("  {}", self.dim("Cancelled."))).await;
            }
            let mut erased = 0u64;
            let mut in_use = 0u64;
            let mut failed = 0u64;
            for name in &matches {
                // A disk the emulator is using, or a file being written, is
                // kept -- see `file_change_refusal`.  Counted, so the summary
                // says why the total is short.
                if Self::file_change_refusal(&dir.join(name)).is_some() {
                    in_use += 1;
                    continue;
                }
                if tokio::fs::remove_file(dir.join(name)).await.is_ok() {
                    erased += 1;
                } else {
                    failed += 1;
                }
            }
            // Amber, not green, when something was kept: the command did not
            // do everything it was asked.
            let mut text = format!("{} erased", erased);
            if in_use > 0 {
                text.push_str(&format!(", {} in use", in_use));
            }
            if failed > 0 {
                text.push_str(&format!(", {} failed", failed));
            }
            text.push('.');
            let summary = if in_use + failed > 0 { self.amber(&text) } else { self.green(&text) };
            return self.send_line(&format!("  {}", summary)).await;
        }

        // Single named file.
        let path = match self.cpm_existing_file(operand) {
            Ok(p) => p,
            Err(e) => return self.cpm_err(e).await,
        };
        if let Some(why) = Self::file_change_refusal(&path) {
            return self.cpm_err(why).await;
        }
        match tokio::fs::remove_file(&path).await {
            Ok(()) => self.send_line(&format!("  {}", self.green("Erased."))).await,
            Err(_) => self.cpm_err("Could not erase.").await,
        }
    }

    /// `REN new=old` — rename within one directory.  Both operands must be
    /// bare filenames (no path); cross-directory relocation is `MOVE`.
    pub(in crate::telnet) async fn cpm_ren(&mut self, new: &str, old: &str) -> Result<(), std::io::Error> {
        if new.contains('/') || old.contains('/') {
            return self
                .cpm_err("REN is in-place; use MOVE across dirs.")
                .await;
        }
        if let Err(e) = Self::validate_new_name(new) {
            return self.cpm_err(e).await;
        }
        let src = match self.cpm_existing_file(old) {
            Ok(p) => p,
            Err(e) => return self.cpm_err(e).await,
        };
        // Renaming a mounted or booted disk moves it out from under the
        // emulator; see `file_change_refusal`.
        if let Some(why) = Self::file_change_refusal(&src) {
            return self.cpm_err(why).await;
        }
        // Beside the source, whose path is canonical: the current folder
        // spelled any other way would not compare equal to it.
        let dst = src.with_file_name(new);
        let dir = src.parent().unwrap_or(&src);
        // Courtesy pre-check; not atomic (see MOVE) — `rename(2)` would replace
        // an existing target, but a concurrent racer is out of scope under the
        // trusted-user/LAN model.  Ignoring case, but not against the file
        // itself, so `REN README.TXT=readme.txt` still fixes a name's case.
        if dst == src || Self::cpm_name_taken(dir, new, Some(&src)) {
            return self.cpm_err("Target name already exists.").await;
        }
        if let Some(why) = Self::file_change_refusal(&dst) {
            return self.cpm_err(why).await;
        }
        match tokio::fs::rename(&src, &dst).await {
            Ok(()) => self.send_line(&format!("  {}", self.green("Renamed."))).await,
            Err(_) => self.cpm_err("Could not rename.").await,
        }
    }

    // ─── Commands: copy / move ───────────────────────────────

    /// `COPY dst src` — copy a file (create-new, never clobbers).  Both
    /// operands may be path-qualified; a wildcard source copies each match
    /// into a directory destination.
    async fn cpm_copy(&mut self, dst: &str, src: &str) -> Result<(), std::io::Error> {
        // COPY takes the destination first (CP/M `PIP dest=source` order),
        // so operand errors echo the form to keep users from swapping them.
        let eg = "COPY dst src (dest first)";
        // The same refusal uploads make: a copy is a write, and filling the
        // disk takes the gateway's own config and log writes down with it.
        if Self::is_disk_full() {
            return self.cpm_err("Disk space is low.").await;
        }
        let (src_dir_part, src_leaf) = Self::cpm_split_leaf(src);

        if Self::cpm_has_wildcard(src_leaf) {
            // Wildcard source requires a directory destination.
            let src_dir = match self.cpm_dir_abs(src_dir_part) {
                Ok(d) => d,
                Err(e) => return self.cpm_err_eg(e, eg).await,
            };
            let dst_dir = match self.cpm_dir_abs(dst) {
                Ok(d) => d,
                Err(_) => {
                    return self
                        .cpm_err_eg("Wildcard COPY needs a directory dest.", eg)
                        .await
                }
            };
            let entries = Self::list_transfer_entries_in(&src_dir).await?;
            let matches: Vec<(String, u64)> = entries
                .into_iter()
                .filter(|(name, _, is_dir)| !is_dir && Self::cpm_glob_match(src_leaf, name))
                .map(|(name, size, _)| (name, size))
                .collect();
            if matches.is_empty() {
                return self.cpm_err_eg("No file", eg).await;
            }
            let mut copied = 0u64;
            let mut skipped = 0u64;
            for (name, _) in &matches {
                // Asked again per file: one check before a loop of 8 MB
                // copies let the loop itself fill the disk.
                if Self::is_disk_full() {
                    return self
                        .cpm_err(&format!("Disk space is low; {} copied.", copied))
                        .await;
                }
                // Skipped like any other existing destination -- see
                // `cpm_name_taken`.  Every skip is counted: the originals may
                // be erased on the strength of the summary.
                if Self::cpm_name_taken(&dst_dir, name, None)
                    || Self::file_change_refusal(&dst_dir.join(name)).is_some()
                {
                    skipped += 1;
                    continue;
                }
                // Cap each read at the 8 MB transfer size, exactly like the
                // single-file COPY path — never slurp an over-cap file whole.
                let Ok(data) =
                    Self::cpm_read_capped(&src_dir.join(name), Self::MAX_FILE_SIZE).await
                else {
                    skipped += 1;
                    continue;
                };
                if Self::save_received_file(&dst_dir.join(name), &data, None).await.is_ok() {
                    copied += 1;
                } else {
                    skipped += 1;
                }
            }
            let summary = if skipped > 0 {
                self.amber(&format!("{} copied, {} skipped.", copied, skipped))
            } else {
                self.green(&format!("{} copied.", copied))
            };
            return self.send_line(&format!("  {}", summary)).await;
        }

        // Single-file copy.
        let src_path = match self.cpm_existing_file(src) {
            Ok(p) => p,
            Err(e) => return self.cpm_err_eg(e, eg).await,
        };
        let src_name = src_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        let (dst_dir, dst_name) = match self.cpm_dest_file(dst, &src_name) {
            Ok(v) => v,
            Err(e) => return self.cpm_err_eg(e, eg).await,
        };
        let dst_path = dst_dir.join(&dst_name);
        if dst_path == src_path {
            return self.cpm_err_eg("Source and destination are the same.", eg).await;
        }
        if Self::cpm_name_taken(&dst_dir, &dst_name, None) {
            return self.cpm_err("Destination exists.").await;
        }
        if let Some(why) = Self::file_change_refusal(&dst_path) {
            return self.cpm_err(why).await;
        }
        let data = match Self::cpm_read_capped(&src_path, Self::MAX_FILE_SIZE).await {
            Ok(d) => d,
            Err(msg) => return self.cpm_err(msg).await,
        };
        match Self::save_received_file(&dst_path, &data, None).await {
            Ok(()) => self.send_line(&format!("  {}", self.green("Copied."))).await,
            Err(SaveError::AlreadyExists) => self.cpm_err("Destination exists.").await,
            Err(SaveError::WriteFailed) => self.cpm_err("Copy failed.").await,
        }
    }

    /// `MOVE dst src` — relocate a file across directories via a jailed
    /// rename, falling back to copy-then-erase when rename can't cross a
    /// boundary.  Never clobbers an existing destination.
    pub(in crate::telnet) async fn cpm_move(&mut self, dst: &str, src: &str) -> Result<(), std::io::Error> {
        // Like COPY, MOVE takes the destination first; echo the form on
        // operand errors so a swapped-order command is self-correcting.
        let eg = "MOVE dst src (dest first)";
        if Self::cpm_has_wildcard(src) || Self::cpm_has_wildcard(dst) {
            return self.cpm_err_eg("MOVE takes one source file.", eg).await;
        }
        let src_path = match self.cpm_existing_file(src) {
            Ok(p) => p,
            Err(e) => return self.cpm_err_eg(e, eg).await,
        };
        // MOVE removes the source, so it is guarded like ERA and REN.  (COPY
        // guards only its destination: it just reads its source.)
        if let Some(why) = Self::file_change_refusal(&src_path) {
            return self.cpm_err(why).await;
        }
        let src_name = src_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        let (dst_dir, dst_name) = match self.cpm_dest_file(dst, &src_name) {
            Ok(v) => v,
            Err(e) => return self.cpm_err_eg(e, eg).await,
        };
        let dst_path = dst_dir.join(&dst_name);
        if dst_path == src_path {
            return self.cpm_err_eg("Source and destination are the same.", eg).await;
        }
        // The name check is a courtesy guard, not an atomic gate: POSIX
        // `rename(2)` replaces its destination and std has no
        // `RENAME_NOREPLACE`, so a second session racing this same user could
        // create `dst_path` in the window before the rename.  Accepted under
        // the trusted-user/LAN concurrency model (the transfer menu shares the
        // same model); the copy-fallback below is atomically clobber-safe.
        // Ignoring case too, except against the source itself, so a MOVE can
        // still change a name's case -- see `cpm_name_taken`.
        if Self::cpm_name_taken(&dst_dir, &dst_name, Some(&src_path)) {
            return self.cpm_err("Destination exists.").await;
        }
        if let Some(why) = Self::file_change_refusal(&dst_path) {
            return self.cpm_err(why).await;
        }
        // Try a straight rename first.
        if tokio::fs::rename(&src_path, &dst_path).await.is_ok() {
            return self.send_line(&format!("  {}", self.green("Moved."))).await;
        }
        // Fallback: copy (create-new) then erase the original.
        let data = match Self::cpm_read_capped(&src_path, Self::MAX_FILE_SIZE).await {
            Ok(d) => d,
            Err(msg) => return self.cpm_err(msg).await,
        };
        match Self::save_received_file(&dst_path, &data, None).await {
            Ok(()) => match tokio::fs::remove_file(&src_path).await {
                Ok(()) => self.send_line(&format!("  {}", self.green("Moved."))).await,
                // Not "Moved.": there are now two copies, and saying otherwise
                // leaves the user believing the original is gone.
                Err(_) => self.cpm_err("Copied; original not erased.").await,
            },
            Err(SaveError::AlreadyExists) => self.cpm_err("Destination exists.").await,
            Err(SaveError::WriteFailed) => self.cpm_err("Move failed.").await,
        }
    }

    /// Read a single Y/N answer for confirmations.  Returns true only on
    /// an explicit `Y`.
    pub(in crate::telnet) async fn cpm_confirm(&mut self) -> Result<bool, std::io::Error> {
        self.drain_input().await;
        let key = match self.read_byte_filtered().await? {
            Some(b) => b,
            None => return Ok(false),
        };
        let b = if self.terminal_type == TerminalType::Petscii {
            petscii_to_ascii_byte(key)
        } else {
            key
        };
        self.send_line("").await?;
        Ok(b == b'y' || b == b'Y')
    }

    // ─── Help ────────────────────────────────────────────────

    /// `HELP` — paged command reference (fit-tested for 40 cols).  A topic
    /// operand is currently ignored; the whole reference is shown.
    async fn cpm_help(&mut self, _topic: Option<&str>) -> Result<(), std::io::Error> {
        self.show_help_page("GATEWAY SHELL HELP", Self::cpm_help_lines())
            .await
    }

    /// Static help text for the Gateway Shell.  Kept ≤ 40 cols so it fits a
    /// PETSCII screen; registered in the aggregate help-fit test.
    pub(in crate::telnet) fn cpm_help_lines() -> &'static [&'static str] {
        &[
            "  Commands (case-insensitive):",
            "  DIR [pat]   List files (LS)",
            "  FIND pat    Find in A: (WHERE)",
            "  TYPE file   Show a text file",
            "  DUMP file   Hex dump a file",
            "  ERA file    Erase files (DEL,RM)",
            "  REN new=old Rename in place",
            "  COPY d s    Copy file (CP,PIP)",
            "  MOVE d s    Move file (MV)",
            "",
            "  MKDIR name  New directory (MD)",
            "  RMDIR name  Remove empty dir (RD)",
            "  CD [path]   Change dir (CHDIR)",
            "  PWD         Show current dir",
            "  STAT [file] Space / file size",
            "  CLS         Clear the screen",
            "  VER         Show version",
            "  HELP        This help (?)",
            "  EXIT        Back to menu (BYE)",
            "",
            "  Paths use / with A: as the",
            "  transfer dir:",
            "    FILE.TXT   file in this dir",
            "    SUB/F.TXT  inside subdir SUB",
            "    /F.TXT     at the A: root",
            "    ../F.TXT   in the parent dir",
            "",
            // These three mirror Self::CPM_ENTRY_TIPS (shown on shell entry);
            // keep the wording/examples in sync.
            "  COPY/MOVE take DEST first:",
            "    COPY SUB/ FILE.TXT",
            "    MOVE /DONE/ OLD.DAT",
            "",
            "  Wildcards * and ? work in",
            "  DIR, ERA and COPY source:",
            "    DIR *.TXT    ERA *.BAK",
            "",
            "  All commands are jailed to the",
            "  transfer dir - nothing above",
            "  the A: root can be reached.",
        ]
    }
}
