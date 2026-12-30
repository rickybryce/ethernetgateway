//! Ethernet Gateway
//!
//! Standalone telnet/SSH gateway for retro hardware (Commodore 64, CP/M,
//! RC2014, AltairDuino) and modern terminals.  Bundles XMODEM/YMODEM/ZMODEM
//! and Kermit file transfer, an SSH server + outbound SSH proxy, a Hayes-
//! compatible serial-modem emulator, a text-mode web browser, an AI chat
//! client, and a weather service — all driven from a single telnet menu
//! that auto-detects PETSCII/ANSI/ASCII terminals.
//!
//! Author: Ricky Bryce

// `collapsible_if` suggests folding `if a { if let Some(x) = b { .. } }` into a
// let chain.  It is pure style — the code is correct either way — and it is off
// until the declared `rust-version` allows let chains, so it appeared in 55
// places across 23 files the moment the MSRV was corrected from 1.87 to 1.88.
// (1.87 could not build this crate at all: the let chains already in it need
// 1.88.  See Cargo.toml.)
//
// Silenced rather than applied, for the same reason `cargo fmt` is not part of
// this workflow: taking it would re-indent the body of 55 hand-formatted blocks
// in one mechanical sweep, which is exactly the kind of mass rewrite this repo
// avoids on purpose.  Nothing is being hidden — the let-chain form is used
// freely where it was written that way, and this only declines to convert the
// blocks that were not.
//
// `cargo clippy --fix` was run to price this rather than guessed at: 22 files,
// 164 deletions, and the result is *worse* formatted than what it replaced,
// because clippy swaps `{ if` for `&&` and drops the closing braces without
// reformatting — it assumes `cargo fmt` follows, and here nothing does.  The
// `&&` continuations cascade one level deeper each time while the body keeps
// its old indentation, and in `cpm/fs.rs` it orphaned a comment from the block
// it explains.  So the real price is hand-reformatting 55 sites, not running a
// command.
//
// WHAT THE ALLOW COSTS, stated plainly: `collapsible_if` also covers plain
// nested booleans (`if a { if b { } }`), which was enabled and clean before the
// MSRV moved, so new nesting of that kind now goes unflagged too.  If that is
// worth reclaiming, collapse these by hand as you happen to touch the
// surrounding code and delete this attribute when the count reaches zero —
// there is no need for a sweep.
#![allow(clippy::collapsible_if)]

mod addons;
mod aichat;
mod bindwatch;
mod config;
mod cpm;
mod credential;
mod durable;
mod ftp;
mod gui;
mod instance;
#[cfg(test)]
mod interop;
mod kermit;
mod logger;
mod petscii;
mod portcheck;
mod punter;
mod relay;
mod resolve;
mod router;
mod serial;
mod ssh;
mod telnet;
mod tnio;
mod webbrowser;
mod webserver;
mod xmodem;
mod zmodem;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use logger::glog;

/// Shared slot the GUI fills with its `egui::Context` on startup so the
/// signal watcher can wake the event loop on Ctrl-C — without this nudge,
/// winit may sit idle waiting for a platform event that never arrives
/// and miss the shutdown flag transition.
type GuiCtxSlot = Arc<Mutex<Option<eframe::egui::Context>>>;

fn main() {
    logger::init();
    logger::install_panic_hook();

    glog!("Ethernet Gateway v{}", env!("CARGO_PKG_VERSION"));
    glog!("Author: Ricky Bryce");
    glog!();

    // Shutdown and restart coordination (persist across restart cycles)
    let shutdown = Arc::new(AtomicBool::new(false));
    // "Somebody asked this process to end": set by SIGINT/SIGTERM (see
    // `register_signal_handlers`) and by the handover watcher when a later
    // copy takes over (`instance::spawn_handover_watcher`).  Never cleared.
    let stop = Arc::new(AtomicBool::new(false));
    let restart = Arc::new(AtomicBool::new(false));
    let shutdown_notify = Arc::new(tokio::sync::Notify::new());
    let gui_ctx: GuiCtxSlot = Arc::new(Mutex::new(None));

    // Register POSIX signal handlers (SIGINT, SIGTERM, SIGHUP)
    register_signal_handlers(
        shutdown.clone(),
        stop.clone(),
        restart.clone(),
        shutdown_notify.clone(),
        gui_ctx.clone(),
    );

    // Everything this program creates lives one level down, in
    // `ethernetgateway-data` (see `config::DATA_DIR`).  It has to exist before
    // the config is read, because the config is *in* it and a first launch
    // writes it there -- and before the logger is armed, for the same reason.
    //
    // A failure here is fatal rather than a warning.  Every other path leads
    // somewhere worse: `load_or_create_config` would fail to write and fall
    // back to insecure defaults on a directory it cannot create, the log would
    // silently go nowhere, and the SSH host key would be regenerated on every
    // launch so clients would see the identity change each time.  Better to
    // say which directory and why, once.
    if let Err(e) = config::ensure_data_dir() {
        let mut lines = vec![
            "       Everything the gateway writes lives there — the configuration,".to_string(),
            "       the log, the SSH host key and the transfer directory.".to_string(),
            "       Check that the directory this was launched from is writable:".to_string(),
            // **Named absolutely, because from a desktop icon nobody knows what
            // it is.** The working directory is whatever the launcher handed us
            // -- the desktop-entry spec leaves it undefined without `Path=` --
            // so "the directory this was launched from" is not a place the
            // operator can go and look at without being told which one.
            format!(
                "           {}",
                std::env::current_dir()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|_| "(unknown)".to_string())
            ),
        ];
        // The launch directory is the one that refused us, so that is what the
        // ownership question is about -- not the folder we failed to make.
        let (uid, name) = config::current_owner_identity();
        lines.extend(config::data_dir_ownership_lines(
            e.kind(),
            "The launch directory",
            config::file_owner_uid("."),
            uid,
            name.as_deref(),
        ));
        let headline =
            format!("FATAL: could not create the data directory '{}': {}", config::DATA_DIR, e);
        glog!("{}", headline);
        for line in &lines {
            glog!("{}", line);
        }
        // **And say it where it can be read.** From a desktop icon there is no
        // terminal, so every line above lands in the session journal and the
        // operator sees a program that does nothing when double-clicked.
        gui::show_startup_failure(&headline, &lines, shutdown.clone(), gui_ctx.clone());
        std::process::exit(1);
    }

    // Which data directory, absolutely, once.  The path is resolved against the
    // *launch* directory and a desktop launch does not define one, so the same
    // AppImage can land on two different trees -- and every other message names
    // it relatively, which cannot tell them apart.  See
    // `config::data_dir_display`.
    glog!("Data directory: {}", config::data_dir_display());


    // ── One gateway per directory ─────────────────────────────
    // Settled before a single listener is started, because the alternative is
    // what shipped until now: a second copy comes up fully, opens a window,
    // binds nothing, and then edits a config the serving copy never re-reads.
    //
    // The lock is held for the life of the process, so it is bound to a name
    // here; `let _ = ` would drop it at once and let a second copy straight in.
    let acquiring_since = std::time::SystemTime::now();
    let _instance_lock = match instance::acquire() {
        Ok(instance::Instance::Acquired(lock)) => {
            // Ours cleanly, so any request file on disk from before this was
            // left by a copy that died mid-handover and is asking nobody.
            instance::clear_stale_handover_request(acquiring_since);
            lock
        }
        Ok(instance::Instance::Busy { pid }) => {
            // The config is needed to answer one question -- is there a window
            // to ask in -- and it is **read, never written**: the file belongs
            // to the copy holding the lock.  `load_or_create_config` rewrites
            // it on every call, so a copy that then backed off had already
            // replaced it -- losing a save the running copy made meanwhile, and
            // from an older binary every key it did not know.
            // Said before the config is read: an unreadable file stops this
            // copy right there, and its FATAL alone would read as though no
            // gateway were running at all.
            let who = match pid {
                Some(p) => format!("another copy (process {p})"),
                None => "another copy".to_string(),
            };
            glog!("The gateway is already running in this directory — {} holds the ports.", who);
            let cfg = config::load_config_read_only();
            if !cfg.enable_console {
                // **A headless launch must not take over by itself.** With no
                // window there is nobody to ask, and a service restarted by
                // hand, or a second unit file started by accident, would
                // otherwise stop a working gateway and drop its sessions on
                // the strength of a double-click nobody made.
                glog!("       No console window is enabled, so there is nobody to ask whether");
                glog!("       to take over — refusing rather than stopping a running gateway.");
                glog!("       Stop the running copy first; its process id is above.");
                // **`enable_console = true` is not advice for a service.** This
                // is the message a systemd operator reads in the journal, and
                // that key only offers the choice where there is a desktop to
                // draw the question on -- with no display the launch would fail
                // a different way instead. So the condition is stated rather
                // than the key being recommended flatly.
                glog!("       Setting enable_console = true offers the choice instead, but only");
                glog!("       on a launch with a desktop to draw the question on.");
                std::process::exit(1);
            }
            // Ask, in a window with no server behind it.
            let take_over = Arc::new(AtomicBool::new(false));
            let asked = gui::run(
                cfg,
                shutdown.clone(),
                restart.clone(),
                gui_ctx.clone(),
                Some(gui::HandoverAsk { holder_pid: pid, take_over: take_over.clone() }),
            );
            // **The answer is read before the attempt is judged.** If the
            // window ran long enough to be clicked, that click stands even if
            // the event loop then died on the way out -- `take_over` is the
            // operator's instruction, and `asked` only says whether there was
            // an opportunity to give one.
            if !take_over.load(Ordering::SeqCst) && !asked {
                // **Nobody was asked, so nothing may be assumed.** With
                // `enable_console = true` on a machine with no display, winit
                // refuses the event loop -- and this used to fall through to
                // "Left the running copy alone", the line a deliberate Quit
                // prints, and exit 0. A service manager or a script then reads
                // success from a launch that did nothing at all, which is worse
                // than the headless refusal one config key away (measured
                // 2026-08-20).
                glog!("FATAL: no window could be opened, so there was nobody to ask whether");
                glog!("       to take over. The running copy has not been touched.");
                glog!("       Stop it first if you meant to replace it, or set");
                glog!("       enable_console = false to be refused without the attempt.");
                std::process::exit(1);
            }
            if !take_over.load(Ordering::SeqCst) {
                glog!("Left the running copy alone.");
                return;
            }
            glog!("Asking the running copy to stand down...");
            match instance::request_handover(&stop) {
                Ok(instance::Handover::Took(lock)) => {
                    // The window was closed to end the ask; clear the flag it
                    // was closed with, or the server we are about to start
                    // would shut down the moment it came up.  Through
                    // `reset_for_next_cycle`, because a SIGTERM that arrived
                    // while we waited for the handover would otherwise be
                    // wiped by that very reset.
                    if !reset_for_next_cycle(&shutdown, &restart, &stop) {
                        glog!("Asked to stop during the handover — not starting.");
                        return;
                    }
                    glog!("Took over — this copy now holds the ports.");
                    lock
                }
                Ok(instance::Handover::NotAnswered) => {
                    glog!("FATAL: the running copy did not answer the request to stand down.");
                    glog!("       It may be wedged. Stop it and start this one again.");
                    std::process::exit(1);
                }
                Ok(instance::Handover::AgreedButStuck) => {
                    glog!("FATAL: the running copy agreed to stand down but has not let go.");
                    glog!("       It may be wedged. Stop it and start this one again.");
                    std::process::exit(1);
                }
                Ok(instance::Handover::Stopped { holder_agreed }) => {
                    glog!("Asked to stop during the handover — not starting.");
                    if holder_agreed {
                        // Said plainly, because it is the one outcome where
                        // nothing serves afterwards.
                        glog!("       The running copy had already agreed and is stopping too;");
                        glog!("       start the gateway again to have one running.");
                    }
                    return;
                }
                Err(e) => {
                    glog!("FATAL: could not ask the running copy to stand down: {}", e);
                    std::process::exit(1);
                }
            }
        }
        Err(e) => {
            // **This is not the two-copies case, and must not read like it.**
            // A second copy from this directory arrives as `Busy` and is
            // offered a handover; reaching here means the lock *file* could not
            // be opened at all. The cause that dominates is ownership: a single
            // `sudo` run leaves a root-owned lock, and the launch used to die
            // on "could not claim the data directory", which names no cause and
            // sends the operator hunting a process that does not exist. The
            // diagnosis written for exactly this trap was two commits old and
            // unreachable in it, because the lock is opened before the config
            // is read (measured 2026-08-20).
            let lock = instance::lock_path();
            let mut lines = vec![
                "       This is not another copy holding the ports — one started here".to_string(),
                "       would have been offered a handover instead of this. The lock".to_string(),
                "       file itself could not be opened or locked.".to_string(),
            ];
            let (uid, name) = config::current_owner_identity();
            // The file when it exists, the directory when it does not: a
            // missing lock means the refusal was the directory's.
            let (subject, owner) = if lock.exists() {
                ("The lock file", config::file_owner_uid(&lock))
            } else {
                ("The data directory", config::file_owner_uid(config::DATA_DIR))
            };
            let ownership =
                config::data_dir_ownership_lines(e.kind(), subject, owner, uid, name.as_deref());
            // **Always leave the operator something to do.** When ownership is
            // not the explanation there is still a mode, a read-only mount or a
            // full disk, and a message that names a cause it cannot confirm and
            // nothing else is worse than the blunt line it replaced.
            if ownership.is_empty() {
                lines.push(
                    "       Check the file's permissions, that the volume is writable,"
                        .to_string(),
                );
                // Since `acquire` stopped calling every `flock` failure a
                // holder: a network or FUSE volume that cannot lock lands here.
                lines.push(
                    "       and that it supports file locks (NFS needs its lock daemon)."
                        .to_string(),
                );
            } else {
                lines.extend(ownership);
            }
            let headline = format!("FATAL: could not open or lock '{}': {}", lock.display(), e);
            glog!("{}", headline);
            for line in &lines {
                glog!("{}", line);
            }
            gui::show_startup_failure(&headline, &lines, shutdown.clone(), gui_ctx.clone());
            std::process::exit(1);
        }
    };

    // The add-ons folder and its README, only once this copy holds the
    // directory: a second copy that backs off writes nothing.
    addons::ensure_folder();

    // Now that we own the directory, stand down for a later copy that asks.
    instance::spawn_handover_watcher(shutdown.clone(), stop.clone());

    let mut cycle: u64 = 0;
    loop {
        cycle += 1;
        let first_cycle = cycle == 1;
        // Load or create config (re-read from disk on each restart)
        let cfg = config::load_or_create_config();
        // File logging can only be armed once the config exists, so the three
        // banner lines above wait in the logger's pre-arm backlog and reach the
        // file when this arms it (stderr and the rings have them already).
        // Re-applied on every restart
        // cycle because the config is re-read here; `configure_file_logging` is
        // idempotent and keeps the file open when the policy is unchanged.
        logger::configure_file_logging(logger::file_policy_from(&cfg));
        // A slave says which key it will offer the master, because nothing
        // else can: enrolling it means pasting this line into the master's
        // `relay_authorized_keys`, and a slave is typically headless with a
        // C64 for a console.  **After the config is read** -- the first
        // version asked `get_config()` before `load_or_create_config()` and
        // silently saw role "standalone", so the one machine that needs this
        // line was the one machine that never printed it.
        if cfg.gateway_role == "slave" {
            match ssh::client_public_key_line() {
                // Two log lines, not one with a newline in it: `log()` writes a
                // control character as `\xNN`, so an embedded newline would
                // glue the key onto the sentence -- and the key is the line an
                // operator copies.
                Ok(line) => {
                    glog!(
                        "Relay: this slave's public key. The master records it by itself on \
                         the first login and the stored password is then erased; paste the \
                         next line into {} on the master only to authorize this slave in \
                         advance.",
                        ssh::RELAY_AUTHORIZED_KEYS_FILE,
                    );
                    glog!("{}", line.trim());
                }
                Err(e) => glog!("Relay: could not read this slave's public key: {}", e),
            }
        }
        // Asks the policy, not `cfg.log_to_file`: a blank `log_file` disables
        // file logging too, and this line claimed "Logging to " with an empty
        // path when it consulted only the flag.  It also names the version,
        // because the file is appended to across restarts and the build that
        // wrote a given stretch of it is the first thing a reader needs.
        if logger::file_logging_enabled(&cfg) {
            // **Wanted is not open.** `configure_file_logging` has already
            // warned if the file could not be opened, and announcing the path
            // anyway put a flat contradiction on the next line: `could not open
            // log file ... Permission denied` followed by `Logging to ...`.
            // The sink itself is asked, so the banner cannot disagree with it.
            if logger::file_logging_is_paused() {
                glog!(
                    "Not logging to {} yet — it could not be opened; stderr and the console \
                     hold the log until a retry succeeds.",
                    cfg.log_file.trim(),
                );
            } else {
                glog!(
                    "Logging to {} — v{} (rotate at {} KB, keep {} old, max {} KB on disk)",
                    cfg.log_file.trim(),
                    env!("CARGO_PKG_VERSION"),
                    cfg.log_max_size_kb,
                    cfg.log_max_files,
                    logger::max_disk_kb(cfg.log_max_size_kb, cfg.log_max_files),
                );
            }
        }
        glog!("Config: telnet={}, port={}, security={}, transfer_dir={}",
            cfg.telnet_enabled, cfg.telnet_port, cfg.security_enabled, cfg.transfer_dir);
        // Warn a root session about the ownership it is about to impose on this
        // directory, while it can still be avoided — the same trap
        // `unreadable_config_diagnosis` explains a day later, when the files
        // are already root's and the operator has concluded the gateway needs
        // root.  Logged here as well as shown in the GUI banner because a root
        // run need not have a window, and both render the one list so they
        // cannot come to disagree.
        {
            let (is_root, sudo_user) = config::detect_elevation();
            for line in config::elevation_warning_lines(
                is_root,
                sudo_user.as_deref(),
                config::serial_access_group(),
            ) {
                glog!("NOTE: {}", line);
            }
        }
        if !cfg.telnet_enabled && !cfg.ssh_enabled {
            glog!("WARNING: Both telnet and SSH are disabled. No network access is possible.");
            glog!("         Enable at least one service in {}.", config::CONFIG_FILE);
        } else {
            if !cfg.telnet_enabled {
                glog!("Info: Telnet server is disabled. Enable it in {} if needed.", config::CONFIG_FILE);
            }
            if !cfg.ssh_enabled {
                glog!("Info: SSH server is disabled. Enable it in {} if needed.", config::CONFIG_FILE);
            }
        }
        // The stored password is hashed from the second start on, so a string
        // compare never matched: it takes a verify -- a KDF, so on a thread of
        // its own rather than holding up the start.  SSH asks for the password
        // whether or not `security_enabled` is on, so either one counts.
        if cfg.security_enabled || cfg.ssh_enabled {
            let stored = cfg.password.clone();
            std::thread::spawn(move || {
                if credential::verify(&stored, config::DEFAULT_PASSWORD) {
                    glog!(
                        "WARNING: the password is still the default. Change it in the settings \
                         (telnet, web or desktop)."
                    );
                }
            });
        }
        if cfg.disable_ip_safety && !cfg.security_enabled {
            glog!("WARNING: disable_ip_safety=true with security_enabled=false — an");
            glog!("         unauthenticated session is reachable from ANY IP address.");
            glog!("         Enable security or restore IP safety in {}.", config::CONFIG_FILE);
        }

        // Master/Slave relay sanity checks — surface "silently armed but
        // inert" misconfigurations instead of failing quietly.
        if cfg.relays_blocked_by_ssh_off() {
            glog!("WARNING: gateway_role=master and master_accept_relays=true, but ssh_enabled=false.");
            glog!("         Relays ride the SSH server, so NO slave can connect until SSH is enabled.");
        }
        if cfg.relay_transport == "raw" && cfg.gateway_role != "standalone" {
            glog!("WARNING: relay_transport=raw is not yet implemented; the relay still uses SSH.");
        }

        // Ask the OS which address is this network's router, on a background
        // thread, so the answer is cached before the first connection arrives.
        // Only the `disable_gateway_connections` rule uses it, and that rule
        // falls back to the historical x.x.x.1 assumption until (or unless)
        // this lands — so nothing waits on it.
        router::probe_in_background();

        // Create transfer directory if it doesn't exist.
        //
        // The third path a single root run breaks: the default transfer
        // directory lives inside the data directory now, so this fails for the
        // same reason the lock and the config do, and it used to fail with no
        // cause named and nothing on screen from a desktop launch.
        if let Err(e) = std::fs::create_dir_all(&cfg.transfer_dir) {
            let headline = format!(
                "{}: could not create the transfer directory '{}': {}",
                if first_cycle { "FATAL" } else { "ERROR" },
                cfg.transfer_dir, e
            );
            let (uid, name) = config::current_owner_identity();
            // The parent is what refused us -- the directory we could not make
            // has no owner to ask about.
            let parent = std::path::Path::new(&cfg.transfer_dir)
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(std::path::Path::to_path_buf)
                .unwrap_or_else(|| std::path::PathBuf::from("."));
            let mut lines = config::data_dir_ownership_lines(
                e.kind(),
                "Its parent directory",
                config::file_owner_uid(&parent),
                uid,
                name.as_deref(),
            );
            // As with the lock: never only a cause, and never no advice.
            if lines.is_empty() {
                lines.push(
                    "       Check that its parent directory is writable by this account."
                        .to_string(),
                );
            }
            glog!("{}", headline);
            for line in &lines {
                glog!("{}", line);
            }
            // **Fatal only at launch.**  On a later cycle the path came from a
            // settings change -- typed on a C64, say, then Save and Restart --
            // and exiting here took the gateway down with the bad value saved,
            // so the next launch failed too and the operator had no screen left
            // to fix it from.  Serve everything else, as the CP/M folders below
            // do; transfers report their own failure until the path is fixed.
            if first_cycle {
                gui::show_startup_failure(&headline, &lines, shutdown.clone(), gui_ctx.clone());
                std::process::exit(1);
            }
            glog!("       Still serving; transfers will fail until transfer_dir is fixed.");
        }

        // With the emulator enabled, lay out its container now rather than on
        // someone's first session: the drive folders are where an operator puts
        // the software they want to run, and CPM/images is where they put a
        // disk image.  Both are things you want to do before a first session,
        // not after.  Nothing here overwrites, so it is safe on every start.
        if cfg.cpm_emu_enabled {
            if let Err(e) = cpm::layout::ensure_cpm_tree(&cfg.transfer_dir) {
                // Not fatal: the emulator recreates what it needs on launch,
                // and a gateway must still come up for its other services.
                glog!("Warning: could not create the CP/M folders: {}", e);
            }
            // And bring `cpm_mounts` up, here, at startup.
            //
            // This used to happen only when somebody first entered the
            // emulator, which left the mount table *empty* on a gateway nobody
            // had used yet — and an empty table is indistinguishable from "the
            // operator unmounted everything".  Every configuration screen
            // persists the live table, so one Save from the web page on a
            // freshly started gateway rewrote `cpm_mounts` as empty and the
            // operator's drives were gone for good.  No boot, no race and no
            // concurrency needed: restart, press Save.
            //
            // Doing it here also makes the documented behaviour true — the
            // module comment has always said `apply_config_mounts` brings
            // mounts up at startup.
            let base = cpm::layout::cpm_dir(&cfg.transfer_dir);
            cpm::image::apply_config_mounts(&base, &cfg.cpm_mounts);
        }

        // The bundled terminals, for the same reason the folders are laid out
        // at start-up rather than on someone's first session: erasing the
        // transfer directory and restarting used to recreate the drive folders
        // with no terminal in any of them, because the only caller was the CP/M
        // session path.
        //
        // Deliberately OUTSIDE the `cpm_emu_enabled` block above.  The loose
        // transfer-directory copy exists precisely so the file-transfer menus
        // can send a terminal to real hardware *without* the emulator, and
        // `place_bundled_terminals` is the key that says whether to write it --
        // so an operator who shut the emulator door and left that key on used to
        // get no copy anywhere, including the one whose whole point is to work
        // without the emulator.  It sat inside that block only because the call
        // was added next to `ensure_cpm_tree`, which does need the gate.
        //
        // Drive A: still does: its folder is only laid out when the emulator is
        // on, so the emulator's own setting is passed in rather than assumed.
        // Never overwrites, whichever destination.
        telnet::place_bundled_terminals(
            &cfg.transfer_dir,
            cfg.place_bundled_terminals,
            // Distinct type, so this cannot be swapped with the flag above.
            if cfg.cpm_emu_enabled { telnet::DriveA::Include } else { telnet::DriveA::Skip },
        );

        // Start tokio runtime on a worker thread so the main thread is free for the GUI.
        let shutdown_rt = shutdown.clone();
        let restart_rt = restart.clone();
        let notify_rt = shutdown_notify.clone();
        let gui_cfg = cfg.clone();
        let server_died = Arc::new(AtomicBool::new(false));
        let died_rt = server_died.clone();
        let died_late = server_died.clone();
        let server_handle = std::thread::spawn(move || {
            // First, so a panic building the runtime closes the window too.
            let _death = ServerDeathGuard { died: died_rt, shutdown: shutdown_rt.clone() };
            // Torn down by `BoundedRuntime`'s Drop, so the 2 s limit holds on a
            // panic as well as on the normal path below.
            let runtime = BoundedRuntime(Some(
                tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .expect("Failed to create tokio runtime"),
            ));
            // **And again here, which is the one that counts.**  Locals drop
            // in reverse, so on a panic the runtime is dropped before the guard
            // above -- and its teardown waits (up to `RUNTIME_TEARDOWN`) for
            // blocking tasks, some of which end only when `shutdown` is set.
            // Declared after the runtime, this one sets `shutdown` before that
            // wait starts, so those tasks finish inside it instead of being
            // abandoned at the limit.
            let _death_before_runtime_drop = ServerDeathGuard { died: died_late, shutdown: shutdown_rt.clone() };

            let serial_handles = runtime.rt().block_on(async move {
                let session_writers: telnet::SessionWriters =
                    Arc::new(tokio::sync::Mutex::new(Vec::new()));
                // One shared lockout map across telnet + SSH + FTP so an
                // attacker can't bounce between protocols to reset their
                // attempt counter.
                let lockouts: telnet::LockoutMap = Arc::new(
                    std::sync::Mutex::new(std::collections::HashMap::new()),
                );
                // Shared for the same reason, and a separate defence: the
                // lockout counts failed credentials, this counts connections.
                // A telnet credential scanner never submits a credential --
                // see `telnet::note_connection`.  The web listener is
                // deliberately not given this map.
                let conn_rates: telnet::ConnRateMap = Arc::new(
                    std::sync::Mutex::new(std::collections::HashMap::new()),
                );
                // Fresh slate for this server cycle: each listener registers
                // below and reports whether it bound, and the watcher then says
                // out loud if none of them did (see bindwatch).
                bindwatch::reset();
                // Cleared with it: the ports can change across a restart, so a
                // result kept from the last cycle would redden a port that was
                // never tested.
                portcheck::reset();
                // A host-key entry for a master no longer configured can never clear.
                resolve::withdraw_stale();
                telnet::start_server(
                    shutdown_rt.clone(),
                    restart_rt.clone(),
                    notify_rt.clone(),
                    session_writers.clone(),
                    lockouts.clone(),
                    conn_rates.clone(),
                );
                ssh::start_ssh_server(
                    shutdown_rt.clone(),
                    restart_rt.clone(),
                    notify_rt.clone(),
                    session_writers.clone(),
                    lockouts.clone(),
                    conn_rates.clone(),
                );
                let serial_handles = serial::start_serial(shutdown_rt.clone(), restart_rt.clone());
                // On a slave, offer the CP/M endpoint to the master for the whole
                // server lifetime, the way Ports A and B are offered — not only
                // while someone has the emulator open.  No-ops unless the role,
                // the master host, and the emulator's virtual modem all apply.
                serial::spawn_cpm_slave_announcer(shutdown_rt.clone());
                telnet::start_kermit_server(
                    shutdown_rt.clone(),
                    notify_rt.clone(),
                );
                // FTP shares telnet's lockout and connection-rate maps: one
                // address gets one budget of guesses and connections across
                // every login surface.
                ftp::start_ftp_server(
                    shutdown_rt.clone(),
                    notify_rt.clone(),
                    lockouts.clone(),
                    conn_rates,
                );
                webserver::start_web_server(
                    shutdown_rt.clone(),
                    restart_rt.clone(),
                    notify_rt.clone(),
                    lockouts,
                );
                // Every listener has registered by now (registration is
                // synchronous; only the bind itself is spawned), so the watcher
                // knows the full roster.  3 s is far longer than a bind takes
                // and is only an upper bound on how long it waits.
                bindwatch::spawn_watch(3_000);
                // And once they have settled, find out whether anything can
                // actually reach them.  At startup because the red labels are
                // the only signal, and somebody whose port is blocked is by
                // definition not getting the connection that would prompt them
                // to go looking.  Background, so it delays nothing.
                portcheck::spawn_startup_check(3_000);

                // Wait for shutdown signal
                loop {
                    if shutdown_rt.load(Ordering::SeqCst) {
                        glog!("Shutdown signal received, stopping server...");
                        break;
                    }
                    // Bounded wait: `notify_waiters()` (used by every notifier)
                    // stores NO permit, so a notify landing in the gap between
                    // the load() above and this await would be missed — and
                    // since notifiers set `shutdown` before notifying, we could
                    // park here forever with shutdown already true, wedging the
                    // whole teardown (the "stuck after Ctrl-C" failure the
                    // surrounding paths guard against).  Re-checking every 200 ms
                    // turns any missed wakeup into <=200 ms latency, never a hang.
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_millis(200),
                        notify_rt.notified(),
                    )
                    .await;
                }

                // Broadcast the goodbye to every live async session (telnet,
                // SSH, and master/slave relay all register their writer),
                // centrally so it fires for any combination of enabled
                // servers — including SSH-only, where the old telnet-accept-
                // loop broadcast never ran.  Serial sessions emit their own
                // notice from the serial thread on the shutdown flag.
                let goodbye = format!("\r\n\r\n{}\r\n", telnet::SHUTDOWN_GOODBYE);
                telnet::broadcast_to_sessions(&session_writers, goodbye.as_bytes(), true).await;

                // Give sessions a moment to receive the shutdown message
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;

                // And booted CP/M sessions the time to write their disks back:
                // dropping the runtime drops them where they stand, with
                // everything the visit changed.  Returns at once when nothing
                // is booted.
                telnet::wait_for_boot_saves(telnet::BOOT_SAVE_WAIT).await;

                // Hand the serial-manager thread handles back to this (server)
                // thread so we can join them BEFORE the runtime is dropped
                // below — see the bounded-join note there.
                serial_handles
            });

            glog!("Server stopped.");

            // Join the detached serial-manager threads (bounded) BEFORE
            // dropping the runtime.  They `block_on` this runtime's handle, so
            // one still running when the runtime is dropped would panic on its
            // next `block_on` (e.g. an in-flight dial across a SIGHUP restart).
            // Their blocking work is abort-aware (100 ms read timeouts; the
            // dial connect is raced against the shutdown/restart flag), so they
            // exit within ~100 ms of shutdown; wait up to 3 s, then give up on
            // any straggler (leaving it detached — the prior behavior) rather
            // than wedging teardown.
            let serial_join_deadline =
                std::time::Instant::now() + std::time::Duration::from_secs(3);
            for h in serial_handles {
                while !h.is_finished() && std::time::Instant::now() < serial_join_deadline {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                if h.is_finished() {
                    let _ = h.join();
                }
            }

            // Cap runtime teardown at 2s so a stuck spawn_blocking task
            // (sync serialport read, slow filesystem flush, peer that
            // never closes its socket) can't wedge the process.  The
            // runtime's default Drop implementation waits indefinitely
            // for blocking tasks to complete — fine for clean exit, but
            // exactly the path that hangs the shell after Ctrl-C when a
            // long-lived blocking call is parked.  shutdown_timeout
            // gives the runtime a chance to finish work tidily and then
            // proceeds whether or not it did, so the spawned thread
            // always exits and `server_handle.join()` below always
            // returns.  Symptom we're closing: user hits Ctrl-C, sees
            // "Server stopped." once (this print) but never gets a
            // shell prompt because the join blocks on runtime drop.
            drop(runtime);
        });

        if gui_cfg.enable_console {
            // GUI blocks the main thread until the window is closed.  A
            // failed GUI is not fatal -- the server is already up, and the
            // launch falls through to the headless wait.
            // A window that never opened has not been closed: no "window
            // closed" note after "GUI could not start" on a headless box.
            let ran = gui::run(gui_cfg, shutdown.clone(), restart.clone(), gui_ctx.clone(), None);
            if ran && gui::window_closed_was_a_detach(
                restart.load(Ordering::SeqCst),
                shutdown.load(Ordering::SeqCst),
            ) {
                // Window closed manually — fall through to headless wait so the server
                // keeps running in the background until Ctrl-C / SIGTERM.
                //
                // **What to press depends on how this was launched, so ask.**
                // The line here used to say "Ctrl-C to stop" unconditionally,
                // which is right from a shell and unreachable from a desktop
                // icon: the AppImage's own desktop entry sets `Terminal=false`,
                // so the process inherits the graphical VT and there is no
                // shell anywhere to press it in.  Printing it anyway left
                // closing the window and relaunching as the only apparent
                // move, and that stacks copies which bind nothing (see
                // `bindwatch`).  `gui::window_closed_note` holds both
                // branches, beside the dialog that says the same thing before
                // the choice is made.
                glog!("{}", gui::window_closed_note(std::io::IsTerminal::is_terminal(
                    &std::io::stdout()
                )));
            }
        }

        // Headless mode — park the main thread until shutdown signal.
        //
        // **Or until the server thread ends by itself**, which only a panic
        // makes it do (the panic hook has logged why).  This loop used to wait
        // on `shutdown` alone, so a dead server left a process that looked
        // alive to whatever supervises it and served nothing, for ever.
        loop {
            if shutdown.load(Ordering::SeqCst) || server_handle.is_finished() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        let server_died = server_died.load(Ordering::SeqCst) || !shutdown.load(Ordering::SeqCst);

        // Wait for the server thread to finish.
        shutdown.store(true, Ordering::SeqCst);
        shutdown_notify.notify_waiters();
        let _ = server_handle.join();
        if server_died {
            glog!("FATAL: the server stopped unexpectedly (see the PANIC line above); exiting.");
            addons::gui::close_all();
            console_close::PROCESS_DONE.store(true, Ordering::SeqCst);
            std::process::exit(1);
        }

        // **`stop` is checked here as well as in the watcher, and that is not
        // belt and braces -- it closes a race.**  SIGTERM can land after the
        // watcher has read `stop` and before it arms `restart`, which would
        // send us round again on a process that was asked to end.  This is the
        // one place the decision to live another cycle is actually taken, so
        // it is the place that has to honour the ask.
        //
        // The check alone leaves a gap of its own: a SIGTERM landing after
        // `stop` is read and before `shutdown` is reset is wiped by the reset,
        // and the next cycle runs with nobody watching for it.
        // `reset_for_next_cycle` re-reads `stop` *after* the reset, which
        // closes it -- see that function for why the re-read cannot miss.
        if should_run_another_cycle(
            restart.load(Ordering::SeqCst),
            stop.load(Ordering::SeqCst),
        ) && reset_for_next_cycle(&shutdown, &restart, &stop)
        {
            glog!("Restarting server...");
            glog!();
            continue;
        }

        break;
    }

    // No second "Server stopped." here: the server thread has just said it,
    // and every quit printed the line twice.
    //
    // A GUI add-on's window belongs to the gateway, so it goes when the
    // gateway does -- not on a restart, which is the same gateway carrying on.
    addons::gui::close_all();

    // Releases a console-close handler that is holding the process open for
    // this shutdown to finish (Windows only; nothing waits on it elsewhere).
    console_close::PROCESS_DONE.store(true, Ordering::SeqCst);
}

/// **Closing the console window is a stop, on Windows as everywhere else.**
///
/// The C runtime turns Ctrl-C into `SIGINT`, which `register_signal_handlers`
/// already catches. It turns the console's close button (`CTRL_CLOSE_EVENT`)
/// into nothing at all, and the default for an unhandled one is to terminate
/// the process -- so closing the window that a double-clicked `.exe` opens
/// skipped the goodbye broadcast, the serial join and the staged image write,
/// the three things the shutdown path exists to do (the same loss the systemd
/// SIGHUP entry in CLAUDE.md describes, by a Windows road). A booted disk
/// written in place is the expensive one.
///
/// `SetConsoleCtrlHandler` gets the event on a thread of its own, and **the
/// process is terminated the moment the handler returns** -- so it trips the
/// same `stop` + `shutdown` pair SIGTERM does (in the same order, for
/// `reset_for_next_cycle`) and then *waits* for `main` to finish. Windows
/// allows about five seconds after a close before killing the process anyway,
/// which is why the wait is bounded at [`console_close::GRACE`] rather than
/// left open: overrunning it changes nothing except that the handler, not
/// Windows, decides when.
///
/// The decision and the wait are plain functions over plain values so they
/// are tested on every platform; only the registration is `cfg(windows)`.
mod console_close {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    /// Set by `main` as its last act, so a waiting handler can return early.
    pub(crate) static PROCESS_DONE: AtomicBool = AtomicBool::new(false);

    /// How long a close may hold the process for the shutdown to finish.
    ///
    /// Under Windows' own ~5 s (`HungAppTimeout`) so the handler returns before
    /// the system gives up on it. The healthy path -- goodbye, 500 ms for it
    /// to land, the serial join, the runtime's 2 s cap -- is normally well
    /// inside this; a straggler past it would be cut off by Windows regardless.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) const GRACE: Duration = Duration::from_millis(4500);

    // wincon.h's values, named here rather than imported so the decision below
    // is testable on a platform with no windows-sys.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) const CTRL_C_EVENT: u32 = 0;
    pub(crate) const CTRL_BREAK_EVENT: u32 = 1;
    pub(crate) const CTRL_CLOSE_EVENT: u32 = 2;
    pub(crate) const CTRL_LOGOFF_EVENT: u32 = 5;
    pub(crate) const CTRL_SHUTDOWN_EVENT: u32 = 6;

    /// Is this console event ours to turn into a graceful stop?
    ///
    /// **Not Ctrl-C**: the C runtime already raises `SIGINT` for it and
    /// signal-hook already stops us, so the handler declines it and the next
    /// handler in the chain runs as before. Ctrl-Break raises `SIGBREAK`,
    /// which nothing here catches and whose default is termination, so it is
    /// taken.
    ///
    /// **Logoff and shutdown are listed but never arrive.**  Windows withholds
    /// `CTRL_LOGOFF_EVENT` and `CTRL_SHUTDOWN_EVENT` from the console handler of
    /// any process that has loaded `user32.dll` or `gdi32.dll`, and this binary
    /// links both (the desktop GUI), headless or not -- and Microsoft documents
    /// logoff as reaching services only in any case. At logoff or shutdown the
    /// process is simply ended, with no goodbye to connected callers. Catching
    /// those would need a hidden window answering `WM_QUERYENDSESSION` /
    /// `WM_ENDSESSION`; until then the two arms are harmless, and kept so they
    /// mean what a close means if that ever changes.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn is_a_stop(event: u32) -> bool {
        matches!(event, CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT)
    }

    /// Ask the process to end, exactly as SIGINT/SIGTERM do: `stop` **before**
    /// `shutdown`, for the reason `register_signal_handlers` gives.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn request_stop(stop: &AtomicBool, shutdown: &AtomicBool) {
        stop.store(true, Ordering::SeqCst);
        shutdown.store(true, Ordering::SeqCst);
    }

    /// Wait for `done`, at most `budget`. `true` if it was set in time.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn wait_for(done: &AtomicBool, budget: Duration) -> bool {
        let deadline = std::time::Instant::now() + budget;
        while !done.load(Ordering::SeqCst) {
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        true
    }

    #[cfg(windows)]
    static FLAGS: std::sync::OnceLock<(std::sync::Arc<AtomicBool>, std::sync::Arc<AtomicBool>)> =
        std::sync::OnceLock::new();

    /// Register the handler. Once per process: the flags outlive every cycle.
    #[cfg(windows)]
    pub(crate) fn install(stop: std::sync::Arc<AtomicBool>, shutdown: std::sync::Arc<AtomicBool>) {
        if FLAGS.set((stop, shutdown)).is_err() {
            return;
        }
        // SAFETY: `handler` is a plain `extern "system"` function with the
        // signature `PHANDLER_ROUTINE` names, and it touches only statics.
        let ok = unsafe { windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(handler), 1) };
        if ok == 0 {
            crate::logger::glog!(
                "Warning: could not register the console close handler; closing the \
                 console window will end the gateway without a clean shutdown."
            );
        }
    }

    /// The console control handler itself. Runs on a thread Windows creates.
    #[cfg(windows)]
    unsafe extern "system" fn handler(event: u32) -> windows_sys::core::BOOL {
        if !is_a_stop(event) {
            // Not handled: pass it down the chain (Ctrl-C -> SIGINT).
            return 0;
        }
        if let Some((stop, shutdown)) = FLAGS.get() {
            request_stop(stop, shutdown);
        }
        // The signal watcher sees `shutdown` within 100 ms and does the rest:
        // the notify, and the close command for the desktop window.
        wait_for(&PROCESS_DONE, GRACE);
        1
    }
}

/// Whether a SIGHUP that has just been observed should arm the restart path.
///
/// **A stop outranks a reload.**  The two arrive together in ordinary use: a
/// systemd *session* scope -- where a desktop launch lands, which is how most
/// people run this -- stops its processes with `SendSIGHUP=yes`, so it sends
/// SIGTERM *and* SIGHUP.  Treating the SIGHUP as a reload started a fresh
/// server cycle in the middle of our own shutdown and the process survived it;
/// systemd then waited out the scope's `TimeoutStopUSec` (90 s) and SIGKILLed
/// us, which skips the goodbye broadcast, the serial join and the staged image
/// write.  Measured on a Pi: `kill -TERM` alone exited in 2 s, `kill -TERM`
/// then `kill -HUP` was still alive 40 s later, and every reboot of that
/// machine took 92 s against 4 s with the gateway not running.
///
/// A free function so the rule is testable: everything around it is signal
/// registration and a watcher thread, which a unit test cannot drive.
pub(crate) fn reload_arms_restart(sighup_seen: bool, stop_requested: bool) -> bool {
    sighup_seen && !stop_requested
}

/// Whether the main loop should start another server cycle.
///
/// The same rule one level up, and **not redundant with it**: SIGTERM can land
/// after the watcher has read `stop_requested` and before it arms `restart`,
/// and this is the one place where living another cycle is actually decided.
pub(crate) fn should_run_another_cycle(restart: bool, stop_requested: bool) -> bool {
    restart && !stop_requested
}

/// The server thread's runtime, torn down with a time limit **however the
/// thread ends**.
///
/// A runtime's own Drop waits with no limit for every blocking task, which is
/// the hang the normal path's `shutdown_timeout` closes.  A panic inside
/// `block_on` skipped that call and dropped the runtime the unbounded way, so a
/// blocking task that does not watch `shutdown` -- a DNS lookup, a stuck
/// filesystem call -- held the thread, and the headless wait's join, for ever.
struct BoundedRuntime(Option<tokio::runtime::Runtime>);

/// How long [`BoundedRuntime`] lets blocking tasks finish.
const RUNTIME_TEARDOWN: std::time::Duration = std::time::Duration::from_secs(2);

impl BoundedRuntime {
    fn rt(&self) -> &tokio::runtime::Runtime {
        self.0.as_ref().expect("the runtime lives until Drop")
    }
}

impl Drop for BoundedRuntime {
    fn drop(&mut self) {
        if let Some(rt) = self.0.take() {
            rt.shutdown_timeout(RUNTIME_TEARDOWN);
        }
    }
}

/// Marks the server as dead, and asks everything else to stop, when the
/// server thread unwinds from a panic.
///
/// **The headless wait notices a dead thread by itself; the GUI does not.**  It
/// blocks the main thread until its window closes, and closes only on
/// `shutdown`, so a panicked server left a window up over a gateway serving
/// nothing.  Setting `shutdown` closes it; `died` is what tells the exit path
/// this was a death and not a quit, since `shutdown` alone can no longer say.
struct ServerDeathGuard {
    died: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
}

impl Drop for ServerDeathGuard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.died.store(true, Ordering::SeqCst);
            self.shutdown.store(true, Ordering::SeqCst);
        }
    }
}

/// Clear `restart` and `shutdown` for a fresh server cycle, then re-read
/// `stop`; `false` means a stop arrived and the process must end instead.
///
/// **Reset, then re-check -- the other order loses the stop.**  A SIGTERM sets
/// `shutdown` and `stop` together, so one landing between a read of `stop` and
/// the reset of `shutdown` used to be erased by the reset: the next cycle ran
/// with `shutdown` false, and nothing reads `stop` again until that cycle
/// ends, which with no further signal is never.  Re-reading after the reset
/// closes the window rather than narrowing it, because every writer sets
/// `stop` **before** `shutdown` (signal-hook runs a signal's actions in
/// registration order and `register_signal_handlers` registers `stop` first;
/// the handover watcher stores `stop` first) and `stop` is never cleared.  So
/// either the re-read sees the stop, or the writer's `shutdown` store comes
/// after our reset and survives it -- and on a stop we put `shutdown` back, so
/// the caller's exit path finds it set either way.
fn reset_for_next_cycle(shutdown: &AtomicBool, restart: &AtomicBool, stop: &AtomicBool) -> bool {
    restart.store(false, Ordering::SeqCst);
    shutdown.store(false, Ordering::SeqCst);
    if stop.load(Ordering::SeqCst) {
        shutdown.store(true, Ordering::SeqCst);
        return false;
    }
    true
}

/// Register handlers for SIGINT, SIGTERM, and SIGHUP using signal-hook.
fn register_signal_handlers(
    shutdown: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    restart: Arc<AtomicBool>,
    notify: Arc<tokio::sync::Notify>,
    gui_ctx: GuiCtxSlot,
) {
    use signal_hook::consts::{SIGINT, SIGTERM};

    // **SIGINT and SIGTERM set a flag of their own, because `shutdown`
    // cannot tell who set it.**  The watcher below trips `shutdown` itself to
    // unwind a reload, so by the time anything reads it the flag no longer
    // says whether anybody asked us to stop.  `stop` is written by these two
    // signals and by the handover watcher (`instance::spawn_handover_watcher`,
    // when a later copy takes over) -- never by a reload -- and is never
    // cleared, so "someone asked this process to end" survives every cycle.
    //
    // **Registered before `shutdown`, and the order is load-bearing.**
    // signal-hook runs a signal's actions in registration order, so `stop` is
    // always set before `shutdown`; `reset_for_next_cycle` relies on that to
    // close the window between its reset and its re-read.
    signal_hook::flag::register(SIGINT, stop.clone())
        .expect("Failed to register SIGINT stop flag");
    signal_hook::flag::register(SIGTERM, stop.clone())
        .expect("Failed to register SIGTERM stop flag");
    // signal-hook's flag::register sets the AtomicBool on signal delivery
    signal_hook::flag::register(SIGINT, shutdown.clone())
        .expect("Failed to register SIGINT handler");
    signal_hook::flag::register(SIGTERM, shutdown.clone())
        .expect("Failed to register SIGTERM handler");

    // SIGHUP is a *reload* request, not a shutdown: systemd's ExecReload
    // (`kill -HUP`) sends it and expects the service to come back up with
    // fresh config.  Route it to a dedicated flag that the watcher below
    // turns into a restart (arm `restart`, then trip `shutdown` to unwind
    // the current server cycle — the main loop then re-reads egateway.conf
    // and starts fresh).  Registering SIGHUP straight to `shutdown` — as we
    // used to — exits cleanly with code 0, so `systemctl reload` would
    // silently stop the gateway and `Restart=on-failure` would leave it
    // down.
    let sighup = Arc::new(AtomicBool::new(false));
    #[cfg(unix)]
    {
        use signal_hook::consts::SIGHUP;
        signal_hook::flag::register(SIGHUP, sighup.clone())
            .expect("Failed to register SIGHUP handler");
    }

    // Windows: the console's close button is a stop too -- see `console_close`.
    // Installed here, beside the signals, so every way of asking this process
    // to end is registered in one place and trips the same two flags.
    #[cfg(windows)]
    console_close::install(stop.clone(), shutdown.clone());

    // Spawn a thread that watches the flags and fires the Notify.
    // Loops to survive server restarts (flag resets to false between cycles).
    let shutdown_watch = shutdown.clone();
    std::thread::spawn(move || {
        loop {
            while !shutdown_watch.load(Ordering::SeqCst) && !sighup.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            // A SIGHUP reload arms the restart path before we unwind the
            // server cycle; a plain SIGINT/SIGTERM leaves `restart` unset,
            // so the main loop exits instead of looping back.
            //
            // **A stop outranks a reload, and the pair arrives together in
            // ordinary use.**  A systemd *session* scope -- which is what a
            // desktop launch lands in, the way most people will run this --
            // stops its processes with `SendSIGHUP=yes`, so it sends SIGTERM
            // *and* SIGHUP.  Arming `restart` on the SIGHUP made the gateway
            // start a fresh server cycle in the middle of its own shutdown
            // and survive: measured on a Pi, every logout, reboot and
            // shutdown sat for the scope's `TimeoutStopUSec` (90 s) and then
            // SIGKILLed us -- no goodbye broadcast, no serial join, no staged
            // image write, the three things this path exists to do.  `kill
            // -TERM` alone exited in 2 s; `kill -TERM` followed by `kill
            // -HUP` was still alive 40 s later.
            //
            // The SIGHUP flag is consumed either way: leaving it set would
            // trip the next loop into a restart nobody asked for.
            let stopping = stop.load(Ordering::SeqCst);
            if reload_arms_restart(sighup.swap(false, Ordering::SeqCst), stopping) {
                restart.store(true, Ordering::SeqCst);
                shutdown_watch.store(true, Ordering::SeqCst);
            }
            notify.notify_waiters();
            // Force the GUI event loop to repaint AND queue the Close
            // command directly.  Two prior bugs we've hit here:
            //
            // 1. winit can sit idle waiting for a platform event and
            //    the close command queued by `update()` never gets a
            //    chance to fire — `request_repaint()` posts a wakeup
            //    UserEvent that drains the queue.
            // 2. When the window is minimized to the taskbar, some
            //    window managers throttle or pause repaint delivery
            //    entirely.  `update()` never runs, so even though the
            //    shutdown flag is set, the close command queued
            //    inside `update()` never lands.  The user's symptom:
            //    `Ctrl-C`, "Server stopped." prints once (from the
            //    server thread), no shell prompt, no GUI on screen
            //    until the user restores the window from the taskbar
            //    — only then does winit wake up, run `update()`,
            //    notice the flag, and finally exit.
            //
            // Calling `send_viewport_cmd_to(ROOT, Close)` from this
            // signal-watcher thread enqueues the close command in
            // egui's command buffer directly.  Combined with the
            // repaint nudge, the GUI exits as soon as winit drains
            // its queue once — which it does promptly even when
            // minimized, because the UserEvent itself is the wakeup.
            if let Some(ctx) = gui_ctx.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                ctx.send_viewport_cmd_to(
                    eframe::egui::ViewportId::ROOT,
                    eframe::egui::ViewportCommand::Close,
                );
                ctx.request_repaint();
            }
            // Wait for the flag to be reset (restart) before watching again
            while shutdown_watch.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    });
}

#[cfg(test)]
mod tests {

    /// A stop outranks a reload, in both places that decide it.
    ///
    /// **This is the rule a desktop launch depends on.**  A systemd session
    /// scope stops its processes with `SendSIGHUP=yes` -- SIGTERM *and*
    /// SIGHUP -- and arming the restart path on that SIGHUP made the gateway
    /// start a fresh server cycle during its own shutdown and survive it.
    /// Measured on a Pi before the fix: every reboot took 92 s (the scope's
    /// 90 s stop timeout, then SIGKILL) against 4 s with the gateway not
    /// running, and `kill -TERM` + `kill -HUP` left it alive 40 s later where
    /// `kill -TERM` alone exited in 2 s.
    #[test]
    fn test_a_stop_outranks_a_reload() {
        // The ordinary reload: SIGHUP alone, nobody asked us to stop.
        assert!(
            reload_arms_restart(true, false),
            "a plain SIGHUP must still reload -- `systemctl reload` depends on it",
        );
        assert!(should_run_another_cycle(true, false));

        // The pair a session scope sends.
        assert!(
            !reload_arms_restart(true, true),
            "a SIGHUP arriving with a stop must not turn the shutdown into a restart",
        );
        assert!(
            !should_run_another_cycle(true, true),
            "the main loop must not start another cycle once a stop was asked for -- \
             this is the race the watcher check alone cannot close",
        );

        // No signal at all changes nothing either way.
        assert!(!reload_arms_restart(false, false));
        assert!(!reload_arms_restart(false, true));
        assert!(!should_run_another_cycle(false, false));
        assert!(!should_run_another_cycle(false, true));
    }

    use super::*;

    /// **A stop that lands while a new cycle is being armed is not lost.**
    ///
    /// The state is the race itself: the main loop has already decided to run
    /// another cycle (it read `stop` as false), and then SIGTERM set `stop` and
    /// `shutdown`.  The reset that follows used to clear `shutdown` and start
    /// the server anyway, with nothing left that would read `stop` again.
    #[test]
    fn test_a_stop_landing_in_the_reset_is_not_lost() {
        let shutdown = AtomicBool::new(true);
        let restart = AtomicBool::new(true);
        let stop = AtomicBool::new(true);
        assert!(
            !reset_for_next_cycle(&shutdown, &restart, &stop),
            "a stop that arrived before the reset must end the process, not start a cycle",
        );
        assert!(
            shutdown.load(Ordering::SeqCst),
            "the reset wiped `shutdown` and left it wiped -- the next cycle would never end",
        );
        assert!(!restart.load(Ordering::SeqCst), "a stop must not leave a restart armed");

        // The ordinary reload still resets and goes round.
        let shutdown = AtomicBool::new(true);
        let restart = AtomicBool::new(true);
        let stop = AtomicBool::new(false);
        assert!(reset_for_next_cycle(&shutdown, &restart, &stop));
        assert!(!shutdown.load(Ordering::SeqCst));
        assert!(!restart.load(Ordering::SeqCst));
    }

    /// This file's source up to its test module, CRLF-normalised so a Windows
    /// checkout scans the same text.
    fn main_source() -> String {
        let src = include_str!("main.rs").replace("\r\n", "\n");
        let end = src.find("#[cfg(test)]\nmod tests").expect("test module marker");
        src[..end].to_string()
    }

    /// **A server thread that dies is noticed.**  The headless wait used to
    /// watch `shutdown` alone, so a panicked server left a process that looked
    /// alive and served nothing.  It must also wake on the thread finishing,
    /// and exit when that happened without a shutdown -- and the panic hook
    /// that says why must be installed before anything can panic.
    #[test]
    fn test_a_dead_server_thread_ends_the_process() {
        let src = main_source();
        let main_fn = &src[src.find("fn main() {").expect("main")..];
        let init = main_fn.find("logger::init();").expect("init");
        let hook = main_fn.find("logger::install_panic_hook();").expect("the hook is installed");
        let spawn = main_fn.find("let server_handle = std::thread::spawn(").expect("server spawn");
        assert!(init < hook && hook < spawn, "the hook goes in before anything runs");

        let start = main_fn.find("// Headless mode").expect("the headless wait");
        let wait = &main_fn[start..start + main_fn[start..].find("if should_run_another_cycle(").expect("cycle end")];
        assert!(
            wait.contains("if shutdown.load(Ordering::SeqCst) || server_handle.is_finished() {\n                break;"),
            "the wait no longer wakes when the server thread ends"
        );
        let died = wait
            .find("let server_died = server_died.load(Ordering::SeqCst) || !shutdown.load(Ordering::SeqCst);")
            .expect("read before the store");
        let store = wait.find("shutdown.store(true, Ordering::SeqCst);").expect("store");
        assert!(died < store, "server_died must be read before shutdown is set");
        let exit = wait.find("if server_died {").expect("acted on");
        assert!(wait[exit..].contains("std::process::exit(1);"), "a dead server must end the process");
        // And the guard that tells a GUI is the server thread's first statement.
        let body = &main_fn[spawn..];
        let body = &body[body.find("{\n").expect("closure body") + 2..];
        assert!(
            body.trim_start().starts_with("// First, so a panic building the runtime closes the window too.\n            let _death = ServerDeathGuard {"),
            "the death guard is not the server thread's first statement"
        );
        // The bound that matters: a guard declared AFTER the runtime, so it
        // drops (and sets `shutdown`) before the runtime's unbounded Drop, and
        // before the first thing that can panic inside it.
        let rt = body.find("let runtime = BoundedRuntime(Some(").expect("the runtime, in its bounded guard");
        let late = body.find("let _death_before_runtime_drop = ServerDeathGuard {").expect("no guard after the runtime");
        let run = body.find("let serial_handles = runtime.rt().block_on(").expect("block_on");
        assert!(rt < late && late < run, "the late guard must sit between the runtime and block_on");
    }

    /// **"Server stopped." is said once.**  The server thread says it as each
    /// cycle ends, and `main` used to say it again on the way out, so every
    /// quit printed it twice.
    #[test]
    fn test_server_stopped_is_logged_once() {
        let src = main_source();
        let code: String = src.lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n");
        let main_fn = &code[code.find("fn main() {").expect("main")..];
        let main_fn = &main_fn[..main_fn.find("\n}\n").expect("main's end")];
        assert_eq!(main_fn.matches("glog!(\"Server stopped.\");").count(), 1, "said more than once");
    }

    /// **A panicking server closes the window**: the guard sets `shutdown`,
    /// which the GUI closes on, and `died`, which the exit path reads.  A thread
    /// that ends normally sets neither.
    #[test]
    fn test_a_panicking_server_sets_died_and_shutdown() {
        let run = |panics: bool| {
            let died = Arc::new(AtomicBool::new(false));
            let shutdown = Arc::new(AtomicBool::new(false));
            let (d, sd) = (died.clone(), shutdown.clone());
            let r = std::thread::spawn(move || {
                let _death = ServerDeathGuard { died: d, shutdown: sd };
                if panics {
                    panic!("server-death-guard probe");
                }
            })
            .join();
            assert_eq!(r.is_err(), panics);
            (died.load(Ordering::SeqCst), shutdown.load(Ordering::SeqCst))
        };
        assert_eq!(run(true), (true, true), "a panic must close the window and mark the death");
        assert_eq!(run(false), (false, false), "a normal end is not a death");
    }

    /// **A server thread that panics still ends within the teardown limit.**
    /// A blocking task that never finishes, then a panic inside `block_on`:
    /// the runtime's own Drop would wait for that task for ever.
    #[test]
    fn test_a_panicking_server_thread_still_ends_in_bounded_time() {
        let started = std::time::Instant::now();
        let t = std::thread::spawn(|| {
            let runtime = BoundedRuntime(Some(
                tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap(),
            ));
            runtime.rt().block_on(async {
                tokio::task::spawn_blocking(|| std::thread::sleep(std::time::Duration::from_secs(60)));
                panic!("bounded-runtime probe");
            });
        });
        while !t.is_finished() {
            assert!(
                started.elapsed() < RUNTIME_TEARDOWN + std::time::Duration::from_secs(8),
                "the panicking thread waited on a blocking task with no limit"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(t.join().is_err(), "the probe panicked");
    }

    /// A transfer directory that cannot be created is fatal **only at launch**.
    ///
    /// The path can be changed from every settings screen and applied with Save
    /// and Restart, which goes round this loop again.  Exiting there took the
    /// gateway down with the bad path already saved, so it never came back.
    /// Bounded to the `create_dir_all(&cfg.transfer_dir)` failure arm.
    #[test]
    fn test_a_bad_transfer_dir_is_fatal_only_on_the_first_cycle() {
        let src = main_source();
        let start = src
            .find("if let Err(e) = std::fs::create_dir_all(&cfg.transfer_dir) {")
            .expect("the transfer-dir check");
        let arm = &src[start..start + src[start..].find("\n        }\n").expect("arm end")];
        assert!(
            arm.contains(
                "if first_cycle {\n                \
                 gui::show_startup_failure(&headline, &lines, shutdown.clone(), gui_ctx.clone());\n                \
                 std::process::exit(1);\n            }"
            ),
            "the exit must sit inside `if first_cycle`"
        );
        assert_eq!(arm.matches("std::process::exit").count(), 1, "one exit, the guarded one");
        assert!(src.contains("let first_cycle = cycle == 1;"), "first_cycle means the first pass");
    }

    /// `reset_for_next_cycle` can only close its window if every SIGINT/SIGTERM
    /// sets `stop` **before** `shutdown` -- signal-hook runs a signal's actions
    /// in registration order, so that is the order they are registered in.
    /// Swapping the two registrations reopens the race and compiles.
    #[test]
    fn test_stop_is_registered_before_shutdown() {
        let src = main_source();
        let body = &src[src.find("fn register_signal_handlers(").expect("fn")..];
        for sig in ["SIGINT", "SIGTERM"] {
            let stop = body
                .find(&format!("register({sig}, stop.clone())"))
                .unwrap_or_else(|| panic!("{sig} -> stop registration not found"));
            let shutdown = body
                .find(&format!("register({sig}, shutdown.clone())"))
                .unwrap_or_else(|| panic!("{sig} -> shutdown registration not found"));
            assert!(stop < shutdown, "{sig} sets `shutdown` before `stop`");
        }
    }

    /// `reset_for_next_cycle` must reset **then** read `stop`.  The behavioural
    /// test above sets `stop` before the call, which a check-then-reset body
    /// answers identically -- and that order reopens the window the function
    /// exists to close.  So the order itself is pinned.
    #[test]
    fn test_the_cycle_reset_reads_stop_after_clearing_shutdown() {
        let src = main_source();
        let start = src.find("fn reset_for_next_cycle(").expect("fn");
        let body = &src[start..start + src[start..].find("\n}\n").expect("fn end")];
        let reset = body.find("shutdown.store(false").expect("the reset");
        let check = body.find("stop.load(").expect("the re-read");
        assert!(reset < check, "`stop` is read before `shutdown` is reset -- a SIGTERM between them is lost");
    }

    /// **Closing the Windows console is a graceful stop.**  The decision, the
    /// flags and the wait are tested here on every platform; the registration
    /// is held by a scan, since nothing but Windows can deliver the event.
    #[test]
    fn test_closing_the_windows_console_stops_the_gateway_gracefully() {
        use console_close::*;
        // The close button and its relatives are ours; Ctrl-C is not -- it is
        // already SIGINT, and taking it here would bypass signal-hook.
        for event in [CTRL_CLOSE_EVENT, CTRL_BREAK_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT] {
            assert!(is_a_stop(event), "console event {event} would kill the process outright");
        }
        assert!(!is_a_stop(CTRL_C_EVENT), "Ctrl-C must stay on the SIGINT path");

        // A stop, not a reload: both flags, and the main loop must end.
        let (stop, shutdown) = (AtomicBool::new(false), AtomicBool::new(false));
        request_stop(&stop, &shutdown);
        assert!(stop.load(Ordering::SeqCst) && shutdown.load(Ordering::SeqCst));
        assert!(!should_run_another_cycle(true, stop.load(Ordering::SeqCst)));

        // The handler holds the process open until `main` is done, and no longer.
        let done = std::sync::Arc::new(AtomicBool::new(false));
        let setter = {
            let done = done.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(100));
                done.store(true, Ordering::SeqCst);
            })
        };
        let t = std::time::Instant::now();
        assert!(wait_for(&done, std::time::Duration::from_secs(10)), "the wait missed the finish");
        assert!(t.elapsed() < std::time::Duration::from_secs(5), "the wait outlived the shutdown");
        setter.join().unwrap();
        // ...and gives up inside Windows' own limit if the shutdown hangs.
        assert!(!wait_for(&AtomicBool::new(false), std::time::Duration::from_millis(50)));
        assert!(GRACE < std::time::Duration::from_secs(5), "past ~5 s Windows kills us first");

        // Registered, the stop requested before the wait, and released by main.
        let src = main_source();
        let reg = &src[src.find("fn register_signal_handlers(").expect("fn")..];
        assert!(reg.contains("console_close::install(stop.clone(), shutdown.clone());"));
        let h = &src[src.find("unsafe extern \"system\" fn handler(").expect("handler")..];
        let (req, wait) = (h.find("request_stop(").expect("request"), h.find("wait_for(").expect("wait"));
        assert!(req < wait, "the handler waits before asking anything to stop");
        assert!(src.contains("console_close::PROCESS_DONE.store(true"), "nothing releases the handler");
    }

    /// A copy that found the lock held reads the config and **does not write
    /// it** -- see `config::load_config_read_only`.  Bounded to that arm.
    #[test]
    fn test_a_second_copy_does_not_rewrite_the_config() {
        let src = main_source();
        let start = src.find("Ok(instance::Instance::Busy").expect("Busy arm");
        let end = start + src[start..].find("Now that we own the directory").expect("arm end");
        let arm = &src[start..end];
        assert!(arm.contains("config::load_config_read_only()"), "the Busy arm reads no config");
        assert!(
            !arm.contains("config::load_or_create_config()"),
            "the Busy arm rewrites egateway.conf before it knows whether it will back off",
        );
    }
}
