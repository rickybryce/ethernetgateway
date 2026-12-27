//! Configuration file management.
//!
//! Reads/writes a simple key=value config file (`egateway.conf`). If the file
//! does not exist at startup it is created with sensible defaults. Unknown
//! keys are silently ignored; missing keys are filled with defaults and the
//! file is rewritten.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

use crate::logger::glog;

/// The single directory everything this program creates lives in, one level
/// below the directory it was launched from.
///
/// **One folder, not a scatter.** Every file used to be written straight into
/// the working directory, which for a desktop launch is wherever the icon
/// happens to be: an operator running the AppImage from their Desktop got
/// `egateway.conf`, a log, an SSH host key and a `transfer/` tree dropped among
/// their own files. Everything now goes here instead, so a launch adds exactly
/// one entry to the directory it was started from.
///
/// **The working directory, not the binary's.** They are the same thing when
/// the binary is run from its own folder, and very different for an AppImage:
/// there the executable lives at `/tmp/.mount_XXXXXX/usr/bin/ethernetgateway`,
/// which is read-only and a different path on every launch, so nothing can be
/// written beside it.
///
/// **And not `ethernetgateway`, which cannot work.** The obvious name collides
/// with the binary itself whenever the two share a directory -- `target/release`
/// holds a *file* of that name, so `create_dir_all` fails with `File exists`.
/// A case variant is no escape either, since macOS and Windows filesystems are
/// case-insensitive and would collide just the same.
pub const DATA_DIR: &str = "ethernetgateway-data";

/// Create [`DATA_DIR`] if it is missing.
///
/// Called once at startup **before the config is read**, because the config
/// lives inside it and `write_config_file` stages a temp file in the same
/// directory.  Creating an existing directory is `Ok`, so this is safe on
/// every launch.
pub fn ensure_data_dir() -> std::io::Result<()> {
    std::fs::create_dir_all(DATA_DIR)
}

/// Create the directory a file is about to be written into.
///
/// **The parent of the path, not [`DATA_DIR`].** Four writers used to call
/// `ensure_data_dir` and then write to a `path` argument, which is only the
/// same directory by coincidence: under `cfg(test)` the config path is
/// redirected to the temp directory, so the guard created a folder it never
/// used -- the config tests alone left an `ethernetgateway-data` behind in
/// whatever directory `cargo test` ran from -- and an operator-set absolute
/// `log_file` would be the same mistake in production. Deriving the directory
/// from the path makes the guard true by construction rather than by
/// coincidence. (The full suite still creates one, for a real reason: the SSH
/// key and CP/M-layout tests write to the actual default paths.)
///
/// Best-effort and idempotent: the write that follows reports its own failure,
/// and a path with no parent (a bare filename) needs no directory at all.
pub(crate) fn ensure_parent_dir(path: impl AsRef<std::path::Path>) {
    if let Some(parent) = path.as_ref().parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
}

/// [`DATA_DIR`] as an absolute path, for the one startup line that says which
/// one is live.
///
/// **A relative name cannot answer "which data directory?", and that question
/// is now askable.** The directory is resolved against the *launch* directory,
/// and a desktop launch does not define one: the desktop-entry spec leaves the
/// working directory unspecified when `Path=` is absent, so the same AppImage
/// double-clicked from a file manager and started from an application menu can
/// land on two different trees -- two configs, two host keys, two transfer
/// directories, and two locks that know nothing about each other (`bindwatch`'s
/// surviving "a copy launched from a DIFFERENT directory" case, reached by
/// accident). Every message names the path relatively, so nothing on screen or
/// in the log could tell the two apart. This is what makes them tellable.
///
/// Falls back to the relative name if the directory cannot be canonicalised,
/// which is better than saying nothing and cannot itself fail.
pub fn data_dir_display() -> String {
    match std::fs::canonicalize(DATA_DIR) {
        Ok(p) => strip_verbatim_prefix(&p.display().to_string()),
        Err(_) => DATA_DIR.to_string(),
    }
}

/// Drop Windows' `\\?\` verbatim prefix from a canonicalised path.
///
/// **`canonicalize` on Windows returns a path no operator recognises.** It
/// yields `\\?\C:\Users\...`, which is correct, accepted by the API and
/// wrong for a message -- and this particular message is the one the manual now
/// tells people to read when they want to know which data directory a copy is
/// using. A path they do not recognise cannot answer that question.
///
/// Pure and unconditional, so it is testable from any platform: the prefix
/// cannot occur in a Unix path, so stripping it there is a no-op rather than a
/// `cfg`.  A UNC path (`\\?\UNC\server\share`) becomes `UNC\server\share`
/// under a naive strip, so that form keeps its prefix -- a wrong path is worse
/// than an ugly one.
fn strip_verbatim_prefix(path: &str) -> String {
    match path.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC\\") => rest.to_string(),
        _ => path.to_string(),
    }
}

/// Name of the configuration file, inside [`DATA_DIR`].
///
/// The folder is part of the constant rather than joined at each use, so the
/// sixteen places that open it *and print it* are correct together: a message
/// telling an operator to edit `egateway.conf` has to name the path where they
/// will actually find it.  A forward slash is used deliberately -- Windows
/// accepts it throughout `std::fs`, and one literal beats a `cfg` for a string
/// that is also displayed.
pub const CONFIG_FILE: &str = "ethernetgateway-data/egateway.conf";

/// Path to the configuration file actually read/written at runtime.
///
/// Production always uses [`CONFIG_FILE`] in the working directory.  Under
/// `cfg(test)` it redirects to a **process-unique** file in the temp
/// directory, so the parallel test binary never reads or writes the
/// developer's real `egateway.conf`.  That shared working-dir file (plus the
/// global `CONFIG` singleton) was the one piece of cross-test mutable state
/// that let a config-mutating test (e.g. the relay onward-dial tests) leak
/// into another test's `get_config()` read, and let one `cargo test`
/// invocation contaminate the next through the file left behind.  The
/// redirect is compile-time gated, so the release binary is byte-for-byte
/// unchanged; only test builds see the temp path.
#[cfg(not(test))]
fn config_file_path() -> String {
    CONFIG_FILE.to_string()
}

#[cfg(test)]
fn config_file_path() -> String {
    use std::sync::OnceLock;
    static TEST_CONFIG_PATH: OnceLock<String> = OnceLock::new();
    TEST_CONFIG_PATH
        .get_or_init(|| {
            std::env::temp_dir()
                .join(format!("egateway_test_{}.conf", std::process::id()))
                .to_string_lossy()
                .into_owned()
        })
        .clone()
}

/// While this lives the config file cannot be written: a folder is in its
/// place.  For a test holding [`CONFIG_TEST_LOCK`].
#[cfg(test)]
pub(crate) struct BlockedConfigFile;

#[cfg(test)]
impl BlockedConfigFile {
    pub(crate) fn new() -> Self {
        let path = config_file_path();
        let _ = std::fs::remove_file(&path);
        std::fs::create_dir_all(Path::new(&path).join("x")).unwrap();
        BlockedConfigFile
    }
}

#[cfg(test)]
impl Drop for BlockedConfigFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(config_file_path());
    }
}

/// Test-only lock serialising every test that depends on the process-wide
/// `Config`, whichever module the test lives in.
///
/// It lives here rather than in one module's test submodule because the state
/// it guards is global: `kermit`'s tests repoint `transfer_dir`, and any test
/// elsewhere that *reads* it — directly or through a function that calls
/// `get_config()` internally — races them and fails intermittently. That is
/// exactly the mechanism behind the `test_server_g_dir_returns_listing` flake,
/// so a second copy of the lock per module would just reintroduce it across
/// module boundaries.
///
/// `tokio::sync::Mutex` so the guard can cross await points on a
/// multi-threaded runtime, which `std::sync::Mutex` cannot.
#[cfg(test)]
pub(crate) static CONFIG_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

// ─── Defaults ──────────────────────────────────────────────
const DEFAULT_TELNET_ENABLED: bool = true;
pub(crate) const DEFAULT_TELNET_PORT: u16 = 2323;
/// Default for the outgoing Telnet Gateway's cooperative negotiation.
/// Off by default so dialing raw-TCP-on-port-23 services (legacy MUDs,
/// hand-rolled BBS software) still works — those services don't speak
/// telnet and would see our IAC offers as garbage.  Enable when the
/// destinations you dial are genuine telnet servers.
const DEFAULT_TELNET_GATEWAY_NEGOTIATE: bool = false;
/// Default for the outgoing Telnet Gateway's protocol-layer override.
/// Off by default (smart mode) so the gateway parses telnet IAC in both
/// directions.  When true, the gateway treats the remote as a raw TCP
/// byte stream — no IAC escape on outbound, no IAC parse on inbound —
/// which is the last-resort escape hatch for destinations that clearly
/// aren't telnet at all.
const DEFAULT_TELNET_GATEWAY_RAW: bool = false;
/// Default for sending a raw caller's CR (SSH, serial, or telnet with BINARY
/// agreed) as CR NUL through the
/// Telnet Gateway when the remote has not agreed BINARY.  Off: a remote that
/// negotiates but does not take the NUL off would get it in every upload, so
/// it is for a strict server that needs the NVT rule kept.
const DEFAULT_TELNET_GATEWAY_CR_NUL: bool = false;
/// Byte-level trace of the SSH/Telnet gateway proxy loops, for diagnosing
/// input corruption and terminal-translation issues.  Off by default — it
/// is verbose, per-byte output meant for troubleshooting.  Read fresh by
/// each gateway session, so toggling it takes effect on the next session
/// without restarting the program.
const DEFAULT_GATEWAY_DEBUG: bool = false;
/// Whether the gateways translate for a Commodore on the way to the remote.
///
/// `true` (the default, and what every release before this did) means the
/// gateway does the work: a host's ANSI colour becomes PETSCII, the client's
/// cursor keys and back-arrow become ANSI, letters are case-swapped, and the
/// C64's erase byte is folded to ASCII DEL so a unix line editor works.
///
/// `false` says **the far end is Commodore-aware**, so the gateway gets out of
/// the way and passes the session through untouched.  A board that does its own
/// terminal detection -- telnetbible.com, and this gateway itself -- then sees
/// the C64's real `0x14`, recognises it, and serves native PETSCII with its own
/// 40-column layout, which is better than any translation of ours because it
/// knows its own content.  Translating on top of that would be the same text
/// case-swapped twice.
///
/// It is the same decision as `serial_*_petscii_translate`, with the same name
/// and the same polarity, one link further out: that key describes the far end
/// of the **modem wire**, this one the far end of the connection a *gateway*
/// opens.  The distinction matters because `ATDT` can only reach a board
/// directly -- an SSH board can be reached no other way than through the menu,
/// so without this there is no setting for it at all.
const DEFAULT_GATEWAY_PETSCII_TRANSLATE: bool = true;

/// The hover text for `gateway_petscii_translate`, shared by the web page and
/// the desktop editor.
///
/// **Worded for neither control shape in particular**: it hangs off a checkbox
/// (the server-wide key) and off a three-choice dropdown (the per-port one),
/// so it names the behaviours -- "Translate", "Pass through" -- rather than a
/// tick state. It said "Ticked / Unticked" first, which read as nonsense on
/// the dropdown the moment the setting became per port.
///
/// One string, because the two surfaces describing one setting in two hand-
/// written paragraphs is how they come to disagree -- the half a human
/// maintains beside a code-rendered list is the half that rots, and this repo
/// has caught that four times.  The telnet screen shows a shortened form: it
/// has no hover and 40 columns.
pub const GATEWAY_PETSCII_TRANSLATE_HINT: &str = "\
PETSCII terminals only, and about a gateway's onward connection -- not the \
wire a port is on, which AT+PETSCII governs. Translate (the default): the \
gateway converts a remote's ANSI colour and clear-screen to PETSCII, turns \
the cursor keys and the back-arrow into ANSI on the way out, case-swaps \
letters, and sends ASCII DEL as the erase key so a unix line editor works -- \
right for an ordinary ASCII board. Pass through: the far end does its own \
terminal detection, so it is sent the C64's real 0x14, recognises the \
Commodore and serves native PETSCII in its own 40-column layout; translating \
on top of that would case-swap text the board already swapped. Wrong for a \
board that cannot detect a Commodore, which then gives you no backspace. The \
same choice as AT+PETSCII on a dialled connection, and the only place to make \
it for a board reachable solely over SSH.";
/// Operator override for the terminal geometry a gateway session reports to
/// the remote host (SSH PTY request / Telnet NAWS).  `0` means "auto": use
/// the size the local client negotiated via NAWS, and fall back to the
/// per-terminal-type default when it negotiated none.
///
/// This exists because terminal *type* does not determine terminal *width*.
/// A C64 running CCGMS in ASCII mode reports its backspace as `0x08`, so we
/// detect ANSI and would otherwise claim 80 columns for a physically
/// 40-column screen; CCGMS's soft 80-column mode is the mirror case in
/// PETSCII.  Retro clients reach us through WiFi modems and tcpser, which
/// never send NAWS on the C64's behalf, so nothing but the operator can
/// tell us the truth.  Getting it wrong misplaces every readline redraw and
/// backspace past the real margin.  `0` is load-bearing — it is the only way
/// to ask for auto, so neither value may be floored to 1.
const DEFAULT_GATEWAY_TERM_WIDTH: u16 = 0;
/// Rows counterpart of `DEFAULT_GATEWAY_TERM_WIDTH`.  `0` = auto.
const DEFAULT_GATEWAY_TERM_HEIGHT: u16 = 0;
const DEFAULT_ENABLE_CONSOLE: bool = true;
/// Whether the desktop GUI's first-run setup wizard has already been shown.
///
/// **False in `Config::default()`** — the default config is exactly what a
/// genuinely fresh install gets (no config file on disk), and that install is
/// the one that should see the wizard.
///
/// An *existing* config file that lacks the key resolves to **true** instead
/// (see the reader), because a file on disk means the gateway has been
/// configured before: an operator upgrading into this version must not be
/// dropped into a wizard that could rewrite settings they already chose.  The
/// two directions are deliberately different, and
/// `test_missing_wizard_key_in_existing_file_reads_completed` pins it.
const DEFAULT_SETUP_WIZARD_COMPLETED: bool = false;
/// Unix time the telnet welcome page was first shown; `0` = never yet.
///
/// **Deliberately NOT asymmetric, unlike [`DEFAULT_SETUP_WIZARD_COMPLETED`].**
/// That key reads `true` when missing from an existing file, because dropping
/// an upgrading operator into a modal wizard that owns the window and rewrites
/// their config is a real harm.  This page costs one keypress and explains a
/// thing worth knowing, so an upgrade showing it for a week is a feature
/// announcement rather than a regression -- and the machine cannot tell a
/// fresh install from an upgrade without that trick, so not using it means a
/// missing key simply starts the clock.
const DEFAULT_WELCOME_FIRST_SHOWN: u64 = 0;
/// The longest idle timeout: ten years, far past any use and far inside what a
/// clock can add.
const IDLE_TIMEOUT_SECS_MAX: u64 = 10 * 365 * 24 * 3600;
const DEFAULT_SECURITY_ENABLED: bool = false;
/// When `security_enabled` is false, the telnet listener restricts
/// inbound connections to RFC 1918 / loopback / link-local / ULA
/// addresses (and refuses the router, when
/// `disable_gateway_connections` is on).  This
/// flag, when true, disables that allowlist entirely and accepts
/// every connection regardless of source.  Off by default because
/// the allowlist is the only thing standing between a public IP
/// and an unauthenticated telnet session.
const DEFAULT_DISABLE_IP_SAFETY: bool = false;
const DEFAULT_USERNAME: &str = "admin";
/// The default password, exposed crate-wide so callers (e.g. main.rs's
/// insecure-default warning) test against this constant rather than a
/// duplicated string literal that could silently drift from the real default.
pub(crate) const DEFAULT_PASSWORD: &str = "changeme";
/// Default transfer directory, inside [`DATA_DIR`].
///
/// The **default** moves; a value the operator sets is used exactly as
/// written, relative to the working directory as before.  That is the whole
/// reason this is a default rather than a resolution rule: `transfer_dir =
/// /mnt/bbsfiles` must not be relocated, and a rule that rewrote relative
/// values would have to be idempotent or it would prefix its own output on
/// the next load.
const DEFAULT_TRANSFER_DIR: &str = "ethernetgateway-data/transfer";
/// Place `EGT8080.COM` and `EGT80.COM` when they are missing.
///
/// **On, because the file being there is the point.** They are our own CP/M
/// terminal in period assembly, compiled into the binary, and they go two
/// places: CP/M drive A:, where the emulator runs one, and loose in the
/// transfer directory, where the file-transfer menus can send one to real
/// hardware without starting the emulator at all.  On a fresh install nothing
/// else puts them there.
///
/// **This is a placement switch, not a delete switch.** Turning it off stops
/// the gateway *writing* a missing file; it never removes one already there,
/// and it cannot: the copy on A: holds the operator's own settings inside its
/// `.COM`.  It exists for the operator who keeps their own build, or their own
/// `EGT80.COM` from before 0.9.2, and would rather a deleted file stayed
/// deleted than quietly reappear on the next restart.
///
/// Leaving it on costs four `exists()` checks per start-up and nothing else --
/// a file already in place is never rewritten, whatever this says.
const DEFAULT_PLACE_BUNDLED_TERMINALS: bool = true;
/// GUI display scale.  `"auto"` (or empty) lets egui use the monitor's own
/// scale factor; a number (e.g. `1.0`, `1.25`) pins the pixels-per-point
/// absolutely so the console renders the same size on any display.
const DEFAULT_GUI_ZOOM: &str = "auto";
/// Clamp range for a numeric `gui_zoom`, matching egui's practical limits.
const GUI_ZOOM_MIN: f32 = 0.5;
const GUI_ZOOM_MAX: f32 = 3.0;
const DEFAULT_MAX_SESSIONS: usize = 50;
/// Write the log to a file as well as stderr.  On by default: a gateway is
/// usually left running unattended, and the in-memory rings only hold the last
/// 2000 lines.
const DEFAULT_LOG_TO_FILE: bool = true;
/// Active log file, inside [`DATA_DIR`] alongside `egateway.conf`.  Rotations
/// land beside it.  An operator-set path is honoured as written, exactly as
/// with `transfer_dir`.
const DEFAULT_LOG_FILE: &str = "ethernetgateway-data/ethernetgateway.log";
/// Rotate once the active log reaches this size, in KB.
const DEFAULT_LOG_MAX_SIZE_KB: u64 = 1024;
/// Rotated generations to keep; older ones are deleted.  With the defaults the
/// log can never occupy more than 1024 KB x (5 + 1) = 6 MB total.
const DEFAULT_LOG_MAX_FILES: u32 = 5;
/// Ceiling on `log_max_files`, clamped to by the loader, `apply_config_key` and
/// the desktop editor alike (the `MAX_CPM_EMU_MAX_MINSTR` rule: a huge number
/// lands on the cap, not on the default).  Rotation walks every generation up to
/// this number under the log's lock, so an unbounded `u32` -- four billion
/// `exists()` checks per rotation -- stalled every task that logs.
pub const MAX_LOG_MAX_FILES: u32 = 99;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 900; // 15 minutes
/// How many connections one IP may open to telnet/SSH inside
/// [`DEFAULT_CONN_RATE_WINDOW_SECS`] before the rest are refused.  `0`
/// disables the check.
///
/// 20 a minute is far above any human or retro client -- a C64 user connects
/// once and stays -- and far below a credential scanner, which the measured
/// attack shows opening one connection *per guess*: 71, 48 and 43 connections
/// from three IPs inside two hours (2026-09-13).
const DEFAULT_CONN_RATE_MAX: u32 = 20;
/// The window [`DEFAULT_CONN_RATE_MAX`] is counted over.
const DEFAULT_CONN_RATE_WINDOW_SECS: u64 = 60;
const DEFAULT_GROQ_API_KEY: &str = "";
const DEFAULT_BROWSER_HOMEPAGE: &str = "http://telnetbible.com";
const DEFAULT_WEATHER_LOCATION: &str = "";
// Weather units: "auto" infers from the geocoded country (US -> Fahrenheit/mph,
// everywhere else -> Celsius/km/h); "us" and "metric" force it.
const DEFAULT_WEATHER_UNITS: &str = "auto";
const DEFAULT_VERBOSE: bool = false;
const DEFAULT_SERIAL_ENABLED: bool = false;
/// Default serial console mode.  `"modem"` runs the Hayes AT emulator on the
/// configured port; `"console"` keeps the port idle until a telnet/SSH user
/// chooses Serial Gateway, which bridges their session to the port; `"kermit"`
/// runs a persistent Kermit server directly on the wire (as if the modem had
/// been dialed with `ATDT KERMIT`, but always-on and with no AT layer).
const DEFAULT_SERIAL_MODE: &str = "modem";
const DEFAULT_SERIAL_PORT: &str = "";
const DEFAULT_SERIAL_BAUD: u32 = 9600;
const DEFAULT_SERIAL_DATABITS: u8 = 8;
const DEFAULT_SERIAL_PARITY: &str = "none";
const DEFAULT_SERIAL_STOPBITS: u8 = 1;
const DEFAULT_SERIAL_FLOWCONTROL: &str = "none";
const DEFAULT_XMODEM_NEGOTIATION_TIMEOUT: u64 = 45;
const DEFAULT_XMODEM_BLOCK_TIMEOUT: u64 = 20;
const DEFAULT_XMODEM_MAX_RETRIES: usize = 10;
/// How long the XMODEM/YMODEM receiver waits between successive
/// `C` / NAK pokes during the initial handshake.  Christensen's original
/// XMODEM.DOC and Forsberg's reference implementations use ~10 s; 7 s is
/// a compromise that starts quickly when the sender misses a poke but
/// avoids stockpiling extras in a slow-starting sender's input buffer.
const DEFAULT_XMODEM_NEGOTIATION_RETRY_INTERVAL: u64 = 7;
/// ZMODEM negotiation timeout: how long the sender/receiver keeps
/// retrying ZRQINIT / ZRINIT before giving up.  Analogous to the
/// XMODEM negotiation timeout but for ZMODEM's handshake frames.
const DEFAULT_ZMODEM_NEGOTIATION_TIMEOUT: u64 = 45;
/// ZMODEM per-frame read timeout in seconds.  Applied once a transfer
/// has started — bounds how long we wait for the next header after
/// sending a response frame.
const DEFAULT_ZMODEM_FRAME_TIMEOUT: u64 = 30;
/// ZMODEM max retries for ZRQINIT, ZRPOS, and ZDATA frames.
const DEFAULT_ZMODEM_MAX_RETRIES: u32 = 10;
/// Seconds between successive ZRINIT / ZRQINIT re-sends during the
/// ZMODEM negotiation handshake.  Analogous to the XMODEM family's
/// C-retry interval: long enough that a slow-starting peer doesn't
/// stockpile extras, short enough that a dropped poke doesn't stall
/// the session for long.  The per-session budget is still bounded by
/// `zmodem_negotiation_timeout`.
const DEFAULT_ZMODEM_NEGOTIATION_RETRY_INTERVAL: u64 = 5;
/// Kermit negotiation timeout: how long the sender/receiver keeps
/// retrying the Send-Init handshake before giving up.
const DEFAULT_KERMIT_NEGOTIATION_TIMEOUT: u64 = 300;
/// Kermit per-packet read timeout in seconds — bounds how long we
/// wait for the next response after sending a packet.
const DEFAULT_KERMIT_PACKET_TIMEOUT: u64 = 10;
/// Kermit server-mode idle timeout: how long `kermit_server` waits
/// between commands from the peer before declaring the session
/// stalled, sending an "idle timeout" E-packet, and disconnecting.
/// Defaults to the negotiation-timeout default (300 s) since the two
/// were historically the same value before they were split.  A value
/// of `0` disables the idle deadline — the server will wait
/// indefinitely for the peer's next command.
const DEFAULT_KERMIT_IDLE_TIMEOUT: u64 = DEFAULT_KERMIT_NEGOTIATION_TIMEOUT;
/// Kermit max retries per packet (NAK / timeout retransmits).
const DEFAULT_KERMIT_MAX_RETRIES: u32 = 5;
/// Kermit advertised max packet length (10..=9024).  4096 strikes a
/// balance between throughput and re-transmit cost on a flaky line.
const DEFAULT_KERMIT_MAX_PACKET_LENGTH: u16 = 4096;
/// Kermit sliding-window size (1..=31).  1 is stop-and-wait; 4 is a
/// conservative streaming-friendly default.
const DEFAULT_KERMIT_WINDOW_SIZE: u8 = 4;
/// Kermit block-check type advertised: 1 = 6-bit checksum, 2 = 12-bit
/// checksum, 3 = CRC-16/KERMIT.  Default 3 (strongest).
const DEFAULT_KERMIT_BLOCK_CHECK_TYPE: u8 = 3;
const DEFAULT_KERMIT_LONG_PACKETS: bool = true;
const DEFAULT_KERMIT_SLIDING_WINDOWS: bool = true;
/// Streaming Kermit: peer skips ACKing each packet on reliable links
/// (TCP/SSH).  Default true; turn off only if your remote side bridges
/// into an unreliable serial line.
const DEFAULT_KERMIT_STREAMING: bool = true;
const DEFAULT_KERMIT_ATTRIBUTE_PACKETS: bool = true;
const DEFAULT_KERMIT_REPEAT_COMPRESSION: bool = true;
/// Kermit 8th-bit quoting policy: "auto" (only when peer asks),
/// "on" (ask for it; used if the peer agrees), "off" (never).
const DEFAULT_KERMIT_8BIT_QUOTE: &str = "auto";
/// Resume a partly sent file, in either direction, when the sender asks for it
/// (`+R` in its A packet; C-Kermit's `RESEND`).  Default false: opt-in,
/// because the part already on disk is trusted, not compared, and a different
/// file of the same name would be joined to the new one.
const DEFAULT_KERMIT_RESUME_PARTIAL: bool = false;
/// Maximum age (hours) of a partial file we'll resume.  Older
/// partials are treated as stale rot rather than legitimate
/// resumable transfers.  168 = one week.
const DEFAULT_KERMIT_RESUME_MAX_AGE_HOURS: u32 = 168;
/// Locking-shift mode (Frank da Cruz spec §3.4.5): when both peers
/// advertise CAPAS_LOCKING_SHIFT, the encoder uses SO/SI region
/// markers instead of QBIN's per-byte 8th-bit prefix.  Off by
/// default — no modern Kermit peer (C-Kermit, G-Kermit, Kermit-95,
/// E-Kermit) negotiates it; flip it on if you're talking to a
/// strict-spec implementation that does.
const DEFAULT_KERMIT_LOCKING_SHIFTS: bool = false;
/// Wait for the receiver's initiating NAK before sending our Send-Init on
/// a Kermit *download* (gateway = sender).  A real Kermit receiver pokes
/// the sender with periodic NAKs once it enters receive mode; waiting for
/// that first NAK keeps our Send-Init from landing on the terminal as
/// on-screen garbage before the user's client is ready.  On by default;
/// an interactive download waits about 10 seconds, a server-mode GET 1.5.
/// Sends anyway after that, so peers that don't NAK still work.
const DEFAULT_KERMIT_WAIT_FOR_RECEIVER: bool = true;
/// Allow `ATDT KERMIT` (or `ATDT kermit-server`) from the serial modem
/// emulator to drop directly into Kermit server mode without going
/// through the telnet menu's auth gate.  Off by default because it
/// bypasses any `security_enabled` username/password the operator has
/// configured.  Enable only when the serial line itself is trusted
/// (private cable, isolated lab); for any auth-required deployment
/// keep this off and have callers go through the regular telnet
/// menu (F → K) instead.
const DEFAULT_ALLOW_ATDT_KERMIT: bool = false;
/// Peer-dial: let a modem-mode serial port dial another port directly
/// (`ATD <Port>@<IP>`, or select a modem port in the Serial Gateway
/// menu) and bridge to the device on it, instead of always landing on
/// the gateway menu.  A dialed modem port rings and answers per its own
/// AT rules (S0 auto-answer / manual `ATA`); a console port connects
/// directly.  Off by default: it lets any modem caller ring/connect to
/// any addressable port, so it is opt-in even under the trusted-LAN
/// threat model.  See `GatewayPeerDialPlan.md`.
///
/// It gates *dialing*, not *being registered*.  A slave announces its ports
/// (and its CP/M endpoint) to its own master regardless of this flag — that
/// pairing is already explicit, mutual and authenticated, and a slave its
/// master could never reach would defeat the purpose of slave mode.  What stays
/// gated is this gateway dialing an arbitrary peer, and a master accepting a
/// *third party's* crossbar dial into a slave (`relay::run_master_relay_peer`).
const DEFAULT_ALLOW_PEER_DIAL: bool = false;
/// Let a **slave's** Kermit-server-mode port be served by *this* master's
/// Kermit server over the relay, so the device on the slave's wire lists,
/// uploads to and downloads from the master's transfer directory.
///
/// Off by default.  Kermit's server mode has no authentication of its own —
/// the same reason `allow_atdt_kermit` and the standalone listener are opt-in —
/// so this hands a remote wire unauthenticated read and write access to the
/// transfer directory.  It is the best-placed of those three paths (the peer is
/// a slave that authenticated to this master over SSH, and
/// `master_accept_relays` is already required), but it is still the operator's
/// decision.  Master-side only; a slave with it set is unaffected.
const DEFAULT_ALLOW_RELAY_KERMIT: bool = false;
/// Standalone Kermit-server TCP listener.  When `true`, the gateway
/// binds `kermit_server_port` and drops every connection straight into
/// Kermit server mode — no telnet menu, no auth gate, no private-IP
/// allowlist.  Off by default because, like `allow_atdt_kermit`, it
/// bypasses every security check the gateway has; the operator opts in
/// after seeing the GUI / telnet-menu confirmation popup that explains
/// the risk.  Default port 2424 is unassigned by IANA and high enough
/// to avoid the `<1024 needs root` trap, while still being mnemonic
/// (24 ≈ "kermit").
const DEFAULT_KERMIT_SERVER_ENABLED: bool = false;
pub(crate) const DEFAULT_KERMIT_SERVER_PORT: u16 = 2424;
/// FTP server listener.  Off by default, like SSH and the web server.  Unlike
/// the Kermit listener it keeps every security check: with `security_enabled`
/// it asks for the gateway's username and password (with the shared lockout);
/// without it, logins are anonymous and the private-IP allowlist applies, as on
/// telnet.  It serves `transfer_dir` -- or, on a slave, the master's.  See
/// `src/ftp/`.
const DEFAULT_FTP_ENABLED: bool = false;
/// 2121: the conventional unprivileged stand-in for FTP's 21 (no root needed),
/// and what most FTP clients' documentation uses for a non-standard port.
pub(crate) const DEFAULT_FTP_PORT: u16 = 2121;
/// Ports a passive (PASV/EPSV) data connection may use, as `low-high`; empty
/// lets the OS choose.  A firewall or NAT can only be opened for a known
/// range, which is why it exists.
const DEFAULT_FTP_PASSIVE_PORTS: &str = "";
/// Offer the Add-Ons (`ethernetgateway-data/AddOns/`) to callers.  On by
/// default: an add-on only exists because the operator put it there, and with
/// none installed the Second Menu has no `A` row anyway.  See `src/addons.rs`.
pub(crate) const DEFAULT_ADDONS_ENABLED: bool = true;
/// The X display a GUI add-on opens on when the gateway has no graphical
/// session of its own (Linux only; a headless Pi started from a service or
/// over SSH).  Empty: such a gateway refuses GUI add-ons with a clear line.
pub(crate) const DEFAULT_ADDON_DISPLAY: &str = "";
/// Add-ons (folder names, comma separated) the operator has switched off:
/// installed, but not offered.  Empty: every installed add-on is offered.
pub(crate) const DEFAULT_ADDONS_DISABLED: &str = "";
/// Punter (C1) total block size in bytes (8..=255).  255 is the native C1
/// maximum and the right choice for virtually every connection; lowering it
/// (40 is the recommended floor) cuts the resend cost on a noisy line at the
/// expense of per-block handshake overhead.  The 7-byte header is included in
/// this figure, so 255 yields a 248-byte payload.
const DEFAULT_PUNTER_BLOCK_SIZE: u16 = 255;
/// Punter negotiation timeout: how long the receiver/sender waits for the
/// peer's first handshake code before giving up — long enough to start the
/// transfer on the C64 terminal.
const DEFAULT_PUNTER_NEGOTIATION_TIMEOUT: u64 = 45;
/// Punter per-block read timeout in seconds — bounds how long we wait for a
/// handshake code or block body once a transfer is under way.
const DEFAULT_PUNTER_BLOCK_TIMEOUT: u64 = 20;
/// Punter max retries for a handshake code / block (resend GOO·BAD·ACK·S/B).
const DEFAULT_PUNTER_MAX_RETRIES: u32 = 10;
/// Punter consecutive bad/corrupt-block resend rounds tolerated before the
/// gateway gives up on a transfer.  Kept separate from (and higher than)
/// `max_retries` because a real C64 peer (CCGMS/Novaterm) places no outer cap
/// on resend rounds — it keeps re-requesting a block until the data arrives
/// clean or the user aborts on the keyboard.  C1 has no in-band abort, so if
/// the gateway quits first it leaves the C64 spinning; a generous cap lets a
/// noisy-but-working line recover instead of stranding the peer, while still
/// bounding a hopeless systematic mismatch.  30 ≈ the C64's per-stage codecyc.
const DEFAULT_PUNTER_MAX_BAD_ROUNDS: u32 = 30;
/// Drop the connection (carrier) when a Punter transfer gives up, rather than
/// returning to the menu.  C1 has no in-band abort, so a give-up otherwise
/// leaves the C64 spinning in its own retry loop until its (long) internal
/// timeout; closing the connection makes the modem bridge signal loss-of-
/// carrier so the C64 exits its transfer at once.  Off by default — it tears
/// down the whole session, a heavy hammer best reserved for callers who
/// actually hit the strand.
const DEFAULT_PUNTER_HANGUP_ON_FAILURE: bool = false;
/// Seconds between successive handshake-code re-sends during the Punter
/// negotiation phase.  Analogous to the XMODEM/ZMODEM retry intervals.
const DEFAULT_PUNTER_NEGOTIATION_RETRY_INTERVAL: u64 = 5;
/// Configuration web server.  Off by default.  Port 8080 is the
/// canonical "alternate HTTP" port — high enough to avoid the
/// `<1024 needs root` trap and unlikely to collide with system
/// services.  Uses the same `security_enabled` credentials for HTTP Basic
/// auth as the telnet listener, and the same `disable_ip_safety` escape
/// hatch — but, unlike telnet, applies the private-IP allowlist regardless of
/// whether login is required (M-9; the page renders secrets).
const DEFAULT_WEB_ENABLED: bool = false;
pub(crate) const DEFAULT_WEB_PORT: u16 = 8080;
/// CP/M emulator — a real CP/M 2.2 Z80 environment reachable from
/// the main menu.  **On by default.**
///
/// It was default-off while it was being built out, on the same cautious
/// footing as every other feature.  It is on now because the balance changed:
/// the emulator is bounded on three axes (every file call jailed under
/// `transfer_dir/CPM`, a runaway stopped by `cpm_emu_max_minstr`, a double-`ESC`
/// always returning to `A>`), it services BDOS/BIOS only and has no path to a
/// host command, and it now ships with a terminal of its own (EGT8080) that lands
/// on drive A: by itself — so the feature is useful the moment someone opens it
/// rather than something they have to discover and enable.
///
/// What it does still run is arbitrary *guest* code, which is why the gate
/// remains: an operator who does not want that sets `cpm_emu_enabled = false`.
/// The guest's way off the machine is the virtual modem, and that is now on by
/// default too (see [`crate::cpm::uart::DEFAULT_UART`]) — so a fresh install can
/// dial out from guest code.  `cpm_emu_uart = off` closes that door while
/// leaving the emulator itself usable.
const DEFAULT_CPM_EMU_ENABLED: bool = true;
/// Can the web UI's disk-screen page type at a booted guest?
///
/// **On**, and the reasoning is Ricky's (2026-08-09): the web UI already edits
/// every setting and shows the API key, so anyone who can
/// reach it can do far more than type at a CP/M prompt, and an operator who
/// exposes it to a public network has already been told what that means.  The
/// key exists because typing is a *different* thing from watching and deserves
/// its own switch — a gateway that is deliberately read-only for onlookers is a
/// reasonable thing to want, and without a key the only way to get it would be
/// to turn the web server off.
///
/// What it does not open: this is the booted-disk path only, it goes through
/// the same key translation the terminal's own bytes do, and the `ESC ESC`
/// exit gesture is deliberately not honoured from a browser — ending a session
/// somebody else is sitting at is not a keystroke.
const DEFAULT_CPM_SCREEN_INPUT: bool = true;

/// Give a booted machine the Cromemco D+7A joystick board.
///
/// Off by default: claiming ports `18h`-`1Ch` is a real change to the machine,
/// and an operator is entitled to a booted guest that is byte for byte what it
/// was unless they asked -- the same courtesy `cpm_printer_port` gets.  Those
/// ports are not free everywhere, either: on z80pack they are the clock and
/// timers, so a z80pack machine never gets the board whatever this says (see
/// `BootMachine::set_joystick`).  The cost of off is known and stated: an
/// unclaimed port reads `0xFF`, which on an analogue axis is a stick pinned
/// hard over, so SPACEWAR and its neighbours want this turned on.
///
/// The keyboard for it is the browser's, on the Dazzler/VDM screen page, so
/// this key does nothing whatever if the web server is off.  That page's own
/// *Joystick* switch starts **on** when this is on: the operator has already
/// answered the question here, and a second switch defaulting the other way
/// reads as the setting not having taken.
const DEFAULT_CPM_JOYSTICK: bool = false;

/// How fast a booted guest is allowed to run — see [`crate::cpm::speed`].
///
/// **`auto`, meaning the speed the chosen processor actually ran at**, and this
/// is a change of behaviour rather than a new option with an old default. Every
/// version before this ran a booted guest flat out: an effective **141 MHz**
/// stepped in a tight loop, and **16.65 MHz measured while actually playing
/// SPACEWAR over telnet** — about eight times an Altair 8800, which is what an
/// operator meets and is still unplayable. A compile enjoys that speed; anything
/// that keeps time by counting does not.
///
/// The judgement is which surprise is worse. Unlimited by default means the
/// real-time software on these disks is unusable until an operator finds a
/// setting they have no reason to look for — and cannot easily guess is the
/// cause, since "too fast" does not look like a configuration problem. Period
/// speed by default means a machine behaves like the machine it says it is, and
/// an operator who wants their disk work to fly can say `unlimited` and get
/// exactly what they had before.
const DEFAULT_CPM_BOOT_SPEED: &str = crate::cpm::speed::DEFAULT;

/// Booting writes to its images unless the operator says otherwise.
///
/// **On, because a disk that cannot be written is not the machine the software
/// expects.**  A vintage operating system saves files, formats disks and
/// updates its own directory; boot one read-only and every `SAVE` appears to
/// work and is gone at the next boot.  That is a worse failure than losing a
/// disk, because it is silent — the guest is told the write succeeded, since
/// the alternative is to fail writes at a guest that has no idea what to do
/// about it.
///
/// This was `false` up to 0.9.2, on the argument that a booted guest has no
/// guard left that understands its requests.  That argument is still true and
/// is why this is a key at all; what changed is the judgement of which failure
/// an operator would rather have.  The disks most people run here come from
/// public collections and can be had again, so a scrambled one costs a
/// download rather than the work on it.
///
/// **Recovery is not automatic, and every surface that offers this says so.**
/// [`crate::cpm::fetch::missing`] never overwrites a file already in the
/// images folder — that file is the operator's, possibly their own disk under
/// a catalogue name — so re-fetching a disk the guest scrambled means deleting
/// it first.
const DEFAULT_CPM_BOOT_WRITABLE: bool = true;
/// Refuse connections whose source address ends in `.1` — typically the router
/// on the local subnet — while the IP allowlist is in force.
///
/// **Off by default**, so such a connection is allowed.  It used to be refused
/// unconditionally, on the reasoning that traffic appearing to come *from* the
/// router may have been forwarded from outside the network.  That is a real
/// case, but it is not the common one: on plenty of networks the router's
/// address is simply where an administrator sits, or where hairpinned traffic
/// from inside the LAN appears to originate, and refusing it left an operator
/// with only the blunt `disable_ip_safety` — which drops the allowlist
/// entirely — as a way in.  Now the narrow behaviour is the opt-in and the rest
/// of the allowlist stays intact either way.
const DEFAULT_DISABLE_GATEWAY_CONNECTIONS: bool = false;
/// Runaway ceiling for the CP/M emulator, in millions of instructions
/// per program run (2000 = 2 billion).  Generous enough for real utilities
/// (an assembler pass, a BASIC run) yet finite so a compute-bound `.COM`
/// that never reads the console still terminates.  Interactive programs are
/// additionally escapable with double-`ESC` at any input prompt.
const DEFAULT_CPM_EMU_MAX_MINSTR: u32 = 2000;

/// The most `cpm_emu_max_minstr` may be: a million million instructions.
///
/// A sanity bound, not a protocol one, and it is **clamped rather than
/// rejected** — which is the opposite of what every other bounded key here
/// does, so it is worth saying why. A Kermit packet longer than 9024 bytes is
/// *nonsense*, so falling back to the default is the right answer for it. An
/// operator who writes `4000000000` here is not talking nonsense: they mean "do
/// not stop my program", and even at roughly a hundred million emulated
/// instructions a second this cap is hours of continuous running. Rejecting
/// their number would drop them to the 2000 default — a hundred thousand times
/// *shorter* than they asked for, written back over their setting the next time
/// anything saves the config, and with no message to say so. Clamping keeps the
/// intent; the two values behave identically for any program that exists.
///
/// The cap also keeps the number six digits, which is what lets the telnet
/// screen put the emulator and its ceiling on one 40-column row.
pub const MAX_CPM_EMU_MAX_MINSTR: u32 = 1_000_000;
const DEFAULT_SERIAL_ECHO: bool = true;
const DEFAULT_SERIAL_VERBOSE: bool = true;
const DEFAULT_SERIAL_QUIET: bool = false;
/// Default S-register values (S0–S26), comma-separated for config storage.
/// S7 is 15 (not the Hayes 50) — gateway-friendly carrier wait.  S13–S24
/// are reserved-zero placeholders; S25 (DTR detect 50 ms) and S26 (RTS/CTS
/// delay 10 ms) match Hayes.  Older config files with only 13 values are
/// still accepted: missing indices fall back to defaults.
const DEFAULT_SERIAL_S_REGS: &str =
    "5,0,43,13,10,8,2,15,2,6,14,95,50,0,0,0,0,0,0,0,0,0,0,0,0,5,1";
/// ATX4 — emit the full extended result-code set (Hayes default).
const DEFAULT_SERIAL_X_CODE: u8 = 4;
/// AT&D0 — ignore DTR (gateway-friendly; Hayes default is &D2).
const DEFAULT_SERIAL_DTR_MODE: u8 = 0;
/// AT&K0 — no modem-level flow control (gateway-friendly; Hayes default is &K3).
/// Physical port flow control is still controlled by `serial_flowcontrol`.
const DEFAULT_SERIAL_FLOW_MODE: u8 = 0;
/// AT&C1 — DCD reflects carrier state (Hayes default).
const DEFAULT_SERIAL_DCD_MODE: u8 = 1;
/// AT+PETSCII=0 — PETSCII translation off (ASCII passthrough on direct-TCP
/// dials).  Vendor extension; C64 callers flip this on with `AT+PETSCII=1`
/// (which persists immediately) so subsequent `ATDT host:port` sessions
/// render PETSCII correctly.  Also editable from the telnet, web, and GUI
/// config surfaces.
const DEFAULT_SERIAL_PETSCII_TRANSLATE: bool = false;
/// Drive a hardware carrier line off (default).  When true, the modem
/// emulator drives DTR as a carrier proxy (asserted on CONNECT, dropped
/// on NO CARRIER, tied to AT&C) so a vintage terminal wired DTR→DCD via a
/// null-modem cable sees carrier detect.  A PC/USB-serial adapter is a DTE
/// and cannot drive a DCD pin directly, so DTR is the standard proxy.
/// Default off means the gateway makes **zero** modem-line calls, so ports
/// without DCD wiring are byte-for-byte unaffected.  Modem-mode only
/// (console mode has no AT&C carrier concept).
const DEFAULT_SERIAL_DRIVE_CARRIER: bool = false;
const DEFAULT_SSH_ENABLED: bool = false;
pub(crate) const DEFAULT_SSH_PORT: u16 = 2222;
/// Default SSH-gateway authentication mode: "key" uses the gateway's
/// auto-generated Ed25519 client key; "password" prompts the operator
/// for a remote password on each connect.  Password is the default
/// because most remote SSH accounts accept passwords out of the box —
/// key mode requires the operator to first install the gateway's
/// public key on the remote's `~/.ssh/authorized_keys`.
const DEFAULT_SSH_GATEWAY_AUTH: &str = "password";

// ── Master/Slave serial-extender (relay) defaults ──────────
/// Gateway role.  `standalone` (default) is today's behavior — the
/// relay feature is entirely inert.  `master` accepts relay connections
/// from slaves (gated by `master_accept_relays`); `slave` extends its
/// serial ports to a master.  Roles are mutually exclusive (§9 #18).
const DEFAULT_GATEWAY_ROLE: &str = "standalone";
/// Master gate: even with the SSH server up for normal logins, a master
/// only accepts relay channels when this is on.  Off by default so
/// accepting relays is never *implied* by enabling SSH (§4.7).
const DEFAULT_MASTER_ACCEPT_RELAYS: bool = false;
/// Slave → the master's relay port.  Defaults to the SSH port, since the
/// recommended transport rides the master's existing SSH server.
pub(crate) const DEFAULT_SLAVE_MASTER_PORT: u16 = 2222;
/// Relay transport: `ssh` (recommended — reuses the master's SSH server,
/// auth + encryption for free) or `raw` (a dedicated plaintext port, the
/// §4.3 alternative).
const DEFAULT_RELAY_TRANSPORT: &str = "ssh";

/// Identifier for one of the two configurable serial ports.
///
/// Two physically independent ports — Port A (the legacy single port) and
/// Port B (added when the gateway grew dual-port support) — share an
/// identical settings shape but persist under distinct `serial_a_*` /
/// `serial_b_*` config keys, run separate modem-emulator state machines,
/// and own separate console-bridge slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SerialPortId {
    A,
    B,
}

impl SerialPortId {
    /// Single-character display label ("A" or "B") used in menus, log
    /// lines, and prompts.  Centralized so a future rename touches one
    /// place instead of every menu render site.
    pub fn label(self) -> &'static str {
        match self {
            SerialPortId::A => "A",
            SerialPortId::B => "B",
        }
    }

    /// 0/1 array index, for static arrays keyed by port (e.g. the
    /// per-port restart flags and console-bridge slots in `serial.rs`).
    pub fn index(self) -> usize {
        match self {
            SerialPortId::A => 0,
            SerialPortId::B => 1,
        }
    }
}

/// Iteration helper: `[SerialPortId::A, SerialPortId::B]`.  Lets callers
/// loop over both ports without re-listing the enum variants.
pub const SERIAL_PORT_IDS: [SerialPortId; 2] = [SerialPortId::A, SerialPortId::B];

/// The CP/M virtual modem's saved AT profile (`AT&W`).
///
/// Deliberately the fields the physical modem persists, minus the ones with no
/// meaning without a wire: `&D` DTR handling and `&K` flow control are accepted
/// by the AT layer but not modelled, and there are no stored dial slots (`&Z`)
/// yet.  `s_regs` uses the same comma-separated form the serial ports use, so
/// someone reading `egateway.conf` meets one format rather than two.
#[derive(Debug, Clone, PartialEq)]
pub struct CpmModemProfile {
    pub echo: bool,
    pub verbose: bool,
    pub quiet: bool,
    pub x_code: u8,
    pub dcd_mode: u8,
    /// S0..S27, comma-separated; empty means the power-on values.
    pub s_regs: String,
}

impl Default for CpmModemProfile {
    fn default() -> Self {
        CpmModemProfile {
            echo: true,
            verbose: true,
            quiet: false,
            x_code: 4,
            dcd_mode: 1,
            s_regs: String::new(),
        }
    }
}

/// Per-port serial settings.  Each `Config` owns two of these — one for
/// Port A, one for Port B — and the persisted file keys those fields
/// under `serial_a_*` and `serial_b_*` respectively.
#[derive(Debug, Clone, PartialEq)]
pub struct SerialPortConfig {
    /// Master enable for this port.  When false, the port's manager
    /// thread idles and no menu surface activates.
    pub enabled: bool,
    /// `"modem"` (Hayes AT emulator), `"console"` (telnet-serial bridge), or
    /// `"kermit"` (always-on Kermit server on the wire).
    pub mode: String,
    /// Device path (e.g. `/dev/ttyUSB0`, `COM3`).  Empty = unconfigured.
    pub port: String,
    pub baud: u32,
    pub databits: u8,
    pub parity: String,
    pub stopbits: u8,
    pub flowcontrol: String,
    /// Saved modem echo setting (AT&W persists, ATZ restores).
    pub echo: bool,
    /// Saved modem verbose/numeric mode (AT&W persists, ATZ restores).
    pub verbose: bool,
    /// Saved modem quiet mode (AT&W persists, ATZ restores).
    pub quiet: bool,
    /// Saved S-register values as comma-separated decimal.
    pub s_regs: String,
    /// Saved ATX result-code level (0-4).
    pub x_code: u8,
    /// Saved AT&D DTR-handling mode (0-3).
    pub dtr_mode: u8,
    /// Saved AT&K flow-control mode (0-4).
    pub flow_mode: u8,
    /// Saved AT&C DCD mode (0-1).
    pub dcd_mode: u8,
    /// Stored phone-number slots (AT&Zn=s sets, ATDSn dials).  Four slots,
    /// persisted by AT&W and restored by ATZ.  Empty string = unset.
    pub stored_numbers: [String; 4],
    /// Saved AT+PETSCII PETSCII-translation toggle.  When true, the modem
    /// emulator translates the byte stream on direct-TCP dials so a
    /// PETSCII terminal (C64/PET) sees readable text from an ASCII
    /// host.  Vendor-extension AT command; `AT+PETSCII=1` persists it
    /// immediately, and it is also editable from the telnet, web, and
    /// GUI config surfaces.
    pub petscii_translate: bool,
    /// Which byte this port's device is handed when the operator presses the
    /// erase key: `passthrough`, `backspace` (BS, 0x08) or `rubout` (DEL, 0x7F).
    ///
    /// **`passthrough` is the default because it is what the gateway has always
    /// done**, and an upgrade must not change what a working wire receives. The
    /// two folding options exist for the same reason the CP/M one does: there is
    /// no byte that is right for every device, and a terminal emulator's DEL
    /// reaching a machine that edits with BS looks like a broken keyboard rather
    /// than a mismatch. Named with the same two words as
    /// `cpm_boot_backspace`, so an operator meets one vocabulary and not two.
    pub backspace: String,
    /// What sessions arriving on this port do about PETSCII on a **gateway's**
    /// onward hop.  `default` defers to `gateway_petscii_translate`; see
    /// `crate::serial::GW_PETSCII_CHOICES`.
    pub gateway_petscii: String,
    /// Drive DTR as a hardware carrier proxy (default false).  When true,
    /// the modem emulator asserts/drops DTR with the connection (tied to
    /// AT&C) so a terminal wired DTR→DCD sees carrier detect.  When false
    /// the gateway never touches the modem-control lines, so a port without
    /// DCD wiring behaves exactly as before.  Editable in all three config
    /// UIs.  Modem-mode only.
    pub drive_carrier: bool,
}

impl Default for SerialPortConfig {
    fn default() -> Self {
        Self {
            enabled: DEFAULT_SERIAL_ENABLED,
            mode: DEFAULT_SERIAL_MODE.into(),
            port: DEFAULT_SERIAL_PORT.into(),
            baud: DEFAULT_SERIAL_BAUD,
            databits: DEFAULT_SERIAL_DATABITS,
            parity: DEFAULT_SERIAL_PARITY.into(),
            stopbits: DEFAULT_SERIAL_STOPBITS,
            flowcontrol: DEFAULT_SERIAL_FLOWCONTROL.into(),
            echo: DEFAULT_SERIAL_ECHO,
            verbose: DEFAULT_SERIAL_VERBOSE,
            quiet: DEFAULT_SERIAL_QUIET,
            s_regs: DEFAULT_SERIAL_S_REGS.into(),
            x_code: DEFAULT_SERIAL_X_CODE,
            dtr_mode: DEFAULT_SERIAL_DTR_MODE,
            flow_mode: DEFAULT_SERIAL_FLOW_MODE,
            dcd_mode: DEFAULT_SERIAL_DCD_MODE,
            stored_numbers: [
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ],
            petscii_translate: DEFAULT_SERIAL_PETSCII_TRANSLATE,
            backspace: crate::serial::BACKSPACE_PASSTHROUGH.to_string(),
            gateway_petscii: crate::serial::GW_PETSCII_DEFAULT.to_string(),
            drive_carrier: DEFAULT_SERIAL_DRIVE_CARRIER,
        }
    }
}

/// Runtime configuration loaded from `egateway.conf`.
///
/// **`Debug` is implemented by hand, below, so the secrets cannot be
/// printed.**  `#[derive(Debug)]` here meant a single `{:?}` anywhere in the
/// program would put `password`, `groq_api_key` and `slave_master_password`
/// into the log -- which is written to disk and served at `/logs`.  Nothing
/// did, but this project has already shipped that exact class of defect once:
/// the `gateway_debug` byte trace sat under every prompt in the gateway and
/// logged the telnet login, a remote SSH password and the Groq key, one byte
/// per line.
///
/// Flagged by CodeQL's `rust/cleartext-logging` as a taint path from
/// `username` into `logger::log`.  The reported path looks like a false
/// positive -- no call formats a `Config` -- but the derive was a live trap
/// regardless, and a redacting `Debug` is a guarantee rather than a habit.
#[derive(Clone, PartialEq)]
pub struct Config {
    /// Enable the telnet server. Set to false for SSH-only access.
    pub telnet_enabled: bool,
    pub telnet_port: u16,
    /// When true, the outgoing Telnet Gateway proactively offers
    /// `WILL TTYPE` / `WILL NAWS` at connect time and accepts
    /// `DO TTYPE` / `DO NAWS` requests from the remote.  ECHO cooperation
    /// is independent and always on.  Default false to preserve
    /// compatibility with raw-TCP services on port 23.
    pub telnet_gateway_negotiate: bool,
    /// When true, the Telnet Gateway disables its telnet-IAC layer
    /// entirely and treats the remote as raw TCP.  Intended for
    /// destinations that clearly aren't telnet (some legacy MUDs, custom
    /// BBS software).  Supersedes `telnet_gateway_negotiate` — when raw
    /// is on, there is no negotiation to do.
    pub telnet_gateway_raw: bool,
    /// When true, the Telnet Gateway sends a raw caller's CR (SSH, serial, or
    /// telnet with BINARY agreed) as `CR NUL` while the remote has not agreed
    /// BINARY -- the NVT rule (RFC 854), for a strict server.  An NVT telnet
    /// caller's bytes are never changed: its own client keeps the rule.
    /// Inert in raw mode.
    pub telnet_gateway_cr_nul: bool,
    /// Byte-level trace, for diagnosing input corruption and
    /// terminal-translation issues.  Read fresh by each session, so toggling
    /// it takes effect on the next one without a restart.  The
    /// `EGATEWAY_GATEWAY_DEBUG` environment variable forces it on regardless
    /// of this flag.
    ///
    /// **This key's scope has grown twice, so it is spelled out here.**  It
    /// began as the SSH/Telnet gateway proxy loops alone, and the doc said
    /// so long after `serial.rs` had joined it -- a key whose description
    /// understates what it does is how the next reader fails to find the
    /// instrument they need.  It now covers five things:
    ///
    /// * the **SSH/Telnet gateway proxy loops** (`telnet/gateway.rs`);
    /// * the **Hayes escape** state machine, `[esc]` -- which escape
    ///   character was accepted, how much silence preceded it, and the byte
    ///   that broke a sequence, that last one being how a failed `+++` is
    ///   distinguished from a slow one;
    /// * the **modem's result codes**, `[modem]` -- `OK`, `NO CARRIER` and
    ///   the rest.  These are traced apart from session output because they
    ///   really are separate: a result code comes from the modem, not from
    ///   the host you dialled;
    /// * every **session byte in and out**, `cpmkey` -- which reader or
    ///   writer saw it, and what the CP/M console's escape state machine
    ///   decided about it;
    /// * what the **modem pump reads off the wire**, `cpmkey PORT`. The line
    ///   above it is logged where the *session* reads, which is two buffers
    ///   further on, so a keystroke that produces no `WIRE` line could be
    ///   held in the pump, the duplex or the session -- and that ambiguity
    ///   once sent an investigation to the wrong layer. This one says whether
    ///   the byte reached the gateway at all. **Control bytes only**: this
    ///   read is below the password mute in `telnet/io.rs`, so a printable
    ///   byte is counted and never quoted.
    ///
    /// Anything added here should be listed above rather than left for
    /// someone to find by reading the source.
    pub gateway_debug: bool,
    /// Whether a gateway translates for a Commodore, or steps aside because
    /// the far end understands one.  See `DEFAULT_GATEWAY_PETSCII_TRANSLATE`.
    pub gateway_petscii_translate: bool,
    /// Columns to report to the remote for SSH/Telnet gateway sessions, or
    /// `0` for auto (client NAWS, else the per-terminal-type default).
    /// Terminal type does not imply terminal width — see
    /// `DEFAULT_GATEWAY_TERM_WIDTH` for why an operator override is the only
    /// thing that can get a C64's real width to the remote.
    pub gateway_term_width: u16,
    /// Rows counterpart of `gateway_term_width`.  `0` = auto.
    pub gateway_term_height: u16,
    /// Show the GUI configuration/console window on startup.
    pub enable_console: bool,
    /// Set once the desktop GUI's first-run setup wizard has been completed
    /// (or skipped).  Purely a GUI concern — no server behaviour reads it, and
    /// it is the only thing standing between a fresh install and the wizard.
    /// See [`DEFAULT_SETUP_WIZARD_COMPLETED`] for why a missing key in an
    /// existing file reads as `true` while the struct default is `false`.
    pub setup_wizard_completed: bool,
    /// Unix time, in seconds, when the telnet welcome page was first shown to
    /// anyone; `0` means it never has been.  See
    /// [`DEFAULT_WELCOME_FIRST_SHOWN`].
    ///
    /// **A marker, not a setting** -- the same posture as
    /// [`Config::setup_wizard_completed`] and `open_screen_after_restart`, so
    /// it is on no configuration screen.  The gateway writes it once and reads
    /// it to decide whether the orientation page has outlived its welcome.
    pub welcome_first_shown: u64,
    pub security_enabled: bool,
    /// When true, the telnet listener accepts connections from every
    /// source IP, including public addresses and `*.*.*.1` gateway
    /// addresses, even when `security_enabled` is false.  Off by
    /// default; opt-in only via the GUI / telnet-menu confirmation
    /// popup that explains the risk.  Has no effect when
    /// `security_enabled` is true (auth runs regardless).
    pub disable_ip_safety: bool,
    pub username: String,
    pub password: String,
    pub transfer_dir: String,
    /// Write the bundled CP/M terminals when they are missing?
    ///
    /// On by default.  Never overwrites a file that is already there, so this
    /// only decides whether a *missing* one is restored.  See
    /// [`DEFAULT_PLACE_BUNDLED_TERMINALS`].
    pub place_bundled_terminals: bool,
    /// Last GUI window geometry as `x,y,width,height` (outer position + inner
    /// size, in logical points).  Auto-managed by the desktop GUI to reopen the
    /// window where the operator left it; empty = unset (default size + window-
    /// manager placement).  Deliberately NOT exposed in any config UI — it is
    /// written automatically by the GUI, never hand-edited.
    pub gui_window_geometry: String,
    /// Desktop GUI display scale.  `"auto"` = follow the monitor's scale
    /// factor (egui default); a number pins the absolute pixels-per-point so
    /// the console isn't magnified on a high-DPI display.  See
    /// [`Config::gui_zoom_factor`].
    pub gui_zoom: String,
    pub max_sessions: usize,
    pub idle_timeout_secs: u64,
    /// Per-IP connection rate limit for telnet, SSH and FTP: at most
    /// `conn_rate_max` connections from one address inside
    /// `conn_rate_window_secs`.  `0` disables it.
    ///
    /// This is a SEPARATE defence from the auth lockout, not a duplicate of
    /// it.  The lockout counts *failed credentials*; a telnet credential
    /// scanner never submits one, because it opens a connection per guess and
    /// hangs up at the first prompt it does not recognise.  Measured
    /// 2026-09-13: 62 credential attempts, zero telnet lockouts armed.
    /// Counting connections catches what counting failures structurally
    /// cannot.
    ///
    /// Deliberately NOT applied to the web listener -- see
    /// `telnet::note_connection`.
    pub conn_rate_max: u32,
    pub conn_rate_window_secs: u64,
    /// Groq API key. If empty, AI chat is disabled.
    pub groq_api_key: String,
    /// Which Groq model AI Chat asks.  Blank means
    /// [`crate::aichat::GROQ_MODEL`].
    ///
    /// **It exists because a retired model kills the feature outright.** Groq
    /// dropped `llama-3.3-70b-versatile` -- the hard-coded default until
    /// 2026-08-23 -- and AI Chat answered `404 model_not_found` from then on,
    /// with no way out but a new build. Not validated against a list: the list
    /// lives at Groq and changes without us, so the only honest check is the
    /// answer the API gives, which the chat screen shows verbatim.
    pub ai_model: String,
    /// Browser homepage URL, offered on the browser's home screen: Enter
    /// opens it.  If empty, nothing is offered.
    pub browser_homepage: String,
    /// Last-used weather location — a city name or postal code, worldwide
    /// (e.g. "62051", "London, GB", "Zürich").  If empty, the user is prompted
    /// without a default.  Migrated from the legacy `weather_zip` key.
    pub weather_location: String,
    /// Weather display units: "auto" (infer from country), "us"
    /// (Fahrenheit/mph), or "metric" (Celsius/km/h).
    pub weather_units: String,
    /// Mirror the log to [`Config::log_file`] as well as stderr.
    pub log_to_file: bool,
    /// Active log file path.
    pub log_file: String,
    /// Rotate the active log once it reaches this many KB.  Zero disables
    /// size-based rotation (the file then grows unbounded).
    pub log_max_size_kb: u64,
    /// How many rotated generations to keep (`.1` ...).  Older ones are
    /// deleted, so worst-case disk use is `log_max_size_kb * (log_max_files
    /// + 1)`.  Zero keeps none: the active file is truncated on rotation.
    pub log_max_files: u32,
    /// Enable verbose XMODEM protocol logging to stderr.
    pub verbose: bool,
    /// XMODEM negotiation timeout in seconds.  Shared with XMODEM-1K
    /// and YMODEM — they use the same protocol code path.
    pub xmodem_negotiation_timeout: u64,
    /// XMODEM per-block timeout in seconds.  Shared with XMODEM-1K
    /// and YMODEM.
    pub xmodem_block_timeout: u64,
    /// XMODEM maximum retries per block.  Shared with XMODEM-1K and YMODEM.
    pub xmodem_max_retries: usize,
    /// Seconds between successive `C` / NAK pokes during the initial
    /// XMODEM/YMODEM negotiation handshake.  Shared with XMODEM-1K and
    /// YMODEM.  Kept short enough to recover quickly on lost pokes,
    /// long enough that a slow-starting sender doesn't stockpile extras.
    pub xmodem_negotiation_retry_interval: u64,
    /// ZMODEM negotiation timeout in seconds.
    pub zmodem_negotiation_timeout: u64,
    /// ZMODEM per-frame read timeout in seconds.
    pub zmodem_frame_timeout: u64,
    /// ZMODEM max retries for ZRQINIT / ZRPOS / ZDATA frames.
    pub zmodem_max_retries: u32,
    /// Seconds between ZRINIT / ZRQINIT re-sends during the ZMODEM
    /// negotiation handshake.  Analogous to
    /// `xmodem_negotiation_retry_interval` for the XMODEM family.
    pub zmodem_negotiation_retry_interval: u64,
    /// Kermit negotiation timeout (Send-Init handshake) in seconds.
    pub kermit_negotiation_timeout: u64,
    /// Kermit per-packet read timeout in seconds.
    pub kermit_packet_timeout: u64,
    /// Kermit server-mode idle timeout in seconds.  How long the
    /// gateway's Kermit server waits between commands from the peer
    /// before sending "Server idle timeout" and disconnecting.  A
    /// value of `0` disables the deadline — the server idles
    /// indefinitely.
    pub kermit_idle_timeout: u64,
    /// Kermit max retries per packet.
    pub kermit_max_retries: u32,
    /// Advertised max packet length in our Send-Init (10..=9024).
    pub kermit_max_packet_length: u16,
    /// Sliding window size advertised (1..=31).  1 = stop-and-wait.
    pub kermit_window_size: u8,
    /// Block-check type advertised (1=6-bit, 2=12-bit, 3=CRC-16/KERMIT).
    pub kermit_block_check_type: u8,
    /// Advertise long-packets capability.
    pub kermit_long_packets: bool,
    /// Advertise sliding-window capability.
    pub kermit_sliding_windows: bool,
    /// Advertise streaming capability.  Auto-degrades to sliding/stop-
    /// and-wait if the peer doesn't advertise it.
    pub kermit_streaming: bool,
    /// Advertise attribute-packet (A) support.
    pub kermit_attribute_packets: bool,
    /// Use repeat-count compression.
    pub kermit_repeat_compression: bool,
    /// 8th-bit quoting policy: "auto" / "on" / "off".
    pub kermit_8bit_quote: String,
    /// Resume a partly sent file when the sender asks for it, and ask for it
    /// when sending.  Off by default: see `DEFAULT_KERMIT_RESUME_PARTIAL`.
    pub kermit_resume_partial: bool,
    /// Max age in hours for a partial file to qualify for resume.
    /// Older partials are ignored (treated as stale rot).
    pub kermit_resume_max_age_hours: u32,
    /// Advertise locking-shift (SO/SI) capability for 8-bit transit
    /// over 7-bit-only links.  Off by default; modern peers use QBIN.
    pub kermit_locking_shifts: bool,
    /// On a Kermit download, wait for the receiver's initiating NAK before
    /// sending our Send-Init (avoids on-screen garbage before the client is
    /// in receive mode).  On by default; the interactive telnet download
    /// waits about ten seconds, a server-mode GET a second and a half.
    pub kermit_wait_for_receiver: bool,
    /// Allow `ATDT KERMIT` to drop callers directly into Kermit server
    /// mode from the serial modem emulator, bypassing any telnet-menu
    /// auth gate.  Off by default.
    pub allow_atdt_kermit: bool,
    /// Allow peer-dial: a modem-mode serial port may dial another port
    /// directly (`ATD <Port>@<IP>`) or select a modem port in the Serial
    /// Gateway menu, bridging to the device on it.  Off by default.
    pub allow_peer_dial: bool,
    /// Run a standalone Kermit-server TCP listener on
    /// `kermit_server_port`.  Bypasses authentication AND the
    /// private-IP allowlist — every accepted connection drops straight
    /// into Kermit server mode.  Off by default; opt-in via the GUI
    /// Server frame or the telnet menu's Server Configuration screen,
    /// each of which gates the off→on transition behind the same
    /// security warning popup as `allow_atdt_kermit`.
    pub kermit_server_enabled: bool,
    /// Port for the standalone Kermit server listener.  Only consulted
    /// when `kermit_server_enabled` is true.
    pub kermit_server_port: u16,
    /// Run the FTP server.  See [`DEFAULT_FTP_ENABLED`].
    pub ftp_enabled: bool,
    /// The FTP control port.  Only consulted when `ftp_enabled` is true.
    pub ftp_port: u16,
    /// Passive data ports as `low-high` (`low` >= 1024), or empty for any.
    /// Parsed by [`parse_passive_ports`]; read on every PASV, so a change
    /// applies without a restart.
    pub ftp_passive_ports: String,
    /// Offer add-ons at all.  See [`DEFAULT_ADDONS_ENABLED`].
    pub addons_enabled: bool,
    /// X display for GUI add-ons on a gateway with none.  Validated by
    /// [`valid_addon_display`].  See [`DEFAULT_ADDON_DISPLAY`].
    pub addon_display: String,
    /// Switched-off add-ons, comma separated folder names, kept normalized by
    /// [`normalize_addon_list`].  See [`DEFAULT_ADDONS_DISABLED`].
    pub addons_disabled: String,
    /// Punter (C1) total block size in bytes (8..=255, header included).
    pub punter_block_size: u16,
    /// Punter negotiation timeout (seconds): wait for the peer's first
    /// handshake code before giving up.
    pub punter_negotiation_timeout: u64,
    /// Punter per-block read timeout (seconds) once a transfer is under way.
    pub punter_block_timeout: u64,
    /// Punter max retries for a handshake code / block.
    pub punter_max_retries: u32,
    /// Punter consecutive bad-block resend rounds before giving up on the
    /// transfer.  Separate from (and larger than) `punter_max_retries`.
    pub punter_max_bad_rounds: u32,
    /// Seconds between handshake-code re-sends during Punter negotiation.
    pub punter_negotiation_retry_interval: u64,
    /// Drop the connection when a Punter transfer gives up, so the C64 — which
    /// C1 gives no in-band way to abort — sees loss-of-carrier instead of
    /// hanging.  Off by default (it tears down the whole session).
    pub punter_hangup_on_failure: bool,
    /// Run the HTTP configuration web server.  Mirrors the GUI's
    /// settings page in a browser.  Accepts only private/loopback source
    /// IPs unless `disable_ip_safety` is set — applied regardless of whether
    /// login is required (unlike the telnet listener, which drops the
    /// allowlist once `security_enabled` is on; the web page shows the API
    /// key and can change the password, so it doesn't — M-9).  HTTP Basic auth is gated by
    /// the same `security_enabled` flag.
    pub web_enabled: bool,
    /// Port for the configuration web server.  Only consulted when
    /// `web_enabled` is true.
    pub web_port: u16,
    /// Enable the CP/M emulator main-menu item.  On by default: it
    /// runs arbitrary user-supplied Z80 `.COM` software in an emulated CP/M
    /// 2.2 environment, sandboxed to a `CPM/` directory under `transfer_dir`.
    /// When false the main-menu item is hidden and the `K` key is rejected.
    pub cpm_emu_enabled: bool,
    /// Let the web UI's disk-screen page send keystrokes to a booted guest.
    ///
    /// The screen is always readable; this decides whether it is also a
    /// keyboard.  See [`DEFAULT_CPM_SCREEN_INPUT`].
    pub cpm_screen_input: bool,
    /// Give a booted machine the Cromemco D+7A joystick board, played from the
    /// browser's screen page.  See [`DEFAULT_CPM_JOYSTICK`].
    pub cpm_joystick: bool,
    /// How fast a booted guest may run: `auto`, `unlimited`, or a number of
    /// megahertz.  See [`DEFAULT_CPM_BOOT_SPEED`].
    pub cpm_boot_speed: String,
    /// One-shot: open the VDM / Dazzler screen once the gateway is back up.
    ///
    /// **Not a setting, and deliberately not on any configuration screen** —
    /// the same posture as [`Config::setup_wizard_completed`]. It is a marker
    /// the desktop UI leaves for itself: turning the web server on from the
    /// screen button restarts the gateway, which destroys the window that was
    /// asked, so the intent has to outlive it. In the file rather than in
    /// memory because the config is re-read on every restart cycle and would
    /// survive the process actually exiting, which a memory flag would not.
    ///
    /// Cleared when it is read, *before* the browser is opened: a marker that
    /// outlived one failed attempt would open a window at every launch, which
    /// is a much worse fault than not opening one.
    pub open_screen_after_restart: bool,
    /// May a booted disk write to the images it is running?
    ///
    /// **On, because a guest whose writes are discarded loses work silently.**
    /// A booted disk has no guard left that understands its requests — mounting
    /// goes through our own filesystem and can refuse a bad one, while a booted
    /// guest owns the whole image and rewrites the file when it leaves — so the
    /// only protections that remain are blunt: this key, and one session per
    /// image.  See [`DEFAULT_CPM_BOOT_WRITABLE`] for why the blunt one defaults
    /// open, and what recovery does and does not do for you.
    pub cpm_boot_writable: bool,
    /// Refuse connections from `*.*.*.1` (the local router, typically) while
    /// the IP allowlist applies.  Off by default; see
    /// [`DEFAULT_DISABLE_GATEWAY_CONNECTIONS`].  Loopback is never affected.
    pub disable_gateway_connections: bool,
    /// Runaway ceiling for a single CP/M-emulator program run, in millions
    /// of instructions (2000 = 2 billion) — instructions of whichever
    /// processor `cpm_cpu` names, a Z80 unless it says otherwise.  A
    /// compute-bound `.COM` that never performs console I/O is aborted once it
    /// reaches this count, so the user always regains the `A>` prompt.
    pub cpm_emu_max_minstr: u32,
    /// Virtual-modem access profile for the CP/M emulator — which machine/port
    /// (`rc2014_1b`, `altair_2sio1`, …) the emulated modem answers at, the BDOS
    /// `AUX:` device (`aux`), a RomWBW HBIOS serial unit (`hbios_1` /
    /// `hbios_2`), or `off`.  Validated against
    /// `crate::cpm::uart::UART_CHOICES`.
    pub cpm_emu_uart: String,
    /// Disk images mounted on CP/M drives, as `A=name.dsk,C=other.dsk`.
    ///
    /// One key rather than sixteen, because the mount UIs render the whole set
    /// as a unit anyway and sixteen keys would be sixteen chances for the three
    /// config surfaces to drift apart.  Values are bare filenames inside
    /// `CPM/images` — never paths; see `cpm::image::is_safe_image_name`.
    pub cpm_mounts: String,
    /// What the CP/M menu item runs: our emulator, or a disk image booted on
    /// emulated Altair hardware.
    ///
    /// Empty — the default — means the CP/M emulator, so a config file written
    /// before this key existed keeps behaving exactly as it did.  Otherwise a
    /// bare filename inside `CPM/images`, which is cold-booted on an emulated
    /// 88-DCDD controller and given the whole machine.
    ///
    /// **Booting is not mounting.**  A mounted image is one drive among sixteen
    /// with our BDOS underneath; a booted one runs its own operating system and
    /// owns the hardware (mounted images ride along at the unit their drive
    /// letter names), so the jail, the CCP-lite prompt, EGT8080 and
    /// `cpm_emu_uart` do not apply inside it.  That is why this is a separate
    /// key from `cpm_mounts` and not another entry in it.
    pub cpm_boot_image: String,
    /// Which machine a booted disk believes it is running on — specifically,
    /// where it finds its console.
    ///
    /// Only meaningful alongside `cpm_boot_image`, because it describes the
    /// hardware around a booted guest and the emulator has no console to place
    /// (it services BDOS calls instead).  Defaults to the Altair 88-2SIO at
    /// `10h`/`11h`, which is what this path has always been, so an upgrade
    /// cannot silence a disk that boots today.
    ///
    /// It exists because a disk that loads perfectly and then sits polling a
    /// keyboard we do not have looks identical to a disk we cannot read, and the
    /// difference is not something to guess at — see
    /// [`crate::cpm::console`].
    pub cpm_boot_machine: String,
    /// A monitor ROM loaded into a booted machine before it starts: `off`, or a
    /// key from [`crate::cpm::rom::ROM_CHOICES`].
    ///
    /// Only meaningful alongside `cpm_boot_image`, like the machine above and
    /// for the same reason: the emulator has no console to place.  Defaults to
    /// `off`, because a ROM occupies memory the guest may want — 2 KB at
    /// `C000` for the one on offer — so it must be asked for.
    ///
    /// It exists because a disk can depend on software that was never on it.
    /// `DISK11.DSK` says so out loud ("requires CUTER for VDM-1 to be present at
    /// C000h") and then stops; the synthesised entry in
    /// [`crate::cpm::console::MonitorRom`] cannot serve it, because that disk
    /// calls three of the monitor's routines and patches six bytes inside its
    /// image.  See [`crate::cpm::rom::ROM_CHOICES`] for the measurements.
    pub cpm_boot_rom: String,
    /// What a booted disk is handed when the operator presses Backspace:
    /// `backspace` (BS, 0x08) or `rubout` (the key as the terminal sent it).
    ///
    /// Only meaningful alongside `cpm_boot_image` — the emulator reads its own
    /// console line and already accepts both spellings.  It exists because
    /// there is no answer that is right for every disk, and that was **measured
    /// across two whole disk folders** rather than reasoned:
    ///
    /// * MITS CP/M 2.2, Altair Disk Extended BASIC and Altair Hard Disk BASIC —
    ///   24 of the 29 Altair-folder disks that reach a prompt — erase on BS and
    ///   read a terminal's DEL as a Teletype **rubout**, deleting the character
    ///   and then printing the character they deleted.  On a screen that is the
    ///   `TESTINGGNIT` this key exists to stop.
    /// * CP/M 1.3, 1.4 and the 1975 build are the **opposite**: the rubout is
    ///   their editing key, and BS prints a literal `^H`.  Translating for them
    ///   breaks something that works.
    /// * Digital Research's own CP/M 2.2 accepts either, so neither setting can
    ///   hurt it.
    ///
    /// `backspace` is the default because it is right for the large majority.
    /// It is also the whole answer now: the boot picker that used to ask again
    /// per disk, seeding from this key, went with the second boot path in 0.9.2,
    /// so a CP/M 1.x disk wants `rubout` set before it is booted.
    pub cpm_boot_backspace: String,
    /// What to do with CP/M printer output: `off`, `odt` or `text`.
    ///
    /// Reaches the emulator *and* a booted disk, like `cpm_cpu` — the two get
    /// there by completely different routes (our BDOS/BIOS `LIST` service, and
    /// a printer port a booted guest drives itself) but they produce one
    /// document either way. See [`crate::cpm::printer`].
    pub cpm_printer: String,
    /// Whether a bare CR advances the paper: `auto`, `on` or `off`.
    ///
    /// The auto-line-feed switch a real printer interface carried, and for the
    /// reason it carried one — period software uses a bare CR for both "end of
    /// line" and "return and overprint", on the same board. `auto` keeps the
    /// answer measured for each printer. See [`crate::cpm::printer::auto_lf_for`].
    pub cpm_printer_autolf: String,
    /// Which printer board a BOOTED disk finds: `off`, or a key from
    /// [`crate::cpm::printer::PORT_CHOICES`].
    ///
    /// Only meaningful alongside `cpm_printer`, and only for a booted disk —
    /// the emulator's printer is a BDOS service and has no port at all.
    pub cpm_printer_port: String,
    /// Which processor both CP/M machines run: `z80` or `8080`.
    ///
    /// The one CP/M setting that reaches the emulator *and* a booted disk —
    /// where the console, the backspace key and the boot image describe a
    /// booted disk, and the modem port describes the emulator, this is
    /// underneath both.
    ///
    /// `z80` is the default: it is a superset that runs the 8080 software these
    /// disks are made of.  The 8080 is offered because it is the more literal
    /// Altair and because period 8080 diagnostics — which detect the CPU from
    /// `DCR A` setting parity rather than overflow — are correct to fail on a
    /// Z80.  It no longer costs the terminal: the one `EGT8080.COM` placed on
    /// drive A: runs on either processor.  See
    /// [`crate::cpm::cpu`].
    pub cpm_cpu: String,
    /// The CP/M virtual modem's saved AT profile, written by `AT&W` from
    /// inside the emulator and reloaded when the modem powers up or the guest
    /// issues `ATZ` — the same arrangement the physical ports have under their
    /// `serial_*` keys.  Without it every visit to the emulator started at
    /// factory defaults, so a comms program's init string had to be retyped.
    pub cpm_emu_modem: CpmModemProfile,
    /// Settings for Serial Port A (the legacy single port).  Persisted
    /// under `serial_a_*` keys; legacy `serial_*` keys auto-migrate here
    /// on first read.
    pub serial_a: SerialPortConfig,
    /// Settings for Serial Port B (added when the gateway grew dual-port
    /// support).  Persisted under `serial_b_*` keys.  Defaults to
    /// `enabled = false` so existing single-port deployments keep their
    /// observable behavior unchanged until the operator opts in.
    pub serial_b: SerialPortConfig,
    /// Enable SSH server interface.
    pub ssh_enabled: bool,
    /// SSH server port.
    pub ssh_port: u16,
    /// Authentication mode used when the operator connects to a remote
    /// SSH server through the outbound SSH Gateway.  Accepted values:
    /// "key" (uses the gateway's auto-generated Ed25519 client key) or
    /// "password" (prompts for the remote password each time).
    pub ssh_gateway_auth: String,

    // ── Master/Slave serial-extender (relay) ───────────────
    /// Gateway role: "standalone" (default), "master", or "slave".
    /// Mutually exclusive (§9 #18).  Validated on read/apply.
    pub gateway_role: String,
    /// Master gate — accept inbound relay channels from slaves.  Has no
    /// effect unless `gateway_role == "master"`.
    pub master_accept_relays: bool,
    /// Master gate — serve this master's Kermit server to a slave's
    /// Kermit-server-mode port (see [`DEFAULT_ALLOW_RELAY_KERMIT`]).  Off by
    /// default; Kermit server mode is unauthenticated.
    pub allow_relay_kermit: bool,
    /// Slave → the master's hostname/IP to connect to.  Empty until the
    /// operator configures slave mode.
    pub slave_master_host: String,
    /// Slave → the master's relay port (defaults to the SSH port).
    pub slave_master_port: u16,
    /// Slave → username it authenticates to the master with.  Must match
    /// the master's unified `username` (§9 #6).
    pub slave_master_username: String,
    /// Slave → password it authenticates to the master with.  Must match
    /// the master's unified `password`.  Held in memory only, for the first
    /// login, which enrols the slave's key; never written to the file.
    pub slave_master_password: String,
    /// Relay transport: "ssh" (default) or "raw".
    pub relay_transport: String,
}

/// Redacting `Debug` -- see the note on [`Config`].
///
/// **Every field is printed exactly as `derive` would except the three
/// secrets**, which read `<set>` / `<empty>`.  Printing the rest is not
/// politeness: `assert_eq!(cfg, Config::default())` renders both sides with
/// this impl, so a version that omitted the other 97 fields would fail with a
/// message naming nothing -- a test that can go red and cannot say why.
/// "Is the password configured?" is a real diagnostic question whose answer is
/// not itself a secret, so the marker distinguishes set from unset; a length
/// would leak more than it is worth.
///
/// `username` is deliberately **not** redacted.  It is half a credential, but
/// it is also the answer to "which account is this?", it appears in the log
/// on every authentication attempt already, and CodeQL's report was about the
/// pair rather than the name.
///
/// The field list is hand-written and therefore drifts, so
/// `test_the_redacting_debug_prints_every_field` reads the struct and this
/// impl out of this file and holds them equal -- a new field must be printed
/// or redacted by name, and a new *secret* cannot be added silently and
/// printed raw.
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn redact(v: &str) -> &'static str {
            if v.is_empty() { "<empty>" } else { "<set>" }
        }
        f.debug_struct("Config")
            .field("telnet_enabled", &self.telnet_enabled)
            .field("telnet_port", &self.telnet_port)
            .field("telnet_gateway_negotiate", &self.telnet_gateway_negotiate)
            .field("telnet_gateway_raw", &self.telnet_gateway_raw)
            .field("telnet_gateway_cr_nul", &self.telnet_gateway_cr_nul)
            .field("gateway_debug", &self.gateway_debug)
            .field("gateway_petscii_translate", &self.gateway_petscii_translate)
            .field("gateway_term_width", &self.gateway_term_width)
            .field("gateway_term_height", &self.gateway_term_height)
            .field("enable_console", &self.enable_console)
            .field("setup_wizard_completed", &self.setup_wizard_completed)
            .field("welcome_first_shown", &self.welcome_first_shown)
            .field("security_enabled", &self.security_enabled)
            .field("disable_ip_safety", &self.disable_ip_safety)
            .field("username", &self.username)
            .field("password", &redact(&self.password))
            .field("transfer_dir", &self.transfer_dir)
            .field("place_bundled_terminals", &self.place_bundled_terminals)
            .field("gui_window_geometry", &self.gui_window_geometry)
            .field("gui_zoom", &self.gui_zoom)
            .field("max_sessions", &self.max_sessions)
            .field("idle_timeout_secs", &self.idle_timeout_secs)
            .field("conn_rate_max", &self.conn_rate_max)
            .field("conn_rate_window_secs", &self.conn_rate_window_secs)
            .field("groq_api_key", &redact(&self.groq_api_key))
            .field("ai_model", &self.ai_model)
            .field("browser_homepage", &self.browser_homepage)
            .field("weather_location", &self.weather_location)
            .field("weather_units", &self.weather_units)
            .field("log_to_file", &self.log_to_file)
            .field("log_file", &self.log_file)
            .field("log_max_size_kb", &self.log_max_size_kb)
            .field("log_max_files", &self.log_max_files)
            .field("verbose", &self.verbose)
            .field("xmodem_negotiation_timeout", &self.xmodem_negotiation_timeout)
            .field("xmodem_block_timeout", &self.xmodem_block_timeout)
            .field("xmodem_max_retries", &self.xmodem_max_retries)
            .field("xmodem_negotiation_retry_interval", &self.xmodem_negotiation_retry_interval)
            .field("zmodem_negotiation_timeout", &self.zmodem_negotiation_timeout)
            .field("zmodem_frame_timeout", &self.zmodem_frame_timeout)
            .field("zmodem_max_retries", &self.zmodem_max_retries)
            .field("zmodem_negotiation_retry_interval", &self.zmodem_negotiation_retry_interval)
            .field("kermit_negotiation_timeout", &self.kermit_negotiation_timeout)
            .field("kermit_packet_timeout", &self.kermit_packet_timeout)
            .field("kermit_idle_timeout", &self.kermit_idle_timeout)
            .field("kermit_max_retries", &self.kermit_max_retries)
            .field("kermit_max_packet_length", &self.kermit_max_packet_length)
            .field("kermit_window_size", &self.kermit_window_size)
            .field("kermit_block_check_type", &self.kermit_block_check_type)
            .field("kermit_long_packets", &self.kermit_long_packets)
            .field("kermit_sliding_windows", &self.kermit_sliding_windows)
            .field("kermit_streaming", &self.kermit_streaming)
            .field("kermit_attribute_packets", &self.kermit_attribute_packets)
            .field("kermit_repeat_compression", &self.kermit_repeat_compression)
            .field("kermit_8bit_quote", &self.kermit_8bit_quote)
            .field("kermit_resume_partial", &self.kermit_resume_partial)
            .field("kermit_resume_max_age_hours", &self.kermit_resume_max_age_hours)
            .field("kermit_locking_shifts", &self.kermit_locking_shifts)
            .field("kermit_wait_for_receiver", &self.kermit_wait_for_receiver)
            .field("allow_atdt_kermit", &self.allow_atdt_kermit)
            .field("allow_peer_dial", &self.allow_peer_dial)
            .field("kermit_server_enabled", &self.kermit_server_enabled)
            .field("kermit_server_port", &self.kermit_server_port)
            .field("ftp_enabled", &self.ftp_enabled)
            .field("ftp_port", &self.ftp_port)
            .field("ftp_passive_ports", &self.ftp_passive_ports)
            .field("addons_enabled", &self.addons_enabled)
            .field("addon_display", &self.addon_display)
            .field("addons_disabled", &self.addons_disabled)
            .field("punter_block_size", &self.punter_block_size)
            .field("punter_negotiation_timeout", &self.punter_negotiation_timeout)
            .field("punter_block_timeout", &self.punter_block_timeout)
            .field("punter_max_retries", &self.punter_max_retries)
            .field("punter_max_bad_rounds", &self.punter_max_bad_rounds)
            .field("punter_negotiation_retry_interval", &self.punter_negotiation_retry_interval)
            .field("punter_hangup_on_failure", &self.punter_hangup_on_failure)
            .field("web_enabled", &self.web_enabled)
            .field("web_port", &self.web_port)
            .field("cpm_emu_enabled", &self.cpm_emu_enabled)
            .field("cpm_screen_input", &self.cpm_screen_input)
            .field("cpm_joystick", &self.cpm_joystick)
            .field("cpm_boot_speed", &self.cpm_boot_speed)
            .field("open_screen_after_restart", &self.open_screen_after_restart)
            .field("cpm_boot_writable", &self.cpm_boot_writable)
            .field("disable_gateway_connections", &self.disable_gateway_connections)
            .field("cpm_emu_max_minstr", &self.cpm_emu_max_minstr)
            .field("cpm_emu_uart", &self.cpm_emu_uart)
            .field("cpm_mounts", &self.cpm_mounts)
            .field("cpm_boot_image", &self.cpm_boot_image)
            .field("cpm_boot_machine", &self.cpm_boot_machine)
            .field("cpm_boot_rom", &self.cpm_boot_rom)
            .field("cpm_boot_backspace", &self.cpm_boot_backspace)
            .field("cpm_printer", &self.cpm_printer)
            .field("cpm_printer_autolf", &self.cpm_printer_autolf)
            .field("cpm_printer_port", &self.cpm_printer_port)
            .field("cpm_cpu", &self.cpm_cpu)
            .field("cpm_emu_modem", &self.cpm_emu_modem)
            .field("serial_a", &self.serial_a)
            .field("serial_b", &self.serial_b)
            .field("ssh_enabled", &self.ssh_enabled)
            .field("ssh_port", &self.ssh_port)
            .field("ssh_gateway_auth", &self.ssh_gateway_auth)
            .field("gateway_role", &self.gateway_role)
            .field("master_accept_relays", &self.master_accept_relays)
            .field("allow_relay_kermit", &self.allow_relay_kermit)
            .field("slave_master_host", &self.slave_master_host)
            .field("slave_master_port", &self.slave_master_port)
            .field("slave_master_username", &self.slave_master_username)
            .field("slave_master_password", &redact(&self.slave_master_password))
            .field("relay_transport", &self.relay_transport)
            .finish()
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            telnet_enabled: DEFAULT_TELNET_ENABLED,
            telnet_port: DEFAULT_TELNET_PORT,
            telnet_gateway_negotiate: DEFAULT_TELNET_GATEWAY_NEGOTIATE,
            telnet_gateway_raw: DEFAULT_TELNET_GATEWAY_RAW,
            telnet_gateway_cr_nul: DEFAULT_TELNET_GATEWAY_CR_NUL,
            gateway_debug: DEFAULT_GATEWAY_DEBUG,
            gateway_petscii_translate: DEFAULT_GATEWAY_PETSCII_TRANSLATE,
            gateway_term_width: DEFAULT_GATEWAY_TERM_WIDTH,
            gateway_term_height: DEFAULT_GATEWAY_TERM_HEIGHT,
            enable_console: DEFAULT_ENABLE_CONSOLE,
            setup_wizard_completed: DEFAULT_SETUP_WIZARD_COMPLETED,
            welcome_first_shown: DEFAULT_WELCOME_FIRST_SHOWN,
            security_enabled: DEFAULT_SECURITY_ENABLED,
            disable_ip_safety: DEFAULT_DISABLE_IP_SAFETY,
            username: DEFAULT_USERNAME.into(),
            password: DEFAULT_PASSWORD.into(),
            transfer_dir: DEFAULT_TRANSFER_DIR.into(),
            place_bundled_terminals: DEFAULT_PLACE_BUNDLED_TERMINALS,
            gui_window_geometry: String::new(),
            gui_zoom: DEFAULT_GUI_ZOOM.into(),
            max_sessions: DEFAULT_MAX_SESSIONS,
            idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_SECS,
            conn_rate_max: DEFAULT_CONN_RATE_MAX,
            conn_rate_window_secs: DEFAULT_CONN_RATE_WINDOW_SECS,
            groq_api_key: DEFAULT_GROQ_API_KEY.into(),
            ai_model: crate::aichat::GROQ_MODEL.to_string(),
            browser_homepage: DEFAULT_BROWSER_HOMEPAGE.into(),
            weather_location: DEFAULT_WEATHER_LOCATION.into(),
            weather_units: DEFAULT_WEATHER_UNITS.into(),
            log_to_file: DEFAULT_LOG_TO_FILE,
            log_file: DEFAULT_LOG_FILE.into(),
            log_max_size_kb: DEFAULT_LOG_MAX_SIZE_KB,
            log_max_files: DEFAULT_LOG_MAX_FILES,
            verbose: DEFAULT_VERBOSE,
            xmodem_negotiation_timeout: DEFAULT_XMODEM_NEGOTIATION_TIMEOUT,
            xmodem_block_timeout: DEFAULT_XMODEM_BLOCK_TIMEOUT,
            xmodem_max_retries: DEFAULT_XMODEM_MAX_RETRIES,
            xmodem_negotiation_retry_interval: DEFAULT_XMODEM_NEGOTIATION_RETRY_INTERVAL,
            zmodem_negotiation_timeout: DEFAULT_ZMODEM_NEGOTIATION_TIMEOUT,
            zmodem_frame_timeout: DEFAULT_ZMODEM_FRAME_TIMEOUT,
            zmodem_max_retries: DEFAULT_ZMODEM_MAX_RETRIES,
            zmodem_negotiation_retry_interval: DEFAULT_ZMODEM_NEGOTIATION_RETRY_INTERVAL,
            kermit_negotiation_timeout: DEFAULT_KERMIT_NEGOTIATION_TIMEOUT,
            kermit_packet_timeout: DEFAULT_KERMIT_PACKET_TIMEOUT,
            kermit_idle_timeout: DEFAULT_KERMIT_IDLE_TIMEOUT,
            kermit_max_retries: DEFAULT_KERMIT_MAX_RETRIES,
            kermit_max_packet_length: DEFAULT_KERMIT_MAX_PACKET_LENGTH,
            kermit_window_size: DEFAULT_KERMIT_WINDOW_SIZE,
            kermit_block_check_type: DEFAULT_KERMIT_BLOCK_CHECK_TYPE,
            kermit_long_packets: DEFAULT_KERMIT_LONG_PACKETS,
            kermit_sliding_windows: DEFAULT_KERMIT_SLIDING_WINDOWS,
            kermit_streaming: DEFAULT_KERMIT_STREAMING,
            kermit_attribute_packets: DEFAULT_KERMIT_ATTRIBUTE_PACKETS,
            kermit_repeat_compression: DEFAULT_KERMIT_REPEAT_COMPRESSION,
            kermit_8bit_quote: DEFAULT_KERMIT_8BIT_QUOTE.into(),
            kermit_resume_partial: DEFAULT_KERMIT_RESUME_PARTIAL,
            kermit_resume_max_age_hours: DEFAULT_KERMIT_RESUME_MAX_AGE_HOURS,
            kermit_locking_shifts: DEFAULT_KERMIT_LOCKING_SHIFTS,
            kermit_wait_for_receiver: DEFAULT_KERMIT_WAIT_FOR_RECEIVER,
            allow_atdt_kermit: DEFAULT_ALLOW_ATDT_KERMIT,
            allow_peer_dial: DEFAULT_ALLOW_PEER_DIAL,
            kermit_server_enabled: DEFAULT_KERMIT_SERVER_ENABLED,
            kermit_server_port: DEFAULT_KERMIT_SERVER_PORT,
            ftp_enabled: DEFAULT_FTP_ENABLED,
            ftp_port: DEFAULT_FTP_PORT,
            ftp_passive_ports: DEFAULT_FTP_PASSIVE_PORTS.into(),
            addons_enabled: DEFAULT_ADDONS_ENABLED,
            addon_display: DEFAULT_ADDON_DISPLAY.into(),
            addons_disabled: DEFAULT_ADDONS_DISABLED.into(),
            punter_block_size: DEFAULT_PUNTER_BLOCK_SIZE,
            punter_negotiation_timeout: DEFAULT_PUNTER_NEGOTIATION_TIMEOUT,
            punter_block_timeout: DEFAULT_PUNTER_BLOCK_TIMEOUT,
            punter_max_retries: DEFAULT_PUNTER_MAX_RETRIES,
            punter_max_bad_rounds: DEFAULT_PUNTER_MAX_BAD_ROUNDS,
            punter_negotiation_retry_interval: DEFAULT_PUNTER_NEGOTIATION_RETRY_INTERVAL,
            punter_hangup_on_failure: DEFAULT_PUNTER_HANGUP_ON_FAILURE,
            web_enabled: DEFAULT_WEB_ENABLED,
            web_port: DEFAULT_WEB_PORT,
            cpm_emu_enabled: DEFAULT_CPM_EMU_ENABLED,
            cpm_screen_input: DEFAULT_CPM_SCREEN_INPUT,
            cpm_joystick: DEFAULT_CPM_JOYSTICK,
            cpm_boot_speed: DEFAULT_CPM_BOOT_SPEED.to_string(),
            cpm_boot_writable: DEFAULT_CPM_BOOT_WRITABLE,
            open_screen_after_restart: false,
            disable_gateway_connections: DEFAULT_DISABLE_GATEWAY_CONNECTIONS,
            cpm_emu_max_minstr: DEFAULT_CPM_EMU_MAX_MINSTR,
            cpm_emu_uart: crate::cpm::uart::DEFAULT_UART.to_string(),
            cpm_mounts: String::new(),
            cpm_boot_image: String::new(),
            cpm_boot_machine: crate::cpm::console::AUTO_MACHINE.to_string(),
            cpm_boot_rom: crate::cpm::rom::ROM_OFF.to_string(),
            cpm_boot_backspace: crate::cpm::boot::DEFAULT_BACKSPACE.to_string(),
            cpm_printer: crate::cpm::printer::DEFAULT_PRINTER.to_string(),
            cpm_printer_port: crate::cpm::printer::DEFAULT_PRINTER_PORT.to_string(),
            cpm_printer_autolf: crate::cpm::printer::DEFAULT_PRINTER_AUTOLF.to_string(),
            cpm_cpu: crate::cpm::cpu::DEFAULT_CPU.to_string(),
            cpm_emu_modem: CpmModemProfile::default(),
            serial_a: SerialPortConfig::default(),
            serial_b: SerialPortConfig::default(),
            ssh_enabled: DEFAULT_SSH_ENABLED,
            ssh_port: DEFAULT_SSH_PORT,
            ssh_gateway_auth: DEFAULT_SSH_GATEWAY_AUTH.into(),
            gateway_role: DEFAULT_GATEWAY_ROLE.into(),
            master_accept_relays: DEFAULT_MASTER_ACCEPT_RELAYS,
            allow_relay_kermit: DEFAULT_ALLOW_RELAY_KERMIT,
            slave_master_host: String::new(),
            slave_master_port: DEFAULT_SLAVE_MASTER_PORT,
            slave_master_username: String::new(),
            slave_master_password: String::new(),
            relay_transport: DEFAULT_RELAY_TRANSPORT.into(),
        }
    }
}

impl Config {
    /// Borrow the per-port settings for `id`.
    pub fn port(&self, id: SerialPortId) -> &SerialPortConfig {
        match id {
            SerialPortId::A => &self.serial_a,
            SerialPortId::B => &self.serial_b,
        }
    }

    /// Mutably borrow the per-port settings for `id`.
    pub fn port_mut(&mut self, id: SerialPortId) -> &mut SerialPortConfig {
        match id {
            SerialPortId::A => &mut self.serial_a,
            SerialPortId::B => &mut self.serial_b,
        }
    }

    /// Is this a master that wants relays but cannot possibly accept one?
    ///
    /// The SSH relay listens on the SSH server's port, so `master_accept_relays`
    /// is inert while `ssh_enabled` is false — a slave has nothing to connect to.
    /// The `relay_transport` check matters because the (unimplemented) raw
    /// transport would not ride SSH, so warning about SSH would then be wrong.
    ///
    /// One method rather than the condition open-coded per surface: the startup
    /// warning and the telnet / web / GUI screens all ask this, so they cannot
    /// disagree about when to complain.  (Learned from the log-file keys, where
    /// three copies of an "is it on?" rule did drift apart.)
    pub fn relays_blocked_by_ssh_off(&self) -> bool {
        self.gateway_role == "master"
            && self.master_accept_relays
            && self.relay_transport == "ssh"
            && !self.ssh_enabled
    }

    /// One-line explanation of the current gateway terminal-geometry setting,
    /// for the web and GUI panels that both show it under Server → More.
    ///
    /// Written once rather than per surface, for the reason
    /// `relays_blocked_by_ssh_off` above exists: the two copies of the
    /// log-file hint had already drifted (one said "the console above only",
    /// which was wrong inside a popup) before they were collapsed into
    /// `logger::log_state_hint`.  The telnet UI is deliberately not a caller —
    /// it has a full paginated help page, not a one-liner.
    ///
    /// Both dimensions are arguments rather than read from `self` so the GUI's
    /// hint tracks a half-typed field instead of the last saved value — the
    /// same reason `log_state_hint` takes its numbers.
    pub fn gateway_term_hint(width: u16, height: u16) -> String {
        match (width, height) {
            (0, 0) => "Auto: the size your client reports via NAWS, else 40x25 \
                       for PETSCII and 80x24 for ANSI/ASCII. Set these when a \
                       client cannot report its real size — a C64 running CCGMS \
                       in ASCII mode is detected as ANSI and would be told it \
                       has 80 columns for a 40-column screen."
                .to_string(),
            (w, 0) => format!(
                "Reporting {w} columns to the remote; rows stay automatic. \
                 A wrong width misplaces line wrap, backspace and tab \
                 completion past the real margin."
            ),
            (0, h) => format!(
                "Reporting {h} rows to the remote; width stays automatic \
                 (client NAWS, else the terminal-type default)."
            ),
            (w, h) => format!(
                "Reporting {w}x{h} to the remote, overriding whatever the \
                 client negotiated. Set both to 0 for automatic."
            ),
        }
    }

    /// Resolve `gui_zoom` to an absolute pixels-per-point override for the
    /// desktop GUI.  `None` means "auto" (empty or the literal `auto`) — let
    /// egui follow the monitor's own scale factor.  A parsed number is clamped
    /// to [`GUI_ZOOM_MIN`]..=[`GUI_ZOOM_MAX`] so a stray value can't render the
    /// console unusably tiny or huge.
    pub fn gui_zoom_factor(&self) -> Option<f32> {
        let v = self.gui_zoom.trim();
        if v.is_empty() || v.eq_ignore_ascii_case("auto") {
            return None;
        }
        v.parse::<f32>()
            .ok()
            .filter(|z| z.is_finite())
            .map(|z| z.clamp(GUI_ZOOM_MIN, GUI_ZOOM_MAX))
    }
}

/// Global config singleton. Protected by a Mutex so it can be updated at
/// runtime (e.g. when `update_config_value` persists a changed setting).
static CONFIG: Mutex<Option<Config>> = Mutex::new(None);

/// Upper bounds of the transfer protocols' timeout and retry keys -- the
/// ranges the telnet Configuration menu offers.  Only that menu bounded them:
/// the web page, the desktop window and a hand-edited `egateway.conf` took any
/// value of 1 or more, and a deadline computed as `Instant::now() +
/// Duration::from_secs(n)` **panics** for an absurd `n`, ending the session
/// (at the start of every ZMODEM transfer for its negotiation timeout).  All
/// three now agree because the writer and the reader clamp, not the editors.
pub const TRANSFER_NEGOTIATION_TIMEOUT_MAX: u64 = 300;
/// See [`TRANSFER_NEGOTIATION_TIMEOUT_MAX`].
pub const TRANSFER_RETRY_INTERVAL_MAX: u64 = 60;
/// See [`TRANSFER_NEGOTIATION_TIMEOUT_MAX`].  Block, frame and packet timeouts.
pub const TRANSFER_BLOCK_TIMEOUT_MAX: u64 = 120;
/// See [`TRANSFER_NEGOTIATION_TIMEOUT_MAX`].  XMODEM, ZMODEM and Punter retries.
pub const TRANSFER_MAX_RETRIES_MAX: u32 = 100;
/// See [`TRANSFER_NEGOTIATION_TIMEOUT_MAX`].  Kermit's own retry ceiling.
pub const KERMIT_MAX_RETRIES_MAX: u32 = 20;
/// See [`TRANSFER_NEGOTIATION_TIMEOUT_MAX`].  The Kermit server's idle wait,
/// re-armed at every command as a deadline the same way.  `0` stays `0`: it
/// is the deliberate "no idle timeout", and is not raised to a minimum.
pub const KERMIT_IDLE_TIMEOUT_MAX: u64 = 86_400;
/// See [`TRANSFER_NEGOTIATION_TIMEOUT_MAX`].  Punter's bad-block limit: past
/// this a hopeless line was retried practically for ever.
pub const PUNTER_MAX_BAD_ROUNDS_MAX: u32 = 1000;
/// See [`TRANSFER_NEGOTIATION_TIMEOUT_MAX`].  A year, in hours.
pub const KERMIT_RESUME_MAX_AGE_HOURS_MAX: u32 = 8760;

impl Config {
    /// Hold every transfer timeout and retry key inside the telnet menu's
    /// range (each is already at least 1 by the time it gets here; `max(1)`
    /// keeps that true for a struct built by hand).  Called by the reader, by
    /// [`save_config`] (the desktop) and by [`update_config_values`] (telnet,
    /// web) -- see [`TRANSFER_NEGOTIATION_TIMEOUT_MAX`].
    pub fn clamp_transfer_limits(&mut self) {
        let secs = |v: &mut u64, max: u64| *v = (*v).clamp(1, max);
        secs(&mut self.xmodem_negotiation_timeout, TRANSFER_NEGOTIATION_TIMEOUT_MAX);
        secs(&mut self.zmodem_negotiation_timeout, TRANSFER_NEGOTIATION_TIMEOUT_MAX);
        secs(&mut self.punter_negotiation_timeout, TRANSFER_NEGOTIATION_TIMEOUT_MAX);
        secs(&mut self.kermit_negotiation_timeout, TRANSFER_NEGOTIATION_TIMEOUT_MAX);
        secs(&mut self.xmodem_negotiation_retry_interval, TRANSFER_RETRY_INTERVAL_MAX);
        secs(&mut self.zmodem_negotiation_retry_interval, TRANSFER_RETRY_INTERVAL_MAX);
        secs(&mut self.punter_negotiation_retry_interval, TRANSFER_RETRY_INTERVAL_MAX);
        secs(&mut self.xmodem_block_timeout, TRANSFER_BLOCK_TIMEOUT_MAX);
        secs(&mut self.zmodem_frame_timeout, TRANSFER_BLOCK_TIMEOUT_MAX);
        secs(&mut self.punter_block_timeout, TRANSFER_BLOCK_TIMEOUT_MAX);
        secs(&mut self.kermit_packet_timeout, TRANSFER_BLOCK_TIMEOUT_MAX);
        self.xmodem_max_retries = self.xmodem_max_retries.clamp(1, TRANSFER_MAX_RETRIES_MAX as usize);
        self.zmodem_max_retries = self.zmodem_max_retries.clamp(1, TRANSFER_MAX_RETRIES_MAX);
        self.punter_max_retries = self.punter_max_retries.clamp(1, TRANSFER_MAX_RETRIES_MAX);
        self.kermit_max_retries = self.kermit_max_retries.clamp(1, KERMIT_MAX_RETRIES_MAX);
        self.kermit_idle_timeout = self.kermit_idle_timeout.min(KERMIT_IDLE_TIMEOUT_MAX);
        self.punter_max_bad_rounds = self.punter_max_bad_rounds.clamp(1, PUNTER_MAX_BAD_ROUNDS_MAX);
        self.kermit_resume_max_age_hours =
            self.kermit_resume_max_age_hours.clamp(1, KERMIT_RESUME_MAX_AGE_HOURS_MAX);
        // Not a transfer key, but the same hazard: it is added to a clock, and
        // a number past the clock's range panics.  0 stays "never".
        self.idle_timeout_secs = self.idle_timeout_secs.min(IDLE_TIMEOUT_SECS_MAX);
    }
}

/// Get a clone of the current configuration.
pub fn get_config() -> Config {
    let guard = CONFIG.lock().unwrap_or_else(|e| e.into_inner());
    guard.clone().unwrap_or_default()
}

/// Read the two boolean flags the telnet accept loop consults on every
/// inbound connection without cloning the full Config (which allocates
/// ~20 owned Strings per call).  Returned as a `(security_enabled,
/// disable_ip_safety)` tuple so the gating expression in the listener
/// stays a single live read under one Mutex acquisition.
pub fn get_security_flags() -> (bool, bool, bool) {
    let guard = CONFIG.lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_ref() {
        Some(cfg) => (
            cfg.security_enabled,
            cfg.disable_ip_safety,
            cfg.disable_gateway_connections,
        ),
        None => (
            DEFAULT_SECURITY_ENABLED,
            DEFAULT_DISABLE_IP_SAFETY,
            DEFAULT_DISABLE_GATEWAY_CONNECTIONS,
        ),
    }
}

/// Read the per-IP connection rate limit without cloning the full Config.
/// Consulted on every telnet and SSH accept, so it avoids the ~20-String
/// allocation `get_config()` would cost under an accept flood -- which is
/// precisely the condition this limit exists to survive.  Mirrors
/// [`get_security_flags`].
pub fn get_conn_rate() -> (u32, std::time::Duration) {
    let guard = CONFIG.lock().unwrap_or_else(|e| e.into_inner());
    let (max, secs) = match guard.as_ref() {
        Some(cfg) => (cfg.conn_rate_max, cfg.conn_rate_window_secs),
        None => (DEFAULT_CONN_RATE_MAX, DEFAULT_CONN_RATE_WINDOW_SECS),
    };
    (max, std::time::Duration::from_secs(secs))
}

/// Read the gateway-debug trace flag without cloning the full Config.
/// Consulted by the serial `+++` escape diagnostics on every read, so it
/// avoids the ~20-String allocation `get_config()` would cost.  Mirrors
/// the "Gateway Debug Trace" toggle in the menu/GUI/web config.
pub fn get_gateway_debug() -> bool {
    let guard = CONFIG.lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_ref() {
        Some(cfg) => cfg.gateway_debug,
        None => DEFAULT_GATEWAY_DEBUG,
    }
}

/// Load (or create) the configuration file and store it in the global singleton.
pub fn load_or_create_config() -> Config {
    let path = config_file_path();
    let cfg = if Path::new(&path).exists() {
        match read_config_file_checked(&path) {
            Ok(from_file) => {
                let mut cfg = keep_unsaved_changes(&from_file);
                // **Migrate a cleartext password to a PBKDF2 hash.**  Every
                // release up to 1.0.0-RC1 stored it in the clear, so waiting
                // for the operator to change their password would leave it on
                // disk indefinitely.  This costs no extra write: the file is
                // rewritten just below anyway, to add any keys a new version
                // introduced.
                //
                // Only on the *existing file* path.  A first launch writes the
                // shipped default (`changeme`) in the clear, so the file
                // matches what `usermanual.html` documents, and the very next
                // start migrates it -- a published placeholder is not a secret,
                // and keeping the documented default writable matters more.
                //
                // Announced rather than silent, because it is not reversible:
                // an operator who was reading the plaintext out of this file
                // for a slave's `slave_master_password` needs to know it has
                // gone.  If the rewrite fails (read-only file, wrong owner --
                // see `data_dir_ownership_lines`) the gateway keeps running on
                // the cleartext it already has rather than refusing to start.
                if crate::credential::needs_rehash(&cfg.password) {
                    crate::credential::hash_if_cleartext(&mut cfg.password);
                    if crate::credential::is_hashed(&cfg.password) {
                        glog!(
                            "Security: the password in {} was stored as plain text and has been \
                             rewritten as a PBKDF2 hash. It can no longer be read back out of \
                             the file -- if you need it for a slave's slave_master_password, use \
                             the password you set rather than copying the file's value.",
                            CONFIG_FILE
                        );
                    }
                }
                // Rewrite to ensure all keys are present.  If that fails, the
                // file is behind only if it was before: otherwise the settings
                // came out of it.
                let written = write_config_file(&path, &cfg);
                if let Err(e) = &written {
                    glog!("Warning: {}", e);
                }
                let mut behind = unsaved_base();
                *behind = behind.take().filter(|_| written.is_err()).map(|_| from_file);
                drop(behind);
                cfg
            }
            Err(e) => {
                // An existing config we cannot read must NOT be silently
                // overwritten with defaults — that would downgrade a secured
                // gateway to security-off / password "changeme" on a corrupt/
                // non-UTF-8/empty file or a transient permission blip.
                //
                // On a RELOAD (SIGHUP re-runs this) we already hold a good
                // in-memory config, so keep running on it — mirroring
                // `update_config_values`' "keeping current settings" — rather
                // than dying (which, under systemd `Restart=on-failure`, could
                // restart-storm). Only on FIRST startup, with nothing to fall
                // back to, do we fail loud and leave the file for the operator.
                let existing = CONFIG.lock().unwrap_or_else(|p| p.into_inner()).clone();
                match resolve_unreadable_existing_config(existing) {
                    Ok(kept) => {
                        glog!(
                            "Warning: {} could not be re-read ({}); keeping current settings.",
                            CONFIG_FILE, e
                        );
                        return kept;
                    }
                    Err(()) => refuse_unreadable_config(&path, &e),
                }
            }
        }
    } else {
        // No file, but settings that never reached it: those, not the defaults.
        let running = CONFIG.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let unsaved = running.filter(|_| file_is_behind());
        let what = if unsaved.is_some() { "Wrote the unsaved settings to" } else { "Created default configuration:" };
        let cfg = unsaved.unwrap_or_default();
        match write_config_file(&path, &cfg) {
            Ok(()) => {
                *unsaved_base() = None;
                glog!("{} {}", what, CONFIG_FILE);
            }
            Err(e) => glog!("Warning: {}", e),
        }
        cfg
    };

    let mut guard = CONFIG.lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some(cfg.clone());
    cfg
}

/// Stop the process over an existing `egateway.conf` that cannot be read,
/// saying why when that can be told.  Never falls back to defaults: that would
/// downgrade a secured gateway to security off and the published password.
fn refuse_unreadable_config(path: &str, e: &std::io::Error) -> ! {
    glog!("FATAL: {} exists but could not be read: {}", CONFIG_FILE, e);
    glog!("       Refusing to start rather than fall back to");
    glog!("       insecure defaults.");
    // Why it happened, when we can tell — a permission error on a file
    // somebody else owns is almost always the sudo-once trap.
    let (uid, name) = current_owner_identity();
    for line in unreadable_config_diagnosis(e.kind(), file_owner_uid(path), uid, name.as_deref()) {
        glog!("{}", line);
    }
    std::process::exit(1);
}

/// Read the configuration **without writing anything**, and store it in the
/// global singleton.
///
/// For a launch that does not own the data directory -- a second copy that
/// found the instance lock held.  `load_or_create_config` rewrites the file on
/// every call (to add new keys, and to hash a cleartext password), and doing
/// that from a copy that then backs off loses a save the running copy made in
/// the meantime, and -- from an older binary -- drops every key it does not
/// know.  The file belongs to whoever holds the lock.  So: no create, no
/// rewrite, no migration; a missing file answers the defaults, in memory only.
///
/// **An existing file it cannot read is refused exactly as
/// `load_or_create_config` refuses it**, not answered with defaults.  The
/// defaults say `enable_console = true`, so a copy reading them would offer
/// Take Over on a box whose real file says headless -- and if the operator
/// took over, the running copy would stand down and this one would then die
/// on the same unreadable file, leaving no gateway at all.
pub fn load_config_read_only() -> Config {
    let path = config_file_path();
    let cfg = match read_config_without_writing(&path) {
        Ok(cfg) => cfg,
        Err(e) => refuse_unreadable_config(&path, &e),
    };
    let mut guard = CONFIG.lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some(cfg.clone());
    cfg
}

/// The decision inside [`load_config_read_only`]: a missing file is the
/// defaults, an existing one is read or is an error.
fn read_config_without_writing(path: &str) -> std::io::Result<Config> {
    if Path::new(path).exists() {
        read_config_file_checked(path)
    } else {
        Ok(Config::default())
    }
}

/// Put `cfg` in the global singleton and hand back what was there.
///
/// Test-only, and **in memory only** — it does not touch `egateway.conf`, which
/// is the whole point: a test that needs `get_config()` to answer differently
/// should not rewrite the operator's file to ask the question.
/// `update_config_value` would.
///
/// The caller must hold [`CONFIG_TEST_LOCK`] and put the old value back, for
/// the reason that lock exists: this state is process-wide and any test that
/// reads the config races one that changes it.
#[cfg(test)]
pub(crate) fn swap_config_for_test(cfg: Option<Config>) -> Option<Config> {
    let mut guard = CONFIG.lock().unwrap_or_else(|e| e.into_inner());
    std::mem::replace(&mut *guard, cfg)
}

/// Decide what `load_or_create_config` does when an existing config file can't
/// be read: keep the already-loaded config if we have one (a reload — don't
/// take the service down over a transient/corrupt-file blip), or signal a
/// fail-loud exit when there's nothing to fall back to (first startup — never
/// silently run on insecure defaults). Pure so it can be unit-tested without
/// touching the global singleton or `process::exit`.
fn resolve_unreadable_existing_config(existing: Option<Config>) -> Result<Config, ()> {
    match existing {
        Some(cfg) => Ok(cfg),
        None => Err(()),
    }
}

/// The closing lines of the FATAL above: what to actually *do* about a config
/// file we cannot read.
///
/// **Refusing to start is right; "fix or remove the file" was not enough.**
/// One cause dominates in the field and the old wording never named it: the
/// gateway was run once under `sudo` -- typically to reach a serial device for
/// the modem before a `dialout` group change had taken effect in the operator's
/// session -- and that run left `egateway.conf` owned by root at mode `0600`.
/// The mode is deliberate (the file holds the gateway password and the Groq
/// key), but root-owned plus `0600` means the operator's own account cannot so
/// much as read it, so every later launch hits this path and the gateway looks
/// like a program that requires root. Reported 2026-08-19 and reproduced with
/// the shipped AppImage; disabling the serial ports cannot help, because that
/// setting lives inside the file that cannot be read.
///
/// **And of the two remedies the old line offered, one was destructive.**
/// `remove the file` discards every setting the operator has; `chown` restores
/// access and keeps them. So when the owner is the explanation, say so and
/// name the non-destructive fix.
///
/// Pure, and takes the ids rather than reading them, so all four branches are
/// testable on any platform -- including the Windows case, where there are no
/// uids and the generic advice is all there is.
fn unreadable_config_diagnosis(
    kind: std::io::ErrorKind,
    file_owner: Option<u32>,
    our_uid: Option<u32>,
    our_name: Option<&str>,
) -> Vec<String> {
    // Ownership only explains a *permission* error, and only when the owner is
    // somebody else.  A corrupt file or an I/O error gets the generic advice.
    if kind == std::io::ErrorKind::PermissionDenied
        && let (Some(owner), Some(us)) = (file_owner, our_uid)
        && owner != us
    {
        let us_desc = match our_name {
            Some(n) => format!("{n} (uid {us})"),
            None => format!("uid {us}"),
        };
        // Root is the sudo trap and gets the chown; any other owner is another
        // account's installation -- the shipped systemd unit runs as its own
        // service user -- and telling an operator to chown *that* would break
        // whatever is using it.  Same split as `data_dir_ownership_lines`.
        if owner != 0 {
            return vec![
                format!(
                    "       The file is owned by uid {owner}, but this is running as {us_desc}."
                ),
                "       That is another account's configuration — a gateway running as its"
                    .to_string(),
                "       own service user keeps its files exactly like this. Run as that"
                    .to_string(),
                "       account, or start this copy from a directory of your own.".to_string(),
            ];
        }
        return vec![
            format!("       The file is owned by root, but this is running as {us_desc}."),
            "       A single run under sudo does this. The config is written 0600".to_string(),
            "       because it holds your password and API key, so root's copy is".to_string(),
            "       unreadable to your own account — and every setting in it,".to_string(),
            "       including the serial ports, is out of reach until that is fixed.".to_string(),
            "       Fix the owner rather than deleting the file, which would discard".to_string(),
            "       your configuration:".to_string(),
            chown_advice(us, our_name),
        ];
    }
    vec!["       Fix or remove the file, then restart.".to_string()]
}

/// The one command that undoes a `sudo` run, addressed to whoever we are.
///
/// **The folder, not one file.** A root run leaves the lock file, the log and
/// the SSH host key behind as well, so fixing only the config trades the FATAL
/// for a regenerated host key and a log that cannot be written -- and the
/// operator is back with a second, stranger problem. Written once and shared by
/// every message that offers it, because three copies of a `chown` line is
/// three chances to name a different path.
///
/// Numeric when we have no login name: `chown 1000` is always valid, whereas a
/// guessed username may not be.
fn chown_advice(our_uid: u32, our_name: Option<&str>) -> String {
    let target = our_name.map(str::to_string).unwrap_or_else(|| our_uid.to_string());
    format!("           sudo chown -R {target} {DATA_DIR}")
}

/// Why a path *inside* the data directory is refused, when ownership explains
/// it.  Empty when it does not, so the caller keeps no rule of its own.
///
/// **One directory now breaks three startup paths, and only one of them used to
/// say why.** Everything the gateway creates lives in [`DATA_DIR`], so a single
/// `sudo` run leaves root-owned files across all of it -- and the *first* thing
/// a later launch touches is not the config at all, it is the instance lock.
/// `unreadable_config_diagnosis` was written for exactly this cause and was
/// unreachable in it: the launch died at `could not claim the data directory`,
/// which names no cause and reads like a second copy is holding the ports.
/// Measured 2026-08-20 with a root-owned lock file.
///
/// Pure, and takes the ids rather than reading them, so every branch is
/// testable on any platform -- including the Windows case, where there are no
/// uids and there is nothing to say.
///
/// `subject` names what was actually stat'd -- "the lock file", "the data
/// directory", "its parent directory". Passed in rather than assumed, because
/// the caller does not always get to ask about the thing it was refused: a
/// missing lock file has no owner, so the question falls back to the directory,
/// and a message that then said "the lock file is owned by root" would be
/// describing a file that does not exist.
pub(crate) fn data_dir_ownership_lines(
    kind: std::io::ErrorKind,
    subject: &str,
    path_owner: Option<u32>,
    our_uid: Option<u32>,
    our_name: Option<&str>,
) -> Vec<String> {
    if kind == std::io::ErrorKind::PermissionDenied
        && let (Some(owner), Some(us)) = (path_owner, our_uid)
        && owner != us
    {
        let us_desc = match our_name {
            Some(n) => format!("{n} (uid {us})"),
            None => format!("uid {us}"),
        };
        // **Root is the sudo trap; any other owner is somebody else's install.**
        // The first version told the sudo story whatever the owner's uid was,
        // and ended with a `chown` -- which for a directory belonging to a
        // *service account* is advice that breaks the service. The shipped
        // systemd unit runs as `User=ethernetgateway` out of
        // `/var/lib/ethernetgateway`, so an operator who runs the binary by hand
        // in that directory hits exactly this, and must not be told to take the
        // service's files away from it.
        if owner == 0 {
            return vec![
                format!("       {subject} is owned by root, but this is running as {us_desc}."),
                "       A single run under sudo does this: everything the gateway creates"
                    .to_string(),
                "       lives in one directory, so one root run leaves the whole of it —"
                    .to_string(),
                "       the lock file, the configuration, the log and the transfer tree —"
                    .to_string(),
                "       out of reach of your own account. Hand it back:".to_string(),
                chown_advice(us, our_name),
            ];
        }
        return vec![
            format!("       {subject} is owned by uid {owner}, but this is running as {us_desc}."),
            "       That is another account's data directory, not one this account".to_string(),
            "       left behind — a gateway running as its own service user keeps its"
                .to_string(),
            "       files exactly like this. Run as that account, or start this copy".to_string(),
            "       from a directory of your own; changing the owner would take the".to_string(),
            "       directory away from whatever is using it.".to_string(),
        ];
    }
    Vec::new()
}

/// The uid owning `path`, if it can be determined.
///
/// `stat` needs search permission on the *directory*, not read permission on
/// the file, so this answers even for the `0600` file we were just refused.
#[cfg(unix)]
pub(crate) fn file_owner_uid(path: impl AsRef<std::path::Path>) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path.as_ref()).ok().map(|m| m.uid())
}

#[cfg(not(unix))]
pub(crate) fn file_owner_uid(_path: impl AsRef<std::path::Path>) -> Option<u32> {
    None
}

/// This process's effective uid, and the login name if the environment offers
/// one.  `None` off Unix, where the ownership diagnosis does not apply.
#[cfg(unix)]
pub(crate) fn current_owner_identity() -> (Option<u32>, Option<String>) {
    // SAFETY: `geteuid` takes no arguments, cannot fail, and touches no memory
    // we own; it is unsafe only because it is an `extern "C"` call.
    let uid = unsafe { libc::geteuid() };
    let name = std::env::var("USER").ok().filter(|n| !n.trim().is_empty());
    (Some(uid), name)
}

#[cfg(not(unix))]
pub(crate) fn current_owner_identity() -> (Option<u32>, Option<String>) {
    (None, None)
}

/// Whether this process is running with root's privileges, and -- when `sudo`
/// says so -- the account that escalated.
///
/// **`sudo_user` is the signal that matters, not `is_root` alone.** A machine
/// that always runs the gateway as root (a system service, a root login) is
/// doing nothing wrong and will never hit the ownership trap: root writes the
/// files and root reads them back. The dangerous shape is a *temporary*
/// escalation, because the operator is coming back as themselves afterwards --
/// and `SUDO_USER` names exactly who, which turns a vague caution into the one
/// account to hand the files back to.
#[cfg(unix)]
pub fn detect_elevation() -> (bool, Option<String>) {
    // SAFETY: see `current_owner_identity` — a no-argument libc call.
    let is_root = unsafe { libc::geteuid() } == 0;
    let sudo_user = std::env::var("SUDO_USER").ok().filter(|n| !n.trim().is_empty());
    (is_root, sudo_user)
}

#[cfg(not(unix))]
pub fn detect_elevation() -> (bool, Option<String>) {
    (false, None)
}

/// The group a Linux system uses to gate serial devices, or `None` on a
/// platform that does not work that way.
///
/// Linux only. macOS does not gate a `/dev/cu.*` behind a group, and Windows
/// has no concept of one, so on both the advice stays general rather than
/// naming something the operator cannot find.
pub fn serial_access_group() -> Option<&'static str> {
    if cfg!(target_os = "linux") { Some("dialout") } else { None }
}

/// What a root session needs to be told *before* it writes anything here.
///
/// **This is the same trap `unreadable_config_diagnosis` explains after the
/// fact, warned about while it can still be avoided.** The reported failure --
/// "the gateway will not run unless I use root" -- began with a single `sudo`
/// run for a serial port, and by the time the operator sees the FATAL the
/// damage is already on disk and the cause is a day behind them.
///
/// Empty when there is nothing to warn about, so the caller has no rule of its
/// own to get wrong; the GUI banner and the startup log both render whatever
/// this returns, because a warning duplicated in two places is a warning that
/// will disagree with itself.
pub fn elevation_warning_lines(
    is_root: bool,
    sudo_user: Option<&str>,
    serial_group: Option<&str>,
) -> Vec<String> {
    if !is_root {
        return Vec::new();
    }
    let mut lines = Vec::new();
    match sudo_user {
        Some(user) => {
            lines.push(format!("Running as root via sudo, invoked by {user}."));
            lines.push(format!(
                "Anything written here is owned by root and mode 0600, including {CONFIG_FILE}, \
                 so {user} will not be able to read it."
            ));
            lines.push(format!(
                "The gateway then refuses to start for {user} at all, rather than overwrite a \
                 config it cannot read — which looks like a program that requires root."
            ));
            // **The group is Linux's, so it is passed in rather than written
            // in.** `dialout` is how Linux gates a serial device; macOS has no
            // such group (a `/dev/cu.*` is not group-gated the same way), and
            // naming it there would send a Mac operator looking for something
            // that does not exist. The caller names the platform's group, or
            // none, and the sentence adapts.
            match serial_group {
                Some(group) => lines.push(format!(
                    "If root was only for a serial port, {user} does not need it: add {user} to \
                     the {group} group and log out and back in, since a group only applies to a \
                     new login."
                )),
                None => lines.push(format!(
                    "If root was only for a serial port, {user} probably does not need it — \
                     check that account's access to the port itself instead."
                )),
            }
            // One directory is now the whole answer -- everything we create
            // lives in it, so there is no list of filenames to keep in step
            // with here (the old one had already drifted: it named `transfer`
            // and the host key by hand).
            lines.push(format!(
                "To hand it back afterwards:  sudo chown -R {user} {DATA_DIR}"
            ));
        }
        None => {
            lines.push("Running as root.".to_string());
            lines.push(format!(
                "Anything written here is owned by root and mode 0600, including {CONFIG_FILE}."
            ));
            lines.push(
                "That is fine if this machine always runs the gateway as root. If you intend to \
                 run it as an ordinary user later, that account will not be able to read the \
                 config and the gateway will refuse to start for it — chown this directory back \
                 to that account first."
                    .to_string(),
            );
        }
    }
    lines
}

/// Parse a config file into a `Config`, tolerating an unreadable file by
/// returning defaults (with a warning).  A best-effort read that is only
/// used by tests now — every runtime caller (startup and mid-run updates)
/// uses `read_config_file_checked` so an unreadable *existing* file is never
/// silently replaced with insecure defaults (see `load_or_create_config`).
#[cfg(test)]
fn read_config_file(path: &str) -> Config {
    match read_config_file_checked(path) {
        Ok(cfg) => cfg,
        Err(e) => {
            glog!("Warning: could not read {}: {}", path, e);
            Config::default()
        }
    }
}

/// A true/false value as somebody may have typed it into the file.  `None` for
/// anything that is neither.
fn parse_file_bool(value: &str) -> Option<bool> {
    match value.trim().trim_matches('"').to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Some(true),
        "false" | "no" | "off" | "0" | "" => Some(false),
        _ => None,
    }
}

/// A flag read from the file: anything that is not a yes is a no.
fn file_bool(value: &str) -> bool {
    parse_file_bool(value).unwrap_or(false)
}

/// `security_enabled`, which fails closed: `yes` used to read as false, so an
/// operator who had asked for a login got none, and the rewrite at start-up
/// then put `false` in the file.  A value that says neither asks for the login.
fn file_security_enabled(value: &str) -> bool {
    parse_file_bool(value).unwrap_or_else(|| {
        glog!("Warning: security_enabled = {:?} is neither true nor false; login is required", value);
        true
    })
}

/// Like `read_config_file`, but surfaces a read failure — missing file,
/// non-UTF-8 bytes, a permission/I/O error, or an existing file with no
/// recognizable `key = value` lines — as an `Err` instead of falling back to
/// defaults.  Per-key parsing stays lenient: missing or malformed individual
/// keys still resolve to their documented defaults.
fn read_config_file_checked(path: &str) -> std::io::Result<Config> {
    let content = std::fs::read_to_string(path)?;

    let mut map = HashMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = trimmed.split_once('=') {
            map.insert(key.trim().to_string(), value.trim().to_string());
        }
    }

    // An existing file that yields NO key=value pairs (empty, whitespace-only,
    // or comments-only) is treated as unreadable rather than parsed as "all
    // defaults" (M-12 residual).  Otherwise an external truncation to zero
    // bytes — or a file emptied before the fsync-before-rename fix landed —
    // would silently downgrade a secured gateway to security-off / password
    // "changeme" and get rewritten with those defaults.  A real config always
    // has at least one recognized key; a genuinely first-run install has no
    // file at all and takes the create-with-defaults path in the caller.
    if map.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "config file has no recognizable settings (empty or corrupt)",
        ));
    }

    let mut cfg = Config {
        telnet_enabled: map
            .get("telnet_enabled")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_TELNET_ENABLED),
        telnet_port: map
            .get("telnet_port")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u16| v >= 1)
            .unwrap_or(DEFAULT_TELNET_PORT),
        telnet_gateway_negotiate: map
            .get("telnet_gateway_negotiate")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_TELNET_GATEWAY_NEGOTIATE),
        telnet_gateway_raw: map
            .get("telnet_gateway_raw")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_TELNET_GATEWAY_RAW),
        telnet_gateway_cr_nul: map
            .get("telnet_gateway_cr_nul")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_TELNET_GATEWAY_CR_NUL),
        gateway_debug: map
            .get("gateway_debug")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_GATEWAY_DEBUG),
        gateway_petscii_translate: map
            .get("gateway_petscii_translate")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_GATEWAY_PETSCII_TRANSLATE),
        // No `>= 1` filter on either: 0 means "auto" and is the only way to
        // ask for it, so flooring these would make auto unreachable.
        gateway_term_width: map
            .get("gateway_term_width")
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_GATEWAY_TERM_WIDTH),
        gateway_term_height: map
            .get("gateway_term_height")
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_GATEWAY_TERM_HEIGHT),
        enable_console: map
            .get("enable_console")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_ENABLE_CONSOLE),
        // Missing key on an existing file => already-configured install: do NOT
        // run the wizard (see DEFAULT_SETUP_WIZARD_COMPLETED).  Only a config
        // file we create ourselves carries `false`.
        setup_wizard_completed: map
            .get("setup_wizard_completed")
            .map(|v| file_bool(v))
            .unwrap_or(true),
        welcome_first_shown: map
            .get("welcome_first_shown")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_WELCOME_FIRST_SHOWN),
        security_enabled: map
            .get("security_enabled")
            .map(|v| file_security_enabled(v))
            .unwrap_or(DEFAULT_SECURITY_ENABLED),
        disable_ip_safety: map
            .get("disable_ip_safety")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_DISABLE_IP_SAFETY),
        username: map
            .get("username")
            .filter(|v| !v.is_empty())
            .cloned()
            .unwrap_or_else(|| DEFAULT_USERNAME.into()),
        password: map
            .get("password")
            .filter(|v| !v.is_empty())
            .cloned()
            .unwrap_or_else(|| DEFAULT_PASSWORD.into()),
        transfer_dir: map
            .get("transfer_dir")
            .filter(|v| !v.is_empty())
            .cloned()
            .unwrap_or_else(|| DEFAULT_TRANSFER_DIR.into()),
        place_bundled_terminals: map
            .get("place_bundled_terminals")
            // `eq_ignore_ascii_case` like every other bool in this file --
            // and like `apply_config_key` for this same key, which is what
            // made the odd one out a real disagreement: a hand-edited
            // `= True` read as false at start-up and as true through the
            // config UIs, so the file and the live config differed about
            // the same text.
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_PLACE_BUNDLED_TERMINALS),
        gui_window_geometry: map
            .get("gui_window_geometry")
            .map(|v| v.trim().to_string())
            .unwrap_or_default(),
        gui_zoom: map
            .get("gui_zoom")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_GUI_ZOOM.into()),
        max_sessions: map
            .get("max_sessions")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &usize| v >= 1)
            .unwrap_or(DEFAULT_MAX_SESSIONS),
        idle_timeout_secs: map
            .get("idle_timeout_secs")
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_IDLE_TIMEOUT_SECS),
        conn_rate_max: map
            .get("conn_rate_max")
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_CONN_RATE_MAX),
        // A zero window would make every connection "inside" an empty window
        // and refuse the whole listener once the max is reached, so a bad
        // value falls back to the default rather than to zero.
        conn_rate_window_secs: map
            .get("conn_rate_window_secs")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u64| v >= 1)
            .unwrap_or(DEFAULT_CONN_RATE_WINDOW_SECS),
        // Missing or blank means the shipped default, which is what an upgrade
        // wants: the config it was written from named no model, and the model it
        // used has since been retired.
        ai_model: map
            .get("ai_model")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| crate::aichat::GROQ_MODEL.to_string()),
        groq_api_key: map
            .get("groq_api_key")
            .cloned()
            .unwrap_or_else(|| DEFAULT_GROQ_API_KEY.into()),
        browser_homepage: map
            .get("browser_homepage")
            .cloned()
            .unwrap_or_else(|| DEFAULT_BROWSER_HOMEPAGE.into()),
        // Prefer the current key; fall back to the legacy `weather_zip` so an
        // upgrading config keeps its saved location until the next save rewrites
        // it under `weather_location`.
        weather_location: map
            .get("weather_location")
            .or_else(|| map.get("weather_zip"))
            .cloned()
            .unwrap_or_else(|| DEFAULT_WEATHER_LOCATION.into()),
        weather_units: map
            .get("weather_units")
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| matches!(v.as_str(), "auto" | "us" | "metric"))
            .unwrap_or_else(|| DEFAULT_WEATHER_UNITS.into()),
        log_to_file: map
            .get("log_to_file")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_LOG_TO_FILE),
        log_file: map
            .get("log_file")
            .cloned()
            .unwrap_or_else(|| DEFAULT_LOG_FILE.into()),
        log_max_size_kb: map
            .get("log_max_size_kb")
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_LOG_MAX_SIZE_KB),
        log_max_files: map
            .get("log_max_files")
            .and_then(|v| v.parse().ok())
            .map(|v: u32| v.min(MAX_LOG_MAX_FILES))
            .unwrap_or(DEFAULT_LOG_MAX_FILES),
        verbose: map
            .get("verbose")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_VERBOSE),
        xmodem_negotiation_timeout: map
            .get("xmodem_negotiation_timeout")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u64| v >= 1)
            .unwrap_or(DEFAULT_XMODEM_NEGOTIATION_TIMEOUT),
        xmodem_block_timeout: map
            .get("xmodem_block_timeout")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u64| v >= 1)
            .unwrap_or(DEFAULT_XMODEM_BLOCK_TIMEOUT),
        xmodem_max_retries: map
            .get("xmodem_max_retries")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &usize| v >= 1)
            .unwrap_or(DEFAULT_XMODEM_MAX_RETRIES),
        xmodem_negotiation_retry_interval: map
            .get("xmodem_negotiation_retry_interval")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u64| v >= 1)
            .unwrap_or(DEFAULT_XMODEM_NEGOTIATION_RETRY_INTERVAL),
        zmodem_negotiation_timeout: map
            .get("zmodem_negotiation_timeout")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u64| v >= 1)
            .unwrap_or(DEFAULT_ZMODEM_NEGOTIATION_TIMEOUT),
        zmodem_frame_timeout: map
            .get("zmodem_frame_timeout")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u64| v >= 1)
            .unwrap_or(DEFAULT_ZMODEM_FRAME_TIMEOUT),
        zmodem_max_retries: map
            .get("zmodem_max_retries")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u32| v >= 1)
            .unwrap_or(DEFAULT_ZMODEM_MAX_RETRIES),
        zmodem_negotiation_retry_interval: map
            .get("zmodem_negotiation_retry_interval")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u64| v >= 1)
            .unwrap_or(DEFAULT_ZMODEM_NEGOTIATION_RETRY_INTERVAL),
        kermit_negotiation_timeout: map
            .get("kermit_negotiation_timeout")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u64| v >= 1)
            .unwrap_or(DEFAULT_KERMIT_NEGOTIATION_TIMEOUT),
        kermit_packet_timeout: map
            .get("kermit_packet_timeout")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u64| v >= 1)
            .unwrap_or(DEFAULT_KERMIT_PACKET_TIMEOUT),
        // No `>= 1` filter on the idle timeout — `0` is the explicit
        // "disable idle deadline" sentinel.  The server-mode dispatch
        // loop in `kermit_server_with_outcome` checks for 0 and skips
        // the read deadline entirely when set, so the peer can hold a
        // Kermit-server session open indefinitely without typing for
        // hours (useful when driving the gateway from a long-running
        // C-Kermit session that idles between commands).
        kermit_idle_timeout: map
            .get("kermit_idle_timeout")
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_KERMIT_IDLE_TIMEOUT),
        kermit_max_retries: map
            .get("kermit_max_retries")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u32| v >= 1)
            .unwrap_or(DEFAULT_KERMIT_MAX_RETRIES),
        kermit_max_packet_length: map
            .get("kermit_max_packet_length")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u16| (10..=9024).contains(&v))
            .unwrap_or(DEFAULT_KERMIT_MAX_PACKET_LENGTH),
        kermit_window_size: map
            .get("kermit_window_size")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u8| (1..=31).contains(&v))
            .unwrap_or(DEFAULT_KERMIT_WINDOW_SIZE),
        kermit_block_check_type: map
            .get("kermit_block_check_type")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u8| matches!(v, 1..=3))
            .unwrap_or(DEFAULT_KERMIT_BLOCK_CHECK_TYPE),
        kermit_long_packets: map
            .get("kermit_long_packets")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_KERMIT_LONG_PACKETS),
        kermit_sliding_windows: map
            .get("kermit_sliding_windows")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_KERMIT_SLIDING_WINDOWS),
        kermit_streaming: map
            .get("kermit_streaming")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_KERMIT_STREAMING),
        kermit_attribute_packets: map
            .get("kermit_attribute_packets")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_KERMIT_ATTRIBUTE_PACKETS),
        kermit_repeat_compression: map
            .get("kermit_repeat_compression")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_KERMIT_REPEAT_COMPRESSION),
        kermit_8bit_quote: map
            .get("kermit_8bit_quote")
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| matches!(v.as_str(), "auto" | "on" | "off"))
            .unwrap_or_else(|| DEFAULT_KERMIT_8BIT_QUOTE.into()),
        kermit_resume_partial: map
            .get("kermit_resume_partial")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_KERMIT_RESUME_PARTIAL),
        kermit_resume_max_age_hours: map
            .get("kermit_resume_max_age_hours")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u32| v >= 1)
            .unwrap_or(DEFAULT_KERMIT_RESUME_MAX_AGE_HOURS),
        kermit_locking_shifts: map
            .get("kermit_locking_shifts")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_KERMIT_LOCKING_SHIFTS),
        kermit_wait_for_receiver: map
            .get("kermit_wait_for_receiver")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_KERMIT_WAIT_FOR_RECEIVER),
        allow_atdt_kermit: map
            .get("allow_atdt_kermit")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_ALLOW_ATDT_KERMIT),
        allow_peer_dial: map
            .get("allow_peer_dial")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_ALLOW_PEER_DIAL),
        kermit_server_enabled: map
            .get("kermit_server_enabled")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_KERMIT_SERVER_ENABLED),
        kermit_server_port: map
            .get("kermit_server_port")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u16| v >= 1)
            .unwrap_or(DEFAULT_KERMIT_SERVER_PORT),
        ftp_enabled: map
            .get("ftp_enabled")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_FTP_ENABLED),
        ftp_port: map
            .get("ftp_port")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u16| v >= 1)
            .unwrap_or(DEFAULT_FTP_PORT),
        ftp_passive_ports: map
            .get("ftp_passive_ports")
            .map(|v| v.trim().to_string())
            .filter(|v| parse_passive_ports(v).is_some())
            .unwrap_or_else(|| DEFAULT_FTP_PASSIVE_PORTS.into()),
        addons_enabled: map
            .get("addons_enabled")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_ADDONS_ENABLED),
        addon_display: map
            .get("addon_display")
            .map(|v| v.trim().to_string())
            .filter(|v| valid_addon_display(v))
            .unwrap_or_else(|| DEFAULT_ADDON_DISPLAY.into()),
        addons_disabled: map
            .get("addons_disabled")
            .map(|v| normalize_addon_list(v))
            .unwrap_or_else(|| DEFAULT_ADDONS_DISABLED.into()),
        punter_block_size: map
            .get("punter_block_size")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u16| (8..=255).contains(&v))
            .unwrap_or(DEFAULT_PUNTER_BLOCK_SIZE),
        punter_negotiation_timeout: map
            .get("punter_negotiation_timeout")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u64| v >= 1)
            .unwrap_or(DEFAULT_PUNTER_NEGOTIATION_TIMEOUT),
        punter_block_timeout: map
            .get("punter_block_timeout")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u64| v >= 1)
            .unwrap_or(DEFAULT_PUNTER_BLOCK_TIMEOUT),
        punter_max_retries: map
            .get("punter_max_retries")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u32| v >= 1)
            .unwrap_or(DEFAULT_PUNTER_MAX_RETRIES),
        punter_max_bad_rounds: map
            .get("punter_max_bad_rounds")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u32| v >= 1)
            .unwrap_or(DEFAULT_PUNTER_MAX_BAD_ROUNDS),
        punter_negotiation_retry_interval: map
            .get("punter_negotiation_retry_interval")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u64| v >= 1)
            .unwrap_or(DEFAULT_PUNTER_NEGOTIATION_RETRY_INTERVAL),
        punter_hangup_on_failure: map
            .get("punter_hangup_on_failure")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_PUNTER_HANGUP_ON_FAILURE),
        web_enabled: map
            .get("web_enabled")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_WEB_ENABLED),
        web_port: map
            .get("web_port")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u16| v >= 1)
            .unwrap_or(DEFAULT_WEB_PORT),
        cpm_emu_enabled: map
            .get("cpm_emu_enabled")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_CPM_EMU_ENABLED),
        cpm_screen_input: map
            .get("cpm_screen_input")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_CPM_SCREEN_INPUT),
        cpm_joystick: map
            .get("cpm_joystick")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_CPM_JOYSTICK),
        cpm_boot_speed: map
            .get("cpm_boot_speed")
            .cloned()
            .unwrap_or_else(|| DEFAULT_CPM_BOOT_SPEED.to_string()),
        cpm_boot_writable: map
            .get("cpm_boot_writable")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_CPM_BOOT_WRITABLE),
        open_screen_after_restart: map
            .get("open_screen_after_restart")
            .map(|v| file_bool(v))
            .unwrap_or(false),
        disable_gateway_connections: map
            .get("disable_gateway_connections")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_DISABLE_GATEWAY_CONNECTIONS),
        // Clamped at the top, rejected at the bottom.  `0` has always meant
        // "unreadable, use the default" here and still does; a number above the
        // cap is a coherent wish and is granted as far as it goes.  See
        // [`MAX_CPM_EMU_MAX_MINSTR`].
        cpm_emu_max_minstr: map
            .get("cpm_emu_max_minstr")
            // As u64, so a number past u32 is capped like any other too-big
            // one rather than read as unreadable and reset.
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v >= 1)
            .map(|v| v.min(u64::from(MAX_CPM_EMU_MAX_MINSTR)) as u32)
            .unwrap_or(DEFAULT_CPM_EMU_MAX_MINSTR),
        // Missing means the default; *present* but unrecognised means `off`.
        // This is the key that closes the guest's way to the network, so a
        // hand-edited `OFF` or a typo has to fail closed: it used to fall back
        // to the default, a UART that dials out.  Case and spaces are forgiven
        // first, as for the other hand-edited keys.
        cpm_emu_uart: match map.get("cpm_emu_uart").map(|v| v.trim().to_ascii_lowercase()) {
            None => crate::cpm::uart::DEFAULT_UART.to_string(),
            Some(v) if crate::cpm::uart::is_valid_uart_key(&v) => v,
            // Said in the log, because off is also what the operator sees: a
            // profile name an older version wrote, or a typo, turns the modem
            // off, and nothing else would say why `ATDT` stopped answering.
            Some(v) => {
                glog!(
                    "Warning: cpm_emu_uart = {:?} names no modem profile; the CP/M virtual modem is off",
                    v
                );
                "off".to_string()
            }
        },
        cpm_mounts: map.get("cpm_mounts").cloned().unwrap_or_default(),
        cpm_boot_image: map.get("cpm_boot_image").cloned().unwrap_or_default(),
        // Missing means `auto`: a config written before this key existed gets
        // detection, which for every disk that booted then resolves to the
        // machine it already used -- proved in `test_detect_every_real_image`.
        // Validated like `cpm_emu_uart` above: a hand-edited `Auto` or a typo
        // would otherwise switch detection off with no message (it is not
        // `auto`, and it names no machine, so the boot falls back to the
        // Altair console), and the web select would show an option the file
        // does not hold until a Save quietly overwrote it.
        cpm_boot_machine: map
            .get("cpm_boot_machine")
            .filter(|v| crate::cpm::console::is_valid_machine_key(v))
            .cloned()
            .unwrap_or_else(|| crate::cpm::console::AUTO_MACHINE.to_string()),
        // Missing means `off`, which is also the default: a config written
        // before this key existed asked for no ROM, and loading one into an
        // upgrade's booted guest would move 2 KB of its memory under it.
        cpm_boot_rom: map
            .get("cpm_boot_rom")
            .cloned()
            .unwrap_or_else(|| crate::cpm::rom::ROM_OFF.to_string()),
        // Missing means the modern behaviour, which is a change for a config
        // written before this key existed -- deliberately, because that config
        // predates the fix and its owner is the person who reported the
        // reprinted characters.
        cpm_boot_backspace: map
            .get("cpm_boot_backspace")
            .cloned()
            .unwrap_or_else(|| crate::cpm::boot::DEFAULT_BACKSPACE.to_string()),
        // **Asymmetric, on purpose, exactly like `setup_wizard_completed`.**
        // A *new* config gets `DEFAULT_PRINTER` (text since 0.9.2) because a
        // printout that goes nowhere is a printout lost.  A config file that
        // EXISTS and does not mention the key is an upgrade -- `cpm_printer`
        // first shipped in 0.9.1, so every 0.9.0 install is one -- and an
        // upgrade must not start writing files into somebody's transfer folder
        // because they installed a new version.  They never asked for a
        // printer; changing a default is not consent.
        //
        // The two cases really are distinguishable: a fresh install has the key
        // written out with everything else, so only an older file can be
        // missing it.
        //
        // Lower-cased like the other choice keys.  `format_for` and friends
        // ignore case, but the labels and the web form's `selected` compare
        // exactly -- so a hand-edited `ODT` printed ODT, read "Off" on every
        // surface, and a web Save for any other reason wrote `off`.
        cpm_printer: map
            .get("cpm_printer")
            .map(|v| v.trim().to_ascii_lowercase())
            .unwrap_or_else(|| crate::cpm::printer::PRINTER_OFF.to_string()),
        cpm_printer_port: map
            .get("cpm_printer_port")
            .map(|v| v.trim().to_ascii_lowercase())
            .unwrap_or_else(|| crate::cpm::printer::DEFAULT_PRINTER_PORT.to_string()),
        cpm_printer_autolf: map
            .get("cpm_printer_autolf")
            .map(|v| v.trim().to_ascii_lowercase())
            .unwrap_or_else(|| crate::cpm::printer::DEFAULT_PRINTER_AUTOLF.to_string()),
        // Missing means the Z80, which is what every config written before this
        // key existed was already running -- so an upgrade changes nothing.
        cpm_cpu: map
            .get("cpm_cpu")
            .cloned()
            .unwrap_or_else(|| crate::cpm::cpu::DEFAULT_CPU.to_string()),
        cpm_emu_modem: CpmModemProfile {
            echo: map
                .get("cpm_emu_echo")
                .map(|v| file_bool(v))
                .unwrap_or(true),
            verbose: map
                .get("cpm_emu_verbose")
                .map(|v| file_bool(v))
                .unwrap_or(true),
            quiet: map
                .get("cpm_emu_quiet")
                .map(|v| file_bool(v))
                .unwrap_or(false),
            x_code: map
                .get("cpm_emu_x_code")
                .and_then(|v| v.parse().ok())
                .filter(|&v: &u8| v <= 4)
                .unwrap_or(4),
            dcd_mode: map
                .get("cpm_emu_dcd_mode")
                .and_then(|v| v.parse().ok())
                .filter(|&v: &u8| v <= 1)
                .unwrap_or(1),
            s_regs: map.get("cpm_emu_s_regs").cloned().unwrap_or_default(),
        },
        serial_a: read_serial_port_config(&map, "serial_a", true),
        serial_b: read_serial_port_config(&map, "serial_b", false),
        ssh_enabled: map
            .get("ssh_enabled")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_SSH_ENABLED),
        ssh_port: map
            .get("ssh_port")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u16| v >= 1)
            .unwrap_or(DEFAULT_SSH_PORT),
        ssh_gateway_auth: map
            .get("ssh_gateway_auth")
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| matches!(v.as_str(), "key" | "password"))
            .unwrap_or_else(|| DEFAULT_SSH_GATEWAY_AUTH.into()),
        gateway_role: map
            .get("gateway_role")
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| matches!(v.as_str(), "standalone" | "master" | "slave"))
            .unwrap_or_else(|| DEFAULT_GATEWAY_ROLE.into()),
        master_accept_relays: map
            .get("master_accept_relays")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_MASTER_ACCEPT_RELAYS),
        allow_relay_kermit: map
            .get("allow_relay_kermit")
            .map(|v| file_bool(v))
            .unwrap_or(DEFAULT_ALLOW_RELAY_KERMIT),
        slave_master_host: map
            .get("slave_master_host")
            .map(|v| v.trim().to_string())
            .unwrap_or_default(),
        slave_master_port: map
            .get("slave_master_port")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u16| v >= 1)
            .unwrap_or(DEFAULT_SLAVE_MASTER_PORT),
        slave_master_username: map
            .get("slave_master_username")
            .cloned()
            .unwrap_or_default(),
        slave_master_password: map
            .get("slave_master_password")
            .cloned()
            .unwrap_or_default(),
        relay_transport: map
            .get("relay_transport")
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| matches!(v.as_str(), "ssh" | "raw"))
            .unwrap_or_else(|| DEFAULT_RELAY_TRANSPORT.into()),
    };

    // ── Legacy ssh_username / ssh_password migration ───────────
    // Older configs kept independent credentials for telnet and SSH
    // under `ssh_username` / `ssh_password`.  Those are now merged
    // into the unified `username` / `password` pair shared across
    // telnet, SSH, and the web UI.  If an upgrading config still has
    // the legacy keys with a non-default value AND the unified pair
    // is still at the factory default, adopt the legacy SSH value so
    // the operator's working SSH login keeps working until they
    // explicitly change it.  This keeps a one-time silent path open
    // while letting the unified pair fully replace the old keys on
    // the next save.
    if cfg.username == DEFAULT_USERNAME
        && let Some(legacy) = map.get("ssh_username").filter(|v| !v.is_empty() && v.as_str() != DEFAULT_USERNAME)
    {
        // Don't log the username *value* — it lands in the console log the
        // web `/logs` snapshot exposes, and the parallel password migration
        // below deliberately logs only that it happened, not the secret.
        glog!(
            "Note: migrating legacy ssh_username to unified username (telnet+SSH+web share creds now)."
        );
        cfg.username = legacy.clone();
    }
    if cfg.password == DEFAULT_PASSWORD
        && let Some(legacy) = map.get("ssh_password").filter(|v| !v.is_empty() && v.as_str() != DEFAULT_PASSWORD)
    {
        glog!(
            "Note: migrating legacy ssh_password to unified password (telnet+SSH+web share creds now)."
        );
        cfg.password = legacy.clone();
    }
    cfg.clamp_transfer_limits();
    Ok(cfg)
}

/// Read one port's settings from `map` under `prefix` (e.g. `"serial_a"`).
///
/// When `legacy_fallback` is true, missing `serial_a_*` keys fall back to
/// the legacy un-prefixed `serial_*` keys.  This is the dual-port
/// migration path: an existing single-port `egateway.conf` continues to
/// load into Port A on startup, and the next `save_config` rewrites it
/// under the new key names.  Port B never falls back — its only valid
/// source is `serial_b_*` keys.
fn read_serial_port_config(
    map: &HashMap<String, String>,
    prefix: &str,
    legacy_fallback: bool,
) -> SerialPortConfig {
    // Look up `<prefix>_<key>` first; if absent and legacy_fallback is on,
    // try the legacy `serial_<key>` form (or the explicit override for
    // the four stored-number slots, which use `serial_stored_<n>`).
    let lookup = |suffix: &str, legacy: &str| -> Option<String> {
        let primary = format!("{}_{}", prefix, suffix);
        if let Some(v) = map.get(&primary) {
            return Some(v.clone());
        }
        if legacy_fallback {
            if let Some(v) = map.get(legacy) {
                return Some(v.clone());
            }
        }
        None
    };

    SerialPortConfig {
        enabled: lookup("enabled", "serial_enabled")
            .map(|v| file_bool(&v))
            .unwrap_or(DEFAULT_SERIAL_ENABLED),
        mode: lookup("mode", "serial_mode")
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| matches!(v.as_str(), "modem" | "console" | "kermit"))
            .unwrap_or_else(|| DEFAULT_SERIAL_MODE.into()),
        port: lookup("port", "serial_port").unwrap_or_else(|| DEFAULT_SERIAL_PORT.into()),
        baud: lookup("baud", "serial_baud")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u32| v >= 300)
            .unwrap_or(DEFAULT_SERIAL_BAUD),
        databits: lookup("databits", "serial_databits")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u8| matches!(v, 5..=8))
            .unwrap_or(DEFAULT_SERIAL_DATABITS),
        parity: lookup("parity", "serial_parity")
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| matches!(v.as_str(), "none" | "odd" | "even"))
            .unwrap_or_else(|| DEFAULT_SERIAL_PARITY.into()),
        stopbits: lookup("stopbits", "serial_stopbits")
            .and_then(|v| v.parse().ok())
            .filter(|&v: &u8| v == 1 || v == 2)
            .unwrap_or(DEFAULT_SERIAL_STOPBITS),
        flowcontrol: lookup("flowcontrol", "serial_flowcontrol")
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| matches!(v.as_str(), "none" | "hardware" | "software"))
            .unwrap_or_else(|| DEFAULT_SERIAL_FLOWCONTROL.into()),
        echo: lookup("echo", "serial_echo")
            .map(|v| file_bool(&v))
            .unwrap_or(DEFAULT_SERIAL_ECHO),
        verbose: lookup("verbose", "serial_verbose")
            .map(|v| file_bool(&v))
            .unwrap_or(DEFAULT_SERIAL_VERBOSE),
        quiet: lookup("quiet", "serial_quiet")
            .map(|v| file_bool(&v))
            .unwrap_or(DEFAULT_SERIAL_QUIET),
        s_regs: lookup("s_regs", "serial_s_regs")
            .unwrap_or_else(|| DEFAULT_SERIAL_S_REGS.into()),
        x_code: lookup("x_code", "serial_x_code")
            .and_then(|v| v.parse::<u8>().ok())
            .filter(|&v| v <= 4)
            .unwrap_or(DEFAULT_SERIAL_X_CODE),
        dtr_mode: lookup("dtr_mode", "serial_dtr_mode")
            .and_then(|v| v.parse::<u8>().ok())
            .filter(|&v| v <= 3)
            .unwrap_or(DEFAULT_SERIAL_DTR_MODE),
        flow_mode: lookup("flow_mode", "serial_flow_mode")
            .and_then(|v| v.parse::<u8>().ok())
            .filter(|&v| v <= 4)
            .unwrap_or(DEFAULT_SERIAL_FLOW_MODE),
        dcd_mode: lookup("dcd_mode", "serial_dcd_mode")
            .and_then(|v| v.parse::<u8>().ok())
            .filter(|&v| v <= 1)
            .unwrap_or(DEFAULT_SERIAL_DCD_MODE),
        stored_numbers: [
            lookup("stored_0", "serial_stored_0").unwrap_or_default(),
            lookup("stored_1", "serial_stored_1").unwrap_or_default(),
            lookup("stored_2", "serial_stored_2").unwrap_or_default(),
            lookup("stored_3", "serial_stored_3").unwrap_or_default(),
        ],
        petscii_translate: lookup("petscii_translate", "serial_petscii_translate")
            .map(|v| file_bool(&v))
            .unwrap_or(DEFAULT_SERIAL_PETSCII_TRANSLATE),
        drive_carrier: lookup("drive_carrier", "serial_drive_carrier")
            .map(|v| file_bool(&v))
            .unwrap_or(DEFAULT_SERIAL_DRIVE_CARRIER),
        // Missing means `passthrough`: a config written before this key existed
        // described a wire that was getting the bytes untouched, and it must go
        // on getting them.
        backspace: lookup("backspace", "serial_backspace")
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| crate::serial::BACKSPACE_PASSTHROUGH.to_string()),
        gateway_petscii: lookup("gateway_petscii", "serial_gateway_petscii")
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| crate::serial::GW_PETSCII_CHOICES.iter().any(|(k, _)| *k == v))
            .unwrap_or_else(|| crate::serial::GW_PETSCII_DEFAULT.to_string()),
    }
}

/// Sanitize a config value for writing: strip newlines/carriage returns
/// (which would corrupt the line-based file framing) and trim surrounding
/// whitespace.  The reader trims values too (see `read_config_file`), so
/// trimming on write keeps a load→save→load round-trip stable instead of
/// silently mutating a value's surrounding whitespace across one save.
fn sanitize_value(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\n' && c != '\r')
        .collect::<String>()
        .trim()
        .to_string()
}

/// Lay out the CP/M container for a config that has just enabled the emulator.
///
/// Kept here rather than at each call site so telnet, the web server and the
/// desktop GUI cannot drift about whether they do it — the three-surface rule
/// this config file lives by.
fn ensure_cpm_layout(cfg: &Config) {
    if let Err(e) = crate::cpm::layout::ensure_cpm_tree(&cfg.transfer_dir) {
        glog!("Warning: could not create the CP/M folders: {}", e);
    }
}

/// Turn on a serial port the operator has just pointed at a device.
///
/// **Choosing a device is the operator saying they want that port.**  Picking
/// one and then forgetting to tick *Enabled* is the commonest way to end up
/// with a serial port that does nothing, and nothing can report it: a port
/// with a device and `enabled = false` is indistinguishable from a port
/// deliberately switched off, so the gateway stayed silent and the operator
/// was left looking at a setting that appeared correct.
///
/// Two things it deliberately does not do:
///
/// * **It fires on a CHANGE, never on every write.**  The desktop editor and
///   the wizard write every key on every save, so "this port names a device"
///   is true there for ever after; re-enabling on that would override an
///   operator who had deliberately switched a configured port off, and they
///   would have no way to make it stick.
/// * **Clearing a device does not switch the port off.**  Turning something
///   off that the operator did not ask to turn off is a worse surprise than
///   leaving it on, and an enabled port with no device already says so in the
///   log.
///
/// One rule for every surface, because there are four ways in -- the telnet
/// serial screens, the web form, the desktop editor and the setup wizard --
/// and the first three had each forgotten it.  Telnet and the web land in
/// [`update_config_values`], which calls this; the desktop and the wizard call
/// it themselves, as the device is picked, because [`save_config`] must not.  Pure, so the rule can be tested without
/// touching a config file.
pub fn enable_ports_that_gained_a_device(old: &Config, new: &mut Config) {
    for id in [SerialPortId::A, SerialPortId::B] {
        let before = old.port(id).port.trim().to_string();
        let after = new.port(id).port.trim().to_string();
        if after != before && !after.is_empty() {
            new.port_mut(id).enabled = true;
        }
    }
}

/// Why [`save_config`] did not save.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SaveError {
    /// Refused whole: nothing was written and nothing changed in memory.
    PortClash(PortClash),
    /// The file could not be written; the in-memory config took the change.
    Write(String),
}

impl std::fmt::Display for SaveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SaveError::PortClash(clash) => write!(f, "{clash}; two listeners can't share a port"),
            SaveError::Write(e) => f.write_str(e),
        }
    }
}

/// Save a full `Config` to disk and update the global singleton.
/// Used by Reset Defaults, which means the whole of it; the desktop editor and
/// its setup wizard save through [`save_edits`].
///
/// Holds the `CONFIG` mutex across the write so that a concurrent
/// `update_config_values` (from a session-side toggle, e.g. the Telnet
/// Gateway's raw-mode toggle) can't race and clobber our write with its
/// own re-read-then-write.
///
/// Returns `Err` with a human-readable reason if the file write failed, so
/// an explicit "Save" action can tell the user the change was not persisted
/// instead of silently reporting success.  The in-memory cache is updated
/// regardless so the running process reflects the requested settings even
/// when persistence fails.
pub fn save_config(cfg: &Config) -> Result<(), SaveError> {
    // A password typed into the desktop editor or the first-run wizard is
    // hashed before it reaches the disk *or* the in-memory config, so the two
    // cannot disagree about the credential.  Idempotent, so re-saving an
    // already-hashed value neither double-hashes it nor re-salts it.
    let mut cfg = cfg.clone();
    crate::credential::hash_if_cleartext(&mut cfg.password);
    let guard = CONFIG.lock().unwrap_or_else(|e| e.into_inner());
    let before = guard.clone();
    store_config(cfg, before.as_ref(), guard)
}

/// Save what `edited` changes since `base`, over the settings **as the file has
/// them**, the way every telnet and web save does.  The desktop editor's Save:
/// merged onto the running settings instead, it put back every line edited in
/// `egateway.conf` by hand since start-up, in the file too, without a word.
pub fn save_edits(edited: &Config, base: &Config) -> Result<(), SaveError> {
    // Hashed before the lock, as in `save_config`.
    let mut edited = edited.clone();
    crate::credential::hash_if_cleartext(&mut edited.password);
    let guard = CONFIG.lock().unwrap_or_else(|e| e.into_inner());
    let before = base_for_save(guard.as_ref());
    let mut cfg = merge_edits(&edited, base, &before);
    // A password typed into the file by hand arrives with the rest of it.
    crate::credential::hash_if_cleartext(&mut cfg.password);
    store_config(cfg, Some(&before), guard)
}

/// The settings the next save will be applied to: [`base_for_save`].  For an
/// editor that asks something before it saves.
pub fn settings_to_save_over() -> Config {
    let guard = CONFIG.lock().unwrap_or_else(|e| e.into_inner());
    base_for_save(guard.as_ref())
}

/// The end of [`save_config`] and [`save_edits`]: the checks, the write and
/// what follows a change, all under the caller's lock.  `before` is what `cfg`
/// was made from: a clash it already has is not this save's.
fn store_config(
    mut cfg: Config,
    before: Option<&Config>,
    mut guard: std::sync::MutexGuard<'_, Option<Config>>,
) -> Result<(), SaveError> {
    cfg.clamp_transfer_limits();
    let cfg = &cfg;
    // Refused whole, under the lock: for the desktop editor's save this refusal is the answer that counts (the editor looks earlier only so
    // it never asks to drop sessions for a save that would be refused) --
    // nothing is written, so the edits stay in their boxes to be corrected.
    // See `update_config_values` for why the rule lives in the writer.
    if let Some(clash) = before.and_then(|b| new_port_clash(b, cfg)) {
        return Err(SaveError::PortClash(clash));
    }
    let was_cpm_enabled = guard.as_ref().map(|c| c.cpm_emu_enabled).unwrap_or(false);
    let result = write_config_file(&config_file_path(), cfg).map_err(SaveError::Write);
    note_write(result.is_ok(), guard.as_ref());
    if let Err(ref e) = result {
        glog!("Warning: {}", e);
    }
    let cpm_turned_on = cfg.cpm_emu_enabled && !was_cpm_enabled;
    if cpm_turned_on {
        ensure_cpm_layout(cfg);
    }
    if was_cpm_enabled && !cfg.cpm_emu_enabled {
        crate::cpm::image::registry::clear_all();
    }
    *guard = Some(cfg.clone());
    drop(guard);
    if cpm_turned_on {
        restore_cpm_mounts(cfg);
    }
    result
}

/// Set while the running config holds a change the file does not, because the
/// last write failed: the settings the file held at that moment.  The next save
/// then builds on the running config: the file's older copy would undo, in
/// memory too, what the operator was told had changed -- a login just switched
/// on, for one.  A restart or reload reads the file again, and needs the old
/// settings to tell a hand edit from a value that is merely out of date.
static UNSAVED_BASE: Mutex<Option<Config>> = Mutex::new(None);

/// How many times the settings file could not be written.  The telnet screens
/// watch it: they save one key at a time, from many places, and said "Saved."
/// for a change that a full disk had left in memory only.
static FAILED_WRITES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// See [`FAILED_WRITES`].
pub fn failed_writes() -> u64 {
    FAILED_WRITES.load(std::sync::atomic::Ordering::SeqCst)
}

/// [`UNSAVED_BASE`].  Never take the `CONFIG` lock while holding this one.
fn unsaved_base() -> std::sync::MutexGuard<'static, Option<Config>> {
    UNSAVED_BASE.lock().unwrap_or_else(|e| e.into_inner())
}

fn file_is_behind() -> bool {
    unsaved_base().is_some()
}

/// Record how a save's write went.  `before` is the running config it replaces,
/// standing in for a file that cannot be read either.  A second failure keeps
/// the first one's settings: the file has not been written since.
fn note_write(written: bool, before: Option<&Config>) {
    if !written {
        FAILED_WRITES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    let mut base = unsaved_base();
    if written {
        *base = None;
    } else if base.is_none() {
        let held = read_config_file_checked(&config_file_path()).ok();
        *base = Some(held.or_else(|| before.cloned()).unwrap_or_default());
    }
}

/// The settings a restart or reload should run on, given what the file says.
///
/// Normally the file's.  After a save that could not be written, the running
/// ones, with whatever has been edited in the file since on top -- so neither
/// the unsaved change nor the hand edit is lost, and the hand edit wins where
/// both set the same key.
fn keep_unsaved_changes(from_file: &Config) -> Config {
    let running = CONFIG.lock().unwrap_or_else(|e| e.into_inner()).clone();
    match (running, unsaved_base().as_ref()) {
        (Some(running), Some(base)) => {
            glog!("Keeping the settings that could not be saved to {} earlier.", CONFIG_FILE);
            merge_edits(from_file, base, &running)
        }
        _ => from_file.clone(),
    }
}

/// Put back the images `cpm_mounts` names when the emulator is switched on.
///
/// Switching it off releases them and keeps the key, so it has to be read again
/// here: the mount table is what every later save writes back, and an empty one
/// erased the operator's drives on the next save of anything.  Never under the
/// CONFIG lock -- mounting reads the config.
fn restore_cpm_mounts(cfg: &Config) {
    crate::cpm::image::apply_config_mounts(
        &crate::cpm::layout::cpm_dir(&cfg.transfer_dir),
        &cfg.cpm_mounts,
    );
}

/// `edited`'s changes since `base`, applied on top of `live`.
///
/// For an editor that holds a whole copy of the config while other surfaces
/// change it: saving the copy whole put every one of those changes back.  Goes
/// through the file's own keys, so a new setting is merged without being named
/// here (`test_every_written_key_can_be_applied` holds the two sides together).
pub fn merge_edits(edited: &Config, base: &Config, live: &Config) -> Config {
    let base: HashMap<String, String> = written_pairs(base).into_iter().collect();
    let mut out = live.clone();
    for (key, value) in written_pairs(edited) {
        if base.get(&key) != Some(&value) {
            apply_config_key(&mut out, &key, &value);
        }
    }
    out
}

/// What became of the numbers in a form's `pairs` that were not taken as typed:
/// `(key, typed, what it is now, whether that is the old value)`.  The writer
/// drops or lowers such a value without a word, and the web page answered
/// "Configuration saved.".
pub fn numbers_not_taken(before: &Config, pairs: &[(String, String)]) -> Vec<(String, String, String, bool)> {
    let was: HashMap<String, String> = written_pairs(before).into_iter().collect();
    let now: HashMap<String, String> = written_pairs(&get_config()).into_iter().collect();
    pairs
        .iter()
        .filter_map(|(key, typed)| {
            let kept = now.get(key)?;
            let number: u64 = kept.parse().ok()?;
            (typed.trim().parse::<u64>().ok() != Some(number))
                .then(|| (key.clone(), typed.clone(), kept.clone(), was.get(key) == Some(kept)))
        })
        .collect()
}

/// The `pairs` whose text is not what `base` has: what was typed into a form
/// drawn from it, taken by the writer or not.
pub fn pairs_typed(base: &Config, pairs: &[(String, String)]) -> Vec<(String, String)> {
    let was: HashMap<String, String> = written_pairs(base).into_iter().collect();
    pairs.iter().filter(|(k, v)| was.get(k).map(String::as_str) != Some(v.trim())).cloned().collect()
}

/// The `pairs` that would change `base`: what a form drawn from `base` was
/// edited to say.  The rest only repeat what it was drawn with.
pub fn pairs_changing(base: &Config, pairs: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut edited = base.clone();
    for (key, value) in &pairs {
        apply_config_key(&mut edited, key, value);
    }
    let was: HashMap<String, String> = written_pairs(base).into_iter().collect();
    let now: HashMap<String, String> = written_pairs(&edited).into_iter().collect();
    pairs.into_iter().filter(|(k, _)| was.get(k).is_none_or(|w| now.get(k) != Some(w))).collect()
}

/// Every `key = value` the config file would hold for `cfg`, in file order.
fn written_pairs(cfg: &Config) -> Vec<(String, String)> {
    render_config(cfg)
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

/// Write `key = value` to `out`, applying `Display` formatting to the
/// value.  Used for booleans (`Display` yields `"true"` / `"false"`)
/// and integer fields.
fn write_kv(out: &mut String, key: &str, value: impl std::fmt::Display) {
    use std::fmt::Write;
    let _ = writeln!(out, "{} = {}", key, value);
}

/// Write `key = value` to `out` for string fields, sanitizing the
/// value to strip embedded newlines/CRs that would otherwise corrupt
/// the file framing.
fn write_kv_str(out: &mut String, key: &str, value: &str) {
    use std::fmt::Write;
    let _ = writeln!(out, "{} = {}", key, sanitize_value(value));
}

/// Emit one port's full settings section (header comment, all key/value
/// lines, trailing blank).  Centralizes the dual-port symmetry so adding
/// a new per-port field touches one place instead of two.
fn write_serial_port_section(
    out: &mut String,
    title: &str,
    prefix: &str,
    port: &SerialPortConfig,
) {
    use std::fmt::Write;
    let _ = writeln!(out, "# {}", title);
    write_kv(out, &format!("{}_enabled", prefix), port.enabled);
    write_kv_str(out, &format!("{}_mode", prefix), &port.mode);
    write_kv_str(out, &format!("{}_port", prefix), &port.port);
    write_kv(out, &format!("{}_baud", prefix), port.baud);
    write_kv(out, &format!("{}_databits", prefix), port.databits);
    write_kv_str(out, &format!("{}_parity", prefix), &port.parity);
    write_kv(out, &format!("{}_stopbits", prefix), port.stopbits);
    write_kv_str(out, &format!("{}_flowcontrol", prefix), &port.flowcontrol);
    write_kv(out, &format!("{}_echo", prefix), port.echo);
    write_kv(out, &format!("{}_verbose", prefix), port.verbose);
    write_kv(out, &format!("{}_quiet", prefix), port.quiet);
    write_kv_str(out, &format!("{}_s_regs", prefix), &port.s_regs);
    write_kv(out, &format!("{}_x_code", prefix), port.x_code);
    write_kv(out, &format!("{}_dtr_mode", prefix), port.dtr_mode);
    write_kv(out, &format!("{}_flow_mode", prefix), port.flow_mode);
    write_kv(out, &format!("{}_dcd_mode", prefix), port.dcd_mode);
    for (i, slot) in port.stored_numbers.iter().enumerate() {
        write_kv_str(out, &format!("{}_stored_{}", prefix, i), slot);
    }
    write_kv(out, &format!("{}_petscii_translate", prefix), port.petscii_translate);
    write_kv(out, &format!("{}_drive_carrier", prefix), port.drive_carrier);
    out.push_str("\
#   gateway_petscii: what sessions arriving on THIS port do about PETSCII on a
#     GATEWAY's onward hop -- the second link, out to the board a Telnet or SSH
#     Gateway dials.  Not this wire, which petscii_translate (AT+PETSCII) above
#     governs.
#       default      DEFAULT - use the server-wide gateway_petscii_translate
#       translate    the gateway converts a remote's ANSI colour and clear-
#                    screen to PETSCII and case-swaps its text; right for an
#                    ordinary ASCII board
#       passthrough  the far end does its own terminal detection, so it is sent
#                    the C64's real 0x14, recognises the Commodore and serves
#                    native PETSCII in its own 40-column layout.  Better where
#                    it works, and wrong for a board that cannot detect a
#                    Commodore -- that one sees a 0x14 it has no meaning for
#                    and gives the caller no backspace.
");
    write_kv_str(out, &format!("{}_gateway_petscii", prefix), &port.gateway_petscii);
    out.push_str("\
#   backspace: which byte the device is handed when you press Backspace or
#     Delete on a CONSOLE-mode bridge.
#       passthrough  DEFAULT - send whatever your terminal sent
#       backspace    always send BS, 0x08 (most CP/M, RomWBW)
#       rubout       always send DEL, 0x7F (Unix, CP/M 1.x)
#     Your terminal decides which of the two it sends and cannot be asked
#     to change it, while a lot of period hardware edits with 0x08 and a
#     modern client sends 0x7F - neither end is wrong, which is why this
#     is a setting.  Console mode ONLY: on a Kermit-server port those
#     bytes are packet data and rewriting them would corrupt transfers.
#     It rewrites what you TYPE, so set it back to passthrough before
#     sending a binary up the same bridge.
");
    write_kv_str(out, &format!("{}_backspace", prefix), &port.backspace);
    out.push('\n');
}

/// The config file's text, with comments.
///
/// Section-by-section build pattern: each comment block + `write_kv`
/// call pairs the human-visible key name with its `cfg.field` value at
/// the call site.  Adding a new field is one section addition.
/// Replacing the original 60-positional-arg `format!()` template
/// closes the misalignment footgun where missing one slot mid-template
/// would silently shift every subsequent field onto the wrong line.
fn render_config(cfg: &Config) -> String {
    let mut content = String::with_capacity(8192);

    content.push_str("\
# Ethernet Gateway Configuration
#
# This file is auto-generated if it does not exist.
# Edit values below to customise the server.

");

    content.push_str("# Telnet server: set to false to disable (SSH-only mode)\n");
    write_kv(&mut content, "telnet_enabled", cfg.telnet_enabled);
    content.push('\n');

    content.push_str("# Telnet server port\n");
    write_kv(&mut content, "telnet_port", cfg.telnet_port);
    content.push('\n');

    content.push_str("\
# Outgoing Telnet Gateway cooperative negotiation.
# When true, the gateway offers WILL TTYPE / WILL NAWS at connect and
# accepts DO TTYPE / DO NAWS requests from the remote server.  Leave this
# false if you dial raw-TCP services (legacy MUDs, hand-rolled BBSes that
# don't implement the telnet protocol) — those would see the IAC offers
# as garbage bytes.  ECHO cooperation is always on regardless of this
# setting (raw-TCP services never send WILL ECHO).
");
    write_kv(&mut content, "telnet_gateway_negotiate", cfg.telnet_gateway_negotiate);
    content.push('\n');

    content.push_str("\
# Outgoing Telnet Gateway raw-TCP escape hatch.
# When true, the gateway bypasses its entire telnet-IAC layer and treats
# the remote as a raw TCP byte stream.  Last-resort override for
# destinations that clearly aren't telnet at all.  Supersedes
# telnet_gateway_negotiate (there's nothing to negotiate in raw mode).
# Toggleable from the Telnet Gateway menu.
");
    write_kv(&mut content, "telnet_gateway_raw", cfg.telnet_gateway_raw);
    content.push('\n');

    content.push_str("\
# Outgoing Telnet Gateway: send a raw caller's CR (SSH, serial, or telnet
# with BINARY agreed) as CR NUL while the remote has not agreed BINARY.
# That is the NVT rule (RFC 854) for a strict telnet server.  Off by
# default: a server that negotiates but does not take the NUL off would
# find it in every upload.  An NVT telnet caller's bytes are never
# changed.  No effect in raw mode.
");
    write_kv(&mut content, "telnet_gateway_cr_nul", cfg.telnet_gateway_cr_nul);
    content.push('\n');

    content.push_str("\
# Byte-trace (debug).  Verbose, per-byte output for diagnosing input
# corruption and terminal-translation issues.  Read fresh by each session,
# so toggling takes effect on the next one without a restart.  Toggleable
# from the GUI/web General settings and the Serial Configuration menu.  The
# EGATEWAY_GATEWAY_DEBUG environment variable forces it on too.
#   It covers FIVE things, all under this one key:
#     - the SSH/Telnet gateway proxy loops;
#     - cpmkey PORT  what the modem pump reads off the wire, so a missing
#               keystroke can be told from one held further in.  Control
#               bytes only - a printable byte is counted, never quoted,
#               because this read is below the password mute;
#     - [esc]   the Hayes escape: which escape character was accepted, how
#               much silence preceded it, and the byte that broke a
#               sequence - that last one tells a failed +++ from a slow one;
#     - [modem] the modem's result codes (OK, NO CARRIER, ...).  Traced
#               apart from session output because they ARE separate: a
#               result code comes from the modem, not from the host you
#               dialled;
#     - cpmkey  every session byte in and out, and what the CP/M console's
#               escape state machine decided about it.
#   Leave it off in normal use: it logs a line per byte or per write.
");
    write_kv(&mut content, "gateway_debug", cfg.gateway_debug);
    content.push('\n');

    content.push_str("\
# gateway_petscii_translate — does a gateway translate for a Commodore, or
#   step aside because the far end already understands one?
#   true  (default): the gateway does the work — a host's ANSI colour becomes
#         PETSCII, cursor keys and the back-arrow become ANSI on the way out,
#         letters are case-swapped, and the C64's erase byte becomes ASCII DEL
#         so a unix line editor works.  Right for an ordinary ASCII board.
#   false: the far end does its own terminal detection (telnetbible.com, or
#         another Ethernet Gateway), so it is sent the C64's real 0x14, spots
#         the Commodore, and serves native PETSCII in its own 40-column
#         layout.  Translating on top of that would case-swap its text twice.
#   The same choice as AT+PETSCII on a dialled connection, one link further
#   out: ATDT can only reach a board directly, so a board reachable only over
#   SSH has no other place to express it.
");
    write_kv(&mut content, "gateway_petscii_translate", cfg.gateway_petscii_translate);
    content.push('\n');

    content.push_str("\
# Terminal geometry reported to the remote host by the SSH and Telnet
# gateways (SSH PTY request / telnet NAWS).  Leave both 0 for automatic:
# the size your client negotiated via NAWS, or the terminal-type default
# (40x25 for PETSCII, 80x24 for ANSI/ASCII) when it negotiated none.
#
# Set these when the automatic answer is wrong, which it is for most retro
# clients: terminal *type* does not imply terminal *width*.  A C64 running
# CCGMS in ASCII mode sends 0x08 for backspace, so it is detected as ANSI
# and told it has 80 columns for a physically 40-column screen; CCGMS's
# soft 80-column mode is the mirror case in PETSCII.  WiFi modems and
# tcpser don't send NAWS for the C64, so only you can say.  When the remote
# has the wrong width, everything past the real margin -- line wrap,
# backspace, history recall, tab completion -- is drawn in the wrong place.
");
    write_kv(&mut content, "gateway_term_width", cfg.gateway_term_width);
    write_kv(&mut content, "gateway_term_height", cfg.gateway_term_height);
    content.push('\n');

    content.push_str("\
# Show the GUI configuration/console window on startup.
# Set to false when running as a headless service.
");
    write_kv(&mut content, "enable_console", cfg.enable_console);
    content.push('\n');

    content.push_str("\
# Set true once the desktop GUI's first-run setup wizard has been completed or
# skipped; the wizard only appears while this is false.  Set it back to false
# (or use \"Run setup wizard...\" in the GUI's Server \"More\" window) to walk
# through the initial configuration again.  A pre-existing config file with no
# such key is treated as already-configured, so upgrades never see the wizard.
");
    write_kv(&mut content, "setup_wizard_completed", cfg.setup_wizard_completed);
    content.push('\n');

    content.push_str("# Unix time the telnet welcome page was first shown (0 = not yet).  The page
# explains that this gateway is the operator's own machine rather than a BBS,
# and stops appearing seven days after this stamp.  Set it back to 0 to see it
# again; a time in the future simply shows it until that time passes.
");
    write_kv(&mut content, "welcome_first_shown", cfg.welcome_first_shown);
    content.push('\n');

    content.push_str("# Security: set to true to require username/password login\n");
    write_kv(&mut content, "security_enabled", cfg.security_enabled);
    content.push('\n');

    content.push_str("\
# Disable IP-safety allowlist.  When security_enabled is false, the telnet
# listener normally rejects every non-private source IP (and the router,
# when disable_gateway_connections is on) — that allowlist is the only
# thing standing between a public IP and an unauthenticated session.  Set this
# to true to accept connections from every source regardless.  For the
# TELNET listener it has no effect when security_enabled is true (auth
# runs in either case).  The WEB server is different: it keeps the
# allowlist even with login on (the config page shows the API key and can
# change the password), so `disable_ip_safety = true` is the ONLY way to reach the web UI
# from a non-private IP.  Toggleable from the GUI Security frame and the
# telnet Server Configuration menu — both gate the off→on transition
# behind a security-warning confirmation.
# disable_gateway_connections: refuse connections whose source address ends
#   in .1 -- usually the router on this subnet -- while the allowlist applies.
#   Off by default, so those connections are allowed; loopback (127.0.0.1) is
#   never affected either way.  This is the narrow alternative to
#   disable_ip_safety, which drops the allowlist altogether.
");
    write_kv(&mut content, "disable_ip_safety", cfg.disable_ip_safety);
    write_kv(&mut content, "disable_gateway_connections", cfg.disable_gateway_connections);
    content.push('\n');

    content.push_str("# Credentials (only used when security_enabled = true)\n");
    write_kv_str(&mut content, "username", &cfg.username);
    write_kv_str(&mut content, "password", &cfg.password);
    content.push('\n');

    content.push_str("# Directory for file transfers.  A relative path is taken from the directory
# the gateway was launched from, so the default sits inside the one
# ethernetgateway-data folder with everything else it creates.  An absolute
# path is used exactly as written and is never relocated.\n");
    write_kv_str(&mut content, "transfer_dir", &cfg.transfer_dir);
    content.push_str("\
# place_bundled_terminals: write EGT8080.COM and EGT80.COM when they are
#   missing?  ON by default.  They are this gateway's own CP/M terminal in
#   period assembly, compiled into the binary, and each is placed in TWO
#   places: CP/M drive A:, where the emulator runs it, and loose in the
#   transfer directory, where the file-transfer menus can send it to real
#   hardware without starting the emulator at all.  Nothing else puts them
#   there on a fresh install.
#   A file already present is NEVER overwritten whatever this says -- each
#   terminal saves its settings inside its own .COM, so refreshing a copy
#   would discard your configuration.  So this only decides whether a
#   MISSING one is written: turn it off if you keep your own build, or your
#   own EGT80.COM from before 0.9.2, and would rather a file you deleted
#   stayed deleted instead of reappearing on the next restart.
");
    write_kv(&mut content, "place_bundled_terminals", cfg.place_bundled_terminals);
    write_kv_str(&mut content, "gui_window_geometry", &cfg.gui_window_geometry);
    content.push('\n');

    content.push_str(
        "# Desktop GUI display scale: \"auto\" follows the monitor's scale factor,\n\
         # or set a number (e.g. 1.0, 1.25, 0.8) to pin the console size on a\n\
         # display whose reported DPI makes the window too large or small.\n",
    );
    write_kv_str(&mut content, "gui_zoom", &cfg.gui_zoom);
    content.push('\n');

    content.push_str("# Maximum concurrent telnet sessions\n");
    write_kv(&mut content, "max_sessions", cfg.max_sessions);
    content.push('\n');

    // Its own heading: these arrived under `max_sessions`', which describes a
    // cap on *concurrent sessions* and says nothing about connections per
    // address -- so the generated file documented them as something they are
    // not.  A comment in this file is the only explanation an operator editing
    // `egateway.conf` by hand ever sees.
    content.push_str(
        "# Per-IP connection rate limit for telnet, SSH and FTP: at most\n         # conn_rate_max connections from one address inside\n         # conn_rate_window_secs seconds. 0 disables it. Not applied to the\n         # web server, whose own pages poll several times a second.\n",
    );
    write_kv(&mut content, "conn_rate_max", cfg.conn_rate_max);
    write_kv(&mut content, "conn_rate_window_secs", cfg.conn_rate_window_secs);
    content.push('\n');

    content.push_str("# Idle session timeout in seconds (0 = no timeout)\n");
    write_kv(&mut content, "idle_timeout_secs", cfg.idle_timeout_secs);
    content.push('\n');

    content.push_str("\
# Groq API key for AI Chat (get one at https://console.groq.com/keys)
# Leave empty to disable AI Chat.
");
    write_kv_str(&mut content, "groq_api_key", &cfg.groq_api_key);
    content.push_str("\
# Which Groq model AI Chat asks.  Blank uses the shipped default.
#   Groq RETIRES models: llama-3.3-70b-versatile was the default until
#   0.9.5 and now answers `model_not_found`, which stops AI Chat dead.
#   This key is how you move on without waiting for a new build.  See
#   https://console.groq.com/docs/models for what is currently served;
#   the chat screen shows Groq's own error if a model is not available.
#   Models that reason in the reply are handled: a `<think>` block is
#   stripped, and an answer that arrives only as `reasoning` is shown
#   rather than left blank.  The gateway also asks each model to keep its
#   working short, using whatever setting that model accepts - measured,
#   because three of the models on offer REFUSE the usual one.  On the
#   default that cut the unseen reasoning from 141 characters to 25; on a
#   qwen model it cut a reply from 589 tokens to 35.
");
    write_kv_str(&mut content, "ai_model", &cfg.ai_model);
    content.push('\n');

    content.push_str("\
# Browser homepage URL (offered when entering the browser; Enter opens it)
# Leave empty to offer none.
");
    write_kv_str(&mut content, "browser_homepage", &cfg.browser_homepage);
    content.push('\n');

    content.push_str("# Last-used weather location: city or postal code, worldwide\n");
    content.push_str("# (e.g. 62051, \"London, GB\", Zurich) -- updated automatically when you check weather\n");
    write_kv_str(&mut content, "weather_location", &cfg.weather_location);
    content.push('\n');

    content.push_str("# Weather units: auto (infer from country), us (F/mph), or metric (C/km/h)\n");
    write_kv_str(&mut content, "weather_units", &cfg.weather_units);
    content.push('\n');

    content.push_str("# Log file: mirror the console log to disk as well as stderr.\n");
    content.push_str("# The log is size-bounded and old generations are DELETED, so it cannot\n");
    content.push_str("# grow without limit: the active file is rotated to .1 once it reaches\n");
    content.push_str("# log_max_size_kb, .1 becomes .2 and so on, and anything past\n");
    content.push_str("# log_max_files is removed.  Worst-case disk use is therefore\n");
    content.push_str("# log_max_size_kb x (log_max_files + 1) -- 6 MB with the defaults below.\n");
    content.push_str("# Set log_max_size_kb = 0 to disable size-based rotation (unbounded growth),\n");
    content.push_str(&format!(
        "# or log_max_files = 0 to keep no history at all (at most {MAX_LOG_MAX_FILES}).\n"
    ));
    write_kv(&mut content, "log_to_file", cfg.log_to_file);
    write_kv_str(&mut content, "log_file", &cfg.log_file);
    write_kv(&mut content, "log_max_size_kb", cfg.log_max_size_kb);
    write_kv(&mut content, "log_max_files", cfg.log_max_files);
    content.push('\n');

    content.push_str("# Verbose logging: set to true for detailed XMODEM protocol diagnostics\n");
    write_kv(&mut content, "verbose", cfg.verbose);
    content.push('\n');

    content.push_str("\
# XMODEM-family protocol timeouts (apply to XMODEM, XMODEM-1K, and YMODEM).
# xmodem_negotiation_timeout:      seconds to wait for the peer to start sending.
# xmodem_block_timeout:            seconds to wait for each data block.
# xmodem_max_retries:              retry limit per block.
# xmodem_negotiation_retry_interval: seconds between C/NAK pokes during
#                                    the initial handshake (spec suggests 10 s,
#                                    default 7 s).
");
    write_kv(&mut content, "xmodem_negotiation_timeout", cfg.xmodem_negotiation_timeout);
    write_kv(&mut content, "xmodem_block_timeout", cfg.xmodem_block_timeout);
    write_kv(&mut content, "xmodem_max_retries", cfg.xmodem_max_retries);
    write_kv(&mut content, "xmodem_negotiation_retry_interval", cfg.xmodem_negotiation_retry_interval);
    content.push('\n');

    content.push_str("\
# ZMODEM protocol tunables.
# zmodem_negotiation_timeout:       seconds to wait for ZRQINIT / ZRINIT handshake.
# zmodem_frame_timeout:             seconds to wait for each header / subpacket.
# zmodem_max_retries:               retry limit for ZRQINIT / ZRPOS / ZDATA frames.
# zmodem_negotiation_retry_interval: seconds between ZRINIT / ZRQINIT re-sends
#                                    during the handshake (default 5 s).
");
    write_kv(&mut content, "zmodem_negotiation_timeout", cfg.zmodem_negotiation_timeout);
    write_kv(&mut content, "zmodem_frame_timeout", cfg.zmodem_frame_timeout);
    write_kv(&mut content, "zmodem_max_retries", cfg.zmodem_max_retries);
    write_kv(&mut content, "zmodem_negotiation_retry_interval", cfg.zmodem_negotiation_retry_interval);
    content.push('\n');

    content.push_str("\
# Kermit protocol tunables.
# kermit_negotiation_timeout:  seconds to wait for the Send-Init handshake.
# kermit_packet_timeout:       seconds to wait for each packet response.
# kermit_idle_timeout:         seconds the gateway's Kermit *server* waits
#                              between commands from the peer before sending
#                              an idle-timeout error and disconnecting.  Set
#                              to 0 to disable the deadline entirely (server
#                              waits indefinitely for the peer's next command).
#                              Distinct from kermit_negotiation_timeout, which
#                              bounds the handshake itself.
# kermit_max_retries:          retry limit per packet on NAK / timeout.
# kermit_max_packet_length:    advertised MAXL (10..=9024).  Long packets are
#                              negotiated separately; values >94 require the
#                              peer to also support extended-length packets.
# kermit_window_size:          sliding-window depth (1..=31).  1 = stop-and-wait.
# kermit_block_check_type:     1 = 6-bit checksum, 2 = 12-bit, 3 = CRC-16/KERMIT.
# kermit_long_packets:         advertise long-packet capability.
# kermit_sliding_windows:      advertise sliding-window capability.
# kermit_streaming:            advertise streaming-Kermit (no per-packet ACKs).
#                              Used only between two Ethernet Gateways.  Big
#                              speed win on TCP/SSH; turn this off only if
#                              your remote side bridges into an unreliable
#                              serial line (some WiFi modems do this).
# kermit_attribute_packets:    advertise A-packet (file metadata) support.
# kermit_repeat_compression:   use repeat-count compression (RLE).
# kermit_8bit_quote:           auto (only when peer asks), on (ask for it; used
#                              if the peer agrees), or off (never).
# kermit_resume_partial:       resume a partly sent file, in either direction,
#                              when the sender asks (C-Kermit: RESEND), and keep
#                              a binary upload that breaks off for it.  Off by
#                              default: the part already on disk is trusted,
#                              not compared, so a different file of the same
#                              name would be joined to the new one.
# kermit_resume_max_age_hours: ignore on-disk partials older than this when
#                              deciding whether to resume.  168 = one week,
#                              at most 8760, one year.
# kermit_locking_shifts:       advertise SO/SI region-shift capability for
#                              8-bit transit on 7-bit links (Frank da Cruz
#                              §3.4.5).  Needs 8th-bit quoting agreed too, so
#                              set kermit_8bit_quote = on.  Off by default — no modern Kermit
#                              peer (C-Kermit, G-Kermit, Kermit-95, E-Kermit)
#                              negotiates it; flip on only if you're talking
#                              to a strict-spec implementation that does.
# kermit_wait_for_receiver:    on a download, wait for the receiver's first
#                              NAK before sending our Send-Init, so it doesn't
#                              land as on-screen garbage before the client is
#                              in receive mode.  On by default; sends anyway
#                              after about 10 seconds without one.
# allow_atdt_kermit:           let `ATDT KERMIT` from the serial modem
#                              emulator drop directly into Kermit server mode
#                              without going through the telnet menu.  Off
#                              by default because it bypasses any
#                              security_enabled username/password gate.
#                              Enable only on trusted serial lines; for any
#                              auth-required deployment leave this off and
#                              have callers go via the telnet F/K path.
# allow_peer_dial:             let a modem-mode serial port dial another port
#                              directly (ATD <Port>@<IP>, or pick a modem port
#                              in the Serial Gateway menu) and bridge to the
#                              device on it, instead of always landing on the
#                              gateway menu.  A dialed modem port rings and
#                              answers per its own AT rules (S0 auto-answer /
#                              manual ATA); a console port connects directly.
#                              On a MASTER this flag ALSO gates a slave's relay
#                              onward-dial (Model B): the master refuses to open
#                              the outbound connection to a slave's requested
#                              host:port unless this is on.
#                              Off by default (opt-in even on a trusted LAN).
");
    write_kv(&mut content, "kermit_negotiation_timeout", cfg.kermit_negotiation_timeout);
    write_kv(&mut content, "kermit_packet_timeout", cfg.kermit_packet_timeout);
    write_kv(&mut content, "kermit_idle_timeout", cfg.kermit_idle_timeout);
    write_kv(&mut content, "kermit_max_retries", cfg.kermit_max_retries);
    write_kv(&mut content, "kermit_max_packet_length", cfg.kermit_max_packet_length);
    write_kv(&mut content, "kermit_window_size", cfg.kermit_window_size);
    write_kv(&mut content, "kermit_block_check_type", cfg.kermit_block_check_type);
    write_kv(&mut content, "kermit_long_packets", cfg.kermit_long_packets);
    write_kv(&mut content, "kermit_sliding_windows", cfg.kermit_sliding_windows);
    write_kv(&mut content, "kermit_streaming", cfg.kermit_streaming);
    write_kv(&mut content, "kermit_attribute_packets", cfg.kermit_attribute_packets);
    write_kv(&mut content, "kermit_repeat_compression", cfg.kermit_repeat_compression);
    write_kv_str(&mut content, "kermit_8bit_quote", &cfg.kermit_8bit_quote);
    write_kv(&mut content, "kermit_resume_partial", cfg.kermit_resume_partial);
    write_kv(&mut content, "kermit_resume_max_age_hours", cfg.kermit_resume_max_age_hours);
    write_kv(&mut content, "kermit_locking_shifts", cfg.kermit_locking_shifts);
    write_kv(&mut content, "kermit_wait_for_receiver", cfg.kermit_wait_for_receiver);
    write_kv(&mut content, "allow_atdt_kermit", cfg.allow_atdt_kermit);
    write_kv(&mut content, "allow_peer_dial", cfg.allow_peer_dial);
    content.push('\n');

    content.push_str("\
# Standalone Kermit server listener.
# kermit_server_enabled:  bind a dedicated TCP port that drops every accepted
#                         connection straight into Kermit server mode — no
#                         telnet menu, no auth gate, no private-IP allowlist.
#                         Off by default; enabling it bypasses every security
#                         check the gateway has, so opt in only when the
#                         network path itself is trusted.
# kermit_server_port:     TCP port for the listener (default 2424).
");
    write_kv(&mut content, "kermit_server_enabled", cfg.kermit_server_enabled);
    write_kv(&mut content, "kermit_server_port", cfg.kermit_server_port);
    content.push('\n');

    content.push_str("\
# FTP server.
# ftp_enabled:        serve the transfer directory over FTP (on a slave, the
#                     master's).  With security_enabled it asks for the
#                     username and password above; without it, logins are
#                     anonymous and only private addresses may connect, as on
#                     telnet.  FTP sends passwords in clear text, like telnet.
# ftp_port:           the FTP control port (default 2121).
# ftp_passive_ports:  ports for passive data connections, as low-high (low at
#                     least 1024), so a firewall can be opened for them; empty
#                     lets the operating system choose.
");
    write_kv(&mut content, "ftp_enabled", cfg.ftp_enabled);
    write_kv(&mut content, "ftp_port", cfg.ftp_port);
    write_kv_str(&mut content, "ftp_passive_ports", &cfg.ftp_passive_ports);
    content.push('\n');

    content.push_str("\
# Add-Ons: programs in ethernetgateway-data/AddOns/ that callers start from the
# Second Menu (see the manual's Add-Ons section).
# addons_enabled:     offer the add-ons at all (true/false).
# addon_display:      Linux only: the X display a GUI add-on opens on when the
#                     gateway has no desktop of its own, e.g. :0.  Empty: such
#                     a gateway refuses GUI add-ons.
# addons_disabled:    add-ons that are installed but not offered, as their
#                     folder names separated by commas.
");
    write_kv(&mut content, "addons_enabled", cfg.addons_enabled);
    write_kv_str(&mut content, "addon_display", &cfg.addon_display);
    write_kv_str(&mut content, "addons_disabled", &cfg.addons_disabled);
    content.push('\n');

    content.push_str("\
# Punter (C1) protocol tunables.  C1 is the file-transfer protocol CCGMS /
# Novaterm / StrikeTerm speak natively on Commodore BBSes.
# punter_block_size:                 total block size in bytes (8..=255, the
#                                    7-byte header included).  255 = native max
#                                    (248-byte payload); lower it toward 40 for
#                                    noisy lines at the cost of handshake overhead.
# punter_negotiation_timeout:        seconds to wait for the peer's first code.
# punter_block_timeout:              per-block read timeout once under way.
# punter_max_retries:                handshake-code / block retry limit.
# punter_max_bad_rounds:             consecutive corrupt-block resend rounds
#                                    tolerated before giving up (kept higher
#                                    than max_retries; a real C64 peer never
#                                    caps these, so a low value strands it).
#                                    At most 1000.
# punter_negotiation_retry_interval: seconds between code re-sends.
# punter_hangup_on_failure:          drop the connection (carrier) when a
#                                    transfer gives up so the C64 — which C1
#                                    can't be told to abort — exits instead of
#                                    hanging.  Ends the whole session; off by
#                                    default.
");
    write_kv(&mut content, "punter_block_size", cfg.punter_block_size);
    write_kv(&mut content, "punter_negotiation_timeout", cfg.punter_negotiation_timeout);
    write_kv(&mut content, "punter_block_timeout", cfg.punter_block_timeout);
    write_kv(&mut content, "punter_max_retries", cfg.punter_max_retries);
    write_kv(&mut content, "punter_max_bad_rounds", cfg.punter_max_bad_rounds);
    write_kv(
        &mut content,
        "punter_negotiation_retry_interval",
        cfg.punter_negotiation_retry_interval,
    );
    write_kv(&mut content, "punter_hangup_on_failure", cfg.punter_hangup_on_failure);
    content.push('\n');

    content.push_str("\
# Configuration web server.  Renders the same settings page the GUI
# does, in a browser.  Accepts only private/loopback source IPs unless
# `disable_ip_safety` is set; unlike the telnet listener this allowlist
# applies whether or not login is required (the page shows the API key and
# can change the password).  HTTP Basic auth uses the same `security_enabled` flag and the
# `username` / `password` credentials.
# web_enabled: bind a TCP listener on `web_port` and serve the
#              configuration page.
# web_port:    TCP port for the web listener (default 8080).
");
    write_kv(&mut content, "web_enabled", cfg.web_enabled);
    write_kv(&mut content, "web_port", cfg.web_port);
    content.push('\n');

    content.push_str("\
# CP/M emulator.  When enabled, the main menu offers a 'CP/M
# System' item that runs a real CP/M 2.2 environment on an emulated Z80 - or
# an 8080, see cpm_cpu below - running .COM software the user launches,
# sandboxed to a CPM/ directory under transfer_dir.  On by default; set it off and the menu
# item is hidden and the key is rejected.
# cpm_emu_enabled: the CP/M emulator main-menu item (on by default).  It runs
#   the Z80 software a user launches -- be sure you trust the CP/M files you
#   run -- jailed to the CPM/ directory under transfer_dir and bounded by
#   cpm_emu_max_minstr; set false to hide the menu item and reject the key.
#   The guest reaches the network only through cpm_emu_uart, which now defaults
#   to rc2014_1b (the port the bundled EGT8080 terminal expects); set it to off
#   to leave the emulator with no modem.
# cpm_emu_max_minstr: runaway ceiling per program run, in millions of
#   instructions (2000 = 2 billion).  A compute-bound .COM that never reads
#   the console is aborted at this count so the A> prompt always returns.
#   Minimum 1; anything above 1000000 is CAPPED at 1000000 rather than
#   refused, so asking for `no limit' gets you as close as this goes -- which
#   at emulated speed is many hours of continuous running.  Note that
#   this bounds one transient program in the EMULATOR only: a booted disk is
#   the session and is meant to sit at its prompt, so it has no such ceiling.
# cpm_emu_uart: how the emulated CP/M reaches the virtual modem.  off = no
#   modem; a machine/port profile, e.g. rc2014_1b (the default: RC2014 SIO/2
#   0x82/0x83), altair_2sio1 (Altair 88-2SIO 0x10/0x11); aux (BDOS AUX:
#   device); or hbios_1 / hbios_2 (RomWBW HBIOS serial unit 1 / 2, reached by
#   RST 8 — for software built for RomWBW rather than for a bare UART, such as
#   the QTERM 'h' builds).
# cpm_screen_input: may the web UI's disk-screen page TYPE at a booted disk?
#   The screen itself is always readable when the web server is on; this
#   decides whether it is also a keyboard.  On by default.  The two keyboards
#   share one queue, exactly as two keyboards on one port would, so the person
#   at the terminal and the person in the browser can both type -- and their
#   characters interleave if they do it at once, which is what a shared
#   terminal is.  The ESC ESC exit gesture is NOT honoured from a browser:
#   ending a session somebody else is sitting at is not a keystroke.
# cpm_joystick: give a booted machine the Cromemco D+7A joystick board, played
#   from the keyboard of the browser watching its screen.  Off by default, so a
#   booted machine is unchanged unless you ask; turn it on for SPACEWAR and its
#   neighbours, because without it ports 18h-1Ch read FFh, and on an analogue
#   axis FFh is a stick pushed hard over.  Never fitted to a z80pack machine,
#   whose clock and timers live on those ports.  Player 1 is W/A/S/Z with X to fire, player 2 I/J/K/M with
#   N; the page says so, and its Joystick switch starts ON while this is on.
#   A held key SWINGS -- centred when pressed, full
#   deflection half a second later -- because these are analogue controls and a
#   key has no magnitude.  Needs the web server on; the terminal that started
#   the session cannot play.  Read when a boot STARTS, not per keypress: a board
#   is attached to a machine, so changing this leaves a session already running
#   with the hardware it booted with.
# cpm_boot_speed: how fast may a booted guest run?  auto (default) = the speed
#   the processor you chose actually ran at -- 2 MHz for 8080, 4 MHz for Z80;
#   unlimited = as fast as this host can, which is what every version before
#   0.9.5 did; or a number of megahertz, e.g. 4.  Measured, the unlimited case
#   reached 16.65 MHz while actually playing SPACEWAR over telnet -- about EIGHT
#   TIMES an Altair 8800 -- and 141 MHz stepped with nothing else to do.  Held to
#   2, the same session measured 1.95 MHz.  A compile enjoys the speed.  Anything
#   that keeps time by counting
#   does not: the Dazzler games are unplayable, delay loops vanish and music
#   routines are noise.  Set unlimited if you would rather your disk work flew
#   and you are not running anything real-time.  Read when a boot STARTS.
# cpm_boot_writable: may a booted disk WRITE to the images it is running?
#   ON by default, because a vintage OS saves files, formats disks and updates
#   its own directory -- boot one read-only and every SAVE appears to work and
#   is gone at the next boot.  A mounted image is read through our own
#   filesystem, which can refuse a request it does not like; a booted disk owns
#   the whole image and rewrites the file when it leaves, so there is no guard
#   left that understands what the guest is asking for.  What remains is blunt:
#   this key, and one session per image.  It applies to the boot disk AND to
#   every image that comes along mounted, because they are all in the same
#   machine.  Turn it off and the guest's writes are accepted and discarded,
#   which keeps every disk exactly as it is.  Note that re-downloading a disk
#   the guest scrambled means deleting your copy first: the download never
#   overwrites a file already in the images folder.
# open_screen_after_restart: NOT a setting -- a one-shot marker the desktop UI
#   leaves for itself.  Turning the web server on from the VDM / Dazzler button
#   restarts the gateway, and this is how the window that comes back knows to
#   finish opening the screen you asked for.  It is cleared as soon as it is
#   read.  Setting it by hand just opens a browser once on the next start.
");
    write_kv(&mut content, "cpm_emu_enabled", cfg.cpm_emu_enabled);
    write_kv(&mut content, "cpm_screen_input", cfg.cpm_screen_input);
    write_kv(&mut content, "cpm_joystick", cfg.cpm_joystick);
    write_kv(&mut content, "cpm_boot_speed", &cfg.cpm_boot_speed);
    write_kv(&mut content, "cpm_boot_writable", cfg.cpm_boot_writable);
    write_kv(&mut content, "open_screen_after_restart", cfg.open_screen_after_restart);
    write_kv(&mut content, "cpm_emu_max_minstr", cfg.cpm_emu_max_minstr);
    write_kv(&mut content, "cpm_emu_uart", &cfg.cpm_emu_uart);
    content.push_str("\
# cpm_mounts: disk images mounted on CP/M drives, as A=name.dsk,C=other.dsk.
#   A mounted drive reads and writes the CP/M filesystem inside the image
#   instead of its folder under CPM/; the folder's files are untouched and come
#   back when it is unmounted.  Names are bare filenames in CPM/images.  An
#   image needs no format prefix: no two formats here are the same size, so the
#   size names the format and the whole CP/M directory is then checked for
#   consistency.  If it checks out the image mounts READ-WRITE; if it does not
#   it mounts read-only and says why, because a file of the right size that is
#   not this filesystem (a UCSD p-System or Cromemco CDOS disk is also 256,256
#   bytes) is the one mistake no later check could catch.  A prefix (see
#   CPM/images/readme.txt) overrides the inspection.
");
    write_kv(&mut content, "cpm_mounts", &cfg.cpm_mounts);
    content.push_str("\
# cpm_boot_image: what the CP/M menu item runs.  Empty (default) = the CP/M
#   emulator: our BDOS, drives A:-P: under CPM/, EGT8080 and the virtual modem.
#   A bare filename in CPM/images instead COLD-BOOTS that disk on whichever
#   emulated MITS controller its size names - an 88-DCDD floppy board or an
#   88-HDSK hard disk - and the disk's own operating system takes the whole
#   machine.  Altair CP/M 2.2 and 3.0, Altair DOS, Disk Extended BASIC, Time
#   Sharing BASIC and Hard Disk BASIC all boot this way.  Booting is not mounting: inside a booted
#   disk there is no jail, no A> from us and no EGT8080, because the guest is
#   talking to hardware rather than to our BDOS.  Your MOUNTED images do come
#   along, each on the controller SLOT its drive letter names (B: is slot 1,
#   C: slot 2), with the booted disk always slot 0 - but what a slot IS belongs
#   to the board: a drive on the floppy controllers, a PLATTER on the 88-HDSK,
#   which carries four to a drive.  The guest names them itself and reaches
#   only as many as its own BIOS knows - four drives for stock Altair CP/M, and
#   for the 88-HDSK CP/M the fixed platter as its B:.  Disks are opened
#   WRITABLE unless cpm_boot_writable is turned off, and that answer covers
#   the mounted disks as well as the booted one.
#   A name that is no longer in CPM/images runs the EMULATOR instead and says
#   so in the log: this is a preference about which machine to run, so deleting
#   an image costs you the boot and not the whole feature.  The disk screens
#   follow what will really start, naming drives A:-P: again rather than the
#   slots of a board nobody is going to get.
");
    write_kv(&mut content, "cpm_boot_image", &cfg.cpm_boot_image);
    content.push_str("\
# cpm_boot_machine: which machine a BOOTED disk (above) thinks it is running on
#   - specifically, where it finds its console.  Ignored by the CP/M emulator,
#   which has no console to place because it services BDOS calls instead.
#     auto              DEFAULT - work it out from the disk.  A boot loader has
#                       to drive its own controller's registers, so the image
#                       says which; when it does not say plainly the Altair
#                       default stands, and the boot screen tells you which
#                       happened.  Never names a machine a disk does not work on.
#     altair_2sio       Altair 88-2SIO at 0x10/0x11 (what `auto` falls back to;
#                       every Altair disk boots because its console is here)
#     altair_sio        Altair 88-SIO at 0x00/0x01, active-low status
#     console_04        console at 0x04/0x05, ready when the bit is CLEAR
#     console_04_cuter  as above, but the guest prints by CALLing a Processor
#                       Technology CUTER ROM, which we synthesise at 0xC019
#     z80pack           z80pack cpmsim: console 0x00/0x01 and its own disk
#                       device, not the Altair boards
#     cromemco          Cromemco TU-ART console at 0x00/0x01 with the 16FDC
#                       disk controller
#   A disk that loads its operating system and then goes quiet is usually
#   looking at a console that is not there, not misreading the disk - it will
#   sit polling a keyboard port for ever.  `auto` reads a DECLARATION rather
#   than guessing: the ports the disk's own boot code drives.  It deliberately
#   does not try to pick a console for MITS disks, because those choose theirs
#   from the front-panel sense switches at run time and their BIOS carries
#   drivers for consoles they never use.
");
    write_kv(&mut content, "cpm_boot_machine", &cfg.cpm_boot_machine);
    content.push_str("\
# cpm_boot_rom: a monitor ROM loaded into a BOOTED disk's machine before it
#   starts.  Ignored by the CP/M emulator, which has no console to place.
#     off        DEFAULT - no monitor ROM
#     cuter_vdm  Processor Technology CUTER for the VDM-1, at 0xC000
#   Some disks print through a routine that was never on the disk, because on
#   the machine they were built for it was already in memory.  DISK11.DSK is
#   one: it checks for CUTER, and without it prints `This version of CP/M
#   requires CUTER for VDM-1 to be present at C000h.` and stops.  With the ROM
#   loaded it comes up on the VDM-1 screen, which the web UI serves at /vdm.
#   The file itself is not shipped - put it in CPM/roms/, or let any of the
#   three CP/M settings screens fetch it for you.  Off by default because a
#   ROM occupies memory the guest may want (2 KB at 0xC000 for this one).
");
    write_kv(&mut content, "cpm_boot_rom", &cfg.cpm_boot_rom);
    content.push_str("\
# cpm_boot_backspace: what a BOOTED disk (above) is handed when you press
#   Backspace.  Ignored by the CP/M emulator, which reads its own console line
#   and already accepts either.  Nothing asks again when a disk boots: what is
#   set here is what it gets.
#     backspace  DEFAULT - send BS (0x08), which the disk erases on
#     rubout     send the key as your terminal did (DEL, 0x7F)
#   There is no answer that is right for every disk, and this was measured
#   across two whole disk folders rather than reasoned.  MITS CP/M 2.2, Altair
#   Disk Extended BASIC and Altair Hard Disk BASIC - 24 of the 29 Altair-folder
#   disks that reach a prompt - erase on BS and read DEL as a Teletype RUBOUT,
#   which deletes the character and then PRINTS the character it deleted: type
#   TESTING, backspace over it, and the screen reads TESTINGGNIT.  CP/M 1.3,
#   1.4 and the 1975 build are the opposite - the rubout is their editing key
#   and BS prints a literal ^H - so they are the reason `rubout` exists.
#   Digital Research's own CP/M 2.2, MP/M and UCSD p-System accept either.
");
    write_kv(&mut content, "cpm_boot_backspace", &cfg.cpm_boot_backspace);
    content.push_str("\
# cpm_printer: where CP/M printer output goes.  Reaches BOTH CP/M machines,
#   like cpm_cpu, but by two different routes: in the emulator the printer is
#   an OS service (BDOS function 5 and the BIOS LIST vector), and a booted disk
#   drives a printer PORT itself (see cpm_printer_port).  Either way one
#   document is written into the transfer folder for you to print.
#     off    printer output appears on your terminal, as it always has.
#            Nothing is written to disk -- and nothing can be recovered
#            afterwards either, which is why this is no longer the default.
#     odt    an OpenDocument text file (.odt), monospaced, one page per form
#            feed - opens in LibreOffice, Word or Google Docs.  Overstrike
#            becomes real bold and underline.
#     text   DEFAULT - plain text (.txt), form feeds kept.  Nothing is written
#            until a guest actually prints.
#   The file is named PRINT-YYYYMMDD-HHMMSS from this machine's clock and lands
#   in a `printer' folder inside the transfer directory - its own folder so a
#   printer left on does not scatter documents through your files, and NOT on a
#   CP/M drive: it is for you, not for the guest, and the file-transfer menu
#   reaches it by changing directory into `printer'.
#   A job is finished after 5 SECONDS with nothing printed - CP/M has no
#   end-of-print signal, so silence is the only one there is - and in the
#   emulator also when the program returns to the A> prompt, which is exact.
#   Bold and underline survive into an .odt.  Period software does not ask for
#   them, it OVERSTRIKES - WordStar prints the line, sends a bare CR and
#   reprints just the emphasised run at the same columns - and that is turned
#   into real styling.  Measured against WordStar 3.0.  Which is also why
#   cpm_printer_autolf matters: with the switch on, an overstrike pass lands on
#   a line of its own instead of on top of the text.
");
    write_kv(&mut content, "cpm_printer", &cfg.cpm_printer);
    content.push_str("\
# cpm_printer_port: which printer board a BOOTED disk finds.  Ignored by the
#   emulator, whose printer is a BDOS service with no port at all, and ignored
#   entirely when cpm_printer = off.
#     altair_c  DEFAULT - Altair line printer, data register 03h
#     off       a booted disk has no printer
#   Measured, not reasoned: Altair Hard Disk BASIC answering LINEPRINTER? C
#   initialises with OUT 03h<-11h / OUT 02h<-00h and then sends one 7-bit ASCII
#   character per byte to 03h, ending each line with a bare CR.  The status
#   register is not emulated because it does not need to be - an unclaimed port
#   reads 0xFF here, and every period convention reads a high bit as ready.
");
    write_kv(&mut content, "cpm_printer_port", &cfg.cpm_printer_port);
    content.push_str("\
# cpm_printer_autolf: does a bare carriage return advance the paper?
#   The DIP switch a real printer interface carried, and it carried one because
#   the byte stream cannot say.  Both meanings are in use by period software on
#   the SAME Altair line printer, and both were measured here:
#     - Altair Hard Disk BASIC's LPRINT sends ALPHA<CR>BETA<CR> and no line feed
#       at all, so a bare CR is its line ending.  With the switch off the whole
#       report prints on one line.
#     - WordStar 3.0 (installed for a `Teletype-like printer') emphasises by
#       OVERSTRIKING: it prints the line, sends a bare CR, and reprints just the
#       bold run at the same columns.  With the switch on, every emphasised
#       fragment lands on a line of its own instead of on top of the text.
#     auto   DEFAULT - whatever was measured for the printer in question: on for
#            the booted disk's Altair line printer, off for the emulator's LST:
#            service (CP/M sends CR LF, so overstrike is meaningful there)
#     on     a bare CR ends the line          (Altair BASIC, Disk BASIC)
#     off    a bare CR returns and overprints (WordStar, and anything that
#            emphasises the way a daisy-wheel printer did)
");
    write_kv(&mut content, "cpm_printer_autolf", &cfg.cpm_printer_autolf);
    content.push_str("\
# cpm_cpu: which processor BOTH CP/M machines run - the emulator's transient
#   programs and a booted disk's whole operating system.  The only CP/M setting
#   that reaches both.
#     z80   DEFAULT - a Zilog Z80.  A strict superset of the 8080, so it runs
#           every 8080 disk here, and Altairs were very commonly fitted with a
#           Z80 upgrade board.
#     8080  an Intel 8080 - the processor the Altair actually shipped with, and
#           the more literal machine for these disks.
#   THE TERMINAL: this gateway places EGT8080.COM on CP/M drive A:.  It is
#   built to the 8080's instruction set, so it runs on EITHER setting - which
#   is why it is the only one shipped.  Choose the 8080 when you are
#   running period 8080 software - notably diagnostics that identify the CPU
#   from DCR A setting parity rather than overflow, and are therefore RIGHT to
#   fail on a Z80.
");
    write_kv(&mut content, "cpm_cpu", &cfg.cpm_cpu);
    content.push_str("\
# The CP/M virtual modem's saved AT profile, written by AT&W from inside the
# emulator and reloaded on power-up and on ATZ - exactly as the physical ports
# save theirs.  Hand-editing is fine; AT&F ignores all of it and returns the
# modem to factory defaults.  cpm_emu_s_regs is S0..S27 comma-separated, and
# empty means the power-on values.
");
    write_kv(&mut content, "cpm_emu_echo", cfg.cpm_emu_modem.echo);
    write_kv(&mut content, "cpm_emu_verbose", cfg.cpm_emu_modem.verbose);
    write_kv(&mut content, "cpm_emu_quiet", cfg.cpm_emu_modem.quiet);
    write_kv(&mut content, "cpm_emu_x_code", cfg.cpm_emu_modem.x_code);
    write_kv(&mut content, "cpm_emu_dcd_mode", cfg.cpm_emu_modem.dcd_mode);
    write_kv(&mut content, "cpm_emu_s_regs", &cfg.cpm_emu_modem.s_regs);
    content.push('\n');

    content.push_str("\
# Serial ports.  The gateway exposes two physically independent ports —
# Port A and Port B — each with its own enabled flag, role (modem
# emulator, telnet-serial console, or Kermit server), serial parameters,
# and persisted AT/S-register state.
#
# <port>_enabled = true activates that port.  <port>_mode selects its role:
#   modem    — run the Hayes AT command emulator
#   console  — expose the port via the telnet menu's Serial Gateway,
#              bridging the telnet client directly to the wire.
#   kermit   — run an always-on Kermit server directly on the wire
#              (no AT layer; bypasses auth — trusted lines only).
#
# Legacy single-port configs (using bare `serial_*` keys) auto-migrate
# into Port A on first read; this writer always emits the dual-port form.
");
    write_serial_port_section(&mut content, "Serial Port A", "serial_a", &cfg.serial_a);
    write_serial_port_section(&mut content, "Serial Port B", "serial_b", &cfg.serial_b);

    content.push_str("\
# SSH server interface (encrypted access to the gateway).  Set
# ssh_enabled = true to activate.  Authenticates against the unified
# `username` / `password` above — telnet, SSH, FTP and the web UI share
# one credential pair.
");
    write_kv(&mut content, "ssh_enabled", cfg.ssh_enabled);
    content.push('\n');

    content.push_str("# SSH server port\n");
    write_kv(&mut content, "ssh_port", cfg.ssh_port);
    content.push('\n');

    content.push_str("\
# Authentication mode for the OUTBOUND SSH Gateway (the menu item that
# proxies to a remote SSH server).  Values:
#   key      — use the gateway's built-in Ed25519 client key.  Copy the
#              public half (shown in the GUI Server > More popup, or
#              extract with
#              `ssh-keygen -y -f ethernetgateway-data/ethernet_gateway_ssh_key`)
#              into the remote's ~/.ssh/authorized_keys first.
#   password — prompt the operator for the remote account's password on
#              each connect.  No key is offered.
");
    write_kv_str(&mut content, "ssh_gateway_auth", &cfg.ssh_gateway_auth);
    content.push('\n');

    content.push_str("\
# ── Master/Slave serial extender (relay) ───────────────────────
# gateway_role: standalone (default) | master | slave.  Standalone is
# today's behavior — the relay feature is entirely inert.  Roles are
# mutually exclusive.
");
    write_kv_str(&mut content, "gateway_role", &cfg.gateway_role);
    content.push('\n');

    content.push_str("\
# master_accept_relays: a MASTER only accepts relay channels from slaves
# when this is on.  Off by default so accepting relays is never implied
# by enabling SSH for normal logins.
");
    write_kv(&mut content, "master_accept_relays", cfg.master_accept_relays);
    content.push_str("\
# allow_relay_kermit: a MASTER serves its own Kermit server to a slave port
#   that is in Kermit-server mode, so the device on the slave's wire lists,
#   uploads to and downloads from THIS machine's transfer directory.  Off by
#   default: Kermit server mode has no authentication of its own (same reason
#   allow_atdt_kermit and kermit_server_enabled are opt-in).
");
    write_kv(&mut content, "allow_relay_kermit", cfg.allow_relay_kermit);
    content.push('\n');

    content.push_str("\
# SLAVE settings — where to reach the master and the credentials to log
# in with (must match the master's unified username/password).  Ignored
# unless gateway_role = slave.
");
    write_kv_str(&mut content, "slave_master_host", &cfg.slave_master_host);
    write_kv(&mut content, "slave_master_port", cfg.slave_master_port);
    write_kv_str(&mut content, "slave_master_username", &cfg.slave_master_username);
    write_kv_str(&mut content, "slave_master_password", &cfg.slave_master_password);
    content.push('\n');

    // The generated config is a documentation surface, and this line offered a
    // choice that does nothing: `raw` parses and stores, but no raw transport
    // exists, so the relay still rides SSH.  Setting it warned only in the
    // startup log — which an operator editing this file by hand has no reason
    // to be reading.  No UI exposes the key at all (deliberately: see the
    // web-form key list), so this comment is the only place a hand-editor
    // learns.
    content.push_str(
        "# relay_transport: ssh (default, recommended) | raw\n\
         #   raw is NOT yet implemented -- setting it changes nothing and the\n\
         #   relay still uses SSH.  No configuration screen offers this key;\n\
         #   it is settable only here.\n",
    );
    write_kv_str(&mut content, "relay_transport", &cfg.relay_transport);
    content
}

/// Write the config file, replacing it whole or not at all.
fn write_config_file(path: &str, cfg: &Config) -> Result<(), String> {
    // The directory must exist before anything in it can be written.
    // `main` creates it at startup, but relying on that alone was wrong twice
    // over: a unit test reaches this writer without going through `main` (which
    // is how the missing directory was found), and an operator can remove the
    // folder while the gateway is running.  The parent of `path` rather than
    // `DATA_DIR`: under `cfg(test)` this writes to a temp file, and a guard on
    // the constant created a folder it never used -- see `ensure_parent_dir`.
    ensure_parent_dir(path);
    let content = render_config(cfg);

    // Write to a per-PID + per-thread tmp file with owner-only mode
    // from the moment of creation, then rename into place.  On Unix
    // we open with `O_CREAT|O_EXCL` and mode 0o600 in one syscall so
    // the file is never visible at default-umask permissions — the
    // config holds plaintext credentials (telnet password, SSH
    // password, Groq API key) and a post-write `chmod` would leave
    // a brief 0o644 window on a shared host.  Windows users on
    // multi-user systems should place the binary in a per-user
    // folder to get equivalent NTFS ACL protection.
    //
    // The PID suffix prevents two instances in the same working
    // directory from clobbering each other's tmp; the per-process
    // atomic counter prevents two threads in the same process from
    // doing the same (e.g. a SIGHUP-driven reload firing concurrently
    // with a GUI-driven save).
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::SeqCst);
    let tmp = format!("{}.{}.{}.tmp", path, std::process::id(), seq);

    // fsync the tmp file's contents to disk *before* the rename.  A rename
    // is only atomic with respect to the directory entry, not the data
    // blocks: on a crash or power loss between write and rename the entry
    // can point at a zero-length or partially-written file.  That truncated
    // config then fails to parse and — with the M-12 guard — halts startup,
    // or (pre-guard) reset the gateway to insecure defaults.  fsync closes
    // that window so a rename never publishes unflushed bytes.
    #[cfg(unix)]
    let write_result = {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .and_then(|mut f| f.write_all(content.as_bytes()).and_then(|()| f.sync_all()))
            .and_then(|()| std::fs::rename(&tmp, path))
    };
    #[cfg(not(unix))]
    let write_result = std::fs::File::create(&tmp)
        .and_then(|mut f| {
            use std::io::Write;
            f.write_all(content.as_bytes()).and_then(|()| f.sync_all())
        })
        .and_then(|()| std::fs::rename(&tmp, path));

    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("could not write {}: {}", path, e));
    }
    Ok(())
}

/// Two of this process's listeners configured onto one port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortClash {
    pub port: u16,
    pub a: &'static str,
    pub b: &'static str,
}

impl PortClash {
    /// The listener of the two that is not `name`.
    pub fn other_than(&self, name: &str) -> &'static str {
        if self.a == name { self.b } else { self.a }
    }
}

impl std::fmt::Display for PortClash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "port {} is set for both the {} and {} listeners", self.port, self.a, self.b)
    }
}

/// Every listener this process binds: its name (as `bindwatch` registers it),
/// whether it is on, and its port.  The SSH listener also carries the relay.
pub fn listeners(cfg: &Config) -> [(&'static str, bool, u16); 5] {
    [
        ("telnet", cfg.telnet_enabled, cfg.telnet_port),
        ("SSH", cfg.ssh_enabled, cfg.ssh_port),
        ("web", cfg.web_enabled, cfg.web_port),
        ("Kermit", cfg.kermit_server_enabled, cfg.kermit_server_port),
        ("FTP", cfg.ftp_enabled, cfg.ftp_port),
    ]
}

/// The name a clash with the FTP passive range is reported under.  Not a
/// listener of its own, but it binds ports, and a range that takes in a
/// listener's port fails one of them at random.
pub const FTP_PASSIVE_RANGE: &str = "FTP passive range";

/// Whether `v` can be an `addon_display`: empty, or an X display name such
/// as `:0`, `:1.0` or `host:0` -- letters, digits and `.:_-` only, with a
/// colon.  It is put in a child's `DISPLAY` and nowhere else, so this is
/// about catching a typo, not about safety.
pub(crate) fn valid_addon_display(v: &str) -> bool {
    v.is_empty()
        || (v.len() <= 64
            && v.contains(':')
            && v.chars().all(|c| c.is_ascii_alphanumeric() || ".:_-".contains(c)))
}

/// `addons_disabled` as stored: names trimmed, empties and repeats dropped,
/// joined by `,`.  Names keep their case -- they are folder names, and a
/// Linux folder `Hello` is not `hello`.
pub(crate) fn normalize_addon_list(v: &str) -> String {
    let mut seen: Vec<&str> = Vec::new();
    for name in v.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        if !seen.contains(&name) {
            seen.push(name);
        }
    }
    seen.join(",")
}

/// Parse `ftp_passive_ports`: `Some(None)` for empty (the OS chooses),
/// `Some(Some(range))` for `low-high` or a single port, `None` for anything
/// else -- including a range starting below 1024, which would need root on
/// Unix and collide with well-known services everywhere.
pub fn parse_passive_ports(value: &str) -> Option<Option<std::ops::RangeInclusive<u16>>> {
    let value = value.trim();
    if value.is_empty() {
        return Some(None);
    }
    let (lo, hi) = match value.split_once('-') {
        Some((lo, hi)) => (lo.trim().parse::<u16>().ok()?, hi.trim().parse::<u16>().ok()?),
        None => {
            let p = value.parse::<u16>().ok()?;
            (p, p)
        }
    };
    (lo >= 1024 && lo <= hi).then_some(Some(lo..=hi))
}

/// The listener a port or enable key belongs to, if it belongs to one.
pub fn listener_of_key(key: &str) -> Option<&'static str> {
    match key {
        "telnet_port" | "telnet_enabled" => Some("telnet"),
        "ssh_port" | "ssh_enabled" => Some("SSH"),
        "web_port" | "web_enabled" => Some("web"),
        "kermit_server_port" | "kermit_server_enabled" => Some("Kermit"),
        "ftp_port" | "ftp_enabled" => Some("FTP"),
        "ftp_passive_ports" => Some(FTP_PASSIVE_RANGE),
        _ => None,
    }
}

fn port_clashes(cfg: &Config) -> Vec<PortClash> {
    let l = listeners(cfg);
    let mut out = Vec::new();
    for i in 0..l.len() {
        for j in i + 1..l.len() {
            if l[i].1 && l[j].1 && l[i].2 == l[j].2 {
                out.push(PortClash { port: l[i].2, a: l[i].0, b: l[j].0 });
            }
        }
    }
    // A passive range that takes in an enabled listener's port -- the FTP
    // control port included.  Reported once per listener, at that port.
    if cfg.ftp_enabled
        && let Some(Some(range)) = parse_passive_ports(&cfg.ftp_passive_ports)
    {
        for (name, on, port) in l {
            if on && range.contains(&port) {
                out.push(PortClash { port, a: FTP_PASSIVE_RANGE, b: name });
            }
        }
    }
    out
}

/// A clash `after` has that `before` did not.
///
/// **Only a new one.**  Two listeners on one port bind one and fail the other
/// with "address in use", and the startup warning used to blame another
/// program for it -- and advise `pkill`, which stops this gateway.  The setup
/// wizard refused such a save; the three editors did not.  They refuse it now
/// through this, on the configuration the save would produce.  A clash already
/// in the file (hand-edited) does not block saving something unrelated: it is
/// named at startup by `bindwatch`, and refusing every save until it is fixed
/// would lock the operator out of the screen they would fix it from.
pub fn new_port_clash(before: &Config, after: &Config) -> Option<PortClash> {
    let old = port_clashes(before);
    port_clashes(after).into_iter().find(|c| !old.contains(c))
}

/// Put every listener setting in `cfg` back to what `from` has.
fn keep_listeners(from: &Config, cfg: &mut Config) {
    cfg.telnet_enabled = from.telnet_enabled;
    cfg.telnet_port = from.telnet_port;
    cfg.ssh_enabled = from.ssh_enabled;
    cfg.ssh_port = from.ssh_port;
    cfg.web_enabled = from.web_enabled;
    cfg.web_port = from.web_port;
    cfg.kermit_server_enabled = from.kermit_server_enabled;
    cfg.kermit_server_port = from.kermit_server_port;
    cfg.ftp_enabled = from.ftp_enabled;
    cfg.ftp_port = from.ftp_port;
    cfg.ftp_passive_ports = from.ftp_passive_ports.clone();
}

/// [`new_port_clash`] for a save of `pairs` over `cfg`, applied as
/// [`update_config_values`] would apply them.
#[cfg(test)]
fn port_clash_after(cfg: &Config, pairs: &[(&str, &str)]) -> Option<PortClash> {
    let mut after = cfg.clone();
    for &(key, value) in pairs {
        apply_config_key(&mut after, key, value);
    }
    new_port_clash(cfg, &after)
}

/// Update a single key in the config file and the in-memory singleton.
/// Reads the current file, updates the key, writes it back, and refreshes
/// the global config so that subsequent `get_config()` calls see the change.
/// `Some` when the listener settings were refused -- see
/// [`update_config_values`].
pub fn update_config_value(key: &str, value: &str) -> Option<PortClash> {
    update_config_values(&[(key, value)])
}

/// Update multiple keys in a single read-modify-write cycle.
/// Holds the global CONFIG lock for the entire operation to prevent
/// concurrent callers from overwriting each other's changes.
///
/// `Some(clash)` when the save would have put two listeners on one port: the
/// listener settings were left as they were and everything else was saved.
/// An editor reports it from here rather than from a check of its own made
/// beforehand, which a save from another surface can overtake.
pub fn update_config_values(pairs: &[(&str, &str)]) -> Option<PortClash> {
    update_config_values_reporting(pairs).0
}

/// What a save is applied to: the settings as the file has them, so a hand edit
/// made while running is kept -- or the running ones, when the file is behind
/// them, unreadable or gone.  Call with the `CONFIG` lock held, giving what it
/// holds.
fn base_for_save(running: Option<&Config>) -> Config {
    let path = config_file_path();
    if let (true, Some(running)) = (file_is_behind(), running) {
        running.clone()
    } else if Path::new(&path).exists() {
        match read_config_file_checked(&path) {
            Ok(c) => c,
            // Unreadable mid-run: keep the current in-memory config rather
            // than clobbering the on-disk file with defaults in the write
            // below (same insecure-downgrade hazard as at startup).
            Err(e) => {
                glog!(
                    "Warning: could not read {} ({}); keeping current settings.",
                    CONFIG_FILE, e
                );
                running.cloned().unwrap_or_default()
            }
        }
    } else {
        // Gone mid-run: the running config is put back.  Defaults here made the
        // next small save of anything -- a weather lookup, a moved window -- a
        // live factory reset, with the login off.  To start over, delete the
        // file while the gateway is stopped.
        if running.is_some() {
            glog!("Warning: {} is missing; writing it again from the running settings.", CONFIG_FILE);
        }
        running.cloned().unwrap_or_default()
    }
}

/// [`update_config_values`], also returning why the file could not be written,
/// if it could not.  The running config takes the change either way.
pub fn update_config_values_reporting(pairs: &[(&str, &str)]) -> (Option<PortClash>, Option<String>) {
    let mut guard = CONFIG.lock().unwrap_or_else(|e| e.into_inner());
    let path = config_file_path();
    let mut cfg = base_for_save(guard.as_ref());
    let was_cpm_enabled = cfg.cpm_emu_enabled;
    // The ports as the file has them, so a device that CHANGES can be told
    // from one that merely is what it was -- see
    // `enable_ports_that_gained_a_device`.
    let before_ports = cfg.clone();
    for &(key, value) in pairs {
        apply_config_key(&mut cfg, key, value);
    }
    // Applied after the pairs, so pointing a port at a device turns it on even
    // when the same save carries the (unticked, therefore absent, therefore
    // false) Enabled checkbox the operator forgot.  That is the whole point:
    // the forgotten tick is the defect being fixed.
    enable_ports_that_gained_a_device(&before_ports, &mut cfg);
    // **The last word on two listeners sharing a port**, under the lock and
    // against the file it rewrites -- so two editors changing one port each
    // at the same moment cannot each pass a check on a snapshot and combine
    // into a clash, and a writer that never asked (a confirm popup) is held
    // to the rule too.  The editors report the clash returned here rather
    // than checking for themselves.  The listener settings stay as they
    // were; the rest of the save goes ahead.
    let refused = new_port_clash(&before_ports, &cfg);
    if let Some(clash) = refused {
        glog!("Not saved: {clash}. Two listeners can't share a port; the listener settings were left as they were.");
        keep_listeners(&before_ports, &mut cfg);
    }
    // Whatever the caller was setting, the password does not go back to disk
    // in the clear.  Unconditional rather than gated on `pairs` naming
    // `password`: this rewrites the file from the whole struct, so a save of
    // some unrelated screen is just as capable of persisting a cleartext
    // value it read a moment ago.
    crate::credential::hash_if_cleartext(&mut cfg.password);
    cfg.clamp_transfer_limits();
    // Turning the emulator on lays out its folders straight away, so an
    // operator can put software in CPM/A and a disk image in CPM/images
    // without first having to start a session.  Only on the transition: doing
    // it on every save would be a filesystem sweep per settings change.
    let cpm_turned_on = cfg.cpm_emu_enabled && !was_cpm_enabled;
    if cpm_turned_on {
        ensure_cpm_layout(&cfg);
    }
    // Turning the emulator off releases every mounted image, so the files are
    // not held open by a feature nobody can reach any more.  `cpm_mounts` is
    // left alone: turning it back on should restore what was mounted.
    if was_cpm_enabled && !cfg.cpm_emu_enabled {
        crate::cpm::image::registry::clear_all();
    }
    // High-frequency runtime persistence (setting toggles, AT&W, etc.):
    // best-effort with a logged warning, and returned for the web page's Save.
    let unwritten = write_config_file(&path, &cfg).err();
    note_write(unwritten.is_none(), guard.as_ref());
    if let Some(e) = &unwritten {
        glog!("Warning: {}", e);
    }
    let mounts_for = cpm_turned_on.then(|| cfg.clone());
    *guard = Some(cfg);
    drop(guard);
    if let Some(cfg) = mounts_for {
        restore_cpm_mounts(&cfg);
    }
    (refused, unwritten)
}

/// Apply one per-port key/value pair to a `SerialPortConfig`.  `suffix`
/// is the part of the key after the `serial_a_` / `serial_b_` prefix
/// (e.g. `"baud"`, `"stored_2"`).  Validation rules mirror
/// `read_serial_port_config` so both code paths accept exactly the same
/// set of values.
fn apply_serial_port_key(port: &mut SerialPortConfig, suffix: &str, value: &str) {
    match suffix {
        "enabled" => port.enabled = value.eq_ignore_ascii_case("true"),
        "mode" => {
            let lower = value.trim().to_ascii_lowercase();
            if matches!(lower.as_str(), "modem" | "console" | "kermit") {
                port.mode = lower;
            }
        }
        "port" => port.port = value.to_string(),
        "baud" => {
            if let Ok(v) = value.parse::<u32>() && v >= 300 {
                port.baud = v;
            }
        }
        "databits" => {
            if let Ok(v) = value.parse::<u8>() && matches!(v, 5..=8) {
                port.databits = v;
            }
        }
        "parity" => {
            let lower = value.trim().to_ascii_lowercase();
            if matches!(lower.as_str(), "none" | "odd" | "even") {
                port.parity = lower;
            }
        }
        "stopbits" => {
            if let Ok(v) = value.parse::<u8>() && (v == 1 || v == 2) {
                port.stopbits = v;
            }
        }
        "flowcontrol" => {
            let lower = value.trim().to_ascii_lowercase();
            if matches!(lower.as_str(), "none" | "hardware" | "software") {
                port.flowcontrol = lower;
            }
        }
        "echo" => port.echo = value.eq_ignore_ascii_case("true"),
        "verbose" => port.verbose = value.eq_ignore_ascii_case("true"),
        "quiet" => port.quiet = value.eq_ignore_ascii_case("true"),
        "s_regs" => port.s_regs = value.to_string(),
        "x_code" => {
            if let Ok(v) = value.parse::<u8>() && v <= 4 {
                port.x_code = v;
            }
        }
        "dtr_mode" => {
            if let Ok(v) = value.parse::<u8>() && v <= 3 {
                port.dtr_mode = v;
            }
        }
        "flow_mode" => {
            if let Ok(v) = value.parse::<u8>() && v <= 4 {
                port.flow_mode = v;
            }
        }
        "dcd_mode" => {
            if let Ok(v) = value.parse::<u8>() && v <= 1 {
                port.dcd_mode = v;
            }
        }
        "stored_0" => port.stored_numbers[0] = value.to_string(),
        "stored_1" => port.stored_numbers[1] = value.to_string(),
        "stored_2" => port.stored_numbers[2] = value.to_string(),
        "stored_3" => port.stored_numbers[3] = value.to_string(),
        "petscii_translate" => port.petscii_translate = value.eq_ignore_ascii_case("true"),
        "drive_carrier" => port.drive_carrier = value.eq_ignore_ascii_case("true"),
        // Only one of the three offered values.  An unrecognised one is treated
        // as `passthrough` at run time, so accepting it here would leave the
        // file claiming a behaviour the wire is not getting.
        "backspace" => {
            let v = value.trim().to_ascii_lowercase();
            if crate::serial::BACKSPACE_CHOICES.iter().any(|(k, _)| *k == v) {
                port.backspace = v;
            }
        }
        "gateway_petscii" => {
            let v = value.trim().to_ascii_lowercase();
            if crate::serial::GW_PETSCII_CHOICES.iter().any(|(k, _)| *k == v) {
                port.gateway_petscii = v;
            }
        }
        _ => {}
    }
}

/// Construct the per-port config key for `id` and `suffix`, e.g.
/// `serial_key(SerialPortId::A, "baud")` → `"serial_a_baud"`.  Used by
/// runtime persistence paths (modem AT&W, telnet revert) that need to
/// target a specific port's keys.
pub fn serial_key(id: SerialPortId, suffix: &str) -> String {
    format!(
        "serial_{}_{}",
        match id {
            SerialPortId::A => "a",
            SerialPortId::B => "b",
        },
        suffix
    )
}

/// Apply a single key-value pair to a Config struct.
pub(crate) fn apply_config_key(cfg: &mut Config, key: &str, value: &str) {
    match key {
        "telnet_enabled" => cfg.telnet_enabled = value.eq_ignore_ascii_case("true"),
        "telnet_port" => {
            if let Ok(v) = value.parse::<u16>() && v >= 1 {
                cfg.telnet_port = v;
            }
        }
        "telnet_gateway_negotiate" => {
            cfg.telnet_gateway_negotiate = value.eq_ignore_ascii_case("true");
        }
        "telnet_gateway_raw" => {
            cfg.telnet_gateway_raw = value.eq_ignore_ascii_case("true");
        }
        "telnet_gateway_cr_nul" => {
            cfg.telnet_gateway_cr_nul = value.eq_ignore_ascii_case("true");
        }
        "gateway_debug" => cfg.gateway_debug = value.eq_ignore_ascii_case("true"),
        "gateway_petscii_translate" => {
            cfg.gateway_petscii_translate = value.eq_ignore_ascii_case("true")
        }
        // Both accept 0 deliberately — 0 is "auto", not an invalid width, so
        // these must not carry the `v >= 1` guard the port keys use.
        "gateway_term_width" => {
            if let Ok(v) = value.parse::<u16>() {
                cfg.gateway_term_width = v;
            }
        }
        "gateway_term_height" => {
            if let Ok(v) = value.parse::<u16>() {
                cfg.gateway_term_height = v;
            }
        }
        "enable_console" => cfg.enable_console = value.eq_ignore_ascii_case("true"),
        "setup_wizard_completed" => {
            cfg.setup_wizard_completed = value.eq_ignore_ascii_case("true")
        }
        "security_enabled" => cfg.security_enabled = value.eq_ignore_ascii_case("true"),
        "disable_ip_safety" => cfg.disable_ip_safety = value.eq_ignore_ascii_case("true"),
        "username" => cfg.username = value.to_string(),
        "password" => cfg.password = value.to_string(),
        // Blank is not a folder: the reader turns it into the default, so
        // taking it here made the live config disagree with the file.
        "transfer_dir" => {
            if !value.trim().is_empty() {
                cfg.transfer_dir = value.to_string();
            }
        }
        "place_bundled_terminals" => {
            cfg.place_bundled_terminals = value.eq_ignore_ascii_case("true")
        }
        "gui_window_geometry" => cfg.gui_window_geometry = value.trim().to_string(),
        "gui_zoom" => cfg.gui_zoom = value.trim().to_string(),
        "max_sessions" => {
            if let Ok(v) = value.parse::<usize>() && v >= 1 {
                cfg.max_sessions = v;
            }
        }
        "idle_timeout_secs" => {
            if let Ok(v) = value.parse() {
                cfg.idle_timeout_secs = v;
            }
        }
        // 0 is a legal value here -- it means "never shown", which is how an
        // operator asks to see the welcome page again -- so this parses
        // without a lower bound.
        "welcome_first_shown" => {
            if let Ok(v) = value.parse() {
                cfg.welcome_first_shown = v;
            }
        }
        // 0 is a legal value here -- it disables the rate limit -- so this
        // one has no `>= 1` guard, unlike its window below.
        "conn_rate_max" => {
            if let Ok(v) = value.parse() {
                cfg.conn_rate_max = v;
            }
        }
        "conn_rate_window_secs" => {
            if let Ok(v) = value.parse::<u64>() && v >= 1 {
                cfg.conn_rate_window_secs = v;
            }
        }
        "groq_api_key" => cfg.groq_api_key = value.to_string(),
        // Not checked against a list of models: the list is Groq's and changes
        // without us, so a guard here could only be wrong later.  Blank is
        // allowed and means the shipped default.
        "ai_model" => cfg.ai_model = value.trim().to_string(),
        "browser_homepage" => cfg.browser_homepage = value.to_string(),
        // Accept the legacy key name too so a live update via the old name
        // still lands (mirrors the reader's fallback).
        "weather_location" | "weather_zip" => cfg.weather_location = value.to_string(),
        "weather_units" => {
            let v = value.trim().to_ascii_lowercase();
            if matches!(v.as_str(), "auto" | "us" | "metric") {
                cfg.weather_units = v;
            }
        }
        "verbose" => cfg.verbose = value.eq_ignore_ascii_case("true"),
        "log_to_file" => cfg.log_to_file = value.eq_ignore_ascii_case("true"),
        // Trimmed to match `logger::file_policy_from`, which trims before using
        // the path; an empty value is a valid "switch file logging off".
        "log_file" => cfg.log_file = value.trim().to_string(),
        // No `>= 1` floor on either limit — unlike most numeric keys here, `0`
        // is meaningful for both: no size rotation, and keep no rotated
        // generations.  See `logger::should_rotate` / `logger::rotate`.
        "log_max_size_kb" => {
            if let Ok(v) = value.parse::<u64>() {
                cfg.log_max_size_kb = v;
            }
        }
        "log_max_files" => {
            // Clamped, like the loader -- see [`MAX_LOG_MAX_FILES`].
            if let Ok(v) = value.parse::<u32>() {
                cfg.log_max_files = v.min(MAX_LOG_MAX_FILES);
            }
        }
        "xmodem_negotiation_timeout" => {
            if let Ok(v) = value.parse::<u64>() && v >= 1 {
                cfg.xmodem_negotiation_timeout = v;
            }
        }
        "xmodem_block_timeout" => {
            if let Ok(v) = value.parse::<u64>() && v >= 1 {
                cfg.xmodem_block_timeout = v;
            }
        }
        "xmodem_max_retries" => {
            if let Ok(v) = value.parse::<usize>() && v >= 1 {
                cfg.xmodem_max_retries = v;
            }
        }
        "xmodem_negotiation_retry_interval" => {
            if let Ok(v) = value.parse::<u64>() && v >= 1 {
                cfg.xmodem_negotiation_retry_interval = v;
            }
        }
        "zmodem_negotiation_timeout" => {
            if let Ok(v) = value.parse::<u64>() && v >= 1 {
                cfg.zmodem_negotiation_timeout = v;
            }
        }
        "zmodem_frame_timeout" => {
            if let Ok(v) = value.parse::<u64>() && v >= 1 {
                cfg.zmodem_frame_timeout = v;
            }
        }
        "zmodem_max_retries" => {
            if let Ok(v) = value.parse::<u32>() && v >= 1 {
                cfg.zmodem_max_retries = v;
            }
        }
        "zmodem_negotiation_retry_interval" => {
            if let Ok(v) = value.parse::<u64>() && v >= 1 {
                cfg.zmodem_negotiation_retry_interval = v;
            }
        }
        "kermit_negotiation_timeout" => {
            if let Ok(v) = value.parse::<u64>() && v >= 1 {
                cfg.kermit_negotiation_timeout = v;
            }
        }
        "kermit_packet_timeout" => {
            if let Ok(v) = value.parse::<u64>() && v >= 1 {
                cfg.kermit_packet_timeout = v;
            }
        }
        "kermit_idle_timeout" => {
            // No `>= 1` floor — `0` is the explicit "disable" sentinel
            // matching the loader's filter at `read_config_file`.
            if let Ok(v) = value.parse::<u64>() {
                cfg.kermit_idle_timeout = v;
            }
        }
        "kermit_max_retries" => {
            if let Ok(v) = value.parse::<u32>() && v >= 1 {
                cfg.kermit_max_retries = v;
            }
        }
        "kermit_max_packet_length" => {
            if let Ok(v) = value.parse::<u16>() && (10..=9024).contains(&v) {
                cfg.kermit_max_packet_length = v;
            }
        }
        "kermit_window_size" => {
            if let Ok(v) = value.parse::<u8>() && (1..=31).contains(&v) {
                cfg.kermit_window_size = v;
            }
        }
        "kermit_block_check_type" => {
            if let Ok(v) = value.parse::<u8>() && matches!(v, 1..=3) {
                cfg.kermit_block_check_type = v;
            }
        }
        "kermit_long_packets" => {
            cfg.kermit_long_packets = value.eq_ignore_ascii_case("true");
        }
        "kermit_sliding_windows" => {
            cfg.kermit_sliding_windows = value.eq_ignore_ascii_case("true");
        }
        "kermit_streaming" => {
            cfg.kermit_streaming = value.eq_ignore_ascii_case("true");
        }
        "kermit_attribute_packets" => {
            cfg.kermit_attribute_packets = value.eq_ignore_ascii_case("true");
        }
        "kermit_repeat_compression" => {
            cfg.kermit_repeat_compression = value.eq_ignore_ascii_case("true");
        }
        "kermit_8bit_quote" => {
            let lower = value.trim().to_ascii_lowercase();
            if matches!(lower.as_str(), "auto" | "on" | "off") {
                cfg.kermit_8bit_quote = lower;
            }
        }
        "kermit_resume_partial" => {
            cfg.kermit_resume_partial = value.eq_ignore_ascii_case("true");
        }
        "kermit_resume_max_age_hours" => {
            if let Ok(v) = value.parse::<u32>() && v >= 1 {
                cfg.kermit_resume_max_age_hours = v;
            }
        }
        "kermit_locking_shifts" => {
            cfg.kermit_locking_shifts = value.eq_ignore_ascii_case("true");
        }
        "kermit_wait_for_receiver" => {
            cfg.kermit_wait_for_receiver = value.eq_ignore_ascii_case("true");
        }
        "allow_peer_dial" => {
            cfg.allow_peer_dial = value.eq_ignore_ascii_case("true");
        }
        "allow_atdt_kermit" => {
            cfg.allow_atdt_kermit = value.eq_ignore_ascii_case("true");
        }
        "kermit_server_enabled" => {
            cfg.kermit_server_enabled = value.eq_ignore_ascii_case("true");
        }
        "kermit_server_port" => {
            if let Ok(v) = value.parse::<u16>() && v >= 1 {
                cfg.kermit_server_port = v;
            }
        }
        "ftp_enabled" => cfg.ftp_enabled = value.eq_ignore_ascii_case("true"),
        "ftp_port" => {
            if let Ok(v) = value.parse::<u16>() && v >= 1 {
                cfg.ftp_port = v;
            }
        }
        "ftp_passive_ports" => {
            if parse_passive_ports(value).is_some() {
                cfg.ftp_passive_ports = value.trim().to_string();
            }
        }
        "addons_enabled" => cfg.addons_enabled = value.eq_ignore_ascii_case("true"),
        "addon_display" => {
            if valid_addon_display(value.trim()) {
                cfg.addon_display = value.trim().to_string();
            }
        }
        "addons_disabled" => cfg.addons_disabled = normalize_addon_list(value),
        "punter_block_size" => {
            if let Ok(v) = value.parse::<u16>() && (8..=255).contains(&v) {
                cfg.punter_block_size = v;
            }
        }
        "punter_negotiation_timeout" => {
            if let Ok(v) = value.parse::<u64>() && v >= 1 {
                cfg.punter_negotiation_timeout = v;
            }
        }
        "punter_block_timeout" => {
            if let Ok(v) = value.parse::<u64>() && v >= 1 {
                cfg.punter_block_timeout = v;
            }
        }
        "punter_max_retries" => {
            if let Ok(v) = value.parse::<u32>() && v >= 1 {
                cfg.punter_max_retries = v;
            }
        }
        "punter_max_bad_rounds" => {
            if let Ok(v) = value.parse::<u32>() && v >= 1 {
                cfg.punter_max_bad_rounds = v;
            }
        }
        "punter_negotiation_retry_interval" => {
            if let Ok(v) = value.parse::<u64>() && v >= 1 {
                cfg.punter_negotiation_retry_interval = v;
            }
        }
        "punter_hangup_on_failure" => {
            cfg.punter_hangup_on_failure = value.eq_ignore_ascii_case("true");
        }
        "web_enabled" => cfg.web_enabled = value.eq_ignore_ascii_case("true"),
        "cpm_screen_input" => cfg.cpm_screen_input = value.eq_ignore_ascii_case("true"),
        "cpm_joystick" => cfg.cpm_joystick = value.eq_ignore_ascii_case("true"),
        "cpm_boot_speed" => cfg.cpm_boot_speed = value.to_string(),
        "cpm_boot_writable" => cfg.cpm_boot_writable = value.eq_ignore_ascii_case("true"),
        "open_screen_after_restart" => {
            cfg.open_screen_after_restart = value.eq_ignore_ascii_case("true")
        }
        "cpm_emu_enabled" => cfg.cpm_emu_enabled = value.eq_ignore_ascii_case("true"),
        "cpm_mounts" => cfg.cpm_mounts = value.to_string(),
        "cpm_boot_image" => {
            // Validated here as well as at the point of use.  The value can
            // arrive from a web form, so it is shaped by whoever posted it, and
            // a name that could never be opened has no business being written
            // into the config file at all.  Empty is always allowed: that is
            // "run the emulator".
            if value.is_empty() || crate::cpm::image::is_safe_image_name(value) {
                cfg.cpm_boot_image = value.to_string();
            }
        }
        "cpm_boot_machine" => {
            // Only a machine we actually are.  An unrecognised value would
            // resolve to the default console at run time anyway, but refusing it
            // here keeps the config file honest about what the gateway is doing
            // — the alternative is a file that says one machine and a gateway
            // that is another.
            if crate::cpm::console::is_valid_machine_key(value) {
                cfg.cpm_boot_machine = value.to_string();
            }
        }
        "cpm_boot_rom" => {
            // Only a ROM we have a catalogue entry for, for the same reason as
            // the machine above: `rom::load` treats anything it does not
            // recognise as `off`, so an unchecked write would leave the file
            // naming a ROM the gateway is not loading.
            if crate::cpm::rom::is_valid_rom_key(value) {
                cfg.cpm_boot_rom = value.to_string();
            }
        }
        "cpm_boot_backspace" => {
            // Only one of the two offered values, for the same reason as the
            // machine above: a web form or a hand edit could put anything here,
            // and `backspace_erases` treats everything it does not recognise as
            // the default — so an unchecked write would leave the file claiming
            // a setting the gateway is not honouring.
            if crate::cpm::boot::BACKSPACE_CHOICES.iter().any(|(v, _)| *v == value) {
                cfg.cpm_boot_backspace = value.to_string();
            }
        }
        "cpm_printer" => {
            // Only one of the three offered values.  Same reason as the keys
            // above, with one extra: `format_for` reads anything it does not
            // recognise as OFF, so an unchecked write could leave the file
            // promising documents that were never going to be written.
            if crate::cpm::printer::PRINTER_CHOICES.iter().any(|(v, _)| *v == value) {
                cfg.cpm_printer = value.to_string();
            }
        }
        "cpm_printer_autolf" => {
            // One of the three, for the same reason as the two below:
            // `auto_lf_for` reads anything it does not recognise as `auto`, so
            // an unchecked write could leave the file promising a switch
            // position the printer was never going to be in.
            if crate::cpm::printer::AUTOLF_CHOICES.iter().any(|(v, _)| *v == value) {
                cfg.cpm_printer_autolf = value.to_string();
            }
        }
        "cpm_printer_port" => {
            // `off` plus the board keys.  A wrong port here would capture
            // bytes meant for another device, so an unrecognised value is
            // refused rather than defaulted.
            if value == crate::cpm::printer::PORT_OFF
                || crate::cpm::printer::PORT_CHOICES.iter().any(|p| p.key == value)
            {
                cfg.cpm_printer_port = value.to_string();
            }
        }
        "cpm_cpu" => {
            // Only one of the two processors we have, for the same reason as
            // the two above: `is_8080` reads anything it does not recognise as
            // the Z80, so an unchecked write would leave the file claiming an
            // 8080 while both machines ran a Z80.
            if crate::cpm::cpu::is_choice(value) {
                cfg.cpm_cpu = value.to_string();
            }
        }
        "disable_gateway_connections" => {
            cfg.disable_gateway_connections = value.eq_ignore_ascii_case("true")
        }
        "cpm_emu_max_minstr" => {
            // Clamped, not rejected — the same rule the file loader follows, so
            // typing a huge number into any of the three UIs lands on the cap
            // rather than on the default.  See [`MAX_CPM_EMU_MAX_MINSTR`].
            if let Ok(v) = value.parse::<u64>() && v >= 1 {
                cfg.cpm_emu_max_minstr = v.min(u64::from(MAX_CPM_EMU_MAX_MINSTR)) as u32;
            }
        }
        "cpm_emu_uart" => {
            let value = value.trim().to_ascii_lowercase();
            if crate::cpm::uart::is_valid_uart_key(&value) {
                cfg.cpm_emu_uart = value;
            }
        }
        "cpm_emu_echo" => cfg.cpm_emu_modem.echo = value.eq_ignore_ascii_case("true"),
        "cpm_emu_verbose" => cfg.cpm_emu_modem.verbose = value.eq_ignore_ascii_case("true"),
        "cpm_emu_quiet" => cfg.cpm_emu_modem.quiet = value.eq_ignore_ascii_case("true"),
        "cpm_emu_x_code" => {
            if let Ok(v) = value.parse::<u8>() && v <= 4 {
                cfg.cpm_emu_modem.x_code = v;
            }
        }
        "cpm_emu_dcd_mode" => {
            if let Ok(v) = value.parse::<u8>() && v <= 1 {
                cfg.cpm_emu_modem.dcd_mode = v;
            }
        }
        "cpm_emu_s_regs" => cfg.cpm_emu_modem.s_regs = value.to_string(),
        "web_port" => {
            if let Ok(v) = value.parse::<u16>() && v >= 1 {
                cfg.web_port = v;
            }
        }
        // Per-port keys.  Both `serial_a_*` and `serial_b_*` prefixes
        // are recognized; the helper below dispatches on the prefix and
        // applies the shared validation rules to whichever port-config
        // slice is selected.  Anything else falls through to the
        // unrecognized-key arm.
        k if k.starts_with("serial_a_") => {
            apply_serial_port_key(&mut cfg.serial_a, &k["serial_a_".len()..], value);
        }
        k if k.starts_with("serial_b_") => {
            apply_serial_port_key(&mut cfg.serial_b, &k["serial_b_".len()..], value);
        }
        "ssh_enabled" => cfg.ssh_enabled = value.eq_ignore_ascii_case("true"),
        "ssh_port" => {
            if let Ok(v) = value.parse::<u16>() && v >= 1 {
                cfg.ssh_port = v;
            }
        }
        "ssh_gateway_auth" => {
            let lower = value.trim().to_ascii_lowercase();
            if matches!(lower.as_str(), "key" | "password") {
                cfg.ssh_gateway_auth = lower;
            }
        }
        "gateway_role" => {
            let lower = value.trim().to_ascii_lowercase();
            if matches!(lower.as_str(), "standalone" | "master" | "slave") {
                cfg.gateway_role = lower;
            }
        }
        "allow_relay_kermit" => cfg.allow_relay_kermit = value.eq_ignore_ascii_case("true"),
        "master_accept_relays" => {
            cfg.master_accept_relays = value.eq_ignore_ascii_case("true")
        }
        "slave_master_host" => cfg.slave_master_host = value.trim().to_string(),
        "slave_master_port" => {
            if let Ok(v) = value.parse::<u16>() && v >= 1 {
                cfg.slave_master_port = v;
            }
        }
        "slave_master_username" => cfg.slave_master_username = value.to_string(),
        "slave_master_password" => cfg.slave_master_password = value.to_string(),
        "relay_transport" => {
            let lower = value.trim().to_ascii_lowercase();
            if matches!(lower.as_str(), "ssh" | "raw") {
                cfg.relay_transport = lower;
            }
        }
        _ => {}
    }
}

// ─── Dialup mapping (dialup.conf) ─────────────────────────

/// Name of the dialup mapping file (lives next to the binary).
pub const DIALUP_FILE: &str = "ethernetgateway-data/dialup.conf";

/// A single dialup mapping: phone number → host:port.
#[derive(Debug, Clone, PartialEq)]
pub struct DialupEntry {
    pub number: String,
    pub host: String,
    pub port: u16,
}

/// Load all dialup mappings from `dialup.conf`.
/// If the file does not exist, creates it with a default starter entry.
pub fn load_dialup_mappings() -> Vec<DialupEntry> {
    try_load_dialup_mappings().unwrap_or_default()
}

/// Load the dialup mappings, surfacing a read failure instead of hiding it as
/// an empty map.
///
/// The distinction matters to any caller that *writes the file back*.
/// [`save_dialup_mappings`] rewrites it wholesale, so a read-modify-write
/// built on a silently-empty list replaces every existing mapping with
/// whatever the caller just added — the operator adds one number and loses the
/// rest, with no error anywhere. Read-only callers (lookup, the listing
/// screen) are content to degrade to "no mappings", and keep using
/// [`load_dialup_mappings`]; mutating callers must use this and refuse.
///
/// A *missing* file is not a failure: that is first run, and it seeds the
/// default mapping exactly as before.
pub fn try_load_dialup_mappings() -> Result<Vec<DialupEntry>, std::io::Error> {
    if !Path::new(DIALUP_FILE).exists() {
        let defaults = vec![DialupEntry {
            number: "1234567".into(),
            host: "telnetbible.com".into(),
            port: 6400,
        }];
        let _ = save_dialup_mappings(&defaults);
        glog!("Created default dialup mapping: {}", DIALUP_FILE);
        return Ok(defaults);
    }
    dialup_entries_from_read(std::fs::read_to_string(DIALUP_FILE))
}

/// Decision half of [`try_load_dialup_mappings`], split out so the failure
/// branches are testable — `DIALUP_FILE` is a fixed process-relative path, so
/// a test that made the real file unreadable would race every other test.
fn dialup_entries_from_read(
    read: Result<String, std::io::Error>,
) -> Result<Vec<DialupEntry>, std::io::Error> {
    match read {
        Ok(content) => Ok(parse_dialup_mappings(&content)),
        // Deleted between the exists() check and the open: genuinely no
        // mappings, not a file we failed to read.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// Parse dialup mappings from file content.
fn parse_dialup_mappings(content: &str) -> Vec<DialupEntry> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((number, target)) = trimmed.split_once('=') {
            let number = number.trim().to_string();
            let target = target.trim();
            if number.is_empty() || target.is_empty() {
                continue;
            }
            let (host, port) = if let Some((h, p)) = target.rsplit_once(':') {
                match p.parse::<u16>() {
                    Ok(port) if port > 0 => (h.to_string(), port),
                    _ => (target.to_string(), 23),
                }
            } else {
                (target.to_string(), 23)
            };
            entries.push(DialupEntry { number, host, port });
        }
    }
    entries
}

/// Save all dialup mappings to `dialup.conf`.  Logged here; returned so a
/// screen that says "saved" can say otherwise when it was not.
pub fn save_dialup_mappings(entries: &[DialupEntry]) -> std::io::Result<()> {
    let written = write_dialup_file(DIALUP_FILE, entries);
    if let Err(e) = &written {
        glog!("Warning: could not write {}: {}", DIALUP_FILE, e);
    }
    written
}

/// Write the mapping file at `path`, atomically and owner-only.
///
/// **Split out so it can be tested at all.** This was one function writing a
/// relative constant, which is why the missing directory guard below went
/// unnoticed for a release: nothing could exercise it without writing into the
/// developer's own data directory or changing the process's working directory
/// out from under every other test. `write_config_file` already had this shape;
/// this is the same rule reaching its second copy.
fn write_dialup_file(path: &str, entries: &[DialupEntry]) -> std::io::Result<()> {
    let mut content = String::from(
        "# Dialup Mapping\n\
         #\n\
         # Map phone numbers to host:port targets.\n\
         # Format: number = host:port\n\
         #\n\
         # Example:\n\
         # 5551234 = bbs.example.com:23\n\
         \n",
    );
    for entry in entries {
        // Sanitize number/host so an embedded newline can't corrupt the
        // line-based framing (matches write_config_file's write_kv_str).
        content.push_str(&format!(
            "{} = {}:{}\n",
            sanitize_value(&entry.number),
            sanitize_value(&entry.host),
            entry.port
        ));
    }
    // **The fifth writer of a file in the data directory.** The pass that gave
    // the other four a directory guard missed this one, because it is a second
    // copy of `write_config_file`'s atomic-write pattern living in the same
    // file rather than a call to it -- and no test writes this file, so nothing
    // caught it. Without this, an operator who removes the folder while the
    // gateway is running loses the next dialup mapping they save to "No such
    // file or directory".
    ensure_parent_dir(path);
    // Same atomic + owner-only-from-creation pattern as
    // `write_config_file` above.  Setting mode 0o600 *before* rename
    // means the final path is never visible at default-umask
    // permissions; the dialup mapping file reveals host/port pairs
    // the operator has configured, which is a privacy signal other
    // local users shouldn't have.
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::SeqCst);
    let tmp = format!("{}.{}.{}.tmp", path, std::process::id(), seq);

    // fsync before rename (see `write_config_file`): a rename only makes the
    // directory entry atomic, not the data blocks, so a crash between write
    // and rename could publish a truncated mapping file.
    #[cfg(unix)]
    let write_result = {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .and_then(|mut f| f.write_all(content.as_bytes()).and_then(|()| f.sync_all()))
            .and_then(|()| std::fs::rename(&tmp, path))
    };
    #[cfg(not(unix))]
    let write_result = std::fs::File::create(&tmp)
        .and_then(|mut f| {
            use std::io::Write;
            f.write_all(content.as_bytes()).and_then(|()| f.sync_all())
        })
        .and_then(|()| std::fs::rename(&tmp, path));

    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Normalize a phone number to digits only for comparison.
/// e.g. "(555) 123-4567" → "5551234567"
pub fn normalize_phone_number(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_digit()).collect()
}

/// Look up a phone number in the dialup mappings.
/// Returns the host:port string if found, or None.
pub fn lookup_dialup_number(number: &str) -> Option<String> {
    let normalized = normalize_phone_number(number);
    if normalized.is_empty() {
        return None;
    }
    let entries = load_dialup_mappings();
    for entry in &entries {
        if normalize_phone_number(&entry.number) == normalized {
            return Some(format!("{}:{}", entry.host, entry.port));
        }
    }
    None
}

// ─── Tests ─────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// **The password must not go back to disk in the clear, whichever screen
    /// saved it.**
    ///
    /// This pair exists because the gap it guards actually happened: the
    /// `hash_if_cleartext` doc comment named these two writers as its callers
    /// for the whole of its first draft, and neither one called it -- a
    /// credential module that hashed nothing, with prose saying otherwise.
    /// Nothing in the suite could tell, because every test of the hashing
    /// lived in `credential.rs` and called it directly.
    ///
    /// They go through the shipped path rather than a copy of it, but at the
    /// crate's minimum round count (`credential::tests::CheapRounds`): whether
    /// a writer hashes does not depend on how many rounds it hashes with, and
    /// at the production count this pair alone cost 34 s of the suite.
    #[tokio::test]
    async fn test_the_desktop_and_wizard_save_path_hashes_the_password() {
        let _lock = CONFIG_TEST_LOCK.lock().await;
        // Cheap rounds: this asks whether the save path hashes, not what a
        // derivation costs.  At the production count it would be ~16 s.
        let _cheap = crate::credential::CheapRounds::new();
        let saved = swap_config_for_test(None);
        let cfg = Config { password: "hunter2".to_string(), ..Config::default() };
        save_config(&cfg).expect("save");

        // On disk...
        let text = std::fs::read_to_string(config_file_path()).expect("read back");
        assert!(
            !text.contains("password = hunter2"),
            "save_config wrote the password in the clear:\n{text}"
        );
        assert!(text.contains("password = $pbkdf2-"), "no hash in the file:\n{text}");

        // ...and in memory, or the two would disagree about the credential and
        // a later save would put the cleartext back.
        let live = get_config();
        assert!(!crate::credential::needs_rehash(&live.password));
        assert!(crate::credential::verify(&live.password, "hunter2"));
        assert!(!crate::credential::verify(&live.password, "wrong"));

        swap_config_for_test(saved);
    }

    #[tokio::test]
    async fn test_the_telnet_and_web_save_path_hashes_the_password() {
        let _lock = CONFIG_TEST_LOCK.lock().await;
        // Cheap rounds: this asks whether the save path hashes, not what a
        // derivation costs.  At the production count it would be ~16 s.
        let _cheap = crate::credential::CheapRounds::new();
        let saved = swap_config_for_test(None);
        update_config_values(&[("password", "hunter2")]);

        let text = std::fs::read_to_string(config_file_path()).expect("read back");
        assert!(
            !text.contains("password = hunter2"),
            "update_config_values wrote the password in the clear:\n{text}"
        );
        let live = get_config();
        assert!(crate::credential::verify(&live.password, "hunter2"));

        // Saving some *other* screen must not resurrect a cleartext value, so
        // the hashing is unconditional rather than gated on `password` being
        // among the pairs.
        let stored = live.password.clone();
        update_config_values(&[("verbose", "true")]);
        let after = get_config();
        assert_eq!(after.password, stored, "an unrelated save re-salted the password");
        assert!(crate::credential::verify(&after.password, "hunter2"));

        swap_config_for_test(saved);
    }

    /// **A copy that does not hold the instance lock must not write the file.**
    ///
    /// The second-copy path read the config with `load_or_create_config`,
    /// which rewrites it every time -- so a copy that then backed off had
    /// already replaced the running copy's file: a save made in between was
    /// lost, and an older binary dropped every key it did not know.  The file
    /// here is the awkward one on purpose: keys missing (a full rewrite would
    /// add them), a key no version knows (a rewrite would drop it), and a
    /// cleartext password (the migration would hash it).  And a missing file
    /// must stay missing.
    #[tokio::test]
    async fn test_the_read_only_loader_leaves_the_file_alone() {
        let _lock = CONFIG_TEST_LOCK.lock().await;
        let saved = swap_config_for_test(None);
        let path = config_file_path();
        let original =
            "# hand-written\ntelnet_port = 2424\npassword = cleartext\nfrom_a_newer_build = 7\n";
        std::fs::write(&path, original).expect("seed");

        let cfg = load_config_read_only();
        assert_eq!(cfg.telnet_port, 2424, "the file was not read");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read back"),
            original,
            "the read-only loader rewrote egateway.conf"
        );
        assert_eq!(get_config().telnet_port, 2424, "the singleton was not filled");

        std::fs::remove_file(&path).expect("remove");
        let cfg = load_config_read_only();
        assert_eq!(cfg.telnet_port, Config::default().telnet_port);
        assert!(!Path::new(&path).exists(), "the read-only loader created egateway.conf");

        swap_config_for_test(saved);
    }

    /// **An existing file the read-only loader cannot read is an error, not
    /// the defaults.**  The defaults say `enable_console = true`: a second copy
    /// reading them offered Take Over on a headless box, and taking over made
    /// the running copy stand down and this one die on the same file -- no
    /// gateway at all.  Only a *missing* file is the defaults.
    #[test]
    fn test_the_read_only_loader_refuses_an_unreadable_file() {
        let dir = std::env::temp_dir().join(format!("eg-ro-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("egateway.conf");
        let path_s = path.to_str().unwrap();
        std::fs::write(&path, [0xFFu8, 0xFE, b'\n']).unwrap();
        assert!(read_config_without_writing(path_s).is_err(), "a non-UTF-8 file read as the defaults");
        std::fs::remove_file(&path).unwrap();
        let missing = read_config_without_writing(path_s).expect("a missing file is the defaults");
        assert_eq!(missing.enable_console, Config::default().enable_console);
        assert!(!path.exists(), "reading created the file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// **The reported failure was "the program will not run without root", and
    /// the message it printed never mentioned ownership.**
    ///
    /// A root-owned `0600` config — left by one `sudo` run — is unreadable to
    /// the operator's own account, so every later launch takes the FATAL path.
    /// The advice has to name the cause and the *non-destructive* remedy:
    /// "remove the file" throws away every setting they have.
    #[test]
    fn test_an_unreadable_config_owned_by_root_is_diagnosed_as_the_sudo_trap() {
        use std::io::ErrorKind;
        let lines = unreadable_config_diagnosis(
            ErrorKind::PermissionDenied,
            Some(0),      // the file belongs to root
            Some(1000),   // we are not root
            Some("ricky"),
        );
        let all = lines.join("\n");
        assert!(all.contains("owned by root"), "{all}");
        assert!(all.contains("ricky (uid 1000)"), "{all}");
        assert!(all.contains("sudo chown -R ricky ethernetgateway-data"), "{all}");
        // The serial ports are why they went looking, and the reason disabling
        // them cannot help belongs in the message.
        assert!(all.contains("serial ports"), "{all}");
        // Must NOT lead with the destructive option.
        assert!(!all.contains("remove the file"), "{all}");

        // With no login name, the numeric uid still yields a valid command.
        let numeric = unreadable_config_diagnosis(
            ErrorKind::PermissionDenied, Some(0), Some(1000), None,
        ).join("\n");
        assert!(numeric.contains("sudo chown -R 1000 ethernetgateway-data"), "{numeric}");
    }

    /// **The warning exists to prevent the FATAL, so it must name the account
    /// that will be locked out** — and `SUDO_USER` is the only thing that knows
    /// it. A plain root session cannot name one, and must not invent it.
    #[test]
    fn test_a_sudo_session_is_warned_by_name_and_a_root_session_generically() {
        let sudo = elevation_warning_lines(true, Some("ricky"), Some("dialout")).join("\n");
        assert!(sudo.contains("invoked by ricky"), "{sudo}");
        // The way out of ever needing sudo here, and the way back if it is
        // already too late.
        assert!(sudo.contains("dialout"), "{sudo}");
        assert!(sudo.contains("sudo chown -R ricky ethernetgateway-data"), "{sudo}");

        // Root with no sudo: still warned, but nothing is asserted about who.
        let bare = elevation_warning_lines(true, None, Some("dialout")).join("\n");
        assert!(!bare.is_empty());
        assert!(bare.contains("Running as root."), "{bare}");
        assert!(!bare.contains("chown -R "), "must not name an account it cannot know: {bare}");

        // Not root: silence. An unconditional banner would nag every ordinary
        // launch, which is every launch that is working correctly.
        assert!(elevation_warning_lines(false, Some("ricky"), Some("dialout")).is_empty());
        assert!(elevation_warning_lines(false, None, None).is_empty());

        // No group on this platform (macOS, Windows): the sentence must not
        // name one the operator cannot find.
        let nogroup = elevation_warning_lines(true, Some("ricky"), None).join("\n");
        assert!(!nogroup.contains("dialout"), "{nogroup}");
        assert!(nogroup.contains("access to the port itself"), "{nogroup}");
    }

    /// The hint is a claim about *ownership*, so it must not be made when
    /// ownership cannot be the explanation — otherwise it sends an operator
    /// chasing a `chown` for a corrupt file or a genuine I/O error.
    #[test]
    fn test_the_ownership_hint_is_withheld_when_it_cannot_be_the_cause() {
        use std::io::ErrorKind;
        let generic = "       Fix or remove the file, then restart.";

        // Our own file: a permission error here is not an ownership problem.
        assert_eq!(
            unreadable_config_diagnosis(ErrorKind::PermissionDenied, Some(1000), Some(1000), None),
            vec![generic.to_string()],
        );
        // Someone else's file, but the read failed for another reason.
        assert_eq!(
            unreadable_config_diagnosis(ErrorKind::InvalidData, Some(0), Some(1000), None),
            vec![generic.to_string()],
        );
        // No uids to compare (Windows).
        assert_eq!(
            unreadable_config_diagnosis(ErrorKind::PermissionDenied, None, None, None),
            vec![generic.to_string()],
        );
    }

    /// **The lock is opened before the config is read, so the sudo trap had to
    /// be diagnosable from there too.**
    ///
    /// Everything the gateway creates lives in one directory now, which means a
    /// single root run breaks three separate startup paths -- the lock, the
    /// config, the transfer tree -- and only the config one used to say why.
    /// Measured 2026-08-20: with a root-owned lock file the launch died on
    /// "could not claim the data directory", naming no cause and reading like a
    /// second copy was holding the ports.
    #[test]
    fn test_a_root_owned_path_in_the_data_directory_is_diagnosed_as_the_sudo_trap() {
        use std::io::ErrorKind;
        let all = data_dir_ownership_lines(
            ErrorKind::PermissionDenied,
            "The lock file",
            Some(0),    // root left it behind
            Some(1000), // we are not root
            Some("ricky"),
        )
        .join("\n");
        assert!(all.contains("owned by root"), "{all}");
        assert!(all.contains("ricky (uid 1000)"), "{all}");
        // The one command, and the same one the other two messages give.
        assert!(all.contains("sudo chown -R ricky ethernetgateway-data"), "{all}");
        // Why *this* file being root's locks them out of everything.
        assert!(all.contains("lock file"), "{all}");
        // **The subject is the caller's to name.** A missing lock file has no
        // owner, so the question falls back to the directory -- and the
        // sentence must then not describe a file that does not exist.
        let dir = data_dir_ownership_lines(
            ErrorKind::PermissionDenied,
            "The data directory",
            Some(0),
            Some(1000),
            Some("ricky"),
        )
        .join("\n");
        assert!(dir.contains("The data directory is owned by root"), "{dir}");
        assert!(!dir.contains("lock file is owned"), "{dir}");

        // No login name: a numeric uid is still a valid chown.
        let numeric = data_dir_ownership_lines(
            ErrorKind::PermissionDenied,
            "The lock file",
            Some(0),
            Some(1000),
            None,
        )
        .join("\n");
        assert!(numeric.contains("sudo chown -R 1000 ethernetgateway-data"), "{numeric}");
    }

    /// **A service account is not the sudo trap, and must not be offered a
    /// `chown`.**
    ///
    /// The shipped systemd unit runs as `User=ethernetgateway` out of
    /// `/var/lib/ethernetgateway`, so an operator who runs the binary by hand in
    /// that directory hits a permission error whose owner is a service account,
    /// not root. The first version told the sudo story for every owner and
    /// ended with `chown -R me` -- which would take the directory away from the
    /// running service. Both diagnoses now split on uid 0.
    #[test]
    fn test_a_service_accounts_directory_is_not_diagnosed_as_the_sudo_trap() {
        use std::io::ErrorKind;
        let service = data_dir_ownership_lines(
            ErrorKind::PermissionDenied,
            "The lock file",
            Some(998), // a service user, not root
            Some(1000),
            Some("ricky"),
        )
        .join("\n");
        assert!(service.contains("owned by uid 998"), "{service}");
        // The two things it must NOT say.
        assert!(!service.contains("chown"), "must not offer to take it over: {service}");
        assert!(!service.contains("sudo"), "sudo did not cause this: {service}");
        // And it has to say what to do instead.
        assert!(service.contains("service user"), "{service}");

        // The config diagnosis splits the same way, for the same reason.
        let cfg_service = unreadable_config_diagnosis(
            ErrorKind::PermissionDenied,
            Some(998),
            Some(1000),
            Some("ricky"),
        )
        .join("\n");
        assert!(!cfg_service.contains("chown"), "{cfg_service}");
        assert!(cfg_service.contains("service user"), "{cfg_service}");

        // Root still gets the sudo story and the chown, both files.
        for text in [
            data_dir_ownership_lines(
                ErrorKind::PermissionDenied,
                "The lock file",
                Some(0),
                Some(1000),
                Some("ricky"),
            )
            .join("\n"),
            unreadable_config_diagnosis(
                ErrorKind::PermissionDenied,
                Some(0),
                Some(1000),
                Some("ricky"),
            )
            .join("\n"),
        ] {
            assert!(text.contains("sudo chown -R ricky ethernetgateway-data"), "{text}");
        }
    }

    /// **Empty, not vague, when ownership cannot be the explanation.** The
    /// caller prints these after its own lines, so an ownership claim about a
    /// full disk or a read-only mount would be a wrong answer volunteered where
    /// no answer was needed.
    #[test]
    fn test_the_data_directory_ownership_lines_are_withheld_unless_they_apply() {
        use std::io::ErrorKind;
        let subject = "The lock file";
        // Our own file: a permission error here is not an ownership problem.
        assert!(
            data_dir_ownership_lines(
                ErrorKind::PermissionDenied,
                subject,
                Some(1000),
                Some(1000),
                None
            )
            .is_empty()
        );
        // Somebody else's, but the failure was something else entirely.
        assert!(
            data_dir_ownership_lines(ErrorKind::StorageFull, subject, Some(0), Some(1000), None)
                .is_empty()
        );
        // No uids to compare (Windows).
        assert!(
            data_dir_ownership_lines(ErrorKind::PermissionDenied, subject, None, None, None)
                .is_empty()
        );
    }

    /// **All three messages that offer a `chown` must offer the same one.**
    /// They were three separate string literals naming a path; the folder moved
    /// once already, and a fourth message will be written.
    #[test]
    fn test_every_chown_offer_names_the_one_data_directory() {
        use std::io::ErrorKind;
        let expected = format!("sudo chown -R ricky {DATA_DIR}");
        for (what, text) in [
            (
                "unreadable config",
                unreadable_config_diagnosis(
                    ErrorKind::PermissionDenied,
                    Some(0),
                    Some(1000),
                    Some("ricky"),
                )
                .join("\n"),
            ),
            (
                "refused path in the data dir",
                data_dir_ownership_lines(
                    ErrorKind::PermissionDenied,
                    "The lock file",
                    Some(0),
                    Some(1000),
                    Some("ricky"),
                )
                .join("\n"),
            ),
            (
                "root warning",
                elevation_warning_lines(true, Some("ricky"), Some("dialout")).join("\n"),
            ),
        ] {
            assert!(text.contains(&expected), "{what} must offer `{expected}`: {text}");
        }
    }

    /// **Every path the gateway writes has to be built on `DATA_DIR`, and eight
    /// string literals cannot promise that.**
    ///
    /// The last review found two files that never moved when the tree did,
    /// because the rule lived in a sentence rather than in a pattern. This is
    /// the pattern: any literal in the source that names the data directory must
    /// name it exactly, with a separator after it, so renaming `DATA_DIR`
    /// fails here and names the file rather than shipping a split layout.
    ///
    /// Reads the source with `Path::join` from `CARGO_MANIFEST_DIR` and never
    /// splits on line endings, because a source-scanning test is otherwise the
    /// classic thing that passes on Linux and fails on Windows CI.
    #[test]
    fn test_every_data_directory_path_literal_is_built_on_the_constant() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        collect_rs_files(&src, &mut files);
        assert!(files.len() > 20, "the scan found almost nothing: {}", files.len());

        // The consts themselves, checked by value rather than by spelling.
        for (name, value) in [
            ("CONFIG_FILE", CONFIG_FILE),
            ("DEFAULT_TRANSFER_DIR", DEFAULT_TRANSFER_DIR),
            ("DEFAULT_LOG_FILE", DEFAULT_LOG_FILE),
            ("DIALUP_FILE", DIALUP_FILE),
        ] {
            assert!(
                value.starts_with(&format!("{DATA_DIR}/")),
                "{name} = {value:?} does not live in {DATA_DIR}"
            );
        }

        // And every literal anywhere in the tree that mentions the folder.
        let needle = format!("\"{DATA_DIR}");
        let mut checked = 0usize;
        for path in &files {
            let body = std::fs::read_to_string(path).unwrap_or_default();
            let mut from = 0usize;
            while let Some(at) = body[from..].find(&needle) {
                let start = from + at + 1; // just past the opening quote
                let rest = &body[start + DATA_DIR.len()..];
                let next = rest.chars().next().unwrap_or('\0');
                assert!(
                    next == '/' || next == '"',
                    "{}: a literal starting \"{DATA_DIR}\" must continue with `/` or end \
                     there, found {next:?} — a near-miss name is a second data directory",
                    path.display()
                );
                checked += 1;
                from = start + DATA_DIR.len();
            }
        }
        // The positive control: a scan that found nothing would pass forever.
        assert!(checked >= 8, "expected the known path literals, found {checked}");
    }

    /// Every `.rs` file under a directory, for the scan above.
    fn collect_rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_rs_files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    /// **The guard has to name the directory it is about to write into.**
    ///
    /// Four writers called `ensure_data_dir` and then wrote to a `path`
    /// argument -- the same directory only by coincidence. Under `cfg(test)`
    /// the config path is redirected to the temp directory, so the guard made a
    /// folder it never used, which is why `cargo test` left a stray
    /// `ethernetgateway-data` in whatever directory it ran from.
    #[test]
    fn test_ensure_parent_dir_creates_the_directory_of_the_path_it_is_given() {
        let base = std::env::temp_dir().join(format!("egw_parent_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let target = base.join("deep").join("nested").join("file.conf");
        let as_str = target.to_string_lossy().to_string();

        ensure_parent_dir(&as_str);
        assert!(target.parent().unwrap().is_dir(), "the parent of the path must exist");
        // And it did not invent a data directory beside the test runner.
        assert!(!base.join(DATA_DIR).exists(), "must not create {DATA_DIR} anywhere");
        // Writing there now succeeds, which is the point of the guard.
        std::fs::write(&target, b"x").expect("write into the created parent");
        // Idempotent: an existing directory is not an error.
        ensure_parent_dir(&as_str);

        // A bare filename has no parent to create and must not panic.
        ensure_parent_dir("bare-name.txt");

        let _ = std::fs::remove_dir_all(&base);
    }

    /// **The path in the one message that tells an operator which data
    /// directory is live must be one they recognise.**
    ///
    /// `canonicalize` on Windows returns `\\?\C:\...`, which is correct and
    /// unrecognisable. Tested on every platform because the function is pure and
    /// unconditional -- the prefix cannot occur in a Unix path, so there is
    /// nothing to `cfg`.
    #[test]
    fn test_the_data_directory_path_is_shown_without_windows_verbatim_prefix() {
        assert_eq!(strip_verbatim_prefix(r"\\?\C:\Users\ricky\ethernetgateway-data"),
                   r"C:\Users\ricky\ethernetgateway-data");
        // A Unix path is untouched, which is why this needs no cfg.
        assert_eq!(
            strip_verbatim_prefix("/home/ricky/ethernetgateway-data"),
            "/home/ricky/ethernetgateway-data"
        );
        // **A UNC path keeps its prefix**: stripping it would leave
        // `UNC\server\share`, which names nothing. A wrong path is worse than
        // an ugly one.
        assert_eq!(
            strip_verbatim_prefix(r"\\?\UNC\server\share\ethernetgateway-data"),
            r"\\?\UNC\server\share\ethernetgateway-data"
        );
        // Nothing to strip, nothing changed.
        assert_eq!(strip_verbatim_prefix(r"C:\gateway"), r"C:\gateway");
        assert_eq!(strip_verbatim_prefix(""), "");
        // And the live answer is never the verbatim form.
        assert!(!data_dir_display().starts_with(r"\\?\"), "{}", data_dir_display());
    }

    /// **The fifth writer.** The pass that gave four writers a directory guard
    /// missed `save_dialup_mappings`, because it is a second copy of
    /// `write_config_file`'s atomic-write pattern in the same file rather than a
    /// call to it -- and no test wrote this file, so nothing caught it. An
    /// operator who removes the folder while the gateway runs would lose the
    /// next mapping they saved.
    ///
    /// Runs in a temp working directory, because the file path is a relative
    /// constant: writing it from the repo would touch the developer's own
    /// mappings, and removing the data directory under a parallel test run
    /// would break whatever else is writing in it.
    ///
    /// No `chdir`: changing the process's working directory would move every
    /// *other* test's relative paths at the same time. `write_dialup_file` takes
    /// the path for exactly that reason.
    #[test]
    fn test_saving_a_dialup_mapping_creates_the_directory_it_writes_into() {
        let base = std::env::temp_dir().join(format!("egw_dialup_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        // A path whose directory does not exist, as after an operator removes
        // the data folder while the gateway is running.
        let target = base.join("ethernetgateway-data").join("dialup.conf");
        let path = target.to_string_lossy().to_string();

        write_dialup_file(
            &path,
            &[DialupEntry {
                number: "5551234".into(),
                host: "bbs.example.com".into(),
                port: 23,
            }],
        )
        .expect("the guard must create the directory and the write must succeed");

        let body = std::fs::read_to_string(&target).expect("written");
        assert!(body.contains("5551234 = bbs.example.com:23"), "{body}");
        // Owner-only, like the config: the file names hosts the operator dials.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "the mapping file must not be world-readable");
        }
        // No temp file left behind.
        let leftovers: Vec<_> = std::fs::read_dir(target.parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "atomic write left a .tmp behind");

        let _ = std::fs::remove_dir_all(&base);
    }

    /// **An FTP passive range may not take in a listener's port** -- the FTP
    /// control port included -- but only while FTP is on, and a clash names
    /// the listener inside the range, so every surface can say which.
    #[test]
    fn test_the_passive_range_may_not_cover_a_listener() {
        let cfg = Config {
            telnet_enabled: true,
            telnet_port: 2323,
            ftp_enabled: true,
            ftp_port: 2121,
            ..Config::default()
        };
        let c = port_clash_after(&cfg, &[("ftp_passive_ports", "2300-2400")]).expect("telnet is inside");
        assert_eq!((c.port, c.a, c.b), (2323, FTP_PASSIVE_RANGE, "telnet"));
        let c = port_clash_after(&cfg, &[("ftp_passive_ports", "2100-2200")]).expect("FTP's own port");
        assert_eq!((c.port, c.b), (2121, "FTP"));
        assert_eq!(port_clash_after(&cfg, &[("ftp_passive_ports", "50000-50100")]), None);
        let off = Config { ftp_enabled: false, ..cfg.clone() };
        assert_eq!(port_clash_after(&off, &[("ftp_passive_ports", "2300-2400")]), None, "FTP off binds no range");
        // Turning FTP on with such a range already saved is the same clash.
        let saved = Config { ftp_passive_ports: "2300-2400".into(), ..off };
        assert_eq!(port_clash_after(&saved, &[("ftp_enabled", "true")]).map(|c| c.b), Some("telnet"));
    }

    /// **Two listeners on one port is refused as a new change, not as an old
    /// one.**  The editors save through this; a clash already in the file
    /// must not block saving something else.
    #[test]
    fn test_a_save_may_not_put_two_listeners_on_one_port() {
        let cfg = Config {
            telnet_enabled: true,
            telnet_port: 2323,
            kermit_server_enabled: false,
            kermit_server_port: 2323,
            ssh_enabled: true,
            ssh_port: 2222,
            web_enabled: true,
            web_port: 8080,
            ..Config::default()
        };
        assert_eq!(new_port_clash(&cfg, &cfg), None);
        // A port onto another's.
        let c = port_clash_after(&cfg, &[("web_port", "2222")]).expect("web onto SSH");
        assert_eq!((c.port, c.a, c.b), (2222, "SSH", "web"));
        assert_eq!(c.other_than("web"), "SSH");
        assert!(c.to_string().contains("port 2222"), "{c}");
        // Switching on a listener whose port is taken.
        let c = port_clash_after(&cfg, &[("kermit_server_enabled", "true")]).expect("Kermit");
        assert_eq!(c.other_than("Kermit"), "telnet");
        // An off listener's port is no clash, and neither is a free one.
        assert_eq!(port_clash_after(&cfg, &[("kermit_server_port", "2222")]), None);
        assert_eq!(port_clash_after(&cfg, &[("web_port", "8081")]), None);
        // Turning one off resolves it.
        let both = Config { kermit_server_enabled: true, ..cfg.clone() };
        assert_eq!(port_clash_after(&both, &[("kermit_server_enabled", "false")]), None);
        // An existing clash does not block an unrelated save...
        assert_eq!(port_clash_after(&both, &[("max_sessions", "5")]), None);
        // ...but a second one is still new.
        assert!(port_clash_after(&both, &[("web_port", "2222")]).is_some());
        // Every listener `bindwatch` registers is covered, by the same name.
        let names: Vec<&str> = listeners(&cfg).iter().map(|(n, _, _)| *n).collect();
        for name in ["telnet", "SSH", "web", "Kermit"] {
            assert!(names.contains(&name), "{name}");
        }
        for key in ["telnet_port", "ssh_enabled", "web_port", "kermit_server_enabled"] {
            assert!(listener_of_key(key).is_some(), "{key}");
        }
        assert_eq!(listener_of_key("slave_master_port"), None, "not a listener");

        // The writers' own guard puts back every listener setting, not some.
        let mut moved = Config {
            telnet_enabled: false,
            telnet_port: 1,
            ssh_enabled: false,
            ssh_port: 2,
            web_enabled: false,
            web_port: 3,
            kermit_server_enabled: true,
            kermit_server_port: 4,
            max_sessions: 77,
            ..cfg.clone()
        };
        keep_listeners(&cfg, &mut moved);
        assert_eq!(listeners(&moved), listeners(&cfg), "a listener setting was not kept");
        assert_eq!(moved.max_sessions, 77, "and nothing else was touched");

        // And both writers apply it before they write, under their lock --
        // the guarantee behind every editor and every popup.
        let src = include_str!("config.rs").replace('\r', "");
        for (start, write) in [
            ("pub fn update_config_values_reporting(", "write_config_file(&path, &cfg)"),
            ("fn store_config(", "write_config_file(&config_file_path(), cfg)"),
        ] {
            let body = &src[src.find(start).unwrap()..];
            let body = &body[..body.find("\n}\n").unwrap()];
            let lock = body.find("guard").expect("the lock");
            let check = body.find("new_port_clash(").unwrap_or_else(|| panic!("{start}: no clash check"));
            let w = body.find(write).unwrap_or_else(|| panic!("{start}: no write"));
            assert!(lock < check && check < w, "{start}: the check must sit inside the lock, before the write");
        }
    }

    /// **The writers say when they refused**, and keep everything else.  The
    /// editors report the clash from this answer -- not from a check of their
    /// own beforehand, which a save from another surface can overtake.
    #[tokio::test]
    async fn test_the_writers_report_a_refused_port_clash() {
        let _lock = CONFIG_TEST_LOCK.lock().await;
        let _cheap = crate::credential::CheapRounds::new();
        let saved = swap_config_for_test(None);
        let base = Config { telnet_enabled: true, web_enabled: true, ssh_enabled: true, ..Config::default() };
        save_config(&base).expect("a clean starting file");
        let telnet = base.telnet_port.to_string();

        // update_config_values: the listener keys refused, the rest saved.
        let refused = update_config_values(&[("web_port", &telnet), ("max_sessions", "7")]);
        let clash = refused.expect("a web port on the telnet port was not refused");
        assert_eq!(clash.port, base.telnet_port);
        let live = get_config();
        assert_eq!(live.web_port, base.web_port, "the clashing port was kept");
        assert_eq!(live.max_sessions, 7, "and the rest of the save was lost");
        assert_eq!(update_config_value("web_port", "8099"), None, "a free port was refused");
        assert_eq!(get_config().web_port, 8099);

        // save_config: refused whole, nothing stored in memory or on disk.
        let before = get_config();
        let text_before = std::fs::read_to_string(config_file_path()).expect("read");
        let clashing = Config { ssh_port: base.telnet_port, max_sessions: 9, ..before.clone() };
        match save_config(&clashing) {
            Err(SaveError::PortClash(c)) => assert_eq!(c.port, base.telnet_port),
            other => panic!("expected a port clash, got {other:?}"),
        }
        assert_eq!(get_config(), before, "a refused save changed memory");
        let text_after = std::fs::read_to_string(config_file_path()).expect("read");
        assert_eq!(text_after, text_before, "a refused save reached the disk");
        let fine = Config { max_sessions: 9, ..before };
        assert_eq!(save_config(&fine), Ok(()), "positive control");

        swap_config_for_test(saved);
    }

    /// An editor's save carries its own edits and nothing else.
    #[test]
    fn test_merge_edits_keeps_what_changed_elsewhere() {
        let base = Config::default();
        let mut edited = base.clone();
        edited.max_sessions = 7;
        edited.serial_a.baud = 1200;
        let mut live = base.clone();
        live.cpm_mounts = "B:WORK.DSK".into();
        live.disable_ip_safety = !base.disable_ip_safety;
        live.serial_a.s_regs = "5".into();
        live.max_sessions = 9;
        let want = Config { max_sessions: 7, ..live.clone() };
        let mut want = want;
        want.serial_a.baud = 1200;
        assert_eq!(merge_edits(&edited, &base, &live), want);
        assert_eq!(merge_edits(&base, &base, &live), live, "no edit, no change");
    }

    /// The desktop's Save keeps a line edited in the file by hand, as the
    /// telnet and web saves do.  It wrote its own copy over it.
    #[test]
    fn test_the_desktops_save_keeps_a_hand_edit_of_the_file() {
        let _lock = CONFIG_TEST_LOCK.blocking_lock();
        let saved = swap_config_for_test(None);
        save_config(&Config::default()).expect("a clean starting file");
        let base = get_config();
        let text = std::fs::read_to_string(config_file_path()).unwrap();
        let by_hand = text.replace("\nweather_location = \n", "\nweather_location = Rome\n");
        assert_ne!(by_hand, text, "the premise");
        std::fs::write(config_file_path(), by_hand).unwrap();
        let edited = Config { max_sessions: 7, ..base.clone() };
        save_edits(&edited, &base).unwrap();
        let now = get_config();
        assert_eq!((now.weather_location.as_str(), now.max_sessions), ("Rome", 7));
        let kept = std::fs::read_to_string(config_file_path()).unwrap();
        assert!(kept.contains("\nweather_location = Rome\n"), "the hand edit was written over");

        // A clash made by hand does not refuse every other save; a new one is.
        let port = |key, n: u16| format!("\n{key} = {n}\n");
        let clash = kept.replace(&port("ssh_port", now.ssh_port), &port("ssh_port", now.telnet_port));
        let clash = clash.replace("\nssh_enabled = false\n", "\nssh_enabled = true\n");
        std::fs::write(config_file_path(), clash).unwrap();
        assert_eq!(port_clashes(&settings_to_save_over()).len(), 1, "the premise");
        let base = get_config();
        save_edits(&Config { max_sessions: 8, ..base.clone() }, &base).expect("refused for a clash it did not make");
        assert_eq!(get_config().max_sessions, 8);
        let base = get_config();
        let worse = Config { web_enabled: true, web_port: base.telnet_port, ..base.clone() };
        assert!(matches!(save_edits(&worse, &base), Err(SaveError::PortClash(_))));
        swap_config_for_test(saved);
    }

    /// `yes` asks for a login, and so does a value nobody can read.
    #[test]
    fn test_security_enabled_fails_closed() {
        let path = std::env::temp_dir().join(format!("egw_secbool_{}.conf", std::process::id()));
        let path = path.to_str().unwrap();
        for (text, want) in [("yes", true), ("On", true), ("1", true), ("true", true), ("ture", true), ("no", false), ("false", false), ("0", false)] {
            std::fs::write(path, format!("security_enabled = {text}\nweb_enabled = {text}\n")).unwrap();
            let cfg = read_config_file_checked(path).unwrap();
            assert_eq!(cfg.security_enabled, want, "{text:?}");
            assert_eq!(cfg.web_enabled, want && text != "ture", "{text:?}: only the login fails closed");
        }
        // Over the cap is the cap, not the default.
        std::fs::write(path, "cpm_emu_max_minstr = 5000000000\n").unwrap();
        assert_eq!(read_config_file_checked(path).unwrap().cpm_emu_max_minstr, MAX_CPM_EMU_MAX_MINSTR);
        let _ = std::fs::remove_file(path);
    }

    /// A file deleted under a running gateway is written again from what is
    /// running: one small save must not be a factory reset.  And a save after
    /// one that did not reach the file keeps what that one changed.
    #[tokio::test]
    async fn test_a_missing_or_stale_file_does_not_reset_the_running_settings() {
        let _lock = CONFIG_TEST_LOCK.lock().await;
        let _cheap = crate::credential::CheapRounds::new();
        let saved = swap_config_for_test(None);
        let base = Config { security_enabled: true, max_sessions: 7, ..Config::default() };
        save_config(&base).expect("a starting file");
        std::fs::remove_file(config_file_path()).unwrap();
        update_config_value("weather_location", "Paris");
        let now = get_config();
        assert!(now.security_enabled && now.max_sessions == 7, "reset to the defaults");
        assert_eq!(now.weather_location, "Paris");

        // A failed write leaves memory ahead of the file: here the older file
        // is back by the next save.
        let older = std::fs::read(config_file_path()).unwrap();
        {
            let _blocked = BlockedConfigFile::new();
            assert!(update_config_values_reporting(&[("max_sessions", "11")]).1.is_some());
        }
        std::fs::write(config_file_path(), older).unwrap();
        update_config_value("weather_location", "Rome");
        assert_eq!(get_config().max_sessions, 11, "the unwritten change was undone");
        assert!(!file_is_behind(), "written now");
        assert_eq!(read_config_file(&config_file_path()).max_sessions, 11);

        // A restart reads the file again: the unwritten change survives it, and
        // so does a hand edit made since.
        let block_and_save = |pairs: &[(&str, &str)]| {
            let older = std::fs::read_to_string(config_file_path()).unwrap();
            {
                let _blocked = BlockedConfigFile::new();
                assert!(update_config_values_reporting(pairs).1.is_some());
            }
            older
        };
        let older = block_and_save(&[("max_sessions", "12"), ("idle_timeout_secs", "77")]);
        let edited = older.replace("weather_location = Rome", "weather_location = Oslo")
            .replace("max_sessions = 11", "max_sessions = 13");
        assert_ne!(edited, older);
        std::fs::write(config_file_path(), edited).unwrap();
        for cfg in [load_or_create_config(), get_config(), read_config_file(&config_file_path())] {
            assert_eq!(cfg.idle_timeout_secs, 77, "the restart dropped the unwritten change");
            assert_eq!(cfg.weather_location, "Oslo", "the hand edit was lost");
            assert_eq!(cfg.max_sessions, 13, "the later hand edit wins");
            assert!(cfg.security_enabled);
        }
        assert!(!file_is_behind(), "the next save would undo a hand edit");

        // Still unwritable at the restart: kept, and still known to be unsaved.
        block_and_save(&[("max_sessions", "14")]);
        {
            let _blocked = BlockedConfigFile::new();
            assert_eq!(load_or_create_config().max_sessions, 14);
            assert!(file_is_behind(), "forgot that the file is out of date");
        }
        // And with no file at all, the running settings rather than the defaults.
        let cfg = load_or_create_config();
        assert!(cfg.max_sessions == 14 && cfg.security_enabled, "reset to the defaults");
        assert!(!file_is_behind());

        // Nothing unsaved: the file is simply what counts.
        let text = std::fs::read_to_string(config_file_path()).unwrap();
        std::fs::write(config_file_path(), text.replace("max_sessions = 14", "max_sessions = 15")).unwrap();
        assert_eq!(load_or_create_config().max_sessions, 15);

        let dir = get_config().transfer_dir;
        update_config_value("transfer_dir", " ");
        assert_eq!(get_config().transfer_dir, dir, "a blank folder went live");
        swap_config_for_test(saved);
    }

    /// Every editor acts on that answer: bounded to the function that saves.
    #[test]
    fn test_every_editor_reports_the_writers_refusal() {
        fn body<'a>(src: &'a str, start: &str) -> &'a str {
            let b = &src[src.find(start).unwrap_or_else(|| panic!("{start}"))..];
            &b[..b.find("\n    }\n").unwrap()]
        }
        fn before(body: &str, first: &str, then: &str) {
            let c = body.find(first).unwrap_or_else(|| panic!("no {first}"));
            let w = body.find(then).unwrap_or_else(|| panic!("no {then}"));
            assert!(c < w, "{first} comes after {then}");
        }
        let gui = include_str!("gui.rs").replace('\r', "");
        // A clash from under the lock leaves the editor as it was...
        before(
            body(&gui, "fn persist_config("),
            "if let Err(e @ config::SaveError::PortClash(_)) = result {\n            return Err(e);",
            "self.dirty = false;",
        );
        // ...and restarts nothing.
        before(
            body(&gui, "fn save_and_restart_all("),
            "if let Err(e) = self.persist_config() {",
            "self.restart.store(true",
        );
        assert!(body(&gui, "fn save_and_restart_all(").contains("return false;"));
        // The pre-check reads the text boxes, as the save does.
        before(body(&gui, "fn refuse_port_clash("), "self.sync_numeric_fields();", "config::new_port_clash(");
        assert!(gui.contains("match config::update_config_value(\"kermit_server_enabled\", \"true\") {"));
        assert!(gui.contains("self.cfg.open_screen_after_restart = true;\n            if self.refuse_port_clash() || !self.save_and_restart_all() {"));

        let web = include_str!("webserver.rs").replace('\r', "");
        let web = &web[web.find("fn apply_form_post(").unwrap()..];
        let web = &web[..web.find("\n}\n").unwrap()];
        assert!(web.contains("let (clash, unwritten) = config::update_config_values_reporting(&pairs);\n    if let Some(clash) = clash {"));

        let tn = include_str!("telnet/config_ui.rs").replace('\r', "");
        assert!(body(&tn, "async fn config_save_listener(").contains("config::update_config_value(&k, &v)"));
        assert!(body(&tn, "async fn config_set_port(")
            .contains("if let Some(clash) = self.config_save_listener(&k, &v).await? {"));
        assert!(body(&tn, "async fn kermit_server_toggle(")
            .contains("self.config_save_listener(\"kermit_server_enabled\", \"true\").await? {"));
        for key in ["telnet_enabled", "ssh_enabled", "web_enabled"] {
            assert!(tn.contains(&format!("if let Some(clash) = self.config_save_listener(\"{key}\", &v).await? {{")));
            assert!(!tn.contains(&format!("config::update_config_value(\"{key}\"")), "{key} written around the check");
        }
    }

    /// A hand-edited printer value in capitals is read as what it does: the
    /// labels and the web form compare exactly, so `ODT` kept raw printed ODT
    /// while every surface said "Off".
    #[test]
    fn test_printer_values_are_lower_cased_on_load() {
        let dir = std::env::temp_dir().join(format!("egw_printer_case_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("hand.conf");
        std::fs::write(
            &path,
            "cpm_printer = ODT\ncpm_printer_port =  ALTAIR_C \ncpm_printer_autolf = ON\n",
        )
        .unwrap();
        let cfg = read_config_file(&path.to_string_lossy());
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(cfg.cpm_printer, crate::cpm::printer::PRINTER_ODT);
        assert_eq!(
            crate::cpm::printer::printer_label(&cfg.cpm_printer),
            crate::cpm::printer::printer_label(crate::cpm::printer::PRINTER_ODT)
        );
        assert_ne!(
            crate::cpm::printer::printer_label(&cfg.cpm_printer),
            crate::cpm::printer::printer_label(crate::cpm::printer::PRINTER_OFF)
        );
        assert_eq!(cfg.cpm_printer_port, "altair_c");
        assert_eq!(cfg.cpm_printer_autolf, crate::cpm::printer::AUTOLF_ON);
    }

    /// **A default may change; somebody else's installation may not.**
    ///
    /// `cpm_printer` became `text` in 0.9.2, and it first shipped in 0.9.1 — so
    /// every config file written by 0.9.0 or earlier lacks the key entirely. If
    /// a missing key resolved to the new default, upgrading would silently start
    /// writing `PRINT-*.txt` into somebody's transfer folder because they
    /// installed a new version. They never asked for a printer, and changing a
    /// default is not consent.
    ///
    /// Same asymmetry, and the same reasoning, as `setup_wizard_completed`.
    #[test]
    fn test_an_upgrade_does_not_switch_the_printer_on() {
        let dir = std::env::temp_dir().join("egw_printer_upgrade_test");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("old.conf");

        // A config file from before the key existed.
        std::fs::write(&path, "telnet_port = 2323\ncpm_emu_enabled = true\n").unwrap();
        let upgraded = read_config_file(&path.to_string_lossy());
        assert_eq!(
            upgraded.cpm_printer,
            crate::cpm::printer::PRINTER_OFF,
            "an upgrade must not start writing files unasked"
        );

        // A fresh install, which writes every key, gets the new default.
        assert_eq!(
            Config::default().cpm_printer,
            crate::cpm::printer::DEFAULT_PRINTER,
            "a new install captures printouts rather than losing them"
        );
        assert_ne!(
            Config::default().cpm_printer,
            upgraded.cpm_printer,
            "the whole point is that these two differ"
        );

        // And an explicit `off` is still honoured, which is the other way an
        // operator says no.
        std::fs::write(&path, "cpm_printer = off\n").unwrap();
        assert_eq!(
            read_config_file(&path.to_string_lossy()).cpm_printer,
            crate::cpm::printer::PRINTER_OFF
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_default_config() {
        let cfg = Config::default();
        assert!(cfg.telnet_enabled);
        assert_eq!(cfg.telnet_port, 2323);
        assert!(!cfg.telnet_gateway_negotiate);
        assert!(!cfg.telnet_gateway_raw);
        assert!(!cfg.telnet_gateway_cr_nul);
        assert!(cfg.enable_console);
        assert!(!cfg.security_enabled);
        assert_eq!(cfg.username, "admin");
        assert_eq!(cfg.password, "changeme");
        // Against the constant, not a copy of it: this pair of literals is
        // exactly what had to be chased when the data directory moved.
        assert_eq!(cfg.transfer_dir, DEFAULT_TRANSFER_DIR);
        assert!(cfg.transfer_dir.starts_with(DATA_DIR), "the default must live in the data dir");
        assert_eq!(cfg.max_sessions, 50);
        assert_eq!(cfg.idle_timeout_secs, 900);
        assert_eq!(cfg.groq_api_key, "");
        assert_eq!(cfg.browser_homepage, "http://telnetbible.com");
        assert_eq!(cfg.weather_location, "");
        assert_eq!(cfg.weather_units, "auto");
        assert!(!cfg.verbose);
        assert_eq!(cfg.xmodem_negotiation_timeout, 45);
        assert_eq!(cfg.xmodem_block_timeout, 20);
        assert_eq!(cfg.xmodem_max_retries, 10);
        assert_eq!(cfg.xmodem_negotiation_retry_interval, 7);
        assert_eq!(cfg.zmodem_negotiation_timeout, 45);
        assert_eq!(cfg.zmodem_frame_timeout, 30);
        assert_eq!(cfg.zmodem_max_retries, 10);
        assert_eq!(cfg.zmodem_negotiation_retry_interval, 5);
        assert_eq!(cfg.kermit_negotiation_timeout, 300);
        assert_eq!(cfg.kermit_packet_timeout, 10);
        assert_eq!(cfg.kermit_max_retries, 5);
        assert_eq!(cfg.kermit_max_packet_length, 4096);
        assert_eq!(cfg.kermit_window_size, 4);
        assert_eq!(cfg.kermit_block_check_type, 3);
        assert!(cfg.kermit_long_packets);
        assert!(cfg.kermit_sliding_windows);
        assert!(cfg.kermit_streaming);
        assert!(cfg.kermit_attribute_packets);
        assert!(cfg.kermit_repeat_compression);
        assert_eq!(cfg.kermit_8bit_quote, "auto");
        assert!(!cfg.kermit_resume_partial);
        assert_eq!(cfg.kermit_resume_max_age_hours, 168);
        assert!(!cfg.kermit_locking_shifts);
        assert!(cfg.kermit_wait_for_receiver);
        assert!(!cfg.allow_atdt_kermit);
        assert!(!cfg.allow_peer_dial);
        assert!(!cfg.punter_hangup_on_failure);
        for port in [&cfg.serial_a, &cfg.serial_b] {
            assert!(!port.enabled);
            assert_eq!(port.mode, "modem");
            assert_eq!(port.port, "");
            assert_eq!(port.baud, 9600);
            assert_eq!(port.databits, 8);
            assert_eq!(port.parity, "none");
            assert_eq!(port.stopbits, 1);
            assert_eq!(port.flowcontrol, "none");
            assert!(port.echo);
            assert!(port.verbose);
            assert!(!port.quiet);
            assert_eq!(
                port.s_regs,
                "5,0,43,13,10,8,2,15,2,6,14,95,50,0,0,0,0,0,0,0,0,0,0,0,0,5,1"
            );
            assert_eq!(port.x_code, 4);
            assert_eq!(port.dtr_mode, 0);
            assert_eq!(port.flow_mode, 0);
            assert_eq!(port.dcd_mode, 1);
            assert_eq!(
                port.stored_numbers,
                [
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                ]
            );
        }
        assert!(!cfg.ssh_enabled);
        assert_eq!(cfg.ssh_port, 2222);
        // Unified credentials: telnet, SSH, and the web UI all
        // authenticate against the same username/password now.
        assert_eq!(cfg.username, "admin");
        assert_eq!(cfg.password, "changeme");
        // Web config server defaults: opt-in, port 8080 (the canonical
        // "alternate HTTP" port — high enough to avoid `<1024 needs
        // root` and unlikely to collide with system services).
        assert!(!cfg.web_enabled);
        assert_eq!(cfg.web_port, 8080);
        // Master/Slave relay: inert by default (standalone, no relays).
        assert_eq!(cfg.gateway_role, "standalone");
        assert!(!cfg.master_accept_relays);
        assert_eq!(cfg.slave_master_host, "");
        assert_eq!(cfg.slave_master_port, 2222);
        assert_eq!(cfg.slave_master_username, "");
        assert_eq!(cfg.slave_master_password, "");
        assert_eq!(cfg.relay_transport, "ssh");
    }

    /// `relays_blocked_by_ssh_off` is the one predicate behind the startup
    /// warning and the telnet / web / GUI notices, so pin every arm of it.
    #[test]
    fn test_relays_blocked_by_ssh_off() {
        let master_ready = Config {
            gateway_role: "master".into(),
            master_accept_relays: true,
            relay_transport: "ssh".into(),
            ssh_enabled: false,
            ..Config::default()
        };
        assert!(
            master_ready.relays_blocked_by_ssh_off(),
            "a master accepting SSH relays with SSH off is exactly the blocked case"
        );

        // Each condition on its own must clear the warning.
        let cases = [
            ("ssh on", Config { ssh_enabled: true, ..master_ready.clone() }),
            ("not accepting relays", Config { master_accept_relays: false, ..master_ready.clone() }),
            ("standalone", Config { gateway_role: "standalone".into(), ..master_ready.clone() }),
            ("slave", Config { gateway_role: "slave".into(), ..master_ready.clone() }),
            // The raw transport would not ride SSH, so complaining about SSH
            // being off would be wrong — this is why the predicate checks it.
            ("raw transport", Config { relay_transport: "raw".into(), ..master_ready.clone() }),
        ];
        for (why, cfg) in cases {
            assert!(
                !cfg.relays_blocked_by_ssh_off(),
                "spurious blocked-relay warning for: {why}"
            );
        }

        // A default config must never warn — a fresh install is standalone.
        assert!(!Config::default().relays_blocked_by_ssh_off());
    }

    /// Invalid enum-valued relay keys fall back to their defaults rather
    /// than storing garbage (mirrors the ssh_gateway_auth / parity guards).
    #[test]
    fn test_relay_keys_validate_and_fall_back() {
        let mut cfg = Config::default();

        // Valid values are accepted (lower-cased / trimmed).
        apply_config_key(&mut cfg, "gateway_role", "  Master ");
        assert_eq!(cfg.gateway_role, "master");
        apply_config_key(&mut cfg, "relay_transport", "RAW");
        assert_eq!(cfg.relay_transport, "raw");

        // Invalid values leave the prior value untouched.
        apply_config_key(&mut cfg, "gateway_role", "bogus");
        assert_eq!(cfg.gateway_role, "master");
        apply_config_key(&mut cfg, "relay_transport", "carrier-pigeon");
        assert_eq!(cfg.relay_transport, "raw");

        // Port rejects 0 / non-numeric, keeps default.
        apply_config_key(&mut cfg, "slave_master_port", "0");
        assert_eq!(cfg.slave_master_port, 2222);
        apply_config_key(&mut cfg, "slave_master_port", "2200");
        assert_eq!(cfg.slave_master_port, 2200);

        // Free-text fields pass through.
        apply_config_key(&mut cfg, "slave_master_host", " 10.0.0.5 ");
        assert_eq!(cfg.slave_master_host, "10.0.0.5");
        apply_config_key(&mut cfg, "master_accept_relays", "true");
        assert!(cfg.master_accept_relays);
        assert!(!cfg.allow_peer_dial);
        apply_config_key(&mut cfg, "allow_peer_dial", "true");
        assert!(cfg.allow_peer_dial);
        apply_config_key(&mut cfg, "allow_peer_dial", "false");
        assert!(!cfg.allow_peer_dial);
    }

    /// The four on-disk-log keys must be settable through `apply_config_key`,
    /// the path BOTH the telnet and web UIs write by (`update_config_value` /
    /// `update_config_values`).  The GUI is different — it persists the whole
    /// `Config` struct — which is exactly why this needed its own test: a key
    /// with a parser, a writer and a struct field but no `apply_config_key` arm
    /// looks completely wired, works in the GUI, and is silently dropped by the
    /// other two UIs.  That is how these four shipped in `3c9ff89`.
    #[test]
    fn test_log_keys_apply() {
        let mut cfg = Config::default();

        apply_config_key(&mut cfg, "log_to_file", "false");
        assert!(!cfg.log_to_file);
        apply_config_key(&mut cfg, "log_to_file", "TRUE");
        assert!(cfg.log_to_file, "the bool arm is case-insensitive like its peers");

        apply_config_key(&mut cfg, "log_file", "  /var/log/eg.log  ");
        assert_eq!(cfg.log_file, "/var/log/eg.log", "trimmed, as file_policy_from expects");
        apply_config_key(&mut cfg, "log_file", "");
        assert_eq!(cfg.log_file, "", "empty is a valid off-switch, not a rejection");

        apply_config_key(&mut cfg, "log_max_size_kb", "2048");
        assert_eq!(cfg.log_max_size_kb, 2048);
        apply_config_key(&mut cfg, "log_max_files", "3");
        assert_eq!(cfg.log_max_files, 3);

        // Zero must survive on both: it is the documented "no size rotation" /
        // "keep no history" sentinel, so neither may be floored to 1.
        apply_config_key(&mut cfg, "log_max_size_kb", "0");
        assert_eq!(cfg.log_max_size_kb, 0);
        apply_config_key(&mut cfg, "log_max_files", "0");
        assert_eq!(cfg.log_max_files, 0);

        // Junk leaves the previous value alone rather than resetting it.
        apply_config_key(&mut cfg, "log_max_size_kb", "lots");
        assert_eq!(cfg.log_max_size_kb, 0);
        apply_config_key(&mut cfg, "log_max_files", "-1");
        assert_eq!(cfg.log_max_files, 0);

        // A huge count lands on the cap, not on the default and not as typed:
        // rotation walks every generation up to it under the log's lock.
        apply_config_key(&mut cfg, "log_max_files", "4000000000");
        assert_eq!(cfg.log_max_files, MAX_LOG_MAX_FILES);
        apply_config_key(&mut cfg, "log_max_files", &MAX_LOG_MAX_FILES.to_string());
        assert_eq!(cfg.log_max_files, MAX_LOG_MAX_FILES);
    }

    /// **A transfer timeout or retry count beyond the telnet menu's range is
    /// held to it, whichever surface set it.**  An absurd value panicked the
    /// session at `Instant::now() + Duration::from_secs(n)`; only the telnet
    /// menu bounded these keys.  The file read clamps; the two writers clamp
    /// before they write -- `save_config` is the desktop's, and
    /// `update_config_values` the web page's and telnet's.
    #[test]
    fn test_transfer_limits_are_clamped_on_load_and_on_every_write() {
        let dir = std::env::temp_dir().join(format!("egw_xferlimits_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("egateway.conf");
        let huge = "18446744073709551615";
        let mut text = String::new();
        for key in [
            "xmodem_negotiation_timeout", "zmodem_negotiation_timeout", "punter_negotiation_timeout",
            "kermit_negotiation_timeout", "xmodem_negotiation_retry_interval",
            "zmodem_negotiation_retry_interval", "punter_negotiation_retry_interval",
            "xmodem_block_timeout", "zmodem_frame_timeout", "punter_block_timeout", "kermit_packet_timeout",
        ] {
            text.push_str(&format!("{key} = {huge}\n"));
        }
        for key in ["xmodem_max_retries", "zmodem_max_retries", "punter_max_retries", "kermit_max_retries"] {
            text.push_str(&format!("{key} = 4000000000\n"));
        }
        text.push_str(&format!("kermit_idle_timeout = {huge}\n"));
        std::fs::write(&path, text).expect("write");
        let c = read_config_file_checked(path.to_str().unwrap()).expect("read");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            [c.xmodem_negotiation_timeout, c.zmodem_negotiation_timeout,
             c.punter_negotiation_timeout, c.kermit_negotiation_timeout],
            [TRANSFER_NEGOTIATION_TIMEOUT_MAX; 4]
        );
        assert_eq!(
            [c.xmodem_negotiation_retry_interval, c.zmodem_negotiation_retry_interval,
             c.punter_negotiation_retry_interval],
            [TRANSFER_RETRY_INTERVAL_MAX; 3]
        );
        assert_eq!(
            [c.xmodem_block_timeout, c.zmodem_frame_timeout, c.punter_block_timeout, c.kermit_packet_timeout],
            [TRANSFER_BLOCK_TIMEOUT_MAX; 4]
        );
        assert_eq!(c.xmodem_max_retries, TRANSFER_MAX_RETRIES_MAX as usize);
        assert_eq!([c.zmodem_max_retries, c.punter_max_retries], [TRANSFER_MAX_RETRIES_MAX; 2]);
        assert_eq!(c.kermit_max_retries, KERMIT_MAX_RETRIES_MAX);
        assert_eq!(c.kermit_idle_timeout, KERMIT_IDLE_TIMEOUT_MAX);
        // And `0`, "no idle timeout", is left alone -- see
        // `KERMIT_IDLE_TIMEOUT_MAX`.
        let mut z = Config { kermit_idle_timeout: 0, ..Config::default() };
        z.clamp_transfer_limits();
        assert_eq!(z.kermit_idle_timeout, 0, "the deliberate no-timeout was raised");
        // Every default is inside its own range, so the clamp changes nothing
        // for an untouched config.
        let mut d = Config::default();
        d.clamp_transfer_limits();
        assert_eq!(format!("{d:?}"), format!("{:?}", Config::default()), "a default moved");

        // Both writers clamp before they write.
        let src = include_str!("config.rs").replace('\r', "");
        for (start, write) in [
            ("pub fn update_config_values_reporting(", "write_config_file(&path, &cfg)"),
            ("fn store_config(", "write_config_file(&config_file_path(), cfg)"),
        ] {
            let body = &src[src.find(start).unwrap()..];
            let body = &body[..body.find("\n}\n").unwrap()];
            let clamp = body.find("clamp_transfer_limits()").unwrap_or_else(|| panic!("{start}: no clamp"));
            let w = body.find(write).unwrap_or_else(|| panic!("{start}: no write"));
            assert!(clamp < w, "{start}: the clamp must come before the write");
        }
    }

    /// And a file that already holds a huge `log_max_files` is capped on load.
    #[test]
    fn test_an_oversized_log_max_files_is_capped_on_load() {
        let dir = std::env::temp_dir().join(format!("egw_logfiles_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("egateway.conf");
        std::fs::write(&path, "log_max_files = 4000000000\n").expect("write");
        let cfg = read_config_file_checked(path.to_str().unwrap()).expect("read");
        assert_eq!(cfg.log_max_files, MAX_LOG_MAX_FILES);
        // The policy rotation acts on is capped too, whatever built the config.
        let raw = Config { log_to_file: true, log_max_files: u32::MAX, ..Config::default() };
        let p = crate::logger::file_policy_from(&raw).expect("file logging is on");
        assert_eq!(p.max_files, MAX_LOG_MAX_FILES);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The gateway terminal-geometry override must survive `apply_config_key`
    /// (telnet + web write through it), and `0` must survive as the "auto"
    /// sentinel.  Flooring these to 1 — the guard every *port* key carries —
    /// would make automatic geometry unreachable from every UI, which is the
    /// same trap `log_max_size_kb` / `log_max_files` sit in.
    #[test]
    fn test_gateway_term_geometry_keys_apply() {
        let mut cfg = Config {
            gateway_term_width: 132,
            gateway_term_height: 50,
            ..Config::default()
        };

        apply_config_key(&mut cfg, "gateway_term_width", "40");
        assert_eq!(cfg.gateway_term_width, 40);
        apply_config_key(&mut cfg, "gateway_term_height", "25");
        assert_eq!(cfg.gateway_term_height, 25);

        // Zero is "auto", not an invalid width.
        apply_config_key(&mut cfg, "gateway_term_width", "0");
        assert_eq!(cfg.gateway_term_width, 0, "0 must be accepted as auto");
        apply_config_key(&mut cfg, "gateway_term_height", "0");
        assert_eq!(cfg.gateway_term_height, 0, "0 must be accepted as auto");

        // Junk and out-of-range leave the previous value alone rather than
        // resetting it to the default.
        apply_config_key(&mut cfg, "gateway_term_width", "80");
        apply_config_key(&mut cfg, "gateway_term_width", "wide");
        assert_eq!(cfg.gateway_term_width, 80, "junk must not clobber");
        apply_config_key(&mut cfg, "gateway_term_width", "70000");
        assert_eq!(cfg.gateway_term_width, 80, "past u16 must not clobber");
        apply_config_key(&mut cfg, "gateway_term_width", "-1");
        assert_eq!(cfg.gateway_term_width, 80, "negative must not clobber");
    }

    /// Drift-proof version of the test above, for every key rather than four:
    /// each key the config *writer* emits must also have an `apply_config_key`
    /// arm, or the telnet and web UIs cannot set it.  Scans this file's own
    /// source (the technique that found the third over-wide `show_error`
    /// literal) because a `match` cannot be introspected at runtime and the
    /// `_ => {}` fallthrough makes an unhandled key indistinguishable from a
    /// handled one.
    ///
    /// Per-port `serial_a_*` / `serial_b_*` keys are emitted by
    /// `write_serial_port_section` and applied by `apply_port_key`, so they
    /// appear in neither literal set and are covered by their own tests.
    #[test]
    fn test_every_written_key_can_be_applied() {
        // Scan only the production half.  The marker strings below appear
        // verbatim in this test's own source, so scanning the whole file makes
        // the scanner match itself and report a phantom key called "key".
        let whole = include_str!("config.rs");
        let src = {
            // Anchor on the test MODULE, not the first `#[cfg(test)]` item:
            // CONFIG_TEST_LOCK and friends are test-only items near the top of
            // the file, so cutting at the first attribute discarded the writer
            // and the scan silently found nothing.
            //
            // Must not span a line break: a Windows checkout has CRLF endings,
            // so an anchor containing a literal `\n` matches nothing there and
            // this test failed on windows-latest only.
            let cut = whole
                .find("\nmod tests {")
                .expect("test module marker moved — this scan needs updating");
            &whole[..cut]
        };

        // Keys the writer persists: write_kv(&mut content, "key", ...) and the
        // _str variant.
        let mut written: Vec<&str> = Vec::new();
        for marker in ["write_kv(&mut content, \"", "write_kv_str(&mut content, \""] {
            let mut rest = src;
            while let Some(i) = rest.find(marker) {
                rest = &rest[i + marker.len()..];
                if let Some(end) = rest.find('"') {
                    written.push(&rest[..end]);
                }
            }
        }
        assert!(
            written.len() > 80,
            "expected >80 written keys, found {} — the writer scan has stopped \
             matching (did write_kv's call shape change?)",
            written.len()
        );

        // Keys apply_config_key handles: string literals in match-arm position
        // inside its body, including `"a" | "b" =>` alternates.
        let body = {
            let start = src
                .find("fn apply_config_key")
                .expect("apply_config_key not found — this scan needs renaming");
            let after = &src[start..];
            // Ends at the next top-level `fn ` definition.
            let end = after[1..].find("\nfn ").map(|e| e + 1).unwrap_or(after.len());
            &after[..end]
        };
        let mut applied: Vec<&str> = Vec::new();
        for line in body.lines() {
            let t = line.trim();
            // Match-arm lines look like: "key" => ...  or  "a" | "b" => ...
            let Some(arrow) = t.find("=>") else { continue };
            let head = &t[..arrow];
            if !head.trim_start().starts_with('"') {
                continue;
            }
            let mut rest = head;
            while let Some(i) = rest.find('"') {
                rest = &rest[i + 1..];
                if let Some(end) = rest.find('"') {
                    applied.push(&rest[..end]);
                    rest = &rest[end + 1..];
                } else {
                    break;
                }
            }
        }
        assert!(
            applied.len() > 80,
            "expected >80 applied keys, found {} — the arm scan has stopped \
             matching apply_config_key's real arms",
            applied.len()
        );

        let missing: Vec<&&str> = written
            .iter()
            .filter(|k| !applied.contains(k))
            .collect();
        assert!(
            missing.is_empty(),
            "these keys are written to egateway.conf but have no \
             apply_config_key arm, so the telnet and web UIs silently drop \
             them (the GUI would still work, which is what hides it): {:?}",
            missing
        );
    }

    #[test]
    fn test_read_config_file() {
        let dir = std::env::temp_dir().join("xmodem_test_read_cfg");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("test.conf");
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(f, "# comment line").unwrap();
        writeln!(f, "telnet_port = 9999").unwrap();
        writeln!(f, "security_enabled = true").unwrap();
        writeln!(f, "username = myuser").unwrap();
        writeln!(f, "password = mypass").unwrap();
        writeln!(f, "transfer_dir = files").unwrap();
        writeln!(f, "max_sessions = 10").unwrap();
        writeln!(f, "idle_timeout_secs = 300").unwrap();
        writeln!(f, "unknown_key = ignored").unwrap();
        drop(f);

        let cfg = read_config_file(path.to_str().unwrap());
        assert_eq!(cfg.telnet_port, 9999);
        assert!(cfg.security_enabled);
        assert_eq!(cfg.username, "myuser");
        assert_eq!(cfg.password, "mypass");
        assert_eq!(cfg.transfer_dir, "files");
        assert_eq!(cfg.max_sessions, 10);
        assert_eq!(cfg.idle_timeout_secs, 300);

        let _ = std::fs::remove_dir_all(&dir);
    }

    // M-12: an existing-but-unreadable config must surface an Err from the
    // checked reader so startup fails loud rather than silently overwriting
    // the file with insecure defaults (security off, password "changeme").
    #[test]
    fn test_read_config_file_checked_rejects_non_utf8() {
        let dir = std::env::temp_dir().join("xmodem_test_checked_nonutf8");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("corrupt.conf");
        // Invalid UTF-8 byte sequence (0xFF is never valid in UTF-8) — the
        // kind of garbage a power-loss truncation or disk corruption leaves.
        std::fs::write(&path, [0xFF, 0xFE, 0x00, 0x80]).unwrap();

        let result = read_config_file_checked(path.to_str().unwrap());
        assert!(
            result.is_err(),
            "non-UTF-8 config must be reported as an error, not defaults"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_read_config_file_checked_rejects_missing_file() {
        let result =
            read_config_file_checked("/nonexistent/path/that/does/not/exist_checked.conf");
        assert!(result.is_err(), "missing config must be reported as an error");
    }

    // M-12 residual: an existing file that parses to no recognized settings
    // (empty / whitespace / comments-only — e.g. a zero-byte truncation) must
    // be reported as unreadable, not accepted as "all defaults" (which would
    // silently downgrade security_enabled/password on the rewrite).
    #[test]
    fn test_read_config_file_checked_rejects_empty_and_commentonly() {
        let dir = std::env::temp_dir().join("xmodem_test_empty_cfg");
        let _ = std::fs::create_dir_all(&dir);
        for (name, body) in [
            ("empty.conf", ""),
            ("blank.conf", "   \n\t\n  \n"),
            ("comments.conf", "# just a comment\n# another\n"),
        ] {
            let path = dir.join(name);
            std::fs::write(&path, body).unwrap();
            assert!(
                read_config_file_checked(path.to_str().unwrap()).is_err(),
                "{name}: a config with no recognized keys must be an error"
            );
        }
        // Sanity: one real key makes it parse cleanly.
        let ok = dir.join("ok.conf");
        std::fs::write(&ok, "telnet_port = 2323\n").unwrap();
        assert!(read_config_file_checked(ok.to_str().unwrap()).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_read_config_missing_keys_use_defaults() {
        let dir = std::env::temp_dir().join("xmodem_test_missing_keys");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("partial.conf");
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(f, "telnet_port = 4444").unwrap();
        drop(f);

        let cfg = read_config_file(path.to_str().unwrap());
        assert_eq!(cfg.telnet_port, 4444);
        assert!(!cfg.security_enabled);
        assert_eq!(cfg.username, "admin");
        assert_eq!(cfg.transfer_dir, DEFAULT_TRANSFER_DIR);
        // SSH fields should also get defaults when missing from file
        assert!(!cfg.ssh_enabled);
        assert_eq!(cfg.ssh_port, 2222);
        // SSH no longer has its own credential pair — the unified
        // `username` / `password` covers it (asserted above).

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_read_config_invalid_port_uses_default() {
        let dir = std::env::temp_dir().join("xmodem_test_bad_port");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("bad.conf");
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(f, "telnet_port = notanumber").unwrap();
        drop(f);

        let cfg = read_config_file(path.to_str().unwrap());
        assert_eq!(cfg.telnet_port, DEFAULT_TELNET_PORT);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Test 7: a config file with malformed content — lines without
    /// `=`, garbage tokens, junk values — must not panic.  Every key
    /// should fall back to its default.
    #[test]
    fn test_read_config_malformed_file_falls_back_to_defaults() {
        let dir = std::env::temp_dir().join("xmodem_test_malformed");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("garbage.conf");
        let mut f = std::fs::File::create(&path).unwrap();
        // A mix of malformed constructs a hostile or buggy editor
        // might leave behind.
        writeln!(f, "this line has no equals sign").unwrap();
        writeln!(f, "= value_with_no_key").unwrap();
        writeln!(f, "telnet_port = ").unwrap();           // empty value
        writeln!(f, "telnet_port = -99999999999").unwrap(); // overflow
        writeln!(f, "max_sessions = banana").unwrap();
        writeln!(f, "security_enabled = maybe").unwrap();
        writeln!(f, "serial_baud = 0").unwrap();            // below min
        writeln!(f, "serial_databits = 42").unwrap();       // out of valid range
        writeln!(f, "serial_parity = quantum").unwrap();    // invalid enum
        writeln!(f, "serial_mode = telegraph").unwrap();    // invalid enum
        writeln!(f, "###").unwrap();                        // comment-ish
        writeln!(f, "\x00\x01\x02binary junk").unwrap();
        writeln!(f).unwrap();                                // blank
        writeln!(f, "     ").unwrap();
        drop(f);

        let cfg = read_config_file(path.to_str().unwrap());
        // Every field must hold its default — nothing the malformed
        // file offered was acceptable.
        let defaults = Config::default();
        assert_eq!(cfg.telnet_port, defaults.telnet_port);
        assert_eq!(cfg.max_sessions, defaults.max_sessions);
        // Except the login: a value nobody can read asks for it.
        assert!(cfg.security_enabled);
        // Malformed legacy `serial_*` keys must still fall back to defaults
        // even though the migration path picks them up for Port A.
        assert_eq!(cfg.serial_a.baud, defaults.serial_a.baud);
        assert_eq!(cfg.serial_a.databits, defaults.serial_a.databits);
        assert_eq!(cfg.serial_a.parity, defaults.serial_a.parity);
        assert_eq!(cfg.serial_a.mode, defaults.serial_a.mode);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Test 7b: reading a config file that doesn't exist returns the
    /// full default Config without panicking.
    #[test]
    fn test_read_config_missing_file_returns_defaults() {
        let cfg = read_config_file("/nonexistent/path/that/does/not/exist.conf");
        assert_eq!(cfg, Config::default());
    }

    #[test]
    fn test_write_and_reread_config() {
        let dir = std::env::temp_dir().join("xmodem_test_roundtrip");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("roundtrip.conf");

        let original = Config {
            // Not the default, so the roundtrip proves the key is written and
            // read back rather than defaulting twice at both ends.
            place_bundled_terminals: false,
            cpm_mounts: "A=DISK01.DSK,C=CDISK02.DSK".to_string(),
            cpm_boot_image: "HDSK04.DSK".to_string(),
            // Not the default (`off`), so the roundtrip proves this key is
            // written and read back rather than defaulting twice at both ends.
            cpm_boot_rom: "cuter_vdm".to_string(),
            // Deliberately not the default, so the roundtrip proves the key is
            // written and read back rather than merely defaulting twice.  It
            // was `true` while the default was `false`; both have to move
            // together or this stops testing anything.
            cpm_boot_writable: false,
            // A one-shot marker, not a setting -- but it round-trips like any
            // other key and a roundtrip test that skipped it would not notice
            // it being dropped from the writer.
            open_screen_after_restart: true,
            // Likewise a marker, and deliberately not the default `0`: a
            // stamp that round-tripped as zero would read as "never shown"
            // and put the welcome page back on every connection.
            welcome_first_shown: 1_800_000_000,
            cpm_boot_machine: "console_04_cuter".to_string(),
            // Likewise not the default: `rubout` is what a CP/M 1.x operator
            // sets, and it has to survive a write/read cycle to be worth having.
            cpm_boot_backspace: crate::cpm::boot::BACKSPACE_RUBOUT.to_string(),
            cpm_printer: crate::cpm::printer::PRINTER_ODT.to_string(),
            cpm_printer_port: crate::cpm::printer::PORT_OFF.to_string(),
            // Not the default: `off` is what an operator running WordStar sets,
            // and it has to survive a write/read cycle to be worth having.
            cpm_printer_autolf: crate::cpm::printer::AUTOLF_OFF.to_string(),
            // Likewise not the default: the 8080 is the setting an operator
            // running period diagnostics picks, and it has to survive the cycle.
            cpm_cpu: crate::cpm::cpu::CPU_8080.to_string(),
            telnet_enabled: false,
            telnet_port: 1234,
            telnet_gateway_negotiate: true,
            telnet_gateway_raw: true,
            telnet_gateway_cr_nul: true,
            gateway_debug: true,
            gateway_petscii_translate: false,
            gateway_term_width: 40,
            gateway_term_height: 25,
            enable_console: true,
            setup_wizard_completed: true,
            security_enabled: true,
            disable_ip_safety: true,
            username: "bob".into(),
            password: "secret".into(),
            transfer_dir: "myfiles".into(),
            gui_window_geometry: "100,120,1280,900".into(),
            gui_zoom: "auto".into(),
            max_sessions: 5,
            // Neither is the default, so the roundtrip proves both keys are
            // written and read back rather than defaulting at both ends.
            conn_rate_max: 7,
            conn_rate_window_secs: 90,
            idle_timeout_secs: 60,
            groq_api_key: "gsk_test123".into(),
            // Not the shipped default, so the roundtrip proves the key travels.
            ai_model: "openai/gpt-oss-20b".into(),
            browser_homepage: "https://example.com".into(),
            weather_location: "90210".into(),
            weather_units: "metric".into(),
            log_to_file: false,
            log_file: "custom.log".into(),
            log_max_size_kb: 77,
            log_max_files: 9,
            verbose: true,
            xmodem_negotiation_timeout: 120,
            xmodem_block_timeout: 30,
            xmodem_max_retries: 15,
            xmodem_negotiation_retry_interval: 9,
            zmodem_negotiation_timeout: 90,
            zmodem_frame_timeout: 45,
            zmodem_max_retries: 7,
            zmodem_negotiation_retry_interval: 8,
            kermit_negotiation_timeout: 60,
            kermit_packet_timeout: 12,
            kermit_idle_timeout: 120,
            kermit_max_retries: 8,
            kermit_max_packet_length: 2048,
            kermit_window_size: 8,
            kermit_block_check_type: 2,
            kermit_long_packets: false,
            kermit_sliding_windows: false,
            kermit_streaming: false,
            kermit_attribute_packets: false,
            kermit_repeat_compression: false,
            kermit_8bit_quote: "on".into(),
            kermit_resume_partial: true,
            kermit_resume_max_age_hours: 72,
            kermit_locking_shifts: true,
            kermit_wait_for_receiver: false,
            allow_atdt_kermit: true,
            allow_peer_dial: true,
            kermit_server_enabled: true,
            kermit_server_port: 2525,
            ftp_enabled: true,
            ftp_port: 2122,
            ftp_passive_ports: "50000-50010".into(),
            // Not the defaults, so each is proved written and read back.
            addons_enabled: false,
            addon_display: ":1".into(),
            addons_disabled: "guess,hello".into(),
            punter_block_size: 200,
            punter_negotiation_timeout: 50,
            punter_block_timeout: 25,
            punter_max_retries: 12,
            punter_max_bad_rounds: 18,
            punter_negotiation_retry_interval: 6,
            punter_hangup_on_failure: true,
            web_enabled: true,
            web_port: 9090,
            cpm_emu_enabled: true,
            cpm_screen_input: false,
            cpm_joystick: false,
            cpm_boot_speed: "unlimited".to_string(),
            disable_gateway_connections: true,
            cpm_emu_max_minstr: 500,
            cpm_emu_uart: "rc2014_1b".to_string(),
            cpm_emu_modem: CpmModemProfile {
                echo: false,
                verbose: false,
                quiet: true,
                x_code: 2,
                dcd_mode: 0,
                s_regs: "3,0,43,13,10,8,2,20".to_string(),
            },
            serial_a: SerialPortConfig {
                enabled: true,
                mode: "console".into(),
                port: "/dev/ttyUSB0".into(),
                baud: 115200,
                databits: 7,
                parity: "even".into(),
                stopbits: 2,
                flowcontrol: "hardware".into(),
                echo: false,
                verbose: false,
                quiet: true,
                s_regs: "1,0,43,13,10,8,2,50,2,6,14,95,50".into(),
                x_code: 3,
                dtr_mode: 2,
                flow_mode: 3,
                dcd_mode: 0,
                stored_numbers: [
                    "5551234".into(),
                    "example.com:23".into(),
                    String::new(),
                    "9W,5551212".into(),
                ],
                petscii_translate: true,
                // Not the default, and different from Port B's below: the
                // roundtrip then proves the key is per-port rather than shared.
                backspace: crate::serial::BACKSPACE_BS.to_string(),
                gateway_petscii: crate::serial::GW_PETSCII_DEFAULT.to_string(),
                drive_carrier: true,
            },
            serial_b: SerialPortConfig {
                enabled: true,
                mode: "modem".into(),
                port: "/dev/ttyUSB1".into(),
                baud: 19200,
                databits: 8,
                parity: "odd".into(),
                stopbits: 1,
                flowcontrol: "software".into(),
                echo: true,
                verbose: true,
                quiet: false,
                s_regs: "5,1,43,13,10,8,2,15,2,6,14,95,50".into(),
                x_code: 2,
                dtr_mode: 1,
                flow_mode: 2,
                dcd_mode: 1,
                stored_numbers: [
                    "B1".into(),
                    "B2".into(),
                    "B3".into(),
                    "B4".into(),
                ],
                petscii_translate: false,
                backspace: crate::serial::BACKSPACE_DEL.to_string(),
                gateway_petscii: crate::serial::GW_PETSCII_DEFAULT.to_string(),
                drive_carrier: false,
            },
            ssh_enabled: true,
            ssh_port: 2222,
            ssh_gateway_auth: "password".into(),
            gateway_role: "slave".into(),
            master_accept_relays: true,
            allow_relay_kermit: true,
            slave_master_host: "192.168.1.10".into(),
            slave_master_port: 2200,
            slave_master_username: "relay-user".into(),
            slave_master_password: "relay-pass".into(),
            relay_transport: "ssh".into(),
        };
        write_config_file(path.to_str().unwrap(), &original).unwrap();
        let loaded = read_config_file(path.to_str().unwrap());

        assert_eq!(loaded.telnet_enabled, original.telnet_enabled);
        assert_eq!(loaded.telnet_port, original.telnet_port);
        assert_eq!(
            loaded.telnet_gateway_negotiate,
            original.telnet_gateway_negotiate
        );
        assert_eq!(loaded.telnet_gateway_raw, original.telnet_gateway_raw);
        assert_eq!(loaded.telnet_gateway_cr_nul, original.telnet_gateway_cr_nul);
        assert_eq!(loaded.gateway_debug, original.gateway_debug);
        assert_eq!(loaded.gateway_term_width, original.gateway_term_width);
        assert_eq!(loaded.gateway_term_height, original.gateway_term_height);
        assert_eq!(loaded.enable_console, original.enable_console);
        assert_eq!(
            loaded.setup_wizard_completed,
            original.setup_wizard_completed
        );
        assert_eq!(loaded.security_enabled, original.security_enabled);
        assert_eq!(loaded.username, original.username);
        assert_eq!(loaded.password, original.password);
        assert_eq!(loaded.transfer_dir, original.transfer_dir);
        assert_eq!(loaded.max_sessions, original.max_sessions);
        assert_eq!(loaded.idle_timeout_secs, original.idle_timeout_secs);
        assert_eq!(loaded.groq_api_key, original.groq_api_key);
        assert_eq!(loaded.browser_homepage, original.browser_homepage);
        assert_eq!(loaded.weather_location, original.weather_location);
        assert_eq!(loaded.weather_units, original.weather_units);
        assert_eq!(loaded.verbose, original.verbose);
        assert_eq!(loaded.xmodem_negotiation_timeout, original.xmodem_negotiation_timeout);
        assert_eq!(loaded.xmodem_block_timeout, original.xmodem_block_timeout);
        assert_eq!(loaded.xmodem_max_retries, original.xmodem_max_retries);
        assert_eq!(
            loaded.xmodem_negotiation_retry_interval,
            original.xmodem_negotiation_retry_interval
        );
        assert_eq!(loaded.zmodem_negotiation_timeout, original.zmodem_negotiation_timeout);
        assert_eq!(loaded.zmodem_frame_timeout, original.zmodem_frame_timeout);
        assert_eq!(loaded.zmodem_max_retries, original.zmodem_max_retries);
        assert_eq!(
            loaded.zmodem_negotiation_retry_interval,
            original.zmodem_negotiation_retry_interval
        );
        assert_eq!(
            loaded.kermit_negotiation_timeout,
            original.kermit_negotiation_timeout
        );
        assert_eq!(loaded.kermit_packet_timeout, original.kermit_packet_timeout);
        assert_eq!(loaded.kermit_max_retries, original.kermit_max_retries);
        assert_eq!(
            loaded.kermit_max_packet_length,
            original.kermit_max_packet_length
        );
        assert_eq!(loaded.kermit_window_size, original.kermit_window_size);
        assert_eq!(
            loaded.kermit_block_check_type,
            original.kermit_block_check_type
        );
        assert_eq!(loaded.kermit_long_packets, original.kermit_long_packets);
        assert_eq!(
            loaded.kermit_sliding_windows,
            original.kermit_sliding_windows
        );
        assert_eq!(loaded.kermit_streaming, original.kermit_streaming);
        assert_eq!(
            loaded.kermit_attribute_packets,
            original.kermit_attribute_packets
        );
        assert_eq!(
            loaded.kermit_repeat_compression,
            original.kermit_repeat_compression
        );
        assert_eq!(loaded.kermit_8bit_quote, original.kermit_8bit_quote);
        assert_eq!(
            loaded.kermit_resume_partial,
            original.kermit_resume_partial
        );
        assert_eq!(
            loaded.kermit_resume_max_age_hours,
            original.kermit_resume_max_age_hours
        );
        assert_eq!(
            loaded.kermit_locking_shifts,
            original.kermit_locking_shifts
        );
        assert_eq!(
            loaded.kermit_wait_for_receiver,
            original.kermit_wait_for_receiver
        );
        assert_eq!(loaded.allow_atdt_kermit, original.allow_atdt_kermit);
        assert_eq!(loaded.allow_peer_dial, original.allow_peer_dial);
        assert_eq!(loaded.kermit_server_enabled, original.kermit_server_enabled);
        assert_eq!(loaded.kermit_server_port, original.kermit_server_port);
        assert_eq!(loaded.ftp_enabled, original.ftp_enabled);
        assert_eq!(loaded.ftp_port, original.ftp_port);
        assert_eq!(loaded.ftp_passive_ports, original.ftp_passive_ports);
        assert_eq!(loaded.addons_enabled, original.addons_enabled);
        assert_eq!(loaded.addon_display, original.addon_display);
        assert_eq!(loaded.addons_disabled, original.addons_disabled);
        assert_eq!(loaded.punter_block_size, original.punter_block_size);
        assert_eq!(loaded.punter_negotiation_timeout, original.punter_negotiation_timeout);
        assert_eq!(loaded.punter_block_timeout, original.punter_block_timeout);
        assert_eq!(loaded.punter_max_retries, original.punter_max_retries);
        assert_eq!(loaded.punter_max_bad_rounds, original.punter_max_bad_rounds);
        assert_eq!(
            loaded.punter_negotiation_retry_interval,
            original.punter_negotiation_retry_interval
        );
        assert_eq!(loaded.punter_hangup_on_failure, original.punter_hangup_on_failure);
        assert_eq!(loaded.serial_a, original.serial_a);
        assert_eq!(loaded.serial_b, original.serial_b);
        assert_eq!(loaded.ssh_enabled, original.ssh_enabled);
        assert_eq!(loaded.ssh_port, original.ssh_port);
        assert_eq!(loaded.ssh_gateway_auth, original.ssh_gateway_auth);
        assert_eq!(loaded.gateway_role, original.gateway_role);
        assert_eq!(loaded.master_accept_relays, original.master_accept_relays);
        assert_eq!(loaded.slave_master_host, original.slave_master_host);
        assert_eq!(loaded.slave_master_port, original.slave_master_port);
        assert_eq!(loaded.slave_master_username, original.slave_master_username);
        assert_eq!(loaded.slave_master_password, original.slave_master_password);
        assert_eq!(loaded.relay_transport, original.relay_transport);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_security_enabled_case_insensitive() {
        let dir = std::env::temp_dir().join("xmodem_test_bool_case");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("case.conf");

        for val in &["TRUE", "True", "true"] {
            std::fs::write(&path, format!("security_enabled = {}", val)).unwrap();
            let cfg = read_config_file(path.to_str().unwrap());
            assert!(cfg.security_enabled, "Failed for value: {}", val);
        }

        for val in &["false", "False", "no", "0", ""] {
            std::fs::write(&path, format!("security_enabled = {}", val)).unwrap();
            let cfg = read_config_file(path.to_str().unwrap());
            assert!(!cfg.security_enabled, "Should be false for value: {}", val);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The two directions of the wizard flag are deliberately asymmetric: a
    /// config file that predates the key belongs to an already-configured
    /// gateway and must NOT be dropped into the setup wizard, while the
    /// defaults a first run writes must.  See DEFAULT_SETUP_WIZARD_COMPLETED.
    #[test]
    fn test_missing_wizard_key_in_existing_file_reads_completed() {
        let dir = std::env::temp_dir().join("xmodem_test_wizard_key");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("upgrade.conf");

        // An old config file: real settings, no setup_wizard_completed key.
        std::fs::write(&path, "telnet_enabled = true\ntelnet_port = 2323\n").unwrap();
        let cfg = read_config_file(path.to_str().unwrap());
        assert!(
            cfg.setup_wizard_completed,
            "an upgrade must not be sent through the first-run wizard"
        );

        // An explicit false still means "run it".
        std::fs::write(&path, "setup_wizard_completed = false\n").unwrap();
        let cfg = read_config_file(path.to_str().unwrap());
        assert!(!cfg.setup_wizard_completed);

        // A fresh install has no file at all, and takes its value from the
        // struct default — which is the one that shows the wizard.  Flipping
        // DEFAULT_SETUP_WIZARD_COMPLETED would silence it on every fresh
        // install, so this assertion is the guard on that constant.
        assert!(!Config::default().setup_wizard_completed);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_read_nonexistent_file_returns_defaults() {
        let cfg = read_config_file("/tmp/xmodem_nonexistent_12345.conf");
        assert_eq!(cfg.telnet_port, DEFAULT_TELNET_PORT);
        assert!(!cfg.security_enabled);
    }

    /// Assert that every field the reader recognizes is present in
    /// the writer's output.  Direct regression test for the pre-
    /// refactor positional `format!()` footgun where missing one
    /// `{}` slot would silently shift every subsequent value onto
    /// the wrong line — under the refactor each field is named at
    /// the call site, but this test guards against drift between
    /// the reader's key list and the writer's emit list.
    #[test]
    fn test_write_emits_every_reader_recognized_key() {
        let dir = std::env::temp_dir().join("xmodem_test_field_presence");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("presence.conf");

        write_config_file(path.to_str().unwrap(), &Config::default()).unwrap();
        let written = std::fs::read_to_string(&path).unwrap();

        // Every key the reader's `apply_config_key` matches must
        // appear as a `key = ...` line in the written file.  Lock
        // this list down — adding a new field means updating both
        // the reader and this test.
        let expected_keys: &[&str] = &[
            "telnet_enabled",
            "telnet_port",
            "telnet_gateway_negotiate",
            "telnet_gateway_raw",
            "telnet_gateway_cr_nul",
            "gateway_debug",
            "enable_console",
            "setup_wizard_completed",
            "security_enabled",
            "disable_ip_safety",
            "username",
            "password",
            "transfer_dir",
            "gui_zoom",
            "max_sessions",
            "idle_timeout_secs",
            "groq_api_key",
            "browser_homepage",
            "weather_location",
            "weather_units",
            "verbose",
            "xmodem_negotiation_timeout",
            "xmodem_block_timeout",
            "xmodem_max_retries",
            "xmodem_negotiation_retry_interval",
            "zmodem_negotiation_timeout",
            "zmodem_frame_timeout",
            "zmodem_max_retries",
            "zmodem_negotiation_retry_interval",
            "kermit_negotiation_timeout",
            "kermit_packet_timeout",
            "kermit_idle_timeout",
            "kermit_max_retries",
            "kermit_max_packet_length",
            "kermit_window_size",
            "kermit_block_check_type",
            "kermit_long_packets",
            "kermit_sliding_windows",
            "kermit_streaming",
            "kermit_attribute_packets",
            "kermit_repeat_compression",
            "kermit_8bit_quote",
            "kermit_resume_partial",
            "kermit_resume_max_age_hours",
            "kermit_locking_shifts",
            "kermit_wait_for_receiver",
            "punter_block_size",
            "punter_negotiation_timeout",
            "punter_block_timeout",
            "punter_max_retries",
            "punter_max_bad_rounds",
            "punter_negotiation_retry_interval",
            "punter_hangup_on_failure",
            "web_enabled",
            "web_port",
            "cpm_emu_enabled",
            "cpm_emu_max_minstr",
            "cpm_emu_uart",
            "serial_a_enabled",
            "serial_a_mode",
            "serial_a_port",
            "serial_a_baud",
            "serial_a_databits",
            "serial_a_parity",
            "serial_a_stopbits",
            "serial_a_flowcontrol",
            "serial_a_echo",
            "serial_a_verbose",
            "serial_a_quiet",
            "serial_a_s_regs",
            "serial_a_x_code",
            "serial_a_dtr_mode",
            "serial_a_flow_mode",
            "serial_a_dcd_mode",
            "serial_a_stored_0",
            "serial_a_stored_1",
            "serial_a_stored_2",
            "serial_a_stored_3",
            "serial_a_petscii_translate",
            "serial_a_drive_carrier",
            "serial_b_enabled",
            "serial_b_mode",
            "serial_b_port",
            "serial_b_baud",
            "serial_b_databits",
            "serial_b_parity",
            "serial_b_stopbits",
            "serial_b_flowcontrol",
            "serial_b_echo",
            "serial_b_verbose",
            "serial_b_quiet",
            "serial_b_s_regs",
            "serial_b_x_code",
            "serial_b_dtr_mode",
            "serial_b_flow_mode",
            "serial_b_dcd_mode",
            "serial_b_stored_0",
            "serial_b_stored_1",
            "serial_b_stored_2",
            "serial_b_stored_3",
            "serial_b_petscii_translate",
            "serial_b_drive_carrier",
            "ssh_enabled",
            "ssh_port",
            "ssh_gateway_auth",
            "gateway_role",
            "master_accept_relays",
            "slave_master_host",
            "slave_master_port",
            "slave_master_username",
            "slave_master_password",
            "relay_transport",
        ];

        for key in expected_keys {
            let needle = format!("{} = ", key);
            assert!(
                written.contains(&needle),
                "key `{}` missing from written config — writer drifted from reader's apply_config_key match list",
                key
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_empty_config_file_returns_defaults() {
        let dir = std::env::temp_dir().join("xmodem_test_empty");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("empty.conf");
        std::fs::write(&path, "").unwrap();

        let cfg = read_config_file(path.to_str().unwrap());
        assert_eq!(cfg.telnet_port, DEFAULT_TELNET_PORT);
        assert_eq!(cfg.transfer_dir, DEFAULT_TRANSFER_DIR);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// **The shared write path really applies it**, not just the pure rule.
    ///
    /// Telnet and the web both land in `update_config_values`, so this covers
    /// both: the rule could be perfect and still reach nobody.
    #[tokio::test]
    async fn test_the_shared_write_path_enables_a_port_given_a_device() {
        let _lock = CONFIG_TEST_LOCK.lock().await;
        update_config_values(&[("serial_a_port", ""), ("serial_a_enabled", "false")]);
        assert!(
            !get_config().port(SerialPortId::A).enabled,
            "the fixture did not take, so the assertion below would prove nothing"
        );

        // What the web sends when the operator picks a device and leaves the
        // checkbox unticked: the port key, and `enabled` as an explicit false
        // (an absent checkbox is read as false by the boolean loop).
        update_config_values(&[("serial_a_port", "/dev/ttyUSB0"), ("serial_a_enabled", "false")]);
        assert!(
            get_config().port(SerialPortId::A).enabled,
            "choosing a device left the port switched off"
        );

        // And a later save that does not change the device leaves an operator's
        // deliberate OFF alone.
        update_config_values(&[("serial_a_enabled", "false")]);
        update_config_values(&[("serial_a_port", "/dev/ttyUSB0")]);
        assert!(
            !get_config().port(SerialPortId::A).enabled,
            "an unchanged device re-enabled a port that was switched off on purpose"
        );

        update_config_values(&[("serial_a_port", ""), ("serial_a_enabled", "false")]);
    }

    /// **The desktop applies the rule when the device is CHOSEN, not when the
    /// config is saved.**
    ///
    /// That editor is live: its Enabled checkbox is bound to the in-memory
    /// `cfg`, so applying the rule in `persist_config` -- which works on the
    /// clone it writes -- left the box visibly unticked while the file said
    /// otherwise, and the *next* save then saw an unchanged device, did not
    /// re-apply it, and wrote the stale `false` back over it.  Reported from
    /// the running GUI.  It is applied beside the port selector instead, so the
    /// tick appears the moment the selector closes and `cfg` stays the single
    /// source of truth.
    ///
    /// **And it is deliberately NOT in `persist_config`**: with the rule on the
    /// edit, a save-time copy would re-fire against the stored config and
    /// override an operator who chose a device and then unticked the box before
    /// saving.  The setup wizard sets no serial device, so nothing else needs
    /// it there.
    ///
    /// Scanned from the source because the drawing code has no harness, and a
    /// surface that silently stopped applying the rule is the defect being
    /// fixed.
    #[test]
    fn test_the_desktop_applies_the_rule_where_the_device_is_chosen() {
        let src = include_str!("gui.rs");
        let start = src
            .find("fn draw_serial_primary_row")
            .expect("the row that draws the port selector");
        let end = src[start..]
            .find("\n    fn ")
            .map(|i| i + start + 5)
            .unwrap_or(src.len());
        let body = &src[start..end];
        assert!(
            body.contains("enable_ports_that_gained_a_device"),
            "the desktop no longer enables a port when a device is chosen"
        );
        assert!(
            body.contains("device_before"),
            "the rule needs the device as it was, or it cannot tell a change \
             from a redraw"
        );

        // And NOT at save time, where it would override a deliberate untick.
        let ps = src.find("fn persist_config").expect("the save path");
        let pe = src[ps..].find("\n    fn ").map(|i| i + ps + 5).unwrap_or(src.len());
        assert!(
            !src[ps..pe].contains("enable_ports_that_gained_a_device"),
            "the save path re-applies the rule, which overrides an operator who \
             chose a device and then unticked Enabled before saving"
        );
    }

    /// **Choosing a device turns the port on**, because forgetting the tick is
    /// the commonest way to end up with a serial port that does nothing, and
    /// nothing can report it: a port with a device and `enabled = false` looks
    /// exactly like one switched off on purpose.
    #[test]
    fn test_pointing_a_port_at_a_device_enables_it() {
        let mut old = Config::default();
        old.port_mut(SerialPortId::A).port = String::new();
        old.port_mut(SerialPortId::A).enabled = false;

        // The reported case: a device is chosen, the tick is forgotten.
        let mut new = old.clone();
        new.port_mut(SerialPortId::A).port = "/dev/ttyUSB0".to_string();
        enable_ports_that_gained_a_device(&old, &mut new);
        assert!(new.port(SerialPortId::A).enabled, "the port was left doing nothing");
        // ...and it did not reach across to the other port.
        assert!(!new.port(SerialPortId::B).enabled, "port B was switched on too");

        // **Not on every write.**  The desktop and the wizard write every key
        // on every save, so an unchanged device must not re-enable a port the
        // operator deliberately switched off -- they would never make it stick.
        let mut stored = Config::default();
        stored.port_mut(SerialPortId::A).port = "/dev/ttyUSB0".to_string();
        stored.port_mut(SerialPortId::A).enabled = false;
        let mut resave = stored.clone();
        enable_ports_that_gained_a_device(&stored, &mut resave);
        assert!(
            !resave.port(SerialPortId::A).enabled,
            "a save with no change re-enabled a port that was switched off on purpose"
        );

        // Clearing the device must not enable anything...
        let mut cleared = stored.clone();
        cleared.port_mut(SerialPortId::A).port = String::new();
        enable_ports_that_gained_a_device(&stored, &mut cleared);
        assert!(!cleared.port(SerialPortId::A).enabled);
        // ...nor switch a running port off: turning something off the operator
        // did not ask to turn off is the worse surprise.
        let mut on = stored.clone();
        on.port_mut(SerialPortId::A).enabled = true;
        let mut cleared_on = on.clone();
        cleared_on.port_mut(SerialPortId::A).port = String::new();
        enable_ports_that_gained_a_device(&on, &mut cleared_on);
        assert!(cleared_on.port(SerialPortId::A).enabled, "clearing a device switched the port off");

        // Whitespace is not a device, and is not a change either.
        let mut spaced = old.clone();
        spaced.port_mut(SerialPortId::A).port = "   ".to_string();
        enable_ports_that_gained_a_device(&old, &mut spaced);
        assert!(!spaced.port(SerialPortId::A).enabled, "blank text counted as a device");
    }

    #[test]
    fn test_apply_config_key_serial_fields() {
        let mut cfg = Config::default();

        apply_config_key(&mut cfg, "serial_a_enabled", "true");
        assert!(cfg.serial_a.enabled);

        apply_config_key(&mut cfg, "serial_a_enabled", "false");
        assert!(!cfg.serial_a.enabled);

        apply_config_key(&mut cfg, "serial_a_port", "/dev/ttyS0");
        assert_eq!(cfg.serial_a.port, "/dev/ttyS0");

        apply_config_key(&mut cfg, "serial_a_baud", "115200");
        assert_eq!(cfg.serial_a.baud, 115200);

        apply_config_key(&mut cfg, "serial_a_databits", "7");
        assert_eq!(cfg.serial_a.databits, 7);

        // Invalid databits should be ignored
        apply_config_key(&mut cfg, "serial_a_databits", "9");
        assert_eq!(cfg.serial_a.databits, 7);

        apply_config_key(&mut cfg, "serial_a_parity", "even");
        assert_eq!(cfg.serial_a.parity, "even");

        // Invalid parity should be ignored
        apply_config_key(&mut cfg, "serial_a_parity", "bogus");
        assert_eq!(cfg.serial_a.parity, "even");

        apply_config_key(&mut cfg, "serial_a_stopbits", "2");
        assert_eq!(cfg.serial_a.stopbits, 2);

        // Invalid stopbits should be ignored
        apply_config_key(&mut cfg, "serial_a_stopbits", "3");
        assert_eq!(cfg.serial_a.stopbits, 2);

        apply_config_key(&mut cfg, "serial_a_flowcontrol", "hardware");
        assert_eq!(cfg.serial_a.flowcontrol, "hardware");

        // Invalid flow should be ignored
        apply_config_key(&mut cfg, "serial_a_flowcontrol", "bogus");
        assert_eq!(cfg.serial_a.flowcontrol, "hardware");

        // mode accepts "modem" / "console" / "kermit" (case-insensitive),
        // anything else is ignored.
        apply_config_key(&mut cfg, "serial_a_mode", "console");
        assert_eq!(cfg.serial_a.mode, "console");
        apply_config_key(&mut cfg, "serial_a_mode", "MODEM");
        assert_eq!(cfg.serial_a.mode, "modem");
        apply_config_key(&mut cfg, "serial_a_mode", "Kermit");
        assert_eq!(cfg.serial_a.mode, "kermit");
        apply_config_key(&mut cfg, "serial_a_mode", "bogus");
        assert_eq!(cfg.serial_a.mode, "kermit");
        // Restore console for the subsequent dual-port assertions below.
        apply_config_key(&mut cfg, "serial_a_mode", "console");
        assert_eq!(cfg.serial_a.mode, "console");
        // Whitespace around the value is trimmed before validation.
        apply_config_key(&mut cfg, "serial_a_mode", "  Console  ");
        assert_eq!(cfg.serial_a.mode, "console");
        // Empty value rejected — keep the existing setting.
        apply_config_key(&mut cfg, "serial_a_mode", "");
        assert_eq!(cfg.serial_a.mode, "console");

        // The same dispatch routes serial_b_* keys to Port B without
        // touching Port A.  This is the entire dual-port plumbing in one
        // assertion: prefix selects the slice.
        apply_config_key(&mut cfg, "serial_b_baud", "57600");
        assert_eq!(cfg.serial_b.baud, 57600);
        // Port A's previously-set values must be untouched by Port B writes.
        assert_eq!(cfg.serial_a.baud, 115200);
        assert_eq!(cfg.serial_a.mode, "console");
    }

    /// Out-of-range numeric serial values on the apply path are rejected (the
    /// prior value is kept), mirroring the file reader's clamping. Covers the
    /// numeric fields the dispatch test above doesn't: baud (<300), x_code
    /// (>4), dtr_mode (>3), flow_mode (>4), dcd_mode (>1), plus non-numeric.
    #[test]
    fn test_apply_serial_numeric_out_of_range_rejected() {
        let mut cfg = Config::default();

        // baud: below 300, or non-numeric, is rejected.
        apply_config_key(&mut cfg, "serial_a_baud", "57600");
        assert_eq!(cfg.serial_a.baud, 57600);
        apply_config_key(&mut cfg, "serial_a_baud", "100");
        assert_eq!(cfg.serial_a.baud, 57600, "baud < 300 must be rejected");
        apply_config_key(&mut cfg, "serial_a_baud", "fast");
        assert_eq!(cfg.serial_a.baud, 57600, "non-numeric baud must be rejected");

        // x_code: valid 0..=4.
        apply_config_key(&mut cfg, "serial_a_x_code", "4");
        assert_eq!(cfg.serial_a.x_code, 4);
        apply_config_key(&mut cfg, "serial_a_x_code", "5");
        assert_eq!(cfg.serial_a.x_code, 4, "x_code > 4 must be rejected");

        // dtr_mode: valid 0..=3.
        apply_config_key(&mut cfg, "serial_a_dtr_mode", "3");
        assert_eq!(cfg.serial_a.dtr_mode, 3);
        apply_config_key(&mut cfg, "serial_a_dtr_mode", "4");
        assert_eq!(cfg.serial_a.dtr_mode, 3, "dtr_mode > 3 must be rejected");

        // flow_mode: valid 0..=4.
        apply_config_key(&mut cfg, "serial_a_flow_mode", "4");
        assert_eq!(cfg.serial_a.flow_mode, 4);
        apply_config_key(&mut cfg, "serial_a_flow_mode", "5");
        assert_eq!(cfg.serial_a.flow_mode, 4, "flow_mode > 4 must be rejected");

        // dcd_mode: valid 0..=1.
        apply_config_key(&mut cfg, "serial_a_dcd_mode", "1");
        assert_eq!(cfg.serial_a.dcd_mode, 1);
        apply_config_key(&mut cfg, "serial_a_dcd_mode", "2");
        assert_eq!(cfg.serial_a.dcd_mode, 1, "dcd_mode > 1 must be rejected");
    }

    /// parity/flowcontrol are normalized (trim + lowercase) on the apply
    /// path, consistent with `mode`, while genuinely invalid values are
    /// still rejected.
    #[test]
    fn test_apply_serial_parity_flowcontrol_normalized() {
        let mut cfg = Config::default();
        apply_config_key(&mut cfg, "serial_a_parity", "  Even ");
        assert_eq!(cfg.serial_a.parity, "even");
        apply_config_key(&mut cfg, "serial_a_flowcontrol", "HARDWARE");
        assert_eq!(cfg.serial_a.flowcontrol, "hardware");
        // Invalid value is still rejected (prior value kept).
        apply_config_key(&mut cfg, "serial_a_parity", "bogus");
        assert_eq!(cfg.serial_a.parity, "even");
    }

    /// The file reader normalizes parity/flowcontrol case the same way,
    /// so a hand-edited `serial_a_parity = Even` is honored rather than
    /// silently reverting to the default.
    #[test]
    fn test_read_serial_parity_flowcontrol_normalized() {
        let dir = std::env::temp_dir().join("egw_test_parity_norm");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("test.conf");
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(f, "serial_a_parity = Even").unwrap();
        writeln!(f, "serial_a_flowcontrol = Hardware").unwrap();
        drop(f);

        let cfg = read_config_file(path.to_str().unwrap());
        assert_eq!(cfg.serial_a.parity, "even");
        assert_eq!(cfg.serial_a.flowcontrol, "hardware");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// **One Hayes setting, one label, on every surface that shows it.**
    ///
    /// `ATE`, `ATV` and `ATQ` are edited in four places — the serial ports'
    /// advanced panel and the CP/M virtual modem's profile, each on the
    /// desktop, the web UI and (since the modem screen was added) telnet. The
    /// AT letter is what an operator matches against the manual and against
    /// what the guest actually typed, so it belongs in the label.
    ///
    /// It drifted in the place hardest to notice: *within one window*. The
    /// desktop said `Echo (E1)` for a serial port and a bare `Echo` for the
    /// CP/M modem eight hundred lines away, with a comment over the second
    /// claiming it exists "for the same reason the ports' is". That is the
    /// third time in this series that a comment argued for a parity the code
    /// did not have — the web block's "the same fields the serial ports expose"
    /// and `run_master_relay_dial`'s note about CONNECT were the others — so it
    /// is worth a test rather than another careful sentence.
    ///
    /// Scoped to the three labels that carry an AT letter and no width
    /// pressure. The longer fields are deliberately *not* pinned: telnet has 40
    /// columns and says `Result (X)`, the web has a form row and says
    /// `Result-code level (X)`, and forcing those to one spelling would break
    /// the narrow surface to tidy the wide one.
    #[test]
    fn test_the_hayes_toggles_are_labelled_the_same_on_every_surface() {
        let surfaces = [
            ("desktop", include_str!("gui.rs")),
            ("web", include_str!("webserver.rs")),
            ("telnet", include_str!("telnet/config_ui.rs")),
        ];
        for (name, src) in surfaces {
            for label in ["Echo (E1)", "Verbose (V1)", "Quiet (Q1)"] {
                assert!(
                    src.contains(label),
                    "{name} does not label the toggle {label:?} the way the others do"
                );
            }
        }

        // The desktop is the one that drifted, and it drifted by having *two*
        // spellings at once — so a whole-file `contains` would have passed on
        // the serial block alone. Require the CP/M checkboxes themselves to
        // carry the letter.
        let gui = include_str!("gui.rs");
        for (field, label) in [
            ("cpm_emu_modem.echo", "Echo (E1)"),
            ("cpm_emu_modem.verbose", "Verbose (V1)"),
            ("cpm_emu_modem.quiet", "Quiet (Q1)"),
        ] {
            let at = gui
                .find(&format!("cfg.{field},"))
                .unwrap_or_else(|| panic!("the {field} checkbox is gone"));
            let line_end = gui[at..].find('\n').map(|n| at + n).unwrap_or(gui.len());
            assert!(
                gui[at..line_end].contains(label),
                "the CP/M {field} checkbox must be labelled {label:?}, like the serial one"
            );
        }
    }
    /// **The manual is guarded; the reference pages beside it were not.**
    ///
    /// `test_the_manual_sample_config_matches_the_real_defaults` reads
    /// `usermanual.html`, and eight pages under `web/` carry Key/Default
    /// tables of their own describing the same settings.  Nothing read them,
    /// and `web/cpmreference.html` had `cpm_boot_machine` defaulting to
    /// `altair_2sio` -- the value it fell back to *before* `auto` existed.  The
    /// same page's machine table two sections down already said `auto` was
    /// "The default", so the page disagreed with itself as well as with the
    /// code, and the manual had been right the whole time.  Same direction as
    /// every other instance of this: the half a human maintains is the half
    /// that rots.
    ///
    /// The comparison is deliberately tolerant about *presentation* and strict
    /// about *value*: a reference page writes `300 s` where the config writer
    /// writes `300`, and `(empty)` for an empty string.  Anything past that has
    /// to match.
    #[test]
    fn test_the_reference_pages_state_the_real_defaults() {
        let dir = std::env::temp_dir().join(format!("egw_web_cfg_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("defaults.conf");
        write_config_file(path.to_str().unwrap(), &Config::default()).unwrap();
        let written = std::fs::read_to_string(&path).unwrap();
        let mut real: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
        for line in written.lines() {
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                real.insert(k.trim(), v.trim());
            }
        }
        assert!(real.len() > 50, "the writer emitted only {} keys", real.len());

        // How a reference page is allowed to dress a value up.
        fn normalise(v: &str) -> String {
            let v = v
                .replace("&mdash;", "-")
                .replace("&nbsp;", " ")
                .replace("&quot;", "\"")
                .replace("&amp;", "&");
            let v = v.trim().trim_matches('"').trim();
            let lower = v.to_ascii_lowercase();
            if lower == "(empty)" || lower == "empty" || lower == "(none)" || lower == "-" {
                return String::new();
            }
            for unit in [" seconds", " secs", " s", " hours", " bytes"] {
                if let Some(stripped) = lower.strip_suffix(unit) {
                    return stripped.trim().to_string();
                }
            }
            lower
        }

        let pages: [(&str, &str); 10] = [
            ("web/addonreference.html", include_str!("../web/addonreference.html")),
            ("web/cpmreference.html", include_str!("../web/cpmreference.html")),
            ("web/ftpreference.html", include_str!("../web/ftpreference.html")),
            ("web/kermit.html", include_str!("../web/kermit.html")),
            ("web/kermitreference.html", include_str!("../web/kermitreference.html")),
            ("web/punterreference.html", include_str!("../web/punterreference.html")),
            ("web/sshreference.html", include_str!("../web/sshreference.html")),
            ("web/xmodemreference.html", include_str!("../web/xmodemreference.html")),
            ("web/ymodemreference.html", include_str!("../web/ymodemreference.html")),
            ("web/zmodemreference.html", include_str!("../web/zmodemreference.html")),
        ];

        let strip = |cell: &str| -> String {
            let mut out = String::new();
            let mut in_tag = false;
            for c in cell.chars() {
                match c {
                    '<' => in_tag = true,
                    '>' => in_tag = false,
                    _ if !in_tag => out.push(c),
                    _ => {}
                }
            }
            out.trim().to_string()
        };

        let mut checked = 0usize;
        let mut wrong = Vec::new();
        for (name, page) in pages {
            let page = page.replace("\r\n", "\n");
            // `<table` not `<table>`: these tags carry attributes, and matching
            // the closing bracket found no tables at all -- a scan that checks
            // nothing reports no problems.
            for table in page.split("<table").skip(1) {
                let table = table.split_once("</table>").map_or(table, |(t, _)| t);
                let headers: Vec<String> = table
                    .split("<th>")
                    .skip(1)
                    .map(|c| strip(c.split_once("</th>").map_or(c, |(t, _)| t)))
                    .collect();
                if headers.first().map(String::as_str) != Some("Key") {
                    continue;
                }
                let Some(default_col) =
                    headers.iter().position(|h| h.to_ascii_lowercase().ends_with("default"))
                else {
                    continue;
                };
                for row in table.split("<tr>").skip(1) {
                    let row = row.split_once("</tr>").map_or(row, |(r, _)| r);
                    let cells: Vec<&str> = row
                        .split("<td>")
                        .skip(1)
                        .map(|c| c.split_once("</td>").map_or(c, |(t, _)| t))
                        .collect();
                    if cells.len() <= default_col {
                        continue;
                    }
                    let key = strip(cells[0]);
                    let Some(&actual) = real.get(key.as_str()) else { continue };
                    checked += 1;
                    let stated = strip(cells[default_col]);
                    if normalise(&stated) != normalise(actual) {
                        wrong.push(format!(
                            "{name}: {key} is documented as {stated:?}, a default config says {actual:?}"
                        ));
                    }
                }
            }
        }

        // Positive control.  The first version of this scan split on `<table>`
        // and matched zero rows, which is indistinguishable from a clean sweep.
        assert!(
            checked >= 40,
            "only matched {checked} key/default rows across the reference pages -- \
             the scan has stopped finding them, and a scan that reads nothing \
             agrees with everything"
        );
        assert!(wrong.is_empty(), "reference pages disagree with the code:\n  {}", wrong.join("\n  "));
    }


    /// **The manual's sample configuration must be a real default config.**
    ///
    /// The manual prints a `# Ethernet Gateway Configuration` block as "what
    /// you get on first launch", and it is hand-maintained, so it drifts every
    /// time a default moves. It has now done so twice. The 0.9.4 data-directory
    /// move left `transfer_dir = transfer` and `log_file = ethernetgateway.log`
    /// in it -- both a directory level short, in the very section whose prose
    /// explains that everything moved -- and `weather_zip` was still there, the
    /// legacy spelling of `weather_location`, still accepted by the parser but
    /// no longer what anybody should be taught to write. A sweep at the time
    /// caught the same class of error in the manual's `<tr>` rows and missed
    /// these, because this block is a `<pre><code>`: the scan looked at tables.
    ///
    /// So the scan is the file, not the markup. Every `key = value` line in the
    /// manual is compared against a config file this code really wrote from
    /// [`Config::default`] -- the same bytes an operator's first launch
    /// produces. A default that changes without the manual following it fails
    /// here.
    ///
    /// **Which manual** changed in 0.9.5. This read `web/index.html` while that
    /// page was the manual as a web page; it is a landing page now, and the
    /// manual users are sent to is `usermanual.pdf`, built from
    /// `usermanual.html`. Pointing the scan at the file people actually read
    /// found the thing that motivates the second half of this test: that file's
    /// `<pre><code>` sample is a four-line illustration, and everything it
    /// really states about defaults is in its **key/type/default tables** --
    /// about a hundred and eighty rows that no test had ever looked at. The
    /// block scan alone would have passed here while saying almost nothing.
    ///
    /// The tables are found by **their own header row, not by a line range**: a
    /// table is scanned when its first column is headed `Key` and one of its
    /// columns is headed `Default`, and the default is read from whichever
    /// column that is -- the manual uses `Key | Type | Default | Description`,
    /// `Key | Type | Default | Range / validation | Description` and
    /// `Key | Default | Meaning`. A line range would have rotted at the next
    /// edit, and matching every `<code>`-keyed row would have been worse: the
    /// header this rule reads is the one that says
    /// **`Per-port key (suffix)`**, whose rows are `enabled`, `baud`, `echo`
    /// and `verbose` -- suffixes of `serial_a_*` / `serial_b_*`, not keys. A
    /// first attempt at this test matched them and reported eighteen defects
    /// that were all its own; the one that looked most real, `verbose` stated
    /// as `true` against a written `false`, is the modem's saved `ATV` state
    /// and has nothing to do with the top-level verbose-logging key of the
    /// same name. Two tables can key on the same word and mean different
    /// things, so the header is what settles which table is being read.
    ///
    /// Deliberately one-directional: the manual is an *excerpt* and is allowed
    /// to omit keys. What it may not do is state one and be wrong. Compare with
    /// `telnet::tests::test_manual_describes_weather_as_worldwide`, which pins
    /// one prose claim; this pins every value.
    /// **A link the README calls the manual goes to the manual.**
    ///
    /// `web/index.html` was the manual as a web page until 0.9.5, when it
    /// became a *landing page* -- screenshots, what the project is, the
    /// download links, and the reference pages at the bottom -- and the manual
    /// became `usermanual.pdf`, which is what the landing page itself links
    /// to.  Five README links kept the old target and the old label, so
    /// "User Manual" and "see the manual for wiring" dropped the reader on a
    /// page of download buttons; three of them carried a `#ch2-source` /
    /// `#ch2-systemd` / `#ch3` fragment that exists only in `usermanual.html`,
    /// which that site does not serve at all, so the fragment was silently
    /// ignored and the reader landed at the top.
    ///
    /// One link to `index.html` is correct and stays: the sentence that says
    /// everything else lives *at the site*.  So the rule is about the label,
    /// not the count -- a link is checked when it calls itself the manual.
    #[test]
    fn test_every_readme_link_to_the_manual_goes_to_the_manual() {
        let readme = include_str!("../README.md");
        let mut checked = 0usize;
        let mut links = 0usize;
        let mut wrong: Vec<String> = Vec::new();
        let mut rest = readme;
        while let Some(open) = rest.find('[') {
            rest = &rest[open + 1..];
            let Some(close) = rest.find(']') else { break };
            let text = &rest[..close];
            let after = &rest[close + 1..];
            if !after.starts_with('(') {
                continue;
            }
            let Some(paren) = after.find(')') else { continue };
            let target = &after[1..paren];
            links += 1;
            if text.to_ascii_lowercase().contains("manual") {
                checked += 1;
                if !target.contains("usermanual") {
                    wrong.push(format!("[{text}]({target})"));
                }
            }
        }
        // **The control is on the parser, not on the filtered result.**  A
        // floor on the number of *matching* links cannot tell a working scan
        // from one that parses half the file: the same weakness the port
        // settings alignment guard carried, where a pair count could be
        // cleared by one row while three went unmeasured.  So the link parser
        // is checked against the whole README, and the label filter against
        // what it is for.
        assert!(
            links >= 20,
            "the README link parser found only {links} links in the whole file \
             -- the parser is broken, so the rule below checked nothing",
        );
        assert!(
            checked >= 4,
            "the README link scan found only {checked} links labelled \"manual\"",
        );
        assert!(
            wrong.is_empty(),
            "these README links call themselves the manual and do not go to it \
             (index.html is the landing page, and its #ch anchors do not exist \
             there):\n  {}",
            wrong.join("\n  "),
        );
    }

    /// **The manual's lists and tables close with the tag they opened with.**
    ///
    /// The manual is a shipped artefact -- `usermanual.pdf` is regenerated from
    /// this file with WeasyPrint and is what users are sent to -- so its markup
    /// is not a browser's problem to shrug off.  An `<ol>` closed by `</ul>`
    /// with a stray `</ol>` after the next paragraph shipped in 5.5.1 of this
    /// very cycle: a browser recovers and renders the paragraph *inside* the
    /// numbered list, and a print renderer is under no obligation to agree with
    /// it.  Nothing here reads markup -- the existing manual guards read
    /// `key = value` text and prose -- so the structure was covered nowhere.
    ///
    /// Scoped to the containers where a mismatch actually moves content:
    /// lists and tables.  Inline tags are not worth the false positives, and
    /// the void elements this manual uses (`<br>`, `<hr>`, `<img>`) are not in
    /// the set.
    #[test]
    fn test_the_manuals_lists_and_tables_are_well_formed() {
        let manual = include_str!("../usermanual.html");
        let mut stack: Vec<(&str, usize)> = Vec::new();
        let mut problems: Vec<String> = Vec::new();
        let mut seen = 0usize;
        let mut rest = manual;
        let mut consumed = 0usize;
        while let Some(at) = rest.find('<') {
            consumed += at;
            rest = &rest[at..];
            let Some(end) = rest.find('>') else { break };
            let tag = &rest[..=end];
            let closing = tag.starts_with("</");
            let name: String = tag
                .trim_start_matches("</")
                .trim_start_matches('<')
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
                .to_ascii_lowercase();
            if ["ol", "ul", "table", "tr", "td", "th"].contains(&name.as_str()) {
                seen += 1;
                let line = manual[..consumed].matches('\n').count() + 1;
                if closing {
                    match stack.pop() {
                        None => problems.push(format!("line {line}: {tag} closes nothing")),
                        Some((open, open_line)) if open != name => problems.push(format!(
                            "line {line}: {tag} closes <{open}> opened at line {open_line}"
                        )),
                        Some(_) => {}
                    }
                } else if !tag.ends_with("/>") {
                    // Leak the name for the stack; the manual is a `'static`
                    // string, so this is the same lifetime it already has.
                    let name: &'static str = Box::leak(name.into_boxed_str());
                    stack.push((name, line));
                }
            }
            consumed += end + 1;
            rest = &rest[end + 1..];
        }
        for (open, line) in &stack {
            problems.push(format!("<{open}> opened at line {line} is never closed"));
        }
        // Positive control: a scan that matched no tags would report nothing
        // wrong with a manual full of tables.
        assert!(
            seen > 100,
            "the markup scan found only {seen} list/table tags in the manual -- \
             the scan is broken, not the manual",
        );
        assert!(
            problems.is_empty(),
            "usermanual.html has mismatched list/table markup:\n  {}",
            problems.join("\n  "),
        );
    }

    #[test]
    fn test_the_manual_sample_config_matches_the_real_defaults() {
        let dir = std::env::temp_dir().join(format!("egw_manual_cfg_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("defaults.conf");
        write_config_file(path.to_str().unwrap(), &Config::default()).unwrap();
        let written = std::fs::read_to_string(&path).unwrap();

        // What the gateway really writes, key -> value.
        let mut real: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
        for line in written.lines() {
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                real.insert(k.trim(), v.trim());
            }
        }
        assert!(real.len() > 50, "the writer emitted only {} keys", real.len());

        let manual = include_str!("../usermanual.html").replace("\r\n", "\n");
        // The sample block, not the whole page: prose elsewhere legitimately
        // mentions a key beside a value that is an example rather than the
        // default ("set web_port = 9000", say).
        let block = manual
            .split_once("# Ethernet Gateway Configuration")
            .expect("the manual must still carry a sample configuration block")
            .1
            .split_once("</code></pre>")
            .expect("the sample block must be closed")
            .0;

        let mut checked = 0usize;
        let mut wrong = Vec::new();
        for line in block.lines() {
            // Strip the manual's trailing `#` annotations and any stray markup.
            let text = line.split('<').next().unwrap_or("").trim();
            let text = text.split('#').next().unwrap_or("").trim();
            let Some((k, v)) = text.split_once('=') else { continue };
            let (k, v) = (k.trim(), v.trim());
            if !k.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
                continue;
            }
            let Some(&actual) = real.get(k) else {
                // A key the writer does not emit is a key the manual invented
                // or one that has been removed -- `weather_zip` was exactly
                // this, and the parser still accepting it is what hid it.
                wrong.push(format!("{k}: the manual documents it, the gateway writes no such key"));
                continue;
            };
            checked += 1;
            if actual != v {
                wrong.push(format!("{k}: manual says {v:?}, a default config says {actual:?}"));
            }
        }

        assert!(
            checked >= 4,
            "only matched {checked} keys in the sample block -- the scan has stopped finding it"
        );

        // ---- and the key/default tables, which are where this manual really
        // states its defaults.  Header-driven: see the note above.
        let mut table_checked = 0usize;
        // **`<table` and not `<table>`, because these tags carry attributes.**
        // The sibling scan above already learned this and says so; this one
        // did not, and went blind the moment the config-key tables were given
        // a `class` for the PDF's column widths -- 216 rows dropped to 71 and
        // the count guard below is what said so.  A literal that includes the
        // closing bracket is a scan that breaks on the next attribute anybody
        // adds.
        for table in manual.split("<table").skip(1) {
            let table = table.split_once("</table>").map_or(table, |(t, _)| t);
            let headers: Vec<&str> = table
                .split("<th>")
                .skip(1)
                .map(|c| c.split_once("</th>").map_or(c, |(t, _)| t).trim())
                .collect();
            // `Key`, exactly -- `Per-port key (suffix)` lists suffixes of
            // `serial_a_*`/`serial_b_*` and states defaults for a different
            // thing under the same words.
            if headers.first() != Some(&"Key") {
                continue;
            }
            let Some(default_col) = headers.iter().position(|h| *h == "Default") else {
                continue;
            };

            for row in table.split("<tr>").skip(1) {
                let row = row.split_once("</tr>").map_or(row, |(r, _)| r);
                let cells: Vec<&str> = row
                    .split("<td>")
                    .skip(1)
                    .map(|c| c.split_once("</td>").map_or(c, |(t, _)| t).trim())
                    .collect();
                if cells.len() <= default_col {
                    continue;
                }
                // One key per row.  A row naming two at once (`username`,
                // `password`) states two defaults in one cell; the block scan
                // above covers those.
                let Some(key) = cells[0].strip_prefix("<code>").and_then(|k| k.strip_suffix("</code>"))
                else {
                    continue;
                };
                if key.is_empty()
                    || !key.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
                {
                    continue;
                }
                let Some(&actual) = real.get(key) else {
                    wrong.push(format!(
                        "{key}: the manual's key table documents it, the gateway writes no such key"
                    ));
                    continue;
                };
                // Only a bare `<code>value</code>` is a claim about the bytes
                // written.  `<em>(empty)</em>`, `see ch. 9` and `45 s` are
                // markers and prose -- true of the setting, not of the file.
                let Some(stated) =
                    cells[default_col].strip_prefix("<code>").and_then(|v| v.strip_suffix("</code>"))
                else {
                    continue;
                };
                if stated.contains('<') {
                    continue;
                }
                let stated = stated.replace("&quot;", "\"").replace("&amp;", "&");
                table_checked += 1;
                if actual != stated {
                    wrong.push(format!(
                        "{key}: the manual's key table says {stated:?}, a default config says {actual:?}"
                    ));
                }
            }
        }
        assert!(
            table_checked >= 100,
            "only matched {table_checked} table rows -- the scan has stopped finding the key tables"
        );

        assert!(
            wrong.is_empty(),
            "the manual disagrees with the real defaults ({checked} sample lines, \
             {table_checked} table rows checked):\n  {}",
            wrong.join("\n  ")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }


    /// The landing page names *this* version, and sends people to the same
    /// manual the other two surfaces do.
    ///
    /// `web/index.html` stopped being the manual in 0.9.5 and became the page a
    /// first visitor lands on. That cost it the only cover it had: no test
    /// includes it any more. It also gained something that rots -- **four
    /// download links that name the tag twice over**
    /// (`releases/download/vX.Y.Z/ethernetgateway-vX.Y.Z-<target>.<ext>`), which
    /// 404 until the tag exists and go on 404ing for ever if the version is
    /// bumped and they are not. `versionchange.txt` says to bump them; this is
    /// the part that notices when nobody did.
    ///
    /// The two AppImage links are asserted to be **latest/download** rather than
    /// version-pinned, which is not a style rule: those two assets are the only
    /// ones whose filename carries no version, so they are the only ones that
    /// can be linked that way. Pinning them would be a bump nobody needs, and
    /// un-pinning any of the other four would be a link that never resolves.
    ///
    /// The manual URL is pinned against [`crate::webserver::MANUAL_URL`], whose
    /// own comment says why one constant rather than two literals: the web UI
    /// and the desktop button already share it, and this page is the third
    /// surface making the same promise.
    #[test]
    fn test_the_landing_page_names_this_version_and_the_same_manual() {
        let page = include_str!("../web/index.html").replace("\r\n", "\n");
        let version = env!("CARGO_PKG_VERSION");

        for expected in [
            format!("<div class=\"hdr-version\">v{version}</div>"),
            format!("Ethernet Gateway v{version} &mdash;"),
            format!("Version {version} &mdash;"),
        ] {
            assert!(page.contains(&expected), "the landing page is missing {expected:?}");
        }

        // The archives, whose filenames carry the version.
        for (target, ext) in [
            ("x86_64-unknown-linux-gnu", "tar.gz"),
            ("aarch64-unknown-linux-gnu", "tar.gz"),
            ("aarch64-apple-darwin", "tar.gz"),
            ("x86_64-pc-windows-msvc", "zip"),
        ] {
            let url = format!(
                "https://github.com/rickybryce/ethernetgateway/releases/download/\
                 v{version}/ethernetgateway-v{version}-{target}.{ext}"
            );
            assert!(page.contains(&url), "the landing page does not offer {url}");
        }

        // The AppImages, whose filenames do not -- so they are linked at the
        // release that is current, and never need bumping.
        for arch in ["x86_64", "aarch64"] {
            let url = format!(
                "https://github.com/rickybryce/ethernetgateway/releases/latest/\
                 download/Ethernet_Gateway-{arch}.AppImage"
            );
            assert!(page.contains(&url), "the landing page does not offer {url}");
        }

        // The manual, at the one URL the other two surfaces already use.
        assert!(
            page.contains(crate::webserver::MANUAL_URL),
            "the landing page's manual link disagrees with webserver::MANUAL_URL ({})",
            crate::webserver::MANUAL_URL
        );

        // And no other version anywhere on the page: a half-done bump leaves
        // one `v0.9.4` behind in a place nobody looked, which is the failure
        // this catches that the checks above cannot.  Unlike the manual, this
        // page carries no historical references -- "removed in v0.6.0" belongs
        // in a manual, not on a front door -- so any version but ours is a
        // miss, and the message names the string it found.
        let mut stale = Vec::new();
        let bytes: Vec<char> = page.chars().collect();
        for (i, w) in bytes.windows(2).enumerate() {
            if w[0] != 'v' || !w[1].is_ascii_digit() {
                continue;
            }
            // `v` must start a word -- `Ethernet_Gateway-x86_64` has none, but
            // a stray `rev1.2.3` would.
            if i > 0 && (bytes[i - 1].is_alphanumeric() || bytes[i - 1] == '.') {
                continue;
            }
            // **Match the whole version, pre-release included.**  This used
            // to collect only digits and dots, so `v1.0.0-RC1` yielded
            // `1.0.0` and the page was reported stale against its own correct
            // string -- the first pre-release this project cut, and the guard
            // had never seen one.  Compare the text against the real version
            // first, and only fall back to the digits-and-dots reading to
            // NAME what is stale.
            let rest: String = bytes[i + 1..].iter().collect();
            if let Some(after) = rest.strip_prefix(version) {
                // `v1.0.0-RC1` must not satisfy a build of `1.0.0-RC10`, so
                // the match has to end at a boundary.
                if !after.chars().next().is_some_and(|c| c.is_alphanumeric()) {
                    continue;
                }
            }
            let found: String = bytes[i + 1..]
                .iter()
                .take_while(|c| c.is_ascii_digit() || **c == '.')
                .collect();
            if found.matches('.').count() == 2 && found != version {
                stale.push(format!("v{found}"));
            }
        }
        stale.sort();
        stale.dedup();
        assert!(
            stale.is_empty(),
            "the landing page still names {stale:?} -- this build is v{version}"
        );
    }

    /// The signature file the release workflow *writes* is the one it
    /// *publishes*, and the one the docs tell people to look for.
    ///
    /// **The failure this exists for is silent.** `action-gh-release` runs with
    /// `fail_on_unmatched_files: false`, so if the `files:` glob stops matching
    /// what `cosign sign-blob` produced, the release publishes with **no
    /// signatures at all** and every job stays green -- there is no red build,
    /// no missing-file error, just a release nobody can verify. Nothing else
    /// can catch that: release.yml is run by nothing but a tag push, so it has
    /// no CI cover of its own (`versionchange.txt` says so at length), and the
    /// asset count is checked by a human after the fact.
    ///
    /// It is a live hazard rather than a hypothetical: the artifact set has
    /// already moved once, from the `.sig` + `.pem` pair to a single
    /// `.sigstore.json` bundle, and that move touched the sign step, the upload
    /// list and three separate documents. The next move will be under the same
    /// pressure -- cosign is deprecating the flags either way -- and it will
    /// arrive as an automated pin bump rather than as a decision.
    ///
    /// So the extension is **read out of the cosign command** rather than
    /// written here: pinning a literal to a copy of itself is the opposite of a
    /// guarantee, and the point is to hold four places to one source.
    #[test]
    fn test_the_signature_the_release_signs_is_the_one_it_publishes() {
        let workflow = include_str!("../.github/workflows/release.yml")
            .replace("\r\n", "\n");

        // What `cosign sign-blob --bundle "${f}.EXT"` actually writes.  Taken
        // from the command line, not from the comment above it -- a comment
        // claiming what the code does is this project's most repeated defect.
        let cmd = workflow
            .lines()
            .find(|l| l.contains("cosign sign-blob"))
            .expect("release.yml no longer runs `cosign sign-blob`");
        let arg = cmd
            .split("--bundle")
            .nth(1)
            .expect("the cosign command does not pass --bundle")
            .trim();
        let inner = arg
            .trim_start_matches('"')
            .strip_prefix("${f}")
            .expect("--bundle no longer names the artifact as ${f}.<ext>");
        let ext: String = inner
            .chars()
            .take_while(|c| *c == '.' || c.is_ascii_alphanumeric())
            .collect();
        assert!(
            ext.starts_with('.') && ext.len() > 1,
            "could not read a signature extension out of {cmd:?}"
        );

        // 1. The upload list publishes it.  This is the silent one.
        // **Whole lines, never `contains`.**  `dist/*.sigstore.json` has
        // `dist/*.sig` inside it, so a substring test would report the retired
        // glob as still present and pass the new one for the wrong reason --
        // measured, this test failed exactly that way when first run.
        let globs: Vec<&str> = workflow
            .split("files: |")
            .nth(1)
            .expect("the release step no longer lists files")
            .split("fail_on_unmatched_files")
            .next()
            .unwrap()
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        assert!(
            globs.contains(&format!("dist/*{ext}").as_str()),
            "the release signs into `*{ext}` but the upload list is {globs:?} -- \
             with fail_on_unmatched_files: false that publishes NO signatures \
             and stays green"
        );

        // 2. No glob for an artifact the signing step has stopped producing:
        //    a leftover is not fatal, but it is a claim the release no longer
        //    keeps, and it is how the list drifts out of agreement in the first
        //    place.
        for retired in [".sig", ".pem"] {
            if ext == retired {
                continue;
            }
            assert!(
                !globs.contains(&format!("dist/*{retired}").as_str()),
                "the upload list still publishes `*{retired}`, which nothing signs any more"
            );
        }

        // 3. Every document that tells a user which file to verify against
        //    names the same one.  These are hand-written prose beside a
        //    code-rendered fact, which is the half that rots.
        for (name, text) in [
            ("web/index.html", include_str!("../web/index.html")),
            ("README.md", include_str!("../README.md")),
            ("OPENSSF-BADGE.md", include_str!("../OPENSSF-BADGE.md")),
        ] {
            assert!(
                text.contains(&ext),
                "{name} tells people to verify a download but never names `{ext}`, \
                 which is what the release actually signs"
            );
        }
    }


    /// A `{:?}` of a `Config` cannot print a secret.
    ///
    /// `Config` derived `Debug` while holding `password`, `groq_api_key` and
    /// `slave_master_password`, so one careless format anywhere in the program
    /// would have put them in a log that is written to disk and served at
    /// `/logs`.  Nothing did -- but this project has already shipped that class
    /// of defect once, when the `gateway_debug` byte trace logged the telnet
    /// login, a remote SSH password and the Groq key a byte at a time.  A
    /// redacting `Debug` makes it a guarantee instead of a habit.
    #[test]
    fn test_debugging_a_config_cannot_leak_a_credential() {
        let cfg = Config {
            username: "operator".into(),
            password: "correct-horse-battery-staple".into(),
            groq_api_key: "gsk_SECRETKEYVALUE".into(),
            slave_master_password: "master-secret".into(),
            ..Config::default()
        };
        let shown = format!("{:?}", cfg);

        for secret in [
            "correct-horse-battery-staple",
            "gsk_SECRETKEYVALUE",
            "master-secret",
        ] {
            assert!(
                !shown.contains(secret),
                "Debug output leaked {:?}:\n{}",
                secret,
                shown
            );
        }

        // Three positive controls, because asserting only that something is
        // ABSENT passes just as well when nothing was printed at all -- the
        // same trap as the `gateway_debug` mute test.
        //
        // (1) A configured secret is distinguishable from an unset one.
        assert!(shown.contains("<set>"), "a configured secret must read as set: {}", shown);
        let blank = format!("{:?}", Config::default());
        assert!(
            blank.contains("<empty>"),
            "an unset secret must be distinguishable from a set one: {}",
            blank
        );
        // (2) The ordinary fields are still there, so `assert_eq!` on two
        // whole configs can still name the field that differs.
        assert!(shown.contains("telnet_port: 2323"), "ordinary fields must print: {}", shown);
        assert!(
            shown.contains("relay_transport"),
            "the last field must print, not be cut off: {}",
            shown
        );
        // (3) `username` is printed ON PURPOSE -- it answers "which account?",
        // it is already logged on every authentication attempt, and pinning it
        // here means removing it is a decision rather than an accident.
        assert!(shown.contains("operator"), "username is printed deliberately: {}", shown);
    }

    /// The hand-written `Debug` prints every field of `Config`.
    ///
    /// A hand-written impl beside a 100-field struct drifts, and both
    /// directions are defects: a field left out is a diagnostic that silently
    /// stopped working (and `assert_eq!` on two configs would stop naming the
    /// difference), and a **new secret** left out is a credential printed
    /// raw -- exactly what the impl exists to prevent.  So the two lists are
    /// read out of this file and held equal, and a secret must be named in
    /// `REDACTED` here as well as passed through `redact` there.
    ///
    /// Reading the source is the only way to ask this: `Debug` output alone
    /// cannot tell a field that was omitted from one whose value happens to
    /// match a neighbour's.
    #[test]
    fn test_an_addon_display_must_look_like_one() {
        for ok in ["", ":0", ":1.0", "localhost:10.0", "pi-5:0"] {
            assert!(valid_addon_display(ok), "{ok:?} refused");
        }
        for bad in ["0", "hello", ":0; rm", ":0 ", "a b:0", &":".repeat(65)] {
            assert!(!valid_addon_display(bad), "{bad:?} accepted");
        }
        // Applied as the writer applies it: a bad value keeps the old one.
        let mut cfg = Config { addon_display: ":0".into(), ..Config::default() };
        apply_config_key(&mut cfg, "addon_display", "nonsense");
        assert_eq!(cfg.addon_display, ":0");
        apply_config_key(&mut cfg, "addon_display", "");
        assert_eq!(cfg.addon_display, "", "empty must clear it");
    }

    #[test]
    fn test_the_disabled_addons_list_is_stored_tidy() {
        assert_eq!(normalize_addon_list(" hello, ,guess,hello ,"), "hello,guess");
        // Folder names keep their case.
        assert_eq!(normalize_addon_list("Hello,hello"), "Hello,hello");
        assert_eq!(normalize_addon_list(""), "");
    }

    #[test]
    fn test_the_redacting_debug_prints_every_field() {
        /// The fields that must appear inside `redact(...)` rather than raw.
        /// `username` is deliberately absent -- see the impl's own note.
        const REDACTED: [&str; 3] = ["password", "groq_api_key", "slave_master_password"];

        let src = include_str!("config.rs");

        // The struct's own field list.
        let struct_body = src
            .split_once("\npub struct Config {")
            .expect("Config struct not found")
            .1
            .split_once("\n}")
            .expect("unterminated Config struct")
            .0;
        let mut declared: Vec<&str> = Vec::new();
        for line in struct_body.lines() {
            if let Some(rest) = line.strip_prefix("    pub ")
                && let Some((name, _)) = rest.split_once(':')
            {
                declared.push(name);
            }
        }

        // What the impl prints, in order, and how.
        let impl_body = src
            .split_once("f.debug_struct(\"Config\")")
            .expect("Debug impl not found")
            .1
            .split_once(".finish()")
            .expect("unterminated Debug impl")
            .0;
        let mut printed: Vec<&str> = Vec::new();
        let mut redacted: Vec<&str> = Vec::new();
        for line in impl_body.lines() {
            let line = line.trim();
            let Some(rest) = line.strip_prefix(".field(\"") else { continue };
            let (name, tail) = rest.split_once('"').expect("unterminated field name");
            printed.push(name);
            if tail.contains("redact(") {
                redacted.push(name);
            }
        }

        assert!(declared.len() > 90, "field scan found only {}", declared.len());
        assert_eq!(
            declared, printed,
            "the Debug impl's field list has drifted from the struct's"
        );
        assert_eq!(
            redacted, REDACTED,
            "the set of fields passed through redact() has changed"
        );
    }

    /// The CodeQL workflow builds with the same system packages CI does.
    ///
    /// Two apt lists for one build is a rule written in two places, and this
    /// repo's own experience is that such a rule holds in one: the first draft
    /// of `codeql.yml` invented its own list -- `libgtk-3-dev` and nothing
    /// else -- and would have failed on the xcb, wayland and fontconfig
    /// packages the desktop stack actually needs, for a reason having nothing
    /// to do with what the job is for.
    ///
    /// Comparing the package SETS rather than the text, because the two files
    /// indent differently and a whitespace-sensitive comparison would fail for
    /// no reason -- the trap a source-scanning test falls into when it reads
    /// formatting instead of meaning.
    #[test]
    fn test_codeql_builds_with_the_same_packages_as_ci() {
        // **One set per install STEP, not one per file.**  `ci.yml` has two:
        // the build dependencies, and the interop job's `ckermit` / `lrzsz`.
        // Pooling them made this test demand that CodeQL install the interop
        // tools too, which it has no use for -- a scan that reads the file's
        // shape wrongly invents a defect just as easily as it misses one.
        fn apt_blocks(yaml: &str) -> Vec<std::collections::BTreeSet<String>> {
            let mut blocks = Vec::new();
            let mut cur: Option<std::collections::BTreeSet<String>> = None;
            for line in yaml.lines() {
                let t = line.trim();
                if t.starts_with("sudo apt-get install") {
                    cur = Some(std::collections::BTreeSet::new());
                    continue;
                }
                let Some(set) = cur.as_mut() else { continue };
                let name = t.trim_end_matches('\\').trim();
                if name.is_empty() || name.starts_with('-') || name.contains(':') {
                    blocks.push(cur.take().unwrap());
                    continue;
                }
                set.insert(name.to_string());
            }
            if let Some(set) = cur {
                blocks.push(set);
            }
            blocks.retain(|b| !b.is_empty());
            blocks
        }

        let ci = apt_blocks(include_str!("../.github/workflows/ci.yml"));
        let codeql = apt_blocks(include_str!("../.github/workflows/codeql.yml"));

        // Positive controls: both scans found something.  Without these an
        // empty-vs-empty comparison passes while reading neither file.
        assert!(
            ci.iter().any(|b| b.contains("libfontconfig1-dev")),
            "the ci.yml scan found no build package list -- the format changed \
             and this test is comparing nothing to nothing"
        );
        assert_eq!(codeql.len(), 1, "codeql.yml should have one install step");

        assert!(
            ci.contains(&codeql[0]),
            "codeql.yml must install exactly the set one of ci.yml's steps \
             does, so the two cannot drift; codeql wants {:?}, ci's steps are \
             {:?}",
            codeql[0],
            ci
        );
    }

    /// A failed file write is reported (not silently swallowed), so an
    /// explicit Save can tell the user persistence did not happen.
    ///
    /// **The unwritable path is a file used as a directory, not a missing one.**
    /// This used to point at `/nonexistent-egw-dir-xyz/egateway.conf` and relied
    /// on the *parent not existing* -- which stopped being a failure the moment
    /// the writer began creating its parent (`ensure_parent_dir`), and passed on
    /// Linux anyway only because the filesystem root is not writable by the test
    /// user. On a Windows runner the drive root *is* writable, so the directory
    /// was created, the write succeeded, and the assertion failed -- found by CI
    /// on 2026-08-20, green on Linux. A path whose parent is a regular file
    /// cannot be created on any platform, so the premise no longer depends on
    /// where the test happens to run.
    #[test]
    fn test_write_config_file_reports_failure() {
        let cfg = Config::default();
        let blocker =
            std::env::temp_dir().join(format!("egw_not_a_dir_{}", std::process::id()));
        std::fs::write(&blocker, b"a file, not a directory").expect("seed the blocker");
        let bad = blocker.join("egateway.conf");
        assert!(
            write_config_file(&bad.to_string_lossy(), &cfg).is_err(),
            "writing under a path whose parent is a file must return Err"
        );
        // And nothing was left behind next to it.
        assert!(!bad.exists());
        let _ = std::fs::remove_file(&blocker);
    }

    /// Reading a config file with `serial_a_mode = console` (case-
    /// insensitive, with surrounding whitespace) loads to the
    /// canonical lowercase value.  Reading without the key falls back
    /// to the modem default.
    #[test]
    fn test_read_config_serial_mode_variants() {
        let dir = std::env::temp_dir().join("xmodem_test_serial_mode");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("mode.conf");

        for (raw, expected) in [
            ("modem", "modem"),
            ("console", "console"),
            ("CONSOLE", "console"),
            ("  Modem  ", "modem"),
            ("kermit", "kermit"),
            ("KERMIT", "kermit"),
        ] {
            std::fs::write(&path, format!("serial_a_mode = {}", raw)).unwrap();
            let cfg = read_config_file(path.to_str().unwrap());
            assert_eq!(
                cfg.serial_a.mode, expected,
                "input {:?} should normalize to {:?}",
                raw, expected
            );
        }

        // Missing key → default.
        std::fs::write(&path, "serial_a_enabled = true").unwrap();
        let cfg = read_config_file(path.to_str().unwrap());
        assert_eq!(cfg.serial_a.mode, "modem");

        // Invalid value → default, doesn't poison other fields.
        std::fs::write(
            &path,
            "serial_a_enabled = true\nserial_a_mode = telegraph\nserial_a_baud = 19200",
        )
        .unwrap();
        let cfg = read_config_file(path.to_str().unwrap());
        assert_eq!(cfg.serial_a.mode, "modem");
        assert!(cfg.serial_a.enabled);
        assert_eq!(cfg.serial_a.baud, 19200);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `serial_<port>_mode` round-trips through write→read correctly for
    /// every value on both ports.  Guards against the writer dropping
    /// the field for one of the enum values, and against a future
    /// edit that accidentally loses the per-port symmetry.
    #[test]
    fn test_serial_mode_round_trip_both_values() {
        let dir = std::env::temp_dir().join("xmodem_test_serial_mode_rt");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("rt.conf");

        for value in ["modem", "console", "kermit"] {
            let cfg = Config {
                serial_a: SerialPortConfig {
                    mode: value.into(),
                    ..SerialPortConfig::default()
                },
                serial_b: SerialPortConfig {
                    mode: value.into(),
                    ..SerialPortConfig::default()
                },
                ..Config::default()
            };
            write_config_file(path.to_str().unwrap(), &cfg).unwrap();
            let loaded = read_config_file(path.to_str().unwrap());
            assert_eq!(loaded.serial_a.mode, value);
            assert_eq!(loaded.serial_b.mode, value);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_apply_config_key_unknown_key_ignored() {
        let mut cfg = Config::default();
        let baud_before = cfg.serial_a.baud;
        apply_config_key(&mut cfg, "nonexistent_key", "value");
        assert_eq!(cfg.serial_a.baud, baud_before);
    }

    #[test]
    fn test_apply_config_key_weather_location() {
        let mut cfg = Config::default();
        apply_config_key(&mut cfg, "weather_location", "London, GB");
        assert_eq!(cfg.weather_location, "London, GB");
        // The legacy key name still lands on the new field.
        let mut cfg2 = Config::default();
        apply_config_key(&mut cfg2, "weather_zip", "90210");
        assert_eq!(cfg2.weather_location, "90210");
    }

    #[test]
    fn test_apply_config_key_weather_units() {
        let mut cfg = Config::default();
        apply_config_key(&mut cfg, "weather_units", "METRIC");
        assert_eq!(cfg.weather_units, "metric"); // normalized
        // Invalid values are rejected, leaving the prior value intact.
        apply_config_key(&mut cfg, "weather_units", "kelvin");
        assert_eq!(cfg.weather_units, "metric");
    }

    #[test]
    fn test_weather_units_invalid_in_file_falls_back_to_auto() {
        // A hand-edited invalid units value loaded from disk must fall back to
        // the "auto" default (reader-side validation), not persist verbatim.
        let dir = std::env::temp_dir().join("xmodem_test_wx_units");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("units.conf");
        std::fs::write(&path, "weather_units = kelvin\n").unwrap();
        assert_eq!(read_config_file(path.to_str().unwrap()).weather_units, "auto");
        // A valid value loads as-is.
        std::fs::write(&path, "weather_units = metric\n").unwrap();
        assert_eq!(read_config_file(path.to_str().unwrap()).weather_units, "metric");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_legacy_weather_zip_migrates_to_location() {
        // An upgrading config that still has only the old `weather_zip` key
        // must load into `weather_location` (so Ricky's Pi keeps 62051).
        let dir = std::env::temp_dir().join("xmodem_test_wx_legacy");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("legacy.conf");
        std::fs::write(&path, "weather_zip = 62051\n").unwrap();
        let cfg = read_config_file(path.to_str().unwrap());
        assert_eq!(cfg.weather_location, "62051");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_weather_location_persists_foreign_values() {
        // City names, postcodes with spaces, commas, and UTF-8 must round-trip
        // through the config file writer + reader unchanged — persistence works
        // for other countries exactly as for a US zip.
        let dir = std::env::temp_dir().join("xmodem_test_wx_foreign");
        let _ = std::fs::create_dir_all(&dir);
        for (i, loc) in ["London, GB", "SW1A 1AA", "Zürich", "São Paulo", "東京", "62051"]
            .iter()
            .enumerate()
        {
            let path = dir.join(format!("wx_{i}.conf"));
            let original = Config {
                weather_location: loc.to_string(),
                weather_units: "metric".to_string(),
                ..Config::default()
            };
            write_config_file(path.to_str().unwrap(), &original).unwrap();
            let loaded = read_config_file(path.to_str().unwrap());
            assert_eq!(loaded.weather_location, *loc, "location {loc:?} must round-trip");
            assert_eq!(loaded.weather_units, "metric");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_apply_config_key_ssh_fields() {
        let mut cfg = Config::default();

        apply_config_key(&mut cfg, "ssh_enabled", "true");
        assert!(cfg.ssh_enabled);

        apply_config_key(&mut cfg, "ssh_enabled", "false");
        assert!(!cfg.ssh_enabled);

        apply_config_key(&mut cfg, "ssh_port", "3333");
        assert_eq!(cfg.ssh_port, 3333);

        // Invalid port should be ignored
        apply_config_key(&mut cfg, "ssh_port", "notanumber");
        assert_eq!(cfg.ssh_port, 3333);

        // Legacy ssh_username / ssh_password keys are no longer
        // recognized by apply_config_key — they only get a one-time
        // migration at file-load time (covered by the dedicated
        // migration tests below).  Confirm that pushing them through
        // apply_config_key is a silent no-op and does NOT alter the
        // unified `username` / `password` field.
        let before_user = cfg.username.clone();
        let before_pass = cfg.password.clone();
        apply_config_key(&mut cfg, "ssh_username", "sshuser");
        apply_config_key(&mut cfg, "ssh_password", "sshpass");
        assert_eq!(cfg.username, before_user);
        assert_eq!(cfg.password, before_pass);
    }

    #[test]
    fn test_legacy_ssh_credential_migration() {
        // Upgrading from a pre-merge config: the file has the legacy
        // ssh_username / ssh_password keys with non-default values
        // and the unified pair is still at the factory default.  On
        // load we should adopt the legacy SSH values into the
        // unified pair so the operator's working SSH login keeps
        // working until they change it deliberately.
        let dir = std::env::temp_dir().join("xmodem_test_ssh_cred_migration");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("legacy.conf");
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(f, "ssh_username = oldsshuser").unwrap();
        writeln!(f, "ssh_password = oldsshpass").unwrap();
        drop(f);

        let cfg = read_config_file(path.to_str().unwrap());
        assert_eq!(cfg.username, "oldsshuser");
        assert_eq!(cfg.password, "oldsshpass");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_legacy_ssh_migration_does_not_overwrite_custom_creds() {
        // If the operator already customized the telnet (now unified)
        // username/password, the legacy SSH migration must NOT
        // clobber it — the unified pair wins because the operator
        // explicitly set it.
        let dir = std::env::temp_dir().join("xmodem_test_ssh_no_overwrite");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("both.conf");
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(f, "username = customuser").unwrap();
        writeln!(f, "password = custompass").unwrap();
        writeln!(f, "ssh_username = ignoreme").unwrap();
        writeln!(f, "ssh_password = ignoremetoo").unwrap();
        drop(f);

        let cfg = read_config_file(path.to_str().unwrap());
        assert_eq!(cfg.username, "customuser");
        assert_eq!(cfg.password, "custompass");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_save_drops_legacy_ssh_credential_keys() {
        // After a save the on-disk file must NOT contain
        // ssh_username / ssh_password keys — the unified pair is the
        // only credential surface going forward.
        let dir = std::env::temp_dir().join("xmodem_test_ssh_drop_legacy");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("written.conf");
        write_config_file(path.to_str().unwrap(), &Config::default()).unwrap();
        let written = std::fs::read_to_string(&path).unwrap();
        assert!(
            !written.contains("ssh_username"),
            "writer still emits legacy ssh_username"
        );
        assert!(
            !written.contains("ssh_password"),
            "writer still emits legacy ssh_password"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_apply_config_key_telnet_fields() {
        let mut cfg = Config::default();

        apply_config_key(&mut cfg, "telnet_enabled", "false");
        assert!(!cfg.telnet_enabled);

        apply_config_key(&mut cfg, "telnet_enabled", "true");
        assert!(cfg.telnet_enabled);

        apply_config_key(&mut cfg, "telnet_port", "8080");
        assert_eq!(cfg.telnet_port, 8080);

        // Invalid port should be ignored
        apply_config_key(&mut cfg, "telnet_port", "notanumber");
        assert_eq!(cfg.telnet_port, 8080);

        apply_config_key(&mut cfg, "enable_console", "false");
        assert!(!cfg.enable_console);

        apply_config_key(&mut cfg, "enable_console", "true");
        assert!(cfg.enable_console);
    }

    #[test]
    fn test_apply_config_key_kermit_server_fields() {
        let mut cfg = Config::default();
        // Defaults: disabled, port 2424.
        assert!(!cfg.kermit_server_enabled);
        assert_eq!(cfg.kermit_server_port, 2424);

        apply_config_key(&mut cfg, "kermit_server_enabled", "true");
        assert!(cfg.kermit_server_enabled);
        apply_config_key(&mut cfg, "kermit_server_enabled", "false");
        assert!(!cfg.kermit_server_enabled);

        apply_config_key(&mut cfg, "kermit_server_port", "2525");
        assert_eq!(cfg.kermit_server_port, 2525);

        // Invalid (non-numeric) ignored.
        apply_config_key(&mut cfg, "kermit_server_port", "notanumber");
        assert_eq!(cfg.kermit_server_port, 2525);
        // Zero ignored (port must be ≥ 1).
        apply_config_key(&mut cfg, "kermit_server_port", "0");
        assert_eq!(cfg.kermit_server_port, 2525);
    }

    #[test]
    fn test_apply_config_key_web_fields() {
        let mut cfg = Config::default();
        // Defaults: disabled, port 8080.
        assert!(!cfg.web_enabled);
        assert_eq!(cfg.web_port, 8080);

        apply_config_key(&mut cfg, "web_enabled", "true");
        assert!(cfg.web_enabled);
        apply_config_key(&mut cfg, "web_enabled", "false");
        assert!(!cfg.web_enabled);

        apply_config_key(&mut cfg, "web_port", "9090");
        assert_eq!(cfg.web_port, 9090);

        // Invalid (non-numeric) ignored.
        apply_config_key(&mut cfg, "web_port", "notanumber");
        assert_eq!(cfg.web_port, 9090);
        // Zero ignored (port must be ≥ 1).
        apply_config_key(&mut cfg, "web_port", "0");
        assert_eq!(cfg.web_port, 9090);
    }

    #[test]
    fn test_apply_config_key_cpm_emu_enabled() {
        let mut cfg = Config::default();
        // On by default; the key still has to turn it off cleanly, which is
        // what an operator who does not want guest code will use.
        assert!(cfg.cpm_emu_enabled);

        apply_config_key(&mut cfg, "cpm_emu_enabled", "true");
        assert!(cfg.cpm_emu_enabled);
        apply_config_key(&mut cfg, "cpm_emu_enabled", "false");
        assert!(!cfg.cpm_emu_enabled);
    }

    #[test]
    fn test_apply_config_key_cpm_emu_max_minstr() {
        let mut cfg = Config::default();
        assert_eq!(cfg.cpm_emu_max_minstr, DEFAULT_CPM_EMU_MAX_MINSTR);

        apply_config_key(&mut cfg, "cpm_emu_max_minstr", "500");
        assert_eq!(cfg.cpm_emu_max_minstr, 500);
        // Zero and non-numeric are rejected (>= 1 guard), value unchanged.
        apply_config_key(&mut cfg, "cpm_emu_max_minstr", "0");
        assert_eq!(cfg.cpm_emu_max_minstr, 500);
        apply_config_key(&mut cfg, "cpm_emu_max_minstr", "abc");
        assert_eq!(cfg.cpm_emu_max_minstr, 500);

        // Above the cap is **clamped, not refused** — the whole point of the
        // bound. Refusing would leave 500 here and, from a config file, drop an
        // operator asking for "no limit" to the 2000 default and write that
        // over their setting.
        apply_config_key(&mut cfg, "cpm_emu_max_minstr", &u32::MAX.to_string());
        assert_eq!(cfg.cpm_emu_max_minstr, MAX_CPM_EMU_MAX_MINSTR);
        apply_config_key(&mut cfg, "cpm_emu_max_minstr", "1000001");
        assert_eq!(cfg.cpm_emu_max_minstr, MAX_CPM_EMU_MAX_MINSTR);
        // The cap itself is allowed through untouched.
        apply_config_key(&mut cfg, "cpm_emu_max_minstr", &MAX_CPM_EMU_MAX_MINSTR.to_string());
        assert_eq!(cfg.cpm_emu_max_minstr, MAX_CPM_EMU_MAX_MINSTR);
    }

    /// A config file written before the cap existed must not lose its setting.
    ///
    /// This is the case the cap was chosen *for*: `cpm_emu_max_minstr` ships in
    /// released versions, so a file out there can hold any `u32`. Clamping keeps
    /// what the operator meant; the rejecting form every other bounded key uses
    /// would silently substitute the 2000 default and then write it back over
    /// their file the next time anything saved.
    #[test]
    fn test_an_existing_oversized_ceiling_is_capped_not_reset() {
        let dir = std::env::temp_dir().join(format!("egw_ceiling_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("egateway.conf");
        std::fs::write(&path, "cpm_emu_max_minstr = 4000000000\n").expect("write");

        let cfg = read_config_file_checked(path.to_str().unwrap()).expect("read");
        assert_eq!(
            cfg.cpm_emu_max_minstr, MAX_CPM_EMU_MAX_MINSTR,
            "an oversized ceiling must be capped at the maximum"
        );
        assert_ne!(
            cfg.cpm_emu_max_minstr, DEFAULT_CPM_EMU_MAX_MINSTR,
            "it must NOT fall back to the default — that is the data loss this \
             clamp exists to avoid"
        );

        // Zero keeps its old meaning: unreadable, use the default.  Existing
        // behaviour, and the clamp must not have quietly turned it into 1.
        std::fs::write(&path, "cpm_emu_max_minstr = 0\n").expect("write");
        let cfg = read_config_file_checked(path.to_str().unwrap()).expect("read");
        assert_eq!(cfg.cpm_emu_max_minstr, DEFAULT_CPM_EMU_MAX_MINSTR);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The CPU is validated where it is written for the same reason as the two
    /// settings below, and one reason of its own: `is_8080` reads anything it
    /// does not recognise as the Z80, so an unchecked write would leave a
    /// config file claiming an 8080 while both machines ran a Z80.
    #[test]
    fn test_apply_config_key_cpm_cpu() {
        let mut cfg = Config::default();
        assert_eq!(
            cfg.cpm_cpu,
            crate::cpm::cpu::CPU_Z80,
            "a fresh config runs the Z80 — the superset that runs every disk here"
        );

        // Both offered processors are settable, iterated rather than hand-typed
        // so a third could not be added without reaching this key.
        for (value, _) in crate::cpm::cpu::CPU_CHOICES {
            apply_config_key(&mut cfg, "cpm_cpu", value);
            assert_eq!(cfg.cpm_cpu, *value);
        }

        // Anything else is refused rather than stored.
        cfg.cpm_cpu = crate::cpm::cpu::CPU_8080.to_string();
        for bad in ["", "z-80", "8085", "Z80 ", "nonsense"] {
            apply_config_key(&mut cfg, "cpm_cpu", bad);
            assert_eq!(cfg.cpm_cpu, crate::cpm::cpu::CPU_8080, "{bad:?} must be refused");
        }

        // It survives a save/load cycle, and an absent key means the Z80 —
        // which is what every config written before this key existed was
        // already running, so an upgrade changes nothing.
        let dir = std::env::temp_dir().join("egw_test_cpm_cpu_rt");
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join("cpu.conf");
        let path = file.to_str().unwrap();
        write_config_file(path, &cfg).unwrap();
        assert_eq!(read_config_file(path).cpm_cpu, crate::cpm::cpu::CPU_8080);
        let text = std::fs::read_to_string(path).unwrap();
        let stripped: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("cpm_cpu"))
            .map(|l| format!("{l}\n"))
            .collect();
        std::fs::write(path, stripped).unwrap();
        assert_eq!(
            read_config_file(path).cpm_cpu,
            crate::cpm::cpu::CPU_Z80,
            "a config written before this key existed must get the Z80"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The boot setting is validated where it is written, not only where it is
    /// used: it can arrive from a web form, so it is shaped by whoever posted
    /// it, and a name that could never be opened has no business reaching the
    /// config file.
    #[test]
    fn test_apply_config_key_cpm_boot_machine() {
        let mut cfg = Config::default();
        assert_eq!(
            cfg.cpm_boot_machine,
            crate::cpm::console::AUTO_MACHINE,
            "a fresh config detects the machine from the disk"
        );
        // `auto` is a policy rather than a machine, so it is not in the choice
        // list and has to be accepted explicitly.
        apply_config_key(&mut cfg, "cpm_boot_machine", "altair_sio");
        apply_config_key(&mut cfg, "cpm_boot_machine", crate::cpm::console::AUTO_MACHINE);
        assert_eq!(cfg.cpm_boot_machine, crate::cpm::console::AUTO_MACHINE);
        // And it survives being written out and read back, which is what an
        // upgrade does on its first save.  A default that could not round-trip
        // would silently become something else.
        let dir = std::env::temp_dir().join("egw_test_auto_machine_rt");
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join("auto.conf");
        let path = file.to_str().unwrap();
        write_config_file(path, &cfg).unwrap();
        let back = read_config_file(path);
        assert_eq!(
            back.cpm_boot_machine,
            crate::cpm::console::AUTO_MACHINE,
            "the default must survive a save/load cycle"
        );
        // A config file with the key ABSENT must also mean detection: that is an
        // upgrade from a version before the key existed.
        let text = std::fs::read_to_string(path).unwrap();
        let stripped: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("cpm_boot_machine"))
            .map(|l| format!("{l}\n"))
            .collect();
        std::fs::write(path, stripped).unwrap();
        assert_eq!(
            read_config_file(path).cpm_boot_machine,
            crate::cpm::console::AUTO_MACHINE,
            "a config written before this key existed must get detection"
        );
        // A hand-edited value that names no machine is refused on LOAD too, as
        // `cpm_emu_uart` is -- `Auto` is not `auto`, and passing it through
        // switched detection off with no message.
        for bad in ["Auto", "altair", "cromemcoo"] {
            let edited: String = text
                .lines()
                .map(|l| if l.trim_start().starts_with("cpm_boot_machine") {
                    format!("cpm_boot_machine = {bad}\n")
                } else {
                    format!("{l}\n")
                })
                .collect();
            std::fs::write(path, edited).unwrap();
            assert_eq!(
                read_config_file(path).cpm_boot_machine,
                crate::cpm::console::AUTO_MACHINE,
                "{bad} must not survive a load"
            );
        }
        // Positive control: a real machine written the same way does.
        std::fs::write(path, text.replace("cpm_boot_machine = auto", "cpm_boot_machine = cromemco")).unwrap();
        assert_eq!(read_config_file(path).cpm_boot_machine, "cromemco");
        // And the generated file's own comment documents every machine there is.
        for c in crate::cpm::console::MACHINE_CHOICES {
            assert!(
                text.contains(&format!("#     {:<18}", c.key)),
                "the cpm_boot_machine comment must list {}",
                c.key
            );
        }
        let _ = std::fs::remove_dir_all(&dir);

        // Every machine in the shared list must be settable — iterated rather
        // than typed out, so a new one cannot be added without being accepted
        // here.
        for c in crate::cpm::console::MACHINE_CHOICES {
            apply_config_key(&mut cfg, "cpm_boot_machine", c.key);
            assert_eq!(cfg.cpm_boot_machine, c.key);
        }

        // Anything else is refused, leaving the value alone. The web form is the
        // reason this matters: the value arrives shaped by whoever posted it, and
        // a config file that names a machine we are not is worse than one that
        // names the default.
        cfg.cpm_boot_machine = "console_04".to_string();
        for bad in ["", "bogus", "ALTAIR_2SIO", "console_04 ", "altair"] {
            apply_config_key(&mut cfg, "cpm_boot_machine", bad);
            assert_eq!(cfg.cpm_boot_machine, "console_04", "{bad:?} must be refused");
        }
    }

    /// `cpm_boot_rom` takes every ROM in the shared catalogue and nothing else,
    /// and an upgrade with no such key asks for no ROM.
    ///
    /// Iterated over [`crate::cpm::rom::ROM_CHOICES`] rather than typed out, so a
    /// ROM added to the code cannot be added without being settable here — and
    /// the refusals matter as much: an unchecked value would leave the file
    /// naming a ROM the gateway silently is not loading.
    #[test]
    fn test_apply_config_key_cpm_boot_rom() {
        let mut cfg = Config::default();
        assert_eq!(cfg.cpm_boot_rom, crate::cpm::rom::ROM_OFF, "a fresh install asks for no ROM");
        for c in crate::cpm::rom::ROM_CHOICES {
            apply_config_key(&mut cfg, "cpm_boot_rom", c.key);
            assert_eq!(cfg.cpm_boot_rom, c.key, "{} must be settable", c.key);
        }

        cfg.cpm_boot_rom = "cuter_vdm".to_string();
        for bad in ["", "cuter", "CUTER_VDM", "vdmcuter.hex", "on", "true", "../../etc/passwd"] {
            apply_config_key(&mut cfg, "cpm_boot_rom", bad);
            assert_eq!(cfg.cpm_boot_rom, "cuter_vdm", "{bad:?} must be refused");
        }

        // A config file written before this key existed must ask for nothing:
        // loading a ROM into an upgrade's booted guest would move 2 KB of its
        // memory under it.
        let dir = std::env::temp_dir().join(format!("egw_rom_absent_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join("norom.conf");
        let path = file.to_str().unwrap();
        write_config_file(path, &Config::default()).unwrap();
        let text = std::fs::read_to_string(path).unwrap();
        assert!(text.contains("cpm_boot_rom"), "the writer must emit the key");
        let stripped: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("cpm_boot_rom"))
            .map(|l| format!("{l}\n"))
            .collect();
        std::fs::write(path, stripped).unwrap();
        assert_eq!(
            read_config_file(path).cpm_boot_rom,
            crate::cpm::rom::ROM_OFF,
            "a config written before this key existed must ask for no ROM"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_apply_config_key_cpm_boot_image() {
        let mut cfg = Config::default();
        assert_eq!(cfg.cpm_boot_image, "", "the emulator by default");

        apply_config_key(&mut cfg, "cpm_boot_image", "HDSK04.DSK");
        assert_eq!(cfg.cpm_boot_image, "HDSK04.DSK");

        // Empty is always allowed — it means "run the emulator".
        apply_config_key(&mut cfg, "cpm_boot_image", "");
        assert_eq!(cfg.cpm_boot_image, "");

        // Anything that is not a bare filename is refused, leaving the value
        // alone.  These are the shapes a path traversal takes.
        cfg.cpm_boot_image = "good.dsk".to_string();
        for bad in ["../../etc/passwd", "/etc/passwd", "sub/dir.dsk", "..", ".hidden.dsk"] {
            apply_config_key(&mut cfg, "cpm_boot_image", bad);
            assert_eq!(cfg.cpm_boot_image, "good.dsk", "{bad:?} must be refused");
        }
    }

    /// `cpm_emu_uart = off` is the documented way to keep guest code off the
    /// network, and it used to be matched exactly: `OFF` was "unknown", and
    /// unknown fell back to the default -- a UART that dials out.  Case and
    /// spaces are forgiven now, and a value that is present but names nothing
    /// fails *closed*.  Only a missing key takes the default.
    #[test]
    fn test_a_miscased_or_unknown_uart_fails_closed() {
        use crate::cpm::uart::{resolve_access, ModemAccess, DEFAULT_UART};
        let dir = std::env::temp_dir().join(format!("egw_uart_parse_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("egateway.conf");
        let read = |body: &str| {
            std::fs::write(&path, body).unwrap();
            read_config_file(&path.to_string_lossy()).cpm_emu_uart
        };
        for off in ["off", "OFF", "Off", " off "] {
            let got = read(&format!("telnet_port = 2323\ncpm_emu_uart = {off}\n"));
            assert_eq!(resolve_access(&got), ModemAccess::Off, "{off:?} read as {got:?}");
        }
        assert_eq!(read("telnet_port = 2323\ncpm_emu_uart = RC2014_2A\n"), "rc2014_2a");
        assert_eq!(read("telnet_port = 2323\ncpm_emu_uart = of\n"), "off", "a typo must not dial out");
        assert_eq!(read("telnet_port = 2323\n"), DEFAULT_UART, "missing still means the default");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_apply_config_key_cpm_emu_uart() {
        let mut cfg = Config::default();
        assert_eq!(cfg.cpm_emu_uart, "rc2014_1b"); // default: EGT8080's port

        apply_config_key(&mut cfg, "cpm_emu_uart", "rc2014_1b");
        assert_eq!(cfg.cpm_emu_uart, "rc2014_1b");
        apply_config_key(&mut cfg, "cpm_emu_uart", "altair_sio");
        assert_eq!(cfg.cpm_emu_uart, "altair_sio");
        // An unknown profile is rejected; the value is unchanged.
        apply_config_key(&mut cfg, "cpm_emu_uart", "bogus");
        assert_eq!(cfg.cpm_emu_uart, "altair_sio");
    }

    #[test]
    fn test_apply_config_key_security_fields() {
        let mut cfg = Config::default();

        apply_config_key(&mut cfg, "security_enabled", "true");
        assert!(cfg.security_enabled);
        apply_config_key(&mut cfg, "security_enabled", "false");
        assert!(!cfg.security_enabled);

        apply_config_key(&mut cfg, "disable_ip_safety", "true");
        assert!(cfg.disable_ip_safety);
        apply_config_key(&mut cfg, "disable_ip_safety", "false");
        assert!(!cfg.disable_ip_safety);
        // Case-insensitive parse, mirroring the read_config_file path.
        apply_config_key(&mut cfg, "disable_ip_safety", "TRUE");
        assert!(cfg.disable_ip_safety);

        apply_config_key(&mut cfg, "username", "myuser");
        assert_eq!(cfg.username, "myuser");

        apply_config_key(&mut cfg, "password", "mypass");
        assert_eq!(cfg.password, "mypass");
    }

    #[test]
    fn test_apply_config_key_xmodem_fields() {
        let mut cfg = Config::default();

        apply_config_key(&mut cfg, "transfer_dir", "/tmp/files");
        assert_eq!(cfg.transfer_dir, "/tmp/files");

        apply_config_key(&mut cfg, "xmodem_negotiation_timeout", "60");
        assert_eq!(cfg.xmodem_negotiation_timeout, 60);

        apply_config_key(&mut cfg, "xmodem_block_timeout", "30");
        assert_eq!(cfg.xmodem_block_timeout, 30);

        apply_config_key(&mut cfg, "xmodem_max_retries", "15");
        assert_eq!(cfg.xmodem_max_retries, 15);

        apply_config_key(&mut cfg, "xmodem_negotiation_retry_interval", "9");
        assert_eq!(cfg.xmodem_negotiation_retry_interval, 9);
        // Zero rejected (min 1)
        apply_config_key(&mut cfg, "xmodem_negotiation_retry_interval", "0");
        assert_eq!(cfg.xmodem_negotiation_retry_interval, 9);

        // Invalid values should be ignored
        apply_config_key(&mut cfg, "xmodem_negotiation_timeout", "notanumber");
        assert_eq!(cfg.xmodem_negotiation_timeout, 60);

        apply_config_key(&mut cfg, "zmodem_negotiation_timeout", "90");
        assert_eq!(cfg.zmodem_negotiation_timeout, 90);

        apply_config_key(&mut cfg, "zmodem_frame_timeout", "45");
        assert_eq!(cfg.zmodem_frame_timeout, 45);

        apply_config_key(&mut cfg, "zmodem_max_retries", "7");
        assert_eq!(cfg.zmodem_max_retries, 7);

        apply_config_key(&mut cfg, "zmodem_negotiation_retry_interval", "8");
        assert_eq!(cfg.zmodem_negotiation_retry_interval, 8);
        apply_config_key(&mut cfg, "zmodem_negotiation_retry_interval", "0");
        assert_eq!(cfg.zmodem_negotiation_retry_interval, 8);

        // Invalid zmodem values ignored; zero also rejected (min >=1)
        apply_config_key(&mut cfg, "zmodem_frame_timeout", "0");
        assert_eq!(cfg.zmodem_frame_timeout, 45);
        apply_config_key(&mut cfg, "zmodem_max_retries", "abc");
        assert_eq!(cfg.zmodem_max_retries, 7);
        apply_config_key(&mut cfg, "zmodem_negotiation_timeout", "0");
        assert_eq!(cfg.zmodem_negotiation_timeout, 90);
        apply_config_key(&mut cfg, "zmodem_negotiation_timeout", "-5");
        assert_eq!(cfg.zmodem_negotiation_timeout, 90);
    }

    /// The zmodem_* defaults must match the values that were hardcoded
    /// as `FRAME_TIMEOUT_SECS` / `Z*_MAX_RETRIES` constants in zmodem.rs
    /// before those became runtime-configurable.  If someone ever tweaks
    /// these defaults they should do so deliberately — the assertion
    /// below forces that decision to be explicit rather than accidental.
    #[test]
    fn test_zmodem_defaults_match_previously_hardcoded_values() {
        let cfg = Config::default();
        assert_eq!(
            cfg.zmodem_negotiation_timeout, 45,
            "default must match xmodem_negotiation_timeout which was the prior source"
        );
        assert_eq!(
            cfg.zmodem_frame_timeout, 30,
            "default must match the previously-hardcoded FRAME_TIMEOUT_SECS"
        );
        assert_eq!(
            cfg.zmodem_max_retries, 10,
            "default must match the previously-hardcoded Z*_MAX_RETRIES"
        );
    }

    /// Reading a config file that includes zmodem keys must round-trip
    /// those keys into the Config struct.  Separate from the full
    /// write/reread test so a failure here localizes to zmodem parsing.
    #[test]
    fn test_read_config_parses_zmodem_keys() {
        let dir = std::env::temp_dir().join("xmodem_test_zmodem_keys");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("z.conf");
        let mut f = std::fs::File::create(&path).unwrap();
        use std::io::Write;
        writeln!(f, "zmodem_negotiation_timeout = 77").unwrap();
        writeln!(f, "zmodem_frame_timeout = 22").unwrap();
        writeln!(f, "zmodem_max_retries = 4").unwrap();
        drop(f);

        let cfg = read_config_file(path.to_str().unwrap());
        assert_eq!(cfg.zmodem_negotiation_timeout, 77);
        assert_eq!(cfg.zmodem_frame_timeout, 22);
        assert_eq!(cfg.zmodem_max_retries, 4);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// When zmodem keys are absent from the file, defaults kick in.
    /// Covers the rollout case where an existing egateway.conf predates
    /// the zmodem_* additions.
    #[test]
    fn test_read_config_missing_zmodem_keys_fall_back_to_defaults() {
        let dir = std::env::temp_dir().join("xmodem_test_zmodem_missing");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("legacy.conf");
        let mut f = std::fs::File::create(&path).unwrap();
        use std::io::Write;
        // Pre-zmodem config: only the xmodem-family keys.
        writeln!(f, "xmodem_negotiation_timeout = 99").unwrap();
        drop(f);

        let cfg = read_config_file(path.to_str().unwrap());
        let defaults = Config::default();
        assert_eq!(cfg.xmodem_negotiation_timeout, 99);
        assert_eq!(cfg.zmodem_negotiation_timeout, defaults.zmodem_negotiation_timeout);
        assert_eq!(cfg.zmodem_frame_timeout, defaults.zmodem_frame_timeout);
        assert_eq!(cfg.zmodem_max_retries, defaults.zmodem_max_retries);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_apply_config_key_other_fields() {
        let mut cfg = Config::default();

        apply_config_key(&mut cfg, "groq_api_key", "gsk_test123");
        assert_eq!(cfg.groq_api_key, "gsk_test123");

        apply_config_key(&mut cfg, "browser_homepage", "http://example.com");
        assert_eq!(cfg.browser_homepage, "http://example.com");

        apply_config_key(&mut cfg, "verbose", "true");
        assert!(cfg.verbose);
        apply_config_key(&mut cfg, "verbose", "false");
        assert!(!cfg.verbose);

        apply_config_key(&mut cfg, "max_sessions", "100");
        assert_eq!(cfg.max_sessions, 100);

        apply_config_key(&mut cfg, "idle_timeout_secs", "1800");
        assert_eq!(cfg.idle_timeout_secs, 1800);
    }

    // ─── sanitize_value ─────────────────────────────────

    #[test]
    fn test_sanitize_value_clean() {
        assert_eq!(sanitize_value("hello"), "hello");
    }

    #[test]
    fn test_sanitize_value_strips_newlines() {
        assert_eq!(sanitize_value("line1\nline2"), "line1line2");
    }

    #[test]
    fn test_sanitize_value_strips_cr() {
        assert_eq!(sanitize_value("line1\rline2"), "line1line2");
    }

    #[test]
    fn test_sanitize_value_strips_crlf() {
        assert_eq!(sanitize_value("a\r\nb"), "ab");
    }

    #[test]
    fn test_sanitize_value_empty() {
        assert_eq!(sanitize_value(""), "");
    }

    #[test]
    fn test_sanitize_value_trims_surrounding_whitespace() {
        assert_eq!(sanitize_value("  pw  "), "pw");
        assert_eq!(sanitize_value("\t spaced \t"), "spaced");
        // Newlines are stripped first, then surrounding whitespace trimmed.
        assert_eq!(sanitize_value("  a\nb  "), "ab");
        // Interior whitespace is preserved.
        assert_eq!(sanitize_value("hello world"), "hello world");
    }

    /// A string value with surrounding whitespace round-trips to its trimmed
    /// form consistently: write trims (sanitize_value) to match the read-side
    /// trim, so load→save→load is stable instead of silently mutating across
    /// one save cycle.
    #[test]
    fn test_string_value_roundtrip_is_stable() {
        let dir = std::env::temp_dir().join("egw_test_ws_roundtrip");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("test.conf");
        let p = path.to_str().unwrap();

        let cfg = Config {
            password: "secret ".to_string(),
            username: "  admin".to_string(),
            ..Config::default()
        };
        write_config_file(p, &cfg).unwrap();

        let loaded = read_config_file(p);
        assert_eq!(loaded.password, "secret");
        assert_eq!(loaded.username, "admin");

        // Re-saving the loaded config and reloading yields identical values.
        write_config_file(p, &loaded).unwrap();
        let reloaded = read_config_file(p);
        assert_eq!(reloaded.password, "secret");
        assert_eq!(reloaded.username, "admin");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A dialup host containing a newline must not corrupt the line-based
    /// framing: `save_dialup_mappings` sanitizes number/host the same way
    /// `write_config_file` sanitizes values, keeping each entry on one line
    /// and parsing back cleanly.
    #[test]
    fn test_dialup_host_sanitized_keeps_framing() {
        let nasty = "evil\nhost";
        // Reconstruct the exact line save_dialup_mappings builds.
        let line = format!(
            "{} = {}:{}\n",
            sanitize_value("5551234"),
            sanitize_value(nasty),
            23u16
        );
        assert!(
            !line.trim_end_matches('\n').contains('\n'),
            "sanitized entry must stay on a single line"
        );
        let parsed = parse_dialup_mappings(&line);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].number, "5551234");
        assert_eq!(parsed[0].host, "evilhost");
        assert_eq!(parsed[0].port, 23);
    }

    // ─── Dialup mapping tests ─────────────────────────────

    /// A read failure must not look like "no mappings".
    ///
    /// `save_dialup_mappings` rewrites the file wholesale, so a
    /// read-modify-write starting from a silently-empty list would replace
    /// every existing mapping with just the one being added. The mutating
    /// caller (the telnet "add mapping" screen) refuses on `Err`; only a
    /// genuinely absent file may yield an empty list.
    #[test]
    fn test_dialup_entries_from_read_separates_unreadable_from_absent() {
        // Readable: parsed as usual.
        let ok = dialup_entries_from_read(Ok(
            "5551234 = bbs.example.com:23\n".to_string()
        ))
        .expect("a readable file must not error");
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].host, "bbs.example.com");

        // Vanished between the exists() check and the open: really no entries.
        let gone = dialup_entries_from_read(Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "vanished",
        )))
        .expect("an absent file is not a failure");
        assert!(gone.is_empty());

        // Present but unreadable: must be an error, never an empty Vec.
        for kind in [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::InvalidData,
        ] {
            let err = dialup_entries_from_read(Err(std::io::Error::new(kind, "boom")));
            assert!(
                err.is_err(),
                "{:?} must surface as an error, or a later save wipes the file",
                kind,
            );
        }
    }

    #[test]
    fn test_parse_dialup_mappings_basic() {
        let content = "5551234 = bbs.example.com:23\n8675309 = retro.host:2323\n";
        let entries = parse_dialup_mappings(content);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].number, "5551234");
        assert_eq!(entries[0].host, "bbs.example.com");
        assert_eq!(entries[0].port, 23);
        assert_eq!(entries[1].number, "8675309");
        assert_eq!(entries[1].host, "retro.host");
        assert_eq!(entries[1].port, 2323);
    }

    #[test]
    fn test_parse_dialup_mappings_default_port() {
        let content = "5551234 = bbs.example.com\n";
        let entries = parse_dialup_mappings(content);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].host, "bbs.example.com");
        assert_eq!(entries[0].port, 23);
    }

    #[test]
    fn test_parse_dialup_mappings_comments_and_blanks() {
        let content = "# A comment\n\n5551234 = host:80\n  # Another comment\n";
        let entries = parse_dialup_mappings(content);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].number, "5551234");
    }

    #[test]
    fn test_parse_dialup_mappings_empty() {
        let entries = parse_dialup_mappings("");
        assert!(entries.is_empty());
    }

    #[test]
    fn test_parse_dialup_mappings_skip_invalid() {
        let content = "= host:80\n5551234 =\nno_equals_sign\n";
        let entries = parse_dialup_mappings(content);
        assert!(entries.is_empty());
    }

    #[test]
    fn test_parse_dialup_mappings_port_zero_defaults() {
        let content = "5551234 = bbs.example.com:0\n";
        let entries = parse_dialup_mappings(content);
        assert_eq!(entries.len(), 1);
        // Port 0 is invalid, so the whole "host:0" is treated as the host
        // and port defaults to 23
        assert_eq!(entries[0].port, 23);
    }

    #[test]
    fn test_parse_dialup_mappings_port_overflow() {
        let content = "5551234 = host:99999\n";
        let entries = parse_dialup_mappings(content);
        assert_eq!(entries.len(), 1);
        // Port overflow fails u16 parse, entire target treated as host
        assert_eq!(entries[0].port, 23);
    }

    #[test]
    fn test_dialup_save_load_roundtrip() {
        let dir = std::env::temp_dir().join("xmodem_test_dialup_rt");
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join("dialup_rt.conf");
        let path = file.to_str().unwrap();

        let entries = vec![
            DialupEntry { number: "5551234".into(), host: "bbs.example.com".into(), port: 23 },
            DialupEntry { number: "8675309".into(), host: "retro.host".into(), port: 2323 },
        ];

        // Write manually to the temp file
        let mut content = String::new();
        for e in &entries {
            content.push_str(&format!("{} = {}:{}\n", e.number, e.host, e.port));
        }
        std::fs::write(path, &content).unwrap();

        // Parse it back
        let loaded = parse_dialup_mappings(&std::fs::read_to_string(path).unwrap());
        assert_eq!(loaded, entries);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_parse_dialup_mappings_whitespace_tolerance() {
        let content = "  5551234  =  bbs.example.com:23  \n";
        let entries = parse_dialup_mappings(content);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].number, "5551234");
        assert_eq!(entries[0].host, "bbs.example.com");
        assert_eq!(entries[0].port, 23);
    }

    // ─── normalize_phone_number ─────────────────────────

    #[test]
    fn test_gui_zoom_factor_auto_and_empty() {
        let mut cfg = Config::default();
        assert_eq!(cfg.gui_zoom, "auto");
        assert_eq!(cfg.gui_zoom_factor(), None);
        cfg.gui_zoom = "  AUTO  ".into();
        assert_eq!(cfg.gui_zoom_factor(), None);
        cfg.gui_zoom = "".into();
        assert_eq!(cfg.gui_zoom_factor(), None);
    }

    #[test]
    fn test_gui_zoom_factor_numeric_and_clamped() {
        let mut cfg = Config {
            gui_zoom: "1.0".into(),
            ..Default::default()
        };
        assert_eq!(cfg.gui_zoom_factor(), Some(1.0));
        cfg.gui_zoom = " 1.25 ".into();
        assert_eq!(cfg.gui_zoom_factor(), Some(1.25));
        // Out-of-range values clamp into [GUI_ZOOM_MIN, GUI_ZOOM_MAX].
        cfg.gui_zoom = "0.1".into();
        assert_eq!(cfg.gui_zoom_factor(), Some(GUI_ZOOM_MIN));
        cfg.gui_zoom = "99".into();
        assert_eq!(cfg.gui_zoom_factor(), Some(GUI_ZOOM_MAX));
        // Garbage / non-finite falls back to auto (None) rather than panicking.
        cfg.gui_zoom = "big".into();
        assert_eq!(cfg.gui_zoom_factor(), None);
        cfg.gui_zoom = "nan".into();
        assert_eq!(cfg.gui_zoom_factor(), None);
    }

    #[test]
    fn test_gui_zoom_roundtrips_through_conf() {
        let dir = std::env::temp_dir().join("egw_test_gui_zoom_rt");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("test.conf");
        let p = path.to_str().unwrap();

        let cfg = Config { gui_zoom: "1.25".into(), ..Config::default() };
        write_config_file(p, &cfg).unwrap();
        let loaded = read_config_file(p);
        assert_eq!(loaded.gui_zoom, "1.25");
        assert_eq!(loaded.gui_zoom_factor(), Some(1.25));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_normalize_phone_number_digits_only() {
        assert_eq!(normalize_phone_number("5551234"), "5551234");
    }

    #[test]
    fn test_normalize_phone_number_strips_formatting() {
        assert_eq!(normalize_phone_number("555-1234"), "5551234");
        assert_eq!(normalize_phone_number("(800) 555-1234"), "8005551234");
        assert_eq!(normalize_phone_number("+1-800-555-1234"), "18005551234");
    }

    #[test]
    fn test_normalize_phone_number_empty() {
        assert_eq!(normalize_phone_number(""), "");
        assert_eq!(normalize_phone_number("---"), "");
    }

    // ─── lookup matching ──────────────────────────────────

    #[test]
    fn test_lookup_dialup_normalized_matching() {
        // "555-5555" should match an entry stored as "5555555"
        let content = "5555555 = bbs.example.com:23\n";
        let entries = parse_dialup_mappings(content);
        assert_eq!(entries.len(), 1);
        assert_eq!(
            normalize_phone_number("555-5555"),
            normalize_phone_number(&entries[0].number)
        );
    }

    #[test]
    fn test_lookup_dialup_formatted_entry_matches_plain() {
        // Entry stored as "555-1234" should match input "5551234"
        let content = "555-1234 = bbs.example.com:23\n";
        let entries = parse_dialup_mappings(content);
        assert_eq!(entries.len(), 1);
        assert_eq!(
            normalize_phone_number("5551234"),
            normalize_phone_number(&entries[0].number)
        );
    }

    #[test]
    fn test_lookup_empty_normalized_returns_none() {
        // A number with no digits should never match anything
        let normalized = normalize_phone_number("---");
        assert!(normalized.is_empty());
    }

    #[test]
    fn test_default_dialup_entry() {
        // The default starter entry should be 1234567 -> telnetbible.com:6400
        let default = DialupEntry {
            number: "1234567".into(),
            host: "telnetbible.com".into(),
            port: 6400,
        };
        assert_eq!(default.number, "1234567");
        assert_eq!(default.host, "telnetbible.com");
        assert_eq!(default.port, 6400);
    }

    // ─── Dual-port migration & round-trip ──────────────────

    /// Legacy single-port `egateway.conf` files use bare `serial_*`
    /// keys with no port prefix.  When the gateway loads such a file
    /// it must auto-migrate every legacy key into Port A while leaving
    /// Port B at defaults — and the next save (covered by the round-
    /// trip tests above) emits the new dual-port form.
    #[test]
    fn test_legacy_serial_keys_migrate_to_port_a() {
        let dir = std::env::temp_dir().join("xmodem_test_serial_legacy_migrate");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("legacy.conf");
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(f, "serial_enabled = true").unwrap();
        writeln!(f, "serial_mode = console").unwrap();
        writeln!(f, "serial_port = /dev/ttyUSB0").unwrap();
        writeln!(f, "serial_baud = 38400").unwrap();
        writeln!(f, "serial_databits = 7").unwrap();
        writeln!(f, "serial_parity = even").unwrap();
        writeln!(f, "serial_stopbits = 2").unwrap();
        writeln!(f, "serial_flowcontrol = hardware").unwrap();
        writeln!(f, "serial_echo = false").unwrap();
        writeln!(f, "serial_quiet = true").unwrap();
        writeln!(f, "serial_s_regs = 1,2,3").unwrap();
        writeln!(f, "serial_x_code = 2").unwrap();
        writeln!(f, "serial_dtr_mode = 1").unwrap();
        writeln!(f, "serial_flow_mode = 3").unwrap();
        writeln!(f, "serial_dcd_mode = 0").unwrap();
        writeln!(f, "serial_stored_0 = 5551111").unwrap();
        writeln!(f, "serial_stored_2 = 5553333").unwrap();
        drop(f);

        let cfg = read_config_file(path.to_str().unwrap());

        // Every legacy key landed on Port A.
        assert!(cfg.serial_a.enabled);
        assert_eq!(cfg.serial_a.mode, "console");
        assert_eq!(cfg.serial_a.port, "/dev/ttyUSB0");
        assert_eq!(cfg.serial_a.baud, 38400);
        assert_eq!(cfg.serial_a.databits, 7);
        assert_eq!(cfg.serial_a.parity, "even");
        assert_eq!(cfg.serial_a.stopbits, 2);
        assert_eq!(cfg.serial_a.flowcontrol, "hardware");
        assert!(!cfg.serial_a.echo);
        assert!(cfg.serial_a.quiet);
        assert_eq!(cfg.serial_a.s_regs, "1,2,3");
        assert_eq!(cfg.serial_a.x_code, 2);
        assert_eq!(cfg.serial_a.dtr_mode, 1);
        assert_eq!(cfg.serial_a.flow_mode, 3);
        assert_eq!(cfg.serial_a.dcd_mode, 0);
        assert_eq!(cfg.serial_a.stored_numbers[0], "5551111");
        assert_eq!(cfg.serial_a.stored_numbers[2], "5553333");

        // Port B was untouched — still at defaults.
        assert_eq!(cfg.serial_b, SerialPortConfig::default());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// When both prefixed and legacy keys are present, the prefixed
    /// form wins.  This guards the migration path against silently
    /// reverting after the writer has already emitted the dual-port
    /// form once.
    #[test]
    fn test_serial_a_prefixed_keys_win_over_legacy() {
        let dir = std::env::temp_dir().join("xmodem_test_serial_prefix_wins");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("both.conf");
        let mut f = std::fs::File::create(&path).unwrap();
        // Legacy says baud 9600, prefixed says baud 115200.  Prefixed wins.
        writeln!(f, "serial_baud = 9600").unwrap();
        writeln!(f, "serial_a_baud = 115200").unwrap();
        drop(f);

        let cfg = read_config_file(path.to_str().unwrap());
        assert_eq!(cfg.serial_a.baud, 115200);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A hand-edited config file that mixes legacy and prefixed keys
    /// for Port A — e.g. the user partially migrated the file or
    /// re-introduced a legacy line by accident — must read each field
    /// from whichever form is present, with prefixed winning.  Port A
    /// fields with NO prefixed form fall back to legacy; Port A fields
    /// WITH a prefixed form ignore the legacy duplicate; Port B is
    /// unaffected throughout.
    ///
    /// This is the regression test for an issue that an earlier review
    /// raised in the abstract: the per-field fallback design tolerates
    /// partial migration gracefully but only because every field
    /// independently re-runs the lookup.  A future "optimize the
    /// migration" change that decides "all-or-nothing per port" would
    /// silently regress every hand-edited config that hits this path.
    #[test]
    fn test_serial_partial_prefix_keys_with_legacy_fallback() {
        let dir = std::env::temp_dir().join("xmodem_test_serial_partial_prefix");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("partial.conf");
        let mut f = std::fs::File::create(&path).unwrap();
        // Port A: baud + parity in NEW form, port + enabled in LEGACY
        // form, mode missing entirely (should use default).
        writeln!(f, "serial_a_baud = 9600").unwrap();
        writeln!(f, "serial_a_parity = even").unwrap();
        writeln!(f, "serial_port = /dev/ttyTEST").unwrap(); // legacy form
        writeln!(f, "serial_enabled = true").unwrap();      // legacy form
        // Both prefixed AND legacy parity present — prefixed must win.
        writeln!(f, "serial_parity = odd").unwrap();        // legacy duplicate
        // Port B has nothing — must stay at defaults regardless of
        // legacy keys (Port B never migrates).
        drop(f);

        let cfg = read_config_file(path.to_str().unwrap());

        // Port A: prefixed where present, legacy where absent.
        assert_eq!(cfg.serial_a.baud, 9600, "prefixed baud");
        assert_eq!(cfg.serial_a.parity, "even", "prefixed parity wins over legacy");
        assert_eq!(cfg.serial_a.port, "/dev/ttyTEST", "legacy port falls back");
        assert!(cfg.serial_a.enabled, "legacy enabled falls back");
        // Field with neither prefixed nor legacy → default.
        assert_eq!(cfg.serial_a.mode, DEFAULT_SERIAL_MODE);

        // Port B is fully default — legacy keys must NOT bleed across.
        assert_eq!(cfg.serial_b, SerialPortConfig::default());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Port B never falls back to legacy keys.  The legacy migration
    /// is Port-A-only by design — the legacy single-port file never
    /// described two ports.
    #[test]
    fn test_serial_b_does_not_migrate_legacy_keys() {
        let dir = std::env::temp_dir().join("xmodem_test_serial_b_no_migrate");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("b.conf");
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(f, "serial_enabled = true").unwrap();
        writeln!(f, "serial_baud = 38400").unwrap();
        drop(f);

        let cfg = read_config_file(path.to_str().unwrap());
        // Port A picked the legacy keys up.
        assert!(cfg.serial_a.enabled);
        assert_eq!(cfg.serial_a.baud, 38400);
        // Port B did NOT — legacy keys are Port A's domain only.
        assert!(!cfg.serial_b.enabled);
        assert_eq!(cfg.serial_b.baud, DEFAULT_SERIAL_BAUD);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Port-B-only round-trip: write a file with Port B configured,
    /// read it back, and confirm every Port B field survives.  This
    /// is a direct guard against the writer or reader silently
    /// shadowing Port B onto Port A.
    #[test]
    fn test_serial_b_round_trip() {
        let dir = std::env::temp_dir().join("xmodem_test_serial_b_rt");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("b.conf");

        let original = Config {
            serial_b: SerialPortConfig {
                enabled: true,
                mode: "console".into(),
                port: "/dev/ttyUSB1".into(),
                baud: 57600,
                databits: 7,
                parity: "odd".into(),
                stopbits: 2,
                flowcontrol: "software".into(),
                echo: false,
                verbose: false,
                quiet: true,
                s_regs: "9,8,7".into(),
                x_code: 1,
                dtr_mode: 3,
                flow_mode: 4,
                dcd_mode: 0,
                stored_numbers: [
                    "B-zero".into(),
                    String::new(),
                    "B-two".into(),
                    "B-three".into(),
                ],
                petscii_translate: true,
                drive_carrier: true,
                backspace: crate::serial::BACKSPACE_BS.to_string(),
                gateway_petscii: crate::serial::GW_PETSCII_DEFAULT.to_string(),
            },
            ..Config::default()
        };
        write_config_file(path.to_str().unwrap(), &original).unwrap();
        let loaded = read_config_file(path.to_str().unwrap());

        assert_eq!(loaded.serial_b, original.serial_b);
        // Port A stayed at defaults — writing Port B doesn't bleed.
        assert_eq!(loaded.serial_a, SerialPortConfig::default());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `serial_key` produces the canonical persistence key for any
    /// (port, suffix) pair.  Tested directly because the modem AT&W
    /// path and the telnet revert helper both build keys this way and
    /// a typo in one place (e.g. `serial_a_baud` vs `serial_a-baud`)
    /// would silently fail to persist.
    #[test]
    fn test_serial_key_format() {
        assert_eq!(serial_key(SerialPortId::A, "baud"), "serial_a_baud");
        assert_eq!(serial_key(SerialPortId::B, "stored_3"), "serial_b_stored_3");
    }

    /// Every `apply_serial_port_key` suffix that the AT&W path emits
    /// must round-trip via `serial_key()` for both ports.  This is the
    /// single integration point where a typo in either side (modem
    /// emulator AT&W persistence keys vs. config schema) would cause
    /// silent persistence failure.
    #[test]
    fn test_serial_key_round_trips_through_apply_for_both_ports() {
        // Suffixes the AT&W path persists (matches the call list in
        // serial.rs::process_at_command for AtResult::SaveConfig).
        let suffixes: &[(&str, &str)] = &[
            ("enabled", "true"),
            ("mode", "console"),
            ("port", "/dev/ttyTEST"),
            ("baud", "57600"),
            ("databits", "7"),
            ("parity", "even"),
            ("stopbits", "2"),
            ("flowcontrol", "hardware"),
            ("echo", "false"),
            ("verbose", "false"),
            ("quiet", "true"),
            ("s_regs", "9,8,7,6,5,4,3,2,1"),
            ("x_code", "2"),
            ("dtr_mode", "3"),
            ("flow_mode", "4"),
            ("dcd_mode", "0"),
            ("stored_0", "111"),
            ("stored_1", "222"),
            ("stored_2", "333"),
            ("stored_3", "444"),
            ("petscii_translate", "true"),
            ("drive_carrier", "true"),
        ];

        for &id in &[SerialPortId::A, SerialPortId::B] {
            let mut cfg = Config::default();
            for (suffix, value) in suffixes {
                let key = serial_key(id, suffix);
                apply_config_key(&mut cfg, &key, value);
            }
            // Every field on the targeted port should now reflect the
            // applied value.
            let port = cfg.port(id);
            assert!(port.enabled, "port {} enabled", id.label());
            assert_eq!(port.mode, "console");
            assert_eq!(port.port, "/dev/ttyTEST");
            assert_eq!(port.baud, 57600);
            assert_eq!(port.databits, 7);
            assert_eq!(port.parity, "even");
            assert_eq!(port.stopbits, 2);
            assert_eq!(port.flowcontrol, "hardware");
            assert!(!port.echo);
            assert!(!port.verbose);
            assert!(port.quiet);
            assert_eq!(port.s_regs, "9,8,7,6,5,4,3,2,1");
            assert_eq!(port.x_code, 2);
            assert_eq!(port.dtr_mode, 3);
            assert_eq!(port.flow_mode, 4);
            assert_eq!(port.dcd_mode, 0);
            assert_eq!(port.stored_numbers[0], "111");
            assert_eq!(port.stored_numbers[1], "222");
            assert_eq!(port.stored_numbers[2], "333");
            assert_eq!(port.stored_numbers[3], "444");
            assert!(port.petscii_translate);
            assert!(port.drive_carrier);

            // The OTHER port must still be at defaults — proves no
            // cross-contamination.
            let other = match id {
                SerialPortId::A => &cfg.serial_b,
                SerialPortId::B => &cfg.serial_a,
            };
            assert_eq!(*other, SerialPortConfig::default(), "port {} bled into other", id.label());
        }
    }

    /// A full AT&W → file-write → file-read cycle preserves Port A's
    /// values without ever touching Port B's keys, and vice versa.
    /// This is the load-bearing invariant for the entire dual-port
    /// design — if it ever broke, both ports' AT&W would
    /// non-deterministically corrupt each other's persisted state.
    #[test]
    fn test_atw_persistence_cycle_is_isolated() {
        let dir = std::env::temp_dir().join("xmodem_test_atw_isolation");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("isolated.conf");

        // Start with both ports at non-default values so the test
        // detects accidental defaulting as well as cross-pollution.
        let original = Config {
            serial_a: SerialPortConfig {
                enabled: true,
                mode: "modem".into(),
                port: "/dev/ttyA".into(),
                baud: 4800,
                s_regs: "1,1,1".into(),
                x_code: 1,
                ..SerialPortConfig::default()
            },
            serial_b: SerialPortConfig {
                enabled: true,
                mode: "modem".into(),
                port: "/dev/ttyB".into(),
                baud: 19200,
                s_regs: "2,2,2".into(),
                x_code: 2,
                ..SerialPortConfig::default()
            },
            ..Config::default()
        };
        write_config_file(path.to_str().unwrap(), &original).unwrap();

        // Simulate Port A's AT&W changing only Port A's saved fields.
        // We bypass the global singleton by mutating a fresh in-memory
        // Config — we want this test to be hermetic, not depend on the
        // global mutex state.  (The full real path through
        // `update_config_values` is exercised by the round-trip tests
        // above; this test pins the *isolation* property.)
        let mut after_a_atw = read_config_file(path.to_str().unwrap());
        for (suffix, value) in &[
            ("echo", "false"),
            ("verbose", "false"),
            ("quiet", "true"),
            ("s_regs", "55,55,55"),
            ("x_code", "4"),
        ] {
            apply_config_key(&mut after_a_atw, &serial_key(SerialPortId::A, suffix), value);
        }
        write_config_file(path.to_str().unwrap(), &after_a_atw).unwrap();

        let reloaded = read_config_file(path.to_str().unwrap());

        // Port A's AT&W fields changed.
        assert_eq!(reloaded.serial_a.s_regs, "55,55,55");
        assert_eq!(reloaded.serial_a.x_code, 4);
        assert!(!reloaded.serial_a.echo);
        assert!(!reloaded.serial_a.verbose);
        assert!(reloaded.serial_a.quiet);
        // Port A's other fields untouched.
        assert_eq!(reloaded.serial_a.port, "/dev/ttyA");
        assert_eq!(reloaded.serial_a.baud, 4800);
        // Port B is byte-identical to its pre-AT&W state.
        assert_eq!(reloaded.serial_b, original.serial_b);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The `Config::port` / `port_mut` accessors return the right
    /// slice for each port id.  Trivial but worth pinning so a future
    /// rename can't silently swap A↔B.
    #[test]
    fn test_config_port_accessor_dispatch() {
        let mut cfg = Config::default();
        cfg.serial_a.baud = 1200;
        cfg.serial_b.baud = 2400;
        assert_eq!(cfg.port(SerialPortId::A).baud, 1200);
        assert_eq!(cfg.port(SerialPortId::B).baud, 2400);
        cfg.port_mut(SerialPortId::A).baud = 4800;
        cfg.port_mut(SerialPortId::B).baud = 9600;
        assert_eq!(cfg.serial_a.baud, 4800);
        assert_eq!(cfg.serial_b.baud, 9600);
    }

    #[test]
    fn test_resolve_unreadable_existing_config() {
        // Reload path: we already hold a good in-memory config, so keep it
        // rather than taking the service down over a transient/corrupt-file
        // blip (which would restart-storm under systemd Restart=on-failure).
        let existing = Config {
            security_enabled: true,
            password: "secret".to_string(),
            ..Config::default()
        };
        let kept = resolve_unreadable_existing_config(Some(existing.clone()))
            .expect("should keep the already-loaded config on reload");
        assert!(kept.security_enabled);
        assert_eq!(kept.password, "secret");

        // First-startup path: nothing to fall back to → signal fail-loud
        // exit rather than silently running on insecure defaults.
        assert!(resolve_unreadable_existing_config(None).is_err());
    }
}
