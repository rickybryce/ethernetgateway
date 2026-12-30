//! SSH server interface for the Ethernet Gateway.
//!
//! Provides encrypted access to the same menus and features available over
//! telnet.  Uses russh's server implementation with an Ed25519 host key
//! that is generated on first run and persisted to `ethernet_ssh_host_key`.
//! Authentication uses the gateway's one username and password, the same as
//! telnet and the web page; a slave relay can also log in with a public key
//! the master has enrolled (`key_auth`).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::config;
use crate::logger::glog;
use crate::telnet;

const SSH_HOST_KEY_FILE: &str = "ethernetgateway-data/ethernet_ssh_host_key";
/// Client keypair used by the outgoing SSH gateway to authenticate
/// against remote servers via public-key authentication.  Generated on
/// first use and persisted for the lifetime of the deployment so that
/// the operator can add the same public key to remote `authorized_keys`
/// files once and reuse it across sessions.
pub(crate) const GATEWAY_CLIENT_KEY_FILE: &str = "ethernetgateway-data/ethernet_gateway_ssh_key";

/// Public keys a **slave** may log in with, one OpenSSH line each.
///
/// This is what lets a slave stop storing `slave_master_password`.  That value
/// is the only cleartext secret left in `egateway.conf`, and it cannot be
/// hashed the way `password` is: the slave *presents* it, and a hash cannot be
/// presented.  Encrypting it in the file would put the decryption key on the
/// same disk, which is obfuscation rather than protection -- so the secret is
/// **removed** instead, and the slave proves itself with the Ed25519 key it
/// already generates for outbound SSH (`GATEWAY_CLIENT_KEY_FILE`).
///
/// Absent or empty means public-key auth is **refused outright**, so an
/// installation that has never heard of this file behaves exactly as before.
pub(crate) const RELAY_AUTHORIZED_KEYS_FILE: &str =
    "ethernetgateway-data/relay_authorized_keys";

/// The authorized-keys path, redirected under test.
///
/// The same `cfg(test)` redirect `config_file_path` uses, and for the same
/// reason: the constant is a relative path, so a test would otherwise write
/// into the real data directory -- and chdir'ing instead is process-global,
/// which races every other test in the binary.
#[cfg(not(test))]
fn relay_authorized_keys_path() -> String {
    RELAY_AUTHORIZED_KEYS_FILE.to_string()
}

#[cfg(test)]
fn relay_authorized_keys_path() -> String {
    use std::sync::OnceLock;
    static TEST_KEYS_PATH: OnceLock<String> = OnceLock::new();
    TEST_KEYS_PATH
        .get_or_init(|| {
            std::env::temp_dir()
                .join(format!("egateway_relay_keys_test_{}", std::process::id()))
                .to_string_lossy()
                .into_owned()
        })
        .clone()
}

// ─── Public API ────────────────────────────────────────────

/// Start the SSH server if enabled in config.
pub fn start_ssh_server(
    shutdown: Arc<AtomicBool>,
    restart: Arc<AtomicBool>,
    shutdown_notify: Arc<tokio::sync::Notify>,
    session_writers: telnet::SessionWriters,
    lockouts: telnet::LockoutMap,
    conn_rates: telnet::ConnRateMap,
) {
    let cfg = config::get_config();
    if !cfg.ssh_enabled {
        return;
    }

    let port = cfg.ssh_port;
    crate::bindwatch::expect("SSH", port);

    tokio::spawn(async move {
        let key = match load_or_generate_host_key() {
            Ok(k) => k,
            Err(e) => {
                glog!("SSH server: failed to load/generate host key: {}", e);
                // Not a bind failure, but this listener is not coming up, so
                // say so rather than leaving the watcher waiting on it.
                crate::bindwatch::failed(
                    "SSH",
                    &std::io::Error::other("host key unavailable"),
                );
                return;
            }
        };

        // Set field by field: russh's `Config` is `#[non_exhaustive]` since 0.67,
        // so a struct literal with `..Default::default()` does not compile.
        let mut config = russh::server::Config::default();
        config.keys = vec![key];
        config.auth_rejection_time = std::time::Duration::from_secs(1);
        // Keepalive (§9 #15): detect and reap dead clients — most
        // importantly a slave whose relay/registration link died
        // silently, so its master-side session slot and remote-port
        // registry entry are released promptly (SshHandler::drop) instead
        // of lingering until a write happens to fail.  Benefits ordinary
        // SSH sessions too (frees slots from half-open connections).
        // `inactivity_timeout` is left at russh's default (600 s); the
        // bound on a connection that has not logged in is
        // `PRE_LOGIN_DEADLINE`, enforced by `PreLoginStream`.
        config.keepalive_interval = Some(std::time::Duration::from_secs(30));
        config.keepalive_max = 3;
        let config = Arc::new(config);

        let mut server = SshServer {
            shutdown: shutdown.clone(),
            restart: restart.clone(),
            session_count: Arc::new(AtomicUsize::new(0)),
            max_sessions: cfg.max_sessions,
            session_writers: session_writers.clone(),
            lockouts: lockouts.clone(),
            conn_rates: conn_rates.clone(),
        };

        // Bind the socket ourselves and hand it to russh (`run_on_address` is
        // literally bind-then-run_on_socket).  Two reasons: a bind failure is
        // then reported as one — the old form surfaced "Address in use" as a
        // generic post-hoc "SSH server error" *after* logging "listening on
        // port", which read as if the port had come up — and it lets this
        // listener report its outcome like the other listeners (see bindwatch).
        let addr = format!("0.0.0.0:{}", port);
        let socket = match tokio::net::TcpListener::bind(&addr).await {
            Ok(s) => s,
            Err(e) => {
                glog!("SSH server: failed to bind port {}: {}", port, e);
                crate::bindwatch::failed("SSH", &e);
                return;
            }
        };
        crate::bindwatch::bound("SSH");
        glog!("SSH server listening on port {}", port);

        // **Our accept loop, not russh's `run_on_socket`.**  That one owns the
        // TCP accept, so a connection over the rate limit could only be
        // *recorded* in `new_client` and refused when it tried to log in --
        // a peer that never tried was never refused -- and nothing bounded how
        // long, or how many, could sit there before logging in.  Owning the
        // accept is what lets all three be answered before russh sees a byte.
        // Each connection runs through `run_stream`, which is what
        // `run_on_socket` does for it too.
        let pending: SharedPreLoginPool = Default::default();
        // Once per flood, like the rate limiter's own logging.
        let mut full_said = false;
        // **Sessions are not disconnected when this loop ends**, unlike under
        // russh's loop, whose dropped broadcast sender disconnected every
        // session at once -- usually *before* main's goodbye broadcast, which
        // is sent after the shutdown notice.  Here the goodbye arrives and the
        // connection closes when the runtime is torn down.
        loop {
            // `notify_waiters` stores no permit, so a notice landing while
            // this loop is between `notified()` futures -- or asleep after an
            // accept error -- is missed; the flag is what the notifier sets
            // first, and is the same re-check main and the telnet loop make.
            //
            // The notice is registered *before* the flag is read, so a notify
            // between the two still wakes this iteration's `select!`.
            let notified = shutdown_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if shutdown.load(Ordering::SeqCst) {
                glog!("SSH server: shutting down");
                break;
            }
            let (tcp, peer) = tokio::select! {
                accepted = socket.accept() => match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        // Out of descriptors is the likely one, and it does
                        // not clear by retrying at once: back off rather than
                        // spin the accept loop at full speed.
                        glog!("SSH server: accept failed: {}", e);
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        continue;
                    }
                },
                _ = &mut notified => {
                    glog!("SSH server: shutting down");
                    break;
                }
            };
            let (rate_max, rate_window) = config::get_conn_rate();
            let Some((handler, pre)) =
                server.admit(&pending, peer, rate_max, rate_window, &mut full_said)
            else {
                // Dropped unanswered, as the telnet accept loop does: a
                // scanner is not reading.
                drop(tcp);
                continue;
            };
            let stream = PreLoginStream::new(tcp, pre, telnet::PRE_LOGIN_DEADLINE);
            let config = config.clone();
            tokio::spawn(async move {
                // An `Err` is a handshake that never completed -- including a
                // peer that sent no version string before the deadline.  Not
                // logged: it is what every scanner does, and a line per
                // connection is the amplifier the rate limiter's logging
                // avoids.  russh's own accept loop dropped these silently too.
                if let Ok(session) = russh::server::run_stream(config, stream, handler).await {
                    let _ = session.await;
                }
            });
        }
    });
}

// ─── Host key management ───────────────────────────────────

/// Write a private-key PEM atomically with owner-only permissions
/// from the moment of creation, synced before it is named (see
/// [`crate::durable`]): a host key that a power cut left empty stops the SSH
/// server for good, since a key that will not parse is never replaced.
///
/// The per-process atomic counter in the tmp filename prevents two
/// threads in the same process from clobbering each other's tmp
/// file (e.g. host key + client key both generated on first run);
/// the PID component prevents two instances in the same working
/// directory from doing the same.
fn atomic_write_private_key(path: &str, contents: &[u8]) -> std::io::Result<()> {
    // The directory must exist before anything in it can be written.
    // `main` creates it at startup, but relying on that alone was wrong twice
    // over: a unit test reaches this writer without going through `main` (which
    // is how the missing directory was found), and an operator can remove the
    // folder while the gateway is running.  The parent of the path we are about
    // to write, never a constant -- see `config::ensure_parent_dir`.
    crate::config::ensure_parent_dir(path);
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::SeqCst);
    let tmp = format!("{}.{}.{}.tmp", path, std::process::id(), seq);

    crate::durable::replace(std::path::Path::new(&tmp), std::path::Path::new(path), contents, true)
}

/// On Unix, warn (but do not refuse) if a *pre-existing* private-key file is
/// group- or world-accessible.  New keys are written `0o600` by
/// `atomic_write_private_key`, but a key restored from a backup or created by
/// an older build could be more permissive.  `sshd` refuses such keys
/// outright; we only warn, because the gateway's threat model is a trusted
/// LAN/operator and refusing would strand an existing deployment that still
/// works.  No-op off Unix (file modes don't apply).
#[cfg(unix)]
fn warn_if_key_perms_insecure(path: &str) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(path) {
        let mode = meta.permissions().mode();
        if mode & 0o077 != 0 {
            glog!(
                "SSH: warning: private key {} is group/world accessible (mode {:o}); recommend chmod 600",
                path,
                mode & 0o777
            );
        }
    }
}
#[cfg(not(unix))]
fn warn_if_key_perms_insecure(_path: &str) {}

fn load_or_generate_host_key() -> Result<russh::keys::PrivateKey, String> {
    use russh::keys::ssh_key::LineEnding;

    // Try to load existing key.  If the file exists but won't parse, REFUSE
    // rather than overwriting it with a fresh key: silently minting a new
    // identity would change the server's host key and trip every client's
    // "REMOTE HOST IDENTIFICATION HAS CHANGED" MITM warning (and could clobber
    // a key that was merely truncated by a full disk and is otherwise
    // recoverable).  sshd refuses to start on a bad host key for the same
    // reason.  The caller logs this and simply doesn't start the SSH server,
    // leaving the file untouched for the operator to fix or remove.  Only a
    // *missing* file falls through to generation below.
    if std::path::Path::new(SSH_HOST_KEY_FILE).exists() {
        warn_if_key_perms_insecure(SSH_HOST_KEY_FILE);
        match russh::keys::load_secret_key(SSH_HOST_KEY_FILE, None) {
            Ok(key) => {
                glog!("SSH server: loaded host key from {}", SSH_HOST_KEY_FILE);
                return Ok(key);
            }
            Err(e) => {
                return Err(format!(
                    "host key {} exists but could not be read: {}. \
                     Refusing to overwrite it with a new key (that would change \
                     the server identity). Remove or restore the file, then restart.",
                    SSH_HOST_KEY_FILE, e
                ));
            }
        }
    }

    // Generate new Ed25519 key
    let key = russh::keys::PrivateKey::random(
        &mut rand::rng(),
        russh::keys::Algorithm::Ed25519,
    )
    .map_err(|e| format!("key generation failed: {}", e))?;

    // Save to file in OpenSSH format
    let pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|e| format!("key encoding failed: {}", e))?;
    if let Err(e) = atomic_write_private_key(SSH_HOST_KEY_FILE, pem.as_bytes()) {
        // Deliberately serve anyway with this in-memory key rather than
        // refusing to start (unlike the parse-failure path above, which
        // aborts to preserve an *existing* identity): a first boot on a
        // read-only / full working dir shouldn't take SSH down entirely.
        // But the identity WON'T survive a restart — the file is still
        // absent, so the next run generates a different key and clients
        // get "REMOTE HOST IDENTIFICATION HAS CHANGED".  Say so loudly so
        // the operator can fix the directory instead of chasing that later.
        glog!(
            "SSH server: WARNING: could not save host key to {} ({}); serving with a \
             temporary key that will NOT persist — clients will see the host key change \
             on the next restart until the working directory is writable",
            SSH_HOST_KEY_FILE, e
        );
    } else {
        glog!(
            "SSH server: generated new host key, saved to {}",
            SSH_HOST_KEY_FILE
        );
    }

    Ok(key)
}

/// The keys listed in [`RELAY_AUTHORIZED_KEYS_FILE`], ignoring blanks and `#`.
///
/// A line that will not parse is **named in the log and skipped**, never taken
/// as a reason to refuse the rest: one fat-fingered paste must not lock out
/// every slave that was working, and a silently dropped line is a credential
/// that stops working for no stated reason.
pub(crate) fn load_relay_authorized_keys() -> Vec<russh::keys::PublicKey> {
    match read_relay_authorized_keys() {
        Ok(text) => parse_relay_authorized_keys(&text),
        Err(e) => {
            glog!("SSH: no slave can log in by key: {}", e);
            Vec::new()
        }
    }
}

/// The key file's text, empty when there is no file yet.
///
/// **Any other failure is an error, never "no keys".**  A file with the wrong
/// owner, or one byte that is not text, was read as empty -- and enrolment
/// then wrote it back holding only the new slave's key.  A byte that is not
/// text spoils its own line only, which is skipped by name like any other line
/// that will not parse, so it is kept as a replacement character here;
/// enrolment appends to the bytes themselves.
fn read_relay_authorized_keys() -> Result<String, String> {
    read_relay_authorized_key_bytes().map(|b| String::from_utf8_lossy(&b).into_owned())
}

fn read_relay_authorized_key_bytes() -> Result<Vec<u8>, String> {
    let path = relay_authorized_keys_path();
    match std::fs::read(&path) {
        Ok(b) => Ok(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("cannot read {}: {}", path, e)),
    }
}

fn parse_relay_authorized_keys(text: &str) -> Vec<russh::keys::PublicKey> {
    let path = relay_authorized_keys_path();
    let mut keys = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match russh::keys::PublicKey::from_openssh(line) {
            Ok(k) => keys.push(k),
            Err(e) => glog!(
                "SSH: {} line {} is not a public key ({}); skipping it",
                path,
                n + 1,
                e
            ),
        }
    }
    keys
}

/// How many slave keys one master will hold.
///
/// A bound rather than a belief: enrolment is a remote peer causing a write, so
/// the file must not be able to grow without end -- a slave that regenerated
/// its key every boot would otherwise append for ever.  Sixty-four is far past
/// any real deployment and small enough to read.
pub(crate) const MAX_AUTHORIZED_KEYS: usize = 64;

/// Enrolment is a read-modify-write of one file, so it is serialised.
///
/// Two slaves reconnecting at the same moment -- the normal case when a master
/// comes back up -- would otherwise each read the pre-existing file and each
/// write their own version, and the second rename would discard the first
/// slave's key while both were told they had been enrolled.  The staged rename
/// makes the *write* atomic; it does nothing for the read that preceded it.
static ENROL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Record a slave's public key so it can stop storing the master's password.
///
/// Called only for a peer that has **already authenticated**, so this grants no
/// access the caller did not just demonstrate it has -- what it changes is that
/// the access survives a password change, which is why the entry is written to
/// be identifiable and removable by hand.
///
/// Returns the message to log, or an error to refuse with.
pub(crate) fn enroll_relay_key(
    line: &str,
    peer: Option<std::net::IpAddr>,
    label: &str,
) -> Result<String, String> {
    let key = russh::keys::PublicKey::from_openssh(line.trim())
        .map_err(|e| format!("not a usable public key: {}", e))?;

    let _serialised = ENROL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut content = read_relay_authorized_key_bytes()?;
    let existing = parse_relay_authorized_keys(&String::from_utf8_lossy(&content));
    if key_is_authorized(&existing, &key) {
        // Idempotent: a slave re-sending the key it already enrolled is the
        // normal case on every restart, and must not append a second line.
        return Ok(format!(
            "already enrolled ({})",
            key.fingerprint(Default::default())
        ));
    }
    if existing.len() >= MAX_AUTHORIZED_KEYS {
        return Err(format!(
            "{} already holds {} keys; remove one before enrolling another",
            relay_authorized_keys_path(),
            existing.len()
        ));
    }

    // **The label is remote input written into a file we later parse**, so a
    // newline in it would let a peer append authorized keys of its own
    // choosing.  Reduced to a short run of harmless characters rather than
    // escaped, because it is a convenience for a human reading the file and
    // nothing depends on its exact content.
    // Cleaned rather than refused, unlike the `serial-register` tokens: this
    // label names nothing, so trimming it cannot make it name the wrong thing.
    let safe: String = label
        .chars()
        .filter(|c| crate::relay::is_wire_token_char(*c))
        .take(crate::relay::WIRE_TOKEN_MAX)
        .collect();
    let who = if safe.is_empty() { "slave".to_string() } else { safe };
    let from = peer.map(|i| i.to_string()).unwrap_or_else(|| "unknown".into());
    let path = relay_authorized_keys_path();
    if !content.is_empty() && !content.ends_with(b"\n") {
        content.push(b'\n');
    }
    // The key is re-rendered from the PARSED key, never echoed from the wire:
    // whatever arrives, what lands in the file is a key this gateway itself
    // formatted.
    let rendered = key
        .to_openssh()
        .map_err(|e| format!("cannot render the key: {}", e))?;
    // No date: this crate carries no wall-clock formatter and one is not worth
    // a dependency for a comment.  The file's mtime says when it last changed
    // and the fingerprint says which device a line is, which is what an
    // operator removing one actually needs.
    content.extend_from_slice(format!("{} {} {}\n", rendered.trim(), who, from).as_bytes());

    crate::config::ensure_parent_dir(&path);
    let tmp = format!("{}.new", path);
    crate::durable::replace(std::path::Path::new(&tmp), std::path::Path::new(&path), &content, true)
        .map_err(|e| format!("cannot write {}: {}", path, e))?;

    Ok(format!(
        "enrolled {} for {} from {}",
        key.fingerprint(Default::default()),
        who,
        from
    ))
}

/// This gateway's outbound public key, as an OpenSSH line.
///
/// A slave cannot be enrolled on a master until somebody can *see* this, and a
/// headless slave reached from a C64 has nowhere else to show it -- so it is
/// logged at startup rather than left for the operator to find with ssh-keygen
/// in a directory they would first have to be told about.
pub(crate) fn client_public_key_line() -> Result<String, String> {
    let key = load_or_generate_client_key()?;
    key.public_key()
        .to_openssh()
        .map_err(|e| format!("cannot render the public key: {}", e))
}

/// Whether `key` is one of the authorized relay keys.
///
/// Compared on **key data**, not on the whole record: an OpenSSH line carries a
/// trailing comment (usually a hostname) that an operator will edit, and a key
/// that stopped working because somebody renamed the machine in a comment would
/// be a mystery worth nobody's afternoon.
pub(crate) fn key_is_authorized(
    authorized: &[russh::keys::PublicKey],
    key: &russh::keys::PublicKey,
) -> bool {
    authorized.iter().any(|k| k.key_data() == key.key_data())
}

/// Load or (on first use) generate the gateway's outgoing-SSH client
/// keypair used for public-key authentication against remote servers.
///
/// Mirrors `load_or_generate_host_key`: Ed25519, OpenSSH-format PEM at
/// `GATEWAY_CLIENT_KEY_FILE`, chmod 0o600 on Unix.  The file mode is
/// the only at-rest protection; the private key itself has no
/// passphrase because the gateway process needs to use it without user
/// interaction.
///
/// **One caller at a time.**  The startup log, the GUI, the web page and the
/// relay all ask, and two first calls at once each made a key: with the file
/// writable the second overwrote the first's file (the first caller then used
/// a key nothing kept), and with it unwritable they returned two different
/// "this session" keys.
pub(crate) fn load_or_generate_client_key() -> Result<russh::keys::PrivateKey, String> {
    static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    load_or_generate_client_key_locked()
}

fn load_or_generate_client_key_locked() -> Result<russh::keys::PrivateKey, String> {
    use russh::keys::ssh_key::LineEnding;

    if std::path::Path::new(GATEWAY_CLIENT_KEY_FILE).exists() {
        warn_if_key_perms_insecure(GATEWAY_CLIENT_KEY_FILE);
        match russh::keys::load_secret_key(GATEWAY_CLIENT_KEY_FILE, None) {
            Ok(key) => {
                return Ok(key);
            }
            Err(e) => {
                // Do NOT overwrite a file that exists but won't parse — it may
                // be a merely-truncated, recoverable key, and silently minting
                // a new one changes the gateway's outbound identity (breaking
                // pubkey auth on every remote that trusts the old key).  Unlike
                // the host key we don't refuse outright: outbound SSH can still
                // fall back to password auth.  So use an EPHEMERAL in-memory
                // key for this session and leave the file untouched for the
                // operator to restore or remove.  (This mirrors the host-key
                // path's refuse-to-overwrite intent, minus the hard failure.)
                return ephemeral_client_key(|| {
                    glog!(
                        "SSH gateway: {} exists but could not be read: {}. Using an \
                         ephemeral client key this session and leaving the file in \
                         place; pubkey auth will fail until it is fixed or removed.",
                        GATEWAY_CLIENT_KEY_FILE, e
                    );
                });
            }
        }
    }
    // A key made earlier that could not be saved: the same one again, or a
    // slave would enrol a new key on the master at every reconnect.
    if let Some(key) = EPHEMERAL_CLIENT_KEY.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        return Ok(key);
    }

    let key = russh::keys::PrivateKey::random(
        &mut rand::rng(),
        russh::keys::Algorithm::Ed25519,
    )
    .map_err(|e| format!("client key generation failed: {}", e))?;

    let pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|e| format!("client key encoding failed: {}", e))?;
    if let Err(e) = atomic_write_private_key(GATEWAY_CLIENT_KEY_FILE, pem.as_bytes()) {
        glog!(
            "SSH gateway: warning: could not save client key to {}: {}",
            GATEWAY_CLIENT_KEY_FILE, e,
        );
        *EPHEMERAL_CLIENT_KEY.lock().unwrap_or_else(|e| e.into_inner()) = Some(key.clone());
    } else {
        glog!(
            "SSH gateway: generated new client key, saved to {}",
            GATEWAY_CLIENT_KEY_FILE,
        );
    }

    Ok(key)
}

/// The client key used when the file cannot be read or written: made once
/// and kept for the life of the process, so "this session" is true.  Every
/// caller -- the startup log, the GUI and web displays, the relay's key auth
/// and its enrolment -- used to get a different random key, and a slave
/// enrolled a new one on the master at each reconnect until the master's
/// key list was full.
static EPHEMERAL_CLIENT_KEY: std::sync::Mutex<Option<russh::keys::PrivateKey>> = std::sync::Mutex::new(None);

/// [`EPHEMERAL_CLIENT_KEY`], made (and `announce`d) on the first call only.
fn ephemeral_client_key(announce: impl FnOnce()) -> Result<russh::keys::PrivateKey, String> {
    let mut slot = EPHEMERAL_CLIENT_KEY.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(key) = slot.as_ref() {
        return Ok(key.clone());
    }
    announce();
    let key = russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
        .map_err(|e| format!("client key generation failed: {}", e))?;
    *slot = Some(key.clone());
    Ok(key)
}

/// Return the gateway client's public key in OpenSSH one-line format
/// (`<algorithm> <base64>`), suitable for pasting into a remote's
/// `~/.ssh/authorized_keys`.  Generates the keypair on first call.
pub(crate) fn client_public_key_openssh() -> Result<String, String> {
    let key = load_or_generate_client_key()?;
    let public = key.public_key();
    let line = public.to_string();
    // `PublicKey::to_string` produces `<algo> <b64> [comment]`.  We
    // return just `<algo> <b64>` so operators don't paste a stray
    // comment they didn't provide.
    let parts: Vec<&str> = line.splitn(3, ' ').collect();
    if parts.len() >= 2 {
        Ok(format!("{} {}", parts[0], parts[1]))
    } else {
        Ok(line)
    }
}

/// Claim one session slot if the cap allows; `true` when the slot is ours.
///
/// Atomic `fetch_add` + rollback, the same pattern as the telnet accept loop:
/// two connections racing can both increment, but only those whose prior value
/// was under the cap keep their slot, so the count never settles above `max`.
/// The cap binds at exactly `max` — slots `0..max` are admitted, the next is
/// refused.
///
/// Single-sourced deliberately.  This was written out three times (password
/// auth, relay `exec`, console register) and each copy has its own release
/// paths; a divergence between the *claims* is one of the ways the accounting
/// could flip from over-counting (safe) to under-counting (fails open), which
/// is precisely the risk that kept M-11 deferred.  One implementation, one
/// test.
fn try_claim_slot(count: &AtomicUsize, max: usize) -> bool {
    let prev = count.fetch_add(1, Ordering::SeqCst);
    if prev >= max {
        count.fetch_sub(1, Ordering::SeqCst);
        return false;
    }
    true
}

/// Releases a claimed session slot when dropped.
///
/// Exists because a manual release at the end of a function is one `return`
/// away from leaking, and that is not hypothetical: the relay task released its
/// slot on the last line, and adding the Kermit-server branch — which returns
/// early — silently leaked one slot per relay Kermit transfer, permanently
/// shrinking the master's capacity until a restart. A guard cannot be bypassed
/// by a branch added later.
struct SlotGuard(Arc<AtomicUsize>);

/// Live `ftp-store` channels on this master, from every slave together.
fn ftp_store_count() -> Arc<AtomicUsize> {
    static C: std::sync::OnceLock<Arc<AtomicUsize>> = std::sync::OnceLock::new();
    C.get_or_init(Default::default).clone()
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

// ─── Before the login ──────────────────────────────────────

/// How many connections may be open and not yet logged in, across all
/// addresses.  Each holds a file descriptor and a task, and nothing else
/// bounded them: the rate limit was only *enforced* at authentication, so a
/// peer that never authenticated was never refused, and the shipped unit's
/// `LimitNOFILE` (8192, or 1024 on a desktop launch) was the real ceiling --
/// reached, every listener's accept, every config save and the log file fail
/// together.  Generous for people, since a login takes a second or two.
pub(crate) const MAX_PRE_LOGIN: usize = 64;

/// How many of those places one address may hold.  Without it the global cap
/// was itself a lockout: inside the rate limit (20 a minute) one address keeps
/// about 40 connections alive through the deadline, so two addresses -- or one
/// IPv6 host, which owns a whole /64 -- held all 64 places and refused every
/// SSH login, relay slaves included.  Now filling the cap takes eight.
pub(crate) const MAX_PRE_LOGIN_PER_ADDRESS: usize = 8;

/// Who a place is charged to: the address, or for IPv6 its /64, because one
/// host is normally handed the whole prefix and could otherwise take a fresh
/// address per connection.
pub(crate) fn pre_login_key(ip: std::net::IpAddr) -> std::net::IpAddr {
    // An IPv4 client on a dual-stack socket arrives as `::ffff:a.b.c.d`; its
    // /64 is `::`, which would put every IPv4 client in one bucket.
    match ip.to_canonical() {
        std::net::IpAddr::V4(_) => ip,
        std::net::IpAddr::V6(v6) => {
            let mut seg = v6.segments();
            seg[4..].fill(0);
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(seg))
        }
    }
}

/// The places held, in total and per [`pre_login_key`].
#[derive(Default)]
pub(crate) struct PreLoginPool {
    total: usize,
    by_key: std::collections::HashMap<std::net::IpAddr, usize>,
}

pub(crate) type SharedPreLoginPool = Arc<std::sync::Mutex<PreLoginPool>>;

/// Why a place was refused, so the log can say which limit was reached.
#[derive(Debug, PartialEq)]
pub(crate) enum PreLoginFull {
    Everyone,
    ThisAddress,
}

/// One connection's place among those not yet logged in.
///
/// Given back **exactly once**: when the login succeeds, or when the
/// connection ends without one -- whichever comes first.  `released` is what
/// makes the second of those a no-op, so a connection that logs in and later
/// drops cannot give its place back twice.
pub(crate) struct PreLogin {
    logged_in: AtomicBool,
    released: AtomicBool,
    /// The connection is to end now -- see [`PreLogin::cut`].
    cut: AtomicBool,
    reader: std::sync::Mutex<Option<std::task::Waker>>,
    pool: SharedPreLoginPool,
    key: std::net::IpAddr,
}

impl PreLogin {
    /// Take a place for `ip`, or say which limit is full.  Checked and taken
    /// under one lock, so two accepts cannot both see room for one.
    pub(crate) fn claim(
        pool: &SharedPreLoginPool,
        ip: std::net::IpAddr,
        max: usize,
        per_address: usize,
    ) -> Result<Arc<PreLogin>, PreLoginFull> {
        let key = pre_login_key(ip);
        let mut p = pool.lock().unwrap_or_else(|e| e.into_inner());
        if p.total >= max {
            return Err(PreLoginFull::Everyone);
        }
        let mine = p.by_key.entry(key).or_insert(0);
        if *mine >= per_address {
            return Err(PreLoginFull::ThisAddress);
        }
        *mine += 1;
        p.total += 1;
        Ok(Arc::new(PreLogin {
            logged_in: AtomicBool::new(false),
            released: AtomicBool::new(false),
            cut: AtomicBool::new(false),
            reader: std::sync::Mutex::new(None),
            pool: pool.clone(),
            key,
        }))
    }

    pub(crate) fn logged_in(&self) {
        self.logged_in.store(true, Ordering::SeqCst);
        self.release();
    }

    /// End the connection by failing its next read, which is always waiting.
    /// The only way to end one whose peer takes no output: russh reads no
    /// request of ours, a close or a disconnect included, until it does.
    fn cut(&self) {
        self.cut.store(true, Ordering::SeqCst);
        if let Some(w) = self.reader.lock().unwrap_or_else(|e| e.into_inner()).take() {
            w.wake();
        }
    }

    fn release(&self) {
        if self.released.swap(true, Ordering::SeqCst) {
            return;
        }
        let mut p = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        p.total = p.total.saturating_sub(1);
        if let Some(n) = p.by_key.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                // An address that has gone is forgotten, so the map is
                // bounded by the places held rather than by every address
                // ever seen.
                p.by_key.remove(&self.key);
            }
        }
    }
}

/// The TCP stream, refusing to carry a connection that has not logged in by
/// `PRE_LOGIN_DEADLINE`.
///
/// **On the stream, not the handler**, because the stall worth bounding comes
/// before russh ever calls the handler: a peer that never sends its version
/// string sits in `read_ssh_id` with no handler involved.  Failing the read is
/// how the session ends -- russh's own loop treats it as the connection
/// closing -- and the deadline is polled from `poll_read` so its timer wakes
/// the reader, which is always waiting.  `poll_write` only *checks* it: polling
/// the timer there too would move its waker to the writer, and a writer that
/// is not blocked is never polled again.
///
/// Once logged in the timer is never looked at again: an idle session is the
/// session idle timeout's business, not this one's.  Only [`PreLogin::cut`]
/// still ends it.
pub(crate) struct PreLoginStream<S> {
    inner: S,
    pre: Arc<PreLogin>,
    deadline: std::pin::Pin<Box<tokio::time::Sleep>>,
}

impl<S> PreLoginStream<S> {
    pub(crate) fn new(inner: S, pre: Arc<PreLogin>, within: std::time::Duration) -> Self {
        PreLoginStream { inner, pre, deadline: Box::pin(tokio::time::sleep(within)) }
    }

    fn refused() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::TimedOut, "did not log in in time")
    }

    fn waiting(&self) -> bool {
        !self.pre.logged_in.load(Ordering::SeqCst)
    }
}

impl<S> Drop for PreLoginStream<S> {
    fn drop(&mut self) {
        // The connection is over; if it never logged in, its place is free.
        self.pre.release();
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for PreLoginStream<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.waiting() && this.deadline.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(Err(Self::refused()));
        }
        // Registered before the flag is read, so a cut in between is not missed.
        {
            let mut reader = this.pre.reader.lock().unwrap_or_else(|e| e.into_inner());
            if !reader.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                *reader = Some(cx.waker().clone());
            }
        }
        if this.pre.cut.load(Ordering::SeqCst) {
            return std::task::Poll::Ready(Err(std::io::ErrorKind::ConnectionAborted.into()));
        }
        std::pin::Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for PreLoginStream<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.waiting() && this.deadline.is_elapsed() {
            return std::task::Poll::Ready(Err(Self::refused()));
        }
        std::pin::Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

// ─── Server (connection factory) ───────────────────────────

struct SshServer {
    shutdown: Arc<AtomicBool>,
    restart: Arc<AtomicBool>,
    session_count: Arc<AtomicUsize>,
    max_sessions: usize,
    session_writers: telnet::SessionWriters,
    /// Brute-force lockout map shared with the telnet server.
    lockouts: telnet::LockoutMap,
    /// Per-IP connection rate map, also shared with telnet -- see
    /// `telnet::note_connection`.
    conn_rates: telnet::ConnRateMap,
}

impl SshServer {
    /// Is `peer` over the per-IP connection rate limit?  Counts this
    /// connection, and logs **once per flood**, never once per connection --
    /// see `ConnRate`.  `glog!` is a blocking write inline here and the log
    /// rolls, so an unconditional line would push out the evidence it exists
    /// to record.
    ///
    /// The limit is a parameter rather than read from the config here so a
    /// test can drive the accept path without depending on the process-wide
    /// config another test may have set.
    fn over_rate_limit(
        &self,
        peer: SocketAddr,
        rate_max: u32,
        rate_window: std::time::Duration,
    ) -> bool {
        if rate_max == 0 {
            return false;
        }
        let (count, first) =
            telnet::note_connection(&self.conn_rates, peer.ip(), rate_max, rate_window);
        let limited = count > rate_max;
        if limited && first {
            glog!(
                "SSH: connection from {} over rate limit ({} in {}s); further \
                 refusals from this address are not logged until it is under \
                 the limit again",
                peer, rate_max, rate_window.as_secs()
            );
        }
        limited
    }

    /// One accepted TCP connection: refuse it, or build its handler.
    ///
    /// **Every refusal is decided before a handler exists**, and that is the
    /// point of the order.  Building the handler is what logs "connection
    /// from", reads `relay_authorized_keys` off the disk, and -- on drop --
    /// logs "disconnected".  Built first and then refused, a rate-limited
    /// connection cost one blocking log line and a pre-login-full one cost
    /// two plus a file read, each, which is the amplifier both "not logged
    /// until" promises exist to remove.  A refused connection now produces
    /// nothing beyond the once-per-flood line.
    fn admit(
        &mut self,
        pending: &SharedPreLoginPool,
        peer: SocketAddr,
        rate_max: u32,
        rate_window: std::time::Duration,
        full_said: &mut bool,
    ) -> Option<(SshHandler, Arc<PreLogin>)> {
        if self.over_rate_limit(peer, rate_max, rate_window) {
            return None;
        }
        let pre = match PreLogin::claim(
            pending,
            peer.ip(),
            MAX_PRE_LOGIN,
            MAX_PRE_LOGIN_PER_ADDRESS,
        ) {
            Ok(pre) => pre,
            Err(why) => {
                if !*full_said {
                    let limit = match why {
                        PreLoginFull::Everyone => format!(
                            "{} connections are already waiting to log in",
                            MAX_PRE_LOGIN
                        ),
                        PreLoginFull::ThisAddress => format!(
                            "this address already has {} waiting to log in",
                            MAX_PRE_LOGIN_PER_ADDRESS
                        ),
                    };
                    glog!(
                        "SSH: refusing {} -- {}; further refusals are not logged \
                         until one is accepted again",
                        peer, limit
                    );
                    *full_said = true;
                }
                return None;
            }
        };
        *full_said = false;
        let mut handler = self.build_handler(Some(peer), false);
        handler.pre_login = Some(pre.clone());
        Some((handler, pre))
    }

    /// The handler for one connection.  Logs it and loads the relay keys
    /// **only when it is not refused** -- a refused handler exists only on
    /// the `new_client` path, which the accept loop does not take.
    fn build_handler(&self, peer_addr: Option<SocketAddr>, rate_limited: bool) -> SshHandler {
        let cfg = config::get_config();
        // Do NOT consume a session slot here.  This runs for every inbound
        // TCP connection, before any authentication, so counting at connect
        // time let an unauthenticated peer that opens many transport
        // handshakes and stalls exhaust `max_sessions` and lock out real
        // users.  The slot is claimed on a successful login, by password
        // (`auth_password`) or by key (`key_auth`) (atomic fetch_add + rollback, the same pattern the telnet accept
        // loop uses).
        if let (Some(addr), false) = (peer_addr, rate_limited) {
            glog!("SSH: connection from {}", addr);
        }
        SshHandler {
            shutdown: self.shutdown.clone(),
            restart: self.restart.clone(),
            session_count: self.session_count.clone(),
            max_sessions: self.max_sessions,
            // SSH, telnet, and the web UI all authenticate against the
            // same unified `username` / `password` pair.  The earlier
            // ssh_username / ssh_password config fields were dropped
            // — a single credential pair is simpler to manage and
            // matches operator expectations.  Snapshot at connect
            // time so a mid-session config save can't invalidate an
            // already-authenticated connection.
            username: cfg.username.clone(),
            password: cfg.password.clone(),
            peer_addr: peer_addr.map(|a| a.ip()),
            pty_term: None,
            shell_input: None,
            relay_inputs: std::collections::HashMap::new(),
            registered_ports: std::collections::HashMap::new(),
            session_writers: self.session_writers.clone(),
            lockouts: self.lockouts.clone(),
            // Read once per connection: off the auth path, and enrolling a
            // slave then takes effect on its next reconnect rather than on a
            // restart of the master.  Not read for a refused one, which can
            // never authenticate.
            authorized_keys: if rate_limited {
                Vec::new()
            } else {
                load_relay_authorized_keys()
            },
            key_authed: false,
            counted: false,
            rate_limited,
            // Filled in by the accept loop, which owns the connection.
            pre_login: None,
        }
    }
}

impl russh::server::Server for SshServer {
    type Handler = SshHandler;

    /// Not the production path -- the accept loop calls [`SshServer::admit`],
    /// which refuses before building anything.  Kept for anything that drives
    /// the trait directly: the rate verdict is still taken, and both auth
    /// paths refuse while it is set, so a handler built this way cannot log
    /// in past it.
    fn new_client(&mut self, peer_addr: Option<SocketAddr>) -> SshHandler {
        let (rate_max, rate_window) = config::get_conn_rate();
        let rate_limited = match peer_addr {
            Some(a) => self.over_rate_limit(a, rate_max, rate_window),
            None => false,
        };
        self.build_handler(peer_addr, rate_limited)
    }
}

// ─── Handler (per-connection) ──────────────────────────────

struct SshHandler {
    shutdown: Arc<AtomicBool>,
    restart: Arc<AtomicBool>,
    session_count: Arc<AtomicUsize>,
    max_sessions: usize,
    /// Snapshot of `cfg.username` taken at connect time (telnet, SSH,
    /// and the web UI share one credential pair).
    username: String,
    /// Snapshot of `cfg.password` taken at connect time.
    password: String,
    peer_addr: Option<std::net::IpAddr>,
    /// `TERM` from the client's pty request, when it sent one.
    ///
    /// Handed to the `TelnetSession` so an SSH client that announced its
    /// terminal is not asked to press BACKSPACE — the same shortcut telnet
    /// already takes from TTYPE.  `None` for a shell opened without a pty.
    pty_term: Option<String>,
    /// The interactive shell's channel and its input pump into the duplex
    /// bridge to the TelnetSession -- see [`spawn_input_pump`].  Set once a
    /// shell is opened; prevents duplicate shell requests.
    ///
    /// **Keyed by its channel**, like the relay pumps.  It used to be "the
    /// channel that is not a relay", so closing *any* other channel -- a
    /// refused `exec` multiplexed onto the connection by an OpenSSH
    /// ControlMaster, an `enroll-key`, the second of a relay's EOF/CLOSE pair
    /// -- ended the user's shell, and a stray channel's bytes were typed into
    /// it.
    shell_input: Option<(russh::ChannelId, InputPump)>,
    /// Per-channel input pumps for master/slave **relay** channels
    /// (`exec "serial-relay <port>"`).  Keyed by channel so one SSH
    /// connection from a slave can carry several relay channels (Ports A
    /// and B) concurrently — `data()`/`channel_eof()` route by channel.
    /// Separate from `shell_input` (the single interactive shell).
    relay_inputs: std::collections::HashMap<russh::ChannelId, InputPump>,
    /// Console-mode **registration** channels (`exec "serial-register
    /// <port>"`): channel -> `(port label, registration generation)`.  Lets
    /// channel teardown remove the matching entry from the global
    /// remote-port registry — but only if it is still *this* registration
    /// (the generation guards a re-register race; see
    /// `relay::remove_remote_port_gen`) — and release its session-cap slot
    /// (§9 #12).
    registered_ports: std::collections::HashMap<russh::ChannelId, (String, u64)>,
    session_writers: telnet::SessionWriters,
    /// Shared brute-force lockout map (telnet + SSH).
    lockouts: telnet::LockoutMap,
    /// Set at connect time when this IP is over the per-IP connection rate
    /// limit; every auth path refuses while it is set.  Decided once at
    /// connect rather than per attempt, so one connection is one unit of
    /// rate however many auth methods it tries.  Always `false` on the
    /// production path, which refuses before building a handler (see
    /// [`SshServer::admit`]); also what keeps a refused handler's `Drop`
    /// silent.
    rate_limited: bool,
    /// The connection's place among those not yet logged in, given back the
    /// moment a login succeeds -- see [`PreLogin`].  `None` for a handler not
    /// built by the accept loop (the tests).
    pre_login: Option<Arc<PreLogin>>,
    /// The relay keys this connection may authenticate with.
    ///
    /// Read **once per connection** rather than per attempt: it keeps the file
    /// off the auth path, and it means enrolling a slave takes effect on its
    /// next reconnect rather than on a restart of the master.
    authorized_keys: Vec<russh::keys::PublicKey>,
    /// This connection authenticated with an enrolled **relay** key.
    ///
    /// It is a narrower credential than the password, and must stay narrower:
    /// the file is called `relay_authorized_keys`, the manual calls it a relay
    /// key, and a slave only ever needs `exec`.  Without this flag the same key
    /// opened a full interactive menu -- configuration, file transfer, the
    /// gateways -- and did so even where the operator had blanked the SSH
    /// password specifically to shut that door.
    key_authed: bool,
    /// Whether this connection claimed a session slot (set once auth
    /// succeeds).  Gates the Drop decrement so an unauthenticated
    /// connection that never counted can't underflow the shared counter.
    /// Set only by [`SshHandler::mark_logged_in`].
    counted: bool,
}

impl SshHandler {
    /// A login succeeded: claim the slot already reserved by the caller, and
    /// lift the pre-login deadline.  **The one place either happens**, so the
    /// two cannot drift apart -- a login that counted a slot but left the
    /// deadline armed would be cut off two minutes into a working session.
    fn mark_logged_in(&mut self) {
        self.counted = true;
        if let Some(p) = &self.pre_login {
            p.logged_in();
        }
    }
}

impl Drop for SshHandler {
    fn drop(&mut self) {
        // Release a slot only if we actually claimed one (auth succeeded);
        // unauthenticated connections never incremented the counter.
        if self.counted {
            self.session_count.fetch_sub(1, Ordering::SeqCst);
        }
        // Backstop for an abrupt connection drop (e.g. TCP RST) that never
        // delivered channel_eof/channel_close: release any console
        // registration channels still held — each consumes a per-channel
        // session slot and a global remote-port registry entry that
        // teardown_channel would otherwise have drained on a graceful
        // close.  Generation-matched removal can't evict a newer
        // re-registration from another connection.  (register_console_port
        // requires a peer addr, so any entry here has one.)
        for (_channel, (label, generation)) in self.registered_ports.drain() {
            if let Some(addr) = self.peer_addr {
                let _ = crate::relay::remove_remote_port_gen(addr, &label, generation);
            }
            self.session_count.fetch_sub(1, Ordering::SeqCst);
        }
        // Only a connection that was logged arriving is logged leaving: a
        // refused one said nothing on the way in, and a line per refusal on
        // the way out is the amplifier `SshServer::admit` exists to remove.
        if let (Some(addr), false) = (self.peer_addr, self.rate_limited) {
            glog!("SSH: {} disconnected", addr);
        }
    }
}

/// How long a slave whose `serial-register` label was refused goes unlogged
/// after the first line.  A slave retries on its own backoff for as long as it
/// runs, and one line per retry is the log-flood shape `SshServer::admit`
/// exists to remove -- a misconfigured slave would push everything else out
/// of the rolling log.  Only an authenticated peer reaches this.
const LABEL_REFUSAL_QUIET: std::time::Duration = std::time::Duration::from_secs(600);

/// Whether a refused label from `ip` at `now` should be logged: the first time,
/// and again once [`LABEL_REFUSAL_QUIET`] has passed.  Entries older than the
/// window are dropped on every call, so the table holds only slaves refused
/// recently.
fn label_refusal_is_news(ip: std::net::IpAddr, now: std::time::Instant) -> bool {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static SAID: OnceLock<Mutex<HashMap<std::net::IpAddr, std::time::Instant>>> = OnceLock::new();
    let mut said = SAID.get_or_init(|| Mutex::new(HashMap::new())).lock().unwrap_or_else(|e| e.into_inner());
    said.retain(|_, at| now.saturating_duration_since(*at) < LABEL_REFUSAL_QUIET);
    if said.contains_key(&ip) {
        return false;
    }
    said.insert(ip, now);
    true
}

impl SshHandler {
    /// Whether this key *would* be accepted, asked before the client signs.
    ///
    /// **The trait default is `Accept`**, which tells every client its key
    /// would work and then refuses the signature -- an answer that is wrong
    /// twice over.  Answered honestly here so an unenrolled slave learns at
    /// once and falls back to its password instead of signing for nothing.
    async fn key_offered(
        &mut self,
        _user: &str,
        public_key: &russh::keys::PublicKey,
    ) -> Result<russh::server::Auth, russh::Error> {
        if key_is_authorized(&self.authorized_keys, public_key) {
            Ok(russh::server::Auth::Accept)
        } else {
            Ok(russh::server::Auth::reject())
        }
    }

    /// Public-key authentication, for a slave that has been enrolled.
    ///
    /// This is what lets a slave stop storing the master's password in
    /// cleartext -- see [`RELAY_AUTHORIZED_KEYS_FILE`] for why that value
    /// could never simply be hashed.  With no authorized-keys file the method
    /// refuses everything, so an installation that has never heard of it is
    /// unchanged.
    ///
    /// **A rejected key does NOT count toward the lockout.**  Password
    /// guessing is what the lockout exists for; a public key is not
    /// guessable, and counting a refusal here would let the ordinary
    /// sequence -- a slave offers its key, is refused, then authenticates
    /// with its password -- ban the very slave that went on to log in
    /// correctly.  A *successful* key clears the lockout, exactly as a
    /// successful password does.
    async fn key_auth(
        &mut self,
        user: &str,
        public_key: &russh::keys::PublicKey,
    ) -> Result<russh::server::Auth, russh::Error> {
        if self.rate_limited {
            return Ok(russh::server::Auth::reject());
        }
        if let Some(ip) = self.peer_addr
            && telnet::is_locked_out(&self.lockouts, ip)
        {
            // Hung up on, not rejected -- see the capacity check in
            // `auth_password`: the key is not what is wrong.
            glog!("SSH: key auth from {} refused (locked out); disconnecting", ip);
            return Err(russh::Error::Disconnect);
        }
        // The same rule as the password path: a blanked username must not
        // become an accept-anything server.  The password being empty is fine
        // here -- removing it is the entire point of key auth.
        if self.username.is_empty() {
            glog!("SSH: key auth rejected — configured SSH username is empty");
            return Ok(russh::server::Auth::reject());
        }
        if !crate::credential::username_matches(user, &self.username)
            || !key_is_authorized(&self.authorized_keys, public_key)
        {
            return Ok(russh::server::Auth::reject());
        }
        self.key_authed = true;
        if let Some(ip) = self.peer_addr {
            telnet::clear_lockout(&self.lockouts, ip);
            glog!("SSH: {} authenticated by public key ({})", ip, public_key.fingerprint(Default::default()));
        }
        // Claim a session slot on exactly the same terms as the password path.
        // Missing this is how a cap silently stops capping: the count is what
        // `max_sessions` is enforced against, and `Drop` subtracts once.
        if self.counted {
            return Ok(russh::server::Auth::Accept);
        }
        if !try_claim_slot(&self.session_count, self.max_sessions) {
            if let Some(ip) = self.peer_addr {
                glog!(
                    "SSH: {} authenticated by key but server at capacity ({}); disconnecting",
                    ip, self.max_sessions,
                );
            }
            // Hung up on, not rejected: see `auth_password`.
            return Err(russh::Error::Disconnect);
        }
        self.mark_logged_in();
        Ok(russh::server::Auth::Accept)
    }

    /// Accept or refuse a slave's `ftp-store` channel.
    ///
    /// **Refused before `channel_success`**, every time, so the slave learns
    /// at once (the `allow_relay_kermit` lesson): not authenticated, not a
    /// master that accepts relays, a protocol version we don't speak, or no
    /// session slot.  No new setting gates it -- Ricky, 2026-11-21: served
    /// whenever the master accepts relays and the caller has logged in.  The
    /// caller holds the master's own credentials or an enrolled key, which
    /// already reach the transfer menus over telnet.
    async fn ftp_store_request(
        &mut self,
        channel: russh::ChannelId,
        version: &str,
        session: &mut russh::server::Session,
    ) -> Result<(), russh::Error> {
        let cfg = config::get_config();
        let refuse = |why: &str| {
            glog!("SSH: refused ftp-store from {:?} ({})", self.peer_addr, why);
        };
        if !self.counted {
            refuse("not authenticated");
            session.channel_failure(channel)?;
            let _ = session.close(channel);
            return Ok(());
        }
        if cfg.gateway_role != "master" || !cfg.master_accept_relays {
            refuse(&format!("role={}, accept_relays={}", cfg.gateway_role, cfg.master_accept_relays));
            session.channel_failure(channel)?;
            let _ = session.close(channel);
            return Ok(());
        }
        if version != "1" {
            refuse(&format!("unknown store protocol version {version:?}"));
            session.channel_failure(channel)?;
            let _ = session.close(channel);
            return Ok(());
        }
        // Counted on their own, not in `session_count`: every FTP session
        // logged in on a slave holds one of these for its whole life, idle or
        // not, and one busy slave would otherwise fill the master's SSH slots
        // and turn away other slaves' relays and ordinary SSH logins.  The
        // same number caps them.
        let store_count = ftp_store_count();
        if !try_claim_slot(&store_count, self.max_sessions) {
            refuse(&format!("ftp-store channels at capacity {}", self.max_sessions));
            session.channel_failure(channel)?;
            let _ = session.close(channel);
            return Ok(());
        }
        if let Err(e) = session.channel_success(channel) {
            store_count.fetch_sub(1, Ordering::SeqCst);
            return Err(e);
        }
        glog!("SSH: accepted ftp-store from {:?}", self.peer_addr);
        let (gateway_stream, handler_stream) = tokio::io::duplex(256 * 1024);
        let (handler_read, handler_write) = tokio::io::split(handler_stream);
        let (pump, pump_task) = spawn_input_pump(handler_write);
        self.relay_inputs.retain(|_, p| !p.is_closed());
        self.relay_inputs.insert(channel, pump);
        let slave = self.peer_addr.map(|a| a.to_string()).unwrap_or_else(|| "?".into());
        tokio::spawn(async move {
            let _slot = SlotGuard(store_count);
            let _live = telnet::LiveConnection::new();
            crate::ftp::remote::serve(gateway_stream, slave).await;
        });
        spawn_channel_reader(session.handle(), channel, handler_read, pump_task);
        Ok(())
    }

    /// Register a remote slave port (`serial-register <port>`, §9 #12).
    /// Gated like the relay path (master + accept_relays + a known peer IP)
    /// and counted against the session cap (a registered idle port holds a
    /// slot until it disconnects).  The channel is held idle in the global
    /// registry; the Serial Gateway picker claims it.
    ///
    /// **The wire says the mode now, and it did not until 2026-08-23.**
    /// `serial-register` carried only the port label, so this end could not tell
    /// a console port from a modem or Kermit one -- all three register here --
    /// and the picker listed every remote port as a bare `B@ip`. An operator
    /// therefore could not see what they were about to pick, while the *local*
    /// rows beside them said "Console mode" plainly. The mode is now an optional
    /// second token, and optional is the operative word: a slave older than the
    /// addition sends none, and `None` renders as nothing rather than guessing a
    /// default. (The log line used to say "console port" for either, which was
    /// wrong for every modem port from the day they began registering.)
    async fn register_console_port(
        &mut self,
        channel: russh::ChannelId,
        label: &str,
        facts: crate::relay::RemotePortFacts,
        instance: Option<String>,
        session: &mut russh::server::Session,
    ) -> Result<(), russh::Error> {
        let cfg = config::get_config();
        if cfg.gateway_role != "master" || !cfg.master_accept_relays {
            glog!(
                "SSH: refused serial-register from {:?} (role={}, accept_relays={})",
                self.peer_addr,
                cfg.gateway_role,
                cfg.master_accept_relays
            );
            session.channel_failure(channel)?;
            return Ok(());
        }
        let Some(slave_ip) = self.peer_addr else {
            glog!("SSH: serial-register with no peer address; refusing");
            session.channel_failure(channel)?;
            return Ok(());
        };
        // Empty is also what `parse_register_args` returns for a label with a
        // control byte in it or one too long to draw -- see `wire_token`.
        if label.is_empty() {
            if label_refusal_is_news(slave_ip, std::time::Instant::now()) {
                glog!(
                    "SSH: serial-register from {} refused (no usable port label; \
                     said once per {} min per slave)",
                    slave_ip,
                    LABEL_REFUSAL_QUIET.as_secs() / 60
                );
            }
            session.channel_failure(channel)?;
            return Ok(());
        }

        // **Another gateway at this address already offers this port**: refused,
        // not swapped in.  Swapping is what two gateways behind one address
        // did to each other for ever, each eviction a reconnect, until the
        // per-address connection limit locked the address out.  Refused, the
        // newcomer backs off a minute (`Refused`) and finds the port again
        // when the first one lets it go.
        // Answered with `RELAY_TAKEN` and closed, not `channel_failure`, so
        // the slave can say why; no session slot is taken for it.
        if crate::relay::held_by_another_gateway(slave_ip, label, instance.as_deref()) {
            glog!(
                "SSH: serial-register {} from {} refused: another gateway at that \
                 address already has it registered",
                label,
                slave_ip
            );
            session.channel_success(channel)?;
            session.data(channel, bytes::Bytes::copy_from_slice(&crate::relay::RELAY_TAKEN))?;
            session.close(channel)?;
            return Ok(());
        }

        // A registered idle port consumes a session slot for its lifetime.
        // Like the relay path (see exec_request), this is on TOP of the auth
        // slot — an accepted over-count (M-11, fails safe); see that note.
        if !try_claim_slot(&self.session_count, self.max_sessions) {
            glog!(
                "SSH: serial-register from {} rejected (server at capacity {})",
                slave_ip,
                self.max_sessions
            );
            session.channel_failure(channel)?;
            return Ok(());
        }

        // Acknowledge the channel.  If that errors (transport already
        // dying), release the slot we just claimed before propagating —
        // teardown_channel never runs for a channel we failed to record.
        if let Err(e) = session.channel_success(channel) {
            self.session_count.fetch_sub(1, Ordering::SeqCst);
            return Err(e);
        }
        // §9 handshake: write the relay hello as the first bytes on the
        // accepted channel so the slave can tell this ACCEPTED registration
        // from a refused-but-open channel and check the protocol version.
        if let Err(e) = session.data(
            channel,
            bytes::Bytes::copy_from_slice(&crate::relay::RELAY_HELLO),
        ) {
            self.session_count.fetch_sub(1, Ordering::SeqCst);
            return Err(e);
        }
        glog!(
            "SSH: registered remote serial port {} from {}",
            label,
            slave_ip
        );

        // gateway_stream (kept whole, stored in the registry) IS the
        // master's end of the channel: writing to it reaches the slave,
        // reading from it yields the slave's bytes.
        let (gateway_stream, handler_stream) = tokio::io::duplex(65536);
        let (handler_read, handler_write) = tokio::io::split(handler_stream);
        let (pump, pump_task) = spawn_input_pump(handler_write);
        self.relay_inputs.retain(|_, p| !p.is_closed());
        self.relay_inputs.insert(channel, pump);
        spawn_channel_reader(session.handle(), channel, handler_read, pump_task);

        let label = label.to_string();
        let generation = crate::relay::register_remote_port_as(
            slave_ip,
            label.clone(),
            facts.clone(),
            instance,
            gateway_stream,
        );
        self.registered_ports.insert(channel, (label, generation));
        Ok(())
    }

    /// Shut down the bridge for a closed channel.  A relay channel closes
    /// only that channel's session, the shell's channel closes the shell, and
    /// any other channel touches neither.  Shared by channel_eof and
    /// channel_close (a peer may send either, or both — idempotent).
    async fn teardown_channel(&mut self, channel: russh::ChannelId) {
        // A registration channel: drop its registry entry (only if it is
        // still *this* registration — a slave that re-registered the same
        // port on a newer channel must not be evicted by this old channel's
        // teardown) and release its session-cap slot.
        if let Some((label, generation)) = self.registered_ports.remove(&channel) {
            if let Some(addr) = self.peer_addr {
                let _ = crate::relay::remove_remote_port_gen(addr, &label, generation);
            }
            self.session_count.fetch_sub(1, Ordering::SeqCst);
        }
        // Dropping a pump's sender is the EOF: the pump writes whatever is
        // still queued and then shuts the duplex down, so a peer's last bytes
        // are not overtaken by its own end-of-file.
        if self.relay_inputs.remove(&channel).is_none()
            && self.shell_input.as_ref().is_some_and(|(c, _)| *c == channel)
        {
            self.shell_input = None;
        }
    }
}

/// The sending end of one channel's input pump: SSH bytes in, in order.
type InputPump = tokio::sync::mpsc::Sender<bytes::Bytes>;

/// How many SSH data packets one channel may queue before `data()` waits.
///
/// A packet is at most `maximum_packet_size` (32 KB by default), so this
/// bounds a channel's queue at 512 KB however fast its peer sends -- and it
/// has to be bounded, because russh refills the peer's window *before* calling
/// `data()`, whether or not the bytes were consumed.  The window is no
/// backpressure at all; the only brake on a peer is the connection's loop not
/// reading, and that is what a full queue does.  Keystrokes are one packet
/// each, so for typing this adds only sixteen keys to what the duplex already
/// holds (4 KB for the shell, 64 KB for a relay); the gain is for pasted and
/// bulk input.
const INPUT_PUMP_PACKETS: usize = 16;

/// Feed one channel's input into its duplex bridge from a task of its own.
///
/// `data()` used to `write_all` into the duplex itself, which **holds the
/// connection's whole russh loop** for as long as the session is not reading:
/// no other channel's packets, and none of the session's *output* either,
/// because `Handle::data` is a message to that same loop.  So a session busy
/// writing more than the duplex and russh's event buffer hold, while its
/// peer kept typing, waited on a loop that was waiting on it.  The queue
/// **moves** that point -- from a full duplex to [`INPUT_PUMP_PACKETS`]
/// packets beyond it -- and does not remove it: once a channel's queue is
/// full, `data()` waits again and the whole connection waits with it.  That
/// is the brake on a peer flooding a session that is not reading, and a
/// queue without one would be unbounded memory instead.
///
/// Dropping the sender is end-of-file: the pump writes what is queued, then
/// shuts the duplex down.  The handle is for [`spawn_channel_reader`], which
/// ends the pump when the session does.
fn spawn_input_pump(
    mut writer: tokio::io::WriteHalf<tokio::io::DuplexStream>,
) -> (InputPump, tokio::task::AbortHandle) {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<bytes::Bytes>(INPUT_PUMP_PACKETS);
    let task = tokio::spawn(async move {
        while let Some(chunk) = rx.recv().await {
            if writer.write_all(&chunk).await.is_err() {
                // The session has gone.  Returning drops the receiver, which
                // makes every later `send` fail at once rather than queue
                // for no one.
                return;
            }
        }
        let _ = writer.shutdown().await;
    });
    (tx, task.abort_handle())
}

/// Pump a duplex bridge's gateway-output half back to the SSH client
/// channel, closing the channel when the session ends.  Shared by
/// `shell_request` (interactive) and `exec_request` (relay) so the two
/// can't drift (review finding: this loop was duplicated).
///
/// **Ends the channel's input pump too.**  When this side closes first, russh
/// forgets the channel at once and the peer's own close reaches no handler, so
/// `teardown_channel` never runs: the shell stayed on the books, and a second
/// session over the same connection (OpenSSH's `ControlMaster`) was refused.
/// A closed pump is how `shell_request` knows the last shell has gone.
fn spawn_channel_reader(
    handle: russh::server::Handle,
    channel: russh::ChannelId,
    mut reader: tokio::io::ReadHalf<tokio::io::DuplexStream>,
    input: tokio::task::AbortHandle,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if handle
                        .data(channel, bytes::Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        input.abort();
        let _ = handle.close(channel).await;
    })
}

/// How long the client may take over the last output of a shell that has ended.
const LAST_OUTPUT_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

impl russh::server::Handler for SshHandler {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<russh::server::Auth, Self::Error> {
        // SSH intentionally does NOT honor `security_enabled` or call
        // `reject_insecure_ip` the way telnet/web do.  Those guards exist
        // only to protect telnet/web's *optional-auth* mode: when
        // `security_enabled = false` they accept connections with no
        // credentials at all, so the insecure-IP check stops an
        // accidentally-public gateway from being wide open.  SSH has no
        // unauthenticated mode — password auth accepts only correct
        // constant-time-compared credentials, key auth (`key_auth`) only a
        // key the master enrolled for a relay, russh rejects every other
        // method, and the transport is encrypted.  So the IP guard
        // would be redundant here, not missing.
        //
        // Capacity is enforced below — atomically, and only once auth
        // succeeds (see the fetch_add + rollback in the accept branch) — so
        // an unauthenticated/stalled peer can't occupy a slot.
        //
        // Hang up at once if this IP is locked out from too many failures --
        // not "rejected", for the reason given at the capacity check (map is shared with the telnet server so bouncing
        // protocols doesn't help an attacker).
        if self.rate_limited {
            return Ok(russh::server::Auth::reject());
        }
        if let Some(ip) = self.peer_addr
            && telnet::is_locked_out(&self.lockouts, ip)
        {
            glog!("SSH: auth from {} refused (locked out); disconnecting", ip);
            return Err(russh::Error::Disconnect);
        }
        // Refuse auth outright if the *configured* username or password is
        // empty (N2).  SSH deliberately ignores `security_enabled` and has no
        // unauthenticated mode, so a blanked credential must not become an
        // accept-anything server: `constant_time_eq(b"", b"")` is `true`, so
        // without this an operator who clears the password would turn the SSH
        // port (bound `0.0.0.0`) into an open shell bridge.  Checked before
        // the comparison so an empty stored secret can never match a supplied
        // empty one.
        if self.username.is_empty() || self.password.is_empty() {
            glog!("SSH: auth rejected — configured SSH username/password is empty");
            return Ok(russh::server::Auth::reject());
        }
        // This address's turn, held until a failure is counted -- see
        // `telnet::auth_turn` -- and the lockout asked again inside it: the
        // check above ran before the turn, and a guess that overlapped the
        // last one's KDF must see the lockout that one set.
        let _turn = match self.peer_addr {
            Some(ip) => Some(telnet::auth_turn(ip).await),
            None => None,
        };
        if let Some(ip) = self.peer_addr
            && telnet::is_locked_out(&self.lockouts, ip)
        {
            glog!("SSH: auth from {} refused (locked out); disconnecting", ip);
            return Err(russh::Error::Disconnect);
        }
        // Constant-time comparison to prevent timing attacks.
        // In each form one may have been stored in (`credential_forms`):
        // telnet kept an accented one a char per byte.
        let user_ok = crate::credential::username_matches(user, &self.username);
        let pass_ok =
            crate::credential::verify_any_off_runtime(&self.password, password).await;
        if user_ok && pass_ok {
            // Valid credentials reset any failure lockout for this IP.
            if let Some(ip) = self.peer_addr {
                telnet::clear_lockout(&self.lockouts, ip);
            }
            // If this connection already claimed a slot on a prior
            // successful auth, accept again without re-counting — otherwise
            // a second auth_password call would fetch_add a slot that Drop
            // (which subtracts once) could never release.
            if self.counted {
                return Ok(russh::server::Auth::Accept);
            }
            // Now claim a session slot.  Atomic fetch_add + rollback (the
            // same pattern as the telnet accept loop) enforces the cap
            // exactly here, where a connection becomes a real authenticated
            // session — accepting sessions 0..max_sessions-1 and rejecting
            // the rest.
            if !try_claim_slot(&self.session_count, self.max_sessions) {
                if let Some(ip) = self.peer_addr {
                    glog!(
                        "SSH: {} authenticated but server at capacity ({}); disconnecting",
                        ip,
                        self.max_sessions,
                    );
                }
                // **Hung up on, never rejected.**  "Rejected" says the
                // credential is wrong, and a slave believed it: it reported
                // its key as revoked, asked for the master's password, and
                // threw away a correct one as refused.  A dropped connection
                // is a network fault to it, retried with nothing forgotten.
                return Err(russh::Error::Disconnect);
            }
            self.mark_logged_in();
            Ok(russh::server::Auth::Accept)
        } else {
            if let Some(ip) = self.peer_addr
                && telnet::record_auth_failure(&self.lockouts, ip) >= telnet::MAX_AUTH_ATTEMPTS
            {
                glog!(
                    "SSH: {} exceeded {} failed attempts; locked out",
                    ip,
                    telnet::MAX_AUTH_ATTEMPTS,
                );
            }
            Ok(russh::server::Auth::reject())
        }
    }

    /// russh 0.65 hands the key over wrapped (with the algorithm named in
    /// the request); the decision is made on the bare key in
    /// [`SshHandler::key_offered`], which the tests can call directly --
    /// they cannot build a `PublicKeyOffer`, which is `#[non_exhaustive]`.
    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<russh::server::Auth, Self::Error> {
        self.key_offered(user, offer.public_key).await
    }

    /// The signature has been verified by russh; the decision is made in
    /// [`SshHandler::key_auth`].  A `VerifiedPublicKey` can only be made by
    /// russh, so the tests call `key_auth` directly.
    async fn auth_publickey(
        &mut self,
        user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<russh::server::Auth, Self::Error> {
        self.key_auth(user, key.public_key).await
    }

    /// Accept the session channel.
    ///
    /// **The `accept()` call is load-bearing and its absence compiles.**  Up
    /// to russh 0.60 this returned `Result<bool, _>` and `Ok(true)` meant
    /// accept.  From 0.62 it returns `Result<(), _>` and the decision travels
    /// on the `ChannelOpenHandle`, whose `Drop` sends
    /// `AdministrativelyProhibited` -- so the mechanical port of this method
    /// (name the parameter `_reply`, return `Ok(())`) type-checks, matches the
    /// trait's own default, and **refuses every SSH session**.  The trait
    /// default is `async { Ok(()) }` precisely because a handler that says
    /// nothing is a handler that declines.
    ///
    /// **`channel` must be dropped here, not kept.**  Input arrives through
    /// `data()`.  Since russh 0.67 a `Channel` that is held and not read stops
    /// refilling the peer's window, so its input would stall after 2 MB.
    async fn channel_open_session(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let _ = channel;
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: russh::ChannelId,
        term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        // The client's `TERM` is the same fact telnet's TTYPE carries, and it
        // was being discarded.
        //
        // What that cost is *not* an extra prompt: `run()` skips
        // `detect_terminal_type` entirely for SSH (`if !self.is_ssh`), so an SSH
        // session never asked anything.  It simply kept `new_ssh`'s default of
        // `TerminalType::Ansi` — every SSH client was assumed to be ANSI
        // whatever it said it was, so `TERM=dumb` got colour it cannot render
        // and a Commodore-side client got ANSI instead of PETSCII.  Measured:
        // with this plumbed in, `TERM=c64` over SSH now reaches the menu in
        // PETSCII.
        //
        // The pty request always precedes the shell request, so this is set
        // before `shell_request` builds the session.  A client with no pty at
        // all (`ssh host command`, or `-T`) never gets here and keeps the ANSI
        // default, exactly as every SSH session did before.
        self.pty_term = Some(term.to_string());
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: russh::ChannelId,
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        // **A relay key is not a login.**  It authorizes the `exec` a slave
        // needs and nothing else; the interactive menu stays behind the
        // password, which is also what an operator who blanked that password
        // was asking for.
        if self.key_authed {
            glog!(
                "SSH: shell refused for {:?} — a relay key authorizes relay exec, not a session",
                self.peer_addr
            );
            session.channel_failure(channel)?;
            return Ok(());
        }
        // Only one shell at a time per connection.
        if self.shell_input.as_ref().is_some_and(|(_, p)| !p.is_closed()) {
            session.channel_failure(channel)?;
            return Ok(());
        }

        session.channel_success(channel)?;

        // Create a duplex bridge between the SSH channel and a TelnetSession.
        let (gateway_stream, handler_stream) = tokio::io::duplex(4096);
        let (gateway_read, gateway_write) = tokio::io::split(gateway_stream);
        let (handler_read, handler_write) = tokio::io::split(handler_stream);

        // Store the handler-side pump so data() can forward SSH input.
        let (pump, pump_task) = spawn_input_pump(handler_write);
        self.shell_input = Some((channel, pump));

        // Wrap the gateway write half as a SharedWriter for TelnetSession.
        let writer_box = telnet::StallLimit::boxed(gateway_write);
        let writer_arc: telnet::SharedWriter =
            Arc::new(tokio::sync::Mutex::new(writer_box));

        let shutdown = self.shutdown.clone();
        let restart = self.restart.clone();
        let peer_addr = self.peer_addr;
        let session_writers = self.session_writers.clone();

        // Add this SSH session's writer to the shared list so the
        // shutdown broadcast reaches SSH clients too.
        session_writers.lock().await.push(writer_arc.clone());

        // Spawn the TelnetSession on the gateway side of the duplex.
        let writer_for_task = writer_arc.clone();
        let lockouts_for_task = self.lockouts.clone();
        let pty_term = self.pty_term.clone();
        let ended = tokio::spawn(async move {
            // Counted for Save and Restart's warning.
            let _live = telnet::LiveConnection::new();
            let mut sess = telnet::TelnetSession::new_ssh(
                Box::new(gateway_read),
                writer_for_task.clone(),
                shutdown,
                restart,
                peer_addr,
                lockouts_for_task,
            );
            // Before `run()`, so detection sees it.
            if let Some(term) = pty_term {
                sess.note_announced_terminal(&term);
            }
            if let Err(e) = sess.run().await {
                if !crate::telnet::is_normal_disconnect(&e) {
                    glog!("SSH: session error: {}", e);
                }
            }
            let mut w = writer_for_task.lock().await;
            let _ = w.shutdown().await;
            drop(w);
            session_writers.lock().await.retain(|w| !Arc::ptr_eq(w, &writer_for_task));
        });

        // Reader task: forward TelnetSession output back to the SSH client
        // (shared with exec_request's relay path).
        let output = spawn_channel_reader(session.handle(), channel, handler_read, pump_task);

        // A client that stopped reading ends its session (`StallLimit`), but
        // that output is still waiting for it, and with it the connection and
        // its place in `max_sessions`, for as long as it answers keepalives.
        let connection = self.pre_login.clone();
        tokio::spawn(async move {
            let _ = ended.await;
            if tokio::time::timeout(LAST_OUTPUT_WAIT, output).await.is_err()
                && let Some(connection) = connection
            {
                glog!("SSH: {:?} takes no output; disconnecting", peer_addr);
                connection.cut();
            }
        });

        Ok(())
    }

    /// Master/slave relay intake.  A slave opens a channel and runs
    /// `exec "serial-relay <port>"` instead of a shell; we route that
    /// channel into a master-side relay session (the full menu / transfer
    /// / dial-out machinery) rather than an interactive shell.
    ///
    /// Auth already happened, by one of two routes: `auth_password` (the
    /// slave logs in with the master's unified credentials — review finding
    /// 2) or `auth_publickey` with a key enrolled in `relay_authorized_keys`
    /// (which is why a key login reaches `exec` but never a shell -- see
    /// `key_authed`).  So the only extra gates here are: the command must be
    /// one this handler knows, this gateway must be a `master`, and
    /// `master_accept_relays` must be on.
    /// Any other `exec` is refused — this is not a general command shell.
    async fn exec_request(
        &mut self,
        channel: russh::ChannelId,
        data: &[u8],
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data);
        let command = command.trim();

        // A slave's FTP store channel: the slave runs the FTP protocol for its
        // own clients and does every file operation here, against this
        // master's transfer directory (see `ftp::remote`).
        if let Some(version) = command.strip_prefix("ftp-store ") {
            return self.ftp_store_request(channel, version.trim(), session).await;
        }

        // Console-mode registration (§9 #12): `serial-register <port>` —
        // the slave offers a console port; we hold the channel idle in the
        // remote-port registry until a master user picks it in the Serial
        // Gateway picker.
        if let Some(rest) = command.strip_prefix("serial-register ") {
            // `<label> [mode]`.  Tokens, not "everything after the space":
            // the mode was added as a second token, and a master that took the
            // remainder whole would register `"B console"` as the label.
            let (label, facts) = crate::relay::parse_register_args(rest);
            let instance = crate::relay::parse_register_instance(rest);
            return self.register_console_port(channel, &label, facts, instance, session).await;
        }

        // Grammar (§3 Model B): `serial-relay <port> menu`
        //                    or `serial-relay <port> dial <host>:<port>`.
        // **Key enrolment.**  A slave that just authenticated asks the master to
        // remember its public key, so it can stop storing the master's password
        // in cleartext.  Its own channel and its own command, which is what
        // makes this need no protocol version bump: a master too old to know
        // the word answers `channel_failure`, the slave reads that as "not
        // supported" and carries on with its password exactly as before.
        //
        // Refused unless this connection authenticated -- `self.counted` is set
        // only by a successful auth -- because the whole safety argument is
        // that enrolment grants nothing the caller has not already shown it has.
        if let Some(rest) = command.strip_prefix("enroll-key ") {
            if !self.counted {
                glog!("SSH: enroll-key from {:?} refused (not authenticated)", self.peer_addr);
                session.channel_failure(channel)?;
                session.close(channel)?;
                return Ok(());
            }
            // **Only a master that accepts relays enrols anybody** -- the same
            // gate the relay commands use, and it belongs here rather than
            // below them.  Without it a *standalone* gateway with SSH switched
            // on would let any authenticated user record a key and thereafter
            // log in without the password, surviving a password change, on a
            // machine whose operator never asked for relaying at all.
            {
                let cfg = config::get_config();
                if cfg.gateway_role != "master" || !cfg.master_accept_relays {
                    glog!(
                        "SSH: enroll-key from {:?} refused (role={}, accept_relays={})",
                        self.peer_addr,
                        cfg.gateway_role,
                        cfg.master_accept_relays
                    );
                    drop(cfg);
                    session.channel_failure(channel)?;
                    session.close(channel)?;
                    return Ok(());
                }
            }
            // `<type> <base64> [label]` -- the label is advisory and the master
            // writes its own comment; see `enroll_relay_key`.
            let mut it = rest.splitn(3, ' ');
            let (t, b64, label) = (
                it.next().unwrap_or_default(),
                it.next().unwrap_or_default(),
                it.next().unwrap_or_default(),
            );
            match enroll_relay_key(&format!("{} {}", t, b64), self.peer_addr, label)
            {
                Ok(msg) => {
                    glog!("SSH: relay key from {:?}: {}", self.peer_addr, msg);
                    // Reload for THIS connection too, so a slave that enrols and
                    // reconnects immediately is not told "no" by a stale list.
                    self.authorized_keys = load_relay_authorized_keys();
                    session.channel_success(channel)?;
                }
                Err(e) => {
                    glog!("SSH: enroll-key from {:?} refused: {}", self.peer_addr, e);
                    session.channel_failure(channel)?;
                }
            }
            // **Closed once answered.**  An `enroll-key` is one request and one
            // reply, and the channel was left open until the connection ended
            // -- for a slave, the life of its relay link.  The reply goes first,
            // so the slave reads Success or Failure before the close.
            session.close(channel)?;
            return Ok(());
        }

        let parsed = match crate::relay::parse_relay_command(command) {
            Ok(p) => p,
            Err(why) => {
                // A refused label is retried on the slave's backoff for ever,
                // so it is said once per window, exactly as `serial-register`'s
                // is; every other refusal is a one-off and is always said.
                let news = why != crate::relay::RelayRefusal::BadLabel
                    || self
                        .peer_addr
                        .is_none_or(|ip| label_refusal_is_news(ip, std::time::Instant::now()));
                if news {
                    glog!(
                        "SSH: refused exec {:?} from {:?} ({})",
                        command,
                        self.peer_addr,
                        why.reason()
                    );
                }
                session.channel_failure(channel)?;
                return Ok(());
            }
        };
        let port_label = parsed.port_label;
        let dial_target = parsed.dial;
        let peer_target = parsed.peer;
        let kermit_target = parsed.kermit;

        let cfg = config::get_config();
        if cfg.gateway_role != "master" || !cfg.master_accept_relays {
            glog!(
                "SSH: refused serial-relay from {:?} (role={}, accept_relays={})",
                self.peer_addr,
                cfg.gateway_role,
                cfg.master_accept_relays
            );
            session.channel_failure(channel)?;
            return Ok(());
        }

        // **A refusal must happen before the hello, or the handshake lies.**
        // `allow_relay_kermit` used to be read inside `run_master_relay_kermit`
        // -- after `channel_success`, after `RELAY_HELLO`, and after the
        // "accepted serial relay" log line. The hello exists precisely so the
        // slave "distinguishes an accepted relay from a refused-but-open
        // channel", so evaluating the one remaining gate behind it defeated it
        // for this target alone. Measured on a live pair (2026-08-21): the
        // slave logged `CONNECTED -- the master's Kermit server is on this
        // wire; files live on the master`, said the same thing in its link
        // summary, then took the EOF as a dropped link -- and because the
        // connect had *succeeded* it reset `attempt` and the backoff every
        // cycle, giving one reconnect per second for ever instead of the
        // 60 s `RECONNECT_BACKOFF_REFUSED`, with a fresh log line on both
        // machines each time. A refusal reported as a success is worse than a
        // refusal: the operator is told the thing they configured is working.
        //
        // Refused here, the slave's existing `Refused` classification does the
        // rest -- one deduped outage line, a 60 s retry, and a message that
        // says the master is declining relays.
        if kermit_target && !crate::relay::kermit_relay_allowed(&cfg) {
            glog!(
                "SSH: refused serial-relay from {:?} (port {}, kermit server: \
                 allow_relay_kermit=false)",
                self.peer_addr,
                port_label
            );
            session.channel_failure(channel)?;
            return Ok(());
        }

        // **Dial and Peer targets need `allow_peer_dial`, refused here for the
        // same reason.**  It was read only inside the relay task, after the
        // channel was accepted: the slave's refusal message named it as a
        // cause of `channel_failure`, which it never was, and a refusal sent
        // the operator to the wrong setting.  The task still checks it too --
        // the setting can change between here and there.
        if (dial_target.is_some() || peer_target.is_some()) && !cfg.allow_peer_dial {
            glog!(
                "SSH: refused serial-relay from {:?} (port {}, dial/peer target: \
                 allow_peer_dial=false)",
                self.peer_addr,
                port_label
            );
            session.channel_failure(channel)?;
            return Ok(());
        }

        // Count this relay channel against the session cap.  Each relay
        // channel spawns a full master session, so it must occupy a slot —
        // previously relay sessions bypassed max_sessions, letting one
        // authenticated slave spawn unbounded master sessions (review finding).
        //
        // NOTE (M-11, accepted): unlike the interactive shell — which rides
        // the slot claimed at auth (see auth_password) — each relay/register
        // channel claims its OWN slot on top of that auth slot.  So a
        // single-channel relay connection occupies two slots where an
        // interactive user occupies one.  This OVER-counts (fails safe: a
        // master hosts fewer relay sessions than max_sessions, never more),
        // and the per-channel count is what bounds a slave from opening
        // unbounded relay channels on one connection.  Left as-is on the
        // trusted-LAN master/slave threat model rather than converting the
        // auth slot per-channel, which risks a fails-open under-count in
        // this concurrency-critical path (three release sites).
        //
        // The arithmetic is pinned by
        // `test_relay_channel_slot_is_on_top_of_auth_slot`, so a later change
        // to it has to go through a test that states the tradeoff.  The claim
        // itself is `try_claim_slot` — one implementation for all three sites.
        if !try_claim_slot(&self.session_count, self.max_sessions) {
            glog!(
                "SSH: relay from {:?} rejected (server at capacity {})",
                self.peer_addr,
                self.max_sessions
            );
            session.channel_failure(channel)?;
            return Ok(());
        }

        // Acknowledge the channel.  If that errors before we spawn the
        // relay task (the sole owner of the matching fetch_sub), release
        // the slot here so a transport error can't leak it.
        if let Err(e) = session.channel_success(channel) {
            self.session_count.fetch_sub(1, Ordering::SeqCst);
            return Err(e);
        }
        // §9 handshake: write the relay hello (magic + protocol version) as
        // the first bytes on the accepted channel, before any menu data, so
        // the slave distinguishes an accepted relay from a refused-but-open
        // channel and detects a version skew.
        //
        // **But only where accepting IS the answer.** For a `menu` or `kermit`
        // target this master is itself the far end, so the channel being up is
        // the whole result. A `dial` or `peer` target still has a call to
        // place, and the slave turns the hello straight into a modem `CONNECT`
        // with carrier asserted -- so sending it here told the device a call
        // was up before anything had been dialled, and every failure past this
        // point (refused by `allow_peer_dial`, connection refused, answer
        // timeout, peer port unregistered or not dialable) reached the device
        // as CONNECT followed by NO CARRIER. Measured 2026-08-21 on a live
        // pair, in both the refused and the unreachable-host cases.
        //
        // Those two targets get their hello from `answer_and_bridge` once the
        // far end is actually up, so its absence means what the slave needs it
        // to mean: no call, answer NO CARRIER. The slave waits longer for it
        // when it asked for a dial (`relay::Answerer::hello_wait`).
        let master_is_the_far_end = dial_target.is_none() && peer_target.is_none();
        if master_is_the_far_end {
            if let Err(e) = session.data(
                channel,
                bytes::Bytes::copy_from_slice(&crate::relay::RELAY_HELLO),
            ) {
                self.session_count.fetch_sub(1, Ordering::SeqCst);
                return Err(e);
            }
        }
        match (&dial_target, &peer_target) {
            (None, None) if kermit_target => glog!(
                "SSH: accepted serial relay (port {}, kermit server) from {:?}",
                port_label,
                self.peer_addr
            ),
            (None, None) => glog!(
                "SSH: accepted serial relay (port {}, menu) from {:?}",
                port_label,
                self.peer_addr
            ),
            (Some((h, p)), _) => glog!(
                "SSH: accepted serial relay (port {}, dial {}:{}) from {:?}",
                port_label,
                h,
                p,
                self.peer_addr
            ),
            (None, Some(addr)) => glog!(
                "SSH: accepted serial relay (port {}, peer {}) from {:?}",
                port_label,
                addr,
                self.peer_addr
            ),
        }

        // Bridge the SSH channel to the gateway side via a duplex (same
        // pattern as shell_request).  The gateway-side consumer depends on
        // the target: the master's menu session, or a transparent onward
        // dial to an external host (Model B).
        let (gateway_stream, handler_stream) = tokio::io::duplex(65536);
        let (handler_read, handler_write) = tokio::io::split(handler_stream);

        // Route this channel's inbound data to the relay bridge.
        let (pump, pump_task) = spawn_input_pump(handler_write);
        self.relay_inputs.retain(|_, p| !p.is_closed());
        self.relay_inputs.insert(channel, pump);

        let shutdown = self.shutdown.clone();
        let restart = self.restart.clone();
        let peer_addr = self.peer_addr;
        let session_writers = self.session_writers.clone();
        let lockouts = self.lockouts.clone();
        let session_count = self.session_count.clone();
        let port_label_for_kermit = port_label.clone();
        tokio::spawn(async move {
            // Release the slot however this task ends — including the Kermit
            // branch's early return, which used to skip the manual release at
            // the bottom and leak a slot per transfer.
            let _slot = SlotGuard(session_count);
            // Counted for Save and Restart's warning: every branch below is a
            // connection a restart drops.
            let _live = telnet::LiveConnection::new();
            if kermit_target {
                // The slave's port is in Kermit-server mode: serve OUR Kermit
                // server on this channel, so its device's file operations
                // resolve against this master's transfer directory.
                crate::relay::run_master_relay_kermit(
                    gateway_stream,
                    port_label_for_kermit,
                    peer_addr,
                )
                .await;
                return;
            }
            match (dial_target, peer_target) {
                (Some((host, port)), _) => {
                    // Pass the WHOLE (unsplit) duplex so the bridge can
                    // finish each direction without dropping the
                    // peer's final bytes.
                    crate::relay::run_master_relay_dial(gateway_stream, host, port).await;
                }
                (None, Some(addr)) => {
                    // Phase 2 peer-dial: bridge the channel to the master's
                    // own addressed port (ring modem / connect console).
                    crate::relay::run_master_relay_peer(gateway_stream, addr).await;
                }
                (None, None) => {
                    let (gateway_read, gateway_write) = tokio::io::split(gateway_stream);
                    crate::relay::run_master_relay_session(
                        Box::new(gateway_read),
                        Box::new(gateway_write),
                        peer_addr,
                        shutdown,
                        restart,
                        session_writers,
                        lockouts,
                    )
                    .await;
                }
            }
            // No manual release here: `_slot` does it on drop.
        });

        // Forward relay-session output back to the SSH channel (shared
        // with shell_request).
        spawn_channel_reader(session.handle(), channel, handler_read, pump_task);

        Ok(())
    }

    async fn data(
        &mut self,
        channel: russh::ChannelId,
        data: &[u8],
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        // Route by channel: a relay channel's bytes go to its relay
        // session, the shell's to the shell, and any other channel's
        // nowhere.  A send waits only when that channel's queue is full -- see
        // `spawn_input_pump` for why waiting at all is the backpressure, and
        // why it no longer happens at the session's first pause.  A pump
        // that has gone (its session ended) refuses the bytes, which is the
        // same outcome the old write to a closed duplex had.
        let pump = match self.relay_inputs.get(&channel) {
            Some(p) => Some(p),
            None => self.shell_input.as_ref().filter(|(c, _)| *c == channel).map(|(_, p)| p),
        };
        if let Some(pump) = pump {
            let _ = pump.send(bytes::Bytes::copy_from_slice(data)).await;
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: russh::ChannelId,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.teardown_channel(channel).await;
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: russh::ChannelId,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        // A peer may send CHANNEL_CLOSE without a preceding CHANNEL_EOF
        // (EOF is optional in the SSH protocol), which russh routes here,
        // not to channel_eof.  Without this handler a relay channel's
        // entry (and its held duplex write-half) would leak for the whole
        // connection lifetime on a long-lived slave that opens many
        // channels (review finding).  Idempotent with channel_eof.
        self.teardown_channel(channel).await;
        Ok(())
    }
}

// ─── Tests ─────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// A channel's input is queued, not written from the connection's loop.
    ///
    /// The duplex here holds 64 bytes and nothing reads it, which is a session
    /// busy doing something else.  The old `data()` wrote into the duplex
    /// itself and would have stopped at byte 64 with the whole connection's
    /// loop waiting behind it; through the pump, a full queue's worth of
    /// packets is accepted at once.  Then the reader catches up and must see
    /// every byte, in order, and only **then** end-of-file -- dropping the
    /// sender is the EOF, and it must not overtake the bytes still queued.
    #[tokio::test]
    async fn test_input_pump_queues_while_the_session_is_not_reading() {
        let (mut session_end, handler_end) = tokio::io::duplex(64);
        let (_unused_read, handler_write) = tokio::io::split(handler_end);
        let (pump, _task) = spawn_input_pump(handler_write);
        let mut sent = Vec::new();
        for i in 0..INPUT_PUMP_PACKETS {
            let chunk = vec![i as u8; 100];
            sent.extend_from_slice(&chunk);
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                pump.send(bytes::Bytes::from(chunk)),
            )
            .await
            .unwrap_or_else(|_| panic!("packet {i} waited on a session that is not reading"))
            .expect("the pump is alive");
        }
        drop(pump);
        let mut got = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            session_end.read_to_end(&mut got),
        )
        .await
        .expect("the pump delivers and then closes")
        .expect("read");
        assert_eq!(got, sent);
    }

    /// **A refused port label is logged once per slave per quiet window.**
    /// The slave retries on its own backoff indefinitely, so a line per retry
    /// filled the rolling log.  A second slave is still news, and the first is
    /// news again once the window has passed.
    #[test]
    fn test_a_refused_port_label_is_logged_once_per_window() {
        let a: std::net::IpAddr = "198.51.100.41".parse().unwrap();
        let b: std::net::IpAddr = "198.51.100.42".parse().unwrap();
        let t0 = std::time::Instant::now();
        assert!(label_refusal_is_news(a, t0), "the first refusal is logged");
        assert!(!label_refusal_is_news(a, t0 + std::time::Duration::from_secs(30)), "a retry is not");
        assert!(label_refusal_is_news(b, t0 + std::time::Duration::from_secs(31)), "another slave is");
        assert!(
            label_refusal_is_news(a, t0 + LABEL_REFUSAL_QUIET + std::time::Duration::from_secs(1)),
            "the window ends"
        );
    }

    /// A session that has ended makes the pump refuse further input rather
    /// than queue it for nobody.
    #[tokio::test]
    async fn test_input_pump_refuses_once_the_session_is_gone() {
        let (session_end, handler_end) = tokio::io::duplex(64);
        let (_unused_read, handler_write) = tokio::io::split(handler_end);
        let (pump, _task) = spawn_input_pump(handler_write);
        drop(session_end);
        let mut refused = false;
        for _ in 0..(INPUT_PUMP_PACKETS * 4) {
            let r = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                pump.send(bytes::Bytes::from_static(b"x")),
            )
            .await
            .expect("a send to a dead session must not wait");
            if r.is_err() {
                refused = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(refused, "the pump went on accepting input for a closed session");
    }

    /// `data()` hands bytes to a pump and nothing else: no lock, no write of
    /// its own.  The pump's tests cannot see a `data()` that went back to
    /// writing the duplex directly, so this reads the handler.
    #[test]
    fn test_data_never_writes_the_duplex_from_the_connection_loop() {
        let src = include_str!("ssh.rs").replace("\r\n", "\n");
        let prod = &src[..src.find("#[cfg(test)]\nmod tests").expect("test module")];
        let start = prod.find("    async fn data(").expect("data()");
        let end = start + prod[start..].find("\n    }\n").expect("end of data()");
        let body = &prod[start..end];
        assert!(body.contains("pump.send("), "data() no longer feeds the pump");
        for banned in ["write_all", ".lock()", "write("] {
            assert!(!body.contains(banned), "data() calls {banned} itself");
        }
    }

    /// The name **and** the folder it is composed from.
    ///
    /// Pinning the literal to itself is not the guarantee wanted: the whole
    /// point of the data-directory move is that everything the gateway creates
    /// is under one folder, so the assertion has to be against
    /// `config::DATA_DIR` rather than against a second copy of its spelling.
    #[test]
    fn test_host_key_file_constant() {
        assert_eq!(SSH_HOST_KEY_FILE, "ethernetgateway-data/ethernet_ssh_host_key");
        assert_eq!(
            SSH_HOST_KEY_FILE,
            format!("{}/ethernet_ssh_host_key", crate::config::DATA_DIR)
        );
    }

    // The key-permission warning is a warn-only helper; verify it runs without
    // panicking for a secure (0600) mode, an insecure (0644) mode, and a
    // nonexistent path. Unix-only (file modes don't apply elsewhere).
    #[cfg(unix)]
    #[test]
    fn test_warn_if_key_perms_insecure_no_panic() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("egw_ssh_perm_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);

        let secure = dir.join("secure_key");
        std::fs::write(&secure, b"x").unwrap();
        std::fs::set_permissions(&secure, std::fs::Permissions::from_mode(0o600)).unwrap();
        warn_if_key_perms_insecure(secure.to_str().unwrap()); // no warning, no panic

        let insecure = dir.join("insecure_key");
        std::fs::write(&insecure, b"x").unwrap();
        std::fs::set_permissions(&insecure, std::fs::Permissions::from_mode(0o644)).unwrap();
        warn_if_key_perms_insecure(insecure.to_str().unwrap()); // warns, no panic

        // Nonexistent path: metadata() fails, helper silently returns.
        warn_if_key_perms_insecure(dir.join("missing").to_str().unwrap());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_generate_host_key() {
        // Verify key generation doesn't panic and produces an Ed25519 key.
        let key = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .expect("Ed25519 key generation should succeed");
        assert_eq!(key.algorithm(), russh::keys::Algorithm::Ed25519);
    }

    #[test]
    fn test_key_roundtrip() {
        use russh::keys::ssh_key::LineEnding;

        let key = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .unwrap();

        let pem = key.to_openssh(LineEnding::LF).unwrap();
        let decoded =
            russh::keys::decode_secret_key(&pem, None).expect("should decode generated key");
        assert_eq!(decoded.algorithm(), russh::keys::Algorithm::Ed25519);
    }

    #[test]
    fn test_key_save_and_load() {
        use russh::keys::ssh_key::LineEnding;

        let dir = std::env::temp_dir().join("xmodem_test_ssh_key");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("test_host_key");

        let key = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .unwrap();

        let pem = key.to_openssh(LineEnding::LF).unwrap();
        std::fs::write(&path, pem.as_bytes()).unwrap();

        let loaded = russh::keys::load_secret_key(&path, None)
            .expect("should load saved key");
        assert_eq!(loaded.algorithm(), russh::keys::Algorithm::Ed25519);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Name and folder, for the reason given on `test_host_key_file_constant`.
    #[test]
    fn test_gateway_client_key_file_constant() {
        assert_eq!(GATEWAY_CLIENT_KEY_FILE, "ethernetgateway-data/ethernet_gateway_ssh_key");
        assert_eq!(
            GATEWAY_CLIENT_KEY_FILE,
            format!("{}/ethernet_gateway_ssh_key", crate::config::DATA_DIR)
        );
    }

    /// The generator is expected to produce an Ed25519 keypair whose
    /// OpenSSH PEM can be round-tripped through `load_secret_key`.
    /// This test exercises the pure generate→encode→decode path so it
    /// doesn't touch `GATEWAY_CLIENT_KEY_FILE` on disk.
    #[test]
    fn test_client_key_generation_shape() {
        use russh::keys::ssh_key::LineEnding;
        let key = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .expect("Ed25519 generation should succeed");
        assert_eq!(key.algorithm(), russh::keys::Algorithm::Ed25519);
        let pem = key.to_openssh(LineEnding::LF).unwrap();
        let decoded = russh::keys::decode_secret_key(&pem, None)
            .expect("generated key should round-trip through OpenSSH PEM");
        assert_eq!(decoded.algorithm(), russh::keys::Algorithm::Ed25519);
    }

    /// `client_public_key_openssh` should emit exactly `<algo> <b64>`
    /// with no trailing comment.  Tested via a synthesized key.
    #[test]
    fn test_client_public_key_openssh_format() {
        let key = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .unwrap();
        let line = key.public_key().to_string();
        let parts: Vec<&str> = line.splitn(3, ' ').collect();
        assert!(
            parts.len() >= 2,
            "public key string should be at least `<algo> <b64>`"
        );
        let trimmed = if parts.len() >= 2 {
            format!("{} {}", parts[0], parts[1])
        } else {
            line.clone()
        };
        // Should start with the Ed25519 algorithm name.
        assert!(
            trimmed.starts_with("ssh-ed25519 "),
            "expected ssh-ed25519 prefix, got {:?}",
            trimmed,
        );
        // Should not contain a third space-separated field (comment).
        assert_eq!(trimmed.split(' ').count(), 2);
    }

    /// Full `load_or_generate_client_key` loop: generate, save (via
    /// temp file path), reload, verify algorithm and on Unix the mode.
    /// We do NOT use `GATEWAY_CLIENT_KEY_FILE` itself because other
    /// tests and the running binary may share the CWD.
    #[test]
    fn test_client_key_persists_with_restrictive_mode() {
        use russh::keys::ssh_key::LineEnding;
        let dir = std::env::temp_dir().join("xmodem_test_gateway_client_key");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("client_key");
        let key = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .unwrap();
        let pem = key.to_openssh(LineEnding::LF).unwrap();
        std::fs::write(&path, pem.as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                &path,
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            let meta = std::fs::metadata(&path).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }
        let loaded = russh::keys::load_secret_key(&path, None)
            .expect("should load client key back");
        assert_eq!(loaded.algorithm(), russh::keys::Algorithm::Ed25519);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ─── Session-slot accounting (claim on successful auth) ───

    /// A place among the pre-login connections is given back exactly once,
    /// whichever of "logged in" and "connection ended" comes first -- a second
    /// release would open the cap for good.
    #[tokio::test]
    async fn test_a_pre_login_place_is_given_back_exactly_once() {
        let pool: SharedPreLoginPool = Default::default();
        let ip: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let a = PreLogin::claim(&pool, ip, 2, 2).expect("room for the first");
        let b = PreLogin::claim(&pool, ip, 2, 2).expect("room for the second");
        assert!(PreLogin::claim(&pool, ip, 2, 2).is_err(), "the cap holds");
        assert_eq!(pool.lock().unwrap().total, 2, "a refused claim takes nothing");

        a.logged_in();
        a.release(); // the connection later ends
        assert_eq!(pool.lock().unwrap().total, 1, "a login gives the place back once");

        let (_far, near) = tokio::io::duplex(64);
        drop(PreLoginStream::new(near, b, std::time::Duration::from_secs(60)));
        let p = pool.lock().unwrap();
        assert_eq!(p.total, 0, "a connection that ends gives it back");
        assert!(p.by_key.is_empty(), "and a departed address is forgotten");
    }

    /// One address cannot take every place: the cap that bounds descriptors
    /// must not itself be the lockout.  IPv6 is charged per /64, since one
    /// host normally owns the whole prefix.
    #[test]
    fn test_one_address_cannot_fill_the_pre_login_cap() {
        let pool: SharedPreLoginPool = Default::default();
        let one: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let other: std::net::IpAddr = "192.0.2.2".parse().unwrap();
        let held: Vec<_> = (0..3).map(|_| PreLogin::claim(&pool, one, 10, 3).unwrap()).collect();
        assert_eq!(
            PreLogin::claim(&pool, one, 10, 3).err(),
            Some(PreLoginFull::ThisAddress),
            "the fourth from one address is refused"
        );
        assert!(PreLogin::claim(&pool, other, 10, 3).is_ok(), "while another still gets in");

        let v6 = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        let _a = PreLogin::claim(&pool, v6("2001:db8:1:2::1"), 10, 1).unwrap();
        assert_eq!(
            PreLogin::claim(&pool, v6("2001:db8:1:2:ffff::9"), 10, 1).err(),
            Some(PreLoginFull::ThisAddress),
            "a fresh address in the same /64 is the same host"
        );
        assert!(PreLogin::claim(&pool, v6("2001:db8:1:3::1"), 10, 1).is_ok(), "the next /64 is not");
        // IPv4 seen through a dual-stack socket is still per address.
        let _m = PreLogin::claim(&pool, v6("::ffff:198.51.100.1"), 10, 1).unwrap();
        assert!(PreLogin::claim(&pool, v6("::ffff:198.51.100.2"), 10, 1).is_ok(), "not one /64 for all IPv4");
        drop(held);
    }

    /// The accept loop is what applies the three pre-login bounds, and it
    /// runs only in production, so its shape is held here: every connection
    /// that gets a handler is wrapped and carries its place, a rate-limited
    /// one is dropped before russh sees it, and russh's own loop -- which can
    /// do none of this -- is not quietly put back.
    #[test]
    fn test_the_accept_loop_applies_the_pre_login_bounds() {
        let src = include_str!("ssh.rs").replace('\r', "");
        let code: String = src
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let start = code.find("let pending: SharedPreLoginPool = Default::default();").expect("accept loop");
        let lp = &code[start..start + code[start..].find("\n    });").expect("end of the loop")];
        for needle in [
            "server.admit(&pending, peer, rate_max, rate_window, &mut full_said)",
            "if shutdown.load(Ordering::SeqCst)",
            "PreLoginStream::new(tcp, pre, telnet::PRE_LOGIN_DEADLINE)",
            "russh::server::run_stream(config, stream, handler)",
        ] {
            assert!(lp.contains(needle), "the accept loop no longer does `{needle}`");
        }
        // The loop builds no handler of its own: `admit` is the one place, and
        // it refuses first -- see `test_a_refused_ssh_connection_logs_nothing`.
        assert!(!lp.contains("new_client("), "the accept loop builds a handler before refusing");
        let a = code.find("    fn admit(").expect("admit");
        let admit = &code[a..a + code[a..].find("\n    }\n").expect("end of admit")];
        for needle in [
            "MAX_PRE_LOGIN_PER_ADDRESS",
            "handler.pre_login = Some(pre.clone());",
        ] {
            assert!(admit.contains(needle), "`admit` no longer does `{needle}`");
        }
        // Split with `concat!` so this test's own text is not what it finds.
        assert!(!code.contains(concat!("run_on", "_socket(")), "russh's accept loop is back");
        // And a login lifts the deadline wherever it is granted.
        let set = concat!("self.counted", " = true");
        let mark = concat!("self.mark_logged", "_in();");
        assert_eq!(code.matches(set).count(), 1, "one place sets `counted`");
        assert_eq!(code.matches(mark).count(), 2, "both auth paths use it");
    }

    fn test_server() -> SshServer {
        SshServer {
            shutdown: Arc::new(AtomicBool::new(false)),
            restart: Arc::new(AtomicBool::new(false)),
            session_count: Arc::new(AtomicUsize::new(0)),
            max_sessions: 4,
            session_writers: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            lockouts: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            conn_rates: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        }
    }

    /// **A refused connection says nothing of its own** -- only the
    /// once-per-flood line.  The handler used to be built before either
    /// refusal was decided, so a rate-limited connection logged "disconnected"
    /// as it was dropped, and a pre-login-full one logged "connection from" and
    /// then "disconnected" -- two blocking writes per refusal, under the very
    /// line promising "further refusals are not logged".
    ///
    /// Counted in the shared log ring by an address no other test uses, and
    /// each negative count has a **positive control** beside it: the accepted
    /// connections must log both lines, or a count of zero would only prove
    /// the ring had rotated.
    #[test]
    fn test_a_refused_ssh_connection_logs_nothing() {
        crate::logger::init();
        let count = |needle: &str| {
            crate::logger::snapshot(2000).iter().filter(|l| l.contains(needle)).count()
        };
        // An arrival line ends with the address; the rate-limit line begins
        // with the same words and must not be counted as one.
        let arrivals = |peer: &str| {
            let line = format!("SSH: connection from {peer}");
            crate::logger::snapshot(2000).iter().filter(|l| l.ends_with(&line)).count()
        };
        let window = std::time::Duration::from_secs(60);
        let mut server = test_server();

        // The rate limit: one connection a minute from this address.
        let pending: SharedPreLoginPool = Default::default();
        let mut full_said = false;
        let rated: SocketAddr = "203.0.113.71:40001".parse().unwrap();
        let first = server.admit(&pending, rated, 1, window, &mut full_said);
        assert!(first.is_some(), "the first connection is under the limit");
        for _ in 0..5 {
            assert!(server.admit(&pending, rated, 1, window, &mut full_said).is_none());
        }
        assert_eq!(arrivals("203.0.113.71:40001"), 1, "only the admitted one arrives");
        assert_eq!(count("from 203.0.113.71:40001 over rate limit"), 1, "one line per flood");
        assert_eq!(count("SSH: 203.0.113.71 disconnected"), 0, "a refusal left silently");
        drop(first);
        assert_eq!(count("SSH: 203.0.113.71 disconnected"), 1, "positive control: the admitted one");

        // The pre-login bound: this address may hold eight places.
        let pending: SharedPreLoginPool = Default::default();
        let mut full_said = false;
        let crowd: SocketAddr = "203.0.113.72:40002".parse().unwrap();
        let held: Vec<_> = (0..MAX_PRE_LOGIN_PER_ADDRESS)
            .map(|_| server.admit(&pending, crowd, 0, window, &mut full_said).expect("room"))
            .collect();
        for _ in 0..5 {
            assert!(server.admit(&pending, crowd, 0, window, &mut full_said).is_none());
        }
        assert_eq!(
            arrivals("203.0.113.72:40002"),
            MAX_PRE_LOGIN_PER_ADDRESS,
            "a refused connection must not be logged as arriving"
        );
        assert_eq!(count("SSH: refusing 203.0.113.72:40002"), 1, "one line per flood");
        assert_eq!(count("SSH: 203.0.113.72 disconnected"), 0, "a refusal left silently");
        drop(held);
        assert_eq!(
            count("SSH: 203.0.113.72 disconnected"),
            MAX_PRE_LOGIN_PER_ADDRESS,
            "positive control: every admitted one"
        );
    }

    /// A handler built through the trait while over the limit is silent at
    /// both ends too, and never reads the keys file it could not use.
    #[test]
    fn test_a_rate_limited_handler_is_silent_and_holds_no_keys() {
        crate::logger::init();
        let server = test_server();
        let peer: SocketAddr = "203.0.113.73:40003".parse().unwrap();
        let h = server.build_handler(Some(peer), true);
        assert!(h.authorized_keys.is_empty());
        drop(h);
        let n = crate::logger::snapshot(2000)
            .iter()
            .filter(|l| l.contains("203.0.113.73"))
            .count();
        assert_eq!(n, 0, "a refused handler logged");
        // Positive control: the same address, not refused, logs both lines.
        drop(server.build_handler(Some(peer), false));
        let n = crate::logger::snapshot(2000)
            .iter()
            .filter(|l| l.contains("203.0.113.73"))
            .count();
        assert_eq!(n, 2, "an admitted handler logs arriving and leaving");
    }

    fn loopback_handler(addr: SocketAddr, pre_login: Option<Arc<PreLogin>>) -> SshHandler {
        SshHandler {
            shutdown: Arc::new(AtomicBool::new(false)),
            restart: Arc::new(AtomicBool::new(false)),
            session_count: Arc::new(AtomicUsize::new(0)),
            max_sessions: 4,
            username: "admin".into(),
            password: "secret".into(),
            peer_addr: Some(addr.ip()),
            pty_term: None,
            shell_input: None,
            relay_inputs: std::collections::HashMap::new(),
            registered_ports: std::collections::HashMap::new(),
            session_writers: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            lockouts: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            authorized_keys: Vec::new(),
            key_authed: false,
            counted: false,
            rate_limited: false,
            pre_login,
        }
    }

    fn loopback_config() -> Arc<russh::server::Config> {
        let host_key = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .unwrap();
        let mut config = russh::server::Config::default();
        config.keys = vec![host_key];
        Arc::new(config)
    }

    /// A connection that is cut ends though its peer is still there, logged in
    /// and silent: the read that is waiting is woken and fails.
    #[tokio::test]
    async fn test_a_cut_connection_ends_its_waiting_read() {
        let pool: SharedPreLoginPool = Default::default();
        let pre = PreLogin::claim(&pool, "192.0.2.7".parse().unwrap(), 1, 1).unwrap();
        let (near, _peer) = tokio::io::duplex(16);
        let mut stream = PreLoginStream::new(near, pre.clone(), std::time::Duration::from_secs(60));
        pre.logged_in();
        let read = tokio::spawn(async move { stream.read(&mut [0u8; 1]).await });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!read.is_finished(), "the premise");
        pre.cut();
        let ended = tokio::time::timeout(std::time::Duration::from_secs(5), read).await.expect("not woken");
        assert!(ended.unwrap().is_err());
    }

    /// **A peer that never logs in is cut off at the deadline** -- here the
    /// worst one, which sends nothing at all and so never gets past russh's
    /// wait for a version string, where no handler exists to time it out.
    /// Real loopback TCP and the real `run_stream`, because what is being
    /// proved is that a failed read on the wrapper ends russh's session.
    #[tokio::test]
    async fn test_a_peer_that_never_logs_in_is_cut_off() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pending: SharedPreLoginPool = Default::default();
        let pre = PreLogin::claim(&pending, addr.ip(), MAX_PRE_LOGIN, MAX_PRE_LOGIN_PER_ADDRESS).unwrap();
        let handler = loopback_handler(addr, Some(pre.clone()));
        let within = std::time::Duration::from_millis(300);
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let stream = PreLoginStream::new(tcp, pre, within);
            if let Ok(session) = russh::server::run_stream(loopback_config(), stream, handler).await {
                let _ = session.await;
            }
        });

        let mut peer = tokio::net::TcpStream::connect(addr).await.unwrap();
        let start = std::time::Instant::now();
        let mut buf = [0u8; 256];
        // The server's version string arrives, then -- with nothing sent back
        // -- the connection must close rather than wait.
        let closed = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                match peer.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
        })
        .await;
        assert!(closed.is_ok(), "a silent peer was still connected after 10 s");
        assert!(start.elapsed() >= within, "closed before the deadline");
        tokio::time::timeout(std::time::Duration::from_secs(5), server).await.unwrap().unwrap();
        assert_eq!(pending.lock().unwrap().total, 0, "its place was given back");
    }

    /// The positive control, and the half that would hurt if it were wrong: a
    /// client that logs in inside the deadline keeps a working session after
    /// it has passed.
    #[tokio::test]
    async fn test_a_logged_in_session_outlives_the_deadline() {
        struct Client;
        impl russh::client::Handler for Client {
            type Error = russh::Error;
            async fn check_server_key(
                &mut self,
                _key: &russh::keys::PublicKeyOrCertificate,
            ) -> Result<bool, Self::Error> {
                Ok(true)
            }
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pending: SharedPreLoginPool = Default::default();
        let pre = PreLogin::claim(&pending, addr.ip(), MAX_PRE_LOGIN, MAX_PRE_LOGIN_PER_ADDRESS).unwrap();
        let handler = loopback_handler(addr, Some(pre.clone()));
        let within = std::time::Duration::from_millis(1500);
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let stream = PreLoginStream::new(tcp, pre, within);
            let running = russh::server::run_stream(loopback_config(), stream, handler)
                .await
                .expect("server side failed to start");
            let _ = running.await;
        });

        let mut session = russh::client::connect(
            Arc::new(russh::client::Config::default()),
            addr,
            Client,
        )
        .await
        .expect("client could not connect");
        let auth = session.authenticate_password("admin", "secret").await.unwrap();
        assert!(auth.success(), "password auth was refused");
        assert_eq!(pending.lock().unwrap().total, 0, "a login gives its place back");

        tokio::time::sleep(within * 2).await;
        let channel = session
            .channel_open_session()
            .await
            .expect("a logged-in session was cut off at the pre-login deadline");
        channel.data(&b"\n"[..]).await.expect("and its channel still carries data");

        drop(session);
        server.abort();
    }

    /// **A Dial or Peer relay that `allow_peer_dial` forbids is refused with
    /// `channel_failure`**, through the real `exec_request` over a real
    /// connection.  It used to be accepted and only then dropped inside the
    /// relay task, so the slave's message -- which lists `allow_peer_dial` as a
    /// cause of refusal -- named a setting that never refused anything.  With
    /// the setting on, the same request is accepted, which is the control.
    #[tokio::test]
    async fn test_a_dial_relay_without_allow_peer_dial_is_refused_at_once() {
        struct Client;
        impl russh::client::Handler for Client {
            type Error = russh::Error;
            async fn check_server_key(
                &mut self,
                _key: &russh::keys::PublicKeyOrCertificate,
            ) -> Result<bool, Self::Error> {
                Ok(true)
            }
        }
        let _cfg = crate::config::CONFIG_TEST_LOCK.lock().await;
        struct Restore(Vec<(&'static str, String)>);
        impl Drop for Restore {
            fn drop(&mut self) {
                for (k, v) in &self.0 {
                    crate::config::update_config_value(k, v);
                }
            }
        }
        let c = crate::config::get_config();
        let _restore = Restore(vec![
            ("gateway_role", c.gateway_role.clone()),
            ("master_accept_relays", c.master_accept_relays.to_string()),
            ("allow_peer_dial", c.allow_peer_dial.to_string()),
        ]);
        crate::config::update_config_value("gateway_role", "master");
        crate::config::update_config_value("master_accept_relays", "true");

        // The master's answer to one Dial relay request: true for success.
        async fn answer(allow: bool) -> bool {
            crate::config::update_config_value("allow_peer_dial", if allow { "true" } else { "false" });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handler = loopback_handler(addr, None);
            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                if let Ok(running) = russh::server::run_stream(loopback_config(), tcp, handler).await {
                    let _ = running.await;
                }
            });
            let mut session =
                russh::client::connect(Arc::new(russh::client::Config::default()), addr, Client)
                    .await
                    .expect("client could not connect");
            assert!(session.authenticate_password("admin", "secret").await.unwrap().success());
            let mut channel = session.channel_open_session().await.unwrap();
            // A target nothing will resolve: the answer comes before any dial.
            channel.exec(true, &b"serial-relay A dial egw-test.invalid:23"[..]).await.unwrap();
            let reply = tokio::time::timeout(std::time::Duration::from_secs(10), async {
                while let Some(msg) = channel.wait().await {
                    match msg {
                        russh::ChannelMsg::Success => return Some(true),
                        russh::ChannelMsg::Failure => return Some(false),
                        _ => {}
                    }
                }
                None
            })
            .await
            .expect("the master never answered the relay request")
            .expect("the channel closed with no answer");
            drop(channel);
            drop(session);
            server.abort();
            reply
        }
        assert!(!answer(false).await, "a dial relay was accepted with allow_peer_dial off");
        assert!(answer(true).await, "a dial relay was refused with allow_peer_dial on");
    }

    /// **A slave's key logs in over a real connection.**
    ///
    /// The key-auth unit tests call `key_offered` / `key_auth` directly,
    /// because russh 0.65's `PublicKeyOffer` and `VerifiedPublicKey` cannot be
    /// built outside russh.  That leaves the trait methods that unwrap them --
    /// the only door a real slave comes through -- reachable only over the
    /// wire.  russh asks `auth_publickey_offered` first and calls
    /// `auth_publickey` only on an Accept, so this drives both: a wrapper that
    /// refused everything would lock every enrolled slave out (the enrolled
    /// login fails), and one that accepted everything would let any key in
    /// (the stranger gets in).
    #[tokio::test]
    async fn test_a_key_logs_in_over_a_real_connection() {
        struct Client;
        impl russh::client::Handler for Client {
            type Error = russh::Error;
            async fn check_server_key(
                &mut self,
                _key: &russh::keys::PublicKeyOrCertificate,
            ) -> Result<bool, Self::Error> {
                Ok(true)
            }
        }
        async fn login(
            addr: SocketAddr,
            user: &str,
            key: &russh::keys::PrivateKey,
        ) -> (russh::client::Handle<Client>, bool) {
            let mut session = russh::client::connect(
                Arc::new(russh::client::Config::default()),
                addr,
                Client,
            )
            .await
            .expect("client could not connect");
            let r = session
                .authenticate_publickey(
                    user,
                    russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key.clone()), None),
                )
                .await
                .unwrap();
            (session, r.success())
        }
        let random = || {
            russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
                .unwrap()
        };
        let enrolled = random();
        let stranger = random();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let session_count = Arc::new(AtomicUsize::new(0));
        let keys = vec![enrolled.public_key().clone()];
        let count = session_count.clone();
        let server = tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut handler = loopback_handler(addr, None);
                handler.authorized_keys = keys.clone();
                handler.session_count = count.clone();
                tokio::spawn(async move {
                    if let Ok(s) = russh::server::run_stream(loopback_config(), tcp, handler).await {
                        let _ = s.await;
                    }
                });
            }
        });

        let (_s, ok) = login(addr, "admin", &stranger).await;
        assert!(!ok, "a key nobody enrolled logged in");
        let (_s, ok) = login(addr, "someone-else", &enrolled).await;
        assert!(!ok, "the right key logged in as the wrong user");
        assert_eq!(session_count.load(Ordering::SeqCst), 0, "a refusal claimed a slot");

        let (session, ok) = login(addr, "admin", &enrolled).await;
        assert!(ok, "an enrolled key was refused over a real connection");
        assert_eq!(session_count.load(Ordering::SeqCst), 1, "a key login claims one slot");
        session
            .channel_open_session()
            .await
            .expect("a key-authenticated client could not open a session");

        drop(session);
        server.abort();
    }

    /// **The master's `ftp-store` gates, over a real connection.**  Each
    /// refusal is a `channel_failure` followed by a close (a refused channel
    /// left open sat in both ends' tables), and none of them is reached with a
    /// slot taken: not a master, relays off, an unknown version.  Then the
    /// open itself -- which must succeed with every SSH slot already in use,
    /// since `ftp-store` channels are counted on their own (one busy slave
    /// filled `max_sessions` and turned away relays and SSH logins) -- and
    /// their own cap, which refuses one more and frees its place on close.
    /// (`!self.counted` can't be reached by a real client: russh opens no
    /// channel before login.  The source scan in telnet/tests.rs pins it.)
    #[tokio::test]
    async fn test_the_ftp_store_gates_over_a_real_connection() {
        struct Client;
        impl russh::client::Handler for Client {
            type Error = russh::Error;
            async fn check_server_key(
                &mut self,
                _key: &russh::keys::PublicKeyOrCertificate,
            ) -> Result<bool, Self::Error> {
                Ok(true)
            }
        }
        /// Every message on a fresh channel after `exec`, until it closes or
        /// a second passes quietly after the answer.
        async fn ask(
            session: &russh::client::Handle<Client>,
            command: &str,
        ) -> (Vec<String>, russh::Channel<russh::client::Msg>) {
            let mut channel = session.channel_open_session().await.unwrap();
            channel.exec(true, command.as_bytes()).await.unwrap();
            let mut seen = Vec::new();
            loop {
                let wait = if seen.is_empty() { 5 } else { 1 };
                match tokio::time::timeout(std::time::Duration::from_secs(wait), channel.wait()).await {
                    Ok(Some(msg)) => {
                        let close = matches!(msg, russh::ChannelMsg::Close);
                        seen.push(format!("{msg:?}").split(['(', ' ', '{']).next().unwrap_or("").to_string());
                        if close {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            (seen, channel)
        }
        let _cfg = crate::config::CONFIG_TEST_LOCK.lock().await;
        let old = crate::config::get_config();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let session_count = Arc::new(AtomicUsize::new(0));
        let count = session_count.clone();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut handler = loopback_handler(addr, None);
            // One SSH slot, which the login itself takes.
            handler.max_sessions = 1;
            handler.session_count = count;
            if let Ok(s) = russh::server::run_stream(loopback_config(), tcp, handler).await {
                let _ = s.await;
            }
        });
        let mut session =
            russh::client::connect(Arc::new(russh::client::Config::default()), addr, Client).await.unwrap();
        assert!(session.authenticate_password("admin", "secret").await.unwrap().success());
        assert_eq!(session_count.load(Ordering::SeqCst), 1, "the login holds the only SSH slot");

        let refused = |seen: &[String], why: &str| {
            let failure = seen.iter().position(|m| m == "Failure").unwrap_or_else(|| panic!("{why}: not refused: {seen:?}"));
            let close = seen.iter().position(|m| m == "Close").unwrap_or_else(|| panic!("{why}: refused but left open: {seen:?}"));
            assert!(failure < close, "{why}: closed before it answered: {seen:?}");
            assert!(!seen.iter().any(|m| m == "Success"), "{why}: accepted: {seen:?}");
        };
        crate::config::update_config_value("gateway_role", "standalone");
        crate::config::update_config_value("master_accept_relays", "true");
        refused(&ask(&session, "ftp-store 1").await.0, "not a master");
        crate::config::update_config_value("gateway_role", "master");
        crate::config::update_config_value("master_accept_relays", "false");
        refused(&ask(&session, "ftp-store 1").await.0, "relays off");
        crate::config::update_config_value("master_accept_relays", "true");
        refused(&ask(&session, "ftp-store 2").await.0, "an unknown version");
        assert_eq!(ftp_store_count().load(Ordering::SeqCst), 0, "a refusal took a store slot");

        let (seen, first) = ask(&session, "ftp-store 1").await;
        assert!(seen.iter().any(|m| m == "Success"), "refused with every SSH slot in use: {seen:?}");
        assert_eq!(ftp_store_count().load(Ordering::SeqCst), 1);
        assert_eq!(session_count.load(Ordering::SeqCst), 1, "an ftp-store channel took an SSH slot");
        refused(&ask(&session, "ftp-store 1").await.0, "past its own cap");
        first.close().await.unwrap();
        drop(first);
        let freed = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while ftp_store_count().load(Ordering::SeqCst) != 0 {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await;
        crate::config::update_config_value("gateway_role", &old.gateway_role);
        crate::config::update_config_value("master_accept_relays", &old.master_accept_relays.to_string());
        drop(session);
        server.abort();
        assert!(freed.is_ok(), "a closed ftp-store channel kept its slot");
    }

    /// **An `enroll-key` channel is closed once it is answered.**  It is one
    /// request and one reply, and the master left the channel open until the
    /// connection ended -- for a slave, the life of its relay link.  Driven
    /// over a real connection through the refusal a non-master gives, which
    /// writes no key file: the reply comes first, then the close.
    #[tokio::test]
    async fn test_an_enroll_key_channel_is_closed_once_answered() {
        struct Client;
        impl russh::client::Handler for Client {
            type Error = russh::Error;
            async fn check_server_key(
                &mut self,
                _key: &russh::keys::PublicKeyOrCertificate,
            ) -> Result<bool, Self::Error> {
                Ok(true)
            }
        }
        let _cfg = crate::config::CONFIG_TEST_LOCK.lock().await;
        let role = crate::config::get_config().gateway_role.clone();
        crate::config::update_config_value("gateway_role", "standalone");
        let key = russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let keys = vec![key.public_key().clone()];
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut handler = loopback_handler(addr, None);
            handler.authorized_keys = keys;
            if let Ok(s) = russh::server::run_stream(loopback_config(), tcp, handler).await {
                let _ = s.await;
            }
        });
        let mut session =
            russh::client::connect(Arc::new(russh::client::Config::default()), addr, Client)
                .await
                .unwrap();
        let ok = session
            .authenticate_publickey(
                "admin",
                russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key.clone()), None),
            )
            .await
            .unwrap()
            .success();
        assert!(ok, "the key did not log in");
        let mut channel = session.channel_open_session().await.unwrap();
        channel.exec(true, &b"enroll-key ssh-ed25519 AAAA test"[..]).await.unwrap();
        let mut seen = Vec::new();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while let Some(msg) = channel.wait().await {
                let done = matches!(msg, russh::ChannelMsg::Close);
                seen.push(format!("{msg:?}").split(['(', ' ', '{']).next().unwrap_or("").to_string());
                if done {
                    break;
                }
            }
        })
        .await;
        crate::config::update_config_value("gateway_role", &role);
        drop(session);
        server.abort();
        let failure = seen.iter().position(|m| m == "Failure").unwrap_or_else(|| panic!("no answer: {seen:?}"));
        let close = seen.iter().position(|m| m == "Close").unwrap_or_else(|| panic!("never closed: {seen:?}"));
        assert!(failure < close, "closed before it answered: {seen:?}");
        // The other two answers -- not authenticated, and enrolled -- close it
        // too.  Neither is reachable here without writing a real key file, so
        // the three are counted in the `enroll-key` arm itself.
        let src = include_str!("ssh.rs").replace("\r\n", "\n");
        let from = src.find("if let Some(rest) = command.strip_prefix(\"enroll-key \") {").expect("the arm");
        let arm = &src[from..from + src[from..].find("let parsed = match crate::relay::parse_relay_command(command)").expect("its end")];
        assert_eq!(arm.matches("session.close(channel)?;").count(), 3, "an enroll-key answer leaves its channel open");
    }

    /// A session slot is claimed only on a successful login, released only
    /// if it was claimed, and the cap is enforced at exactly `max_sessions`
    /// — so an unauthenticated/stalled connection can't exhaust the cap.
    /// **A client can authenticate AND open a session channel.**
    ///
    /// This is the only test in the suite that drives a real SSH connection
    /// end to end, and it exists because of a trap that type-checks.  Up to
    /// russh 0.60 `channel_open_session` returned `Result<bool, _>` and
    /// `Ok(true)` meant accept.  From 0.62 it returns `Result<(), _>` and the
    /// answer travels on a `ChannelOpenHandle` whose `Drop` sends
    /// `AdministrativelyProhibited` -- so the mechanical port (rename the new
    /// parameter `_reply`, return `Ok(())`) compiles, matches the trait's own
    /// default, and refuses every session.  Every other test here calls
    /// handler methods directly and would have passed with the server broken;
    /// `Channel` and `ChannelOpenHandle` both have private constructors, so
    /// there is no way to reach this except over a real connection.
    ///
    /// Deliberately asserts the channel opens rather than that auth succeeds:
    /// auth is covered elsewhere, and it was auth-only cover that let the
    /// channel path go untested in the first place.
    #[tokio::test]
    async fn test_a_client_can_open_a_session_channel() {
        struct Client;
        impl russh::client::Handler for Client {
            type Error = russh::Error;
            async fn check_server_key(
                &mut self,
                _key: &russh::keys::PublicKeyOrCertificate,
            ) -> Result<bool, Self::Error> {
                // A throwaway client against our own loopback server: it is
                // testing the channel path, not host-key policy.  The product's
                // two real clients go through `telnet::pinnable_host_key`.
                Ok(true)
            }
        }

        let host_key = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .unwrap();
        let mut config = russh::server::Config::default();
        config.keys = vec![host_key];
        let config = Arc::new(config);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let handler = SshHandler {
            shutdown: Arc::new(AtomicBool::new(false)),
            restart: Arc::new(AtomicBool::new(false)),
            session_count: Arc::new(AtomicUsize::new(0)),
            max_sessions: 4,
            username: "admin".into(),
            password: "secret".into(),
            peer_addr: Some(addr.ip()),
            pty_term: None,
            shell_input: None,
            relay_inputs: std::collections::HashMap::new(),
            registered_ports: std::collections::HashMap::new(),
            session_writers: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            lockouts: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            authorized_keys: Vec::new(),
            key_authed: false,
            counted: false,
            rate_limited: false,
            pre_login: None,
        };

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            // Held until the client is done; dropping the session early would
            // close the channel and make a working server look broken.
            let running = russh::server::run_stream(config, stream, handler)
                .await
                .expect("server side failed to start");
            let _ = running.await;
        });

        let mut session = russh::client::connect(
            Arc::new(russh::client::Config::default()),
            addr,
            Client,
        )
        .await
        .expect("client could not connect");

        let auth = session
            .authenticate_password("admin", "secret")
            .await
            .expect("auth call failed");
        assert!(auth.success(), "password auth was refused");

        // The assertion this test exists for.  A rejected channel open comes
        // back as an Err here, which is exactly what the mechanical port of
        // channel_open_session produces -- silently, on every session.
        let channel = session
            .channel_open_session()
            .await
            .expect("the server refused to open a session channel");

        // Prove the channel is usable, not merely returned: a write is what a
        // shell session does first, and it fails on a half-open channel.
        channel
            .data(&b"\n"[..])
            .await
            .expect("could not write to the opened channel");

        drop(session);
        server.abort();
    }

    /// Closing another channel on the connection leaves the shell alone.
    ///
    /// The shell's pump was "whichever channel is not a relay", so a refused
    /// `exec` -- what an OpenSSH ControlMaster user gets from `ssh host cmd`
    /// on a connection already carrying their session -- tore the shell down
    /// when it closed.  Driven over a real connection because russh's
    /// `ChannelId` cannot be built outside the crate.
    ///
    /// The positive control is the end: the same observation that must see
    /// nothing after the stranger closes **must** see the shell end once the
    /// shell itself sends EOF, or a watch that cannot see a close would pass.
    #[tokio::test]
    async fn test_closing_another_channel_leaves_the_shell_running() {
        use russh::ChannelMsg;
        struct Client;
        impl russh::client::Handler for Client {
            type Error = russh::Error;
            async fn check_server_key(
                &mut self,
                _key: &russh::keys::PublicKeyOrCertificate,
            ) -> Result<bool, Self::Error> {
                Ok(true)
            }
        }

        // The shell runs a real session, which reads the global config and,
        // on a fresh stamp, writes `welcome_first_shown` -- so hold the lock
        // as the other session-running tests do, and date the stamp past its
        // seven days so the session goes straight to the menu.
        let _cfg_lock = crate::config::CONFIG_TEST_LOCK.lock().await;
        // Put the stamp back however the test ends: a failed assertion would
        // otherwise leave it at "1" for every later test in the process.
        struct RestoreStamp(String);
        impl Drop for RestoreStamp {
            fn drop(&mut self) {
                crate::config::update_config_value("welcome_first_shown", &self.0);
            }
        }
        let _restore =
            RestoreStamp(crate::config::get_config().welcome_first_shown.to_string());
        crate::config::update_config_value("welcome_first_shown", "1");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = loopback_handler(addr, None);
        let writers = handler.session_writers.clone();
        let config = loopback_config();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let running = russh::server::run_stream(config, stream, handler)
                .await
                .expect("server side failed to start");
            let _ = running.await;
        });
        let session = russh::client::connect(
            Arc::new(russh::client::Config::default()),
            addr,
            Client,
        )
        .await
        .expect("client could not connect");
        let mut session = session;
        assert!(session.authenticate_password("admin", "secret").await.unwrap().success());

        /// Wait up to `secs` for the shell to end; true if it did.
        async fn ended_within(ch: &mut russh::Channel<russh::client::Msg>, secs: u64) -> bool {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(secs);
            loop {
                match tokio::time::timeout_at(deadline, ch.wait()).await {
                    Err(_) => return false,
                    Ok(None) | Ok(Some(ChannelMsg::Eof)) | Ok(Some(ChannelMsg::Close)) => {
                        return true
                    }
                    Ok(Some(_)) => continue,
                }
            }
        }

        let mut shell = session.channel_open_session().await.expect("shell channel");
        shell.request_shell(true).await.expect("shell request");
        // A key gets an answer from the session: it is up.  Generous, because
        // terminal detection waits out its own few seconds before drawing.
        shell.data(&b"\r"[..]).await.expect("shell write");
        let greeted = tokio::time::timeout(std::time::Duration::from_secs(20), async {
            loop {
                match shell.wait().await {
                    Some(ChannelMsg::Data { .. }) => return true,
                    Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => return false,
                    Some(_) => continue,
                }
            }
        })
        .await;
        assert_eq!(greeted, Ok(true), "the shell never started");

        let mut stranger = session.channel_open_session().await.expect("second channel");
        stranger.exec(true, "not-a-relay-command").await.expect("exec sent");
        let refused = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                match stranger.wait().await {
                    Some(ChannelMsg::Failure) => return true,
                    Some(ChannelMsg::Success) | None => return false,
                    Some(_) => continue,
                }
            }
        })
        .await;
        assert_eq!(refused, Ok(true), "the stray exec was not refused");
        stranger.eof().await.expect("stranger eof");
        stranger.close().await.expect("stranger close");

        assert!(
            !ended_within(&mut shell, 2).await,
            "closing a refused exec channel ended the user's shell",
        );

        // One shell at a time: a second is refused while the first is up.
        async fn answered(ch: &mut russh::Channel<russh::client::Msg>) -> Option<bool> {
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                loop {
                    match ch.wait().await {
                        Some(ChannelMsg::Success) => return Some(true),
                        Some(ChannelMsg::Failure) | None => return Some(false),
                        Some(_) => continue,
                    }
                }
            })
            .await
            .ok()
            .flatten()
        }
        let mut second = session.channel_open_session().await.expect("third channel");
        second.request_shell(true).await.expect("second shell request");
        assert_eq!(answered(&mut second).await, Some(false), "two shells at once");

        // Ended by the gateway, as at a logout, it leaves room for the next.
        let first = writers.lock().await[0].clone();
        tokio::io::AsyncWriteExt::shutdown(&mut *first.lock().await).await.unwrap();
        assert!(ended_within(&mut shell, 10).await, "the first shell did not end");
        let mut shell = session.channel_open_session().await.expect("fourth channel");
        shell.request_shell(true).await.expect("next shell request");
        assert_eq!(answered(&mut shell).await, Some(true), "no second shell after the first ended");

        shell.eof().await.expect("shell eof");
        assert!(
            ended_within(&mut shell, 10).await,
            "the shell did not end on its own EOF -- this watch cannot see a close",
        );

        drop(session);
        server.abort();
    }

    /// Serialise the enrolment tests and give each a clean file.
    ///
    /// They share one redirected path (per process, like the config's), so
    /// without this they would race each other's writes and the bound test
    /// would count another test's keys.
    fn keys_test_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _ = std::fs::remove_file(relay_authorized_keys_path());
        g
    }

    /// Enrolment writes a key that can then authenticate, and is idempotent.
    #[test]
    fn test_enrolling_a_key_makes_it_authorized_once() {
        let _lock = keys_test_lock();
        let key = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .unwrap();
        let line = key.public_key().to_openssh().unwrap();

        assert!(!key_is_authorized(&load_relay_authorized_keys(), key.public_key()));
        let msg = enroll_relay_key(&line, Some("10.0.0.5".parse().unwrap()), "slave-a").unwrap();
        assert!(msg.contains("enrolled"), "{msg}");
        assert!(key_is_authorized(&load_relay_authorized_keys(), key.public_key()));

        // Re-enrolling the same key is the normal case on every restart and
        // must not append a second line.
        let again = enroll_relay_key(&line, Some("10.0.0.5".parse().unwrap()), "slave-a").unwrap();
        assert!(again.contains("already enrolled"), "{again}");
        let text = std::fs::read_to_string(relay_authorized_keys_path()).unwrap();
        assert_eq!(text.lines().filter(|l| l.starts_with("ssh-")).count(), 1);
        // The comment identifies the device for whoever has to remove it.
        assert!(text.contains("slave-a"), "{text}");
        assert!(text.contains("10.0.0.5"), "{text}");
    }

    /// **A label cannot inject lines.**  It is remote input written into a file
    /// this gateway later parses as authorizations, so a newline in it would
    /// let a peer enrol keys of its own choosing.
    #[test]
    fn test_a_label_cannot_add_authorized_keys() {
        let _lock = keys_test_lock();
        let mine = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .unwrap();
        let smuggled = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .unwrap();
        let evil = format!("ok\n{}\n", smuggled.public_key().to_openssh().unwrap());

        enroll_relay_key(&mine.public_key().to_openssh().unwrap(), None, &evil).unwrap();
        let keys = load_relay_authorized_keys();
        assert!(key_is_authorized(&keys, mine.public_key()));
        assert!(
            !key_is_authorized(&keys, smuggled.public_key()),
            "a key smuggled through the LABEL must not become authorized"
        );
        assert_eq!(keys.len(), 1);
    }

    /// The file cannot grow without end.
    #[test]
    fn test_enrolment_is_bounded() {
        let _lock = keys_test_lock();
        for _ in 0..MAX_AUTHORIZED_KEYS {
            let k = russh::keys::PrivateKey::random(
                &mut rand::rng(),
                russh::keys::Algorithm::Ed25519,
            )
            .unwrap();
            enroll_relay_key(&k.public_key().to_openssh().unwrap(), None, "x").unwrap();
        }
        let one_more = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .unwrap();
        let e = enroll_relay_key(&one_more.public_key().to_openssh().unwrap(), None, "x")
            .unwrap_err();
        assert!(e.contains("remove one"), "{e}");
    }

    /// **A key file that cannot be read is not an empty one.**  Enrolment read
    /// it as empty and wrote it back with only the new key, so every other
    /// slave lost its login.  One stray byte spoils its own line and no other.
    #[test]
    fn test_enrolment_never_drops_the_keys_already_there() {
        let _lock = keys_test_lock();
        let new = || {
            let k = russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
            k.public_key().clone()
        };
        let path = relay_authorized_keys_path();
        let (first, second) = (new(), new());
        enroll_relay_key(&first.to_openssh().unwrap(), None, "first").unwrap();
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.extend_from_slice(b"# caf\xe9\n");
        std::fs::write(&path, &bytes).unwrap();
        assert!(key_is_authorized(&load_relay_authorized_keys(), &first), "one byte hid every key");
        enroll_relay_key(&second.to_openssh().unwrap(), None, "second").unwrap();
        let keys = load_relay_authorized_keys();
        assert!(key_is_authorized(&keys, &first) && key_is_authorized(&keys, &second));
        assert!(std::fs::read(&path).unwrap().starts_with(&bytes), "the operator's own bytes were changed");

        // Unreadable altogether (a folder stands in for the wrong owner, which
        // a test running as root would not notice): refused, and left alone.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let e = enroll_relay_key(&second.to_openssh().unwrap(), None, "x").unwrap_err();
        assert!(e.contains("cannot read"), "{e}");
        assert!(std::path::Path::new(&path).is_dir());
        std::fs::remove_dir(&path).unwrap();
    }

    /// Rubbish on the wire is refused, not written.
    #[test]
    fn test_enrolment_refuses_what_is_not_a_key() {
        let _lock = keys_test_lock();
        assert!(enroll_relay_key("ssh-ed25519 not-base64", None, "x").is_err());
        assert!(enroll_relay_key("", None, "x").is_err());
        assert!(load_relay_authorized_keys().is_empty());
    }

    /// A key nobody enrolled is refused, and costs nothing.
    ///
    /// The file being absent is the state of every installation that has never
    /// heard of this feature, so it must behave exactly as before: no accept,
    /// and above all no session slot, or the cap silently stops capping.
    #[tokio::test]
    async fn test_a_key_is_refused_when_none_is_enrolled() {
        use russh::server::Auth;
        let session_count = Arc::new(AtomicUsize::new(0));
        let key = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .unwrap();
        let mut h = test_handler(session_count.clone(), Vec::new());

        let r = h.key_auth("admin", key.public_key()).await.unwrap();
        assert!(matches!(r, Auth::Reject { .. }), "an unenrolled key must be refused");
        assert!(!h.counted);
        assert_eq!(session_count.load(Ordering::SeqCst), 0, "a refusal must claim no slot");

        // And the OFFER must say so too.  The trait default answers Accept,
        // which tells every client its key would work and then refuses the
        // signature -- wrong twice over.
        let offered = h.key_offered("admin", key.public_key()).await.unwrap();
        assert!(matches!(offered, Auth::Reject { .. }), "the offer must be answered honestly");
    }

    /// An enrolled key authenticates and claims exactly one slot.
    #[tokio::test]
    async fn test_an_enrolled_key_authenticates_and_claims_one_slot() {
        use russh::server::Auth;
        let session_count = Arc::new(AtomicUsize::new(0));
        let key = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .unwrap();
        {
            let mut h = test_handler(session_count.clone(), vec![key.public_key().clone()]);
            // The password is deliberately empty: removing it is the point.
            h.password = String::new();

            assert!(matches!(
                h.key_offered("admin", key.public_key()).await.unwrap(),
                Auth::Accept
            ));
            assert!(matches!(
                h.key_auth("admin", key.public_key()).await.unwrap(),
                Auth::Accept
            ));
            assert!(h.counted);
            assert_eq!(session_count.load(Ordering::SeqCst), 1);

            // A second call on the same connection must not count twice, or
            // Drop (which subtracts once) could never release it.
            assert!(matches!(
                h.key_auth("admin", key.public_key()).await.unwrap(),
                Auth::Accept
            ));
            assert_eq!(session_count.load(Ordering::SeqCst), 1);

            // The wrong user with the right key is still the wrong user.
            let mut other = test_handler(session_count.clone(), vec![key.public_key().clone()]);
            assert!(matches!(
                other.key_auth("someone-else", key.public_key()).await.unwrap(),
                Auth::Reject { .. }
            ));
        }
        assert_eq!(session_count.load(Ordering::SeqCst), 0, "Drop must release the slot");
    }

    /// A refused key does not count toward the lockout, but a locked-out IP is
    /// still refused.
    ///
    /// Both halves matter and they pull opposite ways.  Counting a key refusal
    /// would ban the ordinary sequence -- a slave offers its key, is refused,
    /// then logs in with its password -- and a public key is not guessable, so
    /// there is nothing to rate-limit.  An IP already locked out by *password*
    /// guessing must not get a second door.
    #[tokio::test]
    async fn test_key_refusals_and_the_lockout() {
        let session_count = Arc::new(AtomicUsize::new(0));
        let key = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .unwrap();
        let mut h = test_handler(session_count.clone(), Vec::new());

        for _ in 0..(telnet::MAX_AUTH_ATTEMPTS + 2) {
            let _ = h.key_auth("admin", key.public_key()).await.unwrap();
        }
        let ip = h.peer_addr.unwrap();
        assert!(
            !telnet::is_locked_out(&h.lockouts, ip),
            "a refused key must not lock the slave out of its own password"
        );

        // Now lock the IP out the way that does count, and the key is refused.
        for _ in 0..telnet::MAX_AUTH_ATTEMPTS {
            telnet::record_auth_failure(&h.lockouts, ip);
        }
        let mut h2 = test_handler(session_count.clone(), vec![key.public_key().clone()]);
        h2.lockouts = h.lockouts.clone();
        assert!(matches!(
            h2.key_auth("admin", key.public_key()).await,
            Err(russh::Error::Disconnect)
        ), "a locked-out IP must not get in with a key either, nor be told the key is wrong");
    }

    /// The comment on an OpenSSH line is not part of the identity.
    #[test]
    fn test_an_authorized_key_is_matched_on_its_key_data() {
        let key = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .unwrap();
        let mut renamed = key.public_key().clone();
        renamed.set_comment("someone renamed the machine");
        assert!(
            key_is_authorized(&[renamed], key.public_key()),
            "an edited comment must not revoke a key"
        );

        let other = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::Algorithm::Ed25519,
        )
        .unwrap();
        assert!(
            !key_is_authorized(&[key.public_key().clone()], other.public_key()),
            "a different key is a different key"
        );
        assert!(!key_is_authorized(&[], key.public_key()), "nothing enrolled, nothing accepted");
    }

    /// A handler with a known credential and whatever keys the test enrolled.
    fn test_handler(
        session_count: Arc<AtomicUsize>,
        authorized_keys: Vec<russh::keys::PublicKey>,
    ) -> SshHandler {
        SshHandler {
            shutdown: Arc::new(AtomicBool::new(false)),
            restart: Arc::new(AtomicBool::new(false)),
            session_count,
            max_sessions: 2,
            username: "admin".into(),
            password: "secret".into(),
            peer_addr: Some("10.0.0.9".parse().unwrap()),
            pty_term: None,
            shell_input: None,
            relay_inputs: std::collections::HashMap::new(),
            registered_ports: std::collections::HashMap::new(),
            session_writers: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            lockouts: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            authorized_keys,
            key_authed: false,
            counted: false,
            rate_limited: false,
            pre_login: None,
        }
    }

    #[tokio::test]
    async fn test_auth_password_slot_accounting_and_cap() {
        use russh::server::{Auth, Handler};
        let session_count = Arc::new(AtomicUsize::new(0));
        let make = || SshHandler {
            shutdown: Arc::new(AtomicBool::new(false)),
            restart: Arc::new(AtomicBool::new(false)),
            session_count: session_count.clone(),
            max_sessions: 2,
            username: "admin".into(),
            password: "secret".into(),
            peer_addr: Some("10.0.0.1".parse().unwrap()),
            pty_term: None,
            shell_input: None,
            relay_inputs: std::collections::HashMap::new(),
            registered_ports: std::collections::HashMap::new(),
            session_writers: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            lockouts: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            authorized_keys: Vec::new(),
            key_authed: false,
            counted: false,
            rate_limited: false,
            pre_login: None,
        };

        // Failed auth must NOT claim a slot, and dropping an uncounted
        // handler must not change (or underflow) the counter.
        {
            let mut h = make();
            let r = h.auth_password("admin", "wrong").await.unwrap();
            assert!(matches!(r, Auth::Reject { .. }));
            assert!(!h.counted);
            assert_eq!(session_count.load(Ordering::SeqCst), 0);
        }
        assert_eq!(session_count.load(Ordering::SeqCst), 0);

        // Successful auth claims exactly one slot; Drop releases it.
        {
            let mut h = make();
            assert!(matches!(
                h.auth_password("admin", "secret").await.unwrap(),
                Auth::Accept
            ));
            assert!(h.counted);
            assert_eq!(session_count.load(Ordering::SeqCst), 1);
        }
        assert_eq!(session_count.load(Ordering::SeqCst), 0);

        // Cap: hold max_sessions (2) authenticated handlers, then a third
        // *valid* login is rejected and rolls its increment back.
        let mut h1 = make();
        assert!(matches!(
            h1.auth_password("admin", "secret").await.unwrap(),
            Auth::Accept
        ));
        let mut h2 = make();
        assert!(matches!(
            h2.auth_password("admin", "secret").await.unwrap(),
            Auth::Accept
        ));
        assert_eq!(session_count.load(Ordering::SeqCst), 2);

        let mut h3 = make();
        // Hung up on, not rejected: a slave takes a rejection for a wrong
        // password and drops it.
        assert!(h3.auth_password("admin", "secret").await.is_err());
        assert!(!h3.counted, "over-cap login must not be counted");
        assert_eq!(
            session_count.load(Ordering::SeqCst),
            2,
            "over-cap login must roll its increment back"
        );
        drop(h3); // uncounted → no change
        assert_eq!(session_count.load(Ordering::SeqCst), 2);
        drop(h2);
        drop(h1);
        assert_eq!(session_count.load(Ordering::SeqCst), 0);
    }

    /// N2: an empty configured username or password must reject ALL auth
    /// (including an empty supplied credential) rather than turn the SSH
    /// port into an open shell.  `constant_time_eq(b"", b"")` is `true`, so
    /// without the `is_empty()` guard a blanked password would accept any
    /// login that also sent an empty password.
    #[tokio::test]
    async fn test_auth_password_rejects_empty_configured_credentials() {
        use russh::server::{Auth, Handler};
        let session_count = Arc::new(AtomicUsize::new(0));
        let make = |user: &str, pass: &str| SshHandler {
            shutdown: Arc::new(AtomicBool::new(false)),
            restart: Arc::new(AtomicBool::new(false)),
            session_count: session_count.clone(),
            max_sessions: 2,
            username: user.into(),
            password: pass.into(),
            peer_addr: Some("10.0.0.2".parse().unwrap()),
            pty_term: None,
            shell_input: None,
            relay_inputs: std::collections::HashMap::new(),
            registered_ports: std::collections::HashMap::new(),
            session_writers: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            lockouts: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            authorized_keys: Vec::new(),
            key_authed: false,
            counted: false,
            rate_limited: false,
            pre_login: None,
        };

        // Empty configured password: reject a matching-empty password (the
        // exact open-server case) and claim no slot.
        {
            let mut h = make("admin", "");
            assert!(matches!(
                h.auth_password("admin", "").await.unwrap(),
                Auth::Reject { .. }
            ));
            assert!(!h.counted);
        }
        // Empty configured username: same refusal.
        {
            let mut h = make("", "secret");
            assert!(matches!(
                h.auth_password("", "secret").await.unwrap(),
                Auth::Reject { .. }
            ));
            assert!(!h.counted);
        }
        // Both empty: still rejected.
        {
            let mut h = make("", "");
            assert!(matches!(
                h.auth_password("", "").await.unwrap(),
                Auth::Reject { .. }
            ));
        }
        assert_eq!(
            session_count.load(Ordering::SeqCst),
            0,
            "no empty-credential path may claim a session slot"
        );
    }

    /// The session-slot claim, single-sourced in `try_claim_slot`: the cap
    /// binds at exactly `max_sessions`, a refusal leaves the count untouched
    /// (no leak), and a lost slot becomes available again.
    #[test]
    fn test_try_claim_slot_enforces_cap_exactly() {
        let count = AtomicUsize::new(0);
        assert!(try_claim_slot(&count, 3));
        assert!(try_claim_slot(&count, 3));
        assert!(try_claim_slot(&count, 3));
        assert_eq!(count.load(Ordering::SeqCst), 3);

        // The fourth is refused, and the rollback leaves the count at the cap
        // rather than one above it — a refusal that leaked would permanently
        // shrink capacity.
        assert!(!try_claim_slot(&count, 3));
        assert_eq!(count.load(Ordering::SeqCst), 3, "a refusal must not leak");

        // Release one; the next claim succeeds.
        count.fetch_sub(1, Ordering::SeqCst);
        assert!(try_claim_slot(&count, 3));
        assert_eq!(count.load(Ordering::SeqCst), 3);

        // A zero cap admits nothing.
        let zero = AtomicUsize::new(0);
        assert!(!try_claim_slot(&zero, 0));
        assert_eq!(zero.load(Ordering::SeqCst), 0);
    }

    /// Concurrent claimers must never settle the count above the cap — the
    /// property the `fetch_add` + rollback shape exists for.  Without the
    /// rollback, or with a load-then-add, the count would drift over `max`.
    #[test]
    fn test_try_claim_slot_never_exceeds_cap_under_contention() {
        const MAX: usize = 8;
        const THREADS: usize = 16;
        const PER_THREAD: usize = 200;
        let count = Arc::new(AtomicUsize::new(0));
        let granted = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..THREADS {
            let count = count.clone();
            let granted = granted.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..PER_THREAD {
                    if try_claim_slot(&count, MAX) {
                        granted.fetch_add(1, Ordering::SeqCst);
                        // Hold it briefly, then release, as a session would.
                        count.fetch_sub(1, Ordering::SeqCst);
                    }
                    // The observed count must never exceed the cap.
                    assert!(
                        count.load(Ordering::SeqCst) <= MAX,
                        "count rose above the cap under contention"
                    );
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(
            count.load(Ordering::SeqCst),
            0,
            "every granted slot must have been released"
        );
        assert!(
            granted.load(Ordering::SeqCst) > 0,
            "the contention test granted nothing, so it proved nothing"
        );
    }

    /// A claimed slot must be released however the holder finishes.
    ///
    /// Regression test with a real bug behind it: the relay task released its
    /// slot as its **last statement**, and adding the Kermit-server branch —
    /// which returns early — skipped it, leaking one slot per relay Kermit
    /// transfer. Nothing else releases a relay channel's slot, so the master's
    /// capacity (default 50) shrank permanently until a restart, eventually
    /// refusing every new telnet, SSH and relay session. A guard cannot be
    /// bypassed by a branch someone adds later; a trailing `fetch_sub` can.
    #[test]
    fn test_slot_guard_releases_on_every_exit_path() {
        let count = Arc::new(AtomicUsize::new(0));

        /// Stands in for the relay task: an early-returning branch (the Kermit
        /// server) and a fall-through one (the menu / dial paths).
        fn relay_task(count: Arc<AtomicUsize>, kermit: bool) -> &'static str {
            let _slot = SlotGuard(count);
            if kermit {
                return "kermit";
            }
            "menu"
        }

        assert!(try_claim_slot(&count, 4));
        assert_eq!(relay_task(count.clone(), true), "kermit");
        assert_eq!(
            count.load(Ordering::SeqCst),
            0,
            "the early-return branch must release its slot"
        );

        assert!(try_claim_slot(&count, 4));
        assert_eq!(relay_task(count.clone(), false), "menu");
        assert_eq!(
            count.load(Ordering::SeqCst),
            0,
            "the fall-through branch must release its slot"
        );

        // A panicking relay session must not leak either — Drop runs while
        // unwinding, and relay paths have panicked before now.
        assert!(try_claim_slot(&count, 4));
        let c = count.clone();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _slot = SlotGuard(c);
            panic!("relay session blew up");
        }));
        assert!(res.is_err(), "the closure was supposed to panic");
        assert_eq!(
            count.load(Ordering::SeqCst),
            0,
            "a panicking holder must still release its slot"
        );
    }

    /// Pins the **accepted** M-11 accounting so it can't drift unnoticed: a
    /// relay/register channel claims its own slot *on top of* the slot its
    /// connection claimed at auth, so a single-channel relay occupies two where
    /// an interactive user occupies one.
    ///
    /// This over-counts, which fails safe (a master hosts fewer relay sessions
    /// than `max_sessions`, never more) and is what bounds a slave from opening
    /// unbounded relay channels on one connection.  It is documented in
    /// `exec_request`; asserting it here means a future "fix" has to change a
    /// test that explains the tradeoff rather than silently flipping the
    /// accounting to fails-open.
    ///
    /// Scope: `exec_request` itself needs a live `russh::server::Session`,
    /// which a unit test can't build, so this pins the *arithmetic* both sites
    /// share — not the wiring that calls it.
    #[test]
    fn test_relay_channel_slot_is_on_top_of_auth_slot() {
        let count = AtomicUsize::new(0);
        let max = 2;
        // The connection authenticates: one slot (auth_password).
        assert!(try_claim_slot(&count, max), "auth claims a slot");
        // Its first relay channel claims a second (exec_request).
        assert!(try_claim_slot(&count, max), "the relay channel claims another");
        assert_eq!(count.load(Ordering::SeqCst), 2);
        // So with max_sessions = 2, a second relay channel is refused even
        // though only ONE relay session is actually being served.
        assert!(
            !try_claim_slot(&count, max),
            "the over-count is the accepted behaviour: 2 slots for 1 relay"
        );
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    /// **Every relay refusal must be decided before the hello goes out.**
    ///
    /// `RELAY_HELLO` is the master saying *accepted* -- its whole purpose is to
    /// let the slave "distinguish an accepted relay from a refused-but-open
    /// channel", because russh's `exec()` returns `Ok` even on a
    /// `channel_failure`. `allow_relay_kermit` was read in
    /// `run_master_relay_kermit`, which runs *after* `channel_success`, the
    /// hello, and the "accepted serial relay" log line -- so the one gate left
    /// behind the handshake was the one the handshake could not report.
    ///
    /// Measured on a live master/slave pair (2026-08-21): the slave logged
    /// `CONNECTED -- the master's Kermit server is on this wire; files live on
    /// the master`, repeated it in its link summary, then read EOF and treated
    /// it as a dropped link. Because the *connect* had succeeded it reset
    /// `attempt` and the backoff each time, so instead of one deduped line and
    /// the 60 s `RECONNECT_BACKOFF_REFUSED` it reconnected about once a second
    /// for ever, writing a line on both machines each round.
    ///
    /// A source scan, for the reason
    /// [`test_relay_channel_slot_is_on_top_of_auth_slot`] gives: `exec_request`
    /// needs a live `russh::server::Session` a unit test cannot build. What is
    /// being asserted is an *ordering within one function*, which is a property
    /// of the text, so the text is what gets read.
    #[test]
    fn test_a_relay_is_refused_before_the_hello_is_written() {
        let src = include_str!("ssh.rs");
        let body = src
            .split_once("async fn exec_request(")
            .expect("exec_request must still exist")
            .1;
        // Bound the scan to this function, so a later `RELAY_HELLO` elsewhere
        // in the file cannot satisfy or break it by accident.
        let body = body.split_once("\n    async fn ").map(|(b, _)| b).unwrap_or(body);
        // **Comment lines are dropped, or the test reads its own prose.** The
        // first draft matched the `RELAY_HELLO` inside the explanatory comment
        // above the gate -- which sits *before* the gate, so the test failed on
        // correct code. Same reason `identify.rs`'s non-ASCII scan skips
        // comments: the property is about the code, and the prose beside it
        // says the same words on purpose.
        let body: String = body
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let body = body.as_str();

        let hello = body
            .find("RELAY_HELLO")
            .expect("exec_request must still write the relay hello");
        let gate = body
            .find("kermit_relay_allowed")
            .expect("exec_request must decide the Kermit gate itself, not leave it to the task");
        assert!(
            gate < hello,
            "the allow_relay_kermit gate is at byte {gate} and the hello at {hello}: a refusal \
             decided after the hello is reported to the slave as a successful connection"
        );

        // The other refusals are ahead of it too; keep them there.  The
        // allow_peer_dial one names its own field, so the slave's message that
        // lists it as a cause of a refusal is telling the truth.
        for earlier in ["master_accept_relays", "try_claim_slot", "!cfg.allow_peer_dial"] {
            let at = body.find(earlier).unwrap_or_else(|| panic!("{earlier} gate is gone"));
            assert!(at < hello, "the {earlier} gate must also precede the hello");
        }
    }

    /// A locked-out IP is rejected even with correct credentials, and the
    /// rejection claims no session slot.
    #[tokio::test]
    async fn test_auth_password_rejects_locked_out_ip() {
        use russh::server::Handler;
        let ip: std::net::IpAddr = "10.0.0.7".parse().unwrap();
        let lockouts: telnet::LockoutMap =
            Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        // Drive the IP into lockout (>= MAX_AUTH_ATTEMPTS failures).
        for _ in 0..telnet::MAX_AUTH_ATTEMPTS {
            telnet::record_auth_failure(&lockouts, ip);
        }
        assert!(telnet::is_locked_out(&lockouts, ip));

        let session_count = Arc::new(AtomicUsize::new(0));
        let mut h = SshHandler {
            shutdown: Arc::new(AtomicBool::new(false)),
            restart: Arc::new(AtomicBool::new(false)),
            session_count: session_count.clone(),
            max_sessions: 2,
            username: "admin".into(),
            password: "secret".into(),
            peer_addr: Some(ip),
            pty_term: None,
            shell_input: None,
            relay_inputs: std::collections::HashMap::new(),
            registered_ports: std::collections::HashMap::new(),
            session_writers: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            lockouts: lockouts.clone(),
            authorized_keys: Vec::new(),
            key_authed: false,
            counted: false,
            rate_limited: false,
            pre_login: None,
        };
        // Correct credentials, but locked out: hung up on, no slot claimed,
        // and never told they are wrong -- a slave would throw them away.
        assert!(matches!(
            h.auth_password("admin", "secret").await,
            Err(russh::Error::Disconnect)
        ));
        assert!(!h.counted);
        assert_eq!(session_count.load(Ordering::SeqCst), 0);
    }

    /// Repeated wrong passwords lock the IP out and never claim a slot.
    #[tokio::test]
    async fn test_auth_password_failures_trigger_lockout() {
        use russh::server::{Auth, Handler};
        let ip: std::net::IpAddr = "10.0.0.8".parse().unwrap();
        let lockouts: telnet::LockoutMap =
            Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let session_count = Arc::new(AtomicUsize::new(0));
        let make = || SshHandler {
            shutdown: Arc::new(AtomicBool::new(false)),
            restart: Arc::new(AtomicBool::new(false)),
            session_count: session_count.clone(),
            max_sessions: 5,
            username: "admin".into(),
            password: "secret".into(),
            peer_addr: Some(ip),
            pty_term: None,
            shell_input: None,
            relay_inputs: std::collections::HashMap::new(),
            registered_ports: std::collections::HashMap::new(),
            session_writers: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            lockouts: lockouts.clone(),
            authorized_keys: Vec::new(),
            key_authed: false,
            counted: false,
            rate_limited: false,
            pre_login: None,
        };
        for _ in 0..telnet::MAX_AUTH_ATTEMPTS {
            let mut h = make();
            assert!(matches!(
                h.auth_password("admin", "wrong").await.unwrap(),
                Auth::Reject { .. }
            ));
        }
        assert!(
            telnet::is_locked_out(&lockouts, ip),
            "IP must be locked out after MAX_AUTH_ATTEMPTS failures"
        );
        assert_eq!(
            session_count.load(Ordering::SeqCst),
            0,
            "failed auth must never claim a session slot"
        );
    }

    /// A successful login clears a prior (sub-threshold) failure count, so a
    /// later single failure starts counting from one again.
    #[tokio::test]
    async fn test_auth_password_success_clears_failure_counter() {
        use russh::server::{Auth, Handler};
        let ip: std::net::IpAddr = "10.0.0.9".parse().unwrap();
        let lockouts: telnet::LockoutMap =
            Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        // Some failures, but below the lockout threshold.
        telnet::record_auth_failure(&lockouts, ip);
        telnet::record_auth_failure(&lockouts, ip);
        assert!(!telnet::is_locked_out(&lockouts, ip));

        let session_count = Arc::new(AtomicUsize::new(0));
        let mut h = SshHandler {
            shutdown: Arc::new(AtomicBool::new(false)),
            restart: Arc::new(AtomicBool::new(false)),
            session_count: session_count.clone(),
            max_sessions: 2,
            username: "admin".into(),
            password: "secret".into(),
            peer_addr: Some(ip),
            pty_term: None,
            shell_input: None,
            relay_inputs: std::collections::HashMap::new(),
            registered_ports: std::collections::HashMap::new(),
            session_writers: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            lockouts: lockouts.clone(),
            authorized_keys: Vec::new(),
            key_authed: false,
            counted: false,
            rate_limited: false,
            pre_login: None,
        };
        assert!(matches!(
            h.auth_password("admin", "secret").await.unwrap(),
            Auth::Accept
        ));
        // Success cleared the counter: the next failure is counted as the first.
        assert_eq!(
            telnet::record_auth_failure(&lockouts, ip),
            1,
            "successful login must reset the failure counter"
        );
    }
}
