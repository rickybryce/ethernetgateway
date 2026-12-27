//! A slave's FTP file store: every file operation forwarded to its master.
//!
//! **Where the files live (Ricky, 2026-11-21):** "If the slave connects to a
//! master, all files end up on the master, and all file operations are
//! performed on the master."  So a slave runs the FTP *protocol* -- its
//! clients, data connections, firewall and address checks are all local -- and
//! sends each file operation down an SSH channel, where the master answers by
//! running [`super::store::LocalStore`] against its own `transfer_dir`.  One
//! jail, one CP/M guard, both evaluated where the files are.
//!
//! **One SSH connection per slave, one channel per FTP session.**  A new
//! connection per login would trip the master's per-IP connection rate (shared
//! with the slave's serial relays, from the same address) and pay a handshake
//! and a login each time.  The connection is opened on the first FTP login,
//! reused while any FTP session lives, and closed a minute after the last.
//! Requests are stateless (absolute virtual paths), so a dropped channel is
//! simply reopened on the next operation.
//!
//! Wire format, both directions: frames of `tag u8, len u32 BE, payload`.
//! A request's tag is its op; a reply is `OK` or `ERR`; file bytes travel as
//! `DATA` frames ended by `END`.  Payload fields are `u16`-length strings and
//! big-endian integers.  Request payloads are capped at [`MAX_REQUEST`] and data
//! frames at [`MAX_CHUNK`], so neither end can be made to allocate much.

use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::proto::Entry;
use super::store::{LocalStore, StoreError, WriteMode};
use crate::config;
use crate::glog;

/// The exec a slave sends to open a store channel.  The version is in the
/// command: a master that doesn't know it refuses the channel.
pub const STORE_COMMAND: &str = "ftp-store 1";

pub const MAX_REQUEST: usize = 8 * 1024;
pub const MAX_CHUNK: usize = 32 * 1024;
/// A listing reply: a directory of tens of thousands of entries still fits.
pub const MAX_REPLY: usize = 16 * 1024 * 1024;
/// The master gives up on an upload that sends nothing for this long (and
/// removes its temporary file).  Longer than the slave's own data-connection
/// stall timeout (120 s), so the slave -- which can tell its client why --
/// gives up first.
pub const WRITE_STALL: Duration = Duration::from_secs(150);
/// How long the master waits for a download's next credit.  A credit comes
/// once per 32 KiB frame *delivered*, and the slave does not give up on a
/// client while bytes still move, so at 1200 baud they are over 4 minutes
/// apart: this allows for the slowest line (110 baud, 50 minutes).  Only a
/// backstop -- a slave whose client stalls drops the channel itself, and the
/// SSH keepalive finds a dead link.
pub const CREDIT_WAIT: Duration = Duration::from_secs(3600);

const OP_STAT: u8 = 1;
const OP_LIST: u8 = 2;
const OP_READ: u8 = 3;
const OP_WRITE: u8 = 4;
const OP_DELETE: u8 = 5;
const OP_MKDIR: u8 = 6;
const OP_RMDIR: u8 = 7;
const OP_RENAME_CHECK: u8 = 8;
const OP_RENAME: u8 = 9;
const OP_UNIQUE: u8 = 10;

const TAG_OK: u8 = 0x80;
const TAG_ERR: u8 = 0x81;
const TAG_DATA: u8 = 0x82;
const TAG_END: u8 = 0x83;
/// Slave -> master: "I have consumed one DATA frame of the download."
const TAG_CREDIT: u8 = 0x84;

/// DATA frames the master may have outstanding on a download.
///
/// **Why a download is credit-paced at all.**  The slave's russh client hands
/// each arriving packet to the channel's queue with an `await` *inside its
/// connection loop* (`client/encrypted.rs`), and that queue is bounded.  A
/// download whose FTP client reads slowly therefore filled it and stalled the
/// loop -- and with it every other FTP session sharing the connection.  With at
/// most this many 32 KiB frames in flight the queue can never fill, and a
/// download nobody is reading (an ABOR, a stalled client) stops the master
/// instead of making it read the rest of the file.
const READ_WINDOW: u32 = 4;

// ─── framing ────────────────────────────────────────────────

fn bad(what: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, what.to_string())
}

pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, tag: u8, payload: &[u8]) -> std::io::Result<()> {
    let mut head = [0u8; 5];
    head[0] = tag;
    head[1..].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    w.write_all(&head).await?;
    w.write_all(payload).await?;
    w.flush().await
}

pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> std::io::Result<(u8, Vec<u8>)> {
    let mut head = [0u8; 5];
    r.read_exact(&mut head).await?;
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    if len > max {
        return Err(bad("frame too large"));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    Ok((head[0], payload))
}

#[derive(Default)]
pub struct Enc(pub Vec<u8>);

impl Enc {
    pub fn str(mut self, s: &str) -> Self {
        let b = s.as_bytes();
        let n = b.len().min(u16::MAX as usize);
        self.0.extend_from_slice(&(n as u16).to_be_bytes());
        self.0.extend_from_slice(&b[..n]);
        self
    }
    pub fn u8(mut self, v: u8) -> Self {
        self.0.push(v);
        self
    }
    pub fn u64(mut self, v: u64) -> Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn i64(mut self, v: i64) -> Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
}

pub struct Dec<'a> {
    b: &'a [u8],
}

impl<'a> Dec<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Dec { b }
    }
    fn take(&mut self, n: usize) -> std::io::Result<&'a [u8]> {
        if self.b.len() < n {
            return Err(bad("short field"));
        }
        let (head, rest) = self.b.split_at(n);
        self.b = rest;
        Ok(head)
    }
    pub fn str(&mut self) -> std::io::Result<String> {
        let n = u16::from_be_bytes(self.take(2)?.try_into().unwrap_or([0, 0])) as usize;
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| bad("not UTF-8"))
    }
    pub fn u8(&mut self) -> std::io::Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u64(&mut self) -> std::io::Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap_or([0; 8])))
    }
    pub fn i64(&mut self) -> std::io::Result<i64> {
        Ok(i64::from_be_bytes(self.take(8)?.try_into().unwrap_or([0; 8])))
    }
}

pub fn encode_entry(e: Enc, entry: &Entry) -> Enc {
    let flags = u8::from(entry.is_dir) | (u8::from(entry.locked) << 1);
    e.str(&entry.name).u8(flags).u64(entry.len).i64(entry.mtime)
}

pub fn decode_entry(d: &mut Dec) -> std::io::Result<Entry> {
    let name = d.str()?;
    let flags = d.u8()?;
    Ok(Entry { name, is_dir: flags & 1 != 0, locked: flags & 2 != 0, len: d.u64()?, mtime: d.i64()? })
}

pub fn encode_error(e: &StoreError) -> Vec<u8> {
    let (code, text): (u8, &str) = match e {
        StoreError::NotFound => (0, ""),
        StoreError::NotADirectory => (1, ""),
        StoreError::NotAFile => (2, ""),
        StoreError::BadName(t) => (3, t),
        StoreError::Locked(t) => (4, t),
        StoreError::Busy => (5, ""),
        StoreError::Exists => (6, ""),
        StoreError::NotEmpty => (7, ""),
        StoreError::DiskFull => (8, ""),
        StoreError::BadOffset => (9, ""),
        StoreError::Denied(t) => (10, t),
        StoreError::Io(t) => (11, t),
    };
    Enc::default().u8(code).str(text).0
}

pub fn decode_error(payload: &[u8]) -> StoreError {
    let mut d = Dec::new(payload);
    let (Ok(code), Ok(text)) = (d.u8(), d.str()) else {
        return StoreError::Io("unreadable reply from the master".into());
    };
    match code {
        0 => StoreError::NotFound,
        1 => StoreError::NotADirectory,
        2 => StoreError::NotAFile,
        3 => StoreError::BadName(Cow::Owned(text)),
        4 => StoreError::Locked(Cow::Owned(text)),
        5 => StoreError::Busy,
        6 => StoreError::Exists,
        7 => StoreError::NotEmpty,
        8 => StoreError::DiskFull,
        9 => StoreError::BadOffset,
        10 => StoreError::Denied(Cow::Owned(text)),
        _ => StoreError::Io(text),
    }
}

pub(super) fn encode_mode(e: Enc, mode: WriteMode) -> Enc {
    match mode {
        WriteMode::Replace => e.u8(0).u64(0),
        WriteMode::Append => e.u8(1).u64(0),
        WriteMode::At(n) => e.u8(2).u64(n),
        WriteMode::New => e.u8(3).u64(0),
    }
}

pub(super) fn decode_mode(d: &mut Dec) -> std::io::Result<WriteMode> {
    let (m, n) = (d.u8()?, d.u64()?);
    Ok(match m {
        0 => WriteMode::Replace,
        1 => WriteMode::Append,
        2 => WriteMode::At(n),
        3 => WriteMode::New,
        _ => return Err(bad("unknown write mode")),
    })
}

// ─── the master: serve one store channel ────────────────────

/// Serve one slave's store channel until it closes.  Runs [`LocalStore`], so
/// every rule is this machine's.
pub async fn serve<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, slave: String) {
    let store = LocalStore;
    loop {
        let Ok((op, payload)) = read_frame(&mut s, MAX_REQUEST).await else {
            return;
        };
        // Credits for frames the slave consumed after the download ended
        // arrive between requests; they mean nothing now.
        if op == TAG_CREDIT {
            continue;
        }
        if serve_one(&store, &mut s, op, &payload, &slave).await.is_err() {
            return;
        }
    }
}

async fn reply<S: AsyncWrite + Unpin>(s: &mut S, r: Result<Vec<u8>, StoreError>) -> std::io::Result<()> {
    match r {
        Ok(p) => write_frame(s, TAG_OK, &p).await,
        Err(e) => write_frame(s, TAG_ERR, &encode_error(&e)).await,
    }
}

async fn serve_one<S: AsyncRead + AsyncWrite + Unpin>(
    store: &LocalStore,
    s: &mut S,
    op: u8,
    payload: &[u8],
    slave: &str,
) -> std::io::Result<()> {
    let mut d = Dec::new(payload);
    match op {
        OP_STAT => {
            let path = d.str()?;
            let r = store.stat(&path).await.map(|e| encode_entry(Enc::default(), &e).0);
            reply(s, r).await
        }
        OP_LIST => {
            let path = d.str()?;
            let r = store.list(&path).await.map(|entries| {
                let mut e = Enc::default().u64(entries.len() as u64);
                for entry in &entries {
                    e = encode_entry(e, entry);
                }
                e.0
            });
            reply(s, r).await
        }
        OP_DELETE | OP_MKDIR | OP_RMDIR | OP_RENAME_CHECK => {
            let path = d.str()?;
            let r = match op {
                OP_DELETE => store.delete(&path).await,
                OP_MKDIR => store.mkdir(&path).await,
                OP_RMDIR => store.rmdir(&path).await,
                _ => store.check_rename_source(&path).await,
            };
            if r.is_ok() && op != OP_RENAME_CHECK {
                glog!("FTP (for slave {}): {} {}", slave, ["", "", "", "", "", "DELE", "MKD", "RMD"][op as usize], path);
            }
            reply(s, r.map(|()| Vec::new())).await
        }
        OP_RENAME => {
            let (from, to) = (d.str()?, d.str()?);
            let r = store.rename(&from, &to).await;
            if r.is_ok() {
                glog!("FTP (for slave {}): renamed {} to {}", slave, from, to);
            }
            reply(s, r.map(|()| Vec::new())).await
        }
        OP_UNIQUE => {
            let dir = d.str()?;
            let hint = d.str()?;
            let hint = (!hint.is_empty()).then_some(hint);
            let r = store.unique_name(&dir, hint).await.map(|n| Enc::default().str(&n).0);
            reply(s, r).await
        }
        OP_READ => {
            let path = d.str()?;
            let offset = d.u64()?;
            let mut file = match store.open_read(&path, offset).await {
                Ok(f) => f,
                Err(e) => return reply(s, Err(e)).await,
            };
            write_frame(s, TAG_OK, &[]).await?;
            let mut buf = vec![0u8; MAX_CHUNK];
            let mut sent = 0u64;
            let mut credits = READ_WINDOW;
            loop {
                while credits == 0 {
                    let (tag, _) = tokio::time::timeout(CREDIT_WAIT, read_frame(s, MAX_REQUEST))
                        .await
                        .map_err(|_| bad("download stalled"))??;
                    if tag != TAG_CREDIT {
                        return Err(bad("unexpected frame in a download"));
                    }
                    credits += 1;
                }
                match file.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        write_frame(s, TAG_DATA, &buf[..n]).await?;
                        sent += n as u64;
                        credits -= 1;
                    }
                    Err(e) => {
                        write_frame(s, TAG_END, &[]).await?;
                        return reply(s, Err(StoreError::Io(e.kind().to_string()))).await;
                    }
                }
            }
            write_frame(s, TAG_END, &[]).await?;
            glog!("FTP (for slave {}): sent {} ({} bytes)", slave, path, sent);
            reply(s, Ok(Vec::new())).await
        }
        OP_WRITE => {
            let path = d.str()?;
            let mode = decode_mode(&mut d)?;
            let mut upload = match store.begin_write(&path, mode).await {
                Ok(u) => u,
                Err(e) => return reply(s, Err(e)).await,
            };
            write_frame(s, TAG_OK, &[]).await?;
            let mut got = 0u64;
            // A write that fails here (disk full, a bad card) is kept and the
            // rest of the upload read and discarded, so the slave hears why at
            // END.  Ending the channel instead left the slave writing into a
            // window nobody read until its 120 s stall timer said `426`.
            let mut failed: Option<StoreError> = None;
            loop {
                // A stalled or vanished slave ends the upload here; dropping
                // `upload` removes a Replace upload's temporary file.
                let (tag, data) = tokio::time::timeout(WRITE_STALL, read_frame(s, MAX_CHUNK))
                    .await
                    .map_err(|_| bad("upload stalled"))??;
                match tag {
                    TAG_DATA => {
                        if failed.is_none()
                            && let Err(e) = upload.file.write_all(&data).await
                        {
                            failed = Some(super::store::io_err(e));
                        }
                        got += data.len() as u64;
                    }
                    TAG_END => break,
                    _ => return Err(bad("unexpected frame in an upload")),
                }
            }
            if let Some(e) = failed {
                glog!("FTP (for slave {}): {} not saved ({:?})", slave, path, e);
                drop(upload);
                return reply(s, Err(e)).await;
            }
            // Flushed, synced and renamed before the answer: the slave says
            // 226 only once the bytes are on this disk.
            let r = upload.finish().await;
            if r.is_ok() {
                glog!("FTP (for slave {}): received {} ({} bytes)", slave, path, got);
            }
            reply(s, r.map(|()| Vec::new())).await
        }
        _ => Err(bad("unknown store operation")),
    }
}

// ─── the slave: the shared connection ───────────────────────

type Chan = russh::ChannelStream<russh::client::Msg>;

/// A session's channel and the connection it runs on.  The connection is kept
/// beside it so the session can tell when that connection has died or been
/// replaced -- and so a replaced connection is closed once no channel holds it
/// any more, not while transfers are still running on it.
struct Link {
    ch: Chan,
    session: Arc<crate::relay::RelaySession>,
}

struct Shared {
    key: (String, u16, String),
    session: Arc<crate::relay::RelaySession>,
}

/// The live shared connection, for [`is_current`] -- kept apart from
/// [`shared`], which is held through a whole reconnect (up to a minute), so
/// that a session asking "is my channel still good?" never waits on someone
/// else's reconnect.
fn current() -> &'static std::sync::Mutex<std::sync::Weak<crate::relay::RelaySession>> {
    static C: std::sync::OnceLock<std::sync::Mutex<std::sync::Weak<crate::relay::RelaySession>>> =
        std::sync::OnceLock::new();
    C.get_or_init(Default::default)
}

fn set_current(session: Option<&Arc<crate::relay::RelaySession>>) {
    *current().lock().unwrap_or_else(|e| e.into_inner()) = session.map(Arc::downgrade).unwrap_or_default();
}

fn shared() -> &'static tokio::sync::Mutex<Option<Shared>> {
    static S: std::sync::OnceLock<tokio::sync::Mutex<Option<Shared>>> = std::sync::OnceLock::new();
    S.get_or_init(Default::default)
}

/// Live `RemoteStore`s; the shared connection closes a minute after this
/// reaches zero.
static LIVE: AtomicUsize = AtomicUsize::new(0);
/// Bumped each time `LIVE` leaves zero.  A linger task closes the connection
/// only if no FTP session has started since it was spawned -- otherwise two
/// lingers from a quick 1-0-1-0 would let the first close the second's
/// connection early, and a login racing a linger could lose its connection
/// the moment it was opened.
static EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
const LINGER: Duration = Duration::from_secs(60);
const CHANNEL_WAIT: Duration = Duration::from_secs(15);

/// Open a store channel to the master, connecting first if need be.  The text
/// of an error is what the FTP client is told.
async fn open_channel() -> Result<Link, String> {
    let cfg = config::get_config();
    if cfg.slave_master_host.trim().is_empty() {
        return Err("no master gateway is configured".into());
    }
    let key = (cfg.slave_master_host.clone(), cfg.slave_master_port, cfg.slave_master_username.clone());
    let mut guard = shared().lock().await;
    if let Some(sh) = guard.as_ref()
        && sh.key == key
        && !sh.session.is_closed()
    {
        match open_store_channel(&sh.session).await {
            Ok(ch) => return Ok(Link { ch, session: sh.session.clone() }),
            // The connection died under us: reconnect below.
            Err(crate::relay::RelayConnectError::Network(_)) => {}
            Err(e) => return Err(describe(e)),
        }
    }
    let session = tokio::time::timeout(
        Duration::from_secs(20),
        crate::relay::connect_master_session(&key.0, key.1, &key.2, &cfg.slave_master_password),
    )
    .await
    .map_err(|_| "the master gateway did not answer".to_string())?
    .map_err(describe)?;
    // The host key verified, so a pinned-key warning for this master no
    // longer applies -- the relay path withdraws it the same way.
    crate::resolve::clear(&crate::resolve::Problem::MasterHostKeyChanged { host: key.0.clone(), port: key.1 }.id());
    let session = Arc::new(session);
    // A connection being replaced is closed, not just dropped: dropping a
    // russh handle closes nothing, and the old one would stay authenticated
    // on the master -- holding its slots -- for as long as keepalives last.
    // Not while anything still uses it, though: a connection replaced because
    // one channel open was slow may be carrying other sessions' healthy
    // transfers.  Each session's `Link` holds the connection, and moves to the
    // new one at its next operation; the old one is closed when the last lets
    // go.
    set_current(Some(&session));
    if let Some(old) = guard.replace(Shared { key, session: session.clone() }) {
        tokio::spawn(retire(old.session));
    }
    let ch = open_store_channel(&session).await.map_err(describe)?;
    Ok(Link { ch, session })
}

/// Close a replaced connection once no session's channel is on it -- or after
/// an hour regardless: a session's `Link` lets go only at its next operation,
/// and with the idle timeout off an idle client would otherwise keep the old
/// connection (a login and an `ftp-store` slot on the master) for ever.
async fn retire(old: Arc<crate::relay::RelaySession>) {
    let give_up = tokio::time::Instant::now() + Duration::from_secs(3600);
    while Arc::strong_count(&old) > 1 && !old.is_closed() && tokio::time::Instant::now() < give_up {
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    let _ = old.disconnect(russh::Disconnect::ByApplication, "FTP reconnect", "").await;
}

/// Whether a session's channel is still on the live shared connection.  Not
/// when that connection has closed (a master restart while the client sat
/// idle) or been replaced: the operation about to run would fail -- or, for
/// one that changes something, fail without a retry -- so a fresh channel is
/// opened first.
fn is_current(link: &Link) -> bool {
    if link.session.is_closed() {
        return false;
    }
    let live = current().lock().unwrap_or_else(|e| e.into_inner()).upgrade();
    live.is_some_and(|live| Arc::ptr_eq(&live, &link.session))
}

/// `open_exec_channel` with a bound on the whole of it: opening the channel
/// itself has no timeout of its own, and the shared lock is held across this,
/// so a half-open link must not keep every other FTP login waiting until the
/// keepalive gives up.
async fn open_store_channel(session: &crate::relay::RelaySession) -> Result<Chan, crate::relay::RelayConnectError> {
    tokio::time::timeout(CHANNEL_WAIT + Duration::from_secs(5), crate::relay::open_exec_channel(session, STORE_COMMAND, CHANNEL_WAIT))
        .await
        .unwrap_or_else(|_| Err(crate::relay::RelayConnectError::Network("the master did not open a channel".into())))
}

/// Count an FTP session in.  Before its channel is opened, so a linger
/// waiting on the shared lock sees it.
fn hold() {
    if LIVE.fetch_add(1, Ordering::SeqCst) == 0 {
        EPOCH.fetch_add(1, Ordering::SeqCst);
    }
}

/// Count one out; the last out starts the linger.  Also the path for a login
/// whose first channel was refused, so its connection doesn't stay open.
fn release() {
    // Read before the count drops, so a session starting in between always
    // shows up as a newer epoch to this linger.
    let epoch = EPOCH.load(Ordering::SeqCst);
    if LIVE.fetch_sub(1, Ordering::SeqCst) == 1 {
        tokio::spawn(async move {
            tokio::time::sleep(LINGER).await;
            // Taken under the lock, disconnected after it: the disconnect may
            // wait on russh, and no FTP login should wait behind that.
            let idle = {
                let mut guard = shared().lock().await;
                if LIVE.load(Ordering::SeqCst) == 0 && EPOCH.load(Ordering::SeqCst) == epoch {
                    set_current(None);
                    guard.take()
                } else {
                    None
                }
            };
            if let Some(sh) = idle {
                let _ = sh.session.disconnect(russh::Disconnect::ByApplication, "FTP idle", "").await;
            }
        });
    }
}

fn describe(e: crate::relay::RelayConnectError) -> String {
    match e {
        crate::relay::RelayConnectError::Network(m) => {
            glog!("FTP (slave): master unreachable: {}", m);
            "the master gateway is unavailable".into()
        }
        crate::relay::RelayConnectError::Auth(m) => {
            glog!("FTP (slave): master refused this slave: {}", m);
            "the master gateway refused this slave's login".into()
        }
        crate::relay::RelayConnectError::Refused(m) | crate::relay::RelayConnectError::Taken(m) => {
            glog!("FTP (slave): master declined the FTP channel: {}", m);
            "the master refused: relays off, at capacity, or too old for FTP".into()
        }
    }
}

/// One FTP session's view of the master.
pub struct RemoteStore {
    chan: Arc<tokio::sync::Mutex<Option<Link>>>,
}

impl Drop for RemoteStore {
    fn drop(&mut self) {
        release();
    }
}

type Guard = tokio::sync::OwnedMutexGuard<Option<Link>>;

/// The channel in a session's guard, if it has one.
fn chan_of(g: &mut Guard) -> Option<&mut Chan> {
    g.as_mut().map(|l| &mut l.ch)
}

pub(super) fn lost(e: std::io::Error) -> StoreError {
    StoreError::Io(format!("lost the master ({})", e.kind()))
}

impl RemoteStore {
    /// Open this session's channel to the master.  Called at login, so a
    /// master that can't be reached is said at once (`421`).
    pub async fn connect() -> Result<RemoteStore, String> {
        // Held by a guard, so a login whose future is dropped part-way can't
        // leave the count raised and the connection never lingering out.
        struct Held(bool);
        impl Drop for Held {
            fn drop(&mut self) {
                if self.0 {
                    release();
                }
            }
        }
        hold();
        let mut held = Held(true);
        let chan = open_channel().await?;
        // From here the RemoteStore's own Drop releases.
        held.0 = false;
        Ok(RemoteStore { chan: Arc::new(tokio::sync::Mutex::new(Some(chan))) })
    }

    async fn channel(&self) -> Result<Guard, StoreError> {
        let mut g = self.chan.clone().lock_owned().await;
        if let Some(link) = g.as_ref()
            && !is_current(link)
        {
            *g = None;
        }
        if g.is_none() {
            *g = Some(open_channel().await.map_err(StoreError::Io)?);
        }
        Ok(g)
    }

    /// [`Self::call_once`], tried a second time for a request that changes
    /// nothing, when the first failed because the channel or the connection
    /// had gone (a master restart while the client sat idle): the module's
    /// promise that a dropped channel is "simply reopened on the next
    /// operation" means that operation, not the one after it.
    async fn call(&self, op: u8, payload: Vec<u8>) -> Result<Vec<u8>, StoreError> {
        let first = self.call_once(op, payload.clone()).await;
        let idempotent = matches!(op, OP_STAT | OP_LIST | OP_RENAME_CHECK | OP_UNIQUE);
        match first {
            Err(StoreError::Io(ref m)) if idempotent && m.starts_with("lost the master") => self.call_once(op, payload).await,
            other => other,
        }
    }

    /// One request, one reply.  A broken channel is dropped, so the next
    /// operation reopens it.
    async fn call_once(&self, op: u8, payload: Vec<u8>) -> Result<Vec<u8>, StoreError> {
        let mut g = self.channel().await?;
        let Some(ch) = chan_of(&mut g) else { return Err(StoreError::Io("no channel".into())) };
        let r = async {
            write_frame(ch, op, &payload).await?;
            read_frame(ch, MAX_REPLY).await
        }
        .await;
        match r {
            Ok((TAG_OK, p)) => Ok(p),
            Ok((TAG_ERR, p)) => Err(decode_error(&p)),
            Ok(_) => {
                *g = None;
                Err(StoreError::Io("unexpected reply from the master".into()))
            }
            Err(e) => {
                *g = None;
                Err(lost(e))
            }
        }
    }

    fn path_req(path: &str) -> Vec<u8> {
        Enc::default().str(path).0
    }

    pub async fn stat(&self, path: &str) -> Result<Entry, StoreError> {
        let p = self.call(OP_STAT, Self::path_req(path)).await?;
        decode_entry(&mut Dec::new(&p)).map_err(lost)
    }

    pub async fn list(&self, path: &str) -> Result<Vec<Entry>, StoreError> {
        let p = self.call(OP_LIST, Self::path_req(path)).await?;
        let mut d = Dec::new(&p);
        let n = d.u64().map_err(lost)?;
        let mut out = Vec::new();
        for _ in 0..n {
            out.push(decode_entry(&mut d).map_err(lost)?);
        }
        Ok(out)
    }

    pub async fn delete(&self, path: &str) -> Result<(), StoreError> {
        self.call(OP_DELETE, Self::path_req(path)).await.map(|_| ())
    }
    pub async fn mkdir(&self, path: &str) -> Result<(), StoreError> {
        self.call(OP_MKDIR, Self::path_req(path)).await.map(|_| ())
    }
    pub async fn rmdir(&self, path: &str) -> Result<(), StoreError> {
        self.call(OP_RMDIR, Self::path_req(path)).await.map(|_| ())
    }
    pub async fn check_rename_source(&self, path: &str) -> Result<(), StoreError> {
        self.call(OP_RENAME_CHECK, Self::path_req(path)).await.map(|_| ())
    }
    pub async fn rename(&self, from: &str, to: &str) -> Result<(), StoreError> {
        self.call(OP_RENAME, Enc::default().str(from).str(to).0).await.map(|_| ())
    }
    pub async fn unique_name(&self, dir: &str, hint: Option<String>) -> Result<String, StoreError> {
        let p = self.call(OP_UNIQUE, Enc::default().str(dir).str(hint.as_deref().unwrap_or("")).0).await?;
        Dec::new(&p).str().map_err(lost)
    }

    /// Start a download: the master opens the file and the bytes follow.
    pub async fn open_read(&self, path: &str, offset: u64) -> Result<RemoteRead, StoreError> {
        let mut g = self.channel().await?;
        let Some(ch) = chan_of(&mut g) else { return Err(StoreError::Io("no channel".into())) };
        let r = async {
            write_frame(ch, OP_READ, &Enc::default().str(path).u64(offset).0).await?;
            read_frame(ch, MAX_REPLY).await
        }
        .await;
        match r {
            Ok((TAG_OK, _)) => Ok(RemoteRead { guard: Some(g), pending: Vec::new(), at: 0, done: false }),
            Ok((TAG_ERR, p)) => Err(decode_error(&p)),
            Ok(_) => {
                *g = None;
                Err(StoreError::Io("unexpected reply from the master".into()))
            }
            Err(e) => {
                *g = None;
                Err(lost(e))
            }
        }
    }

    /// Start an upload: the master opens the target (all its checks run
    /// there) before the client is told to send.
    pub async fn begin_write(&self, path: &str, mode: WriteMode) -> Result<RemoteWrite, StoreError> {
        let mut g = self.channel().await?;
        let Some(ch) = chan_of(&mut g) else { return Err(StoreError::Io("no channel".into())) };
        let r = async {
            write_frame(ch, OP_WRITE, &encode_mode(Enc::default().str(path), mode).0).await?;
            read_frame(ch, MAX_REPLY).await
        }
        .await;
        match r {
            Ok((TAG_OK, _)) => Ok(RemoteWrite { guard: Some(g) }),
            Ok((TAG_ERR, p)) => Err(decode_error(&p)),
            Ok(_) => {
                *g = None;
                Err(StoreError::Io("unexpected reply from the master".into()))
            }
            Err(e) => {
                *g = None;
                Err(lost(e))
            }
        }
    }
}

/// A download from the master.  Holds the session's channel for its length;
/// dropped unfinished (ABOR, a lost client), it drops the channel too, since
/// the stream can't be resynchronised -- the next operation reopens one.
pub struct RemoteRead {
    guard: Option<Guard>,
    pending: Vec<u8>,
    at: usize,
    done: bool,
}

impl RemoteRead {
    pub async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.at < self.pending.len() {
                let n = (self.pending.len() - self.at).min(buf.len());
                buf[..n].copy_from_slice(&self.pending[self.at..self.at + n]);
                self.at += n;
                return Ok(n);
            }
            if self.done {
                return Ok(0);
            }
            let Some(ch) = self.guard.as_mut().and_then(chan_of) else {
                return Err(bad("no channel"));
            };
            let (tag, data) = read_frame(ch, MAX_CHUNK).await?;
            match tag {
                TAG_DATA => {
                    self.pending = data;
                    self.at = 0;
                    // Consumed: the master may send one more.
                    write_frame(ch, TAG_CREDIT, &[]).await?;
                }
                TAG_END => {
                    let (tag, p) = read_frame(ch, MAX_REPLY).await?;
                    self.done = true;
                    match tag {
                        // The master answered, so the channel is in step and
                        // is kept for the next operation.
                        TAG_OK => {
                            self.guard.take();
                            return Ok(0);
                        }
                        TAG_ERR => {
                            self.guard.take();
                            let (_, text) = decode_error(&p).reply();
                            return Err(std::io::Error::other(text));
                        }
                        // Anything else: out of step; the guard's drop
                        // discards the channel.
                        _ => return Err(bad("unexpected reply after a download")),
                    }
                }
                _ => return Err(bad("unexpected frame in a download")),
            }
        }
    }
}

impl Drop for RemoteRead {
    fn drop(&mut self) {
        if let Some(mut g) = self.guard.take() {
            *g = None;
        }
    }
}

/// An upload to the master; see [`RemoteRead`] for the channel's fate.
pub struct RemoteWrite {
    guard: Option<Guard>,
}

impl RemoteWrite {
    pub async fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        let Some(ch) = self.guard.as_mut().and_then(chan_of) else {
            return Err(bad("no channel"));
        };
        for chunk in data.chunks(MAX_CHUNK) {
            write_frame(ch, TAG_DATA, chunk).await?;
        }
        Ok(())
    }

    /// End the upload; the master flushes, syncs and renames before answering.
    pub async fn finish(mut self) -> Result<(), StoreError> {
        let Some(ch) = self.guard.as_mut().and_then(chan_of) else {
            return Err(StoreError::Io("no channel".into()));
        };
        let r = async {
            write_frame(ch, TAG_END, &[]).await?;
            read_frame(ch, MAX_REPLY).await
        }
        .await;
        match r {
            Ok((TAG_OK, _)) => {
                self.guard.take();
                Ok(())
            }
            Ok((TAG_ERR, p)) => {
                self.guard.take();
                Err(decode_error(&p))
            }
            Ok(_) => Err(StoreError::Io("unexpected reply from the master".into())),
            Err(e) => Err(lost(e)),
        }
    }
}

impl Drop for RemoteWrite {
    fn drop(&mut self) {
        if let Some(mut g) = self.guard.take() {
            *g = None;
        }
    }
}
