//! XMODEM Protocol Module
//!
//! Implements the XMODEM file transfer protocol with CRC-16 and checksum modes:
//! - xmodem_receive: receive file data from a sender (upload)
//! - xmodem_send: send file data to a receiver (download)
//! - Raw I/O helpers with telnet IAC escaping
//! - CRC-16 (CCITT polynomial 0x1021) computation

use tokio::io::{AsyncRead, AsyncWrite};

use crate::config;
use crate::logger::glog;
use crate::telnet::is_esc_key;
use crate::tnio::{is_can_abort, nvt_read_byte, raw_write_bytes, retries_exhausted, ReadState, CAN};

// XMODEM protocol constants
const SOH: u8 = 0x01;
/// XMODEM-1K block header: the next block is 1024 bytes of payload.
const STX: u8 = 0x02;
const EOT: u8 = 0x04;
const ACK: u8 = 0x06;
const NAK: u8 = 0x15;
const SUB: u8 = 0x1A;
const CRC_REQUEST: u8 = b'C';

// Telnet IAC + raw I/O now live in `crate::tnio` (shared with kermit
// and zmodem).  Local-only XMODEM bytes stay above.

pub(crate) const XMODEM_BLOCK_SIZE: usize = 128;
/// XMODEM-1K block size.  The sender chooses per-block; the receiver
/// branches on the `SOH` / `STX` header byte to know which one arrived.
pub(crate) const XMODEM_1K_BLOCK_SIZE: usize = 1024;

/// Hard cap on file size — sourced from `tnio::MAX_FILE_SIZE` so all
/// four protocols agree on a single value.  Cast to `usize` once here
/// because XMODEM's frame counter is already `usize`.
const MAX_FILE_SIZE: usize = crate::tnio::MAX_FILE_SIZE as usize;
/// Hard cap on the number of files accepted in one YMODEM batch, so a sender
/// that never sends the end-of-batch terminator (or a hostile peer streaming
/// endless files) can't accumulate files without bound.  This bounds the file
/// *count*; each file is separately capped at `MAX_FILE_SIZE`, so the batch's
/// aggregate memory is bounded by `MAX_BATCH_FILES × MAX_FILE_SIZE`.  Mirrors
/// Kermit's `MAX_BATCH_FILES`.
const MAX_BATCH_FILES: usize = 1000;
/// Time allowed for the full 131-byte block body (after SOH) to arrive.
const BLOCK_BODY_TIMEOUT_SECS: u64 = 60;
/// Auto-detect (first block only) grace window for the SECOND CRC trailer
/// byte.  A genuine CRC sender writes the low byte back-to-back with the
/// high byte, so it always arrives well within this window.  A strict
/// lock-step checksum-only sender (vintage Christensen 1977 / CP/M MODEM7 /
/// C64 BBS uploader that ignored our 'C') instead emits ONE trailer byte and
/// waits for our ACK/NAK — an unconditional second read would then block for
/// the full `BLOCK_BODY_TIMEOUT_SECS` (X1).  When the low byte does not
/// arrive in this window we conclude there is no second trailer byte and fall
/// back to 1-byte-checksum validation.  Kept generous enough that inter-byte
/// jitter on a real CRC trailer can never be mistaken for its absence.
pub(crate) const AUTO_DETECT_TRAILER_TIMEOUT_SECS: u64 = 3;

/// Classification of the block read between YMODEM batch files (after an EOT).
enum InterFileBlock0 {
    /// A block 0 carrying a filename — the next file in the batch.  The name is
    /// `None` when it wasn't valid UTF-8 (the file is still received; the caller
    /// generates a fallback name).
    File(Option<String>, Option<YmodemReceiveMeta>),
    /// The end-of-batch terminator (block 0 whose filename field starts NUL).
    Terminator,
    /// A block 0 that failed CRC / header validation — retryable via NAK.
    Invalid,
    /// The last file's EOT again: our ACK of it did not arrive.
    EotAgain,
    /// CAN CAN: the sender cancelled the rest of the batch.
    Cancelled,
    /// The peer sent something other than a block 0 (or nothing) — end the batch.
    NotBlock0,
}

#[derive(Clone, Copy)]
enum TransferMode {
    Checksum,
    Crc16,
}

/// YMODEM header metadata supplied by the caller when sending in
/// YMODEM (batch) mode.  Filename and size are mandatory; receivers
/// use the size for exact end-of-file truncation (Forsberg §5).
/// `modtime` (UNIX seconds) and `mode` (UNIX permission bits) are
/// optional informational fields per Forsberg §6.1 — when supplied
/// they're emitted in their respective slots, when `None` they're
/// emitted as octal `0` (the spec-defined "unknown" sentinel).
/// Passing `None` for the whole `Option<YmodemHeader>` parameter to
/// `xmodem_send` selects plain XMODEM mode (no block 0 at all).
#[derive(Clone)]
pub(crate) struct YmodemHeader {
    pub filename: String,
    pub size: u64,
    pub modtime: Option<u64>,
    pub mode: Option<u32>,
}

/// Metadata parsed out of a YMODEM block 0 by the receiver.  All fields
/// are `Option` because the spec allows minimal senders that emit only
/// the filename, or filename + size.  When present, `mode` is masked to
/// `0o7777` by the parser to keep setuid/setgid/sticky bits visible to
/// callers that want them, but the upload-save path masks further to
/// `0o777` before applying.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct YmodemReceiveMeta {
    pub size: Option<u64>,
    pub modtime: Option<u64>,
    pub mode: Option<u32>,
}

/// One file received by `xmodem_receive_batch`.  Plain XMODEM and single-file
/// YMODEM yield a one-element `Vec`; a YMODEM batch (`sb file1 file2 …`) yields
/// one entry per file.  `filename` is the YMODEM block-0 name (needed to name
/// files 2..N in a batch); it is `None` for plain XMODEM, which carries no name.
#[derive(Clone, Debug, Default)]
pub(crate) struct XmodemReceivedFile {
    pub filename: Option<String>,
    pub data: Vec<u8>,
    pub meta: Option<YmodemReceiveMeta>,
}

// =============================================================================
// XMODEM PROTOCOL - RECEIVE (UPLOAD)
// =============================================================================

/// Apply YMODEM end-of-file truncation to one received file's bytes: prefer the
/// exact size reported in block 0 (Forsberg 1988 §5 — preserves files that
/// legitimately end in 0x1A), else strip trailing SUB padding.  Extracted so
/// `xmodem_receive_batch` can finalize every file in a batch, not just the last.
fn finalize_received_file(
    mut data: Vec<u8>,
    meta: &Option<YmodemReceiveMeta>,
    verbose: bool,
) -> Vec<u8> {
    let reported_size = meta.as_ref().and_then(|m| m.size);
    let truncated_by_size = if let Some(size) = reported_size {
        if let Some(target) = size_truncation_target(size, data.len()) {
            data.truncate(target);
            if verbose { glog!("XMODEM recv: truncated to YMODEM size {} bytes", target); }
            true
        } else {
            if verbose { glog!("XMODEM recv: reported size {} > received {}, falling back to SUB strip", size, data.len()); }
            false
        }
    } else {
        false
    };
    if !truncated_by_size {
        while data.last() == Some(&SUB) {
            data.pop();
        }
    }
    data
}

/// The length to cut a received file to, if block 0's declared size is one
/// the data reaches.  Converted **before** comparing: `size as usize` on a
/// 32-bit host (the ARMv6 Pi build) wraps a declared 4 GiB + 10 to 10, and a
/// 300-byte file would be cut to 10 bytes by a size that had nothing to do
/// with it.  A size no `usize` can hold is simply larger than anything we
/// received.
fn size_truncation_target(size: u64, received: usize) -> Option<usize> {
    usize::try_from(size).ok().filter(|&target| target <= received)
}

/// Single-file wrapper around `xmodem_receive_batch` — returns the first (and,
/// for plain XMODEM or a single-file YMODEM transfer, only) received file.
/// Test-only: production code calls `xmodem_receive_batch` directly, but the
/// extensive single-file test suite drives this shape unchanged, which keeps
/// it as the regression guard for the per-file receive path.
#[cfg(test)]
pub(crate) async fn xmodem_receive(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
) -> Result<(Vec<u8>, Option<YmodemReceiveMeta>), String> {
    let mut files = xmodem_receive_batch(reader, writer, is_tcp, is_petscii, verbose).await?;
    if files.is_empty() {
        return Ok((Vec::new(), None));
    }
    let first = files.remove(0);
    Ok((first.data, first.meta))
}

/// The all-or-nothing shape of the batch receive, for the tests that drive
/// it: any error is the whole answer, and files it confirmed are dropped.
/// Production calls [`xmodem_receive_batch_keeping`], which does not.
#[cfg(test)]
pub(crate) async fn xmodem_receive_batch(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
) -> Result<Vec<XmodemReceivedFile>, String> {
    let got = xmodem_receive_batch_keeping(reader, writer, is_tcp, is_petscii, verbose).await;
    match got.error {
        Some(e) => Err(e),
        None => Ok(got.files),
    }
}

/// What a batch receive hands back: every file the **sender was told had
/// arrived**, and -- when the session then failed -- why.  Shared by YMODEM
/// and ZMODEM.
///
/// Both halves, because a batch can succeed and fail at once.  A YMODEM file
/// is confirmed when we ACK its EOT and a ZMODEM one when we answer its ZEOF
/// with ZRINIT; from then on the sender counts it delivered and moves on.
/// Returning only `Err` for a later failure -- a cancel, a corrupt file 3 --
/// threw away files 1 and 2 that both ends had agreed were done, while a
/// sender that merely went *quiet* between files kept them: the same batch
/// saved or lost depending on how it ended.  The file in flight at the
/// failure was never confirmed and is not in `files`.
#[derive(Debug)]
pub(crate) struct BatchReceipt<T> {
    pub files: Vec<T>,
    pub error: Option<String>,
}

impl<T> BatchReceipt<T> {
    /// Split for a caller that saves what it can: `Err` only when the batch
    /// failed with nothing to save, else the files and any error to report
    /// after saving them.
    pub(crate) fn into_parts(self) -> Result<(Vec<T>, Option<String>), String> {
        match self.error {
            Some(e) if self.files.is_empty() => Err(e),
            error => Ok((self.files, error)),
        }
    }
}

/// Receive an XMODEM / YMODEM upload (a YMODEM batch yields one entry per
/// file).  Never loses a confirmed file to a later error: see [`BatchReceipt`].
pub(crate) async fn xmodem_receive_batch_keeping(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
) -> BatchReceipt<XmodemReceivedFile> {
    let mut files = Vec::new();
    let error = receive_batch_into(reader, writer, is_tcp, is_petscii, verbose, &mut files)
        .await
        .err();
    BatchReceipt { files, error }
}

/// The receive itself.  Completed files go into `files` as each is
/// confirmed, so whatever this returns, the caller still holds them.
async fn receive_batch_into(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
    files: &mut Vec<XmodemReceivedFile>,
) -> Result<(), String> {
    let cfg = config::get_config();
    let negotiation_timeout = cfg.xmodem_negotiation_timeout;
    let block_timeout = cfg.xmodem_block_timeout;
    let max_retries = cfg.xmodem_max_retries;
    let negotiation_retry_interval = cfg.xmodem_negotiation_retry_interval;

    let mut file_data = Vec::new();
    let mut expected_block: u8 = 1;
    let mut state_owned = ReadState::default();
    let state = &mut state_owned;
    // Set when we successfully handle a YMODEM filename-header block so
    // the EOT handler knows to run the end-of-batch handshake.
    let mut ymodem_mode = false;
    // Parsed metadata from a YMODEM block 0.  Reported file length, when
    // present, drives end-of-transfer truncation (Forsberg §5) instead of
    // SUB-stripping — critical for files that legitimately end in 0x1A
    // bytes.  Modtime and mode are returned to the caller for fs-attribute
    // application after save; we don't apply them ourselves.
    let mut ymodem_meta: Option<YmodemReceiveMeta> = None;
    // The filename of the file currently being received (from its YMODEM
    // block 0).  Completed files go to the caller's `files`: one entry per
    // file of a YMODEM batch, exactly one for plain XMODEM / single YMODEM.
    let mut current_filename: Option<String> = None;
    let mut negotiation_deadline =
        tokio::time::Instant::now() + tokio::time::Duration::from_secs(negotiation_timeout);

    if verbose { glog!("XMODEM recv: starting negotiation (is_tcp={}, is_petscii={})", is_tcp, is_petscii); }

    // Negotiate mode: try CRC first ('C') for 2/3 of the negotiation
    // window, then fall back to checksum (NAK) for the remaining time.
    // With default config (45s window / 7s retry interval) that's ~4
    // CRC requests before the fallback — plenty of time for the user to
    // start a CRC-capable sender.
    let mut mode = TransferMode::Crc16;
    let mut attempt: u32 = 0;
    // **Receiving the byte we are transmitting means the peer is receiving
    // too.**  A start request -- `C` or `NAK` -- is only ever sent BY a
    // receiver, so seeing one arrive while we are sending them is not noise
    // and not a coincidence: both ends are waiting for a sender.  Measured on
    // a C64: `U` pressed here instead of `D`, with NovaTerm told to download,
    // produced twelve rounds of "ignoring unexpected byte 0x43" and then
    // "Negotiation timeout", which names neither the cause nor the remedy.
    //
    // It is recorded rather than acted on, because **the condition is not
    // permanent**: we keep re-sending for the whole negotiation window, so an
    // operator who notices and switches their terminal to *send* still
    // completes normally.  Aborting on the first mirrored byte would destroy
    // that recovery.  The diagnosis is instead attached to the failure, which
    // is the message that reaches a terminal whose screen has come back.
    let mut peer_also_receiving = false;
    // How many of our own start requests have come back at us.  One is an
    // echo; two is taken as a peer.  That is a judgement, not a proof: a line
    // that echoes *every* request (a loopback plug, a half-duplex wire) also
    // produces one per attempt and reads the same, so the diagnosis can be
    // wrong for a fault that persists -- it is only ever advice on a failure.
    let mut mirrored_requests: u32 = 0;
    // A lone EOT before any block, NAKed once and believed only when the
    // sender repeats it -- the same Forsberg confirmation the main loop
    // makes.  Taken on sight, one noise 0x04 on a serial line became an
    // empty "complete" upload, and with Overwrite on it replaced a file.
    let mut early_eot_seen = false;
    // Blocks refused so far, block 0 included, and whether the purge after
    // one ended on a short CAN run -- the main loop's `error_count` and
    // `short_cancel_seen`, for the block that starts the transfer.
    let mut first_block_errors: usize = 0;
    let mut short_cancel = false;
    // **Requests go out on a clock, not one per byte.**  A byte that starts
    // nothing is ignored until the next request is due: each used to cost an
    // attempt and draw another request, so a few typed keys turned CRC off and
    // fourteen failed the upload at once.  A NAK sent for any other reason is
    // this round's request, and moves the clock on: a 'C' straight after it
    // had the sender resend block 0 twice and run one ACK ahead from then on.
    let interval = std::time::Duration::from_secs(negotiation_retry_interval.max(1));
    let crc_until = tokio::time::Instant::now()
        + std::time::Duration::from_secs(negotiation_timeout) * 2 / 3;
    let mut next_request = tokio::time::Instant::now();
    loop {
        if tokio::time::Instant::now() >= negotiation_deadline {
            return Err(if peer_also_receiving {
                // The diagnosis goes here rather than mid-wait: a vintage
                // terminal is inside its own transfer screen while we wait,
                // so anything printed then is lost to its screen restore.
                // This message lands on the screen it comes back to.
                "Both ends were waiting to receive: the peer sent start \
                 requests too. Start a send on your terminal, or choose \
                 Download here."
                    .into()
            } else {
                "Negotiation timeout: start your XMODEM sender".to_string()
            });
        }
        let now = tokio::time::Instant::now();
        if now >= next_request {
            let crc = now < crc_until;
            if !crc {
                mode = TransferMode::Checksum;
            }
            let request = if crc { CRC_REQUEST } else { NAK };
            // The fallback is not stepped over, and not sent close behind a
            // 'C' either: a slow sender that started on that 'C' would take
            // the NAK as "send it again".
            // Both hold when something else has moved the clock (an early EOT,
            // a bad first block); the gap is bounded, or a long interval put
            // the fallback after the end of the wait.
            let next = now + interval;
            let gap = interval.min(std::time::Duration::from_secs(10));
            next_request = if crc && next + interval > crc_until { crc_until.max(now + gap) } else { next };
            if verbose { glog!("XMODEM recv: attempt {} sending 0x{:02X} ({})",
                attempt, request, if crc { "CRC req" } else { "NAK" }); }
            attempt = attempt.saturating_add(1);
            raw_write_byte(writer, request, is_tcp).await?;
        }

        match tokio::time::timeout_at(
            next_request.min(negotiation_deadline),
            nvt_read_byte(reader, is_tcp, state),
        )
        .await
        {
            Ok(Ok(byte)) => {
                if verbose { glog!("XMODEM recv: got 0x{:02X} during negotiation", byte); }
                short_cancel = false;
                if is_esc_key(byte, is_petscii) {
                    return Err("Transfer cancelled".into());
                }
                if is_can_abort(byte, state) {
                    return Err("Transfer cancelled by sender".into());
                }
                if byte == CAN {
                    if verbose { glog!("XMODEM recv: single CAN treated as line noise (waiting for second)"); }
                    continue;
                }
                if byte == SOH || byte == STX {
                    let block_size = if byte == STX {
                        XMODEM_1K_BLOCK_SIZE
                    } else {
                        XMODEM_BLOCK_SIZE
                    };
                    if verbose {
                        glog!(
                            "XMODEM recv: {} received, peeking at block header ({}-byte)",
                            if byte == STX { "STX" } else { "SOH" },
                            block_size,
                        );
                    }
                    // Peek at block_num / complement so we can detect
                    // YMODEM block 0 (filename header) vs. an ordinary
                    // first data block.  Bound both reads so a sender that
                    // emits SOH/STX then stalls can't hang the session at
                    // the negotiation→first-block boundary (the negotiation
                    // timeout above only covered the header byte itself).
                    let block_num = match tokio::time::timeout(
                        std::time::Duration::from_secs(BLOCK_BODY_TIMEOUT_SECS),
                        nvt_read_byte(reader, is_tcp, state),
                    )
                    .await
                    {
                        Ok(r) => r?,
                        Err(_) => return Err("XMODEM: timed out reading first block header".into()),
                    };
                    let block_complement = match tokio::time::timeout(
                        std::time::Duration::from_secs(BLOCK_BODY_TIMEOUT_SECS),
                        nvt_read_byte(reader, is_tcp, state),
                    )
                    .await
                    {
                        Ok(r) => r?,
                        Err(_) => return Err("XMODEM: timed out reading first block header".into()),
                    };
                    // SOH *or* STX: block 0 framed as a 1K block is still
                    // block 0 (see `read_ymodem_block_zero_body`).  A first
                    // data block is numbered 1, so nothing else can match.
                    if block_num == 0 && block_complement == 0xFF {
                        // YMODEM block 0 — read the payload +
                        // trailer under a hard timeout so a stalled
                        // sender can't deadlock the session.  On CRC
                        // success we ACK and send a second 'C' to start
                        // the data phase; on failure we NAK and let the
                        // sender's retry be handled as a duplicate block
                        // by the main loop.
                        if verbose { glog!("XMODEM recv: YMODEM block 0 detected"); }
                        match tokio::time::timeout(
                            std::time::Duration::from_secs(BLOCK_BODY_TIMEOUT_SECS),
                            read_ymodem_block_zero_body(
                                // Validated in the mode negotiated so far.
                                // After the fallback to NAK, lrzsz's `sb`
                                // sends block 0 with a 1-byte checksum
                                // (measured: 132 bytes after NAK, 133 after
                                // 'C'), and pinning CRC here failed every
                                // upload whose sender was started more than
                                // ~28 s late.  A sender that kept to CRC
                                // regardless is still accepted -- see the
                                // function.
                                reader, block_size, mode, is_tcp, verbose, state,
                            ),
                        )
                        .await
                        {
                            // **An empty batch**: the null block 0 first, with
                            // no file before it -- `sb` given nothing to send,
                            // or a sender whose selection came up empty.  It
                            // is the end of the batch, so it is ACKed and
                            // nothing else: the second 'C' below would ask a
                            // sender that has finished for a data phase, and
                            // the session would sit out the whole negotiation
                            // and report a failure for a batch that ended
                            // exactly as the protocol says one may.
                            Ok(Ok((true, true, _, _))) => {
                                raw_write_byte(writer, ACK, is_tcp).await?;
                                if verbose { glog!("XMODEM recv: YMODEM empty batch (null block 0 first), ACKed"); }
                                return Ok(());
                            }
                            Ok(Ok((true, false, filename, meta))) => {
                                raw_write_byte(writer, ACK, is_tcp).await?;
                                // Second 'C' starts the data phase.
                                raw_write_byte(writer, CRC_REQUEST, is_tcp).await?;
                                // YMODEM is CRC-16 throughout; pin the mode so
                                // a negotiation fallback to checksum (if block
                                // 0 took many retries) can't carry into the
                                // data phase and misread CRC blocks as a 1-byte
                                // checksum.
                                mode = TransferMode::Crc16;
                                ymodem_mode = true;
                                ymodem_meta = meta;
                                current_filename = filename;
                                break;
                            }
                            // Stay in negotiation: the sender resends block 0
                            // and the next read picks it up.  In the main loop
                            // it would not be the block expected.
                            failed => {
                                if verbose {
                                    let why = match failed {
                                        Ok(Err(e)) => e,
                                        Ok(Ok(_)) => "CRC error".into(),
                                        Err(_) => "timeout".into(),
                                    };
                                    glog!("XMODEM recv: YMODEM block 0: {}, NAKing for retransmit", why);
                                }
                                first_block_errors += 1;
                                if first_block_errors > max_retries {
                                    raw_write_bytes(writer, &[CAN, CAN, CAN], is_tcp).await?;
                                    return Err("Too many block errors".into());
                                }
                                raw_write_byte(writer, NAK, is_tcp).await?;
                                let now = tokio::time::Instant::now();
                                next_request = now + interval;
                                negotiation_deadline = now + std::time::Duration::from_secs(negotiation_timeout);
                                continue;
                            }
                        }
                    }
                    // Not YMODEM block 0 — treat as an ordinary first
                    // data block.  `receive_block_body` takes the
                    // already-read header bytes.  Pass `auto_detect=true`
                    // so a trailer-format mismatch falls back to the
                    // alternate mode and locks the session — closes the
                    // negotiation timing race against vintage senders
                    // (Christensen 1977 / CP/M MODEM7 / C64 BBS clients
                    // that ignore 'C' until NAK'd) and against modern
                    // senders that started in CRC mode but our flip to
                    // checksum landed mid-flight.
                    let failed = match tokio::time::timeout(
                        std::time::Duration::from_secs(BLOCK_BODY_TIMEOUT_SECS),
                        receive_block_body(
                            reader,
                            block_num,
                            block_complement,
                            &mut expected_block,
                            &mut mode,
                            is_tcp,
                            verbose,
                            block_size,
                            state,
                            true, // auto_detect on first block
                        ),
                    )
                    .await
                    {
                        Ok(Ok(data)) => {
                            if verbose { glog!("XMODEM recv: block #1 OK"); }
                            file_data.extend_from_slice(&data);
                            raw_write_byte(writer, ACK, is_tcp).await?;
                            break;
                        }
                        Ok(Err(e)) => e,
                        Err(_) => "timeout".into(),
                    };
                    // Nothing has been accepted, so stay here: the damaged
                    // block may have been a YMODEM block 0 (its resend must be
                    // read as one, or the batch went on as plain XMODEM with
                    // its name, its size and every later file lost), and the
                    // check the sender uses is still to be found out.
                    if verbose { glog!("XMODEM recv: block #1 error: {}", failed); }
                    first_block_errors += 1;
                    if failed == "Block number mismatch" && first_block_errors > 1 {
                        raw_write_bytes(writer, &[CAN, CAN, CAN], is_tcp).await?;
                        return Err("Block sequence error".into());
                    }
                    if first_block_errors > max_retries {
                        raw_write_bytes(writer, &[CAN, CAN, CAN], is_tcp).await?;
                        return Err("Too many block errors".into());
                    }
                    short_cancel = purge_line(reader, is_tcp, state).await?;
                    raw_write_byte(writer, NAK, is_tcp).await?;
                    let now = tokio::time::Instant::now();
                    next_request = now + interval;
                    negotiation_deadline = now + std::time::Duration::from_secs(negotiation_timeout);
                    continue;
                }
                if byte == EOT && !early_eot_seen {
                    early_eot_seen = true;
                    if verbose { glog!("XMODEM recv: EOT before any block — NAKing to verify"); }
                    raw_write_byte(writer, NAK, is_tcp).await?;
                    next_request = tokio::time::Instant::now() + interval;
                    continue;
                }
                if byte == EOT {
                    raw_write_byte(writer, ACK, is_tcp).await?;
                    // EOT before any data block: an empty transfer.  Return the
                    // (empty) file so the wrapper's single-file contract holds.
                    files.push(XmodemReceivedFile {
                        filename: current_filename.take(),
                        data: std::mem::take(&mut file_data),
                        meta: ymodem_meta.take(),
                    });
                    return Ok(());
                }
                // CAN handled above by is_can_abort + single-CAN continue.
                if byte == CRC_REQUEST || byte == NAK {
                    // Our own kind of byte, coming the other way -- see
                    // `peer_also_receiving`.
                    //
                    // **Two of them before believing it.**  A single one
                    // cannot be told from a stray echo of our own request, and
                    // a confident "start a send on your terminal" would then
                    // be advice for a fault that is not the one they have.  A
                    // line that echoes every request is not told apart -- see
                    // `mirrored_requests`.
                    mirrored_requests = mirrored_requests.saturating_add(1);
                    if mirrored_requests >= 2 && !peer_also_receiving {
                        peer_also_receiving = true;
                        // Logged once: the peer sends these on a timer and
                        // repeating it would bury everything else.
                        glog!(
                            "XMODEM recv: the peer is sending start requests too \
                             (0x{:02X}) — both ends are waiting to receive. Start \
                             a send on the far end, or choose Download here.",
                            byte
                        );
                    } else if verbose {
                        glog!(
                            "XMODEM recv: start request 0x{:02X} came back ({} so \
                             far) — an echo until it repeats",
                            byte, mirrored_requests
                        );
                    }
                } else if verbose {
                    glog!("XMODEM recv: ignoring unexpected byte 0x{:02X}", byte);
                }
            }
            Ok(Err(e)) => return Err(e),
            Err(_) if short_cancel => {
                raw_write_bytes(writer, &[CAN, CAN, CAN], is_tcp).await?;
                return Err("Transfer cancelled by sender".into());
            }
            Err(_) => {
                if verbose { glog!("XMODEM recv: attempt {} timeout, retrying", attempt); }
            }
        }
    }

    // Main receive loop
    let mut error_count: usize = 0;
    // Forsberg receiver EOT verification (plain XMODEM): NAK the first EOT
    // and accept end-of-file only on a resent, confirming EOT.  A lone 0x04
    // from serial line noise in the inter-block gap is then re-prompted
    // instead of silently truncating the file — the failure mode that
    // matters on a real UART (the gateway's primary transport), not just on
    // clean TCP.  Reset ONLY when a new (non-duplicate) block is accepted:
    // a spurious EOT makes the sender resend the in-flight block (a new,
    // expected block → accepted → reset → carry on), whereas a non-standard
    // sender that answers NAK-of-EOT by resending its last block sends a
    // duplicate (flag stays set → the following real EOT is ACKed → no
    // infinite NAK loop).
    let mut eot_naked = false;
    // **A second flag, because the two questions are different.**
    // `eot_naked` must SURVIVE a duplicate block: that is the anti-loop for a
    // non-standard sender which answers NAK-of-EOT by resending its last
    // block, so the real EOT behind it is ACKed rather than NAKed for ever.
    // But "may silence be read as end-of-file?" must be answered NO the
    // moment any block arrives, duplicate included -- a duplicate is the
    // sender telling us it is still mid-file, which is exactly the spurious
    // EOT case.  Sharing one flag opened a silent-truncation window: a
    // line-noise EOT, our NAK, the sender's duplicate resend, then any pause
    // longer than `block_timeout` (a slow disk, a flow-controlled UART) and
    // we would have synthesised end-of-file and returned the partial file as
    // a success -- the precise failure the Forsberg guard exists to prevent.
    let mut awaiting_eot_confirm = false;
    // A purge ended on a short CAN tail.  If the NAK after it is answered by
    // silence rather than a resent block, that tail was the sender giving up:
    // end now, as cancelled, rather than NAKing into its terminal for every
    // remaining retry (minutes) and then reporting a timeout.  A sender that
    // is alive resends within one wait, which clears it.
    let mut short_cancel_seen = false;
    loop {
        let byte = match tokio::time::timeout(
            std::time::Duration::from_secs(block_timeout),
            nvt_read_byte(reader, is_tcp, state),
        )
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                // **A NAKed EOT answered by silence is a finished sender, not
                // a lost block.**  The two are distinguishable, which is what
                // lets the spurious-EOT guard survive intact: a *noise* EOT
                // leaves the sender still awaiting an ACK for the block it
                // has in flight, so our NAK makes it retransmit and we see a
                // block, not silence.  A sender that has genuinely finished
                // has nothing left to send — and not every sender answers
                // NAK-of-EOT with a second EOT.
                //
                // Measured: NovaTerm 9.6c does not.  Its XMODEM upload of a
                // 1775-byte file delivered all 14 blocks with good CRCs, we
                // ACKed the last one, it sent EOT, we NAKed to verify, and it
                // said nothing further — the C64 showing "bytes sent: 1775"
                // and no error while this end NAKed to `max_retries`, sent
                // CAN CAN CAN and threw the whole file away.  Accepting a
                // correctly received file is worth more than insisting on a
                // confirmation the spec cannot make a sender send.
                if awaiting_eot_confirm && !file_data.is_empty() {
                    if verbose { glog!("XMODEM recv: no answer to the EOT NAK — sender is done, accepting"); }
                    EOT
                } else if std::mem::take(&mut short_cancel_seen) {
                    raw_write_bytes(writer, &[CAN, CAN, CAN], is_tcp).await?;
                    return Err("Transfer cancelled by sender".into());
                } else {
                    // Spec receiver recovery (Forsberg/Christensen): a missing
                    // or late block is recovered by NAKing to re-prompt the
                    // sender — which retransmits the block it is still awaiting
                    // an ACK for — not by an immediate abort.  Share the
                    // block-error retry counter so a flapping link is bounded
                    // the same way; only after `max_retries` consecutive
                    // failures do we cancel.
                    error_count += 1;
                    if error_count > max_retries {
                        raw_write_bytes(writer, &[CAN, CAN, CAN], is_tcp).await?;
                        return Err("Transfer timeout: no data after retries".into());
                    }
                    if verbose { glog!("XMODEM recv: inter-block timeout, NAK (retry {}/{})", error_count, max_retries); }
                    raw_write_byte(writer, NAK, is_tcp).await?;
                    continue;
                }
            }
        };

        short_cancel_seen = false;
        if is_can_abort(byte, state) {
            return Err("Transfer cancelled by sender".into());
        }

        match byte {
            SOH | STX => {
                let block_size = if byte == STX {
                    XMODEM_1K_BLOCK_SIZE
                } else {
                    XMODEM_BLOCK_SIZE
                };
                match tokio::time::timeout(
                    std::time::Duration::from_secs(BLOCK_BODY_TIMEOUT_SECS),
                    receive_block(
                        reader,
                        &mut expected_block,
                        &mut mode,
                        is_tcp,
                        verbose,
                        block_size,
                        state,
                    ),
                )
                .await
                {
                    Ok(Ok(data)) => {
                        // Per-file cap, enforced BEFORE appending so the
                        // buffer never exceeds MAX_FILE_SIZE even transiently
                        // (X2 — the old top-of-loop `>` check let a file grow
                        // one block past the limit first).  Exactly 8 MB is
                        // still accepted; the block that would push it over is
                        // refused.  In a YMODEM batch this ends the session
                        // (CAN×3 + Err): the files already confirmed are kept
                        // (see `BatchReceipt`), this one and any after it are
                        // not -- an oversize file is a hard error, not
                        // skip-and-carry.
                        if file_data.len() + data.len() > MAX_FILE_SIZE {
                            raw_write_bytes(writer, &[CAN, CAN, CAN], is_tcp).await?;
                            return Err("File exceeds 8 MB size limit".into());
                        }
                        if crate::tnio::batch_is_full(
                            files.iter().map(|f| f.data.len()),
                            file_data.len() + data.len(),
                        ) {
                            raw_write_bytes(writer, &[CAN, CAN, CAN], is_tcp).await?;
                            return Err(crate::tnio::BATCH_TOO_BIG.into());
                        }
                        file_data.extend_from_slice(&data);
                        raw_write_byte(writer, ACK, is_tcp).await?;
                        error_count = 0;
                        // A fresh block arrived after an EOT we NAKed — that
                        // EOT was spurious (noise) and the sender resent the
                        // in-flight block.  Re-arm so the real end-of-file
                        // EOT is verified afresh.
                        eot_naked = false;
                        awaiting_eot_confirm = false;
                    }
                    Ok(Err(ref e)) if e == "Duplicate block" => {
                        raw_write_byte(writer, ACK, is_tcp).await?;
                        // The sender is still mid-file, so silence from here
                        // is a stall and not an end-of-file.  `eot_naked`
                        // deliberately stays set -- see its declaration.
                        awaiting_eot_confirm = false;
                    }
                    // Spec: a valid block (good CRC + complement) carrying a
                    // non-duplicate, unexpected sequence number is an
                    // unrecoverable sync loss — XMODEM has no way to request a
                    // specific block, so NAKing would only loop.  Cancel.
                    Ok(Err(ref e)) if e == "Block number mismatch" => {
                        if verbose { glog!("XMODEM recv: block sequence error, cancelling"); }
                        raw_write_bytes(writer, &[CAN, CAN, CAN], is_tcp).await?;
                        return Err("Block sequence error".into());
                    }
                    Ok(Err(_)) | Err(_) => {
                        error_count += 1;
                        if error_count > max_retries {
                            raw_write_bytes(writer, &[CAN, CAN, CAN], is_tcp).await?;
                            return Err("Too many block errors".into());
                        }
                        // Purge before the NAK (Christensen): the rest of a
                        // block we lost sync inside is still arriving, and
                        // read as fresh input each byte drew its own NAK.
                        short_cancel_seen = purge_line(reader, is_tcp, state).await?;
                        raw_write_byte(writer, NAK, is_tcp).await?;
                    }
                }
            }
            EOT => {
                // NAK the first EOT (plain XMODEM) and accept end-of-file
                // only when the sender resends it — Forsberg's spurious-EOT
                // guard, which matters on a noisy serial line.  YMODEM keeps
                // immediate-ACK: its post-EOT 'C' + null-block-0 end-of-batch
                // handshake already confirms completion, and the block-0 size
                // field lets the receiver detect a short file regardless.
                // A YMODEM file shorter than the size its block 0 declared is
                // not finished: verify the EOT exactly as plain XMODEM does.
                // The comment above relied on the size field to catch this
                // and nothing compared the two -- a noise `04` at a block
                // boundary was ACKed, the sender took that ACK for its next
                // block, and the truncated file came back as a success.
                //
                // **Verified, never refused, and only past 254 bytes short.**
                // A declared size is not always a byte count: NovaTerm cannot
                // state one and declares CBM blocks x 254 (measured: 1775
                // bytes declared as 1778), and a text-mode sender converting
                // CR LF shrinks the file it described.  Refusing a confirmed
                // short file broke both; a NAK costs a real EOT one resend and
                // gives a noise `04` the chance to be followed by the block
                // it interrupted.  254 is the most NovaTerm can overstate.
                let declared = ymodem_meta.as_ref().and_then(|m| m.size);
                let short = ymodem_mode
                    && declared.is_some_and(|sz| sz.saturating_sub(file_data.len() as u64) > 254);
                if (!ymodem_mode || short) && !eot_naked {
                    eot_naked = true;
                    awaiting_eot_confirm = true;
                    if verbose { glog!("XMODEM recv: first EOT — NAKing to verify (Forsberg EOT confirmation)"); }
                    raw_write_byte(writer, NAK, is_tcp).await?;
                    continue;
                }
                if short && verbose {
                    glog!(
                        "XMODEM recv: YMODEM file ended at {} bytes, short of the {} declared -- confirmed by the sender, accepting",
                        file_data.len(),
                        declared.unwrap_or(0)
                    );
                }
                if verbose { glog!("XMODEM recv: EOT confirmed, ACKing"); }
                raw_write_byte(writer, ACK, is_tcp).await?;

                // Finalize the file that just completed (truncate to block-0
                // size, else strip SUB padding) and record it.
                let meta = ymodem_meta.take();
                let data = finalize_received_file(std::mem::take(&mut file_data), &meta, verbose);
                files.push(XmodemReceivedFile {
                    filename: current_filename.take(),
                    data,
                    meta,
                });

                if !ymodem_mode {
                    // Plain XMODEM: a single file, done.
                    break;
                }

                // YMODEM inter-file / end-of-batch (Forsberg §7.4): after ACKing
                // the EOT, request the next block 0.  A named block 0 is the NEXT
                // file (reset per-file state, continue); the null-terminator block
                // ends the batch.  A corrupt-but-present block 0 is NAK-retried
                // (bounded) so a noisy line can't silently truncate the batch —
                // matching file 1's negotiation.  Nothing coherent arriving (lax
                // sender that skipped the terminator) just ends the batch.
                if verbose { glog!("XMODEM recv: YMODEM inter-file, sending 'C'"); }
                raw_write_byte(writer, CRC_REQUEST, is_tcp).await?;
                // **Its own bound, not the block timeout.**  The file just
                // finished is already complete and committed; the only
                // question left is whether another one follows, and a sender
                // with more to send is already in its send loop.  Bounding
                // this by `xmodem_block_timeout` -- which governs a peer that
                // has gone silent *mid-transfer*, where 20 s is right -- spent
                // that whole time at the end of every transfer from a sender
                // that never emits the end-of-batch block, which is most
                // vintage ones.  Measured: NovaTerm 9.6c sends nothing at all
                // here, so every YMODEM upload ended in 20 s of apparent hang
                // with the file already safely written.
                //
                // Ten seconds still leaves a real batch sender far more than
                // it needs to open its next file (a 1541 directory open is a
                // second or two), and a shorter configured block timeout still
                // wins, so the setting can only tighten this.
                const INTER_FILE_WAIT_SECS: u64 = 10;
                let inter_file_timeout = block_timeout.min(INTER_FILE_WAIT_SECS);
                let mut b0_attempt: usize = 0;
                let inter = loop {
                    let outcome = tokio::time::timeout(
                        std::time::Duration::from_secs(inter_file_timeout),
                        async {
                            // A stray byte or two is noise -- a lone CAN too,
                            // as everywhere else; more is a sender that has
                            // gone back to its prompt.
                            const STRAY_BYTES: usize = 4;
                            let mut stray = 0;
                            // STX too: a 1K-framed block 0, as for file 1.
                            let b0_size = loop {
                                let b = nvt_read_byte(reader, is_tcp, state).await?;
                                if is_can_abort(b, state) {
                                    return Ok(InterFileBlock0::Cancelled);
                                }
                                match b {
                                    SOH => break XMODEM_BLOCK_SIZE,
                                    STX => break XMODEM_1K_BLOCK_SIZE,
                                    // The ACK of the last one was lost.
                                    EOT => return Ok::<InterFileBlock0, String>(InterFileBlock0::EotAgain),
                                    _ if stray < STRAY_BYTES => stray += 1,
                                    _ => return Ok(InterFileBlock0::NotBlock0),
                                }
                            };
                            let bn = nvt_read_byte(reader, is_tcp, state).await?;
                            let bc = nvt_read_byte(reader, is_tcp, state).await?;
                            if bn != 0 || bc != 0xFF {
                                // Header isn't a block 0 (stray data block / noise).
                                return Ok(InterFileBlock0::Invalid);
                            }
                            let (valid, is_term, filename, meta) = read_ymodem_block_zero_body(
                                reader, b0_size, TransferMode::Crc16, is_tcp, verbose, state,
                            )
                            .await?;
                            Ok(if !valid {
                                InterFileBlock0::Invalid
                            } else if is_term {
                                InterFileBlock0::Terminator
                            } else {
                                InterFileBlock0::File(filename, meta)
                            })
                        },
                    )
                    .await;
                    match outcome {
                        // A corrupt-but-present block 0 is the only case we
                        // retry: NAK for a retransmit, bounded like the first
                        // file's block-0 retries, then give up as `NotBlock0`.
                        Ok(Ok(bad @ (InterFileBlock0::Invalid | InterFileBlock0::EotAgain))) => {
                            b0_attempt += 1;
                            if b0_attempt > max_retries {
                                if verbose { glog!("XMODEM recv: inter-file block 0 corrupt past retries, ending batch"); }
                                break InterFileBlock0::NotBlock0;
                            }
                            if matches!(bad, InterFileBlock0::EotAgain) {
                                if verbose { glog!("XMODEM recv: EOT repeated, ACKing it again"); }
                                raw_write_byte(writer, ACK, is_tcp).await?;
                                raw_write_byte(writer, CRC_REQUEST, is_tcp).await?;
                                continue;
                            }
                            if verbose { glog!("XMODEM recv: inter-file block 0 CRC/header error, NAKing"); }
                            // The rest of a block whose header was hit is still
                            // arriving, and read as the next block 0 it ended
                            // the batch.  A line that has closed is found by
                            // the next read, with the finished files kept.
                            let _ = purge_line(reader, is_tcp, state).await;
                            raw_write_byte(writer, NAK, is_tcp).await?;
                        }
                        // File / Terminator / NotBlock0 pass straight through.
                        Ok(Ok(other)) => break other,
                        // Nothing coherent (read error / timeout) — end the
                        // batch now, keeping already-received files.
                        Ok(Err(e)) => {
                            if verbose { glog!("XMODEM recv: inter-file read error: {}", e); }
                            break InterFileBlock0::NotBlock0;
                        }
                        Err(_) => {
                            if verbose { glog!("XMODEM recv: inter-file timeout — lax sender, ending batch"); }
                            break InterFileBlock0::NotBlock0;
                        }
                    }
                };
                match inter {
                    InterFileBlock0::File(filename, meta) => {
                        // Cap the batch so an unterminated / hostile stream can't
                        // grow the in-memory file list without bound.
                        if files.len() >= MAX_BATCH_FILES {
                            raw_write_bytes(writer, &[CAN, CAN, CAN], is_tcp).await?;
                            return Err("YMODEM batch exceeds file-count limit".into());
                        }
                        // Next file: ACK its block 0, send 'C' to start its data
                        // phase, reset per-file state, and loop.  `filename` may be
                        // None (non-UTF-8 name) — the caller assigns a fallback.
                        raw_write_byte(writer, ACK, is_tcp).await?;
                        raw_write_byte(writer, CRC_REQUEST, is_tcp).await?;
                        current_filename = filename;
                        ymodem_meta = meta;
                        expected_block = 1;
                        error_count = 0;
                        // A new file's EOT is verified on its own terms, not
                        // excused by a NAK the previous file drew.
                        eot_naked = false;
                        awaiting_eot_confirm = false;
                        if verbose { glog!("XMODEM recv: YMODEM next file in batch"); }
                        continue;
                    }
                    InterFileBlock0::Terminator => {
                        // Null block 0 — end of batch.  ACK and finish.
                        raw_write_byte(writer, ACK, is_tcp).await?;
                        if verbose { glog!("XMODEM recv: YMODEM end-of-batch ACKed"); }
                    }
                    // The files already here are kept by the caller's receipt.
                    InterFileBlock0::Cancelled => return Err("Transfer cancelled by sender".into()),
                    // NotBlock0 (incl. retries-exhausted): end without ACK.
                    // `Invalid` never reaches here — the loop always converts it
                    // to a NAK-retry or a `NotBlock0` break — but the arm is
                    // required for exhaustiveness.
                    InterFileBlock0::Invalid
                    | InterFileBlock0::EotAgain
                    | InterFileBlock0::NotBlock0 => {}
                }
                break;
            }
            CAN => {
                // Single CAN — Forsberg's CAN×2 rule says ignore as
                // possible line noise.  Don't NAK; just keep reading.
                // `is_can_abort` already set `pending_can`; if the
                // very next byte is also CAN we'll abort there.
                if verbose { glog!("XMODEM recv: single CAN treated as line noise"); }
            }
            _ => {
                // A byte that starts no block: the sender is out of step.
                // **Purge, then one NAK** -- NAKing each stray byte sent a
                // burst of NAKs that the sender, reading one per retry,
                // spent its whole retry budget on and cancelled.  Counted
                // like a bad block, so a babbling line is still bounded.
                //
                // And it **re-arms the EOT check**: anything arriving after
                // a NAKed EOT says the sender is still mid-file, so the next
                // EOT must be verified afresh.  Without this two `04` bytes
                // in line noise passed as "EOT, then the confirming EOT" and
                // a truncated file was saved as a success -- the exact case
                // the guard exists for.  (A *duplicate block* keeps the flag;
                // see its declaration.  Garbage is not a duplicate block.)
                eot_naked = false;
                awaiting_eot_confirm = false;
                error_count += 1;
                if error_count > max_retries {
                    raw_write_bytes(writer, &[CAN, CAN, CAN], is_tcp).await?;
                    return Err("Too many block errors".into());
                }
                short_cancel_seen = purge_line(reader, is_tcp, state).await?;
                raw_write_byte(writer, NAK, is_tcp).await?;
            }
        }
    }

    // Every completed file was finalized (size-truncated / SUB-stripped) and
    // pushed into `files` at its EOT; nothing left to hand back.
    Ok(())
}

/// Most a purge drains: two of the largest blocks (STX + 2 + 1024 + 2 CRC).
const PURGE_MAX_BYTES: usize = 2 * 1029;

/// Read and discard until the line has been quiet for a second (Christensen's
/// purge), so the NAK that follows answers the sender rather than the tail of
/// whatever it was sending.
///
/// **Bounded by bytes as well as time.**  A 10 s cap alone was shorter than
/// one 1K block at 300 baud (1029 bytes, ~34 s), so the purge ended mid-block,
/// the NAK went out, and the rest of the block drew another error and another
/// NAK -- several retries spent on one bad block.  Two maximum-size blocks is
/// more than a sender can have in flight, so the byte budget ends a babbling
/// line however fast it babbles, and 60 s covers that budget at 300 baud.
///
/// `Ok(true)` when it ended quiet on a *short* CAN tail -- two or three, the
/// length a minimal sender (or this gateway) cancels with, and also the length
/// a bad block's `18 18` CRC leaves.  Not decisive alone; the caller lets the
/// next silence decide (see `short_cancel_seen`).
async fn purge_line(
    reader: &mut (impl AsyncRead + Unpin),
    is_tcp: bool,
    state: &mut ReadState,
) -> Result<bool, String> {
    let quiet = std::time::Duration::from_secs(1);
    let give_up = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut budget = PURGE_MAX_BYTES;
    // CANs at the end of what was drained.  A sender giving up sends a run of
    // them and then stops -- so *that*, CAN CAN and then silence, is the
    // abort.  Not `is_can_abort` on every byte: what is purged is often block
    // payload, and a binary file holding `18 18` would then end a transfer
    // that one NAK would have recovered.
    // The CANs the drained bytes end in, allowing backspaces after them:
    // lrzsz cancels with ten CANs then ten backspaces (read out of
    // /usr/bin/sz), so it never ends on a CAN.  **Not "a long run
    // anywhere"** -- that was ZMODEM's rule, safe there only because ZMODEM
    // escapes every CAN in data; XMODEM does not, and a font's `|` is eight
    // of them.  A run in payload is followed by more payload, not silence.
    let mut trailing_cans = 0u32;
    // A cancel ends in silence; a purge cut short by its budget or time cap
    // ended on whatever byte came last, which proves nothing.
    let mut ended_quiet = false;
    while tokio::time::Instant::now() < give_up {
        match tokio::time::timeout(quiet, nvt_read_byte(reader, is_tcp, state)).await {
            Ok(Ok(b)) => {
                trailing_cans = match b {
                    CAN => trailing_cans + 1,
                    // Backspaces after a CAN run keep it as the tail.
                    0x08 if trailing_cans >= 2 => trailing_cans,
                    _ => 0,
                };
                budget -= 1;
                if budget == 0 {
                    break;
                }
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                ended_quiet = true;
                break;
            }
        }
    }
    // **Four**, not two: the purge drains a bad block's own tail, and a CRC
    // of `18 18` -- 1 in 65536 at random, far likelier in a file dense in
    // 0x18 such as a font -- then reads as CAN CAN followed by the sender
    // going quiet to wait.  Real cancels are longer (lrzsz sends ten); a
    // two-CAN cancel during a purge is still caught, later, by the timeouts.
    if ended_quiet && trailing_cans >= 4 {
        return Err("Transfer cancelled by sender".into());
    }
    Ok(ended_quiet && trailing_cans >= 2)
}

/// Receive and validate a single XMODEM block (after SOH or STX was
/// already read).  `block_size` is 128 for SOH blocks, 1024 for STX
/// (XMODEM-1K) blocks — within a single transfer the sender may mix
/// block sizes, so each call picks up the right size from its header.
#[allow(clippy::too_many_arguments)]
async fn receive_block(
    reader: &mut (impl AsyncRead + Unpin),
    expected_block: &mut u8,
    mode: &mut TransferMode,
    is_tcp: bool,
    verbose: bool,
    block_size: usize,
    state: &mut ReadState,
) -> Result<Vec<u8>, String> {
    let block_num = nvt_read_byte(reader, is_tcp, state).await?;
    let block_complement = nvt_read_byte(reader, is_tcp, state).await?;
    receive_block_body(
        reader,
        block_num,
        block_complement,
        expected_block,
        mode,
        is_tcp,
        verbose,
        block_size,
        state,
        false, // mode locked after first block
    )
    .await
}

/// Read and validate the payload (128 bytes, or 1024 -- see below) and
/// CRC/checksum trailer of a YMODEM block 0, given that its header has
/// already been read.  Returns `(valid, is_terminator, filename, meta)`:
/// `valid=false` means a CRC/checksum mismatch and the rest is meaningless;
/// `is_terminator` is the null block 0 that ends a batch; otherwise the
/// filename and whatever metadata fields were parsed.  Called under a
/// `tokio::time::timeout` so a stalled sender can't hold the session
/// indefinitely.
///
/// Per Forsberg YMODEM §6.1 the block-0 payload is:
///
/// ```text
/// filename\0length<SP>modtime<SP>mode<SP>sno<SP>...\0<NUL fill>
/// ```
///
/// where `length` is decimal and `modtime`/`mode`/`sno` are octal.
/// All metadata fields are optional from the receiver's standpoint —
/// minimal senders omit the trailing fields, and we tolerate that.
///
/// `block_size` is the size the header byte announced.  Forsberg fixes
/// block 0 at 128 bytes, and a sender that frames every block as 1K sends
/// it as a 1024-byte STX block anyway.  Refusing that refuses a real peer
/// for no gain: the fields are NUL-terminated, so the extra 896 bytes are
/// only more NUL fill and parse the same.
async fn read_ymodem_block_zero_body(
    reader: &mut (impl AsyncRead + Unpin),
    block_size: usize,
    mode: TransferMode,
    is_tcp: bool,
    verbose: bool,
    state: &mut ReadState,
) -> Result<(bool, bool, Option<String>, Option<YmodemReceiveMeta>), String> {
    let mut payload = vec![0u8; block_size];
    for b in payload.iter_mut() {
        *b = nvt_read_byte(reader, is_tcp, state).await?;
    }
    let valid = match mode {
        TransferMode::Crc16 => {
            let hi = nvt_read_byte(reader, is_tcp, state).await?;
            let lo = nvt_read_byte(reader, is_tcp, state).await?;
            let recv = ((hi as u16) << 8) | lo as u16;
            recv == crc16_xmodem(&payload)
        }
        // We have NAKed, so a checksum is what lrzsz sends; but a sender that
        // started on our earlier 'C' (or ignores NAK) still sends CRC.  One
        // trailer byte, then -- only if it is not the checksum -- a second
        // under the same short grace the first data block's auto-detect
        // uses, so a lock-step checksum sender that sent a bad byte is NAKed
        // promptly rather than after the 60 s body timeout.
        //
        // **A matching checksum is not proof by itself**: a CRC block 0 whose
        // high CRC byte equals the checksum (one payload in 256, and then
        // every time for that name and size -- our own sender's block 0 is
        // always CRC) would leave its low byte in the stream, read next as a
        // block header; an EOT there saved the file empty and called it a
        // success.  So the second byte is always waited for: a valid CRC means
        // a CRC sender, and anything else is pushed back for the next read, as
        // `receive_block_body`'s lock to checksum does.  Silence is a lock-step
        // checksum sender (lrzsz's `sb`), waiting for our answer.
        TransferMode::Checksum => {
            let first = nvt_read_byte(reader, is_tcp, state).await?;
            let calc = payload.iter().fold(0u8, |a, &b| a.wrapping_add(b));
            match tokio::time::timeout(
                std::time::Duration::from_secs(AUTO_DETECT_TRAILER_TIMEOUT_SECS),
                nvt_read_byte(reader, is_tcp, state),
            )
            .await
            {
                Ok(lo) => {
                    let lo = lo?;
                    if (((first as u16) << 8) | lo as u16) == crc16_xmodem(&payload) {
                        true
                    } else if first == calc {
                        state.pushback = Some(lo);
                        true
                    } else {
                        false
                    }
                }
                Err(_) => first == calc,
            }
        }
    };
    if !valid {
        return Ok((false, false, None, None));
    }
    // The end-of-batch terminator is defined by the filename field starting with
    // NUL (Forsberg §7.4) — NOT by the name failing to decode.  Keying off
    // `payload[0] == 0` keeps a legitimately-named but non-UTF-8 file (whose
    // `filename` below is `None`) from being mistaken for the terminator, which
    // would silently drop it and every later file in the batch.
    let is_terminator = payload[0] == 0;
    // Extract the filename (bytes up to the first NUL).  Non-UTF-8 names decode
    // to `None`; the file is still received and the caller generates a name.
    let filename = payload
        .iter()
        .position(|&b| b == 0)
        .filter(|&n| n > 0)
        .and_then(|n| std::str::from_utf8(&payload[..n]).ok())
        .map(|s| s.to_string());
    let parsed = parse_ymodem_block_zero_payload(&payload);
    if verbose {
        let name = payload
            .iter()
            .position(|&b| b == 0)
            .and_then(|n| std::str::from_utf8(&payload[..n]).ok())
            .unwrap_or("<invalid>");
        glog!(
            "XMODEM recv: YMODEM filename='{}' size={} modtime={} mode={}",
            name,
            parsed
                .as_ref()
                .and_then(|m| m.size)
                .map(|n| n.to_string())
                .unwrap_or_else(|| "<unknown>".into()),
            parsed
                .as_ref()
                .and_then(|m| m.modtime)
                .map(|n| n.to_string())
                .unwrap_or_else(|| "<unknown>".into()),
            parsed
                .as_ref()
                .and_then(|m| m.mode)
                .map(|n| format!("{:o}", n))
                .unwrap_or_else(|| "<unknown>".into()),
        );
    }
    Ok((true, is_terminator, filename, parsed))
}

/// Parse the 128-byte block-0 payload into a `YmodemReceiveMeta`.  Returns
/// `None` if the payload is empty (filename starts with NUL — the
/// end-of-batch terminator block).  Otherwise returns `Some(meta)` with
/// whatever fields were present and well-formed.
///
/// Field encoding per Forsberg YMODEM §6.1: `length` is decimal,
/// `modtime`/`mode`/`sno` are octal.  Anything that fails to parse
/// stays `None` rather than poisoning the rest — minimal senders that
/// omit fields, and broken senders that emit junk, are both tolerated
/// the same way.
fn parse_ymodem_block_zero_payload(payload: &[u8]) -> Option<YmodemReceiveMeta> {
    let name_end = payload.iter().position(|&b| b == 0)?;
    if name_end == 0 {
        // End-of-batch null block 0 — no metadata to extract.
        return None;
    }
    let mut meta = YmodemReceiveMeta::default();
    let after = &payload[name_end + 1..];
    let Some(fields_end) = after.iter().position(|&b| b == 0) else {
        return Some(meta);
    };
    let text = match std::str::from_utf8(&after[..fields_end]) {
        Ok(s) => s,
        Err(_) => return Some(meta),
    };
    let mut fields = text.split_ascii_whitespace();
    if let Some(first) = fields.next()
        && let Ok(n) = first.parse::<u64>()
    {
        meta.size = Some(n);
    }
    if let Some(second) = fields.next()
        && let Ok(n) = u64::from_str_radix(second, 8)
        && n != 0
    {
        meta.modtime = Some(n);
    }
    if let Some(third) = fields.next()
        && let Ok(n) = u32::from_str_radix(third, 8)
        && n != 0
    {
        // Mask to permission + setuid/setgid/sticky bits.  The upload
        // path further restricts to `0o777` before applying.
        meta.mode = Some(n & 0o7777);
    }
    Some(meta)
}

/// Same as `receive_block` but the block-number + complement bytes have
/// already been read by the caller.  Used for YMODEM first-block
/// handling where we peek at `block_num` to distinguish block 0
/// (filename header) from block 1 (first data block).
///
/// `auto_detect` is true only for the first data block.  When true, a
/// trailer-format mismatch falls back to the alternate mode and locks
/// `mode` to whatever validates — closes the negotiation timing race
/// where the receiver's mode-flip happened mid-flight against a sender
/// that hadn't yet seen the new request.  After the first block we
/// trust the mode; per-block auto-detect would carry a 1/256 false-
/// positive risk that a coincidental checksum match swallows a CRC
/// block's low byte.
#[allow(clippy::too_many_arguments)]
async fn receive_block_body(
    reader: &mut (impl AsyncRead + Unpin),
    block_num: u8,
    block_complement: u8,
    expected_block: &mut u8,
    mode: &mut TransferMode,
    is_tcp: bool,
    verbose: bool,
    block_size: usize,
    state: &mut ReadState,
    auto_detect: bool,
) -> Result<Vec<u8>, String> {
    if verbose { glog!("XMODEM recv block: num=0x{:02X} complement=0x{:02X} expected=0x{:02X} size={} mode={}{}",
        block_num, block_complement, *expected_block, block_size,
        match *mode { TransferMode::Crc16 => "CRC16", TransferMode::Checksum => "Checksum" },
        if auto_detect { " (auto-detect)" } else { "" }); }

    let mut data = vec![0u8; block_size];
    for byte in data.iter_mut() {
        *byte = nvt_read_byte(reader, is_tcp, state).await?;
    }

    // Auto-detect mutations are deferred until after all post-validation
    // checks pass.  Without this, a complement-mismatch / wrong-block /
    // duplicate Err'd block whose trailer happened to validate under the
    // alternate mode would leave `*mode` flipped and a stray byte in
    // `state.pushback` — wedging the session for the next read.
    enum AutoDetect {
        None,
        LockToCrc,
        // `pushback` is `Some` for a *streaming* checksum sender (the byte
        // read past the 1-byte checksum trailer is the next block's leading
        // byte and must be restored) and `None` for a *lock-step* checksum
        // sender that sent only the single trailer byte (nothing to restore).
        LockToChecksum { pushback: Option<u8> },
    }
    let mut detected = AutoDetect::None;

    let valid = match *mode {
        TransferMode::Checksum => {
            let recv_checksum = nvt_read_byte(reader, is_tcp, state).await?;
            let calc_checksum = data.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
            if verbose { glog!("XMODEM recv block: checksum recv=0x{:02X} calc=0x{:02X}", recv_checksum, calc_checksum); }
            if recv_checksum == calc_checksum {
                true
            } else if auto_detect {
                // Mismatch on the first block — the sender may actually be
                // in CRC mode despite our checksum NAK.  Read one more byte
                // and try CRC validation; if it matches, lock to CRC mode.
                // Gate that read behind the same short grace window as the
                // CRC-mode branch (X1): a lock-step *checksum* sender that
                // sent one (mismatching) trailer byte and is now waiting for
                // our ACK/NAK sends nothing more, so without the bound this
                // stalls until the 60 s block-body timeout instead of NAKing
                // promptly.  On timeout there is no second byte → reject (NAK).
                match tokio::time::timeout(
                    std::time::Duration::from_secs(AUTO_DETECT_TRAILER_TIMEOUT_SECS),
                    nvt_read_byte(reader, is_tcp, state),
                )
                .await
                {
                    Ok(b) => {
                        let crc_lo = b?;
                        let recv_crc = ((recv_checksum as u16) << 8) | crc_lo as u16;
                        let calc_crc = crc16_xmodem(&data);
                        if recv_crc == calc_crc {
                            if verbose { glog!("XMODEM recv block: auto-detect would lock to CRC16 (CRC=0x{:04X})", calc_crc); }
                            detected = AutoDetect::LockToCrc;
                            true
                        } else {
                            false
                        }
                    }
                    Err(_) => false,
                }
            } else {
                false
            }
        }
        TransferMode::Crc16 => {
            let crc_hi = nvt_read_byte(reader, is_tcp, state).await?;
            // Read the CRC low byte.  On the first block (auto-detect) a
            // strict lock-step checksum-only sender emits just ONE trailer
            // byte and then waits for our ACK/NAK, so an unconditional second
            // read would stall until the 60 s block-body timeout (X1).  Gate
            // it behind a short grace window: a real CRC sender's low byte
            // follows the high byte back-to-back and is already here, so the
            // timeout never fires for it; if nothing arrives we treat the
            // block as having no second trailer byte.  After the first block
            // the mode is locked, so we block unconditionally (a slow link
            // must never be mistaken for a missing byte).
            let crc_lo = if auto_detect {
                match tokio::time::timeout(
                    std::time::Duration::from_secs(AUTO_DETECT_TRAILER_TIMEOUT_SECS),
                    nvt_read_byte(reader, is_tcp, state),
                )
                .await
                {
                    Ok(b) => Some(b?),
                    Err(_) => None,
                }
            } else {
                Some(nvt_read_byte(reader, is_tcp, state).await?)
            };
            let calc_crc = crc16_xmodem(&data);
            match crc_lo {
                Some(crc_lo) => {
                    let recv_crc = ((crc_hi as u16) << 8) | crc_lo as u16;
                    if verbose { glog!("XMODEM recv block: CRC recv=0x{:04X} calc=0x{:04X}", recv_crc, calc_crc); }
                    if recv_crc == calc_crc {
                        true
                    } else if auto_detect {
                        // Two trailer bytes arrived but CRC failed — sender
                        // may be a *streaming* checksum peer (Christensen 1977
                        // / CP/M MODEM7 / C64 BBS uploader that ignored our
                        // 'C' until we NAK'd).  Validate crc_hi as a 1-byte
                        // checksum; if it matches, crc_lo was actually the
                        // next block's leading byte (SOH/EOT) — push it back.
                        // Defer the lock + pushback until the block passes the
                        // remaining checks.
                        let calc_checksum = data.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
                        if crc_hi == calc_checksum {
                            if verbose { glog!("XMODEM recv block: auto-detect would lock to Checksum (sum=0x{:02X}, would push back trailer byte 0x{:02X})", calc_checksum, crc_lo); }
                            detected = AutoDetect::LockToChecksum { pushback: Some(crc_lo) };
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                }
                None => {
                    // Auto-detect only: no second trailer byte within the
                    // grace window — a *lock-step* checksum-only sender that
                    // sent just the single checksum byte and is now waiting
                    // for our ACK/NAK.  Validate crc_hi as the whole 1-byte
                    // checksum; there is no byte to push back.
                    let calc_checksum = data.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
                    if verbose { glog!("XMODEM recv block: auto-detect saw one trailer byte (checksum recv=0x{:02X} calc=0x{:02X})", crc_hi, calc_checksum); }
                    if crc_hi == calc_checksum {
                        detected = AutoDetect::LockToChecksum { pushback: None };
                        true
                    } else {
                        false
                    }
                }
            }
        }
    };

    if block_complement != !(block_num) {
        if verbose { glog!("XMODEM recv block: FAIL complement mismatch 0x{:02X} != !0x{:02X} (0x{:02X})",
            block_complement, block_num, !(block_num)); }
        return Err("Block complement mismatch".into());
    }
    if !valid {
        return Err("Checksum/CRC error".into());
    }
    // Duplicate detection: ACK retransmits of either of the two most
    // recent blocks per Forsberg's recommendation that any already-seen
    // block be acknowledged.  Going beyond two risks racing the 8-bit
    // sequence wraparound on long transfers (>32 KB at SOH, >256 MB at
    // STX); two covers the realistic sender-recovery scenarios.
    if block_num == expected_block.wrapping_sub(1)
        || block_num == expected_block.wrapping_sub(2)
    {
        return Err("Duplicate block".into());
    }
    if block_num != *expected_block {
        if verbose { glog!("XMODEM recv block: FAIL block number 0x{:02X} != expected 0x{:02X}", block_num, *expected_block); }
        return Err("Block number mismatch".into());
    }

    // Block fully accepted — now safe to commit the auto-detect mode
    // flip (and pushback for the checksum-under-CRC case).
    match detected {
        AutoDetect::None => {}
        AutoDetect::LockToCrc => {
            if verbose { glog!("XMODEM recv block: locking session to CRC16"); }
            *mode = TransferMode::Crc16;
        }
        AutoDetect::LockToChecksum { pushback } => {
            *mode = TransferMode::Checksum;
            match pushback {
                Some(b) => {
                    if verbose { glog!("XMODEM recv block: locking session to Checksum, pushing back 0x{:02X}", b); }
                    state.pushback = Some(b);
                }
                None => {
                    if verbose { glog!("XMODEM recv block: locking session to Checksum (lone trailer byte, nothing to push back)"); }
                }
            }
        }
    }

    *expected_block = expected_block.wrapping_add(1);
    Ok(data)
}

// =============================================================================
// XMODEM PROTOCOL - SEND (DOWNLOAD)
// =============================================================================

#[allow(clippy::too_many_arguments)]
pub(crate) async fn xmodem_send(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    data: &[u8],
    is_tcp: bool,
    is_petscii: bool,
    verbose: bool,
    use_1k: bool,
    ymodem: Option<YmodemHeader>,
) -> Result<(), String> {
    let cfg = config::get_config();
    let negotiation_timeout = cfg.xmodem_negotiation_timeout;
    let block_timeout = cfg.xmodem_block_timeout;
    let max_retries = cfg.xmodem_max_retries;
    let mut state_owned = ReadState::default();
    let state = &mut state_owned;

    let negotiation_deadline =
        tokio::time::Instant::now() + tokio::time::Duration::from_secs(negotiation_timeout);

    if verbose { glog!("XMODEM send: starting negotiation (is_tcp={}, is_petscii={}, data_len={})",
        is_tcp, is_petscii, data.len()); }

    // Wait for receiver's mode request (C = CRC, NAK = checksum)
    let mut mode = loop {
        let remaining = negotiation_deadline.duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err("Negotiation timeout: start your XMODEM receiver".into());
        }

        match tokio::time::timeout(remaining, nvt_read_byte(reader, is_tcp, state)).await {
            Ok(Ok(byte)) => {
                if verbose { glog!("XMODEM send: negotiation got 0x{:02X}", byte); }
                if is_esc_key(byte, is_petscii) {
                    return Err("Transfer cancelled".into());
                }
                if is_can_abort(byte, state) {
                    return Err("Transfer cancelled by receiver".into());
                }
                match byte {
                    CRC_REQUEST => {
                        if verbose { glog!("XMODEM send: receiver requests CRC mode"); }
                        break TransferMode::Crc16;
                    }
                    NAK => {
                        if verbose { glog!("XMODEM send: receiver requests Checksum mode"); }
                        break TransferMode::Checksum;
                    }
                    CAN => {
                        // Single CAN — Forsberg's CAN×2 rule treats it
                        // as possible line noise.  Keep waiting for the
                        // next byte; `is_can_abort` already armed
                        // `pending_can` so a second CAN aborts.
                        if verbose { glog!("XMODEM send: single CAN treated as line noise during negotiation"); }
                        continue;
                    }
                    _ => {
                        if verbose { glog!("XMODEM send: ignoring byte 0x{:02X} during negotiation", byte); }
                        continue;
                    }
                }
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err("Timeout waiting for receiver to start".into());
            }
        }
    };

    // Drain any trailing negotiation bytes (e.g. IMP8 sends 'C' then 'K' for
    // XMODEM-1K; we accepted 'C' but 'K' is still in the buffer).
    // Uses nvt_read_byte to properly handle any IAC sequences on TCP.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    while let Ok(Ok(b)) = tokio::time::timeout(
        std::time::Duration::from_millis(50),
        nvt_read_byte(reader, is_tcp, state),
    )
    .await
    {
        if verbose { glog!("XMODEM send: drained negotiation byte 0x{:02X}", b); }
    }

    // ─── YMODEM block 0 (filename header) ──────────────────
    //
    // When `ymodem` is set, emit an SOH block with block_num=0 carrying
    // `filename\0size mtime\0` followed by NUL padding out to 128 bytes.
    // The receiver ACKs block 0 and then sends a second 'C' byte to
    // signal it's ready for the data phase.
    if let Some(ref hdr) = ymodem {
        send_ymodem_block_zero(
            reader,
            writer,
            hdr,
            mode,
            is_tcp,
            block_timeout,
            max_retries,
            verbose,
            state,
        )
        .await?;
        // Wait for the receiver's second 'C' -- its data-phase request --
        // through anything that is not one.
        //
        // YMODEM's receiver opens the data phase with 'C'.  A duplicate ACK
        // of block 0 is not that request, and starting to send on it puts the
        // sender a step ahead of the receiver for the rest of the transfer.
        //
        // MEASURED on the wire against NovaTerm 9.6c: it answers block 0 with
        // ACK ACK, and sends its 'C' about three seconds later.  A single read
        // took the second ACK for the answer, sent block 1 early, and the real
        // 'C' then landed inside block 2's response window -- block 2 was NAKed
        // nine times and the receiver cancelled.  Waiting for the 'C' puts the
        // two back in step.
        //
        // Bounded twice over, because not every receiver emits the second 'C':
        // the whole wait shares one deadline, and a talkative peer is capped by
        // MAX_PRE_DATA_BYTES.  Either way we fall through and send rather than
        // hang.
        const MAX_PRE_DATA_BYTES: u32 = 8;
        // **Its own deadline, not the block timeout.**  This wait is for a
        // byte that arrives about three seconds after block 0 when it arrives
        // at all, so bounding it by `xmodem_block_timeout` (20 s by default)
        // spent that whole time on every receiver that simply never sends a
        // second 'C' -- and it is dead time in the middle of a working
        // transfer, during which the peer's own retry timer fires and the
        // NAK/'C' bytes it produces are absorbed here rather than shortening
        // the wait.  Twice the measured gap is ample, and a shorter configured
        // block timeout still wins so the setting can only tighten this.
        //
        // Ten rather than twice the measured gap: the three seconds were read
        // off one emulated machine whose timing moves with host load, and the
        // benefit here is only removing dead time from a receiver that never
        // sends the byte at all.  Cutting close to a measurement to save a few
        // seconds would risk the transfers this was written from.
        const DATA_PHASE_C_WAIT_SECS: u64 = 10;
        let c_deadline = tokio::time::Instant::now()
            + std::time::Duration::from_secs(block_timeout.min(DATA_PHASE_C_WAIT_SECS));
        let mut absorbed = 0u32;
        loop {
            let remaining = c_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                if verbose { glog!("XMODEM send: timed out waiting for second 'C' after block 0"); }
                break;
            }
            match tokio::time::timeout(remaining, nvt_read_byte(reader, is_tcp, state)).await {
                Ok(Ok(b)) if b == CRC_REQUEST => {
                    if verbose { glog!("XMODEM send: got second 'C' after block 0"); }
                    // **The data phase is CRC, whatever opened the session**,
                    // as lrzsz's `getnak` sets `Crcflg` on this 'C'.  A
                    // session that opened on NAK kept sending checksum blocks,
                    // and a receiver that pins CRC after block 0 -- ours does
                    // -- waited for a second trailer byte on every one: a
                    // late-started gateway-to-gateway YMODEM failed after
                    // ten minutes of block errors.
                    mode = TransferMode::Crc16;
                    break;
                }
                Ok(Ok(NAK)) => {
                    // A checksum receiver opens the data phase with NAK --
                    // Forsberg 1988 §2: "a normal XMODEM file transfer
                    // beginning with a "C" or NAK transmitted by the
                    // receiver".  Block 0 is already ACKed, so this NAK
                    // asks for block 1 with an 8-bit checksum.
                    if verbose { glog!("XMODEM send: got data-phase NAK after block 0 (checksum)"); }
                    mode = TransferMode::Checksum;
                    break;
                }
                Ok(Ok(b)) => {
                    if is_can_abort(b, state) {
                        if verbose { glog!("XMODEM send: CAN×2 abort while awaiting the data-phase 'C'"); }
                        return Err("Transfer cancelled by receiver".into());
                    }
                    absorbed += 1;
                    if verbose { glog!(
                        "XMODEM send: awaiting data-phase 'C', absorbed 0x{:02X} ({} of {})",
                        b, absorbed, MAX_PRE_DATA_BYTES); }
                    if absorbed >= MAX_PRE_DATA_BYTES {
                        if verbose { glog!("XMODEM send: no data-phase 'C' after {} bytes, sending anyway",
                            MAX_PRE_DATA_BYTES); }
                        break;
                    }
                }
                _ => {
                    if verbose { glog!("XMODEM send: timed out waiting for second 'C' after block 0"); }
                    break;
                }
            }
        }
    }

    // Pad data to a 128-byte boundary (the minimum granularity).  When
    // 1K mode is active we consume 1024 bytes per block for full
    // chunks and fall back to 128 for the final partial chunk.
    //
    // For empty input: in plain XMODEM the receiver has no length
    // info, so we must still send at least one block (filled with SUB)
    // so the receiver isn't left waiting for data after the start
    // request.  In YMODEM the block-0 length=0 already tells the
    // receiver to expect zero data bytes, so we skip the data phase
    // entirely and go straight to EOT.
    let mut padded = data.to_vec();
    if padded.is_empty() && ymodem.is_none() {
        padded.push(SUB);
    }
    while !padded.len().is_multiple_of(XMODEM_BLOCK_SIZE) {
        padded.push(SUB);
    }

    let mut block_num: u8 = 1;
    // Tracks the runtime 1K preference.  Starts from the caller's
    // intent and flips to false if the first STX block is rejected by
    // the receiver — from then on we stay with SOH for the rest of
    // the transfer.
    let mut use_1k_runtime = use_1k;
    let mut offset = 0usize;
    let mut block_idx = 0usize;
    if verbose { glog!("XMODEM send: data_len={} padded_len={} use_1k={}",
        data.len(), padded.len(), use_1k); }

    while offset < padded.len() {
        // Choose the block size for this iteration: STX (1024) if the
        // runtime flag still permits and we have a full 1024 bytes
        // left; otherwise SOH (128).  This naturally degrades to a
        // partial final SOH block when the file doesn't divide evenly.
        let use_stx = use_1k_runtime
            && padded.len() - offset >= XMODEM_1K_BLOCK_SIZE;
        let block_size = if use_stx { XMODEM_1K_BLOCK_SIZE } else { XMODEM_BLOCK_SIZE };
        let header = if use_stx { STX } else { SOH };
        let block = &padded[offset..offset + block_size];

        let mut retries = 0;
        loop {
            if retries_exhausted(retries, max_retries) {
                raw_write_bytes(writer, &[CAN, CAN, CAN], is_tcp).await?;
                return Err("Too many retries, transfer aborted".into());
            }

            let mut packet = Vec::with_capacity(3 + block_size + 2);
            packet.push(header);
            packet.push(block_num);
            packet.push(!block_num);
            packet.extend_from_slice(block);

            match mode {
                TransferMode::Checksum => {
                    let checksum = block.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
                    packet.push(checksum);
                }
                TransferMode::Crc16 => {
                    let crc = crc16_xmodem(block);
                    packet.push((crc >> 8) as u8);
                    packet.push((crc & 0xFF) as u8);
                }
            }

            if block_idx == 0 && retries == 0 && verbose {
                glog!(
                    "XMODEM send: block #1 header=0x{:02X} size={} num=0x{:02X} complement=0x{:02X} packet_len={}",
                    header, block_size, block_num, !block_num, packet.len(),
                );
            }

            raw_write_bytes(writer, &packet, is_tcp).await?;

            // Wait for ACK/NAK, draining single-CAN line noise per
            // Forsberg's CAN×2 abort rule.  The inner loop returns the
            // first non-CAN byte; CAN×2 returns Err immediately via
            // `is_can_abort`.  Read errors and timeouts surface to the
            // outer match for retry handling.
            enum Resp {
                Byte(u8),
                ReadErr(String),
                Timeout,
            }
            // A receiver repeats its start request until data arrives, so a
            // stray `C` can still be in flight when the first data block goes
            // out.  **`C` is never a valid response to a block** -- ACK, NAK
            // and CAN are -- so absorb it and go on waiting for the real one.
            //
            // Getting this wrong is not a lost byte, it is a dead transfer.
            // The sender read the extra `C` as block 1's response, called it
            // "unexpected", resent the block, and desynchronised into a NAK
            // loop that never recovered.  Measured against NovaTerm 9.6c,
            // which sends `C` on a timer after ACKing YMODEM's block 0; lrzsz
            // does not, which is why every fixture and interop test passed.
            //
            // Bounded, because a receiver that only ever sends `C` must still
            // fall through to the ordinary retry path rather than hold this
            // loop open by resetting its timeout on every byte.
            const MAX_STRAY_START_REQUESTS: u32 = 8;
            let mut stray_c = 0u32;
            // **One deadline for the whole wait, not one per byte.**  Absorbing
            // a stray byte used to restart the read timeout, so a receiver that
            // re-requests with `C` on a timer could hold this block open for
            // `MAX_STRAY_START_REQUESTS` x `xmodem_block_timeout` -- up to 160 s
            // by default -- before falling through to the ordinary retransmit.
            // A receiver that answers a bad block with `C` instead of NAK is
            // then waiting on us for long enough to exhaust its own retry
            // budget.  The count still bounds a flood; this bounds the clock.
            let response_deadline = tokio::time::Instant::now()
                + std::time::Duration::from_secs(block_timeout);
            let response = loop {
                let remaining =
                    response_deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break Resp::Timeout;
                }
                match tokio::time::timeout(
                    remaining,
                    nvt_read_byte(reader, is_tcp, state),
                )
                .await
                {
                    Ok(Ok(byte)) => {
                        if is_can_abort(byte, state) {
                            if verbose { glog!("XMODEM send: CAN×2 abort at block #{}", block_idx + 1); }
                            return Err("Transfer cancelled by receiver".into());
                        }
                        if byte == CAN {
                            if verbose { glog!("XMODEM send: single CAN at block #{} treated as line noise", block_idx + 1); }
                            continue;
                        }
                        if byte == CRC_REQUEST {
                            stray_c += 1;
                            if verbose { glog!(
                                "XMODEM send: stale 'C' at block #{} ({} of {}), still waiting for ACK/NAK",
                                block_idx + 1, stray_c, MAX_STRAY_START_REQUESTS); }
                            if stray_c >= MAX_STRAY_START_REQUESTS {
                                break Resp::Timeout;
                            }
                            continue;
                        }
                        break Resp::Byte(byte);
                    }
                    Ok(Err(e)) => break Resp::ReadErr(e),
                    Err(_) => break Resp::Timeout,
                }
            };
            match response {
                Resp::Byte(ACK) => {
                    // First three, any retry, and the LAST -- so the log has an
                    // unambiguous end.  Logging only the opening blocks makes a
                    // completed transfer and a stalled one look identical: this
                    // trace ended at "block #3 ACK" on a transfer that was
                    // byte-perfect, and was read as a stall at block 3 twice.
                    let is_last = offset + block_size >= padded.len();
                    if verbose && (block_idx < 3 || retries > 0 || is_last) {
                        glog!("XMODEM send: block #{} ACK (retries={}, size={})",
                            block_idx + 1, retries, block_size);
                    }
                    break;
                }
                Resp::Byte(NAK) => {
                    if verbose { glog!("XMODEM send: block #{} NAK (retry {})", block_idx + 1, retries + 1); }
                    // Opportunistic fallback: if the very first block
                    // we sent used STX and the receiver rejected it,
                    // the receiver probably doesn't support 1K.  Drop
                    // to SOH for the rest of the transfer and retry
                    // with a 128-byte block from the same offset.
                    if use_stx && block_idx == 0 && retries == 0 {
                        if verbose { glog!(
                            "XMODEM send: STX rejected on first block, \
                             falling back to 128-byte SOH"
                        ); }
                        use_1k_runtime = false;
                        break;
                    }
                    retries += 1;
                    continue;
                }
                Resp::Byte(byte) => {
                    if verbose { glog!("XMODEM send: block #{} unexpected response 0x{:02X} (retry {})",
                        block_idx + 1, byte, retries + 1); }
                    retries += 1;
                    continue;
                }
                Resp::ReadErr(e) => return Err(e),
                Resp::Timeout => {
                    if verbose { glog!("XMODEM send: block #{} timeout (retry {})", block_idx + 1, retries + 1); }
                    retries += 1;
                    continue;
                }
            }
        }

        // Advance.  If we just fell back from STX to SOH we leave the
        // offset alone and the next loop iteration sends the same
        // payload bytes in a 128-byte SOH block.
        if use_1k_runtime || !use_stx {
            offset += block_size;
            block_idx += 1;
            block_num = block_num.wrapping_add(1);
        }
    }

    // Send EOT and wait for ACK.  A Forsberg-compliant receiver NAKs the
    // *first* EOT to verify end-of-file (guarding against a spurious EOT from
    // line noise) and ACKs only the resent one — our own receiver does exactly
    // this.  Completing that handshake therefore requires at least two EOT
    // attempts, so floor the budget at 2 even when `xmodem_max_retries` is 1;
    // otherwise a clean transfer to a verifying receiver would be reported as
    // failed after the single, *expected* verification NAK.  A receiver that
    // ACKs the first EOT still returns on the first pass, so the wire exchange
    // is unchanged in the common case.
    // `max_retries` resends after the first EOT, as for a block -- see
    // `retries_exhausted`.
    let eot_attempts = max_retries.saturating_add(1).max(2);
    for _ in 0..eot_attempts {
        raw_write_byte(writer, EOT, is_tcp).await?;
        // **A cancel is not an ACK.**  Every byte but NAK used to end the
        // transfer as a success, which is right for the stray bytes a
        // vintage receiver can leave here and wrong for CAN CAN: the
        // receiver discarding the file was reported as a completed send.
        // Same CAN×2 rule as the data blocks -- one CAN is line noise and
        // the wait goes on for the byte after it, under one deadline.  A lone
        // CAN that nothing follows is answered as it always was, as an
        // acceptance: refusing it would report a send the receiver may well
        // have finished as failed.  And the pair must arrive in *this*
        // attempt -- one stray CAN per resent EOT is not a cancel.  The
        // second CAN gets only `EOT_CAN_PAIR_MS`, not the whole block
        // timeout: a cancelling receiver sends its CANs back to back, and a
        // lone one used to be accepted at once, so waiting the full block
        // timeout on it would put a stall in front of every such success.
        // A line that drops after the lone CAN is accepted the same way.
        state.pending_can = false;
        let eot_deadline = tokio::time::Instant::now()
            + std::time::Duration::from_secs(block_timeout);
        let mut lone_can = false;
        let reply = loop {
            let deadline = if lone_can {
                eot_deadline.min(tokio::time::Instant::now()
                    + std::time::Duration::from_millis(EOT_CAN_PAIR_MS))
            } else {
                eot_deadline
            };
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let got = tokio::time::timeout(remaining, nvt_read_byte(reader, is_tcp, state)).await;
            match got {
                Ok(Ok(byte)) if is_can_abort(byte, state) => {
                    if verbose { glog!("XMODEM send: CAN×2 in answer to EOT"); }
                    return Err("Transfer cancelled by receiver".into());
                }
                Ok(Ok(CAN)) => {
                    if verbose { glog!("XMODEM send: single CAN at EOT, waiting for the next byte"); }
                    lone_can = true;
                    continue;
                }
                Err(_) | Ok(Err(_)) if lone_can => break Ok(Ok(CAN)),
                other => break other,
            }
        };
        match reply {
            Ok(Ok(ACK)) => {
                if verbose { glog!(
                    "XMODEM send: EOT ACKed — complete, {} block(s), {} bytes",
                    block_idx, data.len()); }
                // YMODEM end-of-batch: after EOT is ACKed, the receiver
                // sends one more 'C' and expects an empty block 0
                // (filename starts with NUL) meaning "no more files."
                if ymodem.is_some() {
                    send_ymodem_end_of_batch(
                        reader,
                        writer,
                        is_tcp,
                        block_timeout,
                        verbose,
                        state,
                        None,
                    )
                    .await?;
                }
                return Ok(());
            }
            Ok(Ok(NAK)) => continue,
            Ok(Ok(b)) => {
                if verbose { glog!("XMODEM send: unexpected EOT response 0x{:02X}, treating as ACK", b); }
                if ymodem.is_some() {
                    // Best-effort: attempt the end-of-batch handshake
                    // but don't hard-fail the transfer if it flakes.  A
                    // `'C'` read here *is* that handshake's prompt (a
                    // receiver that skipped the ACK, or one after a lone
                    // CAN), so it must not be waited for a second time.
                    let _ = send_ymodem_end_of_batch(
                        reader,
                        writer,
                        is_tcp,
                        block_timeout,
                        verbose,
                        state,
                        // A NAK here took the arm above (resend EOT), so
                        // only a 'C' can be this handshake's prompt.
                        (b == CRC_REQUEST).then_some(TransferMode::Crc16),
                    )
                    .await;
                }
                return Ok(());
            }
            Ok(Err(e)) => {
                if verbose { glog!("XMODEM send: read error during EOT: {}", e); }
                return Err(format!("Read error during EOT: {}", e));
            }
            Err(_) => continue,
        }
    }
    // EOT exhausted without an ACK — the receiver may not have committed
    // the file.  Surface this so the caller can flag the transfer as
    // failed rather than silently claiming success.
    if verbose { glog!("XMODEM send: EOT not ACKed after {} attempts, returning error", eot_attempts); }
    Err(format!("EOT not ACKed after {} attempts", eot_attempts))
}

/// Append the block trailer the receiver asked for: CRC-16 after a 'C',
/// the 8-bit checksum after a NAK.  YMODEM block 0 and the end-of-batch
/// block follow the same rule as data blocks -- Forsberg 1988 §2: "The
/// sending program shall use CRC-16 in response to a "C" pathname nak,
/// otherwise use 8 bit checksum", and §4.3: "Under no circumstances may a
/// sending program use CRC-16 unless the receiver commands CRC-16."
fn push_block_trailer(packet: &mut Vec<u8>, payload: &[u8], mode: TransferMode) {
    match mode {
        TransferMode::Checksum => {
            packet.push(payload.iter().fold(0u8, |acc, &b| acc.wrapping_add(b)));
        }
        TransferMode::Crc16 => {
            let crc = crc16_xmodem(payload);
            packet.push((crc >> 8) as u8);
            packet.push((crc & 0xFF) as u8);
        }
    }
}

/// Build and transmit YMODEM block 0 (filename + size header).
/// Uses a 128-byte SOH block regardless of the sender's 1K preference
/// because the YMODEM spec fixes block 0 at 128 bytes.
///
/// Per Forsberg YMODEM §6.1 the metadata field after the filename NUL
/// is `length<SP>modtime<SP>mode<SP>sno\0` where `length` is decimal
/// and `modtime`/`mode`/`sno` are octal.  We always emit the full
/// quartet — when the caller didn't supply `modtime` or `mode` we
/// substitute octal `0`, the spec-defined "unknown" value, so
/// receivers doing positional parsing always see four fields.  Serial
/// number (`sno`) is always `0` — we don't track per-sender serials.
/// (lrzsz `sb` emits two extra positional fields, `nfiles_left` and
/// `bytes_left`, which the spec lists as optional; we omit them.)
#[allow(clippy::too_many_arguments)]
async fn send_ymodem_block_zero(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    hdr: &YmodemHeader,
    mode: TransferMode,
    is_tcp: bool,
    block_timeout: u64,
    max_retries: usize,
    verbose: bool,
    state: &mut ReadState,
) -> Result<(), String> {
    // Build the 128-byte payload: "filename\0length modtime mode 0\0"
    // then NUL padding.  Filenames are limited to what fits; anything
    // longer is truncated at 100 bytes so the metadata still fits in
    // 128 alongside the trailing NUL terminator.
    let mut payload = [0u8; XMODEM_BLOCK_SIZE];
    let fn_bytes = hdr.filename.as_bytes();
    let fn_cap = fn_bytes.len().min(100);
    payload[..fn_cap].copy_from_slice(&fn_bytes[..fn_cap]);
    // payload[fn_cap] is already 0 (null-terminator for filename).
    let modtime_oct = hdr.modtime.unwrap_or(0);
    // Mask mode to permission + setuid/setgid/sticky bits before
    // emission — never send anything outside the file-type-independent
    // mode word, regardless of what the caller passed in.
    let mode_oct = hdr.mode.unwrap_or(0) & 0o7777;
    let meta = format!("{} {:o} {:o} 0", hdr.size, modtime_oct, mode_oct);
    let meta_start = fn_cap + 1;
    let meta_end = (meta_start + meta.len()).min(XMODEM_BLOCK_SIZE - 1);
    let meta_len = meta_end - meta_start;
    payload[meta_start..meta_end]
        .copy_from_slice(&meta.as_bytes()[..meta_len]);
    // payload[meta_end] stays 0 as the metadata-block terminator;
    // remaining bytes are NUL padding.

    let mut packet = Vec::with_capacity(3 + XMODEM_BLOCK_SIZE + 2);
    packet.push(SOH);
    packet.push(0);       // block_num = 0
    packet.push(0xFF);    // !0
    packet.extend_from_slice(&payload);
    push_block_trailer(&mut packet, &payload, mode);

    if verbose { glog!(
        "XMODEM send: YMODEM block 0 filename='{}' size={} modtime={:o} mode={:o}",
        hdr.filename, hdr.size, modtime_oct, mode_oct,
    ); }

    let mut retries = 0;
    loop {
        if retries_exhausted(retries, max_retries) {
            return Err("YMODEM block 0: too many retries".into());
        }
        raw_write_bytes(writer, &packet, is_tcp).await?;
        // Drain single-CAN line noise per Forsberg's CAN×2 abort
        // rule: only two consecutive CANs trigger an abort, all other
        // outcomes (timeout, read error, unexpected byte) feed the
        // retry counter.
        let response = loop {
            match tokio::time::timeout(
                std::time::Duration::from_secs(block_timeout),
                nvt_read_byte(reader, is_tcp, state),
            )
            .await
            {
                Ok(Ok(byte)) => {
                    if is_can_abort(byte, state) {
                        return Err("Transfer cancelled by receiver".into());
                    }
                    if byte == CAN {
                        continue;
                    }
                    break Some(byte);
                }
                Ok(Err(_)) | Err(_) => break None,
            }
        };
        match response {
            Some(ACK) => return Ok(()),
            Some(byte) => {
                if verbose { glog!("XMODEM send: YMODEM block 0 got 0x{:02X} (retry {})", byte, retries + 1); }
                retries += 1;
                continue;
            }
            None => {
                if verbose { glog!("XMODEM send: YMODEM block 0 timeout/read error (retry {})", retries + 1); }
                retries += 1;
                continue;
            }
        }
    }
}

/// Hard-coded short budget for the YMODEM end-of-batch courtesy
/// handshake (`send_ymodem_end_of_batch`).  3 s is plenty for any
/// responsive receiver; 2 attempts is enough to cover a single CRC
/// NAK without burning the user's time.  Hoisted to module scope so
/// the budget contract is visible to tests — the user-visible stall
/// after a failed EOT must stay bounded by these constants.
pub(crate) const EOB_TIMEOUT_SECS: u64 = 3;

/// How long a lone CAN in answer to an EOT waits for a second one before it
/// is read as line noise and the EOT as accepted.  A cancelling receiver
/// sends its CANs back to back (lrzsz sends eight), so a second is ample.
const EOT_CAN_PAIR_MS: u64 = 1000;
const EOB_MAX_RETRIES: usize = 2;

/// After the last data EOT is ACKed, the YMODEM receiver sends one more
/// 'C' and expects an all-zero block 0 meaning "end of batch, no more
/// files."  This keeps single-file YMODEM downloads semantically
/// correct for receivers that enforce the full protocol.
///
/// This is a courtesy handshake — the file's bytes are already committed
/// on the receiver side after the EOT ACK.  Some receivers (AnzioWin
/// observed in practice) send the post-EOT 'C' but then drop straight
/// back to terminal mode without waiting for the null block 0, leaving
/// our retransmits to splatter binary noise (notably the IAC-doubled
/// 0xFF complement byte rendering as `ÿ`) onto the user's terminal.
/// We therefore use a short timeout and a tiny retry budget here, and
/// bail immediately on the first timeout — once a receiver has gone
/// silent on this exchange, further retries can't recover it.
async fn send_ymodem_end_of_batch(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    is_tcp: bool,
    block_timeout: u64,
    verbose: bool,
    state: &mut ReadState,
    prompted: Option<TransferMode>,
) -> Result<(), String> {
    // Wait for the receiver's final request -- 'C' for CRC-16, NAK for the
    // checksum -- unless the caller already read it.  The null block's
    // trailer follows that request like any other block's (Forsberg 1988
    // §2).  Some lax receivers skip this step; don't hard-fail if it never
    // arrives.
    let mode = if let Some(mode) = prompted {
        if verbose { glog!("XMODEM send: end-of-batch request already received"); }
        mode
    } else {
        match tokio::time::timeout(
            std::time::Duration::from_secs(block_timeout),
            nvt_read_byte(reader, is_tcp, state),
        )
        .await
        {
            Ok(Ok(b)) if b == CRC_REQUEST => {
                if verbose { glog!("XMODEM send: got end-of-batch 'C'"); }
                TransferMode::Crc16
            }
            Ok(Ok(NAK)) => {
                if verbose { glog!("XMODEM send: got end-of-batch NAK (checksum)"); }
                TransferMode::Checksum
            }
            other => {
                if verbose { glog!("XMODEM send: no end-of-batch request ({:?}); skipping empty block 0", other); }
                return Ok(());
            }
        }
    };

    let payload = [0u8; XMODEM_BLOCK_SIZE];
    let mut packet = Vec::with_capacity(3 + XMODEM_BLOCK_SIZE + 2);
    packet.push(SOH);
    packet.push(0);
    packet.push(0xFF);
    packet.extend_from_slice(&payload);
    push_block_trailer(&mut packet, &payload, mode);

    let mut retries = 0;
    while retries < EOB_MAX_RETRIES {
        raw_write_bytes(writer, &packet, is_tcp).await?;
        match tokio::time::timeout(
            std::time::Duration::from_secs(EOB_TIMEOUT_SECS),
            nvt_read_byte(reader, is_tcp, state),
        )
        .await
        {
            Ok(Ok(ACK)) => return Ok(()),
            Ok(Ok(byte)) => {
                if verbose { glog!("XMODEM send: end-of-batch got 0x{:02X} (retry {})", byte, retries + 1); }
                retries += 1;
                continue;
            }
            Ok(Err(e)) => {
                if verbose { glog!("XMODEM send: end-of-batch read error: {} — abandoning handshake", e); }
                return Ok(());
            }
            Err(_) => {
                if verbose { glog!("XMODEM send: end-of-batch timeout — receiver not engaging, abandoning handshake"); }
                return Ok(());
            }
        }
    }
    if verbose { glog!("XMODEM send: end-of-batch block 0 not ACKed after {} attempts, continuing", EOB_MAX_RETRIES); }
    Ok(())
}

// =============================================================================
// XMODEM CRC-16 (CCITT polynomial 0x1021, seed 0)
// =============================================================================

// The same CRC ZMODEM uses, so there is one implementation of it, in
// `zmodem.rs`; the two copies were line-for-line identical.  Kermit's CRC is
// the *reflected* 0x8408 form and is a different function -- it stays apart.
use crate::zmodem::crc16 as crc16_xmodem;

// =============================================================================
// SINGLE-BYTE WRITER (multi-byte raw_write_bytes lives in tnio.rs)
// =============================================================================

/// Write a single raw byte through the telnet IAC-escaping layer (no NVT
/// CR-NUL stuffing).  Thin wrapper over `tnio::raw_write_bytes` for the XMODEM
/// control-byte sites (sending ACK / NAK / CAN / 'C' singletons) so
/// each call site stays at one statement.
async fn raw_write_byte(
    writer: &mut (impl AsyncWrite + Unpin),
    byte: u8,
    is_tcp: bool,
) -> Result<(), String> {
    raw_write_bytes(writer, &[byte], is_tcp).await
}

// =============================================================================
// TESTS
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    // Tests reach into the raw I/O layer directly to verify telnet-NVT
    // and IAC handling; pull the helpers and telnet constants in via
    // tnio to keep the test bodies unchanged after the refactor.
    use crate::tnio::{consume_telnet_command, raw_read_byte, IAC, SB, SE, WILL};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn test_crc16_xmodem() {
        let data = b"123456789";
        assert_eq!(crc16_xmodem(data), 0x31C3);
    }

    #[test]
    fn test_crc16_empty() {
        assert_eq!(crc16_xmodem(&[]), 0x0000);
    }

    #[test]
    fn test_crc16_single_byte() {
        assert_eq!(crc16_xmodem(&[0x00]), 0x0000);
        assert_eq!(crc16_xmodem(&[0xFF]), 0x1EF0);
    }

    /// Run an xmodem_send / xmodem_receive pair over a DuplexStream.
    async fn xmodem_round_trip(original: &[u8]) -> Vec<u8> {
        xmodem_round_trip_mode(original, false).await
    }

    /// Round-trip with the sender's 1K preference controllable.  The
    /// receiver is always prepared to accept both SOH and STX blocks.
    async fn xmodem_round_trip_mode(original: &[u8], use_1k: bool) -> Vec<u8> {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let data = original.to_vec();
        let send_task = tokio::spawn(async move {
            xmodem_send(
                &mut send_read,
                &mut send_write,
                &data,
                false,
                false,
                false,
                use_1k,
                None, // ymodem disabled
            )
            .await
            .unwrap();
        });
        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false)
                .await
                .unwrap()
        });

        send_task.await.unwrap();
        recv_task.await.unwrap().0
    }

    /// Round-trip through a bridge **smaller than one block**, which is what a
    /// dialled-in session now is.
    ///
    /// The session bridge used to be a flat 64 KB and is now sized in wire time
    /// -- about 960 bytes at 9600 baud -- because 64 KB is 68 seconds of
    /// backlog and made a booted guest's CTRL-C look dead. The worry that
    /// change raises is file transfers: an XMODEM-1K block is 1029 bytes on the
    /// wire, so it no longer fits in the bridge at once.
    ///
    /// It must still transfer byte for byte. `write_all` completes across
    /// partial writes, and the buffer's size cannot change how long bytes take
    /// to reach the peer -- only whether our writer returns before they are on
    /// the wire. Nothing in the transfer paths wraps a write in a timeout, so a
    /// paced write has nothing to trip.
    async fn xmodem_round_trip_through_bridge(original: &[u8], bridge: usize, use_1k: bool) -> Vec<u8> {
        let (sender_half, receiver_half) = tokio::io::duplex(bridge);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let data = original.to_vec();
        let send_task = tokio::spawn(async move {
            xmodem_send(
                &mut send_read, &mut send_write, &data,
                false, false, false, use_1k, None,
            )
            .await
            .unwrap();
        });
        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false)
                .await
                .unwrap()
        });
        send_task.await.unwrap();
        recv_task.await.unwrap().0
    }

    #[tokio::test]
    async fn test_transfers_survive_a_bridge_smaller_than_one_block() {
        // 9600 baud sizing, and one byte narrower than a 1K block's framing.
        for bridge in [960usize, 1028, 64] {
            // Multi-block, every byte value, so a lost or duplicated partial
            // write shows up as a mismatch rather than a plausible-looking file.
            let original: Vec<u8> = (0..4096u32).map(|i| (i % 256) as u8).collect();

            let got = xmodem_round_trip_through_bridge(&original, bridge, true).await;
            assert_eq!(
                got.len(), original.len(),
                "bridge={bridge}: 1K transfer changed length",
            );
            assert_eq!(got, original, "bridge={bridge}: 1K transfer corrupted");

            // And the 128-byte path, which fits even the smallest bridge.
            let got = xmodem_round_trip_through_bridge(&original, bridge, false).await;
            assert_eq!(got, original, "bridge={bridge}: 128-byte transfer corrupted");
        }
    }

    #[tokio::test]
    async fn test_xmodem_round_trip_small() {
        let original = b"Hello, XModem!";
        let received = xmodem_round_trip(original).await;
        assert_eq!(received, original);
    }

    #[tokio::test]
    async fn test_xmodem_round_trip_exact_block() {
        let original: Vec<u8> = (0..128).map(|i| (i & 0xFF) as u8).collect();
        let received = xmodem_round_trip(&original).await;
        assert_eq!(received, original);
    }

    #[tokio::test]
    async fn test_xmodem_round_trip_multi_block() {
        let original: Vec<u8> = (0..448).map(|i| (i % 251) as u8).collect();
        let received = xmodem_round_trip(&original).await;
        assert_eq!(received, original);
    }

    #[tokio::test]
    async fn test_xmodem_round_trip_all_byte_values() {
        let original: Vec<u8> = (0..=255).collect();
        let received = xmodem_round_trip(&original).await;
        assert_eq!(received, original);
    }

    #[tokio::test]
    async fn test_xmodem_round_trip_trailing_sub() {
        let mut original = vec![0x41; 100];
        original.push(SUB);
        original.push(SUB);
        let received = xmodem_round_trip(&original).await;
        assert_eq!(received, vec![0x41; 100]);
    }

    #[tokio::test]
    async fn test_xmodem_round_trip_random_4k() {
        let mut rng: u64 = 0xDEAD_BEEF;
        let original: Vec<u8> = (0..4096)
            .map(|_| {
                rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
                (rng >> 33) as u8
            })
            .collect();
        let received = xmodem_round_trip(&original).await;
        assert_eq!(received, original);
    }

    #[tokio::test]
    async fn test_xmodem_round_trip_block_boundary() {
        let original: Vec<u8> = vec![0x55; 256 * XMODEM_BLOCK_SIZE];
        let received = xmodem_round_trip(&original).await;
        assert_eq!(received, original);
    }

    // ─── XMODEM-1K (STX) round-trips ──────────────────────

    #[tokio::test]
    async fn test_xmodem_1k_round_trip_exact_1024() {
        let original: Vec<u8> = (0..XMODEM_1K_BLOCK_SIZE).map(|i| (i & 0xFF) as u8).collect();
        let received = xmodem_round_trip_mode(&original, true).await;
        assert_eq!(received, original);
    }

    #[tokio::test]
    async fn test_xmodem_1k_round_trip_mixed_stx_and_final_soh() {
        // 1024 + 128 partial + few spare bytes to force a mix: one STX
        // block followed by one SOH block.  The receiver transparently
        // handles both headers; the sender degrades to SOH for the
        // sub-1K remainder.
        let original: Vec<u8> = (0..(XMODEM_1K_BLOCK_SIZE + 200))
            .map(|i| ((i * 7) & 0xFF) as u8)
            .collect();
        let received = xmodem_round_trip_mode(&original, true).await;
        assert_eq!(received, original);
    }

    #[tokio::test]
    async fn test_xmodem_1k_round_trip_multi_1k_blocks() {
        // 3 full 1K blocks, no partial.
        let original: Vec<u8> = (0..(3 * XMODEM_1K_BLOCK_SIZE))
            .map(|i| (i & 0xFF) as u8)
            .collect();
        let received = xmodem_round_trip_mode(&original, true).await;
        assert_eq!(received, original);
    }

    #[tokio::test]
    async fn test_xmodem_1k_small_file_still_uses_soh() {
        // Under 1024 bytes: even with use_1k=true, the sender must
        // emit an SOH block (one partial) because STX requires a full
        // 1024-byte payload.
        let original = b"Hello, XMODEM-1K on a short file!";
        let received = xmodem_round_trip_mode(original, true).await;
        assert_eq!(received, original);
    }

    #[tokio::test]
    async fn test_xmodem_1k_round_trip_protocol_bytes_in_data() {
        // Payload contains every protocol byte (SOH/STX/ACK/NAK/CAN/EOT
        // etc.) to verify the 1K path is byte-transparent.
        let mut original: Vec<u8> = Vec::with_capacity(XMODEM_1K_BLOCK_SIZE);
        for i in 0..XMODEM_1K_BLOCK_SIZE {
            original.push((i & 0xFF) as u8);
        }
        let received = xmodem_round_trip_mode(&original, true).await;
        assert_eq!(received, original);
    }

    #[tokio::test]
    async fn test_xmodem_1k_opportunistic_fallback() {
        // Simulate a receiver that doesn't support STX: it reads the
        // STX header byte and NAKs.  Our sender should fall back to
        // SOH for the same offset and complete the transfer with
        // 128-byte blocks.
        //
        // We drive the sender against a handwritten "minimal receiver"
        // that NAKs on STX and ACKs on SOH.  The test just verifies
        // the sender completes without a Too-Many-Retries error.
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        // 1024-byte file so the sender's first attempt is STX.
        let data: Vec<u8> = (0..XMODEM_1K_BLOCK_SIZE).map(|i| (i & 0xFF) as u8).collect();
        let data_clone = data.clone();

        let send_task = tokio::spawn(async move {
            xmodem_send(
                &mut send_read,
                &mut send_write,
                &data_clone,
                false,
                false,
                false,
                true, // use_1k
                None, // ymodem disabled
            )
            .await
        });

        // Fake receiver: request CRC mode ('C'), then:
        //   - on STX: NAK (rejects XMODEM-1K).
        //   - on SOH: read the rest of the 128-byte block + 2-byte CRC,
        //     ACK.
        //   - on EOT: ACK, done.
        let recv_task = tokio::spawn(async move {
            // Kick off with 'C' for CRC mode.
            raw_write_byte(&mut recv_write, CRC_REQUEST, false).await.unwrap();

            // Block 1 first try: expect STX.
            let hdr1 = raw_read_byte(&mut recv_read, false).await.unwrap();
            assert_eq!(hdr1, STX, "sender should try STX first when use_1k=true");
            // Drain the rest of the 1K packet: num + !num + 1024 bytes + 2 CRC.
            for _ in 0..(2 + XMODEM_1K_BLOCK_SIZE + 2) {
                raw_read_byte(&mut recv_read, false).await.unwrap();
            }
            // NAK the STX block → triggers fallback.
            raw_write_byte(&mut recv_write, NAK, false).await.unwrap();

            // All remaining blocks should be SOH (128-byte each).
            // 1024 bytes / 128 = 8 SOH blocks to cover the same payload.
            for _ in 0..8 {
                let hdr = raw_read_byte(&mut recv_read, false).await.unwrap();
                assert_eq!(hdr, SOH, "fallback should use SOH for the rest");
                for _ in 0..(2 + XMODEM_BLOCK_SIZE + 2) {
                    raw_read_byte(&mut recv_read, false).await.unwrap();
                }
                raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
            }

            // EOT
            let eot = raw_read_byte(&mut recv_read, false).await.unwrap();
            assert_eq!(eot, EOT);
            raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
        });

        // Both tasks should succeed.
        send_task.await.unwrap().unwrap();
        recv_task.await.unwrap();
        let _ = data; // silence unused warning
    }

    #[tokio::test]
    async fn test_xmodem_round_trip_single_byte() {
        let received = xmodem_round_trip(&[0x42]).await;
        assert_eq!(received, vec![0x42]);
    }

    // ─── YMODEM round-trips ───────────────────────────────

    /// Drive an xmodem_send / xmodem_receive pair with the sender in
    /// YMODEM mode.  The receiver is always prepared to skip a block 0
    /// filename header, so the same xmodem_receive path handles it.
    async fn ymodem_round_trip(filename: &str, original: &[u8]) -> Vec<u8> {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let data = original.to_vec();
        let hdr = YmodemHeader {
            filename: filename.to_string(),
            size: data.len() as u64,
            modtime: None,
            mode: None,
        };

        let send_task = tokio::spawn(async move {
            xmodem_send(
                &mut send_read,
                &mut send_write,
                &data,
                false,
                false,
                false,
                true, // use_1k (YMODEM implies 1K blocks)
                Some(hdr),
            )
            .await
            .unwrap();
        });
        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false)
                .await
                .unwrap()
        });

        send_task.await.unwrap();
        recv_task.await.unwrap().0
    }

    #[tokio::test]
    async fn test_ymodem_round_trip_single_1k_block() {
        let original: Vec<u8> = (0..XMODEM_1K_BLOCK_SIZE).map(|i| (i & 0xFF) as u8).collect();
        let received = ymodem_round_trip("test.bin", &original).await;
        assert_eq!(received, original);
    }

    #[tokio::test]
    async fn test_ymodem_round_trip_small_file() {
        let original = b"hello YMODEM";
        let received = ymodem_round_trip("hello.txt", original).await;
        // Trailing SUB padding is stripped on receive; the first 12
        // bytes must match exactly.
        assert_eq!(&received[..original.len()], original);
    }

    #[tokio::test]
    async fn test_ymodem_round_trip_mixed_1k_plus_final_soh() {
        // 1024 + 200 bytes: one STX + one SOH partial.
        let original: Vec<u8> = (0..(XMODEM_1K_BLOCK_SIZE + 200))
            .map(|i| ((i * 13) & 0xFF) as u8)
            .collect();
        let received = ymodem_round_trip("mixed.dat", &original).await;
        assert_eq!(&received[..original.len()], original);
    }

    /// The sender cuts a name to 100 bytes, which leaves room for the size and
    /// the times behind it in the 128-byte block 0: read off the block sent.
    #[tokio::test]
    async fn test_ymodem_block_zero_cuts_the_name_to_100() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (sender, mut wire) = tokio::io::duplex(16384);
        let sending = tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(sender);
            let hdr = YmodemHeader { filename: "a".repeat(150), size: 31, modtime: Some(0o1234), mode: Some(0o644) };
            let _ = xmodem_send(&mut r, &mut w, &[b'x'; 31], false, false, false, true, Some(hdr)).await;
        });
        wire.write_all(&[CRC_REQUEST]).await.unwrap();
        let mut block = [0u8; 3 + XMODEM_BLOCK_SIZE + 2];
        tokio::time::timeout(std::time::Duration::from_secs(20), wire.read_exact(&mut block)).await.unwrap().unwrap();
        sending.abort();
        assert_eq!(block[..3], [SOH, 0, 0xFF]);
        let mut fields = block[3..3 + XMODEM_BLOCK_SIZE].split(|&b| b == 0);
        assert_eq!(fields.next().unwrap(), "a".repeat(100).as_bytes());
        assert_eq!(fields.next().unwrap(), b"31 1234 644 0", "the fields behind the name");
        // And a long name does not touch the data.
        let original = b"payload-for-long-filename-test";
        let received = ymodem_round_trip(&"a".repeat(150), original).await;
        assert_eq!(&received[..original.len()], original);
    }

    #[tokio::test]
    async fn test_ymodem_round_trip_protocol_bytes_in_data() {
        // Payload filled with XMODEM-family protocol bytes pushed
        // through the YMODEM send/receive pipeline.  Verifies the
        // data-block path is byte-transparent even when the payload
        // looks like framing bytes.
        let mut original: Vec<u8> = Vec::with_capacity(XMODEM_1K_BLOCK_SIZE);
        for _ in 0..(XMODEM_1K_BLOCK_SIZE / 8) {
            original.extend_from_slice(&[SOH, STX, EOT, ACK, NAK, CAN, SUB, 0xFF]);
        }
        let received = ymodem_round_trip("proto.bin", &original).await;
        assert_eq!(&received[..original.len()], original);
    }

    #[tokio::test]
    async fn test_ymodem_round_trip_preserves_trailing_sub_bytes() {
        // Regression: a file that legitimately ends in 0x1A bytes must
        // round-trip exactly via YMODEM — the exact size is carried in
        // block 0, and `xmodem_receive` uses it to truncate rather than
        // stripping trailing SUB padding.  An EXE, a compressed archive,
        // or random binary data that ends on 0x1A would be corrupted by
        // the old SUB-stripping path.
        //
        // The payload is 50 bytes of arbitrary data followed by five
        // 0x1A bytes.  After YMODEM round-trip, we must get the full 55
        // bytes back including the trailing 0x1A run.
        let mut original: Vec<u8> = (0u8..50).collect();
        original.extend_from_slice(&[SUB; 5]);
        let received = ymodem_round_trip("ends-in-sub.bin", &original).await;
        assert_eq!(
            received.len(),
            original.len(),
            "length mismatch: YMODEM size-truncation did not preserve trailing SUB bytes",
        );
        assert_eq!(received, original);
    }

    // ─── Checksum-mode round-trip (NAK-initiated) ─────────

    /// Drive `xmodem_send` against a handwritten receiver that starts
    /// negotiation with NAK (checksum mode), verify the sender emits
    /// 1-byte checksum trailers, and confirm the payload round-trips.
    /// The production `xmodem_receive` normally sends 'C' first and
    /// only falls back to NAK after a timeout, so end-to-end checksum
    /// mode wasn't otherwise exercised by the test suite.
    #[tokio::test]
    async fn test_xmodem_checksum_mode_round_trip() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let original: Vec<u8> =
            b"Checksum-mode payload, a few SOHs (\x01\x01\x01) too.".to_vec();
        let original_clone = original.clone();

        let send_task = tokio::spawn(async move {
            xmodem_send(
                &mut send_read,
                &mut send_write,
                &original_clone,
                false, // is_tcp
                false, // is_petscii
                false, // verbose
                false, // use_1k — classic XMODEM only in checksum mode
                None,  // ymodem disabled
            )
            .await
            .unwrap();
        });

        // Fake receiver that forces checksum mode.
        let recv_task = tokio::spawn(async move {
            // Initiate with NAK → sender enters checksum mode.
            raw_write_byte(&mut recv_write, NAK, false).await.unwrap();

            let mut received: Vec<u8> = Vec::new();
            let mut expected_block: u8 = 1;
            loop {
                let header = raw_read_byte(&mut recv_read, false).await.unwrap();
                match header {
                    EOT => {
                        raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
                        break;
                    }
                    SOH => {
                        let block_num =
                            raw_read_byte(&mut recv_read, false).await.unwrap();
                        let block_complement =
                            raw_read_byte(&mut recv_read, false).await.unwrap();
                        assert_eq!(block_complement, !block_num,
                            "complement byte must be bitwise NOT of block_num");
                        assert_eq!(block_num, expected_block,
                            "block numbers must be sequential starting from 1");
                        let mut payload = [0u8; XMODEM_BLOCK_SIZE];
                        for b in payload.iter_mut() {
                            *b = raw_read_byte(&mut recv_read, false).await.unwrap();
                        }
                        // Checksum trailer (1 byte) — NOT CRC-16 (2 bytes).
                        let recv_sum =
                            raw_read_byte(&mut recv_read, false).await.unwrap();
                        let calc_sum =
                            payload.iter().fold(0u8, |a, &b| a.wrapping_add(b));
                        assert_eq!(
                            recv_sum, calc_sum,
                            "checksum-mode sender must emit valid 8-bit sum",
                        );
                        received.extend_from_slice(&payload);
                        raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
                        expected_block = expected_block.wrapping_add(1);
                    }
                    other => panic!(
                        "checksum-mode sender emitted unexpected header 0x{:02X}",
                        other,
                    ),
                }
            }
            received
        });

        send_task.await.unwrap();
        let mut received = recv_task.await.unwrap();
        // Strip trailing SUB padding (sender pads the final block).
        while received.last() == Some(&SUB) {
            received.pop();
        }
        assert_eq!(received, original);
    }

    // ─── IAC-escape round-trips (telnet envelope) ─────────

    /// Round-trip helper for XMODEM/XMODEM-1K with `is_tcp=true`.  The
    /// sender IAC-escapes 0xFF data bytes on the wire; the receiver
    /// unescapes.  Both sides must see the identical original payload
    /// despite the envelope.
    async fn xmodem_round_trip_iac(original: &[u8], use_1k: bool) -> Vec<u8> {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let data = original.to_vec();
        let send_task = tokio::spawn(async move {
            xmodem_send(
                &mut send_read,
                &mut send_write,
                &data,
                true,  // is_tcp — enable IAC escaping
                false,
                false,
                use_1k,
                None,
            )
            .await
            .unwrap();
        });
        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, true, false, false)
                .await
                .unwrap()
        });
        send_task.await.unwrap();
        recv_task.await.unwrap().0
    }

    async fn ymodem_round_trip_iac(filename: &str, original: &[u8]) -> Vec<u8> {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let data = original.to_vec();
        let hdr = YmodemHeader {
            filename: filename.to_string(),
            size: data.len() as u64,
            modtime: None,
            mode: None,
        };
        let send_task = tokio::spawn(async move {
            xmodem_send(
                &mut send_read,
                &mut send_write,
                &data,
                true, // is_tcp
                false,
                false,
                true, // use_1k (YMODEM implies 1K)
                Some(hdr),
            )
            .await
            .unwrap();
        });
        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, true, false, false)
                .await
                .unwrap()
        });
        send_task.await.unwrap();
        recv_task.await.unwrap().0
    }

    /// 0xFF bytes in the data payload must survive telnet IAC escaping:
    /// sender doubles them on the wire, receiver collapses back.
    #[tokio::test]
    async fn test_xmodem_round_trip_iac_escaping_0xff_in_data() {
        let original: Vec<u8> = vec![0xFF; 128];
        let received = xmodem_round_trip_iac(&original, false).await;
        assert_eq!(received, original);
    }

    #[tokio::test]
    async fn test_xmodem_round_trip_iac_escaping_all_bytes() {
        // Every byte value 0..=255 across two 128-byte blocks, with
        // IAC escaping active.  This is the strictest byte-transparency
        // check for classic XMODEM over a telnet-style transport.
        let original: Vec<u8> = (0..=255u8).collect();
        let received = xmodem_round_trip_iac(&original, false).await;
        assert_eq!(received, original);
    }

    #[tokio::test]
    async fn test_xmodem_1k_round_trip_iac_escaping_all_bytes() {
        // Same stress test forced into XMODEM-1K mode.  Tests the
        // 1024-byte-block path over a telnet envelope.
        let mut original: Vec<u8> = Vec::with_capacity(XMODEM_1K_BLOCK_SIZE);
        for b in 0..=255u8 {
            original.extend_from_slice(&[b; 4]);
        }
        assert_eq!(original.len(), XMODEM_1K_BLOCK_SIZE);
        let received = xmodem_round_trip_iac(&original, true).await;
        assert_eq!(received, original);
    }

    #[tokio::test]
    async fn test_ymodem_round_trip_iac_escaping() {
        // YMODEM block 0 filename header + data blocks over a telnet
        // envelope.  0xFF bytes in the data must survive; block 0
        // payload is short enough to contain no 0xFF itself.
        let original: Vec<u8> = (0..=255u8).collect();
        let received = ymodem_round_trip_iac("iac.bin", &original).await;
        assert_eq!(&received[..original.len()], original);
    }

    // ─── Error-path & edge-case tests ─────────────────────

    /// Read one 128-byte XMODEM-CRC block from a stream and return its
    /// payload.  Frame: `SOH | num | !num | 128 data bytes | CRC-hi | CRC-lo`.
    /// Used by the fake-receiver tests below.
    async fn read_soh_crc_block(
        reader: &mut (impl AsyncRead + Unpin),
    ) -> Vec<u8> {
        let soh = raw_read_byte(reader, false).await.unwrap();
        assert_eq!(soh, SOH, "expected SOH header");
        let _block_num = raw_read_byte(reader, false).await.unwrap();
        let _block_complement = raw_read_byte(reader, false).await.unwrap();
        let mut payload = vec![0u8; XMODEM_BLOCK_SIZE];
        for b in payload.iter_mut() {
            *b = raw_read_byte(reader, false).await.unwrap();
        }
        // CRC trailer (2 bytes).
        let _ = raw_read_byte(reader, false).await.unwrap();
        let _ = raw_read_byte(reader, false).await.unwrap();
        payload
    }

    /// Drive the sender side of a plain-XMODEM end-of-transfer against the
    /// NAK-first-EOT receiver: send EOT, expect the verification NAK, resend
    /// EOT, expect the final ACK.  Used by the hand-rolled-sender tests so
    /// they exercise (and pin) Forsberg's spurious-EOT guard rather than the
    /// old immediate-ACK behavior.
    async fn finish_plain_eot(
        send_read: &mut (impl AsyncRead + Unpin),
        send_write: &mut (impl AsyncWrite + Unpin),
    ) {
        raw_write_byte(send_write, EOT, false).await.unwrap();
        assert_eq!(
            raw_read_byte(send_read, false).await.unwrap(),
            NAK,
            "receiver must NAK the first EOT (Forsberg verification)",
        );
        raw_write_byte(send_write, EOT, false).await.unwrap();
        assert_eq!(
            raw_read_byte(send_read, false).await.unwrap(),
            ACK,
            "receiver must ACK the confirming (resent) EOT",
        );
    }

    /// Test 1: sender must retry a block when NAK'd, and complete
    /// successfully when the receiver eventually ACKs.
    #[tokio::test]
    async fn test_xmodem_send_nak_retry_then_success() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let original = b"NAK-retry test payload".to_vec();
        let orig = original.clone();
        let send_task = tokio::spawn(async move {
            xmodem_send(
                &mut send_read, &mut send_write, &orig,
                false, false, false, false, None,
            ).await.unwrap();
        });

        let recv_task = tokio::spawn(async move {
            raw_write_byte(&mut recv_write, CRC_REQUEST, false).await.unwrap();
            // NAK block 1 twice.
            for _ in 0..2 {
                let _ = read_soh_crc_block(&mut recv_read).await;
                raw_write_byte(&mut recv_write, NAK, false).await.unwrap();
            }
            // Third attempt: ACK with actual payload verification.
            let payload = read_soh_crc_block(&mut recv_read).await;
            raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
            // EOT.
            let eot = raw_read_byte(&mut recv_read, false).await.unwrap();
            assert_eq!(eot, EOT);
            raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
            payload
        });

        send_task.await.unwrap();
        let payload = recv_task.await.unwrap();
        // The third (accepted) attempt must carry the original data.
        assert_eq!(&payload[..original.len()], original);
    }

    /// Test 2: corrupted-block recovery end-to-end with the REAL
    /// receiver.  A middle task flips one byte in block 1 on the way
    /// to the receiver for the first attempt, then forwards verbatim.
    /// The real `xmodem_receive` CRC-validates, NAKs, the sender
    /// retries, and the transfer completes with correct data.
    #[tokio::test]
    async fn test_xmodem_corrupted_block_recovery() {
        // Two duplex channels chained through a middle forwarder.
        // duplex1: sender_half  ↔ peer_a
        // duplex2: peer_b       ↔ receiver_half
        // Forwarders: peer_a.read → peer_b.write   (sender→receiver)
        //             peer_b.read → peer_a.write   (receiver→sender)
        let (sender_half, peer_a) = tokio::io::duplex(16384);
        let (peer_b, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);
        let (mut peer_a_read, mut peer_a_write) = tokio::io::split(peer_a);
        let (mut peer_b_read, mut peer_b_write) = tokio::io::split(peer_b);

        let original: Vec<u8> = (0..100).map(|i| (i * 3) as u8).collect();
        let orig = original.clone();
        let send_task = tokio::spawn(async move {
            xmodem_send(
                &mut send_read, &mut send_write, &orig,
                false, false, false, false, None,
            ).await.unwrap();
        });
        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false)
                .await.unwrap()
        });

        // Forwarder sender→receiver: flip one byte in the payload of
        // the first 131-byte packet (SOH + num + !num + 128 data + 2
        // CRC).  For all subsequent bytes, forward verbatim.
        let s_to_r = tokio::spawn(async move {
            let mut buf = [0u8; 1];
            for i in 0..(3 + XMODEM_BLOCK_SIZE + 2) {
                if peer_a_read.read_exact(&mut buf).await.is_err() { return; }
                if i == 10 {
                    buf[0] ^= 0xFF; // flip all bits of one data byte
                }
                if peer_b_write.write_all(&buf).await.is_err() { return; }
            }
            tokio::io::copy(&mut peer_a_read, &mut peer_b_write).await.ok();
        });
        // Forwarder receiver→sender: verbatim.
        let r_to_s = tokio::spawn(async move {
            tokio::io::copy(&mut peer_b_read, &mut peer_a_write).await.ok();
        });

        send_task.await.unwrap();
        let (received, _) = recv_task.await.unwrap();
        let _ = s_to_r.await;
        let _ = r_to_s.await;
        assert_eq!(received, original, "receiver must recover correct data after NAK+retry");
    }

    /// A receiver that repeats its start request on a timer can still have a
    /// stale `C` in flight when the first data block goes out.  `C` is a
    /// receiver *start request* and is never a valid response to a block --
    /// ACK, NAK and CAN are -- so the sender absorbs it and goes on waiting
    /// for the real response.
    ///
    /// Getting this wrong is not a lost byte, it is a dead transfer: the
    /// sender reads the extra `C` as the block's response, calls it
    /// unexpected, resends the block, and desynchronises into a NAK loop.
    /// Measured against NovaTerm 9.6c, which sends `C` on a timer; lrzsz does
    /// not, which is why every fixture and interop test passed regardless.
    ///
    /// The scripted receiver reads a fixed number of packets, so a resend
    /// shows up as the wrong payload rather than as a hang.
    #[tokio::test]
    async fn test_sender_absorbs_a_stale_start_request_awaiting_a_block_response() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        // 200 bytes = two 128-byte blocks, the second SUB-padded.  No byte of
        // the tail is SUB itself, so stripping the padding is unambiguous.
        let original: Vec<u8> = (0..200u32).map(|i| (i as u8) ^ 0x5A).collect();
        let orig = original.clone();
        let send_task = tokio::spawn(async move {
            xmodem_send(
                &mut send_read, &mut send_write, &orig,
                false, false, false, false, None,
            ).await
        });

        let recv_task = tokio::spawn(async move {
            raw_write_byte(&mut recv_write, CRC_REQUEST, false).await.unwrap();
            let mut blocks: Vec<u8> = Vec::new();
            let mut nums: Vec<u8> = Vec::new();
            for _ in 0..2 {
                let mut pkt = vec![0u8; 3 + XMODEM_BLOCK_SIZE + 2];
                recv_read.read_exact(&mut pkt).await.unwrap();
                assert_eq!(pkt[0], SOH, "expected a 128-byte block");
                nums.push(pkt[1]);
                blocks.extend_from_slice(&pkt[3..3 + XMODEM_BLOCK_SIZE]);
                // Two stale start requests ahead of the real ACK, so the test
                // proves absorption is not a one-shot.
                raw_write_byte(&mut recv_write, CRC_REQUEST, false).await.unwrap();
                raw_write_byte(&mut recv_write, CRC_REQUEST, false).await.unwrap();
                raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
            }
            // Forsberg EOT verification: NAK the first, ACK the resend.
            let mut b = [0u8; 1];
            recv_read.read_exact(&mut b).await.unwrap();
            assert_eq!(b[0], EOT);
            raw_write_byte(&mut recv_write, NAK, false).await.unwrap();
            recv_read.read_exact(&mut b).await.unwrap();
            assert_eq!(b[0], EOT);
            raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
            (blocks, nums)
        });

        let send_result = send_task.await.unwrap();
        let (blocks, nums) = recv_task.await.unwrap();
        send_result.expect("sender must complete despite the receiver's stale 'C'");

        // Blocks 1 and 2, each sent exactly once: absorbing the stale `C`
        // must not have caused a resend or renumbering.
        assert_eq!(nums, vec![1, 2]);
        let mut flat = blocks;
        while flat.last() == Some(&SUB) {
            flat.pop();
        }
        assert_eq!(flat, original, "payload must arrive intact and in order");
    }

    /// The absorption is bounded, and the bound is what stops a peer that
    /// streams start requests from holding the response loop open for ever --
    /// every absorbed byte restarts the read timeout, so without a count the
    /// sender waits exactly as long as the peer keeps talking.
    ///
    /// The flood starts only once block 1 is on the wire: the post-negotiation
    /// drain would otherwise swallow it, and this is the realistic shape
    /// anyway -- a receiver whose start-request timer fires mid-transfer.
    ///
    /// This one is a stopwatch, deliberately.  The property is "the sender
    /// gives up on its own budget rather than waiting out the peer", and the
    /// margin is wide enough to say so without flaking: the bounded sender
    /// fails in well under a second, the flood runs for ten.
    #[tokio::test]
    async fn test_sender_bounds_a_flood_of_start_requests() {
        const FLOOD_SECS: u64 = 10;

        // Deliberately NOT swapping the config to shorten the timeouts.
        // `swap_config_for_test` holds a process-wide singleton and its lock
        // only excludes tests that *also take the lock* -- the suite runs in
        // parallel, so a shortened `xmodem_negotiation_timeout` was read by
        // `test_transfer_timeout_is_reasonable` and failed it.  No swap is
        // needed anyway: the block timeout governs a *silent* peer, and this
        // peer is never silent, so the bounded sender burns its whole retry
        // budget without waiting once.
        let (sender_half, receiver_half) = tokio::io::duplex(1 << 20);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let original: Vec<u8> = vec![0x41; 64];
        let send_task = tokio::spawn(async move {
            xmodem_send(
                &mut send_read, &mut send_write, &original,
                false, false, false, false, None,
            ).await
        });

        let flood = tokio::spawn(async move {
            // Open in CRC mode, then wait for block 1 so the drain that
            // follows negotiation is finished before the flood begins.
            raw_write_byte(&mut recv_write, CRC_REQUEST, false).await.unwrap();
            let mut pkt = vec![0u8; 3 + XMODEM_BLOCK_SIZE + 2];
            if recv_read.read_exact(&mut pkt).await.is_err() {
                return;
            }
            // Never ACK.  Answer with start requests, and stop at the
            // deadline so an unbounded sender fails the test rather than
            // hanging the suite.
            let deadline = tokio::time::Instant::now()
                + std::time::Duration::from_secs(FLOOD_SECS);
            let mut sink = [0u8; 4096];
            while tokio::time::Instant::now() < deadline {
                if raw_write_byte(&mut recv_write, CRC_REQUEST, false).await.is_err() {
                    break;
                }
                // Keep the sender's resends drained so it is never blocked on
                // a full pipe -- that would be a different stall.
                let _ = tokio::time::timeout(
                    std::time::Duration::from_millis(1),
                    recv_read.read(&mut sink),
                ).await;
            }
        });

        let started = std::time::Instant::now();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(FLOOD_SECS + 20),
            send_task,
        )
        .await
        .expect("sender must not absorb start requests for ever")
        .unwrap();
        let elapsed = started.elapsed();
        flood.abort();

        assert!(
            result.is_err(),
            "a receiver that only sends 'C' must exhaust the retry budget"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(FLOOD_SECS / 2),
            "the sender must give up on its own budget, not wait out the peer \
             (took {elapsed:?}, peer flooded for {FLOOD_SECS}s)"
        );
    }

    /// A YMODEM receiver opens the data phase with `C`, and the sender must
    /// wait for it through anything else the receiver says first.
    ///
    /// MEASURED on the wire against NovaTerm 9.6c: it answers block 0 with
    /// **ACK ACK** and sends its `C` about three seconds later.  The sender
    /// used to do a single read, take that second ACK as the answer, and send
    /// block 1 early -- so the real `C` arrived inside block 2's response
    /// window, block 2 was NAKed nine times, and the receiver cancelled.
    /// `lrzsz`'s `rb` sends ACK then `C` promptly and in that order, which is
    /// why every existing gate passed while this was broken.
    ///
    /// The assertion is the one that matters: **no data block may be on the
    /// wire before the receiver has asked for one.**
    #[tokio::test]
    async fn test_ymodem_sender_waits_for_the_data_phase_request() {
        let (sender_half, receiver_half) = tokio::io::duplex(65536);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let original: Vec<u8> = (0..1500u32).map(|i| (i as u8) ^ 0x3C).collect();
        let orig = original.clone();
        let hdr = YmodemHeader {
            filename: "PUNTEST.SEQ".to_string(),
            size: orig.len() as u64,
            modtime: None,
            mode: None,
        };
        let send_task = tokio::spawn(async move {
            xmodem_send(
                &mut send_read, &mut send_write, &orig,
                false, false, false, true, Some(hdr),
            ).await
        });

        let recv_task = tokio::spawn(async move {
            raw_write_byte(&mut recv_write, CRC_REQUEST, false).await.unwrap();

            // Block 0.
            let mut b0 = vec![0u8; 3 + XMODEM_BLOCK_SIZE + 2];
            recv_read.read_exact(&mut b0).await.unwrap();
            assert_eq!(b0[0], SOH, "block 0 is a 128-byte block");
            assert_eq!(b0[1], 0, "block 0 carries block number 0");

            // NovaTerm's answer: ACK, then a second ACK -- and no `C` yet.
            raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
            raw_write_byte(&mut recv_write, ACK, false).await.unwrap();

            // The sender must still be waiting.  A byte here is a data block
            // sent before it was asked for, which is the defect.
            let mut peek = [0u8; 1];
            let early = tokio::time::timeout(
                std::time::Duration::from_millis(600),
                recv_read.read_exact(&mut peek),
            ).await;
            assert!(
                early.is_err(),
                "sender sent 0x{:02X} before the data-phase 'C' was requested",
                peek[0]
            );

            // Now ask for the data phase, the way NovaTerm eventually does.
            raw_write_byte(&mut recv_write, CRC_REQUEST, false).await.unwrap();

            // Data blocks: 1K where a full 1024 remains, 128 for the tail.
            let mut got: Vec<u8> = Vec::new();
            let mut nums: Vec<u8> = Vec::new();
            loop {
                let mut h = [0u8; 1];
                recv_read.read_exact(&mut h).await.unwrap();
                if h[0] == EOT {
                    raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
                    break;
                }
                let size = if h[0] == STX { XMODEM_1K_BLOCK_SIZE } else { XMODEM_BLOCK_SIZE };
                let mut rest = vec![0u8; 2 + size + 2];
                recv_read.read_exact(&mut rest).await.unwrap();
                nums.push(rest[0]);
                got.extend_from_slice(&rest[2..2 + size]);
                raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
            }
            // End-of-batch: the sender asks again, we answer with a `C` and
            // take its null block 0.
            raw_write_byte(&mut recv_write, CRC_REQUEST, false).await.unwrap();
            let mut tail = vec![0u8; 3 + XMODEM_BLOCK_SIZE + 2];
            if tokio::time::timeout(
                std::time::Duration::from_secs(5),
                recv_read.read_exact(&mut tail),
            ).await.is_ok() {
                let _ = raw_write_byte(&mut recv_write, ACK, false).await;
            }
            (got, nums)
        });

        let send_result = send_task.await.unwrap();
        let (got, nums) = recv_task.await.unwrap();
        send_result.expect("sender must complete once the data phase is requested");

        // 1500 bytes is one 1K block plus a 128-padded tail, so the count is
        // a property of the payload rather than something to hard-code: what
        // matters is that the numbering runs 1, 2, 3... with no repeat, since
        // a resend is exactly what being out of step produced.
        let expected: Vec<u8> = (1..=nums.len() as u8).collect();
        assert_eq!(nums, expected, "blocks must be sent once each, in order");
        assert!(got.len() >= original.len());
        assert_eq!(&got[..original.len()], &original[..], "payload must arrive intact");
    }

    /// **Block 0 is read in the mode negotiated so far.**  After the receiver
    /// has fallen back to NAK, lrzsz's `sb` sends block 0 with a 1-byte
    /// checksum (measured: 132 bytes, against 133 after 'C'); block 0 was
    /// always checked as CRC, so an upload whose sender started ~28 s late
    /// never got past it.  Under NAK a CRC block 0 is still accepted -- a
    /// sender that began on our earlier 'C' -- and a bad lone trailer is
    /// refused after the short grace, not the 60 s body timeout.
    #[tokio::test]
    async fn test_block_zero_follows_the_negotiated_trailer() {
        let mut payload = [0u8; XMODEM_BLOCK_SIZE];
        payload[..9].copy_from_slice(b"late.bin\0");
        payload[9..13].copy_from_slice(b"1775");
        let sum = payload.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        let crc = crc16_xmodem(&payload);
        async fn read(bytes: Vec<u8>, mode: TransferMode) -> bool {
            let (mut tx, mut rx) = tokio::io::duplex(4096);
            tx.write_all(&bytes).await.unwrap();
            let mut state = ReadState::default();
            read_ymodem_block_zero_body(&mut rx, XMODEM_BLOCK_SIZE, mode, false, false, &mut state)
                .await
                .unwrap()
                .0
        }
        let with = |t: &[u8]| [&payload[..], t].concat();
        assert!(read(with(&[sum]), TransferMode::Checksum).await, "sb after NAK: a checksum block 0");
        // **A CRC block 0 whose high byte equals the checksum** is read as CRC,
        // both bytes -- a lone checksum match left the low byte in the stream.
        let mut clash = payload;
        let mut found = false;
        for n in 0..=u16::MAX {
            clash[20..22].copy_from_slice(&n.to_be_bytes());
            let s = clash.iter().fold(0u8, |a, &b| a.wrapping_add(b));
            if (crc16_xmodem(&clash) >> 8) as u8 == s {
                found = true;
                break;
            }
        }
        assert!(found, "no colliding payload found");
        let ccrc = crc16_xmodem(&clash).to_be_bytes();
        let (mut tx, mut rx) = tokio::io::duplex(4096);
        tx.write_all(&[&clash[..], &ccrc[..], &[EOT]].concat()).await.unwrap();
        let mut state = ReadState::default();
        assert!(read_ymodem_block_zero_body(&mut rx, XMODEM_BLOCK_SIZE, TransferMode::Checksum, false, false, &mut state)
            .await.unwrap().0);
        assert_eq!(state.pushback, None, "the CRC's low byte was left behind");
        assert_eq!(nvt_read_byte(&mut rx, false, &mut state).await.unwrap(), EOT, "the next byte is the next frame's");
        // A checksum block 0 with the next frame's first byte already behind it
        // keeps that byte for the next read.
        let (mut tx, mut rx) = tokio::io::duplex(4096);
        let next = if (((sum as u16) << 8) | SOH as u16) == crc { STX } else { SOH };
        tx.write_all(&with(&[sum, next])).await.unwrap();
        let mut state = ReadState::default();
        assert!(read_ymodem_block_zero_body(&mut rx, XMODEM_BLOCK_SIZE, TransferMode::Checksum, false, false, &mut state)
            .await.unwrap().0);
        assert_eq!(state.pushback, Some(next), "the next frame's byte was swallowed");
        assert!(read(with(&crc.to_be_bytes()), TransferMode::Checksum).await, "a CRC block 0 under NAK");
        assert!(read(with(&crc.to_be_bytes()), TransferMode::Crc16).await, "a CRC block 0 under 'C'");
        let started = std::time::Instant::now();
        assert!(!read(with(&[sum.wrapping_add(1)]), TransferMode::Checksum).await, "a bad checksum");
        assert!(started.elapsed() < std::time::Duration::from_secs(AUTO_DETECT_TRAILER_TIMEOUT_SECS + 2));
        // And the negotiation hands it the negotiated mode, not a pinned CRC --
        // the caller is where the bug lived, and the reads above cannot see it.
        let src = include_str!("xmodem.rs").replace('\r', "");
        // The argument line itself, not "up to the first `),`": a comment
        // inside the call can hold one.
        let call = &src[src.find("read_ymodem_block_zero_body(\n").expect("the call")..];
        let args = call
            .lines()
            .find(|l| l.trim_start().starts_with("reader, "))
            .expect("the argument line");
        assert!(args.contains("block_size, mode,"), "block 0 is not read in the negotiated mode: {args}");
    }

    /// Receiver must recover from a CRC-bad YMODEM block 0 by NAKing
    /// and successfully reading the sender's retransmit, rather than
    /// falling out of negotiation and NAK-looping the retransmit as a
    /// block-number mismatch.  Regression test for the pre-fix bug
    /// where a single corrupted byte in block 0 hung the session.
    #[tokio::test]
    async fn test_ymodem_receive_block_zero_crc_error_recovery() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let payload_data: Vec<u8> = b"ymodem-block0-retry".to_vec();
        let payload_clone = payload_data.clone();

        let send_task = tokio::spawn(async move {
            // Wait for the receiver's initial 'C'.
            let req = raw_read_byte(&mut send_read, false).await.unwrap();
            assert_eq!(req, CRC_REQUEST);

            // Build block 0 carrying filename + size metadata.
            let mut block0 = [0u8; XMODEM_BLOCK_SIZE];
            let fname = b"retry.bin";
            block0[..fname.len()].copy_from_slice(fname);
            // block0[fname.len()] = 0  (already zero)
            let meta = format!("{} 0 0 0", payload_clone.len());
            let meta_start = fname.len() + 1;
            block0[meta_start..meta_start + meta.len()]
                .copy_from_slice(meta.as_bytes());

            // First transmit: deliberately corrupt one byte of the
            // payload BEFORE computing CRC, so the on-the-wire CRC
            // matches the corrupted data — but we then send the
            // *original* (uncorrupted) bytes with that CRC.  Result:
            // CRC mismatch on receive.
            let bad_crc = crc16_xmodem(&{
                let mut c = block0;
                c[10] ^= 0xFF;
                c
            });
            let mut packet = Vec::with_capacity(3 + XMODEM_BLOCK_SIZE + 2);
            packet.push(SOH);
            packet.push(0);
            packet.push(0xFF);
            packet.extend_from_slice(&block0);
            packet.push((bad_crc >> 8) as u8);
            packet.push((bad_crc & 0xFF) as u8);
            send_write.write_all(&packet).await.unwrap();

            // Receiver should NAK the bad block 0.  After NAK the
            // negotiation loop bumps its attempt counter and re-sends
            // a CRC request at the top of the next iteration; both
            // bytes are acceptable in any order from a sender's POV
            // (real senders just keep retransmitting block 0 until
            // ACKed).  Drain whichever bytes the receiver emits up to
            // the next read of our retransmit.
            let mut saw_nak = false;
            loop {
                let b = raw_read_byte(&mut send_read, false).await.unwrap();
                if b == NAK {
                    saw_nak = true;
                } else if b == CRC_REQUEST {
                    // Redundant 'C' after NAK is benign — keep waiting
                    // for the receiver to settle.
                    break;
                } else {
                    panic!("unexpected receiver byte after bad block 0: 0x{:02X}", b);
                }
            }
            assert!(saw_nak, "receiver must NAK CRC-bad block 0");

            // Retransmit block 0 with the correct CRC.
            let good_crc = crc16_xmodem(&block0);
            let mut packet = Vec::with_capacity(3 + XMODEM_BLOCK_SIZE + 2);
            packet.push(SOH);
            packet.push(0);
            packet.push(0xFF);
            packet.extend_from_slice(&block0);
            packet.push((good_crc >> 8) as u8);
            packet.push((good_crc & 0xFF) as u8);
            send_write.write_all(&packet).await.unwrap();

            // Receiver: ACK + 'C' to start data phase.
            let ack = raw_read_byte(&mut send_read, false).await.unwrap();
            assert_eq!(ack, ACK, "receiver must ACK retransmitted block 0");
            let c = raw_read_byte(&mut send_read, false).await.unwrap();
            assert_eq!(c, CRC_REQUEST, "receiver must request data phase");

            // Send block 1 carrying the payload (NUL-padded to 128).
            let mut data_block = [0u8; XMODEM_BLOCK_SIZE];
            data_block[..payload_clone.len()].copy_from_slice(&payload_clone);
            let crc = crc16_xmodem(&data_block);
            let mut packet = Vec::with_capacity(3 + XMODEM_BLOCK_SIZE + 2);
            packet.push(SOH);
            packet.push(1);
            packet.push(!1u8);
            packet.extend_from_slice(&data_block);
            packet.push((crc >> 8) as u8);
            packet.push((crc & 0xFF) as u8);
            send_write.write_all(&packet).await.unwrap();
            let ack = raw_read_byte(&mut send_read, false).await.unwrap();
            assert_eq!(ack, ACK);

            // EOT, end-of-batch handshake (final 'C' + null block 0).
            raw_write_byte(&mut send_write, EOT, false).await.unwrap();
            let _ack = raw_read_byte(&mut send_read, false).await.unwrap();
            let _c = raw_read_byte(&mut send_read, false).await.unwrap();
            let null0 = [0u8; XMODEM_BLOCK_SIZE];
            let crc = crc16_xmodem(&null0);
            let mut packet = Vec::with_capacity(3 + XMODEM_BLOCK_SIZE + 2);
            packet.push(SOH);
            packet.push(0);
            packet.push(0xFF);
            packet.extend_from_slice(&null0);
            packet.push((crc >> 8) as u8);
            packet.push((crc & 0xFF) as u8);
            send_write.write_all(&packet).await.unwrap();
            let _ack = raw_read_byte(&mut send_read, false).await.unwrap();
        });

        let (received, meta) = xmodem_receive(
            &mut recv_read,
            &mut recv_write,
            false,
            false,
            false,
        )
        .await
        .expect("receive must complete after CRC-error recovery");

        send_task.await.unwrap();
        let meta = meta.expect("YMODEM metadata must be parsed after retry");
        assert_eq!(meta.size, Some(payload_data.len() as u64));
        // YMODEM truncates received payload to the size declared in
        // block 0, stripping the NUL padding we sent to fill the
        // 128-byte block.
        assert_eq!(&received[..], &payload_data[..]);
    }

    /// Auto-detect, mode = Checksum but sender sent CRC-format trailer:
    /// the function should validate as CRC, lock the mode to CRC, and
    /// accept the block.  Models the negotiation timing race where our
    /// mode-flip to checksum landed mid-flight against a CRC-capable
    /// sender that already started transmitting in CRC mode.
    #[tokio::test]
    async fn test_receive_block_body_auto_detect_crc_under_checksum_mode() {
        // Build wire bytes for a CRC-format block 1 with a known
        // payload.  The block-num + complement bytes are NOT included
        // because the test calls receive_block_body which expects
        // those to have already been read by the caller.
        let payload: Vec<u8> = (0..XMODEM_BLOCK_SIZE).map(|i| (i * 7) as u8).collect();
        let crc = crc16_xmodem(&payload);
        let mut wire = payload.clone();
        wire.push((crc >> 8) as u8);
        wire.push((crc & 0xFF) as u8);

        let mut reader = std::io::Cursor::new(wire);
        let mut state = ReadState::default();
        let mut expected = 1u8;
        let mut mode = TransferMode::Checksum;

        let result = receive_block_body(
            &mut reader,
            1,    // block_num
            !1u8, // block_complement
            &mut expected,
            &mut mode,
            false, // is_tcp
            false, // verbose
            XMODEM_BLOCK_SIZE,
            &mut state,
            true, // auto_detect
        )
        .await
        .expect("auto-detect should accept CRC-format trailer");

        assert_eq!(result, payload);
        assert!(matches!(mode, TransferMode::Crc16),
            "mode must lock to CRC after auto-detect");
        assert_eq!(expected, 2);
    }

    /// Inverse: mode = CRC but sender sent a checksum-format trailer
    /// (vintage Christensen 1977 / CP/M MODEM7 / C64 BBS uploader that
    /// ignored our 'C' and started in checksum mode).  Auto-detect
    /// should fall back to checksum and pushback the would-be CRC-low
    /// byte for the next read.
    #[tokio::test]
    async fn test_receive_block_body_auto_detect_checksum_under_crc_mode() {
        let payload: Vec<u8> = (0..XMODEM_BLOCK_SIZE)
            .map(|i| ((i * 11) ^ 0x5A) as u8)
            .collect();
        let checksum = payload.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        // After payload + 1-byte checksum, the wire would carry the
        // next block's SOH (0x01) — simulate it so we can verify the
        // pushback restores it for the next read.
        let next_block_soh = SOH;
        let mut wire = payload.clone();
        wire.push(checksum);
        wire.push(next_block_soh);

        let mut reader = std::io::Cursor::new(wire);
        let mut state = ReadState::default();
        let mut expected = 1u8;
        let mut mode = TransferMode::Crc16;

        let result = receive_block_body(
            &mut reader,
            1,
            !1u8,
            &mut expected,
            &mut mode,
            false,
            false,
            XMODEM_BLOCK_SIZE,
            &mut state,
            true,
        )
        .await
        .expect("auto-detect should accept checksum-format trailer");

        assert_eq!(result, payload);
        assert!(matches!(mode, TransferMode::Checksum),
            "mode must lock to checksum after auto-detect");
        assert_eq!(state.pushback, Some(next_block_soh),
            "the byte read past the 1-byte checksum trailer must be pushed back");
        assert_eq!(expected, 2);
    }

    /// X1: mode = CRC (auto-detect) but the sender is a *strict lock-step*
    /// checksum-only peer — it sends the 128-byte block plus ONE checksum
    /// trailer byte and then waits for our ACK/NAK.  Unlike the streaming
    /// case above there is no next-block byte behind the checksum, so the
    /// CRC low-byte read must not block: after a short grace window the
    /// receiver falls back to 1-byte-checksum validation, accepts the block,
    /// and locks to checksum with nothing pushed back — instead of stalling
    /// for the full 60 s block-body timeout.
    ///
    /// The sender's silence is modeled with a duplex whose write half stays
    /// open so the missing low byte *pends* (exactly as against a waiting
    /// lock-step peer); a `Cursor` would hit EOF and never exercise the
    /// timeout path.  The paused clock makes the grace window elapse at once.
    #[tokio::test(start_paused = true)]
    async fn test_receive_block_body_auto_detect_lockstep_checksum_only() {
        let payload: Vec<u8> = (0..XMODEM_BLOCK_SIZE).map(|i| (i * 13) as u8).collect();
        let checksum = payload.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));

        let (mut reader, mut writer) = tokio::io::duplex(1024);
        // Data block + exactly ONE trailer byte (the checksum), then silence.
        writer.write_all(&payload).await.unwrap();
        writer.write_all(&[checksum]).await.unwrap();
        // `writer` is intentionally kept alive below so the absent CRC low
        // byte pends (a lock-step sender awaiting our ACK) rather than EOFing.

        let mut state = ReadState::default();
        let mut expected = 1u8;
        let mut mode = TransferMode::Crc16;

        let result = receive_block_body(
            &mut reader,
            1,
            !1u8,
            &mut expected,
            &mut mode,
            false, // is_tcp
            false, // verbose
            XMODEM_BLOCK_SIZE,
            &mut state,
            true, // auto_detect
        )
        .await
        .expect("lock-step checksum block must validate via the timeout fallback");

        assert_eq!(result, payload, "payload recovered from the checksum-only block");
        assert!(matches!(mode, TransferMode::Checksum),
            "session must lock to checksum after the lone-trailer fallback");
        assert!(state.pushback.is_none(),
            "no second trailer byte, so nothing may be pushed back");
        assert_eq!(expected, 2, "expected block advanced after acceptance");

        drop(writer); // release the deliberately kept-alive write half
    }

    /// X1 symmetry: the CHECKSUM-mode auto-detect branch must also gate its
    /// CRC-probe read behind the grace window.  Receiver in Checksum mode,
    /// first block's checksum MISMATCHES, and the sender is lock-step (sent
    /// one trailer byte, now waiting for ACK/NAK).  The extra CRC-probe read
    /// must time out and the block be rejected (→ NAK) instead of stalling
    /// for the full 60 s block-body timeout.  Without the fix the unbounded
    /// read has no timer and this test would hang under the paused clock.
    #[tokio::test(start_paused = true)]
    async fn test_receive_block_body_checksum_mode_lockstep_bad_block_no_stall() {
        let payload: Vec<u8> = (0..XMODEM_BLOCK_SIZE).map(|i| (i * 7) as u8).collect();
        let good_sum = payload.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        let bad_sum = good_sum ^ 0xFF; // guaranteed mismatch

        let (mut reader, mut writer) = tokio::io::duplex(1024);
        writer.write_all(&payload).await.unwrap();
        writer.write_all(&[bad_sum]).await.unwrap();
        // writer kept alive: the (absent) CRC-probe second byte pends.

        let mut state = ReadState::default();
        let mut expected = 1u8;
        let mut mode = TransferMode::Checksum;

        let err = receive_block_body(
            &mut reader,
            1,
            !1u8,
            &mut expected,
            &mut mode,
            false, // is_tcp
            false, // verbose
            XMODEM_BLOCK_SIZE,
            &mut state,
            true, // auto_detect
        )
        .await
        .expect_err("a mismatching lock-step checksum block must be rejected, not stall");
        assert!(err.contains("Checksum/CRC"), "expected checksum/CRC rejection, got: {err}");
        assert!(matches!(mode, TransferMode::Checksum), "mode must not flip on rejection");
        assert!(state.pushback.is_none(), "no byte may be pushed back on rejection");
        assert_eq!(expected, 1, "expected block must not advance on rejection");

        drop(writer);
    }

    /// Auto-detect must NOT commit its mode flip / pushback if the
    /// block ultimately fails the complement / duplicate / wrong-block
    /// checks.  Models the case where a corrupt block happens to have
    /// a trailer byte that coincidentally validates under the alternate
    /// mode — the receiver must NAK and stay in its original mode
    /// rather than wedging the session with a stale pushback.
    #[tokio::test]
    async fn test_receive_block_body_auto_detect_rolls_back_on_complement_mismatch() {
        let payload: Vec<u8> = (0..XMODEM_BLOCK_SIZE).map(|i| (i * 7) as u8).collect();
        let crc = crc16_xmodem(&payload);
        // CRC-format trailer is correct, but we'll feed a BAD complement.
        let mut wire = payload.clone();
        wire.push((crc >> 8) as u8);
        wire.push((crc & 0xFF) as u8);

        let mut reader = std::io::Cursor::new(wire);
        let mut state = ReadState::default();
        let mut expected = 1u8;
        let mut mode = TransferMode::Checksum;

        let err = receive_block_body(
            &mut reader,
            1,
            0xAB, // INTENTIONALLY wrong complement (correct = !1 = 0xFE)
            &mut expected,
            &mut mode,
            false,
            false,
            XMODEM_BLOCK_SIZE,
            &mut state,
            true, // auto_detect
        )
        .await
        .expect_err("complement-mismatch must reject the block");

        assert!(err.contains("complement"));
        assert!(matches!(mode, TransferMode::Checksum),
            "mode must NOT flip when the block ultimately fails validation");
        assert_eq!(state.pushback, None,
            "pushback must NOT be committed when the block ultimately fails validation");
    }

    /// Auto-detect off (subsequent blocks): a CRC-mode validation
    /// failure must NOT silently fall back to checksum.  Locks down
    /// the post-first-block mode-stability invariant.
    #[tokio::test]
    async fn test_receive_block_body_no_auto_detect_after_first_block() {
        let payload: Vec<u8> = (0..XMODEM_BLOCK_SIZE).map(|i| (i * 13) as u8).collect();
        let checksum = payload.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        // CRC mode expecting 2 bytes, but the sender sent only 1
        // (checksum-format).  With auto_detect=false, the receiver
        // reads 2 bytes (the checksum + the next block's SOH) and
        // validates them as CRC — which fails.  No fallback.
        let mut wire = payload.clone();
        wire.push(checksum);
        wire.push(SOH);

        let mut reader = std::io::Cursor::new(wire);
        let mut state = ReadState::default();
        let mut expected = 1u8;
        let mut mode = TransferMode::Crc16;

        let err = receive_block_body(
            &mut reader,
            1,
            !1u8,
            &mut expected,
            &mut mode,
            false,
            false,
            XMODEM_BLOCK_SIZE,
            &mut state,
            false, // auto_detect off
        )
        .await
        .expect_err("non-first-block must reject mode mismatch");

        assert!(err.contains("Checksum/CRC error"));
        assert!(matches!(mode, TransferMode::Crc16),
            "mode must NOT flip after first block");
    }

    /// Test 3: duplicate block from an unusual sender (phantom NAK
    /// caused retransmission) must be detected and silently ACKed by
    /// the real receiver, with no duplication in the output.
    #[tokio::test]
    async fn test_xmodem_receive_duplicate_block() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        // Build a 128-byte payload for block 1.
        let block1_data: Vec<u8> = (0..128u8).map(|i| i.wrapping_mul(5)).collect();
        let block1_data_clone = block1_data.clone();

        // Fake sender that transmits block 1 twice (same payload).
        let send_task = tokio::spawn(async move {
            // Wait for 'C' from receiver.
            let req = raw_read_byte(&mut send_read, false).await.unwrap();
            assert_eq!(req, CRC_REQUEST);

            // Helper that builds an SOH+CRC packet for an arbitrary
            // block_num and payload.
            let build = |n: u8, data: &[u8]| -> Vec<u8> {
                let mut p = Vec::with_capacity(3 + 128 + 2);
                p.push(SOH);
                p.push(n);
                p.push(!n);
                p.extend_from_slice(data);
                let crc = crc16_xmodem(data);
                p.push((crc >> 8) as u8);
                p.push((crc & 0xFF) as u8);
                p
            };

            // Send block 1. Wait for ACK.
            send_write.write_all(&build(1, &block1_data_clone)).await.unwrap();
            let a1 = raw_read_byte(&mut send_read, false).await.unwrap();
            assert_eq!(a1, ACK);

            // Send block 1 AGAIN (simulating retransmission after a
            // lost ACK).  Real receiver should recognize as duplicate.
            send_write.write_all(&build(1, &block1_data_clone)).await.unwrap();
            let a_dup = raw_read_byte(&mut send_read, false).await.unwrap();
            assert_eq!(a_dup, ACK, "receiver must ACK duplicate without error");

            // Proceed to EOT (NAK-first verification handshake).
            finish_plain_eot(&mut send_read, &mut send_write).await;
        });

        let (received, _) = xmodem_receive(
            &mut recv_read, &mut recv_write, false, false, false,
        ).await.unwrap();

        send_task.await.unwrap();
        // Data should appear exactly once, not doubled.
        assert_eq!(received, block1_data);
    }

    /// Test 4a: receiver returns "cancelled by sender" when the sender
    /// emits CAN×2 (consecutive) mid-transfer.  Forsberg's protocol
    /// notes recommend two consecutive CANs for abort so a stray 0x18
    /// from line noise doesn't false-abort a transfer.
    #[tokio::test]
    async fn test_xmodem_receive_aborts_on_sender_can() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let send_task = tokio::spawn(async move {
            // Wait for 'C'.
            let _ = raw_read_byte(&mut send_read, false).await.unwrap();
            // Send CAN×2 (consecutive) — the spec-conformant abort.
            raw_write_byte(&mut send_write, CAN, false).await.unwrap();
            raw_write_byte(&mut send_write, CAN, false).await.unwrap();
            // Drain whatever the receiver writes after the first CAN
            // (e.g. another 'C' from the negotiation loop) until the
            // task is aborted by the test driver.
            loop {
                let _ = raw_read_byte(&mut send_read, false).await;
            }
        });

        let result = xmodem_receive(
            &mut recv_read, &mut recv_write, false, false, false,
        ).await;

        // Receiver returned — abort the drain loop.  Splitting a
        // DuplexStream into Read/Write halves means dropping just
        // `recv_write` doesn't close the stream (recv_read still
        // holds it), so the cleanest way to terminate the spawn is
        // an explicit abort.
        send_task.abort();
        let _ = send_task.await;
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.contains("cancelled by sender"),
            "expected cancel-by-sender error, got: {}", err,
        );
    }

    /// Test 4b: sender returns "cancelled by receiver" when the
    /// receiver sends CAN×2 in response to a data block.
    #[tokio::test]
    async fn test_xmodem_send_aborts_on_receiver_can_mid_transfer() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let data = b"payload".to_vec();
        let send_task = tokio::spawn(async move {
            xmodem_send(
                &mut send_read, &mut send_write, &data,
                false, false, false, false, None,
            ).await
        });

        let recv_task = tokio::spawn(async move {
            raw_write_byte(&mut recv_write, CRC_REQUEST, false).await.unwrap();
            // Read block 1 and respond with CAN×2.
            let _ = read_soh_crc_block(&mut recv_read).await;
            raw_write_byte(&mut recv_write, CAN, false).await.unwrap();
            raw_write_byte(&mut recv_write, CAN, false).await.unwrap();
        });

        let result = send_task.await.unwrap();
        recv_task.await.unwrap();
        assert!(result.is_err());
        assert!(
            result.unwrap_err().contains("cancelled by receiver"),
            "expected cancel-by-receiver error",
        );
    }

    /// Test 4c: sender returns cancel error when the receiver sends
    /// CAN×2 during negotiation (before any block has been transmitted).
    #[tokio::test]
    async fn test_xmodem_send_aborts_on_receiver_can_during_negotiation() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (_recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let data = b"never-sent".to_vec();
        let send_task = tokio::spawn(async move {
            xmodem_send(
                &mut send_read, &mut send_write, &data,
                false, false, false, false, None,
            ).await
        });

        // Send CAN×2 in place of 'C' or NAK.
        raw_write_byte(&mut recv_write, CAN, false).await.unwrap();
        raw_write_byte(&mut recv_write, CAN, false).await.unwrap();

        let result = send_task.await.unwrap();
        assert!(result.is_err());
        assert!(
            result.unwrap_err().contains("cancelled by receiver"),
            "expected cancel-by-receiver during negotiation",
        );
    }

    /// Test 5: `xmodem_send` times out and returns an error when the
    /// receiver never transmits 'C' or NAK.  Uses tokio's paused-time
    /// mode so the test doesn't actually wait the full negotiation
    /// window.
    #[tokio::test(start_paused = true)]
    async fn test_xmodem_send_negotiation_timeout() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        // Keep the receiver half alive so reads from sender block
        // (rather than EOF-ing) — we want the timeout path to fire.
        let _keep_alive = receiver_half;

        let data = b"data".to_vec();
        let send_task = tokio::spawn(async move {
            xmodem_send(
                &mut send_read, &mut send_write, &data,
                false, false, false, false, None,
            ).await
        });

        // Advance virtual time past any reasonable negotiation window.
        tokio::time::advance(std::time::Duration::from_secs(600)).await;

        let result = send_task.await.unwrap();
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.to_lowercase().contains("timeout")
                || err.to_lowercase().contains("negotiation"),
            "expected negotiation-timeout error, got: {}", err,
        );
    }

    /// Test 6: receiver NAKs when the sender transmits a block with
    /// the wrong block number (out of sequence).
    ///
    /// Paused clock: the single CAN below is deliberately not an abort (CAN×2
    /// is required — see is_can_abort), so the receiver correctly sits out its
    /// retry/timeout budget before erroring.  start_paused spends that budget
    /// in virtual time instead of ~220s of wall clock.
    #[tokio::test(start_paused = true)]
    async fn test_xmodem_receive_nak_on_out_of_sequence_block() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        // Real receiver.
        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false)
                .await
        });

        // Wait for 'C' from receiver.
        let req = raw_read_byte(&mut send_read, false).await.unwrap();
        assert_eq!(req, CRC_REQUEST);

        // Fake sender: transmit block 5 instead of block 1.
        let bogus_data = vec![0xAAu8; XMODEM_BLOCK_SIZE];
        let crc = crc16_xmodem(&bogus_data);
        let mut pkt = Vec::new();
        pkt.push(SOH);
        pkt.push(5);
        pkt.push(!5);
        pkt.extend_from_slice(&bogus_data);
        pkt.push((crc >> 8) as u8);
        pkt.push((crc & 0xFF) as u8);
        send_write.write_all(&pkt).await.unwrap();

        // Receiver should respond with NAK (expected 1, got 5).
        let response = raw_read_byte(&mut send_read, false).await.unwrap();
        assert_eq!(
            response, NAK,
            "receiver must NAK an out-of-sequence block",
        );

        // Send CAN to terminate cleanly.
        raw_write_byte(&mut send_write, CAN, false).await.unwrap();
        let result = recv_task.await.unwrap();
        assert!(result.is_err());
    }

    /// Build a 128-byte SOH+CRC data block with the given block number and a
    /// constant fill byte.  Shared by the spec-recovery tests below.
    fn make_crc_data_block(block_num: u8, fill: u8) -> Vec<u8> {
        let data = vec![fill; XMODEM_BLOCK_SIZE];
        let crc = crc16_xmodem(&data);
        let mut pkt = vec![SOH, block_num, !block_num];
        pkt.extend_from_slice(&data);
        pkt.push((crc >> 8) as u8);
        pkt.push((crc & 0xFF) as u8);
        pkt
    }

    /// Spec D1: in the data phase, a missing/late block must be recovered by
    /// NAKing to re-prompt the sender (Forsberg/Christensen receiver retry
    /// loop), NOT by an immediate abort.  Uses tokio's paused clock so the
    /// inter-block timeout elapses instantly.
    #[tokio::test(start_paused = true)]
    async fn test_xmodem_receive_naks_and_recovers_on_interblock_timeout() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false).await
        });

        // Negotiation + block 1 (accepted).
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), CRC_REQUEST);
        send_write.write_all(&make_crc_data_block(1, 0x41)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);

        // Block 2 is "lost" — send nothing.  Let the receiver settle onto its
        // inter-block timeout, advance virtual time past it, and confirm it
        // NAKs (re-prompts) instead of aborting.  Reading the NAK also parks
        // this task, so the paused clock auto-advances as a backstop.
        tokio::task::yield_now().await;
        tokio::time::advance(std::time::Duration::from_secs(25)).await;
        assert_eq!(
            raw_read_byte(&mut send_read, false).await.unwrap(),
            NAK,
            "D1: receiver must NAK on an inter-block timeout, not abort",
        );

        // Deliver block 2 — the transfer recovers and completes.
        send_write.write_all(&make_crc_data_block(2, 0x42)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);
        finish_plain_eot(&mut send_read, &mut send_write).await;

        let (data, _) = recv_task.await.unwrap().unwrap();
        let mut expected = vec![0x41u8; XMODEM_BLOCK_SIZE];
        expected.extend_from_slice(&[0x42u8; XMODEM_BLOCK_SIZE]);
        assert_eq!(data, expected, "data recovers after the D1 timeout NAK");
    }

    /// Forsberg EOT verification (the serial-noise guard): a spurious EOT in
    /// the inter-block gap — e.g. a stray 0x04 from UART line noise — must be
    /// NAKed, NOT accepted as end-of-file.  The transfer then recovers and the
    /// file is NOT truncated.  This is the behavior that lets plain XMODEM
    /// claim full Forsberg receiver compliance; YMODEM keeps immediate-ACK
    /// (its size field + end-of-batch handshake already detect a short file).
    #[tokio::test]
    async fn test_xmodem_receive_naks_spurious_eot_then_recovers() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false).await
        });

        // Negotiation + block 1 (accepted).
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), CRC_REQUEST);
        send_write.write_all(&make_crc_data_block(1, 0x41)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);

        // Spurious EOT (line noise) — the receiver must NAK to verify, not
        // accept it as end-of-file (which would truncate to just block 1).
        raw_write_byte(&mut send_write, EOT, false).await.unwrap();
        assert_eq!(
            raw_read_byte(&mut send_read, false).await.unwrap(),
            NAK,
            "a spurious EOT must be NAKed, not accepted as end-of-file",
        );

        // The sender resends the in-flight block (block 2) after the NAK; as a
        // fresh expected block it's accepted and the EOT guard re-arms.
        send_write.write_all(&make_crc_data_block(2, 0x42)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);

        // Genuine end-of-transfer: the real EOT is NAK-verified afresh.
        finish_plain_eot(&mut send_read, &mut send_write).await;

        let (data, _) = recv_task.await.unwrap().unwrap();
        let mut expected = vec![0x41u8; XMODEM_BLOCK_SIZE];
        expected.extend_from_slice(&[0x42u8; XMODEM_BLOCK_SIZE]);
        assert_eq!(
            data, expected,
            "both blocks must survive — a spurious EOT must not truncate the file",
        );
    }

    /// **Stray bytes are purged and answered once, and they re-arm the EOT
    /// check.**  Garbage carrying two `04`s used to draw a NAK per byte and
    /// pass as "EOT, then the confirming EOT", saving block 1 alone as the
    /// whole file.
    #[tokio::test(start_paused = true)]
    async fn test_stray_bytes_are_purged_and_cannot_confirm_an_eot() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);
        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false).await
        });
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), CRC_REQUEST);
        send_write.write_all(&make_crc_data_block(1, 0x41)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);

        send_write.write_all(&[0x55, EOT, 0x66, EOT, 0x77]).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), NAK, "one NAK, after the purge");
        // Nothing more: the other four bytes drew no answer of their own.
        let more = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            raw_read_byte(&mut send_read, false),
        )
        .await;
        assert!(more.is_err(), "a second answer to the same garbage: {more:?}");

        send_write.write_all(&make_crc_data_block(2, 0x42)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);
        finish_plain_eot(&mut send_read, &mut send_write).await;
        let (data, _) = recv_task.await.unwrap().unwrap();
        assert_eq!(data.len(), 2 * XMODEM_BLOCK_SIZE, "both blocks, not a truncated file");
    }

    /// A sender that aborts while the receiver is purging is heard: CAN CAN
    /// inside the purge ends the transfer as cancelled, at once.
    #[tokio::test(start_paused = true)]
    async fn test_a_cancel_during_the_purge_is_heard() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);
        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false).await
        });
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), CRC_REQUEST);
        send_write.write_all(&make_crc_data_block(1, 0x41)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);
        // A stray byte, then a cancel as senders send one: a run of CANs (eight
        // is Forsberg's recommendation; lrzsz sends ten).  A two-CAN cancel
        // during a purge is left to the timeouts, because a bad block's own
        // CRC can be `18 18` -- see `test_a_bad_block_ending_in_18_18_...`.
        let mut abort = vec![0x55];
        abort.extend([CAN; 8]);
        send_write.write_all(&abort).await.unwrap();
        let err = recv_task.await.unwrap().expect_err("the abort must be heard");
        assert!(err.contains("cancelled"), "{err}");
    }

    /// lrzsz cancels with ten CANs and then ten backspaces -- measured in the
    /// `sz` binary -- so the line does not go quiet on a CAN.  Heard anyway.
    #[tokio::test(start_paused = true)]
    async fn test_lrzsz_cancel_during_the_purge_is_heard() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);
        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false).await
        });
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), CRC_REQUEST);
        send_write.write_all(&make_crc_data_block(1, 0x41)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);
        let mut canit = vec![0x55];
        canit.extend([CAN; 10]);
        canit.extend([0x08; 10]);
        send_write.write_all(&canit).await.unwrap();
        let err = recv_task.await.unwrap().expect_err("lrzsz's cancel must be heard");
        assert!(err.contains("cancelled"), "{err}");
    }

    /// A long run of `18` inside purged payload -- a font's `|` glyph is eight
    /// of them -- is still data.  XMODEM does not escape CAN, so only a run
    /// the line goes quiet after can be a cancel.
    #[tokio::test(start_paused = true)]
    async fn test_a_long_can_run_inside_payload_is_not_an_abort() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);
        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false).await
        });
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), CRC_REQUEST);
        send_write.write_all(&make_crc_data_block(1, 0x41)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);
        let mut burst = vec![0x55];
        burst.extend([CAN; 8]);
        burst.extend([0x42, 0x24, 0x7E]);
        send_write.write_all(&burst).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), NAK);
        send_write.write_all(&make_crc_data_block(2, 0x42)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);
        finish_plain_eot(&mut send_read, &mut send_write).await;
        let (data, _) = recv_task.await.unwrap().unwrap();
        assert_eq!(data.len(), 2 * XMODEM_BLOCK_SIZE);
    }

    /// A two- or three-CAN cancel during a purge -- this gateway's own cancel
    /// is three -- ends the transfer at the next silence, as cancelled, not
    /// after every retry has timed out.
    #[tokio::test(start_paused = true)]
    async fn test_a_short_cancel_during_the_purge_ends_at_the_next_silence() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);
        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false).await
        });
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), CRC_REQUEST);
        send_write.write_all(&make_crc_data_block(1, 0x41)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);
        let start = tokio::time::Instant::now();
        send_write.write_all(&[0x55, CAN, CAN, CAN]).await.unwrap();
        let err = recv_task.await.unwrap().expect_err("cancelled");
        assert!(err.contains("cancelled"), "{err}");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(60),
            "ended after one wait, not every retry: {:?}",
            start.elapsed()
        );
    }

    /// A bad block whose CRC happens to be `18 18`, after which the sender
    /// goes quiet to wait, is not a cancel: the transfer recovers with a NAK.
    #[tokio::test(start_paused = true)]
    async fn test_a_bad_block_ending_in_18_18_is_not_a_cancel() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);
        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false).await
        });
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), CRC_REQUEST);
        send_write.write_all(&make_crc_data_block(1, 0x41)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);
        send_write.write_all(&[0x55, 0x41, CAN, CAN]).await.unwrap(); // tail of a bad block
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), NAK, "a NAK, not an abort");
        send_write.write_all(&make_crc_data_block(2, 0x42)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);
        finish_plain_eot(&mut send_read, &mut send_write).await;
        let (data, _) = recv_task.await.unwrap().unwrap();
        assert_eq!(data.len(), 2 * XMODEM_BLOCK_SIZE);
    }

    /// The other side of the cancel: `18 18` *inside* purged payload is data,
    /// not an abort.  A burst holding CAN CAN mid-stream is purged, NAKed once,
    /// and the transfer recovers.
    #[tokio::test(start_paused = true)]
    async fn test_can_can_inside_purged_payload_is_not_an_abort() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);
        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false).await
        });
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), CRC_REQUEST);
        send_write.write_all(&make_crc_data_block(1, 0x41)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);
        send_write.write_all(&[0x55, CAN, CAN, 0x41, 0x42]).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), NAK);
        send_write.write_all(&make_crc_data_block(2, 0x42)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);
        finish_plain_eot(&mut send_read, &mut send_write).await;
        let (data, _) = recv_task.await.unwrap().unwrap();
        assert_eq!(data.len(), 2 * XMODEM_BLOCK_SIZE);
    }

    /// A 1K block at 300 baud arrives over ~34 s; the purge must outlast it, or
    /// it ends mid-block and the remainder draws further errors and NAKs.
    /// Simulated with one byte every 33 ms after a stray byte: one NAK, at the
    /// end, not several along the way.
    #[tokio::test(start_paused = true)]
    async fn test_the_purge_outlasts_a_slow_1k_block() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);
        let _recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false).await
        });
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), CRC_REQUEST);
        send_write.write_all(&make_crc_data_block(1, 0x41)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);
        let start = tokio::time::Instant::now();
        // The trickle runs on its own, so the first NAK is timed as it is
        // sent -- read only after the loop, an early NAK would sit in the pipe
        // and pass (it did, against the old 10 s cap).
        let _trickle = tokio::spawn(async move {
            for _ in 0..1029 {
                if send_write.write_all(&[0x55]).await.is_err() {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(33)).await;
            }
            tokio::time::sleep(std::time::Duration::from_secs(600)).await;
        });
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), NAK);
        assert!(
            start.elapsed() >= std::time::Duration::from_secs(33),
            "the NAK came {:?} in, before the slow block had finished",
            start.elapsed()
        );
    }

    /// The re-arm on its own: after a NAKed noise EOT, a stray byte says the
    /// sender is still mid-file, so the *next* EOT is verified afresh rather
    /// than taken as the confirmation of the first.
    #[tokio::test(start_paused = true)]
    async fn test_a_stray_byte_after_a_naked_eot_rearms_the_check() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);
        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false).await
        });
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), CRC_REQUEST);
        send_write.write_all(&make_crc_data_block(1, 0x41)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);
        raw_write_byte(&mut send_write, EOT, false).await.unwrap(); // noise
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), NAK);
        raw_write_byte(&mut send_write, 0x55, false).await.unwrap(); // more noise
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), NAK);
        raw_write_byte(&mut send_write, EOT, false).await.unwrap(); // still noise
        assert_eq!(
            raw_read_byte(&mut send_read, false).await.unwrap(),
            NAK,
            "taken as the confirming EOT, the file would end at block 1"
        );
        send_write.write_all(&make_crc_data_block(2, 0x42)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);
        finish_plain_eot(&mut send_read, &mut send_write).await;
        let (data, _) = recv_task.await.unwrap().unwrap();
        assert_eq!(data.len(), 2 * XMODEM_BLOCK_SIZE);
    }

    /// **A NAKed EOT answered by silence is a finished sender, not a lost
    /// block.**  Not every sender resends the EOT: NovaTerm 9.6c answers the
    /// verification NAK with nothing at all.  This end used to NAK to
    /// `max_retries`, send CAN CAN CAN and discard a file whose every block
    /// had arrived with a good CRC — measured, a 1775-byte upload lost in
    /// full while the C64 reported "bytes sent: 1775" and no error.
    ///
    /// This does not weaken the spurious-EOT guard, and the two tests are the
    /// pair that says why.  A *noise* EOT leaves the sender still waiting for
    /// an ACK it has not had, so the NAK draws a retransmitted block —
    /// `test_xmodem_receive_naks_spurious_eot_then_recovers`, directly above,
    /// which still passes.  Only a sender with nothing left to send answers
    /// with silence.
    #[tokio::test(start_paused = true)]
    async fn test_xmodem_receive_accepts_when_the_eot_nak_goes_unanswered() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false).await
        });

        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), CRC_REQUEST);
        send_write.write_all(&make_crc_data_block(1, 0x41)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);
        send_write.write_all(&make_crc_data_block(2, 0x42)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);

        // End of file.  The receiver NAKs to verify, per Forsberg…
        raw_write_byte(&mut send_write, EOT, false).await.unwrap();
        assert_eq!(
            raw_read_byte(&mut send_read, false).await.unwrap(),
            NAK,
            "the first EOT is still NAKed — the guard is unchanged",
        );

        // …and this sender says nothing further, as NovaTerm does not.
        // Advance past the block timeout: the receiver must ACK and finish.
        tokio::task::yield_now().await;
        tokio::time::advance(std::time::Duration::from_secs(25)).await;
        assert_eq!(
            raw_read_byte(&mut send_read, false).await.unwrap(),
            ACK,
            "silence after the EOT NAK must be accepted as end-of-file, not \
             NAK-looped into a cancel",
        );

        let (data, _) = recv_task.await.unwrap().expect(
            "a file whose every block arrived must not be discarded because \
             the sender did not resend its EOT",
        );
        let mut expected = vec![0x41u8; XMODEM_BLOCK_SIZE];
        expected.extend_from_slice(&[0x42u8; XMODEM_BLOCK_SIZE]);
        assert_eq!(data, expected, "both blocks must survive");
    }

    /// Two receivers facing each other must be named, not reported as a
    /// generic timeout -- and must NOT be aborted on.
    ///
    /// A start request (`C` or `NAK`) is only ever sent by a receiver, so one
    /// arriving while we send them is conclusive: both ends are waiting for a
    /// sender.  Measured on a C64 -- `U` chosen here instead of `D`, with
    /// NovaTerm told to download -- which produced twelve rounds of "ignoring
    /// unexpected byte 0x43" and then a timeout naming neither cause nor
    /// remedy.
    ///
    /// **The condition is not permanent**, which is why this is a diagnosis
    /// and not an abort: we keep re-sending for the whole negotiation window,
    /// so an operator who switches their terminal to send still completes.
    /// The second half of this test is that recovery, and it is the half that
    /// would break if a future change decided to fail fast on the mirror.
    #[tokio::test(start_paused = true)]
    async fn test_two_receivers_facing_each_other_are_named_not_just_timed_out() {
        // A peer that only ever sends start requests: we must fail, and the
        // failure must say what is wrong.
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);
        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false).await
        });
        // Mirror its own request back at it, as a receiving peer does.
        let mirror = tokio::spawn(async move {
            for _ in 0..30 {
                if raw_read_byte(&mut send_read, false).await.is_err() {
                    break;
                }
                if raw_write_byte(&mut send_write, CRC_REQUEST, false).await.is_err() {
                    break;
                }
            }
        });
        let err = match tokio::time::timeout(
            std::time::Duration::from_secs(600),
            recv_task,
        )
        .await
        {
            Ok(Ok(Err(e))) => e,
            other => panic!("expected a named failure, got {:?}", other.is_ok()),
        };
        mirror.abort();
        assert!(
            err.to_ascii_lowercase().contains("both ends"),
            "the failure must name the mirrored start requests, not just time \
             out; got {:?}",
            err
        );

        // **A SINGLE mirrored byte must not be enough.**  One is
        // indistinguishable from our own request echoed back by a half-duplex
        // wire or a bridge, and a confident "start a send on your terminal"
        // would then be advice for a fault the operator does not have.  A peer
        // that is really receiving re-prompts on its own timer and so sends
        // more than one; this pins that distinction.
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);
        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false).await
        });
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), CRC_REQUEST);
        raw_write_byte(&mut send_write, CRC_REQUEST, false).await.unwrap();
        // Then silence -- one echo and nothing more.
        drop(send_write);
        let one_echo = match tokio::time::timeout(
            std::time::Duration::from_secs(600),
            recv_task,
        )
        .await
        {
            Ok(Ok(Err(e))) => e,
            other => panic!("expected a failure, got ok={}", other.is_ok()),
        };
        assert!(
            !one_echo.to_ascii_lowercase().contains("both ends"),
            "one mirrored byte is an echo, not a diagnosis; got {:?}",
            one_echo
        );

        // And the recovery: a peer that mirrors briefly and THEN sends is
        // served normally.  Failing fast on the mirror would break this.
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);
        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false).await
        });
        // One mirrored request -- the operator's mistake -- then they notice.
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), CRC_REQUEST);
        raw_write_byte(&mut send_write, CRC_REQUEST, false).await.unwrap();
        // They switch their terminal to send, and it works.  The receiver may
        // re-prompt while our block is in flight -- it is on a retry timer and
        // the paused clock advances whenever both tasks are idle -- so read
        // past any further start requests rather than demanding the ACK be the
        // very next byte.
        send_write.write_all(&make_crc_data_block(1, 0x41)).await.unwrap();
        let mut ack = None;
        for _ in 0..8 {
            match raw_read_byte(&mut send_read, false).await.unwrap() {
                ACK => {
                    ack = Some(ACK);
                    break;
                }
                CRC_REQUEST | NAK => continue,
                other => panic!("unexpected response to block 1: 0x{:02X}", other),
            }
        }
        assert_eq!(ack, Some(ACK), "block 1 must be ACKed once the peer sends");
        finish_plain_eot(&mut send_read, &mut send_write).await;
        let (data, _) = recv_task
            .await
            .unwrap()
            .expect("a peer that corrects itself mid-window must be served");
        assert_eq!(
            data,
            vec![0x41u8; XMODEM_BLOCK_SIZE],
            "the recovery path must deliver the file"
        );
    }

    /// An EOT before any block is NAKed and believed only when repeated.
    ///
    /// One noise `0x04` during the negotiation wait used to be ACKed on sight
    /// and returned as an empty, successful file -- and with Overwrite on, the
    /// upload truncated the file it was meant to replace.  The first half is
    /// that noise followed by a real sender; the second is a real empty file,
    /// whose sender repeats the EOT and is served.
    #[tokio::test(start_paused = true)]
    async fn test_a_lone_eot_before_any_block_is_confirmed_not_taken() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);
        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false).await
        });
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), CRC_REQUEST);
        raw_write_byte(&mut send_write, EOT, false).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), NAK, "the EOT is questioned");
        send_write.write_all(&make_crc_data_block(1, 0x41)).await.unwrap();
        let mut ack = None;
        for _ in 0..8 {
            match raw_read_byte(&mut send_read, false).await.unwrap() {
                ACK => {
                    ack = Some(ACK);
                    break;
                }
                CRC_REQUEST | NAK => continue,
                other => panic!("unexpected response to block 1: 0x{:02X}", other),
            }
        }
        assert_eq!(ack, Some(ACK), "block 1 after a noise EOT is served");
        finish_plain_eot(&mut send_read, &mut send_write).await;
        let (data, _) = recv_task.await.unwrap().expect("the transfer completes");
        assert_eq!(data, vec![0x41u8; XMODEM_BLOCK_SIZE], "not an empty file");

        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);
        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false).await
        });
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), CRC_REQUEST);
        raw_write_byte(&mut send_write, EOT, false).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), NAK);
        raw_write_byte(&mut send_write, EOT, false).await.unwrap();
        // ACK next, with no start request between: the NAK was that round's
        // request, and one more non-ACK would draw a third EOT from a sender
        // that answers each with another, left behind for the menu to read.
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK, "a repeated EOT is an empty file");
        let (data, _) = recv_task.await.unwrap().expect("an empty file is a success");
        assert!(data.is_empty());
    }

    /// A spurious EOT followed by the sender's duplicate resend must NOT leave
    /// silence readable as end-of-file.
    ///
    /// This is the window that opened when "accept an unanswered EOT NAK" was
    /// first written against the same flag that suppresses a second EOT NAK.
    /// The two questions are different: `eot_naked` has to survive a duplicate
    /// (it is the anti-loop for a sender that answers NAK-of-EOT by resending
    /// its last block), while "may silence mean end-of-file?" must go false the
    /// instant any block arrives, duplicate included — a duplicate is the
    /// sender saying it is still mid-file.
    ///
    /// Sharing one flag meant: line-noise EOT, our NAK, the duplicate resend,
    /// then any pause longer than `block_timeout` — a slow disk, a
    /// flow-controlled UART — and the receiver returned the partial file as a
    /// success.  A silent truncation, which is the exact failure the Forsberg
    /// guard exists to prevent.
    #[tokio::test(start_paused = true)]
    async fn test_a_duplicate_after_a_spurious_eot_stops_silence_meaning_eof() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false).await
        });

        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), CRC_REQUEST);
        send_write.write_all(&make_crc_data_block(1, 0x41)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);
        send_write.write_all(&make_crc_data_block(2, 0x42)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);

        // Line noise puts a stray 0x04 in the inter-block gap.
        raw_write_byte(&mut send_write, EOT, false).await.unwrap();
        assert_eq!(
            raw_read_byte(&mut send_read, false).await.unwrap(),
            NAK,
            "a spurious EOT is NAKed to verify",
        );

        // The sender answers the NAK by resending its last block — a
        // duplicate.  We ACK it, and from here silence is a STALL: the sender
        // has told us it is still mid-file.
        send_write.write_all(&make_crc_data_block(2, 0x42)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);

        // Now it goes quiet.  The receiver must re-prompt and ultimately fail,
        // never hand back the two blocks it happens to hold as a whole file.
        tokio::task::yield_now().await;
        tokio::time::advance(std::time::Duration::from_secs(25)).await;
        assert_eq!(
            raw_read_byte(&mut send_read, false).await.unwrap(),
            NAK,
            "silence after a duplicate must re-prompt, not be read as end-of-file",
        );

        // Let the retry budget run out; the transfer must end in an error.
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(600),
            recv_task,
        )
        .await;
        if let Ok(Ok(res)) = outcome {
            assert!(
                res.is_err(),
                "a stalled mid-file sender must not be reported as a completed \
                 transfer — that is a silent truncation",
            );
        }
    }

    /// Spec D3: in the data phase, a valid block (good CRC + complement)
    /// bearing a non-duplicate, unexpected sequence number is an
    /// unrecoverable sync loss — the receiver must cancel (CAN×3), not NAK.
    #[tokio::test]
    async fn test_xmodem_receive_cancels_on_main_loop_sequence_error() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false).await
        });

        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), CRC_REQUEST);
        // Block 1 accepted in the first-block path → ACK; expected advances to 2.
        send_write.write_all(&make_crc_data_block(1, 0x41)).await.unwrap();
        assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);
        // Now a valid block numbered 3 (expecting 2): not a duplicate, not the
        // expected block → fatal sequence error → cancel.
        send_write.write_all(&make_crc_data_block(3, 0x42)).await.unwrap();
        assert_eq!(
            raw_read_byte(&mut send_read, false).await.unwrap(),
            CAN,
            "D3: receiver must cancel on a non-duplicate sequence error",
        );

        let result = recv_task.await.unwrap();
        assert!(result.is_err(), "transfer must abort on a sequence error");
        assert!(
            result.unwrap_err().to_lowercase().contains("sequence"),
            "error should name the sequence failure",
        );
    }

    /// **A YMODEM session that opened on NAK sends CRC data blocks once the
    /// receiver asks with its second 'C'** -- lrzsz's `getnak` sets `Crcflg`
    /// there.  The sender's mode was fixed by the opening byte, so after a NAK
    /// it sent checksum blocks for ever, and a receiver that pins CRC after
    /// block 0 (ours) waited for a second trailer byte on each: a late-started
    /// gateway-to-gateway transfer failed after ten minutes of block errors.
    #[tokio::test]
    async fn test_ymodem_send_uses_crc_after_the_data_phase_c() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);
        let original: Vec<u8> = (0..1024u16).map(|i| (i as u8).wrapping_mul(7)).collect();
        let orig_clone = original.clone();
        let hdr = YmodemHeader { filename: "late.bin".to_string(), size: 1024, modtime: None, mode: None };
        let send_task = tokio::spawn(async move {
            xmodem_send(
                &mut send_read, &mut send_write, &orig_clone,
                false, false, false, true /* use_1k */, Some(hdr),
            ).await
        });
        let recv = async {
            // A receiver that had already fallen back to NAK.
            raw_write_byte(&mut recv_write, NAK, false).await.unwrap();
            // Block 0 answers that NAK with a checksum trailer (Forsberg §2),
            // then ACK + the data-phase 'C'.
            for _ in 0..(3 + XMODEM_BLOCK_SIZE + 1) {
                raw_read_byte(&mut recv_read, false).await.unwrap();
            }
            raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
            raw_write_byte(&mut recv_write, CRC_REQUEST, false).await.unwrap();
            // The data block must carry a CRC: STX, number, complement, 1024
            // bytes, two CRC bytes -- a checksum block is one byte short and
            // the sender then waits, which the timeout below turns into a fail.
            assert_eq!(raw_read_byte(&mut recv_read, false).await.unwrap(), STX);
            let mut block = Vec::new();
            for _ in 0..(2 + XMODEM_1K_BLOCK_SIZE + 2) {
                block.push(raw_read_byte(&mut recv_read, false).await.unwrap());
            }
            let payload = &block[2..2 + XMODEM_1K_BLOCK_SIZE];
            let crc = u16::from_be_bytes([block[2 + XMODEM_1K_BLOCK_SIZE], block[3 + XMODEM_1K_BLOCK_SIZE]]);
            assert_eq!(payload, &original[..], "payload");
            assert_eq!(crc, crc16_xmodem(payload), "the data block's trailer is not its CRC");
            raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
            assert_eq!(raw_read_byte(&mut recv_read, false).await.unwrap(), EOT);
            raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
            // End of batch: one more 'C', the empty block 0, its ACK.
            raw_write_byte(&mut recv_write, CRC_REQUEST, false).await.unwrap();
            assert_eq!(raw_read_byte(&mut recv_read, false).await.unwrap(), SOH);
            for _ in 0..(2 + XMODEM_BLOCK_SIZE + 2) {
                raw_read_byte(&mut recv_read, false).await.unwrap();
            }
            raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), recv)
            .await
            .expect("the data block was not a CRC block (the sender waited for an answer)");
        let sent = tokio::time::timeout(std::time::Duration::from_secs(5), send_task)
            .await
            .expect("the sender did not finish")
            .unwrap();
        assert!(sent.is_ok(), "{sent:?}");
    }

    /// **A checksum receiver gets checksum blocks from start to end of a
    /// YMODEM batch** -- block 0, the data, and the empty end-of-batch block.
    /// Forsberg 1988 §2: "The sending program shall use CRC-16 in response to
    /// a "C" pathname nak, otherwise use 8 bit checksum", and §4.3: "Under no
    /// circumstances may a sending program use CRC-16 unless the receiver
    /// commands CRC-16."  Block 0 and the null block used to carry CRC-16
    /// whatever was asked, and a data-phase NAK was absorbed as noise.
    #[tokio::test]
    async fn test_ymodem_send_checksum_receiver_gets_checksum_blocks_throughout() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);
        let original: Vec<u8> = (0..128u16).map(|i| (i as u8).wrapping_mul(13)).collect();
        let orig_clone = original.clone();
        let hdr = YmodemHeader { filename: "sum.bin".to_string(), size: 128, modtime: None, mode: None };
        let send_task = tokio::spawn(async move {
            xmodem_send(
                &mut send_read, &mut send_write, &orig_clone,
                false, false, false, false /* use_1k */, Some(hdr),
            ).await
        });
        // Read one SOH block with an 8-bit checksum and check the trailer.
        async fn read_checksum_block(r: &mut (impl AsyncRead + Unpin), what: &str) -> Vec<u8> {
            assert_eq!(raw_read_byte(r, false).await.unwrap(), SOH, "{what}: header");
            let mut block = Vec::new();
            for _ in 0..(2 + XMODEM_BLOCK_SIZE + 1) {
                block.push(raw_read_byte(r, false).await.unwrap());
            }
            let payload = block[2..2 + XMODEM_BLOCK_SIZE].to_vec();
            let sum = payload.iter().fold(0u8, |a, &b| a.wrapping_add(b));
            assert_eq!(block[2 + XMODEM_BLOCK_SIZE], sum, "{what}: trailer is not the checksum");
            payload
        }
        let recv = async {
            raw_write_byte(&mut recv_write, NAK, false).await.unwrap();
            let b0 = read_checksum_block(&mut recv_read, "block 0").await;
            assert!(b0.starts_with(b"sum.bin\0"), "block 0 carries the name");
            raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
            // The data phase opens on NAK too.
            raw_write_byte(&mut recv_write, NAK, false).await.unwrap();
            let data = read_checksum_block(&mut recv_read, "data block").await;
            assert_eq!(data, original, "payload");
            raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
            assert_eq!(raw_read_byte(&mut recv_read, false).await.unwrap(), EOT);
            raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
            // End of batch, asked for with NAK: the null block is checksummed.
            raw_write_byte(&mut recv_write, NAK, false).await.unwrap();
            let null = read_checksum_block(&mut recv_read, "end-of-batch block").await;
            assert!(null.iter().all(|&b| b == 0), "the end-of-batch block is empty");
            raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), recv)
            .await
            .expect("a block was not a checksum block (the reader waited for bytes never sent)");
        let sent = tokio::time::timeout(std::time::Duration::from_secs(5), send_task)
            .await
            .expect("the sender did not finish")
            .unwrap();
        assert!(sent.is_ok(), "{sent:?}");
    }

    /// Test 9: YMODEM sender must retry block 0 (the filename header)
    /// when the receiver NAKs it, and complete successfully when the
    /// receiver eventually ACKs.
    #[tokio::test]
    async fn test_ymodem_send_block_zero_nak_retry() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        // 1024 bytes so the sender uses STX (1K block) — otherwise it
        // falls back to SOH and our post-block-0 read assertion fails.
        let original: Vec<u8> = (0..1024u16)
            .map(|i| (i as u8).wrapping_mul(3))
            .collect();
        let orig_clone = original.clone();
        let hdr = YmodemHeader {
            filename: "retry.bin".to_string(),
            size: original.len() as u64,
            modtime: None,
            mode: None,
        };

        let send_task = tokio::spawn(async move {
            xmodem_send(
                &mut send_read, &mut send_write, &orig_clone,
                false, false, false, true /* use_1k */, Some(hdr),
            ).await.unwrap();
        });

        let recv_task = tokio::spawn(async move {
            raw_write_byte(&mut recv_write, CRC_REQUEST, false).await.unwrap();

            // Block 0 NAK'd twice.
            for _ in 0..2 {
                // Read full 128-byte block 0 + 2 CRC bytes.
                for _ in 0..(3 + XMODEM_BLOCK_SIZE + 2) {
                    raw_read_byte(&mut recv_read, false).await.unwrap();
                }
                raw_write_byte(&mut recv_write, NAK, false).await.unwrap();
            }

            // Third attempt: read + ACK.
            for _ in 0..(3 + XMODEM_BLOCK_SIZE + 2) {
                raw_read_byte(&mut recv_read, false).await.unwrap();
            }
            raw_write_byte(&mut recv_write, ACK, false).await.unwrap();

            // Second 'C' → start data phase.
            raw_write_byte(&mut recv_write, CRC_REQUEST, false).await.unwrap();

            // Receive the 1K STX data block.
            let hdr_byte = raw_read_byte(&mut recv_read, false).await.unwrap();
            assert_eq!(hdr_byte, STX);
            for _ in 0..(2 + XMODEM_1K_BLOCK_SIZE + 2) {
                raw_read_byte(&mut recv_read, false).await.unwrap();
            }
            raw_write_byte(&mut recv_write, ACK, false).await.unwrap();

            // EOT.
            let eot = raw_read_byte(&mut recv_read, false).await.unwrap();
            assert_eq!(eot, EOT);
            raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
        });

        send_task.await.unwrap();
        recv_task.await.unwrap();
    }

    /// Test 10: XMODEM-1K → XMODEM fallback not only completes but
    /// delivers the exact original bytes to the receiver.  Stronger
    /// assertion than the existing opportunistic-fallback test which
    /// only verified the transfer didn't error out.
    #[tokio::test]
    async fn test_xmodem_1k_fallback_preserves_exact_bytes() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        // Known-distinct payload to detect any corruption.
        let original: Vec<u8> = (0..XMODEM_1K_BLOCK_SIZE)
            .map(|i| ((i * 31 + 7) & 0xFF) as u8)
            .collect();
        let orig_clone = original.clone();

        let send_task = tokio::spawn(async move {
            xmodem_send(
                &mut send_read, &mut send_write, &orig_clone,
                false, false, false, true /* use_1k */, None,
            ).await.unwrap();
        });

        let recv_task = tokio::spawn(async move {
            raw_write_byte(&mut recv_write, CRC_REQUEST, false).await.unwrap();

            // First attempt: STX (1K).  NAK it to force fallback.
            let hdr = raw_read_byte(&mut recv_read, false).await.unwrap();
            assert_eq!(hdr, STX);
            for _ in 0..(2 + XMODEM_1K_BLOCK_SIZE + 2) {
                raw_read_byte(&mut recv_read, false).await.unwrap();
            }
            raw_write_byte(&mut recv_write, NAK, false).await.unwrap();

            // Fallback: 8 SOH blocks covering the same 1024 bytes.
            let mut received = Vec::with_capacity(XMODEM_1K_BLOCK_SIZE);
            for expected_num in 1u8..=8 {
                let hdr = raw_read_byte(&mut recv_read, false).await.unwrap();
                assert_eq!(hdr, SOH);
                let blk = raw_read_byte(&mut recv_read, false).await.unwrap();
                assert_eq!(blk, expected_num);
                raw_read_byte(&mut recv_read, false).await.unwrap(); // !blk
                let mut payload = vec![0u8; XMODEM_BLOCK_SIZE];
                for b in payload.iter_mut() {
                    *b = raw_read_byte(&mut recv_read, false).await.unwrap();
                }
                // CRC.
                raw_read_byte(&mut recv_read, false).await.unwrap();
                raw_read_byte(&mut recv_read, false).await.unwrap();
                received.extend_from_slice(&payload);
                raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
            }

            // EOT.
            let eot = raw_read_byte(&mut recv_read, false).await.unwrap();
            assert_eq!(eot, EOT);
            raw_write_byte(&mut recv_write, ACK, false).await.unwrap();

            received
        });

        send_task.await.unwrap();
        let received = recv_task.await.unwrap();
        assert_eq!(
            received, original,
            "fallback path must preserve exact payload bytes",
        );
    }

    #[tokio::test]
    async fn test_xmodem_round_trip_empty() {
        let received = xmodem_round_trip(&[]).await;
        assert!(received.is_empty());
    }

    #[tokio::test]
    async fn test_xmodem_round_trip_one_over_block() {
        let original: Vec<u8> = (0..129).map(|i| (i & 0xFF) as u8).collect();
        let received = xmodem_round_trip(&original).await;
        assert_eq!(received, original);
    }

    #[tokio::test]
    async fn test_xmodem_round_trip_two_exact_blocks() {
        let original: Vec<u8> = (0..256).map(|i| (i & 0xFF) as u8).collect();
        let received = xmodem_round_trip(&original).await;
        assert_eq!(received, original);
    }

    #[tokio::test]
    async fn test_xmodem_round_trip_data_with_protocol_bytes() {
        let original = vec![SOH, EOT, ACK, NAK, CAN, SUB, 0x00, 0xFF];
        let received = xmodem_round_trip(&original).await;
        assert_eq!(received, original);
    }

    #[test]
    fn test_crc16_full_zero_block() {
        let block = [0u8; XMODEM_BLOCK_SIZE];
        assert_eq!(crc16_xmodem(&block), 0x0000);
    }

    #[test]
    fn test_crc16_full_ff_block() {
        let block = [0xFFu8; XMODEM_BLOCK_SIZE];
        let crc = crc16_xmodem(&block);
        assert_ne!(crc, 0x0000);
        assert_eq!(crc, crc16_xmodem(&[0xFF; XMODEM_BLOCK_SIZE]));
    }

    #[test]
    fn test_crc16_sequential_block() {
        let block: Vec<u8> = (0..128).collect();
        let crc = crc16_xmodem(&block);
        assert_eq!(crc, crc16_xmodem(&(0u8..128).collect::<Vec<u8>>()));
        assert_ne!(crc, 0);
    }

    #[tokio::test]
    async fn test_xmodem_receive_rejects_oversized() {
        let oversized = vec![0xAA; MAX_FILE_SIZE + XMODEM_BLOCK_SIZE];
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let send_task = tokio::spawn(async move {
            let _ = xmodem_send(
                &mut send_read,
                &mut send_write,
                &oversized,
                false,
                false,
                false,
                false,
                None,
            )
            .await;
        });
        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false).await
        });

        send_task.await.unwrap();
        let result = recv_task.await.unwrap();
        assert!(result.is_err());
        let err_msg = result.unwrap_err();
        assert!(
            err_msg.contains("8 MB"),
            "Expected '8 MB' in error, got: {}",
            err_msg
        );
    }

    #[test]
    fn test_transfer_timeout_is_reasonable() {
        let cfg = config::Config::default();
        assert!(
            cfg.xmodem_negotiation_timeout >= 30,
            "too short — user needs time to start sender"
        );
        assert!(cfg.xmodem_negotiation_timeout <= 300, "excessive negotiation timeout");
    }

    #[test]
    fn test_block_timeout_less_than_negotiation_timeout() {
        let cfg = config::Config::default();
        assert!(cfg.xmodem_block_timeout < cfg.xmodem_negotiation_timeout);
    }

    #[test]
    fn test_max_retries_is_reasonable() {
        let cfg = config::Config::default();
        assert!(cfg.xmodem_max_retries >= 3, "too few retries");
        assert!(cfg.xmodem_max_retries <= 50, "excessive retries");
    }

    #[tokio::test]
    async fn test_consume_telnet_sb_normal() {
        let data: Vec<u8> = vec![0x18, 0x00, 0x41, IAC, SE];
        let mut reader = std::io::Cursor::new(data);
        let result = consume_telnet_command(&mut reader, SB).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_consume_telnet_sb_long() {
        let mut data: Vec<u8> = Vec::new();
        data.extend(std::iter::repeat_n(0x42, 1000));
        data.push(IAC);
        data.push(SE);
        let mut reader = std::io::Cursor::new(data);
        let result = consume_telnet_command(&mut reader, SB).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_consume_telnet_sb_escaped_iac() {
        let data: Vec<u8> = vec![0x18, IAC, IAC, 0x01, IAC, SE];
        let mut reader = std::io::Cursor::new(data);
        let result = consume_telnet_command(&mut reader, SB).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_consume_telnet_will() {
        let data: Vec<u8> = vec![0x01];
        let mut reader = std::io::Cursor::new(data);
        let result = consume_telnet_command(&mut reader, WILL).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_consume_telnet_unknown_command() {
        let data: Vec<u8> = vec![];
        let mut reader = std::io::Cursor::new(data);
        let result = consume_telnet_command(&mut reader, 0xF1).await;
        assert!(result.is_ok());
    }

    #[test]
    fn test_xmodem_esc_key_petscii_false() {
        assert!(is_esc_key(0x1B, false));
        assert!(!is_esc_key(0x5F, false));
    }

    #[test]
    fn test_xmodem_esc_key_petscii_true() {
        assert!(is_esc_key(0x1B, true));
        assert!(is_esc_key(0x5F, true));
    }

    // ─── XMODEM/XMODEM-1K/YMODEM spec conformance tests ──────
    //
    // Drive `xmodem_send` against a minimal scripted receiver, capture
    // the wire bytes, and assert that each header/block/trailer matches
    // the byte-exact format mandated by:
    //   - XMODEM (Christensen 1977 / Forsberg's "YMODEM.DOC")
    //   - XMODEM-CRC (Forsberg)
    //   - XMODEM-1K (Forsberg, STX/1024-byte blocks)
    //   - YMODEM (Forsberg 1985, batch with block 0)

    /// Capture the bytes `xmodem_send` writes when driven by a scripted
    /// receiver.  `receiver_script` is the sequence of control bytes
    /// the receiver should emit (e.g. `[CRC_REQUEST, ACK, ACK, ACK]`)
    /// — one per block plus a final ACK for the EOT.  Returns the
    /// concatenated wire bytes the sender produced.
    async fn capture_xmodem_wire(
        data: &[u8],
        use_1k: bool,
        ymodem: Option<YmodemHeader>,
        receiver_script: &[u8],
    ) -> Vec<u8> {
        let (sender_half, receiver_half) = tokio::io::duplex(65536);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let data = data.to_vec();
        let script = receiver_script.to_vec();

        let send_task = tokio::spawn(async move {
            xmodem_send(
                &mut send_read,
                &mut send_write,
                &data,
                false,
                false,
                false,
                use_1k,
                ymodem,
            )
            .await
            .ok();
        });

        let capture_task = tokio::spawn(async move {
            // Drive the script: emit one byte, then read until enough
            // bytes have arrived to plausibly complete a block (loose
            // bound; we just need to keep the sender unblocked).
            let mut captured: Vec<u8> = Vec::new();
            let mut buf = [0u8; 4096];
            let mut script_pos = 0usize;
            loop {
                if script_pos < script.len() {
                    recv_write.write_all(&[script[script_pos]]).await.ok();
                    recv_write.flush().await.ok();
                    script_pos += 1;
                }
                match tokio::time::timeout(
                    std::time::Duration::from_millis(200),
                    recv_read.read(&mut buf),
                )
                .await
                {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => captured.extend_from_slice(&buf[..n]),
                    Ok(Err(_)) => break,
                    Err(_) => {
                        if script_pos >= script.len() {
                            break;
                        }
                    }
                }
            }
            captured
        });

        let _ = send_task.await;
        capture_task.await.unwrap()
    }

    /// Heuristic: scan `wire` for the first occurrence of an XMODEM
    /// block (SOH or STX) and return the (header_byte, block_num,
    /// complement, payload_offset) tuple.
    fn find_first_block(wire: &[u8]) -> Option<(u8, u8, u8, usize)> {
        for (i, &b) in wire.iter().enumerate() {
            if (b == SOH || b == STX) && i + 2 < wire.len() {
                return Some((b, wire[i + 1], wire[i + 2], i + 3));
            }
        }
        None
    }

    #[tokio::test]
    async fn test_xmodem_christensen_checksum_block_layout() {
        // XMODEM (Christensen 1977): block = SOH (0x01) | block_num |
        // ~block_num | 128 bytes | checksum (1 byte sum mod 256).
        // Receiver requests checksum mode by sending NAK first.
        let data = b"Hello, XMODEM!";
        let wire = capture_xmodem_wire(data, false, None, &[NAK, ACK, ACK]).await;
        let (hdr, num, comp, off) = find_first_block(&wire).expect("no block in wire");
        assert_eq!(hdr, SOH, "checksum-mode XMODEM block must start with SOH");
        assert_eq!(num, 1, "first block number must be 1 (Christensen)");
        assert_eq!(comp, !num, "complement must be bitwise NOT of block num");
        assert!(off + 128 < wire.len(), "wire too short for SOH+128+cksum");
        // Verify the checksum (sum mod 256 of the 128 data bytes).
        let payload = &wire[off..off + 128];
        let cksum: u8 = payload.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        assert_eq!(wire[off + 128], cksum, "checksum mismatch");
    }

    #[tokio::test]
    async fn test_xmodem_crc16_block_layout() {
        // XMODEM-CRC: same as Christensen but with CRC-16/XMODEM
        // (poly 0x1021) appended MSB-first instead of a 1-byte
        // checksum.  Triggered by receiver sending 'C' first.
        let data = b"CRC mode payload";
        let wire = capture_xmodem_wire(data, false, None, &[CRC_REQUEST, ACK, ACK]).await;
        let (hdr, num, _, off) = find_first_block(&wire).expect("no block");
        assert_eq!(hdr, SOH);
        assert_eq!(num, 1);
        assert!(off + 128 + 2 <= wire.len(), "wire too short for SOH+128+CRC");
        let payload = &wire[off..off + 128];
        let crc = crc16_xmodem(payload);
        // CRC is appended MSB-first per the spec.
        assert_eq!(
            wire[off + 128],
            (crc >> 8) as u8,
            "CRC high byte must come first"
        );
        assert_eq!(
            wire[off + 129],
            crc as u8,
            "CRC low byte must come second"
        );
    }

    #[tokio::test]
    async fn test_xmodem_1k_block_uses_stx_header() {
        // XMODEM-1K: 1024-byte blocks introduced with STX (0x02)
        // instead of SOH.  Forsberg specified this so receivers can
        // distinguish block sizes from the leading byte alone.
        let data: Vec<u8> = (0..1024u32).map(|i| (i & 0xFF) as u8).collect();
        let wire = capture_xmodem_wire(&data, true, None, &[CRC_REQUEST, ACK, ACK]).await;
        let (hdr, _, _, _) = find_first_block(&wire).expect("no block");
        assert_eq!(hdr, STX, "XMODEM-1K block must start with STX (0x02)");
    }

    #[tokio::test]
    async fn test_xmodem_1k_block_layout() {
        // XMODEM-1K: STX | num | ~num | 1024 bytes | CRC16 (2 bytes).
        let data: Vec<u8> = (0..1024u32).map(|i| (i.wrapping_mul(13) & 0xFF) as u8).collect();
        let wire = capture_xmodem_wire(&data, true, None, &[CRC_REQUEST, ACK, ACK]).await;
        let (hdr, num, comp, off) = find_first_block(&wire).expect("no block");
        assert_eq!(hdr, STX);
        assert_eq!(num, 1);
        assert_eq!(comp, !num);
        assert!(off + 1024 + 2 <= wire.len(), "wire too short for STX+1024+CRC");
        let crc = crc16_xmodem(&wire[off..off + 1024]);
        assert_eq!(wire[off + 1024], (crc >> 8) as u8);
        assert_eq!(wire[off + 1025], crc as u8);
    }

    #[tokio::test]
    async fn test_xmodem_block_number_increments_then_wraps() {
        // Block numbers are 8-bit, increment from 1, and wrap 255 → 0.
        // 257 blocks (256 × 128 + 1) → numbers 1, 2, ..., 255, 0, 1.
        // We probe the first two block numbers (cheaper than 257-block
        // wrap, which is expensive) — the wrap logic is exercised by
        // the existing internal round-trip tests.
        let data: Vec<u8> = (0..256u32).map(|i| (i & 0xFF) as u8).collect();
        let wire =
            capture_xmodem_wire(&data, false, None, &[CRC_REQUEST, ACK, ACK, ACK]).await;
        // First block is num=1.  Find the second SOH.
        let mut soh_positions: Vec<usize> = Vec::new();
        for (i, &b) in wire.iter().enumerate() {
            if b == SOH && i + 2 < wire.len() && wire[i + 2] == !wire[i + 1] {
                soh_positions.push(i);
            }
        }
        assert!(
            soh_positions.len() >= 2,
            "expected at least 2 blocks for 256-byte payload"
        );
        assert_eq!(wire[soh_positions[0] + 1], 1, "first block must be 1");
        assert_eq!(wire[soh_positions[1] + 1], 2, "second block must be 2");
    }

    #[tokio::test]
    async fn test_xmodem_eot_after_last_block() {
        // After the final data block + final ACK, the sender emits
        // EOT (0x04) to signal end-of-file.
        let data = b"short";
        let wire = capture_xmodem_wire(data, false, None, &[CRC_REQUEST, ACK, ACK]).await;
        assert!(
            wire.contains(&EOT),
            "wire must contain EOT (0x04) after last block, got: {:?}",
            wire.iter().map(|b| format!("{:02X}", b)).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn test_xmodem_pads_short_block_with_sub() {
        // XMODEM blocks are fixed-width.  The last block of a file
        // shorter than 128 bytes is padded with 0x1A (SUB / CP/M EOF).
        let data = b"abc"; // 3 bytes, must be padded to 128
        let wire = capture_xmodem_wire(data, false, None, &[CRC_REQUEST, ACK, ACK]).await;
        let (_, _, _, off) = find_first_block(&wire).expect("no block");
        let payload = &wire[off..off + 128];
        assert_eq!(&payload[..3], data);
        assert!(
            payload[3..].iter().all(|&b| b == SUB),
            "tail of short block must be padded with SUB (0x1A), got: {:?}",
            &payload[3..]
        );
    }

    #[tokio::test]
    async fn test_ymodem_block_zero_format() {
        // YMODEM (Forsberg §5): block 0 carries metadata as
        //   "filename\0size mtime mode\0...\0" padded to block size.
        // Block number is 0 (not 1) for the metadata block.
        let data = b"file body";
        let header = YmodemHeader {
            filename: "test.bin".to_string(),
            size: data.len() as u64,
            modtime: None,
            mode: None,
        };
        let wire =
            capture_xmodem_wire(data, false, Some(header), &[CRC_REQUEST, ACK, CRC_REQUEST, ACK, ACK])
                .await;
        let (hdr, num, comp, off) = find_first_block(&wire).expect("no block");
        assert_eq!(hdr, SOH, "YMODEM block 0 uses SOH (128 bytes)");
        assert_eq!(num, 0, "block 0 must have block number 0");
        assert_eq!(comp, !num);
        let payload = &wire[off..off + 128];
        // Filename comes first, NUL-terminated.
        let nul = payload.iter().position(|&b| b == 0).expect("no NUL after filename");
        assert_eq!(&payload[..nul], b"test.bin");
        // After the NUL, ASCII-decimal size, space-separated from
        // mtime / mode.  We just need to verify the size field is
        // present in decimal ASCII before the next NUL.
        let after_name = &payload[nul + 1..];
        let next_nul = after_name
            .iter()
            .position(|&b| b == 0)
            .expect("no NUL after metadata");
        let meta = std::str::from_utf8(&after_name[..next_nul]).unwrap();
        let first_field = meta.split_whitespace().next().unwrap();
        assert_eq!(
            first_field,
            "9",
            "size field must be decimal ASCII matching data length"
        );
    }

    #[tokio::test]
    async fn test_ymodem_block_zero_uses_crc16() {
        // YMODEM mandates CRC-16 (not checksum) for all blocks, so
        // even the receiver's negotiation byte before block 0 must
        // be 'C' — a NAK negotiation would put us in legacy XMODEM
        // mode where YMODEM features (size truncation, batch) don't
        // apply.  This test locks in that block 0 is followed by a
        // 2-byte CRC-16 trailer.
        let data = b"x";
        let header = YmodemHeader {
            filename: "a".to_string(),
            size: 1,
            modtime: None,
            mode: None,
        };
        let wire = capture_xmodem_wire(
            data,
            false,
            Some(header),
            &[CRC_REQUEST, ACK, CRC_REQUEST, ACK, ACK],
        )
        .await;
        let (_, _, _, off) = find_first_block(&wire).expect("no block");
        // Block 0 = SOH + 2-byte hdr + 128 data + 2-byte CRC.
        let payload = &wire[off..off + 128];
        let crc = crc16_xmodem(payload);
        assert_eq!(wire[off + 128], (crc >> 8) as u8, "block 0 CRC high byte");
        assert_eq!(wire[off + 129], crc as u8, "block 0 CRC low byte");
    }

    /// Forsberg YMODEM §6.1: the metadata field after the filename
    /// NUL is `length<SP>modtime<SP>mode<SP>sno\0` where `length` is
    /// decimal and `modtime`/`mode`/`sno` are octal.  When the sender
    /// is given full metadata, it must emit all four fields.
    #[tokio::test]
    async fn test_ymodem_block_zero_emits_full_metadata() {
        let data = b"abc";
        let header = YmodemHeader {
            filename: "doc.txt".to_string(),
            size: 3,
            modtime: Some(0o12345670),
            mode: Some(0o100644),
        };
        let wire = capture_xmodem_wire(
            data,
            false,
            Some(header),
            &[CRC_REQUEST, ACK, CRC_REQUEST, ACK, ACK],
        )
        .await;
        let (hdr, num, _, off) = find_first_block(&wire).expect("no block");
        assert_eq!(hdr, SOH, "block 0 must use SOH");
        assert_eq!(num, 0, "block 0 number must be 0");
        let payload = &wire[off..off + 128];
        let nul = payload.iter().position(|&b| b == 0).expect("filename NUL");
        assert_eq!(&payload[..nul], b"doc.txt");
        let after_name = &payload[nul + 1..];
        let next_nul = after_name
            .iter()
            .position(|&b| b == 0)
            .expect("metadata-block NUL terminator");
        let meta = std::str::from_utf8(&after_name[..next_nul]).unwrap();
        let fields: Vec<&str> = meta.split_ascii_whitespace().collect();
        assert!(
            fields.len() >= 4,
            "must emit at least length/modtime/mode/sno, got {:?}",
            fields,
        );
        assert_eq!(fields[0], "3", "length must be decimal");
        assert_eq!(
            u64::from_str_radix(fields[1], 8).expect("modtime must be octal"),
            0o12345670,
        );
        assert_eq!(
            u32::from_str_radix(fields[2], 8).expect("mode must be octal") & 0o7777,
            0o100644 & 0o7777,
        );
        assert_eq!(fields[3], "0", "sno must be octal 0");
    }

    /// Length is decimal, modtime/mode are octal — emitting modtime
    /// in decimal would silently misrepresent the timestamp on parsers
    /// that follow the spec.  This test pins the radix on each field
    /// independently of the matching round-trip test.
    #[tokio::test]
    async fn test_ymodem_block_zero_octal_radix() {
        let data = b"y";
        let header = YmodemHeader {
            filename: "f".to_string(),
            size: 1,
            // 0o20 = 16 — distinguishable from its decimal form (20)
            // and its hex form (0x14) so a wrong radix would fail.
            modtime: Some(0o20),
            mode: Some(0o20),
        };
        let wire = capture_xmodem_wire(
            data,
            false,
            Some(header),
            &[CRC_REQUEST, ACK, CRC_REQUEST, ACK, ACK],
        )
        .await;
        let (_, _, _, off) = find_first_block(&wire).expect("no block");
        let payload = &wire[off..off + 128];
        let nul = payload.iter().position(|&b| b == 0).unwrap();
        let after = &payload[nul + 1..];
        let end = after.iter().position(|&b| b == 0).unwrap();
        let meta = std::str::from_utf8(&after[..end]).unwrap();
        let fields: Vec<&str> = meta.split_ascii_whitespace().collect();
        assert_eq!(fields[1], "20", "modtime 0o20 must serialize as octal '20'");
        assert_eq!(fields[2], "20", "mode 0o20 must serialize as octal '20'");
    }

    /// End-to-end round-trip with full metadata — sender encodes,
    /// receiver decodes, both halves agree on the values.
    #[tokio::test]
    async fn test_ymodem_round_trip_modtime_mode_metadata() {
        let original = b"round trip body";
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let data = original.to_vec();
        let hdr = YmodemHeader {
            filename: "rt.bin".to_string(),
            size: data.len() as u64,
            modtime: Some(1_700_000_000),
            mode: Some(0o100755),
        };

        let send_task = tokio::spawn(async move {
            xmodem_send(
                &mut send_read,
                &mut send_write,
                &data,
                false,
                false,
                false,
                true,
                Some(hdr),
            )
            .await
            .unwrap();
        });
        let recv_task = tokio::spawn(async move {
            xmodem_receive(&mut recv_read, &mut recv_write, false, false, false)
                .await
                .unwrap()
        });
        send_task.await.unwrap();
        let (received, meta) = recv_task.await.unwrap();
        assert_eq!(received, original, "data must round-trip exactly");
        let meta = meta.expect("YMODEM block 0 must surface meta");
        assert_eq!(meta.size, Some(original.len() as u64));
        assert_eq!(meta.modtime, Some(1_700_000_000));
        // Mode is parser-masked to 0o7777 (perms + setuid/setgid/sticky).
        assert_eq!(meta.mode, Some(0o100755 & 0o7777));
    }

    /// Minimal-sender compatibility: a block 0 with `filename\0length\0`
    /// (no modtime/mode/sno) must still parse — Forsberg explicitly
    /// permits trailing fields to be omitted.
    #[test]
    fn test_parse_block_zero_minimal_size_only() {
        let mut payload = [0u8; XMODEM_BLOCK_SIZE];
        // Layout: "f.bin\0123\0..."  — filename, NUL, decimal length,
        // NUL terminator for the metadata block.
        let bytes: &[u8] = b"f.bin\x00123";
        payload[..bytes.len()].copy_from_slice(bytes);
        // payload[bytes.len()] stays 0 — terminates metadata.
        let meta = parse_ymodem_block_zero_payload(&payload).expect("must parse");
        assert_eq!(meta.size, Some(123));
        assert_eq!(meta.modtime, None);
        assert_eq!(meta.mode, None);
    }

    /// Even more minimal: filename only, no metadata block at all.
    /// Some pre-Forsberg-1988 senders did this; we should tolerate it
    /// by returning a meta with all `None` fields.
    #[test]
    fn test_parse_block_zero_filename_only() {
        let mut payload = [0u8; XMODEM_BLOCK_SIZE];
        payload[..4].copy_from_slice(b"name");
        // payload[4] is the filename NUL; everything after is NUL fill.
        let meta = parse_ymodem_block_zero_payload(&payload).expect("must parse");
        assert_eq!(meta.size, None);
        assert_eq!(meta.modtime, None);
        assert_eq!(meta.mode, None);
    }

    /// End-of-batch null block 0 (filename starts with NUL) must not
    /// produce a meta — the parser distinguishes "no metadata" from
    /// "end of batch terminator block."
    #[test]
    fn test_parse_block_zero_end_of_batch_returns_none() {
        let payload = [0u8; XMODEM_BLOCK_SIZE];
        assert!(parse_ymodem_block_zero_payload(&payload).is_none());
    }

    /// Modtime of 0 (octal) is the spec-defined "unknown" sentinel —
    /// the parser must report `None` rather than `Some(0)`, so callers
    /// don't set the file's mtime to the UNIX epoch.
    #[test]
    fn test_parse_block_zero_zero_modtime_means_unknown() {
        let mut payload = [0u8; XMODEM_BLOCK_SIZE];
        let meta_str: &[u8] = b"f\x0010 0 644 0";
        payload[..meta_str.len()].copy_from_slice(meta_str);
        let m = parse_ymodem_block_zero_payload(&payload).expect("must parse");
        assert_eq!(m.size, Some(10));
        assert_eq!(m.modtime, None, "octal 0 modtime must mean 'unknown'");
        assert_eq!(m.mode, Some(0o644));
    }

    /// Mode parser masks to 0o7777 — anything outside the permission
    /// and setuid/setgid/sticky bits (file-type bits such as 0o100000
    /// for "regular file") must be stripped before reaching the caller.
    #[test]
    fn test_parse_block_zero_mode_masking() {
        let mut payload = [0u8; XMODEM_BLOCK_SIZE];
        // 0o100755 = regular file, rwxr-xr-x.  Mask should drop
        // the 0o100000 file-type bit.
        let meta_str: &[u8] = b"f\x001 0 100755 0";
        payload[..meta_str.len()].copy_from_slice(meta_str);
        let m = parse_ymodem_block_zero_payload(&payload).expect("must parse");
        assert_eq!(m.mode, Some(0o755));
    }

    /// Junk in the metadata field must not panic; well-formed earlier
    /// fields must still be returned.  A common failure mode for
    /// minimally-conformant senders is putting a non-numeric token
    /// where modtime should be.
    #[test]
    fn test_parse_block_zero_tolerates_junk_after_size() {
        let mut payload = [0u8; XMODEM_BLOCK_SIZE];
        let meta_str: &[u8] = b"f\x0042 not_a_number also_junk 0";
        payload[..meta_str.len()].copy_from_slice(meta_str);
        let m = parse_ymodem_block_zero_payload(&payload).expect("must parse");
        assert_eq!(m.size, Some(42));
        assert_eq!(m.modtime, None);
        assert_eq!(m.mode, None);
    }

    /// The metadata block in our emitted block 0 must be NUL-terminated
    /// (Forsberg §6.1 fixes this — the receiver looks for the NUL to
    /// know where the field block ends).  Pin it explicitly.
    #[tokio::test]
    async fn test_ymodem_block_zero_metadata_nul_terminated() {
        let header = YmodemHeader {
            filename: "z".to_string(),
            size: 1,
            modtime: Some(0o12345),
            mode: Some(0o644),
        };
        let wire = capture_xmodem_wire(
            b"z",
            false,
            Some(header),
            &[CRC_REQUEST, ACK, CRC_REQUEST, ACK, ACK],
        )
        .await;
        let (_, _, _, off) = find_first_block(&wire).expect("no block");
        let payload = &wire[off..off + 128];
        // Filename NUL at offset 1 ("z\0..."); next NUL must terminate
        // the metadata block, after which the rest is NUL padding.
        assert_eq!(payload[0], b'z');
        assert_eq!(payload[1], 0, "filename must be NUL-terminated");
        // Find the metadata terminator.  After the filename NUL the
        // next NUL byte ends the metadata field block.
        let term = payload[2..]
            .iter()
            .position(|&b| b == 0)
            .expect("metadata terminator NUL")
            + 2;
        // Everything after the terminator must be NUL padding.
        for (i, &b) in payload[term + 1..].iter().enumerate() {
            assert_eq!(
                b, 0,
                "byte {} after metadata terminator must be NUL fill, got 0x{:02X}",
                i, b,
            );
        }
    }

    /// Callers who don't supply modtime/mode (e.g. pure in-memory
    /// senders that don't have a real file) must get spec-conformant
    /// `0` substitution rather than absence.  This keeps the
    /// space-separated field count at exactly 4, which simpler
    /// receivers may rely on for positional parsing.
    #[tokio::test]
    async fn test_ymodem_block_zero_none_metadata_emits_zeroes() {
        let header = YmodemHeader {
            filename: "n".to_string(),
            size: 5,
            modtime: None,
            mode: None,
        };
        let wire = capture_xmodem_wire(
            b"hello",
            false,
            Some(header),
            &[CRC_REQUEST, ACK, CRC_REQUEST, ACK, ACK],
        )
        .await;
        let (_, _, _, off) = find_first_block(&wire).expect("no block");
        let payload = &wire[off..off + 128];
        let nul = payload.iter().position(|&b| b == 0).unwrap();
        let after = &payload[nul + 1..];
        let end = after.iter().position(|&b| b == 0).unwrap();
        let meta = std::str::from_utf8(&after[..end]).unwrap();
        let fields: Vec<&str> = meta.split_ascii_whitespace().collect();
        assert_eq!(fields, vec!["5", "0", "0", "0"]);
    }

    /// Mode is masked to 0o7777 BEFORE emission so a misbehaving caller
    /// can't smuggle file-type bits onto the wire.  This guards against
    /// a future caller passing the raw `st_mode` value (which includes
    /// 0o170000 file-type bits) without masking.
    #[tokio::test]
    async fn test_ymodem_block_zero_mode_masked_before_emission() {
        let header = YmodemHeader {
            filename: "m".to_string(),
            size: 1,
            modtime: Some(1),
            // 0o140755 = socket + rwxr-xr-x — caller passed the full
            // st_mode including the 0o140000 file-type bits.  We must
            // strip them.
            mode: Some(0o140755),
        };
        let wire = capture_xmodem_wire(
            b"m",
            false,
            Some(header),
            &[CRC_REQUEST, ACK, CRC_REQUEST, ACK, ACK],
        )
        .await;
        let (_, _, _, off) = find_first_block(&wire).expect("no block");
        let payload = &wire[off..off + 128];
        let nul = payload.iter().position(|&b| b == 0).unwrap();
        let after = &payload[nul + 1..];
        let end = after.iter().position(|&b| b == 0).unwrap();
        let meta = std::str::from_utf8(&after[..end]).unwrap();
        let fields: Vec<&str> = meta.split_ascii_whitespace().collect();
        let emitted_mode = u32::from_str_radix(fields[2], 8).unwrap();
        assert_eq!(emitted_mode & 0o170000, 0, "file-type bits must be stripped");
        assert_eq!(emitted_mode, 0o0755, "permission bits must survive");
    }

    /// The YMODEM end-of-batch (null-block-0) handshake is a courtesy:
    /// the file's bytes are already committed on the receiver after
    /// the EOT ACK, so a receiver that ignores the post-EOT 'C' must
    /// not stall the user for hundreds of seconds.  This test pins the
    /// budget contract — total worst-case stall stays under 10 s even
    /// if a future refactor changes the surrounding logic.
    ///
    /// Background: AnzioWin sends the post-EOT 'C' but then drops back
    /// to terminal mode without ACKing the null block 0, so the old
    /// (block_timeout × max_retries = 200 s) budget burned a couple of
    /// minutes on every successful download and sprayed `ÿ` characters
    /// onto the user's terminal on each retransmit.
    #[test]
    fn test_ymodem_end_of_batch_budget_bounded() {
        // 3 s × 2 retries = 6 s worst-case.  Anything larger than 10 s
        // would re-introduce the AnzioWin stall.  const-evaluated so a
        // budget regression fails compilation, not just CI.
        const _: () = assert!(
            EOB_TIMEOUT_SECS * EOB_MAX_RETRIES as u64 <= 10,
            "YMODEM end-of-batch worst-case stall must stay under 10 s",
        );
        const _: () = assert!(
            EOB_MAX_RETRIES <= 3,
            "more than 3 retries spams the receiver's terminal with binary noise \
             (each retry sends a 132-byte SOH packet)",
        );
    }

    #[test]
    fn test_xmodem_crc16_canonical_vector() {
        // Forsberg "XMODEM/YMODEM Protocol Reference" cites the
        // CRC-16/XMODEM canonical vector (poly 0x1021, init 0,
        // no reflection): "123456789" → 0x31C3.  Locks in the CRC
        // implementation as a separate spec-citation test from the
        // pre-existing internal vector test.
        assert_eq!(crc16_xmodem(b"123456789"), 0x31C3);
    }

    /// Forsberg's CAN×2 abort rule, unit-tested at the helper level.
    /// First CAN arms `pending_can` and returns false; second
    /// consecutive CAN returns true; any non-CAN byte clears the flag.
    #[test]
    fn test_is_can_abort_state_transitions() {
        let mut state = ReadState::default();
        // Single CAN: arms but doesn't abort.
        assert!(!is_can_abort(CAN, &mut state));
        assert!(state.pending_can);
        // Second consecutive CAN: aborts.
        assert!(is_can_abort(CAN, &mut state));
        // After aborting, flag is cleared.
        assert!(!state.pending_can);
        // Single CAN, then non-CAN byte: flag cleared, no abort.
        assert!(!is_can_abort(CAN, &mut state));
        assert!(state.pending_can);
        assert!(!is_can_abort(ACK, &mut state));
        assert!(!state.pending_can);
        // After a non-CAN byte clears the flag, a single CAN doesn't
        // abort even though there was a CAN before.  Only **consecutive**
        // CANs trigger abort per Forsberg's rule.
        assert!(!is_can_abort(CAN, &mut state));
        assert!(!is_can_abort(NAK, &mut state));
        assert!(!is_can_abort(CAN, &mut state));
        assert!(!is_can_abort(EOT, &mut state));
    }

    /// A single stray CAN during the receive main loop must NOT abort
    /// the transfer.  Sender sends block 1 normally, then a stray CAN
    /// (simulating line noise), then block 2.  Receiver should treat
    /// the lone CAN as noise and complete the transfer with both
    /// blocks intact.
    #[tokio::test]
    async fn test_xmodem_receive_single_can_is_noise() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let block1: Vec<u8> = (0..128u8).map(|i| i.wrapping_mul(7)).collect();
        let block2: Vec<u8> = (0..128u8).map(|i| i.wrapping_mul(11)).collect();
        let block1_clone = block1.clone();
        let block2_clone = block2.clone();

        let send_task = tokio::spawn(async move {
            // Wait for 'C'.
            let _ = raw_read_byte(&mut send_read, false).await.unwrap();
            // Send block 1.
            let mut pkt = vec![SOH, 1, !1u8];
            pkt.extend_from_slice(&block1_clone);
            let crc = crc16_xmodem(&block1_clone);
            pkt.push((crc >> 8) as u8);
            pkt.push((crc & 0xFF) as u8);
            send_write.write_all(&pkt).await.unwrap();
            assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);
            // Stray single CAN — must be ignored as noise.
            raw_write_byte(&mut send_write, CAN, false).await.unwrap();
            // Send block 2 immediately after.  The receiver must have
            // cleared `pending_can` on receipt of the SOH (non-CAN byte).
            let mut pkt = vec![SOH, 2, !2u8];
            pkt.extend_from_slice(&block2_clone);
            let crc = crc16_xmodem(&block2_clone);
            pkt.push((crc >> 8) as u8);
            pkt.push((crc & 0xFF) as u8);
            send_write.write_all(&pkt).await.unwrap();
            assert_eq!(raw_read_byte(&mut send_read, false).await.unwrap(), ACK);
            // EOT to end (NAK-first verification handshake).
            finish_plain_eot(&mut send_read, &mut send_write).await;
        });

        let (received, _) = xmodem_receive(
            &mut recv_read, &mut recv_write, false, false, false,
        )
        .await
        .expect("transfer must complete despite stray CAN");

        send_task.await.unwrap();
        let mut expected = block1;
        expected.extend_from_slice(&block2);
        assert_eq!(received, expected, "all data must round-trip");
    }

    /// CAN, non-CAN byte, CAN must NOT abort: the non-CAN byte
    /// breaks the "consecutive" run.  This pins the contract that
    /// the abort rule is *strictly* consecutive — a CAN followed by
    /// any other byte resets the state machine.
    #[tokio::test]
    async fn test_xmodem_receive_can_then_other_then_can_does_not_abort() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let block1: Vec<u8> = (0..128u8).map(|i| i.wrapping_mul(13)).collect();
        let block1_clone = block1.clone();

        // Drain receiver-side bytes until we see `target`, ignoring
        // the negotiation loop's 'C' retries that arrive after the
        // first CAN before the receiver sees the next data byte.
        async fn read_until(
            reader: &mut (impl AsyncRead + Unpin),
            target: u8,
        ) -> u8 {
            loop {
                let b = raw_read_byte(reader, false).await.unwrap();
                if b == target {
                    return b;
                }
            }
        }

        let send_task = tokio::spawn(async move {
            // Wait for 'C'.
            let _ = raw_read_byte(&mut send_read, false).await.unwrap();
            // CAN — arms pending_can on the receiver side.
            raw_write_byte(&mut send_write, CAN, false).await.unwrap();
            // Block 1 (SOH+...) — non-CAN bytes clear pending_can.
            let mut pkt = vec![SOH, 1, !1u8];
            pkt.extend_from_slice(&block1_clone);
            let crc = crc16_xmodem(&block1_clone);
            pkt.push((crc >> 8) as u8);
            pkt.push((crc & 0xFF) as u8);
            send_write.write_all(&pkt).await.unwrap();
            // Receiver may have sent additional 'C' requests after
            // the first CAN before reading our SOH; drain them.
            let _ = read_until(&mut send_read, ACK).await;
            // Another single CAN — should NOT abort because the SOH
            // and block body cleared the run.
            raw_write_byte(&mut send_write, CAN, false).await.unwrap();
            // EOT to gracefully end the transfer.  NAK-first-EOT: the
            // receiver NAKs the first EOT (drain to it past any stray
            // bytes), then ACKs the resent one.
            raw_write_byte(&mut send_write, EOT, false).await.unwrap();
            let _ = read_until(&mut send_read, NAK).await;
            raw_write_byte(&mut send_write, EOT, false).await.unwrap();
            let _ = read_until(&mut send_read, ACK).await;
        });

        let (received, _) = xmodem_receive(
            &mut recv_read, &mut recv_write, false, false, false,
        )
        .await
        .expect("two non-consecutive single CANs must not abort");

        send_task.await.unwrap();
        assert_eq!(received, block1);
    }

    /// Sender side of the same property: a single CAN from the
    /// receiver mid-transfer (e.g. line noise) must NOT abort the
    /// send — the sender keeps reading until either a definitive
    /// ACK/NAK arrives or a second consecutive CAN follows.
    #[tokio::test]
    async fn test_xmodem_send_single_can_then_ack_continues() {
        let (sender_half, receiver_half) = tokio::io::duplex(16384);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut recv_read, mut recv_write) = tokio::io::split(receiver_half);

        let data = b"hello, single-CAN-noise!".to_vec();
        let send_task = tokio::spawn(async move {
            xmodem_send(
                &mut send_read, &mut send_write, &data,
                false, false, false, false, None,
            ).await
        });

        let recv_task = tokio::spawn(async move {
            // Request CRC mode.
            raw_write_byte(&mut recv_write, CRC_REQUEST, false).await.unwrap();
            // Read block 1.
            let _ = read_soh_crc_block(&mut recv_read).await;
            // Stray single CAN, then ACK.  Sender must drain the CAN
            // and treat ACK as the definitive response.
            raw_write_byte(&mut recv_write, CAN, false).await.unwrap();
            raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
            // Read EOT, ACK it.
            assert_eq!(raw_read_byte(&mut recv_read, false).await.unwrap(), EOT);
            raw_write_byte(&mut recv_write, ACK, false).await.unwrap();
        });

        let result = send_task.await.unwrap();
        recv_task.await.unwrap();
        result.expect("sender must complete despite stray CAN from receiver");
    }

    #[test]
    fn test_xmodem_control_byte_constants_match_christensen() {
        // Christensen 1977 / Forsberg's YMODEM.DOC defines:
        //   SOH = 0x01, STX = 0x02, EOT = 0x04, ACK = 0x06,
        //   NAK = 0x15, CAN = 0x18, SUB = 0x1A.
        // Plus Forsberg's CRC-mode trigger 'C' = 0x43.
        const _: () = assert!(SOH == 0x01);
        const _: () = assert!(STX == 0x02);
        const _: () = assert!(EOT == 0x04);
        const _: () = assert!(ACK == 0x06);
        const _: () = assert!(NAK == 0x15);
        const _: () = assert!(CAN == 0x18);
        const _: () = assert!(SUB == 0x1A);
        const _: () = assert!(CRC_REQUEST == 0x43);
    }

    // ─── lrzsz interop tests (manual, #[ignore]) ────────────
    //
    // Mirror the ZMODEM lrzsz interop tests in src/zmodem.rs.  Run with:
    //   cargo test --release -- --ignored test_lrzsz_xmodem
    //   cargo test --release -- --ignored test_lrzsz_ymodem
    // Each test spawns a real sx/rx/sb/rb subprocess, drives our
    // sender/receiver against it through stdin/stdout, reaps the child
    // before unwrapping, and verifies the file bytes round-trip
    // unchanged.  Unix-only because lrzsz is.

    // ─── CCGMS XMODEM interop (env-gated, real CCGMS reference) ─────
    //
    // Drives our XMODEM sender/receiver against the genuine CCGMS XMODEM
    // reference (ccgmsterm/test/xmodem.c — the Georges Menie codec CCGMS
    // ships), via the combined harness in ~/claude/punter-ccgms-interop.
    // Build it with:
    //   cc -O2 -o ccgms-xfer harness.c \
    //      ~/ccgmsterm/test/{punter,xmodem,crc16}.c
    // then point CCGMS_XFER_BIN at it.  Skipped (not failed) when unset, so
    // CI without the binary stays green — same convention as the Punter
    // CCGMS tests in punter.rs.  Both sides build the same i*7+1, XFER_SIZE
    // (default 1000) byte pattern; 1000 is not a block multiple, so the final
    // short/CTRLZ-padded block is exercised.  CRC-16 is the negotiated mode in
    // both directions (CCGMS recv opens with 'C'; our recv requests 'C').

    // Gated `#[cfg(unix)]` like the interop tests that consume them — otherwise
    // they are dead code on Windows and trip `-D warnings` (dead_code) in CI.
    #[cfg(unix)]
    const CCGMS_XFER_SIZE: usize = 1000;

    #[cfg(unix)]
    fn ccgms_pattern() -> Vec<u8> {
        (0..CCGMS_XFER_SIZE).map(|i| (i * 7 + 1) as u8).collect()
    }

    /// Trim the trailing XMODEM final-block padding CCGMS's sender leaves.
    /// XMODEM carries no length field, so a non-block-aligned file is padded to
    /// the block boundary.  CCGMS's `xmodemTransmit` (the Georges Menie codec)
    /// pads with a *single* `CTRLZ` (0x1A) then `NUL` (0x00) fill — so a
    /// standard receiver (ours) that strips only trailing 0x1A can't remove the
    /// 0x00 run (and must not: real binaries legitimately end in 0x00).  The
    /// payload bytes are intact; the test trims `{0x1A,0x00}` from the end and
    /// compares.  Safe because our pattern's last byte (0x52) is neither.
    #[cfg(unix)]
    fn trim_xmodem_padding(mut v: Vec<u8>) -> Vec<u8> {
        while matches!(v.last(), Some(0x1A) | Some(0x00)) {
            v.pop();
        }
        v
    }

    /// Spawn the CCGMS harness in `mode`, returning the child (or None to skip).
    #[cfg(unix)]
    fn spawn_ccgms_xfer(mode: &str) -> Option<tokio::process::Child> {
        let bin = crate::interop::harness_bin("CCGMS_XFER_BIN", "ccgms-xfer")?;
        use tokio::process::Command;
        Some(
            Command::new(&bin)
                .arg(mode)
                .env("XFER_SIZE", CCGMS_XFER_SIZE.to_string())
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::inherit())
                .spawn()
                .expect("spawn ccgms-xfer harness"),
        )
    }

    /// Our XMODEM sender → real CCGMS `xmodemReceive` (CRC, 128-byte blocks).
    #[cfg(unix)]
    #[tokio::test]
    #[ignore]
    async fn ccgms_xmodem_us_send_128() {
        let mut child = match spawn_ccgms_xfer("xrecv-crc") {
            Some(c) => c,
            None => { crate::interop::skipping("CCGMS harness"); return; }
        };
        let mut to_child = child.stdin.take().unwrap();
        let mut from_child = child.stdout.take().unwrap();
        let data = ccgms_pattern();
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            xmodem_send(&mut from_child, &mut to_child, &data, false, false, false, false, None),
        )
        .await;
        let status = child.wait().await;
        eprintln!("us_send_128: send={:?} child={:?}", res, status);
        res.expect("timed out").expect("our XMODEM send to CCGMS failed");
        assert!(status.unwrap().success(), "CCGMS receiver reported a mismatch");
    }

    /// Our XMODEM-1K sender → real CCGMS `xmodemReceive` (CRC, STX 1024 blocks).
    #[cfg(unix)]
    #[tokio::test]
    #[ignore]
    async fn ccgms_xmodem_us_send_1k() {
        let mut child = match spawn_ccgms_xfer("xrecv-crc") {
            Some(c) => c,
            None => { crate::interop::skipping("CCGMS harness"); return; }
        };
        let mut to_child = child.stdin.take().unwrap();
        let mut from_child = child.stdout.take().unwrap();
        let data = ccgms_pattern();
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            xmodem_send(&mut from_child, &mut to_child, &data, false, false, false, true, None),
        )
        .await;
        let status = child.wait().await;
        eprintln!("us_send_1k: send={:?} child={:?}", res, status);
        res.expect("timed out").expect("our XMODEM-1K send to CCGMS failed");
        assert!(status.unwrap().success(), "CCGMS receiver reported a mismatch");
    }

    /// Real CCGMS `xmodemTransmit` (128-byte blocks) → our XMODEM receiver.
    #[cfg(unix)]
    #[tokio::test]
    #[ignore]
    async fn ccgms_xmodem_us_recv_from_128() {
        let mut child = match spawn_ccgms_xfer("xsend-128") {
            Some(c) => c,
            None => { crate::interop::skipping("CCGMS harness"); return; }
        };
        let mut to_child = child.stdin.take().unwrap();
        let mut from_child = child.stdout.take().unwrap();
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            xmodem_receive(&mut from_child, &mut to_child, false, false, false),
        )
        .await;
        let _ = child.wait().await;
        let (data, _meta) = res.expect("timed out").expect("our XMODEM recv from CCGMS failed");
        assert_eq!(
            trim_xmodem_padding(data),
            ccgms_pattern(),
            "received data must match CCGMS sender after trimming final-block padding"
        );
    }

    /// Real CCGMS `xmodemTransmit` (STX 1024 blocks) → our XMODEM receiver.
    #[cfg(unix)]
    #[tokio::test]
    #[ignore]
    async fn ccgms_xmodem_us_recv_from_1k() {
        let mut child = match spawn_ccgms_xfer("xsend-1k") {
            Some(c) => c,
            None => { crate::interop::skipping("CCGMS harness"); return; }
        };
        let mut to_child = child.stdin.take().unwrap();
        let mut from_child = child.stdout.take().unwrap();
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            xmodem_receive(&mut from_child, &mut to_child, false, false, false),
        )
        .await;
        let _ = child.wait().await;
        let (data, _meta) = res.expect("timed out").expect("our XMODEM recv from CCGMS failed");
        assert_eq!(
            trim_xmodem_padding(data),
            ccgms_pattern(),
            "received data must match CCGMS 1K sender after trimming final-block padding"
        );
    }

    // ─── XMODEM: our sender → real `rx` ──────────────────────

    /// Our sender → real `rx -c` (CRC-16).  Validates our CRC-16
    /// negotiation and 128-byte SOH block stream against a real
    /// receiver.  Payload deliberately avoids trailing 0x1A so the
    /// SUB-strip on the receiving side doesn't confuse the assertion.
    #[cfg(unix)]
    #[tokio::test]
    #[ignore]
    async fn test_lrzsz_xmodem_rx_crc() {
        use std::process::Stdio;
        use tokio::process::Command;

        if Command::new("rx")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map(|s| !s.success())
            .unwrap_or(true)
        {
            panic!("rx (lrzsz) not found on PATH");
        }

        let tmp = std::env::temp_dir()
            .join(format!("xmodem_rx_crc_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let out_path = tmp.join("received.dat");

        // 256 bytes, no trailing 0x1A — picks every byte 1..=255 then 0,
        // so the last byte is 0x00 (not SUB).
        let payload: Vec<u8> = (1u16..=256u16)
            .map(|i| (i & 0xFF) as u8)
            .collect();

        let mut rx = Command::new("rx")
            .arg("-c") // CRC-16 mode
            .current_dir(&tmp) // `rx` refuses an absolute path when restricted
            .arg("received.dat")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("failed to spawn rx");

        let mut rx_stdin = rx.stdin.take().unwrap();
        let mut rx_stdout = rx.stdout.take().unwrap();

        let send_result = xmodem_send(
            &mut rx_stdout,
            &mut rx_stdin,
            &payload,
            false,
            false,
            true,
            false,
            None,
        )
        .await;
        let _ = rx.wait().await;
        send_result.expect("xmodem_send against rx -c failed");

        let received = std::fs::read(&out_path).unwrap();
        // rx pads with 0x1A to the next 128-byte boundary.  Strip
        // trailing 0x1A bytes for the comparison — our sender pads
        // identically, and the original payload doesn't end in 0x1A.
        let stripped: Vec<u8> = {
            let mut v = received.clone();
            while v.last() == Some(&0x1A) {
                v.pop();
            }
            v
        };
        assert_eq!(stripped, payload);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Our sender → real `rx` (no `-c`, defaults to checksum mode).
    /// `rx` opens the negotiation with NAK (0x15) so our sender falls
    /// back to the legacy 1-byte checksum path.
    #[cfg(unix)]
    #[tokio::test]
    #[ignore]
    async fn test_lrzsz_xmodem_rx_checksum() {
        use std::process::Stdio;
        use tokio::process::Command;

        if Command::new("rx")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map(|s| !s.success())
            .unwrap_or(true)
        {
            panic!("rx (lrzsz) not found on PATH");
        }

        let tmp = std::env::temp_dir()
            .join(format!("xmodem_rx_cksum_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let out_path = tmp.join("received.dat");

        let payload = b"checksum-mode round trip across legacy XMODEM\n".to_vec();

        let mut rx = Command::new("rx")
            .current_dir(&tmp)
            .arg("received.dat") // no -c: defaults to checksum
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("failed to spawn rx");

        let mut rx_stdin = rx.stdin.take().unwrap();
        let mut rx_stdout = rx.stdout.take().unwrap();

        let send_result = xmodem_send(
            &mut rx_stdout,
            &mut rx_stdin,
            &payload,
            false,
            false,
            true,
            false,
            None,
        )
        .await;
        let _ = rx.wait().await;
        send_result.expect("xmodem_send against rx (checksum) failed");

        let received = std::fs::read(&out_path).unwrap();
        let stripped: Vec<u8> = {
            let mut v = received.clone();
            while v.last() == Some(&0x1A) {
                v.pop();
            }
            v
        };
        assert_eq!(stripped, payload);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Our sender with `use_1k=true` → real `rx -c`.  Validates our
    /// XMODEM-1K STX/1024 path.  Payload is an exact multiple of 1024
    /// so we never fall back to a final SOH block, exercising the pure
    /// 1K path end-to-end.
    #[cfg(unix)]
    #[tokio::test]
    #[ignore]
    async fn test_lrzsz_xmodem_rx_1k() {
        use std::process::Stdio;
        use tokio::process::Command;

        if Command::new("rx")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map(|s| !s.success())
            .unwrap_or(true)
        {
            panic!("rx (lrzsz) not found on PATH");
        }

        let tmp = std::env::temp_dir()
            .join(format!("xmodem_rx_1k_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let out_path = tmp.join("received.dat");

        // 4096 = exact 4 × 1024 STX blocks, no SOH fallback.
        let payload: Vec<u8> = (0..4096u32)
            .map(|i| (i.wrapping_mul(13) & 0xFF) as u8)
            .collect();

        let mut rx = Command::new("rx")
            .arg("-c") // CRC-16; rx auto-detects STX vs SOH
            .current_dir(&tmp) // `rx` refuses an absolute path when restricted
            .arg("received.dat")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("failed to spawn rx");

        let mut rx_stdin = rx.stdin.take().unwrap();
        let mut rx_stdout = rx.stdout.take().unwrap();

        let send_result = xmodem_send(
            &mut rx_stdout,
            &mut rx_stdin,
            &payload,
            false,
            false,
            true,
            true, // use_1k
            None,
        )
        .await;
        let _ = rx.wait().await;
        send_result.expect("xmodem_send (1K) against rx -c failed");

        let received = std::fs::read(&out_path).unwrap();
        let stripped: Vec<u8> = {
            let mut v = received.clone();
            while v.last() == Some(&0x1A) {
                v.pop();
            }
            v
        };
        assert_eq!(stripped, payload);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    // ─── XMODEM: real `sx` → our receiver ─────────────────────

    /// Real `sx` → our receiver (128-byte SOH path).  `sx` defaults to
    /// XMODEM with CRC-16 negotiation.  Counterpart to the sender-
    /// direction tests above — catches receive-side regressions a real
    /// sender exposes that our internal duplex round-trip can't.
    #[cfg(unix)]
    #[tokio::test]
    #[ignore]
    async fn test_lrzsz_xmodem_sx_to_us() {
        use std::process::Stdio;
        use tokio::process::Command;

        if Command::new("sx")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map(|s| !s.success())
            .unwrap_or(true)
        {
            panic!("sx (lrzsz) not found on PATH");
        }

        let tmp = std::env::temp_dir()
            .join(format!("xmodem_sx_basic_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let payload: Vec<u8> = (0..512u32)
            .map(|i| (i.wrapping_mul(7) & 0xFF) as u8)
            .collect();
        let payload_path = tmp.join("payload.bin");
        std::fs::write(&payload_path, &payload).unwrap();

        let mut sx = Command::new("sx")
            .arg(&payload_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("failed to spawn sx");

        let mut sx_stdin = sx.stdin.take().unwrap();
        let mut sx_stdout = sx.stdout.take().unwrap();

        let recv_result = xmodem_receive(
            &mut sx_stdout,
            &mut sx_stdin,
            false,
            false,
            true,
        )
        .await;
        let _ = sx.wait().await;
        let (mut received, _) = recv_result.expect("xmodem_receive against sx failed");

        // sx pads with 0x1A; our receiver strips trailing SUB bytes for
        // plain XMODEM (no size info).  Strip any residual 0x1A in case
        // the boundary aligned exactly with the payload length.
        while received.last() == Some(&0x1A) {
            received.pop();
        }
        assert_eq!(received, payload);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Real `sx -k` → our receiver.  Forces sx to emit STX/1024-byte
    /// blocks; validates our receiver auto-detects STX and decodes the
    /// 1K body correctly against a real sender.
    #[cfg(unix)]
    #[tokio::test]
    #[ignore]
    async fn test_lrzsz_xmodem_sx_1k_to_us() {
        use std::process::Stdio;
        use tokio::process::Command;

        if Command::new("sx")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map(|s| !s.success())
            .unwrap_or(true)
        {
            panic!("sx (lrzsz) not found on PATH");
        }

        let tmp = std::env::temp_dir()
            .join(format!("xmodem_sx_1k_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let payload: Vec<u8> = (0..3072u32)
            .map(|i| (i.wrapping_mul(11) & 0xFF) as u8)
            .collect();
        let payload_path = tmp.join("payload.bin");
        std::fs::write(&payload_path, &payload).unwrap();

        let mut sx = Command::new("sx")
            .arg("-k") // force 1K blocks
            .arg(&payload_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("failed to spawn sx -k");

        let mut sx_stdin = sx.stdin.take().unwrap();
        let mut sx_stdout = sx.stdout.take().unwrap();

        let recv_result = xmodem_receive(
            &mut sx_stdout,
            &mut sx_stdin,
            false,
            false,
            true,
        )
        .await;
        let _ = sx.wait().await;
        let (mut received, _) = recv_result.expect("xmodem_receive against sx -k failed");

        while received.last() == Some(&0x1A) {
            received.pop();
        }
        assert_eq!(received, payload);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    // ─── YMODEM: our sender → real `rb` ──────────────────────

    /// Our sender (YMODEM mode) → real `rb`.  Emits block 0 with
    /// filename + size, then data blocks, then end-of-batch.  `rb` is
    /// the YMODEM-batch lrzsz binary; verifies our YMODEM block-0
    /// format is acceptable to a real receiver and that the
    /// end-of-batch handshake completes cleanly.
    #[cfg(unix)]
    #[tokio::test]
    #[ignore]
    async fn test_lrzsz_ymodem_rb_single() {
        use std::process::Stdio;
        use tokio::process::Command;

        if Command::new("rb")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map(|s| !s.success())
            .unwrap_or(true)
        {
            panic!("rb (lrzsz) not found on PATH");
        }

        let tmp = std::env::temp_dir()
            .join(format!("ymodem_rb_single_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let payload: Vec<u8> = (0..600u32)
            .map(|i| (i.wrapping_mul(17) & 0xFF) as u8)
            .collect();
        let header = YmodemHeader {
            filename: "ymodem_test.bin".to_string(),
            size: payload.len() as u64,
            modtime: None,
            mode: None,
        };

        let mut rb = Command::new("rb")
            .current_dir(&tmp)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("failed to spawn rb");

        let mut rb_stdin = rb.stdin.take().unwrap();
        let mut rb_stdout = rb.stdout.take().unwrap();

        let send_result = xmodem_send(
            &mut rb_stdout,
            &mut rb_stdin,
            &payload,
            false,
            false,
            true,
            false,
            Some(header),
        )
        .await;
        let _ = rb.wait().await;
        send_result.expect("xmodem_send (YMODEM) against rb failed");

        let received = std::fs::read(tmp.join("ymodem_test.bin")).unwrap();
        // YMODEM declares size in block 0, so rb truncates exactly —
        // no SUB-strip needed and the comparison is byte-exact.
        assert_eq!(received, payload);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Our sender (YMODEM mode, full metadata) → real `rb`.  Emits
    /// block 0 with the maximum-conformance metadata quartet
    /// (length/modtime/mode/sno) and validates that `rb` not only
    /// accepts the transfer but applies the modtime to the saved
    /// file.  This pins down end-to-end interop with the most
    /// common real-world YMODEM receiver when full metadata is in
    /// play, complementing the size-only path above.
    #[cfg(unix)]
    #[tokio::test]
    #[ignore]
    async fn test_lrzsz_ymodem_rb_full_metadata() {
        use std::process::Stdio;
        use tokio::process::Command;

        if Command::new("rb")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map(|s| !s.success())
            .unwrap_or(true)
        {
            panic!("rb (lrzsz) not found on PATH");
        }

        let tmp = std::env::temp_dir()
            .join(format!("ymodem_rb_meta_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let payload: Vec<u8> = (0..512u32)
            .map(|i| (i.wrapping_mul(13) & 0xFF) as u8)
            .collect();
        // Use a clearly-in-the-past timestamp so we can distinguish
        // it from rb's "use now" fallback (which it would apply if
        // we omitted modtime).  2017-07-14 19:40:00 UTC.
        let target_modtime: u64 = 1_500_000_000;
        let header = YmodemHeader {
            filename: "ymodem_meta.bin".to_string(),
            size: payload.len() as u64,
            modtime: Some(target_modtime),
            mode: Some(0o100644),
        };

        let mut rb = Command::new("rb")
            .current_dir(&tmp)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("failed to spawn rb");

        let mut rb_stdin = rb.stdin.take().unwrap();
        let mut rb_stdout = rb.stdout.take().unwrap();

        let send_result = xmodem_send(
            &mut rb_stdout,
            &mut rb_stdin,
            &payload,
            false,
            false,
            true,
            false,
            Some(header),
        )
        .await;
        let _ = rb.wait().await;
        send_result.expect("xmodem_send (YMODEM full meta) against rb failed");

        let saved_path = tmp.join("ymodem_meta.bin");
        let received = std::fs::read(&saved_path).unwrap();
        assert_eq!(received, payload, "data must round-trip");

        // rb honors block-0 modtime by setting the saved file's
        // mtime — verify it lands within ±1 second of what we sent
        // (filesystem second-granularity tolerance).
        let saved_mtime = std::fs::metadata(&saved_path)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let delta = (saved_mtime - target_modtime as i64).abs();
        assert!(
            delta <= 1,
            "rb saved-file mtime ({}) must match block-0 modtime ({}); delta={}",
            saved_mtime,
            target_modtime,
            delta,
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    // ─── YMODEM: real `sb` → our receiver ─────────────────────

    /// Real `sb` → our receiver.  Validates our auto-detection of
    /// YMODEM via block 0, filename + size extraction, and the size-
    /// based truncation that preserves files ending in 0x1A.  Payload
    /// deliberately ends in 0x1A so a SUB-strip would corrupt it; if
    /// the assertion passes, size-truncation is working.
    ///
    /// The multi-file batch case (`sb file1 file2`) is covered by
    /// `test_lrzsz_ymodem_sb_to_us_batch` below (and deterministically, without
    /// lrzsz, by `test_ymodem_batch_two_files`).
    #[cfg(unix)]
    #[tokio::test]
    #[ignore]
    async fn test_lrzsz_ymodem_sb_to_us_single() {
        use std::process::Stdio;
        use tokio::process::Command;

        if Command::new("sb")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map(|s| !s.success())
            .unwrap_or(true)
        {
            panic!("sb (lrzsz) not found on PATH");
        }

        let tmp = std::env::temp_dir()
            .join(format!("ymodem_sb_single_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        // Payload that ends in 0x1A — tests size-based truncation
        // (YMODEM block 0 declares the exact size).  If the receiver
        // SUB-strips instead, the trailing 0x1A would be lost.
        let mut payload: Vec<u8> = (0..500u32)
            .map(|i| (i.wrapping_mul(19) & 0xFF) as u8)
            .collect();
        payload.push(0x1A);
        payload.push(0x1A);
        let payload_path = tmp.join("ymodem_payload.bin");
        std::fs::write(&payload_path, &payload).unwrap();

        let mut sb = Command::new("sb")
            .arg(&payload_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("failed to spawn sb");

        let mut sb_stdin = sb.stdin.take().unwrap();
        let mut sb_stdout = sb.stdout.take().unwrap();

        let recv_result = xmodem_receive(
            &mut sb_stdout,
            &mut sb_stdin,
            false,
            false,
            true,
        )
        .await;
        let _ = sb.wait().await;
        let (received, meta) = recv_result.expect("xmodem_receive against sb failed");

        assert_eq!(
            received, payload,
            "YMODEM size-truncation should preserve trailing 0x1A bytes"
        );

        // sb populates the full block-0 metadata quartet — surface it
        // through our parser so this test pins the interop contract
        // for the modtime/mode fields, not just the data round-trip.
        let m = meta.expect("sb must emit block-0 metadata");
        assert_eq!(
            m.size,
            Some(payload.len() as u64),
            "block-0 length must match real file size",
        );
        // sb fills modtime from the source file's stat, which we just
        // wrote above — must be a recent value, not 0.
        let modtime = m.modtime.expect("sb must emit modtime");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(
            modtime > 0 && now.saturating_sub(modtime) < 60,
            "sb modtime ({}) must be a recent UNIX timestamp",
            modtime,
        );
        // sb emits the source file's mode; std::fs::write produces
        // 0o644 by default on Linux, possibly modified by umask.
        // Just check that the perm bits are non-zero and within
        // 0o7777.
        let mode = m.mode.expect("sb must emit mode");
        assert!(
            mode != 0 && mode & !0o7777 == 0,
            "sb mode ({:o}) must be a valid permission word",
            mode,
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// The originally-deferred case: `sb file1 file2` → our batch receiver must
    /// recover BOTH files with the sender's block-0 names, exact bytes, and
    /// sizes.  This is the lrzsz ground-truth for the multi-file path;
    /// `test_ymodem_batch_two_files` covers the same logic in CI without lrzsz.
    #[cfg(unix)]
    #[tokio::test]
    #[ignore]
    async fn test_lrzsz_ymodem_sb_to_us_batch() {
        use std::process::Stdio;
        use tokio::process::Command;

        if Command::new("sb")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map(|s| !s.success())
            .unwrap_or(true)
        {
            panic!("sb (lrzsz) not found on PATH");
        }

        let tmp = std::env::temp_dir().join(format!("ymodem_sb_batch_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        // File A: small.  File B: multi-block, ending in 0x1A (exercises
        // size-truncation on a non-first file).
        let data_a = b"first file in the batch".to_vec();
        let mut data_b: Vec<u8> = (0..400u32).map(|i| (i.wrapping_mul(7) & 0xFF) as u8).collect();
        data_b.push(0x1A);
        data_b.push(0x1A);
        let path_a = tmp.join("batch_a.bin");
        let path_b = tmp.join("batch_b.dat");
        std::fs::write(&path_a, &data_a).unwrap();
        std::fs::write(&path_b, &data_b).unwrap();

        let mut sb = Command::new("sb")
            .arg(&path_a)
            .arg(&path_b)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("failed to spawn sb");
        let mut sb_stdin = sb.stdin.take().unwrap();
        let mut sb_stdout = sb.stdout.take().unwrap();

        let recv = xmodem_receive_batch(&mut sb_stdout, &mut sb_stdin, false, false, true).await;
        let _ = sb.wait().await;
        let files = recv.expect("xmodem_receive_batch against sb failed");

        assert_eq!(files.len(), 2, "sb sent two files; both must be received");
        assert_eq!(files[0].filename.as_deref(), Some("batch_a.bin"));
        assert_eq!(files[0].data, data_a, "file A must round-trip exactly");
        assert_eq!(files[1].filename.as_deref(), Some("batch_b.dat"));
        assert_eq!(
            files[1].data, data_b,
            "file B (multi-block, trailing 0x1A) must round-trip exactly via size truncation"
        );
        assert_eq!(files[1].meta.as_ref().and_then(|m| m.size), Some(data_b.len() as u64));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    // ─── lrzsz interop: recorded-wire replay ─────────────────
    //
    // Mirrors the ZMODEM recorded-wire replay in src/zmodem.rs.  The
    // fixtures in `tests/fixtures/xmodem_*.bin` / `ymodem_*.bin` were
    // produced once by `record_lrzsz_xmodem_fixtures` (an `#[ignore]`
    // test that drives real `sx`/`sb`) and are checked in, so these
    // replay tests run in CI on every platform with NO lrzsz needed.
    //
    // Why this catches what the in-process round-trips can't: a pure
    // round-trip uses our sender AND our receiver, so a shared framing
    // bug stays green on both sides.  Replaying bytes a *real* sender
    // emitted exposes any divergence between our decoder and the wire
    // format lrzsz actually produces.  The live `sx`/`sb` `#[ignore]`
    // tests above remain the ground-truth source (and the only cover
    // for our SEND path, which needs an interactive peer); these
    // fixtures lock the RECEIVE path deterministically.
    //
    // Both XMODEM modes are covered: CRC (receiver requests with 'C')
    // and checksum (sender produced 128-byte blocks with a 1-byte
    // sum).  The replay receiver always opens with 'C'; for the
    // checksum fixture its first-block auto-detect (receive_block_body
    // `auto_detect=true`) recognises the sum, locks the session to
    // checksum, and pushes back the stray trailer byte — so a single
    // prefill path decodes both.

    /// Drive `xmodem_receive` against a pre-recorded sender-side byte
    /// stream.  The capture is prefilled into the receiver's reader and
    /// the write half dropped so the receiver sees EOF after the last
    /// byte; our outbound 'C'/NAK/ACK responses are drained and
    /// discarded, since the capture already contains every block the
    /// original sender produced.
    async fn replay_xmodem_capture(
        capture: &[u8],
    ) -> Result<(Vec<u8>, Option<YmodemReceiveMeta>), String> {
        let (mut inbound_writer, mut inbound_reader) =
            tokio::io::duplex(capture.len() + 8192);
        inbound_writer
            .write_all(capture)
            .await
            .expect("prefill inbound");
        drop(inbound_writer);

        let (mut discard_reader, mut outbound_writer) =
            tokio::io::duplex(16 * 1024);
        let drain_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                match discard_reader.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
        });

        let result =
            xmodem_receive(&mut inbound_reader, &mut outbound_writer, false, false, false)
                .await;
        drop(outbound_writer);
        let _ = drain_task.await;
        result
    }

    #[tokio::test]
    async fn test_lrzsz_replay_xmodem_crc() {
        let capture = include_bytes!("../tests/fixtures/xmodem_crc.bin");
        let expected = include_bytes!("../tests/fixtures/xmodem_crc.payload");
        let (mut got, meta) =
            replay_xmodem_capture(capture).await.expect("CRC replay failed");
        while got.last() == Some(&SUB) {
            got.pop();
        }
        assert_eq!(got, expected, "CRC capture must decode to the original payload");
        assert!(meta.is_none(), "plain XMODEM yields no YMODEM block-0 metadata");
    }

    #[tokio::test]
    async fn test_lrzsz_replay_xmodem_checksum() {
        // The receiver opens with 'C'; first-block auto-detect locks it
        // to checksum mode against this real `sx` 1-byte-sum stream.
        let capture = include_bytes!("../tests/fixtures/xmodem_checksum.bin");
        let expected = include_bytes!("../tests/fixtures/xmodem_checksum.payload");
        let (mut got, _) =
            replay_xmodem_capture(capture).await.expect("checksum replay failed");
        while got.last() == Some(&SUB) {
            got.pop();
        }
        assert_eq!(
            got, expected,
            "checksum capture must decode to the original payload"
        );
    }

    #[tokio::test]
    async fn test_lrzsz_replay_xmodem_1k() {
        let capture = include_bytes!("../tests/fixtures/xmodem_1k.bin");
        let expected = include_bytes!("../tests/fixtures/xmodem_1k.payload");
        let (mut got, _) =
            replay_xmodem_capture(capture).await.expect("1K replay failed");
        while got.last() == Some(&SUB) {
            got.pop();
        }
        assert_eq!(got, expected, "STX/1K capture must decode to the original payload");
    }

    #[tokio::test]
    async fn test_lrzsz_replay_ymodem() {
        let capture = include_bytes!("../tests/fixtures/ymodem_single.bin");
        let expected = include_bytes!("../tests/fixtures/ymodem_single.payload");
        let (got, meta) =
            replay_xmodem_capture(capture).await.expect("YMODEM replay failed");
        // YMODEM truncates by the block-0 size, so the trailing 0x1A
        // bytes survive — no SUB stripping, exact compare.
        assert_eq!(got, expected, "YMODEM capture must decode to the original payload");
        assert_eq!(
            meta.expect("YMODEM must surface block-0 metadata").size,
            Some(expected.len() as u64),
            "YMODEM block-0 size must match the payload length",
        );
    }

    // ─── YMODEM batch (multi-file) receive ────────────────────────────────

    /// Frame one 128-byte block: `SOH seq ~seq payload[128] crchi crclo`.
    fn ymodem_frame(seq: u8, payload: &[u8; 128]) -> Vec<u8> {
        let crc = crc16_xmodem(payload);
        let mut v = vec![SOH, seq, !seq];
        v.extend_from_slice(payload);
        v.push((crc >> 8) as u8);
        v.push((crc & 0xFF) as u8);
        v
    }

    /// Build a YMODEM block-0 payload: `filename\0<size>` then NUL fill.
    fn ymodem_block0_payload(name: &str, size: usize) -> [u8; 128] {
        ymodem_block0_payload_bytes(name.as_bytes(), size)
    }

    /// Like `ymodem_block0_payload` but takes the filename as raw bytes, so a
    /// test can build a block 0 with a non-UTF-8 name (`name\0<size>\0…`).
    fn ymodem_block0_payload_bytes(name: &[u8], size: usize) -> [u8; 128] {
        let mut p = [0u8; 128];
        let mut v = Vec::new();
        v.extend_from_slice(name);
        v.push(0);
        v.extend_from_slice(size.to_string().as_bytes());
        p[..v.len()].copy_from_slice(&v);
        p
    }

    /// Assemble the full wire stream a YMODEM batch sender (`sb file1 file2 …`)
    /// emits: per file a block 0 (name + size), its 128-byte data blocks
    /// (padded with SUB), and an EOT — then a single null block 0 to close the
    /// batch.  The receiver reads these in order, so a prefilled stream drives
    /// the whole exchange without a live sender.
    fn build_ymodem_batch_wire(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut wire = Vec::new();
        for (name, data) in files {
            wire.extend(ymodem_frame(0, &ymodem_block0_payload(name, data.len())));
            for (i, chunk) in data.chunks(XMODEM_BLOCK_SIZE).enumerate() {
                let mut payload = [SUB; XMODEM_BLOCK_SIZE];
                payload[..chunk.len()].copy_from_slice(chunk);
                wire.extend(ymodem_frame((i + 1) as u8, &payload));
            }
            wire.push(EOT);
        }
        // End-of-batch: a block 0 whose filename starts with NUL.
        wire.extend(ymodem_frame(0, &[0u8; XMODEM_BLOCK_SIZE]));
        wire
    }

    async fn replay_ymodem_batch(capture: &[u8]) -> Result<Vec<XmodemReceivedFile>, String> {
        let (mut inbound_writer, mut inbound_reader) = tokio::io::duplex(capture.len() + 8192);
        inbound_writer.write_all(capture).await.expect("prefill inbound");
        drop(inbound_writer);
        let (mut discard_reader, mut outbound_writer) = tokio::io::duplex(64 * 1024);
        let drain = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(n) = discard_reader.read(&mut buf).await {
                if n == 0 { break; }
            }
        });
        let result =
            xmodem_receive_batch(&mut inbound_reader, &mut outbound_writer, false, false, false)
                .await;
        drop(outbound_writer);
        let _ = drain.await;
        result
    }

    /// **A NovaTerm-style overstated size still succeeds on one EOT.**
    /// NovaTerm declares CBM blocks x 254, which can exceed what arrives:
    /// 508 declared, 256 received.  A short-file *refusal* broke exactly this
    /// -- NovaTerm answers a NAKed EOT with silence -- so the verify applies
    /// only past 254 bytes short, and here the single EOT is ACKed at once.
    #[tokio::test]
    async fn test_ymodem_novaterm_overstated_size_needs_no_second_eot() {
        let mut wire = ymodem_frame(0, &ymodem_block0_payload("prg.seq", 508));
        wire.extend(ymodem_frame(1, &[0x41; XMODEM_BLOCK_SIZE]));
        wire.extend(ymodem_frame(2, &[0x42; XMODEM_BLOCK_SIZE]));
        wire.push(EOT); // one EOT only, as NovaTerm sends
        wire.extend(ymodem_frame(0, &[0u8; XMODEM_BLOCK_SIZE]));
        let files = replay_ymodem_batch(&wire).await.expect("an overstated size is not an error");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].data.len(), 256);
    }

    /// A file genuinely short of its declared size is verified -- the first
    /// EOT is NAKed -- and accepted once the sender confirms it, as before.
    #[tokio::test]
    async fn test_ymodem_confirmed_short_file_is_verified_then_kept() {
        let mut wire = ymodem_frame(0, &ymodem_block0_payload("short.bin", 1000));
        wire.extend(ymodem_frame(1, &[0x41; XMODEM_BLOCK_SIZE]));
        wire.push(EOT);
        wire.push(EOT); // the confirmation the NAK asked for
        wire.extend(ymodem_frame(0, &[0u8; XMODEM_BLOCK_SIZE]));
        let files = replay_ymodem_batch(&wire).await.expect("kept, not refused");
        assert_eq!(files[0].data.len(), XMODEM_BLOCK_SIZE);
    }

    /// The other half: a *noise* EOT before the declared size is NAKed, the
    /// sender's next block arrives, and the file completes intact.
    #[tokio::test]
    async fn test_ymodem_spurious_eot_before_the_declared_size_recovers() {
        // 384 bytes short at the noise: past the 254 a NovaTerm-style
        // overstatement can account for, so the EOT is verified.
        let mut wire = ymodem_frame(0, &ymodem_block0_payload("whole.bin", 512));
        wire.extend(ymodem_frame(1, &[0x41; XMODEM_BLOCK_SIZE]));
        wire.push(EOT); // noise
        for seq in 2..=4u8 {
            wire.extend(ymodem_frame(seq, &[0x42; XMODEM_BLOCK_SIZE]));
        }
        wire.push(EOT);
        wire.extend(ymodem_frame(0, &[0u8; XMODEM_BLOCK_SIZE])); // end of batch
        let files = replay_ymodem_batch(&wire).await.expect("recovers");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].data.len(), 512, "every block kept");
    }

    /// The regression that was deferred: a multi-file YMODEM batch must yield
    /// every file (name + exact bytes + size), not just the first.  File A is
    /// sub-block-sized; file B spans multiple blocks and holds all byte values
    /// (protocol bytes included) so framing/CRC and per-file size truncation
    /// are both exercised.
    #[tokio::test]
    async fn test_ymodem_batch_two_files() {
        let data_a = b"Alpha file: hello, batch world!".to_vec();
        let data_b: Vec<u8> = (0u8..=255).cycle().take(300).collect();
        let wire = build_ymodem_batch_wire(&[("alpha.txt", &data_a), ("beta.bin", &data_b)]);

        let files = replay_ymodem_batch(&wire).await.expect("batch receive failed");

        assert_eq!(files.len(), 2, "both files in the batch must be received");
        assert_eq!(files[0].filename.as_deref(), Some("alpha.txt"));
        assert_eq!(files[0].data, data_a, "file A bytes must round-trip exactly");
        assert_eq!(files[0].meta.as_ref().and_then(|m| m.size), Some(data_a.len() as u64));
        assert_eq!(files[1].filename.as_deref(), Some("beta.bin"));
        assert_eq!(files[1].data, data_b, "file B (multi-block) bytes must round-trip exactly");
        assert_eq!(files[1].meta.as_ref().and_then(|m| m.size), Some(data_b.len() as u64));
    }

    /// A single-file YMODEM stream through the batch fn must still yield exactly
    /// one file (guards the wrapper's contract and the null-block-0 terminator).
    #[tokio::test]
    async fn test_ymodem_batch_single_file() {
        let data = b"just one file".to_vec();
        let wire = build_ymodem_batch_wire(&[("solo.dat", &data)]);
        let files = replay_ymodem_batch(&wire).await.expect("single-file batch failed");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].filename.as_deref(), Some("solo.dat"));
        assert_eq!(files[0].data, data);
    }

    /// Replay `capture` and keep what the receiver wrote back, for the tests
    /// whose point is a byte the receiver must *not* send.
    async fn replay_ymodem_batch_keeping_replies(
        capture: &[u8],
    ) -> (Result<Vec<XmodemReceivedFile>, String>, Vec<u8>) {
        let (mut inbound_writer, mut inbound_reader) = tokio::io::duplex(capture.len() + 8192);
        inbound_writer.write_all(capture).await.expect("prefill inbound");
        drop(inbound_writer);
        let (mut reply_reader, mut outbound_writer) = tokio::io::duplex(64 * 1024);
        let collect = tokio::spawn(async move {
            let mut out = Vec::new();
            let _ = reply_reader.read_to_end(&mut out).await;
            out
        });
        let result =
            xmodem_receive_batch(&mut inbound_reader, &mut outbound_writer, false, false, false)
                .await;
        drop(outbound_writer);
        (result, collect.await.unwrap())
    }

    /// **An empty batch ends cleanly.**  A sender with nothing to send opens
    /// with the null block 0 itself.  That is the end of the batch, so it is
    /// ACKed and the receive returns no files -- it used to be ACKed *and*
    /// answered with the 'C' that opens a data phase, and the receiver then
    /// waited on a sender that had finished, ending in an error for a batch
    /// that had ended exactly as YMODEM allows.
    #[tokio::test]
    async fn test_ymodem_empty_batch_ends_cleanly_with_no_files() {
        let wire = ymodem_frame(0, &[0u8; XMODEM_BLOCK_SIZE]);
        let (result, replies) = replay_ymodem_batch_keeping_replies(&wire).await;
        let files = result.expect("an empty batch is not an error");
        assert!(files.is_empty(), "nothing was sent, so nothing is received");
        assert_eq!(
            replies.last(),
            Some(&ACK),
            "the null block 0 is ACKed and is the last thing said -- no data-phase 'C' \
             after it; replies were {:02X?}",
            replies
        );
    }

    /// Frame one 1024-byte block: `STX seq ~seq payload[1024] crchi crclo`.
    fn ymodem_frame_1k(seq: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; XMODEM_1K_BLOCK_SIZE];
        p[..payload.len()].copy_from_slice(payload);
        let crc = crc16_xmodem(&p);
        let mut v = vec![STX, seq, !seq];
        v.extend_from_slice(&p);
        v.push((crc >> 8) as u8);
        v.push((crc & 0xFF) as u8);
        v
    }

    /// **Block 0 framed as a 1K STX block is still block 0.**  Forsberg fixes
    /// it at 128 bytes, but a sender that frames everything as 1K sends it as
    /// STX, and the fields are NUL-terminated so the size changes nothing.
    /// Both places a block 0 is read are covered -- the first file's and the
    /// one between files -- since they are separate code.
    #[tokio::test]
    async fn test_ymodem_block_zero_framed_as_stx_is_accepted() {
        let data_a = b"first file, 1K block 0".to_vec();
        let data_b: Vec<u8> = (0u8..=255).cycle().take(1100).collect();
        let mut wire = ymodem_frame_1k(0, &ymodem_block0_payload("one.txt", data_a.len()));
        wire.extend(ymodem_frame_1k(1, &data_a));
        wire.push(EOT);
        wire.extend(ymodem_frame_1k(0, &ymodem_block0_payload("two.bin", data_b.len())));
        wire.extend(ymodem_frame_1k(1, &data_b[..1024]));
        wire.extend(ymodem_frame_1k(2, &data_b[1024..]));
        wire.push(EOT);
        wire.extend(ymodem_frame_1k(0, &[]));
        let files = replay_ymodem_batch(&wire).await.expect("an STX block 0 must be accepted");
        assert_eq!(files.len(), 2, "both files, each announced by an STX block 0");
        assert_eq!(files[0].filename.as_deref(), Some("one.txt"));
        assert_eq!(files[0].data, data_a, "truncated to the size the STX block 0 declared");
        assert_eq!(files[1].filename.as_deref(), Some("two.bin"));
        assert_eq!(files[1].data, data_b);
    }

    /// **`max_retries = N` resends N times** (`tnio::retries_exhausted`).  The
    /// sender used to give up after N transmissions -- N - 1 resends -- while
    /// every receiver and the manual said N.  Driven through block 0 because
    /// it takes the budget as a parameter; the data-block loop applies the
    /// same call to the configured value.
    #[tokio::test]
    async fn test_xmodem_sender_resends_max_retries_times() {
        let hdr = YmodemHeader { filename: "r.bin".into(), size: 1, modtime: None, mode: None };
        for max_retries in [0usize, 1, 3] {
            // A receiver that refuses everything, with NAKs to spare.
            let mut reader = std::io::Cursor::new(vec![NAK; 32]);
            let mut writer: Vec<u8> = Vec::new();
            let mut state = ReadState::default();
            let r = send_ymodem_block_zero(
                &mut reader, &mut writer, &hdr, TransferMode::Crc16, false, 1, max_retries, false, &mut state,
            )
            .await;
            assert!(r.is_err(), "a receiver that only NAKs is given up on");
            let sent = writer.len() / (3 + XMODEM_BLOCK_SIZE + 2);
            assert_eq!(
                sent,
                max_retries + 1,
                "max_retries = {max_retries}: the first send plus {max_retries} resends"
            );
        }
    }

    /// Regression for the review finding: a mid-batch file whose block-0 name
    /// is NOT valid UTF-8 must still be received (with `filename == None`, so
    /// the caller names it) — it must NOT be mistaken for the null-block-0
    /// terminator, which would silently drop it and every later file.
    #[tokio::test]
    async fn test_ymodem_batch_non_utf8_middle_name() {
        let data_a = b"first".to_vec();
        let data_b = b"second file's bytes".to_vec();
        let data_c = b"third".to_vec();
        // Hand-build: A (ascii), B with a Latin-1 name (0xE9 = é, invalid UTF-8),
        // C (ascii), then the null terminator.
        let mut wire = Vec::new();
        wire.extend(ymodem_frame(0, &ymodem_block0_payload("a.txt", data_a.len())));
        wire.extend(ymodem_frame(1, &{
            let mut p = [SUB; XMODEM_BLOCK_SIZE];
            p[..data_a.len()].copy_from_slice(&data_a);
            p
        }));
        wire.push(EOT);
        wire.extend(ymodem_frame(0, &ymodem_block0_payload_bytes(b"caf\xe9.txt", data_b.len())));
        wire.extend(ymodem_frame(1, &{
            let mut p = [SUB; XMODEM_BLOCK_SIZE];
            p[..data_b.len()].copy_from_slice(&data_b);
            p
        }));
        wire.push(EOT);
        wire.extend(ymodem_frame(0, &ymodem_block0_payload("c.txt", data_c.len())));
        wire.extend(ymodem_frame(1, &{
            let mut p = [SUB; XMODEM_BLOCK_SIZE];
            p[..data_c.len()].copy_from_slice(&data_c);
            p
        }));
        wire.push(EOT);
        wire.extend(ymodem_frame(0, &[0u8; XMODEM_BLOCK_SIZE]));

        let files = replay_ymodem_batch(&wire).await.expect("batch failed");
        assert_eq!(files.len(), 3, "the non-UTF-8-named file must not truncate the batch");
        assert_eq!(files[0].filename.as_deref(), Some("a.txt"));
        assert_eq!(files[1].filename, None, "non-UTF-8 name decodes to None, file still received");
        assert_eq!(files[1].data, data_b, "the non-UTF-8-named file's data must survive");
        assert_eq!(files[2].filename.as_deref(), Some("c.txt"));
        assert_eq!(files[2].data, data_c);
    }

    /// A 3-file batch where a NON-first file ends in 0x1A — proves per-file
    /// size truncation runs for files 2..N (not just file 1), in CI.
    #[tokio::test]
    async fn test_ymodem_batch_three_files_trailing_sub() {
        let data_a = b"alpha".to_vec();
        let data_b = vec![0x1A_u8; 40]; // all-SUB payload; size truncation must keep them
        let data_c: Vec<u8> = (0u8..=255).cycle().take(200).collect();
        let wire = build_ymodem_batch_wire(&[
            ("a.bin", &data_a),
            ("b.bin", &data_b),
            ("c.bin", &data_c),
        ]);
        let files = replay_ymodem_batch(&wire).await.expect("3-file batch failed");
        assert_eq!(files.len(), 3);
        assert_eq!(files[1].data, data_b, "file 2's trailing 0x1A must survive via size truncation");
        assert_eq!(files[2].data, data_c);
    }

    /// The batch file-count cap (MAX_BATCH_FILES) must bound an unterminated /
    /// hostile stream rather than accumulate files without limit.
    #[tokio::test]
    async fn test_ymodem_batch_file_count_cap() {
        // MAX_BATCH_FILES + 1 tiny (empty) files, no early terminator.
        let names: Vec<String> = (0..=MAX_BATCH_FILES).map(|i| format!("f{i}.dat")).collect();
        let files: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &[][..])).collect();
        let wire = build_ymodem_batch_wire(&files);
        let err = replay_ymodem_batch(&wire)
            .await
            .expect_err("a batch over the file-count cap must be rejected");
        assert!(
            err.contains("file-count"),
            "must reject for the file-count cap specifically, got: {err}"
        );
    }

    /// Between files, one CAN is line noise and two are the sender's cancel,
    /// as everywhere else.  One ended the batch, and it was called a success.
    #[tokio::test]
    async fn test_a_can_between_files_needs_a_second_one() {
        let one = |name: &str, body: &[u8]| {
            let mut p = [SUB; XMODEM_BLOCK_SIZE];
            p[..body.len()].copy_from_slice(body);
            let mut w = ymodem_frame(0, &ymodem_block0_payload(name, body.len()));
            w.extend(ymodem_frame(1, &p));
            w.push(EOT);
            w
        };
        let mut wire = one("a.txt", b"first");
        wire.push(CAN);
        wire.extend(one("b.txt", b"second"));
        let files = replay_ymodem_batch(&wire).await.expect("noise is not a cancel");
        assert_eq!(files.len(), 2, "one noise byte dropped the rest of the batch");

        let mut wire = one("a.txt", b"first");
        wire.extend([CAN, CAN]);
        let e = replay_ymodem_batch(&wire).await.expect_err("a cancelled batch is not a success");
        assert!(e.contains("cancelled by sender"), "{e}");
    }

    /// A corrupt inter-file block 0 (bad CRC) with no following retransmit must
    /// end the batch gracefully — keeping the already-received files — rather
    /// than hang or drop file 1.  Exercises the give-up side of the bounded
    /// inter-file NAK-retry (the recovery side mirrors the first-file block-0
    /// retry, which `test_ymodem_receive_block_zero_crc_error_recovery` covers).
    #[tokio::test]
    async fn test_ymodem_batch_corrupt_interfile_block0_ends_gracefully() {
        let data_a = b"the first file survives".to_vec();
        let mut wire = Vec::new();
        wire.extend(ymodem_frame(0, &ymodem_block0_payload("a.txt", data_a.len())));
        wire.extend(ymodem_frame(1, &{
            let mut p = [SUB; XMODEM_BLOCK_SIZE];
            p[..data_a.len()].copy_from_slice(&data_a);
            p
        }));
        wire.push(EOT);
        // A would-be file 2 block 0 with valid framing but a flipped CRC byte,
        // and nothing after it (no retransmit) → receiver NAKs, re-reads, hits
        // EOF, and ends the batch keeping file 1.
        let mut bad = ymodem_frame(0, &ymodem_block0_payload("b.txt", 5));
        *bad.last_mut().unwrap() ^= 0xFF;
        wire.extend(bad);

        let files = replay_ymodem_batch(&wire)
            .await
            .expect("batch should end gracefully, not error");
        assert_eq!(files.len(), 1, "file 1 must survive a corrupt inter-file block 0");
        assert_eq!(files[0].filename.as_deref(), Some("a.txt"));
        assert_eq!(files[0].data, data_a);
    }

    /// **A file the sender was told had arrived survives a later file's
    /// failure.**  File 1 is ACKed at its EOT -- from there the sender counts
    /// it delivered -- and file 2 is cancelled mid-data.  The receive still
    /// fails, and says why, but file 1 comes back with the error rather than
    /// being dropped with it; the file in flight does not.
    #[tokio::test]
    async fn test_ymodem_batch_keeps_confirmed_files_when_a_later_file_fails() {
        let data_a = b"confirmed before the failure".to_vec();
        let mut wire = build_ymodem_batch_wire(&[("a.txt", &data_a)]);
        // Drop the end-of-batch block 0 the builder appended: file 2 follows.
        wire.truncate(wire.len() - (3 + XMODEM_BLOCK_SIZE + 2));
        wire.extend(ymodem_frame(0, &ymodem_block0_payload("b.txt", 300)));
        wire.extend(ymodem_frame(1, &[0x42; XMODEM_BLOCK_SIZE]));
        wire.extend([CAN, CAN]);

        let (mut inbound_writer, mut inbound_reader) = tokio::io::duplex(wire.len() + 8192);
        inbound_writer.write_all(&wire).await.expect("prefill inbound");
        drop(inbound_writer);
        let (mut discard_reader, mut outbound_writer) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while discard_reader.read(&mut buf).await.unwrap_or(0) > 0 {}
        });
        let got = xmodem_receive_batch_keeping(
            &mut inbound_reader, &mut outbound_writer, false, false, false,
        )
        .await;

        let error = got.error.as_deref().expect("the batch failed, and must say so");
        assert!(error.contains("cancelled"), "the cancel is the reason, got: {error}");
        assert_eq!(got.files.len(), 1, "file 1 kept, file 2 (unconfirmed) not");
        assert_eq!(got.files[0].filename.as_deref(), Some("a.txt"));
        assert_eq!(got.files[0].data, data_a);

        // And the caller's split: files to save, then the error to report.
        let (files, error) = got.into_parts().expect("there is something to save");
        assert_eq!(files.len(), 1);
        assert!(error.is_some());
    }

    /// Receive from a sender that waits for a given byte before each send, as
    /// a real one does.  Returns the result and every byte the receiver sent.
    async fn receive_from_steps(steps: Vec<(u8, Vec<u8>)>) -> (BatchReceipt<XmodemReceivedFile>, Vec<u8>) {
        let (mut to_rx, mut rx_in) = tokio::io::duplex(64 * 1024);
        let (mut rx_out, mut from_rx) = tokio::io::duplex(64 * 1024);
        let sender = tokio::spawn(async move {
            let mut heard = Vec::new();
            for (want, send) in steps {
                loop {
                    let Ok(b) = from_rx.read_u8().await else { return heard };
                    heard.push(b);
                    if b == want {
                        break;
                    }
                }
                to_rx.write_all(&send).await.unwrap();
            }
            while let Ok(b) = from_rx.read_u8().await {
                heard.push(b);
            }
            heard
        });
        let got = xmodem_receive_batch_keeping(&mut rx_in, &mut rx_out, false, false, false).await;
        drop(rx_out);
        (got, sender.await.unwrap())
    }

    fn padded(data: &[u8]) -> [u8; XMODEM_BLOCK_SIZE] {
        let mut p = [SUB; XMODEM_BLOCK_SIZE];
        p[..data.len()].copy_from_slice(data);
        p
    }

    /// A block 0 whose *header* is hit is recovered like one whose body is:
    /// for the first file, where the batch went on as plain XMODEM with its
    /// name and every later file lost, and between files, where the rest of
    /// the damaged block ended the batch.
    #[tokio::test(start_paused = true)]
    async fn test_ymodem_recovers_a_damaged_block_zero_header() {
        let (a, b) = (b"alpha\x1a\x1a".to_vec(), b"bravo".to_vec());
        let b0 = |name: &str, len| ymodem_frame(0, &ymodem_block0_payload(name, len));
        let hit = |mut frame: Vec<u8>| {
            frame[1] = 0x40;
            frame
        };
        let (got, _) = receive_from_steps(vec![
            (CRC_REQUEST, hit(b0("a.txt", a.len()))),
            (NAK, b0("a.txt", a.len())),
            (CRC_REQUEST, ymodem_frame(1, &padded(&a))),
            (ACK, vec![EOT]),
            (CRC_REQUEST, hit(b0("b.txt", b.len()))),
            (NAK, b0("b.txt", b.len())),
            (CRC_REQUEST, ymodem_frame(1, &padded(&b))),
            (ACK, vec![EOT]),
            (CRC_REQUEST, ymodem_frame(0, &[0u8; XMODEM_BLOCK_SIZE])),
        ])
        .await;
        assert_eq!(got.error, None);
        let files: Vec<_> = got.files.iter().map(|f| (f.filename.as_deref(), f.data.clone())).collect();
        assert_eq!(files, vec![(Some("a.txt"), a), (Some("b.txt"), b)]);
    }

    /// Between files, a stray byte and an EOT sent again are not the end of
    /// the batch.
    #[tokio::test(start_paused = true)]
    async fn test_ymodem_batch_survives_a_stray_byte_and_a_repeated_eot() {
        let b0 = |name: &str| ymodem_frame(0, &ymodem_block0_payload(name, 3));
        let mut noisy = vec![b'~'];
        noisy.extend(b0("b.txt"));
        let (got, heard) = receive_from_steps(vec![
            (CRC_REQUEST, b0("a.txt")),
            (CRC_REQUEST, ymodem_frame(1, &padded(b"aaa"))),
            (ACK, vec![EOT]),
            (CRC_REQUEST, vec![EOT]),
            (CRC_REQUEST, noisy),
            (CRC_REQUEST, ymodem_frame(1, &padded(b"bbb"))),
            (ACK, vec![EOT]),
            (CRC_REQUEST, ymodem_frame(0, &[0u8; XMODEM_BLOCK_SIZE])),
        ])
        .await;
        assert_eq!(got.error, None);
        assert_eq!(got.files.len(), 2, "the batch ended early; sent {heard:02X?}");
    }

    /// A damaged block 0 draws one NAK and no `C` behind it: the sender took
    /// the pair as two requests and ran one ACK ahead from then on.
    #[tokio::test(start_paused = true)]
    async fn test_a_bad_block_zero_draws_one_request() {
        let mut bad = ymodem_frame(0, &ymodem_block0_payload("a.txt", 3));
        *bad.last_mut().unwrap() ^= 0xFF;
        let (got, heard) = receive_from_steps(vec![
            (CRC_REQUEST, bad),
            (NAK, ymodem_frame(0, &ymodem_block0_payload("a.txt", 3))),
            (CRC_REQUEST, ymodem_frame(1, &padded(b"aaa"))),
            (ACK, vec![EOT]),
            (CRC_REQUEST, ymodem_frame(0, &[0u8; XMODEM_BLOCK_SIZE])),
        ])
        .await;
        assert_eq!(got.error, None);
        assert_eq!(heard, [CRC_REQUEST, NAK, ACK, CRC_REQUEST, ACK, ACK, CRC_REQUEST, ACK]);
    }

    /// Bytes that start nothing cost no attempt and draw no request.
    #[tokio::test(start_paused = true)]
    async fn test_stray_bytes_do_not_spend_the_negotiation() {
        let _lock = crate::config::CONFIG_TEST_LOCK.lock().await;
        let (mut to_rx, mut rx_in) = tokio::io::duplex(4096);
        let (mut rx_out, mut from_rx) = tokio::io::duplex(4096);
        let sender = tokio::spawn(async move {
            assert_eq!(from_rx.read_u8().await.unwrap(), CRC_REQUEST);
            for _ in 0..40 {
                to_rx.write_u8(b'x').await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            let quiet = tokio::time::timeout(std::time::Duration::from_millis(1), from_rx.read_u8()).await;
            assert!(quiet.is_err(), "a stray byte drew a request: {quiet:?}");
            to_rx.write_all(&ymodem_frame(1, &padded(b"data"))).await.unwrap();
            assert_eq!(from_rx.read_u8().await.unwrap(), ACK);
            to_rx.write_u8(EOT).await.unwrap();
            assert_eq!(from_rx.read_u8().await.unwrap(), NAK);
            to_rx.write_u8(EOT).await.unwrap();
            assert_eq!(from_rx.read_u8().await.unwrap(), ACK);
        });
        let got = xmodem_receive_batch_keeping(&mut rx_in, &mut rx_out, false, false, false).await;
        assert_eq!(got.error, None);
        assert_eq!(got.files[0].data, b"data");
        sender.await.unwrap();
    }

    /// The checksum fallback comes at two thirds of the wait whatever the
    /// retry interval, and the wait is the configured one.
    #[tokio::test(start_paused = true)]
    async fn test_a_long_retry_interval_keeps_the_checksum_fallback() {
        let _lock = crate::config::CONFIG_TEST_LOCK.lock().await;
        let saved = crate::config::swap_config_for_test(Some(crate::config::Config {
            xmodem_negotiation_timeout: 45,
            xmodem_negotiation_retry_interval: 60,
            xmodem_max_retries: 1,
            ..crate::config::Config::default()
        }));
        let start = tokio::time::Instant::now();
        let (got, heard) = receive_from_steps(vec![]).await;
        crate::config::swap_config_for_test(saved);
        assert!(got.error.is_some());
        assert_eq!(heard, vec![CRC_REQUEST, NAK]);
        assert_eq!(start.elapsed().as_secs(), 45);
    }

    /// With the default times no request follows another sooner than the
    /// interval: 'C' at 0, 7, 14 and 21 s, then NAK from 30 s.
    #[tokio::test(start_paused = true)]
    async fn test_the_checksum_fallback_is_not_close_behind_a_c() {
        let _lock = crate::config::CONFIG_TEST_LOCK.lock().await;
        let saved = crate::config::swap_config_for_test(Some(crate::config::Config::default()));
        let (_to_rx, mut rx_in) = tokio::io::duplex(64);
        let (mut rx_out, mut from_rx) = tokio::io::duplex(64);
        let start = tokio::time::Instant::now();
        let heard = tokio::spawn(async move {
            let mut heard = Vec::new();
            while let Ok(b) = from_rx.read_u8().await {
                heard.push((start.elapsed().as_secs(), b));
            }
            heard
        });
        let got = xmodem_receive_batch_keeping(&mut rx_in, &mut rx_out, false, false, false).await;
        drop(rx_out);
        crate::config::swap_config_for_test(saved);
        assert!(got.error.is_some());
        let c = CRC_REQUEST;
        assert_eq!(heard.await.unwrap(), [(0, c), (7, c), (14, c), (21, c), (30, NAK), (37, NAK), (44, NAK)]);

        // Noise that reads as an early EOT moves the clock: still no NAK close
        // behind the 'C' that follows it.
        let saved = crate::config::swap_config_for_test(Some(crate::config::Config::default()));
        let (mut to_rx, mut rx_in) = tokio::io::duplex(64);
        let (mut rx_out, mut from_rx) = tokio::io::duplex(64);
        let start = tokio::time::Instant::now();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(21_500)).await;
            to_rx.write_all(&[EOT]).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        });
        let heard = tokio::spawn(async move {
            let mut heard = Vec::new();
            while let Ok(b) = from_rx.read_u8().await {
                heard.push((start.elapsed().as_secs(), b));
            }
            heard
        });
        let _ = xmodem_receive_batch_keeping(&mut rx_in, &mut rx_out, false, false, false).await;
        drop(rx_out);
        crate::config::swap_config_for_test(saved);
        assert_eq!(heard.await.unwrap()[4..], [(21, NAK), (28, c), (35, NAK), (42, NAK)]);
    }

    /// A batch over the total limit ends, and keeps the files before it.
    #[tokio::test]
    async fn test_ymodem_batch_total_size_is_limited() {
        let data = vec![b'x'; 300];
        let wire = build_ymodem_batch_wire(&[("a.txt", &data), ("b.txt", &data), ("c.txt", &data)]);
        for (limit, kept) in [(900, 3), (700, 2)] {
            crate::tnio::TEST_BATCH_BYTES.set(limit + 128); // the last block's padding
            let mut reader = &wire[..];
            let mut out = Vec::new();
            let got = xmodem_receive_batch_keeping(&mut reader, &mut out, false, false, false).await;
            crate::tnio::TEST_BATCH_BYTES.set(crate::tnio::MAX_BATCH_BYTES);
            assert_eq!(got.files.len(), kept, "{:?}", got.error);
            assert_eq!(got.error.is_some(), kept < 3);
            if kept < 3 {
                assert_eq!(got.error.as_deref(), Some(crate::tnio::BATCH_TOO_BIG));
                assert!(out.ends_with(&[CAN, CAN, CAN]));
            }
        }
    }

    /// `into_parts` is an `Err` only when a failed batch saved nothing, so
    /// the Upload menu's ordinary failure path is unchanged for that case.
    #[test]
    fn test_batch_receipt_into_parts() {
        let failed: BatchReceipt<u8> = BatchReceipt { files: vec![], error: Some("x".into()) };
        assert_eq!(failed.into_parts().unwrap_err(), "x");
        let partial = BatchReceipt { files: vec![1u8], error: Some("x".into()) };
        assert_eq!(partial.into_parts().unwrap(), (vec![1], Some("x".to_string())));
        let clean = BatchReceipt { files: vec![1u8], error: None };
        assert_eq!(clean.into_parts().unwrap(), (vec![1], None));
    }

    /// Drive `xmodem_send` (one 128-byte block) against a lock-step receiver:
    /// `C`, ACK the block, and answer the sender's EOT with `eot_reply`.
    /// Lock-step rather than prefilled, because the sender purges whatever
    /// is waiting before its first block and would eat a scripted reply.
    async fn send_with_eot_reply(eot_reply: &[u8]) -> Result<(), String> {
        let (sender_half, peer_half) = tokio::io::duplex(64 * 1024);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let (mut peer_read, mut peer_write) = tokio::io::split(peer_half);
        let reply = eot_reply.to_vec();
        let peer = tokio::spawn(async move {
            peer_write.write_all(&[CRC_REQUEST]).await.unwrap();
            let mut block = [0u8; 3 + XMODEM_BLOCK_SIZE + 2];
            peer_read.read_exact(&mut block).await.unwrap();
            assert_eq!(block[0], SOH);
            peer_write.write_all(&[ACK]).await.unwrap();
            let mut eot = [0u8; 1];
            peer_read.read_exact(&mut eot).await.unwrap();
            assert_eq!(eot[0], EOT);
            peer_write.write_all(&reply).await.unwrap();
            // Hold the line open: a sender still waiting must time out on
            // its own clock, not see an EOF it would report instead.
            let mut rest = [0u8; 64];
            while peer_read.read(&mut rest).await.unwrap_or(0) > 0 {}
        });
        let result =
            xmodem_send(&mut send_read, &mut send_write, b"short", false, false, false, false, None)
                .await;
        drop(send_write);
        peer.abort();
        result
    }

    /// **A receiver cancelling at EOT has not accepted the file.**  Any byte
    /// but NAK used to read as an ACK there, CAN CAN included, so a receiver
    /// that discarded the file was reported as a completed send.
    #[tokio::test(start_paused = true)]
    async fn test_xmodem_send_fails_when_eot_is_answered_with_can_can() {
        let result = send_with_eot_reply(&[CAN, CAN]).await;
        let err = result.expect_err("CAN CAN at EOT is a cancel, not an ACK");
        assert!(err.contains("cancelled"), "got: {err}");
    }

    /// The tolerance it replaced still holds: a single CAN is line noise and
    /// the ACK after it completes the send, and a stray byte from a vintage
    /// receiver still counts as acceptance.
    #[tokio::test(start_paused = true)]
    async fn test_xmodem_send_eot_still_tolerates_noise_and_stray_bytes() {
        send_with_eot_reply(&[CAN, ACK])
            .await
            .expect("one CAN then ACK is a completed send");
        send_with_eot_reply(&[0x55])
            .await
            .expect("a stray byte at EOT is still taken as acceptance");
        // A lone CAN with nothing after it was acceptance before the CAN×2
        // rule arrived, and stays so: refusing it reports a send the
        // receiver may have finished as failed.
        send_with_eot_reply(&[CAN])
            .await
            .expect("a lone CAN then silence is taken as acceptance, as it always was");
    }

    /// **A lone CAN at EOT is answered within the pair window, not the block
    /// timeout.**  It was accepted at once before the CAN×2 rule; waiting the
    /// whole `xmodem_block_timeout` for a second CAN that a cancelling
    /// receiver would have sent back to back put a stall in front of every
    /// such success.  A line that drops after the lone CAN is acceptance too,
    /// as it was.
    #[tokio::test(start_paused = true)]
    async fn test_a_lone_can_at_eot_is_accepted_without_the_block_timeout() {
        let started = tokio::time::Instant::now();
        send_with_eot_reply(&[CAN]).await.expect("a lone CAN is acceptance");
        let waited = started.elapsed();
        assert!(
            waited < std::time::Duration::from_millis(EOT_CAN_PAIR_MS + 500),
            "a lone CAN waited {waited:?}"
        );
        send_with_eot_reply_then_hang_up(&[CAN])
            .await
            .expect("a lone CAN then a dropped line is acceptance, as it always was");
    }

    /// `send_with_eot_reply`, but the receiver closes the line after its reply.
    async fn send_with_eot_reply_then_hang_up(eot_reply: &[u8]) -> Result<(), String> {
        let (sender_half, peer_half) = tokio::io::duplex(64 * 1024);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let reply = eot_reply.to_vec();
        let peer = tokio::spawn(async move {
            let (mut peer_read, mut peer_write) = tokio::io::split(peer_half);
            peer_write.write_all(&[CRC_REQUEST]).await.unwrap();
            let mut block = [0u8; 3 + XMODEM_BLOCK_SIZE + 2];
            peer_read.read_exact(&mut block).await.unwrap();
            peer_write.write_all(&[ACK]).await.unwrap();
            let mut eot = [0u8; 1];
            peer_read.read_exact(&mut eot).await.unwrap();
            assert_eq!(eot[0], EOT);
            peer_write.write_all(&reply).await.unwrap();
            // Both halves dropped here: the sender reads EOF next.
        });
        let result =
            xmodem_send(&mut send_read, &mut send_write, b"short", false, false, false, false, None)
                .await;
        peer.await.unwrap();
        result
    }

    /// **A `'C'` read as the EOT reply is the end-of-batch prompt, and is not
    /// waited for twice.**  After a lone CAN (or from a receiver that skips
    /// the ACK) the YMODEM receiver's `'C'` arrived where the EOT reply was
    /// being read; the end-of-batch handshake then waited a whole block
    /// timeout for a `'C'` already consumed and never sent the empty block 0
    /// that tells the receiver the batch is over.
    #[tokio::test(start_paused = true)]
    async fn test_a_c_read_as_the_eot_reply_still_ends_the_ymodem_batch() {
        let (sender_half, peer_half) = tokio::io::duplex(64 * 1024);
        let (mut send_read, mut send_write) = tokio::io::split(sender_half);
        let peer = tokio::spawn(async move {
            let (mut peer_read, mut peer_write) = tokio::io::split(peer_half);
            let mut block = [0u8; 3 + XMODEM_BLOCK_SIZE + 2];
            // Block 0 (the header), then the data block, each prompted by 'C'.
            peer_write.write_all(&[CRC_REQUEST]).await.unwrap();
            peer_read.read_exact(&mut block).await.unwrap();
            assert_eq!((block[0], block[1]), (SOH, 0));
            peer_write.write_all(&[ACK, CRC_REQUEST]).await.unwrap();
            peer_read.read_exact(&mut block).await.unwrap();
            assert_eq!((block[0], block[1]), (SOH, 1));
            peer_write.write_all(&[ACK]).await.unwrap();
            let mut eot = [0u8; 1];
            peer_read.read_exact(&mut eot).await.unwrap();
            assert_eq!(eot[0], EOT);
            peer_write.write_all(&[CAN, CRC_REQUEST]).await.unwrap();
            // The empty block 0 must follow, well inside a block timeout.
            tokio::time::timeout(std::time::Duration::from_secs(2), peer_read.read_exact(&mut block))
                .await
                .expect("the end-of-batch block 0 arrived")
                .unwrap();
            assert_eq!((block[0], block[1], block[2]), (SOH, 0, 0xFF));
            assert!(block[3..3 + XMODEM_BLOCK_SIZE].iter().all(|&b| b == 0));
            peer_write.write_all(&[ACK]).await.unwrap();
        });
        let header = YmodemHeader { filename: "A.TXT".into(), size: 5, modtime: None, mode: None };
        let result =
            xmodem_send(&mut send_read, &mut send_write, b"short", false, false, false, false, Some(header))
                .await;
        peer.await.unwrap();
        result.expect("the send completes");
    }

    /// **A declared size is compared as the `u64` it was parsed as.**  The
    /// old `size as usize` wraps 4 GiB + 10 to 10 on a 32-bit build, and a
    /// 300-byte file would be cut to its first 10 bytes.  A 64-bit host
    /// cannot wrap, so this pins the helper's answer: past the data, no
    /// truncation at all.
    #[test]
    fn test_a_size_past_4_gib_never_truncates_a_short_file() {
        assert_eq!(size_truncation_target(4_294_967_306, 300), None);
        assert_eq!(size_truncation_target(10, 300), Some(10));
        assert_eq!(size_truncation_target(300, 300), Some(300));
        assert_eq!(size_truncation_target(301, 300), None);
        let meta = Some(YmodemReceiveMeta { size: Some(4_294_967_306), ..Default::default() });
        let mut data = vec![0x41u8; 300];
        data.push(SUB);
        assert_eq!(finalize_received_file(data, &meta, false), vec![0x41u8; 300]);
    }

    /// Capture the wire bytes a real `sx` emits for a plain-XMODEM
    /// transfer.  Hand-rolls the lock-step receiver side (send the mode
    /// trigger, then ACK each block) so we can force checksum mode
    /// (trigger = NAK) as well as CRC (trigger = 'C') — our production
    /// `xmodem_receive` always opens with 'C', so it can't elicit a
    /// checksum stream from `sx`.  `extra_args` lets `-k` force 1K/STX
    /// blocks.  Returns only the sender → receiver bytes (what replay
    /// feeds back in).
    #[cfg(unix)]
    async fn capture_plain_xmodem(
        extra_args: &[&str],
        trigger: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        use std::process::Stdio;
        use tokio::process::Command;

        let tmp = std::env::temp_dir().join(format!(
            "xmodem_rec_{:02x}_{}",
            trigger,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let payload_path = tmp.join("payload.bin");
        std::fs::write(&payload_path, payload).unwrap();

        let mut cmd = Command::new("sx");
        for a in extra_args {
            cmd.arg(a);
        }
        let mut sx = cmd
            .arg(&payload_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("failed to spawn sx");

        let mut sx_stdin = sx.stdin.take().unwrap();
        let mut sx_stdout = sx.stdout.take().unwrap();

        let trailer_len = if trigger == CRC_REQUEST { 2 } else { 1 };
        let mut captured: Vec<u8> = Vec::new();

        // Request the mode; sx (stop-and-wait) sends block 1 in response.
        sx_stdin.write_all(&[trigger]).await.expect("send trigger");

        let mut hdr = [0u8; 1];
        loop {
            sx_stdout.read_exact(&mut hdr).await.expect("read header");
            captured.push(hdr[0]);
            match hdr[0] {
                EOT => {
                    // Mirror xmodem_receive's NAK-first-EOT: NAK the first
                    // EOT so `sx` resends it, and capture that confirming
                    // EOT into the fixture.  Without it the one-EOT capture
                    // would no longer satisfy the (now NAK-first) replay
                    // receiver, which reads a second EOT before finishing.
                    sx_stdin.write_all(&[NAK]).await.expect("nak first eot");
                    sx_stdout.read_exact(&mut hdr).await.expect("read confirming eot");
                    assert_eq!(hdr[0], EOT, "sx should resend EOT after a NAK");
                    captured.push(hdr[0]);
                    sx_stdin.write_all(&[ACK]).await.expect("ack eot");
                    break;
                }
                SOH | STX => {
                    let block_size = if hdr[0] == STX {
                        XMODEM_1K_BLOCK_SIZE
                    } else {
                        XMODEM_BLOCK_SIZE
                    };
                    // num + ~num + data + trailer
                    let mut rest = vec![0u8; 2 + block_size + trailer_len];
                    sx_stdout
                        .read_exact(&mut rest)
                        .await
                        .expect("read block body");
                    captured.extend_from_slice(&rest);
                    sx_stdin.write_all(&[ACK]).await.expect("ack block");
                }
                other => panic!("unexpected header byte 0x{:02X} from sx", other),
            }
        }

        let _ = sx.wait().await;
        let _ = std::fs::remove_dir_all(&tmp);
        captured
    }

    /// Refresh the checked-in lrzsz XMODEM/YMODEM fixtures.  Two-step
    /// opt-in mirrors the ZMODEM recorder: `#[ignore]` keeps it off the
    /// default pass, and the env-var keeps it off bulk `--ignored` runs
    /// where it would silently rewrite committed fixtures.  Run with:
    ///
    ///   XMODEM_RECORD_FIXTURES=1 cargo test --release \
    ///       record_lrzsz_xmodem_fixtures -- --ignored --exact --nocapture
    ///
    /// Each capture is round-tripped through `replay_xmodem_capture`
    /// before it's written, so a buggy recorder fails here rather than
    /// committing a bad fixture.
    #[cfg(unix)]
    #[tokio::test]
    #[ignore]
    async fn record_lrzsz_xmodem_fixtures() {
        use std::process::Stdio;
        use tokio::process::Command;

        if std::env::var("XMODEM_RECORD_FIXTURES").is_err() {
            eprintln!(
                "record_lrzsz_xmodem_fixtures: skipped (set XMODEM_RECORD_FIXTURES=1 to refresh)"
            );
            return;
        }

        for bin in ["sx", "sb"] {
            if Command::new(bin)
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await
                .map(|s| !s.success())
                .unwrap_or(true)
            {
                panic!("{} (lrzsz) not found on PATH — install lrzsz before refreshing fixtures", bin);
            }
        }

        let manifest_dir =
            std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set");
        let fixtures_dir =
            std::path::Path::new(&manifest_dir).join("tests/fixtures");
        std::fs::create_dir_all(&fixtures_dir).unwrap();

        // Sanity-check a plain-XMODEM capture by replaying it through
        // our real receiver before committing it.
        async fn check_plain(capture: &[u8], payload: &[u8], base: &str) {
            let (mut got, _) = replay_xmodem_capture(capture)
                .await
                .unwrap_or_else(|e| panic!("{}: replay failed: {}", base, e));
            while got.last() == Some(&SUB) {
                got.pop();
            }
            assert_eq!(got, payload, "{}: capture must round-trip to payload", base);
        }

        // ── XMODEM CRC: every byte value, two exact 128-byte blocks ──
        let crc_payload: Vec<u8> = (0u8..=255).collect();
        let crc_cap = capture_plain_xmodem(&[], CRC_REQUEST, &crc_payload).await;
        check_plain(&crc_cap, &crc_payload, "xmodem_crc").await;

        // ── XMODEM checksum: varied bytes, partial final block (SUB
        //    padding) — and a 1-byte sum trailer the receiver must
        //    auto-detect from a 'C' open. ──
        let csum_payload: Vec<u8> = (0..200u32)
            .map(|i| (i.wrapping_mul(13).wrapping_add(5) & 0xFF) as u8)
            .collect();
        let csum_cap = capture_plain_xmodem(&[], NAK, &csum_payload).await;
        check_plain(&csum_cap, &csum_payload, "xmodem_checksum").await;

        // ── XMODEM-1K: STX/1024-byte blocks (sx -k), three exact 1K ──
        let onek_payload: Vec<u8> = (0..3072u32)
            .map(|i| (i.wrapping_mul(11) & 0xFF) as u8)
            .collect();
        let onek_cap = capture_plain_xmodem(&["-k"], CRC_REQUEST, &onek_payload).await;
        check_plain(&onek_cap, &onek_payload, "xmodem_1k").await;

        // ── YMODEM single file: block-0 (name + size) then data.  The
        //    block-0 / end-of-batch handshake is interactive, so drive
        //    it with our real receiver and tee the inbound stream. ──
        let ym_payload: Vec<u8> = {
            let mut v: Vec<u8> = (0..500u32)
                .map(|i| (i.wrapping_mul(19) & 0xFF) as u8)
                .collect();
            // End in 0x1A to prove size-based truncation (not SUB strip).
            v.push(0x1A);
            v.push(0x1A);
            v
        };
        let ym_cap = {
            let tmp = std::env::temp_dir()
                .join(format!("ymodem_rec_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp);
            std::fs::create_dir_all(&tmp).unwrap();
            // sb sends this basename as the YMODEM filename.
            let payload_path = tmp.join("ymodem_fixture.bin");
            std::fs::write(&payload_path, &ym_payload).unwrap();

            let mut sb = Command::new("sb")
                .arg(&payload_path)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("failed to spawn sb");
            let mut sb_stdin = sb.stdin.take().unwrap();
            let mut sb_stdout = sb.stdout.take().unwrap();

            let (mut tee_write, mut tee_read) = tokio::io::duplex(1 << 20);
            let tee_task = tokio::spawn(async move {
                let mut captured: Vec<u8> = Vec::new();
                let mut buf = [0u8; 8192];
                loop {
                    match sb_stdout.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            captured.extend_from_slice(&buf[..n]);
                            if tee_write.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                captured
            });

            let recv_result =
                xmodem_receive(&mut tee_read, &mut sb_stdin, false, false, false).await;
            let _ = sb.wait().await;
            let captured = tee_task.await.unwrap();
            let (received, meta) =
                recv_result.expect("xmodem_receive against sb failed");
            assert_eq!(received, ym_payload, "ymodem: capture must round-trip");
            assert_eq!(
                meta.and_then(|m| m.size),
                Some(ym_payload.len() as u64),
                "ymodem: block-0 size must match"
            );
            let _ = std::fs::remove_dir_all(&tmp);
            captured
        };

        for (base, cap, payload) in [
            ("xmodem_crc", &crc_cap, &crc_payload),
            ("xmodem_checksum", &csum_cap, &csum_payload),
            ("xmodem_1k", &onek_cap, &onek_payload),
            ("ymodem_single", &ym_cap, &ym_payload),
        ] {
            std::fs::write(fixtures_dir.join(format!("{}.bin", base)), cap).unwrap();
            std::fs::write(fixtures_dir.join(format!("{}.payload", base)), payload)
                .unwrap();
            println!(
                "  recorded {}.bin ({} wire bytes for {} payload bytes)",
                base,
                cap.len(),
                payload.len()
            );
        }
    }

    // ─── proptest fuzz: parse_ymodem_block_zero_payload ─────────
    //
    // The block-0 parser sees adversarial bytes from any sender that
    // can drive an XMODEM-mode handshake.  Spec senders are
    // well-formed; broken or malicious senders may send anything in
    // the 128-byte payload.  Property: the parser never panics —
    // outcomes are `Some(meta)` or `None`.  An out-of-bounds index,
    // subtraction overflow, or UTF-8 unwrap would surface here.

    mod ymodem_parser_proptest {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            // No explicit `cases:` — proptest's own default is already 256,
            // and a struct-literal field would override the PROPTEST_CASES
            // env var that ProptestConfig::default() reads, silently pinning
            // CI's deep-fuzz step back to 256.
            #![proptest_config(ProptestConfig::default())]

            /// 128-byte payloads sized exactly as the receiver sees
            /// them — must never panic regardless of content.
            #[test]
            fn prop_parse_block_zero_full_size_no_panic(
                bytes in prop::collection::vec(any::<u8>(), XMODEM_BLOCK_SIZE..=XMODEM_BLOCK_SIZE),
            ) {
                let _ = parse_ymodem_block_zero_payload(&bytes);
            }

            /// Parser is also called on shorter slices in tests; must
            /// tolerate any length without panic.
            #[test]
            fn prop_parse_block_zero_arbitrary_length_no_panic(
                bytes in prop::collection::vec(any::<u8>(), 0..256),
            ) {
                let _ = parse_ymodem_block_zero_payload(&bytes);
            }
        }
    }
}
